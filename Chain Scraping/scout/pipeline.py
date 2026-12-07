"""Fast path end-to-end: blocco -> deployment -> analisi -> Finding.

Nessun I/O dentro analyze_code: tutto cio' che serve viene fetched prima,
in batch. E' questa separazione che tiene il p95 sotto il secondo.
"""

from __future__ import annotations

import asyncio
import time
from functools import partial
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Awaitable, Callable

from scout.chains.evm import EvmChain
from scout.contract.ids import event_id, family_key, finding_id, ulid
from scout.contract.schema import (
    ChainRef,
    ContractRef,
    DedupInfo,
    Finding,
    Links,
    ProxyInfo,
    Score,
    ScoreComponent,
    Stage,
    Tvl,
)
from scout.fastpath.value_profile import detect_value_profile
from scout.fastpath.classify import classify
from scout.fastpath.codekind import delegation_target
from scout.fastpath.disasm import Disassembly
from scout.fastpath.effective_risk import evaluate, populate_static
from scout.fastpath.hashes import analyze_code
from scout.fastpath.proxy import detect_proxy
from scout.fastpath.rules import RuleContext, run_rules
from scout.fastpath.score import ScoreInput, score_finding
from scout.ingest.block_reader import DeploymentRecord, read_block, read_block_logs
from scout.enrich.tvl import estimate_tvl

# slot EIP-1967 letti in batch (impl + admin)
_PROXY_SLOTS = (
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
)

# Proxy di cui si segue l'implementazione: il guscio contiene solo upgradeTo/admin,
# mentre initialize()/mint()/honeypot (R01/R10/R07) vivono nell'IMPLEMENTAZIONE.
# Come per la delega 7702, si analizza il codice puntato tenendo il proxy come
# indirizzo del finding. I beacon puntano a un contratto-beacon, non al codice:
# esclusi (andrebbe risolto il loro implementation() con una call).
_FOLLOW_PROXY_KINDS = frozenset({"eip1967", "eip1822", "eip1167", "clone_with_args"})


def _proxy_impl_to_follow(code: str, storage: dict[str, str]) -> str | None:
    """Indirizzo dell'implementazione da analizzare al posto del guscio proxy, o None.

    La delega 7702 e' gestita a parte da `delegation_target`; qui solo i proxy.
    """
    proxy = detect_proxy(code, storage)
    if proxy is not None and proxy.kind in _FOLLOW_PROXY_KINDS and proxy.implementation:
        return proxy.implementation
    return None

EXPLORERS = {
    "base": "https://basescan.org/address/{}",
    "ethereum": "https://etherscan.io/address/{}",
    "arbitrum": "https://arbiscan.io/address/{}",
    "optimism": "https://optimistic.etherscan.io/address/{}",
    "bsc": "https://bscscan.com/address/{}",
    "polygon": "https://polygonscan.com/address/{}",
}


@dataclass
class BlockStats:
    number: int = 0
    txs: int = 0
    deployments: int = 0
    analyzed: int = 0
    ms: float = 0.0


@dataclass
class ScanStats:
    blocks: int = 0
    txs: int = 0
    deployments: int = 0
    analyzed: int = 0
    findings: int = 0
    by_rule: dict[str, int] = field(default_factory=dict)
    by_proxy: dict[str, int] = field(default_factory=dict)
    by_compiler: dict[str, int] = field(default_factory=dict)
    block_ms: list[float] = field(default_factory=list)
    errors: int = 0

    @property
    def p50_ms(self) -> float:
        return _pct(self.block_ms, 50)

    @property
    def p95_ms(self) -> float:
        return _pct(self.block_ms, 95)


def _pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, int(round(p / 100 * (len(ordered) - 1)))))
    return round(ordered[k], 1)


async def analyze_block(chain: EvmChain, number: int, tvl: bool = False) -> tuple[list[Finding], BlockStats]:
    t0 = time.perf_counter()
    block, deployments = await read_block(chain, number)
    stats = BlockStats(number=number, txs=len(block["transactions"]), deployments=len(deployments))

    if not deployments:
        stats.ms = (time.perf_counter() - t0) * 1000
        return [], stats

    codes = await chain.code_many([d.address for d in deployments], number)
    storage = await chain.rpc.batch(
        [
            ("eth_getStorageAt", [d.address, slot, hex(number)])
            for d in deployments
            for slot in (
                "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
                "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
            )
        ]
    )
    per_contract = 2
    findings: list[Finding] = []
    for i, (dep, code) in enumerate(zip(deployments, codes)):
        slots = storage[i * per_contract : (i + 1) * per_contract]
        st = {
            "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc": slots[0] or "0x0",
            "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103": slots[1] or "0x0",
        }
        tvl_obj = await estimate_tvl(chain, dep.address, number) if tvl else None
        finding = analyze_deployment(chain, dep, code, st, block["timestamp"], tvl_obj)
        if finding:
            findings.append(finding)
            stats.analyzed += 1
    stats.ms = (time.perf_counter() - t0) * 1000
    return findings, stats


def analyze_deployment(
    chain: EvmChain,
    dep: DeploymentRecord,
    code: str,
    storage: dict[str, str],
    timestamp_hex: str,
    tvl: Tvl | None = None,
    impl_code: str | None = None,
) -> Finding | None:
    if not code or code == "0x":
        return None

    # Si distinguono l'artefatto DEPLOYATO (identita' del finding: hash, size, indirizzo)
    # dal codice da ANALIZZARE con le regole. Coincidono per un contratto normale; per
    # una delega 7702 o un proxy, l'analisi segue la freccia fino all'implementazione.
    delegate_to = delegation_target(code)
    proxy: ProxyInfo | None = None
    analysis_code = code

    if delegate_to is not None:
        # EIP-7702: il "codice" e' un puntatore (0xef0100 + indirizzo), non un programma.
        # Disassemblarlo darebbe segnali fantasma. Il pericolo sta nell'implementazione.
        if not impl_code or impl_code == "0x":
            return None  # delega verso un conto senza codice: nulla da analizzare
        analysis_code = impl_code
    else:
        proxy = detect_proxy(code, storage)
        # Proxy seguibile (EIP-1967/1822/1167): il guscio espone solo upgradeTo/admin,
        # mentre initialize()/mint()/honeypot vivono nell'IMPLEMENTAZIONE. Si analizza
        # quella, tenendo il proxy come metadato e come indirizzo del finding.
        if (proxy is not None and proxy.kind in _FOLLOW_PROXY_KINDS
                and impl_code and impl_code != "0x"):
            analysis_code = impl_code

    # `info` descrive l'artefatto al suo indirizzo: per un proxy e' il guscio; per una
    # delega 7702, invece, il puntatore e' insignificante quindi si usa l'implementazione.
    info = analyze_code(analysis_code if delegate_to is not None else code)
    disasm = Disassembly.build(bytes.fromhex(analysis_code[2:]))
    klass = classify(set(disasm.functions.keys()))  # classe del contratto (routing + regole mirate)
    ctx = RuleContext(
        disasm=disasm, proxy=proxy, eip6780=chain.cfg.eip6780,
        category=klass.primary if klass.primary != "unknown" else None,
        category_tags=klass.tags,
    )
    signals = run_rules(ctx)

    # nessun segnale => nessun finding (il contratto resta contato tra i "nuovi",
    # ma non inonda l'output di rumore). La regola primaria (severita' massima)
    # da' il finding_id stabile per upsert lato consumer.
    if not signals:
        return None

    # provenienza del nome funzione: al fast path e' sempre dedotto dalla tabella
    # selettori ('heuristic'); il deep stage lo promuove a 'evmole' se conferma il
    # selettore nell'ABI. Marcarlo qui rende criterio 5 vero anche sui finding fast-only.
    signals = [
        s.model_copy(update={"function_source": "heuristic"})
        if (s.function and s.function_source is None) else s
        for s in signals
    ]

    _rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    primary = max(signals, key=lambda s: _rank.get(s.severity.value, 0)).rule_id

    # TVL non misurato: known=False (default). 'zero dollari' e 'non misurato' restano
    # distinti, e lo score usa un fattore neutro dichiarato invece di "TVL $0". reason
    # sempre valorizzato quando known=False: niente 0.0 silenzioso.
    tvl = tvl or Tvl(usd_estimate=0.0, known=False, confidence="none", method="none",
                     reason="TVL non richiesto per questo run (snapshot saldi non eseguito): "
                            "fattore neutro nello score, non zero dollari")
    cap = detect_value_profile(disasm)   # potenziale d'impatto dal codice (indip. dai fondi)
    age = max(0.0, time.time() - int(timestamp_hex, 16))
    score: Score = score_finding(
        ScoreInput(
            signals=signals,
            tvl_usd=tvl.usd_estimate,
            tvl_known=tvl.known,
            tvl_confidence=tvl.confidence.value,
            exploitability="permissionless",
            age_seconds=age,
            value_profile_factor=cap.factor,
            value_profile_label=cap.summary,
        )
    )

    # effective_risk: popolamento PURO (zero I/O) dai dati gia' in mano.
    # atomicity/guards.active restano null: li completa il deep stage (fork, lazy).
    eff = populate_static(
        signals=signals, disasm=disasm, value_profile=cap, tvl=tvl,
        block=dep.block_number, proxy=proxy,
    )
    eff = evaluate(eff, primary_rule=primary, tvl_usd=tvl.usd_estimate)
    # effective_risk entra nello score ESISTENTE come componente (non lo riscrive):
    # il consumer vede il contributo di percorribilita' accanto ai fattori classici.
    score.components.append(
        ScoreComponent(name="effective_risk", value=eff.value if eff.value is not None else 0.0,
                       note=f"bucket={eff.bucket.value} eligible={eff.eligible}")
    )

    explorer = EXPLORERS.get(chain.cfg.name, "https://example.org/address/{}")
    return Finding(
        event_id=ulid(),
        finding_id=finding_id(dep.chain_id, dep.address, primary),
        stage=Stage.FAST,
        emitted_at=datetime.now(timezone.utc),
        chain=ChainRef(
            id=dep.chain_id,
            name=chain.cfg.name,
            block=dep.block_number,
            block_hash=dep.block_hash,
        ),
        contract=ContractRef(
            address=dep.address,
            deployer=dep.deployer,
            tx_hash=dep.tx_hash,
            code_hash=info.code_hash,
            code_hash_skeleton=info.skeleton_hash,
            size_bytes=info.size,
            compiler=info.compiler,
            category=klass.primary if klass.primary != "unknown" else None,
            category_tags=klass.tags,
            proxy=proxy,
            delegation=delegate_to,
        ),
        signals=signals,
        tvl=tvl,
        score=score,
        dedup=DedupInfo(family_key=family_key(info.skeleton_hash)),
        effective_risk=eff,
        links=Links(explorer=explorer.format(dep.address)),
    )


async def analyze_block_logs(chain: EvmChain, number: int, tvl: bool = False) -> tuple[list[Finding], BlockStats]:
    """Come analyze_block ma con discovery basata sui log (cattura le factory).

    Riusa il bytecode gia' recuperato da read_block_logs: l'unico fetch aggiuntivo
    sono i 2 slot proxy per i soli contratti nuovi.
    """
    t0 = time.perf_counter()
    block, deployments, code_map = await read_block_logs(chain, number)
    stats = BlockStats(number=number, txs=len(block["transactions"]), deployments=len(deployments))
    if not deployments:
        stats.ms = (time.perf_counter() - t0) * 1000
        return [], stats

    storage = await chain.rpc.batch(
        [("eth_getStorageAt", [d.address, slot, hex(number)])
         for d in deployments for slot in _PROXY_SLOTS]
    )
    per = len(_PROXY_SLOTS)
    # Slot proxy per ogni deployment (serve a decidere l'implementazione da seguire).
    sts = [
        {_PROXY_SLOTS[0]: (storage[i * per] or "0x0"),
         _PROXY_SLOTS[1]: (storage[i * per + 1] or "0x0")}
        for i in range(len(deployments))
    ]
    # Indirizzo "da seguire" per ogni deployment: delega 7702 OPPURE implementazione di
    # un proxy. In entrambi i casi il codice vero sta altrove: lo scarichiamo in un solo
    # batch (deduplicato), cosi' le regole lavorano sulla logica, non sul guscio.
    follow: list[str | None] = []
    for i, dep in enumerate(deployments):
        own = code_map.get(dep.address, "0x")
        tgt = delegation_target(own) or _proxy_impl_to_follow(own, sts[i])
        follow.append(tgt)
    to_fetch = sorted({t for t in follow if t})
    impl_codes: dict[str, str] = {}
    if to_fetch:
        codes = await chain.code_many(to_fetch, number)
        impl_codes = dict(zip(to_fetch, codes))

    findings: list[Finding] = []
    for i, dep in enumerate(deployments):
        st = sts[i]
        tvl_obj = await estimate_tvl(chain, dep.address, number) if tvl else None
        own = code_map.get(dep.address, "0x")
        impl = impl_codes.get(follow[i]) if follow[i] else None
        finding = analyze_deployment(
            chain, dep, own, st, block["timestamp"], tvl_obj, impl_code=impl)
        if finding:
            findings.append(finding)
            stats.analyzed += 1
    stats.ms = (time.perf_counter() - t0) * 1000
    return findings, stats


async def scan(
    chain: EvmChain,
    start: int,
    end: int,
    on_finding: Callable[[Finding], Awaitable[None]] | None = None,
    discover: str = "direct",
    concurrency: int = 6,
    tvl: bool = False,
) -> ScanStats:
    """discover: 'direct' (solo creazioni top-level) | 'logs' (anche factory, via log).

    I blocchi sono processati in parallelo (fino a `concurrency`) con un semaforo:
    la latenza e' dominata dai round-trip RPC, quindi la concorrenza abbatte il
    wall-clock senza caricare la CPU. I risultati si aggregano appena arrivano.
    tvl=True stima il valore custodito da ogni contratto nuovo (snapshot di saldi).
    """
    base = analyze_block_logs if discover == "logs" else analyze_block
    analyze = partial(base, tvl=tvl)
    total = ScanStats()
    sem = asyncio.Semaphore(max(1, concurrency))

    async def work(number: int):
        async with sem:
            try:
                return await analyze(chain, number)
            except Exception:  # noqa: BLE001 - un blocco rotto non ferma il backfill
                return None

    tasks = [asyncio.create_task(work(n)) for n in range(start, end + 1)]
    for fut in asyncio.as_completed(tasks):
        res = await fut
        if res is None:
            total.errors += 1
            continue
        findings, stats = res
        total.blocks += 1
        total.txs += stats.txs
        total.deployments += stats.deployments
        total.analyzed += stats.analyzed
        total.block_ms.append(stats.ms)
        for f in findings:
            total.findings += 1
            for s in f.signals:
                total.by_rule[s.rule_id] = total.by_rule.get(s.rule_id, 0) + 1
            if f.contract.proxy:
                total.by_proxy[f.contract.proxy.kind] = total.by_proxy.get(f.contract.proxy.kind, 0) + 1
            comp = f.contract.compiler or "unknown"
            total.by_compiler[comp] = total.by_compiler.get(comp, 0) + 1
            if on_finding:
                await on_finding(f)
    return total

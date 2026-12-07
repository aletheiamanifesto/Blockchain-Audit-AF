"""CLI scout.

  python -m scout.cli backfill --chain base --blocks 40 --emit --out out/f.jsonl
  python -m scout.cli backfill --chain ethereum --blocks 20 --emit --deep   # fast + deep stage
  python -m scout.cli deep  --in out/f.jsonl --out out/f.deep.jsonl          # deep offline su un jsonl
  python -m scout.cli chains                                                 # matrice di copertura
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from scout.chains.evm import ChainConfig, EvmChain
from scout.contract.schema import Bucket, Finding
from scout.pipeline import scan
from scout.registry import load_registry, probe, save_chain

# Registro chain: builtin (scout/registry.py) + chain aggiunte a runtime
# (config/chains.json, comando `scout add-chain`). Agganciare una chain EVM nuova
# non richiede modifiche al codice.
CHAINS: dict[str, ChainConfig] = load_registry()


def _writer(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = path.open("w", encoding="utf-8")

    async def write(finding: Finding) -> None:
        handle.write(finding.model_dump_json(by_alias=True) + "\n")

    return handle, write


def _make_store_sink():
    """Sink che persiste nello store (SCOUT_STORE) e, se REDIS_URL c'e', emette su Redis."""
    import os

    from scout.emit import RedisSink, store_sink
    from scout.store import Repo, make_engine

    repo = Repo(make_engine())
    repo.create_all()  # no-op se lo schema c'e' gia' (dev/sqlite; in prod usa alembic)
    sink = dedup = None
    redis_url = os.getenv("REDIS_URL")
    if redis_url:
        import redis as _redis
        client = _redis.Redis.from_url(redis_url)
        sink = RedisSink(client)
        sink.ensure_group()
        dedup = client
    return store_sink(repo, sink=sink, dedup_client=dedup)


def _print_scan_stats(cfg: ChainConfig, start: int, end: int, stats, out: str) -> None:
    print(f"chain            {cfg.name} (id {cfg.id})")
    print(f"range            {start}..{end}  ({stats.blocks} blocchi, {stats.errors} errori)")
    print(f"tx               {stats.txs}")
    print(f"deployment       {stats.deployments}")
    print(f"con codice       {stats.analyzed}")
    print(f"finding emessi   {stats.findings}  -> {out}")
    print(f"latenza/blocco   p50 {stats.p50_ms} ms   p95 {stats.p95_ms} ms")
    if stats.by_rule:
        print("regole           " + ", ".join(f"{k}={v}" for k, v in sorted(stats.by_rule.items())))
    if stats.by_proxy:
        print("proxy            " + ", ".join(f"{k}={v}" for k, v in sorted(stats.by_proxy.items())))
    top = sorted(stats.by_compiler.items(), key=lambda kv: -kv[1])[:5]
    if top:
        print("compiler         " + ", ".join(f"{k}={v}" for k, v in top))


async def _run_backfill(args: argparse.Namespace) -> int:
    cfg = CHAINS[args.chain]
    if args.rpc:
        cfg = ChainConfig(**{**cfg.__dict__, "rpc_url": args.rpc})

    # sink: scrittura su file + (opzionale) deep stage inline + (opzionale) store/emit
    sink = None
    handle = None
    if args.emit or args.deep:
        handle, write = _writer(Path(args.out))
        if args.deep:
            from scout.deep import DeepConfig, deep_sink
            dcfg = DeepConfig(
                static_only=args.deep_static,
                rpc_map={cfg.name: cfg.rpc_url},
                on_event=print,
            )
            sink = deep_sink(dcfg, write)
        else:
            sink = write

    if getattr(args, "store", False):
        persist = _make_store_sink()
        prev = sink
        async def _tee(finding):           # scrive sia su file (se attivo) sia nello store
            if prev is not None:
                await prev(finding)
            await persist(finding)
        sink = _tee

    chain = EvmChain(cfg)
    try:
        head = await chain.head()
        end = args.end or head - cfg.confirmations
        start = end - args.blocks + 1
        try:
            stats = await scan(chain, start, end, sink, discover=args.discover,
                               concurrency=args.concurrency, tvl=args.tvl)
        finally:
            if handle:
                handle.close()
    finally:
        await chain.aclose()

    _print_scan_stats(cfg, start, end, stats, args.out if (args.emit or args.deep) else "(nessun file)")
    return 0


def _run_calibrate(args: argparse.Namespace) -> int:
    """Ricalibra la confidence per-regola dagli esiti REALI (feedback nello store).

    Job periodico (es. settimanale via cron): TP/(TP+FP) per regola, con guardia sui
    campioni scarsi (insufficient) -> niente confidence inventata."""
    import json as _json

    from scout.calibration import calibration_report
    from scout.store import Repo, make_engine

    repo = Repo(make_engine())
    repo.create_all()
    records = repo.feedback_with_rules()
    report = calibration_report(records, min_samples=args.min_samples)

    if args.json:
        print(_json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    print(f"campioni totali  {report['total_samples']}  (min {report['min_samples']})"
          f"{'  -- INSUFFICIENTI' if report['insufficient'] else ''}")
    if not report["rules"]:
        print("nessun feedback ancora: niente da calibrare (confidence non inventata).")
        return 0
    print(f"{'regola':32} {'tp':>4} {'fp':>4} {'n':>4} {'prec':>6}  confidence")
    for rule, r in report["rules"].items():
        p = f"{r['precision']:.2f}" if r["precision"] is not None else "  -"
        flag = "  (insufficiente)" if r["insufficient"] else ""
        print(f"{rule:32} {r['tp']:>4} {r['fp']:>4} {r['sample_size']:>4} {p:>6}  {r['confidence']}{flag}")
    return 0


def _run_serve(args: argparse.Namespace) -> int:
    """Avvia l'API di lettura (store da SCOUT_STORE). Sola lettura sui finding."""
    import uvicorn

    from scout.api.app import create_app

    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")
    return 0


def _run_deep(args: argparse.Namespace) -> int:
    from scout.deep import (
        DeepConfig,
        baaf_diagnostic,
        enrich_many_abi,
        run_deep_many,
    )

    src = Path(args.inp)
    findings = [Finding.model_validate_json(line) for line in src.read_text().splitlines() if line.strip()]
    rpc_map = {name: c.rpc_url for name, c in CHAINS.items()}

    abi_tally: dict[str, int] = {}
    enriched = findings
    force_rules = {r.strip() for r in args.rules.split(",") if r.strip()} if args.rules else set()

    # 1. ABI offline (evmole): sempre, a prescindere da baaf. Trasforma i finding
    #    da "sospetto" a "chiamabile" (selettore, firma, mutabilita'). Un eth_getCode
    #    per contratto, nessun costo. Con --rules estende oltre i bucket DEEP/ALERT.
    if not args.no_abi:
        if force_rules:
            print(f"[deep] recupero ABI offline (evmole); --rules forza {sorted(force_rules)}...")
        else:
            print("[deep] recupero ABI offline (evmole)...")
        enriched, abi_tally = enrich_many_abi(
            enriched, rpc_map=rpc_map, force_rules=force_rules, on_event=print
        )

    # 2. motore baaf (fork/source/LLM): solo se davvero disponibile e non --abi-only.
    baaf_ok, baaf_msg = baaf_diagnostic()
    ran_baaf = False
    if args.abi_only:
        print("[deep] --abi-only: salto il motore baaf (fork/source).")
    elif not baaf_ok:
        # NON piu' il messaggio fuorviante "verifica che <repo>/src sia presente":
        # diciamo esattamente cosa manca, e che l'ABI offline e' comunque fatto.
        print(f"[deep] motore baaf non eseguito: {baaf_msg}", file=sys.stderr)
    else:
        cfg = DeepConfig(static_only=args.static, rpc_map=rpc_map, on_event=print)
        enriched = run_deep_many(enriched, cfg, budget=args.budget)
        ran_baaf = True

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(f.model_dump_json(by_alias=True) for f in enriched) + "\n")

    deepened = [f for f in enriched if f.deep is not None]
    by_status: dict[str, int] = {}
    confirmed = 0
    promoted = 0
    enriched_signals = 0
    for f in deepened:
        by_status[f.deep.status] = by_status.get(f.deep.status, 0) + 1
        if any(tf.get("kind") == "confirmed_poc" for tf in f.deep.tool_findings):
            confirmed += 1
        for tf in f.deep.tool_findings:
            if tf.get("kind") == "abi_recovery":
                enriched_signals += int(tf.get("signals_enriched", 0) or 0)
        if f.score.bucket == Bucket.ALERT:
            promoted += 1
    print(f"\nin               {len(findings)} finding")
    print(f"deep toccati     {len(deepened)}  (bucket DEEP/ALERT)")
    if not args.no_abi:
        print(f"ABI offline      " + (", ".join(f"{k}={v}" for k, v in sorted(abi_tally.items())) or "-"))
        print(f"segnali chiamabili {enriched_signals}")
    print(f"status           " + (", ".join(f"{k}={v}" for k, v in sorted(by_status.items())) or "-"))
    if ran_baaf:
        print(f"PoC confermati   {confirmed}")
        print(f"bucket ALERT     {promoted}")
    print(f"out              {out}")
    return 0


def _run_tvl(args: argparse.Namespace) -> int:
    """Stima deterministica del valore custodito da un indirizzo (snapshot saldi)."""
    from scout.enrich import estimate_tvl

    async def go() -> int:
        cfg = CHAINS[args.chain]
        chain = EvmChain(cfg)
        try:
            t = await estimate_tvl(chain, args.address, args.block)
        finally:
            await chain.aclose()
        print(f"indirizzo    {args.address}")
        print(f"chain        {cfg.name} (id {cfg.id})   blocco: {args.block or 'latest'}")
        print(f"USD stimati  ${t.usd_estimate:,.2f}   (confidence: {t.confidence.value}, metodo: {t.method})")
        if t.assets:
            print("asset:")
            for a in t.assets:
                usd = f"${a.usd:,.2f}" if a.usd is not None else "(non prezzato)"
                print(f"  - {a.symbol or a.token}: {a.amount}  -> {usd}")
        else:
            print("asset:       nessuno (contratto vuoto)")
        return 0

    return asyncio.run(go())


# User-Agent custom: alcuni RPC pubblici (es. mainnet.base.org) rispondono 403 senza.
_TARGET_UA = "scout-audit/1.0 (+whitehat-research)"
# ordine di scansione multi-chain quando --chain e' assente (solo quelle nel registro).
_TARGET_CHAIN_ORDER = ["ethereum", "base", "arbitrum", "optimism", "polygon", "bsc"]


def _chain_with_ua(cfg: ChainConfig) -> EvmChain:
    """EvmChain del registro ma con User-Agent custom sull'RPC (read-only)."""
    from scout.chains.rpc import JsonRpc
    chain = EvmChain(cfg)
    try:
        chain.rpc = JsonRpc(cfg.rpc_url, headers={"User-Agent": _TARGET_UA})
    except Exception:  # noqa: BLE001 - se fallisce, resta l'RPC di default
        pass
    return chain


def _run_target(args: argparse.Namespace) -> int:
    """Ispezione mirata di un indirizzo: presenza multi-chain, proxy, ABI, view. Read-only."""
    import json as _json

    from scout.enrich.target import inspect_on_chain

    if args.chain:
        names = [args.chain]
    else:
        names = [n for n in _TARGET_CHAIN_ORDER if n in CHAINS]

    async def go() -> int:
        analyses: list[dict] = []
        for name in names:
            chain = _chain_with_ua(CHAINS[name])
            try:
                rec = await inspect_on_chain(chain, args.address, args.block)
            except Exception as exc:  # noqa: BLE001 - una chain giu' non ferma le altre
                rec = {"chain": name, "chain_id": CHAINS[name].id, "has_code": False,
                       "error": str(exc)[:150]}
            finally:
                await chain.aclose()
            analyses.append(rec)

        with_code = [r for r in analyses if r.get("has_code")]
        record = {
            "kind": "target_inspection", "address": args.address,
            "chains_scanned": names,
            "chains_with_code": {r["chain"]: r["size_bytes"] for r in with_code},
            "analyses": analyses,
        }

        # --- stampa leggibile ---
        print(f"indirizzo    {args.address}")
        if not with_code:
            print(f"presenza     NESSUN codice su {len(names)} chain ({', '.join(names)})")
        else:
            pres = ", ".join(f"{r['chain']}({r['size_bytes']}B)" for r in with_code)
            print(f"presenza     codice su {len(with_code)}/{len(names)} chain: {pres}")
        for r in with_code:
            print(f"\n[{r['chain']}]  {r['size_bytes']} byte")
            px = r.get("proxy") or {}
            if px.get("type"):
                print(f"  proxy      {px['type']} -> impl {px.get('implementation')}")
            tf = (r.get("deep") or {}).get("tool_findings") or [{}]
            abi = tf[0]
            if abi.get("status") == "ok":
                print(f"  ABI        {abi['functions']} funzioni ({abi['named']} note) "
                      f"@ {abi['address_analyzed']}")
                surf = abi.get("callable_surface") or []
                shown = ", ".join(s.get("signature") or s.get("selector") for s in surf[:8])
                print(f"  superficie {shown}{' ...' if abi.get('surface_truncated') else ''}")
            else:
                print(f"  ABI        {abi.get('status')}")
            views = {k: v for k, v in (r.get("views") or {}).items() if not k.startswith('_')}
            if views:
                print("  view       " + "  ".join(f"{k}={v!r}" for k, v in views.items()))

        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(_json.dumps(record, indent=2, ensure_ascii=False))
            print(f"\nrecord       {args.out}")
        return 0 if with_code else 1

    return asyncio.run(go())


def _run_invariants(args: argparse.Namespace) -> int:
    """Genera gli invarianti da verificare per un contratto (classe + capability)."""
    from scout.chains.rpc import JsonRpc
    from scout.fastpath.classify import classify
    from scout.fastpath.disasm import Disassembly
    from scout.fastpath.invariants import invariants_for
    from scout.fastpath.rules import RuleContext, run_rules

    rpc_url = args.rpc or CHAINS[args.chain].rpc_url

    async def go() -> int:
        async with JsonRpc(rpc_url) as rpc:
            code = await rpc.call("eth_getCode", [args.address, "latest"])
        if not code or code == "0x":
            print("nessun codice all'indirizzo (EOA/proxy vuoto)")
            return 1
        d = Disassembly.build(bytes.fromhex(code[2:]))
        klass = classify(set(d.functions.keys()))
        cat = klass.primary if klass.primary != "unknown" else None
        fired = {s.rule_id for s in run_rules(RuleContext(disasm=d, category=cat, category_tags=klass.tags))}
        invs = invariants_for(klass)
        print(f"target     {args.address}")
        print(f"classe     {klass.primary}  tags={klass.tags}  cap={klass.capabilities}")
        print(f"regole     {sorted(fired) or '-'}")
        print(f"invarianti ({len(invs)}):")
        for i in invs:
            confd = [r for r in i.confirms if r in fired]
            mark = "  <== DA VERIFICARE SUBITO (regola scattata: %s)" % ",".join(confd) if confd else ""
            print(f"  [{i.violated_severity:8}] {i.id}: {i.expression}{mark}")
            print(f"             harness: {i.harness}")
        return 0

    return asyncio.run(go())


def _run_governance(args: argparse.Namespace) -> int:
    """Topologia di governance: chi tiene la chiave admin e con quali vincoli."""
    from scout.chains.rpc import JsonRpc
    from scout.enrich.governance import analyze_governance

    rpc_url = args.rpc or CHAINS[args.chain].rpc_url

    async def go() -> int:
        async with JsonRpc(rpc_url) as rpc:
            t = await analyze_governance(rpc, args.address)
        print(f"target       {t.target}")
        print(f"upgradeable  {t.upgradeable}")
        print(f"admin        {t.admin}  (via {t.admin_source})")
        print(f"tipo admin   {t.admin_kind}", end="")
        if t.admin_kind == "gnosis_safe":
            print(f"  soglia {t.safe_threshold}-of-{t.safe_owners}", end="")
        if t.timelock_delay_s is not None:
            print(f"  timelock delay {t.timelock_delay_s}s", end="")
        print()
        print(f"RISCHIO      {t.risk.upper()}")
        for r in t.reasons:
            print(f"  - {r}")
        return 0

    return asyncio.run(go())


def _run_allowance(args: argparse.Namespace) -> int:
    """Esposizione da allowance (lato vittima): chi ha un'approvazione viva verso uno
    spender segnalato drenabile. Read-only: legge log + allowance() fresche, non drena."""
    from scout.enrich.allowance import scan_spender_exposure

    async def go() -> int:
        cfg = CHAINS[args.chain]
        chain = EvmChain(cfg)
        try:
            head = await chain.head()
            frm = args.from_block if args.from_block is not None else max(0, head - args.window)
            to = args.to_block
            rules = [r.strip() for r in (args.rule or "").split(",") if r.strip()]
            rep = await scan_spender_exposure(
                chain, args.spender, frm, to,
                include_permit2=not args.no_permit2, spender_rule_ids=rules,
            )
        finally:
            await chain.aclose()
        print(f"spender      {rep.spender}")
        print(f"chain        {cfg.name} (id {rep.chain_id})   blocchi {rep.from_block}..{rep.to_block}")
        print(f"RISCHIO      {rep.risk.upper()}")
        for r in rep.risk_reasons:
            print(f"  - {r}")
        print(f"owner esposti {rep.victims}  (illimitate: {rep.unlimited_count})  "
              f"non verificabili: {rep.unverifiable}  permit2 scaduti: {rep.expired_permit2}")
        if not rep.scanned_ok:
            print(f"scan PARZIALE: {len(rep.gaps)} range non recuperati -> i conteggi sono un floor")
        if rep.exposures:
            print("esposizioni (prime 20):")
            for e in rep.exposures[:20]:
                amt = "TUTTI i token" if e.amount < 0 else ("illimitata" if e.unlimited else str(e.amount))
                exp = f"  scade@{e.expiration}" if e.expiration else ""
                print(f"  - [{e.kind:8}] owner {e.owner}  token {e.token}  -> {amt}{exp}")
        print("caveat:")
        for c in rep.caveats:
            print(f"  ! {c}")
        print(f"copertura: {rep.coverage_note}")
        return 0

    return asyncio.run(go())


def _run_source(args: argparse.Namespace) -> int:
    """Source ingestion via Sourcify: verifica, risolve i proxy (custom inclusi), ABI/storage."""
    from scout.ingest.source import fetch_source_http

    chain_id = args.chain_id
    if chain_id is None:
        chain_id = CHAINS[args.chain].id if args.chain in CHAINS else 1

    async def go() -> int:
        bundle = await fetch_source_http(args.address, chain_id=chain_id, base=args.base,
                                         with_sources=args.rules)
        if bundle is None:
            print(f"{args.address} (chain {chain_id}): NON verificato su Sourcify")
            return 1
        print(f"indirizzo    {bundle.address}  (chain {chain_id})")
        print(f"verificato   {bundle.verified}   provider: {bundle.provider}")
        print(f"contratto    {bundle.contract_name}   compiler: {bundle.compiler}")
        print(f"proxy        {bundle.is_proxy}" + (f"  tipo: {bundle.proxy_type}" if bundle.is_proxy else ""))
        for i in bundle.impl_addresses:
            print(f"  -> impl    {i}")
        print(f"ABI          {len(bundle.selectors)} funzioni")
        print(f"storage      {len(bundle.storage)} variabili")
        if args.rules:
            from scout.enrich.source_rules import analyze_source
            from scout.fastpath.invariants import invariants_confirming
            sigs = analyze_source(bundle)
            print(f"segnali source-grade ({len(sigs)}):")
            for s in sigs:
                print(f"  [{s.severity:6}] {s.rule_id} conf={s.confidence} :: {s.title}")
                print(f"           funzione: {s.evidence.get('function')}")
                invs = [i.id for i in invariants_confirming(s.rule_id)]
                if invs:
                    print(f"           invarianti da verificare: {', '.join(invs)}")
            if not sigs:
                print("  (nessuno)")
        return 0

    return asyncio.run(go())


def _run_chains(args: argparse.Namespace) -> int:
    """Matrice di copertura: fast path (scout) x deep stage (baaf famiglia motore)."""
    from scout.deep import BAAF_CHAIN_MAP, baaf_diagnostic
    from scout.enrich.abi import evmole_available

    baaf_ok, baaf_msg = baaf_diagnostic()
    abi_ok = evmole_available()
    registry = {}
    if baaf_ok:
        from baaf.chains import REGISTRY
        registry = REGISTRY

    # colonna `abi`: il recupero ABI offline (evmole) non dipende da baaf, quindi vale
    # su OGNI chain se evmole c'e' (serve solo un eth_getCode).
    print(f"{'chain':<12} {'id':>7}  {'fast':<5} {'abi':<5} {'deep':<6} {'famiglia':<8} {'rpc'}")
    print("-" * 84)
    for name, c in CHAINS.items():
        baaf_key = BAAF_CHAIN_MAP.get(name, name)
        rc = registry.get(name) or registry.get(baaf_key)
        fam = rc.family.value if rc else "?"
        deep = "si" if (rc and rc.supported) else ("statica" if baaf_ok else "no")
        abi = "si" if abi_ok else "no"
        print(f"{name:<12} {c.id:>7}  {'si':<5} {abi:<5} {deep:<6} {fam:<8} {c.rpc_url}")
    if not abi_ok:
        print("\n(evmole assente: colonna abi = no; `pip install evmole` per il recupero ABI offline)")
    if not baaf_ok:
        print(f"\n(colonna deep (fork/source) non valutabile: {baaf_msg})")
    return 0


def _run_feedback(a) -> int:
    from scout.calibration import FeedbackStore, confidence_from_precision

    store = FeedbackStore(a.store)
    if a.finding_id and a.rule and a.decision:
        rec = store.record(a.finding_id, a.rule, a.decision, a.outcome, a.notes)
        print(f"registrato: {rec}")
    elif not a.report:
        print("niente da fare: passa --finding-id --rule --decision, oppure --report")
        return 2
    if a.report or (a.finding_id and a.rule and a.decision):
        prec = store.precision()
        if not prec:
            print("nessun feedback utilizzabile per la precisione.")
            return 0
        print(f"{'regola':32} {'TP':>4} {'FP':>4} {'prec':>6}  confidence")
        for rule, rp in sorted(prec.items()):
            conf = confidence_from_precision(rp.precision, rp.n)
            pr = f"{rp.precision:.2f}" if rp.precision is not None else "  n/d"
            print(f"{rule:32} {rp.tp:>4} {rp.fp:>4} {pr:>6}  {conf.value}")
    return 0


_SEV_ICON = {"critical": "\U0001f534", "high": "\U0001f7e0", "medium": "\U0001f7e1",
             "low": "⚪", "info": "·"}
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


async def _run_watch(args: argparse.Namespace) -> int:
    """Streaming real-time: segue la testa delle chain e analizza i blocchi nuovi."""
    from scout.live import watch_many

    if args.rpc:  # chain ad-hoc non in registro: si sonda al volo
        info = await probe(args.rpc)
        name = args.name or f"chain-{info['id']}"
        cfgs = [ChainConfig(id=info["id"], name=name, rpc_url=args.rpc,
                            confirmations=args.confirmations,
                            has_block_receipts=info["has_block_receipts"],
                            block_time_s=args.block_time)]
        print(f"[watch] chain ad-hoc {name} (id {info['id']}, head {info['head']}, "
              f"block_receipts={info['has_block_receipts']})")
    else:
        names = [n.strip() for n in args.chains.split(",")] if args.chains else list(CHAINS)
        unknown = [n for n in names if n not in CHAINS]
        if unknown:
            print(f"chain sconosciute: {', '.join(unknown)}  (note: {', '.join(sorted(CHAINS))})",
                  file=sys.stderr)
            return 2
        cfgs = [CHAINS[n] for n in names]

    handle = None
    write = None
    if args.out:
        handle, write = _writer(Path(args.out))

    async def on_finding(f: Finding) -> None:
        sev = max((s.severity.value for s in f.signals), key=lambda v: _SEV_RANK.get(v, 0), default="info")
        icon = _SEV_ICON.get(sev, "?")
        rules = ",".join(s.rule_id.split("_")[0] for s in f.signals)
        addr = f.contract.address
        bucket = f.score.bucket.value if hasattr(f.score.bucket, "value") else f.score.bucket
        cat = f.contract.category or "-"
        print(f"{icon} [{f.chain.name}] {addr[:10]}… {cat:<14} {rules:<18} "
              f"score {f.score.value:>5} ({bucket}) blk {f.chain.block}", flush=True)
        if write:
            await write(f)

    async def on_tick(chain: EvmChain, start: int, end: int, stats) -> None:
        if args.verbose:
            print(f"  · [{chain.cfg.name}] {start}..{end}  dep {stats.deployments}  "
                  f"finding {stats.findings}  err {stats.errors}", flush=True)

    print(f"[watch] {len(cfgs)} chain | discover={args.discover} | conc={args.concurrency} | "
          f"{'once' if args.once else 'continuo'} | backfill={args.backfill}", flush=True)
    try:
        await watch_many(cfgs, on_finding, discover=args.discover, concurrency=args.concurrency,
                         poll_s=args.poll, on_tick=on_tick, backfill=args.backfill,
                         max_ticks=1 if args.once else None)
    finally:
        if handle:
            handle.close()
    return 0


def _run_backtest(args: argparse.Namespace) -> int:
    from scout.backtest import format_report, run

    print(format_report(run()))
    return 0


def _run_add_chain(args: argparse.Namespace) -> int:
    """Aggancia una chain EVM nuova: sonda l'RPC e la scrive nel registro."""
    async def go() -> int:
        info = await probe(args.rpc)
        if args.chain_id is not None and args.chain_id != info["id"]:
            print(f"ATTENZIONE: chain id atteso {args.chain_id} ma l'RPC riporta {info['id']}",
                  file=sys.stderr)
        cfg = ChainConfig(
            id=info["id"], name=args.name, rpc_url=args.rpc,
            confirmations=args.confirmations, has_block_receipts=info["has_block_receipts"],
            block_time_s=args.block_time,
        )
        path = save_chain(cfg)
        print(f"agganciata '{cfg.name}'  id {cfg.id}  head {info['head']}  "
              f"block_receipts={cfg.has_block_receipts}")
        print(f"salvata in {path}")
        print(f"ora: scout backfill --chain {cfg.name} --blocks 200 --emit   |   "
              f"scout watch --chains {cfg.name}")
        return 0

    return asyncio.run(go())


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scout")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("backfill", help="analizza un range di blocchi passati (fast path)")
    b.add_argument("--chain", default="base", choices=sorted(CHAINS))
    b.add_argument("--blocks", type=int, default=20)
    b.add_argument("--end", type=int, default=None)
    b.add_argument("--rpc", default=None)
    b.add_argument("--out", default="out/findings.jsonl")
    b.add_argument("--emit", action="store_true", help="scrive i finding su file")
    b.add_argument("--store", action="store_true",
                   help="persiste i finding nello store (SCOUT_STORE) e li emette su Redis se REDIS_URL e' settato")
    b.add_argument("--discover", choices=["direct", "logs"], default="logs",
                   help="direct = solo creazioni top-level; logs = anche factory (default)")
    b.add_argument("--concurrency", type=int, default=6,
                   help="blocchi processati in parallelo (default 6)")
    b.add_argument("--tvl", action="store_true",
                   help="stima il valore custodito da ogni contratto nuovo (snapshot saldi)")
    b.add_argument("--deep", action="store_true",
                   help="esegue il deep stage (baaf) sui finding DEEP/ALERT, inline")
    b.add_argument("--deep-static", action="store_true",
                   help="deep stage solo statica+piano (niente LLM/PoC)")
    b.set_defaults(func=lambda a: asyncio.run(_run_backfill(a)))

    cal = sub.add_parser("calibrate", help="ricalibra la confidence per-regola dai feedback reali nello store")
    cal.add_argument("--min-samples", dest="min_samples", type=int, default=5,
                     help="sotto questa soglia la regola e' 'insufficiente' (confidence non promossa)")
    cal.add_argument("--json", action="store_true", help="output JSON")
    cal.set_defaults(func=_run_calibrate)

    sv = sub.add_parser("serve", help="avvia l'API di lettura dei finding (FastAPI/uvicorn)")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.set_defaults(func=_run_serve)

    d = sub.add_parser("deep", help="arricchisce un jsonl di finding col deep stage")
    d.add_argument("--in", dest="inp", required=True, help="findings.jsonl prodotto dal fast path")
    d.add_argument("--out", default="out/findings.deep.jsonl")
    d.add_argument("--budget", type=int, default=None, help="max analisi profonde (le piu' severe prima)")
    d.add_argument("--static", action="store_true", help="solo statica+piano (niente LLM/PoC)")
    d.add_argument("--abi-only", action="store_true",
                   help="solo recupero ABI offline (evmole): salta il motore baaf (fork/source/LLM)")
    d.add_argument("--no-abi", action="store_true",
                   help="salta il recupero ABI offline (solo motore baaf, se disponibile)")
    d.add_argument("--rules", default=None,
                   help="forza l'ABI sui finding con questi rule_id a prescindere dal bucket "
                        "(lista separata da virgole, es. R14,R01,R16,R06). Default: solo DEEP/ALERT")
    d.set_defaults(func=_run_deep)

    c = sub.add_parser("chains", help="matrice di copertura fast path x deep stage")
    c.set_defaults(func=_run_chains)

    t = sub.add_parser("tvl", help="stima il valore custodito da un indirizzo (snapshot saldi)")
    t.add_argument("address", help="indirizzo del contratto")
    t.add_argument("--chain", default="ethereum", choices=sorted(CHAINS))
    t.add_argument("--block", type=int, default=None, help="blocco (default: latest)")
    t.set_defaults(func=_run_tvl)

    tg = sub.add_parser("target", help="ispezione mirata di un indirizzo: presenza multi-chain, "
                                       "proxy (slot EIP-1967/beacon/1822), ABI, view (read-only)")
    tg.add_argument("--address", required=True, help="indirizzo del contratto da ispezionare")
    tg.add_argument("--chain", default=None, choices=sorted(CHAINS),
                    help="una chain specifica; se assente le prova tutte (ethereum,base,arbitrum,"
                         "optimism,polygon,bsc) e riporta dove c'e' codice")
    tg.add_argument("--block", type=int, default=None, help="blocco (default: latest)")
    tg.add_argument("--out", default=None, help="scrive il record JSON dell'ispezione su file")
    tg.set_defaults(func=_run_target)

    fb = sub.add_parser("feedback", help="registra un feedback e calibra la confidence per regola")
    fb.add_argument("--store", default="out/feedback.jsonl", help="store JSONL append-only")
    fb.add_argument("--finding-id", dest="finding_id", default=None)
    fb.add_argument("--rule", default=None, help="regola primaria del finding (es. R10_UNPROTECTED_MINT)")
    fb.add_argument("--decision", default=None,
                    choices=["rescued", "ignored", "false_positive", "missed", "duplicate"])
    fb.add_argument("--outcome", default=None)
    fb.add_argument("--notes", default=None)
    fb.add_argument("--report", action="store_true", help="stampa la precisione/confidence per regola")
    fb.set_defaults(func=_run_feedback)

    w = sub.add_parser("watch", help="streaming real-time: segue la testa delle chain e analizza i blocchi nuovi")
    w.add_argument("--chains", default=None,
                   help="chain del registro separate da virgola (default: tutte). Ignorato con --rpc")
    w.add_argument("--rpc", default=None, help="RPC di una chain ad-hoc non nel registro (auto-probe)")
    w.add_argument("--name", default=None, help="nome per la chain ad-hoc (default: chain-<id>)")
    w.add_argument("--chain-id", dest="chain_id", type=int, default=None)
    w.add_argument("--confirmations", type=int, default=5)
    w.add_argument("--block-time", dest="block_time", type=float, default=0.5)
    w.add_argument("--discover", choices=["direct", "logs"], default="logs")
    w.add_argument("--concurrency", type=int, default=4)
    w.add_argument("--poll", type=float, default=None, help="intervallo di polling in secondi")
    w.add_argument("--backfill", type=int, default=0, help="blocchi dietro la testa da cui partire")
    w.add_argument("--once", action="store_true", help="un solo giro di recupero, poi esce (test)")
    w.add_argument("--out", default=None, help="append dei finding su file JSONL")
    w.add_argument("--verbose", action="store_true", help="stampa anche l'avanzamento per blocco")
    w.set_defaults(func=lambda a: asyncio.run(_run_watch(a)))

    ac = sub.add_parser("add-chain", help="aggancia una chain EVM nuova (sonda l'RPC e la salva nel registro)")
    ac.add_argument("name", help="nome con cui riferirsi alla chain (es. megaeth)")
    ac.add_argument("--rpc", required=True, help="URL del nodo JSON-RPC")
    ac.add_argument("--chain-id", dest="chain_id", type=int, default=None, help="atteso (verificato contro l'RPC)")
    ac.add_argument("--confirmations", type=int, default=5)
    ac.add_argument("--block-time", dest="block_time", type=float, default=0.5)
    ac.set_defaults(func=_run_add_chain)

    bt = sub.add_parser("backtest", help="replay di calibrazione sul corpus reale (recall@soglia, FP/1000)")
    bt.set_defaults(func=_run_backtest)

    g = sub.add_parser("governance", help="topologia di governance: chi tiene la chiave admin (EOA/multisig/timelock)")
    g.add_argument("address", help="indirizzo del contratto/proxy da analizzare")
    g.add_argument("--chain", default="ethereum", help="chain del registro (default: ethereum)")
    g.add_argument("--rpc", default=None, help="URL RPC ad-hoc (scavalca --chain)")
    g.set_defaults(func=_run_governance)

    iv = sub.add_parser("invariants", help="genera gli invarianti da verificare (per classe + capability)")
    iv.add_argument("address", help="indirizzo del contratto da classificare")
    iv.add_argument("--chain", default="ethereum", help="chain del registro (default: ethereum)")
    iv.add_argument("--rpc", default=None, help="URL RPC ad-hoc (scavalca --chain)")
    iv.set_defaults(func=_run_invariants)

    al = sub.add_parser("allowance", help="esposizione da allowance (lato vittima): chi e' esposto a uno spender drenabile")
    al.add_argument("spender", help="indirizzo dello spender (contratto segnalato R15/R16)")
    al.add_argument("--chain", default="ethereum", choices=sorted(CHAINS))
    al.add_argument("--from", dest="from_block", type=int, default=None, help="blocco iniziale (default: head-window)")
    al.add_argument("--to", dest="to_block", type=int, default=None, help="blocco finale (default: head)")
    al.add_argument("--window", type=int, default=50000, help="blocchi dietro la testa se --from assente")
    al.add_argument("--no-permit2", dest="no_permit2", action="store_true", help="salta lo scan Permit2")
    al.add_argument("--rule", default=None, help="rule_id dello spender, separati da virgola (es. R16_ALLOWANCE_SWEEP)")
    al.set_defaults(func=_run_allowance)

    sc = sub.add_parser("source", help="source ingestion via Sourcify: verifica, risolve i proxy (custom inclusi), ABI/storage")
    sc.add_argument("address", help="indirizzo del contratto/proxy")
    sc.add_argument("--chain", default="ethereum", help="chain del registro, per derivare il chainId (default: ethereum)")
    sc.add_argument("--chain-id", dest="chain_id", type=int, default=None, help="chainId esplicito (scavalca --chain)")
    sc.add_argument("--base", default="https://sourcify.dev/server", help="base URL del server Sourcify")
    sc.add_argument("--rules", action="store_true",
                    help="esegue i matcher source-grade (S-R11 cToken donation, S-R10/R12 mint/burn non protetti)")
    sc.set_defaults(func=_run_source)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

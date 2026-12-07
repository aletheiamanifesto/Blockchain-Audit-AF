"""Deep stage OFFLINE: recupero ABI dal bytecode (evmole) -> funzione/selettore/evidenza.

E' il primo passo del deep stage e l'unico che non costa nulla: nessun LLM, nessun
fork, nessuna chiave. Serve solo il runtime bytecode (gia' on-chain) ed `evmole`.
Gira a prescindere da `baaf`: dove il motore pesante non e' installato, questo passo
trasforma comunque i finding da "sospetto" a "chiamabile" (selettore esatto, firma,
payable/view/nonpayable).

L'unico I/O e' un singolo `eth_getCode` per contratto, sul RPC che scout gia' conosce.
Se il bytecode e' passato dal chiamante (o il finding non ha codice), non tocca la rete.
"""

from __future__ import annotations

from typing import Any, Callable

from scout.contract.schema import DeepResult, Finding, Stage
from scout.enrich.abi import (
    EnrichStats,
    callable_surface,
    enrich_signals,
    evmole_available,
    recover_abi,
)

_NOOP: Callable[[str], None] = lambda _msg: None

# quante funzioni della superficie chiamabile salvare nel tool_finding (il resto
# vive nei segnali arricchiti; la superficie completa gonfierebbe il jsonl).
_SURFACE_LIMIT = 40


def finding_capability(signals: list) -> tuple[Any, str | None]:
    """Capability a livello finding = quella del segnale della REGOLA PRIMARIA
    (severita' massima; riusa primary_rule_from_signals, come lo store). Se quel
    segnale non ha capability, (None, motivo non vuoto). Niente stringa vuota.
    """
    from scout.calibration import primary_rule_from_signals

    if not signals:
        return None, "nessun segnale nel finding"
    dumped = [s.model_dump(mode="json") for s in signals]
    primary_rule = primary_rule_from_signals(dumped)
    primary = next((s for s in signals if s.rule_id == primary_rule), signals[0])
    if primary.capability is not None:
        return primary.capability, None
    if primary.capability_reason:
        return None, primary.capability_reason
    return None, (f"nessuna capability per la regola primaria {primary.rule_id} "
                  f"(ABI non ancora recuperata o regola senza template)")


def _analysis_target(finding: Finding) -> str:
    """L'indirizzo il cui CODICE descrive i segnali del finding.

    - delega 7702: l'implementazione puntata (l'EOA non ha codice);
    - proxy: l'implementazione, se nota (il guscio non ha la logica);
    - altrimenti: l'indirizzo stesso.
    """
    if finding.contract.delegation:
        return finding.contract.delegation
    proxy = finding.contract.proxy
    if proxy is not None and getattr(proxy, "implementation", None):
        return proxy.implementation
    return finding.contract.address


def fetch_runtime(address: str, rpc_url: str, *, timeout: float = 20.0) -> str:
    """Un singolo eth_getCode. Ritorna '0x...' (o '0x' se non c'e' codice).

    Sincrono per comodita' del deep stage: apre un client, chiede, chiude.
    """
    import asyncio

    from scout.chains.rpc import JsonRpc

    async def _go() -> str:
        rpc = JsonRpc(rpc_url, timeout=timeout)
        try:
            return await rpc.call("eth_getCode", [address, "latest"]) or "0x"
        finally:
            await rpc.aclose()

    return asyncio.run(_go())


def _merge_deep(existing: DeepResult | None, abi_tf: dict[str, Any]) -> DeepResult:
    """Inserisce il tool_finding ABI in testa, preservando un eventuale deep gia' presente."""
    if existing is None:
        return DeepResult(status="ok", source_available=False, tool_findings=[abi_tf])
    tool_findings = [abi_tf] + list(existing.tool_findings)
    return existing.model_copy(update={"tool_findings": tool_findings})


def enrich_finding_abi(
    finding: Finding,
    *,
    runtime: str | bytes | None = None,
    rpc_url: str | None = None,
    on_event: Callable[[str], None] = _NOOP,
) -> Finding:
    """Arricchisce un finding con la ABI ricostruita dal bytecode. Non solleva mai.

    runtime: bytecode gia' in mano (offline puro). Se None e c'e' rpc_url, lo recupera
    con un eth_getCode. Se non si riesce ad avere il codice, lascia il finding invariato
    salvo un tool_finding `abi_recovery` con status esplicativo.
    """
    addr = finding.contract.address
    target = _analysis_target(finding)
    new_signals = list(finding.signals)   # invariato nei rami che non arricchiscono

    if not evmole_available():
        abi_tf = {"kind": "abi_recovery", "tool": "evmole", "status": "evmole_assente",
                  "note": "installa evmole per il recupero ABI offline"}
    else:
        code = runtime
        abi_tf = None
        if code is None and not rpc_url:
            abi_tf = {"kind": "abi_recovery", "tool": "evmole", "status": "no_bytecode",
                      "note": "nessun bytecode passato e nessun RPC per il recupero"}
        elif code is None:
            try:
                if target != addr:
                    on_event(f"[abi] {addr}: codice all'implementazione {target}")
                on_event(f"[abi] {addr}: eth_getCode...")
                code = fetch_runtime(target, rpc_url)
            except Exception as exc:  # noqa: BLE001
                abi_tf = {"kind": "abi_recovery", "tool": "evmole", "status": "fetch_error",
                          "error": str(exc)[:200]}
        if abi_tf is None:
            funcs = recover_abi(code)
            if not funcs:
                abi_tf = {"kind": "abi_recovery", "tool": "evmole", "status": "no_functions",
                          "note": "nessuna funzione dispatchata (EOA, bytecode vuoto o non standard)"}
            else:
                new_signals, stats = enrich_signals(finding.signals, funcs)
                named = sum(1 for f in funcs if f.name)
                abi_tf = {
                    "kind": "abi_recovery", "tool": "evmole", "status": "ok",
                    "address_analyzed": target,
                    "functions": stats.functions_recovered, "named": named,
                    "signals_enriched": stats.signals_enriched,
                    "selectors_matched": stats.selectors_matched,
                    "callable_surface": callable_surface(funcs, limit=_SURFACE_LIMIT),
                    "surface_truncated": len(funcs) > _SURFACE_LIMIT,
                }
                if stats.unresolved:
                    abi_tf["unresolved_signatures"] = sorted(set(stats.unresolved))[:10]
                on_event(f"[abi] {addr}: {stats.functions_recovered} funzioni "
                         f"({named} note), {stats.signals_enriched} segnali resi chiamabili")

    deep = _merge_deep(finding.deep, abi_tf)
    cap, cap_reason = finding_capability(new_signals)

    return finding.model_copy(update={
        "signals": new_signals, "deep": deep,
        "capability": cap, "capability_reason": cap_reason,
        "stage": Stage.DEEP, "revision": finding.revision + 1,
    })


def enrich_many_abi(
    findings: list[Finding],
    *,
    rpc_map: dict[str, str] | None = None,
    only_buckets: bool = True,
    force_rules: set[str] | None = None,
    on_event: Callable[[str], None] = _NOOP,
) -> tuple[list[Finding], dict[str, int]]:
    """Recupero ABI offline su una lista. `rpc_map`: nome chain -> RPC per eth_getCode.

    only_buckets=True limita ai bucket DEEP/ALERT (come il deep stage). `force_rules`
    forza l'arricchimento di QUALSIASI finding che abbia un segnale con uno di quei
    rule_id, a prescindere dal bucket (es. R14: alto valore ma spesso fuori DEEP/ALERT).
    Ritorna la lista completa (i non toccati invariati) + un contatore di esiti per status.
    """
    from scout.deep.bridge import should_deep

    rpc_map = rpc_map or {}
    force_rules = force_rules or set()

    def _is_forced(f: Finding) -> bool:
        # match per codice corto (R06) o id completo (R06_UNPROTECTED_UPGRADE): l'utente
        # scrive "R14,R01,R16,R06", i rule_id sono "R06_UNPROTECTED_UPGRADE" ecc.
        if not force_rules:
            return False
        for s in f.signals:
            if s.rule_id in force_rules or s.rule_id.split("_", 1)[0] in force_rules:
                return True
        return False

    tally: dict[str, int] = {}
    out: list[Finding] = []
    for f in findings:
        forced = _is_forced(f)
        if only_buckets and not should_deep(f) and not forced:
            out.append(f)
            continue
        rpc = rpc_map.get(f.chain.name)
        enriched = enrich_finding_abi(f, rpc_url=rpc, on_event=on_event)
        out.append(enriched)
        status = "unknown"
        if enriched.deep is not None:
            for tf in enriched.deep.tool_findings:
                if tf.get("kind") == "abi_recovery":
                    status = tf.get("status", "unknown")
                    break
        tally[status] = tally.get(status, 0) + 1
    return out, tally

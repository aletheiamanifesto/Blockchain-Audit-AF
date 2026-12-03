"""Popolamento di `effective_risk` dal path di analisi PURO (zero I/O).

Qui si riempiono solo i campi deducibili da cio' che e' gia' in mano:
disasm (range di funzione), signals (regole scattate), capability (selettori di
valore), proxy e tvl. `atomicity` e `guards.active` dipendono dalla simulazione
su fork: restano `null` e li popola il deep stage (lazy, cache), mai qui.

Regola ferrea: cio' che non si sa resta `None` (null), mai 0, mai un default
ottimistico. Ogni osservazione porta `evidence` e `confidence`.
"""

from __future__ import annotations

from scout.contract.schema import (
    Atomicity,
    Competition,
    Confidence,
    EffectiveRisk,
    Evidence,
    Guard,
    Observation,
    Precondition,
    Reachability,
    ReachScope,
    Signal,
    Tvl,
    ValuePath,
)
from scout.contract.schema import ProxyInfo
from scout.fastpath.capability import Capability
from scout.fastpath.disasm import Disassembly

# regole che scattano PERCHE' una funzione non protegge l'accesso (non legge CALLER):
# se una di queste e' presente, l'ingresso e' di fatto pubblico/eseguibile da EOA.
_UNPROTECTED_RULES = {
    "R01_UNPROTECTED_INIT",
    "R06_UNPROTECTED_UPGRADE",
    "R08_UNPROTECTED_SELFDESTRUCT",
    "R10_UNPROTECTED_MINT",
}

# selettori di guardie rilevabili staticamente (presenza, NON stato attivo)
_PAUSE_SELECTORS = {0x8456CB59, 0x5C975ABB, 0x3F4BA83A}   # pause()/paused()/unpause()
_UPGRADE_SELECTORS = {0x3659CFE6, 0x4F1EF286}             # upgradeTo/upgradeToAndCall


def _conf_from_float(x: float) -> Confidence:
    """Mappa la confidence float di un Signal sulla scala a quattro livelli."""
    if x >= 0.75:
        return Confidence.HIGH
    if x >= 0.55:
        return Confidence.MEDIUM
    if x >= 0.35:
        return Confidence.LOW
    return Confidence.NONE


def _conf_from_tvl(c: Confidence) -> Confidence:
    return c  # gia' sulla stessa scala


def _value_kind(labels: tuple[str, ...]) -> str | None:
    if "token" in labels:
        return "erc20"
    if "nft" in labels:
        return "erc721"
    if any(l in labels for l in ("custodisce-valore", "muove/minta-valore", "defi")):
        return "unknown"   # muove valore ma il tipo non e' deducibile dai soli selettori
    return None


def _primary_signal(signals: list[Signal]) -> Signal | None:
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    return max(signals, key=lambda s: rank.get(s.severity.value, 0), default=None)


def _selector_of(sig: Signal) -> int | None:
    """Ricava il selettore (int) dal Signal: dal campo selector/function in hex,
    oppure calcolandolo dalla firma (keccak dei primi 4 byte)."""
    raw = sig.selector or sig.function
    if not raw:
        return None
    if raw.startswith("0x"):
        try:
            return int(raw, 16)
        except ValueError:
            return None
    if "(" in raw:  # firma tipo "mint(address,uint256)"
        try:
            from eth_hash.auto import keccak

            return int.from_bytes(keccak(raw.encode())[:4], "big")
        except Exception:  # noqa: BLE001
            return None
    return None


def _scope(sig: Signal | None, disasm: Disassembly) -> ReachScope:
    if sig is None:
        return ReachScope()
    sel_int = _selector_of(sig)
    if sel_int is None:
        return ReachScope(kind="function_range")
    rng = disasm.functions.get(sel_int)
    return ReachScope(
        kind="selector",
        selector="0x%08x" % sel_int,
        pc_start=rng[0] if rng else None,
        pc_end=rng[1] if rng else None,
    )


def populate_static(
    signals: list[Signal],
    disasm: Disassembly,
    capability: Capability,
    tvl: Tvl,
    block: int,
    proxy: ProxyInfo | None = None,
) -> EffectiveRisk:
    """Costruisce un EffectiveRisk coi soli campi deducibili senza I/O.

    `eligible`, `value` e `bucket` NON si calcolano qui (vedi evaluate/Step 3):
    restano al default (False/None/none) finche' il gate e la formula non girano.
    """
    sig = _primary_signal(signals)
    unprotected = next((s for s in signals if s.rule_id in _UNPROTECTED_RULES), None)

    # --- reachability ---------------------------------------------------- #
    reach = Reachability(scope=_scope(unprotected or sig, disasm))
    if unprotected is not None:
        ev = [Evidence(source="rule", ref=unprotected.rule_id, block=block)]
        reach.entry = Observation(
            value="public", confidence=_conf_from_float(unprotected.confidence), evidence=ev
        )
        reach.callable_by_eoa = Observation(
            value=True, confidence=_conf_from_float(unprotected.confidence), evidence=ev
        )
    # se nessuna regola "non protetta" e' scattata, l'ingresso resta "non so":
    # NON si assume role_gated (richiede la lettura dello storage admin, non statica).

    # --- value_path ------------------------------------------------------ #
    vp = ValuePath()
    kind = _value_kind(capability.labels)
    if capability.labels:
        cev = [Evidence(source="capability", ref=capability.summary, block=block)]
        vp.moves_value = Observation(value=True, confidence=Confidence.MEDIUM, evidence=cev)
        vp.value_kind = Observation(value=kind, confidence=Confidence.LOW, evidence=cev)
        # la controllabilita' della destinazione non e' deducibile staticamente: null
    if tvl.usd_estimate and tvl.usd_estimate > 0 and tvl.confidence != Confidence.NONE:
        tev = [Evidence(source="tvl", ref=tvl.method, block=block)]
        vp.max_outflow_estimate = Observation(
            value=str(tvl.usd_estimate), confidence=_conf_from_tvl(tvl.confidence), evidence=tev
        )
        vp.outflow_basis = Observation(value="balance", confidence=Confidence.LOW, evidence=tev)

    # --- atomicity: solo fork (lazy) -> resta null qui ------------------- #
    atom = Atomicity()

    # --- guards: solo PRESENZA (active resta null finche' non simulato) -- #
    guards: list[Guard] = []
    sels = set(disasm.functions)
    if sels & _PAUSE_SELECTORS:
        guards.append(Guard(kind="pause", active=None,
                            evidence=[Evidence(source="selector", ref="pause/paused", block=block)]))
    if (proxy and proxy.kind in ("eip1967", "eip1822", "eip1967_beacon")) or (sels & _UPGRADE_SELECTORS):
        guards.append(Guard(kind="upgradeable_admin", active=None,
                            evidence=[Evidence(source="proxy" if proxy else "selector",
                                               ref=(proxy.kind if proxy else "upgradeTo"), block=block)]))

    # --- competition: euristica deterministica, nessun I/O --------------- #
    comp = Competition()
    entry_public = reach.entry.value == "public"
    moves = vp.moves_value.value is True
    if entry_public:
        cev = [Evidence(source="reachability", ref="entry=public", block=block)]
        comp.public_visibility = Observation(value=True, confidence=Confidence.MEDIUM, evidence=cev)
        if moves:
            comp.ordering_sensitive = Observation(value=True, confidence=Confidence.LOW, evidence=cev)
            comp.expected_window_blocks = Observation(value=2, confidence=Confidence.LOW, evidence=cev)

    # --- preconditions --------------------------------------------------- #
    preconds: list[Precondition] = []
    if tvl.confidence != Confidence.NONE:
        preconds.append(Precondition(
            description="il contratto custodisce valore reale",
            satisfied=bool(tvl.usd_estimate and tvl.usd_estimate > 0),
            evidence=[Evidence(source="tvl", ref=tvl.method, block=block)],
        ))

    return EffectiveRisk(
        reachability=reach,
        value_path=vp,
        atomicity=atom,
        guards=guards,
        competition=comp,
        preconditions=preconds,
        # gate e formula: non qui
    )

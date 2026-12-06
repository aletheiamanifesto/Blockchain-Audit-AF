"""Popolamento di `effective_risk` dal path di analisi PURO (zero I/O).

Qui si riempiono solo i campi deducibili da cio' che e' gia' in mano:
disasm (range di funzione), signals (regole scattate), value_profile (selettori di
valore), proxy e tvl. `atomicity` e `guards.active` dipendono dalla simulazione
su fork: restano `null` e li popola il deep stage (lazy, cache), mai qui.

Regola ferrea: cio' che non si sa resta `None` (null), mai 0, mai un default
ottimistico. Ogni osservazione porta `evidence` e `confidence`.
"""

from __future__ import annotations

import math

from scout.contract.schema import (
    Atomicity,
    Competition,
    Confidence,
    EffectiveRisk,
    EffectiveRiskBucket,
    Evidence,
    Guard,
    Observation,
    Precondition,
    Reachability,
    ReachScope,
    ScoreComponent,
    Signal,
    Tvl,
    ValuePath,
)
from scout.contract.schema import ProxyInfo
from scout.contract.effective_risk_config import CONFIG, EffectiveRiskConfig
from scout.fastpath.value_profile import ValueProfile
from scout.fastpath.disasm import Disassembly

# regole che scattano PERCHE' una funzione non protegge l'accesso (non legge CALLER):
# se una di queste e' presente, l'ingresso e' di fatto pubblico/eseguibile da EOA.
_UNPROTECTED_RULES = {
    "R01_UNPROTECTED_INIT",
    "R06_UNPROTECTED_UPGRADE",
    "R08_UNPROTECTED_SELFDESTRUCT",
    "R10_UNPROTECTED_MINT",
    "R12_UNPROTECTED_BURN",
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
    value_profile: ValueProfile,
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
    kind = _value_kind(value_profile.labels)
    if value_profile.labels:
        cev = [Evidence(source="value_profile", ref=value_profile.summary, block=block)]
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
        # gate e formula: vedi evaluate()
    )


# --------------------------------------------------------------------------- #
# gate + formula (Step 3): puri, deterministici, spiegabili.
# --------------------------------------------------------------------------- #
def _bucket_for(value: float, cfg: EffectiveRiskConfig) -> EffectiveRiskBucket:
    t = cfg.thresholds
    if value >= t.critical:
        return EffectiveRiskBucket.CRITICAL
    if value >= t.high:
        return EffectiveRiskBucket.HIGH
    if value >= t.medium:
        return EffectiveRiskBucket.MEDIUM
    if value >= t.low:
        return EffectiveRiskBucket.LOW
    return EffectiveRiskBucket.NONE


def _gate(er: EffectiveRisk, cfg: EffectiveRiskConfig) -> tuple[bool, list[str]]:
    """Gate severo. Distingue 'non so' (null) da 'no' (False): entrambi bloccano,
    ma con motivazioni diverse in chiaro."""
    reasons: list[str] = []

    def need_true(obs_value, label: str):
        if obs_value is None:
            reasons.append(f"dato mancante: {label}")
        elif obs_value is not True:
            reasons.append(f"condizione non soddisfatta: {label}")

    need_true(er.reachability.callable_by_eoa.value, "callable_by_eoa")
    need_true(er.value_path.moves_value.value, "moves_value")
    need_true(er.value_path.destination_controllable.value, "destination_controllable")
    need_true(er.atomicity.single_tx.value, "single_tx")
    for g in er.guards:
        if g.active and g.kind in cfg.blocking:
            reasons.append(f"guardia attiva bloccante: {g.kind}")
    return (not reasons), reasons


def _reach_weight(er: EffectiveRisk, cfg: EffectiveRiskConfig) -> float:
    entry = er.reachability.entry.value
    return cfg.reach_weight.get(entry or "unknown", cfg.reach_weight["unknown"])


def _value_weight(er: EffectiveRisk, cfg: EffectiveRiskConfig) -> float:
    moves = er.value_path.moves_value.value
    if moves is True:
        kind = er.value_path.value_kind.value or "unknown"
        return cfg.value_kind_weight.get(kind, cfg.value_kind_weight["unknown"])
    if moves is None:
        return cfg.value_weight_moves_null
    return cfg.value_weight_moves_false


def _atomicity_weight(er: EffectiveRisk, cfg: EffectiveRiskConfig) -> float:
    st = er.atomicity.single_tx.value
    key = "true" if st is True else ("false" if st is False else "null")
    return cfg.atomicity_weight[key]


def _size_factor(tvl_usd: float | None, cfg: EffectiveRiskConfig) -> float:
    if not tvl_usd or tvl_usd <= 0:
        return 1.0  # al deploy il TVL e' ~0: non si deve AZZERARE il rischio (amplifica solo)
    return min(1.0, math.log10(1 + tvl_usd) / math.log10(1 + cfg.ref_tvl))


def evaluate(
    er: EffectiveRisk,
    primary_rule: str,
    tvl_usd: float | None,
    cfg: EffectiveRiskConfig = CONFIG,
) -> EffectiveRisk:
    """Calcola gate, score e bucket e li scrive su `er`. Puro e deterministico.

        base = class_prior * reach_w * value_w * atomicity_w   (prior gia' in 0..100)
        guard_penalty = prod(1 - w_guard) per ogni guardia ATTIVA
        competition_penalty = 0.6 se public_visibility e ordering_sensitive, else 1.0
        size_factor = min(1, log10(1+tvl)/log10(1+REF_TVL))   (al deploy = 1.0)
        value = clamp(base/100 * ... * 100 ... )  -> vedi sotto

    Il prior e' gia' in scala 0..100; gli altri sono fattori 0..1, quindi:
        value = clamp(prior * reach_w * value_w * atom_w
                      * guard_penalty * competition_penalty * size_factor, 0, 100)
    """
    prior = cfg.class_prior.get(primary_rule, cfg.class_prior_default)
    reach_w = _reach_weight(er, cfg)
    value_w = _value_weight(er, cfg)
    atom_w = _atomicity_weight(er, cfg)

    guard_penalty = 1.0
    active_guards = [g.kind for g in er.guards if g.active]
    for kind in active_guards:
        guard_penalty *= (1 - cfg.guard_weight.get(kind, 0.0))

    pub = er.competition.public_visibility.value is True
    ordering = er.competition.ordering_sensitive.value is True
    competition_penalty = cfg.competition_penalty if (pub and ordering) else 1.0

    size_factor = _size_factor(tvl_usd, cfg)

    value = prior * reach_w * value_w * atom_w * guard_penalty * competition_penalty * size_factor
    value = round(max(0.0, min(100.0, value)), 2)

    er.components = [
        ScoreComponent(name="class_prior", value=round(prior, 2), note=primary_rule),
        ScoreComponent(name="reach_weight", value=round(reach_w, 3),
                       note=str(er.reachability.entry.value)),
        ScoreComponent(name="value_weight", value=round(value_w, 3),
                       note=f"moves={er.value_path.moves_value.value} kind={er.value_path.value_kind.value}"),
        ScoreComponent(name="atomicity_weight", value=round(atom_w, 3),
                       note=f"single_tx={er.atomicity.single_tx.value}"),
        ScoreComponent(name="guard_penalty", value=round(guard_penalty, 3),
                       note=",".join(active_guards) or "nessuna guardia attiva"),
        ScoreComponent(name="competition_penalty", value=competition_penalty,
                       note=f"public={pub} ordering={ordering}"),
        ScoreComponent(name="size_factor", value=round(size_factor, 3),
                       note=f"tvl={tvl_usd or 0}"),
    ]
    er.value = value
    er.bucket = _bucket_for(value, cfg)
    er.eligible, er.blocking_reasons = _gate(er, cfg)
    er.config_version = cfg.version
    return er


def confirm_from_fork(
    er: EffectiveRisk,
    *,
    confirmed: bool,
    primary_rule: str,
    tvl_usd: float | None,
    fork_block: int | None = None,
    cfg: EffectiveRiskConfig = CONFIG,
) -> EffectiveRisk:
    """Scrive in `er` i campi che SOLO il fork puo' stabilire, poi ri-valuta.

    Un PoC CONFERMATO dal verifier (profitto reale dell'attaccante su fork) e'
    evidenza empirica che: il valore si muove (`moves_value`), l'attaccante ne
    controlla la destinazione (`destination_controllable`) e l'estrazione e'
    dimostrata in un'unica esecuzione di test (`single_tx`). Evidenza `fork_sim`.

    Se NON confermato non si inventa nulla: i campi dinamici restano com'erano
    (tipicamente null), e il gate continua a non essere eleggibile per dato
    mancante. Questo e' il ponte che rende `eligible=True` possibile dal vivo,
    senza mai dedurre l'atomicita' dalla sola analisi statica.
    """
    if confirmed:
        ev = [Evidence(source="fork_sim", ref="poc_confirmed", block=fork_block)]
        er.value_path.moves_value = Observation(value=True, confidence=Confidence.HIGH, evidence=ev)
        er.value_path.destination_controllable = Observation(
            value=True, confidence=Confidence.HIGH, evidence=ev)
        # single_tx: il PoC dimostra l'estrazione in un'unica esecuzione di test;
        # confidence MEDIUM perche' "una esecuzione" non garantisce "una sola tx".
        er.atomicity.single_tx = Observation(value=True, confidence=Confidence.MEDIUM, evidence=ev)
    return evaluate(er, primary_rule=primary_rule, tvl_usd=tvl_usd, cfg=cfg)

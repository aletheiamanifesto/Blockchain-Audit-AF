"""Scoring: funzione pura, testabile, spiegabile.

    score = clamp(pattern * value_amp * exploitability * freshness - penalties, 0, 100)

Principio: la PERICOLOSITA' e' intrinseca al codice (quanto e' attaccabile /
modificabile), e va colta PRIMA che entrino i soldi. Percio':
  - `pattern` (gravita' x confidenza delle regole) e `exploitability` sono il cuore;
  - il valore custodito (TVL) e' solo un AMPLIFICATORE (>= 1.0): arricchisce la
    priorita' se i soldi ci sono, ma non abbassa mai la pericolosita' se il
    contratto e' ancora vuoto. Un vault svuotato ma scippabile resta pericoloso.
  - le regole di "takeover" (chiunque diventa owner / il codice puo' essere
    sostituito) non scendono mai sotto DEEP, con o senza fondi.

Ogni fattore finisce in `components[]` cosi' il bot whitehat puo' loggare *perche*
ha deciso di agire. Uno score non spiegabile non e' affidabile in produzione.
"""

from __future__ import annotations

from dataclasses import dataclass

from scout.contract.schema import (
    Bucket,
    Score,
    ScoreComponent,
    Severity,
    Signal,
)

SEVERITY_POINTS: dict[Severity, float] = {
    Severity.INFO: 5.0,
    Severity.LOW: 15.0,
    Severity.MEDIUM: 35.0,
    Severity.HIGH: 60.0,
    Severity.CRITICAL: 85.0,
}

# amplificatore di valore: SOLO >= 1.0. Il TVL non sopprime mai la pericolosita'
# (un contratto vuoto ma attaccabile resta pericoloso); semmai la amplifica.
# soglie: (soglia_inferiore_usd, fattore)
TVL_STEPS: tuple[tuple[float, float], ...] = (
    (1_000.0, 1.00),
    (100_000.0, 1.10),
    (1_000_000.0, 1.25),
    (float("inf"), 1.45),
)

EXPLOITABILITY: dict[str, float] = {
    "permissionless": 1.00,
    "role_gated": 0.75,
    "offchain_dependent": 0.60,
}

BUCKETS: tuple[tuple[float, Bucket], ...] = (
    (30.0, Bucket.NOISE),
    (55.0, Bucket.WATCH),
    (75.0, Bucket.DEEP),
    (100.01, Bucket.ALERT),
)

# regole di "takeover": la pericolosita' e' intrinseca (chiunque prende il
# controllo, sostituisce il codice o conia token) => mai sotto DEEP, con o senza fondi.
ALWAYS_ALERT_RULES = {
    "R01_UNPROTECTED_INIT",
    "R06_UNPROTECTED_UPGRADE",
    "R07_HONEYPOT_TOKEN",
    "R10_UNPROTECTED_MINT",
}


@dataclass(frozen=True)
class ScoreInput:
    signals: list[Signal]
    tvl_usd: float
    tvl_known: bool = False
    """False = TVL non misurato: lo score usa un fattore neutro DICHIARATO (non 'TVL $0')."""
    tvl_confidence: str = "none"
    exploitability: str = "permissionless"
    age_seconds: float = 0.0
    family_seen_count: int = 0
    known_safe_implementation: bool = False
    value_profile_factor: float = 1.0
    """Amplificatore d'impatto dedotto dal CODICE (cosa il contratto sa fare col
    valore: token/custodia/defi). >= 1.0. Usato col massimo tra questo e il TVL."""
    value_profile_label: str = ""


def pattern_score(signals: list[Signal]) -> float:
    """max(s_i) + 25% degli altri: due vulnerabilita' medie non fanno una critica."""
    if not signals:
        return 0.0
    weighted = sorted(
        (SEVERITY_POINTS[s.severity] * s.confidence for s in signals), reverse=True
    )
    total = weighted[0] + 0.25 * sum(weighted[1:])
    return min(total, 100.0)


def tvl_factor(tvl_usd: float) -> float:
    for threshold, factor in TVL_STEPS:
        if tvl_usd < threshold:
            return factor
    return TVL_STEPS[-1][1]


def freshness_factor(age_seconds: float) -> float:
    if age_seconds < 3_600:
        return 1.00
    if age_seconds < 86_400:
        return 0.92
    if age_seconds < 7 * 86_400:
        return 0.85
    return 0.80


def penalties(inp: ScoreInput) -> tuple[float, list[str]]:
    total = 0.0
    notes: list[str] = []
    if inp.family_seen_count > 50:
        total += 10.0
        notes.append(f"famiglia vista {inp.family_seen_count}x")
    if inp.known_safe_implementation:
        total += 15.0
        notes.append("implementazione nota e verificata")
    # NB: NON si penalizza il TVL assente/ignoto: un contratto ancora vuoto non e'
    # meno pericoloso. Il valore conta solo come amplificatore (vedi tvl_factor).
    return min(total, 25.0), notes


def bucket_for(value: float, signals: list[Signal]) -> Bucket:
    # regole di takeover (chiunque prende il controllo / il codice e' sostituibile):
    # la pericolosita' e' intrinseca -> mai sotto DEEP, anche a fondi zero; ALERT se
    # il punteggio di vulnerabilita' e' alto. Non dipende dal TVL.
    # Un segnale di takeover DECLASSATO (es. R06/R01 in contesto UUPS, dove il guard
    # e' fattorizzato fuori dal range shallow) non impone il pavimento: e' un falso
    # positivo sistematico del fast-path, confermabile solo al deep stage. Scorre per
    # valore come gli altri. Un takeover NON declassato tiene il pavimento (>=DEEP).
    if any(
        s.rule_id in ALWAYS_ALERT_RULES and not (s.evidence or {}).get("declassed")
        for s in signals
    ):
        return Bucket.ALERT if value >= 50.0 else Bucket.DEEP
    for threshold, bucket in BUCKETS:
        if value < threshold:
            return bucket
    return Bucket.ALERT


def score_finding(inp: ScoreInput) -> Score:
    pat = pattern_score(inp.signals)
    tvl = tvl_factor(inp.tvl_usd)
    cap = max(1.0, inp.value_profile_factor)
    # impatto = il massimo tra valore REALE (TVL) e POTENZIALE (value_profile dal codice):
    # un vault vuoto ma fatto per custodire fondi amplifica gia' ora.
    amp = max(tvl, cap)
    if amp == cap and cap > tvl:
        amp_note = f"value_profile: {inp.value_profile_label or 'codice di valore'} (x{cap})"
    elif inp.tvl_known:
        amp_note = f"TVL ${inp.tvl_usd:,.0f} (x{tvl})"
    else:
        # TVL non misurato: fattore neutro esplicito, non "TVL $0" (che confonde
        # 'zero dollari' con 'non misurato').
        amp_note = f"TVL non misurato, fattore neutro (x{tvl})"
    expl = EXPLOITABILITY.get(inp.exploitability, 1.0)
    fresh = freshness_factor(inp.age_seconds)
    pen, pen_notes = penalties(inp)

    value = max(0.0, min(100.0, pat * amp * expl * fresh - pen))
    value = round(value, 2)

    components = [
        ScoreComponent(name="pattern", value=round(pat, 2), note="max + 25% secondari"),
        ScoreComponent(name="tvl_factor", value=amp, note=amp_note),
        ScoreComponent(name="exploitability_factor", value=expl, note=inp.exploitability),
        ScoreComponent(name="freshness_factor", value=fresh, note=f"{inp.age_seconds:.0f}s"),
        ScoreComponent(name="penalties", value=-pen, note="; ".join(pen_notes)),
    ]
    return Score(value=value, bucket=bucket_for(value, inp.signals), components=components)

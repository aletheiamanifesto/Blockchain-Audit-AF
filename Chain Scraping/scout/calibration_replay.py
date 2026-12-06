"""Replay di calibrazione: recall@T e FP/1000 su un corpus etichettato.

Ogni caso porta: bytecode, etichetta (`vuln`|`safe`), un overlay dei campi che
in produzione arrivano dalla simulazione su fork (single_tx,
destination_controllable, capital_source) e il TVL. Il replay fa girare il path
PURO (disasm -> regole -> value_profile -> populate -> evaluate), applica l'overlay
e misura quante condizioni reali superano la soglia.

Puro e deterministico: nessun I/O. Il corpus e' dato dal chiamante (test).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from scout.contract.effective_risk_config import CONFIG, EffectiveRiskConfig
from scout.contract.schema import Confidence, Observation, Tvl
from scout.fastpath.value_profile import detect_value_profile
from scout.fastpath.disasm import Disassembly
from scout.fastpath.effective_risk import evaluate, populate_static
from scout.fastpath.rules import RuleContext, run_rules


@dataclass
class Case:
    name: str
    label: str                       # "vuln" | "safe"
    code: str                        # 0x...
    tvl_usd: float = 0.0
    # overlay dai campi dinamici (fork): None = resta com'e' dopo populate
    single_tx: bool | None = None
    destination_controllable: bool | None = None
    moves_value: bool | None = None  # override (es. upgrade che poi drena)
    value_kind: str | None = None    # override (asset drenato noto dal fork)


@dataclass
class ReplayReport:
    threshold: float
    n_vuln: int
    n_safe: int
    tp: int                          # vuln con value >= soglia (e con finding)
    fp: int                          # safe con value >= soglia (e con finding)
    emitted_vuln: int                # vuln che producono un finding (>=1 segnale)
    emitted_safe: int
    detail: list[dict] = field(default_factory=list)

    @property
    def recall(self) -> float:
        return (self.tp / self.n_vuln) if self.n_vuln else 0.0

    @property
    def fp_per_1000(self) -> float:
        return (self.fp / self.n_safe * 1000.0) if self.n_safe else 0.0


_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _score_case(case: Case, cfg: EffectiveRiskConfig):
    disasm = Disassembly.build(bytes.fromhex(case.code[2:]))
    signals = run_rules(RuleContext(disasm=disasm))
    if not signals:
        return None  # nessun finding emesso: come in produzione
    primary = max(signals, key=lambda s: _RANK.get(s.severity.value, 0)).rule_id
    cap = detect_value_profile(disasm)
    tvl = Tvl(
        usd_estimate=case.tvl_usd,
        confidence=Confidence.HIGH if case.tvl_usd > 0 else Confidence.NONE,
        method="balance_snapshot" if case.tvl_usd > 0 else "none",
    )
    er = populate_static(signals=signals, disasm=disasm, value_profile=cap, tvl=tvl, block=1)
    # overlay dei campi dinamici (in produzione dal deep stage su fork)
    if case.single_tx is not None:
        er.atomicity.single_tx = Observation(value=case.single_tx, confidence=Confidence.MEDIUM)
    if case.destination_controllable is not None:
        er.value_path.destination_controllable = Observation(
            value=case.destination_controllable, confidence=Confidence.MEDIUM)
    if case.moves_value is not None:
        er.value_path.moves_value = Observation(value=case.moves_value, confidence=Confidence.MEDIUM)
    if case.value_kind is not None:
        er.value_path.value_kind = Observation(value=case.value_kind, confidence=Confidence.MEDIUM)
    return evaluate(er, primary_rule=primary, tvl_usd=case.tvl_usd, cfg=cfg)


def replay(cases: list[Case], threshold: float = 75.0,
           cfg: EffectiveRiskConfig = CONFIG) -> ReplayReport:
    rep = ReplayReport(threshold=threshold, n_vuln=0, n_safe=0, tp=0, fp=0,
                       emitted_vuln=0, emitted_safe=0)
    for case in cases:
        is_vuln = case.label == "vuln"
        if is_vuln:
            rep.n_vuln += 1
        else:
            rep.n_safe += 1
        er = _score_case(case, cfg)
        value = er.value if er else None
        emitted = er is not None
        detected = emitted and value is not None and value >= threshold
        if emitted:
            if is_vuln:
                rep.emitted_vuln += 1
            else:
                rep.emitted_safe += 1
        if detected:
            if is_vuln:
                rep.tp += 1
            else:
                rep.fp += 1
        rep.detail.append({
            "name": case.name, "label": case.label,
            "value": value, "bucket": er.bucket.value if er else None,
            "eligible": er.eligible if er else None, "detected": detected,
        })
    return rep

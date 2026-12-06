"""Migrazione e calibrazione di effective_risk.

- backfill_effective_risk: porta i finding gia' emessi allo schema nuovo con
  effective_risk a `null` (confidence none), SENZA toccare finding_id.
- Calibrazione: dai feedback (TP/FP) si ricalcola la confidence per regola
  (classe). La granularita' e' per-regola, non per-singolo-parametro: il
  feedback arriva per finding, non per campo (vedi NOTE in fondo).

Nessun server: lo store e' un JSONL append-only; la CLI lo usa (sottocomando
`feedback`). Qualunque trasporto puo' avvolgere queste funzioni pure.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from scout.contract.schema import Confidence, EffectiveRisk

# mappatura decisione -> contributo a precisione. rescued = vero positivo (ha
# portato a un intervento reale); false_positive/ignored = non-positivo. missed
# (falso negativo) e duplicate non entrano nella PRECISIONE (semmai nel recall).
_TP = {"rescued"}
_FP = {"false_positive", "ignored"}


def backfill_effective_risk(finding: dict) -> dict:
    """Aggiunge effective_risk=null a un finding vecchio, se assente. Idempotente.

    Non modifica finding_id ne' alcun altro campo. Ritorna lo stesso dict (mutato).
    """
    if finding.get("effective_risk") is None:
        finding["effective_risk"] = EffectiveRisk().model_dump()
    return finding


@dataclass(frozen=True)
class RulePrecision:
    rule_id: str
    tp: int
    fp: int

    @property
    def n(self) -> int:
        return self.tp + self.fp

    @property
    def precision(self) -> float | None:
        return (self.tp / self.n) if self.n else None  # None = nessun dato, mai 0 presunto


def confidence_from_precision(p: float | None, n: int, min_samples: int = 5) -> Confidence:
    """Precisione -> confidence a 4 livelli, con guardia sui campioni scarsi.

    Poco campione = poca confidenza: non si promuove a high con 2 feedback.
    """
    if p is None or n == 0:
        return Confidence.NONE
    if n < min_samples:
        return Confidence.LOW if p >= 0.5 else Confidence.NONE
    if p >= 0.80:
        return Confidence.HIGH
    if p >= 0.60:
        return Confidence.MEDIUM
    if p >= 0.40:
        return Confidence.LOW
    return Confidence.NONE


def precision_by_rule(records: list[dict]) -> dict[str, RulePrecision]:
    """records: [{rule_id, decision, ...}] -> precisione per regola."""
    agg: dict[str, list[int]] = {}
    for r in records:
        rule = r.get("rule_id")
        dec = r.get("decision")
        if not rule or dec not in _TP and dec not in _FP:
            continue
        tp, fp = agg.setdefault(rule, [0, 0])
        if dec in _TP:
            agg[rule][0] = tp + 1
        else:
            agg[rule][1] = fp + 1
    return {rule: RulePrecision(rule, tp, fp) for rule, (tp, fp) in agg.items()}


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def primary_rule_from_signals(signals: list[dict]) -> str | None:
    """Regola primaria di un finding = quella a severita' massima (come il pipeline).
    Serve a risolvere il rule_id del feedback, che arriva per finding, non per regola."""
    if not signals:
        return None
    return max(signals, key=lambda s: _SEV_RANK.get(s.get("severity", "info"), 0)).get("rule_id")


def calibration_report(records: list[dict], min_samples: int = 5) -> dict:
    """Report di calibrazione da esiti REALI. `records`: [{rule_id, decision, ...}].

    Per ogni regola: tp, fp, n (sample_size), precision, confidence, insufficient
    (n < min_samples -> la confidence NON viene promossa e lo si dichiara, invece di
    inventare un valore). Include il totale dei campioni e un flag globale insufficient.
    """
    prec = precision_by_rule(records)
    rules: dict[str, dict] = {}
    for rule, rp in sorted(prec.items()):
        conf = confidence_from_precision(rp.precision, rp.n, min_samples)
        rules[rule] = {
            "tp": rp.tp, "fp": rp.fp, "sample_size": rp.n,
            "precision": rp.precision, "confidence": conf.value,
            "insufficient": rp.n < min_samples,
        }
    total = sum(rp.n for rp in prec.values())
    return {
        "min_samples": min_samples,
        "total_samples": total,
        "insufficient": total < min_samples,
        "rules": rules,
    }


class FeedbackStore:
    """JSONL append-only di record {finding_id, rule_id, decision, outcome, notes}."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def record(self, finding_id: str, rule_id: str, decision: str,
               outcome: str | None = None, notes: str | None = None) -> dict:
        rec = {"finding_id": finding_id, "rule_id": rule_id, "decision": decision,
               "outcome": outcome, "notes": notes}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return rec

    def load(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text().splitlines() if line.strip()]

    def precision(self) -> dict[str, RulePrecision]:
        return precision_by_rule(self.load())

    def confidence(self, min_samples: int = 5) -> dict[str, Confidence]:
        return {
            rule: confidence_from_precision(rp.precision, rp.n, min_samples)
            for rule, rp in self.precision().items()
        }

# NOTE: la specifica chiede "confidence di ogni parametro". Il feedback arriva
# per-finding (una decisione per finding), non per-campo: senza etichette per
# singolo parametro la precisione reale e' per-regola (la classe del finding).
# Questo e' il massimo onesto con i dati disponibili; se in futuro il feedback
# etichettera' i singoli parametri, precision_by_rule si estende a precision_by_field.

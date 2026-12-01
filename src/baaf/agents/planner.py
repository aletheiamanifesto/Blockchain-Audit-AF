"""Planner / Orchestrator agent.

Genera un PIANO di audit adattivo a partire dai segnali statici e dalla knowledge
base: quali classi di vulnerabilità approfondire, in che ordine (per severità) e se
servono verifiche dinamiche (PoC). È deterministico e testabile — è la spina
dorsale su cui si innesta il ragionamento LLM, non un suo sostituto.

Mappa i detector (pattern regex `pattern:<slug>` e detector Slither) alle voci del
catalogo, così lo stadio di triage/PoC parte mirato invece che "alla cieca".
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..knowledge import VulnEntry, catalog
from ..models import StaticHint

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class AuditTask:
    slug: str
    title: str
    vuln_class: str          # static | dynamic | blockchain
    severity: str
    needs_dynamic: bool      # true per dynamic/blockchain: richiede un PoC/esecuzione
    triggered_by: list[str] = field(default_factory=list)  # detector che l'hanno innescata


@dataclass
class AuditPlan:
    tasks: list[AuditTask]
    rationale: str

    @property
    def dynamic_first(self) -> list[AuditTask]:
        """Task che meritano una campagna PoC, più gravi prima."""
        return [t for t in self.tasks if t.needs_dynamic]


def _index_by_detector() -> dict[str, VulnEntry]:
    """Mappa detector-slug -> voce di catalogo (sia pattern sia Slither)."""
    idx: dict[str, VulnEntry] = {}
    for e in catalog():
        idx[e.slug] = e                       # pattern:<slug>
        for det in e.slither_detectors:
            idx.setdefault(det, e)            # detector Slither
    return idx


def plan_audit(hints: list[StaticHint], max_tasks: int = 10) -> AuditPlan:
    """Dai segnali statici produce un piano ordinato per severità, deduplicato."""
    idx = _index_by_detector()
    tasks: dict[str, AuditTask] = {}

    for h in hints:
        det = h.detector.replace("pattern:", "")
        entry = idx.get(det) or idx.get(h.detector)
        if entry is None:
            continue
        if entry.slug not in tasks:
            tasks[entry.slug] = AuditTask(
                slug=entry.slug,
                title=entry.title,
                vuln_class=entry.vuln_class,
                severity=entry.severity,
                needs_dynamic=entry.vuln_class in ("dynamic", "blockchain"),
                triggered_by=[],
            )
        if h.detector not in tasks[entry.slug].triggered_by:
            tasks[entry.slug].triggered_by.append(h.detector)

    ordered = sorted(
        tasks.values(),
        key=lambda t: (_SEV_RANK.get(t.severity, 9), t.vuln_class != "dynamic"),
    )[:max_tasks]

    n_dyn = sum(t.needs_dynamic for t in ordered)
    rationale = (
        f"{len(ordered)} classi da approfondire dai segnali statici "
        f"({n_dyn} con verifica dinamica/PoC, {len(ordered) - n_dyn} solo statiche). "
        "Ordine per severità decrescente; le dinamiche a parità di gravità hanno priorità "
        "perché confermabili con un PoC eseguibile."
    )
    return AuditPlan(tasks=ordered, rationale=rationale)

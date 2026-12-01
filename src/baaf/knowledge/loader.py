"""Carica il catalogo JSON e lo espone come oggetti tipizzati."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

_CATALOG_PATH = Path(__file__).with_name("catalog.json")

VALID_CLASSES = {"static", "dynamic", "blockchain"}


@dataclass
class VulnEntry:
    slug: str
    title: str
    vuln_class: str
    severity: str
    swc: str | None = None
    static_signals: list[str] = field(default_factory=list)
    slither_detectors: list[str] = field(default_factory=list)
    dynamic_check: str | None = None
    poc_strategy: str | None = None
    remediation: str = ""
    example: str | None = None


@lru_cache(maxsize=1)
def catalog() -> list[VulnEntry]:
    data = json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))
    out: list[VulnEntry] = []
    for e in data["entries"]:
        out.append(
            VulnEntry(
                slug=e["slug"],
                title=e["title"],
                vuln_class=e.get("class", "static"),
                severity=e.get("severity", "info"),
                swc=e.get("swc"),
                static_signals=e.get("static_signals", []),
                slither_detectors=e.get("slither_detectors", []),
                dynamic_check=e.get("dynamic_check"),
                poc_strategy=e.get("poc_strategy"),
                remediation=e.get("remediation", ""),
                example=e.get("example"),
            )
        )
    return out


def entries_by_class(vuln_class: str) -> list[VulnEntry]:
    return [e for e in catalog() if e.vuln_class == vuln_class]


def prompt_catalog(classes: set[str] | None = None, max_entries: int | None = None) -> str:
    """Rende il catalogo in forma compatta per il prompt dell'agente di triage."""
    rows = catalog()
    if classes:
        rows = [e for e in rows if e.vuln_class in classes]
    if max_entries:
        rows = rows[:max_entries]
    lines = []
    for e in rows:
        signals = "; ".join(e.static_signals[:2])
        lines.append(f"- {e.slug} [{e.vuln_class}/{e.severity}] {e.title} :: segnali: {signals}")
    return "\n".join(lines)

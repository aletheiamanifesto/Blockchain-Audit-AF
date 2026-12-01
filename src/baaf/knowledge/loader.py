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


# Cataloghi per famiglia di motore (oltre a quello EVM di default).
_FAMILY_FILES = {
    "evm": "catalog.json",
    "svm": "solana.json",
    "move": "move.json",
    "wasm": "near_wasm.json",
    "tvm": "tron.json",
}


def _parse(data: dict) -> list[VulnEntry]:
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


@lru_cache(maxsize=8)
def _load(filename: str) -> tuple[VulnEntry, ...]:
    data = json.loads(Path(__file__).with_name(filename).read_text(encoding="utf-8"))
    return tuple(_parse(data))


def catalog() -> list[VulnEntry]:
    """Catalogo EVM (default)."""
    return list(_load("catalog.json"))


def family_catalog(family: str) -> list[VulnEntry]:
    """Catalogo per famiglia di motore: evm | svm | move | wasm | tvm."""
    fname = _FAMILY_FILES.get(family.lower())
    if not fname:
        raise ValueError(f"famiglia senza catalogo: {family}")
    return list(_load(fname))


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

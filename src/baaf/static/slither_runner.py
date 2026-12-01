"""Esegue Slither su un file/cartella e normalizza l'output in StaticHint."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from ..models import ContractSource, Severity, StaticHint

# mappatura impatto Slither -> nostra severità
_IMPACT_TO_SEVERITY = {
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
    "Informational": Severity.INFO,
    "Optimization": Severity.INFO,
}


def slither_available() -> bool:
    return shutil.which("slither") is not None


def run_slither(source: ContractSource) -> list[StaticHint]:
    """Scrive i file su disco temporaneo ed esegue `slither . --json -`."""
    if not slither_available():
        print("[static] slither non installato; salto il pre-filtro. "
              "Installa con: pip install slither-analyzer")
        return []

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for rel, content in source.files.items():
            fp = root / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8")

        try:
            proc = subprocess.run(
                ["slither", ".", "--json", "-"],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=300,
            )
        except subprocess.TimeoutExpired:
            print("[static] slither timeout")
            return []

        return _parse(proc.stdout)


def _parse(stdout: str) -> list[StaticHint]:
    try:
        data = json.loads(stdout or "{}")
    except json.JSONDecodeError:
        return []
    if not data.get("success"):
        return []

    hints: list[StaticHint] = []
    for det in data.get("results", {}).get("detectors", []):
        impact = det.get("impact", "Informational")
        location = ""
        elements = det.get("elements", [])
        if elements:
            sm = elements[0].get("source_mapping", {})
            fn = sm.get("filename_relative", "")
            lines = sm.get("lines", [])
            if fn and lines:
                location = f"{fn}:{lines[0]}"
        hints.append(
            StaticHint(
                detector=det.get("check", "unknown"),
                severity=_IMPACT_TO_SEVERITY.get(impact, Severity.INFO),
                description=det.get("description", "").strip(),
                location=location,
            )
        )
    return hints

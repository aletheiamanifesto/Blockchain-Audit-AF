"""Golden di regressione (regola 2 / DoD 3): il report sul corpus noto deve restare
byte-identico a `fixtures/report_baseline.json`, a parte i campi d'envelope volatili.

Da F1 in poi i campi NUOVI sono ammessi; questo test confronta solo i campi gia'
presenti nel golden, cosi' rompe se un campo esistente cambia valore/tipo/nome (il
rischio della regola 2) ma non osta all'aggiunta additiva. Se il golden va aggiornato
di proposito, rigeneralo con `python -m scripts.gen_baseline` e rivedi il diff.
"""

from __future__ import annotations

import json
from typing import Any

from tests.baseline import BASELINE_PATH, build_report


def _project(new: Any, golden: Any) -> Any:
    """Tiene di `new` solo le chiavi presenti nel `golden` (ignora i campi nuovi)."""
    if isinstance(golden, dict) and isinstance(new, dict):
        return {k: _project(new.get(k), g) for k, g in golden.items()}
    if isinstance(golden, list) and isinstance(new, list):
        return [_project(n, g) for n, g in zip(new, golden)]
    return new


def test_report_matches_baseline_on_existing_fields():
    golden = json.loads(BASELINE_PATH.read_text())
    current = build_report()
    assert len(current) == len(golden), "numero di finding cambiato rispetto al golden"
    projected = _project(current, golden)
    assert projected == golden, (
        "un campo ESISTENTE del report e' cambiato (regola 2 violata). "
        "Se e' voluto, rigenera il golden e rivedi il diff."
    )


def test_baseline_is_deterministic():
    from tests.baseline import canonical
    assert canonical(build_report()) == canonical(build_report())

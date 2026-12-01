"""Controlli oggettivi su un PoC: non basta che il test passi.

Un PoC "passato" vale come finding solo se:
  1. contiene un'asserzione di profitto reale (non un placeholder);
  2. non usa cheatcode che falsificano il risultato.

Questi controlli sono euristici (basati su testo) e vanno rafforzati: sono il
punto in cui un auditor automatico ingenuo si inganna da solo.
"""
from __future__ import annotations

import re

from ..models import Finding, PoCResult

# Asserzioni che indicano profitto/variazione di stato significativa.
_PROFIT_PATTERNS = [
    r"assertGt\s*\(",
    r"assertGe\s*\(",
    r"assertLt\s*\(",      # es. saldo vittima diminuito
    r"assertEq\s*\([^,]*balance[^,]*,\s*0",  # vittima azzerata
]

# Placeholder che NON provano nulla.
_TRIVIAL_PATTERNS = [
    r"assertTrue\s*\(\s*true\s*\)",
    r"assertEq\s*\(\s*1\s*,\s*1\s*\)",
]

# Cheatcode che possono falsificare la dimostrazione.
_FORBIDDEN_CHEATS = [
    r"vm\.store\s*\(",      # scrive storage arbitrario del target
    r"vm\.etch\s*\(",       # sostituisce il bytecode
    r"vm\.mockCall\s*\(",   # finge risposte esterne
]


def _any(patterns: list[str], code: str) -> bool:
    return any(re.search(p, code) for p in patterns)


def verify(poc: PoCResult) -> Finding | None:
    """Ritorna un Finding se il PoC supera i controlli, altrimenti None."""
    if not poc.confirmed:
        return None

    code = poc.poc_code

    if _any(_TRIVIAL_PATTERNS, code):
        poc.confirmed = False
        poc.reject_reason = "asserzione banale (placeholder): non prova nulla"
        return None

    if not _any(_PROFIT_PATTERNS, code):
        poc.confirmed = False
        poc.reject_reason = "manca un'asserzione di profitto/impatto reale"
        return None

    if _any(_FORBIDDEN_CHEATS, code):
        poc.confirmed = False
        poc.reject_reason = "usa cheatcode che falsificano il risultato (vm.store/etch/mockCall)"
        return None

    return Finding(
        hypothesis=poc.hypothesis,
        poc_code=poc.poc_code,
        forge_output=poc.forge_output,
    )

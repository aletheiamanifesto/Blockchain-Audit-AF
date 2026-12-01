"""Test della knowledge base e dei detector a pattern."""
from pathlib import Path

from baaf.collector import load_local
from baaf.knowledge import catalog, entries_by_class, prompt_catalog
from baaf.static import run_patterns

EX = Path(__file__).parent.parent / "examples" / "vulnerable"


def test_catalog_loads_and_is_valid():
    rows = catalog()
    assert len(rows) >= 40
    valid_classes = {"static", "dynamic", "blockchain"}
    valid_sev = {"critical", "high", "medium", "low", "info"}
    slugs = set()
    for e in rows:
        assert e.vuln_class in valid_classes, e.slug
        assert e.severity in valid_sev, e.slug
        assert e.slug not in slugs, f"slug duplicato: {e.slug}"
        slugs.add(e.slug)


def test_catalog_covers_all_classes():
    for cls in ("static", "dynamic", "blockchain"):
        assert entries_by_class(cls), f"nessuna voce per {cls}"


def test_prompt_catalog_renders():
    text = prompt_catalog()
    assert "reentrancy" in text
    assert "[dynamic/critical]" in text or "[static/critical]" in text


def test_patterns_detect_reentrancy():
    hints = run_patterns(load_local(EX / "Bank.sol"))
    assert any("reentrancy" in h.detector for h in hints)


def test_patterns_detect_unprotected_initializer():
    hints = run_patterns(load_local(EX / "UnprotectedVault.sol"))
    assert any("unprotected-initializer" in h.detector for h in hints)


def test_patterns_detect_oracle():
    hints = run_patterns(load_local(EX / "SpotOracleLending.sol"))
    assert any("oracle-spot-manipulation" in h.detector for h in hints)

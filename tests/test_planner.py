"""Test del Planner agent."""
from pathlib import Path

from baaf.agents import plan_audit
from baaf.collector import load_local
from baaf.static import run_patterns

EX = Path(__file__).parent.parent / "examples" / "vulnerable"


def test_plan_from_reentrancy():
    hints = run_patterns(load_local(EX / "Bank.sol"))
    plan = plan_audit(hints)
    slugs = {t.slug for t in plan.tasks}
    assert "reentrancy" in slugs
    # reentrancy è dynamic -> deve essere marcata come PoC
    reentrancy = next(t for t in plan.tasks if t.slug == "reentrancy")
    assert reentrancy.needs_dynamic is True


def test_plan_ordered_by_severity():
    hints = run_patterns(load_local(EX / "SignatureClaim.sol"))
    plan = plan_audit(hints)
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sevs = [rank[t.severity] for t in plan.tasks]
    assert sevs == sorted(sevs), "le task non sono ordinate per severità"


def test_plan_deduplicates():
    hints = run_patterns(load_local(EX / "UnprotectedVault.sol"))
    plan = plan_audit(hints)
    slugs = [t.slug for t in plan.tasks]
    assert len(slugs) == len(set(slugs))


def test_plan_empty_when_no_hints():
    plan = plan_audit([])
    assert plan.tasks == []

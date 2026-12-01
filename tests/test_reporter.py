"""Test del Report Generator (deterministico)."""
from baaf.agents import FuzzResult
from baaf.models import ContractSource, Finding, Hypothesis, Severity
from baaf.pipeline import AuditReport
from baaf.reporter import build_json, build_markdown


def _report() -> AuditReport:
    src = ContractSource(name="Demo", address="0xabc", chain="mainnet",
                         files={"Demo.sol": "contract Demo {}"})
    hyp = Hypothesis(vuln_type="reentrancy", severity=Severity.CRITICAL,
                     function="withdraw", rationale="call prima dell'update")
    finding = Finding(hypothesis=hyp, poc_code="assertGt(a,b);", forge_output="[PASS] test_exploit()")
    fuzz = FuzzResult(passed=False, invariant="invariant_supplyIntegrity",
                      reason="100 != 0", sequence=["claimAirdrop() args=[0]"], runs=1)
    return AuditReport(source=src, hypotheses=[hyp], findings=[finding], fuzz_results=[fuzz])


def test_markdown_has_sections():
    md = build_markdown(_report())
    assert "# Report di audit" in md
    assert "Finding confermati" in md
    assert "reentrancy" in md
    assert "Fuzzing" in md
    assert "invariant_supplyIntegrity" in md


def test_json_summary():
    data = build_json(_report())
    assert data["summary"]["confirmed_findings"] == 1
    assert data["summary"]["invariants_violated"] == 1
    assert data["fuzzing"][0]["violated"] is True


def test_markdown_handles_empty():
    src = ContractSource(name="Empty", files={"E.sol": "contract E {}"})
    md = build_markdown(AuditReport(source=src))
    assert "Nessun finding confermato" in md

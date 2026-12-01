"""Test del parser del controesempio del fuzzer (deterministico, no Foundry)."""
from baaf.agents import INVARIANT_TEMPLATES, parse_counterexample

# Output reale di `forge test` sull'invariante di BrokenToken.
_FAIL_OUTPUT = """
Ran 1 test for examples/invariant/BrokenToken.invariant.t.sol:BrokenTokenInvariant
[FAIL: supply non conservato: 100 != 0]
\t[Sequence] (original: 1, shrunk: 1)
\t\tsender=0x156d addr=[examples/invariant/BrokenToken.invariant.t.sol:Handler]0x2e23 calldata=claimAirdrop(uint256) args=[0]
 invariant_supplyIntegrity() (runs: 0, calls: 0, reverts: 0)
Suite result: FAILED. 0 passed; 1 failed; 0 skipped
"""

_OK_OUTPUT = """
Ran 1 test suite: 1 tests passed, 0 failed, 0 skipped
Suite result: ok. 1 passed; 0 failed; 0 skipped
"""


def test_parse_detects_failure():
    r = parse_counterexample(_FAIL_OUTPUT)
    assert r.passed is False
    assert r.is_counterexample is True
    assert r.invariant == "invariant_supplyIntegrity"
    assert "100 != 0" in r.reason
    assert any("claimAirdrop" in c for c in r.sequence)


def test_parse_detects_pass():
    r = parse_counterexample(_OK_OUTPUT)
    assert r.passed is True
    assert r.is_counterexample is False


def test_templates_available():
    assert "supply_integrity" in INVARIANT_TEMPLATES
    assert "eth_solvency" in INVARIANT_TEMPLATES
    assert len(INVARIANT_TEMPLATES) >= 5

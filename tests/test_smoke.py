"""Smoke test dei moduli deterministici (non richiedono API key né forge)."""
from pathlib import Path

from baaf.collector import load_local
from baaf.models import Hypothesis, PoCResult, Severity
from baaf.verifier import verify

EX = Path(__file__).parent.parent / "examples" / "vulnerable" / "Bank.sol"


def test_load_local():
    src = load_local(EX)
    assert "withdraw" in src.merged()
    assert src.name == "Bank"


def _poc(code: str, confirmed: bool = True) -> PoCResult:
    hyp = Hypothesis(vuln_type="reentrancy", severity=Severity.CRITICAL)
    return PoCResult(hypothesis=hyp, confirmed=confirmed, attempts=1, poc_code=code)


def test_verifier_accepts_real_profit():
    code = "function test_exploit() public { assertGt(attacker.balance, before); }"
    assert verify(_poc(code)) is not None


def test_verifier_rejects_trivial_assertion():
    code = "function test_exploit() public { assertTrue(true); }"
    assert verify(_poc(code)) is None


def test_verifier_rejects_cheated_storage():
    code = "function test_exploit() public { vm.store(t, 0, x); assertGt(a, b); }"
    assert verify(_poc(code)) is None


def test_verifier_rejects_unconfirmed():
    assert verify(_poc("assertGt(a,b);", confirmed=False)) is None

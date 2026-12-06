"""Test della value-profile (potenziale d'impatto dedotto dal bytecode)."""

from __future__ import annotations

from scout.fastpath.value_profile import detect_value_profile
from scout.fastpath.disasm import Disassembly
from scout.fastpath.score import ScoreInput, score_finding
from scout.contract.schema import Severity, Signal


def _disasm(*selectors: int) -> Disassembly:
    # detect_value_profile legge solo .functions: costruiamo un disasm minimale.
    return Disassembly(code=b"", functions={s: (0, 0) for s in selectors})


def test_value_profile_none():
    cap = detect_value_profile(_disasm(0x12345678))  # selettore qualsiasi, non di valore
    assert cap.factor == 1.0
    assert cap.labels == ()


def test_value_profile_token():
    cap = detect_value_profile(_disasm(0xA9059CBB, 0x70A08231, 0x18160DDD))  # transfer+balanceOf+totalSupply
    assert "token" in cap.labels
    assert cap.factor >= 1.15


def test_value_profile_defi_is_highest():
    cap = detect_value_profile(_disasm(0x022C0D9F, 0xA9059CBB, 0x70A08231))  # swap + ERC20
    assert "defi" in cap.labels
    assert cap.factor == 1.40


def test_value_profile_amplifies_score_at_zero_tvl():
    sig = [Signal(rule_id="R03_DELEGATECALL", severity=Severity.MEDIUM, confidence=0.5, title="t")]
    base = score_finding(ScoreInput(signals=sig, tvl_usd=0, value_profile_factor=1.0))
    rich = score_finding(ScoreInput(signals=sig, tvl_usd=0, value_profile_factor=1.40,
                                    value_profile_label="defi"))
    # a parità di tutto, un contratto "di valore" (dal codice) pesa di più, anche a TVL 0
    assert rich.value > base.value
    amp = next(c for c in rich.components if c.name == "tvl_factor")
    assert "value_profile" in amp.note

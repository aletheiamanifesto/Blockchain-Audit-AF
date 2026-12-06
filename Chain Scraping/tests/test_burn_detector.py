"""R12 — burn senza access control (distruzione arbitraria / desync pool)."""

from __future__ import annotations

from scout.fastpath.disasm import Disassembly, Op
from scout.fastpath.rules import CALLER, SSTORE, RuleContext, r12_unprotected_burn


def _d(functions, ops):
    d = Disassembly(code=b"\x00" * 64)
    d.ops = ops
    d.functions = functions
    return d


def test_r12_fires_on_unprotected_burn():
    # burn(uint256)=0x42966C68 scrive storage senza leggere CALLER
    ops = [Op(5, SSTORE, b"")]
    s = r12_unprotected_burn(RuleContext(disasm=_d({0x42966C68: (0, 20)}, ops)))
    assert s and s.rule_id == "R12_UNPROTECTED_BURN"
    assert s.severity.value == "high"


def test_r12_silent_when_caller_checked():
    ops = [Op(4, CALLER, b""), Op(6, SSTORE, b"")]
    assert r12_unprotected_burn(RuleContext(disasm=_d({0x42966C68: (0, 20)}, ops))) is None


def test_r12_silent_without_storage_write():
    ops = [Op(5, 0x50, b"")]  # POP, nessuna SSTORE
    assert r12_unprotected_burn(RuleContext(disasm=_d({0x79CC6790: (0, 20)}, ops))) is None


def test_r12_silent_on_non_burn():
    ops = [Op(5, SSTORE, b"")]
    assert r12_unprotected_burn(RuleContext(disasm=_d({0xA9059CBB: (0, 20)}, ops))) is None

"""R14 — callback al destinatario in conio/claim senza reentrancy guard (double-mint)."""

from __future__ import annotations

from scout.fastpath.disasm import Disassembly, Op, PUSH4
from scout.fastpath.rules import CALL, SSTORE, RuleContext, r14_callback_reentrancy_mint

ON721 = b"\x15\x0b\x7a\x02"  # onERC721Received
SAFEMINT = 0x40D097C3         # safeMint(address)


def _d(functions, ops, code=b"\x00" * 64):
    d = Disassembly(code=code)
    d.ops = ops
    d.functions = functions
    return d


def test_r14_fires_with_cei_violation():
    # safeMint chiama onERC721Received (callback) e poi fa SSTORE: CEI violato, nessun guard
    ops = [Op(5, PUSH4, ON721), Op(10, CALL, b""), Op(20, SSTORE, b"")]
    s = r14_callback_reentrancy_mint(RuleContext(disasm=_d({SAFEMINT: (0, 30)}, ops)))
    assert s and s.rule_id == "R14_CALLBACK_REENTRANCY_MINT"
    assert s.evidence["cei_violation"] is True
    assert s.confidence == 0.55


def test_r14_fires_without_cei_lower_confidence():
    # callback presente ma nessuna SSTORE dopo la CALL: scatta comunque, confidence piu' bassa
    ops = [Op(5, PUSH4, ON721)]
    s = r14_callback_reentrancy_mint(RuleContext(disasm=_d({SAFEMINT: (0, 30)}, ops)))
    assert s and s.evidence["cei_violation"] is False
    assert s.confidence == 0.45


def test_r14_silent_without_callback():
    ops = [Op(10, CALL, b""), Op(20, SSTORE, b"")]
    assert r14_callback_reentrancy_mint(RuleContext(disasm=_d({SAFEMINT: (0, 30)}, ops))) is None


def test_r14_silent_without_mint_function():
    ops = [Op(5, PUSH4, ON721)]
    assert r14_callback_reentrancy_mint(RuleContext(disasm=_d({0xA9059CBB: (0, 30)}, ops))) is None


def test_r14_silent_with_reentrancy_guard():
    # la stringa OZ v4 nel codice indica un guard presente -> niente finding
    code = b"\x00" * 8 + b"ReentrancyGuard: reentrant call" + b"\x00" * 8
    ops = [Op(5, PUSH4, ON721), Op(10, CALL, b""), Op(20, SSTORE, b"")]
    assert r14_callback_reentrancy_mint(RuleContext(disasm=_d({SAFEMINT: (0, 30)}, ops, code=code))) is None

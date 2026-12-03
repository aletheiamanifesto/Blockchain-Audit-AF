"""R13 — prezzo da fonte spot on-chain senza TWAP/feed (manipolabile via flash-loan)."""

from __future__ import annotations

from scout.fastpath.disasm import Disassembly, Op, PUSH4
from scout.fastpath.rules import RuleContext, r13_spot_price_oracle

GETRESERVES = b"\x09\x02\xf1\xac"   # getReserves()
OBSERVE = b"\x88\x3b\xdb\xfd"        # observe(uint32[]) -> TWAP UniV3
LATEST_ROUND = b"\xfe\xaf\x96\x8c"   # latestRoundData() -> Chainlink feed


def _d(functions, ops):
    d = Disassembly(code=b"\x00" * 64)
    d.ops = ops
    d.functions = functions
    return d


def test_r13_fires_on_spot_without_mitigation():
    # chiama getReserves() all'esterno (PUSH4, non e' una sua funzione), niente TWAP/feed
    ops = [Op(10, PUSH4, GETRESERVES)]
    s = r13_spot_price_oracle(RuleContext(disasm=_d({}, ops)))
    assert s and s.rule_id == "R13_SPOT_PRICE_ORACLE"
    assert "getReserves()" in s.evidence["spot_sources"]


def test_r13_silent_when_contract_is_the_pair():
    # getReserves e' una SUA funzione: e' la fonte, non un consumer
    ops = [Op(10, PUSH4, GETRESERVES)]
    assert r13_spot_price_oracle(RuleContext(disasm=_d({0x0902F1AC: (0, 10)}, ops))) is None


def test_r13_silent_with_twap():
    ops = [Op(10, PUSH4, GETRESERVES), Op(20, PUSH4, OBSERVE)]
    assert r13_spot_price_oracle(RuleContext(disasm=_d({}, ops))) is None


def test_r13_silent_with_feed():
    ops = [Op(10, PUSH4, GETRESERVES), Op(20, PUSH4, LATEST_ROUND)]
    assert r13_spot_price_oracle(RuleContext(disasm=_d({}, ops))) is None


def test_r13_silent_without_spot_source():
    ops = [Op(10, PUSH4, b"\xaa\xbb\xcc\xdd")]
    assert r13_spot_price_oracle(RuleContext(disasm=_d({}, ops))) is None

"""Ispezione mirata (scout.enrich.target): decoder, slot proxy, view, inspect.

Niente rete: un RPC finto risponde a eth_getCode/eth_getStorageAt/eth_call in modo
deterministico. Verifica la lettura degli slot EIP-1967/beacon/1822, la decodifica
delle view (string/address/uint/bool) con revert ignorati, e il record finding-shaped
con deep.abi_recovery che RIUSA recover_abi del deep stage.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from scout.enrich.abi import evmole_available
from scout.enrich.target import (
    EIP1967_IMPL,
    _addr_from_word,
    _decode_abi_string,
    _decode_view,
    inspect_on_chain,
    read_proxy,
    read_views,
)

FIX = Path(__file__).parent / "fixtures"
USDC = (FIX / "corpus_real" / "neg_usdc_impl.hex").read_text().strip()

IMPL = "0xc3a7066bb38689be976321914a303ceefcccfb22"
_IMPL_WORD = "0x" + "00" * 12 + IMPL[2:]          # indirizzo nei 20 byte bassi di uno slot


def _enc_string(s: str) -> str:
    raw = s.encode()
    body = (32).to_bytes(32, "big")                                   # offset
    body += len(raw).to_bytes(32, "big")                              # length
    body += raw + b"\x00" * ((32 - len(raw) % 32) % 32)               # padded bytes
    return "0x" + body.hex()


class _Cfg:
    def __init__(self, cid, name):
        self.id = cid
        self.name = name


class _FakeChain:
    def __init__(self, *, code="0x", slots=None, views=None, cid=8453, name="base"):
        self.cfg = _Cfg(cid, name)
        self._code = code
        self._slots = slots or ["0x" + "00" * 32] * 3
        self._views = views or ["0x"] * 5

    @property
    def rpc(self):
        return self

    async def call(self, method, params=None):
        if method == "eth_getCode":
            return self._code
        if method == "eth_call":
            return "0x"
        return None

    async def batch(self, calls):
        if calls and calls[0][0] == "eth_getStorageAt":
            return list(self._slots)
        return list(self._views)

    async def aclose(self):
        pass


# --- decoder ---------------------------------------------------------------- #
def test_addr_from_word():
    assert _addr_from_word("0x" + "00" * 32) is None
    assert _addr_from_word(_IMPL_WORD) == IMPL
    assert _addr_from_word(None) is None


def test_decode_views():
    assert _decode_abi_string(_enc_string("Courtyard")) == "Courtyard"
    assert _decode_view("string", _enc_string("AERO-CL")) == "AERO-CL"
    assert _decode_view("uint", "0x" + (474005).to_bytes(32, "big").hex()) == 474005
    assert _decode_view("address", _IMPL_WORD) == IMPL
    assert _decode_view("bool", "0x" + "00" * 32) is False
    assert _decode_view("bool", "0x" + "00" * 31 + "01") is True
    assert _decode_view("string", None) is None               # revert -> None


# --- read_proxy ------------------------------------------------------------- #
def test_read_proxy_eip1967():
    slots = [_IMPL_WORD, "0x" + "00" * 32, "0x" + "00" * 32]
    chain = _FakeChain(slots=slots)
    px = asyncio.run(read_proxy(chain, "0x" + "ab" * 20, "latest"))
    assert px["type"] == "eip1967"
    assert px["implementation"] == IMPL


def test_read_proxy_none_when_no_slots():
    chain = _FakeChain()
    px = asyncio.run(read_proxy(chain, "0x" + "ab" * 20, "latest"))
    assert px["type"] is None
    assert px["implementation"] is None


# --- read_views: revert ignorati ------------------------------------------- #
def test_read_views_ignores_reverts():
    views = [_enc_string("Courtyard"), "0x", "0x", "0x", "0x"]  # solo name() risponde
    chain = _FakeChain(views=views)
    out = asyncio.run(read_views(chain, "0x" + "ab" * 20, "latest"))
    assert out == {"name": "Courtyard"}                         # gli altri (revert) assenti


# --- inspect_on_chain ------------------------------------------------------- #
def test_inspect_no_code():
    chain = _FakeChain(code="0x")
    rec = asyncio.run(inspect_on_chain(chain, "0x" + "ab" * 20))
    assert rec["has_code"] is False
    assert rec["size_bytes"] == 0


@pytest.mark.skipif(not evmole_available(), reason="evmole non installato")
def test_inspect_with_code_reuses_recover_abi():
    views = [_enc_string("USD Coin"), _enc_string("USDC"),
             "0x" + (1).to_bytes(32, "big").hex(), "0x", "0x"]
    chain = _FakeChain(code=USDC, views=views)
    rec = asyncio.run(inspect_on_chain(chain, "0x" + "ab" * 20))
    assert rec["has_code"] is True
    tf = rec["deep"]["tool_findings"][0]
    assert tf["kind"] == "abi_recovery"
    assert tf["status"] == "ok"
    assert tf["functions"] > 0
    assert isinstance(tf["callable_surface"], list) and tf["callable_surface"]
    assert rec["views"]["symbol"] == "USDC"

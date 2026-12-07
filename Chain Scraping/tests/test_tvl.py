"""Snapshot del valore custodito (scout.enrich.tvl.estimate_tvl).

Niente rete: un RPC finto restituisce risposte deterministiche e conta i giri batch.
Copre i tre punti dell'intervento 2:
  - contratto CON balanceOf/totalSupply o saldi -> known=True + valore;
  - contratto SENZA -> known=False + reason (mai 0.0 silenzioso);
  - stessa (chain, address, block) due volte -> una sola chiamata (cache).
E la non-regressione di sicurezza: un errore RPC non fa trapelare l'URL/chiave nel reason.
"""

from __future__ import annotations

import asyncio

import pytest

from scout.enrich import tvl as tvl_mod
from scout.enrich.tvl import estimate_tvl


class _FakeRpc:
    """batch() restituisce `responses` (una lista per ogni chiamata) e conta i giri."""

    def __init__(self, responses: list, *, raise_exc: Exception | None = None):
        self.responses = responses
        self.raise_exc = raise_exc
        self.calls = 0

    async def batch(self, calls):
        self.calls += 1
        if self.raise_exc is not None:
            raise self.raise_exc
        assert len(self.responses) == len(calls), "fixture: risposte != chiamate"
        return list(self.responses)


class _Cfg:
    def __init__(self, cid: int):
        self.id = cid


class _FakeChain:
    def __init__(self, cid: int, rpc: _FakeRpc):
        self.cfg = _Cfg(cid)
        self.rpc = rpc


# Base (8453): TOKENS = [USDC(6), DAI(18), WETH(18)] -> calls = [totalSupply, native, USDC, DAI, WETH]
def _resp(total_supply: str, native: str, usdc: str, dai: str, weth: str) -> list:
    return [total_supply, native, usdc, dai, weth]


@pytest.fixture(autouse=True)
def _clear_cache():
    tvl_mod._clear_cache()
    yield
    tvl_mod._clear_cache()


def test_contract_with_balanceof_known_true_with_value():
    # espone totalSupply e detiene 123 USDC (6 decimali) -> known=True, usd=123.0
    rpc = _FakeRpc(_resp("0x0de0b6b3a7640000", "0x0", hex(123_000000), "0x0", "0x0"))
    chain = _FakeChain(8453, rpc)
    tvl = asyncio.run(estimate_tvl(chain, "0x" + "ab" * 20))
    assert tvl.known is True
    assert tvl.reason is None
    assert tvl.usd_estimate == 123.0
    assert tvl.method == "balance_snapshot"
    syms = {a.symbol for a in tvl.assets}
    assert "USDC" in syms


def test_contract_without_balanceof_known_false_with_reason():
    # niente totalSupply, zero nativo, zero saldi -> non misurabile: known=False + reason
    rpc = _FakeRpc(_resp("0x", "0x0", "0x0", "0x0", "0x0"))
    chain = _FakeChain(8453, rpc)
    tvl = asyncio.run(estimate_tvl(chain, "0x" + "cd" * 20))
    assert tvl.known is False
    assert tvl.usd_estimate == 0.0
    assert tvl.method == "none"
    assert tvl.reason and tvl.reason.strip()              # mai vuoto
    assert "totalSupply" in tvl.reason                    # dice PERCHE'


def test_holder_without_totalsupply_is_measurable():
    # non e' un token (niente totalSupply) ma CUSTODISCE 50 USDC -> misurabile: known=True
    rpc = _FakeRpc(_resp("0x", "0x0", hex(50_000000), "0x0", "0x0"))
    chain = _FakeChain(8453, rpc)
    tvl = asyncio.run(estimate_tvl(chain, "0x" + "ef" * 20))
    assert tvl.known is True
    assert tvl.usd_estimate == 50.0


def test_rpc_failure_known_false_reason_without_key_leak():
    # l'eccezione RPC contiene l'URL con la chiave: NON deve finire nel reason persistito
    leaky = RuntimeError("rpc https://base-mainnet.g.alchemy.com/v2/SECRETKEY123 fallito: 403")
    rpc = _FakeRpc([], raise_exc=leaky)
    chain = _FakeChain(8453, rpc)
    tvl = asyncio.run(estimate_tvl(chain, "0x" + "11" * 20))
    assert tvl.known is False
    assert tvl.reason and tvl.reason.strip()
    assert "SECRETKEY123" not in tvl.reason               # chiave redatta
    assert "alchemy.com" not in tvl.reason                # URL redatto
    assert "<rpc>" in tvl.reason                           # placeholder


def test_same_address_one_call():
    rpc = _FakeRpc(_resp("0x01", "0x0", hex(10_000000), "0x0", "0x0"))
    chain = _FakeChain(8453, rpc)
    addr = "0x" + "22" * 20

    async def _twice():
        a = await estimate_tvl(chain, addr)
        b = await estimate_tvl(chain, addr)          # stessa (chain,addr,block)
        return a, b

    a, b = asyncio.run(_twice())
    assert rpc.calls == 1                             # seconda lettura dalla cache
    assert a.usd_estimate == b.usd_estimate == 10.0


def test_different_block_is_not_cached_together():
    rpc = _FakeRpc(_resp("0x01", "0x0", hex(10_000000), "0x0", "0x0"))
    chain = _FakeChain(8453, rpc)
    addr = "0x" + "33" * 20

    async def _two_blocks():
        await estimate_tvl(chain, addr, block=100)
        await estimate_tvl(chain, addr, block=200)   # blocco diverso -> non e' la stessa chiave

    asyncio.run(_two_blocks())
    assert rpc.calls == 2

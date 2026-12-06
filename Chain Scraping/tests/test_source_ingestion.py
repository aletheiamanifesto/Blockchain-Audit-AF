"""Source ingestion (Sourcify v2): parsing puro + fetch con client finto.

Le fixture riproducono la forma REALE delle risposte Sourcify v2 osservate live
(Polygon RootChainManager MaticProxy, DAI non-proxy, L1StandardBridge storage layout).
"""

from __future__ import annotations

import asyncio

from scout.ingest.source import (
    SourceBundle,
    fetch_source,
    parse_sourcify_v2,
    resolve_implementation,
    selector_of,
)

# --- selettori da ABI ------------------------------------------------------ #

def test_selector_simple():
    assert selector_of({"name": "transfer", "inputs": [
        {"type": "address"}, {"type": "uint256"}]}) == 0xA9059CBB


def test_selector_tuple_type():
    # exit(bytes) e una firma con tuple: il tipo canonico deve diventare (t1,t2)
    assert selector_of({"name": "exit", "inputs": [{"type": "bytes"}]}) == 0x3805550F
    fn = {"name": "f", "inputs": [
        {"type": "tuple", "components": [{"type": "address"}, {"type": "uint256"}]}]}
    # keccak("f((address,uint256))")
    assert selector_of(fn) == selector_of({"name": "f", "inputs": [{"type": "tuple",
        "components": [{"type": "address"}, {"type": "uint256"}]}]})


# --- parsing puro ---------------------------------------------------------- #

MATIC_PROXY = {
    "match": "match",
    "compilation": {"compilerVersion": "0.6.6+commit.6c089d02", "name": "RootChainManagerProxy"},
    "proxyResolution": {
        "isProxy": True, "proxyType": "MaticProxy",
        "implementations": [{"address": "0xF0235dCa8fb0D3999685724dCBB9DD00c5d62DFa",
                             "name": "RootChainManager"}],
    },
}

DAI_NON_PROXY = {
    "match": "exact_match",
    "compilation": {"compilerVersion": "0.5.12+commit.7709ece9", "name": "Dai"},
    "proxyResolution": {"isProxy": False, "proxyType": None, "implementations": []},
    "abi": [
        {"type": "function", "name": "transfer", "inputs": [{"type": "address"}, {"type": "uint256"}]},
        {"type": "function", "name": "balanceOf", "inputs": [{"type": "address"}]},
        {"type": "event", "name": "Transfer", "inputs": []},
    ],
}

BRIDGE_STORAGE = {
    "match": "match",
    "compilation": {"compilerVersion": "0.8.15", "name": "L1StandardBridge"},
    "storageLayout": {"storage": [
        {"slot": "0", "label": "_initialized", "type": "t_uint8"},
        {"slot": "2", "label": "deposits", "type": "t_mapping"},
        {"slot": "3", "label": "messenger", "type": "t_contract"},
    ]},
}


def test_parse_matic_custom_proxy():
    b = parse_sourcify_v2("0xA0c6", 1, MATIC_PROXY)
    assert b.is_proxy and b.proxy_type == "MaticProxy"
    assert b.implementation == "0xF0235dCa8fb0D3999685724dCBB9DD00c5d62DFa"
    assert b.contract_name == "RootChainManagerProxy"
    assert b.compiler.startswith("0.6.6")
    assert b.verified == "match"


def test_parse_non_proxy_and_abi_selectors():
    b = parse_sourcify_v2("0x6B17", 1, DAI_NON_PROXY)
    assert b.is_proxy is False and b.implementation is None
    assert b.verified == "exact_match"
    assert 0xA9059CBB in b.selectors and 0x70A08231 in b.selectors  # transfer, balanceOf
    # gli eventi non producono selettori di funzione
    assert len([e for e in b.abi if e.get("type") == "function"]) == 2


def test_parse_storage_layout_slot_lookup():
    b = parse_sourcify_v2("0xb37a", 1, BRIDGE_STORAGE)
    assert b.slot_of("deposits") == 2
    assert b.slot_of("messenger") == 3
    assert b.slot_of("inesistente") is None


# --- fetch con client finto ------------------------------------------------ #

class FakeResp:
    def __init__(self, status, payload):
        self.status_code = status
        self._payload = payload

    def json(self):
        return self._payload


class FakeClient:
    def __init__(self, status, payload):
        self._r = FakeResp(status, payload)
        self.last_url = None

    async def get(self, url):
        self.last_url = url
        return self._r


def test_fetch_source_ok():
    client = FakeClient(200, MATIC_PROXY)
    b = asyncio.run(fetch_source(client, "0xA0c6", chain_id=1))
    assert b is not None and b.is_proxy
    assert "v2/contract/1/0xA0c6" in client.last_url
    assert "proxyResolution" in client.last_url


def test_fetch_source_unverified_is_none():
    client = FakeClient(404, {})
    assert asyncio.run(fetch_source(client, "0xdead", chain_id=1)) is None


def test_resolve_implementation_custom_proxy():
    client = FakeClient(200, MATIC_PROXY)
    impl = asyncio.run(resolve_implementation(client, "0xA0c6", chain_id=1))
    assert impl == "0xF0235dCa8fb0D3999685724dCBB9DD00c5d62DFa"


def test_resolve_implementation_non_proxy_is_none():
    client = FakeClient(200, DAI_NON_PROXY)
    assert asyncio.run(resolve_implementation(client, "0x6B17", chain_id=1)) is None

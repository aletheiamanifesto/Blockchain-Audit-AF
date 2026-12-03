"""Governance-topology: assessment puro + probing on-chain con RPC finto."""

from __future__ import annotations

import asyncio

from scout.enrich.governance import (
    _ADMIN_SLOT,
    _IMPL_SLOT,
    _GET_MIN_DELAY,
    _GET_OWNERS,
    _GET_THRESHOLD,
    _OWNER,
    GovernanceTopology,
    analyze_governance,
    assess,
)

ZERO_WORD = "0x" + "0" * 64


def _word_addr(a: str) -> str:
    return "0x" + "0" * 24 + a[2:].lower()


def _word_uint(n: int) -> str:
    return "0x" + f"{n:064x}"


# --- assess puro ----------------------------------------------------------- #

def test_assess_eoa_on_upgradeable_is_critical():
    r, why = assess(upgradeable=True, admin="0xabc", admin_kind="eoa",
                    safe_threshold=None, safe_owners=None, timelock_delay_s=None)
    assert r == "critical" and any("EOA" in x for x in why)


def test_assess_safe_1_of_n_is_high():
    r, _ = assess(upgradeable=False, admin="0xS", admin_kind="gnosis_safe",
                  safe_threshold=1, safe_owners=5, timelock_delay_s=None)
    assert r == "high"


def test_assess_safe_multi_upgradeable_no_timelock_is_high():
    r, why = assess(upgradeable=True, admin="0xS", admin_kind="gnosis_safe",
                    safe_threshold=3, safe_owners=5, timelock_delay_s=None)
    assert r == "high" and any("timelock" in x for x in why)


def test_assess_safe_multi_not_upgradeable_is_medium():
    r, _ = assess(upgradeable=False, admin="0xS", admin_kind="gnosis_safe",
                  safe_threshold=3, safe_owners=5, timelock_delay_s=None)
    assert r == "medium"


def test_assess_timelock_long_is_low():
    r, _ = assess(upgradeable=True, admin="0xT", admin_kind="timelock",
                  safe_threshold=None, safe_owners=None, timelock_delay_s=172800)
    assert r == "low"


def test_assess_timelock_short_is_medium():
    r, _ = assess(upgradeable=True, admin="0xT", admin_kind="timelock",
                  safe_threshold=None, safe_owners=None, timelock_delay_s=600)
    assert r == "medium"


def test_assess_unknown_admin():
    r, _ = assess(upgradeable=True, admin=None, admin_kind="unknown",
                  safe_threshold=None, safe_owners=None, timelock_delay_s=None)
    assert r == "unknown"


# --- probing con RPC finto ------------------------------------------------- #

class FakeRpc:
    def __init__(self, storage=None, calls=None, code=None):
        self.storage = storage or {}
        self.calls = calls or {}
        self.code = code or {}

    async def call(self, method, params=None):
        if method == "eth_getStorageAt":
            return self.storage.get(params[1], ZERO_WORD)
        if method == "eth_getCode":
            return self.code.get(params[0].lower(), "0x")
        if method == "eth_call":
            to = params[0]["to"].lower()
            data = params[0]["data"]
            if (to, data) in self.calls:
                return self.calls[(to, data)]
            raise RuntimeError("revert")
        raise RuntimeError("unsupported")


def test_probe_eoa_owner_on_nonupgradeable():
    target = "0x1111111111111111111111111111111111111111"
    owner = "0x2222222222222222222222222222222222222222"
    rpc = FakeRpc(calls={(target, _OWNER): _word_addr(owner)})  # owner()=EOA; nessun code
    topo = asyncio.run(analyze_governance(rpc, target))
    assert topo.admin == owner and topo.admin_kind == "eoa"
    assert topo.upgradeable is False
    assert topo.admin_source == "owner()"
    assert topo.risk == "high"


def test_probe_gnosis_safe_on_upgradeable():
    target = "0x3333333333333333333333333333333333333333"
    safe = "0x4444444444444444444444444444444444444444"
    owners_ret = "0x" + _word_uint(0x20)[2:] + _word_uint(3)[2:] + "0" * 64 * 3
    rpc = FakeRpc(
        storage={_IMPL_SLOT: _word_addr("0x55e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5"),
                 _ADMIN_SLOT: _word_addr(safe)},
        code={safe: "0x6000"},
        calls={(safe, _GET_THRESHOLD): _word_uint(2), (safe, _GET_OWNERS): owners_ret},
    )
    topo = asyncio.run(analyze_governance(rpc, target))
    assert topo.admin == safe and topo.admin_kind == "gnosis_safe"
    assert topo.safe_threshold == 2 and topo.safe_owners == 3
    assert topo.upgradeable is True and topo.timelock_delay_s is None
    assert topo.risk == "high"  # upgrade senza timelock


def test_probe_timelock_admin():
    target = "0x5555555555555555555555555555555555555555"
    tl = "0x6666666666666666666666666666666666666666"
    rpc = FakeRpc(
        storage={_ADMIN_SLOT: _word_addr(tl)},
        code={tl: "0x6000"},
        calls={(tl, _GET_MIN_DELAY): _word_uint(172800)},
    )
    topo = asyncio.run(analyze_governance(rpc, target, upgradeable=True))
    assert topo.admin_kind == "timelock" and topo.timelock_delay_s == 172800
    assert topo.risk == "low"

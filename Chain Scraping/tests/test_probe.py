"""Sonda on-chain read-only (scout.enrich.probe).

Niente rete: un RPC finto restituisce un risultato o solleva RpcError con i byte del
revert (il campo error.data del JSON-RPC). Copre la matrice dell'intervento 4:
  Ownable/AccessControl -> refuted; successo -> confirmed; revert non-auth -> unconfirmed;
  RPC giu' -> unconfirmed con errore, mai eccezione non gestita.
Piu' il filtro dei candidati (solo R01/R06/R14/R16 con guardia none/weak, mai R03).
"""

from __future__ import annotations

import asyncio

import pytest

from scout.chains.rpc import RpcError
from scout.contract.schema import (
    Capability, CapConfirm, CapEffect, CapEntry, CapGuard, CapSource, Severity, Signal,
)
from scout.enrich.probe import (
    PROBE_FROM, decode_revert, is_probe_candidate, probe_call, probe_signal, zero_calldata,
)

ADDR = "0x" + "ab" * 20

# revert reali / costruiti -------------------------------------------------- #
OWNABLE_CUSTOM = "0x118cdaa7" + "00" * 32                       # OwnableUnauthorizedAccount
ACCESSCTRL = "0xe2517d3f" + "00" * 64                            # AccessControlUnauthorizedAccount
ERC1967_BAD = "0x4c9c8ce3" + "00" * 32                           # ERC1967InvalidImplementation (non-auth)
PANIC = "0x4e487b71" + ("00" * 31) + "11"                        # Panic(0x11) (non-auth)
# Error(string) "Ownable: caller is not the owner" (catturato da un contratto Base reale)
ERRSTR_OWNABLE = ("0x08c379a0"
    "0000000000000000000000000000000000000000000000000000000000000020"
    "0000000000000000000000000000000000000000000000000000000000000020"
    "4f776e61626c653a2063616c6c6572206973206e6f7420746865206f776e6572")
# Error(string) senza parole di auth
ERRSTR_MATH = ("0x08c379a0"
    "0000000000000000000000000000000000000000000000000000000000000020"
    "0000000000000000000000000000000000000000000000000000000000000011"
    "696e73756666696369656e742062616c0000000000000000000000000000000000")  # "insufficient bal"


class _FakeRpc:
    """call(): restituisce `result`, oppure solleva `error` (RpcError/altro)."""

    def __init__(self, *, result=None, error: Exception | None = None):
        self.result = result
        self.error = error
        self.calls: list[tuple] = []

    async def call(self, method, params=None):
        self.calls.append((method, params))
        if self.error is not None:
            raise self.error
        return self.result


class _Chain:
    def __init__(self, rpc):
        self.rpc = rpc


def _cap(rule="R06_UNPROTECTED_UPGRADE", guard="none", sel="0x3659cfe6",
         args=("address",)) -> Capability:
    return Capability(
        rule_id=rule, effect=CapEffect(kind="upgrade"),
        source=CapSource(kind="hole", detail="d"),
        guard=CapGuard(status=guard, evidence="e"), time_class="persistent",
        confirm=CapConfirm(status="unconfirmed", detail="offline"),
        entry=CapEntry(selector=sel, signature="upgradeTo(address)",
                       mutability="nonpayable", args=list(args)))


def _signal(rule="R06_UNPROTECTED_UPGRADE", guard="none", cap=True) -> Signal:
    return Signal(rule_id=rule, severity=Severity.CRITICAL, confidence=0.8, title="t",
                  function="upgradeTo(address)",
                  capability=_cap(rule, guard) if cap else None)


def _revert(data: str) -> RpcError:
    return RpcError(3, "execution reverted", "eth_call", data)


# --- decode_revert ---------------------------------------------------------- #
def test_decode_auth_custom_errors():
    assert decode_revert(OWNABLE_CUSTOM)[1] is True
    assert decode_revert(ACCESSCTRL)[1] is True


def test_decode_non_auth_and_errorstring():
    assert decode_revert(ERC1967_BAD)[1] is False
    assert decode_revert(PANIC)[1] is False
    assert decode_revert(ERRSTR_OWNABLE)[1] is True          # messaggio con "owner"
    assert "owner" in decode_revert(ERRSTR_OWNABLE)[2].lower()
    assert decode_revert(ERRSTR_MATH)[1] is False            # messaggio senza auth
    assert decode_revert(None)[1] is None


# --- probe_call: la matrice degli esiti ------------------------------------- #
def test_ownable_revert_refuted():
    c = asyncio.run(probe_call(_Chain(_FakeRpc(error=_revert(OWNABLE_CUSTOM))), ADDR, "0x3659cfe6"))
    assert c["status"] == "refuted"
    assert "0x118cdaa7"[2:] in c["probe"]["revert"]          # l'errore e' l'evidenza


def test_accesscontrol_revert_refuted():
    c = asyncio.run(probe_call(_Chain(_FakeRpc(error=_revert(ACCESSCTRL))), ADDR, "0x3659cfe6"))
    assert c["status"] == "refuted"


def test_errorstring_owner_refuted():
    c = asyncio.run(probe_call(_Chain(_FakeRpc(error=_revert(ERRSTR_OWNABLE))), ADDR, "0x3659cfe6"))
    assert c["status"] == "refuted"
    assert "owner" in c["evidence"].lower()


def test_success_confirmed():
    c = asyncio.run(probe_call(_Chain(_FakeRpc(result="0x" + "00" * 32)), ADDR, "0x3659cfe6"))
    assert c["status"] == "confirmed"
    assert c["probe"]["from"] == PROBE_FROM
    assert "result" in c["probe"]


def test_non_auth_revert_unconfirmed():
    c = asyncio.run(probe_call(_Chain(_FakeRpc(error=_revert(ERC1967_BAD))), ADDR, "0x3659cfe6"))
    assert c["status"] == "unconfirmed"
    assert "fork" in c["evidence"]                           # dice come confermare davvero


def test_rpc_down_unconfirmed_no_exception():
    # RuntimeError dal client (RPC giu'): mai propagata; reason senza URL/chiave
    boom = RuntimeError("rpc https://x.alchemy.com/v2/SECRET fallito: timeout")
    c = asyncio.run(probe_call(_Chain(_FakeRpc(error=boom)), ADDR, "0x3659cfe6"))
    assert c["status"] == "unconfirmed"
    assert "SECRET" not in c["probe"]["error"]               # chiave redatta
    assert "<rpc>" in c["probe"]["error"]


def test_revert_without_data_unconfirmed():
    # RpcError senza error.data (revert nudo): non classificabile -> unconfirmed
    c = asyncio.run(probe_call(_Chain(_FakeRpc(error=RpcError(3, "execution reverted", "eth_call"))),
                               ADDR, "0x3659cfe6"))
    assert c["status"] == "unconfirmed"


def test_read_only_no_gas_no_value():
    rpc = _FakeRpc(result="0x")
    asyncio.run(probe_call(_Chain(rpc), ADDR, "0x3659cfe6"))
    method, params = rpc.calls[0]
    assert method == "eth_call"                              # mai eth_sendRawTransaction
    tx = params[0]
    assert tx["from"] == PROBE_FROM
    assert "value" not in tx and "gas" not in tx             # niente gas, niente value


# --- is_probe_candidate / zero_calldata ------------------------------------- #
def test_candidate_filter():
    assert is_probe_candidate(_signal("R06_UNPROTECTED_UPGRADE", "none")) is True
    assert is_probe_candidate(_signal("R16_ALLOWANCE_SWEEP", "weak")) is True
    assert is_probe_candidate(_signal("R06_UNPROTECTED_UPGRADE", "proven")) is False  # guardia provata
    assert is_probe_candidate(_signal("R03_DELEGATECALL", "none")) is False           # mai R03
    assert is_probe_candidate(_signal("R06_UNPROTECTED_UPGRADE", "none", cap=False)) is False  # senza ABI


def test_zero_calldata_shape():
    assert zero_calldata("0x3659cfe6", ["address"]) == "0x3659cfe6" + "00" * 32
    assert zero_calldata("40c10f19", ["address", "uint256"]) == "0x40c10f19" + "00" * 64
    assert zero_calldata("0xabcdef01", []) == "0xabcdef01"


def test_probe_signal_writes_confirm_and_skips_non_candidates():
    # candidato: scrive confirm nella capability
    sig = _signal("R06_UNPROTECTED_UPGRADE", "none")
    out = asyncio.run(probe_signal(_Chain(_FakeRpc(error=_revert(OWNABLE_CUSTOM))), ADDR, sig))
    assert out.capability.confirm.status == "refuted"
    assert out.capability.confirm.probe is not None
    # non candidato (R03): invariato, nessuna rete
    r03 = _signal("R03_DELEGATECALL", "none")
    rpc = _FakeRpc(result="0x")
    out2 = asyncio.run(probe_signal(_Chain(rpc), ADDR, r03))
    assert out2.capability.confirm.status == "unconfirmed"   # invariato
    assert rpc.calls == []                                   # mai chiamato

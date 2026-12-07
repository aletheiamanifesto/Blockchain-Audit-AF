"""Ispezione mirata di un singolo indirizzo, read-only, multi-chain.

`scout target 0x...` risponde a: su quali chain vive questo indirizzo? e' un proxy? se
si', dove punta? che superficie chiamabile espone (ABI dal bytecode)? e cosa dicono le
view innocue (name/symbol/totalSupply/owner/paused)?

Tutto in lettura: eth_getCode, eth_getStorageAt sugli slot standard dei proxy, e eth_call
sulle sole view senza argomenti. Nessuna transazione, nessun gas, nessuna chiave.

Il recupero ABI NON e' una copia: riusa `recover_abi`/`callable_surface` del deep stage
(scout.enrich.abi). Qui si aggiungono solo la lettura degli slot proxy e le view.
"""

from __future__ import annotations

from typing import Any

from scout.chains.evm import EvmChain
from scout.enrich.abi import callable_surface, evmole_available, recover_abi

# slot standard (valori keccak noti), letti con eth_getStorageAt:
EIP1967_IMPL = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"      # impl
EIP1967_BEACON = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"    # beacon
EIP1822_PROXIABLE = "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7"  # UUPS/1822

# view senza argomenti, innocue. selettore -> (nome, tipo di decodifica)
VIEWS: dict[str, tuple[str, str]] = {
    "0x06fdde03": ("name", "string"),
    "0x95d89b41": ("symbol", "string"),
    "0x18160ddd": ("totalSupply", "uint"),
    "0x8da5cb5b": ("owner", "address"),
    "0x5c975abb": ("paused", "bool"),
}

_SURFACE_LIMIT = 60
_ZERO = "0x" + "00" * 32


def _strip0x(h: str) -> str:
    return h[2:] if isinstance(h, str) and h.startswith("0x") else (h or "")


def _addr_from_word(word: str | None) -> str | None:
    """Ultimi 20 byte di uno slot da 32. None se zero/vuoto."""
    b = _strip0x(word or "")
    if not b or int(b or "0", 16) == 0:
        return None
    return "0x" + b[-40:]


def _decode_abi_string(data: str | None) -> str | None:
    """Decodifica un ritorno ABI `string` (offset|len|bytes). None se non decodificabile."""
    body = _strip0x(data or "")
    if not body:
        return None
    try:
        raw = bytes.fromhex(body)
        if len(raw) < 64:
            # alcuni token "vecchi" ritornano bytes32 grezzi (es. MKR): prova a ripulire
            s = raw.rstrip(b"\x00").decode("utf-8", "replace")
            return s or None
        offset = int.from_bytes(raw[0:32], "big")
        length = int.from_bytes(raw[offset:offset + 32], "big")
        start = offset + 32
        return raw[start:start + length].decode("utf-8", "replace") or None
    except Exception:  # noqa: BLE001
        return None


def _decode_view(kind: str, data: str | None) -> Any:
    if data is None or _strip0x(data) == "":
        return None
    if kind == "string":
        return _decode_abi_string(data)
    b = _strip0x(data)
    try:
        n = int(b, 16)
    except ValueError:
        return None
    if kind == "address":
        return _addr_from_word(data)
    if kind == "bool":
        return bool(n)
    return n  # uint


async def read_proxy(chain: EvmChain, address: str, tag: str) -> dict:
    """Legge gli slot proxy standard. Ritorna {type, implementation, slots{...}}.

    type: eip1967 | eip1967_beacon | eip1822 | None (non proxy riconosciuto).
    """
    calls = [
        ("eth_getStorageAt", [address, EIP1967_IMPL, tag]),
        ("eth_getStorageAt", [address, EIP1967_BEACON, tag]),
        ("eth_getStorageAt", [address, EIP1822_PROXIABLE, tag]),
    ]
    impl_raw, beacon_raw, uups_raw = await chain.rpc.batch(calls)
    slots = {"eip1967_impl": impl_raw, "eip1967_beacon": beacon_raw, "eip1822": uups_raw}

    impl = _addr_from_word(impl_raw)
    if impl:
        return {"type": "eip1967", "implementation": impl, "slots": slots}
    beacon = _addr_from_word(beacon_raw)
    if beacon:
        # il beacon e' un contratto che espone implementation(); leggerla e' un secondo salto
        try:
            res = await chain.rpc.call("eth_call", [{"to": beacon, "data": "0x5c60da1b"}, tag])
            impl = _addr_from_word(res)
        except Exception:  # noqa: BLE001
            impl = None
        return {"type": "eip1967_beacon", "implementation": impl, "beacon": beacon, "slots": slots}
    uups = _addr_from_word(uups_raw)
    if uups:
        return {"type": "eip1822", "implementation": uups, "slots": slots}
    return {"type": None, "implementation": None, "slots": slots}


async def read_views(chain: EvmChain, address: str, tag: str) -> dict:
    """eth_call sulle sole view senza argomenti. I revert sono ignorati (valore None)."""
    sels = list(VIEWS.items())
    calls = [("eth_call", [{"to": address, "data": sel}, tag]) for sel, _ in sels]
    res = await chain.rpc.batch(calls)  # batch: un revert -> None, non uccide gli altri
    out: dict[str, Any] = {}
    for (sel, (name, kind)), raw in zip(sels, res):
        val = _decode_view(kind, raw)
        if val is not None and val != "":
            out[name] = val
    return out


async def inspect_on_chain(chain: EvmChain, address: str, block: int | None = None) -> dict:
    """Analisi completa su UNA chain. Non solleva per i rami opzionali (view/proxy)."""
    tag = "latest" if block is None else hex(block)
    code = await chain.rpc.call("eth_getCode", [address, tag]) or "0x"
    size = max(0, (len(_strip0x(code))) // 2)
    rec: dict[str, Any] = {"chain": chain.cfg.name, "chain_id": chain.cfg.id,
                           "size_bytes": size, "has_code": size > 0}
    if size == 0:
        rec["note"] = "nessun codice a questo indirizzo su questa chain"
        return rec

    # proxy? (slot standard)
    try:
        proxy = await read_proxy(chain, address, tag)
    except Exception as exc:  # noqa: BLE001
        proxy = {"type": None, "implementation": None, "error": str(exc)[:120]}
    rec["proxy"] = proxy

    # il codice che DESCRIVE il contratto: l'implementazione se e' un proxy, altrimenti se stesso
    analysis_target = proxy.get("implementation") or address
    rec["address_analyzed"] = analysis_target
    impl_code = code
    if analysis_target != address:
        try:
            impl_code = await chain.rpc.call("eth_getCode", [analysis_target, tag]) or "0x"
        except Exception:  # noqa: BLE001
            impl_code = "0x"

    # ABI dal bytecode: RIUSA le funzioni del deep stage (nessuna copia)
    if evmole_available():
        funcs = recover_abi(impl_code)
        named = sum(1 for f in funcs if f.name)
        rec["deep"] = {"tool_findings": [{
            "kind": "abi_recovery", "tool": "evmole", "status": "ok" if funcs else "no_functions",
            "address_analyzed": analysis_target,
            "impl_size_bytes": max(0, len(_strip0x(impl_code)) // 2),
            "functions": len(funcs), "named": named,
            "callable_surface": callable_surface(funcs, limit=_SURFACE_LIMIT),
            "surface_truncated": len(funcs) > _SURFACE_LIMIT,
        }]}
    else:
        rec["deep"] = {"tool_findings": [{
            "kind": "abi_recovery", "tool": "evmole", "status": "evmole_assente",
            "note": "pip install evmole per il recupero ABI offline"}]}

    # view innocue (sul proxy: delega all'impl, come farebbe un chiamante reale)
    try:
        rec["views"] = await read_views(chain, address, tag)
    except Exception as exc:  # noqa: BLE001
        rec["views"] = {"_error": str(exc)[:120]}
    return rec

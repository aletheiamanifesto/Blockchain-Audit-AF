"""Rilevamento proxy dal bytecode runtime (nessuna RPC qui dentro).

EIP-1167 (minimal proxy) e le sue varianti si riconoscono per pattern: un clone
di 45 byte non ha ne' dispatcher ne' metadata, quindi va risalito alla
implementazione e analizzata quella.
"""

from __future__ import annotations

from scout.contract.schema import ProxyInfo

# 363d3d373d3d3d363d73 <impl:20> 5af43d82803e903d91602b57fd5bf3
_1167_PREFIX = bytes.fromhex("363d3d373d3d3d363d73")
_1167_SUFFIX = bytes.fromhex("5af43d82803e903d91602b57fd5bf3")

# variante "push0" (solc >= 0.8.20 / Solady): ...73 <impl> 5af43d5f5f3e...
_1167_PUSH0_MARK = bytes.fromhex("5af43d5f")


def _strip_0x(code: str | bytes) -> bytes:
    if isinstance(code, bytes):
        return code
    return bytes.fromhex(code[2:] if code.startswith("0x") else code)


def eip1167_implementation(code: str | bytes) -> str | None:
    """Indirizzo dell'implementazione, o None se non e' un minimal proxy."""
    raw = _strip_0x(code)
    if len(raw) >= 45 and raw[:10] == _1167_PREFIX and raw[30:45] == _1167_SUFFIX:
        return "0x" + raw[10:30].hex()
    # variante con PUSH0: struttura identica, suffisso diverso
    if len(raw) >= 44 and raw[:9] == _1167_PREFIX[:9] and _1167_PUSH0_MARK in raw[29:36]:
        candidate = raw[9:29]
        if len(candidate) == 20 and candidate.count(0) < 20:
            return "0x" + candidate.hex()
    return None


def detect_proxy(code: str | bytes, storage: dict[str, str] | None = None) -> ProxyInfo | None:
    """`storage` = letture gia' fatte (slot EIP-1967/1822) al blocco di deploy."""
    raw = _strip_0x(code)
    storage = storage or {}

    impl = eip1167_implementation(raw)
    if impl:
        # se il runtime e' piu' lungo del canonico, sono argomenti immutabili in coda
        kind = "clone_with_args" if len(raw) > 45 else "eip1167"
        return ProxyInfo(kind=kind, implementation=impl)

    impl_slot = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    beacon_slot = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
    admin_slot = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
    uups_slot = "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7"

    def addr(slot: str) -> str | None:
        value = storage.get(slot) or storage.get(slot.lower())
        if not value or int(value, 16) == 0:
            return None
        return "0x" + value[-40:].lower()

    if (b := addr(beacon_slot)) is not None:
        return ProxyInfo(kind="eip1967_beacon", implementation=b, admin=addr(admin_slot))
    if (i := addr(impl_slot)) is not None:
        return ProxyInfo(kind="eip1967", implementation=i, admin=addr(admin_slot))
    if (i := addr(uups_slot)) is not None:
        return ProxyInfo(kind="eip1822", implementation=i)
    return None

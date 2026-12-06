"""Governance-topology: chi tiene davvero la chiave amministrativa.

Dove esiste un contratto upgradeable o una funzione admin, *chi* puo' chiamarla e
*con quali vincoli* conta quanto il TVL: la chiave admin ≈ il TVL. Verificare il
numero nominale di firmatari non basta — serve la SOGLIA effettiva, l'esistenza di
un TIMELOCK e il tipo di detentore (EOA singolo vs multisig vs timelock).

Questo modulo risolve l'admin on-chain e lo classifica:
  - slot admin EIP-1967 / owner() / admin();
  - Gnosis Safe -> getThreshold() + getOwners() (soglia n-of-m reale);
  - OZ TimelockController -> getMinDelay() (ritardo).
La valutazione del rischio (`assess`) e' PURA e testabile senza rete; il probing
(`analyze_governance`) fa I/O via un client con `.call(method, params)` (JsonRpc),
così i test iniettano un fake.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

# slot EIP-1967
_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
# slot legacy zeppelinos (es. USDC FiatTokenProxy): pre-EIP-1967
_LEGACY_IMPL_SLOT = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3"
_LEGACY_ADMIN_SLOT = "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b"

# selettori di probe (eth_call, read-only)
_OWNER = "0x8da5cb5b"          # owner()
_ADMIN = "0xf851a440"          # admin()
_GET_THRESHOLD = "0xe75235b8"  # getThreshold()  (Gnosis Safe)
_GET_OWNERS = "0xa0e67e2b"     # getOwners()     (Gnosis Safe)
_GET_MIN_DELAY = "0xf27a0c92"  # getMinDelay()   (OZ TimelockController)
_DELAY = "0x6a42b8f8"          # delay()         (Compound-style Timelock)

_ZERO = "0x" + "0" * 40


class Rpc(Protocol):
    async def call(self, method: str, params: list[Any] | None = None) -> Any: ...


@dataclass
class GovernanceTopology:
    target: str
    admin: str | None = None
    admin_source: str | None = None       # eip1967_admin | owner() | admin()
    admin_kind: str = "unknown"           # eoa | gnosis_safe | timelock | contract | unknown
    safe_threshold: int | None = None
    safe_owners: int | None = None
    timelock_delay_s: int | None = None
    # +1 hop: se l'admin e' un ProxyAdmin (contratto con owner()), chi lo possiede
    admin_owner: str | None = None
    admin_owner_kind: str = "unknown"     # eoa | gnosis_safe | timelock | contract | unknown
    upgradeable: bool | None = None
    risk: str = "unknown"                 # critical|high|medium|low|unknown
    reasons: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "target": self.target, "admin": self.admin, "admin_source": self.admin_source,
            "admin_kind": self.admin_kind, "safe_threshold": self.safe_threshold,
            "safe_owners": self.safe_owners, "timelock_delay_s": self.timelock_delay_s,
            "admin_owner": self.admin_owner, "admin_owner_kind": self.admin_owner_kind,
            "upgradeable": self.upgradeable, "risk": self.risk, "reasons": self.reasons,
        }


def _addr_from_word(word: str | None) -> str | None:
    if not word or len(word) < 42:
        return None
    addr = "0x" + word[-40:]
    return None if addr.lower() == _ZERO else addr


def _uint(word: str | None) -> int | None:
    if not word or word == "0x":
        return None
    try:
        return int(word, 16)
    except ValueError:
        return None


def assess(
    *,
    upgradeable: bool | None,
    admin: str | None,
    admin_kind: str,
    safe_threshold: int | None,
    safe_owners: int | None,
    timelock_delay_s: int | None,
    admin_owner_kind: str = "unknown",
) -> tuple[str, list[str]]:
    """Valutazione PURA del rischio di governance. Nessun I/O.

    Quando l'admin e' un ProxyAdmin (contratto non-Safe/non-timelock) ma ne conosciamo
    il proprietario effettivo (`admin_owner_kind`), si valuta quel detentore: il
    ProxyAdmin e' un pass-through, chi conta e' chi lo possiede. safe_threshold/
    safe_owners/timelock_delay_s in quel caso descrivono il PROPRIETARIO.
    """
    reasons: list[str] = []
    if admin is None:
        return "unknown", ["admin/owner non risolto (nessuno slot EIP-1967 ne' owner()/admin())"]

    # +1 hop: ProxyAdmin il cui proprietario e' un detentore riconosciuto -> valuta quello
    if admin_kind == "contract" and admin_owner_kind in ("eoa", "gnosis_safe", "timelock"):
        risk, inner = assess(
            upgradeable=upgradeable, admin=admin, admin_kind=admin_owner_kind,
            safe_threshold=safe_threshold, safe_owners=safe_owners,
            timelock_delay_s=timelock_delay_s,
        )
        return risk, [f"admin = ProxyAdmin -> proprietario: {admin_owner_kind}", *inner]

    if admin_kind == "eoa":
        if upgradeable:
            reasons.append("chiave di upgrade in mano a un SINGOLO EOA: admin key = TVL")
            return "critical", reasons
        reasons.append("owner = EOA singolo (nessun multisig ne' timelock)")
        return "high", reasons

    if admin_kind == "gnosis_safe":
        if safe_threshold is not None and safe_threshold <= 1:
            reasons.append(f"multisig 1-of-{safe_owners}: di fatto una singola chiave")
            risk = "high"
        else:
            reasons.append(f"multisig {safe_threshold}-of-{safe_owners}")
            risk = "medium"
        if upgradeable and timelock_delay_s is None:
            reasons.append("upgrade senza timelock: nessuna finestra di reazione")
            risk = "high"
        return risk, reasons

    if admin_kind == "timelock":
        reasons.append(f"timelock (delay={timelock_delay_s}s)")
        if timelock_delay_s is not None and timelock_delay_s < 3600:
            reasons.append("delay < 1h: finestra di reazione minima")
            return "medium", reasons
        return "low", reasons

    # contratto non riconosciuto
    reasons.append("admin e' un contratto non riconosciuto (governance custom): payload da verificare")
    if upgradeable and timelock_delay_s is None:
        reasons.append("upgrade senza timelock visibile")
    return "medium", reasons


async def _try_call(rpc: Rpc, to: str, data: str) -> str | None:
    try:
        return await rpc.call("eth_call", [{"to": to, "data": data}, "latest"])
    except Exception:  # noqa: BLE001 - revert/own-of-contract: non e' quel tipo
        return None


async def _classify_admin(rpc: Rpc, admin: str) -> tuple[str, int | None, int | None, int | None]:
    """Ritorna (kind, safe_threshold, safe_owners, timelock_delay_s)."""
    try:
        code = await rpc.call("eth_getCode", [admin, "latest"])
    except Exception:  # noqa: BLE001
        code = None
    if not code or code == "0x":
        return "eoa", None, None, None

    thr = _uint(await _try_call(rpc, admin, _GET_THRESHOLD))
    if thr is not None:
        owners_raw = await _try_call(rpc, admin, _GET_OWNERS)
        n_owners = None
        if owners_raw and len(owners_raw) >= 2 + 128:
            n_owners = _uint("0x" + owners_raw[2 + 64 : 2 + 128])  # lunghezza array dynamic
        return "gnosis_safe", thr, n_owners, None

    delay = _uint(await _try_call(rpc, admin, _GET_MIN_DELAY))
    if delay is None:
        delay = _uint(await _try_call(rpc, admin, _DELAY))  # Compound-style Timelock
    if delay is not None:
        return "timelock", None, None, delay

    return "contract", None, None, None


async def analyze_governance(
    rpc: Rpc, target: str, *, upgradeable: bool | None = None
) -> GovernanceTopology:
    """Risolve e classifica l'admin di `target` on-chain. Read-only (eth_call/storage)."""
    topo = GovernanceTopology(target=target, upgradeable=upgradeable)

    async def _slot(s: str) -> str | None:
        try:
            return _addr_from_word(await rpc.call("eth_getStorageAt", [target, s, "latest"]))
        except Exception:  # noqa: BLE001
            return None

    # upgradeabilita': slot impl EIP-1967 oppure legacy zeppelinos (es. USDC)
    if upgradeable is None:
        impl = await _slot(_IMPL_SLOT) or await _slot(_LEGACY_IMPL_SLOT)
        topo.upgradeable = impl is not None

    # admin: slot EIP-1967, poi slot legacy, poi owner(), poi admin()
    admin = await _slot(_ADMIN_SLOT)
    if admin:
        topo.admin_source = "eip1967_admin"
    if not admin:
        admin = await _slot(_LEGACY_ADMIN_SLOT)
        if admin:
            topo.admin_source = "legacy_admin"
    if not admin:
        for data, src in ((_OWNER, "owner()"), (_ADMIN, "admin()")):
            admin = _addr_from_word(await _try_call(rpc, target, data))
            if admin:
                topo.admin_source = src
                break

    topo.admin = admin
    if admin:
        topo.admin_kind, topo.safe_threshold, topo.safe_owners, topo.timelock_delay_s = \
            await _classify_admin(rpc, admin)

    # +1 hop: ProxyAdmin (contratto non riconosciuto) -> chi lo possiede?
    if topo.admin_kind == "contract" and admin:
        owner = _addr_from_word(await _try_call(rpc, admin, _OWNER))
        if owner:
            topo.admin_owner = owner
            kind, thr, n, delay = await _classify_admin(rpc, owner)
            topo.admin_owner_kind = kind
            # il ProxyAdmin non ha soglia/delay propri: portiamo su quelli del proprietario
            topo.safe_threshold, topo.safe_owners, topo.timelock_delay_s = thr, n, delay

    topo.risk, topo.reasons = assess(
        upgradeable=topo.upgradeable, admin=topo.admin, admin_kind=topo.admin_kind,
        safe_threshold=topo.safe_threshold, safe_owners=topo.safe_owners,
        timelock_delay_s=topo.timelock_delay_s, admin_owner_kind=topo.admin_owner_kind,
    )
    return topo

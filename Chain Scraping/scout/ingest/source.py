"""Source ingestion: source verificato + metadata da Sourcify (aperto, multi-chain).

E' il prerequisito trasversale della Fase 2. Sblocca tre cose che il bytecode da solo
non da':
  1. RISOLUZIONE PROXY, custom inclusi: Sourcify risolve anche i proxy non-standard
     (es. Polygon `MaticProxy`) che le slot EIP-1967/legacy non intercettano, e ne
     restituisce l'indirizzo di implementazione.
  2. SELETTORI dall'ABI verificato: piu' affidabili di quelli ricavati dal disassembler
     (niente falsi selettori da jump-table, niente coda metadata).
  3. STORAGE LAYOUT: mappa variabile->slot, base per risolvere i detector cross-function
     (il saldo letto in `getCashPrior()`, il burn fattorizzato) e per confermare le
     mitigazioni (WATCH -> conferma/smentita).

Pattern del modulo come il resto del progetto: `parse_sourcify_v2` e' PURO (nessun I/O,
testabile con fixture); `fetch_source` fa I/O via un client httpx-like iniettabile.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from eth_utils import keccak

SOURCIFY_BASE = "https://sourcify.dev/server"
_FIELDS = "proxyResolution,compilation,storageLayout,abi"
_FIELDS_SRC = _FIELDS + ",sources"


class HttpClient(Protocol):
    async def get(self, url: str) -> Any:  # ritorna un oggetto con .status_code e .json()
        ...


# --- selettori dall'ABI ---------------------------------------------------- #

def _canonical_type(inp: dict) -> str:
    """Tipo canonico per la firma (le tuple diventano `(t1,t2)`, con eventuale suffisso `[]`)."""
    t = inp.get("type", "")
    if t.startswith("tuple"):
        inner = ",".join(_canonical_type(c) for c in inp.get("components", []))
        return "(" + inner + ")" + t[len("tuple"):]  # preserva [] / [n]
    return t


def selector_of(fn: dict) -> int:
    """Selettore a 4 byte (int) di una entry ABI di tipo function."""
    sig = fn.get("name", "") + "(" + ",".join(_canonical_type(i) for i in fn.get("inputs", [])) + ")"
    return int.from_bytes(keccak(text=sig)[:4], "big")


@dataclass
class SourceBundle:
    address: str
    chain_id: int
    verified: str | None = None          # "exact_match" | "match" | None (non verificato)
    compiler: str | None = None
    contract_name: str | None = None
    is_proxy: bool = False
    proxy_type: str | None = None
    impl_addresses: list[str] = field(default_factory=list)
    storage: list[dict] = field(default_factory=list)   # [{slot,label,type}]
    abi: list[dict] = field(default_factory=list)
    sources: dict[str, str] = field(default_factory=dict)  # filename -> contenuto Solidity
    provider: str = "sourcify"

    @property
    def source_text(self) -> str:
        """Tutto il source concatenato (per i matcher source-grade)."""
        return "\n".join(self.sources.values())

    @property
    def selectors(self) -> set[int]:
        """Selettori delle funzioni dall'ABI verificato (int a 4 byte)."""
        return {selector_of(e) for e in self.abi if e.get("type") == "function"}

    @property
    def implementation(self) -> str | None:
        """Prima implementazione risolta (per i proxy, custom inclusi)."""
        return self.impl_addresses[0] if self.impl_addresses else None

    def slot_of(self, label: str) -> int | None:
        """Slot di storage di una variabile per nome (dal layout verificato)."""
        for v in self.storage:
            if v.get("label") == label:
                try:
                    return int(v["slot"])
                except (KeyError, TypeError, ValueError):
                    return None
        return None

    def as_dict(self) -> dict:
        return {
            "address": self.address, "chain_id": self.chain_id, "verified": self.verified,
            "compiler": self.compiler, "contract_name": self.contract_name,
            "is_proxy": self.is_proxy, "proxy_type": self.proxy_type,
            "impl_addresses": self.impl_addresses, "n_storage_vars": len(self.storage),
            "n_abi_functions": sum(1 for e in self.abi if e.get("type") == "function"),
            "provider": self.provider,
        }


def parse_sourcify_v2(address: str, chain_id: int, payload: dict) -> SourceBundle:
    """Normalizza la risposta Sourcify v2 in un SourceBundle. PURO (nessun I/O)."""
    comp = payload.get("compilation") or {}
    pr = payload.get("proxyResolution") or {}
    sl = payload.get("storageLayout") or {}
    impls = [
        i["address"] for i in (pr.get("implementations") or [])
        if isinstance(i, dict) and i.get("address")
    ]
    storage = [
        {"slot": v.get("slot"), "label": v.get("label"), "type": v.get("type")}
        for v in (sl.get("storage") or [])
    ]
    abi = payload.get("abi")
    if not isinstance(abi, list):
        abi = comp.get("abi") if isinstance(comp.get("abi"), list) else []
    raw_sources = payload.get("sources") or {}
    sources: dict[str, str] = {}
    if isinstance(raw_sources, dict):
        for name, v in raw_sources.items():
            if isinstance(v, dict) and isinstance(v.get("content"), str):
                sources[name] = v["content"]
            elif isinstance(v, str):
                sources[name] = v
    return SourceBundle(
        address=address, chain_id=chain_id,
        verified=payload.get("match"),
        compiler=comp.get("compilerVersion"),
        contract_name=comp.get("name"),
        is_proxy=bool(pr.get("isProxy")),
        proxy_type=pr.get("proxyType"),
        impl_addresses=impls,
        storage=storage,
        abi=abi,
        sources=sources,
    )


async def fetch_source(
    client: HttpClient, address: str, *, chain_id: int = 1, base: str = SOURCIFY_BASE,
    with_sources: bool = False,
) -> SourceBundle | None:
    """Scarica e normalizza il source verificato. None se non verificato (404).

    `client` e' un httpx.AsyncClient-like (iniettabile nei test): `await client.get(url)`
    deve restituire un oggetto con `.status_code` e `.json()`. Con `with_sources=True`
    include anche i file Solidity (per i matcher source-grade).
    """
    fields = _FIELDS_SRC if with_sources else _FIELDS
    url = f"{base}/v2/contract/{chain_id}/{address}?fields={fields}"
    r = await client.get(url)
    if r.status_code == 404:
        return None
    if r.status_code != 200:
        raise RuntimeError(f"sourcify: HTTP {r.status_code}")
    return parse_sourcify_v2(address, chain_id, r.json())


async def resolve_implementation(
    client: HttpClient, address: str, *, chain_id: int = 1, base: str = SOURCIFY_BASE
) -> str | None:
    """Risolve l'implementazione di un proxy via source (custom inclusi). None se non proxy."""
    bundle = await fetch_source(client, address, chain_id=chain_id, base=base)
    if bundle and bundle.is_proxy:
        return bundle.implementation
    return None


async def fetch_source_http(
    address: str, *, chain_id: int = 1, base: str = SOURCIFY_BASE, timeout: float = 30.0,
    with_sources: bool = False,
) -> SourceBundle | None:
    """Comodita' per l'uso reale: apre un client httpx e scarica il source. None se non verificato."""
    import httpx

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        return await fetch_source(client, address, chain_id=chain_id, base=base,
                                  with_sources=with_sources)

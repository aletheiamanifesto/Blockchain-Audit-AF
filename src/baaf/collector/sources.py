"""Recupero del sorgente di un contratto: file locale, Etherscan o Sourcify."""
from __future__ import annotations

import json
from pathlib import Path

import requests

from ..config import CONFIG, EXPLORER_API
from ..models import ContractSource

TIMEOUT = 30


def load_local(path: str | Path, exts: tuple[str, ...] = (".sol",)) -> ContractSource:
    """Carica un contratto da un file o una cartella locale.

    exts: estensioni da raccogliere in una cartella (default .sol; per le chain
    non-EVM si passa es. (".rs",) o (".move",)). Un singolo file e sempre caricato.
    """
    p = Path(path)
    files: dict[str, str] = {}
    if p.is_dir():
        for ext in exts:
            for f in sorted(p.rglob(f"*{ext}")):
                files[str(f.relative_to(p))] = f.read_text(encoding="utf-8")
    else:
        files[p.name] = p.read_text(encoding="utf-8")
    if not files:
        raise FileNotFoundError(f"Nessun file {exts} trovato in {p}")
    return ContractSource(name=p.stem, files=files)


def fetch_source(address: str, chain: str = "mainnet") -> ContractSource:
    """Scarica il sorgente verificato on-chain. Prova Etherscan, poi Sourcify."""
    address = address.lower()
    try:
        return _from_etherscan(address, chain)
    except Exception as exc:  # noqa: BLE001 - fallback intenzionale
        print(f"[collector] Etherscan fallito ({exc}); provo Sourcify...")
        return _from_sourcify(address, chain)


def _from_etherscan(address: str, chain: str) -> ContractSource:
    api = EXPLORER_API.get(chain)
    if not api:
        raise ValueError(f"chain non supportata: {chain}")
    resp = requests.get(
        api,
        params={
            "module": "contract",
            "action": "getsourcecode",
            "address": address,
            "apikey": CONFIG.etherscan_api_key,
        },
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    data = resp.json()
    if data.get("status") != "1" or not data.get("result"):
        raise RuntimeError(f"risposta explorer non valida: {data.get('message')}")

    result = data["result"][0]
    raw = result.get("SourceCode", "")
    name = result.get("ContractName") or address
    if not raw:
        raise RuntimeError("contratto non verificato su questo explorer")

    files = _parse_etherscan_source(raw)
    return ContractSource(name=name, address=address, chain=chain, files=files)


def _parse_etherscan_source(raw: str) -> dict[str, str]:
    """Etherscan incapsula multi-file in JSON (a volte con doppie graffe)."""
    text = raw.strip()
    if text.startswith("{"):
        if text.startswith("{{") and text.endswith("}}"):
            text = text[1:-1]
        try:
            obj = json.loads(text)
            sources = obj.get("sources", obj)
            return {path: entry.get("content", "") for path, entry in sources.items()}
        except json.JSONDecodeError:
            pass
    return {"Contract.sol": raw}


def _resolve_chain_id(chain: str) -> int | None:
    """Risolve il chain_id EVM: prima il registro multi-chain, poi i nomi storici."""
    legacy = {"mainnet": 1, "sepolia": 11155111}
    if chain in legacy:
        return legacy[chain]
    try:
        from ..chains import Family, get_chain
        c = get_chain(chain)
        if c and c.family == Family.EVM:
            return c.chain_id
    except Exception:  # noqa: BLE001
        pass
    return None


def _from_sourcify(address: str, chain: str) -> ContractSource:
    cid = _resolve_chain_id(chain)
    if cid is None:
        raise ValueError(f"chain EVM non risolvibile per Sourcify: {chain}")
    # Sourcify v2 (il vecchio files/any e deprecato su alcune istanze)
    url = f"https://sourcify.dev/server/v2/contract/{cid}/{address}?fields=sources"
    resp = requests.get(url, timeout=TIMEOUT)
    resp.raise_for_status()
    payload = resp.json()
    sources = payload.get("sources") or {}
    files: dict[str, str] = {}
    for name, entry in sources.items():
        content = entry.get("content", "") if isinstance(entry, dict) else str(entry)
        if name.endswith(".sol"):
            files[name] = content
    if not files:
        raise RuntimeError("nessun sorgente verificato su Sourcify")
    return ContractSource(name=address, address=address, chain=chain, files=files)

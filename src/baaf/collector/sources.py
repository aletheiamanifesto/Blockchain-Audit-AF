"""Recupero del sorgente di un contratto: file locale, Etherscan o Sourcify."""
from __future__ import annotations

import json
from pathlib import Path

import requests

from ..config import CONFIG, EXPLORER_API
from ..models import ContractSource

TIMEOUT = 30


def load_local(path: str | Path) -> ContractSource:
    """Carica un contratto da un file o una cartella .sol locale."""
    p = Path(path)
    files: dict[str, str] = {}
    if p.is_dir():
        for sol in sorted(p.rglob("*.sol")):
            files[str(sol.relative_to(p))] = sol.read_text(encoding="utf-8")
    else:
        files[p.name] = p.read_text(encoding="utf-8")
    if not files:
        raise FileNotFoundError(f"Nessun .sol trovato in {p}")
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


def _from_sourcify(address: str, chain: str) -> ContractSource:
    chain_ids = {"mainnet": 1, "sepolia": 11155111}
    cid = chain_ids.get(chain)
    if cid is None:
        raise ValueError(f"chain non supportata da Sourcify: {chain}")
    base = f"https://sourcify.dev/server/files/any/{cid}/{address}"
    resp = requests.get(base, timeout=TIMEOUT)
    resp.raise_for_status()
    payload = resp.json()
    files: dict[str, str] = {}
    for item in payload.get("files", []):
        if item.get("name", "").endswith(".sol"):
            files[item["name"]] = item.get("content", "")
    if not files:
        raise RuntimeError("nessun sorgente verificato su Sourcify")
    return ContractSource(name=address, address=address, chain=chain, files=files)

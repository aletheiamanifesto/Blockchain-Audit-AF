"""Registro delle chain EVM: un'unica fonte di verita', estendibile a runtime.

Agganciare una chain nuova NON richiede toccare il codice: basta una entry in
`config/chains.json` (merge coi builtin qui sotto) oppure `scout add-chain`, che
sonda l'RPC e scrive la entry da solo. Questo e' cio' che rende il tool
"universale": qualunque chain EVM con un RPC JSON-RPC diventa scansionabile.
"""

from __future__ import annotations

import json
from pathlib import Path

from scout.chains.evm import ChainConfig
from scout.chains.rpc import JsonRpc

_REGISTRY_PATH = Path(__file__).resolve().parent.parent / "config" / "chains.json"

# Chain note (RPC pubblici stabili dietro proxy). Le chain aggiunte dall'utente
# vivono nel file di registro e hanno la precedenza in caso di stesso nome.
BUILTINS: dict[str, ChainConfig] = {
    "base": ChainConfig(id=8453, name="base", rpc_url="https://base-rpc.publicnode.com", confirmations=5),
    "ethereum": ChainConfig(id=1, name="ethereum", rpc_url="https://ethereum-rpc.publicnode.com",
                            confirmations=3, block_time_s=12),
    "arbitrum": ChainConfig(id=42161, name="arbitrum", rpc_url="https://arbitrum-one-rpc.publicnode.com",
                            confirmations=5),
    "optimism": ChainConfig(id=10, name="optimism", rpc_url="https://optimism-rpc.publicnode.com",
                            confirmations=5),
    "bsc": ChainConfig(id=56, name="bsc", rpc_url="https://bsc-rpc.publicnode.com",
                       confirmations=5, block_time_s=3),
    "polygon": ChainConfig(id=137, name="polygon", rpc_url="https://polygon-bor-rpc.publicnode.com",
                           confirmations=10, block_time_s=2),
    # L2 EVM recenti (vedi anche config/chains.json per quelle aggiunte via add-chain)
    "robinhood": ChainConfig(id=4663, name="robinhood", rpc_url="https://rpc.mainnet.chain.robinhood.com",
                             confirmations=5, block_time_s=0.25),
    "elysium": ChainConfig(id=99901, name="elysium", rpc_url="https://rpc.elysium.kinetiq.xyz",
                           confirmations=5, block_time_s=0.25),
}

_FIELDS = {"id", "rpc_url", "confirmations", "has_block_receipts", "eip6780", "block_time_s"}


def _cfg_from_dict(name: str, d: dict) -> ChainConfig:
    data = {k: v for k, v in d.items() if k in _FIELDS}
    return ChainConfig(name=name, **data)


def load_registry(path: Path | str | None = None) -> dict[str, ChainConfig]:
    """Builtin + eventuali chain nel file di registro (queste ultime vincono sul nome)."""
    chains = dict(BUILTINS)
    p = Path(path) if path else _REGISTRY_PATH
    if p.exists():
        try:
            raw = json.loads(p.read_text())
        except Exception:  # noqa: BLE001 - registro corrotto non deve bloccare la CLI
            return chains
        entries = raw.get("chains") if isinstance(raw, dict) and "chains" in raw else raw
        if isinstance(entries, dict):
            for name, d in entries.items():
                if isinstance(d, dict):
                    try:
                        chains[name] = _cfg_from_dict(name, d)
                    except Exception:  # noqa: BLE001 - entry malformata: si salta
                        continue
    return chains


def save_chain(cfg: ChainConfig, path: Path | str | None = None) -> Path:
    """Scrive/aggiorna una chain nel registro persistente e ne ritorna il percorso."""
    p = Path(path) if path else _REGISTRY_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    entries: dict = {}
    if p.exists():
        try:
            raw = json.loads(p.read_text())
            entries = raw.get("chains", raw) if isinstance(raw, dict) else {}
        except Exception:  # noqa: BLE001
            entries = {}
    if not isinstance(entries, dict):
        entries = {}
    entries[cfg.name] = {
        "id": cfg.id, "rpc_url": cfg.rpc_url, "confirmations": cfg.confirmations,
        "has_block_receipts": cfg.has_block_receipts, "eip6780": cfg.eip6780,
        "block_time_s": cfg.block_time_s,
    }
    p.write_text(json.dumps({"chains": entries}, indent=2) + "\n")
    return p


async def probe(rpc_url: str) -> dict:
    """Sonda un RPC EVM: chain id, head, supporto a eth_getBlockReceipts.

    Nessuna scrittura: serve ad auto-configurare una chain nuova prima di salvarla.
    """
    rpc = JsonRpc(rpc_url)
    try:
        chain_id = int(await rpc.call("eth_chainId"), 16)
        head = int(await rpc.call("eth_blockNumber"), 16)
        try:
            r = await rpc.call("eth_getBlockReceipts", ["latest"])
            has_block_receipts = r is not None
        except Exception:  # noqa: BLE001 - RPC senza il metodo: si degrada al fallback per-tx
            has_block_receipts = False
    finally:
        await rpc.aclose()
    return {"id": chain_id, "head": head, "has_block_receipts": has_block_receipts}

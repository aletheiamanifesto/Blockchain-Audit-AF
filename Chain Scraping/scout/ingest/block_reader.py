"""Da un blocco a una lista di deployment.

Una chiamata per il blocco + una per i receipt. Niente getTransactionReceipt
per-tx: quello e' il collo di bottiglia classico di questi scraper.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from scout.chains.evm import EvmChain


@dataclass(frozen=True)
class DeploymentRecord:
    chain_id: int
    address: str
    deployer: str
    tx_hash: str
    block_number: int
    block_hash: str
    block_timestamp: int
    tx_index: int
    factory: str | None = None
    status_ok: bool = True


async def read_block(chain: EvmChain, number: int) -> tuple[dict[str, Any], list[DeploymentRecord]]:
    block = await chain.block(number)
    if not block:
        raise RuntimeError(f"blocco {number} non trovato su {chain.cfg.name}")

    receipts = await chain.receipts(number)
    if not receipts:
        receipts = await chain.receipts_fallback([tx["hash"] for tx in block["transactions"]])
    receipts = [r for r in receipts if r]

    deployments: list[DeploymentRecord] = []
    for idx, receipt in enumerate(receipts):
        address = receipt.get("contractAddress")
        if not address:
            continue
        # il receipt porta gia' from/hash/index: il blocco si legge con txs=false
        # (stringhe) e non serve un secondo fetch con i tx completi
        tx = block["transactions"][idx] if idx < len(block["transactions"]) else {}
        tx = tx if isinstance(tx, dict) else {}
        deployments.append(
            DeploymentRecord(
                chain_id=chain.cfg.id,
                address=address,
                deployer=(receipt.get("from") or tx.get("from") or "").lower(),
                tx_hash=receipt.get("transactionHash") or tx.get("hash", ""),
                block_number=number,
                block_hash=block["hash"],
                block_timestamp=int(block.get("timestamp", "0x0"), 16),
                tx_index=int(receipt.get("transactionIndex", "0x0"), 16),
                status_ok=receipt.get("status", "0x1") == "0x1",
            )
        )
    return block, deployments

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


# limite di sicurezza: candidati per blocco (indirizzi che emettono log)
_MAX_CANDIDATES = 600


async def read_block_logs(
    chain: EvmChain, number: int
) -> tuple[dict[str, Any], list[DeploymentRecord], dict[str, str]]:
    """Rilevamento dei deployment basato sui LOG (cattura anche le factory).

    Le RPC pubbliche non espongono le trace, quindi i contratti creati via factory
    (CREATE/CREATE2) non compaiono come tx top-level ne' con receipt.contractAddress.
    Euristica standard senza trace: un contratto *nuovo in questo blocco* ha codice a
    N ma non a N-1, e in pratica emette almeno un evento nella tx di deploy
    (Transfer di mint, OwnershipTransferred, Initialized...). Quindi:

      candidati = {contractAddress diretti} u {address che emettono log nel blocco}
      nuovi     = candidati con code(N) != 0x  e  code(N-1) == 0x

    Ritorna (block, deployments, code_map) col bytecode gia' recuperato (code a N),
    cosi' l'analisi non rifa' il fetch. Cattura i deploy "rumorosi" (la maggioranza di
    quelli interessanti); resta cieco solo ai deploy totalmente silenziosi (nessun log).
    """
    block = await chain.block(number)
    if not block:
        raise RuntimeError(f"blocco {number} non trovato su {chain.cfg.name}")

    receipts = await chain.receipts(number)
    if not receipts:
        receipts = await chain.receipts_fallback(list(block["transactions"]))
    receipts = [r for r in receipts if r]

    # candidati: indirizzo -> (deployer, tx_hash, tx_index, is_direct)
    cand: dict[str, tuple[str, str, int, bool]] = {}
    for receipt in receipts:
        frm = (receipt.get("from") or "").lower()
        txh = receipt.get("transactionHash") or ""
        tidx = int(receipt.get("transactionIndex", "0x0"), 16)
        direct = receipt.get("contractAddress")
        if direct:
            cand[direct.lower()] = (frm, txh, tidx, True)
        for log in receipt.get("logs", []) or []:
            a = (log.get("address") or "").lower()
            if a and a not in cand:
                cand[a] = (frm, txh, tidx, False)
            if len(cand) >= _MAX_CANDIDATES:
                break
        if len(cand) >= _MAX_CANDIDATES:
            break

    addrs = list(cand)
    if not addrs:
        return block, [], {}

    code_now = await chain.code_many(addrs, number)
    code_prev = await chain.code_many(addrs, number - 1)

    ts = int(block.get("timestamp", "0x0"), 16)
    deployments: list[DeploymentRecord] = []
    code_map: dict[str, str] = {}
    for addr, cn, cp in zip(addrs, code_now, code_prev):
        has_now = bool(cn) and cn != "0x"
        had_prev = bool(cp) and cp != "0x"
        if has_now and not had_prev:  # nato in questo blocco
            frm, txh, tidx, direct = cand[addr]
            code_map[addr] = cn
            deployments.append(
                DeploymentRecord(
                    chain_id=chain.cfg.id,
                    address=addr,
                    deployer=frm,
                    tx_hash=txh,
                    block_number=number,
                    block_hash=block["hash"],
                    block_timestamp=ts,
                    tx_index=tidx,
                    factory=None if direct else frm,
                    status_ok=True,
                )
            )
    return block, deployments, code_map

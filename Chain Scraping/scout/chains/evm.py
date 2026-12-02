"""Adapter EVM: l'unica cosa che sa parlare con un nodo.

Aggiungere una chain = aggiungere una entry in config/chains.yaml.
Un adapter nuovo serve solo se il RPC e' esotico (es. chain senza
eth_getBlockReceipts, dove si degrada al batch di receipt per tx).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from scout.chains.rpc import JsonRpc

# slot EIP-1967 / 1822 / beacon: letti in un solo batch
PROXY_SLOTS = {
    "eip1967_impl": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    "eip1967_admin": "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
    "eip1967_beacon": "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
    "eip1822_impl": "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7",
}


@dataclass(frozen=True)
class ChainConfig:
    id: int
    name: str
    rpc_url: str
    confirmations: int = 3
    has_block_receipts: bool = True
    eip6780: bool = True  # selfdestruct non distrugge piu' il codice
    block_time_s: float = 2.0


def _hex(n: int) -> str:
    return hex(n)


class EvmChain:
    def __init__(self, cfg: ChainConfig):
        self.cfg = cfg
        self.rpc = JsonRpc(cfg.rpc_url)

    async def aclose(self) -> None:
        await self.rpc.aclose()

    async def head(self) -> int:
        return int(await self.rpc.call("eth_blockNumber"), 16)

    async def block(self, number: int) -> dict[str, Any]:
        return await self.rpc.call("eth_getBlockByNumber", [_hex(number), False])

    async def receipts(self, number: int) -> list[dict[str, Any]]:
        if self.cfg.has_block_receipts:
            return await self.rpc.call("eth_getBlockReceipts", [_hex(number)]) or []
        return []

    async def receipts_fallback(self, tx_hashes: list[str]) -> list[dict[str, Any] | None]:
        if not tx_hashes:
            return []
        return await self.rpc.batch([("eth_getTransactionReceipt", [h]) for h in tx_hashes])

    async def code(self, address: str, block: int) -> str:
        return await self.rpc.call("eth_getCode", [address, _hex(block)]) or "0x"

    async def code_many(self, addresses: list[str], block: int) -> list[str]:
        if not addresses:
            return []
        res = await self.rpc.batch([("eth_getCode", [a, _hex(block)]) for a in addresses])
        return [r or "0x" for r in res]

    async def proxy_storage(self, address: str, block: int) -> dict[str, str]:
        res = await self.rpc.batch(
            [("eth_getStorageAt", [address, slot, _hex(block)]) for slot in PROXY_SLOTS.values()]
        )
        return {
            slot: (value or "0x" + "00" * 32)
            for slot, value in zip(PROXY_SLOTS.values(), res)
        }

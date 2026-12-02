"""CLI: `python -m scout.cli backfill --chain base --blocks 40 --out findings.jsonl`"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from scout.chains.evm import ChainConfig, EvmChain
from scout.contract.schema import Finding
from scout.pipeline import scan

CHAINS: dict[str, ChainConfig] = {
    # mainnet.base.org restituisce receipt SENZA contractAddress: inutilizzabile per i deploy
    "base": ChainConfig(
        id=8453, name="base", rpc_url="https://base-rpc.publicnode.com", confirmations=5
    ),
    "ethereum": ChainConfig(
        id=1, name="ethereum", rpc_url="https://eth.llamarpc.com", confirmations=3, block_time_s=12
    ),
}


def _writer(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = path.open("w", encoding="utf-8")

    async def write(finding: Finding) -> None:
        handle.write(finding.model_dump_json(by_alias=True) + "\n")

    return handle, write


async def _run(args: argparse.Namespace) -> int:
    cfg = CHAINS[args.chain]
    if args.rpc:
        cfg = ChainConfig(**{**cfg.__dict__, "rpc_url": args.rpc})

    chain = EvmChain(cfg)
    try:
        head = await chain.head()
        end = args.end or head - cfg.confirmations
        start = end - args.blocks + 1
        handle, sink = _writer(Path(args.out))
        try:
            stats = await scan(chain, start, end, sink if args.emit else None)
        finally:
            handle.close()
    finally:
        await chain.aclose()

    print(f"chain            {cfg.name} (id {cfg.id})")
    print(f"range            {start}..{end}  ({stats.blocks} blocchi, {stats.errors} errori)")
    print(f"tx               {stats.txs}")
    print(f"deployment       {stats.deployments}")
    print(f"con codice       {stats.analyzed}")
    print(f"finding emessi   {stats.findings}  -> {args.out}")
    print(f"latenza/blocco   p50 {stats.p50_ms} ms   p95 {stats.p95_ms} ms")
    if stats.by_rule:
        print("regole           " + ", ".join(f"{k}={v}" for k, v in sorted(stats.by_rule.items())))
    if stats.by_proxy:
        print("proxy            " + ", ".join(f"{k}={v}" for k, v in sorted(stats.by_proxy.items())))
    top = sorted(stats.by_compiler.items(), key=lambda kv: -kv[1])[:5]
    if top:
        print("compiler         " + ", ".join(f"{k}={v}" for k, v in top))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scout")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("backfill", help="analizza un range di blocchi passati")
    b.add_argument("--chain", default="base", choices=sorted(CHAINS))
    b.add_argument("--blocks", type=int, default=20)
    b.add_argument("--end", type=int, default=None)
    b.add_argument("--rpc", default=None)
    b.add_argument("--out", default="out/findings.jsonl")
    b.add_argument("--emit", action="store_true", help="scrive i finding su file")
    b.set_defaults(func=_run)

    args = p.parse_args(argv)
    return asyncio.run(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

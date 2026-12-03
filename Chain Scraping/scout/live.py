"""Watcher real-time: segue la testa di una o piu' chain e analizza i blocchi
appena confermati, man mano che arrivano.

E' un sottile anello di polling costruito sopra `pipeline.scan`: a ogni giro
calcola l'ultimo blocco confermato (head - confirmations) e, se e' avanzato,
scansiona solo i blocchi nuovi. Nessuna logica di analisi vive qui: quella resta
nel pipeline, cosi' backfill (passato) e watch (presente) condividono lo stesso
motore e le stesse regole.
"""

from __future__ import annotations

import asyncio
from typing import Awaitable, Callable

from scout.chains.evm import ChainConfig, EvmChain
from scout.contract.schema import Finding
from scout.pipeline import ScanStats, scan

OnFinding = Callable[[Finding], Awaitable[None]]
OnTick = Callable[[EvmChain, int, int, ScanStats], Awaitable[None]]


async def watch_chain(
    chain: EvmChain,
    on_finding: OnFinding | None = None,
    *,
    discover: str = "logs",
    concurrency: int = 4,
    poll_s: float | None = None,
    confirmations: int | None = None,
    on_tick: OnTick | None = None,
    stop: asyncio.Event | None = None,
    backfill: int = 0,
    max_ticks: int | None = None,
) -> int:
    """Segue `chain` finche' `stop` non viene settato (o per `max_ticks` giri).

    backfill: quanti blocchi dietro la testa partire al primo giro (0 = solo nuovi).
    max_ticks: per test/`--once`, si ferma dopo N giri produttivi. Ritorna l'ultimo
    blocco processato.
    """
    conf = confirmations if confirmations is not None else chain.cfg.confirmations
    poll = poll_s if poll_s is not None else max(2.0, chain.cfg.block_time_s)
    head = await chain.head()
    last = head - conf - max(0, backfill)
    ticks = 0

    while stop is None or not stop.is_set():
        head = await chain.head()
        end = head - conf
        if end > last:
            stats = await scan(chain, last + 1, end, on_finding,
                               discover=discover, concurrency=concurrency)
            if on_tick is not None:
                await on_tick(chain, last + 1, end, stats)
            last = end
            ticks += 1
            if max_ticks is not None and ticks >= max_ticks:
                return last
        if stop is not None:
            try:
                await asyncio.wait_for(stop.wait(), timeout=poll)
            except asyncio.TimeoutError:
                pass
        else:
            await asyncio.sleep(poll)
    return last


async def watch_many(
    configs: list[ChainConfig],
    on_finding: OnFinding | None = None,
    *,
    discover: str = "logs",
    concurrency: int = 4,
    poll_s: float | None = None,
    on_tick: OnTick | None = None,
    stop: asyncio.Event | None = None,
    backfill: int = 0,
    max_ticks: int | None = None,
) -> None:
    """Segue piu' chain in parallelo (un task per chain, RPC indipendenti)."""
    chains = [EvmChain(c) for c in configs]
    try:
        await asyncio.gather(*(
            watch_chain(c, on_finding, discover=discover, concurrency=concurrency,
                        poll_s=poll_s, on_tick=on_tick, stop=stop,
                        backfill=backfill, max_ticks=max_ticks)
            for c in chains
        ))
    finally:
        for c in chains:
            await c.aclose()

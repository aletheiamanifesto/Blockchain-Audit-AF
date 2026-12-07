"""Deep stage: aggancia il motore di analisi profonda `baaf` al fast path scout.

API pubblica:
  - run_deep(finding, cfg)        -> Finding arricchito (sincrono)
  - run_deep_many(findings, cfg)  -> list[Finding]
  - should_deep(finding)          -> bool (bucket DEEP/ALERT)
  - baaf_available()              -> bool
  - deep_sink(cfg, out)           -> sink async per scan(on_finding=...)
  - DeepConfig, DEEP_BUCKETS
"""

from __future__ import annotations

from typing import Awaitable, Callable

from scout.contract.schema import Finding

from .abi_stage import enrich_finding_abi, enrich_many_abi, fetch_runtime
from .bridge import (
    BAAF_CHAIN_MAP,
    DEEP_BUCKETS,
    DeepConfig,
    baaf_available,
    baaf_diagnostic,
    run_deep,
    run_deep_many,
    should_deep,
)

__all__ = [
    "BAAF_CHAIN_MAP",
    "DEEP_BUCKETS",
    "DeepConfig",
    "baaf_available",
    "baaf_diagnostic",
    "run_deep",
    "run_deep_many",
    "should_deep",
    "deep_sink",
    "enrich_finding_abi",
    "enrich_many_abi",
    "fetch_runtime",
]


def deep_sink(
    cfg: DeepConfig | None = None,
    out: Callable[[Finding], Awaitable[None]] | None = None,
) -> Callable[[Finding], Awaitable[None]]:
    """Crea un sink async da passare a `scan(on_finding=...)`.

    Per ogni finding emesso dal fast path: se e' in bucket DEEP/ALERT lo arricchisce
    col deep stage (run_deep gira in un thread per non bloccare l'event loop), poi
    inoltra il risultato a `out` (se fornito). I finding fuori bucket passano invariati.
    """
    import asyncio

    cfg = cfg or DeepConfig()

    async def sink(finding: Finding) -> None:
        if should_deep(finding):
            finding = await asyncio.to_thread(run_deep, finding, cfg)
        if out is not None:
            await out(finding)

    return sink

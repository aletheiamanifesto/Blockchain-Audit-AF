"""Client JSON-RPC con batch, retry e rate limit.

Perche' non web3.py: una chiamata per contratto invece di una per 50 e' la
differenza tra 300ms e 3s su un blocco con 40 deployment.
"""

from __future__ import annotations

import asyncio
import itertools
import json
from typing import Any

import httpx


class RpcError(RuntimeError):
    def __init__(self, code: int, message: str, method: str = "", data: Any = None):
        super().__init__(f"rpc {method} -> {code}: {message}")
        self.code = code
        self.message = message
        self.data = data  # per eth_call: i byte del revert (0x08c379a0...), evidenza


class JsonRpc:
    def __init__(
        self,
        url: str,
        *,
        timeout: float = 25.0,
        max_batch: int = 50,
        retries: int = 3,
        headers: dict[str, str] | None = None,
    ):
        self.url = url
        self.max_batch = max_batch
        self.retries = retries
        self._ids = itertools.count(1)
        self._client = httpx.AsyncClient(
            timeout=timeout,
            headers={"content-type": "application/json", **(headers or {})},
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "JsonRpc":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    async def _post(self, payload: Any) -> Any:
        delay = 0.4
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                r = await self._client.post(self.url, content=json.dumps(payload))
                if r.status_code in (429, 500, 502, 503, 504):
                    raise httpx.HTTPStatusError(
                        f"http {r.status_code}", request=r.request, response=r
                    )
                r.raise_for_status()
                return r.json()
            except Exception as exc:  # noqa: BLE001 - retry su tutto tranne il 4xx logico
                last = exc
                if attempt == self.retries:
                    break
                await asyncio.sleep(delay)
                delay *= 2
        raise RuntimeError(f"rpc {self.url} fallito: {last}")

    async def call(self, method: str, params: list[Any] | None = None) -> Any:
        body = {"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params or []}
        data = await self._post(body)
        if "error" in data:
            err = data["error"]
            raise RpcError(err.get("code", -1), err.get("message", ""), method, err.get("data"))
        return data.get("result")

    async def batch(self, calls: list[tuple[str, list[Any]]]) -> list[Any]:
        """Esegue in batch, preservando l'ordine. Divide se supera max_batch."""
        out: list[Any] = []
        for i in range(0, len(calls), self.max_batch):
            chunk = calls[i : i + self.max_batch]
            body = [
                {"jsonrpc": "2.0", "id": next(self._ids), "method": m, "params": p}
                for m, p in chunk
            ]
            data = await self._post(body)
            by_id = {item["id"]: item for item in data}
            for req in body:
                item = by_id.get(req["id"], {})
                if "error" in item:
                    out.append(None)  # un fallimento non deve uccidere il batch
                else:
                    out.append(item.get("result"))
        return out

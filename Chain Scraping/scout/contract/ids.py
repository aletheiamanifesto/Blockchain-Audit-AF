"""Identificatori deterministici.

finding_id  : stabile per sempre (chain, address, rule)  -> upsert lato consumer
family_key  : raggruppa famiglie di bytecode              -> deduplica
event_id    : ULID per consegna                           -> dedup sul filo
"""

from __future__ import annotations

import hashlib
import os
import time

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _b32(value: int, length: int) -> str:
    out = []
    for _ in range(length):
        out.append(_CROCKFORD[value & 0x1F])
        value >>= 5
    return "".join(reversed(out))


def ulid(now_ms: int | None = None) -> str:
    """ULID: 48 bit di timestamp + 80 bit di random, ordinabile per tempo."""
    ms = now_ms if now_ms is not None else int(time.time() * 1000)
    rand = int.from_bytes(os.urandom(10), "big")
    return _b32(ms, 10) + _b32(rand, 16)


def finding_id(chain_id: int, address: str, rule_id: str) -> str:
    """Stesso contratto + stessa regola => stesso id, anche dopo un re-emit."""
    key = f"{chain_id}:{address.lower()}:{rule_id}"
    return "0x" + hashlib.sha256(key.encode()).hexdigest()[:32]


def family_key(code_hash_skeleton: str) -> str:
    """Chiave di famiglia: la skeleton hash, gia' normalizzata a monte."""
    return code_hash_skeleton.lower()


def event_id() -> str:
    return ulid()

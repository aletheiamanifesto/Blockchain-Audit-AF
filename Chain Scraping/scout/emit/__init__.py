"""Emissione dei finding: outbox durabile, sink Redis, dedup, adattatore per il pipeline."""
from .dedup import event_is_new, skeleton_is_new
from .outbox import emit, publish_pending, store_sink
from .sink_redis import GROUP, STREAM, RedisSink

__all__ = [
    "emit", "publish_pending", "store_sink",
    "RedisSink", "STREAM", "GROUP",
    "event_is_new", "skeleton_is_new",
]

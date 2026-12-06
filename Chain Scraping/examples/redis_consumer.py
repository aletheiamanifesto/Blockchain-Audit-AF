"""Consumer minimale: legge i finding da Redis e li stampa (DoD 7).

    python examples/redis_consumer.py              # redis://localhost:6379
Idempotente sui restart via dedup event_id (livello 3)."""
import os, redis
from scout.emit.sink_redis import RedisSink, GROUP
from scout.emit.dedup import event_is_new

r = redis.Redis.from_url(os.getenv("REDIS_URL", "redis://localhost:6379"))
sink = RedisSink(r); sink.ensure_group(GROUP)
while True:
    for sid, ev in sink.read(GROUP, consumer="demo", count=10, block_ms=5000):
        if event_is_new(r, ev["event_id"]):            # salta i gia' visti
            print(ev["finding_id"], ev["score"]["value"], ev["chain"]["name"])
        sink.ack(sid, GROUP)

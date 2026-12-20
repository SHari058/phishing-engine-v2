import json
import time
from typing import Any
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger("cache")


class CacheBackend:
    """Uses Redis when reachable; gracefully falls back to an in-memory TTL dict."""

    def __init__(self, redis_url: str | None = None):
        self.redis_url = redis_url or settings.redis_url
        self._memory: dict[str, tuple[float, str]] = {}
        self._redis = None
        self._redis_checked = False

    async def _get_redis(self):
        if self._redis_checked:
            return self._redis
        self._redis_checked = True
        try:
            import redis.asyncio as aioredis
            client = aioredis.from_url(self.redis_url, decode_responses=True, socket_connect_timeout=1.0)
            await client.ping()
            self._redis = client
            logger.info("Connected to Redis cache")
        except Exception:
            logger.info("Redis unavailable; using in-memory TTL cache fallback")
            self._redis = None
        return self._redis

    async def get_json(self, key: str) -> Any | None:
        r = await self._get_redis()
        if r is not None:
            raw = await r.get(key)
            return json.loads(raw) if raw else None
        entry = self._memory.get(key)
        if not entry:
            return None
        expires_at, raw = entry
        if time.time() > expires_at:
            self._memory.pop(key, None)
            return None
        return json.loads(raw)

    async def set_json(self, key: str, value: Any, ttl_seconds: int = 300) -> None:
        raw = json.dumps(value)
        r = await self._get_redis()
        if r is not None:
            await r.setex(key, ttl_seconds, raw)
            return
        self._memory[key] = (time.time() + ttl_seconds, raw)

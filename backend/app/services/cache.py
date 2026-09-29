"""
Redis caching service (Layer 4: Data Service Layer).

Provides a thin async wrapper around redis-py used to cache normalized CVE
records (fast path, TTL 24h) ahead of the PostgreSQL persistent cache, and
to cache CVE keyword-search results briefly to reduce NVD API pressure.
"""
from __future__ import annotations

import json
from typing import Any, Optional

import redis.asyncio as redis

from app.core.config import get_settings
from app.core.logging_config import get_logger

logger = get_logger(__name__)
settings = get_settings()

_redis_client: Optional[redis.Redis] = None


def get_redis() -> redis.Redis:
    global _redis_client
    if _redis_client is None:
        _redis_client = redis.from_url(settings.REDIS_URL, decode_responses=True)
    return _redis_client


class CacheService:
    def __init__(self, client: Optional[redis.Redis] = None) -> None:
        self.client = client or get_redis()
        self.ttl = settings.CVE_CACHE_TTL_SECONDS

    async def get_json(self, key: str) -> Optional[Any]:
        try:
            raw = await self.client.get(key)
        except Exception as exc:  # noqa: BLE001
            logger.warning("redis_get_failed", key=key, error=str(exc))
            return None
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None

    async def set_json(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        try:
            await self.client.set(key, json.dumps(value, default=str), ex=ttl or self.ttl)
        except Exception as exc:  # noqa: BLE001
            logger.warning("redis_set_failed", key=key, error=str(exc))

    async def delete(self, key: str) -> None:
        try:
            await self.client.delete(key)
        except Exception as exc:  # noqa: BLE001
            logger.warning("redis_delete_failed", key=key, error=str(exc))

    async def ping(self) -> bool:
        try:
            return bool(await self.client.ping())
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def cve_key(cve_id: str) -> str:
        return f"cve:{cve_id.upper()}"

    @staticmethod
    def search_key(query: str, limit: int) -> str:
        normalized = query.strip().lower()
        return f"search:{limit}:{normalized}"

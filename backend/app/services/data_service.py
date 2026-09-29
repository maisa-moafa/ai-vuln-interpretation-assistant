"""
Data Service Layer orchestration (Layer 4).

Implements pipeline Stage S3 ("Data Retrieval") from report Table 9: check
the Redis fast-cache, then the PostgreSQL local cache (TTL 24h per section
3.12), and only fall through to a live NVD REST API v2 call on a cache
miss or stale entry - then writes back through both cache tiers.
"""
from __future__ import annotations

import datetime
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.logging_config import get_logger
from app.db.models import CVECache
from app.services.cache import CacheService
from app.services.nvd_client import NvdClient, NvdNotFoundError, normalize_cve_record

logger = get_logger(__name__)
settings = get_settings()


def _parse_dt(value: Any) -> Optional[datetime.datetime]:
    if not value:
        return None
    if isinstance(value, datetime.datetime):
        return value
    try:
        return datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


class DataService:
    def __init__(self, db: AsyncSession, cache: CacheService | None = None, nvd: NvdClient | None = None) -> None:
        self.db = db
        self.cache = cache or CacheService()
        self.nvd = nvd or NvdClient()

    async def _upsert_cache_row(self, normalized: dict[str, Any]) -> CVECache:
        result = await self.db.execute(select(CVECache).where(CVECache.cve_id == normalized["cve_id"]))
        row = result.scalar_one_or_none()
        if row is None:
            row = CVECache(cve_id=normalized["cve_id"])
            self.db.add(row)

        row.description = normalized["description"]
        row.cvss_version = normalized["cvss_version"]
        row.cvss_vector = normalized["cvss_vector"]
        row.cvss_base_score = normalized["cvss_base_score"]
        row.cvss_severity = normalized["cvss_severity"]
        row.cwe_ids = normalized["cwe_ids"]
        row.cpe_configurations = normalized["cpe_configurations"]
        row.references = normalized["references"]
        row.published_date = _parse_dt(normalized["published_date"])
        row.last_modified_date = _parse_dt(normalized["last_modified_date"])
        row.raw_json = normalized["raw_json"]
        row.cached_at = datetime.datetime.now(datetime.timezone.utc)

        await self.db.commit()
        await self.db.refresh(row)
        return row

    @staticmethod
    def _row_to_dict(row: CVECache) -> dict[str, Any]:
        return {
            "cve_id": row.cve_id,
            "description": row.description,
            "cvss_version": row.cvss_version,
            "cvss_vector": row.cvss_vector,
            "cvss_base_score": row.cvss_base_score,
            "cvss_severity": row.cvss_severity,
            "cwe_ids": row.cwe_ids or [],
            "cpe_configurations": row.cpe_configurations or [],
            "references": row.references or [],
            "published_date": row.published_date,
            "last_modified_date": row.last_modified_date,
            "raw_json": row.raw_json or {},
        }

    async def get_cve(self, cve_id: str, force_refresh: bool = False) -> tuple[dict[str, Any], str]:
        """Returns (normalized_record, source) where source in
        {'redis_cache', 'db_cache', 'nvd_api'}."""
        cve_id = cve_id.upper()

        if not force_refresh:
            cached = await self.cache.get_json(CacheService.cve_key(cve_id))
            if cached is not None:
                return cached, "redis_cache"

            result = await self.db.execute(select(CVECache).where(CVECache.cve_id == cve_id))
            row = result.scalar_one_or_none()
            if row is not None and not row.is_expired(settings.CVE_CACHE_TTL_SECONDS):
                normalized = self._row_to_dict(row)
                await self.cache.set_json(CacheService.cve_key(cve_id), normalized)
                return normalized, "db_cache"

        raw_cve = await self.nvd.get_cve(cve_id)
        if raw_cve is None:
            raise NvdNotFoundError(f"{cve_id} was not found in the NVD database")

        normalized = normalize_cve_record(raw_cve)
        await self._upsert_cache_row(normalized)
        await self.cache.set_json(CacheService.cve_key(cve_id), normalized)
        return normalized, "nvd_api"

    async def search_cves(self, keyword: str, limit: int = 10) -> list[dict[str, Any]]:
        cache_key = CacheService.search_key(keyword, limit)
        cached = await self.cache.get_json(cache_key)
        if cached is not None:
            return cached

        raw_results = await self.nvd.search_by_keyword(keyword, results_per_page=limit)
        normalized_results = [normalize_cve_record(cve) for cve in raw_results]

        for normalized in normalized_results:
            await self._upsert_cache_row(normalized)

        await self.cache.set_json(cache_key, normalized_results, ttl=60 * 30)
        return normalized_results

    async def cached_cve_count(self) -> int:
        from sqlalchemy import func

        result = await self.db.execute(select(func.count()).select_from(CVECache))
        return int(result.scalar_one())

    async def most_recent_sync(self) -> Optional[datetime.datetime]:
        from sqlalchemy import func

        result = await self.db.execute(select(func.max(CVECache.cached_at)))
        return result.scalar_one_or_none()

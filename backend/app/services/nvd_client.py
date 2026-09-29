"""
NIST NVD REST API v2 client (Layer 4: Data Service Layer).

Implements real HTTP integration against https://services.nvd.nist.gov, per
report section 3.11 ("NIST NVD REST API v2.0: Real-time CVE data
retrieval") -- no mocked/fake responses. Handles NVD's published rate
limits (5 requests / 30s without an API key, 50 requests / 30s with one)
via retry-with-backoff.
"""
from __future__ import annotations

import datetime
from typing import Any, Optional

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from app.core.config import get_settings
from app.core.logging_config import get_logger

logger = get_logger(__name__)
settings = get_settings()


class NvdApiError(Exception):
    """Raised when the NVD API cannot fulfil a request."""


class NvdRateLimitError(NvdApiError):
    pass


class NvdNotFoundError(NvdApiError):
    pass


class NvdClient:
    def __init__(self) -> None:
        self.base_url = settings.NVD_API_BASE_URL
        self.timeout = settings.NVD_REQUEST_TIMEOUT_SECONDS
        self.api_key = settings.NVD_API_KEY

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "User-Agent": "AI-Vuln-Assistant/1.0"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    @retry(
        retry=retry_if_exception_type(NvdRateLimitError),
        wait=wait_exponential(multiplier=2, min=2, max=30),
        stop=stop_after_attempt(4),
        reraise=True,
    )
    async def _get(self, params: dict[str, Any]) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.get(self.base_url, params=params, headers=self._headers())

        if response.status_code == 403 or response.status_code == 429:
            logger.warning("nvd_rate_limited", status=response.status_code)
            raise NvdRateLimitError("NVD API rate limit encountered")
        if response.status_code == 404:
            raise NvdNotFoundError("Requested resource not found on NVD")
        if response.status_code >= 400:
            raise NvdApiError(f"NVD API returned HTTP {response.status_code}: {response.text[:300]}")

        try:
            return response.json()
        except ValueError as exc:
            raise NvdApiError("NVD API returned a non-JSON response") from exc

    async def check_reachable(self) -> bool:
        try:
            await self._get({"resultsPerPage": 1})
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning("nvd_health_check_failed", error=str(exc))
            return False

    async def get_cve(self, cve_id: str) -> Optional[dict[str, Any]]:
        data = await self._get({"cveId": cve_id.upper()})
        vulnerabilities = data.get("vulnerabilities", [])
        if not vulnerabilities:
            return None
        return vulnerabilities[0]["cve"]

    async def search_by_keyword(self, keyword: str, results_per_page: int = 5) -> list[dict[str, Any]]:
        data = await self._get(
            {"keywordSearch": keyword, "resultsPerPage": min(results_per_page, 20)}
        )
        vulnerabilities = data.get("vulnerabilities", [])
        return [v["cve"] for v in vulnerabilities]

    async def get_recently_modified(self, hours: int = 24, results_per_page: int = 200) -> list[dict[str, Any]]:
        """Used by the FR-10 scheduled sync job to refresh the local cache."""
        end = datetime.datetime.now(datetime.timezone.utc)
        start = end - datetime.timedelta(hours=hours)
        data = await self._get(
            {
                "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "resultsPerPage": min(results_per_page, 2000),
            }
        )
        vulnerabilities = data.get("vulnerabilities", [])
        return [v["cve"] for v in vulnerabilities]


def normalize_cve_record(cve: dict[str, Any]) -> dict[str, Any]:
    """Flatten a raw NVD CVE JSON object into the fields our system stores."""
    cve_id = cve.get("id", "")

    description = ""
    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            description = desc.get("value", "")
            break

    metrics = cve.get("metrics", {})
    cvss_version = None
    cvss_vector = None
    cvss_base_score = None
    cvss_severity = None

    for metric_key, version_label in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(metric_key)
        if entries:
            entry = entries[0]
            cvss_data = entry.get("cvssData", {})
            cvss_version = version_label
            cvss_vector = cvss_data.get("vectorString")
            cvss_base_score = cvss_data.get("baseScore")
            cvss_severity = cvss_data.get("baseSeverity") or entry.get("baseSeverity")
            break

    cwe_ids: list[str] = []
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            if desc.get("lang") == "en" and desc.get("value", "").startswith("CWE-"):
                cwe_ids.append(desc["value"])

    cpe_configs: list[str] = []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                if cpe_match.get("vulnerable") and cpe_match.get("criteria"):
                    cpe_configs.append(cpe_match["criteria"])

    references = [
        {"url": ref.get("url"), "source": ref.get("source"), "tags": ref.get("tags", [])}
        for ref in cve.get("references", [])
    ]

    return {
        "cve_id": cve_id,
        "description": description,
        "cvss_version": cvss_version,
        "cvss_vector": cvss_vector,
        "cvss_base_score": cvss_base_score,
        "cvss_severity": cvss_severity,
        "cwe_ids": cwe_ids,
        "cpe_configurations": cpe_configs[:25],
        "references": references[:25],
        "published_date": cve.get("published"),
        "last_modified_date": cve.get("lastModified"),
        "raw_json": cve,
    }

"""
Shared pytest fixtures.

Test strategy (report section 3.16 / Table 7 NFR-07: "Modular, documented
codebase ... Code coverage >= 80%"):
  - The database is an in-memory SQLite instance (via aiosqlite) created
    fresh for every test function, exercised through the *real* SQLAlchemy
    models/queries used in production.
  - The NVD API and the LLM provider are the only two components mocked,
    since they are third-party network services outside the system's
    control; every mock returns data shaped exactly like the real
    contracts (NVD CVE JSON, AICompletion) so the code under test is
    identical to production.
"""
from __future__ import annotations

import os

os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-not-for-production")
os.environ.setdefault("AI_PROVIDER", "openai")
os.environ.setdefault("OPENAI_API_KEY", "test-key")
os.environ.setdefault("NVD_SYNC_ENABLED", "false")
os.environ.setdefault("ENVIRONMENT", "testing")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///:memory:")

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.db.base import Base
from app.db import models  # noqa: F401  (register models on metadata)
from app.db.session import get_db

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"


@pytest_asyncio.fixture
async def db_engine():
    engine = create_async_engine(TEST_DATABASE_URL, poolclass=StaticPool, connect_args={"check_same_thread": False})
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def db_session(db_engine):
    session_factory = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session


@pytest_asyncio.fixture
async def app_client(db_session, monkeypatch):
    from app.main import app

    async def _get_test_db():
        yield db_session

    app.dependency_overrides[get_db] = _get_test_db

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client

    app.dependency_overrides.clear()


@pytest.fixture
def mock_ai_engine(monkeypatch):
    """Patches AIEngine.complete so tests never call a real LLM provider."""
    from app.services.ai_engine import AICompletion

    async def fake_complete(self, system_prompt: str, user_prompt: str, max_tokens: int = 700):
        if "SEVERITY SUMMARY" in user_prompt:
            text = "This is a deterministic test severity summary describing the CVSS score and its drivers."
        elif "TECHNICAL ANALYSIS" in user_prompt:
            text = "This is a deterministic test technical analysis describing the vulnerability mechanism."
        elif "REMEDIATION GUIDE" in user_prompt:
            text = "1. Upgrade to the patched version.\n2. Verify the fix with a scan."
        elif "numbered list" in user_prompt and "candidate" in user_prompt.lower():
            text = "1. Strong keyword overlap with the CVE description.\n2. Partial match on affected component."
        else:
            text = "This vulnerability falls under this OWASP category because of its root cause."
        return AICompletion(text=text, provider="openai", model="gpt-4-turbo-test")

    from app.services.ai_engine import AIEngine

    monkeypatch.setattr(AIEngine, "complete", fake_complete)


SAMPLE_NVD_CVE = {
    "id": "CVE-2021-44228",
    "descriptions": [
        {
            "lang": "en",
            "value": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP "
            "and other JNDI related endpoints, enabling remote code execution.",
        }
    ],
    "metrics": {
        "cvssMetricV31": [
            {
                "cvssData": {
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "baseScore": 10.0,
                    "baseSeverity": "CRITICAL",
                },
                "baseSeverity": "CRITICAL",
            }
        ]
    },
    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-917"}]}],
    "configurations": [
        {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
                        }
                    ]
                }
            ]
        }
    ],
    "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html", "source": "apache.org", "tags": []}],
    "published": "2021-12-10T10:15:00.000",
    "lastModified": "2024-01-01T00:00:00.000",
}


@pytest.fixture
def mock_nvd_client(monkeypatch):
    from app.services.nvd_client import NvdClient, NvdNotFoundError

    async def fake_get_cve(self, cve_id: str):
        if cve_id.upper() == "CVE-2021-44228":
            return SAMPLE_NVD_CVE
        return None

    async def fake_search(self, keyword: str, results_per_page: int = 5):
        return [SAMPLE_NVD_CVE]

    async def fake_recently_modified(self, hours: int = 24, results_per_page: int = 200):
        return [SAMPLE_NVD_CVE]

    async def fake_reachable(self):
        return True

    monkeypatch.setattr(NvdClient, "get_cve", fake_get_cve)
    monkeypatch.setattr(NvdClient, "search_by_keyword", fake_search)
    monkeypatch.setattr(NvdClient, "get_recently_modified", fake_recently_modified)
    monkeypatch.setattr(NvdClient, "check_reachable", fake_reachable)


@pytest.fixture
def mock_cache(monkeypatch):
    """Redis is optional for correctness tests: fall back to a no-op cache."""
    from app.services.cache import CacheService

    async def fake_get_json(self, key: str):
        return None

    async def fake_set_json(self, key: str, value, ttl=None):
        return None

    async def fake_ping(self):
        return True

    monkeypatch.setattr(CacheService, "get_json", fake_get_json)
    monkeypatch.setattr(CacheService, "set_json", fake_set_json)
    monkeypatch.setattr(CacheService, "ping", fake_ping)


@pytest_asyncio.fixture
async def registered_user_tokens(app_client):
    response = await app_client.post(
        "/api/auth/register",
        json={"email": "admin@example.com", "full_name": "Admin User", "password": "SuperSecret123"},
    )
    assert response.status_code == 201
    return response.json()


@pytest_asyncio.fixture
async def auth_headers(registered_user_tokens):
    return {"Authorization": f"Bearer {registered_user_tokens['access_token']}"}

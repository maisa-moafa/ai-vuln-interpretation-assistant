"""
Integration tests for the core interpretation pipeline (FR-01 through
FR-07). The NVD API and the LLM provider are mocked (see conftest.py);
everything else - routing, auth, CVSS scoring, OWASP mapping, DB
persistence, PDF/JSON export - runs for real.
"""
import pytest

pytestmark = pytest.mark.asyncio


async def test_analyze_by_cve_id_returns_full_report(app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache):
    response = await app_client.post(
        "/api/vulnerabilities/analyze",
        headers=auth_headers,
        json={
            "query": "CVE-2021-44228",
            "technology_stack": "Apache Log4j 2.14.1",
            "analysis_depth": "full",
            "include_owasp_mapping": True,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["cve_id"] == "CVE-2021-44228"
    assert body["cvss"]["base_score"] == 10.0
    assert body["cvss"]["severity"] == "Critical"
    assert body["severity_summary"]
    assert body["technical_analysis"]
    assert body["remediation_guide"]
    assert body["owasp_mapping"]["category_id"] == "A03:2021"  # CWE-917 -> Injection


async def test_analyze_unknown_cve_returns_404(app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache):
    response = await app_client.post(
        "/api/vulnerabilities/analyze",
        headers=auth_headers,
        json={"query": "CVE-1999-0001", "analysis_depth": "summary", "include_owasp_mapping": False},
    )
    assert response.status_code == 404


async def test_analyze_cvss_vector_directly(app_client, auth_headers, mock_ai_engine):
    response = await app_client.post(
        "/api/vulnerabilities/analyze",
        headers=auth_headers,
        json={
            "query": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "analysis_depth": "summary",
            "include_owasp_mapping": False,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["cve_id"] is None
    assert body["cvss"]["base_score"] == 9.8
    assert body["cvss"]["severity"] == "Critical"


async def test_analyze_summary_depth_skips_technical_and_remediation(
    app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache
):
    response = await app_client.post(
        "/api/vulnerabilities/analyze",
        headers=auth_headers,
        json={"query": "CVE-2021-44228", "analysis_depth": "summary", "include_owasp_mapping": False},
    )
    body = response.json()
    assert "Not requested" in body["technical_analysis"]
    assert "Not requested" in body["remediation_guide"]
    assert body["severity_summary"] and "Not requested" not in body["severity_summary"]


async def test_search_returns_ranked_matches(app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache):
    response = await app_client.post(
        "/api/vulnerabilities/search",
        headers=auth_headers,
        json={"query": "remote code execution log4j JNDI", "limit": 3},
    )
    assert response.status_code == 200
    body = response.json()
    assert len(body["matches"]) >= 1
    assert body["matches"][0]["cve_id"] == "CVE-2021-44228"
    assert 0.0 <= body["matches"][0]["confidence"] <= 1.0


async def test_cvss_explain_endpoint(app_client, auth_headers):
    response = await app_client.post(
        "/api/vulnerabilities/cvss/explain",
        headers=auth_headers,
        json={"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    )
    assert response.status_code == 200
    assert response.json()["base_score"] == 9.8


async def test_cvss_explain_rejects_invalid_vector(app_client, auth_headers):
    response = await app_client.post(
        "/api/vulnerabilities/cvss/explain",
        headers=auth_headers,
        json={"cvss_vector": "CVSS:3.1/AV:N/AC:L"},
    )
    assert response.status_code == 422


async def test_analyze_requires_authentication(app_client):
    response = await app_client.post(
        "/api/vulnerabilities/analyze", json={"query": "CVE-2021-44228", "analysis_depth": "summary"}
    )
    assert response.status_code == 401

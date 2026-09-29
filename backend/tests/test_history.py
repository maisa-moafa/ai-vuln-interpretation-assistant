"""Integration tests for FR-08 (Query History) and FR-07 (Export Report)."""
import pytest

pytestmark = pytest.mark.asyncio


async def _analyze(app_client, auth_headers):
    return await app_client.post(
        "/api/vulnerabilities/analyze",
        headers=auth_headers,
        json={
            "query": "CVE-2021-44228",
            "analysis_depth": "full",
            "include_owasp_mapping": True,
        },
    )


async def test_history_list_contains_analyzed_report(
    app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache
):
    analyze_response = await _analyze(app_client, auth_headers)
    assert analyze_response.status_code == 200
    report_id = analyze_response.json()["id"]

    history_response = await app_client.get("/api/history", headers=auth_headers)
    assert history_response.status_code == 200
    body = history_response.json()
    assert body["total"] >= 1
    assert any(item["id"] == report_id for item in body["items"])


async def test_history_pagination_fields(app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache):
    await _analyze(app_client, auth_headers)
    response = await app_client.get("/api/history?page=1&page_size=1", headers=auth_headers)
    body = response.json()
    assert body["page"] == 1
    assert body["page_size"] == 1
    assert len(body["items"]) <= 1


async def test_export_json(app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache):
    analyze_response = await _analyze(app_client, auth_headers)
    report_id = analyze_response.json()["id"]

    response = await app_client.get(f"/api/history/{report_id}/export?format=json", headers=auth_headers)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["cve_id"] == "CVE-2021-44228"


async def test_export_pdf(app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache):
    analyze_response = await _analyze(app_client, auth_headers)
    report_id = analyze_response.json()["id"]

    response = await app_client.get(f"/api/history/{report_id}/export?format=pdf", headers=auth_headers)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content[:4] == b"%PDF"


async def test_other_users_cannot_read_each_others_reports(
    app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache
):
    analyze_response = await _analyze(app_client, auth_headers)
    report_id = analyze_response.json()["id"]

    other = await app_client.post(
        "/api/auth/register",
        json={"email": "other@example.com", "full_name": "Other", "password": "SuperSecret123"},
    )
    other_headers = {"Authorization": f"Bearer {other.json()['access_token']}"}

    response = await app_client.get(f"/api/history/{report_id}", headers=other_headers)
    assert response.status_code == 403


async def test_nonexistent_report_returns_404(app_client, auth_headers):
    response = await app_client.get("/api/history/does-not-exist", headers=auth_headers)
    assert response.status_code == 404

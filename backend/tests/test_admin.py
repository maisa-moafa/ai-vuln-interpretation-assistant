"""Integration tests for admin routes (user management, audit logs, sync)."""
import pytest

pytestmark = pytest.mark.asyncio


async def test_admin_sees_audit_logs_after_login(app_client, auth_headers):
    response = await app_client.get("/api/admin/audit-logs", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["total"] >= 1  # at least the registration/login events


async def test_admin_can_change_user_role(app_client, auth_headers):
    reg = await app_client.post(
        "/api/auth/register",
        json={"email": "analyst@example.com", "full_name": "A", "password": "SuperSecret123"},
    )
    user_id = reg.json()["user"]["id"]

    response = await app_client.patch(
        f"/api/admin/users/{user_id}/role", headers=auth_headers, json={"role": "viewer"}
    )
    assert response.status_code == 200
    assert response.json()["role"] == "viewer"


async def test_admin_cannot_deactivate_self(app_client, auth_headers, registered_user_tokens):
    admin_id = registered_user_tokens["user"]["id"]
    response = await app_client.patch(f"/api/admin/users/{admin_id}/deactivate", headers=auth_headers)
    assert response.status_code == 400


async def test_trigger_sync(app_client, auth_headers, mock_nvd_client):
    response = await app_client.post("/api/admin/sync", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["cves_refreshed"] >= 1


async def test_system_status_endpoint(app_client, mock_nvd_client, mock_cache):
    response = await app_client.get("/api/system/status")
    assert response.status_code == 200
    body = response.json()
    assert body["nvd_api_reachable"] is True
    assert "ai_provider" in body

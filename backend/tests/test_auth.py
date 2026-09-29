"""Integration tests for authentication & RBAC (FR-09)."""
import pytest

pytestmark = pytest.mark.asyncio


async def test_first_registered_user_becomes_admin(app_client):
    response = await app_client.post(
        "/api/auth/register",
        json={"email": "first@example.com", "full_name": "First User", "password": "SuperSecret123"},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["user"]["role"] == "admin"
    assert "access_token" in body and "refresh_token" in body


async def test_second_registered_user_is_analyst(app_client, registered_user_tokens):
    response = await app_client.post(
        "/api/auth/register",
        json={"email": "second@example.com", "full_name": "Second User", "password": "SuperSecret123"},
    )
    assert response.status_code == 201
    assert response.json()["user"]["role"] == "analyst"


async def test_duplicate_registration_rejected(app_client, registered_user_tokens):
    response = await app_client.post(
        "/api/auth/register",
        json={"email": "admin@example.com", "full_name": "Dup", "password": "SuperSecret123"},
    )
    assert response.status_code == 409


async def test_login_with_wrong_password_fails(app_client, registered_user_tokens):
    response = await app_client.post(
        "/api/auth/login", json={"email": "admin@example.com", "password": "WrongPassword"}
    )
    assert response.status_code == 401


async def test_login_success_returns_tokens(app_client, registered_user_tokens):
    response = await app_client.post(
        "/api/auth/login", json={"email": "admin@example.com", "password": "SuperSecret123"}
    )
    assert response.status_code == 200
    assert "access_token" in response.json()


async def test_me_requires_authentication(app_client):
    response = await app_client.get("/api/auth/me")
    assert response.status_code == 401


async def test_me_returns_current_user(app_client, auth_headers):
    response = await app_client.get("/api/auth/me", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["email"] == "admin@example.com"


async def test_non_admin_cannot_access_admin_routes(app_client):
    reg = await app_client.post(
        "/api/auth/register",
        json={"email": "u1@example.com", "full_name": "U1", "password": "SuperSecret123"},
    )
    tokens = reg.json()
    reg2 = await app_client.post(
        "/api/auth/register",
        json={"email": "u2@example.com", "full_name": "U2", "password": "SuperSecret123"},
    )
    analyst_headers = {"Authorization": f"Bearer {reg2.json()['access_token']}"}
    response = await app_client.get("/api/admin/users", headers=analyst_headers)
    assert response.status_code == 403


async def test_admin_can_list_users(app_client, auth_headers):
    response = await app_client.get("/api/admin/users", headers=auth_headers)
    assert response.status_code == 200
    assert len(response.json()) >= 1

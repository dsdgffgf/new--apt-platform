"""
API integration tests — httpx.AsyncClient + ASGITransport.

Tests auth guards, task CRUD, and health endpoint.
"""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

# Override env before app import to avoid side-effects
import os as _os
_os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
_os.environ["AUTH_WHITELIST"] = "sk-test-token"
_os.environ["BYPASS_AUTH"] = "false"

from main import app  # noqa: E402


@pytest_asyncio.fixture
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture
def auth_headers():
    return {"Authorization": "Bearer sk-test-token"}


# ═══════════════════════════════════════════════════════════════════════════════
# Health
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_health_returns_ok(client: AsyncClient):
    res = await client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] in ("ok", "degraded")
    assert "database" in data
    assert "redis" in data


# ═══════════════════════════════════════════════════════════════════════════════
# Auth guards
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_no_token_returns_403(client: AsyncClient):
    res = await client.get("/api/v1/tasks/")
    assert res.status_code == 403


@pytest.mark.asyncio
async def test_bad_token_returns_403(client: AsyncClient):
    res = await client.get(
        "/api/v1/tasks/", headers={"Authorization": "Bearer wrong-token"}
    )
    assert res.status_code == 403


@pytest.mark.asyncio
async def test_valid_token_returns_ok(client: AsyncClient, auth_headers):
    res = await client.get("/api/v1/tasks/", headers=auth_headers)
    assert res.status_code == 200
    assert isinstance(res.json(), list)


@pytest.mark.asyncio
async def test_settings_requires_auth(client: AsyncClient):
    res = await client.get("/api/v1/settings")
    assert res.status_code == 403


@pytest.mark.asyncio
async def test_settings_with_auth(client: AsyncClient, auth_headers):
    res = await client.get("/api/v1/settings", headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert "llm" in data
    assert "auth_whitelist" in data


@pytest.mark.asyncio
async def test_nonexistent_report_returns_404(client: AsyncClient, auth_headers):
    res = await client.get("/api/v1/tasks/nonexistent/report", headers=auth_headers)
    assert res.status_code == 404


# ═══════════════════════════════════════════════════════════════════════════════
# Task CRUD (read-only — no background execution in tests)
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_list_tasks_empty(client: AsyncClient, auth_headers):
    res = await client.get("/api/v1/tasks/", headers=auth_headers)
    assert res.status_code == 200
    assert isinstance(res.json(), list)


@pytest.mark.asyncio
async def test_warroom_overview(client: AsyncClient, auth_headers):
    res = await client.get("/api/v1/warroom/overview", headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert "active_task_count" in data
    assert "total_completed" in data


@pytest.mark.asyncio
async def test_pdf_report_nonexistent_returns_404(client: AsyncClient, auth_headers):
    res = await client.post(
        "/api/v1/tasks/nonexistent/report/pdf",
        headers={**auth_headers, "Content-Type": "application/json"},
        json={},
    )
    assert res.status_code == 404


# ═══════════════════════════════════════════════════════════════════════════════
# Rate limiting (basic smoke test)
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_rate_limit_header_on_request(client: AsyncClient, auth_headers):
    res = await client.get("/api/v1/tasks/", headers=auth_headers)
    assert res.status_code == 200
    # X-Request-ID should be present
    assert "x-request-id" in res.headers

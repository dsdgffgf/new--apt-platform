"""
Test RBAC models, token hashing, UserContext, and scoped queries.

Uses SQLite in-memory DB — no external deps.
"""
import hashlib

import pytest
from sqlmodel import select, SQLModel
from sqlalchemy.ext.asyncio import create_async_engine

from api.routes.tasks import UserContext, _hash_token, scoped_query
from core.config import settings
from db.models import Tenant, User, ApiToken, Task


class TestTokenHashing:
    def test_hash_is_pbkdf2_hex(self):
        h = _hash_token("test-token")
        assert len(h) == 64  # PBKDF2-HMAC-SHA256 produces 64 hex chars
        # Must NOT be plain SHA256 (PBKDF2 uses salt + 100k iterations)
        assert h != hashlib.sha256(b"test-token").hexdigest()

    def test_different_tokens_produce_different_hashes(self):
        assert _hash_token("a") != _hash_token("b")


class TestUserContext:
    def test_defaults(self):
        ctx = UserContext(token="sk-abc")
        assert ctx.token == "sk-abc"
        assert ctx.role == "operator"
        assert ctx.user_id == ""
        assert ctx.tenant_id == ""

    def test_full_context(self):
        ctx = UserContext(token="sk-abc", user_id="u1", tenant_id="t1", role="admin")
        assert ctx.role == "admin"
        assert ctx.user_id == "u1"
        assert ctx.tenant_id == "t1"


class TestScopedQuery:
    def test_scoped_query_with_tenant(self):
        stmt = scoped_query("t1", Task, Task.id == "abc")
        # When RBAC_ENABLED is False (default), no tenant filter
        sql = str(stmt.compile(compile_kwargs={"literal_binds": True}))
        assert "tasks.id" in sql

    def test_scoped_query_without_tenant(self):
        stmt = scoped_query("", Task)
        sql = str(stmt.compile(compile_kwargs={"literal_binds": True}))
        # Should still produce valid SQL
        assert "tasks" in sql.lower()


class TestTenantModel:
    def test_create_tenant(self):
        t = Tenant(id="t1", name="Test Corp", plan="pro")
        assert t.plan == "pro"
        assert t.active is True
        assert t.max_tasks == 10

    def test_default_plan_is_free(self):
        t = Tenant(id="t2", name="Startup")
        assert t.plan == "free"


class TestUserModel:
    def test_create_user(self):
        u = User(
            id="u1", username="admin", api_key_hash="abc123",
            role="admin", tenant_id="t1",
        )
        assert u.role == "admin"
        assert u.active is True

    def test_default_role_is_operator(self):
        u = User(id="u2", username="viewer", api_key_hash="def456", tenant_id="t1")
        assert u.role == "operator"


class TestApiTokenModel:
    def test_create_token(self):
        t = ApiToken(
            name="CLI token", token_prefix="sk-abc",
            token_hash="hash123", user_id="u1", tenant_id="t1",
        )
        assert t.name == "CLI token"
        assert t.token_prefix == "sk-abc"
        assert t.expires_at is None

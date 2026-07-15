"""
User & API token management endpoints (RBAC mode).

POST   /api/v1/users/tokens           — create personal access token
GET    /api/v1/users/tokens           — list tokens for current user
DELETE /api/v1/users/tokens/{id}      — revoke a token
GET    /api/v1/users                  — list users (admin only)
POST   /api/v1/users                  — create user (admin only)
DELETE /api/v1/users/{user_id}        — deactivate user (admin only)
"""

import hashlib
import secrets
from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from loguru import logger
from pydantic import BaseModel, Field
from sqlmodel import select

from api.routes.tasks import UserContext, get_current_user, _hash_token
from core.config import settings
from db.models import ApiToken, Tenant, User
from db.session import get_session, new_session

router = APIRouter(prefix="/api/v1/users", tags=["users"])


# ── Pydantic models ──────────────────────────────────────────────────────────


class CreateTokenRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)


class TokenResponse(BaseModel):
    id: int
    name: str
    token_prefix: str
    token: str  # Only returned once on creation
    expires_at: Optional[str] = None
    created_at: str


class TokenSummary(BaseModel):
    id: int
    name: str
    token_prefix: str
    last_used_at: Optional[str] = None
    expires_at: Optional[str] = None
    created_at: str


class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=255)
    role: str = Field(default="operator", pattern="^(admin|operator|viewer)$")
    tenant_id: Optional[str] = None


class UserResponse(BaseModel):
    id: str
    username: str
    role: str
    tenant_id: str
    active: bool
    created_at: str


# ── Bootstrap ────────────────────────────────────────────────────────────────


async def bootstrap_rbac() -> None:
    """Ensure at least one tenant + admin user exists when RBAC is enabled."""
    if not settings.RBAC_ENABLED:
        return

    session = await new_session()
    try:
        tenants = (await session.exec(select(Tenant))).all()
        if not tenants:
            tenant = Tenant(
                id=uuid4().hex[:12],
                name="Default",
                plan="enterprise",
                max_tasks=50,
                max_assets=500,
            )
            session.add(tenant)
            await session.flush()
            logger.info("[rbac] bootstrap: created default tenant")
        else:
            tenant = tenants[0]

        users = (await session.exec(select(User))).all()
        if not users:
            bootstrap_token = secrets.token_hex(24)
            token_hash = _hash_token(bootstrap_token)
            user = User(
                id=uuid4().hex[:12],
                username="admin",
                api_key_hash=token_hash,
                role="admin",
                tenant_id=tenant.id,
                active=True,
            )
            session.add(user)
            await session.flush()

            # Also create an ApiToken row for the bootstrap user
            api_token = ApiToken(
                name="default",
                token_prefix=bootstrap_token[:8],
                token_hash=token_hash,
                user_id=user.id,
                tenant_id=tenant.id,
            )
            session.add(api_token)
            await session.commit()
            logger.info(
                f"[rbac] bootstrap: created admin user with token: "
                f"sk-{bootstrap_token}"
            )
    except Exception as exc:
        logger.error(f"[rbac] bootstrap failed: {exc}")
    finally:
        await session.close()


# ── Token management ─────────────────────────────────────────────────────────


@router.post("/tokens", response_model=TokenResponse)
async def create_token(
    payload: CreateTokenRequest,
    user: UserContext = Depends(get_current_user),
) -> TokenResponse:
    """Create a new personal access token for the current user."""
    if not settings.RBAC_ENABLED:
        raise HTTPException(status_code=400, detail="RBAC is not enabled")

    raw_token = secrets.token_hex(24)
    token_hash = _hash_token(raw_token)
    now = datetime.now(timezone.utc)

    session = await new_session()
    try:
        api_token = ApiToken(
            name=payload.name,
            token_prefix=raw_token[:8],
            token_hash=token_hash,
            user_id=user.user_id,
            tenant_id=user.tenant_id,
            created_at=now,
        )
        session.add(api_token)
        await session.commit()
        await session.refresh(api_token)

        return TokenResponse(
            id=api_token.id,
            name=api_token.name,
            token_prefix=api_token.token_prefix,
            token=f"sk-{raw_token}",
            created_at=now.isoformat(),
        )
    finally:
        await session.close()


@router.get("/tokens", response_model=list[TokenSummary])
async def list_tokens(
    user: UserContext = Depends(get_current_user),
) -> list[TokenSummary]:
    """List all tokens for the current user."""
    if not settings.RBAC_ENABLED:
        return []

    session = await new_session()
    try:
        result = await session.exec(
            select(ApiToken).where(ApiToken.user_id == user.user_id)
        )
        tokens = result.all()
        return [
            TokenSummary(
                id=t.id,
                name=t.name,
                token_prefix=t.token_prefix,
                last_used_at=t.last_used_at.isoformat() if t.last_used_at else None,
                expires_at=t.expires_at.isoformat() if t.expires_at else None,
                created_at=t.created_at.isoformat() if t.created_at else "",
            )
            for t in tokens
        ]
    finally:
        await session.close()


@router.delete("/tokens/{token_id}")
async def revoke_token(
    token_id: int,
    user: UserContext = Depends(get_current_user),
) -> dict:
    """Revoke (delete) a personal access token."""
    if not settings.RBAC_ENABLED:
        raise HTTPException(status_code=400, detail="RBAC is not enabled")

    session = await new_session()
    try:
        result = await session.exec(
            select(ApiToken).where(
                ApiToken.id == token_id,
                ApiToken.user_id == user.user_id,
            )
        )
        token = result.first()
        if token is None:
            raise HTTPException(status_code=404, detail="Token not found")
        await session.delete(token)
        await session.commit()
        return {"status": "revoked", "token_id": token_id}
    finally:
        await session.close()


# ── User management (admin only) ─────────────────────────────────────────────


@router.get("/", response_model=list[UserResponse])
async def list_users(
    user: UserContext = Depends(get_current_user),
) -> list[UserResponse]:
    """List all users in the tenant (admin only)."""
    if not settings.RBAC_ENABLED:
        raise HTTPException(status_code=400, detail="RBAC is not enabled")
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")

    session = await new_session()
    try:
        result = await session.exec(
            select(User).where(User.tenant_id == user.tenant_id)
        )
        users = result.all()
        return [
            UserResponse(
                id=u.id,
                username=u.username,
                role=u.role,
                tenant_id=u.tenant_id,
                active=u.active,
                created_at=u.created_at.isoformat() if u.created_at else "",
            )
            for u in users
        ]
    finally:
        await session.close()


@router.post("/", response_model=UserResponse)
async def create_user(
    payload: CreateUserRequest,
    user: UserContext = Depends(get_current_user),
) -> UserResponse:
    """Create a new user (admin only). Returns the user with their API key."""
    if not settings.RBAC_ENABLED:
        raise HTTPException(status_code=400, detail="RBAC is not enabled")
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")

    raw_token = secrets.token_hex(24)
    token_hash = _hash_token(raw_token)
    tenant_id = payload.tenant_id or user.tenant_id

    session = await new_session()
    try:
        new_user = User(
            id=uuid4().hex[:12],
            username=payload.username,
            api_key_hash=token_hash,
            role=payload.role,
            tenant_id=tenant_id,
            active=True,
        )
        session.add(new_user)
        await session.commit()

        logger.info(f"[rbac] created user {payload.username} role={payload.role}")

        return UserResponse(
            id=new_user.id,
            username=new_user.username,
            role=new_user.role,
            tenant_id=new_user.tenant_id,
            active=new_user.active,
            created_at=new_user.created_at.isoformat() if new_user.created_at else "",
        )
    finally:
        await session.close()


@router.delete("/{user_id}")
async def deactivate_user(
    user_id: str,
    user: UserContext = Depends(get_current_user),
) -> dict:
    """Deactivate a user (admin only)."""
    if not settings.RBAC_ENABLED:
        raise HTTPException(status_code=400, detail="RBAC is not enabled")
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")

    session = await new_session()
    try:
        result = await session.exec(
            select(User).where(User.id == user_id, User.tenant_id == user.tenant_id)
        )
        target = result.first()
        if target is None:
            raise HTTPException(status_code=404, detail="User not found")
        target.active = False
        session.add(target)

        # Cascade: delete all ApiToken rows for this user
        token_result = await session.exec(
            select(ApiToken).where(ApiToken.user_id == user_id)
        )
        for t in token_result.all():
            await session.delete(t)

        await session.commit()
        return {"status": "deactivated", "user_id": user_id}
    finally:
        await session.close()

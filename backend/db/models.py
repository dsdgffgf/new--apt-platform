"""
SQLModel table definitions for the pentest platform.

Tables
------
Tenant         — multi-tenant isolation
User           — RBAC user with role
ApiToken       — personal access tokens
Task           — pentest engagement lifecycle
Asset          — discovered hosts + port inventory
Credential     — compromised credentials
Vulnerability  — CVE findings with PoC output
"""

from datetime import datetime, timezone
from typing import Optional

from sqlmodel import Column, DateTime, Field, ForeignKey, Integer, JSON, Relationship, SQLModel, String, Text, Boolean


# ═══════════════════════════════════════════════════════════════════════════════
# Tenant
# ═══════════════════════════════════════════════════════════════════════════════


class Tenant(SQLModel, table=True):
    __tablename__ = "tenants"

    id: str = Field(primary_key=True, max_length=36)
    name: str = Field(max_length=255)
    plan: str = Field(default="free", max_length=20)  # free | pro | enterprise
    max_tasks: int = Field(default=10)
    max_assets: int = Field(default=100)
    active: bool = Field(default=True)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        sa_column=Column(DateTime(timezone=True)),
    )


# ═══════════════════════════════════════════════════════════════════════════════
# User
# ═══════════════════════════════════════════════════════════════════════════════


class User(SQLModel, table=True):
    __tablename__ = "users"

    id: str = Field(primary_key=True, max_length=36)
    username: str = Field(max_length=255, index=True)
    api_key_hash: str = Field(max_length=128, index=True)
    role: str = Field(default="operator", max_length=20)  # admin | operator | viewer
    tenant_id: str = Field(foreign_key="tenants.id", max_length=36, index=True)
    active: bool = Field(default=True)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        sa_column=Column(DateTime(timezone=True)),
    )


# ═══════════════════════════════════════════════════════════════════════════════
# ApiToken
# ═══════════════════════════════════════════════════════════════════════════════


class ApiToken(SQLModel, table=True):
    __tablename__ = "api_tokens"

    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(max_length=255)
    token_prefix: str = Field(max_length=12)
    token_hash: str = Field(max_length=128, index=True)
    user_id: str = Field(foreign_key="users.id", max_length=36, index=True)
    tenant_id: str = Field(foreign_key="tenants.id", max_length=36, index=True)
    expires_at: Optional[datetime] = Field(default=None, sa_column=Column(DateTime(timezone=True)))
    last_used_at: Optional[datetime] = Field(default=None, sa_column=Column(DateTime(timezone=True)))
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        sa_column=Column(DateTime(timezone=True)),
    )


# ═══════════════════════════════════════════════════════════════════════════════
# Task
# ═══════════════════════════════════════════════════════════════════════════════


class Task(SQLModel, table=True):
    __tablename__ = "tasks"

    id: str = Field(primary_key=True, max_length=12)
    status: str = Field(default="running", max_length=20, index=True)  # running | completed | failed | cancelled
    target: str = Field(default="", max_length=255)
    phase: str = Field(default="init", max_length=20)
    tenant_id: Optional[str] = Field(default=None, max_length=36, index=True)

    # JSON blobs
    target_info_json: str = Field(default="{}", sa_column=Column(Text))
    attack_plan_json: str = Field(default="[]", sa_column=Column(Text))
    execution_logs_json: str = Field(default="[]", sa_column=Column(Text))
    compromised_assets_json: str = Field(default="[]", sa_column=Column(Text))

    final_report: str = Field(default="", sa_column=Column(Text))

    iteration: int = Field(default=0)
    error_count: int = Field(default=0)

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        sa_column=Column(DateTime(timezone=True)),
    )
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        sa_column=Column(DateTime(timezone=True)),
    )

    # Relationships
    assets: list["Asset"] = Relationship(back_populates="task", sa_relationship_kwargs={"cascade": "all, delete-orphan"})
    credentials: list["Credential"] = Relationship(back_populates="task", sa_relationship_kwargs={"cascade": "all, delete-orphan"})
    vulnerabilities: list["Vulnerability"] = Relationship(back_populates="task", sa_relationship_kwargs={"cascade": "all, delete-orphan"})


# ═══════════════════════════════════════════════════════════════════════════════
# Asset
# ═══════════════════════════════════════════════════════════════════════════════


class Asset(SQLModel, table=True):
    __tablename__ = "assets"

    id: Optional[int] = Field(default=None, primary_key=True)
    task_id: str = Field(foreign_key="tasks.id", max_length=12, index=True)
    tenant_id: Optional[str] = Field(default=None, max_length=36)
    ip: str = Field(default="", max_length=45)
    hostname: str = Field(default="", max_length=255)
    os: str = Field(default="", max_length=255)
    vendor: str = Field(default="", max_length=255)
    status: str = Field(default="unknown", max_length=20)
    ports_json: str = Field(default="[]", sa_column=Column(Text))

    task: Task = Relationship(back_populates="assets")


# ═══════════════════════════════════════════════════════════════════════════════
# Credential
# ═══════════════════════════════════════════════════════════════════════════════


class Credential(SQLModel, table=True):
    __tablename__ = "credentials"

    id: Optional[int] = Field(default=None, primary_key=True)
    task_id: str = Field(foreign_key="tasks.id", max_length=12, index=True)
    tenant_id: Optional[str] = Field(default=None, max_length=36)
    protocol: str = Field(default="", max_length=20)
    ip: str = Field(default="", max_length=45)
    port: int = Field(default=0)
    username: str = Field(default="", max_length=255)
    password_encrypted: str = Field(default="", max_length=512)
    success: bool = Field(default=False)

    task: Task = Relationship(back_populates="credentials")


# ═══════════════════════════════════════════════════════════════════════════════
# Vulnerability
# ═══════════════════════════════════════════════════════════════════════════════


class Vulnerability(SQLModel, table=True):
    __tablename__ = "vulnerabilities"

    id: Optional[int] = Field(default=None, primary_key=True)
    task_id: str = Field(foreign_key="tasks.id", max_length=12, index=True)
    tenant_id: Optional[str] = Field(default=None, max_length=36)
    cve: str = Field(default="", max_length=30)
    name: str = Field(default="", max_length=500)
    severity: str = Field(default="medium", max_length=20)  # critical | high | medium | low
    description: str = Field(default="", sa_column=Column(Text))
    exploit_available: bool = Field(default=False)
    poc_stdout: str = Field(default="", sa_column=Column(Text))
    cvss_score: Optional[float] = Field(default=None)
    cvss_severity: Optional[str] = Field(default=None, max_length=20)
    exploit_maturity: Optional[str] = Field(default=None, max_length=20)
    affected_versions: Optional[str] = Field(default=None, max_length=500)
    fix_references: Optional[str] = Field(default=None, sa_column=Column(Text))

    task: Task = Relationship(back_populates="vulnerabilities")

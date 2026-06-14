"""
SQLModel table definitions for the pentest platform.

Tables
------
Task           — pentest engagement lifecycle
Asset          — discovered hosts + port inventory
Credential     — compromised credentials
Vulnerability  — CVE findings with PoC output
"""

from datetime import datetime, timezone
from typing import Optional

from sqlmodel import Column, DateTime, Field, ForeignKey, Integer, JSON, Relationship, SQLModel, String, Text, Boolean


# ═══════════════════════════════════════════════════════════════════════════════
# Task
# ═══════════════════════════════════════════════════════════════════════════════


class Task(SQLModel, table=True):
    __tablename__ = "tasks"

    id: str = Field(primary_key=True, max_length=12)
    status: str = Field(default="running", max_length=20, index=True)  # running | completed | failed | cancelled
    target: str = Field(default="", max_length=255)
    phase: str = Field(default="init", max_length=20)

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
    cve: str = Field(default="", max_length=30)
    name: str = Field(default="", max_length=500)
    severity: str = Field(default="medium", max_length=20)  # critical | high | medium | low
    description: str = Field(default="", sa_column=Column(Text))
    exploit_available: bool = Field(default=False)
    poc_stdout: str = Field(default="", sa_column=Column(Text))

    task: Task = Relationship(back_populates="vulnerabilities")

"""
WarRoom (作战室) endpoints — global situational awareness.

GET  /api/v1/warroom/overview   — aggregate stats across all tasks
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends

from api.routes.tasks import get_current_user, scoped_query, UserContext
from pydantic import BaseModel, Field
from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession
from loguru import logger

from db.models import Asset, Credential, Task, Vulnerability
from db.session import get_session

# ═══════════════════════════════════════════════════════════════════════════════
# Models
# ═══════════════════════════════════════════════════════════════════════════════


class RunningTaskBrief(BaseModel):
    task_id: str
    target: str
    status: str
    phase: str
    iteration: int
    error_count: int
    current_node: str = ""       # "planner" | "executor" | "critic" | ""
    host_count: int = 0
    credential_count: int = 0
    vuln_count: int = 0
    critical_count: int = 0
    shell_count: int = 0
    created_at: str = ""


class WarRoomOverview(BaseModel):
    # ── Global counters ─────────────────────────────────────────────────
    active_task_count: int = 0
    total_completed: int = 0
    total_hosts_discovered: int = 0
    total_ports_open: int = 0
    total_credentials_obtained: int = 0
    total_vulns_found: int = 0
    total_critical_vulns: int = 0
    total_shells_obtained: int = 0
    # ── Token consumption (estimated) ───────────────────────────────────
    estimated_tokens_consumed: int = 0
    # ── Running tasks ───────────────────────────────────────────────────
    running_tasks: List[RunningTaskBrief] = Field(default_factory=list)
    # ── Global topology data (aggregated across all tasks) ──────────────
    topology_assets: List[Dict[str, Any]] = Field(default_factory=list)
    topology_credentials: List[Dict[str, Any]] = Field(default_factory=list)
    topology_vulns: List[Dict[str, Any]] = Field(default_factory=list)


# ═══════════════════════════════════════════════════════════════════════════════
# Route
# ═══════════════════════════════════════════════════════════════════════════════

router = APIRouter(prefix="/api/v1/warroom", tags=["warroom"])


@router.get("/overview", response_model=WarRoomOverview)
async def get_warroom_overview(
    session: AsyncSession = Depends(get_session),
    user: UserContext = Depends(get_current_user),
) -> WarRoomOverview:
    """
    Return global stats and running-task summaries for the WarRoom dashboard.

    Aggregates data from the ``tasks``, ``assets``, ``credentials``, and
    ``vulnerabilities`` tables across all tasks (tenant-scoped when RBAC enabled).
    """
    tid = user.tenant_id

    # ── All tasks (tenant-scoped) ────────────────────────────────────────
    task_stmt = scoped_query(tid, Task).order_by(Task.created_at.desc())
    all_tasks = (await session.exec(task_stmt)).all()

    completed = [t for t in all_tasks if t.status in ("completed", "failed", "cancelled")]
    running = [t for t in all_tasks if t.status == "running"]

    # ── All detail rows (tenant-scoped) ──────────────────────────────────
    asset_stmt = scoped_query(tid, Asset)
    cred_stmt = scoped_query(tid, Credential)
    vuln_stmt = scoped_query(tid, Vulnerability)
    all_assets = (await session.exec(asset_stmt)).all()
    all_creds = (await session.exec(cred_stmt)).all()
    all_vulns = (await session.exec(vuln_stmt)).all()

    # ── Global counters ──────────────────────────────────────────────────
    import json

    total_ports = 0
    for a in all_assets:
        try:
            ports = json.loads(a.ports_json or "[]")
            total_ports += len(ports) if isinstance(ports, list) else 0
        except (json.JSONDecodeError, TypeError):
            pass

    # Count shells from compromised_assets_json across all tasks
    shells = 0
    for t in all_tasks:
        try:
            ca = json.loads(t.compromised_assets_json or "[]")
            shells += sum(1 for a in ca if isinstance(a, dict) and a.get("asset_type") == "shell")
        except (json.JSONDecodeError, TypeError):
            pass

    criticals = sum(1 for v in all_vulns if v.severity == "critical")

    # ── Token estimate (~2500 tokens per iteration per task) ─────────────
    total_tokens = sum(t.iteration * 2500 for t in all_tasks)

    # ── Running task briefs ──────────────────────────────────────────────
    running_briefs: List[RunningTaskBrief] = []
    for t in running:
        task_assets = [a for a in all_assets if a.task_id == t.id]
        task_creds = [c for c in all_creds if c.task_id == t.id]
        task_vulns = [v for v in all_vulns if v.task_id == t.id]

        # Guess active node from phase
        node_map = {
            "init": "planner", "recon": "planner",
            "exploit": "executor", "critic": "critic",
            "lateral": "executor", "retry": "executor",
        }

        task_shells = 0
        try:
            ca = json.loads(t.compromised_assets_json or "[]")
            task_shells = sum(1 for a in ca if isinstance(a, dict) and a.get("asset_type") == "shell")
        except (json.JSONDecodeError, TypeError):
            pass

        running_briefs.append(RunningTaskBrief(
            task_id=t.id,
            target=t.target,
            status=t.status,
            phase=t.phase,
            iteration=t.iteration,
            error_count=t.error_count,
            current_node=node_map.get(t.phase, ""),
            host_count=len(task_assets),
            credential_count=len(task_creds),
            vuln_count=len(task_vulns),
            critical_count=sum(1 for v in task_vulns if v.severity == "critical"),
            shell_count=task_shells,
            created_at=t.created_at.isoformat() if t.created_at else "",
        ))

    # ── Topology data (aggregated for Global Topology chart) ─────────────
    import json as _json
    topo_assets: List[Dict[str, Any]] = []
    for a in all_assets:
        ports_raw = []
        try:
            ports_raw = _json.loads(a.ports_json or "[]")
        except (_json.JSONDecodeError, TypeError):
            pass
        topo_assets.append({
            "ip": a.ip,
            "hostname": a.hostname,
            "os": a.os,
            "vendor": a.vendor,
            "status": a.status,
            "task_id": a.task_id,
            "ports": ports_raw if isinstance(ports_raw, list) else [],
        })

    topo_creds: List[Dict[str, Any]] = []
    for c in all_creds:
        topo_creds.append({
            "protocol": c.protocol,
            "ip": c.ip,
            "port": c.port,
            "username": c.username,
            "password_masked": c.password_encrypted,
            "success": c.success,
            "task_id": c.task_id,
        })

    topo_vulns: List[Dict[str, Any]] = []
    for v in all_vulns:
        topo_vulns.append({
            "cve": v.cve,
            "name": v.name,
            "severity": v.severity,
            "description": v.description,
            "exploit_available": v.exploit_available,
            "poc_stdout": v.poc_stdout,
            "task_id": v.task_id,
        })

    logger.info(
        f"[warroom] overview: {len(running)} running, {len(completed)} completed, "
        f"{len(all_assets)} hosts, {len(all_creds)} creds, {len(all_vulns)} vulns"
    )

    return WarRoomOverview(
        active_task_count=len(running),
        total_completed=len(completed),
        total_hosts_discovered=len(all_assets),
        total_ports_open=total_ports,
        total_credentials_obtained=len(all_creds),
        total_vulns_found=len(all_vulns),
        total_critical_vulns=criticals,
        total_shells_obtained=shells,
        estimated_tokens_consumed=total_tokens,
        running_tasks=running_briefs,
        topology_assets=topo_assets,
        topology_credentials=topo_creds,
        topology_vulns=topo_vulns,
    )

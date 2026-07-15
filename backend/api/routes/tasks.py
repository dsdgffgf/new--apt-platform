"""
Task management endpoints.

POST   /api/v1/tasks/start              — launch a pentest engagement
GET    /api/v1/tasks                    — list all tasks
GET    /api/v1/tasks/{task_id}/report   — fetch structured report
POST   /api/v1/tasks/{task_id}/report/pdf — generate PDF report
DELETE /api/v1/tasks/{task_id}          — cancel a running task
"""

import asyncio
import hashlib
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from loguru import logger
from pydantic import BaseModel, Field
from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession

from agents.state import create_initial_state
from agents.graph import pentest_graph
from api.websocket import manager as ws_manager
from core.config import settings
from core.metrics import active_tasks, task_duration, tasks_total
from db.models import Asset, Credential, Task, User, Vulnerability
from db.session import get_session, new_session

# ═══════════════════════════════════════════════════════════════════════════════
# Auth
# ═══════════════════════════════════════════════════════════════════════════════

security = HTTPBearer(auto_error=False)


def _hash_token(token: str) -> str:
    """Hash a bearer token with PBKDF2-HMAC-SHA256 (100k iterations)."""
    salt = (settings.SECRET_KEY or "pentest-default-salt").encode()
    return hashlib.pbkdf2_hmac("sha256", token.encode(), salt, 100_000).hex()


@dataclass
class UserContext:
    token: str
    user_id: str = ""
    tenant_id: str = ""
    role: str = "operator"


async def verify_auth(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> str:
    """Reject requests whose Bearer token is not in the whitelist (legacy mode)."""
    if settings.BYPASS_AUTH:
        return credentials.credentials if credentials else "bypass"

    whitelist = settings.auth_tokens
    if not whitelist:
        logger.error(
            "AUTH_WHITELIST is empty — no tokens are authorised. "
            "Set AUTH_WHITELIST=sk-xxx in .env to allow access."
        )
        raise HTTPException(status_code=403, detail="Auth whitelist not configured")

    if not credentials:
        raise HTTPException(status_code=403, detail="Missing Authorization header")

    token = credentials.credentials
    if token not in whitelist:
        logger.warning(f"Rejected token: {token[:8]}...")
        raise HTTPException(status_code=403, detail="Token not in whitelist")

    return token


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> UserContext:
    """Resolve bearer token to a UserContext (RBAC mode) or fall back to legacy."""
    if settings.BYPASS_AUTH:
        t = credentials.credentials if credentials else "bypass"
        return UserContext(token=t, role="admin")

    if not credentials:
        raise HTTPException(status_code=403, detail="Missing Authorization header")

    token = credentials.credentials

    if not settings.RBAC_ENABLED:
        # Legacy whitelist mode
        whitelist = settings.auth_tokens
        if not whitelist:
            raise HTTPException(status_code=403, detail="Auth whitelist not configured")
        if token not in whitelist:
            raise HTTPException(status_code=403, detail="Token not in whitelist")
        return UserContext(token=token)

    # RBAC mode: resolve token via ApiToken table (preferred) or User.api_key_hash (fallback)
    token_hash = _hash_token(token)
    session = await new_session()
    try:
        # 1) Try ApiToken table (supports expiration + last_used_at)
        from db.models import ApiToken
        api_token_result = await session.exec(
            select(ApiToken).where(ApiToken.token_hash == token_hash)
        )
        api_token = api_token_result.first()
        if api_token is not None:
            if api_token.expires_at and api_token.expires_at < datetime.now(timezone.utc):
                raise HTTPException(status_code=403, detail="Token has expired")
            # Update last_used_at (best-effort, don't fail auth if this write fails)
            try:
                api_token.last_used_at = datetime.now(timezone.utc)
                session.add(api_token)
                await session.commit()
            except Exception:
                pass
            # Look up associated user
            user_result = await session.exec(
                select(User).where(User.id == api_token.user_id, User.active == True)
            )
            user = user_result.first()
            if user is None:
                raise HTTPException(status_code=403, detail="User deactivated")
            return UserContext(
                token=token,
                user_id=user.id,
                tenant_id=user.tenant_id or api_token.tenant_id,
                role=user.role,
            )

        # 2) Fallback: check User.api_key_hash (bootstrap/legacy users without ApiToken row)
        result = await session.exec(
            select(User).where(User.api_key_hash == token_hash, User.active == True)
        )
        user = result.first()
        if user is None:
            logger.warning(f"RBAC: unknown token {token[:8]}...")
            raise HTTPException(status_code=403, detail="Invalid or inactive token")
        return UserContext(
            token=token,
            user_id=user.id,
            tenant_id=user.tenant_id,
            role=user.role,
        )
    finally:
        await session.close()


def scoped_query(tenant_id: str, model, *filters):
    """Build a select() with optional tenant_id scoping when RBAC is enabled."""
    stmt = select(model)
    if settings.RBAC_ENABLED and tenant_id:
        stmt = stmt.where(model.tenant_id == tenant_id)
    for f in filters:
        stmt = stmt.where(f)
    return stmt

# ═══════════════════════════════════════════════════════════════════════════════
# Models
# ═══════════════════════════════════════════════════════════════════════════════


class TaskStartRequest(BaseModel):
    target_info: Dict[str, Any] = Field(..., description="Target IP, ports, OS hint, etc.")
    task_mode: str = Field(default="full_pentest", pattern="^(full_pentest|web_scan|cred_audit|phishing|cve_verify)$")
    max_iterations: int = Field(default=25, ge=1, le=50)
    max_errors: int = Field(default=5, ge=1, le=20)


class TaskResponse(BaseModel):
    task_id: str
    status: str
    message: str


# ── structured sub-models for the report ────────────────────────────────────


class PortInfo(BaseModel):
    port: int
    protocol: str = "tcp"
    state: str = "unknown"
    service: str = ""
    product: str = ""
    version: str = ""


class HostInfo(BaseModel):
    ip: str
    hostname: str = ""
    os: str = ""
    vendor: str = ""
    status: str = "unknown"
    ports: List[PortInfo] = Field(default_factory=list)


class CredentialInfo(BaseModel):
    protocol: str
    ip: str
    port: int
    username: str
    password_masked: str
    success: bool = False


class VulnInfo(BaseModel):
    cve: str
    name: str = ""
    severity: str = "medium"
    description: str = ""
    exploit_available: bool = False
    poc_stdout: str = ""
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None
    exploit_maturity: Optional[str] = None
    affected_versions: Optional[str] = None
    fix_references: Optional[str] = None


class PhishingInfo(BaseModel):
    subject: str
    sender_display: str = ""
    body_html: str = ""
    body_plain: str = ""
    reasoning: str = ""
    attachment_name: str = ""


class TaskReportResponse(BaseModel):
    task_id: str
    status: str
    target_info: Dict[str, Any]
    attack_plan: list = Field(default_factory=list)
    execution_logs: list = Field(default_factory=list)
    compromised_assets: list = Field(default_factory=list)
    final_report: str = ""
    iteration: int = 0
    error_count: int = 0
    phase: str = "init"
    created_at: str = ""
    updated_at: str = ""
    # ── structured fields for frontend tabs ─────────────────────────────
    assets: List[HostInfo] = Field(default_factory=list)
    credentials: List[CredentialInfo] = Field(default_factory=list)
    vulnerabilities: List[VulnInfo] = Field(default_factory=list)
    phishing_emails: List[PhishingInfo] = Field(default_factory=list)


class PDFReportRequest(BaseModel):
    executive_summary: str = ""
    topo_image: str = ""
    include_topo: bool = True
    include_logs: bool = False
    compliance_framework: str = ""  # dengbao20 | iso27001 | pcidss

# ═══════════════════════════════════════════════════════════════════════════════
# DB helpers
# ═══════════════════════════════════════════════════════════════════════════════


async def _get_task(task_id: str, session: AsyncSession) -> Optional[Task]:
    """Fetch a task by id, or None."""
    result = await session.exec(select(Task).where(Task.id == task_id))
    return result.one_or_none()


async def _get_task_scoped(task_id: str, tenant_id: str, session: AsyncSession) -> Optional[Task]:
    """Fetch a task by id, tenant-scoped when RBAC is enabled."""
    stmt = scoped_query(tenant_id, Task, Task.id == task_id)
    result = await session.exec(stmt)
    return result.one_or_none()


async def _get_related(task_id: str, session: AsyncSession) -> tuple:
    """Fetch all related rows for a task."""
    assets = (await session.exec(select(Asset).where(Asset.task_id == task_id))).all()
    creds = (await session.exec(select(Credential).where(Credential.task_id == task_id))).all()
    vulns = (await session.exec(select(Vulnerability).where(Vulnerability.task_id == task_id))).all()
    return assets, creds, vulns


def _json_loads(raw: str, default: Any = None) -> Any:
    """Safely parse a JSON string from the DB."""
    if default is None:
        default = []
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return default

# ═══════════════════════════════════════════════════════════════════════════════
# Structured data extraction (fallback when DB detail rows are empty)
# ═══════════════════════════════════════════════════════════════════════════════


def _extract_from_logs(
    execution_logs: List[str],
    compromised_assets: List[Dict[str, Any]],
    nmap_result: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Parse raw logs/assets into structured host/credential/vuln/phishing lists."""
    hosts: Dict[str, HostInfo] = {}
    credentials: List[CredentialInfo] = []
    vulns: List[VulnInfo] = []
    phishing: List[PhishingInfo] = []

    for log_line in execution_logs:
        _extract_nmap_from_log(log_line, hosts)
        _extract_creds_from_log(log_line, credentials)
        _extract_phishing_from_log(log_line, phishing)
        _extract_vuln_from_log(log_line, vulns)

    seen_creds: set = set()
    seen_vulns: set = set()

    for asset in compromised_assets:
        asset_type = asset.get("asset_type", "")
        if asset_type == "credential":
            key = (asset.get("method", ""), asset.get("target", ""), asset.get("detail", ""))
            if key not in seen_creds:
                seen_creds.add(key)
                credentials.append(CredentialInfo(
                    protocol=asset.get("method", "unknown"),
                    ip=asset.get("target", ""),
                    port=0,
                    username=asset.get("detail", ""),
                    password_masked="****",
                    success=True,
                ))
        elif asset_type == "shell":
            target = asset.get("target", "")
            if target and target not in hosts:
                hosts[target] = HostInfo(ip=target, status="compromised")
            elif target:
                hosts[target].status = "compromised"
        elif asset_type in ("vuln", "hash", "loot", "session"):
            detail = asset.get("detail", "")
            method = asset.get("method", "")
            vkey = (detail[:200], method)
            if vkey not in seen_vulns:
                seen_vulns.add(vkey)
                cve_match = re.search(r"CVE-\d{4}-\d{4,}", detail, re.IGNORECASE)
                vulns.append(VulnInfo(
                    cve=cve_match.group(0) if cve_match else "",
                    name=detail[:120] or method,
                    severity=_guess_severity(detail),
                    description=detail,
                    exploit_available=False,
                ))

    if nmap_result and isinstance(nmap_result, dict):
        for h in nmap_result.get("hosts", []):
            _merge_nmap_host(h, hosts)

    return {
        "assets": list(hosts.values()),
        "credentials": credentials,
        "vulnerabilities": vulns,
        "phishing_emails": phishing,
    }


def _extract_nmap_from_log(log_line: str, hosts: Dict[str, HostInfo]) -> None:
    json_match = re.search(r'"hosts"\s*:\s*\[', log_line)
    if not json_match:
        return
    start = log_line.rfind('{', 0, json_match.start() + 1)
    if start == -1:
        start = log_line.find('{')
    if start == -1:
        return
    depth = 0
    end = -1
    for i, ch in enumerate(log_line[start:], start):
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    if end == -1:
        return
    try:
        parsed = json.loads(log_line[start:end])
    except (json.JSONDecodeError, ValueError):
        return
    if isinstance(parsed, dict) and "hosts" in parsed:
        for h in parsed["hosts"]:
            _merge_nmap_host(h, hosts)


def _merge_nmap_host(raw_host: Dict[str, Any], hosts: Dict[str, HostInfo]) -> None:
    addresses = raw_host.get("addresses", [])
    ip = ""
    vendor = ""
    for addr in addresses:
        if addr.get("addrtype") == "ipv4":
            ip = addr.get("addr", "")
            vendor = addr.get("vendor", "")
    if not ip:
        return
    hostnames = [h.get("name", "") for h in raw_host.get("hostnames", [])]
    hostname = hostnames[0] if hostnames else ""
    os_name = ""
    for osm in raw_host.get("os_matches", []):
        os_name = osm.get("name", "")
        break
    ports: List[PortInfo] = []
    for port_elem in raw_host.get("ports", []):
        svc = port_elem.get("service", {})
        ports.append(PortInfo(
            port=int(port_elem.get("port", 0)),
            protocol=port_elem.get("protocol", "tcp"),
            state=port_elem.get("state", "unknown"),
            service=svc.get("name", ""),
            product=svc.get("product", ""),
            version=svc.get("version", ""),
        ))
    status = raw_host.get("status", "unknown")
    if ip in hosts:
        existing = hosts[ip]
        existing.hostname = existing.hostname or hostname
        existing.os = existing.os or os_name
        existing.vendor = existing.vendor or vendor
        if status != "unknown":
            existing.status = status
        seen = {(p.port, p.protocol) for p in existing.ports}
        for p in ports:
            if (p.port, p.protocol) not in seen:
                existing.ports.append(p)
                seen.add((p.port, p.protocol))
    else:
        hosts[ip] = HostInfo(
            ip=ip, hostname=hostname, os=os_name,
            vendor=vendor, status=status, ports=ports,
        )


def _extract_creds_from_log(log_line: str, credentials: List[CredentialInfo]) -> None:
    match = re.search(
        r"\[\+\]\s+(\S+?):(\S+?)\s+@\s+(\S+?):(\d+)\s+\((\w+)\)",
        log_line,
    )
    if match:
        username, password, ip, port, protocol = match.groups()
        credentials.append(CredentialInfo(
            protocol=protocol,
            ip=ip,
            port=int(port),
            username=username,
            password_masked="*" * min(len(password), 12),
            success=True,
        ))


def _extract_vuln_from_log(log_line: str, vulns: List[VulnInfo]) -> None:
    """Parse web_scan findings from log output lines like:
    [HIGH] lfi http://... (confidence: 90%) — evidence text
    """
    match = re.search(
        r"\[(HIGH|MEDIUM|LOW|CRITICAL)\]\s+(\w+)\s+(\S+)\s+\(confidence:\s*(\d+)%\)\s*[—–-]\s*(.+)",
        log_line,
    )
    if match:
        severity_str, vuln_type, url, confidence, evidence = match.groups()
        vkey = (vuln_type, evidence[:200])
        # Dedup within this extraction pass
        for existing in vulns:
            if existing.name and evidence[:100] in existing.description:
                return
        vulns.append(VulnInfo(
            cve="",
            name=f"{vuln_type.upper()} in {url.split('?')[0]}"[:120],
            severity=severity_str.lower(),
            description=f"{vuln_type} @ {url} — {evidence.strip()[:500]}",
            exploit_available=False,
        ))


def _extract_phishing_from_log(log_line: str, phishing: List[PhishingInfo]) -> None:
    match = re.search(r"\[phishing\] 邮件已生成:\s*'(.+?)'", log_line)
    if match:
        subject = match.group(1)
        body = ""
        if "--- 纯文本 ---" in log_line:
            body = log_line[log_line.find("--- 纯文本 ---"):][:2000]
        phishing.append(PhishingInfo(subject=subject, body_plain=body))


def _guess_severity(text: str) -> str:
    t = text.lower()
    if any(w in t for w in ("critical", "严重", "rce", "远程代码执行", "9.", "10.")):
        return "critical"
    if any(w in t for w in ("high", "高危", "privilege escalation", "sqli", "命令注入")):
        return "high"
    if any(w in t for w in ("medium", "中危", "xss", "信息泄露")):
        return "medium"
    return "low"

# ═══════════════════════════════════════════════════════════════════════════════
# Running tasks registry (so cancel_task can actually cancel the coroutine)
# ═══════════════════════════════════════════════════════════════════════════════

_running_tasks: dict[str, asyncio.Task] = {}


def _track_broadcast_future(fut: asyncio.Task) -> None:
    """Log exceptions from broadcast background tasks that would otherwise be silent."""

    def _done_callback(f: asyncio.Task) -> None:
        try:
            f.result()
        except Exception:
            logger.exception("[ws] broadcast task failed")

    fut.add_done_callback(_done_callback)


# ═══════════════════════════════════════════════════════════════════════════════
# Background runner
# ═══════════════════════════════════════════════════════════════════════════════


async def _execute_pentest_task(task_id: str, payload: TaskStartRequest) -> None:
    """
    Run the LangGraph pentest agent, broadcast via WebSocket, and persist
    everything to PostgreSQL when finished.
    """
    state = create_initial_state(
        target_info=payload.target_info,
        task_mode=payload.task_mode,
        max_iterations=payload.max_iterations,
        max_errors=payload.max_errors,
    )

    t_start = datetime.now(timezone.utc)
    logger.info(f"[task {task_id}] starting pentest against {payload.target_info}")

    await ws_manager.broadcast(task_id, {
        "type": "ai_think",
        "message": f"Task started — target: {payload.target_info.get('ip', 'unknown')}",
        "data": {"target_info": payload.target_info},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })

    final_phase = "init"
    error_count = 0

    # Accumulate merged state from the per-node updates — astream() with
    # stream_mode="updates" yields only the node return dicts, not the
    # full state.  Fields with operator.add / add_messages reducers arrive
    # as one-item lists; we collect them into the merged result ourselves.
    all_logs: List[str] = []
    all_assets: List[Dict[str, Any]] = []
    merged_plan: List[Dict[str, Any]] = []
    merged_report: str = ""
    merged_iteration: int = 0
    try:
        async for chunk in pentest_graph.astream(state, stream_mode="updates"):
            for node_name, node_output in chunk.items():
                _handle_node_broadcast(task_id, node_name, node_output)
                if isinstance(node_output, dict):
                    final_phase = node_output.get("phase", final_phase)
                    error_count = node_output.get("error_count", error_count)
                    # Merge append-only fields
                    if "execution_logs" in node_output:
                        all_logs.extend(node_output["execution_logs"])
                    if "compromised_assets" in node_output:
                        all_assets.extend(node_output["compromised_assets"])
                    # Replace fields — keep the last non-empty value
                    if "attack_plan" in node_output:
                        merged_plan = node_output["attack_plan"]
                    if "final_report" in node_output and node_output["final_report"]:
                        merged_report = node_output["final_report"]
                    if "iteration" in node_output:
                        merged_iteration = node_output["iteration"]

        logger.info(f"[task {task_id}] graph finished, phase={final_phase}")

    except asyncio.CancelledError:
        logger.info(f"[task {task_id}] cancelled while running, phase={final_phase}")
        return
    except Exception as exc:
        logger.exception(f"[task {task_id}] graph execution crashed")
        await ws_manager.broadcast(task_id, {
            "type": "ai_think",
            "message": f"Agent crashed: {exc}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        await _persist_task_failure(task_id, str(exc))
        return

    final_status = "completed" if final_phase not in ("failed",) else "failed"
    execution_logs = all_logs
    compromised_assets = all_assets
    attack_plan = merged_plan
    final_report = merged_report
    iteration = merged_iteration

    # Persist to PostgreSQL
    await _persist_task_result(
        task_id=task_id,
        status=final_status,
        phase=final_phase,
        target=payload.target_info.get("ip", ""),
        target_info=payload.target_info,
        attack_plan=attack_plan,
        execution_logs=execution_logs,
        compromised_assets=compromised_assets,
        final_report=final_report,
        iteration=iteration,
        error_count=error_count,
    )

    await ws_manager.broadcast(task_id, {
        "type": "ai_think",
        "message": f"Engagement finished — phase={final_phase}, "
                   f"assets={len(compromised_assets)}",
        "data": {"phase": final_phase, "compromised_assets": compromised_assets},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })

    _running_tasks.pop(task_id, None)
    active_tasks.dec()
    tasks_total.labels(task_mode=payload.task_mode, status=final_status).inc()
    elapsed = (datetime.now(timezone.utc) - t_start).total_seconds()
    task_duration.observe(elapsed)
    logger.success(f"[task {task_id}] done — {len(compromised_assets)} asset(s) in {elapsed:.0f}s")


async def _persist_task_failure(task_id: str, error: str) -> None:
    """Mark a task as failed in the database."""
    try:
        session = await new_session()
        try:
            task = await _get_task(task_id, session)
            if task:
                task.status = "failed"
                task.phase = "failed"
                task.final_report = f"Execution error: {error}"
                task.updated_at = datetime.now(timezone.utc)
                session.add(task)
                await session.commit()
        finally:
            await session.close()
    except Exception as db_exc:
        logger.error(f"[task {task_id}] failed to persist error status: {db_exc}")


async def _persist_task_result(
    task_id: str,
    status: str,
    phase: str,
    target: str,
    target_info: Dict[str, Any],
    attack_plan: list,
    execution_logs: list,
    compromised_assets: list,
    final_report: str,
    iteration: int,
    error_count: int,
) -> None:
    """Update the Task row and insert structured Asset/Credential/Vulnerability rows."""
    session = await new_session()
    try:
        now = datetime.now(timezone.utc)

        # ── Update Task row ────────────────────────────────────────────
        task = await _get_task(task_id, session)
        if task:
            task.status = status
            task.phase = phase
            task.target = target
            task.target_info_json = json.dumps(target_info, ensure_ascii=False)
            task.attack_plan_json = json.dumps(attack_plan, ensure_ascii=False)
            task.execution_logs_json = json.dumps(execution_logs, ensure_ascii=False)
            task.compromised_assets_json = json.dumps(compromised_assets, ensure_ascii=False)
            task.final_report = final_report
            task.iteration = iteration
            task.error_count = error_count
            task.updated_at = now
            session.add(task)

            # ── Delete old detail rows (idempotent re-insert) ─────────
            await _delete_related(task_id, session)
            await session.flush()

            # ── Parse and insert structured rows ──────────────────────
            structured = _extract_from_logs(execution_logs, compromised_assets)

            for host in structured["assets"]:
                session.add(Asset(
                    task_id=task_id,
                    tenant_id=task.tenant_id,
                    ip=host.ip,
                    hostname=host.hostname,
                    os=host.os,
                    vendor=host.vendor,
                    status=host.status,
                    ports_json=json.dumps(
                        [p.model_dump() for p in host.ports], ensure_ascii=False
                    ),
                ))

            for cred in structured["credentials"]:
                session.add(Credential(
                    task_id=task_id,
                    tenant_id=task.tenant_id,
                    protocol=cred.protocol,
                    ip=cred.ip,
                    port=cred.port,
                    username=cred.username,
                    password_encrypted=cred.password_masked,
                    success=cred.success,
                ))

            for vuln in structured["vulnerabilities"]:
                vuln_dict = {"cve": vuln.cve, "name": vuln.name,
                             "description": vuln.description, "severity": vuln.severity}
                try:
                    from plugins.cve_enricher import get_cve_enricher
                    enricher = get_cve_enricher()
                    if enricher._initialized and vuln.cve:
                        vuln_dict = enricher.enrich_vulnerability(vuln_dict)
                except Exception:
                    pass
                session.add(Vulnerability(
                    task_id=task_id,
                    tenant_id=task.tenant_id,
                    cve=vuln.cve,
                    name=vuln.name,
                    severity=vuln_dict.get("severity", vuln.severity),
                    description=vuln_dict.get("description", vuln.description)[:2000],
                    exploit_available=vuln.exploit_available,
                    poc_stdout=vuln.poc_stdout,
                    cvss_score=vuln_dict.get("cvss_score"),
                    cvss_severity=vuln_dict.get("cvss_severity"),
                    exploit_maturity=vuln_dict.get("exploit_maturity"),
                    affected_versions=vuln_dict.get("affected_versions"),
                    fix_references=vuln_dict.get("fix_references"),
                ))

            await session.commit()
            logger.info(
                f"[task {task_id}] persisted: {len(structured['assets'])} hosts, "
                f"{len(structured['credentials'])} creds, {len(structured['vulnerabilities'])} vulns"
            )
        else:
            logger.warning(f"[task {task_id}] task row not found for update")
    except Exception as db_exc:
        logger.error(f"[task {task_id}] DB persist failed: {db_exc}")
    finally:
        await session.close()


async def _delete_related(task_id: str, session: AsyncSession) -> None:
    """Delete existing Asset/Credential/Vulnerability rows for a task."""
    for model in (Asset, Credential, Vulnerability):
        rows = (await session.exec(select(model).where(model.task_id == task_id))).all()
        for row in rows:
            await session.delete(row)


def _handle_node_broadcast(
    task_id: str, node_name: str, output: Dict[str, Any]
) -> None:
    """Map a LangGraph node output to a WebSocket log event type."""
    ts = datetime.now(timezone.utc).isoformat()

    if node_name == "recon_and_planner":
        plan = output.get("attack_plan", [])
        _track_broadcast_future(asyncio.create_task(ws_manager.broadcast(task_id, {
            "type": "ai_think",
            "message": f"Attack plan generated — {len(plan)} step(s)",
            "data": {"attack_plan": plan},
            "timestamp": ts,
        })))
    elif node_name == "exploit_executor":
        logs = output.get("execution_logs", [])
        last_log = logs[-1][:300] if logs else "tool executed"
        msg = {
            "type": "tool_exec",
            "message": last_log,
            "data": {"step_index": output.get("current_step_index")},
            "timestamp": ts,
        }
        _track_broadcast_future(asyncio.create_task(ws_manager.broadcast(task_id, msg)))
        # Also broadcast critical tool_exec to warroom (CVE exploits, etc.)
        _maybe_broadcast_warroom(task_id, msg)
    elif node_name == "post_exploit_critic":
        assets = output.get("compromised_assets", [])
        verdict = output.get("last_critic_verdict", "")
        if assets:
            has_shell = any(a.get("asset_type") == "shell" for a in assets)
            event_type = "shell_got" if has_shell else "vuln_found"
        else:
            event_type = "ai_think"
        msg = {
            "type": event_type,
            "message": verdict,
            "data": {"assets": assets, "phase": output.get("phase")},
            "timestamp": ts,
        }
        _track_broadcast_future(asyncio.create_task(ws_manager.broadcast(task_id, msg)))
        # Broadcast shell_got and vuln_found to warroom
        if event_type in ("shell_got", "vuln_found"):
            _maybe_broadcast_warroom(task_id, msg)


def _maybe_broadcast_warroom(task_id: str, msg: Dict[str, Any]) -> None:
    """Forward critical events to the warroom global stream."""
    warroom_msg = {
        "type": msg["type"],
        "task_id": task_id,
        "message": msg["message"][:200],
        "data": msg.get("data"),
        "timestamp": msg.get("timestamp", datetime.now(timezone.utc).isoformat()),
    }
    _track_broadcast_future(asyncio.create_task(ws_manager.broadcast_warroom(warroom_msg)))

# ═══════════════════════════════════════════════════════════════════════════════
# Routes
# ═══════════════════════════════════════════════════════════════════════════════

router = APIRouter(prefix="/api/v1/tasks", tags=["tasks"])


@router.post("/start", response_model=TaskResponse, status_code=202)
async def start_task(
    payload: TaskStartRequest,
    session: AsyncSession = Depends(get_session),
    user: UserContext = Depends(get_current_user),
) -> TaskResponse:
    """
    Launch a new penetration testing task.  The task row is persisted to
    PostgreSQL before the background agent begins execution.
    """
    task_id = uuid4().hex[:12]
    now = datetime.now(timezone.utc)

    target_info = {**payload.target_info, "task_mode": payload.task_mode}

    task = Task(
        id=task_id,
        status="running",
        phase="init",
        target=payload.target_info.get("ip", ""),
        tenant_id=user.tenant_id or None,
        target_info_json=json.dumps(target_info, ensure_ascii=False),
        created_at=now,
        updated_at=now,
    )
    session.add(task)
    await session.commit()

    t = asyncio.create_task(_execute_pentest_task(task_id, payload))
    _running_tasks[task_id] = t

    tasks_total.labels(task_mode=payload.task_mode, status="started").inc()
    active_tasks.inc()

    logger.info(f"[task {task_id}] created and dispatched")

    return TaskResponse(
        task_id=task_id,
        status="running",
        message=f"Task started. Connect to /ws/logs/{task_id} for live logs.",
    )


@router.get("/{task_id}/report", response_model=TaskReportResponse)
async def get_report(
    task_id: str,
    session: AsyncSession = Depends(get_session),
    user: UserContext = Depends(get_current_user),
) -> TaskReportResponse:
    """
    Return the current structured report for a task.

    Queries the Task row for raw data (logs, plan, assets), then reads
    the dedicated Asset / Credential / Vulnerability tables for
    structured frontend tab content.
    """
    task = await _get_task_scoped(task_id, user.tenant_id, session)
    if task is None:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found")

    db_assets, db_creds, db_vulns = await _get_related(task_id, session)

    # ── Structured data from DB rows (primary) ─────────────────────────
    assets_list: List[HostInfo] = []
    for a in db_assets:
        ports_raw = _json_loads(a.ports_json, [])
        ports = [PortInfo(**p) for p in ports_raw] if isinstance(ports_raw, list) else []
        assets_list.append(HostInfo(
            ip=a.ip, hostname=a.hostname, os=a.os, vendor=a.vendor,
            status=a.status, ports=ports,
        ))

    creds_list: List[CredentialInfo] = []
    for c in db_creds:
        creds_list.append(CredentialInfo(
            protocol=c.protocol, ip=c.ip, port=c.port,
            username=c.username, password_masked=c.password_encrypted,
            success=c.success,
        ))

    vulns_list: List[VulnInfo] = []
    for v in db_vulns:
        vulns_list.append(VulnInfo(
            cve=v.cve, name=v.name, severity=v.severity,
            description=v.description, exploit_available=v.exploit_available,
            poc_stdout=v.poc_stdout,
            cvss_score=v.cvss_score,
            cvss_severity=v.cvss_severity,
            exploit_maturity=v.exploit_maturity,
            affected_versions=v.affected_versions,
            fix_references=v.fix_references,
        ))

    # ── Fallback: parse raw logs if DB detail tables are empty ─────────
    execution_logs = _json_loads(task.execution_logs_json, [])
    compromised_assets = _json_loads(task.compromised_assets_json, [])

    if not db_assets and not db_creds and not db_vulns:
        extracted = _extract_from_logs(execution_logs, compromised_assets)
        if not assets_list:
            assets_list = extracted["assets"]
        if not creds_list:
            creds_list = extracted["credentials"]
        if not vulns_list:
            vulns_list = extracted["vulnerabilities"]
        phishing_list = extracted["phishing_emails"]
    else:
        # Phishing emails only come from log parsing
        extracted = _extract_from_logs(execution_logs, compromised_assets)
        phishing_list = extracted["phishing_emails"]

    return TaskReportResponse(
        task_id=task_id,
        status=task.status,
        target_info=_json_loads(task.target_info_json, {}),
        attack_plan=_json_loads(task.attack_plan_json, []),
        execution_logs=execution_logs,
        compromised_assets=compromised_assets,
        final_report=task.final_report or "",
        iteration=task.iteration,
        error_count=task.error_count,
        phase=task.phase,
        created_at=task.created_at.isoformat() if task.created_at else "",
        updated_at=task.updated_at.isoformat() if task.updated_at else "",
        assets=assets_list,
        credentials=creds_list,
        vulnerabilities=vulns_list,
        phishing_emails=phishing_list,
    )


@router.post("/{task_id}/report/pdf")
async def generate_pdf_report(
    task_id: str,
    payload: PDFReportRequest = PDFReportRequest(),
    session: AsyncSession = Depends(get_session),
    user: UserContext = Depends(get_current_user),
) -> StreamingResponse:
    """
    Generate a PDF penetration test report using fpdf2.

    Returns a downloadable PDF file with structured findings, asset
    inventory, credential summary, and optional attack topology chart.
    """
    task = await _get_task_scoped(task_id, user.tenant_id, session)
    if task is None:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found")

    db_assets, db_creds, db_vulns = await _get_related(task_id, session)

    execution_logs = _json_loads(task.execution_logs_json, [])
    compromised_assets = _json_loads(task.compromised_assets_json, [])
    extracted = _extract_from_logs(execution_logs, compromised_assets)

    # Build a task-compatible dict for _build_pdf
    task_dict = {
        "status": task.status,
        "target_info": _json_loads(task.target_info_json, {}),
        "attack_plan": _json_loads(task.attack_plan_json, []),
        "execution_logs": execution_logs,
        "compromised_assets": compromised_assets,
        "final_report": task.final_report or "",
        "iteration": task.iteration,
        "error_count": task.error_count,
        "phase": task.phase,
    }

    # Merge DB rows with extracted data
    if db_assets:
        extracted["assets"] = _db_assets_to_hostinfo(db_assets)
    if db_creds:
        extracted["credentials"] = _db_creds_to_credinfo(db_creds)
    if db_vulns:
        extracted["vulnerabilities"] = _db_vulns_to_vulninfo(db_vulns)

    pdf_bytes = _build_pdf(task_id, task_dict, extracted, payload)

    filename = f"pentest_report_{task_id}.pdf"
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.delete("/{task_id}")
async def cancel_task(
    task_id: str,
    session: AsyncSession = Depends(get_session),
    user: UserContext = Depends(get_current_user),
) -> dict:
    """Cancel a running task or physically delete a finished one."""
    task = await _get_task_scoped(task_id, user.tenant_id, session)
    if task is None:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found")

    if task.status == "running":
        # ── Cancel running task ──────────────────────────────────────
        task.status = "cancelled"
        task.updated_at = datetime.now(timezone.utc)
        session.add(task)
        await session.commit()

        running = _running_tasks.pop(task_id, None)
        if running is not None:
            running.cancel()

        await ws_manager.broadcast(task_id, {
            "type": "ai_think",
            "message": "Task cancelled by user",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {"task_id": task_id, "status": "cancelled"}

    # ── Delete finished task + related rows ──────────────────────────
    await _delete_related(task_id, session)
    await session.delete(task)
    await session.commit()

    logger.info(f"[task {task_id}] deleted (was {task.status})")
    return {"task_id": task_id, "status": "deleted"}


@router.get("/")
async def list_tasks(
    session: AsyncSession = Depends(get_session),
    user: UserContext = Depends(get_current_user),
) -> list[dict]:
    """List all tasks (summary only), tenant-scoped when RBAC is enabled."""
    stmt = scoped_query(user.tenant_id, Task).order_by(Task.created_at.desc())
    tasks = (await session.exec(stmt)).all()
    result = []
    for t in tasks:
        ti = _json_loads(t.target_info_json, {})
        result.append({
            "task_id": t.id,
            "status": t.status,
            "phase": t.phase,
            "target": t.target or ti.get("ip", ""),
            "task_mode": ti.get("task_mode", "full_pentest"),
            "iteration": t.iteration,
            "error_count": t.error_count,
            "created_at": t.created_at.isoformat() if t.created_at else "",
            "updated_at": t.updated_at.isoformat() if t.updated_at else "",
        })
    return result

# ═══════════════════════════════════════════════════════════════════════════════
# DB row → Pydantic converters
# ═══════════════════════════════════════════════════════════════════════════════


def _db_assets_to_hostinfo(db_assets: list) -> List[HostInfo]:
    result: List[HostInfo] = []
    for a in db_assets:
        ports_raw = _json_loads(a.ports_json, [])
        ports = [PortInfo(**p) for p in ports_raw] if isinstance(ports_raw, list) else []
        result.append(HostInfo(
            ip=a.ip, hostname=a.hostname, os=a.os, vendor=a.vendor,
            status=a.status, ports=ports,
        ))
    return result


def _db_creds_to_credinfo(db_creds: list) -> List[CredentialInfo]:
    return [
        CredentialInfo(
            protocol=c.protocol, ip=c.ip, port=c.port,
            username=c.username, password_masked=c.password_encrypted,
            success=c.success,
        )
        for c in db_creds
    ]


def _db_vulns_to_vulninfo(db_vulns: list) -> List[VulnInfo]:
    return [
        VulnInfo(
            cve=v.cve, name=v.name, severity=v.severity,
            description=v.description, exploit_available=v.exploit_available,
            poc_stdout=v.poc_stdout,
            cvss_score=v.cvss_score,
            cvss_severity=v.cvss_severity,
            exploit_maturity=v.exploit_maturity,
            affected_versions=v.affected_versions,
            fix_references=v.fix_references,
        )
        for v in db_vulns
    ]

# ═══════════════════════════════════════════════════════════════════════════════
# PDF builder (fpdf2 — no system dependencies)
# ═══════════════════════════════════════════════════════════════════════════════


def _find_cjk_font() -> Optional[str]:
    """Locate a CJK-capable TTF font on the system for PDF rendering."""
    candidates = [
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/msyhbd.ttc",
        "C:/Windows/Fonts/simhei.ttf",
        "C:/Windows/Fonts/simsun.ttc",
        "C:/Windows/Fonts/simfang.ttf",
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
        "/Library/Fonts/Arial Unicode.ttf",
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
        "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    ]
    import os as _os
    for path in candidates:
        if _os.path.isfile(path):
            return path
    return None


def _build_pdf(
    task_id: str,
    task: Dict[str, Any],
    structured: Dict[str, Any],
    payload: PDFReportRequest,
) -> bytes:
    """Assemble the PDF report and return raw bytes."""
    from fpdf import FPDF

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)

    cjk_font = _find_cjk_font()
    use_unicode = cjk_font is not None

    if use_unicode:
        pdf.add_font("cjk", "", cjk_font, uni=True)
        pdf.add_font("cjk", "B", cjk_font, uni=True)

    # ── page 1: cover ──────────────────────────────────────────────────
    pdf.add_page()
    pdf.set_fill_color(15, 23, 42)
    pdf.rect(0, 0, 210, 297, "F")

    font_b = ("cjk", "B", 24) if use_unicode else ("Helvetica", "B", 24)
    font_n = ("cjk", "", 12) if use_unicode else ("Helvetica", "", 12)
    font_n10 = ("cjk", "", 10) if use_unicode else ("Helvetica", "", 10)

    pdf.set_font(*font_b)
    pdf.set_text_color(0, 255, 65)
    pdf.cell(0, 20, "Penetration Test Report", align="C", new_x="LMARGIN", new_y="NEXT")

    pdf.ln(4)
    pdf.set_font(*font_n)
    pdf.set_text_color(148, 163, 184)
    pdf.cell(0, 10, f"Task ID: {task_id}", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 10, f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 10, f"Status: {task.get('status', 'unknown').upper()}", align="C", new_x="LMARGIN", new_y="NEXT")

    pdf.ln(8)
    pdf.set_draw_color(0, 255, 65)
    pdf.line(30, pdf.get_y(), 180, pdf.get_y())
    pdf.ln(8)

    # ── executive summary ───────────────────────────────────────────────
    pdf.set_text_color(226, 232, 240)
    pdf.set_font(*font_n)
    pdf.cell(0, 10, "Executive Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    pdf.set_font(*font_n10)
    summary = payload.executive_summary or _auto_summary(task, structured)
    pdf.multi_cell(0, 6, summary[:2000])
    pdf.ln(4)

    # ── stats grid ─────────────────────────────────────────────────────
    font_b14 = ("cjk", "B", 12) if use_unicode else ("Helvetica", "B", 12)
    pdf.set_font(*font_b14)
    pdf.set_text_color(226, 232, 240)
    pdf.cell(0, 10, "Key Metrics", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    assets_list = structured.get("assets", [])
    creds_list = structured.get("credentials", [])
    vulns_list = structured.get("vulnerabilities", [])
    phishing_list = structured.get("phishing_emails", [])

    total_ports = sum(len(_get_field(a, "ports", [])) for a in assets_list)
    shells = sum(1 for a in task.get("compromised_assets", []) if a.get("asset_type") == "shell")

    stats = [
        ("Live Hosts", str(len(assets_list))),
        ("Open Ports", str(total_ports)),
        ("Credentials", str(len(creds_list))),
        ("Critical Vulns", str(sum(1 for v in vulns_list if _get_field(v, "severity", "medium") == "critical"))),
        ("Shells Obtained", str(shells)),
        ("Iterations", str(task.get("iteration", 0))),
    ]

    pdf.set_font(*font_n10)
    col_w = 60
    for i, (label, value) in enumerate(stats):
        x = 20 + (i % 3) * col_w
        if i % 3 == 0 and i > 0:
            pdf.ln(10)
        pdf.set_xy(x, pdf.get_y())
        pdf.set_text_color(148, 163, 184)
        pdf.cell(25, 6, label + ":", align="R")
        pdf.set_text_color(0, 255, 65)
        pdf.cell(15, 6, value)

    pdf.ln(12)

    # ── topology image ──────────────────────────────────────────────────
    if payload.include_topo and payload.topo_image:
        try:
            import base64
            img_data = payload.topo_image
            if img_data.startswith("data:"):
                img_data = base64.b64decode(img_data.split(",", 1)[1])
            else:
                img_data = base64.b64decode(img_data)
            pdf.image(io.BytesIO(img_data), x=25, w=160)
            pdf.ln(4)
        except Exception as exc:
            logger.warning(f"[pdf] failed to embed topology image: {exc}")

    # ── page 2: detail sections ────────────────────────────────────────
    pdf.add_page()
    _pdf_section(pdf, "Asset Inventory", use_unicode)
    if assets_list:
        for host in assets_list[:30]:
            ip = _get_field(host, "ip")
            hostname = _get_field(host, "hostname")
            os_name = _get_field(host, "os")
            status = _get_field(host, "status")
            ports = _get_field(host, "ports", [])

            pdf.set_fill_color(30, 41, 59)
            font_b10 = ("cjk", "B", 10) if use_unicode else ("Helvetica", "B", 10)
            pdf.set_font(*font_b10)
            pdf.set_text_color(96, 165, 250)
            label = f"{ip}  {hostname}  [{status}]"
            if os_name:
                label += f"  OS: {os_name}"
            pdf.cell(0, 7, label, fill=True, new_x="LMARGIN", new_y="NEXT")

            if ports:
                font_c9 = ("cjk", "", 9) if use_unicode else ("Courier", "", 9)
                pdf.set_font(*font_c9)
                pdf.set_text_color(148, 163, 184)
                for p in ports[:20]:
                    port = _get_field(p, "port", 0)
                    proto = _get_field(p, "protocol", "tcp")
                    svc = _get_field(p, "service", "")
                    product = _get_field(p, "product", "")
                    state = _get_field(p, "state", "")
                    pdf.cell(0, 5, f"  {port}/{proto}  {state:<10s}  {svc} {product}", new_x="LMARGIN", new_y="NEXT")
            pdf.ln(2)
    else:
        _pdf_empty(pdf, "No hosts discovered.", use_unicode)

    pdf.ln(4)
    _pdf_section(pdf, "Compromised Credentials", use_unicode)
    if creds_list:
        pdf.set_fill_color(30, 41, 59)
        font_b9 = ("cjk", "B", 9) if use_unicode else ("Helvetica", "B", 9)
        pdf.set_font(*font_b9)
        pdf.set_text_color(148, 163, 184)
        for w, h in [(18, "Protocol"), (45, "Target"), (14, "Port"), (35, "Username"), (30, "Password")]:
            pdf.cell(w, 6, h, fill=True)
        pdf.ln()
        pdf.set_text_color(226, 232, 240)
        font_c9 = ("cjk", "", 9) if use_unicode else ("Courier", "", 9)
        pdf.set_font(*font_c9)
        for cred in creds_list[:50]:
            proto = _get_field(cred, "protocol")
            ip = _get_field(cred, "ip")
            port = str(_get_field(cred, "port", 0))
            user = _get_field(cred, "username")
            passwd = _get_field(cred, "password_masked")
            for w, val in [(18, proto), (45, ip), (14, port), (35, user), (30, passwd)]:
                pdf.cell(w, 5, val[:18])
            pdf.ln()
    else:
        _pdf_empty(pdf, "No credentials obtained.", use_unicode)

    pdf.ln(4)
    _pdf_section(pdf, "Vulnerabilities", use_unicode)
    if vulns_list:
        for v in vulns_list[:30]:
            cve = _get_field(v, "cve")
            name = _get_field(v, "name")
            severity = _get_field(v, "severity", "medium")
            desc = _get_field(v, "description", "")
            sev_color = {
                "critical": (239, 68, 68), "high": (251, 146, 60),
                "medium": (251, 191, 36), "low": (148, 163, 184),
            }.get(severity, (148, 163, 184))
            pdf.set_text_color(*sev_color)
            font_b10 = ("cjk", "B", 10) if use_unicode else ("Helvetica", "B", 10)
            pdf.set_font(*font_b10)
            pdf.cell(0, 6, f"[{severity.upper()}] {cve} — {name}", new_x="LMARGIN", new_y="NEXT")
            if desc:
                pdf.set_text_color(148, 163, 184)
                font_n9 = ("cjk", "", 9) if use_unicode else ("Helvetica", "", 9)
                pdf.set_font(*font_n9)
                pdf.multi_cell(0, 5, desc[:300])
            pdf.ln(1)
    else:
        _pdf_empty(pdf, "No vulnerabilities identified.", use_unicode)

    # ── compliance gap analysis ─────────────────────────────────────────
    framework = payload.compliance_framework
    if framework in ("dengbao20", "iso27001", "pcidss"):
        from reports.compliance import map_findings_to_compliance, generate_compliance_summary

        # Convert structured data to dicts for the mapper
        vuln_dicts = [
            {"cve": _get_field(v, "cve"), "name": _get_field(v, "name"),
             "severity": _get_field(v, "severity", "medium"),
             "description": _get_field(v, "description", "")}
            for v in vulns_list
        ]
        asset_dicts = [
            {"ip": _get_field(a, "ip"), "hostname": _get_field(a, "hostname"),
             "os": _get_field(a, "os"), "ports": str(_get_field(a, "ports", []))}
            for a in assets_list
        ]
        cred_dicts = [
            {"protocol": _get_field(c, "protocol"), "username": _get_field(c, "username"),
             "password_masked": _get_field(c, "password_masked")}
            for c in creds_list
        ]

        mapping = map_findings_to_compliance(vuln_dicts, asset_dicts, cred_dicts, framework)
        summary = generate_compliance_summary(mapping, framework)

        pdf.add_page()
        _pdf_section(pdf, "合规差距分析", use_unicode)
        pdf.set_fill_color(30, 41, 59)
        pdf.set_text_color(148, 163, 184)
        font_n8 = ("cjk", "", 8) if use_unicode else ("Helvetica", "", 8)
        pdf.set_font(*font_n8)
        for line in summary.split("\n")[:120]:
            if not line.strip():
                continue
            if line.startswith("[") and "]" in line:
                pdf.set_text_color(96, 165, 250)
                pdf.cell(0, 5, line, new_x="LMARGIN", new_y="NEXT")
            elif line.startswith(("修复建议", "描述", "关联")):
                pdf.set_text_color(226, 232, 240)
                pdf.cell(0, 5, f"  {line}", new_x="LMARGIN", new_y="NEXT")
            else:
                pdf.set_text_color(148, 163, 184)
                pdf.cell(0, 5, f"  {line}", new_x="LMARGIN", new_y="NEXT")

    # ── timeline ────────────────────────────────────────────────────────
    pdf.add_page()
    _pdf_section(pdf, "Attack Timeline", use_unicode)
    plan = task.get("attack_plan", [])
    if plan:
        for step in plan[:50]:
            sid = step.get("step_id", "?")
            tech = step.get("technique", "")
            desc = step.get("description", "")
            status = step.get("status", "pending")
            tool = step.get("tool", "")
            color = {
                "success": (0, 255, 65), "failed": (239, 68, 68),
                "running": (251, 191, 36), "executed": (96, 165, 250),
                "pending": (148, 163, 184),
            }.get(status, (148, 163, 184))
            pdf.set_text_color(*color)
            font_b10 = ("cjk", "B", 10) if use_unicode else ("Helvetica", "B", 10)
            pdf.set_font(*font_b10)
            pdf.cell(0, 6, f"Step {sid} [{status.upper()}] {tech} — {tool}", new_x="LMARGIN", new_y="NEXT")
            pdf.set_text_color(148, 163, 184)
            font_n9 = ("cjk", "", 9) if use_unicode else ("Helvetica", "", 9)
            pdf.set_font(*font_n9)
            pdf.multi_cell(0, 5, f"  {desc}")
            pdf.ln(1)
    else:
        _pdf_empty(pdf, "No attack plan recorded.", use_unicode)

    # ── footer ──────────────────────────────────────────────────────────
    pdf.ln(10)
    pdf.set_draw_color(51, 65, 85)
    pdf.line(20, pdf.get_y(), 190, pdf.get_y())
    pdf.ln(4)
    pdf.set_text_color(100, 116, 139)
    font_n8 = ("cjk", "", 8) if use_unicode else ("Helvetica", "", 8)
    pdf.set_font(*font_n8)
    pdf.cell(0, 5, f"Generated by Pentest Platform v0.1.0  |  Task: {task_id}  |  Classification: CONFIDENTIAL", align="C")

    return pdf.output()


def _pdf_section(pdf, title: str, use_unicode: bool) -> None:
    font_s = ("cjk", "B", 14) if use_unicode else ("Helvetica", "B", 14)
    pdf.set_font(*font_s)
    pdf.set_text_color(226, 232, 240)
    pdf.cell(0, 10, title, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)


def _pdf_empty(pdf, msg: str, use_unicode: bool) -> None:
    font = ("cjk", "", 10) if use_unicode else ("Helvetica", "", 10)
    pdf.set_font(*font)
    pdf.set_text_color(148, 163, 184)
    pdf.cell(0, 8, f"  {msg}", new_x="LMARGIN", new_y="NEXT")


def _auto_summary(task: Dict[str, Any], structured: Dict[str, Any]) -> str:
    assets = structured.get("assets", [])
    creds = structured.get("credentials", [])
    vulns = structured.get("vulnerabilities", [])
    compromised = task.get("compromised_assets", [])
    shells = [a for a in compromised if a.get("asset_type") == "shell"]
    parts = [
        f"Engagement completed with status: {task.get('status', 'unknown').upper()}.",
        f"Phase: {task.get('phase', 'N/A')}, Iterations: {task.get('iteration', 0)}.",
    ]
    if assets:
        parts.append(f"Discovered {len(assets)} live hosts across the target range.")
    if creds:
        parts.append(f"Obtained {len(creds)} valid credentials.")
    if vulns:
        critical = sum(1 for v in vulns if _get_field(v, "severity", "medium") == "critical")
        parts.append(f"Identified {len(vulns)} vulnerabilities ({critical} critical).")
    if shells:
        parts.append(f"Achieved remote code execution on {len(shells)} host(s).")
    if not any([assets, creds, vulns, shells]):
        parts.append("The engagement did not yield significant findings.")
    return " ".join(parts)


def _get_field(obj: Any, key: str, default: Any = "") -> Any:
    if hasattr(obj, "dict"):
        return getattr(obj, key, default)
    if isinstance(obj, dict):
        return obj.get(key, default)
    return default

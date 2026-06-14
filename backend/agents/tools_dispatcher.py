"""
Tool dispatcher — bridges LangGraph executor_node to real plugin instances.

Maps LLM-planned tool names (from the attack-plan JSON) to the actual
plugin execute() / spray() / run_poc() / generate_email() methods.

Error handling
--------------
- Unknown tool   → returns "[error] unknown tool '{name}'"
- Plugin raises  → returns "[exception] {tool}: {exc}"
- Timeout        → returns "[timeout] {tool} exceeded {timeout}s"
"""

import asyncio
import json
from typing import Any, Dict, List

from loguru import logger

from plugins.credential_spray import CredentialSprayEngine, Protocol, SpraySummary
from plugins.spear_phishing import SpearPhishingEngine, TargetProfile
from sandbox.docker_runner import SecureSandbox
from tools.nmap_tool import NmapTool


# ── singleton plugin instances (lazy init for sandbox / phishing) ──────────

_nmap = NmapTool()
_credential_spray = CredentialSprayEngine(max_concurrency=3)

_sandbox: SecureSandbox | None = None
_phishing: SpearPhishingEngine | None = None


def _get_sandbox() -> SecureSandbox:
    global _sandbox
    if _sandbox is None:
        _sandbox = SecureSandbox()
    return _sandbox


def _get_phishing() -> SpearPhishingEngine:
    global _phishing
    if _phishing is None:
        _phishing = SpearPhishingEngine(output_dir="./lures")
    return _phishing


# ── per-tool dispatch helpers ──────────────────────────────────────────────


async def _dispatch_nmap(params: Dict[str, Any]) -> str:
    target = params.get("target", "")
    if not target:
        return "[error] nmap_scan: 'target' parameter is required"

    result = await _nmap.execute(target, **{k: v for k, v in params.items() if k != "target"})
    if result.success:
        return f"[nmap] {result.summary}\n{result.output}"
    return f"[nmap] {result.summary}\n{result.error}"


async def _dispatch_credential_spray(params: Dict[str, Any]) -> str:
    targets = params.get("targets", [])
    if isinstance(targets, str):
        targets = [targets]
    if not targets:
        return "[error] credential_spray: 'targets' parameter is required"

    protocol_str = params.get("protocol", "ssh").lower()
    try:
        protocol = Protocol(protocol_str)
    except ValueError:
        return f"[error] credential_spray: unknown protocol '{protocol_str}', supported: ssh, rdp, mysql"

    usernames = params.get("usernames", ["root", "admin"])
    if isinstance(usernames, str):
        usernames = [usernames]

    passwords = params.get("passwords", ["admin", "password", "123456", "root"])
    if isinstance(passwords, str):
        passwords = [passwords]

    port = params.get("port")
    timeout = params.get("timeout", 10)
    stop_on_first = params.get("stop_on_first", True)

    summary: SpraySummary = await _credential_spray.spray(
        targets=targets,
        protocol=protocol,
        usernames=usernames,
        passwords=passwords,
        port=port,
        timeout=timeout,
        stop_on_first=stop_on_first,
    )

    parts: List[str] = [
        f"[credential_spray] {summary.protocol} — "
        f"{summary.total_attempts} attempts, "
        f"{summary.successful} success, {summary.failed} failed, "
        f"{summary.errors} errors in {summary.duration_sec:.1f}s",
    ]
    for cred in summary.credentials:
        parts.append(
            f"[+] {cred.username}:{cred.password} @ {cred.target}:{cred.port} ({cred.protocol})"
        )
    if not summary.credentials and summary.successful == 0:
        parts.append("[-] No valid credentials found.")

    return "\n".join(parts)


async def _dispatch_run_poc(params: Dict[str, Any]) -> str:
    poc_code = params.get("poc_code", "")
    if not poc_code:
        return "[error] run_poc: 'poc_code' parameter is required"

    target_url = params.get("target_url", "")
    timeout = params.get("timeout", 30)

    sandbox = _get_sandbox()
    result = await sandbox.run_poc(
        poc_code=poc_code,
        target_url=target_url,
        timeout=timeout,
    )

    parts = [
        f"[sandbox] exit_code={result.exit_code} "
        f"duration={result.duration_ms:.0f}ms container={result.container_id[:12] if result.container_id else 'N/A'}",
    ]
    if result.stdout:
        parts.append(f"--- stdout ---\n{result.stdout[-2000:]}")
    if result.stderr:
        parts.append(f"--- stderr ---\n{result.stderr[-2000:]}")
    if result.error:
        parts.append(f"[!] {result.error}")

    return "\n".join(parts)


async def _dispatch_send_phishing(params: Dict[str, Any]) -> str:
    profile_data = params.get("target_profile", {})
    if not profile_data:
        return "[error] send_phishing: 'target_profile' parameter is required"

    profile = TargetProfile(**profile_data)
    phishing = _get_phishing()

    # Generate email
    email = await phishing.generate_email(profile)

    parts = [
        f"[phishing] 邮件已生成: '{email.subject}'",
        f"发件人: {email.sender_display}",
        f"策略: {email.reasoning}",
        f"--- 纯文本 ---",
        email.body_plain[:2000],
    ]

    # Optionally generate weaponised document
    payload_url = params.get("payload_url", "")
    if payload_url:
        try:
            doc = await phishing.generate_weaponized_docx(
                profile,
                payload_url=payload_url,
                doc_title=params.get("doc_title", f"内部通知 — {profile.company or 'Confidential'}"),
            )
            parts.append(
                f"--- 武器化文档 ---\n"
                f"文件: {doc.file_path}\n"
                f"大小: {doc.file_size_bytes:,} bytes\n"
                f"宏已嵌入: {doc.macro_embedded}"
            )
        except Exception as exc:
            parts.append(f"[!] 武器化文档生成失败: {exc}")

    return "\n".join(parts)


# ── master dispatch table ──────────────────────────────────────────────────

DISPATCH_TABLE: Dict[str, Any] = {
    "nmap_scan":         _dispatch_nmap,
    "credential_spray":  _dispatch_credential_spray,
    "run_poc":           _dispatch_run_poc,
    "send_phishing":     _dispatch_send_phishing,
}

# Aliases the LLM might use
DISPATCH_TABLE["nmap"]             = _dispatch_nmap
DISPATCH_TABLE["port_scan"]        = _dispatch_nmap
DISPATCH_TABLE["spray"]            = _dispatch_credential_spray
DISPATCH_TABLE["bruteforce"]       = _dispatch_credential_spray
DISPATCH_TABLE["sandbox"]          = _dispatch_run_poc
DISPATCH_TABLE["poc"]              = _dispatch_run_poc
DISPATCH_TABLE["phishing"]         = _dispatch_send_phishing
DISPATCH_TABLE["spear_phishing"]   = _dispatch_send_phishing


# ── public dispatch function ───────────────────────────────────────────────

async def dispatch_tool(
    tool_name: str,
    params: Dict[str, Any],
    *,
    timeout: int = 120,
) -> str:
    """
    Route a tool call from the LLM attack plan to the correct plugin.

    Parameters
    ----------
    tool_name : str
        The ``"tool"`` field from the planner's JSON step.
    params : dict
        The ``"params"`` field from the planner's JSON step.
    timeout : int
        Per-invocation timeout in seconds.

    Returns
    -------
    str
        Formatted output suitable for ``execution_logs``.
        Error strings are prefixed with ``[error]`` or ``[exception]``
        so the critic node can parse them.
    """
    handler = DISPATCH_TABLE.get(tool_name)
    if handler is None:
        known = sorted(set(DISPATCH_TABLE.keys()))
        return f"[error] unknown tool '{tool_name}'. Available: {', '.join(known)}"

    logger.info(f"[dispatcher] {tool_name} ← {json.dumps(params, ensure_ascii=False, default=str)[:300]}")

    try:
        result = await asyncio.wait_for(handler(params), timeout=timeout)
        return result
    except asyncio.TimeoutError:
        return f"[timeout] tool '{tool_name}' exceeded {timeout}s"
    except Exception as exc:
        logger.exception(f"[dispatcher] {tool_name} raised exception")
        return f"[exception] tool '{tool_name}': {type(exc).__name__}: {exc}"

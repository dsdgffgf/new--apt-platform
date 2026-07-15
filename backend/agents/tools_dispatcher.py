"""
Tool dispatcher — bridges LangGraph executor_node to real plugin instances.

Maps LLM-planned tool names (from the attack-plan JSON) to the actual
plugin execute() / spray() / run_poc() / generate_email() methods.

Error handling
--------------
- Unknown tool   → DispatchResult(error_type="unknown_tool", ...)
- Plugin raises  → DispatchResult(error_type="exception", ...)
- Timeout        → DispatchResult(error_type="timeout", ...)
"""

import asyncio
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List

from loguru import logger

from plugins.credential_spray import CredentialSprayEngine, PasswordDictGenerator, Protocol, SpraySummary
from plugins.spear_phishing import SpearPhishingEngine, TargetProfile
from sandbox.docker_runner import SecureSandbox
from tools.nmap_tool import NmapTool
from tools.web_scanner import WebVulnScanner


# ═══════════════════════════════════════════════════════════════════════════════
# Structured result
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class DispatchResult:
    """Structured result so the executor can programmatically distinguish
    success from failure — no LLM-based error-string parsing needed."""
    success: bool
    output: str
    error_type: str | None = None   # "validation" | "timeout" | "exception" | "unknown_tool"


# ── singleton plugin instances (lazy init for sandbox / phishing) ──────────

_nmap = NmapTool()
_web_scanner = WebVulnScanner(rate_delay=0.5, max_requests=500)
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


async def _dispatch_nmap(params: Dict[str, Any]) -> DispatchResult:
    target = params.get("target", "")
    if not target:
        return DispatchResult(False, "[error] nmap_scan: 'target' parameter is required", "validation")

    result = await _nmap.execute(target, **{k: v for k, v in params.items() if k != "target"})
    if result.success:
        return DispatchResult(True, f"[nmap] {result.summary}\n{result.output}")
    return DispatchResult(False, f"[nmap] {result.summary}\n{result.error}", "exception")


async def _dispatch_credential_spray(params: Dict[str, Any]) -> DispatchResult:
    targets = params.get("targets", [])
    if isinstance(targets, str):
        targets = [targets]
    if not targets:
        return DispatchResult(False, "[error] credential_spray: 'targets' parameter is required", "validation")

    protocol_str = params.get("protocol", "ssh").lower()
    try:
        protocol = Protocol(protocol_str)
    except ValueError:
        return DispatchResult(
            False,
            f"[error] credential_spray: unknown protocol '{protocol_str}', supported: ssh, rdp, mysql",
            "validation",
        )

    usernames = params.get("usernames", ["root", "admin"])
    if isinstance(usernames, str):
        usernames = [usernames]

    passwords = params.get("passwords")
    if not passwords:
        passwords = PasswordDictGenerator.generate(include_common=True)
    elif isinstance(passwords, str):
        passwords = [passwords]

    port = params.get("port")
    timeout_param = params.get("timeout", 10)
    stop_on_first = params.get("stop_on_first", True)

    summary: SpraySummary = await _credential_spray.spray(
        targets=targets, protocol=protocol, usernames=usernames,
        passwords=passwords, port=port, timeout=timeout_param,
        stop_on_first=stop_on_first,
    )

    parts: List[str] = [
        f"[credential_spray] {summary.protocol} — "
        f"{summary.total_attempts} attempts, "
        f"{summary.successful} success, {summary.failed} failed, "
        f"{summary.errors} errors in {summary.duration_sec:.1f}s",
    ]
    for cred in summary.credentials:
        parts.append(f"[+] {cred.username}:{cred.password} @ {cred.target}:{cred.port} ({cred.protocol})")
    if not summary.credentials and summary.successful == 0:
        parts.append("[-] No valid credentials found.")

    return DispatchResult(True, "\n".join(parts))


async def _dispatch_run_poc(params: Dict[str, Any]) -> DispatchResult:
    from sandbox.poc_library import get_poc

    target_url = params.get("target_url", "")
    timeout_param = params.get("timeout", 30)
    vuln_type = params.get("vuln_type", "")
    poc_code = params.get("poc_code", "")

    # ── New path: pre-built PoC from library ─────────────────────
    if vuln_type and not poc_code:
        script = get_poc(vuln_type)
        if not script:
            from sandbox.poc_library import list_poc_types
            available = list_poc_types()
            return DispatchResult(
                False,
                f"[error] run_poc: unknown vuln_type '{vuln_type}'. Available: {', '.join(available)}",
                "validation",
            )
        poc_code = script
        logger.info(f"[dispatcher] run_poc using pre-built script for vuln_type={vuln_type}")

    # ── Validation ───────────────────────────────────────────────
    if not poc_code:
        return DispatchResult(
            False,
            "[error] run_poc: either 'vuln_type' (pre-built PoC) or 'poc_code' (custom) is required",
            "validation",
        )

    # Inject extra params as env vars for the PoC script
    extra_env = {}
    for key in ("payload", "param", "file", "cve_id", "extra_code"):
        if key in params:
            extra_env[key.upper()] = str(params[key])

    sandbox = _get_sandbox()
    # Pre-built PoCs need network to reach the target; custom code stays air-gapped
    allow_net = bool(vuln_type) or params.get("allow_network", False)
    t0 = asyncio.get_event_loop().time()
    result = await sandbox.run_poc(
        poc_code=poc_code,
        target_url=target_url,
        timeout=timeout_param,
        env_vars=extra_env if extra_env else None,
        allow_network=allow_net,
    )

    from core.metrics import sandbox_executions as _se, sandbox_duration as _sd
    _se.labels(exit_code=str(result.exit_code)).inc()
    _sd.observe(asyncio.get_event_loop().time() - t0)

    parts = [
        f"[sandbox] exit_code={result.exit_code} "
        f"duration={result.duration_ms:.0f}ms "
        f"container={result.container_id[:12] if result.container_id else 'N/A'}",
    ]
    if result.stdout:
        parts.append(f"--- stdout ---\n{result.stdout[-2000:]}")
    if result.stderr:
        parts.append(f"--- stderr ---\n{result.stderr[-2000:]}")
    if result.error:
        parts.append(f"[!] {result.error}")

    success = result.exit_code == 0 and not result.error
    return DispatchResult(success, "\n".join(parts), error_type=None if success else "exception")


async def _dispatch_send_phishing(params: Dict[str, Any]) -> DispatchResult:
    profile_data = params.get("target_profile", {})
    if not profile_data:
        return DispatchResult(False, "[error] send_phishing: 'target_profile' parameter is required", "validation")

    profile = TargetProfile(**profile_data)
    phishing = _get_phishing()

    email = await phishing.generate_email(profile)

    parts = [
        f"[phishing] 邮件已生成: '{email.subject}'",
        f"发件人: {email.sender_display}",
        f"策略: {email.reasoning}",
        f"--- 纯文本 ---",
        email.body_plain[:2000],
    ]

    payload_url = params.get("payload_url", "")
    if payload_url:
        try:
            doc = await phishing.generate_weaponized_docx(
                profile, payload_url=payload_url,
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

    return DispatchResult(True, "\n".join(parts))


async def _dispatch_web_scan(params: Dict[str, Any]) -> DispatchResult:
    target_url = params.get("target_url", "") or params.get("target", "")
    if not target_url:
        return DispatchResult(False, "[error] web_scan: 'target_url' parameter is required", "validation")

    scan_sqli = params.get("scan_sqli", True)
    scan_xss = params.get("scan_xss", True)
    scan_lfi = params.get("scan_lfi", True)
    scan_dirs = params.get("scan_dirs", True)
    scan_fingerprint = params.get("scan_fingerprint", True)
    logger.info(f"[dispatcher] web_scan params: scan_sqli={scan_sqli} scan_xss={scan_xss} scan_lfi={scan_lfi} scan_dirs={scan_dirs} scan_fingerprint={scan_fingerprint}")

    result = await _web_scanner.execute(
        target_url, scan_sqli=scan_sqli, scan_xss=scan_xss,
        scan_lfi=scan_lfi, scan_dirs=scan_dirs, scan_fingerprint=scan_fingerprint,
    )

    if result.success:
        return DispatchResult(True, result.output)
    return DispatchResult(False, f"[error] web_scan: {result.error}", "exception")


async def _dispatch_cve_search(params: Dict[str, Any]) -> DispatchResult:
    query = params.get("query", "")
    cpe_strings = params.get("cpe_strings", [])
    framework = params.get("framework", "")

    if not query and not cpe_strings and not framework:
        return DispatchResult(False, "[error] cve_search: 'query', 'cpe_strings', or 'framework' is required", "validation")

    from plugins.cve_enricher import get_cve_enricher
    from core.config import settings
    enricher = get_cve_enricher()
    if not enricher._initialized:
        try:
            await enricher.initialize(api_key=settings.NVD_API_KEY)
        except Exception:
            return DispatchResult(False, "[error] cve_search: CVE feed initialization failed, try again shortly", "exception")

    results: list = []
    if query:
        results = enricher.search(query)
    if cpe_strings and isinstance(cpe_strings, list):
        for cpe in cpe_strings:
            results.extend(enricher.enrich_from_cpe(cpe))
    if framework:
        fw_version = params.get("version", "")
        if not fw_version:
            ver_match = re.search(r"(\d+\.\d+(?:\.\d+)?)", framework)
            if ver_match:
                fw_version = ver_match.group(1)
        results = enricher.enrich_from_tech(framework, fw_version)

    if not results:
        return DispatchResult(True, f"[cve_search] No CVEs found for query={query!r}")

    parts = [f"[cve_search] {len(results)} CVE(s) found:"]
    for entry in results[:15]:
        parts.append(entry.to_summary())
    return DispatchResult(True, "\n".join(parts))


# ── master dispatch table ──────────────────────────────────────────────────

DISPATCH_TABLE: Dict[str, Any] = {
    "nmap_scan":         _dispatch_nmap,
    "web_scan":          _dispatch_web_scan,
    "credential_spray":  _dispatch_credential_spray,
    "run_poc":           _dispatch_run_poc,
    "send_phishing":     _dispatch_send_phishing,
    "cve_search":        _dispatch_cve_search,
}

DISPATCH_TABLE["nmap"]             = _dispatch_nmap
DISPATCH_TABLE["port_scan"]        = _dispatch_nmap
DISPATCH_TABLE["web_vuln_scan"]    = _dispatch_web_scan
DISPATCH_TABLE["web_scanner"]      = _dispatch_web_scan
DISPATCH_TABLE["sql_injection"]    = _dispatch_web_scan
DISPATCH_TABLE["xss_test"]         = _dispatch_web_scan
DISPATCH_TABLE["dir_bruteforce"]   = _dispatch_web_scan
DISPATCH_TABLE["spray"]            = _dispatch_credential_spray
DISPATCH_TABLE["bruteforce"]       = _dispatch_credential_spray
DISPATCH_TABLE["sandbox"]          = _dispatch_run_poc
DISPATCH_TABLE["poc"]              = _dispatch_run_poc
DISPATCH_TABLE["phishing"]         = _dispatch_send_phishing
DISPATCH_TABLE["spear_phishing"]   = _dispatch_send_phishing
DISPATCH_TABLE["cve_lookup"]       = _dispatch_cve_search
DISPATCH_TABLE["vuln_lookup"]      = _dispatch_cve_search


# ── public dispatch function ───────────────────────────────────────────────

async def dispatch_tool(
    tool_name: str,
    params: Dict[str, Any],
    *,
    timeout: int = 120,
) -> DispatchResult:
    """Route a tool call from the LLM attack plan to the correct plugin.

    Returns a structured ``DispatchResult`` so the executor can
    programmatically distinguish success from failure.
    """
    handler = DISPATCH_TABLE.get(tool_name)
    if handler is None:
        known = sorted(set(DISPATCH_TABLE.keys()))
        return DispatchResult(
            False,
            f"[error] unknown tool '{tool_name}'. Available: {', '.join(known)}",
            "unknown_tool",
        )

    logger.info(f"[dispatcher] {tool_name} ← {json.dumps(params, ensure_ascii=False, default=str)[:300]}")

    try:
        result = await asyncio.wait_for(handler(params), timeout=timeout)
        return result
    except asyncio.TimeoutError:
        return DispatchResult(
            False,
            f"[timeout] tool '{tool_name}' exceeded {timeout}s",
            "timeout",
        )
    except Exception as exc:
        logger.exception(f"[dispatcher] {tool_name} raised exception")
        return DispatchResult(
            False,
            f"[exception] tool '{tool_name}': {type(exc).__name__}: {exc}",
            "exception",
        )

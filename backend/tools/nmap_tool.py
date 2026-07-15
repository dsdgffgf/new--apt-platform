"""
Async nmap wrapper with strict parameter whitelisting and XML→JSON parsing.

Injection prevention
--------------------
Every user-supplied value is validated against a closed set of allowed
scan types, flags, timing templates, and port-range regexes.  Raw shell
metacharacters are rejected before ``create_subprocess_exec`` is called.
"""

import asyncio
import ipaddress
import re
import subprocess
import xml.etree.ElementTree as ET
from typing import Any, ClassVar, Dict, List, Set

from loguru import logger

from tools.base import BaseSecurityTool, ToolResult


class NmapTool(BaseSecurityTool):
    tool_name: ClassVar[str] = "nmap"
    category: ClassVar[str] = "scanner"
    description: ClassVar[str] = (
        "Asynchronous nmap port scanner.  Supports SYN, TCP-connect, UDP, "
        "version-detection and OS-fingerprinting scans.  XML output is "
        "parsed into structured JSON."
    )

    # ── parameter whitelists ──────────────────────────────────────────

    ALLOWED_SCAN_TYPES: Set[str] = {
        "-sS", "-sT", "-sU", "-sV", "-sC",
        "-sN", "-sF", "-sX", "-sA", "-sW", "-sM",
    }

    ALLOWED_FLAGS: Set[str] = {
        "-p", "-T", "-O", "-Pn", "-n", "-R",
        "--osscan-guess", "--version-intensity", "--top-ports",
        "--max-retries", "--min-rate", "--max-rate",
        "-sU", "-sV", "-sC",
    }

    TIMING_TEMPLATES: Set[str] = {"0", "1", "2", "3", "4", "5"}

    # Regex for safe values: ports, intensity, rates, retries
    _PORT_RE = re.compile(r"^[\d,\-]+$")
    _INT_RE = re.compile(r"^\d+$")
    _RATE_RE = re.compile(r"^\d+$")
    _INTENSITY_RE = re.compile(r"^[0-9]$")

    # ── validation ────────────────────────────────────────────────────

    def validate_target(self, target: str) -> bool:
        """Accept valid IPv4 / IPv6 / hostname; reject shell metacharacters."""
        if not target or not target.strip():
            return False
        # Reject shell metacharacters
        if re.search(r"[;&|`$(){}\[\]<>!\\'\"]", target):
            logger.warning(f"[nmap] suspicious characters in target: {target!r}")
            return False
        # Accept valid IPs or hostnames
        try:
            ipaddress.ip_address(target)
            return True
        except ValueError:
            pass
        try:
            ipaddress.ip_network(target, strict=False)
            return True
        except ValueError:
            pass
        # Loose hostname check
        if re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-\.]*[a-zA-Z0-9])?$", target):
            return True
        return False

    def validate_params(self, params: Dict[str, Any]) -> bool:
        """Whitelist every parameter before it reaches the shell."""

        # scan_type
        scan_type = params.get("scan_type", "-sS")
        if scan_type not in self.ALLOWED_SCAN_TYPES:
            logger.warning(f"[nmap] rejected scan_type: {scan_type!r}")
            return False

        # timing
        timing = params.get("timing", "4")
        if str(timing) not in self.TIMING_TEMPLATES:
            logger.warning(f"[nmap] rejected timing: {timing!r}")
            return False

        # ports
        ports = params.get("ports")
        if ports is not None:
            ports = str(ports)
            if not self._PORT_RE.fullmatch(ports):
                logger.warning(f"[nmap] rejected ports: {ports!r}")
                return False

        # extra_flags
        extra = params.get("extra_flags", [])
        if isinstance(extra, str):
            extra = extra.split()
        for flag in extra:
            if flag.startswith("-") and flag not in self.ALLOWED_FLAGS:
                logger.warning(f"[nmap] rejected flag: {flag!r}")
                return False

        # version-intensity
        vi = params.get("version_intensity")
        if vi is not None and not self._INTENSITY_RE.fullmatch(str(vi)):
            logger.warning(f"[nmap] rejected version_intensity: {vi!r}")
            return False

        # top-ports
        tp = params.get("top_ports")
        if tp is not None and not self._INT_RE.fullmatch(str(tp)):
            logger.warning(f"[nmap] rejected top_ports: {tp!r}")
            return False

        # rate limits
        for key in ("min_rate", "max_rate", "max_retries"):
            val = params.get(key)
            if val is not None and not self._RATE_RE.fullmatch(str(val)):
                logger.warning(f"[nmap] rejected {key}: {val!r}")
                return False

        # os_detection — must be bool
        od = params.get("os_detection")
        if od is not None and not isinstance(od, bool):
            return False

        # skip_ping — must be bool
        sp = params.get("skip_ping")
        if sp is not None and not isinstance(sp, bool):
            return False

        return True

    # ── execution ─────────────────────────────────────────────────────

    async def execute(self, target: str, **params: Any) -> ToolResult:
        """Build and execute the nmap command, parse XML output."""

        cmd = ["nmap"]

        # scan type — LLM sometimes packs multiple flags into one string.
        # -sS requires raw sockets (root); replace with -sT which works unprivileged.
        scan_type = params.get("scan_type", "-sT")
        raw = scan_type.split()
        sanitized = ["-sT" if p == "-sS" else p for p in raw]
        for part in sanitized:
            cmd.append(part)

        # version detection
        if params.get("version_detection", True) and "-sV" not in cmd:
            cmd.append("-sV")

        # timing
        timing = str(params.get("timing", "4"))
        cmd.extend(["-T", timing])

        # ports
        ports = params.get("ports")
        if ports:
            cmd.extend(["-p", str(ports)])
        elif params.get("top_ports"):
            cmd.extend(["--top-ports", str(params["top_ports"])])

        # OS detection — requires raw sockets (root), skip to avoid dnet errors
        # if params.get("os_detection"):
        #     cmd.append("-O")

        # skip host discovery
        if params.get("skip_ping"):
            cmd.append("-Pn")

        # extra flags
        extra = params.get("extra_flags", [])
        if isinstance(extra, str):
            extra = extra.split()
        for flag in extra:
            if flag in self.ALLOWED_FLAGS:
                cmd.append(flag)

        # version intensity
        vi = params.get("version_intensity")
        if vi is not None:
            cmd.extend(["--version-intensity", str(vi)])

        # rate / retry
        for flag, key in [("--min-rate", "min_rate"),
                          ("--max-rate", "max_rate"),
                          ("--max-retries", "max_retries")]:
            val = params.get(key)
            if val is not None:
                cmd.extend([flag, str(val)])

        # XML to stdout — we parse it
        cmd.extend(["-oX", "-"])

        # target
        cmd.append(target)

        logger.debug(f"[nmap] running: {' '.join(cmd)}")

        # ── spawn ────────────────────────────────────────────────────
        try:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=params.get("timeout", 300)
                )
            except NotImplementedError:
                # Windows ProactorEventLoop doesn't support subprocesses —
                # fall back to sync subprocess via run_in_executor.
                loop = asyncio.get_running_loop()
                proc = await loop.run_in_executor(
                    None,
                    lambda: subprocess.run(cmd, capture_output=True, timeout=params.get("timeout", 300)),
                )
                stdout, stderr = proc.stdout, proc.stderr
        except FileNotFoundError:
            return ToolResult(
                success=False,
                tool_name=self.tool_name,
                target=target,
                error="nmap binary not found on PATH — install nmap first",
            )
        except asyncio.TimeoutError:
            return ToolResult(
                success=False,
                tool_name=self.tool_name,
                target=target,
                error=f"nmap timed out after {params.get('timeout', 300)}s",
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                success=False,
                tool_name=self.tool_name,
                target=target,
                error=f"nmap timed out after {params.get('timeout', 300)}s",
            )

        xml_text = stdout.decode(errors="replace")
        stderr_text = stderr.decode(errors="replace")

        # Warnings to stderr are normal for nmap — only treat as error if XML is empty
        if not xml_text.strip():
            return ToolResult(
                success=False,
                tool_name=self.tool_name,
                target=target,
                error=stderr_text or "(empty response)",
            )

        # ── parse ────────────────────────────────────────────────────
        try:
            parsed = self._parse_xml(xml_text)
        except ET.ParseError as exc:
            return ToolResult(
                success=False,
                tool_name=self.tool_name,
                target=target,
                error=f"XML parse error: {exc}",
            )

        if stderr_text.strip():
            parsed.setdefault("warnings", []).append(stderr_text.strip())

        return ToolResult(
            success=True,
            tool_name=self.tool_name,
            target=target,
            output=json_dumps(parsed),
            metadata=parsed,
        )

    # ── XML → JSON parser ─────────────────────────────────────────────

    @staticmethod
    def _parse_xml(xml_text: str) -> Dict[str, Any]:
        """Convert nmap ``-oX -`` output to a compact JSON structure."""
        root = ET.fromstring(xml_text)

        result: Dict[str, Any] = {
            "scanner": root.get("scanner", "nmap"),
            "args": root.get("args", ""),
            "start": root.get("start", ""),
            "hosts": [],
        }

        run_stats = root.find("runstats")
        if run_stats is not None:
            finished = run_stats.find("finished")
            if finished is not None:
                result["summary"] = finished.get("summary", "")

        for host_elem in root.findall("host"):
            host: Dict[str, Any] = {"status": "", "addresses": [], "hostnames": [], "ports": []}

            status_elem = host_elem.find("status")
            if status_elem is not None:
                host["status"] = status_elem.get("state", "unknown")

            for addr in host_elem.findall("address"):
                host["addresses"].append({
                    "addr": addr.get("addr", ""),
                    "addrtype": addr.get("addrtype", ""),
                    "vendor": addr.get("vendor", ""),
                })

            for hname in host_elem.findall("hostnames/hostname"):
                host["hostnames"].append({
                    "name": hname.get("name", ""),
                    "type": hname.get("type", ""),
                })

            ports_elem = host_elem.find("ports")
            if ports_elem is not None:
                for port_elem in ports_elem.findall("port"):
                    port_id = port_elem.get("portid", "")
                    protocol = port_elem.get("protocol", "")
                    state_elem = port_elem.find("state")
                    state = state_elem.get("state", "unknown") if state_elem is not None else "unknown"

                    service_elem = port_elem.find("service")
                    service: Dict[str, Any] = {}
                    if service_elem is not None:
                        service = {
                            "name": service_elem.get("name", ""),
                            "product": service_elem.get("product", ""),
                            "version": service_elem.get("version", ""),
                            "extrainfo": service_elem.get("extrainfo", ""),
                            "ostype": service_elem.get("ostype", ""),
                            "cpe": [
                                cpe.text
                                for cpe in service_elem.findall("cpe")
                                if cpe.text
                            ],
                        }

                    scripts: List[Dict[str, str]] = []
                    for script_elem in port_elem.findall("script"):
                        scripts.append({
                            "id": script_elem.get("id", ""),
                            "output": script_elem.get("output", ""),
                        })

                    host["ports"].append({
                        "port": port_id,
                        "protocol": protocol,
                        "state": state,
                        "service": service,
                        "scripts": scripts,
                    })

            # OS detection
            os_elem = host_elem.find("os")
            if os_elem is not None:
                os_matches: List[Dict[str, str]] = []
                for match in os_elem.findall("osmatch"):
                    os_matches.append({
                        "name": match.get("name", ""),
                        "accuracy": match.get("accuracy", ""),
                        "family": match.get("osfamily", ""),
                    })
                host["os_matches"] = os_matches

            result["hosts"].append(host)

        return result


# ── tiny json helper (avoids importing json for the one-liner) ─────────────

def json_dumps(obj: Any) -> str:
    import json
    return json.dumps(obj, ensure_ascii=False, indent=2, default=str)

"""
Target validation endpoint.

POST  /api/v1/targets/validate  — check whether a target IP / domain is in
                                  the authorised scope.
"""

import ipaddress
import re

from fastapi import APIRouter, Depends
from loguru import logger
from pydantic import BaseModel, Field

from api.routes.tasks import verify_auth
from core.config import settings

# ═══════════════════════════════════════════════════════════════════════════════
# Models
# ═══════════════════════════════════════════════════════════════════════════════


class TargetValidateRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=255, description="IP address or hostname")


class TargetValidateResponse(BaseModel):
    is_valid: bool
    message: str
    target: str
    target_type: str = "unknown"  # "ipv4" | "ipv6" | "hostname" | "cidr"


# ═══════════════════════════════════════════════════════════════════════════════
# Authorized target ranges
# ═══════════════════════════════════════════════════════════════════════════════

# In production these would be loaded from a database or configuration.
# Built-in safe defaults: private IPv4 ranges + localhost.
_AUTHORIZED_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]

# Reserved / bogon ranges that are never authorised
_DENIED_RANGES = [
    ipaddress.ip_network("224.0.0.0/4"),   # multicast
    ipaddress.ip_network("240.0.0.0/4"),   # reserved (class E)
    ipaddress.ip_network("0.0.0.0/8"),     # "this" network
    ipaddress.ip_network("169.254.0.0/16"), # link-local
]

# Common internal hostname patterns that suggest a lab environment
_HOSTNAME_ALLOWLIST_PATTERNS = [
    re.compile(r"^.+\.(local|internal|lan|home|test|lab|dev|corp|office)$", re.IGNORECASE),
    re.compile(r"^localhost$", re.IGNORECASE),
    re.compile(r"^[a-zA-Z0-9\-]+$"),  # bare hostname (no dots)
]


# ═══════════════════════════════════════════════════════════════════════════════
# Route
# ═══════════════════════════════════════════════════════════════════════════════

router = APIRouter(prefix="/api/v1/targets", tags=["targets"])


# ═══════════════════════════════════════════════════════════════════════════════
# CVE search (uses CVEEnricher singleton)
# ═══════════════════════════════════════════════════════════════════════════════

from typing import List as ListType
from plugins.cve_enricher import get_cve_enricher, CVEEntry


@router.get("/cve/search", response_model=ListType[dict])
async def search_cve(
    q: str = "",
    token: str = Depends(verify_auth),
) -> list:
    """Search the NVD/CVE database by keyword, CPE string, or technology name."""
    if not q or len(q.strip()) < 2:
        return []
    try:
        enricher = get_cve_enricher()
        await enricher.initialize(api_key=settings.NVD_API_KEY)
        results = enricher.search(q.strip())
        return [r.to_summary_dict() for r in results[:20]]
    except Exception as exc:
        logger.warning(f"[cve] search failed for {q!r}: {exc}")
        return []


@router.post("/validate", response_model=TargetValidateResponse)
async def validate_target(
    payload: TargetValidateRequest,
    token: str = Depends(verify_auth),
) -> TargetValidateResponse:
    """
    Validate whether a target IP address or hostname is within the authorised
    testing scope.

    **Approved targets:**

    * Private IPv4 addresses (RFC 1918: 10.x, 172.16-31.x, 192.168.x).
    * Localhost (127.x).
    * Hostnames ending in .local / .internal / .lan / .test / .lab / .dev.
    * Bare hostnames without dots (assumed internal).

    **Rejected targets:**

    * Public IP addresses.
    * Multicast / reserved / link-local addresses.
    * Hostnames with public TLDs (unless explicitly whitelisted).
    """
    target = payload.target.strip()
    logger.info(f"[targets] validating: {target!r}")

    # ── 1. Try parsing as IP address ────────────────────────────────────
    try:
        ip = ipaddress.ip_address(target)
        target_type = "ipv4" if ip.version == 4 else "ipv6"

        # Reject denied ranges first
        for net in _DENIED_RANGES:
            if ip in net:
                return TargetValidateResponse(
                    is_valid=False,
                    message=f"Target {target} is in a reserved / denied range ({net}). "
                            "Only private IP ranges are authorised.",
                    target=target,
                    target_type=target_type,
                )

        # Check against authorised ranges
        for net in _AUTHORIZED_RANGES:
            if ip in net:
                return TargetValidateResponse(
                    is_valid=True,
                    message=f"Target {target} ({target_type}) is in authorised range {net}.",
                    target=target,
                    target_type=target_type,
                )

        # Not in any authorised range → public IP
        return TargetValidateResponse(
            is_valid=False,
            message=f"Target {target} ({target_type}) appears to be a public address. "
                    "Only private / internal IP ranges are authorised. "
                    "Add this range to the whitelist if it is in-scope.",
            target=target,
            target_type=target_type,
        )

    except ValueError:
        pass  # Not an IP — try hostname

    # ── 2. Try parsing as network (CIDR) ────────────────────────────────
    try:
        net = ipaddress.ip_network(target, strict=False)
        # Check if this network is fully contained in any authorised range
        for auth_net in _AUTHORIZED_RANGES:
            if net.subnet_of(auth_net):  # type: ignore[attr-defined]
                return TargetValidateResponse(
                    is_valid=True,
                    message=f"Network {target} is fully within authorised range {auth_net}.",
                    target=target,
                    target_type="cidr",
                )
        return TargetValidateResponse(
            is_valid=False,
            message=f"Network {target} is not fully within authorised ranges.",
            target=target,
            target_type="cidr",
        )
    except ValueError:
        pass  # Not a CIDR either

    # ── 3. Validate as hostname ─────────────────────────────────────────
    # Basic format check
    hostname_re = re.compile(
        r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$"
    )
    labels = target.split(".")
    if not all(hostname_re.match(label) for label in labels):
        return TargetValidateResponse(
            is_valid=False,
            message=f"Target '{target}' contains invalid characters for a hostname.",
            target=target,
            target_type="hostname",
        )

    # Reject anything that looks like a public domain TLD
    public_tlds = {".com", ".net", ".org", ".io", ".cn", ".gov", ".edu", ".co", ".uk", ".de", ".jp", ".kr", ".ru"}

    if "." in target:
        tld_match = re.search(r"\.([a-z]{2,})$", target.lower())
        if tld_match:
            tld = "." + tld_match.group(1)
            if tld in public_tlds:
                return TargetValidateResponse(
                    is_valid=False,
                    message=f"Target '{target}' has a public TLD ({tld}). "
                            "Use internal hostnames (.local, .internal, .lan, .test) "
                            "or private IP addresses.",
                    target=target,
                    target_type="hostname",
                )

    # Check hostname allowlist patterns
    for pattern in _HOSTNAME_ALLOWLIST_PATTERNS:
        if pattern.match(target):
            return TargetValidateResponse(
                is_valid=True,
                message=f"Hostname '{target}' matches internal naming pattern.",
                target=target,
                target_type="hostname",
            )

    return TargetValidateResponse(
        is_valid=False,
        message=f"Hostname '{target}' does not match any authorised pattern. "
                "Use private IPs, .local / .internal / .test domains, or bare hostnames.",
        target=target,
        target_type="hostname",
    )

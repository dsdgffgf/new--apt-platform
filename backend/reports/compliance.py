"""
Compliance framework mapping for penetration test reports.

Supports:
- GB/T 22239-2019 (等保 2.0) — 15+ controls
- ISO 27001:2022 — Annex A controls
- PCI DSS v4.0 — vulnerability management + access control
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ControlMapping:
    control_id: str
    name: str
    description: str
    finding_keywords: List[str] = field(default_factory=list)
    matched_vulns: List[Dict[str, Any]] = field(default_factory=list)
    remediation: str = ""


# ═══════════════════════════════════════════════════════════════════════════════
# Framework definitions
# ═══════════════════════════════════════════════════════════════════════════════

DENGBAO_20: List[ControlMapping] = [
    ControlMapping(
        control_id="8.1.2.1",
        name="访问控制",
        description="应启用登录失败处理、限制非法登录次数、配置超时退出。",
        finding_keywords=["ssh", "login", "brute", "弱口令", "弱密码", "default password", "credential"],
        remediation="强制实施强密码策略（≥8位、大小写+数字+特殊字符），配置 fail2ban 限制爆破尝试。",
    ),
    ControlMapping(
        control_id="8.1.2.2",
        name="安全审计",
        description="应启用安全审计功能，记录用户登录、操作行为等关键事件。",
        finding_keywords=["audit", "log", "logging", "monitor", "审计"],
        remediation="启用操作系统和应用系统的审计日志，配置日志集中收集(SIEM)，设置告警规则。",
    ),
    ControlMapping(
        control_id="8.1.3.1",
        name="入侵防范",
        description="应采取技术措施检测和阻止网络入侵行为。",
        finding_keywords=["rce", "远程代码执行", "exploit", "shell", "cve", "入侵", "overflow", "injection"],
        remediation="部署 WAF/IDS/IPS，定期进行漏洞扫描和渗透测试，及时修补已知漏洞。",
    ),
    ControlMapping(
        control_id="8.1.3.2",
        name="恶意代码防范",
        description="应安装防恶意代码软件并及时更新恶意代码库。",
        finding_keywords=["malware", "trojan", "backdoor", "webshell", "病毒", "木马"],
        remediation="部署端点防护(EDR)，定期更新病毒库，实施应用程序白名单策略。",
    ),
    ControlMapping(
        control_id="8.1.4.1",
        name="数据完整性",
        description="应确保重要数据和系统在存储和传输过程中的完整性。",
        finding_keywords=["tls", "ssl", "https", "encryption", "明文", "plaintext", "hash", "integrity"],
        remediation="对传输中的数据启用 TLS 1.2+，对存储数据实施哈希校验和加密保护。",
    ),
    ControlMapping(
        control_id="8.1.4.2",
        name="数据保密性",
        description="应确保重要数据和系统在存储和传输过程中的保密性。",
        finding_keywords=["泄露", "exposure", "disclosure", "信息泄露", "backup", "dump"],
        remediation="实施数据分类分级，对敏感数据加密存储，严格控制数据访问权限。",
    ),
    ControlMapping(
        control_id="8.1.4.3",
        name="数据备份恢复",
        description="应提供数据备份与恢复功能。",
        finding_keywords=["backup", "recovery", "灾备", "snapshot"],
        remediation="建立定期备份策略（全量+增量），异地容灾备份，定期演练恢复流程。",
    ),
    ControlMapping(
        control_id="8.2.1.1",
        name="网络安全架构",
        description="应划分安全区域，实施网络分段和边界防护。",
        finding_keywords=["open port", "开放端口", "firewall", "dmz", "segment", "vlan"],
        remediation="按业务功能和安全等级划分 VLAN/网段，实施最小权限网络ACL，关闭非必要端口。",
    ),
    ControlMapping(
        control_id="8.2.2.1",
        name="身份鉴别",
        description="应对登录用户进行身份鉴别，禁止空口令和弱口令。",
        finding_keywords=["password", "弱口令", "weak password", "空口令", "default credential", "admin/admin", "root/toor"],
        remediation="强制修改所有默认密码，实施最小权限原则，部署双因素认证(2FA)。",
    ),
    ControlMapping(
        control_id="8.2.2.2",
        name="通信保密性",
        description="应采用密码技术保证通信过程中的保密性。",
        finding_keywords=["telnet", "ftp", "明文传输", "unencrypted", "cleartext"],
        remediation="停用 Telnet/FTP 等明文协议，统一使用 SSH/FTPS/HTTPS，配置加密算法白名单。",
    ),
    ControlMapping(
        control_id="8.2.3.1",
        name="应用安全",
        description="应对 Web 应用进行安全防护，防止注入攻击。",
        finding_keywords=["sqli", "xss", "sql injection", "注入", "csrf", "ssrf", "xxe"],
        remediation="实施输入验证和输出编码，使用参数化查询/ORM，部署 WAF，定期安全测试。",
    ),
    ControlMapping(
        control_id="8.2.3.2",
        name="漏洞管理",
        description="应及时修补系统和应用安全漏洞。",
        finding_keywords=["cve", "vulnerability", "漏洞", "patch", "exploit", "未修复"],
        remediation="建立漏洞管理流程（发现→评估→修复→验证），高危漏洞 72 小时内修补。",
    ),
    ControlMapping(
        control_id="8.3.1.1",
        name="安全管理制度",
        description="应制定信息安全管理制度和操作规程。",
        finding_keywords=["policy", "制度", "规范", "compliance", "合规"],
        remediation="建立信息安全管理制度体系，明确岗位职责，定期评审和更新。",
    ),
    ControlMapping(
        control_id="8.3.2.1",
        name="人员安全管理",
        description="应加强人员安全管理和安全意识培训。",
        finding_keywords=["phishing", "钓鱼", "社工", "social engineering", "awareness"],
        remediation="定期开展安全意识培训和钓鱼演练，建立内部安全通报机制。",
    ),
    ControlMapping(
        control_id="8.3.2.2",
        name="供应链安全",
        description="应对供应商和第三方服务进行安全评估和管理。",
        finding_keywords=["third-party", "supply chain", "dependency", "lib", "vendor"],
        remediation="建立供应商安全评估流程，定期审计第三方依赖和开源组件的安全状态。",
    ),
]

ISO27001_2022: List[ControlMapping] = [
    ControlMapping(
        control_id="A.5.1",
        name="Policies for Information Security",
        description="A set of policies for information security shall be defined, approved, published, and reviewed.",
        finding_keywords=["policy", "compliance", "configuration", "missing"],
        remediation="Define and enforce an information security policy framework with periodic review.",
    ),
    ControlMapping(
        control_id="A.5.15",
        name="Access Control",
        description="Rules to control physical and logical access to information and other assets shall be established.",
        finding_keywords=["access control", "permission", "privilege", "弱口令", "weak password"],
        remediation="Implement role-based access control (RBAC), regularly review access rights.",
    ),
    ControlMapping(
        control_id="A.5.17",
        name="Authentication Information",
        description="Allocation and management of authentication information shall be controlled.",
        finding_keywords=["password", "credential", "弱口令", "default credential", "空口令"],
        remediation="Enforce MFA, password complexity policies, and secure credential storage.",
    ),
    ControlMapping(
        control_id="A.5.24",
        name="Information Security Incident Management",
        description="The organization shall plan for and manage information security incidents.",
        finding_keywords=["incident", "breach", "compromise", "入侵", "shell"],
        remediation="Establish an incident response plan with defined roles, detection, and reporting procedures.",
    ),
    ControlMapping(
        control_id="A.5.29",
        name="Information Security in Development",
        description="Information security shall be integrated into the development lifecycle.",
        finding_keywords=["sqli", "xss", "injection", "开发", "sdlc"],
        remediation="Implement secure SDLC with code review, SAST/DAST, and developer security training.",
    ),
    ControlMapping(
        control_id="A.5.33",
        name="Protection of Records",
        description="Records shall be protected from loss, destruction, falsification, and unauthorized access.",
        finding_keywords=["backup", "log", "审计", "integrity", "tamper"],
        remediation="Implement immutable logging, regular backups, and integrity verification.",
    ),
    ControlMapping(
        control_id="A.8.1",
        name="User Endpoint Devices",
        description="Information stored on, processed by, or accessible via user endpoint devices shall be protected.",
        finding_keywords=["malware", "endpoint", "病毒", "木马", "ransomware"],
        remediation="Deploy endpoint protection (EDR), enforce device encryption, and apply security baselines.",
    ),
    ControlMapping(
        control_id="A.8.7",
        name="Protection Against Malware",
        description="Protection against malware shall be implemented and supported by user awareness.",
        finding_keywords=["malware", "trojan", "backdoor", "webshell", "ransomware"],
        remediation="Implement anti-malware solutions, application whitelisting, and user security awareness training.",
    ),
    ControlMapping(
        control_id="A.8.8",
        name="Management of Technical Vulnerabilities",
        description="Information about technical vulnerabilities shall be obtained and evaluated in a timely manner.",
        finding_keywords=["cve", "vulnerability", "漏洞", "patch", "exploit"],
        remediation="Establish a vulnerability disclosure program and patch management lifecycle.",
    ),
    ControlMapping(
        control_id="A.8.12",
        name="Secure Authentication",
        description="Secure authentication technologies and procedures shall be implemented.",
        finding_keywords=["ssh", "authentication", "login", "credential", "弱口令"],
        remediation="Deploy SSH key-based authentication, MFA, and centralized identity management.",
    ),
    ControlMapping(
        control_id="A.8.16",
        name="Network Security",
        description="Networks and network devices shall be secured, managed, and controlled.",
        finding_keywords=["open port", "开放端口", "firewall", "network", "scan"],
        remediation="Conduct regular network segmentation reviews, close unnecessary ports, deploy NGFW.",
    ),
    ControlMapping(
        control_id="A.8.20",
        name="Cryptography",
        description="Cryptographic controls shall be used to protect information.",
        finding_keywords=["encryption", "tls", "ssl", "https", "明文", "crypto"],
        remediation="Use approved cryptographic algorithms, enforce TLS 1.2+, and manage key lifecycles.",
    ),
    ControlMapping(
        control_id="A.8.25",
        name="Secure Development Lifecycle",
        description="Rules for the secure development of software shall be established and applied.",
        finding_keywords=["sqli", "xss", "injection", "deserialization", "ssrf"],
        remediation="Adopt secure coding standards (OWASP), perform regular penetration testing.",
    ),
]

PCI_DSS_V4: List[ControlMapping] = [
    ControlMapping(
        control_id="Req 6.3.1",
        name="Security vulnerabilities identified and ranked",
        description="Identify and rank according to risk all security vulnerabilities discovered.",
        finding_keywords=["cve", "vulnerability", "漏洞", "critical", "高危"],
        remediation="Establish a vulnerability ranking methodology (CVSS-based) and remediation SLAs.",
    ),
    ControlMapping(
        control_id="Req 6.3.2",
        name="Vulnerability patches within 30 days",
        description="Install security patches within an appropriate timeframe (typically 30 days).",
        finding_keywords=["patch", "update", "unpatched", "未修复", "outdated"],
        remediation="Apply critical patches within 30 days, establish an emergency patch process for zero-days.",
    ),
    ControlMapping(
        control_id="Req 7.1",
        name="Access control per job role",
        description="Limit access to system components and cardholder data by business need-to-know.",
        finding_keywords=["access control", "privilege", "permission", "弱口令", "default credential"],
        remediation="Implement role-based access, review access quarterly, enforce least privilege principle.",
    ),
    ControlMapping(
        control_id="Req 7.2",
        name="Access control system implementation",
        description="Access control systems must deny all unless explicitly allowed.",
        finding_keywords=["firewall", "acl", "默认拒绝", "whitelist"],
        remediation="Configure default-deny firewall policies, implement network access control lists.",
    ),
    ControlMapping(
        control_id="Req 8.3.1",
        name="MFA for all access to CDE",
        description="Multi-factor authentication is required for all access into the CDE.",
        finding_keywords=["mfa", "2fa", "弱口令", "password", "credential"],
        remediation="Implement MFA for all administrative and remote access to cardholder data environment.",
    ),
    ControlMapping(
        control_id="Req 8.6",
        name="Passwords/passphrases meet complexity",
        description="Passwords must meet minimum complexity and be changed periodically.",
        finding_keywords=["password", "weak", "弱口令", "empty password", "default"],
        remediation="Enforce 12+ character passwords with complexity, rotate every 90 days maximum.",
    ),
    ControlMapping(
        control_id="Req 11.3.1",
        name="External penetration testing",
        description="Perform external penetration testing at least annually.",
        finding_keywords=["pentest", "penetration", "渗透", "external", "scan"],
        remediation="Conduct annual external penetration tests by qualified personnel, remediate findings.",
    ),
    ControlMapping(
        control_id="Req 11.3.2",
        name="Internal penetration testing",
        description="Perform internal penetration testing at least annually.",
        finding_keywords=["internal", "lateral", "内网", "segment"],
        remediation="Conduct annual internal penetration tests, verify network segmentation effectiveness.",
    ),
    ControlMapping(
        control_id="Req 11.4.1",
        name="Intrusion detection/prevention",
        description="Use intrusion-detection and/or intrusion-prevention techniques.",
        finding_keywords=["ids", "ips", "入侵检测", "入侵防范", "monitor"],
        remediation="Deploy IDS/IPS, configure real-time alerting, review alerts daily.",
    ),
]

FRAMEWORKS: Dict[str, Dict[str, Any]] = {
    "dengbao20": {
        "name": "等保 2.0 (GB/T 22239-2019)",
        "controls": DENGBAO_20,
    },
    "iso27001": {
        "name": "ISO 27001:2022",
        "controls": ISO27001_2022,
    },
    "pcidss": {
        "name": "PCI DSS v4.0",
        "controls": PCI_DSS_V4,
    },
}


# ═══════════════════════════════════════════════════════════════════════════════
# Mapping engine
# ═══════════════════════════════════════════════════════════════════════════════


def _match_keyword(text: str, keywords: List[str]) -> bool:
    """Check if any keyword appears in text (case-insensitive)."""
    lower = text.lower()
    return any(kw.lower() in lower for kw in keywords)


def map_findings_to_compliance(
    vulns: List[Dict[str, Any]],
    assets: Optional[List[Dict[str, Any]]] = None,
    credentials: Optional[List[Dict[str, Any]]] = None,
    framework: str = "dengbao20",
) -> List[ControlMapping]:
    """
    Map vulnerability/asset/credential findings to compliance controls.

    Returns a list of ControlMapping with matched_vulns populated.
    """
    fw = FRAMEWORKS.get(framework)
    if not fw:
        return []

    controls: List[ControlMapping] = fw["controls"]
    results: List[ControlMapping] = []

    for ctrl in controls:
        matched: List[Dict[str, Any]] = []

        for v in vulns:
            search_text = " ".join(filter(None, [
                v.get("cve", ""),
                v.get("name", ""),
                v.get("description", ""),
            ]))
            if _match_keyword(search_text, ctrl.finding_keywords):
                matched.append(v)

        if assets:
            for a in assets:
                search_text = " ".join(filter(None, [
                    a.get("ip", ""),
                    a.get("hostname", ""),
                    a.get("os", ""),
                    str(a.get("ports", [])),
                ])) if isinstance(a, dict) else ""
                if _match_keyword(search_text, ctrl.finding_keywords):
                    matched.append(a)

        if credentials:
            for c in credentials:
                search_text = " ".join(filter(None, [
                    c.get("protocol", ""),
                    c.get("username", ""),
                    c.get("password_masked", ""),
                ])) if isinstance(c, dict) else ""
                if _match_keyword(search_text, ctrl.finding_keywords):
                    matched.append(c)

        # Deduplicate
        if matched:
            mapping = ControlMapping(
                control_id=ctrl.control_id,
                name=ctrl.name,
                description=ctrl.description,
                finding_keywords=ctrl.finding_keywords,
                matched_vulns=matched,
                remediation=ctrl.remediation,
            )
            results.append(mapping)

    return results


def generate_compliance_summary(
    mapping: List[ControlMapping],
    framework: str = "dengbao20",
) -> str:
    """
    Generate a human-readable compliance gap analysis summary.
    """
    fw = FRAMEWORKS.get(framework, {})
    fw_name = fw.get("name", framework)
    total_controls = len(fw.get("controls", []))
    matched_controls = len([m for m in mapping if m.matched_vulns])
    compliance_rate = round(matched_controls / total_controls * 100, 1) if total_controls else 0

    lines = [
        f"合规框架: {fw_name}",
        f"总控制项: {total_controls}",
        f"匹配控制项: {matched_controls}",
        f"合规覆盖率: {compliance_rate}%",
        "",
    ]

    if compliance_rate >= 80:
        lines.append("总体评估: 合规状态良好，大部分控制项已满足要求。")
    elif compliance_rate >= 50:
        lines.append("总体评估: 存在部分合规差距，需重点关注未覆盖控制项。")
    else:
        lines.append("总体评估: 合规差距较大，建议制定系统性整改计划。")

    lines.append("")
    lines.append("=" * 60)
    lines.append("")

    for ctrl in mapping:
        vuln_count = len(ctrl.matched_vulns)
        sevs = set()
        for mv in ctrl.matched_vulns:
            sev = mv.get("severity", "unknown") if isinstance(mv, dict) else "unknown"
            sevs.add(sev)

        sev_str = "/".join(sorted(sevs)) if sevs else "N/A"
        lines.append(f"[{ctrl.control_id}] {ctrl.name}")
        lines.append(f"  描述: {ctrl.description}")
        lines.append(f"  关联发现: {vuln_count} 项 | 风险等级: {sev_str}")
        lines.append(f"  修复建议: {ctrl.remediation}")
        lines.append("")

    return "\n".join(lines)

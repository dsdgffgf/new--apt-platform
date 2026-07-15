"""
Test compliance framework mapping — 等保 2.0, ISO 27001, PCI DSS v4.0.
"""
import pytest
from reports.compliance import (
    map_findings_to_compliance,
    generate_compliance_summary,
    DENGBAO_20,
    ISO27001_2022,
    PCI_DSS_V4,
    FRAMEWORKS,
)


class TestFrameworks:
    def test_dengbao_has_controls(self):
        assert len(DENGBAO_20) >= 10

    def test_iso27001_has_controls(self):
        assert len(ISO27001_2022) >= 10

    def test_pcidss_has_controls(self):
        assert len(PCI_DSS_V4) >= 5

    def test_all_frameworks_registered(self):
        assert "dengbao20" in FRAMEWORKS
        assert "iso27001" in FRAMEWORKS
        assert "pcidss" in FRAMEWORKS


class TestMapFindings:
    def test_sqli_maps_to_app_sec_and_vuln_mgmt(self):
        vulns = [
            {"cve": "CVE-2024-0001", "name": "SQL Injection", "severity": "critical", "description": "sqli in login form"},
        ]
        result = map_findings_to_compliance(vulns, framework="dengbao20")
        ids = [c.control_id for c in result]
        assert "8.2.3.1" in ids or "8.2.3.2" in ids

    def test_weak_password_maps_to_auth_controls(self):
        vulns = [
            {"cve": "", "name": "弱口令 root/admin", "severity": "high", "description": "SSH weak password"},
        ]
        result = map_findings_to_compliance(vulns, framework="dengbao20")
        ids = [c.control_id for c in result]
        assert "8.2.2.1" in ids

    def test_rce_maps_to_intrusion_prevention(self):
        vulns = [
            {"cve": "CVE-2024-9999", "name": "Remote Code Execution", "severity": "critical", "description": "rce via crafted payload"},
        ]
        result = map_findings_to_compliance(vulns, framework="dengbao20")
        ids = [c.control_id for c in result]
        assert "8.1.3.1" in ids

    def test_phishing_maps_to_awareness(self):
        vulns = [
            {"cve": "", "name": "钓鱼邮件", "severity": "medium", "description": "social engineering phishing campaign success"},
        ]
        result = map_findings_to_compliance(vulns, framework="dengbao20")
        ids = [c.control_id for c in result]
        assert "8.3.2.1" in ids

    def test_xss_maps_to_web_app_sec(self):
        vulns = [
            {"cve": "", "name": "Reflected XSS", "severity": "medium", "description": "xss in search parameter"},
        ]
        result = map_findings_to_compliance(vulns, framework="dengbao20")
        ids = [c.control_id for c in result]
        assert "8.2.3.1" in ids

    def test_empty_vulns_returns_empty(self):
        result = map_findings_to_compliance([], framework="dengbao20")
        assert result == []

    def test_unknown_framework_returns_empty(self):
        vulns = [{"cve": "CVE-2024-0001", "name": "test", "severity": "high", "description": "test"}]
        result = map_findings_to_compliance(vulns, framework="nonexistent")
        assert result == []

    def test_iso27001_maps_password(self):
        vulns = [
            {"cve": "", "name": "弱口令", "severity": "high", "description": "default credential admin/admin"},
        ]
        result = map_findings_to_compliance(vulns, framework="iso27001")
        ids = [c.control_id for c in result]
        assert "A.5.17" in ids or "A.5.15" in ids

    def test_pcidss_maps_vulnerability(self):
        vulns = [
            {"cve": "CVE-2024-0001", "name": "Critical Vuln", "severity": "critical", "description": "unpatched vulnerability"},
        ]
        result = map_findings_to_compliance(vulns, framework="pcidss")
        ids = [c.control_id for c in result]
        assert "Req 6.3.1" in ids

    def test_from_assets_matches_network_controls(self):
        vulns = []
        assets = [{"ip": "10.0.0.1", "hostname": "dmz-host", "os": "Linux", "ports": "[22, 3306]"}]
        result = map_findings_to_compliance(vulns, assets=assets, framework="dengbao20")
        ids = [c.control_id for c in result]
        assert "8.2.1.1" in ids


class TestComplianceSummary:
    def test_generates_summary_for_matched_controls(self):
        vulns = [
            {"cve": "CVE-2024-0001", "name": "SQL Injection", "severity": "critical", "description": "sqli found"},
            {"cve": "", "name": "弱口令", "severity": "high", "description": "weak password"},
        ]
        mapping = map_findings_to_compliance(vulns, framework="dengbao20")
        summary = generate_compliance_summary(mapping, framework="dengbao20")
        assert "等保 2.0" in summary
        assert "合规覆盖率" in summary
        assert "修复建议" in summary

    def test_summary_includes_control_ids(self):
        vulns = [
            {"cve": "CVE-2024-0001", "name": "RCE", "severity": "critical", "description": "rce exploit"},
        ]
        mapping = map_findings_to_compliance(vulns, framework="dengbao20")
        summary = generate_compliance_summary(mapping, framework="dengbao20")
        assert "8.1.3.1" in summary

    def test_no_matches_shows_low_compliance(self):
        vulns = [{"cve": "", "name": "totally unrelated", "severity": "low", "description": "nothing matches any keyword"}]
        mapping = map_findings_to_compliance(vulns, framework="dengbao20")
        summary = generate_compliance_summary(mapping, framework="dengbao20")
        assert "合规差距较大" in summary

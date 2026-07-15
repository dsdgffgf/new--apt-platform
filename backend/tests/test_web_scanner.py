"""
Test WebVulnScanner — pure helpers, data classes, and class methods (mocked aiohttp).
"""
import hashlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from tools.web_scanner import (
    DIR_WORDLIST,
    TECH_HEADERS,
    VulnFinding,
    TechFingerprint,
    ScanResult,
    WebVulnScanner,
    _derive_test_urls,
    _inject_param,
    _check_sqli_error,
    _detect_framework,
)


# ═══════════════════════════════════════════════════════════════════════════════
# Pure helpers
# ═══════════════════════════════════════════════════════════════════════════════

class TestDeriveTestUrls:
    def test_url_with_query_params(self):
        pairs = _derive_test_urls("http://example.com/page?id=1&name=test")
        assert len(pairs) == 2
        assert pairs[0][0] == "http://example.com/page?id=1&name=test"
        assert ("id" in [p[1] for p in pairs])

    def test_url_without_query(self):
        pairs = _derive_test_urls("http://example.com/page")
        assert pairs == []

    def test_url_with_single_param(self):
        pairs = _derive_test_urls("http://example.com/search?q=hello")
        assert len(pairs) == 1
        assert pairs[0][1] == "q"


class TestInjectParam:
    def test_single_param_replaced(self):
        result = _inject_param("http://host/page?id=1", "PAYLOAD")
        assert result == "http://host/page?id=PAYLOAD"

    def test_multiple_params_all_replaced(self):
        result = _inject_param("http://host/page?a=1&b=2&c=3", "X")
        assert result in (
            "http://host/page?a=X&b=X&c=X",
            "http://host/page?b=X&a=X&c=X",
            "http://host/page?c=X&a=X&b=X",
        )

    def test_no_query_params_returns_same_url(self):
        result = _inject_param("http://host/page", "PAYLOAD")
        assert result == "http://host/page"


class TestCheckSqliError:
    def test_mysql_error(self):
        body = "You have an error in your SQL syntax.*MySQL server version"
        hit = _check_sqli_error(body)
        assert "SQL syntax" in hit
        assert "MySQL" in hit

    def test_postgresql_error(self):
        body = "PostgreSQL.*ERROR: column does not exist"
        hit = _check_sqli_error(body)
        assert "PostgreSQL" in hit

    def test_no_error(self):
        hit = _check_sqli_error("<html>Welcome to my site</html>")
        assert hit == ""

    def test_oracle_error(self):
        body = "ORA-01789: query block has incorrect number of result columns"
        hit = _check_sqli_error(body)
        assert "ORA-01789" in hit


class TestDetectFramework:
    def test_wordpress_detected(self):
        body = '<link rel="stylesheet" href="/wp-content/themes/twenty/style.css">'
        hints = _detect_framework(body, {})
        assert "WordPress" in hints

    def test_django_detected(self):
        body = '<input type="hidden" name="csrfmiddlewaretoken" value="abc">'
        hints = _detect_framework(body, {})
        assert "Django" in hints

    def test_express_from_header(self):
        hints = _detect_framework("", {"X-Powered-By": "Express", "x-powered-by": "Express"})
        assert "Express" in hints

    def test_nginx_from_server_header(self):
        hints = _detect_framework("", {"Server": "nginx/1.24.0"})
        assert "Nginx" in hints

    def test_empty_body_and_headers(self):
        hints = _detect_framework("", {})
        assert hints == []

    def test_multiple_hints(self):
        body = '<div id="app"><link href="/static/js/app.js">'
        hints = _detect_framework(body, {"X-Powered-By": "PHP/8.1", "x-powered-by": "PHP/8.1"})
        assert "Vue.js" in hints
        assert "PHP" in hints


# ═══════════════════════════════════════════════════════════════════════════════
# Data classes
# ═══════════════════════════════════════════════════════════════════════════════

class TestVulnFinding:
    def test_to_dict(self):
        f = VulnFinding(
            vuln_type="sqli", url="http://host/page?id=1", param="id",
            payload="' OR 1=1--", evidence="SQL syntax.*MySQL",
            severity="high", confidence=0.8,
        )
        d = f.to_dict()
        assert d["type"] == "sqli"
        assert d["url"] == "http://host/page?id=1"
        assert d["param"] == "id"
        assert d["payload"] == "' OR 1=1--"
        assert d["severity"] == "high"
        assert d["confidence"] == 0.8

    def test_to_dict_truncates_long_evidence(self):
        f = VulnFinding(
            vuln_type="xss", url="http://host/x", param="q",
            payload="<script>", evidence="A" * 600, confidence=0.6,
        )
        d = f.to_dict()
        assert len(d["evidence"]) <= 500


class TestTechFingerprint:
    def test_to_dict_with_all_fields(self):
        fp = TechFingerprint(
            url="http://host", server="nginx/1.24", x_powered_by="PHP/8.1",
            framework_hints=["WordPress", "PHP"],
            headers={"Server": "nginx", "X-Powered-By": "PHP/8.1"},
        )
        d = fp.to_dict()
        assert d["server"] == "nginx/1.24"
        assert d["x_powered_by"] == "PHP/8.1"
        assert "WordPress" in d["framework_hints"]

    def test_to_dict_empty_fields_omitted(self):
        fp = TechFingerprint(url="http://host")
        d = fp.to_dict()
        assert "server" not in d
        assert "x_powered_by" not in d
        assert "framework_hints" not in d
        assert d["headers"] == {}


class TestScanResult:
    def test_to_summary_empty(self):
        sr = ScanResult(url="http://host")
        s = sr.to_summary()
        assert "No findings" in s

    def test_to_summary_with_fingerprint(self):
        fp = TechFingerprint(url="http://host", server="nginx")
        sr = ScanResult(url="http://host", fingerprint=fp)
        s = sr.to_summary()
        assert "nginx" in s

    def test_to_summary_with_dirs(self):
        sr = ScanResult(url="http://host", directories_found=["admin [200]", "login [301]"])
        s = sr.to_summary()
        assert "admin [200]" in s
        assert "2 paths" in s

    def test_to_summary_with_vulns(self):
        f = VulnFinding(vuln_type="sqli", url="http://host?id=1", evidence="SQL syntax", confidence=0.8)
        sr = ScanResult(url="http://host", findings=[f])
        s = sr.to_summary()
        assert "sqli" in s
        assert "80%" in s


# ═══════════════════════════════════════════════════════════════════════════════
# Class methods (mocked aiohttp)
# ═══════════════════════════════════════════════════════════════════════════════

def _mock_response(status=200, body="", headers=None):
    resp = MagicMock()
    resp.status = status
    resp.headers = headers or {}
    resp.text = AsyncMock(return_value=body)
    return resp


class TestFingerprint:
    @pytest.mark.asyncio
    async def test_fingerprint_extracts_headers(self):
        scanner = WebVulnScanner(rate_delay=0)
        resp = _mock_response(
            status=200, body="<html></html>",
            headers={"Server": "nginx/1.24", "X-Powered-By": "PHP/8.1"},
        )
        with patch.object(scanner, "_get", new=AsyncMock(return_value=resp)):
            fp = await scanner._fingerprint(MagicMock(), "http://target")
        assert fp.server == "nginx/1.24"
        assert fp.x_powered_by == "PHP/8.1"

    @pytest.mark.asyncio
    async def test_fingerprint_with_framework_detection(self):
        scanner = WebVulnScanner(rate_delay=0)
        body = '<meta name="generator" content="WordPress 6.4"/><link href="/wp-content/style.css">'
        resp = _mock_response(status=200, body=body, headers={"Server": "Apache"})
        with patch.object(scanner, "_get", new=AsyncMock(return_value=resp)):
            fp = await scanner._fingerprint(MagicMock(), "http://target")
        assert "WordPress" in fp.framework_hints

    @pytest.mark.asyncio
    async def test_fingerprint_request_fails_returns_empty(self):
        scanner = WebVulnScanner(rate_delay=0)
        with patch.object(scanner, "_get", new=AsyncMock(return_value=None)):
            fp = await scanner._fingerprint(MagicMock(), "http://target")
        assert fp.server == ""
        assert fp.x_powered_by == ""


class TestScanSqli:
    @pytest.mark.asyncio
    async def test_error_based_sqli_found(self):
        scanner = WebVulnScanner(rate_delay=0)
        body = "You have an error in your SQL syntax.*MySQL server version 8.0"
        resp = _mock_response(status=200, body=body)
        scanner._allowed_hosts = {"target"}
        with patch.object(scanner, "_get", new=AsyncMock(return_value=resp)):
            findings = await scanner._scan_sqli(MagicMock(), "http://target/page?id=1")
        assert len(findings) >= 1
        assert findings[0].vuln_type == "sqli"
        assert findings[0].confidence == 0.8

    @pytest.mark.asyncio
    async def test_no_sqli_on_clean_page(self):
        scanner = WebVulnScanner(rate_delay=0)
        resp = _mock_response(status=200, body="<html>Welcome!</html>")
        scanner._allowed_hosts = {"target"}
        with patch.object(scanner, "_get", new=AsyncMock(return_value=resp)):
            findings = await scanner._scan_sqli(MagicMock(), "http://target/page?id=1")
        assert findings == []

    @pytest.mark.asyncio
    async def test_no_query_params_returns_empty(self):
        scanner = WebVulnScanner(rate_delay=0)
        findings = await scanner._scan_sqli(MagicMock(), "http://target/page")
        assert findings == []


class TestScanXss:
    @pytest.mark.asyncio
    async def test_reflected_xss_found(self):
        scanner = WebVulnScanner(rate_delay=0)
        payload = '<script>alert("xss")</script>'
        body = f"<html>Search results for: {payload}</html>"
        resp = _mock_response(status=200, body=body)
        scanner._allowed_hosts = {"target"}
        with patch.object(scanner, "_get", new=AsyncMock(return_value=resp)):
            findings = await scanner._scan_xss(MagicMock(), "http://target/search?q=test")
        assert len(findings) >= 1
        assert findings[0].vuln_type == "xss"

    @pytest.mark.asyncio
    async def test_no_xss_on_sanitized_page(self):
        scanner = WebVulnScanner(rate_delay=0)
        body = "<html>Search results for: &lt;script&gt;alert(1)&lt;/script&gt;</html>"
        resp = _mock_response(status=200, body=body)
        scanner._allowed_hosts = {"target"}
        with patch.object(scanner, "_get", new=AsyncMock(return_value=resp)):
            findings = await scanner._scan_xss(MagicMock(), "http://target/search?q=test")
        assert findings == []


class TestDirBruteforce:
    @pytest.mark.asyncio
    async def test_finds_existing_dirs(self):
        scanner = WebVulnScanner(rate_delay=0)
        scanner._allowed_hosts = {"target"}

        def _head_side_effect(session, url):
            if "admin" in url:
                return _mock_response(status=200)
            return _mock_response(status=404)

        scanner._head = AsyncMock(side_effect=_head_side_effect)
        dirs = await scanner._dir_bruteforce(MagicMock(), "http://target")
        assert any("admin" in d[0] for d in dirs)

    @pytest.mark.asyncio
    async def test_respects_max_requests(self):
        scanner = WebVulnScanner(rate_delay=0, max_requests=3)
        scanner._allowed_hosts = {"target"}
        resp = _mock_response(status=200)

        with patch.object(scanner, "_head", new=AsyncMock(return_value=resp)):
            dirs = await scanner._dir_bruteforce(MagicMock(), "http://target")
        assert scanner._request_count <= 3


class TestExecute:
    @pytest.mark.asyncio
    async def test_successful_scan_all_modules(self):
        scanner = WebVulnScanner(rate_delay=0)
        scanner._allowed_hosts = {"target"}

        fp = TechFingerprint(url="http://target", server="nginx")
        with patch.object(scanner, "_probe_target", new=AsyncMock(return_value=(True, ""))), \
             patch.object(scanner, "_fingerprint", new=AsyncMock(return_value=fp)), \
             patch.object(scanner, "_dir_bruteforce", new=AsyncMock(return_value=[("admin [200]", "http://target/admin")])), \
             patch.object(scanner, "_scan_sqli", new=AsyncMock(return_value=[])), \
             patch.object(scanner, "_scan_xss", new=AsyncMock(return_value=[])), \
             patch.object(scanner, "_scan_lfi", new=AsyncMock(return_value=[])):
            result = await scanner.execute("http://target")
        assert result.success is True
        assert "nginx" in result.output
        assert "admin [200]" in result.output

    @pytest.mark.asyncio
    async def test_unreachable_target_probe(self):
        scanner = WebVulnScanner(rate_delay=0)
        with patch.object(scanner, "_probe_target", new=AsyncMock(return_value=(False, "Connection refused"))):
            result = await scanner.execute("http://target")
        assert result.success is False
        assert "unreachable" in result.output.lower()

    @pytest.mark.asyncio
    async def test_rejects_non_http_url(self):
        scanner = WebVulnScanner()
        result = await scanner.execute("ftp://target")
        assert result.success is False
        assert "http://" in result.error.lower()

    @pytest.mark.asyncio
    async def test_selective_modules(self):
        scanner = WebVulnScanner(rate_delay=0)
        scanner._allowed_hosts = {"target"}
        fp = TechFingerprint(url="http://target", server="Apache")

        with patch.object(scanner, "_probe_target", new=AsyncMock(return_value=(True, ""))), \
             patch.object(scanner, "_fingerprint", new=AsyncMock(return_value=fp)), \
             patch.object(scanner, "_dir_bruteforce") as mock_dirs, \
             patch.object(scanner, "_scan_sqli") as mock_sqli, \
             patch.object(scanner, "_scan_xss") as mock_xss:
            await scanner.execute("http://target", scan_dirs=False, scan_sqli=False, scan_xss=False)
        mock_dirs.assert_not_called()
        mock_sqli.assert_not_called()
        mock_xss.assert_not_called()

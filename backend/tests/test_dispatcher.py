"""
Test tools_dispatcher — tool routing, parameter validation, and error handling.
"""
import asyncio
from unittest.mock import patch

import pytest
from agents.tools_dispatcher import DispatchResult, dispatch_tool


class TestDispatchTool:
    @pytest.mark.asyncio
    async def test_unknown_tool(self):
        result = await dispatch_tool("nonexistent_tool", {})
        assert result.success is False
        assert result.error_type == "unknown_tool"
        assert "nmap_scan" in result.output

    @pytest.mark.asyncio
    async def test_nmap_missing_target(self):
        result = await dispatch_tool("nmap_scan", {})
        assert result.success is False
        assert result.error_type == "validation"
        assert "target" in result.output.lower()

    @pytest.mark.asyncio
    async def test_credential_spray_missing_targets(self):
        result = await dispatch_tool("credential_spray", {})
        assert result.success is False
        assert result.error_type == "validation"
        assert "targets" in result.output.lower()

    @pytest.mark.asyncio
    async def test_run_poc_missing_poc_code(self):
        result = await dispatch_tool("run_poc", {})
        assert result.success is False
        assert result.error_type == "validation"
        assert "poc_code" in result.output.lower()

    @pytest.mark.asyncio
    async def test_send_phishing_missing_target_profile(self):
        result = await dispatch_tool("send_phishing", {})
        assert result.success is False
        assert result.error_type == "validation"
        assert "target_profile" in result.output.lower()

    @pytest.mark.asyncio
    async def test_credential_spray_bad_protocol(self):
        result = await dispatch_tool("credential_spray", {
            "targets": ["10.0.0.1"],
            "protocol": "ftp",
        })
        assert result.success is False
        assert result.error_type == "validation"
        assert "unknown protocol" in result.output.lower()

    @pytest.mark.asyncio
    async def test_alias_nmap(self):
        result = await dispatch_tool("nmap", {})
        assert result.success is False  # missing target, but alias resolved
        assert result.error_type == "validation"

    @pytest.mark.asyncio
    async def test_alias_bruteforce(self):
        result = await dispatch_tool("bruteforce", {"targets": ["10.0.0.1"], "protocol": "ftp"})
        assert result.success is False  # alias resolved, bad protocol
        assert result.error_type == "validation"

    @pytest.mark.asyncio
    async def test_timeout(self):
        async def slow_handler(params):
            await asyncio.sleep(10)
            return DispatchResult(True, "done")

        with patch.dict(
            "agents.tools_dispatcher.DISPATCH_TABLE",
            {"slow": slow_handler},
        ):
            result = await dispatch_tool("slow", {}, timeout=0.01)
            assert result.success is False
            assert result.error_type == "timeout"

    @pytest.mark.asyncio
    async def test_exception(self):
        async def bad_handler(params):
            raise RuntimeError("boom")

        with patch.dict(
            "agents.tools_dispatcher.DISPATCH_TABLE",
            {"bad": bad_handler},
        ):
            result = await dispatch_tool("bad", {})
            assert result.success is False
            assert result.error_type == "exception"
            assert "RuntimeError" in result.output
            assert "boom" in result.output

    # ── web_scan dispatch paths ────────────────────────────────────────────

    @pytest.mark.asyncio
    async def test_web_scan_missing_target_url(self):
        result = await dispatch_tool("web_scan", {})
        assert result.success is False
        assert result.error_type == "validation"
        assert "target_url" in result.output.lower()

    @pytest.mark.asyncio
    async def test_alias_web_scanner(self):
        result = await dispatch_tool("web_scanner", {})
        assert result.success is False
        assert result.error_type == "validation"

    @pytest.mark.asyncio
    async def test_alias_sql_injection(self):
        result = await dispatch_tool("sql_injection", {})
        assert result.success is False
        assert result.error_type == "validation"

    @pytest.mark.asyncio
    async def test_alias_xss_test(self):
        result = await dispatch_tool("xss_test", {})
        assert result.success is False
        assert result.error_type == "validation"

    @pytest.mark.asyncio
    async def test_alias_dir_bruteforce(self):
        result = await dispatch_tool("dir_bruteforce", {})
        assert result.success is False
        assert result.error_type == "validation"

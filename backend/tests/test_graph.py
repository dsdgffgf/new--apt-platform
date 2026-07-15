"""
Test the LangGraph state machine — normal flow, error handling, loop guards.

Uses mocked LLM and tools so no real API keys or Docker are needed.
"""
import json
from unittest.mock import AsyncMock, patch

import pytest
from agents.graph import (
    recon_and_planner_node,
    exploit_executor_node,
    post_exploit_critic_node,
    _route_after_critic,
    _extract_json,
)
from agents.state import AgentState, create_initial_state
from agents.tools_dispatcher import DispatchResult


def _mock_llm_response(content: str):
    async def _chat(*args, **kwargs):
        return {"content": content}
    return _chat


def _base_state(**kwargs) -> AgentState:
    return create_initial_state({"ip": "10.0.0.1", "ports": [22, 80, 443]}, **kwargs)


VALID_PLAN_JSON = json.dumps([
    {
        "step_id": 1, "technique": "port_scan", "description": "Scan target ports",
        "target": "10.0.0.1", "tool": "nmap_scan",
        "params": {"target": "10.0.0.1", "ports": "22,80,443"}, "depends_on": [],
    }
])

CRITIC_COMPLETE_JSON = json.dumps({
    "verdict": "success", "compromised_assets": [],
    "next_phase": "complete", "reasoning": "All steps done", "revised_objective": "",
})


# ═══════════════════════════════════════════════════════════════════════════════
class TestExtractJson:
    def test_valid(self):
        assert _extract_json('[{"a": 1}]') == [{"a": 1}]

    def test_fenced(self):
        assert _extract_json('```json\n{"b": 2}\n```') == {"b": 2}

    def test_raises_on_garbage(self):
        with pytest.raises(ValueError):
            _extract_json("not json at all")


# ═══════════════════════════════════════════════════════════════════════════════
class TestPlannerNode:
    @pytest.mark.asyncio
    async def test_normal_flow(self):
        state = _base_state()
        with patch("agents.graph.llm_manager.chat", new=_mock_llm_response(VALID_PLAN_JSON)):
            result = await recon_and_planner_node(state)
        assert len(result["attack_plan"]) == 1
        assert result["attack_plan"][0]["tool"] == "nmap_scan"
        assert result["attack_plan"][0]["status"] == "pending"
        assert result["iteration"] == 1

    @pytest.mark.asyncio
    async def test_malformed_json_increments_error_count(self):
        state = _base_state()
        with patch("agents.graph.llm_manager.chat", new=_mock_llm_response("lorem ipsum")):
            result = await recon_and_planner_node(state)
        assert result["error_count"] == 1

    @pytest.mark.asyncio
    async def test_llm_error_increments_error_count(self):
        state = _base_state()
        async def _fail(*args, **kwargs):
            from core.llm_router import LLMError
            raise LLMError("API timeout")
        with patch("agents.graph.llm_manager.chat", new=_fail):
            result = await recon_and_planner_node(state)
        assert result["error_count"] == 1

    @pytest.mark.asyncio
    async def test_single_dict_converted_to_list(self):
        state = _base_state()
        with patch("agents.graph.llm_manager.chat",
                   new=_mock_llm_response('{"step_id": 1, "tool": "nmap_scan"}')):
            result = await recon_and_planner_node(state)
        assert isinstance(result["attack_plan"], list)
        assert len(result["attack_plan"]) == 1

    @pytest.mark.asyncio
    async def test_null_plan_increments_error(self):
        state = _base_state()
        with patch("agents.graph.llm_manager.chat", new=_mock_llm_response("null")):
            result = await recon_and_planner_node(state)
        assert result["error_count"] == 1


# ═══════════════════════════════════════════════════════════════════════════════
class TestExecutorNode:
    @pytest.mark.asyncio
    async def test_normal_execution(self):
        state = _base_state()
        state.attack_plan = [{
            "step_id": 1, "technique": "port_scan", "target": "10.0.0.1",
            "tool": "nmap_scan", "params": {"target": "10.0.0.1", "ports": "80"},
            "depends_on": [], "status": "pending",
        }]
        with patch("agents.graph.dispatch_tool",
                   new=AsyncMock(return_value=DispatchResult(True, "Port 80 open — nginx 1.24"))):
            result = await exploit_executor_node(state)
        assert result["attack_plan"][0]["status"] == "executed"
        assert len(result["execution_logs"]) == 1
        assert "Port 80 open" in result["execution_logs"][0]

    @pytest.mark.asyncio
    async def test_skip_retry_exhausted_step(self):
        """Step with _retries >= 2 is skipped; when no steps remain, phase=complete."""
        state = _base_state()
        state.attack_plan = [{
            "step_id": 1, "technique": "bruteforce", "target": "10.0.0.1:22",
            "tool": "credential_spray",
            "params": {"targets": ["10.0.0.1"], "protocol": "ssh"},
            "depends_on": [], "status": "failed", "_retries": 2,
        }]
        result = await exploit_executor_node(state)
        assert result["phase"] == "complete"

    @pytest.mark.asyncio
    async def test_blocked_path_terminates(self):
        state = _base_state()
        state.attack_plan = [{
            "step_id": 1, "technique": "exploit", "target": "10.0.0.1",
            "tool": "run_poc", "params": {"poc_code": "print(1)"},
            "depends_on": [2], "status": "pending",
        }]
        result = await exploit_executor_node(state)
        assert result["phase"] == "complete"

    @pytest.mark.asyncio
    async def test_increments_iteration(self):
        state = _base_state()
        state.attack_plan = [{
            "step_id": 1, "technique": "port_scan", "target": "10.0.0.1",
            "tool": "nmap_scan", "params": {"target": "10.0.0.1"},
            "depends_on": [], "status": "pending",
        }]
        with patch("agents.graph.dispatch_tool", new=AsyncMock(return_value=DispatchResult(True, "done"))):
            result = await exploit_executor_node(state)
        assert result["iteration"] == 1

    @pytest.mark.asyncio
    async def test_dependency_resolution(self):
        state = _base_state()
        state.attack_plan = [
            {"step_id": 1, "technique": "port_scan", "target": "10.0.0.1",
             "tool": "nmap_scan", "params": {"target": "10.0.0.1"},
             "depends_on": [], "status": "pending"},
            {"step_id": 2, "technique": "exploit", "target": "10.0.0.1:80",
             "tool": "run_poc",
             "params": {"poc_code": "print(1)", "target_url": "http://10.0.0.1"},
             "depends_on": [1], "status": "pending"},
        ]
        with patch("agents.graph.dispatch_tool", new=AsyncMock(return_value=DispatchResult(True, "done"))):
            result = await exploit_executor_node(state)
        assert result["attack_plan"][0]["status"] == "executed"
        assert result["attack_plan"][1]["status"] == "pending"

    @pytest.mark.asyncio
    async def test_dispatch_failure_marks_step_failed(self):
        """When DispatchResult.success is False, executor marks step failed and increments _retries."""
        state = _base_state()
        state.attack_plan = [{
            "step_id": 1, "technique": "bruteforce", "target": "10.0.0.1:22",
            "tool": "credential_spray",
            "params": {"targets": ["10.0.0.1"], "protocol": "ssh"},
            "depends_on": [], "status": "pending",
        }]
        with patch("agents.graph.dispatch_tool",
                   new=AsyncMock(return_value=DispatchResult(False, "[error] connection refused", "exception"))):
            result = await exploit_executor_node(state)
        assert result["attack_plan"][0]["status"] == "failed"
        assert result["attack_plan"][0]["_retries"] == 1
        assert result["phase"] == "critic"


# ═══════════════════════════════════════════════════════════════════════════════
class TestCriticNode:
    @pytest.mark.asyncio
    async def test_complete_routes_to_end(self):
        state = _base_state()
        state.iteration = 1
        state.attack_plan = [
            {"step_id": 1, "technique": "port_scan", "tool": "nmap_scan",
             "status": "executed", "depends_on": []},
        ]
        state.execution_logs = ["nmap: Port 22,80 open"]
        with patch("agents.graph.llm_manager.chat",
                   new=_mock_llm_response(CRITIC_COMPLETE_JSON)):
            result = await post_exploit_critic_node(state)
        assert result["phase"] == "complete"

    @pytest.mark.asyncio
    async def test_max_iterations_guard(self):
        state = _base_state(max_iterations=3)
        state.iteration = 3
        critic_json = json.dumps({
            "verdict": "partial", "compromised_assets": [],
            "next_phase": "continue", "reasoning": "keep going",
        })
        with patch("agents.graph.llm_manager.chat",
                   new=_mock_llm_response(critic_json)):
            result = await post_exploit_critic_node(state)
        assert result["phase"] == "complete"

    @pytest.mark.asyncio
    async def test_max_errors_guard(self):
        state = _base_state(max_errors=5)
        state.error_count = 5
        critic_json = json.dumps({
            "verdict": "success", "compromised_assets": [],
            "next_phase": "complete", "reasoning": "done",
        })
        with patch("agents.graph.llm_manager.chat",
                   new=_mock_llm_response(critic_json)):
            result = await post_exploit_critic_node(state)
        assert result["phase"] == "complete"

    @pytest.mark.asyncio
    async def test_retry_increments_retries(self):
        state = _base_state()
        state.attack_plan = [
            {"step_id": 1, "technique": "bruteforce", "tool": "credential_spray",
             "status": "executed", "depends_on": [], "_retries": 0},
        ]
        state.execution_logs = ["[error] credential_spray: connection refused"]
        critic_json = json.dumps({
            "verdict": "failure", "compromised_assets": [],
            "next_phase": "retry", "reasoning": "connection refused",
        })
        with patch("agents.graph.llm_manager.chat",
                   new=_mock_llm_response(critic_json)):
            result = await post_exploit_critic_node(state)
        assert result["attack_plan"][0]["status"] == "failed"
        assert result["attack_plan"][0]["_retries"] == 1

    @pytest.mark.asyncio
    async def test_llm_failure_in_critic(self):
        state = _base_state()
        state.attack_plan = [
            {"step_id": 1, "technique": "port_scan", "tool": "nmap_scan",
             "status": "executed", "depends_on": []},
        ]
        async def _fail(*args, **kwargs):
            from core.llm_router import LLMError
            raise LLMError("timeout")
        with patch("agents.graph.llm_manager.chat", new=_fail):
            result = await post_exploit_critic_node(state)
        assert result["error_count"] == 1


# ═══════════════════════════════════════════════════════════════════════════════
class TestRouter:
    def test_complete_to_end(self):
        assert _route_after_critic(AgentState(phase="complete")) == "__end__"

    def test_failed_to_end(self):
        assert _route_after_critic(AgentState(phase="failed")) == "__end__"

    def test_exploit_to_executor(self):
        assert _route_after_critic(AgentState(phase="exploit")) == "exploit_executor"

    def test_retry_to_planner(self):
        assert _route_after_critic(AgentState(phase="retry")) == "recon_and_planner"

    def test_unknown_to_end(self):
        assert _route_after_critic(AgentState(phase="weird_value")) == "__end__"

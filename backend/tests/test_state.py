"""
Test AgentState reducers and factory.
"""
import pytest
from agents.state import (
    AgentState,
    create_initial_state,
    pending_step_indices,
    mark_step_status,
    make_log_entry,
)


class TestAgentState:
    def test_defaults(self):
        state = AgentState()
        assert state.iteration == 0
        assert state.max_iterations == 25
        assert state.max_errors == 5
        assert state.phase == "init"
        assert state.attack_plan == []
        assert state.execution_logs == []
        assert state.messages == []

    def test_create_initial_state(self):
        state = create_initial_state(
            {"ip": "192.168.1.1", "ports": [22, 80]},
            max_iterations=20,
            max_errors=10,
        )
        assert state.target_info == {"ip": "192.168.1.1", "ports": [22, 80]}
        assert state.max_iterations == 20
        assert state.max_errors == 10

    def test_plain_field_replacement(self):
        """Bare fields are replaced, not merged."""
        state = AgentState(iteration=3, phase="exploit")
        # Simulate LangGraph return: new values replace old
        new = state.model_copy(update={"iteration": 4, "phase": "critic"})
        assert new.iteration == 4
        assert new.phase == "critic"

    def test_execution_logs_append(self):
        """operator.add fields should append."""
        state = AgentState(
            execution_logs=["log1", "log2"],
            compromised_assets=[{"type": "shell"}],
        )
        # Simulate append
        updated = state.model_copy(
            update={
                "execution_logs": state.execution_logs + ["log3"],
                "compromised_assets": state.compromised_assets + [{"type": "credential"}],
            }
        )
        assert len(updated.execution_logs) == 3
        assert len(updated.compromised_assets) == 2

    def test_messages_append(self):
        state = AgentState()
        updated = state.model_copy(
            update={"messages": state.messages + [{"role": "user", "content": "hi"}]}
        )
        assert len(updated.messages) == 1


class TestPendingStepIndices:
    def test_returns_pending_and_failed(self):
        plan = [
            {"step_id": 1, "status": "pending"},
            {"step_id": 2, "status": "executed"},
            {"step_id": 3, "status": "failed"},
            {"step_id": 4, "status": "skipped"},
        ]
        assert pending_step_indices(plan) == [0, 2]

    def test_empty(self):
        assert pending_step_indices([]) == []


class TestMarkStepStatus:
    def test_mark_valid_index(self):
        plan = [{"step_id": 1, "status": "pending"}]
        mark_step_status(plan, 0, "executed")
        assert plan[0]["status"] == "executed"

    def test_ignores_out_of_bounds(self):
        plan = [{"step_id": 1}]
        mark_step_status(plan, 5, "executed")  # should not raise
        assert plan[0].get("status") is None


class TestMakeLogEntry:
    def test_format(self):
        log = make_log_entry(
            {"step_id": 1, "technique": "port_scan", "target": "10.0.0.1", "tool": "nmap"},
            "Port 22 open",
        )
        assert "step=1" in log
        assert "technique=port_scan" in log
        assert "Port 22 open" in log

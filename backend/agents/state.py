"""
LangGraph AgentState for the automated penetration testing platform.

Uses Pydantic BaseModel so LangGraph can apply ``Annotated`` reducers
(add_messages, operator.add) correctly while nodes enjoy dotted access.
"""

import operator
from datetime import datetime, timezone
from typing import Annotated, Any, Dict, List

from langgraph.graph.message import add_messages
from pydantic import BaseModel, Field


class AgentState(BaseModel):
    """
    Mutable agent state carried across LangGraph nodes.

    LangGraph treats every top-level field as a state channel.
    Fields annotated with a reducer (e.g. ``operator.add``) are *merged*;
    bare fields are *replaced* on every update.
    """

    model_config = {"arbitrary_types_allowed": True}

    # ── LLM conversation history ───────────────────────────────────────
    messages: Annotated[list, add_messages] = Field(default_factory=list)

    # ── engagement target ──────────────────────────────────────────────
    target_info: Dict[str, Any] = Field(default_factory=dict)

    # ── attack plan ────────────────────────────────────────────────────
    attack_plan: List[Dict[str, Any]] = Field(default_factory=list)
    current_step_index: int = 0

    # ── execution audit trail (append-only) ────────────────────────────
    execution_logs: Annotated[List[str], operator.add] = Field(default_factory=list)

    # ── assets obtained (append-only) ──────────────────────────────────
    compromised_assets: Annotated[List[Dict[str, Any]], operator.add] = Field(
        default_factory=list
    )

    # ── final output ───────────────────────────────────────────────────
    final_report: str = ""

    # ── task mode ──────────────────────────────────────────────────────
    task_mode: str = "full_pentest"  # full_pentest|web_scan|cred_audit|phishing|cve_verify

    # ── flow control ───────────────────────────────────────────────────
    iteration: int = 0
    max_iterations: int = 25
    error_count: int = 0
    max_errors: int = 5
    phase: str = "init"  # init | exploit | critic | retry | complete | failed
    last_critic_verdict: str = ""


# ── factory ─────────────────────────────────────────────────────────────────


def create_initial_state(
    target_info: Dict[str, Any] | None = None,
    *,
    task_mode: str = "full_pentest",
    max_iterations: int = 25,
    max_errors: int = 5,
) -> AgentState:
    """Return a fresh AgentState ready for ``graph.ainvoke()``."""
    return AgentState(
        target_info=target_info or {},
        task_mode=task_mode,
        max_iterations=max_iterations,
        max_errors=max_errors,
    )


# ── helpers (operate on plain data, usable from nodes) ──────────────────────


def pending_step_indices(plan: List[Dict[str, Any]]) -> List[int]:
    """Indices of plan steps still in 'pending' or 'failed' status."""
    return [
        i for i, s in enumerate(plan) if s.get("status") in ("pending", "failed")
    ]


def mark_step_status(plan: List[Dict[str, Any]], index: int, status: str) -> None:
    """Mutate *plan* in-place — safe because plan is returned to LangGraph."""
    if 0 <= index < len(plan):
        plan[index]["status"] = status


def make_log_entry(step: Dict[str, Any], output: str) -> str:
    """Format a timestamped execution log line."""
    ts = datetime.now(timezone.utc).isoformat()
    return (
        f"[{ts}] step={step.get('step_id')} technique={step.get('technique')} "
        f"target={step.get('target')} tool={step.get('tool')}\n{output}"
    )

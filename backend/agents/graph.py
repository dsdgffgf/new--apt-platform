"""
LangGraph state machine — automated penetration testing agent.

Node topology
-------------
START → recon_and_planner → exploit_executor → post_exploit_critic ─┬─→ END
                                    ↑         ↑                      │
                                    │         └── continue ──────────┘
                                    └── retry / lateral ──────────────┘
"""

import asyncio
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List

from langchain_core.messages import AIMessage, HumanMessage
from langgraph.graph import END, START, StateGraph
from loguru import logger

from agents.state import AgentState, make_log_entry
from agents.tools_dispatcher import dispatch_tool
from core.llm_router import LLMError, TaskType, llm_manager

# ═══════════════════════════════════════════════════════════════════════════════
# Prompt templates
# ═══════════════════════════════════════════════════════════════════════════════

PLANNER_SYSTEM = """\
你是一名顶级红队攻击链规划专家。

## 可用工具

| 工具名 | 用途 | 关键参数 |
|--------|------|----------|
| `nmap_scan` | 端口扫描与服务版本探测 | `target` (IP), `ports` ("22,80,443"), `scan_type` ("-sS"/"-sV"), `timing` ("1"-"5"), `skip_ping` (bool), `os_detection` (bool) |
| `credential_spray` | SSH/RDP/MySQL 弱口令爆破 | `targets` ([IP]), `protocol` ("ssh"|"rdp"|"mysql"), `usernames` ([str]), `passwords` ([str]), `port` (int) |
| `run_poc` | Docker 隔离沙箱执行 PoC 代码 | `poc_code` (Python源码), `target_url` (str), `timeout` (int, 默认30s) |
| `send_phishing` | AI 生成鱼叉式钓鱼邮件+武器化文档 | `target_profile` ({full_name, job_title, department, company, ...}), `payload_url` (str, 可选) |

## 任务
根据目标信息生成一份严格的 JSON 攻击计划。每一步必须可执行、有序，且注明依赖关系。

## 输出格式 — 纯 JSON 数组
[
  {
    "step_id": 1,
    "technique": "port_scan | service_enum | bruteforce | exploit_run | phishing | lateral_move | exfil",
    "description": "本步骤目的",
    "target": "ip:port 或 url",
    "tool": "nmap_scan | credential_spray | run_poc | send_phishing",
    "params": {
      "target": "10.0.0.1",
      "ports": "22,80,443",
      "scan_type": "-sV",
      "timing": "4"
    },
    "depends_on": []
  }
]

## 约束
- step_id 从 1 开始递增；depends_on 列出所依赖的 step_id。
- 每一步必须有明确的 tool（来自上表）和可执行的 params。
- nmap_scan 必须作为第一步，先探测存活端口和服务再规划后续攻击。
- credential_spray 依赖 nmap_scan 发现开放端口（SSH=22, RDP=3389, MySQL=3306）。
- run_poc 依赖 credential_spray 获取凭据或 nmap 发现漏洞服务。
- send_phishing 可在任意阶段独立执行。
- 已有 compromised_assets 时优先规划横向移动。
- execution_logs 显示某步骤失败则修改参数或更换技术，禁止原样重试。
- 只输出 JSON，不要包裹在 ``` 代码块中。"""

CRITIC_SYSTEM = """\
你是一名渗透测试结果分析专家，拥有丰富的红队经验。

## 任务
分析执行回显，判断攻击是否成功，决定下一步行动。

## 输出格式 — 纯 JSON 对象
{
  "verdict": "success | partial | failure",
  "compromised_assets": [
    {"asset_type": "shell|credential|hash|session|loot", "target": "...", "detail": "...", "method": "..."}
  ],
  "next_phase": "complete | lateral | retry | continue",
  "reasoning": "简短分析",
  "revised_objective": "横向移动目标（仅 lateral 时填写）"
}

## 决策逻辑
- **success**：拿到 shell / 凭证 / 关键数据 → compromised_assets 不为空。
- **partial**：部分成功 → 考虑 continue（下一步）或 retry。
- **failure**：攻击失败 → retry 或 complete（放弃）。
- 发现内网新目标 → lateral，填写 revised_objective。
- 所有步骤完成或目标达成 → complete。
- 只输出 JSON，不要包裹在 ``` 代码块中。"""

# ═══════════════════════════════════════════════════════════════════════════════
# JSON extraction
# ═══════════════════════════════════════════════════════════════════════════════


def _extract_json(text: str) -> Any:
    """Robust JSON extraction from LLM output (handles markdown fences)."""
    text = text.strip()
    m = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    if m:
        text = m.group(1).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    for pat in (r"\[[\s\S]*\]", r"\{[\s\S]*\}"):
        m = re.search(pat, text)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                continue
    raise ValueError(f"Could not extract JSON from LLM response: {text[:500]}")

# ═══════════════════════════════════════════════════════════════════════════════
# Nodes
# ═══════════════════════════════════════════════════════════════════════════════


async def recon_and_planner_node(state: AgentState) -> Dict[str, Any]:
    """
    Generate / revise a JSON attack plan via DeepSeek Pro (task_type=planning).

    Context fed to the LLM: target_info, current attack_plan, recent
    execution_logs, compromised_assets, and the last critic verdict.
    """
    iteration = state.iteration + 1
    logger.info(f"[planner] iteration={iteration} phase={state.phase}")

    # ── build context ──────────────────────────────────────────────────
    parts: List[str] = [
        f"## 目标信息\n```json\n{json.dumps(state.target_info, ensure_ascii=False, indent=2)}\n```"
    ]

    if state.attack_plan:
        parts.append(
            f"## 当前攻击计划\n```json\n{json.dumps(state.attack_plan, ensure_ascii=False, indent=2)}\n```"
        )

    if state.execution_logs:
        recent = state.execution_logs[-20:]
        parts.append(f"## 最近执行回显\n```\n{chr(10).join(recent)}\n```")

    if state.compromised_assets:
        parts.append(
            f"## 已攻陷资产\n```json\n{json.dumps(state.compromised_assets, ensure_ascii=False, indent=2)}\n```"
        )

    if state.last_critic_verdict:
        parts.append(f"## 上轮分析结论\n{state.last_critic_verdict}")

    user_prompt = "\n\n".join(parts)

    # ── call LLM ───────────────────────────────────────────────────────
    try:
        response = await llm_manager.chat(
            [{"role": "system", "content": PLANNER_SYSTEM},
             {"role": "user", "content": user_prompt}],
            task_type=TaskType.PLANNING,
            temperature=0.3,
            max_tokens=4096,
        )
        plan_json = _extract_json(response["content"])
    except (LLMError, ValueError) as exc:
        logger.error(f"[planner] LLM / JSON parse failed: {exc}")
        return {
            "error_count": state.error_count + 1,
            "last_critic_verdict": f"Planner error: {exc}",
        }

    # ── normalise ──────────────────────────────────────────────────────
    if isinstance(plan_json, dict):
        plan_json = [plan_json]
    if not isinstance(plan_json, list):
        logger.error(f"[planner] unexpected plan type: {type(plan_json)}")
        return {"error_count": state.error_count + 1}

    for i, step in enumerate(plan_json):
        step.setdefault("step_id", i + 1)
        step.setdefault("status", "pending")
        step.setdefault("depends_on", [])
        step.setdefault("params", {})

    logger.success(
        f"[planner] {len(plan_json)} steps: "
        f"{' → '.join(s.get('technique', '?') for s in plan_json)}"
    )

    return {
        "messages": [
            HumanMessage(content=user_prompt),
            AIMessage(content=response["content"]),
        ],
        "attack_plan": plan_json,
        "current_step_index": 0,
        "iteration": iteration,
        "phase": "exploit",
    }


async def exploit_executor_node(state: AgentState) -> Dict[str, Any]:
    """
    Execute the *next* pending attack step that has its dependencies satisfied.

    Only one step is executed per invocation so the critic can evaluate the
    output before proceeding.
    """
    plan = list(state.attack_plan)  # shallow copy for safe mutation
    if not plan:
        logger.warning("[executor] empty attack plan")
        return {"phase": "critic"}

    # ── resolve dependencies ───────────────────────────────────────────
    success_ids = {s["step_id"] for s in plan if s.get("status") == "success"}

    MAX_RETRIES = 2  # per-step retry budget before skipping

    chosen_index: int | None = None
    for i, step in enumerate(plan):
        if step.get("status") not in ("pending", "failed"):
            continue
        # Skip steps that have exhausted their retry budget
        if step.get("status") == "failed":
            retries = step.get("_retries", 0)
            if retries >= MAX_RETRIES:
                logger.warning(
                    f"[executor] step {step['step_id']} exhausted retries ({retries}) → skipping"
                )
                step["status"] = "skipped"
                continue
        deps = step.get("depends_on", [])
        if not deps or all(d in success_ids for d in deps):
            chosen_index = i
            break

    if chosen_index is None:
        remaining = [s for s in plan if s.get("status") == "pending"]
        if remaining:
            logger.warning(f"[executor] {len(remaining)} step(s) blocked by failed deps")
            # No step can run — finish gracefully
            return {"phase": "complete", "iteration": state.iteration + 1}
        else:
            logger.info("[executor] all steps executed")
            return {"phase": "complete", "iteration": state.iteration + 1}

    # ── execute one step via tools_dispatcher ──────────────────────────
    step = plan[chosen_index]
    step["status"] = "running"

    tool_name = step.get("tool", "nmap_scan")
    params = step.get("params", {})
    step_timeout = step.get("timeout", 120)

    logger.info(
        f"[executor] step {step['step_id']}: {step.get('technique')} "
        f"→ {step.get('target')} via {tool_name}"
    )

    output = await dispatch_tool(tool_name, params, timeout=step_timeout)

    step["output_summary"] = output[:500]
    step["status"] = "executed"  # neutral — critic promotes to success / failed

    log_entry = make_log_entry(step, output)
    logger.debug(f"[executor] step {step['step_id']} output: {output[:200]}...")

    return {
        "attack_plan": plan,
        "current_step_index": chosen_index,
        "execution_logs": [log_entry],
        "phase": "critic",
        "iteration": state.iteration + 1,
    }


async def post_exploit_critic_node(state: AgentState) -> Dict[str, Any]:
    """
    Analyse execution output via DeepSeek Flash (task_type=log_analysis).

    Updates compromised_assets (append-only), step statuses, and sets
    ``phase`` to drive conditional routing.
    """
    plan = list(state.attack_plan)
    idx = state.current_step_index
    current_step = plan[idx] if 0 <= idx < len(plan) else None

    logger.info(f"[critic] evaluating step {idx}")

    # ── build context ──────────────────────────────────────────────────
    log_text = (
        "\n".join(state.execution_logs[-10:])
        if state.execution_logs
        else "(暂无执行回显)"
    )

    context = (
        f"## 当前步骤\n```json\n{json.dumps(current_step, ensure_ascii=False, indent=2) if current_step else 'null'}\n```\n\n"
        f"## 攻击计划\n```json\n{json.dumps(plan, ensure_ascii=False, indent=2)}\n```\n\n"
        f"## 执行回显 (最近 10 条)\n```\n{log_text}\n```\n\n"
        f"## 已攻陷资产\n```json\n{json.dumps(state.compromised_assets, ensure_ascii=False, indent=2)}\n```"
    )

    # ── call LLM ───────────────────────────────────────────────────────
    try:
        response = await llm_manager.chat(
            [{"role": "system", "content": CRITIC_SYSTEM},
             {"role": "user", "content": context}],
            task_type=TaskType.LOG_ANALYSIS,
            temperature=0.2,
            max_tokens=2048,
        )
        decision = _extract_json(response["content"])
    except (LLMError, ValueError) as exc:
        logger.error(f"[critic] LLM / parse failed: {exc}")
        new_errors = state.error_count + 1
        over_limit = new_errors >= state.max_errors
        return {
            "error_count": new_errors,
            "phase": "failed" if over_limit else "retry",
            "last_critic_verdict": f"Critic error: {exc}",
        }

    # ── apply verdict ──────────────────────────────────────────────────
    verdict = decision.get("verdict", "failure")
    next_phase = decision.get("next_phase", "complete")
    reasoning = decision.get("reasoning", "")

    logger.info(f"[critic] verdict={verdict} next_phase={next_phase}")

    # Update step status
    if current_step:
        if verdict in ("success", "partial"):
            plan[idx]["status"] = "success"
        else:
            plan[idx]["status"] = "failed"
            plan[idx]["_retries"] = plan[idx].get("_retries", 0) + 1

    # Collect new compromised assets
    new_assets: List[Dict[str, Any]] = []
    for asset in decision.get("compromised_assets", []):
        asset.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        new_assets.append(asset)
    if new_assets:
        logger.success(
            f"[critic] +{len(new_assets)} asset(s): "
            f"{[a.get('detail') for a in new_assets]}"
        )

    # ── guard rails ────────────────────────────────────────────────────
    if state.iteration >= state.max_iterations:
        logger.warning(f"[critic] max iterations ({state.max_iterations}) → complete")
        next_phase = "complete"
    if state.error_count >= state.max_errors:
        logger.warning(f"[critic] max errors ({state.max_errors}) → failed")
        next_phase = "failed"

    # ── phase mapping ──────────────────────────────────────────────────
    PHASE_MAP = {
        "complete": "complete",
        "lateral": "retry",   # replan with lateral target
        "retry": "retry",
        "continue": "exploit",
    }
    resolved_phase = PHASE_MAP.get(next_phase, "complete")

    # Lateral movement hint
    target_info = dict(state.target_info)
    if next_phase == "lateral" and decision.get("revised_objective"):
        target_info["lateral_hint"] = decision["revised_objective"]

    return {
        "attack_plan": plan,
        "compromised_assets": new_assets,
        "target_info": target_info,
        "phase": resolved_phase,
        "last_critic_verdict": f"[{verdict}] {reasoning}",
        "messages": [
            HumanMessage(content=context),
            AIMessage(content=response["content"]),
        ],
    }

# ═══════════════════════════════════════════════════════════════════════════════
# Routing
# ═══════════════════════════════════════════════════════════════════════════════


def _route_after_critic(state: AgentState) -> str:
    """Conditional edge: decide where to go after the critic."""
    phase = state.phase

    if phase in ("complete", "failed"):
        logger.info(f"[router] phase={phase} → END")
        return END

    if phase == "exploit":
        return "exploit_executor"

    if phase == "retry":
        logger.info(f"[router] phase=retry iter={state.iteration} → recon_and_planner")
        return "recon_and_planner"

    logger.warning(f"[router] unknown phase '{phase}' → END")
    return END

# ═══════════════════════════════════════════════════════════════════════════════
# Graph construction
# ═══════════════════════════════════════════════════════════════════════════════


def build_graph() -> StateGraph:
    """Construct and compile the LangGraph state machine."""

    builder = StateGraph(AgentState)

    builder.add_node("recon_and_planner", recon_and_planner_node)
    builder.add_node("exploit_executor", exploit_executor_node)
    builder.add_node("post_exploit_critic", post_exploit_critic_node)

    builder.add_edge(START, "recon_and_planner")
    builder.add_edge("recon_and_planner", "exploit_executor")
    builder.add_edge("exploit_executor", "post_exploit_critic")

    builder.add_conditional_edges(
        "post_exploit_critic",
        _route_after_critic,
        {
            "exploit_executor": "exploit_executor",
            "recon_and_planner": "recon_and_planner",
            END: END,
        },
    )

    return builder.compile()


# ── module-level singleton ──────────────────────────────────────────────────

pentest_graph = build_graph()

"""
Prometheus metrics for the pentest platform.

Exposed at GET /metrics in Prometheus text format.
"""

from prometheus_client import Counter, Gauge, Histogram, generate_latest, REGISTRY

# ── Task metrics ──────────────────────────────────────────────────────────

tasks_total = Counter(
    "pentest_tasks_total",
    "Total number of pentest tasks started",
    ["task_mode", "status"],
)

active_tasks = Gauge(
    "pentest_active_tasks",
    "Number of currently running pentest tasks",
)

task_duration = Histogram(
    "pentest_task_duration_seconds",
    "Wall-clock duration of completed pentest tasks",
    buckets=[10, 30, 60, 120, 300, 600, 1200, 3600],
)

# ── Sandbox metrics ───────────────────────────────────────────────────────

sandbox_executions = Counter(
    "pentest_sandbox_executions_total",
    "Total number of PoC sandbox containers launched",
    ["exit_code"],
)

sandbox_duration = Histogram(
    "pentest_sandbox_duration_seconds",
    "Sandbox container execution duration",
    buckets=[1, 5, 10, 30, 60, 120],
)

# ── LLM metrics ───────────────────────────────────────────────────────────

llm_calls = Counter(
    "pentest_llm_calls_total",
    "Total number of LLM API calls",
    ["task_type", "model", "status"],
)

llm_latency = Histogram(
    "pentest_llm_latency_seconds",
    "LLM API round-trip latency",
    ["task_type"],
    buckets=[0.5, 1, 2, 5, 10, 20, 30, 60],
)

# ── WebSocket metrics ─────────────────────────────────────────────────────

ws_connections = Gauge(
    "pentest_ws_connections",
    "Current number of active WebSocket connections",
)

ws_messages = Counter(
    "pentest_ws_messages_total",
    "Total number of WebSocket messages broadcast",
    ["type"],
)


def get_metrics() -> bytes:
    """Return Prometheus text format metrics."""
    return generate_latest(REGISTRY)

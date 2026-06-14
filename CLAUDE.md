# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Architecture overview

An automated penetration testing platform with a LangGraph-powered agent backend and a Vue3 "hacker terminal" frontend, delivered as a 4-service Docker Compose stack.

```
frontend (Vue3, nginx :80) ──→ /api/* ──→ backend (FastAPI :8000)
                                            │
                                            ├── SQLite (dev) / PostgreSQL :5432 (prod)
                                            ├── redis:6379   (session, pub-sub, rate-limit)
                                            └── docker.sock  (sandbox containers for PoC)
```

**Backend data flow:** User POSTs a task → `_execute_pentest_task` runs `pentest_graph.astream()` → each LangGraph node broadcasts WebSocket events. The three-node graph is: `recon_and_planner` (LLM generates JSON attack plan) → `exploit_executor` (dependency-aware, invokes tools) → `post_exploit_critic` (LLM evaluates output, routes to next node or END).

**Key singletons:** `settings` in `backend/core/config.py` reads `.env` then immediately overlays `data/settings.json` at import time. `llm_manager` in `backend/core/llm_router.py` handles model routing with tenacity retry + fallback. `pentest_graph` in `backend/agents/graph.py` is the compiled LangGraph StateGraph.

## Development commands

### Backend

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

Use the conda Python at `E:\ProgramData\anaconda3\python` — the `python3` in WindowsApps is a stub that doesn't work.

### Frontend

```bash
cd frontend
npm run dev          # vite dev server on :3000, proxies /api→:8000, /ws→:8000
npm run build        # type-check + production build
```

### Docker (full stack)

```bash
./deploy/start.sh              # interactive deployment
./deploy/start.sh --offline    # skip docker pull, load from ./offline_images
docker compose build && docker compose up -d   # manual
```

## Settings persistence

The dashboard (SystemSettings.vue) saves to `backend/data/settings.json`. On every import, `core/config.py` reads `.env` first, then applies overrides from `settings.json`. This means **the API key and model configs from the dashboard survive backend restarts** without needing `main.py` lifespan to run. The `main.py` lifespan override is now redundant for `llm_api_key`, `deepseek_pro/flash_model`, and `auth_whitelist` but remains for backward compatibility.

Key fields saved in `settings.json`:
- `llm_api_key` — DeepSeek API key (masked in UI)
- `deepseek_pro_model` / `deepseek_flash_model` — model routing
- `auth_whitelist` — comma-separated bearer tokens

## State management: Annotated reducers

`AgentState` in `backend/agents/state.py` uses LangGraph's `Annotated` reducer pattern:

- `Annotated[list, add_messages]` or `Annotated[list, operator.add]` — return **only new items** from nodes (LangGraph appends them).
- Plain fields (e.g., `phase`, `iteration`, `current_step_index`) — return the **complete new value** (replaces previous).
- Always return a dict from graph nodes; in-place mutation of state fields won't be picked up.

## Graph execution: loop guards

The graph has two anti-infinite-loop measures (added after a live test exposed a bruteforce-retry loop):

1. **Iteration counter in executor** — `exploit_executor_node` increments `iteration` on every invocation (not just the planner), so the `max_iterations` guard in the critic actually triggers during executor→critic→executor cycles.
2. **Per-step retry budget** — `MAX_RETRIES = 2`. When the critic marks a step `"failed"`, it increments `_retries`. The executor skips steps with `_retries >= 2` (marks them `"skipped"`).
3. **Blocked-path termination** — When no step can execute (all remaining are blocked by failed deps or exhausted retries), the executor routes directly to `phase: "complete"` instead of looping through the critic.

Phase routing after critic: `complete|failed` → END, `exploit` → executor, `retry` → planner.

## LLM router

`llm_manager.chat()` — the main entry point. Two-tier strategy:

1. Primary model attempt with 3 tenacity retries (exponential backoff 2s→4s→8s) on timeout/connection errors.
2. On exhaustion, falls back to the alternate model (Pro↔Flash) with fresh 3 retries.
3. Both fail → raises `LLMError`.

The `_litellm_kwargs()` method always passes `api_key` explicitly to `acompletion()` — this ensures persisted keys from `settings.json` take effect even though `litellm.api_key` was set at import time.

Routing table: `PLANNING` → `DEEPSEEK_PRO_MODEL`, everything else → `DEEPSEEK_FLASH_MODEL`.

## Database

Zero-config SQLite by default (`sqlite+aiosqlite:///./data/pentest.db`). Set `DATABASE_URL` env var for PostgreSQL.

`db/session.py` conditionally builds the engine: SQLite skips `pool_size`/`max_overflow`/`pool_pre_ping` (NullPool doesn't support them). `get_session()` is the FastAPI dependency; `new_session()` is for background tasks outside request scope.

## Redis

Async Redis (`redis[hiredis]>=5.0.0`) with `protocol=2` (RESP2) for Redis 5.x compatibility. The module-level `_redis` client is initialised in FastAPI lifespan. Use `publish_event(channel, message)` for Pub/Sub broadcasting. Close with `aclose()` (not `close()`) for redis-py v8+.

## Auth model

Static bearer-token whitelist via `AUTH_WHITELIST` env var (comma-separated). The `verify_auth` dependency in `backend/api/routes/tasks.py` guards all task endpoints. **`GET /api/v1/settings` is intentionally public** (no auth) so the frontend can load config without a stored token. Token auto-fill (`sk-pentest-admin-token`) happens in MainLayout.vue's sidebar footer.

## Key files

| File | Role |
|---|---|
| `backend/core/config.py` | Pydantic Settings — `.env` + `settings.json` overlay at import time |
| `backend/core/llm_router.py` | LLM routing with fallback chain, explicit api_key passing |
| `backend/core/redis_client.py` | Async Redis pool (RESP2), Pub/Sub helpers |
| `backend/agents/state.py` | `AgentState` with Annotated reducers, `create_initial_state()` factory |
| `backend/agents/graph.py` | 3-node StateGraph, per-step retry limits, Chinese-language prompts |
| `backend/agents/tools_dispatcher.py` | Maps tool names → async callables, parameter validation |
| `backend/tools/base.py` | `ToolRegistry` singleton + `BaseSecurityTool` ABC |
| `backend/tools/nmap_tool.py` | Async nmap wrapper with parameter whitelisting, XML→JSON |
| `backend/plugins/credential_spray.py` | SSH/RDP/MySQL spray with asyncio.Semaphore concurrency |
| `backend/plugins/spear_phishing.py` | AI email gen + DOCX weaponizer (OLE2 vbaProject.bin builder) |
| `backend/sandbox/docker_runner.py` | `SecureSandbox` — 8-layer defense, throwaway containers |
| `backend/db/models.py` | SQLModel tables: Task, Asset, Credential, Vulnerability |
| `backend/db/session.py` | Async engine (SQLite-safe), FastAPI session dependency |
| `backend/api/routes/tasks.py` | CRUD routes, background graph execution, auth guards |
| `backend/api/routes/settings.py` | Dashboard settings read/write, `settings.json` persistence |
| `backend/api/websocket.py` | `ConnectionManager` — per-task WebSocket broadcast |
| `frontend/vite.config.ts` | Proxy `/api`→`:8000`, `/ws`→`ws://localhost:8000`, manualChunks |
| `frontend/src/router/index.ts` | Routes: `/` warroom, `/tasks` list, `/report/:taskId` detail |
| `frontend/src/layouts/MainLayout.vue` | Sidebar nav + auth token management in footer |
| `frontend/src/components/HackerTerminal.vue` | xterm.js with ANSI color, typing effect for `ai_think` messages |
| `frontend/src/components/AttackTopology.vue` | ECharts force graph (tree-shakeable imports) |
| `frontend/src/views/ReportList.vue` | Task list with status badges, links to report detail |
| `deploy/nginx.conf` | SPA fallback + `/api/` proxy + `/ws/` proxy (86400s timeout) |

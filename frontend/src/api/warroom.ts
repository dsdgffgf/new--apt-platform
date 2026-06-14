/**
 * WarRoom API — global overview and live event stream.
 *
 * Endpoints:
 *   GET  /api/v1/warroom/overview   — aggregate stats + running tasks
 *   WS   /ws/warroom                — global critical event stream
 */

const API_BASE = '/api/v1'

// ── Types ──────────────────────────────────────────────────────────────────

export interface RunningTaskBrief {
  task_id: string
  target: string
  status: string
  phase: string
  iteration: number
  error_count: number
  current_node: string
  host_count: number
  credential_count: number
  vuln_count: number
  critical_count: number
  shell_count: number
  created_at: string
}

export interface WarRoomOverview {
  active_task_count: number
  total_completed: number
  total_hosts_discovered: number
  total_ports_open: number
  total_credentials_obtained: number
  total_vulns_found: number
  total_critical_vulns: number
  total_shells_obtained: number
  estimated_tokens_consumed: number
  running_tasks: RunningTaskBrief[]
  topology_assets: Array<Record<string, any>>
  topology_credentials: Array<Record<string, any>>
  topology_vulns: Array<Record<string, any>>
}

export interface WarRoomEvent {
  type: string        // "shell_got" | "vuln_found" | "tool_exec" | "ai_think"
  task_id: string
  message: string
  data?: any
  timestamp: string
}

// ── Helpers ────────────────────────────────────────────────────────────────

function authHeaders(): Record<string, string> {
  const token = localStorage.getItem('pentest_token') || ''
  return token ? { Authorization: `Bearer ${token}` } : {}
}

// ── API ────────────────────────────────────────────────────────────────────

export async function fetchWarRoomOverview(): Promise<WarRoomOverview> {
  const res = await fetch(`${API_BASE}/warroom/overview`, { headers: authHeaders() })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

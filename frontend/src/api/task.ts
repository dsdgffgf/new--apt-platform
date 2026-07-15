/**
 * Task API — start, list, report, PDF export, cancel.
 */

const API_BASE = '/api/v1'

// ── Types (aligned with backend Pydantic models) ──────────────────────────

export interface PortInfo {
  port: number
  protocol: string
  state: string
  service: string
  product: string
  version: string
}

export interface HostInfo {
  ip: string
  hostname: string
  os: string
  vendor: string
  status: string
  ports: PortInfo[]
}

export interface CredentialInfo {
  protocol: string
  ip: string
  port: number
  username: string
  password_masked: string
  success: boolean
}

export interface VulnInfo {
  cve: string
  name: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  description: string
  exploit_available: boolean
  poc_stdout: string
  cvss_score: number | null
  cvss_severity: string | null
  exploit_maturity: string | null
  affected_versions: string | null
  fix_references: string | null
}

export interface PhishingInfo {
  subject: string
  sender_display: string
  body_html: string
  body_plain: string
  reasoning: string
  attachment_name: string
}

export interface TaskReport {
  task_id: string
  status: string
  target_info: Record<string, any>
  attack_plan: Array<Record<string, any>>
  execution_logs: string[]
  compromised_assets: Array<Record<string, any>>
  final_report: string
  iteration: number
  error_count: number
  phase: string
  created_at: string
  updated_at: string
  assets: HostInfo[]
  credentials: CredentialInfo[]
  vulnerabilities: VulnInfo[]
  phishing_emails: PhishingInfo[]
}

export interface TaskSummary {
  task_id: string
  status: string
  phase: string
  target: string
  task_mode: string
  iteration: number
  error_count: number
  created_at: string
  updated_at: string
}

export interface TaskStartPayload {
  target_info: Record<string, any>
  task_mode?: string
  max_iterations?: number
  max_errors?: number
}

export interface PDFRequest {
  executive_summary?: string
  topo_image?: string
  include_topo?: boolean
  include_logs?: boolean
  compliance_framework?: string
}

// ── Helpers ───────────────────────────────────────────────────────────────

function authHeaders(): Record<string, string> {
  const token = localStorage.getItem('pentest_token') || ''
  return token ? { Authorization: `Bearer ${token}` } : {}
}

// ── API functions ─────────────────────────────────────────────────────────

export async function startTask(payload: TaskStartPayload): Promise<{ task_id: string; status: string; message: string }> {
  const res = await fetch(`${API_BASE}/tasks/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify(payload),
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }))
    throw new Error(err.detail || `HTTP ${res.status}`)
  }
  return res.json()
}

export async function getReport(taskId: string): Promise<TaskReport> {
  const res = await fetch(`${API_BASE}/tasks/${taskId}/report`, {
    headers: authHeaders(),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function listTasks(): Promise<TaskSummary[]> {
  const res = await fetch(`${API_BASE}/tasks/`, {
    headers: authHeaders(),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function cancelTask(taskId: string): Promise<{ task_id: string; status: string }> {
  const res = await fetch(`${API_BASE}/tasks/${taskId}`, {
    method: 'DELETE',
    headers: authHeaders(),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function downloadPDF(taskId: string, payload: PDFRequest = {}): Promise<Blob> {
  const res = await fetch(`${API_BASE}/tasks/${taskId}/report/pdf`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify(payload),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.blob()
}

export interface TargetValidation {
  is_valid: boolean
  message: string
  target: string
  target_type: string
}

export async function validateTarget(target: string): Promise<TargetValidation> {
  const res = await fetch('/api/v1/targets/validate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify({ target }),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export interface CVESearchResult {
  cve_id: string
  cvss_score: number
  cvss_severity: string
  description: string
  exploit_maturity: string
  fix_references: string[]
  published_date: string
}

export async function searchCVE(query: string): Promise<CVESearchResult[]> {
  const res = await fetch(`/api/v1/targets/cve/search?q=${encodeURIComponent(query)}`, {
    headers: authHeaders(),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

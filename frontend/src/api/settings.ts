/**
 * Settings API — LLM config, latency test, auth whitelist.
 *
 * Backend endpoints:
 *   GET  /api/v1/settings        — merged settings (LLM + auth whitelist)
 *   PUT  /api/v1/settings/llm    — save LLM + auth whitelist
 *   PUT  /api/v1/settings/auth-whitelist — save auth whitelist only
 *   POST /api/v1/settings/test-latency   — probe model latency
 */

const API_BASE = '/api/v1'

export interface LLMSettings {
  llm_api_key: string
  deepseek_pro_model: string
  deepseek_flash_model: string
  vllm_endpoint: string
  vllm_model_name: string
}

export interface ProviderConfig {
  provider: string
  enabled: boolean
  api_key: string
  api_base: string
  pro_model: string
  flash_model: string
}

/** Raw response from GET /api/v1/settings. */
export interface SettingsResponse {
  llm: LLMSettings
  auth_whitelist: string[]
  providers: Record<string, ProviderConfig>
}

export interface LatencyResult {
  model: string
  latency_ms: number
  status: string
  error?: string
}

function authHeaders(): Record<string, string> {
  const token = localStorage.getItem('pentest_token') || ''
  return token ? { Authorization: `Bearer ${token}` } : {}
}

/** Fetch merged settings (LLM config + auth whitelist). */
export async function fetchSettings(): Promise<SettingsResponse> {
  const res = await fetch(`${API_BASE}/settings`, { headers: authHeaders() })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

/** Save LLM configuration (and optionally auth whitelist). */
export async function saveLLMSettings(data: LLMSettings & { auth_whitelist?: string }): Promise<void> {
  const res = await fetch(`${API_BASE}/settings/llm`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify(data),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
}

/** Save only the auth whitelist tokens. */
export async function saveAuthWhitelist(tokens: string[]): Promise<void> {
  const res = await fetch(`${API_BASE}/settings/auth-whitelist`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify({ tokens }),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
}

/** Test round-trip latency for a given model. */
export async function testLatency(model: string): Promise<LatencyResult> {
  const res = await fetch(`${API_BASE}/settings/test-latency`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify({ model }),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

// ── RBAC user & token management ────────────────────────────────────────────

export interface UserInfo {
  id: string
  username: string
  role: string
  tenant_id: string
  active: boolean
  created_at: string
}

export interface TokenInfo {
  id: number
  name: string
  token_prefix: string
  last_used_at: string | null
  expires_at: string | null
  created_at: string
}

export interface TokenCreated {
  id: number
  name: string
  token_prefix: string
  token: string
}

/** List all users in the tenant (admin only). */
export async function listUsers(): Promise<UserInfo[]> {
  const res = await fetch(`${API_BASE}/users/`, { headers: authHeaders() })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

/** Create a new user (admin only). */
export async function createUser(data: { username: string; role: string }): Promise<UserInfo> {
  const res = await fetch(`${API_BASE}/users/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify(data),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

/** Deactivate a user (admin only). */
export async function deactivateUser(userId: string): Promise<void> {
  const res = await fetch(`${API_BASE}/users/${userId}`, {
    method: 'DELETE',
    headers: authHeaders(),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
}

/** List tokens for current user. */
export async function listTokens(): Promise<TokenInfo[]> {
  const res = await fetch(`${API_BASE}/users/tokens`, { headers: authHeaders() })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

/** Create a new personal access token. */
export async function createToken(name: string): Promise<TokenCreated> {
  const res = await fetch(`${API_BASE}/users/tokens`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify({ name }),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

/** Revoke a personal access token. */
export async function revokeToken(tokenId: number): Promise<void> {
  const res = await fetch(`${API_BASE}/users/tokens/${tokenId}`, {
    method: 'DELETE',
    headers: authHeaders(),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
}

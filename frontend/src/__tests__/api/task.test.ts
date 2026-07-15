import { describe, it, expect, vi, beforeEach } from 'vitest'

// Mock localStorage
const store: Record<string, string> = {}
vi.stubGlobal('localStorage', {
  getItem: (k: string) => store[k] ?? null,
  setItem: (k: string, v: string) => { store[k] = v },
  removeItem: (k: string) => { delete store[k] },
})

// Mock fetch globally
const mockFetch = vi.fn()
vi.stubGlobal('fetch', mockFetch)

// Import after mocks are set up
import { startTask, listTasks, cancelTask } from '@/api/task'

beforeEach(() => {
  Object.keys(store).forEach(k => delete store[k])
  mockFetch.mockReset()
})

describe('startTask', () => {
  it('sends correct payload to backend', async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: async () => ({ task_id: 'abc123def456', status: 'running', message: 'ok' }),
    })

    const result = await startTask({
      target_info: { ip: '192.168.1.1', ports: [22, 80] },
      task_mode: 'web_scan',
    })

    expect(result.task_id).toBe('abc123def456')
    expect(mockFetch).toHaveBeenCalledTimes(1)
    const [url, opts] = mockFetch.mock.calls[0]
    expect(url).toBe('/api/v1/tasks/start')
    expect(opts.method).toBe('POST')
    const body = JSON.parse(opts.body)
    expect(body.target_info.ip).toBe('192.168.1.1')
    expect(body.task_mode).toBe('web_scan')
  })

  it('sends auth header when token is in localStorage', async () => {
    store['pentest_token'] = 'sk-test-token'
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: async () => ({ task_id: 'xyz', status: 'running', message: 'ok' }),
    })

    await startTask({
      target_info: { ip: '10.0.0.1', ports: [443] },
      task_mode: 'full_pentest',
    })

    const [, opts] = mockFetch.mock.calls[0]
    expect(opts.headers.Authorization).toBe('Bearer sk-test-token')
  })

  it('throws with detail on non-ok response', async () => {
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 403,
      json: async () => ({ detail: 'Auth whitelist not configured' }),
    })

    await expect(startTask({
      target_info: { ip: '10.0.0.1', ports: [] },
      task_mode: 'full_pentest',
    })).rejects.toThrow('Auth whitelist not configured')
  })
})

describe('listTasks', () => {
  it('fetches and returns task summaries', async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: async () => [
        { task_id: 'aaa', status: 'running', phase: 'exploit', target: '10.0.0.1', task_mode: 'full_pentest', iteration: 3, error_count: 0, created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:01:00Z' },
      ],
    })

    const tasks = await listTasks()
    expect(tasks).toHaveLength(1)
    expect(tasks[0].task_id).toBe('aaa')
    expect(tasks[0].task_mode).toBe('full_pentest')
  })

  it('throws on network error', async () => {
    mockFetch.mockRejectedValueOnce(new Error('Network error'))
    await expect(listTasks()).rejects.toThrow('Network error')
  })
})

describe('cancelTask', () => {
  it('sends DELETE to correct endpoint', async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: async () => ({ task_id: 'abc', status: 'cancelled' }),
    })

    const result = await cancelTask('abc')
    expect(result.status).toBe('cancelled')
    const [url, opts] = mockFetch.mock.calls[0]
    expect(url).toBe('/api/v1/tasks/abc')
    expect(opts.method).toBe('DELETE')
  })
})

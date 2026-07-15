<script setup lang="ts">
import { reactive, ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import {
  Promotion, Connection, Key, Cpu, Aim,
  CircleCheck, WarningFilled, Clock, Monitor, DArrowRight, Box, Finished,
} from '@element-plus/icons-vue'
import AttackTopology from '@/components/AttackTopology.vue'
import { fetchWarRoomOverview } from '@/api/warroom'
import type { WarRoomOverview, RunningTaskBrief, WarRoomEvent } from '@/api/warroom'

// ── State ──────────────────────────────────────────────────────────
const overview = ref<WarRoomOverview | null>(null)
const loading = ref(false)
const topologyRef = ref<InstanceType<typeof AttackTopology>>()

// ── Event stream ───────────────────────────────────────────────────
const events = ref<WarRoomEvent[]>([])
const wsConnected = ref(false)
let ws: WebSocket | null = null
let reconnectTimer: ReturnType<typeof setTimeout> | null = null
let reconnectDelay = 1000
const MAX_EVENTS = 80
const WS_RECONNECT_MAX = 30000

// ── Computed ───────────────────────────────────────────────────────
const runningTasks = computed(() => overview.value?.running_tasks ?? [])
const topoAssets = computed(() => overview.value?.topology_assets ?? [])
const topoCredentials = computed(() => overview.value?.topology_credentials ?? [])
const topoVulns = computed(() => overview.value?.topology_vulns ?? [])

// ── Data loading ───────────────────────────────────────────────────
async function loadOverview() {
  loading.value = true
  try {
    overview.value = await fetchWarRoomOverview()
    await nextTick()
    loadTopology()
  } catch {
    overview.value = null
  } finally {
    loading.value = false
  }
}

function loadTopology() {
  if (!topologyRef.value || !overview.value) return
  const topo = topologyRef.value
  topo.clearGraph()

  const taskColors: Record<number, string> = {
    0: '#409EFF', 1: '#E6A23C', 2: '#9b59b6', 3: '#67C23A',
    4: '#e67e22', 5: '#e74c3c', 6: '#7c3aed', 7: '#F56C6C',
  }

  const o = overview.value!
  const assets = o.topology_assets ?? []
  const creds = o.topology_credentials ?? []
  const vulns = o.topology_vulns ?? []

  const taskIds = [...new Set(assets.map(a => a.task_id))]
  const taskColorMap: Record<string, string> = {}
  taskIds.forEach((tid, i) => { taskColorMap[tid] = taskColors[i % 8] ?? '#409EFF' })

  topo.addNode('attacker', 'C2', 0)

  taskIds.forEach((tid, i) => {
    const nodeId = `c2-${tid}`
    topo.addNode(nodeId, `Task-${tid.slice(0, 6)}`, i + 1)
    topo.addEdge('attacker', nodeId, '', true)
  })

  const hostNodeIds: string[] = []
  for (const host of assets) {
    const hostId = `host-${host.ip?.replace(/\./g, '-') ?? host.task_id}-${host.task_id?.slice(0, 4) ?? ''}`
    const isPrivate = host.ip?.startsWith('10.') || host.ip?.startsWith('172.') || host.ip?.startsWith('192.168.')
    const cat = isPrivate ? 2 : 1
    const label = `${host.ip ?? '?'}\n${host.hostname || host.os || ''}`.trim()
    const isCompromised = creds.some(
      (c: Record<string, any>) => c.ip === host.ip && c.task_id === host.task_id && c.success
    )
    if (!hostNodeIds.includes(hostId)) {
      hostNodeIds.push(hostId)
      topo.addNode(hostId, label, isCompromised ? 3 : cat)
    }
    topo.addEdge(`c2-${host.task_id}`, hostId, '', true)
  }

  for (const cred of creds) {
    if (!cred.success) continue
    const dstId = `host-${cred.ip?.replace(/\./g, '-') ?? '?'}-${cred.task_id?.slice(0, 4) ?? ''}`
    if (hostNodeIds.includes(dstId)) {
      topo.addEdge(`c2-${cred.task_id}`, dstId, `${cred.protocol ?? ''} ${cred.username ?? ''}`)
    }
  }

  topo.refresh()
}

// ── WebSocket ──────────────────────────────────────────────────────
function connectWarRoomWs() {
  if (ws && ws.readyState === WebSocket.OPEN) return
  const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:'
  const token = localStorage.getItem('pentest_token') || ''
  ws = new WebSocket(`${protocol}//${location.host}/ws/warroom?token=${encodeURIComponent(token)}`)

  ws.onopen = () => {
    wsConnected.value = true
    reconnectDelay = 1000
    events.value.unshift({
      type: 'ai_think', task_id: '', message: '全局事件流已连接',
      timestamp: new Date().toISOString(),
    })
    events.value = events.value.slice(0, MAX_EVENTS)
  }

  ws.onmessage = (event) => {
    try {
      const msg: WarRoomEvent = JSON.parse(event.data)
      events.value.unshift(msg)
      events.value = events.value.slice(0, MAX_EVENTS)
      if (msg.type === 'shell_got' || msg.type === 'vuln_found') loadOverview()
    } catch { /* ignore */ }
  }

  ws.onclose = () => { wsConnected.value = false; scheduleWsReconnect() }
  ws.onerror = () => { wsConnected.value = false }
}

function scheduleWsReconnect() {
  if (reconnectTimer !== null) clearTimeout(reconnectTimer)
  reconnectTimer = setTimeout(connectWarRoomWs, reconnectDelay)
  reconnectDelay = Math.min(reconnectDelay * 2, WS_RECONNECT_MAX)
}

// ── Helpers ────────────────────────────────────────────────────────
function formatTokens(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + 'M'
  if (n >= 1_000) return (n / 1_000).toFixed(1) + 'K'
  return String(n)
}

function phaseLabel(phase: string): string {
  const m: Record<string, string> = {
    init: '初始化', recon: '侦察中', exploit: '攻击中',
    critic: '研判中', retry: '重试', lateral: '横向移动',
    complete: '已完成', failed: '失败', running: '运行中',
  }
  return m[phase] ?? phase
}

function nodeLabel(node: string): string {
  const m: Record<string, string> = { planner: 'Planner', executor: 'Executor', critic: 'Critic' }
  return m[node] ?? node
}

function nodeColor(node: string): string {
  const m: Record<string, string> = { planner: '#409EFF', executor: '#67C23A', critic: '#E6A23C' }
  return m[node] ?? '#909399'
}

function eventTypeTag(type: string): '' | 'danger' | 'warning' | 'info' {
  if (type === 'shell_got') return 'danger'
  if (type === 'vuln_found') return 'warning'
  return 'info'
}

function formatTime(ts: string): string {
  return ts ? ts.slice(11, 19) : '--:--:--'
}

// ── Lifecycle ──────────────────────────────────────────────────────
let pollTimer: ReturnType<typeof setInterval> | null = null

onMounted(() => {
  loadOverview()
  connectWarRoomWs()
  pollTimer = setInterval(() => { if (!wsConnected.value) loadOverview() }, 15000)
})

onUnmounted(() => {
  ws?.close(); ws = null
  if (reconnectTimer !== null) clearTimeout(reconnectTimer)
  if (pollTimer !== null) clearInterval(pollTimer)
})
</script>

<template>
  <div class="warroom">
    <!-- ── Header ──────────────────────────────────────────────── -->
    <div class="wr-header">
      <div>
        <h3 class="wr-title">作战室 · 全局指挥大屏</h3>
        <span class="wr-sub">
          <span class="ws-indicator" :class="wsConnected ? 'ws-ok' : 'ws-err'" />
          {{ wsConnected ? 'WS 已连接' : 'WS 断开' }}
        </span>
      </div>
      <span class="wr-badge">{{ runningTasks.length }} 活跃 · {{ overview?.total_completed ?? 0 }} 已完成</span>
    </div>

    <!-- ── Stat cards ──────────────────────────────────────────── -->
    <el-row :gutter="12" class="stat-row">
      <el-col :span="6">
        <div class="stat-card">
          <div class="stat-icon-box" style="background: rgba(64,158,255,0.1);">
            <el-icon :size="22" color="#409EFF"><Promotion /></el-icon>
          </div>
          <div class="stat-body">
            <div class="stat-num" style="color: #409EFF;">{{ overview?.active_task_count ?? 0 }}</div>
            <div class="stat-txt">活跃渗透任务</div>
            <div class="stat-sub">{{ overview?.total_critical_vulns ?? 0 }} 严重漏洞</div>
          </div>
        </div>
      </el-col>
      <el-col :span="6">
        <div class="stat-card">
          <div class="stat-icon-box" style="background: rgba(245,108,108,0.1);">
            <el-icon :size="22" color="#F56C6C"><WarningFilled /></el-icon>
          </div>
          <div class="stat-body">
            <div class="stat-num" style="color: #F56C6C;">{{ (overview?.total_shells_obtained ?? 0) + (overview?.total_hosts_discovered ?? 0) }}</div>
            <div class="stat-txt">已控核心资产</div>
            <div class="stat-sub">{{ overview?.total_shells_obtained ?? 0 }} Shell · {{ overview?.total_hosts_discovered ?? 0 }} 主机</div>
          </div>
        </div>
      </el-col>
      <el-col :span="6">
        <div class="stat-card">
          <div class="stat-icon-box" style="background: rgba(230,162,60,0.1);">
            <el-icon :size="22" color="#E6A23C"><Key /></el-icon>
          </div>
          <div class="stat-body">
            <div class="stat-num" style="color: #E6A23C;">{{ overview?.total_credentials_obtained ?? 0 }}</div>
            <div class="stat-txt">获取有效凭证</div>
            <div class="stat-sub">{{ overview?.total_ports_open ?? 0 }} 开放端口</div>
          </div>
        </div>
      </el-col>
      <el-col :span="6">
        <div class="stat-card">
          <div class="stat-icon-box" style="background: rgba(155,89,182,0.1);">
            <el-icon :size="22" color="#9b59b6"><Cpu /></el-icon>
          </div>
          <div class="stat-body">
            <div class="stat-num" style="color: #9b59b6;">{{ formatTokens(overview?.estimated_tokens_consumed ?? 0) }}</div>
            <div class="stat-txt">AI 累计消耗 Token</div>
            <div class="stat-sub">{{ overview?.total_vulns_found ?? 0 }} 漏洞发现</div>
          </div>
        </div>
      </el-col>
    </el-row>

    <!-- ── Main content ────────────────────────────────────────── -->
    <el-row :gutter="12" style="flex:1; min-height: 0;">
      <!-- Left: Topology -->
      <el-col :span="14" style="height: 100%;">
        <el-card shadow="never" class="wr-card topo-card">
          <template #header>
            <div class="card-hdr">
              <el-icon><Connection /></el-icon>
              <span>全局攻击态势拓扑</span>
              <span class="hdr-extra">{{ topoAssets.length }} 资产</span>
            </div>
          </template>
          <AttackTopology
            ref="topologyRef"
            :assets="(topoAssets as any)"
            :credentials="(topoCredentials as any)"
            :vulns="(topoVulns as any)"
          />
        </el-card>
      </el-col>

      <!-- Right: Task matrix + Event stream -->
      <el-col :span="10" style="height: 100%;">
        <div class="right-col">
          <!-- Task matrix -->
          <el-card shadow="never" class="wr-card task-matrix-card">
            <template #header>
              <div class="card-hdr">
                <el-icon><Monitor /></el-icon>
                <span>多任务并发矩阵</span>
                <span class="hdr-extra">{{ runningTasks.length }} 运行中</span>
              </div>
            </template>
            <div v-if="runningTasks.length === 0" class="empty-box">
              <p>暂无活跃任务</p>
            </div>
            <div v-else class="task-list">
              <div
                v-for="task in runningTasks"
                :key="task.task_id"
                class="task-item"
              >
                <div class="task-top">
                  <code class="task-id">#{{ task.task_id }}</code>
                  <el-tag size="small" :type="task.status === 'running' ? '' : task.status === 'complete' ? 'success' : 'danger'">
                    {{ phaseLabel(task.phase) }}
                  </el-tag>
                </div>
                <div class="task-target">{{ task.target || '(未指定)' }}</div>
                <div class="task-bar-wrap">
                  <div class="task-bar">
                    <div
                      class="task-bar-fill"
                      :style="{ width: Math.min(95, Math.max(5, Math.round((task.iteration / 10) * 100))) + '%', background: task.status === 'running' ? '#409EFF' : task.status === 'complete' ? '#67C23A' : '#F56C6C' }"
                    />
                  </div>
                  <span class="task-bar-pct">迭代 {{ task.iteration }}</span>
                </div>
                <div class="task-foot">
                  <div v-if="task.current_node" class="task-node">
                    <span class="node-dot" :style="{ background: nodeColor(task.current_node) }" />
                    {{ nodeLabel(task.current_node) }}
                  </div>
                  <span v-else class="text-muted" style="font-size:12px;">待命中</span>
                  <span class="task-stats">
                    <span>{{ task.host_count }} 主机</span>
                    <span :class="{ 'text-danger': task.shell_count > 0 }">{{ task.shell_count }} Shell</span>
                    <span :class="{ 'text-warning': task.critical_count > 0 }">{{ task.vuln_count }} 漏洞</span>
                  </span>
                </div>
                <!-- node flow bar -->
                <div class="node-flow">
                  <template v-for="(node, ni) in ['planner', 'executor', 'critic']" :key="node">
                    <div
                      class="flow-dot"
                      :style="{
                        background: task.current_node === node ? nodeColor(node) : '#ebeef5',
                        boxShadow: task.current_node === node ? `0 0 4px ${nodeColor(node)}80` : 'none',
                      }"
                    />
                    <DArrowRight v-if="ni < 2" class="flow-arrow" />
                  </template>
                </div>
              </div>
            </div>
          </el-card>

          <!-- Event stream -->
          <el-card shadow="never" class="wr-card event-card">
            <template #header>
              <div class="card-hdr">
                <el-icon><Clock /></el-icon>
                <span>全局实时战报流</span>
                <span class="hdr-dot" :class="wsConnected ? 'dot-ok' : 'dot-err'" />
                <span class="hdr-extra">{{ events.length }}/{{ MAX_EVENTS }}</span>
              </div>
            </template>
            <div v-if="events.length === 0" class="empty-box">
              <p>等待关键事件 ...</p>
            </div>
            <div v-else class="event-list">
              <div
                v-for="(evt, i) in events"
                :key="i"
                class="event-item"
              >
                <el-tag size="small" :type="eventTypeTag(evt.type)" style="flex-shrink:0;">
                  {{ formatTime(evt.timestamp) }}
                </el-tag>
                <span v-if="evt.task_id" class="event-task">[{{ evt.task_id.slice(0, 6) }}]</span>
                <span class="event-msg">{{ evt.message || '(无消息)' }}</span>
              </div>
            </div>
          </el-card>
        </div>
      </el-col>
    </el-row>
  </div>
</template>

<style scoped>
.warroom {
  display: flex;
  flex-direction: column;
  gap: 12px;
  height: 100%;
}

/* ── Header ─────────────────────────────────────────────────── */
.wr-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.wr-title {
  font-size: 16px;
  font-weight: 600;
  color: #303133;
  margin: 0 0 2px;
}
.wr-sub {
  font-size: 12px;
  color: #909399;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.ws-indicator {
  width: 8px; height: 8px; border-radius: 50%;
}
.ws-ok { background: #67C23A; }
.ws-err { background: #F56C6C; }
.wr-badge {
  font-size: 12px;
  color: #909399;
  background: #fff;
  padding: 4px 12px;
  border: 1px solid #ebeef5;
  border-radius: 4px;
}

/* ── Stat cards ─────────────────────────────────────────────── */
.stat-card {
  display: flex;
  align-items: center;
  gap: 14px;
  background: #fff;
  border: 1px solid #ebeef5;
  border-radius: 6px;
  padding: 16px;
}
.stat-icon-box {
  width: 48px; height: 48px;
  border-radius: 10px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.stat-num {
  font-size: 24px;
  font-weight: 700;
  line-height: 1.1;
  font-family: 'Cascadia Code', 'Fira Code', monospace;
}
.stat-txt {
  font-size: 13px;
  color: #303133;
  margin-top: 2px;
}
.stat-sub {
  font-size: 11px;
  color: #909399;
  margin-top: 1px;
}

/* ── Cards ──────────────────────────────────────────────────── */
.wr-card {
  border: 1px solid #ebeef5;
  display: flex;
  flex-direction: column;
}
.wr-card :deep(.el-card__header) {
  padding: 10px 16px;
  border-bottom: 1px solid #ebeef5;
}
.wr-card :deep(.el-card__body) {
  padding: 12px;
  flex: 1;
  overflow-y: auto;
}
.card-hdr {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 14px;
  font-weight: 600;
  color: #303133;
}
.hdr-extra {
  margin-left: auto;
  font-size: 12px;
  color: #909399;
  font-weight: 400;
}
.hdr-dot {
  width: 7px; height: 7px; border-radius: 50%; margin-left: 4px;
}
.dot-ok { background: #67C23A; }
.dot-err { background: #F56C6C; }

/* ── Layout ─────────────────────────────────────────────────── */
.topo-card { height: 100%; }
.topo-card :deep(.el-card__body) { min-height: 400px; }
.right-col {
  display: flex;
  flex-direction: column;
  gap: 12px;
  height: 100%;
}
.task-matrix-card { flex: 1; min-height: 0; }
.event-card { flex: 1; min-height: 0; }

/* ── Empty ──────────────────────────────────────────────────── */
.empty-box {
  text-align: center;
  padding: 32px 0;
  color: #c0c4cc;
  font-size: 13px;
}

/* ── Task list ──────────────────────────────────────────────── */
.task-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.task-item {
  padding: 10px 12px;
  border: 1px solid #ebeef5;
  border-radius: 6px;
  transition: border-color 0.2s;
}
.task-item:hover { border-color: #409EFF; }
.task-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 4px;
}
.task-id {
  font-size: 12px;
  font-family: monospace;
  color: #409EFF;
}
.task-target {
  font-size: 13px;
  color: #303133;
  margin-bottom: 6px;
}
.task-bar-wrap {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 6px;
}
.task-bar {
  flex: 1;
  height: 6px;
  background: #ebeef5;
  border-radius: 3px;
  overflow: hidden;
}
.task-bar-fill {
  height: 100%;
  border-radius: 3px;
  transition: width 0.7s;
}
.task-bar-pct {
  font-size: 11px;
  color: #909399;
  white-space: nowrap;
}
.task-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.task-node {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 12px;
  color: #606266;
}
.node-dot {
  width: 6px; height: 6px; border-radius: 50%;
}
.task-stats {
  display: flex;
  gap: 10px;
  font-size: 11px;
  color: #909399;
}
.text-danger { color: #F56C6C; }
.text-warning { color: #E6A23C; }
.text-muted { color: #c0c4cc; }

.node-flow {
  display: flex;
  align-items: center;
  gap: 2px;
  margin-top: 8px;
  padding-top: 8px;
  border-top: 1px solid #ebeef5;
}
.flow-dot {
  flex: 1;
  height: 4px;
  border-radius: 2px;
  transition: all 0.5s;
}
.flow-arrow {
  font-size: 8px;
  color: #dcdfe6;
  flex-shrink: 0;
}

/* ── Event list ─────────────────────────────────────────────── */
.event-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.event-item {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  font-size: 12px;
  padding: 6px 0;
  border-bottom: 1px solid #f5f5f5;
}
.event-item:last-child { border-bottom: none; }
.event-task {
  font-size: 11px;
  font-family: monospace;
  color: #909399;
  flex-shrink: 0;
}
.event-msg {
  color: #606266;
  line-height: 1.5;
  word-break: break-all;
}
</style>

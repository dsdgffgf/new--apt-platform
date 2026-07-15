<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import { useRoute } from 'vue-router'
import { Connection } from '@element-plus/icons-vue'

const route = useRoute()
const taskId = computed(() => route.params.taskId as string)

// ── Logs ─────────────────────────────────────────────────────────
interface LogLine {
  ts: string
  text: string
  level: 'info' | 'success' | 'error' | 'warn'
}

const logs = ref<LogLine[]>([])
const logContainer = ref<HTMLDivElement>()
const wsConnected = ref(false)

function appendLog(text: string, level: LogLine['level'] = 'info') {
  const now = new Date()
  const ts = now.toTimeString().slice(0, 8)
  logs.value.push({ ts, text, level })
  if (logs.value.length > 500) logs.value = logs.value.slice(-300)
  nextTick(() => {
    if (logContainer.value) {
      logContainer.value.scrollTop = logContainer.value.scrollHeight
    }
  })
}

// ── Task info ────────────────────────────────────────────────────
const taskInfo = ref({
  target: '',
  status: 'running',
  phase: 'init',
  elapsed: 0,
})
const elapsedTimer = ref<ReturnType<typeof setInterval>>()

// ── Agent nodes ──────────────────────────────────────────────────
type NodeName = 'planner' | 'executor' | 'critic'
const nodeSteps = ref<Record<NodeName, number>>({ planner: 0, executor: 0, critic: 0 })
const activeNode = ref<NodeName | null>(null)

const nodeList: { key: NodeName; label: string; desc: string }[] = [
  { key: 'planner',  label: 'Planner',  desc: '侦察与攻击链规划' },
  { key: 'executor', label: 'Executor', desc: '工具调度与依赖解析' },
  { key: 'critic',   label: 'Critic',   desc: '输出研判与路由决策' },
]

// ── WebSocket ────────────────────────────────────────────────────
let ws: WebSocket | null = null
let reconnectDelay = 1000
const WS_RECONNECT_MAX = 30000

function connect() {
  const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:'
  const token = localStorage.getItem('pentest_token') || ''
  ws = new WebSocket(`${protocol}//${location.host}/ws/logs/${taskId.value}?token=${encodeURIComponent(token)}`)

  ws.onopen = () => {
    wsConnected.value = true
    reconnectDelay = 1000
    appendLog('WebSocket 已连接', 'success')
  }

  ws.onmessage = (event) => {
    try {
      const msg = JSON.parse(event.data)
      const text = msg.message ?? ''
      const nodeName = msg.node_name ?? ''
      let level: LogLine['level'] = 'info'

      switch (msg.type) {
        case 'ai_think':
          level = 'info'
          if (nodeName?.includes('planner')) { activeNode.value = 'planner'; nodeSteps.value.planner++ }
          else if (nodeName?.includes('critic')) { activeNode.value = 'critic'; nodeSteps.value.critic++ }
          break
        case 'tool_exec':
          level = 'info'
          activeNode.value = 'executor'
          nodeSteps.value.executor++
          break
        case 'vuln_found': level = 'warn'; break
        case 'shell_got':  level = 'success'; break
        default:           level = 'info'
      }

      appendLog(text, level)

      if (msg.data) {
        if (msg.data?.target_info?.ip) taskInfo.value.target = msg.data.target_info.ip
        if (msg.data?.phase) taskInfo.value.phase = msg.data.phase
      }
    } catch {
      appendLog(event.data, 'info')
    }
  }

  ws.onclose = () => {
    wsConnected.value = false
    appendLog(`WebSocket 断开, ${Math.round(reconnectDelay / 1000)}秒后重连`, 'error')
    setTimeout(connect, reconnectDelay)
    reconnectDelay = Math.min(reconnectDelay * 2, WS_RECONNECT_MAX)
  }
}

// ── Lifecycle ────────────────────────────────────────────────────
onMounted(() => {
  taskInfo.value.target = (taskId.value ?? '')
  connect()
  elapsedTimer.value = setInterval(() => { taskInfo.value.elapsed++ }, 1000)
})

onUnmounted(() => {
  ws?.close()
  ws = null
  if (elapsedTimer.value) clearInterval(elapsedTimer.value)
})

const phaseLabel: Record<string, string> = {
  init: '初始化', recon: '侦察', exploit: '攻击',
  critic: '研判', complete: '完成', failed: '失败',
}

function elapsedStr() {
  const s = taskInfo.value.elapsed
  return `${Math.floor(s / 60).toString().padStart(2, '0')}:${(s % 60).toString().padStart(2, '0')}`
}
</script>

<template>
  <el-row :gutter="16" style="height: 100%;">
    <!-- ═══════════ 左: 执行日志 ═══════════ -->
    <el-col :span="16" style="height: 100%;">
      <el-card shadow="never" class="log-card" header="执行日志">
        <template #header>
          <div class="card-header">
            <span>执行日志</span>
            <span class="ws-dot" :class="wsConnected ? 'ws-on' : 'ws-off'">
              <el-icon :size="12"><Connection /></el-icon>
              {{ wsConnected ? '已连接' : '断开' }}
            </span>
          </div>
        </template>
        <div ref="logContainer" class="log-body">
          <div v-if="logs.length === 0" class="log-empty">等待日志 …</div>
          <div
            v-for="(line, i) in logs"
            :key="i"
            class="log-line"
            :class="'log-' + line.level"
          >
            <span class="log-ts">{{ line.ts }}</span>
            <span>{{ line.text }}</span>
          </div>
        </div>
      </el-card>
    </el-col>

    <!-- ═══════════ 右: 状态面板 ═══════════ -->
    <el-col :span="8" style="height: 100%;">
      <div class="right-panels">
        <!-- 任务信息 -->
        <el-card shadow="never" header="任务信息" class="info-card">
          <el-descriptions :column="1" size="small" border>
            <el-descriptions-item label="任务 ID">{{ taskId }}</el-descriptions-item>
            <el-descriptions-item label="目标">{{ taskInfo.target || '-' }}</el-descriptions-item>
            <el-descriptions-item label="状态">
              <el-tag size="small" :type="taskInfo.status === 'running' ? '' : taskInfo.phase === 'failed' ? 'danger' : 'success'">
                {{ taskInfo.status }}
              </el-tag>
            </el-descriptions-item>
            <el-descriptions-item label="当前阶段">{{ phaseLabel[taskInfo.phase] ?? taskInfo.phase }}</el-descriptions-item>
            <el-descriptions-item label="已耗时">{{ elapsedStr() }}</el-descriptions-item>
          </el-descriptions>
        </el-card>

        <!-- Agent 状态 -->
        <el-card shadow="never" header="Agent 状态" class="info-card">
          <div class="agent-nodes">
            <div
              v-for="node in nodeList"
              :key="node.key"
              class="agent-node"
              :class="{ 'agent-node--active': activeNode === node.key }"
            >
              <div class="agent-node-left">
                <span class="agent-dot" :class="activeNode === node.key ? 'agent-dot--active' : ''" />
                <div>
                  <div class="agent-node-label">{{ node.label }}</div>
                  <div class="agent-node-desc">{{ node.desc }}</div>
                </div>
              </div>
              <span class="agent-node-count">{{ nodeSteps[node.key] }}</span>
            </div>
          </div>
        </el-card>
      </div>
    </el-col>
  </el-row>
</template>

<style scoped>
/* ── 日志卡片 ─────────────────────────────────────────────── */
.log-card {
  height: 100%;
  display: flex;
  flex-direction: column;
  border: 1px solid #ebeef5;
}
.log-card :deep(.el-card__body) {
  flex: 1;
  padding: 0;
  overflow: hidden;
}

.card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.ws-dot { font-size: 12px; display: inline-flex; align-items: center; gap: 4px; }
.ws-on  { color: #67C23A; }
.ws-off { color: #F56C6C; }

.log-body {
  height: 100%;
  overflow-y: auto;
  background: #fafafa;
  padding: 12px 16px;
  font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace;
  font-size: 13px;
  line-height: 1.7;
}

.log-empty {
  color: #c0c4cc;
  text-align: center;
  padding-top: 40px;
}

.log-line {
  white-space: pre-wrap;
  word-break: break-all;
}

.log-ts {
  color: #909399;
  margin-right: 8px;
  user-select: none;
}

.log-info    { color: #303133; }
.log-success { color: #67C23A; }
.log-error   { color: #F56C6C; }
.log-warn    { color: #E6A23C; }

/* ── 右侧面板 ─────────────────────────────────────────────── */
.right-panels {
  height: 100%;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.info-card {
  border: 1px solid #ebeef5;
}
.info-card :deep(.el-card__body) {
  padding: 16px;
}

/* ── Agent 节点 ────────────────────────────────────────────── */
.agent-nodes {
  display: flex;
  flex-direction: column;
  gap: 0;
}

.agent-node {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 12px;
  border-radius: 6px;
  border: 1px solid transparent;
  transition: all 0.2s;
}

.agent-node--active {
  border-color: #409EFF;
  background: rgba(64, 158, 255, 0.04);
}

.agent-node-left {
  display: flex;
  align-items: center;
  gap: 10px;
}

.agent-dot {
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: #dcdfe6;
  flex-shrink: 0;
}

.agent-dot--active {
  background: #409EFF;
  box-shadow: 0 0 6px rgba(64, 158, 255, 0.4);
}

.agent-node-label {
  font-size: 14px;
  font-weight: 600;
  color: #303133;
}

.agent-node-desc {
  font-size: 12px;
  color: #909399;
  margin-top: 2px;
}

.agent-node-count {
  font-size: 16px;
  font-weight: 700;
  color: #409EFF;
  font-family: monospace;
}
</style>

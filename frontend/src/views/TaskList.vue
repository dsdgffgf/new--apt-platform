<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { Search, RefreshRight, Plus, Download, View, Delete, Document } from '@element-plus/icons-vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import type { FormInstance } from 'element-plus'
import { listTasks, cancelTask } from '@/api/task'
import type { TaskSummary } from '@/api/task'

const router = useRouter()

// ── Search form ──────────────────────────────────────────────────
const searchForm = reactive({ keyword: '', status: '', dateRange: [] as string[] })
const formRef = ref<FormInstance>()

const statusOptions = [
  { label: '全部', value: '' },
  { label: '运行中', value: 'running' },
  { label: '已完成', value: 'completed' },
  { label: '失败', value: 'failed' },
  { label: '已取消', value: 'cancelled' },
]

const modeLabels: Record<string, string> = {
  full_pentest: '全面渗透',
  web_scan: 'Web扫描',
  cred_audit: '弱口令审计',
  phishing: '钓鱼演练',
  cve_verify: 'CVE验证',
}

// ── Table ────────────────────────────────────────────────────────
const tableData = ref<TaskSummary[]>([])
const loading = ref(false)

// ── Pagination ───────────────────────────────────────────────────
const pagination = reactive({
  currentPage: 1,
  pageSize: 10,
  total: 0,
})

const statusMap: Record<string, { label: string; type: '' | 'success' | 'danger' | 'warning' | 'info' }> = {
  running:   { label: '运行中', type: '' },
  success:   { label: '成功',   type: 'success' },
  completed: { label: '已完成', type: 'success' },
  failed:    { label: '失败',   type: 'danger' },
  cancelled: { label: '已取消', type: 'info' },
}

function statusStyle(status: string) {
  return statusMap[status] ?? { label: status, type: 'info' as const }
}

// ── Data loading ─────────────────────────────────────────────────
async function fetchTasks() {
  loading.value = true
  try {
    const tasks = await listTasks()
    let filtered = [...tasks]
    if (searchForm.keyword) {
      const kw = searchForm.keyword.toLowerCase()
      filtered = filtered.filter(t =>
        t.task_id.includes(kw) || t.target.toLowerCase().includes(kw)
      )
    }
    if (searchForm.status) {
      filtered = filtered.filter(t => t.status === searchForm.status)
    }
    if (searchForm.dateRange && searchForm.dateRange.length === 2) {
      const [start, end] = searchForm.dateRange.map(d => new Date(d).getTime())
      filtered = filtered.filter(t => {
        const ct = new Date(t.created_at).getTime()
        return ct >= start && ct <= end + 86400000
      })
    }
    pagination.total = filtered.length
    // Client-side pagination
    const start = (pagination.currentPage - 1) * pagination.pageSize
    tableData.value = filtered.slice(start, start + pagination.pageSize)
  } catch {
    ElMessage.error('获取任务列表失败')
    tableData.value = []
  } finally {
    loading.value = false
  }
}

function onSearch() {
  pagination.currentPage = 1
  fetchTasks()
}

function onReset() {
  searchForm.keyword = ''
  searchForm.status = ''
  searchForm.dateRange = []
  pagination.currentPage = 1
  fetchTasks()
}

// ── Progress ─────────────────────────────────────────────────────
function taskProgress(task: TaskSummary): number {
  if (task.status === 'completed' || task.status === 'success') return 100
  if (task.status === 'failed' || task.status === 'cancelled') return task.iteration ? Math.min(95, Math.round((task.iteration / 25) * 100)) : 0
  return Math.min(95, Math.max(5, Math.round(((task.iteration || 0) / 25) * 100)))
}

const MAX_ITERATIONS = 25

// ── Actions ──────────────────────────────────────────────────────
function viewReport(taskId: string) {
  router.push(`/report/${taskId}`)
}

async function removeTask(taskId: string) {
  try {
    await ElMessageBox.confirm('确认删除该任务？', '提示', { type: 'warning' })
  } catch { return }
  try {
    const res = await cancelTask(taskId)
    ElMessage.success(res.status === 'deleted' ? '任务已删除' : '任务已取消')
    fetchTasks()
  } catch {
    ElMessage.error('操作失败')
  }
}

function exportCSV() {
  if (tableData.value.length === 0) {
    ElMessage.warning('无数据可导出')
    return
  }
  const header = '任务ID,目标,状态,阶段,模式,迭代,错误数,创建时间'
  const rows = tableData.value.map(t =>
    `${t.task_id},"${t.target || ''}",${t.status},${t.phase},${modeLabels[t.task_mode] || t.task_mode},${t.iteration},${t.error_count},"${t.created_at}"`
  )
  const csv = '﻿' + [header, ...rows].join('\n')
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url; a.download = `tasks_${new Date().toISOString().slice(0, 10)}.csv`
  a.click(); URL.revokeObjectURL(url)
  ElMessage.success('已导出 CSV')
}

function handleSizeChange() {
  pagination.currentPage = 1
  fetchTasks()
}

function formatDate(ts: string): string {
  if (!ts) return '-'
  return new Date(ts).toLocaleString()
}

onMounted(() => fetchTasks())
</script>

<template>
  <div class="task-list">
    <!-- ═══════════ 搜索区 ═══════════ -->
    <el-card shadow="never" class="search-card">
      <el-form ref="formRef" :model="searchForm" inline>
        <el-form-item label="关键词">
          <el-input v-model="searchForm.keyword" placeholder="任务ID或目标IP" clearable style="width: 220px;" @keyup.enter="onSearch" />
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="searchForm.status" placeholder="全部" clearable style="width: 140px;">
            <el-option v-for="o in statusOptions" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="时间">
          <el-date-picker
            v-model="searchForm.dateRange"
            type="daterange"
            range-separator="至"
            start-placeholder="开始日期"
            end-placeholder="结束日期"
            style="width: 260px;"
          />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :icon="Search" @click="onSearch">搜索</el-button>
          <el-button :icon="RefreshRight" @click="onReset">重置</el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <!-- ═══════════ 操作按钮 ═══════════ -->
    <div class="toolbar">
      <div class="toolbar-left">
        <el-button type="primary" :icon="Plus" @click="router.push('/tasks/create')">新增任务</el-button>
        <el-button :icon="Download" @click="exportCSV">导出 CSV</el-button>
      </div>
      <div class="toolbar-right">
        <span class="toolbar-total">共 {{ pagination.total }} 条</span>
      </div>
    </div>

    <!-- ═══════════ 数据表格 ═══════════ -->
    <el-card shadow="never" class="table-card">
      <el-table :data="tableData" v-loading="loading" stripe style="width: 100%;">
        <el-table-column prop="task_id" label="任务ID" width="130">
          <template #default="{ row }">
            <code class="mono">{{ row.task_id }}</code>
          </template>
        </el-table-column>
        <el-table-column prop="target" label="目标" min-width="140" show-overflow-tooltip />
        <el-table-column label="模式" width="110">
          <template #default="{ row }">
            <el-tag size="small" type="info">{{ modeLabels[row.task_mode] || row.task_mode || '全面渗透' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="90">
          <template #default="{ row }">
            <el-tag :type="statusStyle(row.status).type" size="small">
              {{ statusStyle(row.status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="phase" label="阶段" width="80">
          <template #default="{ row }">
            <span class="phase-text">{{ row.phase }}</span>
          </template>
        </el-table-column>
        <el-table-column label="进度" width="140">
          <template #default="{ row }">
            <div class="progress-cell">
              <el-progress
                :percentage="taskProgress(row)"
                :stroke-width="6"
                :show-text="false"
                :status="row.status === 'failed' ? 'exception' : row.status === 'completed' || row.status === 'success' ? 'success' : undefined"
              />
              <span class="progress-text">{{ row.iteration }}/{{ MAX_ITERATIONS }} 迭代</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="创建时间" width="170">
          <template #default="{ row }">
            {{ formatDate(row.created_at) }}
          </template>
        </el-table-column>
        <el-table-column label="操作" width="180" fixed="right">
          <template #default="{ row }">
            <el-button text type="primary" size="small" :icon="Document" @click="viewReport(row.task_id)">报告</el-button>
            <el-button text type="primary" size="small" :icon="View" @click="router.push(`/monitor/${row.task_id}`)">监控</el-button>
            <el-button text type="danger" size="small" :icon="Delete" @click="removeTask(row.task_id)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>

      <div class="pagination-wrap">
        <el-pagination
          v-model:current-page="pagination.currentPage"
          v-model:page-size="pagination.pageSize"
          :total="pagination.total"
          :page-sizes="[10, 20, 50]"
          layout="total, sizes, prev, pager, next, jumper"
          background
          @size-change="handleSizeChange"
          @current-change="fetchTasks"
        />
      </div>
    </el-card>
  </div>
</template>

<style scoped>
.task-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.search-card :deep(.el-card__body) {
  padding: 16px 20px 0;
}

.toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.toolbar-total {
  font-size: 12px;
  color: #909399;
}

.table-card :deep(.el-card__body) {
  padding: 0;
}

.table-card :deep(.el-table) {
  border-radius: 4px;
}

.table-card :deep(.el-table th) {
  background: #fafafa;
  color: #606266;
  font-weight: 600;
}

.mono {
  font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace;
  font-size: 12px;
  color: #409EFF;
}

.phase-text {
  font-size: 12px;
  color: #606266;
}

.progress-cell {
  display: flex;
  align-items: center;
  gap: 8px;
}

.progress-cell :deep(.el-progress) {
  flex: 1;
}

.progress-text {
  font-size: 11px;
  color: #909399;
  white-space: nowrap;
  min-width: 58px;
  text-align: right;
}

.pagination-wrap {
  display: flex;
  justify-content: flex-end;
  padding: 16px 20px;
}
</style>

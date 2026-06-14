<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { Search, RefreshRight, Plus, Download, View, Delete } from '@element-plus/icons-vue'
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
    // Client-side filter (backend list endpoint has no filter params)
    let filtered = [...tasks]
    if (searchForm.keyword) {
      const kw = searchForm.keyword.toLowerCase()
      filtered = filtered.filter(t => t.task_id.includes(kw))
    }
    if (searchForm.status) {
      filtered = filtered.filter(t => t.status === searchForm.status)
    }
    pagination.total = filtered.length
    tableData.value = filtered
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

// ── Actions ──────────────────────────────────────────────────────
function viewReport(taskId: string) {
  router.push(`/report/${taskId}`)
}

async function removeTask(taskId: string) {
  try {
    await ElMessageBox.confirm('确认删除该任务？', '提示', { type: 'warning' })
  } catch { return }
  try {
    await cancelTask(taskId)
    ElMessage.success('任务已删除')
    fetchTasks()
  } catch {
    ElMessage.error('删除失败')
  }
}

function handleSizeChange() {
  pagination.currentPage = 1
}

onMounted(() => fetchTasks())
</script>

<template>
  <div class="task-list">
    <!-- ═══════════ 搜索区 ═══════════ -->
    <el-card shadow="never" class="search-card">
      <el-form ref="formRef" :model="searchForm" inline>
        <el-form-item label="关键词">
          <el-input v-model="searchForm.keyword" placeholder="任务ID或IP" clearable style="width: 220px;" @keyup.enter="onSearch" />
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
        <el-button :icon="Download">导出</el-button>
      </div>
    </div>

    <!-- ═══════════ 数据表格 ═══════════ -->
    <el-card shadow="never" class="table-card">
      <el-table :data="tableData" v-loading="loading" stripe style="width: 100%;">
        <el-table-column prop="task_id" label="任务ID" width="140" />
        <el-table-column prop="target" label="目标IP" min-width="160" />
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag :type="statusStyle(row.status).type" size="small">
              {{ statusStyle(row.status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="phase" label="阶段" width="90" />
        <el-table-column label="操作" width="160" fixed="right">
          <template #default="{ row }">
            <el-button text type="primary" size="small" :icon="View" @click="viewReport(row.task_id)">查看</el-button>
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

.pagination-wrap {
  display: flex;
  justify-content: flex-end;
  padding: 16px 20px;
}
</style>

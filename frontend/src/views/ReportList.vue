<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { Document, View } from '@element-plus/icons-vue'
import { listTasks } from '@/api/task'
import type { TaskSummary } from '@/api/task'

const router = useRouter()
const tasks = ref<TaskSummary[]>([])
const loading = ref(false)

onMounted(async () => {
  loading.value = true
  try {
    tasks.value = await listTasks()
  } catch {
    tasks.value = []
  } finally {
    loading.value = false
  }
})

function openReport(taskId: string) {
  router.push(`/report/${taskId}`)
}

function statusTag(status: string) {
  const m: Record<string, { type: string; label: string }> = {
    completed: { type: 'success', label: '已完成' },
    success:   { type: 'success', label: '成功' },
    running:   { type: '',       label: '运行中' },
    failed:    { type: 'danger', label: '失败' },
    cancelled: { type: 'info',   label: '已取消' },
  }
  return m[status] ?? { type: 'info', label: status }
}

function formatDate(ts: string): string {
  if (!ts) return '-'
  return new Date(ts).toLocaleString()
}
</script>

<template>
  <div class="report-list">
    <!-- ── Header ──────────────────────────────────────────────── -->
    <div class="rl-header">
      <div>
        <h3 class="rl-title">报告导出</h3>
        <span class="rl-sub">选择已完成的任务生成渗透测试报告</span>
      </div>
      <span class="rl-badge">{{ tasks.length }} 个任务</span>
    </div>

    <!-- ── Empty ──────────────────────────────────────────────── -->
    <div v-if="!loading && tasks.length === 0" class="empty">
      <el-icon :size="40" color="#c0c4cc"><Document /></el-icon>
      <p>暂无任务记录</p>
      <span>创建并执行渗透任务后在此导出报告</span>
    </div>

    <!-- ── Table ──────────────────────────────────────────────── -->
    <el-card v-else shadow="never" class="rl-table-card">
      <el-table :data="tasks" stripe v-loading="loading" @row-click="openReport" row-style="cursor: pointer;">
        <el-table-column prop="task_id" label="任务 ID" width="180">
          <template #default="{ row }">
            <code class="mono">{{ row.task_id }}</code>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag :type="statusTag(row.status).type as any" size="small">
              {{ statusTag(row.status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="phase" label="阶段" width="90" />
        <el-table-column label="创建时间" min-width="180">
          <template #default="{ row }">
            {{ formatDate(row.created_at) }}
          </template>
        </el-table-column>
        <el-table-column label="更新时间" min-width="180">
          <template #default="{ row }">
            {{ formatDate(row.updated_at) }}
          </template>
        </el-table-column>
        <el-table-column label="操作" width="80" fixed="right">
          <template #default="{ row }">
            <el-button text type="primary" size="small" :icon="View" @click.stop="openReport(row.task_id)">查看</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>
  </div>
</template>

<style scoped>
.report-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

/* ── Header ─────────────────────────────────────────────────── */
.rl-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.rl-title {
  font-size: 16px;
  font-weight: 600;
  color: #303133;
  margin: 0 0 2px;
}
.rl-sub {
  font-size: 12px;
  color: #909399;
}
.rl-badge {
  font-size: 12px;
  color: #909399;
  background: #fff;
  padding: 4px 12px;
  border: 1px solid #ebeef5;
  border-radius: 4px;
}

/* ── Empty ──────────────────────────────────────────────────── */
.empty {
  text-align: center;
  padding: 80px 0;
  color: #c0c4cc;
}
.empty p { font-size: 14px; margin: 12px 0 4px; }
.empty span { font-size: 12px; color: #dcdfe6; }

/* ── Table card ─────────────────────────────────────────────── */
.rl-table-card {
  border: 1px solid #ebeef5;
}
.rl-table-card :deep(.el-card__body) {
  padding: 0;
}
.mono {
  font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace;
  font-size: 12px;
  color: #409EFF;
}
</style>

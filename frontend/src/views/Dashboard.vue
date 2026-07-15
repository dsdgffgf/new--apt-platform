<script setup lang="ts">
import { ref, onMounted, nextTick } from 'vue'
import * as echarts from 'echarts/core'
import { BarChart, PieChart } from 'echarts/charts'
import { TitleComponent, TooltipComponent, LegendComponent, GridComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { Promotion, List, WarningFilled, Key } from '@element-plus/icons-vue'
import { fetchWarRoomOverview } from '@/api/warroom'
import type { WarRoomOverview } from '@/api/warroom'

echarts.use([BarChart, PieChart, TitleComponent, TooltipComponent, LegendComponent, GridComponent, CanvasRenderer])

const overview = ref<WarRoomOverview | null>(null)
const taskCount = ref(0)
const assetCount = ref(0)
const vulnCount = ref(0)
const credCount = ref(0)
const dataError = ref(false)

const barChartRef = ref<HTMLDivElement>()
const pieChartRef = ref<HTMLDivElement>()
let barChart: echarts.ECharts | null = null
let pieChart: echarts.ECharts | null = null

onMounted(async () => {
  try {
    overview.value = await fetchWarRoomOverview()
    const o = overview.value!
    taskCount.value = o.active_task_count + o.total_completed
    assetCount.value = o.total_hosts_discovered
    vulnCount.value  = o.total_vulns_found
    credCount.value  = o.total_credentials_obtained
    dataError.value = false
  } catch {
    dataError.value = true
    taskCount.value = 0
    assetCount.value = 0
    vulnCount.value  = 0
    credCount.value  = 0
  }
  await nextTick()
  initCharts()
})

function initCharts() {
  initBarChart()
  initPieChart()
}

function initBarChart() {
  if (!barChartRef.value) return
  barChart = echarts.init(barChartRef.value)

  const o = overview.value
  const running = o?.active_task_count ?? 0
  const completed = o?.total_completed ?? 0
  const totalFromOverview = running + completed
  const actualTotal = taskCount.value
  const failed = Math.max(0, actualTotal - totalFromOverview)

  barChart.setOption({
    tooltip: { trigger: 'axis' },
    grid: { left: '3%', right: '4%', bottom: '3%', containLabel: true },
    xAxis: {
      type: 'category',
      data: ['运行中', '已完成', '失败/取消'],
      axisLine: { lineStyle: { color: '#dcdfe6' } },
      axisLabel: { color: '#909399' },
    },
    yAxis: {
      type: 'value',
      splitLine: { lineStyle: { color: '#ebeef5' } },
      axisLabel: { color: '#909399' },
      minInterval: 1,
    },
    series: [{
      name: '任务数', type: 'bar',
      data: [
        { value: running, itemStyle: { color: '#409EFF' } },
        { value: completed, itemStyle: { color: '#67C23A' } },
        { value: failed, itemStyle: { color: '#F56C6C' } },
      ],
      barWidth: '40%',
    }],
  })
}

function initPieChart() {
  if (!pieChartRef.value) return
  pieChart = echarts.init(pieChartRef.value)

  const o = overview.value
  const critical = o?.total_critical_vulns ?? 0
  const total = o?.total_vulns_found ?? 0
  const nonCritical = Math.max(0, total - critical)

  pieChart.setOption({
    tooltip: { trigger: 'item' },
    legend: { bottom: 0, textStyle: { color: '#606266' } },
    series: [{
      name: '漏洞分布', type: 'pie', radius: ['45%', '72%'], center: ['50%', '48%'],
      label: { show: false },
      emphasis: { label: { show: true, fontWeight: 'bold' } },
      data: [
        { value: critical, name: '严重', itemStyle: { color: '#F56C6C' } },
        { value: nonCritical, name: '其他', itemStyle: { color: '#E6A23C' } },
      ],
    }],
  })
}
</script>

<template>
  <div class="dashboard">
    <!-- Data error banner -->
    <el-alert
      v-if="dataError"
      title="无法连接到后端服务"
      type="warning"
      :closable="false"
      show-icon
      style="margin-bottom: 12px;"
    >
      <template #default>
        作战室数据 API 不可用，仪表盘统计数据可能不准确。请检查后端服务是否正常运行。
      </template>
    </el-alert>

    <!-- Stat cards -->
    <el-row :gutter="16" class="stat-row">
      <el-col :span="6">
        <el-card shadow="never" class="stat-card">
          <div class="stat-card-inner">
            <div class="stat-icon" style="background: rgba(64,158,255,0.1);">
              <el-icon :size="24" color="#409EFF"><Promotion /></el-icon>
            </div>
            <div class="stat-body">
              <div class="stat-value">{{ taskCount }}</div>
              <div class="stat-label">任务总数</div>
            </div>
          </div>
        </el-card>
      </el-col>
      <el-col :span="6">
        <el-card shadow="never" class="stat-card">
          <div class="stat-card-inner">
            <div class="stat-icon" style="background: rgba(103,194,58,0.1);">
              <el-icon :size="24" color="#67C23A"><List /></el-icon>
            </div>
            <div class="stat-body">
              <div class="stat-value">{{ assetCount }}</div>
              <div class="stat-label">发现资产</div>
            </div>
          </div>
        </el-card>
      </el-col>
      <el-col :span="6">
        <el-card shadow="never" class="stat-card">
          <div class="stat-card-inner">
            <div class="stat-icon" style="background: rgba(245,108,108,0.1);">
              <el-icon :size="24" color="#F56C6C"><WarningFilled /></el-icon>
            </div>
            <div class="stat-body">
              <div class="stat-value">{{ vulnCount }}</div>
              <div class="stat-label">漏洞总数</div>
            </div>
          </div>
        </el-card>
      </el-col>
      <el-col :span="6">
        <el-card shadow="never" class="stat-card">
          <div class="stat-card-inner">
            <div class="stat-icon" style="background: rgba(230,162,60,0.1);">
              <el-icon :size="24" color="#E6A23C"><Key /></el-icon>
            </div>
            <div class="stat-body">
              <div class="stat-value">{{ credCount }}</div>
              <div class="stat-label">凭证数量</div>
            </div>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <!-- Charts -->
    <el-row :gutter="16" style="margin-top: 16px;">
      <el-col :span="12">
        <el-card shadow="never" header="任务状态分布">
          <div ref="barChartRef" style="height: 320px;" />
        </el-card>
      </el-col>
      <el-col :span="12">
        <el-card shadow="never" header="漏洞严重度分布">
          <div ref="pieChartRef" style="height: 320px;" />
        </el-card>
      </el-col>
    </el-row>
  </div>
</template>

<style scoped>
.dashboard {
  padding: 0;
}

.stat-row {
  margin-bottom: 0;
}

.stat-card {
  border: 1px solid #ebeef5;
  border-radius: 6px;
}
.stat-card :deep(.el-card__body) {
  padding: 18px 20px;
}

.stat-card-inner {
  display: flex;
  align-items: center;
  gap: 16px;
}

.stat-icon {
  width: 52px;
  height: 52px;
  border-radius: 12px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.stat-value {
  font-size: 26px;
  font-weight: 700;
  color: #303133;
  line-height: 1.2;
}

.stat-label {
  font-size: 13px;
  color: #909399;
  margin-top: 2px;
}
</style>

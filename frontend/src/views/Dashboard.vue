<script setup lang="ts">
import { ref, onMounted } from 'vue'
import * as echarts from 'echarts/core'
import { LineChart, PieChart } from 'echarts/charts'
import { TitleComponent, TooltipComponent, LegendComponent, GridComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { Promotion, List, WarningFilled, Key } from '@element-plus/icons-vue'
import { listTasks } from '@/api/task'

echarts.use([LineChart, PieChart, TitleComponent, TooltipComponent, LegendComponent, GridComponent, CanvasRenderer])

// ── Stat counters ─────────────────────────────────────────────────
const taskCount = ref(0)
const assetCount = ref(0)
const vulnCount = ref(0)
const credCount = ref(0)

// ── ECharts instances ─────────────────────────────────────────────
const trendChartRef = ref<HTMLDivElement>()
const pieChartRef  = ref<HTMLDivElement>()

onMounted(async () => {
  try {
    const tasks = await listTasks()
    taskCount.value = tasks.length
  } catch { /* ignore */ }

  initTrendChart()
  initPieChart()
})

function initTrendChart() {
  if (!trendChartRef.value) return
  const chart = echarts.init(trendChartRef.value)
  chart.setOption({
    tooltip: { trigger: 'axis' },
    grid: { left: '3%', right: '4%', bottom: '3%', containLabel: true },
    xAxis: { type: 'category', data: ['06-05','06-06','06-07','06-08','06-09','06-10','06-11'], axisLine: { lineStyle: { color: '#dcdfe6' } }, axisLabel: { color: '#909399' } },
    yAxis: { type: 'value', splitLine: { lineStyle: { color: '#ebeef5' } }, axisLabel: { color: '#909399' } },
    series: [{
      name: '任务数', type: 'line', smooth: true,
      data: [2, 5, 3, 8, 4, 6, 7],
      itemStyle: { color: '#409EFF' },
      lineStyle: { width: 2 },
      areaStyle: { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
        { offset: 0, color: 'rgba(64,158,255,0.25)' },
        { offset: 1, color: 'rgba(64,158,255,0.02)' },
      ])},
    }],
  })
}

function initPieChart() {
  if (!pieChartRef.value) return
  const chart = echarts.init(pieChartRef.value)
  chart.setOption({
    tooltip: { trigger: 'item' },
    legend: { bottom: 0, textStyle: { color: '#606266' } },
    series: [{
      name: '漏洞分布', type: 'pie', radius: ['45%', '72%'], center: ['50%', '48%'],
      label: { show: false },
      emphasis: { label: { show: true, fontWeight: 'bold' } },
      data: [
        { value: 3, name: '严重', itemStyle: { color: '#F56C6C' } },
        { value: 8, name: '高危', itemStyle: { color: '#E6A23C' } },
        { value: 15, name: '中危', itemStyle: { color: '#409EFF' } },
        { value: 22, name: '低危', itemStyle: { color: '#909399' } },
      ],
    }],
  })
}
</script>

<template>
  <div class="dashboard">
    <!-- ═══════════ 统计卡片 ═══════════ -->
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

    <!-- ═══════════ 图表区 ═══════════ -->
    <el-row :gutter="16" style="margin-top: 16px;">
      <el-col :span="12">
        <el-card shadow="never" header="近7天任务趋势">
          <div ref="trendChartRef" style="height: 320px;" />
        </el-card>
      </el-col>
      <el-col :span="12">
        <el-card shadow="never" header="漏洞危害等级分布">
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

<script setup lang="ts">
import { ref, computed, onMounted, nextTick } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Download, Finished, Clock, TrendCharts } from '@element-plus/icons-vue'
import * as echarts from 'echarts/core'
import { RadarChart, BarChart } from 'echarts/charts'
import { TitleComponent, TooltipComponent, LegendComponent, GridComponent, RadarComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { getReport, downloadPDF } from '@/api/task'
import type { TaskReport } from '@/api/task'

echarts.use([RadarChart, BarChart, TitleComponent, TooltipComponent, LegendComponent, GridComponent, RadarComponent, CanvasRenderer])

const route = useRoute()
const taskId = computed(() => route.params.taskId as string || '')

// ── State ──────────────────────────────────────────────────────────
const loading = ref(false)
const exporting = ref(false)
const report = ref<TaskReport | null>(null)
const complianceFramework = ref('')

// ── Computed ───────────────────────────────────────────────────────
const assets = computed(() => report.value?.assets || [])
const credentials = computed(() => report.value?.credentials || [])
const vulns = computed(() => report.value?.vulnerabilities || [])

const hostCount = computed(() => assets.value.length)
const openPorts = computed(() => assets.value.reduce((s, h) => s + (h.ports?.length || 0), 0))
const credSuccess = computed(() => credentials.value.filter(c => c.success).length)
const vulnCount = computed(() => vulns.value.length)
const criticalCount = computed(() => vulns.value.filter(v => v.severity === 'critical').length)
const highCount = computed(() => vulns.value.filter(v => v.severity === 'high').length)
const shells = computed(() => report.value?.compromised_assets?.filter(a => a.asset_type === 'shell').length ?? 0)

const phaseLabel = computed(() => {
  const map: Record<string, string> = {
    complete: '已完成', failed: '失败', running: '执行中',
    init: '初始化', exploit: '攻击', critic: '研判',
  }
  return map[report.value?.phase ?? ''] ?? report.value?.phase ?? '-'
})

const durationStr = computed(() => {
  if (!report.value?.created_at || !report.value?.updated_at) return '-'
  const start = new Date(report.value.created_at).getTime()
  const end = new Date(report.value.updated_at).getTime()
  const s = Math.round((end - start) / 1000)
  if (s < 60) return `${s}s`
  return `${Math.floor(s / 60)}m ${s % 60}s`
})

// ── Executive summary ──────────────────────────────────────────────
function buildSummary(r: TaskReport): string {
  const parts: string[] = []
  const h = r.assets?.length || 0
  const tp = r.assets?.reduce((s, a) => s + (a.ports?.length || 0), 0) || 0
  const co = r.credentials?.filter(c => c.success).length || 0
  const vn = r.vulnerabilities?.length || 0
  const cr = r.vulnerabilities?.filter(v => v.severity === 'critical').length || 0
  const hi = r.vulnerabilities?.filter(v => v.severity === 'high').length || 0
  const sh = r.compromised_assets?.filter(a => a.asset_type === 'shell').length ?? 0

  if (h > 0) parts.push(`本次渗透测试覆盖 ${h} 台主机，发现 ${tp} 个开放端口。`)
  if (vn > 0) parts.push(`共发现 ${vn} 个安全漏洞，其中 ${cr} 个严重级别 (Critical)、${hi} 个高危 (High)。`)
  if (co > 0) parts.push(`凭证爆破引擎成功获取 ${co} 组有效凭据。`)
  if (sh > 0) parts.push(`成功在 ${sh} 台目标主机上获取 Shell 访问权限。`)
  if (r.final_report) parts.push(r.final_report)

  if (parts.length === 0) {
    const pm: Record<string, string> = {
      running: '任务仍在执行中，请等待攻击链完成。',
      failed: '任务执行失败，请检查目标可达性和网络配置。',
      init: '任务正在初始化，尚未产生结果数据。',
    }
    parts.push(pm[r.phase] || '暂无数据。')
  }

  parts.push('', '修复建议：')
  if (cr > 0) parts.push('1. 优先修复所有严重 (Critical) 级别漏洞，防止远程代码执行。')
  if (co > 0) parts.push('2. 强制实施强密码策略，禁用弱口令和默认凭据。')
  parts.push('3. 部署网络分段与最小权限访问控制。')
  parts.push('4. 开展全员安全意识培训，防范社会工程学攻击。')

  return parts.join('\n')
}

// ── Charts ─────────────────────────────────────────────────────────
const radarChartRef = ref<HTMLDivElement>()
const barChartRef = ref<HTMLDivElement>()

function initRadarChart() {
  if (!radarChartRef.value) return
  const chart = echarts.init(radarChartRef.value)
  const sevs = ['critical', 'high', 'medium', 'low', 'info']
  const counts = sevs.map(s => vulns.value.filter(v => v.severity === s).length)
  chart.setOption({
    tooltip: {},
    radar: {
      center: ['50%', '52%'],
      radius: '65%',
      indicator: [
        { name: '严重', max: Math.max(counts[0] * 2, 5) },
        { name: '高危', max: Math.max(counts[1] * 2, 5) },
        { name: '中危', max: Math.max(counts[2] * 2, 5) },
        { name: '低危', max: Math.max(counts[3] * 2, 5) },
        { name: '信息', max: Math.max(counts[4] * 2, 5) },
      ],
    },
    series: [{
      type: 'radar',
      data: [{ value: counts, name: '漏洞分布', areaStyle: { color: 'rgba(64,158,255,0.15)' } }],
      itemStyle: { color: '#409EFF' },
      lineStyle: { color: '#409EFF', width: 2 },
    }],
  })
}

function initBarChart() {
  if (!barChartRef.value) return
  const chart = echarts.init(barChartRef.value)
  chart.setOption({
    tooltip: { trigger: 'axis' },
    grid: { left: '3%', right: '4%', bottom: '3%', containLabel: true },
    xAxis: { type: 'category', data: ['资产', '凭证(成功)', '漏洞', '严重', '高危'], axisLabel: { color: '#909399' } },
    yAxis: { type: 'value', splitLine: { lineStyle: { color: '#ebeef5' } }, axisLabel: { color: '#909399' } },
    series: [{
      type: 'bar', barWidth: '40%',
      data: [
        { value: hostCount.value, itemStyle: { color: '#409EFF' } },
        { value: credSuccess.value, itemStyle: { color: '#67C23A' } },
        { value: vulnCount.value, itemStyle: { color: '#E6A23C' } },
        { value: criticalCount.value, itemStyle: { color: '#F56C6C' } },
        { value: highCount.value, itemStyle: { color: '#F56C6C' } },
      ],
    }],
  })
}

// ── Severity helpers ───────────────────────────────────────────────
const severityMap: Record<string, { type: '' | 'danger' | 'warning' | 'info' | 'success' }> = {
  critical: { type: 'danger' },
  high: { type: 'danger' },
  medium: { type: 'warning' },
  low: { type: 'info' },
  info: { type: '' },
}

const maturityTag = (m: string | null) => {
  if (!m || m === 'unproven') return { type: 'info' as const, label: '未证实' }
  if (m === 'poc') return { type: 'warning' as const, label: 'PoC 存在' }
  if (m === 'functional') return { type: 'danger' as const, label: '可利用' }
  if (m === 'high') return { type: 'danger' as const, label: '野外利用' }
  return { type: 'info' as const, label: m }
}

const cvssColor = (s: number | null) => {
  if (!s) return '#909399'
  if (s >= 9) return '#F56C6C'
  if (s >= 7) return '#E6A23C'
  if (s >= 4) return '#409EFF'
  return '#67C23A'
}

// ── Data loading ───────────────────────────────────────────────────
async function loadReport() {
  loading.value = true
  try {
    report.value = await getReport(taskId.value)
  } catch {
    ElMessage.error('加载报告失败')
    report.value = null
  } finally {
    loading.value = false
    await nextTick()
    initRadarChart()
    initBarChart()
  }
}

// ── PDF export ─────────────────────────────────────────────────────
async function exportPDF() {
  exporting.value = true
  try {
    const blob = await downloadPDF(taskId.value, {
      executive_summary: report.value ? buildSummary(report.value) : '',
      compliance_framework: complianceFramework.value,
    })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `pentest-report-${taskId.value}-${new Date().toISOString().slice(0, 10)}.pdf`
    a.click()
    URL.revokeObjectURL(url)
    ElMessage.success('PDF 报告已下载')
  } catch {
    ElMessage.error('PDF 生成失败')
  } finally {
    exporting.value = false
  }
}

onMounted(() => loadReport())
</script>

<template>
  <div class="report-page">
    <!-- ── Header ──────────────────────────────────────────────── -->
    <div class="report-header">
      <div>
        <h3 class="report-title">任务报告 — {{ taskId }}</h3>
        <span class="report-meta">{{ phaseLabel }} · 耗时 {{ durationStr }} · 迭代 {{ report?.iteration ?? '-' }} 次</span>
      </div>
      <div style="display: flex; gap: 8px; align-items: center;">
        <el-select v-model="complianceFramework" placeholder="合规框架 (可选)" clearable size="default" style="width: 200px;">
          <el-option label="等保 2.0" value="dengbao20" />
          <el-option label="ISO 27001:2022" value="iso27001" />
          <el-option label="PCI DSS v4.0" value="pcidss" />
        </el-select>
        <el-button type="primary" :icon="Download" :loading="exporting" @click="exportPDF">
          导出 PDF 报告
        </el-button>
      </div>
    </div>

    <!-- ── 统计卡片 ────────────────────────────────────────────── -->
    <el-row :gutter="12" class="stat-row">
      <el-col :span="4">
        <div class="mini-stat">
          <div class="mini-stat-val" style="color: #409EFF;">{{ hostCount }}</div>
          <div class="mini-stat-lab">存活主机</div>
        </div>
      </el-col>
      <el-col :span="4">
        <div class="mini-stat">
          <div class="mini-stat-val" style="color: #67C23A;">{{ openPorts }}</div>
          <div class="mini-stat-lab">开放端口</div>
        </div>
      </el-col>
      <el-col :span="4">
        <div class="mini-stat">
          <div class="mini-stat-val" style="color: #E6A23C;">{{ credSuccess }}</div>
          <div class="mini-stat-lab">有效凭据</div>
        </div>
      </el-col>
      <el-col :span="4">
        <div class="mini-stat">
          <div class="mini-stat-val" :style="{ color: criticalCount > 0 ? '#F56C6C' : '#909399' }">{{ criticalCount }}</div>
          <div class="mini-stat-lab">严重漏洞</div>
        </div>
      </el-col>
      <el-col :span="4">
        <div class="mini-stat">
          <div class="mini-stat-val" :style="{ color: shells > 0 ? '#F56C6C' : '#909399' }">{{ shells }}</div>
          <div class="mini-stat-lab">Shell 获取</div>
        </div>
      </el-col>
      <el-col :span="4">
        <div class="mini-stat">
          <div class="mini-stat-val" style="color: #303133;">{{ vulnCount }}</div>
          <div class="mini-stat-lab">漏洞总数</div>
        </div>
      </el-col>
    </el-row>

    <!-- ── 执行摘要 ────────────────────────────────────────────── -->
    <el-card shadow="never" header="执行摘要" class="section-card">
      <template #header>
        <div class="card-hdr"><el-icon><Finished /></el-icon><span>执行摘要</span></div>
      </template>
      <pre class="summary-text">{{ report ? buildSummary(report) : '加载中 ...' }}</pre>
    </el-card>

    <!-- ── 图表区 ──────────────────────────────────────────────── -->
    <el-row :gutter="12">
      <el-col :span="12">
        <el-card shadow="never" class="section-card">
          <template #header>
            <div class="card-hdr"><el-icon><TrendCharts /></el-icon><span>漏洞风险雷达图</span></div>
          </template>
          <div ref="radarChartRef" style="height: 340px;" />
        </el-card>
      </el-col>
      <el-col :span="12">
        <el-card shadow="never" class="section-card">
          <template #header>
            <div class="card-hdr"><el-icon><TrendCharts /></el-icon><span>战果柱状图</span></div>
          </template>
          <div ref="barChartRef" style="height: 340px;" />
        </el-card>
      </el-col>
    </el-row>

    <!-- ── 漏洞列表 ────────────────────────────────────────────── -->
    <el-card shadow="never" class="section-card">
      <template #header>
        <div class="card-hdr">
          <el-icon><TrendCharts /></el-icon>
          <span>漏洞发现 ({{ vulnCount }})</span>
        </div>
      </template>
      <el-table v-if="vulns.length" :data="vulns" stripe size="small" empty-text="暂无漏洞" max-height="420">
        <el-table-column prop="cve" label="CVE" width="150" sortable />
        <el-table-column prop="name" label="漏洞名称" min-width="180" sortable />
        <el-table-column label="CVSS" width="70" sortable prop="cvss_score">
          <template #default="{ row }">
            <span v-if="row.cvss_score" class="mono" :style="{ color: cvssColor(row.cvss_score), fontWeight: 700 }">
              {{ row.cvss_score.toFixed(1) }}
            </span>
            <span v-else class="muted">-</span>
          </template>
        </el-table-column>
        <el-table-column label="严重程度" width="95" sortable prop="severity">
          <template #default="{ row }">
            <el-tag :type="severityMap[row.severity]?.type || 'info'" size="small">
              {{ row.cvss_severity || row.severity }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="利用状态" width="105">
          <template #default="{ row }">
            <el-tag v-if="row.exploit_maturity" :type="maturityTag(row.exploit_maturity).type" size="small">
              {{ maturityTag(row.exploit_maturity).label }}
            </el-tag>
            <span v-else class="muted">-</span>
          </template>
        </el-table-column>
        <el-table-column prop="affected_versions" label="影响版本" min-width="160" show-overflow-tooltip>
          <template #default="{ row }">
            <span v-if="row.affected_versions" class="mono" style="font-size:12px">{{ row.affected_versions }}</span>
            <span v-else class="muted">-</span>
          </template>
        </el-table-column>
        <el-table-column prop="description" label="描述" min-width="200" show-overflow-tooltip />
      </el-table>
      <div v-else class="empty-tab">暂无漏洞数据</div>
    </el-card>

    <!-- ── 凭证列表 ────────────────────────────────────────────── -->
    <el-card shadow="never" class="section-card">
      <template #header>
        <div class="card-hdr">
          <el-icon><TrendCharts /></el-icon>
          <span>已获取凭据 ({{ credSuccess }} 有效)</span>
        </div>
      </template>
      <el-table v-if="credentials.length" :data="credentials" stripe size="small" empty-text="暂无凭据" max-height="280">
        <el-table-column label="协议" width="80">
          <template #default="{ row }">
            <el-tag size="small" :type="row.protocol === 'SSH' ? '' : row.protocol === 'RDP' ? 'warning' : 'primary'">
              {{ row.protocol }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="目标" min-width="160">
          <template #default="{ row }">
            <code class="mono">{{ row.ip }}:{{ row.port }}</code>
          </template>
        </el-table-column>
        <el-table-column prop="username" label="用户名" width="140" />
        <el-table-column prop="password_masked" label="密码" width="180">
          <template #default="{ row }">
            <code class="mono muted">{{ row.password_masked || '-' }}</code>
          </template>
        </el-table-column>
        <el-table-column label="结果" width="80">
          <template #default="{ row }">
            <el-tag :type="row.success ? 'success' : 'danger'" size="small">
              {{ row.success ? '成功' : '失败' }}
            </el-tag>
          </template>
        </el-table-column>
      </el-table>
      <div v-else class="empty-tab">暂无凭据数据</div>
    </el-card>

    <!-- ── 时间线 ──────────────────────────────────────────────── -->
    <el-card shadow="never" class="section-card">
      <template #header>
        <div class="card-hdr"><el-icon><Clock /></el-icon><span>攻击时间线</span></div>
      </template>
      <div v-if="report?.attack_plan?.length" class="timeline">
        <div v-for="(step, i) in report.attack_plan" :key="i" class="timeline-item">
          <div class="tl-dot" :class="{ 'tl-dot--ok': step.status === 'success', 'tl-dot--fail': step.status === 'failed' }" />
          <div class="tl-body">
            <span class="tl-time">{{ step.timestamp?.slice(11, 19) || `Step ${step.step_id || i + 1}` }}</span>
            <span class="tl-text">{{ step.description || `${step.technique || ''} — ${step.tool || ''}` }}</span>
            <el-tag v-if="step.status" size="small" :type="step.status === 'success' ? 'success' : step.status === 'failed' ? 'danger' : 'info'" style="margin-left: 8px;">
              {{ step.status }}
            </el-tag>
          </div>
        </div>
      </div>
      <div v-else class="empty-tab">暂无时间线数据</div>
    </el-card>
  </div>
</template>

<style scoped>
.report-page {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

/* ── Header ─────────────────────────────────────────────────── */
.report-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.report-title {
  font-size: 16px;
  font-weight: 600;
  color: #303133;
  margin: 0;
}
.report-meta {
  font-size: 12px;
  color: #909399;
  margin-top: 2px;
  display: inline-block;
}

/* ── Stat row ───────────────────────────────────────────────── */
.mini-stat {
  background: #fff;
  border: 1px solid #ebeef5;
  border-radius: 6px;
  padding: 14px 0;
  text-align: center;
}
.mini-stat-val {
  font-size: 24px;
  font-weight: 700;
  line-height: 1.2;
}
.mini-stat-lab {
  font-size: 12px;
  color: #909399;
  margin-top: 4px;
}

/* ── Cards ──────────────────────────────────────────────────── */
.section-card {
  border: 1px solid #ebeef5;
}
.section-card :deep(.el-card__header) {
  padding: 10px 16px;
  border-bottom: 1px solid #ebeef5;
}
.section-card :deep(.el-card__body) {
  padding: 16px;
}
.card-hdr {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 14px;
  font-weight: 600;
  color: #303133;
}

/* ── Summary ────────────────────────────────────────────────── */
.summary-text {
  font-size: 13px;
  line-height: 1.8;
  color: #303133;
  white-space: pre-wrap;
  margin: 0;
  font-family: inherit;
}

/* ── Tables ─────────────────────────────────────────────────── */
.mono { font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace; font-size: 12px; color: #303133; }
.muted { color: #909399; }
.empty-tab {
  text-align: center;
  padding: 40px 0;
  color: #c0c4cc;
  font-size: 13px;
}

/* ── Timeline ───────────────────────────────────────────────── */
.timeline {
  display: flex;
  flex-direction: column;
  gap: 0;
}
.timeline-item {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 8px 0;
  border-bottom: 1px solid #ebeef5;
}
.timeline-item:last-child { border-bottom: none; }
.tl-dot {
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: #dcdfe6;
  margin-top: 4px;
  flex-shrink: 0;
}
.tl-dot--ok { background: #67C23A; }
.tl-dot--fail { background: #F56C6C; }
.tl-body {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.tl-time {
  font-size: 12px;
  color: #909399;
  font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace;
}
.tl-text {
  font-size: 13px;
  color: #303133;
}
</style>

<script setup lang="ts">
import { ref, computed, onMounted, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Refresh, View, CopyDocument } from '@element-plus/icons-vue'
import { listTasks, getReport, searchCVE } from '@/api/task'
import type { TaskSummary, TaskReport, VulnInfo, CVESearchResult } from '@/api/task'

const route = useRoute()

// ── Task selection ─────────────────────────────────────────────────
const tasks = ref<TaskSummary[]>([])
const selectedTaskId = ref('')
const loading = ref(false)
const report = ref<TaskReport | null>(null)

async function fetchTasks() {
  try {
    tasks.value = await listTasks()
  } catch { /* ignore */ }
}

async function loadReport(taskId: string) {
  if (!taskId) { report.value = null; return }
  loading.value = true
  try {
    report.value = await getReport(taskId)
  } catch {
    ElMessage.error('加载报告失败')
    report.value = null
  } finally {
    loading.value = false
  }
}

function onTaskChange(taskId: string) {
  selectedTaskId.value = taskId
  loadReport(taskId)
}

// ── Tabs ───────────────────────────────────────────────────────────
const activeTab = ref('assets')

// ── Credentials helpers ────────────────────────────────────────────
const revealedPasswords = ref<Record<number, boolean>>({})

function toggleReveal(index: number) {
  revealedPasswords.value[index] = !revealedPasswords.value[index]
}

async function copyPassword(text: string) {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success('已复制到剪贴板')
  } catch {
    ElMessage.error('复制失败')
  }
}

// ── PoC dialog ─────────────────────────────────────────────────────
const pocVisible = ref(false)
const pocContent = ref('')
const pocTitle = ref('')

function showPoC(vuln: VulnInfo) {
  pocTitle.value = `${vuln.cve || 'N/A'} — ${vuln.name}`
  pocContent.value = vuln.poc_stdout || '暂无 PoC 输出'
  pocVisible.value = true
}

// ── Severity helpers ───────────────────────────────────────────────
const severityMap: Record<string, { label: string; type: '' | 'danger' | 'warning' | 'info' }> = {
  critical: { label: '严重', type: 'danger' },
  high: { label: '高危', type: 'danger' },
  medium: { label: '中危', type: 'warning' },
  low: { label: '低危', type: 'info' },
  info: { label: '信息', type: '' },
}

function sevStyle(severity: string) {
  return severityMap[severity] ?? { label: severity, type: 'info' as const }
}

// ── Table sorting (el-table @sort-change) ──────────────────────────
function sortChange({ prop, order }: { prop: string; order: string }, list: any[]) {
  if (!order || !prop) return
  const factor = order === 'ascending' ? 1 : -1
  list.sort((a: any, b: any) => {
    const va = a[prop] ?? ''
    const vb = b[prop] ?? ''
    return typeof va === 'number' ? (va - vb) * factor : String(va).localeCompare(String(vb)) * factor
  })
}

// ── Export CSV ─────────────────────────────────────────────────────
function exportCredentialsCSV() {
  if (!report.value) return
  const creds = report.value.credentials || []
  const header = 'Protocol,IP,Port,Username,Password,Success'
  const rows = creds.map(c =>
    `"${c.protocol}","${c.ip}",${c.port},"${c.username}","${c.password_masked}",${c.success}`
  )
  const csv = '﻿' + [header, ...rows].join('\n')
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url; a.download = `credentials_${new Date().toISOString().slice(0, 10)}.csv`
  a.click(); URL.revokeObjectURL(url)
  ElMessage.success('CSV 已导出')
}

// ── CVE search ──────────────────────────────────────────────────────
const cveQuery = ref('')
const cveResults = ref<CVESearchResult[]>([])
const cveSearching = ref(false)
const cveSearched = ref(false)

async function doCVESearch() {
  const q = cveQuery.value.trim()
  if (q.length < 2) { ElMessage.warning('请输入至少 2 个字符'); return }
  cveSearching.value = true
  cveSearched.value = true
  try {
    cveResults.value = await searchCVE(q)
    if (cveResults.value.length === 0) ElMessage.info('未找到相关 CVE')
  } catch (e: any) {
    ElMessage.error(e.message || 'CVE 搜索失败')
    cveResults.value = []
  } finally {
    cveSearching.value = false
  }
}

const cveSevTag = (severity: string) => {
  const m: Record<string, string> = {
    CRITICAL: 'danger', HIGH: 'warning', MEDIUM: '', LOW: 'info',
  }
  return m[severity] ?? 'info'
}

// ── Lifecycle ──────────────────────────────────────────────────────
onMounted(async () => {
  await fetchTasks()
  const tid = (route.params.taskId as string) || ''
  if (tid && tasks.value.some(t => t.task_id === tid)) {
    selectedTaskId.value = tid
    loadReport(tid)
  }
})
</script>

<template>
  <div class="arsenal">
    <!-- ── 顶部选择 ─────────────────────────────────────────────── -->
    <el-card shadow="never" class="top-card">
      <div class="top-row">
        <el-select
          v-model="selectedTaskId"
          placeholder="选择任务查看战果"
          clearable
          style="width: 360px;"
          @change="onTaskChange"
        >
          <el-option
            v-for="t in tasks"
            :key="t.task_id"
            :label="`${t.task_id} — ${t.status}`"
            :value="t.task_id"
          />
        </el-select>
        <el-button :icon="Refresh" @click="fetchTasks">刷新</el-button>
      </div>
    </el-card>

    <!-- ── CVE 漏洞库搜索 ────────────────────────────────────────── -->
    <el-card shadow="never" class="cve-search-card">
      <template #header>
        <span style="font-weight: 600;">CVE 漏洞库搜索</span>
        <span style="font-size: 12px; color: #909399; margin-left: 8px;">NVD 数据库关键词检索</span>
      </template>
      <div style="display: flex; gap: 8px; margin-bottom: 12px;">
        <el-input
          v-model="cveQuery"
          placeholder="搜索 CVE — 输入技术名/产品名/漏洞关键词"
          size="default"
          style="max-width: 480px;"
          @keyup.enter="doCVESearch"
          clearable
        />
        <el-button type="primary" :loading="cveSearching" @click="doCVESearch">搜索</el-button>
      </div>
      <div v-if="cveResults.length > 0" class="cve-result-list">
        <div v-for="r in cveResults" :key="r.cve_id" class="cve-result-item">
          <div class="cve-result-top">
            <a :href="'https://nvd.nist.gov/vuln/detail/' + r.cve_id" target="_blank" style="color: #409EFF; font-weight: 600; text-decoration: none;">
              {{ r.cve_id }}
            </a>
            <el-tag :type="cveSevTag(r.cvss_severity)" size="small" effect="dark">
              {{ r.cvss_score }} — {{ r.cvss_severity }}
            </el-tag>
            <el-tag v-if="r.exploit_maturity" size="small" :type="r.exploit_maturity === 'high' ? 'danger' : 'warning'" effect="plain">
              Exploit: {{ r.exploit_maturity }}
            </el-tag>
          </div>
          <p class="cve-result-desc">{{ r.description }}</p>
          <div v-if="r.fix_references?.length" class="cve-result-refs">
            <span v-for="ref in r.fix_references.slice(0, 3)" :key="ref" style="font-size: 12px; color: #909399;">
              🔗 <a :href="ref" target="_blank" style="color: #909399;">{{ ref.split('/').slice(0, 3).join('/') }}/...</a>
            </span>
          </div>
        </div>
      </div>
      <div v-else-if="cveSearched && !cveSearching" style="font-size: 13px; color: #909399;">
        未找到相关 CVE 条目
      </div>
    </el-card>

    <!-- ── 无数据 ───────────────────────────────────────────────── -->
    <div v-if="!report" class="empty-state" style="margin-top: 12px;">
      <p>请选择一个任务查看战果数据</p>
    </div>

    <template v-else>
      <!-- ── 统计概览 ─────────────────────────────────────────────── -->
      <div class="stat-strip">
        <div class="stat-item">
          <span class="stat-val">{{ report.assets?.length || 0 }}</span>
          <span class="stat-lab">资产</span>
        </div>
        <div class="stat-item">
          <span class="stat-val">{{ report.credentials?.length || 0 }}</span>
          <span class="stat-lab">凭证</span>
        </div>
        <div class="stat-item">
          <span class="stat-val">{{ report.vulnerabilities?.length || 0 }}</span>
          <span class="stat-lab">漏洞</span>
        </div>
        <div class="stat-item">
          <span class="stat-val">{{ report.phishing_emails?.length || 0 }}</span>
          <span class="stat-lab">钓鱼</span>
        </div>
      </div>

      <!-- ── Tabs ─────────────────────────────────────────────────── -->
      <el-card shadow="never" class="tabs-card">
        <el-tabs v-model="activeTab">
          <!-- ═══════ 资产列表 ═══════ -->
          <el-tab-pane label="资产列表" name="assets">
            <el-table
              :data="report.assets"
              stripe size="small"
              v-loading="loading"
              empty-text="暂无资产数据"
              max-height="440"
              @sort-change="(e: any) => sortChange(e, report?.assets || [])"
            >
              <el-table-column prop="ip" label="IP" width="150" sortable />
              <el-table-column prop="hostname" label="主机名" min-width="140" sortable />
              <el-table-column prop="os" label="操作系统" min-width="120" sortable />
              <el-table-column prop="vendor" label="厂商" min-width="100" />
              <el-table-column prop="status" label="状态" width="80">
                <template #default="{ row }">
                  <el-tag :type="row.status === 'up' ? 'success' : 'info'" size="small">{{ row.status }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column label="开放端口" min-width="220">
                <template #default="{ row }">
                  <span v-if="!row.ports || row.ports.length === 0" class="text-muted">-</span>
                  <el-tag
                    v-for="p in (row.ports || [])"
                    :key="p.port"
                    size="small"
                    style="margin: 1px;"
                  >
                    {{ p.port }}/{{ p.protocol }} {{ p.service }}
                  </el-tag>
                </template>
              </el-table-column>
            </el-table>
          </el-tab-pane>

          <!-- ═══════ 凭证列表 ═══════ -->
          <el-tab-pane label="凭证列表" name="credentials">
            <div class="tab-toolbar">
              <span class="text-muted" style="font-size: 12px;">
                共 {{ report.credentials?.length || 0 }} 条，成功 {{ report.credentials?.filter(c => c.success).length || 0 }} 条
              </span>
              <el-button text type="primary" size="small" @click="exportCredentialsCSV">
                导出 CSV
              </el-button>
            </div>
            <el-table
              :data="report.credentials"
              stripe size="small"
              v-loading="loading"
              empty-text="暂无凭证数据"
              max-height="420"
              @sort-change="(e: any) => sortChange(e, report?.credentials || [])"
            >
              <el-table-column prop="protocol" label="协议" width="80" sortable />
              <el-table-column prop="ip" label="目标IP" width="150" sortable />
              <el-table-column prop="port" label="端口" width="70" sortable />
              <el-table-column prop="username" label="用户名" width="140" sortable />
              <el-table-column label="密码" min-width="220">
                <template #default="{ row, $index }">
                  <span class="password-cell">
                    <code class="password-text">{{ revealedPasswords[$index] ? row.password_masked : '••••••••' }}</code>
                    <el-button text type="primary" size="small" @click="toggleReveal($index)">
                      {{ revealedPasswords[$index] ? '隐藏' : '显示' }}
                    </el-button>
                    <el-button text type="primary" size="small" :icon="CopyDocument" @click="copyPassword(row.password_masked)" />
                  </span>
                </template>
              </el-table-column>
              <el-table-column label="状态" width="80">
                <template #default="{ row }">
                  <el-tag :type="row.success ? 'success' : 'danger'" size="small">
                    {{ row.success ? '成功' : '失败' }}
                  </el-tag>
                </template>
              </el-table-column>
            </el-table>
          </el-tab-pane>

          <!-- ═══════ 漏洞列表 ═══════ -->
          <el-tab-pane label="漏洞列表" name="vulnerabilities">
            <el-table
              :data="report.vulnerabilities"
              stripe size="small"
              v-loading="loading"
              empty-text="暂无漏洞数据"
              max-height="440"
              @sort-change="(e: any) => sortChange(e, report?.vulnerabilities || [])"
            >
              <el-table-column prop="cve" label="CVE" width="150" sortable />
              <el-table-column prop="name" label="漏洞名称" min-width="200" sortable />
              <el-table-column prop="severity" label="严重程度" width="100" sortable>
                <template #default="{ row }">
                  <el-tag :type="sevStyle(row.severity).type" size="small">{{ sevStyle(row.severity).label }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="description" label="描述" min-width="240" show-overflow-tooltip />
              <el-table-column label="操作" width="80" fixed="right">
                <template #default="{ row }">
                  <el-button text type="primary" size="small" :icon="View" @click="showPoC(row)">PoC</el-button>
                </template>
              </el-table-column>
            </el-table>
          </el-tab-pane>

          <!-- ═══════ 钓鱼邮件 ═══════ -->
          <el-tab-pane label="钓鱼邮件" name="phishing">
            <el-table
              :data="report.phishing_emails"
              stripe size="small"
              v-loading="loading"
              empty-text="暂无钓鱼邮件数据"
              max-height="440"
              @sort-change="(e: any) => sortChange(e, report?.phishing_emails || [])"
            >
              <el-table-column prop="subject" label="邮件主题" min-width="200" sortable />
              <el-table-column prop="sender_display" label="发件人显示名" width="160" />
              <el-table-column prop="attachment_name" label="附件名" width="180" />
              <el-table-column label="正文摘要" min-width="260" show-overflow-tooltip>
                <template #default="{ row }">
                  {{ row.body_plain?.slice(0, 150) || '-' }}
                </template>
              </el-table-column>
              <el-table-column prop="reasoning" label="AI 生成理由" min-width="200" show-overflow-tooltip />
            </el-table>
          </el-tab-pane>
        </el-tabs>
      </el-card>
    </template>

    <!-- ── PoC 弹窗 ─────────────────────────────────────────────── -->
    <el-dialog v-model="pocVisible" :title="pocTitle" width="680px" destroy-on-close>
      <div class="poc-output">{{ pocContent }}</div>
      <template #footer>
        <el-button :icon="CopyDocument" @click="copyPassword(pocContent)">复制 PoC</el-button>
        <el-button type="primary" @click="pocVisible = false">关闭</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.arsenal {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

/* ── 顶部 ─────────────────────────────────────────────────── */
.top-card {
  border: 1px solid #ebeef5;
}
.top-card :deep(.el-card__body) {
  padding: 16px 20px;
}
.top-row {
  display: flex;
  align-items: center;
  gap: 12px;
}

/* ── 空状态 ───────────────────────────────────────────────── */
.empty-state {
  text-align: center;
  padding: 80px 0;
  color: #909399;
  font-size: 14px;
}

/* ── 统计条 ───────────────────────────────────────────────── */
.stat-strip {
  display: flex;
  background: #fff;
  border: 1px solid #ebeef5;
  border-radius: 6px;
}
.stat-item {
  flex: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 16px 0;
  border-right: 1px solid #ebeef5;
}
.stat-item:last-child { border-right: none; }
.stat-val {
  font-size: 24px;
  font-weight: 700;
  color: #303133;
}
.stat-lab {
  font-size: 12px;
  color: #909399;
  margin-top: 4px;
}

/* ── Tabs 卡片 ─────────────────────────────────────────────── */
.tabs-card {
  border: 1px solid #ebeef5;
}
.tabs-card :deep(.el-card__body) {
  padding: 0 20px 16px;
}

/* ── 表格辅助 ─────────────────────────────────────────────── */
.text-muted { color: #c0c4cc; }
.tab-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 8px;
  padding: 0 4px;
}

.password-cell {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.password-text {
  font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace;
  font-size: 12px;
  color: #303133;
  min-width: 80px;
}

/* ── PoC 弹窗 ─────────────────────────────────────────────── */
.poc-output {
  background: #1e1e1e;
  color: #d4d4d4;
  font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace;
  font-size: 12px;
  line-height: 1.7;
  padding: 16px;
  border-radius: 6px;
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 420px;
  overflow-y: auto;
}

/* ── CVE 搜索 ────────────────────────────────────────────────── */
.cve-search-card {
  border: 1px solid #ebeef5;
}
.cve-search-card :deep(.el-card__header) {
  padding: 10px 16px;
}
.cve-search-card :deep(.el-card__body) {
  padding: 12px 16px;
}

.cve-result-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 320px;
  overflow-y: auto;
}
.cve-result-item {
  padding: 10px 12px;
  border: 1px solid #ebeef5;
  border-radius: 6px;
}
.cve-result-item:hover {
  border-color: #b3d8ff;
}
.cve-result-top {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 6px;
}
.cve-result-desc {
  font-size: 13px;
  color: #606266;
  margin: 4px 0;
  line-height: 1.5;
}
.cve-result-refs {
  display: flex;
  gap: 12px;
  margin-top: 4px;
}
</style>

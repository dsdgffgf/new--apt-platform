<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { Promotion, InfoFilled, Check } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import type { FormInstance, FormRules } from 'element-plus'
import { startTask, validateTarget } from '@/api/task'
import type { TargetValidation } from '@/api/task'
import { fetchSettings } from '@/api/settings'
import type { ProviderConfig } from '@/api/settings'

const router = useRouter()

// ── Form ─────────────────────────────────────────────────────────
const formRef = ref<FormInstance>()

const form = reactive({
  target_ip: '',
  target_ports: '22,80,443,3306,3389,8080',
  task_name: '',
  llm_model: 'deepseek/deepseek-chat',
  strategy: 'standard' as 'standard' | 'aggressive',
  task_mode: 'full_pentest',
})

interface LlmOption { value: string; label: string; provider: string }
const llmOptions = ref<LlmOption[]>([])
const providersLoaded = ref(false)

async function loadProviders() {
  try {
    const settings = await fetchSettings()
    const providers = settings.providers
    if (providers && Object.keys(providers).length > 0) {
      const opts: LlmOption[] = []
      for (const [key, p] of Object.entries(providers)) {
        if (!p.enabled) continue
        const label = key.charAt(0).toUpperCase() + key.slice(1)
        if (p.flash_model) opts.push({ value: p.flash_model, label: `${label} Flash — ${p.flash_model}`, provider: key })
        if (p.pro_model && p.pro_model !== p.flash_model) opts.push({ value: p.pro_model, label: `${label} Pro — ${p.pro_model}`, provider: key })
      }
      if (opts.length > 0) {
        llmOptions.value = opts
        if (!opts.find(o => o.value === form.llm_model)) {
          form.llm_model = opts[0].value
        }
        providersLoaded.value = true
        return
      }
    }
  } catch { /* use fallback */ }
  llmOptions.value = [
    { value: 'deepseek/deepseek-chat', label: 'DeepSeek V3 — 默认', provider: 'deepseek' },
    { value: 'deepseek/deepseek-reasoner', label: 'DeepSeek R1 — 深度推理', provider: 'deepseek' },
  ]
  providersLoaded.value = true
}

const modeOptions = [
  {
    value: 'full_pentest',
    label: '全面渗透测试',
    desc: '全链路自动化渗透：侦察 → 漏洞发现 → 弱口令爆破 → PoC 验证 → 钓鱼模拟',
    tools: 'nmap + web_scan + credential_spray + run_poc + send_phishing',
    icon: '🔍',
  },
  {
    value: 'web_scan',
    label: 'Web 漏洞扫描',
    desc: 'SQL 注入 / XSS / 目录枚举 / 技术栈指纹识别 / CVE 关联',
    tools: 'nmap + web_scan + cve_search',
    icon: '🌐',
  },
  {
    value: 'cred_audit',
    label: '弱口令审计',
    desc: 'SSH / RDP / MySQL 协议爆破，内置 500+ 弱口令字典，支持行业模板',
    tools: 'nmap + credential_spray',
    icon: '🔑',
  },
  {
    value: 'phishing',
    label: '钓鱼演练',
    desc: 'AI 生成鱼叉邮件 + 武器化 Office 文档 (OLE2 VBA)',
    tools: 'send_phishing',
    icon: '🎣',
  },
  {
    value: 'cve_verify',
    label: 'CVE 漏洞验证',
    desc: 'NVD 指纹匹配 → PoC 验证 → CVSS 评分，覆盖近 4 年 CVE 数据',
    tools: 'nmap + web_scan + cve_search + run_poc',
    icon: '🛡️',
  },
]

const rules: FormRules = {
  target_ip: [{ required: true, message: '请输入目标 IP 或域名', trigger: 'blur' }],
}

const validating = ref(false)
const targetValidation = ref<TargetValidation | null>(null)

async function onTargetBlur() {
  const val = form.target_ip.trim()
  if (!val) {
    targetValidation.value = null
    return
  }
  validating.value = true
  try {
    targetValidation.value = await validateTarget(val)
  } catch {
    targetValidation.value = null
  } finally {
    validating.value = false
  }
}

const submitting = ref(false)

async function onSubmit() {
  const valid = await formRef.value?.validate().catch(() => false)
  if (!valid) return

  submitting.value = true
  try {
    const data = await startTask({
      target_info: {
        ip: form.target_ip.trim(),
        ports: form.target_ports.split(',').map(p => parseInt(p.trim())).filter(n => !isNaN(n) && n > 0),
        llm_model: form.llm_model,
        strategy: form.strategy,
        task_name: form.task_name.trim() || undefined,
      },
      task_mode: form.task_mode,
    })
    ElMessage.success(`任务已启动: ${data.task_id}`)
    router.push(`/monitor/${data.task_id}`)
  } catch (e: any) {
    ElMessage.error(e.message || '任务启动失败')
  } finally {
    submitting.value = false
  }
}

onMounted(() => { loadProviders() })
</script>

<template>
  <el-card shadow="never" class="task-create-card">
    <template #header>
      <div class="card-title">
        <el-icon :size="20"><Promotion /></el-icon>
        <span>新建渗透任务</span>
      </div>
    </template>

    <el-form
      ref="formRef"
      :model="form"
      :rules="rules"
      label-width="120px"
      style="max-width: 720px;"
    >
      <!-- ── 基础信息 ────────────────────────────────────────── -->
      <h4 class="section-title">基础信息</h4>

      <el-form-item label="目标 IP / 域名" prop="target_ip">
        <div style="display: flex; gap: 8px; align-items: center;">
          <el-input v-model="form.target_ip" placeholder="例: 192.168.1.105 / target.corp.local" @blur="onTargetBlur" style="flex:1;" />
          <el-icon v-if="validating" :size="18" class="is-loading" color="#909399"><InfoFilled /></el-icon>
          <el-icon v-else-if="targetValidation?.is_valid" :size="18" color="#67C23A"><Check /></el-icon>
          <el-icon v-else-if="targetValidation && !targetValidation.is_valid" :size="18" color="#F56C6C"><WarningFilled /></el-icon>
        </div>
        <div v-if="targetValidation?.is_valid" class="form-hint" style="color: #67C23A;">
          {{ targetValidation.message }}
        </div>
        <div v-else-if="targetValidation && !targetValidation.is_valid" class="form-hint" style="color: #F56C6C;">
          {{ targetValidation.message }}
        </div>
        <div v-else class="form-hint">输入后自动校验白名单授权状态</div>
      </el-form-item>

      <el-form-item label="端口范围">
        <el-input v-model="form.target_ports" placeholder="22,80,443,3306,3389" />
      </el-form-item>

      <el-form-item label="任务名称">
        <el-input v-model="form.task_name" placeholder="可选，为空时自动生成" />
      </el-form-item>

      <el-divider />

      <!-- ── AI 策略 ──────────────────────────────────────────── -->
      <h4 class="section-title">AI 策略</h4>

      <el-form-item label="模型选择">
        <el-select v-model="form.llm_model" :loading="!providersLoaded" style="width: 100%; max-width: 400px;">
          <el-option v-for="o in llmOptions" :key="o.value" :label="o.label" :value="o.value" />
        </el-select>
      </el-form-item>

      <el-form-item label="执行策略">
        <el-radio-group v-model="form.strategy">
          <el-radio value="standard">标准 — temperature=0.7，平衡精准与创意</el-radio>
          <el-radio value="aggressive">激进 — temperature=1.2，全路径覆盖，可能触发告警</el-radio>
        </el-radio-group>
      </el-form-item>

      <el-divider />

      <!-- ── 任务模式 ─────────────────────────────────────────── -->
      <h4 class="section-title">任务模式</h4>

      <el-form-item label="选择模式">
        <div class="mode-card-grid">
          <div
            v-for="mode in modeOptions"
            :key="mode.value"
            :class="['mode-card', { 'mode-card--active': form.task_mode === mode.value }]"
            @click="form.task_mode = mode.value"
          >
            <span class="mode-icon">{{ mode.icon }}</span>
            <div class="mode-body">
              <span class="mode-label">{{ mode.label }}</span>
              <span class="mode-desc">{{ mode.desc }}</span>
              <el-tag size="small" type="info" class="mode-tools">{{ mode.tools }}</el-tag>
            </div>
            <el-icon v-if="form.task_mode === mode.value" class="mode-check" :size="20" color="#409EFF">
              <Check />
            </el-icon>
          </div>
        </div>
      </el-form-item>

      <el-divider />

      <!-- ── 提交 ─────────────────────────────────────────────── -->
      <el-form-item>
        <div style="display: flex; gap: 12px; width: 100%; justify-content: center;">
          <el-button type="primary" :loading="submitting" :icon="Promotion" @click="onSubmit">
            提交任务
          </el-button>
          <el-button @click="router.back()">取消</el-button>
        </div>
      </el-form-item>
    </el-form>
  </el-card>
</template>

<style scoped>
.task-create-card {
  border: 1px solid #ebeef5;
  border-radius: 6px;
}

.card-title {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 16px;
  font-weight: 600;
  color: #303133;
}

.section-title {
  font-size: 14px;
  font-weight: 600;
  color: #303133;
  margin: 0 0 16px 0;
  padding-left: 10px;
  border-left: 3px solid #409EFF;
}

.form-hint {
  font-size: 12px;
  color: #909399;
  margin-top: 4px;
}

.mode-card-grid {
  display: flex;
  flex-direction: column;
  gap: 12px;
  width: 100%;
  max-width: 640px;
}

.mode-card {
  display: flex;
  align-items: center;
  gap: 14px;
  padding: 14px 16px;
  border: 2px solid #e4e7ed;
  border-radius: 8px;
  cursor: pointer;
  transition: border-color 0.2s, background 0.2s;
  position: relative;
}

.mode-card:hover {
  border-color: #b3d8ff;
  background: #f5f7fa;
}

.mode-card--active {
  border-color: #409EFF;
  background: #ecf5ff;
}

.mode-icon {
  font-size: 28px;
  flex-shrink: 0;
}

.mode-body {
  display: flex;
  flex-direction: column;
  gap: 4px;
  flex: 1;
}

.mode-label {
  font-size: 15px;
  font-weight: 600;
  color: #303133;
}

.mode-desc {
  font-size: 13px;
  color: #606266;
  line-height: 1.4;
}

.mode-tools {
  align-self: flex-start;
  margin-top: 2px;
}

.mode-check {
  position: absolute;
  top: 8px;
  right: 8px;
}
</style>

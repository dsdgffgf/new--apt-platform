<script setup lang="ts">
import { ref, reactive } from 'vue'
import { useRouter } from 'vue-router'
import { Promotion, InfoFilled, Check } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import type { FormInstance, FormRules } from 'element-plus'
import { startTask } from '@/api/task'

const router = useRouter()

// ── Form ─────────────────────────────────────────────────────────
const formRef = ref<FormInstance>()

const form = reactive({
  target_ip: '',
  target_ports: '22,80,443,3306,3389,8080',
  task_name: '',
  llm_model: 'deepseek-v4-flash',
  strategy: 'standard' as 'standard' | 'aggressive',
  modules: ['nmap', 'credential_spray'],
})

const llmOptions = [
  { value: 'deepseek-v4-flash', label: 'DeepSeek V4-Flash — 低延迟，推荐' },
  { value: 'deepseek-pro',      label: 'DeepSeek Pro — 深度推理，复杂攻击链' },
]

const moduleOptions = [
  { value: 'nmap',             label: '情报搜集与端口扫描' },
  { value: 'credential_spray', label: '弱口令爆破 (SSH/RDP/MySQL)' },
  { value: 'sandbox',          label: '漏洞 PoC 沙箱验证' },
  { value: 'phishing',         label: 'AI 社工钓鱼模拟' },
]

const rules: FormRules = {
  target_ip: [{ required: true, message: '请输入目标 IP 或域名', trigger: 'blur' }],
}

const submitting = ref(false)

async function onSubmit() {
  const valid = await formRef.value?.validate().catch(() => false)
  if (!valid) return

  if (form.modules.length === 0) {
    ElMessage.warning('请至少选择一个执行模块')
    return
  }

  submitting.value = true
  try {
    const data = await startTask({
      target_info: {
        ip: form.target_ip.trim(),
        ports: form.target_ports.split(',').map(p => parseInt(p.trim())).filter(n => !isNaN(n) && n > 0),
        llm_model: form.llm_model,
        strategy: form.strategy,
        modules: form.modules,
        task_name: form.task_name.trim() || undefined,
      },
    })
    ElMessage.success(`任务已启动: ${data.task_id}`)
    router.push(`/monitor/${data.task_id}`)
  } catch (e: any) {
    ElMessage.error(e.message || '任务启动失败')
  } finally {
    submitting.value = false
  }
}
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
        <el-input v-model="form.target_ip" placeholder="例: 192.168.1.105 / target.corp.local" />
        <div class="form-hint">输入后自动校验白名单授权状态</div>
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
        <el-select v-model="form.llm_model" style="width: 100%; max-width: 400px;">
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

      <!-- ── 执行模块 ─────────────────────────────────────────── -->
      <h4 class="section-title">执行模块</h4>

      <el-form-item label="模块选择">
        <el-checkbox-group v-model="form.modules" style="display: flex; gap: 24px;">
          <el-checkbox
            v-for="mod in moduleOptions"
            :key="mod.value"
            :value="mod.value"
            :label="mod.value"
          >
            {{ mod.label }}
          </el-checkbox>
        </el-checkbox-group>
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
</style>

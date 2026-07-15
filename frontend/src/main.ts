import { createApp } from 'vue'
import { createPinia } from 'pinia'
import ElementPlus from 'element-plus'
import { ElMessage } from 'element-plus'
import 'element-plus/dist/index.css'

import App from './App.vue'
import router from './router'
import './style.css'

const app = createApp(App)

app.use(createPinia())
app.use(router)
app.use(ElementPlus)

app.config.errorHandler = (err, _instance, info) => {
  console.error('[Global Vue Error]', err, info)
  const msg = err instanceof Error ? err.message : String(err)
  ElMessage.error(`应用异常: ${msg}`)
}

window.addEventListener('unhandledrejection', (event) => {
  console.error('[Unhandled Promise]', event.reason)
  const msg = event.reason instanceof Error ? event.reason.message : String(event.reason)
  if (!msg.includes('HTTP') && !msg.includes('fetch')) {
    ElMessage.error(`异步异常: ${msg}`)
  }
  event.preventDefault()
})

app.mount('#app')

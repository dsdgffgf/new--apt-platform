import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { resolve } from 'path'

export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      '@': resolve(__dirname, 'src'),
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          // Core framework — changes rarely, cached long-term
          'vendor-vue': ['vue', 'vue-router', 'pinia'],
          // UI library — large, stable across releases
          'vendor-element-plus': ['element-plus', '@element-plus/icons-vue'],
          // ECharts — ~1 MB, only used in AttackTopology / charts
          'vendor-echarts': ['echarts', 'echarts/core'],
          // Data & viz utilities — medium size, infrequent updates
          'vendor-xterm': ['xterm', 'xterm-addon-fit'],
        },
      },
    },
    // Raise the chunk size warning threshold — large libs are expected
    chunkSizeWarningLimit: 600,
  },
  server: {
    port: 3000,
    proxy: {
      '/api': 'http://localhost:8000',
      '/ws': {
        target: 'ws://localhost:8000',
        ws: true,
      },
    },
  },
})

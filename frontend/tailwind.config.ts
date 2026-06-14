import type { Config } from 'tailwindcss'

export default {
  content: ['./index.html', './src/**/*.{vue,ts,tsx}'],
  corePlugins: {
    preflight: false, // 避免与 Element Plus 基础样式冲突
  },
  theme: {
    extend: {
      colors: {
        // 若依风格色板
        primary: '#409EFF',
        success: '#67C23A',
        warning: '#E6A23C',
        danger:  '#F56C6C',
        info:    '#909399',
        // 布局
        'page-bg':    '#f0f2f5',
        'card-bg':    '#ffffff',
        'header-bg':  '#ffffff',
        'sidebar-bg': '#ffffff',
        // 文字
        'text-main':     '#303133',
        'text-regular':  '#606266',
        'text-secondary':'#909399',
        'text-placeholder':'#c0c4cc',
        // 边框
        'border-base':  '#dcdfe6',
        'border-light': '#e4e7ed',
        'border-lighter':'#ebeef5',
      },
    },
  },
  plugins: [],
} satisfies Config

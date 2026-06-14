import { createRouter, createWebHistory } from 'vue-router'
import type { RouteRecordRaw } from 'vue-router'
import MainLayout from '@/layouts/MainLayout.vue'

const routes: RouteRecordRaw[] = [
  {
    path: '/',
    component: MainLayout,
    redirect: '/dashboard',
    children: [
      {
        path: 'dashboard',
        name: 'dashboard',
        meta: { title: '首页仪表盘' },
        component: () => import('@/views/Dashboard.vue'),
      },
      {
        path: 'tasks',
        name: 'tasks',
        meta: { title: '任务大厅' },
        component: () => import('@/views/TaskList.vue'),
      },
      {
        path: 'tasks/create',
        name: 'tasks-create',
        meta: { title: '新建任务' },
        component: () => import('@/views/TaskCreate.vue'),
      },
      {
        path: 'monitor/:taskId',
        name: 'monitor',
        meta: { title: '实时监控' },
        component: () => import('@/views/RealtimeMonitor.vue'),
      },
      {
        path: 'topology/:taskId',
        name: 'topology',
        meta: { title: '攻击拓扑' },
        component: () => import('@/views/TaskReport.vue'),
      },
      {
        path: 'report/:taskId',
        name: 'report',
        meta: { title: '任务报告' },
        component: () => import('@/views/TaskReport.vue'),
      },
      {
        path: 'warroom',
        name: 'warroom',
        meta: { title: '作战室' },
        component: () => import('@/views/WarRoom.vue'),
      },
      {
        path: 'settings',
        name: 'settings',
        meta: { title: '系统设置' },
        component: () => import('@/views/SystemSettings.vue'),
      },
      {
        path: 'arsenal',
        name: 'arsenal',
        meta: { title: '战果数据中心' },
        component: () => import('@/views/Arsenal.vue'),
      },
      {
        path: 'arsenal/:taskId',
        name: 'arsenal-task',
        meta: { title: '战果详情' },
        component: () => import('@/views/Arsenal.vue'),
      },
      {
        path: 'report',
        name: 'report-list',
        meta: { title: '报告导出' },
        component: () => import('@/views/ReportList.vue'),
      },
    ],
  },
]

const router = createRouter({
  history: createWebHistory(),
  routes,
})

export default router

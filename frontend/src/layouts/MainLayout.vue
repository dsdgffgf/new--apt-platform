<script setup lang="ts">
import { ref, computed } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import {
  Fold, Expand, HomeFilled, List, DataBoard,
  Collection, Setting, UserFilled, ArrowDown,
} from '@element-plus/icons-vue'

const router = useRouter()
const route = useRoute()

// ── 侧边栏折叠 ──────────────────────────────────────────────────────
const isCollapse = ref(false)
function toggleSidebar() {
  isCollapse.value = !isCollapse.value
}

// ── 导航菜单 ────────────────────────────────────────────────────────
interface MenuItem {
  path: string
  title: string
  icon: any
}

const menuItems: MenuItem[] = [
  { path: '/dashboard', title: '首页仪表盘',   icon: HomeFilled },
  { path: '/tasks',     title: '任务大厅',     icon: List },
  { path: '/warroom',   title: '作战室',       icon: DataBoard },
  { path: '/arsenal',   title: '战果数据中心', icon: Collection },
  { path: '/settings',  title: '系统设置',     icon: Setting },
]

const activeMenu = computed(() => {
  // 深度匹配当前路由对应的菜单项
  const matched = menuItems.find(item => route.path.startsWith(item.path))
  return matched?.path ?? '/tasks'
})

function onMenuSelect(path: string) {
  router.push(path)
}

// ── 面包屑 ──────────────────────────────────────────────────────────
const breadcrumbs = computed(() => {
  return route.matched
    .filter(r => r.meta?.title)
    .map(r => ({ title: r.meta.title as string, path: r.path }))
})

// ── 用户下拉 ────────────────────────────────────────────────────────
async function onCommand(cmd: string) {
  if (cmd === 'logout') {
    try {
      const { listTokens, revokeToken } = await import('@/api/settings')
      const tokens = await listTokens()
      for (const t of tokens) {
        try { await revokeToken(t.id) } catch { /* best-effort */ }
      }
    } catch { /* RBAC may not be enabled */ }
    localStorage.removeItem('pentest_token')
    location.reload()
  }
}
</script>

<template>
  <div class="ruo-layout">

    <!-- ═══════════ 左侧菜单 ═══════════ -->
    <el-menu
      :default-active="activeMenu"
      :collapse="isCollapse"
      :collapse-transition="false"
      router
      background-color="#ffffff"
      text-color="#303133"
      active-text-color="#409EFF"
      class="ruo-sidebar"
      @select="onMenuSelect"
    >
      <!-- Logo -->
      <div class="ruo-logo">
        <img src="/vite.svg" class="ruo-logo-img" alt="" />
        <span v-show="!isCollapse" class="ruo-logo-title">Pentest</span>
      </div>

      <el-menu-item
        v-for="item in menuItems"
        :key="item.path"
        :index="item.path"
      >
        <el-icon><component :is="item.icon" /></el-icon>
        <template #title>{{ item.title }}</template>
      </el-menu-item>
    </el-menu>

    <!-- ═══════════ 右侧主体 ═══════════ -->
    <div class="ruo-main" :class="{ 'ruo-main--collapsed': isCollapse }">

      <!-- ═══════ 顶部 Header ═══════ -->
      <header class="ruo-header">
        <div class="ruo-header-left">
          <!-- 折叠按钮 -->
          <span class="ruo-hamburger" @click="toggleSidebar">
            <el-icon :size="20"><Fold v-if="!isCollapse" /><Expand v-else /></el-icon>
          </span>

          <!-- 面包屑 -->
          <el-breadcrumb separator="/">
            <el-breadcrumb-item :to="{ path: '/' }">
              <el-icon><HomeFilled /></el-icon>
              <span>首页</span>
            </el-breadcrumb-item>
            <el-breadcrumb-item
              v-for="crumb in breadcrumbs"
              :key="crumb.path"
              :to="{ path: crumb.path }"
            >
              {{ crumb.title }}
            </el-breadcrumb-item>
          </el-breadcrumb>
        </div>

        <div class="ruo-header-right">
          <el-dropdown trigger="click" @command="onCommand">
            <span class="ruo-user">
              <el-icon :size="18"><UserFilled /></el-icon>
              <span class="ruo-user-name">Admin</span>
              <el-icon :size="12"><ArrowDown /></el-icon>
            </span>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item command="logout">退出登录</el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </header>

      <!-- ═══════ 主内容区 ═══════ -->
      <main class="ruo-content">
        <router-view v-slot="{ Component }">
          <transition name="fade" mode="out-in">
            <component :is="Component" />
          </transition>
        </router-view>
      </main>
    </div>
  </div>
</template>

<style scoped>
/* ── 整体布局 ──────────────────────────────────────────────── */
.ruo-layout {
  display: flex;
  height: 100vh;
  overflow: hidden;
  background: #f0f2f5;
}

/* ── 侧边栏 ────────────────────────────────────────────────── */
.ruo-sidebar {
  width: 200px !important;
  flex-shrink: 0;
  border-right: 1px solid #e4e7ed;
  overflow-y: auto;
  overflow-x: hidden;
  transition: width 0.28s;
}
.ruo-sidebar.el-menu--collapse {
  width: 64px !important;
}

/* Logo 区域 */
.ruo-logo {
  display: flex;
  align-items: center;
  height: 50px;
  padding: 0 16px;
  border-bottom: 1px solid #e4e7ed;
  overflow: hidden;
  white-space: nowrap;
}
.ruo-logo-img {
  width: 28px;
  height: 28px;
  flex-shrink: 0;
}
.ruo-logo-title {
  margin-left: 10px;
  font-size: 16px;
  font-weight: 600;
  color: #303133;
}

/* ── 主体区域 ──────────────────────────────────────────────── */
.ruo-main {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-width: 0;
}

/* ── 顶部 Header ───────────────────────────────────────────── */
.ruo-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  height: 50px;
  flex-shrink: 0;
  background: #ffffff;
  border-bottom: 1px solid #e4e7ed;
  padding: 0 16px;
}

.ruo-header-left {
  display: flex;
  align-items: center;
  gap: 8px;
}

.ruo-hamburger {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 36px;
  height: 36px;
  cursor: pointer;
  color: #606266;
  border-radius: 4px;
  transition: background 0.2s;
}
.ruo-hamburger:hover {
  background: #f0f2f5;
  color: #409EFF;
}

.ruo-header-right {
  display: flex;
  align-items: center;
}

.ruo-user {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  color: #606266;
  padding: 4px 8px;
  border-radius: 4px;
  transition: background 0.2s;
}
.ruo-user:hover {
  background: #f0f2f5;
}
.ruo-user-name {
  font-size: 13px;
}

/* ── 主内容区 ───────────────────────────────────────────────── */
.ruo-content {
  flex: 1;
  padding: 15px;
  overflow-y: auto;
  background: #f0f2f5;
}
</style>

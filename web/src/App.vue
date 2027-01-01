<template>
  <div v-if="!session.checked" class="loading">加载中...</div>
  <LoginView v-else-if="!session.authenticated" />
  <div v-else class="layout">
    <header>
      <button class="nav-toggle" aria-label="菜单" :aria-expanded="navOpen" @click="navOpen = !navOpen">
        <span class="burger" :class="{ open: navOpen }"><i></i><i></i><i></i></span>
      </button>
      <h1>anyproxy</h1>
      <nav class="desktop-nav">
        <button
          v-for="t in tabs"
          :key="t.key"
          :class="{ active: current === t.key }"
          @click="go(t.key)"
        >{{ t.label }}</button>
      </nav>
      <div class="header-actions">
        <button class="icon-btn" :title="theme === 'dark' ? '切换浅色' : '切换深色'" @click="toggleTheme">
          {{ theme === 'dark' ? '☀' : '☾' }}
        </button>
        <button class="secondary" @click="doLogout">退出</button>
      </div>
    </header>

    <!-- Mobile drawer menu -->
    <transition name="fade">
      <div v-if="navOpen" class="nav-backdrop" @click="navOpen = false"></div>
    </transition>
    <transition name="slide">
      <aside v-if="navOpen" class="nav-drawer" role="navigation">
        <div class="drawer-head">
          <span class="drawer-title">anyproxy 菜单</span>
          <button class="icon-btn" aria-label="关闭" @click="navOpen = false">✕</button>
        </div>
        <button
          v-for="t in tabs"
          :key="t.key"
          class="drawer-item"
          :class="{ active: current === t.key }"
          @click="go(t.key)"
        >
          <span class="drawer-icon">{{ t.icon }}</span>
          <span>{{ t.label }}</span>
        </button>
        <div class="drawer-foot">
          <button class="icon-btn" @click="toggleTheme">{{ theme === 'dark' ? '☀ 浅色主题' : '☾ 深色主题' }}</button>
          <button class="secondary" @click="doLogout">退出登录</button>
        </div>
      </aside>
    </transition>

    <main>
      <OverviewPanel v-if="current === 'overview'" :state="state" />
      <ForwardsPanel v-else-if="current === 'forwards'" :state="state" @changed="reload" />
      <RateLimitPanel v-else-if="current === 'ratelimits'" :state="state" @changed="reload" />
      <LogsPanel v-else-if="current === 'logs'" />
      <SecurityPanel v-else-if="current === 'security'" :state="state" @changed="reload" />
      <SettingsPanel v-else-if="current === 'settings'" :state="state" @changed="reload" />
    </main>
  </div>
</template>

<script setup>
import { ref, onMounted, onUnmounted, watch } from 'vue'
import { session, checkSession, logout } from '@/stores/session'
import { theme, initTheme, toggleTheme } from '@/stores/theme'
import { api } from '@/api/client'
import LoginView from '@/components/LoginView.vue'
import OverviewPanel from '@/components/OverviewPanel.vue'
import ForwardsPanel from '@/components/ForwardsPanel.vue'
import RateLimitPanel from '@/components/RateLimitPanel.vue'
import LogsPanel from '@/components/LogsPanel.vue'
import SecurityPanel from '@/components/SecurityPanel.vue'
import SettingsPanel from '@/components/SettingsPanel.vue'

const tabs = [
  { key: 'overview', label: '总览', icon: '◎' },
  { key: 'forwards', label: '端口转发 / 负载均衡', icon: '⇄' },
  { key: 'ratelimits', label: '端口限速', icon: '⏱' },
  { key: 'logs', label: '访问日志', icon: '☰' },
  { key: 'security', label: '白名单 / iptables', icon: '⛨' },
  { key: 'settings', label: '系统设置', icon: '⚙' },
]
const current = ref('overview')
const state = ref(null)
const navOpen = ref(false)

function go(key) {
  current.value = key
  navOpen.value = false
}
function onKey(e) {
  if (e.key === 'Escape' && navOpen.value) navOpen.value = false
}

async function reload() {
  try { state.value = await api.state() } catch { /* ignore */ }
}
async function doLogout() {
  navOpen.value = false
  await logout()
}

onMounted(async () => {
  initTheme()
  window.addEventListener('keydown', onKey)
  await checkSession()
  if (session.authenticated) await reload()
})
onUnmounted(() => window.removeEventListener('keydown', onKey))
watch(() => session.authenticated, async (v) => { if (v) await reload() })
</script>

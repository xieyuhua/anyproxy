<template>
  <section>
    <div class="card">
      <h2>代理账号与监听</h2>
      <p class="hint">
        代理监听地址用于 http / socks4 / socks5 / ssh / shadowsocks 共用端口。
        设置账号密码后，HTTP、SOCKS4、SOCKS5、SSH 客户端需使用相同凭据认证；
        留空表示不启用认证（允许匿名访问）。修改后需重启服务生效。
      </p>
      <div class="grid-form">
        <label>代理监听地址 <input v-model="form.proxyListen" placeholder="0.0.0.0:1080" /></label>
        <label>代理用户名 <input v-model="form.proxyUser" placeholder="留空表示不认证" /></label>
        <label>代理密码 <input v-model="form.proxyPass" type="text" placeholder="与用户名同时设置" /></label>
      </div>
      <p class="hint" v-if="form.proxyListen || form.proxyUser">
        完整监听：<code>{{ fullProxyURL }}</code>
      </p>
    </div>

    <div class="card">
      <h2>管理面板设置</h2>
      <div class="grid-form">
        <label>管理面板监听 <input v-model="form.adminListen" placeholder="0.0.0.0:2323" /></label>
        <label>管理员用户名 <input v-model="form.adminUser" /></label>
        <label>管理员密码（留空表示不修改）
          <input v-model="form.adminPass" type="password" autocomplete="new-password" placeholder="输入新密码后保存" />
        </label>
        <label>管理面板允许的 IP (逗号分隔，可空)
          <input v-model="form.adminAllowed" placeholder="127.0.0.1" />
        </label>
        <label>访问日志容量 <input v-model.number="form.logCap" type="number" min="100" /></label>
        <label>转发拨号超时 (ms) <input v-model.number="form.dialTimeout" type="number" min="100" /></label>
      </div>
      <div class="actions">
        <button @click="save">保存设置</button>
      </div>
      <p class="hint">{{ result }}</p>
    </div>
  </section>
</template>

<script setup>
import { reactive, ref, computed, watch, onMounted } from 'vue'
import { api } from '@/api/client'
import { splitList } from '@/utils/format'

const props = defineProps({ state: { type: Object, default: null } })
const emit = defineEmits(['changed'])

const form = reactive({
  proxyListen: '',
  proxyUser: '',
  proxyPass: '',
  adminListen: '',
  adminUser: '',
  adminPass: '',
  adminAllowed: '',
  logCap: 2000,
  dialTimeout: 5000,
})
const result = ref('')

const fullProxyURL = computed(() => {
  const listen = (form.proxyListen || '').trim()
  const u = (form.proxyUser || '').trim()
  const p = form.proxyPass || ''
  if (!u && !p) return listen
  return `${encodeURIComponent(u)}${p ? ':' + encodeURIComponent(p) : ''}@${listen}`
})

function splitProxy(raw) {
  let s = (raw || '').trim()
  const i = s.lastIndexOf('://')
  if (i >= 0) s = s.slice(i + 3)
  const at = s.lastIndexOf('@')
  if (at < 0) return { listen: s, user: '', pass: '' }
  const cred = s.slice(0, at)
  const listen = s.slice(at + 1)
  const idx = cred.indexOf(':')
  let user = cred, pass = ''
  if (idx >= 0) {
    user = cred.slice(0, idx)
    pass = cred.slice(idx + 1)
  }
  try { user = decodeURIComponent(user) } catch { /* ignore */ }
  try { pass = decodeURIComponent(pass) } catch { /* ignore */ }
  return { listen, user, pass }
}

function syncFromState() {
  const cfg = props.state?.config
  if (!cfg) return
  const p = splitProxy(cfg.proxyURL)
  form.proxyListen = p.listen
  form.proxyUser = p.user
  form.proxyPass = p.pass
  form.adminListen = cfg.admin?.listen || ''
  form.adminUser = cfg.admin?.username || ''
  form.adminPass = ''

  form.adminAllowed = (cfg.admin?.allowedIP || []).join(',')
  form.logCap = cfg.accessLogCapacity || 2000
  form.dialTimeout = cfg.dialTimeoutMs || 5000
}

async function save() {
  try {
    const cfg = await api.config()
    cfg.proxyURL = fullProxyURL.value
    cfg.admin = cfg.admin || {}
    cfg.admin.listen = form.adminListen.trim()
    cfg.admin.username = form.adminUser.trim()
    if (form.adminPass) cfg.admin.password = form.adminPass
    cfg.admin.allowedIP = splitList(form.adminAllowed)
    cfg.accessLogCapacity = form.logCap || 2000
    cfg.dialTimeoutMs = form.dialTimeout || 5000
    const res = await api.saveConfig(cfg)
    result.value = res.restartRequired
      ? '已保存。监听地址/代理或管理账号修改需要重启服务生效。'
      : '已保存并生效。'
    emit('changed')
  } catch (err) {
    result.value = '保存失败: ' + err.message
  }
}

onMounted(syncFromState)
watch(() => props.state, syncFromState)
</script>

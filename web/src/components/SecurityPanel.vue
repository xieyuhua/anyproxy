<template>
  <section>
    <div class="card">
      <h2>iptables / ipset 拦截（封禁 IP）</h2>
      <p class="hint">封禁的 IP/CIDR 写入 ipset anyproxy_block，对代理监听端口和所有转发端口生效；临时封禁到期自动解封。未安装 iptables/ipset 时仅存储在配置中。</p>
      <div class="inline-form">
        <label>IP / CIDR <input v-model="blockIp" placeholder="1.2.3.4 或 10.0.0.0/24" /></label>
        <label>封禁时长(秒, 0=永久)
          <input v-model.number="timeoutSec" type="number" min="0" style="width:140px" />
        </label>
        <button class="danger" @click="doBlock">封禁</button>
        <button class="secondary" @click="doUnblockAll">全部解封</button>
      </div>
      <div v-if="blocked.length" class="table-wrap" style="margin-top:12px">
        <table v-label>
          <thead><tr><th>IP / CIDR</th><th>剩余时间(秒)</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="e in blocked" :key="e.entry">
              <td class="mono">{{ e.entry }}</td>
              <td>{{ e.timeout ? e.timeout : '永久' }}</td>
              <td><button class="small secondary" @click="doUnblock(e.entry)">解封</button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="hint" style="margin-top:12px">当前没有封禁的 IP</p>
    </div>

    <div class="card">
      <h2>白名单 / 黑名单 / 访问限制</h2>
      <p class="hint">
        作用于代理监听端口（{{ listenAddr || 'proxy' }}）和全部转发端口。
        每行一条，格式：IP 或 CIDR 备注（也可以 # 分隔备注，例如 192.168.1.0/24 公司内网）。备注仅用于说明，不参与匹配。
        白名单为空表示允许所有；黑名单优先于白名单。
      </p>
      <div class="two-col">
        <label>白名单（允许访问）
          <textarea v-model="whiteText" rows="8" placeholder="192.168.1.0/24 公司内网"></textarea>
        </label>
        <label>黑名单（拦截）
          <textarea v-model="blockedText" rows="8" placeholder="10.0.0.9 恶意扫描"></textarea>
        </label>
      </div>
      <div class="grid-form" style="margin-top:12px">
        <label>每 IP 最大并发连接 (0=不限)
          <input v-model.number="maxConns" type="number" min="0" />
        </label>
        <label>全局单连接限速 (KB/s, 0=不限)
          <input v-model.number="rateLimit" type="number" min="0" />
        </label>
      </div>
      <div class="actions">
        <button @click="save">保存并应用</button>
        <button class="secondary" @click="applyIptables">应用到 iptables</button>
        <button class="danger" @click="resetIptables">清除 iptables 规则</button>
      </div>
      <p class="hint">{{ iptablesStatus }}</p>
    </div>
    <pre class="card code">{{ iptablesRules }}</pre>
  </section>
</template>

<script setup>
import { ref, computed, watch, onMounted } from 'vue'
import { api } from '@/api/client'
import { splitLines } from '@/utils/format'

const props = defineProps({ state: { type: Object, default: null } })
const emit = defineEmits(['changed'])

const blockIp = ref('')
const timeoutSec = ref(0)
const blocked = ref([])
const whiteText = ref('')
const blockedText = ref('')
const maxConns = ref(0)
const rateLimit = ref(0)
const iptablesStatus = ref('')
const iptablesRules = ref('')

const listenAddr = computed(() => props.state?.config?.proxyURL || '')

function syncFromState() {
  const cfg = props.state?.config
  if (!cfg) return
  whiteText.value = (cfg.whitelist || []).join('\n')
  blockedText.value = (cfg.blocked || []).join('\n')
  maxConns.value = cfg.maxConnsPerIP || 0
  rateLimit.value = cfg.rateLimitKBps || 0
}

async function loadIptables() {
  try {
    const data = await api.iptables()
    if (!data.available) {
      iptablesStatus.value = 'iptables/ipset 在当前平台不可用（仅 Linux 支持），封禁记录仍会保存到配置。'
      iptablesRules.value = ''
    } else {
      iptablesStatus.value = '当前 iptables 规则：'
      iptablesRules.value = data.status || '(无)'
    }
    blocked.value = data.blocked || []
  } catch (err) {
    iptablesStatus.value = '获取 iptables 状态失败: ' + err.message
  }
}

async function doBlock() {
  const ip = blockIp.value.trim()
  if (!ip) return
  try {
    await api.blockIp(ip, timeoutSec.value || 0)
    blockIp.value = ''
    await loadIptables()
    emit('changed')
  } catch (err) { alert('封禁失败: ' + err.message) }
}
async function doUnblock(ip) {
  try {
    await api.unblockIp(ip)
    await loadIptables()
    emit('changed')
  } catch (err) { alert('解封失败: ' + err.message) }
}
async function doUnblockAll() {
  if (!confirm('确认解封所有 IP?')) return
  try {
    await api.clearIptables()
    await loadIptables()
    emit('changed')
  } catch (err) { alert('操作失败: ' + err.message) }
}
async function save() {
  try {
    const cfg = await api.config()
    cfg.whitelist = splitLines(whiteText.value)
    cfg.blocked = splitLines(blockedText.value)
    cfg.maxConnsPerIP = maxConns.value || 0
    cfg.rateLimitKBps = rateLimit.value || 0
    await api.saveConfig(cfg)
    alert('已保存并应用')
    emit('changed')
    await loadIptables()
  } catch (err) { alert('保存失败: ' + err.message) }
}
async function applyIptables() {
  try {
    await api.iptablesApply()
    await loadIptables()
    alert('iptables 规则已应用')
  } catch (err) { alert('应用失败: ' + err.message) }
}
async function resetIptables() {
  if (!confirm('确认清除 anyproxy 的 iptables 规则?')) return
  try {
    await api.iptablesReset()
    await loadIptables()
  } catch (err) { alert('清除失败: ' + err.message) }
}

onMounted(() => { syncFromState(); loadIptables() })
watch(() => props.state, syncFromState)
</script>

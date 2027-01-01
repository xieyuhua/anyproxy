<template>
  <section>
    <div class="card">
      <h2>端口限流规则 <span class="hint">（iptables 独立链 {{ CHAIN }}，通过 INPUT 跳转接入）</span></h2>
      <p class="hint">
        与 HAProxy 限流一致：<b>rate</b> 全局限速（包/秒）、<b>hashlimit</b> 按源 IP 限速、<b>connlimit</b> 按源 IP 并发连接数；
        超出限制后按 <b>DROP</b> 丢弃或 <b>REJECT</b> 拒绝，突发值默认 2×速率。
        同一端口同一协议只能配置一条规则。
      </p>

      <div v-if="status && !status.available" class="hint warn" style="margin-bottom:12px">
        {{ status.error || '当前系统不支持 iptables（仅 Linux 支持）；规则仍可保存，应用到 iptables 需在 Linux 上以 root 运行。' }}
      </div>

      <div v-for="(r, idx) in rules" :key="r.id" class="rule-card" :class="{ disabled: !r.enabled }">
        <div class="rule-head">
          <div class="rule-head-left">
            <span class="rule-no">规则 {{ idx + 1 }}</span>
            <input v-model="r.name" placeholder="规则名称，例如 web-api" />
            <span v-if="r.enabled" class="badge ok">已启用</span>
            <span v-else class="badge">已停用</span>
          </div>
          <div class="rule-head-right">
            <label class="check"><input type="checkbox" v-model="r.enabled" /> 启用</label>
            <button class="small danger" @click="removeRule(idx)">删除</button>
          </div>
        </div>

        <div class="rule-body">
          <label>协议 / 端口
            <div class="field-row">
              <select v-model="r.protocol">
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
              <input v-model.number="r.port" type="number" min="1" max="65535" style="width:110px" />
            </div>
          </label>

          <label>限流方式
            <select v-model="r.mode">
              <option value="rate">rate · 全局限速</option>
              <option value="hashlimit">hashlimit · 按源 IP 限速</option>
              <option value="connlimit">connlimit · 按源 IP 连接数</option>
            </select>
          </label>

          <label v-if="r.mode !== 'connlimit'">速率（包/秒）
            <input v-model.number="r.rate" type="number" min="1" max="1000000" style="width:120px" />
          </label>

          <label v-if="r.mode === 'connlimit'">最大并发连接数（每 IP）
            <input v-model.number="r.connLimit" type="number" min="1" max="1000000" style="width:120px" />
          </label>

          <label v-if="r.mode !== 'connlimit'">突发值（0=默认 2×速率）
            <input v-model.number="r.burst" type="number" min="0" max="1000000" style="width:120px" />
          </label>

          <label>超出后动作
            <select v-model="r.action">
              <option value="drop">DROP 丢弃</option>
              <option value="reject">REJECT 拒绝</option>
            </select>
          </label>
        </div>

        <div class="rule-flow">
          <span class="flow-chip listen">{{ r.protocol.toUpperCase() }}:{{ r.port }}</span>
          <span class="flow-arrow">→</span>
          <span class="flow-chip limit">{{ describeRule(r) }}</span>
          <span class="flow-mode" :class="r.action">{{ r.action.toUpperCase() }}</span>
        </div>
      </div>

      <p v-if="!rules.length" class="hint">暂无限流规则</p>

      <div class="actions">
        <button class="secondary" @click="addRule">添加限流规则</button>
        <button class="secondary" @click="openPreview">预览脚本</button>
        <button class="secondary" @click="saveOnly">保存规则</button>
        <button @click="applyNow">保存并应用到 iptables</button>
        <button class="danger" @click="clearActive">清空 iptables 规则</button>
      </div>
    </div>

    <div class="card">
      <h2>当前生效的 iptables 规则 <span class="hint">链路 {{ CHAIN }}</span></h2>
      <div v-if="activeRules.length" class="code">
        <div v-for="(line, i) in activeRules" :key="i">{{ line }}</div>
      </div>
      <p v-else class="hint">当前系统未生效任何限流规则</p>
    </div>

    <div v-if="preview" class="card">
      <h2>iptables 限流脚本预览</h2>
      <pre class="code">{{ previewContent }}</pre>
      <div class="actions"><button class="secondary" @click="preview = false">关闭</button></div>
    </div>
  </section>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { api } from '@/api/client'

const CHAIN = 'ANYPROXY_LIMIT'
const rules = ref([])
const activeRules = ref([])
const status = ref(null)
const preview = ref(false)
const previewContent = ref('')

function newId() {
  return 'l' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6)
}

function normalizeRule(r) {
  return {
    id: r.id || newId(),
    name: r.name || '',
    protocol: r.protocol || 'tcp',
    port: r.port || 8080,
    mode: r.mode || 'rate',
    rate: r.rate || 100,
    burst: r.burst || 0,
    connLimit: r.connLimit || 10,
    action: r.action || 'drop',
    enabled: r.enabled !== false,
  }
}

function describeRule(r) {
  if (r.mode === 'connlimit') return `每 IP 最多 ${r.connLimit} 连接`
  const burst = r.burst > 0 ? r.burst : (r.rate || 0) * 2
  const prefix = r.mode === 'hashlimit' ? '每 IP ' : ''
  return `${prefix}${r.rate} 包/秒 (突发 ${burst})`
}

function addRule() {
  rules.value.push(normalizeRule({ name: '', port: 8080, mode: 'rate', rate: 100 }))
}
function removeRule(i) {
  rules.value.splice(i, 1)
}

function payload() {
  return rules.value.map((r) => ({
    id: r.id,
    name: (r.name || '').trim(),
    protocol: r.protocol || 'tcp',
    port: Number(r.port) || 0,
    mode: r.mode || 'rate',
    rate: r.mode === 'connlimit' ? 0 : Number(r.rate) || 0,
    burst: r.mode === 'connlimit' ? 0 : Number(r.burst) || 0,
    connLimit: r.mode === 'connlimit' ? Number(r.connLimit) || 0 : 0,
    action: r.action || 'drop',
    enabled: !!r.enabled,
  }))
}

async function loadRules() {
  try {
    const list = await api.portLimits()
    rules.value = (list || []).map(normalizeRule)
  } catch { /* ignore */ }
}
async function loadActive() {
  try {
    const res = await api.activePortLimits()
    status.value = { available: res.available, error: res.error }
    activeRules.value = res.rules || []
  } catch (err) {
    status.value = { available: false, error: err.message }
    activeRules.value = []
  }
}
async function openPreview() {
  preview.value = true
  previewContent.value = '生成中...'
  try {
    const res = await api.previewPortLimits(payload())
    previewContent.value = res.script || ''
  } catch (err) {
    previewContent.value = '生成失败: ' + err.message
  }
}
async function saveOnly() {
  try {
    const res = await api.savePortLimits(payload())
    rules.value = (res.limits || []).map(normalizeRule)
    alert('规则已保存（尚未写入 iptables）')
  } catch (err) { alert('保存失败: ' + err.message) }
}
async function applyNow() {
  if (!confirm('将保存规则并写入系统 iptables 独立链 ' + CHAIN + '，确定继续？')) return
  try {
    const res = await api.applyPortLimits(payload())
    activeRules.value = res.active || []
    alert('已写入 iptables，共 ' + (res.applied || 0) + ' 条规则行')
  } catch (err) { alert('应用失败: ' + err.message) }
}
async function clearActive() {
  if (!confirm('确认清空 iptables 限流规则？')) return
  try {
    await api.applyPortLimits([])
    rules.value = []
    activeRules.value = []
  } catch (err) { alert('清空失败: ' + err.message) }
}

onMounted(async () => { await loadRules(); await loadActive() })
</script>

<style scoped>
.rule-card { border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; margin-bottom: 12px; background: var(--panel); }
.rule-card.disabled { opacity: .65; }
.rule-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
.rule-head-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.rule-head-right { display: flex; align-items: center; gap: 10px; }
.rule-no { font-weight: 600; }
.rule-body { display: flex; gap: 14px; flex-wrap: wrap; }
.rule-body label { min-width: 150px; }
.field-row { display: flex; gap: 6px; align-items: center; }
.rule-flow { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-top: 10px; padding-top: 8px; border-top: 1px dashed var(--border); }
.flow-chip { padding: 2px 8px; border-radius: 4px; font-size: 12px; font-family: ui-monospace, Consolas, monospace; background: var(--panel-alt); border: 1px solid var(--border); }
.flow-chip.listen { color: var(--accent); }
.flow-chip.limit { color: var(--warn); }
.flow-arrow { color: var(--muted); }
.flow-mode { margin-left: auto; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 3px; }
.flow-mode.drop { color: var(--danger); border: 1px solid var(--danger); }
.flow-mode.reject { color: var(--warn); border: 1px solid var(--warn); }
@media (max-width: 640px) {
  .rule-body { flex-direction: column; }
  .rule-body label { width: 100%; }
  .field-row { flex-wrap: wrap; }
  .flow-mode { margin-left: 0; }
}
</style>

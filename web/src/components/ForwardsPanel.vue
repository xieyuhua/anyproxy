<template>
  <section>
    <h2>转发规则</h2>
    <form class="card grid-form" @submit.prevent="save">
      <label>名称 <input v-model="form.name" placeholder="web" /></label>
      <label>监听 <input v-model="form.listen" placeholder="0.0.0.0:9000" required /></label>
      <label>目标 (逗号分隔，可多个)
        <input v-model="form.targets" placeholder="127.0.0.1:8080,127.0.0.1:8081" required />
      </label>
      <label>策略
        <select v-model="form.strategy">
          <option value="roundrobin">轮询 roundrobin</option>
          <option value="leastconn">最少连接 leastconn</option>
          <option value="random">随机 random</option>
        </select>
      </label>
      <label>单连接限速 (KB/s, 0=继承全局)
        <input v-model.number="form.rateLimitKBps" type="number" min="0" />
      </label>
      <label>规则白名单 (可选, 逗号分隔 IP/CIDR，可带备注)
        <input v-model="form.whitelist" placeholder="192.168.1.0/24 公司内网" />
      </label>
      <label>规则并发连接上限 (0=不限)
        <input v-model.number="form.maxConns" type="number" min="0" />
      </label>
      <label>健康检查间隔 (秒)
        <input v-model.number="form.checkIntervalSec" type="number" min="1" />
      </label>
      <label>失败阈值 (次)
        <input v-model.number="form.failThreshold" type="number" min="1" />
      </label>
      <label>摘除冷却 (秒)
        <input v-model.number="form.failTimeoutSec" type="number" min="1" />
      </label>
      <label class="check"><input type="checkbox" v-model="form.healthCheck" /> 主动健康检查 (TCP 探测)</label>
      <label class="check"><input type="checkbox" v-model="form.enabled" /> 启用</label>
      <div class="actions">
        <button type="submit">保存规则</button>
        <button type="button" class="secondary" @click="resetForm">清空</button>
      </div>
    </form>
    <div v-if="rules.length" class="table-wrap">
      <table v-label>
        <thead>
          <tr><th>名称</th><th>监听</th><th>目标</th><th>策略</th><th>限速</th><th>并发上限</th><th>白名单</th><th>健康检查</th><th>状态</th><th>操作</th></tr>
        </thead>
        <tbody>
          <tr v-for="r in rules" :key="r.listen">
            <td>{{ r.name }}</td>
            <td class="mono">{{ r.listen }}</td>
            <td class="mono"><span v-for="t in r.targets" :key="t">{{ t }}<br /></span></td>
            <td>{{ r.strategy || 'roundrobin' }}</td>
            <td>{{ r.rateLimitKBps ? r.rateLimitKBps + ' KB/s' : '继承' }}</td>
            <td>{{ r.maxConns || '不限' }}</td>
            <td class="mono">{{ (r.whitelist || []).join(', ') }}</td>
            <td>
              <span v-if="r.healthCheck" class="badge ok">主动 {{ r.checkIntervalSec || 5 }}s</span>
              <span v-else class="badge">被动</span>
            </td>
            <td>
              <span v-if="r.enabled === false" class="badge deny">停用</span>
              <span v-else class="badge ok">启用</span>
            </td>
            <td>
              <button class="small secondary" @click="edit(r)">编辑</button>
              <button class="small danger" @click="remove(r)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="hint">暂无转发规则</p>
  </section>
</template>

<script setup>
import { reactive, computed } from 'vue'
import { api } from '@/api/client'
import { splitLines } from '@/utils/format'

const props = defineProps({ state: { type: Object, default: null } })
const emit = defineEmits(['changed'])

const form = reactive({
  name: '',
  listen: '',
  targets: '',
  strategy: 'roundrobin',
  rateLimitKBps: 0,
  whitelist: '',
  maxConns: 0,
  healthCheck: false,
  checkIntervalSec: 5,
  failThreshold: 2,
  failTimeoutSec: 10,
  enabled: true,
})
const rules = computed(() => props.state?.config?.forwards || [])

function resetForm() {
  Object.assign(form, {
    name: '',
    listen: '',
    targets: '',
    strategy: 'roundrobin',
    rateLimitKBps: 0,
    whitelist: '',
    maxConns: 0,
    healthCheck: false,
    checkIntervalSec: 5,
    failThreshold: 2,
    failTimeoutSec: 10,
    enabled: true,
  })
}
function edit(r) {
  Object.assign(form, {
    name: r.name || '',
    listen: r.listen || '',
    targets: (r.targets || []).join(','),
    strategy: r.strategy || 'roundrobin',
    rateLimitKBps: r.rateLimitKBps || 0,
    whitelist: (r.whitelist || []).join(','),
    maxConns: r.maxConns || 0,
    healthCheck: !!r.healthCheck,
    checkIntervalSec: r.checkIntervalSec || 5,
    failThreshold: r.failThreshold || 2,
    failTimeoutSec: r.failTimeoutSec || 10,
    enabled: r.enabled !== false,
  })
  window.scrollTo({ top: 0, behavior: 'smooth' })
}
async function save() {
  const rule = {
    name: form.name.trim(),
    listen: form.listen.trim(),
    targets: splitLines(form.targets),
    strategy: form.strategy,
    rateLimitKBps: form.rateLimitKBps || 0,
    whitelist: splitLines(form.whitelist),
    maxConns: form.maxConns || 0,
    healthCheck: form.healthCheck,
    checkIntervalSec: form.checkIntervalSec || 5,
    failThreshold: form.failThreshold || 2,
    failTimeoutSec: form.failTimeoutSec || 10,
    enabled: form.enabled,
  }
  try {
    await api.saveForward(rule)
    resetForm()
    emit('changed')
  } catch (err) { alert('保存失败: ' + err.message) }
}
async function remove(r) {
  if (!confirm(`确认删除转发规则 ${r.listen} ?`)) return
  try {
    await api.deleteForward(r.listen)
    emit('changed')
  } catch (err) { alert('删除失败: ' + err.message) }
}
</script>

<template>
  <section>
    <div class="stat-grid" v-if="state">
      <div class="stat" v-for="c in cards" :key="c[0]">
        <div class="label">{{ c[0] }}</div>
        <div class="value">{{ c[1] }}</div>
      </div>
    </div>

    <h2>端口映射关系</h2>
    <div v-if="portMap.length" class="table-wrap">
      <table v-label>
        <thead>
          <tr><th>类型</th><th>名称</th><th>监听</th><th>目标 / 说明</th><th>限速</th><th>白名单</th><th>状态</th></tr>
        </thead>
        <tbody>
          <tr v-for="(m, i) in portMap" :key="i">
            <td><span class="badge" :class="kindClass(m.kind)">{{ kindLabel(m.kind) }}</span></td>
            <td>{{ m.name || '-' }}</td>
            <td class="mono">{{ m.listen }}</td>
            <td class="mono">
              <template v-if="m.targets && m.targets.length">
                <span v-for="t in m.targets" :key="t">{{ t }}<br /></span>
              </template>
              <span v-else>-</span>
            </td>
            <td>{{ m.rateLimitKBps ? m.rateLimitKBps + ' KB/s' : '不限' }}</td>
            <td class="mono">{{ (m.whitelist || []).join(', ') || '全部' }}</td>
            <td>
              <span v-if="m.enabled" class="badge ok">启用</span>
              <span v-else class="badge deny">停用</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="hint">暂无端口映射</p>

    <h2>当前活跃连接 <span class="hint">({{ live.length }})</span></h2>
    <div v-if="live.length" class="table-wrap">
      <table v-label>
        <thead>
          <tr><th>类型</th><th>来源</th><th>监听</th><th>目标</th><th>规则</th><th>已持续</th><th>入/出</th></tr>
        </thead>
        <tbody>
          <tr v-for="c in live" :key="c.id">
            <td><span class="badge" :class="kindClass(c.kind)">{{ kindLabel(c.kind) }}</span></td>
            <td class="mono">{{ c.remote }}</td>
            <td class="mono">{{ c.listen }}</td>
            <td class="mono">{{ c.target || '-' }}</td>
            <td>{{ c.rule || '-' }}</td>
            <td class="mono">{{ formatMs(c.durationMs) }}</td>
            <td class="mono">{{ formatBytes(c.bytesIn) }} / {{ formatBytes(c.bytesOut) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="hint">当前没有活跃连接</p>

    <h2>转发规则状态</h2>
    <div v-if="stats.length" class="table-wrap">
      <table v-label>
        <thead>
          <tr><th>名称</th><th>监听</th><th>目标</th><th>策略</th><th>限速</th><th>活跃</th><th>接受</th><th>拒绝</th><th>限流拒绝</th><th>入流量</th><th>出流量</th></tr>
        </thead>
        <tbody>
          <tr v-for="s in stats" :key="s.listen">
            <td>{{ s.name }}</td>
            <td class="mono">{{ s.listen }}</td>
            <td class="mono">
              <span v-for="(t, i) in s.targets" :key="t">
                {{ t }}
                <span v-if="s.targetStatus && s.targetStatus[i] && !s.targetStatus[i].healthy" class="badge deny">摘除</span>
                <br />
              </span>
            </td>
            <td>{{ s.strategy }}</td>
            <td>{{ s.rateLimitKBps ? s.rateLimitKBps + ' KB/s' : '不限' }}</td>
            <td>{{ s.active }}</td>
            <td>{{ s.accepted }}</td>
            <td>{{ s.rejected }}</td>
            <td>{{ s.limited || 0 }}</td>
            <td>{{ formatBytes(s.bytesIn) }}</td>
            <td>{{ formatBytes(s.bytesOut) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="hint">暂无运行中的转发规则</p>
  </section>
</template>

<script setup>
import { computed } from 'vue'
import { formatBytes, formatDuration } from '@/utils/format'

const props = defineProps({ state: { type: Object, default: null } })
const stats = computed(() => props.state?.forwardStats || [])
const live = computed(() => props.state?.activeList || [])
const portMap = computed(() => props.state?.portMap || [])

function kindLabel(k) {
  return { proxy: '代理', forward: '转发', admin: '管理' }[k] || k
}
function kindClass(k) {
  return { proxy: 'ok', forward: '', admin: 'error' }[k] || ''
}
function formatMs(ms) {
  ms = Number(ms || 0)
  if (ms < 1000) return `${ms.toFixed(0)}ms`
  const s = ms / 1000
  if (s < 60) return `${s.toFixed(1)}s`
  const m = Math.floor(s / 60)
  return `${m}m ${Math.floor(s % 60)}s`
}

const cards = computed(() => {
  const st = props.state
  if (!st) return []
  const active = stats.value.reduce((a, s) => a + (s.active || 0), 0)
  const total = stats.value.reduce((a, s) => a + (s.accepted || 0), 0)
  return [
    ['运行时间', formatDuration(st.uptimeSeconds)],
    ['当前活跃连接', live.value.length || active],
    ['转发已接受连接', total],
    ['代理活跃连接', st.activeConns],
    ['访问日志条数', st.accessLogTotal],
    ['操作系统', st.goos],
    ['iptables', st.iptablesAvail ? '可用' : '不可用'],
    ['监听端口', (st.listenPorts || []).join(', ') || '-'],
  ]
})
</script>

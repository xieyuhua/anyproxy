<template>
  <section>
    <div class="toolbar">
      <label>最多显示
        <input v-model.number="limit" type="number" min="10" max="5000" @change="load" />
      </label>
      <label class="check"><input v-model="auto" type="checkbox" /> 自动刷新</label>
      <button @click="load">刷新</button>
      <button class="danger" @click="clear">清空</button>
    </div>
    <div v-if="entries.length" class="table-wrap">
      <table v-label>
        <thead>
          <tr><th>时间</th><th>来源</th><th>类型</th><th>监听/Rule</th><th>目标</th><th>结果</th><th>入/出</th><th>耗时</th><th>错误</th></tr>
        </thead>
        <tbody>
          <tr v-for="(e, i) in entries" :key="i">
            <td class="mono">{{ formatTime(e.time) }}</td>
            <td class="mono">{{ e.remote }}</td>
            <td>{{ e.proto || '' }}</td>
            <td class="mono">{{ e.rule ? e.rule + ' / ' : '' }}{{ e.listener }}</td>
            <td class="mono">{{ e.target || '' }}</td>
            <td><span class="badge" :class="e.action">{{ e.action }}</span></td>
            <td class="mono">{{ formatBytes(e.bytesIn) }} / {{ formatBytes(e.bytesOut) }}</td>
            <td class="mono">{{ formatElapsed(e.durationMs) }}</td>
            <td class="mono err">{{ e.error || '' }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="hint">暂无访问日志</p>
  </section>
</template>

<script setup>
import { ref, watch, onMounted, onUnmounted } from 'vue'
import { api } from '@/api/client'
import { formatBytes, formatTime, formatElapsed } from '@/utils/format'

const entries = ref([])
const limit = ref(200)
const auto = ref(true)
let timer = null

async function load() {
  try {
    const data = await api.logs(limit.value || 200)
    entries.value = data.entries || []
  } catch { /* ignore */ }
}
async function clear() {
  if (!confirm('确认清空访问日志?')) return
  try { await api.clearLogs(); await load() } catch { /* ignore */ }
}
function start() {
  stop()
  if (auto.value) timer = setInterval(load, 3000)
}
function stop() { if (timer) { clearInterval(timer); timer = null } }

onMounted(() => { load(); start() })
onUnmounted(stop)
watch(auto, start)
</script>

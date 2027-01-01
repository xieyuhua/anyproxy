export function formatBytes(n) {
  n = Number(n || 0)
  if (n < 1024) return `${n} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let i = -1
  do { n /= 1024; i++ } while (n >= 1024 && i < units.length - 1)
  return `${n.toFixed(1)} ${units[i]}`
}

export function formatDuration(sec) {
  sec = Number(sec || 0)
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const s = sec % 60
  if (d) return `${d}d ${h}h ${m}m`
  if (h) return `${h}h ${m}m`
  if (m) return `${m}m ${s}s`
  return `${s}s`
}

// formatElapsed formats a millisecond duration in a compact, human readable
// form: 0.8ms, 32ms, 3.5s, 2m 5s, 1h 3m.
export function formatElapsed(ms) {
  const v = Number(ms || 0)
  if (!isFinite(v) || v <= 0) return '0ms'
  if (v < 1) return `${v.toFixed(2)}ms`
  if (v < 10) return `${v.toFixed(1)}ms`
  if (v < 1000) return `${Math.round(v)}ms`
  if (v < 10000) return `${(v / 1000).toFixed(1)}s`
  if (v < 60000) {
    const s = Math.round(v / 1000)
    return s >= 60 ? '1m' : `${s}s`
  }
  if (v < 3600000) {
    const total = Math.round(v / 1000)
    const m = Math.floor(total / 60)
    const s = total % 60
    if (m >= 60) return '1h'
    return s ? `${m}m ${s}s` : `${m}m`
  }
  const total = Math.round(v / 60000)
  const h = Math.floor(total / 60)
  const m = total % 60
  return m ? `${h}h ${m}m` : `${h}h`
}

export function formatTime(t) {
  if (!t) return ''
  return new Date(t).toLocaleString()
}

export function splitList(s) {
  return String(s || '').split(/[\n,]/).map((x) => x.trim()).filter(Boolean)
}

export function splitLines(s) {
  return splitList(s)
}

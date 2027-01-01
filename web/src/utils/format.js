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

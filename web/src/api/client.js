// Minimal JSON API client with automatic 401 handling.
let unauthorizedHandler = null

export function onUnauthorized(fn) {
  unauthorizedHandler = fn
}

async function request(path, options = {}) {
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
  })
  let data = null
  try { data = await res.json() } catch { /* no body */ }
  if (res.status === 401 && unauthorizedHandler) unauthorizedHandler()
  if (!res.ok) {
    const err = new Error((data && data.error) || `HTTP ${res.status}`)
    err.status = res.status
    throw err
  }
  return data
}

export const api = {
  login: (username, password) =>
    request('/api/login', { method: 'POST', body: JSON.stringify({ username, password }) }),
  logout: () => request('/api/logout', { method: 'POST' }),
  state: () => request('/api/state'),
  config: () => request('/api/config'),
  saveConfig: (cfg) => request('/api/config', { method: 'PUT', body: JSON.stringify(cfg) }),
  forwards: () => request('/api/forwards'),
  saveForward: (rule) => request('/api/forwards', { method: 'POST', body: JSON.stringify(rule) }),
  deleteForward: (listen) =>
    request('/api/forwards/' + encodeURIComponent(listen), { method: 'DELETE' }),
  logs: (limit = 200) => request('/api/logs?limit=' + encodeURIComponent(limit)),
  clearLogs: () => request('/api/logs', { method: 'DELETE' }),
  iptables: () => request('/api/iptables'),
  iptablesApply: () => request('/api/iptables/apply', { method: 'POST' }),
  iptablesReset: () => request('/api/iptables/reset', { method: 'POST' }),
  portLimits: () => request('/api/portlimits'),
  savePortLimits: (limits) => request('/api/portlimits', { method: 'PUT', body: JSON.stringify({ limits }) }),
  previewPortLimits: (limits) => request('/api/portlimits/preview', { method: 'POST', body: JSON.stringify({ limits }) }),
  applyPortLimits: (limits) => request('/api/portlimits/apply', { method: 'POST', body: JSON.stringify({ limits }) }),
  activePortLimits: () => request('/api/portlimits/active'),
  blockIp: (ip, timeoutSec) =>
    request('/api/iptables/block', { method: 'POST', body: JSON.stringify({ ip, timeoutSec }) }),
  unblockIp: (ip) =>
    request('/api/iptables/unblock', { method: 'POST', body: JSON.stringify({ ip }) }),
  clearIptables: () => request('/api/iptables/clear', { method: 'POST' }),
}

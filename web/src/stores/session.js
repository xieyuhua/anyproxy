import { reactive } from 'vue'
import { api, onUnauthorized } from '@/api/client'

export const session = reactive({
  authenticated: false,
  checked: false,
  error: '',
})

onUnauthorized(() => {
  session.authenticated = false
})

export async function checkSession() {
  try {
    await api.state()
    session.authenticated = true
  } catch {
    session.authenticated = false
  } finally {
    session.checked = true
  }
}

export async function login(username, password) {
  session.error = ''
  try {
    await api.login(username, password)
    session.authenticated = true
    return true
  } catch (err) {
    session.error = err.message || '登录失败'
    return false
  }
}

export async function logout() {
  try { await api.logout() } catch { /* ignore */ }
  session.authenticated = false
}

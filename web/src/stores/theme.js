import { ref, watch } from 'vue'

const STORAGE_KEY = 'anyproxy-theme'

export const theme = ref('dark')

export function initTheme() {
  const saved = localStorage.getItem(STORAGE_KEY)
  if (saved === 'light' || saved === 'dark') theme.value = saved
  apply()
}

export function toggleTheme() {
  theme.value = theme.value === 'dark' ? 'light' : 'dark'
}

function apply() {
  document.documentElement.dataset.theme = theme.value
  localStorage.setItem(STORAGE_KEY, theme.value)
}

watch(theme, apply)

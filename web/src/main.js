import { createApp } from 'vue'
import App from './App.vue'
import './style.css'

// v-label: on narrow screens, copy the matching table header text into
// td[data-label] so each cell can render as a key/value row.
const app = createApp(App)
app.directive('label', {
  mounted(el) {
    const table = el.closest('table')
    if (!table) return
    const headers = [...table.querySelectorAll('thead th')].map((th) => th.textContent.trim())
    table.querySelectorAll('tbody tr').forEach((tr) => {
      tr.querySelectorAll('td').forEach((td, i) => {
        if (!td.dataset.label && headers[i]) td.dataset.label = headers[i]
      })
    })
  },
  updated(el) {
    const table = el.closest('table')
    if (!table) return
    const headers = [...table.querySelectorAll('thead th')].map((th) => th.textContent.trim())
    table.querySelectorAll('tbody tr').forEach((tr) => {
      tr.querySelectorAll('td').forEach((td, i) => {
        if (!td.dataset.label && headers[i]) td.dataset.label = headers[i]
      })
    })
  },
})
app.mount('#app')

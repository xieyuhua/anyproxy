<template>
  <div class="login-wrap">
    <form class="card login-card" @submit.prevent="submit">
      <h1>anyproxy 管理面板</h1>
      <label>用户名
        <input v-model="username" autocomplete="username" />
      </label>
      <label>密码
        <input v-model="password" type="password" autocomplete="current-password" />
      </label>
      <button type="submit" :disabled="loading">{{ loading ? '登录中...' : '登录' }}</button>
      <p v-if="error" class="err">{{ error }}</p>
    </form>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { login } from '@/stores/session'

const username = ref('admin')
const password = ref('')
const loading = ref(false)
const error = ref('')

async function submit() {
  loading.value = true
  error.value = ''
  const ok = await login(username.value, password.value)
  loading.value = false
  if (!ok) error.value = '用户名或密码错误'
}
</script>

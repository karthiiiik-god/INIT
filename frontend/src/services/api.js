import axios from 'axios'

const api = axios.create({ baseURL: import.meta.env.VITE_API_URL || '/api', timeout: 30000, withCredentials: true })

function shieldClientId() {
  if (typeof window === 'undefined') return ''
  try {
    let value = window.localStorage.getItem('shield_client_id')
    if (!value) {
      value = window.crypto?.randomUUID?.() || 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (char) => {
        const random = Math.floor(Math.random() * 16)
        return (char === 'x' ? random : (random & 0x3) | 0x8).toString(16)
      })
      window.localStorage.setItem('shield_client_id', value)
    }
    return value
  } catch { return '' }
}

api.interceptors.request.use((config) => {
  const method = (config.method || 'get').toLowerCase()
  if (!['get', 'head', 'options'].includes(method) && typeof document !== 'undefined') {
    const token = document.cookie.split('; ').find((entry) => entry.startsWith('shield_csrf='))?.split('=').slice(1).join('=')
    if (token) config.headers['X-CSRF-Token'] = decodeURIComponent(token)
  }
  if (typeof window !== 'undefined' && config.url?.includes('/auth/verify-otp')) {
    const clientId = shieldClientId()
    if (clientId) {
      config.headers['X-SHIELD-Client-ID'] = clientId
      config.headers['X-SHIELD-Device-Name'] = `Browser on ${window.navigator.platform || 'this computer'}`
    }
  }
  return config
})

api.interceptors.response.use((response) => response, (error) => {
  const url = (error?.config?.url || '').split('?')[0]
  const isPublicAuthRequest = ['/auth/login', '/auth/verify-otp', '/auth/me', '/auth/logout'].includes(url)
  if (error?.response?.status === 401 && !isPublicAuthRequest && typeof window !== 'undefined') {
    window.dispatchEvent(new Event('shield:session-expired'))
  }
  return Promise.reject(error)
})

export function getErrorMessage(error) {
  const detail = error?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (detail?.message) return `${detail.message}${detail.missing_columns?.length ? ` Missing: ${detail.missing_columns.join(', ')}` : ''}`
  return error?.message || 'The request could not be completed. Check that the SHIELD API is running.'
}

export default api


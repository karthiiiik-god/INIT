import axios from 'axios'

const api = axios.create({ baseURL: import.meta.env.VITE_API_URL || '/api', timeout: 30000 })

export function getErrorMessage(error) {
  const detail = error?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (detail?.message) return `${detail.message}${detail.missing_columns?.length ? ` Missing: ${detail.missing_columns.join(', ')}` : ''}`
  return error?.message || 'The request could not be completed. Check that the SHIELD API is running.'
}

export default api


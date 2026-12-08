import axios from 'axios'
import { buildExternalContext } from './externalContext.js'

const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000',
  timeout: 30000,
})

export const USE_MOCK_DATA = false

export const apiService = {
  health: () => api.get('/health'),

  createAnalysis: async (payload) => {
    let sourceCode = payload.code || ''

    if (payload.file) {
      if (!payload.file.name.toLowerCase().endsWith('.py')) {
        throw new Error('Only Python (.py) files are currently supported.')
      }

      sourceCode = await payload.file.text()
    }

    if (!sourceCode.trim()) {
      throw new Error('Source code cannot be empty.')
    }

    if (sourceCode.length > 100000) {
      throw new Error('Source code exceeds the 100,000 character limit.')
    }

    const externalContext = buildExternalContext(payload.externalContext)

    return api.post('/analysis-jobs', {
      source_code: sourceCode,
      ...(externalContext ? { external_context: externalContext } : {}),
    })
  },

  getAnalysis: (jobId) =>
    api.get(`/analysis-jobs/${encodeURIComponent(jobId)}`),

  getReports: () =>
    api.get('/reports'),

  getReport: (reportId) =>
    api.get(`/reports/${encodeURIComponent(reportId)}`),

  getFindings: (reportId) =>
    api.get(`/reports/${encodeURIComponent(reportId)}/findings`),

  getReportGraph: (reportId) =>
    api.get(`/reports/${encodeURIComponent(reportId)}/graph`),

  simulateWhatIf: (reportId, change) =>
    api.post(`/reports/${encodeURIComponent(reportId)}/what-if`, change),
}

export default api

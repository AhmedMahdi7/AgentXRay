
import axios from 'axios'

const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000',
  timeout: 30000,
})

export const USE_MOCK_DATA =
  import.meta.env.VITE_USE_MOCK_DATA !== 'false'

// Temporary in-memory mock jobs.
const mockJobs = new Map()

function createMockJob(payload) {
  const jobId = `JOB-${Date.now().toString(36).toUpperCase()}`
  const createdAt = Date.now()

  mockJobs.set(jobId, {
    job_id: jobId,
    report_id: `RPT-${jobId.slice(-6)}`,
    status: 'queued',
    progress: 8,
    message: 'Your source code is queued for assessment.',
    created_at: new Date(createdAt).toISOString(),
    _createdAt: createdAt,
    source_name: payload.source_name || 'Pasted source code',
  })

  return {
    data: {
      job_id: jobId,
      status: 'queued',
    },
  }
}

function getMockJob(jobId) {
  const job = mockJobs.get(jobId)

  if (!job) {
    const error = new Error('Analysis job was not found.')
    error.response = { status: 404 }
    throw error
  }

  const elapsed = Date.now() - job._createdAt

  if (elapsed < 1400) {
    job.status = 'queued'
    job.progress = 8
    job.message = 'Waiting for an analysis worker.'
  } else if (elapsed < 3200) {
    job.status = 'running'
    job.progress = 35
    job.message = 'Inspecting source code and agent tool usage.'
  } else if (elapsed < 5200) {
    job.status = 'running'
    job.progress = 72
    job.message = 'Evaluating security risks and possible attack paths.'
  } else {
    job.status = 'completed'
    job.progress = 100
    job.message = 'Assessment completed. Your report is ready.'
    job.completed_at = new Date().toISOString()
  }

  const { _createdAt, ...publicJob } = job

  return { data: publicJob }
}

export const apiService = {
  // Backend health check
  health: () => api.get('/health'),

  // Create a new analysis job
  createAnalysis: (payload) => {
    if (USE_MOCK_DATA) {
      return Promise.resolve(createMockJob(payload))
    }

    const formData = new FormData()

    if (payload.file) {
      formData.append('source_file', payload.file)
    }

    if (payload.code) {
      formData.append('source_code', payload.code)
    }

    formData.append('language', payload.language || 'auto')
    formData.append('source_name', payload.source_name || 'source-code')
    formData.append(
      'assessment_types',
      JSON.stringify(payload.assessment_types || [])
    )

    return api.post('/analysis-jobs', formData)
  },

  // Retrieve analysis job status
  getAnalysis: (jobId) => {
    if (USE_MOCK_DATA) {
      return Promise.resolve(getMockJob(jobId))
    }

    return api.get(`/analysis-jobs/${encodeURIComponent(jobId)}`)
  },

  // Reports
  getReports: () => api.get('/reports'),

  getReport: (reportId) =>
    api.get(`/reports/${reportId}`),

  getFindings: (reportId) =>
    api.get(`/reports/${reportId}/findings`),
}

export default api

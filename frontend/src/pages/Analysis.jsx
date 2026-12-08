
import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  AlertCircle, ArrowRight, Check, CheckCircle2,
  CircleHelp, Code2, FileCode2, FileUp,
  LoaderCircle, Play, ShieldCheck, UploadCloud, X,
  RefreshCw, WifiOff, Clock,
} from 'lucide-react'

import { apiService, USE_MOCK_DATA } from '../services/api.js'
import ExternalContextForm from '../components/analysis/ExternalContextForm.jsx'

import {
  POLL_INTERVAL_MS,
  normalizeJobStatus,
  isTerminalStatus,
  classifyPollingError,
  getRetryDelay,
  getSubmissionError,
  isValidReportId,
  isValidJobId,
  saveActiveJobId,
  loadActiveJobId,
  clearActiveJobId,
} from '../services/analysisJob.js'

const MAX_FILE_SIZE = 400000
const MAX_SOURCE_LENGTH = 100000
const MAX_TIMER_DELAY = 2147483647

const ACCEPTED_EXTENSIONS = ['py']

const assessmentOptions = [
  {
    id: 'prompt-injection',
    label: 'Prompt injection',
    description: 'Untrusted instructions and retrieved content',
  },
  {
    id: 'tool-security',
    label: 'Tool permissions',
    description: 'Excessive agency and unsafe tool execution',
  },
  {
    id: 'data-exposure',
    label: 'Sensitive data exposure',
    description: 'Secrets, credentials, and data leakage',
  },
  {
    id: 'attack-paths',
    label: 'Attack path analysis',
    description: 'Chained weaknesses and reachable impact',
  },
]

const statusLabels = {
  queued: 'Queued',
  running: 'Analysis in progress',
  completed: 'Analysis completed',
  failed: 'Analysis failed',
  unknown: 'Analysis status unknown',
}

function unwrapResponse(response) {
  return response?.data?.data ?? response?.data ?? response
}

function restoreJob() {
  const jobId = loadActiveJobId()

  if (!jobId) return null

  return {
    job_id: jobId,
    status: 'unknown',
    report_id: null,
  }
}

function formatTimestamp(value) {
  if (typeof value !== 'string' || !value.trim()) {
    return null
  }

  const date = new Date(value)

  if (!Number.isFinite(date.getTime())) {
    return null
  }

  return date.toLocaleString()
}

function getJobMessage(job, status) {
  if (
    status === 'failed' &&
    typeof job?.error_message === 'string' &&
    job.error_message.trim()
  ) {
    return job.error_message
  }

  switch (status) {
    case 'queued':
      return 'The analysis request has been accepted and is waiting for processing.'

    case 'running':
      return 'The security assessment is being processed by the analysis worker.'

    case 'completed':
      return 'The analysis worker has finished processing this job.'

    case 'failed':
      return 'The backend reported that the analysis failed.'

    default:
      return 'Waiting for a verified analysis status from the server.'
  }
}

function JobTimestamp({ label, value }) {
  const formatted = formatTimestamp(value)

  if (!formatted) return null

  return (
    <div>
      <div className="text-[10px] text-slate-500">
        {label}
      </div>
      <div className="mt-1 text-xs text-slate-300">
        {formatted}
      </div>
    </div>
  )
}

export default function Analysis() {
  const navigate = useNavigate()

  const fileInputRef = useRef(null)
  const submittingRef = useRef(false)
  const mountedRef = useRef(false)
  const pollingRequestRef = useRef(null)

  const [mode, setMode] = useState('upload')
  const [file, setFile] = useState(null)
  const [code, setCode] = useState('')
  const [externalContext, setExternalContext] = useState({})
  const [isDragging, setIsDragging] = useState(false)

  const [job, setJob] = useState(restoreJob)
  const [error, setError] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)

  const [monitoring, setMonitoring] = useState({
    state: 'idle',
    message: '',
    retryDelayMs: null,
  })

  const [monitoringVersion, setMonitoringVersion] = useState(0)
  const [lastCheckedAt, setLastCheckedAt] = useState(null)
  const [storageWarning, setStorageWarning] = useState('')

  const status = normalizeJobStatus(job?.status)

  const isComplete = Boolean(job) && status === 'completed'
  const isFailed = Boolean(job) && status === 'failed'

  const hasActiveJob =
    Boolean(job) && !isTerminalStatus(status)

  const hasValidReport =
    isComplete && isValidReportId(job?.report_id)

  const isReconnecting =
    hasActiveJob && monitoring.state === 'reconnecting'

  const isMonitoringPaused =
    hasActiveJob && monitoring.state === 'paused'

  const isCheckingStatus =
    hasActiveJob && monitoring.state === 'checking'

  const formLocked = isSubmitting || hasActiveJob

  const canStart = mode === 'upload'
    ? Boolean(file)
    : Boolean(code.trim()) && code.length <= MAX_SOURCE_LENGTH

  const jobId = job?.job_id

  // Track the component lifecycle without cancelling backend jobs.
  useEffect(() => {
    mountedRef.current = true

    return () => {
      mountedRef.current = false
    }
  }, [])

  // Monitor the current job using sequential status requests.
  useEffect(() => {
    if (!isValidJobId(jobId) || !hasActiveJob) {
      return undefined
    }

    let active = true
    let timerId = null
    let consecutiveFailures = 0

    function schedulePoll(delayMs) {
      if (!active) return

      if (timerId !== null) {
        window.clearTimeout(timerId)
      }

      // Browser timers cannot safely accept arbitrarily large delays.
      // Split long Retry-After intervals into safe timer segments.
      let remaining = Math.max(0, delayMs)

      const scheduleSegment = () => {
        if (!active) return

        const segment = Math.min(
          remaining,
          MAX_TIMER_DELAY
        )

        timerId = window.setTimeout(() => {
          timerId = null

          if (!active) return

          remaining -= segment

          if (remaining > 0) {
            scheduleSegment()
          } else {
            poll()
          }
        }, segment)
      }

      scheduleSegment()
    }

    async function poll() {
      if (!active) return

      // Prevent overlapping requests, including React Strict Mode
      // effect restarts and manual monitoring restarts.
      const previousRequest = pollingRequestRef.current

      if (previousRequest) {
        try {
          await previousRequest
        } catch {
          // The original polling lifecycle handles its own errors.
        }

        if (!active) return

        if (pollingRequestRef.current) {
          schedulePoll(100)
          return
        }
      }

      let request = null

      try {
        request = Promise.resolve(
          apiService.getAnalysis(jobId)
        )

        pollingRequestRef.current = request

        const response = await request

        if (!active) return

        const data = unwrapResponse(response)

        if (
          !data ||
          typeof data !== 'object' ||
          Array.isArray(data)
        ) {
          setMonitoring({
            state: 'paused',
            message:
              'The server returned an invalid analysis status response. Retry the status check manually.',
            retryDelayMs: null,
          })

          return
        }

        if (
          typeof data.job_id !== 'string' ||
          data.job_id.toLowerCase() !== jobId.toLowerCase()
        ) {
          setMonitoring({
            state: 'paused',
            message:
              'The server response did not match the monitored analysis job. Monitoring was paused to avoid displaying incorrect results.',
            retryDelayMs: null,
          })

          return
        }

        const nextStatus = normalizeJobStatus(
          data.status ?? data.state
        )

        if (nextStatus === 'unknown') {
          setMonitoring({
            state: 'paused',
            message:
              'The server returned an unrecognized analysis status. The last verified job status has been preserved.',
            retryDelayMs: null,
          })

          return
        }

        consecutiveFailures = 0

        setLastCheckedAt(Date.now())

        setJob(current => {
          if (current?.job_id !== jobId) {
            return current
          }

          return {
            ...current,
            ...data,
            job_id: jobId,
            status: nextStatus,
            report_id: data.report_id ?? null,
          }
        })

        setMonitoring({
          state: 'connected',
          message: '',
          retryDelayMs: null,
        })

        if (isTerminalStatus(nextStatus)) {
          // Keep the job ID until the user starts or clears a job.
          // This allows terminal results to be recovered after refresh.
          return
        }

        schedulePoll(POLL_INTERVAL_MS)
      } catch (pollError) {
        if (!active) return

        const result = classifyPollingError(pollError)

        if (!result.retryable) {
          setMonitoring({
            state: 'paused',
            message: result.message,
            retryDelayMs: null,
          })

          return
        }

        consecutiveFailures += 1

        const retryDelayMs = getRetryDelay(
          consecutiveFailures,
          result.retryAfterMs
        )

        setMonitoring({
          state: 'reconnecting',
          message: result.message,
          retryDelayMs,
        })

        schedulePoll(retryDelayMs)
      } finally {
        if (
          request &&
          pollingRequestRef.current === request
        ) {
          pollingRequestRef.current = null
        }
      }
    }

    setMonitoring({
      state: 'checking',
      message: '',
      retryDelayMs: null,
    })

    poll()

    return () => {
      active = false

      if (timerId !== null) {
        window.clearTimeout(timerId)
      }
    }
  }, [jobId, hasActiveJob, monitoringVersion])

  // Validate and select a Python source file.
  const validateFile = candidate => {
    if (!candidate || formLocked) return

    const extension = candidate.name
      .split('.')
      .pop()
      ?.toLowerCase()

    if (!ACCEPTED_EXTENSIONS.includes(extension)) {
      setError(
        `Unsupported file type. Accepted formats: ${ACCEPTED_EXTENSIONS.join(', ')}.`
      )

      return
    }

    if (candidate.size === 0) {
      setError('The selected file is empty.')
      return
    }

    if (candidate.size > MAX_FILE_SIZE) {
      setError('File exceeds the 400 KB upload limit.')
      return
    }

    setError('')
    setFile(candidate)
  }

  const handleDrop = event => {
    event.preventDefault()
    setIsDragging(false)

    if (formLocked) return

    validateFile(event.dataTransfer.files?.[0])
  }

  const changeMode = nextMode => {
    if (formLocked) return

    setMode(nextMode)
    setError('')
  }

  const retryMonitoring = () => {
    if (
      !hasActiveJob ||
      !isMonitoringPaused ||
      !isValidJobId(jobId)
    ) {
      return
    }

    setMonitoring({
      state: 'checking',
      message: '',
      retryDelayMs: null,
    })

    setMonitoringVersion(current => current + 1)
  }

  const resetJob = () => {
    if (submittingRef.current || hasActiveJob) {
      return
    }

    const cleared = clearActiveJobId()

    setJob(null)
    setError('')
    setLastCheckedAt(null)

    setStorageWarning(
      cleared
        ? ''
        : 'The saved job reference could not be cleared from session storage.'
    )

    setMonitoring({
      state: 'idle',
      message: '',
      retryDelayMs: null,
    })
  }

  const stopMonitoring = () => {
    if (!hasActiveJob || !isMonitoringPaused) {
      return
    }

    const confirmed = window.confirm(
      'Stop monitoring this analysis job? ' +
      'This does not cancel the backend analysis. ' +
      'The job may still be running.'
    )

    if (!confirmed) return

    const cleared = clearActiveJobId()

    setJob(null)
    setLastCheckedAt(null)
    setError('')

    setStorageWarning(
      cleared
        ? 'Monitoring was stopped. The backend analysis was not cancelled.'
        : 'Monitoring was stopped, but the saved job reference could not be cleared.'
    )

    setMonitoring({
      state: 'idle',
      message: '',
      retryDelayMs: null,
    })
  }

  // Submit the source code exactly once per submission action.
  const startAnalysis = async () => {
    if (
      !canStart ||
      submittingRef.current ||
      isSubmitting ||
      hasActiveJob
    ) {
      return
    }

    submittingRef.current = true

    setIsSubmitting(true)
    setError('')
    setStorageWarning('')

    try {
      const payload = {
        file: mode === 'upload' ? file : null,
        code: mode === 'paste' ? code : '',
        externalContext,
      }

      const response = await apiService.createAnalysis(payload)
      const data = unwrapResponse(response)

      const newJobId = data?.job_id ?? data?.id

      if (!isValidJobId(newJobId)) {
        throw new Error(
          'The submission response did not contain a valid analysis job ID. ' +
          'The server may have accepted the request. ' +
          'Check existing analyses before submitting again.'
        )
      }

      const nextStatus = normalizeJobStatus(
        data.status ?? data.state
      )

      // Persist the ID even if the user navigated away while submitting.
      const saved = saveActiveJobId(newJobId)

      if (!mountedRef.current) return

      setJob({
        ...data,
        job_id: newJobId,
        status: nextStatus,
        report_id: data.report_id ?? null,
      })

      setLastCheckedAt(null)

      setMonitoring({
        state: isTerminalStatus(nextStatus)
          ? 'connected'
          : 'checking',
        message: '',
        retryDelayMs: null,
      })

      if (!saved) {
        setStorageWarning(
          'The analysis job was created, but its ID could not be saved. ' +
          'Automatic recovery after refreshing this page may be unavailable.'
        )
      }
    } catch (submitError) {
      if (!mountedRef.current) return

      setError(
        getSubmissionError(submitError)
      )
    } finally {
      submittingRef.current = false

      if (mountedRef.current) {
        setIsSubmitting(false)
      }
    }
  }

  const viewResults = () => {
    if (!hasValidReport) return

    navigate(
      `/results?report_id=${encodeURIComponent(
        String(job.report_id).trim()
      )}`
    )
  }

  return (
    <div className="mx-auto max-w-5xl space-y-6">

      {/* Page heading */}
      <div>
        <div className="eyebrow mb-2">
          Assessment workspace / New scan
        </div>

        <h1 className="page-title">
          Analyze an AI Agent
        </h1>

        <p className="muted mt-1">
          Submit Python agent source code for security assessment
          and attack path analysis.
        </p>
      </div>

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_300px]">

        {/* Main analysis form */}
        <section className="surface overflow-hidden">

          <div className="flex items-center justify-between border-b border-line px-5 py-4 md:px-6">
            <div>
              <h2 className="font-semibold text-white">
                Source code
              </h2>

              <p className="muted mt-1 text-xs">
                Upload a Python file or paste code directly.
              </p>
            </div>

            <div className="rounded-lg border border-accent/20 bg-accent/10 p-2 text-accent">
              <FileCode2 size={19} />
            </div>
          </div>

          <div className="p-5 md:p-6">

            {/* Active job notice */}
            {hasActiveJob && (
              <div className="mb-5 flex items-start gap-2 rounded-lg border border-sky-400/20 bg-sky-400/[.05] p-3 text-xs leading-5 text-sky-200">
                <Clock size={15} className="mt-0.5 shrink-0" />

                <div>
                  <div className="font-semibold">
                    Existing analysis job
                  </div>

                  <p className="mt-1 text-sky-100/70">
                    Finish or stop monitoring the existing job before
                    submitting another analysis. Refreshing this page
                    does not cancel the backend job.
                  </p>
                </div>
              </div>
            )}

            {/* Input mode */}
            <div className="mb-5 flex gap-2 rounded-lg bg-ink p-1">

              <button
                type="button"
                disabled={formLocked}
                aria-pressed={mode === 'upload'}
                onClick={() => changeMode('upload')}
                className={`flex flex-1 items-center justify-center gap-2 rounded-md px-3 py-2.5 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-60 ${mode === 'upload'
                    ? 'bg-white/[.08] text-white shadow-sm'
                    : 'text-slate-500 hover:text-slate-300'
                  }`}
              >
                <UploadCloud size={15} />
                Upload file
              </button>

              <button
                type="button"
                disabled={formLocked}
                aria-pressed={mode === 'paste'}
                onClick={() => changeMode('paste')}
                className={`flex flex-1 items-center justify-center gap-2 rounded-md px-3 py-2.5 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-60 ${mode === 'paste'
                    ? 'bg-white/[.08] text-white shadow-sm'
                    : 'text-slate-500 hover:text-slate-300'
                  }`}
              >
                <Code2 size={15} />
                Paste code
              </button>
            </div>

            {/* Upload mode */}
            {mode === 'upload' && (
              <div>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".py"
                  disabled={formLocked}
                  className="hidden"
                  onChange={event => {
                    validateFile(event.target.files?.[0])
                    event.target.value = ''
                  }}
                />

                <button
                  type="button"
                  disabled={formLocked}
                  onDragOver={event => {
                    event.preventDefault()

                    if (!formLocked) {
                      setIsDragging(true)
                    }
                  }}
                  onDragLeave={() => setIsDragging(false)}
                  onDrop={handleDrop}
                  onClick={() => fileInputRef.current?.click()}
                  className={`w-full rounded-xl border-2 border-dashed p-8 text-center transition disabled:cursor-not-allowed disabled:opacity-60 ${isDragging
                      ? 'border-accent bg-accent/[.06]'
                      : 'border-line bg-ink/40 hover:border-slate-500 hover:bg-white/[.025]'
                    }`}
                >
                  <span className="mx-auto grid h-12 w-12 place-items-center rounded-xl border border-line bg-panel text-accent">
                    <UploadCloud size={22} />
                  </span>

                  <span className="mt-4 block text-sm font-semibold text-slate-200">
                    Drop your Python file here
                  </span>

                  <span className="mt-2 block text-xs text-slate-500">
                    or click to browse your files
                  </span>

                  <span className="mt-4 flex flex-wrap justify-center gap-2">
                    <span className="rounded-md border border-line px-2.5 py-1 text-[10px] text-slate-500">
                      .py files
                    </span>

                    <span className="rounded-md border border-line px-2.5 py-1 text-[10px] text-slate-500">
                      Max 400 KB
                    </span>

                    <span className="rounded-md border border-line px-2.5 py-1 text-[10px] text-slate-500">
                      Max 100,000 characters
                    </span>
                  </span>
                </button>

                {file && (
                  <div className="mt-4 flex items-center justify-between gap-3 rounded-lg border border-accent/20 bg-accent/[.045] p-3">

                    <div className="flex min-w-0 items-center gap-3">
                      <div className="rounded-lg bg-accent/10 p-2 text-accent">
                        <FileCode2 size={17} />
                      </div>

                      <div className="min-w-0">
                        <div className="truncate text-xs font-medium text-slate-200">
                          {file.name}
                        </div>

                        <div className="mt-1 text-[10px] text-slate-500">
                          {(file.size / 1024).toFixed(1)} KiB - Python source
                        </div>
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={formLocked}
                      onClick={() => {
                        setFile(null)
                        setError('')

                        if (fileInputRef.current) {
                          fileInputRef.current.value = ''
                        }
                      }}
                      className="rounded-md p-2 text-slate-500 transition hover:bg-white/[.06] hover:text-rose-300 disabled:cursor-not-allowed disabled:opacity-50"
                      aria-label="Remove selected file"
                    >
                      <X size={15} />
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* Paste mode */}
            {mode === 'paste' && (
              <div>
                <div className="mb-2 flex items-center justify-between">

                  <label
                    htmlFor="analysis-source-code"
                    className="text-xs font-medium text-slate-300"
                  >
                    Source code
                  </label>

                  <span className="text-[10px] text-slate-500">
                    {code.length.toLocaleString()} / 100,000 characters
                  </span>
                </div>

                <textarea
                  id="analysis-source-code"
                  value={code}
                  disabled={formLocked}
                  onChange={event => {
                    setCode(event.target.value)
                    setError('')
                  }}
                  placeholder="# Paste your Python AI agent source code here..."
                  spellCheck={false}
                  className="field min-h-[280px] resize-y font-mono text-xs leading-6 disabled:cursor-not-allowed disabled:opacity-60"
                  maxLength={MAX_SOURCE_LENGTH}
                />

                <div className="mt-2 flex items-center gap-2 text-[10px] text-slate-500">
                  <CircleHelp size={12} />
                  Only Python source code is currently supported.
                </div>
              </div>
            )}

            {/* Assessment checks */}
            <div className="mt-6">

              <div className="mb-3">
                <h3 className="text-sm font-semibold text-slate-200">
                  Assessment checks
                </h3>

                <p className="mt-1 text-xs text-slate-500">
                  All available security checks are included automatically.
                  Individual checks cannot currently be selected.
                </p>
              </div>

              <div className="grid gap-2 sm:grid-cols-2">
                {assessmentOptions.map(option => (
                  <div
                    key={option.id}
                    className="flex items-start gap-3 rounded-lg border border-accent/25 bg-accent/[.045] p-3 text-left"
                  >
                    <span className="mt-0.5 grid h-4 w-4 shrink-0 place-items-center rounded border border-accent bg-accent text-slate-950">
                      <Check size={11} strokeWidth={3} />
                    </span>

                    <div>
                      <div className="text-xs font-medium text-slate-200">
                        {option.label}
                      </div>

                      <div className="mt-1 text-[11px] leading-4 text-slate-500">
                        {option.description}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <ExternalContextForm
              values={externalContext}
              onChange={setExternalContext}
              disabled={formLocked}
            />

            {/* Submission error */}
            {error && (
              <div
                role="alert"
                className="mt-5 flex items-start gap-2 rounded-lg border border-rose-400/20 bg-rose-400/[.06] p-3 text-xs leading-5 text-rose-200"
              >
                <AlertCircle size={15} className="mt-0.5 shrink-0" />
                <div>{error}</div>
              </div>
            )}

            {/* Storage or monitoring notice */}
            {storageWarning && (
              <div
                role="status"
                className="mt-5 flex items-start gap-2 rounded-lg border border-amber-400/20 bg-amber-400/[.06] p-3 text-xs leading-5 text-amber-200"
              >
                <AlertCircle size={15} className="mt-0.5 shrink-0" />
                <div>{storageWarning}</div>
              </div>
            )}

            {/* Submit */}
            <div className="mt-6 flex flex-col justify-between gap-3 border-t border-line pt-5 sm:flex-row sm:items-center">

              <div className="flex items-start gap-2 text-[11px] leading-5 text-slate-500">
                <ShieldCheck size={15} className="mt-0.5 shrink-0 text-accent" />

                <span>
                  {USE_MOCK_DATA
                    ? 'Demo mode: no source code is sent to a backend.'
                    : 'Source code will be sent to the configured AgentXRay API.'
                  }
                </span>
              </div>

              <button
                type="button"
                onClick={startAnalysis}
                disabled={!canStart || formLocked}
                className="primary-btn min-w-44"
              >
                {isSubmitting
                  ? <LoaderCircle size={15} className="animate-spin" />
                  : <Play size={15} />
                }

                {isSubmitting
                  ? 'Submitting...'
                  : hasActiveJob
                    ? 'Existing analysis job'
                    : 'Start Analysis'
                }
              </button>
            </div>
          </div>
        </section>

        {/* Workflow information */}
        <aside className="space-y-4">

          <section className="surface p-5">
            <div className="eyebrow mb-3">
              Workflow
            </div>

            <div className="space-y-4">
              {[
                [
                  '01',
                  'Submit source code',
                  'Upload a supported file or paste code.',
                ],
                [
                  '02',
                  'Security assessment',
                  'The analysis worker performs all available security checks.',
                ],
                [
                  '03',
                  'Review report',
                  'Explore findings, risk levels, and attack paths.',
                ],
              ].map(([number, title, description]) => (
                <div key={number} className="flex gap-3">

                  <div className="grid h-7 w-7 shrink-0 place-items-center rounded-lg border border-line bg-ink text-[10px] font-semibold text-accent">
                    {number}
                  </div>

                  <div>
                    <div className="text-xs font-semibold text-slate-200">
                      {title}
                    </div>

                    <p className="mt-1 text-[11px] leading-5 text-slate-500">
                      {description}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-xl border border-line/70 bg-white/[.02] p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
              <FileUp size={14} className="text-slate-400" />
              Supported input
            </div>

            <p className="mt-2 text-[11px] leading-5 text-slate-500">
              Single Python (.py) source files.
              Multi-file projects are not currently supported.
            </p>
          </section>

          <section className="rounded-xl border border-line/70 bg-white/[.02] p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
              <RefreshCw size={14} className="text-slate-400" />
              Analysis monitoring
            </div>

            <p className="mt-2 text-[11px] leading-5 text-slate-500">
              Temporary connection failures do not mark an analysis
              as failed. The interface retries eligible status requests
              automatically.
            </p>

            <p className="mt-2 text-[11px] leading-5 text-slate-500">
              Only the analysis job ID is saved in session storage
              for monitoring recovery. Source code is not saved there.
            </p>
          </section>
        </aside>
      </div>

      {/* Submission status */}
      {isSubmitting && (
        <section
          className="surface flex items-start gap-3 p-5"
          aria-live="polite"
        >
          <LoaderCircle
            size={20}
            className="mt-0.5 shrink-0 animate-spin text-sky-300"
          />

          <div>
            <div className="text-sm font-semibold text-white">
              Submitting analysis request
            </div>

            <p className="mt-1 text-xs leading-5 text-slate-400">
              Waiting for the server to acknowledge the request.
              The request will not be automatically resubmitted.
            </p>
          </div>
        </section>
      )}

      {/* Analysis status */}
      {job && (
        <section
          className="surface p-5 md:p-6"
          aria-live="polite"
        >
          <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-start">

            <div className="flex min-w-0 items-start gap-3">

              <div className={`shrink-0 rounded-lg p-2 ${isComplete
                  ? 'bg-accent/10 text-accent'
                  : isFailed
                    ? 'bg-rose-400/10 text-rose-300'
                    : isMonitoringPaused || isReconnecting
                      ? 'bg-amber-400/10 text-amber-300'
                      : 'bg-sky-400/10 text-sky-300'
                }`}>
                {isComplete
                  ? <CheckCircle2 size={20} />
                  : isFailed
                    ? <AlertCircle size={20} />
                    : isMonitoringPaused
                      ? <AlertCircle size={20} />
                      : isReconnecting
                        ? <WifiOff size={20} />
                        : <LoaderCircle size={20} className="animate-spin" />
                }
              </div>

              <div className="min-w-0">
                <div className="text-sm font-semibold text-white">
                  {statusLabels[status]}
                </div>

                <div className="mt-1 break-all text-xs text-slate-500">
                  Job ID:{' '}
                  <span className="font-mono text-slate-400">
                    {job.job_id}
                  </span>
                </div>

                <p className="mt-2 text-xs leading-5 text-slate-400">
                  {getJobMessage(job, status)}
                </p>
              </div>
            </div>

            <div className="flex shrink-0 flex-wrap items-center gap-2">

              <span className={`w-fit rounded-full border px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wide ${isComplete
                  ? 'border-accent/20 bg-accent/10 text-accent'
                  : isFailed
                    ? 'border-rose-400/20 bg-rose-400/10 text-rose-300'
                    : status === 'unknown'
                      ? 'border-slate-400/20 bg-slate-400/10 text-slate-300'
                      : 'border-sky-400/20 bg-sky-400/10 text-sky-300'
                }`}>
                {status}
              </span>

              {isReconnecting && (
                <span className="rounded-full border border-amber-400/20 bg-amber-400/10 px-2.5 py-1 text-[10px] font-semibold text-amber-300">
                  Reconnecting
                </span>
              )}

              {isMonitoringPaused && (
                <span className="rounded-full border border-amber-400/20 bg-amber-400/10 px-2.5 py-1 text-[10px] font-semibold text-amber-300">
                  Monitoring paused
                </span>
              )}
            </div>
          </div>

          {/* Verified timestamps */}
          {(job.created_at || job.started_at || job.completed_at) && (
            <div className="mt-5 grid gap-4 rounded-lg border border-line bg-ink/30 p-3 sm:grid-cols-3">

              <JobTimestamp
                label="Created"
                value={job.created_at}
              />

              <JobTimestamp
                label="Started"
                value={job.started_at}
              />

              <JobTimestamp
                label="Finished"
                value={job.completed_at}
              />
            </div>
          )}

          {lastCheckedAt !== null && (
            <div className="mt-3 text-[11px] text-slate-500">
              Last verified status check:{' '}
              {new Date(lastCheckedAt).toLocaleTimeString()}
            </div>
          )}

          {/* Initial or recovered status check */}
          {isCheckingStatus && (
            <div className="mt-4 flex items-center gap-2 text-xs text-sky-300">
              <LoaderCircle size={14} className="animate-spin" />
              Checking analysis status...
            </div>
          )}

          {/* Temporary polling failure */}
          {isReconnecting && (
            <div
              className="mt-4 flex items-start gap-2 rounded-lg border border-amber-400/20 bg-amber-400/[.06] p-3 text-xs leading-5 text-amber-200"
              role="status"
            >
              <WifiOff size={16} className="mt-0.5 shrink-0" />

              <div>
                <div className="font-semibold">
                  Connection temporarily unavailable
                </div>

                <p className="mt-1 text-amber-100/80">
                  {monitoring.message}
                </p>

                {monitoring.retryDelayMs !== null && (
                  <p className="mt-1 text-amber-100/80">
                    Scheduled retry delay:{' '}
                    {Math.ceil(monitoring.retryDelayMs / 1000).toLocaleString()}{' '}
                    seconds.
                  </p>
                )}

                <p className="mt-2 text-amber-100/70">
                  The displayed job status is the last verified status.
                  The backend analysis may still be running.
                  A connection failure does not establish an analysis failure.
                </p>
              </div>
            </div>
          )}

          {/* Non-retryable polling failure */}
          {isMonitoringPaused && (
            <div
              className="mt-4 rounded-lg border border-amber-400/20 bg-amber-400/[.06] p-4 text-xs leading-5 text-amber-200"
              role="status"
            >
              <div className="flex items-start gap-2">
                <AlertCircle size={16} className="mt-0.5 shrink-0" />

                <div>
                  <div className="font-semibold">
                    Automatic monitoring paused
                  </div>

                  <p className="mt-1 text-amber-100/80">
                    {monitoring.message}
                  </p>

                  <p className="mt-2 text-amber-100/70">
                    The analysis outcome is not currently verified.
                    Stopping monitoring does not cancel the backend job.
                  </p>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={retryMonitoring}
                  className="secondary-btn"
                >
                  <RefreshCw size={14} />
                  Retry status check
                </button>

                <button
                  type="button"
                  onClick={stopMonitoring}
                  className="secondary-btn"
                >
                  Stop monitoring
                </button>
              </div>
            </div>
          )}

          {/* Active analysis notice */}
          {hasActiveJob &&
            !isReconnecting &&
            !isMonitoringPaused &&
            !isCheckingStatus && (
              <div className="mt-5 rounded-lg border border-sky-400/20 bg-sky-400/[.045] p-3 text-xs leading-5 text-slate-400">

                <div className="flex items-center gap-2 font-medium text-sky-300">
                  <LoaderCircle size={14} className="animate-spin" />
                  Monitoring analysis job
                </div>

                <p className="mt-2">
                  The server does not currently provide a verified
                  percentage of assessment progress. This page displays
                  the actual reported job status instead.
                </p>
              </div>
            )}

          {/* Completed job with valid report */}
          {hasValidReport && (
            <div className="mt-5 flex flex-col justify-between gap-3 rounded-lg border border-accent/20 bg-accent/[.045] p-4 sm:flex-row sm:items-center">

              <div>
                <div className="text-xs font-semibold text-slate-200">
                  Assessment finished
                </div>

                <p className="mt-1 text-[11px] leading-5 text-slate-500">
                  The security assessment report is ready to review.
                  Review its coverage and validation limitations before
                  interpreting the findings.
                </p>

                <div className="mt-2 text-[11px] text-slate-400">
                  Report ID: {job.report_id}
                </div>
              </div>

              <button
                type="button"
                onClick={viewResults}
                className="primary-btn shrink-0"
              >
                View results <ArrowRight size={15} />
              </button>
            </div>
          )}

          {/* Completed job without valid report */}
          {isComplete && !hasValidReport && (
            <div
              className="mt-5 flex items-start gap-2 rounded-lg border border-amber-400/20 bg-amber-400/[.06] p-4 text-xs leading-5 text-amber-200"
              role="alert"
            >
              <AlertCircle size={16} className="mt-0.5 shrink-0" />

              <div>
                <div className="font-semibold">
                  Report reference unavailable
                </div>

                <p className="mt-1 text-amber-100/80">
                  The server reported that this job completed, but did
                  not provide a valid report ID. Opening results has
                  been disabled to prevent displaying an unrelated report.
                </p>

                <p className="mt-2 text-amber-100/70">
                  Refresh this page to check the saved job again, or
                  contact the backend administrator if the problem persists.
                </p>
              </div>
            </div>
          )}

          {/* Terminal job actions */}
          {(isComplete || isFailed) && (
            <div className="mt-4 flex flex-wrap gap-2">
              <button
                type="button"
                disabled={isSubmitting}
                onClick={resetJob}
                className="secondary-btn"
              >
                {isFailed ? 'Try again' : 'Clear completed job'}
              </button>
            </div>
          )}
        </section>
      )}
    </div>
  )
}

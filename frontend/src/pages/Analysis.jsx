
import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  AlertCircle, ArrowRight, Check, CheckCircle2, ChevronDown,
  CircleHelp, Code2, FileArchive, FileCode2, FileUp,
  LoaderCircle, Play, ShieldCheck, UploadCloud, X,
} from 'lucide-react'
import { apiService, USE_MOCK_DATA } from '../services/api.js'

const MAX_FILE_SIZE = 25 * 1024 * 1024
const ACCEPTED_EXTENSIONS = ['py', 'js', 'jsx', 'ts', 'tsx', 'zip', 'txt', 'json']

const assessmentOptions = [
  { id: 'prompt-injection', label: 'Prompt injection', description: 'Untrusted instructions and retrieved content' },
  { id: 'tool-security', label: 'Tool permissions', description: 'Excessive agency and unsafe tool execution' },
  { id: 'data-exposure', label: 'Sensitive data exposure', description: 'Secrets, credentials, and data leakage' },
  { id: 'attack-paths', label: 'Attack path analysis', description: 'Chained weaknesses and reachable impact' },
]

const statusLabels = {
  queued: 'Queued',
  running: 'Analysis in progress',
  completed: 'Analysis completed',
  failed: 'Analysis failed',
}

function normalizeStatus(status = '') {
  const value = String(status).toLowerCase()

  if (['complete', 'completed', 'succeeded', 'success', 'done'].includes(value)) return 'completed'
  if (['failed', 'failure', 'error'].includes(value)) return 'failed'
  if (['running', 'processing', 'in_progress', 'in-progress'].includes(value)) return 'running'

  return 'queued'
}

function getLanguageFromFile(fileName = '') {
  const extension = fileName.split('.').pop()?.toLowerCase()

  if (extension === 'py') return 'python'
  if (['js', 'jsx'].includes(extension)) return 'javascript'
  if (['ts', 'tsx'].includes(extension)) return 'typescript'
  if (extension === 'json') return 'json'

  return 'auto'
}

function getErrorMessage(error) {
  return error?.response?.data?.detail ||
    error?.response?.data?.message ||
    error?.message ||
    'Something went wrong. Please try again.'
}

export default function Analysis() {
  const navigate = useNavigate()
  const fileInputRef = useRef(null)
  const pollingRef = useRef(false)

  const [mode, setMode] = useState('upload')
  const [file, setFile] = useState(null)
  const [code, setCode] = useState('')
  const [language, setLanguage] = useState('auto')
  const [selectedChecks, setSelectedChecks] = useState(
    assessmentOptions.map(option => option.id)
  )
  const [isDragging, setIsDragging] = useState(false)
  const [job, setJob] = useState(null)
  const [progress, setProgress] = useState(0)
  const [error, setError] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)

  const status = normalizeStatus(job?.status)
  const isRunning = Boolean(job) &&
    !['completed', 'failed'].includes(status)
  const isComplete = status === 'completed'
  const isFailed = status === 'failed'

  const canStart = mode === 'upload'
    ? Boolean(file)
    : Boolean(code.trim())

  // Monitor the analysis job until it finishes.
  useEffect(() => {
    if (!job?.job_id || !isRunning) return undefined

    let active = true

    const poll = async () => {
      if (pollingRef.current) return

      pollingRef.current = true

      try {
        const response = await apiService.getAnalysis(job.job_id)
        if (!active) return

        const data = response.data?.data || response.data || response
        const nextStatus = normalizeStatus(data.status || data.state)

        setJob(current => ({
          ...current,
          ...data,
          status: nextStatus,
        }))

        if (typeof data.progress === 'number') {
          setProgress(Math.min(100, Math.max(0, data.progress)))
        } else if (nextStatus === 'completed') {
          setProgress(100)
        } else if (nextStatus === 'running') {
          setProgress(current => Math.max(current, 35))
        }
      } catch (pollError) {
        if (active) {
          setError(`Unable to retrieve analysis status: ${getErrorMessage(pollError)}`)
          setJob(current => ({ ...current, status: 'failed' }))
        }
      } finally {
        pollingRef.current = false
      }
    }

    poll()

    const intervalId = window.setInterval(poll, 1400)

    return () => {
      active = false
      window.clearInterval(intervalId)
    }
  }, [job?.job_id, isRunning])

  useEffect(() => {
    if (isComplete) setProgress(100)
  }, [isComplete])

  // Validate and select a source file.
  const validateFile = candidate => {
    if (!candidate) return

    const extension = candidate.name.split('.').pop()?.toLowerCase()

    if (!ACCEPTED_EXTENSIONS.includes(extension)) {
      setError(`Unsupported file type. Accepted formats: ${ACCEPTED_EXTENSIONS.join(', ')}.`)
      return
    }

    if (candidate.size > MAX_FILE_SIZE) {
      setError('File is larger than 25 MB. Please choose a smaller file.')
      return
    }

    setError('')
    setFile(candidate)
    setLanguage(getLanguageFromFile(candidate.name))
  }

  const handleDrop = event => {
    event.preventDefault()
    setIsDragging(false)
    validateFile(event.dataTransfer.files?.[0])
  }

  const toggleCheck = id => {
    setSelectedChecks(current =>
      current.includes(id)
        ? current.filter(item => item !== id)
        : [...current, id]
    )
  }

  // Submit the source code and create an analysis job.
  const startAnalysis = async () => {
    if (!canStart || isSubmitting || isRunning || selectedChecks.length === 0) return

    setError('')
    setJob(null)
    setProgress(3)
    setIsSubmitting(true)

    try {
      const payload = {
        file: mode === 'upload' ? file : null,
        code: mode === 'paste' ? code : '',
        language,
        source_name: mode === 'upload' ? file.name : 'Pasted source code',
        assessment_types: selectedChecks,
      }

      const response = await apiService.createAnalysis(payload)
      const data = response.data?.data || response.data || response
      const jobId = data.job_id || data.id

      if (!jobId) {
        throw new Error('The server response did not include an analysis job ID.')
      }

      setJob({
        ...data,
        job_id: jobId,
        status: normalizeStatus(data.status || 'queued'),
      })

      setProgress(typeof data.progress === 'number' ? data.progress : 8)
    } catch (submitError) {
      setError(getErrorMessage(submitError))
      setJob(null)
      setProgress(0)
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <div className="mx-auto max-w-5xl space-y-6">

      {/* Page heading */}
      <div>
        <div className="eyebrow mb-2">Assessment workspace / New scan</div>
        <h1 className="page-title">Analyze an AI Agent</h1>
        <p className="muted mt-1">
          Submit an agent project for security assessment and attack path analysis.
        </p>
      </div>

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_300px]">

        {/* Main analysis form */}
        <section className="surface overflow-hidden">

          <div className="flex items-center justify-between border-b border-line px-5 py-4 md:px-6">
            <div>
              <h2 className="font-semibold text-white">Source code</h2>
              <p className="muted mt-1 text-xs">
                Upload a project file or paste code directly.
              </p>
            </div>
            <div className="rounded-lg border border-accent/20 bg-accent/10 p-2 text-accent">
              <FileCode2 size={19} />
            </div>
          </div>

          <div className="p-5 md:p-6">

            {/* Input mode */}
            <div className="mb-5 flex gap-2 rounded-lg bg-ink p-1">
              <button
                type="button"
                onClick={() => { setMode('upload'); setError('') }}
                className={`flex flex-1 items-center justify-center gap-2 rounded-md px-3 py-2.5 text-sm font-medium transition ${mode === 'upload'
                    ? 'bg-white/[.08] text-white shadow-sm'
                    : 'text-slate-500 hover:text-slate-300'
                  }`}
              >
                <UploadCloud size={15} />
                Upload project
              </button>

              <button
                type="button"
                onClick={() => { setMode('paste'); setError('') }}
                className={`flex flex-1 items-center justify-center gap-2 rounded-md px-3 py-2.5 text-sm font-medium transition ${mode === 'paste'
                    ? 'bg-white/[.08] text-white shadow-sm'
                    : 'text-slate-500 hover:text-slate-300'
                  }`}
              >
                <Code2 size={15} />
                Paste source code
              </button>
            </div>

            {/* File upload */}
            {mode === 'upload' ? (
              <div
                onDragOver={event => {
                  event.preventDefault()
                  setIsDragging(true)
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={handleDrop}
                onClick={() => fileInputRef.current?.click()}
                onKeyDown={event => {
                  if (event.key === 'Enter' || event.key === ' ') {
                    fileInputRef.current?.click()
                  }
                }}
                role="button"
                tabIndex={0}
                className={`flex min-h-64 cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed px-5 py-8 text-center transition ${isDragging
                    ? 'border-accent bg-accent/[.08]'
                    : 'border-slate-600 bg-ink/70 hover:border-accent/60 hover:bg-accent/[.025]'
                  }`}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  className="hidden"
                  accept=".py,.js,.jsx,.ts,.tsx,.zip,.txt,.json"
                  onChange={event => validateFile(event.target.files?.[0])}
                  onClick={event => event.stopPropagation()}
                />

                <span className="mb-4 rounded-2xl border border-line bg-white/[.04] p-4 text-accent">
                  <UploadCloud size={27} />
                </span>

                <span className="text-sm font-semibold text-slate-200">
                  {isDragging ? 'Drop your file to add it' : 'Choose a file or drag it here'}
                </span>

                <span className="mt-2 text-xs text-slate-500">
                  Python, JavaScript, TypeScript, JSON, TXT, or ZIP
                </span>

                <span className="mt-1 text-[11px] text-slate-600">
                  Maximum file size: 25 MB
                </span>

                {file && (
                  <div
                    className="mt-5 flex w-full max-w-sm items-center gap-3 rounded-lg border border-accent/20 bg-accent/[.06] p-3 text-left"
                    onClick={event => event.stopPropagation()}
                  >
                    {file.name.toLowerCase().endsWith('.zip')
                      ? <FileArchive className="shrink-0 text-accent" size={20} />
                      : <FileCode2 className="shrink-0 text-accent" size={20} />
                    }

                    <div className="min-w-0 flex-1">
                      <div className="truncate text-xs font-medium text-slate-200">
                        {file.name}
                      </div>
                      <div className="mt-1 text-[11px] text-slate-500">
                        {(file.size / 1024).toFixed(1)} KB selected
                      </div>
                    </div>

                    <button
                      type="button"
                      aria-label="Remove selected file"
                      onClick={() => {
                        setFile(null)
                        if (fileInputRef.current) fileInputRef.current.value = ''
                      }}
                      className="rounded-md p-1 text-slate-500 hover:bg-white/10 hover:text-white"
                    >
                      <X size={16} />
                    </button>
                  </div>
                )}
              </div>
            ) : (
              /* Source code editor */
              <div>
                <div className="mb-2 flex items-center justify-between">
                  <label htmlFor="source-code" className="text-xs font-medium text-slate-300">
                    Source code input
                  </label>
                  <span className="text-[11px] text-slate-600">
                    {code.length.toLocaleString()} characters
                  </span>
                </div>

                <textarea
                  id="source-code"
                  className="field min-h-64 resize-y font-mono text-xs leading-6"
                  placeholder={'# Paste your AI agent source code here\n\nfrom your_agent import Agent\n\nagent = Agent(...)'}
                  value={code}
                  onChange={event => setCode(event.target.value)}
                  spellCheck="false"
                />
              </div>
            )}

            {/* Language selection */}
            <div className="mt-5 grid gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="language" className="mb-2 block text-xs font-medium text-slate-300">
                  Programming language
                </label>

                <div className="relative">
                  <select
                    id="language"
                    value={language}
                    onChange={event => setLanguage(event.target.value)}
                    className="field appearance-none pr-9"
                  >
                    <option value="auto">Auto detect</option>
                    <option value="python">Python</option>
                    <option value="javascript">JavaScript</option>
                    <option value="typescript">TypeScript</option>
                    <option value="json">JSON</option>
                    <option value="other">Other</option>
                  </select>
                  <ChevronDown size={15} className="pointer-events-none absolute right-3 top-3 text-slate-500" />
                </div>
              </div>

              <div className="flex items-end">
                <div className="flex w-full items-start gap-2 rounded-lg border border-line bg-ink/60 p-3 text-[11px] leading-5 text-slate-500">
                  <CircleHelp size={14} className="mt-0.5 shrink-0 text-slate-400" />
                  Do not submit production secrets or live credentials.
                </div>
              </div>
            </div>

            {/* Assessment configuration */}
            <div className="mt-6 border-t border-line pt-5">
              <div className="mb-3 flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-semibold text-slate-200">
                    Assessment checks
                  </h3>
                  <p className="mt-1 text-xs text-slate-500">
                    Choose the security areas to include.
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => setSelectedChecks(
                    selectedChecks.length === assessmentOptions.length
                      ? []
                      : assessmentOptions.map(option => option.id)
                  )}
                  className="text-[11px] font-medium text-accent hover:text-emerald-300"
                >
                  {selectedChecks.length === assessmentOptions.length ? 'Clear all' : 'Select all'}
                </button>
              </div>

              <div className="grid gap-2 sm:grid-cols-2">
                {assessmentOptions.map(option => {
                  const checked = selectedChecks.includes(option.id)

                  return (
                    <button
                      key={option.id}
                      type="button"
                      onClick={() => toggleCheck(option.id)}
                      className={`flex items-start gap-3 rounded-lg border p-3 text-left transition ${checked
                          ? 'border-accent/25 bg-accent/[.045]'
                          : 'border-line bg-ink/40 hover:bg-white/[.025]'
                        }`}
                    >
                      <span className={`mt-0.5 grid h-4 w-4 shrink-0 place-items-center rounded border ${checked
                          ? 'border-accent bg-accent text-slate-950'
                          : 'border-slate-600 text-transparent'
                        }`}>
                        {checked && <Check size={11} strokeWidth={3} />}
                      </span>

                      <span>
                        <span className="block text-xs font-medium text-slate-200">
                          {option.label}
                        </span>
                        <span className="mt-1 block text-[11px] leading-4 text-slate-500">
                          {option.description}
                        </span>
                      </span>
                    </button>
                  )
                })}
              </div>
            </div>

            {/* Error message */}
            {error && (
              <div
                role="alert"
                className="mt-5 flex items-start gap-2 rounded-lg border border-rose-400/20 bg-rose-400/[.06] p-3 text-xs leading-5 text-rose-200"
              >
                <AlertCircle size={15} className="mt-0.5 shrink-0" />
                {error}
              </div>
            )}

            {/* Submit */}
            <div className="mt-6 flex flex-col justify-between gap-3 border-t border-line pt-5 sm:flex-row sm:items-center">
              <div className="flex items-start gap-2 text-[11px] leading-5 text-slate-500">
                <ShieldCheck size={15} className="mt-0.5 shrink-0 text-accent" />
                {USE_MOCK_DATA
                  ? 'Demo mode: no source code is sent to a backend.'
                  : 'Source code will be sent to the configured AgentXRay API.'
                }
              </div>

              <button
                type="button"
                onClick={startAnalysis}
                disabled={!canStart || selectedChecks.length === 0 || isSubmitting || isRunning}
                className="primary-btn min-w-44"
              >
                {isSubmitting
                  ? <LoaderCircle size={15} className="animate-spin" />
                  : <Play size={15} />
                }
                {isSubmitting ? 'Submitting...' : isRunning ? 'Analysis running...' : 'Start Analysis'}
              </button>
            </div>
          </div>
        </section>

        {/* Workflow information */}
        <aside className="space-y-4">
          <section className="surface p-5">
            <div className="eyebrow mb-3">Workflow</div>

            <div className="space-y-4">
              {[
                ['01', 'Submit source code', 'Upload a supported file or paste code.'],
                ['02', 'Security assessment', 'The analysis worker inspects the selected security areas.'],
                ['03', 'Review report', 'Explore findings, risk levels, and attack paths.'],
              ].map(([number, title, description]) => (
                <div key={number} className="flex gap-3">
                  <div className="grid h-7 w-7 shrink-0 place-items-center rounded-lg border border-line bg-ink text-[10px] font-semibold text-accent">
                    {number}
                  </div>
                  <div>
                    <div className="text-xs font-semibold text-slate-200">{title}</div>
                    <p className="mt-1 text-[11px] leading-5 text-slate-500">{description}</p>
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
              .py, .js, .jsx, .ts, .tsx, .json, .txt, and .zip files.
              ZIP archive inspection requires backend support.
            </p>
          </section>
        </aside>
      </div>

      {/* Analysis status */}
      {job && (
        <section className="surface p-5 md:p-6" aria-live="polite">
          <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-start">
            <div className="flex items-start gap-3">
              <div className={`rounded-lg p-2 ${isComplete
                  ? 'bg-accent/10 text-accent'
                  : isFailed
                    ? 'bg-rose-400/10 text-rose-300'
                    : 'bg-sky-400/10 text-sky-300'
                }`}>
                {isComplete
                  ? <CheckCircle2 size={20} />
                  : isFailed
                    ? <AlertCircle size={20} />
                    : <LoaderCircle size={20} className="animate-spin" />
                }
              </div>

              <div>
                <div className="text-sm font-semibold text-white">
                  {statusLabels[status] || 'Analysis queued'}
                </div>
                <div className="mt-1 text-xs text-slate-500">
                  Job ID: <span className="font-mono text-slate-400">{job.job_id}</span>
                </div>
                <p className="mt-2 text-xs text-slate-400">
                  {job.message || 'Your assessment is being processed.'}
                </p>
              </div>
            </div>

            <span className={`w-fit rounded-full border px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wide ${isComplete
                ? 'border-accent/20 bg-accent/10 text-accent'
                : isFailed
                  ? 'border-rose-400/20 bg-rose-400/10 text-rose-300'
                  : 'border-sky-400/20 bg-sky-400/10 text-sky-300'
              }`}>
              {status}
            </span>
          </div>

          {!isFailed && (
            <div className="mt-5">
              <div className="mb-2 flex items-center justify-between text-[11px]">
                <span className="text-slate-500">Assessment progress</span>
                <span className="font-mono text-slate-300">{progress}%</span>
              </div>

              <div className="h-2 overflow-hidden rounded-full bg-ink">
                <div
                  className="h-full rounded-full bg-accent transition-all duration-700"
                  style={{ width: `${progress}%` }}
                />
              </div>
            </div>
          )}

          {isComplete && (
            <div className="mt-5 flex flex-col justify-between gap-3 rounded-lg border border-accent/20 bg-accent/[.045] p-4 sm:flex-row sm:items-center">
              <div>
                <div className="text-xs font-semibold text-slate-200">
                  Assessment finished
                </div>
                <p className="mt-1 text-[11px] text-slate-500">
                  The demonstration report is ready to review.
                </p>
              </div>

              <button
                type="button"
                onClick={() => navigate(
                  `/results${job.report_id ? `?report_id=${encodeURIComponent(job.report_id)}` : ''}`
                )}
                className="primary-btn"
              >
                View results <ArrowRight size={15} />
              </button>
            </div>
          )}

          {isFailed && (
            <button
              type="button"
              onClick={() => { setJob(null); setProgress(0) }}
              className="secondary-btn mt-4"
            >
              Try again
            </button>
          )}
        </section>
      )}
    </div>
  )
}

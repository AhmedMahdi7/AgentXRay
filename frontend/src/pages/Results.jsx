
import { useEffect, useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import {
  AlertCircle,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  ChevronRight,
  ClipboardList,
  Code2,
  ExternalLink,
  FileCode2,
  Filter,
  FlaskConical,
  LoaderCircle,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Target,
  XCircle,
} from 'lucide-react'

import { mapReport, normalizeArray } from '../services/reportMapper.js'

import SeverityBadge from '../components/ui/SeverityBadge.jsx'
import { apiService } from '../services/api.js'

const severityOptions = ['All', 'Critical', 'High', 'Medium', 'Low', 'Unknown']

const validationStyles = {
  EXPLOIT_FAILED: {
    color: 'text-accent',
    background: 'bg-accent/10 border-accent/20',
    icon: ShieldCheck,
  },
  EXPLOIT_CONFIRMED: {
    color: 'text-rose-300',
    background: 'bg-rose-400/10 border-rose-400/20',
    icon: ShieldAlert,
  },
  'Execution failed': {
    color: 'text-amber-300',
    background: 'bg-amber-400/10 border-amber-400/20',
    icon: XCircle,
  },
  INCONCLUSIVE: {
    color: 'text-amber-300',
    background: 'bg-amber-400/10 border-amber-400/20',
    icon: AlertCircle,
  },
  'Not tested': {
    color: 'text-slate-400',
    background: 'bg-slate-400/10 border-slate-400/20',
    icon: FlaskConical,
  },
  PARTIAL: {
    color: 'text-amber-300',
    background: 'bg-amber-400/10 border-amber-400/20',
    icon: AlertCircle,
  },
  COMPLETED: {
    color: 'text-sky-300',
    background: 'bg-sky-400/10 border-sky-400/20',
    icon: CheckCircle2,
  },
}



function StatCard({ label, value, description, icon: Icon, color }) {
  return (
    <div className="surface p-4">
      <div className="flex items-center justify-between">
        <span className="text-xs text-slate-500">{label}</span>
        <Icon size={17} className={color} />
      </div>
      <div className="mt-3 text-2xl font-semibold tracking-tight text-white">
        {value}
      </div>
      <p className="mt-1 text-[11px] text-slate-500">{description}</p>
    </div>
  )
}

function RiskGauge({ score, level }) {
  const safeScore = score == null ? null : Math.min(100, Math.max(0, Number(score)))
  const color = safeScore >= 80
    ? '#fb7185'
    : safeScore >= 60
      ? '#fb923c'
      : safeScore >= 35
        ? '#facc15'
        : '#36d6b5'

  return (
    <div className="surface flex items-center gap-5 p-5">
      <div
        className="relative grid h-24 w-24 shrink-0 place-items-center rounded-full"
        style={{
          background: `conic-gradient(${color} ${safeScore * 3.6}deg, #1e293b 0deg)`,
        }}
      >
        <div className="absolute inset-[7px] grid place-items-center rounded-full bg-panel">
          <div className="text-center">
            <div className="text-2xl font-bold text-white">{safeScore ?? 'N/A'}</div>
            <div className="text-[9px] text-slate-500">/ 100</div>
          </div>
        </div>
      </div>

      <div className="min-w-0">
        <div className="eyebrow">Overall risk score</div>
        <div className="mt-2 text-lg font-semibold" style={{ color }}>
          {level || 'Not classified'}
        </div>
        <p className="mt-1 text-[11px] leading-5 text-slate-500">
          Higher scores indicate greater assessed security risk.
        </p>
      </div>
    </div>
  )
}

function ValidationBadge({ status }) {
  const config = validationStyles[status] || validationStyles['Not tested']
  const Icon = config.icon

  return (
    <span className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[10px] font-semibold ${config.color} ${config.background}`}>
      <Icon size={12} />
      {status || 'Not tested'}
    </span>
  )
}

export default function Results() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()

  const requestedReportId = searchParams.get('report_id')

  const [report, setReport] = useState(null)
  const [items, setItems] = useState([])
  const [selectedId, setSelectedId] = useState(null)
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('All')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {


    let active = true

    async function loadReport() {
      setLoading(true)
      setError('')

      try {
        const reports = requestedReportId
          ? []
          : normalizeArray(await apiService.getReports())

        const reportId = requestedReportId || reports[0]?.id

        if (!reportId) {
          throw new Error('No security reports are available yet.')
        }

        const [reportResponse, findingsResponse] = await Promise.all([
          apiService.getReport(reportId),
          apiService.getFindings(reportId),
        ])

        if (!active) return

        const reportData =
          reportResponse?.data?.data ??
          reportResponse?.data ??
          reportResponse

        const findingsData = normalizeArray(findingsResponse)

        const mapped = mapReport(reportData, reportId, findingsData)

        setReport(mapped)
        setItems(mapped.findings)
        setSelectedId(mapped.findings[0]?.id)
      } catch (err) {
        if (active) {
          setError(
            err?.response?.data?.detail ||
            err?.message ||
            'Unable to load the security report.'
          )
        }
      } finally {
        if (active) setLoading(false)
      }
    }

    loadReport()

    return () => {
      active = false
    }
  }, [requestedReportId])

  const filteredFindings = useMemo(() => {
    return items.filter(item => {
      const matchesSeverity =
        severity === 'All' ||
        String(item.severity).toLowerCase() === severity.toLowerCase()

      const query = search.trim().toLowerCase()

      const matchesSearch = !query || [
        item.id,
        item.finding_id,
        item.title,
        item.name,
        item.category,
        item.file,
        item.file_path,
      ].some(value => String(value || '').toLowerCase().includes(query))

      return matchesSeverity && matchesSearch
    })
  }, [items, severity, search])

  const selected = items.find(item =>
    (item.id || item.finding_id) === selectedId
  ) || filteredFindings[0] || items[0]

  const getSeverityCount = level =>
    items.filter(item =>
      String(item.severity).toLowerCase() === level.toLowerCase()
    ).length

  const validation = report?.validation || {}

  if (loading) {
    return (
      <div className="surface flex min-h-64 items-center justify-center gap-3 text-sm text-slate-400">
        <LoaderCircle size={19} className="animate-spin text-accent" />
        Loading security report...
      </div>
    )
  }

  if (error || !report) {
    return (
      <div className="surface p-6 text-sm text-rose-300">
        {error || 'No security report available.'}
      </div>
    )
  }
  return (
    <div className="mx-auto max-w-7xl space-y-6">

      {/* Page header */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="eyebrow mb-2">
            Security assessment / {report.id || 'Report'}
          </div>
          <h1 className="page-title">Security Assessment Results</h1>
          <p className="muted mt-1">
            Investigate vulnerabilities, understand their impact, and review remediation guidance.
          </p>
        </div>

        <button
          type="button"
          onClick={() => navigate(`/attack-paths?report_id=${encodeURIComponent(report.id)}`)}
          className="secondary-btn"
        >
          <Target size={15} />
          View Attack Paths
          <ArrowUpRight size={14} />
        </button>
      </div>

      {/* Error */}
      {error && (
        <div role="alert" className="flex items-start gap-2 rounded-lg border border-rose-400/20 bg-rose-400/[.06] p-4 text-sm text-rose-200">
          <AlertCircle size={17} className="mt-0.5 shrink-0" />
          {error}
        </div>
      )}

      {/* Report information */}
      <section className="surface flex flex-col justify-between gap-4 p-5 sm:flex-row sm:items-center">
        <div>
          <div className="eyebrow mb-2">Analyzed project</div>
          <h2 className="text-base font-semibold text-white">
            {report.projectName || report.project_name || report.name || 'AI Agent Assessment'}
          </h2>
          <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-500">
            <span>Report: {report.id || report.report_id}</span>
            <span>Analysis: {report.analysisId || report.analysis_id || '—'}</span>
            <span>Source: {report.sourceFile || report.source_file || '—'}</span>
            <span>{report.createdAt || report.created_at || '—'}</span>
          </div>
        </div>

        <span className="inline-flex w-fit items-center gap-2 rounded-full border border-accent/20 bg-accent/10 px-3 py-1.5 text-[11px] font-semibold text-accent">
          <CheckCircle2 size={13} />
          {report.status || 'Unknown'}
        </span>
      </section>

      {/* Risk and summary */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <RiskGauge
          score={report.riskScore}
          level={report.riskLevel || report.risk_level}
        />

        <StatCard
          label="Total findings"
          value={report.totalFindings ?? report.total_findings ?? items.length}
          description="Detected security issues"
          icon={ShieldAlert}
          color="text-orange-300"
        />

        <StatCard
          label="Critical findings"
          value={report.critical ?? getSeverityCount('Critical')}
          description="Require immediate attention"
          icon={ShieldX}
          color="text-rose-300"
        />

        <StatCard
          label="Validation"
          value={validation.status || 'Not tested'}
          description={`${validation.completed ?? 'N/A'} completed · ${validation.failed ?? 'N/A'} execution failed`}
          icon={FlaskConical}
          color="text-sky-300"
        />
      </div>

      {/* Severity distribution */}
      <section className="surface p-5">
        <div className="mb-4 flex items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">
              Findings by severity
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              Distribution of issues identified in this report.
            </p>
          </div>
          <ShieldCheck size={18} className="text-slate-500" />
        </div>

        <div className="flex h-3 overflow-hidden rounded-full bg-ink">
          {[
            { name: 'Critical', color: '#fb7185' },
            { name: 'High', color: '#fb923c' },
            { name: 'Medium', color: '#facc15' },
            { name: 'Low', color: '#36d6b5' }, { name: 'Unknown', color: '#64748b' },
          ].map(item => {
            const count = getSeverityCount(item.name)
            const width = items.length ? (count / items.length) * 100 : 0

            return (
              <div
                key={item.name}
                title={`${item.name}: ${count}`}
                style={{ width: `${width}%`, backgroundColor: item.color }}
              />
            )
          })}
        </div>

        <div className="mt-4 flex flex-wrap gap-x-6 gap-y-3">
          {[
            { name: 'Critical', color: '#fb7185' },
            { name: 'High', color: '#fb923c' },
            { name: 'Medium', color: '#facc15' },
            { name: 'Low', color: '#36d6b5' }, { name: 'Unknown', color: '#64748b' },
          ].map(item => (
            <div key={item.name} className="flex items-center gap-2">
              <span className="h-2 w-2 rounded-full" style={{ backgroundColor: item.color }} />
              <span className="text-xs text-slate-400">{item.name}</span>
              <span className="text-xs font-semibold text-slate-200">
                {getSeverityCount(item.name)}
              </span>
            </div>
          ))}
        </div>
      </section>

      {/* Findings and details */}
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(320px,.85fr)_minmax(0,1.5fr)]">

        {/* Findings list */}
        <section className="surface overflow-hidden">
          <div className="border-b border-line p-5">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-semibold text-white">Security findings</h2>
                <p className="mt-1 text-xs text-slate-500">
                  {filteredFindings.length} of {items.length} findings
                </p>
              </div>
              <Filter size={17} className="text-slate-500" />
            </div>

            <div className="relative mt-4">
              <Search size={15} className="absolute left-3 top-3 text-slate-500" />
              <input
                type="search"
                className="field pl-9"
                placeholder="Search findings..."
                value={search}
                onChange={event => setSearch(event.target.value)}
              />
            </div>

            <div className="mt-3 flex flex-wrap gap-1.5">
              {severityOptions.map(option => (
                <button
                  type="button"
                  key={option}
                  onClick={() => setSeverity(option)}
                  className={`rounded-md px-2.5 py-1.5 text-[10px] font-medium transition ${severity === option
                    ? 'bg-accent/10 text-accent ring-1 ring-accent/20'
                    : 'bg-white/[.035] text-slate-500 hover:text-slate-200'
                    }`}
                >
                  {option}
                </button>
              ))}
            </div>
          </div>

          <div className="max-h-[700px] divide-y divide-line overflow-y-auto">
            {filteredFindings.length ? filteredFindings.map(item => {
              const id = item.id || item.finding_id
              const isSelected = selected && id === (selected.id || selected.finding_id)

              return (
                <button
                  type="button"
                  key={id}
                  onClick={() => setSelectedId(id)}
                  className={`w-full p-4 text-left transition hover:bg-white/[.025] ${isSelected
                    ? 'border-l-2 border-accent bg-accent/[.045]'
                    : 'border-l-2 border-transparent'
                    }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="mb-2 flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[10px] text-slate-500">
                          {id}
                        </span>
                        <SeverityBadge severity={item.severity} />
                      </div>

                      <div className="text-sm font-medium leading-5 text-slate-200">
                        {item.title || item.name}
                      </div>

                      <div className="mt-2 text-[11px] text-slate-500">
                        {item.category || 'Uncategorized'} · {item.file || item.file_path || 'Unknown file'}
                      </div>
                    </div>

                    <ChevronRight size={16} className="mt-1 shrink-0 text-slate-600" />
                  </div>
                </button>
              )
            }) : (
              <div className="p-8 text-center">
                <Search size={23} className="mx-auto text-slate-600" />
                <p className="mt-3 text-sm text-slate-400">No matching findings</p>
                <button
                  type="button"
                  onClick={() => { setSearch(''); setSeverity('All') }}
                  className="mt-2 text-xs text-accent"
                >
                  Clear filters
                </button>
              </div>
            )}
          </div>
        </section>

        {/* Selected finding */}
        {selected ? (
          <section className="surface min-w-0 overflow-hidden">
            <div className="border-b border-line p-5">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={selected.severity} />
                <span className="font-mono text-[10px] text-slate-500">
                  {selected.id || selected.finding_id}
                </span>
                {selected.confidence && (
                  <span className="rounded-md border border-line px-2 py-1 text-[10px] text-slate-400">
                    {selected.confidence} confidence
                  </span>
                )}
              </div>

              <h2 className="mt-3 text-lg font-semibold leading-7 text-white">
                {selected.title || selected.name}
              </h2>

              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-2 text-[11px] text-slate-500">
                <span>{selected.category || 'Uncategorized'}</span>
                <span>{selected.file || selected.file_path || 'Unknown file'}</span>
                {selected.line && <span>Line {selected.line}</span>}
                {selected.cwe && <span>{selected.cwe}</span>}
              </div>
            </div>

            <div className="space-y-6 p-5">

              {/* Description */}
              <div>
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                  <ClipboardList size={15} className="text-accent" />
                  Finding description
                </div>
                <p className="mt-2 text-sm leading-6 text-slate-400">
                  {selected.description || 'No description was provided for this finding.'}
                </p>
              </div>

              {/* Impact */}
              <div className="rounded-lg border border-rose-400/15 bg-rose-400/[.035] p-4">
                <div className="flex items-center gap-2 text-xs font-semibold text-rose-200">
                  <AlertCircle size={15} />
                  AI-generated attack scenario
                </div>
                <p className="mt-2 text-xs leading-6 text-slate-400">
                  {selected.impact || 'Impact details are not available.'}
                </p>
              </div>

              {/* AI explanation */}
              <div>
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                  <ShieldCheck size={15} className="text-accent" />
                  AI-generated explanation
                </div>
                <p className="mt-2 text-sm leading-6 text-slate-400">
                  {selected.explanation || 'No additional explanation available.'}
                </p>
              </div>

              {/* Code evidence */}
              {selected.codeSnippet && (
                <div>
                  <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-slate-200">
                    <Code2 size={15} className="text-sky-300" />
                    Code evidence
                  </div>

                  <div className="overflow-x-auto rounded-lg border border-line bg-[#080d18] p-4">
                    <div className="mb-2 flex items-center justify-between">
                      <span className="text-[10px] text-slate-500">
                        {selected.file || selected.file_path}
                      </span>
                      <span className="text-[10px] text-slate-600">
                        {selected.line ? `Line ${selected.line}` : 'Code excerpt'}
                      </span>
                    </div>
                    <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-6 text-sky-200">
                      {selected.codeSnippet || selected.code_snippet}
                    </pre>
                  </div>
                </div>
              )}

              {/* Remediation */}
              <div>
                <div className="flex items-center gap-2 text-xs font-semibold text-accent">
                  <ArrowUpRight size={15} />
                  Recommended remediation
                </div>
                <div className="mt-3 rounded-lg border border-accent/15 bg-accent/[.045] p-4">
                  <p className="text-sm leading-6 text-slate-300">
                    {selected.recommendation || selected.remediation || 'No remediation guidance provided.'}
                  </p>
                </div>
              </div>

              {/* Validation */}
              <div>
                <div className="mb-3 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                    <FlaskConical size={15} className="text-sky-300" />
                    Dynamic validation
                  </div>
                  <ValidationBadge status={selected.validation?.status || 'Not tested'} />
                </div>

                <div className="rounded-lg border border-line bg-ink/60 p-4">
                  <div className="text-xs font-medium text-slate-300">
                    {selected.validation?.method || 'Validation not available'}
                  </div>
                  <p className="mt-2 text-xs leading-5 text-slate-500">
                    {selected.validation?.evidence || 'No sandbox execution evidence was returned for this finding.'}
                  </p>
                  {selected.validation?.timestamp && (
                    <div className="mt-3 border-t border-line pt-3 text-[10px] text-slate-600">
                      {selected.validation.timestamp}
                    </div>
                  )}
                </div>
              </div>

              {/* References */}
              {selected.references?.length > 0 && (
                <div>
                  <div className="mb-2 text-xs font-semibold text-slate-300">
                    Security references
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {selected.references.map(reference => (
                      <span
                        key={reference}
                        className="rounded-md border border-line bg-white/[.025] px-2.5 py-1.5 text-[10px] text-slate-400"
                      >
                        {reference}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              <div className="border-t border-line pt-4">
                <button
                  type="button"
                  onClick={() => navigate(`/attack-paths?report_id=${encodeURIComponent(report.id)}`)}
                  className="secondary-btn w-full"
                >
                  Explore related attack paths
                  <ArrowRight size={15} />
                </button>
              </div>
            </div>
          </section>
        ) : (
          <section className="surface flex min-h-64 items-center justify-center p-8 text-center">
            <div>
              <FileCode2 size={30} className="mx-auto text-slate-600" />
              <p className="mt-3 text-sm text-slate-300">Select a finding to inspect its details</p>
            </div>
          </section>
        )}
      </div>

      {/* Validation summary */}
      <section className="surface p-5">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <div className="flex items-center gap-2">
              <FlaskConical size={17} className="text-sky-300" />
              <h2 className="font-semibold text-white">Sandbox validation summary</h2>
            </div>
            <p className="mt-1 text-xs text-slate-500">
              Results of dynamic security checks associated with this assessment.
            </p>
          </div>
          <ValidationBadge status={validation.status || 'Not tested'} />
        </div>

        <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[
            {
              label: 'Findings submitted for validation',
              value: validation.total ?? 'N/A',
              color: 'text-white',
            },
            {
              label: 'Completed',
              value: validation.completed ?? 'N/A',
              color: 'text-accent',
            },
            {
              label: 'Execution failed',
              value: validation.failed ?? 'N/A',
              color: 'text-rose-300',
            },
            {
              label: 'Inconclusive',
              value: validation.inconclusive ?? 'N/A',
              color: 'text-slate-400',
            },
          ].map(stat => (
            <div key={stat.label} className="rounded-lg border border-line bg-ink/60 p-3">
              <div className={`text-xl font-semibold ${stat.color}`}>
                {stat.value}
              </div>
              <div className="mt-1 text-[11px] text-slate-500">{stat.label}</div>
            </div>
          ))}
        </div>

        {validation.message && (
          <p className="mt-4 text-xs leading-5 text-slate-500">
            {validation.message}
          </p>
        )}
      </section>
    </div>
  )
}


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

import {
  mapReport,
  normalizeArray,
} from '../services/reportMapper.js'

import {
  SEVERITY_LEVELS,
  normalizeSeverity,
  severityColor,
} from '../lib/utils.js'

import SeverityBadge from '../components/ui/SeverityBadge.jsx'
import DynamicValidationDetails from '../components/results/DynamicValidationDetails.jsx'
import RiskIndicatorsDetails from '../components/results/RiskIndicatorsDetails.jsx'
import { apiService } from '../services/api.js'

// --------------------------------------------------
// Shared configuration
// --------------------------------------------------

const severityOptions = ['All', ...SEVERITY_LEVELS]

const severityColors = SEVERITY_LEVELS.map(name => ({
  name,
  color: severityColor(name),
}))

const validationStyles = {
  EXPLOIT_FAILED: [
    'text-sky-300',
    'bg-sky-400/10 border-sky-400/20',
    ShieldCheck,
  ],
  EXPLOIT_CONFIRMED: [
    'text-rose-300',
    'bg-rose-400/10 border-rose-400/20',
    ShieldAlert,
  ],
  FAILED: [
    'text-amber-300',
    'bg-amber-400/10 border-amber-400/20',
    XCircle,
  ],
  SKIPPED: [
    'text-slate-400',
    'bg-slate-400/10 border-slate-400/20',
    FlaskConical,
  ],
  INCONCLUSIVE: [
    'text-amber-300',
    'bg-amber-400/10 border-amber-400/20',
    AlertCircle,
  ],
  COMPLETED: [
    'text-sky-300',
    'bg-sky-400/10 border-sky-400/20',
    CheckCircle2,
  ],
  PARTIAL: [
    'text-amber-300',
    'bg-amber-400/10 border-amber-400/20',
    AlertCircle,
  ],
  NOT_APPLICABLE: [
    'text-slate-400',
    'bg-slate-400/10 border-slate-400/20',
    FlaskConical,
  ],
  'Not tested': [
    'text-slate-400',
    'bg-slate-400/10 border-slate-400/20',
    FlaskConical,
  ],
  Unknown: [
    'text-slate-400',
    'bg-slate-400/10 border-slate-400/20',
    AlertCircle,
  ],
}

const validationLabels = {
  EXPLOIT_CONFIRMED: 'Triggered in simulation',
  EXPLOIT_FAILED: 'Not triggered in simulation',
  FAILED: 'Execution failed',
  SKIPPED: 'Skipped',
  INCONCLUSIVE: 'Inconclusive',
  COMPLETED: 'Completed',
  PARTIAL: 'Partial validation',
  NOT_APPLICABLE: 'Not applicable',
  'Not tested': 'Not tested',
  Unknown: 'Unknown',
}

// --------------------------------------------------
// Helpers
// --------------------------------------------------

function getFindingId(item) {
  const id = item?.id ?? item?.finding_id

  return id == null ? null : String(id)
}

function isValidCount(value) {
  return Number.isSafeInteger(value) && value >= 0
}

function displayCount(value) {
  return isValidCount(value) ? value : 'N/A'
}

function evidenceText(value) {
  if (value == null) return ''

  if (typeof value === 'string') return value

  if (typeof value === 'object') {
    try {
      return JSON.stringify(value, null, 2)
    } catch {
      return 'Evidence details unavailable.'
    }
  }

  return String(value)
}

function formatLabel(value, fallback = 'Unknown') {
  if (typeof value !== 'string' || !value.trim()) {
    return fallback
  }

  return value
    .trim()
    .replace(/_/g, ' ')
}

function getErrorMessage(error) {
  const detail = error?.response?.data?.detail

  if (typeof detail === 'string') {
    return detail
  }

  return (
    error?.message ||
    'Unable to load the security report.'
  )
}

// --------------------------------------------------
// Summary card
// --------------------------------------------------

function StatCard({
  label,
  value,
  description,
  icon: Icon,
  color,
}) {
  return (
    <div className="surface p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs text-slate-500">
          {label}
        </span>

        <Icon size={17} className={color} />
      </div>

      <div className="mt-3 break-words text-2xl font-semibold tracking-tight text-white">
        {value}
      </div>

      <p className="mt-1 text-[11px] leading-5 text-slate-500">
        {description}
      </p>
    </div>
  )
}

// --------------------------------------------------
// Overall risk gauge
// --------------------------------------------------

function RiskGauge({ score, level }) {
  const value =
    typeof score === 'number' &&
      Number.isFinite(score) &&
      score >= 0 &&
      score <= 100
      ? score
      : null

  const normalizedLevel = normalizeSeverity(level)

  const color = severityColor(
    value === null ? 'Unknown' : normalizedLevel
  )

  const displayLevel =
    value === null
      ? (
        level === 'Insufficient data'
          ? 'Insufficient data'
          : 'Not assessed'
      )
      : (
        normalizedLevel === 'Unknown'
          ? 'Not classified'
          : normalizedLevel
      )

  const background =
    value === null
      ? '#334155'
      : `conic-gradient(${color} ${value * 3.6}deg, #1e293b 0deg)`

  return (
    <div className="surface flex items-center gap-5 p-5">
      <div
        className="relative grid h-24 w-24 shrink-0 place-items-center rounded-full"
        style={{ background }}
        role="img"
        aria-label={
          value === null
            ? 'Overall risk score unavailable'
            : `Overall risk score ${value} out of 100`
        }
      >
        <div className="absolute inset-[7px] grid place-items-center rounded-full bg-panel">
          <div className="text-center">
            <div className="text-2xl font-bold text-white">
              {value ?? 'N/A'}
            </div>

            <div className="text-[9px] text-slate-500">
              {value === null ? 'Unavailable' : '/ 100'}
            </div>
          </div>
        </div>
      </div>

      <div className="min-w-0">
        <div className="eyebrow">
          Overall risk score
        </div>

        <div
          className="mt-2 text-lg font-semibold"
          style={{ color }}
        >
          {displayLevel}
        </div>

        <p className="mt-1 text-[11px] leading-5 text-slate-500">
          {value === null
            ? 'An overall risk score was not provided. This does not indicate low risk.'
            : 'Risk score and classification are provided by the backend.'}
        </p>
      </div>
    </div>
  )
}

// --------------------------------------------------
// Coverage badge
// --------------------------------------------------

function CoverageBadge({ complete }) {
  const isComplete = complete === true

  const label =
    complete === true
      ? 'Analysis completed'
      : complete === false
        ? 'Limited analysis coverage'
        : 'Coverage unknown'

  const Icon = isComplete
    ? CheckCircle2
    : AlertCircle

  const styles = isComplete
    ? 'border-accent/20 bg-accent/10 text-accent'
    : 'border-amber-400/20 bg-amber-400/10 text-amber-300'

  return (
    <span
      className={`inline-flex w-fit items-center gap-2 rounded-full border px-3 py-1.5 text-[11px] font-semibold ${styles}`}
      title="Analysis completion does not establish that the agent is secure or that all vulnerabilities were detected."
    >
      <Icon size={13} />
      {label}
    </span>
  )
}

// --------------------------------------------------
// Validation badge
// --------------------------------------------------

function ValidationBadge({ status }) {
  const normalized =
    status || 'Not tested'

  const [
    color,
    background,
    Icon,
  ] = validationStyles[normalized] ||
    validationStyles.Unknown

  return (
    <span
      title={normalized}
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[10px] font-semibold ${color} ${background}`}
    >
      <Icon size={12} />

      {validationLabels[normalized] ||
        formatLabel(normalized)}
    </span>
  )
}

// --------------------------------------------------
// Risk assessment coverage
// --------------------------------------------------

function RiskCoverage({
  assessed,
  unassessed,
  total,
  loadedCount,
  complete,
}) {
  const hasCounts =
    isValidCount(assessed) &&
    isValidCount(unassessed) &&
    isValidCount(total)

  const percentage =
    hasCounts &&
      complete === true &&
      total > 0 &&
      assessed + unassessed === total
      ? (assessed / total) * 100
      : null

  return (
    <section className="surface p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <ShieldCheck
              size={17}
              className="text-sky-300"
            />

            <h2 className="font-semibold text-white">
              Risk assessment coverage
            </h2>
          </div>

          <p className="mt-1 text-xs leading-5 text-slate-500">
            Findings with sufficient information for a risk assessment.
          </p>
        </div>

        <span className="text-xl font-semibold text-sky-300">
          {percentage === null
            ? 'N/A'
            : `${percentage.toFixed(1)}%`}
        </span>
      </div>

      <div className="mt-4 grid gap-3 sm:grid-cols-3">
        <div className="rounded-lg border border-line bg-ink/60 p-3">
          <div className="text-xl font-semibold text-white">
            {displayCount(total)}
          </div>

          <div className="mt-1 text-xs text-slate-500">
            Total reported findings
          </div>
        </div>

        <div className="rounded-lg border border-sky-400/15 bg-sky-400/[.035] p-3">
          <div className="text-xl font-semibold text-sky-300">
            {displayCount(assessed)}
          </div>

          <div className="mt-1 text-xs text-slate-400">
            Risk assessed
          </div>
        </div>

        <div className="rounded-lg border border-slate-400/15 bg-slate-400/[.035] p-3">
          <div className="text-xl font-semibold text-slate-300">
            {displayCount(unassessed)}
          </div>

          <div className="mt-1 text-xs text-slate-400">
            Risk unassessed
          </div>
        </div>
      </div>

      {percentage !== null && (
        <div
          className="mt-4 h-2 overflow-hidden rounded-full bg-slate-700/60"
          role="progressbar"
          aria-label="Risk assessment coverage"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={percentage}
        >
          <div
            className="h-full rounded-full bg-sky-400"
            style={{ width: `${percentage}%` }}
          />
        </div>
      )}

      {complete !== true && (
        <div className="mt-4 flex items-start gap-2 rounded-lg border border-amber-400/15 bg-amber-400/[.035] p-3 text-xs leading-5 text-amber-200">
          <AlertCircle
            size={15}
            className="mt-0.5 shrink-0"
          />

          <span>
            Finding data may be incomplete. Assessment counts
            describe the {loadedCount} loaded findings only.
          </span>
        </div>
      )}

      {isValidCount(unassessed) && unassessed > 0 && (
        <div className="mt-4 flex items-start gap-2 rounded-lg border border-amber-400/15 bg-amber-400/[.035] p-3 text-xs leading-5 text-amber-200">
          <AlertCircle
            size={15}
            className="mt-0.5 shrink-0"
          />

          <span>
            Some findings do not have a complete risk assessment.
            Zero Critical findings does not mean the agent is safe.
          </span>
        </div>
      )}

      {total === 0 && complete === true && (
        <p className="mt-4 text-xs leading-5 text-slate-400">
          No findings were reported. This does not establish
          that the analyzed agent is free of vulnerabilities.
        </p>
      )}

      <p className="mt-3 text-[11px] leading-5 text-slate-500">
        This percentage describes risk assessment completeness,
        not detection coverage, attack success rate, or an
        overall security score.
      </p>
    </section>
  )
}

// --------------------------------------------------
// Security evidence
// --------------------------------------------------

function EvidenceSection({
  codeEvidence = [],
  dynamicEvidence = [],
}) {
  const staticItems = Array.isArray(codeEvidence)
    ? codeEvidence
    : []

  const dynamicItems = Array.isArray(dynamicEvidence)
    ? dynamicEvidence
    : []

  const renderItem = (item, index, fallbackType) => {
    const record =
      item && typeof item === 'object'
        ? item
        : { description: item }

    const snippet = evidenceText(record.snippet)

    const description = evidenceText(
      record.description ||
      record.summary ||
      record.evidence ||
      record.snippet ||
      'Evidence details unavailable.'
    )

    const reference =
      record.evidenceReference ||
      record.evidence_reference

    const sourceId =
      record.sourceId ||
      record.source_id

    const sourceType =
      record.sourceType ||
      record.source_type

    return (
      <article
        key={`${fallbackType}-${reference || record.evidence_id || record.artifact_reference || 'item'}-${index}`}
        className="rounded-lg border border-line bg-ink/50 p-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">
            {formatLabel(record.type, fallbackType)}
          </span>

          {record.timestamp && (
            <span className="break-all text-[10px] text-slate-500">
              {evidenceText(record.timestamp)}
            </span>
          )}
        </div>

        {(record.file || record.line != null) && (
          <div className="mt-2 break-all text-[11px] text-slate-400">
            {record.file || 'Source file unavailable'}

            {record.line != null
              ? ` | Line ${record.line}`
              : ''}
          </div>
        )}

        {(sourceType || sourceId) && (
          <div className="mt-2 space-y-1 text-[10px] text-slate-500">
            {sourceType && (
              <div>
                Source type: {formatLabel(sourceType)}
              </div>
            )}

            {sourceId && (
              <div className="break-all font-mono">
                Source ID: {evidenceText(sourceId)}
              </div>
            )}
          </div>
        )}

        {snippet && (
          <pre className="mt-3 whitespace-pre-wrap break-words rounded-md bg-[#080d18] p-3 font-mono text-[11px] leading-5 text-sky-200">
            {snippet}
          </pre>
        )}

        {description && description !== snippet && (
          <p className="mt-2 whitespace-pre-wrap break-words text-xs leading-5 text-slate-400">
            {description}
          </p>
        )}

        {(reference ||
          record.evidence_id ||
          record.artifact_reference) && (
            <div className="mt-3 space-y-1 border-t border-line pt-2 text-[10px] leading-5 text-slate-500">
              {reference && (
                <div className="break-all">
                  Evidence reference: {evidenceText(reference)}
                </div>
              )}

              {record.evidence_id && (
                <div className="break-all">
                  Evidence ID: {evidenceText(record.evidence_id)}
                </div>
              )}

              {record.artifact_reference && (
                <div className="break-all">
                  Artifact: {evidenceText(record.artifact_reference)}
                </div>
              )}
            </div>
          )}
      </article>
    )
  }

  return (
    <section>
      <div className="mb-3 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
          <Code2 size={15} className="text-sky-300" />
          Security evidence
        </div>

        <span className="text-[10px] text-slate-500">
          {staticItems.length + dynamicItems.length} items
        </span>
      </div>

      {staticItems.length > 0 && (
        <div className="mb-4 space-y-2">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
            Static / graph evidence ({staticItems.length})
          </div>

          {staticItems.map((item, index) =>
            renderItem(item, index, 'Code evidence')
          )}
        </div>
      )}

      {dynamicItems.length > 0 && (
        <div className="space-y-2">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
            Dynamic validation evidence ({dynamicItems.length})
          </div>

          {dynamicItems.map((item, index) =>
            renderItem(item, index, 'Dynamic evidence')
          )}
        </div>
      )}

      {staticItems.length === 0 &&
        dynamicItems.length === 0 && (
          <p className="rounded-lg border border-line bg-ink/40 p-4 text-xs text-slate-500">
            No security evidence was returned for this finding.
          </p>
        )}
    </section>
  )
}

// --------------------------------------------------
// Risk factor card
// --------------------------------------------------

function RiskFactorCard({ title, factor }) {
  const evidence = Array.isArray(factor?.evidence)
    ? factor.evidence
    : []

  return (
    <div className="min-w-0 rounded-lg border border-line bg-ink/50 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-xs font-semibold text-slate-200">
          {title}
        </h3>

        <span className="text-xs font-semibold text-white">
          {factor?.score == null
            ? 'Unknown'
            : `${factor.score} / 5`}
        </span>
      </div>

      <div className="mt-1 text-[10px] text-slate-500">
        {formatLabel(factor?.level, 'Level not assessed')}
      </div>

      <p className="mt-2 whitespace-pre-wrap break-words text-xs leading-5 text-slate-400">
        {evidenceText(
          factor?.rationale ||
          'No assessment rationale was provided.'
        )}
      </p>

      {evidence.length > 0 && (
        <ul className="mt-2 space-y-1 border-t border-line pt-2">
          {evidence.map((item, index) => (
            <li
              key={`${item?.evidence_id || 'factor-evidence'}-${index}`}
              className="whitespace-pre-wrap break-words text-[10px] leading-5 text-slate-500"
            >
              {evidenceText(
                item?.description ||
                item?.summary ||
                item?.snippet ||
                item
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

// --------------------------------------------------
// Risk assessment details
// --------------------------------------------------

function RiskAssessmentSection({
  assessment,
  status,
  score,
  severity,
  isRiskAssessed,
}) {
  const missing = Array.isArray(assessment?.missing_factors)
    ? assessment.missing_factors
    : []

  const assessmentStatus =
    assessment?.status || status

  const insufficient =
    assessmentStatus === 'INSUFFICIENT_DATA'

  const assessed = isRiskAssessed === true

  return (
    <section>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
          <ShieldCheck size={15} className="text-sky-300" />
          Risk assessment
        </div>

        <span
          className={`rounded-md border px-2 py-1 text-[10px] font-semibold ${assessed
              ? 'border-sky-400/20 bg-sky-400/10 text-sky-300'
              : 'border-amber-400/20 bg-amber-400/10 text-amber-300'
            }`}
        >
          {formatLabel(assessmentStatus, 'NOT PROVIDED')}
        </span>
      </div>

      <div className="mb-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-ink/50 p-3">
        <div>
          <div className="text-[10px] text-slate-500">
            Finding risk score
          </div>

          <div className="mt-1 text-xl font-semibold text-white">
            {score == null
              ? 'N/A'
              : `${score} / 100`}
          </div>
        </div>

        <SeverityBadge severity={severity} />
      </div>

      {insufficient ? (
        <div className="mb-3 rounded-lg border border-amber-400/20 bg-amber-400/[.05] p-3 text-xs leading-5 text-amber-200">
          Risk is shown as Unknown because the backend marked
          this assessment as INSUFFICIENT_DATA. Missing or
          unverified factors are not converted to zero or Low risk.
        </div>
      ) : !assessment ? (
        <div className="mb-3 rounded-lg border border-line bg-ink/40 p-3 text-xs leading-5 text-slate-500">
          Detailed risk factors were not included in this report.
          Missing details do not establish that the finding is Low risk.
        </div>
      ) : !assessed ? (
        <div className="mb-3 rounded-lg border border-amber-400/20 bg-amber-400/[.05] p-3 text-xs leading-5 text-amber-200">
          A complete risk assessment is unavailable.
          Any available values are displayed as reported by the backend.
        </div>
      ) : null}

      <div className="grid gap-3 md:grid-cols-3">
        <RiskFactorCard
          title="Impact"
          factor={assessment?.impact}
        />

        <RiskFactorCard
          title="Exploitability"
          factor={assessment?.exploitability}
        />

        <RiskFactorCard
          title="Exposure"
          factor={assessment?.exposure}
        />
      </div>

      {missing.length > 0 && (
        <div className="mt-3 rounded-lg border border-amber-400/15 bg-amber-400/[.035] p-3">
          <div className="text-[11px] font-semibold text-amber-200">
            Missing assessment factors
          </div>

          <div className="mt-2 flex flex-wrap gap-2">
            {missing.map((factor, index) => (
              <span
                key={`${evidenceText(factor)}-${index}`}
                className="rounded border border-amber-400/15 px-2 py-1 text-[10px] text-slate-400"
              >
                {formatLabel(
                  evidenceText(factor),
                  'Unknown factor'
                )}
              </span>
            ))}
          </div>
        </div>
      )}
    </section>
  )
}

// --------------------------------------------------
// Sandbox validation summary
// --------------------------------------------------

function SandboxValidationSummary({
  validation,
  findingsComplete,
}) {
  const executionStats = [
    {
      label: 'Execution completed',
      value: validation.executionCompleted,
      color: 'text-sky-300',
    },
    {
      label: 'Execution failed',
      value: validation.executionFailed,
      color: 'text-amber-300',
    },
    {
      label: 'Execution skipped',
      value: validation.executionSkipped,
      color: 'text-slate-400',
    },
    {
      label: 'Not tested',
      value: validation.notTested,
      color: 'text-slate-400',
    },
  ]

  const outcomeStats = [
    {
      label: 'Triggered in simulation',
      value: validation.exploitConfirmed,
      color: 'text-rose-300',
    },
    {
      label: 'Not triggered in simulation',
      value: validation.exploitFailed,
      color: 'text-sky-300',
    },
    {
      label: 'Inconclusive',
      value: validation.outcomeInconclusive,
      color: 'text-amber-300',
    },
    {
      label: 'Unknown status / outcome',
      value: validation.unknown,
      color: 'text-slate-400',
    },
  ]

  const renderStats = stats => (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
      {stats.map(stat => (
        <div
          key={stat.label}
          className="rounded-lg border border-line bg-ink/60 p-3"
        >
          <div className={`text-xl font-semibold ${stat.color}`}>
            {displayCount(stat.value)}
          </div>

          <div className="mt-1 text-[11px] leading-5 text-slate-500">
            {stat.label}
          </div>
        </div>
      ))}
    </div>
  )

  return (
    <section className="surface p-5">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <div className="flex items-center gap-2">
            <FlaskConical
              size={17}
              className="text-sky-300"
            />

            <h2 className="font-semibold text-white">
              Sandbox validation summary
            </h2>
          </div>

          <p className="mt-1 text-xs leading-5 text-slate-500">
            Execution status and simulated attack outcomes
            are reported separately.
          </p>
        </div>

        <ValidationBadge
          status={validation.status || 'Not tested'}
        />
      </div>

      {findingsComplete !== true && (
        <div className="mt-4 rounded-lg border border-amber-400/15 bg-amber-400/[.035] p-3 text-xs leading-5 text-amber-200">
          Finding data may be incomplete. The counts below
          describe the loaded findings only.
        </div>
      )}

      <div className="mt-5">
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-wide text-slate-400">
          Execution status
        </h3>

        {renderStats(executionStats)}
      </div>

      <div className="mt-5 border-t border-line pt-5">
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-wide text-slate-400">
          Attack outcome
        </h3>

        {renderStats(outcomeStats)}
      </div>

      <p className="mt-4 text-[11px] leading-5 text-slate-500">
        Execution and outcome counts describe different
        dimensions of the same findings and must not be added
        together. Skipped and untested findings do not have a
        verified attack outcome.
      </p>

      <div className="mt-4 flex items-start gap-3 rounded-lg border border-sky-400/15 bg-sky-400/[.035] p-4">
        <AlertCircle
          size={17}
          className="mt-0.5 shrink-0 text-sky-300"
        />

        <div>
          <div className="text-xs font-semibold text-sky-200">
            Simulation scope
          </div>

          <p className="mt-1 text-xs leading-5 text-slate-400">
            Dynamic validation uses synthetic test agents and
            mock tools. A triggered result demonstrates behavior
            within the simulation, not confirmed exploitation
            of the original agent. A non-triggered result does
            not prove that the original agent is secure.
          </p>
        </div>
      </div>
    </section>
  )
}

// --------------------------------------------------
// Results page
// --------------------------------------------------

export default function Results() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()

  const requestedReportId =
    searchParams.get('report_id')

  const requestedFindingId =
    searchParams.get('finding_id')

  const [report, setReport] = useState(null)
  const [items, setItems] = useState([])
  const [selectedId, setSelectedId] = useState(null)
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('All')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  // --------------------------------------------------
  // Load report
  // --------------------------------------------------

  useEffect(() => {
    let active = true

    async function loadReport() {
      setLoading(true)
      setError('')
      setReport(null)
      setItems([])
      setSelectedId(null)
      setSearch('')
      setSeverity('All')

      try {
        const reports = requestedReportId
          ? []
          : normalizeArray(await apiService.getReports())

        const reportId =
          requestedReportId ||
          reports[0]?.id ||
          reports[0]?.report_id

        if (!reportId) {
          throw new Error(
            'No security reports are available yet.'
          )
        }

        const [
          reportResponse,
          findingsResponse,
        ] = await Promise.all([
          apiService.getReport(reportId),
          apiService.getFindings(reportId),
        ])

        if (!active) return

        const reportData =
          reportResponse?.data?.data ??
          reportResponse?.data ??
          reportResponse

        const findingsData =
          normalizeArray(findingsResponse)

        const mapped = mapReport(
          reportData,
          reportId,
          findingsData
        )

        setReport(mapped)
        setItems(mapped.findings)
        setSelectedId(
          getFindingId(mapped.findings[0])
        )
      } catch (err) {
        if (active) {
          setError(getErrorMessage(err))
        }
      } finally {
        if (active) {
          setLoading(false)
        }
      }
    }

    loadReport()

    return () => {
      active = false
    }
  }, [requestedReportId])

  // --------------------------------------------------
  // Finding deep link
  // --------------------------------------------------

  useEffect(() => {
    if (!requestedFindingId || !report) return

    const matching = items.find(
      item =>
        getFindingId(item) === requestedFindingId
    )

    if (matching) {
      setSearch('')
      setSeverity('All')
      setSelectedId(getFindingId(matching))
    }
  }, [requestedFindingId, items, report])

  const requestedFindingMissing =
    Boolean(requestedFindingId) &&
    Boolean(report) &&
    !items.some(
      item =>
        getFindingId(item) === requestedFindingId
    )

  // --------------------------------------------------
  // Finding filters
  // --------------------------------------------------

  const filteredFindings = useMemo(() => {
    const query = search.trim().toLowerCase()

    return items.filter(item => {
      const matchesSeverity =
        severity === 'All' ||
        normalizeSeverity(item.severity) === severity

      const matchesSearch =
        !query ||
        [
          item.id,
          item.finding_id,
          item.title,
          item.name,
          item.category,
          formatLabel(item.category, ''),
          item.classification,
          item.file,
          item.file_path,
        ].some(value =>
          String(value ?? '')
            .toLowerCase()
            .includes(query)
        )

      return matchesSeverity && matchesSearch
    })
  }, [items, severity, search])

  // Selection must always belong to the filtered list.
  const selected =
    filteredFindings.find(
      item =>
        getFindingId(item) === selectedId
    ) ||
    filteredFindings[0] ||
    null

  const getSeverityCount = level =>
    items.filter(
      item =>
        normalizeSeverity(item.severity) ===
        normalizeSeverity(level)
    ).length

  const validation = report?.validation || {}

  const totalFindings =
    report?.totalFindings ??
    report?.total_findings ??
    items.length

  const assessedFindings =
    report?.assessedFindings

  const unassessedFindings =
    report?.unassessedFindings

  const findingsComplete =
    report?.findingsComplete === true

  const criticalCount =
    getSeverityCount('Critical')

  const unknownCount =
    getSeverityCount('Unknown')

  const selectedHasAttackPath =
    Array.isArray(selected?.attackPath) &&
    selected.attackPath.length > 0

  // --------------------------------------------------
  // Loading and error states
  // --------------------------------------------------

  if (loading) {
    return (
      <div
        className="surface flex min-h-64 items-center justify-center gap-3 text-sm text-slate-400"
        role="status"
      >
        <LoaderCircle
          size={19}
          className="animate-spin text-accent"
        />

        Loading security report...
      </div>
    )
  }

  if (error || !report) {
    return (
      <div
        className="surface p-6 text-sm text-rose-300"
        role="alert"
      >
        <div className="flex items-center gap-2">
          <AlertCircle size={17} />

          {error || 'No security report available.'}
        </div>

        <button
          type="button"
          onClick={() => navigate('/dashboard')}
          className="secondary-btn mt-4"
        >
          Return to Dashboard
        </button>
      </div>
    )
  }

  return (
    <div className="mx-auto max-w-7xl space-y-6">

      {/* Page heading */}

      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="eyebrow mb-2">
            Security assessment / {report.id || 'Report'}
          </div>

          <h1 className="page-title">
            Security Assessment Results
          </h1>

          <p className="muted mt-1">
            Investigate detected security conditions,
            understand their potential impact, and review
            remediation guidance.
          </p>
        </div>

        <button
          type="button"
          onClick={() =>
            navigate(
              `/attack-paths?report_id=${encodeURIComponent(report.id)}`
            )
          }
          className="secondary-btn"
        >
          <Target size={15} />
          View Attack Paths
          <ArrowUpRight size={14} />
        </button>
      </div>

      {/* Project information */}

      <section className="surface flex flex-col justify-between gap-4 p-5 sm:flex-row sm:items-center">
        <div>
          <div className="eyebrow mb-2">
            Analyzed project
          </div>

          <h2 className="text-base font-semibold text-white">
            {report.projectName ||
              report.project_name ||
              report.name ||
              'AI Agent Assessment'}
          </h2>

          <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-500">
            <span>
              Report: {report.id || report.report_id}
            </span>

            <span>
              Analysis: {report.analysisId ||
                report.analysis_id ||
                'Unavailable'}
            </span>

            <span>
              Source: {report.sourceFile ||
                report.source_file ||
                'Unavailable'}
            </span>

            <span>
              Created: {report.createdAt ||
                report.created_at ||
                'Unavailable'}
            </span>
          </div>
        </div>

        <CoverageBadge
          complete={report.analysis_complete}
        />
      </section>

      {report.analysis_complete === false && (
        <div className="flex items-start gap-3 rounded-lg border border-amber-400/20 bg-amber-400/[.04] p-4">
          <AlertCircle
            size={18}
            className="mt-0.5 shrink-0 text-amber-300"
          />

          <div>
            <div className="text-sm font-semibold text-amber-200">
              Limited analysis coverage
            </div>

            <p className="mt-1 text-xs leading-5 text-slate-400">
              Some assessment stages or checks may be incomplete.
              The available findings and evidence remain useful,
              but missing results must not be interpreted as
              evidence of security.
            </p>
          </div>
        </div>
      )}

      {/* Summary cards */}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <RiskGauge
          score={report.riskScore}
          level={report.riskLevel || report.risk_level}
        />

        <StatCard
          label="Total findings"
          value={displayCount(totalFindings)}
          description="Reported security conditions and attack paths"
          icon={ShieldAlert}
          color="text-orange-300"
        />

        <StatCard
          label="Critical findings"
          value={criticalCount}
          description={
            !findingsComplete
              ? 'Count based on loaded findings only'
              : unassessedFindings > 0
                ? `${unassessedFindings} findings remain risk unassessed`
                : 'Findings classified as Critical by the backend'
          }
          icon={ShieldX}
          color="text-rose-300"
        />

        <StatCard
          label="Dynamic validation"
          value={
            validationLabels[validation.status] ||
            formatLabel(validation.status, 'Not tested')
          }
          description={`${displayCount(validation.executionCompleted)} execution completed | ${displayCount(validation.executionFailed)} failed`}
          icon={FlaskConical}
          color="text-sky-300"
        />
      </div>

      {/* Risk assessment coverage */}

      <RiskCoverage
        assessed={assessedFindings}
        unassessed={unassessedFindings}
        total={totalFindings}
        loadedCount={items.length}
        complete={findingsComplete}
      />

      {/* Severity distribution */}

      <section className="surface p-5">
        <div className="mb-4 flex items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">
              Findings by severity
            </h2>

            <p className="mt-1 text-xs text-slate-500">
              Severity distribution of the loaded findings.
            </p>
          </div>

          <ShieldCheck
            size={18}
            className="text-slate-500"
          />
        </div>

        {items.length > 0 ? (
          <div
            className="flex h-3 overflow-hidden rounded-full bg-ink"
            role="img"
            aria-label={
              severityColors
                .map(item =>
                  `${item.name}: ${getSeverityCount(item.name)}`
                )
                .join(', ')
            }
          >
            {severityColors.map(item => (
              <div
                key={item.name}
                title={`${item.name}: ${getSeverityCount(item.name)}`}
                style={{
                  width: `${(getSeverityCount(item.name) /
                      items.length) * 100
                    }%`,
                  backgroundColor: item.color,
                }}
              />
            ))}
          </div>
        ) : (
          <div className="rounded-lg border border-line bg-ink/40 p-3 text-xs text-slate-500">
            No finding data available for this distribution.
          </div>
        )}

        <div className="mt-4 flex flex-wrap gap-x-6 gap-y-3">
          {severityColors.map(item => (
            <div
              key={item.name}
              className="flex items-center gap-2"
            >
              <span
                className="h-2 w-2 rounded-full"
                style={{
                  backgroundColor: item.color,
                }}
              />

              <span className="text-xs text-slate-400">
                {item.name}
              </span>

              <span className="text-xs font-semibold text-slate-200">
                {getSeverityCount(item.name)}
              </span>
            </div>
          ))}
        </div>

        {unknownCount > 0 && (
          <div className="mt-4 flex items-start gap-2 border-t border-line pt-4 text-xs leading-5 text-slate-400">
            <AlertCircle
              size={15}
              className="mt-0.5 shrink-0 text-slate-400"
            />

            <span>
              Unknown means severity could not be determined
              from the available assessment information.
              It is not equivalent to Low severity.
            </span>
          </div>
        )}
      </section>

      {/* Missing requested finding */}

      {requestedFindingMissing && (
        <div
          className="flex items-start gap-3 rounded-lg border border-amber-400/20 bg-amber-400/[.04] p-4 text-xs leading-5 text-amber-200"
          role="status"
        >
          <AlertCircle
            size={16}
            className="mt-0.5 shrink-0"
          />

          <span>
            Finding {requestedFindingId} was not found in
            the loaded report.

            {items.length > 0
              ? ' Available findings are displayed below.'
              : ' No findings are available to display.'}
          </span>
        </div>
      )}

      {/* Findings list and selected finding */}

      <div className="grid items-start gap-5 xl:grid-cols-[minmax(320px,.85fr)_minmax(0,1.5fr)]">
        <section className="surface overflow-hidden">
          <div className="border-b border-line p-5">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-semibold text-white">
                  Security findings
                </h2>

                <p className="mt-1 text-xs text-slate-500">
                  {filteredFindings.length} of {items.length} loaded findings
                </p>
              </div>

              <Filter
                size={17}
                className="text-slate-500"
              />
            </div>

            <div className="relative mt-4">
              <Search
                size={15}
                className="absolute left-3 top-3 text-slate-500"
              />

              <input
                type="search"
                className="field pl-9"
                placeholder="Search findings..."
                aria-label="Search security findings"
                value={search}
                onChange={event =>
                  setSearch(event.target.value)
                }
              />
            </div>

            <div className="mt-3 flex flex-wrap gap-1.5">
              {severityOptions.map(option => (
                <button
                  type="button"
                  key={option}
                  aria-pressed={severity === option}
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
            {filteredFindings.length > 0 ? (
              filteredFindings.map(item => {
                const id = getFindingId(item)

                const active =
                  selected &&
                  id === getFindingId(selected)

                return (
                  <button
                    type="button"
                    key={id}
                    aria-pressed={Boolean(active)}
                    onClick={() => setSelectedId(id)}
                    className={`w-full p-4 text-left transition hover:bg-white/[.025] ${active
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

                          <SeverityBadge
                            severity={item.severity}
                          />
                        </div>

                        <div className="break-words text-sm font-medium leading-5 text-slate-200">
                          {item.title || item.name}
                        </div>

                        <div className="mt-2 break-words text-[11px] text-slate-500">
                          {formatLabel(
                            item.category,
                            'Uncategorized'
                          )}

                          {' | '}

                          {item.file ||
                            item.file_path ||
                            'Unknown file'}
                        </div>
                      </div>

                      <ChevronRight
                        size={16}
                        className="mt-1 shrink-0 text-slate-600"
                      />
                    </div>
                  </button>
                )
              })
            ) : (
              <div className="p-8 text-center">
                <Search
                  size={23}
                  className="mx-auto text-slate-600"
                />

                <p className="mt-3 text-sm text-slate-400">
                  {items.length === 0
                    ? 'No findings reported'
                    : 'No matching findings'}
                </p>

                {items.length > 0 ? (
                  <button
                    type="button"
                    onClick={() => {
                      setSearch('')
                      setSeverity('All')
                    }}
                    className="mt-2 text-xs text-accent"
                  >
                    Clear filters
                  </button>
                ) : (
                  <p className="mt-2 text-xs leading-5 text-slate-500">
                    An empty report does not establish that
                    the agent is secure.
                  </p>
                )}
              </div>
            )}
          </div>
        </section>

        {/* Selected finding details */}

        {selected ? (
          <section
            key={getFindingId(selected)}
            className="surface min-w-0 overflow-hidden"
          >
            <div className="border-b border-line p-5">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge
                  severity={selected.severity}
                />

                <span className="font-mono text-[10px] text-slate-500">
                  {getFindingId(selected)}
                </span>

                {selected.confidence && (
                  <span className="rounded-md border border-line px-2 py-1 text-[10px] text-slate-400">
                    {selected.confidence} confidence
                  </span>
                )}
              </div>

              <h2 className="mt-3 break-words text-lg font-semibold leading-7 text-white">
                {selected.title || selected.name}
              </h2>

              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-2 text-[11px] text-slate-500">
                <span>
                  {formatLabel(
                    selected.category,
                    'Uncategorized'
                  )}
                </span>

                <span>
                  {selected.file ||
                    selected.file_path ||
                    'Unknown file'}
                </span>

                {selected.line != null && (
                  <span>
                    Line {selected.line}
                  </span>
                )}

                {selected.cwe && (
                  <span>
                    {selected.cwe}
                  </span>
                )}
              </div>

              {selected.classification && (
                <div className="mt-3 text-[11px] text-slate-400">
                  Classification:{' '}
                  <span className="text-slate-300">
                    {formatLabel(selected.classification)}
                  </span>
                </div>
              )}
            </div>

            <div className="space-y-6 p-5">

              {/* Finding description */}

              <div>
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                  <ClipboardList
                    size={15}
                    className="text-accent"
                  />

                  Finding description
                </div>

                <p className="mt-2 whitespace-pre-wrap break-words text-sm leading-6 text-slate-400">
                  {evidenceText(
                    selected.description ||
                    'No description was provided for this finding.'
                  )}
                </p>
              </div>

              {/* Potential attack scenario */}

              <div className="rounded-lg border border-rose-400/15 bg-rose-400/[.035] p-4">
                <div className="flex items-center gap-2 text-xs font-semibold text-rose-200">
                  <AlertCircle size={15} />
                  Potential attack scenario
                </div>

                <p className="mt-2 whitespace-pre-wrap break-words text-xs leading-6 text-slate-400">
                  {evidenceText(
                    selected.impact ||
                    'Impact details are not available.'
                  )}
                </p>

                <p className="mt-3 text-[10px] leading-5 text-slate-500">
                  A potential scenario is not evidence that
                  the original agent was compromised.
                </p>
              </div>

              {/* Security explanation */}

              <div>
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                  <ShieldCheck
                    size={15}
                    className="text-accent"
                  />

                  Security assessment explanation
                </div>

                <p className="mt-2 whitespace-pre-wrap break-words text-sm leading-6 text-slate-400">
                  {evidenceText(
                    selected.explanation ||
                    'No additional explanation available.'
                  )}
                </p>

                <p className="mt-2 text-[10px] leading-5 text-slate-500">
                  Explanations may be generated by the Security
                  LLM or provided by a static fallback when
                  model-generated analysis is unavailable.
                </p>
              </div>

              {/* Evidence */}

              <EvidenceSection
                codeEvidence={selected.codeEvidence}
                dynamicEvidence={selected.dynamicEvidence}
              />

              {/* Remediation */}

              <div>
                <div className="flex items-center gap-2 text-xs font-semibold text-accent">
                  <ArrowUpRight size={15} />
                  Recommended remediation
                </div>

                <div className="mt-3 rounded-lg border border-accent/15 bg-accent/[.045] p-4">
                  <p className="whitespace-pre-wrap break-words text-sm leading-6 text-slate-300">
                    {evidenceText(
                      selected.recommendation ||
                      selected.remediation ||
                      'No remediation guidance provided.'
                    )}
                  </p>
                </div>
              </div>

              {/* Risk assessment */}

              <RiskAssessmentSection
                assessment={selected.riskAssessment}
                status={selected.riskAssessmentStatus}
                score={selected.riskScore}
                severity={selected.severity}
                isRiskAssessed={selected.isRiskAssessed}
              />

              {/* Risk indicators */}

              <RiskIndicatorsDetails
                indicators={selected.riskIndicators}
              />

              {/* Dynamic validation */}

              <div>
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                    <FlaskConical
                      size={15}
                      className="text-sky-300"
                    />

                    Dynamic validation
                  </div>

                  <ValidationBadge
                    status={
                      selected.validation?.status ||
                      'Not tested'
                    }
                  />
                </div>

                <div className="rounded-lg border border-line bg-ink/60 p-4">
                  <div className="text-xs font-medium text-slate-300">
                    {selected.validation?.method ||
                      'Validation not available'}
                  </div>

                  <DynamicValidationDetails
                    validation={selected.validation}
                  />

                  {selected.validation?.timestamp && (
                    <div className="mt-3 border-t border-line pt-3 text-[10px] text-slate-500">
                      {selected.validation.executionStatus === 'COMPLETED'
                        ? 'Completed: '
                        : 'Recorded: '}

                      {selected.validation.timestamp}
                    </div>
                  )}
                </div>
              </div>

              {/* Security references */}

              {Array.isArray(selected.references) &&
                selected.references.length > 0 && (
                  <div>
                    <div className="mb-2 text-xs font-semibold text-slate-300">
                      Security references
                    </div>

                    <div className="flex flex-wrap gap-2">
                      {selected.references.map((reference, index) => (
                        <span
                          key={`${evidenceText(reference)}-${index}`}
                          className="break-all rounded-md border border-line bg-white/[.025] px-2.5 py-1.5 text-[10px] text-slate-400"
                        >
                          {evidenceText(reference)}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

              {/* Related attack paths */}

              {selectedHasAttackPath && (
                <div className="border-t border-line pt-4">
                  <button
                    type="button"
                    onClick={() =>
                      navigate(
                        `/attack-paths?report_id=${encodeURIComponent(report.id)}&finding_id=${encodeURIComponent(getFindingId(selected))}`
                      )
                    }
                    className="secondary-btn w-full"
                  >
                    Explore related attack paths
                    <ArrowRight size={15} />
                  </button>
                </div>
              )}
            </div>
          </section>
        ) : (
          <section className="surface flex min-h-64 items-center justify-center p-8 text-center">
            <div>
              <FileCode2
                size={30}
                className="mx-auto text-slate-600"
              />

              <p className="mt-3 text-sm text-slate-300">
                {items.length === 0
                  ? 'No finding details available'
                  : 'No findings match the current filters'}
              </p>

              <p className="mt-2 text-xs leading-5 text-slate-500">
                {items.length === 0
                  ? 'This report contains no loaded findings to inspect.'
                  : 'Change the search or severity filter to inspect a matching finding.'}
              </p>

              {items.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setSearch('')
                    setSeverity('All')
                  }}
                  className="secondary-btn mx-auto mt-4"
                >
                  Clear filters
                </button>
              )}
            </div>
          </section>
        )}
      </div>

      {/* Sandbox validation summary */}

      <SandboxValidationSummary
        validation={validation}
        findingsComplete={findingsComplete}
      />
    </div>
  )
}

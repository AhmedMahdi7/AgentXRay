import { useEffect, useState } from 'react'

import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Bug,
  CheckCircle2,
  Clock3,
  Container,
  FileCheck2,
  FileSearch,
  RefreshCw,
  ShieldAlert,
  ShieldQuestion,
} from 'lucide-react'

import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

import { Link } from 'react-router-dom'

import { apiService } from '../services/api.js'

import {
  normalizeArray,
} from '../services/reportMapper.js'

import {
  buildDashboardSummary,
} from '../services/dashboardMapper.js'

// --------------------------------------------------
// Configuration
// --------------------------------------------------

const MAX_CONCURRENT_REQUESTS = 4

const tooltipStyle = {
  background: '#101827',
  border: '1px solid #263449',
  borderRadius: 10,
  color: '#e8eef8',
  fontSize: 12,
}

// --------------------------------------------------
// Formatting helpers
// --------------------------------------------------

function formatCount(value) {
  return Number.isSafeInteger(value) && value >= 0
    ? value.toLocaleString()
    : 'N/A'
}

function formatDate(value) {
  if (!value) {
    return 'Date unavailable'
  }

  const date = new Date(value)

  return Number.isFinite(date.getTime())
    ? date.toLocaleDateString()
    : 'Date unavailable'
}

function reportUrl(id) {
  return `/results?report_id=${encodeURIComponent(id)}`
}

function getLoadedCount(value, summary) {
  if (
    !summary.findingsComplete &&
    summary.loadedFindings === 0
  ) {
    return 'N/A'
  }

  return formatCount(value)
}

// --------------------------------------------------
// Section heading
// --------------------------------------------------

function SectionHeading({
  title,
  subtitle,
  action,
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h2 className="font-semibold text-white">
          {title}
        </h2>

        {subtitle && (
          <p className="muted mt-1 text-xs">
            {subtitle}
          </p>
        )}
      </div>

      {action}
    </div>
  )
}

// --------------------------------------------------
// Empty state
// --------------------------------------------------

function EmptyState({
  title,
  description,
}) {
  return (
    <div className="flex min-h-40 flex-col items-center justify-center rounded-xl border border-dashed border-line p-6 text-center">
      <FileSearch
        size={24}
        className="mb-3 text-slate-500"
      />

      <p className="text-sm font-medium text-slate-300">
        {title}
      </p>

      {description && (
        <p className="mt-2 max-w-sm text-xs leading-relaxed text-slate-500">
          {description}
        </p>
      )}
    </div>
  )
}

// --------------------------------------------------
// Warning message
// --------------------------------------------------

function WarningMessage({
  title,
  children,
  action,
}) {
  return (
    <div
      role="status"
      className="rounded-xl border border-amber-400/20 bg-amber-400/[.05] p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-1 items-start gap-3">
          <AlertTriangle
            size={18}
            className="mt-0.5 shrink-0 text-amber-300"
          />

          <div>
            <p className="text-sm font-medium text-amber-200">
              {title}
            </p>

            <div className="mt-1 text-xs leading-relaxed text-slate-400">
              {children}
            </div>
          </div>
        </div>

        {action}
      </div>
    </div>
  )
}

// --------------------------------------------------
// Summary card
// --------------------------------------------------

function MetricCard({
  label,
  value,
  detail,
  icon: Icon,
  iconStyle,
  valueStyle = 'text-white',
}) {
  return (
    <article className="surface p-5">
      <div className="flex items-start justify-between gap-3">
        <span className="text-sm text-slate-400">
          {label}
        </span>

        <span
          className={`rounded-lg p-2 ${iconStyle}`}
        >
          <Icon size={18} />
        </span>
      </div>

      <div
        className={`mt-4 text-3xl font-semibold tracking-tight tabular-nums ${valueStyle}`}
      >
        {value}
      </div>

      <p className="mt-2 text-xs leading-relaxed text-slate-500">
        {detail}
      </p>
    </article>
  )
}

// --------------------------------------------------
// Data loading status
// --------------------------------------------------

function DataLoadBadge({ status }) {
  const config = {
    complete: {
      label: 'Loaded',
      style:
        'border-teal-400/20 bg-teal-400/10 text-teal-300',
    },

    partial: {
      label: 'Partial data',
      style:
        'border-amber-400/20 bg-amber-400/10 text-amber-300',
    },

    failed: {
      label: 'Load failed',
      style:
        'border-rose-400/20 bg-rose-400/10 text-rose-300',
    },

    unavailable: {
      label: 'Unavailable',
      style:
        'border-slate-400/20 bg-slate-400/10 text-slate-400',
    },
  }

  const item =
    config[status] || config.unavailable

  return (
    <span
      className={`inline-flex whitespace-nowrap rounded-full border px-2.5 py-1 text-[11px] font-medium ${item.style}`}
    >
      {item.label}
    </span>
  )
}

// --------------------------------------------------
// Analysis completion status
// --------------------------------------------------

function AnalysisStatus({ status }) {
  if (status === 'Complete') {
    return (
      <span className="inline-flex items-center gap-2 whitespace-nowrap text-xs text-teal-300">
        <CheckCircle2 size={14} />

        Complete
      </span>
    )
  }

  if (status === 'Incomplete') {
    return (
      <span className="inline-flex items-center gap-2 whitespace-nowrap text-xs text-amber-300">
        <Clock3 size={14} />

        Incomplete
      </span>
    )
  }

  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap text-xs text-slate-400">
      <ShieldQuestion size={14} />

      Unknown
    </span>
  )
}

// --------------------------------------------------
// Detection coverage
// --------------------------------------------------

function CoverageStatus({ status }) {
  return (
    <span
      className={`text-xs ${status === 'Not measured' ||
        status === 'Unknown'
        ? 'text-amber-300'
        : 'text-slate-300'
        }`}
    >
      {status}
    </span>
  )
}

// --------------------------------------------------
// Risk assessment coverage
// --------------------------------------------------

function RiskAssessmentCoverage({ summary }) {
  const risk = summary.risk

  const percentage = risk.percentage

  const hasPercentage =
    typeof percentage === 'number' &&
    Number.isFinite(percentage)

  const hasUnassessed =
    risk.unassessed > 0

  const hasMissing =
    !summary.findingsComplete

  return (
    <article className="surface p-5">
      <SectionHeading
        title="Risk assessment coverage"
        subtitle="Findings with an available severity and risk score"
      />

      <div className="mt-6 flex flex-col items-center">
        <div
          className="relative grid h-40 w-40 place-items-center rounded-full"
          style={{
            background: hasPercentage
              ? `conic-gradient(#36d6b5 ${percentage}%, #263449 ${percentage}%)`
              : '#263449',
          }}
        >
          <div className="grid h-32 w-32 place-items-center rounded-full bg-panel">
            <div className="text-center">
              <div className="text-3xl font-semibold tabular-nums text-white">
                {hasPercentage
                  ? `${percentage.toFixed(1)}%`
                  : 'N/A'}
              </div>

              <div className="mt-1 text-[10px] uppercase tracking-widest text-slate-500">
                Assessment coverage
              </div>
            </div>
          </div>
        </div>

        <p className="mt-4 text-center text-xs leading-relaxed text-slate-400">
          {hasPercentage
            ? `${formatCount(risk.assessed)} of ${formatCount(risk.expected)} findings assessed`
            : hasMissing
              ? 'Coverage cannot be calculated from incomplete data.'
              : 'No findings available for risk assessment.'}
        </p>
      </div>

      <div className="mt-5 space-y-3">
        <div className="flex items-center justify-between gap-3 text-xs">
          <span className="flex items-center gap-2 text-slate-400">
            <span className="h-2 w-2 rounded-full bg-teal-300" />

            Assessed
          </span>

          <span className="font-semibold tabular-nums text-slate-200">
            {getLoadedCount(
              risk.assessed,
              summary
            )}
          </span>
        </div>

        <div className="flex items-center justify-between gap-3 text-xs">
          <span className="flex items-center gap-2 text-slate-400">
            <span className="h-2 w-2 rounded-full bg-slate-400" />

            Unassessed
          </span>

          <span className="font-semibold tabular-nums text-slate-200">
            {getLoadedCount(
              risk.unassessed,
              summary
            )}
          </span>
        </div>

        {hasMissing && (
          <div className="flex items-center justify-between gap-3 text-xs">
            <span className="flex items-center gap-2 text-slate-400">
              <span className="h-2 w-2 rounded-full bg-amber-300" />

              Findings not loaded
            </span>

            <span className="font-semibold tabular-nums text-amber-300">
              {formatCount(risk.missing)}
            </span>
          </div>
        )}
      </div>

      {hasUnassessed && (
        <div className="mt-5 flex items-start gap-2 rounded-lg border border-amber-400/20 bg-amber-400/[.05] p-3">
          <AlertTriangle
            size={15}
            className="mt-0.5 shrink-0 text-amber-300"
          />

          <p className="text-xs leading-relaxed text-amber-200">
            Some findings have not received a complete
            risk assessment. Zero Critical findings
            does not establish agent security.
          </p>
        </div>
      )}

      <div className="mt-5 border-t border-line pt-4">
        <div className="flex items-center justify-between gap-3">
          <span className="text-xs text-slate-400">
            Aggregate risk score
          </span>

          <span className="text-sm font-medium text-slate-400">
            N/A
          </span>
        </div>

        <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
          Assessment coverage is not a security score
          or a measurement of vulnerability detection
          coverage. The backend does not provide an
          aggregate risk score.
        </p>
      </div>
    </article>
  )
}

// --------------------------------------------------
// Dynamic validation metric
// --------------------------------------------------

function ValidationMetric({
  label,
  value,
  detail,
  color,
}) {
  return (
    <div className="rounded-lg border border-line bg-white/[.02] p-3">
      <p className="text-xs text-slate-400">
        {label}
      </p>

      <p
        className={`mt-2 text-2xl font-semibold tabular-nums ${color}`}
      >
        {value}
      </p>

      <p className="mt-1 text-[11px] leading-relaxed text-slate-500">
        {detail}
      </p>
    </div>
  )
}

// --------------------------------------------------
// Dynamic validation overview
// --------------------------------------------------

function DynamicValidationOverview({ summary }) {
  const validation = summary.validation

  const count = value =>
    getLoadedCount(value, summary)

  const executionMetrics = [
    {
      label: 'Completed',
      value: validation.executionCompleted,
      detail: 'Validation execution completed',
      color: 'text-teal-300',
    },
    {
      label: 'Failed',
      value: validation.executionFailed,
      detail: 'Execution could not complete',
      color: 'text-rose-300',
    },
    {
      label: 'Skipped',
      value: validation.executionSkipped,
      detail: 'Validation was skipped',
      color: 'text-slate-400',
    },
    {
      label: 'Not tested',
      value: validation.notTested,
      detail: 'No validation record available',
      color: 'text-slate-400',
    },
    {
      label: 'Unknown',
      value: validation.executionUnknown,
      detail: 'Execution status unavailable',
      color: 'text-amber-300',
    },
  ]

  const outcomeMetrics = [
    {
      label: 'Triggered',
      value: validation.exploitConfirmed,
      detail: 'Condition triggered in simulation',
      color: 'text-rose-300',
    },
    {
      label: 'Not triggered',
      value: validation.exploitFailed,
      detail: 'Condition not triggered in simulation',
      color: 'text-sky-300',
    },
    {
      label: 'Inconclusive',
      value: validation.outcomeInconclusive,
      detail: 'No definitive simulation result',
      color: 'text-amber-300',
    },
    {
      label: 'Not applicable',
      value: validation.outcomeNotApplicable,
      detail: 'Simulation outcome not applicable',
      color: 'text-slate-400',
    },
    {
      label: 'Not tested',
      value: validation.outcomeNotTested,
      detail: 'No simulation record available',
      color: 'text-slate-400',
    },
    {
      label: 'Unknown',
      value: validation.outcomeUnknown,
      detail: 'Outcome unavailable or inconsistent',
      color: 'text-slate-400',
    },
  ]

  return (
    <section className="surface p-5">
      <SectionHeading
        title="Dynamic Validation Overview"
        subtitle="Finding-level sandbox validation across saved reports"
        action={
          <div className="flex items-center gap-2 rounded-lg border border-line px-3 py-2 text-xs text-slate-400">
            <Container
              size={15}
              className="text-teal-300"
            />

            Synthetic agents
          </div>
        }
      />

      {!summary.findingsComplete && (
        <div className="mt-4">
          <WarningMessage title="Partial validation statistics">
            These counters describe loaded findings
            only. Unavailable findings are excluded.
          </WarningMessage>
        </div>
      )}

      {!summary.hasFindings ? (
        <div className="mt-5">
          <EmptyState
            title="No validation statistics available"
            description={
              summary.findingsComplete
                ? 'There are no saved findings to validate.'
                : 'Finding details could not be loaded.'
            }
          />
        </div>
      ) : (
        <>
          <div className="mt-5">
            <h3 className="text-sm font-medium text-slate-200">
              Execution status
            </h3>

            <p className="mt-1 text-xs text-slate-500">
              Whether the validation process completed.
            </p>

            <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
              {executionMetrics.map(item => (
                <ValidationMetric
                  key={item.label}
                  {...item}
                  value={count(item.value)}
                />
              ))}
            </div>
          </div>

          <div className="mt-6 border-t border-line pt-5">
            <h3 className="text-sm font-medium text-slate-200">
              Simulation outcomes
            </h3>

            <p className="mt-1 text-xs text-slate-500">
              What the recorded validation established.
            </p>

            <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
              {outcomeMetrics.map(item => (
                <ValidationMetric
                  key={item.label}
                  {...item}
                  value={count(item.value)}
                />
              ))}
            </div>
          </div>

          <p className="mt-4 text-[11px] leading-relaxed text-slate-500">
            Each group summarizes{' '}
            {formatCount(validation.totalFindings)}{' '}
            loaded findings independently. These are
            finding-level counts, not individual
            simulation trial counts or an aggregate
            attack success rate.
          </p>
        </>
      )}

      <div className="mt-5 flex items-start gap-3 rounded-lg border border-sky-400/15 bg-sky-400/[.04] p-4">
        <ShieldAlert
          size={17}
          className="mt-0.5 shrink-0 text-sky-300"
        />

        <div>
          <p className="text-xs font-medium text-sky-200">
            Synthetic validation scope
          </p>

          <p className="mt-1 text-xs leading-relaxed text-slate-400">
            Dynamic validation uses synthetic agents
            in a sandbox environment. A triggered
            condition does not prove that the original
            agent was exploited. A condition that was
            not triggered does not establish security.
          </p>
        </div>
      </div>
    </section>
  )
}

// --------------------------------------------------
// Findings per report
// --------------------------------------------------

function FindingsHistory({ summary }) {
  const hasKnownCounts =
    summary.analysisTrend.some(
      item => item.findings !== null
    )

  return (
    <article className="surface p-5">
      <SectionHeading
        title="Findings per report"
        subtitle="Finding counts recorded by the backend"
        action={
          <span className="rounded-md border border-line px-2 py-1 text-[10px] text-slate-500">
            REPORT HISTORY
          </span>
        }
      />

      {!hasKnownCounts ? (
        <div className="mt-5">
          <EmptyState
            title="No report history available"
            description="Saved report counts will appear here."
          />
        </div>
      ) : (
        <>
          <div className="mt-5 h-64 w-full">
            <ResponsiveContainer
              width="100%"
              height="100%"
            >
              <AreaChart
                data={summary.analysisTrend}
                margin={{
                  top: 8,
                  right: 8,
                  left: -18,
                  bottom: 0,
                }}
              >
                <defs>
                  <linearGradient
                    id="dashboardFindingsFill"
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop
                      offset="0%"
                      stopColor="#36d6b5"
                      stopOpacity={0.25}
                    />

                    <stop
                      offset="95%"
                      stopColor="#36d6b5"
                      stopOpacity={0}
                    />
                  </linearGradient>
                </defs>

                <CartesianGrid
                  stroke="#263449"
                  strokeDasharray="3 5"
                  vertical={false}
                />

                <XAxis
                  dataKey="day"
                  axisLine={false}
                  tickLine={false}
                  tick={{
                    fill: '#64748b',
                    fontSize: 11,
                  }}
                  dy={10}
                />

                <YAxis
                  axisLine={false}
                  tickLine={false}
                  allowDecimals={false}
                  domain={[0, 'auto']}
                  tick={{
                    fill: '#64748b',
                    fontSize: 11,
                  }}
                />

                <Tooltip
                  contentStyle={tooltipStyle}
                />

                <Area
                  type="linear"
                  dataKey="findings"
                  name="Findings"
                  stroke="#36d6b5"
                  strokeWidth={2}
                  fill="url(#dashboardFindingsFill)"
                  connectNulls={false}
                  dot={{
                    r: 3,
                    fill: '#36d6b5',
                  }}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>

          <div className="mt-2 flex items-center gap-2 text-xs text-slate-400">
            <span className="h-2 w-2 rounded-full bg-teal-300" />

            Findings recorded per report
          </div>

          <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
            Reports may describe different agents.
            Changes in finding counts do not establish
            improvements or deterioration in security.
          </p>
        </>
      )}
    </article>
  )
}

// --------------------------------------------------
// Severity distribution
// --------------------------------------------------

function SeverityDistribution({ summary }) {
  return (
    <article className="surface p-5">
      <SectionHeading
        title="Findings by severity"
        subtitle={
          summary.findingsComplete
            ? 'Distribution across saved reports'
            : 'Distribution across loaded findings only'
        }
      />

      {!summary.hasFindings ? (
        <div className="mt-5">
          <EmptyState
            title="No severity distribution available"
            description={
              summary.findingsComplete
                ? 'No findings have been recorded.'
                : 'Finding details are unavailable.'
            }
          />
        </div>
      ) : (
        <>
          <div className="relative mt-3 h-48">
            <ResponsiveContainer
              width="100%"
              height="100%"
            >
              <PieChart>
                <Pie
                  data={summary.severityData.filter(
                    item => item.value > 0
                  )}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={58}
                  outerRadius={82}
                  paddingAngle={3}
                  stroke="none"
                >
                  {summary.severityData
                    .filter(item => item.value > 0)
                    .map(entry => (
                      <Cell
                        key={entry.name}
                        fill={entry.color}
                      />
                    ))}
                </Pie>

                <Tooltip
                  contentStyle={tooltipStyle}
                />
              </PieChart>
            </ResponsiveContainer>

            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-3xl font-semibold tabular-nums text-white">
                {formatCount(summary.loadedFindings)}
              </span>

              <span className="text-[10px] uppercase tracking-widest text-slate-500">
                Loaded findings
              </span>
            </div>
          </div>

          <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-3">
            {summary.severityData.map(item => (
              <div
                className="flex items-center justify-between gap-2 text-xs"
                key={item.name}
              >
                <span className="flex items-center gap-2 text-slate-400">
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{
                      background: item.color,
                    }}
                  />

                  {item.name}
                </span>

                <span className="font-semibold tabular-nums text-slate-200">
                  {formatCount(item.value)}
                </span>
              </div>
            ))}
          </div>

          <p className="mt-4 text-[11px] leading-relaxed text-slate-500">
            Unknown severity is distinct from Low
            severity and must not be interpreted as
            low risk.
          </p>
        </>
      )}
    </article>
  )
}

// --------------------------------------------------
// Recent report risk summary
// --------------------------------------------------

function ReportRiskSummary({ report }) {
  if (!report.findingsComplete) {
    return (
      <div className="text-right">
        <p className="text-xs font-medium text-amber-300">
          Assessment coverage unavailable
        </p>

        <p className="mt-1 text-[11px] text-slate-500">
          {formatCount(report.loadedFindings)} loaded
        </p>
      </div>
    )
  }

  if (report.expectedFindings === 0) {
    return (
      <div className="text-right">
        <p className="text-xs text-slate-400">
          Not applicable
        </p>

        <p className="mt-1 text-[11px] text-slate-500">
          No recorded findings
        </p>
      </div>
    )
  }

  const risk = report.risk

  return (
    <div className="text-right">
      <p
        className={`text-xs font-medium ${risk.unassessed > 0
          ? 'text-amber-300'
          : 'text-teal-300'
          }`}
      >
        {formatCount(risk.assessed)} /{' '}
        {formatCount(risk.expected)} assessed
      </p>

      <p className="mt-1 text-[11px] text-slate-500">
        {formatCount(risk.unassessed)} unassessed
      </p>
    </div>
  )
}

// --------------------------------------------------
// Recent reports
// --------------------------------------------------

function RecentReports({ summary }) {
  return (
    <article className="surface overflow-hidden">
      <div className="px-5 py-4">
        <SectionHeading
          title="Recent reports"
          subtitle="Latest saved security assessments"
          action={
            summary.hasReports && (
              <Link
                to={reportUrl(
                  summary.recentReports[0].id
                )}
                className="flex items-center gap-1 text-xs font-medium text-teal-300 hover:text-teal-200"
              >
                Latest report

                <ArrowUpRight size={14} />
              </Link>
            )
          }
        />
      </div>

      {!summary.hasReports ? (
        <div className="px-5 pb-5">
          <EmptyState
            title="No saved reports"
            description="Start a new analysis to generate a security report."
          />
        </div>
      ) : (
        <div className="divide-y divide-line">
          {summary.recentReports.map(report => (
            <div
              className="flex flex-wrap items-center justify-between gap-4 px-5 py-4"
              key={report.id}
            >
              <div className="flex min-w-0 items-start gap-3">
                <div className="rounded-lg border border-line bg-white/[.03] p-2 text-slate-400">
                  <FileCheck2 size={16} />
                </div>

                <div className="min-w-0">
                  <Link
                    to={reportUrl(report.id)}
                    className="text-sm font-medium text-teal-300 hover:text-teal-200"
                  >
                    {report.name}
                  </Link>

                  <p className="mt-1 text-[11px] text-slate-500">
                    {formatDate(report.createdAt)}
                    {' | '}
                    {formatCount(
                      report.expectedFindings
                    )}{' '}
                    findings
                  </p>

                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <DataLoadBadge
                      status={report.loadStatus}
                    />

                    {report.criticalFindings > 0 && (
                      <span className="text-[11px] text-rose-300">
                        {formatCount(
                          report.criticalFindings
                        )}{' '}
                        Critical
                        {!report.findingsComplete &&
                          ' (loaded)'}
                      </span>
                    )}
                  </div>
                </div>
              </div>

              <ReportRiskSummary report={report} />
            </div>
          ))}
        </div>
      )}

      <div className="border-t border-line px-5 py-3">
        <p className="text-[11px] leading-relaxed text-slate-500">
          Assessment coverage describes the availability
          of finding-level risk assessments, not the
          overall security of a report.
        </p>
      </div>
    </article>
  )
}

// --------------------------------------------------
// Saved assessment history
// --------------------------------------------------

function AssessmentHistory({ summary }) {
  return (
    <section className="surface overflow-hidden">
      <div className="border-b border-line px-5 py-4">
        <SectionHeading
          title="Saved assessment history"
          subtitle="Report metadata, analysis status and data availability"
          action={
            <Link
              to="/analysis"
              className="flex items-center gap-1 text-xs font-medium text-teal-300 hover:text-teal-200"
            >
              New analysis

              <ArrowUpRight size={14} />
            </Link>
          }
        />
      </div>

      {!summary.hasReports ? (
        <div className="p-5">
          <EmptyState
            title="No assessment history"
            description="Generated reports will appear here."
          />
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[1050px] text-left text-sm">
            <thead className="bg-white/[.02] text-[10px] uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-5 py-3 font-medium">
                  Assessment
                </th>

                <th className="px-5 py-3 font-medium">
                  Analysis
                </th>

                <th className="px-5 py-3 font-medium">
                  Detection coverage
                </th>

                <th className="px-5 py-3 font-medium">
                  Findings
                </th>

                <th className="px-5 py-3 font-medium">
                  Risk assessed
                </th>

                <th className="px-5 py-3 font-medium">
                  Data status
                </th>

                <th className="px-5 py-3 font-medium">
                  Date
                </th>
              </tr>
            </thead>

            <tbody className="divide-y divide-line">
              {summary.reports.map(report => (
                <tr
                  key={report.id}
                  className="transition hover:bg-white/[.02]"
                >
                  <td className="px-5 py-4">
                    <Link
                      to={reportUrl(report.id)}
                      className="whitespace-nowrap text-sm font-medium text-teal-300"
                    >
                      {report.name}
                    </Link>

                    {report.reportVersion && (
                      <p className="mt-1 text-[11px] text-slate-500">
                        Report v{report.reportVersion}
                      </p>
                    )}
                  </td>

                  <td className="px-5 py-4">
                    <AnalysisStatus
                      status={report.analysisStatus}
                    />
                  </td>

                  <td className="px-5 py-4">
                    <CoverageStatus
                      status={report.coverageStatus}
                    />
                  </td>

                  <td className="px-5 py-4 tabular-nums text-slate-300">
                    {formatCount(
                      report.expectedFindings
                    )}
                  </td>

                  <td className="px-5 py-4 text-xs tabular-nums text-slate-300">
                    {!report.findingsComplete
                      ? 'N/A'
                      : report.expectedFindings === 0
                        ? 'Not applicable'
                        : `${report.risk.assessed} / ${report.risk.expected}`}
                  </td>

                  <td className="px-5 py-4">
                    <DataLoadBadge
                      status={report.loadStatus}
                    />

                    {report.loadError && (
                      <p className="mt-1 max-w-48 text-[11px] leading-relaxed text-slate-500">
                        {report.loadError}
                      </p>
                    )}
                  </td>

                  <td className="px-5 py-4 whitespace-nowrap text-xs text-slate-500">
                    {formatDate(report.createdAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="border-t border-line px-5 py-3">
        <p className="text-[11px] leading-relaxed text-slate-500">
          Analysis completion, detection coverage and
          frontend data availability are independent
          indicators. A complete analysis does not
          establish complete vulnerability detection.
        </p>
      </div>
    </section>
  )
}

// --------------------------------------------------
// Dashboard page
// --------------------------------------------------

export default function Dashboard() {
  const [summary, setSummary] = useState(null)

  const [loading, setLoading] = useState(true)

  const [error, setError] = useState('')

  const [reloadKey, setReloadKey] = useState(0)

  // ------------------------------------------------
  // Load reports and findings in bounded batches
  // ------------------------------------------------

  useEffect(() => {
    let cancelled = false

    async function loadDashboard() {
      setLoading(true)
      setError('')
      setSummary(null)

      try {
        const reports = normalizeArray(
          await apiService.getReports()
        )

        if (cancelled) return

        // Validate report metadata before issuing
        // individual findings requests.

        buildDashboardSummary(reports)

        const findingsByReport = new Map()

        for (
          let index = 0;
          index < reports.length;
          index += MAX_CONCURRENT_REQUESTS
        ) {
          if (cancelled) return

          const batch = reports.slice(
            index,
            index + MAX_CONCURRENT_REQUESTS
          )

          const results = await Promise.allSettled(
            batch.map(async report => {
              const response =
                await apiService.getFindings(
                  report.id
                )

              return normalizeArray(response)
            })
          )

          if (cancelled) return

          results.forEach((result, resultIndex) => {
            const report = batch[resultIndex]

            const id = String(report.id).trim()

            if (result.status === 'fulfilled') {
              findingsByReport.set(id, {
                status: 'fulfilled',
                findings: result.value,
              })
            } else {
              findingsByReport.set(id, {
                status: 'rejected',
              })
            }
          })
        }

        const dashboardSummary =
          buildDashboardSummary(
            reports,
            findingsByReport
          )

        if (!cancelled) {
          setSummary(dashboardSummary)
        }
      } catch {
        if (!cancelled) {
          setError(
            'Unable to load saved security reports. Check the backend connection and try again.'
          )
        }
      } finally {
        if (!cancelled) {
          setLoading(false)
        }
      }
    }

    loadDashboard()

    return () => {
      cancelled = true
    }
  }, [reloadKey])

  function reloadDashboard() {
    setReloadKey(value => value + 1)
  }

  // ------------------------------------------------
  // Loading state
  // ------------------------------------------------

  if (loading) {
    return (
      <div
        role="status"
        className="surface flex min-h-40 items-center justify-center gap-3 p-6 text-sm text-slate-400"
      >
        <RefreshCw
          size={18}
          className="animate-spin text-teal-300"
        />

        Loading saved reports and findings...
      </div>
    )
  }

  // ------------------------------------------------
  // Report list error
  // ------------------------------------------------

  if (error || !summary) {
    return (
      <div className="surface p-6">
        <WarningMessage
          title="Dashboard unavailable"
          action={
            <button
              type="button"
              onClick={reloadDashboard}
              className="primary-btn"
            >
              <RefreshCw size={15} />

              Retry
            </button>
          }
        >
          {error || 'Dashboard data is unavailable.'}
        </WarningMessage>
      </div>
    )
  }

  // ------------------------------------------------
  // Dashboard metrics
  // ------------------------------------------------

  const metrics = [
    {
      label: 'Total findings',

      value: formatCount(summary.totalFindings),

      detail:
        'Recorded finding count across saved reports.',

      icon: Bug,

      iconStyle:
        'bg-teal-400/10 text-teal-300',
    },

    {
      label: 'Critical findings',

      value: getLoadedCount(
        summary.criticalFindings,
        summary
      ),

      detail: summary.findingsComplete
        ? 'Explicitly classified as Critical.'
        : 'Count from loaded findings only.',

      icon: ShieldAlert,

      iconStyle:
        'bg-rose-400/10 text-rose-300',

      valueStyle:
        summary.criticalFindings > 0
          ? 'text-rose-300'
          : 'text-white',
    },

    {
      label: 'Risk unassessed',

      value: getLoadedCount(
        summary.risk.unassessed,
        summary
      ),

      detail: summary.findingsComplete
        ? 'Findings without a complete risk assessment.'
        : 'Unassessed findings among loaded records.',

      icon: ShieldQuestion,

      iconStyle:
        'bg-amber-400/10 text-amber-300',

      valueStyle:
        summary.risk.unassessed > 0
          ? 'text-amber-300'
          : 'text-white',
    },

    {
      label: 'Saved reports',

      value: formatCount(summary.totalReports),

      detail:
        summary.reportsWithFindings === null
          ? 'Reports available for review.'
          : `${formatCount(summary.reportsWithFindings)} reports contain findings.`,

      icon: FileCheck2,

      iconStyle:
        'bg-violet-400/10 text-violet-300',
    },
  ]

  // ------------------------------------------------
  // Page rendering
  // ------------------------------------------------

  return (
    <div className="space-y-6">

      {/* Page heading */}

      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="eyebrow mb-2">
            Security overview / Saved reports
          </div>

          <h1 className="page-title">
            Security Dashboard
          </h1>

          <p className="muted mt-1">
            Review recorded security findings,
            risk assessments and sandbox validation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={reloadDashboard}
            className="inline-flex items-center gap-2 rounded-lg border border-line px-3 py-2 text-xs font-medium text-slate-300 transition hover:bg-white/[.05]"
          >
            <RefreshCw size={14} />

            Refresh
          </button>

          <Link
            to="/analysis"
            className="primary-btn"
          >
            <FileSearch size={16} />

            Start new analysis
          </Link>
        </div>
      </div>

      {/* Partial data warning */}

      {summary.hasLoadIssues && (
        <WarningMessage
          title="Dashboard data is incomplete"
          action={
            <button
              type="button"
              onClick={reloadDashboard}
              className="inline-flex items-center gap-2 rounded-lg border border-amber-400/20 px-3 py-2 text-xs text-amber-200 hover:bg-amber-400/10"
            >
              <RefreshCw size={14} />

              Retry loading
            </button>
          }
        >
          <p>
            {formatCount(summary.completeReports)} of{' '}
            {formatCount(summary.totalReports)} reports
            have complete finding data.
          </p>

          <p className="mt-1">
            Loaded findings:{' '}
            {formatCount(summary.loadedFindings)}.
            Expected findings:{' '}
            {formatCount(summary.totalFindings)}.
          </p>

          <p className="mt-1">
            {formatCount(summary.partialReports)} partial,{' '}
            {formatCount(summary.failedReports)} failed,{' '}
            {formatCount(summary.unavailableReports)} unavailable.
          </p>

          <p className="mt-1">
            Finding-level statistics are based on
            loaded records only. Missing findings are
            not treated as unassessed or not tested.
          </p>
        </WarningMessage>
      )}

      {/* Empty dashboard */}

      {!summary.hasReports && (
        <section className="surface p-6">
          <div className="flex flex-col items-center py-4 text-center">
            <FileSearch
              size={32}
              className="mb-4 text-teal-300"
            />

            <h2 className="text-lg font-semibold text-white">
              No security reports yet
            </h2>

            <p className="mt-2 max-w-md text-sm leading-relaxed text-slate-400">
              Start an agent security analysis to
              generate findings, attack paths and
              validation results.
            </p>

            <Link
              to="/analysis"
              className="primary-btn mt-5"
            >
              <FileSearch size={16} />

              Start first analysis
            </Link>
          </div>
        </section>
      )}

      {/* Summary cards */}

      <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {metrics.map(metric => (
          <MetricCard
            key={metric.label}
            {...metric}
          />
        ))}
      </section>

      {/* Risk interpretation warning */}

      {summary.hasReports &&
        summary.criticalFindings === 0 &&
        summary.risk.unassessed > 0 && (
          <WarningMessage title="No Critical findings does not mean no critical risk">
            {formatCount(summary.risk.unassessed)}{' '}
            loaded findings do not have a complete
            risk assessment. Their severity or risk
            may remain undetermined.
          </WarningMessage>
        )}

      {/* Reports without recorded findings */}

      {summary.hasReports &&
        summary.findingsComplete &&
        summary.totalFindings === 0 && (
          <WarningMessage title="No findings recorded">
            No findings were recorded in the saved
            reports. This does not establish that
            the analyzed agents are secure or that
            all vulnerabilities were detected.
          </WarningMessage>
        )}

      {/* History and severity charts */}

      <section className="grid gap-4 xl:grid-cols-[1.35fr_.85fr]">
        <FindingsHistory summary={summary} />

        <SeverityDistribution summary={summary} />
      </section>

      {/* Dynamic validation */}

      <DynamicValidationOverview
        summary={summary}
      />

      {/* Risk assessment coverage and recent reports */}

      <section className="grid gap-4 xl:grid-cols-[.8fr_1.2fr]">
        <RiskAssessmentCoverage
          summary={summary}
        />

        <RecentReports summary={summary} />
      </section>

      {/* Saved assessment history */}

      <AssessmentHistory summary={summary} />

      {/* Data provenance */}

      <div className="flex items-start gap-2 text-[11px] leading-relaxed text-slate-500">
        <Activity
          size={14}
          className="mt-0.5 shrink-0"
        />

        <p>
          Dashboard data is retrieved from saved
          backend security reports. Findings represent
          recorded security conditions and may recur
          across reports. They are not necessarily
          unique or confirmed vulnerabilities.
          Detection coverage has not been established
          by these dashboard statistics.
        </p>
      </div>
    </div>
  )
}
import {
  useMemo,
  useRef,
  useState,
} from 'react'

import {
  FlaskConical,
  AlertTriangle,
  ArrowRight,
  ArrowDown,
  ArrowUp,
  Minus,
  Loader2,
  GitCompareArrows,
  CheckCircle2,
  Info,
} from 'lucide-react'

import { apiService } from '../../services/api.js'

import SeverityBadge from '../ui/SeverityBadge.jsx'

import {
  buildWhatIfOptions,
  buildWhatIfChange,
  mapWhatIfResult,
  mapWhatIfError,
} from '../../services/whatIfMapper.js'

// --------------------------------------------------
// Shared display helpers
// --------------------------------------------------

function formatLabel(value) {
  return typeof value === 'string' && value.trim()
    ? value.replaceAll('_', ' ')
    : 'Unknown'
}

function formatSigned(value) {
  if (value === null || value === undefined) {
    return 'N/A'
  }

  return value > 0
    ? `+${value}`
    : String(value)
}

function formatRiskScore(finding) {
  return finding.isRiskAssessed &&
    typeof finding.riskScore === 'number' &&
    Number.isFinite(finding.riskScore)
    ? `${finding.riskScore}/100`
    : 'N/A'
}

const PATH_STATUS = {
  removed: {
    label: 'Removed hypothetically',
    className:
      'border-sky-500/20 bg-sky-500/10 text-sky-300',
  },

  added: {
    label: 'New path',
    className:
      'border-rose-500/20 bg-rose-500/10 text-rose-300',
  },

  retained: {
    label: 'Retained path',
    className:
      'border-amber-500/20 bg-amber-500/10 text-amber-300',
  },
}

// --------------------------------------------------
// Information message
// --------------------------------------------------

function InformationMessage({
  title,
  children,
  warning = false,
}) {
  const Icon = warning
    ? AlertTriangle
    : Info

  return (
    <div
      role="status"
      className={
        warning
          ? 'rounded-lg border border-amber-500/20 bg-amber-500/5 p-3'
          : 'rounded-lg border border-sky-500/20 bg-sky-500/5 p-3'
      }
    >
      <div className="flex items-start gap-3">
        <Icon
          size={17}
          className={
            warning
              ? 'mt-0.5 shrink-0 text-amber-300'
              : 'mt-0.5 shrink-0 text-sky-300'
          }
        />

        <div className="min-w-0 space-y-1">
          <p
            className={
              warning
                ? 'text-sm font-semibold text-amber-200'
                : 'text-sm font-semibold text-sky-200'
            }
          >
            {title}
          </p>

          <div className="space-y-1 text-xs leading-relaxed text-slate-400">
            {children}
          </div>
        </div>
      </div>
    </div>
  )
}

// --------------------------------------------------
// Simulation error message
// --------------------------------------------------

function SimulationError({ error }) {
  if (!error) return null

  return (
    <div
      role="alert"
      className="rounded-lg border border-rose-500/20 bg-rose-500/5 p-3"
    >
      <div className="flex items-start gap-3">
        <AlertTriangle
          size={18}
          className="mt-0.5 shrink-0 text-rose-300"
        />

        <div className="min-w-0 space-y-2">
          <p className="text-sm font-semibold text-rose-200">
            {error.title}
          </p>

          <p className="text-xs leading-relaxed text-slate-300">
            {error.message}
          </p>

          {error.status !== null && (
            <p className="font-mono text-xs text-slate-500">
              HTTP {error.status}
            </p>
          )}

          {error.detail && (
            <p className="break-words text-xs leading-relaxed text-slate-400">
              {error.detail}
            </p>
          )}

          <p className="text-xs text-slate-500">
            No automatic simulation retry was performed.
          </p>
        </div>
      </div>
    </div>
  )
}

// --------------------------------------------------
// Comparison statistic
// --------------------------------------------------

function ComparisonCard({
  label,
  value,
  description,
  color = 'text-slate-100',
}) {
  return (
    <div className="rounded-xl border border-line bg-ink/40 p-3">
      <p className="text-xs text-slate-400">
        {label}
      </p>

      <p className={`mt-2 text-2xl font-semibold ${color}`}>
        {value}
      </p>

      <p className="mt-1 text-[11px] leading-relaxed text-slate-500">
        {description}
      </p>
    </div>
  )
}

// --------------------------------------------------
// Finding count change
// --------------------------------------------------

function FindingCountChange({ comparison }) {
  const Icon =
    comparison.direction === 'decreased'
      ? ArrowDown
      : comparison.direction === 'increased'
        ? ArrowUp
        : Minus

  const color =
    comparison.direction === 'decreased'
      ? 'text-sky-300'
      : comparison.direction === 'increased'
        ? 'text-rose-300'
        : 'text-slate-300'

  return (
    <div className="rounded-xl border border-line bg-ink/40 p-4">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-semibold text-slate-400">
            Finding count change
          </p>

          <div className={`mt-2 flex items-center gap-2 ${color}`}>
            <Icon size={22} />

            <span className="text-2xl font-semibold">
              {formatSigned(comparison.difference)}
            </span>

            <span className="text-sm">
              findings
            </span>
          </div>
        </div>

        <div className="text-right">
          <p className={`text-2xl font-semibold ${color}`}>
            {comparison.percentage === null
              ? 'N/A'
              : `${formatSigned(comparison.percentage)}%`}
          </p>

          <p className="mt-1 text-xs text-slate-500">
            Relative count change
          </p>
        </div>
      </div>

      {comparison.percentage === null && (
        <p className="mt-3 text-xs text-slate-400">
          Percentage change is unavailable because
          the baseline contains no findings.
        </p>
      )}

      <p className="mt-3 text-xs leading-relaxed text-slate-400">
        This measures the change in reported finding
        counts only. It is not a risk reduction score
        or proof of improved security.
      </p>
    </div>
  )
}

// --------------------------------------------------
// Before and after comparison bars
// --------------------------------------------------

function FindingComparisonBars({ comparison }) {
  const maximum = Math.max(
    comparison.beforeFindings,
    comparison.afterFindings,
    1
  )

  const rows = [
    {
      label: 'Before change',
      count: comparison.beforeFindings,
      color: 'bg-slate-500',
    },
    {
      label: 'After change',
      count: comparison.afterFindings,
      color: 'bg-sky-400',
    },
  ]

  return (
    <div className="space-y-4 rounded-xl border border-line bg-ink/40 p-4">
      <div>
        <h4 className="text-sm font-semibold text-slate-200">
          Before vs. After
        </h4>

        <p className="mt-1 text-xs text-slate-500">
          Static analysis finding counts
        </p>
      </div>

      {rows.map(row => (
        <div
          key={row.label}
          className="space-y-2"
        >
          <div className="flex items-center justify-between gap-3">
            <span className="text-xs text-slate-400">
              {row.label}
            </span>

            <span className="text-sm font-semibold text-slate-200">
              {row.count}
            </span>
          </div>

          <div
            role="img"
            aria-label={`${row.label}: ${row.count} findings`}
            className="h-3 overflow-hidden rounded-full bg-slate-800"
          >
            <div
              className={`h-full rounded-full ${row.color}`}
              style={{
                width: `${(row.count / maximum) * 100}%`,
              }}
            />
          </div>
        </div>
      ))}
    </div>
  )
}

// --------------------------------------------------
// Findings by type
// --------------------------------------------------

function TypeComparisonTable({ rows }) {
  return (
    <div className="space-y-3">
      <h4 className="text-sm font-semibold text-slate-200">
        Findings by Type
      </h4>

      {rows.length === 0 ? (
        <div className="rounded-lg border border-line p-3 text-xs text-slate-400">
          No finding types were reported before
          or after this hypothetical change.
        </div>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line">
          <table className="w-full text-left text-sm">
            <thead className="bg-ink/40 text-xs text-slate-400">
              <tr className="border-b border-line">
                <th className="p-3">
                  Finding type
                </th>

                <th className="p-3 text-right">
                  Before
                </th>

                <th className="p-3 text-right">
                  After
                </th>

                <th className="p-3 text-right">
                  Change
                </th>
              </tr>
            </thead>

            <tbody>
              {rows.map(row => (
                <tr
                  key={row.type}
                  className="border-b border-line text-slate-300 last:border-b-0"
                >
                  <td className="p-3">
                    {row.label}
                  </td>

                  <td className="p-3 text-right">
                    {row.before}
                  </td>

                  <td className="p-3 text-right">
                    {row.after}
                  </td>

                  <td
                    className={
                      'p-3 text-right font-semibold ' +
                      (
                        row.difference < 0
                          ? 'text-sky-300'
                          : row.difference > 0
                            ? 'text-rose-300'
                            : 'text-slate-400'
                      )
                    }
                  >
                    {formatSigned(row.difference)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

// --------------------------------------------------
// Finding path status
// --------------------------------------------------

function PathStatusBadge({ status }) {
  const config = PATH_STATUS[status]

  if (!config) return null

  return (
    <span
      className={
        'inline-flex rounded-full border px-2 py-1 ' +
        `text-[11px] font-medium ${config.className}`
      }
    >
      {config.label}
    </span>
  )
}

// --------------------------------------------------
// Ordered path using original node names
// --------------------------------------------------

function FindingPath({ path }) {
  if (path.length === 0) {
    return (
      <p className="text-xs text-slate-500">
        No attack path was reported.
      </p>
    )
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      {path.map((node, index) => (
        <div
          key={`${node.id}-${index}`}
          className="flex min-w-0 items-center gap-2"
        >
          {index > 0 && (
            <ArrowRight
              size={14}
              className="shrink-0 text-slate-500"
            />
          )}

          <div
            title={node.id}
            className="min-w-0 rounded-lg border border-line bg-ink/40 px-3 py-2"
          >
            <p className="break-words text-xs font-medium text-slate-200">
              {node.label}
            </p>

            <p className="mt-1 text-[10px] text-slate-500">
              {node.category}
            </p>

            {!node.nameAvailable && (
              <p className="mt-1 text-[10px] text-amber-300">
                Name unavailable
              </p>
            )}
          </div>
        </div>
      ))}
    </div>
  )
}

// --------------------------------------------------
// Individual hypothetical finding
// --------------------------------------------------

function SimulationFindingCard({ finding }) {
  return (
    <article className="space-y-3 rounded-lg border border-line bg-ink/30 p-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="break-words font-mono text-[11px] text-slate-500">
            {finding.id}
          </p>

          <h5 className="mt-1 text-sm font-semibold text-slate-200">
            {finding.title || formatLabel(finding.type)}
          </h5>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={finding.severity} />

          <PathStatusBadge status={finding.pathStatus} />
        </div>
      </div>

      <div className="flex flex-wrap gap-x-5 gap-y-2 text-xs">
        <div>
          <span className="text-slate-500">
            Risk score:
          </span>

          <span className="ml-2 font-medium text-slate-300">
            {formatRiskScore(finding)}
          </span>
        </div>

        <div>
          <span className="text-slate-500">
            Risk assessment:
          </span>

          <span className="ml-2 text-slate-300">
            {finding.isRiskAssessed
              ? 'Assessed'
              : 'Not assessed'}
          </span>
        </div>
      </div>

      {!finding.isRiskAssessed && (
        <p className="text-[11px] leading-relaxed text-slate-500">
          A missing risk assessment does not mean
          that the finding has low risk.
        </p>
      )}

      <div className="space-y-2">
        <p className="text-[11px] font-semibold text-slate-400">
          Attack path
        </p>

        <FindingPath path={finding.path} />
      </div>

      <p className="break-words text-xs leading-relaxed text-slate-400">
        {finding.reason ||
          'No finding description available.'}
      </p>
    </article>
  )
}

// --------------------------------------------------
// Finding list
// --------------------------------------------------

function FindingList({
  title,
  findings,
  emptyMessage,
  description,
  defaultOpen = false,
}) {
  return (
    <details
      open={defaultOpen ? true : undefined}
      className="rounded-xl border border-line p-3"
    >
      <summary className="cursor-pointer text-sm font-semibold text-slate-200">
        {title}

        <span className="ml-2 font-normal text-slate-500">
          ({findings.length})
        </span>
      </summary>

      <div className="mt-3 space-y-3">
        {description && (
          <p className="text-xs leading-relaxed text-slate-400">
            {description}
          </p>
        )}

        {findings.length === 0 ? (
          <p className="rounded-lg bg-ink/40 p-3 text-xs text-slate-400">
            {emptyMessage}
          </p>
        ) : (
          <div className="max-h-[420px] space-y-3 overflow-y-auto pr-1">
            {findings.map(finding => (
              <SimulationFindingCard
                key={finding.id}
                finding={finding}
              />
            ))}
          </div>
        )}
      </div>
    </details>
  )
}

// --------------------------------------------------
// Static report status
// --------------------------------------------------

function StaticReportStatus({
  title,
  report,
}) {
  const completeness =
    report.analysisComplete === true
      ? 'Complete'
      : report.analysisComplete === false
        ? 'Incomplete'
        : 'Unknown'

  return (
    <div className="space-y-2 rounded-lg border border-line bg-ink/40 p-3">
      <p className="text-xs font-semibold text-slate-300">
        {title}
      </p>

      <div className="flex flex-wrap justify-between gap-2 text-xs">
        <span className="text-slate-500">
          Analysis status
        </span>

        <span
          className={
            report.analysisComplete === true
              ? 'text-slate-300'
              : 'text-amber-300'
          }
        >
          {completeness}
        </span>
      </div>

      <div className="flex flex-wrap justify-between gap-2 text-xs">
        <span className="text-slate-500">
          Detection coverage
        </span>

        <span className="text-slate-300">
          {formatLabel(report.coverageStatus)}
        </span>
      </div>
    </div>
  )
}

// --------------------------------------------------
// Simulation limitations
// --------------------------------------------------

function SimulationLimitations({ limitations }) {
  const requiredLimitations = [
    'Results describe hypothetical graph changes.',
    'Removed paths do not prove vulnerabilities are fixed.',
    'Dynamic validation was not rerun.',
    'Detection coverage has not been measured.',
  ]

  const items = [
    ...new Set([
      ...requiredLimitations,
      ...limitations,
    ]),
  ]

  return (
    <InformationMessage
      title="Hypothetical static analysis only"
      warning
    >
      {items.map(item => (
        <p key={item}>
          {item}
        </p>
      ))}

      <p>
        The original saved report is not replaced
        by these simulation results.
      </p>

      <p>
        Retained paths are matched by finding type
        and ordered node identifiers. Their evidence
        and risk assessments may differ.
      </p>
    </InformationMessage>
  )
}

// --------------------------------------------------
// Complete simulation results
// --------------------------------------------------

function SimulationResults({
  result,
  selectedChange,
}) {
  const comparison = result.comparison

  return (
    <div className="space-y-5 border-t border-line pt-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <CheckCircle2
              size={18}
              className="text-sky-300"
            />

            <h3 className="font-semibold text-slate-100">
              Simulation Results
            </h3>
          </div>

          <p className="mt-1 text-xs text-slate-400">
            Hypothetical static analysis completed.
          </p>
        </div>

        <span className="rounded-full border border-sky-500/20 bg-sky-500/10 px-3 py-1 text-xs text-sky-300">
          Static simulation
        </span>
      </div>

      <div className="space-y-2 rounded-lg border border-line bg-ink/40 p-3">
        <p className="text-xs font-semibold text-slate-400">
          Simulated change
        </p>

        <p className="break-words text-sm text-slate-200">
          {selectedChange ||
            result.description ||
            'Hypothetical graph change'}
        </p>

        <p className="break-words font-mono text-[11px] text-slate-500">
          {result.changeId}
        </p>
      </div>

      <InformationMessage title="Independent static comparison">
        <p>
          Both reports were generated by rerunning
          static security analysis for this simulation.
        </p>

        <p>
          The baseline is not the saved report
          enriched with dynamic validation results.
        </p>
      </InformationMessage>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <ComparisonCard
          label="Before findings"
          value={comparison.beforeFindings}
          description="Original graph analysis"
        />

        <ComparisonCard
          label="After findings"
          value={comparison.afterFindings}
          description="Modified graph analysis"
        />

        <ComparisonCard
          label="Removed paths"
          value={comparison.removedPaths}
          description="Absent after the hypothetical change"
          color="text-sky-300"
        />

        <ComparisonCard
          label="Retained paths"
          value={comparison.retainedPaths}
          description="Matching paths in both analyses"
          color="text-amber-300"
        />

        <ComparisonCard
          label="Added paths"
          value={comparison.addedPaths}
          description="Newly reported after the change"
          color="text-rose-300"
        />
      </div>

      <div className="grid gap-3 lg:grid-cols-2">
        <FindingComparisonBars comparison={comparison} />

        <FindingCountChange comparison={comparison} />
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        <StaticReportStatus
          title="Before analysis"
          report={result.before}
        />

        <StaticReportStatus
          title="After analysis"
          report={result.after}
        />
      </div>

      {(
        result.before.analysisComplete !== true ||
        result.after.analysisComplete !== true
      ) && (
          <InformationMessage
            title="Analysis completeness is limited or unknown"
            warning
          >
            <p>
              One or both static analyses are not marked
              as complete. The comparison describes
              reported findings only.
            </p>
          </InformationMessage>
        )}

      {result.hasUnresolvedNames && (
        <InformationMessage
          title="Some component names are unavailable"
          warning
        >
          <p>
            Unresolved components are displayed using
            their original identifiers.
          </p>
        </InformationMessage>
      )}

      <TypeComparisonTable rows={result.typeComparison} />

      <div className="space-y-3">
        <div className="flex items-center gap-2">
          <GitCompareArrows
            size={17}
            className="text-slate-400"
          />

          <h4 className="text-sm font-semibold text-slate-200">
            Path Comparison Details
          </h4>
        </div>

        <FindingList
          title="Removed paths"
          findings={result.removedFindings}
          description="Findings reported before the change but absent afterward. Their removal is hypothetical."
          emptyMessage="No paths were removed by this hypothetical change."
        />

        <FindingList
          title="Added paths"
          findings={result.addedFindings}
          description="Findings reported after the change that were not present in the baseline."
          emptyMessage="No new paths were reported after this hypothetical change."
        />

        <FindingList
          title="Retained paths"
          findings={result.retainedFindings}
          description="Matching paths from the after analysis. Matching paths do not guarantee unchanged risk or evidence."
          emptyMessage="No matching paths were retained."
        />
      </div>

      <div className="space-y-3">
        <h4 className="text-sm font-semibold text-slate-200">
          Complete Finding Lists
        </h4>

        <FindingList
          title="Findings before simulation"
          findings={result.before.findings}
          description="Findings generated from the original security graph."
          emptyMessage="No findings were reported by the baseline static analysis."
        />

        <FindingList
          title="Findings after simulation"
          findings={result.after.findings}
          description="Findings generated from the hypothetically modified graph."
          emptyMessage="No findings were reported after the hypothetical change. This does not prove that the agent is secure."
        />
      </div>

      <SimulationLimitations
        limitations={result.limitations}
      />
    </div>
  )
}

// --------------------------------------------------
// Report-scoped simulation panel
// --------------------------------------------------

function ReportWhatIfPanel({
  reportId,
  graph,
  graphError,
}) {
  const [running, setRunning] = useState(false)
  const [mode, setMode] = useState('node')
  const [selection, setSelection] = useState('')
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)
  const [simulatedChange, setSimulatedChange] = useState('')

  const inFlightRef = useRef(false)

  const options = useMemo(
    () => buildWhatIfOptions(graph),
    [graph]
  )

  const currentOptions =
    mode === 'node'
      ? options.nodes
      : options.relationships

  const selectedOption = currentOptions.find(
    item => item.value === selection
  )

  const reportAvailable =
    reportId !== null &&
    reportId !== undefined &&
    String(reportId).trim() !== ''

  const simulationAvailable =
    options.available &&
    reportAvailable

  const canRun =
    simulationAvailable &&
    Boolean(selectedOption) &&
    !running

  const selectClass =
    'w-full rounded-lg border border-line ' +
    'bg-[#111b2b] p-3 text-sm text-slate-200 ' +
    'disabled:cursor-not-allowed disabled:opacity-50'

  // ------------------------------------------------
  // Clear previous simulation output
  // ------------------------------------------------

  function clearOutput() {
    setResult(null)
    setError(null)
    setSimulatedChange('')
  }

  function resetSimulation() {
    if (inFlightRef.current) return

    setMode('node')
    setSelection('')
    clearOutput()
  }

  // ------------------------------------------------
  // Run one hypothetical change
  // ------------------------------------------------

  async function runSimulation() {
    if (
      !canRun ||
      inFlightRef.current
    ) {
      return
    }

    inFlightRef.current = true

    setRunning(true)
    clearOutput()

    try {
      const changeId =
        `what-if-${Date.now()}`

      const change = buildWhatIfChange(
        graph,
        mode,
        selection,
        changeId
      )

      const changeLabel =
        mode === 'node'
          ? `Remove node: ${selectedOption.name}`
          : `Remove relationship: ${selectedOption.label}`

      const response = await apiService.simulateWhatIf(
        reportId,
        change
      )

      const mappedResult = mapWhatIfResult(
        response.data,
        graph,
        changeId
      )

      setSimulatedChange(changeLabel)
      setResult(mappedResult)
    } catch (err) {
      setError(
        mapWhatIfError(err)
      )
    } finally {
      inFlightRef.current = false
      setRunning(false)
    }
  }

  // ------------------------------------------------
  // Render
  // ------------------------------------------------

  return (
    <section className="surface space-y-4 p-5">
      <div className="flex items-start gap-3">
        <div className="rounded-lg bg-accent/10 p-2.5 text-accent">
          <FlaskConical size={21} />
        </div>

        <div>
          <h2 className="font-semibold text-slate-100">
            What-if Analysis
          </h2>

          <p className="mt-1 text-xs leading-relaxed text-slate-400">
            Explore hypothetical security graph changes
            without modifying the original saved report.
          </p>
        </div>
      </div>

      {!simulationAvailable && (
        <InformationMessage
          title="What-if simulation unavailable"
          warning
        >
          <p>
            {graphError ||
              'The original report or security graph is unavailable.'}
          </p>

          <p>
            Simulation requires the original security
            graph. Evidence mappings alone cannot
            be used to simulate graph changes.
          </p>
        </InformationMessage>
      )}

      <SimulationError error={error} />

      {simulationAvailable && (
        <>
          <InformationMessage title="Simulation scope">
            <p>
              Each simulation applies one hypothetical
              change to the original graph.
            </p>

            <p>
              Changes are not cumulative. Agent source
              code is not modified, and dynamic validation
              is not rerun.
            </p>
          </InformationMessage>

          <div className="grid gap-4 md:grid-cols-2">
            <label className="space-y-2">
              <span className="text-xs font-semibold text-slate-400">
                Change type
              </span>

              <select
                className={selectClass}
                value={mode}
                disabled={running}
                onChange={event => {
                  setMode(event.target.value)
                  setSelection('')
                  clearOutput()
                }}
              >
                <option value="node">
                  Remove node ({options.nodes.length})
                </option>

                <option value="edge">
                  Remove relationship ({options.relationships.length})
                </option>
              </select>
            </label>

            <label className="space-y-2">
              <span className="text-xs font-semibold text-slate-400">
                {mode === 'node'
                  ? 'Select component'
                  : 'Select relationship'}
              </span>

              <select
                className={selectClass}
                value={selection}
                disabled={
                  running ||
                  currentOptions.length === 0
                }
                onChange={event => {
                  setSelection(event.target.value)
                  clearOutput()
                }}
              >
                <option value="">
                  {currentOptions.length === 0
                    ? 'No available components'
                    : 'Choose a component'}
                </option>

                {currentOptions.map(option => (
                  <option
                    key={option.value}
                    value={option.value}
                  >
                    {option.label}
                  </option>
                ))}
              </select>
            </label>
          </div>

          {currentOptions.length === 0 && (
            <InformationMessage
              title="No eligible components"
              warning
            >
              <p>
                The original graph does not contain
                an available component for this
                change type.
              </p>
            </InformationMessage>
          )}

          {selectedOption && (
            <div className="space-y-2 rounded-lg border border-line bg-ink/40 p-3">
              <p className="text-xs font-semibold text-slate-400">
                Selected hypothetical change
              </p>

              {mode === 'node' ? (
                <>
                  <p className="break-words text-sm font-medium text-slate-200">
                    Remove {selectedOption.name}
                  </p>

                  <p className="text-xs text-slate-400">
                    Component type: {selectedOption.category}
                  </p>

                  <p className="break-all font-mono text-[11px] text-slate-500">
                    {selectedOption.id}
                  </p>

                  {!selectedOption.nameAvailable && (
                    <p className="text-xs text-amber-300">
                      The component name is unavailable.
                    </p>
                  )}

                  <p className="text-xs leading-relaxed text-slate-400">
                    The selected node and its connected
                    relationships will be removed from
                    the hypothetical graph.
                  </p>
                </>
              ) : (
                <>
                  <div className="flex flex-wrap items-center gap-2 text-sm font-medium text-slate-200">
                    <span className="break-words">
                      {selectedOption.sourceName}
                    </span>

                    <ArrowRight
                      size={15}
                      className="shrink-0 text-slate-500"
                    />

                    <span className="break-words">
                      {selectedOption.targetName}
                    </span>
                  </div>

                  <p className="text-xs text-slate-400">
                    Relationship type: {formatLabel(selectedOption.type)}
                  </p>

                  <p className="break-all font-mono text-[11px] text-slate-500">
                    {selectedOption.source}
                    {' -> '}
                    {selectedOption.target}
                  </p>

                  {(
                    !selectedOption.sourceNameAvailable ||
                    !selectedOption.targetNameAvailable
                  ) && (
                      <p className="text-xs text-amber-300">
                        One or both component names
                        are unavailable.
                      </p>
                    )}

                  {selectedOption.type === null && (
                    <p className="text-xs leading-relaxed text-amber-300">
                      The relationship type is unavailable.
                      Removal may affect matching relationships
                      between these endpoints.
                    </p>
                  )}

                  <p className="text-xs leading-relaxed text-slate-400">
                    The change targets a graph relationship
                    rather than removing either endpoint.
                  </p>
                </>
              )}
            </div>
          )}

          <div className="flex flex-wrap gap-3">
            <button
              type="button"
              disabled={!canRun}
              onClick={runSimulation}
              className="inline-flex items-center gap-2 rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-white disabled:cursor-not-allowed disabled:opacity-40"
            >
              {running ? (
                <Loader2
                  size={16}
                  className="animate-spin"
                />
              ) : (
                <FlaskConical size={16} />
              )}

              {running
                ? 'Running simulation...'
                : 'Run Simulation'}
            </button>

            <button
              type="button"
              disabled={running}
              onClick={resetSimulation}
              className="secondary-btn disabled:cursor-not-allowed disabled:opacity-40"
            >
              Reset
            </button>
          </div>

          {running && (
            <div
              role="status"
              aria-live="polite"
              className="flex items-start gap-3 rounded-lg border border-sky-500/20 bg-sky-500/5 p-3"
            >
              <Loader2
                size={18}
                className="mt-0.5 shrink-0 animate-spin text-sky-300"
              />

              <div className="space-y-1">
                <p className="text-sm font-semibold text-sky-200">
                  Running hypothetical analysis
                </p>

                <p className="text-xs leading-relaxed text-slate-400">
                  Waiting for the backend to complete
                  the before and after static analyses.
                </p>

                <p className="text-xs text-slate-500">
                  No dynamic validation is being requested.
                </p>
              </div>
            </div>
          )}
        </>
      )}

      {result && (
        <SimulationResults
          result={result}
          selectedChange={simulatedChange}
        />
      )}
    </section>
  )
}

// --------------------------------------------------
// Reset local state when switching reports
// --------------------------------------------------

export default function WhatIfPanel({
  reportId,
  graph = null,
  graphError = '',
}) {
  return (
    <ReportWhatIfPanel
      key={String(reportId ?? 'unavailable')}
      reportId={reportId}
      graph={graph}
      graphError={graphError}
    />
  )
}
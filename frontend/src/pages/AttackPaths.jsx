import { useEffect, useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'

import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Crosshair,
  Info,
  Network,
  Target,
} from 'lucide-react'

import {
  ReactFlow,
  Background,
  BackgroundVariant,
  Controls,
  MiniMap,
  useEdgesState,
  useNodesState,
} from '@xyflow/react'

import '@xyflow/react/dist/style.css'

import AttackNode from '../components/attack-path/AttackNode.jsx'
import WhatIfPanel from '../components/attack-path/WhatIfPanel.jsx'
import SeverityBadge from '../components/ui/SeverityBadge.jsx'

import { apiService } from '../services/api.js'

import {
  normalizeArray,
} from '../services/reportMapper.js'

import {
  buildAttackPaths,
  isValidSecurityGraph,
} from '../services/attackPathMapper.js'

import {
  SEVERITY_LEVELS,
  severityColor,
} from '../lib/utils.js'

// --------------------------------------------------
// React Flow node types
// --------------------------------------------------

const nodeTypes = {
  agentxray: AttackNode,
}

// --------------------------------------------------
// Error handling
// --------------------------------------------------

function getErrorMessage(error, fallback) {
  const detail = error?.response?.data?.detail

  return typeof detail === 'string'
    ? detail
    : error?.message || fallback
}

function getGraphError(error) {
  const status = error?.response?.status

  if (status === 409) {
    return (
      'The original security graph is not stored ' +
      'for this older report.'
    )
  }

  if (status === 404) {
    return 'The original security graph could not be found.'
  }

  return (
    'Unable to retrieve the original security graph. ' +
    'Available report evidence will be used instead.'
  )
}

// --------------------------------------------------
// Summary card
// --------------------------------------------------

function StatCard({
  icon: Icon,
  label,
  value,
  description,
}) {
  return (
    <div className="surface flex items-start gap-3 p-4">
      <div className="rounded-lg bg-accent/10 p-2.5 text-accent">
        <Icon size={19} />
      </div>

      <div className="min-w-0">
        <p className="text-sm text-slate-400">
          {label}
        </p>

        <p className="mt-1 break-words text-2xl font-semibold text-slate-100">
          {value}
        </p>

        <p className="mt-1 text-xs text-slate-500">
          {description}
        </p>
      </div>
    </div>
  )
}

// --------------------------------------------------
// Warning message
// --------------------------------------------------

function WarningMessage({ title, children }) {
  return (
    <div
      role="status"
      className="flex items-start gap-3 rounded-lg border border-amber-500/20 bg-amber-500/5 p-3"
    >
      <AlertTriangle
        size={17}
        className="mt-0.5 shrink-0 text-amber-300"
      />

      <div className="min-w-0">
        <p className="text-xs font-semibold text-amber-200">
          {title}
        </p>

        <div className="mt-1 text-xs leading-relaxed text-slate-400">
          {children}
        </div>
      </div>
    </div>
  )
}

// --------------------------------------------------
// Shared severity badge
// --------------------------------------------------

function SeverityPill({ severity }) {
  return <SeverityBadge severity={severity} />
}

// --------------------------------------------------
// Attack graph
// --------------------------------------------------

function AttackGraph({
  path,
  onNodeSelect,
}) {
  const [nodes, , onNodesChange] = useNodesState(
    path.nodes
  )

  const [edges, , onEdgesChange] = useEdgesState(
    path.edges
  )

  return (
    <section className="surface min-w-0 overflow-hidden">
      <div className="border-b border-line px-4 py-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-semibold text-slate-100">
              Attack graph
            </h2>

            <p className="mt-1 text-xs text-slate-500">
              Select a component to inspect its identity,
              evidence and associated finding.
            </p>
          </div>

          <div className="flex items-center gap-2 rounded-lg border border-line bg-ink/40 px-2.5 py-1.5">
            <Network
              size={13}
              className="text-accent"
            />

            <span className="text-[11px] text-slate-300">
              {path.graphAvailable
                ? 'Original graph'
                : 'Evidence-based view'}
            </span>
          </div>
        </div>

        {/* Severity legend */}

        <div className="mt-3 flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
          <span className="font-medium text-slate-300">
            Severity:
          </span>

          {SEVERITY_LEVELS.map(severity => (
            <span
              key={severity}
              className="flex items-center gap-1.5"
            >
              <span
                className="h-2 w-2 rounded-full"
                style={{
                  backgroundColor: severityColor(severity),
                }}
              />

              {severity}
            </span>
          ))}
        </div>

        <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
          Component severity and associated finding severity
          are displayed separately. Unknown does not mean
          low risk.
        </p>
      </div>

      {/* React Flow canvas */}

      <div className="h-[520px] w-full bg-[#0b1320]">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={(_event, node) =>
            onNodeSelect(node.id)
          }
          fitView
          fitViewOptions={{
            padding: 0.25,
            maxZoom: 1,
          }}
          minZoom={0.05}
          maxZoom={1.8}
          nodesConnectable={false}
          nodesDraggable={true}
          elementsSelectable={true}
          nodesDeletable={false}
          edgesDeletable={false}
          deleteKeyCode={null}
          proOptions={{
            hideAttribution: true,
          }}
        >
          <Background
            variant={BackgroundVariant.Dots}
            gap={20}
            size={1}
            color="#263449"
          />

          <Controls
            showInteractive={false}
            className="!overflow-hidden !rounded-lg !border !border-slate-700 !bg-[#111b2b] [&>button]:!border-slate-700 [&>button]:!bg-[#111b2b] [&>button]:!fill-slate-300 [&>button:hover]:!bg-slate-700"
          />

          <MiniMap
            pannable
            zoomable
            nodeColor={node =>
              severityColor(node.data?.severity)
            }
            maskColor="rgba(5, 12, 24, 0.72)"
            className="!border !border-slate-700 !bg-[#111b2b]"
          />
        </ReactFlow>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-4 py-3">
        <p className="text-xs text-slate-500">
          Drag to pan / Scroll to zoom / Select a node
          for details
        </p>

        <span className="font-mono text-xs text-slate-500">
          {nodes.length} nodes / {edges.length} connections
        </span>
      </div>
    </section>
  )
}

// --------------------------------------------------
// Selected node details
// --------------------------------------------------

function NodeDetails({
  node,
  onOpenFinding,
}) {
  return (
    <aside className="surface h-fit min-w-0 p-4">
      <div className="flex items-center gap-2">
        <Crosshair
          size={17}
          className="text-accent"
        />

        <h2 className="font-semibold text-slate-100">
          Node details
        </h2>
      </div>

      {!node ? (
        <p className="mt-4 text-sm text-slate-500">
          Select a graph node to view its details.
        </p>
      ) : (
        <div className="mt-5 space-y-4">
          {/* Node identity */}

          <div>
            <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Selected component
            </p>

            <h3 className="mt-1 break-words text-lg font-semibold text-slate-100">
              {node.data.label}
            </h3>

            <p className="mt-1 text-xs text-slate-400">
              {node.data.category}
            </p>
          </div>

          {/* Original graph identifiers */}

          <div className="space-y-3 rounded-lg border border-line bg-ink/40 p-3">
            <div>
              <p className="text-[10px] uppercase tracking-wider text-slate-500">
                Node ID
              </p>

              <p className="mt-1 break-all font-mono text-xs text-slate-300">
                {node.id}
              </p>
            </div>

            <div>
              <p className="text-[10px] uppercase tracking-wider text-slate-500">
                Node type
              </p>

              <p className="mt-1 break-all font-mono text-xs text-slate-300">
                {node.data.nodeType}
              </p>
            </div>

            {node.data.nameAvailable === false && (
              <p className="text-xs leading-relaxed text-amber-300">
                The original component name is unavailable.
                The reported identifier is shown instead.
              </p>
            )}
          </div>

          {/* Independent component severity */}

          <div className="rounded-lg border border-line bg-ink/40 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-sm text-slate-400">
                Component severity
              </span>

              <SeverityPill
                severity={node.data.severity}
              />
            </div>

            {node.data.severity === 'Unknown' && (
              <p className="mt-2 text-xs leading-relaxed text-slate-500">
                No independent risk severity assessment
                is available for this component.
              </p>
            )}
          </div>

          {/* Source evidence */}

          <div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-semibold text-slate-300">
                Mapped source evidence
              </p>

              <span className="text-xs text-slate-500">
                {node.data.evidenceCount} records
              </span>
            </div>

            <div className="mt-2 max-h-[300px] overflow-y-auto rounded-lg border border-line bg-ink/30 p-3">
              <p className="whitespace-pre-wrap break-words text-xs leading-relaxed text-slate-400">
                {node.data.description}
              </p>
            </div>
          </div>

          {/* Related finding */}

          {node.data.findingId && (
            <div className="rounded-lg border border-accent/20 bg-accent/5 p-3">
              <p className="text-xs text-slate-400">
                Associated finding
              </p>

              <p className="mt-1 break-all font-mono text-sm font-semibold text-accent">
                {node.data.findingId}
              </p>

              <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs text-slate-400">
                  Finding severity
                </span>

                <SeverityPill
                  severity={node.data.findingSeverity}
                />
              </div>

              <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
                This severity belongs to the associated
                finding, not the individual component.
              </p>

              <button
                type="button"
                onClick={() =>
                  onOpenFinding(node.data.findingId)
                }
                className="mt-3 inline-flex items-center gap-2 text-xs font-semibold text-accent hover:text-white"
              >
                Open finding details

                <ArrowRight size={13} />
              </button>
            </div>
          )}
        </div>
      )}
    </aside>
  )
}

// --------------------------------------------------
// Attack path sequence
// --------------------------------------------------

function PathSequence({ path }) {
  return (
    <section className="surface p-4">
      <div className="flex items-center gap-2">
        <Activity
          size={17}
          className="text-accent"
        />

        <h2 className="font-semibold text-slate-100">
          Attack path sequence
        </h2>
      </div>

      <p className="mt-1 text-xs text-slate-500">
        Ordered components reported by the security engine.
        This is not an observed execution trace.
      </p>

      <div className="mt-4 space-y-3">
        {path.steps.map((step, index) => (
          <div
            key={`${path.id}-step-${index}`}
            className="flex gap-3"
          >
            <div className="flex flex-col items-center">
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-accent/30 bg-accent/10 text-xs font-semibold text-accent">
                {step.position}
              </div>

              {index !== path.steps.length - 1 && (
                <div className="mt-1 h-full min-h-4 w-px bg-slate-700" />
              )}
            </div>

            <div className="min-w-0 flex-1 pb-2">
              {index > 0 && (
                <div className="mb-2 flex flex-wrap gap-1.5">
                  {step.connectionAvailable === false ? (
                    <span className="rounded-md border border-amber-500/20 bg-amber-500/5 px-2 py-1 text-[10px] text-amber-300">
                      Direct relationship unavailable
                    </span>
                  ) : step.relationshipTypes.length > 0 ? (
                    step.relationshipTypes.map(type => (
                      <span
                        key={type}
                        className="rounded-md border border-line bg-ink/40 px-2 py-1 font-mono text-[10px] text-slate-400"
                      >
                        {type}
                      </span>
                    ))
                  ) : (
                    <span className="rounded-md border border-line bg-ink/40 px-2 py-1 text-[10px] text-slate-400">
                      Relationship type unavailable
                    </span>
                  )}
                </div>
              )}

              <p className="break-words text-sm font-medium leading-relaxed text-slate-200">
                {step.label}
              </p>

              <p className="mt-1 text-xs text-slate-500">
                {step.category}
              </p>

              {step.nameAvailable === false && (
                <p className="mt-1 text-[11px] text-amber-300">
                  Original name unavailable
                </p>
              )}
            </div>
          </div>
        ))}
      </div>

      <div className="mt-5">
        <WarningMessage title="Potential impact - not a confirmed compromise">
          {path.impact}
        </WarningMessage>
      </div>
    </section>
  )
}

// --------------------------------------------------
// Attack Paths page
// --------------------------------------------------

export default function AttackPaths() {
  const navigate = useNavigate()

  const [searchParams, setSearchParams] =
    useSearchParams()

  const requestedReportId =
    searchParams.get('report_id')

  const requestedFindingId =
    searchParams.get('finding_id')

  const [reportId, setReportId] = useState(null)

  const [attackPaths, setAttackPaths] = useState([])

  const [graph, setGraph] = useState(null)

  const [graphError, setGraphError] = useState('')

  const [loading, setLoading] = useState(true)

  const [error, setError] = useState('')

  const [selectedNodeId, setSelectedNodeId] =
    useState(null)

  const [retryCount, setRetryCount] = useState(0)

  // --------------------------------------------------
  // Load report and original security graph
  // --------------------------------------------------

  useEffect(() => {
    let cancelled = false

    async function loadPaths() {
      setLoading(true)
      setError('')
      setGraphError('')
      setReportId(null)
      setGraph(null)
      setAttackPaths([])
      setSelectedNodeId(null)

      try {
        const reports = requestedReportId
          ? []
          : normalizeArray(
            await apiService.getReports()
          )

        if (cancelled) return

        const id =
          requestedReportId ||
          reports[0]?.id

        if (!id) {
          throw new Error(
            'No security reports available.'
          )
        }

        const [
          reportResult,
          graphResult,
        ] = await Promise.allSettled([
          apiService.getReport(id),
          apiService.getReportGraph(id),
        ])

        if (cancelled) return

        if (reportResult.status === 'rejected') {
          throw reportResult.reason
        }

        const report = reportResult.value.data

        const findings = normalizeArray(
          report.findings
        )

        let originalGraph = null
        let originalGraphError = ''

        if (graphResult.status === 'fulfilled') {
          const graphData = graphResult.value.data

          if (isValidSecurityGraph(graphData)) {
            originalGraph = graphData
          } else {
            originalGraphError =
              'The server returned an invalid security graph structure.'
          }
        } else {
          originalGraphError = getGraphError(
            graphResult.reason
          )
        }

        const paths = buildAttackPaths(
          findings,
          originalGraph
        )

        if (!cancelled) {
          setReportId(id)
          setGraph(originalGraph)
          setGraphError(originalGraphError)
          setAttackPaths(paths)
        }
      } catch (err) {
        if (!cancelled) {
          setError(
            getErrorMessage(
              err,
              'Unable to load attack paths.'
            )
          )
        }
      } finally {
        if (!cancelled) {
          setLoading(false)
        }
      }
    }

    loadPaths()

    return () => {
      cancelled = true
    }
  }, [
    requestedReportId,
    retryCount,
  ])

  // --------------------------------------------------
  // Selected attack path
  // --------------------------------------------------

  const activePath = useMemo(
    () =>
      attackPaths.find(
        path => path.id === requestedFindingId
      ) ||
      attackPaths[0] ||
      null,

    [
      attackPaths,
      requestedFindingId,
    ]
  )

  const requestedFindingMissing = Boolean(
    requestedFindingId &&
    !attackPaths.some(
      path => path.id === requestedFindingId
    )
  )

  useEffect(() => {
    setSelectedNodeId(
      activePath?.nodes?.[0]?.id || null
    )
  }, [activePath])

  const selectedNode =
    activePath?.nodes.find(
      node => node.id === selectedNodeId
    ) ||
    activePath?.nodes?.[0] ||
    null

  // --------------------------------------------------
  // Navigation
  // --------------------------------------------------

  function selectPath(pathId) {
    const params = new URLSearchParams(
      searchParams
    )

    if (reportId !== null) {
      params.set(
        'report_id',
        String(reportId)
      )
    }

    params.set(
      'finding_id',
      pathId
    )

    setSearchParams(params)
  }

  function openFinding(findingId) {
    if (reportId === null || !findingId) {
      return
    }

    const params = new URLSearchParams({
      report_id: String(reportId),
      finding_id: String(findingId),
    })

    navigate(`/results?${params.toString()}`)
  }

  function openReport() {
    if (reportId === null) return

    navigate(
      `/results?report_id=${encodeURIComponent(reportId)}`
    )
  }

  // --------------------------------------------------
  // Loading and error states
  // --------------------------------------------------

  if (loading) {
    return (
      <div
        role="status"
        className="surface p-6"
      >
        <div className="flex items-center gap-3">
          <Network
            size={20}
            className="animate-pulse text-accent"
          />

          <p className="text-sm text-slate-300">
            Loading attack paths and security graph...
          </p>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="surface space-y-4 p-6">
        <WarningMessage title="Unable to load attack paths">
          {error}
        </WarningMessage>

        <button
          type="button"
          onClick={() =>
            setRetryCount(count => count + 1)
          }
          className="secondary-btn"
        >
          Retry loading
        </button>
      </div>
    )
  }

  // --------------------------------------------------
  // Page content
  // --------------------------------------------------

  return (
    <div className="space-y-6">
      {/* Page heading */}

      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
        <div>
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.18em] text-accent">
            <Network size={15} />

            Security analysis
          </div>

          <h1 className="page-title">
            Attack Path Visualization
          </h1>

          <p className="muted mt-2 max-w-2xl">
            Explore reported security findings and the
            relationships between agent components,
            resources and tools.
          </p>
        </div>

        <div className="flex items-center gap-2 self-start rounded-lg border border-line bg-ink/40 px-3 py-2 text-xs text-slate-300 lg:self-auto">
          <Info size={15} />

          Report #{reportId}
        </div>
      </div>

      {/* Original graph availability */}

      {graphError && (
        <WarningMessage title="Original security graph unavailable">
          <p>{graphError}</p>

          <p className="mt-1">
            Available evidence mappings and reported
            identifiers are displayed without inventing
            missing names, types or relationships.
          </p>

          <button
            type="button"
            onClick={() =>
              setRetryCount(count => count + 1)
            }
            className="mt-3 text-xs font-semibold text-accent hover:text-white"
          >
            Retry loading graph
          </button>
        </WarningMessage>
      )}

      {/* Requested finding unavailable */}

      {requestedFindingMissing && (
        <WarningMessage title="Requested attack path unavailable">
          <p>
            No attack path was found for{' '}

            <span className="break-all font-mono text-slate-200">
              {requestedFindingId}
            </span>

            .
          </p>

          {activePath && (
            <p className="mt-1">
              The first available attack path is shown
              instead.
            </p>
          )}
        </WarningMessage>
      )}

      {/* Summary cards */}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          icon={Network}
          label="Attack paths"
          value={attackPaths.length}
          description="Paths reported by the security engine"
        />

        <StatCard
          icon={Activity}
          label="Path components"
          value={activePath?.nodes.length ?? 0}
          description="Unique components in the selected path"
        />

        <StatCard
          icon={Target}
          label="Risk score"
          value={
            activePath?.riskScore == null
              ? 'N/A'
              : `${activePath.riskScore}/100`
          }
          description={
            activePath?.isRiskAssessed
              ? 'Associated finding risk score'
              : 'Risk assessment unavailable or incomplete'
          }
        />

        <StatCard
          icon={CheckCircle2}
          label="Related findings"
          value={activePath?.findingCount ?? 0}
          description="Findings linked to the selected path"
        />
      </div>

      {/* What-if simulation */}

      <WhatIfPanel
        key={reportId}
        reportId={reportId}
        graph={graph}
        graphError={graphError}
      />

      {/* Empty state */}

      {!activePath ? (
        <section className="surface space-y-4 p-6">
          <div className="flex items-start gap-3">
            <Network
              size={22}
              className="shrink-0 text-slate-500"
            />

            <div>
              <h2 className="font-semibold text-slate-100">
                No reported attack paths
              </h2>

              <p className="mt-2 text-sm leading-relaxed text-slate-400">
                No attack paths were reported for this
                assessment. This does not establish that
                the agent is secure.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={openReport}
            className="secondary-btn inline-flex items-center gap-2"
          >
            View report

            <ArrowRight size={15} />
          </button>
        </section>
      ) : (
        <>
          {/* Path selector */}

          <section className="surface p-4">
            <div className="mb-3 flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
              <div>
                <h2 className="font-semibold text-slate-100">
                  Attack scenarios
                </h2>

                <p className="mt-1 text-xs text-slate-500">
                  Select a reported scenario to explore
                  its components and relationships.
                </p>
              </div>

              <span className="text-xs text-slate-500">
                {attackPaths.length} scenarios available
              </span>
            </div>

            <div className="grid max-h-[380px] gap-2 overflow-y-auto pr-1 md:grid-cols-2">
              {attackPaths.map(path => {
                const isActive =
                  path.id === activePath.id

                return (
                  <button
                    key={path.id}
                    type="button"
                    aria-pressed={isActive}
                    onClick={() =>
                      selectPath(path.id)
                    }
                    className={`min-w-0 rounded-xl border p-3 text-left transition ${isActive
                        ? 'border-accent/60 bg-accent/10'
                        : 'border-line bg-ink/30 hover:border-slate-500'
                      }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-xs text-slate-500">
                        {path.id}
                      </span>

                      <SeverityPill
                        severity={path.severity}
                      />
                    </div>

                    <p className="mt-2 text-sm font-semibold text-slate-100">
                      {path.title}
                    </p>

                    <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-slate-400">
                      {path.summary}
                    </p>

                    <p className="mt-2 truncate text-[11px] text-slate-500">
                      Entry: {path.entryPoint}
                    </p>
                  </button>
                )
              })}
            </div>
          </section>

          {/* Selected path overview */}

          <section className="surface p-4">
            <div className="flex flex-col justify-between gap-4 md:flex-row md:items-start">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-accent">
                    {activePath.id}
                  </span>

                  <SeverityPill
                    severity={activePath.severity}
                  />
                </div>

                <h2 className="mt-2 text-lg font-semibold text-slate-100">
                  {activePath.title}
                </h2>

                <p className="mt-1 max-w-3xl break-words text-sm leading-relaxed text-slate-400">
                  {activePath.summary}
                </p>

                <button
                  type="button"
                  onClick={() =>
                    openFinding(activePath.id)
                  }
                  className="mt-3 inline-flex items-center gap-2 text-xs font-semibold text-accent hover:text-white"
                >
                  Open associated finding

                  <ArrowRight size={13} />
                </button>
              </div>

              <div className="min-w-0 rounded-lg border border-line bg-ink/40 px-3 py-2 md:max-w-[260px]">
                <p className="text-[10px] uppercase tracking-wider text-slate-500">
                  Entry point
                </p>

                <p className="mt-1 break-words text-sm font-medium text-slate-200">
                  {activePath.entryPoint}
                </p>

                <p className="mt-1 break-all font-mono text-[10px] text-slate-500">
                  {activePath.entryPointType}
                </p>
              </div>
            </div>

            {!activePath.isRiskAssessed && (
              <div className="mt-4">
                <WarningMessage title="Risk assessment incomplete">
                  The associated finding does not have a
                  complete risk assessment. Unknown
                  severity does not indicate low risk.
                </WarningMessage>
              </div>
            )}
          </section>

          {/* Graph limitations */}

          {activePath.graphAvailable &&
            activePath.unnamedNodeIds.length > 0 && (
              <WarningMessage title="Some component names are unavailable">
                {activePath.unnamedNodeIds.length}{' '}
                component(s) could not be resolved to
                original names. Their reported identifiers
                are shown instead.
              </WarningMessage>
            )}

          {activePath.missingConnections.length > 0 && (
            <WarningMessage title="Incomplete path relationships">
              {activePath.missingConnections.length}{' '}
              consecutive connection(s) in the reported
              sequence are not available in the current
              relationship data. Missing connections
              have not been fabricated.
            </WarningMessage>
          )}

          {/* Graph and node details */}

          <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_310px]">
            <AttackGraph
              key={`${reportId}-${activePath.id}`}
              path={activePath}
              onNodeSelect={setSelectedNodeId}
            />

            <NodeDetails
              node={selectedNode}
              onOpenFinding={openFinding}
            />
          </div>

          {/* Ordered attack path */}

          <PathSequence
            path={activePath}
          />

          {/* Related findings */}

          <section className="surface flex flex-col justify-between gap-3 p-4 sm:flex-row sm:items-center">
            <div className="flex items-start gap-3">
              <div className="rounded-lg bg-accent/10 p-2 text-accent">
                <CheckCircle2 size={18} />
              </div>

              <div>
                <h2 className="font-semibold text-slate-100">
                  Related report findings
                </h2>

                <p className="mt-1 text-xs text-slate-500">
                  Finding associated with this reported
                  attack path:
                </p>

                <div className="mt-2 flex flex-wrap gap-2">
                  {activePath.relatedFindings.map(
                    findingId => (
                      <button
                        key={findingId}
                        type="button"
                        onClick={() =>
                          openFinding(findingId)
                        }
                        className="rounded-md border border-accent/20 bg-accent/5 px-2 py-1 font-mono text-xs text-accent hover:bg-accent/10"
                      >
                        {findingId}
                      </button>
                    )
                  )}
                </div>
              </div>
            </div>

            <button
              type="button"
              onClick={() =>
                openFinding(activePath.id)
              }
              className="secondary-btn inline-flex items-center justify-center gap-2"
            >
              View finding details

              <ArrowRight size={15} />
            </button>
          </section>
        </>
      )}
    </div>
  )
}
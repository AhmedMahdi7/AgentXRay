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
  ShieldAlert,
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
import { apiService } from '../services/api.js'
import { normalizeArray } from '../services/reportMapper.js'

function buildAttackPaths(findings) {
  return findings
    .filter(f => Array.isArray(f.attack_path) && f.attack_path.length > 0)
    .map(f => {
      const ids = [...new Set(f.attack_path)]
      const mapping = f.evidence_mapping || {}
      const relationships = mapping.relationships || []

      const nodes = ids.map((id, index) => {
        const mapped = (mapping.nodes || []).find(
          n => n.source_id === id
        )

        const evidence = mapped?.evidence || []

        return {
          id,
          type: 'agentxray',
          position: {
            x: index * 300,
            y: 100,
          },
          data: {
            label: id,
            category: mapped?.source_type || 'Path component',
            severity: 'Unknown',
            icon: 'workflow',
            findingId: f.finding_id,
            description: evidence.length
              ? evidence.map(e =>
                  `${e.file || 'Unknown file'}:${e.line ?? '?'} - ${e.snippet || ''}`
                ).join('\n')
              : 'No mapped source evidence available.',
          },
        }
      })

      const edges = relationships
        .filter(r =>
          ids.includes(r.source_node) &&
          ids.includes(r.target_node)
        )
        .map((r, index) => ({
          id: `${f.finding_id}-edge-${index}`,
          source: r.source_node,
          target: r.target_node,
          label: r.relationship_type || 'Relationship',
          type: 'smoothstep',
          animated: false,
          style: {
            stroke: '#64748b',
            strokeWidth: 2,
          },
          labelStyle: {
            fill: '#cbd5e1',
            fontSize: 10,
          },
          labelBgStyle: {
            fill: '#111b2b',
          },
          markerEnd: {
            type: 'arrowclosed',
            color: '#64748b',
          },
        }))

      return {
        id: f.finding_id,
        title: (f.type || 'Security finding').replaceAll('_', ' '),
        severity: f.severity
          ? f.severity.charAt(0).toUpperCase() + f.severity.slice(1).toLowerCase()
          : 'Unknown',
        riskScore: f.risk_score ?? null,
        summary: f.reason || 'No finding description available.',
        entryPoint: f.attack_path[0],
        findingCount: 1,
        relatedFindings: [f.finding_id],
        nodes,
        edges,
        steps: f.attack_path.map(id => `Path component: ${id}`),
        impact: 'This path represents a potential security finding based on analysis evidence.',
      }
    })
}

const nodeTypes = {
  agentxray: AttackNode,
}

const severityColors = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#94a3b8',
  Unknown: '#64748b',
}

function StatCard({ icon: Icon, label, value, description }) {
  return (
    <div className="surface flex items-start gap-3 p-4">
      <div className="rounded-lg bg-accent/10 p-2.5 text-accent">
        <Icon size={19} />
      </div>

      <div className="min-w-0">
        <p className="text-sm text-slate-400">{label}</p>
        <p className="mt-1 text-2xl font-semibold text-slate-100">{value}</p>
        <p className="mt-1 text-xs text-slate-500">{description}</p>
      </div>
    </div>
  )
}

function SeverityPill({ severity }) {
  const styles = {
    Critical: 'border-red-500/30 bg-red-500/10 text-red-400',
    High: 'border-orange-500/30 bg-orange-500/10 text-orange-400',
    Medium: 'border-amber-400/30 bg-amber-400/10 text-amber-300',
    Low: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
  }

  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-1 text-xs font-semibold ${styles[severity] || styles.Low
        }`}
    >
      {severity}
    </span>
  )
}

export default function AttackPaths() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const requestedReportId = searchParams.get('report_id')

  const [reportId, setReportId] = useState(null)
  const [attackPaths, setAttackPaths] = useState([])
  const [activePathId, setActivePathId] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let cancelled = false

    async function loadPaths() {
      setLoading(true)
      setError('')
      setAttackPaths([])
      setActivePathId(null)

      try {
        const reports = requestedReportId
          ? []
          : normalizeArray(await apiService.getReports())

        const id = requestedReportId || reports[0]?.id

        if (!id) {
          throw new Error('No security reports available.')
        }

        const response = await apiService.getReport(id)
        const report = response.data
        const findings = normalizeArray(report.findings)
        const paths = buildAttackPaths(findings)

        if (!cancelled) {
          setReportId(id)
          setAttackPaths(paths)
          setActivePathId(paths[0]?.id || null)
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || 'Unable to load attack paths.')
        }
      } finally {
        if (!cancelled) setLoading(false)
      }
    }

    loadPaths()

    return () => {
      cancelled = true
    }
  }, [requestedReportId])

  const activePath = useMemo(
    () => attackPaths.find(p => p.id === activePathId) || attackPaths[0],
    [attackPaths, activePathId],
  )

  const [nodes, setNodes, onNodesChange] = useNodesState([])
  const [edges, setEdges, onEdgesChange] = useEdgesState([])
  const [selectedNode, setSelectedNode] = useState(null)

  useEffect(() => {
    setNodes(activePath?.nodes || [])
    setEdges(activePath?.edges || [])
    setSelectedNode(activePath?.nodes?.[0] || null)
  }, [activePath, setNodes, setEdges])

  if (loading) {
    return <div className="surface p-6">Loading attack paths...</div>
  }

  if (error) {
    return <div className="surface p-6 text-rose-300">{error}</div>
  }

  if (!activePath) {
    return (
      <div className="surface p-6">
        No attack paths were reported for this assessment.
        This does not establish that the agent is secure.
      </div>
    )
  }

  const handleNodeClick = (_event, node) => {
    setSelectedNode(node)
  }

  const selectedSeverity = selectedNode?.data?.severity || 'Unknown'
  const selectedFinding = selectedNode?.data?.findingId

  return (
    <div className="space-y-6">
      {/* Page heading */}
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
        <div>
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.18em] text-accent">
            <Network size={15} />
            Security analysis
          </div>

          <h1 className="page-title">Attack Path Visualization</h1>

          <p className="muted mt-2 max-w-2xl">
            Explore how vulnerabilities, agent components, and tool permissions
            can connect to form potential attack paths.
          </p>
        </div>

        <div className="flex items-center gap-2 self-start rounded-lg border border-amber-500/20 bg-amber-500/5 px-3 py-2 text-xs text-amber-300 lg:self-auto">
          <Info size={15} />
          Report #{reportId}
        </div>
      </div>

      {/* Summary cards */}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          icon={Network}
          label="Attack paths"
          value={attackPaths.length}
          description="Paths reported by the security engine"
        />
        <StatCard
          icon={AlertTriangle}
          label="Path components"
          value={activePath.nodes.length}
          description="In the selected path"
        />
        <StatCard
          icon={Target}
          label="Risk score"
          value={activePath.riskScore == null ? 'N/A' : String(activePath.riskScore) + '/100'}
          description="Associated finding risk score"
        />
        <StatCard
          icon={Activity}
          label="Related findings"
          value={activePath.findingCount}
          description="Linked report findings"
        />
      </div>

      <WhatIfPanel key={reportId} reportId={reportId} />

      {/* Path selector */}
      <section className="surface p-4">
        <div className="mb-3 flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
          <div>
            <h2 className="font-semibold text-slate-100">Attack scenarios</h2>
            <p className="mt-1 text-xs text-slate-500">
              Select a scenario to explore its path.
            </p>
          </div>
          <span className="text-xs text-slate-500">
            {attackPaths.length} scenarios available
          </span>
        </div>

        <div className="grid gap-2 md:grid-cols-2">
          {attackPaths.map((path) => {
            const isActive = path.id === activePathId

            return (
              <button
                key={path.id}
                type="button"
                onClick={() => setActivePathId(path.id)}
                className={`rounded-xl border p-3 text-left transition ${isActive
                  ? 'border-accent/60 bg-accent/10'
                  : 'border-line bg-ink/30 hover:border-slate-500'
                  }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs text-slate-500">
                    {path.id}
                  </span>
                  <SeverityPill severity={path.severity} />
                </div>

                <p className="mt-2 text-sm font-semibold text-slate-100">
                  {path.title}
                </p>

                <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-slate-400">
                  {path.summary}
                </p>
              </button>
            )
          })}
        </div>
      </section>

      {/* Selected path overview */}
      <section className="surface p-4">
        <div className="flex flex-col justify-between gap-3 md:flex-row md:items-start">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-accent">
                {activePath.id}
              </span>
              <SeverityPill severity={activePath.severity} />
            </div>

            <h2 className="mt-2 text-lg font-semibold text-slate-100">
              {activePath.title}
            </h2>

            <p className="mt-1 max-w-3xl text-sm leading-relaxed text-slate-400">
              {activePath.summary}
            </p>
          </div>

          <div className="shrink-0 rounded-lg border border-line bg-ink/40 px-3 py-2">
            <p className="text-[10px] uppercase tracking-wider text-slate-500">
              Entry point
            </p>
            <p className="mt-1 text-sm font-medium text-slate-200">
              {activePath.entryPoint}
            </p>
          </div>
        </div>
      </section>

      {/* Graph and node details */}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_310px]">
        <section className="surface min-w-0 overflow-hidden">
          <div className="flex flex-col justify-between gap-2 border-b border-line px-4 py-3 sm:flex-row sm:items-center">
            <div>
              <h2 className="font-semibold text-slate-100">Attack graph</h2>
              <p className="mt-1 text-xs text-slate-500">
                Select a node to inspect its role and associated finding.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
              {Object.entries(severityColors).map(([severity, color]) => (
                <span key={severity} className="flex items-center gap-1.5">
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: color }}
                  />
                  {severity}
                </span>
              ))}
            </div>
          </div>

          <div className="h-[540px] w-full bg-[#0b1320]">
            <ReactFlow key={activePath.id}
              nodes={nodes}
              edges={edges}
              nodeTypes={nodeTypes}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={handleNodeClick}
              fitView
              fitViewOptions={{ padding: 0.2, maxZoom: 1 }}
              minZoom={0.2}
              maxZoom={1.5}
              nodesConnectable={false}
              nodesDraggable={true}
              elementsSelectable={true}
              proOptions={{ hideAttribution: true }}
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
                nodeColor={(node) =>
                  severityColors[node.data?.severity] || '#64748b'
                }
                maskColor="rgba(5, 12, 24, 0.72)"
                className="!border !border-slate-700 !bg-[#111b2b]"
              />
            </ReactFlow>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-4 py-3">
            <p className="text-xs text-slate-500">
              Drag to pan · Scroll to zoom · Select a node for details
            </p>
            <span className="font-mono text-xs text-slate-500">
              {nodes.length} nodes / {edges.length} connections
            </span>
          </div>
        </section>

        {/* Selected node details */}
        <aside className="surface h-fit p-4">
          <div className="flex items-center gap-2">
            <Crosshair size={17} className="text-accent" />
            <h2 className="font-semibold text-slate-100">Node details</h2>
          </div>

          {selectedNode ? (
            <div className="mt-5 space-y-4">
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Selected component
                </p>
                <h3 className="mt-1 text-lg font-semibold text-slate-100">
                  {selectedNode.data.label}
                </h3>
                <p className="mt-1 text-xs text-slate-500">
                  {selectedNode.data.category}
                </p>
              </div>

              <div className="flex items-center justify-between rounded-lg border border-line bg-ink/40 p-3">
                <span className="text-sm text-slate-400">Component severity</span>
                <SeverityPill severity={selectedSeverity} />
              </div>

              <div>
                <p className="text-xs font-semibold text-slate-300">
                  Mapped source evidence
                </p>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                  {selectedNode.data.description}
                </p>
              </div>

              {selectedFinding ? (
                <div className="rounded-lg border border-accent/20 bg-accent/5 p-3">
                  <p className="text-xs text-slate-400">Related finding</p>
                  <p className="mt-1 font-mono text-sm font-semibold text-accent">
                    {selectedFinding}
                  </p>
                  <button
                    type="button"
                    onClick={() => navigate(`/results?report_id=${encodeURIComponent(reportId)}`)}
                    className="mt-3 inline-flex items-center gap-2 text-xs font-semibold text-accent hover:text-white"
                  >
                    Open results <ArrowRight size={13} />
                  </button>
                </div>
              ) : (
                <div className="rounded-lg border border-line bg-ink/30 p-3">
                  <p className="text-xs text-slate-500">
                    No individual report finding is linked to this node.
                  </p>
                </div>
              )}
            </div>
          ) : (
            <p className="mt-4 text-sm text-slate-500">
              Select a graph node to view its details.
            </p>
          )}
        </aside>
      </div>

      {/* Attack path sequence */}
      <section className="surface p-4">
        <div className="flex items-center gap-2">
          <Activity size={17} className="text-accent" />
          <h2 className="font-semibold text-slate-100">Attack path sequence</h2>
        </div>

        <p className="mt-1 text-xs text-slate-500">
          Ordered components reported in the selected attack path.
        </p>

        <div className="mt-4 space-y-3">
          {activePath.steps.map((step, index) => (
            <div key={`${activePath.id}-${index}`} className="flex gap-3">
              <div className="flex flex-col items-center">
                <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-accent/30 bg-accent/10 text-xs font-semibold text-accent">
                  {index + 1}
                </div>
                {index !== activePath.steps.length - 1 && (
                  <div className="mt-1 h-full min-h-4 w-px bg-slate-700" />
                )}
              </div>

              <p className="pt-1 text-sm leading-relaxed text-slate-300">
                {step}
              </p>
            </div>
          ))}
        </div>

        <div className="mt-5 flex gap-3 rounded-lg border border-amber-500/20 bg-amber-500/5 p-3">
          <AlertTriangle
            size={17}
            className="mt-0.5 shrink-0 text-amber-300"
          />
          <div>
            <p className="text-xs font-semibold text-amber-200">
              Potential impact — not a confirmed compromise
            </p>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              {activePath.impact} Graph relationships do not prove successful exploitation.
            </p>
          </div>
        </div>
      </section>

      {/* Related findings */}
      <section className="surface flex flex-col justify-between gap-3 p-4 sm:flex-row sm:items-center">
        <div className="flex items-start gap-3">
          <div className="rounded-lg bg-accent/10 p-2 text-accent">
            <CheckCircle2 size={18} />
          </div>
          <div>
            <h2 className="font-semibold text-slate-100">Related report findings</h2>
            <p className="mt-1 text-xs text-slate-500">
              Findings associated with this reported attack path:{' '}
              <span className="font-mono text-slate-300">
                {activePath.relatedFindings.join(', ')}
              </span>
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => navigate(`/results?report_id=${encodeURIComponent(reportId)}`)}
          className="secondary-btn inline-flex items-center justify-center gap-2"
        >
          View results <ArrowRight size={15} />
        </button>
      </section>
    </div>
  )
}
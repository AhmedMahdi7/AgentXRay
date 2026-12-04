import { useEffect, useState } from 'react'
import { FlaskConical, AlertTriangle } from 'lucide-react'
import { apiService } from '../../services/api.js'

export default function WhatIfPanel({ reportId }) {
  const [graph, setGraph] = useState(null)
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [mode, setMode] = useState('node')
  const [selection, setSelection] = useState('')
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let cancelled = false

    async function loadGraph() {
      setLoading(true)
      setError('')
      setGraph(null)
      setResult(null)
      setSelection('')

      try {
        const response = await apiService.getReportGraph(reportId)

        if (!cancelled) {
          setGraph(response.data)
        }
      } catch (err) {
        if (!cancelled) {
          setError(
            err.response?.status === 409
              ? 'This report predates What-if support. Run a new analysis.'
              : 'Unable to load the original security graph.'
          )
        }
      } finally {
        if (!cancelled) setLoading(false)
      }
    }

    loadGraph()

    return () => {
      cancelled = true
    }
  }, [reportId])

  async function runSimulation() {
    if (!graph || !selection || running) return

    setRunning(true)
    setError('')
    setResult(null)

    try {
      const change = {
        change_id: `what-if-${Date.now()}`,
        description: `Hypothetical ${mode} removal`,
      }

      if (mode === 'node') {
        change.removed_nodes = [selection]
      } else {
        const edge = graph.relationships[Number(selection)]

        if (!edge) {
          throw new Error('Invalid relationship selection.')
        }

        change.removed_relationships = [{
          source: edge.source,
          target: edge.target,
          type: edge.type,
        }]
      }

      const response = await apiService.simulateWhatIf(
        reportId,
        change
      )

      setResult(response.data)
    } catch (err) {
      const detail = err.response?.data?.detail

      setError(
        err.response?.status === 429
          ? 'Too many simulations. Please wait before trying again.'
          : typeof detail === 'string'
            ? detail
            : err.message || 'Simulation failed.'
      )
    } finally {
      setRunning(false)
    }
  }

  const comparison = result?.comparison

  const selectClass =
    'w-full rounded-lg border border-line bg-[#111b2b] p-3 text-sm text-slate-200'

  return (
    <section className="surface space-y-4 p-5">
      <div className="flex items-center gap-3">
        <div className="rounded-lg bg-accent/10 p-2.5 text-accent">
          <FlaskConical size={21} />
        </div>

        <div>
          <h2 className="font-semibold text-slate-100">
            What-if Analysis
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            Simulate security graph changes without modifying the original report.
          </p>
        </div>
      </div>

      {loading && (
        <p className="text-sm text-slate-400">
          Loading security graph...
        </p>
      )}

      {error && (
        <div role="alert" className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-3 text-sm text-amber-300">
          {error}
        </div>
      )}

      {graph && (
        <>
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
                  setResult(null)
                  setError('')
                }}
              >
                <option value="node">Remove node</option>
                <option value="edge">Remove relationship</option>
              </select>
            </label>

            <label className="space-y-2">
              <span className="text-xs font-semibold text-slate-400">
                Select component
              </span>

              <select
                className={selectClass}
                value={selection}
                disabled={running}
                onChange={event => {
                  setSelection(event.target.value)
                  setResult(null)
                  setError('')
                }}
              >
                <option value="">Choose a component</option>

                {mode === 'node'
                  ? graph.nodes.map(node => (
                      <option key={node.id} value={node.id}>
                        {node.name} ({node.type}) - {node.id}
                      </option>
                    ))
                  : graph.relationships.map((edge, index) => (
                      <option key={index} value={String(index)}>
                        {edge.source} to {edge.target} ({edge.type || 'Relationship'})
                      </option>
                    ))
                }
              </select>
            </label>
          </div>

          <div className="flex flex-wrap gap-3">
            <button
              type="button"
              disabled={!selection || running}
              onClick={runSimulation}
              className="rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-white disabled:opacity-40"
            >
              {running ? 'Running simulation...' : 'Run Simulation'}
            </button>

            <button
              type="button"
              disabled={running}
              onClick={() => {
                setSelection('')
                setResult(null)
                setError('')
              }}
              className="secondary-btn disabled:opacity-40"
            >
              Reset
            </button>
          </div>
        </>
      )}

      {comparison && (
        <div className="space-y-4 border-t border-line pt-4">
          <h3 className="text-sm font-semibold text-slate-100">
            Simulation Results
          </h3>

          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
            {[
              ['Before findings', comparison.before_findings, 'text-slate-100'],
              ['After findings', comparison.after_findings, 'text-slate-100'],
              ['Removed paths', comparison.removed_paths, 'text-emerald-400'],
              ['Retained paths', comparison.retained_paths, 'text-amber-300'],
              ['New paths', comparison.added_paths, 'text-rose-400'],
            ].map(([label, value, color]) => (
              <div
                key={label}
                className="rounded-xl border border-line bg-ink/40 p-3"
              >
                <p className="text-xs text-slate-400">{label}</p>
                <p className={`mt-2 text-2xl font-semibold ${color}`}>
                  {value}
                </p>
              </div>
            ))}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-slate-500">
                <tr className="border-b border-line">
                  <th className="p-3">Finding type</th>
                  <th className="p-3">Before</th>
                  <th className="p-3">After</th>
                </tr>
              </thead>

              <tbody>
                {[...new Set([
                  ...Object.keys(comparison.before_by_type),
                  ...Object.keys(comparison.after_by_type),
                ])].map(type => (
                  <tr key={type} className="border-b border-line text-slate-300">
                    <td className="p-3">{type.replaceAll('_', ' ')}</td>
                    <td className="p-3">{comparison.before_by_type[type] ?? 0}</td>
                    <td className="p-3">{comparison.after_by_type[type] ?? 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <details className="rounded-lg border border-line p-3">
            <summary className="cursor-pointer text-sm text-slate-300">
              Findings after simulation
            </summary>

            <div className="mt-3 space-y-2">
              {result.after.findings.length === 0 && (
                <p className="text-xs text-slate-400">
                  No findings reported after this hypothetical change.
                </p>
              )}

              {result.after.findings.map(finding => (
                <div
                  key={finding.finding_id}
                  className="rounded-lg border border-line p-3"
                >
                  <p className="text-sm font-semibold text-slate-200">
                    {finding.type.replaceAll('_', ' ')}
                  </p>
                  <p className="mt-2 break-all font-mono text-xs text-accent">
                    {finding.attack_path.join(' -> ')}
                  </p>
                  <p className="mt-2 text-xs text-slate-400">
                    {finding.reason}
                  </p>
                </div>
              ))}
            </div>
          </details>

          <div className="flex gap-3 rounded-lg border border-amber-500/20 bg-amber-500/5 p-3">
            <AlertTriangle size={18} className="shrink-0 text-amber-300" />

            <div className="space-y-1 text-xs text-slate-400">
              <p className="font-semibold text-amber-200">
                Hypothetical static analysis only
              </p>

              {result.limitations.map(item => (
                <p key={item}>{item}</p>
              ))}
            </div>
          </div>
        </div>
      )}
    </section>
  )
}

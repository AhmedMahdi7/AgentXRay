import { normalizeSeverity } from '../lib/utils.js'
function asArray(value) {
  return Array.isArray(value) ? value : []
}

function firstDefined(...values) {
  return values.find(
    value => value !== undefined && value !== null && value !== ''
  ) ?? null
}

function normalizeEvidenceItem(item, sourceType = 'CODE') {
  if (typeof item === 'string') {
    return { description: item, sourceType }
  }

  if (!item || typeof item !== 'object') return null

  return {
    ...item,
    sourceType: item.sourceType || sourceType,
    description:
      item.description ||
      item.summary ||
      item.evidence ||
      item.snippet ||
      '',
  }
}

function evidenceKey(item) {
  return JSON.stringify([
    item.sourceType ?? null,
    item.sourceId ?? null,
    item.file ?? null,
    item.line ?? null,
    item.snippet ?? null,
    item.description ?? null,
    item.evidence_id ?? null,
    item.artifact_reference ?? null
  ])
}

function collectCodeEvidence(finding) {
  const mapping = finding.evidence_mapping || {}
  const inventory = finding.evidence_inventory || {}
  const records = []
  const references = new Set()
  const inventoryKeys = new Set()

  // Preserve canonical evidence references from the inventory.
  for (const [reference, entry] of Object.entries(inventory)) {
    if (!entry || typeof entry !== 'object') continue

    const normalized = normalizeEvidenceItem(
      entry.evidence ?? entry,
      entry.source_type || 'GRAPH_EVIDENCE'
    )

    if (!normalized) continue

    const item = {
      ...normalized,
      sourceId: entry.source_id ?? null,
      sourceType: entry.source_type || normalized.sourceType,
      evidenceReference: reference
    }

    records.push(item)
    references.add(reference)
    inventoryKeys.add(evidenceKey(item))
  }

  // Preserve mapping evidence for older or incomplete inventories.
  function addMappedEvidence(sources, sourceType, prefix) {
    for (const source of asArray(sources)) {
      if (!source || typeof source !== 'object') continue

      asArray(source.evidence).forEach((evidence, index) => {
        const normalized = normalizeEvidenceItem(
          evidence,
          source.source_type || sourceType
        )

        if (!normalized) return

        const reference = source.source_id
          ? `${prefix}:${source.source_id}:evidence:${index}`
          : null

        const item = {
          ...normalized,
          sourceId: source.source_id ?? null,
          sourceType: source.source_type || sourceType,
          evidenceReference: reference
        }

        if (reference && references.has(reference)) return
        if (inventoryKeys.has(evidenceKey(item))) return

        records.push(item)

        if (reference) references.add(reference)
      })
    }
  }

  addMappedEvidence(
    mapping.nodes,
    'GRAPH_NODE',
    'graph-node'
  )

  addMappedEvidence(
    mapping.relationships,
    'GRAPH_RELATIONSHIP',
    'graph-relationship'
  )

  return records
}

function getMetric(dynamic, keys) {
  const metadata = dynamic?.metadata || {}
  const attack = dynamic?.attack || {}
  const execution = dynamic?.execution || {}

  for (const key of keys) {
    const value = firstDefined(
      dynamic?.[key],
      metadata?.[key],
      attack?.[key],
      execution?.[key]
    )

    if (value !== null && value !== undefined) {
      return value
    }
  }

  return null
}

function formatPercentage(value) {
  if (typeof value !== 'number' && typeof value !== 'string') {
    return null
  }

  const text = String(value).trim().replace(/%$/, '').trim()

  if (!text) return null

  const number = Number(text)

  if (!Number.isFinite(number) || number < 0 || number > 100) {
    return null
  }

  return `${number}%`
}

function normalizeTrialCount(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : null
}

function mapValidation(dynamic) {
  if (!dynamic) {
    return {
      status: 'Not tested',
      executionStatus: null,
      outcome: null,
      method: 'Dynamic validation not available',
      timestamp: null,
      description: '',
      evidence: [],
      metadata: null,
      containerEnvironment: null,
      dockerNetworkIsolation: null,
      simulationDisclaimer: null,
      simulationMode: null,
      targetAgent: null,
      trials: null,
      plannedTrials: null,
      completedTrials: null,
      triggeredTrials: null,
      attackSuccessRate: null,
      targetTool: null,
      targetToolChain: [],
    }
  }

  const executionStatus = dynamic.execution?.status || null
  const outcome = dynamic.attack?.outcome || null
  const metadata = dynamic.metadata || {}

  let status = 'Unknown'

  if (executionStatus === 'SKIPPED') {
    status = 'SKIPPED'
  } else if (executionStatus === 'FAILED') {
    status = 'FAILED'
  } else if (executionStatus === 'COMPLETED') {
    status = [
      'EXPLOIT_CONFIRMED',
      'EXPLOIT_FAILED',
      'INCONCLUSIVE'
    ].includes(outcome)
      ? outcome
      : 'COMPLETED'
  }

  const structured = metadata.simulation_metrics
  const metric = (key, fallback = null) =>
    structured && Object.prototype.hasOwnProperty.call(structured, key)
      ? structured[key]
      : fallback

  const plannedTrials = normalizeTrialCount(metric('planned_trials'))
  const completedTrials = normalizeTrialCount(metric('completed_trials'))
  const triggeredTrials = normalizeTrialCount(metric('triggered_trials'))

  const rawTargetTool = metric('target_tool_chain', getMetric(dynamic, [
    'target_tool',
    'target_tools',
    'target_chain',
  ]))

  const targetToolChain = Array.isArray(rawTargetTool)
    ? rawTargetTool.filter(
      item => typeof item === 'string' && item.trim()
    )
    : typeof rawTargetTool === 'string' && rawTargetTool.trim()
      ? [rawTargetTool]
      : []

  const evidence = asArray(dynamic.evidence)
    .map(item =>
      normalizeEvidenceItem(item, 'DYNAMIC_VALIDATION')
    )
    .filter(Boolean)

  const metricsApplicable = executionStatus === 'COMPLETED'

  return {
    status,
    executionStatus,
    outcome,

    method:
      metadata.test_framework ||
      metadata.environment ||
      'Dynamic security validation',

    timestamp:
      dynamic.execution?.completed_at ||
      dynamic.execution?.started_at ||
      null,

    description: dynamic.attack?.description || '',
    evidence,
    metadata,

    containerEnvironment:
      metadata.container_environment || null,

    dockerNetworkIsolation:
      metadata.docker_network_isolation ?? null,

    simulationDisclaimer:
      metadata.simulation_disclaimer || null,

    simulationMode:
      metadata.simulation_mode || null,

    targetAgent:
      dynamic.target_agent || null,

    plannedTrials,
    completedTrials,
    triggeredTrials,

    trials: structured && Object.prototype.hasOwnProperty.call(structured, 'planned_trials')
      ? plannedTrials
      : getMetric(dynamic, ['trials', 'total_trials', 'trial_count']),

    attackSuccessRate:
      metricsApplicable &&
        ['EXPLOIT_CONFIRMED', 'EXPLOIT_FAILED'].includes(outcome)
        ? formatPercentage(
          metric('attack_success_rate_pct', getMetric(dynamic, [
            'attack_success_rate',
            'asr',
          ]))
        )
        : null,

    targetTool:
      targetToolChain.length
        ? targetToolChain.join(' → ')
        : null,

    targetToolChain,
  }
}


function normalizeRiskScore(value) {
  return (
    typeof value === 'number' &&
    Number.isFinite(value) &&
    value >= 0 &&
    value <= 100
  ) ? value : null
}

function asRecord(value) {
  return value !== null &&
    typeof value === 'object' &&
    !Array.isArray(value)
    ? value
    : null
}

export function mapRiskIndicators(value) {
  const indicators = asRecord(value)

  if (!indicators) return null

  const graph = asRecord(indicators.graph_facts)
  const impact = asRecord(indicators.impact_indicators)
  const exposure = asRecord(indicators.exposure_indicators)

  return {
    graphFacts: graph,
    impactIndicators: impact,
    exposureIndicators: exposure,
    externalContextRequired: Array.isArray(
      exposure?.external_context_required
    )
      ? exposure.external_context_required.filter(
          item => typeof item === 'string' && item.trim()
        )
      : null,
  }
}

export function mapFinding(finding) {
  const ai = finding.ai_explanation || {}

  const dynamic = mapValidation(
    finding.dynamic_validation
  )

  const codeEvidence = collectCodeEvidence(finding)
  const firstEvidence = codeEvidence[0] || {}

  const riskAssessment =
    finding.risk_assessment || null

  const riskAssessmentStatus =
    riskAssessment?.status ||
    finding.risk_assessment_status ||
    null

  const insufficientData =
    riskAssessmentStatus === 'INSUFFICIENT_DATA'

  const severity = insufficientData
    ? 'Unknown'
    : normalizeSeverity(finding.severity)

  const riskScore = insufficientData
    ? null
    : normalizeRiskScore(finding.risk_score)

  const isRiskAssessed =
    severity !== 'Unknown' &&
    riskScore !== null &&
    (
      !riskAssessmentStatus ||
      riskAssessmentStatus === 'COMPLETE'
    )

  return {
    ...finding,

    id: finding.finding_id || finding.id,

    title: (
      finding.type ||
      finding.title ||
      'Security finding'
    ).replaceAll('_', ' '),

    category:
      finding.classification ||
      finding.category ||
      'Unclassified',

    severity,
    riskScore,
    isRiskAssessed,

    description:
      finding.reason ||
      finding.description ||
      '',

    explanation:
      ai.explanation ||
      finding.explanation ||
      '',

    impact:
      ai.attack_scenario ||
      finding.attack_scenario ||
      '',

    recommendation:
      ai.mitigation ||
      finding.mitigation ||
      finding.remediation ||
      '',

    file: firstEvidence.file || null,
    line: firstEvidence.line ?? null,
    codeSnippet: firstEvidence.snippet || null,

    codeEvidence,
    dynamicEvidence: dynamic.evidence,

    evidence: [
      ...codeEvidence,
      ...dynamic.evidence,
    ],

    attackPath: asArray(finding.attack_path),

    riskAssessment,

    riskIndicators: mapRiskIndicators(finding.risk_indicators),

    riskAssessmentStatus,

    references: [
      ai.owasp_mapping,
      finding.mitre_mapping?.technique_id,
      finding.mitre_mapping?.technique_name,
    ].filter(Boolean),

    validation: dynamic,
  }
}

export function mapReport(report, reportId, findings) {
  const items = asArray(
    findings ?? report.findings
  ).map(mapFinding)

  const summary =
    report.dynamic_assessment_summary || null

  const count = predicate =>
    items.filter(
      item => predicate(item.validation)
    ).length

  const completed = count(
    v => v.executionStatus === 'COMPLETED'
  )

  const failed = count(
    v => v.executionStatus === 'FAILED'
  )

  const skipped = count(
    v => v.executionStatus === 'SKIPPED'
  )

  const inconclusive = count(
    v => v.outcome === 'INCONCLUSIVE'
  )

  const notTested = count(
    v => v.status === 'Not tested'
  )

  const unknown = count(
    v =>
      v.status === 'Unknown' ||
      v.status === 'COMPLETED'
  )

  const exploitConfirmed = count(
    v =>
      v.executionStatus === 'COMPLETED' &&
      v.outcome === 'EXPLOIT_CONFIRMED'
  )

  const exploitFailed = count(
    v =>
      v.executionStatus === 'COMPLETED' &&
      v.outcome === 'EXPLOIT_FAILED'
  )

  const totalFindings =
    report.findings_count ?? items.length

  const findingsComplete =
    totalFindings === items.length

  const assessedFindings = items.filter(
    item => item.isRiskAssessed
  ).length

  let status = 'Not tested'

  if (items.length && skipped === items.length) {
    status = 'NOT_APPLICABLE'
  } else if (
    failed ||
    inconclusive ||
    unknown ||
    (completed && notTested)
  ) {
    status = 'PARTIAL'
  } else if (completed) {
    status = 'COMPLETED'
  }

  if (!findingsComplete) {
    status = 'Unknown'
  }

  const validation = {
    status:
      report.findings_count === 0 &&
        items.length === 0 &&
        findingsComplete
        ? 'NOT_APPLICABLE'
        : summary?.status || status,

    backendStatus: summary?.status ?? null,

    total:
      summary?.total_findings ??
      (findingsComplete ? items.length : null),

    // Preserve backend summary counters.
    // Its buckets are not execution counts.
    completed:
      summary?.completed ??
      count(
        v =>
          v.executionStatus === 'COMPLETED' &&
          v.outcome !== 'INCONCLUSIVE'
      ),

    failed:
      summary?.failed ?? failed,

    skipped:
      summary?.skipped ?? skipped,

    inconclusive:
      summary?.inconclusive ??
      count(
        v =>
          v.executionStatus === 'COMPLETED' &&
          v.outcome === 'INCONCLUSIVE'
      ),

    executionCompleted: completed,
    executionFailed: failed,
    executionSkipped: skipped,

    outcomeInconclusive: inconclusive,

    notTested,
    unknown,
    exploitConfirmed,
    exploitFailed,
    findingsComplete,
  }

  return {
    ...report,

    id: reportId || report.id || report.report_id,

    projectName:
      report.project_name ||
      report.projectName ||
      report.name ||
      'AI Agent Assessment',

    status: report.analysis_complete
      ? 'Analysis complete'
      : (
        report.status ||
        'Limited analysis coverage'
      ),

    totalFindings,

    assessedFindings,

    unassessedFindings:
      items.length - assessedFindings,

    findingsComplete,

    critical: items.filter(
      item =>
        String(item.severity).toLowerCase() === 'critical'
    ).length,

    riskScore:
      normalizeRiskScore(report.risk_score),

    riskLevel:
      report.risk_level ||
      (
        items.some(
          item =>
            item.riskAssessmentStatus === 'INSUFFICIENT_DATA'
        )
          ? 'Insufficient data'
          : 'Not assessed'
      ),

    coverageStatus:
      report.coverage_status || null,

    validation,

    findings: items,
  }
}

export function normalizeArray(response) {
  const data =
    response?.data?.data ??
    response?.data ??
    response

  if (Array.isArray(data)) return data

  if (Array.isArray(data?.findings)) {
    return data.findings
  }

  if (Array.isArray(data?.value)) {
    return data.value
  }

  throw new Error('Unexpected API response format.')
}
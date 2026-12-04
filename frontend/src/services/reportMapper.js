export function mapFinding(finding) {
  const ai = finding.ai_explanation
  const dynamic = finding.dynamic_validation

  const evidence = [
    ...(finding.evidence_mapping?.nodes || []),
    ...(finding.evidence_mapping?.relationships || []),
  ].flatMap(item => item.evidence || [])

  const firstEvidence = evidence[0]

  return {
    ...finding,

    id: finding.finding_id || finding.id,

    title: (finding.type || 'Security finding')
      .replaceAll('_', ' '),

    category: finding.classification || 'Unclassified',

    severity: finding.severity || 'Unknown',

    riskScore: finding.risk_score ?? null,

    description: finding.reason,

    explanation: ai?.explanation,

    impact: ai?.attack_scenario,

    recommendation: ai?.mitigation,

    file: firstEvidence?.file,

    line: firstEvidence?.line,

    codeSnippet: firstEvidence?.snippet,

    evidence,

    attackPath: finding.attack_path || [],

    references: [
      ai?.owasp_mapping,
      finding.mitre_mapping?.technique_id,
    ].filter(Boolean),

    validation: {
      status: dynamic?.execution?.status === 'FAILED'
        ? 'Execution failed'
        : dynamic?.execution?.status === 'COMPLETED'
          ? dynamic.attack?.outcome || 'Unknown outcome'
          : 'Not tested',

      method: dynamic
        ? 'Dynamic security simulation'
        : 'Validation not available',

      evidence: dynamic?.evidence
        ?.map(item => item.description)
        .filter(Boolean)
        .join('\n'),

      timestamp: dynamic?.execution?.completed_at,

      outcome: dynamic?.attack?.outcome,

      executionStatus: dynamic?.execution?.status,

      description: dynamic?.attack?.description,
    },
  }
}

export function mapReport(report, reportId, findings) {
  const items = findings.map(mapFinding)

  const summary = report.dynamic_assessment_summary

  const validation = {
    status: !summary
      ? 'Not tested'
      : summary.total_findings === 0
        ? 'No findings to test'
        : summary.status,

    total: summary?.total_findings ?? null,

    completed: summary?.completed ?? null,

    failed: summary?.failed ?? null,

    inconclusive: summary?.inconclusive ?? null,

    exploitConfirmed: items.filter(item =>
      item.validation.executionStatus === 'COMPLETED' &&
      item.validation.outcome === 'EXPLOIT_CONFIRMED'
    ).length,

    exploitFailed: items.filter(item =>
      item.validation.executionStatus === 'COMPLETED' &&
      item.validation.outcome === 'EXPLOIT_FAILED'
    ).length,
  }

  return {
    ...report,

    id: reportId,

    projectName: 'AI Agent Assessment',

    status: report.analysis_complete
      ? 'Analysis complete'
      : 'Limited analysis coverage',

    totalFindings: report.findings_count ?? items.length,

    critical: items.filter(item =>
      item.severity.toLowerCase() === 'critical'
    ).length,

    riskScore: null,

    riskLevel: 'Not assessed',

    coverageStatus: report.coverage_status,

    validation,

    findings: items,
  }
}

export function normalizeArray(response) {
  const data = response?.data?.data ??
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

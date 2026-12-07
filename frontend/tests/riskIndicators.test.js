import test from 'node:test'
import assert from 'node:assert/strict'
import {
  mapFinding,
  mapRiskIndicators,
} from '../src/services/reportMapper.js'

const raw = {
  graph_facts: {
    nodes: [
      {
        node_id: 'node-1',
        name: 'User Input',
        node_type: 'UNTRUSTED_SOURCE',
        attributes: {},
        evidence: { line: 10 },
      },
    ],
    relationships: [],
  },
  impact_indicators: {
    indicators: [
      {
        category: 'INTEGRITY',
        indicator_type: 'tool_capability',
        value: 'write',
        location: 'node-1',
        provenance: 'STATIC_ANALYSIS',
        evidence: [{ line: 10 }],
      },
    ],
    assessment_status: 'INDICATORS_ONLY',
    risk_values_assigned: false,
  },
  exposure_indicators: {
    indicators: [],
    external_context_required: [
      'public_accessibility',
      'network_restrictions',
      'authentication_effectiveness',
      'authorization_effectiveness',
    ],
    assessment_status: 'INDICATORS_ONLY',
    risk_values_assigned: false,
  },
}

test('preserves graph facts', () => {
  assert.deepEqual(
    mapRiskIndicators(raw).graphFacts,
    raw.graph_facts
  )
})

test('preserves impact indicators and evidence', () => {
  assert.deepEqual(
    mapRiskIndicators(raw).impactIndicators,
    raw.impact_indicators
  )
})

test('preserves exposure indicators', () => {
  assert.deepEqual(
    mapRiskIndicators(raw).exposureIndicators,
    raw.exposure_indicators
  )
})

test('extracts external context requirements', () => {
  assert.deepEqual(
    mapRiskIndicators(raw).externalContextRequired,
    raw.exposure_indicators.external_context_required
  )
})

test('supports missing indicators in legacy reports', () => {
  assert.equal(mapRiskIndicators(undefined), null)
  assert.equal(mapRiskIndicators(null), null)
})

test('rejects invalid top-level indicator values', () => {
  for (const value of [[], false, 0, 'invalid']) {
    assert.equal(mapRiskIndicators(value), null)
  }
})

test('preserves missing sections as null', () => {
  assert.deepEqual(mapRiskIndicators({}), {
    graphFacts: null,
    impactIndicators: null,
    exposureIndicators: null,
    externalContextRequired: null,
  })
})

test('distinguishes empty requirements from missing requirements', () => {
  assert.deepEqual(
    mapRiskIndicators({
      exposure_indicators: {
        external_context_required: [],
      },
    }).externalContextRequired,
    []
  )

  assert.equal(
    mapRiskIndicators({
      exposure_indicators: {},
    }).externalContextRequired,
    null
  )
})

test('filters malformed external requirements', () => {
  assert.deepEqual(
    mapRiskIndicators({
      exposure_indicators: {
        external_context_required: [
          null, 12, {}, '', '  ', 'network_restrictions',
        ],
      },
    }).externalContextRequired,
    ['network_restrictions']
  )
})

test('does not mutate original indicators', () => {
  const input = JSON.parse(JSON.stringify(raw))
  const before = JSON.parse(JSON.stringify(input))

  mapRiskIndicators(input)

  assert.deepEqual(input, before)
})

test('mapFinding exposes risk indicators', () => {
  const finding = mapFinding({
    finding_id: 'TEST-001',
    risk_indicators: raw,
  })

  assert.deepEqual(
    finding.riskIndicators,
    mapRiskIndicators(raw)
  )

  assert.deepEqual(finding.risk_indicators, raw)
})

test('indicators do not create a risk score or severity', () => {
  const finding = mapFinding({
    finding_id: 'TEST-002',
    severity: null,
    risk_score: null,
    risk_assessment_status: 'INSUFFICIENT_DATA',
    risk_indicators: raw,
  })

  assert.equal(finding.severity, 'Unknown')
  assert.equal(finding.riskScore, null)
  assert.equal(finding.isRiskAssessed, false)
})

test('indicators do not alter an existing risk assessment', () => {
  const input = {
    finding_id: 'TEST-003',
    severity: 'HIGH',
    risk_score: 64,
    risk_assessment_status: 'COMPLETE',
  }

  const before = mapFinding(input)
  const after = mapFinding({
    ...input,
    risk_indicators: raw,
  })

  assert.equal(after.severity, before.severity)
  assert.equal(after.riskScore, before.riskScore)
  assert.equal(after.isRiskAssessed, before.isRiskAssessed)
  assert.equal(after.riskAssessmentStatus, before.riskAssessmentStatus)
})

test('mapFinding supports legacy findings', () => {
  const finding = mapFinding({
    finding_id: 'LEGACY-001',
  })

  assert.equal(finding.riskIndicators, null)
})

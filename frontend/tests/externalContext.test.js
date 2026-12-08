import test from 'node:test'
import assert from 'node:assert/strict'

import {
  EXTERNAL_CONTEXT_FIELDS,
  buildExternalContext,
} from '../src/services/externalContext.js'

test('defines exactly nine external context fields', () => {
  const count = Object.values(EXTERNAL_CONTEXT_FIELDS)
    .reduce((total, fields) => total + Object.keys(fields).length, 0)

  assert.equal(count, 9)
})

test('omits external context when no values are supplied', () => {
  assert.equal(buildExternalContext(), undefined)
  assert.equal(buildExternalContext({}), undefined)
  assert.equal(buildExternalContext(null), undefined)
})

test('omits empty fields and sections', () => {
  assert.equal(buildExternalContext({
    impact: {
      confidentiality_impact: '',
      integrity_impact: null,
    },
    exposure: {},
  }), undefined)
})

test('preserves a single valid impact field', () => {
  assert.deepEqual(buildExternalContext({
    impact: { confidentiality_impact: 'HIGH' },
  }), {
    impact: { confidentiality_impact: 'HIGH' },
  })
})

test('preserves valid exploitability context', () => {
  assert.deepEqual(buildExternalContext({
    exploitability: {
      validation_evidence: 'STRONG_EXECUTION_EVIDENCE',
    },
  }), {
    exploitability: {
      validation_evidence: 'STRONG_EXECUTION_EVIDENCE',
    },
  })
})

test('preserves valid exposure context', () => {
  assert.deepEqual(buildExternalContext({
    exposure: { public_accessibility: 'INTERNAL_ONLY' },
  }), {
    exposure: { public_accessibility: 'INTERNAL_ONLY' },
  })
})

test('supports all nine fields together', () => {
  const values = {
    impact: {
      confidentiality_impact: 'HIGH',
      integrity_impact: 'MODERATE',
      availability_impact: 'LOW',
    },
    exploitability: {
      validation_evidence: 'CONFIRMED_ARCHITECTURAL_PATH',
    },
    exposure: {
      public_accessibility: 'INTERNAL_ONLY',
      entry_point_type: 'INTERNAL_INTERFACE',
      network_restrictions: 'RESTRICTED',
      trust_boundaries: 'SINGLE_TRUST_DOMAIN',
      access_controls: 'STRONG_LEAST_PRIVILEGE',
    },
  }

  assert.deepEqual(buildExternalContext(values), values)
})

test('removes empty fields while preserving selected fields', () => {
  assert.deepEqual(buildExternalContext({
    impact: {
      confidentiality_impact: '',
      integrity_impact: 'HIGH',
    },
    exposure: {
      public_accessibility: '',
    },
  }), {
    impact: { integrity_impact: 'HIGH' },
  })
})

test('rejects invalid impact values', () => {
  assert.throws(() => buildExternalContext({
    impact: { confidentiality_impact: 'CRITICAL' },
  }), /Invalid external context value/)
})

test('rejects invalid exploitability values', () => {
  assert.throws(() => buildExternalContext({
    exploitability: { validation_evidence: 'CONFIRMED' },
  }), /Invalid external context value/)
})

test('rejects invalid exposure values', () => {
  assert.throws(() => buildExternalContext({
    exposure: { public_accessibility: 'UNKNOWN' },
  }), /Invalid external context value/)
})

test('rejects numeric values', () => {
  assert.throws(() => buildExternalContext({
    impact: { integrity_impact: 5 },
  }), /Invalid external context value/)
})

test('does not forward unknown fields or confirmation metadata', () => {
  assert.deepEqual(buildExternalContext({
    impact: {
      integrity_impact: 'HIGH',
      status: 'CONFIRMED',
      evidence: ['unverified'],
    },
    unknown_section: { value: 'HIGH' },
  }), {
    impact: { integrity_impact: 'HIGH' },
  })
})

test('does not mutate the original form values', () => {
  const values = Object.freeze({
    impact: Object.freeze({
      integrity_impact: 'HIGH',
      availability_impact: '',
    }),
  })

  buildExternalContext(values)

  assert.equal(values.impact.availability_impact, '')
})

test('accepts every defined option for every field', () => {
  for (const [section, fields] of Object.entries(EXTERNAL_CONTEXT_FIELDS)) {
    for (const [field, options] of Object.entries(fields)) {
      for (const value of options) {
        const input = { [section]: { [field]: value } }
        assert.deepEqual(buildExternalContext(input), input)
      }
    }
  }
})

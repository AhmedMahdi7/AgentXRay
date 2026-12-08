export const EXTERNAL_CONTEXT_FIELDS = {
  impact: {
    confidentiality_impact: ['LOW', 'MODERATE', 'HIGH'],
    integrity_impact: ['LOW', 'MODERATE', 'HIGH'],
    availability_impact: ['LOW', 'MODERATE', 'HIGH'],
  },
  exploitability: {
    validation_evidence: [
      'NO_VERIFIABLE_PATH',
      'LIMITED_INDICATORS',
      'CONFIRMED_ARCHITECTURAL_PATH',
      'STRONG_EXECUTION_EVIDENCE',
    ],
  },
  exposure: {
    public_accessibility: [
      'ISOLATED',
      'INTERNAL_ONLY',
      'AUTHENTICATED_EXTERNAL',
      'EXTERNALLY_ACCESSIBLE',
      'PUBLIC_UNRESTRICTED',
    ],
    entry_point_type: [
      'NO_EXTERNAL_ENTRY',
      'INTERNAL_INTERFACE',
      'AUTHENTICATED_USER_INTERFACE',
      'EXTERNAL_API_OR_WEBHOOK',
      'MULTIPLE_UNTRUSTED_ENTRY_POINTS',
    ],
    network_restrictions: [
      'STRONG_ISOLATION',
      'RESTRICTED',
      'PARTIAL_RESTRICTIONS',
      'WEAK_RESTRICTIONS',
      'NO_EFFECTIVE_RESTRICTIONS',
    ],
    trust_boundaries: [
      'SINGLE_TRUST_DOMAIN',
      'CONTROLLED_INTERNAL_BOUNDARIES',
      'MULTIPLE_DEFINED_BOUNDARIES',
      'EXTERNAL_UNTRUSTED_INTEGRATION',
      'MULTIPLE_UNCONTROLLED_BOUNDARIES',
    ],
    access_controls: [
      'STRONG_LEAST_PRIVILEGE',
      'EFFECTIVE_AUTHENTICATION_AND_AUTHORIZATION',
      'PARTIAL_ACCESS_CONTROLS',
      'WEAK_ACCESS_CONTROLS',
      'NO_EFFECTIVE_ACCESS_CONTROLS',
    ],
  },
}

export function buildExternalContext(values = {}) {
  const context = {}

  for (const [section, fields] of Object.entries(EXTERNAL_CONTEXT_FIELDS)) {
    const selected = {}

    for (const [field, allowed] of Object.entries(fields)) {
      const value = values?.[section]?.[field]

      if (value === undefined || value === null || value === '') {
        continue
      }

      if (!allowed.includes(value)) {
        throw new Error(`Invalid external context value: ${section}.${field}`)
      }

      selected[field] = value
    }

    if (Object.keys(selected).length > 0) {
      context[section] = selected
    }
  }

  return Object.keys(context).length > 0 ? context : undefined
}

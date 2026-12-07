// --------------------------------------------------
// Shared severity definitions
// --------------------------------------------------

export const SEVERITY_LEVELS = Object.freeze([
  'Critical',
  'High',
  'Medium',
  'Low',
  'Unknown',
])

const SEVERITY_CONFIG = Object.freeze({
  Critical: Object.freeze({
    color: '#fb7185',
    badge:
      'border-rose-400/20 bg-rose-400/10 text-rose-300',
    border: 'border-rose-400/40',
    bg: 'bg-rose-400/10',
    text: 'text-rose-300',
  }),

  High: Object.freeze({
    color: '#fb923c',
    badge:
      'border-orange-400/20 bg-orange-400/10 text-orange-300',
    border: 'border-orange-400/40',
    bg: 'bg-orange-400/10',
    text: 'text-orange-300',
  }),

  Medium: Object.freeze({
    color: '#facc15',
    badge:
      'border-yellow-300/20 bg-yellow-300/10 text-yellow-200',
    border: 'border-yellow-300/40',
    bg: 'bg-yellow-300/10',
    text: 'text-yellow-200',
  }),

  Low: Object.freeze({
    color: '#36d6b5',
    badge:
      'border-accent/20 bg-accent/10 text-accent',
    border: 'border-accent/40',
    bg: 'bg-accent/10',
    text: 'text-accent',
  }),

  Unknown: Object.freeze({
    color: '#94a3b8',
    badge:
      'border-slate-400/20 bg-slate-400/10 text-slate-400',
    border: 'border-slate-400/30',
    bg: 'bg-slate-400/5',
    text: 'text-slate-400',
  }),
})

// --------------------------------------------------
// Normalize severity
// --------------------------------------------------

export function normalizeSeverity(severity) {
  if (typeof severity !== 'string') {
    return 'Unknown'
  }

  const normalized = severity.trim().toUpperCase()

  switch (normalized) {
    case 'CRITICAL':
      return 'Critical'

    case 'HIGH':
      return 'High'

    case 'MEDIUM':
      return 'Medium'

    case 'LOW':
      return 'Low'

    case 'UNKNOWN':
      return 'Unknown'

    default:
      return 'Unknown'
  }
}

// --------------------------------------------------
// Internal configuration lookup
// --------------------------------------------------

function getSeverityConfig(severity) {
  return SEVERITY_CONFIG[normalizeSeverity(severity)]
}

// --------------------------------------------------
// Severity badge styles
// --------------------------------------------------

export function severityClass(severity) {
  return getSeverityConfig(severity).badge
}

// --------------------------------------------------
// Severity chart and minimap colors
// --------------------------------------------------

export function severityColor(severity) {
  return getSeverityConfig(severity).color
}

// --------------------------------------------------
// Attack path node styles
// --------------------------------------------------

export function severityNodeStyles(severity) {
  const config = getSeverityConfig(severity)

  return {
    border: config.border,
    bg: config.bg,
    text: config.text,
  }
}
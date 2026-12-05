export function severityClass(severity) {
  const normalized = String(severity ?? '').trim().toUpperCase()

  return ({
    CRITICAL: 'border-rose-400/20 bg-rose-400/10 text-rose-300',
    HIGH: 'border-orange-400/20 bg-orange-400/10 text-orange-300',
    MEDIUM: 'border-yellow-300/20 bg-yellow-300/10 text-yellow-200',
    LOW: 'border-accent/20 bg-accent/10 text-accent'
  })[normalized] || 'border-line bg-white/5 text-slate-300'
}

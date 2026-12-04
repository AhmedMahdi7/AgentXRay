export function severityClass(severity) {
  return ({ Critical: 'border-rose-400/20 bg-rose-400/10 text-rose-300', High: 'border-orange-400/20 bg-orange-400/10 text-orange-300', Medium: 'border-yellow-300/20 bg-yellow-300/10 text-yellow-200', Low: 'border-accent/20 bg-accent/10 text-accent' })[severity] || 'border-line bg-white/5 text-slate-300'
}

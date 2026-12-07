import {
  normalizeSeverity,
  severityClass,
} from '../../lib/utils.js'

export default function SeverityBadge({ severity }) {
  const normalized = normalizeSeverity(severity)

  return (
    <span
      className={`inline-flex rounded-md border px-2 py-1 text-[11px] font-semibold ${severityClass(normalized)}`}
      title={
        normalized === 'Unknown'
          ? 'Risk severity is unavailable or undetermined. This does not mean low risk.'
          : `${normalized} severity`
      }
    >
      {normalized}
    </span>
  )
}
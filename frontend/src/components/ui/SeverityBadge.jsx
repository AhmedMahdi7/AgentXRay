import { severityClass } from '../../lib/utils.js'
export default function SeverityBadge({ severity }) {
  return <span className={`inline-flex rounded-md border px-2 py-1 text-[11px] font-semibold ${severityClass(severity)}`}>{severity}</span>
}

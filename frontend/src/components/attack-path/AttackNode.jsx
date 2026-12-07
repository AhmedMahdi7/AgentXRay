import {
    AlertTriangle,
    Bot,
    Database,
    Fingerprint,
    Globe,
    ShieldAlert,
    Terminal,
    UserCheck,
    UserRound,
    Workflow,
} from 'lucide-react'

import { Handle, Position } from '@xyflow/react'

import {
    normalizeSeverity,
    severityColor,
    severityNodeStyles,
} from '../../lib/utils.js'

// --------------------------------------------------
// Node icons
// --------------------------------------------------

const iconMap = {
    user: UserRound,
    globe: Globe,
    bot: Bot,
    alert: AlertTriangle,
    workflow: Workflow,
    terminal: Terminal,
    database: Database,
    'shield-alert': ShieldAlert,
    'user-check': UserCheck,
    fingerprint: Fingerprint,
}

// --------------------------------------------------
// Attack path node
// --------------------------------------------------

export default function AttackNode({ data, selected }) {
    const Icon = iconMap[data.icon] || Workflow

    const severity = normalizeSeverity(data.severity)
    const styles = severityNodeStyles(severity)
    const color = severityColor(severity)

    const findingSeverity = normalizeSeverity(
        data.findingSeverity
    )

    const findingStyles = severityNodeStyles(
        findingSeverity
    )

    const findingColor = severityColor(
        findingSeverity
    )

    const label = data.label || 'Unknown component'

    const category =
        data.category || 'Unknown component'

    const nameUnavailable =
        data.nameAvailable === false

    return (
        <div
            className={`w-[220px] rounded-xl border bg-[#111b2b] p-3 shadow-xl transition-all ${selected
                    ? 'border-accent ring-2 ring-accent/30'
                    : styles.border
                }`}
        >
            {/* Incoming connection */}

            <Handle
                type="target"
                position={Position.Left}
                className="!h-2.5 !w-2.5 !border-2 !border-[#111b2b] !bg-slate-400"
            />

            {/* Node identity */}

            <div className="flex items-start gap-2.5">
                <div
                    className="shrink-0 rounded-lg bg-accent/10 p-2 text-accent"
                >
                    <Icon size={19} aria-hidden="true" />
                </div>

                <div className="min-w-0 flex-1">
                    <p className="break-words text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        {category}
                    </p>

                    <p
                        title={label}
                        className="mt-1 break-words text-sm font-semibold leading-tight text-slate-100"
                    >
                        {label}
                    </p>

                    {nameUnavailable && (
                        <p className="mt-1 text-[10px] text-amber-300">
                            Original name unavailable
                        </p>
                    )}
                </div>
            </div>

            {/* Independent node severity */}

            <div className="mt-3 flex items-center justify-between gap-2 border-t border-white/10 pt-2.5">
                <span className="text-[10px] text-slate-500">
                    Component severity
                </span>

                <span
                    className={`flex shrink-0 items-center gap-1.5 text-[10px] font-semibold ${styles.text}`}
                    title={
                        severity === 'Unknown'
                            ? 'No independent severity assessment is available for this component. Unknown does not mean low risk.'
                            : `${severity} component severity`
                    }
                >
                    <span
                        aria-hidden="true"
                        className="h-1.5 w-1.5 shrink-0 rounded-full"
                        style={{
                            backgroundColor: color,
                        }}
                    />

                    {severity}
                </span>
            </div>

            {/* Associated finding */}

            {data.findingId && (
                <div className="mt-2 space-y-1.5">
                    <p className="break-words text-[10px] text-slate-500">
                        Finding:{' '}

                        <span className="font-mono text-slate-300">
                            {data.findingId}
                        </span>
                    </p>

                    {data.findingSeverity !== undefined && (
                        <div className="flex items-center justify-between gap-2">
                            <span className="text-[10px] text-slate-500">
                                Finding severity
                            </span>

                            <span
                                className={`flex shrink-0 items-center gap-1.5 text-[10px] font-semibold ${findingStyles.text}`}
                                title="Severity of the associated finding, not the individual component."
                            >
                                <span
                                    aria-hidden="true"
                                    className="h-1.5 w-1.5 shrink-0 rounded-full"
                                    style={{
                                        backgroundColor: findingColor,
                                    }}
                                />

                                {findingSeverity}
                            </span>
                        </div>
                    )}
                </div>
            )}

            {/* Mapped evidence count */}

            {Number.isSafeInteger(data.evidenceCount) &&
                data.evidenceCount >= 0 && (
                    <div className="mt-2 border-t border-white/10 pt-2">
                        <p className="text-[10px] text-slate-500">
                            Mapped evidence:{' '}

                            <span className="font-medium text-slate-300">
                                {data.evidenceCount}
                            </span>
                        </p>
                    </div>
                )}

            {/* Outgoing connection */}

            <Handle
                type="source"
                position={Position.Right}
                className="!h-2.5 !w-2.5 !border-2 !border-[#111b2b] !bg-slate-400"
            />
        </div>
    )
}
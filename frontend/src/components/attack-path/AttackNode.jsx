import {
    AlertTriangle,
    Bot,
    Database,
    Globe,
    Terminal,
    UserRound,
    Workflow,
} from 'lucide-react'
import { Handle, Position } from '@xyflow/react'

const iconMap = {
    user: UserRound,
    globe: Globe,
    bot: Bot,
    alert: AlertTriangle,
    workflow: Workflow,
    terminal: Terminal,
    database: Database,
}

const severityStyles = {
    Critical: {
        border: 'border-red-500/70',
        icon: 'bg-red-500/15 text-red-400',
        text: 'text-red-400',
        dot: 'bg-red-400',
    },
    High: {
        border: 'border-orange-500/70',
        icon: 'bg-orange-500/15 text-orange-400',
        text: 'text-orange-400',
        dot: 'bg-orange-400',
    },
    Medium: {
        border: 'border-amber-400/70',
        icon: 'bg-amber-400/15 text-amber-300',
        text: 'text-amber-300',
        dot: 'bg-amber-300',
    },
    Low: {
        border: 'border-slate-500/60',
        icon: 'bg-slate-500/15 text-slate-300',
        text: 'text-slate-300',
        dot: 'bg-slate-400',
    },
}

export default function AttackNode({ data, selected }) {
    const Icon = iconMap[data.icon] || Workflow
    const styles = severityStyles[data.severity] || severityStyles.Low

    return (
        <div
            className={`w-[190px] rounded-xl border bg-[#111b2b] p-3 shadow-xl transition-all ${selected
                ? 'border-accent ring-2 ring-accent/30'
                : styles.border
                }`}
        >
            <Handle
                type="target"
                position={Position.Left}
                className="!h-2.5 !w-2.5 !border-2 !border-[#111b2b] !bg-slate-400"
            />

            <div className="flex items-start gap-2.5">
                <div className={`rounded-lg p-2 ${styles.icon}`}>
                    <Icon size={17} />
                </div>

                <div className="min-w-0 flex-1">
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        {data.category}
                    </p>
                    <p className="mt-1 text-sm font-semibold leading-tight text-slate-100">
                        {data.label}
                    </p>
                </div>
            </div>

            <div className="mt-3 flex items-center justify-between border-t border-white/10 pt-2.5">
                <span className="text-[10px] text-slate-500">Risk level</span>
                <span className={`flex items-center gap-1.5 text-[10px] font-semibold ${styles.text}`}>
                    <span className={`h-1.5 w-1.5 rounded-full ${styles.dot}`} />
                    {data.severity}
                </span>
            </div>

            {data.findingId && (
                <p className="mt-2 text-[10px] text-slate-500">
                    Finding: <span className="font-mono text-slate-300">{data.findingId}</span>
                </p>
            )}

            <Handle
                type="source"
                position={Position.Right}
                className="!h-2.5 !w-2.5 !border-2 !border-[#111b2b] !bg-slate-400"
            />
        </div>
    )
}
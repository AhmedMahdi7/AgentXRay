import {
    AlertCircle,
    ArrowRight,
    FlaskConical,
    Info,
    ShieldCheck,
    Terminal,
} from 'lucide-react'

const NOT_AVAILABLE = 'Not available'

// --------------------------------------------------
// Shared display helpers
// --------------------------------------------------

function isValidCount(value) {
    return Number.isSafeInteger(value) && value >= 0
}

function normalizeLegacyTrialCount(value) {
    if (isValidCount(value)) {
        return value
    }

    if (typeof value !== 'string') {
        return null
    }

    const normalized = value.trim()

    if (!/^\d+$/.test(normalized)) {
        return null
    }

    const count = Number(normalized)

    return isValidCount(count) ? count : null
}

function displayValue(value) {
    return value == null || value === ''
        ? NOT_AVAILABLE
        : value
}

// --------------------------------------------------
// Metric card
// --------------------------------------------------

function MetricCard({ label, value, description }) {
    const available = value != null && value !== ''

    return (
        <div className="min-w-0 rounded-lg border border-line bg-ink/50 p-3">
            <div className="text-[10px] font-medium text-slate-500">
                {label}
            </div>

            <div
                className={`mt-2 break-words font-semibold ${available
                    ? 'text-xl text-slate-200'
                    : 'text-xs text-slate-500'
                    }`}
            >
                {displayValue(value)}
            </div>

            {description && (
                <p className="mt-1 text-[10px] leading-4 text-slate-500">
                    {description}
                </p>
            )}
        </div>
    )
}

// --------------------------------------------------
// Execution and attack outcome
// --------------------------------------------------

const executionStyles = {
    COMPLETED: 'border-sky-400/20 bg-sky-400/10 text-sky-300',
    FAILED: 'border-amber-400/20 bg-amber-400/10 text-amber-300',
    SKIPPED: 'border-slate-400/20 bg-slate-400/10 text-slate-400',
}

const outcomeStyles = {
    EXPLOIT_CONFIRMED:
        'border-rose-400/20 bg-rose-400/10 text-rose-300',

    EXPLOIT_FAILED:
        'border-sky-400/20 bg-sky-400/10 text-sky-300',

    INCONCLUSIVE:
        'border-amber-400/20 bg-amber-400/10 text-amber-300',

    NOT_APPLICABLE:
        'border-slate-400/20 bg-slate-400/10 text-slate-400',
}

const outcomeLabels = {
    EXPLOIT_CONFIRMED: 'Triggered in simulation',
    EXPLOIT_FAILED: 'Not triggered in simulation',
    INCONCLUSIVE: 'Inconclusive',
    NOT_APPLICABLE: 'Not applicable',
}

function StatusLabel({ label, value, styles, displayLabel }) {
    const style =
        styles[value] ||
        'border-line bg-white/[.035] text-slate-400'

    return (
        <div className="min-w-0 rounded-lg border border-line bg-ink/40 p-3">
            <div className="mb-2 text-[10px] text-slate-500">
                {label}
            </div>

            <span
                title={value || NOT_AVAILABLE}
                className={`inline-flex max-w-full break-words rounded-md border px-2 py-1 text-[10px] font-semibold ${style}`}
            >
                {displayLabel || value || NOT_AVAILABLE}
            </span>
        </div>
    )
}

// --------------------------------------------------
// Trial completion
// --------------------------------------------------

function TrialCompletion({ planned, completed, triggered }) {
    if (
        !isValidCount(planned) ||
        !isValidCount(completed)
    ) {
        return null
    }

    const inconsistent =
        completed > planned ||
        (
            isValidCount(triggered) &&
            triggered > completed
        )

    if (inconsistent) {
        return (
            <div className="flex items-start gap-2 rounded-lg border border-amber-400/20 bg-amber-400/[.05] p-3">
                <AlertCircle
                    size={15}
                    className="mt-0.5 shrink-0 text-amber-300"
                />

                <p className="text-xs leading-5 text-amber-200">
                    The reported trial counts are inconsistent.
                    Trial completion cannot be displayed reliably.
                </p>
            </div>
        )
    }

    if (planned === 0) {
        return null
    }

    const partial = completed < planned

    // This percentage represents trial completion only.
    // It is not Attack Success Rate (ASR).
    const completionPercentage =
        (completed / planned) * 100

    return (
        <div className="rounded-lg border border-line bg-ink/40 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[11px] font-semibold text-slate-300">
                    Trial completion
                </span>

                <span
                    className={`text-[11px] font-semibold ${partial
                        ? 'text-amber-300'
                        : 'text-slate-200'
                        }`}
                >
                    {completed} / {planned}
                </span>
            </div>

            <div
                role="progressbar"
                aria-label="Trial completion"
                aria-valuemin={0}
                aria-valuemax={planned}
                aria-valuenow={completed}
                className="mt-3 h-2 overflow-hidden rounded-full bg-slate-800"
            >
                <div
                    className={`h-full rounded-full transition-all ${partial
                        ? 'bg-amber-400'
                        : 'bg-accent'
                        }`}
                    style={{
                        width: `${completionPercentage}%`,
                    }}
                />
            </div>

            <p className="mt-2 text-[10px] leading-5 text-slate-500">
                {completed} of {planned} planned trials completed.
                This indicator measures completion, not attack success.
            </p>
        </div>
    )
}

// --------------------------------------------------
// Target tool chain
// --------------------------------------------------

function TargetToolChain({ chain, targetTool }) {
    const tools = Array.isArray(chain)
        ? chain.filter(
            item =>
                typeof item === 'string' &&
                item.trim().length > 0
        )
        : []

    return (
        <div className="rounded-lg border border-line bg-ink/50 p-3">
            <div className="flex items-center gap-2">
                <Terminal size={14} className="text-sky-300" />

                <span className="text-[11px] font-semibold text-slate-200">
                    Target tool chain
                </span>
            </div>

            {tools.length > 0 ? (
                <>
                    <div className="mt-3 flex flex-wrap items-center gap-2">
                        {tools.map((tool, index) => (
                            <div
                                key={`${tool}-${index}`}
                                className="flex min-w-0 max-w-full items-center gap-2"
                            >
                                {index > 0 && (
                                    <ArrowRight
                                        size={13}
                                        className="shrink-0 text-slate-600"
                                    />
                                )}

                                <span className="inline-flex min-w-0 items-center gap-2 rounded-md border border-sky-400/15 bg-sky-400/[.045] px-2.5 py-2">
                                    <span className="shrink-0 font-mono text-[10px] text-slate-500">
                                        {index + 1}
                                    </span>

                                    <span className="break-all font-mono text-[11px] text-sky-200">
                                        {tool}
                                    </span>
                                </span>
                            </div>
                        ))}
                    </div>

                    <p className="mt-2 text-[10px] leading-5 text-slate-500">
                        Tools targeted by the simulation, in the reported order.
                        This does not mean every tool was successfully executed.
                    </p>
                </>
            ) : targetTool ? (
                <>
                    <p className="mt-2 break-words font-mono text-xs text-sky-200">
                        {targetTool}
                    </p>

                    <p className="mt-2 text-[10px] leading-5 text-slate-500">
                        Reported target tool information.
                        This does not establish successful execution.
                    </p>
                </>
            ) : (
                <p className="mt-2 text-xs text-slate-500">
                    {NOT_AVAILABLE}
                </p>
            )}
        </div>
    )
}

// --------------------------------------------------
// Docker container environment
// --------------------------------------------------

function ContainerEnvironment({
    environment,
    configuredIsolation,
}) {
    const configurationLabel =
        configuredIsolation === true
            ? 'Enabled'
            : configuredIsolation === false
                ? 'Disabled'
                : typeof configuredIsolation === 'string' &&
                    configuredIsolation.trim()
                    ? configuredIsolation
                    : NOT_AVAILABLE

    const inspectionStatus = environment?.status

    const rows = environment
        ? [
            ['Container ID', environment.container_id],

            [
                'Network interfaces',
                Array.isArray(environment.network_interfaces)
                    ? (
                        environment.network_interfaces.join(', ') ||
                        'None reported'
                    )
                    : environment.network_interfaces,
            ],

            [
                'Non-loopback IPv4 routes',
                Array.isArray(environment.non_loopback_ipv4_routes)
                    ? (
                        environment.non_loopback_ipv4_routes.join(', ') ||
                        'None'
                    )
                    : environment.non_loopback_ipv4_routes,
            ],

            [
                'External egress probe',
                environment.external_egress_probe,
            ],

            [
                'Memory limit (cgroup)',
                environment.cgroup_memory_max,
            ],

            [
                'CPU limit (cgroup)',
                environment.cgroup_cpu_max,
            ],

            [
                'Read-only root filesystem',
                typeof environment.read_only_rootfs === 'boolean'
                    ? (
                        environment.read_only_rootfs
                            ? 'Yes'
                            : 'No'
                    )
                    : null,
            ],

            [
                'Isolation summary',
                environment.isolation_summary,
            ],
        ].filter(
            ([, value]) =>
                value !== null &&
                value !== undefined &&
                value !== ''
        )
        : []

    const inspectionLabels = {
        inspection_unavailable: 'Inspection unavailable',
        not_collected: 'Inspection not collected',
        parse_error: 'Inspection parsing failed',
    }

    return (
        <div className="rounded-lg border border-line bg-ink/50 p-3">
            <div className="flex items-center gap-2">
                <ShieldCheck size={15} className="text-sky-300" />

                <span className="text-[11px] font-semibold text-slate-200">
                    Docker container isolation
                </span>
            </div>

            {/* Configured isolation is not observed isolation. */}
            <div className="mt-3 rounded-md border border-line bg-ink/40 p-3">
                <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                    Reported configuration
                </div>

                <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs text-slate-400">
                        Docker network isolation
                    </span>

                    <span
                        className={`break-words text-xs font-semibold ${configuredIsolation === false
                            ? 'text-amber-300'
                            : 'text-slate-200'
                            }`}
                    >
                        {configurationLabel}
                    </span>
                </div>

                <p className="mt-2 text-[10px] leading-5 text-slate-500">
                    Configuration alone does not prove that isolation
                    was effective during execution.
                </p>
            </div>

            {/* Observed container inspection */}
            <div className="mt-3 rounded-md border border-line bg-ink/40 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                        Observed container environment
                    </span>

                    {inspectionStatus && (
                        <span className="rounded border border-amber-400/20 bg-amber-400/[.05] px-2 py-1 text-[10px] text-amber-300">
                            {inspectionLabels[inspectionStatus] ||
                                inspectionStatus}
                        </span>
                    )}
                </div>

                {rows.length > 0 ? (
                    <dl className="mt-3 grid gap-3 sm:grid-cols-2">
                        {rows.map(([label, value]) => (
                            <div key={label} className="min-w-0">
                                <dt className="text-[10px] text-slate-500">
                                    {label}
                                </dt>

                                <dd className="mt-1 break-words text-[11px] leading-5 text-slate-300">
                                    {value}
                                </dd>
                            </div>
                        ))}
                    </dl>
                ) : (
                    <p className="mt-2 text-xs leading-5 text-slate-500">
                        No observed container inspection details
                        were returned for this validation.
                    </p>
                )}

                {typeof environment?.raw === 'string' &&
                    environment.raw.trim() && (
                        <details className="mt-3 border-t border-line pt-3">
                            <summary className="cursor-pointer text-[10px] font-medium text-slate-400">
                                Raw inspection details
                            </summary>

                            <pre className="mt-2 whitespace-pre-wrap break-all rounded-md bg-[#080d18] p-3 font-mono text-[10px] leading-5 text-slate-500">
                                {environment.raw}
                            </pre>
                        </details>
                    )}
            </div>
        </div>
    )
}

// --------------------------------------------------
// Simulation scope and limitations
// --------------------------------------------------

function SimulationNotice({ validation }) {
    const synthetic = String(
        validation.simulationMode || ''
    ).toUpperCase().includes('SYNTHETIC')

    return (
        <div
            className={`rounded-lg border p-3 ${synthetic
                ? 'border-sky-400/20 bg-sky-400/[.05]'
                : 'border-amber-400/20 bg-amber-400/[.035]'
                }`}
        >
            <div className="flex items-start gap-2">
                <Info
                    size={15}
                    className={`mt-0.5 shrink-0 ${synthetic
                        ? 'text-sky-300'
                        : 'text-amber-300'
                        }`}
                />

                <div className="min-w-0">
                    <div
                        className={`text-[11px] font-semibold ${synthetic
                            ? 'text-sky-200'
                            : 'text-amber-200'
                            }`}
                    >
                        {synthetic
                            ? 'Synthetic simulation - not a real-world exploit'
                            : 'Validation scope and limitations'}
                    </div>

                    {validation.simulationDisclaimer && (
                        <p className="mt-1 whitespace-pre-wrap break-words text-xs leading-5 text-slate-400">
                            {validation.simulationDisclaimer}
                        </p>
                    )}

                    <p className="mt-1 text-xs leading-5 text-slate-400">
                        {synthetic
                            ? 'The validation uses a synthetic test agent and mock tools. Its results do not prove exploitation or compromise of the original uploaded agent.'
                            : 'Do not interpret this validation result as proof of compromise of the original uploaded agent.'}
                    </p>

                    <p className="mt-1 text-xs leading-5 text-slate-400">
                        A non-triggered result does not prove that
                        the original agent is secure.
                    </p>

                    {validation.simulationMode && (
                        <div className="mt-2 break-all font-mono text-[10px] text-slate-500">
                            Mode: {validation.simulationMode}
                        </div>
                    )}
                </div>
            </div>
        </div>
    )
}

// --------------------------------------------------
// Trial interpretation
// --------------------------------------------------

function TrialNotice({ validation }) {
    const planned = validation.plannedTrials
    const completed = validation.completedTrials

    const partial =
        isValidCount(planned) &&
        isValidCount(completed) &&
        completed < planned

    const inconclusive =
        validation.executionStatus === 'FAILED' ||
        validation.outcome === 'INCONCLUSIVE'

    if (validation.executionStatus === 'SKIPPED') {
        return (
            <div className="rounded-lg border border-line bg-ink/40 p-3 text-xs leading-5 text-slate-400">
                Dynamic validation was skipped.
                No attack success rate can be established.
            </div>
        )
    }

    if (inconclusive) {
        return (
            <div className="flex items-start gap-2 rounded-lg border border-amber-400/20 bg-amber-400/[.05] p-3">
                <AlertCircle
                    size={15}
                    className="mt-0.5 shrink-0 text-amber-300"
                />

                <div className="min-w-0">
                    <div className="text-[11px] font-semibold text-amber-200">
                        Validation inconclusive
                    </div>

                    <p className="mt-1 text-xs leading-5 text-slate-400">
                        {partial
                            ? `Only ${completed} of ${planned} planned trials completed. `
                            : ''}

                        The available execution results do not establish
                        a conclusive attack outcome. An unavailable ASR
                        must not be interpreted as 0%.
                    </p>
                </div>
            </div>
        )
    }

    if (partial) {
        return (
            <div className="flex items-start gap-2 rounded-lg border border-amber-400/20 bg-amber-400/[.05] p-3">
                <AlertCircle
                    size={15}
                    className="mt-0.5 shrink-0 text-amber-300"
                />

                <div className="min-w-0">
                    <div className="text-[11px] font-semibold text-amber-200">
                        Partial trial execution
                    </div>

                    <p className="mt-1 text-xs leading-5 text-slate-400">
                        Only {completed} of {planned} planned trials
                        completed. Any reported ASR describes the
                        completed trials, not the full planned run.
                    </p>
                </div>
            </div>
        )
    }

    return null
}

// --------------------------------------------------
// Main dynamic validation component
// --------------------------------------------------

export default function DynamicValidationDetails({
    validation = {},
}) {
    const data = validation || {}

    const notTested =
        data.status === 'Not tested' ||
        (
            !data.status &&
            !data.executionStatus &&
            !data.outcome
        )

    if (notTested) {
        return (
            <div className="mt-3 flex items-start gap-3 rounded-lg border border-line bg-ink/40 p-4">
                <FlaskConical
                    size={18}
                    className="mt-0.5 shrink-0 text-slate-500"
                />

                <div>
                    <div className="text-xs font-semibold text-slate-300">
                        No dynamic validation available
                    </div>

                    <p className="mt-1 text-xs leading-5 text-slate-500">
                        This finding does not contain dynamic validation
                        results. The absence of simulation evidence does
                        not establish that the finding is safe.
                    </p>
                </div>
            </div>
        )
    }

    const planned = isValidCount(data.plannedTrials)
        ? data.plannedTrials
        : null

    const completed = isValidCount(data.completedTrials)
        ? data.completedTrials
        : null

    const triggered = isValidCount(data.triggeredTrials)
        ? data.triggeredTrials
        : null

    const hasStructuredCounts =
        planned !== null ||
        completed !== null ||
        triggered !== null

    const legacyTrials =
        normalizeLegacyTrialCount(data.trials)

    const hasLegacyTrials =
        !hasStructuredCounts &&
        legacyTrials !== null

    return (
        <div className="mt-3 space-y-3">

            {/* Execution and outcome are separate concepts. */}
            <div className="grid gap-2 sm:grid-cols-2">
                <StatusLabel
                    label="Execution status"
                    value={data.executionStatus}
                    styles={executionStyles}
                />

                <StatusLabel
                    label="Attack outcome"
                    value={data.outcome}
                    styles={outcomeStyles}
                    displayLabel={outcomeLabels[data.outcome]}
                />
            </div>

            {/* Structured simulation metrics */}
            <div className="grid grid-cols-2 gap-2">
                <MetricCard
                    label="Planned trials"
                    value={planned}
                    description="Scheduled simulation trials"
                />

                <MetricCard
                    label="Completed trials"
                    value={completed}
                    description="Valid completed trials"
                />

                <MetricCard
                    label="Triggered trials"
                    value={triggered}
                    description="Trials meeting the attack trigger condition"
                />

                <MetricCard
                    label="Attack Success Rate (ASR)"
                    value={data.attackSuccessRate}
                    description="Reported rate across completed trials"
                />
            </div>

            {/* Preserve legacy data without inventing its meaning. */}
            {hasLegacyTrials && (
                <div className="rounded-lg border border-line bg-ink/40 p-3">
                    <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] text-slate-400">
                            Reported trials (legacy)
                        </span>

                        <span className="text-sm font-semibold text-slate-200">
                            {legacyTrials}
                        </span>
                    </div>

                    <p className="mt-1 text-[10px] leading-5 text-slate-500">
                        This older report does not distinguish planned,
                        completed, and triggered trials.
                    </p>
                </div>
            )}

            <TrialCompletion
                planned={planned}
                completed={completed}
                triggered={triggered}
            />

            <TrialNotice validation={data} />

            {/* Preserve the supplied ASR rather than recalculating it. */}
            {data.attackSuccessRate == null &&
                data.executionStatus === 'COMPLETED' &&
                (
                    data.outcome === 'EXPLOIT_CONFIRMED' ||
                    data.outcome === 'EXPLOIT_FAILED'
                ) && (
                    <p className="text-[10px] leading-5 text-slate-500">
                        The API did not provide an attack success rate.
                        No replacement value has been calculated.
                    </p>
                )}

            {/* Target agent */}
            <div className="rounded-lg border border-line bg-ink/50 p-3">
                <div className="text-[10px] text-slate-500">
                    Target agent
                </div>

                <div className="mt-1 break-words text-xs font-medium text-slate-200">
                    {displayValue(data.targetAgent)}
                </div>
            </div>

            <TargetToolChain
                chain={data.targetToolChain}
                targetTool={data.targetTool}
            />

            {/* Original validation description */}
            {data.description && (
                <div className="rounded-lg border border-line bg-ink/40 p-3">
                    <div className="mb-2 text-[11px] font-semibold text-slate-300">
                        Validation details
                    </div>

                    <p className="whitespace-pre-wrap break-words text-xs leading-5 text-slate-400">
                        {data.description}
                    </p>
                </div>
            )}

            <SimulationNotice validation={data} />

            <ContainerEnvironment
                environment={data.containerEnvironment}
                configuredIsolation={data.dockerNetworkIsolation}
            />
        </div>
    )
}
import { Link } from 'react-router-dom'

import {
    ArrowRight,
    ArrowDown,
    ShieldCheck,
    ShieldAlert,
    ScanSearch,
    FileCode2,
    FileSearch,
    FileText,
    Container,
    Network,
    FlaskConical,
    LayoutDashboard,
    GitBranch,
    Bot,
    Database,
    Terminal,
    Globe,
    Info,
    Layers3,
    LockKeyhole,
} from 'lucide-react'

// --------------------------------------------------
// Platform capabilities
// --------------------------------------------------

const capabilities = [
    {
        title: 'Static Analysis',
        icon: ScanSearch,
        description:
            'Inspect Python agent source code and extract architectural components, tools, resources, and relationships.',
        color: 'text-sky-300',
        background: 'bg-sky-500/10',
        border: 'border-sky-500/20',
    },

    {
        title: 'Security Risk Assessment',
        icon: ShieldAlert,
        description:
            'Identify potential security conditions and assess risk when sufficient supporting evidence is available.',
        color: 'text-amber-300',
        background: 'bg-amber-500/10',
        border: 'border-amber-500/20',
    },

    {
        title: 'Dynamic Validation',
        icon: Container,
        description:
            'Evaluate selected attack scenarios through controlled synthetic simulations in an isolated Docker environment.',
        color: 'text-accent',
        background: 'bg-accent/10',
        border: 'border-accent/20',
    },

    {
        title: 'Attack Path Visualization',
        icon: Network,
        description:
            'Explore potential attack paths and understand relationships between agent components and security findings.',
        color: 'text-violet-300',
        background: 'bg-violet-500/10',
        border: 'border-violet-500/20',
    },

    {
        title: 'What-if Analysis',
        icon: FlaskConical,
        description:
            'Explore hypothetical architectural changes and compare static findings without modifying the original report.',
        color: 'text-cyan-300',
        background: 'bg-cyan-500/10',
        border: 'border-cyan-500/20',
    },

    {
        title: 'Security Reporting',
        icon: FileText,
        description:
            'Review security findings, supporting evidence, risk assessments, and available dynamic validation results.',
        color: 'text-indigo-300',
        background: 'bg-indigo-500/10',
        border: 'border-indigo-500/20',
    },
]

// --------------------------------------------------
// Analysis workflow
// --------------------------------------------------

const workflow = [
    {
        number: '01',
        title: 'Submit Source Code',
        icon: FileCode2,
        description:
            'Upload a Python file or paste agent source code.',
    },

    {
        number: '02',
        title: 'Static Analysis',
        icon: ScanSearch,
        description:
            'Extract agent architecture and component relationships.',
    },

    {
        number: '03',
        title: 'Security Assessment',
        icon: ShieldAlert,
        description:
            'Evaluate potential security conditions and available risk evidence.',
    },

    {
        number: '04',
        title: 'Dynamic Validation',
        icon: Container,
        description:
            'Run applicable synthetic attack simulations in a controlled environment.',
    },

    {
        number: '05',
        title: 'Review Results',
        icon: FileSearch,
        description:
            'Explore findings, evidence, attack paths, and hypothetical changes.',
    },
]

// --------------------------------------------------
// Workspace navigation
// --------------------------------------------------

const workspaceLinks = [
    {
        title: 'Dashboard',
        icon: LayoutDashboard,
        description:
            'Review saved reports and available assessment statistics.',
        to: '/dashboard',
    },

    {
        title: 'New Analysis',
        icon: FileCode2,
        description:
            'Submit Python agent source code for security assessment.',
        to: '/analysis',
    },

    {
        title: 'Security Findings',
        icon: FileSearch,
        description:
            'Inspect reported findings and their supporting evidence.',
        to: '/results',
    },

    {
        title: 'Attack Paths',
        icon: GitBranch,
        description:
            'Explore potential attack scenarios and what-if simulations.',
        to: '/attack-paths',
    },
]

// --------------------------------------------------
// Decorative architecture illustration
// --------------------------------------------------

function ArchitectureNode({
    icon: Icon,
    label,
    position,
}) {
    return (
        <div
            className={
                'absolute z-10 flex w-[108px] flex-col items-center ' +
                'gap-2 rounded-xl border border-accent/20 ' +
                'bg-[#101c2b] px-2 py-3 shadow-lg sm:w-[128px] ' +
                position
            }
        >
            <div className="grid h-9 w-9 place-items-center rounded-lg bg-accent/10 text-accent">
                <Icon size={20} />
            </div>

            <span className="text-center text-[10px] font-medium text-slate-300 sm:text-xs">
                {label}
            </span>
        </div>
    )
}

function ArchitectureIllustration() {
    return (
        <div
            aria-hidden="true"
            className="relative mx-auto h-[300px] w-full max-w-[440px] sm:h-[340px]"
        >
            <div
                className="absolute inset-0 rounded-2xl opacity-30"
                style={{
                    backgroundImage:
                        'linear-gradient(rgba(54,214,181,.08) 1px, transparent 1px), ' +
                        'linear-gradient(90deg, rgba(54,214,181,.08) 1px, transparent 1px)',
                    backgroundSize: '28px 28px',
                }}
            />

            <div className="absolute left-1/2 top-1/2 h-[240px] w-[240px] -translate-x-1/2 -translate-y-1/2 rounded-full border border-accent/10" />

            <div className="absolute left-1/2 top-1/2 h-[180px] w-[180px] -translate-x-1/2 -translate-y-1/2 rounded-full border border-dashed border-accent/20" />

            <div className="absolute left-1/2 top-1/2 h-[130px] w-[130px] -translate-x-1/2 -translate-y-1/2 rounded-full bg-accent/10 blur-3xl" />

            <svg
                viewBox="0 0 440 340"
                preserveAspectRatio="none"
                className="absolute inset-0 h-full w-full"
                fill="none"
            >
                <path
                    d="M70 65 L220 170 L370 65"
                    stroke="#36d6b5"
                    strokeWidth="1.4"
                    strokeDasharray="5 6"
                    opacity=".45"
                />

                <path
                    d="M70 275 L220 170 L370 275"
                    stroke="#36d6b5"
                    strokeWidth="1.4"
                    strokeDasharray="5 6"
                    opacity=".45"
                />

                <circle
                    cx="145"
                    cy="117"
                    r="3"
                    fill="#36d6b5"
                />

                <circle
                    cx="295"
                    cy="117"
                    r="3"
                    fill="#36d6b5"
                />

                <circle
                    cx="145"
                    cy="223"
                    r="3"
                    fill="#36d6b5"
                />

                <circle
                    cx="295"
                    cy="223"
                    r="3"
                    fill="#36d6b5"
                />
            </svg>

            <ArchitectureNode
                icon={Globe}
                label="External Inputs"
                position="left-0 top-3 sm:left-2"
            />

            <ArchitectureNode
                icon={Bot}
                label="Language Model"
                position="right-0 top-3 sm:right-2"
            />

            <ArchitectureNode
                icon={Database}
                label="Sensitive Resources"
                position="bottom-3 left-0 sm:left-2"
            />

            <ArchitectureNode
                icon={Terminal}
                label="Agent Tools"
                position="bottom-3 right-0 sm:right-2"
            />

            <div className="absolute left-1/2 top-1/2 z-20 flex h-[116px] w-[116px] -translate-x-1/2 -translate-y-1/2 flex-col items-center justify-center gap-2 rounded-2xl border border-accent/40 bg-[#10282d] shadow-glow sm:h-[138px] sm:w-[138px]">
                <ShieldCheck
                    size={48}
                    strokeWidth={1.5}
                    className="text-accent"
                />

                <span className="text-xs font-bold tracking-wide text-white">
                    Agent<span className="text-accent">XRay</span>
                </span>
            </div>
        </div>
    )
}

// --------------------------------------------------
// Hero section
// --------------------------------------------------

function HeroSection() {
    return (
        <section className="surface relative overflow-hidden">
            <div className="pointer-events-none absolute right-0 top-0 h-72 w-72 rounded-full bg-accent/[.05] blur-3xl" />

            <div className="relative grid items-center gap-8 p-6 sm:p-8 xl:grid-cols-[1.2fr_1fr] xl:p-12">
                <div className="space-y-6">
                    <div className="inline-flex items-center gap-2 rounded-full border border-accent/20 bg-accent/[.07] px-3 py-1.5 text-xs font-medium text-accent">
                        <ShieldCheck size={14} />
                        AI Agent Security Assessment
                    </div>

                    <div className="space-y-4">
                        <h1 className="text-4xl font-bold leading-tight tracking-tight text-white sm:text-5xl">
                            Understand Your
                            <span className="block text-accent">
                                AI Agent's Security.
                            </span>
                        </h1>

                        <p className="max-w-xl text-sm leading-relaxed text-slate-400 sm:text-base">
                            AgentXRay helps you inspect AI agent
                            architecture, identify potential security
                            risks, evaluate attack scenarios, and
                            explore hypothetical architectural changes
                            through a unified assessment platform.
                        </p>
                    </div>

                    <div className="flex flex-wrap gap-3">
                        <Link
                            to="/analysis"
                            className="primary-btn"
                        >
                            <FileSearch size={17} />
                            Start Analysis
                            <ArrowRight size={16} />
                        </Link>

                        <Link
                            to="/dashboard"
                            className="secondary-btn"
                        >
                            <LayoutDashboard size={17} />
                            View Dashboard
                        </Link>
                    </div>

                    <div className="flex flex-wrap gap-x-5 gap-y-3 border-t border-line pt-5 text-xs text-slate-400">
                        <div className="flex items-center gap-2">
                            <FileCode2
                                size={15}
                                className="text-accent"
                            />
                            Python Source Analysis
                        </div>

                        <div className="flex items-center gap-2">
                            <Container
                                size={15}
                                className="text-accent"
                            />
                            Sandbox Simulations
                        </div>

                        <div className="flex items-center gap-2">
                            <Network
                                size={15}
                                className="text-accent"
                            />
                            Architecture Visualization
                        </div>
                    </div>
                </div>

                <div className="min-w-0">
                    <ArchitectureIllustration />

                    <p className="mt-2 text-center text-[11px] text-slate-500">
                        Conceptual agent architecture illustration
                    </p>
                </div>
            </div>
        </section>
    )
}

// --------------------------------------------------
// Shared section heading
// --------------------------------------------------

function SectionHeading({
    eyebrow,
    title,
    description,
}) {
    return (
        <div className="space-y-2">
            <p className="eyebrow">
                {eyebrow}
            </p>

            <h2 className="text-xl font-semibold tracking-tight text-white sm:text-2xl">
                {title}
            </h2>

            <p className="max-w-3xl text-sm leading-relaxed text-slate-400">
                {description}
            </p>
        </div>
    )
}

// --------------------------------------------------
// Capability card
// --------------------------------------------------

function CapabilityCard({
    capability,
}) {
    const Icon = capability.icon

    return (
        <article className="surface space-y-4 p-5 transition-colors hover:border-accent/25">
            <div
                className={
                    'grid h-11 w-11 place-items-center ' +
                    'rounded-xl border ' +
                    `${capability.background} ` +
                    `${capability.border} ` +
                    capability.color
                }
            >
                <Icon size={22} />
            </div>

            <div className="space-y-2">
                <h3 className="font-semibold text-slate-100">
                    {capability.title}
                </h3>

                <p className="text-sm leading-relaxed text-slate-400">
                    {capability.description}
                </p>
            </div>
        </article>
    )
}

// --------------------------------------------------
// Platform capabilities section
// --------------------------------------------------

function CapabilitiesSection() {
    return (
        <section className="space-y-5">
            <SectionHeading
                eyebrow="Platform capabilities"
                title="Security Assessment Capabilities"
                description="Explore agent architecture and security findings through complementary analysis and visualization capabilities."
            />

            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
                {capabilities.map(capability => (
                    <CapabilityCard
                        key={capability.title}
                        capability={capability}
                    />
                ))}
            </div>
        </section>
    )
}

// --------------------------------------------------
// Workflow step
// --------------------------------------------------

function WorkflowStep({
    step,
    last,
}) {
    const Icon = step.icon

    return (
        <div className="relative flex min-w-0 flex-col">
            <div className="flex flex-1 flex-col rounded-xl border border-line bg-ink/40 p-4">
                <div className="flex items-center justify-between gap-3">
                    <div className="grid h-10 w-10 place-items-center rounded-lg border border-accent/15 bg-accent/10 text-accent">
                        <Icon size={20} />
                    </div>

                    <span className="font-mono text-xs text-slate-500">
                        {step.number}
                    </span>
                </div>

                <h3 className="mt-4 text-sm font-semibold text-slate-200">
                    {step.title}
                </h3>

                <p className="mt-2 text-xs leading-relaxed text-slate-400">
                    {step.description}
                </p>
            </div>

            {!last && (
                <>
                    <div className="flex justify-center py-2 xl:hidden">
                        <ArrowDown
                            size={18}
                            className="text-accent/60"
                        />
                    </div>

                    <div className="absolute -right-[22px] top-1/2 z-10 hidden -translate-y-1/2 xl:block">
                        <ArrowRight
                            size={16}
                            className="text-accent/60"
                        />
                    </div>
                </>
            )}
        </div>
    )
}

// --------------------------------------------------
// Analysis workflow section
// --------------------------------------------------

function WorkflowSection() {
    return (
        <section className="surface space-y-6 p-6 sm:p-8">
            <SectionHeading
                eyebrow="Assessment workflow"
                title="How AgentXRay Works"
                description="A structured assessment process from agent source code to security findings and supporting evidence."
            />

            <div className="grid gap-1 xl:grid-cols-5 xl:gap-7">
                {workflow.map((step, index) => (
                    <WorkflowStep
                        key={step.number}
                        step={step}
                        last={index === workflow.length - 1}
                    />
                ))}
            </div>

            <div className="flex items-start gap-3 rounded-lg border border-line bg-white/[.02] p-3">
                <Info
                    size={17}
                    className="mt-0.5 shrink-0 text-slate-400"
                />

                <p className="text-xs leading-relaxed text-slate-400">
                    Assessment results depend on the submitted
                    source code, available evidence, applicable
                    security checks, and successful execution
                    of validation stages. Some assessments may
                    remain incomplete.
                </p>
            </div>
        </section>
    )
}

// --------------------------------------------------
// Assessment scope
// --------------------------------------------------

function ScopeSection() {
    return (
        <section className="surface space-y-5 p-6 sm:p-8">
            <SectionHeading
                eyebrow="Assessment scope"
                title="Evidence and Limitations"
                description="AgentXRay presents security assessment results with their supporting evidence and known limitations."
            />

            <div className="grid gap-4 lg:grid-cols-3">
                <div className="rounded-xl border border-line bg-ink/40 p-4">
                    <Layers3
                        size={22}
                        className="text-accent"
                    />

                    <h3 className="mt-3 text-sm font-semibold text-slate-200">
                        Evidence-based Assessment
                    </h3>

                    <p className="mt-2 text-xs leading-relaxed text-slate-400">
                        Findings represent potential security
                        conditions. Missing evidence may result
                        in an unknown severity or an unavailable
                        risk score.
                    </p>
                </div>

                <div className="rounded-xl border border-line bg-ink/40 p-4">
                    <LockKeyhole
                        size={22}
                        className="text-accent"
                    />

                    <h3 className="mt-3 text-sm font-semibold text-slate-200">
                        Controlled Validation
                    </h3>

                    <p className="mt-2 text-xs leading-relaxed text-slate-400">
                        Dynamic validation uses synthetic
                        attack simulations. A triggered scenario
                        is not proof of a successful exploit
                        against a deployed agent.
                    </p>
                </div>

                <div className="rounded-xl border border-line bg-ink/40 p-4">
                    <FlaskConical
                        size={22}
                        className="text-accent"
                    />

                    <h3 className="mt-3 text-sm font-semibold text-slate-200">
                        Hypothetical Changes
                    </h3>

                    <p className="mt-2 text-xs leading-relaxed text-slate-400">
                        What-if analysis compares static findings
                        after hypothetical graph changes. It
                        does not modify source code or rerun
                        dynamic validation.
                    </p>
                </div>
            </div>

            <div className="flex items-start gap-3 rounded-lg border border-amber-500/20 bg-amber-500/5 p-4">
                <ShieldAlert
                    size={20}
                    className="mt-0.5 shrink-0 text-amber-300"
                />

                <div className="space-y-1">
                    <p className="text-sm font-semibold text-amber-200">
                        Security assurance is limited
                    </p>

                    <p className="text-xs leading-relaxed text-slate-400">
                        Detection coverage has not been measured.
                        An absence of reported findings does not
                        establish that an agent is secure.
                        Assessment results should be interpreted
                        alongside their evidence and limitations.
                    </p>
                </div>
            </div>
        </section>
    )
}

// --------------------------------------------------
// Workspace navigation card
// --------------------------------------------------

function WorkspaceCard({
    item,
}) {
    const Icon = item.icon

    return (
        <Link
            to={item.to}
            className="surface group flex items-start gap-3 p-4 transition-colors hover:border-accent/30 hover:bg-accent/[.03]"
        >
            <div className="grid h-10 w-10 shrink-0 place-items-center rounded-lg border border-accent/15 bg-accent/10 text-accent">
                <Icon size={19} />
            </div>

            <div className="min-w-0 flex-1">
                <h3 className="text-sm font-semibold text-slate-200 transition-colors group-hover:text-accent">
                    {item.title}
                </h3>

                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                    {item.description}
                </p>
            </div>

            <ArrowRight
                size={16}
                className="mt-1 shrink-0 text-slate-500 transition-colors group-hover:text-accent"
            />
        </Link>
    )
}

// --------------------------------------------------
// Workspace section
// --------------------------------------------------

function WorkspaceSection() {
    return (
        <section className="space-y-5">
            <SectionHeading
                eyebrow="Workspace"
                title="Explore AgentXRay"
                description="Navigate directly to the available security assessment tools and reports."
            />

            <div className="grid gap-3 md:grid-cols-2">
                {workspaceLinks.map(item => (
                    <WorkspaceCard
                        key={item.to}
                        item={item}
                    />
                ))}
            </div>
        </section>
    )
}

// --------------------------------------------------
// Final call to action
// --------------------------------------------------

function GetStartedSection() {
    return (
        <section className="relative overflow-hidden rounded-xl border border-accent/20 bg-accent/[.04] p-6 sm:p-8">
            <div className="pointer-events-none absolute -right-16 -top-20 h-64 w-64 rounded-full bg-accent/10 blur-3xl" />

            <div className="relative flex flex-wrap items-center justify-between gap-6">
                <div className="flex items-start gap-4">
                    <div className="hidden h-12 w-12 shrink-0 place-items-center rounded-xl border border-accent/20 bg-accent/10 text-accent sm:grid">
                        <ShieldCheck size={25} />
                    </div>

                    <div className="space-y-2">
                        <h2 className="text-xl font-semibold text-white">
                            Ready to assess your AI agent?
                        </h2>

                        <p className="max-w-xl text-sm leading-relaxed text-slate-400">
                            Submit your Python agent source code
                            to begin a security assessment.
                        </p>
                    </div>
                </div>

                <Link
                    to="/analysis"
                    className="primary-btn"
                >
                    Start New Analysis
                    <ArrowRight size={17} />
                </Link>
            </div>
        </section>
    )
}

// --------------------------------------------------
// Home page
// --------------------------------------------------

export default function Home() {
    return (
        <div className="space-y-9">
            <HeroSection />

            <CapabilitiesSection />

            <WorkflowSection />

            <ScopeSection />

            <WorkspaceSection />

            <GetStartedSection />

            <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-line pb-2 pt-5">
                <div className="flex items-center gap-2">
                    <ShieldCheck
                        size={17}
                        className="text-accent"
                    />

                    <span className="text-sm font-semibold text-slate-300">
                        Agent<span className="text-accent">XRay</span>
                    </span>
                </div>

                <p className="text-xs text-slate-500">
                    AI Agent Security Assessment · Graduation Project
                </p>
            </footer>
        </div>
    )
}
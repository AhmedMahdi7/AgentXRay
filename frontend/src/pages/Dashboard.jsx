import {
  Activity,
  ArrowUpRight,
  Bug,
  CheckCircle2,
  Clock3,
  FileCheck2,
  FileSearch,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { Link } from 'react-router-dom'
import {
  analysisTrend,
  overview,
  recentAnalyses,
  recentReports,
  severityData,
} from '../data/mockData.js'

const metrics = [
  {
    label: 'Total findings',
    value: overview.findings,
    detail: 'Across all analyses',
    change: '+12 this week',
    icon: Bug,
    iconStyle: 'bg-teal-400/10 text-teal-300',
  },
  {
    label: 'Critical findings',
    value: overview.critical,
    detail: 'Require immediate review',
    change: 'Priority review',
    icon: ShieldAlert,
    iconStyle: 'bg-rose-400/10 text-rose-300',
  },
  {
    label: 'Analyses run',
    value: overview.analyses,
    detail: 'Total submitted jobs',
    change: '+4 this week',
    icon: FileSearch,
    iconStyle: 'bg-sky-400/10 text-sky-300',
  },
  {
    label: 'Reports generated',
    value: overview.reports,
    detail: 'Available for review',
    change: '3 recent reports',
    icon: FileCheck2,
    iconStyle: 'bg-violet-400/10 text-violet-300',
  },
]

const tooltipStyle = {
  background: '#101827',
  border: '1px solid #263449',
  borderRadius: 10,
  color: '#e8eef8',
  fontSize: 12,
}

function SectionHeading({ title, subtitle, action }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <div>
        <h2 className="font-semibold text-white">{title}</h2>
        <p className="muted mt-1 text-xs">{subtitle}</p>
      </div>
      {action}
    </div>
  )
}

function RiskLabel({ risk }) {
  const styles = {
    Critical: 'border-rose-400/20 bg-rose-400/10 text-rose-300',
    High: 'border-orange-400/20 bg-orange-400/10 text-orange-300',
    Medium: 'border-yellow-400/20 bg-yellow-400/10 text-yellow-300',
    Low: 'border-teal-400/20 bg-teal-400/10 text-teal-300',
  }

  return (
    <span className={`inline-flex rounded-full border px-2.5 py-1 text-[11px] font-medium ${styles[risk] || styles.Low}`}>
      {risk}
    </span>
  )
}

export default function Dashboard() {
  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="eyebrow mb-2">Security overview / December 2026</div>
          <h1 className="page-title">Security Dashboard</h1>
          <p className="muted mt-1">Monitor your AI agents, vulnerabilities, and attack surface.</p>
        </div>
        <Link to="/analysis" className="primary-btn">
          <FileSearch size={16} /> Start new analysis
        </Link>
      </div>

      <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {metrics.map(({ label, value, detail, change, icon: Icon, iconStyle }) => (
          <article className="surface p-5" key={label}>
            <div className="flex items-start justify-between gap-3">
              <span className="text-sm text-slate-400">{label}</span>
              <span className={`rounded-lg p-2 ${iconStyle}`}><Icon size={17} /></span>
            </div>
            <div className="mt-4 flex items-end justify-between gap-2">
              <span className="text-3xl font-semibold tracking-tight text-white">{value}</span>
              <span className="mb-1 flex items-center gap-1 text-[10px] text-slate-500">
                <TrendingUp size={12} className="text-teal-300" /> {change}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-500">{detail}</p>
          </article>
        ))}
      </section>

      <section className="grid gap-4 xl:grid-cols-[1.35fr_.85fr]">
        <article className="surface p-5">
          <SectionHeading
            title="Analysis activity"
            subtitle="Analyses and findings over the last 7 days"
            action={<span className="rounded-md border border-line px-2 py-1 text-[10px] text-slate-500">LAST 7 DAYS</span>}
          />
          <div className="mt-5 h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={analysisTrend} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                <defs>
                  <linearGradient id="findingsFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#36d6b5" stopOpacity={0.25} />
                    <stop offset="95%" stopColor="#36d6b5" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#263449" strokeDasharray="3 5" vertical={false} />
                <XAxis dataKey="day" axisLine={false} tickLine={false} tick={{ fill: '#64748b', fontSize: 11 }} dy={10} />
                <YAxis axisLine={false} tickLine={false} tick={{ fill: '#64748b', fontSize: 11 }} />
                <Tooltip contentStyle={tooltipStyle} />
                <Area type="monotone" dataKey="findings" name="Findings" stroke="#36d6b5" strokeWidth={2} fill="url(#findingsFill)" />
                <Area type="monotone" dataKey="analyses" name="Analyses" stroke="#60a5fa" strokeWidth={2} fill="transparent" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-1 flex flex-wrap gap-5 text-xs text-slate-400">
            <span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-teal-300" /> Findings detected</span>
            <span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-blue-400" /> Analyses completed</span>
          </div>
        </article>

        <article className="surface p-5">
          <SectionHeading title="Findings by severity" subtitle="Distribution across all reports" />
          <div className="relative mt-3 h-48">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={severityData} dataKey="value" nameKey="name" innerRadius={58} outerRadius={82} paddingAngle={4} stroke="none">
                  {severityData.map((entry) => <Cell key={entry.name} fill={entry.color} />)}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} />
              </PieChart>
            </ResponsiveContainer>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-3xl font-semibold text-white">{overview.findings}</span>
              <span className="text-[10px] uppercase tracking-widest text-slate-500">Findings</span>
            </div>
          </div>
          <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-3">
            {severityData.map((item) => (
              <div className="flex items-center justify-between gap-2 text-xs" key={item.name}>
                <span className="flex items-center gap-2 text-slate-400"><span className="h-2 w-2 rounded-full" style={{ background: item.color }} />{item.name}</span>
                <span className="font-semibold tabular-nums text-slate-200">{item.value}</span>
              </div>
            ))}
          </div>
        </article>
      </section>

      <section className="grid gap-4 xl:grid-cols-[.8fr_1.2fr]">
        <article className="surface p-5">
          <SectionHeading title="Overall risk score" subtitle="Aggregated assessment score" />
          <div className="mt-6 flex flex-col items-center">
            <div className="relative grid h-40 w-40 place-items-center rounded-full" style={{ background: `conic-gradient(#fb923c ${overview.riskScore * 3.6}deg, #263449 0deg)` }}>
              <div className="grid h-32 w-32 place-items-center rounded-full bg-panel">
                <div className="text-center">
                  <div className="text-4xl font-semibold text-white">{overview.riskScore}</div>
                  <div className="text-[10px] uppercase tracking-widest text-slate-500">out of 100</div>
                </div>
              </div>
            </div>
            <span className="mt-4 rounded-full border border-orange-400/20 bg-orange-400/10 px-3 py-1 text-xs font-medium text-orange-300">Elevated risk</span>
            <p className="mt-3 max-w-xs text-center text-xs leading-relaxed text-slate-500">Prioritize critical and high-severity findings to reduce agent exposure.</p>
          </div>
        </article>

        <article className="surface overflow-hidden">
          <div className="px-5 py-4">
            <SectionHeading
              title="Recent reports"
              subtitle="Latest generated security assessments"
              action={<Link to="/results" className="flex items-center gap-1 text-xs font-medium text-teal-300 hover:text-teal-200">View all <ArrowUpRight size={14} /></Link>}
            />
          </div>
          <div className="divide-y divide-line">
            {recentReports.map((report) => (
              <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4" key={report.id}>
                <div className="flex min-w-0 items-center gap-3">
                  <div className="rounded-lg border border-line bg-white/[.03] p-2 text-slate-400"><FileCheck2 size={16} /></div>
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-slate-200">{report.name}</p>
                    <p className="mt-1 text-[11px] text-slate-500">{report.id} · {report.date} · {report.findings} findings</p>
                  </div>
                </div>
                <RiskLabel risk={report.risk} />
              </div>
            ))}
          </div>
        </article>
      </section>

      <section className="surface overflow-hidden">
        <div className="flex items-center justify-between gap-3 border-b border-line px-5 py-4">
          <div>
            <h2 className="font-semibold text-white">Recent analyses</h2>
            <p className="muted mt-1 text-xs">Latest source code security assessments</p>
          </div>
          <Link to="/analysis" className="flex items-center gap-1 text-xs font-medium text-teal-300 hover:text-teal-200">New analysis <ArrowUpRight size={14} /></Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[650px] text-left text-sm">
            <thead className="bg-white/[.02] text-[10px] uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-5 py-3 font-medium">Analysis</th>
                <th className="px-5 py-3 font-medium">ID</th>
                <th className="px-5 py-3 font-medium">Status</th>
                <th className="px-5 py-3 font-medium">Findings</th>
                <th className="px-5 py-3 font-medium">Date</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {recentAnalyses.map((row) => (
                <tr key={row.id} className="transition hover:bg-white/[.02]">
                  <td className="px-5 py-4 font-medium text-slate-200">{row.name}</td>
                  <td className="px-5 py-4 font-mono text-xs text-slate-500">{row.id}</td>
                  <td className="px-5 py-4">
                    <span className={`inline-flex items-center gap-2 text-xs ${row.status === 'Running' ? 'text-sky-300' : 'text-teal-300'}`}>
                      {row.status === 'Running' ? <Clock3 size={13} /> : <CheckCircle2 size={13} />}
                      {row.status}
                    </span>
                  </td>
                  <td className="px-5 py-4 tabular-nums text-slate-300">{row.findings}</td>
                  <td className="px-5 py-4 text-xs text-slate-500">{row.date}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="flex items-center gap-2 text-[11px] text-slate-600">
        <Activity size={13} /> Dashboard data is currently illustrative mock data, not results from a live scan.
      </div>
    </div>
  )
}

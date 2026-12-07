import { useEffect, useState } from 'react'

import {
  Activity,
  Bug,
  FileSearch,
  GitBranch,
  House,
  LayoutDashboard,
  ShieldCheck,
} from 'lucide-react'

import { NavLink } from 'react-router-dom'

import { apiService } from '../../services/api.js'

// --------------------------------------------------
// Workspace navigation
// --------------------------------------------------

const links = [
  {
    to: '/',
    label: 'Home',
    icon: House,
    end: true,
  },
  {
    to: '/dashboard',
    label: 'Dashboard',
    icon: LayoutDashboard,
    end: true,
  },
  {
    to: '/analysis',
    label: 'New Analysis',
    icon: FileSearch,
  },
  {
    to: '/results',
    label: 'Security Findings',
    icon: Bug,
  },
  {
    to: '/attack-paths',
    label: 'Attack Paths',
    icon: GitBranch,
  },
]

// --------------------------------------------------
// Backend connection status
// --------------------------------------------------

const statusConfig = {
  checking: {
    label: 'Checking connection...',
    color: 'bg-amber-400',
    description: 'Checking backend availability.',
  },

  connected: {
    label: 'Backend connected',
    color: 'bg-accent shadow-glow',
    description: 'The backend health endpoint is responding.',
  },

  disconnected: {
    label: 'Backend unavailable',
    color: 'bg-rose-400',
    description: 'Unable to reach the backend health endpoint.',
  },
}

// --------------------------------------------------
// Sidebar
// --------------------------------------------------

export default function Sidebar() {
  const [status, setStatus] = useState('checking')

  useEffect(() => {
    let cancelled = false
    let checking = false

    async function checkHealth() {
      if (checking || cancelled) return

      checking = true

      try {
        await apiService.health()

        if (!cancelled) {
          setStatus('connected')
        }
      } catch {
        if (!cancelled) {
          setStatus('disconnected')
        }
      } finally {
        checking = false
      }
    }

    checkHealth()

    const interval = setInterval(checkHealth, 15000)

    return () => {
      cancelled = true
      clearInterval(interval)
    }
  }, [])

  const currentStatus = statusConfig[status]

  return (
    <aside className="fixed inset-y-0 left-0 z-20 hidden w-64 border-r border-line bg-[#0b1220]/95 px-4 py-5 lg:flex lg:flex-col">

      <NavLink
        to="/"
        end
        aria-label="AgentXRay Home"
        className="flex items-center gap-3 rounded-lg px-2 transition-opacity hover:opacity-80"
      >
        <div className="grid h-10 w-10 place-items-center rounded-xl border border-accent/25 bg-accent/10 text-accent">
          <ShieldCheck size={21} />
        </div>

        <div>
          <div className="text-base font-bold tracking-wide text-white">
            Agent<span className="text-accent">XRay</span>
          </div>

          <div className="text-[10px] uppercase tracking-[.18em] text-slate-500">
            Agent Security Platform
          </div>
        </div>
      </NavLink>

      <div className="eyebrow mb-3 mt-10 px-3">
        Workspace
      </div>

      <nav
        aria-label="Main navigation"
        className="space-y-1"
      >
        {links.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-lg px-3 py-3 text-sm transition ${isActive
                ? 'border border-accent/15 bg-accent/10 font-medium text-accent'
                : 'text-slate-400 hover:bg-white/[.04] hover:text-slate-100'
              }`
            }
          >
            <Icon size={17} />

            {label}
          </NavLink>
        ))}
      </nav>

      <div className="mt-auto rounded-xl border border-line bg-white/[.025] p-3">

        <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
          <Activity
            size={14}
            className="text-accent"
          />

          System status
        </div>

        <div
          className="mt-2 flex items-center gap-2 text-xs text-slate-400"
          role="status"
        >
          <span
            className={`h-2 w-2 rounded-full ${currentStatus.color}`}
          />

          {currentStatus.label}
        </div>

        <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
          {currentStatus.description}
        </p>

      </div>
    </aside>
  )
}
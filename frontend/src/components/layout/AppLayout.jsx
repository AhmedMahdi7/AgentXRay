import {
  Bell,
  ChevronDown,
  Search,
  House,
  LayoutDashboard,
  FileSearch,
  Bug,
  GitBranch,
} from 'lucide-react'

import {
  NavLink,
  Outlet,
  useLocation,
} from 'react-router-dom'

import Sidebar from './Sidebar.jsx'

// --------------------------------------------------
// Page titles
// --------------------------------------------------

const titles = {
  '/': 'Home',
  '/dashboard': 'Dashboard',
  '/analysis': 'New Analysis',
  '/results': 'Security Findings',
  '/attack-paths': 'Attack Path Analysis',
}

// --------------------------------------------------
// Mobile navigation
// --------------------------------------------------

const mobileLinks = [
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
    label: 'Analysis',
    icon: FileSearch,
  },
  {
    to: '/results',
    label: 'Findings',
    icon: Bug,
  },
  {
    to: '/attack-paths',
    label: 'Attack Paths',
    icon: GitBranch,
  },
]

function MobileNavigation() {
  return (
    <nav
      aria-label="Mobile navigation"
      className="flex gap-2 overflow-x-auto border-b border-line bg-[#0b1220] px-4 py-3 lg:hidden"
    >
      {mobileLinks.map(
        ({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            className={({ isActive }) =>
              `flex shrink-0 items-center gap-2 whitespace-nowrap rounded-lg border px-3 py-2 text-xs font-medium transition ${isActive
                ? 'border-accent/20 bg-accent/10 text-accent'
                : 'border-transparent text-slate-400 hover:bg-white/[.04] hover:text-slate-100'
              }`
            }
          >
            <Icon size={15} />

            {label}
          </NavLink>
        )
      )}
    </nav>
  )
}

// --------------------------------------------------
// Application header
// --------------------------------------------------

function AppHeader({
  title,
}) {
  return (
    <header className="sticky top-0 z-10 border-b border-line bg-[#080d18]/85 backdrop-blur-xl">

      <div className="flex h-[70px] items-center justify-between gap-3 px-5 md:px-8">

        <div className="min-w-0">
          <div className="truncate text-sm font-semibold text-slate-200">
            {title}
          </div>

          <div className="mt-0.5 text-[11px] text-slate-500">
            AI Agent Security Assessment
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-3">

          <button
            type="button"
            disabled
            title="Search is not available"
            aria-label="Search is not available"
            className="hidden cursor-not-allowed rounded-lg border border-line bg-white/[.025] p-2 text-slate-400 opacity-50 sm:block"
          >
            <Search size={16} />
          </button>

          <button
            type="button"
            disabled
            title="Notifications are not available"
            aria-label="Notifications are not available"
            className="cursor-not-allowed rounded-lg border border-line bg-white/[.025] p-2 text-slate-400 opacity-50"
          >
            <Bell size={16} />
          </button>

          <div className="ml-1 flex items-center gap-2 border-l border-line pl-3">

            <div className="grid h-8 w-8 place-items-center rounded-full bg-slate-700 text-xs font-bold text-white">
              AX
            </div>

            <div className="hidden text-xs sm:block">
              <div className="font-medium text-slate-200">
                Analyst
              </div>

              <div className="text-slate-500">
                Security Team
              </div>
            </div>

            <ChevronDown
              size={14}
              aria-hidden="true"
              className="hidden text-slate-500 sm:block"
            />

          </div>
        </div>
      </div>

      <MobileNavigation />

    </header>
  )
}

// --------------------------------------------------
// Application layout
// --------------------------------------------------

export default function AppLayout() {
  const location = useLocation()

  const pageTitle =
    titles[location.pathname] || 'AgentXRay'

  return (
    <div className="min-h-screen">

      <Sidebar />

      <div className="min-w-0 lg:pl-64">

        <AppHeader title={pageTitle} />

        <main className="mx-auto max-w-[1500px] p-5 md:p-8">
          <Outlet />
        </main>

      </div>
    </div>
  )
}
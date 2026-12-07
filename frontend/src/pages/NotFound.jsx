import { Link } from 'react-router-dom'

import {
    House,
    LayoutDashboard,
    FileQuestion,
} from 'lucide-react'

export default function NotFound() {
    return (
        <div className="flex min-h-[60vh] items-center justify-center py-16">
            <section className="surface w-full max-w-xl space-y-6 p-8 text-center sm:p-12">

                <div className="mx-auto grid h-16 w-16 place-items-center rounded-2xl border border-accent/20 bg-accent/10 text-accent">
                    <FileQuestion size={32} />
                </div>

                <div className="space-y-3">
                    <p className="eyebrow">
                        Page not found
                    </p>

                    <h1 className="text-6xl font-bold tracking-tight text-white">
                        404
                    </h1>

                    <h2 className="text-xl font-semibold text-slate-200">
                        This page does not exist.
                    </h2>

                    <p className="text-sm leading-relaxed text-slate-400">
                        The requested page may have been moved
                        or the address may be incorrect.
                        Return to the home page or dashboard
                        to continue using AgentXRay.
                    </p>
                </div>

                <div className="flex flex-wrap justify-center gap-3">

                    <Link
                        to="/"
                        className="primary-btn"
                    >
                        <House size={17} />
                        Return to Home
                    </Link>

                    <Link
                        to="/dashboard"
                        className="secondary-btn"
                    >
                        <LayoutDashboard size={17} />
                        View Dashboard
                    </Link>

                </div>
            </section>
        </div>
    )
}
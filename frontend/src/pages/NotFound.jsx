import { Link } from 'react-router-dom'
export default function NotFound(){return <div className="py-24 text-center"><div className="text-5xl font-bold text-white">404</div><p className="mt-3 text-slate-400">This page does not exist.</p><Link to="/" className="mt-6 inline-flex text-sm text-accent">Return to dashboard</Link></div>}

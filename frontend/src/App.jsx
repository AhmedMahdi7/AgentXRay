import {
  Navigate,
  Route,
  Routes,
} from 'react-router-dom'

import AppLayout from './components/layout/AppLayout.jsx'

import Home from './pages/Home.jsx'
import Dashboard from './pages/Dashboard.jsx'
import Analysis from './pages/Analysis.jsx'
import Results from './pages/Results.jsx'
import AttackPaths from './pages/AttackPaths.jsx'
import NotFound from './pages/NotFound.jsx'

export default function App() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route
          index
          element={<Home />}
        />

        <Route
          path="dashboard"
          element={<Dashboard />}
        />

        <Route
          path="analysis"
          element={<Analysis />}
        />

        <Route
          path="results"
          element={<Results />}
        />

        <Route
          path="attack-paths"
          element={<AttackPaths />}
        />

        <Route
          path="*"
          element={<NotFound />}
        />
      </Route>

      <Route
        path="/home"
        element={<Navigate to="/" replace />}
      />
    </Routes>
  )
}
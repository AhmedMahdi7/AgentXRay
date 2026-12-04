# AgentXRay Frontend

React + Vite frontend starter for the AgentXRay AI Agent Security Assessment and Attack Path Analysis Platform.

## Requirements
- Node.js 20.19+ or 22.12+
- npm

## Run locally
```bash
npm install
cp .env.example .env
npm run dev
```
Open the local URL printed by Vite (normally http://localhost:5173).

## Production build
```bash
npm run build
npm run preview
```

## Project structure
```text
src/
  components/
    layout/       # Application shell, sidebar, navigation
    ui/           # Reusable UI components
  data/           # Temporary mock data
  lib/            # Shared helpers
  pages/          # Dashboard, Analysis, Results, Attack Paths
  services/       # Backend API client and endpoint methods
  App.jsx
  main.jsx
  styles.css
```

## Backend integration
Set `VITE_API_BASE_URL` to the backend base URL and `VITE_USE_MOCK_DATA=false` when the backend is ready. API methods are centralized in `src/services/api.js`:
- `GET /health`
- `POST /analysis-jobs`
- `GET /analysis-jobs/{job_id}`
- `GET /reports`
- `GET /reports/{report_id}`
- `GET /reports/{report_id}/findings`

The current screens intentionally use sample data. The API client is prepared, but request/response mapping should be added once the backend team confirms its JSON schemas.

## Notes
- The Analysis page currently simulates a short scan in the browser; it does not upload code or execute a real security scan.
- Dashboard, findings, and attack graph content is illustrative mock data.
- React Flow graph supports selecting nodes, moving nodes, and connecting nodes.

# AgentXRay Frontend

React + Vite frontend integrated with the real FastAPI backend.

## Requirements

- Node.js 20.19+ or 22.12+
- npm
- Running FastAPI backend
- PostgreSQL
- Gemini API credentials configured in the backend

See ../backend/README.md for backend setup.

## Run locally (PowerShell)

From the frontend directory:

    npm.cmd ci
    Copy-Item .env.example .env
    npm.cmd run dev

Open http://localhost:5173.

Backend URL: http://127.0.0.1:8000

## Production build

    npm.cmd run build

## Features

- Real Python source code analysis.
- Asynchronous analysis jobs.
- Security findings and AI explanations.
- Dynamic validation results.
- Attack path visualization.
- Dashboard based on stored reports.
- Backend connectivity monitoring.

## Configuration

Set VITE_API_BASE_URL to the backend URL.
Integrated screens use real API data instead of mock data.

## Limitations

- Single Python file per analysis.
- Maximum source length: 100,000 characters.
- Risk scores and severity may remain unassessed.
- Dynamic validation uses simulated tools.
- Docker isolation has not been verified.
- Gemini availability and quotas may affect results.
- Findings do not necessarily represent confirmed exploits.
- Analysis coverage remains limited.

## Integration verification

- Backend regression tests: 100 passed before the final retry update.
- Frontend production build: successful.
- Final integration commit: cdf63fb.
- Final local assessment: Report #7.
- Total findings: 12.
- Dynamic completed: 12.
- Dynamic failed: 0.
- Validation status: COMPLETED.

These results describe the tested run, not guaranteed future outcomes.

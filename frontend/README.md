# AgentXRay Frontend

## Overview

React and Vite frontend integrated with the actual FastAPI backend.

The frontend provides an interface for AI agent security assessment,
security findings, attack path visualization, dynamic validation
results, and hypothetical What-if analysis.

## Requirements

- Node.js 20.19+ or 22.12+
- npm
- Running FastAPI backend
- PostgreSQL with initialized application tables
- Gemini API credentials configured in the backend

See [Project Setup](../README.md) and
[Backend Documentation](../backend/README.md).

## First-Time Setup

From Windows PowerShell:

```powershell
cd $HOME\AgentXRay\frontend
npm.cmd ci
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

## Configuration

The frontend uses the following environment variable:

```env
VITE_API_BASE_URL=http://127.0.0.1:8000
```

Integrated screens use actual backend API data instead of mock data.

Restart the frontend development server after changing its
environment configuration.

## Daily Startup

Ensure PostgreSQL and the FastAPI backend are running.

```powershell
cd $HOME\AgentXRay\frontend
npm.cmd run dev
```

Open http://localhost:5173.

Keep the frontend and backend terminals running while using
the application.

## Application Features

### Dashboard

- Displays stored assessment reports.
- Presents actual finding counts.
- Displays available risk information.
- Provides access to recent assessments.

### Analysis

- Accepts a single Python source file.
- Validates uploaded source code.
- Submits asynchronous analysis jobs.
- Polls backend job status.
- Retrieves completed assessment reports.
- Displays analysis errors when available.

### Security Findings

- Displays detected security findings.
- Supports filtering by severity.
- Presents source evidence and attack paths.
- Displays AI-generated security explanations.
- Presents mitigation recommendations.
- Displays dynamic validation results.
- Distinguishes unassessed risk from assessed severity.

### Attack Paths

- Visualizes detected attack paths.
- Displays graph nodes and relationships.
- Presents related findings and available evidence.
- Supports report-specific attack path inspection.

### What-if Analysis

- Retrieves the original stored security graph.
- Supports hypothetical node removal.
- Supports hypothetical relationship removal.
- Compares original and modified finding counts.
- Displays removed, retained, and newly detected finding paths.
- Presents before and after counts by finding category.
- Preserves the original stored assessment.

Each simulation starts from the original graph.

What-if analysis does not modify the original Python source code
or rerun dynamic validation.

Older reports without an original analysis snapshot require
a new assessment before What-if analysis can be used.

### Backend Connectivity

The frontend monitors backend availability and displays
connection status.

A successful backend health check does not independently
verify database connectivity.

## API Integration

| Operation | Endpoint |
|---|---|
| Backend health | GET /health |
| Submit analysis | POST /analysis-jobs |
| Job status | GET /analysis-jobs/{job_id} |
| Report list | GET /reports |
| Report details | GET /reports/{report_id} |
| Report findings | GET /reports/{report_id}/findings |
| Original graph | GET /reports/{report_id}/graph |
| What-if simulation | POST /reports/{report_id}/what-if |

## Sample Analysis

Upload one of the following Python files through the Analysis page:

- ../static-analyzer/agents/langgraph_support_agent/app.py
- ../static-analyzer/agents/ticket_triage_agent/app.py

Wait for the analysis job to complete, then inspect the findings
and attack paths.

Assessment duration and results may vary depending on external
API availability and the analyzed source code.

## Production Build

```powershell
cd $HOME\AgentXRay\frontend
npm.cmd run build
```

The generated frontend build is placed in the dist directory.

A successful production build does not establish that the complete
platform is ready for public deployment.

## Integration Verification

Verification date: December 5, 2026.

Tested integration commit: ecef5b6.

- Backend regression tests: 109 passed, 2 warnings.
- Frontend production build: successful.
- Actual source code analysis: verified.
- Report and finding retrieval: verified.
- Attack path visualization: verified.
- What-if node removal: verified.
- What-if relationship removal: verified.
- Original assessment preservation: verified.

The production build reported a bundle size warning,
which did not prevent successful compilation.

### Local What-if Verification

A local assessment containing 14 findings was used to verify
hypothetical graph changes.

| Simulation | Before | After | Removed |
|---|---:|---:|---:|
| Remove send_email tool node | 14 | 9 | 5 |
| Remove email sink relationship | 14 | 12 | 2 |

Both simulations started from the original assessment.

These results represent hypothetical static graph changes,
not confirmed vulnerability remediation.

## Troubleshooting

### Network Error

Verify that:

- PostgreSQL is running.
- Backend server is running on port 8000.
- Database tables have been initialized.
- The reports endpoint responds successfully.
- VITE_API_BASE_URL matches the backend URL.
- The frontend origin is permitted by backend CORS configuration.

### Risk Score Displays N/A or Unknown

Required risk assessment evidence may be unavailable.

An unassessed risk score must not be interpreted as zero risk
or proof that the agent is secure.

### Dynamic Validation Fails

Check backend logs, Gemini API credentials, service availability,
and API quota.

A failed exploit simulation does not prove that a finding
is a false positive.

### What-if Analysis Is Unavailable

Run a new source code assessment if the selected report
does not contain an original analysis snapshot.

## Current Limitations

- Single Python file per analysis.
- Maximum source length: 100,000 characters.
- Risk scores and severity may remain unassessed.
- Dynamic validation uses simulated tools.
- Docker isolation has not been independently verified.
- Gemini availability and quotas may affect results.
- AI-generated explanations require evidence-based review.
- Findings do not necessarily represent confirmed exploits.
- Detection coverage has not been fully measured.
- What-if analysis supports hypothetical graph removals.
- What-if analysis does not rerun dynamic validation.
- Authentication and authorization are not implemented.
- The current system is intended for controlled local evaluation.

## Related Documentation

- [Project Setup](../README.md)
- [Backend](../backend/README.md)
- [Security Engine](../security-engine/README.md)
- [Static Analyzer](../static-analyzer/README.md)
- [Security LLM](../security-llm/README.md)

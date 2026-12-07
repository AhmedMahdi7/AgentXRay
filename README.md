# AgentXRay

AI Agent Security Assessment and Attack Path Analysis Platform

## Overview

AgentXRay is a pre-deployment security assessment platform for AI agents.
It analyzes Python source code, builds security graphs, detects potential
attack paths, provides AI-powered explanations and mitigation recommendations,
and supports dynamic validation and What-if analysis.

## Architecture

| Component | Responsibility |
|---|---|
| Static Analyzer | Extracts agents, tools, resources, and data flows |
| Security Engine | Detects attack paths and assesses security risks |
| Security LLM | Generates explanations and mitigation recommendations |
| Dynamic Sandbox | Performs simulated dynamic security validation |
| Backend | REST API, orchestration, and database integration |
| Frontend | Dashboard, findings, attack paths, and What-if visualization |

## Prerequisites

- Git
- Python 3.11
- Node.js 20.19+ or 22.12+
- npm
- PostgreSQL
- Gemini API key

## First-Time Setup (Windows PowerShell)

### 1. Clone the repository

```powershell
cd $HOME
git clone https://github.com/AhmedMahdi7/AgentXRay.git
cd AgentXRay
```

Repository access is required.

### 2. Create PostgreSQL databases

Using pgAdmin or PostgreSQL tools, create:

- agentxray
- agentxray_test

The second database is reserved for automated testing.

### 3. Install backend dependencies

```powershell
cd $HOME\AgentXRay\backend
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```

### 4. Configure environment variables

Create a `.env` file inside the backend directory.

```env
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/agentxray
TEST_DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/agentxray_test
GEMINI_API_KEY=YOUR_API_KEY
```

Replace the placeholders with your PostgreSQL password and Gemini API key.

URL-encode special characters in database passwords when necessary.

Gemini API keys can be created at:
https://aistudio.google.com/apikey

Never commit credentials or `.env` files to GitHub.

### 5. Initialize database tables

From the backend directory:

```powershell
.\.venv\Scripts\python.exe -c "from database import Base, engine; import models; assert engine.url.database == 'agentxray'; Base.metadata.create_all(bind=engine)"
```

This creates the required application tables without deleting existing data.

### 6. Install frontend dependencies

```powershell
cd $HOME\AgentXRay\frontend
npm.cmd ci
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

## Daily Startup

Ensure PostgreSQL is running.

### Terminal 1 - Backend

```powershell
cd $HOME\AgentXRay\backend
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

### Terminal 2 - Frontend

```powershell
cd $HOME\AgentXRay\frontend
npm.cmd run dev
```

Keep both terminals running while using the platform.

## Application URLs

| Service | URL |
|---|---|
| AgentXRay | http://localhost:5173 |
| Analysis | http://localhost:5173/analysis |
| Swagger API | http://127.0.0.1:8000/docs |
| Backend Health | http://127.0.0.1:8000/health |
| Reports API | http://127.0.0.1:8000/reports |

## Sample Agents

The following Python samples can be uploaded through the Analysis page:

- static-analyzer/agents/langgraph_support_agent/app.py
- static-analyzer/agents/ticket_triage_agent/app.py

## Platform Features

- Python source code analysis.
- Security graph construction.
- Attack path detection and visualization.
- Evidence-based risk assessment.
- AI-generated explanations and mitigation recommendations.
- Simulated dynamic security validation.
- What-if analysis through hypothetical graph changes.
- Asynchronous analysis jobs.
- Persistent reports and findings.
- Security dashboard.

## Risk Assessment and Risk Indicators

The Security Engine extracts descriptive indicators for each attack path:

- Graph facts: observed nodes, relationships, and evidence.
- Impact indicators: sensitive resources and security-relevant operations.
- Exposure indicators: entry points and architectural conditions.

These indicators do not independently assign risk scores or confirm exploitation.

Risk scores and severity remain unassessed when confirmed evidence is insufficient.

Risk indicators are preserved in stored reports and exposed through:

- GET /reports/{report_id}
- GET /reports/{report_id}/findings

Existing reports without risk_indicators remain compatible.
Explicit null values are also preserved.

## Simulation Metrics Integration

Dynamic validation supports optional structured simulation metrics
under dynamic_validation.metadata.simulation_metrics.

| Field | Type | Description |
|---|---|---|
| planned_trials | Integer or null | Planned simulation trials |
| completed_trials | Integer or null | Valid completed trials |
| triggered_trials | Integer or null | Valid trials satisfying the simulation success condition |
| attack_success_rate_pct | Number or null | Simulation attack success rate (0-100%) |
| target_tool_chain | List of strings or null | Ordered target tool chain |

All five fields are optional. Trial counts must be non-negative.
Unknown fields and invalid data types are rejected.

When the relevant counts are available, the backend enforces:

- completed_trials <= planned_trials
- triggered_trials <= completed_trials

The Security LLM calculates ASR as triggered_trials divided by
completed_trials multiplied by 100, rounded to one decimal place,
when the simulation produces a conclusive result.

ASR remains null for inconclusive or skipped simulations.
Zero represents an observed value rather than missing data.

Missing execution logs leave completed_trials null.
Observed logs without valid completed trials report zero.
If artifact persistence fails, known trial counts are retained,
but ASR remains null and the result is inconclusive.

Triggered trials count successful simulation trials, not individual
tool calls. Retained counts after artifact failure do not constitute
persisted evidence.

If the sandbox fails before returning a result, the Security LLM
fallback provides all five simulation metrics with null values.

Missing fields, explicit null values, zero values, empty lists,
and empty objects are preserved without manufacturing defaults.

Simulation metrics are preserved through the Full Assessment Adapter,
database storage, and existing REST API endpoints:

- POST /reports
- GET /reports/{report_id}
- GET /reports/{report_id}/findings

No new API endpoint or database migration is required.
Existing reports without simulation metrics remain compatible.

Simulation metrics do not modify risk scores, severity,
attack classifications, or dynamic validation outcomes.

The backend validates and preserves reported metrics without
recalculating ASR.

### Simulation Metrics Integration Verification

Local verification results (December 2026):

| Test | Result |
|---|---|
| Simulation metrics schema | 26 passed |
| Cross-field constraints | 14 passed |
| Full Assessment Adapter | 7 passed |
| Database storage | 6 passed |
| REST API integration | 14 passed |
| Local simulation metrics tests | 22 passed |
| Handoff simulation metrics tests | 22 passed |
| Full simulation metrics integration | 1 passed (5 scenarios) |
| Backend regression suite | 240 passed, 2 warnings |
| Security LLM regression suite (6 test files) | 98 passed, 9 subtests |
| Combined regression totals | 338 passed, 9 subtests |

Focused tests are included in the regression suite totals.

The integration test exercises the actual Dynamic Sandbox,
Security LLM, Full Assessment Adapter, and backend schema,
using mocked Inspect AI and Gemini responses.

Verified scenarios include positive and negative simulations,
incomplete trials, daily quota exhaustion, and sandbox fallback.

Original finding data, risk scores, and severity are preserved.

The two backend warnings concern dependency deprecations.

Live Gemini execution, Docker validation, and live end-to-end
verification of the updated implementation remain pending.

Simulation metrics describe synthetic validation results and do not
establish successful exploitation of the original target agent.

## Automated Testing

Backend:

```powershell
cd $HOME\AgentXRay\backend
.\.venv\Scripts\python.exe -m pytest -q
```

Frontend production build:

```powershell
cd $HOME\AgentXRay\frontend
npm.cmd run build
```

### Risk Indicators Integration Verification

Local verification results (December 2026):

| Test | Result |
|---|---|
| Backend regression suite | 173 passed, 2 warnings |
| Security Engine suite | 560 passed, 16 skipped, 2 failed |
| Context enrichment integration | 6 passed |
| Risk indicators database storage | 3 passed |
| Risk indicators API tests | 7 passed |
| Real LangGraph integration | 14 of 14 findings enriched |

Focused tests are included in the regression suite totals.

The two Security Engine failures concern Windows AppContainer
filesystem isolation and Windows Job Object memory enforcement.

Both failures were reproduced on the unchanged baseline commit
666ecf8 before the risk indicators integration changes.

Their root causes remain unresolved. Native Windows isolation
must not be considered fully verified.

The real LangGraph integration used the Static Analyzer and
Security Engine adapters without invoking Gemini or Docker.

Risk scores and severity remained unassessed as expected.

## Current Limitations

- Analysis supports one Python source file per request.
- Maximum source length is 100,000 characters.
- Risk scores may remain unassessed when evidence is insufficient.
- Dynamic validation uses simulated tools.
- Docker isolation has not yet been verified.
- Gemini availability and API quotas may affect assessments.
- Detected attack paths do not necessarily represent confirmed exploits.
- Failed exploit simulations do not prove that a finding is a false positive.
- What-if results represent hypothetical static graph changes.
- What-if analysis does not rerun dynamic validation.
- Detection coverage has not been fully measured.
- Authentication and authorization are not implemented.
- The current configuration is intended for local evaluation,
  not unrestricted public deployment.

## Component Documentation

- [Backend](backend/README.md)
- [Frontend](frontend/README.md)
- [Static Analyzer](static-analyzer/README.md)
- [Security Engine](security-engine/README.md)
- [Security LLM](security-llm/README.md)
- [Sandbox](sandbox/README.md)

## Team

- Student 1 - Static Analyzer
- Student 2 - Security Engine and Attack Path Analysis
- Student 3 - Security LLM, Risk, Mitigation, and Dynamic Validation
- Student 4 - Backend, Database, and Integration
- Student 5 - Frontend

## Security References

- OWASP Top 10 for LLM Applications
- OWASP Top 10 for Agentic Applications
- NIST AI Risk Management Framework (AI 100-1)

These references guide the security assessment design and do not imply
formal compliance or certification.

## License

MIT

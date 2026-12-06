# AgentXRay Backend

## Overview

The AgentXRay backend provides REST APIs, analysis orchestration,
input validation, PostgreSQL storage, background analysis jobs,
security graph retrieval, and What-if analysis.

The backend integrates the actual Static Analyzer, Security Engine,
Security LLM, and frontend components.

## Technologies

- Python 3.11
- FastAPI
- PostgreSQL
- SQLAlchemy
- Pydantic
- Uvicorn
- Pytest
- HTTPX

## Project Structure

| File | Responsibility |
|---|---|
| main.py | FastAPI application and REST endpoints |
| database.py | Database configuration and sessions |
| models.py | SQLAlchemy database models |
| schemas.py | Request and report validation |
| crud.py | Database operations |
| pipeline.py | Analysis pipeline orchestration |
| pipeline_factory.py | Actual component integration |
| analysis_tasks.py | Background analysis execution |
| static_analyzer_adapter.py | Static Analyzer integration |
| security_engine_adapter.py | Security Engine integration |
| security_llm_adapter.py | Finding enrichment and validation |
| security_llm_integration.py | Actual Security LLM integration |
| ai_explanation_schema.py | AI explanation validation |
| dynamic_validation_schema.py | Dynamic validation schemas |
| what_if_service.py | Hypothetical graph analysis |
| analysis_limiter.py | Concurrent analysis limits |
| rate_limit_middleware.py | API rate limiting |
| request_size_middleware.py | Request body size limits |
| demo_server.py | Isolated mock demonstration server |
| validate_samples.py | Sample report validation |
| requirements.txt | Python dependencies |
| samples/ | Sample JSON security reports |
| test_*.py | Automated backend tests |

## First-Time Setup

Run the following commands from Windows PowerShell.

### Install Dependencies

```powershell
cd $HOME\AgentXRay\backend
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```

### Configure PostgreSQL

Ensure PostgreSQL is installed and running.

Create two databases using pgAdmin or PostgreSQL tools:

- agentxray: Main application database.
- agentxray_test: Dedicated automated testing database.

### Environment Configuration

Create a `.env` file inside the backend directory.

```env
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/agentxray
TEST_DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/agentxray_test
GEMINI_API_KEY=YOUR_API_KEY
```

Replace the placeholders with your actual local credentials.

URL-encode special characters in database passwords when necessary.

Gemini API keys:
https://aistudio.google.com/apikey

Never commit `.env` files, API keys, or database credentials.

### Initialize Database Tables

This step is required for a fresh installation.

```powershell
.\.venv\Scripts\python.exe -c "from database import Base, engine; import models; assert engine.url.database == 'agentxray'; Base.metadata.create_all(bind=engine)"
```

The command creates missing application tables without deleting
existing records. It is not a database migration system.

Test database tables are initialized by the automated database tests.

## Running the Backend

Ensure PostgreSQL is running.

```powershell
cd $HOME\AgentXRay\backend
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

- API: http://127.0.0.1:8000
- Swagger: http://127.0.0.1:8000/docs
- Health: http://127.0.0.1:8000/health
- Reports: http://127.0.0.1:8000/reports

A successful health response alone does not verify database access.

Verify database connectivity and table initialization:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/reports"
```

A fresh database may return an empty report list.

## Database Architecture

| Table | Responsibility |
|---|---|
| reports | Stores assessment reports and original report data |
| findings | Stores individual security findings |
| analysis_jobs | Tracks background analysis jobs |

The backend uses PostgreSQL JSONB fields to preserve structured
assessment data, evidence, attack paths, and enrichment results.

The complete report is preserved in `reports.raw_report`.

AI explanations, dynamic validation results, and original analysis
snapshots are stored within the report data.

Findings are associated with their parent report and have unique
finding identifiers within that report.

## REST API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | / | Backend status |
| GET | /health | Health check |
| POST | /reports | Create a security report |
| GET | /reports | Retrieve stored reports |
| GET | /reports/{report_id} | Retrieve a specific report |
| GET | /reports/{report_id}/findings | Retrieve report findings |
| POST | /analyze | Execute synchronous analysis |
| POST | /analysis-jobs | Start background analysis |
| GET | /analysis-jobs/{job_id} | Retrieve analysis job status |
| GET | /reports/{report_id}/graph | Retrieve the original security graph |
| POST | /reports/{report_id}/what-if | Simulate hypothetical graph changes |

Interactive API documentation is available through Swagger.

## Analysis Pipeline

```text
Python Source Code
        |
        v
Backend API
        |
        v
Static Analyzer
        |
        v
Security Engine
        |
        v
Security LLM and Dynamic Validation
        |
        v
Report Validation
        |
        v
PostgreSQL Database
        |
        v
Frontend Dashboard
```

The pipeline coordinates the actual project components through
dedicated adapters.

### Static Analyzer Integration

The Static Analyzer adapter processes a single Python source file
and produces structured AgentAnalysis data.

The supported analysis schema version is 1.2.0.

### Security Engine Integration

The Security Engine builds the security graph, applies detection
rules, identifies attack paths, and assesses risk when sufficient
evidence is available.

Risk scores and severity remain unassessed when required evidence
is missing.

The original analysis snapshot is preserved for graph retrieval
and What-if analysis.

### Security LLM Integration

The Security LLM enriches findings with:

- Security explanations.
- Attack scenarios.
- Mitigation recommendations.
- OWASP mapping.
- Dynamic validation results.

The FullAssessmentAdapter validates enrichment responses and
preserves the original input report.

Valid failed or inconclusive dynamic assessments are retained
without discarding the entire report.

Malformed assessment responses are rejected.

Dynamic validation does not automatically override the Security
Engine risk score.

## Analysis Request

Both synchronous and background analysis endpoints accept:

```json
{
    "source_code": "print('Hello')"
}
```

Input validation requires:

- A non-empty source code string.
- No whitespace-only submissions.
- A maximum of 100,000 characters.
- No unexpected request fields.

The current API supports single-file Python source analysis.

## Background Analysis

Submit an analysis job:

```text
POST /analysis-jobs
```

Example response (HTTP 202):

```json
{
    "job_id": "550e8400-e29b-41d4-a716-446655440000",
    "status": "PENDING"
}
```

Retrieve job status:

```text
GET /analysis-jobs/{job_id}
```

### Job Lifecycle

```text
PENDING
   |
   v
RUNNING
   |
   +----> COMPLETED
   |
   +----> FAILED
```

| Status | Description |
|---|---|
| PENDING | Job created and awaiting execution |
| RUNNING | Analysis in progress |
| COMPLETED | Report generated and stored |
| FAILED | Analysis failed |

The frontend polls the job status and retrieves the report using
the returned report identifier after completion.

A completed job does not imply that every dynamic test succeeded.

### Transaction Handling

Report storage and the final COMPLETED job update are performed
within the same database transaction.

If an error occurs before commit, the transaction is rolled back
and the backend attempts to mark the job as FAILED.

Background tasks run inside the application process using FastAPI
BackgroundTasks and separate database sessions.

### Background Job Recovery

On startup, interrupted PENDING and RUNNING jobs are marked as FAILED with an error message and completion timestamp. Existing completed jobs, failed jobs, and stored reports are preserved.

Interrupted jobs must be submitted again. Recovery requires a single backend process per database. Stop the previous instance before restarting. Multiple workers are not supported.

## Dynamic Validation Contract

| Field | Description |
|---|---|
| schema_version | Dynamic validation schema version 1.2.0 |
| run_id | Execution identifier |
| test_id | Test identifier |
| target_agent | Target agent label |
| execution | Execution status and timestamps |
| attack | Attack category, outcome, and description |
| evidence | Structured evidence records |
| metadata | Execution environment and framework information |

Execution statuses:

- COMPLETED
- FAILED

Attack outcomes:

- EXPLOIT_CONFIRMED
- EXPLOIT_FAILED
- INCONCLUSIVE

The dynamic_assessment_summary field records the overall
assessment status and result counts.

Schema validation checks response structure and allowed values.
It does not independently establish evidence authenticity or
Docker isolation.

Dynamic tests currently use simulated tools.

A failed exploit simulation does not establish that a finding
is a false positive.

## What-if Analysis

What-if analysis evaluates hypothetical security graph changes
without modifying the stored original assessment.

### Graph Retrieval

```text
GET /reports/{report_id}/graph
```

Returns the original graph nodes and relationships.

### Simulation

```text
POST /reports/{report_id}/what-if
```

Illustrative request:

```json
{
    "change_id": "example-change",
    "description": "Remove a privileged tool",
    "removed_nodes": ["example-node-id"]
}
```

The node identifier must exist in the selected report graph.

Supported operations:

- Remove existing graph nodes.
- Remove existing graph relationships.

The backend evaluates the original and modified graphs using
the Security Engine.

The response includes:

- Before and after finding counts.
- Removed, retained, and newly detected finding paths.
- Finding counts grouped by security category.
- Assessment limitations.

Each simulation uses the original stored graph.

The stored report is not modified.

Older reports without an original analysis snapshot return
HTTP 409 for graph retrieval and What-if analysis.

What-if analysis is hypothetical static analysis. It does not
modify the original Python source code, rerun dynamic tests,
or prove that a vulnerability has been fixed.

## API Protection

The backend implements input validation and resource controls
to reduce accidental misuse and excessive requests.

### Request Limits

| Control | Limit |
|---|---|
| Source code length | 100,000 characters |
| Analysis request body | 1 MiB |
| Report submission body | 10 MiB |
| Concurrent analyses | 2 per application process |
| What-if changes | 1 to 20 per request |

### Rate Limits

| Request | Limit per IP |
|---|---|
| GET requests | 120 per minute |
| POST /analyze | 5 per minute |
| POST /analysis-jobs | 5 per minute |
| POST /reports | 20 per minute |
| POST What-if | 5 per minute |

Rate limits and concurrency controls are process-local.

### Common Error Responses

| Status | Description |
|---|---|
| 404 | Requested report or job does not exist |
| 409 | Required original analysis snapshot is unavailable |
| 413 | Request body exceeds the configured limit |
| 422 | Invalid request or unsupported graph change |
| 429 | Rate limit exceeded |
| 500 | Internal processing or storage failure |
| 503 | Pipeline unavailable or analysis capacity exhausted |

## Frontend Integration and CORS

Default allowed origins:

- http://localhost:3000
- http://localhost:5173

Optional backend environment configuration:

```env
CORS_ORIGINS=http://localhost:3000,http://localhost:5173
```

Restart the backend after changing its configuration.

Allowed methods: GET and POST.

Allowed headers: Content-Type and Authorization.

Credentials are disabled.

CORS does not replace authentication or authorization.

## Automated Testing

Run the backend test suite:

```powershell
cd $HOME\AgentXRay\backend
.\.venv\Scripts\python.exe -m pytest -q
```

### Test Coverage

- REST API operations.
- Report and finding validation.
- Database storage and retrieval.
- Test database isolation.
- Analysis pipeline orchestration.
- Background analysis jobs.
- Transaction rollback.
- Security Engine integration.
- Security LLM adapter behavior.
- Dynamic validation schemas.
- CORS configuration.
- Request and concurrency controls.
- Graph retrieval.
- What-if analysis.
- Original analysis preservation.

Automated database tests use agentxray_test.

The main application database must not be used as the test database.

### Verified Backend Regression Results

Test date: December 5, 2026.

Tested integration commit: ecef5b6.

```text
109 passed, 2 warnings
```

These results apply to the tested backend revision.

Latest local regression test (December 6, 2026):

**163 passed, 2 warnings in 13.88s.**

Includes two new background job recovery tests using the dedicated test database. Recovery after actual forced process termination remains to be verified.

Automated backend tests do not independently establish full
detection coverage, live exploit validity, or Docker isolation.

## Local Integration Verification

A local assessment of the LangGraph support agent produced:

| Metric | Result |
|---|---|
| Report ID | 15 |
| Stored findings | 14 |
| Unique finding identifiers | 14 |
| Graph nodes | 11 |
| Unique graph node identifiers | 11 |
| Graph relationships | 11 |
| Completed dynamic assessments | 14 |
| Failed dynamic executions | 0 |
| Inconclusive dynamic assessments | 0 |
| Confirmed exploits | 0 |
| Risk assessment | Insufficient data |
| Detection coverage | NOT_MEASURED |

All 14 dynamic attack outcomes were EXPLOIT_FAILED.

These results describe one local assessment, not guaranteed
results for future analyses.

The report identifier is local to the tested database.

## Isolated Mock Demonstration Server

```powershell
.\.venv\Scripts\python.exe -m uvicorn demo_server:app --port 8001
```

The demonstration server uses mock analysis components and
the dedicated test database.

It does not perform actual security analysis and is separate
from the main application.

## Troubleshooting

### Database Tables Do Not Exist

If the reports endpoint returns HTTP 500 and the backend reports
an UndefinedTable error, verify the database configuration and
execute the database initialization command.

### Frontend Network Error

Verify that:

- PostgreSQL is running.
- The backend server is running.
- Database tables have been initialized.
- The reports endpoint responds successfully.
- The frontend API base URL matches the backend URL.
- The frontend origin is allowed by CORS.

### Gemini API Errors

Verify the API key and available API quota.

External service availability and rate limits may affect
assessment completion.

### What-if Returns HTTP 409

Run a new source code analysis to generate a report containing
the original analysis snapshot.

## Current Limitations

- Single-file Python analysis.
- Risk assessment depends on available evidence.
- Detection coverage has not been fully measured.
- Dynamic validation uses simulated tools.
- Docker isolation has not been independently verified.
- Dynamic execution completion does not establish exploit success.
- AI-generated explanations require review against source evidence.
- What-if analysis supports hypothetical graph removals.
- What-if analysis does not rerun dynamic validation.
- Background jobs are not backed by a persistent task queue.
- Full database outage recovery and production load behavior
  have not been verified.
- Authentication and resource-level authorization are not implemented.
- Rate limits and concurrency controls are process-local.
- Direct report submissions are not independently verified
  security assessments.
- The backend is intended for controlled local evaluation,
  not unrestricted public deployment.

## Related Documentation

- [Project Setup](../README.md)
- [Frontend](../frontend/README.md)
- [Static Analyzer](../static-analyzer/README.md)
- [Security Engine](../security-engine/README.md)
- [Security LLM](../security-llm/README.md)
- [Sandbox](../sandbox/README.md)

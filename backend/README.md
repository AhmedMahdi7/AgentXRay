# AgentXRay Backend

## Overview

The backend of AgentXRay provides REST API services
for receiving, validating, storing, and retrieving
AI Agent security assessment reports and findings.

It provides an analysis orchestration pipeline
designed to coordinate the Static Analyzer,
Security Engine, and Security LLM.

The backend supports both synchronous analysis
and background analysis with job status tracking.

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

- main.py: REST API endpoints.
- database.py: Database connection and configuration.
- models.py: Database models.
- schemas.py: Data validation schemas.
- crud.py: Database operations.
- pipeline.py: Analysis pipeline orchestration.
- analysis_tasks.py: Background analysis execution.
- security_llm_adapter.py: SecurityLLMAdapter and FullAssessmentAdapter.
- dynamic_validation_schema.py: Dynamic validation response schemas.
- demo_server.py: Isolated mock analysis demonstration server.
- samples/: Sample JSON security reports.
- validate_samples.py: Sample validation.
- test_storage.py: Database storage tests.
- test_api.py: Automated API tests.
- test_pipeline.py: Analysis pipeline tests.
- test_security_llm_adapter.py: Security LLM adapter tests.
- test_dynamic_validation_schema.py: Dynamic validation schema tests.
- test_full_assessment_adapter.py: Full assessment adapter tests.
- test_cors.py: CORS configuration tests.
- requirements.txt: Project dependencies.
- .env: Local environment configuration.
- .env.example: Environment configuration template.
- .gitignore: Git exclusion rules.

## Installation

Create and activate a virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

## Database Configuration

Create two PostgreSQL databases:

- agentxray: Main application database.
- agentxray_test: Dedicated testing database.

Create a .env file in the backend directory
using .env.example as a template:

```env
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/agentxray
TEST_DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/agentxray_test
```

Replace YOUR_PASSWORD with your local PostgreSQL
password in the .env file only.

Never commit the .env file, database credentials,
or API keys.

Create the main database tables:

```powershell
python -c "from database import Base, engine; import models; assert engine.url.database == 'agentxray'; Base.metadata.create_all(bind=engine)"
```

For existing installations, create the analysis
jobs table if it does not already exist:

```powershell
python -c "from database import engine; from models import AnalysisJob; assert engine.url.database == 'agentxray'; AnalysisJob.__table__.create(bind=engine, checkfirst=True)"
```

Test database tables are created automatically
when the automated database tests are executed.

### Database Tables

| Table | Description |
|-------|-------------|
| reports | Stores security assessment reports |
| findings | Stores individual security findings |
| analysis_jobs | Tracks background analysis operations |

## Running the Backend

```powershell
uvicorn main:app --reload
```

API URL:
http://127.0.0.1:8000

Swagger Documentation:
http://127.0.0.1:8000/docs

### Isolated Demo Server

```powershell
.\.venv\Scripts\python.exe -m uvicorn demo_server:app --port 8001
```

The demo uses mock analysis stages and the dedicated test database.
It is separate from the main application and does not perform real security
analysis. It is intended for local demonstration only.

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | / | Backend status |
| GET | /health | Health check |
| POST | /reports | Create a security report |
| GET | /reports | Retrieve reports with pagination |
| GET | /reports/{report_id} | Retrieve a specific report |
| GET | /reports/{report_id}/findings | Retrieve report findings |
| POST | /analyze | Execute synchronous analysis |
| POST | /analysis-jobs | Start background analysis |
| GET | /analysis-jobs/{job_id} | Retrieve analysis job status |

## Analysis Pipeline

The AnalysisPipeline class coordinates the analysis
stages through a unified workflow.

### Intended System Workflow

```text
Frontend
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
Security LLM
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

Each analysis component is designed to be supplied
to the pipeline independently.

The pipeline passes the output of each stage
to the next stage and validates the final report
before database storage.

If an analysis stage fails, the pipeline stops
and identifies the failed stage.

The pipeline orchestration and API workflow
have been tested using mock components.

Integration with the actual analysis components
is still pending.

## Security LLM Adapter

The SecurityLLMAdapter is designed to enrich
individual security findings with AI-generated
security explanations.

The adapter supports:

- Prompt generation.
- LLM invocation.
- Response parsing.
- AI explanation validation.
- Rejection of invalid or empty responses.
- Rejection of known parser fallback responses.
- Preservation of the original input report.

The adapter has been tested using mock components.
Live LLM integration and dynamic sandbox integration
are still pending.

## Full Assessment Adapter

The FullAssessmentAdapter accepts an injected `run_full_assessment` callable
and invokes it once per finding. It validates `ai_explanation` and
`dynamic_validation`, preserves the original finding fields, and validates
the enriched report before storage. The input report is not modified.

The current provisional failure policy rejects the entire assessment when
an assessment returns an error, invalid data, FAILED execution, or an
INCONCLUSIVE attack outcome. Empty findings require no assessment calls.

### Dynamic Validation Contract

| Field | Description |
|---|---|
| schema_version | Currently 1.2.0 |
| run_id, test_id | Execution and test identifiers |
| target_agent | Target agent label |
| execution | Status and start/completion timestamps |
| attack | Category, outcome, and description |
| evidence | List of evidence records |
| metadata | Environment, agent version, and test framework |

Execution status: `COMPLETED` or `FAILED`.

Attack outcome: `EXPLOIT_CONFIRMED`, `EXPLOIT_FAILED`, or `INCONCLUSIVE`.

Each evidence record contains `evidence_id`, `type`, `description`,
`artifact_reference`, and `timestamp`. The schema validates structure and
allowed status values, not timestamp semantics or evidence authenticity.
The contract and failure policy remain subject to team agreement.

### Storage and Findings Retrieval

The complete enriched report is preserved in `reports.raw_report` (JSONB).
No additional database columns are required for `ai_explanation` or
`dynamic_validation`. The findings endpoint combines existing relational
finding fields with these optional fields from the stored report, matched
by `finding_id`. Older reports without enrichment remain supported.

- `GET /reports/{report_id}` returns the complete stored report.
- `GET /reports/{report_id}/findings` returns finding records with enrichment when present.

The adapter validates enrichment generated through the analysis pipeline.
Direct `POST /reports` submissions do not currently enforce the dedicated
nested enrichment schemas.

Live Gemini calls, real agent testing, and Docker execution are not verified.

## Synchronous Analysis API

### Request

POST /analyze

```json
{
    "source_code": "print('Hello')"
}
```

### Input Validation

The following validation rules apply to both
synchronous and background analysis requests:

- Source code is required.
- Source code must be a string.
- Empty source code is rejected.
- Whitespace-only source code is rejected.
- Maximum source code length is 100,000 characters.
- Unexpected request fields are rejected.

### Successful Response

HTTP 201 Created

Example response:

```json
{
    "message": "Analysis completed successfully",
    "report_id": 1,
    "findings_count": 5
}
```

The report ID and findings count depend on
the stored analysis report.

### Error Responses

| Status Code | Description |
|-------------|-------------|
| 422 | Invalid request when the pipeline dependency is available |
| 500 | Analysis stage or report validation failure |
| 503 | Analysis pipeline is not configured |

## Background Analysis API

Background analysis allows the frontend to submit
an analysis request without waiting for the entire
analysis workflow to finish.

The implementation uses FastAPI BackgroundTasks
and a separate database session for task execution.

### Start an Analysis Job

POST /analysis-jobs

Request:

```json
{
    "source_code": "print('Hello')"
}
```

Response: HTTP 202 Accepted

```json
{
    "job_id": "550e8400-e29b-41d4-a716-446655440000",
    "status": "PENDING"
}
```

The job ID is generated automatically.

### Retrieve Job Status

GET /analysis-jobs/{job_id}

Example response: HTTP 200 OK

```json
{
    "job_id": "550e8400-e29b-41d4-a716-446655440000",
    "status": "COMPLETED",
    "report_id": 1,
    "error_message": null,
    "created_at": "2026-12-02T18:00:00Z",
    "started_at": "2026-12-02T18:00:01Z",
    "completed_at": "2026-12-02T18:00:15Z"
}
```

The values above are illustrative examples.

### Job Status Values

| Status | Description |
|--------|-------------|
| PENDING | Job created and awaiting execution |
| RUNNING | Analysis is in progress |
| COMPLETED | Analysis completed and report stored |
| FAILED | Analysis failed |

### Job Lifecycle

```text
PENDING
    |
    v
RUNNING
    |
    +------> COMPLETED
    |
    +------> FAILED
```

### Frontend Integration Workflow

1. Submit source code using POST /analysis-jobs.
2. Receive and store the returned job_id.
3. Poll GET /analysis-jobs/{job_id}.
4. Continue polling while the status is PENDING or RUNNING.
5. If COMPLETED, retrieve the report using report_id.
6. If FAILED, display the returned error_message.
7. Stop polling when a terminal status is reached.

Retrieve the completed report using:

GET /reports/{report_id}

Retrieve its findings using:

GET /reports/{report_id}/findings

### Error Handling

| Status Code | Description |
|-------------|-------------|
| 404 | Requested analysis job does not exist |
| 422 | Invalid request when the pipeline dependency is available |
| 503 | Analysis pipeline is not configured |

Failures occurring during background execution
are recorded in the job status as FAILED.

A successfully retrieved failed job returns
HTTP 200 with its failure status and error message.

### Database Transaction Handling

Report storage and the final COMPLETED job update
are performed within the same database transaction.

If an error occurs before the transaction is
committed, the backend rolls back the transaction
and attempts to mark the job as FAILED.

The rollback behavior has been verified using
a simulated failure before transaction commit.

### Current Limitations

- Background tasks execute within the application process.
- Jobs are not guaranteed to resume after a server restart.
- No external persistent task queue is implemented.
- Job status is retrieved through polling, not WebSockets.
- Actual server responsiveness under load has not been verified.
- Full database outage recovery has not been verified.
- Authentication and job-level access control are not implemented.
- Actual analysis component integration is pending.
- Docker-based dynamic sandbox execution has not been verified.

Both analysis submission endpoints currently return
HTTP 503 for valid requests until the actual
analysis pipeline components are configured.

## Testing

Run all automated tests:

```powershell
python -m pytest -v .
```

Alternatively, run tests directly using the
virtual environment Python interpreter:

```powershell
.\.venv\Scripts\python.exe -m pytest -v .
```

### Test Database Isolation

- Automated database tests use agentxray_test.
- FastAPI dependency overrides redirect API database sessions.
- Background tasks use an overridden test session factory.
- Storage tests use a separate SQLAlchemy session.
- Safety checks reject unsafe test database configurations.
- Required sample reports are created automatically.
- Tests do not require pre-existing sample reports.

### API Testing

- Backend status and health checks.
- Report creation and retrieval.
- Findings retrieval.
- Report-not-found handling.
- Invalid report rejection.
- Successful synchronous analysis.
- Unconfigured pipeline handling.
- Analysis pipeline failure handling.
- Invalid analysis input rejection.
- Successful background analysis.
- Background analysis failure handling.
- Atomic transaction rollback.
- Analysis job-not-found handling.
- Invalid background analysis input rejection.
- Unconfigured background pipeline handling.

### Pipeline Testing

- Successful execution of analysis stages.
- Static Analyzer failure handling.
- Security Engine failure handling.
- Security LLM failure handling.
- Invalid final report rejection.

### Security LLM Adapter Testing

- Successful finding enrichment.
- Original report preservation.
- Empty findings handling.
- Invalid LLM response rejection.
- LLM failure handling.
- Parser fallback rejection.
- Empty response rejection.

### Dynamic Validation and Full Assessment Testing

- Valid dynamic response and allowed execution/outcome values.
- Rejection of invalid status, outcome, missing fields, and invalid evidence type.
- Successful enrichment and preservation of the input report.
- Rejection of assessment errors, invalid dynamic responses, failed execution,
  and inconclusive outcomes.
- Empty findings handling.
- JSONB storage and retrieval of enriched reports and evidence.
- Enriched findings API retrieval.

### Mocked Backend Integration Test

`test_full_assessment_background_integration` verifies the workflow from
`POST /analysis-jobs` through the background task, AnalysisPipeline,
FullAssessmentAdapter, PostgreSQL test database, job completion, and report
and findings retrieval. It also checks component invocation and per-finding
results. The analyzer, engine, and assessment callable are mocked; the
backend orchestration, validation, storage, and API are exercised.

This is not a live Gemini, Docker, or frontend integration test.

### Latest Test Results

| Test Category | Passed | Failed |
|---------------|--------|--------|
| API Tests | 28 | 0 |
| CORS Tests | 4 | 0 |
| Pipeline Tests | 5 | 0 |
| Security LLM Adapter Tests | 7 | 0 |
| Dynamic Validation Schema Tests | 6 | 0 |
| Full Assessment Adapter Tests | 7 | 0 |
| Storage Tests | 2 | 0 |
| Total | 59 | 0 |

The last full suite output inspected showed 58 passed and 2 warnings
in 2.31 seconds. The additional integration test passed independently
in 0.69 seconds with 2 warnings. The table combines these verified results;
the subsequent full-suite output was not supplied for independent review.

The warnings are related to dependency deprecations
and did not cause test failures.

The successful tests verify the implemented backend
functionality and mocked analysis workflows.

They do not represent full end-to-end testing
with the actual analysis components.

### Database Isolation Verification

During the previous database isolation verification:

- Four test reports were stored in agentxray_test.
- The main database findings count remained unchanged at 22.
- Test database isolation was verified through pgAdmin.

Test reports are retained in the testing database
and may accumulate after repeated test runs.

### Main Database Verification

The main database was checked before and after
creating the analysis_jobs table.

| Table | Before | After |
|-------|--------|-------|
| reports | 3 | 3 |
| findings | 22 | 22 |
| analysis_jobs | Not created | 0 |

The new table was created successfully.
The existing report and finding counts remained unchanged.

## Current Status

- Core backend report operations implemented.
- PostgreSQL connection established.
- JSON report validation implemented.
- Report and findings storage implemented.
- REST API endpoints implemented.
- Dedicated test database configured.
- Test database isolation verified.
- Analysis pipeline orchestration implemented.
- Synchronous analysis API implemented.
- Security LLM adapter implemented and mock-tested.
- Background analysis API implemented.
- Analysis job status tracking implemented.
- Atomic transaction rollback tested.
- Main database analysis jobs table created.
- Dynamic validation schema and full assessment adapter implemented and mock-tested.
- Enriched report storage and findings retrieval verified.
- Mocked background integration test passed.
- 59 tests passed across the verified full suite and additional individual test.

## Remaining Work

- Integration with the actual Static Analyzer.
- Integration with the actual Security Engine.
- Integration with the actual Security LLM.
- Dynamic sandbox integration and Docker verification.
- Verification of data contracts between components.
- Configuration of the actual analysis pipeline.
- Secure API key configuration.
- Authentication and access control.
- Frontend integration.
- End-to-end integration testing.
- Evaluation of persistent background job execution.
- Production readiness and security testing.

## Frontend Integration (CORS)

The backend supports configurable Cross-Origin Resource
Sharing (CORS) for frontend integration.

Default allowed origins:

- http://localhost:3000
- http://localhost:5173

To customize the allowed origins, set the following
environment variable in the backend `.env` file:

```env
CORS_ORIGINS=http://localhost:3000,http://localhost:5173
```

CORS configuration:

- Allowed methods: GET and POST.
- Allowed headers: Content-Type and Authorization.
- Credentials: Disabled.
- Allowed origins: Configurable through environment variables.

Restart the backend after changing the configuration.

### CORS Testing

Four automated tests verify:

- Allowed origins.
- Disallowed origins.
- Allowed preflight requests.
- Disallowed preflight requests.

See Latest Test Results for the consolidated test status.

The actual frontend integration is pending.
CORS does not replace authentication or authorization.

## Real Security Engine Integration

The backend integrates with the actual Security Engine
through `security_engine_adapter.py`.

### Integration Flow

AgentAnalysis JSON → Security Engine Adapter →
Security Engine → ReportSchema → PostgreSQL → REST API

### Verified Integration Results

- Real Security Engine execution: successful.
- Input schema version: 1.2.0.
- Generated report version: 1.2.
- Generated findings: 12.
- Analysis complete: False.
- Detection coverage: NOT_MEASURED.
- Report schema validation: successful.
- PostgreSQL storage: successful.
- Report and findings API retrieval: HTTP 200.
- AnalysisPipeline integration test: passed.
- Backend test suite: 99 passed, 2 warnings.

### Integration Test

Run from the backend directory:

```powershell
.\.venv\Scripts\python.exe -m pytest -v test_security_engine_integration.py
```

### Current Limitations

- The integration uses a sample JSON input.
- Input schema version 1.0 is not supported.
- Static Analyzer and Security LLM are not yet
  connected to the real analysis pipeline.
- Full end-to-end system integration remains pending.
- Findings represent detected security conditions,
  not necessarily confirmed vulnerabilities.
## Real Security LLM Integration

The backend integrates the Security LLM component through
security_llm_integration.py and FullAssessmentAdapter.

### Verified Results

- Gemini API connection successful.
- Real Security Engine finding processed successfully.
- Dynamic validation completed.
- Enriched report stored in PostgreSQL test database.
- Report and findings APIs returned HTTP 200.
- AI explanation and dynamic validation data preserved.
- All 99 backend tests passed.

### Compatibility Fixes

- Removed unsupported sandbox_env argument.
- Pinned agent-client-protocol to version 0.12.1.

### Current Limitations

- Live integration verified using one finding.
- Intermittent dynamic execution failures observed.
- Docker isolation has not been verified.
- Dynamic tests use simulated tools.
- Full pipeline integration awaits the Static Analyzer.

## Full Backend Integration

The backend now integrates the actual project components:

- Static Analyzer
- Security Engine
- Security LLM and Dynamic Validation
- PostgreSQL storage
- FastAPI endpoints and background analysis jobs

### Verification Results

- Automated backend tests: 100 passed.
- Analysis job submission: HTTP 202.
- Analysis job status: COMPLETED.
- Report retrieval: HTTP 200.
- Findings retrieval: HTTP 200.
- Total findings persisted: 12.
- Completed dynamic assessments: 7.
- Failed dynamic assessments: 5.
- Dynamic assessment status: PARTIAL.

### Failure Handling

Valid failed or inconclusive dynamic assessments are preserved
without discarding the entire security report.

Malformed assessment responses are rejected.

The dynamic_assessment_summary field describes the overall
dynamic assessment status and result counts.

### Known Limitations

- Intermittent Security LLM assessment failures remain unresolved.
- Docker isolation has not been verified.
- Dynamic tests use simulated tools.
- The source-code API currently supports single-file Python analysis.
- A completed analysis job does not imply that all dynamic tests succeeded.


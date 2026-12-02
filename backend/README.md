# AgentXRay Backend

## Overview

The backend of AgentXRay provides REST API services
for receiving, validating, storing, and retrieving
AI Agent security assessment reports and findings.

It also provides an analysis orchestration pipeline
designed to coordinate the Static Analyzer,
Security Engine, and Security LLM as a unified
analysis workflow.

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
- samples/: Sample JSON security reports.
- validate_samples.py: Sample validation.
- test_storage.py: Automated database storage and retrieval test.
- test_api.py: Automated API tests.
- test_pipeline.py: Automated analysis pipeline tests.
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

Create a .env file in the project root using
.env.example as a template:

```env
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/agentxray
TEST_DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/agentxray_test
```

Replace YOUR_PASSWORD with your local PostgreSQL
password in the .env file only.

Never commit the .env file or database credentials.

Create the main database tables:

```powershell
python -c "from database import Base, engine; import models; Base.metadata.create_all(bind=engine)"
```

Test database tables are created automatically
when the automated tests are executed.

## Running the Backend

```powershell
uvicorn main:app --reload
```

API URL:
http://127.0.0.1:8000

Swagger Documentation:
http://127.0.0.1:8000/docs

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | / | Backend status |
| GET | /health | Health check |
| POST | /reports | Create a security report |
| GET | /reports | Retrieve reports with pagination |
| GET | /reports/{report_id} | Retrieve a specific report |
| GET | /reports/{report_id}/findings | Retrieve report findings |
| POST | /analyze | Start the unified analysis workflow |

## Analysis Pipeline

The AnalysisPipeline class coordinates the analysis
stages through a unified workflow.

### Intended System Workflow

```text
Frontend
    |
    v
Backend API (POST /analyze)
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

## Analysis API

### Request

POST /analyze

```json
{
    "source_code": "print('Hello')"
}
```

### Input Validation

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
| 422 | Invalid analysis request when the pipeline dependency is available |
| 500 | Analysis stage or report validation failure |
| 503 | Analysis pipeline is not configured |

The /analyze endpoint currently returns HTTP 503
for valid requests until the actual pipeline
components are configured.

## Testing

Run all automated tests:

```powershell
python -m pytest -v
```

Alternatively, run tests directly using the
virtual environment Python interpreter:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### Test Database Isolation

- Automated database tests use the dedicated agentxray_test database.
- FastAPI dependency overrides redirect API database sessions.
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
- Successful analysis workflow using mock components.
- Unconfigured pipeline handling.
- Analysis pipeline failure handling.
- Invalid analysis input rejection.

### Pipeline Testing

- Successful execution of the analysis stages.
- Static Analyzer failure handling.
- Security Engine failure handling.
- Security LLM failure handling.
- Invalid final report rejection.

### Latest Test Results

| Test Category | Passed | Failed |
|---------------|--------|--------|
| API Tests | 16 | 0 |
| Pipeline Tests | 5 | 0 |
| Storage Tests | 1 | 0 |
| Total | 22 | 0 |

- Total tests: 22
- Passed: 22
- Failed: 0
- Success rate: 100%
- Deprecation warnings: 2
- Execution time: 2.70 seconds

The warnings are related to dependency deprecations
and did not cause test failures.

The successful tests verify the implemented backend
functionality and mocked analysis workflow.
They do not represent full end-to-end testing
with the actual analysis components.

### Database Isolation Verification

During the previous database isolation verification:

- Four test reports were stored in agentxray_test.
- The main database findings count remained unchanged at 22.
- Test database isolation was verified through pgAdmin.

Note: Test reports are retained in the testing database
and may accumulate after repeated test runs.

## Current Status

- Backend implementation completed for core report operations.
- PostgreSQL connection established.
- JSON report validation implemented.
- Report and findings storage implemented.
- REST API endpoints implemented.
- Dedicated test database configured.
- API and storage tests isolated from the main database.
- Test database isolation verified.
- Analysis pipeline orchestration implemented.
- Unified analysis API endpoint implemented.
- Analysis request validation implemented.
- Pipeline error handling implemented.
- Mock-based analysis workflow tested successfully.
- All 22 automated tests passed.

## Remaining Work

- Integration with the actual Static Analyzer.
- Integration with the actual Security Engine.
- Integration with the actual Security LLM.
- Verification of data contracts between components.
- Configuration of the production analysis pipeline.
- Frontend integration.
- End-to-end integration testing.
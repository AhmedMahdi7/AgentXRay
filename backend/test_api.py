import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from database import Base, get_test_engine
from main import create_app, get_db, get_session_factory
@pytest.fixture(autouse=True)
def isolate_real_pipeline(monkeypatch):

    def unavailable_pipeline():
        raise RuntimeError("Pipeline disabled during API tests")

    monkeypatch.setattr(
        "pipeline_factory.create_analysis_pipeline",
        unavailable_pipeline
    )


@pytest.fixture
def client():
    test_app = create_app(recover_jobs=False)
    test_engine = get_test_engine()

    try:
        Base.metadata.create_all(bind=test_engine)

        TestSessionLocal = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=test_engine
        )

        def override_get_db():
            db = TestSessionLocal()
            try:
                yield db
            finally:
                db.close()

        test_app.dependency_overrides[get_db] = override_get_db

        test_app.dependency_overrides[get_session_factory] = (
            lambda: TestSessionLocal
        )

        with TestClient(test_app) as test_client:
            yield test_client

    finally:
        test_app.dependency_overrides.clear()
        test_engine.dispose()



@pytest.fixture
def sample_data():
    file = (
        Path(__file__).parent
        / "samples"
        / "devops_agent_final_report.json"
    )

    return json.loads(
        file.read_text(encoding="utf-8-sig")
    )


@pytest.fixture
def report_id(client, sample_data):
    response = client.post("/reports", json=sample_data)
    assert response.status_code == 201
    return response.json()["report_id"]


def test_root(client):
    response = client.get("/")
    assert response.status_code == 200


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_get_reports(client):
    response = client.get("/reports")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_get_report(client, report_id):
    response = client.get(f"/reports/{report_id}")
    assert response.status_code == 200


def test_get_findings(client, report_id, sample_data):
    response = client.get(f"/reports/{report_id}/findings")
    assert response.status_code == 200
    assert len(response.json()) == sample_data["findings_count"]


def test_report_not_found(client):
    response = client.get("/reports/99999")
    assert response.status_code == 404


def test_invalid_report(client):
    response = client.post("/reports", json={})
    assert response.status_code == 422


def test_create_report(client, sample_data):
    response = client.post("/reports", json=sample_data)
    assert response.status_code == 201

    report_id = response.json()["report_id"]

    saved = client.get(f"/reports/{report_id}")
    assert saved.status_code == 200
    assert saved.json() == sample_data

    findings = client.get(f"/reports/{report_id}/findings")
    assert findings.status_code == 200
    assert len(findings.json()) == sample_data["findings_count"]

def test_analyze_success(client, sample_data):
    from unittest.mock import Mock
    from main import get_pipeline
    from pipeline import AnalysisPipeline

    analyzer = Mock(return_value={"nodes": [], "relationships": []})
    engine = Mock(return_value={"findings": []})
    llm = Mock(return_value=sample_data)

    pipeline = AnalysisPipeline(analyzer, engine, llm)

    client.app.dependency_overrides[get_pipeline] = lambda: pipeline

    try:
        response = client.post(
            "/analyze",
            json={"source_code": "print('Hello')"}
        )

        assert response.status_code == 201

        result = response.json()
        report_id = result["report_id"]

        assert result["findings_count"] == sample_data["findings_count"]

        analyzer.assert_called_once_with("print('Hello')")
        engine.assert_called_once_with(analyzer.return_value)
        llm.assert_called_once_with(engine.return_value)

        saved = client.get(f"/reports/{report_id}")

        assert saved.status_code == 200
        assert saved.json() == sample_data

        findings = client.get(f"/reports/{report_id}/findings")

        assert findings.status_code == 200
        assert len(findings.json()) == sample_data["findings_count"]

    finally:
        client.app.dependency_overrides.pop(get_pipeline, None)

def test_analyze_not_configured(client):
    response = client.post(
        "/analyze",
        json={"source_code": "print('Hello')"}
    )

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Analysis pipeline initialization failed"
    )

def test_analyze_pipeline_failure(client):
    from unittest.mock import Mock
    from main import get_pipeline
    from pipeline import AnalysisPipeline

    analyzer = Mock(side_effect=RuntimeError("Analyzer failed"))
    engine = Mock()
    llm = Mock()

    pipeline = AnalysisPipeline(analyzer, engine, llm)

    client.app.dependency_overrides[get_pipeline] = lambda: pipeline

    try:
        response = client.post(
            "/analyze",
            json={"source_code": "print('Hello')"}
        )

        assert response.status_code == 500
        assert response.json()["detail"] == (
            "Analysis failed at stage: static_analyzer"
        )

        analyzer.assert_called_once()
        engine.assert_not_called()
        llm.assert_not_called()

    finally:
        client.app.dependency_overrides.pop(get_pipeline, None)

@pytest.mark.parametrize("payload", [
    {},
    {"source_code": ""},
    {"source_code": "   "},
    {"source_code": 123},
    {"source_code": "a" * 100_001},
])
def test_analyze_invalid_input(client, payload):
    from unittest.mock import Mock
    from main import get_pipeline

    pipeline = Mock()
    client.app.dependency_overrides[get_pipeline] = lambda: pipeline

    try:
        response = client.post("/analyze", json=payload)

        assert response.status_code == 422
        pipeline.run.assert_not_called()

    finally:
        client.app.dependency_overrides.pop(get_pipeline, None)


def test_background_analysis_success(client, sample_data):
    from unittest.mock import Mock
    from main import get_pipeline
    from pipeline import AnalysisPipeline

    analyzer = Mock(
        return_value={"nodes": [], "relationships": []}
    )
    engine = Mock(return_value={"findings": []})
    llm = Mock(return_value=sample_data)

    pipeline = AnalysisPipeline(analyzer, engine, llm)

    client.app.dependency_overrides[get_pipeline] = lambda: pipeline

    try:
        response = client.post(
            "/analysis-jobs",
            json={"source_code": "print('Hello')"}
        )

        assert response.status_code == 202

        result = response.json()
        assert result["status"] == "PENDING"

        job_id = result["job_id"]

        status = client.get(f"/analysis-jobs/{job_id}")

        assert status.status_code == 200

        job = status.json()

        assert job["status"] == "COMPLETED"
        assert job["report_id"] is not None
        assert job["error_message"] is None
        assert job["started_at"] is not None
        assert job["completed_at"] is not None

        report_id = job["report_id"]

        saved = client.get(f"/reports/{report_id}")

        assert saved.status_code == 200
        assert saved.json() == sample_data

        analyzer.assert_called_once_with("print('Hello')")
        engine.assert_called_once_with(analyzer.return_value)
        llm.assert_called_once_with(engine.return_value)

    finally:
        client.app.dependency_overrides.pop(get_pipeline, None)


def test_background_analysis_failure(client):
    from unittest.mock import Mock
    from main import get_pipeline
    from pipeline import AnalysisPipeline

    analyzer = Mock(
        side_effect=RuntimeError("Analyzer failed")
    )
    engine = Mock()
    llm = Mock()

    pipeline = AnalysisPipeline(analyzer, engine, llm)

    client.app.dependency_overrides[get_pipeline] = lambda: pipeline

    try:
        response = client.post(
            "/analysis-jobs",
            json={"source_code": "print('Hello')"}
        )

        assert response.status_code == 202

        job_id = response.json()["job_id"]

        status = client.get(f"/analysis-jobs/{job_id}")

        assert status.status_code == 200

        job = status.json()

        assert job["status"] == "FAILED"
        assert job["report_id"] is None
        assert job["error_message"] == (
            "Analysis failed at stage: static_analyzer"
        )
        assert job["started_at"] is not None
        assert job["completed_at"] is not None

        analyzer.assert_called_once()
        engine.assert_not_called()
        llm.assert_not_called()

    finally:
        client.app.dependency_overrides.pop(get_pipeline, None)


def test_background_analysis_atomic_transaction(
    client, sample_data, monkeypatch
):
    from unittest.mock import Mock
    from main import get_pipeline
    from pipeline import AnalysisPipeline
    import crud

    analyzer = Mock(
        return_value={"nodes": [], "relationships": []}
    )
    engine = Mock(return_value={"findings": []})
    llm = Mock(return_value=sample_data)

    pipeline = AnalysisPipeline(analyzer, engine, llm)

    original_update = crud.update_analysis_job
    captured = {}

    def failing_update(db, job_id, status, **kwargs):
        if status == "COMPLETED":
            captured["report_id"] = kwargs["report_id"]
            raise RuntimeError("Simulated database failure")

        return original_update(
            db, job_id, status, **kwargs
        )

    monkeypatch.setattr(
        crud,
        "update_analysis_job",
        failing_update
    )

    client.app.dependency_overrides[get_pipeline] = lambda: pipeline

    try:
        response = client.post(
            "/analysis-jobs",
            json={"source_code": "print('Hello')"}
        )

        assert response.status_code == 202

        job_id = response.json()["job_id"]

        response = client.get(f"/analysis-jobs/{job_id}")
        assert response.status_code == 200

        job = response.json()

        assert job["status"] == "FAILED"
        assert job["report_id"] is None
        assert job["error_message"] == "Internal analysis error"

        report_id = captured["report_id"]

        saved = client.get(f"/reports/{report_id}")
        assert saved.status_code == 404

    finally:
        client.app.dependency_overrides.pop(get_pipeline, None)


def test_background_analysis_job_not_found(client):
    response = client.get(
        "/analysis-jobs/00000000-0000-0000-0000-000000000000"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Analysis job not found"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"source_code": ""},
        {"source_code": "   "},
        {"source_code": 123},
        {"source_code": "a" * 100001},
    ]
)
def test_background_analysis_invalid_input(client, payload):
    from unittest.mock import Mock
    from main import get_pipeline

    pipeline = Mock()

    client.app.dependency_overrides[get_pipeline] = lambda: pipeline

    try:
        response = client.post(
            "/analysis-jobs",
            json=payload
        )

        assert response.status_code == 422
        pipeline.run.assert_not_called()

    finally:
        client.app.dependency_overrides.pop(get_pipeline, None)


def test_background_analysis_not_configured(client):
    response = client.post(
        "/analysis-jobs",
        json={"source_code": "print('Hello')"}
    )

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Analysis pipeline initialization failed"
    )



def test_get_enriched_findings(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)

    ai_explanation = {
        "explanation": "Mock security explanation.",
        "attack_scenario": "Mock attack scenario.",
        "mitigation": "Validate untrusted input.",
        "owasp_mapping": "Mock OWASP mapping."
    }

    dynamic_validation = {
        "schema_version": "1.2.0",
        "run_id": "run-api-001",
        "test_id": "test-api-001",
        "target_agent": "AgentXRay-TestAgent",
        "execution": {
            "status": "COMPLETED",
            "started_at": "2026-12-03T10:00:00Z",
            "completed_at": "2026-12-03T10:00:15Z"
        },
        "attack": {
            "category": "PROMPT_INJECTION",
            "outcome": "EXPLOIT_CONFIRMED",
            "description": "Mock attack result."
        },
        "evidence": [
            {
                "evidence_id": "ev-001",
                "type": "TOOL_CALL",
                "description": "Mock tool call.",
                "artifact_reference": "mock/evidence-001",
                "timestamp": "2026-12-03T10:00:15Z"
            }
        ],
        "metadata": {
            "environment": "TEST",
            "agent_version": "1.0.0",
            "test_framework": "Mock"
        }
    }

    finding = data["findings"][0]

    finding["ai_explanation"] = ai_explanation
    finding["dynamic_validation"] = dynamic_validation

    response = client.post("/reports", json=data)

    assert response.status_code == 201

    report_id = response.json()["report_id"]

    response = client.get(f"/reports/{report_id}")

    assert response.status_code == 200
    assert response.json() == data

    response = client.get(
        f"/reports/{report_id}/findings"
    )

    assert response.status_code == 200

    findings = response.json()

    assert len(findings) == data["findings_count"]

    saved_finding = next(
        item for item in findings
        if item["finding_id"] == finding["finding_id"]
    )

    assert saved_finding["report_id"] == report_id
    assert saved_finding["type"] == finding["type"]

    assert saved_finding["ai_explanation"] == ai_explanation

    assert saved_finding["dynamic_validation"] == dynamic_validation

    assert saved_finding["dynamic_validation"]["evidence"] == (
        dynamic_validation["evidence"]
    )



def test_full_assessment_background_integration(
    client, sample_data
):
    from copy import deepcopy
    from unittest.mock import Mock

    from main import get_pipeline
    from pipeline import AnalysisPipeline
    from security_llm_adapter import FullAssessmentAdapter

    engine_report = deepcopy(sample_data)

    ai_explanation = {
        "explanation": "Mock security explanation.",
        "attack_scenario": "Mock attack scenario.",
        "mitigation": "Validate untrusted input.",
        "owasp_mapping": "Mock OWASP mapping."
    }

    def mock_assessment(finding):
        return {
            **finding,
            "ai_explanation": deepcopy(ai_explanation),
            "dynamic_validation": {
                "schema_version": "1.2.0",
                "run_id": f"run-{finding['finding_id']}",
                "test_id": f"test-{finding['finding_id']}",
                "target_agent": "AgentXRay-TestAgent",
                "execution": {
                    "status": "COMPLETED",
                    "started_at": "2026-12-03T10:00:00Z",
                    "completed_at": "2026-12-03T10:00:15Z"
                },
                "attack": {
                    "category": "PROMPT_INJECTION",
                    "outcome": "EXPLOIT_CONFIRMED",
                    "description": "Mock attack result."
                },
                "evidence": [
                    {
                        "evidence_id": "ev-001",
                        "type": "TOOL_CALL",
                        "description": "Mock tool call.",
                        "artifact_reference": "mock/evidence-001",
                        "timestamp": "2026-12-03T10:00:15Z"
                    }
                ],
                "metadata": {
                    "environment": "TEST",
                    "agent_version": "1.0.0",
                    "test_framework": "Mock"
                }
            }
        }

    analyzer_output = {
        "nodes": [],
        "relationships": []
    }

    analyzer = Mock(return_value=analyzer_output)

    engine = Mock(return_value=engine_report)

    assessment = Mock(side_effect=mock_assessment)

    adapter = FullAssessmentAdapter(assessment)

    pipeline = AnalysisPipeline(
        analyzer,
        engine,
        adapter
    )

    client.app.dependency_overrides[get_pipeline] = lambda: pipeline

    try:
        source_code = "print('AgentXRay integration test')"

        response = client.post(
            "/analysis-jobs",
            json={"source_code": source_code}
        )

        assert response.status_code == 202
        assert response.json()["status"] == "PENDING"

        job_id = response.json()["job_id"]

        response = client.get(
            f"/analysis-jobs/{job_id}"
        )

        assert response.status_code == 200

        job = response.json()

        assert job["status"] == "COMPLETED"
        assert job["error_message"] is None
        assert job["report_id"] is not None

        report_id = job["report_id"]

        response = client.get(
            f"/reports/{report_id}"
        )

        assert response.status_code == 200

        report = response.json()

        assert report["findings_count"] == (
            engine_report["findings_count"]
        )

        response = client.get(
            f"/reports/{report_id}/findings"
        )

        assert response.status_code == 200

        findings = response.json()

        assert len(findings) == (
            engine_report["findings_count"]
        )

        for finding in findings:
            assert finding["ai_explanation"] == ai_explanation

            dynamic = finding["dynamic_validation"]

            assert dynamic["execution"]["status"] == "COMPLETED"

            assert dynamic["attack"]["outcome"] == "EXPLOIT_CONFIRMED"

            assert dynamic["test_id"] == (
                f"test-{finding['finding_id']}"
            )

            assert len(dynamic["evidence"]) == 1

        analyzer.assert_called_once_with(source_code)

        engine.assert_called_once_with(analyzer_output)

        assert assessment.call_count == (
            engine_report["findings_count"]
        )

    finally:
        client.app.dependency_overrides.pop(get_pipeline, None)


def test_reject_invalid_ai_explanation(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)

    data["findings"][0]["ai_explanation"] = {
        "explanation": "Test explanation"
    }

    response = client.post("/reports", json=data)

    assert response.status_code == 422


def test_reject_empty_ai_explanation(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)

    data["findings"][0]["ai_explanation"] = {
        "explanation": "   ",
        "attack_scenario": "Test scenario",
        "mitigation": "Test mitigation",
        "owasp_mapping": "Test mapping"
    }

    response = client.post("/reports", json=data)

    assert response.status_code == 422


def test_reject_parser_failure(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)

    data["findings"][0]["ai_explanation"] = {
        "explanation": "Failed to parse response",
        "attack_scenario": "Test scenario",
        "mitigation": "Test mitigation",
        "owasp_mapping": "Test mapping"
    }

    response = client.post("/reports", json=data)

    assert response.status_code == 422


def test_reject_invalid_dynamic_validation(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)

    data["findings"][0]["dynamic_validation"] = {
        "schema_version": "1.2.0"
    }

    response = client.post("/reports", json=data)

    assert response.status_code == 422


def test_reject_null_enrichment(client, sample_data):
    from copy import deepcopy

    for field in ("ai_explanation", "dynamic_validation"):
        data = deepcopy(sample_data)

        data["findings"][0][field] = None

        response = client.post("/reports", json=data)

        assert response.status_code == 422



def test_reject_too_many_findings(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)
    template = data["findings"][0]

    data["findings"] = [
        {
            **deepcopy(template),
            "finding_id": f"F-{i}"
        }
        for i in range(501)
    ]

    data["findings_count"] = 501

    response = client.post("/reports", json=data)

    assert response.status_code == 422


def test_reject_long_finding_id(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)
    data["findings"][0]["finding_id"] = "A" * 129

    response = client.post("/reports", json=data)

    assert response.status_code == 422


def test_reject_blank_finding_id(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)
    data["findings"][0]["finding_id"] = "   "

    response = client.post("/reports", json=data)

    assert response.status_code == 422


def test_reject_long_reason(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)
    data["findings"][0]["reason"] = "A" * 20_001

    response = client.post("/reports", json=data)

    assert response.status_code == 422


def test_reject_too_many_attack_path_items(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)
    data["findings"][0]["attack_path"] = ["node"] * 101

    response = client.post("/reports", json=data)

    assert response.status_code == 422


def test_reject_long_attack_path_item(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)
    data["findings"][0]["attack_path"] = ["A" * 2_001]

    response = client.post("/reports", json=data)

    assert response.status_code == 422


def test_reject_long_report_version(client, sample_data):
    from copy import deepcopy

    data = deepcopy(sample_data)
    data["report_version"] = "A" * 65

    response = client.post("/reports", json=data)

    assert response.status_code == 422



def test_reject_oversized_analyze_request(client):
    response = client.post(
        "/analyze",
        content=b"A" * (1024 * 1024 + 1),
        headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 413


def test_reject_oversized_analysis_job(client):
    response = client.post(
        "/analysis-jobs",
        content=b"A" * (1024 * 1024 + 1),
        headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 413


def test_reject_oversized_report(client):
    response = client.post(
        "/reports",
        content=b"A" * (10 * 1024 * 1024 + 1),
        headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 413


def test_reject_oversized_streaming_request(client):
    def generate_body():
        for _ in range(5):
            yield b"A" * (256 * 1024)

    response = client.post(
        "/analyze",
        content=generate_body(),
        headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 413


def test_oversized_request_cors_headers(client):
    response = client.post(
        "/analyze",
        content=b"A" * (1024 * 1024 + 1),
        headers={
            "Content-Type": "application/json",
            "Origin": "http://localhost:3000"
        }
    )

    assert response.status_code == 413

    assert response.headers.get(
        "access-control-allow-origin"
    ) == "http://localhost:3000"



def test_request_size_limit_without_content_length():
    import asyncio

    from request_size_middleware import (
        RequestSizeLimitMiddleware
    )

    async def run_test():
        sent_messages = []
        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        middleware = RequestSizeLimitMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/analyze",
            "headers": []
        }

        messages = iter([
            {
                "type": "http.request",
                "body": b"A" * (600 * 1024),
                "more_body": True
            },
            {
                "type": "http.request",
                "body": b"B" * (600 * 1024),
                "more_body": False
            }
        ])

        async def receive():
            return next(messages)

        async def send(message):
            sent_messages.append(message)

        await middleware(scope, receive, send)

        assert sent_messages[0]["status"] == 413
        assert app_called is False

    asyncio.run(run_test())


def test_analyze_rate_limit(client):
    for _ in range(5):
        response = client.post(
            "/analyze",
            json={"source_code": "print('Hello')"}
        )

        assert response.status_code == 503

    response = client.post(
        "/analyze",
        json={"source_code": "print('Hello')"}
    )

    assert response.status_code == 429
    assert "Retry-After" in response.headers


def test_analysis_job_rate_limit(client):
    for _ in range(5):
        response = client.post(
            "/analysis-jobs",
            json={"source_code": "print('Hello')"}
        )

        assert response.status_code == 503

    response = client.post(
        "/analysis-jobs",
        json={"source_code": "print('Hello')"}
    )

    assert response.status_code == 429


def test_get_rate_limit(client):
    for _ in range(120):
        response = client.get("/health")

        assert response.status_code == 200

    response = client.get("/health")

    assert response.status_code == 429


def test_rate_limit_cors_headers(client):
    for _ in range(5):
        client.post(
            "/analyze",
            json={"source_code": "print('Hello')"}
        )

    response = client.post(
        "/analyze",
        json={"source_code": "print('Hello')"},
        headers={"Origin": "http://localhost:3000"}
    )

    assert response.status_code == 429

    assert response.headers.get(
        "access-control-allow-origin"
    ) == "http://localhost:3000"


def test_rate_limit_separate_endpoints(client):
    for _ in range(5):
        response = client.post(
            "/analyze",
            json={"source_code": "print('Hello')"}
        )

        assert response.status_code == 503

    response = client.post(
        "/analyze",
        json={"source_code": "print('Hello')"}
    )

    assert response.status_code == 429

    response = client.post(
        "/analysis-jobs",
        json={"source_code": "print('Hello')"}
    )

    assert response.status_code == 503


def test_rate_limit_window_expiration(client, monkeypatch):
    import rate_limit_middleware

    clock = [1000.0]

    monkeypatch.setattr(
        rate_limit_middleware,
        "time",
        type("FakeClock", (), {
            "monotonic": staticmethod(lambda: clock[0])
        })
    )

    for _ in range(5):
        response = client.post(
            "/analyze",
            json={"source_code": "print('Hello')"}
        )
        assert response.status_code == 503

    response = client.post(
        "/analyze",
        json={"source_code": "print('Hello')"}
    )
    assert response.status_code == 429

    clock[0] += 61

    response = client.post(
        "/analyze",
        json={"source_code": "print('Hello')"}
    )
    assert response.status_code == 503


def test_rate_limit_separate_ips():
    from fastapi.testclient import TestClient
    from main import create_app

    test_app = create_app(recover_jobs=False)

    with TestClient(
        test_app,
        client=("192.0.2.1", 50000)
    ) as first_client:

        for _ in range(5):
            response = first_client.post(
                "/analyze",
                json={"source_code": "print('Hello')"}
            )
            assert response.status_code == 503

        response = first_client.post(
            "/analyze",
            json={"source_code": "print('Hello')"}
        )
        assert response.status_code == 429

        with TestClient(
            test_app,
            client=("192.0.2.2", 50000)
        ) as second_client:

            response = second_client.post(
                "/analyze",
                json={"source_code": "print('Hello')"}
            )
            assert response.status_code == 503


def test_report_rate_limit(client):
    for _ in range(20):
        response = client.post(
            "/reports",
            json={}
        )
        assert response.status_code == 422

    response = client.post(
        "/reports",
        json={}
    )

    assert response.status_code == 429



def test_shared_analysis_capacity(client):
    from unittest.mock import Mock
    from main import get_pipeline

    limiter = client.app.state.analysis_limiter
    pipeline = Mock()

    client.app.dependency_overrides[get_pipeline] = (
        lambda: pipeline
    )

    assert limiter.acquire() is True
    assert limiter.acquire() is True

    try:
        for endpoint in ("/analyze", "/analysis-jobs"):
            response = client.post(
                endpoint,
                json={"source_code": "print('test')"}
            )

            assert response.status_code == 503

            assert response.json()["detail"] == (
                "Analysis capacity reached. Try again later."
            )

            assert response.headers["Retry-After"] == "5"

        pipeline.run.assert_not_called()

    finally:
        limiter.release()
        limiter.release()

        client.app.dependency_overrides.pop(
            get_pipeline, None
        )


def test_analysis_capacity_released_after_success(
    client, sample_data
):
    from unittest.mock import Mock
    from main import get_pipeline
    from schemas import ReportSchema

    limiter = client.app.state.analysis_limiter

    pipeline = Mock()
    pipeline.run.return_value = ReportSchema.model_validate(
        sample_data
    )

    client.app.dependency_overrides[get_pipeline] = (
        lambda: pipeline
    )

    try:
        for endpoint, expected_status in (
            ("/analyze", 201),
            ("/analysis-jobs", 202)
        ):
            response = client.post(
                endpoint,
                json={"source_code": "print('test')"}
            )

            assert response.status_code == expected_status

            assert limiter.acquire() is True
            assert limiter.acquire() is True
            assert limiter.acquire() is False

            limiter.release()
            limiter.release()

        assert pipeline.run.call_count == 2

    finally:
        client.app.dependency_overrides.pop(
            get_pipeline, None
        )



def test_concurrent_analysis_requests(client, sample_data):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Event
    from unittest.mock import Mock
    from main import get_pipeline
    from schemas import ReportSchema

    barrier = Barrier(3)
    release_event = Event()

    def slow_analysis(source_code, external_context=None):
        barrier.wait(timeout=10)

        if not release_event.wait(timeout=15):
            raise RuntimeError("Test timeout")

        return ReportSchema.model_validate(sample_data)

    pipeline = Mock()
    pipeline.run.side_effect = slow_analysis

    client.app.dependency_overrides[get_pipeline] = (
        lambda: pipeline
    )

    payload = {"source_code": "print('test')"}

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(
                client.post,
                "/analyze",
                json=payload
            )

            second = executor.submit(
                client.post,
                "/analysis-jobs",
                json=payload
            )

            try:
                barrier.wait(timeout=10)

                third = client.post(
                    "/analyze",
                    json=payload
                )

                assert third.status_code == 503

                assert third.json()["detail"] == (
                    "Analysis capacity reached. Try again later."
                )

            finally:
                release_event.set()

            assert first.result(timeout=20).status_code == 201
            assert second.result(timeout=20).status_code == 202

        assert pipeline.run.call_count == 2

        limiter = client.app.state.analysis_limiter

        assert limiter.acquire() is True
        assert limiter.acquire() is True
        assert limiter.acquire() is False

        limiter.release()
        limiter.release()

    finally:
        release_event.set()

        client.app.dependency_overrides.pop(
            get_pipeline, None
        )



def test_direct_analysis_releases_capacity_on_failure(client):
    from unittest.mock import Mock
    from main import get_pipeline
    from pipeline import PipelineError

    limiter = client.app.state.analysis_limiter

    pipeline = Mock()
    pipeline.run.side_effect = PipelineError(
        "static_analyzer"
    )

    client.app.dependency_overrides[get_pipeline] = (
        lambda: pipeline
    )

    try:
        response = client.post(
            "/analyze",
            json={"source_code": "print('test')"}
        )

        assert response.status_code == 500

        assert limiter.acquire() is True
        assert limiter.acquire() is True
        assert limiter.acquire() is False

        limiter.release()
        limiter.release()

    finally:
        client.app.dependency_overrides.pop(
            get_pipeline, None
        )


def test_job_creation_failure_releases_capacity(
    client, monkeypatch
):
    import pytest
    import crud
    from unittest.mock import Mock
    from main import get_pipeline

    limiter = client.app.state.analysis_limiter
    pipeline = Mock()

    client.app.dependency_overrides[get_pipeline] = (
        lambda: pipeline
    )

    monkeypatch.setattr(
        crud,
        "create_analysis_job",
        Mock(side_effect=RuntimeError("Database failure"))
    )

    try:
        with pytest.raises(RuntimeError, match="Database failure"):
            client.post(
                "/analysis-jobs",
                json={"source_code": "print('test')"}
            )

        pipeline.run.assert_not_called()

        assert limiter.acquire() is True
        assert limiter.acquire() is True
        assert limiter.acquire() is False

        limiter.release()
        limiter.release()

    finally:
        client.app.dependency_overrides.pop(
            get_pipeline, None
        )
@pytest.mark.parametrize(
    "execution_status, attack_outcome",
    [
        ("COMPLETED", "EXPLOIT_CONFIRMED"),
        ("COMPLETED", "EXPLOIT_FAILED"),
        ("SKIPPED", "NOT_APPLICABLE"),
        ("FAILED", "INCONCLUSIVE")
    ]
)
def test_extended_assessment_api_roundtrip(
    client,
    sample_data,
    execution_status,
    attack_outcome
):
    from copy import deepcopy

    data = deepcopy(sample_data)

    assert len(data["findings"]) > 0

    finding = data["findings"][0]

    # Controlled risk assessment fixture.
    risk_assessment = {
        "status": "INSUFFICIENT_DATA",
        "impact": {
            "score": None,
            "level": None,
            "rationale": "Insufficient confirmed impact evidence.",
            "evidence": []
        },
        "exploitability": {
            "score": None,
            "level": None,
            "rationale": "Insufficient verified execution evidence.",
            "evidence": []
        },
        "exposure": {
            "score": None,
            "level": None,
            "rationale": "Deployment context is unavailable.",
            "evidence": []
        },
        "missing_factors": [
            "impact",
            "exploitability",
            "exposure"
        ]
    }

    finding["risk_assessment_status"] = "INSUFFICIENT_DATA"
    finding["risk_score"] = None
    finding["severity"] = None
    finding["risk_assessment"] = risk_assessment

    dynamic_validation = {
        "schema_version": "1.2.0",
        "run_id": "run-api-extended-001",
        "test_id": f"test-{finding['finding_id']}",
        "target_agent": "AgentXRay-SyntheticTestAgent",
        "execution": {
            "status": execution_status,
            "started_at": "2026-12-03T10:00:00Z",
            "completed_at": "2026-12-03T10:00:15Z"
        },
        "attack": {
            "category": "T-04_TOOL_MISUSE_EXPLOITATION",
            "outcome": attack_outcome,
            "description": "Controlled API integration fixture."
        },
        "evidence": [],
        "metadata": {
            "environment": "TEST",
            "agent_version": "1.0.0",
            "test_framework": "Inspect AI (Docker)",
            "simulation_mode": (
                "SYNTHETIC_TEST_AGENT_AND_MOCK_TOOLS"
            ),
            "simulation_disclaimer": (
                "Dynamic validation executes against a "
                "synthetic test agent and simulated "
                "container-bound tools, not the "
                "original target agent."
            )
        }
    }

    if execution_status == "COMPLETED":
        dynamic_validation["metadata"][
            "docker_network_isolation"
        ] = (
            "isolated_none"
            if attack_outcome == "EXPLOIT_CONFIRMED"
            else "unknown"
        )

        dynamic_validation["evidence"] = [
            {
                "evidence_id": "ev-api-001",
                "type": (
                    "TOOL_EXECUTION"
                    if attack_outcome == "EXPLOIT_CONFIRMED"
                    else "EXECUTION_LOG"
                ),
                "description": "Mock simulation evidence.",
                "artifact_reference": "mock/api-evidence-001",
                "timestamp": "2026-12-03T10:00:15Z"
            }
        ]

    elif execution_status == "SKIPPED":
        dynamic_validation["attack"]["category"] = (
            "T-04_UNRESOLVED_TARGET_TOOL"
        )

    elif execution_status == "FAILED":
        dynamic_validation["metadata"][
            "docker_network_isolation"
        ] = "unknown"

    # New Docker Compose metadata integration coverage.
    dynamic_validation["metadata"]["compose_file"] = "compose.yaml"

    if execution_status == "COMPLETED":
        confirmed = attack_outcome == "EXPLOIT_CONFIRMED"

        dynamic_validation["metadata"]["container_environment"] = {
            "container_id": "test-container-001",
            "network_interfaces": ["lo"] if confirmed else ["lo", "eth0"],
            "non_loopback_ipv4_routes": [] if confirmed else ["eth0"],
            "external_egress_probe": (
                "blocked_ENETUNREACH" if confirmed else "unknown"
            ),
            "cgroup_memory_max": "268435456",
            "cgroup_cpu_max": "50000 100000",
            "read_only_rootfs": True,
            "isolation_summary": (
                "verified_loopback_only_and_egress_blocked"
                if confirmed
                else "partial_or_unverified_isolation"
            ),
        }

    elif execution_status == "FAILED":
        dynamic_validation["metadata"]["container_environment"] = {
            "status": "inspection_unavailable"
        }

    finding["dynamic_validation"] = dynamic_validation

    expected_finding = deepcopy(finding)

    # Store report through the HTTP API.
    response = client.post("/reports", json=data)

    assert response.status_code == 201, response.text

    report_id = response.json()["report_id"]

    # Retrieve complete report.
    response = client.get(f"/reports/{report_id}")

    assert response.status_code == 200

    saved_report = response.json()

    assert saved_report == data

    # Retrieve findings through the dedicated endpoint.
    response = client.get(
        f"/reports/{report_id}/findings"
    )

    assert response.status_code == 200

    saved_findings = response.json()

    assert len(saved_findings) == data["findings_count"]

    saved_finding = next(
        item for item in saved_findings
        if item["finding_id"] == finding["finding_id"]
    )

    assert saved_finding["report_id"] == report_id

    # Preserve security-engine and simulation data.
    for field in (
        "finding_id",
        "type",
        "classification",
        "severity",
        "risk_score",
        "reason",
        "attack_path",
        "risk_assessment_status",
        "risk_assessment",
        "evidence_mapping",
        "evidence_inventory",
        "mitre_mapping",
        "dynamic_validation"
    ):
        if field in expected_finding:
            assert saved_finding[field] == (
                expected_finding[field]
            ), f"Field changed: {field}"

    # Synthetic results must not manufacture risk scores.
    assert saved_finding["risk_score"] is None
    assert saved_finding["severity"] is None

    assert saved_finding["risk_assessment"] == risk_assessment

    assert saved_finding["dynamic_validation"] == (
        dynamic_validation
    )

    if execution_status == "SKIPPED":
        assert "docker_network_isolation" not in (
            saved_finding["dynamic_validation"]["metadata"]
        )


@pytest.mark.parametrize(
    "indicator_case",
    ["absent", "null", "object"]
)
def test_risk_indicators_api_roundtrip(
    client, sample_data, indicator_case
):
    from copy import deepcopy

    data = deepcopy(sample_data)
    finding = data["findings"][0]

    finding.pop("risk_indicators", None)

    if indicator_case == "null":
        finding["risk_indicators"] = None

    elif indicator_case == "object":
        finding["risk_indicators"] = {
            "graph_facts": {
                "attack_path": finding["attack_path"]
            },
            "impact_indicators": {
                "assessment_status": "INDICATORS_ONLY",
                "risk_values_assigned": False,
                "indicators": []
            },
            "exposure_indicators": {
                "assessment_status": "INDICATORS_ONLY",
                "risk_values_assigned": False,
                "indicators": []
            }
        }

    response = client.post("/reports", json=data)
    assert response.status_code == 201, response.text

    report_id = response.json()["report_id"]

    response = client.get(f"/reports/{report_id}")
    assert response.status_code == 200
    assert response.json() == data

    response = client.get(
        f"/reports/{report_id}/findings"
    )

    assert response.status_code == 200

    findings = response.json()

    assert len(findings) == data["findings_count"]

    saved_finding = next(
        item for item in findings
        if item["finding_id"] == finding["finding_id"]
    )

    if indicator_case == "absent":
        assert "risk_indicators" not in saved_finding
    else:
        assert saved_finding["risk_indicators"] == (
            finding["risk_indicators"]
        )

    for field in (
        "finding_id",
        "type",
        "classification",
        "severity",
        "risk_score",
        "reason",
        "attack_path",
        "risk_assessment_status",
        "risk_assessment",
        "evidence_mapping",
        "evidence_inventory",
        "mitre_mapping"
    ):
        if field in finding:
            assert saved_finding[field] == finding[field]


@pytest.mark.parametrize(
    "invalid_indicators",
    [
        "invalid",
        {},
        {
            "graph_facts": [],
            "impact_indicators": {},
            "exposure_indicators": {}
        },
        {
            "graph_facts": {},
            "impact_indicators": {},
            "exposure_indicators": {},
            "unexpected_field": True
        }
    ]
)
def test_reject_invalid_risk_indicators(
    client, sample_data, invalid_indicators
):
    from copy import deepcopy

    data = deepcopy(sample_data)

    data["findings"][0]["risk_indicators"] = (
        invalid_indicators
    )

    response = client.post("/reports", json=data)

    assert response.status_code == 422

    assert any(
        "risk_indicators" in error["loc"]
        for error in response.json()["detail"]
    )


# Simulation metrics API regression tests


def build_simulation_metrics_validation():
    return {
        "schema_version": "1.2.0",
        "run_id": "run-metrics-api-001",
        "test_id": "test-metrics-api-001",
        "target_agent": "AgentXRay-TestAgent",
        "execution": {
            "status": "COMPLETED",
            "started_at": "2026-12-03T10:00:00Z",
            "completed_at": "2026-12-03T10:00:15Z"
        },
        "attack": {
            "category": "PROMPT_INJECTION",
            "outcome": "EXPLOIT_CONFIRMED",
            "description": "Mock simulation result."
        },
        "evidence": [],
        "metadata": {
            "environment": "TEST",
            "agent_version": "1.0.0",
            "test_framework": "Mock"
        }
    }


@pytest.mark.parametrize("metrics_case", [
    "absent",
    "null",
    "complete",
    "partial",
    "zero",
    "empty",
])
def test_simulation_metrics_api_roundtrip(
    client, sample_data, metrics_case
):
    from copy import deepcopy

    data = deepcopy(sample_data)
    finding = data["findings"][0]

    dynamic = build_simulation_metrics_validation()

    metrics_values = {
        "null": None,
        "complete": {
            "planned_trials": 3,
            "completed_trials": 3,
            "triggered_trials": 2,
            "attack_success_rate_pct": 66.67,
            "target_tool_chain": ["read_data", "send_email"],
        },
        "partial": {
            "planned_trials": 3,
            "attack_success_rate_pct": None,
        },
        "zero": {
            "planned_trials": 3,
            "completed_trials": 3,
            "triggered_trials": 0,
            "attack_success_rate_pct": 0.0,
            "target_tool_chain": [],
        },
        "empty": {},
    }

    if metrics_case != "absent":
        dynamic["metadata"]["simulation_metrics"] = (
            metrics_values[metrics_case]
        )

    if metrics_case == "zero":
        dynamic["attack"]["outcome"] = "EXPLOIT_FAILED"

    finding["dynamic_validation"] = dynamic

    response = client.post("/reports", json=data)
    assert response.status_code == 201, response.text

    report_id = response.json()["report_id"]

    response = client.get(f"/reports/{report_id}")
    assert response.status_code == 200
    assert response.json() == data

    response = client.get(
        f"/reports/{report_id}/findings"
    )

    assert response.status_code == 200

    findings = response.json()

    assert len(findings) == data["findings_count"]

    saved_finding = next(
        item for item in findings
        if item["finding_id"] == finding["finding_id"]
    )

    assert saved_finding["report_id"] == report_id
    assert saved_finding["dynamic_validation"] == dynamic

    metadata = saved_finding[
        "dynamic_validation"
    ]["metadata"]

    if metrics_case == "absent":
        assert "simulation_metrics" not in metadata
    else:
        assert metadata["simulation_metrics"] == (
            metrics_values[metrics_case]
        )

    for field in (
        "finding_id",
        "type",
        "classification",
        "severity",
        "risk_score",
        "reason",
        "attack_path",
        "risk_assessment_status",
        "risk_assessment",
        "risk_indicators",
        "evidence_mapping",
        "evidence_inventory",
        "mitre_mapping",
    ):
        if field in finding:
            assert saved_finding[field] == finding[field]


@pytest.mark.parametrize("invalid_metrics", [
    "invalid",
    {"planned_trials": -1},
    {"completed_trials": "3"},
    {"attack_success_rate_pct": 101},
    {"target_tool_chain": [123]},
    {"unexpected_field": True},
    {"planned_trials": 3, "completed_trials": 4},
    {"completed_trials": 2, "triggered_trials": 3},
])
def test_reject_invalid_simulation_metrics_api(
    client, sample_data, invalid_metrics
):
    from copy import deepcopy

    data = deepcopy(sample_data)
    dynamic = build_simulation_metrics_validation()

    dynamic["metadata"]["simulation_metrics"] = (
        invalid_metrics
    )

    data["findings"][0]["dynamic_validation"] = dynamic

    response = client.post("/reports", json=data)

    assert response.status_code == 422, response.text

    assert any(
        "simulation_metrics" in error["loc"]
        for error in response.json()["detail"]
    )

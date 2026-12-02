import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from database import Base, get_test_engine
from main import app, get_db


@pytest.fixture
def client():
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

        app.dependency_overrides[get_db] = override_get_db

        with TestClient(app) as test_client:
            yield test_client

    finally:
        app.dependency_overrides.pop(get_db, None)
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

    app.dependency_overrides[get_pipeline] = lambda: pipeline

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
        app.dependency_overrides.pop(get_pipeline, None)

def test_analyze_not_configured(client):
    response = client.post(
        "/analyze",
        json={"source_code": "print('Hello')"}
    )

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Analysis pipeline is not configured yet"
    )  

def test_analyze_pipeline_failure(client):
    from unittest.mock import Mock
    from main import get_pipeline
    from pipeline import AnalysisPipeline

    analyzer = Mock(side_effect=RuntimeError("Analyzer failed"))
    engine = Mock()
    llm = Mock()

    pipeline = AnalysisPipeline(analyzer, engine, llm)

    app.dependency_overrides[get_pipeline] = lambda: pipeline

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
        app.dependency_overrides.pop(get_pipeline, None) 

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
    app.dependency_overrides[get_pipeline] = lambda: pipeline

    try:
        response = client.post("/analyze", json=payload)

        assert response.status_code == 422
        pipeline.run.assert_not_called()

    finally:
        app.dependency_overrides.pop(get_pipeline, None) 
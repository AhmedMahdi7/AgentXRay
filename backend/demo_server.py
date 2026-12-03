import json
import time
from pathlib import Path

from sqlalchemy.orm import sessionmaker

from database import Base, get_test_engine
from main import (
    create_app,
    get_db,
    get_pipeline,
    get_session_factory
)
from pipeline import AnalysisPipeline


# Create an independent demo application
app = create_app(title="AgentXRay Backend - DEMO")


# Use the test database only
test_engine = get_test_engine()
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


def override_get_session_factory():
    return TestSessionLocal


# Simulated Static Analyzer
def mock_analyzer(source_code):
    time.sleep(5)

    return {
        "nodes": [],
        "relationships": []
    }


# Simulated Security Engine
def mock_engine(analyzer_output):
    time.sleep(5)

    return {"findings": []}


# Simulated Security LLM
def mock_llm(engine_output):
    time.sleep(5)

    sample_path = (
        Path(__file__).parent
        / "samples"
        / "devops_agent_final_report.json"
    )

    return json.loads(
        sample_path.read_text(encoding="utf-8-sig")
    )


def override_get_pipeline():
    return AnalysisPipeline(
        mock_analyzer,
        mock_engine,
        mock_llm
    )


# Override dependencies for demo testing
app.dependency_overrides[get_db] = override_get_db

app.dependency_overrides[get_session_factory] = (
    override_get_session_factory
)

app.dependency_overrides[get_pipeline] = (
    override_get_pipeline
)

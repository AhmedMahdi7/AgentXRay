from pathlib import Path
from sqlalchemy.orm import sessionmaker

from database import Base, get_test_engine
from schemas import ReportSchema
from crud import create_report, get_report, get_findings


def test_storage():
    test_engine = get_test_engine()

    try:
        Base.metadata.create_all(bind=test_engine)

        TestSessionLocal = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=test_engine
        )

        file = (
            Path(__file__).parent
            / "samples"
            / "devops_agent_final_report.json"
        )

        data = ReportSchema.model_validate_json(
            file.read_text(encoding="utf-8-sig")
        )

        with TestSessionLocal() as db:
            report = create_report(db, data)
            report_id = report.id

        with TestSessionLocal() as db:
            saved_report = get_report(db, report_id)
            findings = get_findings(db, report_id)

            assert saved_report is not None
            assert len(findings) == data.findings_count
            assert saved_report.raw_report == data.model_dump(mode="json")

    finally:
        test_engine.dispose() 


def test_enriched_report_storage():
    test_engine = get_test_engine()

    try:
        Base.metadata.create_all(bind=test_engine)

        TestSessionLocal = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=test_engine
        )

        file = (
            Path(__file__).parent
            / "samples"
            / "devops_agent_final_report.json"
        )

        data = ReportSchema.model_validate_json(
            file.read_text(encoding="utf-8-sig")
        ).model_dump(mode="json")

        ai_explanation = {
            "explanation": "Mock security explanation.",
            "attack_scenario": "Mock attack scenario.",
            "mitigation": "Validate untrusted input.",
            "owasp_mapping": "Mock OWASP mapping."
        }

        dynamic_validation = {
            "schema_version": "1.2.0",
            "run_id": "run-storage-001",
            "test_id": "test-storage-001",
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

        assert len(data["findings"]) > 0

        data["findings"][0]["ai_explanation"] = ai_explanation
        data["findings"][0]["dynamic_validation"] = dynamic_validation

        validated_report = ReportSchema.model_validate(data)

        with TestSessionLocal() as db:
            report = create_report(db, validated_report)
            report_id = report.id

        with TestSessionLocal() as db:
            saved_report = get_report(db, report_id)
            findings = get_findings(db, report_id)

            assert saved_report is not None

            assert len(findings) == validated_report.findings_count

            assert saved_report.raw_report == (
                validated_report.model_dump(mode="json")
            )

            saved_finding = saved_report.raw_report["findings"][0]

            assert saved_finding["ai_explanation"] == ai_explanation

            assert saved_finding["dynamic_validation"] == dynamic_validation

            assert saved_finding["dynamic_validation"]["evidence"] == (
                dynamic_validation["evidence"]
            )

    finally:
        test_engine.dispose()

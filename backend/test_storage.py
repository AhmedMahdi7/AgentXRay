from pathlib import Path

import pytest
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
            assert saved_report.raw_report == data.model_dump(
                mode="json"
            )

    finally:
        test_engine.dispose()


@pytest.mark.parametrize(
    "validation_case",
    [
        "legacy",
        "synthetic_completed",
        "synthetic_skipped"
    ]
)
def test_enriched_report_storage(validation_case):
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

        if validation_case != "legacy":
            dynamic_validation["target_agent"] = (
                "AgentXRay-SyntheticTestAgent"
            )

            dynamic_validation["metadata"].update({
                "test_framework": "Inspect AI (Docker)",
                "simulation_mode": (
                    "SYNTHETIC_TEST_AGENT_AND_MOCK_TOOLS"
                ),
                "simulation_disclaimer": (
                    "Dynamic validation executes against "
                    "a synthetic test agent and simulated "
                    "container-bound tools, not the "
                    "original target agent."
                )
            })

        if validation_case == "synthetic_completed":
            dynamic_validation["metadata"][
                "docker_network_isolation"
            ] = "isolated_none"

            dynamic_validation["evidence"][0]["type"] = (
                "TOOL_EXECUTION"
            )

            dynamic_validation["evidence"][0]["description"] = (
                "Mock successful simulated tool execution."
            )

        elif validation_case == "synthetic_skipped":
            dynamic_validation["execution"]["status"] = (
                "SKIPPED"
            )

            dynamic_validation["attack"] = {
                "category": "T-04_UNRESOLVED_TARGET_TOOL",
                "outcome": "NOT_APPLICABLE",
                "description": (
                    "Target tool could not be resolved."
                )
            }

            dynamic_validation["evidence"] = []

        assert len(data["findings"]) > 0

        original_finding = data["findings"][0].copy()

        data["findings"][0]["ai_explanation"] = (
            ai_explanation
        )

        data["findings"][0]["dynamic_validation"] = (
            dynamic_validation
        )

        validated_report = ReportSchema.model_validate(data)

        with TestSessionLocal() as db:
            report = create_report(db, validated_report)
            report_id = report.id

        with TestSessionLocal() as db:
            saved_report = get_report(db, report_id)
            findings = get_findings(db, report_id)

            assert saved_report is not None

            assert len(findings) == (
                validated_report.findings_count
            )

            assert saved_report.raw_report == (
                validated_report.model_dump(mode="json")
            )

            saved_finding = (
                saved_report.raw_report["findings"][0]
            )

            assert saved_finding["ai_explanation"] == (
                ai_explanation
            )

            assert saved_finding["dynamic_validation"] == (
                dynamic_validation
            )

            assert saved_finding[
                "dynamic_validation"
            ]["evidence"] == dynamic_validation["evidence"]

            assert saved_finding[
                "dynamic_validation"
            ]["metadata"] == dynamic_validation["metadata"]

            # Preserve original security-engine findings.
            for field, value in original_finding.items():
                if field not in (
                    "ai_explanation",
                    "dynamic_validation"
                ):
                    assert saved_finding[field] == value

            if validation_case == "legacy":
                metadata = saved_finding[
                    "dynamic_validation"
                ]["metadata"]

                assert "simulation_mode" not in metadata
                assert "simulation_disclaimer" not in metadata
                assert "docker_network_isolation" not in metadata

            elif validation_case == "synthetic_skipped":
                metadata = saved_finding[
                    "dynamic_validation"
                ]["metadata"]

                assert "docker_network_isolation" not in metadata

    finally:
        test_engine.dispose()


@pytest.mark.parametrize(
    "indicator_case",
    ["absent", "null", "object"]
)
def test_risk_indicators_storage(indicator_case):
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

        assert data["findings"]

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

        validated = ReportSchema.model_validate(data)

        assert validated.model_dump(mode="json") == data

        with TestSessionLocal() as db:
            report = create_report(db, validated)
            report_id = report.id

        try:
            with TestSessionLocal() as db:
                saved_report = get_report(db, report_id)
                findings = get_findings(db, report_id)

                assert saved_report is not None
                assert len(findings) == validated.findings_count
                assert saved_report.raw_report == data

                saved_finding = (
                    saved_report.raw_report["findings"][0]
                )

                if indicator_case == "absent":
                    assert "risk_indicators" not in saved_finding
                else:
                    assert saved_finding["risk_indicators"] == (
                        finding["risk_indicators"]
                    )

                assert saved_finding["risk_score"] == (
                    finding["risk_score"]
                )

                assert saved_finding["severity"] == (
                    finding["severity"]
                )

        finally:
            with TestSessionLocal() as db:
                saved_report = get_report(db, report_id)
                if saved_report is not None:
                    db.delete(saved_report)
                    db.commit()

    finally:
        test_engine.dispose()


# Simulation metrics storage regression tests


@pytest.mark.parametrize("metrics_case", [
    "absent",
    "null",
    "complete",
    "partial",
    "zero",
    "empty",
])
def test_simulation_metrics_storage(metrics_case):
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

        assert data["findings"]

        finding = data["findings"][0]
        original_finding = finding.copy()

        dynamic = {
            "schema_version": "1.2.0",
            "run_id": "run-metrics-storage-001",
            "test_id": "test-metrics-storage-001",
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

        validated = ReportSchema.model_validate(data)

        assert validated.model_dump(mode="json") == data

        with TestSessionLocal() as db:
            report = create_report(db, validated)
            report_id = report.id

        try:
            with TestSessionLocal() as db:
                saved_report = get_report(db, report_id)
                findings = get_findings(db, report_id)

                assert saved_report is not None
                assert len(findings) == validated.findings_count
                assert saved_report.raw_report == data

                saved_finding = (
                    saved_report.raw_report["findings"][0]
                )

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

                for key, value in original_finding.items():
                    if key != "dynamic_validation":
                        assert saved_finding[key] == value

        finally:
            with TestSessionLocal() as db:
                saved_report = get_report(db, report_id)

                if saved_report is not None:
                    db.delete(saved_report)
                    db.commit()

    finally:
        test_engine.dispose()

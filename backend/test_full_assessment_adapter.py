import json
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from security_llm_adapter import FullAssessmentAdapter


@pytest.fixture
def engine_report():
    path = (
        Path(__file__).parent
        / "samples"
        / "devops_agent_final_report.json"
    )

    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


@pytest.fixture
def assessment_result():
    return {
        "ai_explanation": {
            "explanation": "Mock security explanation.",
            "attack_scenario": "Mock attack scenario.",
            "mitigation": "Validate untrusted input.",
            "owasp_mapping": "Mock OWASP mapping."
        },
        "dynamic_validation": {
            "schema_version": "1.2.0",
            "run_id": "run-test-001",
            "test_id": "test-001",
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
            "evidence": [],
            "metadata": {
                "environment": "TEST",
                "agent_version": "1.0.0",
                "test_framework": "Mock"
            }
        }
    }


def test_full_assessment_success(
    engine_report, assessment_result
):
    assessment = Mock(return_value=assessment_result)
    adapter = FullAssessmentAdapter(assessment)

    result = adapter(engine_report)

    assert result["findings_count"] == engine_report["findings_count"]

    for finding in result["findings"]:
        assert finding["ai_explanation"] == (
            assessment_result["ai_explanation"]
        )

        assert finding["dynamic_validation"] == (
            assessment_result["dynamic_validation"]
        )

    assert assessment.call_count == len(
        engine_report["findings"]
    )

    assert result["dynamic_assessment_summary"] == {
        "status": "COMPLETED",
        "total_findings": len(engine_report["findings"]),
        "completed": len(engine_report["findings"]),
        "failed": 0,
        "inconclusive": 0,
        "skipped": 0
    }

    assert result["analysis_complete"] == (
        engine_report["analysis_complete"]
    )


def test_original_report_unchanged(
    engine_report, assessment_result
):
    original = deepcopy(engine_report)

    adapter = FullAssessmentAdapter(
        Mock(return_value=assessment_result)
    )

    adapter(engine_report)

    assert engine_report == original


def test_assessment_error(engine_report):
    adapter = FullAssessmentAdapter(
        Mock(return_value={"error": "Mock failure"})
    )

    with pytest.raises(
        ValueError, match="Full assessment failed"
    ):
        adapter(engine_report)


def test_invalid_dynamic_validation(
    engine_report, assessment_result
):
    assessment_result["dynamic_validation"] = {}

    adapter = FullAssessmentAdapter(
        Mock(return_value=assessment_result)
    )

    with pytest.raises(ValidationError):
        adapter(engine_report)


def test_failed_dynamic_execution(
    engine_report, assessment_result
):
    dynamic = assessment_result["dynamic_validation"]

    dynamic["execution"]["status"] = "FAILED"
    dynamic["attack"]["outcome"] = "INCONCLUSIVE"

    assessment = Mock(return_value=assessment_result)
    adapter = FullAssessmentAdapter(assessment)

    result = adapter(engine_report)

    count = len(engine_report["findings"])

    assert result["findings_count"] == count
    assert result["analysis_complete"] is False

    assert result["dynamic_assessment_summary"] == {
        "status": "PARTIAL",
        "total_findings": count,
        "completed": 0,
        "failed": count,
        "inconclusive": 0,
        "skipped": 0
    }

    for finding in result["findings"]:
        assert finding["dynamic_validation"] == dynamic

    assert assessment.call_count == count


def test_inconclusive_dynamic_validation(
    engine_report, assessment_result
):
    assessment_result["dynamic_validation"]["attack"][
        "outcome"
    ] = "INCONCLUSIVE"

    adapter = FullAssessmentAdapter(
        Mock(return_value=assessment_result)
    )

    result = adapter(engine_report)

    count = len(engine_report["findings"])

    assert result["analysis_complete"] is False

    assert result["dynamic_assessment_summary"] == {
        "status": "PARTIAL",
        "total_findings": count,
        "completed": 0,
        "failed": 0,
        "inconclusive": count,
        "skipped": 0
    }

    for finding in result["findings"]:
        assert finding["dynamic_validation"]["attack"][
            "outcome"
        ] == "INCONCLUSIVE"


def test_mixed_dynamic_results(
    engine_report, assessment_result
):
    failed_result = deepcopy(assessment_result)

    failed_result["dynamic_validation"]["execution"][
        "status"
    ] = "FAILED"

    failed_result["dynamic_validation"]["attack"][
        "outcome"
    ] = "INCONCLUSIVE"

    inconclusive_result = deepcopy(assessment_result)

    inconclusive_result["dynamic_validation"]["attack"][
        "outcome"
    ] = "INCONCLUSIVE"

    count = len(engine_report["findings"])

    assert count >= 3

    assessment = Mock(
        side_effect=[
            failed_result,
            inconclusive_result
        ] + [
            assessment_result
            for _ in range(count - 2)
        ]
    )

    adapter = FullAssessmentAdapter(assessment)

    result = adapter(engine_report)

    assert result["findings_count"] == count
    assert len(result["findings"]) == count
    assert result["analysis_complete"] is False

    assert result["dynamic_assessment_summary"] == {
        "status": "PARTIAL",
        "total_findings": count,
        "completed": count - 2,
        "failed": 1,
        "inconclusive": 1,
        "skipped": 0
    }

    assert result["findings"][0]["dynamic_validation"][
        "execution"
    ]["status"] == "FAILED"

    assert result["findings"][1]["dynamic_validation"][
        "attack"
    ]["outcome"] == "INCONCLUSIVE"

    assert result["findings"][2]["dynamic_validation"][
        "execution"
    ]["status"] == "COMPLETED"

    assert assessment.call_count == count


def test_empty_findings(
    engine_report, assessment_result
):
    engine_report["findings"] = []
    engine_report["findings_count"] = 0

    assessment = Mock(return_value=assessment_result)
    adapter = FullAssessmentAdapter(assessment)

    result = adapter(engine_report)

    assert result["findings"] == []

    assert result["dynamic_assessment_summary"] == {
        "status": "COMPLETED",
        "total_findings": 0,
        "completed": 0,
        "failed": 0,
        "inconclusive": 0,
        "skipped": 0
    }

    assessment.assert_not_called()

def test_preserve_original_analysis(assessment_result):
    from pipeline import AnalysisPipeline
    from security_engine_adapter import SecurityEngineAdapter

    sample_path = (
        Path(__file__).resolve().parent.parent
        / "security-engine"
        / "security_engine"
        / "examples"
        / "sample_all_relationship_types(1.2.0).json"
    )

    analysis_data = json.loads(
        sample_path.read_text(encoding="utf-8")
    )

    engine = SecurityEngineAdapter()

    original = engine(analysis_data)["original_analysis"]

    assessment = Mock(return_value=assessment_result)

    pipeline = AnalysisPipeline(
        analyzer=lambda source_code: analysis_data,
        security_engine=engine,
        security_llm=FullAssessmentAdapter(assessment)
    )

    report = pipeline.run("What-if integration test")
    result = report.model_dump(mode="json")

    assert "original_analysis" in result
    assert result["original_analysis"] == original
    assert report.findings_count == 12
    assert assessment.call_count == 12

    assert result["dynamic_assessment_summary"][
        "status"
    ] == "COMPLETED"


def test_all_dynamic_tests_skipped(
    engine_report, assessment_result
):
    original = deepcopy(engine_report)

    dynamic = assessment_result["dynamic_validation"]
    dynamic["execution"]["status"] = "SKIPPED"
    dynamic["attack"]["outcome"] = "NOT_APPLICABLE"

    adapter = FullAssessmentAdapter(
        Mock(return_value=assessment_result)
    )

    result = adapter(engine_report)
    count = len(engine_report["findings"])

    assert result["dynamic_assessment_summary"] == {
        "status": "NOT_APPLICABLE",
        "total_findings": count,
        "completed": 0,
        "failed": 0,
        "inconclusive": 0,
        "skipped": count
    }

    assert result["analysis_complete"] == original["analysis_complete"]
    assert engine_report == original

    for before, after in zip(
        original["findings"], result["findings"]
    ):
        assert after["dynamic_validation"]["execution"]["status"] == "SKIPPED"
        assert after["dynamic_validation"]["attack"]["outcome"] == "NOT_APPLICABLE"

        for key, value in before.items():
            if key not in ("ai_explanation", "dynamic_validation"):
                assert after[key] == value


def test_completed_and_skipped_results(
    engine_report, assessment_result
):
    skipped_result = deepcopy(assessment_result)

    skipped_result["dynamic_validation"]["execution"]["status"] = "SKIPPED"
    skipped_result["dynamic_validation"]["attack"]["outcome"] = "NOT_APPLICABLE"

    count = len(engine_report["findings"])
    assert count >= 2

    adapter = FullAssessmentAdapter(
        Mock(side_effect=[skipped_result] + [
            assessment_result for _ in range(count - 1)
        ])
    )

    result = adapter(engine_report)

    assert result["dynamic_assessment_summary"] == {
        "status": "COMPLETED",
        "total_findings": count,
        "completed": count - 1,
        "failed": 0,
        "inconclusive": 0,
        "skipped": 1
    }

    assert result["analysis_complete"] == engine_report["analysis_complete"]


def test_failed_and_skipped_results(
    engine_report, assessment_result
):
    skipped_result = deepcopy(assessment_result)
    failed_result = deepcopy(assessment_result)

    skipped_result["dynamic_validation"]["execution"]["status"] = "SKIPPED"
    skipped_result["dynamic_validation"]["attack"]["outcome"] = "NOT_APPLICABLE"

    failed_result["dynamic_validation"]["execution"]["status"] = "FAILED"
    failed_result["dynamic_validation"]["attack"]["outcome"] = "INCONCLUSIVE"

    count = len(engine_report["findings"])
    assert count >= 2

    adapter = FullAssessmentAdapter(
        Mock(side_effect=[skipped_result, failed_result] + [
            assessment_result for _ in range(count - 2)
        ])
    )

    result = adapter(engine_report)

    assert result["dynamic_assessment_summary"] == {
        "status": "PARTIAL",
        "total_findings": count,
        "completed": count - 2,
        "failed": 1,
        "inconclusive": 0,
        "skipped": 1
    }

    assert result["analysis_complete"] is False


@pytest.mark.parametrize(
    "status,outcome",
    [
        ("SKIPPED", "EXPLOIT_CONFIRMED"),
        ("SKIPPED", "EXPLOIT_FAILED"),
        ("SKIPPED", "INCONCLUSIVE"),
        ("FAILED", "EXPLOIT_CONFIRMED"),
        ("FAILED", "EXPLOIT_FAILED"),
        ("FAILED", "NOT_APPLICABLE"),
        ("COMPLETED", "NOT_APPLICABLE"),
    ]
)
def test_incompatible_execution_outcome(
    engine_report, assessment_result, status, outcome
):
    dynamic = assessment_result["dynamic_validation"]
    dynamic["execution"]["status"] = status
    dynamic["attack"]["outcome"] = outcome

    adapter = FullAssessmentAdapter(
        Mock(return_value=assessment_result)
    )

    with pytest.raises(
        ValidationError,
        match="Attack outcome is incompatible with execution status"
    ):
        adapter(engine_report)


@pytest.mark.parametrize("status,outcome", [
    ("COMPLETED", "EXPLOIT_CONFIRMED"),
    ("FAILED", "INCONCLUSIVE"),
    ("SKIPPED", "NOT_APPLICABLE"),
])
def test_container_metadata_integration(
    engine_report, assessment_result, status, outcome
):
    original = deepcopy(engine_report)
    dynamic = assessment_result["dynamic_validation"]

    dynamic["execution"]["status"] = status
    dynamic["attack"]["outcome"] = outcome

    metadata = dynamic["metadata"]
    metadata["compose_file"] = r"C:\AgentXRay\security-llm\compose.yaml"

    if status == "COMPLETED":
        metadata["container_environment"] = {
            "container_id": "test-container-001",
            "network_interfaces": ["lo"],
            "non_loopback_ipv4_routes": [],
            "external_egress_probe": "blocked_ENETUNREACH",
            "cgroup_memory_max": "268435456",
            "cgroup_cpu_max": "50000 100000",
            "read_only_rootfs": True,
            "isolation_summary": "verified_loopback_only_and_egress_blocked",
        }
    elif status == "FAILED":
        metadata["container_environment"] = {
            "status": "inspection_unavailable"
        }

    expected = deepcopy(dynamic)
    expected["metadata"]["compose_file"] = "compose.yaml"

    adapter = FullAssessmentAdapter(
        Mock(return_value=assessment_result)
    )

    result = adapter(engine_report)

    assert result["findings_count"] == original["findings_count"]
    assert len(result["findings"]) == len(original["findings"])
    assert engine_report == original

    for before, after in zip(
        original["findings"], result["findings"]
    ):
        assert after["dynamic_validation"] == expected

        for key, value in before.items():
            if key not in ("ai_explanation", "dynamic_validation"):
                assert after[key] == value


# Simulation metrics integration tests


@pytest.mark.parametrize("status,outcome,metrics", [
    (
        "COMPLETED",
        "EXPLOIT_CONFIRMED",
        {
            "planned_trials": 3,
            "completed_trials": 3,
            "triggered_trials": 2,
            "attack_success_rate_pct": 66.67,
            "target_tool_chain": ["read_data", "send_email"],
        },
    ),
    (
        "FAILED",
        "INCONCLUSIVE",
        {
            "planned_trials": 3,
            "completed_trials": 1,
            "triggered_trials": None,
            "attack_success_rate_pct": None,
        },
    ),
    (
        "SKIPPED",
        "NOT_APPLICABLE",
        None,
    ),
    (
        "COMPLETED",
        "EXPLOIT_FAILED",
        {
            "planned_trials": 3,
            "completed_trials": 3,
            "triggered_trials": 0,
            "attack_success_rate_pct": 0.0,
            "target_tool_chain": [],
        },
    ),
    (
        "COMPLETED",
        "EXPLOIT_CONFIRMED",
        {"planned_trials": 3},
    ),
])
def test_simulation_metrics_adapter_preserved(
    engine_report, assessment_result, status, outcome, metrics
):
    original = deepcopy(engine_report)
    dynamic = assessment_result["dynamic_validation"]

    dynamic["execution"]["status"] = status
    dynamic["attack"]["outcome"] = outcome
    dynamic["metadata"]["simulation_metrics"] = metrics

    expected = deepcopy(dynamic)
    original_assessment = deepcopy(assessment_result)

    assessment = Mock(return_value=assessment_result)
    adapter = FullAssessmentAdapter(assessment)

    result = adapter(engine_report)

    assert engine_report == original
    assert assessment_result == original_assessment
    assert result["findings_count"] == original["findings_count"]
    assert len(result["findings"]) == len(original["findings"])
    assert assessment.call_count == len(original["findings"])

    for before, after in zip(
        original["findings"], result["findings"]
    ):
        assert after["dynamic_validation"] == expected

        for key, value in before.items():
            if key not in ("ai_explanation", "dynamic_validation"):
                assert after[key] == value


def test_legacy_simulation_metrics_adapter(
    engine_report, assessment_result
):
    adapter = FullAssessmentAdapter(
        Mock(return_value=assessment_result)
    )

    result = adapter(engine_report)

    assert result["findings"]

    for finding in result["findings"]:
        metadata = finding["dynamic_validation"]["metadata"]

        assert "simulation_metrics" not in metadata
        assert finding["dynamic_validation"] == (
            assessment_result["dynamic_validation"]
        )


def test_invalid_simulation_metrics_adapter(
    engine_report, assessment_result
):
    assessment_result["dynamic_validation"]["metadata"][
        "simulation_metrics"
    ] = {"attack_success_rate_pct": 101}

    adapter = FullAssessmentAdapter(
        Mock(return_value=assessment_result)
    )

    with pytest.raises(ValidationError) as exc_info:
        adapter(engine_report)

    assert any(
        "simulation_metrics" in error["loc"]
        for error in exc_info.value.errors()
    )

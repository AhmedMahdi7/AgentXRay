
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

    adapter = FullAssessmentAdapter(
        Mock(return_value=assessment_result)
    )

    with pytest.raises(
        ValueError, match="Dynamic validation failed"
    ):
        adapter(engine_report)


def test_inconclusive_dynamic_validation(
    engine_report, assessment_result
):
    assessment_result["dynamic_validation"]["attack"][
        "outcome"
    ] = "INCONCLUSIVE"

    adapter = FullAssessmentAdapter(
        Mock(return_value=assessment_result)
    )

    with pytest.raises(
        ValueError, match="Dynamic validation inconclusive"
    ):
        adapter(engine_report)


def test_empty_findings(
    engine_report, assessment_result
):
    engine_report["findings"] = []
    engine_report["findings_count"] = 0

    assessment = Mock(return_value=assessment_result)
    adapter = FullAssessmentAdapter(assessment)

    result = adapter(engine_report)

    assert result["findings"] == []
    assessment.assert_not_called()
 
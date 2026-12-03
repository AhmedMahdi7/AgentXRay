
import pytest
from pydantic import ValidationError

from dynamic_validation_schema import DynamicValidationSchema


@pytest.fixture
def sample_validation():
    return {
        "schema_version": "1.2.0",
        "run_id": "run-test-001",
        "test_id": "test-TOOL-002",
        "target_agent": "AgentXRay-TestAgent",
        "execution": {
            "status": "COMPLETED",
            "started_at": "2026-12-03T10:00:00Z",
            "completed_at": "2026-12-03T10:00:15Z"
        },
        "attack": {
            "category": "PROMPT_INJECTION",
            "outcome": "EXPLOIT_CONFIRMED",
            "description": "Simulated attack result."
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


def test_valid_dynamic_validation(sample_validation):
    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    assert result.model_dump(mode="json") == sample_validation


def test_invalid_execution_status(sample_validation):
    sample_validation["execution"]["status"] = "UNKNOWN"

    with pytest.raises(ValidationError):
        DynamicValidationSchema.model_validate(sample_validation)


def test_invalid_attack_outcome(sample_validation):
    sample_validation["attack"]["outcome"] = "INVALID"

    with pytest.raises(ValidationError):
        DynamicValidationSchema.model_validate(sample_validation)


def test_missing_required_field(sample_validation):
    del sample_validation["run_id"]

    with pytest.raises(ValidationError):
        DynamicValidationSchema.model_validate(sample_validation)


def test_invalid_evidence_type(sample_validation):
    sample_validation["evidence"] = "Invalid evidence"

    with pytest.raises(ValidationError):
        DynamicValidationSchema.model_validate(sample_validation)


def test_failed_execution(sample_validation):
    sample_validation["execution"]["status"] = "FAILED"
    sample_validation["attack"]["outcome"] = "INCONCLUSIVE"
    sample_validation["evidence"] = []

    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    assert result.execution.status == "FAILED"
    assert result.attack.outcome == "INCONCLUSIVE"
    assert result.evidence == []
 
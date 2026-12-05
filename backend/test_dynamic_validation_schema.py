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


@pytest.fixture
def simulation_metadata():
    return {
        "simulation_mode": (
            "SYNTHETIC_TEST_AGENT_AND_MOCK_TOOLS"
        ),
        "simulation_disclaimer": (
            "Dynamic validation executes against a synthetic "
            "test agent and simulated container-bound tools, "
            "not the original target agent."
        ),
        "docker_network_isolation": "isolated_none"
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


# New simulation metadata regression tests


def test_simulation_metadata_preserved(
    sample_validation,
    simulation_metadata
):
    sample_validation["metadata"].update(simulation_metadata)
    sample_validation["metadata"]["test_framework"] = (
        "Inspect AI (Docker)"
    )

    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    assert result.model_dump(mode="json") == sample_validation


def test_legacy_metadata_unchanged(sample_validation):
    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    metadata = result.model_dump(mode="json")["metadata"]

    assert metadata == sample_validation["metadata"]
    assert "simulation_mode" not in metadata
    assert "simulation_disclaimer" not in metadata
    assert "docker_network_isolation" not in metadata


def test_unknown_metadata_field_rejected(sample_validation):
    sample_validation["metadata"]["unexpected_field"] = True

    with pytest.raises(ValidationError):
        DynamicValidationSchema.model_validate(sample_validation)


def test_invalid_simulation_metadata_type(sample_validation):
    sample_validation["metadata"]["simulation_mode"] = 123

    with pytest.raises(ValidationError):
        DynamicValidationSchema.model_validate(sample_validation)


def test_explicit_null_metadata_preserved(sample_validation):
    sample_validation["metadata"]["docker_network_isolation"] = None

    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    assert result.model_dump(mode="json") == sample_validation


def test_skipped_simulation_without_network_metadata(
    sample_validation,
    simulation_metadata
):
    sample_validation["execution"]["status"] = "SKIPPED"

    sample_validation["attack"]["category"] = (
        "T-04_UNRESOLVED_TARGET_TOOL"
    )

    sample_validation["attack"]["outcome"] = "NOT_APPLICABLE"
    sample_validation["attack"]["description"] = (
        "Target tool could not be resolved."
    )

    sample_validation["evidence"] = []
    sample_validation["metadata"].update(simulation_metadata)

    del sample_validation["metadata"]["docker_network_isolation"]

    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    assert result.execution.status == "SKIPPED"
    assert result.attack.outcome == "NOT_APPLICABLE"
    assert result.evidence == []
    assert result.model_dump(mode="json") == sample_validation
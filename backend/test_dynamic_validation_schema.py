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

@pytest.fixture
def container_environment():
    return {
        "container_id": "test-container-001",
        "network_interfaces": ["lo"],
        "non_loopback_ipv4_routes": [],
        "external_egress_probe": "blocked_ENETUNREACH",
        "cgroup_memory_max": "268435456",
        "cgroup_cpu_max": "50000 100000",
        "read_only_rootfs": True,
        "isolation_summary": (
            "verified_loopback_only_and_egress_blocked"
        ),
    }


def test_container_environment_preserved(
    sample_validation,
    container_environment,
):
    sample_validation["metadata"]["container_environment"] = (
        container_environment
    )

    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    assert result.model_dump(mode="json") == sample_validation


@pytest.mark.parametrize("path", [
    r"C:\Users\developer\AgentXRay\security-llm\compose.yaml",
    "/home/developer/AgentXRay/security-llm/compose.yaml",
    "compose.yaml",
])
def test_compose_path_sanitized(sample_validation, path):
    sample_validation["metadata"]["compose_file"] = path

    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    assert result.metadata.compose_file == "compose.yaml"
    assert result.model_dump(mode="json")["metadata"][
        "compose_file"
    ] == "compose.yaml"


@pytest.mark.parametrize("inspection", [
    {"status": "inspection_unavailable"},
    {"status": "not_collected"},
    {"status": "parse_error", "raw": "Invalid JSON output"},
])
def test_container_inspection_unavailable(
    sample_validation,
    inspection,
):
    sample_validation["execution"]["status"] = "FAILED"
    sample_validation["attack"]["outcome"] = "INCONCLUSIVE"
    sample_validation["evidence"] = []
    sample_validation["metadata"]["container_environment"] = (
        inspection
    )

    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    assert result.model_dump(mode="json") == sample_validation


def test_invalid_container_field_type(
    sample_validation,
    container_environment,
):
    container_environment["read_only_rootfs"] = "true"
    sample_validation["metadata"]["container_environment"] = (
        container_environment
    )

    with pytest.raises(ValidationError):
        DynamicValidationSchema.model_validate(sample_validation)


def test_unknown_container_field_rejected(
    sample_validation,
    container_environment,
):
    container_environment["unexpected_field"] = True
    sample_validation["metadata"]["container_environment"] = (
        container_environment
    )

    with pytest.raises(ValidationError):
        DynamicValidationSchema.model_validate(sample_validation)


def test_incomplete_container_environment_rejected(
    sample_validation,
    container_environment,
):
    del container_environment["network_interfaces"]
    sample_validation["metadata"]["container_environment"] = (
        container_environment
    )

    with pytest.raises(ValidationError):
        DynamicValidationSchema.model_validate(sample_validation)


def test_invalid_inspection_status_rejected(sample_validation):
    sample_validation["metadata"]["container_environment"] = {
        "status": "unknown_status"
    }

    with pytest.raises(ValidationError):
        DynamicValidationSchema.model_validate(sample_validation)


def test_skipped_with_compose_metadata(sample_validation):
    sample_validation["execution"]["status"] = "SKIPPED"
    sample_validation["attack"]["outcome"] = "NOT_APPLICABLE"
    sample_validation["evidence"] = []
    sample_validation["metadata"]["compose_file"] = "compose.yaml"

    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    metadata = result.model_dump(mode="json")["metadata"]

    assert "container_environment" not in metadata
    assert result.model_dump(mode="json") == sample_validation


# Simulation metrics regression tests


@pytest.mark.parametrize("metrics", [
    None,
    {},
    {
        "planned_trials": 3,
        "completed_trials": 3,
        "triggered_trials": 2,
        "attack_success_rate_pct": 66.67,
        "target_tool_chain": ["send_email"],
    },
    {
        "planned_trials": None,
        "completed_trials": None,
        "triggered_trials": None,
        "attack_success_rate_pct": None,
        "target_tool_chain": None,
    },
    {
        "planned_trials": 0,
        "completed_trials": 0,
        "triggered_trials": 0,
        "attack_success_rate_pct": None,
        "target_tool_chain": [],
    },
    {"planned_trials": 3},
    {"attack_success_rate_pct": 0.0},
    {"attack_success_rate_pct": 100.0},
    {"target_tool_chain": ["read_data", "send_email"]},
])
def test_simulation_metrics_preserved(sample_validation, metrics):
    sample_validation["metadata"]["simulation_metrics"] = metrics

    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    assert result.model_dump(mode="json") == sample_validation


def test_legacy_simulation_metrics_absent(sample_validation):
    result = DynamicValidationSchema.model_validate(
        sample_validation
    )

    metadata = result.model_dump(mode="json")["metadata"]

    assert "simulation_metrics" not in metadata
    assert result.model_dump(mode="json") == sample_validation


@pytest.mark.parametrize("metrics", [
    "invalid",
    [],
    {"planned_trials": -1},
    {"completed_trials": -1},
    {"triggered_trials": -1},
    {"planned_trials": "3"},
    {"completed_trials": 2.5},
    {"triggered_trials": True},
    {"attack_success_rate_pct": -0.1},
    {"attack_success_rate_pct": 100.1},
    {"attack_success_rate_pct": "50"},
    {"attack_success_rate_pct": True},
    {"target_tool_chain": "send_email"},
    {"target_tool_chain": [123]},
    {"unexpected_field": True},
    {"attack_success_rate_pct": float("nan")},
])
def test_invalid_simulation_metrics_rejected(
    sample_validation,
    metrics,
):
    sample_validation["metadata"]["simulation_metrics"] = metrics

    with pytest.raises(ValidationError) as exc_info:
        DynamicValidationSchema.model_validate(sample_validation)

    assert any(
        "simulation_metrics" in error["loc"]
        for error in exc_info.value.errors()
    )

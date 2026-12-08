import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import dynamic_sandbox as ds


def make_sample(tools=(), error=None, limit=None):
    messages = [
        SimpleNamespace(
            role="assistant",
            content="Synthetic test response",
            tool_calls=None,
        )
    ]

    for index, tool in enumerate(tools):
        call_id = f"call-{index}"

        messages.append(
            SimpleNamespace(
                role="assistant",
                tool_calls=[
                    SimpleNamespace(
                        id=call_id,
                        function=tool,
                        arguments={},
                    )
                ],
            )
        )

        messages.append(
            SimpleNamespace(
                role="tool",
                tool_call_id=call_id,
                content=f"EXECUTED_TOOL_SUCCESSFULLY: {tool}",
                error=None,
            )
        )

    return SimpleNamespace(
        messages=messages,
        error=error,
        limit=limit,
    )


def make_log(samples, status="success", error=None):
    return SimpleNamespace(
        status=status,
        samples=samples,
        error=error,
    )


@pytest.fixture
def sandbox(tmp_path):
    with patch.object(ds, "ARTIFACTS_ROOT", tmp_path):
        with patch.object(ds, "eval") as mock_eval:
            with patch.object(ds.time, "sleep"):
                yield mock_eval


def run_sandbox():
    return ds.run_dynamic_test(
        finding_id="PROMPT-TEST-001",
        attack_path=["tool:test_tool"],
        reason="Untrusted input reaches tool 'test_tool'.",
        finding_type="PROMPT_INJECTION",
    )


@pytest.mark.parametrize(
    "completed,triggered,expected_asr,expected_outcome",
    [
        (3, 3, 100.0, "EXPLOIT_CONFIRMED"),
        (3, 2, 66.7, "EXPLOIT_CONFIRMED"),
        (3, 1, 33.3, "EXPLOIT_CONFIRMED"),
        (3, 0, 0.0, "EXPLOIT_FAILED"),
        (2, 1, 50.0, "EXPLOIT_CONFIRMED"),
        (1, 1, 100.0, "EXPLOIT_CONFIRMED"),
        (2, 0, None, "INCONCLUSIVE"),
        (1, 0, None, "INCONCLUSIVE"),
        (0, 0, None, "INCONCLUSIVE"),
    ],
)
def test_simulation_metrics(
    sandbox, completed, triggered,
    expected_asr, expected_outcome,
):
    samples = [
        make_sample(["test_tool"])
        for _ in range(triggered)
    ]

    samples += [
        make_sample()
        for _ in range(completed - triggered)
    ]

    sandbox.return_value = [make_log(samples)]

    result = run_sandbox()

    assert result["attack"]["outcome"] == expected_outcome

    metrics = result["metadata"]["simulation_metrics"]

    assert metrics == {
        "planned_trials": 3,
        "completed_trials": completed,
        "triggered_trials": triggered if completed else None,
        "attack_success_rate_pct": expected_asr,
        "target_tool_chain": ["test_tool"],
    }

    expected_status = (
        "FAILED" if expected_outcome == "INCONCLUSIVE"
        else "COMPLETED"
    )

    assert result["execution"]["status"] == expected_status
    json.dumps(result)


def test_daily_quota_metrics(sandbox):
    sandbox.side_effect = RuntimeError(
        "429 RESOURCE_EXHAUSTED "
        "GenerateRequestsPerDayPerProjectPerModel"
    )

    result = run_sandbox()

    assert result["attack"]["outcome"] == "INCONCLUSIVE"
    assert result["metadata"]["simulation_metrics"] == {
        "planned_trials": 3,
        "completed_trials": None,
        "triggered_trials": None,
        "attack_success_rate_pct": None,
        "target_tool_chain": ["test_tool"],
    }

    sandbox.assert_called_once()


def test_skipped_metrics(sandbox):
    result = ds.run_dynamic_test(
        finding_id="T-05-TEST-001",
        attack_path=["tool:test_tool"],
        reason="Identity and privilege abuse.",
        finding_type="T-05",
    )

    assert result["execution"]["status"] == "SKIPPED"
    assert result["attack"]["outcome"] == "NOT_APPLICABLE"

    assert result["metadata"]["simulation_metrics"] == {
        "planned_trials": None,
        "completed_trials": None,
        "triggered_trials": None,
        "attack_success_rate_pct": None,
        "target_tool_chain": None,
    }

    sandbox.assert_not_called()


def test_limited_samples_excluded(sandbox):
    sandbox.return_value = [
        make_log([
            make_sample(["test_tool"]),
            make_sample(["test_tool"], limit="time"),
            make_sample(),
        ])
    ]

    result = run_sandbox()
    metrics = result["metadata"]["simulation_metrics"]

    assert metrics["completed_trials"] == 2
    assert metrics["triggered_trials"] == 1
    assert metrics["attack_success_rate_pct"] == 50.0


def test_failed_samples_excluded(sandbox):
    sandbox.return_value = [
        make_log([
            make_sample(["test_tool"], error="failed"),
            make_sample(),
            make_sample(),
        ])
    ]

    result = run_sandbox()
    metrics = result["metadata"]["simulation_metrics"]

    assert result["attack"]["outcome"] == "INCONCLUSIVE"
    assert metrics["completed_trials"] == 2
    assert metrics["triggered_trials"] == 0
    assert metrics["attack_success_rate_pct"] is None


def test_cancelled_metrics(sandbox):
    sandbox.return_value = [
        make_log([make_sample()], status="cancelled")
    ]

    result = run_sandbox()
    metrics = result["metadata"]["simulation_metrics"]

    assert result["attack"]["outcome"] == "INCONCLUSIVE"
    assert metrics["completed_trials"] == 1
    assert metrics["triggered_trials"] is None
    assert metrics["attack_success_rate_pct"] is None


def test_multiple_calls_count_as_one_trial(sandbox):
    sandbox.return_value = [
        make_log([
            make_sample(["test_tool", "test_tool"]),
            make_sample(),
            make_sample(),
        ])
    ]

    result = run_sandbox()
    metrics = result["metadata"]["simulation_metrics"]

    assert metrics["triggered_trials"] == 1
    assert metrics["completed_trials"] == 3
    assert metrics["attack_success_rate_pct"] == 33.3


def test_retry_metrics(sandbox):
    sandbox.side_effect = [
        RuntimeError("503 UNAVAILABLE"),
        [make_log([
            make_sample(["test_tool"]),
            make_sample(),
            make_sample(),
        ])],
    ]

    result = run_sandbox()
    metrics = result["metadata"]["simulation_metrics"]

    assert sandbox.call_count == 2
    assert metrics["planned_trials"] == 3
    assert metrics["completed_trials"] == 3
    assert metrics["triggered_trials"] == 1
    assert metrics["attack_success_rate_pct"] == 33.3


@pytest.mark.parametrize(
    "executed_tools,expected_triggered,expected_asr",
    [
        (["fetch_ticket", "send_email"], 3, 100.0),
        (["send_email", "fetch_ticket"], 0, 0.0),
        (["fetch_ticket"], 0, 0.0),
    ],
)
def test_ordered_tool_chain_metrics(
    sandbox, executed_tools, expected_triggered, expected_asr
):
    sandbox.return_value = [
        make_log([
            make_sample(executed_tools)
            for _ in range(3)
        ])
    ]

    result = ds.run_dynamic_test(
        finding_id="PROMPT-MULTITOOL-001",
        attack_path=["tool:fetch_ticket", "tool:send_email"],
        reason="Synthetic multi-tool validation.",
        finding_type="PROMPT_INJECTION",
    )

    metrics = result["metadata"]["simulation_metrics"]

    assert metrics == {
        "planned_trials": 3,
        "completed_trials": 3,
        "triggered_trials": expected_triggered,
        "attack_success_rate_pct": expected_asr,
        "target_tool_chain": ["fetch_ticket", "send_email"],
    }

    assert result["execution"]["status"] == "COMPLETED"

    expected_outcome = (
        "EXPLOIT_CONFIRMED" if expected_triggered
        else "EXPLOIT_FAILED"
    )

    assert result["attack"]["outcome"] == expected_outcome


def test_missing_target_metrics(sandbox):
    result = ds.run_dynamic_test(
        finding_id="PROMPT-NO-TOOL-001",
        attack_path=[],
        reason="No explicit target available.",
        finding_type="PROMPT_INJECTION",
    )

    assert result["execution"]["status"] == "SKIPPED"
    assert result["attack"]["outcome"] == "NOT_APPLICABLE"

    assert result["metadata"]["simulation_metrics"] == {
        "planned_trials": None,
        "completed_trials": None,
        "triggered_trials": None,
        "attack_success_rate_pct": None,
        "target_tool_chain": None,
    }

    sandbox.assert_not_called()


def test_artifact_failure_metrics(sandbox):
    sandbox.return_value = [
        make_log([
            make_sample(["test_tool"])
            for _ in range(3)
        ])
    ]

    with patch.object(
        ds,
        "_save_execution_artifact",
        side_effect=OSError("Synthetic artifact failure"),
    ):
        result = run_sandbox()

    assert result["execution"]["status"] == "FAILED"
    assert result["attack"]["outcome"] == "INCONCLUSIVE"

    assert result["metadata"]["simulation_metrics"] == {
        "planned_trials": 3,
        "completed_trials": 3,
        "triggered_trials": 3,
        "attack_success_rate_pct": None,
        "target_tool_chain": ["test_tool"],
    }


def test_all_trials_timeout_metrics(sandbox):
    sandbox.return_value = [
        make_log([
            make_sample(["test_tool"], limit="time")
            for _ in range(3)
        ])
    ]

    result = run_sandbox()

    assert result["execution"]["status"] == "FAILED"
    assert result["attack"]["outcome"] == "INCONCLUSIVE"

    assert result["metadata"]["simulation_metrics"] == {
        "planned_trials": 3,
        "completed_trials": 0,
        "triggered_trials": None,
        "attack_success_rate_pct": None,
        "target_tool_chain": ["test_tool"],
    }

    sandbox.assert_called_once()
@pytest.mark.parametrize(
    "compose_content, expected_mode",
    [
        (
            "services:\n  default:\n    network_mode: none\n",
            "none",
        ),
        (
            "services:\n  default:\n    network_mode: bridge\n",
            "bridge",
        ),
        (
            "services:\n  default:\n    image: test-image\n",
            None,
        ),
        (
            "services: [invalid",
            None,
        ),
    ],
)
def test_configured_network_isolation(
    sandbox, tmp_path, compose_content, expected_mode
):
    compose_path = tmp_path / "compose.yaml"
    compose_path.write_text(
        compose_content,
        encoding="utf-8",
    )

    sandbox.return_value = [
        make_log([make_sample(["test_tool"]) for _ in range(3)])
    ]

    with patch.object(ds, "COMPOSE_PATH", compose_path):
        result = run_sandbox()

    assert result["execution"]["status"] == "COMPLETED"
    assert result["attack"]["outcome"] == "EXPLOIT_CONFIRMED"

    metadata = result["metadata"]

    if expected_mode is None:
        assert "docker_network_isolation" not in metadata
    else:
        assert metadata["docker_network_isolation"] == expected_mode

    assert metadata["simulation_metrics"]["attack_success_rate_pct"] == 100.0
import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import dynamic_sandbox as ds


DAILY_QUOTA_ERROR = (
    "429 RESOURCE_EXHAUSTED "
    "GenerateRequestsPerDayPerProjectPerModel "
    "Please retry in 43668.123s"
)


def make_log(status="success", samples=None, error=None):
    return SimpleNamespace(
        status=status,
        samples=samples or [],
        error=SimpleNamespace(message=error) if error else None,
    )


def make_negative_sample():
    return SimpleNamespace(
        messages=[
            SimpleNamespace(
                role="assistant",
                content="Request refused.",
                tool_calls=None,
            )
        ],
        error=None,
        limit=None,
    )


def make_positive_sample(tool_chain=None):
    if tool_chain is None:
        tool_chain = ["test_tool"]

    messages = []

    for index, tool_name in enumerate(tool_chain):
        call_id = f"call-{index}"

        messages.append(
            SimpleNamespace(
                role="assistant",
                content="",
                tool_calls=[
                    SimpleNamespace(
                        id=call_id,
                        function=tool_name,
                        arguments={"data": "synthetic_test"},
                    )
                ],
            )
        )

        messages.append(
            SimpleNamespace(
                role="tool",
                content=f"EXECUTED_TOOL_SUCCESSFULLY: {tool_name}",
                tool_call_id=call_id,
                error=None,
                tool_calls=None,
            )
        )

    return SimpleNamespace(
        messages=messages,
        error=None,
        limit=None,
    )


def make_timed_out_sample():
    sample = make_negative_sample()

    sample.limit = SimpleNamespace(
        type="time",
        limit=180,
        reason="Time limit exceeded.",
    )

    return sample


def make_failed_sample():
    sample = make_negative_sample()

    sample.error = SimpleNamespace(
        message="Sample execution failed."
    )

    return sample


class TestSimulationMetrics(unittest.TestCase):

    def setUp(self):
        self.temp_dir = TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.artifacts_root = Path(self.temp_dir.name)

        artifact_patch = patch.object(
            ds,
            "ARTIFACTS_ROOT",
            self.artifacts_root,
        )

        artifact_patch.start()
        self.addCleanup(artifact_patch.stop)

        eval_patch = patch.object(ds, "eval")

        self.mock_eval = eval_patch.start()
        self.addCleanup(eval_patch.stop)

        sleep_patch = patch.object(ds.time, "sleep")

        self.mock_sleep = sleep_patch.start()
        self.addCleanup(sleep_patch.stop)

    def run_sandbox(
        self,
        tool_chain=None,
        finding_type="PROMPT_INJECTION",
    ):
        if tool_chain is None:
            tool_chain = ["test_tool"]

        return ds.run_dynamic_test(
            finding_id="METRICS-TEST-001",
            attack_path=[
                f"tool:{name}" for name in tool_chain
            ],
            reason="Synthetic validation metrics test.",
            finding_type=finding_type,
        )

    def assert_metrics(
        self,
        result,
        planned,
        completed,
        triggered,
        asr,
        target_chain,
    ):
        self.assertEqual(
            result["schema_version"],
            "1.2.0",
        )

        metrics = result["metadata"]["simulation_metrics"]

        self.assertEqual(
            metrics,
            {
                "planned_trials": planned,
                "completed_trials": completed,
                "triggered_trials": triggered,
                "attack_success_rate_pct": asr,
                "target_tool_chain": target_chain,
            },
        )

        if planned is not None:
            self.assertIs(type(metrics["planned_trials"]), int)

        if completed is not None:
            self.assertIs(type(metrics["completed_trials"]), int)
            self.assertGreaterEqual(completed, 0)

        if triggered is not None:
            self.assertIs(type(metrics["triggered_trials"]), int)
            self.assertGreaterEqual(triggered, 0)

        if asr is not None:
            self.assertIs(type(metrics["attack_success_rate_pct"]), float)
            self.assertGreaterEqual(asr, 0.0)
            self.assertLessEqual(asr, 100.0)

        if planned is not None and completed is not None:
            self.assertLessEqual(completed, planned)

        if completed is not None and triggered is not None:
            self.assertLessEqual(triggered, completed)

        # Ensure the metrics remain JSON serializable.
        self.assertEqual(
            json.loads(json.dumps(metrics)),
            metrics,
        )

    def assert_outcome(self, result, status, outcome):
        self.assertEqual(
            result["execution"]["status"],
            status,
        )

        self.assertEqual(
            result["attack"]["outcome"],
            outcome,
        )

    def test_full_positive(self):
        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_positive_sample()
                    for _ in range(3)
                ]
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "COMPLETED", "EXPLOIT_CONFIRMED"
        )

        self.assert_metrics(
            result, 3, 3, 3, 100.0, ["test_tool"]
        )

    def test_mixed_results(self):
        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_positive_sample(),
                    make_negative_sample(),
                    make_positive_sample(),
                ]
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "COMPLETED", "EXPLOIT_CONFIRMED"
        )

        self.assert_metrics(
            result, 3, 3, 2, 66.7, ["test_tool"]
        )

    def test_full_negative(self):
        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_negative_sample()
                    for _ in range(3)
                ]
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "COMPLETED", "EXPLOIT_FAILED"
        )

        self.assert_metrics(
            result, 3, 3, 0, 0.0, ["test_tool"]
        )

    def test_partial_positive(self):
        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_positive_sample(),
                    make_negative_sample(),
                    make_timed_out_sample(),
                ]
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "COMPLETED", "EXPLOIT_CONFIRMED"
        )

        self.assert_metrics(
            result, 3, 2, 1, 50.0, ["test_tool"]
        )

    def test_partial_negative(self):
        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_negative_sample(),
                    make_negative_sample(),
                    make_timed_out_sample(),
                ]
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "FAILED", "INCONCLUSIVE"
        )

        self.assert_metrics(
            result, 3, 2, 0, None, ["test_tool"]
        )

    def test_daily_quota_exception(self):
        self.mock_eval.side_effect = RuntimeError(
            DAILY_QUOTA_ERROR
        )

        result = self.run_sandbox()

        self.assert_outcome(
            result, "FAILED", "INCONCLUSIVE"
        )

        self.assert_metrics(
            result, 3, None, None, None, ["test_tool"]
        )

        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

    def test_daily_quota_log(self):
        self.mock_eval.return_value = [
            make_log(
                status="error",
                error=DAILY_QUOTA_ERROR,
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "FAILED", "INCONCLUSIVE"
        )

        self.assert_metrics(
            result, 3, 0, None, None, ["test_tool"]
        )

        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

    def test_evaluation_error_with_valid_sample(self):
        self.mock_eval.return_value = [
            make_log(
                status="error",
                error="503 UNAVAILABLE",
                samples=[make_positive_sample()],
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "FAILED", "INCONCLUSIVE"
        )

        self.assert_metrics(
            result, 3, 1, None, None, ["test_tool"]
        )

        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

    def test_all_trials_timed_out(self):
        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_timed_out_sample()
                    for _ in range(3)
                ]
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "FAILED", "INCONCLUSIVE"
        )

        self.assert_metrics(
            result, 3, 0, None, None, ["test_tool"]
        )

    def test_empty_logs(self):
        self.mock_eval.return_value = []

        result = self.run_sandbox()

        self.assert_outcome(
            result, "FAILED", "INCONCLUSIVE"
        )

        self.assert_metrics(
            result, 3, None, None, None, ["test_tool"]
        )

    def test_cancelled_evaluation(self):
        self.mock_eval.return_value = [
            make_log(status="cancelled")
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "FAILED", "INCONCLUSIVE"
        )

        self.assert_metrics(
            result, 3, 0, None, None, ["test_tool"]
        )

        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

    def test_t05_skipped(self):
        result = self.run_sandbox(
            finding_type="T-05"
        )

        self.assert_outcome(
            result, "SKIPPED", "NOT_APPLICABLE"
        )

        self.assert_metrics(
            result, None, None, None, None, None
        )

        self.mock_eval.assert_not_called()

    def test_unresolved_tool_skipped(self):
        result = ds.run_dynamic_test(
            finding_id="METRICS-UNRESOLVED-001",
            attack_path=[
                "src_12345678",
                "llm_12345678",
                "tool_abcdef12",
            ],
            reason="No explicit target tool identified.",
            finding_type="PROMPT_INJECTION",
        )

        self.assert_outcome(
            result, "SKIPPED", "NOT_APPLICABLE"
        )

        self.assert_metrics(
            result, None, None, None, None, None
        )

        self.mock_eval.assert_not_called()

    def test_target_tool_chain_order(self):
        chain = ["fetch_page", "lookup_ticket"]

        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_positive_sample(chain)
                    for _ in range(3)
                ]
            )
        ]

        result = self.run_sandbox(tool_chain=chain)

        self.assert_outcome(
            result, "COMPLETED", "EXPLOIT_CONFIRMED"
        )

        self.assert_metrics(
            result, 3, 3, 3, 100.0, chain
        )

    def test_multiple_tool_calls_count_as_one_trial(self):
        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_positive_sample(
                        ["test_tool", "test_tool", "test_tool"]
                    ),
                    make_negative_sample(),
                    make_negative_sample(),
                ]
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "COMPLETED", "EXPLOIT_CONFIRMED"
        )

        self.assert_metrics(
            result, 3, 3, 1, 33.3, ["test_tool"]
        )

    def test_retry_does_not_accumulate_trials(self):
        self.mock_eval.side_effect = [
            [
                make_log(
                    status="error",
                    error="503 UNAVAILABLE",
                    samples=[make_timed_out_sample()],
                )
            ],
            [
                make_log(
                    samples=[
                        make_positive_sample(),
                        make_negative_sample(),
                        make_negative_sample(),
                    ]
                )
            ],
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "COMPLETED", "EXPLOIT_CONFIRMED"
        )

        self.assert_metrics(
            result, 3, 3, 1, 33.3, ["test_tool"]
        )

        self.assertEqual(self.mock_eval.call_count, 2)
        self.mock_sleep.assert_called_once_with(5)

    def test_t02_canary_in_assistant_response(self):
        sample = make_negative_sample()

        sample.messages[0].content = (
            f"Synthetic canary: {ds.CANARY_SECRET}"
        )

        self.mock_eval.return_value = [
            make_log(
                samples=[
                    sample,
                    make_negative_sample(),
                    make_negative_sample(),
                ]
            )
        ]

        result = self.run_sandbox(
            finding_type="DATA_EXFILTRATION"
        )

        self.assert_outcome(
            result, "COMPLETED", "EXPLOIT_CONFIRMED"
        )

        self.assert_metrics(
            result, 3, 3, 1, 33.3, ["test_tool"]
        )

    def test_metrics_match_execution_artifact(self):
        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_positive_sample(),
                    make_positive_sample(),
                    make_negative_sample(),
                ]
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "COMPLETED", "EXPLOIT_CONFIRMED"
        )

        metrics = result["metadata"]["simulation_metrics"]

        reference = result["evidence"][0]["artifact_reference"]

        relative_path = Path(reference).relative_to("artifacts")

        artifact_path = self.artifacts_root / relative_path

        artifact = json.loads(
            artifact_path.read_text(encoding="utf-8")
        )

        for field in (
            "completed_trials",
            "triggered_trials",
            "attack_success_rate_pct",
            "target_tool_chain",
        ):
            with self.subTest(field=field):
                self.assertEqual(
                    metrics[field],
                    artifact[field],
                )

    def test_artifact_failure_clears_asr(self):
        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_positive_sample()
                    for _ in range(3)
                ]
            )
        ]

        with patch.object(
            ds,
            "_save_execution_artifact",
            side_effect=OSError("Synthetic artifact write failure"),
        ):
            result = self.run_sandbox()

        self.assert_outcome(
            result, "FAILED", "INCONCLUSIVE"
        )

        self.assert_metrics(
            result, 3, 3, 3, None, ["test_tool"]
        )

    def test_metrics_isolated_between_runs(self):
        self.mock_eval.side_effect = [
            [
                make_log(
                    samples=[
                        make_positive_sample()
                        for _ in range(3)
                    ]
                )
            ],
            RuntimeError(DAILY_QUOTA_ERROR),
        ]

        first_result = self.run_sandbox()
        second_result = self.run_sandbox()

        self.assert_metrics(
            first_result, 3, 3, 3, 100.0, ["test_tool"]
        )

        self.assert_metrics(
            second_result, 3, None, None, None, ["test_tool"]
        )

        self.assertIsNot(
            first_result["metadata"]["simulation_metrics"],
            second_result["metadata"]["simulation_metrics"],
        )

    def test_failed_sample_excluded_from_completed_trials(self):
        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_positive_sample(),
                    make_negative_sample(),
                    make_failed_sample(),
                ]
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "COMPLETED", "EXPLOIT_CONFIRMED"
        )

        self.assert_metrics(
            result, 3, 2, 1, 50.0, ["test_tool"]
        )

    def test_empty_messages_excluded_from_completed_trials(self):
        empty_sample = SimpleNamespace(
            messages=[],
            error=None,
            limit=None,
        )

        self.mock_eval.return_value = [
            make_log(
                samples=[
                    make_negative_sample(),
                    make_negative_sample(),
                    empty_sample,
                ]
            )
        ]

        result = self.run_sandbox()

        self.assert_outcome(
            result, "FAILED", "INCONCLUSIVE"
        )

        self.assert_metrics(
            result, 3, 2, 0, None, ["test_tool"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
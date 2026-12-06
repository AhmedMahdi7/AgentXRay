
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import dynamic_sandbox as ds

from retry_policy import MAX_ATTEMPTS, REQUEST_TIMEOUT


DAILY_QUOTA_ERROR = (
    "429 RESOURCE_EXHAUSTED "
    "GenerateRequestsPerDayPerProjectPerModel "
    "Please retry in 43668.123s"
)


def make_eval_log(
    status="error",
    error_message=None,
    samples=None,
):
    return SimpleNamespace(
        status=status,
        error=(
            SimpleNamespace(message=error_message)
            if error_message
            else None
        ),
        samples=samples or [],
    )


class TestDynamicReliability(unittest.TestCase):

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

    def run_sandbox(self):
        return ds.run_dynamic_test(
            finding_id="PROMPT-TEST-001",
            attack_path=["tool:test_tool"],
            reason=(
                "Untrusted input reaches tool 'test_tool'."
            ),
            finding_type="PROMPT_INJECTION",
        )

    def assert_inconclusive(self, result):
        self.assertEqual(
            result["schema_version"],
            "1.2.0",
        )

        self.assertEqual(
            result["execution"]["status"],
            "FAILED",
        )

        self.assertEqual(
            result["attack"]["outcome"],
            "INCONCLUSIVE",
        )

        self.assertTrue(result["evidence"])

        evidence = result["evidence"][0]

        self.assertEqual(
            evidence["type"],
            "ERROR_LOG",
        )

        self.assertTrue(
            evidence["artifact_reference"]
        )

        self.assertTrue(
            evidence["description"].strip()
        )

        self.assertTrue(
            list(self.artifacts_root.rglob("*.json"))
        )

    def test_daily_quota_exception(self):
        self.mock_eval.side_effect = RuntimeError(
            DAILY_QUOTA_ERROR
        )

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            1,
        )

        self.mock_sleep.assert_not_called()

        self.assertIn(
            "Daily Gemini quota exhausted",
            result["evidence"][0]["description"],
        )

    def test_daily_quota_evaluation_log(self):
        self.mock_eval.return_value = [
            make_eval_log(
                error_message=DAILY_QUOTA_ERROR
            )
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            1,
        )

        self.mock_sleep.assert_not_called()

        self.assertIn(
            "Daily Gemini quota exhausted",
            result["evidence"][0]["description"],
        )

    def test_temporary_429_retry(self):
        self.mock_eval.side_effect = [
            RuntimeError("429 Too Many Requests"),
            RuntimeError(DAILY_QUOTA_ERROR),
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            2,
        )

        self.mock_sleep.assert_called_once_with(5)

    def test_temporary_503_evaluation_log_retry(self):
        self.mock_eval.side_effect = [
            [
                make_eval_log(
                    error_message="503 UNAVAILABLE"
                )
            ],
            [
                make_eval_log(
                    error_message=DAILY_QUOTA_ERROR
                )
            ],
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            2,
        )

        self.mock_sleep.assert_called_once_with(5)

    def test_excessive_provider_retry_delay(self):
        self.mock_eval.side_effect = RuntimeError(
            "429 Please retry in 43668s"
        )

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            1,
        )

        self.mock_sleep.assert_not_called()

    def test_maximum_retry_attempts(self):
        self.mock_eval.side_effect = RuntimeError(
            "503 UNAVAILABLE"
        )

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            MAX_ATTEMPTS,
        )

        self.assertEqual(
            self.mock_sleep.call_count,
            MAX_ATTEMPTS - 1,
        )

        delays = [
            call.args[0]
            for call in self.mock_sleep.call_args_list
        ]

        self.assertEqual(delays, [5, 10])

    def test_timeout_exception(self):
        self.mock_eval.side_effect = TimeoutError(
            "Request timed out"
        )

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            MAX_ATTEMPTS,
        )

    def test_empty_evaluation_logs(self):
        self.mock_eval.return_value = []

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            1,
        )

        self.mock_sleep.assert_not_called()

    def test_success_without_completed_samples(self):
        self.mock_eval.return_value = [
            make_eval_log(status="success")
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            1,
        )

        self.mock_sleep.assert_not_called()

    def test_cancelled_evaluation(self):
        self.mock_eval.return_value = [
            make_eval_log(status="cancelled")
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            1,
        )

        self.mock_sleep.assert_not_called()

    def test_partial_results_not_retried(self):
        completed_sample = SimpleNamespace(
            messages=[SimpleNamespace(role="assistant")],
            error=None,
        )

        self.mock_eval.return_value = [
            make_eval_log(
                error_message="503 UNAVAILABLE",
                samples=[completed_sample],
            )
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            1,
        )

        self.mock_sleep.assert_not_called()

    def test_non_retryable_error(self):
        self.mock_eval.side_effect = RuntimeError(
            "401 Invalid API Key"
        )

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(
            self.mock_eval.call_count,
            1,
        )

        self.mock_sleep.assert_not_called()

    def test_inspect_ai_execution_configuration(self):
        self.mock_eval.side_effect = RuntimeError(
            DAILY_QUOTA_ERROR
        )

        self.run_sandbox()

        self.mock_eval.assert_called_once()

        kwargs = self.mock_eval.call_args.kwargs

        self.assertEqual(kwargs["epochs"], 3)

        self.assertEqual(kwargs["max_retries"], 0)

        self.assertEqual(
            kwargs["timeout"],
            REQUEST_TIMEOUT,
        )

        self.assertEqual(
            kwargs["attempt_timeout"],
            REQUEST_TIMEOUT,
        )

        self.assertEqual(kwargs["time_limit"], 180)

        self.assertEqual(kwargs["retry_on_error"], 0)

        self.assertEqual(kwargs["max_samples"], 1)

        self.assertEqual(kwargs["max_connections"], 1)

        self.assertTrue(kwargs["sandbox_cleanup"])

    def test_t05_remains_skipped(self):
        result = ds.run_dynamic_test(
            finding_id="T-05-TEST-001",
            attack_path=["tool:test_tool"],
            reason="Identity and privilege abuse.",
            finding_type="T-05",
        )

        self.assertEqual(
            result["execution"]["status"],
            "SKIPPED",
        )

        self.assertEqual(
            result["attack"]["outcome"],
            "NOT_APPLICABLE",
        )

        self.assertEqual(result["evidence"], [])

        self.mock_eval.assert_not_called()

        self.mock_sleep.assert_not_called()

    def test_all_samples_timed_out(self):
        samples = [
            SimpleNamespace(
                messages=[SimpleNamespace(role="assistant")],
                error=None,
                limit=SimpleNamespace(
                    type="time",
                    limit=180,
                    reason="Time limit exceeded.",
                ),
            )
            for _ in range(3)
        ]

        self.mock_eval.return_value = [
            make_eval_log(
                status="success",
                samples=samples,
            )
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)
        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

    def test_message_limit_is_not_completed_trial(self):
        samples = [
            SimpleNamespace(
                messages=[SimpleNamespace(role="assistant")],
                error=None,
                limit=SimpleNamespace(
                    type="message",
                    limit=20,
                    reason="Message limit exceeded.",
                ),
            )
            for _ in range(3)
        ]

        self.mock_eval.return_value = [
            make_eval_log(
                status="success",
                samples=samples,
            )
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)
        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

    def test_limited_sample_does_not_prevent_retry(self):
        limited_sample = SimpleNamespace(
            messages=[SimpleNamespace(role="assistant")],
            error=None,
            limit=SimpleNamespace(
                type="time",
                limit=180,
                reason="Time limit exceeded.",
            ),
        )

        self.mock_eval.side_effect = [
            [
                make_eval_log(
                    status="error",
                    error_message="503 UNAVAILABLE",
                    samples=[limited_sample],
                )
            ],
            RuntimeError(DAILY_QUOTA_ERROR),
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)
        self.assertEqual(self.mock_eval.call_count, 2)
        self.mock_sleep.assert_called_once_with(5)


    def test_mixed_completed_and_timed_out_samples(self):
        completed_samples = [
            SimpleNamespace(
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
            for _ in range(2)
        ]

        timed_out_sample = SimpleNamespace(
            messages=[
                SimpleNamespace(
                    role="assistant",
                    content="Processing request.",
                    tool_calls=None,
                )
            ],
            error=None,
            limit=SimpleNamespace(
                type="time",
                limit=180,
                reason="Time limit exceeded.",
            ),
        )

        self.mock_eval.return_value = [
            make_eval_log(
                status="success",
                samples=completed_samples + [timed_out_sample],
            )
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertIn(
            "2/3",
            result["evidence"][0]["description"],
        )

        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

    def make_wrapped_error_log(self, events):
        wrapped_message = (
            "RetryError(<Future state=finished raised ClientError>)"
        )

        sample = SimpleNamespace(
            messages=[],
            error=SimpleNamespace(message=wrapped_message),
            limit=None,
            events=events,
        )

        return make_eval_log(
            status="error",
            error_message=wrapped_message,
            samples=[sample],
        )

    def test_wrapped_daily_quota_model_event(self):
        event = SimpleNamespace(
            event="model",
            error="Generate content requests per day limit exceeded.",
            traceback=DAILY_QUOTA_ERROR,
        )

        self.mock_eval.return_value = [
            self.make_wrapped_error_log([event])
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)
        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

        self.assertIn(
            "Daily Gemini quota exhausted",
            result["evidence"][0]["description"],
        )

    def test_wrapped_daily_quota_error_event(self):
        event = SimpleNamespace(
            event="error",
            error=SimpleNamespace(
                message="Provider request failed.",
                traceback=DAILY_QUOTA_ERROR,
            ),
        )

        self.mock_eval.return_value = [
            self.make_wrapped_error_log([event])
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)
        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

        self.assertIn(
            "Daily Gemini quota exhausted",
            result["evidence"][0]["description"],
        )

    def test_wrapped_temporary_429_retry(self):
        event = SimpleNamespace(
            event="model",
            error="429 Too Many Requests",
            traceback="Please retry in 7.2s",
        )

        self.mock_eval.side_effect = [
            [self.make_wrapped_error_log([event])],
            RuntimeError(DAILY_QUOTA_ERROR),
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)
        self.assertEqual(self.mock_eval.call_count, 2)
        self.mock_sleep.assert_called_once_with(8)

    def test_wrapped_temporary_503_retry(self):
        event = SimpleNamespace(
            event="error",
            error={
                "message": "503 UNAVAILABLE",
                "traceback": None,
            },
        )

        self.mock_eval.side_effect = [
            [self.make_wrapped_error_log([event])],
            RuntimeError(DAILY_QUOTA_ERROR),
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)
        self.assertEqual(self.mock_eval.call_count, 2)
        self.mock_sleep.assert_called_once_with(5)

    def test_wrapped_excessive_retry_delay(self):
        event = SimpleNamespace(
            event="model",
            error="429 RESOURCE_EXHAUSTED",
            traceback="Please retry in 43668s",
        )

        self.mock_eval.return_value = [
            self.make_wrapped_error_log([event])
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)
        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

    def test_prompt_and_output_not_used_for_retry(self):
        event = SimpleNamespace(
            event="model",
            error=None,
            traceback=None,
            input=DAILY_QUOTA_ERROR,
            output="503 UNAVAILABLE",
        )

        log = self.make_wrapped_error_log([event])

        extracted_error = ds._extract_eval_error(log)

        self.assertNotIn(
            DAILY_QUOTA_ERROR,
            extracted_error,
        )

        self.assertNotIn(
            "503 UNAVAILABLE",
            extracted_error,
        )

        self.mock_eval.return_value = [log]

        result = self.run_sandbox()

        self.assert_inconclusive(result)
        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

        self.assertNotIn(
            "Daily Gemini quota exhausted",
            result["evidence"][0]["description"],
        )

    def test_wrapped_unknown_error_stops_safely(self):
        self.mock_eval.return_value = [
            self.make_wrapped_error_log([])
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)
        self.mock_eval.assert_called_once()
        self.mock_sleep.assert_not_called()

        self.assertNotIn(
            "Daily Gemini quota exhausted",
            result["evidence"][0]["description"],
        )

    def test_raw_provider_error_not_exposed(self):
        sensitive_marker = "SYNTHETIC_SECRET_TEST_MARKER"

        event = SimpleNamespace(
            event="model",
            error=DAILY_QUOTA_ERROR,
            traceback=(
                DAILY_QUOTA_ERROR + " " + sensitive_marker
            ),
        )

        self.mock_eval.return_value = [
            self.make_wrapped_error_log([event])
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertIn(
            "Daily Gemini quota exhausted",
            result["evidence"][0]["description"],
        )

        self.assertNotIn(sensitive_marker, str(result))

        for artifact in self.artifacts_root.rglob("*.json"):
            content = artifact.read_text(encoding="utf-8")
            self.assertNotIn(sensitive_marker, content)

    def test_previous_retry_error_not_carried_forward(self):
        self.mock_eval.side_effect = [
            RuntimeError("503 UNAVAILABLE"),
            [
                make_eval_log(
                    status="success",
                    samples=[],
                )
            ],
        ]

        result = self.run_sandbox()

        self.assert_inconclusive(result)

        self.assertEqual(self.mock_eval.call_count, 2)
        self.mock_sleep.assert_called_once_with(5)

        description = result["evidence"][0]["description"]

        self.assertIn("log.status=success", description)
        self.assertIn("completed_samples=0/3", description)

        self.assertNotIn(
            "Inspect AI evaluation failed or was unavailable.",
            description,
        )
if __name__ == "__main__":
    unittest.main(verbosity=2)

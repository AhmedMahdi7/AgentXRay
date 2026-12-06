
import json
import unittest

from types import SimpleNamespace
from unittest.mock import patch

from retry_policy import (
    MAX_ATTEMPTS,
    MAX_RETRY_DELAY,
    get_retry_delay,
    is_daily_quota_error,
    extract_retry_delay,
)

import llm_client
import main_llm
from prompt_builder import build_prompt


DAILY_QUOTA_ERROR = (
    "429 RESOURCE_EXHAUSTED "
    "GenerateRequestsPerDayPerProjectPerModel "
    "Please retry in 43668.123s"
)

VALID_EXPLANATION = {
    "explanation": "Static security finding detected.",
    "attack_scenario": "Hypothetical attack scenario.",
    "mitigation": "Validate untrusted input.",
    "owasp_mapping": "LLM01:2026 Prompt Injection",
}

STATIC_FINDING = {
    "finding_id": "TEST-001",
    "type": "PROMPT_INJECTION",
    "severity": "HIGH",
    "risk_score": 85,
    "attack_path": ["dynamic_source", "test_tool"],
    "reason": "Untrusted input reaches a simulated tool.",
    "evidence_mapping": [],
}


class TestRetryPolicy(unittest.TestCase):

    def test_daily_quota_detection(self):
        self.assertTrue(
            is_daily_quota_error(DAILY_QUOTA_ERROR)
        )

    def test_daily_quota_no_retry(self):
        self.assertIsNone(
            get_retry_delay(DAILY_QUOTA_ERROR, 1)
        )

    def test_temporary_429(self):
        self.assertEqual(
            get_retry_delay("429 Too Many Requests", 1),
            5,
        )

    def test_temporary_503(self):
        self.assertEqual(
            get_retry_delay("503 UNAVAILABLE", 1),
            5,
        )

    def test_provider_retry_delay(self):
        self.assertEqual(
            extract_retry_delay(
                "429 Please retry in 10.5s"
            ),
            10.5,
        )

    def test_provider_delay_rounding(self):
        self.assertEqual(
            get_retry_delay(
                "429 Please retry in 10.5s", 1
            ),
            11,
        )

    def test_excessive_retry_delay(self):
        self.assertIsNone(
            get_retry_delay(
                "429 Please retry in 43668s", 1
            )
        )

    def test_maximum_allowed_delay(self):
        self.assertEqual(
            get_retry_delay(
                f"429 Please retry in {MAX_RETRY_DELAY}s",
                1,
            ),
            MAX_RETRY_DELAY,
        )

    def test_invalid_api_key(self):
        self.assertIsNone(
            get_retry_delay("401 Invalid API Key", 1)
        )

    def test_attempt_limit(self):
        self.assertIsNone(
            get_retry_delay(
                "503 UNAVAILABLE",
                MAX_ATTEMPTS,
            )
        )

    def test_timeout_retry(self):
        self.assertEqual(
            get_retry_delay(
                TimeoutError("Request timed out"), 1
            ),
            5,
        )


class TestLLMClient(unittest.TestCase):

    def test_daily_quota_stops_immediately(self):
        with patch.object(
            llm_client.client.models,
            "generate_content",
            side_effect=RuntimeError(DAILY_QUOTA_ERROR),
        ) as generate:

            with patch("llm_client.time.sleep") as sleep:

                with self.assertRaises(RuntimeError):
                    llm_client.call_llm("system", "user")

                self.assertEqual(generate.call_count, 1)
                sleep.assert_not_called()

    def test_transient_error_then_success(self):
        with patch.object(
            llm_client.client.models,
            "generate_content",
            side_effect=[
                RuntimeError("503 UNAVAILABLE"),
                SimpleNamespace(text="Success"),
            ],
        ) as generate:

            with patch("llm_client.time.sleep") as sleep:

                result = llm_client.call_llm(
                    "system", "user"
                )

                self.assertEqual(result, "Success")
                self.assertEqual(generate.call_count, 2)
                sleep.assert_called_once_with(5)

    def test_maximum_attempts(self):
        with patch.object(
            llm_client.client.models,
            "generate_content",
            side_effect=RuntimeError("503 UNAVAILABLE"),
        ) as generate:

            with patch("llm_client.time.sleep") as sleep:

                with self.assertRaises(RuntimeError):
                    llm_client.call_llm("system", "user")

                self.assertEqual(
                    generate.call_count, MAX_ATTEMPTS
                )

                self.assertEqual(
                    sleep.call_count, MAX_ATTEMPTS - 1
                )


class TestSecurityExplanation(unittest.TestCase):

    def test_valid_json_response(self):
        response = SimpleNamespace(
            text=json.dumps(VALID_EXPLANATION)
        )

        with patch.object(
            main_llm.client.models,
            "generate_content",
            return_value=response,
        ):

            result = main_llm._generate_security_explanation(
                "system", "user"
            )

            self.assertEqual(result, VALID_EXPLANATION)

    def test_invalid_json_response(self):
        with patch.object(
            main_llm.client.models,
            "generate_content",
            return_value=SimpleNamespace(
                text="Invalid JSON"
            ),
        ) as generate:

            with self.assertRaises(RuntimeError):
                main_llm._generate_security_explanation(
                    "system", "user"
                )

            self.assertEqual(generate.call_count, 1)

    def test_missing_required_fields(self):
        with patch.object(
            main_llm.client.models,
            "generate_content",
            return_value=SimpleNamespace(
                text='{"explanation": "Incomplete"}'
            ),
        ):

            with self.assertRaises(RuntimeError):
                main_llm._generate_security_explanation(
                    "system", "user"
                )

    def test_json_array_rejected(self):
        with patch.object(
            main_llm.client.models,
            "generate_content",
            return_value=SimpleNamespace(text="[]"),
        ):

            with self.assertRaises(RuntimeError):
                main_llm._generate_security_explanation(
                    "system", "user"
                )

    def test_daily_quota_no_retry(self):
        with patch.object(
            main_llm.client.models,
            "generate_content",
            side_effect=RuntimeError(DAILY_QUOTA_ERROR),
        ) as generate:

            with patch("main_llm.time.sleep") as sleep:

                with self.assertRaises(RuntimeError):
                    main_llm._generate_security_explanation(
                        "system", "user"
                    )

                self.assertEqual(generate.call_count, 1)
                sleep.assert_not_called()

    def test_transient_429_then_success(self):
        with patch.object(
            main_llm.client.models,
            "generate_content",
            side_effect=[
                RuntimeError("429 Too Many Requests"),
                SimpleNamespace(
                    text=json.dumps(VALID_EXPLANATION)
                ),
            ],
        ) as generate:

            with patch("main_llm.time.sleep") as sleep:

                result = (
                    main_llm._generate_security_explanation(
                        "system", "user"
                    )
                )

                self.assertEqual(result, VALID_EXPLANATION)
                self.assertEqual(generate.call_count, 2)
                sleep.assert_called_once_with(5)


class TestAssessmentFallback(unittest.TestCase):

    def test_dynamic_fallback_status(self):
        result = main_llm._fallback_dynamic_validation(
            "TEST-001",
            "PROMPT_INJECTION",
            "Simulated timeout",
        )

        self.assertEqual(
            result["schema_version"], "1.2.0"
        )

        self.assertEqual(
            result["execution"]["status"], "FAILED"
        )

        self.assertEqual(
            result["attack"]["outcome"], "INCONCLUSIVE"
        )

        self.assertEqual(result["evidence"], [])

    def test_full_assessment_when_gemini_unavailable(self):
        with patch(
            "main_llm.run_dynamic_test",
            side_effect=RuntimeError(DAILY_QUOTA_ERROR),
        ):

            with patch(
                "main_llm._generate_security_explanation",
                side_effect=RuntimeError(
                    "LLM unavailable"
                ),
            ):

                result = main_llm.run_full_assessment(
                    STATIC_FINDING
                )

                self.assertEqual(
                    result["severity"],
                    STATIC_FINDING["severity"],
                )

                self.assertEqual(
                    result["risk_score"],
                    STATIC_FINDING["risk_score"],
                )

                self.assertEqual(
                    result["dynamic_validation"]
                    ["execution"]["status"],
                    "FAILED",
                )

                self.assertEqual(
                    result["dynamic_validation"]
                    ["attack"]["outcome"],
                    "INCONCLUSIVE",
                )

                explanation = result["ai_explanation"]

                for field in (
                    "explanation",
                    "attack_scenario",
                    "mitigation",
                    "owasp_mapping",
                ):
                    self.assertIsInstance(
                        explanation[field], str
                    )

                    self.assertTrue(
                        explanation[field].strip()
                    )

                self.assertIn(
                    "unavailable",
                    explanation["explanation"].lower(),
                )

                self.assertEqual(
                    explanation["owasp_mapping"],
                    "LLM01:2026 Prompt Injection",
                )

    def test_unknown_owasp_mapping(self):
        result = main_llm._fallback_owasp_mapping(
            "UNKNOWN_TYPE"
        )

        self.assertIn(
            "manual review",
            result.lower(),
        )


class TestPromptBuilder(unittest.TestCase):

    def test_inconclusive_evidence_prompt(self):
        dynamic_result = {
            "execution": {"status": "FAILED"},
            "attack": {
                "outcome": "INCONCLUSIVE",
                "description": "LLM unavailable",
            },
            "evidence": [],
        }

        system_prompt, user_prompt = build_prompt(
            STATIC_FINDING,
            dynamic_result,
        )

        self.assertIn("INCONCLUSIVE", system_prompt)
        self.assertIn("INCONCLUSIVE", user_prompt)
        self.assertIn("FAILED", user_prompt)
        self.assertIn("LLM unavailable", user_prompt)
        self.assertIn("85/100", user_prompt)

    def test_missing_dynamic_evidence(self):
        system_prompt, user_prompt = build_prompt(
            STATIC_FINDING
        )

        self.assertIn("Not executed.", user_prompt)
        self.assertIn("synthetic test agent", system_prompt)


if __name__ == "__main__":
    unittest.main(verbosity=2)

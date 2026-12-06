
import json
import sys
import unittest

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_ROOT = PROJECT_ROOT / "backend"

if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))


from security_llm_integration import create_security_llm_adapter
from dynamic_validation_schema import DynamicValidationSchema

import dynamic_sandbox as ds
import main_llm


DAILY_QUOTA_ERROR = (
    "429 RESOURCE_EXHAUSTED "
    "GenerateRequestsPerDayPerProjectPerModel "
    "Please retry in 43668.123s"
)


class TestIntegrationReliability(unittest.TestCase):

    def test_daily_quota_full_integration(self):

        report_path = (
            BACKEND_ROOT
            / "samples"
            / "devops_agent_final_report.json"
        )

        engine_report = json.loads(
            report_path.read_text(
                encoding="utf-8-sig"
            )
        )

        original_report = deepcopy(engine_report)

        count = len(engine_report["findings"])

        self.assertEqual(count, 5)

        adapter = create_security_llm_adapter()

        with TemporaryDirectory() as temp_dir:

            artifacts_root = Path(temp_dir)

            with (
                patch.object(
                    ds,
                    "ARTIFACTS_ROOT",
                    artifacts_root,
                ),
                patch.object(
                    ds,
                    "eval",
                    side_effect=RuntimeError(
                        DAILY_QUOTA_ERROR
                    ),
                ) as mock_eval,
                patch.object(
                    main_llm.client.models,
                    "generate_content",
                    side_effect=RuntimeError(
                        DAILY_QUOTA_ERROR
                    ),
                ) as mock_generate,
                patch.object(
                    ds.time,
                    "sleep",
                ) as mock_sleep,
            ):

                result = adapter(engine_report)

                # Original report must remain unchanged.
                self.assertEqual(
                    engine_report,
                    original_report,
                )

                # All findings must be preserved.
                self.assertEqual(
                    result["findings_count"],
                    count,
                )

                self.assertEqual(
                    len(result["findings"]),
                    count,
                )

                # The final report must be marked partial.
                self.assertFalse(
                    result["analysis_complete"]
                )

                self.assertEqual(
                    result["dynamic_assessment_summary"],
                    {
                        "status": "PARTIAL",
                        "total_findings": count,
                        "completed": 0,
                        "failed": count,
                        "inconclusive": 0,
                        "skipped": 0,
                    },
                )

                expected_mapping = {
                    "PROMPT_INJECTION":
                        "LLM01:2026 Prompt Injection",
                    "EXCESSIVE_AGENCY":
                        "LLM03:2026 Excessive Agency",
                    "TOOL_MISUSE":
                        "LLM03:2026 Excessive Agency",
                }

                for before, after in zip(
                    original_report["findings"],
                    result["findings"],
                ):

                    with self.subTest(
                        finding_id=before["finding_id"]
                    ):

                        # Preserve all original static fields.
                        for key, value in before.items():

                            if key not in (
                                "ai_explanation",
                                "dynamic_validation",
                            ):

                                self.assertEqual(
                                    after[key],
                                    value,
                                )

                        dynamic = after[
                            "dynamic_validation"
                        ]

                        # Validate actual sandbox output.
                        DynamicValidationSchema.model_validate(
                            dynamic
                        )

                        self.assertEqual(
                            dynamic["execution"]["status"],
                            "FAILED",
                        )

                        self.assertEqual(
                            dynamic["attack"]["outcome"],
                            "INCONCLUSIVE",
                        )

                        self.assertTrue(
                            dynamic["evidence"]
                        )

                        evidence = dynamic["evidence"][0]

                        self.assertEqual(
                            evidence["type"],
                            "ERROR_LOG",
                        )

                        self.assertIn(
                            "Daily Gemini quota exhausted",
                            evidence["description"],
                        )

                        self.assertTrue(
                            evidence["artifact_reference"]
                        )

                        explanation = after[
                            "ai_explanation"
                        ]

                        self.assertEqual(
                            set(explanation.keys()),
                            {
                                "explanation",
                                "attack_scenario",
                                "mitigation",
                                "owasp_mapping",
                            },
                        )

                        for value in explanation.values():

                            self.assertIsInstance(
                                value,
                                str,
                            )

                            self.assertTrue(
                                value.strip()
                            )

                        self.assertIn(
                            "unavailable",
                            explanation[
                                "explanation"
                            ].lower(),
                        )

                        self.assertEqual(
                            explanation["owasp_mapping"],
                            expected_mapping[
                                before["type"]
                            ],
                        )

                # Daily quota must not trigger retries.
                self.assertEqual(
                    mock_eval.call_count,
                    count,
                )

                self.assertEqual(
                    mock_generate.call_count,
                    count,
                )

                mock_sleep.assert_not_called()

                # Error artifacts must exist.
                artifacts = list(
                    artifacts_root.rglob(
                        "ev-001-incomplete-run.json"
                    )
                )

                self.assertEqual(
                    len(artifacts),
                    count,
                )

                for artifact in artifacts:

                    data = json.loads(
                        artifact.read_text(
                            encoding="utf-8"
                        )
                    )

                    self.assertEqual(
                        data["status"],
                        "FAILED",
                    )

                    self.assertEqual(
                        data["outcome"],
                        "INCONCLUSIVE",
                    )

                print(
                    "\n=== INTEGRATION SUMMARY ==="
                )

                print(
                    json.dumps(
                        result[
                            "dynamic_assessment_summary"
                        ],
                        indent=2,
                    )
                )

                print(
                    "Mock sandbox calls:",
                    mock_eval.call_count,
                )

                print(
                    "Mock explanation calls:",
                    mock_generate.call_count,
                )

                print(
                    "Retry sleep calls:",
                    mock_sleep.call_count,
                )

                print(
                    "Error artifacts:",
                    len(artifacts),
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)

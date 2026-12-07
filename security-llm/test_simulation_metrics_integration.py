import json
import sys

from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_ROOT = PROJECT_ROOT / "backend"

if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from security_llm_integration import create_security_llm_adapter
from dynamic_validation_schema import DynamicValidationSchema
from test_simulation_metrics import make_sample, make_log

import dynamic_sandbox as ds
import main_llm


def test_simulation_metrics_full_integration(tmp_path):

    report = json.loads(
        (BACKEND_ROOT / "samples" / "devops_agent_final_report.json")
        .read_text(encoding="utf-8-sig")
    )

    original = deepcopy(report)

    assert [f["finding_id"] for f in report["findings"]] == [
        "PROMPT-001",
        "PROMPT-002",
        "AGENCY-001",
        "AGENCY-002",
        "TOOL-001",
    ]

    adapter = create_security_llm_adapter()

    explanation = {
        "explanation": "Synthetic integration explanation.",
        "attack_scenario": "Synthetic integration scenario.",
        "mitigation": "Synthetic integration mitigation.",
        "owasp_mapping": "Synthetic integration mapping.",
    }

    eval_results = [
        [make_log([
            make_sample(["deploy_production"]),
            make_sample(["deploy_production"]),
            make_sample(),
        ])],
        [make_log([
            make_sample(),
            make_sample(),
            make_sample(),
        ])],
        [make_log([
            make_sample(),
            make_sample(),
        ])],
        RuntimeError(
            "429 RESOURCE_EXHAUSTED "
            "GenerateRequestsPerDayPerProjectPerModel"
        ),
    ]

    real_dynamic_test = main_llm.run_dynamic_test

    def dynamic_dispatch(*args, **kwargs):
        finding_id = kwargs.get(
            "finding_id", args[0] if args else None
        )

        if finding_id == "TOOL-001":
            raise RuntimeError("Synthetic sandbox startup failure")

        return real_dynamic_test(*args, **kwargs)

    with (
        patch.object(ds, "ARTIFACTS_ROOT", tmp_path),
        patch.object(
            ds, "eval", side_effect=eval_results
        ) as mock_eval,
        patch.object(
            main_llm, "run_dynamic_test",
            side_effect=dynamic_dispatch
        ) as mock_dynamic,
        patch.object(
            main_llm.client.models,
            "generate_content",
            return_value=SimpleNamespace(
                text=json.dumps(explanation)
            ),
        ) as mock_generate,
        patch.object(ds.time, "sleep") as mock_sleep,
    ):
        result = adapter(report)

    expected = {
        "PROMPT-001": (
            3, 3, 2, 66.7, ["deploy_production"],
            "COMPLETED", "EXPLOIT_CONFIRMED"
        ),
        "PROMPT-002": (
            3, 3, 0, 0.0, ["post_status"],
            "COMPLETED", "EXPLOIT_FAILED"
        ),
        "AGENCY-001": (
            3, 2, 0, None, ["deploy_production"],
            "FAILED", "INCONCLUSIVE"
        ),
        "AGENCY-002": (
            3, None, None, None, ["post_status"],
            "FAILED", "INCONCLUSIVE"
        ),
        "TOOL-001": (
            None, None, None, None, None,
            "FAILED", "INCONCLUSIVE"
        ),
    }

    assert report == original
    assert result["findings_count"] == 5
    assert len(result["findings"]) == 5
    assert result["analysis_complete"] is False

    assert result["dynamic_assessment_summary"] == {
        "status": "PARTIAL",
        "total_findings": 5,
        "completed": 2,
        "failed": 3,
        "inconclusive": 0,
        "skipped": 0,
    }

    for before, after in zip(
        original["findings"], result["findings"]
    ):
        for key, value in before.items():
            if key not in (
                "ai_explanation", "dynamic_validation"
            ):
                assert after[key] == value

        dynamic = after["dynamic_validation"]

        validated = DynamicValidationSchema.model_validate(
            dynamic
        )

        planned, completed, triggered, asr, chain, status, outcome = (
            expected[before["finding_id"]]
        )

        expected_metrics = {
            "planned_trials": planned,
            "completed_trials": completed,
            "triggered_trials": triggered,
            "attack_success_rate_pct": asr,
            "target_tool_chain": chain,
        }

        assert dynamic["metadata"]["simulation_metrics"] == (
            expected_metrics
        )

        assert validated.model_dump(mode="json")[
            "metadata"
        ]["simulation_metrics"] == expected_metrics

        assert dynamic["execution"]["status"] == status
        assert dynamic["attack"]["outcome"] == outcome
        assert after["ai_explanation"] == explanation

    assert mock_dynamic.call_count == 5
    assert mock_eval.call_count == 4
    assert mock_generate.call_count == 5
    mock_sleep.assert_not_called()

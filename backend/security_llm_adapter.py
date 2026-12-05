
from copy import deepcopy
from typing import Callable

from schemas import ReportSchema
from ai_explanation_schema import AIExplanationSchema
from dynamic_validation_schema import DynamicValidationSchema


class SecurityLLMAdapter:

    def __init__(
        self,
        build_prompt: Callable,
        call_llm: Callable,
        parse_response: Callable
    ):
        self.build_prompt = build_prompt
        self.call_llm = call_llm
        self.parse_response = parse_response

    def __call__(self, engine_report: dict) -> dict:

        report = deepcopy(engine_report)

        ReportSchema.model_validate(report)

        for finding in report["findings"]:

            system_prompt, user_prompt = self.build_prompt(
                finding
            )

            raw_response = self.call_llm(
                system_prompt,
                user_prompt
            )

            parsed_response = self.parse_response(
                raw_response
            )

            explanation = AIExplanationSchema.model_validate(
                parsed_response
            )

            finding["ai_explanation"] = explanation.model_dump(
                mode="json"
            )

        return ReportSchema.model_validate(
            report
        ).model_dump(mode="json")


class FullAssessmentAdapter:

    def __init__(self, run_full_assessment: Callable):
        self.run_full_assessment = run_full_assessment

    def __call__(self, engine_report: dict) -> dict:

        report = deepcopy(engine_report)

        ReportSchema.model_validate(report)

        completed_count = 0
        failed_count = 0
        inconclusive_count = 0
        skipped_count = 0

        for finding in report["findings"]:

            result = self.run_full_assessment(
                deepcopy(finding)
            )

            if not isinstance(result, dict):
                raise ValueError("Invalid assessment response")

            if "error" in result:
                raise ValueError("Full assessment failed")

            explanation = AIExplanationSchema.model_validate(
                result.get("ai_explanation")
            )

            dynamic_validation = (
                DynamicValidationSchema.model_validate(
                    result.get("dynamic_validation")
                )
            )

            if dynamic_validation.execution.status == "SKIPPED":
                skipped_count += 1

            elif dynamic_validation.execution.status == "FAILED":
                failed_count += 1

            elif dynamic_validation.attack.outcome == "INCONCLUSIVE":
                inconclusive_count += 1

            else:
                completed_count += 1

            finding["ai_explanation"] = explanation.model_dump(
                mode="json"
            )

            finding["dynamic_validation"] = (
                dynamic_validation.model_dump(mode="json")
            )

        if failed_count > 0 or inconclusive_count > 0:
            assessment_status = "PARTIAL"
            report["analysis_complete"] = False

        elif skipped_count > 0 and completed_count == 0:
            assessment_status = "NOT_APPLICABLE"

        else:
            assessment_status = "COMPLETED"

        report["dynamic_assessment_summary"] = {
            "status": assessment_status,
            "total_findings": len(report["findings"]),
            "completed": completed_count,
            "failed": failed_count,
            "inconclusive": inconclusive_count,
            "skipped": skipped_count
        }

        return ReportSchema.model_validate(
            report
        ).model_dump(mode="json")

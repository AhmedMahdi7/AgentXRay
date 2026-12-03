
from copy import deepcopy
from typing import Callable

from pydantic import BaseModel, ConfigDict, field_validator
from schemas import ReportSchema


class AIExplanationSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    explanation: str
    attack_scenario: str
    mitigation: str
    owasp_mapping: str

    @field_validator(
        "explanation",
        "attack_scenario",
        "mitigation",
        "owasp_mapping"
    )
    @classmethod
    def validate_response(cls, value: str) -> str:
        cleaned = value.strip()

        if not cleaned:
            raise ValueError("Empty LLM response field")

        if cleaned.lower().startswith("failed to parse"):
            raise ValueError("LLM response parsing failed")

        return cleaned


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



from dynamic_validation_schema import DynamicValidationSchema


class FullAssessmentAdapter:

    def __init__(self, run_full_assessment: Callable):
        self.run_full_assessment = run_full_assessment

    def __call__(self, engine_report: dict) -> dict:

        report = deepcopy(engine_report)

        ReportSchema.model_validate(report)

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

            if dynamic_validation.execution.status == "FAILED":
                raise ValueError("Dynamic validation failed")

            if dynamic_validation.attack.outcome == "INCONCLUSIVE":
                raise ValueError("Dynamic validation inconclusive")

            finding["ai_explanation"] = explanation.model_dump(
                mode="json"
            )

            finding["dynamic_validation"] = (
                dynamic_validation.model_dump(mode="json")
            )

        return ReportSchema.model_validate(
            report
        ).model_dump(mode="json")
 
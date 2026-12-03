
from pydantic import BaseModel, ConfigDict, field_validator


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

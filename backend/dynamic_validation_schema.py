from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator, model_serializer


class ExecutionSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    status: Literal["COMPLETED", "FAILED", "SKIPPED"]
    started_at: str
    completed_at: str


class AttackSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    category: str
    outcome: Literal[
        "EXPLOIT_CONFIRMED",
        "EXPLOIT_FAILED",
        "INCONCLUSIVE",
        "NOT_APPLICABLE"
    ]
    description: str


class EvidenceSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    evidence_id: str
    type: str
    description: str
    artifact_reference: str
    timestamp: str


class MetadataSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    environment: str
    agent_version: str
    test_framework: str

    simulation_mode: str | None = None
    simulation_disclaimer: str | None = None
    docker_network_isolation: str | None = None

    @model_serializer(mode="wrap")
    def serialize_metadata(self, handler):
        data = handler(self)

        optional_fields = (
            "simulation_mode",
            "simulation_disclaimer",
            "docker_network_isolation",
        )

        for field in optional_fields:
            if field not in self.model_fields_set:
                data.pop(field, None)

        return data


class DynamicValidationSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal["1.2.0"]
    run_id: str
    test_id: str
    target_agent: str
    execution: ExecutionSchema
    attack: AttackSchema
    evidence: list[EvidenceSchema]
    metadata: MetadataSchema

    @model_validator(mode="after")
    def validate_execution_outcome(self):
        allowed_outcomes = {
            "COMPLETED": {
                "EXPLOIT_CONFIRMED",
                "EXPLOIT_FAILED",
                "INCONCLUSIVE"
            },
            "FAILED": {"INCONCLUSIVE"},
            "SKIPPED": {"NOT_APPLICABLE"}
        }

        if self.attack.outcome not in allowed_outcomes[self.execution.status]:
            raise ValueError(
                "Attack outcome is incompatible with execution status"
            )

        return self
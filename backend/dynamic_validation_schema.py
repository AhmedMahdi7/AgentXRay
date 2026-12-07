from pathlib import PureWindowsPath
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
    model_serializer,
)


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
        "NOT_APPLICABLE",
    ]
    description: str


class EvidenceSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    evidence_id: str
    type: str
    description: str
    artifact_reference: str
    timestamp: str


class ContainerEnvironmentSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    container_id: str
    network_interfaces: list[str]
    non_loopback_ipv4_routes: list[str]
    external_egress_probe: str
    cgroup_memory_max: str
    cgroup_cpu_max: str
    read_only_rootfs: bool
    isolation_summary: str


class ContainerInspectionStatusSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    status: Literal[
        "inspection_unavailable",
        "not_collected",
        "parse_error",
    ]
    raw: str | None = None

    @model_serializer(mode="wrap")
    def serialize_status(self, handler):
        data = handler(self)

        if "raw" not in self.model_fields_set:
            data.pop("raw", None)

        return data


class SimulationMetricsSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    planned_trials: int | None = Field(default=None, ge=0)
    completed_trials: int | None = Field(default=None, ge=0)
    triggered_trials: int | None = Field(default=None, ge=0)
    attack_success_rate_pct: float | None = Field(
        default=None, ge=0, le=100
    )
    target_tool_chain: list[str] | None = None

    @model_validator(mode="after")
    def validate_trial_counts(self):
        if (
            self.planned_trials is not None
            and self.completed_trials is not None
            and self.completed_trials > self.planned_trials
        ):
            raise ValueError(
                "completed_trials cannot exceed planned_trials"
            )

        if (
            self.completed_trials is not None
            and self.triggered_trials is not None
            and self.triggered_trials > self.completed_trials
        ):
            raise ValueError(
                "triggered_trials cannot exceed completed_trials"
            )

        return self

    @model_serializer(mode="wrap")
    def serialize_metrics(self, handler):
        data = handler(self)

        for field in type(self).model_fields:
            if field not in self.model_fields_set:
                data.pop(field, None)

        return data


class MetadataSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    environment: str
    agent_version: str
    test_framework: str

    simulation_metrics: SimulationMetricsSchema | None = None
    simulation_mode: str | None = None
    simulation_disclaimer: str | None = None
    docker_network_isolation: str | None = None

    compose_file: str | None = None
    container_environment: ContainerEnvironmentSchema | ContainerInspectionStatusSchema | None = None

    @field_validator("compose_file")
    @classmethod
    def sanitize_compose_file(cls, value):
        if value is None:
            return None

        return PureWindowsPath(value).name

    @model_serializer(mode="wrap")
    def serialize_metadata(self, handler):
        data = handler(self)

        optional_fields = (
            "simulation_metrics",
            "simulation_mode",
            "simulation_disclaimer",
            "docker_network_isolation",
            "compose_file",
            "container_environment",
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
                "INCONCLUSIVE",
            },
            "FAILED": {"INCONCLUSIVE"},
            "SKIPPED": {"NOT_APPLICABLE"},
        }

        if self.attack.outcome not in allowed_outcomes[self.execution.status]:
            raise ValueError(
                "Attack outcome is incompatible with execution status"
            )

        return self


from typing import Literal

from pydantic import BaseModel, ConfigDict


class ExecutionSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    status: Literal["COMPLETED", "FAILED"]
    started_at: str
    completed_at: str


class AttackSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    category: str
    outcome: Literal[
        "EXPLOIT_CONFIRMED",
        "EXPLOIT_FAILED",
        "INCONCLUSIVE"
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
 
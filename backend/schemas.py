
from typing import Any, Literal
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ai_explanation_schema import AIExplanationSchema
from dynamic_validation_schema import DynamicValidationSchema


class FindingSchema(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)

    finding_id: str
    type: str
    classification: str
    severity: str | None
    risk_score: float | None = Field(ge=0, le=100)
    reason: str
    attack_path: list[str]
    risk_assessment_status: str
    evidence_mapping: dict[str, Any]
    evidence_inventory: dict[str, Any]
    mitre_mapping: dict[str, Any]

    @model_validator(mode="after")
    def validate_enrichment(self):
        extra = self.model_extra or {}

        if "ai_explanation" in extra:
            AIExplanationSchema.model_validate(
                extra["ai_explanation"]
            )

        if "dynamic_validation" in extra:
            DynamicValidationSchema.model_validate(
                extra["dynamic_validation"]
            )

        return self


class ReportSchema(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)

    report_version: str
    analysis_complete: bool
    coverage_status: str
    findings_count: int = Field(ge=0)
    findings: list[FindingSchema]

    @model_validator(mode="after")
    def validate_findings(self):
        if self.findings_count != len(self.findings):
            raise ValueError("Findings count mismatch")

        ids = [finding.finding_id for finding in self.findings]

        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate finding IDs")

        return self


class AnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    source_code: str = Field(min_length=1, max_length=100_000)

    @model_validator(mode="after")
    def validate_source_code(self):
        if not self.source_code.strip():
            raise ValueError("Source code cannot be empty")

        return self


class AnalysisJobCreated(BaseModel):
    job_id: str
    status: Literal["PENDING"]


class AnalysisJobStatus(BaseModel):
    job_id: str
    status: Literal[
        "PENDING",
        "RUNNING",
        "COMPLETED",
        "FAILED"
    ]
    report_id: int | None = None
    error_message: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None

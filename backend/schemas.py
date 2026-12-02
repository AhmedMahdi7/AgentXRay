from typing import Any
from pydantic import BaseModel, ConfigDict, Field, model_validator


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
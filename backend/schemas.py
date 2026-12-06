
from typing import Any, Literal, Annotated
from datetime import datetime

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
    model_serializer
)

from ai_explanation_schema import AIExplanationSchema
from dynamic_validation_schema import DynamicValidationSchema


MAX_FINDINGS = 500
MAX_ATTACK_PATH_ITEMS = 100

AttackPathItem = Annotated[
    str,
    Field(max_length=2_000)
]

# Client-provided External Risk Context
# All values are untrusted reports until manually reviewed.

ImpactContextRequest = Literal["LOW", "MODERATE", "HIGH"]

ExploitabilityContextRequest = Literal[
    "NO_VERIFIABLE_PATH",
    "LIMITED_INDICATORS",
    "CONFIRMED_ARCHITECTURAL_PATH",
    "STRONG_EXECUTION_EVIDENCE",
]

PublicAccessibilityRequest = Literal[
    "ISOLATED",
    "INTERNAL_ONLY",
    "AUTHENTICATED_EXTERNAL",
    "EXTERNALLY_ACCESSIBLE",
    "PUBLIC_UNRESTRICTED",
]

EntryPointTypeRequest = Literal[
    "NO_EXTERNAL_ENTRY",
    "INTERNAL_INTERFACE",
    "AUTHENTICATED_USER_INTERFACE",
    "EXTERNAL_API_OR_WEBHOOK",
    "MULTIPLE_UNTRUSTED_ENTRY_POINTS",
]

NetworkRestrictionsRequest = Literal[
    "STRONG_ISOLATION",
    "RESTRICTED",
    "PARTIAL_RESTRICTIONS",
    "WEAK_RESTRICTIONS",
    "NO_EFFECTIVE_RESTRICTIONS",
]

TrustBoundariesRequest = Literal[
    "SINGLE_TRUST_DOMAIN",
    "CONTROLLED_INTERNAL_BOUNDARIES",
    "MULTIPLE_DEFINED_BOUNDARIES",
    "EXTERNAL_UNTRUSTED_INTEGRATION",
    "MULTIPLE_UNCONTROLLED_BOUNDARIES",
]

AccessControlsRequest = Literal[
    "STRONG_LEAST_PRIVILEGE",
    "EFFECTIVE_AUTHENTICATION_AND_AUTHORIZATION",
    "PARTIAL_ACCESS_CONTROLS",
    "WEAK_ACCESS_CONTROLS",
    "NO_EFFECTIVE_ACCESS_CONTROLS",
]


class ExternalImpactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    confidentiality_impact: ImpactContextRequest | None = None
    integrity_impact: ImpactContextRequest | None = None
    availability_impact: ImpactContextRequest | None = None


class ExternalExploitabilityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    validation_evidence: ExploitabilityContextRequest | None = None


class ExternalExposureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    public_accessibility: PublicAccessibilityRequest | None = None
    entry_point_type: EntryPointTypeRequest | None = None
    network_restrictions: NetworkRestrictionsRequest | None = None
    trust_boundaries: TrustBoundariesRequest | None = None
    access_controls: AccessControlsRequest | None = None


class ExternalContextRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    impact: ExternalImpactRequest | None = None
    exploitability: ExternalExploitabilityRequest | None = None
    exposure: ExternalExposureRequest | None = None

    @model_validator(mode="after")
    def validate_external_context(self):
        sections = (
            self.impact,
            self.exploitability,
            self.exposure,
        )

        has_values = any(
            section is not None
            and any(
                value is not None
                for value in section.model_dump().values()
            )
            for section in sections
        )

        if not has_values:
            raise ValueError(
                "External context must contain at least one value"
            )

        return self


class RiskIndicatorsSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    graph_facts: dict[str, Any]
    impact_indicators: dict[str, Any]
    exposure_indicators: dict[str, Any]


class FindingSchema(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)

    finding_id: str = Field(min_length=1, max_length=128)
    type: str = Field(max_length=256)
    classification: str = Field(max_length=128)
    severity: str | None = Field(max_length=64)
    risk_score: float | None = Field(ge=0, le=100)
    reason: str = Field(max_length=20_000)

    attack_path: list[AttackPathItem] = Field(
        max_length=MAX_ATTACK_PATH_ITEMS
    )

    risk_assessment_status: str = Field(max_length=128)
    risk_indicators: RiskIndicatorsSchema | None = None

    evidence_mapping: dict[str, Any]
    evidence_inventory: dict[str, Any]
    mitre_mapping: dict[str, Any]

    @model_serializer(mode="wrap")
    def serialize_finding(self, handler):
        data = handler(self)

        if "risk_indicators" not in self.model_fields_set:
            data.pop("risk_indicators", None)

        return data

    @field_validator("finding_id")
    @classmethod
    def validate_finding_id(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Finding ID cannot be empty")

        return value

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

    report_version: str = Field(max_length=64)
    analysis_complete: bool
    coverage_status: str = Field(max_length=128)

    findings_count: int = Field(
        ge=0,
        le=MAX_FINDINGS
    )

    findings: list[FindingSchema] = Field(
        max_length=MAX_FINDINGS
    )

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

    source_code: str = Field(
        min_length=1,
        max_length=100_000
    )
    external_context: ExternalContextRequest | None = None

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

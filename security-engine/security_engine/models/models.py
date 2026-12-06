
from enum import Enum
from pydantic import BaseModel, Field
from typing import Any, Literal


class NodeType(str, Enum):
    UNTRUSTED_SOURCE = "UNTRUSTED_SOURCE"
    LLM = "LLM"
    SENSITIVE_RESOURCE = "SENSITIVE_RESOURCE"
    PRIVILEGED_TOOL = "PRIVILEGED_TOOL"
    EXTERNAL_SINK = "EXTERNAL_SINK"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"
    IDENTITY = "IDENTITY"


class Node(BaseModel):
    id: str
    name: str
    type: NodeType
    privilege_level: str | None = None
    evidence: dict | list[dict] = Field(default_factory=dict)
    attributes: dict = Field(default_factory=dict)


class Relationship(BaseModel):
    source: str
    target: str
    type: str | None = None
    evidence: dict | list[dict] = Field(default_factory=dict)
    attributes: dict = Field(default_factory=dict)


class Agent(BaseModel):
    name: str
    language: str | None = None
    frameworks: list[str] = Field(default_factory=list)
    source_root: str | None = None


class AgentAnalysis(BaseModel):
    schema_version: str
    agent: Agent
    nodes: list[Node] = Field(default_factory=list)
    relationships: list[Relationship] = Field(default_factory=list)


class RiskFactorAssessment(BaseModel):
    score: int | None = Field(default=None, ge=1, le=5)
    level: str | None = None
    rationale: str
    evidence: list[dict] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    status: Literal["COMPLETE", "INSUFFICIENT_DATA"]

    impact: RiskFactorAssessment
    exploitability: RiskFactorAssessment
    exposure: RiskFactorAssessment

    missing_factors: list[str] = Field(default_factory=list)


EvidenceProvenance = Literal[
    "GRAPH_EVIDENCE",
    "CONFIG_FILE",
    "USER_ASSERTION",
    "RUNTIME_TEST",
    "STATIC_ANALYSIS",
]


class AssessmentContextConflict(BaseModel):
    source: Literal["GRAPH", "EXTERNAL"]
    value: Any
    status: Literal["CONFIRMED", "INFERRED", "REPORTED"]
    provenance: EvidenceProvenance | None = None
    evidence: list[dict] = Field(default_factory=list)


class AssessmentContextValue(BaseModel):
    value: Any = None

    status: Literal[
        "CONFIRMED",
        "INFERRED",
        "REPORTED",
        "UNKNOWN",
    ] = "UNKNOWN"

    # Provenance describes the origin of the assessed value,
    # not merely the format or presence of its supporting evidence.
    provenance: EvidenceProvenance | None = None

    evidence: list[dict] = Field(default_factory=list)

    conflicts: list[AssessmentContextConflict] = Field(
        default_factory=list
    )


class ImpactContext(BaseModel):
    data_classification: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )
    confidentiality_impact: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )
    integrity_impact: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )
    availability_impact: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )
    business_criticality: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )


class ExploitabilityContext(BaseModel):
    preconditions: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )
    authentication_required: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )
    authorization_required: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )
    validation_evidence: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )
    runtime_test_result: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )


class ExposureContext(BaseModel):
    public_accessibility: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )

    entry_point_type: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )

    network_restrictions: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )

    trust_boundaries: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )

    access_controls: AssessmentContextValue = Field(
        default_factory=AssessmentContextValue
    )


class RiskAssessmentInput(BaseModel):
    impact: ImpactContext = Field(default_factory=ImpactContext)
    exploitability: ExploitabilityContext = Field(
        default_factory=ExploitabilityContext
    )
    exposure: ExposureContext = Field(default_factory=ExposureContext)


class RiskIndicators(BaseModel):
    graph_facts: dict[str, Any]
    impact_indicators: dict[str, Any]
    exposure_indicators: dict[str, Any]


class Finding(BaseModel):
    finding_id: str
    type: str
    severity: str | None = None
    risk_score: float | None = None
    attack_path: list[str]
    reason: str
    risk_assessment: RiskAssessment | None = None
    risk_indicators: RiskIndicators | None = None


class CorrelatedAttackPath(BaseModel):
    correlation_id: str
    attack_path: list[str]
    finding_ids: list[str]
    finding_types: list[str]


class WhatIfChange(BaseModel):
    change_id: str
    description: str
    added_nodes: list[Node] = Field(default_factory=list)
    removed_nodes: list[str] = Field(default_factory=list)
    added_relationships: list[Relationship] = Field(default_factory=list)
    removed_relationships: list[Relationship] = Field(default_factory=list)
    updated_nodes: list[Node] = Field(default_factory=list)


class RuleAnalysisResult(BaseModel):
    rule_name: str
    findings: list[Finding] = Field(default_factory=list)

    # `complete` is retained for backward compatibility and means that
    # the rule's analysis execution completed without search truncation.
    complete: bool

    applicability: Literal[
        "SUPPORTED",
        "NOT_SUPPORTED",
        "NOT_APPLICABLE",
    ] = "SUPPORTED"

    execution_status: Literal[
        "COMPLETED",
        "INCOMPLETE",
        "NOT_RUN",
    ] = "COMPLETED"

    reason: str | None = None


class SecurityAnalysisResult(BaseModel):
    findings: list[Finding] = Field(default_factory=list)
    complete: bool
    rules: dict[str, RuleAnalysisResult] = Field(default_factory=dict)

    # Detection coverage requires an external, documented benchmark corpus;
    # graph-search completion alone cannot establish coverage.
    coverage_status: Literal["NOT_MEASURED"] = "NOT_MEASURED"

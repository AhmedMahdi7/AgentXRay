"""Integration tests for centralized dynamic risk assessment across all rules.

These tests use controlled synthetic risk-context evidence to verify the
engine's orchestration and scoring contract. They do not claim that the
example agents contain these facts in a real deployment.
"""

import json
from pathlib import Path

import pytest

from security_engine.engine import run_security_engine_detailed
from security_engine.models.models import AgentAnalysis


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


RISK_CONTEXT = {
    "confidentiality_impact": {
        "value": "MODERATE",
        "status": "CONFIRMED",
        "evidence": [{"source": "controlled_test_fixture", "id": "cia-c"}],
    },
    "integrity_impact": {
        "value": "MODERATE",
        "status": "CONFIRMED",
        "evidence": [{"source": "controlled_test_fixture", "id": "cia-i"}],
    },
    "availability_impact": {
        "value": "LOW",
        "status": "CONFIRMED",
        "evidence": [{"source": "controlled_test_fixture", "id": "cia-a"}],
    },
    "validation_evidence": {
        "value": "CONFIRMED_ARCHITECTURAL_PATH",
        "status": "CONFIRMED",
        "evidence": [{"source": "controlled_test_fixture", "id": "path"}],
    },
    "public_accessibility": {
        "value": "EXTERNALLY_ACCESSIBLE",
        "status": "CONFIRMED",
        "evidence": [{"source": "controlled_test_fixture", "id": "public"}],
    },
    "entry_point_type": {
        "value": "EXTERNAL_API_OR_WEBHOOK",
        "status": "CONFIRMED",
        "evidence": [{"source": "controlled_test_fixture", "id": "entry"}],
    },
    "network_restrictions": {
        "value": "PARTIAL_RESTRICTIONS",
        "status": "CONFIRMED",
        "evidence": [{"source": "controlled_test_fixture", "id": "network"}],
    },
    "trust_boundaries": {
        "value": "EXTERNAL_UNTRUSTED_INTEGRATION",
        "status": "CONFIRMED",
        "evidence": [{"source": "controlled_test_fixture", "id": "trust"}],
    },
    "access_controls": {
        "value": "PARTIAL_ACCESS_CONTROLS",
        "status": "CONFIRMED",
        "evidence": [{"source": "controlled_test_fixture", "id": "access"}],
    },
}


@pytest.fixture

def analysis_with_complete_risk_context(request):
    filename = request.param
    data = json.loads((EXAMPLES / filename).read_text(encoding="utf-8"))

    # Apply a consistent, explicitly synthetic context to the graph objects.
    # This isolates engine integration from the availability of real analyzer
    # enrichment data in the example fixtures.
    for graph_object in data.get("nodes", []) + data.get("relationships", []):
        graph_object.setdefault("attributes", {})["risk_assessment"] = json.loads(
            json.dumps(RISK_CONTEXT)
        )

    return AgentAnalysis.model_validate(data)


@pytest.mark.parametrize(
    "analysis_with_complete_risk_context, expected_types",
    [
        ("prompt_injection_agent.json", {"PROMPT_INJECTION", "EXCESSIVE_AGENCY"}),
        ("vulnerable_agent.json", {"DATA_EXFILTRATION"}),
        ("excessive_agency_agent.json", {"EXCESSIVE_AGENCY"}),
        ("tool_misuse_agent.json", {"PROMPT_INJECTION", "EXCESSIVE_AGENCY", "TOOL_MISUSE"}),
        ("identity_privilege_agent.json", {"IDENTITY_PRIVILEGE_ABUSE"}),
    ],
    indirect=["analysis_with_complete_risk_context"],
)
def test_all_detection_rules_receive_centralized_dynamic_risk(
    analysis_with_complete_risk_context,
    expected_types,
):
    result = run_security_engine_detailed(analysis_with_complete_risk_context)

    findings = [finding for finding in result.findings if finding.type in expected_types]
    assert {finding.type for finding in findings} == expected_types

    for finding in findings:
        assessment = finding.risk_assessment
        assert assessment is not None
        assert assessment.status == "COMPLETE"
        assert assessment.missing_factors == []
        assert assessment.impact.score == 3
        assert assessment.exploitability.score == 3
        assert assessment.exposure.score == 4
        assert finding.risk_score == 28.8
        assert finding.severity == "MEDIUM"

        # The detailed per-rule result must expose the same enriched Finding.
        assert finding in result.rules[finding.type].findings or any(
            item.finding_id == finding.finding_id
            for rule_result in result.rules.values()
            for item in rule_result.findings
        )


def test_missing_one_exposure_factor_keeps_risk_score_unset():
    data = json.loads((EXAMPLES / "prompt_injection_agent.json").read_text())
    incomplete_context = json.loads(json.dumps(RISK_CONTEXT))
    incomplete_context.pop("access_controls")

    for graph_object in data.get("nodes", []) + data.get("relationships", []):
        graph_object.setdefault("attributes", {})["risk_assessment"] = json.loads(
            json.dumps(incomplete_context)
        )

    result = run_security_engine_detailed(AgentAnalysis.model_validate(data))

    assert result.findings
    for finding in result.findings:
        assert finding.risk_assessment.status == "INSUFFICIENT_DATA"
        assert "exposure" in finding.risk_assessment.missing_factors
        assert finding.risk_score is None
        assert finding.severity is None


def test_conflicting_impact_evidence_does_not_produce_risk_score():
    data = json.loads((EXAMPLES / "prompt_injection_agent.json").read_text())
    for index, node in enumerate(data.get("nodes", [])):
        node.setdefault("attributes", {})["risk_assessment"] = json.loads(
            json.dumps(RISK_CONTEXT)
        )
        if index == 0:
            node["attributes"]["risk_assessment"]["confidentiality_impact"]["value"] = "HIGH"

    for relationship in data.get("relationships", []):
        relationship.setdefault("attributes", {})["risk_assessment"] = json.loads(
            json.dumps(RISK_CONTEXT)
        )

    result = run_security_engine_detailed(AgentAnalysis.model_validate(data))

    # A conflict only affects a Finding if the conflicting node is on its path.
    # For every finding whose path includes that node, impact must remain unknown.
    conflicting_node_id = data["nodes"][0]["id"]
    affected = [f for f in result.findings if conflicting_node_id in f.attack_path]
    assert affected, "The conflict fixture must affect at least one detected attack path."
    for finding in affected:
        assert finding.risk_assessment.status == "INSUFFICIENT_DATA"
        assert finding.risk_assessment.impact.score is None
        assert finding.risk_score is None
        assert finding.severity is None

def test_external_reported_context_cannot_produce_risk_score():

    from security_engine.models.models import (
        AssessmentContextValue,
        RiskAssessmentInput,
        ImpactContext,
        ExploitabilityContext,
        ExposureContext,
    )

    def reported(value):
        return AssessmentContextValue(
            value=value,
            status="REPORTED",
            provenance="USER_ASSERTION",
            evidence=[],
        )

    external_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=reported("HIGH"),
            integrity_impact=reported("HIGH"),
            availability_impact=reported("HIGH"),
        ),
        exploitability=ExploitabilityContext(
            validation_evidence=reported(
                "CONFIRMED_ARCHITECTURAL_PATH"
            ),
        ),
        exposure=ExposureContext(
            public_accessibility=reported("PUBLIC_UNRESTRICTED"),
            entry_point_type=reported(
                "MULTIPLE_UNTRUSTED_ENTRY_POINTS"
            ),
            network_restrictions=reported(
                "NO_EFFECTIVE_RESTRICTIONS"
            ),
            trust_boundaries=reported(
                "MULTIPLE_UNCONTROLLED_BOUNDARIES"
            ),
            access_controls=reported(
                "NO_EFFECTIVE_ACCESS_CONTROLS"
            ),
        ),
    )

    data = json.loads(
        (EXAMPLES / "prompt_injection_agent.json").read_text(
            encoding="utf-8"
        )
    )

    # Ensure the graph contains no pre-existing synthetic risk context.
    for graph_object in (
        data.get("nodes", []) + data.get("relationships", [])
    ):
        graph_object.get("attributes", {}).pop(
            "risk_assessment",
            None,
        )

    analysis = AgentAnalysis.model_validate(data)

    result = run_security_engine_detailed(
        analysis,
        external_context=external_context,
    )

    assert result.findings

    for finding in result.findings:
        assessment = finding.risk_assessment

        assert assessment is not None
        assert assessment.status == "INSUFFICIENT_DATA"
        assert set(assessment.missing_factors) == {
            "impact",
            "exploitability",
            "exposure",
        }

        assert assessment.impact.score is None
        assert assessment.exploitability.score is None
        assert assessment.exposure.score is None

        assert finding.risk_score is None
        assert finding.severity is None

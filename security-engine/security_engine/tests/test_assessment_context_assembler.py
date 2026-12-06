import pytest

from security_engine.models.models import (
    AssessmentContextValue,
    ImpactContext,
    RiskAssessmentInput,
)

from security_engine.risk.assessment_context_assembler import (
    assemble_risk_assessment_input,
)


def confirmed(value, source):
    return AssessmentContextValue(
        value=value,
        status="CONFIRMED",
        provenance=source,
        evidence=[
            {"source": source, "line": 10}
        ],
    )


def inferred(value):
    return AssessmentContextValue(
        value=value,
        status="INFERRED",
        provenance="STATIC_ANALYSIS",
        evidence=[
            {"source": "static.py", "line": 20}
        ],
    )


def reported(value):
    return AssessmentContextValue(
        value=value,
        status="REPORTED",
        provenance="USER_ASSERTION",
        evidence=[],
    )


def unknown():
    return AssessmentContextValue(
        value=None,
        status="UNKNOWN",
        evidence=[],
    )


def test_external_confirmed_value_fills_unknown_graph_value():

    graph_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=unknown()
        )
    )

    external_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=confirmed(
                "HIGH",
                "CONFIG_FILE",
            )
        )
    )

    result = assemble_risk_assessment_input(
        graph_context,
        external_context,
    )

    value = result.impact.confidentiality_impact

    assert value.value == "HIGH"
    assert value.status == "CONFIRMED"
    assert value.provenance == "CONFIG_FILE"
    assert value.evidence


def test_conflicting_confirmed_values_become_unknown():

    graph_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=confirmed(
                "HIGH",
                "GRAPH_EVIDENCE",
            )
        )
    )

    external_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=confirmed(
                "LOW",
                "CONFIG_FILE",
            )
        )
    )

    result = assemble_risk_assessment_input(
        graph_context,
        external_context,
    )

    value = result.impact.confidentiality_impact

    assert value.value is None
    assert value.status == "UNKNOWN"
    assert value.provenance is None
    assert len(value.evidence) == 2


def test_matching_confirmed_values_merge_evidence():

    graph_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=confirmed(
                "HIGH",
                "GRAPH_EVIDENCE",
            )
        )
    )

    external_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=confirmed(
                "HIGH",
                "GRAPH_EVIDENCE",
            )
        )
    )

    result = assemble_risk_assessment_input(
        graph_context,
        external_context,
    )

    value = result.impact.confidentiality_impact

    assert value.value == "HIGH"
    assert value.status == "CONFIRMED"
    assert len(value.evidence) == 1


def test_inferred_value_does_not_override_confirmed_value():

    graph_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=confirmed(
                "HIGH",
                "CONFIG_FILE",
            )
        )
    )

    external_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=inferred("LOW")
        )
    )

    result = assemble_risk_assessment_input(
        graph_context,
        external_context,
    )

    value = result.impact.confidentiality_impact

    assert value.value == "HIGH"
    assert value.status == "CONFIRMED"


def test_inferred_values_remain_inferred():

    graph_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=inferred("HIGH")
        )
    )

    result = assemble_risk_assessment_input(
        graph_context
    )

    value = result.impact.confidentiality_impact

    assert value.value == "HIGH"
    assert value.status == "INFERRED"


def test_conflicting_inferred_values_become_unknown():

    graph_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=inferred("HIGH")
        )
    )

    external_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=inferred("LOW")
        )
    )

    result = assemble_risk_assessment_input(
        graph_context,
        external_context,
    )

    value = result.impact.confidentiality_impact

    assert value.value is None
    assert value.status == "UNKNOWN"


def test_missing_external_context_preserves_unknown_values():

    graph_context = RiskAssessmentInput()

    result = assemble_risk_assessment_input(
        graph_context
    )

    assert (
        result.impact.confidentiality_impact.status
        == "UNKNOWN"
    )

    assert (
        result.exposure.public_accessibility.status
        == "UNKNOWN"
    )


def test_confirmed_value_without_evidence_is_not_accepted():

    invalid_value = AssessmentContextValue(
        value="HIGH",
        status="CONFIRMED",
        provenance="CONFIG_FILE",
        evidence=[],
    )

    external_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=invalid_value
        )
    )

    result = assemble_risk_assessment_input(
        RiskAssessmentInput(),
        external_context,
    )

    value = result.impact.confidentiality_impact

    assert value.value is None
    assert value.status == "UNKNOWN"


def test_does_not_mutate_original_contexts():

    graph_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=confirmed(
                "HIGH",
                "GRAPH_EVIDENCE",
            )
        )
    )

    original_evidence = list(
        graph_context.impact.confidentiality_impact.evidence
    )

    result = assemble_risk_assessment_input(
        graph_context
    )

    result.impact.confidentiality_impact.evidence.append(
        {"source": "new.py"}
    )

    assert (
        graph_context.impact.confidentiality_impact.evidence
        == original_evidence
    )


def test_rejects_invalid_graph_context():

    with pytest.raises(
        TypeError,
        match="graph_context",
    ):
        assemble_risk_assessment_input({})


def test_rejects_invalid_external_context():

    with pytest.raises(
        TypeError,
        match="external_context",
    ):
        assemble_risk_assessment_input(
            RiskAssessmentInput(),
            {},
        )


def test_reported_value_alone_remains_reported():

    external_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=reported("HIGH")
        )
    )

    result = assemble_risk_assessment_input(
        RiskAssessmentInput(),
        external_context,
    )

    value = result.impact.confidentiality_impact

    assert value.value == "HIGH"
    assert value.status == "REPORTED"
    assert value.provenance == "USER_ASSERTION"
    assert value.evidence == []


def test_confirmed_graph_value_is_not_overridden_by_reported_value():

    graph_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=confirmed(
                "HIGH",
                "GRAPH_EVIDENCE",
            )
        )
    )

    external_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=reported("LOW")
        )
    )

    result = assemble_risk_assessment_input(
        graph_context,
        external_context,
    )

    value = result.impact.confidentiality_impact

    assert value.value == "HIGH"
    assert value.status == "CONFIRMED"
    assert value.provenance == "GRAPH_EVIDENCE"


def test_reported_value_fills_unknown_without_becoming_confirmed():

    external_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=reported("HIGH")
        )
    )

    result = assemble_risk_assessment_input(
        RiskAssessmentInput(),
        external_context,
    )

    value = result.impact.confidentiality_impact

    assert value.value == "HIGH"
    assert value.status == "REPORTED"
    assert value.status != "CONFIRMED"


def test_conflicting_reported_values_become_unknown():

    graph_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=reported("HIGH")
        )
    )

    external_context = RiskAssessmentInput(
        impact=ImpactContext(
            confidentiality_impact=reported("LOW")
        )
    )

    result = assemble_risk_assessment_input(
        graph_context,
        external_context,
    )

    value = result.impact.confidentiality_impact

    assert value.value is None
    assert value.status == "UNKNOWN"

import pytest

from security_engine.models import (
    RiskAssessmentInput,
    RiskFactorAssessment,
    AssessmentContextValue,
    ImpactContext,
    ExploitabilityContext,
    ExposureContext,
)

import security_engine.risk.risk_service as risk_service


def make_factor(score, level):
    return RiskFactorAssessment(
        score=score,
        level=level,
        rationale="Test assessment",
        evidence=[{"source": "test"}] if score is not None else [],
    )


def reported(value):
    return AssessmentContextValue(
        value=value,
        status="REPORTED",
        provenance="USER_ASSERTION",
        evidence=[],
    )


@pytest.fixture
def complete_assessments(monkeypatch):
    monkeypatch.setattr(
        risk_service,
        "assess_impact",
        lambda context: make_factor(5, "HIGH"),
    )

    monkeypatch.setattr(
        risk_service,
        "assess_exploitability",
        lambda context: make_factor(4, "HIGH"),
    )

    monkeypatch.setattr(
        risk_service,
        "assess_exposure",
        lambda context: make_factor(3, "MODERATE"),
    )


def test_all_factors_complete(complete_assessments):
    result = risk_service.assess_risk(RiskAssessmentInput())

    assert result.status == "COMPLETE"
    assert result.missing_factors == []


def test_missing_impact(complete_assessments, monkeypatch):
    monkeypatch.setattr(
        risk_service,
        "assess_impact",
        lambda context: make_factor(None, None),
    )

    result = risk_service.assess_risk(RiskAssessmentInput())

    assert result.status == "INSUFFICIENT_DATA"
    assert result.missing_factors == ["impact"]


def test_missing_exploitability(complete_assessments, monkeypatch):
    monkeypatch.setattr(
        risk_service,
        "assess_exploitability",
        lambda context: make_factor(None, None),
    )

    result = risk_service.assess_risk(RiskAssessmentInput())

    assert result.status == "INSUFFICIENT_DATA"
    assert result.missing_factors == ["exploitability"]


def test_missing_exposure(complete_assessments, monkeypatch):
    monkeypatch.setattr(
        risk_service,
        "assess_exposure",
        lambda context: make_factor(None, None),
    )

    result = risk_service.assess_risk(RiskAssessmentInput())

    assert result.status == "INSUFFICIENT_DATA"
    assert result.missing_factors == ["exposure"]


def test_multiple_missing_factors(monkeypatch):
    monkeypatch.setattr(
        risk_service,
        "assess_impact",
        lambda context: make_factor(None, None),
    )

    monkeypatch.setattr(
        risk_service,
        "assess_exploitability",
        lambda context: make_factor(None, None),
    )

    monkeypatch.setattr(
        risk_service,
        "assess_exposure",
        lambda context: make_factor(3, "MODERATE"),
    )

    result = risk_service.assess_risk(RiskAssessmentInput())

    assert result.status == "INSUFFICIENT_DATA"
    assert result.missing_factors == [
        "impact",
        "exploitability",
    ]


def test_reported_only_context_cannot_complete_risk_assessment():

    input_data = RiskAssessmentInput(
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
            public_accessibility=reported(
                "PUBLIC_UNRESTRICTED"
            ),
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

    result = risk_service.assess_risk(input_data)

    assert result.status == "INSUFFICIENT_DATA"
    assert result.missing_factors == [
        "impact",
        "exploitability",
        "exposure",
    ]

    assert result.impact.score is None
    assert result.exploitability.score is None
    assert result.exposure.score is None

    assert result.impact.level is None
    assert result.exploitability.level is None
    assert result.exposure.level is None

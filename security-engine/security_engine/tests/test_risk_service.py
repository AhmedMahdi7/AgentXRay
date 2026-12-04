import pytest

from security_engine.models import (
    RiskAssessmentInput,
    RiskFactorAssessment,
)

import security_engine.risk.risk_service as risk_service


def make_factor(score, level):
    return RiskFactorAssessment(
        score=score,
        level=level,
        rationale="Test assessment",
        evidence=[{"source": "test"}] if score is not None else [],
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

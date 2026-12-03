import pytest

from security_engine.models.models import (
    Finding,
    RiskAssessment,
    RiskFactorAssessment,
)


def test_complete_risk_assessment():
    assessment = RiskAssessment(
        status="COMPLETE",
        impact=RiskFactorAssessment(
            score=5,
            level="HIGH",
            rationale="High impact supported by evidence.",
        ),
        exploitability=RiskFactorAssessment(
            score=4,
            level="HIGH",
            rationale="Strong architectural evidence.",
        ),
        exposure=RiskFactorAssessment(
            score=3,
            level="MODERATE",
            rationale="Limited exposure evidence.",
        ),
    )

    assert assessment.status == "COMPLETE"
    assert assessment.missing_factors == []


def test_insufficient_data_risk_assessment():
    assessment = RiskAssessment(
        status="INSUFFICIENT_DATA",
        impact=RiskFactorAssessment(
            score=None,
            level="UNKNOWN",
            rationale="Insufficient resource classification.",
        ),
        exploitability=RiskFactorAssessment(
            score=3,
            level="MODERATE",
            rationale="Architectural path evidence available.",
        ),
        exposure=RiskFactorAssessment(
            score=None,
            level="UNKNOWN",
            rationale="Public accessibility is unknown.",
        ),
        missing_factors=["impact", "exposure"],
    )

    assert assessment.status == "INSUFFICIENT_DATA"
    assert assessment.missing_factors == ["impact", "exposure"]


def test_finding_allows_missing_risk_score():
    finding = Finding(
        finding_id="TEST-001",
        type="DATA_EXFILTRATION",
        severity=None,
        risk_score=None,
        attack_path=["input", "llm", "database", "external"],
        reason="Potential architectural exposure.",
    )

    assert finding.risk_score is None
    assert finding.severity is None


def test_invalid_risk_factor_score_is_rejected():
    with pytest.raises(ValueError):
        RiskFactorAssessment(
            score=6,
            level="HIGH",
            rationale="Invalid score.",
        )

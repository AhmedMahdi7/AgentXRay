from security_engine.models import (
    ImpactContext,
    AssessmentContextValue,
)
from security_engine.risk.risk_assessor import assess_impact


def make_factor(value, status="CONFIRMED", evidence=None):
    return AssessmentContextValue(
        value=value,
        status=status,
        evidence=evidence if evidence is not None else [
            {"source": "test", "description": "Test evidence"}
        ],
    )


def test_impact_uses_highest_cia_value():
    context = ImpactContext(
        confidentiality_impact=make_factor("LOW"),
        integrity_impact=make_factor("MODERATE"),
        availability_impact=make_factor("HIGH"),
    )

    result = assess_impact(context)

    assert result.score == 5
    assert result.level == "HIGH"


def test_impact_returns_moderate():
    context = ImpactContext(
        confidentiality_impact=make_factor("LOW"),
        integrity_impact=make_factor("MODERATE"),
        availability_impact=make_factor("LOW"),
    )

    result = assess_impact(context)

    assert result.score == 3
    assert result.level == "MODERATE"


def test_impact_returns_low():
    context = ImpactContext(
        confidentiality_impact=make_factor("LOW"),
        integrity_impact=make_factor("LOW"),
        availability_impact=make_factor("LOW"),
    )

    result = assess_impact(context)

    assert result.score == 1
    assert result.level == "LOW"


def test_impact_returns_unknown_when_factor_is_unknown():
    context = ImpactContext(
        confidentiality_impact=make_factor("HIGH"),
        integrity_impact=make_factor("LOW"),
        availability_impact=make_factor(
            None, status="UNKNOWN"
        ),
    )

    result = assess_impact(context)

    assert result.score is None
    assert result.level is None


def test_impact_rejects_unsupported_value():
    context = ImpactContext(
        confidentiality_impact=make_factor("CRITICAL"),
        integrity_impact=make_factor("LOW"),
        availability_impact=make_factor("LOW"),
    )

    result = assess_impact(context)

    assert result.score is None
    assert result.level is None
def test_impact_rejects_inferred_value():
    context = ImpactContext(
        confidentiality_impact=make_factor("HIGH", status="INFERRED"),
        integrity_impact=make_factor("LOW"),
        availability_impact=make_factor("LOW"),
    )

    result = assess_impact(context)

    assert result.score is None
    assert result.level is None


def test_impact_rejects_missing_evidence():
    context = ImpactContext(
        confidentiality_impact=make_factor("HIGH", evidence=[]),
        integrity_impact=make_factor("LOW"),
        availability_impact=make_factor("LOW"),
    )

    result = assess_impact(context)

    assert result.score is None
    assert result.level is None


def test_compatibility_impact_requires_confirmed_evidence():
    from security_engine.models import ImpactContext
    from security_engine.risk.risk_assessor_exposure import assess_impact
    from security_engine.risk.risk_assessor import (
        assess_impact as canonical_assess_impact,
    )

    for status in ("REPORTED", "INFERRED", "CONFIRMED"):
        factor = {
            "value": "HIGH",
            "status": status,
            "provenance": "USER_ASSERTION",
            "evidence": [],
        }

        context = ImpactContext(
            confidentiality_impact=factor,
            integrity_impact=factor,
            availability_impact=factor,
        )

        result = assess_impact(context)

        assert result.score is None
        assert result.level is None
        assert result == canonical_assess_impact(context)

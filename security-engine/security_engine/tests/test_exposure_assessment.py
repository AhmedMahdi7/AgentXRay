import pytest

from security_engine.models import (
    AssessmentContextValue,
    ExposureContext,
)

from security_engine.risk.risk_assessor_exposure import assess_exposure


def make_factor(value, status="CONFIRMED", evidence=None):
    return AssessmentContextValue(
        value=value,
        status=status,
        evidence=evidence if evidence is not None else [
            {"source": "test", "verified": True}
        ],
    )


def make_context(
    public="ISOLATED",
    entry="NO_EXTERNAL_ENTRY",
    network="STRONG_ISOLATION",
    trust="SINGLE_TRUST_DOMAIN",
    access="STRONG_LEAST_PRIVILEGE",
):
    return ExposureContext(
        public_accessibility=make_factor(public),
        entry_point_type=make_factor(entry),
        network_restrictions=make_factor(network),
        trust_boundaries=make_factor(trust),
        access_controls=make_factor(access),
    )


def test_exposure_minimum_score():
    context = make_context()

    result = assess_exposure(context)

    assert result.score == 1
    assert result.level == "VERY_LOW"


def test_exposure_maximum_score():
    context = make_context(
        public="PUBLIC_UNRESTRICTED",
        entry="MULTIPLE_UNTRUSTED_ENTRY_POINTS",
        network="NO_EFFECTIVE_RESTRICTIONS",
        trust="MULTIPLE_UNCONTROLLED_BOUNDARIES",
        access="NO_EFFECTIVE_ACCESS_CONTROLS",
    )

    result = assess_exposure(context)

    assert result.score == 5
    assert result.level == "VERY_HIGH"


def test_exposure_weighted_scoring():
    context = make_context(
        public="PUBLIC_UNRESTRICTED",
        entry="EXTERNAL_API_OR_WEBHOOK",
        network="PARTIAL_RESTRICTIONS",
        trust="EXTERNAL_UNTRUSTED_INTEGRATION",
        access="WEAK_ACCESS_CONTROLS",
    )

    result = assess_exposure(context)

    assert result.score == 4
    assert result.level == "HIGH"


def test_exposure_unknown_factor_returns_incomplete():
    context = make_context()

    context.public_accessibility = AssessmentContextValue()

    result = assess_exposure(context)

    assert result.score is None
    assert result.level is None
    assert "public_accessibility" in result.rationale


def test_exposure_inferred_factor_returns_incomplete():
    context = make_context()

    context.public_accessibility = make_factor(
        "PUBLIC_UNRESTRICTED",
        status="INFERRED",
    )

    result = assess_exposure(context)

    assert result.score is None
    assert result.level is None


def test_exposure_rejects_missing_evidence():
    context = make_context()

    context.public_accessibility = make_factor(
        "PUBLIC_UNRESTRICTED",
        evidence=[],
    )

    result = assess_exposure(context)

    assert result.score is None
    assert result.level is None
    assert "public_accessibility" in result.rationale


def test_exposure_rejects_unsupported_category():
    context = make_context()

    context.public_accessibility = make_factor(
        "UNKNOWN_CATEGORY",
    )

    result = assess_exposure(context)

    assert result.score is None
    assert result.level is None
    assert "unsupported" in result.rationale.lower()


def test_exposure_first_high_risk_override():
    context = make_context(
        public="PUBLIC_UNRESTRICTED",
        access="NO_EFFECTIVE_ACCESS_CONTROLS",
    )

    result = assess_exposure(context)

    assert result.score >= 4
    assert result.level in ("HIGH", "VERY_HIGH")
    assert "override" in result.rationale.lower()


def test_exposure_combined_high_risk_override():
    context = make_context(
        public="PUBLIC_UNRESTRICTED",
        network="NO_EFFECTIVE_RESTRICTIONS",
        access="NO_EFFECTIVE_ACCESS_CONTROLS",
    )

    result = assess_exposure(context)

    assert result.score == 5
    assert result.level == "VERY_HIGH"


def test_exposure_preserves_evidence():
    context = make_context()

    result = assess_exposure(context)

    assert len(result.evidence) == 5


def test_exposure_rationale_contains_weighted_score():
    context = make_context()

    result = assess_exposure(context)

    assert "Weighted score" in result.rationale
    assert "final score" in result.rationale

from security_engine.models import (
    ImpactContext,
    RiskFactorAssessment,
)


IMPACT_SCORE_MAPPING = {
    "LOW": 1,
    "MODERATE": 3,
    "HIGH": 5,
}


def assess_impact(context: ImpactContext) -> RiskFactorAssessment:
    """
    Assess impact using a CIA high-water-mark approach
    inspired by NIST FIPS 199.

    Project-defined numeric mapping:
    LOW = 1, MODERATE = 3, HIGH = 5.
    """

    cia_factors = {
        "Confidentiality": context.confidentiality_impact,
        "Integrity": context.integrity_impact,
        "Availability": context.availability_impact,
    }

    scores = []
    evidence = []
    details = []

    for factor_name, factor in cia_factors.items():
        value = factor.value
        status = factor.status

        if (
            status != "CONFIRMED"
            or value is None
            or not factor.evidence
        ):
            return RiskFactorAssessment(
                score=None,
                level=None,
                rationale=(
                    f"Impact assessment is incomplete: "
                    f"{factor_name} impact is unknown."
                ),
                evidence=[],
            )

        normalized_value = str(value).strip().upper()

        if normalized_value not in IMPACT_SCORE_MAPPING:
            return RiskFactorAssessment(
                score=None,
                level=None,
                rationale=(
                    f"Impact assessment is incomplete: "
                    f"unsupported {factor_name} value "
                    f"'{value}'. Expected LOW, MODERATE, or HIGH."
                ),
                evidence=[],
            )

        score = IMPACT_SCORE_MAPPING[normalized_value]
        scores.append(score)

        details.append(
            f"{factor_name}={normalized_value} "
            f"(evidence status: {status})"
        )

        evidence.extend(factor.evidence)

    impact_score = max(scores)

    score_to_level = {
        1: "LOW",
        3: "MODERATE",
        5: "HIGH",
    }

    impact_level = score_to_level[impact_score]

    return RiskFactorAssessment(
        score=impact_score,
        level=impact_level,
        rationale=(
            "CIA high-water-mark assessment: "
            + ", ".join(details)
            + f". Overall impact is {impact_level}, "
            "based on the highest CIA impact."
        ),
        evidence=evidence,
    )

EXPLOITABILITY_LEVELS = {
    "NO_VERIFIABLE_PATH": 1,
    "LIMITED_INDICATORS": 2,
    "CONFIRMED_ARCHITECTURAL_PATH": 3,
    "STRONG_EXECUTION_EVIDENCE": 4,
}


def assess_exploitability(
    context,
    *,
    runtime_receipt=None,
    runtime_verification_service=None,
    runtime_evidence_reference=None,
    runtime_evidence_sha256=None,
) -> RiskFactorAssessment:
    """
    Assess exploitability using documented evidence.

    Score 5 requires:
    - Confirmed successful runtime evidence.
    - A receipt issued by the trusted verification service.
    - Matching evidence reference and original payload digest.

    Scores 1-4 remain independently assessable using
    confirmed architectural validation evidence.
    """

    runtime = context.runtime_test_result
    validation = context.validation_evidence

    runtime_verification_error = None

    # Score 5 requires confirmed successful runtime testing.
    runtime_candidate = (
        runtime.status == "CONFIRMED"
        and str(runtime.value).strip().upper() == "SUCCESS"
        and runtime.provenance == "RUNTIME_TEST"
        and bool(runtime.evidence)
    )

    if runtime_candidate:
        if (
            runtime_receipt is not None
            and runtime_verification_service is not None
            and runtime_evidence_reference
            and runtime_evidence_sha256
        ):
            try:
                runtime_verification_service.require_receipt(
                    runtime_receipt,
                    evidence_reference=runtime_evidence_reference,
                    evidence_sha256=runtime_evidence_sha256,
                )

                return RiskFactorAssessment(
                    score=5,
                    level="VERY_HIGH",
                    rationale=(
                        "A successful runtime test is supported by "
                        "a valid verification receipt matching the "
                        "original evidence reference and SHA-256 digest."
                    ),
                    evidence=runtime.evidence,
                )

            except (TypeError, ValueError) as exc:
                runtime_verification_error = str(exc)

        else:
            runtime_verification_error = (
                "A valid runtime evidence verification receipt "
                "and its original evidence binding are required."
            )

    # Without confirmed architectural validation evidence,
    # do not guess.
    if (
        validation.status != "CONFIRMED"
        or validation.value is None
        or not validation.evidence
    ):
        rationale = (
            "Exploitability cannot be reliably assessed because "
            "confirmed validation evidence is unavailable."
        )

        if runtime_verification_error:
            rationale += (
                " Runtime evidence was not accepted for Score 5: "
                + runtime_verification_error
            )

        return RiskFactorAssessment(
            score=None,
            level=None,
            rationale=rationale,
            evidence=[],
        )

    category = str(validation.value).strip().upper()

    if category not in EXPLOITABILITY_LEVELS:
        return RiskFactorAssessment(
            score=None,
            level=None,
            rationale=(
                f"Unsupported exploitability evidence category: "
                f"{validation.value}"
            ),
            evidence=[],
        )

    score = EXPLOITABILITY_LEVELS[category]

    levels = {
        1: "VERY_LOW",
        2: "LOW",
        3: "MODERATE",
        4: "HIGH",
    }

    rationale = (
        f"Exploitability assessed as {category} "
        "based on confirmed validation evidence. "
        "This does not necessarily prove successful exploitation."
    )

    if runtime_verification_error:
        rationale += (
            " Runtime evidence was not accepted for Score 5: "
            + runtime_verification_error
        )

    return RiskFactorAssessment(
        score=score,
        level=levels[score],
        rationale=rationale,
        evidence=validation.evidence,
    )

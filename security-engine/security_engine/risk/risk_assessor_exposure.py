from security_engine.models import (
    ImpactContext,
    ExposureContext,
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

        if status == "UNKNOWN" or value is None:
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
    """Compatibility wrapper around the canonical receipt-aware assessor.

    Keeping a second independent exploitability implementation previously
    allowed a caller-declared RUNTIME_TEST label to grant score 5 without a
    verified receipt. Delegate to the canonical implementation so every
    entry point enforces the same trust contract.
    """
    from security_engine.risk.risk_assessor import (
        assess_exploitability as assess_canonical_exploitability,
    )

    return assess_canonical_exploitability(
        context,
        runtime_receipt=runtime_receipt,
        runtime_verification_service=runtime_verification_service,
        runtime_evidence_reference=runtime_evidence_reference,
        runtime_evidence_sha256=runtime_evidence_sha256,
    )

# Project-defined evidence categories for Dynamic Exposure Assessment.
# These are input labels for this implementation, not NIST-prescribed values.
EXPOSURE_FACTOR_MAPPINGS = {
    "public_accessibility": {
        "ISOLATED": 1,
        "INTERNAL_ONLY": 2,
        "AUTHENTICATED_EXTERNAL": 3,
        "EXTERNALLY_ACCESSIBLE": 4,
        "PUBLIC_UNRESTRICTED": 5,
    },
    "entry_point_type": {
        "NO_EXTERNAL_ENTRY": 1,
        "INTERNAL_INTERFACE": 2,
        "AUTHENTICATED_USER_INTERFACE": 3,
        "EXTERNAL_API_OR_WEBHOOK": 4,
        "MULTIPLE_UNTRUSTED_ENTRY_POINTS": 5,
    },
    "network_restrictions": {
        "STRONG_ISOLATION": 1,
        "RESTRICTED": 2,
        "PARTIAL_RESTRICTIONS": 3,
        "WEAK_RESTRICTIONS": 4,
        "NO_EFFECTIVE_RESTRICTIONS": 5,
    },
    "trust_boundaries": {
        "SINGLE_TRUST_DOMAIN": 1,
        "CONTROLLED_INTERNAL_BOUNDARIES": 2,
        "MULTIPLE_DEFINED_BOUNDARIES": 3,
        "EXTERNAL_UNTRUSTED_INTEGRATION": 4,
        "MULTIPLE_UNCONTROLLED_BOUNDARIES": 5,
    },
    "access_controls": {
        "STRONG_LEAST_PRIVILEGE": 1,
        "EFFECTIVE_AUTHENTICATION_AND_AUTHORIZATION": 2,
        "PARTIAL_ACCESS_CONTROLS": 3,
        "WEAK_ACCESS_CONTROLS": 4,
        "NO_EFFECTIVE_ACCESS_CONTROLS": 5,
    },
}

EXPOSURE_WEIGHTS = {
    "public_accessibility": 0.25,
    "entry_point_type": 0.15,
    "network_restrictions": 0.20,
    "trust_boundaries": 0.15,
    "access_controls": 0.25,
}

EXPOSURE_LEVELS = {
    1: "VERY_LOW",
    2: "LOW",
    3: "MODERATE",
    4: "HIGH",
    5: "VERY_HIGH",
}


def _round_half_up(value: float) -> int:
    """Round positive values to nearest integer; .5 rounds upward."""
    return int(value + 0.5)


def assess_exposure(context: ExposureContext) -> RiskFactorAssessment:
    """
    Calculate dynamic, evidence-based exposure from the five ExposureContext
    factors using project-defined weighted scoring and high-risk overrides.

    Every factor must have a supported value backed by CONFIRMED evidence.
    INFERRED evidence is retained in the explanation/evidence list but is not
    treated as confirmed input. UNKNOWN or unsupported factors make the
    overall assessment incomplete; they are never converted to a low score.
    """
    factors = {
        "public_accessibility": context.public_accessibility,
        "entry_point_type": context.entry_point_type,
        "network_restrictions": context.network_restrictions,
        "trust_boundaries": context.trust_boundaries,
        "access_controls": context.access_controls,
    }

    scores = {}
    evidence = []
    details = []
    missing = []

    for factor_name, factor in factors.items():
        status = str(factor.status).strip().upper()
        value = factor.value

        # Preserve supplied evidence for traceability, including inferred data.
        valid_evidence = [
            item
            for item in factor.evidence
            if isinstance(item, dict) and item
        ]

        evidence.extend(valid_evidence)

        if (
           status != "CONFIRMED"
            or value is None
            or not valid_evidence
        ):
            missing.append(factor_name)
            details.append(f"{factor_name}: {status}")
            continue

        category = str(value).strip().upper()
        mapping = EXPOSURE_FACTOR_MAPPINGS[factor_name]
        if category not in mapping:
            return RiskFactorAssessment(
                score=None,
                level=None,
                rationale=(
                    f"Exposure assessment is incomplete: unsupported "
                    f"{factor_name} value '{value}'. Supported values: "
                    f"{', '.join(mapping.keys())}."
                ),
                evidence=evidence,
            )

        scores[factor_name] = mapping[category]
        details.append(f"{factor_name}={category} (CONFIRMED)")

    if missing:
        return RiskFactorAssessment(
            score=None,
            level=None,
            rationale=(
                "Exposure assessment is incomplete because confirmed "
                "evidence is unavailable for: " + ", ".join(missing) + ". "
                "Inferred and unknown values are not treated as confirmed."
            ),
            evidence=evidence,
        )

    weighted_score = sum(
        scores[name] * weight
        for name, weight in EXPOSURE_WEIGHTS.items()
    )
    rounded_score = _round_half_up(weighted_score)
    exposure_score = rounded_score

    overrides = []
    if scores["public_accessibility"] == 5 and scores["access_controls"] == 5:
        exposure_score = max(exposure_score, 4)
        overrides.append("public accessibility and access-control override (minimum 4)")

    if (
        scores["public_accessibility"] == 5
        and scores["network_restrictions"] == 5
        and scores["access_controls"] == 5
    ):
        exposure_score = 5
        overrides.append("combined public exposure, unrestricted network, and absent access-control override (5)")

    level = EXPOSURE_LEVELS[exposure_score]
    override_text = (" Applied: " + "; ".join(overrides) + ".") if overrides else " No high-risk override applied."

    return RiskFactorAssessment(
        score=exposure_score,
        level=level,
        rationale=(
            "Dynamic weighted Exposure assessment: "
            + ", ".join(details)
            + f". Weighted score={weighted_score:.2f}; "
            + f"rounded score={rounded_score}; final score={exposure_score}."
            + override_text
        ),
        evidence=evidence,
    )

from security_engine.models import (
    RiskAssessmentInput,
    RiskAssessment,
)

from security_engine.risk.risk_assessor import (
    assess_impact,
    assess_exploitability,
)

from security_engine.risk.risk_assessor_exposure import (
    assess_exposure,
)


def assess_risk(
    input_data: RiskAssessmentInput,
    *,
    runtime_receipt=None,
    runtime_verification_service=None,
    runtime_evidence_reference=None,
    runtime_evidence_sha256=None,
) -> RiskAssessment:
    """
    Aggregate Impact, Exploitability, and Exposure assessments.

    Runtime Evidence can contribute to the highest exploitability
    assessment only when accompanied by a valid verification receipt.

    No static risk profile values are used as fallbacks.
    """

    # Assess the three risk factors
    impact_result = assess_impact(input_data.impact)

    runtime_verification_provided = any(
    value is not None
    for value in (
        runtime_receipt,
        runtime_verification_service,
        runtime_evidence_reference,
        runtime_evidence_sha256,
    )
)

    if runtime_verification_provided:
        exploitability_result = assess_exploitability(
        input_data.exploitability,
        runtime_receipt=runtime_receipt,
        runtime_verification_service=runtime_verification_service,
        runtime_evidence_reference=runtime_evidence_reference,
        runtime_evidence_sha256=runtime_evidence_sha256,
    )
    else:
    # Preserve the original call signature.
        exploitability_result = assess_exploitability(
        input_data.exploitability
    )

    exposure_result = assess_exposure(input_data.exposure)

    assessments = {
        "impact": impact_result,
        "exploitability": exploitability_result,
        "exposure": exposure_result,
    }

    # Identify factors with insufficient assessment data
    missing_factors = [
        name
        for name, result in assessments.items()
        if result.score is None or result.level is None
    ]

    status = (
        "INSUFFICIENT_DATA"
        if missing_factors
        else "COMPLETE"
    )

    return RiskAssessment(
        status=status,
        impact=impact_result,
        exploitability=exploitability_result,
        exposure=exposure_result,
        missing_factors=missing_factors,
    )

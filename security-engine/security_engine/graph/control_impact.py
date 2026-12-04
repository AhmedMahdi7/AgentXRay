from collections import Counter

from security_engine.models.models import Finding


def _finding_signature(finding: Finding) -> tuple[str, tuple[str, ...]]:
    """Build a stable identity independent of enumeration-based finding IDs."""
    return finding.type, tuple(finding.attack_path)


def compare_findings(
    before: list[Finding],
    after: list[Finding],
) -> dict:
    """Compare findings by security type and attack path, not transient IDs.

    Rule-generated IDs may shift when an earlier path disappears. Matching by
    type/path avoids incorrectly treating a different path as the same finding.
    Identical signatures are handled as a multiset to preserve counts.
    """
    before_signatures = Counter(_finding_signature(f) for f in before)
    after_signatures = Counter(_finding_signature(f) for f in after)

    resolved_count = sum((before_signatures - after_signatures).values())
    remaining_count = sum((before_signatures & after_signatures).values())
    new_count = sum((after_signatures - before_signatures).values())

    scores_complete = all(
        finding.risk_score is not None
        for finding in [*before, *after]
    )

    before_risk = (
        sum(finding.risk_score for finding in before)
        if scores_complete else None
    )
    after_risk = (
        sum(finding.risk_score for finding in after)
        if scores_complete else None
    )

    return {
        "before_findings": len(before),
        "after_findings": len(after),
        "resolved_findings": resolved_count,
        "remaining_findings": remaining_count,
        "new_findings": new_count,
        "before_risk": round(before_risk, 2) if before_risk is not None else None,
        "after_risk": round(after_risk, 2) if after_risk is not None else None,
        # This is the change in the sum of finding scores, not a calibrated
        # system-wide risk reduction; overlapping findings may describe related risks.
        "risk_reduction": (
            round(before_risk - after_risk, 2)
            if scores_complete else None
        ),
        "risk_reduction_status": (
            "COMPLETE" if scores_complete else "INSUFFICIENT_DATA"
        ),
        "risk_reduction_metric": "change_in_sum_of_finding_scores",
    }

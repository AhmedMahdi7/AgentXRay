import math


def calculate_risk_score(
    impact: int,
    exploitability: int,
    exposure: int,
) -> float:
    """Calculate a project-defined normalized risk score from 0 to 100.

    Each factor must be an integer from 1 through 5. The formula and factor
    values are defined by this project; they are not prescribed verbatim by NIST.
    """
    for name, value in (
        ("impact", impact),
        ("exploitability", exploitability),
        ("exposure", exposure),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 5:
            raise ValueError(f"{name} must be an integer between 1 and 5.")

    score = (impact * exploitability * exposure) / 125 * 100
    return round(score, 2)


def calculate_severity(score: float) -> str:
    """Convert a valid normalized risk score into a severity level."""
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ValueError("Risk score must be a number between 0 and 100.")
    if not math.isfinite(score) or not 0 <= score <= 100:
        raise ValueError("Risk score must be a finite number between 0 and 100.")

    if score < 25:
        return "LOW"
    if score < 50:
        return "MEDIUM"
    if score < 75:
        return "HIGH"
    return "CRITICAL"

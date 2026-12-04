import pytest

from security_engine.risk.risk_profiles import RISK_PROFILES
from security_engine.risk.risk_engine import (
    calculate_risk_score,
    calculate_severity
)

def test_calculate_risk_score():
    score = calculate_risk_score(
        impact=5,
        exploitability=4,
        exposure=3
    )

    assert score == 48.0


def test_maximum_risk_score():
    score = calculate_risk_score(
        impact=5,
        exploitability=5,
        exposure=5
    )

    assert score == 100.0


def test_invalid_risk_factor():
    with pytest.raises(ValueError):
        calculate_risk_score(
            impact=6,
            exploitability=4,
            exposure=3
        )

def test_low_severity():
    assert calculate_severity(20) == "LOW"


def test_medium_severity():
    assert calculate_severity(40) == "MEDIUM"


def test_high_severity():
    assert calculate_severity(60) == "HIGH"


def test_critical_severity():
    assert calculate_severity(80) == "CRITICAL"

def test_data_exfiltration_risk_profile():
    profile = RISK_PROFILES["DATA_EXFILTRATION"]

    assert profile["impact"] == 5
    assert profile["exploitability"] == 4
    assert profile["exposure"] == 3

def test_prompt_injection_risk_profile():
    profile = RISK_PROFILES["PROMPT_INJECTION"]

    assert profile["impact"] == 4
    assert profile["exploitability"] == 4
    assert profile["exposure"] == 4

def test_excessive_agency_risk_profile():
    profile = RISK_PROFILES["EXCESSIVE_AGENCY"]

    assert profile["impact"] == 5
    assert profile["exploitability"] == 4
    assert profile["exposure"] == 4

def test_severity_boundary_values():
    assert calculate_severity(24.99) == "LOW"
    assert calculate_severity(25) == "MEDIUM"

    assert calculate_severity(49.99) == "MEDIUM"
    assert calculate_severity(50) == "HIGH"

    assert calculate_severity(74.99) == "HIGH"
    assert calculate_severity(75) == "CRITICAL"

def test_risk_score_rejects_non_integer_factors():
    with pytest.raises(ValueError):
        calculate_risk_score(impact=4.5, exploitability=4, exposure=3)
    with pytest.raises(ValueError):
        calculate_risk_score(impact=True, exploitability=4, exposure=3)


def test_severity_rejects_out_of_range_or_non_finite_scores():
    import math

    for score in (-0.01, 100.01, math.nan, math.inf, -math.inf):
        with pytest.raises(ValueError):
            calculate_severity(score)

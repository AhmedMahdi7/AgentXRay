from security_engine.models.models import (
    RiskAssessmentInput,
    AssessmentContextValue,
)


def test_risk_assessment_input_defaults_to_unknown():
    context = RiskAssessmentInput()

    assert context.impact.data_classification.status == "UNKNOWN"
    assert context.exploitability.preconditions.status == "UNKNOWN"
    assert context.exposure.public_accessibility.status == "UNKNOWN"


def test_risk_assessment_input_accepts_evidence():
    context = RiskAssessmentInput(
        impact={
            "data_classification": {
                "value": "CONFIDENTIAL",
                "status": "CONFIRMED",
                "evidence": [
                    {"file": "app.py", "line": 20}
                ],
            }
        }
    )

    assert context.impact.data_classification.value == "CONFIDENTIAL"
    assert context.impact.data_classification.status == "CONFIRMED"
    assert len(context.impact.data_classification.evidence) == 1


def test_unknown_is_not_treated_as_low():
    context = AssessmentContextValue()

    assert context.status == "UNKNOWN"
    assert context.value is None

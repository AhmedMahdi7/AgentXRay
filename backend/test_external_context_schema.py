import pytest
from pydantic import ValidationError

from schemas import AnalysisRequest


def test_accepts_valid_external_context():
    request = AnalysisRequest.model_validate({
        "source_code": "class MyAgent: pass",
        "external_context": {
            "impact": {
                "confidentiality_impact": "HIGH"
            },
            "exposure": {
                "public_accessibility": "PUBLIC_UNRESTRICTED"
            }
        }
    })

    assert request.external_context is not None


def test_accepts_request_without_external_context():
    request = AnalysisRequest.model_validate({
        "source_code": "class MyAgent: pass"
    })

    assert request.external_context is None


def test_rejects_client_confirmed_status():
    with pytest.raises(ValidationError):
        AnalysisRequest.model_validate({
            "source_code": "class MyAgent: pass",
            "external_context": {
                "impact": {
                    "confidentiality_impact": "HIGH",
                    "status": "CONFIRMED"
                }
            }
        })


def test_rejects_client_provenance():
    with pytest.raises(ValidationError):
        AnalysisRequest.model_validate({
            "source_code": "class MyAgent: pass",
            "external_context": {
                "impact": {
                    "confidentiality_impact": "HIGH"
                },
                "provenance": "RUNTIME_TEST"
            }
        })


def test_rejects_unsupported_impact_value():
    with pytest.raises(ValidationError):
        AnalysisRequest.model_validate({
            "source_code": "class MyAgent: pass",
            "external_context": {
                "impact": {
                    "confidentiality_impact": "CRITICAL"
                }
            }
        })


def test_rejects_empty_external_context():
    with pytest.raises(ValidationError):
        AnalysisRequest.model_validate({
            "source_code": "class MyAgent: pass",
            "external_context": {}
        })


def test_rejects_unknown_external_context_fields():
    with pytest.raises(ValidationError):
        AnalysisRequest.model_validate({
            "source_code": "class MyAgent: pass",
            "external_context": {
                "impact": {
                    "unknown_factor": "HIGH"
                }
            }
        })

@pytest.mark.parametrize(
    "extra_fields",
    [
        {"evidence": [{"source": "client_claim"}]},
        {"provenance": "RUNTIME_TEST"},
        {"score": 5},
        {"runtime_receipt": {"verified": True}},
        {"validation_result": "SUCCESS"},
    ],
)
def test_rejects_untrusted_assessment_metadata(extra_fields):
    payload = {
        "source_code": "class MyAgent: pass",
        "external_context": {
            "impact": {
                "confidentiality_impact": "HIGH",
                **extra_fields,
            }
        },
    }

    with pytest.raises(ValidationError):
        AnalysisRequest.model_validate(payload)

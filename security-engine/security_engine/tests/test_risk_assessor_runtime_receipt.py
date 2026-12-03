import pytest
from types import SimpleNamespace

from security_engine.models.models import (
    AssessmentContextValue,
    ExploitabilityContext,
)

from security_engine.risk.risk_assessor import (
    assess_exploitability,
)


class FakeVerificationService:
    """Test double for the runtime evidence verification service."""

    def __init__(self, should_accept=True):
        self.should_accept = should_accept
        self.calls = []

    def require_receipt(
        self,
        receipt,
        *,
        evidence_reference,
        evidence_sha256,
    ):
        self.calls.append({
            "receipt": receipt,
            "evidence_reference": evidence_reference,
            "evidence_sha256": evidence_sha256,
        })

        if not self.should_accept:
            raise ValueError("Invalid runtime verification receipt")


@pytest.fixture
def runtime_context():
    return ExploitabilityContext(
        runtime_test_result=AssessmentContextValue(
            value="SUCCESS",
            status="CONFIRMED",
            provenance="RUNTIME_TEST",
            evidence=[
                {
                    "event": "unauthorized_tool_execution",
                    "result": "SUCCESS",
                }
            ],
        ),
        validation_evidence=AssessmentContextValue(
            value=None,
            status="UNKNOWN",
            evidence=[],
        ),
    )


@pytest.fixture
def valid_receipt():
    return SimpleNamespace(
        evidence_reference="runtime-evidence-001",
        evidence_sha256="a" * 64,
    )


@pytest.fixture
def valid_binding():
    return {
        "runtime_evidence_reference": "runtime-evidence-001",
        "runtime_evidence_sha256": "a" * 64,
    }


def test_runtime_success_with_valid_receipt_gets_score_5(
    runtime_context,
    valid_receipt,
    valid_binding,
):
    service = FakeVerificationService(should_accept=True)

    result = assess_exploitability(
        runtime_context,
        runtime_receipt=valid_receipt,
        runtime_verification_service=service,
        runtime_evidence_reference=valid_binding[
            "runtime_evidence_reference"
        ],
        runtime_evidence_sha256=valid_binding[
            "runtime_evidence_sha256"
        ],
    )

    assert result.score == 5
    assert result.level == "VERY_HIGH"
    assert len(service.calls) == 1


def test_runtime_success_without_receipt_does_not_get_score_5(
    runtime_context,
):
    result = assess_exploitability(runtime_context)

    assert result.score is None
    assert result.level is None
    assert "receipt" in result.rationale.lower()


def test_forged_receipt_does_not_get_score_5(
    runtime_context,
    valid_receipt,
    valid_binding,
):
    service = FakeVerificationService(should_accept=False)

    result = assess_exploitability(
        runtime_context,
        runtime_receipt=valid_receipt,
        runtime_verification_service=service,
        runtime_evidence_reference=valid_binding[
            "runtime_evidence_reference"
        ],
        runtime_evidence_sha256=valid_binding[
            "runtime_evidence_sha256"
        ],
    )

    assert result.score is None
    assert result.level is None
    assert len(service.calls) == 1


@pytest.mark.parametrize(
    "reference,digest",
    [
        ("wrong-reference", "a" * 64),
        ("runtime-evidence-001", "b" * 64),
    ],
)
def test_receipt_reference_or_digest_mismatch_is_rejected(
    runtime_context,
    valid_receipt,
    reference,
    digest,
):
    service = FakeVerificationService(should_accept=True)

    # Simulate the real service's reference/digest validation.
    def reject_mismatch(
        receipt,
        *,
        evidence_reference,
        evidence_sha256,
    ):
        if (
            receipt.evidence_reference != evidence_reference
            or receipt.evidence_sha256 != evidence_sha256
        ):
            raise ValueError("Runtime evidence receipt mismatch")

    service.require_receipt = reject_mismatch

    result = assess_exploitability(
        runtime_context,
        runtime_receipt=valid_receipt,
        runtime_verification_service=service,
        runtime_evidence_reference=reference,
        runtime_evidence_sha256=digest,
    )

    assert result.score is None
    assert result.level is None


def test_untrusted_runtime_can_fall_back_to_architectural_score_3(
    runtime_context,
    valid_receipt,
    valid_binding,
):
    runtime_context.validation_evidence = AssessmentContextValue(
        value="CONFIRMED_ARCHITECTURAL_PATH",
        status="CONFIRMED",
        provenance="GRAPH_EVIDENCE",
        evidence=[
            {
                "source": "security_graph",
                "finding": "confirmed_architectural_path",
            }
        ],
    )

    service = FakeVerificationService(should_accept=False)

    result = assess_exploitability(
        runtime_context,
        runtime_receipt=valid_receipt,
        runtime_verification_service=service,
        runtime_evidence_reference=valid_binding[
            "runtime_evidence_reference"
        ],
        runtime_evidence_sha256=valid_binding[
            "runtime_evidence_sha256"
        ],
    )

    assert result.score == 3
    assert result.level == "MODERATE"
    assert "not accepted" in result.rationale.lower()


def test_missing_runtime_and_validation_evidence_returns_insufficient_data():
    context = ExploitabilityContext()

    result = assess_exploitability(context)

    assert result.score is None
    assert result.level is None
    assert result.evidence == []


def test_existing_architectural_assessment_remains_compatible():
    context = ExploitabilityContext(
        validation_evidence=AssessmentContextValue(
            value="STRONG_EXECUTION_EVIDENCE",
            status="CONFIRMED",
            provenance="GRAPH_EVIDENCE",
            evidence=[
                {"source": "independent_validation"}
            ],
        )
    )

    # Existing calls without receipt must remain supported.
    result = assess_exploitability(context)

    assert result.score == 4
    assert result.level == "HIGH"

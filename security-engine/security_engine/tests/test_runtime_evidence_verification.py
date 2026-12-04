
import gc
from dataclasses import replace
from weakref import WeakValueDictionary

import pytest

from security_engine.reporting.runtime_evidence_verification import (
    RuntimeEvidenceVerificationReceipt,
    RuntimeEvidenceVerificationService,
)


def create_test_service():
    """
    Create a service instance for isolated receipt tests.

    These tests focus on receipt integrity and do not invoke
    cryptographic attestation verification.
    """
    service = RuntimeEvidenceVerificationService.__new__(
        RuntimeEvidenceVerificationService
    )

    service._issuer_token = object()
    service._issued_receipts = WeakValueDictionary()
    service._receipt_lock = __import__("threading").RLock()

    return service


def create_valid_receipt(service):
    """Create and register a receipt as if issued by the service."""

    receipt = RuntimeEvidenceVerificationReceipt(
        evidence_reference="evidence-001",
        evidence_sha256="a" * 64,
        test_id="test-001",
        run_id="run-001",
        attestation_sha256="b" * 64,
        _issuer_token=service._issuer_token,
    )

    service._issued_receipts[id(receipt)] = receipt

    return receipt


# ============================================================
# 1. Original receipt must be accepted
# ============================================================

def test_original_receipt_is_accepted():
    service = create_test_service()
    receipt = create_valid_receipt(service)

    assert service.accepts_receipt(receipt) is True


# ============================================================
# 2. Manually constructed receipt must be rejected
# ============================================================

def test_manually_constructed_receipt_is_rejected():
    service = create_test_service()

    forged_receipt = RuntimeEvidenceVerificationReceipt(
        evidence_reference="evidence-001",
        evidence_sha256="a" * 64,
        test_id="test-001",
        run_id="run-001",
        attestation_sha256="b" * 64,
        _issuer_token=service._issuer_token,
    )

    assert service.accepts_receipt(forged_receipt) is False


# ============================================================
# 3. dataclasses.replace() copy must be rejected
# ============================================================

def test_replaced_receipt_is_rejected():
    service = create_test_service()
    valid_receipt = create_valid_receipt(service)

    forged_receipt = replace(
        valid_receipt,
        evidence_reference="forged-reference",
    )

    assert service.accepts_receipt(valid_receipt) is True
    assert service.accepts_receipt(forged_receipt) is False


# ============================================================
# 4. Receipt from another service instance must be rejected
# ============================================================

def test_receipt_from_another_service_is_rejected():
    service_a = create_test_service()
    service_b = create_test_service()

    receipt = create_valid_receipt(service_a)

    assert service_a.accepts_receipt(receipt) is True
    assert service_b.accepts_receipt(receipt) is False


# ============================================================
# 5. Wrong evidence reference must be rejected
# ============================================================

def test_require_receipt_rejects_wrong_evidence_reference():
    service = create_test_service()
    receipt = create_valid_receipt(service)

    with pytest.raises(
        ValueError,
        match="reference mismatch",
    ):
        service.require_receipt(
            receipt,
            evidence_reference="different-reference",
            evidence_sha256="a" * 64,
        )


# ============================================================
# 6. Wrong evidence digest must be rejected
# ============================================================

def test_require_receipt_rejects_wrong_evidence_digest():
    service = create_test_service()
    receipt = create_valid_receipt(service)

    with pytest.raises(
        ValueError,
        match="digest mismatch",
    ):
        service.require_receipt(
            receipt,
            evidence_reference="evidence-001",
            evidence_sha256="c" * 64,
        )


# ============================================================
# 7. Correct evidence reference and digest must be accepted
# ============================================================

def test_require_receipt_accepts_matching_evidence():
    service = create_test_service()
    receipt = create_valid_receipt(service)

    service.require_receipt(
        receipt,
        evidence_reference="evidence-001",
        evidence_sha256="a" * 64,
    )


# ============================================================
# 8. Invalid evidence SHA-256 format must be rejected
# ============================================================

@pytest.mark.parametrize(
    "invalid_digest",
    [
        "",
        "abc",
        "g" * 64,
        "A" * 64,
        "a" * 63,
        "a" * 65,
    ],
)
def test_accepts_receipt_rejects_invalid_evidence_digest(
    invalid_digest,
):
    service = create_test_service()
    receipt = create_valid_receipt(service)

    forged_receipt = replace(
        receipt,
        evidence_sha256=invalid_digest,
    )

    assert service.accepts_receipt(forged_receipt) is False


# ============================================================
# 9. Invalid attestation SHA-256 format must be rejected
# ============================================================

@pytest.mark.parametrize(
    "invalid_digest",
    [
        "",
        "abc",
        "g" * 64,
        "A" * 64,
        "a" * 63,
        "a" * 65,
    ],
)
def test_accepts_receipt_rejects_invalid_attestation_digest(
    invalid_digest,
):
    service = create_test_service()
    receipt = create_valid_receipt(service)

    forged_receipt = replace(
        receipt,
        attestation_sha256=invalid_digest,
    )

    assert service.accepts_receipt(forged_receipt) is False


# ============================================================
# 10. Receipt must be removed after all strong references vanish
# ============================================================

def test_receipt_registry_does_not_retain_unused_receipts():
    service = create_test_service()
    receipt = create_valid_receipt(service)

    receipt_id = id(receipt)

    assert service._issued_receipts.get(receipt_id) is receipt

    del receipt
    gc.collect()

    assert receipt_id not in service._issued_receipts


# ============================================================
# 11. Non-receipt objects must be rejected
# ============================================================

@pytest.mark.parametrize(
    "invalid_receipt",
    [
        None,
        {},
        "receipt",
        123,
        object(),
    ],
)
def test_accepts_receipt_rejects_non_receipt_objects(
    invalid_receipt,
):
    service = create_test_service()

    assert service.accepts_receipt(invalid_receipt) is False


# ============================================================
# 12. Unregistered receipt must fail require_receipt
# ============================================================

def test_require_receipt_rejects_unregistered_receipt():
    service = create_test_service()

    forged_receipt = RuntimeEvidenceVerificationReceipt(
        evidence_reference="evidence-001",
        evidence_sha256="a" * 64,
        test_id="test-001",
        run_id="run-001",
        attestation_sha256="b" * 64,
        _issuer_token=service._issuer_token,
    )

    with pytest.raises(
        ValueError,
        match="forged",
    ):
        service.require_receipt(
            forged_receipt,
            evidence_reference="evidence-001",
            evidence_sha256="a" * 64,
        )

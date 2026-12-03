import base64
import hashlib
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from security_engine.reporting.evidence_provenance import (
    EvidenceProvenance,
    EvidenceProvenanceRecord,
    evidence_payload_digest,
)

from security_engine.reporting.runtime_attestation import (
    AttestationReplayStore,
    RuntimeTestAttestation,
    TrustedKeyRecord,
    TrustedPublicKeyRegistry,
)

from security_engine.reporting.trusted_test_registry import (
    TrustedTestRegistry,
)

from security_engine.reporting.runtime_evidence_verification import (
    RuntimeEvidenceVerificationService,
)


# ============================================================
# Test constants
# ============================================================

TEST_ID = "test-001"
RUN_ID = "run-001"
EVIDENCE_REFERENCE = "evidence-001"

EVIDENCE_PAYLOAD = {
    "finding": "unauthorized_tool_access",
    "severity": "HIGH",
    "evidence": {
        "tool": "file_reader",
        "authorization": False,
    },
}

TEST_ARTIFACT = b"trusted-runtime-test-artifact-v1"

KEY_ID = "trusted-runner-001"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def public_key_bytes(private_key):
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


# ============================================================
# Fixtures
# ============================================================

@pytest.fixture
def signing_key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def artifact_digest():
    return sha256_bytes(TEST_ARTIFACT)


@pytest.fixture
def evidence_digest():
    return evidence_payload_digest(EVIDENCE_PAYLOAD)


@pytest.fixture
def trusted_registry(artifact_digest):
    return TrustedTestRegistry({
        TEST_ID: artifact_digest,
    })


@pytest.fixture
def replay_store(tmp_path):
    store = AttestationReplayStore(
        tmp_path / "runtime_replay.sqlite3"
    )
    yield store
    store.close()


@pytest.fixture
def service(signing_key, trusted_registry, replay_store):
    keys = TrustedPublicKeyRegistry({
        KEY_ID: public_key_bytes(signing_key),
    })

    return RuntimeEvidenceVerificationService(
        trusted_runtime_keys=keys,
        trusted_test_registry=trusted_registry,
        replay_store=replay_store,
    )


# ============================================================
# Attestation and provenance builders
# ============================================================

def create_attestation(
    private_key,
    *,
    test_id=TEST_ID,
    run_id=RUN_ID,
    result="SUCCESS",
    evidence_reference=EVIDENCE_REFERENCE,
    evidence_sha256=None,
    test_artifact_sha256=None,
    signer_key_id=KEY_ID,
    issued_at=None,
):
    if evidence_sha256 is None:
        evidence_sha256 = evidence_payload_digest(
            EVIDENCE_PAYLOAD
        )

    if test_artifact_sha256 is None:
        test_artifact_sha256 = sha256_bytes(
            TEST_ARTIFACT
        )

    if issued_at is None:
        issued_at = datetime.now(
            timezone.utc
        ).isoformat()

    # A temporary valid-length signature allows construction.
    placeholder_signature = base64.b64encode(
        b"\x00" * 64
    ).decode("ascii")

    unsigned = RuntimeTestAttestation(
        test_id=test_id,
        run_id=run_id,
        result=result,
        evidence_reference=evidence_reference,
        evidence_sha256=evidence_sha256,
        test_artifact_sha256=test_artifact_sha256,
        issued_at=issued_at,
        signer_key_id=signer_key_id,
        signature=placeholder_signature,
    )

    # Sign the canonical payload using a real Ed25519 private key.
    signature = base64.b64encode(
        private_key.sign(unsigned.signed_payload())
    ).decode("ascii")

    return replace(
        unsigned,
        signature=signature,
    )


def create_provenance(
    *,
    evidence_reference=EVIDENCE_REFERENCE,
    evidence_payload=None,
    provenance=EvidenceProvenance.RUNTIME_TEST,
    source_locator=TEST_ID,
):
    if evidence_payload is None:
        evidence_payload = EVIDENCE_PAYLOAD

    return EvidenceProvenanceRecord(
        evidence_reference=evidence_reference,
        provenance=provenance,
        source_locator=source_locator,
        sha256=evidence_payload_digest(evidence_payload),
        evidence_kind="runtime_test_result",
    )


def verify(
    service,
    attestation,
    *,
    expected_run_id=RUN_ID,
    evidence_reference=EVIDENCE_REFERENCE,
    evidence_payload=None,
    provenance_record=None,
):
    if evidence_payload is None:
        evidence_payload = EVIDENCE_PAYLOAD

    if provenance_record is None:
        provenance_record = create_provenance(
            evidence_reference=evidence_reference,
            evidence_payload=evidence_payload,
        )

    return service.verify_runtime_evidence(
        expected_run_id=expected_run_id,
        evidence_reference=evidence_reference,
        evidence_payload=evidence_payload,
        provenance_record=provenance_record,
        attestation=attestation,
    )


# ============================================================
# 1. Valid Ed25519 signature
# ============================================================

def test_valid_ed25519_attestation_is_accepted(
    service,
    signing_key,
):
    attestation = create_attestation(signing_key)

    receipt = verify(service, attestation)

    assert service.accepts_receipt(receipt)
    assert receipt.evidence_reference == EVIDENCE_REFERENCE
    assert receipt.evidence_sha256 == evidence_payload_digest(
        EVIDENCE_PAYLOAD
    )


# ============================================================
# 2. Invalid Ed25519 signature
# ============================================================

def test_invalid_signature_is_rejected(
    service,
    signing_key,
):
    attestation = create_attestation(signing_key)

    signature_bytes = bytearray(
        base64.b64decode(attestation.signature)
    )

    signature_bytes[0] ^= 0x01

    invalid_signature = base64.b64encode(
        bytes(signature_bytes)
    ).decode("ascii")

    tampered_attestation = replace(
        attestation,
        signature=invalid_signature,
    )

    with pytest.raises(
        ValueError,
        match="signature is invalid",
    ):
        verify(service, tampered_attestation)


# ============================================================
# 3. Wrong expected Run ID
# ============================================================

def test_wrong_expected_run_id_is_rejected(
    service,
    signing_key,
):
    attestation = create_attestation(signing_key)

    with pytest.raises(
        ValueError,
        match="expected_run_id",
    ):
        verify(
            service,
            attestation,
            expected_run_id="different-run",
        )


# ============================================================
# 4. Wrong Evidence Reference
# ============================================================

def test_wrong_attestation_evidence_reference_is_rejected(
    service,
    signing_key,
):
    attestation = create_attestation(
        signing_key,
        evidence_reference="different-reference",
    )

    with pytest.raises(
        ValueError,
        match="evidence reference mismatch",
    ):
        verify(service, attestation)


# ============================================================
# 5. Wrong Evidence Payload
# ============================================================

def test_wrong_evidence_payload_is_rejected(
    service,
    signing_key,
):
    attestation = create_attestation(signing_key)

    modified_payload = {
        "finding": "different_finding",
        "severity": "LOW",
    }

    with pytest.raises(
        ValueError,
        match="attestation evidence digest",
    ):
        verify(
            service,
            attestation,
            evidence_payload=modified_payload,
        )


# ============================================================
# 6. Wrong provenance digest
# ============================================================

def test_wrong_provenance_digest_is_rejected(
    service,
    signing_key,
):
    attestation = create_attestation(signing_key)

    provenance = create_provenance()

    incorrect_provenance = replace(
        provenance,
        sha256="c" * 64,
    )

    with pytest.raises(
        ValueError,
        match="provenance digest"
    ):
        verify(
            service,
            attestation,
            provenance_record=incorrect_provenance,
        )


# ============================================================
# 7. Unregistered runtime test
# ============================================================

def test_unregistered_runtime_test_is_rejected(
    signing_key,
    replay_store,
    artifact_digest,
):
    empty_registry = TrustedTestRegistry({})

    keys = TrustedPublicKeyRegistry({
        KEY_ID: public_key_bytes(signing_key),
    })

    service = RuntimeEvidenceVerificationService(
        trusted_runtime_keys=keys,
        trusted_test_registry=empty_registry,
        replay_store=replay_store,
    )

    attestation = create_attestation(signing_key)

    with pytest.raises(
        ValueError,
        match="not registered as trusted",
    ):
        verify(service, attestation)


# ============================================================
# 8. Wrong test artifact digest
# ============================================================

def test_wrong_artifact_digest_is_rejected(
    service,
    signing_key,
):
    attestation = create_attestation(
        signing_key,
        test_artifact_sha256="c" * 64,
    )

    with pytest.raises(
        ValueError,
        match="artifact digest",
    ):
        verify(service, attestation)


# ============================================================
# 9. Wrong signer key
# ============================================================

def test_untrusted_signer_is_rejected(
    signing_key,
    trusted_registry,
    replay_store,
):
    another_key = Ed25519PrivateKey.generate()

    keys = TrustedPublicKeyRegistry({
        KEY_ID: public_key_bytes(signing_key),
    })

    service = RuntimeEvidenceVerificationService(
        trusted_runtime_keys=keys,
        trusted_test_registry=trusted_registry,
        replay_store=replay_store,
    )

    attestation = create_attestation(
        another_key,
        signer_key_id="unknown-runner",
    )

    with pytest.raises(
        ValueError,
        match="does not match trusted expected_run_id|not trusted",
    ):
        # The run ID is valid; the signer is not registered.
        verify(service, attestation)


# ============================================================
# 10. Revoked signing key
# ============================================================

def test_revoked_signing_key_is_rejected(
    signing_key,
    trusted_registry,
    replay_store,
):
    keys = TrustedPublicKeyRegistry({
        KEY_ID: TrustedKeyRecord(
            public_key=public_key_bytes(signing_key),
        ),
    })

    keys.revoke_key(KEY_ID)

    service = RuntimeEvidenceVerificationService(
        trusted_runtime_keys=keys,
        trusted_test_registry=trusted_registry,
        replay_store=replay_store,
    )

    attestation = create_attestation(signing_key)

    with pytest.raises(
        ValueError,
        match="revoked",
    ):
        verify(service, attestation)


# ============================================================
# 11. Expired attestation
# ============================================================

def test_expired_attestation_is_rejected(
    signing_key,
    service,
):
    old_timestamp = (
        datetime.now(timezone.utc)
        - timedelta(days=3)
    ).isoformat()

    attestation = create_attestation(
        signing_key,
        issued_at=old_timestamp,
    )

    with pytest.raises(
        ValueError,
        match="expired",
    ):
        verify(service, attestation)


# ============================================================
# 12. Failed runtime test must be rejected
# ============================================================

def test_non_success_runtime_result_is_rejected(
    signing_key,
    service,
):
    attestation = create_attestation(
        signing_key,
        result="FAILURE",
    )

    with pytest.raises(
        ValueError,
        match="not SUCCESS",
    ):
        verify(service, attestation)


# ============================================================
# 13. Replay attack
# ============================================================

def test_replayed_attestation_is_rejected(
    signing_key,
    service,
):
    attestation = create_attestation(signing_key)

    first_receipt = verify(service, attestation)

    assert service.accepts_receipt(first_receipt)

    with pytest.raises(
        ValueError,
        match="replay detected",
    ):
        verify(service, attestation)


# ============================================================
# 14. Replay protection persists after reopening SQLite
# ============================================================

def test_replay_protection_persists_after_reopening_database(
    signing_key,
    trusted_registry,
    tmp_path,
):
    database_path = tmp_path / "persistent_replay.sqlite3"

    attestation = create_attestation(signing_key)

    keys = TrustedPublicKeyRegistry({
        KEY_ID: public_key_bytes(signing_key),
    })

    first_store = AttestationReplayStore(database_path)

    first_service = RuntimeEvidenceVerificationService(
        trusted_runtime_keys=keys,
        trusted_test_registry=trusted_registry,
        replay_store=first_store,
    )

    verify(first_service, attestation)

    first_store.close()

    # Reopen the same SQLite database.
    second_store = AttestationReplayStore(database_path)

    try:
        second_service = RuntimeEvidenceVerificationService(
            trusted_runtime_keys=keys,
            trusted_test_registry=trusted_registry,
            replay_store=second_store,
        )

        with pytest.raises(
            ValueError,
            match="replay detected",
        ):
            verify(second_service, attestation)

    finally:
        second_store.close()


# ============================================================
# 15. In-memory replay database must be rejected
# ============================================================

def test_in_memory_replay_store_is_rejected(
    signing_key,
    trusted_registry,
):
    memory_store = AttestationReplayStore(":memory:")

    try:
        keys = TrustedPublicKeyRegistry({
            KEY_ID: public_key_bytes(signing_key),
        })

        with pytest.raises(
            ValueError,
            match="In-memory replay stores",
        ):
            RuntimeEvidenceVerificationService(
                trusted_runtime_keys=keys,
                trusted_test_registry=trusted_registry,
                replay_store=memory_store,
            )

    finally:
        memory_store.close()

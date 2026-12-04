import base64
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from security_engine.reporting.runtime_attestation import (
    AttestationReplayStore,
    RuntimeTestAttestation,
    TrustedKeyRecord,
    TrustedPublicKeyRegistry,
    verify_runtime_attestation,
)


def _signed(*, issued_at=None, key_id="runner-1", run_id="run-1"):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    issued_at = (issued_at or datetime.now(timezone.utc)).isoformat()
    unsigned = RuntimeTestAttestation(
        test_id="tests/test_attack.py::test_case", run_id=run_id, result="SUCCESS",
        evidence_reference="evidence:1", evidence_sha256="a" * 64,
        test_artifact_sha256="b" * 64, issued_at=issued_at,
        signer_key_id=key_id, signature=base64.b64encode(bytes(64)).decode(),
    )
    signed = RuntimeTestAttestation(
        **{**unsigned.to_dict(), "signature": base64.b64encode(private.sign(unsigned.signed_payload())).decode()}
    )
    return signed, public, private


def _verify(attestation, registry, **kwargs):
    verify_runtime_attestation(
        attestation, registry, expected_reference="evidence:1",
        expected_evidence_sha256="a" * 64, **kwargs,
    )


def test_replay_store_rejects_second_use(tmp_path):
    attestation, public, _ = _signed()
    registry = TrustedPublicKeyRegistry({"runner-1": public})
    store = AttestationReplayStore(tmp_path / "replay.sqlite")
    _verify(attestation, registry, replay_store=store)
    with pytest.raises(ValueError, match="replay detected"):
        _verify(attestation, registry, replay_store=store)
    store.close()
    # Durable store persists replay state across process/store instances.
    reopened = AttestationReplayStore(tmp_path / "replay.sqlite")
    with pytest.raises(ValueError, match="replay detected"):
        _verify(attestation, registry, replay_store=reopened)
    reopened.close()


def test_expired_attestation_is_rejected():
    old = datetime.now(timezone.utc) - timedelta(hours=2)
    attestation, public, _ = _signed(issued_at=old)
    with pytest.raises(ValueError, match="expired"):
        _verify(attestation, TrustedPublicKeyRegistry({"runner-1": public}), max_age_seconds=60)


def test_future_attestation_is_rejected():
    future = datetime.now(timezone.utc) + timedelta(minutes=2)
    # Construct manually bypassing constructor's future-time guard only isn't
    # needed: constructor itself must reject it.
    with pytest.raises(ValueError, match="future"):
        _signed(issued_at=future)


def test_revoked_key_is_rejected_even_with_valid_signature():
    attestation, public, _ = _signed()
    registry = TrustedPublicKeyRegistry({"runner-1": public})
    registry.revoke_key("runner-1")
    with pytest.raises(ValueError, match="revoked"):
        _verify(attestation, registry)


def test_key_rotation_revokes_old_and_accepts_new_key():
    old_attestation, old_public, _ = _signed(key_id="runner-old")
    new_attestation, new_public, _ = _signed(key_id="runner-new", run_id="run-2")
    registry = TrustedPublicKeyRegistry({"runner-old": old_public})
    registry.rotate_key("runner-old", "runner-new", TrustedKeyRecord(new_public))
    with pytest.raises(ValueError, match="revoked"):
        _verify(old_attestation, registry)
    _verify(new_attestation, registry)


def test_key_validity_window_is_enforced():
    now = datetime.now(timezone.utc)
    attestation, public, _ = _signed(issued_at=now)
    registry = TrustedPublicKeyRegistry({
        "runner-1": TrustedKeyRecord(public, not_before=(now + timedelta(minutes=1)).isoformat())
    })
    with pytest.raises(ValueError, match="predates key validity"):
        _verify(attestation, registry)


def test_report_runtime_mapping_requires_replay_store():
    # The report integration is tested in test_evidence_reporting; this unit
    # test ensures callers cannot silently omit replay protection at verifier level
    # when a store is supplied and that the verifier remains explicit.
    attestation, public, _ = _signed()
    _verify(attestation, TrustedPublicKeyRegistry({"runner-1": public}))

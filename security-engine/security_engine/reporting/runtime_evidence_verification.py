"""Central verification gate for runtime-test evidence.

This service verifies runtime evidence once and issues a process-local receipt.

The service validates:
- Trusted runtime signing keys.
- Trusted test registration and artifact integrity.
- Expected run ID from trusted orchestration context.
- Evidence reference and SHA-256 digest.
- Runtime attestation signature and validity.
- Persistent replay protection.

The issued receipt is process-local. It is not a cryptographic security
boundary against arbitrary code execution inside the trusted Python process.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import re
from threading import RLock
from typing import Any
from weakref import WeakValueDictionary

from security_engine.reporting.evidence_provenance import (
    EvidenceProvenance,
    EvidenceProvenanceRecord,
    evidence_payload_digest,
)

from security_engine.reporting.runtime_attestation import (
    AttestationReplayStore,
    RuntimeTestAttestation,
    TrustedPublicKeyRegistry,
    verify_runtime_attestation,
)

from security_engine.reporting.trusted_test_registry import (
    TrustedTestRegistry,
)


_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True, weakref_slot=True)
class RuntimeEvidenceVerificationReceipt:
    """Process-local proof that runtime evidence passed verification."""

    evidence_reference: str
    evidence_sha256: str
    test_id: str
    run_id: str
    attestation_sha256: str

    # Shared service-instance marker.
    # This marker alone is NOT sufficient to establish receipt authenticity.
    _issuer_token: object = field(repr=False, compare=False)


class RuntimeEvidenceVerificationService:
    """Verify runtime evidence once and issue a process-local receipt.

    Dependencies must be provisioned by the trusted application bootstrap.
    The replay database must be a durable SQLite file, not an in-memory DB.

    Receipt validation checks both:
    1. The issuing service-instance token.
    2. The identity of the exact receipt object issued by this instance.

    The weak-value registry avoids retaining receipts indefinitely.
    """

    def __init__(
        self,
        *,
        trusted_runtime_keys: TrustedPublicKeyRegistry,
        trusted_test_registry: TrustedTestRegistry,
        replay_store: AttestationReplayStore,
        max_age_seconds: int = 86400,
    ) -> None:

        if not isinstance(
            trusted_runtime_keys,
            TrustedPublicKeyRegistry,
        ):
            raise TypeError(
                "trusted_runtime_keys must be a TrustedPublicKeyRegistry"
            )

        if not isinstance(
            trusted_test_registry,
            TrustedTestRegistry,
        ):
            raise TypeError(
                "trusted_test_registry must be a TrustedTestRegistry"
            )

        if not isinstance(
            replay_store,
            AttestationReplayStore,
        ):
            raise TypeError(
                "replay_store must be an AttestationReplayStore"
            )

        if (
            not isinstance(max_age_seconds, int)
            or isinstance(max_age_seconds, bool)
            or max_age_seconds <= 0
        ):
            raise ValueError(
                "max_age_seconds must be a positive integer"
            )

        # Enforce a persistent replay database.
        database_path = replay_store.database_path

        if not isinstance(database_path, str) or not database_path.strip():
            raise ValueError(
                "Replay store must use a persistent database path"
            )

        normalized_path = database_path.strip()

        if (
            normalized_path == ":memory:"
            or normalized_path.startswith("file::memory:")
        ):
            raise ValueError(
                "In-memory replay stores are not permitted "
                "for runtime evidence verification"
            )

        # The current AttestationReplayStore opens ordinary filesystem paths
        # (sqlite3.connect is called without uri=True).
        # Reject memory-like URI forms explicitly.
        if (
            normalized_path.startswith("file:")
            and "mode=memory" in normalized_path.lower()
        ):
            raise ValueError(
                "In-memory replay stores are not permitted "
                "for runtime evidence verification"
            )

        self._trusted_runtime_keys = trusted_runtime_keys
        self._trusted_test_registry = trusted_test_registry
        self._replay_store = replay_store
        self._max_age_seconds = max_age_seconds

        # Unique marker for this service instance.
        self._issuer_token = object()

        # Registry of exact receipt objects issued by this instance.
        #
        # WeakValueDictionary does not keep receipts alive.
        # Once the caller releases the receipt, its registry entry
        # is automatically removed.
        self._issued_receipts: WeakValueDictionary[
            int,
            RuntimeEvidenceVerificationReceipt,
        ] = WeakValueDictionary()

        # Protect registry access when the service is used concurrently.
        self._receipt_lock = RLock()

    def verify_runtime_evidence(
        self,
        *,
        expected_run_id: str,
        evidence_reference: str,
        evidence_payload: Any,
        provenance_record: EvidenceProvenanceRecord,
        attestation: RuntimeTestAttestation,
    ) -> RuntimeEvidenceVerificationReceipt:
        """Verify one runtime evidence item and consume its attestation once.

        expected_run_id must come from trusted orchestration state.
        It must never come from AgentAnalysis, report input,
        or user-controlled JSON.
        """

        # ---------------------------------------------------------
        # 1. Validate trusted orchestration context
        # ---------------------------------------------------------

        if (
            not isinstance(expected_run_id, str)
            or not expected_run_id.strip()
        ):
            raise ValueError(
                "expected_run_id must be a non-empty trusted run ID"
            )

        expected_run_id = expected_run_id.strip()

        if (
            not isinstance(evidence_reference, str)
            or not evidence_reference.strip()
        ):
            raise ValueError(
                "evidence_reference must be a non-empty string"
            )

        evidence_reference = evidence_reference.strip()

        # ---------------------------------------------------------
        # 2. Validate evidence provenance
        # ---------------------------------------------------------

        if not isinstance(
            provenance_record,
            EvidenceProvenanceRecord,
        ):
            raise ValueError(
                "Missing or invalid evidence provenance record"
            )

        if (
            provenance_record.provenance
            is not EvidenceProvenance.RUNTIME_TEST
        ):
            raise ValueError(
                "Evidence provenance is not RUNTIME_TEST"
            )

        if (
            provenance_record.evidence_reference
            != evidence_reference
        ):
            raise ValueError(
                "Evidence provenance reference mismatch"
            )

        # ---------------------------------------------------------
        # 3. Validate runtime attestation structure
        # ---------------------------------------------------------

        if not isinstance(attestation, RuntimeTestAttestation):
            raise ValueError(
                "Missing or invalid runtime attestation"
            )

        if attestation.run_id != expected_run_id:
            raise ValueError(
                "Runtime attestation run_id does not match "
                "trusted expected_run_id"
            )

        if attestation.evidence_reference != evidence_reference:
            raise ValueError(
                "Runtime attestation evidence reference mismatch"
            )

        if (
            attestation.test_id
            != provenance_record.source_locator
        ):
            raise ValueError(
                "Runtime attestation test_id does not match "
                "provenance source_locator"
            )

        # ---------------------------------------------------------
        # 4. Verify the exact evidence payload digest
        # ---------------------------------------------------------

        actual_evidence_digest = evidence_payload_digest(
            evidence_payload
        )

        if not hmac.compare_digest(
            actual_evidence_digest,
            provenance_record.sha256,
        ):
            raise ValueError(
                "Evidence provenance digest does not match "
                "supplied evidence payload"
            )

        if not hmac.compare_digest(
            actual_evidence_digest,
            attestation.evidence_sha256,
        ):
            raise ValueError(
                "Runtime attestation evidence digest does not match "
                "supplied evidence payload"
            )

        # ---------------------------------------------------------
        # 5. Verify trusted test registration and artifact digest
        # ---------------------------------------------------------

        self._trusted_test_registry.verify(
            attestation.test_id,
            attestation.test_artifact_sha256,
        )

        approved_test = self._trusted_test_registry.get(
            attestation.test_id
        )

        if approved_test is None:
            raise ValueError(
                "Runtime test is not registered as trusted"
            )

        # ---------------------------------------------------------
        # 6. Verify cryptographic attestation and prevent replay
        # ---------------------------------------------------------

        verify_runtime_attestation(
            attestation,
            self._trusted_runtime_keys,
            expected_reference=evidence_reference,
            expected_evidence_sha256=actual_evidence_digest,
            expected_test_artifact_sha256=approved_test.sha256,
            replay_store=self._replay_store,
            max_age_seconds=self._max_age_seconds,
        )

        # ---------------------------------------------------------
        # 7. Calculate attestation digest
        # ---------------------------------------------------------

        attestation_digest = hashlib.sha256(
            attestation.signed_payload()
            + attestation.signature.encode("ascii")
        ).hexdigest()

        # ---------------------------------------------------------
        # 8. Issue and register the exact receipt object
        # ---------------------------------------------------------

        receipt = RuntimeEvidenceVerificationReceipt(
            evidence_reference=evidence_reference,
            evidence_sha256=actual_evidence_digest,
            test_id=attestation.test_id,
            run_id=attestation.run_id,
            attestation_sha256=attestation_digest,
            _issuer_token=self._issuer_token,
        )

        with self._receipt_lock:
            self._issued_receipts[id(receipt)] = receipt

        return receipt

    def accepts_receipt(
        self,
        receipt: RuntimeEvidenceVerificationReceipt,
    ) -> bool:
        """Return whether this exact receipt object was issued by this service."""

        if not isinstance(
            receipt,
            RuntimeEvidenceVerificationReceipt,
        ):
            return False

        if receipt._issuer_token is not self._issuer_token:
            return False

        if not isinstance(receipt.evidence_sha256, str):
            return False

        if not isinstance(receipt.attestation_sha256, str):
            return False

        if not _SHA256.fullmatch(receipt.evidence_sha256):
            return False

        if not _SHA256.fullmatch(receipt.attestation_sha256):
            return False

        # Identity check:
        # A dataclasses.replace() copy has the same issuer token,
        # but it is not the exact object registered by this service.
        with self._receipt_lock:
            registered_receipt = self._issued_receipts.get(
                id(receipt)
            )

            return registered_receipt is receipt

    def require_receipt(
        self,
        receipt: RuntimeEvidenceVerificationReceipt,
        *,
        evidence_reference: str,
        evidence_sha256: str,
    ) -> None:
        """Fail closed unless this exact receipt was issued for this evidence."""

        if not self.accepts_receipt(receipt):
            raise ValueError(
                "Runtime evidence verification receipt is missing, "
                "forged, or not issued by this service"
            )

        if receipt.evidence_reference != evidence_reference:
            raise ValueError(
                "Runtime evidence verification receipt reference mismatch"
            )

        if (
            not isinstance(evidence_sha256, str)
            or not hmac.compare_digest(
                receipt.evidence_sha256,
                evidence_sha256,
            )
        ):
            raise ValueError(
                "Runtime evidence verification receipt digest mismatch"
            )

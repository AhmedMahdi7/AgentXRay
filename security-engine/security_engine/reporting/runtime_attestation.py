"""Cryptographic verification and lifecycle controls for runtime attestations.

The application verifies attestations; it never creates/signs them. Private
keys remain in a separately controlled test runner or signing service.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
import base64
import binascii
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from threading import RLock
from types import MappingProxyType
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def _required_text(value: str, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _parse_utc(value: str, name: str = "issued_at") -> datetime:
    value = _required_text(value, name)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _utc_timestamp(value: str) -> str:
    parsed = _parse_utc(value)
    if parsed > datetime.now(timezone.utc):
        raise ValueError("issued_at must not be in the future")
    return parsed.isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class RuntimeTestAttestation:
    test_id: str
    run_id: str
    result: str
    evidence_reference: str
    evidence_sha256: str
    test_artifact_sha256: str
    issued_at: str
    signer_key_id: str
    signature: str

    def __post_init__(self) -> None:
        for name in ("test_id", "run_id", "evidence_reference", "signer_key_id", "signature"):
            object.__setattr__(self, name, _required_text(getattr(self, name), name))
        if self.result not in {"SUCCESS", "FAILURE", "ERROR", "SKIPPED"}:
            raise ValueError("result must be SUCCESS, FAILURE, ERROR, or SKIPPED")
        if not _SHA256.fullmatch(self.evidence_sha256):
            raise ValueError("evidence_sha256 must be a lowercase SHA-256 digest")
        if not _SHA256.fullmatch(self.test_artifact_sha256):
            raise ValueError("test_artifact_sha256 must be a lowercase SHA-256 digest")
        if not _KEY_ID.fullmatch(self.signer_key_id):
            raise ValueError("signer_key_id contains unsupported characters")
        object.__setattr__(self, "issued_at", _utc_timestamp(self.issued_at))
        try:
            signature_bytes = base64.b64decode(self.signature, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("signature must be valid base64") from exc
        if len(signature_bytes) != 64:
            raise ValueError("Ed25519 signature must be 64 bytes")

    def signed_payload(self) -> bytes:
        payload = {
            "schema_version": "1", "test_id": self.test_id, "run_id": self.run_id,
            "result": self.result, "evidence_reference": self.evidence_reference,
            "evidence_sha256": self.evidence_sha256,
            "test_artifact_sha256": self.test_artifact_sha256,
            "issued_at": self.issued_at, "signer_key_id": self.signer_key_id,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def to_dict(self) -> dict[str, str]:
        return {name: getattr(self, name) for name in (
            "test_id", "run_id", "result", "evidence_reference", "evidence_sha256",
            "test_artifact_sha256", "issued_at", "signer_key_id", "signature")}


@dataclass(frozen=True)
class TrustedKeyRecord:
    public_key: bytes
    not_before: str | None = None
    not_after: str | None = None
    revoked: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.public_key, bytes) or len(self.public_key) != 32:
            raise ValueError("Trusted Ed25519 public key must be 32 raw bytes")
        if self.not_before is not None:
            _parse_utc(self.not_before, "not_before")
        if self.not_after is not None:
            _parse_utc(self.not_after, "not_after")
        if self.not_before and self.not_after and _parse_utc(self.not_before, "not_before") >= _parse_utc(self.not_after, "not_after"):
            raise ValueError("not_before must precede not_after")


class TrustedPublicKeyRegistry:
    """Deployment-provisioned allow-list with explicit rotation/revocation."""
    def __init__(self, keys: Mapping[str, bytes | TrustedKeyRecord]):
        self._keys: dict[str, TrustedKeyRecord] = {}
        self._lock = RLock()
        for key_id, value in keys.items():
            self._validate_key_id(key_id)
            self._keys[key_id] = value if isinstance(value, TrustedKeyRecord) else TrustedKeyRecord(value)

    @staticmethod
    def _validate_key_id(key_id: str) -> None:
        if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
            raise ValueError("Invalid trusted key ID")

    def get_record(self, key_id: str) -> TrustedKeyRecord | None:
        with self._lock:
            return self._keys.get(key_id)

    def get(self, key_id: str) -> Ed25519PublicKey | None:
        record = self.get_record(key_id)
        return Ed25519PublicKey.from_public_bytes(record.public_key) if record else None

    def add_key(self, key_id: str, record: TrustedKeyRecord) -> None:
        self._validate_key_id(key_id)
        if not isinstance(record, TrustedKeyRecord):
            raise TypeError("record must be TrustedKeyRecord")
        with self._lock:
            if key_id in self._keys:
                raise ValueError("Key ID already exists; key IDs cannot be reused")
            self._keys[key_id] = record

    def revoke_key(self, key_id: str) -> None:
        with self._lock:
            record = self._keys.get(key_id)
            if record is None:
                raise ValueError("Cannot revoke unknown key")
            self._keys[key_id] = TrustedKeyRecord(
                public_key=record.public_key, not_before=record.not_before,
                not_after=record.not_after, revoked=True)

    def rotate_key(self, old_key_id: str, new_key_id: str, new_record: TrustedKeyRecord) -> None:
        """Add the replacement first, then revoke the old key atomically."""
        self._validate_key_id(new_key_id)
        if not isinstance(new_record, TrustedKeyRecord):
            raise TypeError("new_record must be TrustedKeyRecord")
        with self._lock:
            if old_key_id not in self._keys:
                raise ValueError("Cannot rotate unknown key")
            if new_key_id in self._keys:
                raise ValueError("New key ID already exists")
            old = self._keys[old_key_id]
            self._keys[new_key_id] = new_record
            self._keys[old_key_id] = TrustedKeyRecord(
                public_key=old.public_key, not_before=old.not_before,
                not_after=old.not_after, revoked=True)


class AttestationReplayStore:
    """Persistent, atomic single-use store for signer/run/test attestations.

    Use a durable path on shared storage for multi-process deployments. A
    separate in-memory database is suitable only for isolated tests.
    """
    def __init__(self, database_path: str | Path = ":memory:"):
        self.database_path = str(database_path)
        self._lock = RLock()
        self._connection = sqlite3.connect(self.database_path, timeout=30, check_same_thread=False)
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("""CREATE TABLE IF NOT EXISTS consumed_attestations (
            signer_key_id TEXT NOT NULL, run_id TEXT NOT NULL, test_id TEXT NOT NULL,
            evidence_reference TEXT NOT NULL, consumed_at TEXT NOT NULL,
            PRIMARY KEY (signer_key_id, run_id, test_id, evidence_reference)
        )""")
        self._connection.commit()

    def consume(self, attestation: RuntimeTestAttestation, now: datetime | None = None) -> None:
        consumed_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
        with self._lock:
            try:
                self._connection.execute(
                    "INSERT INTO consumed_attestations VALUES (?, ?, ?, ?, ?)",
                    (attestation.signer_key_id, attestation.run_id, attestation.test_id,
                     attestation.evidence_reference, consumed_at),
                )
                self._connection.commit()
            except sqlite3.IntegrityError as exc:
                self._connection.rollback()
                raise ValueError("Runtime attestation replay detected") from exc

    def close(self) -> None:
        with self._lock:
            self._connection.close()


def verify_runtime_attestation(
    attestation: RuntimeTestAttestation,
    trusted_keys: TrustedPublicKeyRegistry,
    *, expected_reference: str, expected_evidence_sha256: str,
    expected_test_artifact_sha256: str | None = None,
    replay_store: AttestationReplayStore | None = None,
    max_age_seconds: int = 86400,
    now: datetime | None = None,
) -> None:
    """Verify signature, key lifecycle, age and optional atomic replay use.

    A valid attestation authenticates a trusted runner assertion; it does not
    independently prove test quality or real-world attack fidelity.
    """
    if not isinstance(attestation, RuntimeTestAttestation):
        raise ValueError("Missing or invalid runtime attestation")
    if attestation.result != "SUCCESS":
        raise ValueError("Runtime attestation result is not SUCCESS")
    if not isinstance(max_age_seconds, int) or max_age_seconds <= 0:
        raise ValueError("max_age_seconds must be a positive integer")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must include a timezone")
    current = current.astimezone(timezone.utc)
    issued = _parse_utc(attestation.issued_at)
    if issued > current:
        raise ValueError("Runtime attestation issued in the future")
    if current - issued > timedelta(seconds=max_age_seconds):
        raise ValueError("Runtime attestation has expired")
    if attestation.evidence_reference != expected_reference:
        raise ValueError("Runtime attestation evidence reference mismatch")
    if attestation.evidence_sha256 != expected_evidence_sha256:
        raise ValueError("Runtime attestation evidence digest mismatch")
    if expected_test_artifact_sha256 is not None and attestation.test_artifact_sha256 != expected_test_artifact_sha256:
        raise ValueError("Runtime attestation test artifact digest mismatch")
    key_record = trusted_keys.get_record(attestation.signer_key_id)
    if key_record is None:
        raise ValueError("Runtime attestation signer is not trusted")
    if key_record.revoked:
        raise ValueError("Runtime attestation signer key is revoked")
    if key_record.not_before and issued < _parse_utc(key_record.not_before, "not_before"):
        raise ValueError("Runtime attestation predates key validity")
    if key_record.not_after and issued > _parse_utc(key_record.not_after, "not_after"):
        raise ValueError("Runtime attestation is outside key validity")
    public_key = Ed25519PublicKey.from_public_bytes(key_record.public_key)
    try:
        public_key.verify(base64.b64decode(attestation.signature, validate=True), attestation.signed_payload())
    except (InvalidSignature, ValueError, binascii.Error) as exc:
        raise ValueError("Runtime attestation signature is invalid") from exc
    if replay_store is not None:
        replay_store.consume(attestation, current)


def sha256_bytes(payload: bytes) -> str:
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    return hashlib.sha256(payload).hexdigest()

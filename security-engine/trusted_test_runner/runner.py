"""Execute approved pytest tests and issue signed runtime attestations.

This package is intended to run as a separately controlled process/service.
The Security Engine verifies its output but must never receive the private key.
A trusted test must consume SECURITY_TEST_EVIDENCE_FILE, validate the supplied
payload, and write SECURITY_TEST_RESULT_MANIFEST only after its assertions pass.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import stat
import sys
import tempfile
from typing import Any, Mapping, Protocol

from .isolation_policy import IsolationCapabilities, IsolationControl, WindowsIsolationPolicy

from security_engine.reporting.evidence_provenance import evidence_payload_digest
from security_engine.reporting.runtime_attestation import RuntimeTestAttestation
from security_engine.reporting.trusted_test_registry import TrustedTestRegistry


def _normalize_platform_name(platform_name: str | None, os_name: str) -> str:
    return platform_name or ("win32" if os_name == "nt" else os_name)


def _resolve_normal_directory(path: str | Path, field_name: str) -> Path:
    raw = Path(path).absolute()
    root_stat = None
    for component in (raw, *raw.parents):
        try:
            info = component.lstat()
        except OSError as error:
            raise ValueError(f"{field_name} path component cannot be inspected: {component}: {error}") from error
        if stat.S_ISLNK(info.st_mode) or (getattr(info, "st_file_attributes", 0) & 0x400):
            raise ValueError(f"{field_name} cannot contain symlink/reparse components: {component}")
        if component == raw:
            root_stat = info
    if root_stat is None or not stat.S_ISDIR(root_stat.st_mode):
        raise ValueError(f"{field_name} must be a normal directory")
    return raw.resolve(strict=True)


@dataclass(frozen=True)
class BackendExecutionResult:
    """Execution outcome reported only after backend verification and cleanup.

    The runner treats these fields as a backend contract, not independent proof
    of OS enforcement. A production backend must derive them from observed
    native API results and must never set them from requested configuration.
    """

    returncode: int
    stdout: str
    stderr: str
    isolation_verified: bool
    cleanup_verified: bool
    cleanup_errors: tuple[str, ...] = ()
    output_limit_exceeded: bool = False
    output_errors: tuple[str, ...] = ()
    execution_timed_out: bool = False
    verified_controls: frozenset[IsolationControl] = frozenset()
    control_evidence: tuple[tuple[IsolationControl, str], ...] = ()
    backend_id: str = ""
    backend_version: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.returncode, bool) or not isinstance(self.returncode, int):
            raise TypeError("returncode must be an integer")
        if not isinstance(self.stdout, str) or not isinstance(self.stderr, str):
            raise TypeError("stdout and stderr must be strings")
        if type(self.isolation_verified) is not bool or type(self.cleanup_verified) is not bool:
            raise TypeError("isolation_verified and cleanup_verified must be booleans")
        if not isinstance(self.cleanup_errors, tuple) or any(not isinstance(item, str) for item in self.cleanup_errors):
            raise TypeError("cleanup_errors must be a tuple of strings")
        if type(self.output_limit_exceeded) is not bool:
            raise TypeError("output_limit_exceeded must be a boolean")
        if not isinstance(self.output_errors, tuple) or any(not isinstance(item, str) for item in self.output_errors):
            raise TypeError("output_errors must be a tuple of strings")
        if type(self.execution_timed_out) is not bool:
            raise TypeError("execution_timed_out must be a boolean")
        if not isinstance(self.verified_controls, frozenset) or any(
            not isinstance(item, IsolationControl) for item in self.verified_controls
        ):
            raise TypeError("verified_controls must be a frozenset of IsolationControl values")
        if not isinstance(self.control_evidence, tuple):
            raise TypeError("control_evidence must be a tuple of (IsolationControl, str) pairs")
        evidence_controls: set[IsolationControl] = set()
        for item in self.control_evidence:
            if not isinstance(item, tuple) or len(item) != 2:
                raise TypeError("control_evidence entries must be 2-item tuples")
            control, evidence = item
            if not isinstance(control, IsolationControl) or not isinstance(evidence, str) or not evidence.strip():
                raise TypeError("control_evidence entries require a control and non-empty evidence")
            if control in evidence_controls:
                raise ValueError(f"duplicate control evidence: {control.value}")
            evidence_controls.add(control)
        if not evidence_controls.issubset(self.verified_controls):
            raise ValueError("control_evidence cannot refer to controls not marked verified")
        if not isinstance(self.backend_id, str) or not isinstance(self.backend_version, str):
            raise TypeError("backend_id and backend_version must be strings")


@dataclass(frozen=True)
class TrustedTestRunResult:
    attestation: RuntimeTestAttestation
    return_code: int
    stdout: str
    stderr: str


class TestExecutionBackend(Protocol):
    """Execution backend that must enforce isolation before running a test."""

    @property
    def isolation_capabilities(self) -> IsolationCapabilities:
        """Controls this backend implementation is designed to enforce.

        This is a preflight declaration, not per-execution proof. The result
        object must separately report controls verified for the actual run.
        """

    def execute(self, *, command: list[str], cwd: str, env: Mapping[str, str], timeout_seconds: float) -> BackendExecutionResult:
        """Execute, verify isolation, verify cleanup, and return observed status."""


class AttestationSigner(Protocol):
    """Signing boundary; production implementations should call an HSM/KMS service."""

    def sign(self, payload: bytes) -> bytes:
        """Return a raw Ed25519 signature for payload."""


class TrustedTestRunner:
    """Run one exact registry-approved pytest node and attest its output.

    Trust assumptions:
    - ``trusted_root`` and registry are provisioned by a trusted release process.
    - ``private_key`` is supplied by an external secret manager/HSM boundary.
    - the registered test is reviewed to consume and validate the evidence input.
    - the runner process itself is isolated and protected by its deployment.
    """

    def __init__(
        self,
        *,
        trusted_root: str | Path,
        registry: TrustedTestRegistry,
        signer: AttestationSigner,
        signer_key_id: str,
        timeout_seconds: int = 120,
        execution_backend: TestExecutionBackend | None = None,
        isolation_policy: WindowsIsolationPolicy | None = None,
        platform_name: str | None = None,
        max_evidence_bytes: int = 1024 * 1024,
        max_manifest_bytes: int = 256 * 1024,
    ) -> None:
        self.trusted_root = _resolve_normal_directory(trusted_root, "trusted_root")
        if not isinstance(registry, TrustedTestRegistry):
            raise TypeError("registry must be TrustedTestRegistry")
        if not callable(getattr(signer, "sign", None)):
            raise TypeError("signer must implement sign(payload: bytes) -> bytes")
        if not isinstance(signer_key_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", signer_key_id):
            raise ValueError("Invalid signer_key_id")
        if not isinstance(timeout_seconds, int) or timeout_seconds <= 0 or timeout_seconds * 1000 > 0xFFFFFFFE:
            raise ValueError("timeout_seconds must be a positive integer within the Windows wait range")
        for field_name, value in (("max_evidence_bytes", max_evidence_bytes), ("max_manifest_bytes", max_manifest_bytes)):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{field_name} must be a positive integer")
        self.registry = registry
        self.signer = signer
        self.signer_key_id = signer_key_id
        self.timeout_seconds = timeout_seconds
        self.execution_backend = execution_backend
        self.isolation_policy = isolation_policy or WindowsIsolationPolicy()
        self.platform_name = _normalize_platform_name(platform_name, os.name)
        self.max_evidence_bytes = max_evidence_bytes
        self.max_manifest_bytes = max_manifest_bytes

    def _resolve_test_target(self, test_id: str) -> Path:
        if not isinstance(test_id, str) or test_id.count("::") != 1:
            raise ValueError("test_id must be an exact pytest node ID: relative_path::test_name")
        relative_path, test_name = test_id.split("::", 1)
        if not relative_path or not test_name or relative_path.startswith(("-", "/", "\\")):
            raise ValueError("Invalid pytest node ID")
        candidate = (self.trusted_root / relative_path).resolve(strict=True)
        if candidate == self.trusted_root or self.trusted_root not in candidate.parents:
            raise ValueError("Test artifact escapes trusted root")
        if not candidate.is_file() or candidate.suffix != ".py":
            raise ValueError("Registered test target must be a Python file")
        return candidate

    @staticmethod
    def _minimal_environment(temp_dir: Path, trusted_root: Path) -> dict[str, str]:
        # Keep only platform essentials; do not forward arbitrary caller secrets.
        allowed = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME")
        env = {key: os.environ[key] for key in allowed if key in os.environ}
        env["PYTHONPATH"] = str(trusted_root)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["SECURITY_TEST_EVIDENCE_FILE"] = str(temp_dir / "evidence-input.json")
        env["SECURITY_TEST_RESULT_MANIFEST"] = str(temp_dir / "result-manifest.json")
        return env

    def run(
        self,
        *,
        test_id: str,
        evidence_reference: str,
        evidence_payload: Mapping[str, Any],
        run_id: str,
    ) -> TrustedTestRunResult:
        """Run a registered test and sign only a matching SUCCESS manifest."""
        if not isinstance(evidence_reference, str) or not evidence_reference.strip():
            raise ValueError("evidence_reference must be non-empty")
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be non-empty")
        if not isinstance(evidence_payload, Mapping):
            raise TypeError("evidence_payload must be a mapping")

        test_path = self._resolve_test_target(test_id)
        # No implicit subprocess fallback is permitted. The backend must report
        # capabilities only after it has applied and verified the OS controls.
        if self.execution_backend is None:
            raise RuntimeError("No isolated execution backend configured; refusing unisolated test execution")
        capabilities = self.execution_backend.isolation_capabilities
        decision = self.isolation_policy.evaluate(capabilities, platform_name=self.platform_name)
        if not decision.allowed:
            missing = ", ".join(item.value for item in decision.missing_controls)
            raise RuntimeError(f"Execution isolation policy denied test run: {decision.reason}; missing={missing}")
        initial_digest = hashlib.sha256(test_path.read_bytes()).hexdigest()
        self.registry.verify(test_id, initial_digest)
        evidence_digest = evidence_payload_digest(dict(evidence_payload))

        with tempfile.TemporaryDirectory(prefix="trusted-test-run-") as temp_name:
            temp_dir = Path(temp_name)
            evidence_file = temp_dir / "evidence-input.json"
            manifest_file = temp_dir / "result-manifest.json"

            evidence_document = {
                "evidence_reference": evidence_reference,
                "evidence_payload": evidence_payload,
                "evidence_sha256": evidence_digest,
                "test_id": test_id,
            }

            evidence_bytes = json.dumps(
                evidence_document,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")

            if len(evidence_bytes) > self.max_evidence_bytes:
                raise ValueError("evidence input exceeds configured size limit")

            evidence_file.write_bytes(evidence_bytes)

            command = [sys.executable, "-m", "pytest", "-q", test_id]
            environment = self._minimal_environment(temp_dir, self.trusted_root)
            environment["SECURITY_TEST_ID"] = test_id
            environment["SECURITY_TEST_ARTIFACT_SHA256"] = initial_digest

            try:
                completed = self.execution_backend.execute(
                    command=command,
                    cwd=str(self.trusted_root),
                    env=environment,
                    timeout_seconds=self.timeout_seconds,
                )
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(
                    "Trusted test execution timed out; no attestation issued"
                ) from exc

            if not isinstance(completed, BackendExecutionResult):
                raise RuntimeError(
                    "Execution backend returned no verified execution result; "
                    "no attestation issued"
                )

            if not completed.isolation_verified:
                raise RuntimeError(
                    "Execution backend did not verify runtime isolation; "
                    "no attestation issued"
                )

            if not completed.cleanup_verified or completed.cleanup_errors:
                details = "; ".join(completed.cleanup_errors)
                raise RuntimeError(
                    "Execution backend did not verify cleanup; no attestation issued"
                    + (f": {details}" if details else "")
                )

            if completed.output_limit_exceeded:
                raise RuntimeError(
                    "Trusted test exceeded the aggregate output limit; "
                    "no attestation issued"
                )

            if completed.output_errors:
                details = "; ".join(completed.output_errors)
                raise RuntimeError(
                    "Execution backend could not verify complete output capture; "
                    "no attestation issued"
                    + (f": {details}" if details else "")
                )

            if completed.execution_timed_out:
                raise TimeoutError(
                    f"Trusted test exceeded its execution timeout "
                    f"({self.timeout_seconds}s)"
                )

            missing_verified = (
                self.isolation_policy.required_controls.difference(
                    completed.verified_controls
                )
            )

            if missing_verified:
                missing = ", ".join(
                    sorted(item.value for item in missing_verified)
                )
                raise RuntimeError(
                    "Execution backend did not verify every required control "
                    f"for this run; missing={missing}; no attestation issued"
                )

            evidence_by_control = {
                control for control, _ in completed.control_evidence
            }

            missing_evidence = (
                self.isolation_policy.required_controls.difference(
                    evidence_by_control
                )
            )

            if missing_evidence:
                missing = ", ".join(
                    sorted(item.value for item in missing_evidence)
                )
                raise RuntimeError(
                    "Execution backend supplied no per-control evidence; "
                    f"missing={missing}; no attestation issued"
                )

            if (
                completed.backend_id != capabilities.backend_id
                or completed.backend_version != capabilities.backend_version
            ):
                raise RuntimeError(
                    "Execution result backend identity does not match "
                    "preflight backend; no attestation issued"
                )

            final_digest = hashlib.sha256(test_path.read_bytes()).hexdigest()

            if final_digest != initial_digest:
                raise RuntimeError(
                    "Trusted test artifact changed during execution; "
                    "no attestation issued"
                )

            if completed.returncode != 0:
                diagnostic_parts = []

                if completed.stdout:
                    diagnostic_parts.append(
                        "stdout_tail=" + repr(completed.stdout[-4096:])
                    )

                if completed.stderr:
                    diagnostic_parts.append(
                        "stderr_tail=" + repr(completed.stderr[-4096:])
                    )

                diagnostic_suffix = (
                    "; " + "; ".join(diagnostic_parts)
                    if diagnostic_parts
                    else ""
                )

                raise RuntimeError(
                    f"Trusted test failed with exit code {completed.returncode}; "
                    f"no attestation issued{diagnostic_suffix}"
                )

            # Validate and read the manifest before TemporaryDirectory cleanup.
            try:
                manifest_info = manifest_file.lstat()
            except OSError as exc:
                raise RuntimeError(
                    "Trusted test did not produce a result manifest; "
                    "no attestation issued"
                ) from exc

            if (
                not stat.S_ISREG(manifest_info.st_mode)
                or stat.S_ISLNK(manifest_info.st_mode)
                or (getattr(manifest_info, "st_file_attributes", 0) & 0x400)
            ):
                raise RuntimeError(
                    "Trusted test result manifest is not a normal file; "
                    "no attestation issued"
                )

            if manifest_info.st_size > self.max_manifest_bytes:
                raise RuntimeError(
                    "Trusted test result manifest exceeds configured size limit; "
                    "no attestation issued"
                )

            try:
                manifest = json.loads(
                    manifest_file.read_text(encoding="utf-8")
                )
            except (OSError, json.JSONDecodeError) as exc:
                raise RuntimeError(
                    "Trusted test result manifest is invalid; "
                    "no attestation issued"
                ) from exc

        expected_manifest = {
            "test_id": test_id,
            "evidence_reference": evidence_reference,
            "evidence_sha256": evidence_digest,
            "result": "SUCCESS",
        }

        if manifest != expected_manifest:
            raise RuntimeError(
                "Trusted test result manifest does not match execution input"
            )

        issued_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        unsigned = RuntimeTestAttestation(
            test_id=test_id,
            run_id=run_id,
            result="SUCCESS",
            evidence_reference=evidence_reference,
            evidence_sha256=evidence_digest,
            test_artifact_sha256=initial_digest,
            issued_at=issued_at,
            signer_key_id=self.signer_key_id,
            signature=base64.b64encode(b"\x00" * 64).decode("ascii"),
        )

        signature = self.signer.sign(unsigned.signed_payload())

        if not isinstance(signature, bytes) or len(signature) != 64:
            raise RuntimeError(
                "Attestation signer returned an invalid Ed25519 signature"
            )

        attestation = RuntimeTestAttestation(
            test_id=unsigned.test_id,
            run_id=unsigned.run_id,
            result=unsigned.result,
            evidence_reference=unsigned.evidence_reference,
            evidence_sha256=unsigned.evidence_sha256,
            test_artifact_sha256=unsigned.test_artifact_sha256,
            issued_at=unsigned.issued_at,
            signer_key_id=unsigned.signer_key_id,
            signature=base64.b64encode(signature).decode("ascii"),
        )

        return TrustedTestRunResult(
            attestation=attestation,
            return_code=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )

import hashlib
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from security_engine.reporting.runtime_attestation import (
    TrustedKeyRecord,
    TrustedPublicKeyRegistry,
    verify_runtime_attestation,
)
from security_engine.reporting.trusted_test_registry import TrustedTestRegistry
from trusted_test_runner import BackendExecutionResult, TrustedTestRunner
from trusted_test_runner.isolation_policy import IsolationCapabilities, IsolationControl, REQUIRED_WINDOWS_CONTROLS


@dataclass
class _TestOnlySubprocessBackend:
    """TEST ONLY: subprocess adapter; never use as a production isolation backend."""
    isolation_capabilities = IsolationCapabilities(
        controls=REQUIRED_WINDOWS_CONTROLS,
        backend_id="unit-test-only",
        backend_version="test",
    )

    def execute(self, *, command, cwd, env, timeout_seconds):
        completed = subprocess.run(
            command, cwd=cwd, env=dict(env), capture_output=True, text=True,
            timeout=timeout_seconds, check=False, shell=False,
        )
        return BackendExecutionResult(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            isolation_verified=True,
            cleanup_verified=True,
            verified_controls=REQUIRED_WINDOWS_CONTROLS,
            control_evidence=tuple((control, f"test fixture: {control.value}") for control in REQUIRED_WINDOWS_CONTROLS),
            backend_id=self.isolation_capabilities.backend_id,
            backend_version=self.isolation_capabilities.backend_version,
        )


class _TestOnlyLocalSigner:
    """Test adapter only; production must use an external signing service."""
    def __init__(self, private_key):
        self._private_key = private_key

    def sign(self, payload):
        return self._private_key.sign(payload)


def _write_test(root, source):
    path = root / "tests" / "test_attested.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return path


def _test_source():
    return '''import json, os
from pathlib import Path

def test_validate_evidence_payload():
    evidence = json.loads(Path(os.environ["SECURITY_TEST_EVIDENCE_FILE"]).read_text(encoding="utf-8"))
    assert evidence["evidence_payload"].get("validated") is True
    manifest = {
        "test_id": evidence["test_id"],
        "evidence_reference": evidence["evidence_reference"],
        "evidence_sha256": evidence["evidence_sha256"],
        "result": "SUCCESS",
    }
    Path(os.environ["SECURITY_TEST_RESULT_MANIFEST"]).write_text(json.dumps(manifest), encoding="utf-8")
'''


def _runner(root, test_path, private_key, backend=None):
    test_id = "tests/test_attested.py::test_validate_evidence_payload"
    digest = hashlib.sha256(test_path.read_bytes()).hexdigest()
    registry = TrustedTestRegistry({test_id: digest})
    runner = TrustedTestRunner(
        trusted_root=root,
        registry=registry,
        signer=_TestOnlyLocalSigner(private_key),
        signer_key_id="ci-runner-test-key",
        timeout_seconds=30,
        execution_backend=backend or _TestOnlySubprocessBackend(),
        platform_name="win32",
    )
    return runner, test_id


def test_runner_executes_approved_test_and_issues_verifiable_attestation(tmp_path):
    root = tmp_path / "trusted"
    root.mkdir()
    test_path = _write_test(root, _test_source())
    private_key = Ed25519PrivateKey.generate()
    runner, test_id = _runner(root, test_path, private_key)

    result = runner.run(
        test_id=test_id,
        evidence_reference="graph-node:node-1:evidence:0",
        evidence_payload={"validated": True, "source": "fixture"},
        run_id="run-001",
    )

    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    trusted_keys = TrustedPublicKeyRegistry({"ci-runner-test-key": TrustedKeyRecord(public_bytes)})
    verify_runtime_attestation(
        result.attestation,
        trusted_keys,
        expected_reference="graph-node:node-1:evidence:0",
        expected_evidence_sha256=result.attestation.evidence_sha256,
        expected_test_artifact_sha256=hashlib.sha256(test_path.read_bytes()).hexdigest(),
    )
    assert result.return_code == 0
    assert result.attestation.result == "SUCCESS"
    assert "1 passed" in result.stdout


def test_runner_rejects_unregistered_test(tmp_path):
    root = tmp_path / "trusted"
    root.mkdir()
    test_path = _write_test(root, _test_source())
    private_key = Ed25519PrivateKey.generate()
    runner, _ = _runner(root, test_path, private_key)

    with pytest.raises(ValueError, match="not registered"):
        runner.run(
            test_id="tests/test_attested.py::test_other",
            evidence_reference="ref-1",
            evidence_payload={"validated": True},
            run_id="run-002",
        )


def test_runner_does_not_attest_when_test_fails(tmp_path):
    root = tmp_path / "trusted"
    root.mkdir()
    test_path = _write_test(root, _test_source().replace('is True', 'is False'))
    private_key = Ed25519PrivateKey.generate()
    runner, test_id = _runner(root, test_path, private_key)

    with pytest.raises(RuntimeError, match="test failed.*no attestation"):
        runner.run(
            test_id=test_id,
            evidence_reference="ref-2",
            evidence_payload={"validated": True},
            run_id="run-003",
        )


def test_runner_rejects_missing_or_mismatched_manifest(tmp_path):
    root = tmp_path / "trusted"
    root.mkdir()
    source = '''def test_validate_evidence_payload():
    assert True
'''
    test_path = _write_test(root, source)
    private_key = Ed25519PrivateKey.generate()
    runner, test_id = _runner(root, test_path, private_key)

    with pytest.raises(RuntimeError, match="did not produce a result manifest"):
        runner.run(
            test_id=test_id,
            evidence_reference="ref-3",
            evidence_payload={"validated": True},
            run_id="run-004",
        )


def test_runner_rejects_mismatched_result_manifest(tmp_path):
    root = tmp_path / "trusted"
    root.mkdir()
    source = '''import json, os
from pathlib import Path

def test_validate_evidence_payload():
    evidence = json.loads(Path(os.environ["SECURITY_TEST_EVIDENCE_FILE"]).read_text(encoding="utf-8"))
    manifest = {
        "test_id": evidence["test_id"],
        "evidence_reference": evidence["evidence_reference"],
        "evidence_sha256": "0" * 64,
        "result": "SUCCESS",
    }
    Path(os.environ["SECURITY_TEST_RESULT_MANIFEST"]).write_text(json.dumps(manifest), encoding="utf-8")
'''
    test_path = _write_test(root, source)
    private_key = Ed25519PrivateKey.generate()
    runner, test_id = _runner(root, test_path, private_key)

    with pytest.raises(RuntimeError, match="manifest does not match"):
        runner.run(
            test_id=test_id,
            evidence_reference="ref-mismatch",
            evidence_payload={"validated": True},
            run_id="run-mismatch",
        )


def test_runner_rejects_test_target_outside_trusted_root(tmp_path):
    root = tmp_path / "trusted"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("def test_x(): assert True", encoding="utf-8")
    private_key = Ed25519PrivateKey.generate()
    registry = TrustedTestRegistry({"../outside.py::test_x": "a" * 64})
    runner = TrustedTestRunner(
        trusted_root=root,
        registry=registry,
        signer=_TestOnlyLocalSigner(private_key),
        signer_key_id="ci-runner-test-key",
    )

    with pytest.raises(ValueError, match="escapes trusted root"):
        runner.run(
            test_id="../outside.py::test_x",
            evidence_reference="ref-4",
            evidence_payload={"validated": True},
            run_id="run-005",
        )


def test_runner_rejects_non_json_evidence_payload(tmp_path):
    root = tmp_path / "trusted"
    root.mkdir()
    test_path = _write_test(root, _test_source())
    private_key = Ed25519PrivateKey.generate()
    runner, test_id = _runner(root, test_path, private_key)

    with pytest.raises(ValueError, match="JSON-serializable"):
        runner.run(
            test_id=test_id,
            evidence_reference="ref-5",
            evidence_payload={"bad": object()},
            run_id="run-006",
        )


def test_runner_fails_closed_without_execution_backend(tmp_path):
    root = tmp_path / "trusted"
    root.mkdir()
    test_path = _write_test(root, _test_source())
    private_key = Ed25519PrivateKey.generate()
    test_id = "tests/test_attested.py::test_validate_evidence_payload"
    digest = hashlib.sha256(test_path.read_bytes()).hexdigest()
    runner = TrustedTestRunner(
        trusted_root=root,
        registry=TrustedTestRegistry({test_id: digest}),
        signer=_TestOnlyLocalSigner(private_key),
        signer_key_id="ci-runner-test-key",
        platform_name="win32",
    )
    with pytest.raises(RuntimeError, match="No isolated execution backend"):
        runner.run(test_id=test_id, evidence_reference="ref", evidence_payload={"validated": True}, run_id="run-no-backend")


def test_runner_fails_closed_when_backend_reports_incomplete_controls(tmp_path):
    class IncompleteBackend:
        isolation_capabilities = IsolationCapabilities(
            controls=frozenset(), backend_id="incomplete-test-backend", backend_version="test"
        )
        called = False
        def execute(self, **kwargs):
            self.called = True
            raise AssertionError("backend must not execute when policy denies")

    root = tmp_path / "trusted"
    root.mkdir()
    test_path = _write_test(root, _test_source())
    private_key = Ed25519PrivateKey.generate()
    test_id = "tests/test_attested.py::test_validate_evidence_payload"
    backend = IncompleteBackend()
    runner = TrustedTestRunner(
        trusted_root=root,
        registry=TrustedTestRegistry({test_id: hashlib.sha256(test_path.read_bytes()).hexdigest()}),
        signer=_TestOnlyLocalSigner(private_key),
        signer_key_id="ci-runner-test-key",
        execution_backend=backend,
        platform_name="win32",
    )
    with pytest.raises(RuntimeError, match="isolation policy denied"):
        runner.run(test_id=test_id, evidence_reference="ref", evidence_payload={"validated": True}, run_id="run-incomplete")
    assert backend.called is False


@pytest.mark.parametrize(
    "result, message",
    [
        (BackendExecutionResult(0, "1 passed", "", False, True), "did not verify runtime isolation"),
        (BackendExecutionResult(0, "1 passed", "", True, False, ("CloseHandle failed",)), "did not verify cleanup"),
        (subprocess.CompletedProcess(["pytest"], 0, "1 passed", ""), "no verified execution result"),
    ],
)
def test_runner_never_attests_without_runtime_isolation_and_cleanup_verification(tmp_path, result, message):
    class ResultBackend(_TestOnlySubprocessBackend):
        def execute(self, **kwargs):
            # Still run the approved test so this specifically exercises the
            # post-execution verification gate before manifest attestation.
            super().execute(**kwargs)
            return result

    root = tmp_path / "trusted"
    root.mkdir()
    test_path = _write_test(root, _test_source())
    private_key = Ed25519PrivateKey.generate()
    runner, test_id = _runner(root, test_path, private_key, backend=ResultBackend())
    signed = []
    original_sign = runner.signer.sign
    runner.signer.sign = lambda payload: (signed.append(payload), original_sign(payload))[1]

    with pytest.raises(RuntimeError, match=message):
        runner.run(
            test_id=test_id,
            evidence_reference="ref-runtime-verification",
            evidence_payload={"validated": True},
            run_id="run-runtime-verification",
        )
    assert signed == []



def test_runner_rejects_missing_per_execution_control_verification(tmp_path):
    class MissingControlBackend(_TestOnlySubprocessBackend):
        def execute(self, **kwargs):
            super().execute(**kwargs)
            controls = frozenset(control for control in REQUIRED_WINDOWS_CONTROLS if control != IsolationControl.OUTPUT_LIMIT)
            evidence = tuple((control, f"test fixture: {control.value}") for control in controls)
            return BackendExecutionResult(
                0, "1 passed", "", True, True,
                verified_controls=controls,
                control_evidence=evidence,
                backend_id=self.isolation_capabilities.backend_id,
                backend_version=self.isolation_capabilities.backend_version,
            )

    root = tmp_path / "trusted"
    root.mkdir()
    test_path = _write_test(root, _test_source())
    private_key = Ed25519PrivateKey.generate()
    runner, test_id = _runner(root, test_path, private_key, backend=MissingControlBackend())
    signed = []
    original_sign = runner.signer.sign
    runner.signer.sign = lambda payload: (signed.append(payload), original_sign(payload))[1]
    with pytest.raises(RuntimeError, match="did not verify every required control"):
        runner.run(test_id=test_id, evidence_reference="ref-missing-control", evidence_payload={"validated": True}, run_id="run-missing-control")
    assert signed == []


def test_runner_rejects_missing_per_control_evidence(tmp_path):
    class MissingEvidenceBackend(_TestOnlySubprocessBackend):
        def execute(self, **kwargs):
            super().execute(**kwargs)
            evidence = tuple((control, f"test fixture: {control.value}") for control in REQUIRED_WINDOWS_CONTROLS if control != IsolationControl.NETWORK_RESTRICTION)
            return BackendExecutionResult(
                0, "1 passed", "", True, True,
                verified_controls=REQUIRED_WINDOWS_CONTROLS,
                control_evidence=evidence,
                backend_id=self.isolation_capabilities.backend_id,
                backend_version=self.isolation_capabilities.backend_version,
            )

    root = tmp_path / "trusted"
    root.mkdir()
    test_path = _write_test(root, _test_source())
    private_key = Ed25519PrivateKey.generate()
    runner, test_id = _runner(root, test_path, private_key, backend=MissingEvidenceBackend())
    signed = []
    original_sign = runner.signer.sign
    runner.signer.sign = lambda payload: (signed.append(payload), original_sign(payload))[1]
    with pytest.raises(RuntimeError, match="supplied no per-control evidence"):
        runner.run(test_id=test_id, evidence_reference="ref-missing-evidence", evidence_payload={"validated": True}, run_id="run-missing-evidence")
    assert signed == []

def test_backend_execution_result_rejects_non_boolean_verification_flags():
    with pytest.raises(TypeError, match="must be booleans"):
        BackendExecutionResult(0, "", "", 1, True)


@pytest.mark.parametrize(
    "result, message",
    [
        (BackendExecutionResult(0, "", "", True, True, output_limit_exceeded=True), "exceeded the aggregate output limit"),
        (BackendExecutionResult(0, "", "", True, True, output_errors=("ReadFile(stdout) failed",)), "could not verify complete output capture"),
    ],
)
def test_runner_never_attests_after_output_overflow_or_pipe_capture_error(tmp_path, result, message):
    class OutputFailureBackend(_TestOnlySubprocessBackend):
        def execute(self, **kwargs):
            super().execute(**kwargs)
            return BackendExecutionResult(
                returncode=0,
                stdout="1 passed",
                stderr="",
                isolation_verified=True,
                cleanup_verified=True,
                output_limit_exceeded=result.output_limit_exceeded,
                output_errors=result.output_errors,
                verified_controls=REQUIRED_WINDOWS_CONTROLS,
                control_evidence=tuple((control, f"test fixture: {control.value}") for control in REQUIRED_WINDOWS_CONTROLS),
                backend_id=self.isolation_capabilities.backend_id,
                backend_version=self.isolation_capabilities.backend_version,
            )

    root = tmp_path / "trusted"
    root.mkdir()
    test_path = _write_test(root, _test_source())
    private_key = Ed25519PrivateKey.generate()
    runner, test_id = _runner(root, test_path, private_key, backend=OutputFailureBackend())
    signed = []
    original_sign = runner.signer.sign
    runner.signer.sign = lambda payload: (signed.append(payload), original_sign(payload))[1]

    with pytest.raises(RuntimeError, match=message):
        runner.run(
            test_id=test_id,
            evidence_reference="ref-output-failure",
            evidence_payload={"validated": True},
            run_id="run-output-failure",
        )
    assert signed == []


def test_runner_never_attests_after_backend_reports_timeout(tmp_path):
    class TimeoutBackend(_TestOnlySubprocessBackend):
        def execute(self, **kwargs):
            super().execute(**kwargs)
            return BackendExecutionResult(
                returncode=0,
                stdout="partial output",
                stderr="",
                isolation_verified=True,
                cleanup_verified=True,
                execution_timed_out=True,
                verified_controls=REQUIRED_WINDOWS_CONTROLS,
                control_evidence=tuple((control, f"test fixture: {control.value}") for control in REQUIRED_WINDOWS_CONTROLS),
                backend_id=self.isolation_capabilities.backend_id,
                backend_version=self.isolation_capabilities.backend_version,
            )

    root = tmp_path / "trusted"
    root.mkdir()
    test_path = _write_test(root, _test_source())
    private_key = Ed25519PrivateKey.generate()
    runner, test_id = _runner(root, test_path, private_key, backend=TimeoutBackend())
    signed = []
    original_sign = runner.signer.sign
    runner.signer.sign = lambda payload: (signed.append(payload), original_sign(payload))[1]

    with pytest.raises(TimeoutError, match="execution timeout"):
        runner.run(
            test_id=test_id,
            evidence_reference="ref-timeout",
            evidence_payload={"validated": True},
            run_id="run-timeout",
        )
    assert signed == []

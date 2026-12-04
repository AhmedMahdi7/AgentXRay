"""End-to-end Windows-native validation for the composite trusted test backend."""
import hashlib
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from security_engine.reporting.trusted_test_registry import TrustedTestRegistry
from trusted_test_runner.runtime_staging import load_trusted_runtime_bundle
from trusted_test_runner.runner import TrustedTestRunner
from trusted_test_runner.windows_backend import WindowsTestExecutionBackend
from trusted_test_runner.windows_job import WindowsJobLimits


class _NativeTestSigner:
    def __init__(self):
        self._key = Ed25519PrivateKey.generate()
        self.calls = []

    def sign(self, payload: bytes) -> bytes:
        self.calls.append(payload)
        return self._key.sign(payload)


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows APIs and an approved runtime bundle")
def test_windows_native_composite_backend_smoke():
    required = {
        "AI_AGENT_RUNTIME_BUNDLE_ROOT": os.environ.get("AI_AGENT_RUNTIME_BUNDLE_ROOT"),
        "AI_AGENT_RUNTIME_BUNDLE_MANIFEST": os.environ.get("AI_AGENT_RUNTIME_BUNDLE_MANIFEST"),
        "AI_AGENT_RUNTIME_BUNDLE_SHA256": os.environ.get("AI_AGENT_RUNTIME_BUNDLE_SHA256"),
        "AI_AGENT_WORKSPACE_PARENT": os.environ.get("AI_AGENT_WORKSPACE_PARENT"),
    }
    missing = [key for key, value in required.items() if not value]
    if missing:
        pytest.skip("configure native backend environment variables: " + ", ".join(missing))

    project_root = Path(__file__).resolve().parents[2]
    runtime_bundle = load_trusted_runtime_bundle(
        required["AI_AGENT_RUNTIME_BUNDLE_ROOT"],
        required["AI_AGENT_RUNTIME_BUNDLE_MANIFEST"],
        expected_manifest_sha256=required["AI_AGENT_RUNTIME_BUNDLE_SHA256"],
    )
    test_id = "security_engine/tests/native_runtime_smoke.py::test_native_runtime_smoke"
    test_path = project_root / "security_engine/tests/native_runtime_smoke.py"
    test_digest = hashlib.sha256(test_path.read_bytes()).hexdigest()
    registry = TrustedTestRegistry({test_id: test_digest})
    backend = WindowsTestExecutionBackend(
        runtime_bundle=runtime_bundle,
        trusted_root=project_root,
        workspace_parent_directory=required["AI_AGENT_WORKSPACE_PARENT"],
        job_limits=WindowsJobLimits(
            memory_limit_bytes=512 * 1024 * 1024,
            max_processes=8,
            cpu_rate_percent=25,
        ),
        output_limit_bytes=1024 * 1024,
    )
    signer = _NativeTestSigner()
    runner = TrustedTestRunner(
        trusted_root=project_root,
        registry=registry,
        signer=signer,
        signer_key_id="windows-native-backend-smoke",
        timeout_seconds=120,
        execution_backend=backend,
        platform_name="win32",
    )
    result = runner.run(
        test_id=test_id,
        evidence_reference="windows-native-backend-smoke",
        evidence_payload={"native_windows": True, "purpose": "composite backend validation"},
        run_id="windows-native-backend-smoke",
    )
    assert result.return_code == 0
    assert result.attestation.result == "SUCCESS"
    assert result.attestation.signature
    assert len(signer.calls) == 1
    assert backend.cleanup_pending_count == 0


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows process pipes and Job Object enforcement")
def test_windows_native_output_limit_terminates_flooding_job():
    required = {
        "AI_AGENT_RUNTIME_BUNDLE_ROOT": os.environ.get("AI_AGENT_RUNTIME_BUNDLE_ROOT"),
        "AI_AGENT_RUNTIME_BUNDLE_MANIFEST": os.environ.get("AI_AGENT_RUNTIME_BUNDLE_MANIFEST"),
        "AI_AGENT_RUNTIME_BUNDLE_SHA256": os.environ.get("AI_AGENT_RUNTIME_BUNDLE_SHA256"),
        "AI_AGENT_WORKSPACE_PARENT": os.environ.get("AI_AGENT_WORKSPACE_PARENT"),
    }
    missing = [key for key, value in required.items() if not value]
    if missing:
        pytest.skip("configure native backend environment variables: " + ", ".join(missing))

    project_root = Path(__file__).resolve().parents[2]
    runtime_bundle = load_trusted_runtime_bundle(
        required["AI_AGENT_RUNTIME_BUNDLE_ROOT"],
        required["AI_AGENT_RUNTIME_BUNDLE_MANIFEST"],
        expected_manifest_sha256=required["AI_AGENT_RUNTIME_BUNDLE_SHA256"],
    )
    test_id = "security_engine/tests/native_runtime_output_flood.py::test_native_runtime_output_flood"
    test_path = project_root / "security_engine/tests/native_runtime_output_flood.py"
    registry = TrustedTestRegistry({test_id: hashlib.sha256(test_path.read_bytes()).hexdigest()})
    backend = WindowsTestExecutionBackend(
        runtime_bundle=runtime_bundle,
        trusted_root=project_root,
        workspace_parent_directory=required["AI_AGENT_WORKSPACE_PARENT"],
        job_limits=WindowsJobLimits(
            memory_limit_bytes=512 * 1024 * 1024,
            max_processes=8,
            cpu_rate_percent=25,
        ),
        output_limit_bytes=32 * 1024,
    )
    signer = _NativeTestSigner()
    runner = TrustedTestRunner(
        trusted_root=project_root,
        registry=registry,
        signer=signer,
        signer_key_id="windows-native-output-limit-smoke",
        timeout_seconds=60,
        execution_backend=backend,
        platform_name="win32",
    )
    with pytest.raises(RuntimeError, match="output limit was exceeded"):
        runner.run(
            test_id=test_id,
            evidence_reference="windows-native-output-flood",
            evidence_payload={"native_windows": True, "purpose": "bounded output enforcement"},
            run_id="windows-native-output-flood",
        )
    assert signer.calls == []
    assert backend.cleanup_pending_count == 0

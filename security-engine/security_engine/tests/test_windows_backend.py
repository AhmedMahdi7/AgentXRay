import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trusted_test_runner.runtime_staging import (
    RuntimeBundleFile,
    RuntimeBundleManifest,
    TrustedRuntimeBundle,
)
from trusted_test_runner.runner import TrustedTestRunner
from trusted_test_runner.windows_backend import WindowsTestExecutionBackend, WindowsTestExecutionBackendError
from trusted_test_runner.windows_job import WindowsJobLimits
from security_engine.reporting.trusted_test_registry import TrustedTestRegistry




class FakeSigner:
    def __init__(self):
        self.private_key = Ed25519PrivateKey.generate()

    def sign(self, payload):
        return self.private_key.sign(payload)


class FakeProfile:
    def __init__(self):
        self.sid = "fake-package-sid"
        self.optional_capabilities = ()
        self.last_process_verification = None
        self._closed = False

    def close(self):
        self._closed = True


class FakeProfileFactory:
    def __init__(self):
        self.names = []
        self.profiles = []

    def create(self, name):
        self.names.append(name)
        profile = FakeProfile()
        self.profiles.append(profile)
        return profile


class FakeToken:
    def __init__(self):
        self.last_process_verification = None
        self._closed = False

    def close(self):
        self._closed = True


class FakeTokenFactory:
    def __init__(self):
        self.tokens = []

    def create(self):
        token = FakeToken()
        self.tokens.append(token)
        return token


class FakeWorkspace:
    def __init__(self, path, *, fail_cleanup_once=False):
        self.path = str(path)
        self.work_path = str(Path(path) / "work")
        Path(self.work_path).mkdir(parents=True)
        self.execution_path = self.work_path
        self.verification_evidence = (
            "DACL read-back: root Package SID read/execute-only ACE verified",
            "DACL read-back: work Package SID read/write/execute/delete ACE verified",
            "Low IL mandatory label read-back: work subtree NW/OI/CI verified",
        )
        self._closed = False
        self.fail_cleanup_once = fail_cleanup_once

    def cleanup_tree(self):
        if self.fail_cleanup_once:
            self.fail_cleanup_once = False
            raise PermissionError("simulated workspace cleanup denial")
        shutil.rmtree(self.path)
        self._closed = True


class FakeFilesystemSandbox:
    def __init__(self, *, fail_cleanup_once=False):
        self.fail_cleanup_once = fail_cleanup_once
        self.workspace = None

    def create_workspace(self, parent, package_sid):
        path = Path(tempfile.mkdtemp(prefix="fake-backend-", dir=parent))
        self.workspace = FakeWorkspace(path, fail_cleanup_once=self.fail_cleanup_once)
        return self.workspace


class FakeJob:
    def __init__(self, limits):
        self.limits = limits
        self.effective_limits = limits
        self._closed = False
        self._active = 0
        self.terminate_calls = []
        self.verification_evidence = (
            "QueryInformationJobObject(ExtendedLimitInformation): LimitFlags=0x2208; JobMemoryLimit=67108864; ActiveProcessLimit=4",
            "QueryInformationJobObject(CpuRateControlInformation): ControlFlags=0x5; CpuRate=2500",
        )

    @property
    def active_processes(self):
        return self._active

    def assign_fake_process(self):
        self._active = 1

    def terminate(self, exit_code):
        self.terminate_calls.append(exit_code)
        self._active = 0

    def wait_until_empty(self, timeout_ms):
        return self._active == 0

    def close(self):
        self._closed = True


class FakeProcess:
    def __init__(self, job, scenario="success", *, stdout_data=None, stderr_data=b""):
        self.job = job
        self.scenario = scenario
        self._closed = False
        self._wait_count = 0
        self.stdout = stdout_data if stdout_data is not None else b"1 passed\n"
        self.stderr = stderr_data
        self.output_limit_exceeded = scenario == "output_limit"
        self.output_errors = ()

    def wait(self, timeout_ms):
        self._wait_count += 1
        if self.scenario == "preflight":
            self.job._active = 0
            return 0
        if self.scenario in {"timeout", "stuck"} and self._wait_count == 1:
            return None
        if self.scenario == "descendant" and self._wait_count == 1:
            self.job._active = 2
            return 0
        self.job._active = 0
        if self.scenario == "nonzero":
            return 1
        if self.scenario == "timeout":
            return 0xE101
        if self.scenario == "stuck":
            return 0xE102
        return 0

    def close(self):
        self._closed = True


class FakeLauncher:
    def __init__(self, scenario="success"):
        self.scenario = scenario
        self.calls = []

    def launch(self, **kwargs):
        self.calls.append(kwargs)
        workspace = kwargs["filesystem_workspace"]
        environment = kwargs["environment"]
        arguments = kwargs["arguments"]
        is_preflight = "AI_AGENT_FS_PREFLIGHT_V1" in arguments
        assert Path(kwargs["application"]).is_file()
        assert Path(kwargs["cwd"]) == Path(workspace.execution_path)
        assert Path(environment["SECURITY_TEST_EVIDENCE_FILE"]).is_relative_to(Path(workspace.path))
        assert "PYTHONPATH" not in environment
        assert environment["USERPROFILE"] == str(Path(workspace.execution_path) / "home")
        assert environment["TEMP"] == str(Path(workspace.execution_path) / "tmp")
        path_entries = environment["PATH"].split(__import__("os").pathsep)
        assert path_entries == [str(Path(kwargs["application"]).parent), str(Path(environment["SystemRoot"]) / "System32")]
        assert Path(environment["SECURITY_TEST_RESULT_MANIFEST"]).is_relative_to(Path(workspace.execution_path))
        assert environment["SECURITY_TEST_WORKSPACE_ROOT"] == workspace.path
        assert environment["SECURITY_TEST_WORKSPACE_WORK"] == workspace.execution_path
        assert "-I" in arguments
        if is_preflight:
            assert "-s" not in arguments
        else:
            assert "-s" in arguments
        kwargs["restricted_token"].last_process_verification = (
            "TokenPrivileges verified: only SeChangeNotifyPrivilege enabled"
        )
        kwargs["appcontainer_profile"].last_process_verification = (
            "TokenIsAppContainer=1; PackageSidMatches=true; TokenCapabilities=0; TokenIntegrityLevel=Low(0x1000)"
        )
        job = kwargs["job"]
        job.assign_fake_process()
        if is_preflight:
            preflight_result = {
                "root_write_denied": self.scenario != "preflight_root_write_allowed",
                "work_write_allowed": self.scenario != "preflight_work_write_denied",
            }
            return FakeProcess(
                job,
                "preflight",
                stdout_data=(
                    "AI_AGENT_FS_PREFLIGHT_V1:" + json.dumps(preflight_result, sort_keys=True) + "\n"
                ).encode("utf-8"),
            )
        if self.scenario not in {"timeout", "stuck", "output_limit", "nonzero", "no_manifest"}:
            evidence = json.loads(Path(environment["SECURITY_TEST_EVIDENCE_FILE"]).read_text(encoding="utf-8"))
            manifest = {
                "test_id": environment["SECURITY_TEST_ID"],
                "evidence_reference": evidence["evidence_reference"],
                "evidence_sha256": evidence["evidence_sha256"],
                "result": "SUCCESS",
            }
            Path(environment["SECURITY_TEST_RESULT_MANIFEST"]).write_text(
                json.dumps(manifest), encoding="utf-8"
            )
        return FakeProcess(job, self.scenario)


class FakeNetworkPolicy:
    def validate_profile(self, profile):
        if profile.optional_capabilities:
            raise AssertionError("optional capabilities must be empty")


def _make_runtime_bundle(tmp_path, test_source):
    root = tmp_path / "bundle-source"
    files = {
        "python/python.exe": b"fake-windows-python-exe",
        "python/Lib/site-packages/pytest/__init__.py": b"# pytest fixture package\n",
        "project/security_engine/tests/test_sample.py": test_source.encode("utf-8"),
        "project/security_engine/__init__.py": b"",
    }
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    manifest = RuntimeBundleManifest(
        "1.0",
        "python/python.exe",
        tuple(
            RuntimeBundleFile(relative, hashlib.sha256(content).hexdigest(), len(content))
            for relative, content in files.items()
        ),
        ("python/Lib/site-packages", "project"),
    )
    return TrustedRuntimeBundle(root, manifest, manifest.sha256)


def _make_runner(tmp_path, *, scenario="success", fail_cleanup_once=False, job_factory=None):
    test_source = "def test_sample():\n    assert 1 + 1 == 2\n"
    trusted_root = tmp_path / "trusted"
    test_path = trusted_root / "security_engine/tests/test_sample.py"
    test_path.parent.mkdir(parents=True)
    test_path.write_bytes(test_source.encode("utf-8"))
    digest = hashlib.sha256(test_path.read_bytes()).hexdigest()
    test_id = "security_engine/tests/test_sample.py::test_sample"
    registry = TrustedTestRegistry({test_id: digest})

    bundle = _make_runtime_bundle(tmp_path, test_source)
    workspace_parent = tmp_path / "workspaces"
    workspace_parent.mkdir()
    system_root = tmp_path / "windows"
    (system_root / "System32").mkdir(parents=True)
    profile_factory = FakeProfileFactory()
    token_factory = FakeTokenFactory()
    filesystem = FakeFilesystemSandbox(fail_cleanup_once=fail_cleanup_once)
    launcher = FakeLauncher(scenario)
    backend = WindowsTestExecutionBackend(
        runtime_bundle=bundle,
        trusted_root=trusted_root,
        workspace_parent_directory=workspace_parent,
        job_limits=WindowsJobLimits(memory_limit_bytes=64 * 1024 * 1024, max_processes=4, cpu_rate_percent=25),
        project_root_relative="project",
        system_root=system_root,
        profile_factory=profile_factory,
        token_factory=token_factory,
        filesystem_sandbox=filesystem,
        job_factory=job_factory or FakeJob,
        launcher=launcher,
        network_policy=FakeNetworkPolicy(),
        allow_non_windows_for_testing=True,
    )
    signer = FakeSigner()
    runner = TrustedTestRunner(
        trusted_root=trusted_root,
        registry=registry,
        signer=signer,
        signer_key_id="test-key",
        execution_backend=backend,
        timeout_seconds=1,
        platform_name="win32",
    )
    return runner, backend, test_id, signer, launcher, filesystem


def _execute_backend(runner, backend, test_id, tmp_path, run_id):
    host_run_dir = tmp_path / f"host-{run_id}"
    host_run_dir.mkdir()
    evidence_reference = f"evidence-{run_id}"
    evidence_payload = {"run_id": run_id, "validated": True}
    evidence_digest = hashlib.sha256(
        json.dumps(evidence_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    evidence_path = host_run_dir / "evidence.json"
    evidence_path.write_text(
        json.dumps({
            "evidence_reference": evidence_reference,
            "evidence_payload": evidence_payload,
            "evidence_sha256": evidence_digest,
            "test_id": test_id,
        }, sort_keys=True),
        encoding="utf-8",
    )
    manifest_path = host_run_dir / "result-manifest.json"
    environment = runner._minimal_environment(host_run_dir, runner.trusted_root)
    environment.update({
        "SECURITY_TEST_ID": test_id,
        "SECURITY_TEST_ARTIFACT_SHA256": runner.registry.get(test_id).sha256,
        "SECURITY_TEST_EVIDENCE_FILE": str(evidence_path),
        "SECURITY_TEST_RESULT_MANIFEST": str(manifest_path),
    })
    result = backend.execute(
        command=[sys.executable, "-m", "pytest", "-q", test_id],
        cwd=str(runner.trusted_root),
        env=environment,
        timeout_seconds=1,
    )
    return result, manifest_path


def test_composite_backend_executes_from_staged_runtime_without_claiming_test_isolation(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path)
    result, manifest_path = _execute_backend(runner, backend, test_id, tmp_path, "run-backend-success")

    assert result.returncode == 0
    assert result.cleanup_verified is True
    assert result.isolation_verified is False
    assert result.verified_controls == frozenset()
    assert result.control_evidence == ()
    assert result.backend_id == "windows-native-composite-backend-test-only"
    assert json.loads(manifest_path.read_text(encoding="utf-8"))["result"] == "SUCCESS"
    assert backend.cleanup_pending_count == 0
    assert filesystem.workspace._closed is True
    assert launcher.calls[0]["cwd"] == filesystem.workspace.execution_path
    assert backend.isolation_capabilities.controls == frozenset()
    assert len(backend._profile_factory.names) == 1
    assert backend._profile_factory.names[0].startswith("AIAgentTest-")


def test_backend_timeout_is_fail_closed_and_never_attests(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path, scenario="timeout")
    result, _ = _execute_backend(runner, backend, test_id, tmp_path, "run-backend-timeout")
    assert result.execution_timed_out is True
    assert result.isolation_verified is False
    assert result.cleanup_verified is True
    assert backend.cleanup_pending_count == 0
    assert filesystem.workspace._closed is True


def test_backend_output_limit_is_enforced_and_never_attests(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path, scenario="output_limit")
    result, _ = _execute_backend(runner, backend, test_id, tmp_path, "run-backend-output-limit")
    assert result.output_limit_exceeded is True
    assert result.isolation_verified is False
    assert result.cleanup_verified is True
    assert backend.cleanup_pending_count == 0
    assert filesystem.workspace._closed is True


def test_backend_cleanup_failure_blocks_next_run_until_retry(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(
        tmp_path, fail_cleanup_once=True
    )
    result, _ = _execute_backend(runner, backend, test_id, tmp_path, "run-backend-cleanup")
    assert result.cleanup_verified is False
    assert result.cleanup_errors
    assert backend.cleanup_pending_count == 1
    with pytest.raises(WindowsTestExecutionBackendError, match="unverified cleanup"):
        _execute_backend(runner, backend, test_id, tmp_path, "run-backend-blocked")
    assert backend.retry_pending_cleanup() == 0
    assert backend.cleanup_pending_count == 0


def test_backend_rejects_test_artifact_not_present_in_runtime_manifest(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path)
    # The bundle is immutable and pinned; alter the requested ID to a file not in the manifest.
    with pytest.raises(WindowsTestExecutionBackendError, match="not included in the pinned runtime manifest"):
        backend.execute(
            command=["python.exe", "-m", "pytest", "-q", "security_engine/tests/missing.py::test_missing"],
            cwd=str(runner.trusted_root),
            env={
                "SECURITY_TEST_ID": "security_engine/tests/missing.py::test_missing",
                "SECURITY_TEST_ARTIFACT_SHA256": "0" * 64,
                "SECURITY_TEST_EVIDENCE_FILE": str(tmp_path / "missing-evidence.json"),
                "SECURITY_TEST_RESULT_MANIFEST": str(tmp_path / "missing-manifest.json"),
            },
            timeout_seconds=1,
        )


def test_backend_rejects_non_windows_without_explicit_test_injection(tmp_path):
    if __import__("os").name == "nt":
        pytest.skip("platform guard is only exercised on non-Windows hosts")
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path)
    with pytest.raises(OSError, match="available only on Windows"):
        WindowsTestExecutionBackend(
            runtime_bundle=backend.runtime_bundle,
            trusted_root=runner.trusted_root,
            workspace_parent_directory=backend.workspace_parent_directory,
            job_limits=backend.job_limits,
            project_root_relative="project",
        )


def test_backend_rejects_runtime_bundle_file_tampering_before_launch(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path)
    staged_source = backend.runtime_bundle.root / "project/security_engine/tests/test_sample.py"
    staged_source.write_text("def test_sample():\n    assert False\n", encoding="utf-8")
    with pytest.raises(Exception, match="digest/size mismatch"):
        _execute_backend(runner, backend, test_id, tmp_path, "run-bundle-tamper")
    assert launcher.calls == []
    assert backend.cleanup_pending_count == 0


def test_backend_retries_unclosed_token_factory_handle_before_next_run(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path)

    class RetryKernel:
        def __init__(self):
            self.calls = 0
        def CloseHandle(self, handle):
            self.calls += 1
            return self.calls > 1

    kernel = RetryKernel()

    class BrokenTokenFactory:
        def create(self):
            error = RuntimeError("CreateRestrictedToken setup failed")
            error.unclosed_token_handles = {"source": 0x1234}
            error.cleanup_kernel32 = kernel
            raise error

    backend._token_factory = BrokenTokenFactory()
    with pytest.raises(RuntimeError, match="CreateRestrictedToken setup failed"):
        _execute_backend(runner, backend, test_id, tmp_path, "run-token-cleanup")
    assert backend.cleanup_pending_count == 1
    assert backend.retry_pending_cleanup() == 0
    assert backend.cleanup_pending_count == 0
    assert kernel.calls == 2


def test_backend_retries_unclosed_job_factory_handle_and_workspace_cleanup(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path)

    class RetryKernel:
        def __init__(self):
            self.calls = 0
        def CloseHandle(self, handle):
            self.calls += 1
            return self.calls > 1

    kernel = RetryKernel()

    class BrokenJobFactory:
        def __init__(self, limits):
            error = RuntimeError("SetInformationJobObject failed")
            error.unclosed_job_handle = 0x4321
            error.cleanup_kernel32 = kernel
            raise error

    backend._job_factory = BrokenJobFactory
    with pytest.raises(RuntimeError, match="SetInformationJobObject failed"):
        _execute_backend(runner, backend, test_id, tmp_path, "run-job-cleanup")
    assert backend.cleanup_pending_count == 1
    assert filesystem.workspace._closed is False
    assert backend.retry_pending_cleanup() == 0
    assert filesystem.workspace._closed is True
    assert kernel.calls == 2



def test_backend_terminates_remaining_job_descendants_before_workspace_cleanup(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path, scenario="descendant")
    result, _ = _execute_backend(runner, backend, test_id, tmp_path, "run-backend-descendant")
    job = launcher.calls[0]["job"]
    assert result.returncode == 0
    assert job.terminate_calls
    assert job.active_processes == 0
    assert filesystem.workspace._closed is True


def test_backend_requires_child_result_manifest_before_attestation(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path, scenario="no_manifest")
    with pytest.raises(Exception, match="runtime source is missing or inaccessible"):
        _execute_backend(runner, backend, test_id, tmp_path, "run-backend-no-manifest")
    assert backend.cleanup_pending_count == 0
    assert filesystem.workspace._closed is True



def test_backend_can_run_sequentially_with_unique_appcontainer_profiles(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path)
    first, _ = _execute_backend(runner, backend, test_id, tmp_path, "run-sequential-1")
    second, _ = _execute_backend(runner, backend, test_id, tmp_path, "run-sequential-2")
    names = backend._profile_factory.names
    assert first.returncode == second.returncode == 0
    assert len(names) == 2 and names[0] != names[1]
    assert backend.cleanup_pending_count == 0
    assert all(profile._closed for profile in backend._profile_factory.profiles)



def test_backend_retains_profile_and_workspace_until_job_tree_exit_is_confirmed(tmp_path):
    class StuckJob(FakeJob):
        def terminate(self, exit_code):
            self.terminate_calls.append(exit_code)
            # Simulate a process that remains in the Job after termination.

    runner, backend, test_id, signer, launcher, filesystem = _make_runner(
        tmp_path, scenario="stuck", job_factory=StuckJob
    )
    with pytest.raises(Exception, match="Job Object termination did not empty"):
        _execute_backend(runner, backend, test_id, tmp_path, "run-stuck-job")
    job = launcher.calls[0]["job"]
    profile = backend._profile_factory.profiles[0]
    assert backend.cleanup_pending_count == 1
    assert job._closed is False
    assert profile._closed is False
    assert filesystem.workspace._closed is False

    job._active = 0
    assert backend.retry_pending_cleanup() == 0
    assert job._closed is True
    assert profile._closed is True
    assert filesystem.workspace._closed is True


def test_backend_rejects_workspace_parent_overlapping_trusted_source_tree(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path)
    nested_workspace = runner.trusted_root / "workspace"
    nested_workspace.mkdir()
    with pytest.raises(ValueError, match="must be separate from trusted_root"):
        WindowsTestExecutionBackend(
            runtime_bundle=backend.runtime_bundle,
            trusted_root=runner.trusted_root,
            workspace_parent_directory=nested_workspace,
            job_limits=backend.job_limits,
            project_root_relative="project",
            allow_non_windows_for_testing=True,
            profile_factory=FakeProfileFactory(),
            token_factory=FakeTokenFactory(),
            filesystem_sandbox=FakeFilesystemSandbox(),
            job_factory=FakeJob,
            launcher=FakeLauncher(),
            network_policy=FakeNetworkPolicy(),
        )



def test_runner_normalizes_native_windows_os_name_to_policy_platform():
    from trusted_test_runner.runner import _normalize_platform_name
    assert _normalize_platform_name(None, "nt") == "win32"
    assert _normalize_platform_name(None, "posix") == "posix"
    assert _normalize_platform_name("win32", "posix") == "win32"


def test_runner_rejects_test_mode_backend_before_execution_or_attestation(tmp_path):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path)
    with pytest.raises(RuntimeError, match="Required Windows isolation controls are missing"):
        runner.run(
            test_id=test_id,
            evidence_reference="evidence-test-mode-denied",
            evidence_payload={"test_mode": True},
            run_id="run-test-mode-denied",
        )
    assert launcher.calls == []
    assert backend.cleanup_pending_count == 0



def test_create_process_as_user_privilege_failure_has_actionable_diagnostic(monkeypatch):
    import ctypes
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher

    monkeypatch.setattr(ctypes, "get_last_error", lambda: 1314, raising=False)
    error = WindowsSuspendedProcessLauncher._last_error("CreateProcessAsUserW(combined)")
    assert "ERROR_PRIVILEGE_NOT_HELD (1314)" in str(error)
    assert "SeIncreaseQuotaPrivilege" in str(error)
    assert "SeAssignPrimaryTokenPrivilege is not required" in str(error)


@pytest.mark.parametrize("scenario", ["preflight_root_write_allowed", "preflight_work_write_denied"])
def test_backend_fails_closed_when_child_filesystem_preflight_fails(tmp_path, scenario):
    runner, backend, test_id, signer, launcher, filesystem = _make_runner(tmp_path, scenario=scenario)
    with pytest.raises(WindowsTestExecutionBackendError, match="filesystem effective-access preflight failed"):
        _execute_backend(runner, backend, test_id, tmp_path, f"run-{scenario}")
    assert len(launcher.calls) == 1
    assert backend.cleanup_pending_count == 0
    assert filesystem.workspace._closed is True
    assert backend._profile_factory.profiles[0]._closed is True


def test_filesystem_preflight_code_is_single_line_and_syntax_valid():
    code = WindowsTestExecutionBackend._filesystem_preflight_code()
    assert "AI_AGENT_FS_PREFLIGHT_V1" in code
    assert "\n" not in code and "\r" not in code
    compile(code, "<filesystem-preflight>", "exec")

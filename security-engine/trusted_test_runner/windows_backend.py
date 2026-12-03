"""Composite Windows execution backend for trusted security test artifacts.

This backend owns the complete per-run lifecycle: AppContainer + Restricted
Token, manifest-pinned runtime staging, Job Object limits, bounded output pipes,
timeouts, result retrieval and cleanup. Native execution is Windows-only.
Injected dependencies support deterministic tests but are not Windows
 enforcement evidence.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import os
import re
import stat
from pathlib import Path, PurePosixPath
import subprocess
import threading
import time
import uuid
from typing import Any, Mapping, Sequence

from .isolation_policy import IsolationCapabilities, IsolationControl, REQUIRED_WINDOWS_CONTROLS
from .runner import BackendExecutionResult
from .runtime_staging import TrustedRuntimeBundle, WindowsRuntimeStager, _validate_relative_path
from .windows_appcontainer import WindowsAppContainerProfileFactory
from .windows_filesystem import WindowsFilesystemSandbox
from .windows_job import WindowsJobLimits, WindowsJobObject
from .windows_launcher import WindowsSuspendedProcessLauncher, WindowsProcessLaunchError
from .windows_network import WindowsNetworkIsolationPolicy
from .windows_token import WindowsRestrictedTokenFactory


class WindowsTestExecutionBackendError(RuntimeError):
    """Raised when the composite Windows execution lifecycle cannot be verified."""


@dataclass
class _OwnedResources:
    process: Any = None
    job: Any = None
    token: Any = None
    profile: Any = None
    workspace: Any = None
    process_exit_confirmed: bool = False
    job_empty_confirmed: bool = False
    unresolved_launch_handles: dict[str, Any] | None = None
    unresolved_pipe_handles: dict[str, Any] | None = None
    unresolved_output_capture: Any = None
    launcher_kernel32: Any = None
    launcher_process_exit_confirmed: bool = False
    unresolved_token_handles: dict[str, Any] | None = None
    token_kernel32: Any = None
    unresolved_job_handle: Any = None
    job_kernel32: Any = None
    unresolved_profile_sid: Any = None
    profile_advapi32: Any = None


class WindowsTestExecutionBackend:
    """Production-oriented composite backend; only native Windows is supported."""

    backend_id = "windows-native-composite-backend"
    backend_version = "1.0.0"

    def __init__(
        self,
        *,
        runtime_bundle: TrustedRuntimeBundle,
        trusted_root: str | Path,
        workspace_parent_directory: str | Path,
        job_limits: WindowsJobLimits,
        output_limit_bytes: int = 1024 * 1024,
        project_root_relative: str = "project",
        system_root: str | Path | None = None,
        cleanup_timeout_ms: int = 10_000,
        max_evidence_bytes: int = 1024 * 1024,
        max_manifest_bytes: int = 256 * 1024,
        profile_name_prefix: str = "AIAgentTest",
        profile_factory: Any | None = None,
        token_factory: Any | None = None,
        filesystem_sandbox: Any | None = None,
        job_factory: Any | None = None,
        launcher: Any | None = None,
        stager: Any | None = None,
        network_policy: Any | None = None,
        allow_non_windows_for_testing: bool = False,
    ) -> None:
        if os.name != "nt" and not allow_non_windows_for_testing:
            raise OSError("WindowsTestExecutionBackend is available only on Windows")
        self._test_mode = bool(allow_non_windows_for_testing)
        self.backend_id = "windows-native-composite-backend-test-only" if self._test_mode else type(self).backend_id
        self.backend_version = "test-only" if self._test_mode else type(self).backend_version
        if not isinstance(runtime_bundle, TrustedRuntimeBundle):
            raise TypeError("runtime_bundle must be a pinned TrustedRuntimeBundle")
        if not isinstance(job_limits, WindowsJobLimits):
            raise TypeError("job_limits must be WindowsJobLimits")
        if isinstance(output_limit_bytes, bool) or not isinstance(output_limit_bytes, int) or output_limit_bytes <= 0:
            raise ValueError("output_limit_bytes must be a positive integer")
        if (
            isinstance(cleanup_timeout_ms, bool)
            or not isinstance(cleanup_timeout_ms, int)
            or cleanup_timeout_ms <= 0
            or cleanup_timeout_ms > 0xFFFFFFFE
        ):
            raise ValueError("cleanup_timeout_ms must be a positive Windows DWORD timeout")
        if isinstance(max_evidence_bytes, bool) or not isinstance(max_evidence_bytes, int) or max_evidence_bytes <= 0:
            raise ValueError("max_evidence_bytes must be a positive integer")
        if isinstance(max_manifest_bytes, bool) or not isinstance(max_manifest_bytes, int) or max_manifest_bytes <= 0:
            raise ValueError("max_manifest_bytes must be a positive integer")
        if not isinstance(profile_name_prefix, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", profile_name_prefix):
            raise ValueError("profile_name_prefix must contain 1-40 ASCII letters, digits, '_' or '-'")

        self.runtime_bundle = runtime_bundle
        self.trusted_root = self._resolve_normal_directory(trusted_root, "trusted_root")
        # Keep the original absolute workspace path; WindowsFilesystemSandbox
        # rechecks every component for reparse points immediately before use.
        self.workspace_parent_directory = Path(workspace_parent_directory).absolute()
        if not self.workspace_parent_directory.is_dir():
            raise ValueError("workspace_parent_directory must be an existing directory")
        resolved_workspace_parent = self.workspace_parent_directory.resolve(strict=True)
        runtime_root = runtime_bundle.root.resolve(strict=True)
        def is_within(path: Path, parent: Path) -> bool:
            try:
                path.relative_to(parent)
                return True
            except ValueError:
                return False
        if (
            is_within(resolved_workspace_parent, self.trusted_root)
            or is_within(self.trusted_root, resolved_workspace_parent)
            or is_within(resolved_workspace_parent, runtime_root)
            or is_within(runtime_root, resolved_workspace_parent)
        ):
            raise ValueError("workspace_parent_directory must be separate from trusted_root and runtime_bundle trees")
        self.job_limits = job_limits
        self.output_limit_bytes = output_limit_bytes
        self.project_root_relative = _validate_relative_path(project_root_relative, field_name="project_root_relative")
        if self.project_root_relative not in runtime_bundle.manifest.python_paths:
            raise ValueError("project_root_relative must be present in runtime_bundle.manifest.python_paths")
        self.cleanup_timeout_ms = cleanup_timeout_ms
        self.max_evidence_bytes = max_evidence_bytes
        self.max_manifest_bytes = max_manifest_bytes
        self.profile_name_prefix = profile_name_prefix
        self.system_root = Path(system_root).resolve(strict=True) if system_root is not None else None

        self._profile_factory = profile_factory or WindowsAppContainerProfileFactory()
        self._token_factory = token_factory or WindowsRestrictedTokenFactory()
        self._filesystem_sandbox = filesystem_sandbox or WindowsFilesystemSandbox()
        self._job_factory = job_factory or WindowsJobObject
        self._launcher = launcher or WindowsSuspendedProcessLauncher()
        self._stager = stager or WindowsRuntimeStager()
        self._network_policy = network_policy or WindowsNetworkIsolationPolicy()
        self._capabilities = IsolationCapabilities(
            backend_id=self.backend_id,
            backend_version=self.backend_version,
            controls=frozenset() if self._test_mode else REQUIRED_WINDOWS_CONTROLS,
        )
        self._lock = threading.Lock()
        self._cleanup_pending: list[_OwnedResources] = []

    @staticmethod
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

    @property
    def isolation_capabilities(self) -> IsolationCapabilities:
        """Preflight declaration only; each execution returns separate evidence."""
        return self._capabilities

    @property
    def cleanup_pending_count(self) -> int:
        return len(self._cleanup_pending)

    def execute(
        self,
        *,
        command: Sequence[str],
        cwd: str,
        env: Mapping[str, str],
        timeout_seconds: float,
    ) -> BackendExecutionResult:
        if not self._lock.acquire(blocking=False):
            raise WindowsTestExecutionBackendError("backend already has an active execution")
        try:
            if self._cleanup_pending:
                raise WindowsTestExecutionBackendError(
                    "previous execution has unverified cleanup; retry_pending_cleanup before another run"
                )
            return self._execute_locked(command=command, cwd=cwd, env=env, timeout_seconds=timeout_seconds)
        finally:
            self._lock.release()

    def _execute_locked(
        self, *, command: Sequence[str], cwd: str, env: Mapping[str, str], timeout_seconds: float,
    ) -> BackendExecutionResult:
        test_id, test_relative_path, test_node = self._validate_invocation(command, cwd, env, timeout_seconds)
        evidence_source = Path(env["SECURITY_TEST_EVIDENCE_FILE"]).absolute()
        host_manifest_path = Path(env["SECURITY_TEST_RESULT_MANIFEST"]).absolute()
        self._validate_host_control_paths(evidence_source, host_manifest_path)
        if evidence_source.stat().st_size > self.max_evidence_bytes:
            raise WindowsTestExecutionBackendError("evidence input exceeds the configured staging limit")
        expected_test_digest = env["SECURITY_TEST_ARTIFACT_SHA256"]

        resources = _OwnedResources()
        primary_error: BaseException | None = None
        exit_code = -1
        timed_out = False
        output_limit_exceeded = False
        output_errors: tuple[str, ...] = ()
        stdout = ""
        stderr = ""
        verified_controls: set[IsolationControl] = set()
        control_evidence: dict[IsolationControl, str] = {}
        cleanup_errors: list[str] = []

        try:
            # A unique Package SID prevents cross-run AppContainer processes
            # from sharing workspace ACL access. The profile is deleted during
            # verified cleanup, so normal runs do not accumulate profiles.
            profile_name = f"{self.profile_name_prefix}-{uuid.uuid4().hex[:12]}"
            try:
                resources.profile = self._profile_factory.create(profile_name)
            except BaseException as profile_error:
                resources.unresolved_profile_sid = getattr(profile_error, "unclosed_appcontainer_sid", None)
                resources.profile_advapi32 = getattr(profile_error, "cleanup_advapi32", getattr(self._profile_factory, "_advapi32", None))
                raise
            self._network_policy.validate_profile(resources.profile)
            try:
                resources.token = self._token_factory.create()
            except BaseException as token_error:
                resources.unresolved_token_handles = getattr(token_error, "unclosed_token_handles", None) or None
                resources.token_kernel32 = getattr(token_error, "cleanup_kernel32", getattr(self._token_factory, "_kernel32", None))
                raise
            try:
                resources.workspace = self._filesystem_sandbox.create_workspace(
                    str(self.workspace_parent_directory), resources.profile.sid
                )
            except BaseException as workspace_error:
                workspace_path = getattr(workspace_error, "workspace_path", None)
                if workspace_path and Path(workspace_path).exists():
                    try:
                        from .windows_filesystem import WindowsFilesystemWorkspace
                        resources.workspace = WindowsFilesystemWorkspace(
                            str(workspace_path), resources.profile.sid,
                            self._filesystem_sandbox._advapi32,
                            self._filesystem_sandbox._kernel32,
                            str(Path(workspace_path) / "work"),
                        )
                    except BaseException as wrap_error:
                        if hasattr(workspace_error, "add_note"):
                            workspace_error.add_note(f"Could not wrap partially-created workspace for retry: {wrap_error!r}")
                raise
            if len(getattr(resources.workspace, "verification_evidence", ())) != 3:
                raise WindowsTestExecutionBackendError(
                    "filesystem workspace did not return all DACL/Low-IL read-back evidence"
                )

            staged_runtime = self._stager.stage(self.runtime_bundle, resources.workspace)
            staged_project_root = staged_runtime.root.joinpath(*PurePosixPath(self.project_root_relative).parts)
            staged_test = staged_project_root.joinpath(*PurePosixPath(test_relative_path).parts)
            if not staged_test.is_file():
                raise WindowsTestExecutionBackendError("registered test artifact is absent from the pinned runtime bundle")
            staged_digest = self._sha256_file(staged_test)
            if staged_digest != expected_test_digest:
                raise WindowsTestExecutionBackendError(
                    "staged test artifact digest does not match the TrustedTestRegistry digest"
                )

            evidence_digest = self._sha256_file(evidence_source)
            staged_evidence = self._stager.stage_external_file(
                evidence_source,
                resources.workspace,
                "control/evidence-input.json",
                max_bytes=self.max_evidence_bytes,
                expected_sha256=evidence_digest,
            )

            work_root = Path(resources.workspace.execution_path)
            temp_path = work_root / "tmp"
            home_path = work_root / "home"
            appdata_path = home_path / "AppData" / "Roaming"
            localappdata_path = home_path / "AppData" / "Local"
            for directory in (temp_path, appdata_path, localappdata_path):
                directory.mkdir(parents=True, exist_ok=True)

            system_root = self.system_root or self._discover_system_root()
            system32 = system_root / "System32"
            if not system32.is_dir():
                raise WindowsTestExecutionBackendError("Windows System32 directory is unavailable")
            runtime_root = staged_runtime.entrypoint.parent
            path_entries = [str(runtime_root)]
            runtime_dlls = runtime_root / "DLLs"
            if runtime_dlls.is_dir():
                path_entries.append(str(runtime_dlls))
            path_entries.append(str(system32))

            manifest_relative_path = "work/result-manifest.json"
            staged_manifest_path = work_root / "result-manifest.json"
            python_paths = [str(path) for path in staged_runtime.python_paths]
            if not python_paths:
                raise WindowsTestExecutionBackendError("runtime bundle has no declared Python import paths")
            bootstrap = (
                "import sys; sys.path[:0] = " + repr(python_paths)
                + "; import pytest; raise SystemExit(pytest.main(sys.argv[1:]))"
            )
            test_target = str(staged_test) + (f"::{test_node}" if test_node else "")
            arguments = subprocess.list2cmdline([
                "-I", "-B", "-c", bootstrap, "-q", "-s", "-p", "no:cacheprovider", test_target,
            ])
            run_environment = {
                "SystemRoot": str(system_root),
                "WINDIR": str(system_root),
                "PATH": os.pathsep.join(path_entries),
                "TEMP": str(temp_path),
                "TMP": str(temp_path),
                "USERPROFILE": str(home_path),
                "HOME": str(home_path),
                "APPDATA": str(appdata_path),
                "LOCALAPPDATA": str(localappdata_path),
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                "SECURITY_TEST_ID": test_id,
                "SECURITY_TEST_ARTIFACT_SHA256": expected_test_digest,
                "SECURITY_TEST_RUNTIME_BUNDLE_SHA256": self.runtime_bundle.manifest.sha256,
                "SECURITY_TEST_EVIDENCE_FILE": str(staged_evidence.path),
                "SECURITY_TEST_RESULT_MANIFEST": str(staged_manifest_path),
                "SECURITY_TEST_WORKSPACE_ROOT": str(resources.workspace.path),
                "SECURITY_TEST_WORKSPACE_WORK": str(resources.workspace.execution_path),
            }

            try:
                resources.job = self._job_factory(self.job_limits)
            except BaseException as job_error:
                resources.unresolved_job_handle = getattr(job_error, "unclosed_job_handle", None)
                resources.job_kernel32 = getattr(job_error, "cleanup_kernel32", None)
                raise
            if getattr(resources.job, "effective_limits", None) != self.job_limits:
                raise WindowsTestExecutionBackendError("Job Object effective limits differ from the requested policy")
            if len(getattr(resources.job, "verification_evidence", ())) < 2:
                raise WindowsTestExecutionBackendError("Job Object did not provide complete native limit read-back evidence")

            # ACL read-back alone is not proof of effective AppContainer access.
            # Run a trusted probe under the exact child token before the test.
            execution_deadline = time.monotonic() + timeout_seconds
            preflight_code = self._filesystem_preflight_code()
            preflight_arguments = subprocess.list2cmdline(["-I", "-B", "-c", preflight_code])
            resources.process = self._launcher.launch(
                application=str(staged_runtime.entrypoint),
                arguments=preflight_arguments,
                cwd=str(resources.workspace.execution_path),
                job=resources.job,
                restricted_token=resources.token,
                appcontainer_profile=resources.profile,
                filesystem_workspace=resources.workspace,
                environment=run_environment,
                capture_output=True,
                output_limit_bytes=4096,
            )
            resources.process_exit_confirmed = False
            resources.job_empty_confirmed = False
            preflight_remaining = execution_deadline - time.monotonic()
            if preflight_remaining <= 0:
                raise WindowsTestExecutionBackendError(
                    "overall execution timeout budget was exhausted before filesystem preflight"
                )
            preflight_exit, preflight_timeout = self._wait_for_process(
                resources.process, resources.job, min(15.0, preflight_remaining)
            )
            resources.process_exit_confirmed = True
            resources.job_empty_confirmed = True
            preflight_stdout = resources.process.stdout
            preflight_stderr = resources.process.stderr
            preflight_overflow = resources.process.output_limit_exceeded
            preflight_errors = resources.process.output_errors
            resources.process.close()
            resources.process = None
            if preflight_timeout or preflight_exit != 0 or preflight_overflow or preflight_errors or preflight_stderr:
                raise WindowsTestExecutionBackendError(
                    "AppContainer filesystem preflight did not complete cleanly "
                    f"(exit={preflight_exit}, timeout={preflight_timeout}, overflow={preflight_overflow}, "
                    f"stderr_bytes={len(preflight_stderr)}, errors={preflight_errors!r})"
                )
            try:
                preflight_line = preflight_stdout.decode("utf-8", errors="strict").strip()
                prefix = "AI_AGENT_FS_PREFLIGHT_V1:"
                if not preflight_line.startswith(prefix):
                    raise ValueError("preflight marker missing")
                preflight_result = json.loads(preflight_line[len(prefix):])
            except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as error:
                raise WindowsTestExecutionBackendError(
                    f"AppContainer filesystem preflight output is invalid: {error!r}"
                ) from error
            if preflight_result != {"root_write_denied": True, "work_write_allowed": True}:
                raise WindowsTestExecutionBackendError(
                    f"AppContainer filesystem effective-access preflight failed: {preflight_result!r}"
                )
            resources.filesystem_probe_evidence = (
                "child-token effective access verified: work write allowed; workspace-root write denied"
            )
            if execution_deadline - time.monotonic() <= 0:
                raise WindowsTestExecutionBackendError(
                    "overall execution timeout budget was exhausted during filesystem preflight"
                )

            # The preflight process exited and the Job Object is empty. Reuse
            # the same Job Object and token/profile for the registered test.
            resources.process_exit_confirmed = False
            resources.job_empty_confirmed = False
            try:
                resources.process = self._launcher.launch(
                    application=str(staged_runtime.entrypoint),
                    arguments=arguments,
                    cwd=str(resources.workspace.execution_path),
                    job=resources.job,
                    restricted_token=resources.token,
                    appcontainer_profile=resources.profile,
                    filesystem_workspace=resources.workspace,
                    environment=run_environment,
                    capture_output=True,
                    output_limit_bytes=self.output_limit_bytes,
                )
            except BaseException as launch_error:
                resources.unresolved_launch_handles = getattr(launch_error, "unresolved_process_handles", None) or None
                resources.unresolved_pipe_handles = getattr(launch_error, "unresolved_pipe_handles", None) or None
                resources.unresolved_output_capture = getattr(launch_error, "unresolved_output_capture", None)
                resources.launcher_process_exit_confirmed = bool(getattr(launch_error, "process_exit_confirmed", False))
                resources.launcher_kernel32 = getattr(self._launcher, "_kernel32", None)
                raise

            remaining_execution_time = execution_deadline - time.monotonic()
            exit_code, timed_out = self._wait_for_process(
                resources.process, resources.job, max(0.001, remaining_execution_time)
            )
            if remaining_execution_time <= 0:
                timed_out = True
            resources.process_exit_confirmed = True
            resources.job_empty_confirmed = True

            stdout = resources.process.stdout.decode("utf-8", errors="replace")
            stderr = resources.process.stderr.decode("utf-8", errors="replace")
            output_limit_exceeded = resources.process.output_limit_exceeded
            output_errors = resources.process.output_errors

            self._collect_control_evidence(resources, verified_controls, control_evidence, output_errors)

            if exit_code == 0 and not timed_out and not output_limit_exceeded and not output_errors:
                self._stager.retrieve_output_file(
                    resources.workspace,
                    manifest_relative_path,
                    host_manifest_path,
                    max_bytes=self.max_manifest_bytes,
                )
        except BaseException as error:
            primary_error = error

        cleanup_errors, resources = self._cleanup_resources(resources)
        if primary_error is not None:
            if cleanup_errors:
                if hasattr(primary_error, "add_note"):
                    primary_error.add_note("Backend cleanup also failed: " + "; ".join(cleanup_errors))
                self._retain_pending(resources)
            raise primary_error

        cleanup_verified = not cleanup_errors and self._resources_closed(resources)
        if not cleanup_verified and not cleanup_errors:
            cleanup_errors.append("one or more native resources remain open")
        if cleanup_errors:
            self._retain_pending(resources)

        # Injected/non-Windows test mode deliberately cannot report controls
        # as verified or be accepted by TrustedTestRunner for attestation.
        reported_controls = frozenset() if self._test_mode else frozenset(verified_controls)
        reported_evidence = () if self._test_mode else tuple(
            (control, control_evidence[control])
            for control in sorted(control_evidence, key=lambda item: item.value)
        )
        return BackendExecutionResult(
            returncode=exit_code,
            stdout=stdout,
            stderr=stderr,
            isolation_verified=(not self._test_mode and REQUIRED_WINDOWS_CONTROLS.issubset(verified_controls)),
            cleanup_verified=cleanup_verified,
            cleanup_errors=tuple(cleanup_errors),
            output_limit_exceeded=output_limit_exceeded,
            output_errors=output_errors,
            execution_timed_out=timed_out,
            verified_controls=reported_controls,
            control_evidence=reported_evidence,
            backend_id=self.backend_id,
            backend_version=self.backend_version,
        )

    @staticmethod
    def _filesystem_preflight_code() -> str:
        source = "\n".join((
            "import json, os, pathlib, secrets",
            "root = pathlib.Path(os.environ['SECURITY_TEST_WORKSPACE_ROOT']).resolve(strict=True)",
            "work = pathlib.Path(os.environ['SECURITY_TEST_WORKSPACE_WORK']).resolve(strict=True)",
            "if os.path.normcase(str(work.parent)) != os.path.normcase(str(root)):",
            "    raise SystemExit(51)",
            "work_probe = work / ('.fs-probe-' + secrets.token_hex(8))",
            "fd = os.open(str(work_probe), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)",
            "try:",
            "    os.write(fd, b'probe')",
            "finally:",
            "    os.close(fd)",
            "os.unlink(work_probe)",
            "root_probe = root / ('.fs-probe-' + secrets.token_hex(8))",
            "try:",
            "    fd = os.open(str(root_probe), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)",
            "except PermissionError:",
            "    root_write_denied = True",
            "else:",
            "    os.close(fd)",
            "    os.unlink(root_probe)",
            "    root_write_denied = False",
            "if not root_write_denied:",
            "    raise SystemExit(52)",
            "print('AI_AGENT_FS_PREFLIGHT_V1:' + json.dumps({'root_write_denied': True, 'work_write_allowed': True}, sort_keys=True))",
        ))
        # Keep the command-line argument single-line; embedded newlines are
        # escaped by repr and survive Windows command-line quoting predictably.
        return "exec(" + repr(source) + ")"

    def _validate_invocation(
        self, command: Sequence[str], cwd: str, env: Mapping[str, str], timeout_seconds: float,
    ) -> tuple[str, str, str]:
        if not isinstance(command, (list, tuple)) or len(command) != 5 or any(not isinstance(item, str) for item in command):
            raise WindowsTestExecutionBackendError("runner command must be [python, -m, pytest, -q, test_id]")
        if tuple(command[1:4]) != ("-m", "pytest", "-q"):
            raise WindowsTestExecutionBackendError("runner command does not match the trusted pytest invocation")
        if not isinstance(env, Mapping) or any(not isinstance(key, str) or not isinstance(value, str) for key, value in env.items()):
            raise TypeError("env must be a string-to-string mapping")
        test_id = env.get("SECURITY_TEST_ID")
        if not isinstance(test_id, str) or not test_id or command[4] != test_id:
            raise WindowsTestExecutionBackendError("SECURITY_TEST_ID does not match the requested test target")
        expected_digest = env.get("SECURITY_TEST_ARTIFACT_SHA256")
        if not isinstance(expected_digest, str) or len(expected_digest) != 64 or any(
            char not in "0123456789abcdef" for char in expected_digest
        ):
            raise WindowsTestExecutionBackendError("SECURITY_TEST_ARTIFACT_SHA256 is missing or invalid")
        if not isinstance(cwd, (str, Path)) or Path(cwd).resolve(strict=True) != self.trusted_root:
            raise WindowsTestExecutionBackendError("runner cwd does not match the configured trusted project root")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
            or timeout_seconds * 1000 > 0xFFFFFFFE
        ):
            raise ValueError("timeout_seconds must be a finite positive number within the Windows DWORD wait range")

        test_path, separator, node = test_id.partition("::")
        test_path = _validate_relative_path(test_path, field_name="test_id path")
        if not separator or not node or "\x00" in node or "\n" in node or "\r" in node:
            raise WindowsTestExecutionBackendError("test_id must include a safe pytest node id")
        expected_bundle_path = f"{self.project_root_relative}/{test_path}"
        manifest_paths = {entry.path for entry in self.runtime_bundle.manifest.files}
        if expected_bundle_path not in manifest_paths:
            raise WindowsTestExecutionBackendError("registered test file is not included in the pinned runtime manifest")
        for required in ("SECURITY_TEST_EVIDENCE_FILE", "SECURITY_TEST_RESULT_MANIFEST"):
            if required not in env:
                raise WindowsTestExecutionBackendError(f"missing required runner environment value: {required}")
        return test_id, test_path, node

    @staticmethod
    def _validate_host_control_paths(evidence_path: Path, manifest_path: Path) -> None:
        try:
            evidence_info = evidence_path.lstat()
        except OSError as error:
            raise WindowsTestExecutionBackendError(f"evidence input is unavailable: {error}") from error
        if not evidence_path.is_file() or evidence_path.is_symlink() or getattr(evidence_info, "st_file_attributes", 0) & 0x400:
            raise WindowsTestExecutionBackendError("evidence input must be a normal host-side file")
        if evidence_path.parent != manifest_path.parent or not evidence_path.parent.is_dir():
            raise WindowsTestExecutionBackendError("evidence and result manifest must share the runner's temporary directory")
        if manifest_path.exists() or manifest_path.is_symlink():
            raise WindowsTestExecutionBackendError("host result-manifest destination must not already exist")

    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()

    def _discover_system_root(self) -> Path:
        value = os.environ.get("SystemRoot") or os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR")
        if not value:
            raise WindowsTestExecutionBackendError("SystemRoot is not present in the host process environment")
        return Path(value).resolve(strict=True)

    def _wait_for_process(self, process: Any, job: Any, timeout_seconds: float) -> tuple[int, bool]:
        timeout_ms = max(1, int(math.ceil(timeout_seconds * 1000)))
        timed_out = False
        first_wait_error: BaseException | None = None
        try:
            exit_code = process.wait(timeout_ms)
        except WindowsProcessLaunchError as error:
            first_wait_error = error
            exit_code = None

        if exit_code is None:
            timed_out = first_wait_error is None
            self._terminate_job_and_wait(job, 0xE101 if timed_out else 0xE102)
            exit_code = process.wait(self.cleanup_timeout_ms)
            if exit_code is None:
                raise WindowsTestExecutionBackendError("process did not signal exit after Job Object termination")
        else:
            active = job.active_processes
            if active > 0:
                self._terminate_job_and_wait(job, 0xE103)
                exit_code = process.wait(self.cleanup_timeout_ms)
                if exit_code is None:
                    raise WindowsTestExecutionBackendError("process did not signal exit after descendant cleanup")

        if not job.wait_until_empty(self.cleanup_timeout_ms):
            raise WindowsTestExecutionBackendError("Job Object still contains active processes after cleanup")
        # Re-check process and pipe completion after the Job is empty.
        final_exit_code = process.wait(self.cleanup_timeout_ms)
        if final_exit_code is None:
            raise WindowsTestExecutionBackendError("process exit was not confirmed after Job Object became empty")
        return final_exit_code, timed_out

    def _terminate_job_and_wait(self, job: Any, exit_code: int) -> None:
        try:
            job.terminate(exit_code)
        except BaseException:
            # If the job is already empty, a racing termination failure is not
            # a cleanup failure; otherwise the subsequent query will fail.
            if job.active_processes != 0:
                raise
        if not job.wait_until_empty(self.cleanup_timeout_ms):
            raise WindowsTestExecutionBackendError("Job Object termination did not empty the process tree")

    def _collect_control_evidence(
        self,
        resources: _OwnedResources,
        verified_controls: set[IsolationControl],
        evidence: dict[IsolationControl, str],
        output_errors: tuple[str, ...],
    ) -> None:
        job = resources.job
        profile = resources.profile
        token = resources.token
        workspace = resources.workspace
        process = resources.process

        if job is not None and job.verification_evidence:
            job_text = "; ".join(job.verification_evidence)
            effective_limits = job.effective_limits
            self._add_evidence(
                verified_controls, evidence, IsolationControl.JOB_OBJECT,
                "Job Object created and native limit read-back verified: " + job_text,
            )
            self._add_evidence(
                verified_controls, evidence, IsolationControl.CPU_LIMIT,
                f"QueryInformationJobObject verified CpuRate={effective_limits.cpu_rate_percent}%",
            )
            self._add_evidence(
                verified_controls, evidence, IsolationControl.MEMORY_LIMIT,
                f"QueryInformationJobObject verified JobMemoryLimit={effective_limits.memory_limit_bytes} bytes",
            )
            self._add_evidence(
                verified_controls, evidence, IsolationControl.PROCESS_COUNT_LIMIT,
                f"QueryInformationJobObject verified ActiveProcessLimit={effective_limits.max_processes}",
            )
            if resources.job_empty_confirmed:
                self._add_evidence(
                    verified_controls, evidence, IsolationControl.PROCESS_TREE_CLEANUP,
                    f"QueryInformationJobObject(BasicAccountingInformation): ActiveProcesses={job.active_processes}",
                )
        if token is not None and token.last_process_verification:
            self._add_evidence(verified_controls, evidence, IsolationControl.RESTRICTED_TOKEN, token.last_process_verification)
        if profile is not None and profile.last_process_verification:
            self._add_evidence(verified_controls, evidence, IsolationControl.APPCONTAINER, profile.last_process_verification)
            self._add_evidence(
                verified_controls, evidence, IsolationControl.NETWORK_RESTRICTION,
                profile.last_process_verification
                + "; optional_capabilities=0; AppContainer capability-based policy only; no Firewall/WFP rules installed",
            )
        if (
            workspace is not None
            and len(workspace.verification_evidence) >= 3
            and resources.filesystem_probe_evidence
        ):
            self._add_evidence(
                verified_controls, evidence, IsolationControl.FILESYSTEM_RESTRICTION,
                "; ".join(workspace.verification_evidence) + "; " + resources.filesystem_probe_evidence,
            )
        if process is not None and not output_errors:
            captured = len(process.stdout) + len(process.stderr)
            self._add_evidence(
                verified_controls, evidence, IsolationControl.OUTPUT_LIMIT,
                f"stdout/stderr pipe readers completed; captured_bytes={captured}; "
                f"limit_bytes={self.output_limit_bytes}; overflow={process.output_limit_exceeded}",
            )

    @staticmethod
    def _add_evidence(
        controls: set[IsolationControl], evidence: dict[IsolationControl, str], control: IsolationControl, text: str,
    ) -> None:
        if text and text.strip():
            controls.add(control)
            evidence[control] = text

    def _cleanup_resources(self, resources: _OwnedResources) -> tuple[list[str], _OwnedResources]:
        errors: list[str] = []
        if resources.process is None:
            if not resources.unresolved_launch_handles and not resources.unresolved_pipe_handles and resources.unresolved_output_capture is None:
                resources.process_exit_confirmed = True
            elif resources.launcher_process_exit_confirmed:
                resources.process_exit_confirmed = True
        if resources.job is None and resources.unresolved_job_handle is None:
            resources.job_empty_confirmed = True

        if resources.unresolved_launch_handles or resources.unresolved_pipe_handles or resources.unresolved_output_capture is not None:
            errors.extend(self._cleanup_unresolved_launch(resources))
        errors.extend(self._cleanup_unresolved_factory_handles(resources))
        if resources.job is None and resources.unresolved_job_handle is None:
            resources.job_empty_confirmed = True

        if resources.job is not None and not getattr(resources.job, "_closed", False) and not resources.job_empty_confirmed:
            try:
                if resources.job.active_processes == 0:
                    resources.job_empty_confirmed = True
                else:
                    self._terminate_job_and_wait(resources.job, 0xE1FF)
                    resources.job_empty_confirmed = True
            except BaseException as error:
                errors.append(f"Job Object process-tree cleanup: {error!r}")

        if resources.process is not None and not getattr(resources.process, "_closed", False) and not resources.process_exit_confirmed:
            if resources.job_empty_confirmed:
                try:
                    exit_code = resources.process.wait(self.cleanup_timeout_ms)
                    resources.process_exit_confirmed = exit_code is not None
                    if not resources.process_exit_confirmed:
                        errors.append("process exit could not be confirmed during cleanup")
                except BaseException as error:
                    errors.append(f"process wait during cleanup: {error!r}")
            else:
                errors.append("process handle retained because Job Object emptiness is unverified")

        if resources.process is not None and not getattr(resources.process, "_closed", False) and resources.process_exit_confirmed:
            try:
                resources.process.close()
            except BaseException as error:
                errors.append(f"process/pipe handle cleanup: {error!r}")

        if resources.job is not None and not getattr(resources.job, "_closed", False) and resources.job_empty_confirmed:
            try:
                resources.job.close()
            except BaseException as error:
                errors.append(f"Job Object handle cleanup: {error!r}")

        if resources.token is not None and not getattr(resources.token, "_closed", False):
            try:
                resources.token.close()
            except BaseException as error:
                errors.append(f"Restricted Token handle cleanup: {error!r}")

        if resources.profile is not None and not getattr(resources.profile, "_closed", False):
            if resources.job_empty_confirmed and (resources.process is None or resources.process_exit_confirmed):
                try:
                    resources.profile.close()
                except BaseException as error:
                    errors.append(f"AppContainer profile/SID cleanup: {error!r}")
            else:
                errors.append("AppContainer profile retained because process-tree exit is unverified")

        if resources.workspace is not None and not getattr(resources.workspace, "_closed", False):
            if (
                resources.job_empty_confirmed
                and (resources.process is None or resources.process_exit_confirmed)
                and not resources.unresolved_launch_handles
                and not resources.unresolved_pipe_handles
                and resources.unresolved_output_capture is None
            ):
                try:
                    resources.workspace.cleanup_tree()
                except BaseException as error:
                    errors.append(f"workspace recursive cleanup: {error!r}")
            else:
                errors.append("workspace retained because process-tree exit is unverified")

        return errors, resources

    @staticmethod
    def _cleanup_unresolved_factory_handles(resources: _OwnedResources) -> list[str]:
        errors: list[str] = []
        if resources.unresolved_token_handles:
            if resources.token_kernel32 is None:
                errors.append("Restricted Token factory retained handles but Kernel32 is unavailable")
            else:
                for name, handle in tuple(resources.unresolved_token_handles.items()):
                    try:
                        if resources.token_kernel32.CloseHandle(handle):
                            resources.unresolved_token_handles.pop(name, None)
                        else:
                            errors.append(f"CloseHandle(unresolved token {name}) failed")
                    except BaseException as error:
                        errors.append(f"CloseHandle(unresolved token {name}): {error!r}")
                if not resources.unresolved_token_handles:
                    resources.unresolved_token_handles = None
        if resources.unresolved_profile_sid is not None:
            if resources.profile_advapi32 is None:
                errors.append("AppContainer factory retained a SID but Advapi32 is unavailable")
            else:
                try:
                    if resources.profile_advapi32.FreeSid(resources.unresolved_profile_sid) is None:
                        resources.unresolved_profile_sid = None
                    else:
                        errors.append("FreeSid(unresolved AppContainer SID) failed")
                except BaseException as error:
                    errors.append(f"FreeSid(unresolved AppContainer SID): {error!r}")
        if resources.unresolved_job_handle is not None:
            if resources.job_kernel32 is None:
                errors.append("Job Object factory retained a handle but Kernel32 is unavailable")
            else:
                try:
                    if resources.job_kernel32.CloseHandle(resources.unresolved_job_handle):
                        resources.unresolved_job_handle = None
                    else:
                        errors.append("CloseHandle(unresolved Job Object) failed")
                except BaseException as error:
                    errors.append(f"CloseHandle(unresolved Job Object): {error!r}")
        return errors

    def _cleanup_unresolved_launch(self, resources: _OwnedResources) -> list[str]:
        errors: list[str] = []
        kernel32 = resources.launcher_kernel32
        handles = resources.unresolved_launch_handles or {}
        process_handle = handles.get("process")
        thread_handle = handles.get("thread")
        if (handles or resources.unresolved_pipe_handles) and kernel32 is None:
            return ["launcher retained native handles but its Kernel32 API object is unavailable"]
        if process_handle is not None and not resources.launcher_process_exit_confirmed:
            try:
                kernel32.TerminateProcess(process_handle, 0xE1FE)
                wait_result = kernel32.WaitForSingleObject(process_handle, self.cleanup_timeout_ms)
                if wait_result != 0:
                    errors.append(f"unresolved launch process did not signal exit (wait={wait_result})")
                else:
                    resources.launcher_process_exit_confirmed = True
            except BaseException as error:
                errors.append(f"unresolved launch process termination/wait: {error!r}")
        elif handles and process_handle is None and not resources.launcher_process_exit_confirmed:
            errors.append("launcher retained handles without a process handle or confirmed process exit")

        if process_handle is not None and resources.launcher_process_exit_confirmed:
            try:
                if not kernel32.CloseHandle(process_handle):
                    errors.append("CloseHandle(unresolved launch process) failed")
                else:
                    handles.pop("process", None)
            except BaseException as error:
                errors.append(f"CloseHandle(unresolved launch process): {error!r}")
        if thread_handle is not None and resources.launcher_process_exit_confirmed:
            try:
                if not kernel32.CloseHandle(thread_handle):
                    errors.append("CloseHandle(unresolved launch thread) failed")
                else:
                    handles.pop("thread", None)
            except BaseException as error:
                errors.append(f"CloseHandle(unresolved launch thread): {error!r}")
        if resources.launcher_process_exit_confirmed and not handles:
            resources.unresolved_launch_handles = None

        pipe_handles = resources.unresolved_pipe_handles or {}
        capture = resources.unresolved_output_capture
        if capture is not None and resources.launcher_process_exit_confirmed:
            try:
                if not capture.join(self.cleanup_timeout_ms / 1000.0):
                    errors.append("unresolved output pipe readers did not stop")
                else:
                    capture.close()
                    resources.unresolved_output_capture = None
                    # The capture owns and closes the stdout/stderr read ends.
                    pipe_handles.pop("stdout_read", None)
                    pipe_handles.pop("stderr_read", None)
            except BaseException as error:
                errors.append(f"unresolved output capture cleanup: {error!r}")

        if resources.launcher_process_exit_confirmed and kernel32 is not None:
            for name, handle in tuple(pipe_handles.items()):
                if handle is None:
                    pipe_handles.pop(name, None)
                    continue
                try:
                    if not kernel32.CloseHandle(handle):
                        errors.append(f"CloseHandle(unresolved {name}) failed")
                    else:
                        pipe_handles.pop(name, None)
                except BaseException as error:
                    errors.append(f"CloseHandle(unresolved {name}): {error!r}")
        if not pipe_handles:
            resources.unresolved_pipe_handles = None
        if resources.launcher_process_exit_confirmed and not resources.unresolved_launch_handles and not resources.unresolved_pipe_handles and resources.unresolved_output_capture is None:
            resources.process_exit_confirmed = True
        return errors

    @staticmethod
    def _resources_closed(resources: _OwnedResources) -> bool:
        return (
            all(
                resource is None or getattr(resource, "_closed", False)
                for resource in (resources.process, resources.job, resources.token, resources.profile, resources.workspace)
            )
            and not resources.unresolved_launch_handles
            and not resources.unresolved_pipe_handles
            and resources.unresolved_output_capture is None
            and not resources.unresolved_token_handles
            and resources.unresolved_job_handle is None
            and resources.unresolved_profile_sid is None
        )

    def _retain_pending(self, resources: _OwnedResources) -> None:
        if not self._resources_closed(resources):
            self._cleanup_pending.append(resources)

    def retry_pending_cleanup(self) -> int:
        """Retry cleanup of resources retained after a failed native close/exit."""
        if not self._lock.acquire(blocking=False):
            raise WindowsTestExecutionBackendError("cannot retry cleanup while an execution is active")
        try:
            remaining: list[_OwnedResources] = []
            for resources in self._cleanup_pending:
                errors, resources = self._cleanup_resources(resources)
                if errors or not self._resources_closed(resources):
                    remaining.append(resources)
            self._cleanup_pending = remaining
            return len(remaining)
        finally:
            self._lock.release()

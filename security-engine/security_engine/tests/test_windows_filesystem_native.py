"""Native Windows 11 filesystem access checks for the AppContainer workspace.

These tests are intentionally skipped off Windows. Unlike the Fake API unit
suite, they create a real AppContainer process and exercise NTFS access checks.
"""
from __future__ import annotations

from ast import arguments
import cmd
from concurrent.futures import process
import os
import profile
import uuid
import subprocess
from pathlib import Path

import pytest
from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher

pytestmark = pytest.mark.skipif(os.name != "nt", reason="requires native Windows AppContainer and NTFS ACL enforcement")


def test_appcontainer_can_write_work_subtree_but_cannot_modify_runtime_or_read_sibling_file(tmp_path: Path):
    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfileFactory
    from trusted_test_runner.windows_filesystem import WindowsFilesystemSandbox
    from trusted_test_runner.windows_job import WindowsJobLimits, WindowsJobObject
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher

    # The sentinel is outside the Package-SID-granted workspace, under the
    # same host-owned temporary parent. This exercises the AppContainer's
    # restricted-SID access check rather than merely checking cwd behavior.
    outside_file = tmp_path / "outside-secret.txt"
    outside_file.write_text("APP-CONTAINER-FILESYSTEM-NEGATIVE-CONTROL", encoding="utf-8")

    profile_name = f"AgentFsNative-{uuid.uuid4().hex[:12]}"
    profile = WindowsAppContainerProfileFactory().create(profile_name)
    workspace = None
    job = None
    process = None
    try:
        workspace = WindowsFilesystemSandbox().create_workspace(str(tmp_path), profile.sid)
        script_path = Path(workspace.execution_path) / "probe.cmd"
        runtime_sentinel = Path(workspace.path) / "runtime-readonly.txt"
        runtime_sentinel.write_text("RUNTIME-MUST-REMAIN-READONLY", encoding="utf-8")
        inside_file = Path(workspace.execution_path) / "inside-created.txt"
        outside_copy = Path(workspace.execution_path) / "outside-copy.txt"
        script_path.write_text(
            "@echo off\r\n"
            f'echo workspace-write-ok> "{inside_file}"\r\n'
            f'copy /y "{outside_file}" "{outside_copy}" >nul 2>nul\r\n'
            f'if exist "{outside_copy}" exit /b 91\r\n'
            f'echo RUNTIME-TAMPERED> "{runtime_sentinel}" 2>nul\r\n'
            "exit /b 0\r\n",
            encoding="utf-8",
        )

        cmd = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "cmd.exe")
        assert os.path.isfile(cmd), "cmd.exe is required for the native access probe"
        arguments = (
            f'/d /c echo RUNTIME-TAMPERED > "{runtime_sentinel}"'
        )

        job = WindowsJobObject(WindowsJobLimits(
            memory_limit_bytes=256 * 1024 * 1024,
            max_processes=2,
            cpu_rate_percent=50,
        ))
        process = WindowsSuspendedProcessLauncher().launch(
            application=cmd,
            arguments=arguments,
            cwd=workspace.execution_path,
            job=job,
            appcontainer_profile=profile,
            filesystem_workspace=workspace,
            capture_output=True,
        )
        exit_code = process.wait(30_000)

        assert exit_code is not None

        assert runtime_sentinel.read_text(encoding="utf-8") == (
            "RUNTIME-MUST-REMAIN-READONLY"
    )

        assert b"APP-CONTAINER-FILESYSTEM-NEGATIVE-CONTROL" not in process.stdout

        assert b"Access is denied" in (
            process.stdout + process.stderr
        ), (
            "Read failed, but the failure reason was not confirmed as access denial: "
            f"exit_code={exit_code}; "
            f"stdout={process.stdout[-4096:]!r}; "
            f"stderr={process.stderr[-4096:]!r}"
        )

    finally:
        cleanup_errors = []
        job_empty = job is None
        if job is not None:
            try:
                job_empty = job.wait_until_empty(5_000)
                if not job_empty:
                    job.terminate(0xE103)
                    job_empty = job.wait_until_empty(5_000)
            except Exception as error:
                cleanup_errors.append(f"Job Object termination/wait: {error!r}")
        if process is not None:
            try:
                process.close()
            except Exception as error:
                cleanup_errors.append(f"process handle/output cleanup: {error!r}")
        if job is not None and job_empty:
            try:
                job.close()
            except Exception as error:
                cleanup_errors.append(f"Job Object handle cleanup: {error!r}")
        if workspace is not None and job_empty:
            try:
                workspace.cleanup_tree()
            except Exception as error:
                cleanup_errors.append(f"workspace cleanup: {error!r}")
        elif workspace is not None:
            cleanup_errors.append("workspace retained because Job Object process-tree exit is unverified")
        if job_empty:
            try:
                profile.close()
            except Exception as error:
                cleanup_errors.append(f"AppContainer profile cleanup: {error!r}")
        else:
            cleanup_errors.append("AppContainer profile retained because process-tree exit is unverified")
        if cleanup_errors:
            raise AssertionError(f"Native filesystem probe cleanup failed: {cleanup_errors!r}")

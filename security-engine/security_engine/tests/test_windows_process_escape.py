"""Stage 21.9.6: controlled Windows Job Object escape attempts.

Linux tests validate the configured Job Object flags through an injected API.
The native Windows test attempts CREATE_BREAKAWAY_FROM_JOB, verifies ordinary
child inheritance with IsProcessInJob, and checks that Job termination ends
all contained processes. No external/network actions are performed.
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap
import time
from ctypes import wintypes

import pytest

from trusted_test_runner.windows_job import (
    WindowsJobLimits,
    WindowsJobObject,
    _CpuRateControlInformation,
    _ExtendedLimitInformation,
    _BasicAccountingInformation,
)
from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher

_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION = 15
_JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800
_JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK = 0x00001000
_CREATE_BREAKAWAY_FROM_JOB = 0x01000000
_PROCESS_TERMINATE = 0x0001
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SYNCHRONIZE = 0x00100000
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 0x102


class _CaptureKernel32:
    """Small fake used only to inspect the Job Object configuration."""

    def __init__(self):
        self.limit_information = None
        self.cpu_information = None
        self.active_processes = 0

    def CreateJobObjectW(self, security, name):
        return 101

    def SetInformationJobObject(self, handle, info_class, info_ptr, size):
        if info_class == _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION:
            raw = ctypes.string_at(info_ptr, size)
            self.limit_information = _ExtendedLimitInformation.from_buffer_copy(raw)
        elif info_class == _JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION:
            raw = ctypes.string_at(info_ptr, size)
            self.cpu_information = _CpuRateControlInformation.from_buffer_copy(raw)
        return True

    def QueryInformationJobObject(self, handle, info_class, info_ptr, size, return_length):
        if info_class == 1:
            info = _BasicAccountingInformation()
            info.ActiveProcesses = self.active_processes
            info.TotalProcesses = self.active_processes
        else:
            info = self.limit_information if info_class == _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION else self.cpu_information
        if info is None or ctypes.sizeof(info) != size:
            return False
        ctypes.memmove(info_ptr, ctypes.byref(info), size)
        return True

    def CloseHandle(self, handle):
        return True

    def AssignProcessToJobObject(self, job, process):
        self.active_processes += 1
        return True

    def TerminateJobObject(self, job, exit_code):
        self.active_processes = 0
        return True


def test_job_configuration_does_not_enable_either_breakaway_flag():
    api = _CaptureKernel32()
    job = WindowsJobObject(
        WindowsJobLimits(
            memory_limit_bytes=128 * 1024 * 1024,
            max_processes=4,
            cpu_rate_percent=50,
        ),
        kernel32=api,
    )

    flags = api.limit_information.BasicLimitInformation.LimitFlags
    assert flags & 0x2000  # KILL_ON_JOB_CLOSE
    assert flags & 0x0008  # ACTIVE_PROCESS
    assert flags & 0x0200  # JOB_MEMORY
    assert not flags & _JOB_OBJECT_LIMIT_BREAKAWAY_OK
    assert not flags & _JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK
    job.close()


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows Job Object APIs")
def test_windows_job_blocks_breakaway_and_keeps_normal_child_in_job(tmp_path):
    """Verify explicit breakaway denial and normal child membership on Windows."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    kernel32.IsProcessInJob.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    result_file = tmp_path / "escape_attempt.json"
    worker = tmp_path / "escape_worker.py"
    worker.write_text(textwrap.dedent(r'''
        import json, os, subprocess, sys, time
        result_file, mode = sys.argv[1], sys.argv[2]
        if mode == "root":
            breakaway_pid = None
            breakaway_error = None
            try:
                child = subprocess.Popen(
                    [sys.executable, __file__, result_file, "breakaway"],
                    creationflags=0x01000000,
                    close_fds=True,
                )
                breakaway_pid = child.pid
            except OSError as exc:
                breakaway_error = getattr(exc, "winerror", None)
            normal = subprocess.Popen(
                [sys.executable, __file__, result_file, "normal"],
                close_fds=True,
            )
            with open(result_file, "w", encoding="utf-8") as stream:
                json.dump({
                    "root_pid": os.getpid(),
                    "breakaway_pid": breakaway_pid,
                    "breakaway_error": breakaway_error,
                    "normal_child_pid": normal.pid,
                }, stream)
                stream.flush()
            time.sleep(60)
        else:
            time.sleep(60)
    '''), encoding="utf-8")

    limits = WindowsJobLimits(
        memory_limit_bytes=256 * 1024 * 1024,
        max_processes=4,
        cpu_rate_percent=50,
    )
    job = WindowsJobObject(limits)
    launcher = WindowsSuspendedProcessLauncher()
    root = None
    normal_child_handle = None
    breakaway_handle = None
    job_closed = False
    cleanup_errors: list[str] = []
    escaped_pid = None

    def in_job(process_handle, job_handle) -> bool:
        member = wintypes.BOOL()
        if not kernel32.IsProcessInJob(process_handle, job_handle, ctypes.byref(member)):
            raise OSError(ctypes.get_last_error(), "IsProcessInJob failed")
        return bool(member.value)

    try:
        arguments = subprocess.list2cmdline([str(worker), str(result_file), "root"])
        base_executable = Path(getattr(sys, "_base_executable", sys.executable))
        worker_executable = base_executable.with_name("pythonw.exe")

        if not worker_executable.is_file():
            worker_executable = base_executable

        root = launcher.launch(
            application=str(worker_executable),
            arguments=arguments,
            cwd=str(tmp_path),
            job=job,
    )

        deadline = time.monotonic() + 10
        result = None
        while time.monotonic() < deadline:
            if result_file.exists():
                try:
                    result = json.loads(result_file.read_text(encoding="utf-8"))
                    break
                except (OSError, json.JSONDecodeError):
                    pass
            time.sleep(0.05)
        assert result is not None, "worker did not report escape-attempt results"

        escaped_pid = result["breakaway_pid"]
        assert in_job(root.process_handle, job.handle), "root process is not in the configured Job"

        normal_child_pid = int(result["normal_child_pid"])
        normal_child_handle = kernel32.OpenProcess(
            _PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE | _PROCESS_TERMINATE,
            False,
            normal_child_pid,
        )
        assert normal_child_handle, f"OpenProcess(normal child) failed: {ctypes.get_last_error()}"
        assert in_job(normal_child_handle, job.handle), "ordinary child escaped Job membership"

        if escaped_pid is not None:
            breakaway_handle = kernel32.OpenProcess(
                _PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE | _PROCESS_TERMINATE,
                False,
                int(escaped_pid),
            )
            assert breakaway_handle, f"OpenProcess(breakaway child) failed: {ctypes.get_last_error()}"
            assert not in_job(breakaway_handle, job.handle), (
                "CREATE_BREAKAWAY_FROM_JOB unexpectedly created a process outside the Job"
            )
            # Contain the unexpected process before failing the assertion.
            if not kernel32.TerminateProcess(breakaway_handle, 125):
                cleanup_errors.append(f"could not terminate unexpected breakaway PID {escaped_pid}")
            if kernel32.WaitForSingleObject(breakaway_handle, 5000) != _WAIT_OBJECT_0:
                cleanup_errors.append(f"unexpected breakaway PID {escaped_pid} did not exit")

        assert result["breakaway_pid"] is None, (
            f"CREATE_BREAKAWAY_FROM_JOB unexpectedly succeeded (PID {escaped_pid})"
        )
        assert result["breakaway_error"] == 5, (
            "expected ERROR_ACCESS_DENIED (5) when breakaway is not enabled; "
            f"got {result['breakaway_error']!r}"
        )

        job.terminate(125)
        assert root.wait(10000) is not None, "root process did not exit after Job termination"
        assert kernel32.WaitForSingleObject(normal_child_handle, 10000) == _WAIT_OBJECT_0, (
            "ordinary child remained alive after Job termination"
        )
    finally:
        if root is not None:
            try:
                job.terminate(125)
            except Exception as exc:
                cleanup_errors.append(f"TerminateJobObject failed: {exc!r}")
        if escaped_pid is not None and breakaway_handle:
            try:
                if kernel32.WaitForSingleObject(breakaway_handle, 0) == _WAIT_TIMEOUT:
                    if not kernel32.TerminateProcess(breakaway_handle, 125):
                        cleanup_errors.append(f"fallback termination failed for PID {escaped_pid}")
                    if kernel32.WaitForSingleObject(breakaway_handle, 5000) != _WAIT_OBJECT_0:
                        cleanup_errors.append(f"PID {escaped_pid} remained alive after fallback")
            except Exception as exc:
                cleanup_errors.append(f"breakaway cleanup failed: {exc!r}")
        try:
            job.close()
            job_closed = True
        except Exception as exc:
            cleanup_errors.append(f"Job close failed: {exc!r}")
        if root is not None:
            try:
                if root.wait(5000) is None:
                    root.terminate(125)
                    if root.wait(5000) is None:
                        cleanup_errors.append("root process did not exit during fallback cleanup")
                root.close()
            except Exception as exc:
                cleanup_errors.append(f"root cleanup failed: {exc!r}")
        for handle, label in (
            (normal_child_handle, "normal child"),
            (breakaway_handle, "breakaway child"),
        ):
            if handle:
                try:
                    if kernel32.WaitForSingleObject(handle, 0) == _WAIT_TIMEOUT:
                        if not kernel32.TerminateProcess(handle, 125):
                            cleanup_errors.append(f"TerminateProcess failed for {label}")
                        if kernel32.WaitForSingleObject(handle, 5000) != _WAIT_OBJECT_0:
                            cleanup_errors.append(f"{label} did not exit")
                    if not kernel32.CloseHandle(handle):
                        cleanup_errors.append(f"CloseHandle failed for {label}")
                except Exception as exc:
                    cleanup_errors.append(f"{label} cleanup failed: {exc!r}")
        if not job_closed:
            cleanup_errors.append("Job Object handle closure was not confirmed")

    assert not cleanup_errors, "Native cleanup errors: " + "; ".join(cleanup_errors)

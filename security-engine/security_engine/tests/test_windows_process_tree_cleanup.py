"""Stage 21.9.5: process-tree termination and cleanup verification.

Mock tests exercise launcher failure paths on every platform. The native test
creates a root/child/grandchild tree inside one Job Object and verifies that
all processes have exited after terminating the Job.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import textwrap
from ctypes import wintypes

from Lib.pathlib import Path

import pytest

from trusted_test_runner.windows_job import (
    WindowsJobLimits, WindowsJobObject,
    _ExtendedLimitInformation, _CpuRateControlInformation, _BasicAccountingInformation,
)
from trusted_test_runner.windows_launcher import (
    WindowsProcessLaunchError,
    WindowsSuspendedProcessLauncher,
    _ProcessInformation,
)


class _LaunchApi:
    def __init__(self, *, wait_result: int = 0, wait_results=None,
                 terminate_process_ok: bool = True,
                 terminate_job_ok: bool = True, resume_ok: bool = False,
                 fail_close_handles=None):
        self.calls = []
        self.wait_result = wait_result
        self.wait_results = list(wait_results or [])
        self.terminate_process_ok = terminate_process_ok
        self.terminate_job_ok = terminate_job_ok
        self.resume_ok = resume_ok
        self.fail_close_handles = set(fail_close_handles or ())
        self.job_information = {}
        self.active_process_count = 0

    def CreateJobObjectW(self, security, name):
        return 111

    def SetInformationJobObject(self, handle, info_class, info_ptr, size):
        info_type = _ExtendedLimitInformation if info_class == 9 else _CpuRateControlInformation
        self.job_information[info_class] = info_type.from_buffer_copy(ctypes.string_at(info_ptr, size))
        return True

    def QueryInformationJobObject(self, handle, info_class, info_ptr, size, return_length):
        if info_class == 1:
            info = _BasicAccountingInformation()
            info.ActiveProcesses = self.active_process_count
            info.TotalProcesses = self.active_process_count
        else:
            info = self.job_information.get(info_class)
        if info is None or ctypes.sizeof(info) != size:
            return False
        ctypes.memmove(info_ptr, ctypes.byref(info), size)
        return True

    def AssignProcessToJobObject(self, job, process):
        self.calls.append(("assign", job, process))
        self.active_process_count += 1
        return True

    def TerminateJobObject(self, job, code):
        self.calls.append(("terminate_job", job, code))
        if self.terminate_job_ok:
            self.active_process_count = 0
        return self.terminate_job_ok

    def CreateProcessW(self, application, command_line, process_attrs, thread_attrs,
                       inherit_handles, flags, environment, cwd, startup_ptr, process_ptr):
        info = ctypes.cast(process_ptr, ctypes.POINTER(_ProcessInformation)).contents
        info.hProcess = 222
        info.hThread = 333
        info.dwProcessId = 444
        info.dwThreadId = 555
        self.calls.append(("create", flags, inherit_handles))
        return True

    def ResumeThread(self, thread):
        self.calls.append(("resume", thread))
        return 0xFFFFFFFF if not self.resume_ok else 1

    def TerminateProcess(self, process, code):
        self.calls.append(("terminate_process", process, code))
        return self.terminate_process_ok

    def WaitForSingleObject(self, handle, timeout):
        self.calls.append(("wait", handle, timeout))
        return self.wait_results.pop(0) if self.wait_results else self.wait_result

    def CloseHandle(self, handle):
        self.calls.append(("close", handle))
        return handle not in self.fail_close_handles


def _job(api: _LaunchApi) -> WindowsJobObject:
    return WindowsJobObject(
        WindowsJobLimits(memory_limit_bytes=64 * 1024 * 1024,
                         max_processes=4, cpu_rate_percent=50),
        kernel32=api,
    )


def test_resume_failure_checks_job_and_process_termination_then_verifies_exit():
    api = _LaunchApi(wait_results=[0x102, 0], terminate_job_ok=False)
    job = _job(api)
    # Force the Job termination method to raise just as the native wrapper does.
    original_terminate = job.terminate

    def failed_job_terminate(code=1):
        api.calls.append(("terminate_job_wrapper_failure", code))
        raise WindowsProcessLaunchError("TerminateJobObject failed")

    job.terminate = failed_job_terminate
    launcher = WindowsSuspendedProcessLauncher(kernel32=api)

    with pytest.raises(WindowsProcessLaunchError, match="ResumeThread") as exc_info:
        launcher.launch(application="python.exe", arguments="-c pass",
                        cwd=os.getcwd(), job=job)

    labels = [call[0] for call in api.calls]
    assert "terminate_job_wrapper_failure" in labels
    assert "terminate_process" in labels
    assert "wait" in labels
    assert "close" in labels  # process handle closed only after signaled wait
    assert not hasattr(exc_info.value, "unresolved_process_handles")
    assert any("TerminateJobObject failed" in str(error)
               for error in exc_info.value.cleanup_errors)
    job.terminate = original_terminate
    job.close()


def test_unverified_process_exit_retains_process_handle_and_reports_cleanup_errors():
    api = _LaunchApi(wait_results=[0x102, 0x102], terminate_process_ok=False,
                     terminate_job_ok=False)
    job = _job(api)
    job.terminate = lambda code=1: (_ for _ in ()).throw(
        WindowsProcessLaunchError("TerminateJobObject failed")
    )
    launcher = WindowsSuspendedProcessLauncher(kernel32=api)

    with pytest.raises(WindowsProcessLaunchError, match="ResumeThread") as exc_info:
        launcher.launch(application="python.exe", arguments="-c pass",
                        cwd=os.getcwd(), job=job)

    assert exc_info.value.unresolved_process_handles["process"] == 222
    assert any("TerminateProcess" in str(error)
               for error in exc_info.value.cleanup_errors)
    assert any("did not exit" in str(error)
               for error in exc_info.value.cleanup_errors)
    assert ("close", 222) not in api.calls
    assert ("close", 333) in api.calls  # thread handle is independently releasable
    job.close()


def test_successful_job_termination_is_verified_without_redundant_process_termination():
    api = _LaunchApi(wait_result=0)
    job = _job(api)
    launcher = WindowsSuspendedProcessLauncher(kernel32=api)

    with pytest.raises(WindowsProcessLaunchError, match="ResumeThread") as exc_info:
        launcher.launch(application="python.exe", arguments="-c pass",
                        cwd=os.getcwd(), job=job)

    labels = [call[0] for call in api.calls]
    assert labels.count("wait") == 1
    assert "terminate_process" not in labels
    assert not hasattr(exc_info.value, "cleanup_errors")
    job.close()


def test_process_handle_is_retained_when_close_fails_after_verified_exit():
    api = _LaunchApi(wait_result=0, fail_close_handles={222})
    job = _job(api)
    launcher = WindowsSuspendedProcessLauncher(kernel32=api)

    with pytest.raises(WindowsProcessLaunchError, match="ResumeThread") as exc_info:
        launcher.launch(application="python.exe", arguments="-c pass",
                        cwd=os.getcwd(), job=job)

    assert exc_info.value.unresolved_process_handles["process"] == 222
    assert any("CloseHandle(process cleanup)" in str(error)
               for error in exc_info.value.cleanup_errors)
    assert ("close", 222) in api.calls
    job.close()


@pytest.mark.skipif(os.name != "nt", reason="requires Windows 11 Job Object APIs")
def test_windows_native_job_termination_ends_root_child_and_grandchild(tmp_path):
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    worker = tmp_path / "tree_worker.py"
    pid_file = tmp_path / "tree_pids.txt"
    worker.write_text(textwrap.dedent('''
        import os, subprocess, sys, time
        pid_file, level = sys.argv[1], sys.argv[2]
        with open(pid_file, "a", encoding="utf-8") as stream:
            stream.write(str(os.getpid()) + "\\n")
            stream.flush()
        if level != "grandchild":
            subprocess.Popen([sys.executable, __file__, pid_file,
                              "grandchild" if level == "child" else "child"])
        time.sleep(60)
    '''), encoding="utf-8")

    limits = WindowsJobLimits(memory_limit_bytes=256 * 1024 * 1024,
                              max_processes=4, cpu_rate_percent=50)
    job = WindowsJobObject(limits)
    launcher = WindowsSuspendedProcessLauncher()
    args = subprocess.list2cmdline([str(worker), str(pid_file), "root"])
    process = None
    job_terminated = False
    try:
        base_executable = Path(getattr(sys, "_base_executable", sys.executable))
        worker_executable = base_executable.with_name("pythonw.exe")

        if not worker_executable.is_file():
            worker_executable = base_executable

        process = launcher.launch(
        application=str(worker_executable),
        arguments=args,
        cwd=str(tmp_path),
        job=job,
    )
        import time
        deadline = time.monotonic() + 10
        pids: list[int] = []
        while time.monotonic() < deadline:
            if pid_file.exists():
                try:
                    pids = [int(line) for line in pid_file.read_text().splitlines() if line]
                except (OSError, ValueError):
                    pids = []
            if len(set(pids)) >= 3:
                break
            time.sleep(0.05)
        assert len(set(pids)) == 3, f"expected root/child/grandchild PIDs, got {pids!r}"

        job.terminate(125)
        job_terminated = True
        assert process.wait(10000) is not None

        # Verify every descendant PID is no longer running. OpenProcess may
        # fail with ERROR_INVALID_PARAMETER when the PID has already exited.
        for pid in set(pids):
            handle = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
            if not handle:
                assert ctypes.get_last_error() == 87
                continue
            try:
                assert kernel32.WaitForSingleObject(handle, 5000) == 0
            finally:
                assert kernel32.CloseHandle(handle)
    finally:
        cleanup_errors = []
        if not job_terminated:
            try:
                job.terminate(125)
            except Exception as error:
                cleanup_errors.append(error)
        # Closing the Job is the final kill-on-close containment action. Only
        # after that action succeeds do we wait for and close the process handle.
        try:
            job.close()
        except Exception as error:
            cleanup_errors.append(error)
        if process is not None:
            try:
                process.wait(5000)
            except Exception as error:
                cleanup_errors.append(error)
            else:
                try:
                    process.close()
                except Exception as error:
                    cleanup_errors.append(error)
        if cleanup_errors:
            raise AssertionError(f"Native process-tree cleanup errors: {cleanup_errors!r}")


def test_launched_process_close_failure_retains_handle_and_allows_retry():
    from trusted_test_runner.windows_launcher import WindowsLaunchedProcess, WindowsProcessLaunchError

    class CloseAPI:
        def __init__(self):
            self.calls = []
            self.fail_once = True
        def CloseHandle(self, handle):
            self.calls.append(handle)
            if self.fail_once:
                self.fail_once = False
                return False
            return True

    api = CloseAPI()
    process = WindowsLaunchedProcess(process_handle=9876, process_id=123, _kernel32=api)
    with pytest.raises(WindowsProcessLaunchError, match="CloseHandle"):
        process.close()
    assert process.process_handle == 9876
    assert process._closed is False
    process.close()
    assert process.process_handle is None
    assert process._closed is True
    assert api.calls == [9876, 9876]

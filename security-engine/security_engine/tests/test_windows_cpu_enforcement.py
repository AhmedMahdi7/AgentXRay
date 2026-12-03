"""Windows-native CPU hard-cap enforcement test for Stage 21.9.2.

The test measures aggregate Job Object CPU accounting, not just the configured
JOBOBJECT_CPU_RATE_CONTROL_INFORMATION value. It is intentionally skipped on
non-Windows hosts; Linux results must not be reported as Windows validation.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from ctypes import wintypes

import pytest

from trusted_test_runner.windows_job import (
    WindowsJobLimits,
    WindowsJobObject,
    _CpuRateControlInformation,
)
from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher


_JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION = 1
_JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION = 15
_JOB_OBJECT_CPU_RATE_CONTROL_ENABLE = 0x1
_JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP = 0x4


class _JobBasicAccountingInformation(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", ctypes.c_longlong),
        ("TotalKernelTime", ctypes.c_longlong),
        ("ThisPeriodTotalUserTime", ctypes.c_longlong),
        ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
        ("TotalPageFaultCount", wintypes.DWORD),
        ("TotalProcesses", wintypes.DWORD),
        ("ActiveProcesses", wintypes.DWORD),
        ("TotalTerminatedProcesses", wintypes.DWORD),
    ]


def _query_job_information(job: WindowsJobObject, info_class: int, info: ctypes.Structure) -> None:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    query = kernel32.QueryInformationJobObject
    query.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    query.restype = wintypes.BOOL
    returned = wintypes.DWORD()
    if not query(
        job.handle,
        info_class,
        ctypes.byref(info),
        ctypes.sizeof(info),
        ctypes.byref(returned),
    ):
        error = ctypes.get_last_error()
        raise OSError(error, f"QueryInformationJobObject({info_class}) failed")



class WindowsCpuCleanupError(RuntimeError):
    """Raised when the CPU test cannot prove complete process/job cleanup."""

    def __init__(self, errors: list[BaseException], job: WindowsJobObject, process):
        self.errors = tuple(errors)
        # Keep ownership objects reachable if a native handle could not be
        # closed or process termination could not be confirmed.
        self.unresolved_job = job
        self.unresolved_process = process
        super().__init__(
            "CPU enforcement test cleanup was not fully successful: "
            + "; ".join(repr(error) for error in errors)
        )


def _cleanup_cpu_test_resources(job: WindowsJobObject, process) -> None:
    """Terminate/wait/close without suppressing failures or losing handles."""
    errors: list[BaseException] = []
    process_exited = process is None

    if process is not None:
        try:
            process_exited = process.wait(0) is not None
        except BaseException as error:
            errors.append(error)

        if not process_exited:
            try:
                job.terminate(125)
            except BaseException as error:
                errors.append(error)
            try:
                process_exited = process.wait(5_000) is not None
            except BaseException as error:
                errors.append(error)

        if not process_exited:
            try:
                process.terminate(125)
            except BaseException as error:
                errors.append(error)
            try:
                process_exited = process.wait(5_000) is not None
            except BaseException as error:
                errors.append(error)

        if not process_exited:
            # Closing a Job configured with KILL_ON_JOB_CLOSE is the final
            # termination mechanism. A failed close must remain observable.
            try:
                job.close()
            except BaseException as error:
                errors.append(error)
            try:
                process_exited = process.wait(5_000) is not None
            except BaseException as error:
                errors.append(error)

        if not process_exited:
            errors.append(RuntimeError(
                "Process termination could not be confirmed; process handle retained"
            ))

    # Always attempt job close. WindowsJobObject.close retains its handle on
    # failure, so the exception below can keep the owner reachable for retry.
    try:
        job.close()
    except BaseException as error:
        errors.append(error)

    # A process handle is released only after a signaled wait proves exit.
    if process is not None and process_exited:
        try:
            process.close()
        except BaseException as error:
            errors.append(error)

    if errors:
        raise WindowsCpuCleanupError(errors, job, process)

def _run_cpu_workload(cpu_rate_percent: int, *, duration_seconds: int = 6) -> float:
    """Run parallel hashing in a suspended-launched process assigned to a Job.

    Returns aggregate job CPU time divided by wall time and logical processor
    count. A value of 0.25 represents approximately 25% of total host capacity.
    """
    logical_processors = os.cpu_count() or 1
    worker_count = min(logical_processors, 64)
    # hashlib releases the GIL for sufficiently large input buffers, allowing
    # worker threads to exercise multiple logical processors without spawning
    # an unbounded process tree.
    workload = r'''import hashlib, sys, threading, time
seconds = int(sys.argv[1])
workers = int(sys.argv[2])
payload = b"x" * 65536
deadline = time.monotonic() + seconds

def burn():
    while time.monotonic() < deadline:
        hashlib.sha256(payload).digest()

threads = [threading.Thread(target=burn) for _ in range(workers)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
'''
    limits = WindowsJobLimits(
        memory_limit_bytes=512 * 1024 * 1024,
        max_processes=2,
        cpu_rate_percent=cpu_rate_percent,
    )
    job = WindowsJobObject(limits)
    process = None
    try:
        # Read-back proves that Windows accepted the requested control flags
        # and rate; the accounting measurement below separately tests effect.
        configured = _CpuRateControlInformation()
        _query_job_information(job, _JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION, configured)
        expected_flags = _JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | _JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
        assert configured.ControlFlags & expected_flags == expected_flags
        assert configured.CpuRate == cpu_rate_percent * 100

        launcher = WindowsSuspendedProcessLauncher()
        arguments = subprocess.list2cmdline(
            ["-c", workload, str(duration_seconds), str(worker_count)]
        )
        started = time.perf_counter()
        process = launcher.launch(
            application=sys.executable,
            arguments=arguments,
            cwd=os.getcwd(),
            job=job,
        )
        exit_code = process.wait((duration_seconds + 30) * 1000)
        elapsed = time.perf_counter() - started
        if exit_code is None:
            job.terminate(124)
            process.wait(10_000)
            raise AssertionError("CPU workload exceeded its bounded timeout")
        assert exit_code == 0, f"CPU workload exited with code {exit_code}"

        accounting = _JobBasicAccountingInformation()
        _query_job_information(job, _JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION, accounting)
        total_cpu_100ns = accounting.TotalUserTime + accounting.TotalKernelTime
        total_cpu_seconds = total_cpu_100ns / 10_000_000
        assert total_cpu_seconds > 0, "Job Object reported no CPU execution time"
        return total_cpu_seconds / (elapsed * logical_processors)
    finally:
        active_error = sys.exc_info()[1]
        try:
            _cleanup_cpu_test_resources(job, process)
        except WindowsCpuCleanupError as cleanup_error:
            if active_error is not None:
                # Preserve the workload/configuration failure as primary while
                # making cleanup failure explicit and retaining unresolved owners.
                active_error.add_note(str(cleanup_error))
                active_error.cpu_cleanup_error = cleanup_error
            else:
                raise


class _FakeCleanupJob:
    def __init__(self, *, fail_terminate=False, fail_close=False):
        self.fail_terminate = fail_terminate
        self.fail_close = fail_close
        self.closed = False
        self.terminate_calls = 0
        self.close_calls = 0

    def terminate(self, code):
        self.terminate_calls += 1
        if self.fail_terminate:
            raise OSError("TerminateJobObject failed")

    def close(self):
        self.close_calls += 1
        if self.fail_close:
            raise OSError("CloseHandle(job) failed")
        self.closed = True


class _FakeCleanupProcess:
    def __init__(self, waits):
        self.waits = list(waits)
        self.terminate_calls = 0
        self.close_calls = 0

    def wait(self, timeout_ms):
        value = self.waits.pop(0) if self.waits else None
        return value

    def terminate(self, code):
        self.terminate_calls += 1

    def close(self):
        self.close_calls += 1


def test_cpu_cleanup_surfaces_job_termination_and_close_failures():
    job = _FakeCleanupJob(fail_terminate=True, fail_close=True)
    process = _FakeCleanupProcess([None, None, None, None])
    with pytest.raises(WindowsCpuCleanupError) as captured:
        _cleanup_cpu_test_resources(job, process)
    assert any("TerminateJobObject failed" in str(error) for error in captured.value.errors)
    assert any("CloseHandle(job) failed" in str(error) for error in captured.value.errors)
    assert any("termination could not be confirmed" in str(error) for error in captured.value.errors)
    assert captured.value.unresolved_job is job
    assert captured.value.unresolved_process is process
    assert process.close_calls == 0  # never discard a handle while process may run


def test_cpu_cleanup_uses_process_termination_fallback_and_closes_handles():
    job = _FakeCleanupJob(fail_terminate=True)
    process = _FakeCleanupProcess([None, None, 0])
    with pytest.raises(WindowsCpuCleanupError) as captured:
        _cleanup_cpu_test_resources(job, process)
    assert any("TerminateJobObject failed" in str(error) for error in captured.value.errors)
    assert process.terminate_calls == 1
    assert process.close_calls == 1
    assert job.closed


def test_cpu_cleanup_reports_close_failure_after_process_exits():
    job = _FakeCleanupJob(fail_close=True)
    process = _FakeCleanupProcess([0])
    with pytest.raises(WindowsCpuCleanupError) as captured:
        _cleanup_cpu_test_resources(job, process)
    assert any("CloseHandle(job) failed" in str(error) for error in captured.value.errors)
    assert process.close_calls == 1


def test_cpu_cleanup_closes_normally_exited_process_and_job():
    job = _FakeCleanupJob()
    process = _FakeCleanupProcess([0])
    _cleanup_cpu_test_resources(job, process)
    assert job.closed
    assert process.close_calls == 1


@pytest.mark.skipif(os.name != "nt", reason="requires Windows 11 native Job Object enforcement")
def test_windows_native_cpu_hard_cap_is_enforced_against_parallel_workload():
    """Compare an uncapped (100%) control with a 25% hard-capped Job Object."""
    baseline_ratio = _run_cpu_workload(100)
    limited_ratio = _run_cpu_workload(25)
    print(
        "CPU hard-cap measurement: "
        f"baseline_100_percent={baseline_ratio:.3f}, "
        f"hard_cap_25_percent={limited_ratio:.3f}, "
        f"logical_processors={os.cpu_count() or 1}, "
        f"workers={min(os.cpu_count() or 1, 64)}"
    )

    # If the control workload cannot use a meaningful share of host capacity,
    # the environment cannot distinguish an effective cap from an idle host.
    if baseline_ratio < 0.35:
        pytest.skip(
            "CPU workload did not sufficiently load the host; native enforcement "
            "result is inconclusive in this environment"
        )

    # Allow scheduler/accounting noise while still requiring a material cap.
    assert limited_ratio <= 0.40, (
        f"25% Job CPU hard cap exceeded tolerance: observed {limited_ratio:.3f}"
    )
    assert limited_ratio < baseline_ratio * 0.80, (
        "25% hard cap did not materially reduce aggregate CPU use: "
        f"baseline={baseline_ratio:.3f}, limited={limited_ratio:.3f}"
    )

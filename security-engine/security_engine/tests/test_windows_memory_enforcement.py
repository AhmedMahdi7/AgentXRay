"""Windows-native Job Object memory-limit enforcement tests (Stage 21.9.3).

The native test is intentionally skipped outside Windows. Linux tests exercise
only deterministic harness/cleanup behavior and must not be interpreted as
proof of Windows memory enforcement.
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import tempfile
from ctypes import wintypes
from pathlib import Path

import pytest

from trusted_test_runner.windows_job import (
    WindowsJobLimits,
    WindowsJobObject,
    _ExtendedLimitInformation,
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
)
from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher

_JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200


class WindowsMemoryCleanupError(RuntimeError):
    """Cleanup failed; unresolved owners remain reachable for diagnosis."""

    def __init__(self, errors, job, process):
        self.errors = tuple(errors)
        self.unresolved_job = job
        self.unresolved_process = process
        super().__init__(
            "Memory enforcement test cleanup was not fully successful: "
            + "; ".join(repr(error) for error in errors)
        )


def _cleanup_memory_test_resources(job, process) -> None:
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

    try:
        job.close()
    except BaseException as error:
        errors.append(error)

    if process is not None and process_exited:
        try:
            process.close()
        except BaseException as error:
            errors.append(error)

    if errors:
        raise WindowsMemoryCleanupError(errors, job, process)


def _query_extended_job_information(job: WindowsJobObject) -> _ExtendedLimitInformation:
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
    info = _ExtendedLimitInformation()
    returned = wintypes.DWORD()
    if not query(
        job.handle,
        _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        ctypes.byref(info),
        ctypes.sizeof(info),
        ctypes.byref(returned),
    ):
        error = ctypes.get_last_error()
        raise OSError(error, "QueryInformationJobObject(ExtendedLimitInformation) failed")
    return info


def _memory_worker_source() -> str:
    return r'''import json, sys
result_path, chunk_mib, target_mib = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
chunk_size = chunk_mib * 1024 * 1024
blocks = []
allocated = 0
status = "completed_target"
error_text = None
try:
    while allocated < target_mib * 1024 * 1024:
        size = min(chunk_size, target_mib * 1024 * 1024 - allocated)
        block = bytearray(size)
        # Touch every page so allocation is backed by committed writable pages.
        for offset in range(0, size, 4096):
            block[offset] = 1
        blocks.append(block)
        allocated += size
except MemoryError as exc:
    status = "allocation_denied"
    error_text = type(exc).__name__
with open(result_path, "w", encoding="utf-8") as result_file:
    json.dump({"status": status, "allocated_bytes": allocated, "error": error_text}, result_file)
'''


def _run_memory_workload(memory_limit_mib: int, target_mib: int) -> dict:
    """Run a bounded allocation workload inside a suspended-assigned Job."""
    limits = WindowsJobLimits(
        memory_limit_bytes=memory_limit_mib * 1024 * 1024,
        max_processes=2,
        cpu_rate_percent=100,
    )
    job = WindowsJobObject(limits)
    process = None
    result_path = None
    active_error = None
    try:
        configured = _query_extended_job_information(job)
        assert configured.BasicLimitInformation.LimitFlags & _JOB_OBJECT_LIMIT_JOB_MEMORY
        assert configured.JobMemoryLimit == limits.memory_limit_bytes

        with tempfile.NamedTemporaryFile(prefix="stage2193_memory_", suffix=".json", delete=False) as result_file:
            result_path = result_file.name

        launcher = WindowsSuspendedProcessLauncher()
        arguments = subprocess.list2cmdline([
            "-c", _memory_worker_source(), result_path, "8", str(target_mib)
        ])
        process = launcher.launch(
            application=sys.executable,
            arguments=arguments,
            cwd=os.getcwd(),
            job=job,
        )
        exit_code = process.wait(90_000)
        if exit_code is None:
            raise AssertionError("Memory workload exceeded its 90-second bounded timeout")
        assert exit_code == 0, f"Memory workload exited unexpectedly with code {exit_code}"

        result_file = Path(result_path)
        assert result_file.is_file(), "Memory worker did not produce its result record"
        result = json.loads(result_file.read_text(encoding="utf-8"))
        final_info = _query_extended_job_information(job)
        result["peak_job_memory_bytes"] = int(final_info.PeakJobMemoryUsed)
        result["configured_job_memory_bytes"] = int(final_info.JobMemoryLimit)
        return result
    except BaseException as error:
        active_error = error
        raise
    finally:
        try:
            _cleanup_memory_test_resources(job, process)
        except WindowsMemoryCleanupError as cleanup_error:
            if active_error is not None:
                active_error.add_note(str(cleanup_error))
                active_error.memory_cleanup_error = cleanup_error
            else:
                raise
        finally:
            if result_path and os.path.exists(result_path):
                try:
                    os.unlink(result_path)
                except OSError as unlink_error:
                    if active_error is not None:
                        active_error.add_note(f"Could not remove memory test result file: {unlink_error!r}")
                    else:
                        raise


@pytest.mark.skipif(os.name == "nt", reason="non-Windows cleanup helper test")
def test_memory_cleanup_reports_unconfirmed_process_exit_and_retains_owners():
    class FakeJob:
        def __init__(self):
            self.close_calls = 0
            self.terminate_calls = 0

        def terminate(self, code):
            self.terminate_calls += 1
            raise OSError("TerminateJobObject failed")

        def close(self):
            self.close_calls += 1
            raise OSError("CloseHandle(job) failed")

    class FakeProcess:
        def __init__(self):
            self.close_calls = 0
            self.terminate_calls = 0

        def wait(self, timeout_ms):
            return None

        def terminate(self, code):
            self.terminate_calls += 1
            raise OSError("TerminateProcess failed")

        def close(self):
            self.close_calls += 1

    job, process = FakeJob(), FakeProcess()
    with pytest.raises(WindowsMemoryCleanupError) as captured:
        _cleanup_memory_test_resources(job, process)

    assert captured.value.unresolved_job is job
    assert captured.value.unresolved_process is process
    assert any("TerminateJobObject failed" in str(error) for error in captured.value.errors)
    assert any("TerminateProcess failed" in str(error) for error in captured.value.errors)
    assert any("CloseHandle(job) failed" in str(error) for error in captured.value.errors)
    assert process.close_calls == 0


def test_memory_worker_source_uses_page_touching_and_records_allocation_result():
    source = _memory_worker_source()
    assert "block[offset] = 1" in source
    assert '"allocated_bytes": allocated' in source
    assert 'status = "allocation_denied"' in source


@pytest.mark.skipif(os.name != "nt", reason="requires Windows 11 native Job Object memory enforcement")
def test_windows_native_job_memory_limit_rejects_excess_allocation():
    """Prove a high-limit control succeeds and a lower Job limit blocks allocation."""
    # Control: demonstrate that this host can commit materially more memory
    # than the constrained workload is allowed to use.
    control = _run_memory_workload(memory_limit_mib=512, target_mib=160)
    assert control["status"] == "completed_target", (
        f"Unconstrained control could not reach target: {control}"
    )
    assert control["allocated_bytes"] >= 160 * 1024 * 1024

    # Enforcement: the same worker attempts 320 MiB under a 128 MiB Job limit.
    limited = _run_memory_workload(memory_limit_mib=128, target_mib=320)
    print(
        "Job memory enforcement measurement: "
        f"status={limited['status']}, "
        f"allocated_mib={limited['allocated_bytes'] / (1024 * 1024):.1f}, "
        f"peak_job_mib={limited['peak_job_memory_bytes'] / (1024 * 1024):.1f}, "
        f"configured_limit_mib={limited['configured_job_memory_bytes'] / (1024 * 1024):.1f}"
    )
    assert limited["status"] == "allocation_denied", (
        "The allocation workload reached its target despite the Job memory limit; "
        f"result={limited}"
    )
    assert limited["allocated_bytes"] < 320 * 1024 * 1024
    # PeakJobMemoryUsed is retained as diagnostic evidence, not used as a
    # strict upper-bound assertion: Microsoft documents it as a peak accounting
    # value but does not guarantee that a rejected commit attempt can never
    # transiently affect the reported peak counter.
    assert limited["peak_job_memory_bytes"] > 0, (
        "Windows returned no usable peak Job memory accounting value"
    )

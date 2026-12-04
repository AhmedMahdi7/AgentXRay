"""Windows-native Job Object active-process-limit tests (Stage 21.9.4).

The native test is skipped outside Windows. Linux tests cover deterministic
cleanup behavior only and do not verify Windows process-count enforcement.
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

import pytest

from trusted_test_runner.windows_job import WindowsJobLimits, WindowsJobObject
from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher

_JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION = 1
_ERROR_NOT_ENOUGH_QUOTA = 1816

def _query_job_process_ids(job: WindowsJobObject) -> dict:
    """Read process IDs currently assigned to a Windows Job Object."""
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

    capacity = 64
    pointer_size = ctypes.sizeof(ctypes.c_size_t)
    header_size = 2 * ctypes.sizeof(wintypes.DWORD)

    buffer_size = header_size + capacity * pointer_size
    buffer = ctypes.create_string_buffer(buffer_size)
    returned = wintypes.DWORD()

    success = query(
        job.handle,
        3,
        ctypes.cast(buffer, wintypes.LPVOID),
        buffer_size,
        ctypes.byref(returned),
    )

    if not success:
        error = ctypes.get_last_error()
        raise OSError(error, "QueryInformationJobObject(BasicProcessIdList) failed")

    assigned = ctypes.c_uint32.from_buffer(buffer, 0).value
    listed = ctypes.c_uint32.from_buffer(buffer, 4).value

    if listed > capacity:
        raise RuntimeError(
            f"Job returned {listed} PIDs, exceeding diagnostic capacity {capacity}"
        )

    if listed != assigned:
        raise RuntimeError(
            f"Incomplete Job PID list: assigned={assigned}, listed={listed}"
        )

    pids = [
        ctypes.c_size_t.from_buffer(
            buffer,
            header_size + index * pointer_size,
        ).value
        for index in range(listed)
    ]

    return {
        "assigned_processes": assigned,
        "listed_processes": listed,
        "pids": pids,
    }

class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def _query_process_metadata(target_pids: list[int]) -> list[dict]:
    """Read process names, parent PIDs and command lines."""
    if not target_pids:
        return []

    ids = ",".join(str(pid) for pid in target_pids)

    ps_command = (
        f"$ids = @({ids}); "
        "Get-CimInstance Win32_Process | "
        "Where-Object { $ids -contains $_.ProcessId } | "
        "Select-Object ProcessId, ParentProcessId, Name, CommandLine | "
        "ConvertTo-Json -Compress"
    )

    completed = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            ps_command,
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )

    if not completed.stdout.strip():
        raise RuntimeError("CIM returned no process metadata")

    records = json.loads(completed.stdout)

    if isinstance(records, dict):
        records = [records]

    results = [
        {
            "pid": int(item["ProcessId"]),
            "parent_pid": int(item["ParentProcessId"]),
            "name": item["Name"],
            "command_line": item["CommandLine"],
        }
        for item in records
    ]

    found = {item["pid"] for item in results}
    missing = set(target_pids) - found

    if missing:
        raise RuntimeError(
            f"Could not resolve process metadata: {sorted(missing)}"
        )

    return results

def _worker_python_executable() -> str:
    """Use the base interpreter to avoid the venv launcher process."""
    executable = Path(
        getattr(sys, "_base_executable", sys.executable)
    )
    candidate = executable.with_name("pythonw.exe")

    if os.name == "nt" and candidate.is_file():
        return str(candidate)

    return str(executable)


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


class WindowsProcessCountCleanupError(RuntimeError):
    def __init__(self, errors, job, process):
        self.errors = tuple(errors)
        self.unresolved_job = job
        self.unresolved_process = process
        super().__init__(
            "Process-count test cleanup was not fully successful: "
            + "; ".join(repr(error) for error in errors)
        )


def _query_job_accounting(job: WindowsJobObject) -> _JobBasicAccountingInformation:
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
    info = _JobBasicAccountingInformation()
    returned = wintypes.DWORD()
    if not query(
        job.handle,
        _JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
        ctypes.byref(info),
        ctypes.sizeof(info),
        ctypes.byref(returned),
    ):
        error = ctypes.get_last_error()
        raise OSError(error, "QueryInformationJobObject(BasicAccountingInformation) failed")
    return info


def _cleanup_process_count_resources(job, process) -> None:
    errors: list[BaseException] = []
    exited = process is None
    if process is not None:
        try:
            exited = process.wait(0) is not None
        except BaseException as error:
            errors.append(error)
        if not exited:
            try:
                job.terminate(125)
            except BaseException as error:
                errors.append(error)
            try:
                exited = process.wait(5_000) is not None
            except BaseException as error:
                errors.append(error)
        if not exited:
            try:
                process.terminate(125)
            except BaseException as error:
                errors.append(error)
            try:
                exited = process.wait(5_000) is not None
            except BaseException as error:
                errors.append(error)
        if not exited:
            try:
                job.close()
            except BaseException as error:
                errors.append(error)
            try:
                exited = process.wait(5_000) is not None
            except BaseException as error:
                errors.append(error)
        if not exited:
            errors.append(RuntimeError("Worker termination could not be confirmed; process handle retained"))

    try:
        job.close()
    except BaseException as error:
        errors.append(error)
    if process is not None and exited:
        try:
            process.close()
        except BaseException as error:
            errors.append(error)
    if errors:
        raise WindowsProcessCountCleanupError(errors, job, process)


def _process_count_worker_source() -> str:
    return r'''import json, os, subprocess, sys, time
ready_path, go_path, result_path = sys.argv[1:4]
children = []
result = {"first_child_started": False, "second_child": "not_attempted", "second_child_winerror": None}
child_code = "import time; time.sleep(60)"
flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
try:
    first = subprocess.Popen([sys.executable, "-c", child_code], creationflags=flags)
    children.append(first)
    result["first_child_started"] = True
    with open(ready_path, "w", encoding="utf-8") as ready:
        json.dump({"first_child_pid": first.pid}, ready)
    deadline = time.monotonic() + 15
    while not os.path.exists(go_path) and time.monotonic() < deadline:
        time.sleep(0.02)
    if not os.path.exists(go_path):
        result["second_child"] = "parent_timeout"
    else:
        try:
            second = subprocess.Popen([sys.executable, "-c", child_code], creationflags=flags)
            children.append(second)
            result["second_child"] = "created"
            result["second_child_pid"] = second.pid
        except OSError as exc:
            result["second_child"] = "rejected"
            result["second_child_winerror"] = getattr(exc, "winerror", None)
            result["second_child_errno"] = exc.errno
finally:
    for child in children:
        if child.poll() is None:
            child.terminate()
    for child in children:
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
with open(result_path, "w", encoding="utf-8") as result_file:
    json.dump(result, result_file)
'''


def _run_process_count_scenario(max_processes: int) -> dict:
    job = WindowsJobObject(WindowsJobLimits(
        memory_limit_bytes=512 * 1024 * 1024,
        max_processes=max_processes,
        cpu_rate_percent=100,
    ))
    process = None
    paths = []
    active_error = None
    try:
        with tempfile.TemporaryDirectory(prefix="stage2194_process_count_") as temp_dir:
            ready = Path(temp_dir) / "ready.json"
            go = Path(temp_dir) / "go.signal"
            result_path = Path(temp_dir) / "result.json"
            paths.extend([ready, go, result_path])

            launcher = WindowsSuspendedProcessLauncher()
            arguments = subprocess.list2cmdline([
                "-c", _process_count_worker_source(), str(ready), str(go), str(result_path)
            ])
            process = launcher.launch(
                application=_worker_python_executable(),
                arguments=arguments,
                cwd=os.getcwd(),
                job=job,
            )

            deadline = time.monotonic() + 20
            while not ready.exists() and time.monotonic() < deadline:
                if process.wait(0) is not None:
                    raise AssertionError("Worker exited before creating its first child")
                time.sleep(0.02)
            assert ready.exists(), "Worker did not confirm first child creation"

            accounting = _query_job_accounting(job)
            active_before_second = int(accounting.ActiveProcesses)

            process_details = _query_job_process_ids(job)
            metadata = _query_process_metadata(process_details["pids"])

            print("\n=== PROCESS COUNT DIAGNOSTIC ===")
            print("ActiveProcesses:", active_before_second)
            print("Job process details:", process_details)
            print("Process metadata:", metadata)
            print("================================\n")

            go.write_text("continue", encoding="ascii")

            exit_code = process.wait(30_000)
            assert exit_code == 0, f"Process-count worker exited unexpectedly: {exit_code}"
            assert result_path.exists(), "Worker did not write process-count result"
            result = json.loads(result_path.read_text(encoding="utf-8"))
            result["active_processes_before_second"] = active_before_second
            result["active_processes_after_worker_exit"] = int(_query_job_accounting(job).ActiveProcesses)
            return result
    except BaseException as error:
        active_error = error
        raise
    finally:
        try:
            _cleanup_process_count_resources(job, process)
        except WindowsProcessCountCleanupError as cleanup_error:
            if active_error is not None:
                active_error.add_note(str(cleanup_error))
                active_error.process_count_cleanup_error = cleanup_error
            else:
                raise


@pytest.mark.skipif(os.name == "nt", reason="non-Windows cleanup helper test")
def test_process_count_cleanup_retains_unresolved_owners():
    class FakeJob:
        def terminate(self, code):
            raise OSError("TerminateJobObject failed")
        def close(self):
            raise OSError("CloseHandle(job) failed")

    class FakeProcess:
        close_calls = 0
        def wait(self, timeout_ms):
            return None
        def terminate(self, code):
            raise OSError("TerminateProcess failed")
        def close(self):
            self.close_calls += 1

    job, process = FakeJob(), FakeProcess()
    with pytest.raises(WindowsProcessCountCleanupError) as captured:
        _cleanup_process_count_resources(job, process)
    assert captured.value.unresolved_job is job
    assert captured.value.unresolved_process is process
    assert process.close_calls == 0


def test_process_count_worker_has_synchronized_child_creation_and_cleanup():
    source = _process_count_worker_source()
    assert "ready_path" in source and "go_path" in source
    assert "second_child_winerror" in source
    assert "child.terminate()" in source
    assert "child.wait(timeout=5)" in source


@pytest.mark.skipif(os.name != "nt", reason="requires Windows 11 native Job Object process limits")
def test_windows_native_active_process_limit_rejects_excess_child():
    """A 3-process control allows two children; a 2-process Job rejects child two."""
    control = _run_process_count_scenario(max_processes=3)
    assert control["first_child_started"] is True
    assert control["active_processes_before_second"] == 2
    assert control["second_child"] == "created", f"Control child creation failed: {control}"
    assert control["active_processes_after_worker_exit"] == 0

    limited = _run_process_count_scenario(max_processes=2)
    print(
        "Active process limit measurement: "
        f"active_before_second={limited['active_processes_before_second']}, "
        f"second_child={limited['second_child']}, "
        f"winerror={limited['second_child_winerror']}, "
        f"active_after_worker_exit={limited['active_processes_after_worker_exit']}"
    )
    assert limited["first_child_started"] is True
    assert limited["active_processes_before_second"] == 2
    assert limited["second_child"] == "rejected", (
        "Second child was not rejected at the active-process limit: "
        f"{limited}"
    )
    assert limited["second_child_winerror"] == _ERROR_NOT_ENOUGH_QUOTA, (
        "Child creation failed for a reason other than the documented quota error: "
        f"{limited}"
    )
    assert limited["active_processes_after_worker_exit"] == 0

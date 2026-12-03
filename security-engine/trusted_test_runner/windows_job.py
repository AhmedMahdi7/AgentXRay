"""Windows Job Object primitives for bounded trusted-test processes.

This module configures a Job Object and can assign an existing process handle.
It deliberately does not launch processes. A production launcher must create
children suspended, assign them to the job, and only then resume them; assigning
an already-running process has a race in which it may create descendants first.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import os
import time
from typing import Any


# JobObjectInformationClass values from WinNT.h.
_JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION = 1
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION = 15

# JOBOBJECT_BASIC_LIMIT_INFORMATION.LimitFlags.
_JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200

# JOBOBJECT_CPU_RATE_CONTROL_INFORMATION.ControlFlags.
_JOB_OBJECT_CPU_RATE_CONTROL_ENABLE = 0x00000001
_JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP = 0x00000004

# Windows API field widths used by the structures below.
_DWORD_MAX = (1 << 32) - 1
_SIZE_T_MAX = (1 << (ctypes.sizeof(ctypes.c_size_t) * 8)) - 1


class _BasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _BasicAccountingInformation(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", ctypes.c_longlong),
        ("TotalKernelTime", ctypes.c_longlong),
        ("ThisPeriodTotalUserTime", ctypes.c_longlong),
        ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
        ("TotalPageFaultCount", ctypes.c_uint32),
        ("TotalProcesses", ctypes.c_uint32),
        ("ActiveProcesses", ctypes.c_uint32),
        ("TotalTerminatedProcesses", ctypes.c_uint32),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _ExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimitInformation),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _CpuRateControlInformation(ctypes.Structure):
    _fields_ = [("ControlFlags", ctypes.c_uint32), ("CpuRate", ctypes.c_uint32)]


@dataclass(frozen=True)
class WindowsJobLimits:
    """Resource limits applied to a Job Object.

    cpu_rate_percent is a hard cap for the whole job (1..100). Memory is the
    aggregate job memory limit in bytes; max_processes includes the root test
    process and all descendants.
    """

    memory_limit_bytes: int
    max_processes: int
    cpu_rate_percent: int

    def __post_init__(self) -> None:
        values = (self.memory_limit_bytes, self.max_processes, self.cpu_rate_percent)
        if any(isinstance(value, bool) or not isinstance(value, int) for value in values):
            raise TypeError("Job limits must be integers")
        if self.memory_limit_bytes <= 0:
            raise ValueError("memory_limit_bytes must be a positive integer")
        if self.memory_limit_bytes > _SIZE_T_MAX:
            raise ValueError("memory_limit_bytes exceeds the Windows SIZE_T range")
        if self.max_processes <= 0:
            raise ValueError("max_processes must be a positive integer")
        if self.max_processes > _DWORD_MAX:
            raise ValueError("max_processes exceeds the Windows DWORD range")
        if not 1 <= self.cpu_rate_percent <= 100:
            raise ValueError("cpu_rate_percent must be between 1 and 100")


class WindowsJobObjectError(RuntimeError):
    """Raised when a Windows Job Object operation fails."""


class WindowsJobObject:
    """Own a configured Windows Job Object handle.

    ``kernel32`` is injectable for deterministic unit tests. Production use
    loads the real Windows API and is rejected on non-Windows platforms.
    """

    def __init__(self, limits: WindowsJobLimits, *, kernel32: Any | None = None) -> None:
        if not isinstance(limits, WindowsJobLimits):
            raise TypeError("limits must be WindowsJobLimits")
        if kernel32 is None:
            if os.name != "nt":
                raise OSError("Windows Job Objects are available only on Windows")
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
            kernel32.CreateJobObjectW.restype = wintypes.HANDLE
            kernel32.SetInformationJobObject.argtypes = [
                wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD
            ]
            kernel32.SetInformationJobObject.restype = wintypes.BOOL
            kernel32.QueryInformationJobObject.argtypes = [
                wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
            ]
            kernel32.QueryInformationJobObject.restype = wintypes.BOOL
            kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
            kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
            kernel32.TerminateJobObject.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
        self._kernel32 = kernel32
        self._requested_limits = limits
        self._effective_limits: WindowsJobLimits | None = None
        self._verification_evidence: tuple[str, ...] = ()
        self._handle = kernel32.CreateJobObjectW(None, None)
        if not self._handle:
            raise self._last_error("CreateJobObjectW")
        self._closed = False
        try:
            self._configure(limits)
            self._verify_effective_limits(limits)
        except BaseException as setup_error:
            try:
                self.close()
            except BaseException as cleanup_error:
                # Preserve the setup failure as the primary exception while
                # retaining explicit evidence that fail-closed cleanup failed.
                # Preserve the raw handle on the raised exception: __init__
                # cannot return the partially constructed owner to its caller.
                setup_error.unclosed_job_handle = self._handle
                setup_error.cleanup_kernel32 = self._kernel32
                setup_error.add_note(
                    f"Job Object cleanup also failed: {cleanup_error!r}; "
                    f"handle {self._handle!r} may still be open and requires "
                    "explicit external cleanup."
                )
                raise setup_error from cleanup_error
            raise

    @staticmethod
    def _last_error(operation: str) -> WindowsJobObjectError:
        error = ctypes.get_last_error() if hasattr(ctypes, "get_last_error") else 0
        return WindowsJobObjectError(f"{operation} failed (WinError {error})")

    def _set_information(self, info_class: int, info: ctypes.Structure, operation: str) -> None:
        ok = self._kernel32.SetInformationJobObject(
            self._handle, info_class, ctypes.byref(info), ctypes.sizeof(info)
        )
        if not ok:
            raise self._last_error(operation)

    def _configure(self, limits: WindowsJobLimits) -> None:
        extended = _ExtendedLimitInformation()
        extended.BasicLimitInformation.LimitFlags = (
            _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | _JOB_OBJECT_LIMIT_JOB_MEMORY
        )
        extended.BasicLimitInformation.ActiveProcessLimit = limits.max_processes
        extended.JobMemoryLimit = limits.memory_limit_bytes
        self._set_information(
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            extended,
            "SetInformationJobObject(ExtendedLimitInformation)",
        )

        cpu = _CpuRateControlInformation()
        cpu.ControlFlags = _JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | _JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
        cpu.CpuRate = limits.cpu_rate_percent * 100  # Windows uses 1/100th-percent units.
        self._set_information(
            _JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION,
            cpu,
            "SetInformationJobObject(CpuRateControlInformation)",
        )

    def _verify_effective_limits(self, requested: WindowsJobLimits) -> None:
        """Read back the effective kernel settings; never trust Set calls alone."""
        query = getattr(self._kernel32, "QueryInformationJobObject", None)
        if query is None:
            raise WindowsJobObjectError("QueryInformationJobObject is unavailable; effective limits cannot be verified")

        extended = _ExtendedLimitInformation()
        if not query(
            self._handle, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(extended), ctypes.sizeof(extended), None,
        ):
            raise self._last_error("QueryInformationJobObject(ExtendedLimitInformation)")

        required_limit_flags = (
            _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | _JOB_OBJECT_LIMIT_JOB_MEMORY
        )
        actual_limit_flags = int(extended.BasicLimitInformation.LimitFlags)
        if actual_limit_flags != required_limit_flags:
            raise WindowsJobObjectError(
                "Effective Job Object limit flags mismatch: "
                f"expected=0x{required_limit_flags:08x}, actual=0x{actual_limit_flags:08x}"
            )
        if int(extended.BasicLimitInformation.ActiveProcessLimit) != requested.max_processes:
            raise WindowsJobObjectError(
                "Effective Job Object process limit mismatch: "
                f"expected={requested.max_processes}, actual={extended.BasicLimitInformation.ActiveProcessLimit}"
            )
        if int(extended.JobMemoryLimit) != requested.memory_limit_bytes:
            raise WindowsJobObjectError(
                "Effective Job Object memory limit mismatch: "
                f"expected={requested.memory_limit_bytes}, actual={extended.JobMemoryLimit}"
            )

        cpu = _CpuRateControlInformation()
        if not query(
            self._handle, _JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION,
            ctypes.byref(cpu), ctypes.sizeof(cpu), None,
        ):
            raise self._last_error("QueryInformationJobObject(CpuRateControlInformation)")
        required_cpu_flags = _JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | _JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
        actual_cpu_flags = int(cpu.ControlFlags)
        expected_cpu_rate = requested.cpu_rate_percent * 100
        if actual_cpu_flags != required_cpu_flags:
            raise WindowsJobObjectError(
                "Effective Job Object CPU flags mismatch: "
                f"expected=0x{required_cpu_flags:08x}, actual=0x{actual_cpu_flags:08x}"
            )
        if int(cpu.CpuRate) != expected_cpu_rate:
            raise WindowsJobObjectError(
                "Effective Job Object CPU rate mismatch: "
                f"expected={expected_cpu_rate}, actual={cpu.CpuRate}"
            )

        self._effective_limits = WindowsJobLimits(
            memory_limit_bytes=int(extended.JobMemoryLimit),
            max_processes=int(extended.BasicLimitInformation.ActiveProcessLimit),
            cpu_rate_percent=int(cpu.CpuRate) // 100,
        )
        self._verification_evidence = (
            "QueryInformationJobObject(ExtendedLimitInformation): "
            f"LimitFlags=0x{actual_limit_flags:08x}; "
            f"JobMemoryLimit={int(extended.JobMemoryLimit)}; "
            f"ActiveProcessLimit={int(extended.BasicLimitInformation.ActiveProcessLimit)}",
            "QueryInformationJobObject(CpuRateControlInformation): "
            f"ControlFlags=0x{actual_cpu_flags:08x}; CpuRate={int(cpu.CpuRate)}",
        )

    @property
    def effective_limits(self) -> WindowsJobLimits:
        if self._effective_limits is None:
            raise WindowsJobObjectError("Effective Job Object limits have not been verified")
        return self._effective_limits

    @property
    def verification_evidence(self) -> tuple[str, ...]:
        if not self._verification_evidence:
            raise WindowsJobObjectError("Effective Job Object limit evidence is unavailable")
        return self._verification_evidence

    @property
    def handle(self) -> Any:
        if self._closed:
            raise WindowsJobObjectError("Job Object is closed")
        return self._handle

    @property
    def active_processes(self) -> int:
        if self._closed:
            raise WindowsJobObjectError("Job Object is closed")
        info = _BasicAccountingInformation()
        if not self._kernel32.QueryInformationJobObject(
            self._handle, _JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
            ctypes.byref(info), ctypes.sizeof(info), None,
        ):
            raise self._last_error("QueryInformationJobObject(BasicAccountingInformation)")
        return int(info.ActiveProcesses)

    def wait_until_empty(self, timeout_ms: int, *, poll_interval_ms: int = 25) -> bool:
        """Wait until Windows reports no active processes in this Job Object."""
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or timeout_ms < 0:
            raise ValueError("timeout_ms must be a non-negative integer")
        if isinstance(poll_interval_ms, bool) or not isinstance(poll_interval_ms, int) or poll_interval_ms <= 0:
            raise ValueError("poll_interval_ms must be a positive integer")
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while True:
            if self.active_processes == 0:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(poll_interval_ms / 1000.0, remaining))

    def assign_process_handle(self, process_handle: Any) -> None:
        """Assign a process handle; caller must ensure it is still suspended."""
        if self._closed:
            raise WindowsJobObjectError("Job Object is closed")
        if not self._kernel32.AssignProcessToJobObject(self._handle, process_handle):
            raise self._last_error("AssignProcessToJobObject")

    def terminate(self, exit_code: int = 1) -> None:
        if self._closed:
            return
        if not self._kernel32.TerminateJobObject(self._handle, exit_code):
            raise self._last_error("TerminateJobObject")

    def close(self) -> None:
        if self._closed:
            return
        handle = self._handle
        if not handle:
            self._closed = True
            self._handle = None
            return
        # Do not discard ownership or mark the object closed until Windows
        # confirms that the handle was closed. A failed close remains retryable.
        if not self._kernel32.CloseHandle(handle):
            raise self._last_error("CloseHandle")
        self._closed = True
        self._handle = None

    def __enter__(self) -> "WindowsJobObject":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

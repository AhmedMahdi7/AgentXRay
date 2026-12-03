import ctypes
import os

import pytest

from trusted_test_runner.windows_job import (
    WindowsJobLimits,
    WindowsJobObject,
    WindowsJobObjectError,
    _CpuRateControlInformation as CpuInfo,
    _ExtendedLimitInformation as ExtendedInfo,
    _BasicAccountingInformation as AccountingInfo,
)


class FakeKernel32:
    def __init__(self):
        self.calls = []
        self.fail_set_at = None
        self.set_count = 0
        self.fail_assign = False
        self.fail_close_count = 0
        self.fail_query_class = None
        self.infos = {}
        self.query_overrides = {}
        self.active_process_count = 0

    def CreateJobObjectW(self, security, name):
        self.calls.append(("create", security, name))
        return 1234

    def SetInformationJobObject(self, handle, info_class, info_ptr, size):
        self.set_count += 1
        info_type = ExtendedInfo if info_class == 9 else CpuInfo
        raw = ctypes.string_at(info_ptr, size)
        info = info_type.from_buffer_copy(raw)
        self.infos[info_class] = info
        self.calls.append(("set", handle, info_class, size, info))
        return self.set_count != self.fail_set_at

    def QueryInformationJobObject(self, handle, info_class, info_ptr, size, return_length):
        self.calls.append(("query", handle, info_class, size))
        if info_class == self.fail_query_class:
            return False
        if info_class == 1:
            info = AccountingInfo()
            info.ActiveProcesses = self.active_process_count
            info.TotalProcesses = self.active_process_count
        else:
            info = self.infos.get(info_class)
        override = self.query_overrides.get(info_class)
        if callable(override):
            info = override(info)
        elif override is not None:
            info = override
        if info is None or ctypes.sizeof(info) != size:
            return False
        ctypes.memmove(info_ptr, ctypes.byref(info), size)
        return True

    def AssignProcessToJobObject(self, job, process):
        self.calls.append(("assign", job, process))
        if not self.fail_assign:
            self.active_process_count += 1
            return True
        return False

    def TerminateJobObject(self, job, code):
        self.calls.append(("terminate", job, code))
        self.active_process_count = 0
        return True

    def CloseHandle(self, handle):
        self.calls.append(("close", handle))
        if self.fail_close_count > 0:
            self.fail_close_count -= 1
            return False
        return True


def _limits():
    return WindowsJobLimits(memory_limit_bytes=256 * 1024 * 1024, max_processes=8, cpu_rate_percent=50)


def test_limits_reject_invalid_values():
    with pytest.raises(ValueError):
        WindowsJobLimits(0, 8, 50)
    with pytest.raises(ValueError):
        WindowsJobLimits(1024, 0, 50)
    with pytest.raises(ValueError):
        WindowsJobLimits(1024, 1, 101)


def test_limits_reject_values_outside_windows_integer_widths():
    from trusted_test_runner.windows_job import _DWORD_MAX, _SIZE_T_MAX

    with pytest.raises(ValueError, match="DWORD"):
        WindowsJobLimits(1024, _DWORD_MAX + 1, 50)
    with pytest.raises(ValueError, match="SIZE_T"):
        WindowsJobLimits(_SIZE_T_MAX + 1, 1, 50)


def test_job_object_applies_kill_process_memory_and_cpu_limits():
    api = FakeKernel32()
    job = WindowsJobObject(_limits(), kernel32=api)
    extended = next(c[4] for c in api.calls if c[0] == "set" and c[2] == 9)
    cpu = next(c[4] for c in api.calls if c[0] == "set" and c[2] == 15)
    assert extended.BasicLimitInformation.ActiveProcessLimit == 8
    assert extended.JobMemoryLimit == 256 * 1024 * 1024
    assert extended.BasicLimitInformation.LimitFlags & 0x2000
    assert extended.BasicLimitInformation.LimitFlags & 0x8
    assert extended.BasicLimitInformation.LimitFlags & 0x200
    assert cpu.CpuRate == 5000
    assert job.effective_limits == _limits()
    assert len(job.verification_evidence) == 2
    assert "ActiveProcessLimit=8" in job.verification_evidence[0]
    assert "CpuRate=5000" in job.verification_evidence[1]
    assert [call[2] for call in api.calls if call[0] == "query"] == [9, 15]
    job.close()


def test_query_information_failure_closes_job_and_fails_closed():
    api = FakeKernel32()
    api.fail_query_class = 15
    with pytest.raises(WindowsJobObjectError, match=r"QueryInformationJobObject\(CpuRateControlInformation\)"):
        WindowsJobObject(_limits(), kernel32=api)
    assert any(call[0] == "close" for call in api.calls)


@pytest.mark.parametrize(
    "info_class, field, value, expected_message",
    [
        (9, "JobMemoryLimit", 128 * 1024 * 1024, "memory limit mismatch"),
        (9, "ActiveProcessLimit", 4, "process limit mismatch"),
        (9, "BasicLimitInformation", None, "limit flags mismatch"),
        (15, "CpuRate", 2500, "CPU rate mismatch"),
        (15, "ControlFlags", 1, "CPU flags mismatch"),
    ],
)
def test_effective_job_limit_mismatch_fails_closed(info_class, field, value, expected_message):
    api = FakeKernel32()
    def mutate(info):
        if info_class == 9 and field == "BasicLimitInformation":
            info.BasicLimitInformation.LimitFlags ^= 0x8
        elif info_class == 9 and field == "ActiveProcessLimit":
            info.BasicLimitInformation.ActiveProcessLimit = value
        else:
            setattr(info, field, value)
        return info
    api.query_overrides[info_class] = mutate
    with pytest.raises(WindowsJobObjectError, match=expected_message):
        WindowsJobObject(_limits(), kernel32=api)
    assert any(call[0] == "close" for call in api.calls)


def test_job_object_reports_and_waits_for_zero_active_processes():
    api = FakeKernel32()
    job = WindowsJobObject(_limits(), kernel32=api)
    assert job.active_processes == 0
    job.assign_process_handle(5678)
    assert job.active_processes == 1
    assert job.wait_until_empty(0) is False
    job.terminate(9)
    assert job.wait_until_empty(0) is True
    job.close()


def test_failed_configuration_closes_job_and_fails_closed():
    api = FakeKernel32()
    api.fail_set_at = 1
    with pytest.raises(WindowsJobObjectError):
        WindowsJobObject(_limits(), kernel32=api)
    assert any(call[0] == "close" for call in api.calls)


def test_assign_failure_is_reported():
    api = FakeKernel32()
    api.fail_assign = True
    job = WindowsJobObject(_limits(), kernel32=api)
    with pytest.raises(WindowsJobObjectError):
        job.assign_process_handle(5678)
    job.close()


def test_terminate_and_close_are_idempotent():
    api = FakeKernel32()
    job = WindowsJobObject(_limits(), kernel32=api)
    job.terminate(9)
    job.close()
    job.close()
    with pytest.raises(WindowsJobObjectError):
        _ = job.handle



def test_close_handle_failure_preserves_handle_and_can_be_retried():
    api = FakeKernel32()
    job = WindowsJobObject(_limits(), kernel32=api)
    api.fail_close_count = 1

    with pytest.raises(WindowsJobObjectError, match="CloseHandle"):
        job.close()

    # Ownership must remain intact after a failed CloseHandle call.
    assert job.handle == 1234
    assert [call for call in api.calls if call[0] == "close"] == [("close", 1234)]

    job.close()
    assert [call for call in api.calls if call[0] == "close"] == [
        ("close", 1234), ("close", 1234)
    ]
    with pytest.raises(WindowsJobObjectError, match="closed"):
        _ = job.handle


def test_configuration_failure_remains_primary_when_cleanup_also_fails():
    api = FakeKernel32()
    api.fail_set_at = 1
    api.fail_close_count = 1

    with pytest.raises(WindowsJobObjectError, match="ExtendedLimitInformation") as exc_info:
        WindowsJobObject(_limits(), kernel32=api)

    assert isinstance(exc_info.value.__cause__, WindowsJobObjectError)
    assert "CloseHandle" in str(exc_info.value.__cause__)
    assert exc_info.value.unclosed_job_handle == 1234
    assert any("cleanup also failed" in note for note in getattr(exc_info.value, "__notes__", []))


def test_native_backend_requires_windows_when_no_api_is_injected():
    if os.name == "nt":
        pytest.skip("non-Windows guard test")
    with pytest.raises(OSError, match="only on Windows"):
        WindowsJobObject(_limits())


@pytest.mark.skipif(os.name != "nt", reason="requires Windows 11 Job Object APIs")
def test_windows_native_job_object_can_be_created_and_configured():
    # This verifies API setup only. Assignment/kill-on-close behavior requires
    # dedicated Windows integration tests with a suspended child process.
    with WindowsJobObject(_limits()):
        pass


def test_suspended_launcher_assigns_to_job_before_resume():
    from trusted_test_runner.windows_launcher import (
        WindowsSuspendedProcessLauncher,
        _CREATE_SUSPENDED,
        _ProcessInformation,
    )

    class LaunchApi(FakeKernel32):
        def __init__(self):
            super().__init__()
            self.fail_create = False
            self.fail_resume = False

        def CreateProcessW(self, application, command_line, process_attrs, thread_attrs,
                           inherit_handles, flags, environment, cwd, startup_ptr, process_ptr):
            self.calls.append(("create_process", application, flags, inherit_handles, cwd))
            if self.fail_create:
                return False
            info = ctypes.cast(process_ptr, ctypes.POINTER(_ProcessInformation)).contents
            info.hProcess = 5678
            info.hThread = 8765
            info.dwProcessId = 4321
            info.dwThreadId = 1234
            return True

        def ResumeThread(self, thread):
            self.calls.append(("resume", thread))
            return 0xFFFFFFFF if self.fail_resume else 1

        def TerminateProcess(self, process, code):
            self.calls.append(("terminate_process", process, code))
            return True

    api = LaunchApi()
    job = WindowsJobObject(_limits(), kernel32=api)
    launcher = WindowsSuspendedProcessLauncher(kernel32=api)
    process = launcher.launch(
        application=r"C:\Python\python.exe", arguments="-m pytest -q test_x.py::test_y",
        cwd=r"C:\trusted", job=job,
    )
    labels = [call[0] for call in api.calls]
    assert labels.index("create_process") < labels.index("assign") < labels.index("resume")
    create_call = next(call for call in api.calls if call[0] == "create_process")
    assert create_call[2] & _CREATE_SUSPENDED
    assert not create_call[2] & 0x01000000  # CREATE_BREAKAWAY_FROM_JOB must not be requested.
    assert create_call[3] is False
    assert process.process_id == 4321
    process.close()
    job.close()


def test_suspended_launcher_terminates_child_when_job_assignment_fails():
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher, _ProcessInformation

    class LaunchApi(FakeKernel32):
        def CreateProcessW(self, application, command_line, process_attrs, thread_attrs,
                           inherit_handles, flags, environment, cwd, startup_ptr, process_ptr):
            info = ctypes.cast(process_ptr, ctypes.POINTER(_ProcessInformation)).contents
            info.hProcess = 5678
            info.hThread = 8765
            info.dwProcessId = 4321
            return True

        def ResumeThread(self, thread):
            self.calls.append(("resume", thread))
            return 1

        def TerminateProcess(self, process, code):
            self.calls.append(("terminate_process", process, code))
            return True

    api = LaunchApi()
    api.fail_assign = True
    job = WindowsJobObject(_limits(), kernel32=api)
    launcher = WindowsSuspendedProcessLauncher(kernel32=api)
    with pytest.raises(WindowsJobObjectError):
        launcher.launch(application="python.exe", arguments="-m pytest", cwd="C:\\trusted", job=job)
    assert any(call[0] == "terminate_process" for call in api.calls)
    assert not any(call[0] == "resume" for call in api.calls)
    job.close()


def test_suspended_launcher_never_resumes_when_resume_fails_and_terminates_job():
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher, _ProcessInformation

    class LaunchApi(FakeKernel32):
        def CreateProcessW(self, application, command_line, process_attrs, thread_attrs,
                           inherit_handles, flags, environment, cwd, startup_ptr, process_ptr):
            info = ctypes.cast(process_ptr, ctypes.POINTER(_ProcessInformation)).contents
            info.hProcess = 5678
            info.hThread = 8765
            info.dwProcessId = 4321
            return True

        def ResumeThread(self, thread):
            self.calls.append(("resume", thread))
            return 0xFFFFFFFF

        def TerminateProcess(self, process, code):
            self.calls.append(("terminate_process", process, code))
            return True

    api = LaunchApi()
    job = WindowsJobObject(_limits(), kernel32=api)
    launcher = WindowsSuspendedProcessLauncher(kernel32=api)
    with pytest.raises(Exception, match="ResumeThread"):
        launcher.launch(application="python.exe", arguments="-m pytest", cwd="C:\\trusted", job=job)
    labels = [call[0] for call in api.calls]
    assert labels.index("assign") < labels.index("resume") < labels.index("terminate")
    job.close()


def test_suspended_launcher_rejects_non_job_object():
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher

    launcher = WindowsSuspendedProcessLauncher(kernel32=FakeKernel32())
    with pytest.raises(TypeError, match="WindowsJobObject"):
        launcher.launch(application="python.exe", arguments="", cwd="C:\\trusted", job=object())


def test_suspended_launcher_uses_restricted_token_before_job_assignment_and_resume():
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher, _ProcessInformation
    from trusted_test_runner.windows_token import WindowsRestrictedToken

    class RestrictedLaunchApi(FakeKernel32):
        def CreateProcessAsUserW(self, token, application, command_line, process_attrs, thread_attrs,
                                 inherit_handles, flags, environment, cwd, startup_ptr, process_ptr):
            self.calls.append(("create_restricted", token, flags, inherit_handles))
            info = ctypes.cast(process_ptr, ctypes.POINTER(_ProcessInformation)).contents
            info.hProcess, info.hThread = 5678, 8765
            info.dwProcessId, info.dwThreadId = 4321, 1234
            return True

        def ResumeThread(self, thread):
            self.calls.append(("resume", thread))
            return 1

        def TerminateProcess(self, process, code):
            self.calls.append(("terminate_process", process, code))
            return True

    api = RestrictedLaunchApi()
    job = WindowsJobObject(_limits(), kernel32=api)
    token = WindowsRestrictedToken(9999, api, lambda process_handle: api.calls.append(("verify_child", process_handle)))
    launcher = WindowsSuspendedProcessLauncher(kernel32=api, advapi32=api)
    process = launcher.launch(
        application=r"C:\Python\python.exe", arguments="-m pytest", cwd=r"C:\trusted",
        job=job, restricted_token=token,
    )
    labels = [call[0] for call in api.calls]
    assert labels.index("create_restricted") < labels.index("verify_child") < labels.index("assign") < labels.index("resume")
    create = next(call for call in api.calls if call[0] == "create_restricted")
    assert create[1] == 9999 and create[2] & 0x4 and create[3] is False
    process.close()
    token.close()
    job.close()


def test_launcher_rejects_closed_or_wrong_restricted_token():
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher
    from trusted_test_runner.windows_token import WindowsRestrictedToken

    api = FakeKernel32()
    job = WindowsJobObject(_limits(), kernel32=api)
    token = WindowsRestrictedToken(9999, api, lambda process_handle: None)
    token.close()
    launcher = WindowsSuspendedProcessLauncher(kernel32=api, advapi32=api)
    with pytest.raises(TypeError, match="open WindowsRestrictedToken"):
        launcher.launch(application="python.exe", arguments="", cwd="C:\\trusted", job=job,
                        restricted_token=token)
    job.close()


def test_suspended_launcher_redirects_output_with_handle_allowlist_and_enforces_aggregate_limit():
    import threading
    from trusted_test_runner.windows_launcher import (
        WindowsSuspendedProcessLauncher,
        _EXTENDED_STARTUPINFO_PRESENT,
        _STARTF_USESTDHANDLES,
        _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
        _ProcessInformation,
        _StartupInfoW,
    )
    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfile
    from trusted_test_runner.windows_token import WindowsRestrictedToken

    class PipeLaunchApi(FakeKernel32):
        def __init__(self):
            super().__init__()
            self.next_handle = 100
            self.resume_event = threading.Event()
            self.pipe_data = {}
            self.handle_allowlist = None
            self.startup_handles = None
            self.attribute_count = None
            self.updated_attributes = []

        def CreatePipe(self, read_ptr, write_ptr, security_attributes, size):
            read_handle, write_handle = self.next_handle, self.next_handle + 1
            self.next_handle += 2
            ctypes.cast(read_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = read_handle
            ctypes.cast(write_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = write_handle
            self.pipe_data[read_handle] = bytearray(b"0123456789" if len(self.pipe_data) == 1 else b"")
            self.calls.append(("create_pipe", read_handle, write_handle))
            return True

        def SetHandleInformation(self, handle, mask, flags):
            self.calls.append(("set_handle_info", handle, mask, flags))
            return True

        def InitializeProcThreadAttributeList(self, pointer, count, flags, size_ptr):
            self.attribute_count = count
            ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_size_t)).contents.value = 256
            return bool(pointer)

        def UpdateProcThreadAttribute(self, attribute_list, flags, attribute, value, size, previous, returned):
            self.calls.append(("update_attribute", attribute, size))
            self.updated_attributes.append(attribute)
            if attribute == _PROC_THREAD_ATTRIBUTE_HANDLE_LIST:
                count = size // ctypes.sizeof(ctypes.c_void_p)
                array = ctypes.cast(value, ctypes.POINTER(ctypes.c_void_p))
                self.handle_allowlist = tuple(array[index] for index in range(count))
            return True

        def DeleteProcThreadAttributeList(self, attribute_list):
            self.calls.append(("delete_attribute_list",))

        def CreateProcessW(self, application, command_line, process_attrs, thread_attrs,
                           inherit_handles, flags, environment, cwd, startup_ptr, process_ptr):
            startup = ctypes.cast(startup_ptr, ctypes.POINTER(_StartupInfoW)).contents
            self.startup_handles = (startup.dwFlags, startup.hStdInput, startup.hStdOutput, startup.hStdError)
            self.calls.append(("create_process_output", inherit_handles, flags))
            info = ctypes.cast(process_ptr, ctypes.POINTER(_ProcessInformation)).contents
            info.hProcess, info.hThread = 5678, 8765
            info.dwProcessId, info.dwThreadId = 4321, 1234
            return True

        def ReadFile(self, handle, buffer, size, bytes_read_ptr, overlapped):
            self.resume_event.wait(2)
            data = self.pipe_data[handle]
            chunk = bytes(data[: min(size, 1024)])
            del data[:len(chunk)]
            if not chunk:
                ctypes.cast(bytes_read_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 0
                return False
            ctypes.memmove(buffer, chunk, len(chunk))
            ctypes.cast(bytes_read_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = len(chunk)
            return True

        def GetLastError(self):
            return 109

        def CreateProcessAsUserW(self, token, application, command_line, process_attrs, thread_attrs,
                                 inherit_handles, flags, environment, cwd, startup_ptr, process_ptr):
            self.calls.append(("create_process_as_user_output", token, inherit_handles, flags))
            return self.CreateProcessW(
                application, command_line, process_attrs, thread_attrs, inherit_handles,
                flags, environment, cwd, startup_ptr, process_ptr,
            )

        def ResumeThread(self, thread):
            self.calls.append(("resume", thread))
            self.resume_event.set()
            return 1

        def WaitForSingleObject(self, handle, timeout):
            return 0

        def GetExitCodeProcess(self, handle, code_ptr):
            ctypes.cast(code_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 0
            return True

        def TerminateJobObject(self, job, code):
            self.calls.append(("terminate_job", job, code))
            return True

        def TerminateProcess(self, process, code):
            self.calls.append(("terminate_process", process, code))
            return True

    api = PipeLaunchApi()
    job = WindowsJobObject(_limits(), kernel32=api)
    profile = WindowsAppContainerProfile("pipe-test", ctypes.c_void_p(4321), object(), object())
    profile.verify_process = lambda process_handle, advapi: api.calls.append(("verify_appcontainer", process_handle))
    token = WindowsRestrictedToken(9999, api, lambda process_handle: api.calls.append(("verify_restricted", process_handle)))
    process = WindowsSuspendedProcessLauncher(kernel32=api, advapi32=api).launch(
        application=r"C:\Python\python.exe", arguments="-c pass", cwd=r"C:\workspace",
        job=job, restricted_token=token, appcontainer_profile=profile,
        capture_output=True, output_limit_bytes=4,
    )
    create = next(call for call in api.calls if call[0] == "create_process_as_user_output")
    assert create[1] == 9999 and create[2] is True
    assert create[3] & _EXTENDED_STARTUPINFO_PRESENT
    assert api.attribute_count == 2
    assert set(api.updated_attributes) == {_PROC_THREAD_ATTRIBUTE_HANDLE_LIST, _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES}
    assert len(api.handle_allowlist) == 3
    assert api.startup_handles[0] & _STARTF_USESTDHANDLES
    assert api.startup_handles[1:] == api.handle_allowlist
    # The parent-only pipe ends are explicitly made non-inheritable.
    inherit_changes = {call[1] for call in api.calls if call[0] == "set_handle_info" and call[2] == 1 and call[3] == 0}
    assert inherit_changes == {101, 102, 104}
    labels = [call[0] for call in api.calls]
    assert labels.index("create_process_as_user_output") < labels.index("verify_restricted")
    assert labels.index("verify_restricted") < labels.index("verify_appcontainer")
    assert labels.index("verify_appcontainer") < labels.index("assign") < labels.index("resume")
    # Parent closes its child-side copies before the first child instruction.
    resume_index = labels.index("resume")
    closed_before_resume = {call[1] for call in api.calls[:resume_index] if call[0] == "close"}
    assert {100, 101, 103, 105}.issubset(closed_before_resume)
    assert process.wait(1000) == 0
    assert process.output_limit_exceeded
    assert len(process.stdout) + len(process.stderr) == 4
    assert any(call[0] == "terminate_job" for call in api.calls)
    process.close()
    token.close()
    job.close()


def test_missing_query_information_api_fails_closed_and_closes_job():
    api = FakeKernel32()
    api.QueryInformationJobObject = None
    with pytest.raises(WindowsJobObjectError, match="unavailable"):
        WindowsJobObject(_limits(), kernel32=api)
    assert any(call[0] == "close" for call in api.calls)

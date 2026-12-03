import ctypes
import os

import pytest

from trusted_test_runner.windows_appcontainer import (
    WindowsAppContainerError,
    WindowsAppContainerProfile,
    WindowsAppContainerProfileFactory,
)


class FakeUserEnv:
    def __init__(self, hr=0, derive_hr=0, delete_hr=0):
        self.hr, self.derive_hr, self.delete_hr = hr, derive_hr, delete_hr
        self.calls = []

    def CreateAppContainerProfile(self, name, display, description, caps, count, out):
        self.calls.append(("create", name, caps, count))
        if self.hr >= 0:
            ctypes.cast(out, ctypes.POINTER(ctypes.c_void_p)).contents.value = 1234
        return self.hr

    def DeriveAppContainerSidFromAppContainerName(self, name, out):
        self.calls.append(("derive", name))
        if self.derive_hr >= 0:
            ctypes.cast(out, ctypes.POINTER(ctypes.c_void_p)).contents.value = 1234
        return self.derive_hr

    def DeleteAppContainerProfile(self, name):
        self.calls.append(("delete", name))
        return self.delete_hr



class FakeAdvapi:
    def __init__(self):
        self.calls = []

    def FreeSid(self, sid):
        self.calls.append(("free", sid))
        return None

    def EqualSid(self, left, right):
        self.calls.append(("equal_sid", left, right))
        return left == right


class FakeKernel:
    def __init__(self):
        self.calls = []

    def CloseHandle(self, handle):
        self.calls.append(("close_handle", handle))
        return True


@pytest.mark.parametrize("name", ["", "bad/name", "x" * 65, "bad\\name"])
def test_rejects_invalid_profile_names(name):
    factory = WindowsAppContainerProfileFactory(userenv=FakeUserEnv(), advapi32=FakeAdvapi(), kernel32=FakeKernel())
    with pytest.raises(ValueError):
        factory.create(name)


def test_creates_profile_with_zero_optional_capabilities():
    userenv, advapi, kernel = FakeUserEnv(), FakeAdvapi(), FakeKernel()
    profile = WindowsAppContainerProfileFactory(userenv=userenv, advapi32=advapi, kernel32=kernel).create("AgentTestSandbox")
    assert profile.sid.value == 1234
    assert userenv.calls == [("create", "AgentTestSandbox", None, 0)]
    profile.close()
    profile.close()
    assert userenv.calls == [("create", "AgentTestSandbox", None, 0), ("delete", "AgentTestSandbox")]
    assert len(advapi.calls) == 1 and advapi.calls[0][0] == "free" and advapi.calls[0][1].value == 1234


def test_existing_profile_uses_documented_sid_derivation_path():
    userenv = FakeUserEnv(hr=0x800700B7)
    profile = WindowsAppContainerProfileFactory(userenv=userenv, advapi32=FakeAdvapi(), kernel32=FakeKernel()).create("AgentTestSandbox")
    assert [call[0] for call in userenv.calls] == ["create", "derive"]
    profile.close()
    assert userenv.calls[-1] == ("delete", "AgentTestSandbox")


def test_profile_delete_failure_retains_sid_and_allows_retry():
    userenv = FakeUserEnv(delete_hr=0x80070005)
    advapi = FakeAdvapi()
    profile = WindowsAppContainerProfileFactory(
        userenv=userenv, advapi32=advapi, kernel32=FakeKernel()
    ).create("AgentDeleteRetry")
    with pytest.raises(WindowsAppContainerError, match="DeleteAppContainerProfile"):
        profile.close()
    assert profile.sid.value == 1234
    assert profile._closed is False
    userenv.delete_hr = 0
    profile.close()
    assert profile._closed is True
    assert [call[0] for call in userenv.calls].count("delete") == 2
    assert [call[0] for call in advapi.calls].count("free") == 1


def test_profile_creation_fails_closed_on_other_hresult():
    userenv = FakeUserEnv(hr=0x80070005)
    factory = WindowsAppContainerProfileFactory(userenv=userenv, advapi32=FakeAdvapi(), kernel32=FakeKernel())
    with pytest.raises(WindowsAppContainerError, match="HRESULT"):
        factory.create("AgentTestSandbox")


def test_native_factory_requires_windows_without_injected_apis():
    if os.name == "nt":
        pytest.skip("non-Windows guard test")
    with pytest.raises(OSError, match="only on Windows"):
        WindowsAppContainerProfileFactory()


def test_appcontainer_launcher_uses_extended_startup_and_verifies_before_job_and_resume():
    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfile
    from trusted_test_runner.windows_job import WindowsJobObject
    from trusted_test_runner.windows_launcher import (
        WindowsSuspendedProcessLauncher, _ProcessInformation,
        _CREATE_SUSPENDED, _CREATE_UNICODE_ENVIRONMENT, _EXTENDED_STARTUPINFO_PRESENT,
        _StartupInfoExW, _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    )

    class LaunchApi:
        def __init__(self):
            self.calls = []
            self.fail_update = False

        def InitializeProcThreadAttributeList(self, ptr, count, flags, size_ptr):
            self.calls.append(("init_attributes", bool(ptr), count))
            ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_size_t)).contents.value = 128
            return bool(ptr)

        def UpdateProcThreadAttribute(self, attr, flags, attribute, value, size, previous, returned):
            sec = ctypes.cast(value, ctypes.POINTER(__import__(
                "trusted_test_runner.windows_launcher", fromlist=["_SecurityCapabilities"]
            )._SecurityCapabilities)).contents
            self.calls.append(("update_attribute", attribute, sec.AppContainerSid, sec.CapabilityCount))
            return not self.fail_update

        def DeleteProcThreadAttributeList(self, attr):
            self.calls.append(("delete_attributes",))

        def CreateProcessW(self, application, command_line, process_attrs, thread_attrs,
                           inherit_handles, flags, environment, cwd, startup_ptr, process_ptr):
            startup = ctypes.cast(startup_ptr, ctypes.POINTER(_StartupInfoExW)).contents
            self.calls.append(("create_appcontainer", flags, inherit_handles, startup.StartupInfo.cb,
                               bool(startup.lpAttributeList)))
            info = ctypes.cast(process_ptr, ctypes.POINTER(_ProcessInformation)).contents
            info.hProcess, info.hThread = 5678, 8765
            info.dwProcessId, info.dwThreadId = 4321, 1234
            return True

        def AssignProcessToJobObject(self, job, process):
            self.calls.append(("assign", job, process))
            return True

        def ResumeThread(self, thread):
            self.calls.append(("resume", thread))
            return 1

        def TerminateProcess(self, process, code):
            self.calls.append(("terminate", process, code))
            return True

        def CloseHandle(self, handle):
            self.calls.append(("close", handle))
            return True

    api = LaunchApi()
    job = WindowsJobObject.__new__(WindowsJobObject)
    job.assign_process_handle = lambda process: api.calls.append(("assign", 123, process))
    profile = WindowsAppContainerProfile("test", ctypes.c_void_p(4321), FakeAdvapi(), FakeKernel())
    profile.verify_process = lambda process, advapi: api.calls.append(("verify_appcontainer", process))
    launcher = WindowsSuspendedProcessLauncher(kernel32=api, advapi32=api)
    process = launcher.launch(
        application=r"C:\Python\python.exe", arguments="-m pytest", cwd=r"C:\trusted",
        job=job, appcontainer_profile=profile,
    )
    labels = [call[0] for call in api.calls]
    assert labels.index("update_attribute") < labels.index("create_appcontainer")
    assert labels.index("create_appcontainer") < labels.index("verify_appcontainer") < labels.index("assign") < labels.index("resume")
    create = next(call for call in api.calls if call[0] == "create_appcontainer")
    assert create[1] & _CREATE_SUSPENDED
    assert create[1] & _EXTENDED_STARTUPINFO_PRESENT
    assert create[2] is False and create[4] is True
    update = next(call for call in api.calls if call[0] == "update_attribute")
    assert update[1] == _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
    assert update[2] == 4321 and update[3] == 0
    assert labels.count("delete_attributes") == 1
    process.close()


def test_appcontainer_child_verification_failure_terminates_without_resume():
    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfile, WindowsAppContainerError
    from trusted_test_runner.windows_job import WindowsJobObject
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher, _ProcessInformation

    class LaunchApi:
        def __init__(self): self.calls = []
        def InitializeProcThreadAttributeList(self, ptr, count, flags, size_ptr):
            ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_size_t)).contents.value = 64
            return bool(ptr)
        def UpdateProcThreadAttribute(self, *args): return True
        def DeleteProcThreadAttributeList(self, *args): self.calls.append(("delete_attrs",))
        def CreateProcessW(self, *args):
            self.calls.append(("create", args[5]))
            info = ctypes.cast(args[-1], ctypes.POINTER(_ProcessInformation)).contents
            info.hProcess, info.hThread, info.dwProcessId = 5678, 8765, 4321
            return True
        def AssignProcessToJobObject(self, *args): self.calls.append(("assign",)); return True
        def ResumeThread(self, *args): self.calls.append(("resume",)); return 1
        def TerminateProcess(self, *args): self.calls.append(("terminate",)); return True
        def CloseHandle(self, *args): return True

    api = LaunchApi()
    job = WindowsJobObject.__new__(WindowsJobObject)
    job.assign_process_handle = lambda process: api.calls.append(("assign",))
    profile = WindowsAppContainerProfile("test", ctypes.c_void_p(4321), FakeAdvapi(), FakeKernel())
    def reject_child(process, advapi):
        api.calls.append(("verify",))
        raise WindowsAppContainerError("child token is not AppContainer")
    profile.verify_process = reject_child
    launcher = WindowsSuspendedProcessLauncher(kernel32=api, advapi32=api)
    with pytest.raises(WindowsAppContainerError, match="not AppContainer"):
        launcher.launch(application="python.exe", arguments="", cwd="C:\\trusted", job=job,
                        appcontainer_profile=profile)
    labels = [call[0] for call in api.calls]
    assert labels.index("verify") < labels.index("terminate")
    assert "resume" not in labels and "assign" not in labels
    assert "delete_attrs" in labels


def test_combined_restricted_token_and_appcontainer_launch_verifies_both_before_resume():
    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfile
    from trusted_test_runner.windows_job import WindowsJobObject
    from trusted_test_runner.windows_launcher import (
        WindowsSuspendedProcessLauncher, _ProcessInformation,
        _CREATE_SUSPENDED, _CREATE_UNICODE_ENVIRONMENT, _EXTENDED_STARTUPINFO_PRESENT,
    )
    from trusted_test_runner.windows_token import WindowsRestrictedToken

    class CombinedLaunchApi:
        def __init__(self): self.calls = []
        def InitializeProcThreadAttributeList(self, ptr, count, flags, size_ptr):
            self.calls.append(("init_attributes", bool(ptr), count))
            ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_size_t)).contents.value = 128
            return bool(ptr)
        def UpdateProcThreadAttribute(self, attr, flags, attribute, value, size, previous, returned):
            self.calls.append(("update_attribute", attribute))
            return True
        def DeleteProcThreadAttributeList(self, attr): self.calls.append(("delete_attributes",))
        def CreateProcessAsUserW(self, token, application, command_line, process_attrs, thread_attrs,
                                 inherit_handles, flags, environment, cwd, startup_ptr, process_ptr):
            self.calls.append(("create_combined", token, flags, inherit_handles, environment))
            info = ctypes.cast(process_ptr, ctypes.POINTER(_ProcessInformation)).contents
            info.hProcess, info.hThread = 5678, 8765
            info.dwProcessId, info.dwThreadId = 4321, 1234
            return True
        def AssignProcessToJobObject(self, job, process): self.calls.append(("assign", process)); return True
        def ResumeThread(self, thread): self.calls.append(("resume", thread)); return 1
        def TerminateProcess(self, process, code): self.calls.append(("terminate", process)); return True
        def WaitForSingleObject(self, process, timeout): self.calls.append(("wait", process)); return 0
        def CloseHandle(self, handle): self.calls.append(("close", handle)); return True

    api = CombinedLaunchApi()
    job = WindowsJobObject.__new__(WindowsJobObject)
    job.assign_process_handle = lambda process: api.calls.append(("assign", process))
    profile = WindowsAppContainerProfile("test", ctypes.c_void_p(4321), FakeAdvapi(), FakeKernel())
    profile.verify_process = lambda process, advapi: api.calls.append(("verify_appcontainer", process))
    token = WindowsRestrictedToken(9999, api, lambda process: api.calls.append(("verify_restricted", process)))
    launcher = WindowsSuspendedProcessLauncher(kernel32=api, advapi32=api)

    process = launcher.launch(
        application="python.exe", arguments="-c pass", cwd="C:\\trusted", job=job,
        restricted_token=token, appcontainer_profile=profile,
        environment={"SYSTEMROOT": r"C:\Windows", "PYTHONPATH": r"C:\sandbox"},
    )
    labels = [call[0] for call in api.calls]
    create = next(call for call in api.calls if call[0] == "create_combined")
    assert create[1] == 9999 and create[2] & _CREATE_SUSPENDED
    assert create[2] & _EXTENDED_STARTUPINFO_PRESENT and create[3] is False
    assert create[2] & _CREATE_UNICODE_ENVIRONMENT and create[4] is not None
    assert labels.index("update_attribute") < labels.index("create_combined")
    assert labels.index("create_combined") < labels.index("verify_restricted")
    assert labels.index("verify_restricted") < labels.index("verify_appcontainer")
    assert labels.index("verify_appcontainer") < labels.index("assign") < labels.index("resume")
    assert labels.count("delete_attributes") == 1
    process.close()
    token.close()


def test_combined_launch_verification_failure_never_assigns_or_resumes():
    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfile, WindowsAppContainerError
    from trusted_test_runner.windows_job import WindowsJobObject
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher, _ProcessInformation
    from trusted_test_runner.windows_token import WindowsRestrictedToken

    class CombinedApi:
        def __init__(self): self.calls = []
        def InitializeProcThreadAttributeList(self, ptr, count, flags, size_ptr):
            ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_size_t)).contents.value = 64
            return bool(ptr)
        def UpdateProcThreadAttribute(self, *args): return True
        def DeleteProcThreadAttributeList(self, *args): self.calls.append(("delete_attrs",))
        def CreateProcessAsUserW(self, *args):
            self.calls.append(("create", args[6]))
            info = ctypes.cast(args[-1], ctypes.POINTER(_ProcessInformation)).contents
            info.hProcess, info.hThread, info.dwProcessId = 5678, 8765, 4321
            return True
        def AssignProcessToJobObject(self, *args): self.calls.append(("assign",)); return True
        def ResumeThread(self, *args): self.calls.append(("resume",)); return 1
        def TerminateProcess(self, *args): self.calls.append(("terminate",)); return True
        def WaitForSingleObject(self, *args): return 0
        def CloseHandle(self, *args): return True

    api = CombinedApi()
    job = WindowsJobObject.__new__(WindowsJobObject)
    job.assign_process_handle = lambda process: api.calls.append(("assign",))
    profile = WindowsAppContainerProfile("test", ctypes.c_void_p(4321), FakeAdvapi(), FakeKernel())
    profile.verify_process = lambda process, advapi: (_ for _ in ()).throw(WindowsAppContainerError("wrong AppContainer SID"))
    token = WindowsRestrictedToken(9999, api, lambda process: api.calls.append(("verify_restricted",)))
    launcher = WindowsSuspendedProcessLauncher(kernel32=api, advapi32=api)
    with pytest.raises(WindowsAppContainerError, match="wrong AppContainer SID"):
        launcher.launch(application="python.exe", arguments="", cwd="C:\\trusted", job=job,
                        restricted_token=token, appcontainer_profile=profile)
    labels = [call[0] for call in api.calls]
    assert labels.index("verify_restricted") < labels.index("terminate")
    assert "assign" not in labels and "resume" not in labels
    assert "delete_attrs" in labels


def test_filesystem_workspace_grants_package_sid_and_inherits_to_children(tmp_path):
    import ctypes
    from trusted_test_runner.windows_filesystem import (
        WindowsFilesystemSandbox, _WORKSPACE_ACCESS, _WORKSPACE_READ_EXECUTE,
        _SUB_CONTAINERS_AND_OBJECTS_INHERIT, _LABEL_SECURITY_INFORMATION,
        _WORK_LOW_INTEGRITY_SDDL,
    )

    class FilesystemApi:
        def __init__(self):
            self.calls = []
            self.pending_ace = None
            self.dacl_buffers = {}
            self.dacl_acl_pointers = {}
            self.next_acl_pointer = 777
            self.label_buffer = None
            self.equal_sid_result = True
            self.mutate_dacl_mask = False

        def GetFileAttributesW(self, path):
            return 0x10  # normal directory

        def GetVolumePathNameW(self, path, volume, size):
            volume.value = "C:\\"
            return True

        def GetDriveTypeW(self, volume): return 3

        def GetVolumeInformationW(self, volume, label, label_size, serial, max_component, flags, fs, fs_size):
            fs.value = "NTFS"
            return True

        def GetNamedSecurityInfoW(self, path, object_type, info, owner, group, dacl, sacl, sd):
            self.calls.append(("get_security", path, object_type, info))
            if info == 0x4 and path in self.dacl_buffers:
                ctypes.cast(dacl, ctypes.POINTER(ctypes.c_void_p)).contents.value = self.dacl_acl_pointers[path]
            elif info == 0x4 and dacl:
                ctypes.cast(dacl, ctypes.POINTER(ctypes.c_void_p)).contents.value = 111
            if info == _LABEL_SECURITY_INFORMATION:
                ctypes.cast(sd, ctypes.POINTER(ctypes.c_void_p)).contents.value = 666
            else:
                ctypes.cast(sd, ctypes.POINTER(ctypes.c_void_p)).contents.value = 222
            return 0

        def SetEntriesInAclW(self, count, entries, old_acl, new_acl):
            entry = ctypes.cast(entries, ctypes.POINTER(
                __import__("trusted_test_runner.windows_filesystem", fromlist=["_ExplicitAccessW"])._ExplicitAccessW
            )).contents
            self.pending_ace = (entry.grfAccessPermissions, entry.grfInheritance, entry.Trustee.ptstrName)
            self.calls.append(("merge_acl", count, entry.grfAccessPermissions, entry.grfInheritance,
                               entry.Trustee.ptstrName, old_acl))
            ctypes.cast(new_acl, ctypes.POINTER(ctypes.c_void_p)).contents.value = 333
            return 0

        def SetNamedSecurityInfoW(self, path, object_type, info, owner, group, dacl, sacl):
            self.calls.append(("set_security", path, object_type, info, dacl, sacl))
            if info == 0x4:
                from trusted_test_runner.windows_filesystem import _AceHeader
                access, inheritance, trustee_sid = self.pending_ace
                buffer = ctypes.create_string_buffer(24)
                header = ctypes.cast(buffer, ctypes.POINTER(_AceHeader)).contents
                header.AceType, header.AceFlags, header.AceSize = 0, inheritance, 24
                ctypes.cast(ctypes.addressof(buffer) + 4, ctypes.POINTER(ctypes.c_uint32)).contents.value = access
                self.dacl_buffers[path] = buffer
                self.dacl_acl_pointers[path] = self.next_acl_pointer
                self.next_acl_pointer += 1
            return 0

        def ConvertStringSecurityDescriptorToSecurityDescriptorW(self, sddl, revision, descriptor_ptr, size_ptr):
            from trusted_test_runner.windows_filesystem import _AceHeader
            self.calls.append(("convert_sddl", sddl, revision))
            ctypes.cast(descriptor_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 444
            ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 64
            self.label_buffer = ctypes.create_string_buffer(24)
            header = ctypes.cast(self.label_buffer, ctypes.POINTER(_AceHeader)).contents
            header.AceType, header.AceFlags, header.AceSize = 0x11, 0x03, 24
            ctypes.cast(ctypes.addressof(self.label_buffer) + 4, ctypes.POINTER(ctypes.c_uint32)).contents.value = 1
            return True

        def GetSecurityDescriptorSacl(self, descriptor, present_ptr, sacl_ptr, defaulted_ptr):
            ctypes.cast(present_ptr, ctypes.POINTER(ctypes.c_int)).contents.value = 1
            ctypes.cast(sacl_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 555
            ctypes.cast(defaulted_ptr, ctypes.POINTER(ctypes.c_int)).contents.value = 0
            return True

        def GetAclInformation(self, acl, info_ptr, size, info_class):
            ctypes.cast(info_ptr, ctypes.POINTER(
                __import__("trusted_test_runner.windows_filesystem", fromlist=["_AclSizeInformation"])._AclSizeInformation
            )).contents.AceCount = 1
            return True

        def GetAce(self, acl, index, ace_ptr):
            value = ctypes.cast(acl, ctypes.c_void_p).value
            if value == 555:
                buffer = self.label_buffer
            else:
                path = next(path for path, acl_pointer in self.dacl_acl_pointers.items() if acl_pointer == value)
                buffer = self.dacl_buffers[path]
                if self.mutate_dacl_mask:
                    ctypes.cast(ctypes.addressof(buffer) + 4, ctypes.POINTER(ctypes.c_uint32)).contents.value ^= 0x1
            ctypes.cast(ace_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = ctypes.addressof(buffer)
            return True

        def EqualSid(self, left, right):
            return self.equal_sid_result and bool(left and right)

        def LocalFree(self, pointer):
            self.calls.append(("local_free", pointer.value if hasattr(pointer, "value") else pointer))
            return None

    advapi, kernel = FilesystemApi(), FilesystemApi()
    sandbox = WindowsFilesystemSandbox(advapi32=advapi, kernel32=kernel)
    workspace = sandbox.create_workspace(str(tmp_path), ctypes.c_void_p(9876))
    assert workspace.package_sid.value == 9876
    merges = [call for call in advapi.calls if call[0] == "merge_acl"]
    assert len(merges) == 2
    assert all(call[1] == 1 for call in merges)
    assert merges[0][2] == _WORKSPACE_READ_EXECUTE
    assert merges[0][3] == _SUB_CONTAINERS_AND_OBJECTS_INHERIT
    assert merges[1][2] == _WORKSPACE_ACCESS
    assert merges[1][3] == _SUB_CONTAINERS_AND_OBJECTS_INHERIT
    assert all(call[4] == 9876 for call in merges)
    assert workspace.work_path == str(__import__("pathlib").Path(workspace.path) / "work")
    assert len(workspace.verification_evidence) == 3
    assert "DACL" in workspace.verification_evidence[0]
    assert "DACL" in workspace.verification_evidence[1]
    assert "Low IL" in workspace.verification_evidence[2]
    assert any(call[0] == "set_security" and call[3] == _LABEL_SECURITY_INFORMATION for call in advapi.calls)
    assert ("convert_sddl", _WORK_LOW_INTEGRITY_SDDL, 1) in advapi.calls
    workspace.close()


def test_filesystem_workspace_fails_closed_for_non_ntfs_and_acl_errors(tmp_path):
    import ctypes
    from trusted_test_runner.windows_filesystem import WindowsFilesystemSandbox, WindowsFilesystemIsolationError

    class Api:
        def __init__(self, filesystem="FAT32", set_status=0):
            self.filesystem, self.set_status = filesystem, set_status
        def GetFileAttributesW(self, path): return 0x10
        def GetVolumePathNameW(self, path, volume, size): volume.value = "C:\\"; return True
        def GetDriveTypeW(self, volume): return 3
        def GetVolumeInformationW(self, volume, label, label_size, serial, max_component, flags, fs, fs_size):
            fs.value = self.filesystem; return True
        def GetNamedSecurityInfoW(self, path, object_type, info, owner, group, old_acl, sacl, sd):
            ctypes.cast(old_acl, ctypes.POINTER(ctypes.c_void_p)).contents.value = 111
            ctypes.cast(sd, ctypes.POINTER(ctypes.c_void_p)).contents.value = 222
            return 0
        def SetEntriesInAclW(self, count, entries, old_acl, new_acl):
            ctypes.cast(new_acl, ctypes.POINTER(ctypes.c_void_p)).contents.value = 333
            return 0
        def SetNamedSecurityInfoW(self, *args): return self.set_status
        def LocalFree(self, pointer): return None

    non_ntfs = WindowsFilesystemSandbox(advapi32=Api(), kernel32=Api())
    with pytest.raises(WindowsFilesystemIsolationError, match="NTFS"):
        non_ntfs.create_workspace(str(tmp_path), ctypes.c_void_p(123))

    api = Api(filesystem="NTFS", set_status=5)
    failing_acl = WindowsFilesystemSandbox(advapi32=api, kernel32=api)
    with pytest.raises(WindowsFilesystemIsolationError, match="SetNamedSecurityInfoW"):
        failing_acl.create_workspace(str(tmp_path), ctypes.c_void_p(123))


def test_filesystem_workspace_rejects_unc_parent():
    from trusted_test_runner.windows_filesystem import WindowsFilesystemSandbox, WindowsFilesystemIsolationError
    sandbox = WindowsFilesystemSandbox(advapi32=object(), kernel32=object())
    with pytest.raises(WindowsFilesystemIsolationError, match="UNC"):
        sandbox._validate_local_ntfs_directory(r"\\server\share\workspace")


def test_launcher_rejects_workspace_sid_mismatch_before_process_creation(tmp_path):
    import ctypes
    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfile
    from trusted_test_runner.windows_filesystem import WindowsFilesystemWorkspace
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher
    from trusted_test_runner.windows_job import WindowsJobObject

    class Kernel:
        def EqualSid(self, left, right): return left == right
    profile = WindowsAppContainerProfile("profile", ctypes.c_void_p(111), FakeAdvapi(), Kernel())
    work_path = tmp_path / "work"
    work_path.mkdir()
    workspace = WindowsFilesystemWorkspace(str(tmp_path), ctypes.c_void_p(222), FakeAdvapi(), Kernel(), str(work_path))
    launcher = WindowsSuspendedProcessLauncher(kernel32=object(), advapi32=object())
    job = WindowsJobObject.__new__(WindowsJobObject)
    with pytest.raises(ValueError, match="does not match"):
        launcher.launch(
            application="python.exe", arguments="", cwd=str(work_path), job=job,
            appcontainer_profile=profile, filesystem_workspace=workspace,
        )



def test_launcher_rejects_readonly_workspace_root_as_cwd(tmp_path):
    import ctypes
    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfile
    from trusted_test_runner.windows_filesystem import WindowsFilesystemWorkspace
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher
    from trusted_test_runner.windows_job import WindowsJobObject

    class Kernel:
        def EqualSid(self, left, right): return left == right

    work_path = tmp_path / "work"
    work_path.mkdir()
    profile = WindowsAppContainerProfile("profile", ctypes.c_void_p(111), FakeAdvapi(), Kernel())
    workspace = WindowsFilesystemWorkspace(str(tmp_path), ctypes.c_void_p(111), FakeAdvapi(), Kernel(), str(work_path))
    job = WindowsJobObject.__new__(WindowsJobObject)
    launcher = WindowsSuspendedProcessLauncher(kernel32=object(), advapi32=object())
    with pytest.raises(ValueError, match="writable workspace execution path"):
        launcher.launch(
            application="python.exe", arguments="", cwd=str(tmp_path), job=job,
            appcontainer_profile=profile, filesystem_workspace=workspace,
        )

def test_appcontainer_free_sid_failure_retains_sid_and_allows_retry():
    class RetryFreeSid(FakeAdvapi):
        def __init__(self):
            super().__init__()
            self.fail_once = True
        def FreeSid(self, sid):
            self.calls.append(("free", sid))
            if self.fail_once:
                self.fail_once = False
                return 1  # FreeSid returns non-NULL on failure.
            return None

    advapi = RetryFreeSid()
    profile = WindowsAppContainerProfile("retry", ctypes.c_void_p(1234), advapi, FakeKernel())
    with pytest.raises(WindowsAppContainerError, match="FreeSid"):
        profile.close()
    assert profile.sid.value == 1234
    assert profile._closed is False
    profile.close()
    assert profile.sid is None
    assert profile._closed is True


def test_workspace_close_reports_preserved_nonempty_output(tmp_path):
    import ctypes
    from trusted_test_runner.windows_filesystem import WindowsFilesystemWorkspace

    workspace_path = tmp_path / "workspace"
    workspace_path.mkdir()
    (workspace_path / "result.txt").write_text("preserve", encoding="utf-8")
    workspace = WindowsFilesystemWorkspace(str(workspace_path), ctypes.c_void_p(1), FakeAdvapi(), FakeKernel())
    workspace.close()
    assert workspace.cleanup_pending is True
    assert workspace._closed is True
    assert (workspace_path / "result.txt").read_text(encoding="utf-8") == "preserve"


def test_workspace_close_surfaces_unexpected_cleanup_failure_and_can_retry(tmp_path, monkeypatch):
    import ctypes
    from trusted_test_runner.windows_filesystem import WindowsFilesystemWorkspace, WindowsFilesystemIsolationError

    workspace_path = tmp_path / "workspace-retry"
    workspace_path.mkdir()
    workspace = WindowsFilesystemWorkspace(str(workspace_path), ctypes.c_void_p(1), FakeAdvapi(), FakeKernel())
    real_rmdir = __import__("os").rmdir
    attempts = {"count": 0}

    def fail_once(path):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise PermissionError("simulated access denied")
        return real_rmdir(path)

    monkeypatch.setattr("trusted_test_runner.windows_filesystem.os.rmdir", fail_once)
    with pytest.raises(WindowsFilesystemIsolationError, match="cleanup failed"):
        workspace.close()
    assert workspace._closed is False
    workspace.close()
    assert workspace._closed is True
    assert not workspace_path.exists()


def test_appcontainer_child_token_handle_close_failure_is_reported():
    import ctypes
    from ctypes import wintypes

    class TokenAPI:
        def __init__(self, integrity_rid=0x1000):
            self.integrity_sid = ctypes.create_string_buffer(
                bytes((1, 1, 0, 0, 0, 0, 0, 16)) + integrity_rid.to_bytes(4, "little")
            )
        def EqualSid(self, left, right): return True
        def OpenProcessToken(self, process, access, output):
            ctypes.cast(output, ctypes.POINTER(wintypes.HANDLE)).contents.value = 456
            return True
        def GetTokenInformation(self, token, info_class, buffer, size, needed):
            needed_ptr = ctypes.cast(needed, ctypes.POINTER(wintypes.DWORD))
            if info_class == 31:
                needed_ptr.contents.value = ctypes.sizeof(ctypes.c_void_p)
                if buffer:
                    ctypes.memmove(buffer, ctypes.byref(ctypes.c_void_p(1234)), ctypes.sizeof(ctypes.c_void_p))
                    return True
            elif info_class == 30:
                needed_ptr.contents.value = ctypes.sizeof(wintypes.DWORD)
                if buffer:
                    ctypes.memmove(buffer, ctypes.byref(wintypes.DWORD(0)), ctypes.sizeof(wintypes.DWORD))
                    return True
            elif info_class == 25:
                needed_ptr.contents.value = ctypes.sizeof(ctypes.c_void_p) + 8
                if buffer:
                    sid_pointer = ctypes.c_void_p(ctypes.addressof(self.integrity_sid))
                    ctypes.memmove(buffer, ctypes.byref(sid_pointer), ctypes.sizeof(sid_pointer))
                    return True
            return False

    class KernelAPI(FakeKernel):
        def CloseHandle(self, handle):
            self.calls.append(("close_handle", handle))
            return False

    profile = WindowsAppContainerProfile("verify", ctypes.c_void_p(1234), FakeAdvapi(), KernelAPI())
    profile._query_token = lambda advapi, token, info_class, output: setattr(output, "value", 1)
    with pytest.raises(WindowsAppContainerError, match=r"CloseHandle\(child token\)"):
        profile.verify_process(789, TokenAPI())

    medium_profile = WindowsAppContainerProfile(
        "verify-medium", ctypes.c_void_p(1234), FakeAdvapi(), FakeKernel()
    )
    medium_profile._query_token = lambda advapi, token, info_class, output: setattr(output, "value", 1)
    with pytest.raises(WindowsAppContainerError, match="integrity level is not Low"):
        medium_profile.verify_process(789, TokenAPI(integrity_rid=0x2000))


def test_filesystem_dacl_readback_mismatch_fails_closed(tmp_path):
    import ctypes
    from trusted_test_runner.windows_filesystem import WindowsFilesystemSandbox, WindowsFilesystemIsolationError

    class FilesystemApi:
        def __init__(self):
            self.pending_ace = None
            self.dacl_buffers = {}
            self.dacl_acl_pointers = {}
            self.next_acl_pointer = 777
            self.label_buffer = None
            self.mutate_dacl_mask = True
        def GetFileAttributesW(self, path): return 0x10
        def GetNamedSecurityInfoW(self, path, object_type, info, owner, group, dacl, sacl, sd):
            if info == 0x4 and path in self.dacl_buffers:
                ctypes.cast(dacl, ctypes.POINTER(ctypes.c_void_p)).contents.value = self.dacl_acl_pointers[path]
            elif info == 0x4 and dacl:
                ctypes.cast(dacl, ctypes.POINTER(ctypes.c_void_p)).contents.value = 111
            ctypes.cast(sd, ctypes.POINTER(ctypes.c_void_p)).contents.value = 222
            return 0
        def SetEntriesInAclW(self, count, entries, old_acl, new_acl):
            from trusted_test_runner.windows_filesystem import _ExplicitAccessW
            entry = ctypes.cast(entries, ctypes.POINTER(_ExplicitAccessW)).contents
            self.pending_ace = (entry.grfAccessPermissions, entry.grfInheritance)
            ctypes.cast(new_acl, ctypes.POINTER(ctypes.c_void_p)).contents.value = 333
            return 0
        def SetNamedSecurityInfoW(self, path, object_type, info, owner, group, dacl, sacl):
            if info == 0x4:
                from trusted_test_runner.windows_filesystem import _AceHeader
                access, inheritance = self.pending_ace
                buffer = ctypes.create_string_buffer(24)
                header = ctypes.cast(buffer, ctypes.POINTER(_AceHeader)).contents
                header.AceType, header.AceFlags, header.AceSize = 0, inheritance, 24
                ctypes.cast(ctypes.addressof(buffer) + 4, ctypes.POINTER(ctypes.c_uint32)).contents.value = access
                self.dacl_buffers[path] = buffer
                self.dacl_acl_pointers[path] = self.next_acl_pointer
                self.next_acl_pointer += 1
            return 0
        def GetAclInformation(self, acl, info_ptr, size, info_class):
            from trusted_test_runner.windows_filesystem import _AclSizeInformation
            ctypes.cast(info_ptr, ctypes.POINTER(_AclSizeInformation)).contents.AceCount = 1
            return True
        def GetAce(self, acl, index, ace_ptr):
            value = ctypes.cast(acl, ctypes.c_void_p).value
            path = next(path for path, pointer in self.dacl_acl_pointers.items() if pointer == value)
            buffer = self.dacl_buffers[path]
            if self.mutate_dacl_mask:
                ctypes.cast(ctypes.addressof(buffer) + 4, ctypes.POINTER(ctypes.c_uint32)).contents.value ^= 1
            ctypes.cast(ace_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = ctypes.addressof(buffer)
            return True
        def EqualSid(self, left, right): return True
        def LocalFree(self, pointer): return None

    class KernelApi:
        def GetFileAttributesW(self, path): return 0x10
        def GetVolumePathNameW(self, path, volume, length):
            volume.value = "C:\\"
            return True
        def GetDriveTypeW(self, volume): return 3
        def GetVolumeInformationW(self, volume, label, label_size, serial, max_component, flags, fs_name, fs_size):
            fs_name.value = "NTFS"
            return True
        def LocalFree(self, pointer): return None

    advapi = FilesystemApi()
    sandbox = WindowsFilesystemSandbox(advapi32=advapi, kernel32=KernelApi())
    with pytest.raises(WindowsFilesystemIsolationError, match="Explicit Package SID allow ACE"):
        sandbox.create_workspace(str(tmp_path), ctypes.c_void_p(1234))
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(
    os.name != "nt" or os.environ.get("RUN_WINDOWS_NATIVE_ISOLATION") != "1",
    reason="Native Windows isolation test is opt-in and environment-dependent",
)
def test_windows_native_combined_restricted_token_and_appcontainer_launch():
    """Exercise the combined creation path against the Windows kernel."""
    import sys
    import uuid
    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfileFactory
    from trusted_test_runner.windows_job import WindowsJobLimits, WindowsJobObject
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher
    from trusted_test_runner.windows_token import WindowsRestrictedTokenFactory

    profile = WindowsAppContainerProfileFactory().create(
        f"AgentCombined-{uuid.uuid4().hex[:12]}"
    )
    token = None
    job = None
    process = None
    try:
        token = WindowsRestrictedTokenFactory().create()
        job = WindowsJobObject(WindowsJobLimits(
            memory_limit_bytes=512 * 1024 * 1024,
            max_processes=4,
            cpu_rate_percent=50,
        ))
        process = WindowsSuspendedProcessLauncher().launch(
            application=sys._base_executable,
            arguments='-c "import sys; sys.exit(0)"',
            cwd=os.path.dirname(sys._base_executable),
            job=job,
            restricted_token=token,
            appcontainer_profile=profile,
        )
        assert process.wait(15000) == 0
    finally:
        cleanup_errors = []
        job_empty = job is None
        if job is not None:
            try:
                job_empty = job.wait_until_empty(5_000)
                if not job_empty:
                    job.terminate(0xE105)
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
        if token is not None:
            try:
                token.close()
            except Exception as error:
                cleanup_errors.append(f"Restricted Token cleanup: {error!r}")
        if job_empty:
            try:
                profile.close()
            except Exception as error:
                cleanup_errors.append(f"AppContainer profile cleanup: {error!r}")
        else:
            cleanup_errors.append("AppContainer profile retained because process-tree exit is unverified")
        if cleanup_errors:
            raise AssertionError(f"Combined-launch native cleanup failed: {cleanup_errors!r}")


def test_launcher_builds_sorted_explicit_unicode_environment_block():
    import ctypes
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher

    storage, pointer = WindowsSuspendedProcessLauncher._build_environment_block({"ZED": "last", "Path": "C:\\bin", "SYSTEMROOT": "C:\\Windows"})
    assert storage is not None and pointer is not None
    raw = ctypes.wstring_at(pointer, len(storage))
    assert raw.startswith("Path=C:\\bin\x00SYSTEMROOT=C:\\Windows\x00ZED=last\x00\x00")


@pytest.mark.parametrize("environment", [
    {"": "x"}, {"BAD=KEY": "x"}, {"A": "x\x00y"}, {"A": "1", "a": "2"},
    {"A": 1},
])
def test_launcher_rejects_unsafe_environment_entries(environment):
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher
    with pytest.raises((TypeError, ValueError)):
        WindowsSuspendedProcessLauncher._build_environment_block(environment)


def test_filesystem_workspace_fails_closed_if_writable_subtree_acl_cannot_be_applied(tmp_path):
    import ctypes
    from trusted_test_runner.windows_filesystem import WindowsFilesystemSandbox, WindowsFilesystemIsolationError

    class Api:
        def __init__(self):
            self.set_calls = 0
        def GetFileAttributesW(self, path): return 0x10
        def GetVolumePathNameW(self, path, volume, size): volume.value = "C:\\"; return True
        def GetDriveTypeW(self, volume): return 3
        def GetVolumeInformationW(self, volume, label, label_size, serial, max_component, flags, fs, fs_size):
            fs.value = "NTFS"; return True
        def GetNamedSecurityInfoW(self, path, object_type, info, owner, group, old_acl, sacl, sd):
            ctypes.cast(old_acl, ctypes.POINTER(ctypes.c_void_p)).contents.value = 111
            ctypes.cast(sd, ctypes.POINTER(ctypes.c_void_p)).contents.value = 222
            return 0
        def SetEntriesInAclW(self, count, entries, old_acl, new_acl):
            ctypes.cast(new_acl, ctypes.POINTER(ctypes.c_void_p)).contents.value = 333
            return 0
        def SetNamedSecurityInfoW(self, *args):
            self.set_calls += 1
            return 5
        def LocalFree(self, pointer): return None

    api = Api()
    sandbox = WindowsFilesystemSandbox(advapi32=api, kernel32=api)
    with pytest.raises(WindowsFilesystemIsolationError, match="SetNamedSecurityInfoW"):
        sandbox.create_workspace(str(tmp_path), ctypes.c_void_p(4567))
    assert list(tmp_path.iterdir()) == []


def test_filesystem_workspace_fails_closed_if_low_integrity_label_cannot_be_set(tmp_path):
    import ctypes
    from trusted_test_runner.windows_filesystem import WindowsFilesystemSandbox, WindowsFilesystemIsolationError

    class Api:
        def __init__(self):
            self.set_calls = []
        def SetNamedSecurityInfoW(self, path, object_type, info, owner, group, dacl, sacl):
            self.set_calls.append((path, info))
            return 5
        def ConvertStringSecurityDescriptorToSecurityDescriptorW(self, sddl, revision, descriptor_ptr, size_ptr):
            ctypes.cast(descriptor_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 444
            ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 64
            return True
        def GetSecurityDescriptorSacl(self, descriptor, present_ptr, sacl_ptr, defaulted_ptr):
            ctypes.cast(present_ptr, ctypes.POINTER(ctypes.c_int)).contents.value = 1
            ctypes.cast(sacl_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 555
            ctypes.cast(defaulted_ptr, ctypes.POINTER(ctypes.c_int)).contents.value = 0
            return True
        def LocalFree(self, pointer): return None

    api = Api()
    sandbox = WindowsFilesystemSandbox(advapi32=api, kernel32=api)
    with pytest.raises(WindowsFilesystemIsolationError, match="LABEL_SECURITY_INFORMATION"):
        sandbox._apply_low_integrity_label(str(tmp_path / "work"))
    assert len(api.set_calls) == 1


def test_workspace_cleanup_tree_removes_nested_files_without_following_symlinks(tmp_path):
    from pathlib import Path
    from trusted_test_runner.windows_filesystem import WindowsFilesystemWorkspace

    workspace_path = tmp_path / "workspace-clean"
    work_path = workspace_path / "work"
    nested = work_path / "nested"
    nested.mkdir(parents=True)
    (workspace_path / "runtime.py").write_text("runtime", encoding="utf-8")
    (nested / "output.txt").write_text("output", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_secret = outside / "secret.txt"
    outside_secret.write_text("must survive", encoding="utf-8")
    try:
        (nested / "outside-link").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this platform")

    workspace = WindowsFilesystemWorkspace(
        str(workspace_path), ctypes.c_void_p(1), FakeAdvapi(), FakeKernel(), str(work_path)
    )
    workspace.cleanup_tree()

    assert workspace._closed is True
    assert not workspace_path.exists()
    assert outside_secret.read_text(encoding="utf-8") == "must survive"


def test_workspace_cleanup_tree_surfaces_failures_and_can_retry(tmp_path, monkeypatch):
    import os
    from trusted_test_runner.windows_filesystem import WindowsFilesystemWorkspace, WindowsFilesystemIsolationError

    workspace_path = tmp_path / "workspace-clean-retry"
    workspace_path.mkdir()
    work_path = workspace_path / "work"
    work_path.mkdir()
    target = work_path / "output.txt"
    target.write_text("output", encoding="utf-8")
    workspace = WindowsFilesystemWorkspace(
        str(workspace_path), ctypes.c_void_p(1), FakeAdvapi(), FakeKernel(), str(work_path)
    )
    original_unlink = os.unlink

    def fail_target(path, *args, **kwargs):
        if str(path) == str(target):
            raise PermissionError("simulated delete denial")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", fail_target)
    with pytest.raises(WindowsFilesystemIsolationError, match="recursive cleanup failed"):
        workspace.cleanup_tree()
    assert workspace._closed is False
    assert workspace.cleanup_pending is True
    assert target.exists()

    monkeypatch.setattr(os, "unlink", original_unlink)
    workspace.cleanup_tree()
    assert workspace._closed is True
    assert not workspace_path.exists()


def test_appcontainer_capability_query_failure_with_zero_length_fails_closed():
    import ctypes
    from ctypes import wintypes
    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfile, WindowsAppContainerError

    class TokenAPI:
        def EqualSid(self, left, right): return True
        def OpenProcessToken(self, process, access, output):
            ctypes.cast(output, ctypes.POINTER(wintypes.HANDLE)).contents.value = 456
            return True
        def GetTokenInformation(self, token, info_class, buffer, size, needed):
            needed_ptr = ctypes.cast(needed, ctypes.POINTER(wintypes.DWORD))
            if info_class == 31:
                needed_ptr.contents.value = ctypes.sizeof(ctypes.c_void_p)
                if buffer:
                    ctypes.memmove(buffer, ctypes.byref(ctypes.c_void_p(1234)), ctypes.sizeof(ctypes.c_void_p))
                    return True
            elif info_class == 30:
                needed_ptr.contents.value = 0
            return False

    kernel = FakeKernel()
    profile = WindowsAppContainerProfile("verify", ctypes.c_void_p(1234), FakeAdvapi(), kernel)
    profile._query_token = lambda advapi, token, info_class, output: setattr(output, "value", 1)
    with pytest.raises(WindowsAppContainerError, match="TokenCapabilities size query failed"):
        profile.verify_process(789, TokenAPI())
    assert kernel.calls[-1][0] == "close_handle"
    assert kernel.calls[-1][1].value == 456


def test_filesystem_workspace_rejects_reparse_point_in_parent_component(tmp_path):
    from trusted_test_runner.windows_filesystem import WindowsFilesystemSandbox, WindowsFilesystemIsolationError

    parent = tmp_path / "safe" / "workspace"
    parent.mkdir(parents=True)
    reparse_parent = str(parent.parent)

    class KernelApi:
        def GetFileAttributesW(self, path):
            return 0x410 if str(path) == reparse_parent else 0x10

    sandbox = WindowsFilesystemSandbox(advapi32=object(), kernel32=KernelApi())
    with pytest.raises(WindowsFilesystemIsolationError, match="Reparse-point workspace parent components"):
        sandbox._validate_local_ntfs_directory(str(parent))


def test_profile_free_sid_retry_does_not_delete_profile_twice():
    class RetryFreeSid(FakeAdvapi):
        def __init__(self):
            super().__init__()
            self.fail_once = True
        def FreeSid(self, sid):
            self.calls.append(("free", sid))
            if self.fail_once:
                self.fail_once = False
                return 1
            return None

    userenv = FakeUserEnv()
    advapi = RetryFreeSid()
    profile = WindowsAppContainerProfileFactory(
        userenv=userenv, advapi32=advapi, kernel32=FakeKernel()
    ).create("AgentFreeSidRetry")
    with pytest.raises(WindowsAppContainerError, match="FreeSid"):
        profile.close()
    assert profile._profile_deleted is True
    profile.close()
    assert [call[0] for call in userenv.calls].count("delete") == 1
    assert [call[0] for call in advapi.calls].count("free") == 2


def test_failed_profile_creation_retries_sid_cleanup_when_freesid_fails():
    class RetryFreeSid(FakeAdvapi):
        def __init__(self):
            super().__init__()
            self.fail_once = True
        def FreeSid(self, sid):
            self.calls.append(("free", sid))
            if self.fail_once:
                self.fail_once = False
                return 1
            return None

    advapi = RetryFreeSid()
    factory = WindowsAppContainerProfileFactory(
        userenv=FakeUserEnv(hr=0x80070005), advapi32=advapi, kernel32=FakeKernel()
    )
    with pytest.raises(WindowsAppContainerError, match="HRESULT") as exc_info:
        factory.create("AgentFailedCreate")
    assert exc_info.value.unclosed_appcontainer_sid.value == 1234
    assert exc_info.value.cleanup_advapi32 is advapi
    assert advapi.FreeSid(exc_info.value.unclosed_appcontainer_sid) is None

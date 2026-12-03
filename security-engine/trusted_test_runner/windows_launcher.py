"""Create Windows test processes suspended and assign them before execution.

Supports baseline, Restricted Token, AppContainer, and combined Restricted
Token + AppContainer launch paths. The combined path uses CreateProcessAsUserW
with STARTUPINFOEX security capabilities; native Windows validation remains
required before claiming the combined isolation contract is verified.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import os
from typing import Any, Mapping

from .windows_job import WindowsJobObject, WindowsJobObjectError
from .windows_pipes import WindowsPipeOutputCapture, WindowsPipeCaptureError

_CREATE_SUSPENDED = 0x00000004
_EXTENDED_STARTUPINFO_PRESENT = 0x00080000
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
_PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
_STARTF_USESTDHANDLES = 0x00000100
_HANDLE_FLAG_INHERIT = 0x00000001
_WAIT_OBJECT_0 = 0x00000000
_WAIT_TIMEOUT = 0x00000102
_WAIT_FAILED = 0xFFFFFFFF
_STILL_ACTIVE = 259


class _StartupInfoW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_ubyte)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _SecurityCapabilities(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", ctypes.c_void_p),
        ("Capabilities", ctypes.c_void_p),
        ("CapabilityCount", wintypes.DWORD),
        ("Reserved", wintypes.DWORD),
    ]


class _StartupInfoExW(ctypes.Structure):
    _fields_ = [
        ("StartupInfo", _StartupInfoW),
        ("lpAttributeList", ctypes.c_void_p),
    ]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class WindowsProcessLaunchError(RuntimeError):
    """Raised when suspended process creation or safe assignment fails."""


@dataclass
class WindowsLaunchedProcess:
    """Own the process handle after it has been assigned and resumed."""

    process_handle: Any
    process_id: int
    _kernel32: Any
    _closed: bool = False
    output_capture: WindowsPipeOutputCapture | None = None

    @property
    def stdout(self) -> bytes:
        return self.output_capture.stdout if self.output_capture is not None else b""

    @property
    def stderr(self) -> bytes:
        return self.output_capture.stderr if self.output_capture is not None else b""

    @property
    def output_limit_exceeded(self) -> bool:
        return bool(self.output_capture and self.output_capture.exceeded)

    @property
    def output_errors(self) -> tuple[str, ...]:
        return self.output_capture.errors if self.output_capture is not None else ()

    def wait(self, timeout_ms: int) -> int | None:
        if self._closed:
            raise WindowsProcessLaunchError("Process handle is closed")
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or timeout_ms < 0:
            raise ValueError("timeout_ms must be a non-negative integer")
        result = self._kernel32.WaitForSingleObject(self.process_handle, timeout_ms)
        if result == _WAIT_TIMEOUT:
            return None
        if result == _WAIT_FAILED:
            raise WindowsProcessLaunchError("WaitForSingleObject failed")
        if result != _WAIT_OBJECT_0:
            raise WindowsProcessLaunchError(f"Unexpected wait result: {result}")
        exit_code = wintypes.DWORD()
        if not self._kernel32.GetExitCodeProcess(self.process_handle, ctypes.byref(exit_code)):
            raise WindowsProcessLaunchError("GetExitCodeProcess failed")
        if exit_code.value == _STILL_ACTIVE:
            raise WindowsProcessLaunchError("Process reported STILL_ACTIVE after signaled wait")
        if self.output_capture is not None and not self.output_capture.join(5.0):
            raise WindowsProcessLaunchError("Output pipes did not reach EOF after process exit")
        return int(exit_code.value)

    def terminate(self, exit_code: int = 1) -> None:
        if self._closed:
            return
        if not self._kernel32.TerminateProcess(self.process_handle, exit_code):
            raise WindowsProcessLaunchError("TerminateProcess failed")

    def close(self) -> None:
        if self._closed:
            return
        if self.output_capture is not None:
            try:
                self.output_capture.close()
            except WindowsPipeCaptureError as error:
                raise WindowsProcessLaunchError(f"Output pipe cleanup failed: {error}") from error
        handle = self.process_handle
        if handle and not self._kernel32.CloseHandle(handle):
            # Retain ownership so the caller can retry or transfer cleanup.
            raise WindowsProcessLaunchError("CloseHandle(process) failed")
        self.process_handle = None
        self._closed = True

    def __enter__(self) -> "WindowsLaunchedProcess":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class WindowsSuspendedProcessLauncher:
    """Launch a child suspended, assign it to a configured Job, then resume.

    The caller owns the supplied Job Object and must keep it open for the
    process lifetime. No process code is allowed to run before assignment.
    """

    def __init__(self, *, kernel32: Any | None = None, advapi32: Any | None = None) -> None:
        if kernel32 is None:
            if os.name != "nt":
                raise OSError("Windows process launcher is available only on Windows")
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateProcessW.argtypes = [
                wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.LPVOID, wintypes.LPVOID,
                wintypes.BOOL, wintypes.DWORD, wintypes.LPVOID, wintypes.LPCWSTR,
                ctypes.POINTER(_StartupInfoW), ctypes.POINTER(_ProcessInformation),
            ]
            kernel32.CreateProcessW.restype = wintypes.BOOL
            kernel32.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.c_size_t)]
            kernel32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
            kernel32.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
            kernel32.UpdateProcThreadAttribute.restype = wintypes.BOOL
            kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
            kernel32.DeleteProcThreadAttributeList.restype = None
            kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
            kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
            kernel32.ResumeThread.restype = wintypes.DWORD
            kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
            kernel32.TerminateProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            kernel32.WaitForSingleObject.restype = wintypes.DWORD
            kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            kernel32.GetExitCodeProcess.restype = wintypes.BOOL
            kernel32.CreatePipe.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(wintypes.HANDLE), ctypes.c_void_p, wintypes.DWORD]
            kernel32.CreatePipe.restype = wintypes.BOOL
            kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
            kernel32.SetHandleInformation.restype = wintypes.BOOL
            kernel32.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
            kernel32.ReadFile.restype = wintypes.BOOL
            kernel32.GetLastError.argtypes = []
            kernel32.GetLastError.restype = wintypes.DWORD
        if advapi32 is None:
            if os.name == "nt":
                advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            elif kernel32 is not None:
                # Test-only injection convenience; production always loads the
                # real Advapi32 DLL on Windows.
                advapi32 = kernel32
            else:
                raise OSError("Advapi32 is required for Windows process creation")
        if hasattr(advapi32, "CreateProcessAsUserW") and hasattr(advapi32.CreateProcessAsUserW, "argtypes"):
            advapi32.CreateProcessAsUserW.argtypes = [
                wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR,
                wintypes.LPVOID, wintypes.LPVOID, wintypes.BOOL, wintypes.DWORD,
                wintypes.LPVOID, wintypes.LPCWSTR, ctypes.POINTER(_StartupInfoW),
                ctypes.POINTER(_ProcessInformation),
            ]
            advapi32.CreateProcessAsUserW.restype = wintypes.BOOL
        if hasattr(advapi32, "EqualSid") and hasattr(advapi32.EqualSid, "argtypes"):
            advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            advapi32.EqualSid.restype = wintypes.BOOL
        if hasattr(advapi32, "OpenProcessToken") and hasattr(advapi32.OpenProcessToken, "argtypes"):
            advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
            advapi32.OpenProcessToken.restype = wintypes.BOOL
        if hasattr(advapi32, "GetTokenInformation") and hasattr(advapi32.GetTokenInformation, "argtypes"):
            advapi32.GetTokenInformation.argtypes = [
                wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
            ]
            advapi32.GetTokenInformation.restype = wintypes.BOOL
        self._kernel32 = kernel32
        self._advapi32 = advapi32

    @staticmethod
    def _last_error(operation: str) -> WindowsProcessLaunchError:
        error = ctypes.get_last_error() if hasattr(ctypes, "get_last_error") else 0
        if error == 1314 and operation.startswith("CreateProcessAsUserW"):
            return WindowsProcessLaunchError(
                f"{operation} failed with ERROR_PRIVILEGE_NOT_HELD (1314). "
                "The caller typically needs SeIncreaseQuotaPrivilege. Because this "
                "launch uses a restricted version of the caller's primary token, "
                "SeAssignPrimaryTokenPrivilege is not required by the documented API contract. "
                "Do not silently elevate; run under an explicitly provisioned service/account "
                "or reject this execution context."
            )
        return WindowsProcessLaunchError(f"{operation} failed (WinError {error})")

    def _build_extended_startup(
        self, profile: Any | None = None, inherited_handles: tuple[Any, ...] | None = None,
    ) -> tuple[Any, Any, Any, Any]:
        """Build STARTUPINFOEX attributes for AppContainer and/or handle allowlist."""
        if profile is not None:
            from .windows_appcontainer import WindowsAppContainerProfile
            if not isinstance(profile, WindowsAppContainerProfile) or profile._closed or not profile.sid:
                raise TypeError("appcontainer_profile must be an open WindowsAppContainerProfile")
        if inherited_handles is not None and not inherited_handles:
            raise ValueError("inherited_handles cannot be empty")
        if not all(hasattr(self._kernel32, name) for name in (
            "InitializeProcThreadAttributeList", "UpdateProcThreadAttribute", "DeleteProcThreadAttributeList"
        )):
            raise WindowsProcessLaunchError("STARTUPINFOEX attribute-list APIs are unavailable")

        attribute_count = int(profile is not None) + int(inherited_handles is not None)
        if attribute_count <= 0:
            raise ValueError("at least one extended startup attribute is required")
        required = ctypes.c_size_t(0)
        self._kernel32.InitializeProcThreadAttributeList(None, attribute_count, 0, ctypes.byref(required))
        if required.value <= 0:
            raise WindowsProcessLaunchError("InitializeProcThreadAttributeList size query failed")
        storage = ctypes.create_string_buffer(required.value)
        attribute_list = ctypes.cast(storage, ctypes.c_void_p)
        if not self._kernel32.InitializeProcThreadAttributeList(attribute_list, attribute_count, 0, ctypes.byref(required)):
            raise self._last_error("InitializeProcThreadAttributeList")

        security = None
        handle_array = None
        try:
            if profile is not None:
                security = _SecurityCapabilities()
                security.AppContainerSid = profile.sid.value if hasattr(profile.sid, "value") else profile.sid
                security.Capabilities = None
                security.CapabilityCount = 0
                security.Reserved = 0
                if not self._kernel32.UpdateProcThreadAttribute(
                    attribute_list, 0, _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                    ctypes.byref(security), ctypes.sizeof(security), None, None,
                ):
                    raise self._last_error("UpdateProcThreadAttribute(SECURITY_CAPABILITIES)")
            if inherited_handles is not None:
                handle_array = (wintypes.HANDLE * len(inherited_handles))(*inherited_handles)
                if not self._kernel32.UpdateProcThreadAttribute(
                    attribute_list, 0, _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    ctypes.cast(handle_array, ctypes.c_void_p),
                    ctypes.sizeof(handle_array), None, None,
                ):
                    raise self._last_error("UpdateProcThreadAttribute(HANDLE_LIST)")
        except BaseException:
            self._kernel32.DeleteProcThreadAttributeList(attribute_list)
            raise

        startup = _StartupInfoExW()
        startup.StartupInfo.cb = ctypes.sizeof(_StartupInfoExW)
        startup.lpAttributeList = attribute_list.value
        return startup, storage, security, handle_array

    def _build_appcontainer_startup(self, profile: Any) -> tuple[Any, Any, Any]:
        """Backward-compatible AppContainer-only STARTUPINFOEX builder."""
        startup, storage, security, _ = self._build_extended_startup(profile)
        return startup, storage, security

    @staticmethod
    def _security_attributes() -> Any:
        class SecurityAttributes(ctypes.Structure):
            _fields_ = [
                ("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", wintypes.LPVOID),
                ("bInheritHandle", wintypes.BOOL),
            ]
        value = SecurityAttributes()
        value.nLength = ctypes.sizeof(SecurityAttributes)
        value.lpSecurityDescriptor = None
        value.bInheritHandle = True
        return value

    def _create_output_pipes(self) -> tuple[dict[str, Any], tuple[Any, Any, Any]]:
        """Create stdin/stdout/stderr pipes and restrict inheritance to child ends."""
        if not all(hasattr(self._kernel32, name) for name in ("CreatePipe", "SetHandleInformation", "ReadFile")):
            raise WindowsProcessLaunchError("Native pipe APIs are unavailable")
        sa = self._security_attributes()
        handles: dict[str, Any] = {}
        created: list[Any] = []
        try:
            for name in ("stdin", "stdout", "stderr"):
                read_handle, write_handle = wintypes.HANDLE(), wintypes.HANDLE()
                if not self._kernel32.CreatePipe(ctypes.byref(read_handle), ctypes.byref(write_handle), ctypes.byref(sa), 0):
                    raise self._last_error(f"CreatePipe({name})")
                handles[f"{name}_read"] = read_handle.value
                handles[f"{name}_write"] = write_handle.value
                created.extend((read_handle.value, write_handle.value))
            # Parent-owned ends must never be inherited by the child.
            for key in ("stdin_write", "stdout_read", "stderr_read"):
                if not self._kernel32.SetHandleInformation(handles[key], _HANDLE_FLAG_INHERIT, 0):
                    raise self._last_error(f"SetHandleInformation({key})")
            child_handles = (handles["stdin_read"], handles["stdout_write"], handles["stderr_write"])
            return handles, child_handles
        except BaseException:
            for handle in reversed(created):
                if handle:
                    self._kernel32.CloseHandle(handle)
            raise

    def _close_pipe_handles(self, handles: dict[str, Any], *keys: str) -> list[str]:
        errors: list[str] = []
        for key in keys:
            handle = handles.get(key)
            if handle:
                if self._kernel32.CloseHandle(handle):
                    handles[key] = None
                else:
                    errors.append(f"CloseHandle({key}) failed")
        return errors

    @staticmethod
    def _build_environment_block(environment: Mapping[str, str] | None) -> tuple[Any | None, Any | None]:
        """Build a sorted UTF-16 Windows environment block without inheritance."""
        if environment is None:
            return None, None
        if not isinstance(environment, Mapping):
            raise TypeError("environment must be a mapping of strings")
        normalized: dict[str, str] = {}
        seen: set[str] = set()
        for key, value in environment.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise TypeError("environment keys and values must be strings")
            if not key or "=" in key or "\x00" in key or "\x00" in value:
                raise ValueError("environment contains an invalid key or embedded NUL")
            folded = key.casefold()
            if folded in seen:
                raise ValueError(f"duplicate environment key ignoring case: {key}")
            seen.add(folded)
            normalized[key] = value
        entries = [f"{key}={value}" for key, value in sorted(normalized.items(), key=lambda item: item[0].casefold())]
        block = "\x00".join(entries) + "\x00\x00"
        storage = ctypes.create_unicode_buffer(block)
        return storage, ctypes.cast(storage, ctypes.c_void_p)

    def launch(
        self,
        *,
        application: str,
        arguments: str,
        cwd: str,
        job: WindowsJobObject,
        restricted_token: Any | None = None,
        appcontainer_profile: Any | None = None,
        filesystem_workspace: Any | None = None,
        environment: Mapping[str, str] | None = None,
        capture_output: bool = False,
        output_limit_bytes: int = 1_048_576,
    ) -> WindowsLaunchedProcess:
        """Launch a process with no inherited handles and safe Job assignment.

        ``arguments`` is the complete Windows command-line tail. Callers must
        construct it with a correct Windows argument-quoting routine; shell
        execution is never used.
        """
        if not isinstance(application, str) or not application.strip():
            raise ValueError("application must be a non-empty executable path")
        if not isinstance(arguments, str):
            raise TypeError("arguments must be a string")
        if not isinstance(cwd, str) or not cwd:
            raise ValueError("cwd must be a non-empty directory path")
        if not isinstance(job, WindowsJobObject):
            raise TypeError("job must be WindowsJobObject")

        if appcontainer_profile is not None:
            from .windows_network import WindowsNetworkIsolationPolicy
            WindowsNetworkIsolationPolicy().validate_profile(appcontainer_profile)

        if filesystem_workspace is not None:
            from .windows_filesystem import WindowsFilesystemWorkspace
            if not isinstance(filesystem_workspace, WindowsFilesystemWorkspace) or filesystem_workspace._closed:
                raise TypeError("filesystem_workspace must be an open WindowsFilesystemWorkspace")
            if appcontainer_profile is None:
                raise ValueError("filesystem_workspace requires appcontainer_profile")
            workspace_root = os.path.normcase(os.path.abspath(filesystem_workspace.path))
            expected_cwd = os.path.normcase(os.path.abspath(filesystem_workspace.execution_path))
            actual_cwd = os.path.normcase(os.path.abspath(cwd))
            try:
                if os.path.commonpath((workspace_root, expected_cwd)) != workspace_root:
                    raise ValueError("workspace execution path escapes the dedicated filesystem workspace")
            except ValueError as error:
                raise ValueError("workspace execution path is not contained by the dedicated filesystem workspace") from error
            if actual_cwd != expected_cwd:
                raise ValueError("cwd must be the dedicated writable workspace execution path")
            if os.path.islink(expected_cwd) or not os.path.isdir(expected_cwd):
                raise ValueError("workspace execution path must be a normal directory")
            attributes_api = getattr(filesystem_workspace._kernel32, "GetFileAttributesW", None)
            if attributes_api is not None:
                attributes = attributes_api(expected_cwd)
                if attributes == 0xFFFFFFFF or not (attributes & 0x10) or (attributes & 0x400):
                    raise ValueError("workspace execution path cannot be a reparse point")
            profile_sid = appcontainer_profile.sid.value if hasattr(appcontainer_profile.sid, "value") else appcontainer_profile.sid
            workspace_sid = filesystem_workspace.package_sid.value if hasattr(filesystem_workspace.package_sid, "value") else filesystem_workspace.package_sid
            if not profile_sid or not workspace_sid or not appcontainer_profile._advapi32.EqualSid(profile_sid, workspace_sid):
                raise ValueError("filesystem workspace Package SID does not match AppContainer profile")

        if type(capture_output) is not bool:
            raise TypeError("capture_output must be a boolean")
        if isinstance(output_limit_bytes, bool) or not isinstance(output_limit_bytes, int) or output_limit_bytes <= 0:
            raise ValueError("output_limit_bytes must be a positive integer")

        pipe_handles: dict[str, Any] | None = None
        child_pipe_handles: tuple[Any, Any, Any] | None = None
        output_capture: WindowsPipeOutputCapture | None = None

        process_info = _ProcessInformation()
        command_line = ctypes.create_unicode_buffer(f'"{application}"{(" " + arguments) if arguments else ""}')
        environment_storage, environment_pointer = self._build_environment_block(environment)
        if capture_output:
            pipe_handles, child_pipe_handles = self._create_output_pipes()
        creation_flags = _CREATE_SUSPENDED
        if environment_pointer is not None:
            creation_flags |= _CREATE_UNICODE_ENVIRONMENT
        attribute_storage = None
        security_capabilities = None
        attribute_list = None
        handle_array = None
        startup = None
        try:
            if capture_output:
                startup, attribute_storage, security_capabilities, handle_array = self._build_extended_startup(
                    appcontainer_profile, child_pipe_handles
                )
                attribute_list = startup.lpAttributeList
                startup.StartupInfo.dwFlags |= _STARTF_USESTDHANDLES
                startup.StartupInfo.hStdInput = pipe_handles["stdin_read"]
                startup.StartupInfo.hStdOutput = pipe_handles["stdout_write"]
                startup.StartupInfo.hStdError = pipe_handles["stderr_write"]
                startup_ptr = ctypes.cast(ctypes.byref(startup), ctypes.POINTER(_StartupInfoW))
                flags = creation_flags | _EXTENDED_STARTUPINFO_PRESENT
                if restricted_token is not None:
                    from .windows_token import WindowsRestrictedToken
                    if not isinstance(restricted_token, WindowsRestrictedToken) or restricted_token._closed:
                        raise TypeError("restricted_token must be an open WindowsRestrictedToken")
                    created = self._advapi32.CreateProcessAsUserW(
                        restricted_token.handle, application, command_line, None, None, True,
                        flags, environment_pointer, cwd, startup_ptr, ctypes.byref(process_info),
                    )
                    create_operation = "CreateProcessAsUserW(redirected output, CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT)"
                else:
                    created = self._kernel32.CreateProcessW(
                        application, command_line, None, None, True, flags,
                        environment_pointer, cwd, startup_ptr, ctypes.byref(process_info),
                    )
                    create_operation = "CreateProcessW(redirected output, CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT)"
            elif restricted_token is not None and appcontainer_profile is not None:
                from .windows_token import WindowsRestrictedToken
                if not isinstance(restricted_token, WindowsRestrictedToken) or restricted_token._closed:
                    raise TypeError("restricted_token must be an open WindowsRestrictedToken")
                startup, attribute_storage, security_capabilities = self._build_appcontainer_startup(appcontainer_profile)
                attribute_list = startup.lpAttributeList
                startup_ptr = ctypes.cast(ctypes.byref(startup), ctypes.POINTER(_StartupInfoW))
                created = self._advapi32.CreateProcessAsUserW(
                    restricted_token.handle, application, command_line, None, None, False,
                    creation_flags | _EXTENDED_STARTUPINFO_PRESENT,
                    environment_pointer, cwd, startup_ptr, ctypes.byref(process_info),
                )
                create_operation = "CreateProcessAsUserW(Restricted Token + AppContainer, CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT)"
            elif appcontainer_profile is not None:
                startup, attribute_storage, security_capabilities = self._build_appcontainer_startup(appcontainer_profile)
                attribute_list = startup.lpAttributeList
                startup_ptr = ctypes.cast(ctypes.byref(startup), ctypes.POINTER(_StartupInfoW))
                created = self._kernel32.CreateProcessW(
                    application, command_line, None, None, False,
                    creation_flags | _EXTENDED_STARTUPINFO_PRESENT,
                    environment_pointer, cwd, startup_ptr, ctypes.byref(process_info),
                )
                create_operation = "CreateProcessW(AppContainer, CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT)"
            elif restricted_token is None:
                startup = _StartupInfoW()
                startup.cb = ctypes.sizeof(_StartupInfoW)
                startup_ptr = ctypes.byref(startup)
                created = self._kernel32.CreateProcessW(
                    application, command_line, None, None, False, creation_flags,
                    environment_pointer, cwd, startup_ptr, ctypes.byref(process_info),
                )
                create_operation = "CreateProcessW(CREATE_SUSPENDED)"
            else:
                from .windows_token import WindowsRestrictedToken
                if not isinstance(restricted_token, WindowsRestrictedToken) or restricted_token._closed:
                    raise TypeError("restricted_token must be an open WindowsRestrictedToken")
                startup = _StartupInfoW()
                startup.cb = ctypes.sizeof(_StartupInfoW)
                startup_ptr = ctypes.byref(startup)
                created = self._advapi32.CreateProcessAsUserW(
                    restricted_token.handle, application, command_line, None, None, False,
                    creation_flags, environment_pointer, cwd, startup_ptr, ctypes.byref(process_info),
                )
                create_operation = "CreateProcessAsUserW(CREATE_SUSPENDED)"
        except BaseException:
            if attribute_list:
                self._kernel32.DeleteProcThreadAttributeList(attribute_list)
            if pipe_handles is not None:
                self._close_pipe_handles(pipe_handles, "stdin_read", "stdin_write", "stdout_read", "stdout_write", "stderr_read", "stderr_write")
            raise
        if not created:
            if attribute_list:
                self._kernel32.DeleteProcThreadAttributeList(attribute_list)
            if pipe_handles is not None:
                self._close_pipe_handles(pipe_handles, "stdin_read", "stdin_write", "stdout_read", "stdout_write", "stderr_read", "stderr_write")
            raise self._last_error(create_operation)

        process_handle = process_info.hProcess
        thread_handle = process_info.hThread
        assigned = False
        thread_handle_closed = False
        try:
            if pipe_handles is not None:
                # Close the parent's copies of child-side handles immediately;
                # only the explicitly allow-listed child handles survive.
                close_errors = self._close_pipe_handles(
                    pipe_handles, "stdin_read", "stdin_write", "stdout_write", "stderr_write"
                )
                if close_errors:
                    raise WindowsProcessLaunchError("Child pipe handle cleanup failed: " + "; ".join(close_errors))
                output_capture = WindowsPipeOutputCapture(
                    pipe_handles["stdout_read"], pipe_handles["stderr_read"], self._kernel32,
                    output_limit_bytes, lambda: job.terminate(0xE001),
                )
                output_capture.start()
            if restricted_token is not None:
                # Verify the token actually attached to the child while it is
                # still suspended; never trust only the token-creation result.
                restricted_token.verify_process(process_handle)
            if appcontainer_profile is not None:
                # Verify AppContainer status and Package SID before assignment
                # and, critically, before the first instruction can execute.
                from .windows_network import WindowsNetworkIsolationPolicy
                WindowsNetworkIsolationPolicy().verify_child(appcontainer_profile, process_handle, self._advapi32)
            job.assign_process_handle(process_handle)
            assigned = True
            previous_suspend_count = self._kernel32.ResumeThread(thread_handle)
            if previous_suspend_count == 0xFFFFFFFF:
                raise self._last_error("ResumeThread")

            # Do not return a successful launch while leaking the primary thread
            # handle. If this close fails, the exception path terminates and
            # verifies termination of the process before deciding handle ownership.
            if thread_handle and not self._kernel32.CloseHandle(thread_handle):
                raise self._last_error("CloseHandle(thread)")
            thread_handle_closed = True

            launched = WindowsLaunchedProcess(
                process_handle=process_handle,
                process_id=int(process_info.dwProcessId),
                _kernel32=self._kernel32,
                output_capture=output_capture,
            )
            return launched
        except BaseException as launch_error:
            cleanup_errors: list[BaseException] = []
            process_exited = False

            def wait_for_exit() -> bool:
                wait_api = getattr(self._kernel32, "WaitForSingleObject", None)
                if wait_api is None:
                    cleanup_errors.append(WindowsProcessLaunchError(
                        "WaitForSingleObject unavailable; process termination cannot be verified"
                    ))
                    return False
                try:
                    wait_result = wait_api(process_handle, 5000)
                except BaseException as error:
                    cleanup_errors.append(error)
                    return False
                if wait_result == _WAIT_OBJECT_0:
                    return True
                if wait_result == _WAIT_TIMEOUT:
                    cleanup_errors.append(WindowsProcessLaunchError(
                        "Process did not exit within cleanup timeout"
                    ))
                elif wait_result == _WAIT_FAILED:
                    cleanup_errors.append(self._last_error("WaitForSingleObject(cleanup)"))
                else:
                    cleanup_errors.append(WindowsProcessLaunchError(
                        f"Unexpected cleanup wait result: {wait_result}"
                    ))
                return False

            # If assigned, first terminate the whole Job and verify whether
            # that ended the process. Only issue direct termination if the
            # Job operation failed to produce a signaled process handle.
            if assigned:
                try:
                    job.terminate(1)
                except BaseException as error:
                    cleanup_errors.append(error)
                process_exited = wait_for_exit()

            if not process_exited:
                try:
                    if not self._kernel32.TerminateProcess(process_handle, 1):
                        cleanup_errors.append(self._last_error("TerminateProcess(cleanup)"))
                except BaseException as error:
                    cleanup_errors.append(error)
                process_exited = wait_for_exit()

            unresolved_handles: dict[str, Any] = {}
            if process_exited:
                if process_handle:
                    try:
                        if not self._kernel32.CloseHandle(process_handle):
                            cleanup_errors.append(self._last_error("CloseHandle(process cleanup)"))
                            unresolved_handles["process"] = process_handle
                    except BaseException as error:
                        cleanup_errors.append(error)
                        unresolved_handles["process"] = process_handle
            else:
                # Keep the process handle reachable: closing it would discard
                # the only retained observation handle while exit is unverified.
                unresolved_handles["process"] = process_handle

            if thread_handle and not thread_handle_closed:
                try:
                    if not self._kernel32.CloseHandle(thread_handle):
                        cleanup_errors.append(self._last_error("CloseHandle(thread cleanup)"))
                        unresolved_handles["thread"] = thread_handle
                except BaseException as error:
                    cleanup_errors.append(error)
                    unresolved_handles["thread"] = thread_handle

            if output_capture is not None:
                try:
                    if not output_capture.join(5.0):
                        cleanup_errors.append(WindowsProcessLaunchError("Output pipe readers did not stop during launch cleanup"))
                    else:
                        output_capture.close()
                except BaseException as error:
                    cleanup_errors.append(error)
                finally:
                    # Keep the single owner authoritative: a successful
                    # capture close clears its handle fields. Do not attempt
                    # to CloseHandle those same values again below.
                    if pipe_handles is not None:
                        pipe_handles["stdout_read"] = output_capture.stdout_read_handle
                        pipe_handles["stderr_read"] = output_capture.stderr_read_handle
            if pipe_handles is not None:
                for pipe_error in self._close_pipe_handles(pipe_handles, "stdin_read", "stdin_write", "stdout_read", "stdout_write", "stderr_read", "stderr_write"):
                    cleanup_errors.append(WindowsProcessLaunchError(pipe_error))
            launch_error.process_exit_confirmed = process_exited
            if unresolved_handles:
                launch_error.unresolved_process_handles = unresolved_handles
            if output_capture is not None and not output_capture._closed:
                launch_error.unresolved_output_capture = output_capture
            if pipe_handles is not None:
                unresolved_pipes = {name: handle for name, handle in pipe_handles.items() if handle is not None}
                if unresolved_pipes:
                    launch_error.unresolved_pipe_handles = unresolved_pipes
            if cleanup_errors:
                launch_error.cleanup_errors = tuple(cleanup_errors)
                if hasattr(launch_error, "add_note"):
                    launch_error.add_note(
                        "Launch failed and cleanup was not fully verified: "
                        + "; ".join(repr(error) for error in cleanup_errors)
                    )
            raise
        finally:
            if attribute_list:
                self._kernel32.DeleteProcThreadAttributeList(attribute_list)

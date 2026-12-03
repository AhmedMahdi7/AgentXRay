"""Create and verify a Windows restricted access token.

The implementation uses DISABLE_MAX_PRIVILEGE. It removes all privileges
from the derived token except SeChangeNotifyPrivilege. It does not create an
AppContainer, add restricting SIDs, or provide filesystem/network isolation.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import os
from typing import Any

_TOKEN_QUERY = 0x0008
_TOKEN_DUPLICATE = 0x0002
_TOKEN_ASSIGN_PRIMARY = 0x0001
_DISABLE_MAX_PRIVILEGE = 0x00000001
_TOKEN_PRIVILEGES_CLASS = 3
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_SUCCESS = 0
_SE_CHANGE_NOTIFY_NAME = "SeChangeNotifyPrivilege"


class _Luid(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class _LuidAndAttributes(ctypes.Structure):
    _fields_ = [("Luid", _Luid), ("Attributes", wintypes.DWORD)]


class WindowsRestrictedTokenError(RuntimeError):
    """Raised when a restricted token cannot be created or verified."""


@dataclass
class WindowsRestrictedToken:
    handle: Any
    _api: Any
    _verifier: Any | None = None
    _closed: bool = False
    last_process_verification: str | None = None

    def verify_process(self, process_handle: Any) -> str:
        if self._closed or self._verifier is None:
            raise WindowsRestrictedTokenError("Restricted token has no live process-verification capability")
        result = self._verifier(process_handle)
        self.last_process_verification = (
            result if isinstance(result, str) and result else "Child process restricted-token verification completed"
        )
        return self.last_process_verification

    def close(self) -> None:
        if self._closed:
            return
        handle = self.handle
        if handle and not self._api.CloseHandle(handle):
            # Do not discard the only owned handle when Windows rejects close.
            raise WindowsRestrictedTokenError("CloseHandle(restricted token) failed")
        self.handle = None
        self._closed = True

    def __enter__(self) -> "WindowsRestrictedToken":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class WindowsRestrictedTokenFactory:
    """Derive a restricted primary token from the current process token.

    ``advapi32`` and ``kernel32`` may be injected for deterministic tests.
    Native use is Windows-only. The returned handle is owned by the caller.
    """

    def __init__(self, *, advapi32: Any | None = None, kernel32: Any | None = None) -> None:
        if advapi32 is None or kernel32 is None:
            if os.name != "nt":
                raise OSError("Windows restricted tokens are available only on Windows")
            advapi32 = advapi32 or ctypes.WinDLL("advapi32", use_last_error=True)
            kernel32 = kernel32 or ctypes.WinDLL("kernel32", use_last_error=True)
            advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
            advapi32.OpenProcessToken.restype = wintypes.BOOL
            advapi32.CreateRestrictedToken.argtypes = [
                wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.LPVOID,
                ctypes.POINTER(wintypes.HANDLE),
            ]
            advapi32.CreateRestrictedToken.restype = wintypes.BOOL
            advapi32.GetTokenInformation.argtypes = [
                wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
            ]
            advapi32.GetTokenInformation.restype = wintypes.BOOL
            advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(_Luid)]
            advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
        self._advapi32 = advapi32
        self._kernel32 = kernel32

    @staticmethod
    def _error(operation: str) -> WindowsRestrictedTokenError:
        code = ctypes.get_last_error() if hasattr(ctypes, "get_last_error") else 0
        return WindowsRestrictedTokenError(f"{operation} failed (WinError {code})")

    def _verify_privileges(self, token: Any) -> str:
        needed = wintypes.DWORD(0)
        ok = self._advapi32.GetTokenInformation(
            token, _TOKEN_PRIVILEGES_CLASS, None, 0, ctypes.byref(needed)
        )
        if ok or needed.value <= 0:
            raise WindowsRestrictedTokenError("GetTokenInformation(size) returned an unexpected result")
        buffer = ctypes.create_string_buffer(needed.value)
        if not self._advapi32.GetTokenInformation(
            token, _TOKEN_PRIVILEGES_CLASS, buffer, needed.value, ctypes.byref(needed)
        ):
            raise self._error("GetTokenInformation(TokenPrivileges)")

        expected = _Luid()
        if not self._advapi32.LookupPrivilegeValueW(None, _SE_CHANGE_NOTIFY_NAME, ctypes.byref(expected)):
            raise self._error("LookupPrivilegeValueW(SeChangeNotifyPrivilege)")

        count = ctypes.cast(buffer, ctypes.POINTER(wintypes.DWORD)).contents.value
        offset = ctypes.sizeof(wintypes.DWORD)
        entry_size = ctypes.sizeof(_LuidAndAttributes)
        found_expected = False
        for index in range(count):
            entry = _LuidAndAttributes.from_buffer_copy(buffer.raw[offset + index * entry_size: offset + (index + 1) * entry_size])
            enabled = bool(entry.Attributes & 0x00000002)  # SE_PRIVILEGE_ENABLED
            if entry.Luid.LowPart == expected.LowPart and entry.Luid.HighPart == expected.HighPart:
                found_expected = True
                if not enabled:
                    raise WindowsRestrictedTokenError("SeChangeNotifyPrivilege must remain enabled by DISABLE_MAX_PRIVILEGE")
            elif enabled:
                raise WindowsRestrictedTokenError("Restricted token still contains an enabled privilege")
        if not found_expected:
            raise WindowsRestrictedTokenError("Restricted token is missing SeChangeNotifyPrivilege")
        return (
            "CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) applied; "
            f"TokenPrivileges verified: count={count}; only SeChangeNotifyPrivilege enabled; "
            "explicit Restricting SID list not configured"
        )

    def verify_process_handle(self, process_handle: Any) -> str:
        """Verify the actual primary token attached to a still-suspended child."""
        child_token = wintypes.HANDLE()
        if not self._advapi32.OpenProcessToken(process_handle, _TOKEN_QUERY, ctypes.byref(child_token)):
            raise self._error("OpenProcessToken(child)")
        try:
            verification_evidence = self._verify_privileges(child_token)
        except BaseException as verification_error:
            if not self._kernel32.CloseHandle(child_token):
                cleanup_error = WindowsRestrictedTokenError("CloseHandle(child token) failed")
                if hasattr(verification_error, "add_note"):
                    verification_error.add_note(f"Token-handle cleanup also failed: {cleanup_error!r}")
                verification_error.unclosed_token_handle = child_token
            raise
        else:
            if not self._kernel32.CloseHandle(child_token):
                raise WindowsRestrictedTokenError("CloseHandle(child token) failed")
            return verification_evidence

    def create(self, *, process_handle: Any | None = None) -> WindowsRestrictedToken:
        source_process = process_handle or self._kernel32.GetCurrentProcess()
        source_token = wintypes.HANDLE()
        if not self._advapi32.OpenProcessToken(
            source_process, _TOKEN_QUERY | _TOKEN_DUPLICATE, ctypes.byref(source_token)
        ):
            raise self._error("OpenProcessToken")
        restricted = wintypes.HANDLE()
        setup_error: BaseException | None = None
        try:
            if not self._advapi32.CreateRestrictedToken(
                source_token, _DISABLE_MAX_PRIVILEGE, 0, None, 0, None, 0, None,
                ctypes.byref(restricted),
            ):
                raise self._error("CreateRestrictedToken")
            self._verify_privileges(restricted)
        except BaseException as error:
            setup_error = error

        cleanup_errors: list[BaseException] = []
        unclosed_handles: dict[str, Any] = {}
        # A source-token close failure prevents returning a usable token: the
        # factory must not report success while leaking an owned native handle.
        if source_token:
            if not self._kernel32.CloseHandle(source_token):
                cleanup_errors.append(WindowsRestrictedTokenError("CloseHandle(source token) failed"))
                unclosed_handles["source_token"] = source_token

        if setup_error is not None or cleanup_errors:
            if restricted:
                if not self._kernel32.CloseHandle(restricted):
                    cleanup_errors.append(WindowsRestrictedTokenError("CloseHandle(restricted token cleanup) failed"))
                    unclosed_handles["restricted_token"] = restricted
            primary = setup_error or WindowsRestrictedTokenError("Restricted-token setup cleanup failed")
            if cleanup_errors:
                primary.cleanup_errors = tuple(cleanup_errors)
                if unclosed_handles:
                    primary.unclosed_token_handles = unclosed_handles
                    primary.cleanup_kernel32 = self._kernel32
                if hasattr(primary, "add_note"):
                    primary.add_note("Token setup/cleanup was not fully verified: " + "; ".join(map(repr, cleanup_errors)))
            raise primary

        return WindowsRestrictedToken(restricted, self._kernel32, self.verify_process_handle)

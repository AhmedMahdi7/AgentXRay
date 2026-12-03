"""Create and verify a least-privilege Windows AppContainer profile.

This module intentionally requests zero optional capabilities. Profile creation
is not process isolation by itself; a launcher must pass the returned SID in a
SECURITY_CAPABILITIES process attribute and verify the resulting process token.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import os
import re
from typing import Any

_ERROR_ALREADY_EXISTS_HRESULT = 0x800700B7
_ERROR_NOT_FOUND_HRESULT = 0x80070490
_TOKEN_QUERY = 0x0008
_TOKEN_IS_APPCONTAINER = 29
_TOKEN_CAPABILITIES = 30
_TOKEN_APPCONTAINER_SID = 31
_TOKEN_INTEGRITY_LEVEL = 25
_SECURITY_MANDATORY_LABEL_AUTHORITY = 16
_SECURITY_MANDATORY_LOW_RID = 0x1000
_ERROR_INSUFFICIENT_BUFFER = 122


class WindowsAppContainerError(RuntimeError):
    """Raised when AppContainer profile creation or verification fails."""


@dataclass
class WindowsAppContainerProfile:
    name: str
    sid: Any
    _advapi32: Any
    _kernel32: Any
    _closed: bool = False
    optional_capabilities: tuple[str, ...] = ()
    last_process_verification: str | None = None
    _userenv: Any | None = None
    _profile_deleted: bool = False

    def verify_process(self, process_handle: Any, advapi32: Any) -> str:
        """Verify the child is an AppContainer with this profile's Package SID.

        The caller must invoke this while the child is suspended. Optional
        capabilities are deliberately empty in this stage.
        """
        if self._closed:
            raise WindowsAppContainerError("AppContainer profile handle is closed")
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(process_handle, _TOKEN_QUERY, ctypes.byref(token)):
            raise WindowsAppContainerError("OpenProcessToken(child) failed")
        try:
            is_container = wintypes.DWORD(0)
            self._query_token(advapi32, token, _TOKEN_IS_APPCONTAINER, is_container)
            if is_container.value != 1:
                raise WindowsAppContainerError("Child process is not running as an AppContainer")

            needed = wintypes.DWORD(0)
            advapi32.GetTokenInformation(token, _TOKEN_APPCONTAINER_SID, None, 0, ctypes.byref(needed))
            if needed.value == 0:
                raise WindowsAppContainerError(
                    "TokenAppContainerSid size query failed without a required buffer length"
                )
            sid_buffer = ctypes.create_string_buffer(needed.value)
            if not advapi32.GetTokenInformation(token, _TOKEN_APPCONTAINER_SID, sid_buffer, needed.value, ctypes.byref(needed)):
                raise WindowsAppContainerError("GetTokenInformation(TokenAppContainerSid) failed")
            child_sid = ctypes.cast(sid_buffer, ctypes.POINTER(ctypes.c_void_p)).contents.value
            if not child_sid or not advapi32.EqualSid(child_sid, self.sid):
                raise WindowsAppContainerError("Child Package SID does not match requested profile")

            # No optional capabilities are requested. Reject any unexpected ones.
            cap_needed = wintypes.DWORD(0)
            cap_query_ok = advapi32.GetTokenInformation(
                token, _TOKEN_CAPABILITIES, None, 0, ctypes.byref(cap_needed)
            )
            if not cap_query_ok and cap_needed.value == 0:
                raise WindowsAppContainerError(
                    "TokenCapabilities size query failed without a required buffer length"
                )
            if cap_needed.value > 0:
                cap_buffer = ctypes.create_string_buffer(cap_needed.value)
                if not advapi32.GetTokenInformation(
                    token, _TOKEN_CAPABILITIES, cap_buffer, cap_needed.value, ctypes.byref(cap_needed)
                ):
                    raise WindowsAppContainerError("GetTokenInformation(TokenCapabilities) failed")
                count = ctypes.cast(cap_buffer, ctypes.POINTER(wintypes.DWORD)).contents.value
                if count != 0:
                    raise WindowsAppContainerError("Child AppContainer has unexpected capabilities")

            # AppContainer processes are expected to run at Low integrity. The
            # workspace's Low IL mandatory label only provides the intended
            # write boundary if the child token's IL is verified as Low too.
            integrity_needed = wintypes.DWORD(0)
            integrity_query_ok = advapi32.GetTokenInformation(
                token, _TOKEN_INTEGRITY_LEVEL, None, 0, ctypes.byref(integrity_needed)
            )
            if not integrity_query_ok and integrity_needed.value == 0:
                raise WindowsAppContainerError(
                    "TokenIntegrityLevel size query failed without a required buffer length"
                )
            if integrity_needed.value < ctypes.sizeof(ctypes.c_void_p):
                raise WindowsAppContainerError("TokenIntegrityLevel returned an invalid buffer length")
            integrity_buffer = ctypes.create_string_buffer(integrity_needed.value)
            if not advapi32.GetTokenInformation(
                token, _TOKEN_INTEGRITY_LEVEL, integrity_buffer,
                integrity_needed.value, ctypes.byref(integrity_needed)
            ):
                raise WindowsAppContainerError("GetTokenInformation(TokenIntegrityLevel) failed")
            integrity_sid = ctypes.cast(integrity_buffer, ctypes.POINTER(ctypes.c_void_p)).contents.value
            if not integrity_sid:
                raise WindowsAppContainerError("TokenIntegrityLevel did not contain a SID")
            sid_header = ctypes.string_at(integrity_sid, 8)
            sid_revision, subauthority_count = sid_header[0], sid_header[1]
            if sid_revision != 1 or subauthority_count < 1 or subauthority_count > 15:
                raise WindowsAppContainerError("TokenIntegrityLevel SID structure is invalid")
            sid_authority = int.from_bytes(sid_header[2:8], "big")
            if sid_authority != _SECURITY_MANDATORY_LABEL_AUTHORITY:
                raise WindowsAppContainerError("TokenIntegrityLevel SID is not a mandatory label SID")
            last_subauthority_offset = 8 + (subauthority_count - 1) * 4
            integrity_rid = int.from_bytes(
                ctypes.string_at(integrity_sid + last_subauthority_offset, 4), "little"
            )
            if integrity_rid != _SECURITY_MANDATORY_LOW_RID:
                raise WindowsAppContainerError(
                    f"Child AppContainer integrity level is not Low (RID=0x{integrity_rid:X})"
                )
        except BaseException as verification_error:
            if not self._kernel32.CloseHandle(token):
                cleanup_error = WindowsAppContainerError("CloseHandle(child token) failed")
                if hasattr(verification_error, "add_note"):
                    verification_error.add_note(f"Token-handle cleanup also failed: {cleanup_error!r}")
            raise
        else:
            if not self._kernel32.CloseHandle(token):
                raise WindowsAppContainerError("CloseHandle(child token) failed")
            self.last_process_verification = (
                "TokenIsAppContainer=1; PackageSidMatches=true; TokenCapabilities=0; TokenIntegrityLevel=Low(0x1000)"
            )
            return self.last_process_verification

    @staticmethod
    def _query_token(advapi32: Any, token: Any, info_class: int, output: Any) -> None:
        needed = wintypes.DWORD(0)
        if not advapi32.GetTokenInformation(token, info_class, ctypes.byref(output), ctypes.sizeof(output), ctypes.byref(needed)):
            raise WindowsAppContainerError(f"GetTokenInformation(class={info_class}) failed")

    def close(self) -> None:
        if self._closed:
            return
        if self._userenv is not None and not self._profile_deleted:
            hr = int(self._userenv.DeleteAppContainerProfile(self.name)) & 0xFFFFFFFF
            if hr not in (0, _ERROR_NOT_FOUND_HRESULT):
                # Retain the SID and profile name so cleanup can retry.
                raise WindowsAppContainerError(f"DeleteAppContainerProfile failed (HRESULT 0x{hr:08X})")
            self._profile_deleted = True
        elif self._userenv is None:
            # Manually-constructed profiles used by unit tests have no profile
            # lifecycle owner; factory-created production profiles always do.
            self._profile_deleted = True
        sid = self.sid
        if sid and self._advapi32.FreeSid(sid) is not None:
            # Keep the SID reachable and profile-deletion state for retry.
            raise WindowsAppContainerError("FreeSid failed")
        self.sid = None
        self._closed = True

    def __enter__(self) -> "WindowsAppContainerProfile":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class WindowsAppContainerProfileFactory:
    """Create or reopen a per-user AppContainer profile with no capabilities."""

    def __init__(self, *, userenv: Any | None = None, advapi32: Any | None = None, kernel32: Any | None = None) -> None:
        if userenv is None or advapi32 is None or kernel32 is None:
            if os.name != "nt":
                raise OSError("Windows AppContainer APIs are available only on Windows")
            userenv = userenv or ctypes.WinDLL("userenv", use_last_error=True)
            advapi32 = advapi32 or ctypes.WinDLL("advapi32", use_last_error=True)
            kernel32 = kernel32 or ctypes.WinDLL("kernel32", use_last_error=True)
            userenv.CreateAppContainerProfile.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
            userenv.CreateAppContainerProfile.restype = ctypes.c_long
            userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
            userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
            userenv.DeleteAppContainerProfile.argtypes = [wintypes.LPCWSTR]
            userenv.DeleteAppContainerProfile.restype = ctypes.c_long
            advapi32.FreeSid.argtypes = [ctypes.c_void_p]
            advapi32.FreeSid.restype = ctypes.c_void_p
            advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
            advapi32.OpenProcessToken.restype = wintypes.BOOL
            advapi32.GetTokenInformation.argtypes = [
                wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
            ]
            advapi32.GetTokenInformation.restype = wintypes.BOOL
            advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            advapi32.EqualSid.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
        self._userenv, self._advapi32, self._kernel32 = userenv, advapi32, kernel32

    def create(self, name: str, *, display_name: str = "AI Agent Security Test Runner", description: str = "Least-privilege sandbox for untrusted security tests") -> WindowsAppContainerProfile:
        if not isinstance(name, str) or not re.fullmatch(r"[-_. A-Za-z0-9]{1,64}", name):
            raise ValueError("AppContainer name must match [-_. A-Za-z0-9]+ and be at most 64 characters")
        if len(display_name) > 512 or len(description) > 2048:
            raise ValueError("AppContainer display name or description exceeds Windows limits")
        sid = ctypes.c_void_p()
        hr = int(self._userenv.CreateAppContainerProfile(name, display_name, description, None, 0, ctypes.byref(sid)))
        hr &= 0xFFFFFFFF
        if hr == _ERROR_ALREADY_EXISTS_HRESULT:
            hr = int(self._userenv.DeriveAppContainerSidFromAppContainerName(name, ctypes.byref(sid))) & 0xFFFFFFFF
        if hr != 0 or not sid.value:
            error = WindowsAppContainerError(f"Create/derive AppContainer profile failed (HRESULT 0x{hr:08X})")
            if sid.value:
                try:
                    if self._advapi32.FreeSid(sid) is not None:
                        error.unclosed_appcontainer_sid = sid
                        error.cleanup_advapi32 = self._advapi32
                        error.add_note("FreeSid failed while cleaning a SID from failed profile creation")
                except BaseException as cleanup_error:
                    error.unclosed_appcontainer_sid = sid
                    error.cleanup_advapi32 = self._advapi32
                    error.add_note(f"FreeSid failed while cleaning a SID from failed profile creation: {cleanup_error!r}")
            raise error
        return WindowsAppContainerProfile(
            name, sid, self._advapi32, self._kernel32,
            optional_capabilities=(), _userenv=self._userenv,
        )

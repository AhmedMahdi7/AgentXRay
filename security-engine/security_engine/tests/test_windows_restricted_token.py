import ctypes
import os

import pytest
from ctypes import wintypes

from trusted_test_runner.windows_token import (
    WindowsRestrictedTokenFactory,
    WindowsRestrictedToken,
    WindowsRestrictedTokenError,
    _Luid,
    _LuidAndAttributes,
)


class FakeTokenAPI:
    def __init__(self, *, enabled_extra=False, fail_create=False):
        self.calls = []
        self.enabled_extra = enabled_extra
        self.fail_create = fail_create
        self.token_buffer = None
        self.expected_luid = _Luid(77, 0)
        entries = [_LuidAndAttributes(self.expected_luid, 0x2)]
        if enabled_extra:
            entries.append(_LuidAndAttributes(_Luid(88, 0), 0x2))
        self.token_buffer = ctypes.create_string_buffer(
            ctypes.sizeof(wintypes.DWORD) + len(entries) * ctypes.sizeof(_LuidAndAttributes)
        )
        ctypes.cast(self.token_buffer, ctypes.POINTER(wintypes.DWORD)).contents.value = len(entries)
        offset = ctypes.sizeof(wintypes.DWORD)
        for index, entry in enumerate(entries):
            ctypes.memmove(ctypes.addressof(self.token_buffer) + offset + index * ctypes.sizeof(entry),
                           ctypes.byref(entry), ctypes.sizeof(entry))

    def OpenProcessToken(self, process, access, out):
        self.calls.append(("open", process, access))
        ctypes.cast(out, ctypes.POINTER(wintypes.HANDLE)).contents.value = 100
        return True

    def CreateRestrictedToken(self, source, flags, sid_count, sids, privilege_count, privileges,
                              restricted_count, restricted_sids, out):
        self.calls.append(("restrict", source, flags))
        if self.fail_create:
            return False
        ctypes.cast(out, ctypes.POINTER(wintypes.HANDLE)).contents.value = 200
        return True

    def GetTokenInformation(self, token, info_class, buffer, size, needed):
        ctypes.cast(needed, ctypes.POINTER(wintypes.DWORD)).contents.value = len(self.token_buffer.raw)
        if not buffer:
            return False
        ctypes.memmove(buffer, self.token_buffer, len(self.token_buffer.raw))
        return True

    def LookupPrivilegeValueW(self, system, name, out):
        ctypes.memmove(out, ctypes.byref(self.expected_luid), ctypes.sizeof(_Luid))
        return name == "SeChangeNotifyPrivilege"

    def CloseHandle(self, handle):
        self.calls.append(("close", handle))
        return True

    def GetCurrentProcess(self):
        return 999


def test_factory_creates_and_verifies_disable_max_privilege_token():
    api = FakeTokenAPI()
    token = WindowsRestrictedTokenFactory(advapi32=api, kernel32=api).create()
    assert isinstance(token, WindowsRestrictedToken)
    assert any(call[0] == "restrict" and getattr(call[1], "value", call[1]) == 100 and call[2] == 1 for call in api.calls)
    token.close()
    assert any(call[0] == "close" and getattr(call[1], "value", call[1]) == 200 for call in api.calls)
    assert any(call[0] == "close" and getattr(call[1], "value", call[1]) == 100 for call in api.calls)


def test_factory_rejects_token_with_another_enabled_privilege():
    api = FakeTokenAPI(enabled_extra=True)
    with pytest.raises(WindowsRestrictedTokenError, match="enabled privilege"):
        WindowsRestrictedTokenFactory(advapi32=api, kernel32=api).create()
    assert any(call[0] == "close" and getattr(call[1], "value", call[1]) == 200 for call in api.calls)
    assert any(call[0] == "close" and getattr(call[1], "value", call[1]) == 100 for call in api.calls)


def test_factory_fails_closed_when_create_restricted_token_fails():
    api = FakeTokenAPI(fail_create=True)
    with pytest.raises(WindowsRestrictedTokenError, match="CreateRestrictedToken"):
        WindowsRestrictedTokenFactory(advapi32=api, kernel32=api).create()
    assert any(call[0] == "close" and getattr(call[1], "value", call[1]) == 100 for call in api.calls)


def test_token_close_is_idempotent():
    api = FakeTokenAPI()
    token = WindowsRestrictedToken(200, api)
    token.close()
    token.close()
    assert [call for call in api.calls if call == ("close", 200)] == [("close", 200)]


def test_native_factory_requires_windows_without_injected_apis():
    if os.name == "nt":
        pytest.skip("non-Windows guard test")
    with pytest.raises(OSError, match="only on Windows"):
        WindowsRestrictedTokenFactory()


def test_factory_verifies_token_attached_to_child_process():
    api = FakeTokenAPI()
    factory = WindowsRestrictedTokenFactory(advapi32=api, kernel32=api)
    token = factory.create()
    token.verify_process(4321)
    assert any(call[0] == "open" and call[1] == 4321 and call[2] == 8 for call in api.calls)
    token.close()


def test_token_close_failure_retains_handle_and_allows_retry():
    class FailingCloseAPI(FakeTokenAPI):
        def __init__(self):
            super().__init__()
            self.fail_once = True
        def CloseHandle(self, handle):
            self.calls.append(("close", handle))
            if self.fail_once and getattr(handle, "value", handle) == 200:
                self.fail_once = False
                return False
            return True

    api = FailingCloseAPI()
    token = WindowsRestrictedToken(200, api)
    with pytest.raises(WindowsRestrictedTokenError, match="CloseHandle"):
        token.close()
    assert token.handle == 200
    assert token._closed is False
    token.close()
    assert token.handle is None
    assert token._closed is True


def test_factory_does_not_return_token_when_source_handle_cleanup_fails():
    class SourceCloseFailure(FakeTokenAPI):
        def CloseHandle(self, handle):
            self.calls.append(("close", handle))
            if getattr(handle, "value", handle) == 100:
                return False
            return True

    api = SourceCloseFailure()
    with pytest.raises(WindowsRestrictedTokenError, match="cleanup failed") as exc_info:
        WindowsRestrictedTokenFactory(advapi32=api, kernel32=api).create()
    assert "source token" in " ".join(map(str, exc_info.value.cleanup_errors)).lower()
    assert any(call[0] == "close" and getattr(call[1], "value", call[1]) == 200 for call in api.calls)

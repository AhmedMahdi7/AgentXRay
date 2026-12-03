"""Provision a segmented NTFS workspace for a Low-IL AppContainer.

The Package SID receives read/execute on the workspace root and staged runtime,
source and evidence files. Write/delete is limited to a dedicated ``work/``
subtree, which also receives an inheritable Low Integrity mandatory label so
MIC does not block the intended Low-IL writes. Native Windows access tests are
still required to verify the resulting access checks.
"""
from __future__ import annotations

import ctypes
import errno
from ctypes import wintypes
from dataclasses import dataclass
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

_ERROR_SUCCESS = 0
_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_LABEL_SECURITY_INFORMATION = 0x00000010
_SDDL_REVISION_1 = 1
_WORK_LOW_INTEGRITY_SDDL = "S:(ML;OICI;NW;;;LW)"
_GRANT_ACCESS = 1
_NO_INHERITANCE = 0
_SUB_CONTAINERS_AND_OBJECTS_INHERIT = 0x3
_TRUSTEE_IS_SID = 0
_TRUSTEE_IS_UNKNOWN = 0

# File-specific access masks. No WRITE_DAC or WRITE_OWNER is granted.
_FILE_GENERIC_READ = 0x00120089
_FILE_GENERIC_WRITE = 0x00120116
_FILE_GENERIC_EXECUTE = 0x001200A0
_DELETE = 0x00010000
_DRIVE_FIXED = 3
_WORKSPACE_READ_EXECUTE = _FILE_GENERIC_READ | _FILE_GENERIC_EXECUTE
_WORKSPACE_ACCESS = _WORKSPACE_READ_EXECUTE | _FILE_GENERIC_WRITE | _DELETE
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_ACL_SIZE_INFORMATION = 2
_ACCESS_ALLOWED_ACE_TYPE = 0
_ACCESS_DENIED_ACE_TYPE = 1
_SYSTEM_MANDATORY_LABEL_ACE_TYPE = 0x11
_OBJECT_INHERIT_ACE = 0x01
_CONTAINER_INHERIT_ACE = 0x02
_INHERITED_ACE = 0x10
_INHERIT_ONLY_ACE = 0x08
_NO_PROPAGATE_INHERIT_ACE = 0x04
_SYSTEM_MANDATORY_LABEL_NO_WRITE_UP = 0x01


def _is_reparse_point(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


class _AclSizeInformation(ctypes.Structure):
    _fields_ = [
        ("AceCount", wintypes.DWORD),
        ("AclBytesInUse", wintypes.DWORD),
        ("AclBytesFree", wintypes.DWORD),
    ]


class _AceHeader(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", ctypes.c_ushort),
    ]


class _TrusteeW(ctypes.Structure):
    _fields_ = [
        ("pMultipleTrustee", ctypes.c_void_p),
        ("MultipleTrusteeOperation", ctypes.c_int),
        ("TrusteeForm", ctypes.c_int),
        ("TrusteeType", ctypes.c_int),
        ("ptstrName", ctypes.c_void_p),
    ]


class _ExplicitAccessW(ctypes.Structure):
    _fields_ = [
        ("grfAccessPermissions", wintypes.DWORD),
        ("grfAccessMode", ctypes.c_int),
        ("grfInheritance", wintypes.DWORD),
        ("Trustee", _TrusteeW),
    ]


class WindowsFilesystemIsolationError(RuntimeError):
    """Raised when a dedicated AppContainer workspace cannot be secured."""


@dataclass
class WindowsFilesystemWorkspace:
    path: str
    package_sid: Any
    _advapi32: Any
    _kernel32: Any
    work_path: str | None = None
    verification_evidence: tuple[str, ...] = ()
    _closed: bool = False
    cleanup_pending: bool = False
    cleanup_errors: tuple[str, ...] = ()

    @property
    def execution_path(self) -> str:
        return self.work_path or os.path.join(self.path, "work")

    def close(self) -> None:
        """Remove an empty workspace and explicitly report deferred cleanup.

        Non-empty output is intentionally preserved for inspection. Other
        filesystem errors are surfaced and leave ownership retryable.
        """
        if self._closed:
            return
        if self.work_path and os.path.isdir(self.work_path):
            try:
                os.rmdir(self.work_path)
            except OSError as error:
                if error.errno in (errno.ENOTEMPTY, errno.EEXIST) or getattr(error, "winerror", None) == 145:
                    self.cleanup_pending = True
                    self._closed = True
                    return
                raise WindowsFilesystemIsolationError(
                    f"Workspace work-directory cleanup failed for {self.work_path!r}: {error}"
                ) from error
        try:
            os.rmdir(self.path)
        except OSError as error:
            if error.errno in (errno.ENOTEMPTY, errno.EEXIST) or getattr(error, "winerror", None) == 145:
                self.cleanup_pending = True
                self._closed = True
                return
            raise WindowsFilesystemIsolationError(
                f"Workspace cleanup failed for {self.path!r}: {error}"
            ) from error
        self._closed = True

    def cleanup_tree(self) -> None:
        """Remove workspace contents without traversing symlinks/reparse points.

        Call only after the Job Object reports zero active processes and all
        process/pipe handles are closed. Reparse points are unlinked as entries;
        their targets are never traversed.
        """
        if self._closed:
            return
        root = self.path
        if not os.path.lexists(root):
            self._closed = True
            return
        try:
            root_info = os.lstat(root)
        except OSError as error:
            raise WindowsFilesystemIsolationError(f"Workspace root cannot be inspected: {error}") from error
        if stat.S_ISLNK(root_info.st_mode) or _is_reparse_point(root_info) or not stat.S_ISDIR(root_info.st_mode):
            raise WindowsFilesystemIsolationError("Workspace root is not a normal directory; refusing recursive cleanup")

        errors: list[str] = []

        def remove_entry(path: str) -> None:
            try:
                info = os.lstat(path)
                reparse = stat.S_ISLNK(info.st_mode) or _is_reparse_point(info)
                if reparse:
                    if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
                        os.rmdir(path)
                    else:
                        os.unlink(path)
                    return
                if stat.S_ISDIR(info.st_mode):
                    with os.scandir(path) as entries:
                        children = [entry.path for entry in entries]
                    for child in children:
                        remove_entry(child)
                    os.rmdir(path)
                else:
                    os.unlink(path)
            except OSError as error:
                errors.append(f"{path}: {error}")

        try:
            with os.scandir(root) as entries:
                children = [entry.path for entry in entries]
        except OSError as error:
            raise WindowsFilesystemIsolationError(f"Workspace enumeration failed: {error}") from error
        for child in children:
            remove_entry(child)
        if errors:
            self.cleanup_errors = tuple(errors)
            self.cleanup_pending = True
            raise WindowsFilesystemIsolationError("Workspace recursive cleanup failed: " + "; ".join(errors))
        try:
            os.rmdir(root)
        except OSError as error:
            self.cleanup_errors = (f"{root}: {error}",)
            self.cleanup_pending = True
            raise WindowsFilesystemIsolationError(f"Workspace root cleanup failed: {error}") from error
        self.cleanup_errors = ()
        self.cleanup_pending = False
        self._closed = True

    def __enter__(self) -> "WindowsFilesystemWorkspace":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class WindowsFilesystemSandbox:
    """Grant read/execute on the workspace root and write access only to work/."""

    def __init__(self, *, advapi32: Any | None = None, kernel32: Any | None = None) -> None:
        if advapi32 is None or kernel32 is None:
            if os.name != "nt":
                raise OSError("Windows filesystem ACL APIs are available only on Windows")
            advapi32 = advapi32 or ctypes.WinDLL("advapi32", use_last_error=True)
            kernel32 = kernel32 or ctypes.WinDLL("kernel32", use_last_error=True)
            advapi32.GetNamedSecurityInfoW.argtypes = [
                wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD,
                ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
                ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
            ]
            advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
            advapi32.SetEntriesInAclW.argtypes = [
                wintypes.ULONG, ctypes.POINTER(_ExplicitAccessW), ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            advapi32.SetEntriesInAclW.restype = wintypes.DWORD
            advapi32.SetNamedSecurityInfoW.argtypes = [
                wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ]
            advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
                wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD),
            ]
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
            advapi32.GetSecurityDescriptorSacl.argtypes = [
                ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL),
            ]
            advapi32.GetSecurityDescriptorSacl.restype = wintypes.BOOL
            advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, wintypes.LPVOID, wintypes.DWORD, ctypes.c_int]
            advapi32.GetAclInformation.restype = wintypes.BOOL
            advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
            advapi32.GetAce.restype = wintypes.BOOL
            advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            advapi32.EqualSid.restype = wintypes.BOOL
            kernel32.LocalFree.argtypes = [ctypes.c_void_p]
            kernel32.LocalFree.restype = ctypes.c_void_p
            kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
            kernel32.GetFileAttributesW.restype = wintypes.DWORD
            kernel32.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
            kernel32.GetVolumePathNameW.restype = wintypes.BOOL
            kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
            kernel32.GetDriveTypeW.restype = wintypes.UINT
            kernel32.GetVolumeInformationW.argtypes = [
                wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD,
            ]
            kernel32.GetVolumeInformationW.restype = wintypes.BOOL
        self._advapi32, self._kernel32 = advapi32, kernel32

    @staticmethod
    def _sid_pointer(package_sid: Any) -> ctypes.c_void_p:
        if hasattr(package_sid, "value"):
            value = package_sid.value
        else:
            value = package_sid
        if not value:
            raise ValueError("package_sid must be a non-null SID pointer")
        return ctypes.c_void_p(value)

    def _validate_local_ntfs_directory(self, path: str) -> str:
        if not isinstance(path, str) or not path:
            raise ValueError("parent_directory must be a non-empty path")
        if path.startswith("\\\\"):
            raise WindowsFilesystemIsolationError("UNC/network workspace paths are not supported")
        absolute = os.path.abspath(path)
        # Reject reparse points in every path component, not only the final
        # directory. A junction in an ancestor could redirect workspace
        # creation to a different volume or security boundary.
        candidates = (Path(absolute), *Path(absolute).parents)
        for candidate in candidates:
            attrs = self._kernel32.GetFileAttributesW(str(candidate))
            if attrs == 0xFFFFFFFF:
                raise WindowsFilesystemIsolationError(
                    f"Workspace parent component does not exist or cannot be inspected: {candidate}"
                )
            if attrs & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
                raise WindowsFilesystemIsolationError(
                    f"Reparse-point workspace parent components are not supported: {candidate}"
                )
        volume = ctypes.create_unicode_buffer(260)
        if not self._kernel32.GetVolumePathNameW(absolute, volume, len(volume)):
            raise WindowsFilesystemIsolationError("GetVolumePathNameW failed")
        if self._kernel32.GetDriveTypeW(volume.value) != _DRIVE_FIXED:
            raise WindowsFilesystemIsolationError("Workspace must reside on a local fixed drive")
        fs_name = ctypes.create_unicode_buffer(32)
        serial, max_component, flags = wintypes.DWORD(), wintypes.DWORD(), wintypes.DWORD()
        if not self._kernel32.GetVolumeInformationW(
            volume.value, None, 0, ctypes.byref(serial), ctypes.byref(max_component),
            ctypes.byref(flags), fs_name, len(fs_name),
        ):
            raise WindowsFilesystemIsolationError("GetVolumeInformationW failed")
        if fs_name.value.upper() != "NTFS":
            raise WindowsFilesystemIsolationError("Filesystem sandbox requires NTFS ACL semantics")
        return absolute

    def _grant_package_sid(
        self, path: str, package_sid: ctypes.c_void_p, *, access_mask: int = _WORKSPACE_ACCESS,
    ) -> str:
        old_acl, security_descriptor, new_acl = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        status = int(self._advapi32.GetNamedSecurityInfoW(
            path, _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION,
            None, None, ctypes.byref(old_acl), None, ctypes.byref(security_descriptor),
        ))
        if status != _ERROR_SUCCESS:
            raise WindowsFilesystemIsolationError(f"GetNamedSecurityInfoW failed (WinError {status})")

        entry = _ExplicitAccessW()
        entry.grfAccessPermissions = access_mask
        entry.grfAccessMode = _GRANT_ACCESS
        entry.grfInheritance = _SUB_CONTAINERS_AND_OBJECTS_INHERIT
        entry.Trustee.pMultipleTrustee = None
        entry.Trustee.MultipleTrusteeOperation = 0
        entry.Trustee.TrusteeForm = _TRUSTEE_IS_SID
        entry.Trustee.TrusteeType = _TRUSTEE_IS_UNKNOWN
        entry.Trustee.ptstrName = package_sid.value
        primary_error: BaseException | None = None
        try:
            status = int(self._advapi32.SetEntriesInAclW(1, ctypes.byref(entry), old_acl, ctypes.byref(new_acl)))
            if status != _ERROR_SUCCESS or not new_acl.value:
                raise WindowsFilesystemIsolationError(f"SetEntriesInAclW failed (WinError {status})")
            status = int(self._advapi32.SetNamedSecurityInfoW(
                path, _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION,
                None, None, new_acl, None,
            ))
            if status != _ERROR_SUCCESS:
                raise WindowsFilesystemIsolationError(f"SetNamedSecurityInfoW failed (WinError {status})")
        except BaseException as error:
            primary_error = error
            raise
        finally:
            cleanup_errors: list[str] = []
            for label, pointer in (("new ACL", new_acl), ("security descriptor", security_descriptor)):
                if pointer.value:
                    try:
                        # LocalFree returns NULL on success and the still-owned
                        # pointer on failure.
                        if self._kernel32.LocalFree(pointer):
                            cleanup_errors.append(f"LocalFree({label}) failed")
                    except BaseException as error:
                        cleanup_errors.append(f"LocalFree({label}) raised {error!r}")
            if cleanup_errors:
                if primary_error is not None:
                    primary_error.cleanup_errors = tuple(cleanup_errors)
                    if hasattr(primary_error, "add_note"):
                        primary_error.add_note("ACL allocation cleanup failed: " + "; ".join(cleanup_errors))
                else:
                    raise WindowsFilesystemIsolationError("ACL allocation cleanup failed: " + "; ".join(cleanup_errors))
        return self._verify_package_sid_ace(path, package_sid, access_mask)

    def _verify_package_sid_ace(self, path: str, package_sid: ctypes.c_void_p, expected_access: int) -> str:
        """Read back the DACL and verify the explicit inheritable Package SID ACE."""
        get_acl_info = getattr(self._advapi32, "GetAclInformation", None)
        get_ace = getattr(self._advapi32, "GetAce", None)
        equal_sid = getattr(self._advapi32, "EqualSid", None)
        if get_acl_info is None or get_ace is None or equal_sid is None:
            raise WindowsFilesystemIsolationError("DACL read-back APIs are unavailable")

        dacl = ctypes.c_void_p()
        security_descriptor = ctypes.c_void_p()
        status = int(self._advapi32.GetNamedSecurityInfoW(
            path, _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION,
            None, None, ctypes.byref(dacl), None, ctypes.byref(security_descriptor),
        ))
        if status != _ERROR_SUCCESS or not dacl.value or not security_descriptor.value:
            raise WindowsFilesystemIsolationError(
                f"GetNamedSecurityInfoW(DACL) read-back failed (WinError {status})"
            )
        primary_error: BaseException | None = None
        try:
            acl_info = _AclSizeInformation()
            if not get_acl_info(dacl, ctypes.byref(acl_info), ctypes.sizeof(acl_info), _ACL_SIZE_INFORMATION):
                raise WindowsFilesystemIsolationError("GetAclInformation failed during DACL read-back")
            expected_inheritance = _OBJECT_INHERIT_ACE | _CONTAINER_INHERIT_ACE
            explicit_allow_count = 0
            allowed_union = 0
            for index in range(int(acl_info.AceCount)):
                ace_pointer = ctypes.c_void_p()
                if not get_ace(dacl, index, ctypes.byref(ace_pointer)) or not ace_pointer.value:
                    raise WindowsFilesystemIsolationError(f"GetAce failed during DACL read-back at index {index}")
                header = ctypes.cast(ace_pointer, ctypes.POINTER(_AceHeader)).contents
                if header.AceType not in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
                    continue
                mask = ctypes.cast(ace_pointer.value + ctypes.sizeof(_AceHeader), ctypes.POINTER(wintypes.DWORD)).contents.value
                sid_pointer = ctypes.c_void_p(ace_pointer.value + ctypes.sizeof(_AceHeader) + ctypes.sizeof(wintypes.DWORD))
                if not equal_sid(sid_pointer, package_sid):
                    continue
                if header.AceType == _ACCESS_DENIED_ACE_TYPE and (int(mask) & expected_access):
                    raise WindowsFilesystemIsolationError("DACL contains a deny ACE for required Package SID access")
                if header.AceType == _ACCESS_ALLOWED_ACE_TYPE:
                    allowed_union |= int(mask)
                    if not (header.AceFlags & _INHERITED_ACE):
                        explicit_allow_count += 1
                        if int(mask) != expected_access or header.AceFlags != expected_inheritance:
                            raise WindowsFilesystemIsolationError(
                                "Explicit Package SID allow ACE has unexpected access mask or inheritance flags"
                            )
            if explicit_allow_count != 1 or allowed_union != expected_access:
                raise WindowsFilesystemIsolationError(
                    "DACL read-back Package SID rights mismatch "
                    f"(expected=0x{expected_access:08x}, effective-allow-union=0x{allowed_union:08x}, "
                    f"explicit-allow-count={explicit_allow_count})"
                )
        except BaseException as error:
            primary_error = error
            raise
        finally:
            if self._kernel32.LocalFree(security_descriptor):
                cleanup_error = WindowsFilesystemIsolationError("LocalFree(DACL read-back descriptor) failed")
                if primary_error is not None:
                    primary_error.add_note(str(cleanup_error))
                else:
                    raise cleanup_error
        return (
            f"GetNamedSecurityInfoW(DACL): Package SID explicit inheritable ACE verified "
            f"for {path!r}; access=0x{expected_access:08x}"
        )

    def _verify_low_integrity_label(self, path: str, expected_descriptor: ctypes.c_void_p) -> str:
        """Read back and validate the Low IL mandatory label ACE on work/."""
        get_sacl = getattr(self._advapi32, "GetSecurityDescriptorSacl", None)
        get_acl_info = getattr(self._advapi32, "GetAclInformation", None)
        get_ace = getattr(self._advapi32, "GetAce", None)
        equal_sid = getattr(self._advapi32, "EqualSid", None)
        if get_sacl is None or get_acl_info is None or get_ace is None or equal_sid is None:
            raise WindowsFilesystemIsolationError("Mandatory label read-back APIs are unavailable")

        actual_descriptor = ctypes.c_void_p()
        status = int(self._advapi32.GetNamedSecurityInfoW(
            path, _SE_FILE_OBJECT, _LABEL_SECURITY_INFORMATION,
            None, None, None, None, ctypes.byref(actual_descriptor),
        ))
        if status != _ERROR_SUCCESS or not actual_descriptor.value:
            raise WindowsFilesystemIsolationError(
                f"GetNamedSecurityInfoW(LABEL_SECURITY_INFORMATION) failed (WinError {status})"
            )

        def find_low_label(descriptor: ctypes.c_void_p) -> list[tuple[int, int, ctypes.c_void_p]]:
            present = wintypes.BOOL(0)
            sacl = ctypes.c_void_p()
            defaulted = wintypes.BOOL(0)
            if not get_sacl(descriptor, ctypes.byref(present), ctypes.byref(sacl), ctypes.byref(defaulted)):
                raise WindowsFilesystemIsolationError("GetSecurityDescriptorSacl failed during label read-back")
            if not present.value or not sacl.value:
                raise WindowsFilesystemIsolationError("Mandatory label SACL is absent")
            acl_info = _AclSizeInformation()
            if not get_acl_info(sacl, ctypes.byref(acl_info), ctypes.sizeof(acl_info), _ACL_SIZE_INFORMATION):
                raise WindowsFilesystemIsolationError("GetAclInformation failed during label read-back")
            matches: list[tuple[int, int, ctypes.c_void_p]] = []
            for index in range(int(acl_info.AceCount)):
                ace_pointer = ctypes.c_void_p()
                if not get_ace(sacl, index, ctypes.byref(ace_pointer)) or not ace_pointer.value:
                    raise WindowsFilesystemIsolationError(f"GetAce failed during label read-back at index {index}")
                header = ctypes.cast(ace_pointer, ctypes.POINTER(_AceHeader)).contents
                if header.AceType != _SYSTEM_MANDATORY_LABEL_ACE_TYPE:
                    continue
                mask = ctypes.cast(ace_pointer.value + ctypes.sizeof(_AceHeader), ctypes.POINTER(wintypes.DWORD)).contents.value
                sid_pointer = ctypes.c_void_p(ace_pointer.value + ctypes.sizeof(_AceHeader) + ctypes.sizeof(wintypes.DWORD))
                matches.append((int(header.AceFlags), int(mask), sid_pointer))
            return matches

        primary_error: BaseException | None = None
        try:
            expected = find_low_label(expected_descriptor)
            actual = find_low_label(actual_descriptor)
            if len(expected) != 1 or len(actual) != 1:
                raise WindowsFilesystemIsolationError(
                    f"Expected exactly one mandatory label ACE (expected={len(expected)}, actual={len(actual)})"
                )
            expected_flags, expected_mask, expected_sid = expected[0]
            actual_flags, actual_mask, actual_sid = actual[0]
            required_flags = _OBJECT_INHERIT_ACE | _CONTAINER_INHERIT_ACE
            if (expected_flags & required_flags) != required_flags or expected_mask != _SYSTEM_MANDATORY_LABEL_NO_WRITE_UP:
                raise WindowsFilesystemIsolationError("Configured Low IL label descriptor is internally inconsistent")
            if (actual_flags & required_flags) != required_flags or actual_mask != _SYSTEM_MANDATORY_LABEL_NO_WRITE_UP:
                raise WindowsFilesystemIsolationError("Read-back Low IL label flags or policy mask mismatch")
            if not equal_sid(actual_sid, expected_sid):
                raise WindowsFilesystemIsolationError("Read-back mandatory integrity SID does not match Low IL")
        except BaseException as error:
            primary_error = error
            raise
        finally:
            if self._kernel32.LocalFree(actual_descriptor):
                cleanup_error = WindowsFilesystemIsolationError("LocalFree(label read-back descriptor) failed")
                if primary_error is not None:
                    primary_error.add_note(str(cleanup_error))
                else:
                    raise cleanup_error
        return f"GetNamedSecurityInfoW(LABEL_SECURITY_INFORMATION): inheritable Low IL NW label verified on {path!r}"

    def _apply_low_integrity_label(self, path: str) -> str:
        """Label the writable subtree Low IL so Low-IL AppContainer writes pass MIC."""
        convert = getattr(self._advapi32, "ConvertStringSecurityDescriptorToSecurityDescriptorW", None)
        get_sacl = getattr(self._advapi32, "GetSecurityDescriptorSacl", None)
        if convert is None or get_sacl is None:
            raise WindowsFilesystemIsolationError("Mandatory integrity label APIs are unavailable")

        security_descriptor = ctypes.c_void_p()
        descriptor_size = wintypes.DWORD(0)
        if not convert(
            _WORK_LOW_INTEGRITY_SDDL, _SDDL_REVISION_1,
            ctypes.byref(security_descriptor), ctypes.byref(descriptor_size),
        ) or not security_descriptor.value:
            raise WindowsFilesystemIsolationError("ConvertStringSecurityDescriptorToSecurityDescriptorW failed")

        primary_error: BaseException | None = None
        try:
            sacl_present = wintypes.BOOL(0)
            sacl = ctypes.c_void_p()
            sacl_defaulted = wintypes.BOOL(0)
            if not get_sacl(
                security_descriptor, ctypes.byref(sacl_present), ctypes.byref(sacl), ctypes.byref(sacl_defaulted)
            ) or not sacl_present.value or not sacl.value:
                raise WindowsFilesystemIsolationError("GetSecurityDescriptorSacl failed for Low IL label")
            status = int(self._advapi32.SetNamedSecurityInfoW(
                path, _SE_FILE_OBJECT, _LABEL_SECURITY_INFORMATION,
                None, None, None, sacl,
            ))
            if status != _ERROR_SUCCESS:
                raise WindowsFilesystemIsolationError(
                    f"SetNamedSecurityInfoW(LABEL_SECURITY_INFORMATION) failed (WinError {status})"
                )
            evidence = self._verify_low_integrity_label(path, security_descriptor)
        except BaseException as error:
            primary_error = error
            raise
        finally:
            try:
                if self._kernel32.LocalFree(security_descriptor):
                    cleanup_error = WindowsFilesystemIsolationError("LocalFree(Low IL security descriptor) failed")
                    if primary_error is not None:
                        primary_error.add_note(str(cleanup_error))
                    else:
                        raise cleanup_error
            except BaseException as cleanup_error:
                if primary_error is not None:
                    primary_error.add_note(f"Low IL security descriptor cleanup failed: {cleanup_error!r}")
                else:
                    raise
        return evidence

    def create_workspace(self, parent_directory: str, package_sid: Any, *, prefix: str = "agent-test-") -> WindowsFilesystemWorkspace:
        sid = self._sid_pointer(package_sid)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", prefix):
            raise ValueError("prefix must contain only letters, digits, underscore, or hyphen")
        parent = self._validate_local_ntfs_directory(parent_directory)
        path = tempfile.mkdtemp(prefix=prefix, dir=parent)
        try:
            # Re-check the created directory itself before changing its DACL.
            attrs = self._kernel32.GetFileAttributesW(path)
            if attrs == 0xFFFFFFFF or not (attrs & 0x10) or (attrs & 0x400):
                raise WindowsFilesystemIsolationError("Created workspace is not a normal directory")
            # The workspace root and all staged runtime/source/evidence files
            # are read/execute-only for the AppContainer Package SID.
            verification_evidence = [
                self._grant_package_sid(path, sid, access_mask=_WORKSPACE_READ_EXECUTE)
            ]
            work_path = os.path.join(path, "work")
            os.mkdir(work_path)
            work_attrs = self._kernel32.GetFileAttributesW(work_path)
            if work_attrs == 0xFFFFFFFF or not (work_attrs & 0x10) or (work_attrs & 0x400):
                raise WindowsFilesystemIsolationError("Created writable work directory is not a normal directory")
            # Only this dedicated subtree receives write/delete permissions.
            verification_evidence.append(
                self._grant_package_sid(work_path, sid, access_mask=_WORKSPACE_ACCESS)
            )
            # AppContainer tokens run at Low IL. DACL grants alone cannot
            # override MIC's default NO_WRITE_UP against a Medium-IL folder.
            verification_evidence.append(self._apply_low_integrity_label(work_path))
            return WindowsFilesystemWorkspace(
                path, sid, self._advapi32, self._kernel32, work_path, tuple(verification_evidence)
            )
        except BaseException as setup_error:
            cleanup_errors: list[str] = []
            work_path = os.path.join(path, "work")
            for cleanup_path in (work_path, path):
                try:
                    os.rmdir(cleanup_path)
                except OSError as cleanup_error:
                    if os.path.exists(cleanup_path):
                        cleanup_errors.append(f"{cleanup_path}: {cleanup_error}")
            if cleanup_errors:
                setup_error.workspace_path = path
                setup_error.cleanup_errors = tuple(cleanup_errors)
                if hasattr(setup_error, "add_note"):
                    setup_error.add_note(
                        "Workspace setup failed and cleanup also failed: " + "; ".join(cleanup_errors)
                    )
            raise

"""Manifest-bound staging for a controlled Windows Python test runtime.

The runtime bundle is provisioned by a trusted release process. Its manifest
must be pinned by an expected SHA-256 digest supplied out-of-band by trusted
deployment configuration; a bundle cannot authenticate its own manifest.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tempfile
from typing import Any, Mapping

_SHA256_LENGTH = 64
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{index}" for index in range(1, 10)}
    | {f"LPT{index}" for index in range(1, 10)}
)
_COPY_CHUNK_SIZE = 1024 * 1024


class RuntimeStagingError(RuntimeError):
    """Raised when a runtime bundle cannot be safely validated or staged."""


def _validate_relative_path(value: str, *, field_name: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError(f"{field_name} must be a non-empty relative path")
    if "\\" in value or value.startswith("/") or ":" in value:
        raise ValueError(f"{field_name} must use a relative POSIX path without drive or ADS syntax")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"{field_name} contains an unsafe path component")
    for part in parts:
        if part.endswith((".", " ")) or any(ord(char) < 32 or char in '<>"|?*' for char in part):
            raise ValueError(f"{field_name} contains a Windows-invalid or ambiguous component")
        base = part.split(".", 1)[0].rstrip(" .").upper()
        if base in _WINDOWS_RESERVED_NAMES:
            raise ValueError(f"{field_name} contains a reserved Windows device name")
    normalized = PurePosixPath(*parts).as_posix()
    if normalized != value:
        raise ValueError(f"{field_name} is not in canonical relative-path form")
    return normalized


def _is_reparse_point(path_stat: os.stat_result) -> bool:
    attributes = getattr(path_stat, "st_file_attributes", 0)
    return bool(attributes & _FILE_ATTRIBUTE_REPARSE_POINT)


@dataclass(frozen=True)
class RuntimeBundleFile:
    path: str
    sha256: str
    size_bytes: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", _validate_relative_path(self.path, field_name="file path"))
        if not isinstance(self.sha256, str) or len(self.sha256) != _SHA256_LENGTH or any(
            char not in "0123456789abcdef" for char in self.sha256
        ):
            raise ValueError("file sha256 must be a lowercase 64-character SHA-256 digest")
        if isinstance(self.size_bytes, bool) or not isinstance(self.size_bytes, int) or self.size_bytes < 0:
            raise ValueError("size_bytes must be a non-negative integer")


@dataclass(frozen=True)
class RuntimeBundleManifest:
    """Immutable inventory of every file required by the isolated runtime."""

    format_version: str
    entrypoint: str
    files: tuple[RuntimeBundleFile, ...]
    python_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.format_version != "1.0":
            raise ValueError("unsupported runtime bundle manifest format_version")
        object.__setattr__(self, "entrypoint", _validate_relative_path(self.entrypoint, field_name="entrypoint"))
        if not self.entrypoint.lower().endswith(".exe"):
            raise ValueError("runtime entrypoint must be a Windows executable (.exe)")
        if not isinstance(self.files, tuple) or not self.files or any(
            not isinstance(item, RuntimeBundleFile) for item in self.files
        ):
            raise ValueError("files must be a non-empty tuple of RuntimeBundleFile entries")
        paths = [item.path.casefold() for item in self.files]
        if any(path == "work" or path.startswith("work/") for path in paths):
            raise ValueError("runtime bundle files cannot be placed in the writable work subtree")
        if len(paths) != len(set(paths)):
            raise ValueError("runtime bundle contains duplicate paths ignoring case")
        if self.entrypoint not in {item.path for item in self.files}:
            raise ValueError("entrypoint must refer to an exact file path in the manifest")
        for path in paths:
            for other in paths:
                if path != other and other.startswith(path + "/"):
                    raise ValueError("runtime manifest contains a file/directory path collision")
        if not isinstance(self.python_paths, tuple):
            raise TypeError("python_paths must be a tuple")
        normalized_paths = tuple(
            _validate_relative_path(item, field_name="python path") for item in self.python_paths
        )
        if any(item.casefold() == "work" or item.casefold().startswith("work/") for item in normalized_paths):
            raise ValueError("python_paths cannot reference the writable work subtree")
        folded_python_paths = [item.casefold() for item in normalized_paths]
        if len(folded_python_paths) != len(set(folded_python_paths)):
            raise ValueError("python_paths contains duplicate directories ignoring case")
        file_paths = tuple(item.path.casefold() for item in self.files)
        for python_path in normalized_paths:
            prefix = python_path.casefold() + "/"
            if not any(path.startswith(prefix) for path in file_paths):
                raise ValueError(f"python_path has no files in the manifest: {python_path}")
        object.__setattr__(self, "python_paths", normalized_paths)

    def to_dict(self) -> dict[str, Any]:
        return {
            "format_version": self.format_version,
            "entrypoint": self.entrypoint,
            "python_paths": list(self.python_paths),
            "files": [
                {"path": item.path, "sha256": item.sha256, "size_bytes": item.size_bytes}
                for item in sorted(self.files, key=lambda entry: entry.path.casefold())
            ],
        }

    @property
    def sha256(self) -> str:
        canonical = json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RuntimeBundleManifest":
        if not isinstance(value, Mapping):
            raise TypeError("runtime bundle manifest must be a mapping")
        expected = {"format_version", "entrypoint", "python_paths", "files"}
        if set(value) != expected:
            raise ValueError("runtime bundle manifest fields do not match the required schema")
        if not isinstance(value["files"], list) or not isinstance(value["python_paths"], list):
            raise TypeError("manifest files and python_paths must be lists")
        files: list[RuntimeBundleFile] = []
        for item in value["files"]:
            if not isinstance(item, Mapping) or set(item) != {"path", "sha256", "size_bytes"}:
                raise ValueError("invalid runtime bundle file entry")
            files.append(RuntimeBundleFile(**item))
        return cls(
            format_version=value["format_version"],
            entrypoint=value["entrypoint"],
            files=tuple(files),
            python_paths=tuple(value["python_paths"]),
        )


@dataclass(frozen=True)
class TrustedRuntimeBundle:
    """Runtime bundle plus an out-of-band pinned manifest digest."""

    root: Path
    manifest: RuntimeBundleManifest
    expected_manifest_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.manifest, RuntimeBundleManifest):
            raise TypeError("manifest must be RuntimeBundleManifest")
        digest = self.expected_manifest_sha256
        if not isinstance(digest, str) or len(digest) != _SHA256_LENGTH or any(
            char not in "0123456789abcdef" for char in digest
        ):
            raise ValueError("expected_manifest_sha256 must be a lowercase SHA-256 digest")
        if self.manifest.sha256 != digest:
            raise RuntimeStagingError("runtime manifest digest does not match trusted deployment pin")
        raw_root = Path(self.root).absolute()
        root_stat = None
        for candidate in (raw_root, *raw_root.parents):
            try:
                candidate_stat = candidate.lstat()
            except OSError as error:
                raise RuntimeStagingError(f"runtime bundle path component cannot be inspected: {candidate}: {error}") from error
            if stat.S_ISLNK(candidate_stat.st_mode) or _is_reparse_point(candidate_stat):
                raise RuntimeStagingError(f"runtime bundle path cannot contain symlink/reparse components: {candidate}")
            if candidate == raw_root:
                root_stat = candidate_stat
        if root_stat is None or not stat.S_ISDIR(root_stat.st_mode):
            raise RuntimeStagingError("runtime bundle root must be a normal directory")
        object.__setattr__(self, "root", raw_root.resolve(strict=True))


def load_trusted_runtime_bundle(
    root: str | Path,
    manifest_path: str | Path,
    *,
    expected_manifest_sha256: str,
    max_manifest_bytes: int = 16 * 1024 * 1024,
) -> TrustedRuntimeBundle:
    """Load a bundle manifest only when its exact canonical digest is pinned."""
    if isinstance(max_manifest_bytes, bool) or not isinstance(max_manifest_bytes, int) or max_manifest_bytes <= 0:
        raise ValueError("max_manifest_bytes must be a positive integer")
    path = Path(manifest_path).absolute()
    try:
        info = path.lstat()
    except OSError as error:
        raise RuntimeStagingError(f"runtime manifest cannot be inspected: {error}") from error
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or _is_reparse_point(info):
        raise RuntimeStagingError("runtime manifest must be a normal non-reparse file")
    if info.st_size > max_manifest_bytes:
        raise RuntimeStagingError("runtime manifest exceeds configured size limit")

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise RuntimeStagingError(f"runtime manifest contains duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        raw_bytes = path.read_bytes()
        if len(raw_bytes) > max_manifest_bytes:
            raise RuntimeStagingError("runtime manifest grew beyond configured size limit")
        raw_text = raw_bytes.decode("utf-8")
        raw = json.loads(raw_text, object_pairs_hook=reject_duplicate_keys)
        manifest = RuntimeBundleManifest.from_dict(raw)
        return TrustedRuntimeBundle(Path(root), manifest, expected_manifest_sha256)
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as error:
        if isinstance(error, RuntimeStagingError):
            raise
        raise RuntimeStagingError(f"runtime manifest could not be loaded: {error}") from error


@dataclass(frozen=True)
class StagedRuntime:
    root: Path
    entrypoint: Path
    python_paths: tuple[Path, ...]
    staged_files: tuple[Path, ...]
    manifest_sha256: str


@dataclass(frozen=True)
class StagedControlFile:
    path: Path
    sha256: str
    size_bytes: int



class WindowsRuntimeStager:
    """Copy and hash-check a pinned runtime bundle into one AppContainer workspace."""

    def __init__(self, *, max_total_bytes: int = 4 * 1024 * 1024 * 1024) -> None:
        if isinstance(max_total_bytes, bool) or not isinstance(max_total_bytes, int) or max_total_bytes <= 0:
            raise ValueError("max_total_bytes must be a positive integer")
        self.max_total_bytes = max_total_bytes

    def stage(self, bundle: TrustedRuntimeBundle, workspace: Any) -> StagedRuntime:
        if not isinstance(bundle, TrustedRuntimeBundle):
            raise TypeError("bundle must be TrustedRuntimeBundle")
        workspace_path = getattr(workspace, "path", None)
        if not isinstance(workspace_path, str) or not workspace_path or getattr(workspace, "_closed", True):
            raise TypeError("workspace must be an open WindowsFilesystemWorkspace")
        total_bytes = sum(entry.size_bytes for entry in bundle.manifest.files)
        if total_bytes > self.max_total_bytes:
            raise RuntimeStagingError("runtime bundle exceeds configured total staging size limit")
        destination_root = Path(workspace_path).absolute()
        self._require_normal_directory(destination_root, "workspace")
        created_files: list[Path] = []
        created_directories: list[Path] = []
        try:
            for entry in bundle.manifest.files:
                source = self._source_file(bundle.root, entry.path)
                destination = destination_root.joinpath(*PurePosixPath(entry.path).parts)
                self._ensure_destination_parent(destination_root, destination.parent, created_directories)
                if destination.exists() or destination.is_symlink():
                    raise RuntimeStagingError(f"staging destination already exists: {entry.path}")
                source_hash = hashlib.sha256()
                copied = 0
                try:
                    with source.open("rb") as source_stream, destination.open("xb") as destination_stream:
                        created_files.append(destination)
                        while True:
                            chunk = source_stream.read(_COPY_CHUNK_SIZE)
                            if not chunk:
                                break
                            copied += len(chunk)
                            if copied > entry.size_bytes:
                                raise RuntimeStagingError(f"runtime source grew beyond manifest size: {entry.path}")
                            source_hash.update(chunk)
                            destination_stream.write(chunk)
                        destination_stream.flush()
                        os.fsync(destination_stream.fileno())
                except OSError as error:
                    raise RuntimeStagingError(f"failed to stage runtime file {entry.path}: {error}") from error
                if copied != entry.size_bytes or source_hash.hexdigest() != entry.sha256:
                    raise RuntimeStagingError(f"runtime source digest/size mismatch: {entry.path}")
                self._verify_staged_file(destination, entry)

            entrypoint = destination_root.joinpath(*PurePosixPath(bundle.manifest.entrypoint).parts)
            python_paths = tuple(
                destination_root.joinpath(*PurePosixPath(item).parts) for item in bundle.manifest.python_paths
            )
            return StagedRuntime(
                root=destination_root,
                entrypoint=entrypoint,
                python_paths=python_paths,
                staged_files=tuple(created_files),
                manifest_sha256=bundle.manifest.sha256,
            )
        except BaseException as primary_error:
            cleanup_errors: list[str] = []
            for path in reversed(created_files):
                try:
                    path.unlink(missing_ok=True)
                except OSError as error:
                    cleanup_errors.append(f"remove staged file {path}: {error}")
            for path in reversed(created_directories):
                try:
                    path.rmdir()
                except OSError as error:
                    if path.exists():
                        cleanup_errors.append(f"remove staged directory {path}: {error}")
            if cleanup_errors:
                primary_error.cleanup_errors = tuple(cleanup_errors)
                if hasattr(primary_error, "add_note"):
                    primary_error.add_note("Runtime staging cleanup failed: " + "; ".join(cleanup_errors))
            raise

    def stage_external_file(
        self, source_path: str | Path, workspace: Any, relative_path: str, *, max_bytes: int,
        expected_sha256: str | None = None,
    ) -> StagedControlFile:
        """Stage a host-generated control input (for example evidence JSON)."""
        relative_path = _validate_relative_path(relative_path, field_name="control file path")
        if relative_path.casefold() == "work" or relative_path.casefold().startswith("work/"):
            raise ValueError("host control inputs must remain outside the writable work subtree")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        if expected_sha256 is not None and (
            not isinstance(expected_sha256, str) or len(expected_sha256) != _SHA256_LENGTH
            or any(char not in "0123456789abcdef" for char in expected_sha256)
        ):
            raise ValueError("expected_sha256 must be a lowercase SHA-256 digest")
        workspace_path = getattr(workspace, "path", None)
        if not isinstance(workspace_path, str) or not workspace_path or getattr(workspace, "_closed", True):
            raise TypeError("workspace must be an open WindowsFilesystemWorkspace")
        source = Path(source_path).absolute()
        try:
            source_info = source.lstat()
        except OSError as error:
            raise RuntimeStagingError(f"control input cannot be inspected: {error}") from error
        if not stat.S_ISREG(source_info.st_mode) or stat.S_ISLNK(source_info.st_mode) or _is_reparse_point(source_info):
            raise RuntimeStagingError("control input must be a normal, non-reparse file")
        if source_info.st_size > max_bytes:
            raise RuntimeStagingError("control input exceeds configured size limit")

        root = Path(workspace_path).absolute()
        self._require_normal_directory(root, "workspace")
        destination = root.joinpath(*PurePosixPath(relative_path).parts)
        created_directories: list[Path] = []
        created_destination = False
        try:
            self._ensure_destination_parent(root, destination.parent, created_directories)
            if destination.exists() or destination.is_symlink():
                raise RuntimeStagingError(f"control staging destination already exists: {relative_path}")
            digest = hashlib.sha256()
            copied = 0
            with source.open("rb") as source_stream:
                with destination.open("xb") as destination_stream:
                    created_destination = True
                    while True:
                        chunk = source_stream.read(_COPY_CHUNK_SIZE)
                        if not chunk:
                            break
                        copied += len(chunk)
                        if copied > max_bytes:
                            raise RuntimeStagingError("control input grew beyond configured size limit")
                        digest.update(chunk)
                        destination_stream.write(chunk)
                    destination_stream.flush()
                    os.fsync(destination_stream.fileno())
            if copied != source_info.st_size:
                raise RuntimeStagingError("control input changed while being staged")
            if expected_sha256 is not None and digest.hexdigest() != expected_sha256:
                raise RuntimeStagingError("control input digest does not match expected SHA-256")
            staged_entry = RuntimeBundleFile(relative_path, digest.hexdigest(), copied)
            self._verify_staged_file(destination, staged_entry)
            return StagedControlFile(destination, staged_entry.sha256, copied)
        except BaseException as primary_error:
            cleanup_errors: list[str] = []
            if created_destination:
                try:
                    destination.unlink(missing_ok=True)
                except OSError as error:
                    cleanup_errors.append(f"remove staged control file {destination}: {error}")
            for directory in reversed(created_directories):
                try:
                    directory.rmdir()
                except OSError as error:
                    if directory.exists():
                        cleanup_errors.append(f"remove staging directory {directory}: {error}")
            if cleanup_errors:
                primary_error.cleanup_errors = tuple(cleanup_errors)
                if hasattr(primary_error, "add_note"):
                    primary_error.add_note("Control-file staging cleanup failed: " + "; ".join(cleanup_errors))
            if isinstance(primary_error, OSError):
                raise RuntimeStagingError(f"failed to stage control input: {primary_error}") from primary_error
            raise

    def retrieve_output_file(
        self, workspace: Any, relative_path: str, destination_path: str | Path, *, max_bytes: int,
    ) -> StagedControlFile:
        """Safely retrieve a bounded child-produced file after process exit."""
        relative_path = _validate_relative_path(relative_path, field_name="output file path")
        if not relative_path.casefold().startswith("work/"):
            raise ValueError("child output must be retrieved from the writable work subtree")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        workspace_path = getattr(workspace, "path", None)
        if not isinstance(workspace_path, str) or not workspace_path or getattr(workspace, "_closed", True):
            raise TypeError("workspace must be an open WindowsFilesystemWorkspace")
        root = Path(workspace_path).absolute()
        self._require_normal_directory(root, "workspace")
        source = self._source_file(root, relative_path)
        source_info = source.lstat()
        if source_info.st_size > max_bytes:
            raise RuntimeStagingError("child output exceeds configured size limit")

        destination = Path(destination_path).absolute()
        parent = destination.parent
        self._require_normal_directory(parent, "output destination parent")
        if destination.exists() or destination.is_symlink():
            raise RuntimeStagingError("output destination already exists")

        digest = hashlib.sha256()
        copied = 0
        created_destination = False
        try:
            with source.open("rb") as source_stream:
                with destination.open("xb") as destination_stream:
                    created_destination = True
                    while True:
                        chunk = source_stream.read(_COPY_CHUNK_SIZE)
                        if not chunk:
                            break
                        copied += len(chunk)
                        if copied > max_bytes:
                            raise RuntimeStagingError("child output grew beyond configured size limit")
                        digest.update(chunk)
                        destination_stream.write(chunk)
                    destination_stream.flush()
                    os.fsync(destination_stream.fileno())
            if copied != source_info.st_size:
                raise RuntimeStagingError("child output changed while being retrieved")
            return StagedControlFile(destination, digest.hexdigest(), copied)
        except BaseException as error:
            if created_destination:
                try:
                    destination.unlink(missing_ok=True)
                except OSError as cleanup_error:
                    if hasattr(error, "add_note"):
                        error.add_note(f"Retrieved output cleanup failed: {cleanup_error!r}")
            if isinstance(error, OSError):
                raise RuntimeStagingError(f"failed to retrieve child output: {error}") from error
            raise

    @staticmethod
    def _require_normal_directory(path: Path, label: str) -> None:
        try:
            info = path.lstat()
        except OSError as error:
            raise RuntimeStagingError(f"{label} directory cannot be inspected: {error}") from error
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or _is_reparse_point(info):
            raise RuntimeStagingError(f"{label} must be a normal, non-reparse directory")

    def _source_file(self, root: Path, relative_path: str) -> Path:
        current = root
        parts = PurePosixPath(relative_path).parts
        for index, part in enumerate(parts):
            current = current / part
            try:
                info = current.lstat()
            except OSError as error:
                raise RuntimeStagingError(f"runtime source is missing or inaccessible: {relative_path}") from error
            if stat.S_ISLNK(info.st_mode) or _is_reparse_point(info):
                raise RuntimeStagingError(f"runtime source contains a symlink/reparse point: {relative_path}")
            if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
                raise RuntimeStagingError(f"runtime source parent is not a directory: {relative_path}")
            if index == len(parts) - 1 and not stat.S_ISREG(info.st_mode):
                raise RuntimeStagingError(f"runtime source is not a regular file: {relative_path}")
        try:
            resolved = current.resolve(strict=True)
            resolved.relative_to(root)
        except (OSError, ValueError) as error:
            raise RuntimeStagingError(f"runtime source escapes the bundle root: {relative_path}") from error
        return current

    def _ensure_destination_parent(self, root: Path, parent: Path, created: list[Path]) -> None:
        try:
            relative = parent.relative_to(root)
        except ValueError as error:
            raise RuntimeStagingError("staging destination escapes workspace") from error
        current = root
        for part in relative.parts:
            current = current / part
            if current.exists():
                self._require_normal_directory(current, "staging parent")
            else:
                current.mkdir()
                created.append(current)
                self._require_normal_directory(current, "new staging parent")

    def _verify_staged_file(self, path: Path, entry: RuntimeBundleFile) -> None:
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or _is_reparse_point(info):
                raise RuntimeStagingError(f"staged runtime file is not a normal file: {entry.path}")
            digest = hashlib.sha256()
            size = 0
            with path.open("rb") as stream:
                while True:
                    chunk = stream.read(_COPY_CHUNK_SIZE)
                    if not chunk:
                        break
                    size += len(chunk)
                    digest.update(chunk)
        except OSError as error:
            raise RuntimeStagingError(f"cannot verify staged runtime file {entry.path}: {error}") from error
        if size != entry.size_bytes or digest.hexdigest() != entry.sha256:
            raise RuntimeStagingError(f"staged runtime file digest/size mismatch: {entry.path}")

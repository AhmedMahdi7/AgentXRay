"""Build a pinned Windows Embeddable Python + project runtime bundle.

This builder is a trusted deployment/build-time tool. Its output manifest hash
must be pinned out-of-band in the backend deployment configuration.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
from typing import Iterable

from .runtime_staging import RuntimeBundleFile, RuntimeBundleManifest, RuntimeStagingError

_SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".tox", "node_modules", "dist", "build",
}
_SKIP_SUFFIXES = {".pyc", ".pyo", ".prechange", ".bak", ".orig", ".rej"}
_SKIP_NAMES = {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519"}


def _is_reparse(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _safe_copy_tree(source: Path, destination: Path, *, project_tree: bool) -> None:
    raw_source = source.absolute()
    source_info = raw_source.lstat()
    if not stat.S_ISDIR(source_info.st_mode) or stat.S_ISLNK(source_info.st_mode) or _is_reparse(source_info):
        raise RuntimeStagingError(f"runtime source must be a normal non-reparse directory: {raw_source}")
    source = raw_source.resolve(strict=True)
    destination.mkdir(parents=True, exist_ok=False)
    for current, dirs, files in os.walk(source, topdown=True, followlinks=False):
        current_path = Path(current)
        relative = current_path.relative_to(source)
        kept_dirs: list[str] = []
        for name in dirs:
            child = current_path / name
            info = child.lstat()
            if name.casefold() in _SKIP_DIRS:
                continue
            if stat.S_ISLNK(info.st_mode) or _is_reparse(info):
                raise RuntimeStagingError(f"runtime source contains a symlink/reparse directory: {child}")
            kept_dirs.append(name)
        dirs[:] = kept_dirs
        target_dir = destination / relative
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in files:
            child = current_path / name
            info = child.lstat()
            if stat.S_ISLNK(info.st_mode) or _is_reparse(info):
                raise RuntimeStagingError(f"runtime source contains a symlink/reparse file: {child}")
            if name.casefold() in _SKIP_NAMES or name.casefold().startswith(".env") or child.suffix.casefold() in _SKIP_SUFFIXES:
                continue
            # Never package common private key or dotenv material from project sources.
            if project_tree and child.suffix.casefold() in {".pem", ".key", ".p12", ".pfx"}:
                continue
            target = target_dir / name
            shutil.copyfile(child, target)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _walk_bundle(root: Path) -> tuple[RuntimeBundleFile, ...]:
    entries: list[RuntimeBundleFile] = []
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        for name in list(dirs):
            path = current_path / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or _is_reparse(info):
                raise RuntimeStagingError(f"built bundle contains a symlink/reparse directory: {path}")
        for name in files:
            path = current_path / name
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or _is_reparse(info):
                raise RuntimeStagingError(f"built bundle contains a non-regular file: {path}")
            relative = path.relative_to(root).as_posix()
            entries.append(RuntimeBundleFile(relative, _sha256(path), info.st_size))
    return tuple(sorted(entries, key=lambda item: item.path.casefold()))


def build_windows_runtime_bundle(
    *,
    python_root: str | Path,
    project_root: str | Path,
    output_root: str | Path,
    manifest_output: str | Path,
    python_paths: Iterable[str] = ("python/Lib/site-packages", "project"),
) -> tuple[RuntimeBundleManifest, Path]:
    """Copy a prepared embeddable Python distribution and project into a bundle."""
    python_source_input = Path(python_root).absolute()
    project_source_input = Path(project_root).absolute()
    python_source = python_source_input.resolve(strict=True)
    project_source = project_source_input.resolve(strict=True)
    bundle_root = Path(output_root).absolute()
    manifest_path = Path(manifest_output).absolute()
    if bundle_root.exists() or bundle_root.is_symlink():
        raise RuntimeStagingError("output_root must not already exist")
    if manifest_path.exists() or manifest_path.is_symlink():
        raise RuntimeStagingError("manifest_output must not already exist")

    def is_within(path: Path, parent: Path) -> bool:
        try:
            path.relative_to(parent)
            return True
        except ValueError:
            return False

    if is_within(bundle_root, python_source) or is_within(bundle_root, project_source):
        raise RuntimeStagingError("output_root must be outside both source trees")
    if is_within(manifest_path, bundle_root):
        raise RuntimeStagingError("manifest_output must be outside output_root")
    if is_within(manifest_path, python_source) or is_within(manifest_path, project_source):
        raise RuntimeStagingError("manifest_output must be outside both source trees")
    if is_within(python_source, project_source) or is_within(project_source, python_source):
        raise RuntimeStagingError("python_root and project_root must be separate, non-overlapping source trees")

    bundle_root.mkdir(parents=True, exist_ok=False)
    try:
        python_dest = bundle_root / "python"
        project_dest = bundle_root / "project"
        _safe_copy_tree(python_source_input, python_dest, project_tree=False)
        _safe_copy_tree(project_source_input, project_dest, project_tree=True)

        entrypoint = bundle_root / "python" / "python.exe"
        if not entrypoint.is_file():
            raise RuntimeStagingError("python_root must contain python.exe")
        pth_files = list((bundle_root / "python").glob("python*._pth"))
        if len(pth_files) != 1:
            raise RuntimeStagingError("python_root must contain exactly one pythonXY._pth file")
        pth_lines = [line.strip() for line in pth_files[0].read_text(encoding="utf-8").splitlines()]
        active_lines = [line for line in pth_lines if line and not line.startswith("#")]
        if "import site" not in active_lines:
            raise RuntimeStagingError("pythonXY._pth must explicitly enable 'import site'")
        standard_library_zips = {path.name.casefold() for path in (bundle_root / "python").glob("python*.zip")}
        if not standard_library_zips or not any(line.casefold() in standard_library_zips for line in active_lines):
            raise RuntimeStagingError("pythonXY._pth must include the embeddable standard-library ZIP")
        if not (bundle_root / "python" / "Lib" / "site-packages" / "pytest" / "__init__.py").is_file():
            raise RuntimeStagingError("prepared embeddable runtime must include pytest in Lib/site-packages")

        normalized_paths = tuple(python_paths)
        manifest = RuntimeBundleManifest(
            format_version="1.0",
            entrypoint="python/python.exe",
            files=_walk_bundle(bundle_root),
            python_paths=normalized_paths,
        )
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(
            json.dumps(manifest.to_dict(), sort_keys=True, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return manifest, manifest_path
    except BaseException as error:
        cleanup_errors: list[str] = []
        try:
            if bundle_root.exists():
                shutil.rmtree(bundle_root)
        except OSError as cleanup_error:
            cleanup_errors.append(f"partial bundle cleanup failed: {cleanup_error!r}")
        try:
            if manifest_path.exists():
                manifest_path.unlink()
        except OSError as cleanup_error:
            cleanup_errors.append(f"partial manifest cleanup failed: {cleanup_error!r}")
        if cleanup_errors and hasattr(error, "add_note"):
            error.add_note("; ".join(cleanup_errors))
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python-root", required=True, help="Prepared Windows Embeddable Python directory")
    parser.add_argument("--project-root", required=True, help="Trusted project source directory")
    parser.add_argument("--output-root", required=True, help="New runtime bundle directory to create")
    parser.add_argument("--manifest-output", required=True, help="Manifest JSON path outside output-root")
    parser.add_argument(
        "--python-path", action="append", dest="python_paths",
        help="Bundle-relative import path; repeat as needed (defaults to site-packages and project)",
    )
    args = parser.parse_args()
    paths = tuple(args.python_paths or ("python/Lib/site-packages", "project"))
    manifest, path = build_windows_runtime_bundle(
        python_root=args.python_root,
        project_root=args.project_root,
        output_root=args.output_root,
        manifest_output=args.manifest_output,
        python_paths=paths,
    )
    print(f"manifest_path={path}")
    print(f"manifest_sha256={manifest.sha256}")
    print(f"file_count={len(manifest.files)}")
    print("Pin manifest_sha256 out-of-band before deployment.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

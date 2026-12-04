import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from trusted_test_runner.runtime_staging import (
    RuntimeBundleFile,
    RuntimeBundleManifest,
    RuntimeStagingError,
    TrustedRuntimeBundle,
    WindowsRuntimeStager,
)


def _entry(path: str, data: bytes) -> RuntimeBundleFile:
    return RuntimeBundleFile(path, hashlib.sha256(data).hexdigest(), len(data))


def _bundle(root: Path, files: dict[str, bytes], *, python_paths=("python",)):
    entries = []
    for relative, data in files.items():
        source = root / relative
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(data)
        entries.append(_entry(relative, data))
    manifest = RuntimeBundleManifest(
        format_version="1.0",
        entrypoint="python/python.exe",
        files=tuple(entries),
        python_paths=python_paths,
    )
    return TrustedRuntimeBundle(root, manifest, manifest.sha256)


def _workspace(path: Path):
    path.mkdir()
    work_path = path / "work"
    work_path.mkdir()
    return SimpleNamespace(path=str(path), work_path=str(work_path), execution_path=str(work_path), _closed=False)


def test_runtime_bundle_stages_only_manifest_files_and_verifies_hashes(tmp_path):
    source = tmp_path / "bundle"
    workspace_path = tmp_path / "workspace"
    bundle = _bundle(
        source,
        {
            "python/python.exe": b"MZ-python-fixture",
            "python/Lib/site.py": b"# controlled stdlib fixture",
            "python/Lib/site-packages/pytest/__init__.py": b"# pytest fixture",
            "project/security_engine/__init__.py": b"# project fixture",
        },
        python_paths=("python/Lib", "python/Lib/site-packages"),
    )
    workspace = _workspace(workspace_path)

    staged = WindowsRuntimeStager().stage(bundle, workspace)

    assert staged.entrypoint == workspace_path / "python/python.exe"
    assert staged.entrypoint.read_bytes() == b"MZ-python-fixture"
    assert (workspace_path / "project/security_engine/__init__.py").read_bytes() == b"# project fixture"
    assert len(staged.staged_files) == 4
    assert staged.manifest_sha256 == bundle.manifest.sha256
    assert all(path.exists() for path in staged.python_paths)


def test_runtime_bundle_manifest_digest_must_match_out_of_band_pin(tmp_path):
    source = tmp_path / "bundle"
    source.mkdir()
    (source / "python").mkdir()
    (source / "python/python.exe").write_bytes(b"python")
    manifest = RuntimeBundleManifest(
        "1.0", "python/python.exe", (_entry("python/python.exe", b"python"),), ("python",)
    )
    with pytest.raises(RuntimeStagingError, match="deployment pin"):
        TrustedRuntimeBundle(source, manifest, "0" * 64)


@pytest.mark.parametrize(
    "unsafe_path",
    ["../escape.py", "/absolute/file", "C:/windows/system32/x.dll", "python\\python.exe", "python/CON.txt", "python/trailing."],
)
def test_runtime_manifest_rejects_unsafe_windows_paths(unsafe_path):
    with pytest.raises(ValueError):
        RuntimeBundleFile(unsafe_path, "a" * 64, 1)


def test_runtime_stager_rejects_source_digest_mismatch_and_cleans_partial_files(tmp_path):
    source = tmp_path / "bundle"
    source.mkdir()
    (source / "python").mkdir()
    (source / "python/python.exe").write_bytes(b"wrong-content")
    expected = _entry("python/python.exe", b"expected-content")
    manifest = RuntimeBundleManifest("1.0", "python/python.exe", (expected,), ("python",))
    bundle = TrustedRuntimeBundle(source, manifest, manifest.sha256)
    workspace_path = tmp_path / "workspace"
    workspace = _workspace(workspace_path)

    with pytest.raises(RuntimeStagingError, match="digest/size mismatch"):
        WindowsRuntimeStager().stage(bundle, workspace)

    assert list(workspace_path.iterdir()) == [workspace_path / "work"]
    assert list((workspace_path / "work").iterdir()) == []


def test_runtime_stager_rejects_symlink_sources(tmp_path):
    source = tmp_path / "bundle"
    source.mkdir()
    outside = tmp_path / "outside.exe"
    outside.write_bytes(b"MZ-python-fixture")
    (source / "python").mkdir()
    try:
        (source / "python/python.exe").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this platform")
    entry = _entry("python/python.exe", b"MZ-python-fixture")
    manifest = RuntimeBundleManifest("1.0", "python/python.exe", (entry,), ("python",))
    bundle = TrustedRuntimeBundle(source, manifest, manifest.sha256)
    workspace = _workspace(tmp_path / "workspace")

    with pytest.raises(RuntimeStagingError, match="symlink/reparse"):
        WindowsRuntimeStager().stage(bundle, workspace)


def test_runtime_stager_refuses_existing_destination_without_overwrite(tmp_path):
    source = tmp_path / "bundle"
    bundle = _bundle(source, {"python/python.exe": b"python"})
    workspace_path = tmp_path / "workspace"
    workspace = _workspace(workspace_path)
    (workspace_path / "python").mkdir()
    (workspace_path / "python/python.exe").write_bytes(b"preexisting")

    with pytest.raises(RuntimeStagingError, match="already exists"):
        WindowsRuntimeStager().stage(bundle, workspace)

    assert (workspace_path / "python/python.exe").read_bytes() == b"preexisting"


def test_runtime_stager_enforces_total_bundle_size_limit(tmp_path):
    source = tmp_path / "bundle"
    bundle = _bundle(source, {"python/python.exe": b"12345"})
    workspace = _workspace(tmp_path / "workspace")

    with pytest.raises(RuntimeStagingError, match="total staging size limit"):
        WindowsRuntimeStager(max_total_bytes=4).stage(bundle, workspace)

    assert list((tmp_path / "workspace").iterdir()) == [tmp_path / "workspace/work"]


def test_runtime_manifest_rejects_file_directory_prefix_collision():
    with pytest.raises(ValueError, match="file/directory path collision"):
        RuntimeBundleManifest(
            "1.0",
            "python/python.exe",
            (
                RuntimeBundleFile("python", "a" * 64, 1),
                RuntimeBundleFile("python/python.exe", "b" * 64, 1),
            ),
            ("python",),
        )


def test_stage_external_evidence_file_into_workspace_and_return_digest(tmp_path):
    source = tmp_path / "evidence-input.json"
    source.write_text('{"evidence":"fixture"}', encoding="utf-8")
    workspace = _workspace(tmp_path / "workspace")

    staged = WindowsRuntimeStager().stage_external_file(
        source, workspace, "control/evidence-input.json", max_bytes=1024
    )

    assert staged.path.read_text(encoding="utf-8") == source.read_text(encoding="utf-8")
    assert staged.sha256 == hashlib.sha256(source.read_bytes()).hexdigest()
    assert staged.size_bytes == source.stat().st_size


def test_retrieve_child_manifest_only_after_bounded_regular_file_validation(tmp_path):
    workspace = _workspace(tmp_path / "workspace")
    child_output = Path(workspace.path) / "work/control/result-manifest.json"
    child_output.parent.mkdir()
    child_output.write_text('{"result":"SUCCESS"}', encoding="utf-8")
    destination = tmp_path / "host-temp/result-manifest.json"
    destination.parent.mkdir()

    retrieved = WindowsRuntimeStager().retrieve_output_file(
        workspace, "work/control/result-manifest.json", destination, max_bytes=1024
    )

    assert destination.read_text(encoding="utf-8") == '{"result":"SUCCESS"}'
    assert retrieved.sha256 == hashlib.sha256(destination.read_bytes()).hexdigest()


def test_control_staging_and_output_retrieval_reject_overwrite_and_oversize(tmp_path):
    workspace = _workspace(tmp_path / "workspace")
    evidence = tmp_path / "evidence.json"
    evidence.write_bytes(b"12345")
    with pytest.raises(RuntimeStagingError, match="size limit"):
        WindowsRuntimeStager().stage_external_file(evidence, workspace, "control/evidence.json", max_bytes=4)

    control_dir = Path(workspace.path) / "work/control"
    control_dir.mkdir()
    (control_dir / "manifest.json").write_bytes(b"12345")
    destination = tmp_path / "host/manifest.json"
    destination.parent.mkdir()
    with pytest.raises(RuntimeStagingError, match="size limit"):
        WindowsRuntimeStager().retrieve_output_file(workspace, "work/control/manifest.json", destination, max_bytes=4)
    assert not destination.exists()


def test_output_retrieval_rejects_symlink_child_manifest(tmp_path):
    workspace = _workspace(tmp_path / "workspace")
    outside = tmp_path / "outside.json"
    outside.write_text('{"result":"SUCCESS"}', encoding="utf-8")
    control_dir = Path(workspace.path) / "work/control"
    control_dir.mkdir()
    try:
        (control_dir / "result.json").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this platform")
    destination = tmp_path / "host/result.json"
    destination.parent.mkdir()

    with pytest.raises(RuntimeStagingError, match="symlink/reparse"):
        WindowsRuntimeStager().retrieve_output_file(workspace, "work/control/result.json", destination, max_bytes=1024)
    assert not destination.exists()


def test_stage_external_file_can_enforce_expected_digest(tmp_path):
    source = tmp_path / "evidence.json"
    source.write_bytes(b'{"evidence":true}')
    workspace = _workspace(tmp_path / "workspace")
    with pytest.raises(RuntimeStagingError, match="expected SHA-256"):
        WindowsRuntimeStager().stage_external_file(
            source, workspace, "control/evidence.json", max_bytes=1024, expected_sha256="0" * 64
        )
    assert list((tmp_path / "workspace").iterdir()) == [tmp_path / "workspace/work"]
    assert list((tmp_path / "workspace/work").iterdir()) == []


def test_runtime_bundle_cannot_place_runtime_or_python_paths_under_writable_work():
    with pytest.raises(ValueError, match="writable work subtree"):
        RuntimeBundleManifest(
            "1.0", "python/python.exe",
            (
                RuntimeBundleFile("python/python.exe", hashlib.sha256(b"python").hexdigest(), 6),
                RuntimeBundleFile("work/malicious.py", "a" * 64, 1),
            ),
            ("python",),
        )


def test_host_control_input_cannot_be_staged_under_writable_work(tmp_path):
    source = tmp_path / "evidence.json"
    source.write_bytes(b"{}")
    workspace = _workspace(tmp_path / "workspace")
    with pytest.raises(ValueError, match="outside the writable work subtree"):
        WindowsRuntimeStager().stage_external_file(source, workspace, "work/evidence.json", max_bytes=100)


def test_child_output_retrieval_must_originate_from_writable_work(tmp_path):
    workspace = _workspace(tmp_path / "workspace")
    (Path(workspace.path) / "control").mkdir()
    (Path(workspace.path) / "control/result.json").write_text("{}", encoding="utf-8")
    destination = tmp_path / "manifest.json"
    with pytest.raises(ValueError, match="writable work subtree"):
        WindowsRuntimeStager().retrieve_output_file(workspace, "control/result.json", destination, max_bytes=100)

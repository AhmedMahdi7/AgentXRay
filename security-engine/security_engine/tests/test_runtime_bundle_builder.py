

import pytest

from trusted_test_runner.runtime_bundle_builder import build_windows_runtime_bundle
from trusted_test_runner.runtime_staging import RuntimeStagingError, load_trusted_runtime_bundle


def _prepared_sources(tmp_path):
    python_root = tmp_path / "python-embeddable"
    (python_root / "Lib/site-packages/pytest").mkdir(parents=True)
    (python_root / "python.exe").write_bytes(b"python executable fixture")
    (python_root / "python311.dll").write_bytes(b"python dll fixture")
    (python_root / "python311.zip").write_bytes(b"stdlib fixture")
    (python_root / "python311._pth").write_text(
        "python311.zip\n.\nLib\nLib/site-packages\nimport site\n", encoding="utf-8"
    )
    (python_root / "Lib/site-packages/pytest/__init__.py").write_text("# pytest\n", encoding="utf-8")

    project_root = tmp_path / "project-source"
    (project_root / "security_engine/tests").mkdir(parents=True)
    (project_root / "security_engine/tests/test_example.py").write_text(
        "def test_example():\n    assert True\n", encoding="utf-8"
    )
    (project_root / ".venv/lib/secret.txt").parent.mkdir(parents=True)
    (project_root / ".venv/lib/secret.txt").write_text("not packaged", encoding="utf-8")
    (project_root / ".env").write_text("SECRET=value", encoding="utf-8")
    (project_root / "private.pem").write_text("private key", encoding="utf-8")
    return python_root, project_root


def test_build_runtime_bundle_and_load_with_out_of_band_pin(tmp_path):
    python_root, project_root = _prepared_sources(tmp_path)
    output_root = tmp_path / "runtime-bundle"
    manifest_path = tmp_path / "runtime-bundle.manifest.json"
    manifest, written_path = build_windows_runtime_bundle(
        python_root=python_root,
        project_root=project_root,
        output_root=output_root,
        manifest_output=manifest_path,
    )

    assert written_path == manifest_path
    assert "python/python.exe" in {item.path for item in manifest.files}
    assert "project/security_engine/tests/test_example.py" in {item.path for item in manifest.files}
    assert not (output_root / "project/.venv").exists()
    assert not (output_root / "project/.env").exists()
    assert not (output_root / "project/private.pem").exists()

    loaded = load_trusted_runtime_bundle(
        output_root,
        manifest_path,
        expected_manifest_sha256=manifest.sha256,
    )
    assert loaded.manifest.sha256 == manifest.sha256
    assert loaded.expected_manifest_sha256 == manifest.sha256


def test_runtime_bundle_loader_rejects_wrong_manifest_pin(tmp_path):
    python_root, project_root = _prepared_sources(tmp_path)
    output_root = tmp_path / "runtime-bundle"
    manifest_path = tmp_path / "runtime-bundle.manifest.json"
    manifest, _ = build_windows_runtime_bundle(
        python_root=python_root,
        project_root=project_root,
        output_root=output_root,
        manifest_output=manifest_path,
    )
    with pytest.raises(RuntimeStagingError, match="does not match trusted deployment pin"):
        load_trusted_runtime_bundle(output_root, manifest_path, expected_manifest_sha256="0" * 64)


def test_runtime_bundle_loader_rejects_duplicate_json_keys(tmp_path):
    manifest_path = tmp_path / "duplicate.json"
    manifest_path.write_text(
        '{"format_version":"1.0","format_version":"1.0","entrypoint":"python/python.exe",'
        '"python_paths":[],"files":[]}',
        encoding="utf-8",
    )
    with pytest.raises(RuntimeStagingError, match="duplicate JSON key"):
        load_trusted_runtime_bundle(
            tmp_path,
            manifest_path,
            expected_manifest_sha256="0" * 64,
        )


def test_builder_rejects_manifest_inside_runtime_root(tmp_path):
    python_root, project_root = _prepared_sources(tmp_path)
    output_root = tmp_path / "runtime-bundle"
    with pytest.raises(RuntimeStagingError, match="outside output_root"):
        build_windows_runtime_bundle(
            python_root=python_root,
            project_root=project_root,
            output_root=output_root,
            manifest_output=output_root / "manifest.json",
        )


def test_builder_rejects_output_nested_inside_project_source(tmp_path):
    python_root, project_root = _prepared_sources(tmp_path)
    with pytest.raises(RuntimeStagingError, match="outside both source trees"):
        build_windows_runtime_bundle(
            python_root=python_root,
            project_root=project_root,
            output_root=project_root / "generated-bundle",
            manifest_output=tmp_path / "generated-manifest.json",
        )


def test_runtime_bundle_rejects_symlink_root(tmp_path):
    if __import__("os").name == "nt":
        pytest.skip("symlink creation may require elevated Developer Mode on Windows")
    from trusted_test_runner.runtime_staging import TrustedRuntimeBundle

    python_root, project_root = _prepared_sources(tmp_path)
    output_root = tmp_path / "runtime-bundle"
    manifest_path = tmp_path / "runtime-bundle.manifest.json"
    manifest, _ = build_windows_runtime_bundle(
        python_root=python_root,
        project_root=project_root,
        output_root=output_root,
        manifest_output=manifest_path,
    )
    symlink_root = tmp_path / "runtime-bundle-link"
    symlink_root.symlink_to(output_root, target_is_directory=True)
    with pytest.raises(RuntimeStagingError, match="symlink/reparse components"):
        TrustedRuntimeBundle(symlink_root, manifest, manifest.sha256)



def test_builder_excludes_backup_artifacts_from_project_bundle(tmp_path):
    python_root, project_root = _prepared_sources(tmp_path)
    backup_files = [
        project_root / "security_engine/tests/test_old.py.prechange",
        project_root / "security_engine/tests/test_old.py.bak",
        project_root / "security_engine/tests/test_old.py.orig",
    ]
    for path in backup_files:
        path.write_text("stale backup artifact", encoding="utf-8")

    output_root = tmp_path / "runtime-bundle"
    manifest_path = tmp_path / "runtime-bundle.manifest.json"
    manifest, _ = build_windows_runtime_bundle(
        python_root=python_root,
        project_root=project_root,
        output_root=output_root,
        manifest_output=manifest_path,
    )
    packaged_paths = {item.path for item in manifest.files}
    expected_backup_paths = {
        f"project/security_engine/tests/{path.name}" for path in backup_files
    }
    assert packaged_paths.isdisjoint(expected_backup_paths)

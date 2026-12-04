import hashlib

import pytest

from security_engine.reporting.trusted_test_registry import (
    TrustedTestArtifact,
    TrustedTestRegistry,
)


def test_registry_accepts_exact_registered_test_artifact():
    digest = "a" * 64
    registry = TrustedTestRegistry({"tests/test_attack.py::test_case": digest})
    registry.verify("tests/test_attack.py::test_case", digest)
    assert registry.get("tests/test_attack.py::test_case") == TrustedTestArtifact(
        "tests/test_attack.py::test_case", digest
    )


def test_registry_rejects_unregistered_test():
    registry = TrustedTestRegistry({})
    with pytest.raises(ValueError, match="not registered"):
        registry.verify("tests/unapproved.py::test_case", "a" * 64)


def test_registry_rejects_changed_test_artifact_digest():
    registry = TrustedTestRegistry({"tests/test_attack.py::test_case": "a" * 64})
    with pytest.raises(ValueError, match="does not match"):
        registry.verify("tests/test_attack.py::test_case", "b" * 64)


def test_registry_from_files_hashes_exact_file_bytes(tmp_path):
    root = tmp_path / "trusted-tests"
    root.mkdir()
    test_file = root / "test_attack.py"
    content = b"def test_case():\n    assert True\n"
    test_file.write_bytes(content)

    registry = TrustedTestRegistry.from_files(
        root,
        {"tests/test_attack.py::test_case": "test_attack.py"},
    )
    registry.verify(
        "tests/test_attack.py::test_case",
        hashlib.sha256(content).hexdigest(),
    )


def test_registry_rejects_file_outside_trusted_root(tmp_path):
    root = tmp_path / "trusted-tests"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("# not trusted", encoding="utf-8")

    with pytest.raises(ValueError, match="escapes trusted root"):
        TrustedTestRegistry.from_files(root, {"test": "../outside.py"})


def test_registry_rejects_invalid_digest():
    with pytest.raises(ValueError, match="SHA-256"):
        TrustedTestRegistry({"tests/test.py::test_case": "not-a-digest"})


def test_registry_is_read_only_from_public_api():
    registry = TrustedTestRegistry({"tests/test.py::test_case": "a" * 64})
    with pytest.raises(AttributeError):
        registry.register("tests/other.py::test_case", "b" * 64)

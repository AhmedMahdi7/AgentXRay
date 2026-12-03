"""Minimal test artifact used by the Windows native composite-backend smoke test."""
import json
import os
from pathlib import Path


def test_native_runtime_smoke():
    required = ("SECURITY_TEST_EVIDENCE_FILE", "SECURITY_TEST_RESULT_MANIFEST", "SECURITY_TEST_ID")
    if any(not os.environ.get(name) for name in required):
        import pytest
        pytest.skip("this artifact is intended to run through TrustedTestRunner")
    evidence_path = Path(os.environ["SECURITY_TEST_EVIDENCE_FILE"])
    manifest_path = Path(os.environ["SECURITY_TEST_RESULT_MANIFEST"])
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    test_id = os.environ["SECURITY_TEST_ID"]
    assert evidence["test_id"] == test_id
    assert evidence["evidence_reference"]
    assert evidence["evidence_sha256"]
    manifest = {
        "test_id": test_id,
        "evidence_reference": evidence["evidence_reference"],
        "evidence_sha256": evidence["evidence_sha256"],
        "result": "SUCCESS",
    }
    manifest_path.write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")

"""Adversarial output source used only by the native bounded-pipe test."""
import os
import sys


def test_native_runtime_output_flood():
    if not os.environ.get("SECURITY_TEST_RESULT_MANIFEST"):
        import pytest
        pytest.skip("this adversarial artifact must run through TrustedTestRunner")
    chunk = b"X" * 8192
    while True:
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()

"""Standalone trusted test-runner package; not imported by the Security Engine."""

from .runner import AttestationSigner, BackendExecutionResult, TrustedTestRunner, TrustedTestRunResult
from .output_capture import BoundedOutputCapture
from .runtime_staging import RuntimeBundleFile, RuntimeBundleManifest, TrustedRuntimeBundle, load_trusted_runtime_bundle
from .windows_backend import WindowsTestExecutionBackend, WindowsTestExecutionBackendError

__all__ = [
    "AttestationSigner",
    "BackendExecutionResult",
    "BoundedOutputCapture",
    "RuntimeBundleFile",
    "RuntimeBundleManifest",
    "TrustedRuntimeBundle",
    "TrustedTestRunner",
    "TrustedTestRunResult",
    "WindowsTestExecutionBackend",
    "WindowsTestExecutionBackendError",
    "load_trusted_runtime_bundle",
]

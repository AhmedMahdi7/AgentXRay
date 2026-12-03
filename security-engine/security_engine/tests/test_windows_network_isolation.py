from __future__ import annotations

import os
import uuid
import socket
import ipaddress
import subprocess
from pathlib import Path

import pytest

from trusted_test_runner.windows_network import (
    WindowsNetworkIsolationError,
    WindowsNetworkIsolationPolicy,
)


class Profile:
    def __init__(self, capabilities=()):
        self._closed = False
        self.optional_capabilities = tuple(capabilities)
        self.calls = []

    def verify_process(self, process_handle, advapi32):
        self.calls.append((process_handle, advapi32))


def test_policy_accepts_open_profile_with_zero_optional_capabilities():
    profile = Profile()
    WindowsNetworkIsolationPolicy().validate_profile(profile)


@pytest.mark.parametrize("capability", [
    "internetClient", "internetClientServer", "privateNetworkClientServer",
    "location",
])
def test_policy_rejects_any_optional_capability(capability):
    with pytest.raises(WindowsNetworkIsolationError):
        WindowsNetworkIsolationPolicy().validate_profile(Profile([capability]))


def test_policy_rejects_closed_or_unknown_profile():
    profile = Profile()
    profile._closed = True
    with pytest.raises(WindowsNetworkIsolationError):
        WindowsNetworkIsolationPolicy().validate_profile(profile)
    with pytest.raises(WindowsNetworkIsolationError):
        WindowsNetworkIsolationPolicy().validate_profile(object())


def test_policy_delegates_child_token_verification():
    profile = Profile()
    WindowsNetworkIsolationPolicy().verify_child(profile, 123, "advapi")
    assert profile.calls == [(123, "advapi")]


def test_policy_cannot_be_configured_to_allow_capabilities():
    with pytest.raises(ValueError, match="must not receive network capabilities"):
        WindowsNetworkIsolationPolicy(allowed_capabilities=frozenset({"internetClient"}))


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows AppContainer and network isolation")
def test_appcontainer_cannot_connect_to_host_verified_tcp_endpoint(tmp_path: Path):
    """Prove capability-based denial against an endpoint reachable by the host.

    Set SECURITY_NETWORK_PROBE_HOST and SECURITY_NETWORK_PROBE_PORT to a
    controlled TCP endpoint. The host first proves reachability; then the same
    endpoint is probed from a zero-capability AppContainer. A host-side failure
    is not counted as evidence of isolation.
    """
    host = os.environ.get("SECURITY_NETWORK_PROBE_HOST")
    port_text = os.environ.get("SECURITY_NETWORK_PROBE_PORT")
    if not host or not port_text:
        pytest.skip("configure SECURITY_NETWORK_PROBE_HOST and SECURITY_NETWORK_PROBE_PORT")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        pytest.fail("SECURITY_NETWORK_PROBE_HOST must be an IP address literal")
    port = int(port_text)
    if not 1 <= port <= 65535:
        pytest.fail("SECURITY_NETWORK_PROBE_PORT must be between 1 and 65535")

    # Positive control: prove the target is reachable outside the sandbox.
    with socket.create_connection((host, port), timeout=5):
        pass

    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfileFactory
    from trusted_test_runner.windows_job import WindowsJobLimits, WindowsJobObject
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher
    from trusted_test_runner.windows_filesystem import WindowsFilesystemSandbox

    profile = WindowsAppContainerProfileFactory().create(f"AgentNetNative-{uuid.uuid4().hex[:12]}")
    job = None
    process = None
    workspace = None
    try:
        workspace = WindowsFilesystemSandbox().create_workspace(str(tmp_path), profile.sid)
        powershell = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        if not os.path.isfile(powershell):
            pytest.skip("Windows PowerShell is required for the native network probe")
        command = (
            f"$c = New-Object System.Net.Sockets.TcpClient; "
            f"try {{ $c.Connect('{host}', {port}); $c.Close(); exit 91 }} "
            "catch { exit 0 }"
        )
        arguments = subprocess.list2cmdline(["-NoProfile", "-NonInteractive", "-Command", command])
        job = WindowsJobObject(WindowsJobLimits(
            memory_limit_bytes=256 * 1024 * 1024,
            max_processes=2,
            cpu_rate_percent=50,
        ))
        process = WindowsSuspendedProcessLauncher().launch(
            application=powershell,
            arguments=arguments,
            cwd=workspace.execution_path,
            job=job,
            appcontainer_profile=profile,
            filesystem_workspace=workspace,
        )
        exit_code = process.wait(15_000)
        assert exit_code is not None, "network probe timed out"
        assert exit_code == 0, "AppContainer unexpectedly connected to the host-reachable TCP endpoint"
    finally:
        cleanup_errors = []
        job_empty = job is None
        if job is not None:
            try:
                job_empty = job.wait_until_empty(5_000)
                if not job_empty:
                    job.terminate(0xE104)
                    job_empty = job.wait_until_empty(5_000)
            except Exception as error:
                cleanup_errors.append(f"Job Object termination/wait: {error!r}")
        if process is not None:
            try:
                process.close()
            except Exception as error:
                cleanup_errors.append(f"process handle/output cleanup: {error!r}")
        if job is not None and job_empty:
            try:
                job.close()
            except Exception as error:
                cleanup_errors.append(f"Job Object handle cleanup: {error!r}")
        if workspace is not None and job_empty:
            try:
                workspace.cleanup_tree()
            except Exception as error:
                cleanup_errors.append(f"workspace cleanup: {error!r}")
        elif workspace is not None:
            cleanup_errors.append("workspace retained because Job Object process-tree exit is unverified")
        if job_empty:
            try:
                profile.close()
            except Exception as error:
                cleanup_errors.append(f"AppContainer profile cleanup: {error!r}")
        else:
            cleanup_errors.append("AppContainer profile retained because process-tree exit is unverified")
        if cleanup_errors:
            raise AssertionError(f"Native network probe cleanup failed: {cleanup_errors!r}")


def test_launcher_rejects_network_capable_profile_before_process_creation():
    from trusted_test_runner.windows_appcontainer import WindowsAppContainerProfile
    from trusted_test_runner.windows_job import WindowsJobObject
    from trusted_test_runner.windows_launcher import WindowsSuspendedProcessLauncher

    profile = WindowsAppContainerProfile(
        "network-enabled", 1234, object(), object(), optional_capabilities=("internetClient",)
    )
    launcher = WindowsSuspendedProcessLauncher(kernel32=object(), advapi32=object())
    job = WindowsJobObject.__new__(WindowsJobObject)
    with pytest.raises(WindowsNetworkIsolationError, match="network capabilities"):
        launcher.launch(
            application="not-launched.exe", arguments="", cwd="C:\\sandbox",
            job=job, appcontainer_profile=profile,
        )

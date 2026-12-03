"""Fail-closed policy contract for the Windows 11 trusted test runner.

This module evaluates capabilities reported by a future native Windows
isolation backend. It does not itself create a Job Object, Restricted Token,
AppContainer, firewall rule, or filesystem boundary.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable


class IsolationControl(str, Enum):
    JOB_OBJECT = "job_object"
    PROCESS_TREE_CLEANUP = "process_tree_cleanup"
    CPU_LIMIT = "cpu_limit"
    MEMORY_LIMIT = "memory_limit"
    PROCESS_COUNT_LIMIT = "process_count_limit"
    RESTRICTED_TOKEN = "restricted_token"
    APPCONTAINER = "appcontainer"
    FILESYSTEM_RESTRICTION = "filesystem_restriction"
    NETWORK_RESTRICTION = "network_restriction"
    OUTPUT_LIMIT = "output_limit"


REQUIRED_WINDOWS_CONTROLS = frozenset(IsolationControl)


@dataclass(frozen=True)
class IsolationCapabilities:
    """Controls the backend implementation declares it can enforce.

    This is a preflight support declaration only. Per-execution verification
    belongs in BackendExecutionResult and must be based on native observations.
    It must not be accepted from a test artifact or untrusted caller.
    """

    controls: frozenset[IsolationControl]
    backend_id: str
    backend_version: str

    def __post_init__(self) -> None:
        if not isinstance(self.controls, frozenset):
            raise TypeError("controls must be a frozenset")
        if any(not isinstance(item, IsolationControl) for item in self.controls):
            raise TypeError("controls contains an unknown isolation control")
        if not isinstance(self.backend_id, str) or not self.backend_id.strip():
            raise ValueError("backend_id must be non-empty")
        if not isinstance(self.backend_version, str) or not self.backend_version.strip():
            raise ValueError("backend_version must be non-empty")


@dataclass(frozen=True)
class IsolationDecision:
    allowed: bool
    platform_name: str
    missing_controls: tuple[IsolationControl, ...]
    reason: str
    backend_id: str | None = None
    backend_version: str | None = None


@dataclass(frozen=True)
class WindowsIsolationPolicy:
    """Require all defined Windows isolation controls before execution."""

    required_controls: frozenset[IsolationControl] = REQUIRED_WINDOWS_CONTROLS

    def __post_init__(self) -> None:
        if not isinstance(self.required_controls, frozenset):
            raise TypeError("required_controls must be a frozenset")
        if not self.required_controls:
            raise ValueError("at least one isolation control must be required")
        if any(not isinstance(item, IsolationControl) for item in self.required_controls):
            raise TypeError("required_controls contains an unknown control")

    def evaluate(
        self,
        capabilities: IsolationCapabilities | None,
        *,
        platform_name: str,
    ) -> IsolationDecision:
        """Preflight backend support for Windows and every required control.

        This decision is not per-run enforcement evidence. The runner must
        validate the execution result's observed controls before attestation.
        """
        if platform_name != "win32":
            return IsolationDecision(
                allowed=False,
                platform_name=platform_name,
                missing_controls=tuple(sorted(self.required_controls, key=lambda x: x.value)),
                reason="Windows isolation backend is required; no fallback is permitted",
            )
        if capabilities is None:
            return IsolationDecision(
                allowed=False,
                platform_name=platform_name,
                missing_controls=tuple(sorted(self.required_controls, key=lambda x: x.value)),
                reason="No verified isolation capabilities were supplied",
            )
        missing = self.required_controls.difference(capabilities.controls)
        if missing:
            return IsolationDecision(
                allowed=False,
                platform_name=platform_name,
                missing_controls=tuple(sorted(missing, key=lambda x: x.value)),
                reason="Required Windows isolation controls are missing",
                backend_id=capabilities.backend_id,
                backend_version=capabilities.backend_version,
            )
        return IsolationDecision(
            allowed=True,
            platform_name=platform_name,
            missing_controls=(),
            reason="Backend declares support for all policy-required controls",
            backend_id=capabilities.backend_id,
            backend_version=capabilities.backend_version,
        )

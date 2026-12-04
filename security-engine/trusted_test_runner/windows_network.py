"""Fail-closed network policy for untrusted AppContainer test processes.

This stage uses Windows AppContainer capability-based network isolation. The
runner grants no network capabilities; it does not install or modify global
Windows Firewall/WFP rules. Actual enforcement must be validated with a live
network probe on Windows.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


_NETWORK_CAPABILITIES = frozenset({
    "internetClient",
    "internetClientServer",
    "privateNetworkClientServer",
})


class WindowsNetworkIsolationError(RuntimeError):
    """Raised when the AppContainer network-deny contract is not satisfied."""


@dataclass(frozen=True)
class WindowsNetworkIsolationPolicy:
    """Require an AppContainer profile with no optional capabilities."""

    allowed_capabilities: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.allowed_capabilities, frozenset):
            raise TypeError("allowed_capabilities must be a frozenset")
        if self.allowed_capabilities:
            raise ValueError("untrusted test processes must not receive network capabilities")

    def validate_profile(self, profile: Any) -> None:
        """Reject profiles that request any capability, especially network access."""
        if profile is None or getattr(profile, "_closed", True):
            raise WindowsNetworkIsolationError("an open AppContainer profile is required")
        declared = getattr(profile, "optional_capabilities", None)
        if declared is None:
            raise WindowsNetworkIsolationError("profile does not expose its requested capabilities")
        if tuple(declared):
            unexpected = sorted(set(declared) & _NETWORK_CAPABILITIES)
            if unexpected:
                raise WindowsNetworkIsolationError(
                    "AppContainer profile requests network capabilities: " + ", ".join(unexpected)
                )
            raise WindowsNetworkIsolationError("AppContainer profile requests unexpected capabilities")

    def verify_child(self, profile: Any, process_handle: Any, advapi32: Any) -> str:
        """Return evidence from the child token's AppContainer/capability checks."""
        self.validate_profile(profile)
        evidence = profile.verify_process(process_handle, advapi32)
        if not isinstance(evidence, str) or not evidence:
            evidence = getattr(profile, "last_process_verification", None) or "AppContainer child verification callback completed"
        return evidence + "; optional_capabilities=0"

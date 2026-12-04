import pytest

from trusted_test_runner.isolation_policy import (
    IsolationCapabilities,
    IsolationControl,
    REQUIRED_WINDOWS_CONTROLS,
    WindowsIsolationPolicy,
)


def _capabilities(controls=REQUIRED_WINDOWS_CONTROLS):
    return IsolationCapabilities(
        controls=frozenset(controls), backend_id="test-native-backend", backend_version="0.1-test"
    )


def test_non_windows_platform_is_denied_without_fallback():
    decision = WindowsIsolationPolicy().evaluate(_capabilities(), platform_name="linux")
    assert decision.allowed is False
    assert "no fallback" in decision.reason


def test_windows_without_backend_capabilities_is_denied():
    decision = WindowsIsolationPolicy().evaluate(None, platform_name="win32")
    assert decision.allowed is False
    assert set(decision.missing_controls) == set(REQUIRED_WINDOWS_CONTROLS)


def test_windows_missing_any_required_control_is_denied():
    controls = set(REQUIRED_WINDOWS_CONTROLS)
    controls.remove(IsolationControl.NETWORK_RESTRICTION)
    decision = WindowsIsolationPolicy().evaluate(_capabilities(controls), platform_name="win32")
    assert decision.allowed is False
    assert decision.missing_controls == (IsolationControl.NETWORK_RESTRICTION,)


def test_windows_all_controls_reported_is_allowed_by_policy_only():
    decision = WindowsIsolationPolicy().evaluate(_capabilities(), platform_name="win32")
    assert decision.allowed is True
    assert decision.missing_controls == ()
    assert decision.backend_id == "test-native-backend"


def test_empty_required_control_set_is_rejected():
    with pytest.raises(ValueError):
        WindowsIsolationPolicy(required_controls=frozenset())


def test_mutable_controls_collection_is_rejected():
    with pytest.raises(TypeError):
        IsolationCapabilities(controls=set(REQUIRED_WINDOWS_CONTROLS), backend_id="x", backend_version="1")


def test_unknown_control_is_rejected():
    with pytest.raises(TypeError):
        IsolationCapabilities(controls=frozenset({"network"}), backend_id="x", backend_version="1")


def test_blank_backend_identity_is_rejected():
    with pytest.raises(ValueError):
        IsolationCapabilities(controls=REQUIRED_WINDOWS_CONTROLS, backend_id=" ", backend_version="1")


def test_capability_claim_does_not_itself_claim_enforcement_proof():
    decision = WindowsIsolationPolicy().evaluate(_capabilities(), platform_name="win32")
    assert "declares support" in decision.reason
    assert "verified" not in decision.reason.lower()
    # The policy result deliberately has no field asserting a security test passed.
    assert not hasattr(decision, "security_tests_passed")

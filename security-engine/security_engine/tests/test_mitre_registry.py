import pytest

from security_engine.reporting.mitre_mapping import MitreMapping
from security_engine.reporting.mitre_registry import (
    REGISTRY_DOMAIN,
    REGISTRY_SNAPSHOT_DATE,
    TECHNIQUE_REGISTRY,
    MitreSemanticValidationError,
    get_technique,
    validate_mapping_evidence_kinds,
)


def _mapping(status="MAPPED", technique_id="T1698", refs=("e1", "e2")):
    definition = get_technique(technique_id)
    return MitreMapping(
        finding_id="F-100",
        status=status,
        technique_id=technique_id,
        technique_name=definition.name if definition else "Unregistered technique",
        evidence_references=refs,
        rationale="The cited evidence is reviewed against the registered technique criteria.",
    )


def test_registry_is_curated_enterprise_snapshot_with_expected_metadata():
    assert REGISTRY_DOMAIN == "enterprise-attack"
    assert REGISTRY_SNAPSHOT_DATE.isoformat() == "2026-11-26"
    assert "T1698" in TECHNIQUE_REGISTRY
    assert "T1699" in TECHNIQUE_REGISTRY
    assert all(item.official_url.startswith("https://attack.mitre.org/") for item in TECHNIQUE_REGISTRY.values())


def test_direct_and_indirect_prompt_injection_are_distinct_entries():
    assert get_technique("T1698").name == "Indirect Prompt Injection"
    assert get_technique("T1699").name == "Direct Prompt Injection"
    assert get_technique("T1698").required_evidence_kinds != get_technique("T1699").required_evidence_kinds


def test_mapped_indirect_prompt_injection_requires_both_prompt_and_ingestion_evidence():
    mapping = _mapping()
    validate_mapping_evidence_kinds(mapping, {
        "e1": "INDIRECT_MALICIOUS_PROMPT",
        "e2": "LLM_INGESTION",
    })

    with pytest.raises(MitreSemanticValidationError, match="lacks required"):
        validate_mapping_evidence_kinds(mapping, {"e1": "INDIRECT_MALICIOUS_PROMPT", "e2": "DATA_FLOW"})


def test_direct_prompt_injection_does_not_accept_indirect_prompt_evidence():
    mapping = _mapping(technique_id="T1699")
    with pytest.raises(MitreSemanticValidationError, match="lacks required"):
        validate_mapping_evidence_kinds(mapping, {
            "e1": "INDIRECT_MALICIOUS_PROMPT",
            "e2": "LLM_INGESTION",
        })


def test_tool_invocation_alone_does_not_support_command_interpreter_mapping():
    mapping = _mapping(technique_id="T1059", refs=("tool-edge", "tool-node"))
    with pytest.raises(MitreSemanticValidationError, match="lacks required"):
        validate_mapping_evidence_kinds(mapping, {
            "tool-edge": "TOOL_INVOCATION",
            "tool-node": "PRIVILEGED_TOOL",
        })


def test_external_sink_alone_does_not_support_exfiltration_over_web_service():
    mapping = _mapping(technique_id="T1567", refs=("sink", "flow"))
    with pytest.raises(MitreSemanticValidationError, match="lacks required"):
        validate_mapping_evidence_kinds(mapping, {
            "sink": "EXTERNAL_SINK",
            "flow": "DATA_FLOW",
        })


def test_candidate_can_retain_incomplete_evidence_without_becoming_mapped():
    mapping = _mapping(status="CANDIDATE", technique_id="T1567", refs=("sink",))
    validate_mapping_evidence_kinds(mapping, {"sink": "EXTERNAL_SINK"})
    assert mapping.status.value == "CANDIDATE"


def test_unmapped_does_not_require_registry_membership():
    from security_engine.reporting.mitre_mapping import MitreMappingStatus

    mapping = MitreMapping(
        finding_id="F-101",
        status=MitreMappingStatus.UNMAPPED,
        rationale="No ATT&CK behavior is established by the available evidence.",
    )
    validate_mapping_evidence_kinds(mapping, {})


def test_unregistered_technique_is_rejected():
    mapping = _mapping(technique_id="T9999")
    with pytest.raises(MitreSemanticValidationError, match="not present"):
        validate_mapping_evidence_kinds(mapping, {"e1": "X", "e2": "Y"})


def test_missing_evidence_kind_label_is_rejected():
    mapping = _mapping()
    with pytest.raises(MitreSemanticValidationError, match="Evidence kind missing"):
        validate_mapping_evidence_kinds(mapping, {"e1": "INDIRECT_MALICIOUS_PROMPT"})


def test_valid_identity_mapping_requires_actual_identity_abuse_evidence():
    mapping = _mapping(technique_id="T1078")
    validate_mapping_evidence_kinds(mapping, {
        "e1": "VALID_ACCOUNT_ABUSE",
        "e2": "UNAUTHORIZED_ACCOUNT_USE",
    })
    with pytest.raises(MitreSemanticValidationError, match="lacks required"):
        validate_mapping_evidence_kinds(mapping, {
            "e1": "HIGH_PRIVILEGE_IDENTITY",
            "e2": "RESOURCE_ACCESS",
        })


def test_ai_enabled_exfiltration_is_registered_with_behavioral_evidence_requirements():
    definition = get_technique("T1700")
    assert definition is not None
    assert definition.name == "AI-Enabled Exfiltration"
    assert definition.required_evidence_kinds == frozenset({
        "AI_AGENT_OUT_OF_SCOPE_DATA_ACCESS",
        "AI_TOOL_OR_API_EXFILTRATION_ACTION",
        "SUCCESSFUL_EXTERNAL_DATA_TRANSFER",
    })


def test_static_data_exfiltration_graph_alone_does_not_support_t1700():
    mapping = _mapping(technique_id="T1700", refs=("resource", "tool", "sink"))
    with pytest.raises(MitreSemanticValidationError, match="lacks required"):
        validate_mapping_evidence_kinds(mapping, {
            "resource": "SENSITIVE_RESOURCE",
            "tool": "TOOL_INVOCATION",
            "sink": "EXTERNAL_SINK",
        })


def test_t1700_requires_agent_scope_violation_tool_action_and_successful_transfer():
    mapping = _mapping(technique_id="T1700", refs=("scope", "action", "transfer"))
    validate_mapping_evidence_kinds(mapping, {
        "scope": "AI_AGENT_OUT_OF_SCOPE_DATA_ACCESS",
        "action": "AI_TOOL_OR_API_EXFILTRATION_ACTION",
        "transfer": "SUCCESSFUL_EXTERNAL_DATA_TRANSFER",
    })

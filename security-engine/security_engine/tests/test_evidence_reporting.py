import base64
from datetime import datetime, timezone
import json
import networkx as nx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from security_engine.models.models import (
    Finding,
    RuleAnalysisResult,
    SecurityAnalysisResult,
)
from security_engine.reporting.evidence_mapper import map_finding_evidence
from security_engine.reporting.report_builder import build_security_report


def _finding(**overrides):
    values = {
        "finding_id": "F-001",
        "type": "PROMPT_INJECTION",
        "severity": None,
        "risk_score": None,
        "attack_path": ["source", "llm", "tool"],
        "reason": "Untrusted input can influence a privileged tool.",
    }
    values.update(overrides)
    return Finding(**values)


def _graph():
    graph = nx.DiGraph()
    graph.add_node("source", evidence={"file": "agent.py", "line": 10})
    graph.add_node("llm", evidence=[])
    graph.add_node("tool", evidence=[{"file": "tools.py", "line": 8}])
    graph.add_edge("source", "llm", type="DATA_FLOW", evidence={"edge": "e1"})
    graph.add_edge("llm", "tool", type="TOOL_CALL", evidence=[])
    return graph


def _signed_runtime_attestation(reference, evidence_payload, result="SUCCESS"):
    from security_engine.reporting.runtime_attestation import (
        RuntimeTestAttestation,
        TrustedPublicKeyRegistry,
    )
    from security_engine.reporting.evidence_provenance import evidence_payload_digest

    private_key = Ed25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    issued_at = datetime.now(timezone.utc).isoformat()
    unsigned = RuntimeTestAttestation(
        test_id="tests/prompt_injection/test_indirect.py::test_payload_ingested",
        run_id="test-run-stage18-001",
        result=result,
        evidence_reference=reference,
        evidence_sha256=evidence_payload_digest(evidence_payload),
        test_artifact_sha256="a" * 64,
        issued_at=issued_at,
        signer_key_id="ci-test-runner-01",
        signature=base64.b64encode(bytes(64)).decode("ascii"),
    )
    signature = private_key.sign(unsigned.signed_payload())
    signed = RuntimeTestAttestation(
        test_id=unsigned.test_id,
        run_id=unsigned.run_id,
        result=unsigned.result,
        evidence_reference=unsigned.evidence_reference,
        evidence_sha256=unsigned.evidence_sha256,
        test_artifact_sha256=unsigned.test_artifact_sha256,
        issued_at=unsigned.issued_at,
        signer_key_id=unsigned.signer_key_id,
        signature=base64.b64encode(signature).decode("ascii"),
    )
    return signed, TrustedPublicKeyRegistry({"ci-test-runner-01": public_bytes})


def test_evidence_mapper_maps_only_evidence_on_finding_path():
    finding = _finding()
    mapping = map_finding_evidence(_graph(), finding)

    assert mapping["mapping_status"] == "MAPPED"
    assert mapping["mapped_evidence_count"] == 3
    assert [item["source_id"] for item in mapping["nodes"]] == ["source", "tool"]
    assert [item["source_id"] for item in mapping["relationships"]] == ["source->llm"]
    assert mapping["unresolved_path_nodes"] == []


def test_evidence_mapper_does_not_invent_missing_evidence():
    graph = nx.DiGraph()
    graph.add_nodes_from(["source", "llm"])
    graph.add_edge("source", "llm", evidence=[])
    mapping = map_finding_evidence(
        graph,
        _finding(attack_path=["source", "llm"]),
    )

    assert mapping["mapping_status"] == "NO_EVIDENCE_AVAILABLE"
    assert mapping["mapped_evidence_count"] == 0
    assert mapping["nodes"] == []
    assert mapping["relationships"] == []


def test_report_never_claims_confirmed_exploitation_from_runtime_label_alone():
    finding = _finding()
    rule = RuleAnalysisResult(
        rule_name="PROMPT_INJECTION",
        findings=[finding],
        complete=True,
    )
    result = SecurityAnalysisResult(
        findings=[finding],
        complete=True,
        rules={"PROMPT_INJECTION": rule},
    )

    report = build_security_report(result, _graph())
    assert report["findings"][0]["classification"] == "POTENTIAL_ARCHITECTURAL_CONDITION"
    assert report["coverage_status"] == "NOT_MEASURED"
    assert "not proof of exploitation" in report["limitations"][0]
    json.dumps(report)


def test_report_marks_finding_without_risk_or_mapped_evidence_insufficient():
    finding = _finding(attack_path=["missing"])
    rule = RuleAnalysisResult(
        rule_name="PROMPT_INJECTION",
        findings=[finding],
        complete=True,
    )
    result = SecurityAnalysisResult(
        findings=[finding],
        complete=True,
        rules={"PROMPT_INJECTION": rule},
    )
    report = build_security_report(result, nx.DiGraph())

    assert report["findings"][0]["classification"] == "INSUFFICIENT_EVIDENCE"
    assert report["findings"][0]["evidence_mapping"]["unresolved_path_nodes"] == ["missing"]


def test_report_defaults_to_unmapped_without_changing_finding_contract():
    finding = _finding()
    rule = RuleAnalysisResult(rule_name="PROMPT_INJECTION", findings=[finding], complete=True)
    result = SecurityAnalysisResult(findings=[finding], complete=True, rules={"PROMPT_INJECTION": rule})

    report = build_security_report(result, _graph())
    mapping = report["findings"][0]["mitre_mapping"]

    assert report["report_version"] == "1.2"
    assert mapping["status"] == "UNMAPPED"
    assert mapping["technique_id"] is None
    assert "No Finding-level" in mapping["rationale"]
    assert "mitre_mapping" not in finding.model_dump()


def test_report_includes_validated_finding_level_mitre_mapping():
    from security_engine.reporting.mitre_mapping import MitreMapping, MitreMappingStatus

    finding = _finding()
    rule = RuleAnalysisResult(rule_name="PROMPT_INJECTION", findings=[finding], complete=True)
    result = SecurityAnalysisResult(findings=[finding], complete=True, rules={"PROMPT_INJECTION": rule})
    mapping = MitreMapping(
        finding_id="F-001",
        status=MitreMappingStatus.MAPPED,
        technique_id="T1698",
        technique_name="Indirect Prompt Injection",
        evidence_references=(
            "graph-node:source:evidence:0",
            "graph-relationship:source->llm:evidence:0",
        ),
        rationale="Reviewed evidence shows malicious instructions embedded in retrieved content and ingested by the LLM.",
    )
    evidence_kinds = {
        "graph-node:source:evidence:0": "INDIRECT_MALICIOUS_PROMPT",
        "graph-relationship:source->llm:evidence:0": "LLM_INGESTION",
    }

    from security_engine.reporting.evidence_provenance import (
        EvidenceProvenance,
        EvidenceProvenanceRecord,
        evidence_payload_digest,
    )
    graph = _graph()
    evidence_provenance = {
        "graph-node:source:evidence:0": EvidenceProvenanceRecord(
            evidence_reference="graph-node:source:evidence:0",
            provenance=EvidenceProvenance.STATIC_ANALYSIS,
            source_locator="agent.py:10",
            sha256=evidence_payload_digest({"file": "agent.py", "line": 10}),
            evidence_kind="INDIRECT_MALICIOUS_PROMPT",
        ),
        "graph-relationship:source->llm:evidence:0": EvidenceProvenanceRecord(
            evidence_reference="graph-relationship:source->llm:evidence:0",
            provenance=EvidenceProvenance.RUNTIME_TEST,
            source_locator="tests/prompt_injection/test_indirect.py::test_payload_ingested",
            sha256=evidence_payload_digest({"edge": "e1"}),
            evidence_kind="LLM_INGESTION",
        ),
    }
    runtime_attestation, trusted_keys = _signed_runtime_attestation(
        "graph-relationship:source->llm:evidence:0", {"edge": "e1"}
    )
    from security_engine.reporting.trusted_test_registry import TrustedTestRegistry
    trusted_tests = TrustedTestRegistry({runtime_attestation.test_id: runtime_attestation.test_artifact_sha256})
    import pytest
    from security_engine.reporting.runtime_attestation import AttestationReplayStore
    with pytest.raises(ValueError, match="replay store is required"):
        build_security_report(
            result, graph, mitre_mappings=[mapping], evidence_kinds_by_reference=evidence_kinds,
            evidence_provenance_by_reference=evidence_provenance,
            runtime_attestations_by_reference={"graph-relationship:source->llm:evidence:0": runtime_attestation},
            trusted_runtime_keys=trusted_keys,
            trusted_test_registry=trusted_tests,
        )
    with pytest.raises(ValueError, match="Trusted test registry is required"):
        build_security_report(
            result, graph, mitre_mappings=[mapping], evidence_kinds_by_reference=evidence_kinds,
            evidence_provenance_by_reference=evidence_provenance,
            runtime_attestations_by_reference={"graph-relationship:source->llm:evidence:0": runtime_attestation},
            trusted_runtime_keys=trusted_keys,
            runtime_replay_store=AttestationReplayStore(),
        )
    from security_engine.reporting.trusted_test_registry import TrustedTestRegistry
    with pytest.raises(ValueError, match="does not match trusted registry"):
        build_security_report(
            result, graph, mitre_mappings=[mapping], evidence_kinds_by_reference=evidence_kinds,
            evidence_provenance_by_reference=evidence_provenance,
            runtime_attestations_by_reference={"graph-relationship:source->llm:evidence:0": runtime_attestation},
            trusted_runtime_keys=trusted_keys,
            runtime_replay_store=AttestationReplayStore(),
            trusted_test_registry=TrustedTestRegistry({runtime_attestation.test_id: "c" * 64}),
        )

    replay_store = AttestationReplayStore()
    report = build_security_report(
        result,
        graph,
        mitre_mappings=[mapping],
        evidence_kinds_by_reference=evidence_kinds,
        evidence_provenance_by_reference=evidence_provenance,
        runtime_attestations_by_reference={
            "graph-relationship:source->llm:evidence:0": runtime_attestation
        },
        trusted_runtime_keys=trusted_keys,
        runtime_replay_store=replay_store,
        trusted_test_registry=trusted_tests,
    )

    emitted = report["findings"][0]["mitre_mapping"]
    assert emitted["status"] == "MAPPED"
    assert emitted["technique_id"] == "T1698"
    assert len(emitted["evidence_provenance"]) == 2
    assert len(emitted["runtime_attestations"]) == 1
    assert set(emitted["evidence_references"]) <= set(report["findings"][0]["evidence_inventory"])
    json.dumps(report)


def test_report_rejects_mapping_for_unknown_finding():
    import pytest
    from security_engine.reporting.mitre_mapping import MitreMapping, MitreMappingStatus

    finding = _finding()
    rule = RuleAnalysisResult(rule_name="PROMPT_INJECTION", findings=[finding], complete=True)
    result = SecurityAnalysisResult(findings=[finding], complete=True, rules={"PROMPT_INJECTION": rule})
    mapping = MitreMapping(
        finding_id="F-UNKNOWN",
        status=MitreMappingStatus.UNMAPPED,
        rationale="No supported technique.",
    )

    with pytest.raises(ValueError, match="unknown finding_id"):
        build_security_report(result, _graph(), mitre_mappings=[mapping])


def test_report_rejects_mapping_with_unknown_evidence_reference():
    import pytest
    from security_engine.reporting.mitre_mapping import MitreMapping, MitreMappingStatus

    finding = _finding()
    rule = RuleAnalysisResult(rule_name="PROMPT_INJECTION", findings=[finding], complete=True)
    result = SecurityAnalysisResult(findings=[finding], complete=True, rules={"PROMPT_INJECTION": rule})
    mapping = MitreMapping(
        finding_id="F-001",
        status=MitreMappingStatus.CANDIDATE,
        technique_id="T1698",
        technique_name="Indirect Prompt Injection",
        evidence_references=("graph-node:missing:evidence:0",),
        rationale="Candidate only.",
    )

    with pytest.raises(ValueError, match="Unknown evidence reference"):
        build_security_report(result, _graph(), mitre_mappings=[mapping])


def test_report_rejects_mapped_technique_without_required_evidence_kinds():
    import pytest
    from security_engine.reporting.mitre_mapping import MitreMapping, MitreMappingStatus

    finding = _finding()
    rule = RuleAnalysisResult(rule_name="PROMPT_INJECTION", findings=[finding], complete=True)
    result = SecurityAnalysisResult(findings=[finding], complete=True, rules={"PROMPT_INJECTION": rule})
    mapping = MitreMapping(
        finding_id="F-001",
        status=MitreMappingStatus.MAPPED,
        technique_id="T1698",
        technique_name="Indirect Prompt Injection",
        evidence_references=("graph-node:source:evidence:0",),
        rationale="Claimed mapping without complete evidence kinds.",
    )

    with pytest.raises(ValueError, match="lacks required evidence kind"):
        from security_engine.reporting.evidence_provenance import (
            EvidenceProvenance,
            EvidenceProvenanceRecord,
            evidence_payload_digest,
        )
        graph = _graph()
        provenance = {
            "graph-node:source:evidence:0": EvidenceProvenanceRecord(
                evidence_reference="graph-node:source:evidence:0",
                provenance=EvidenceProvenance.RUNTIME_TEST,
                source_locator="tests/controlled/test_prompt.py::test_input",
                sha256=evidence_payload_digest({"file": "agent.py", "line": 10}),
                evidence_kind="UNTRUSTED_SOURCE",
            )
        }
        build_security_report(
            result,
            graph,
            mitre_mappings=[mapping],
            evidence_kinds_by_reference={"graph-node:source:evidence:0": "UNTRUSTED_SOURCE"},
            evidence_provenance_by_reference=provenance,
        )


def test_report_rejects_duplicate_mappings_for_same_finding():
    import pytest
    from security_engine.reporting.mitre_mapping import MitreMapping, MitreMappingStatus

    finding = _finding()
    rule = RuleAnalysisResult(rule_name="PROMPT_INJECTION", findings=[finding], complete=True)
    result = SecurityAnalysisResult(findings=[finding], complete=True, rules={"PROMPT_INJECTION": rule})
    mapping = MitreMapping(
        finding_id="F-001",
        status=MitreMappingStatus.UNMAPPED,
        rationale="No supported technique.",
    )

    with pytest.raises(ValueError, match="Duplicate MITRE mapping"):
        build_security_report(result, _graph(), mitre_mappings=[mapping, mapping])


def test_report_rejects_runtime_test_label_without_trusted_attestation():
    import pytest
    from security_engine.reporting.evidence_provenance import (
        EvidenceProvenance, EvidenceProvenanceRecord, evidence_payload_digest,
    )
    from security_engine.reporting.mitre_mapping import MitreMapping, MitreMappingStatus

    finding = _finding()
    rule = RuleAnalysisResult(rule_name="PROMPT_INJECTION", findings=[finding], complete=True)
    result = SecurityAnalysisResult(findings=[finding], complete=True, rules={"PROMPT_INJECTION": rule})
    mapping = MitreMapping(
        finding_id="F-001", status=MitreMappingStatus.MAPPED,
        technique_id="T1698", technique_name="Indirect Prompt Injection",
        evidence_references=("graph-node:source:evidence:0", "graph-relationship:source->llm:evidence:0"),
        rationale="Test mapping.",
    )
    payload = {"edge": "e1"}
    provenance = {
        "graph-node:source:evidence:0": EvidenceProvenanceRecord(
            evidence_reference="graph-node:source:evidence:0",
            provenance=EvidenceProvenance.STATIC_ANALYSIS, source_locator="agent.py:10",
            sha256=evidence_payload_digest({"file": "agent.py", "line": 10}),
            evidence_kind="INDIRECT_MALICIOUS_PROMPT",
        ),
        "graph-relationship:source->llm:evidence:0": EvidenceProvenanceRecord(
            evidence_reference="graph-relationship:source->llm:evidence:0",
            provenance=EvidenceProvenance.RUNTIME_TEST, source_locator="tests/test.py::test_case",
            sha256=evidence_payload_digest(payload), evidence_kind="LLM_INGESTION",
        )
    }
    with pytest.raises(ValueError, match="Trusted runtime public-key registry"):
        build_security_report(
            result, _graph(), mitre_mappings=[mapping],
            evidence_provenance_by_reference=provenance,
        )


def test_runtime_attestation_rejects_untrusted_key_and_tampered_signature():
    import pytest
    from security_engine.reporting.runtime_attestation import (
        RuntimeTestAttestation, TrustedPublicKeyRegistry, verify_runtime_attestation,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    attestation, trusted = _signed_runtime_attestation(
        "graph-relationship:source->llm:evidence:0", {"edge": "e1"}
    )
    with pytest.raises(ValueError, match="not trusted"):
        verify_runtime_attestation(
            attestation, TrustedPublicKeyRegistry({}),
            expected_reference=attestation.evidence_reference,
            expected_evidence_sha256=attestation.evidence_sha256,
        )
    altered = RuntimeTestAttestation(
        test_id=attestation.test_id, run_id=attestation.run_id, result="SUCCESS",
        evidence_reference=attestation.evidence_reference,
        evidence_sha256=attestation.evidence_sha256,
        test_artifact_sha256=attestation.test_artifact_sha256,
        issued_at=attestation.issued_at, signer_key_id=attestation.signer_key_id,
        signature=base64.b64encode(bytes([1]) * 64).decode("ascii"),
    )
    with pytest.raises(ValueError, match="signature is invalid"):
        verify_runtime_attestation(
            altered, trusted, expected_reference=altered.evidence_reference,
            expected_evidence_sha256=altered.evidence_sha256,
        )


def test_runtime_attestation_rejects_failed_result_and_evidence_mismatch():
    import pytest
    from security_engine.reporting.runtime_attestation import verify_runtime_attestation

    attestation, trusted = _signed_runtime_attestation(
        "graph-relationship:source->llm:evidence:0", {"edge": "e1"}
    )
    with pytest.raises(ValueError, match="evidence digest mismatch"):
        verify_runtime_attestation(
            attestation, trusted, expected_reference=attestation.evidence_reference,
            expected_evidence_sha256="b" * 64,
        )


def test_runtime_attestation_rejects_reference_and_artifact_mismatch():
    import pytest
    from security_engine.reporting.runtime_attestation import verify_runtime_attestation

    attestation, trusted = _signed_runtime_attestation(
        "graph-relationship:source->llm:evidence:0", {"edge": "e1"}
    )
    with pytest.raises(ValueError, match="reference mismatch"):
        verify_runtime_attestation(
            attestation, trusted, expected_reference="graph-node:source:evidence:0",
            expected_evidence_sha256=attestation.evidence_sha256,
        )
    with pytest.raises(ValueError, match="test artifact digest mismatch"):
        verify_runtime_attestation(
            attestation, trusted, expected_reference=attestation.evidence_reference,
            expected_evidence_sha256=attestation.evidence_sha256,
            expected_test_artifact_sha256="c" * 64,
        )


def test_runtime_attestation_rejects_signed_non_success_result():
    import pytest
    from security_engine.reporting.runtime_attestation import verify_runtime_attestation

    attestation, trusted = _signed_runtime_attestation(
        "graph-relationship:source->llm:evidence:0", {"edge": "e1"}, result="FAILURE"
    )
    with pytest.raises(ValueError, match="not SUCCESS"):
        verify_runtime_attestation(
            attestation, trusted, expected_reference=attestation.evidence_reference,
            expected_evidence_sha256=attestation.evidence_sha256,
        )


def test_excessive_agency_evidence_mapping_includes_schema_12_approval_control():
    graph = nx.DiGraph()
    graph.graph["schema_version"] = "1.2.0"
    graph.add_node("llm", type="LLM", evidence={"file": "agent.py", "line": 10})
    graph.add_node("tool", type="PRIVILEGED_TOOL", evidence={"file": "agent.py", "line": 20})
    graph.add_node("approval", type="HUMAN_APPROVAL", evidence={"file": "agent.py", "line": 25})
    graph.add_edge("llm", "tool", type="TOOL_INVOCATION", evidence={"file": "agent.py", "line": 30})
    graph.add_edge("approval", "tool", type="APPROVAL_GATE", evidence={"file": "agent.py", "line": 26})
    finding = _finding(
        finding_id="AGENCY-001",
        type="EXCESSIVE_AGENCY",
        attack_path=["llm", "tool"],
        reason=(
            "An APPROVAL_GATE relationship from a HUMAN_APPROVAL node "
            "targets this tool, but enforcement and rejection behavior "
            "are not verified by the analyzer."
        ),
    )

    mapping = map_finding_evidence(graph, finding)

    assert mapping["attack_path"] == ["llm", "tool"]
    assert {item["source_id"] for item in mapping["nodes"]} == {"llm", "tool", "approval"}
    approval_edge = next(
        item for item in mapping["relationships"]
        if item["source_id"] == "approval->tool"
    )
    assert approval_edge["relationship_type"] == "APPROVAL_GATE"
    assert approval_edge["evidence"] == [{"file": "agent.py", "line": 26}]


def test_excessive_agency_evidence_mapping_ignores_unrelated_approval_gate():
    graph = nx.DiGraph()
    graph.graph["schema_version"] = "1.2.0"
    graph.add_node("llm", type="LLM", evidence={"file": "agent.py", "line": 10})
    graph.add_node("tool", type="PRIVILEGED_TOOL", evidence={"file": "agent.py", "line": 20})
    graph.add_node("other_tool", type="PRIVILEGED_TOOL", evidence={"file": "agent.py", "line": 40})
    graph.add_node("approval", type="HUMAN_APPROVAL", evidence={"file": "agent.py", "line": 25})
    graph.add_edge("llm", "tool", type="TOOL_INVOCATION", evidence={"file": "agent.py", "line": 30})
    graph.add_edge("approval", "other_tool", type="APPROVAL_GATE", evidence={"file": "agent.py", "line": 26})

    mapping = map_finding_evidence(
        graph,
        _finding(type="EXCESSIVE_AGENCY", attack_path=["llm", "tool"]),
    )

    assert "approval" not in {item["source_id"] for item in mapping["nodes"]}
    assert all(item["relationship_type"] != "APPROVAL_GATE" for item in mapping["relationships"])

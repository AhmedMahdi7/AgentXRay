import networkx as nx
import pytest

from security_engine.reporting.evidence_provenance import (
    EvidenceProvenance,
    EvidenceProvenanceRecord,
    evidence_payload_digest,
    validate_evidence_provenance,
)


def _inventory(payload=None):
    return {
        "graph-node:source:evidence:0": {
            "source_type": "GRAPH_NODE",
            "source_id": "source",
            "evidence": payload if payload is not None else {"file": "agent.py", "line": 7},
        }
    }


def _record(payload=None, provenance=EvidenceProvenance.RUNTIME_TEST, kind="LLM_INGESTION"):
    evidence = payload if payload is not None else {"file": "agent.py", "line": 7}
    return EvidenceProvenanceRecord(
        evidence_reference="graph-node:source:evidence:0",
        provenance=provenance,
        source_locator="tests/test_evidence.py::test_case",
        sha256=evidence_payload_digest(evidence),
        evidence_kind=kind,
    )


def test_provenance_record_binds_to_exact_payload_digest():
    inventory = _inventory()
    validate_evidence_provenance(
        inventory,
        {"graph-node:source:evidence:0": _record()},
        ["graph-node:source:evidence:0"],
        require_runtime_test=True,
    )


def test_provenance_rejects_tampered_payload():
    inventory = _inventory({"file": "changed.py", "line": 7})
    with pytest.raises(ValueError, match="digest mismatch"):
        validate_evidence_provenance(
            inventory,
            {"graph-node:source:evidence:0": _record()},
            ["graph-node:source:evidence:0"],
        )


def test_provenance_rejects_missing_record():
    with pytest.raises(ValueError, match="Missing or invalid provenance"):
        validate_evidence_provenance(_inventory(), {}, ["graph-node:source:evidence:0"])


def test_provenance_rejects_reference_mismatch():
    record = _record()
    wrong = EvidenceProvenanceRecord(
        evidence_reference="graph-node:other:evidence:0",
        provenance=record.provenance,
        source_locator=record.source_locator,
        sha256=record.sha256,
        evidence_kind=record.evidence_kind,
    )
    with pytest.raises(ValueError, match="reference mismatch"):
        validate_evidence_provenance(
            _inventory(),
            {"graph-node:source:evidence:0": wrong},
            ["graph-node:source:evidence:0"],
        )


def test_user_assertion_cannot_support_mapped_decision():
    record = _record(provenance=EvidenceProvenance.USER_ASSERTION)
    with pytest.raises(ValueError, match="USER_ASSERTION"):
        validate_evidence_provenance(
            _inventory(),
            {"graph-node:source:evidence:0": record},
            ["graph-node:source:evidence:0"],
            require_runtime_test=True,
        )


def test_mapped_decision_requires_runtime_test_provenance():
    record = _record(provenance=EvidenceProvenance.STATIC_ANALYSIS)
    with pytest.raises(ValueError, match="requires at least one RUNTIME_TEST"):
        validate_evidence_provenance(
            _inventory(),
            {"graph-node:source:evidence:0": record},
            ["graph-node:source:evidence:0"],
            require_runtime_test=True,
        )


def test_candidate_can_retain_user_assertion_as_non_confirmatory_context():
    record = _record(provenance=EvidenceProvenance.USER_ASSERTION)
    validate_evidence_provenance(
        _inventory(),
        {"graph-node:source:evidence:0": record},
        ["graph-node:source:evidence:0"],
        require_runtime_test=False,
    )


def test_non_json_payload_is_rejected_for_digesting():
    with pytest.raises(ValueError, match="JSON-serializable"):
        evidence_payload_digest(object())


def test_provenance_rejects_invalid_digest_format():
    with pytest.raises(ValueError, match="SHA-256"):
        EvidenceProvenanceRecord(
            evidence_reference="r1",
            provenance=EvidenceProvenance.RUNTIME_TEST,
            source_locator="test.py",
            sha256="not-a-digest",
            evidence_kind="KIND",
        )

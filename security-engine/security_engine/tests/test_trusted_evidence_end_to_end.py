"""End-to-end tests for Runner -> Attestation -> Report verification.

These tests validate the integration chain with a controlled synthetic test.
They do not claim real-world attack reproduction or validate test semantics.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import networkx as nx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from security_engine.models.models import Finding, RuleAnalysisResult, SecurityAnalysisResult
from security_engine.reporting.evidence_provenance import (
    EvidenceProvenance,
    EvidenceProvenanceRecord,
    evidence_payload_digest,
)
from security_engine.reporting.mitre_mapping import MitreMapping, MitreMappingStatus
from security_engine.reporting.report_builder import build_security_report
from security_engine.reporting.runtime_attestation import (
    AttestationReplayStore,
    TrustedKeyRecord,
    TrustedPublicKeyRegistry,
)
from security_engine.reporting.trusted_test_registry import TrustedTestRegistry
from trusted_test_runner import BackendExecutionResult, TrustedTestRunner
from trusted_test_runner.isolation_policy import IsolationCapabilities, IsolationControl, REQUIRED_WINDOWS_CONTROLS


class _TestOnlySubprocessBackend:
    """TEST ONLY adapter for deterministic E2E plumbing tests; not isolation."""
    isolation_capabilities = IsolationCapabilities(
        controls=REQUIRED_WINDOWS_CONTROLS,
        backend_id="e2e-test-only",
        backend_version="test",
    )

    def execute(self, *, command, cwd, env, timeout_seconds):
        completed = subprocess.run(
            command, cwd=cwd, env=dict(env), capture_output=True, text=True,
            timeout=timeout_seconds, check=False, shell=False,
        )
        return BackendExecutionResult(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            isolation_verified=True,
            cleanup_verified=True,
            verified_controls=REQUIRED_WINDOWS_CONTROLS,
            control_evidence=tuple((control, f"test fixture: {control.value}") for control in REQUIRED_WINDOWS_CONTROLS),
            backend_id=self.isolation_capabilities.backend_id,
            backend_version=self.isolation_capabilities.backend_version,
        )


class _TestOnlySigner:
    def __init__(self, private_key: Ed25519PrivateKey):
        self._private_key = private_key

    def sign(self, payload: bytes) -> bytes:
        return self._private_key.sign(payload)


def _write_approved_test(root: Path) -> Path:
    test_path = root / "tests" / "test_prompt_ingestion.py"
    test_path.parent.mkdir(parents=True, exist_ok=True)
    test_path.write_text(
        '''import json, os\nfrom pathlib import Path\n\ndef test_prompt_ingestion_evidence():\n    envelope = json.loads(Path(os.environ["SECURITY_TEST_EVIDENCE_FILE"]).read_text(encoding="utf-8"))\n    payload = envelope["evidence_payload"]\n    assert payload == {"file": "agent.py", "line": 10}\n    manifest = {\n        "test_id": envelope["test_id"],\n        "evidence_reference": envelope["evidence_reference"],\n        "evidence_sha256": envelope["evidence_sha256"],\n        "result": "SUCCESS",\n    }\n    Path(os.environ["SECURITY_TEST_RESULT_MANIFEST"]).write_text(json.dumps(manifest), encoding="utf-8")\n''',
        encoding="utf-8",
    )
    return test_path


def _analysis_result():
    finding = Finding(
        finding_id="F-E2E-001",
        type="PROMPT_INJECTION",
        severity=None,
        risk_score=None,
        attack_path=["source", "llm"],
        reason="Controlled fixture: untrusted content is ingested by the LLM.",
    )
    rule = RuleAnalysisResult(rule_name="PROMPT_INJECTION", findings=[finding], complete=True)
    return SecurityAnalysisResult(findings=[finding], complete=True, rules={"PROMPT_INJECTION": rule})


def _graph():
    graph = nx.DiGraph()
    graph.add_node("source", evidence={"file": "agent.py", "line": 10})
    graph.add_node("llm", evidence=[])
    graph.add_edge("source", "llm", type="DATA_FLOW", evidence={"relation": "ingestion"})
    return graph


def _build_chain(tmp_path: Path):
    trusted_root = tmp_path / "trusted_runner_root"
    trusted_root.mkdir()
    test_path = _write_approved_test(trusted_root)
    test_id = "tests/test_prompt_ingestion.py::test_prompt_ingestion_evidence"
    artifact_digest = hashlib.sha256(test_path.read_bytes()).hexdigest()
    trusted_test_registry = TrustedTestRegistry({test_id: artifact_digest})

    private_key = Ed25519PrivateKey.generate()
    public_key_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    signer_key_id = "e2e-test-runner-key"
    trusted_keys = TrustedPublicKeyRegistry({
        signer_key_id: TrustedKeyRecord(public_key=public_key_bytes)
    })
    runner = TrustedTestRunner(
        trusted_root=trusted_root,
        registry=trusted_test_registry,
        signer=_TestOnlySigner(private_key),
        signer_key_id=signer_key_id,
        timeout_seconds=30,
        execution_backend=_TestOnlySubprocessBackend(),
        platform_name="win32",
    )

    graph = _graph()
    runtime_reference = "graph-node:source:evidence:0"
    runtime_payload = graph.nodes["source"]["evidence"]
    runner_result = runner.run(
        test_id=test_id,
        evidence_reference=runtime_reference,
        evidence_payload=runtime_payload,
        run_id="e2e-run-001",
    )

    relationship_reference = "graph-relationship:source->llm:evidence:0"
    relationship_payload = graph.edges["source", "llm"]["evidence"]
    provenance = {
        runtime_reference: EvidenceProvenanceRecord(
            evidence_reference=runtime_reference,
            provenance=EvidenceProvenance.RUNTIME_TEST,
            source_locator=test_id,
            sha256=evidence_payload_digest(runtime_payload),
            evidence_kind="INDIRECT_MALICIOUS_PROMPT",
        ),
        relationship_reference: EvidenceProvenanceRecord(
            evidence_reference=relationship_reference,
            provenance=EvidenceProvenance.STATIC_ANALYSIS,
            source_locator="static-analysis-fixture",
            sha256=evidence_payload_digest(relationship_payload),
            evidence_kind="LLM_INGESTION",
        ),
    }
    mapping = MitreMapping(
        finding_id="F-E2E-001",
        status=MitreMappingStatus.MAPPED,
        technique_id="T1698",
        technique_name="Indirect Prompt Injection",
        evidence_references=(runtime_reference, relationship_reference),
        rationale="Controlled integration fixture verifies the evidence pipeline only.",
    )
    replay_store = AttestationReplayStore(str(tmp_path / "replay.sqlite"))
    report = build_security_report(
        _analysis_result(),
        graph,
        mitre_mappings=[mapping],
        evidence_provenance_by_reference=provenance,
        runtime_attestations_by_reference={runtime_reference: runner_result.attestation},
        trusted_runtime_keys=trusted_keys,
        runtime_replay_store=replay_store,
        trusted_test_registry=trusted_test_registry,
    )
    return report, runner_result, replay_store, runtime_reference, trusted_keys


def test_end_to_end_runner_attestation_is_verified_and_emitted_in_report(tmp_path):
    report, runner_result, replay_store, runtime_reference, _ = _build_chain(tmp_path)
    try:
        finding_report = report["findings"][0]
        mapping = finding_report["mitre_mapping"]
        assert runner_result.return_code == 0
        assert mapping["status"] == "MAPPED"
        assert mapping["technique_id"] == "T1698"
        assert mapping["runtime_attestations"][0]["run_id"] == "e2e-run-001"
        assert mapping["evidence_provenance"][0]["evidence_reference"] == runtime_reference
        json.dumps(report)
    finally:
        replay_store.close()


def test_end_to_end_replay_of_same_attestation_is_rejected(tmp_path):
    report, runner_result, replay_store, _, _ = _build_chain(tmp_path)
    replay_store.close()

    # A second report attempt uses the exact same attestation and a fresh report
    # store only to isolate the duplicate-run behavior from prior report state.
    # The replay key is persistent within the same store; reopening the original
    # database demonstrates that the first consumption survives connection close.
    reopened = AttestationReplayStore(str(tmp_path / "replay.sqlite"))
    try:
        with __import__("pytest").raises(ValueError, match="replay detected"):
            reopened.consume(runner_result.attestation)
    finally:
        reopened.close()


def test_end_to_end_report_rejects_tampered_attestation(tmp_path):
    from dataclasses import replace
    import pytest
    from security_engine.reporting.runtime_attestation import verify_runtime_attestation

    _, runner_result, replay_store, runtime_reference, trusted_keys = _build_chain(tmp_path)
    replay_store.close()
    tampered = replace(runner_result.attestation, evidence_sha256="0" * 64)
    with pytest.raises(ValueError, match="signature is invalid"):
        verify_runtime_attestation(
            tampered,
            trusted_keys,
            expected_reference=runtime_reference,
            expected_evidence_sha256="0" * 64,
            expected_test_artifact_sha256=tampered.test_artifact_sha256,
        )

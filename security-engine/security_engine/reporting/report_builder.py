"""Build a traceable report from engine results without overstating findings."""

from collections.abc import Iterable, Mapping

from security_engine.reporting.evidence_mapper import map_finding_evidence
from security_engine.reporting.mitre_mapping import (
    MitreMapping,
    MitreMappingStatus,
    validate_evidence_references,
)
from security_engine.reporting.mitre_registry import validate_mapping_evidence_kinds
from security_engine.reporting.evidence_provenance import (
    EvidenceProvenance,
    EvidenceProvenanceRecord,
    evidence_payload_digest,
    validate_evidence_provenance,
)
from security_engine.reporting.trusted_test_registry import TrustedTestRegistry
from security_engine.reporting.runtime_attestation import (
    AttestationReplayStore,
    RuntimeTestAttestation,
    TrustedPublicKeyRegistry,
    verify_runtime_attestation,
)


def _normalize_mitre_mappings(mitre_mappings: Iterable[MitreMapping] | None) -> dict[str, MitreMapping]:
    """Index explicit Finding-level decisions and reject ambiguous duplicates."""
    indexed: dict[str, MitreMapping] = {}
    for mapping in mitre_mappings or ():
        if not isinstance(mapping, MitreMapping):
            raise TypeError("mitre_mappings must contain MitreMapping instances")
        if mapping.finding_id in indexed:
            raise ValueError(f"Duplicate MITRE mapping for finding {mapping.finding_id!r}")
        indexed[mapping.finding_id] = mapping
    return indexed


def _evidence_inventory(evidence_mapping: dict) -> dict[str, dict]:
    """Build stable, report-local references to evidence records on this path."""
    inventory: dict[str, dict] = {}
    for item in evidence_mapping["nodes"]:
        for index, evidence in enumerate(item["evidence"]):
            reference = f"graph-node:{item['source_id']}:evidence:{index}"
            inventory[reference] = {
                "source_type": item["source_type"],
                "source_id": item["source_id"],
                "evidence": evidence,
            }
    for item in evidence_mapping["relationships"]:
        for index, evidence in enumerate(item["evidence"]):
            reference = f"graph-relationship:{item['source_id']}:evidence:{index}"
            inventory[reference] = {
                "source_type": item["source_type"],
                "source_id": item["source_id"],
                "evidence": evidence,
            }
    return inventory


def _serialize_mitre_mapping(
    finding_id: str,
    mappings_by_finding: dict[str, MitreMapping],
    available_evidence: Mapping[str, dict],
    evidence_kinds_by_reference: Mapping[str, str],
    evidence_provenance_by_reference: Mapping[str, EvidenceProvenanceRecord],
    runtime_attestations_by_reference: Mapping[str, RuntimeTestAttestation],
    trusted_runtime_keys: TrustedPublicKeyRegistry | None,
    runtime_replay_store: AttestationReplayStore | None,
    trusted_test_registry: TrustedTestRegistry | None,
) -> dict:
    mapping = mappings_by_finding.get(finding_id)
    if mapping is None:
        return {
            "finding_id": finding_id,
            "status": MitreMappingStatus.UNMAPPED.value,
            "technique_id": None,
            "technique_name": None,
            "evidence_references": [],
            "evidence_provenance": [],
            "rationale": "No Finding-level MITRE mapping decision was supplied.",
        }

    validate_evidence_references(mapping, available_evidence.keys())
    if mapping.status is not MitreMappingStatus.UNMAPPED:
        validate_evidence_provenance(
            available_evidence,
            evidence_provenance_by_reference,
            mapping.evidence_references,
            require_runtime_test=mapping.status is MitreMappingStatus.MAPPED,
        )
        provenance_kinds = {
            reference: evidence_provenance_by_reference[reference].evidence_kind
            for reference in mapping.evidence_references
        }
        # Keep the legacy argument for API compatibility, but do not let it
        # override provenance-bound evidence kinds.
        for reference, kind in provenance_kinds.items():
            supplied_kind = evidence_kinds_by_reference.get(reference)
            if supplied_kind is not None and supplied_kind != kind:
                raise ValueError(f"Evidence kind conflicts with provenance record for: {reference}")
        validate_mapping_evidence_kinds(mapping, provenance_kinds)
        # Every record labelled RUNTIME_TEST must carry a valid signature from
        # a key provisioned independently of the report caller.
        for reference in mapping.evidence_references:
            provenance_record = evidence_provenance_by_reference[reference]
            if provenance_record.provenance is EvidenceProvenance.RUNTIME_TEST:
                if trusted_runtime_keys is None:
                    raise ValueError("Trusted runtime public-key registry is required for RUNTIME_TEST evidence")
                if runtime_replay_store is None:
                    raise ValueError("Persistent runtime attestation replay store is required for RUNTIME_TEST evidence")
                if trusted_test_registry is None:
                    raise ValueError("Trusted test registry is required for RUNTIME_TEST evidence")
                attestation = runtime_attestations_by_reference.get(reference)
                provenance_record = evidence_provenance_by_reference[reference]
                if attestation is None:
                    raise ValueError("Missing runtime attestation")
                if attestation.test_id != provenance_record.source_locator:
                    raise ValueError("Runtime attestation test_id does not match provenance source_locator")
                trusted_test_registry.verify(attestation.test_id, attestation.test_artifact_sha256)
                approved_test = trusted_test_registry.get(attestation.test_id)
                verify_runtime_attestation(
                    attestation,
                    trusted_runtime_keys,
                    expected_reference=reference,
                    expected_evidence_sha256=evidence_payload_digest(available_evidence[reference]["evidence"]),
                    expected_test_artifact_sha256=approved_test.sha256,
                    replay_store=runtime_replay_store,
                )
    serialized = mapping.to_dict()
    serialized["evidence_provenance"] = [
        evidence_provenance_by_reference[reference].to_dict()
        for reference in mapping.evidence_references
        if reference in evidence_provenance_by_reference
    ]
    serialized["runtime_attestations"] = [
        runtime_attestations_by_reference[reference].to_dict()
        for reference in mapping.evidence_references
        if reference in runtime_attestations_by_reference
    ]
    return serialized


def build_security_report(
    result,
    graph,
    mitre_mappings: Iterable[MitreMapping] | None = None,
    evidence_kinds_by_reference: Mapping[str, str] | None = None,
    evidence_provenance_by_reference: Mapping[str, EvidenceProvenanceRecord] | None = None,
    runtime_attestations_by_reference: Mapping[str, RuntimeTestAttestation] | None = None,
    trusted_runtime_keys: TrustedPublicKeyRegistry | None = None,
    runtime_replay_store: AttestationReplayStore | None = None,
    trusted_test_registry: TrustedTestRegistry | None = None,
) -> dict:
    """Build a JSON-serializable report with optional validated MITRE decisions.

    MITRE mappings are supplied separately from Finding and Schema 1.2.0.
    Invalid references, duplicate decisions, unknown Finding IDs, or failed
    registry evidence gates raise ValueError rather than being silently emitted.
    """
    mappings_by_finding = _normalize_mitre_mappings(mitre_mappings)
    finding_ids = [finding.finding_id for finding in result.findings]
    if len(set(finding_ids)) != len(finding_ids):
        raise ValueError("SecurityAnalysisResult contains duplicate finding_id values")
    unknown_finding_ids = set(mappings_by_finding) - set(finding_ids)
    if unknown_finding_ids:
        raise ValueError(
            "MITRE mapping references unknown finding_id(s): "
            + ", ".join(sorted(unknown_finding_ids))
        )

    supplied_evidence_kinds = evidence_kinds_by_reference or {}
    supplied_provenance = evidence_provenance_by_reference or {}
    supplied_attestations = runtime_attestations_by_reference or {}
    report_findings = []
    for finding in result.findings:
        evidence_mapping = map_finding_evidence(graph, finding)
        evidence_inventory = _evidence_inventory(evidence_mapping)
        risk_status = (
            finding.risk_assessment.status
            if finding.risk_assessment is not None
            else "NOT_ASSESSED"
        )

        # Runtime provenance in the current input model is not independently
        # authenticated. Therefore this report never asserts confirmed
        # exploitation based on that field alone.
        classification = (
            "INSUFFICIENT_EVIDENCE"
            if risk_status == "INSUFFICIENT_DATA"
            or evidence_mapping["mapping_status"] == "NO_EVIDENCE_AVAILABLE"
            else "POTENTIAL_ARCHITECTURAL_CONDITION"
        )

        mitre_mapping = _serialize_mitre_mapping(
            finding.finding_id,
            mappings_by_finding,
            evidence_inventory,
            supplied_evidence_kinds,
            supplied_provenance,
            supplied_attestations,
            trusted_runtime_keys,
            runtime_replay_store,
            trusted_test_registry,
        )

        report_findings.append({
            "finding_id": finding.finding_id,
            "type": finding.type,
            "classification": classification,
            "severity": finding.severity,
            "risk_score": finding.risk_score,
            "reason": finding.reason,
            "attack_path": list(finding.attack_path),
            "risk_assessment_status": risk_status,
            "risk_assessment": (
                finding.risk_assessment.model_dump(mode="json")
                if finding.risk_assessment is not None
                else None
            ),
            "risk_indicators": (
                finding.risk_indicators.model_dump(mode="json")
                if finding.risk_indicators is not None
                else None
            ),
            "evidence_mapping": evidence_mapping,
            "evidence_inventory": evidence_inventory,
            "mitre_mapping": mitre_mapping,
        })

    return {
        "report_version": "1.2",
        "analysis_complete": result.complete,
        "coverage_status": result.coverage_status,
        "findings_count": len(report_findings),
        "findings": report_findings,
        "rules": {
            name: {
                "complete": rule.complete,
                "applicability": rule.applicability,
                "execution_status": rule.execution_status,
                "reason": rule.reason,
                "findings_count": len(rule.findings),
            }
            for name, rule in result.rules.items()
        },
        "limitations": [
            "Mapped graph evidence is traceability information, not proof of exploitation.",
            "Risk indicators describe observed graph facts and architectural conditions; they do not independently confirm exploitation or assign risk scores.",
            "A valid runtime attestation authenticates a trusted runner assertion; it does not prove the test models a real-world attack.",
            "Evidence provenance labels other than RUNTIME_TEST remain caller-declared; SHA-256 binds records to payloads but does not authenticate their origin.",
            "Every RUNTIME_TEST reference in a mapping requires a valid, unexpired Ed25519 attestation, an active independently provisioned key, a persistent replay store, and a matching approved test artifact in the trusted test registry.",
            "Runtime attestation replay is rejected by the configured replay store; deployments must use durable shared storage across report workers.",
            "MAPPED MITRE decisions require provenance for every cited reference, no USER_ASSERTION references, and at least one attested SUCCESS runtime test.",
            "Detection coverage remains NOT_MEASURED unless validated against a benchmark corpus with documented positive and negative cases and measured TP, FP, and FN outcomes.",
            "A Finding represents a detected graph path or architectural condition, not necessarily a unique vulnerability; findings_count must not be interpreted as a vulnerability count.",
            "The report does not perform root-cause deduplication. Distinct attack paths may share an underlying cause, so path counts are not counts of independent security defects.",
            "A rule reported as NOT_SUPPORTED and NOT_RUN is outside the available input representation; it is not a completed negative detection result.",
            "A null severity or risk_score with INSUFFICIENT_DATA means required risk factors were unavailable; the report intentionally does not substitute static profile defaults.",
            "An UNMAPPED MITRE result means no Finding-level mapping decision was supplied. It must not be interpreted as a validated absence of a related ATT&CK technique.",
            "A zero-Finding rule result means no path matching that rule's implemented conditions was found in this graph; it does not prove that the analyzed application is free of the corresponding weakness.",
        ],
    }

# Evidence Mapping, Provenance, Runtime Attestation, and Reporting

## 1. Scope and Trust Boundaries

The reporting layer preserves traceability between a Finding and evidence supplied with the analyzed graph. It also serializes optional Finding-level MITRE mapping decisions and validates the evidence gates required for those decisions.

The implementation has distinct responsibilities:

- **Evidence Mapping** associates a Finding with evidence already attached to graph nodes and directed relationships.
- **Evidence Provenance** validates the structure of provenance declarations and binds each declaration to the serialized evidence payload using SHA-256.
- **Runtime Attestation Verification** verifies signed assertions for approved runtime-test evidence when that evidence is used in a Finding-level MITRE mapping decision.
- **Report Classification** describes the evidence state represented by the Finding and its risk assessment. It does not claim successful exploitation.

These mechanisms are not interchangeable. A mapped graph item is not automatically authenticated; a matching digest does not authenticate the source; and a valid runtime attestation does not establish that a test is realistic or that a vulnerability was exploited.

## 2. Evidence Mapping

`evidence_mapper.py` maps evidence found on the nodes in a Finding's `attack_path` and on the exact directed relationships between consecutive path nodes.

Mapping statuses are:

- `MAPPED`: one or more evidence records were found and associated with the Finding.
- `NO_EVIDENCE_AVAILABLE`: no evidence records were found on the mapped path/control items.

The mapper preserves source type, source identifier, relationship type, and the evidence payload supplied by the graph. It does not synthesize evidence, retrieve external artifacts, validate payload truth, or independently authenticate the source.

For Schema 1.2.0 `EXCESSIVE_AGENCY` Findings, a `HUMAN_APPROVAL -[APPROVAL_GATE]-> PRIVILEGED_TOOL` control relationship may be included as mapped control evidence when the target tool is the final node in the Finding's attack path. This preserves the approval indicator in the report without changing the Finding's `attack_path`. The presence of this graph relationship does not prove that the application enforces approval at runtime, and its absence from the graph does not prove that no approval mechanism exists elsewhere.

## 3. Evidence Provenance and SHA-256 Binding

`evidence_provenance.py` supports the following provenance labels:

- `GRAPH_EVIDENCE`
- `CONFIG_FILE`
- `USER_ASSERTION`
- `RUNTIME_TEST`
- `STATIC_ANALYSIS`

A provenance record includes an evidence reference, provenance label, source locator, SHA-256 digest, and evidence kind. The digest is calculated over a canonical JSON serialization of the evidence payload.

A matching SHA-256 digest establishes that the provenance record's digest matches the serialized payload checked by the implementation. It provides payload-integrity binding for that comparison. **It does not prove who created or supplied the payload, authenticate the source locator, or establish that the payload's claims are true.** Provenance labels other than `RUNTIME_TEST` remain declarations supplied by the caller; they are not independently authenticated merely because a digest matches.

`USER_ASSERTION` may be retained as traceable context, but it cannot independently support a `MAPPED` MITRE decision. A `MAPPED` MITRE decision must cite provenance for every referenced evidence item, must not cite `USER_ASSERTION`, and must include at least one `RUNTIME_TEST` evidence item that passes the runtime-attestation checks described below.

## 4. Trusted Runtime-Test Attestation

Runtime-test evidence is subject to additional verification when cited by a Finding-level MITRE mapping decision. The implemented verification checks include:

1. The provenance reference and source locator match the attestation's evidence reference and test identifier.
2. The attested evidence digest matches the canonical digest of the evidence payload.
3. The attestation result is `SUCCESS` and its timestamp is within the configured validity window (24 hours by default); future and expired attestations are rejected.
4. The Ed25519 signature verifies against a public key in the deployment-provisioned `TrustedPublicKeyRegistry`.
5. The signing key is not revoked and satisfies any configured `not_before` / `not_after` validity window.
6. The test identifier and test-artifact digest match an entry in the deployment-provisioned `TrustedTestRegistry`.
7. The attestation is accepted by the configured replay store. Reuse of the same signer/run/test/evidence-reference tuple is rejected.

The report builder requires the trusted public-key registry, persistent replay store, trusted test registry, and matching attestation for each cited `RUNTIME_TEST` record. The replay store must use durable storage appropriate to the deployment; an in-memory store is suitable for isolated tests, not for the runtime evidence verification service or a production multi-worker deployment. Multiple workers must share durable transactional replay state.

The `TrustedTestRegistry` is an immutable runtime allow-list. Its contents must be provisioned through a trusted release or CI process outside the report-input boundary. The registry is only as trustworthy as that provisioning process.

The separate `TrustedTestRunner` executes an exact registry-approved pytest node, checks the test artifact before and after execution, validates the expected result manifest, and issues a signed attestation only after a successful run. The runner is a subprocess-based test executor; this implementation does not itself provide OS, container, or VM isolation. Production deployments require a separately controlled worker or service and an appropriately protected signing service. Private-key custody and production key provisioning are deployment responsibilities.

A valid Ed25519 attestation authenticates a signed assertion from a trusted runner under the configured trust assumptions. It does **not** prove test quality, semantic correctness of the test, sandbox isolation, real-world attack fidelity, or successful exploitation of the target application. The end-to-end Stage 20.3 test validates the controlled runner-to-report integration path; it is not a reproduction of a documented real-world attack.

## 5. MITRE Mapping and Runtime Evidence Gates

MITRE mapping decisions are supplied separately from the Finding and Schema 1.2.0 graph. The report builder validates referenced evidence, provenance, evidence kinds, and any required runtime attestations before serializing a non-`UNMAPPED` decision.

For a `MAPPED` decision, the implementation requires:

- valid provenance records for all cited evidence references;
- no `USER_ASSERTION` among those references;
- at least one `RUNTIME_TEST` record;
- a successful, valid, unexpired Ed25519 attestation for each cited `RUNTIME_TEST` record;
- a trusted test-registry match and replay-store acceptance.

`UNMAPPED` means that no Finding-level mapping decision was supplied. It is not evidence that no related ATT&CK technique exists. Conversely, a `MAPPED` decision means that the configured mapping and evidence gates passed; it does not mean that the mapped technique was observed in a real attack or that exploitation was confirmed.

## 6. Report Classifications and Risk Fields

The report builder uses these classifications:

- `POTENTIAL_ARCHITECTURAL_CONDITION`: the Finding has a risk assessment not marked `INSUFFICIENT_DATA` and at least one mapped graph-evidence record.
- `INSUFFICIENT_EVIDENCE`: the risk assessment is insufficient/not available, or no graph evidence was mapped.

The classification is based on the Finding's risk-assessment status and graph evidence mapping. It is not upgraded by the presence of a runtime attestation, and it does not represent a confirmed exploit. The report builder deliberately does not emit `CONFIRMED_EXPLOITATION`.

When required risk factors are unavailable, `risk_score` and `severity` remain null and the risk status remains `INSUFFICIENT_DATA`. The report does not substitute static risk-profile defaults.

## 7. Detection Coverage and Interpretation of Counts

`coverage_status` is carried through from the analysis engine. Report generation does not infer detection coverage from analysis completion, the number of Findings, or the number of paths. Coverage remains `NOT_MEASURED` unless evaluated against a benchmark corpus with documented expected positive and negative cases and measured true-positive, false-positive, and false-negative outcomes.

A Finding represents a detected graph path or architectural condition, not necessarily a unique vulnerability. The report builder does not perform root-cause deduplication; multiple paths may share an underlying cause. Accordingly, `findings_count` and path counts must not be interpreted as counts of independent security defects.

A zero-Finding result for a rule means that no path matching that rule's implemented conditions was found in the analyzed graph. It does not prove that the application is free of the corresponding weakness. A rule marked `NOT_SUPPORTED` and `NOT_RUN` is outside the available input representation and is not a completed negative detection result.

## 8. Limitations and Deployment Responsibilities

- Graph evidence mapping provides traceability, not proof of evidence truth or exploitation.
- SHA-256 payload binding detects a mismatch against the checked payload; it does not authenticate provenance or source identity.
- Only `RUNTIME_TEST` evidence cited by a Finding-level MITRE mapping decision is subject to the report builder's Ed25519, trusted-key, trusted-test, freshness, and replay gates.
- Runtime attestation authenticates a trusted runner assertion under the configured trust model; it does not establish test quality, attack realism, or isolation.
- The trusted key registry, trusted test registry, signing service, and durable replay storage must be provisioned and protected outside untrusted report input.
- The current Trusted Test Runner is not itself a hardened sandbox. Isolation must be supplied by the deployment environment.
- The end-to-end controlled test demonstrates integration behavior, not real-world attack reproduction.
- The report does not claim confirmed exploitation or measured detection coverage from the presence of mapped evidence, signed attestations, or completed analysis alone.

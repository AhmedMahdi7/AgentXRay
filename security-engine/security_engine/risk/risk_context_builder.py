from security_engine.models.models import (
    AssessmentContextValue,
    ImpactContext,
    ExploitabilityContext,
    ExposureContext,
    RiskAssessmentInput,
)


CONTEXT_FIELDS = {
    "impact": [
        "data_classification",
        "confidentiality_impact",
        "integrity_impact",
        "availability_impact",
        "business_criticality",
    ],
    "exploitability": [
        "preconditions",
        "authentication_required",
        "authorization_required",
        "validation_evidence",
        "runtime_test_result",
    ],
    "exposure": [
        "public_accessibility",
        "entry_point_type",
        "network_restrictions",
        "trust_boundaries",
        "access_controls",
    ],
}


def _get_evidence_list(evidence):
    if isinstance(evidence, dict):
        return [evidence] if evidence else []

    if isinstance(evidence, list):
        return [
            item
            for item in evidence
            if isinstance(item, dict) and item
        ]

    return []


def _collect_field_records(graph, path, field_name):
    records = []

    for node_id in path:
        if node_id not in graph:
            continue

        attributes = graph.nodes[node_id].get("attributes", {})

        if not isinstance(attributes, dict):
            continue

        risk_data = attributes.get("risk_assessment", {})

        if not isinstance(risk_data, dict):
            continue

        if field_name in risk_data:
            records.append({
                "location": f"node:{node_id}",
                "data": risk_data[field_name],
            })

    for source, target in zip(path, path[1:]):
        edge_data = graph.get_edge_data(source, target, default={})

        if not isinstance(edge_data, dict):
            continue

        attributes = edge_data.get("attributes", {})

        if not isinstance(attributes, dict):
            continue

        risk_data = attributes.get("risk_assessment", {})

        if not isinstance(risk_data, dict):
            continue

        if field_name in risk_data:
            records.append({
                "location": f"relationship:{source}->{target}",
                "data": risk_data[field_name],
            })

    return records


def _build_context_value(graph, path, field_name):
    records = _collect_field_records(graph, path, field_name)

    confirmed_values = []
    collected_evidence = []
    confirmed_provenances = []

    for record in records:
        data = record["data"]

        if not isinstance(data, dict):
            continue

        status = str(data.get("status", "UNKNOWN")).strip().upper()
        value = data.get("value")

        evidence = _get_evidence_list(data.get("evidence", []))

        if status == "CONFIRMED" and value is not None and evidence:
            confirmed_values.append(value)
            provenance = data.get("provenance")
            if provenance is not None:
                confirmed_provenances.append(str(provenance).strip().upper())

            for item in evidence:
                enriched = dict(item)
                enriched["location"] = record["location"]
                collected_evidence.append(enriched)

    unique_values = {
        str(value).strip().upper()
        for value in confirmed_values
    }

    if not unique_values:
        return AssessmentContextValue(
            value=None,
            status="UNKNOWN",
            evidence=collected_evidence,
        )

    if len(unique_values) > 1:
        return AssessmentContextValue(
            value=None,
            status="UNKNOWN",
            evidence=collected_evidence,
        )

    # Do not infer provenance. Preserve it only when all confirmed records
    # explicitly agree on one recognized source.
    allowed_provenances = {
        "GRAPH_EVIDENCE",
        "CONFIG_FILE",
        "USER_ASSERTION",
        "RUNTIME_TEST",
        "STATIC_ANALYSIS",
    }
    provenance = None
    if (
        len(confirmed_provenances) == len(confirmed_values)
        and len(set(confirmed_provenances)) == 1
        and confirmed_provenances[0] in allowed_provenances
    ):
        provenance = confirmed_provenances[0]

    return AssessmentContextValue(
        value=confirmed_values[0],
        status="CONFIRMED",
        provenance=provenance,
        evidence=collected_evidence,
    )


def build_risk_context(graph, path) -> RiskAssessmentInput:
    """
    Build risk assessment context from graph nodes and relationships.

    Only consistent values supported by non-empty CONFIRMED evidence
    are accepted. Missing, inferred, or conflicting values remain UNKNOWN.
    """

    context_values = {}

    for factor_group, field_names in CONTEXT_FIELDS.items():
        for field_name in field_names:
            context_values[field_name] = _build_context_value(
                graph,
                path,
                field_name,
            )

    return RiskAssessmentInput(
        impact=ImpactContext(
            **{
                field: context_values[field]
                for field in CONTEXT_FIELDS["impact"]
            }
        ),
        exploitability=ExploitabilityContext(
            **{
                field: context_values[field]
                for field in CONTEXT_FIELDS["exploitability"]
            }
        ),
        exposure=ExposureContext(
            **{
                field: context_values[field]
                for field in CONTEXT_FIELDS["exposure"]
            }
        ),
    )

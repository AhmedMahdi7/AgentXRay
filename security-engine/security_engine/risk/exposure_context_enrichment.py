from __future__ import annotations

from typing import Any

import networkx as nx


PATH_RELATIONSHIP_TYPES = {
    "DATA_FLOW",
    "TOOL_INVOCATION",
    "RESOURCE_ACCESS",
    "CONTROL_FLOW",
}

UNKNOWN_RELATIONSHIP_TYPE = "UNKNOWN"


def _normalize_type(value: Any) -> str | None:
    """Normalize enum or string values."""

    if value is None:
        return None

    value = getattr(value, "value", value)

    if not isinstance(value, str):
        return None

    normalized = value.strip().upper()
    return normalized or None


def _get_evidence(evidence: Any) -> list[dict]:
    """Accept only non-empty evidence dictionaries."""

    if isinstance(evidence, dict):
        return [evidence] if evidence else []

    if isinstance(evidence, list):
        return [
            item
            for item in evidence
            if isinstance(item, dict) and item
        ]

    return []


def _add_indicator(
    indicators: list[dict],
    *,
    category: str,
    indicator_type: str,
    value: Any,
    location: str,
    evidence: Any,
    certainty: str = "OBSERVED",
) -> None:
    """Add an evidence-backed raw indicator."""

    valid_evidence = _get_evidence(evidence)

    if not valid_evidence:
        return

    indicators.append(
        {
            "category": category,
            "indicator_type": indicator_type,
            "value": value,
            "location": location,
            "certainty": certainty,
            "provenance": "STATIC_ANALYSIS",
            "evidence": valid_evidence,
        }
    )


def _get_node_attributes(node_data: dict) -> dict:
    attributes = node_data.get("attributes", {})
    return attributes if isinstance(attributes, dict) else {}


def _get_edge_attributes(edge_data: dict) -> dict:
    attributes = edge_data.get("attributes", {})
    return attributes if isinstance(attributes, dict) else {}


def extract_exposure_indicators(
    graph: nx.DiGraph,
    attack_path: list[str],
) -> dict:
    """
    Extract raw exposure indicators from a specific attack path.

    This function does NOT:
    - Determine public accessibility.
    - Determine network restrictions.
    - Confirm authentication or authorization effectiveness.
    - Calculate exposure scores.
    - Calculate risk scores.
    - Treat graph relationships as proof of exploitation.
    """

    if not isinstance(graph, nx.DiGraph):
        raise TypeError("graph must be a NetworkX DiGraph.")

    if not isinstance(attack_path, list):
        raise TypeError("attack_path must be a list.")

    if not attack_path:
        raise ValueError("attack_path cannot be empty.")

    for node_id in attack_path:
        if node_id not in graph:
            raise ValueError(
                f"Attack path references unknown node: {node_id!r}"
            )

    for source, target in zip(attack_path, attack_path[1:]):
        if not graph.has_edge(source, target):
            raise ValueError(
                f"Attack path contains a missing relationship: "
                f"{source!r}->{target!r}"
            )

    indicators: list[dict] = []

    # ---------------------------------------------------------
    # 1. Entry point indicators
    # ---------------------------------------------------------

    for node_id in attack_path:
        node_data = graph.nodes[node_id]

        node_type = _normalize_type(
            node_data.get("type")
        )

        if node_type != "UNTRUSTED_SOURCE":
            continue

        attributes = _get_node_attributes(node_data)

        for field in ("kind", "name"):
            value = attributes.get(field)

            if value is None and field == "name":
                value = node_data.get("name")

            if value is None:
                continue

            _add_indicator(
                indicators,
                category="ENTRY_POINT",
                indicator_type=field,
                value=value,
                location=node_id,
                evidence=node_data.get("evidence"),
            )

    # ---------------------------------------------------------
    # 2. Trust boundary indicators
    # ---------------------------------------------------------

    for source, target in zip(attack_path, attack_path[1:]):
        source_type = _normalize_type(
            graph.nodes[source].get("type")
        )

        target_type = _normalize_type(
            graph.nodes[target].get("type")
        )

        edge_data = graph.edges[source, target]

        relationship_type = _normalize_type(
            edge_data.get("type")
        )

        if relationship_type not in PATH_RELATIONSHIP_TYPES:
            continue

        if not source_type or not target_type:
            continue

        if source_type == target_type:
            continue

        _add_indicator(
            indicators,
            category="TRUST_BOUNDARY",
            indicator_type="node_type_transition",
            value={
                "source_type": source_type,
                "target_type": target_type,
                "relationship_type": relationship_type,
            },
            location=f"{source}->{target}",
            evidence=edge_data.get("evidence"),
        )

    # ---------------------------------------------------------
    # 3. Unknown relationship indicators
    # ---------------------------------------------------------

    for source, target in zip(attack_path, attack_path[1:]):
        edge_data = graph.edges[source, target]

        relationship_type = _normalize_type(
            edge_data.get("type")
        )

        if relationship_type != UNKNOWN_RELATIONSHIP_TYPE:
            continue

        _add_indicator(
            indicators,
            category="UNKNOWN_RELATIONSHIP",
            indicator_type="unclassified_relationship",
            value=relationship_type,
            location=f"{source}->{target}",
            evidence=edge_data.get("evidence"),
            certainty="UNKNOWN",
        )

    # ---------------------------------------------------------
    # 4. Approval control evidence
    # ---------------------------------------------------------

    privileged_tools = [
        node_id
        for node_id in attack_path
        if _normalize_type(
            graph.nodes[node_id].get("type")
        ) == "PRIVILEGED_TOOL"
    ]

    for tool_id in privileged_tools:
        for source, target, edge_data in graph.in_edges(
            tool_id,
            data=True,
        ):
            source_type = _normalize_type(
                graph.nodes[source].get("type")
            )

            relationship_type = _normalize_type(
                edge_data.get("type")
            )

            if source_type != "HUMAN_APPROVAL":
                continue

            if relationship_type != "APPROVAL_GATE":
                continue

            approval_node = graph.nodes[source]

            _add_indicator(
                indicators,
                category="ACCESS_CONTROL_EVIDENCE",
                indicator_type="human_approval_node",
                value={
                    "node_id": source,
                    "node_type": source_type,
                },
                location=source,
                evidence=approval_node.get("evidence"),
            )

            _add_indicator(
                indicators,
                category="ACCESS_CONTROL_EVIDENCE",
                indicator_type="approval_gate_relationship",
                value={
                    "source": source,
                    "target": target,
                    "relationship_type": relationship_type,
                },
                location=f"{source}->{target}",
                evidence=edge_data.get("evidence"),
            )

    # ---------------------------------------------------------
    # 5. External context requirements
    # ---------------------------------------------------------

    return {
        "schema_version": graph.graph.get("schema_version"),
        "attack_path": list(attack_path),
        "indicators": indicators,
        "external_context_required": [
            "public_accessibility",
            "network_restrictions",
            "authentication_effectiveness",
            "authorization_effectiveness",
        ],
        "assessment_status": "INDICATORS_ONLY",
        "risk_values_assigned": False,
    }
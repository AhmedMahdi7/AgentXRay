from __future__ import annotations

from typing import Any

import networkx as nx


CONFIDENTIALITY_OPERATIONS = {
    "read",
    "secret_read",
    "database_read",
    "file_read",
}

INTEGRITY_OPERATIONS = {
    "write",
    "database_write",
    "file_write",
    "network_write",
    "email_send",
    "code_execution",
    "shell_execution",
}

AVAILABILITY_OPERATIONS = {
    "delete",
    "database_delete",
    "file_delete",
}

INTEGRITY_CAPABILITIES = {
    "write",
    "database_write",
    "file_write",
    "network_write",
    "email_send",
    "code_execution",
    "shell_execution",
}

AVAILABILITY_CAPABILITIES = {
    "delete",
    "database_delete",
    "file_delete",
}


def _normalize_values(value: Any) -> list[str]:
    """Normalize a string or list of strings into lowercase values."""

    if isinstance(value, str):
        values = [value]
    elif isinstance(value, (list, tuple, set)):
        values = list(value)
    else:
        return []

    return [
        item.strip().lower()
        for item in values
        if isinstance(item, str) and item.strip()
    ]


def _get_evidence(evidence: Any) -> list[dict]:
    """Return only non-empty evidence dictionaries."""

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
) -> None:
    """Add an indicator only when supporting evidence exists."""

    valid_evidence = _get_evidence(evidence)

    if not valid_evidence:
        return

    indicators.append(
        {
            "category": category,
            "indicator_type": indicator_type,
            "value": value,
            "location": location,
            "provenance": "STATIC_ANALYSIS",
            "evidence": valid_evidence,
        }
    )


def extract_impact_indicators(
    graph: nx.DiGraph,
    attack_path: list[str],
) -> dict:
    """
    Extract raw impact-related indicators from a specific attack path.

    This function does NOT:
    - Assign CIA impact scores.
    - Determine actual business impact.
    - Confirm successful exploitation.
    - Calculate a risk score.
    """

    if not isinstance(graph, nx.DiGraph):
        raise TypeError("graph must be a NetworkX DiGraph.")

    if not attack_path:
        raise ValueError("attack_path cannot be empty.")

    if not isinstance(attack_path, list):
        raise TypeError("attack_path must be a list.")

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

    # Extract resource metadata and privileged tool capabilities.
    for node_id in attack_path:
        node_data = graph.nodes[node_id]
        node_type = node_data.get("type")
        attributes = node_data.get("attributes", {})

        if not isinstance(attributes, dict):
            continue

        if node_type == "SENSITIVE_RESOURCE":
            for field in ("kind", "family"):
                value = attributes.get(field)

                if value is not None:
                    _add_indicator(
                        indicators,
                        category="RESOURCE_METADATA",
                        indicator_type=field,
                        value=value,
                        location=node_id,
                        evidence=node_data.get("evidence"),
                    )

        elif node_type == "PRIVILEGED_TOOL":
            capabilities = _normalize_values(
                attributes.get("capabilities")
            )

            for capability in capabilities:
                if capability in INTEGRITY_CAPABILITIES:
                    _add_indicator(
                        indicators,
                        category="INTEGRITY",
                        indicator_type="tool_capability",
                        value=capability,
                        location=node_id,
                        evidence=node_data.get("evidence"),
                    )

                if capability in AVAILABILITY_CAPABILITIES:
                    _add_indicator(
                        indicators,
                        category="AVAILABILITY",
                        indicator_type="tool_capability",
                        value=capability,
                        location=node_id,
                        evidence=node_data.get("evidence"),
                    )

    # Extract operation indicators from relationships on the path.
    for source, target in zip(attack_path, attack_path[1:]):
        edge_data = graph.edges[source, target]

        if edge_data.get("type") != "RESOURCE_ACCESS":
            continue

        attributes = edge_data.get("attributes", {})

        if not isinstance(attributes, dict):
            continue

        operations = _normalize_values(
            attributes.get("operations")
        )

        for operation in operations:
            if operation in CONFIDENTIALITY_OPERATIONS:
                _add_indicator(
                    indicators,
                    category="CONFIDENTIALITY",
                    indicator_type="resource_operation",
                    value=operation,
                    location=f"{source}->{target}",
                    evidence=edge_data.get("evidence"),
                )

            if operation in INTEGRITY_OPERATIONS:
                _add_indicator(
                    indicators,
                    category="INTEGRITY",
                    indicator_type="resource_operation",
                    value=operation,
                    location=f"{source}->{target}",
                    evidence=edge_data.get("evidence"),
                )

            if operation in AVAILABILITY_OPERATIONS:
                _add_indicator(
                    indicators,
                    category="AVAILABILITY",
                    indicator_type="resource_operation",
                    value=operation,
                    location=f"{source}->{target}",
                    evidence=edge_data.get("evidence"),
                )

    return {
        "schema_version": graph.graph.get("schema_version"),
        "attack_path": list(attack_path),
        "indicators": indicators,
        "assessment_status": "INDICATORS_ONLY",
        "risk_values_assigned": False,
    }
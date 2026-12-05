"""Extract path-scoped raw facts for risk-context enrichment."""

from copy import deepcopy
from typing import Any


_CONFIRMED_RELATIONSHIP_TYPES = {
    "DATA_FLOW",
    "TOOL_INVOCATION",
    "RESOURCE_ACCESS",
}

_POTENTIAL_RELATIONSHIP_TYPES = {"CONTROL_FLOW"}
_CONTROL_RELATIONSHIP_TYPES = {"APPROVAL_GATE"}


def _copy_mapping(value: Any, *, field_name: str, location: str) -> dict:
    if value is None:
        return {}

    if not isinstance(value, dict):
        raise ValueError(
            f"Malformed {field_name} at {location}: expected a dictionary."
        )

    return deepcopy(value)


def _relationship_certainty(relationship_type: Any) -> str:
    normalized = str(relationship_type or "UNKNOWN").strip().upper()

    if normalized in _CONFIRMED_RELATIONSHIP_TYPES:
        return "CONFIRMED"

    if normalized in _POTENTIAL_RELATIONSHIP_TYPES:
        return "POTENTIAL"

    if normalized in _CONTROL_RELATIONSHIP_TYPES:
        return "CONTROL_EVIDENCE"

    return "UNKNOWN"


def extract_graph_facts(graph, attack_path: list[str]) -> dict:
    """Extract raw facts from nodes and relationships in an attack path."""

    if not isinstance(attack_path, (list, tuple)):
        raise TypeError(
            "attack_path must be a list or tuple of node IDs."
        )

    if not attack_path:
        raise ValueError(
            "attack_path must contain at least one node ID."
        )

    missing_nodes = [
        node_id for node_id in attack_path
        if node_id not in graph
    ]

    if missing_nodes:
        raise ValueError(
            "Attack path references node IDs not present "
            "in the security graph: "
            + ", ".join(str(node_id) for node_id in missing_nodes)
        )

    nodes = []

    for node_id in attack_path:
        node_data = graph.nodes[node_id]

        attributes = _copy_mapping(
            node_data.get("attributes", {}),
            field_name="node attributes",
            location=f"node:{node_id}",
        )

        nodes.append({
            "node_id": node_id,
            "name": node_data.get("name"),
            "node_type": node_data.get("type", "UNKNOWN"),
            "attributes": attributes,
            "evidence": deepcopy(
                node_data.get("evidence", {})
            ),
        })

    relationships = []

    for source, target in zip(
        attack_path,
        attack_path[1:],
    ):
        if not graph.has_edge(source, target):
            raise ValueError(
                "Attack path does not contain the directed "
                f"relationship {source!r}->{target!r} "
                "in the security graph."
            )

        edge_data = graph.get_edge_data(source, target)

        attributes = _copy_mapping(
            edge_data.get("attributes", {}),
            field_name="relationship attributes",
            location=f"relationship:{source}->{target}",
        )

        relationship_type = edge_data.get("type") or "UNKNOWN"

        relationship = {
            "source": source,
            "target": target,
            "relationship_type": relationship_type,
            "certainty": _relationship_certainty(
                relationship_type
            ),
            "attributes": attributes,
            "evidence": deepcopy(
                edge_data.get("evidence", {})
            ),
        }

        relationship_id = edge_data.get(
            "relationship_id",
            edge_data.get("id"),
        )

        if relationship_id is not None:
            relationship["relationship_id"] = relationship_id

        relationships.append(relationship)

    return {
        "schema_version": graph.graph.get("schema_version"),
        "nodes": nodes,
        "relationships": relationships,
    }
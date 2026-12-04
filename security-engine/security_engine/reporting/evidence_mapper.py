"""Map findings to evidence already present on their graph paths.

This module does not infer evidence, validate runtime authenticity, or claim
that a mapped artifact proves exploitation. It only preserves traceability to
node/edge evidence supplied in the analyzed graph.
"""

from copy import deepcopy
from typing import Any


def _normalize_evidence(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return deepcopy(value)
    if isinstance(value, dict):
        return [deepcopy(value)] if value else []
    # Preserve unexpected evidence values for visibility rather than silently
    # dropping them. Their validity remains a separate validation concern.
    return [deepcopy(value)]


def map_finding_evidence(graph, finding) -> dict:
    """Return source-linked node and relationship evidence for one finding."""
    path = list(finding.attack_path)
    mapped_nodes = []
    mapped_relationships = []
    missing_path_nodes = []

    for node_id in path:
        if node_id not in graph:
            missing_path_nodes.append(node_id)
            continue
        data = graph.nodes[node_id]
        evidence = _normalize_evidence(data.get("evidence"))
        if evidence:
            mapped_nodes.append({
                "source_type": "GRAPH_NODE",
                "source_id": node_id,
                "evidence": evidence,
            })

    for source, target in zip(path, path[1:]):
        if not graph.has_edge(source, target):
            continue
        data = graph.edges[source, target]
        evidence = _normalize_evidence(data.get("evidence"))
        if evidence:
            mapped_relationships.append({
                "source_type": "GRAPH_RELATIONSHIP",
                "source_id": f"{source}->{target}",
                "source_node": source,
                "target_node": target,
                "relationship_type": data.get("type"),
                "evidence": evidence,
            })

    # Schema 1.2.0 represents an approval gate as a separate incoming
    # control edge (HUMAN_APPROVAL -> PRIVILEGED_TOOL), not as part of the
    # LLM -> tool attack path. Preserve that control evidence in the report
    # without changing the finding's attack_path.
    finding_type = getattr(finding.type, "value", finding.type)
    schema_version = str(graph.graph.get("schema_version", ""))
    if finding_type == "EXCESSIVE_AGENCY" and schema_version == "1.2.0" and path:
        target_tool = path[-1]
        if target_tool in graph:
            for source, target, data in graph.in_edges(target_tool, data=True):
                source_type = getattr(graph.nodes[source].get("type"), "value", graph.nodes[source].get("type"))
                relationship_type = getattr(data.get("type"), "value", data.get("type"))
                if str(source_type).strip().upper() != "HUMAN_APPROVAL":
                    continue
                if str(relationship_type).strip().upper() != "APPROVAL_GATE":
                    continue

                approval_evidence = _normalize_evidence(graph.nodes[source].get("evidence"))
                if approval_evidence and not any(item["source_id"] == source for item in mapped_nodes):
                    mapped_nodes.append({
                        "source_type": "GRAPH_NODE",
                        "source_id": source,
                        "evidence": approval_evidence,
                    })

                relationship_id = f"{source}->{target}"
                if not any(item["source_id"] == relationship_id for item in mapped_relationships):
                    mapped_relationships.append({
                        "source_type": "GRAPH_RELATIONSHIP",
                        "source_id": relationship_id,
                        "source_node": source,
                        "target_node": target,
                        "relationship_type": data.get("type"),
                        "evidence": _normalize_evidence(data.get("evidence")),
                    })

    total_records = sum(
        len(item["evidence"])
        for item in mapped_nodes + mapped_relationships
    )
    return {
        "finding_id": finding.finding_id,
        "attack_path": path,
        "mapping_status": "MAPPED" if total_records else "NO_EVIDENCE_AVAILABLE",
        "mapped_evidence_count": total_records,
        "nodes": mapped_nodes,
        "relationships": mapped_relationships,
        "unresolved_path_nodes": missing_path_nodes,
    }

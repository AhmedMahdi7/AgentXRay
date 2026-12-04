"""Helpers for validating typed relationship semantics on graph paths."""

from __future__ import annotations


def normalized_relationship_type(value) -> str | None:
    if value is None:
        return None
    return value.value if hasattr(value, "value") else str(value).strip().upper()


def edge_has_type(graph, source, target, allowed_types: set[str]) -> bool:
    edge = graph.get_edge_data(source, target)
    if not edge:
        return False
    return normalized_relationship_type(edge.get("type")) in allowed_types


def path_segment_has_types(
    graph,
    path: list[str],
    start_index: int,
    end_index: int,
    allowed_types: set[str],
) -> bool:
    """Require every directed edge in path[start_index:end_index] to be typed."""
    if start_index < 0 or end_index >= len(path) or start_index >= end_index:
        return False
    return all(
        edge_has_type(graph, path[index], path[index + 1], allowed_types)
        for index in range(start_index, end_index)
    )


def find_ordered_node_index(graph, path: list[str], node_type: str, start: int = 0):
    for index in range(start, len(path)):
        if str(graph.nodes[path[index]].get("type", "")).upper() == node_type:
            return index
    return None

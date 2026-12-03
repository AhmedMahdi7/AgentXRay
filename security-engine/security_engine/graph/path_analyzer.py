import networkx as nx
from dataclasses import dataclass
from time import monotonic


def _normalized_type(value) -> str | None:
    """Normalize string/Enum node types to a comparable string."""
    if value is None:
        return None
    return value.value if hasattr(value, "value") else str(value)


def contains_ordered_node_types(
    graph: nx.DiGraph,
    path: list[str],
    required_types: list[str],
) -> bool:
    """Return whether required node types occur in order along a path.

    The required types need not be adjacent; intermediate nodes are allowed.
    Every required type must occur after the previous one. This validates the
    order of a candidate path without assuming that the graph contains only
    the security-relevant node types.
    """
    if not path or not required_types:
        return False

    observed_types = [
        _normalized_type(graph.nodes[node].get("type"))
        for node in path
        if node in graph
    ]

    required_index = 0
    for node_type in observed_types:
        if node_type == required_types[required_index]:
            required_index += 1
            if required_index == len(required_types):
                return True

    return False


def find_paths(
    graph: nx.DiGraph,
    source_type: str,
    target_type: str,
) -> list[list[str]]:
    """Find all simple paths between nodes matching source and target types."""
    source_nodes = [
        node
        for node, data in graph.nodes(data=True)
        if _normalized_type(data.get("type")) == source_type
    ]

    target_nodes = [
        node
        for node, data in graph.nodes(data=True)
        if _normalized_type(data.get("type")) == target_type
    ]

    paths = []

    for source in source_nodes:
        for target in target_nodes:
            if source == target:
                continue
            paths.extend(
                list(nx.all_simple_paths(graph, source=source, target=target))
            )

    return [list(path) for path in paths]



@dataclass
class PathSearchResult:
    paths: list[list[str]]
    complete: bool
    reason: str | None = None


def find_paths_with_status(
    graph: nx.DiGraph,
    source_type: str,
    target_type: str,
    max_paths: int = 1000,
    timeout_seconds: float | None = None,
) -> PathSearchResult:
    """Find simple paths with configurable limits and completion status."""

    if max_paths < 1:
        raise ValueError("max_paths must be at least 1")

    if timeout_seconds is not None and timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")

    source_nodes = [
        node
        for node, data in graph.nodes(data=True)
        if _normalized_type(data.get("type")) == source_type
    ]

    target_nodes = [
        node
        for node, data in graph.nodes(data=True)
        if _normalized_type(data.get("type")) == target_type
    ]

    paths = []
    start_time = monotonic()

    for source in source_nodes:
        for target in target_nodes:
            if source == target:
                continue

            path_iterator = iter(
                nx.all_simple_paths(
                    graph,
                    source=source,
                    target=target,
                )
            )

            while True:
                if timeout_seconds is not None:
                    if monotonic() - start_time >= timeout_seconds:
                        return PathSearchResult(
                            paths=paths,
                            complete=False,
                            reason="TIME_LIMIT",
                        )

                try:
                    path = next(path_iterator)
                except StopIteration:
                    break

                if len(paths) >= max_paths:
                    return PathSearchResult(
                        paths=paths,
                        complete=False,
                        reason="PATH_LIMIT",
                    )

                paths.append(list(path))

    return PathSearchResult(
        paths=paths,
        complete=True,
    )

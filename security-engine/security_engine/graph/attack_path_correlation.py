from security_engine.graph.path_analyzer import contains_ordered_node_types
from security_engine.models.models import (
    CorrelatedAttackPath,
    Finding,
)


def _is_valid_graph_path(graph, path: list[str]) -> bool:
    """Return True if all nodes and consecutive edges exist in the graph."""

    if not path:
        return False

    # Attack paths are represented as simple directed paths throughout this
    # project (the path search uses NetworkX all_simple_paths). Reject repeated
    # node IDs so a cyclic walk cannot be reported as a distinct attack chain.
    if len(path) != len(set(path)):
        return False

    if not all(node in graph for node in path):
        return False

    return all(
        graph.has_edge(path[index], path[index + 1])
        for index in range(len(path) - 1)
    )


def correlate_findings(
    findings: list[Finding],
) -> list[CorrelatedAttackPath]:

    groups = {}

    for finding in findings:
        path_key = tuple(finding.attack_path)

        if path_key not in groups:
            groups[path_key] = []

        groups[path_key].append(finding)

    correlated_paths = []

    for index, (path, path_findings) in enumerate(
        groups.items(),
        start=1,
    ):
        correlated_paths.append(
            CorrelatedAttackPath(
                correlation_id=f"PATH-{index:03d}",
                attack_path=list(path),
                finding_ids=[
                    finding.finding_id
                    for finding in path_findings
                ],
                finding_types=[
                    finding.type
                    for finding in path_findings
                ],
            )
        )

    return correlated_paths


def _is_contiguous_subpath(candidate: list[str], path: list[str]) -> bool:
    """Return True when candidate is a contiguous segment of path."""
    if not candidate or len(candidate) > len(path):
        return False
    width = len(candidate)
    return any(
        path[start:start + width] == candidate
        for start in range(len(path) - width + 1)
    )


def correlate_attack_chains(
    graph,
    findings: list[Finding],
) -> list[CorrelatedAttackPath]:

    chains = []
    seen_paths = set()

    required_sequence = [
        "UNTRUSTED_SOURCE",
        "LLM",
        "PRIVILEGED_TOOL",
        "SENSITIVE_RESOURCE",
        "EXTERNAL_SINK",
    ]

    for finding in findings:
        path = finding.attack_path
        path_key = tuple(path)

        if path_key in seen_paths:
            continue

        # Validate the candidate path against the security graph.
        if not _is_valid_graph_path(graph, path):
            continue

        if not contains_ordered_node_types(
            graph,
            path,
            required_sequence,
        ):
            continue

        # Only correlate findings whose own paths are valid
        # graph paths and are contained within the candidate chain.
        matching_findings = [
            other
            for other in findings
            if _is_valid_graph_path(
                graph,
                other.attack_path,
            )
            and _is_contiguous_subpath(other.attack_path, path)
        ]

        if not matching_findings:
            continue

        seen_paths.add(path_key)

        chains.append(
            CorrelatedAttackPath(
                correlation_id=f"CHAIN-{len(chains) + 1:03d}",
                attack_path=list(path),
                finding_ids=[
                    other.finding_id
                    for other in matching_findings
                ],
                finding_types=[
                    other.type
                    for other in matching_findings
                ],
            )
        )

    return chains

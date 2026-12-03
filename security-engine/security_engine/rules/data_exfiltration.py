"""
Security Rule: Data Exfiltration

Detects potentially dangerous paths where untrusted input can
influence an LLM, reach a sensitive resource, and flow to an
external sink.

This rule identifies potential architectural exposure.
It does not prove actual data exfiltration or exploitation.
"""



from security_engine.graph.path_analyzer import (
    contains_ordered_node_types,
    find_paths_with_status,
)
from security_engine.models.models import (
    Finding,
    RuleAnalysisResult,
)


def _has_relationship_type(graph, source, target, allowed_types):
    """Check whether an edge has an explicitly allowed relationship type."""
    edge_data = graph.get_edge_data(source, target)

    if not edge_data:
        return False

    relationship_type = edge_data.get("type")

    if relationship_type is None:
        return False

    relationship_type = (
        relationship_type.value
        if hasattr(relationship_type, "value")
        else str(relationship_type)
    )

    return relationship_type in allowed_types


def _has_valid_exfiltration_relationships(graph, path):
    """
    Validate relationship semantics along the candidate path.

    Required:
        - DATA_FLOW from untrusted source to LLM.
        - RESOURCE_ACCESS or DATA_FLOW for access toward
          the sensitive resource.
        - DATA_FLOW from sensitive resource to external sink.

    TOOL_INVOCATION is permitted only as an intermediate
    relationship on the LLM-to-resource segment.

    CONTROL_FLOW, APPROVAL_GATE, UNKNOWN, and missing
    relationship types are not accepted as evidence.
    """

    node_types = [
        graph.nodes[node].get("type")
        for node in path
    ]

    source_index = next(
        (i for i, value in enumerate(node_types)
         if value == "UNTRUSTED_SOURCE"),
        None,
    )

    llm_index = next(
        (i for i, value in enumerate(node_types)
         if value == "LLM" and source_index is not None and i > source_index),
        None,
    )

    resource_index = next(
        (i for i, value in enumerate(node_types)
         if value == "SENSITIVE_RESOURCE" and llm_index is not None and i > llm_index),
        None,
    )

    sink_index = next(
        (i for i, value in enumerate(node_types)
         if value == "EXTERNAL_SINK" and resource_index is not None and i > resource_index),
        None,
    )

    if None in (source_index, llm_index, resource_index, sink_index):
        return False

    # Stage 1: Untrusted source -> LLM must show data flow.
    for i in range(source_index, llm_index):
        if not _has_relationship_type(
            graph, path[i], path[i + 1], {"DATA_FLOW"}
        ):
            return False

    # Stage 2: LLM -> sensitive resource.
    # Tool invocation may occur, but resource access or data flow
    # must provide evidence of reaching the sensitive resource.
    middle_types = {
        "DATA_FLOW",
        "TOOL_INVOCATION",
        "RESOURCE_ACCESS",
    }

    middle_edges = [
        graph.get_edge_data(path[i], path[i + 1], default={})
        for i in range(llm_index, resource_index)
    ]

    for edge in middle_edges:
        relationship_type = edge.get("type")

        if relationship_type is None:
            return False

        relationship_type = (
            relationship_type.value
            if hasattr(relationship_type, "value")
            else str(relationship_type)
        )

        if relationship_type not in middle_types:
            return False

    if not _has_relationship_type(
        graph,
        path[resource_index - 1],
        path[resource_index],
        {"RESOURCE_ACCESS"},
    ):
        return False

    # Stage 3: Sensitive resource -> external sink must show data flow.
    for i in range(resource_index, sink_index):
        if not _has_relationship_type(
            graph, path[i], path[i + 1], {"DATA_FLOW"}
        ):
            return False

    return True


def analyze_data_exfiltration(graph) -> RuleAnalysisResult:
    """Analyze potential data exfiltration paths."""

    search_result = find_paths_with_status(
        graph,
        source_type="UNTRUSTED_SOURCE",
        target_type="EXTERNAL_SINK",
        max_paths=1000,
        timeout_seconds=5.0,
    )

    findings = []
    finding_index = 0

    for path in search_result.paths:

        if not contains_ordered_node_types(
            graph,
            path,
            [
                "UNTRUSTED_SOURCE",
                "LLM",
                "SENSITIVE_RESOURCE",
                "EXTERNAL_SINK",
            ],
        ):
            continue

        if not _has_valid_exfiltration_relationships(graph, path):
            continue

        finding_index += 1

        findings.append(
            Finding(
                finding_id=f"EXFIL-{finding_index:03d}",
                type="DATA_EXFILTRATION",
                attack_path=path,
                reason=(
                    "Untrusted input can potentially reach a sensitive "
                    "resource and an external sink through an LLM, with "
                    "explicit relationship evidence supporting the path."
                ),
            )
        )

    return RuleAnalysisResult(
        rule_name="DATA_EXFILTRATION",
        findings=findings,
        complete=search_result.complete,
        execution_status=("COMPLETED" if search_result.complete else "INCOMPLETE"),
        reason=search_result.reason,

)

def detect_data_exfiltration(graph) -> list[Finding]:
    """
    Backward-compatible function returning findings only.
    """

    result = analyze_data_exfiltration(graph)

    return result.findings

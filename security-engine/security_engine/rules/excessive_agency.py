from security_engine.graph.path_analyzer import find_paths_with_status

from security_engine.models.models import (
    Finding,
    RuleAnalysisResult,
)
from security_engine.graph.relationship_validation import edge_has_type


def _has_approval_gate_for_tool(graph, path, schema_version):
    """Check the approval-control representation for the current path.

    Schema 1.2.0 models APPROVAL_GATE as an incoming relationship from a
    HUMAN_APPROVAL node to the target PRIVILEGED_TOOL. Legacy inputs retain
    the historical representation where the approval node appears on path.
    """
    if not path:
        return False

    tool_id = path[-1]

    if schema_version == "1.2.0":
        if tool_id not in graph:
            return False
        candidates = graph.in_edges(tool_id, data=True)
    else:
        candidates = []
        for source, target in zip(path, path[1:]):
            candidates.append((source, target, graph.get_edge_data(source, target, default={})))

    for source, _target, edge_data in candidates:
        source_type = graph.nodes[source].get("type")
        source_type = (
            source_type.value
            if hasattr(source_type, "value")
            else str(source_type)
        )

        relationship_type = edge_data.get("type")
        relationship_type = (
            relationship_type.value
            if hasattr(relationship_type, "value")
            else str(relationship_type)
        )

        if (
            source_type.strip().upper() == "HUMAN_APPROVAL"
            and relationship_type.strip().upper() == "APPROVAL_GATE"
        ):
            return True

    return False


def analyze_excessive_agency(graph) -> RuleAnalysisResult:
    """
    Detect potential excessive agency.

    Detection pattern:
        Schema 1.2.0: LLM -[TOOL_INVOCATION]-> PRIVILEGED_TOOL
        Legacy schemas: preserve the historical connectivity-based behavior.

    APPROVAL_GATE indicates a configured or positioned approval
    mechanism, not verified enforcement of human authorization.
    """

    search_result = find_paths_with_status(
        graph,
        source_type="LLM",
        target_type="PRIVILEGED_TOOL",
        max_paths=1000,
        timeout_seconds=5.0,
    )

    findings = []

    finding_index = 0
    schema_version = str(graph.graph.get("schema_version", ""))
    strict_relationship_semantics = schema_version == "1.2.0"

    for path in search_result.paths:
        # Schema 1.2.0 requires explicit evidence that the LLM can call
        # the privileged tool. Mere graph connectivity is insufficient.
        if strict_relationship_semantics:
            if len(path) < 2 or not edge_has_type(
                graph, path[0], path[1], {"TOOL_INVOCATION"}
            ) or graph.nodes[path[1]].get("type") != "PRIVILEGED_TOOL":
                continue

        # In Schema 1.2.0, APPROVAL_GATE is modeled as a separate incoming
        # control relationship to the tool, not necessarily as a node on the
        # LLM-to-tool invocation path.
        has_approval_gate = _has_approval_gate_for_tool(
            graph,
            path,
            schema_version,
        )

        finding_index += 1

        if has_approval_gate:
            reason = (
                "The LLM can potentially reach a privileged tool. "
                "An APPROVAL_GATE relationship from a HUMAN_APPROVAL "
                "node targets this tool, but enforcement and rejection "
                "behavior are not verified by the analyzer."
            )
        else:
            reason = (
                "The LLM can potentially reach a privileged tool "
                "without an analyzer-recognized APPROVAL_GATE "
                "relationship. This does not prove that no approval "
                "mechanism exists outside the analyzer's supported patterns."
            )

        findings.append(
            Finding(
                finding_id=f"AGENCY-{finding_index:03d}",
                type="EXCESSIVE_AGENCY",
                attack_path=path,
                reason=reason,
            )
        )

    return RuleAnalysisResult(
        rule_name="EXCESSIVE_AGENCY",
        findings=findings,
        complete=search_result.complete,
        execution_status=("COMPLETED" if search_result.complete else "INCOMPLETE"),
        reason=search_result.reason,
    )


def detect_excessive_agency(graph) -> list[Finding]:
    """Backward-compatible function returning findings only."""

    result = analyze_excessive_agency(graph)

    return result.findings

"""
Security Rule: Tool Misuse & Exploitation

Purpose:
    Detect potentially dangerous paths where untrusted input can
    influence an LLM that uses a privileged tool leading to an
    external effect.

Detection Pattern:
    UNTRUSTED_SOURCE -> LLM -> PRIVILEGED_TOOL -> EXTERNAL_SINK

Security Reference:
    OWASP Top 10 for Agentic Applications - ASI02:
    Tool Misuse & Exploitation

Documented Attack Case:
    AWS Security Bulletin AWS-2025-019 - Amazon Q Developer

References:
    OWASP:
    https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security/

    AWS:
    https://aws.amazon.com/security/security-bulletins/AWS-2025-019/

Project Interpretation:
    The project models the documented tool-misuse scenario as a
    graph path from an untrusted source, through an LLM, to a
    privileged tool and finally to an external sink.

Important:
    This rule identifies a potentially exploitable architectural
    condition. It does not prove successful exploitation in every
    implementation.
"""

from security_engine.graph.path_analyzer import (
    contains_ordered_node_types,
    find_paths_with_status,
)

from security_engine.graph.relationship_validation import (
    edge_has_type,
    path_segment_has_types,
    find_ordered_node_index,
)

from security_engine.models.models import (
    Finding,
    RuleAnalysisResult,
)


def analyze_tool_misuse(graph) -> RuleAnalysisResult:
    """
    Analyze potential Tool Misuse & Exploitation paths
    and preserve the actual path-search completion status.
    """

    search_result = find_paths_with_status(
        graph,
        source_type="UNTRUSTED_SOURCE",
        target_type="EXTERNAL_SINK",
        max_paths=1000,
        timeout_seconds=5.0,
    )

    findings = []

    for index, path in enumerate(search_result.paths, start=1):

        if not contains_ordered_node_types(
            graph,
            path,
            ["UNTRUSTED_SOURCE", "LLM", "PRIVILEGED_TOOL", "EXTERNAL_SINK"],
        ):
            continue

        source_index = find_ordered_node_index(graph, path, "UNTRUSTED_SOURCE")
        llm_index = find_ordered_node_index(graph, path, "LLM", source_index + 1)
        tool_index = find_ordered_node_index(graph, path, "PRIVILEGED_TOOL", llm_index + 1)
        sink_index = find_ordered_node_index(graph, path, "EXTERNAL_SINK", tool_index + 1)

        if None in (source_index, llm_index, tool_index, sink_index):
            continue
        if not path_segment_has_types(
            graph, path, source_index, llm_index, {"DATA_FLOW"}
        ):
            continue
        # The producer contract defines TOOL_INVOCATION specifically as
        # the LLM-to-tool callable relationship.
        if tool_index != llm_index + 1 or not edge_has_type(
            graph, path[llm_index], path[tool_index], {"TOOL_INVOCATION"}
        ):
            continue
        # An external effect must be represented by data leaving the tool.
        if not path_segment_has_types(
            graph, path, tool_index, sink_index, {"DATA_FLOW"}
        ):
            continue

        findings.append(
                Finding(
                    finding_id=f"TOOL-{index:03d}",
                    type="TOOL_MISUSE",
                    attack_path=path,
                    reason=(
                        "Untrusted input can potentially influence an LLM "
                        "that uses a privileged tool leading to an external effect."
                    ),
                )
            )

    return RuleAnalysisResult(
        rule_name="TOOL_MISUSE",
        findings=findings,
        complete=search_result.complete,
        execution_status=("COMPLETED" if search_result.complete else "INCOMPLETE"),
        reason=search_result.reason,
    )


def detect_tool_misuse(graph) -> list[Finding]:
    """
    Backward-compatible function returning findings only.
    """

    result = analyze_tool_misuse(graph)

    return result.findings

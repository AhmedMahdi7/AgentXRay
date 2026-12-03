"""
Security Rule: Prompt Injection / Agent Goal Hijack

Purpose:
    Detect potentially dangerous paths where untrusted input can
    influence an LLM that has access to a privileged tool.

Detection Pattern:
    UNTRUSTED_SOURCE -> LLM -> PRIVILEGED_TOOL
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


def analyze_prompt_injection(graph) -> RuleAnalysisResult:
    """
    Analyze potential prompt injection paths and preserve
    the actual path-search completion status.
    """

    search_result = find_paths_with_status(
        graph,
        source_type="UNTRUSTED_SOURCE",
        target_type="PRIVILEGED_TOOL",
        max_paths=1000,
        timeout_seconds=5.0,
    )

    findings = []

    for index, path in enumerate(search_result.paths, start=1):

        if not contains_ordered_node_types(
            graph,
            path,
            ["UNTRUSTED_SOURCE", "LLM", "PRIVILEGED_TOOL"],
        ):
            continue

        source_index = find_ordered_node_index(graph, path, "UNTRUSTED_SOURCE")
        llm_index = find_ordered_node_index(graph, path, "LLM", source_index + 1)
        tool_index = find_ordered_node_index(graph, path, "PRIVILEGED_TOOL", llm_index + 1)

        # Schema 1.2.0 semantics: untrusted content must flow to the LLM,
        # and the LLM must have an explicit TOOL_INVOCATION edge to the tool.
        if source_index is None or llm_index is None or tool_index is None:
            continue
        if not path_segment_has_types(
            graph, path, source_index, llm_index, {"DATA_FLOW"}
        ):
            continue
        if tool_index != llm_index + 1:
            continue
        if not edge_has_type(
            graph, path[llm_index], path[tool_index], {"TOOL_INVOCATION"}
        ):
            continue

        findings.append(
                Finding(
                    finding_id=f"PROMPT-{index:03d}",
                    type="PROMPT_INJECTION",
                    attack_path=path,
                    reason=(
                        "Untrusted input can potentially influence an LLM "
                        "that has access to a privileged tool."
                    ),
                )
            )

    return RuleAnalysisResult(
        rule_name="PROMPT_INJECTION",
        findings=findings,
        complete=search_result.complete,
        execution_status=("COMPLETED" if search_result.complete else "INCOMPLETE"),
        reason=search_result.reason,
    )


def detect_prompt_injection(graph) -> list[Finding]:
    """
    Backward-compatible function returning findings only.
    """

    result = analyze_prompt_injection(graph)

    return result.findings

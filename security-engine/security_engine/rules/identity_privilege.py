import networkx as nx

from security_engine.graph.path_analyzer import (
    contains_ordered_node_types,
    find_paths_with_status,
)

from security_engine.models.models import (
    Finding,
    RuleAnalysisResult,
)


def analyze_identity_privilege_abuse(
    graph: nx.DiGraph,
) -> RuleAnalysisResult:
    """
    Detect potential high-privilege identity exposure paths where the
    input contract provides identity nodes and meaningful relationships.

    Schema 1.2.0 currently defines six node types and six relationship
    types, but does not define IDENTITY nodes or a relationship semantic
    for an LLM/tool using an identity. Therefore this rule is explicitly
    NOT_SUPPORTED for Schema 1.2.0 rather than inferring identity use
    from graph connectivity.

    Legacy inputs retain the historical potential-indicator behavior;
    that behavior is not proof of unauthorized access or exploitation.
    """

    schema_version = str(graph.graph.get("schema_version", ""))
    if schema_version == "1.2.0":
        return RuleAnalysisResult(
            rule_name="IDENTITY_PRIVILEGE_ABUSE",
            findings=[],
            complete=False,
            applicability="NOT_SUPPORTED",
            execution_status="NOT_RUN",
            reason=(
                "Identity privilege analysis is not supported for Schema "
                "1.2.0: the input contract does not define IDENTITY nodes "
                "or relationship semantics that prove identity use. "
                "The rule will not infer identity access from connectivity."
            ),
        )

    has_identity_nodes = any(
        str(data.get("type", "")).upper() == "IDENTITY"
        for _, data in graph.nodes(data=True)
    )

    if not has_identity_nodes:
        return RuleAnalysisResult(
            rule_name="IDENTITY_PRIVILEGE_ABUSE",
            findings=[],
            complete=False,
            applicability="NOT_SUPPORTED",
            execution_status="NOT_RUN",
            reason=(
                "Identity privilege assessment could not be completed. "
                "Static Analyzer 1.2.0 does not emit IDENTITY nodes, "
                "so identity privilege relationships cannot be evaluated."
            ),
        )

    search_result = find_paths_with_status(
        graph,
        source_type="LLM",
        target_type="SENSITIVE_RESOURCE",
        max_paths=1000,
        timeout_seconds=5.0,
    )

    findings = []

    for index, path in enumerate(search_result.paths, start=1):

        if not contains_ordered_node_types(
            graph,
            path,
            ["LLM", "IDENTITY", "SENSITIVE_RESOURCE"],
        ):
            continue

        high_privilege_identities = [
            node
            for node in path
            if graph.nodes[node].get("type") == "IDENTITY"
            and str(graph.nodes[node].get("privilege_level", ""))
            .strip()
            .upper() == "HIGH"
        ]

        if not high_privilege_identities:
            continue

        findings.append(
            Finding(
                finding_id=f"IDENTITY-{index:03d}",
                type="IDENTITY_PRIVILEGE_ABUSE",
                attack_path=path,
                reason=(
                    "The security graph contains a path from an LLM "
                    "through a HIGH-privilege identity to a sensitive "
                    "resource. This indicates potential privileged "
                    "access exposure. The rule does not verify whether "
                    "the access is unauthorized or actually abused."
                ),
            )
        )

    return RuleAnalysisResult(
        rule_name="IDENTITY_PRIVILEGE_ABUSE",
        findings=findings,
        complete=search_result.complete,
        execution_status=("COMPLETED" if search_result.complete else "INCOMPLETE"),
        reason=search_result.reason,
    )


def detect_identity_privilege_abuse(
    graph: nx.DiGraph,
) -> list[Finding]:
    """
    Backward-compatible function returning findings only.
    """

    result = analyze_identity_privilege_abuse(graph)

    return result.findings

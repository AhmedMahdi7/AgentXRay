import networkx as nx

from security_engine.models.models import AgentAnalysis


def build_security_graph(analysis: AgentAnalysis) -> nx.DiGraph:
    """Build a directed security graph while preserving metadata."""

    graph = nx.DiGraph()
    graph.graph["schema_version"] = analysis.schema_version

    node_ids = [node.id for node in analysis.nodes]

    if len(node_ids) != len(set(node_ids)):
        raise ValueError("Agent analysis contains duplicate node IDs.")

    known_node_ids = set(node_ids)

    invalid_relationships = [
        (relationship.source, relationship.target)
        for relationship in analysis.relationships
        if relationship.source not in known_node_ids
        or relationship.target not in known_node_ids
    ]

    if invalid_relationships:
        formatted = ", ".join(
            f"{source!r}->{target!r}"
            for source, target in invalid_relationships
        )
        raise ValueError(
            "Relationships reference unknown node IDs: " + formatted
        )

    for node in analysis.nodes:
        graph.add_node(
            node.id,
            name=node.name,
            type=node.type.value,
            privilege_level=node.privilege_level,
            evidence=node.evidence,
            attributes=node.attributes,
        )

    for relationship in analysis.relationships:
        graph.add_edge(
            relationship.source,
            relationship.target,
            type=relationship.type,
            evidence=relationship.evidence,
            attributes=relationship.attributes,
        )

    return graph

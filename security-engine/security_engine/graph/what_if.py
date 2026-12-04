import copy
import networkx as nx

from security_engine.models.models import WhatIfChange


def apply_what_if_change(
    graph: nx.DiGraph,
    change: WhatIfChange,
) -> nx.DiGraph:
    """
    Apply a hypothetical architectural change to a copy
    of the security graph.

    The original graph is not modified.
    """

    modified_graph = copy.deepcopy(graph)

# Reject conflicting operations on the same node before applying changes.
    removed_node_ids = set(change.removed_nodes)
    updated_node_ids = {node.id for node in change.updated_nodes}
    conflicting_node_ids = removed_node_ids & updated_node_ids

    if conflicting_node_ids:
        conflicting_ids = ", ".join(
            repr(node_id)
                for node_id in sorted(conflicting_node_ids)
    )
        raise ValueError(
        f"Cannot both remove and update the same node(s): {conflicting_ids}."
    )

    # Reject ambiguous node additions before changing the working copy.
    added_node_ids = [node.id for node in change.added_nodes]
    seen_added_ids = set()
    for node_id in added_node_ids:
        if node_id in modified_graph:
            raise ValueError(
                f"Cannot add node {node_id!r}: this ID already exists in the graph."
            )
        if node_id in seen_added_ids:
            raise ValueError(
                f"Cannot add nodes: duplicate node ID {node_id!r} in the same change."
            )
        seen_added_ids.add(node_id)

    # Add nodes
    for node in change.added_nodes:
        modified_graph.add_node(
            node.id,
            name=node.name,
            type=node.type.value,
            privilege_level=node.privilege_level,
            evidence=node.evidence,
            attributes=node.attributes,
        )

    # Remove nodes; reject references to nonexistent nodes.
    for node_id in change.removed_nodes:
        if node_id not in modified_graph:
            raise ValueError(
                f"Cannot remove node {node_id!r}: removed node does not exist."
            )

        modified_graph.remove_node(node_id)

    # Update nodes; reject references to nonexistent nodes.
    for node in change.updated_nodes:
        if node.id not in modified_graph:
            raise ValueError(
                f"Cannot update node {node.id!r}: updated node does not exist."
            )

        modified_graph.nodes[node.id]["name"] = node.name
        modified_graph.nodes[node.id]["type"] = node.type.value
        modified_graph.nodes[node.id]["privilege_level"] = node.privilege_level
        modified_graph.nodes[node.id]["evidence"] = copy.deepcopy(node.evidence)
        modified_graph.nodes[node.id]["attributes"] = copy.deepcopy(node.attributes)

        # Add relationships only when both endpoints are explicitly present.
        # Validate before add_edge(), because NetworkX creates missing nodes automatically.
    for relationship in change.added_relationships:
        missing_endpoints = [
            endpoint
            for endpoint in (relationship.source, relationship.target)
            if endpoint not in modified_graph
        ]

        if missing_endpoints:
            missing = ", ".join(repr(endpoint) for endpoint in missing_endpoints)
            raise ValueError(
                f"Cannot add relationship: endpoint(s) {missing} do not exist "
                "in the modified graph. Add the node explicitly or correct the relationship."
            )

        modified_graph.add_edge(
            relationship.source,
            relationship.target,
            type=relationship.type,
            evidence=copy.deepcopy(relationship.evidence),
            attributes=copy.deepcopy(relationship.attributes),
        )

    # Remove relationships only when the requested edge exists. If a type is
    # supplied, require it to match so a stale/incorrect What-If request cannot
    # silently remove a different relationship between the same endpoints.
    for relationship in change.removed_relationships:
        if not modified_graph.has_edge(
            relationship.source,
            relationship.target,
        ):
            raise ValueError(
                "Cannot remove relationship "
                f"{relationship.source!r}->{relationship.target!r}: "
                "relationship does not exist."
            )

        existing_edge_type = modified_graph.edges[
            relationship.source, relationship.target
        ].get("type")
        if (
            relationship.type is not None
            and relationship.type != existing_edge_type
        ):
            raise ValueError(
                "Cannot remove relationship "
                f"{relationship.source!r}->{relationship.target!r}: "
                f"requested type {relationship.type!r} does not match "
                f"existing type {existing_edge_type!r}."
            )

        modified_graph.remove_edge(
            relationship.source,
            relationship.target,
        )

    return modified_graph

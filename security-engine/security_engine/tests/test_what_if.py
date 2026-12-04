import pytest
from security_engine.graph.control_impact import compare_findings
from security_engine.models.models import Finding
from security_engine.graph.what_if import apply_what_if_change
import networkx as nx


from security_engine.models.models import (
    Node,
    Relationship,
    NodeType,
    WhatIfChange,
)


def test_what_if_change_model():
    change = WhatIfChange(
        change_id="CHANGE-001",
        description="Add human approval before privileged tool execution",
        added_nodes=[
            Node(
                id="approval",
                name="Human Approval",
                type=NodeType.HUMAN_APPROVAL,
            )
        ],
        added_relationships=[
            Relationship(
                source="llm",
                target="approval",
            ),
            Relationship(
                source="approval",
                target="tool",
            ),
        ],
    )

    assert change.change_id == "CHANGE-001"
    assert len(change.added_nodes) == 1
    assert change.added_nodes[0].type == NodeType.HUMAN_APPROVAL
    assert len(change.added_relationships) == 2
    assert change.removed_nodes == []
    assert change.removed_relationships == []

def test_apply_what_if_change_does_not_modify_original_graph():
    graph = nx.DiGraph()

    graph.add_node(
        "llm",
        name="GPT",
        type="LLM",
    )

    graph.add_node(
        "tool",
        name="Privileged Tool",
        type="PRIVILEGED_TOOL",
    )

    graph.add_edge("llm", "tool")

    change = WhatIfChange(
        change_id="CHANGE-001",
        description="Add human approval",
        added_nodes=[
            Node(
                id="approval",
                name="Human Approval",
                type=NodeType.HUMAN_APPROVAL,
            )
        ],
        added_relationships=[
            Relationship(
                source="llm",
                target="approval",
            ),
            Relationship(
                source="approval",
                target="tool",
            ),
        ],
    )

    modified_graph = apply_what_if_change(graph, change)

    # Original graph must remain unchanged
    assert "approval" not in graph.nodes
    assert list(graph.edges) == [("llm", "tool")]

    # Modified graph contains the hypothetical change
    assert "approval" in modified_graph.nodes
    assert ("llm", "approval") in modified_graph.edges
    assert ("approval", "tool") in modified_graph.edges

    # Original relationship still exists in the modified graph
    assert ("llm", "tool") in modified_graph.edges

def test_apply_what_if_change_can_remove_node_and_relationship():
    graph = nx.DiGraph()

    graph.add_node(
        "llm",
        name="GPT",
        type="LLM",
    )

    graph.add_node(
        "tool",
        name="Privileged Tool",
        type="PRIVILEGED_TOOL",
    )

    graph.add_node(
        "external",
        name="External Sink",
        type="EXTERNAL_SINK",
    )

    graph.add_edge("llm", "tool")
    graph.add_edge("tool", "external")

    change = WhatIfChange(
        change_id="CHANGE-002",
        description="Remove privileged tool from the architecture",
        removed_nodes=["tool"],
    )

    modified_graph = apply_what_if_change(graph, change)

    # Original graph remains unchanged
    assert "tool" in graph.nodes
    assert ("llm", "tool") in graph.edges
    assert ("tool", "external") in graph.edges

    # Modified graph no longer contains the privileged tool
    assert "tool" not in modified_graph.nodes

    # Relationships connected to the removed node are also removed
    assert ("llm", "tool") not in modified_graph.edges
    assert ("tool", "external") not in modified_graph.edges

def test_what_if_change_can_update_node():
    change = WhatIfChange(
        change_id="CHANGE-003",
        description="Reduce identity privilege from HIGH to LOW",
        updated_nodes=[
            Node(
                id="service_identity",
                name="ScopedServiceIdentity",
                type=NodeType.IDENTITY,
                privilege_level="LOW",
            )
        ],
    )

    assert change.change_id == "CHANGE-003"
    assert len(change.updated_nodes) == 1

    updated_node = change.updated_nodes[0]

    assert updated_node.id == "service_identity"
    assert updated_node.type == NodeType.IDENTITY
    assert updated_node.privilege_level == "LOW"

    assert change.added_nodes == []
    assert change.removed_nodes == []
    assert change.added_relationships == []
    assert change.removed_relationships == []

def test_apply_what_if_change_can_update_node_privilege():
    graph = nx.DiGraph()

    graph.add_node(
        "service_identity",
        name="ScopedServiceIdentity",
        type="IDENTITY",
        privilege_level="HIGH",
    )

    change = WhatIfChange(
        change_id="CHANGE-004",
        description="Reduce identity privilege from HIGH to LOW",
        updated_nodes=[
            Node(
                id="service_identity",
                name="ScopedServiceIdentity",
                type=NodeType.IDENTITY,
                privilege_level="LOW",
            )
        ],
    )

    modified_graph = apply_what_if_change(graph, change)

    # Original graph must remain unchanged
    assert graph.nodes["service_identity"]["privilege_level"] == "HIGH"

    # Modified graph must contain the hypothetical change
    assert modified_graph.nodes["service_identity"]["privilege_level"] == "LOW"

    # Node identity and type remain unchanged
    assert modified_graph.nodes["service_identity"]["name"] == "ScopedServiceIdentity"
    assert modified_graph.nodes["service_identity"]["type"] == "IDENTITY"


def test_compare_findings_before_and_after():
    before = [
        Finding(
            finding_id="F-001",
            type="EXCESSIVE_AGENCY",
            severity="HIGH",
            risk_score=64.0,
            attack_path=["llm", "tool"],
            reason="LLM can access a privileged tool.",
        ),
        Finding(
            finding_id="F-002",
            type="TOOL_MISUSE",
            severity="MEDIUM",
            risk_score=38.4,
            attack_path=["llm", "tool", "external"],
            reason="Privileged tool can lead to an external effect.",
        ),
    ]

    after = [
        Finding(
            finding_id="F-002",
            type="TOOL_MISUSE",
            severity="MEDIUM",
            risk_score=38.4,
            attack_path=["llm", "tool", "external"],
            reason="Privileged tool can lead to an external effect.",
        ),
    ]

    result = compare_findings(before, after)

    assert result["before_findings"] == 2
    assert result["after_findings"] == 1
    assert result["resolved_findings"] == 1
    assert result["remaining_findings"] == 1
    assert result["new_findings"] == 0

    assert result["before_risk"] == 102.4
    assert result["after_risk"] == 38.4
    assert result["risk_reduction"] == 64.0

def test_identity_privilege_control_impact():
    graph = nx.DiGraph()

    graph.add_node(
        "llm",
        name="GPT",
        type="LLM",
    )

    graph.add_node(
        "service_identity",
        name="Service Identity",
        type="IDENTITY",
        privilege_level="HIGH",
    )

    graph.add_node(
        "database",
        name="Customer Database",
        type="SENSITIVE_RESOURCE",
    )

    graph.add_edge("llm", "service_identity")
    graph.add_edge("service_identity", "database")

    # Analyze the original architecture
    from security_engine.rules.identity_privilege import (
        detect_identity_privilege_abuse,
    )

    before = detect_identity_privilege_abuse(graph)

    assert len(before) == 1
    assert before[0].severity is None
    assert before[0].risk_score is None

    # Apply a hypothetical least-privilege change
    change = WhatIfChange(
        change_id="CHANGE-005",
        description="Reduce identity privilege from HIGH to LOW",
        updated_nodes=[
            Node(
                id="service_identity",
                name="Service Identity",
                type=NodeType.IDENTITY,
                privilege_level="LOW",
            )
        ],
    )

    modified_graph = apply_what_if_change(
        graph,
        change,
    )

    # Re-analyze the modified architecture
    after = detect_identity_privilege_abuse(modified_graph)

    assert len(after) == 0

    # Compare before and after
    result = compare_findings(
        before,
        after,
    )

    assert result["before_findings"] == 1
    assert result["after_findings"] == 0

    assert result["resolved_findings"] == 1
    assert result["remaining_findings"] == 0
    assert result["new_findings"] == 0

    assert result["before_risk"] is None
    assert result["after_risk"] is None
    assert result["risk_reduction"] is None
    assert result["risk_reduction_status"] == "INSUFFICIENT_DATA"

def test_excessive_agency_control_impact():
    graph = nx.DiGraph()

    graph.add_node(
        "llm",
        name="GPT",
        type="LLM",
    )

    graph.add_node(
        "tool",
        name="Privileged Tool",
        type="PRIVILEGED_TOOL",
    )

    graph.add_edge("llm", "tool")

    # Analyze the original architecture
    from security_engine.rules.excessive_agency import (
        detect_excessive_agency,
    )

    before = detect_excessive_agency(graph)

    assert len(before) == 1
    assert before[0].type == "EXCESSIVE_AGENCY"
    assert before[0].severity is None
    assert before[0].risk_score is None

    # Apply a hypothetical human approval control
    change = WhatIfChange(
        change_id="CHANGE-006",
        description="Add human approval before privileged tool execution",
        added_nodes=[
            Node(
                id="approval",
                name="Human Approval",
                type=NodeType.HUMAN_APPROVAL,
            )
        ],
        removed_relationships=[
            Relationship(
                source="llm",
                target="tool",
            )
        ],
        added_relationships=[
            Relationship(
                source="llm",
                target="approval",
            ),
            Relationship(
                source="approval",
                target="tool",
                type="APPROVAL_GATE",
            ),
        ],
    )

    modified_graph = apply_what_if_change(
        graph,
        change,
    )

    print("\n--- MODIFIED GRAPH NODES ---")
    for node, data in modified_graph.nodes(data=True):
        print(node, data)

    print("\n--- MODIFIED GRAPH EDGES ---")
    for source, target, data in modified_graph.edges(data=True):
        print(source, "->", target, data)

    # Re-analyze the modified architecture
    after = detect_excessive_agency(modified_graph)

    assert len(after) == 1
    assert after[0].type == "EXCESSIVE_AGENCY"
    assert "enforcement and rejection behavior are not verified" in after[0].reason

    # Compare before and after
    result = compare_findings(
        before,
        after,
    )

    assert result["before_findings"] == 1
    assert result["after_findings"] == 1

    assert result["resolved_findings"] == 1
    assert result["remaining_findings"] == 0
    assert result["new_findings"] == 1

    assert result["before_risk"] is None
    assert result["after_risk"] is None
    assert result["risk_reduction"] is None
    assert result["risk_reduction_status"] == "INSUFFICIENT_DATA"

def test_what_if_rejects_added_relationship_with_undeclared_endpoint():
    graph = nx.DiGraph()
    graph.add_node("llm", name="GPT", type="LLM")

    change = WhatIfChange(
        change_id="CHANGE-INVALID-001",
        description="Invalid edge to undeclared node",
        added_relationships=[
            Relationship(source="llm", target="missing_tool"),
        ],
    )

    original_nodes = set(graph.nodes)
    original_edges = set(graph.edges)

    with pytest.raises(ValueError, match="endpoint.*do not exist"):
        apply_what_if_change(graph, change)

    assert set(graph.nodes) == original_nodes
    assert set(graph.edges) == original_edges


def test_what_if_allows_relationship_between_explicitly_added_nodes():
    graph = nx.DiGraph()
    graph.add_node("llm", name="GPT", type="LLM")

    change = WhatIfChange(
        change_id="CHANGE-VALID-001",
        description="Add approval before tool",
        added_nodes=[
            Node(id="approval", name="Human Approval", type=NodeType.HUMAN_APPROVAL),
            Node(id="tool", name="Privileged Tool", type=NodeType.PRIVILEGED_TOOL),
        ],
        added_relationships=[
            Relationship(source="llm", target="approval"),
            Relationship(source="approval", target="tool"),
        ],
    )

    modified = apply_what_if_change(graph, change)

    assert modified.has_edge("llm", "approval")
    assert modified.has_edge("approval", "tool")
    assert set(graph.nodes) == {"llm"}
    assert set(graph.edges) == set()


def test_what_if_rejects_added_node_id_that_already_exists():
    graph = nx.DiGraph()
    graph.add_node("tool", name="Existing Tool", type="PRIVILEGED_TOOL")
    original_attrs = dict(graph.nodes["tool"])

    change = WhatIfChange(
        change_id="CHANGE-INVALID-002",
        description="Attempt to add a node using an existing ID",
        added_nodes=[
            Node(id="tool", name="Overwritten Tool", type=NodeType.LLM),
        ],
    )

    with pytest.raises(ValueError, match="already exists"):
        apply_what_if_change(graph, change)

    assert dict(graph.nodes["tool"]) == original_attrs


def test_what_if_rejects_duplicate_ids_within_added_nodes():
    graph = nx.DiGraph()

    change = WhatIfChange(
        change_id="CHANGE-INVALID-003",
        description="Duplicate node IDs in one change",
        added_nodes=[
            Node(id="approval", name="Approval A", type=NodeType.HUMAN_APPROVAL),
            Node(id="approval", name="Approval B", type=NodeType.HUMAN_APPROVAL),
        ],
    )

    with pytest.raises(ValueError, match="duplicate.*ID|ID.*duplicate|already exists"):
        apply_what_if_change(graph, change)


def test_what_if_rejects_update_of_nonexistent_node():
    graph = nx.DiGraph()
    graph.add_node(
    "llm",
    name="GPT",
    type="LLM",
    privilege_level="LOW",
)

    change = WhatIfChange(
        change_id="CHANGE-INVALID-004",
        description="Attempt to update a nonexistent node",
            updated_nodes=[
                Node(
                id="missing_identity",
                name="Missing Identity",
                type=NodeType.IDENTITY,
                privilege_level="LOW",
        )
    ],
)

    original_nodes = set(graph.nodes)
    original_edges = set(graph.edges)

    with pytest.raises(ValueError, match="updated node.*does not exist"):
        apply_what_if_change(graph, change)

    assert set(graph.nodes) == original_nodes
    assert set(graph.edges) == original_edges

def test_what_if_rejects_removal_of_nonexistent_node():
    graph = nx.DiGraph()
    graph.add_node("llm", name="GPT", type="LLM")

    change = WhatIfChange(
    change_id="CHANGE-INVALID-005",
    description="Attempt to remove a nonexistent node",
    removed_nodes=["missing_tool"],
)

    original_nodes = set(graph.nodes)
    original_edges = set(graph.edges)

    with pytest.raises(ValueError, match="removed node.*does not exist"):
         apply_what_if_change(graph, change)

    assert set(graph.nodes) == original_nodes
    assert set(graph.edges) == original_edges

def test_what_if_rejects_updating_and_removing_same_node():
    graph = nx.DiGraph()
    graph.add_node(
        "service_identity",
        name="Service Identity",
        type="IDENTITY",
        privilege_level="HIGH",
    )

    change = WhatIfChange(
        change_id="CHANGE-INVALID-006",
        description="Attempt to update and remove the same node",
        removed_nodes=["service_identity"],
        updated_nodes=[
            Node(
                id="service_identity",
                name="Service Identity",
                type=NodeType.IDENTITY,
                privilege_level="LOW",
            )
        ],
    )

    original_nodes = set(graph.nodes)
    original_attrs = dict(graph.nodes["service_identity"])

    with pytest.raises(ValueError, match="both.*remove.*update"):
        apply_what_if_change(graph, change)

    assert set(graph.nodes) == original_nodes
    assert dict(graph.nodes["service_identity"]) == original_attrs

def test_what_if_added_node_preserves_evidence_and_attributes():
    graph = nx.DiGraph()
    graph.add_node("llm", name="GPT", type="LLM")

    change = WhatIfChange(
        change_id="CHANGE-METADATA-001",
        description="Add a node with evidence metadata",
        added_nodes=[
            Node(
                id="approval",
                name="Human Approval",
                type=NodeType.HUMAN_APPROVAL,
                evidence=[{"source": "design-review", "id": "ev-approval"}],
                attributes={"enforcement": "verified", "owner": "security-team"},
            )
        ],
    )

    modified = apply_what_if_change(graph, change)

    assert modified.nodes["approval"]["evidence"] == [
        {"source": "design-review", "id": "ev-approval"}
    ]
    assert modified.nodes["approval"]["attributes"] == {
        "enforcement": "verified",
        "owner": "security-team",
    }
    assert "approval" not in graph


def test_what_if_rejects_removal_of_nonexistent_relationship():
    graph = nx.DiGraph()
    graph.add_nodes_from(["llm", "tool"])

    change = WhatIfChange(
        change_id="CHANGE-INVALID-EDGE-001",
        description="Remove an edge that is not present",
        removed_relationships=[Relationship(source="llm", target="tool")],
    )

    with pytest.raises(ValueError, match="relationship does not exist"):
        apply_what_if_change(graph, change)

    assert not graph.has_edge("llm", "tool")


def test_what_if_rejects_removal_when_relationship_type_does_not_match():
    graph = nx.DiGraph()
    graph.add_edge("llm", "tool", type="CAN_INVOKE")

    change = WhatIfChange(
        change_id="CHANGE-INVALID-EDGE-002",
        description="Attempt to remove a different edge type",
        removed_relationships=[
            Relationship(source="llm", target="tool", type="APPROVAL_GATE")
        ],
    )

    with pytest.raises(ValueError, match="does not match existing type"):
        apply_what_if_change(graph, change)

    assert graph.edges["llm", "tool"]["type"] == "CAN_INVOKE"


def test_what_if_change_does_not_share_nested_attributes_with_original_graph():
    graph = nx.DiGraph()

    graph.add_node(
        "tool",
        name="Privileged Tool",
        type="PRIVILEGED_TOOL",
        attributes={
            "permissions": {
                "database": "read"
            }
        },
    )

    change = WhatIfChange(
        change_id="CHANGE-DEEP-COPY-001",
        description="Test nested attribute isolation",
    )

    modified_graph = apply_what_if_change(graph, change)

    modified_graph.nodes["tool"]["attributes"]["permissions"]["database"] = "write"

    assert (
        graph.nodes["tool"]["attributes"]["permissions"]["database"]
        == "read"
    )

def test_what_if_update_node_replaces_evidence_and_attributes():
    graph = nx.DiGraph()

    graph.add_node(
        "tool",
        name="Old Tool",
        type="PRIVILEGED_TOOL",
        privilege_level="HIGH",
        evidence=[{"source": "old-source"}],
        attributes={"permissions": {"database": "write"}},
    )

    change = WhatIfChange(
        change_id="CHANGE-UPDATE-METADATA-001",
        description="Update node metadata",
        updated_nodes=[
            Node(
                id="tool",
                name="Updated Tool",
                type=NodeType.PRIVILEGED_TOOL,
                privilege_level="LOW",
                evidence=[{"source": "new-source"}],
                attributes={"permissions": {"database": "read"}},
            )
        ],
    )

    modified_graph = apply_what_if_change(graph, change)

    assert modified_graph.nodes["tool"]["evidence"] == [
        {"source": "new-source"}
    ]
    assert modified_graph.nodes["tool"]["attributes"] == {
        "permissions": {"database": "read"}
    }

    # Original graph must remain unchanged.
    assert graph.nodes["tool"]["evidence"] == [
        {"source": "old-source"}
    ]
    assert graph.nodes["tool"]["attributes"] == {
        "permissions": {"database": "write"}
    }

def test_what_if_added_relationship_does_not_share_nested_metadata():
    graph = nx.DiGraph()
    graph.add_nodes_from(["llm", "tool"])

    relationship = Relationship(
        source="llm",
        target="tool",
        type="CAN_INVOKE",
        evidence=[{"source": "test", "details": {"id": "ev-001"}}],
        attributes={"permissions": {"database": "read"}},
    )

    change = WhatIfChange(
        change_id="CHANGE-EDGE-COPY-001",
        description="Test relationship metadata isolation",
        added_relationships=[relationship],
    )

    modified_graph = apply_what_if_change(graph, change)

    modified_graph.edges["llm", "tool"]["attributes"]["permissions"]["database"] = "write"
    modified_graph.edges["llm", "tool"]["evidence"][0]["details"]["id"] = "modified"

    assert relationship.attributes["permissions"]["database"] == "read"
    assert relationship.evidence[0]["details"]["id"] == "ev-001"

def test_what_if_removing_relationship_does_not_modify_original_graph():
    graph = nx.DiGraph()

    graph.add_edge(
        "llm",
        "tool",
        type="CAN_INVOKE",
        evidence=[{"source": "test", "details": {"id": "ev-001"}}],
        attributes={"permissions": {"database": "read"}},
    )

    change = WhatIfChange(
        change_id="CHANGE-REMOVE-EDGE-001",
        description="Remove relationship",
        removed_relationships=[
            Relationship(
                source="llm",
                target="tool",
                type="CAN_INVOKE",
            )
        ],
    )

    modified_graph = apply_what_if_change(graph, change)

    assert not modified_graph.has_edge("llm", "tool")

    assert graph.has_edge("llm", "tool")
    assert graph.edges["llm", "tool"]["evidence"] == [
        {"source": "test", "details": {"id": "ev-001"}}
    ]
    assert graph.edges["llm", "tool"]["attributes"] == {
        "permissions": {"database": "read"}
    }

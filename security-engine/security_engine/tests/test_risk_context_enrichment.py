import pytest
import networkx as nx

from security_engine.risk.risk_context_enrichment import extract_graph_facts

from security_engine.models.models import (
    Agent,
    AgentAnalysis,
    Node,
    NodeType,
    Relationship,
)
from security_engine.graph.graph_builder import build_security_graph


@pytest.fixture
def sample_graph():
    graph = nx.DiGraph()
    graph.graph["schema_version"] = "1.2.0"

    graph.add_node(
        "source",
        name="User Input",
        type="UNTRUSTED_SOURCE",
        attributes={"kind": "user_input"},
        evidence=[{"file": "agent.py", "line": 10}],
    )

    graph.add_node(
        "tool",
        name="Shell Tool",
        type="PRIVILEGED_TOOL",
        attributes={"capabilities": ["shell_execution"]},
        evidence=[{"file": "agent.py", "line": 20}],
    )

    graph.add_node(
        "sink",
        name="External API",
        type="EXTERNAL_SINK",
        attributes={"kind": "external_api"},
        evidence=[{"file": "agent.py", "line": 30}],
    )

    graph.add_edge(
        "source",
        "tool",
        type="DATA_FLOW",
        attributes={"reason": "input reaches tool"},
        evidence=[{"file": "agent.py", "line": 15}],
    )

    graph.add_edge(
        "tool",
        "sink",
        type="TOOL_INVOCATION",
        attributes={"reason": "tool can invoke external API"},
        evidence=[{"file": "agent.py", "line": 25}],
    )

    return graph


def test_extracts_schema_version(sample_graph):
    result = extract_graph_facts(sample_graph, ["source", "tool", "sink"])

    assert result["schema_version"] == "1.2.0"


def test_extracts_all_nodes_in_path(sample_graph):
    result = extract_graph_facts(sample_graph, ["source", "tool", "sink"])

    node_ids = [node["node_id"] for node in result["nodes"]]

    assert node_ids == ["source", "tool", "sink"]


def test_preserves_node_attributes_and_evidence(sample_graph):
    result = extract_graph_facts(sample_graph, ["source", "tool"])

    tool = result["nodes"][1]

    assert tool["attributes"]["capabilities"] == ["shell_execution"]
    assert tool["evidence"] == [{"file": "agent.py", "line": 20}]


def test_extracts_relationships_between_adjacent_path_nodes(sample_graph):
    result = extract_graph_facts(sample_graph, ["source", "tool", "sink"])

    assert len(result["relationships"]) == 2

    assert result["relationships"][0]["source"] == "source"
    assert result["relationships"][0]["target"] == "tool"

    assert result["relationships"][1]["source"] == "tool"
    assert result["relationships"][1]["target"] == "sink"


def test_classifies_relationship_certainty(sample_graph):
    result = extract_graph_facts(sample_graph, ["source", "tool", "sink"])

    assert result["relationships"][0]["certainty"] == "CONFIRMED"
    assert result["relationships"][1]["certainty"] == "CONFIRMED"


def test_preserves_relationship_attributes_and_evidence(sample_graph):
    result = extract_graph_facts(sample_graph, ["source", "tool"])

    relationship = result["relationships"][0]

    assert relationship["attributes"] == {
        "reason": "input reaches tool"
    }

    assert relationship["evidence"] == [
        {"file": "agent.py", "line": 15}
    ]


def test_rejects_empty_attack_path(sample_graph):
    with pytest.raises(ValueError):
        extract_graph_facts(sample_graph, [])


def test_rejects_path_with_missing_node(sample_graph):
    with pytest.raises(ValueError):
        extract_graph_facts(sample_graph, ["source", "missing"])


def test_extracts_facts_from_real_security_graph_builder():
    analysis = AgentAnalysis(
        schema_version="1.2.0",
        agent=Agent(
            name="IntegrationTestAgent",
            language="python",
            frameworks=["LangChain"],
        ),
        nodes=[
            Node(
                id="source",
                name="User Input",
                type=NodeType.UNTRUSTED_SOURCE,
                attributes={"kind": "user_input"},
                evidence=[{"file": "agent.py", "line": 10}],
            ),
            Node(
                id="tool",
                name="Shell Tool",
                type=NodeType.PRIVILEGED_TOOL,
                attributes={"capabilities": ["shell_execution"]},
                evidence=[{"file": "agent.py", "line": 20}],
            ),
            Node(
                id="sink",
                name="External API",
                type=NodeType.EXTERNAL_SINK,
                attributes={"kind": "external_api"},
                evidence=[{"file": "agent.py", "line": 30}],
            ),
        ],
        relationships=[
            Relationship(
                source="source",
                target="tool",
                type="DATA_FLOW",
                attributes={"reason": "input reaches tool"},
                evidence=[{"file": "agent.py", "line": 15}],
            ),
            Relationship(
                source="tool",
                target="sink",
                type="TOOL_INVOCATION",
                attributes={"reason": "tool can invoke external API"},
                evidence=[{"file": "agent.py", "line": 25}],
            ),
        ],
    )

    graph = build_security_graph(analysis)

    result = extract_graph_facts(
        graph,
        ["source", "tool", "sink"],
    )

    assert result["schema_version"] == "1.2.0"

    assert [node["node_id"] for node in result["nodes"]] == [
        "source",
        "tool",
        "sink",
    ]

    assert result["nodes"][0]["node_type"] == "UNTRUSTED_SOURCE"
    assert result["nodes"][1]["node_type"] == "PRIVILEGED_TOOL"
    assert result["nodes"][2]["node_type"] == "EXTERNAL_SINK"

    assert len(result["relationships"]) == 2

    assert result["relationships"][0]["relationship_type"] == "DATA_FLOW"
    assert result["relationships"][1]["relationship_type"] == "TOOL_INVOCATION"

    assert result["relationships"][0]["certainty"] == "CONFIRMED"
    assert result["relationships"][1]["certainty"] == "CONFIRMED"

    assert result["nodes"][1]["attributes"]["capabilities"] == [
        "shell_execution"
    ]

    assert result["relationships"][0]["evidence"] == [
        {"file": "agent.py", "line": 15}
    ]
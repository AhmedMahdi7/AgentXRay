import networkx as nx
import pytest

from security_engine.rules.prompt_injection import detect_prompt_injection
from security_engine.rules.tool_misuse import detect_tool_misuse


def _graph(edge_types):
    graph = nx.DiGraph()
    graph.add_node("input", type="UNTRUSTED_SOURCE")
    graph.add_node("llm", type="LLM")
    graph.add_node("tool", type="PRIVILEGED_TOOL")
    graph.add_node("sink", type="EXTERNAL_SINK")
    pairs = [("input", "llm"), ("llm", "tool"), ("tool", "sink")]
    for (source, target), relationship_type in zip(pairs, edge_types):
        attrs = {} if relationship_type is None else {"type": relationship_type}
        graph.add_edge(source, target, **attrs)
    return graph


@pytest.mark.parametrize(
    "edge_types",
    [
        ("CONTROL_FLOW", "APPROVAL_GATE", "CONTROL_FLOW"),
        ("DATA_FLOW", "CONTROL_FLOW", "DATA_FLOW"),
        (None, "TOOL_INVOCATION", "DATA_FLOW"),
        ("UNKNOWN", "TOOL_INVOCATION", "DATA_FLOW"),
    ],
)
def test_prompt_injection_rejects_path_without_required_semantics(edge_types):
    graph = _graph(edge_types)
    assert detect_prompt_injection(graph) == []


def test_prompt_injection_accepts_data_flow_and_explicit_tool_invocation():
    graph = _graph(("DATA_FLOW", "TOOL_INVOCATION", "DATA_FLOW"))
    findings = detect_prompt_injection(graph)
    assert len(findings) == 1
    assert findings[0].type == "PROMPT_INJECTION"


@pytest.mark.parametrize(
    "edge_types",
    [
        ("CONTROL_FLOW", "APPROVAL_GATE", "CONTROL_FLOW"),
        ("DATA_FLOW", "TOOL_INVOCATION", "CONTROL_FLOW"),
        ("DATA_FLOW", "RESOURCE_ACCESS", "DATA_FLOW"),
        ("DATA_FLOW", "TOOL_INVOCATION", None),
        (None, "TOOL_INVOCATION", "DATA_FLOW"),
    ],
)
def test_tool_misuse_rejects_path_without_required_semantics(edge_types):
    graph = _graph(edge_types)
    assert detect_tool_misuse(graph) == []


def test_tool_misuse_accepts_typed_untrusted_tool_external_path():
    graph = _graph(("DATA_FLOW", "TOOL_INVOCATION", "DATA_FLOW"))
    findings = detect_tool_misuse(graph)
    assert len(findings) == 1
    assert findings[0].type == "TOOL_MISUSE"


def _schema_1_2_excessive_agency_graph(relationship_type):
    from security_engine.graph.graph_builder import build_security_graph
    from security_engine.models.models import Agent, AgentAnalysis, Node, Relationship

    relationships = []
    if relationship_type is not None:
        relationships.append(
            Relationship(
                source="llm",
                target="tool",
                type=relationship_type,
                evidence={"file": "agent.py", "line": 10, "snippet": "tool registration"},
            )
        )

    analysis = AgentAnalysis(
        schema_version="1.2.0",
        agent=Agent(name="test-agent"),
        nodes=[
            Node(id="llm", name="model", type="LLM"),
            Node(id="tool", name="admin_tool", type="PRIVILEGED_TOOL"),
        ],
        relationships=relationships,
    )
    return build_security_graph(analysis)


@pytest.mark.parametrize("relationship_type", [None, "UNKNOWN", "CONTROL_FLOW", "APPROVAL_GATE"])
def test_excessive_agency_schema_1_2_rejects_connectivity_without_tool_invocation(relationship_type):
    from security_engine.rules.excessive_agency import detect_excessive_agency

    graph = _schema_1_2_excessive_agency_graph(relationship_type)
    assert graph.graph["schema_version"] == "1.2.0"
    assert detect_excessive_agency(graph) == []


def test_excessive_agency_schema_1_2_accepts_explicit_tool_invocation():
    from security_engine.rules.excessive_agency import detect_excessive_agency

    graph = _schema_1_2_excessive_agency_graph("TOOL_INVOCATION")
    findings = detect_excessive_agency(graph)

    assert len(findings) == 1
    assert findings[0].attack_path == ["llm", "tool"]
    assert findings[0].type == "EXCESSIVE_AGENCY"

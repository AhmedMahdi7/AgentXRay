import json
from pathlib import Path

from security_engine.models.models import AgentAnalysis
from security_engine.graph.graph_builder import build_security_graph
from security_engine.graph.path_analyzer import find_paths


def test_security_graph_is_built_correctly():
    file_path = (
        Path(__file__).parent.parent
        / "examples"
        / "vulnerable_agent.json"
    )

    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    analysis = AgentAnalysis.model_validate(data)

    graph = build_security_graph(analysis)

    assert graph.number_of_nodes() == 4
    assert graph.number_of_edges() == 3

    assert graph.has_edge("email", "llm")
    assert graph.has_edge("llm", "db")
    assert graph.has_edge("db", "send")

def test_find_untrusted_to_external_sink_path():
    file_path = (
        Path(__file__).parent.parent
        / "examples"
        / "vulnerable_agent.json"
    )

    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    analysis = AgentAnalysis.model_validate(data)

    graph = build_security_graph(analysis)

    paths = find_paths(
        graph,
        source_type="UNTRUSTED_SOURCE",
        target_type="EXTERNAL_SINK"
    )

    assert paths == [
        ["email", "llm", "db", "send"]
    ]

def test_graph_builder_rejects_relationship_with_unknown_node():
    import pytest

    file_path = Path(__file__).parent.parent / "examples" / "vulnerable_agent.json"
    data = json.loads(file_path.read_text(encoding="utf-8"))
    data["relationships"][0]["target"] = "missing_node"

    analysis = AgentAnalysis.model_validate(data)
    with pytest.raises(ValueError, match="unknown node IDs"):
        build_security_graph(analysis)


def test_graph_builder_rejects_duplicate_node_ids():
    import pytest

    file_path = Path(__file__).parent.parent / "examples" / "vulnerable_agent.json"
    data = json.loads(file_path.read_text(encoding="utf-8"))
    data["nodes"].append(dict(data["nodes"][0]))

    analysis = AgentAnalysis.model_validate(data)
    with pytest.raises(ValueError, match="duplicate node IDs"):
        build_security_graph(analysis)


def test_graph_builder_preserves_risk_assessment_attributes():
    file_path = (
        Path(__file__).parent.parent
        / "examples"
        / "vulnerable_agent.json"
    )

    data = json.loads(file_path.read_text(encoding="utf-8"))

    risk_assessment = {
        "confidentiality_impact": {
            "value": "HIGH",
            "status": "CONFIRMED",
            "evidence": [
                {
                    "file": "agent.py",
                    "line": 25,
                    "snippet": "test evidence"
                }
            ]
        }
    }

    data["nodes"][0]["attributes"] = {
        "risk_assessment": risk_assessment
    }

    analysis = AgentAnalysis.model_validate(data)
    graph = build_security_graph(analysis)

    assert graph.nodes[data["nodes"][0]["id"]]["attributes"] == {
        "risk_assessment": risk_assessment
    }
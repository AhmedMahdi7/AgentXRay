import json
from pathlib import Path

import networkx as nx

from security_engine.graph.attack_path_correlation import (
    correlate_attack_chains,
)
from security_engine.rules.prompt_injection import (
    analyze_prompt_injection,
)

def load_graph_from_json():
    project_root = Path(__file__).resolve().parents[2]
    json_path = (
    project_root
    / "security_engine"
    / "examples"
    / "sample_all_relationship_types(1.2.0).json"
)

    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    graph = nx.DiGraph()

    for node in data["nodes"]:
        graph.add_node(
            node["id"],
            type=node["type"],
        )

    for relationship in data["relationships"]:
        graph.add_edge(
            relationship["source"],
            relationship["target"],
            type=relationship.get("type"),
            evidence=relationship.get("evidence", {}),
            attributes=relationship.get("attributes", {}),
        )

    return graph


def test_sample_output_builds_security_graph():
    graph = load_graph_from_json()

    assert graph.has_node("src_8310ae63")
    assert graph.has_node("llm_c4a72dc6")
    assert graph.has_node("tool_aa552d96")

    assert graph.has_edge("src_8310ae63", "llm_c4a72dc6")
    assert graph.has_edge("llm_c4a72dc6", "tool_aa552d96")

    assert graph.number_of_nodes() == 17
    assert graph.number_of_edges() == 17


def test_sample_output_does_not_create_invalid_attack_chain():
    graph = load_graph_from_json()

    chains = correlate_attack_chains(graph, [])

    assert chains == []

def test_prompt_injection_detects_analyzer_1_2_0_sample_path():
    graph = load_graph_from_json()
    assert graph.has_node("src_8310ae63")
    assert graph.has_node("llm_c4a72dc6")
    assert graph.has_node("tool_aa552d96")

    assert graph.has_edge("src_8310ae63", "llm_c4a72dc6")
    assert graph.has_edge("llm_c4a72dc6", "tool_aa552d96")

    result = analyze_prompt_injection(graph)

    matching_findings = [
        finding
        for finding in result.findings
        if finding.attack_path == [
            "src_8310ae63",
            "llm_c4a72dc6",
            "tool_aa552d96",
        ]
    ]

    assert len(matching_findings) == 1
    assert matching_findings[0].type == "PROMPT_INJECTION"
    assert result.complete is True

import json
from pathlib import Path

import networkx as nx

from security_engine.graph.attack_path_correlation import correlate_attack_chains
from security_engine.models.models import Finding


def load_member1_graph():
    project_root = Path(__file__).resolve().parents[2]
    json_path = project_root / "security_engine" / "examples" / "member1_output.json"

    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    graph = nx.DiGraph()
    for node in data["nodes"]:
        graph.add_node(node["id"], type=node["type"])
    for relationship in data["relationships"]:
        graph.add_edge(relationship["source"], relationship["target"])
    return graph


def test_member1_graph_does_not_invent_attack_chain_without_connected_path():
    """The supplied member1 graph has no complete connected attack-chain path."""
    graph = load_member1_graph()
    findings = [
        Finding(
            finding_id="F-M1-001",
            type="PROMPT_INJECTION",
            severity="HIGH",
            risk_score=51.2,
            attack_path=["src_001", "llm_003", "tool_001", "res_001", "sink_001"],
            reason="Candidate path from the sample output; not all edges exist.",
        )
    ]

    assert correlate_attack_chains(graph, findings) == []


def test_attack_chain_is_detected_when_all_required_edges_exist():
    graph = nx.DiGraph()
    node_types = {
        "input": "UNTRUSTED_SOURCE",
        "llm": "LLM",
        "tool": "PRIVILEGED_TOOL",
        "database": "SENSITIVE_RESOURCE",
        "external": "EXTERNAL_SINK",
    }
    for node_id, node_type in node_types.items():
        graph.add_node(node_id, type=node_type)
    graph.add_edges_from(
        [
            ("input", "llm"),
            ("llm", "tool"),
            ("tool", "database"),
            ("database", "external"),
        ]
    )

    findings = [
        Finding(
            finding_id="F-CHAIN-001",
            type="PROMPT_INJECTION",
            severity="HIGH",
            risk_score=51.2,
            attack_path=["input", "llm", "tool", "database", "external"],
            reason="Controlled positive test path.",
        )
    ]

    chains = correlate_attack_chains(graph, findings)
    assert len(chains) == 1
    assert chains[0].correlation_id == "CHAIN-001"
    assert chains[0].attack_path == ["input", "llm", "tool", "database", "external"]
    assert chains[0].finding_ids == ["F-CHAIN-001"]

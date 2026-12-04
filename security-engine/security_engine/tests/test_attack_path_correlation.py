import networkx as nx

from security_engine.graph.attack_path_correlation import (
    correlate_attack_chains,
)
from security_engine.graph.attack_path_correlation import correlate_findings
from security_engine.models.models import Finding


def test_findings_with_same_attack_path_are_correlated():
    findings = [
        Finding(
            finding_id="F-001",
            type="PROMPT_INJECTION",
            severity="HIGH",
            risk_score=51.2,
            attack_path=["input", "llm", "tool"],
            reason="Test finding",
        ),
        Finding(
            finding_id="F-002",
            type="EXCESSIVE_AGENCY",
            severity="HIGH",
            risk_score=64.0,
            attack_path=["input", "llm", "tool"],
            reason="Test finding",
        ),
    ]

    correlated = correlate_findings(findings)

    assert len(correlated) == 1
    assert correlated[0].correlation_id == "PATH-001"
    assert correlated[0].attack_path == [
        "input",
        "llm",
        "tool",
    ]
    assert correlated[0].finding_ids == [
        "F-001",
        "F-002",
    ]
    assert correlated[0].finding_types == [
        "PROMPT_INJECTION",
        "EXCESSIVE_AGENCY",
    ]


def test_different_attack_paths_are_not_correlated():
    findings = [
        Finding(
            finding_id="F-001",
            type="PROMPT_INJECTION",
            severity="HIGH",
            risk_score=51.2,
            attack_path=["input", "llm", "tool"],
            reason="Test finding",
        ),
        Finding(
            finding_id="F-002",
            type="TOOL_MISUSE",
            severity="MEDIUM",
            risk_score=38.4,
            attack_path=[
                "input",
                "llm",
                "tool",
                "external_sink",
            ],
            reason="Test finding",
        ),
    ]

    correlated = correlate_findings(findings)

    assert len(correlated) == 2


def test_paths_with_only_shared_middle_node_are_not_attack_chain():
    findings = [
        Finding(
            finding_id="F-001",
            type="PROMPT_INJECTION",
            severity="HIGH",
            risk_score=51.2,
            attack_path=[
                "untrusted_input",
                "llm",
                "privileged_tool",
            ],
            reason="Test finding",
        ),
        Finding(
            finding_id="F-002",
            type="DATA_EXFILTRATION",
            severity="MEDIUM",
            risk_score=48.0,
            attack_path=[
                "user_input",
                "llm",
                "database",
                "external_sink",
            ],
            reason="Test finding",
        ),
    ]

    correlated = correlate_findings(findings)

    assert len(correlated) == 2

def test_attack_chain_is_detected_from_security_graph():
    graph = nx.DiGraph()

    graph.add_node(
        "input",
        type="UNTRUSTED_SOURCE",
    )
    graph.add_node(
        "llm",
        type="LLM",
    )
    graph.add_node(
        "tool",
        type="PRIVILEGED_TOOL",
    )
    graph.add_node(
        "database",
        type="SENSITIVE_RESOURCE",
    )
    graph.add_node(
        "external",
        type="EXTERNAL_SINK",
    )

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
            finding_id="F-001",
            type="PROMPT_INJECTION",
            severity="HIGH",
            risk_score=51.2,
            attack_path=[
                "input",
                "llm",
                "tool",
            ],
            reason="Test finding",
        ),
        Finding(
            finding_id="F-002",
            type="TOOL_MISUSE",
            severity="MEDIUM",
            risk_score=38.4,
            attack_path=[
                "input",
                "llm",
                "tool",
                "database",
                "external",
            ],
            reason="Test finding",
        ),
        Finding(
            finding_id="F-003",
            type="DATA_EXFILTRATION",
            severity="MEDIUM",
            risk_score=48.0,
            attack_path=[
                "input",
                "llm",
                "tool",
                "database",
                "external",
            ],
            reason="Test finding",
        ),
    ]

    chains = correlate_attack_chains(
        graph,
        findings,
    )

    assert len(chains) == 1
    assert chains[0].correlation_id == "CHAIN-001"
    assert chains[0].attack_path == [
        "input",
        "llm",
        "tool",
        "database",
        "external",
    ]
    assert chains[0].finding_ids == [
        "F-001",
        "F-002",
        "F-003",
    ]

def test_attack_chain_is_not_detected_without_complete_graph_path():
    graph = nx.DiGraph()

    graph.add_node("input", type="UNTRUSTED_SOURCE")
    graph.add_node("llm", type="LLM")
    graph.add_node("tool", type="PRIVILEGED_TOOL")
    graph.add_node("database", type="SENSITIVE_RESOURCE")
    graph.add_node("external", type="EXTERNAL_SINK")

    # Missing connection: tool -> database
    graph.add_edges_from([
        ("input", "llm"),
        ("llm", "tool"),
        ("database", "external"),
    ])

    findings = [
        Finding(
            finding_id="F-001",
            type="PROMPT_INJECTION",
            severity="HIGH",
            risk_score=51.2,
            attack_path=["input", "llm", "tool"],
            reason="Test finding",
        ),
        Finding(
            finding_id="F-002",
            type="DATA_EXFILTRATION",
            severity="MEDIUM",
            risk_score=48.0,
            attack_path=[
                "input",
                "llm",
                "tool",
                "database",
                "external",
            ],
            reason="Test finding",
        ),
    ]

    chains = correlate_attack_chains(graph, findings)

    assert chains == []

def test_attack_chain_requires_correct_node_order():
    graph = nx.DiGraph()

    graph.add_node("input", type="UNTRUSTED_SOURCE")
    graph.add_node("llm", type="LLM")
    graph.add_node("external", type="EXTERNAL_SINK")
    graph.add_node("tool", type="PRIVILEGED_TOOL")
    graph.add_node("database", type="SENSITIVE_RESOURCE")

    graph.add_edges_from([
        ("input", "llm"),
        ("llm", "external"),
        ("external", "tool"),
        ("tool", "database"),
    ])

    findings = [
        Finding(
            finding_id="F-001",
            type="TOOL_MISUSE",
            severity="MEDIUM",
            risk_score=38.4,
            attack_path=[
                "input",
                "llm",
                "external",
                "tool",
                "database",
            ],
            reason="Test finding",
        ),
    ]

    chains = correlate_attack_chains(graph, findings)

    assert chains == []

def test_multiple_attack_chains_are_detected():
    graph = nx.DiGraph()

    # First attack chain
    graph.add_nodes_from([
        ("input1", {"type": "UNTRUSTED_SOURCE"}),
        ("llm1", {"type": "LLM"}),
        ("tool1", {"type": "PRIVILEGED_TOOL"}),
        ("database1", {"type": "SENSITIVE_RESOURCE"}),
        ("external1", {"type": "EXTERNAL_SINK"}),
    ])

    graph.add_edges_from([
        ("input1", "llm1"),
        ("llm1", "tool1"),
        ("tool1", "database1"),
        ("database1", "external1"),
    ])

    # Second attack chain
    graph.add_nodes_from([
        ("input2", {"type": "UNTRUSTED_SOURCE"}),
        ("llm2", {"type": "LLM"}),
        ("tool2", {"type": "PRIVILEGED_TOOL"}),
        ("database2", {"type": "SENSITIVE_RESOURCE"}),
        ("external2", {"type": "EXTERNAL_SINK"}),
    ])

    graph.add_edges_from([
        ("input2", "llm2"),
        ("llm2", "tool2"),
        ("tool2", "database2"),
        ("database2", "external2"),
    ])

    findings = [
        Finding(
            finding_id="F-001",
            type="PROMPT_INJECTION",
            severity="HIGH",
            risk_score=51.2,
            attack_path=[
                "input1",
                "llm1",
                "tool1",
                "database1",
                "external1",
            ],
            reason="First attack chain",
        ),
        Finding(
            finding_id="F-002",
            type="TOOL_MISUSE",
            severity="MEDIUM",
            risk_score=38.4,
            attack_path=[
                "input1",
                "llm1",
                "tool1",
                "database1",
                "external1",
            ],
            reason="First attack chain",
        ),
        Finding(
            finding_id="F-003",
            type="DATA_EXFILTRATION",
            severity="MEDIUM",
            risk_score=48.0,
            attack_path=[
                "input2",
                "llm2",
                "tool2",
                "database2",
                "external2",
            ],
            reason="Second attack chain",
        ),
    ]

    chains = correlate_attack_chains(
        graph,
        findings,
    )

    assert len(chains) == 2

    assert chains[0].correlation_id == "CHAIN-001"
    assert chains[1].correlation_id == "CHAIN-002"

    assert chains[0].attack_path == [
        "input1",
        "llm1",
        "tool1",
        "database1",
        "external1",
    ]

    assert chains[1].attack_path == [
        "input2",
        "llm2",
        "tool2",
        "database2",
        "external2",
    ]

def test_attack_chain_allows_intermediate_nodes_between_required_types():
    graph = nx.DiGraph()
    graph.add_nodes_from([
        ("input", {"type": "UNTRUSTED_SOURCE"}),
        ("llm", {"type": "LLM"}),
        ("policy", {"type": "IDENTITY"}),
        ("tool", {"type": "PRIVILEGED_TOOL"}),
        ("audit", {"type": "IDENTITY"}),
        ("database", {"type": "SENSITIVE_RESOURCE"}),
        ("external", {"type": "EXTERNAL_SINK"}),
    ])
    path = ["input", "llm", "policy", "tool", "audit", "database", "external"]
    graph.add_edges_from(zip(path, path[1:]))
    finding = Finding(
        finding_id="F-INTERMEDIATE-001",
        type="TOOL_MISUSE",
        severity="MEDIUM",
        risk_score=38.4,
        attack_path=path,
        reason="Controlled path containing intermediate nodes.",
    )

    chains = correlate_attack_chains(graph, [finding])
    assert len(chains) == 1
    assert chains[0].attack_path == path

def test_invalid_finding_path_is_not_correlated_into_attack_chain():
    graph = nx.DiGraph()

    graph.add_node("input", type="UNTRUSTED_SOURCE")
    graph.add_node("llm", type="LLM")
    graph.add_node("tool", type="PRIVILEGED_TOOL")
    graph.add_node("database", type="SENSITIVE_RESOURCE")
    graph.add_node("external", type="EXTERNAL_SINK")

    graph.add_edges_from([
        ("input", "llm"),
        ("llm", "tool"),
        ("tool", "database"),
        ("database", "external"),
    ])

    findings = [
        Finding(
            finding_id="F-001",
            type="PROMPT_INJECTION",
            severity="HIGH",
            risk_score=51.2,
            attack_path=[
                "input",
                "llm",
                "tool",
                "database",
                "external",
            ],
            reason="Valid attack chain",
        ),
        Finding(
            finding_id="F-002",
            type="TOOL_MISUSE",
            severity="MEDIUM",
            risk_score=38.4,
            attack_path=[
                "input",
                "llm",
                "tool",
                "external",
            ],
            reason="Invalid path: tool -> external does not exist",
        ),
    ]

    chains = correlate_attack_chains(graph, findings)

    assert len(chains) == 1
    assert chains[0].finding_ids == ["F-001"]

def test_attack_chain_rejects_repeated_nodes_in_candidate_path():
    graph = nx.DiGraph()
    graph.add_nodes_from([
        ("input", {"type": "UNTRUSTED_SOURCE"}),
        ("llm", {"type": "LLM"}),
        ("tool", {"type": "PRIVILEGED_TOOL"}),
        ("database", {"type": "SENSITIVE_RESOURCE"}),
        ("external", {"type": "EXTERNAL_SINK"}),
    ])
    graph.add_edges_from([
        ("input", "llm"),
        ("llm", "tool"),
        ("tool", "llm"),
        ("tool", "database"),
        ("database", "external"),
    ])

    finding = Finding(
        finding_id="F-CYCLE-001",
        type="TOOL_MISUSE",
        severity="MEDIUM",
        risk_score=38.4,
        attack_path=["input", "llm", "tool", "llm", "tool", "database", "external"],
        reason="Candidate contains repeated nodes and is a cyclic walk, not a simple path.",
    )

    assert correlate_attack_chains(graph, [finding]) == []


def test_attack_chain_accepts_valid_simple_path_with_directed_edges():
    graph = nx.DiGraph()
    path = ["input", "llm", "tool", "database", "external"]
    node_types = [
        "UNTRUSTED_SOURCE",
        "LLM",
        "PRIVILEGED_TOOL",
        "SENSITIVE_RESOURCE",
        "EXTERNAL_SINK",
    ]
    graph.add_nodes_from(
        (node_id, {"type": node_type})
        for node_id, node_type in zip(path, node_types)
    )
    graph.add_edges_from(zip(path, path[1:]))
    finding = Finding(
        finding_id="F-SIMPLE-001",
        type="DATA_EXFILTRATION",
        severity="MEDIUM",
        risk_score=38.4,
        attack_path=path,
        reason="Valid simple directed path.",
    )

    chains = correlate_attack_chains(graph, [finding])
    assert len(chains) == 1
    assert chains[0].attack_path == path

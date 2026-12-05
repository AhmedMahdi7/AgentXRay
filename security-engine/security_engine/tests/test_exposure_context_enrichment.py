import networkx as nx
import pytest

from security_engine.risk.exposure_context_enrichment import (
    extract_exposure_indicators,
)


@pytest.fixture
def exposure_graph():
    graph = nx.DiGraph()
    graph.graph["schema_version"] = "1.2.0"

    graph.add_node(
        "input",
        type="UNTRUSTED_SOURCE",
        name="user_input",
        evidence=[{"source": "app.py", "line": 10}],
        attributes={
            "kind": "http_request",
        },
    )

    graph.add_node(
        "llm",
        type="LLM",
        evidence=[{"source": "agent.py", "line": 20}],
        attributes={},
    )

    graph.add_node(
        "tool",
        type="PRIVILEGED_TOOL",
        evidence=[{"source": "tools.py", "line": 30}],
        attributes={
            "capabilities": ["database_write"],
        },
    )

    graph.add_node(
        "approval",
        type="HUMAN_APPROVAL",
        evidence=[{"source": "app.py", "line": 40}],
        attributes={},
    )

    graph.add_edge(
        "input",
        "llm",
        type="DATA_FLOW",
        evidence=[{"source": "app.py", "line": 11}],
        attributes={},
    )

    graph.add_edge(
        "llm",
        "tool",
        type="TOOL_INVOCATION",
        evidence=[{"source": "agent.py", "line": 21}],
        attributes={},
    )

    graph.add_edge(
        "approval",
        "tool",
        type="APPROVAL_GATE",
        evidence=[{"source": "app.py", "line": 40}],
        attributes={},
    )

    return graph


def test_extracts_untrusted_entry_point(exposure_graph):
    result = extract_exposure_indicators(
        exposure_graph,
        ["input", "llm", "tool"],
    )

    entry_points = [
        item
        for item in result["indicators"]
        if item["category"] == "ENTRY_POINT"
    ]

    values = {item["value"] for item in entry_points}

    assert "http_request" in values
    assert "user_input" in values


def test_extracts_trust_boundary_transitions(exposure_graph):
    result = extract_exposure_indicators(
        exposure_graph,
        ["input", "llm", "tool"],
    )

    boundaries = [
        item
        for item in result["indicators"]
        if item["category"] == "TRUST_BOUNDARY"
    ]

    assert len(boundaries) == 2

    transitions = [
        item["value"]
        for item in boundaries
    ]

    assert {
        "source_type": "UNTRUSTED_SOURCE",
        "target_type": "LLM",
        "relationship_type": "DATA_FLOW",
    } in transitions

    assert {
        "source_type": "LLM",
        "target_type": "PRIVILEGED_TOOL",
        "relationship_type": "TOOL_INVOCATION",
    } in transitions


def test_extracts_approval_control_evidence_outside_attack_path(
    exposure_graph,
):
    result = extract_exposure_indicators(
        exposure_graph,
        ["input", "llm", "tool"],
    )

    controls = [
        item
        for item in result["indicators"]
        if item["category"] == "ACCESS_CONTROL_EVIDENCE"
    ]

    assert len(controls) == 2

    types = {
        item["indicator_type"]
        for item in controls
    }

    assert "human_approval_node" in types
    assert "approval_gate_relationship" in types


def test_does_not_add_approval_node_to_attack_path(exposure_graph):
    path = ["input", "llm", "tool"]

    result = extract_exposure_indicators(
        exposure_graph,
        path,
    )

    assert result["attack_path"] == path
    assert "approval" not in result["attack_path"]


def test_does_not_infer_public_accessibility(exposure_graph):
    result = extract_exposure_indicators(
        exposure_graph,
        ["input", "llm", "tool"],
    )

    assert "public_accessibility" in (
        result["external_context_required"]
    )

    assert not any(
        item["category"] == "PUBLIC_ACCESSIBILITY"
        for item in result["indicators"]
    )


def test_does_not_infer_network_restrictions(exposure_graph):
    result = extract_exposure_indicators(
        exposure_graph,
        ["input", "llm", "tool"],
    )

    assert "network_restrictions" in (
        result["external_context_required"]
    )

    assert not any(
        item["category"] == "NETWORK_RESTRICTIONS"
        for item in result["indicators"]
    )


def test_unknown_relationship_is_not_treated_as_control(
    exposure_graph,
):
    exposure_graph.add_edge(
        "input",
        "llm",
        type="UNKNOWN",
        evidence=[{"source": "unknown.py", "line": 50}],
        attributes={},
    )

    result = extract_exposure_indicators(
        exposure_graph,
        ["input", "llm", "tool"],
    )

    unknown = [
        item
        for item in result["indicators"]
        if item["category"] == "UNKNOWN_RELATIONSHIP"
    ]

    assert len(unknown) == 1
    assert unknown[0]["certainty"] == "UNKNOWN"

    assert not any(
        item["category"] == "ACCESS_CONTROL_EVIDENCE"
        and item["value"] == "UNKNOWN"
        for item in result["indicators"]
    )


def test_missing_approval_gate_does_not_claim_no_controls(
    exposure_graph,
):
    exposure_graph.remove_edge("approval", "tool")

    result = extract_exposure_indicators(
        exposure_graph,
        ["input", "llm", "tool"],
    )

    assert not any(
        item["indicator_type"] == "approval_gate_relationship"
        for item in result["indicators"]
    )

    assert "authentication_effectiveness" in (
        result["external_context_required"]
    )


def test_preserves_evidence_and_provenance(exposure_graph):
    result = extract_exposure_indicators(
        exposure_graph,
        ["input", "llm", "tool"],
    )

    assert result["indicators"]

    for indicator in result["indicators"]:
        assert indicator["provenance"] == "STATIC_ANALYSIS"
        assert indicator["evidence"]

        assert all(
            isinstance(item, dict) and item
            for item in indicator["evidence"]
        )


def test_does_not_assign_exposure_or_risk_score(exposure_graph):
    result = extract_exposure_indicators(
        exposure_graph,
        ["input", "llm", "tool"],
    )

    assert result["assessment_status"] == "INDICATORS_ONLY"
    assert result["risk_values_assigned"] is False

    assert "exposure_score" not in result
    assert "risk_score" not in result


def test_rejects_empty_attack_path(exposure_graph):
    with pytest.raises(ValueError, match="cannot be empty"):
        extract_exposure_indicators(exposure_graph, [])


def test_rejects_unknown_node(exposure_graph):
    with pytest.raises(ValueError, match="unknown node"):
        extract_exposure_indicators(
            exposure_graph,
            ["input", "missing"],
        )


def test_rejects_missing_relationship(exposure_graph):
    with pytest.raises(ValueError, match="missing relationship"):
        extract_exposure_indicators(
            exposure_graph,
            ["input", "tool"],
        )


def test_ignores_entry_point_without_evidence(exposure_graph):
    exposure_graph.nodes["input"]["evidence"] = []

    result = extract_exposure_indicators(
        exposure_graph,
        ["input", "llm", "tool"],
    )

    entry_points = [
        item
        for item in result["indicators"]
        if item["category"] == "ENTRY_POINT"
    ]

    assert entry_points == []
import networkx as nx
import pytest

from security_engine.risk.impact_context_enrichment import (
    extract_impact_indicators,
)


@pytest.fixture
def impact_graph():
    graph = nx.DiGraph()
    graph.graph["schema_version"] = "1.2.0"

    graph.add_node(
        "input",
        type="UNTRUSTED_SOURCE",
        evidence=[{"source": "test.py", "line": 1}],
        attributes={"kind": "user_input"},
    )

    graph.add_node(
        "database",
        type="SENSITIVE_RESOURCE",
        evidence=[{"source": "database.py", "line": 10}],
        attributes={
            "kind": "database",
            "family": "storage",
        },
    )

    graph.add_node(
        "tool",
        type="PRIVILEGED_TOOL",
        evidence=[{"source": "agent.py", "line": 20}],
        attributes={
            "capabilities": [
                "database_write",
                "database_delete",
                "shell_execution",
            ]
        },
    )

    graph.add_edge(
        "input",
        "database",
        type="RESOURCE_ACCESS",
        evidence=[{"source": "agent.py", "line": 30}],
        attributes={
            "operations": [
                "database_read",
                "database_write",
                "database_delete",
            ]
        },
    )

    graph.add_edge(
        "database",
        "tool",
        type="TOOL_INVOCATION",
        evidence=[{"source": "agent.py", "line": 40}],
        attributes={},
    )

    return graph


def test_extracts_sensitive_resource_metadata(impact_graph):
    result = extract_impact_indicators(
        impact_graph,
        ["input", "database", "tool"],
    )

    metadata = [
        item
        for item in result["indicators"]
        if item["category"] == "RESOURCE_METADATA"
    ]

    assert len(metadata) == 2

    values = {item["value"] for item in metadata}

    assert values == {"database", "storage"}


def test_extracts_confidentiality_indicators(impact_graph):
    result = extract_impact_indicators(
        impact_graph,
        ["input", "database", "tool"],
    )

    confidentiality = [
        item
        for item in result["indicators"]
        if item["category"] == "CONFIDENTIALITY"
    ]

    assert len(confidentiality) == 1
    assert confidentiality[0]["value"] == "database_read"


def test_extracts_integrity_indicators(impact_graph):
    result = extract_impact_indicators(
        impact_graph,
        ["input", "database", "tool"],
    )

    integrity = [
        item
        for item in result["indicators"]
        if item["category"] == "INTEGRITY"
    ]

    values = {item["value"] for item in integrity}

    assert "database_write" in values


def test_extracts_availability_indicators(impact_graph):
    result = extract_impact_indicators(
        impact_graph,
        ["input", "database", "tool"],
    )

    availability = [
        item
        for item in result["indicators"]
        if item["category"] == "AVAILABILITY"
    ]

    values = {item["value"] for item in availability}

    assert "database_delete" in values


def test_preserves_evidence_and_provenance(impact_graph):
    result = extract_impact_indicators(
        impact_graph,
        ["input", "database", "tool"],
    )

    assert result["indicators"]

    for indicator in result["indicators"]:
        assert indicator["provenance"] == "STATIC_ANALYSIS"
        assert indicator["evidence"]
        assert all(
            isinstance(item, dict) and item
            for item in indicator["evidence"]
        )


def test_does_not_assign_impact_or_risk_scores(impact_graph):
    result = extract_impact_indicators(
        impact_graph,
        ["input", "database", "tool"],
    )

    assert result["assessment_status"] == "INDICATORS_ONLY"
    assert result["risk_values_assigned"] is False

    assert "risk_score" not in result
    assert "impact_score" not in result


def test_ignores_unknown_operations(impact_graph):
    impact_graph.edges["input", "database"]["attributes"][
        "operations"
    ] = ["unknown_operation"]

    result = extract_impact_indicators(
        impact_graph,
        ["input", "database", "tool"],
    )

    operation_indicators = [
        item
        for item in result["indicators"]
        if item["indicator_type"] == "resource_operation"
    ]

    assert operation_indicators == []


def test_rejects_empty_attack_path(impact_graph):
    with pytest.raises(ValueError, match="cannot be empty"):
        extract_impact_indicators(impact_graph, [])


def test_rejects_unknown_node(impact_graph):
    with pytest.raises(ValueError, match="unknown node"):
        extract_impact_indicators(
            impact_graph,
            ["input", "missing"],
        )


def test_rejects_missing_relationship(impact_graph):
    with pytest.raises(ValueError, match="missing relationship"):
        extract_impact_indicators(
            impact_graph,
            ["input", "tool"],
        )


def test_ignores_indicator_without_evidence(impact_graph):
    impact_graph.nodes["database"]["evidence"] = []

    result = extract_impact_indicators(
        impact_graph,
        ["input", "database", "tool"],
    )

    metadata = [
        item
        for item in result["indicators"]
        if item["category"] == "RESOURCE_METADATA"
    ]

    assert metadata == []
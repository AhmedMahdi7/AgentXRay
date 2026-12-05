import networkx as nx

from security_engine.risk.risk_context_builder import (
    build_risk_context,
)


def test_build_context_extracts_confirmed_node_evidence():
    graph = nx.DiGraph()

    graph.add_node(
        "db",
        attributes={
            "risk_assessment": {
                "confidentiality_impact": {
                    "value": "HIGH",
                    "status": "CONFIRMED",
                    "evidence": [
                        {"source": "data_inventory"}
                    ],
                }
            }
        },
    )

    context = build_risk_context(graph, ["db"])

    result = context.impact.confidentiality_impact

    assert result.value == "HIGH"
    assert result.status == "CONFIRMED"
    assert len(result.evidence) == 1


def test_build_context_extracts_relationship_evidence():
    graph = nx.DiGraph()

    graph.add_node("source", attributes={})
    graph.add_node("llm", attributes={})

    graph.add_edge(
        "source",
        "llm",
        attributes={
            "risk_assessment": {
                "public_accessibility": {
                    "value": "EXTERNALLY_ACCESSIBLE",
                    "status": "CONFIRMED",
                    "evidence": [
                        {"source": "api_configuration"}
                    ],
                }
            }
        },
    )

    context = build_risk_context(graph, ["source", "llm"])

    result = context.exposure.public_accessibility

    assert result.value == "EXTERNALLY_ACCESSIBLE"
    assert result.status == "CONFIRMED"


def test_build_context_rejects_inferred_values():
    graph = nx.DiGraph()

    graph.add_node(
        "db",
        attributes={
            "risk_assessment": {
                "confidentiality_impact": {
                    "value": "HIGH",
                    "status": "INFERRED",
                    "evidence": [
                        {"source": "static_analysis"}
                    ],
                }
            }
        },
    )

    context = build_risk_context(graph, ["db"])

    result = context.impact.confidentiality_impact

    assert result.value is None
    assert result.status == "UNKNOWN"


def test_build_context_rejects_conflicting_values():
    graph = nx.DiGraph()

    graph.add_node(
        "db1",
        attributes={
            "risk_assessment": {
                "confidentiality_impact": {
                    "value": "HIGH",
                    "status": "CONFIRMED",
                    "evidence": [{"source": "source_1"}],
                }
            }
        },
    )

    graph.add_node(
        "db2",
        attributes={
            "risk_assessment": {
                "confidentiality_impact": {
                    "value": "LOW",
                    "status": "CONFIRMED",
                    "evidence": [{"source": "source_2"}],
                }
            }
        },
    )

    context = build_risk_context(graph, ["db1", "db2"])

    result = context.impact.confidentiality_impact

    assert result.value is None
    assert result.status == "UNKNOWN"


def test_build_context_rejects_confirmed_value_without_evidence():
    graph = nx.DiGraph()

    graph.add_node(
        "db",
        attributes={
            "risk_assessment": {
                "confidentiality_impact": {
                    "value": "HIGH",
                    "status": "CONFIRMED",
                    "evidence": [],
                }
            }
        },
    )

    context = build_risk_context(graph, ["db"])

    result = context.impact.confidentiality_impact

    assert result.value is None
    assert result.status == "UNKNOWN"

def test_build_context_rejects_unsupported_status():
    graph = nx.DiGraph()

    graph.add_node(
        "db",
        attributes={
            "risk_assessment": {
                "confidentiality_impact": {
                    "value": "HIGH",
                    "status": "VERIFIED",
                    "evidence": [{"source": "test"}],
                }
            }
        },
    )

    context = build_risk_context(graph, ["db"])

    result = context.impact.confidentiality_impact

    assert result.value is None
    assert result.status == "UNKNOWN"


def test_build_context_handles_malformed_risk_assessment():
    graph = nx.DiGraph()

    graph.add_node(
        "db",
        attributes={
            "risk_assessment": ["invalid_structure"]
        },
    )

    context = build_risk_context(graph, ["db"])

    result = context.impact.confidentiality_impact

    assert result.value is None
    assert result.status == "UNKNOWN"


def test_build_context_handles_malformed_attributes():
    graph = nx.DiGraph()

    graph.add_node(
        "db",
        attributes=["invalid_attributes"],
    )

    context = build_risk_context(graph, ["db"])

    result = context.impact.confidentiality_impact

    assert result.value is None
    assert result.status == "UNKNOWN"

def test_build_context_excludes_inferred_evidence_from_confirmed_result():
    graph = nx.DiGraph()

    graph.add_node(
        "db_confirmed",
        attributes={
            "risk_assessment": {
                "confidentiality_impact": {
                    "value": "HIGH",
                    "status": "CONFIRMED",
                    "evidence": [
                        {"source": "confirmed_source"}
                    ],
                }
            }
        },
    )

    graph.add_node(
        "db_inferred",
        attributes={
            "risk_assessment": {
                "confidentiality_impact": {
                    "value": "HIGH",
                    "status": "INFERRED",
                    "evidence": [
                        {"source": "inferred_source"}
                    ],
                }
            }
        },
    )

    context = build_risk_context(
        graph,
        ["db_confirmed", "db_inferred"],
    )

    result = context.impact.confidentiality_impact

    assert result.value == "HIGH"
    assert result.status == "CONFIRMED"

    evidence_sources = [
        item["source"]
        for item in result.evidence
    ]

    assert "confirmed_source" in evidence_sources
    assert "inferred_source" not in evidence_sources


def test_build_context_preserves_explicit_provenance():
    graph = nx.DiGraph()
    graph.add_node(
        "runtime",
        attributes={
            "risk_assessment": {
                "runtime_test_result": {
                    "value": "SUCCESS",
                    "status": "CONFIRMED",
                    "provenance": "RUNTIME_TEST",
                    "evidence": [{"description": "Executed test result"}],
                }
            }
        },
    )

    context = build_risk_context(graph, ["runtime"])

    result = context.exploitability.runtime_test_result
    assert result.value == "SUCCESS"
    assert result.provenance == "RUNTIME_TEST"


def test_build_context_does_not_infer_missing_provenance():
    graph = nx.DiGraph()
    graph.add_node(
        "runtime",
        attributes={
            "risk_assessment": {
                "runtime_test_result": {
                    "value": "SUCCESS",
                    "status": "CONFIRMED",
                    "evidence": [{"source": "test"}],
                }
            }
        },
    )

    context = build_risk_context(graph, ["runtime"])

    assert context.exploitability.runtime_test_result.provenance is None

def _get_evidence_list(evidence):
    if isinstance(evidence, dict):
        return [evidence] if evidence else []

    if isinstance(evidence, list):
        return [
            item
            for item in evidence
            if isinstance(item, dict) and item
        ]

    return []


def test_build_context_rejects_empty_evidence_records():
    graph = nx.DiGraph()

    graph.add_node(
        "db",
        attributes={
            "risk_assessment": {
                "confidentiality_impact": {
                    "value": "HIGH",
                    "status": "CONFIRMED",
                    "evidence": [{}],
                }
            }
        },
    )

    context = build_risk_context(graph, ["db"])
    result = context.impact.confidentiality_impact

    assert result.value is None
    assert result.status == "UNKNOWN"
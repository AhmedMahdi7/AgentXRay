import json
from pathlib import Path

import pytest

from security_engine.graph.graph_builder import build_security_graph
from security_engine.models.models import AgentAnalysis

from security_engine.risk.risk_context_enrichment import (
    extract_graph_facts,
)

from security_engine.risk.impact_context_enrichment import (
    extract_impact_indicators,
)

from security_engine.risk.exposure_context_enrichment import (
    extract_exposure_indicators,
)


@pytest.fixture
def real_security_graph():
    fixture_path = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "sample_all_relationship_types(1.2.0).json"
    )

    payload = json.loads(
        fixture_path.read_text(encoding="utf-8")
    )

    analysis = AgentAnalysis.model_validate(payload)

    return build_security_graph(analysis)


def test_all_enrichers_accept_real_schema_1_2_0_graph(
    real_security_graph,
):
    graph = real_security_graph

    path = [
        "src_8310ae63",
        "llm_c4a72dc6",
        "tool_0f99dd6e",
        "sink_ec105a6b",
    ]

    risk_facts = extract_graph_facts(graph, path)

    impact = extract_impact_indicators(graph, path)

    exposure = extract_exposure_indicators(graph, path)

    assert risk_facts["schema_version"] == "1.2.0"
    assert impact["schema_version"] == "1.2.0"
    assert exposure["schema_version"] == "1.2.0"

    assert len(risk_facts["nodes"]) == 4
    assert len(risk_facts["relationships"]) == 3

    assert impact["assessment_status"] == "INDICATORS_ONLY"
    assert exposure["assessment_status"] == "INDICATORS_ONLY"

    assert impact["risk_values_assigned"] is False
    assert exposure["risk_values_assigned"] is False

    assert any(
        item["category"] == "ENTRY_POINT"
        for item in exposure["indicators"]
    )

    assert any(
        item["category"] == "TRUST_BOUNDARY"
        for item in exposure["indicators"]
    )

    assert any(
        item["category"] == "INTEGRITY"
        for item in impact["indicators"]
    )


def test_impact_enrichment_extracts_real_resource_access(
    real_security_graph,
):
    path = [
        "src_85879084",
        "llm_c4a72dc6",
        "tool_aa552d96",
        "res_0be513fb",
    ]

    result = extract_impact_indicators(
        real_security_graph,
        path,
    )

    confidentiality = [
        item
        for item in result["indicators"]
        if item["category"] == "CONFIDENTIALITY"
    ]

    assert any(
        item["value"] == "database_read"
        for item in confidentiality
    )


def test_exposure_enrichment_finds_real_approval_gate(
    real_security_graph,
):
    path = [
        "llm_a79370cb",
        "tool_6ccd32ba",
    ]

    result = extract_exposure_indicators(
        real_security_graph,
        path,
    )

    approval_indicators = [
        item
        for item in result["indicators"]
        if item["category"] == "ACCESS_CONTROL_EVIDENCE"
    ]

    assert any(
        item["indicator_type"] == "approval_gate_relationship"
        for item in approval_indicators
    )

    assert "appr_6c5338cc" not in result["attack_path"]


def test_unknown_relationship_remains_unknown(
    real_security_graph,
):
    path = [
        "src_2a98be01",
        "llm_c4a72dc6",
    ]

    risk_facts = extract_graph_facts(
        real_security_graph,
        path,
    )

    exposure = extract_exposure_indicators(
        real_security_graph,
        path,
    )

    assert (
        risk_facts["relationships"][0]["certainty"]
        == "UNKNOWN"
    )

    unknown_indicators = [
        item
        for item in exposure["indicators"]
        if item["category"] == "UNKNOWN_RELATIONSHIP"
    ]

    assert len(unknown_indicators) == 1
    assert unknown_indicators[0]["certainty"] == "UNKNOWN"


def test_enrichment_does_not_mutate_original_graph(
    real_security_graph,
):
    path = [
        "src_8310ae63",
        "llm_c4a72dc6",
        "tool_0f99dd6e",
        "sink_ec105a6b",
    ]

    original_node_attributes = {
        node_id: dict(data.get("attributes", {}))
        for node_id, data in real_security_graph.nodes(data=True)
    }

    original_edge_attributes = {
        (source, target): dict(data.get("attributes", {}))
        for source, target, data in real_security_graph.edges(data=True)
    }

    extract_graph_facts(real_security_graph, path)
    extract_impact_indicators(real_security_graph, path)
    extract_exposure_indicators(real_security_graph, path)

    for node_id, original in original_node_attributes.items():
        assert (
            real_security_graph.nodes[node_id]["attributes"]
            == original
        )

    for edge, original in original_edge_attributes.items():
        assert (
            real_security_graph.edges[edge]["attributes"]
            == original
        )


def test_engine_and_report_preserve_risk_indicators(
    real_security_graph,
):
    from copy import deepcopy
    from security_engine.engine import run_security_graph_detailed
    from security_engine.reporting.report_builder import (
        build_security_report,
    )

    graph = real_security_graph

    original_nodes = deepcopy(dict(graph.nodes(data=True)))
    original_edges = deepcopy({
        (source, target): data
        for source, target, data in graph.edges(data=True)
    })
    original_metadata = deepcopy(graph.graph)

    result = run_security_graph_detailed(graph)

    assert result.findings

    report = build_security_report(result, graph)

    assert report["findings_count"] == len(result.findings)

    reported_findings = {
        item["finding_id"]: item
        for item in report["findings"]
    }

    for finding in result.findings:
        indicators = finding.risk_indicators

        assert indicators is not None

        assert indicators.graph_facts == extract_graph_facts(
            graph, finding.attack_path
        )

        assert indicators.impact_indicators == (
            extract_impact_indicators(graph, finding.attack_path)
        )

        assert indicators.exposure_indicators == (
            extract_exposure_indicators(graph, finding.attack_path)
        )

        assert indicators.impact_indicators[
            "risk_values_assigned"
        ] is False

        assert indicators.exposure_indicators[
            "risk_values_assigned"
        ] is False

        emitted = reported_findings[finding.finding_id]

        assert emitted["risk_indicators"] == (
            indicators.model_dump(mode="json")
        )

        assert finding.risk_assessment is not None
        assert finding.risk_assessment.status == "INSUFFICIENT_DATA"
        assert finding.risk_score is None
        assert finding.severity is None

        assert emitted["risk_score"] is None
        assert emitted["severity"] is None

    assert dict(graph.nodes(data=True)) == original_nodes

    assert {
        (source, target): data
        for source, target, data in graph.edges(data=True)
    } == original_edges

    assert graph.graph == original_metadata

    json.dumps(report)

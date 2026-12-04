"""End-to-end integration and fail-closed tests for Schema 1.2.0 input."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from security_engine.engine import run_security_engine_detailed
from security_engine.graph.graph_builder import build_security_graph
from security_engine.models.models import AgentAnalysis
from security_engine.reporting.report_builder import build_security_report
from security_engine.run_analysis import generate_report


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _load_schema_12_analysis() -> AgentAnalysis:
    raw = json.loads(
        (EXAMPLES / "sample_all_relationship_types(1.2.0).json").read_text(
            encoding="utf-8"
        )
    )
    return AgentAnalysis.model_validate(raw)


def test_schema_12_input_runs_through_engine_and_report_end_to_end():
    analysis = _load_schema_12_analysis()
    graph = build_security_graph(analysis)
    result = run_security_engine_detailed(analysis)
    report = build_security_report(result, graph)

    assert analysis.schema_version == "1.2.0"
    assert graph.number_of_nodes() == 17
    assert graph.number_of_edges() == 17
    assert result.findings
    assert report["findings_count"] == len(result.findings)
    assert report["coverage_status"] == "NOT_MEASURED"

    # The supplied fixture does not contain complete Risk Assessment context.
    # Detection must remain available without fabricating risk values.
    assert all(f.risk_assessment is not None for f in result.findings)
    assert all(f.risk_assessment.status == "INSUFFICIENT_DATA" for f in result.findings)
    assert all(f.risk_score is None and f.severity is None for f in result.findings)

    # Report output must remain JSON serializable end-to-end.
    json.dumps(report)


def test_end_to_end_rejects_unknown_node_type_before_analysis():
    raw = json.loads(
        (EXAMPLES / "sample_all_relationship_types(1.2.0).json").read_text(
            encoding="utf-8"
        )
    )
    raw["nodes"][0]["type"] = "UNRECOGNIZED_NODE_TYPE"

    with pytest.raises(ValidationError):
        AgentAnalysis.model_validate(raw)


def test_end_to_end_rejects_relationship_with_undeclared_endpoint():
    analysis = _load_schema_12_analysis()
    relationship = analysis.relationships[0].model_copy(
        update={"target": "undeclared-node"}
    )
    malformed = analysis.model_copy(
        update={"relationships": [relationship, *analysis.relationships[1:]]}
    )

    with pytest.raises(ValueError, match="unknown node IDs"):
        build_security_graph(malformed)


def test_end_to_end_rejects_duplicate_node_ids():
    analysis = _load_schema_12_analysis()
    duplicated = analysis.model_copy(
        update={"nodes": [*analysis.nodes, analysis.nodes[0].model_copy(deep=True)]}
    )

    with pytest.raises(ValueError, match="duplicate node IDs"):
        build_security_graph(duplicated)


def test_report_does_not_upgrade_architectural_detection_to_exploitation():
    analysis = _load_schema_12_analysis()
    graph = build_security_graph(analysis)
    result = run_security_engine_detailed(analysis)
    report = build_security_report(result, graph)

    assert all(
        finding["classification"] != "CONFIRMED_EXPLOITATION"
        for finding in report["findings"]
    )
    assert all(
        finding["classification"] == "INSUFFICIENT_EVIDENCE"
        for finding in report["findings"]
    )


def test_generate_report_rejects_unsupported_schema_version(tmp_path):
    raw = json.loads(
        (EXAMPLES / "sample_all_relationship_types(1.2.0).json").read_text(
            encoding="utf-8"
        )
    )
    raw["schema_version"] = "1.0"
    input_path = tmp_path / "unsupported-schema.json"
    output_path = tmp_path / "report.json"
    input_path.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported schema_version '1.0'; expected '1.2.0'"):
        generate_report(input_path, output_path)

    assert not output_path.exists()


def test_generate_report_accepts_schema_12(tmp_path):
    raw = json.loads(
        (EXAMPLES / "sample_all_relationship_types(1.2.0).json").read_text(
            encoding="utf-8"
        )
    )
    input_path = tmp_path / "supported-schema.json"
    output_path = tmp_path / "report.json"
    input_path.write_text(json.dumps(raw), encoding="utf-8")

    report = generate_report(input_path, output_path)

    assert output_path.exists()
    assert report["report_version"] == "1.2"

import json
from pathlib import Path

import security_engine_adapter as adapter_module

from schemas import ExternalContextRequest
from pipeline import AnalysisPipeline

from security_engine_adapter import (
    SecurityEngineAdapter,
    build_reported_context,
)


def test_real_security_engine_pipeline():

    sample_path = (
        Path(__file__).resolve().parent.parent
        / "security-engine"
        / "security_engine"
        / "examples"
        / "sample_all_relationship_types(1.2.0).json"
    )

    analysis_data = json.loads(
        sample_path.read_text(encoding="utf-8")
    )

    pipeline = AnalysisPipeline(
        analyzer=lambda source_code: analysis_data,
        security_engine=SecurityEngineAdapter(),
        security_llm=lambda report: report,
    )

    report = pipeline.run("Integration test")

    assert report.findings_count == 12
    assert len(report.findings) == 12
    assert report.report_version == "1.2"
    assert report.analysis_complete is False
    assert report.coverage_status == "NOT_MEASURED"


def test_external_context_is_converted_to_reported():

    external_context = ExternalContextRequest.model_validate({
        "impact": {
            "confidentiality_impact": "HIGH",
            "integrity_impact": "MODERATE",
        },
        "exploitability": {
            "validation_evidence": "LIMITED_INDICATORS",
        },
        "exposure": {
            "public_accessibility": "EXTERNALLY_ACCESSIBLE",
        },
    })

    context = build_reported_context(external_context)

    # Impact assertions
    value = context.impact.confidentiality_impact

    assert value.value == "HIGH"
    assert value.status == "REPORTED"
    assert value.provenance == "USER_ASSERTION"
    assert value.evidence == []

    assert context.impact.integrity_impact.value == "MODERATE"
    assert context.impact.integrity_impact.status == "REPORTED"

    # Exploitability assertions
    value = context.exploitability.validation_evidence

    assert value.value == "LIMITED_INDICATORS"
    assert value.status == "REPORTED"
    assert value.provenance == "USER_ASSERTION"
    assert value.evidence == []

    # Exposure assertions
    value = context.exposure.public_accessibility

    assert value.value == "EXTERNALLY_ACCESSIBLE"
    assert value.status == "REPORTED"
    assert value.provenance == "USER_ASSERTION"
    assert value.evidence == []

    # Unprovided fields must remain UNKNOWN
    assert context.impact.data_classification.status == "UNKNOWN"
    assert context.impact.business_criticality.status == "UNKNOWN"


def test_external_context_reaches_real_security_engine(monkeypatch):

    sample_path = (
        Path(__file__).resolve().parent.parent
        / "security-engine"
        / "security_engine"
        / "examples"
        / "sample_all_relationship_types(1.2.0).json"
    )

    analysis_data = json.loads(
        sample_path.read_text(encoding="utf-8")
    )

    external_context = ExternalContextRequest.model_validate({
        "impact": {
            "confidentiality_impact": "HIGH",
        },
        "exploitability": {
            "validation_evidence": "LIMITED_INDICATORS",
        },
        "exposure": {
            "public_accessibility": "EXTERNALLY_ACCESSIBLE",
        },
    })

    original_engine = adapter_module.run_security_graph_detailed

    captured = {}

    def engine_spy(graph, external_context=None):

        captured["graph"] = graph
        captured["external_context"] = external_context

        return original_engine(
            graph,
            external_context=external_context,
        )

    monkeypatch.setattr(
        adapter_module,
        "run_security_graph_detailed",
        engine_spy,
    )

    pipeline = AnalysisPipeline(
        analyzer=lambda source_code: analysis_data,
        security_engine=SecurityEngineAdapter(),
        security_llm=lambda report: report,
    )

    report = pipeline.run(
        "Integration test",
        external_context=external_context,
    )

    received_context = captured["external_context"]

    assert received_context is not None

    value = received_context.impact.confidentiality_impact

    assert value.value == "HIGH"
    assert value.status == "REPORTED"
    assert value.provenance == "USER_ASSERTION"
    assert value.evidence == []

    assert report.findings_count == 12
    assert len(report.findings) == 12
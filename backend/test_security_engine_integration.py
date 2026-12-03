
import json
from pathlib import Path

from pipeline import AnalysisPipeline
from security_engine_adapter import SecurityEngineAdapter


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
 
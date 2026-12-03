import json
from pathlib import Path

from security_engine.run_analysis import generate_report


def test_cli_generates_json_report_from_schema_12_sample(tmp_path):
    examples = Path(__file__).resolve().parents[1] / "examples"
    source = examples / "sample_all_relationship_types(1.2.0).json"
    destination = tmp_path / "reports" / "sample-report.json"

    report = generate_report(source, destination)

    assert destination.is_file()
    serialized = json.loads(destination.read_text(encoding="utf-8"))
    assert serialized == report
    assert report["report_version"] == "1.2"
    assert report["findings_count"] == len(report["findings"])
    assert report["coverage_status"] == "NOT_MEASURED"
    limitations = report["limitations"]
    assert any("not necessarily a unique vulnerability" in item for item in limitations)
    assert any("NOT_SUPPORTED and NOT_RUN" in item for item in limitations)
    assert any("null severity or risk_score" in item for item in limitations)
    assert any("UNMAPPED MITRE result" in item for item in limitations)

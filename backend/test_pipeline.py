import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from pipeline import AnalysisPipeline, PipelineError
from schemas import ReportSchema


@pytest.fixture
def sample_report():
    file = (
        Path(__file__).parent
        / "samples"
        / "devops_agent_final_report.json"
    )

    return json.loads(
        file.read_text(encoding="utf-8-sig")
    )


def test_pipeline_success(sample_report):
    source_code = "print('Hello')"

    analysis = {"nodes": [], "relationships": []}
    findings = {"findings": []}

    analyzer = Mock(return_value=analysis)
    engine = Mock(return_value=findings)
    llm = Mock(return_value=sample_report)

    pipeline = AnalysisPipeline(analyzer, engine, llm)

    report = pipeline.run(source_code)

    analyzer.assert_called_once_with(source_code)
    engine.assert_called_once_with(analysis)
    llm.assert_called_once_with(findings)

    assert isinstance(report, ReportSchema)
    assert report.findings_count == sample_report["findings_count"]


@pytest.mark.parametrize(
    "stage",
    ["static_analyzer", "security_engine", "security_llm"]
)
def test_pipeline_stage_failure(stage, sample_report):
    analyzer = Mock(return_value={})
    engine = Mock(return_value={})
    llm = Mock(return_value=sample_report)

    stages = {
        "static_analyzer": analyzer,
        "security_engine": engine,
        "security_llm": llm
    }

    stages[stage].side_effect = RuntimeError("Test failure")

    pipeline = AnalysisPipeline(analyzer, engine, llm)

    with pytest.raises(PipelineError) as exc:
        pipeline.run("test code")

    assert exc.value.stage == stage

    if stage == "static_analyzer":
        engine.assert_not_called()
        llm.assert_not_called()

    elif stage == "security_engine":
        llm.assert_not_called()


def test_pipeline_invalid_report():
    analyzer = Mock(return_value={})
    engine = Mock(return_value={})
    llm = Mock(return_value={})

    pipeline = AnalysisPipeline(analyzer, engine, llm)

    with pytest.raises(PipelineError) as exc:
        pipeline.run("test code")

    assert exc.value.stage == "report_validation"
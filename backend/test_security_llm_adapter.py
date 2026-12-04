
import json
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from security_llm_adapter import SecurityLLMAdapter


@pytest.fixture
def sample_report():
    path = (
        Path(__file__).parent
        / "samples"
        / "devops_agent_final_report.json"
    )

    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def mock_services():
    explanation = {
        "explanation": "Test vulnerability explanation.",
        "attack_scenario": "Test attack scenario.",
        "mitigation": "Apply least privilege.",
        "owasp_mapping": "LLM01"
    }

    build_prompt = Mock(
        return_value=("System prompt", "User prompt")
    )

    call_llm = Mock(
        return_value=json.dumps(explanation)
    )

    parse_response = Mock(
        side_effect=json.loads
    )

    return build_prompt, call_llm, parse_response


def test_successful_enrichment(sample_report, mock_services):
    adapter = SecurityLLMAdapter(*mock_services)

    result = adapter(sample_report)

    assert result["findings_count"] > 0
    assert result["findings_count"] == sample_report["findings_count"]

    for finding in result["findings"]:
        assert "ai_explanation" in finding
        assert finding["ai_explanation"]["mitigation"] == (
            "Apply least privilege."
        )

    for service in mock_services:
        assert service.call_count == result["findings_count"]


def test_original_report_unchanged(sample_report, mock_services):
    original = deepcopy(sample_report)

    adapter = SecurityLLMAdapter(*mock_services)
    adapter(sample_report)

    assert sample_report == original


def test_empty_findings(sample_report, mock_services):
    sample_report["findings"] = []
    sample_report["findings_count"] = 0

    adapter = SecurityLLMAdapter(*mock_services)

    result = adapter(sample_report)

    assert result["findings"] == []
    assert result["findings_count"] == 0

    for service in mock_services:
        service.assert_not_called()


def test_invalid_llm_response(sample_report, mock_services):
    mock_services[1].return_value = json.dumps({
        "explanation": "Incomplete response"
    })

    adapter = SecurityLLMAdapter(*mock_services)

    with pytest.raises(ValidationError):
        adapter(sample_report)


def test_llm_failure(sample_report, mock_services):
    mock_services[1].side_effect = RuntimeError(
        "LLM service unavailable"
    )

    adapter = SecurityLLMAdapter(*mock_services)

    with pytest.raises(RuntimeError):
        adapter(sample_report)


def test_parser_fallback_rejected(sample_report, mock_services):
    mock_services[2].side_effect = None
    mock_services[2].return_value = {
        "explanation": "Failed to parse explanation.",
        "attack_scenario": "Failed to parse scenario.",
        "mitigation": "Failed to parse mitigation.",
        "owasp_mapping": "Unknown"
    }

    adapter = SecurityLLMAdapter(*mock_services)

    with pytest.raises(ValidationError):
        adapter(sample_report)


def test_empty_response_rejected(sample_report, mock_services):
    mock_services[2].side_effect = None
    mock_services[2].return_value = {
        "explanation": "   ",
        "attack_scenario": "Test scenario",
        "mitigation": "Apply least privilege",
        "owasp_mapping": "LLM01"
    }

    adapter = SecurityLLMAdapter(*mock_services)

    with pytest.raises(ValidationError):
        adapter(sample_report) 
import json
from pathlib import Path

from security_engine.engine import run_security_engine
from security_engine.models.models import AgentAnalysis


BASE = Path(__file__).resolve().parents[1]


def load_agent(filename):
    data = json.loads(
        (BASE / "examples" / filename).read_text(
            encoding="utf-8"
        )
    )

    return AgentAnalysis.model_validate(data)


def test_security_engine_data_exfiltration():
    analysis = load_agent("vulnerable_agent.json")

    findings = run_security_engine(analysis)

    finding_types = [finding.type for finding in findings]

    assert "DATA_EXFILTRATION" in finding_types


def test_security_engine_prompt_injection():
    analysis = load_agent("prompt_injection_agent.json")

    findings = run_security_engine(analysis)

    finding_types = [finding.type for finding in findings]

    assert "PROMPT_INJECTION" in finding_types


def test_security_engine_excessive_agency():
    analysis = load_agent("excessive_agency_agent.json")

    findings = run_security_engine(analysis)

    finding_types = [finding.type for finding in findings]

    assert "EXCESSIVE_AGENCY" in finding_types


def test_security_engine_tool_misuse():
    analysis = load_agent("tool_misuse_agent.json")

    findings = run_security_engine(analysis)

    finding_types = [finding.type for finding in findings]

    assert "TOOL_MISUSE" in finding_types


def test_security_engine_secure_agent():
    analysis = load_agent("secure_agent.json")

    findings = run_security_engine(analysis)

    assert findings == []

def test_security_engine_multiple_findings():
    analysis = load_agent("tool_misuse_agent.json")

    findings = run_security_engine(analysis)

    finding_types = {
        finding.type
        for finding in findings
    }

    assert "PROMPT_INJECTION" in finding_types
    assert "EXCESSIVE_AGENCY" in finding_types
    assert "TOOL_MISUSE" in finding_types

    assert len(findings) == 3

from security_engine.graph.attack_path_correlation import correlate_findings

def test_security_engine_to_attack_path_correlation():
    analysis = load_agent("tool_misuse_agent.json")

    findings = run_security_engine(analysis)
    correlated = correlate_findings(findings)

    assert len(findings) == 3
    assert len(correlated) >= 1

    all_correlated_finding_ids = [
        finding_id
        for path in correlated
        for finding_id in path.finding_ids
    ]

    assert set(all_correlated_finding_ids) == {
        finding.finding_id
        for finding in findings
    }



def test_engine_centrally_assesses_each_finding_without_static_fallbacks():
    analysis = load_agent("tool_misuse_agent.json")

    findings = run_security_engine(analysis)

    assert len(findings) == 3
    for finding in findings:
        assert finding.risk_assessment is not None
        assert finding.risk_assessment.status == "INSUFFICIENT_DATA"
        assert finding.risk_score is None
        assert finding.severity is None


def test_engine_preserves_detection_when_risk_context_is_missing():
    analysis = load_agent("prompt_injection_agent.json")

    findings = run_security_engine(analysis)

    prompt_findings = [f for f in findings if f.type == "PROMPT_INJECTION"]
    assert len(prompt_findings) == 1
    finding = prompt_findings[0]
    assert finding.risk_assessment is not None
    assert finding.risk_assessment.status == "INSUFFICIENT_DATA"
    assert finding.risk_score is None
    assert finding.severity is None

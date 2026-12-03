import json
import pytest
from pathlib import Path

from security_engine.graph.graph_builder import build_security_graph
from security_engine.models.models import AgentAnalysis
from security_engine.rules.identity_privilege import (
    detect_identity_privilege_abuse,
)

from security_engine.rules.identity_privilege import (
    detect_identity_privilege_abuse,
    analyze_identity_privilege_abuse,
)

BASE = Path(__file__).resolve().parents[1]


def load_agent(filename):
    data = json.loads(
        (BASE / "examples" / filename).read_text(
            encoding="utf-8"
        )
    )
    return AgentAnalysis.model_validate(data)


def test_identity_privilege_abuse_detected():
    analysis = load_agent(
        "identity_privilege_agent.json"
    )

    graph = build_security_graph(analysis)

    findings = detect_identity_privilege_abuse(graph)

    assert len(findings) == 1

    assert findings[0].type == (
        "IDENTITY_PRIVILEGE_ABUSE"
    )

    assert findings[0].severity is None
    assert findings[0].risk_score is None
    assert findings[0].risk_assessment is None

    assert findings[0].attack_path == [
        "llm",
        "service_identity",
        "database",
    ]


def test_secure_identity_privilege_not_detected():
    analysis = load_agent(
        "secure_identity_privilege_agent.json"
    )

    graph = build_security_graph(analysis)

    findings = detect_identity_privilege_abuse(graph)

    assert findings == []

@pytest.mark.parametrize(
    "privilege_level",
    ["LOW", "MEDIUM", "UNKNOWN", None, "ADMIN"],
)
def test_unsupported_privilege_levels_not_detected(
    privilege_level,
):
    data = json.loads(
        (
            BASE
            / "examples"
            / "identity_privilege_agent.json"
        ).read_text(encoding="utf-8")
    )

    for node in data["nodes"]:
        if node["id"] == "service_identity":
            node["privilege_level"] = privilege_level

    analysis = AgentAnalysis.model_validate(data)
    graph = build_security_graph(analysis)

    findings = detect_identity_privilege_abuse(graph)

    assert findings == []

@pytest.mark.parametrize(
    "privilege_level",
    ["LOW", "MEDIUM", "UNKNOWN", None, "ADMIN"],
)

def test_unsupported_privilege_levels_not_detected(
    privilege_level,
):
    data = json.loads(
        (
            BASE
            / "examples"
            / "identity_privilege_agent.json"
        ).read_text(encoding="utf-8")
    )

    for node in data["nodes"]:
        if node["id"] == "service_identity":
            node["privilege_level"] = privilege_level

    analysis = AgentAnalysis.model_validate(data)
    graph = build_security_graph(analysis)

    findings = detect_identity_privilege_abuse(graph)

    assert findings == []

def test_analyzer_1_2_0_without_identity_nodes_reports_incomplete():
    analysis = load_agent(
        "sample_all_relationship_types(1.2.0).json"
    )

    graph = build_security_graph(analysis)

    result = analyze_identity_privilege_abuse(graph)

    assert result.findings == []

    assert result.complete is False

    assert "does not define IDENTITY nodes" in result.reason

def test_schema_1_2_identity_node_does_not_enable_unsupported_rule():
    """Identity node presence alone cannot define missing 1.2.0 semantics."""
    data = {
        "schema_version": "1.2.0",
        "agent": {"name": "identity-test"},
        "nodes": [
            {"id": "llm", "name": "LLM", "type": "LLM"},
            {
                "id": "identity",
                "name": "High privilege identity",
                "type": "IDENTITY",
                "privilege_level": "HIGH",
            },
            {
                "id": "resource",
                "name": "Sensitive resource",
                "type": "SENSITIVE_RESOURCE",
            },
        ],
        "relationships": [
            {"source": "llm", "target": "identity", "type": "UNKNOWN"},
            {"source": "identity", "target": "resource", "type": "UNKNOWN"},
        ],
    }

    analysis = AgentAnalysis.model_validate(data)
    graph = build_security_graph(analysis)
    result = analyze_identity_privilege_abuse(graph)

    assert result.findings == []
    assert result.complete is False
    assert result.applicability == "NOT_SUPPORTED"
    assert result.execution_status == "NOT_RUN"
    assert "does not define IDENTITY nodes" in result.reason

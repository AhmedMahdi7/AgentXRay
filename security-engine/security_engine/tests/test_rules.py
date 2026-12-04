import json
import networkx as nx
from pathlib import Path

from security_engine.rules.identity_privilege import (
    detect_identity_privilege_abuse,
)
from security_engine.rules.tool_misuse import detect_tool_misuse
from security_engine.models.models import AgentAnalysis
from security_engine.graph.graph_builder import build_security_graph
from security_engine.rules.data_exfiltration import detect_data_exfiltration
from security_engine.rules.prompt_injection import detect_prompt_injection
from security_engine.rules.excessive_agency import detect_excessive_agency

def test_detect_data_exfiltration():
    file_path = (
        Path(__file__).parent.parent
        / "examples"
        / "vulnerable_agent.json"
    )

    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    analysis = AgentAnalysis.model_validate(data)

    graph = build_security_graph(analysis)

    findings = detect_data_exfiltration(graph)

    assert len(findings) == 1

    assert findings[0].type == "DATA_EXFILTRATION"

    assert findings[0].finding_id == "EXFIL-001"

    assert findings[0].severity is None

    assert findings[0].risk_score is None

    assert findings[0].risk_assessment is None

    assert findings[0].attack_path == [
    "email",
    "llm",
    "db",
    "send"
 ]

    assert findings[0].reason != ""

def test_secure_agent_has_no_data_exfiltration():
    file_path = (
        Path(__file__).parent.parent
        / "examples"
        / "secure_agent.json"
    )

    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    analysis = AgentAnalysis.model_validate(data)

    graph = build_security_graph(analysis)

    findings = detect_data_exfiltration(graph)

    assert findings == []

def test_prompt_injection_detection():
    file_path = (
        Path(__file__).parent.parent
        / "examples"
        / "prompt_injection_agent.json"
    )

    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    analysis = AgentAnalysis.model_validate(data)

    graph = build_security_graph(analysis)

    findings = detect_prompt_injection(graph)

    assert len(findings) == 1

    assert findings[0].type == "PROMPT_INJECTION"
    assert findings[0].finding_id == "PROMPT-001"
    assert findings[0].severity is None
    assert findings[0].risk_score is None
    assert findings[0].risk_assessment is None

    assert findings[0].attack_path == [
        "email",
        "llm",
        "delete"
    ]

    assert findings[0].reason != ""


def test_secure_agent_has_no_prompt_injection():
    file_path = (
        Path(__file__).parent.parent
        / "examples"
        / "secure_prompt_injection_agent.json"
    )

    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    analysis = AgentAnalysis.model_validate(data)

    graph = build_security_graph(analysis)

    findings = detect_prompt_injection(graph)

    assert findings == []


def test_excessive_agency_detection():
    file_path = (
        Path(__file__).parent.parent
        / "examples"
        / "excessive_agency_agent.json"
    )

    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    analysis = AgentAnalysis.model_validate(data)

    graph = build_security_graph(analysis)

    findings = detect_excessive_agency(graph)

    assert len(findings) == 1

    assert findings[0].type == "EXCESSIVE_AGENCY"
    assert findings[0].finding_id == "AGENCY-001"
    assert findings[0].severity is None
    assert findings[0].risk_score is None
    assert findings[0].risk_assessment is None

    assert findings[0].attack_path == [
        "llm",
        "delete"
    ]

    assert findings[0].reason != ""

def test_secure_agent_has_no_excessive_agency():
    file_path = (
        Path(__file__).parent.parent
        / "examples"
        / "secure_excessive_agency_agent.json"
    )

    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    analysis = AgentAnalysis.model_validate(data)

    graph = build_security_graph(analysis)

    findings = detect_excessive_agency(graph)

    assert len(findings) == 1
    assert findings[0].type == "EXCESSIVE_AGENCY"
    assert "enforcement and rejection behavior are not verified" in findings[0].reason

def test_prompt_injection_rejects_path_with_wrong_node_order():
    graph = nx.DiGraph()

    graph.add_node("input", type="UNTRUSTED_SOURCE")
    graph.add_node("tool", type="PRIVILEGED_TOOL")
    graph.add_node("llm", type="LLM")

    graph.add_edges_from([
        ("input", "tool"),
        ("tool", "llm"),
    ])

    findings = detect_prompt_injection(graph)

    assert findings == []

def test_excessive_agency_ignores_path_with_human_approval():
    graph = nx.DiGraph()

    graph.add_node("llm", type="LLM")
    graph.add_node("approval", type="HUMAN_APPROVAL")
    graph.add_node("tool", type="PRIVILEGED_TOOL")

    graph.add_edge("llm", "approval")

    graph.add_edge(
    "approval",
    "tool",
    type="APPROVAL_GATE",
    )

    findings = detect_excessive_agency(graph)

    assert len(findings) == 1
    assert findings[0].type == "EXCESSIVE_AGENCY"
    assert "enforcement and rejection behavior are not verified" in findings[0].reason

def test_excessive_agency_detects_alternative_path_bypassing_approval():
    graph = nx.DiGraph()

    graph.add_node("llm", type="LLM")
    graph.add_node("approval", type="HUMAN_APPROVAL")
    graph.add_node("tool", type="PRIVILEGED_TOOL")

    graph.add_edge("llm", "approval")

    graph.add_edge(
    "approval",
    "tool",
    type="APPROVAL_GATE",
)

    graph.add_edge("llm", "tool")

    findings = detect_excessive_agency(graph)

    assert len(findings) == 2

    approval_finding = next(
        finding for finding in findings
        if finding.attack_path == ["llm", "approval", "tool"]
    )

    bypass_finding = next(
        finding for finding in findings
        if finding.attack_path == ["llm", "tool"]
    )

    assert "enforcement and rejection behavior are not verified" in approval_finding.reason

    assert "without an analyzer-recognized APPROVAL_GATE" in bypass_finding.reason
    assert findings[0].type == "EXCESSIVE_AGENCY"
    assert {
    tuple(finding.attack_path)
    for finding in findings
    } == {
    ("llm", "approval", "tool"),
    ("llm", "tool"),
}
def test_tool_misuse_detects_correct_attack_path():
    graph = nx.DiGraph()

    graph.add_node("input", type="UNTRUSTED_SOURCE")
    graph.add_node("llm", type="LLM")
    graph.add_node("tool", type="PRIVILEGED_TOOL")
    graph.add_node("external", type="EXTERNAL_SINK")

    graph.add_edge("input", "llm", type="DATA_FLOW")
    graph.add_edge("llm", "tool", type="TOOL_INVOCATION")
    graph.add_edge("tool", "external", type="DATA_FLOW")

    findings = detect_tool_misuse(graph)

    assert len(findings) == 1
    assert findings[0].type == "TOOL_MISUSE"
    assert findings[0].attack_path == [
        "input",
        "llm",
        "tool",
        "external",
    ]

def test_tool_misuse_rejects_wrong_node_order():
    graph = nx.DiGraph()

    graph.add_node("input", type="UNTRUSTED_SOURCE")
    graph.add_node("tool", type="PRIVILEGED_TOOL")
    graph.add_node("llm", type="LLM")
    graph.add_node("external", type="EXTERNAL_SINK")

    graph.add_edges_from([
        ("input", "tool"),
        ("tool", "llm"),
        ("llm", "external"),
    ])

    findings = detect_tool_misuse(graph)

    assert findings == []

def test_identity_privilege_abuse_ignores_low_privilege_identity():
    graph = nx.DiGraph()

    graph.add_node("llm", type="LLM")
    graph.add_node(
        "identity",
        type="IDENTITY",
        privilege_level="LOW",
    )
    graph.add_node(
        "database",
        type="SENSITIVE_RESOURCE",
    )

    graph.add_edges_from([
        ("llm", "identity"),
        ("identity", "database"),
    ])

    findings = detect_identity_privilege_abuse(graph)

    assert findings == []

def test_data_exfiltration_rejects_path_without_sensitive_resource():
    graph = nx.DiGraph()

    graph.add_node("input", type="UNTRUSTED_SOURCE")
    graph.add_node("llm", type="LLM")
    graph.add_node("external", type="EXTERNAL_SINK")

    graph.add_edges_from([
        ("input", "llm"),
        ("llm", "external"),
    ])

    findings = detect_data_exfiltration(graph)

    assert findings == []

def _build_exfiltration_test_graph(edge_types):
    graph = nx.DiGraph()

    graph.add_node("input", type="UNTRUSTED_SOURCE")
    graph.add_node("llm", type="LLM")
    graph.add_node("tool", type="PRIVILEGED_TOOL")
    graph.add_node("db", type="SENSITIVE_RESOURCE")
    graph.add_node("sink", type="EXTERNAL_SINK")

    edges = [
        ("input", "llm"),
        ("llm", "tool"),
        ("tool", "db"),
        ("db", "sink"),
    ]

    for (source, target), relationship_type in zip(edges, edge_types):
        graph.add_edge(source, target, type=relationship_type)

    return graph


def test_data_exfiltration_rejects_control_flow_only():
    graph = _build_exfiltration_test_graph([
        "CONTROL_FLOW",
        "CONTROL_FLOW",
        "CONTROL_FLOW",
        "CONTROL_FLOW",
    ])

    assert detect_data_exfiltration(graph) == []


def test_data_exfiltration_rejects_unknown_relationship():
    graph = _build_exfiltration_test_graph([
        "DATA_FLOW",
        "TOOL_INVOCATION",
        "UNKNOWN",
        "DATA_FLOW",
    ])

    assert detect_data_exfiltration(graph) == []


def test_data_exfiltration_accepts_supported_mixed_path():
    graph = _build_exfiltration_test_graph([
        "DATA_FLOW",
        "TOOL_INVOCATION",
        "RESOURCE_ACCESS",
        "DATA_FLOW",
    ])

    findings = detect_data_exfiltration(graph)

    assert len(findings) == 1
    assert findings[0].type == "DATA_EXFILTRATION"


def test_data_exfiltration_rejects_path_without_data_flow():
    graph = _build_exfiltration_test_graph([
        "CONTROL_FLOW",
        "TOOL_INVOCATION",
        "RESOURCE_ACCESS",
        "CONTROL_FLOW",
    ])

    assert detect_data_exfiltration(graph) == []

def test_excessive_agency_recognizes_gate_attached_to_target_tool():
    graph = nx.DiGraph()

    graph.add_node("llm", type="LLM")
    graph.add_node("tool", type="PRIVILEGED_TOOL")
    graph.add_node("approval", type="HUMAN_APPROVAL")

    # The LLM invocation path and the approval control are separate edges.
    # This matches the Schema 1.2.0 relationship model.
    graph.add_edge("llm", "tool", type="TOOL_INVOCATION")
    graph.add_edge("approval", "tool", type="APPROVAL_GATE")
    graph.graph["schema_version"] = "1.2.0"

    findings = detect_excessive_agency(graph)

    assert len(findings) == 1
    assert findings[0].attack_path == ["llm", "tool"]
    assert "APPROVAL_GATE relationship from a HUMAN_APPROVAL" in findings[0].reason
    assert "enforcement and rejection behavior are not verified" in findings[0].reason


def test_excessive_agency_does_not_use_gate_attached_to_different_tool():
    graph = nx.DiGraph()

    graph.add_node("llm", type="LLM")
    graph.add_node("tool", type="PRIVILEGED_TOOL")
    graph.add_node("other_tool", type="PRIVILEGED_TOOL")
    graph.add_node("approval", type="HUMAN_APPROVAL")

    graph.add_edge("llm", "tool", type="TOOL_INVOCATION")
    graph.add_edge("approval", "other_tool", type="APPROVAL_GATE")
    graph.graph["schema_version"] = "1.2.0"

    findings = detect_excessive_agency(graph)

    assert len(findings) == 1
    assert "without an analyzer-recognized APPROVAL_GATE" in findings[0].reason

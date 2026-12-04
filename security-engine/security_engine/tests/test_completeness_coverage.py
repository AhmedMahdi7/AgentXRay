import networkx as nx

from security_engine.engine import run_security_engine_detailed
from security_engine.models.models import Agent, AgentAnalysis
from security_engine.rules.identity_privilege import analyze_identity_privilege_abuse
from security_engine.graph.path_analyzer import find_paths_with_status


def test_identity_rule_reports_not_supported_separately_from_execution_incomplete():
    graph = nx.DiGraph()
    graph.add_node("llm", type="LLM")
    graph.add_node("resource", type="SENSITIVE_RESOURCE")
    graph.add_edge("llm", "resource")

    result = analyze_identity_privilege_abuse(graph)

    assert result.applicability == "NOT_SUPPORTED"
    assert result.execution_status == "NOT_RUN"
    assert result.complete is False
    assert result.findings == []


def test_path_limit_is_reported_as_incomplete_execution_not_not_supported():
    graph = nx.DiGraph()
    graph.add_node("src", type="UNTRUSTED_SOURCE")
    graph.add_node("sink1", type="EXTERNAL_SINK")
    graph.add_node("sink2", type="EXTERNAL_SINK")
    graph.add_edge("src", "sink1")
    graph.add_edge("src", "sink2")

    result = find_paths_with_status(
        graph,
        source_type="UNTRUSTED_SOURCE",
        target_type="EXTERNAL_SINK",
        max_paths=1,
    )

    assert result.complete is False
    assert result.reason == "PATH_LIMIT"


def test_detection_coverage_is_explicitly_not_measured_without_benchmark():
    analysis = AgentAnalysis(
        schema_version="1.2.0",
        agent=Agent(name="minimal-agent"),
        nodes=[],
        relationships=[],
    )

    result = run_security_engine_detailed(analysis)

    assert result.coverage_status == "NOT_MEASURED"
    assert "IDENTITY_PRIVILEGE_ABUSE" in result.rules
    assert result.rules["IDENTITY_PRIVILEGE_ABUSE"].applicability == "NOT_SUPPORTED"
    assert result.rules["IDENTITY_PRIVILEGE_ABUSE"].execution_status == "NOT_RUN"
    assert result.complete is False

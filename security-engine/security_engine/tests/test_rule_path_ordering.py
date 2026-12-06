"""Regression tests for rule path ordering and stable finding comparison."""
import security_engine.rules.prompt_injection as prompt_rule

from security_engine.graph.path_analyzer import PathSearchResult

import networkx as nx

import security_engine.engine as security_engine_module

from security_engine.graph.control_impact import compare_findings

from security_engine.models.models import (
    Finding,
    RuleAnalysisResult,
)

from security_engine.rules.data_exfiltration import (
    detect_data_exfiltration,
)

from security_engine.rules.identity_privilege import (
    detect_identity_privilege_abuse,
)

from security_engine.rules.prompt_injection import (
    detect_prompt_injection,
)

from security_engine.rules.tool_misuse import (
    detect_tool_misuse,
)
import security_engine.rules.tool_misuse as tool_rule
from security_engine.graph.path_analyzer import PathSearchResult

def _graph(nodes, edges):
    graph = nx.DiGraph()
    for node_id, node_type, *rest in nodes:
        attrs = {"type": node_type}
        if rest:
            attrs["privilege_level"] = rest[0]
        graph.add_node(node_id, **attrs)
    graph.add_edges_from(edges)
    return graph


def test_data_exfiltration_rejects_sensitive_resource_before_llm():
    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("database", "SENSITIVE_RESOURCE"),
            ("llm", "LLM"),
            ("external", "EXTERNAL_SINK"),
        ],

        [
    ("input", "database", {"type": "RESOURCE_ACCESS"}),
    ("database", "llm", {"type": "DATA_FLOW"}),
    ("llm", "external", {"type": "DATA_FLOW"}),
],
    )

    assert detect_data_exfiltration(graph) == []


def test_data_exfiltration_detects_correct_attack_path():
    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("llm", "LLM"),
            ("database", "SENSITIVE_RESOURCE"),
            ("external", "EXTERNAL_SINK"),
        ],

        [
            ("input", "llm", {"type": "DATA_FLOW"}),
            ("llm", "database", {"type": "RESOURCE_ACCESS"}),
            ("database", "external", {"type": "DATA_FLOW"}),
        ],
    )

    findings = detect_data_exfiltration(graph)

    assert len(findings) == 1
    assert findings[0].type == "DATA_EXFILTRATION"
    assert findings[0].attack_path == [
        "input",
        "llm",
        "database",
        "external",
    ]




def test_tool_misuse_rejects_privileged_tool_before_llm():
    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("tool", "PRIVILEGED_TOOL"),
            ("llm", "LLM"),
            ("external", "EXTERNAL_SINK"),
        ],
        [("input", "tool"), ("tool", "llm"), ("llm", "external")],
    )

    assert detect_tool_misuse(graph) == []

def test_tool_misuse_rejects_disconnected_nodes():
    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("llm", "LLM"),
            ("tool", "PRIVILEGED_TOOL"),
            ("external", "EXTERNAL_SINK"),
        ],
        [],
    )

    findings = detect_tool_misuse(graph)

    assert findings == []

def test_tool_misuse_preserves_incomplete_search_status(monkeypatch):
    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("llm", "LLM"),
            ("tool", "PRIVILEGED_TOOL"),
            ("external", "EXTERNAL_SINK"),
        ],
        [
            ("input", "llm", {"type": "DATA_FLOW"}),
            ("llm", "tool", {"type": "TOOL_INVOCATION"}),
            ("tool", "external", {"type": "DATA_FLOW"}),
        ],
    )

    monkeypatch.setattr(
        tool_rule,
        "find_paths_with_status",
        lambda *args, **kwargs: PathSearchResult(
            paths=[["input", "llm", "tool", "external"]],
            complete=False,
            reason="PATH_LIMIT",
        ),
    )

    result = tool_rule.analyze_tool_misuse(graph)

    assert len(result.findings) == 1
    assert result.complete is False
    assert result.reason == "PATH_LIMIT"

def test_identity_rule_detects_high_privilege_identity_after_low_identity():
    graph = _graph(
        [
            ("llm", "LLM"),
            ("identity_low", "IDENTITY", "LOW"),
            ("identity_high", "IDENTITY", "HIGH"),
            ("database", "SENSITIVE_RESOURCE"),
        ],
        [
            ("llm", "identity_low"),
            ("identity_low", "identity_high"),
            ("identity_high", "database"),
        ],
    )

    findings = detect_identity_privilege_abuse(graph)
    assert len(findings) == 1
    assert findings[0].type == "IDENTITY_PRIVILEGE_ABUSE"
    assert findings[0].attack_path == ["llm", "identity_low", "identity_high", "database"]


def test_compare_findings_uses_type_and_path_not_transient_id():
    before = [
        Finding(
            finding_id="EXFIL-001",
            type="DATA_EXFILTRATION",
            severity="MEDIUM",
            risk_score=48.0,
            attack_path=["input", "llm", "database", "external"],
            reason="Before",
        )
    ]
    after = [
        Finding(
            finding_id="EXFIL-002",
            type="DATA_EXFILTRATION",
            severity="MEDIUM",
            risk_score=48.0,
            attack_path=["input", "llm", "database", "external"],
            reason="After ID shifted due to enumeration",
        )
    ]

    result = compare_findings(before, after)
    assert result["resolved_findings"] == 0
    assert result["remaining_findings"] == 1
    assert result["new_findings"] == 0
    assert result["risk_reduction"] == 0.0


def test_compare_findings_recognizes_changed_path_even_if_id_is_same():
    before = [
        Finding(
            finding_id="EXFIL-001",
            type="DATA_EXFILTRATION",
            severity="MEDIUM",
            risk_score=48.0,
            attack_path=["input", "llm", "database", "external"],
            reason="Old path",
        )
    ]
    after = [
        Finding(
            finding_id="EXFIL-001",
            type="DATA_EXFILTRATION",
            severity="MEDIUM",
            risk_score=48.0,
            attack_path=["input", "llm", "database2", "external"],
            reason="Different path reused same ID",
        )
    ]

    result = compare_findings(before, after)
    assert result["resolved_findings"] == 1
    assert result["remaining_findings"] == 0
    assert result["new_findings"] == 1

def test_contains_ordered_node_types_requires_repeated_type_twice():
    from security_engine.graph.path_analyzer import (
        contains_ordered_node_types,
    )

    graph = nx.DiGraph()

    graph.add_node("llm", type="LLM")
    graph.add_node("identity1", type="IDENTITY")
    graph.add_node("identity2", type="IDENTITY")
    graph.add_node("database", type="SENSITIVE_RESOURCE")

    path = ["llm", "identity1", "identity2", "database"]

    assert contains_ordered_node_types(
        graph,
        path,
        ["LLM", "IDENTITY", "IDENTITY", "SENSITIVE_RESOURCE"],
    )

def test_find_paths_with_status_respects_path_limit():
    from security_engine.graph.path_analyzer import find_paths_with_status

    graph = nx.DiGraph()

    graph.add_node("source", type="UNTRUSTED_SOURCE")
    graph.add_node("target", type="EXTERNAL_SINK")

    graph.add_edges_from([
        ("source", "a"),
        ("source", "b"),
        ("a", "target"),
        ("b", "target"),
    ])

    result = find_paths_with_status(
        graph,
        source_type="UNTRUSTED_SOURCE",
        target_type="EXTERNAL_SINK",
        max_paths=1,
    )

    assert len(result.paths) == 1
    assert result.complete is False
    assert result.reason == "PATH_LIMIT"


def test_find_paths_with_status_returns_complete_when_under_limit():
    from security_engine.graph.path_analyzer import find_paths_with_status

    graph = nx.DiGraph()

    graph.add_node("source", type="UNTRUSTED_SOURCE")
    graph.add_node("target", type="EXTERNAL_SINK")

    graph.add_edge("source", "target")

    result = find_paths_with_status(
        graph,
        source_type="UNTRUSTED_SOURCE",
        target_type="EXTERNAL_SINK",
        max_paths=10,
    )

    assert len(result.paths) == 1
    assert result.complete is True
    assert result.reason is None


def test_find_paths_with_status_respects_timeout(monkeypatch):
    import security_engine.graph.path_analyzer as path_analyzer

    graph = nx.DiGraph()
    graph.add_node("source", type="UNTRUSTED_SOURCE")
    graph.add_node("target", type="EXTERNAL_SINK")
    graph.add_edge("source", "target")

    ticks = iter([0.0, 2.0])

    monkeypatch.setattr(
        path_analyzer,
        "monotonic",
        lambda: next(ticks),
    )

    result = path_analyzer.find_paths_with_status(
        graph,
        source_type="UNTRUSTED_SOURCE",
        target_type="EXTERNAL_SINK",
        max_paths=100,
        timeout_seconds=1.0,
    )

    assert result.complete is False
    assert result.reason == "TIME_LIMIT"
    assert result.paths == []

def test_path_search_completes_when_count_equals_limit():
    from security_engine.graph.path_analyzer import find_paths_with_status

    graph = nx.DiGraph()
    graph.add_node("source", type="UNTRUSTED_SOURCE")
    graph.add_node("target", type="EXTERNAL_SINK")

    graph.add_edges_from([
        ("source", "a"),
        ("source", "b"),
        ("a", "target"),
        ("b", "target"),
    ])

    result = find_paths_with_status(
        graph,
        "UNTRUSTED_SOURCE",
        "EXTERNAL_SINK",
        max_paths=2,
    )

    assert len(result.paths) == 2
    assert result.complete is True


def test_path_search_is_partial_when_count_exceeds_limit():
    from security_engine.graph.path_analyzer import find_paths_with_status

    graph = nx.DiGraph()
    graph.add_node("source", type="UNTRUSTED_SOURCE")
    graph.add_node("target", type="EXTERNAL_SINK")

    graph.add_edges_from([
        ("source", "a"),
        ("source", "b"),
        ("a", "target"),
        ("b", "target"),
    ])

    result = find_paths_with_status(
        graph,
        "UNTRUSTED_SOURCE",
        "EXTERNAL_SINK",
        max_paths=1,
    )

    assert len(result.paths) == 1
    assert result.complete is False
    assert result.reason == "PATH_LIMIT"

def test_engine_reports_incomplete_when_one_rule_is_partial(monkeypatch):
    graph = _graph(
        [
            ("source", "UNTRUSTED_SOURCE"),
            ("llm", "LLM"),
            ("target", "PRIVILEGED_TOOL"),
        ],
        [
            ("source", "llm", {"type": "DATA_FLOW"}),
            ("llm", "target", {"type": "TOOL_INVOCATION"}),
        ],
    )

    monkeypatch.setattr(
        security_engine_module,
        "build_security_graph",
        lambda analysis: graph,
    )

    def make_result(rule_name, complete=True, reason=None):
        return RuleAnalysisResult(
            rule_name=rule_name,
            findings=[
                Finding(
                    finding_id=f"{rule_name}-001",
                    type=rule_name,
                    severity="MEDIUM",
                    risk_score=48.0,
                    attack_path=["source", "llm", "target"],
                    reason="Test finding",
                )
            ],
            complete=complete,
            reason=reason,
        )

    monkeypatch.setattr(
        security_engine_module,
        "analyze_prompt_injection",
        lambda graph: make_result("PROMPT_INJECTION"),
    )

    monkeypatch.setattr(
        security_engine_module,
        "analyze_data_exfiltration",
        lambda graph: make_result(
            "DATA_EXFILTRATION",
            complete=False,
            reason="PATH_LIMIT",
        ),
    )

    monkeypatch.setattr(
        security_engine_module,
        "analyze_excessive_agency",
        lambda graph: make_result("EXCESSIVE_AGENCY"),
    )

    monkeypatch.setattr(
        security_engine_module,
        "analyze_tool_misuse",
        lambda graph: make_result("TOOL_MISUSE"),
    )

    monkeypatch.setattr(
        security_engine_module,
        "analyze_identity_privilege_abuse",
        lambda graph: make_result("IDENTITY_PRIVILEGE_ABUSE"),
    )

    result = security_engine_module.run_security_engine_detailed(None)

    assert result.complete is False

    assert result.rules["DATA_EXFILTRATION"].complete is False
    assert result.rules["DATA_EXFILTRATION"].reason == "PATH_LIMIT"

    assert len(result.findings) == 5


def test_engine_reports_complete_when_all_rules_complete(monkeypatch):
    graph = nx.DiGraph()

    monkeypatch.setattr(
        security_engine_module,
        "build_security_graph",
        lambda analysis: graph,
    )

    rule_names = [
        "PROMPT_INJECTION",
        "DATA_EXFILTRATION",
        "EXCESSIVE_AGENCY",
        "TOOL_MISUSE",
        "IDENTITY_PRIVILEGE_ABUSE",
    ]

    def make_result(rule_name):
        return RuleAnalysisResult(
            rule_name=rule_name,
            findings=[],
            complete=True,
            reason=None,
        )

    analyzers = {
        "analyze_prompt_injection": "PROMPT_INJECTION",
        "analyze_data_exfiltration": "DATA_EXFILTRATION",
        "analyze_excessive_agency": "EXCESSIVE_AGENCY",
        "analyze_tool_misuse": "TOOL_MISUSE",
        "analyze_identity_privilege_abuse": "IDENTITY_PRIVILEGE_ABUSE",
    }

    for analyzer_name, rule_name in analyzers.items():
        monkeypatch.setattr(
            security_engine_module,
            analyzer_name,
            lambda graph, name=rule_name: make_result(name),
        )

    result = security_engine_module.run_security_engine_detailed(None)

    assert result.complete is True
    assert len(result.rules) == 5

    for rule_name in rule_names:
        assert result.rules[rule_name].complete is True

def test_prompt_injection_detects_correct_ordered_path():
    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("llm", "LLM"),
            ("tool", "PRIVILEGED_TOOL"),
        ],
        [
            ("input", "llm", {"type": "DATA_FLOW"}),
            ("llm", "tool", {"type": "TOOL_INVOCATION"}),
        ],
    )

    findings = detect_prompt_injection(graph)

    assert len(findings) == 1
    assert findings[0].type == "PROMPT_INJECTION"
    assert findings[0].attack_path == ["input", "llm", "tool"]
    assert "potentially influence an LLM" in findings[0].reason

def test_prompt_injection_rejects_untrusted_source_after_llm():
    graph = _graph(
        [
            ("llm", "LLM"),
            ("input", "UNTRUSTED_SOURCE"),
            ("tool", "PRIVILEGED_TOOL"),
        ],
        [
            ("llm", "input"),
            ("input", "tool"),
        ],
    )

    findings = detect_prompt_injection(graph)

    assert findings == []

def test_prompt_injection_rejects_path_without_llm():
    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("tool", "PRIVILEGED_TOOL"),
        ],
        [
            ("input", "tool"),
        ],
    )

    findings = detect_prompt_injection(graph)

    assert findings == []

def test_prompt_injection_rejects_disconnected_nodes():
    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("llm", "LLM"),
            ("tool", "PRIVILEGED_TOOL"),
        ],
        [],
    )

    findings = detect_prompt_injection(graph)

    assert findings == []

def test_prompt_injection_preserves_incomplete_search_status(monkeypatch):
    import security_engine.rules.prompt_injection as prompt_rule
    from security_engine.graph.path_analyzer import PathSearchResult

    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("llm", "LLM"),
            ("tool", "PRIVILEGED_TOOL"),
        ],
        [
            ("input", "llm", {"type": "DATA_FLOW"}),
            ("llm", "tool", {"type": "TOOL_INVOCATION"}),
        ],
    )

    monkeypatch.setattr(
        prompt_rule,
        "find_paths_with_status",
        lambda *args, **kwargs: PathSearchResult(
            paths=[["input", "llm", "tool"]],
            complete=False,
            reason="PATH_LIMIT",
        ),
    )

    result = prompt_rule.analyze_prompt_injection(graph)

    assert len(result.findings) == 1
    assert result.complete is False
    assert result.reason == "PATH_LIMIT"

def test_data_exfiltration_rejects_missing_resource_access():
    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("llm", "LLM"),
            ("database", "SENSITIVE_RESOURCE"),
            ("external", "EXTERNAL_SINK"),
        ],
        [
            ("input", "llm", {"type": "DATA_FLOW"}),
            ("llm", "database", {"type": "DATA_FLOW"}),
            ("database", "external", {"type": "DATA_FLOW"}),
        ],
    )

    findings = detect_data_exfiltration(graph)

    assert findings == []

def test_data_exfiltration_requires_resource_access_to_sensitive_resource():
    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("llm", "LLM"),
            ("tool", "PRIVILEGED_TOOL"),
            ("database", "SENSITIVE_RESOURCE"),
            ("external", "EXTERNAL_SINK"),
        ],
        [
            ("input", "llm", {"type": "DATA_FLOW"}),
            ("llm", "tool", {"type": "RESOURCE_ACCESS"}),
            ("tool", "database", {"type": "DATA_FLOW"}),
            ("database", "external", {"type": "DATA_FLOW"}),
        ],
    )

    findings = detect_data_exfiltration(graph)

    assert findings == []

def test_data_exfiltration_preserves_incomplete_search_status(monkeypatch):
    import security_engine.rules.data_exfiltration as data_rule
    from security_engine.graph.path_analyzer import PathSearchResult

    graph = _graph(
        [
            ("input", "UNTRUSTED_SOURCE"),
            ("llm", "LLM"),
            ("database", "SENSITIVE_RESOURCE"),
            ("external", "EXTERNAL_SINK"),
        ],
        [
            ("input", "llm", {"type": "DATA_FLOW"}),
            ("llm", "database", {"type": "RESOURCE_ACCESS"}),
            ("database", "external", {"type": "DATA_FLOW"}),
        ],
    )

    monkeypatch.setattr(
        data_rule,
        "find_paths_with_status",
        lambda *args, **kwargs: PathSearchResult(
            paths=[["input", "llm", "database", "external"]],
            complete=False,
            reason="PATH_LIMIT",
        ),
    )

    result = data_rule.analyze_data_exfiltration(graph)

    assert len(result.findings) == 1
    assert result.complete is False
    assert result.reason == "PATH_LIMIT"

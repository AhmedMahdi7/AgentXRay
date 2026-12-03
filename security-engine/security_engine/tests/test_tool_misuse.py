import json
from pathlib import Path

from security_engine.graph.graph_builder import build_security_graph
from security_engine.models.models import AgentAnalysis
from security_engine.rules.tool_misuse import detect_tool_misuse


BASE = Path(__file__).resolve().parents[1]


def load_agent(filename):
    data = json.loads(
        (BASE / "examples" / filename).read_text(
            encoding="utf-8"
        )
    )

    return AgentAnalysis.model_validate(data)


def test_tool_misuse_detected():

    analysis = load_agent(
        "tool_misuse_agent.json"
    )

    graph = build_security_graph(analysis)

    findings = detect_tool_misuse(graph)

    assert len(findings) == 1

    assert findings[0].type == "TOOL_MISUSE"

    assert findings[0].attack_path == [
        "file",
        "llm",
        "dns",
        "external",
    ]


def test_secure_tool_misuse_not_detected():

    analysis = load_agent(
        "secure_tool_misuse_agent.json"
    )

    graph = build_security_graph(analysis)

    findings = detect_tool_misuse(graph)

    assert findings == []

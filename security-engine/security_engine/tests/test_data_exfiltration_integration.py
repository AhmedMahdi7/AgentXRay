import json
from pathlib import Path

from security_engine.models.models import AgentAnalysis
from security_engine.graph.graph_builder import build_security_graph
from security_engine.rules.data_exfiltration import analyze_data_exfiltration


BASE = Path(__file__).resolve().parents[1]


def test_data_exfiltration_detects_vulnerable_agent_sample():
    data = json.loads(
        (BASE / "examples" / "vulnerable_agent.json").read_text(
            encoding="utf-8"
        )
    )

    analysis = AgentAnalysis.model_validate(data)
    graph = build_security_graph(analysis)

    result = analyze_data_exfiltration(graph)

    finding = result.findings[0]

    assert finding.type == "DATA_EXFILTRATION"
    assert finding.attack_path == ["email", "llm", "db", "send"]

    assert finding.risk_assessment is None

    assert finding.risk_score is None
    assert finding.severity is None

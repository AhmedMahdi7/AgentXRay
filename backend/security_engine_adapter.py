
import sys
from pathlib import Path

from schemas import ReportSchema


ENGINE_ROOT = (
    Path(__file__).resolve().parent.parent / "security-engine"
)

if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))


from security_engine.models.models import AgentAnalysis
from security_engine.graph.graph_builder import build_security_graph
from security_engine.engine import run_security_engine_detailed
from security_engine.reporting.report_builder import build_security_report


class SecurityEngineAdapter:

    def __call__(self, analysis_data: dict) -> dict:

        analysis = AgentAnalysis.model_validate(analysis_data)

        if analysis.schema_version != "1.2.0":
            raise ValueError(
                "Security Engine requires schema_version 1.2.0"
            )

        graph = build_security_graph(analysis)

        result = run_security_engine_detailed(analysis)

        report = build_security_report(result, graph)
        report["original_analysis"] = analysis.model_dump(mode="json")

        return ReportSchema.model_validate(report).model_dump(
            mode="json"
        )

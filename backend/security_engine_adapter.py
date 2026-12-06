
import sys
from pathlib import Path

from schemas import ReportSchema, ExternalContextRequest


ENGINE_ROOT = (
    Path(__file__).resolve().parent.parent / "security-engine"
)

if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))


from security_engine.models.models import (
    AgentAnalysis,
    AssessmentContextValue,
    RiskAssessmentInput,
)

from security_engine.graph.graph_builder import build_security_graph

from security_engine.engine import run_security_graph_detailed

from security_engine.reporting.report_builder import build_security_report


def build_reported_context(external_context):

    if external_context is None:
        return None

    validated_context = ExternalContextRequest.model_validate(
        external_context
    )

    raw_context = validated_context.model_dump(
        exclude_none=True
    )

    def convert_section(section):

        if not section:
            return {}

        return {
            field_name: AssessmentContextValue(
                value=value,
                status="REPORTED",
                provenance="USER_ASSERTION",
                evidence=[],
            )
            for field_name, value in section.items()
            if value is not None
        }

    return RiskAssessmentInput(
        impact=convert_section(raw_context.get("impact")),
        exploitability=convert_section(
            raw_context.get("exploitability")
        ),
        exposure=convert_section(raw_context.get("exposure")),
    )


class SecurityEngineAdapter:

    def __call__(
        self,
        analysis_data: dict,
        external_context=None,
    ) -> dict:

        analysis = AgentAnalysis.model_validate(analysis_data)

        if analysis.schema_version != "1.2.0":
            raise ValueError(
                "Security Engine requires schema_version 1.2.0"
            )

        graph = build_security_graph(analysis)

        reported_context = build_reported_context(
            external_context
        )

        if reported_context is None:
            result = run_security_graph_detailed(graph)
        else:
            result = run_security_graph_detailed(
                graph,
                external_context=reported_context,
            )

        report = build_security_report(result, graph)

        report["original_analysis"] = analysis.model_dump(
            mode="json"
        )

        if external_context is not None:
            report["original_external_context"] = (
                ExternalContextRequest.model_validate(
                    external_context
                ).model_dump(
                    mode="json",
                    exclude_none=True,
                )
            )

        return ReportSchema.model_validate(report).model_dump(
            mode="json"
        )

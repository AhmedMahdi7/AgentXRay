from typing import Callable

from schemas import ReportSchema


class PipelineError(Exception):
    def __init__(self, stage: str):
        self.stage = stage
        super().__init__(f"Pipeline failed at stage: {stage}")


class AnalysisPipeline:

    def __init__(
        self,
        analyzer: Callable,
        security_engine: Callable,
        security_llm: Callable
    ):
        self.analyzer = analyzer
        self.security_engine = security_engine
        self.security_llm = security_llm

    def run(
        self,
        source_code: str,
        external_context=None,
    ) -> ReportSchema:

        try:
            analysis = self.analyzer(source_code)
        except Exception as exc:
            raise PipelineError("static_analyzer") from exc

        try:
            if external_context is None:
                findings = self.security_engine(analysis)
            else:
                findings = self.security_engine(
                    analysis,
                    external_context=external_context,
                )
        except Exception as exc:
            raise PipelineError("security_engine") from exc

        try:
            report = self.security_llm(findings)
        except Exception as exc:
            raise PipelineError("security_llm") from exc

        try:
            return ReportSchema.model_validate(report)
        except Exception as exc:
            raise PipelineError("report_validation") from exc
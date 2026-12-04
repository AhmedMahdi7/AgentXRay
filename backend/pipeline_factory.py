from pipeline import AnalysisPipeline
from static_analyzer_adapter import StaticAnalyzerAdapter
from security_engine_adapter import SecurityEngineAdapter
from security_llm_integration import create_security_llm_adapter


def create_analysis_pipeline() -> AnalysisPipeline:
    return AnalysisPipeline(
        analyzer=StaticAnalyzerAdapter(),
        security_engine=SecurityEngineAdapter(),
        security_llm=create_security_llm_adapter()
    )
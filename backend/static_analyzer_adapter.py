import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ANALYZER_ROOT = (
    Path(__file__).resolve().parent.parent / "static-analyzer"
)

if str(ANALYZER_ROOT) not in sys.path:
    sys.path.insert(0, str(ANALYZER_ROOT))

from agent_static_analyzer import Analyzer


class StaticAnalyzerAdapter:
    def __call__(self, source_code: str) -> dict:
        with TemporaryDirectory(prefix="agentxray_") as temp_dir:
            source_path = Path(temp_dir) / "agent.py"

            source_path.write_text(
                source_code,
                encoding="utf-8"
            )

            result = Analyzer(source_path).run("AgentXRay-Agent")

            if result.get("schema_version") != "1.2.0":
                raise ValueError(
                    "Static Analyzer requires schema_version 1.2.0"
                )

            return result 
"""Command-line entry point for Schema 1.2.0 security analysis and reporting."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

# Support both `python -m security_engine.run_analysis` and direct execution
# via `python security_engine/run_analysis.py` from the project root.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from security_engine.engine import run_security_engine_detailed
from security_engine.graph.graph_builder import build_security_graph
from security_engine.models.models import AgentAnalysis
from security_engine.reporting.report_builder import build_security_report


SUPPORTED_SCHEMA_VERSION = "1.2.0"


def generate_report(input_path: Path, output_path: Path) -> dict:
    """Validate one AgentAnalysis JSON file and write its final report."""
    raw_data = json.loads(input_path.read_text(encoding="utf-8"))
    analysis = AgentAnalysis.model_validate(raw_data)
    if analysis.schema_version != SUPPORTED_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported schema_version {analysis.schema_version!r}; "
            f"expected {SUPPORTED_SCHEMA_VERSION!r}."
        )

    graph = build_security_graph(analysis)
    result = run_security_engine_detailed(analysis)
    report = build_security_report(result, graph)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)
    temporary_path = output_path.with_name(output_path.name + ".tmp")
    temporary_path.write_text(serialized + "\n", encoding="utf-8")
    temporary_path.replace(output_path)
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the AI Agent Security Engine and generate a JSON report."
    )
    parser.add_argument("--input", required=True, type=Path, help="AgentAnalysis JSON input")
    parser.add_argument("--output", required=True, type=Path, help="Destination JSON report")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = generate_report(args.input, args.output)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Analysis failed: {exc}", file=sys.stderr)
        return 2

    print(f"Report written: {args.output}")
    print(f"Findings: {report['findings_count']}")
    print(f"Analysis complete: {report['analysis_complete']}")
    print(f"Coverage: {report['coverage_status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

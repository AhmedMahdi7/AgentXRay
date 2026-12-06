from collections import Counter

from security_engine_adapter import (
    AgentAnalysis,
    build_reported_context,
    build_security_graph,
    build_security_report,
)

from security_engine.models.models import WhatIfChange
from security_engine.graph.what_if import apply_what_if_change
from security_engine.engine import run_security_graph_detailed


def finding_key(finding):
    return (
        finding["type"],
        tuple(finding["attack_path"]),
    )


def summarize_findings(report):
    return dict(
        Counter(
            finding["type"]
            for finding in report["findings"]
        )
    )


def run_what_if(original_analysis: dict, change: WhatIfChange, external_context=None) -> dict:
    analysis = AgentAnalysis.model_validate(original_analysis)

    if analysis.schema_version != "1.2.0":
        raise ValueError("Unsupported analysis schema version")

    original_graph = build_security_graph(analysis)

    reported_context = build_reported_context(external_context)

    before_result = run_security_graph_detailed(
        original_graph,
        external_context=reported_context,
    )
    before = build_security_report(before_result, original_graph)

    modified_graph = apply_what_if_change(original_graph, change)

    after_result = run_security_graph_detailed(
        modified_graph,
        external_context=reported_context,
    )
    after = build_security_report(after_result, modified_graph)

    before_paths = Counter(
        finding_key(item) for item in before["findings"]
    )

    after_paths = Counter(
        finding_key(item) for item in after["findings"]
    )

    removed = before_paths - after_paths
    added = after_paths - before_paths
    retained = before_paths & after_paths

    return {
        "change_id": change.change_id,
        "description": change.description,
        "assessment_type": "HYPOTHETICAL_STATIC_ANALYSIS",
        "before": before,
        "after": after,
        "comparison": {
            "before_findings": before["findings_count"],
            "after_findings": after["findings_count"],
            "removed_paths": sum(removed.values()),
            "added_paths": sum(added.values()),
            "retained_paths": sum(retained.values()),
            "before_by_type": summarize_findings(before),
            "after_by_type": summarize_findings(after),
        },
        "limitations": [
            "Results describe hypothetical graph changes.",
            "Removed paths do not prove vulnerabilities are fixed.",
            "Dynamic validation was not rerun.",
            "Detection coverage has not been measured.",
        ],
    }

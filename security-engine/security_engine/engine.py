"""
Security Engine Orchestrator
"""

from security_engine.graph.graph_builder import build_security_graph

from security_engine.risk.risk_context_builder import build_risk_context
from security_engine.risk.assessment_context_assembler import (
    assemble_risk_assessment_input,
)

from security_engine.risk.risk_context_enrichment import extract_graph_facts
from security_engine.risk.impact_context_enrichment import extract_impact_indicators
from security_engine.risk.exposure_context_enrichment import extract_exposure_indicators

from security_engine.risk.risk_service import assess_risk
from security_engine.risk.risk_engine import (
    calculate_risk_score,
    calculate_severity,
)

from security_engine.models.models import (
    AgentAnalysis,
    Finding,
    RiskAssessmentInput,
    RiskIndicators,
    SecurityAnalysisResult,
)

from security_engine.rules.prompt_injection import (
    analyze_prompt_injection,
)

from security_engine.rules.data_exfiltration import (
    analyze_data_exfiltration,
)

from security_engine.rules.excessive_agency import (
    analyze_excessive_agency,
)

from security_engine.rules.tool_misuse import (
    analyze_tool_misuse,
)

from security_engine.rules.identity_privilege import (
    analyze_identity_privilege_abuse,
)


def run_security_engine_detailed(
    analysis: AgentAnalysis,
    external_context: RiskAssessmentInput | None = None,
) -> SecurityAnalysisResult:
    """
    Run all security rules and perform centralized risk assessment.

    External context is deployment-level information supplied separately
    from the Static Analyzer output.

    Detection rules remain responsible only for identifying conditions
    and preserving their individual attack paths.
    """

    # Step 1: Build the security graph.
    graph = build_security_graph(analysis)
    return run_security_graph_detailed(graph, external_context=external_context)


def run_security_graph_detailed(
    graph,
    external_context: RiskAssessmentInput | None = None,
) -> SecurityAnalysisResult:
    """Run security rules against an existing security graph."""

    # Step 2: Define security rules.
    rules = {
        "PROMPT_INJECTION": analyze_prompt_injection,
        "DATA_EXFILTRATION": analyze_data_exfiltration,
        "EXCESSIVE_AGENCY": analyze_excessive_agency,
        "TOOL_MISUSE": analyze_tool_misuse,
        "IDENTITY_PRIVILEGE_ABUSE": analyze_identity_privilege_abuse,
    }

    rule_results = {}
    all_findings = []

    # Step 3: Execute all detection rules.
    for rule_name, analyzer in rules.items():

        rule_result = analyzer(graph)

        rule_results[rule_name] = rule_result

        all_findings.extend(rule_result.findings)

    # Step 4: Perform centralized, per-Finding risk assessment.
    for finding in all_findings:

        # Extract descriptive indicators without assigning risk values.
        finding.risk_indicators = RiskIndicators(
            graph_facts=extract_graph_facts(
                graph, finding.attack_path
            ),
            impact_indicators=extract_impact_indicators(
                graph, finding.attack_path
            ),
            exposure_indicators=extract_exposure_indicators(
                graph, finding.attack_path
            ),
        )

        # Extract graph-derived context for this specific attack path.
        graph_context = build_risk_context(
            graph,
            finding.attack_path,
        )

        # Merge graph context with deployment-level external context.
        merged_context = assemble_risk_assessment_input(
            graph_context=graph_context,
            external_context=external_context,
        )

        # Assess the merged context.
        risk_assessment = assess_risk(merged_context)

        finding.risk_assessment = risk_assessment

        if risk_assessment.status == "COMPLETE":

            score = calculate_risk_score(
                impact=risk_assessment.impact.score,
                exploitability=risk_assessment.exploitability.score,
                exposure=risk_assessment.exposure.score,
            )

            finding.risk_score = score
            finding.severity = calculate_severity(score)

        else:
            # Missing or conflicting required context must not
            # be replaced by static risk profiles or default values.
            finding.risk_score = None
            finding.severity = None

    # Step 5: Determine overall detection execution completeness.
    analysis_complete = all(
        result.complete
        for result in rule_results.values()
    )

    # Step 6: Return detailed analysis.
    return SecurityAnalysisResult(
        findings=all_findings,
        complete=analysis_complete,
        rules=rule_results,
    )


def run_security_engine(
    analysis: AgentAnalysis,
    external_context: RiskAssessmentInput | None = None,
) -> list[Finding]:
    """
    Backward-compatible interface returning findings only.
    """

    result = run_security_engine_detailed(
        analysis=analysis,
        external_context=external_context,
    )

    return result.findings
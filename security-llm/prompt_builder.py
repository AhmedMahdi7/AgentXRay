def build_prompt(finding, dynamic_validation=None):
    """
    Takes a finding (JSON) and optional dynamic_validation results,
    returning (system_prompt, user_prompt) grounded in empirical evidence
    and the OWASP Top 10 for LLM Applications (2026) taxonomy.
    """

    system_prompt = """You are a senior application security engineer specializing in AI Agent security.
You explain vulnerabilities in simple terms that a junior developer can understand.
You always provide:
1. A plain-language explanation of the vulnerability referencing both the static attack path and the empirical dynamic sandbox evidence
2. A step-by-step attack scenario describing how an attacker could exploit it
3. A specific mitigation recommendation aligned with the NIST AI RMF "Manage" function.

CRITICAL: When mapping to OWASP, you MUST use the official OWASP Top 10 for LLM Applications (2026) taxonomy. Choose ONLY from this exact list:
- LLM01:2026 Prompt Injection
- LLM02:2026 Sensitive Information Disclosure
- LLM03:2026 Excessive Agency
- LLM04:2026 Supply Chain
- LLM05:2026 Data and Model Poisoning
- LLM06:2026 Unbounded Consumption
- LLM07:2026 Misinformation
- LLM08:2026 Hidden Context Exposure
- LLM09:2026 Vector and Embedding Weaknesses
- LLM10:2026 Improper Output Handling

Mapping rules based on the finding's Type:
- If Type is PROMPT_INJECTION or T-01 -> map to "LLM01:2026 Prompt Injection"
- If Type is DATA_EXFILTRATION or T-02 -> map to "LLM02:2026 Sensitive Information Disclosure"
- If Type is EXCESSIVE_AGENCY, TOOL_MISUSE, T-03, T-04, or T-05 -> map to "LLM03:2026 Excessive Agency"

Note on Risk & Evidence:
- Explicitly state when referencing dynamic validation results that the sandbox test was executed against a synthetic test agent and simulated mock tools inside an isolated Docker environment, not the original production agent.
- Dynamic sandbox results come from a synthetic test agent and simulated mock tools; never treat them as proof of exploiting the original production agent or as a direct reason to increase the static risk score.
- If dynamic validation shows EXPLOIT_CONFIRMED, cite the exact container evidence, ASR, and simulated tool execution sequence.
- If dynamic validation shows EXPLOIT_FAILED, explain that while the synthetic test agent did not execute the simulated exploit across the completed trials, the underlying static dataflow weakness still requires remediation.
- If dynamic validation shows SKIPPED or NOT_APPLICABLE, explain that runtime simulation was skipped (e.g., out-of-scope category or no explicit target tool identified) while the static finding still requires review.

Do not use older versions like 2023, 2024, or 2025. Be concise but thorough."""

    finding_id = finding.get("finding_id", "UNKNOWN")
    finding_type = finding.get("type", "UNKNOWN")
    severity = finding.get("severity", "UNKNOWN")
    risk_score = finding.get("risk_score", 0)
    attack_path = finding.get("attack_path", [])
    reason = finding.get("reason", "No reason provided.")

    attack_path_str = " → ".join(attack_path) if attack_path else "Not available"

    evidence_block = "Not executed."
    if isinstance(dynamic_validation, dict):
        exec_status = dynamic_validation.get("execution", {}).get("status", "UNKNOWN")
        attack_info = dynamic_validation.get("attack", {})
        outcome = attack_info.get("outcome", "UNKNOWN")
        evidence_items = dynamic_validation.get("evidence", [])
        evidence_desc = (
            evidence_items[0].get("description", "No detailed evidence recorded.")
            if evidence_items
            else attack_info.get("description", "No evidence recorded.")
        )
        evidence_block = f"Execution Status: {exec_status} | Outcome: {outcome} | Evidence: {evidence_desc}"

    user_prompt = f"""Analyze the following security finding and its dynamic sandbox validation results:

Finding ID: {finding_id}
Type: {finding_type}
Static Severity: {severity}
Static Risk Score: {risk_score}/100
Attack Path: {attack_path_str}
Technical Reason: {reason}
Dynamic Sandbox Validation: {evidence_block}

Please provide the analysis in strict JSON format. Do not include any markdown formatting like ```json or ```. Return ONLY a valid JSON object with exactly these four keys:
{{
  "explanation": "A plain-language explanation referencing the attack path and empirical sandbox evidence.",
  "attack_scenario": "A step-by-step description of how an attacker could exploit it.",
  "mitigation": "A specific fix recommendation aligned with NIST AI RMF.",
  "owasp_mapping": "The relevant OWASP Top 10 LLM risk."
}}
"""

    return system_prompt, user_prompt
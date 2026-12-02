def build_prompt(finding):
    """
    Takes a finding (JSON) and returns a prompt for the LLM.
    Aligned with NIST AI RMF for mitigation recommendations.
    References OWASP Top 10 for LLM Applications for taxonomy.

    Args:
        finding (dict): A finding from the Security Engine

    Returns:
        tuple: (system_prompt, user_prompt)
    """

    system_prompt = """You are a senior application security engineer specializing in AI Agent security.
You explain vulnerabilities in simple terms that a junior developer can understand.
You always provide:
1. A plain-language explanation of the vulnerability
2. A step-by-step attack scenario describing how an attacker could exploit it
3. A specific mitigation recommendation aligned with the NIST AI RMF "Manage" function.

CRITICAL: When mapping to OWASP, you MUST use the OWASP Top 10 for LLM Applications 2026 taxonomy. Choose ONLY from this exact list:
- LLM01: Prompt Injection
- LLM02: Sensitive Information Disclosure
- LLM03: Excessive Agency (or whatever the 2026 number is for your specific case)
- LLM04: Data and Model Poisoning
- LLM05: Misinformation
- LLM06: Unbounded Consumption
- LLM07: Hidden Context Exposure
- LLM08: Vector and Embedding Weaknesses
- LLM09: Improper Output Handling
- LLM10: Supply Chain
Do not use older versions like 2024 or 2025. Be concise but thorough."""

    # Extract fields safely (use .get() to avoid crashes)
    finding_id = finding.get("finding_id", "UNKNOWN")
    finding_type = finding.get("type", "UNKNOWN")
    severity = finding.get("severity", "UNKNOWN")
    risk_score = finding.get("risk_score", 0)
    attack_path = finding.get("attack_path", [])
    reason = finding.get("reason", "No reason provided.")

    # Format the attack path as a readable string
    attack_path_str = " → ".join(attack_path) if attack_path else "Not available"

    user_prompt = f"""Analyze the following security finding:

Finding ID: {finding_id}
Type: {finding_type}
Severity: {severity}
Risk Score: {risk_score}/100
Attack Path: {attack_path_str}
Technical Reason: {reason}

Please provide the analysis in strict JSON format. Do not include any markdown formatting like ```json or ```. Return ONLY a valid JSON object with exactly these four keys:
{{
  "explanation": "A plain-language explanation referencing the attack path.",
  "attack_scenario": "A step-by-step description of how an attacker could exploit it.",
  "mitigation": "A specific fix recommendation aligned with NIST AI RMF.",
  "owasp_mapping": "The relevant OWASP Top 10 LLM risk."
}}
"""

    return system_prompt, user_prompt
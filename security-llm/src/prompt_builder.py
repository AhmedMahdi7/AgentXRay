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
3. A specific mitigation recommendation
- Always reference the specific attack path provided in the finding.
- Always mention the severity level and risk score.
- Always map the vulnerability to the relevant OWASP Top 10 for LLM Applications risk.
- Provide code examples for mitigation recommendations where applicable.

Your mitigation recommendations must align with the NIST AI Risk Management Framework (AI 100-1), particularly the "Manage" function, which focuses on allocating resources to mitigate identified risks. Where applicable, reference recognized controls such as:
- Least privilege for tool permissions
- Human-in-the-loop approval for privileged operations
- Input validation and output sanitization
- Monitoring and anomaly detection

Be concise but thorough. Do not use jargon without explaining it."""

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
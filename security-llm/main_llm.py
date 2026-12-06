import os
import json
import uuid
import time
from pathlib import Path
from datetime import datetime, timezone
from google import genai
from google.genai import types
from prompt_builder import build_prompt
from dynamic_sandbox import run_dynamic_test

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:
    pass

try:
    import llm_client
except ImportError:
    llm_client = None

SYNTHETIC_AGENT_ID = "AgentXRay-SyntheticTestAgent"
EXPLAINER_MODEL = getattr(llm_client, "MODEL_NAME", None) or "gemini-2.5-flash"


def _get_genai_client():
    """Reuse initialized client from `llm_client.py` (which loads `security-llm/.env`)."""
    if llm_client is not None:
        existing_client = getattr(llm_client, "client", None)
        if existing_client is not None:
            return existing_client
        get_client_fn = getattr(llm_client, "get_client", None)
        if callable(get_client_fn):
            return get_client_fn()

    api_key = (
        getattr(llm_client, "API_KEY", None)
        or getattr(llm_client, "GEMINI_API_KEY", None)
        or os.environ.get("GEMINI_API_KEY", "")
        or os.environ.get("GOOGLE_API_KEY", "")
    )
    return genai.Client(api_key=api_key) if api_key else genai.Client()


client = _get_genai_client()


def _fallback_dynamic_validation(finding_id, finding_type, error_message):
    """
    Return a Schema 1.2.0 compliant fallback object if dynamic sandbox execution
    encounters an unexpected runtime error.
    """
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    category = f"{finding_type}_SANDBOX_ERROR" if finding_type else "T-04_TOOL_MISUSE_EXPLOITATION"
    return {
        "schema_version": "1.2.0",
        "run_id": f"run-{str(uuid.uuid4())[:8]}",
        "test_id": f"test-{finding_id}",
        "target_agent": SYNTHETIC_AGENT_ID,
        "execution": {
            "status": "FAILED",
            "started_at": now,
            "completed_at": now
        },
        "attack": {
            "category": category,
            "outcome": "INCONCLUSIVE",
            "description": f"Dynamic sandbox execution failed: {error_message}"
        },
        "evidence": [],
        "metadata": {
            "environment": "TEST",
            "agent_version": "1.0.0",
            "test_framework": "Inspect AI (Docker)",
            "simulation_mode": "SYNTHETIC_TEST_AGENT_AND_MOCK_TOOLS",
            "simulation_disclaimer": (
                "Dynamic validation executes against a synthetic test agent and simulated "
                "container-bound tools, not the original target agent, and must not be used "
                "as proof of exploiting the original agent or to inflate static risk scores."
            )
        }
    }


def _generate_security_explanation(system_prompt, user_prompt, max_retries=3):
    """
    Call Gemini to generate a structured JSON security explanation with retry handling.
    """
    last_error = None
    for attempt in range(max_retries):
        try:
            response = client.models.generate_content(
                model=EXPLAINER_MODEL,
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_prompt,
                    response_mime_type="application/json",
                    temperature=0.2
                )
            )
            raw_text = (response.text or "").strip()
            if raw_text.startswith("```"):
                raw_text = raw_text.strip("`")
                if raw_text.lower().startswith("json"):
                    raw_text = raw_text[4:].strip()

            return json.loads(raw_text)

        except Exception as e:
            last_error = e
            err_str = str(e)
            if any(code in err_str for code in ("429", "503", "RESOURCE_EXHAUSTED", "UNAVAILABLE")):
                if attempt < max_retries - 1:
                    time.sleep(15 * (attempt + 1))
                    continue
            break

    raise RuntimeError(f"LLM explanation generation failed: {last_error}")


def run_full_assessment(finding_json):
    """
    Execute the full AgentXRay security assessment pipeline for a single finding:
      1. Run isolated Docker dynamic validation (passing `evidence_mapping` and `attack_path`).
      2. Build an evidence-grounded prompt (OWASP Top 10 for LLM 2026 + NIST AI RMF).
      3. Generate structured `ai_explanation` while preserving static `severity` and `risk_score`.
    """
    finding_id = finding_json.get("finding_id", "UNKNOWN")
    finding_type = finding_json.get("type")
    severity = finding_json.get("severity", "UNKNOWN")
    risk_score = finding_json.get("risk_score", 0)
    attack_path = finding_json.get("attack_path", [])
    reason = finding_json.get("reason", "No reason provided.")
    evidence_mapping = finding_json.get("evidence_mapping")

    # 1. Dynamic Sandbox Validation
    try:
        dynamic_validation = run_dynamic_test(
            finding_id=finding_id,
            attack_path=attack_path,
            reason=reason,
            target_agent=SYNTHETIC_AGENT_ID,
            finding_type=finding_type,
            evidence_mapping=evidence_mapping
        )
    except Exception as e:
        print(f"Dynamic sandbox error for {finding_id}: {e}")
        dynamic_validation = _fallback_dynamic_validation(finding_id, finding_type, str(e))

    # 2. Build prompt grounded in static finding + empirical sandbox evidence
    system_prompt, user_prompt = build_prompt(finding_json, dynamic_validation)

    # 3. Generate structured JSON security explanation nested under `ai_explanation`
    try:
        explanation_json = _generate_security_explanation(system_prompt, user_prompt)
    except Exception as e:
        print(f"Explanation generation error for {finding_id}: {e}")
        explanation_json = {
            "explanation": (
                f"Static finding {finding_id} ({finding_type}) detected along path "
                f"{' -> '.join(attack_path)}. Automated LLM explanation failed: {e}"
            ),
            "attack_scenario": reason,
            "mitigation": (
                "Apply strict input validation, least-privilege tool scoping, and "
                "human-in-the-loop approval aligned with NIST AI RMF Manage controls."
            ),
            "owasp_mapping": "LLM03:2026 Excessive Agency"
        }

    ai_explanation = {
        "explanation": explanation_json.get("explanation", ""),
        "attack_scenario": explanation_json.get("attack_scenario", ""),
        "mitigation": explanation_json.get("mitigation", ""),
        "owasp_mapping": explanation_json.get("owasp_mapping", "")
    }

    # 4. Assemble final finding assessment matching backend schema (`ai_explanation` + `dynamic_validation`)
    return {
        "finding_id": finding_id,
        "type": finding_type,
        "severity": severity,
        "risk_score": risk_score,
        "attack_path": attack_path,
        "evidence_mapping": evidence_mapping,
        "ai_explanation": ai_explanation,
        "dynamic_validation": dynamic_validation
    }


def run_batch_assessment(report_or_findings):
    """
    Process either a list of finding objects or a static report dictionary containing
    `findings` / `results` / `vulnerabilities`.
    """
    if isinstance(report_or_findings, list):
        findings = report_or_findings
    elif isinstance(report_or_findings, dict):
        findings = (
            report_or_findings.get("findings")
            or report_or_findings.get("results")
            or report_or_findings.get("vulnerabilities")
            or []
        )
    else:
        raise ValueError("Expected a list of findings or a report dictionary.")

    return [run_full_assessment(item) for item in findings if isinstance(item, dict)]
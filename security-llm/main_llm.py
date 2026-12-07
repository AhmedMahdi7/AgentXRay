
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

from retry_policy import (
    MAX_ATTEMPTS,
    REQUEST_TIMEOUT,
    get_retry_delay,
)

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
EXPLAINER_MODEL = "gemini-3.5-flash-lite"


def _get_genai_client():
    """Reuse the initialized client from llm_client.py."""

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

    http_options = types.HttpOptions(
        timeout=REQUEST_TIMEOUT * 1000,
        retry_options=types.HttpRetryOptions(
            attempts=1
        ),
    )

    if api_key:
        return genai.Client(
            api_key=api_key,
            http_options=http_options,
        )

    return genai.Client(http_options=http_options)


client = _get_genai_client()


def _fallback_dynamic_validation(
    finding_id,
    finding_type,
    error_message,
):
    """
    Return a Schema 1.2.0 compliant fallback object
    when dynamic sandbox execution fails.
    """

    now = datetime.now(timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )

    category = (
        f"{finding_type}_SANDBOX_ERROR"
        if finding_type
        else "T-04_TOOL_MISUSE_EXPLOITATION"
    )

    return {
        "schema_version": "1.2.0",
        "run_id": f"run-{str(uuid.uuid4())[:8]}",
        "test_id": f"test-{finding_id}",
        "target_agent": SYNTHETIC_AGENT_ID,
        "execution": {
            "status": "FAILED",
            "started_at": now,
            "completed_at": now,
        },
        "attack": {
            "category": category,
            "outcome": "INCONCLUSIVE",
            "description": (
                f"Dynamic sandbox execution failed: "
                f"{error_message}"
            ),
        },
        "evidence": [],
        "metadata": {
            "environment": "TEST",
            "agent_version": "1.0.0",
            "test_framework": "Inspect AI (Docker)",
            "simulation_metrics": {
                "planned_trials": None,
                "completed_trials": None,
                "triggered_trials": None,
                "attack_success_rate_pct": None,
                "target_tool_chain": None,
            },
            "simulation_mode": (
                "SYNTHETIC_TEST_AGENT_AND_MOCK_TOOLS"
            ),
            "simulation_disclaimer": (
                "Dynamic validation executes against a synthetic "
                "test agent and simulated container-bound tools, "
                "not the original target agent, and must not be "
                "used as proof of exploiting the original agent "
                "or to inflate static risk scores."
            ),
        },
    }


def _generate_security_explanation(
    system_prompt,
    user_prompt,
    max_retries=MAX_ATTEMPTS,
):
    """
    Generate a structured JSON security explanation
    using bounded retries.
    """

    required_fields = (
        "explanation",
        "attack_scenario",
        "mitigation",
        "owasp_mapping",
    )

    max_attempts = max(
        1,
        min(max_retries, MAX_ATTEMPTS),
    )

    for attempt in range(1, max_attempts + 1):
        try:
            response = client.models.generate_content(
                model=EXPLAINER_MODEL,
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_prompt,
                    response_mime_type="application/json",
                    temperature=0.2,
                    http_options=types.HttpOptions(
                        timeout=REQUEST_TIMEOUT * 1000,
                        retry_options=types.HttpRetryOptions(
                            attempts=1
                        ),
                    ),
                ),
            )

            raw_text = (response.text or "").strip()

            if raw_text.startswith("```"):
                raw_text = raw_text.strip("`")

                if raw_text.lower().startswith("json"):
                    raw_text = raw_text[4:].strip()

            result = json.loads(raw_text)

            if not isinstance(result, dict):
                raise ValueError(
                    "LLM response must be a JSON object."
                )

            for field in required_fields:
                value = result.get(field)

                if not isinstance(value, str) or not value.strip():
                    raise ValueError(
                        f"Invalid explanation field: {field}"
                    )

            return result

        except Exception as e:
            print(
                f"Explanation attempt {attempt}/{max_attempts} "
                f"failed: {type(e).__name__}"
            )

            wait_time = get_retry_delay(
                e,
                attempt,
                max_attempts=max_attempts,
            )

            if wait_time is None:
                raise RuntimeError(
                    "Automated LLM explanation unavailable "
                    f"({type(e).__name__})."
                ) from e

            print(
                f"Retrying explanation in "
                f"{wait_time} seconds..."
            )

            time.sleep(wait_time)


def run_full_assessment(finding_json):
    """
    Execute the full AgentXRay security assessment pipeline
    for a single finding:

    1. Run isolated Docker dynamic validation.
    2. Build an evidence-grounded security prompt.
    3. Generate structured ai_explanation.
    4. Preserve static severity and risk_score.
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
            evidence_mapping=evidence_mapping,
        )

    except Exception as e:
        print(
            f"Dynamic sandbox error for {finding_id}: "
            f"{type(e).__name__}"
        )

        dynamic_validation = _fallback_dynamic_validation(
            finding_id,
            finding_type,
            type(e).__name__,
        )

    # 2. Build evidence-grounded prompt

    # 3. Generate structured security explanation

    try:
        system_prompt, user_prompt = build_prompt(
            finding_json,
            dynamic_validation,
        )

        explanation_json = _generate_security_explanation(
            system_prompt,
            user_prompt,
        )

    except Exception as e:
        print(
            f"Explanation generation error for {finding_id}: "
            f"{type(e).__name__}"
        )

        explanation_json = {
            "explanation": (
                f"Static finding {finding_id} ({finding_type}) "
                f"was reported along path "
                f"{' -> '.join(map(str, attack_path))}. "
                "Automated LLM explanation was unavailable. "
                "This fallback is based on static analysis "
                "and does not represent an LLM-generated "
                "security assessment."
            ),
            "attack_scenario": (
                str(reason).strip()
                or "No static attack scenario was provided."
            ),
            "mitigation": (
                "General precautionary guidance: review the "
                "reported finding, apply strict input validation, "
                "least-privilege tool scoping, and human-in-the-loop "
                "approval where applicable. Finding-specific "
                "mitigation requires further review."
            ),
            "owasp_mapping": _fallback_owasp_mapping(
                finding_type
            ),
        }

    ai_explanation = {
        "explanation": explanation_json.get(
            "explanation", ""
        ),
        "attack_scenario": explanation_json.get(
            "attack_scenario", ""
        ),
        "mitigation": explanation_json.get(
            "mitigation", ""
        ),
        "owasp_mapping": explanation_json.get(
            "owasp_mapping", ""
        ),
    }

    # 4. Assemble final backend-compatible assessment

    return {
        "finding_id": finding_id,
        "type": finding_type,
        "severity": severity,
        "risk_score": risk_score,
        "attack_path": attack_path,
        "evidence_mapping": evidence_mapping,
        "ai_explanation": ai_explanation,
        "dynamic_validation": dynamic_validation,
    }


def _fallback_owasp_mapping(finding_type):
    """
    Apply the project's existing OWASP 2026 taxonomy
    without relying on the LLM.
    """

    mapping = {
        "PROMPT_INJECTION": (
            "LLM01:2026 Prompt Injection"
        ),
        "DATA_EXFILTRATION": (
            "LLM02:2026 Sensitive Information Disclosure"
        ),
        "EXCESSIVE_AGENCY": (
            "LLM03:2026 Excessive Agency"
        ),
        "TOOL_MISUSE": (
            "LLM03:2026 Excessive Agency"
        ),
    }

    normalized_type = str(
        finding_type or ""
    ).strip().upper()

    return mapping.get(
        normalized_type,
        "OWASP mapping unavailable; manual review required.",
    )


def run_batch_assessment(report_or_findings):
    """
    Process a list of findings or a static report
    containing findings, results, or vulnerabilities.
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
        raise ValueError(
            "Expected a list of findings or a report dictionary."
        )

    return [
        run_full_assessment(item)
        for item in findings
        if isinstance(item, dict)
    ]

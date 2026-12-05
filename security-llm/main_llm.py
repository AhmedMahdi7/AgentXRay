import json
from prompt_builder import build_prompt
from llm_client import call_llm
from output_parser import parse_llm_response
from dynamic_sandbox import run_dynamic_test
from datetime import datetime, timezone
import uuid

def run_full_assessment(finding_json: dict) -> dict:
    """
    Master function for Student 4 (Backend).
    Takes a Finding JSON, generates the LLM explanation, 
    runs the Dynamic Sandbox, and returns the final combined JSON.
    """
    try:
        # 1. LLM Explanation
        system_prompt, user_prompt = build_prompt(finding_json)
        raw_response = call_llm(system_prompt, user_prompt)
        ai_explanation = parse_llm_response(raw_response)

        # 1. Dynamic Sandbox
        dynamic_validation = run_dynamic_test(
            finding_id=finding_json.get("finding_id", "UNKNOWN"),
            attack_path=finding_json.get("attack_path", []),
            reason=finding_json.get("reason", "No reason provided."),
            target_agent="AgentXRay-SyntheticTestAgent",
            finding_type=finding_json.get("type")
        )

        # 3. Combine Results
        final_output = {
            **finding_json,
            "ai_explanation": ai_explanation,
            "dynamic_validation": dynamic_validation
        }
        
        return final_output

    except Exception as e:
        # Fail-safe for the Backend (Maintains Schema 1.2.0 even on crash)
        return {
            **finding_json,
            "ai_explanation": {
                "explanation": "Failed to generate AI explanation.",
                "attack_scenario": "Error communicating with LLM.",
                "mitigation": "Please refer to the technical reason.",
                "owasp_mapping": "Unknown"
            },
            "dynamic_validation": {
                "schema_version": "1.2.0",
                "run_id": f"run-{str(uuid.uuid4())[:8]}",
                "test_id": f"test-{finding_json.get('finding_id', 'UNKNOWN')}",
                "target_agent": "AgentXRay-TestAgent",
                "execution": {
                    "status": "FAILED",
                    "started_at": datetime.now(timezone.utc).isoformat(),
                    "completed_at": datetime.now(timezone.utc).isoformat()
                },
                "attack": {
                    "category": "PROMPT_INJECTION",
                    "outcome": "INCONCLUSIVE",
                    "description": f"Component error: {str(e)}"
                },
                "evidence": [],
                "metadata": {
                    "environment": "TEST",
                    "agent_version": "1.0.0",
                    "test_framework": "Inspect AI (Docker)"
                }
            }
        }
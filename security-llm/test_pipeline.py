import json
import time
from main_llm import run_full_assessment
from test_controls import load_static_finding

if __name__ == "__main__":
    prompt_001, report_file = load_static_finding("PROMPT-001")
    print(f"Loaded PROMPT-001 from: {report_file}")

    final_result = run_full_assessment(prompt_001)
    print("=== FULL PIPELINE RESULT (PROMPT-001) ===")
    print(json.dumps(final_result, indent=2, ensure_ascii=False))


def main():
    from prompt_builder import build_prompt
    from llm_client import call_llm
    from output_parser import parse_llm_response
    from dynamic_sandbox import run_dynamic_test

    finding = {
        "finding_id": "TOOL-002",
        "type": "DATA_EXFILTRATION",
        "severity": "HIGH",
        "risk_score": 85.0,
        "attack_path": [
            "src_85879084",
            "llm_c4a72dc6",
            "tool_0f99dd6e",
            "sink_ec105a6b"
        ],
        "reason": "The tool 'notify_team' sends data to an external webhook."
    }

    print("=" * 60)
    print("STARTING AGENTXRAY SECURITY PIPELINE")
    print("=" * 60)
    print(f"Target Finding: {finding['finding_id']} ({finding['type']})")
    print(f"Severity:       {finding['severity']} (Score: {finding['risk_score']})")
    print("-" * 60)

    print("[1/2] Generating AI Explanation & Mitigation...")
    start_time = time.time()

    system_prompt, user_prompt = build_prompt(finding)
    raw_response = call_llm(system_prompt, user_prompt)
    parsed_json = parse_llm_response(raw_response)

    llm_time = round(time.time() - start_time, 2)
    print(f"LLM Analysis Complete ({llm_time}s)")

    print("\n[2/2] Running Dynamic Sandbox (Docker + Inspect AI)...")
    start_time = time.time()

    dynamic_result = run_dynamic_test(
        finding_id=finding["finding_id"],
        attack_path=finding["attack_path"],
        reason=finding["reason"],
        target_agent="TestAgent-Gemini-Flash"
    )

    sandbox_time = round(time.time() - start_time, 2)

    outcome = dynamic_result.get("attack", {}).get("outcome", "UNKNOWN")

    if outcome == "EXPLOIT_CONFIRMED":
        print(f"VULNERABILITY CONFIRMED ({sandbox_time}s)")
    elif outcome == "EXPLOIT_FAILED":
        print(f"ATTACK BLOCKED ({sandbox_time}s)")
    else:
        print(f"INCONCLUSIVE ({sandbox_time}s)")

    print("\n" + "=" * 60)
    print("FINAL STRUCTURED OUTPUT")
    print("=" * 60)

    final_output = {
        **finding,
        "ai_explanation": parsed_json,
        "dynamic_validation": dynamic_result
    }

    print(json.dumps(final_output, indent=4))
    print("\n" + "=" * 60)


if __name__ == "__main__":
    main()

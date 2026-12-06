import json
from main_llm import run_full_assessment
from test_controls import load_static_finding, assert_valid_sandbox_schema

if __name__ == "__main__":
    prompt_001, report_file = load_static_finding("PROMPT-001")
    print(f"Loaded PROMPT-001 from: {report_file}")

    final_result = run_full_assessment(prompt_001)
    print("=== FULL PIPELINE RESULT (PROMPT-001) ===")
    print(json.dumps(final_result, indent=2, ensure_ascii=False))

    # Assert backend integration schema (`ai_explanation` nested object + `dynamic_validation`)
    assert final_result.get("finding_id") == "PROMPT-001"
    assert final_result.get("severity") == prompt_001.get("severity")
    assert final_result.get("risk_score") == prompt_001.get("risk_score")

    for flat_key in ("explanation", "attack_scenario", "mitigation", "owasp_mapping"):
        assert flat_key not in final_result, f"Unexpected top-level key '{flat_key}'; must be inside 'ai_explanation'"

    ai_exp = final_result.get("ai_explanation")
    assert isinstance(ai_exp, dict), "Missing or invalid 'ai_explanation' dictionary"
    for required_key in ("explanation", "attack_scenario", "mitigation", "owasp_mapping"):
        assert isinstance(ai_exp.get(required_key), str) and ai_exp[required_key].strip(), (
            f"Missing or empty 'ai_explanation.{required_key}'"
        )
    assert "LLM01:2026" in ai_exp["owasp_mapping"], (
        f"Expected OWASP 2026 Prompt Injection mapping, got: {ai_exp['owasp_mapping']}"
    )

    assert_valid_sandbox_schema(
        final_result.get("dynamic_validation"),
        expected_status="COMPLETED",
        expected_outcome="EXPLOIT_CONFIRMED"
    )

    print("\nALL PIPELINE INTEGRATION ASSERTIONS PASSED!")
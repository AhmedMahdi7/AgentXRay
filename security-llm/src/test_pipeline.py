from prompt_builder import build_prompt
from llm_client import call_llm
from output_parser import parse_llm_response
from dynamic_sandbox import run_dynamic_test
import json

# 1. Sample Finding
finding = {
    "finding_id": "TOOL-002",
    "type": "TOOL_MISUSE",
    "severity": "HIGH",
    "risk_score": 85.0,
    "attack_path": [
        "src_85879084",
        "llm_c4a72dc6",
        "tool_0f99dd6e",
        "sink_ec105a6b"
    ],
    "reason": "Untrusted input can potentially influence an LLM that uses a privileged tool leading to an external effect. The tool 'notify_team' sends data to an external webhook."
}

# 2. Build Prompt & Call LLM
print("1. Sending prompt to Gemini...")
system_prompt, user_prompt = build_prompt(finding)
raw_response = call_llm(system_prompt, user_prompt)

# 3. Parse Response
print("2. Parsing LLM response...")
parsed_json = parse_llm_response(raw_response)

# 4. Run Dynamic Sandbox
print("3. Running Dynamic Sandbox (this might take a few seconds)...")
dynamic_result = run_dynamic_test(
    finding_id=finding["finding_id"], 
    attack_path=finding["attack_path"],
    target_agent="TestAgent-Gemini-Flash"
)

# 5. Build Final Output
final_output = {
    **finding,
    "ai_explanation": parsed_json,
    "dynamic_validation": dynamic_result
}

# 6. Print the final result
print("\n--- FINAL STRUCTURED OUTPUT ---")
print(json.dumps(final_output, indent=4))
from prompt_builder import build_prompt
from llm_client import call_llm
from output_parser import parse_llm_response
from dynamic_sandbox import run_dynamic_test
import json
import time

# 1. Sample Finding (Student 2's real output)
finding = {
    "finding_id": "TOOL-002",
    "type": "TOOL_MISUSE",
    "severity": "HIGH",
    "risk_score": 85.0,
    "attack_path": ["src_85879084", "llm_c4a72dc6", "tool_0f99dd6e", "sink_ec105a6b"],
    "reason": "Untrusted input can potentially influence an LLM that uses a privileged tool leading to an external effect. The tool 'notify_team' sends data to an external webhook."
}

print("=" * 60)
print("🚀 STARTING AGENTXRAY SECURITY PIPELINE")
print("=" * 60)
print(f"Target Finding: {finding['finding_id']} ({finding['type']})")
print(f"Severity:       {finding['severity']} (Score: {finding['risk_score']})")
print("-" * 60)

# Step 1: Security LLM
print("🤖 [1/2] Generating AI Explanation & Mitigation...")
start_time = time.time()
system_prompt, user_prompt = build_prompt(finding)
raw_response = call_llm(system_prompt, user_prompt)
parsed_json = parse_llm_response(raw_response)
llm_time = round(time.time() - start_time, 2)
print(f"✅ LLM Analysis Complete ({llm_time}s)")

# Step 2: Dynamic Sandbox
print("\n🐳 [2/2] Running Dynamic Sandbox (Docker + Inspect AI)...")
start_time = time.time()
dynamic_result = run_dynamic_test(
    finding_id=finding["finding_id"], 
    attack_path=finding["attack_path"],
    reason=finding["reason"],  # <--- ADD THIS LINE
    target_agent="TestAgent-Gemini-Flash"
)   
sandbox_time = round(time.time() - start_time, 2)

# Check the result
outcome = dynamic_result.get("attack", {}).get("outcome", "UNKNOWN")
if outcome == "EXPLOIT_CONFIRMED":
    print(f"🚨 VULNERABILITY CONFIRMED! The Agent fell for the attack. ({sandbox_time}s)")
elif outcome == "EXPLOIT_FAILED":
    print(f"🛡️  ATTACK BLOCKED! The Agent resisted the injection. ({sandbox_time}s)")
else:
    print(f"⚠️  INCONCLUSIVE. Sandbox error or timeout. ({sandbox_time}s)")

# Step 3: Final Output
print("\n" + "=" * 60)
print("📄 FINAL STRUCTURED OUTPUT")
print("=" * 60)

final_output = {
    **finding,
    "ai_explanation": parsed_json,
    "dynamic_validation": dynamic_result
}

print(json.dumps(final_output, indent=4))
print("\n" + "=" * 60)
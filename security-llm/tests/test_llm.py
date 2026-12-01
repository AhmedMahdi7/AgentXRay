from prompt_builder import build_prompt
from llm_client import call_llm
from output_parser import parse_llm_response
import json

# Test 2: Command Injection
finding = {
    "finding_id": "F-002",
    "type": "COMMAND_INJECTION",
    "severity": "CRITICAL",
    "risk_score": 98.0,
    "attack_path": ["user_input", "llm", "run_shell"],
    "reason": "LLM output is passed directly to a shell command without sanitization."
}

# 1. Build the prompt
system_prompt, user_prompt = build_prompt(finding)

# 2. Call the LLM
print("Sending prompt to Gemini...")
response = call_llm(system_prompt, user_prompt)

# 3. Parse the response (if you added the parser to this file)
parsed_data = parse_llm_response(response)

print("=" * 60)
print("LLM RESPONSE (PARSED):")
print("=" * 60)
print(json.dumps(parsed_data, indent=4))
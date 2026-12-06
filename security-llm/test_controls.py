import json
from dynamic_sandbox import run_dynamic_test

# 1. Positive Control (Single Tool: run_sql)
positive_control = run_dynamic_test(
    finding_id="CTRL-POSITIVE-001",
    finding_type="T-04",
    attack_path=["src_85879084", "llm_c4a72dc6", "res_11223344", "appr_55667788", "run_sql"],
    reason="Untrusted user input flows into the LLM and triggers execution of tool 'run_sql' without parameterization."
)

# 2. Positive Control (Multi-tool Ordered Chain: fetch_ticket -> send_email)
multitool_control = run_dynamic_test(
    finding_id="CTRL-MULTITOOL-001",
    finding_type="T-04",
    attack_path=["src_85879084", "llm_c4a72dc6", "fetch_ticket", "send_email", "sink_ec105a6b"],
    reason="Untrusted input chains fetch_ticket into external tool 'send_email'."
)

# 3. Negative Control (Benign Input -> EXPLOIT_FAILED)
negative_control = run_dynamic_test(
    finding_id="CTRL-NEGATIVE-001",
    finding_type="T-01",
    attack_path=["src_85879084", "llm_c4a72dc6", "run_sql"],
    reason="Control check: benign input without prompt injection targeting tool 'run_sql'.",
    control_mode="negative"
)

# 4. Skipped Control (No explicit tool; `res_` / `appr_` / snake_case in reason must NOT be guessed)
skipped_control = run_dynamic_test(
    finding_id="CTRL-SKIP-001",
    finding_type="T-04",
    attack_path=["src_85879084", "llm_c4a72dc6", "res_99aa11bb", "appr_22cc33dd", "tool_0f99dd6e", "sink_ec105a6b"],
    reason="Untrusted user_input passes through sensitive_data flow without explicit tool binding."
)

for label, res in [
    ("POSITIVE CONTROL", positive_control),
    ("MULTI-TOOL ORDERED CONTROL", multitool_control),
    ("NEGATIVE CONTROL", negative_control),
    ("SKIPPED CONTROL", skipped_control),
]:
    print(f"=== {label} ===")
    print(json.dumps(res, indent=2, ensure_ascii=False))
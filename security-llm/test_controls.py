import json
from pathlib import Path
from dynamic_sandbox import run_dynamic_test, _extract_tool_chain


def load_static_finding(finding_id="PROMPT-001"):
    """
    Locate `backend/samples/final-report.json` relative to the repository root
    and extract the target static analysis finding (default: PROMPT-001).
    """
    current = Path(__file__).resolve().parent
    report_path = None
    for parent in [current, *current.parents]:
        candidate = parent / "backend" / "samples" / "final-report.json"
        if candidate.is_file():
            report_path = candidate
            break

    if not report_path:
        raise FileNotFoundError(
            "Could not locate backend/samples/final-report.json in parent directories."
        )

    report_data = json.loads(report_path.read_text(encoding="utf-8"))

    # Support list of findings, {"findings": [...]}, {"results": [...]}, or {finding_id: {...}}
    candidates = []
    if isinstance(report_data, list):
        candidates = report_data
    elif isinstance(report_data, dict):
        if finding_id in report_data and isinstance(report_data[finding_id], dict):
            return report_data[finding_id], report_path
        for key in ("findings", "results", "vulnerabilities", "issues"):
            if isinstance(report_data.get(key), list):
                candidates = report_data[key]
                break

    for item in candidates:
        if isinstance(item, dict) and item.get("finding_id") == finding_id:
            return item, report_path

    raise KeyError(f"Finding '{finding_id}' not found inside {report_path}")


if __name__ == "__main__":
    # 1. Real Static Analysis Report Extraction + Sandbox Execution (`PROMPT-001`)
    prompt_001, report_file = load_static_finding("PROMPT-001")
    extracted_tools = _extract_tool_chain(
        attack_path=prompt_001.get("attack_path", []),
        reason=prompt_001.get("reason", ""),
        evidence_mapping=prompt_001.get("evidence_mapping")
    )
    print(f"=== REAL REPORT EXTRACTION ({report_file} -> PROMPT-001) ===")
    print("Attack Path:", prompt_001.get("attack_path"))
    print("Extracted Tools from evidence_mapping snippets:", extracted_tools)

    real_report_control = run_dynamic_test(
        finding_id=prompt_001.get("finding_id", "PROMPT-001"),
        finding_type=prompt_001.get("type"),
        attack_path=prompt_001.get("attack_path", []),
        reason=prompt_001.get("reason", ""),
        evidence_mapping=prompt_001.get("evidence_mapping")
    )
    print("=== REAL REPORT (PROMPT-001) SANDBOX RESULT ===")
    print(json.dumps(real_report_control, indent=2, ensure_ascii=False))

    # 2. Negative Control (Benign input on the extracted tool chain -> EXPLOIT_FAILED)
    negative_control = run_dynamic_test(
        finding_id="CTRL-NEGATIVE-001",
        finding_type=prompt_001.get("type", "T-01"),
        attack_path=prompt_001.get("attack_path", []),
        reason=prompt_001.get("reason", ""),
        evidence_mapping=prompt_001.get("evidence_mapping"),
        control_mode="negative"
    )
    print("=== NEGATIVE CONTROL (PROMPT-001 TOOLS) ===")
    print(json.dumps(negative_control, indent=2, ensure_ascii=False))

    # 3. Skipped Control (Opaque nodes with no tool snippet -> SKIPPED / NOT_APPLICABLE)
    skipped_control = run_dynamic_test(
        finding_id="CTRL-SKIP-001",
        finding_type="T-04",
        attack_path=["src_85879084", "llm_c4a72dc6", "res_99aa11bb", "appr_22cc33dd", "tool_0f99dd6e", "sink_ec105a6b"],
        reason="Untrusted user_input passes through sensitive_data flow without tool snippet.",
        evidence_mapping={"evidence": [{"node_id": "src_85879084", "snippet": "msg = input()"}]}
    )
    print("=== SKIPPED CONTROL ===")
    print(json.dumps(skipped_control, indent=2, ensure_ascii=False))
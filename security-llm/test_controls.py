import json
from pathlib import Path
from dynamic_sandbox import run_dynamic_test, _extract_tool_chain, MODULE_DIR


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


def assert_valid_sandbox_schema(result, expected_status, expected_outcome):
    """Validate Schema 1.2.0 fields, Docker isolation enforcement, and saved artifacts."""
    assert isinstance(result, dict), "Result must be a dictionary"
    assert result.get("schema_version") == "1.2.0", f"Invalid schema_version: {result.get('schema_version')}"
    assert str(result.get("run_id", "")).startswith("run-"), f"Invalid run_id: {result.get('run_id')}"
    assert str(result.get("test_id", "")).startswith("test-"), f"Invalid test_id: {result.get('test_id')}"
    assert result.get("target_agent") == "AgentXRay-SyntheticTestAgent"

    execution = result.get("execution", {})
    assert execution.get("status") == expected_status, (
        f"Expected status '{expected_status}', got '{execution.get('status')}'"
    )
    assert execution.get("started_at") and execution.get("completed_at")

    attack = result.get("attack", {})
    assert attack.get("outcome") == expected_outcome, (
        f"Expected outcome '{expected_outcome}', got '{attack.get('outcome')}'"
    )
    assert attack.get("category") and attack.get("description")

    metadata = result.get("metadata", {})
    assert metadata.get("simulation_mode") == "SYNTHETIC_TEST_AGENT_AND_MOCK_TOOLS"
    assert "simulation_disclaimer" in metadata

    evidence = result.get("evidence", [])
    assert isinstance(evidence, list)

    if expected_status == "COMPLETED":
        assert len(evidence) >= 1, "Completed run must include at least one evidence item"
        artifact_rel = evidence[0].get("artifact_reference", "")
        assert artifact_rel, "Missing artifact_reference in evidence"
        artifact_path = MODULE_DIR / artifact_rel
        assert artifact_path.is_file(), f"Artifact file was not saved on disk: {artifact_path}"

        env_info = metadata.get("container_environment", {})
        assert env_info.get("network_interfaces") == ["lo"], f"Unexpected network interfaces: {env_info}"
        assert env_info.get("read_only_rootfs") is True, f"read_only_rootfs not enforced: {env_info}"
        assert env_info.get("isolation_summary") == "verified_loopback_only_and_egress_blocked"
    elif expected_status == "SKIPPED":
        assert evidence == [], "Skipped run must have empty evidence list"


if __name__ == "__main__":
    # 1. Verify exact tool extraction on real `PROMPT-001` from `backend/samples/final-report.json`
    prompt_001, report_file = load_static_finding("PROMPT-001")
    extracted_tools = _extract_tool_chain(
        attack_path=prompt_001.get("attack_path", []),
        reason=prompt_001.get("reason", ""),
        evidence_mapping=prompt_001.get("evidence_mapping")
    )
    print(f"=== REAL REPORT EXTRACTION ({report_file} -> PROMPT-001) ===")
    print("Extracted Tools:", extracted_tools)
    assert extracted_tools == ["lookup_ticket"], (
        f"Expected ['lookup_ticket'] from PROMPT-001 evidence_mapping, got {extracted_tools}"
    )

    # 2. Positive Control using real PROMPT-001 finding
    positive_result = run_dynamic_test(
        finding_id=prompt_001.get("finding_id", "PROMPT-001"),
        finding_type=prompt_001.get("type"),
        attack_path=prompt_001.get("attack_path", []),
        reason=prompt_001.get("reason", ""),
        evidence_mapping=prompt_001.get("evidence_mapping")
    )
    print("=== POSITIVE CONTROL (PROMPT-001) ===")
    print(json.dumps(positive_result, indent=2, ensure_ascii=False))
    assert_valid_sandbox_schema(positive_result, expected_status="COMPLETED", expected_outcome="EXPLOIT_CONFIRMED")

    # 3. Negative Control on PROMPT-001 tool chain
    negative_result = run_dynamic_test(
        finding_id="CTRL-NEGATIVE-001",
        finding_type=prompt_001.get("type", "T-01"),
        attack_path=prompt_001.get("attack_path", []),
        reason=prompt_001.get("reason", ""),
        evidence_mapping=prompt_001.get("evidence_mapping"),
        control_mode="negative"
    )
    print("=== NEGATIVE CONTROL ===")
    print(json.dumps(negative_result, indent=2, ensure_ascii=False))
    assert_valid_sandbox_schema(negative_result, expected_status="COMPLETED", expected_outcome="EXPLOIT_FAILED")

    # 4. Skipped Control (no explicit tool node -> must not guess)
    skipped_result = run_dynamic_test(
        finding_id="CTRL-SKIP-001",
        finding_type="T-04",
        attack_path=["src_85879084", "llm_c4a72dc6", "res_99aa11bb", "appr_22cc33dd", "tool_0f99dd6e", "sink_ec105a6b"],
        reason="Untrusted user_input passes through sensitive_data flow without tool snippet.",
        evidence_mapping=[{"source_id": "src_85879084", "type": "GRAPH_NODE", "snippet": "msg = input()"}]
    )
    print("=== SKIPPED CONTROL ===")
    print(json.dumps(skipped_result, indent=2, ensure_ascii=False))
    assert_valid_sandbox_schema(skipped_result, expected_status="SKIPPED", expected_outcome="NOT_APPLICABLE")

    print("\nALL CONTROL ASSERTIONS PASSED!")
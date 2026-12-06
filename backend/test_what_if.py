import json
from pathlib import Path

import pytest

from test_api import client, isolate_real_pipeline
from security_engine_adapter import SecurityEngineAdapter


@pytest.fixture
def what_if_report(client):
    sample_path = (
        Path(__file__).resolve().parent.parent
        / "security-engine"
        / "security_engine"
        / "examples"
        / "sample_all_relationship_types(1.2.0).json"
    )

    analysis = json.loads(
        sample_path.read_text(encoding="utf-8")
    )

    report = SecurityEngineAdapter()(analysis)

    assert report["findings_count"] == 12
    assert "original_analysis" in report

    response = client.post("/reports", json=report)
    assert response.status_code == 201

    return response.json()["report_id"], report


def make_change(node_id):
    return {
        "change_id": "test-change",
        "description": "Remove a node hypothetically",
        "removed_nodes": [node_id]
    }


def test_what_if_graph(client, what_if_report):
    report_id, report = what_if_report

    response = client.get(f"/reports/{report_id}/graph")
    assert response.status_code == 200

    graph = response.json()

    assert len(graph["nodes"]) == len(
        report["original_analysis"]["nodes"]
    )

    assert len(graph["relationships"]) == len(
        report["original_analysis"]["relationships"]
    )

    assert all(
        set(node) == {"id", "name", "type"}
        for node in graph["nodes"]
    )


def test_what_if_simulation(client, what_if_report):
    report_id, report = what_if_report
    url = f"/reports/{report_id}"

    original = client.get(url).json()
    graph_before = client.get(f"{url}/graph").json()

    assert "original_analysis" not in original

    node_id = report["findings"][0]["attack_path"][0]

    response = client.post(
        f"{url}/what-if",
        json=make_change(node_id)
    )

    assert response.status_code == 200, response.text

    result = response.json()
    comparison = result["comparison"]

    assert comparison["before_findings"] == 12
    assert comparison["removed_paths"] > 0

    assert comparison["before_findings"] == (
        comparison["removed_paths"]
        + comparison["retained_paths"]
    )

    assert comparison["after_findings"] == (
        comparison["added_paths"]
        + comparison["retained_paths"]
    )

    assert all(
        node_id not in finding["attack_path"]
        for finding in result["after"]["findings"]
    )

    assert client.get(url).json() == original
    assert client.get(f"{url}/graph").json() == graph_before


def test_what_if_invalid_node(client, what_if_report):
    report_id, _ = what_if_report

    response = client.post(
        f"/reports/{report_id}/what-if",
        json=make_change("nonexistent-node")
    )

    assert response.status_code == 422


def test_what_if_empty_change(client, what_if_report):
    report_id, _ = what_if_report

    response = client.post(
        f"/reports/{report_id}/what-if",
        json={
            "change_id": "empty",
            "description": "Empty change"
        }
    )

    assert response.status_code == 422


def test_what_if_unsupported_change(client, what_if_report):
    report_id, _ = what_if_report

    response = client.post(
        f"/reports/{report_id}/what-if",
        json={
            "change_id": "unsupported",
            "description": "Unsupported change",
            "added_nodes": []
        }
    )

    assert response.status_code == 422


def test_what_if_legacy_report(client, what_if_report):
    _, report = what_if_report

    legacy = dict(report)
    legacy.pop("original_analysis")

    response = client.post("/reports", json=legacy)
    assert response.status_code == 201

    report_id = response.json()["report_id"]

    assert client.get(
        f"/reports/{report_id}/graph"
    ).status_code == 409

    assert client.post(
        f"/reports/{report_id}/what-if",
        json=make_change("test-node")
    ).status_code == 409


def test_what_if_rate_limit(client, what_if_report):
    report_id, report = what_if_report

    response = client.post("/reports", json=report)
    assert response.status_code == 201

    second_id = response.json()["report_id"]

    for index in range(5):
        target_id = report_id if index % 2 == 0 else second_id

        response = client.post(
            f"/reports/{target_id}/what-if",
            json=make_change("nonexistent-node")
        )

        assert response.status_code == 422

    response = client.post(
        f"/reports/{second_id}/what-if",
        json=make_change("nonexistent-node")
    )

    assert response.status_code == 429
    assert "Retry-After" in response.headers


def test_what_if_remove_relationship(client, what_if_report):
    report_id, report = what_if_report

    path = report["findings"][0]["attack_path"]
    source, target = path[0], path[1]

    response = client.post(
        f"/reports/{report_id}/what-if",
        json={
            "change_id": "remove-edge",
            "description": "Remove a relationship hypothetically",
            "removed_relationships": [
                {
                    "source": source,
                    "target": target
                }
            ]
        }
    )

    assert response.status_code == 200, response.text

    result = response.json()

    assert result["comparison"]["removed_paths"] > 0

    for finding in result["after"]["findings"]:
        nodes = finding["attack_path"]
        assert (source, target) not in list(
            zip(nodes, nodes[1:])
        )


def test_what_if_preserves_external_context(
    client, what_if_report, monkeypatch
):
    import what_if_service

    _, original_report = what_if_report
    analysis = original_report["original_analysis"]

    external_context = {
        "impact": {
            "confidentiality_impact": "HIGH",
            "integrity_impact": "MODERATE",
            "availability_impact": "LOW",
        },
        "exploitability": {
            "validation_evidence": "STRONG_EXECUTION_EVIDENCE",
        },
        "exposure": {
            "public_accessibility": "EXTERNALLY_ACCESSIBLE",
        },
    }

    report = SecurityEngineAdapter()(
        analysis,
        external_context=external_context,
    )

    assert report["original_external_context"] == external_context

    response = client.post("/reports", json=report)
    assert response.status_code == 201, response.text

    report_id = response.json()["report_id"]
    url = f"/reports/{report_id}"

    original = client.get(url).json()

    captured_contexts = []
    real_engine = what_if_service.run_security_graph_detailed

    def capture_context(graph, external_context=None):
        assert external_context is not None

        captured_contexts.append(
            external_context.model_dump(mode="json")
        )

        return real_engine(
            graph,
            external_context=external_context,
        )

    monkeypatch.setattr(
        what_if_service,
        "run_security_graph_detailed",
        capture_context,
    )

    node_id = report["findings"][0]["attack_path"][0]

    response = client.post(
        f"{url}/what-if",
        json=make_change(node_id),
    )

    assert response.status_code == 200, response.text

    assert len(captured_contexts) == 2
    assert captured_contexts[0] == captured_contexts[1]

    for context in captured_contexts:
        for section, fields in external_context.items():
            for field, value in fields.items():
                item = context[section][field]

                assert item["value"] == value
                assert item["status"] == "REPORTED"
                assert item["provenance"] == "USER_ASSERTION"
                assert item["evidence"] == []

    result = response.json()

    assert result["before"]["findings_count"] == report["findings_count"]

    assert result["comparison"]["removed_paths"] > 0

    assert client.get(url).json() == original

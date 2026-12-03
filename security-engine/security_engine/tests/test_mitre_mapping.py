import json

import pytest

from security_engine.reporting.mitre_mapping import (
    MitreMapping,
    MitreMappingStatus,
    validate_evidence_references,
)


def test_mapped_requires_valid_technique_and_evidence_reference():
    mapping = MitreMapping(
        finding_id="F-001",
        status=MitreMappingStatus.MAPPED,
        technique_id="T1059.009",
        technique_name="Cloud API",
        evidence_references=("edge:llm->tool",),
        rationale="The evidence demonstrates the specific behavior described by the technique.",
    )

    assert mapping.status is MitreMappingStatus.MAPPED
    assert mapping.to_dict()["evidence_references"] == ["edge:llm->tool"]
    json.dumps(mapping.to_dict())


@pytest.mark.parametrize(
    "overrides",
    [
        {"technique_id": "T1059", "technique_name": "Command and Scripting Interpreter", "evidence_references": ()},
        {"technique_id": "T-1059", "technique_name": "Command and Scripting Interpreter", "evidence_references": ("e1",)},
        {"technique_id": "T1059", "technique_name": None, "evidence_references": ("e1",)},
    ],
)
def test_mapped_rejects_incomplete_or_malformed_mapping(overrides):
    values = {
        "finding_id": "F-001",
        "status": "MAPPED",
        "rationale": "Evidence-backed mapping.",
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "evidence_references": ("e1",),
    }
    values.update(overrides)
    with pytest.raises(ValueError):
        MitreMapping(**values)


def test_candidate_is_not_an_approved_mapping_but_requires_indicator_evidence():
    mapping = MitreMapping(
        finding_id="F-002",
        status="CANDIDATE",
        technique_id="T1567",
        technique_name="Exfiltration Over Web Service",
        evidence_references=("node:sink",),
        rationale="An external sink is present, but the web-service transport is not established.",
    )

    assert mapping.status is MitreMappingStatus.CANDIDATE
    assert mapping.to_dict()["status"] == "CANDIDATE"


def test_unmapped_does_not_allow_a_technique_id_or_name():
    mapping = MitreMapping(
        finding_id="F-003",
        status="UNMAPPED",
        rationale="The available graph evidence does not establish a specific ATT&CK behavior.",
    )
    assert mapping.technique_id is None
    assert mapping.evidence_references == ()

    with pytest.raises(ValueError, match="UNMAPPED"):
        MitreMapping(
            finding_id="F-003",
            status="UNMAPPED",
            technique_id="T1059",
            rationale="Not sufficiently supported.",
        )


def test_duplicate_evidence_references_are_rejected():
    with pytest.raises(ValueError, match="duplicates"):
        MitreMapping(
            finding_id="F-004",
            status="MAPPED",
            technique_id="T1059",
            technique_name="Command and Scripting Interpreter",
            evidence_references=("e1", "e1"),
            rationale="Duplicate reference test.",
        )


def test_evidence_reference_validation_checks_referential_integrity():
    mapping = MitreMapping(
        finding_id="F-005",
        status="MAPPED",
        technique_id="T1059",
        technique_name="Command and Scripting Interpreter",
        evidence_references=("edge:llm->tool",),
        rationale="Evidence-backed mapping.",
    )
    validate_evidence_references(mapping, {"edge:llm->tool", "node:tool"})

    with pytest.raises(ValueError, match="Unknown evidence"):
        validate_evidence_references(mapping, {"node:tool"})


def test_unmapped_can_retain_references_that_were_reviewed():
    mapping = MitreMapping(
        finding_id="F-006",
        status="UNMAPPED",
        evidence_references=("edge:llm->tool",),
        rationale="The edge proves tool invocation but not a specific adversary technique.",
    )
    assert mapping.evidence_references == ("edge:llm->tool",)

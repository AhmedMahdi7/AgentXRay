"""Evidence-based MITRE ATT&CK mapping contract.

This module models a mapping decision independently from Finding and the
Schema 1.2.0 graph models. It validates the shape of a decision; it does not
infer attacker behavior or decide whether a technique is semantically correct.
"""

from dataclasses import dataclass
from enum import Enum
import re
from typing import Iterable


class MitreMappingStatus(str, Enum):
    MAPPED = "MAPPED"
    CANDIDATE = "CANDIDATE"
    UNMAPPED = "UNMAPPED"


_TECHNIQUE_ID_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _required_text(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value.strip()


@dataclass(frozen=True)
class MitreMapping:
    """One Finding-level ATT&CK mapping decision.

    Evidence references are opaque stable identifiers supplied by the caller.
    Their existence can be checked against the report's evidence inventory via
    :func:`validate_evidence_references`.
    """

    finding_id: str
    status: MitreMappingStatus
    rationale: str
    technique_id: str | None = None
    technique_name: str | None = None
    evidence_references: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _required_text(self.finding_id, "finding_id")
        _required_text(self.rationale, "rationale")

        try:
            status = MitreMappingStatus(self.status)
        except (TypeError, ValueError) as exc:
            raise ValueError("status must be MAPPED, CANDIDATE, or UNMAPPED") from exc
        object.__setattr__(self, "status", status)

        refs = tuple(self.evidence_references)
        if any(not isinstance(ref, str) or not ref.strip() for ref in refs):
            raise ValueError("evidence_references must contain non-empty strings")
        if len(set(refs)) != len(refs):
            raise ValueError("evidence_references must not contain duplicates")
        object.__setattr__(self, "evidence_references", tuple(ref.strip() for ref in refs))

        if status in (MitreMappingStatus.MAPPED, MitreMappingStatus.CANDIDATE):
            technique_id = _required_text(self.technique_id, "technique_id")
            technique_name = _required_text(self.technique_name, "technique_name")
            if not _TECHNIQUE_ID_PATTERN.fullmatch(technique_id):
                raise ValueError("technique_id must match ATT&CK format T#### or T####.###")
            if not self.evidence_references:
                raise ValueError(f"{status.value} requires at least one evidence reference")
            object.__setattr__(self, "technique_id", technique_id)
            object.__setattr__(self, "technique_name", technique_name)
        elif self.technique_id is not None or self.technique_name is not None:
            raise ValueError("UNMAPPED must not contain a technique_id or technique_name")

    def to_dict(self) -> dict:
        """Return a JSON-serializable representation."""
        return {
            "finding_id": self.finding_id,
            "status": self.status.value,
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "evidence_references": list(self.evidence_references),
            "rationale": self.rationale,
        }


def validate_evidence_references(
    mapping: MitreMapping,
    available_references: Iterable[str],
) -> None:
    """Raise ValueError if any cited evidence reference is absent.

    This checks referential integrity only; it does not authenticate evidence
    or establish that it supports the selected ATT&CK technique.
    """
    available = set(available_references)
    missing = [ref for ref in mapping.evidence_references if ref not in available]
    if missing:
        raise ValueError(f"Unknown evidence reference(s): {', '.join(missing)}")

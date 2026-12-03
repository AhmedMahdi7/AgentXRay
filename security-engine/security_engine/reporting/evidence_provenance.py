"""Evidence provenance contract for report-local graph evidence.

This module validates provenance declarations and binds them to the exact
serialized evidence payload using SHA-256. A matching digest proves payload
consistency at report time; it does NOT authenticate the source or prove the
truth of the provenance declaration.
"""

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import re
from typing import Any, Mapping


class EvidenceProvenance(str, Enum):
    GRAPH_EVIDENCE = "GRAPH_EVIDENCE"
    CONFIG_FILE = "CONFIG_FILE"
    USER_ASSERTION = "USER_ASSERTION"
    RUNTIME_TEST = "RUNTIME_TEST"
    STATIC_ANALYSIS = "STATIC_ANALYSIS"


_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def evidence_payload_digest(payload: Any) -> str:
    """Return a stable digest for a JSON-compatible evidence payload."""
    try:
        canonical = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("Evidence payload must be JSON-serializable") from exc
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class EvidenceProvenanceRecord:
    evidence_reference: str
    provenance: EvidenceProvenance
    source_locator: str
    sha256: str
    evidence_kind: str

    def __post_init__(self) -> None:
        for field_name in ("evidence_reference", "source_locator", "evidence_kind"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must be a non-empty string")
            object.__setattr__(self, field_name, value.strip())
        try:
            normalized = EvidenceProvenance(self.provenance)
        except (TypeError, ValueError) as exc:
            raise ValueError("Unsupported evidence provenance") from exc
        object.__setattr__(self, "provenance", normalized)
        if not isinstance(self.sha256, str) or not _SHA256_PATTERN.fullmatch(self.sha256):
            raise ValueError("sha256 must be a lowercase 64-character SHA-256 hex digest")

    def to_dict(self) -> dict[str, str]:
        return {
            "evidence_reference": self.evidence_reference,
            "provenance": self.provenance.value,
            "source_locator": self.source_locator,
            "sha256": self.sha256,
            "evidence_kind": self.evidence_kind,
        }


def validate_evidence_provenance(
    evidence_inventory: Mapping[str, Mapping[str, Any]],
    provenance_by_reference: Mapping[str, EvidenceProvenanceRecord],
    required_references: tuple[str, ...] | list[str],
    *,
    require_runtime_test: bool = False,
) -> None:
    """Validate reference coverage, payload digests and optional runtime proof.

    USER_ASSERTION is allowed as traceable context but cannot independently
    support a MAPPED ATT&CK decision. MAPPED decisions can require at least one
    RUNTIME_TEST record. Provenance labels remain caller declarations.
    """
    runtime_seen = False
    for reference in required_references:
        if reference not in evidence_inventory:
            raise ValueError(f"Unknown evidence reference: {reference}")
        record = provenance_by_reference.get(reference)
        if not isinstance(record, EvidenceProvenanceRecord):
            raise ValueError(f"Missing or invalid provenance record for: {reference}")
        if record.evidence_reference != reference:
            raise ValueError(f"Provenance reference mismatch for: {reference}")
        actual_digest = evidence_payload_digest(evidence_inventory[reference]["evidence"])
        if record.sha256 != actual_digest:
            raise ValueError(f"Evidence digest mismatch for: {reference}")
        if record.provenance is EvidenceProvenance.USER_ASSERTION:
            continue
        if record.provenance is EvidenceProvenance.RUNTIME_TEST:
            runtime_seen = True
    if require_runtime_test:
        if any(
            provenance_by_reference[reference].provenance is EvidenceProvenance.USER_ASSERTION
            for reference in required_references
        ):
            raise ValueError("USER_ASSERTION cannot support a MAPPED MITRE decision")
        if not runtime_seen:
            raise ValueError("MAPPED MITRE decision requires at least one RUNTIME_TEST evidence record")

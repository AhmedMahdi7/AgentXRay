"""Deployment-provisioned registry of approved runtime test artifacts.

The registry is read-only at runtime. Its contents must be provisioned from a
trusted release/CI process, not from report input or an untrusted caller.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class TrustedTestArtifact:
    test_id: str
    sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.test_id, str) or not self.test_id.strip():
            raise ValueError("test_id must be a non-empty string")
        object.__setattr__(self, "test_id", self.test_id.strip())
        if not isinstance(self.sha256, str) or not _SHA256.fullmatch(self.sha256):
            raise ValueError("sha256 must be a lowercase 64-character SHA-256 digest")


class TrustedTestRegistry:
    """Immutable allow-list of test IDs and their approved artifact digests."""

    def __init__(self, artifacts: Mapping[str, str | TrustedTestArtifact]):
        normalized: dict[str, TrustedTestArtifact] = {}
        for test_id, value in artifacts.items():
            if isinstance(value, TrustedTestArtifact):
                artifact = value
                if artifact.test_id != test_id:
                    raise ValueError("Registry key must match artifact test_id")
            else:
                artifact = TrustedTestArtifact(test_id=test_id, sha256=value)
            if artifact.test_id in normalized:
                raise ValueError(f"Duplicate trusted test ID: {artifact.test_id}")
            normalized[artifact.test_id] = artifact
        self._artifacts = MappingProxyType(normalized)

    @classmethod
    def from_files(cls, root: str | Path, test_files: Mapping[str, str | Path]) -> "TrustedTestRegistry":
        """Build a registry from files constrained to a trusted root directory."""
        trusted_root = Path(root).resolve(strict=True)
        artifacts: dict[str, str] = {}
        for test_id, relative_path in test_files.items():
            candidate = (trusted_root / Path(relative_path)).resolve(strict=True)
            if candidate != trusted_root and trusted_root not in candidate.parents:
                raise ValueError(f"Test artifact escapes trusted root: {relative_path}")
            if not candidate.is_file():
                raise ValueError(f"Test artifact is not a regular file: {relative_path}")
            artifacts[test_id] = hashlib.sha256(candidate.read_bytes()).hexdigest()
        return cls(artifacts)

    def get(self, test_id: str) -> TrustedTestArtifact | None:
        return self._artifacts.get(test_id)

    def verify(self, test_id: str, artifact_sha256: str) -> None:
        approved = self.get(test_id)
        if approved is None:
            raise ValueError(f"Runtime test is not registered as trusted: {test_id}")
        if approved.sha256 != artifact_sha256:
            raise ValueError("Runtime test artifact digest does not match trusted registry")

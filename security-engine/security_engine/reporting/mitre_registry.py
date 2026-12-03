"""Curated MITRE ATT&CK Enterprise technique registry and evidence gate.

The registry is a versioned project snapshot, not a live ATT&CK feed. It does
not infer techniques from graph topology. Callers must supply evidence
references and evidence-kind labels; this module checks declared evidence
coverage, not the truth/authenticity of the underlying artifacts.
"""

from dataclasses import dataclass
from datetime import date
from types import MappingProxyType
from typing import Mapping

from security_engine.reporting.mitre_mapping import (
    MitreMapping,
    MitreMappingStatus,
)


REGISTRY_SNAPSHOT_DATE = date(2026, 11, 26)
REGISTRY_DOMAIN = "enterprise-attack"


@dataclass(frozen=True)
class TechniqueDefinition:
    technique_id: str
    name: str
    tactic: str
    description: str
    required_evidence_kinds: frozenset[str]
    disqualifying_shortcuts: tuple[str, ...]
    official_url: str


# Evidence kinds are controlled labels supplied by the evidence-review layer.
# A label is not proof by itself; its source must be independently reviewed.
_DEFINITIONS = (
    TechniqueDefinition(
        technique_id="T1698",
        name="Indirect Prompt Injection",
        tactic="Execution",
        description=(
            "Malicious instructions are embedded in content expected to be "
            "processed by an LLM, and that content is ingested by the LLM."
        ),
        required_evidence_kinds=frozenset({"INDIRECT_MALICIOUS_PROMPT", "LLM_INGESTION"}),
        disqualifying_shortcuts=(
            "An untrusted source node without evidence of embedded malicious instructions.",
            "A generic data-flow edge into an LLM without prompt-content evidence.",
        ),
        official_url="https://attack.mitre.org/techniques/T1698/",
    ),
    TechniqueDefinition(
        technique_id="T1699",
        name="Direct Prompt Injection",
        tactic="Execution",
        description=(
            "Malicious prompts are supplied directly through an LLM user interface "
            "to bypass safeguards or coerce unauthorized behavior."
        ),
        required_evidence_kinds=frozenset({"DIRECT_MALICIOUS_PROMPT", "LLM_INPUT"}),
        disqualifying_shortcuts=(
            "A user-input edge without evidence that the prompt is malicious.",
            "An indirect retrieved-content path; assess T1698 instead.",
        ),
        official_url="https://attack.mitre.org/techniques/T1699/",
    ),
    TechniqueDefinition(
        technique_id="T1059",
        name="Command and Scripting Interpreter",
        tactic="Execution",
        description="Abuse of command or script interpreters to execute commands, scripts, or binaries.",
        required_evidence_kinds=frozenset({"INTERPRETER_EXECUTION", "ADVERSARY_CONTROLLED_COMMAND_OR_SCRIPT"}),
        disqualifying_shortcuts=(
            "A tool invocation without evidence that an interpreter executed commands or scripts.",
            "A privileged tool label alone.",
        ),
        official_url="https://attack.mitre.org/techniques/T1059/",
    ),
    TechniqueDefinition(
        technique_id="T1059.009",
        name="Cloud API",
        tactic="Execution",
        description="Abuse of cloud APIs as command and scripting interfaces to execute adversary actions.",
        required_evidence_kinds=frozenset({"CLOUD_API_ABUSE", "ADVERSARY_DIRECTED_CLOUD_OPERATION"}),
        disqualifying_shortcuts=(
            "Any ordinary cloud API call or cloud integration.",
            "A tool named cloud_api without evidence of adversary-directed abuse.",
        ),
        official_url="https://attack.mitre.org/techniques/T1059/009/",
    ),
    TechniqueDefinition(
        technique_id="T1700",
        name="AI-Enabled Exfiltration",
        tactic="Exfiltration",
        description=(
            "Adversaries instruct enterprise AI agents to access and exfiltrate "
            "data by abusing the agents' connected capabilities or tools."
        ),
        required_evidence_kinds=frozenset({
            "AI_AGENT_OUT_OF_SCOPE_DATA_ACCESS",
            "AI_TOOL_OR_API_EXFILTRATION_ACTION",
            "SUCCESSFUL_EXTERNAL_DATA_TRANSFER",
        }),
        disqualifying_shortcuts=(
            "An LLM-to-tool invocation path without evidence of out-of-scope data access.",
            "A sensitive resource and external sink connected in a static graph without evidence of a successful transfer.",
            "Prompt injection indicators without evidence that the agent was instructed to exfiltrate data.",
        ),
        official_url="https://attack.mitre.org/techniques/T1700/",
    ),
    TechniqueDefinition(
        technique_id="T1567",
        name="Exfiltration Over Web Service",
        tactic="Exfiltration",
        description="Exfiltration of stolen data through an existing legitimate external web service.",
        required_evidence_kinds=frozenset({"SENSITIVE_DATA_TRANSFER", "EXTERNAL_WEB_SERVICE_TRANSFER"}),
        disqualifying_shortcuts=(
            "An external sink without evidence of data transfer.",
            "An outbound connection without evidence that sensitive/stolen data was transferred.",
        ),
        official_url="https://attack.mitre.org/techniques/T1567/",
    ),
    TechniqueDefinition(
        technique_id="T1567.002",
        name="Exfiltration to Cloud Storage",
        tactic="Exfiltration",
        description="Exfiltration of data to an external cloud storage service.",
        required_evidence_kinds=frozenset({"SENSITIVE_DATA_TRANSFER", "EXTERNAL_CLOUD_STORAGE_DESTINATION"}),
        disqualifying_shortcuts=(
            "A cloud-storage tool or destination without evidence of data transfer.",
            "Internal or authorized storage activity without adversary context.",
        ),
        official_url="https://attack.mitre.org/techniques/T1567/002/",
    ),
    TechniqueDefinition(
        technique_id="T1567.004",
        name="Exfiltration Over Webhook",
        tactic="Exfiltration",
        description="Exfiltration of data through a webhook mechanism.",
        required_evidence_kinds=frozenset({"SENSITIVE_DATA_TRANSFER", "WEBHOOK_DESTINATION"}),
        disqualifying_shortcuts=(
            "An external HTTP endpoint without evidence that it is a webhook.",
            "A webhook configuration without evidence of sensitive data transfer.",
        ),
        official_url="https://attack.mitre.org/techniques/T1567/004/",
    ),
    TechniqueDefinition(
        technique_id="T1041",
        name="Exfiltration Over C2 Channel",
        tactic="Exfiltration",
        description="Exfiltration of stolen data over an established command-and-control channel.",
        required_evidence_kinds=frozenset({"SENSITIVE_DATA_TRANSFER", "ESTABLISHED_C2_CHANNEL"}),
        disqualifying_shortcuts=(
            "An external sink or network connection without evidence of a C2 channel.",
            "A new outbound connection alone.",
        ),
        official_url="https://attack.mitre.org/techniques/T1041/",
    ),
    TechniqueDefinition(
        technique_id="T1078",
        name="Valid Accounts",
        tactic="Initial Access / Persistence / Privilege Escalation / Defense Evasion",
        description="Abuse of credentials for an existing valid account to gain or maintain access.",
        required_evidence_kinds=frozenset({"VALID_ACCOUNT_ABUSE", "UNAUTHORIZED_ACCOUNT_USE"}),
        disqualifying_shortcuts=(
            "A high-privilege identity node without evidence of unauthorized account use.",
            "A configured service identity or normal authenticated access.",
        ),
        official_url="https://attack.mitre.org/techniques/T1078/",
    ),
    TechniqueDefinition(
        technique_id="T1550.001",
        name="Application Access Token",
        tactic="Lateral Movement",
        description="Use of stolen application access tokens to bypass normal authentication.",
        required_evidence_kinds=frozenset({"STOLEN_APPLICATION_TOKEN", "TOKEN_REUSE_FOR_ACCESS"}),
        disqualifying_shortcuts=(
            "The presence of an application token or token field without evidence it was stolen.",
            "Ordinary token-based authentication.",
        ),
        official_url="https://attack.mitre.org/techniques/T1550/001/",
    ),
    TechniqueDefinition(
        technique_id="T1098.003",
        name="Additional Cloud Roles",
        tactic="Persistence / Privilege Escalation",
        description="Manipulation of an account to add cloud roles and increase or preserve access.",
        required_evidence_kinds=frozenset({"CLOUD_ROLE_MODIFICATION", "UNAUTHORIZED_PRIVILEGE_CHANGE"}),
        disqualifying_shortcuts=(
            "A principal that already has a high privilege level.",
            "A role assignment without evidence it was modified by an adversary or without authorization.",
        ),
        official_url="https://attack.mitre.org/techniques/T1098/003/",
    ),
)

TECHNIQUE_REGISTRY: Mapping[str, TechniqueDefinition] = MappingProxyType(
    {definition.technique_id: definition for definition in _DEFINITIONS}
)


class MitreSemanticValidationError(ValueError):
    """Raised when a claimed MAPPED decision fails the registry evidence gate."""


def get_technique(technique_id: str) -> TechniqueDefinition | None:
    """Return a curated Enterprise ATT&CK definition, or None if not registered."""
    return TECHNIQUE_REGISTRY.get(technique_id)


def validate_mapping_evidence_kinds(
    mapping: MitreMapping,
    evidence_kinds_by_reference: Mapping[str, str],
) -> None:
    """Validate registry membership and declared evidence-kind coverage.

    For MAPPED decisions, every required evidence kind must be represented by
    at least one cited reference. CANDIDATE decisions are checked for registry
    membership and reference labels, but may intentionally be incomplete.
    UNMAPPED decisions need no technique validation.

    This is a semantic policy gate over caller-declared evidence kinds. It does
    not inspect evidence payloads or independently verify their authenticity.
    """
    if mapping.status is MitreMappingStatus.UNMAPPED:
        return

    definition = get_technique(mapping.technique_id or "")
    if definition is None:
        raise MitreSemanticValidationError(
            f"Technique {mapping.technique_id!r} is not present in the curated registry"
        )

    missing_refs = [ref for ref in mapping.evidence_references if ref not in evidence_kinds_by_reference]
    if missing_refs:
        raise MitreSemanticValidationError(
            f"Evidence kind missing for reference(s): {', '.join(missing_refs)}"
        )

    supplied_kinds = {evidence_kinds_by_reference[ref] for ref in mapping.evidence_references}
    if mapping.status is MitreMappingStatus.MAPPED:
        missing_kinds = definition.required_evidence_kinds - supplied_kinds
        if missing_kinds:
            raise MitreSemanticValidationError(
                "MAPPED decision lacks required evidence kind(s): "
                + ", ".join(sorted(missing_kinds))
            )

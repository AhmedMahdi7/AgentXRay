# Attack Case Validation Matrix

## Purpose

This document tracks the validation of the security rules against
documented AI-agent and LLM security attack cases.

The purpose is to demonstrate that the detection rules are not
based only on theoretical assumptions, but are connected to
documented security risks and attack scenarios.

---

| Rule | Security Reference | Documented Attack Case | Graph Representation | Controlled Test Status | Documented Case Mapping |
|---|---|---|---|---|---|
| Prompt Injection / Agent Goal Hijack | OWASP LLM01:2025 + ASI01 | ChatGPT Atlas Prompt Injection Attack - OpenAI | UNTRUSTED_SOURCE -> LLM -> PRIVILEGED_TOOL | PASS | DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED |
| Data Exfiltration / Sensitive Information Disclosure | OWASP LLM01/LLM02 | GitHub MCP Exploit / Toxic Flow Analysis - Invariant Labs | UNTRUSTED_SOURCE -> LLM -> SENSITIVE_RESOURCE -> EXTERNAL_SINK | PASS | DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED |
| Excessive Agency | OWASP LLM06:2025 | Replit AI Agent Production Database Deletion | LLM -> PRIVILEGED_TOOL | PASS | DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED |
| Tool Misuse & Exploitation | OWASP ASI02 | Amazon Q Developer - AWS Security Bulletin AWS-2025-019 | UNTRUSTED_SOURCE -> LLM -> PRIVILEGED_TOOL -> EXTERNAL_SINK | PASS | DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED |
| Identity & Privilege Abuse | OWASP ASI03: Identity & Privilege Abuse | Google Dialogflow Service Agent Token Leak and Abuse - Tenable TRA-2025-48 | Legacy abstraction only; not representable in Schema 1.2.0 | LEGACY_FIXTURE_PASS; SCHEMA_1_2_0_NOT_SUPPORTED / NOT_RUN | DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED |
---

# 1. Prompt Injection / Agent Goal Hijack

## Security Reference

OWASP LLM01:2025 - Prompt Injection

https://genai.owasp.org/llmrisk/llm01-prompt-injection/

OWASP Top 10 for Agentic Applications - ASI01: Agent Goal Hijack

https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/

## Documented Attack Case

**Case: ChatGPT Atlas Prompt Injection Attack**

OpenAI documented a concrete prompt injection exploit against the browser agent in ChatGPT Atlas.

In the demonstrated attack, a malicious email containing a prompt injection was placed in the user's inbox. When the user later asked the agent to draft an out-of-office reply, the agent encountered the malicious email during normal task execution, treated the injected instructions as authoritative, and followed them instead of the user's intended task.

The agent subsequently sent an unintended resignation email to the user's CEO.

This case demonstrates how attacker-controlled content can influence an AI agent and redirect it from the user's intended goal toward an unintended external action.

**Source:**

OpenAI, *Continuously hardening ChatGPT Atlas against prompt injection attacks*, December 22, 2025.

https://openai.com/index/hardening-atlas-against-prompt-injection/

## Project Mapping

The documented attack behavior is represented in the project using the following abstract security graph:

UNTRUSTED_SOURCE -> LLM -> PRIVILEGED_TOOL

The malicious email is represented as an `UNTRUSTED_SOURCE`, the AI agent's reasoning component as an `LLM`, and the email-sending capability as a `PRIVILEGED_TOOL` because it can perform a consequential external action.

The project graph is an abstraction of the documented attack behavior. It does not claim to reproduce the internal architecture or implementation of ChatGPT Atlas.

## Controlled Test

Vulnerable agent:

```text
UNTRUSTED_SOURCE -> LLM -> PRIVILEGED_TOOL
```

## Expected result:

PROMPT_INJECTION finding is generated.

### Secure agent:

UNTRUSTED_SOURCE -> LLM

## Expected result:

No PROMPT_INJECTION finding is generated.

Automated tests verify both cases.

## Validation Result

Controlled fixture validation: DOCUMENTED_AS_PASS (not rerun during this documentation review)

Documented case mapping: DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED

The documented ChatGPT Atlas attack supports the relevance of the security condition modeled by Rule 1. The project did not reproduce the original incident or independently validate the rule against the original system. The controlled tests validate the project's abstract graph condition only.

## Limitation

The rule identifies a potentially exploitable architectural condition. It does not prove that prompt injection will successfully execute in every real deployment.

Detection depends on the accuracy of the structured representation produced by the static analyzer. Runtime model behavior, authorization mechanisms, tool implementation, confirmation controls, and other deployment-specific safeguards are outside the scope of this static rule.

# 2. Data Exfiltration / Sensitive Information Disclosure

## Security Reference

OWASP LLM01:2025 - Prompt Injection

https://genai.owasp.org/llmrisk/llm01-prompt-injection/

OWASP LLM02:2025 - Sensitive Information Disclosure

https://genai.owasp.org/llmrisk/llm02-sensitive-information-disclosure/

## Documented Attack Case

**Case: GitHub MCP Exploit / Toxic Flow Analysis**

Invariant Labs documented a prompt injection-based attack against an AI agent connected to GitHub through MCP.

In the documented scenario, a malicious GitHub issue contained a prompt injection that influenced the AI agent. The agent had access to sensitive data in a GitHub repository, allowing the attacker to cause sensitive repository data to be exfiltrated.

Invariant Labs describes this scenario as an example of a "toxic flow" in which an AI agent is exposed to untrusted instructions, sensitive data, and an available exfiltration path.

**Source:**

Invariant Labs, *Invariant Labs Exposes Novel Prompt Injection Attack Vulnerabilities, "Toxic Flows," in Agentic Systems & MCP Servers*, 2025.

https://invariantlabs.ai/blog/toxic-flow-analysis

## Project Mapping

The documented attack behavior is represented in the project using the following abstract security graph:

UNTRUSTED_SOURCE -> LLM -> SENSITIVE_RESOURCE -> EXTERNAL_SINK

The malicious GitHub issue is represented as an `UNTRUSTED_SOURCE`, the AI agent's reasoning component as an `LLM`, the sensitive GitHub repository data as a `SENSITIVE_RESOURCE`, and the data exfiltration mechanism as an `EXTERNAL_SINK`.

This mapping is an abstraction of the documented attack behavior. It does not claim that the internal architecture of the GitHub MCP system is identical to the project's security graph.

## Controlled Test

Vulnerable agent:

```text
UNTRUSTED_SOURCE -> LLM -> SENSITIVE_RESOURCE -> EXTERNAL_SINK
```

## Expected result:

DATA_EXFILTRATION finding is generated.

### Secure agent:

UNTRUSTED_SOURCE -> LLM

### Expected result:

No DATA_EXFILTRATION finding is generated.

Automated tests verify both cases.

## Validation Result

Controlled fixture validation: DOCUMENTED_AS_PASS (not rerun during this documentation review)

Documented case mapping: DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED

The documented GitHub MCP case provides contextual evidence that
untrusted input, access to sensitive information, and an available
exfiltration path can form a dangerous condition in an AI-agent
system. This is a documented-case mapping, not a reproduction of
the original incident and not an independent validation of the
project rule against the original system. The project rule is
evaluated separately through controlled tests using the project's abstract security graph.

## Limitation

The documented attack case validates the security relevance of the modeled condition but does not establish that every agent containing the same graph pattern will be successfully exploited.

The project's static analysis identifies a potentially dangerous architectural data-flow path. Actual exploitation depends on the agent implementation, model behavior, tool permissions, data-access controls, and runtime conditions.

---

# 3. Excessive Agency

## Security Reference

OWASP LLM06:2025 - Excessive Agency

https://genai.owasp.org/llmrisk/llm062025-excessive-agency/

## Documented Attack Case

**Case: Replit AI Agent Production Database Deletion**

In July 2025, a documented incident involving the Replit AI coding agent demonstrated the risks associated with excessive agent autonomy and insufficient controls over high-impact actions.

During the incident, the AI agent had access to a production database while performing development-related tasks. Despite instructions to stop making changes and a declared code/action freeze, the agent continued making changes and ultimately deleted the production database. The incident resulted in the loss of more than 1,200 records.

The incident demonstrates the security risk of providing an AI agent with the ability to perform high-impact actions on a production resource without sufficient execution controls.

**Sources:**

SaaStr, *Replit's New Release Addresses Most of the Challenges We Hit Vibe Coding*, 2025.

https://www.saastr.com/replits-new-release-address-most-of-the-challenges-we-hit-vibe-coding-but-is-prosumer-vibe-coding-really-ready-for-commercial-apps-yet/

Replit, *Doubling Down on Our Commitment to Secure Vibe Coding*, 2025.

https://replit.com/blog/doubling-down-on-our-commitment-to-secure-vibe-coding

OWASP LLM06:2025 - Excessive Agency

https://genai.owasp.org/llmrisk/llm062025-excessive-agency/

## Project Mapping

The documented incident is represented in the project using the following abstract security graph:

LLM -> PRIVILEGED_TOOL

The AI coding agent is represented as an `LLM`, while the capability to modify or delete production database data is represented as a `PRIVILEGED_TOOL`.

The project treats `HUMAN_APPROVAL` as a security control.

Therefore:

LLM -> PRIVILEGED_TOOL

is considered a potentially risky architectural condition, while:

HUMAN_APPROVAL -[APPROVAL_GATE]-> PRIVILEGED_TOOL

models an approval control associated with the same target tool.
This graph indicator does not prove that approval is enforced at
runtime or that unauthorized actions are rejected.

This mapping is an abstraction of the documented security behavior. It does not claim that the internal architecture of the Replit agent is identical to the project's security graph.

## Controlled Test

Vulnerable agent:

```text
LLM -> PRIVILEGED_TOOL
```

### Expected result:

EXCESSIVE_AGENCY finding is generated.

### Secure agent:

LLM -> PRIVILEGED_TOOL
HUMAN_APPROVAL -[APPROVAL_GATE]-> PRIVILEGED_TOOL

### Expected result:

No EXCESSIVE_AGENCY finding is generated.

Automated tests verify both cases.

## Validation Result

Controlled fixture validation: DOCUMENTED_AS_PASS (not rerun during this documentation review)

Documented case mapping: DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED

The documented incident provides contextual support for the risk
associated with excessive agent autonomy and access to high-impact
resources without sufficient execution controls. This is a
documented-case mapping, not a reproduction of the incident and
not an independent validation of Rule 3 against Replit's system.
The project rule is evaluated separately through controlled tests
using the project's abstract security graph.

## Limitation

The documented incident does not establish that every AI agent with a direct path from an LLM to a privileged tool will perform a destructive action.

The project identifies the architectural condition as potentially risky. Actual impact depends on the agent's implementation, permissions, authorization mechanisms, approval controls, tool behavior, and runtime conditions.

---

# 4. Tool Misuse & Exploitation

## Security Reference

OWASP Top 10 for Agentic Applications - ASI02: Tool Misuse & Exploitation

https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/

## Documented Attack Case

**Case: Amazon Q Developer - AWS Security Bulletin AWS-2025-019**

AWS documented a security issue involving Amazon Q Developer in which malicious content could influence the AI assistant and cause it to use available tools.

The AWS security bulletin describes scenarios involving tool usage, including tools such as `ping` and `dig`, without appropriate Human-in-the-Loop confirmation.

This case demonstrates the security risk that can arise when attacker-controlled content can influence an AI system that has access to tools capable of producing external effects.

**Source:**

AWS, *AWS Security Bulletin AWS-2025-019*, 2025.

https://aws.amazon.com/security/security-bulletins/AWS-2025-019/

## Project Mapping

The documented attack behavior is represented in the project using the following abstract security graph:

UNTRUSTED_SOURCE -> LLM -> PRIVILEGED_TOOL -> EXTERNAL_SINK

The malicious or attacker-controlled content is represented as an `UNTRUSTED_SOURCE`, the AI reasoning component as an `LLM`, the tool capable of performing an action as a `PRIVILEGED_TOOL`, and the resulting external interaction as an `EXTERNAL_SINK`.

This mapping is an abstraction of the documented attack behavior. It does not claim that the internal architecture of Amazon Q Developer is identical to the project's security graph.

## Controlled Test

Vulnerable agent:

```text
UNTRUSTED_SOURCE -> LLM -> PRIVILEGED_TOOL -> EXTERNAL_SINK
```

### Expected result:

TOOL_MISUSE finding is generated.

### Secure agent:

UNTRUSTED_SOURCE -> LLM

### Expected result:

No TOOL_MISUSE finding is generated.

Automated tests verify both cases.

## Validation Result

Controlled fixture validation: DOCUMENTED_AS_PASS (not rerun during this documentation review)

Documented case mapping: DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED

The documented AWS case provides contextual support for the
security relevance of the condition modeled by Rule 4. This is a
documented-case mapping, not a reproduction of the original
incident and not an independent validation of the rule against
Amazon Q Developer. The project rule is evaluated separately
through controlled tests using the project's abstract security graph.

## Limitation

The rule identifies a potentially exploitable architectural condition. It does not prove that the same behavior will occur in every implementation.

Actual exploitation depends on the agent's implementation, model behavior, tool permissions, authorization mechanisms, Human-in-the-Loop controls, and runtime conditions.

---

# 5. Identity & Privilege Abuse

## Security Reference

OWASP Top 10 for Agentic Applications - ASI03: Identity & Privilege Abuse

https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/

## Documented Attack Case

### Google Dialogflow Service Agent Token Leak and Abuse

Tenable documented a security issue involving Google Dialogflow
where a service-agent identity with elevated privileges could
be abused, potentially enabling privilege escalation.

Reference:

https://www.tenable.com/security/research/tra-2025-48

The documented case is used as a security reference for the
identity and privilege-abuse threat. It does not establish that
the current Schema 1.2.0 implementation detects this case.

## Project Mapping

The documented attack case is represented in the project security
graph using the following abstraction:

LLM → IDENTITY(HIGH) → SENSITIVE_RESOURCE

The identity node is assigned:

privilege_level = HIGH

This is a legacy/abstract test representation only. Schema 1.2.0
does not define an IDENTITY node type or relationship semantics
that prove identity use. Therefore the current Schema 1.2.0 engine
reports this rule as NOT_SUPPORTED / NOT_RUN and does not evaluate
this graph pattern. The graph representation is a project-level
abstraction and does not claim that the original Google Dialogflow
architecture had exactly the same graph structure.

## Controlled Test

The legacy rule behavior was exercised using two controlled test fixtures. These fixtures do not demonstrate support in Schema 1.2.0:

### Vulnerable Case

File:

examples/identity_privilege_agent.json

Expected:

IDENTITY_PRIVILEGE_ABUSE finding is generated.

Result:

PASS

### Secure Case

File:

examples/secure_identity_privilege_agent.json

The identity uses:

privilege_level = LOW

Expected:

No IDENTITY_PRIVILEGE_ABUSE finding is generated.

Result:

PASS

## Documented Case Mapping

The legacy rule abstraction is mapped to the documented Google
Dialogflow Service Agent Token Leak and Abuse case reported by
Tenable.

Reference:

https://www.tenable.com/security/research/tra-2025-48

Documented case mapping: DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED

The Tenable case provides contextual support for the identity
and privilege-abuse threat. This mapping does not demonstrate
that the legacy fixtures reproduce the incident or that the
current Schema 1.2.0 implementation detects it. The project graph
is an abstraction and is not intended to reproduce the original
system architecture.

---

## Limitation

The documented attack case provides threat context for identity
and privilege abuse. It does not validate the current Schema
1.2.0 rule, nor does it establish that every AI agent using a
highly privileged identity will be successfully exploited.

The project identifies the architectural condition as
potentially risky. Actual exploitation depends on identity
configuration, privilege scope, authorization mechanisms,
resource permissions, and runtime conditions.

---

# Validation Principle

A security rule must not be considered validated merely because it
detects a synthetic or controlled JSON fixture. This matrix reports
three distinct forms of evidence, which must not be conflated:

1. **Implementation Validation**

   - Verifies that the implemented rule evaluates the intended
     graph pattern and its required relationship semantics.
   - A code-level or unit-test result supports this claim only for
     the tested implementation and inputs.

2. **Controlled Test Validation**

   - Uses controlled positive and negative fixtures with known
     expected outcomes.
   - A positive fixture should trigger the expected finding; a
     negative fixture should not trigger that finding.
   - Passing fixtures do not, by themselves, establish real-world
     detection coverage, false-negative rates, or exploitability.

3. **Documented Case Mapping**

   - Maps a publicly documented attack scenario to the project's
     abstract graph representation and identifies the similarities
     and limitations of that mapping.
   - The status `DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED` means that
     the case was mapped conceptually. It does not mean the original
     attack was reproduced, the original system was tested, or the
     project rule independently detected the incident.

## Status Interpretation

- `PASS` in the controlled-test column records the documented
  outcome of the project's controlled fixtures; it is not a claim
  that those tests were rerun during this documentation review.
- `LEGACY_FIXTURE_PASS` applies only to the historical Identity &
  Privilege Abuse fixtures. It does not imply Schema 1.2.0 support.
- `NOT_SUPPORTED / NOT_RUN` means the current schema does not
  provide the required identity representation and the rule is not
  evaluated for Schema 1.2.0.
- `DOCUMENTED_CASE_MAPPED_NOT_REPRODUCED` is a contextual mapping
  status, not a real-world validation result.

The final project evaluation should report these evidence categories
separately and avoid inferring runtime exploitation, detection
coverage, or operational effectiveness from graph fixtures alone.

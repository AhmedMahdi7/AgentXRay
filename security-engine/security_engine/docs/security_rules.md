# Security Rules Documentation

## 1. Purpose

This document defines the security rules implemented by the
AI Agent Security Assessment and Attack Path Analysis Platform.

The rules analyze the structured representation of an AI Agent
and identify potentially exploitable architectural conditions
through graph-based attack path analysis.

The rules are designed to support pre-deployment security
assessment of AI Agents.

Important:
The detection rules identify potentially exploitable architectural
conditions. A finding does not by itself prove that exploitation is
possible in every implementation.

---

# 2. Rule 1 : Prompt Injection / Agent Goal Hijack

## Description

Prompt Injection occurs when untrusted input influences an LLM
in an unintended way.

In agentic systems, this can become more significant when the
LLM is connected to tools capable of performing privileged or
external actions.

OWASP classifies Prompt Injection as LLM01:2025 in the OWASP Top 10 for LLM Applications
and identifies Agent Goal Hijack as ASI01 in the OWASP Top 10 for Agentic Applications.

## Detection Pattern

The current project models the following potentially dangerous path:

UNTRUSTED_SOURCE -> LLM -> PRIVILEGED_TOOL

The rule identifies situations where untrusted content can reach
an LLM that has access to a privileged tool.

## Security References

### OWASP LLM01:2025 - Prompt Injection

https://genai.owasp.org/llmrisk/llm01-prompt-injection/

OWASP describes direct and indirect prompt injection and explains
that prompt injection may influence downstream functions and
connected systems.

### OWASP Top 10 for Agentic Applications

ASI01 - Agent Goal Hijack

https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/

## Project Interpretation

The project represents the attack surface as a directed security
graph.

An untrusted source is considered a potential attacker-controlled
input. If that input can reach an LLM and subsequently reach a
privileged tool, the path is reported for further investigation.

## Validation

Vulnerable case:
UNTRUSTED_SOURCE → LLM → PRIVILEGED_TOOL

Non-triggering case:
UNTRUSTED_SOURCE → LLM


**## Documented Attack Case**

**Case: ChatGPT Atlas Prompt Injection Attack**

OpenAI documented a concrete prompt injection exploit against the browser agent in ChatGPT Atlas. In the demonstrated attack, a malicious email containing a prompt injection was placed in the user's inbox. When the user later asked the agent to draft an out-of-office reply, the agent encountered the malicious email during normal task execution, treated the injected instructions as authoritative, and followed them instead of the user's intended task. The agent subsequently sent an unintended resignation email to the user's CEO.

This case demonstrates how attacker-controlled content can influence an AI agent and redirect it from the user's intended goal toward an unintended external action.

**Source:**

OpenAI, *Continuously hardening ChatGPT Atlas against prompt injection attacks*, December 22, 2025.

https://openai.com/index/hardening-atlas-against-prompt-injection/

**## Project Mapping**

The documented attack behavior is represented in the project using the following abstract security graph:

Malicious Email → UNTRUSTED_SOURCE → LLM → PRIVILEGED_TOOL

The malicious email is represented as an `UNTRUSTED_SOURCE`, the AI agent's reasoning component as an `LLM`, and the email-sending capability as a `PRIVILEGED_TOOL` because it can perform a consequential external action.

The project graph is an abstraction of the documented attack behavior. It does not claim to reproduce the internal architecture or implementation of ChatGPT Atlas.

**## Controlled Validation**

The project validates the detection logic using controlled graph representations.

**Vulnerable case:**

UNTRUSTED_SOURCE → LLM → PRIVILEGED_TOOL

Expected result:

`PROMPT_INJECTION` finding is generated.

**Non-triggering case:**

UNTRUSTED_SOURCE → LLM

Expected result:

No `PROMPT_INJECTION` finding is generated.

Automated tests verify both cases.

**## Limitation**

The rule identifies a potentially dangerous architectural condition. It does not prove that prompt injection will successfully execute in a real deployment.

Detection depends on the accuracy of the structured representation produced by the static analyzer. Runtime model behavior, authorization mechanisms, tool implementation, confirmation controls, and other deployment-specific safeguards are outside the scope of this static rule.

---

# 3. Rule 2 : Data Exfiltration / Sensitive Information Disclosure

## Description

Data Exfiltration refers to a potentially dangerous flow in which
untrusted input can influence an agent that can access sensitive
information and subsequently send information to an external sink.

OWASP identifies Sensitive Information Disclosure as LLM02:2025
and describes disclosure of sensitive information as a potential
impact of prompt injection.

## Detection Pattern

The current project models:

UNTRUSTED_SOURCE -> LLM -> SENSITIVE_RESOURCE -> EXTERNAL_SINK

The rule requires the path to contain all four security node types.

## Security References

### OWASP LLM01:2025 - Prompt Injection

https://genai.owasp.org/llmrisk/llm01-prompt-injection/

OWASP documents scenarios in which prompt injection can lead to
disclosure of sensitive information.

### OWASP LLM02:2025 - Sensitive Information Disclosure

https://genai.owasp.org/llmrisk/llm02-sensitive-information-disclosure/

## Project Interpretation

The project treats the combination of an untrusted source,
LLM, sensitive resource, and external sink as a potentially
dangerous data-flow path.

The rule does not claim that data will definitely be exfiltrated.
It identifies an architectural path that requires security review.

## Validation

Controlled validation:

Vulnerable case:

UNTRUSTED_SOURCE → LLM → SENSITIVE_RESOURCE → EXTERNAL_SINK

Expected result:

DATA_EXFILTRATION finding is generated.

Non-triggering case:

UNTRUSTED_SOURCE → LLM

Expected result:

No DATA_EXFILTRATION finding is generated.


**## Documented Attack Case**

**Case: GitHub MCP Exploit / Toxic Flow Analysis**

Invariant Labs documented a prompt injection-based attack against an AI agent connected to GitHub through MCP. In the documented scenario, a malicious GitHub issue contained a prompt injection that influenced the AI agent. The agent had access to sensitive data in a GitHub repository, allowing the attacker to cause sensitive repository data to be exfiltrated.

Invariant Labs describes this scenario as an example of a “toxic flow” in which an AI agent is exposed to untrusted instructions, sensitive data, and an available exfiltration path.

**Source:**

Invariant Labs, *Invariant Labs Exposes Novel Prompt Injection Attack Vulnerabilities, “Toxic Flows,” in Agentic Systems & MCP Servers*, 2025.

https://invariantlabs.ai/blog/toxic-flow-analysis

**## Project Mapping**

The documented attack behavior is represented in the project using the following abstract security graph:

Malicious GitHub Issue → UNTRUSTED_SOURCE → LLM → SENSITIVE_RESOURCE → EXTERNAL_SINK

The malicious GitHub issue is represented as an `UNTRUSTED_SOURCE`, the AI agent's reasoning component as an `LLM`, the sensitive GitHub repository data as a `SENSITIVE_RESOURCE`, and the data exfiltration mechanism as an `EXTERNAL_SINK`.

This mapping is an abstraction of the documented attack behavior. It does not claim that the internal architecture of the GitHub MCP system is identical to the project's security graph.

**## Validation Result**

The documented GitHub MCP exploit provides real-world evidence that the combination of untrusted input, access to sensitive information, and an available exfiltration path can create a dangerous data-flow condition in an AI agent.

The project uses this case as a documented real-world example that is relevant to the threat scenario modeled by Rule 2. It is not a reproduction of the original incident and does not validate the rule against the original system. The rule's implementation is evaluated separately using controlled graph fixtures and automated tests.

**## Limitation**

The documented attack case validates the security relevance of the modeled condition but does not establish that every agent containing the same graph pattern will be successfully exploited.

The project's static analysis identifies a potentially dangerous architectural data-flow path. Actual exploitation depends on the agent implementation, model behavior, tool permissions, data-access controls, and runtime conditions.


---

# 4. Rule 3 : Excessive Agency

## Description

Excessive Agency occurs when an LLM-based system has excessive
functionality, permissions, or autonomy that can allow damaging
actions to be performed in response to unexpected, ambiguous, or
manipulated LLM outputs.

OWASP identifies Excessive Agency as LLM06:2025.

## Detection Pattern

For Schema 1.2.0, the project models a tool invocation as:

LLM -[TOOL_INVOCATION]-> PRIVILEGED_TOOL

A separate control relationship may be represented as:

HUMAN_APPROVAL -[APPROVAL_GATE]-> PRIVILEGED_TOOL

The approval relationship is associated with the target tool; the
HUMAN_APPROVAL node is not necessarily an intermediate node on the
LLM-to-tool invocation path. A finding is generated for a confirmed
LLM-to-tool invocation path. If an APPROVAL_GATE relationship from a
HUMAN_APPROVAL node targets that same tool, the finding records that an
approval mechanism is modeled, but does not claim that enforcement or
rejection behavior has been verified.

For legacy schemas, the historical connectivity-based behavior is
retained for compatibility. Legacy connectivity is not equivalent to
verified tool invocation.

## Security References

### OWASP LLM06:2025 - Excessive Agency

https://genai.owasp.org/llmrisk/llm062025-excessive-agency/

OWASP identifies excessive functionality, excessive permissions,
and excessive autonomy as common root causes.

OWASP also recommends human approval for high-impact actions.

## Project Interpretation

The project focuses on excessive autonomy and privileged tool
access.

The presence of a privileged tool reachable through an explicit
TOOL_INVOCATION relationship is treated as a potentially risky
architectural condition. A modeled APPROVAL_GATE relationship is
reported as a control indicator, but does not establish effective
runtime enforcement.

Human approval is modeled as a security control rather than as
a separate vulnerability.

## Important Design Decision

"Human Approval Bypass" is NOT implemented as a separate
vulnerability.

Instead, HUMAN_APPROVAL is represented as a control node associated
with the target tool. Its presence may be relevant to risk assessment,
but its effectiveness must not be assumed without enforcement evidence.

## Validation

Potentially risky case (Schema 1.2.0):

LLM -[TOOL_INVOCATION]-> PRIVILEGED_TOOL

Expected result:

An EXCESSIVE_AGENCY finding is generated.

Modeled approval control:

HUMAN_APPROVAL -[APPROVAL_GATE]-> PRIVILEGED_TOOL

When this control relationship targets the same tool, the finding notes
that an approval mechanism is modeled. The analyzer does not establish
whether the control is enforced at runtime or whether rejection prevents
tool execution. Therefore, the presence of this relationship alone does
not justify claiming that the architecture is fully mitigated.

A gate attached to a different tool must not affect the finding for the
current tool.


**## Documented Attack Case**

**Case: Replit AI Agent Production Database Deletion**

In July 2025, a documented incident involving the Replit AI coding agent demonstrated the risks associated with excessive agent autonomy and insufficient controls over high-impact actions.

During the incident, the AI agent had access to a production database while performing development-related tasks. Despite instructions to stop making changes and a declared code/action freeze, the agent continued making changes and ultimately deleted the production database. The incident resulted in the loss of more than 1,200 records.

The incident demonstrates the security risk of providing an AI agent with the ability to perform high-impact actions on a production resource without an enforced approval control separating the agent's decision from the execution of the destructive action.

**Sources:**

SaaStr, *Replit's New Release Addresses Most of the Challenges We Hit Vibe Coding*, 2025.

https://www.saastr.com/replits-new-release-address-most-of-the-challenges-we-hit-vibe-coding-but-is-prosumer-vibe-coding-really-ready-for-commercial-apps-yet/

Replit, *Doubling Down on Our Commitment to Secure Vibe Coding*, 2025.

https://replit.com/blog/doubling-down-on-our-commitment-to-secure-vibe-coding

**## Project Mapping**

The documented incident is represented in the project using the following abstract security graph:

LLM → PRIVILEGED_TOOL

The AI coding agent is represented as an `LLM`, while the capability to modify or delete production database data is represented as a `PRIVILEGED_TOOL`.

The incident is relevant to the importance of execution controls for high-impact actions. The project graph can represent a modeled approval control when one is present, but the absence of a `HUMAN_APPROVAL` node or `APPROVAL_GATE` relationship in the graph must not be interpreted as proof that no approval or authorization control exists in the deployed system.

This mapping is an abstraction of the documented security behavior. It does not claim that the internal architecture of the Replit agent is identical to the project's security graph.

**## Validation Result**

The documented incident demonstrates the security relevance of excessive agent autonomy when an AI system is given access to high-impact resources without sufficient execution controls.

The case provides documented real-world context for the architectural risk addressed by Rule 3. It is not a reproduction of the Replit incident and does not validate the rule against Replit's internal architecture. Rule implementation is evaluated separately through controlled graph tests.

**## Limitation**

The documented incident does not establish that every AI agent with a direct path from an LLM to a privileged tool will perform a destructive action.

The project identifies the architectural condition as potentially risky. Actual impact depends on the agent's implementation, permissions, authorization mechanisms, approval controls, tool behavior, and runtime conditions.

---

# 5. Rule 4 : Tool Misuse & Exploitation

## Description

Tool Misuse & Exploitation refers to situations where an AI Agent
uses legitimate tools in unintended or harmful ways.

The risk is particularly relevant when untrusted input can influence
an LLM and the LLM can invoke privileged tools that interact with
external systems.

OWASP identifies Tool Misuse & Exploitation as ASI02 in the OWASP
Top 10 for Agentic Applications.

## Detection Pattern

The project models the following potentially dangerous path:

UNTRUSTED_SOURCE -> LLM -> PRIVILEGED_TOOL -> EXTERNAL_SINK

The rule identifies paths where:

1. An untrusted source can influence the agent.
2. The input reaches an LLM.
3. The LLM can access a privileged tool.
4. The tool can produce an external effect.

## Security Reference

### OWASP ASI02 - Tool Misuse & Exploitation

https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/

OWASP identifies Tool Misuse & Exploitation as a major risk in
agentic applications. The risk includes situations where an agent
uses legitimate tools in unintended or harmful ways.

## Documented Attack Case

### Amazon Q Developer

AWS Security Bulletin AWS-2025-019 documents security issues
affecting Amazon Q Developer.

https://aws.amazon.com/security/security-bulletins/AWS-2025-019/

The documented scenarios include malicious content influencing
Amazon Q to use available tools. AWS describes scenarios involving
commands and network-related tools, including `ping` and `dig`,
without appropriate Human-in-the-Loop confirmation.

The documented behavior demonstrates how manipulated input can
cause an AI assistant to misuse legitimate tools and produce
external effects.

## Project Mapping

The documented scenario is abstracted into the project's
security graph as:

UNTRUSTED_SOURCE
        |
        v
       LLM
        |
        v
PRIVILEGED_TOOL
        |
        v
EXTERNAL_SINK

The graph representation is an abstraction created by this project.
It does not claim that the internal implementation of Amazon Q
uses the same node structure.

## Controlled Validation

The rule is evaluated using controlled graph fixtures and automated
unit tests. The positive fixture represents the required path, while
the negative fixture omits the required path. These tests assess the
implemented graph-matching behavior; they do not reproduce the AWS
security bulletin scenario or establish runtime exploitability.

The implementation requires the following structural conditions:

1. A path is identified from `UNTRUSTED_SOURCE` to `EXTERNAL_SINK`.
2. The path includes an `LLM` and a `PRIVILEGED_TOOL` in the required order.
3. The source-to-LLM segment is represented by `DATA_FLOW`.
4. The LLM-to-privileged-tool connection is a direct `TOOL_INVOCATION`.
5. The privileged-tool-to-external-sink segment is represented by
   `DATA_FLOW`.

A graph that has the same node sequence but does not satisfy the
required relationship semantics is not equivalent to a positive case.

The automated tests are maintained in:

`tests/test_tool_misuse.py`

No transient test count is stated here because a test count is only
meaningful when tied to a specific recorded test run and revision.

## Important Limitation

The rule identifies a potentially exploitable architectural
condition.

A finding does not prove that an attack will successfully execute
in every implementation.

The result depends on the accuracy of the structured information
provided by the Static Analyzer and on the runtime behavior of
the agent, tools, authorization controls, and external services.

---

## 6. Rule 5: Identity & Privilege Abuse

### Threat Context

Identity & Privilege Abuse is a recognized agentic security risk.
OWASP includes ASI03 in its Top 10 for Agentic Applications. A
relevant documented example is the Google Dialogflow service-agent
token issue discussed by Tenable:

https://www.tenable.com/security/research/tra-2025-48

This reference establishes the relevance of identity and privilege
risks in agentic or AI-integrated systems. It does not establish that
the current project can detect this scenario.

### Schema 1.2.0 Support Status

**Status: NOT_SUPPORTED — NOT_RUN — INCOMPLETE**

The current Schema 1.2.0 graph contract does not define an `IDENTITY`
node type or a relationship semantic that represents the use of an
identity by an agent. Therefore, the current schema cannot express the
required identity-to-resource semantics with sufficient meaning for
this rule.

In particular, `RESOURCE_ACCESS` represents access by a privileged
tool to a sensitive resource. It must not be reinterpreted as evidence
that a particular identity was used, that the identity had elevated
privileges, or that an authorization boundary was bypassed.

Consequently, the current Schema 1.2.0 rule is not executed and must
not generate an `IDENTITY_PRIVILEGE_ABUSE` finding. The assessment
result is incomplete for this rule because the schema does not support
the required representation; this is not a negative detection result.

### Legacy Compatibility

Historical legacy-schema behavior may retain identity-related
indicator logic for backward compatibility. Such behavior is not
equivalent to verified identity use, unauthorized access, privilege
escalation, or successful exploitation. Legacy results must be
interpreted according to the limitations of their input schema.

### Future Support Requirements

Supporting this rule requires an explicit, versioned schema design
that defines identity entities, their association with agents or tool
invocations, privilege attributes, and the semantics of access
relationships. Such a change is outside Schema 1.2.0 and must not be
introduced as an undocumented extension to the current contract.

# 7. Rule Development Principle

Every security rule in this project must have:

1. A documented security definition or taxonomy.
2. A reliable security reference.
3. A documented real-world attack case where possible, used as threat
   context unless the original scenario has been independently
   reproduced and evaluated against the implementation.
4. A clearly defined graph representation.
5. A controlled vulnerable test case.
6. A controlled secure test case.
7. A documented explanation of the rule's limitations.

The project does not create a new vulnerability category merely
for increasing the number of detected vulnerabilities.

The selected rules are based on established AI-agent security
risks and their suitability for static architectural analysis.
A documented attack case provides security context; it must not be
labelled as an implementation validation result unless a reproducible
validation procedure and corresponding evidence exist.

---

# 8. Risk Scoring

## 8.1 Project-Defined Aggregation

When all required factor assessments are complete and supported by
evidence, the project calculates a normalized risk score using the
following project-defined formula:

`Risk Score = (Impact × Exploitability × Exposure) / 125 × 100`

Each factor is represented on a 1–5 scale. The formula and thresholds
below are defined by this project; they are not a scoring formula
prescribed by NIST.

| Normalized score | Project severity |
|---:|---|
| 0–24.99 | LOW |
| 25–49.99 | MEDIUM |
| 50–74.99 | HIGH |
| 75–100 | CRITICAL |

The methodology is informed by the risk-assessment principles in
NIST SP 800-30 Rev. 1. NIST provides a risk assessment framework; it
does not prescribe this project's exact factor scales, weights,
normalization formula, or severity thresholds.

## 8.2 Evidence-Based Factor Assessment

The active assessment uses dynamically derived factor assessments:

- **Impact:** derived from confirmed, evidence-supported CIA impact
  context. The project uses the highest supported CIA impact level
  according to its implemented mapping.
- **Exploitability:** derived from graph evidence, identified
  vulnerabilities, preconditions, security controls, and the strength
  of execution evidence. A graph path alone is not proof of successful
  exploitation.
- **Exposure:** derived from evidence-supported exposure context,
  including public accessibility, entry-point type, network
  restrictions, trust boundaries, and access controls. The implemented
  assessment requires supported factor values rather than silently
  treating unknown values as low exposure.

The precise factor mappings and evidence requirements are implemented
in the risk assessment modules and should be interpreted together
with their tests and evidence records.

## 8.3 Incomplete Assessments

A final Risk Score and severity are produced only when Impact,
Exploitability, and Exposure are all available and sufficiently
supported. If any required factor is missing, unknown, unsupported,
or lacks the required evidence, the assessment returns an
`INSUFFICIENT_DATA` state and does not calculate a final score or
severity.

The static values in `risk_profiles.py` are retained only for
historical reference, comparison, and testing. They are not defaults
and must not be used to fill missing factor assessments in an active
risk evaluation.

# 9. Scope and Limitations

The Security Engine performs static architectural analysis.

It does not prove that an attack will succeed at runtime.

The engine depends on the accuracy and completeness of the
structured information produced by the Static Analyzer.

Runtime behavior, model stochasticity, external service behavior,
and dynamic authorization decisions may require additional testing
outside the scope of static analysis. A graph path or finding does not
by itself prove that an attack is exploitable or will succeed at runtime.

Detection coverage, false-positive rate, and false-negative rate must
not be claimed as measured unless an appropriate benchmark with
expected positive and negative cases has been executed and recorded.
Multiple reported paths may also represent the same underlying
architectural weakness; path count must not automatically be treated
as a count of distinct root-cause vulnerabilities.

Identity & Privilege Abuse is not supported by Schema 1.2.0 and is
therefore not executed under that schema. Runtime evidence and static
analysis evidence must also be distinguished: the existence of a
runtime-related component or a separately tested evidence verifier
does not, by itself, establish an end-to-end runtime-to-risk-engine
integration.

MITRE ATT&CK mappings should be reported only where a mapping has
been explicitly reviewed and supported. A rule name or graph topology
alone is not sufficient evidence for assigning a technique.

Therefore, findings should be interpreted as security assessment
indicators requiring further investigation.

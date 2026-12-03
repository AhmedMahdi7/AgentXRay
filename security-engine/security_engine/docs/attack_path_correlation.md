# Attack Path Correlation

## Purpose

The correlation layer groups security findings according to their
`attack_path` values. It does not replace, merge, or remove the original
findings. Each finding remains associated with its originating security rule.

The implementation exposes two distinct operations:

- `correlate_findings()` groups findings by exact path equality.
- `correlate_attack_chains()` validates candidate paths against a directed
  security graph and correlates findings whose valid paths are contiguous
  subpaths of a qualifying candidate chain.

These operations have different validation semantics and must not be treated
as interchangeable.

## Exact Finding Correlation

Version 1 uses deterministic exact-path matching in `correlate_findings()`.
Two findings are grouped only when their `attack_path` lists contain the same
node identifiers in the same order.

Example:

Finding A:

`input -> llm -> tool`

Finding B:

`input -> llm -> tool`

These findings are placed in one correlation group.

A different path, including a path with an additional node, remains in a
separate group. This function groups the supplied path values; it does not
independently verify that the nodes or edges exist in the security graph.

## Attack-Chain Correlation

`correlate_attack_chains()` performs additional graph-based checks. A candidate
chain is accepted only when:

1. The candidate path is non-empty.
2. Node identifiers are not repeated (simple-path condition).
3. Every node identifier exists in the supplied graph.
4. Every consecutive directed edge in the candidate path exists in the graph.
5. The required node types occur in the required order along the path.

The required type sequence is:

```text
UNTRUSTED_SOURCE
    ->
LLM
    ->
PRIVILEGED_TOOL
    ->
SENSITIVE_RESOURCE
    ->
EXTERNAL_SINK
```

The required node types do not need to be adjacent. Intermediate nodes are
allowed, provided the required types occur in order along the candidate path.

After validating a candidate chain, the implementation associates findings
whose own paths are valid directed graph paths and are contiguous subpaths of
the candidate chain. A shared node alone is not sufficient for association.

### Interpretation and Limitation

The result is a **validated graph-topology pattern**, not proof of a complete
attack flow, vulnerability exploitability, successful exploitation, or runtime
execution. The checks establish structural properties of the supplied graph
and finding paths only. They do not establish that the modeled interactions
are executable in the deployed agent, that required preconditions hold, or
that security controls can be bypassed.

## Attack Path vs. Attack-Chain Candidate

### Attack Path

An Attack Path is the ordered list of node identifiers carried by a finding.
It describes a modeled connection between security-relevant components. Its
presence alone does not establish that the path is valid in the graph or
exploitable at runtime.

### Validated Attack-Chain Candidate

A validated attack-chain candidate is a finding path that passes the graph
checks and required ordered-node-type check described above, with relevant
findings associated through contiguous subpath matching.

The term does not mean that an attack has occurred or that exploitation has
been demonstrated. It is a graph-correlation result only.

## Correlation Scope

Version 1 intentionally uses deterministic exact-path matching for finding
groups. It does not perform heuristic path clustering, partial-path similarity
scoring, root-cause deduplication, or semantic equivalence analysis.

Consequently, separate paths may represent related behavior or a shared
underlying weakness without being grouped by `correlate_findings()`. Conversely,
findings with identical path lists are grouped even though this grouping does
not prove that they share one root cause.

## Security Graph Taxonomy

The project represents an AI-agent architecture as a directed security graph.
Nodes represent security-relevant components or entities, while directed
relationships represent modeled interactions between them.

### Node Types Relevant to Schema 1.2.0

The following node types are part of the Static Analyzer Schema 1.2.0
representation used by the current analysis contract:

- `UNTRUSTED_SOURCE` — an external or untrusted input source that may influence
  the agent, such as user-controlled input or attacker-controlled content.
- `LLM` — the language model responsible for reasoning or decision-making.
- `PRIVILEGED_TOOL` — a tool available to the agent that can perform privileged
  or security-sensitive actions.
- `SENSITIVE_RESOURCE` — a resource containing sensitive information or
  requiring protection, such as a database or repository.
- `EXTERNAL_SINK` — an external destination or endpoint to which information
  or effects may be sent.
- `HUMAN_APPROVAL` — a modeled human approval or authorization control. Its
  presence in the graph does not by itself prove that approval is enforced at
  runtime.

### Internal Model vs. Schema 1.2.0: IDENTITY

The internal Security Engine model defines an `IDENTITY` node type. However,
Static Analyzer Schema 1.2.0 does not define `IDENTITY` as an input node type
or provide relationship semantics that establish identity use. Therefore, the
presence of `IDENTITY` in the internal model does not mean the current
Schema 1.2.0 analyzer contract supplies supported identity evidence.

The Identity & Privilege Abuse rule is consequently `NOT_SUPPORTED` and
`NOT_RUN` for Schema 1.2.0. Legacy or manually constructed internal graph
fixtures do not change that schema-level support status and must not be
presented as current Schema 1.2.0 detection capability.

### Node Attributes

Internal graph nodes may contain attributes such as:

- `id` — unique node identifier.
- `name` — human-readable node name.
- `type` — security graph node type.
- `privilege_level` — optional internal-model attribute; it does not establish
  that Schema 1.2.0 provides identity semantics.

### Relationships

Relationships are directed edges represented as `source -> target`. They
express the direction of a modeled interaction or data/control flow. For
example, `UNTRUSTED_SOURCE -> LLM` represents an untrusted source influencing
or providing input to the LLM in the graph model.

The meaning of a relationship depends on its declared type and the schema
contract. A directed edge alone does not prove that the corresponding action
is permitted, executed, or exploitable at runtime.

## Simple-Path Validation

Candidate attack-chain paths must not repeat node identifiers. The path
search implementation uses NetworkX simple-path enumeration, and
`correlate_attack_chains()` independently rejects repeated node identifiers
when validating candidate and finding paths. A cyclic walk is therefore not
accepted as a valid candidate chain by this correlation function.

## Validation

The targeted unit test module was executed during this documentation review:

```text
python -m pytest security_engine/tests/test_attack_path_correlation.py -q
11 passed in 0.25s
```

This result verifies that the 11 tests in that module passed in the review
environment at the time of execution. It is not a result for the complete
Security Engine test suite and does not measure detection quality, detection
coverage, false-positive rate, false-negative rate, or real-world attack
reproduction.

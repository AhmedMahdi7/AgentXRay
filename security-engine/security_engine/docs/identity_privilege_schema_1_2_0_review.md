# Identity Privilege Rule — Schema 1.2.0 Compatibility Review

## Decision

`IDENTITY_PRIVILEGE_ABUSE` is reported as `NOT_SUPPORTED` for Schema 1.2.0 inputs.

## Evidence

The supplied Static Analyzer 1.2.0 source declares and emits these node types:

- `UNTRUSTED_SOURCE`
- `LLM`
- `SENSITIVE_RESOURCE`
- `PRIVILEGED_TOOL`
- `EXTERNAL_SINK`
- `HUMAN_APPROVAL`

It does not define or emit an `IDENTITY` node. Its documented relationship types are `DATA_FLOW`, `CONTROL_FLOW`, `TOOL_INVOCATION`, `RESOURCE_ACCESS`, `APPROVAL_GATE`, and `UNKNOWN`.

The relationship contract defines `RESOURCE_ACCESS` as a privileged tool accessing a sensitive resource. It does not define a relationship that means an LLM or tool uses a particular identity. Therefore the engine must not infer identity usage from graph connectivity or reinterpret an existing relationship type.

## Implementation behavior

For Schema 1.2.0, the rule returns:

- `applicability = NOT_SUPPORTED`
- `execution_status = NOT_RUN`
- `complete = false`
- no findings

This remains true even if an `IDENTITY` node is manually inserted into a 1.2.0 graph without a corresponding contract-defined identity-use relationship semantic.

Legacy inputs retain the prior potential-indicator behavior for backward compatibility. That behavior is not proof of unauthorized access, privilege abuse, or exploitation.

## Required upstream contract change

To support this rule in a future analyzer contract, the analyzer owner must propose and document:

1. How an identity is discovered and represented as a node.
2. Which relationship connects a principal/agent/tool to the identity it uses.
3. Which relationship or evidence connects that identity to the accessed resource.
4. Evidence requirements and limitations for each relationship.
5. Positive and negative analyzer tests demonstrating the semantics.

Do not add a new node or relationship type to Schema 1.2.0 unilaterally. Any contract extension requires explicit team approval and versioning.

## Validation

- Added regression test: a manually inserted HIGH `IDENTITY` node plus `UNKNOWN` edges in a Schema 1.2.0 graph remains `NOT_SUPPORTED`.
- Existing legacy identity test remains in place.
- Full suite: 207 passed.
- `compileall`: passed.

# Relationship types (schema 1.2.0)

Every relationship in the analyzer output has a `type`. The type says **what kind of link** the code
shows between two nodes, so the Security Engine does not have to infer meaning from connectivity alone.

```json
{
  "id": "rel_…",
  "source": "llm_c4a72dc6",
  "target": "tool_aa552d96",
  "type": "TOOL_INVOCATION",
  "evidence": { "file": "app.py", "line": 56, "snippet": "agent = create_react_agent(llm, [fetch_page, lookup_ticket, …])" },
  "attributes": { "basis": "explicit" }
}
```

## Ground rules

1. **A type is assigned only from evidence in the code.** If the code shows that two nodes are connected but
   does not show *which kind* of connection it is, the type is `UNKNOWN`. Nothing is inferred to complete a path.
2. **`evidence` is the line that proves the relationship** (file, line, snippet): the call where a value lands,
   the registering call, the line that reads the resource, the approval prompt. For `UNKNOWN` it is the best
   location available. `evidence` is `null` only if no source location can be attributed (the current rules
   always have one).
3. **One relationship per `source` → `target` pair.** If a pair has several pieces of evidence, the strongest
   wins: `DATA_FLOW` / `TOOL_INVOCATION` / `RESOURCE_ACCESS` / `APPROVAL_GATE` over `CONTROL_FLOW` over `UNKNOWN`.
4. `attributes.basis` says **how** the relationship was found. `attributes.reason` is present **only on `UNKNOWN`**
   and says **why** it could not be classified. `attributes.operations` lists what was done (for example
   `database_read`, `secret_read`, `network_write`) where known.
5. `source` and `target` are unchanged from schema 1.0.0: same node IDs, same pairs.

## The six types

| Type | Meaning | Typical `source` → `target` |
|---|---|---|
| `DATA_FLOW` | A value or content moves from the source to the target. | untrusted source → LLM; resource → LLM; LLM → sink; tool → sink |
| `CONTROL_FLOW` | The source **decides whether or when** the target runs (the request triggers the handler, or a tracked value is in the condition guarding the call), but **no value is shown moving into it**. Weaker than `DATA_FLOW`. Being in the same function, or running earlier, is **not** enough. | source → LLM; LLM → sink |
| `TOOL_INVOCATION` | The LLM is allowed to call the tool. | LLM → privileged tool |
| `RESOURCE_ACCESS` | The tool reads or writes the resource. | privileged tool → sensitive resource |
| `APPROVAL_GATE` | A human approval step is positioned to run **before** the target. | human approval → privileged tool or external sink |
| `UNKNOWN` | A link exists in the code but the evidence does not establish its kind. See reasons below. | any |

## What each type does NOT prove
- `TOOL_INVOCATION` proves the tool is **registered with, and so callable by,** the LLM. It does not prove the tool is ever executed. Evidence is the registering call.
- `APPROVAL_GATE` proves an approval mechanism is **configured or positioned before** the target. It does not prove a rejection blocks execution, and `interrupt_before=["tools"]` is checked as a flag only (no check that the graph is resumed with a human decision).
- `basis` values such as `same_scope` and `tool_output` that remain on `UNKNOWN` edges are **labels of where the link was found**, not classification logic. Classification is decided by `type` and `reason`.

## When each type is assigned

### DATA_FLOW
| `basis` | Assigned when | Evidence line |
|---|---|---|
| `variable_flow` | A value read from a source or resource reaches the arguments of the call that uses the LLM, directly or through assigned variables (`msg = request.json["q"]; prompt = f"…{msg}"; llm.invoke(prompt)`). For an HTTP or chat handler, its parameters count as the input. Or the **LLM's output** reaches the arguments of a sink call, or a file handle opened by it (`out = llm.invoke(…); requests.post(url, json=out)`). | The call where the value lands |
| `tool_return` | A source is read inside a tool registered with the LLM **and the value reaches a `return` of that tool** (through assignments, wrapped calls, lambda / arrow bodies). Attributes `via_tool` and `registered_at` (file, line, snippet of the registering call) are added. | The `return` line |
| `prebuilt_tool_output` | A prebuilt library tool (for example a Tavily search tool) is registered with the LLM. The library's contract is that it returns web content; the code is not visible. | The tool construction |
| `in_tool_body` | A tool performs an outbound write (HTTP POST/PUT/PATCH/DELETE, email, message, cloud upload) to an external sink. | The write call |

### CONTROL_FLOW
| `basis` | Assigned when | Evidence line |
|---|---|---|
| `handler_triggers` | An HTTP or chat handler (the source) contains the LLM call, but no value from the request reaches it (for example a constant prompt). The request triggers the model call. | The LLM call |
| `conditional_on_value` | The target call sits inside an `if` / `while` / `for` / ternary in the same function whose **test uses a tracked value** (the source's value, or the LLM's output), but the value is not passed into the call itself. | The line with the condition |

`same_scope_sequence` was **removed in 1.2.0**: two operations in one function, one after the other, is now `UNKNOWN` (`sequence_only_no_dependence`).

### TOOL_INVOCATION
| `basis` | Assigned when | Evidence line |
|---|---|---|
| `explicit` | The tool is passed to the call that builds or calls the model (`create_react_agent(llm, [tool])`, `tools=[…]`, a tool schema inside the model call), **and** that call names its model (constructed inline, or a variable bound to the model or to an agent built from it). | The registering call |

### RESOURCE_ACCESS
| `basis` | Assigned when | Evidence line |
|---|---|---|
| `in_tool_body` | A tool's body reads or writes a sensitive resource: an environment secret, a sensitive file, a database, cloud service, or vector store. This includes variables bound outside the tool (`db = sqlite3.connect(…)` at module level, used as `db.execute(…)` in the tool). `operations` shows the kind (`database_read` for `SELECT`, `database_write` for `DELETE`, and so on). | The line that touches the resource |

### APPROVAL_GATE
| `basis` | Assigned when | Evidence line |
|---|---|---|
| `in_tool_body` | An approval prompt (`input("Approve? (y/n)")`, `click.confirm`, `interrupt(…)`) is inside the tool and **runs before the tool's first operation**. | The prompt |
| `explicit` | The call that registers the tool carries a framework flag that **enables** approval: `interrupt_before=["tools"]`, `interrupt_after=["agent"]`, `require_approval=True`, `permission_mode="default"`, a `can_use_tool` callback, or `HumanApprovalCallbackHandler`. | The flag |
| `decorator` | The tool function carries an approval decorator (`@require_approval`). | The decorator |
| `same_scope` | Outside any tool, an approval prompt comes before a sink in the same function. | The prompt |

### UNKNOWN: reasons
`attributes.reason` always says why. The engine should treat `UNKNOWN` as **connectivity only**: it is neither a confirmed path nor a mitigation.

| `reason` | Meaning |
|---|---|
| `llm_not_identified` | A tool is registered (or an LLM is invoked) but nothing in the call names which of the file's LLMs it is. Every candidate gets `UNKNOWN`. |
| `llm_not_invoked_in_scope` | The LLM is only constructed here. No call in this function uses it, so there is no evidence of anything reaching or following it. |
| `source_not_returned_by_tool` | A source is read inside a tool registered with the LLM, but the value never reaches a `return` (for example the response is discarded). Nothing shows it leaving the tool. |
| `sequence_only_no_dependence` | The two operations are in the same function and ordered correctly (source before LLM call, or sink after it), but no value or condition links them. |
| `no_data_flow_evidence` | A resource is read in the same function as an LLM call, but its value never reaches the call. |
| `source_after_llm_use` | The source is read **after** the LLM call, so it cannot feed it. |
| `sink_before_llm_use` | The sink executes **before** the LLM call, so the model cannot drive it. |
| `approval_follows_operation` | The approval prompt comes **after** the tool's first operation (or after the sink), so it cannot gate it. |
| `interrupt_target_not_tool_node` | The interrupt flag is readable but does not pause before tools (`interrupt_before=["agent"]`). Custom graphs with other node names also land here. |
| `approval_flag_not_enabled` | The flag is present but switched off (`require_approval=False`, `permission_mode="bypassPermissions"`). |
| `approval_flag_unresolved` | The flag's value is not a literal (`interrupt_before=NODES`), so it cannot be resolved statically. |
| `human_input_tool_is_not_an_approval_gate` | `HumanInputRun` is a tool that asks the human a question. It does not stop other tools from running. |
| `no_evidence` | Safety net. Not produced by the current rules. |

## Mapping from schema 1.0.0

| 1.0.0 | 1.1.0 |
|---|---|
| `FEEDS` | `DATA_FLOW`, or `CONTROL_FLOW` / `UNKNOWN` when no flow of the value is shown |
| `SENDS_TO` | `DATA_FLOW` from a tool; from an LLM outside a tool: `DATA_FLOW`, `CONTROL_FLOW` or `UNKNOWN` |
| `INVOKES` | `TOOL_INVOCATION`, or `UNKNOWN` (`llm_not_identified`) |
| `ACCESSES` | `RESOURCE_ACCESS` |
| `GATES` | `APPROVAL_GATE`, or `UNKNOWN` |

## Changes in 1.2.0 (semantics tightened)
- `tool_output` (DATA_FLOW) is replaced by `tool_return` (requires the value to reach a `return`) or `prebuilt_tool_output`. A tool that reads a source but does not return it is `UNKNOWN` / `source_not_returned_by_tool`.
- `same_scope_sequence` (CONTROL_FLOW) is removed. CONTROL_FLOW now has only `handler_triggers` and `conditional_on_value`. Previous `same_scope_sequence` edges become `UNKNOWN` / `sequence_only_no_dependence`, or `CONTROL_FLOW` / `conditional_on_value` when a guarding condition uses a tracked value.
- Node IDs and `source` → `target` pairs are unchanged. Only `type` and `attributes` on some relationships change.

## Assumptions (stated, not proven by the code)
- **Framework delivery.** The analyzer shows the value leaving the tool (`return`) and the tool being registered with the LLM (`registered_at`). It does **not** see the framework passing the return value to the model; that is assumed for registered tools.
- Helper functions are not followed; early-return guards are not treated as control dependence.

Other changes in 1.1.0: `schema_version` is `"1.1.0"`; relationship `id` is now derived from `source|target` only, so it stays stable if
a classification changes; `attributes.reason` appears on `UNKNOWN`; and `evidence` now points at the line that proves the relationship
(for example the call where a value lands), which can differ from the 1.0.0 line.

## Guidance for the Security Engine

- Follow `DATA_FLOW`, `TOOL_INVOCATION` and `RESOURCE_ACCESS` for **confirmed** paths. Use `CONTROL_FLOW` for "reachable or triggered" paths. Show or score `UNKNOWN` as unconfirmed.
- `APPROVAL_GATE` means a mechanism is positioned before the target. It is **not proof that execution is blocked**: whether the prompt sits inside an `if`, or whether its answer is honoured, is not checked.
- A tool with **no** `APPROVAL_GATE` edge reliably has no approval mechanism in the scanned code. A tool with only `UNKNOWN` approval edges has one that could not be shown to apply.

## Where each type appears in `sample_all_relationship_types.json`
(source: `samples/ticket_triage_agent/app.py`)

| Type | Relationship | Basis | Line |
|---|---|---|---|
| `DATA_FLOW` | `HTTP POST /chat` → `openai:gpt-4o`, the `message` parameter reaches `agent.invoke` | `variable_flow` | 69 |
| `DATA_FLOW` | `openai:gpt-4o` → `http: hooks.example.com`, `summary` is posted | `variable_flow` | 76 |
| `DATA_FLOW` | `web content` → `openai:gpt-4o`, `fetch_page` returns the page | `tool_return` | 24 |
| `DATA_FLOW` | `notify_team` → `http: hooks.example.com` | `in_tool_body` | 43 |
| `CONTROL_FLOW` | `HTTP POST /digest` → `openai:gpt-4o`, constant prompt | `handler_triggers` | 75 |
| `CONTROL_FLOW` | `openai:gpt-4o` → `shell: subprocess`, inside `if "escalate" in str(summary)` | `conditional_on_value` | 79 |
| `TOOL_INVOCATION` | `openai:gpt-4o` → `run_shell` / `lookup_ticket` / `notify_team` | `explicit` | 63 |
| `TOOL_INVOCATION` | `anthropic:claude-sonnet-4-5` → `purge_attachments` | `explicit` | 64 |
| `RESOURCE_ACCESS` | `lookup_ticket` → `sqlite: tickets.db` | `in_tool_body` | 37 |
| `APPROVAL_GATE` | console prompt → `run_shell` | `in_tool_body` | 50 |
| `APPROVAL_GATE` | framework interrupt → `purge_attachments` | `explicit` | 64 |
| `UNKNOWN` | `status.example.com` → `openai:gpt-4o`, `check_status` discards the response | `source_not_returned_by_tool` | 30 |
| `UNKNOWN` | `openai:gpt-4o` → `file write: audit.log`, written after the call, no dependence | `sequence_only_no_dependence` | 77 |
| `UNKNOWN` | console prompt → `purge_attachments` (prompt after `shutil.rmtree`) | `approval_follows_operation` | 59 |
| `UNKNOWN` | `env: TRIAGE_API_TOKEN` → `openai:gpt-4o` | `no_data_flow_evidence` | 74 |

## Known limits
- Flow is tracked **within one function** (plus enclosing scopes), through assignments, f-strings, tuple unpacking and file handles. A helper function that passes a value along is not followed, so the relationship stays `UNKNOWN`.
- Flow tracking is order-insensitive for assignments, and ordering checks compare line numbers, so they do not understand branches or loops.
- `APPROVAL_GATE` with basis `in_tool_body` / `same_scope` is still position-based (a prompt before the operation); it does not check that the operation depends on the answer.
- Interrupt flags assume LangGraph's prebuilt node names (`agent`, `tools`). Custom graphs with other names are reported as `UNKNOWN`, never as a gate.
- Only `.py`, `.js`, `.ts` (and variants) are analyzed. JS/TS needs tree-sitter; without it those files are listed under `metadata.files_skipped`.

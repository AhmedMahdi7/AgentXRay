# Static Analyzer 1.2.0
Run:   python3 agent_static_analyzer.py <agent_dir_or_file> -o out.json
Test:  python3 -m unittest tests/test_analyzer_1_2_0.py -v
Docs:  RELATIONSHIP_TYPES.md   (types, bases, reasons, limits)
output/  = real analyzer output for the two agents in agents/ (schema 1.2.0)

How it works (agent_static_analyzer.py)
1. Parse: Python via stdlib ast; JS/TS via tree-sitter (optional). Both only extract neutral facts
   (calls, assignments, returns, conditions, decorators, imports). Search for `class Facts`.
2. Detect nodes: table RULES (search `RULES`) matches calls to sources, LLMs, tools, sensitive resources,
   sinks, approvals. Node ids are hashes, so they are stable.
3. Build relationships (search `def build` / `add_edge`): value-flow tracking inside one function
   (`taint`), `into_llm` / `llm_to_sink` (source->LLM, LLM->sink), `tool_return_evidence`
   (tool output), tool registration (TOOL_INVOCATION), approval rules (`flag_enables`).
4. One relationship per source->target pair; strongest evidence wins (REL_RANK). No evidence => UNKNOWN + reason.
The analyzer defines no risk, severity, finding or attack path.

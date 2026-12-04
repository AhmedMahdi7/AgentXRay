#!/usr/bin/env python3
"""
Agent Static Analyzer - Phase 1 (facts only)
=============================================
Reads an Agent's source code and emits a JSON graph of facts:
nodes (UNTRUSTED_SOURCE, LLM, SENSITIVE_RESOURCE, PRIVILEGED_TOOL,
EXTERNAL_SINK, HUMAN_APPROVAL) and typed relationships
(FEEDS, INVOKES, ACCESSES, SENDS_TO, GATES), each with evidence.

No risk scores, no severity, no findings, no attack paths.

Parsing
  * Python files  -> stdlib `ast`          (no dependency)
  * JS/TS files   -> tree-sitter           (optional dependency)
Both backends only extract neutral facts (calls, assignments, decorators,
scopes). All detection rules and graph building run on those facts, so there
is exactly one copy of the logic.

Install (only needed for .js/.ts files):
    pip install tree-sitter tree-sitter-javascript tree-sitter-typescript

Usage:
    python agent_static_analyzer.py <agent-dir-or-file> [-o out.json] [--name NAME]
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

SCHEMA_VERSION = "1.2.0"
ANALYZER_NAME = "agent-static-analyzer"
ANALYZER_VERSION = "1.2.0"

SRC, LLM, RES, TOOL, SINK, APPR = ("UNTRUSTED_SOURCE", "LLM", "SENSITIVE_RESOURCE",
                                   "PRIVILEGED_TOOL", "EXTERNAL_SINK", "HUMAN_APPROVAL")
TYPE_ORDER = [SRC, LLM, RES, TOOL, SINK, APPR]
ID_PREFIX = {SRC: "src", LLM: "llm", RES: "res", TOOL: "tool", SINK: "sink", APPR: "appr"}
DATA_FLOW, CONTROL_FLOW, TOOL_INVOCATION, RESOURCE_ACCESS, APPROVAL_GATE, UNKNOWN = (
    "DATA_FLOW", "CONTROL_FLOW", "TOOL_INVOCATION", "RESOURCE_ACCESS", "APPROVAL_GATE", "UNKNOWN")
REL_ORDER = [DATA_FLOW, CONTROL_FLOW, TOOL_INVOCATION, RESOURCE_ACCESS, APPROVAL_GATE, UNKNOWN]
# One relationship per (source, target). If several pieces of evidence classify the same pair
# differently, the stronger evidence wins.
REL_RANK = {DATA_FLOW: 3, TOOL_INVOCATION: 3, RESOURCE_ACCESS: 3, APPROVAL_GATE: 3, CONTROL_FLOW: 2, UNKNOWN: 1}

EXT_LANG = {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
            ".jsx": "javascript", ".ts": "typescript", ".mts": "typescript", ".tsx": "tsx"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build",
             ".tox", ".mypy_cache", ".idea", ".vscode", ".next"}
MAX_BYTES = 1_000_000

I = re.IGNORECASE
SECRET_ENV_RX = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)", I)
SENSITIVE_PATH_RX = re.compile(r"\.env\b|id_rsa|\.ssh|/etc/passwd|credentials|secrets?", I)
APPROVAL_TEXT_RX = re.compile(r"approve|confirm|proceed|y/n|\(yes|allow|permission", I)
APPROVAL_KWARGS = {"interrupt_before", "interrupt_after", "require_approval", "needs_approval",
                   "approval_required", "human_in_the_loop", "permission_mode", "can_use_tool",
                   "requires_approval"}
APPROVAL_DECORATORS = {"require_approval", "requires_approval", "human_in_the_loop", "needs_approval"}
TOOL_DECORATORS = {"tool", "function_tool"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "route", "head", "options"}
INVOKE_METHODS = {"invoke", "ainvoke", "stream", "astream", "kickoff", "run_sync"}
CHAT_EVENTS = {"message", "messagecreate", "message_create", "app_mention", "event"}
AWS_SENSITIVE = {"s3", "secretsmanager", "dynamodb", "ssm"}
TOOLS_KW = {"tools", "functions", "toolkit", "toolkits"}
REQ_ATTR_RX = re.compile(r"(?:^|\.)(?:request|req)\.(?:args|form|json|data|files|values|body|"
                         r"query|query_params|params|cookies)$")
SECRET_KV_RX = re.compile(r"""((?:api[_-]?key|secret|password|passwd|token|access[_-]?key|"""
                          r"""private[_-]?key)\w*["']?\s*[=:]\s*)(["'`])[^"'`\n]+\2""", I)
DEFAULT_OP = {"secret": "secret_read", "database": "database_access", "file": "file_read",
              "cloud": "cloud_access", "memory": "memory_access"}
FRAMEWORKS = [  # (module prefix, framework name)
    ("langgraph", "langgraph"), ("@langchain/langgraph", "langgraph"),
    ("langchain", "langchain"), ("@langchain/", "langchain"),
    ("crewai", "crewai"), ("autogen", "autogen"), ("pyautogen", "autogen"),
    ("llama_index", "llamaindex"), ("llamaindex", "llamaindex"),
    ("semantic_kernel", "semantic-kernel"), ("pydantic_ai", "pydantic-ai"),
    ("smolagents", "smolagents"), ("haystack", "haystack"), ("agno", "agno"),
    ("ai", "vercel-ai-sdk"),
]


def mask(s: str) -> str:
    """Hide literal secret values in evidence snippets."""
    return SECRET_KV_RX.sub(lambda m: f"{m.group(1)}{m.group(2)}***{m.group(2)}", s)


def host_of(url: Optional[str]) -> str:
    m = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^/@]*@)?([^/:?#]+)", url or "", I)
    return m.group(1).lower() if m else "unknown"


def contains(outer, inner) -> bool:
    return outer[0] <= inner[0] and inner[1] <= outer[1]


# ===========================================================================
# Neutral fact model (what the parsing backends produce)
# ===========================================================================
@dataclass
class Arg:
    s: Optional[str] = None            # exact static string
    loose: Optional[str] = None        # static fragments (f-strings included)
    name: Optional[str] = None         # identifier, or last attribute
    scopes: list = field(default_factory=list)   # function-literal scope ids
    ids: frozenset = frozenset()       # non-callee identifiers inside
    nested: Optional[tuple] = None     # (resolved callee, first-arg string) if a call
    is_seq: bool = False
    items: tuple = ()                  # static strings inside a list / array argument
    lit: Optional[str] = None          # "true" / "false" / "none" for literal constants


@dataclass
class Call:
    file: str
    line: int
    scope: str
    rng: tuple
    raw: str
    resolved: str
    args: list
    kw: dict
    snippet: str
    ids_non: frozenset
    ids_all: frozenset

    def __post_init__(self):
        self.segs = self.resolved.split(".")
        self.raw_segs = self.raw.split(".")
        self.last = self.segs[-1]
        self.is_method = "." in self.raw


class Facts:
    def __init__(self, rel: str, lang: str):
        self.rel, self.lang = rel, lang
        self.scopes = {}       # sid -> {name, line, parent}
        self.calls = []
        self.assigns = []      # (var, rhs_rng, scope)
        self.defs = {}         # function name -> [sid]
        self.consts = {}       # NAME -> string literal
        self.decorators = []   # dict(kind, scope, line, snippet, rng, ...)
        self.attrs = []        # dict(kind, scope, line, snippet, rng, name)
        self.kwflags = []      # approval keyword args
        self.schemas = []      # tool declared as a JSON schema dict
        self.var_lists = {}    # var -> (rng, ids)    e.g. TOOLS = [a, b]
        self.flows = []        # (var, rhs_rng, scope, ids)   every assignment, for value-flow checks
        self.returns = []      # return statements (and expression-bodied lambdas / arrows): what a function hands back
        self.conds = []        # if / while / ternary / for: the test, and the region it controls
        self.imports = set()
        self.aux_hosts = []    # (scope, smtp host)
        self.partial = False


def schema_tool_name(pairs, sstr, as_pairs):
    """Name of a tool declared as a JSON-schema dict (OpenAI / Anthropic formats), else None."""
    if "input_schema" in pairs and "name" in pairs:
        return sstr(pairs["name"]) or "unknown"
    t = sstr(pairs["type"]) if "type" in pairs else None
    if t == "function":
        fn = as_pairs(pairs["function"]) if "function" in pairs else None
        if fn is not None and "name" in fn:
            return sstr(fn["name"]) or "unknown"
        if "name" in pairs and "parameters" in pairs:
            return sstr(pairs["name"]) or "unknown"
        return "unknown" if ("function" in pairs or "parameters" in pairs) else None
    if t and re.match(r"(bash|text_editor|computer|code_execution)_", t):
        return (sstr(pairs["name"]) if "name" in pairs else None) or t
    return None


# ===========================================================================
# Python backend (stdlib ast)
# ===========================================================================
def p_sid(n):
    return f"s{n.lineno}_{n.col_offset}"


def p_rng(n):
    return ((n.lineno, n.col_offset), (getattr(n, "end_lineno", None) or n.lineno,
                                       getattr(n, "end_col_offset", None) or 0))


def p_dotted(n):
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return f"{p_dotted(n.value)}.{n.attr}"
    if isinstance(n, ast.Call):
        return p_dotted(n.func) + "()"
    if isinstance(n, ast.Subscript):
        return p_dotted(n.value) + "[]"
    if isinstance(n, ast.Await):
        return p_dotted(n.value)
    return "?"


def clean(d: str) -> str:
    return re.sub(r"\(\)|\[\]", "", d)


def p_sstr(n):
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        a, b = p_sstr(n.left), p_sstr(n.right)
        return a + b if a is not None and b is not None else None
    return None


def p_loose(n):
    s = p_sstr(n)
    if s is not None:
        return s
    if isinstance(n, ast.JoinedStr):
        return "".join(str(v.value) for v in n.values if isinstance(v, ast.Constant))
    return None


def p_ids(root):
    """(identifiers not in callee position, all identifiers) under root."""
    non, allids = set(), set()
    stack = [(root, False)]
    while stack:
        n, cal = stack.pop()
        if isinstance(n, ast.Name):
            allids.add(n.id)
            if not cal:
                non.add(n.id)
        elif isinstance(n, ast.Attribute):
            stack.append((n.value, cal))
        elif isinstance(n, ast.Call):
            stack.append((n.func, True))
            stack.extend((a, cal) for a in n.args)
            stack.extend((k.value, cal) for k in n.keywords)
        else:
            stack.extend((c, cal) for c in ast.iter_child_nodes(n))
    return non, allids


def py_params(n) -> list:
    a = n.args
    names = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]
    names += [x.arg for x in (a.vararg, a.kwarg) if x is not None]
    return [p for p in names if p not in ("self", "cls")]


class PyBackend:
    def __init__(self, rel: str, text: str):
        self.f = Facts(rel, "python")
        self.lines = text.splitlines()
        self.tree = ast.parse(text)
        self.aliases = {}

    def snip(self, line):
        return mask(self.lines[line - 1].strip()[:200]) if 0 < line <= len(self.lines) else ""

    def resolve(self, d):
        m = re.match(r"^([A-Za-z_]\w*)(.*)$", d, re.S)
        return self.aliases[m.group(1)] + m.group(2) if m and m.group(1) in self.aliases else d

    def arg(self, n):
        non, _ = p_ids(n)
        a = Arg(s=p_sstr(n), loose=p_loose(n), ids=frozenset(non),
                is_seq=isinstance(n, (ast.List, ast.Tuple, ast.Set)))
        if isinstance(n, ast.Name):
            a.name = n.id
        elif isinstance(n, ast.Attribute):
            a.name = n.attr
        if isinstance(n, ast.Lambda):
            a.scopes = [p_sid(n)]
        if isinstance(n, ast.Call):
            a.nested = (clean(self.resolve(p_dotted(n.func))), p_sstr(n.args[0]) if n.args else None)
        if a.is_seq:
            a.items = tuple(x for x in (p_sstr(e) for e in n.elts) if x is not None)
        if isinstance(n, ast.Constant):
            a.lit = "true" if n.value is True else "false" if n.value is False else \
                "none" if n.value is None else None
        return a

    def parse(self) -> Facts:
        f = self.f
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    f.imports.add(a.name)
                    if a.asname:
                        self.aliases[a.asname] = a.name
            elif isinstance(n, ast.ImportFrom):
                mod = n.module or ""
                f.imports.add(mod)
                for a in n.names:
                    self.aliases[a.asname or a.name] = f"{mod}.{a.name}" if mod else a.name
            elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                nm, val = n.targets[0].id, n.value
                s = p_sstr(val)
                if s is not None:
                    f.consts[nm] = s
                if isinstance(val, (ast.List, ast.Tuple)):
                    f.var_lists[nm] = (p_rng(val), frozenset(p_ids(val)[0]))
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                f.defs.setdefault(n.name, []).append(p_sid(n))

        stack = [(self.tree, "module")]
        while stack:
            n, sid = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                nsid = p_sid(n)
                f.scopes[nsid] = {"name": n.name, "line": n.lineno, "parent": sid, "params": py_params(n)}
                self.decorators(n, nsid)
                if n.name == "on_message":
                    f.decorators.append({"kind": "chat", "scope": nsid, "line": n.lineno,
                                         "snippet": self.snip(n.lineno), "rng": p_rng(n)})
                stack.extend((c, nsid) for c in n.body)
                continue
            if isinstance(n, ast.Lambda):
                nsid = p_sid(n)
                f.scopes[nsid] = {"name": "<lambda>", "line": n.lineno, "parent": sid, "params": py_params(n)}
                f.returns.append({"scope": nsid, "rng": p_rng(n.body), "line": n.body.lineno,
                                  "snippet": self.snip(n.body.lineno), "ids": frozenset(p_ids(n.body)[1])})
                stack.append((n.body, nsid))
                continue
            if isinstance(n, ast.Call):
                self.call(n, sid)
            elif isinstance(n, ast.Attribute):
                d = clean(self.resolve(p_dotted(n)))
                if REQ_ATTR_RX.search(d):
                    self.fact("request_data", n, sid)
                elif d == "sys.argv":
                    self.fact("argv", n, sid)
            elif isinstance(n, ast.Subscript):
                if clean(self.resolve(p_dotted(n.value))) == "os.environ":
                    key = p_sstr(n.slice)
                    if key and SECRET_ENV_RX.search(key):
                        self.fact("env", n, sid, name=key)
            elif isinstance(n, ast.keyword):
                if n.arg and n.arg.lower() in APPROVAL_KWARGS:
                    f.kwflags.append({"scope": sid, "line": n.value.lineno, "snippet": self.snip(n.value.lineno),
                                      "rng": p_rng(n.value), "name": n.arg, "arg": self.arg(n.value)})
            elif isinstance(n, ast.Dict):
                pairs = {k.value: v for k, v in zip(n.keys, n.values)
                         if isinstance(k, ast.Constant) and isinstance(k.value, str)}
                name = schema_tool_name(pairs, p_sstr, lambda v: (
                    {k.value: x for k, x in zip(v.keys, v.values)
                     if isinstance(k, ast.Constant) and isinstance(k.value, str)}
                    if isinstance(v, ast.Dict) else None))
                if name:
                    f.schemas.append({"scope": sid, "line": n.lineno, "snippet": self.snip(n.lineno),
                                      "rng": p_rng(n), "name": name})
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                rids = frozenset(p_ids(n.value)[1])
                for t in targets:
                    nm = t.id if isinstance(t, ast.Name) else (t.attr if isinstance(t, ast.Attribute) else None)
                    if nm:
                        f.assigns.append((nm, p_rng(n.value), sid))
                        names = [nm]
                    elif isinstance(t, (ast.Tuple, ast.List)):
                        names = [e.id for e in ast.walk(t) if isinstance(e, ast.Name)]
                    elif isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name):
                        names = [t.value.id]
                    else:
                        names = []
                    for x in names:
                        f.flows.append((x, p_rng(n.value), sid, rids))
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for it in n.items:
                    if isinstance(it.optional_vars, ast.Name):
                        f.assigns.append((it.optional_vars.id, p_rng(it.context_expr), sid))
                        f.flows.append((it.optional_vars.id, p_rng(it.context_expr), sid,
                                        frozenset(p_ids(it.context_expr)[1])))
            elif isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name):
                f.flows.append((n.target.id, p_rng(n.value), sid,
                                frozenset(p_ids(n.value)[1]) | {n.target.id}))
            if isinstance(n, ast.Return) and n.value is not None:
                f.returns.append({"scope": sid, "rng": p_rng(n), "line": n.lineno, "snippet": self.snip(n.lineno),
                                  "ids": frozenset(p_ids(n.value)[1])})
            elif isinstance(n, (ast.If, ast.While, ast.IfExp, ast.For, ast.AsyncFor)):
                test = n.iter if isinstance(n, (ast.For, ast.AsyncFor)) else n.test
                f.conds.append({"scope": sid, "region": p_rng(n), "test": p_rng(test), "line": n.lineno,
                                "snippet": self.snip(n.lineno), "ids": frozenset(p_ids(test)[1])})
            stack.extend((c, sid) for c in ast.iter_child_nodes(n))
        return f

    def fact(self, kind, n, sid, name=None):
        self.f.attrs.append({"kind": kind, "scope": sid, "line": n.lineno, "snippet": self.snip(n.lineno),
                             "rng": p_rng(n), "name": name})

    def decorators(self, n, nsid):
        f = self.f
        for dec in n.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            raw_segs = clean(p_dotted(target)).split(".")
            last = clean(self.resolve(p_dotted(target))).split(".")[-1]
            if last in TOOL_DECORATORS:
                f.decorators.append({"kind": "tool", "scope": nsid, "line": n.lineno, "name": n.name,
                                     "snippet": self.snip(n.lineno), "rng": p_rng(n)})
            elif last in HTTP_VERBS and len(raw_segs) >= 2:
                path, method = None, last.upper()
                if isinstance(dec, ast.Call):
                    if dec.args:
                        path = p_sstr(dec.args[0])
                    for k in dec.keywords:
                        if k.arg in ("path", "rule") and path is None:
                            path = p_sstr(k.value)
                        if k.arg == "methods" and isinstance(k.value, (ast.List, ast.Tuple)) and k.value.elts:
                            m0 = p_sstr(k.value.elts[0])
                            method = m0.upper() if m0 else method
                if last == "route" and method == "ROUTE":
                    method = "ANY"
                f.decorators.append({"kind": "http", "scope": nsid, "line": dec.lineno, "method": method,
                                     "path": path, "snippet": self.snip(dec.lineno), "rng": p_rng(dec)})
            elif last in ("event", "message", "on_message") and len(raw_segs) >= 2:
                f.decorators.append({"kind": "chat", "scope": nsid, "line": dec.lineno,
                                     "snippet": self.snip(dec.lineno), "rng": p_rng(dec)})
            elif last in APPROVAL_DECORATORS:
                f.decorators.append({"kind": "approval", "scope": nsid, "line": dec.lineno,
                                     "snippet": self.snip(dec.lineno), "rng": p_rng(dec)})

    def call(self, n, sid):
        d = p_dotted(n.func)
        non, allids = p_ids(n)
        self.f.calls.append(Call(
            file=self.f.rel, line=n.lineno, scope=sid, rng=p_rng(n), raw=clean(d),
            resolved=clean(self.resolve(d)),
            args=[self.arg(a) for a in n.args if not isinstance(a, ast.Starred)],
            kw={k.arg: self.arg(k.value) for k in n.keywords if k.arg},
            snippet=self.snip(n.lineno), ids_non=frozenset(non), ids_all=frozenset(allids)))


# ===========================================================================
# JS / TS backend (tree-sitter, optional)
# ===========================================================================
_PARSERS = {}


def ts_parser(lang: str):
    if lang in _PARSERS:
        return _PARSERS[lang]
    from tree_sitter import Language, Parser   # may raise ImportError
    if lang == "javascript":
        import tree_sitter_javascript as m
        L = Language(m.language())
    else:
        import tree_sitter_typescript as m
        L = Language(m.language_tsx() if lang == "tsx" else m.language_typescript())
    try:
        p = Parser(L)
    except TypeError:       # older py-tree-sitter
        p = Parser()
        p.language = L
    _PARSERS[lang] = p
    return p


JS_FUNCS = {"function_declaration", "function_expression", "function", "arrow_function",
            "method_definition", "generator_function", "generator_function_declaration"}
JS_CALLS = {"call_expression", "new_expression"}
NODE_BUILTINS = {"fs", "child_process", "path", "http", "https", "readline", "os", "vm", "fs/promises"}


class TsBackend:
    def __init__(self, rel: str, lang: str, src: bytes):
        self.f = Facts(rel, lang)
        self.src = src
        self.lines = src.decode("utf-8", "replace").splitlines()
        self.tree = ts_parser(lang).parse(src)
        self.f.partial = self.tree.root_node.has_error
        self.aliases = {}

    # -- helpers --
    def T(self, n):
        return self.src[n.start_byte:n.end_byte].decode("utf-8", "replace")

    @staticmethod
    def rng(n):
        return ((n.start_point[0] + 1, n.start_point[1]), (n.end_point[0] + 1, n.end_point[1]))

    @staticmethod
    def line(n):
        return n.start_point[0] + 1

    @staticmethod
    def sid(n):
        return f"s{n.start_point[0] + 1}_{n.start_point[1]}"

    def snip(self, line):
        return mask(self.lines[line - 1].strip()[:200]) if 0 < line <= len(self.lines) else ""

    def resolve(self, d):
        m = re.match(r"^([A-Za-z_$][\w$]*)(.*)$", d, re.S)
        return self.aliases[m.group(1)] + m.group(2) if m and m.group(1) in self.aliases else d

    def dotted(self, n):
        if n is None:
            return "?"
        t = n.type
        if t in ("identifier", "property_identifier", "this", "super", "shorthand_property_identifier"):
            return self.T(n)
        if t == "member_expression":
            return f"{self.dotted(n.child_by_field_name('object'))}.{self.T(n.child_by_field_name('property'))}"
        if t == "call_expression":
            return self.dotted(n.child_by_field_name("function")) + "()"
        if t == "new_expression":
            return self.dotted(n.child_by_field_name("constructor")) + "()"
        if t == "subscript_expression":
            return self.dotted(n.child_by_field_name("object")) + "[]"
        if t in ("await_expression", "parenthesized_expression", "non_null_expression",
                 "as_expression") and n.named_children:
            return self.dotted(n.named_children[0])
        return "?"

    def sstr(self, n, loose=False):
        if n is None:
            return None
        if n.type in ("string", "template_string"):
            dynamic = any(c.type == "template_substitution" for c in n.children)
            if dynamic and not loose:
                return None
            return "".join(self.T(c) for c in n.children if c.type in ("string_fragment", "escape_sequence"))
        return None

    def ids(self, root):
        non, allids = set(), set()
        stack = [(root, False)]
        while stack:
            n, cal = stack.pop()
            t = n.type
            if t in ("identifier", "shorthand_property_identifier", "property_identifier"):
                allids.add(self.T(n))
                if not cal:
                    non.add(self.T(n))
            elif t == "pair":
                v = n.child_by_field_name("value")
                if v is not None:
                    stack.append((v, cal))
            elif t in JS_CALLS:
                callee = n.child_by_field_name("function") or n.child_by_field_name("constructor")
                if callee is not None:
                    stack.append((callee, True))
                a = n.child_by_field_name("arguments")
                if a is not None:
                    stack.append((a, cal))
            else:
                stack.extend((c, cal) for c in n.named_children)
        return non, allids

    def arg(self, n):
        non, _ = self.ids(n)
        a = Arg(s=self.sstr(n), loose=self.sstr(n, True), ids=frozenset(non), is_seq=n.type == "array")
        if n.type == "identifier":
            a.name = self.T(n)
        elif n.type == "member_expression":
            a.name = self.T(n.child_by_field_name("property"))
        if n.type in JS_FUNCS:
            a.scopes = [self.sid(n)]
        if n.type == "array":
            a.items = tuple(x for x in (self.sstr(e) for e in n.named_children) if x is not None)
        a.lit = {"true": "true", "false": "false", "null": "none"}.get(n.type)
        if n.type in JS_CALLS:
            callee = n.child_by_field_name("function") or n.child_by_field_name("constructor")
            args = n.child_by_field_name("arguments")
            first = args.named_children[0] if args is not None and args.named_children else None
            a.nested = (clean(self.resolve(self.dotted(callee))), self.sstr(first) if first is not None else None)
        return a

    def key_text(self, k):
        if k is None:
            return None
        if k.type in ("identifier", "property_identifier"):
            return self.T(k)
        return self.sstr(k) if k.type == "string" else None

    def params(self, fn):
        out = set()
        p = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
        stack = [p] if p is not None else []
        while stack:
            x = stack.pop()
            if x.type in ("identifier", "shorthand_property_identifier_pattern"):
                out.add(self.T(x))
            else:
                stack.extend(x.named_children)
        return sorted(out)

    def pattern_names(self, n):
        out, stack = [], [n]
        while stack:
            x = stack.pop()
            if x.type in ("identifier", "shorthand_property_identifier_pattern"):
                out.append(self.T(x))
            else:
                stack.extend(x.named_children)
        return out

    def pairs(self, n):
        out = {}
        for p in n.named_children:
            if p.type == "pair":
                k = self.key_text(p.child_by_field_name("key"))
                if k:
                    out[k] = p.child_by_field_name("value")
            elif p.type == "shorthand_property_identifier":
                out[self.T(p)] = p
        return out

    # -- parse --
    def parse(self) -> Facts:
        f = self.f
        stack = [self.tree.root_node]
        while stack:
            n = stack.pop()
            t = n.type
            if t == "import_statement":
                self.import_stmt(n)
            elif t == "variable_declarator":
                nm, val = n.child_by_field_name("name"), n.child_by_field_name("value")
                self.require(nm, val)
                if nm is not None and nm.type == "identifier" and val is not None:
                    s = self.sstr(val)
                    if s is not None and val.type == "string":
                        f.consts[self.T(nm)] = s
                    if val.type in JS_FUNCS:
                        f.defs.setdefault(self.T(nm), []).append(self.sid(val))
                    if val.type == "array":
                        f.var_lists[self.T(nm)] = (self.rng(val), frozenset(self.ids(val)[0]))
            elif t in ("function_declaration", "generator_function_declaration", "method_definition"):
                nm = n.child_by_field_name("name")
                if nm is not None:
                    f.defs.setdefault(self.T(nm), []).append(self.sid(n))
            stack.extend(n.children)

        stack = [(self.tree.root_node, "module")]
        while stack:
            n, sid = stack.pop()
            t = n.type
            if t in JS_FUNCS:
                nsid = self.sid(n)
                f.scopes[nsid] = {"name": "<fn>", "line": self.line(n), "parent": sid, "params": self.params(n)}
                body = n.child_by_field_name("body")
                if t == "arrow_function" and body is not None and body.type != "statement_block":
                    f.returns.append({"scope": nsid, "rng": self.rng(body), "line": self.line(body),
                                      "snippet": self.snip(self.line(body)), "ids": frozenset(self.ids(body)[1])})
                sid = nsid
            elif t in JS_CALLS:
                self.call(n, sid)
            elif t == "member_expression":
                d = clean(self.resolve(self.dotted(n)))
                m = re.match(r"^process\.env\.(\w+)$", d)
                if m and SECRET_ENV_RX.search(m.group(1)):
                    self.fact("env", n, sid, m.group(1))
                elif REQ_ATTR_RX.search(d):
                    self.fact("request_data", n, sid)
                elif d == "process.argv":
                    self.fact("argv", n, sid)
            elif t == "subscript_expression":
                if clean(self.resolve(self.dotted(n.child_by_field_name("object")))) == "process.env":
                    key = self.sstr(n.child_by_field_name("index"))
                    if key and SECRET_ENV_RX.search(key):
                        self.fact("env", n, sid, key)
            elif t == "pair":
                k = self.key_text(n.child_by_field_name("key"))
                if k and re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", k).lower() in APPROVAL_KWARGS:
                    v = n.child_by_field_name("value") or n
                    f.kwflags.append({"scope": sid, "line": self.line(n), "snippet": self.snip(self.line(n)),
                                      "rng": self.rng(v), "name": k, "arg": self.arg(v)})
            elif t == "object":
                pairs = self.pairs(n)
                name = schema_tool_name(pairs, self.sstr, lambda v: self.pairs(v) if v.type == "object" else None)
                if name:
                    f.schemas.append({"scope": sid, "line": self.line(n), "snippet": self.snip(self.line(n)),
                                      "rng": self.rng(n), "name": name})
            if t == "return_statement":
                vals = [c for c in n.named_children if c.type != "comment"]
                if vals:
                    f.returns.append({"scope": sid, "rng": self.rng(n), "line": self.line(n),
                                      "snippet": self.snip(self.line(n)), "ids": frozenset(self.ids(vals[0])[1])})
            elif t in ("if_statement", "while_statement", "ternary_expression", "for_in_statement"):
                test = n.child_by_field_name("right" if t == "for_in_statement" else "condition")
                if test is not None:
                    f.conds.append({"scope": sid, "region": self.rng(n), "test": self.rng(test), "line": self.line(n),
                                    "snippet": self.snip(self.line(n)), "ids": frozenset(self.ids(test)[1])})
            if t == "variable_declarator" or t == "assignment_expression":
                left = n.child_by_field_name("name" if t == "variable_declarator" else "left")
                right = n.child_by_field_name("value" if t == "variable_declarator" else "right")
                if left is not None and right is not None:
                    nm = self.T(left) if left.type == "identifier" else (
                        self.T(left.child_by_field_name("property")) if left.type == "member_expression" else None)
                    if nm:
                        f.assigns.append((nm, self.rng(right), sid))
                    names = [nm] if nm else (self.pattern_names(left)
                                              if left.type in ("object_pattern", "array_pattern") else [])
                    rids = frozenset(self.ids(right)[1])
                    for x in names:
                        f.flows.append((x, self.rng(right), sid, rids))
            stack.extend((c, sid) for c in reversed(n.children))
        return f

    def fact(self, kind, n, sid, name=None):
        self.f.attrs.append({"kind": kind, "scope": sid, "line": self.line(n), "snippet": self.snip(self.line(n)),
                             "rng": self.rng(n), "name": name})

    def import_stmt(self, n):
        src = n.child_by_field_name("source")
        mod = (self.sstr(src) or "").replace("node:", "")
        self.f.imports.add(mod)
        for clause in n.named_children:
            if clause.type != "import_clause":
                continue
            for c in clause.named_children:
                if c.type == "identifier" and mod in NODE_BUILTINS:
                    self.aliases[self.T(c)] = mod
                elif c.type == "named_imports":
                    for s in c.named_children:
                        nm = s.child_by_field_name("name")
                        al = s.child_by_field_name("alias") or nm
                        if nm is not None:
                            self.aliases[self.T(al)] = f"{mod}.{self.T(nm)}"
                elif c.type == "namespace_import":
                    for x in c.named_children:
                        if x.type == "identifier":
                            self.aliases[self.T(x)] = mod

    def require(self, nm, val):
        if val is None or nm is None or val.type != "call_expression":
            return
        fn = val.child_by_field_name("function")
        if fn is None or self.T(fn) != "require":
            return
        args = val.child_by_field_name("arguments")
        mod = (self.sstr(args.named_children[0]) if args is not None and args.named_children else "") or ""
        mod = mod.replace("node:", "")
        self.f.imports.add(mod)
        if nm.type == "identifier":
            self.aliases[self.T(nm)] = mod
        elif nm.type == "object_pattern":
            for c in nm.named_children:
                if c.type == "shorthand_property_identifier_pattern":
                    self.aliases[self.T(c)] = f"{mod}.{self.T(c)}"
                elif c.type == "pair_pattern":
                    k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                    if k is not None and v is not None:
                        self.aliases[self.T(v)] = f"{mod}.{self.T(k)}"

    def call(self, n, sid):
        callee = n.child_by_field_name("function") or n.child_by_field_name("constructor")
        if callee is None:
            return
        args_node = n.child_by_field_name("arguments")
        pos, kw = [], {}
        if args_node is not None:
            kids = [args_node] if args_node.type not in ("arguments", "argument_list") else args_node.named_children
            for c in kids:
                if c.type == "comment":
                    continue
                pos.append(self.arg(c))
                if c.type == "object":
                    for k, v in self.pairs(c).items():
                        kw[k] = self.arg(v)
        d = self.dotted(callee)
        non, allids = self.ids(n)
        self.f.calls.append(Call(
            file=self.f.rel, line=self.line(n), scope=sid, rng=self.rng(n), raw=clean(d),
            resolved=clean(self.resolve(d)), args=pos, kw=kw, snippet=self.snip(self.line(n)),
            ids_non=frozenset(non), ids_all=frozenset(allids)))


# ===========================================================================
# Detection rules  (operate on Call facts; backend independent)
# ===========================================================================
def N(name, *, ops=(), egress=False, tag=None, meta=None, **attrs):
    return {"name": name, "ops": tuple(ops), "egress": egress, "tag": tag, "meta": meta or {}, "attrs": attrs}


class Ctx:
    def __init__(self, call: Call, facts: Facts):
        self.call, self.facts = call, facts

    def text(self, i=None, kw=None, exact=True):
        a = self.call.kw.get(kw) if kw else None
        if a is None and i is not None and i < len(self.call.args):
            a = self.call.args[i]
        if a is None:
            return None
        v = a.s
        if v is None and a.name:
            v = self.facts.consts.get(a.name)
        if v is None and not exact:
            v = a.loose
        return v

    def matched(self, pats):
        return next((s for s in self.call.segs if s in pats), self.call.last)


class Rule:
    def __init__(self, typ, kind, pats, fn):
        self.type, self.kind, self.pats, self.fn = typ, kind, tuple(pats), fn

    def matches(self, resolved, segs):
        if self.kind == "exact":
            return resolved in self.pats
        if self.kind == "seg":
            return any(p in segs for p in self.pats)
        return any(resolved == p or resolved.endswith("." + p) for p in self.pats)


RULES: list = []


def R(typ, kind, pats, fn):
    RULES.append(Rule(typ, kind, pats, fn))


def approval_prompt(c):
    return bool(APPROVAL_TEXT_RX.search(c.text(0, exact=False) or ""))


def fetch_method(c):
    return (c.text(kw="method") or "GET").upper()


def web(c):
    return N(f"web content: {host_of(c.text(0) or c.text(kw='url'))}", kind="http_get")


def _model(c):
    for k in ("model", "model_name", "model_id", "modelName"):
        m = c.text(kw=k)
        if m:
            return m
    return "unknown"


def llm_rule(provider, infer=False):
    """infer=True: this call itself runs inference (its output is a model response).
    infer=False: it only constructs / configures a model object."""
    def fn(c):
        m = _model(c)
        return N(f"{provider}:{m}", meta={"infer": infer}, provider=provider, model=m)
    return fn


def vercel_llm(c):
    a = c.call.kw.get("model")
    if a is not None and a.nested:
        provider, model = a.nested[0].split(".")[-1], a.nested[1] or "unknown"
    else:
        provider, model = "unknown", _model(c)
    return N(f"{provider}:{model}", meta={"infer": True}, provider=provider, model=model)


def init_chat_model(c):
    model = c.text(0, "model") or "unknown"
    provider = c.text(kw="model_provider") or c.text(kw="modelProvider") or "unknown"
    return N(f"{provider}:{model}", provider=provider, model=model)


# ---- LLM ----
R(LLM, "seg", ["ChatOpenAI", "AzureChatOpenAI"], llm_rule("openai"))
R(LLM, "seg", ["ChatAnthropic"], llm_rule("anthropic"))
R(LLM, "seg", ["ChatGoogleGenerativeAI", "ChatVertexAI"], llm_rule("google"))
R(LLM, "suffix", ["genai.GenerativeModel"], llm_rule("google"))
R(LLM, "seg", ["ChatOllama"], llm_rule("ollama"))
R(LLM, "suffix", ["ollama.chat", "ollama.generate"], llm_rule("ollama", True))
R(LLM, "seg", ["ChatBedrock", "ChatBedrockConverse"], llm_rule("bedrock"))
R(LLM, "seg", ["ChatMistralAI"], llm_rule("mistral"))
R(LLM, "seg", ["ChatGroq"], llm_rule("groq"))
R(LLM, "suffix", ["litellm.completion", "litellm.acompletion"], llm_rule("litellm", True))
R(LLM, "suffix", ["chat.completions.create"], llm_rule("openai", True))
R(LLM, "suffix", ["responses.create"], lambda c: llm_rule("openai", True)(c) if "model" in c.call.kw else None)
R(LLM, "suffix", ["messages.create", "messages.stream"],
  lambda c: llm_rule("anthropic", True)(c) if "model" in c.call.kw else None)
R(LLM, "suffix", ["generate_content"], llm_rule("google", True))
R(LLM, "seg", ["generateText", "streamText", "generateObject", "streamObject"], vercel_llm)
R(LLM, "seg", ["init_chat_model", "initChatModel"], init_chat_model)

# ---- UNTRUSTED_SOURCE ----
R(SRC, "exact", ["input"], lambda c: None if approval_prompt(c) else N("user input: stdin", kind="stdin"))
R(SRC, "seg", ["question"],
  lambda c: N("user input: stdin", kind="stdin") if c.call.is_method and not approval_prompt(c) else None)
R(SRC, "suffix", ["request.get_json"], lambda c: N("HTTP request data", kind="http_request", tag="request_data"))
R(SRC, "suffix", ["requests.get", "httpx.get", "urlopen", "urllib.request.urlopen",
                  "urllib.request.urlretrieve", "axios.get"], web)
R(SRC, "exact", ["fetch"], lambda c: web(c) if fetch_method(c) == "GET" else None)
_WEB_TOOLS = ["WebBaseLoader", "AsyncChromiumLoader", "AsyncHtmlLoader", "BeautifulSoup", "CheerioWebBaseLoader",
              "PuppeteerWebBaseLoader", "TavilySearchResults", "TavilySearch", "TavilySearchAPIWrapper",
              "DuckDuckGoSearchRun", "DuckDuckGoSearchResults", "DuckDuckGoSearchAPIWrapper", "SerpAPIWrapper",
              "GoogleSerperAPIWrapper", "RequestsGetTool"]
R(SRC, "seg", _WEB_TOOLS, lambda c: N(f"web content: {c.matched(_WEB_TOOLS)}", kind="web_tool"))
R(SRC, "seg", ["IMAP4", "IMAP4_SSL", "GmailLoader", "GmailToolkit", "ImapFlow"], lambda c: N("email inbox", kind="email"))
_DOC_LOADERS = ["PyPDFLoader", "UnstructuredFileLoader", "DirectoryLoader", "TextLoader", "CSVLoader",
                "Docx2txtLoader", "PDFLoader"]
R(SRC, "seg", _DOC_LOADERS, lambda c: N(f"document loader: {c.matched(_DOC_LOADERS)}", kind="document_loader"))
R(SRC, "seg", ["on", "event", "message"],
  lambda c: N("chat message", kind="chat_message")
  if c.call.is_method and (c.text(0) or "").lower() in CHAT_EVENTS else None)

# ---- SENSITIVE_RESOURCE ----
def env_get(c):
    key = c.text(0)
    if key and SECRET_ENV_RX.search(key):
        return N(f"env: {key}", ops=("secret_read",), kind="env_secret", family="secret")


R(RES, "suffix", ["os.getenv", "os.environ.get"], env_get)


def db_rule(label, kind, with_path=False):
    def fn(c):
        path = c.text(0) if with_path else None
        return N(f"{label}: {path or 'unknown'}", ops=("database_access",), kind=kind, family="database")
    return fn


R(RES, "suffix", ["sqlite3.connect"], db_rule("sqlite", "sqlite", True))
R(RES, "suffix", ["psycopg2.connect", "psycopg.connect", "pg.Pool", "pg.Client", "asyncpg.connect"],
  db_rule("postgres", "postgres"))
R(RES, "suffix", ["pymysql.connect", "mysql.connector.connect", "mysql.createConnection",
                  "mysql2.createConnection"], db_rule("mysql", "mysql"))
R(RES, "suffix", ["redis.Redis", "redis.StrictRedis", "redis.from_url"], db_rule("redis", "redis"))
R(RES, "seg", ["create_engine"], db_rule("sqlalchemy", "sqlalchemy"))
R(RES, "seg", ["SQLDatabase"], db_rule("sql", "sql_database"))
R(RES, "seg", ["MongoClient"], db_rule("mongodb", "mongodb"))
R(RES, "seg", ["PrismaClient"], db_rule("prisma", "prisma"))


def sensitive_file(c):
    p = c.text(0)
    if p and SENSITIVE_PATH_RX.search(p):
        return N(f"file: {p}", ops=("file_read",), kind="sensitive_file", family="file")


R(RES, "exact", ["open"], sensitive_file)
R(RES, "suffix", ["fs.readFileSync", "fs.readFile", "fs.promises.readFile", "readFileSync", "readFile"], sensitive_file)
R(RES, "seg", ["Path"], lambda c: None if c.call.is_method else sensitive_file(c))
R(RES, "suffix", ["boto3.client", "boto3.resource"],
  lambda c: N(f"aws: {c.text(0).lower()}", ops=("cloud_access",), kind="aws", family="cloud")
  if (c.text(0) or "").lower() in AWS_SENSITIVE else None)
_VEC = ["Chroma", "FAISS", "Pinecone", "PineconeVectorStore", "Qdrant", "Weaviate", "PGVector", "MemoryVectorStore",
        "HNSWLib", "ConversationBufferMemory", "ConversationBufferWindowMemory", "ConversationSummaryMemory"]
R(RES, "seg", _VEC, lambda c: N(f"vector store: {c.matched(_VEC)}", ops=("memory_access",),
                                kind="vector_store_or_memory", family="memory"))
R(RES, "suffix", ["keyring.get_password"], lambda c: N("keyring", ops=("secret_read",), kind="keyring", family="secret"))

# ---- PRIVILEGED_TOOL (decorators / schema dicts are handled from facts) ----
PREBUILT = {
    "PythonREPLTool": ["code_execution"], "ShellTool": ["shell_execution"], "BashTool": ["shell_execution"],
    "RequestsPostTool": ["network_write"], "FileManagementToolkit": ["file_read", "file_write", "file_delete"],
    "ReadFileTool": ["file_read"], "WriteFileTool": ["file_write"], "DeleteFileTool": ["file_delete"],
    "SQLDatabaseToolkit": ["database_access"], "GmailToolkit": ["email_send"],
    "E2BDataAnalysisTool": ["code_execution"], "RequestsGetTool": [], "TavilySearchResults": [],
    "TavilySearch": [], "DuckDuckGoSearchRun": [], "WikipediaQueryRun": [],
}


def _func_arg(c):
    call = c.call
    for k in ("func", "function", "coroutine"):
        if k in call.kw:
            return call.kw[k]
    return next((a for a in call.args if a.scopes or (a.name and a.s is None)), None)


def tool_ctor(c):
    fa = _func_arg(c)
    name = c.text(kw="name") or (fa.name if fa is not None and fa.name else None) or c.matched(("Tool",))
    return N(name, tool_kind="function", origin="constructor", meta={"func": fa})


def tool_call(c):
    call = c.call
    if call.is_method:                                   # server.tool("name", schema, handler)
        nm = c.text(0)
        handler = next((a for a in reversed(call.args[1:]) if a.scopes or (a.name and a.s is None and not a.is_seq)), None)
        if not nm or handler is None:
            return None
        return N(nm, tool_kind="function", origin="constructor", meta={"func": handler})
    fa = call.args[0] if call.args else None             # tool(fn, {name: "..."})
    nm = c.text(kw="name") or (fa.name if fa is not None and fa.name else None)
    if fa is None or nm is None:
        return None
    return N(nm, tool_kind="function", origin="constructor", meta={"func": fa})


R(TOOL, "seg", ["Tool", "StructuredTool", "DynamicTool", "DynamicStructuredTool", "FunctionTool"], tool_ctor)
R(TOOL, "seg", ["tool", "registerTool"], tool_call)
R(TOOL, "seg", list(PREBUILT), lambda c: N(c.matched(PREBUILT), tool_kind="prebuilt", origin="prebuilt",
                                           meta={"prebuilt": PREBUILT[c.matched(PREBUILT)]}))

# ---- EXTERNAL_SINK ----
def http_write(c):
    return N(f"http: {host_of(c.text(0) or c.text(kw='url'))}", ops=("network_write",), egress=True,
             kind=f"http_{c.call.last.lower()}")


R(SINK, "suffix", [f"{m}.{v}" for m in ("requests", "httpx", "axios") for v in ("post", "put", "patch", "delete")], http_write)
R(SINK, "exact", ["fetch"], lambda c: N(f"http: {host_of(c.text(0) or c.text(kw='url'))}", ops=("network_write",),
                                         egress=True, kind=f"http_{fetch_method(c).lower()}")
  if fetch_method(c) != "GET" else None)
R(SINK, "seg", ["send_message", "sendmail", "send_email", "sendMail", "send_mail"],
  lambda c: N("email: unknown", ops=("email_send",), egress=True, kind="email", meta={"needs_host": True}))
R(SINK, "seg", ["chat_postMessage", "WebhookClient", "twilio"],
  lambda c: N("messaging: unknown", ops=("message_send",), egress=True, kind="messaging"))
R(SINK, "suffix", ["messages.create"],
  lambda c: N("messaging: twilio", ops=("message_send",), egress=True, kind="messaging")
  if "model" not in c.call.kw and ("to" in c.call.kw or "body" in c.call.kw) else None)
R(SINK, "suffix", ["subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output",
                   "subprocess.check_call", "os.system", "os.popen", "child_process.exec", "child_process.execSync",
                   "child_process.spawn", "child_process.spawnSync", "child_process.execFile",
                   "child_process.execFileSync"],
  lambda c: N("shell: subprocess", ops=("shell_execution",), kind="shell"))
R(SINK, "exact", ["eval", "exec"], lambda c: N("code execution: eval", ops=("code_execution",), kind="code_exec"))
R(SINK, "suffix", ["vm.runInNewContext", "vm.runInThisContext", "vm.runInContext"],
  lambda c: N("code execution: eval", ops=("code_execution",), kind="code_exec"))
R(SINK, "exact", ["open"],
  lambda c: N(f"file write: {c.text(0) or 'unknown'}", ops=("file_write",), kind="file_write")
  if re.search(r"[wax+]", c.text(1, "mode") or "") else None)
R(SINK, "seg", ["write_text", "write_bytes", "writeFile", "writeFileSync", "appendFile", "appendFileSync",
                "createWriteStream"], lambda c: N("file write: unknown", ops=("file_write",), kind="file_write"))
R(SINK, "suffix", ["os.remove", "os.unlink", "os.rmdir", "shutil.rmtree", "fs.unlink", "fs.unlinkSync", "fs.rm",
                   "fs.rmSync"], lambda c: N("file change: unknown", ops=("file_delete",), kind="file_delete"))
R(SINK, "suffix", ["os.rename", "shutil.move", "shutil.copy", "shutil.copy2", "shutil.copytree", "fs.rename",
                   "fs.renameSync"], lambda c: N("file change: unknown", ops=("file_modify",), kind="file_modify"))
R(SINK, "seg", ["put_object", "upload_file", "upload_fileobj", "PutObjectCommand"],
  lambda c: N("cloud storage: unknown", ops=("cloud_storage_write",), egress=True, kind="cloud_storage_write"))

# ---- HUMAN_APPROVAL ----
R(APPR, "exact", ["input"],
  lambda c: N("human approval: console prompt", kind="console_prompt") if approval_prompt(c) else None)
R(APPR, "seg", ["question"],
  lambda c: N("human approval: console prompt", kind="console_prompt") if c.call.is_method and approval_prompt(c) else None)
R(APPR, "suffix", ["click.confirm", "typer.confirm", "questionary.confirm"],
  lambda c: N("human approval: console prompt", kind="console_prompt"))
R(APPR, "seg", ["interrupt"], lambda c: N("human approval: framework interrupt", kind="framework_interrupt"))
R(APPR, "seg", ["HumanApprovalCallbackHandler"],
  lambda c: N("human approval: framework callback", kind="framework_callback"))
R(APPR, "seg", ["HumanInputRun"],     # a tool that asks the human a question; it does not stop other tools
  lambda c: N("human approval: framework callback", kind="framework_callback",
              meta={"enables": False, "reason": "human_input_tool_is_not_an_approval_gate"}))
R(APPR, "seg", ["request_approval", "ask_permission", "confirm_action"],
  lambda c: N("human approval: function call", kind="approval_function"))

def flag_enables(name, a):
    """Does this approval-related keyword argument really switch approval on?
    Returns (True | False | None, reason).  None = the value cannot be resolved statically."""
    n = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()
    if n in ("interrupt_before", "interrupt_after"):
        if a.items:
            # LangGraph prebuilt agents: stopping before "tools" (or after "agent") pauses before a tool runs
            hit = ("tools" in a.items) if n == "interrupt_before" else ("agent" in a.items)
            return (True, None) if hit else (False, "interrupt_target_not_tool_node")
        return None, "approval_flag_unresolved"
    if n == "permission_mode":
        if a.s in ("default", "plan"):
            return True, None
        if a.s in ("bypassPermissions", "acceptEdits", "dontAsk"):
            return False, "approval_flag_not_enabled"
        return None, "approval_flag_unresolved"
    if n == "can_use_tool":
        return (True, None) if (a.name or a.scopes) else (None, "approval_flag_unresolved")
    if a.lit == "true":
        return True, None
    if a.lit in ("false", "none"):
        return False, "approval_flag_not_enabled"
    return None, "approval_flag_unresolved"


DB_READ = {"SELECT", "WITH", "PRAGMA", "EXPLAIN", "SHOW", "DESCRIBE"}
DB_WRITE = {"INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "DROP", "ALTER", "TRUNCATE", "MERGE", "UPSERT"}


def db_op(method: str, ctx: Ctx) -> Optional[str]:
    m = method.lower()
    if m in ("fetchone", "fetchall", "fetchmany", "scalar", "scalars"):
        return "database_read"
    if m in ("commit", "rollback", "close"):
        return None
    if m in ("execute", "executemany", "executescript", "exec_driver_sql", "query"):
        sql = ctx.text(0)
        if sql:
            word = (sql.strip().split(None, 1) or [""])[0].upper()
            if word in DB_READ:
                return "database_read"
            if word in DB_WRITE:
                return "database_write"
        return "database_access"
    return "database_access"


# ===========================================================================
# Analyzer
# ===========================================================================
@dataclass(eq=False)
class Hit:
    type: str
    name: str
    attrs: dict
    ops: tuple
    egress: bool
    tag: Optional[str]
    meta: dict
    facts: Facts
    line: int
    scope: str
    rng: tuple
    snippet: str

    def ev(self):
        return (self.facts.rel, self.line, self.snippet)


class Tool:
    def __init__(self, name, file):
        self.name, self.file = name, file
        self.origin, self.tool_kind = None, "function"
        self.hits, self.scopes = [], set()
        self.body_known, self.caps = False, set()
        self.body_sources, self.llms = [], {}
        self.approvals, self.op_lines = [], []


class Analyzer:
    def __init__(self, root: Path):
        self.root = root
        self.facts: dict = {}
        self.skipped, self.warnings = [], []
        self.hits: list = []
        self.seed_hits: list = []     # request-data reads folded into an HTTP endpoint (flow seeds only)
        self._seen = set()
        self.tools: dict = {}
        self.by_ident: dict = {}
        self.res_vars: dict = {}
        self.var_llm: dict = {}
        self.var_agent: dict = {}
        self.nodes: dict = {}
        self.edges: dict = {}

    # ---------------------------------------------------------------- load
    def discover(self):
        if self.root.is_file():
            return [self.root]
        return [p for p in sorted(self.root.rglob("*"))
                if p.is_file() and p.suffix in EXT_LANG
                and not (set(p.relative_to(self.root).parts) & SKIP_DIRS)]

    def rel(self, p: Path) -> str:
        return p.name if self.root.is_file() else p.relative_to(self.root).as_posix()

    def load(self):
        for p in self.discover():
            rel = self.rel(p)
            try:
                if p.stat().st_size > MAX_BYTES:
                    self.skipped.append({"file": rel, "reason": "file too large"})
                    continue
                raw = p.read_bytes()
            except OSError as e:
                self.skipped.append({"file": rel, "reason": str(e)})
                continue
            lang = EXT_LANG[p.suffix]
            try:
                if lang == "python":
                    self.facts[rel] = PyBackend(rel, raw.decode("utf-8", "replace")).parse()
                else:
                    be = TsBackend(rel, lang, raw)
                    self.facts[rel] = be.parse()
                    if be.f.partial:
                        self.warnings.append(f"{rel}: syntax errors present; file was only partially parsed.")
            except SyntaxError as e:
                self.skipped.append({"file": rel, "reason": f"python syntax error: {e.msg} (line {e.lineno})"})
            except ImportError:
                self.skipped.append({"file": rel, "reason": "tree-sitter not installed (pip install tree-sitter "
                                                            "tree-sitter-javascript tree-sitter-typescript)"})

    # ---------------------------------------------------------------- helpers
    def anc(self, f: Facts, sid: str):
        out = []
        while sid and sid != "module":
            out.append(sid)
            sid = f.scopes.get(sid, {}).get("parent")
        out.append("module")
        return out

    def hit(self, f, typ, d, line, scope, rng, snippet):
        key = (f.rel, typ, d["name"], line, scope, rng)
        if key in self._seen:
            return None
        self._seen.add(key)
        h = Hit(typ, d["name"], d["attrs"], d["ops"], d["egress"], d["tag"], d["meta"], f, line, scope, rng, snippet)
        self.hits.append(h)
        return h

    @staticmethod
    def nkey(h: Hit):
        return (h.type, h.name)

    @staticmethod
    def tkey(t: Tool):
        return (TOOL, t.name, t.file)

    # ---------------------------------------------------------------- hits
    def collect_hits(self):
        for f in self.facts.values():
            for c in f.calls:
                ctx = Ctx(c, f)
                for rule in RULES:
                    if rule.matches(c.resolved, c.segs):
                        d = rule.fn(ctx)
                        if d:
                            self.hit(f, rule.type, d, c.line, c.scope, c.rng, c.snippet)
                if c.last in ("SMTP", "SMTP_SSL", "createTransport"):
                    host = ctx.text(0) or ctx.text(kw="host") or ctx.text(kw="hostname")
                    if host:
                        f.aux_hosts.append((c.scope, host))
                if (c.is_method and c.last in HTTP_VERBS and re.search(r"(?:app|router|server|api|routes?|fastify)$",
                                                                       c.raw_segs[-2], I)
                        and c.args and (c.args[0].s or "").startswith("/")):
                    handlers = [s for a in c.args[1:] for s in (a.scopes or f.defs.get(a.name or "", []))]
                    self.hit(f, SRC, N(f"HTTP {c.last.upper()} {c.args[0].s}", kind="http_request"),
                             c.line, handlers[0] if handlers else c.scope, c.rng, c.snippet)
            for d in f.decorators:
                k, ev = d["kind"], (d["line"], d["scope"], d["rng"], d["snippet"])
                if k == "tool":
                    nd = N(d["name"], tool_kind="function", origin="decorator", meta={"def_scope": d["scope"]})
                elif k == "http":
                    nd = N(f"HTTP {d['method']} {d['path'] or 'unknown'}", kind="http_request")
                elif k == "chat":
                    nd = N("chat message", kind="chat_message")
                else:
                    nd = N("human approval: decorator", kind="approval_decorator", meta={"gates_scope": d["scope"]})
                typ = {"tool": TOOL, "http": SRC, "chat": SRC, "approval": APPR}[k]
                self.hit(f, typ, nd, d["line"], d["scope"], d["rng"], d["snippet"])
            for a in f.attrs:
                if a["kind"] == "request_data":
                    nd, typ = N("HTTP request data", kind="http_request", tag="request_data"), SRC
                elif a["kind"] == "argv":
                    nd, typ = N("CLI arguments", kind="cli_args"), SRC
                else:
                    nd, typ = N(f"env: {a['name']}", ops=("secret_read",), kind="env_secret", family="secret"), RES
                self.hit(f, typ, nd, a["line"], a["scope"], a["rng"], a["snippet"])
            for k in f.kwflags:
                enables, why = flag_enables(k["name"], k["arg"])
                self.hit(f, APPR, N("human approval: framework interrupt", kind="framework_interrupt",
                                    meta={"enables": enables, "reason": why, "flag": k["name"]}),
                         k["line"], k["scope"], k["rng"], k["snippet"])
            for s in f.schemas:
                self.hit(f, TOOL, N(s["name"], tool_kind="schema", origin="schema", meta={"schema": True}),
                         s["line"], s["scope"], s["rng"], s["snippet"])

        # email sink host = the (single) SMTP host visible from the call site
        for h in self.hits:
            if h.meta.get("needs_host"):
                f = h.facts
                chain = set(self.anc(f, h.scope))
                local = {host for sc, host in f.aux_hosts if sc in chain}
                allh = {host for _, host in f.aux_hosts}
                pick = local if len(local) == 1 else (allh if len(allh) == 1 else set())
                h.name = f"email: {next(iter(pick))}" if pick else "email: unknown"

        # request data is implied by an endpoint that wraps the same handler
        endpoint = {(h.facts.rel, h.scope) for h in self.hits
                    if h.type == SRC and h.attrs.get("kind") == "http_request" and h.tag != "request_data"}
        def covered(h):
            return h.tag == "request_data" and any((h.facts.rel, s) in endpoint for s in self.anc(h.facts, h.scope))
        self.seed_hits = [h for h in self.hits if covered(h)]
        self.hits = [h for h in self.hits if not covered(h)]

    # ---------------------------------------------------------------- tools
    def build_tools(self):
        tool_by_rng = {}
        for h in self.hits:
            if h.type != TOOL:
                continue
            f = h.facts
            t = self.tools.setdefault((f.rel, h.name), Tool(h.name, f.rel))
            t.hits.append(h)
            if t.origin is None:
                t.origin, t.tool_kind = h.attrs.get("origin"), h.attrs.get("tool_kind", "function")
            if h.meta.get("def_scope"):
                t.scopes.add(h.meta["def_scope"])
                t.body_known = True
            fa = h.meta.get("func")
            if fa is not None:
                sids = set(fa.scopes) | set(f.defs.get(fa.name or "", []))
                if sids:
                    t.scopes |= sids
                    t.body_known = True
                if fa.name:
                    self.by_ident.setdefault((f.rel, fa.name), set()).add(t)
            if h.meta.get("prebuilt") is not None:
                t.body_known = True
                t.caps |= set(h.meta["prebuilt"])
            self.by_ident.setdefault((f.rel, h.name), set()).add(t)
            tool_by_rng[(f.rel, h.rng)] = t
        for f in self.facts.values():
            for var, rng, _ in f.assigns:
                t = tool_by_rng.get((f.rel, rng))
                if t:
                    self.by_ident.setdefault((f.rel, var), set()).add(t)
        self.tool_by_rng = tool_by_rng

    def build_resource_vars(self):
        res_by_rng = {(h.facts.rel, h.rng): h for h in self.hits if h.type == RES}
        llm_by_rng = {(h.facts.rel, h.rng): h for h in self.hits if h.type == LLM}
        for f in self.facts.values():
            for var, rng, scope in f.assigns:
                h = res_by_rng.get((f.rel, rng))
                if h:
                    self.res_vars.setdefault((f.rel, var), []).append((h, scope))
                lh = llm_by_rng.get((f.rel, rng))
                if lh:
                    self.var_llm.setdefault((f.rel, var), []).append(lh)
        for _ in range(3):      # cur = db.cursor()  ->  cur is the same resource
            for f in self.facts.values():
                calls = {c.rng: c for c in f.calls}
                for var, rng, scope in f.assigns:
                    c = calls.get(rng)
                    if c is None or not c.is_method or len(c.raw_segs) < 2:
                        continue
                    for recv in {c.raw_segs[0], c.raw_segs[-2]}:
                        for h, _s in list(self.res_vars.get((f.rel, recv), [])):
                            entry = (h, scope)
                            if entry not in self.res_vars.setdefault((f.rel, var), []):
                                self.res_vars[(f.rel, var)].append(entry)

    def llm_cands(self, f: Facts, c: Call, allow_fallback: bool):
        """LLMs a call refers to, and how sure we are:
        'inline'   the model is constructed / called in this very call,
        'named'    a variable bound to the model (or to an agent built from it) appears in the call,
        'fallback' nothing names a model, so every model in the scope / file is only a candidate."""
        own = [h for h in self.hits if h.type == LLM and h.facts is f
               and (h.rng == c.rng or (contains(c.rng, h.rng) and h.scope == c.scope))]
        if own:
            return own, "inline"
        named = []
        for n in c.ids_all:
            named += self.var_llm.get((f.rel, n), []) + self.var_agent.get((f.rel, n), [])
        if named:
            return list(dict.fromkeys(named)), "named"
        if not allow_fallback:
            return [], None
        same = [h for h in self.hits if h.type == LLM and h.facts is f and h.scope == c.scope]
        return (same or [h for h in self.hits if h.type == LLM and h.facts is f]), "fallback"

    # ---------------------------------------------------------------- graph
    def add_node(self, key, typ, name, attrs, ev):
        n = self.nodes.get(key)
        if n is None or ev < n["ev"]:
            self.nodes[key] = {"type": typ, "name": name, "attrs": attrs, "ev": ev}

    def add_edge(self, s, t, typ, ev, basis, ops=(), reason=None, extra=None):
        """One relationship per (source, target); the strongest classification wins (REL_RANK)."""
        k = (s, t)
        new = {"type": typ, "ev": ev, "basis": basis, "ops": set(ops), "reason": reason, "extra": extra}
        e = self.edges.get(k)
        if e is None or REL_RANK[typ] > REL_RANK[e["type"]]:
            self.edges[k] = new
        elif REL_RANK[typ] == REL_RANK[e["type"]]:
            e["ops"] |= set(ops)
            if ev is not None and (e["ev"] is None or ev < e["ev"]):
                e["ev"], e["basis"], e["reason"], e["extra"] = ev, basis, reason, extra

    def in_tool(self, h: Hit):
        chain = set(self.anc(h.facts, h.scope))
        return [t for t in self.tools.values() if t.file == h.facts.rel and t.scopes & chain]

    # ---- value-flow evidence ------------------------------------------------------------------
    def taint(self, f, chain, seed_rngs, seed_names=()):
        """Names that carry a value: the seeds, plus anything assigned from an expression that holds
        a seed or an already-tainted name. Flow-insensitive; same function and enclosing scopes only."""
        names = set(seed_names)
        changed = True
        while changed:
            changed = False
            for var, rng, sc, ids in f.flows:
                if var in names or sc not in chain:
                    continue
                if (ids & names) or any(contains(rng, s) for s in seed_rngs):
                    names.add(var)
                    changed = True
        return names

    def src_taint(self, f, h, call):
        """(names carrying the value read at `h`, seed ranges), as seen from `call`."""
        chain = set(self.anc(f, call.scope))
        seed_rngs, seed_names = [h.rng], set()
        if h.type == SRC and h.attrs.get("kind") in ("http_request", "chat_message") and h.tag != "request_data":
            # an endpoint / message handler: its parameters and the request reads inside it carry the input
            seed_names |= set(f.scopes.get(h.scope, {}).get("params", []))
            seed_rngs += [s.rng for s in self.seed_hits if s.facts is f and h.scope in self.anc(f, s.scope)]
        return self.taint(f, chain, seed_rngs, seed_names), seed_rngs

    def guard_on(self, f, call, names, seed_rngs):
        """Innermost if / while / ternary / for in the same function that encloses `call` and whose
        test uses a tracked value. That is real control dependence: the call runs because of the value."""
        best = None
        for c in f.conds:
            if c["scope"] != call.scope or not contains(c["region"], call.rng) or contains(c["test"], call.rng):
                continue
            if (c["ids"] & names) or any(contains(c["test"], s) for s in seed_rngs):
                if best is None or c["region"][0] >= best["region"][0]:
                    best = c
        return best

    def flows_from_llm(self, f, call, sink):
        """Does the output of the LLM use `call` reach the sink call (or a handle opened by it)?"""
        chain = set(self.anc(f, call.scope))
        names = self.taint(f, chain, [call.rng])
        bound = {var for var, rng, sc, _ in f.flows if rng == sink.rng and sc in chain}
        sites = [sink] + [c for c in f.calls if c is not sink and c.is_method and c.raw_segs[0] in bound
                          and c.scope in chain]
        return any(contains(x.rng, call.rng) or bool(x.ids_all & names) for x in sites)

    def into_llm(self, f, h, call, ident):
        """Classify  source / resource -> LLM  for a hit that shares a function with an LLM use.
        Sitting in the same function, or earlier in it, is never enough on its own."""
        if call is None:
            return UNKNOWN, "same_scope", "llm_not_invoked_in_scope", h.ev()
        ev = (f.rel, call.line, call.snippet)
        if not ident:
            return UNKNOWN, "same_scope", "llm_not_identified", ev
        names, seed_rngs = self.src_taint(f, h, call)
        if any(contains(call.rng, s) for s in seed_rngs) or bool(call.ids_all & names):
            return DATA_FLOW, "variable_flow", None, ev
        g = self.guard_on(f, call, names, seed_rngs)
        if g is not None:
            return CONTROL_FLOW, "conditional_on_value", None, (f.rel, g["line"], g["snippet"])
        if h.type == SRC:
            if h.attrs.get("kind") in ("http_request", "chat_message") and h.tag != "request_data":
                return CONTROL_FLOW, "handler_triggers", None, ev
            reason = "sequence_only_no_dependence" if call.line >= h.line else "source_after_llm_use"
            return UNKNOWN, "same_scope", reason, h.ev()
        return UNKNOWN, "same_scope", "no_data_flow_evidence", h.ev()

    def llm_to_sink(self, f, h, call, ident):
        """Classify  LLM -> sink  for a sink that shares a function with an LLM use."""
        if call is None:
            return UNKNOWN, "same_scope", "llm_not_invoked_in_scope", h.ev()
        if not ident:
            return UNKNOWN, "same_scope", "llm_not_identified", h.ev()
        sink = self.calls_at.get((f.rel, h.rng))
        if sink is not None:
            if self.flows_from_llm(f, call, sink):
                return DATA_FLOW, "variable_flow", None, h.ev()
            names = self.taint(f, set(self.anc(f, call.scope)), [call.rng])
            g = self.guard_on(f, sink, names, [call.rng])
            if g is not None:
                return CONTROL_FLOW, "conditional_on_value", None, (f.rel, g["line"], g["snippet"])
        if h.line >= call.line:
            return UNKNOWN, "same_scope", "sequence_only_no_dependence", h.ev()
        return UNKNOWN, "same_scope", "sink_before_llm_use", h.ev()

    def tool_return_evidence(self, t, sh):
        """How does the source read at `sh` leave tool `t`?  -> (basis, evidence) or (None, None).
        A source read inside a tool only counts if its value reaches a `return` of that tool."""
        f = sh.facts
        if self.tool_by_rng.get((f.rel, sh.rng)) is t:
            # the tool object itself is the source (a prebuilt web / search tool): its body is library code
            return "prebuilt_tool_output", sh.ev()
        chain = set(self.anc(f, sh.scope))
        names = self.taint(f, chain, [sh.rng])
        for r in sorted(f.returns, key=lambda r: r["line"]):
            if r["scope"] in t.scopes and r["scope"] in chain and (contains(r["rng"], sh.rng) or (r["ids"] & names)):
                return "tool_return", (f.rel, r["line"], r["snippet"])
        return None, None

    def link(self):
        self.calls_at = {(f.rel, c.rng): c for f in self.facts.values() for c in f.calls}

        # agent variable -> the LLM(s) it was built from  (agent = create_react_agent(llm, ...))
        for _ in range(2):
            for f in self.facts.values():
                calls = {c.rng: c for c in f.calls}
                for var, rng, _s in f.assigns:
                    c = calls.get(rng)
                    if c is not None:
                        cands, _tier = self.llm_cands(f, c, allow_fallback=False)
                        if cands:
                            self.var_agent[(f.rel, var)] = cands

        # ---- tool registration: LLM -> tool, explicit approval flags on the same call
        reg_invokes, reg_gates = [], []
        for f in self.facts.values():
            tool_hits = [h for h in self.hits if h.type == TOOL and h.facts is f]
            appr_hits = [h for h in self.hits if h.type == APPR and h.facts is f]
            for c in f.calls:
                if any(h.rng == c.rng for h in tool_hits):
                    continue
                targs = [a for k, a in c.kw.items() if k in TOOLS_KW or a.is_seq]
                targs += [a for a in c.args if a.is_seq or (a.name in f.var_lists)]
                idents = set()
                for a in targs:
                    idents |= a.ids
                for v in list(idents):
                    if v in f.var_lists:
                        idents |= f.var_lists[v][1]
                tools = set()
                for i in idents:
                    tools |= self.by_ident.get((f.rel, i), set())
                nested = [h for h in tool_hits if contains(c.rng, h.rng) and h.rng != c.rng]
                for v in idents:
                    if v in f.var_lists:
                        nested += [h for h in tool_hits if contains(f.var_lists[v][0], h.rng)]
                for h in nested:
                    tools.add(self.tools[(f.rel, h.name)])
                if not tools:
                    continue
                cands, tier = self.llm_cands(f, c, allow_fallback=True)
                ident = tier in ("inline", "named")
                ev = (f.rel, c.line, c.snippet)
                for t in tools:
                    for lh in cands:
                        cur = t.llms.setdefault(self.nkey(lh), [lh, False, None])
                        if cur[2] is None or (ident and not cur[1]):
                            cur[2] = ev                      # where the tool is bound to this model
                        cur[1] = cur[1] or ident
                        reg_invokes.append((lh, t, ev, ident))
                    for ah in appr_hits:
                        if ah.scope == c.scope and contains(c.rng, ah.rng) and ah.rng != c.rng:
                            reg_gates.append((ah, t, (f.rel, ah.line, ah.snippet), "explicit"))

        # ---- what each tool body does
        for t in self.tools.values():
            f = self.facts[t.file]
            for h in self.hits:
                if h.facts is not f or h.type == TOOL:
                    continue
                if not (set(self.anc(f, h.scope)) & t.scopes):
                    if h.type == SRC and (f.rel, h.rng) in self.tool_by_rng and self.tool_by_rng[(f.rel, h.rng)] is t:
                        t.body_sources.append(h)     # source constructed by a prebuilt tool
                    continue
                if h.type == RES:
                    ops = set(h.ops) or {DEFAULT_OP.get(h.attrs.get("family"), "resource_access")}
                    self.add_edge(self.tkey(t), self.nkey(h), RESOURCE_ACCESS, h.ev(), "in_tool_body", ops)
                    t.caps |= ops
                    t.op_lines.append(h.line)
                elif h.type == SINK:
                    t.caps |= set(h.ops)
                    t.op_lines.append(h.line)
                    if h.egress:
                        self.add_edge(self.tkey(t), self.nkey(h), DATA_FLOW, h.ev(), "in_tool_body", h.ops)
                elif h.type == APPR:
                    if not h.meta.get("gates_scope"):      # approval decorators are handled below, as "decorator"
                        t.approvals.append(h)
                elif h.type == SRC:
                    t.body_sources.append(h)
            # resources reached through variables bound outside the tool (db = sqlite3.connect(...))
            for c in f.calls:
                if not (set(self.anc(f, c.scope)) & t.scopes):
                    continue
                ctx = Ctx(c, f)
                recvs = {c.raw_segs[0], c.raw_segs[-2]} if c.is_method and len(c.raw_segs) >= 2 else set()
                found = {}
                for name in recvs:
                    for h, bscope in self.res_vars.get((f.rel, name), []):
                        if bscope in self.anc(f, c.scope):
                            found[id(h)] = (h, c.raw_segs[-1])
                for name in c.ids_non:
                    for h, bscope in self.res_vars.get((f.rel, name), []):
                        if bscope in self.anc(f, c.scope) and id(h) not in found:
                            found[id(h)] = (h, None)
                for h, method in found.values():
                    fam = h.attrs.get("family")
                    op = (db_op(method, ctx) if method else "database_access") if fam == "database" \
                        else DEFAULT_OP.get(fam)
                    if op:
                        self.add_edge(self.tkey(t), self.nkey(h), RESOURCE_ACCESS, (f.rel, c.line, c.snippet),
                                      "in_tool_body", {op})
                        t.caps.add(op)
                        t.op_lines.append(c.line)
            # an approval prompt only gates the tool if it runs before the tool's first operation
            first_op = min(t.op_lines) if t.op_lines else None
            for ah in t.approvals:
                if first_op is None or ah.line <= first_op:
                    self.add_edge(self.nkey(ah), self.tkey(t), APPROVAL_GATE, ah.ev(), "in_tool_body")
                else:
                    self.add_edge(self.nkey(ah), self.tkey(t), UNKNOWN, ah.ev(), "in_tool_body",
                                  reason="approval_follows_operation")
        for ah in [h for h in self.hits if h.type == APPR and h.meta.get("gates_scope")]:
            for t in self.tools.values():
                if t.file == ah.facts.rel and ah.meta["gates_scope"] in t.scopes:
                    reg_gates.append((ah, t, ah.ev(), "decorator"))

        # ---- which tools become nodes
        for t in self.tools.values():
            t.emit = bool(t.caps) or not t.body_known
            if not t.emit:
                h0 = min(t.hits, key=lambda h: (h.line, h.name))
                self.warnings.append(f"Tool '{t.name}' ({t.file}:{h0.line}) performs no privileged operation "
                                     f"and is not emitted as a node.")

        # ---- nodes
        in_tool_cache = {}
        for h in self.hits:
            if h.type == TOOL:
                continue
            if h.type == SINK and not h.egress:
                in_tool_cache[id(h)] = bool(self.in_tool(h))
                if in_tool_cache[id(h)]:
                    continue                       # capability of a tool, not a node
            self.add_node(self.nkey(h), h.type, h.name, dict(h.attrs), h.ev())
        for t in self.tools.values():
            if not t.emit:
                continue
            h0 = min(t.hits, key=lambda h: (h.facts.rel, h.line))
            attrs = {"tool_kind": t.tool_kind, "origin": t.origin, "capabilities": sorted(t.caps)}
            if not t.body_known:
                attrs["implementation_found"] = False
            self.add_node(self.tkey(t), TOOL, t.name, attrs, h0.ev())

        # ---- edges that involve tools (emitted ones only)
        for lh, t, ev, ident in reg_invokes:
            if not t.emit:
                continue
            if ident:
                self.add_edge(self.nkey(lh), self.tkey(t), TOOL_INVOCATION, ev, "explicit")
            else:
                self.add_edge(self.nkey(lh), self.tkey(t), UNKNOWN, ev, "tool_registration",
                              reason="llm_not_identified")
        for ah, t, ev, basis in reg_gates:
            if not t.emit:
                continue
            if basis == "explicit" and ah.meta.get("enables", True) is not True:
                self.add_edge(self.nkey(ah), self.tkey(t), UNKNOWN, ev, "explicit",
                              reason=ah.meta.get("reason") or "approval_flag_unresolved")
            else:
                self.add_edge(self.nkey(ah), self.tkey(t), APPROVAL_GATE, ev, basis)
        for t in self.tools.values():
            for sh in t.body_sources:
                basis, ret_ev = self.tool_return_evidence(t, sh)
                for lh, ident, reg_ev in t.llms.values():
                    extra = {"via_tool": t.name}
                    if not ident:
                        self.add_edge(self.nkey(sh), self.nkey(lh), UNKNOWN, sh.ev(), "tool_output",
                                      reason="llm_not_identified", extra=extra)
                    elif basis is None:
                        self.add_edge(self.nkey(sh), self.nkey(lh), UNKNOWN, sh.ev(), "tool_output",
                                      reason="source_not_returned_by_tool", extra=extra)
                    else:
                        if reg_ev:
                            extra["registered_at"] = {"file": reg_ev[0], "line": reg_ev[1], "snippet": reg_ev[2]}
                        self.add_edge(self.nkey(sh), self.nkey(lh), DATA_FLOW, ret_ev, basis, extra=extra)

        # ---- same-function relationships outside tool bodies:  source -> LLM,  LLM -> sink,  approval -> sink
        by_scope = {}
        for h in self.hits:
            if h.type != TOOL:
                by_scope.setdefault((h.facts.rel, h.scope), []).append(h)
        uses = {}      # (file, scope) -> [(llm hit, the call that uses it or None, llm identified?)]

        def add_use(rel, scope, lh, call, ident):
            lst = uses.setdefault((rel, scope), [])
            if not any(u[0] is lh and u[1] is call for u in lst):
                lst.append((lh, call, ident))

        for h in self.hits:
            if h.type == LLM:
                call = self.calls_at.get((h.facts.rel, h.rng)) if h.meta.get("infer") else None
                add_use(h.facts.rel, h.scope, h, call, True)
        for f in self.facts.values():
            llms_in_file = [h for h in self.hits if h.type == LLM and h.facts is f]
            for c in f.calls:
                if c.last in INVOKE_METHODS and c.is_method and len(c.raw_segs) >= 2:
                    recv = c.raw_segs[-2]
                    named = list(dict.fromkeys(self.var_llm.get((f.rel, recv), [])
                                               + self.var_agent.get((f.rel, recv), [])))
                    for lh in (named or llms_in_file):
                        add_use(f.rel, c.scope, lh, c, bool(named))
        for (rel, scope), ulist in uses.items():
            f = self.facts[rel]
            group = [h for h in by_scope.get((rel, scope), []) if h.type != LLM and not self.in_tool(h)]
            for lh, call, ident in ulist:
                for h in group:
                    if h.type == SRC or (h.type == RES and scope != "module"):
                        typ, basis, why, ev = self.into_llm(f, h, call, ident)
                        self.add_edge(self.nkey(h), self.nkey(lh), typ, ev, basis, reason=why)
                    elif h.type == SINK:
                        typ, basis, why, ev = self.llm_to_sink(f, h, call, ident)
                        self.add_edge(self.nkey(lh), self.nkey(h), typ, ev, basis, h.ops, reason=why)
            for ah in [h for h in group if h.type == APPR]:
                for sh in [h for h in group if h.type == SINK]:
                    if ah.line < sh.line:
                        self.add_edge(self.nkey(ah), self.nkey(sh), APPROVAL_GATE, ah.ev(), "same_scope")
                    else:
                        self.add_edge(self.nkey(ah), self.nkey(sh), UNKNOWN, ah.ev(), "same_scope",
                                      reason="approval_follows_operation")

        # relationships may only connect nodes that were emitted
        for k in [k for k in self.edges if k[0] not in self.nodes or k[1] not in self.nodes]:
            del self.edges[k]

    # ---------------------------------------------------------------- output
    @staticmethod
    def hid(prefix, key, n=8):
        return f"{prefix}_{hashlib.sha1('|'.join(key).encode()).hexdigest()[:n]}"

    def agent_meta(self, name):
        langs = Counter("typescript" if f.lang == "tsx" else f.lang for f in self.facts.values())
        language = max(langs.items(), key=lambda kv: (kv[1], kv[0]))[0] if langs else "unknown"
        if len(langs) > 1:
            self.warnings.append("Multiple languages found (" + ", ".join(f"{k}: {v} file(s)" for k, v in
                                 sorted(langs.items())) + "); agent.language reports the dominant one.")
        fw = set()
        for f in self.facts.values():
            for imp in f.imports:
                for prefix, label in FRAMEWORKS:
                    if imp == prefix or imp.startswith(prefix + ".") or imp.startswith(prefix + "_") \
                            or (prefix.endswith("/") and imp.startswith(prefix)) or imp.startswith(prefix + "/"):
                        fw.add(label)
                        break
        return {"name": name, "language": language, "frameworks": sorted(fw),
                "source_root": str(self.root).replace("\\", "/")}

    def render(self, name):
        agent = self.agent_meta(name)
        order = sorted(self.nodes.items(), key=lambda kv: (TYPE_ORDER.index(kv[1]["type"]), kv[1]["ev"][0],
                                                            kv[1]["ev"][1], kv[1]["name"]))
        ids, used = {}, set()
        for key, n in order:
            for width in (8, 10, 12, 16):
                nid = self.hid(ID_PREFIX[n["type"]], key, width)
                if nid not in used:
                    break
            used.add(nid)
            ids[key] = nid
        nodes = [{"id": ids[k], "name": n["name"], "type": n["type"],
                  "evidence": {"file": n["ev"][0], "line": n["ev"][1], "snippet": n["ev"][2]},
                  "attributes": n["attrs"]} for k, n in order]
        rels = []
        for (s, t), e in self.edges.items():
            if s not in ids or t not in ids:
                continue
            attrs = {"basis": e["basis"]}
            if e["ops"]:
                attrs["operations"] = sorted(e["ops"])
            if e["type"] == UNKNOWN:
                attrs["reason"] = e["reason"] or "no_evidence"
            if e.get("extra"):
                attrs.update(e["extra"])
            ev = e["ev"]
            rels.append({"id": "rel_" + hashlib.sha1(f"{ids[s]}|{ids[t]}".encode()).hexdigest()[:10],
                         "source": ids[s], "target": ids[t], "type": e["type"],
                         "evidence": {"file": ev[0], "line": ev[1], "snippet": ev[2]} if ev else None,
                         "attributes": attrs})
        assert all(r["type"] in REL_ORDER for r in rels)
        rels.sort(key=lambda r: (REL_ORDER.index(r["type"]), r["id"]))
        node_ids = {n["id"] for n in nodes}
        assert all(r["source"] in node_ids and r["target"] in node_ids for r in rels)
        return {
            "schema_version": SCHEMA_VERSION,
            "agent": agent,
            "nodes": nodes,
            "relationships": rels,
            "metadata": {"analyzer": ANALYZER_NAME, "analyzer_version": ANALYZER_VERSION, "generated_at": None,
                         "files_analyzed": len(self.facts), "files_skipped": self.skipped,
                         "warnings": sorted(set(self.warnings))},
        }

    def run(self, name=None):
        self.load()
        self.collect_hits()
        self.build_tools()
        self.build_resource_vars()
        self.link()
        return self.render(name or (self.root.stem if self.root.is_file() else self.root.name))


def main():
    ap = argparse.ArgumentParser(description="Agent Static Analyzer (facts only)")
    ap.add_argument("path", help="Agent directory or single source file")
    ap.add_argument("-o", "--output", help="Write JSON here (default: stdout)")
    ap.add_argument("--name", help="Agent name (default: folder/file name)")
    a = ap.parse_args()
    root = Path(a.path)
    if not root.exists():
        sys.exit(f"path not found: {root}")
    result = Analyzer(root).run(a.name)
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if a.output:
        Path(a.output).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {a.output}  ({len(result['nodes'])} nodes, {len(result['relationships'])} relationships)",
              file=sys.stderr)
    else:
        print(text)


if __name__ == "__main__":
    main()

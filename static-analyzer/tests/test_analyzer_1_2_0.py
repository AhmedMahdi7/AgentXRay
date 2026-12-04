"""Behavioural tests for schema 1.2.0. Each test writes real Python agent code to a temp dir, runs the
analyzer on it, and asserts the exact relationship type / basis / reason / evidence line.
Run:  python3 -m unittest tests/test_analyzer_1_2_0.py -v   (from the folder holding agent_static_analyzer.py)"""
import json, os, subprocess, sys, tempfile, textwrap, unittest

ANALYZER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent_static_analyzer.py")


def analyze(code):
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "app.py"), "w").write(textwrap.dedent(code).lstrip("\n"))
        out = subprocess.run([sys.executable, ANALYZER, d, "-o", "/dev/stdout"], capture_output=True, text=True, check=True).stdout
    g = json.loads(out[out.index("{"):])
    names = {n["id"]: n["name"] for n in g["nodes"]}
    rels = [dict(r, s=names[r["source"]], t=names[r["target"]], basis=r["attributes"]["basis"],
                 reason=r["attributes"].get("reason"), line=r["evidence"]["line"]) for r in g["relationships"]]
    return g, rels


def find(rels, s=None, t=None, typ=None):
    return [r for r in rels if (s is None or s in r["s"]) and (t is None or t in r["t"]) and (typ is None or r["type"] == typ)]


HEAD = """
import requests, subprocess, os
from langchain_openai import ChatOpenAI
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent
llm = ChatOpenAI(model="gpt-4o")
"""


class ToolReturn(unittest.TestCase):
    def test_returned_source_is_data_flow_with_return_line(self):
        _, r = analyze(HEAD + '''
@tool
def fetch(url: str) -> str:
    """fetch"""
    return requests.get(url, timeout=10).text
agent = create_react_agent(llm, [fetch])
''')
        e = find(r, "web content", "gpt-4o")[0]
        self.assertEqual((e["type"], e["basis"]), ("DATA_FLOW", "tool_return"))
        self.assertEqual(e["line"], 10)                                  # the `return` line
        self.assertEqual(e["attributes"]["via_tool"], "fetch")
        self.assertEqual(e["attributes"]["registered_at"]["line"], 11)  # create_react_agent line

    def test_discarded_response_is_unknown(self):
        _, r = analyze(HEAD + '''
@tool
def ping(url: str) -> str:
    """ping"""
    requests.get(url, timeout=10)
    return "ok"
agent = create_react_agent(llm, [ping])
''')
        e = find(r, "web content", "gpt-4o")[0]
        self.assertEqual((e["type"], e["reason"]), ("UNKNOWN", "source_not_returned_by_tool"))

    def test_value_through_variable_reaches_return(self):
        _, r = analyze(HEAD + '''
@tool
def fetch(url: str) -> str:
    """fetch"""
    resp = requests.get(url)
    body = resp.text
    return str(body).strip()
agent = create_react_agent(llm, [fetch])
''')
        self.assertEqual(find(r, "web content", "gpt-4o")[0]["basis"], "tool_return")


class PrebuiltTool(unittest.TestCase):
    CODE = '''
from langchain_openai import ChatOpenAI
from langchain_community.tools.tavily_search import TavilySearchResults
from langgraph.prebuilt import create_react_agent
llm = ChatOpenAI(model="gpt-4o")
search = TavilySearchResults(max_results=3)
agent = create_react_agent(llm, [search])
'''
    def test_prebuilt_search_tool(self):
        _, r = analyze(self.CODE)
        e = [x for x in r if x["basis"] == "prebuilt_tool_output"]
        self.assertEqual(len(e), 1)
        self.assertEqual((e[0]["type"], e[0]["t"]), ("DATA_FLOW", "openai:gpt-4o"))
        self.assertEqual(e[0]["line"], 5)                               # the tool construction line

    def test_prebuilt_tool_not_registered_with_llm_emits_nothing(self):
        _, r = analyze(self.CODE.replace("[search]", "[]"))
        self.assertFalse([x for x in r if x["basis"] == "prebuilt_tool_output"])


class ControlFlow(unittest.TestCase):
    def test_same_function_order_only_is_unknown(self):
        _, r = analyze(HEAD + '''
def run():
    out = llm.invoke("summarise the queue")
    with open("audit.log", "a") as f:
        f.write("done")
''')
        e = find(r, "gpt-4o", "audit.log")[0]
        self.assertEqual((e["type"], e["reason"]), ("UNKNOWN", "sequence_only_no_dependence"))

    def test_condition_on_model_output_is_control_flow(self):
        _, r = analyze(HEAD + '''
def run():
    out = llm.invoke("summarise the queue")
    if "escalate" in str(out):
        subprocess.run(["pagerctl", "page"])
''')
        e = find(r, "gpt-4o", "subprocess")[0]
        self.assertEqual((e["type"], e["basis"]), ("CONTROL_FLOW", "conditional_on_value"))
        self.assertEqual(e["line"], 9)                                  # the `if` line

    def test_unrelated_condition_is_not_control_flow(self):
        _, r = analyze(HEAD + '''
def run(debug):
    out = llm.invoke("summarise the queue")
    if debug:
        subprocess.run(["pagerctl", "page"])
''')
        self.assertEqual(find(r, "gpt-4o", "subprocess")[0]["type"], "UNKNOWN")

    def test_removed_basis_never_appears(self):
        g, r = analyze(HEAD + 'def run():\n    llm.invoke("x")\n    subprocess.run(["ls"])\n')
        self.assertNotIn("same_scope_sequence", json.dumps(g))
        self.assertFalse([x for x in r if x["type"] == "CONTROL_FLOW" and x["basis"] not in ("handler_triggers", "conditional_on_value")])


class ToolInvocationAndApproval(unittest.TestCase):
    def test_registration_is_tool_invocation_at_registering_line(self):
        _, r = analyze(HEAD + '''
@tool
def run_shell(cmd: str) -> str:
    """shell"""
    return subprocess.run(cmd, shell=True, capture_output=True).stdout
agent = create_react_agent(llm, [run_shell])
''')
        e = find(r, "gpt-4o", "run_shell")[0]
        self.assertEqual((e["type"], e["basis"], e["line"]), ("TOOL_INVOCATION", "explicit", 11))

    def test_interrupt_before_tools_is_gate(self):
        _, r = analyze(HEAD + '''
@tool
def run_shell(cmd: str) -> str:
    """shell"""
    return subprocess.run(cmd, shell=True, capture_output=True).stdout
agent = create_react_agent(llm, [run_shell], interrupt_before=["tools"])
''')
        e = find(r, "human approval", "run_shell")[0]
        self.assertEqual((e["type"], e["basis"]), ("APPROVAL_GATE", "explicit"))

    def test_interrupt_before_agent_is_unknown(self):
        _, r = analyze(HEAD + '''
@tool
def run_shell(cmd: str) -> str:
    """shell"""
    return subprocess.run(cmd, shell=True, capture_output=True).stdout
agent = create_react_agent(llm, [run_shell], interrupt_before=["agent"])
''')
        e = find(r, "human approval", "run_shell")[0]
        self.assertEqual((e["type"], e["reason"]), ("UNKNOWN", "interrupt_target_not_tool_node"))

    def test_unresolved_flag_is_unknown(self):
        _, r = analyze(HEAD + '''
NODES = ["tools"]
@tool
def run_shell(cmd: str) -> str:
    """shell"""
    return subprocess.run(cmd, shell=True, capture_output=True).stdout
agent = create_react_agent(llm, [run_shell], interrupt_before=NODES)
''')
        self.assertEqual(find(r, "human approval", "run_shell")[0]["reason"], "approval_flag_unresolved")

    def test_prompt_after_operation_is_unknown(self):
        _, r = analyze(HEAD + '''
@tool
def run_shell(cmd: str) -> str:
    """shell"""
    out = subprocess.run(cmd, shell=True, capture_output=True).stdout
    input("Approve? (y/n)")
    return out
agent = create_react_agent(llm, [run_shell])
''')
        self.assertEqual(find(r, "human approval", "run_shell")[0]["reason"], "approval_follows_operation")


class SchemaInvariants(unittest.TestCase):
    def test_every_relationship_is_typed_evidenced_and_reasoned(self):
        g, r = analyze(HEAD + '''
@tool
def fetch(url: str) -> str:
    """fetch"""
    return requests.get(url).text
agent = create_react_agent(llm, [fetch])
def run():
    out = llm.invoke("x")
    open("audit.log", "a").write("y")
''')
        self.assertEqual(g["schema_version"], "1.2.0")
        ids = {n["id"] for n in g["nodes"]}
        for x in g["relationships"]:
            self.assertIn(x["source"], ids); self.assertIn(x["target"], ids)
            self.assertTrue(x["evidence"] and x["evidence"]["line"])
            self.assertEqual(x["type"] == "UNKNOWN", "reason" in x["attributes"])
        for banned in ("risk_score", "severity", "attack_path"):
            self.assertNotIn(banned, json.dumps(g))


if __name__ == "__main__":
    unittest.main()

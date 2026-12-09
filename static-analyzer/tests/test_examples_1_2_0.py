"""Regression tests for the committed example agents and their analyzer outputs.

Every sample under agents/ must have a matching output/<name>.json, and that
file must equal a fresh run of agent_static_analyzer.py over the sample. The
outputs are documented as real analyzer output, so they have to be regenerated
whenever the analyzer changes.
Run:  python3 -m unittest tests/test_examples_1_2_0.py -v
      (from the folder holding agent_static_analyzer.py)
"""
import json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYZER = os.path.join(HERE, "..", "agent_static_analyzer.py")
AGENTS_DIR = os.path.join(HERE, "..", "agents")
OUTPUT_DIR = os.path.join(HERE, "..", "output")


def agent_names():
    return sorted(
        name for name in os.listdir(AGENTS_DIR)
        if os.path.isfile(os.path.join(AGENTS_DIR, name, "app.py"))
    )


def output_path(name):
    return os.path.join(OUTPUT_DIR, name + ".json")


class ExampleOutputs(unittest.TestCase):
    def test_every_example_has_committed_output(self):
        missing = [name for name in agent_names() if not os.path.isfile(output_path(name))]
        self.assertEqual(missing, [], "example agents without output/<name>.json: %s" % missing)

    def test_examples_are_committed(self):
        expected = {
            "ticket_triage_agent", "langgraph_support_agent",
            "devops_agent", "hr_recruiting_agent", "clinic_scheduler",
            "code_review_bot", "finance_assistant",
        }
        self.assertEqual(set(agent_names()), expected)

    def test_output_matches_regenerated_graph(self):
        for name in agent_names():
            if not os.path.isfile(output_path(name)):
                continue  # reported by test_every_example_has_committed_output
            with self.subTest(agent=name):
                with tempfile.TemporaryDirectory() as tmp:
                    generated = os.path.join(tmp, "graph.json")
                    subprocess.run(
                        [sys.executable, ANALYZER, os.path.join("agents", name), "-o", generated],
                        cwd=os.path.join(HERE, ".."), check=True, capture_output=True, text=True,
                    )
                    with open(generated) as f:
                        regenerated = json.load(f)
                with open(output_path(name)) as f:
                    committed = json.load(f)
                self.assertEqual(regenerated, committed,
                                 "output/%s.json is stale; regenerate it from agents/%s" % (name, name))


if __name__ == "__main__":
    unittest.main()

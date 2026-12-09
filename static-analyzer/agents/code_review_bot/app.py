"""Code review bot: reads pull requests, runs tests in a shell tool, comments on GitHub. Two LLMs are used."""
import os
import subprocess

import requests
from langchain_openai import ChatOpenAI
from langchain_anthropic import ChatAnthropic
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent

planner = ChatOpenAI(model="gpt-4o-mini")
reviewer = ChatAnthropic(model="claude-sonnet-4-5")
GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]


@tool
def read_diff(pr_url: str) -> str:
    """Download the diff of a pull request."""
    return requests.get(pr_url + ".diff", headers={"Authorization": f"token {GITHUB_TOKEN}"}).text


@tool
def run_tests(path: str) -> str:
    """Run the test-suite of a checked out PR."""
    result = subprocess.run(["pytest", path], capture_output=True, text=True)
    return result.stdout


@tool
def post_comment(pr_url: str, body: str) -> str:
    """Comment on the pull request."""
    requests.post(pr_url + "/comments", json={"body": body}, headers={"Authorization": f"token {GITHUB_TOKEN}"})
    return "posted"


agent = create_react_agent(reviewer, [read_diff, run_tests, post_comment])


def review(pr_url: str):
    plan = planner.invoke("Plan a review for " + pr_url)
    verdict = agent.invoke({"messages": [("user", f"Review {pr_url}. Plan: {plan.content}")]})
    return verdict["messages"][-1].content

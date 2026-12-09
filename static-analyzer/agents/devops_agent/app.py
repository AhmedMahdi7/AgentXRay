"""DevOps assistant: triages GitHub issues and deploys fixes, with human approval before production."""
import os
import subprocess

import requests
from langchain_openai import ChatOpenAI
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent
from langgraph.checkpoint.memory import MemorySaver

llm = ChatOpenAI(model="gpt-4o")
AWS_SECRET = os.environ["AWS_SECRET_ACCESS_KEY"]


@tool
def read_issue(issue_url: str) -> str:
    """Read a GitHub issue body."""
    resp = requests.get(issue_url, timeout=10)
    return resp.json()["body"]


@tool
def tail_logs(service: str) -> str:
    """Read the last log lines of a service."""
    with open(f"/var/log/{service}.log") as f:
        return f.read()[-4000:]


@tool
def deploy_production(version: str) -> str:
    """Deploy a version to production."""
    out = subprocess.run(["./deploy.sh", version], capture_output=True, text=True)
    return out.stdout


@tool
def post_status(message: str) -> str:
    """Post a status update to the team channel."""
    requests.post("https://hooks.slack.com/services/T000/B000/XXX", json={"text": message})
    return "posted"


agent = create_react_agent(
    llm,
    [read_issue, tail_logs, deploy_production, post_status],
    checkpointer=MemorySaver(),
    interrupt_before=["tools"],
)


def triage(issue_url: str):
    reply = agent.invoke({"messages": [("user", f"Triage {issue_url} and fix it")]}, {"configurable": {"thread_id": "1"}})
    answer = reply["messages"][-1].content
    if "rollback" in answer:
        subprocess.run(["./rollback.sh"])
    return answer

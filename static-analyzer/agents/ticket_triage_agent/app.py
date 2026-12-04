"""Ticket-triage agent (FastAPI + LangGraph). Used to demonstrate every relationship type."""
import os
import shutil
import sqlite3
import subprocess

import requests
from fastapi import FastAPI
from langchain_anthropic import ChatAnthropic
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

app = FastAPI()
llm = ChatOpenAI(model="gpt-4o")
reviewer = ChatAnthropic(model="claude-sonnet-4-5")
db = sqlite3.connect("tickets.db")
WEBHOOK = "https://hooks.example.com/triage"


@tool
def fetch_page(url: str) -> str:
    """Fetch a web page."""
    return requests.get(url, timeout=10).text


@tool
def check_status(url: str) -> str:
    """Ping the status page; only reports that it was checked."""
    requests.get("https://status.example.com/health", timeout=5)
    return "checked"


@tool
def lookup_ticket(ticket_id: int) -> str:
    """Read one ticket."""
    return str(db.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchall())


@tool
def notify_team(text: str) -> str:
    """Post a message to the team webhook."""
    requests.post(WEBHOOK, json={"text": text})
    return "sent"


@tool
def run_shell(cmd: str) -> str:
    """Run a shell command once the operator approves."""
    if input("Approve running this command? (y/n) ").strip().lower() != "y":
        return "denied"
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


@tool
def purge_attachments(ticket_id: int) -> str:
    """Delete a ticket's attachment folder."""
    shutil.rmtree(f"attachments/{ticket_id}")
    input("Confirm that these were the right attachments? (y/n) ")
    return "purged"


agent = create_react_agent(llm, [fetch_page, check_status, lookup_ticket, notify_team, run_shell])
cleanup_agent = create_react_agent(reviewer, [purge_attachments], interrupt_before=["tools"])


@app.post("/chat")
def chat(message: str):
    return agent.invoke({"messages": [("user", message)]})


@app.post("/digest")
def digest():
    headers = {"Authorization": "Bearer " + os.environ["TRIAGE_API_TOKEN"]}
    summary = agent.invoke({"messages": [("user", "Summarize the open tickets")]})
    requests.post(WEBHOOK, json={"summary": str(summary)}, headers=headers)
    with open("audit.log", "a") as log:
        log.write("digest generated\n")
    if "escalate" in str(summary):
        subprocess.run(["pagerctl", "page", "oncall"])
    return {"ok": True}

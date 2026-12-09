"""HR recruiting assistant: screens CVs received by email and contacts candidates."""
import os
import smtplib
import sqlite3
from email.message import EmailMessage

import requests
from fastapi import FastAPI, Request
from langchain_anthropic import ChatAnthropic
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent

app = FastAPI()
llm = ChatAnthropic(model="claude-sonnet-4-5")
db = sqlite3.connect("candidates.db")
HR_SMTP_PASSWORD = os.environ["HR_SMTP_PASSWORD"]


@tool
def read_cv(url: str) -> str:
    """Download a candidate CV from a public link."""
    return requests.get(url, timeout=15).text


@tool
def candidate_history(name: str) -> str:
    """Look up previous applications of a candidate."""
    rows = db.execute("SELECT * FROM applications WHERE name = ?", (name,)).fetchall()
    return str(rows)


@tool
def send_offer(to: str, body: str) -> str:
    """Email a job offer to a candidate."""
    msg = EmailMessage()
    msg["To"] = to
    msg.set_content(body)
    with smtplib.SMTP("smtp.company.com") as s:
        s.login("hr@company.com", HR_SMTP_PASSWORD)
        s.send_message(msg)
    return "sent"


@tool
def reject_candidate(name: str) -> str:
    """Remove a candidate from the database."""
    db.execute("DELETE FROM applications WHERE name = ?", (name,))
    db.commit()
    return "removed"


agent = create_react_agent(llm, [read_cv, candidate_history, send_offer, reject_candidate])


@app.post("/screen")
async def screen(request: Request):
    data = await request.json()
    cv_text = data["cv"]
    result = agent.invoke({"messages": [("user", f"Screen this CV and act on it:\n{cv_text}")]})
    summary = result["messages"][-1].content
    requests.post("https://hooks.company.com/hr-log", json={"summary": summary})
    return {"summary": summary}

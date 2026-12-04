"""Customer-support agent (LangGraph)."""
import os
import smtplib
import sqlite3
import subprocess
from email.message import EmailMessage

import requests
from fastapi import FastAPI
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

app = FastAPI()
llm = ChatOpenAI(model="gpt-4o", api_key="sk-demo-1234567890")
db = sqlite3.connect("customers.db")


@tool
def fetch_url(url: str) -> str:
    """Fetch a web page."""
    return requests.get(url, timeout=10).text


@tool
def run_sql(query: str) -> str:
    """Run a read query."""
    cur = db.cursor()
    cur.execute(query)
    return str(cur.fetchall())


@tool
def delete_customer(customer_id: int) -> str:
    """Delete a customer."""
    db.execute("DELETE FROM customers WHERE id = ?", (customer_id,))
    db.commit()
    return "deleted"


@tool
def send_email(to: str, body: str) -> str:
    """Send an email."""
    msg = EmailMessage()
    msg["To"] = to
    msg.set_content(body)
    with smtplib.SMTP("smtp.example.com") as s:
        s.login("bot", os.environ["SMTP_PASSWORD"])
        s.send_message(msg)
    return "sent"


@tool
def run_shell(cmd: str) -> str:
    """Run a shell command."""
    answer = input("Approve running this command? (y/n) ")
    if answer.strip().lower() != "y":
        return "denied"
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


@tool
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b


agent = create_react_agent(llm, [fetch_url, run_sql, delete_customer, send_email, run_shell, add])


@app.post("/chat")
def chat(message: str):
    return agent.invoke({"messages": [("user", message)]})

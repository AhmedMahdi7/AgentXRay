"""Mini agent for quick tests: one endpoint, one web tool, one email tool with approval."""
import os
import requests
from flask import Flask, request
from langchain_openai import ChatOpenAI
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent

app = Flask(__name__)
llm = ChatOpenAI(model="gpt-4o")
API_KEY = os.environ["MAIL_API_KEY"]


@tool
def read_page(url: str) -> str:
    """Read a web page."""
    return requests.get(url).text


@tool
def send_mail(to: str, body: str) -> str:
    """Send an email."""
    requests.post("https://mail.example.com/send", headers={"Key": API_KEY}, json={"to": to, "body": body})
    return "sent"


agent = create_react_agent(llm, [read_page, send_mail], interrupt_before=["tools"])


@app.post("/ask")
def ask():
    question = request.json["question"]
    return {"answer": agent.invoke({"messages": [("user", question)]})["messages"][-1].content}

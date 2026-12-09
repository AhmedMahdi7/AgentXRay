"""Banking assistant: answers customer questions, reads accounts and can transfer money (with a console approval)."""
import os
import psycopg2
import requests
from flask import Flask, request
from langchain_openai import ChatOpenAI
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent

app = Flask(__name__)
llm = ChatOpenAI(model="gpt-4o")
conn = psycopg2.connect(os.environ["BANK_DB_URL"])
SWIFT_KEY = os.getenv("SWIFT_API_KEY")


@tool
def get_balance(account_id: str) -> str:
    """Read an account balance."""
    cur = conn.cursor()
    cur.execute("SELECT balance FROM accounts WHERE id = %s", (account_id,))
    return str(cur.fetchone())


@tool
def exchange_rates(pair: str) -> str:
    """Fetch public FX rates."""
    return requests.get(f"https://rates.example.com/{pair}").text


@tool
def transfer_funds(src: str, dst: str, amount: float) -> str:
    """Transfer money between accounts."""
    answer = input("Approve transfer? (y/n) ")
    if answer.lower() != "y":
        return "cancelled"
    cur = conn.cursor()
    cur.execute("UPDATE accounts SET balance = balance - %s WHERE id = %s", (amount, src))
    requests.post("https://swift.example.com/send", headers={"X-Key": SWIFT_KEY}, json={"to": dst, "amount": amount})
    conn.commit()
    return "done"


agent = create_react_agent(llm, [get_balance, exchange_rates, transfer_funds])


@app.route("/ask", methods=["POST"])
def ask():
    question = request.json["question"]
    result = agent.invoke({"messages": [("user", question)]})
    return {"answer": result["messages"][-1].content}

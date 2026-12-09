"""Clinic scheduling assistant: books appointments and reads patient notes. Uses a vector store for policy documents."""
import os
import sqlite3
import smtplib
from email.message import EmailMessage

import anthropic
from fastapi import FastAPI, Request
from langchain_chroma import Chroma

app = FastAPI()
client = anthropic.Anthropic()
db = sqlite3.connect("patients.db")
policies = Chroma(collection_name="clinic_policies")
EHR_TOKEN = os.environ["EHR_TOKEN"]

TOOLS = [
    {"name": "read_patient_notes", "description": "Read notes of a patient",
     "input_schema": {"type": "object", "properties": {"patient_id": {"type": "string"}}}},
    {"name": "book_appointment", "description": "Book a slot",
     "input_schema": {"type": "object", "properties": {"patient_id": {"type": "string"}}}},
]


def send_reminder(to: str, text: str):
    msg = EmailMessage()
    msg.set_content(text)
    msg["To"] = to
    with smtplib.SMTP("mail.clinic.example.com") as s:
        s.send_message(msg)


@app.post("/schedule")
async def schedule(request: Request):
    body = await request.json()
    request_text = body["text"]
    context = policies.similarity_search(request_text)
    reply = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=600,
        messages=[{"role": "user", "content": f"Policies: {context}\nRequest: {request_text}"}],
        tools=TOOLS,
    )
    text = reply.content[0].text
    rows = db.execute("SELECT email FROM patients WHERE id = ?", (body["patient_id"],)).fetchall()
    send_reminder(rows[0][0], text)
    return {"reply": text}

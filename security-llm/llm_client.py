import os
import time
from pathlib import Path

from dotenv import load_dotenv
from google import genai
from google.genai import types

ENV_FILE = Path(__file__).resolve().parent / ".env"
load_dotenv(dotenv_path=ENV_FILE)

API_KEY = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")

if not API_KEY:
    raise RuntimeError("GEMINI_API_KEY is not configured. Check security-llm/.env")

client = genai.Client(api_key=API_KEY)


def call_llm(system_prompt, user_prompt):
    full_prompt = f"""{system_prompt}

---

{user_prompt}"""

    max_retries = 3

    for attempt in range(max_retries):
        try:
            response = client.models.generate_content(
                model="gemini-3.5-flash-lite",
                contents=full_prompt,
                config=types.GenerateContentConfig(
                    temperature=0.3,
                    max_output_tokens=2000,
                )
            )
            return response.text

        except Exception as e:
            error_msg = str(e)
            print(f"LLM Attempt {attempt + 1} failed: {error_msg}")

            if any(code in error_msg for code in (
                "429", "503", "RESOURCE_EXHAUSTED", "UNAVAILABLE"
            )):
                if attempt < max_retries - 1:
                    wait_time = 32
                    print(f"Rate limit hit. Waiting {wait_time} seconds...")
                    time.sleep(wait_time)
                    continue

            raise

    return (
        '{"explanation": "LLM Rate Limit Exceeded.", '
        '"attack_scenario": "Could not generate due to API limits.", '
        '"mitigation": "Try again later.", '
        '"owasp_mapping": "Unknown"}'
    )

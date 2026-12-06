
import os
import time
from pathlib import Path

from dotenv import load_dotenv
from google import genai
from google.genai import types

from retry_policy import (
    MAX_ATTEMPTS,
    REQUEST_TIMEOUT,
    get_retry_delay,
)


ENV_FILE = Path(__file__).resolve().parent / ".env"
load_dotenv(dotenv_path=ENV_FILE)

API_KEY = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")

if not API_KEY:
    raise RuntimeError(
        "GEMINI_API_KEY is not configured. Check security-llm/.env"
    )


client = genai.Client(
    api_key=API_KEY,
    http_options=types.HttpOptions(
        timeout=REQUEST_TIMEOUT * 1000,
        retry_options=types.HttpRetryOptions(
            attempts=1,
        ),
    ),
)


def call_llm(system_prompt, user_prompt):
    full_prompt = f"""{system_prompt}

---

{user_prompt}"""

    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            response = client.models.generate_content(
                model="gemini-3.5-flash-lite",
                contents=full_prompt,
                config=types.GenerateContentConfig(
                    temperature=0.3,
                    max_output_tokens=2000,
                ),
            )

            return response.text

        except Exception as e:
            print(
                f"LLM attempt {attempt}/{MAX_ATTEMPTS} failed: "
                f"{type(e).__name__}"
            )

            wait_time = get_retry_delay(e, attempt)

            if wait_time is None:
                print("LLM retry stopped by retry policy.")
                raise

            print(
                f"Temporary LLM error. "
                f"Retrying in {wait_time} seconds..."
            )

            time.sleep(wait_time)

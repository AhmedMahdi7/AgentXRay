import os
from google import genai
from google.genai import types

API_KEY = os.environ.get("GEMINI_API_KEY", "AQ.Ab8RN6KNP88zrz1ZxHMVajf_m0rkpU10RQj6LWxwUoNpa0Z3Ng")

client = genai.Client(api_key=API_KEY)


def call_llm(system_prompt, user_prompt):
    """
    Sends a prompt to Gemini and returns the response text.
    """

    full_prompt = f"""{system_prompt}

---

{user_prompt}"""

    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=full_prompt,
        config=types.GenerateContentConfig(
            temperature=0.3,
            max_output_tokens=2000,
        )
    )

    return response.text
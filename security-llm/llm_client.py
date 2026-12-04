import os
import sys
import time
from google import genai
from google.genai import types

# Get the API key securely
API_KEY = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")

if not API_KEY:
    print("\n❌ ERROR: GEMINI_API_KEY is not set in your environment.")
    print("Please run: set GEMINI_API_KEY=your-actual-key-here\n")
    sys.exit(1)

client = genai.Client(api_key=API_KEY)

def call_llm(system_prompt, user_prompt):
    """
    Sends a prompt to Gemini and returns the response text.
    Includes Exponential Backoff for Rate Limits (429/503).
    """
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
            
            # Check for Rate Limit (429) or Service Unavailable (503)
            if "429" in error_msg or "503" in error_msg or "RESOURCE_EXHAUSTED" in error_msg or "UNAVAILABLE" in error_msg:
                if attempt < max_retries - 1:
                    # Default wait is 32 seconds, but we try to extract it from Google's message
                    wait_time = 32 
                    if "retry in" in error_msg.lower():
                        try:
                            # Try to extract numbers like "retry in 30s"
                            import re
                            match = re.search(r'retry in (\d+)', error_msg.lower())
                            if match:
                                wait_time = int(match.group(1)) + 2 # Add 2 seconds buffer
                        except:
                            pass
                            
                    print(f"Rate limit hit. Waiting {wait_time} seconds before retrying...")
                    time.sleep(wait_time)
                    continue
            
            # If it's a different error, raise it
            raise e
            
    # If all retries fail, return a safe fallback
    return '{"explanation": "LLM Rate Limit Exceeded.", "attack_scenario": "Could not generate due to API limits.", "mitigation": "Try again later.", "owasp_mapping": "Unknown"}'
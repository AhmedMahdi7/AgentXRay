import json
import re

def parse_llm_response(llm_text):
    """
    Takes the raw text from the LLM, extracts the JSON, and returns a Python dictionary.
    """
    try:
        # Sometimes LLMs wrap the JSON in markdown block like ```json ... ```
        # We use a Regex to extract just the JSON object.
        json_match = re.search(r'\{.*\}', llm_text, re.DOTALL)
        
        if json_match:
            json_string = json_match.group(0)
            # Convert the string into a Python dictionary
            parsed_data = json.loads(json_string)
            return parsed_data
        else:
            raise ValueError("No JSON found in LLM response")
            
    except Exception as e:
        print(f"Error parsing LLM output: {e}")
        # Fallback if the LLM fails to format as JSON
        return {
            "explanation": "Failed to parse explanation.",
            "attack_scenario": "Failed to parse scenario.",
            "mitigation": "Failed to parse mitigation.",
            "owasp_mapping": "Unknown"
        }
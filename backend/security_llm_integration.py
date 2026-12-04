import sys
from pathlib import Path

from dotenv import load_dotenv
from security_llm_adapter import FullAssessmentAdapter

LLM_ROOT = (
    Path(__file__).resolve().parent.parent / "security-llm"
)


def create_security_llm_adapter():
    load_dotenv(
        dotenv_path=Path(__file__).resolve().parent / ".env"
    )

    if str(LLM_ROOT) not in sys.path:
        sys.path.insert(0, str(LLM_ROOT))

    from main_llm import run_full_assessment

    return FullAssessmentAdapter(run_full_assessment) 
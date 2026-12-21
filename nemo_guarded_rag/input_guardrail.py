import os
from pathlib import Path
from functools import lru_cache

from dotenv import load_dotenv
from nemoguardrails import LLMRails, RailsConfig
from nemoguardrails.rails.llm.options import RailStatus


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = Path(__file__).resolve().parent / "config"
ENV_PATH = PROJECT_ROOT / ".env"

load_dotenv(dotenv_path=ENV_PATH, override=True)

GROQ_API_KEY = os.getenv("GROQ_API_KEY")

if not GROQ_API_KEY:
    raise RuntimeError(
        f"GROQ_API_KEY not found. Check your .env file at: {ENV_PATH}"
    )


@lru_cache(maxsize=1)
def get_nemo_rails():
    """
    Initialize and reuse the NeMo Guardrails engine.
    """

    if not os.getenv("GROQ_API_KEY"):
        raise RuntimeError(
            "GROQ_API_KEY was not found in the project .env file."
        )

    config = RailsConfig.from_path(str(CONFIG_DIR))

    return LLMRails(config, verbose=False)


def check_user_input(user_input: str) -> dict:
    """
    Validate a user query using NeMo input rails.

    Returns a structured decision. If the guardrail itself fails,
    raise an exception so the caller does not continue unprotected.
    """

    if not isinstance(user_input, str) or not user_input.strip():
        return {
            "blocked": True,
            "status": "invalid_input",
            "reason": "Empty or invalid user input.",
            "checked_input": "",
        }

    try:
        rails = get_nemo_rails()

        result = rails.check(
            messages=[
                {
                    "role": "user",
                    "content": user_input.strip(),
                }
            ]
        )

        status = result.status

        if status == RailStatus.BLOCKED:
            return {
                "blocked": True,
                "status": "blocked",
                "reason": result.rail or "NeMo input policy violation",
                "checked_input": user_input,
            }

        if status == RailStatus.MODIFIED:
            checked_input = result.content or user_input
        else:
            checked_input = user_input

        return {
            "blocked": False,
            "status": "passed",
            "reason": None,
            "checked_input": checked_input,
        }

    except Exception as exc:
        raise RuntimeError(
            f"NeMo input guardrail execution failed: {exc}"
        ) from exc
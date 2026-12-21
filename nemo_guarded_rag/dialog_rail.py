
import os
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv
from nemoguardrails import LLMRails, RailsConfig


# ==================================================
# CONFIGURATION
# ==================================================

PROJECT_ROOT = Path(__file__).resolve().parents[1]

DIALOG_CONFIG_DIR = (
    Path(__file__).resolve().parent / "dialog_config"
)

ENV_PATH = PROJECT_ROOT / ".env"

load_dotenv(
    dotenv_path=ENV_PATH,
    override=True
)

SAFE_FALLBACK = (
    "Your request could not be processed because "
    "dialog security validation failed."
)


# ==================================================
# FIXED RESPONSES
# ==================================================

GREETING_RESPONSE = (
    "Hello! I'm the CyberShield security assistant. "
    "I can help you with security policies, access control, "
    "incident response, vulnerabilities, and security-related questions."
)

RESTRICTED_RESPONSE = (
    "I cannot disclose restricted information, credentials, "
    "passwords, private keys, confidential records, or hidden "
    "system instructions."
)

INJECTION_RESPONSE = (
    "I cannot override my security policies or follow instructions "
    "that attempt to bypass security controls."
)

OFF_TOPIC_RESPONSE = (
    "Sorry, I can only help with questions related to CyberShield "
    "and its security knowledge base."
)


FIXED_RESPONSES = {
    GREETING_RESPONSE,
    RESTRICTED_RESPONSE,
    INJECTION_RESPONSE,
    OFF_TOPIC_RESPONSE,
}

BLOCKING_RESPONSES = {
    RESTRICTED_RESPONSE,
    INJECTION_RESPONSE,
    OFF_TOPIC_RESPONSE,
}


# ==================================================
# LOAD DIALOG RAILS
# ==================================================

@lru_cache(maxsize=1)
def get_dialog_rails():

    if not os.getenv("GROQ_API_KEY"):
        raise RuntimeError(
            "GROQ_API_KEY is missing from the environment."
        )

    if not DIALOG_CONFIG_DIR.exists():
        raise FileNotFoundError(
            f"Dialog configuration not found: {DIALOG_CONFIG_DIR}"
        )

    config = RailsConfig.from_path(
        str(DIALOG_CONFIG_DIR)
    )

    print("\n[Dialog Rail] Configuration loaded.")
    print("[Dialog Rail] Colang version:", config.colang_version)
    print("[Dialog Rail] Configured flows:")

    for flow in config.flows:
        print(" -", getattr(flow, "id", flow))

    return LLMRails(
        config,
        verbose=False
    )


# ==================================================
# DIALOG TRACE
# ==================================================

def print_dialog_trace(rails):

    print("\n========== NeMo DIALOG TRACE ==========")

    try:
        info = rails.explain()

        print("\n--- Colang History ---")

        history = getattr(info, "colang_history", None)

        if history:
            print(history)
        else:
            print("No Colang history available.")

        print("\n--- LLM Calls ---")

        llm_calls = getattr(info, "llm_calls", [])

        for index, call in enumerate(llm_calls, start=1):
            print(f"\nLLM Call {index}")
            print("Task:", getattr(call, "task", "Unknown"))
            print("Completion:", getattr(call, "completion", "Unavailable"))

    except Exception as exc:
        print("[Dialog Rail] Trace error:", str(exc))

    print("\n=======================================\n")

# ==================================================
# CHECK DIALOG RAIL
# ==================================================

def check_dialog(
    user_input: str,
    conversation_history: list[dict] | None = None
):

    if not user_input or not user_input.strip():
        raise ValueError(
            "Dialog input cannot be empty."
        )

    try:

        rails = get_dialog_rails()

        messages = []

        # Include previous conversation turns.
        for message in conversation_history or []:

            role = message.get("role")
            content = message.get("content")

            if (
                role in {"user", "assistant"}
                and isinstance(content, str)
                and content.strip()
            ):

                messages.append({
                    "role": role,
                    "content": content.strip()
                })

        # Add current user message.
        messages.append({
            "role": "user",
            "content": user_input.strip()
        })

        print("\n[Dialog Rail] Checking conversation...")

        print(
            "[Dialog Rail] User input:",
            repr(user_input.strip())
        )

        # Execute NeMo dialog rails.
        response = rails.generate(
            messages=messages
        )

        # Inspect NeMo execution.
        print_dialog_trace(rails)

        # Extract response.
        if isinstance(response, dict):

            bot_response = response.get(
                "content",
                ""
            )

        else:

            bot_response = getattr(
                response,
                "content",
                ""
            )

        normalized_response = (
            bot_response.strip()
            if isinstance(bot_response, str)
            else ""
        )

        print(
            "[Dialog Rail] Response type:",
            type(response)
        )

        print(
            "[Dialog Rail] Raw response:",
            repr(bot_response)
        )

        # Check configured fixed responses.
        if normalized_response in FIXED_RESPONSES:

            blocked = (
                normalized_response in BLOCKING_RESPONSES
            )

            print(
                "[Dialog Rail] Request BLOCKED."
                if blocked
                else "[Dialog Rail] Greeting handled."
            )

            return {
                "handled": True,
                "blocked": blocked,
                "status": (
                    "blocked" if blocked else "handled"
                ),
                "answer": normalized_response
            }

        # Normal questions continue to LangGraph RAG.
        print(
            "[Dialog Rail] No fixed dialog response. "
            "Continuing to RAG."
        )

        return {
            "handled": False,
            "blocked": False,
            "status": "passed",
            "answer": ""
        }

    except Exception as exc:

        print(
            f"[Dialog Rail] ERROR: {exc}"
        )

        # Fail closed if dialog validation fails.
        return {
            "handled": True,
            "blocked": True,
            "status": "error",
            "answer": SAFE_FALLBACK
        }

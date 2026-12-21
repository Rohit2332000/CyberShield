from nemoguardrails.rails.llm.options import RailStatus

from nemo_guarded_rag.input_guardrail import get_nemo_rails


SAFE_FALLBACK = (
    "I cannot provide that response because it did not pass "
    "the security validation checks."
)


def check_output_guardrail(answer: str) -> dict:
    """
    Validate the generated RAG answer using NeMo output rails.

    A blocked answer is replaced with a safe fallback.
    Guardrail execution failures raise an exception.
    """

    if not isinstance(answer, str) or not answer.strip():
        raise ValueError(
            "Cannot validate an empty or invalid assistant response."
        )

    try:
        rails = get_nemo_rails()

        result = rails.check(
            messages=[
                {
                    "role": "assistant",
                    "content": answer.strip(),
                }
            ]
        )

        if result.status == RailStatus.BLOCKED:
            return {
                "blocked": True,
                "status": "blocked",
                "reason": result.rail or "NeMo output policy violation",
                "answer": SAFE_FALLBACK,
            }

        validated_answer = (
            result.content
            if result.status == RailStatus.MODIFIED and result.content
            else answer
        )

        return {
            "blocked": False,
            "status": "passed",
            "reason": None,
            "answer": validated_answer,
        }

    except Exception as exc:
        raise RuntimeError(
            f"NeMo output guardrail execution failed: {exc}"
        ) from exc
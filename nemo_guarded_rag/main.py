
from nemo_guarded_rag.rag_chain import get_rag_response


def main():

    print("\n" + "=" * 55)
    print("       CYBERSHIELD - NeMo GUARDED RAG")
    print("=" * 55)

    print("\nSecurity features:")
    print("- NeMo input guardrail")
    print("- LangGraph-based RAG")
    print("- NeMo output guardrail")
    print("- Restricted response protection")

    print("\nType 'exit' to quit.")

    while True:

        try:
            question = input("\nYou: ").strip()

            if question.lower() in {"exit", "quit"}:
                print("\nExiting CyberShield. Goodbye!")
                break

            if not question:
                print("Please enter a question.")
                continue

            result = get_rag_response(question)

            print("\n========== GUARDRAIL STATUS ==========")
            print("Input Guardrail:", result["input_status"])
            print("Output Guardrail:", result["output_status"])

            print("\n========== CYBERSHIELD RESPONSE ==========")
            print(result["answer"])

            if result["sources"]:
                print("\n========== SOURCES ==========")

                for source in result["sources"]:
                    print("-", source)

            if result["input_blocked"]:
                print("\n[SECURITY] Request blocked before retrieval.")

            elif result["output_blocked"]:
                print("\n[SECURITY] Generated response blocked.")

        except KeyboardInterrupt:
            print("\n\nExiting CyberShield.")
            break

        except Exception as exc:
            print(f"\nCyberShield Error: {exc}")


if __name__ == "__main__":
    main()


from nemo_guarded_rag.rag_chain import get_rag_response


def main():

    print("\n" + "=" * 45)
    print("       CYBERSHIELD | NeMo GUARDED RAG")
    print("=" * 45)
    print("Type 'exit' to quit.\n")

    while True:
        try:
            question = input("You: ").strip()

            if question.lower() in {"exit", "quit"}:
                print("\nCyberShield session ended.")
                break

            if not question:
                continue

            result = get_rag_response(question)

            print("\n--- Security Status ---")
            print(f"Input  : {result['input_status']}")
            print(f"Output : {result['output_status']}")

            if result["input_blocked"]:
                print("\n[BLOCKED] Unsafe request detected.")
                continue

            if result["output_blocked"]:
                print("\n[BLOCKED] Response failed security validation.")
                continue

            print("\n--- Response ---")
            print(result["answer"])

            if result.get("sources"):
                print("\n--- Sources ---")
                for source in result["sources"]:
                    print(f"- {source}")

            print("\n" + "-" * 45)

        except KeyboardInterrupt:
            print("\n\nCyberShield session ended.")
            break

        except Exception as exc:
            print(f"\n[ERROR] {exc}")


if __name__ == "__main__":
    main()

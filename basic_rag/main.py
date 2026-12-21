
from basic_rag.rag_chain import get_rag_response


def main():
    print("\n" + "=" * 60)
    print("          CYBERSHIELD - BASIC RAG")
    print("=" * 60)

    print("\nBasic RAG system initialized successfully!")
    print("Type 'exit' or 'quit' to stop.\n")

    while True:
        try:
            question = input("You: ").strip()

            if not question:
                print("Please enter a question.\n")
                continue

            if question.lower() in ["exit", "quit"]:
                print("\nExiting CyberShield Basic RAG. Goodbye!")
                break

            print("\n========== RETRIEVING AND GENERATING ==========\n")

            result = get_rag_response(question)

            print("\n========== CYBERSHIELD RESPONSE ==========\n")
            print(result["answer"])

            print("\n========== SOURCES ==========")
            if result["sources"]:
                for source in result["sources"]:
                    print(f"- {source}")
            else:
                print("No sources found.")

            print("\n" + "=" * 60 + "\n")

        except KeyboardInterrupt:
            print("\n\nExiting CyberShield Basic RAG. Goodbye!")
            break

        except Exception as exc:
            print(f"\nBasic RAG Error: {exc}")
            print("Please try again.\n")


if __name__ == "__main__":
    main()

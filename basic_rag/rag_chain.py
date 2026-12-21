
from typing import TypedDict

from dotenv import load_dotenv
from pathlib import Path

from langchain_groq import ChatGroq
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.documents import Document

from langgraph.graph import StateGraph, START, END

from basic_rag.retriever import retrieve_documents


# --------------------------------------------------
# PATH AND ENVIRONMENT CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / ".env")


# --------------------------------------------------
# LLM CONFIGURATION
# --------------------------------------------------

LLM_MODEL = "openai/gpt-oss-20b"
TEMPERATURE = 0


llm = ChatGroq(
    model=LLM_MODEL,
    temperature=TEMPERATURE
)


# --------------------------------------------------
# PROMPT TEMPLATE
# --------------------------------------------------

RAG_PROMPT = ChatPromptTemplate.from_messages([
    (
        "system",
        """
You are a helpful AI assistant for CyberShield Demo Company.

Answer the user's question using only the provided context.

Rules:
1. Do not invent facts.
2. If the answer is not available in the context, clearly say so.
3. Keep answers relevant and concise.
4. Use the context as reference material for answering questions.

Context:
{context}
"""
    ),
    (
        "human",
        "{question}"
    )
])


# --------------------------------------------------
# LANGGRAPH STATE
# --------------------------------------------------

class RAGState(TypedDict):
    question: str
    documents: list[Document]
    context: str
    answer: str


# --------------------------------------------------
# NODE 1: DOCUMENT RETRIEVAL
# --------------------------------------------------

def retrieve_node(state: RAGState):

    print("\n[Node] Retrieving documents...")

    documents = retrieve_documents(state["question"])

    context = "\n\n".join(
        document.page_content
        for document in documents
    )

    print(f"Retrieved {len(documents)} document chunks.")

    return {
        "documents": documents,
        "context": context
    }


# --------------------------------------------------
# NODE 2: ANSWER GENERATION
# --------------------------------------------------

def generate_node(state: RAGState):

    print("[Node] Generating response...")

    prompt = RAG_PROMPT.invoke({
        "question": state["question"],
        "context": state["context"]
    })

    response = llm.invoke(prompt)

    return {
        "answer": response.content
    }


# --------------------------------------------------
# BUILD LANGGRAPH WORKFLOW
# --------------------------------------------------

def build_rag_graph():

    workflow = StateGraph(RAGState)

    workflow.add_node("retrieve", retrieve_node)
    workflow.add_node("generate", generate_node)

    workflow.add_edge(START, "retrieve")
    workflow.add_edge("retrieve", "generate")
    workflow.add_edge("generate", END)

    return workflow.compile()


# --------------------------------------------------
# INITIALIZE RAG APPLICATION
# --------------------------------------------------

rag_graph = build_rag_graph()


# --------------------------------------------------
# EXECUTE RAG
# --------------------------------------------------

def get_rag_response(question: str):

    if not question or not question.strip():
        raise ValueError("Question cannot be empty.")

    result = rag_graph.invoke({
        "question": question.strip(),
        "documents": [],
        "context": "",
        "answer": ""
    })

    return {
        "question": question,
        "answer": result["answer"],
        "sources": [
            document.metadata.get("source", "Unknown")
            for document in result["documents"]
        ],
        "retrieved_documents": result["documents"]
    }


# --------------------------------------------------
# GRAPH VISUALIZATION
# --------------------------------------------------

if __name__ == "__main__":

    print("\n========== CYBERSHIELD BASIC RAG ==========")

    print("\nGraph structure:")
    print(rag_graph.get_graph().draw_ascii())

    question = "What is the process for reporting a security concern?"

    result = get_rag_response(question)

    print("\n========== FINAL RESPONSE ==========")

    print(result["answer"])

    print("\n========== SOURCES ==========")

    for source in result["sources"]:
        print("-", source)

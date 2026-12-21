
from pathlib import Path

from langchain_community.vectorstores import FAISS
from langchain_huggingface import HuggingFaceEmbeddings


# --------------------------------------------------
# PATH CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent

VECTOR_STORE_DIR = BASE_DIR / "data" / "faiss_index"


# --------------------------------------------------
# EMBEDDING CONFIGURATION
# Must match ingestion.py
# --------------------------------------------------

EMBEDDING_MODEL = "sentence-transformers/all-MiniLM-L6-v2"

TOP_K = 4


# --------------------------------------------------
# INITIALIZE EMBEDDINGS
# --------------------------------------------------

def get_embeddings():

    return HuggingFaceEmbeddings(
        model_name=EMBEDDING_MODEL,
        model_kwargs={"device": "cpu"},
        encode_kwargs={"normalize_embeddings": True}
    )


# --------------------------------------------------
# LOAD FAISS VECTOR STORE
# --------------------------------------------------

def load_vector_store():

    if not VECTOR_STORE_DIR.exists():
        raise FileNotFoundError(
            "FAISS index not found. "
            "Run ingestion.py first."
        )

    embeddings = get_embeddings()

    vector_store = FAISS.load_local(
        str(VECTOR_STORE_DIR),
        embeddings,
        allow_dangerous_deserialization=True
    )

    return vector_store


# --------------------------------------------------
# CREATE RETRIEVER
# --------------------------------------------------

def get_retriever():

    vector_store = load_vector_store()

    retriever = vector_store.as_retriever(
        search_type="similarity",
        search_kwargs={"k": TOP_K}
    )

    return retriever


# --------------------------------------------------
# RETRIEVE DOCUMENTS
# --------------------------------------------------

def retrieve_documents(query: str):

    if not query or not query.strip():
        raise ValueError("Query cannot be empty.")

    retriever = get_retriever()

    documents = retriever.invoke(query)

    return documents


# --------------------------------------------------
# TEST RETRIEVAL
# --------------------------------------------------

if __name__ == "__main__":

    query = "What is the process for reporting a security concern?"

    results = retrieve_documents(query)

    print("\n========== RETRIEVED DOCUMENTS ==========\n")

    for index, document in enumerate(results, start=1):

        print(f"\nDocument {index}")
        print("-" * 50)

        print("Source:", document.metadata.get("source"))
        print("Content:", document.page_content)

    print("\n========== RETRIEVAL COMPLETED ==========")


import os
from pathlib import Path

from dotenv import load_dotenv

from langchain_community.document_loaders import (
    PyPDFLoader,
    TextLoader,
)
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_community.vectorstores import FAISS
from langchain_huggingface import HuggingFaceEmbeddings


# --------------------------------------------------
# PATH CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent

KNOWLEDGE_BASE_DIR = BASE_DIR / "data" / "knowledge_base"
VECTOR_STORE_DIR = BASE_DIR / "data" / "faiss_index"

load_dotenv(BASE_DIR / ".env")


# --------------------------------------------------
# EMBEDDING CONFIGURATION
# --------------------------------------------------

EMBEDDING_MODEL = "sentence-transformers/all-MiniLM-L6-v2"

CHUNK_SIZE = 800
CHUNK_OVERLAP = 150


# --------------------------------------------------
# LOAD DOCUMENTS
# --------------------------------------------------

def load_documents():

    documents = []

    if not KNOWLEDGE_BASE_DIR.exists():
        raise FileNotFoundError(
            f"Knowledge base directory not found: {KNOWLEDGE_BASE_DIR}"
        )

    for file_path in KNOWLEDGE_BASE_DIR.iterdir():

        if not file_path.is_file():
            continue

        suffix = file_path.suffix.lower()

        try:
            if suffix == ".txt":
                loader = TextLoader(
                    str(file_path),
                    encoding="utf-8"
                )

            elif suffix == ".pdf":
                loader = PyPDFLoader(str(file_path))

            else:
                continue

            loaded_documents = loader.load()

            for document in loaded_documents:
                document.metadata.update({
                    "source": file_path.name,
                    "file_type": suffix.lstrip(".")
                })

            documents.extend(loaded_documents)

            print(
                f"Loaded: {file_path.name} "
                f"({len(loaded_documents)} document(s))"
            )

        except Exception as exc:
            raise RuntimeError(
                f"Failed to load {file_path.name}: {exc}"
            ) from exc

    if not documents:
        raise ValueError(
            "No supported documents found in the knowledge base."
        )

    print(f"\nTotal documents loaded: {len(documents)}")

    return documents


# --------------------------------------------------
# DOCUMENT CHUNKING
# --------------------------------------------------

def split_documents(documents):

    splitter = RecursiveCharacterTextSplitter(
        chunk_size=CHUNK_SIZE,
        chunk_overlap=CHUNK_OVERLAP,
        separators=["\n\n", "\n", ". ", " ", ""]
    )

    chunks = splitter.split_documents(documents)

    print(f"Total chunks created: {len(chunks)}")

    return chunks


# --------------------------------------------------
# INITIALIZE EMBEDDINGS
# --------------------------------------------------

def get_embeddings():

    embeddings = HuggingFaceEmbeddings(
        model_name=EMBEDDING_MODEL,
        model_kwargs={"device": "cpu"},
        encode_kwargs={"normalize_embeddings": True}
    )

    return embeddings


# --------------------------------------------------
# CREATE AND SAVE FAISS VECTOR STORE
# --------------------------------------------------

def create_vector_store():

    print("\nLoading knowledge base...")

    documents = load_documents()

    print("\nSplitting documents...")

    chunks = split_documents(documents)

    print("\nInitializing HuggingFace embeddings...")

    embeddings = get_embeddings()

    print("\nCreating FAISS vector store...")

    vector_store = FAISS.from_documents(
        documents=chunks,
        embedding=embeddings
    )

    VECTOR_STORE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    vector_store.save_local(str(VECTOR_STORE_DIR))

    print("\nFAISS vector store created successfully!")
    print(f"Saved at: {VECTOR_STORE_DIR}")

    return vector_store


# --------------------------------------------------
# MAIN EXECUTION
# --------------------------------------------------

if __name__ == "__main__":

    try:
        create_vector_store()

    except Exception as exc:
        print(f"\nIngestion failed: {exc}")
        raise

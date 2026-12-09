"""
Shared settings for the local MITRE ATT&CK vector store.

Used by both build_attack_db.py (writes the store) and attack_mapper_server.py
(reads it), so the two always agree on location, collection and embedding model.

The Gemini embedding key is read from the environment (GOOGLE_API_KEY, or
GEMINI_API_KEY as a fallback) by langchain-google-genai. It is never hard-coded.
"""

from __future__ import annotations

import os
from pathlib import Path

# Chroma phones home with anonymous telemetry unless told not to; set before chromadb loads.
os.environ.setdefault("ANONYMIZED_TELEMETRY", "False")

FINAL_DIR = Path(__file__).resolve().parents[1]
DB_DIR = FINAL_DIR / "attack_db"
SOURCE_CACHE = DB_DIR / "source" / "enterprise-attack.json"
TECHNIQUE_INDEX = DB_DIR / "technique_index.json"  # {"T1055": "Process Injection", ...}
MANIFEST = DB_DIR / "manifest.json"  # written when a build completes

COLLECTION = "mitre_attack"
EMBEDDING_MODEL = "models/gemini-embedding-001"
EMBEDDING_KEY_VARS = ("GOOGLE_API_KEY", "GEMINI_API_KEY")


def embedding_key_present() -> bool:
    return any(os.getenv(v) for v in EMBEDDING_KEY_VARS)


def open_store(task_type: str):
    """
    Open the persisted Chroma collection.
    task_type: "retrieval_document" when building, "retrieval_query" when searching.
    """
    from langchain_chroma import Chroma
    from langchain_google_genai import GoogleGenerativeAIEmbeddings

    return Chroma(
        collection_name=COLLECTION,
        embedding_function=GoogleGenerativeAIEmbeddings(model=EMBEDDING_MODEL, task_type=task_type),
        persist_directory=str(DB_DIR),
        collection_metadata={"hnsw:space": "cosine"},  # relevance = 1 - cosine distance
    )


def redact(text: str) -> str:
    """Remove any embedding-key values from text before it is shown or logged."""
    for var in EMBEDDING_KEY_VARS:
        if value := os.getenv(var):
            text = text.replace(value, "<redacted>")
    return text

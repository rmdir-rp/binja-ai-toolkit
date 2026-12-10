"""
Binary Ninja RAG Knowledge Base Plugin
Phase 1: ChromaDB + LlamaIndex Integration

This plugin creates a persistent knowledge base of:
- Past vulnerability findings
- Security analysis results
- CVE information
- Team notes and comments

Uses local LLM (Ollama) for embeddings and search.
"""

from binaryninja import PluginCommand, log_info, log_warn, log_error
import os
import json
from pathlib import Path

# Configuration
KB_DIR = Path.home() / ".binja-ai-toolkit" / "knowledge_base"
CHROMA_DIR = KB_DIR / "chromadb"
FINDINGS_DIR = KB_DIR / "findings"

def initialize_knowledge_base():
    """Initialize ChromaDB and LlamaIndex"""
    try:
        import chromadb
        from llama_index.core import VectorStoreIndex, SimpleDirectoryReader, Settings, Document
        from llama_index.llms.ollama import Ollama
        from llama_index.embeddings.ollama import OllamaEmbedding

        # Create directories
        KB_DIR.mkdir(parents=True, exist_ok=True)
        CHROMA_DIR.mkdir(parents=True, exist_ok=True)
        FINDINGS_DIR.mkdir(parents=True, exist_ok=True)

        # Configure Ollama
        Settings.llm = Ollama(model="qwen2.5-coder:7b", request_timeout=120.0)
        Settings.embed_model = OllamaEmbedding(model_name="nomic-embed-text")

        log_info("[RAG] Knowledge base initialized")
        log_info(f"[RAG] Storage: {KB_DIR}")

        return True
    except ImportError as e:
        log_error(f"[RAG] Missing dependencies: {e}")
        log_error("[RAG] Run: pip install chromadb llama-index llama-index-llms-ollama llama-index-embeddings-ollama")
        return False
    except Exception as e:
        log_error(f"[RAG] Initialization failed: {e}")
        return False


def save_finding_to_kb(bv):
    """Save current analysis findings to knowledge base"""
    if not initialize_knowledge_base():
        return

    try:
        import binja_eval_server as server
        from datetime import datetime

        log_info("[RAG] Analyzing binary and saving findings...")

        # Run all checks
        findings = {
            "binary": bv.file.filename,
            "timestamp": datetime.now().isoformat(),
            "unsafe_apis": server.check_unsafe_api_callers(bv),
            "suspicious_strings": server.check_suspicious_strings(bv),
            "complex_functions": server.check_complex_functions(bv, min_blocks=20),
            "unreferenced_functions": server.check_unreferenced_functions(bv),
            "name_vs_behavior": server.check_name_vs_behavior(bv),
        }

        # Save to JSON
        finding_id = Path(bv.file.filename).stem + "_" + datetime.now().strftime("%Y%m%d_%H%M%S")
        finding_file = FINDINGS_DIR / f"{finding_id}.json"

        with open(finding_file, "w") as f:
            json.dump(findings, f, indent=2)

        log_info(f"[RAG] Saved findings: {finding_file}")

        # Index for search
        index_findings()

        log_info("[RAG] ✅ Findings saved to knowledge base")

    except Exception as e:
        log_error(f"[RAG] Failed to save findings: {e}")


def search_knowledge_base(bv):
    """Search knowledge base for similar vulnerabilities"""
    if not initialize_knowledge_base():
        return

    try:
        from llama_index.core import VectorStoreIndex, SimpleDirectoryReader

        log_info("[RAG] Searching knowledge base...")

        # Load all findings
        if not list(FINDINGS_DIR.glob("*.json")):
            log_warn("[RAG] No findings in knowledge base yet. Run 'Save to Knowledge Base' first.")
            return

        # Create index
        documents = SimpleDirectoryReader(str(FINDINGS_DIR)).load_data()
        index = VectorStoreIndex.from_documents(documents)

        # Query based on current binary
        query = f"Similar vulnerabilities to {Path(bv.file.filename).name}"
        query_engine = index.as_query_engine()
        response = query_engine.query(query)

        log_info("="*60)
        log_info("[RAG] SIMILAR FINDINGS FROM KNOWLEDGE BASE")
        log_info("="*60)
        log_info(str(response))
        log_info("="*60)

    except Exception as e:
        log_error(f"[RAG] Search failed: {e}")


def index_findings():
    """Index all findings for fast search"""
    try:
        from llama_index.core import VectorStoreIndex, SimpleDirectoryReader, StorageContext
        from llama_index.core.storage.docstore import SimpleDocumentStore

        log_info("[RAG] Indexing findings...")

        documents = SimpleDirectoryReader(str(FINDINGS_DIR)).load_data()
        index = VectorStoreIndex.from_documents(documents)

        # Persist index
        index.storage_context.persist(persist_dir=str(CHROMA_DIR))

        log_info(f"[RAG] Indexed {len(documents)} findings")

    except Exception as e:
        log_error(f"[RAG] Indexing failed: {e}")


def ask_question_kb(bv):
    """Ask a question about vulnerabilities"""
    if not initialize_knowledge_base():
        return

    try:
        from llama_index.core import VectorStoreIndex, SimpleDirectoryReader

        # Load index
        documents = SimpleDirectoryReader(str(FINDINGS_DIR)).load_data()
        if not documents:
            log_warn("[RAG] Knowledge base is empty")
            return

        index = VectorStoreIndex.from_documents(documents)
        query_engine = index.as_query_engine()

        # Example queries
        queries = [
            "What are common buffer overflow patterns?",
            "Which functions most often have vulnerabilities?",
            "What sscanf vulnerabilities have we seen?",
        ]

        log_info("="*60)
        log_info("[RAG] KNOWLEDGE BASE Q&A")
        log_info("="*60)

        for q in queries:
            log_info(f"\nQ: {q}")
            response = query_engine.query(q)
            log_info(f"A: {response}\n")

        log_info("="*60)

    except Exception as e:
        log_error(f"[RAG] Q&A failed: {e}")


# Register commands
PluginCommand.register(
    "RAG\\Save Analysis to Knowledge Base",
    "Save current vulnerability findings to the knowledge base",
    save_finding_to_kb
)

PluginCommand.register(
    "RAG\\Search Similar Vulnerabilities",
    "Search knowledge base for similar vulnerabilities",
    search_knowledge_base
)

PluginCommand.register(
    "RAG\\Ask Question",
    "Ask a question about past findings",
    ask_question_kb
)

log_info("[Plugin] RAG Knowledge Base loaded")
log_info("[Plugin] Usage: Plugins > RAG > Save Analysis to Knowledge Base")

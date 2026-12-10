"""Binary Ninja plugin: RAG-powered Security Analysis with Knowledge Base

This plugin uses RAG (Retrieval Augmented Generation) to:
- Search your team's security knowledge base
- Reference CVE databases
- Query exploit documentation
- Access past vulnerability findings

Install:
1. pip install chromadb sentence-transformers
2. Copy to Binary Ninja plugins folder
3. Restart Binary Ninja

Setup Knowledge Base:
- Create folder: ~/security_knowledge/
- Add text files with: CVEs, exploits, past findings, vendor advisories
- Plugin will automatically index them

Use: Right-click in function > AI RAG Security > [choose action]
"""
import json
import urllib.request
import os
from pathlib import Path
from binaryninja import (
    BackgroundTaskThread,
    PluginCommand,
    log_error,
    log_info,
    get_text_line_input,
)

try:
    import chromadb
    from chromadb.config import Settings
    RAG_AVAILABLE = True
except ImportError:
    RAG_AVAILABLE = False
    log_error("ChromaDB not installed. Run: pip install chromadb sentence-transformers")

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "qwen2.5-coder:7b"
EMBEDDING_MODEL = "nomic-embed-text"  # Lightweight, good for security docs
MAX_CHARS = 12000

# Knowledge base directory - your team's security docs
KNOWLEDGE_BASE_DIR = os.path.expanduser("~/security_knowledge")
CHROMA_DB_DIR = os.path.expanduser("~/.binja_rag_security_db")


def setup_knowledge_base():
    """Initialize the vector database for RAG."""
    if not RAG_AVAILABLE:
        return None

    try:
        # Create ChromaDB client
        client = chromadb.Client(Settings(
            chroma_db_impl="duckdb+parquet",
            persist_directory=CHROMA_DB_DIR
        ))

        # Get or create collection
        try:
            collection = client.get_collection("security_knowledge")
        except:
            collection = client.create_collection(
                name="security_knowledge",
                metadata={"description": "Security team knowledge base"}
            )

        return collection
    except Exception as e:
        log_error(f"Failed to initialize RAG: {e}")
        return None


def index_documents(collection, directory):
    """Index all text documents in the knowledge base directory."""
    if not os.path.exists(directory):
        os.makedirs(directory)
        log_info(f"Created knowledge base directory: {directory}")
        log_info("Add your security docs (CVEs, exploits, findings) there!")
        return 0

    indexed = 0
    for filepath in Path(directory).rglob("*.txt"):
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            # Split into chunks (simple splitting by paragraphs)
            chunks = [c.strip() for c in content.split('\n\n') if c.strip()]

            for i, chunk in enumerate(chunks):
                doc_id = f"{filepath.name}_{i}"
                collection.add(
                    documents=[chunk],
                    ids=[doc_id],
                    metadatas=[{"source": str(filepath), "chunk": i}]
                )
                indexed += 1

        except Exception as e:
            log_error(f"Failed to index {filepath}: {e}")

    return indexed


def search_knowledge_base(collection, query, n_results=3):
    """Search the knowledge base for relevant information."""
    if not collection:
        return []

    try:
        results = collection.query(
            query_texts=[query],
            n_results=n_results
        )

        documents = []
        if results and results['documents']:
            for doc, metadata in zip(results['documents'][0], results['metadatas'][0]):
                documents.append({
                    'content': doc,
                    'source': metadata.get('source', 'unknown')
                })

        return documents

    except Exception as e:
        log_error(f"Search failed: {e}")
        return []


def ask_llm_with_context(prompt: str, context_docs: list) -> str:
    """Ask LLM with RAG context."""
    # Build context from retrieved documents
    context = "\n\n".join([
        f"[Reference from {doc['source']}]\n{doc['content']}"
        for doc in context_docs
    ])

    full_prompt = f"""You are a security researcher with access to your team's knowledge base.

RELEVANT CONTEXT FROM KNOWLEDGE BASE:
{context}

QUESTION:
{prompt}

Use the context above to inform your answer. If the context contains relevant vulnerabilities,
exploits, or past findings, reference them. Be specific and cite sources."""

    body = json.dumps({
        "model": MODEL,
        "stream": False,
        "messages": [{"role": "user", "content": full_prompt}],
    }).encode()

    req = urllib.request.Request(
        OLLAMA_URL, data=body, headers={"Content-Type": "application/json"}
    )

    with urllib.request.urlopen(req, timeout=300) as resp:
        return json.load(resp)["message"]["content"]


def get_code(func) -> str:
    """Get HLIL code from function."""
    hlil = func.hlil
    if hlil is None:
        return ""
    lines = [f"{instr.address:#x}: {instr}" for instr in hlil.instructions]
    return "\n".join(lines)[:MAX_CHARS]


class RAGSecurityTask(BackgroundTaskThread):
    """Analyze function with RAG-enhanced security knowledge."""

    def __init__(self, bv, func, query_type, custom_question=None):
        super().__init__(f"RAG Security Analysis", can_cancel=False)
        self.bv = bv
        self.func = func
        self.query_type = query_type
        self.custom_question = custom_question

    def run(self):
        if not RAG_AVAILABLE:
            log_error("RAG not available - install: pip install chromadb sentence-transformers")
            return

        code = get_code(self.func)
        if not code:
            log_error("No HLIL available")
            return

        # Setup knowledge base
        collection = setup_knowledge_base()
        if not collection:
            return

        # Check if knowledge base is empty, offer to index
        try:
            count = collection.count()
            if count == 0:
                log_info("Knowledge base is empty. Indexing documents...")
                indexed = index_documents(collection, KNOWLEDGE_BASE_DIR)
                log_info(f"Indexed {indexed} document chunks")
        except:
            pass

        # Build search query based on function
        if self.custom_question:
            search_query = self.custom_question
        elif self.query_type == "similar_vulns":
            search_query = f"vulnerabilities similar to: {code[:500]}"
        elif self.query_type == "exploits":
            search_query = "exploit techniques buffer overflow command injection"
        elif self.query_type == "cve":
            search_query = f"CVE vulnerability {self.func.name}"
        else:
            search_query = f"security analysis {self.func.name}"

        log_info(f"Searching knowledge base: '{search_query[:80]}...'")

        # Search knowledge base
        relevant_docs = search_knowledge_base(collection, search_query, n_results=3)

        if not relevant_docs:
            log_info("No relevant documents found in knowledge base")
            log_info(f"Add security docs to: {KNOWLEDGE_BASE_DIR}")

        # Build analysis prompt
        analysis_query = f"""Analyze this function for security vulnerabilities:

Function: {self.func.name}
Code:
{code}

Focus on finding vulnerabilities similar to those in the reference documents.
Provide specific exploit scenarios if applicable."""

        try:
            if relevant_docs:
                log_info(f"Found {len(relevant_docs)} relevant references")
                answer = ask_llm_with_context(analysis_query, relevant_docs)
            else:
                # Fallback to regular analysis
                answer = ask_llm_with_context(analysis_query, [])

            # Add to function comment
            self.func.comment = f"[RAG Security Analysis]\n{answer}"
            log_info(f"✅ Analysis complete for {self.func.name}")

        except Exception as exc:
            log_error(f"Analysis failed: {exc}")


# Command functions
def rag_analyze(bv, func):
    """Analyze with RAG-enhanced context."""
    RAGSecurityTask(bv, func, "general").start()


def rag_find_similar_vulns(bv, func):
    """Find similar vulnerabilities in knowledge base."""
    RAGSecurityTask(bv, func, "similar_vulns").start()


def rag_find_exploits(bv, func):
    """Search for applicable exploit techniques."""
    RAGSecurityTask(bv, func, "exploits").start()


def rag_custom_query(bv, func):
    """Custom RAG query."""
    question = get_text_line_input(
        "Search knowledge base for:",
        "RAG Security Search"
    )

    if question:
        RAGSecurityTask(bv, func, "custom", question.decode()).start()


def rag_index_knowledge_base(bv):
    """Re-index knowledge base documents."""
    if not RAG_AVAILABLE:
        log_error("RAG not available - install: pip install chromadb sentence-transformers")
        return

    log_info("Indexing knowledge base...")
    collection = setup_knowledge_base()
    if collection:
        # Clear existing
        try:
            collection.delete()
        except:
            pass

        # Re-create and index
        client = chromadb.Client(Settings(
            chroma_db_impl="duckdb+parquet",
            persist_directory=CHROMA_DB_DIR
        ))
        collection = client.create_collection("security_knowledge")

        indexed = index_documents(collection, KNOWLEDGE_BASE_DIR)
        log_info(f"✅ Indexed {indexed} document chunks from {KNOWLEDGE_BASE_DIR}")


# Register commands
PluginCommand.register_for_function(
    "AI RAG Security\\Analyze with knowledge base",
    "Security analysis enhanced with your team's knowledge base",
    rag_analyze,
)

PluginCommand.register_for_function(
    "AI RAG Security\\Find similar vulnerabilities",
    "Search knowledge base for similar vulns",
    rag_find_similar_vulns,
)

PluginCommand.register_for_function(
    "AI RAG Security\\Find applicable exploits",
    "Search for exploit techniques from knowledge base",
    rag_find_exploits,
)

PluginCommand.register_for_function(
    "AI RAG Security\\Custom search...",
    "Custom query against security knowledge base",
    rag_custom_query,
)

PluginCommand.register(
    "AI RAG Security\\Re-index knowledge base",
    "Re-index documents in ~/security_knowledge/",
    rag_index_knowledge_base,
)

# Log status on load
if RAG_AVAILABLE:
    log_info("✅ RAG Security plugin loaded")
    log_info(f"📁 Knowledge base: {KNOWLEDGE_BASE_DIR}")
    if not os.path.exists(KNOWLEDGE_BASE_DIR):
        log_info("💡 Create ~/security_knowledge/ and add your security docs!")
else:
    log_error("❌ RAG dependencies missing: pip install chromadb sentence-transformers")

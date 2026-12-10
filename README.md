# Binja AI Toolkit

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![MCP](https://img.shields.io/badge/MCP-Compatible-green.svg)](https://modelcontextprotocol.io/)

**AI-powered reverse engineering toolkit integrating LLMs with Binary Ninja**

Lets an AI assistant (Claude, etc.) work inside **Binary Ninja** with you:
ask questions in plain English, run automatic checks, read decompiled code,
rename and comment as you learn, and (optionally) turn a binary into draft
code in another language. It is built to act like an expert sitting next to
a beginner: it explains each step and shows its evidence.

## 🎯 Key Features

- **🔌 MCP Server Integration** - Production-ready Model Context Protocol servers
- **🤖 AI Agent Workflows** - Automated vulnerability detection and security analysis
- **📚 Hybrid RAG Search** - BM25 + vector embeddings for documentation retrieval
- **🔍 10 Analysis Checks** - Unsafe APIs, prototype mismatches, suspicious patterns, and more
- **🔄 Multi-modal Analysis** - Static analysis + dynamic tracing (Frida)
- **📖 Comprehensive Docs** - 15+ guides including setup, architecture, and security best practices

> **Status:** written and syntax-checked, but **not tested against a live
> Binary Ninja install**. Expect to fix small version-specific errors. If one
> appears, paste the error to your AI assistant and ask for a patch.

## What you need

- Binary Ninja (check your edition: plugins run in the GUI; scripts that run
  *without* the GUI need a headless-capable license)
- Python 3.10 or newer
- An AI app that supports MCP (Claude Desktop, Claude Code, etc.)
- For the dynamic-analysis steps: a **virtual machine** you can snapshot

## Quick start (GUI path, about 10 minutes)

1. **Install the plugin.** In Binary Ninja: *Plugins > Open Plugin Folder*.
   Copy `core/binja_eval_server.py` into that folder. Restart Binary Ninja.
2. **Open a binary**, then *Plugins > Eval Server > Start Server* (or click
   the "Eval: OFF" button in the status bar). It says which port it uses
   (31337 or higher).
3. **Install the bridge's dependency:** `pip install "mcp[cli]"`
4. **Connect your AI app** to `core/binja_eval_mcp.py`:
   - Claude Code: `claude mcp add binja-eval -- python3 /FULL/PATH/core/binja_eval_mcp.py`
   - Claude Desktop: add the entry from `mcp_config_examples.json` to its
     config file and restart the app. Use absolute paths. On Windows use
     `python` or `py` and escape backslashes (`C:\\path\\file.py`).
5. **Teach the AI how to mentor you:** paste the prompt from
   `MENTOR_PLAYBOOK.md` at the start of a chat.
6. **Ask:** "List the eval servers, run all checks, and walk me through what
   you find, explaining any terms I may not know."

## What is in the box

| File | Purpose | Needed? |
|---|---|---|
| `core/binja_eval_server.py` | Binary Ninja plugin. Runs Python inside your open binary and provides 10 analysis checks | **Yes** |
| `core/binja_eval_mcp.py` | Lets the AI call the plugin (`eval_python`, `run_check`, `list_checks`) | **Yes** |
| `MENTOR_PLAYBOOK.md` | The "expert beside a beginner" prompt and a snippet cheat sheet | Strongly recommended |
| `extras/rag_notes_mcp.py` | Search your notes and API docs (keyword + local embeddings via Ollama) | Optional |
| `extras/binja_port.py` | Draft-translate a binary to Python/Java/etc., with optional runtime evidence from Frida | Optional |
| `extras/binja_ai_explain.py` | Right-click plugin: explain a function with a local model (Ollama) | Optional |
| `optional/binja_mcp_discrepancy.py` | Standalone headless server with 3 of the checks (overlaps the plugin) | Skip unless no GUI |
| `optional/bridge_checks_snippet.py` | Adds the checks to a *different* Binary Ninja MCP bridge you already use | Skip unless you have one |

`requirements.txt` lists the Python packages; you only need the ones for the
parts you use.

## The 10 checks

Run with the AI ("run all checks") or by name. Results are **candidates to
verify**, never verdicts.

`name_vs_behavior` (name disagrees with what it calls) -
`prototype_mismatches` (wrong argument counts) -
`unreferenced_functions` (nothing calls them) -
`indirect_calls` (computed call targets, analysis may be incomplete) -
`unsafe_api_callers` (strcpy, gets, system, ...) -
`suspicious_strings` (URLs, IPs, paths, registry keys, commands) -
`unused_imports` - `complex_functions` - `duplicate_functions` -
`naming_coverage` (how much is still `sub_XXXX`)

## Optional: notes and API docs search

```
ollama pull nomic-embed-text
pip install "mcp[cli]" numpy
claude mcp add rag-notes -- python3 /FULL/PATH/extras/rag_notes_mcp.py
```
Then ask: "Index ~/re-docs, then look up CreateFileW." PDFs are not read;
convert them to text first.

## Optional: translate a binary to another language

This produces a **rough AI-written draft**, not a guaranteed-equivalent
program. Static analysis gives structure; a real run gives evidence.

```bash
# 1. static pass: writes port_out/hooks.js
python3 extras/binja_port.py sample --hooks-only --out port_out

# 2. dynamic pass: ONLY inside an isolated VM snapshot
pip install frida-tools
frida -f ./sample -l port_out/hooks.js -q -t 30 -- <args> > trace.log

# 3. translate, with runtime evidence in every prompt
python3 extras/binja_port.py sample --lang python --trace trace.log --out port_out
```
Use `--provider ollama` to keep everything on your machine (the default
sends decompiled code to Anthropic's API and needs `ANTHROPIC_API_KEY`).
Always test the result: run the original and the port on the same inputs and
compare outputs.

## Safety (please read)

- **Run unknown samples only in an isolated VM** with a snapshot, no shared
  folders or clipboard, and host-only or fake networking. Dynamic analysis
  *executes* the sample.
- **The eval plugin runs any Python it receives** on your machine. It only
  listens on `127.0.0.1`, but web pages in your browser can also reach
  localhost. Start it when you need it and **stop it when you are done**
  (Plugins > Eval Server > Stop Server). Never forward its port.
- **Keep per-call approval ON** in your AI app, especially for anything that
  renames, patches, or saves.
- **AI output can be confidently wrong.** Ask it to show the evidence (the
  code, the calls, the trace) and confirm important claims yourself.
- Only analyze software you own or are authorized to analyze.
- Sending decompiled code to a hosted AI shares that code with the provider.
  Use local models (Ollama) for sensitive material.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `Cannot reach eval server on port 31337` | Plugin not started for the open binary; use *Start Server* |
| `ModuleNotFoundError: mcp` | `pip install "mcp[cli]"` for the Python your AI app launches |
| AI app shows no tools | Wrong path in the config (must be absolute); restart the app |
| A check returns an `error` entry | API difference in your Binary Ninja version; paste it to your AI for a fix |
| Checks very slow | Large binary; the server handles one request at a time |
| `ModuleNotFoundError: binaryninja` (headless scripts) | Run `scripts/install_api.py` from your Binary Ninja install folder |

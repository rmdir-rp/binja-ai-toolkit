# 🚀 Quick Start for Security Teams

## What You're Getting

**4 AI-powered plugins** for Binary Ninja that help you find vulnerabilities faster:

1. **Interactive Security Chat** ⭐ - Ask the AI security questions about any function
2. **Bulk Vulnerability Scanner** - Scan entire binaries for specific vuln types  
3. **RAG Knowledge Base** - AI searches YOUR team's past findings/CVEs first
4. **Basic Explainer** - Quick understanding of what code does

**All local, no cloud** - your binaries never leave your machine.

---

## 5-Minute Setup

```bash
# 1. Install Ollama (local AI)
brew install ollama

# 2. Download AI model (~4.7GB)
ollama pull qwen2.5-coder:7b

# 3. Run setup script
cd binja-ai-toolkit
./team_setup.sh

# 4. Restart Binary Ninja

# Done!
```

---

## First Analysis

1. Open a binary in Binary Ninja
2. Click on any function
3. **Right-click** > **AI Security Chat** > **Quick: Find vulnerabilities**
4. Wait 30-60 seconds
5. Read AI analysis in the function comment

**Try asking:**
- "What vulnerabilities exist here?"
- "How could I exploit this?"
- "Are there hardcoded credentials?"

---

## What Each Plugin Does

### 🤖 AI Security Chat (`binja_ai_security_chat.py`)
**Use when:** You want to ask specific questions about a function

**Examples:**
- "Is this a backdoor?"
- "How do I exploit the buffer overflow?"
- "What's the security impact?"

### 🔍 Bulk Scanner (`binja_ai_vulnerability_scanner.py`)  
**Use when:** Scanning large binaries for specific vuln types

**Profiles:**
- Network functions (buffer overflows, injection)
- Authentication (bypass, weak crypto)
- Command execution (RCE, privilege escalation)
- Input processing (injection, buffer overflows)
- File operations (path traversal)

### 📚 RAG Knowledge Base (`binja_ai_rag_security.py`)
**Use when:** You want AI to reference your team's past findings

**Setup:**
```bash
mkdir ~/security_knowledge
# Add CVEs, past reports, exploit notes
```

AI will search these docs before answering!

### 📖 Basic Explainer (`binja_ai_explain.py`)
**Use when:** Quick overview of what a function does

---

## Team Workflow

### Recommended Process:

```
1. Extract firmware/binary
   └─> unsquashfs firmware.bin

2. Open in Binary Ninja
   └─> Load main executable

3. Bulk scan for high-risk functions
   └─> AI Vuln Scanner > Scan: Command Execution

4. Deep dive with chat on flagged functions
   └─> AI Security Chat > Ask questions

5. Document findings
   └─> AI comments saved in Binary Ninja DB

6. Verify and test manually
   └─> Always confirm AI findings!
```

---

## Documentation

- **SECURITY_TEAM_GUIDE.md** - Complete usage guide
- **RAG_SETUP.md** - Set up team knowledge base
- **README.md** - Technical details

---

## Important Notes

✅ **DO:**
- Verify all AI findings manually
- Use as a starting point, not final answer
- Share interesting prompts with team
- Build team knowledge base for RAG

⚠️ **DON'T:**
- Trust AI 100% - always verify
- Report AI findings without validation
- Use on highly sensitive binaries without reviewing plugins
- Forget to restart Binary Ninja after installing

---

## Quick Commands

```bash
# Remove all plugins (for sensitive work)
rm ~/Library/Application\ Support/Binary\ Ninja/plugins/binja_ai_*

# Reinstall plugins
./team_setup.sh

# Update knowledge base
mkdir ~/security_knowledge
cp your_findings.txt ~/security_knowledge/
# Then in Binary Ninja: AI RAG Security > Re-index
```

---

## Support

Questions? Check the detailed guides:
- Usage: **SECURITY_TEAM_GUIDE.md**
- RAG setup: **RAG_SETUP.md**  
- Troubleshooting: See guides above

---

**Ready to hunt! 🎯🔒**

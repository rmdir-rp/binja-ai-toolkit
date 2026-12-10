# RAG (Retrieval Augmented Generation) Setup

## What is RAG?

**RAG = Retrieval Augmented Generation**

Instead of relying only on the AI's training data, RAG lets the AI **search your own documents first**, then answer using that knowledge.

### For Security Teams:
- Store CVE databases, exploit notes, past findings
- AI searches YOUR team's research before analyzing
- More accurate, contextual answers
- References specific vulnerabilities you've seen before

---

## Quick Start

### 1. Install Dependencies

```bash
pip install chromadb sentence-transformers
```

This installs:
- **ChromaDB**: Vector database for storing/searching documents
- **sentence-transformers**: Converts text to searchable vectors

### 2. Create Knowledge Base Folder

```bash
mkdir ~/security_knowledge
```

### 3. Add Your Security Documents

```bash
# Add any text files with security knowledge:
cp cve_database.txt ~/security_knowledge/
cp exploit_notes.txt ~/security_knowledge/
cp past_findings.txt ~/security_knowledge/
```

**What to add:**
- CVE descriptions
- Exploit techniques
- Past vulnerability reports
- Vendor security advisories
- Your team's research notes
- CTF writeups
- Malware analysis reports

### 4. Install the Plugin

```bash
cp extras/binja_ai_rag_security.py ~/Library/Application\ Support/Binary\ Ninja/plugins/
```

### 5. Restart Binary Ninja

The plugin will automatically index your documents on first use.

---

## How It Works

```
┌─────────────────┐
│  Your Question  │
│  about function │
└────────┬────────┘
         │
         v
┌─────────────────────────────┐
│  Search Knowledge Base      │
│  Find 3 most relevant docs  │
└────────┬────────────────────┘
         │
         v
┌─────────────────────────────┐
│  AI reads:                  │
│  1. Function code           │
│  2. Relevant docs from KB   │
│  Then answers your question │
└─────────────────────────────┘
```

---

## Usage

### Basic Analysis
```
Right-click in function > AI RAG Security > Analyze with knowledge base
```

The AI will:
1. Search your knowledge base for similar vulnerabilities
2. Analyze the function
3. Reference relevant CVEs/exploits from your docs

### Find Similar Vulns
```
Right-click in function > AI RAG Security > Find similar vulnerabilities
```

Searches your past findings for similar code patterns.

### Find Exploits
```
Right-click in function > AI RAG Security > Find applicable exploits
```

Searches your exploit documentation for techniques.

### Custom Search
```
Right-click in function > AI RAG Security > Custom search...
```

Ask anything and search your knowledge base:
- "CVE for buffer overflow in network parsing"
- "exploits for command injection"
- "similar vulns we found last quarter"

---

## Building Your Knowledge Base

### Recommended Structure

```
~/security_knowledge/
├── cves/
│   ├── cve_2024_001.txt
│   ├── cve_2024_002.txt
│   └── ...
├── exploits/
│   ├── buffer_overflow_techniques.txt
│   ├── command_injection.txt
│   └── ...
├── findings/
│   ├── router_firmware_2024_01.txt
│   ├── iot_device_2024_02.txt
│   └── ...
└── vendor_advisories/
    ├── cisco_advisory.txt
    ├── netgear_advisory.txt
    └── ...
```

### CVE Format Example

```text
CVE-2024-12345 - Buffer Overflow in XYZ Router

Severity: Critical
CVSS: 9.8

Description:
A buffer overflow exists in the web interface of XYZ Router firmware v1.2.3.
The vulnerability is in the HTTP request handler function parse_request().

Vulnerable Code Pattern:
- strcpy() used without bounds checking
- Input from network directly copied to stack buffer
- Buffer size: 256 bytes
- Attacker can send > 256 bytes

Exploit:
Send specially crafted HTTP POST request with 500+ byte parameter.
Overwrite return address to execute shellcode.

Affected Functions:
- parse_request()
- handle_post_data()
- process_user_input()

Fix:
Use strncpy() with proper bounds checking.
Validate input length before copying.
```

### Exploit Technique Example

```text
Command Injection via system() call

Description:
When user input is passed to system(), shell(), or exec() without
sanitization, attacker can inject arbitrary commands.

Vulnerable Pattern:
system(user_input)
sprintf(cmd, "ping %s", user_input); system(cmd);

Exploitation:
Input: "8.8.8.8; cat /etc/passwd"
Result: Executes both ping AND cat commands

Detection in Binary:
1. Look for system(), popen(), execve() calls
2. Trace backwards to find user input source
3. Check if input validation exists

Prevention:
- Never pass user input directly to system()
- Use parameterized commands
- Whitelist valid characters
- Escape shell metacharacters
```

---

## LangChain (Optional Advanced)

**LangChain** is a framework for building complex AI workflows.

### What it adds:
- Chain multiple AI calls together
- Manage conversation history
- Integrate multiple tools/APIs
- Build agents that use tools

### Example Use Case:
```python
# 1. AI searches CVE database
# 2. AI analyzes function
# 3. AI searches exploit-db
# 4. AI generates PoC exploit
# All automatically chained together
```

### Install LangChain:
```bash
pip install langchain langchain-community
```

### Simple Example:
```python
from langchain.chains import LLMChain
from langchain_community.llms import Ollama

# Chain: Search CVE → Analyze → Generate Report
llm = Ollama(model="qwen2.5-coder:7b")
chain = LLMChain(llm=llm, prompt=your_prompt)
result = chain.run(function_code)
```

---

## Advanced: Integrate External Databases

### CVE Database Integration

```bash
# Download CVE database
git clone https://github.com/CVEProject/cvelistV5
cd cvelistV5

# Convert JSON to text for RAG
python3 << 'EOF'
import json, os
for root, dirs, files in os.walk('cves'):
    for file in files:
        if file.endswith('.json'):
            with open(os.path.join(root, file)) as f:
                cve = json.load(f)
                cve_id = cve.get('cveMetadata', {}).get('cveId', 'unknown')
                desc = cve.get('containers', {}).get('cna', {}).get('descriptions', [{}])[0].get('value', '')
                with open(f'~/security_knowledge/cves/{cve_id}.txt', 'w') as out:
                    out.write(f"{cve_id}\n\n{desc}")
EOF
```

### Exploit-DB Integration

```bash
# Download exploit database
git clone https://github.com/offensive-security/exploitdb
cd exploitdb

# Copy text exploits to knowledge base
cp exploits/*.txt ~/security_knowledge/exploits/
```

---

## Re-indexing

After adding new documents:

```
Binary Ninja > Right-click anywhere
> AI RAG Security > Re-index knowledge base
```

This scans `~/security_knowledge/` and updates the vector database.

---

## Tips

### 1. Document Format
- Use `.txt` files (plain text works best)
- Clear structure: Title, Description, Details
- Include keywords for better search

### 2. Chunk Size
- Break long documents into sections
- One vulnerability per file works well
- Separate with blank lines (`\n\n`)

### 3. Search Quality
- More documents = better results
- Similar terminology helps matching
- Include technical terms, function names, CVE IDs

### 4. Performance
- First run indexes everything (slow)
- Subsequent searches are fast
- Re-index only when adding new docs

---

## Troubleshooting

### "ChromaDB not installed"
```bash
pip install chromadb sentence-transformers
```

### "No relevant documents found"
- Add documents to `~/security_knowledge/`
- Use "Re-index knowledge base" command
- Check that files are `.txt` format

### Slow indexing
- Normal for first run with many docs
- Subsequent searches are fast
- Consider splitting huge files

### Poor search results
- Add more specific documents
- Use consistent terminology
- Include function names, CVE IDs in docs

---

## Example Workflow

### Analyzing IoT Firmware

```bash
# 1. Extract firmware
unsquashfs router_firmware.bin

# 2. Add vendor advisories to knowledge base
cp vendor_security_advisory.txt ~/security_knowledge/vendor_advisories/

# 3. Re-index
# In Binary Ninja: AI RAG Security > Re-index knowledge base

# 4. Analyze suspicious function
# Right-click in function > AI RAG Security > Analyze with knowledge base

# AI will now reference the vendor advisory when analyzing!
```

---

## Team Collaboration

### Shared Knowledge Base

```bash
# Set up team shared knowledge base
export SECURITY_KB=/shared/team/security_knowledge
mkdir -p $SECURITY_KB

# Team members add findings
cp my_findings.txt $SECURITY_KB/findings/

# Everyone benefits from shared knowledge
```

### Edit plugin to use shared location:
```python
# In binja_ai_rag_security.py, change:
KNOWLEDGE_BASE_DIR = "/shared/team/security_knowledge"
```

---

## Summary

| Feature | Without RAG | With RAG |
|---------|-------------|----------|
| Knowledge | Only AI training data | AI training + YOUR docs |
| Accuracy | Generic | Specific to your work |
| Context | Limited | Full team knowledge |
| Learning | Static | Grows with your team |
| Citations | None | References your docs |

**RAG makes the AI an extension of your team's collective knowledge.**

---

## Next Steps

1. Install dependencies
2. Create ~/security_knowledge/
3. Add your first 5-10 security documents
4. Install plugin and test
5. Keep adding docs as you find new vulns
6. Share knowledge base with team

Happy hunting! 🎯

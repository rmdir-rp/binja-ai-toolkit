# Binary Ninja AI Security Toolkit - Team Guide

AI-powered security analysis plugins for Binary Ninja using local LLMs (Ollama).

## 🎯 What This Does

Adds AI security researcher capabilities to Binary Ninja for:
- Automated vulnerability analysis
- Interactive security chat with AI expert
- Backdoor detection
- Credential scanning
- Exploit scenario generation

**All analysis runs locally** - no cloud APIs, your binaries stay private.

---

## 📋 Prerequisites

1. **Binary Ninja** (Personal, Commercial, or Enterprise license)
   - Download: https://binary.ninja/

2. **Ollama** (Local LLM runtime)
   ```bash
   # macOS
   brew install ollama
   
   # Linux
   curl -fsSL https://ollama.com/install.sh | sh
   ```

3. **AI Model**
   ```bash
   ollama pull qwen2.5-coder:7b
   ```
   This downloads ~4.7GB. You can use other models by editing the plugins.

---

## 🚀 Quick Start

### 1. Install Ollama and Model

```bash
# Install Ollama
brew install ollama  # macOS
# or visit https://ollama.com for other platforms

# Pull the AI model
ollama pull qwen2.5-coder:7b

# Verify Ollama is running (should start automatically)
ollama list
```

### 2. Install Plugins

**Option A: Temporary (recommended for sensitive work)**
```bash
cp extras/binja_ai_security_chat.py ~/Library/Application\ Support/Binary\ Ninja/plugins/
```

**Option B: Permanent**
1. Open Binary Ninja
2. Go to **Plugins > Open Plugin Folder**
3. Copy any `.py` file from `extras/` into that folder
4. Restart Binary Ninja

### 3. Use the Plugins

1. Open any binary in Binary Ninja
2. Navigate to a function
3. **Right-click** in the function
4. Look for **"AI Security Chat"** menu

---

## 🛠️ Available Plugins

### 1. `binja_ai_security_chat.py` - Interactive Security Researcher ⭐
**Best for:** Asking custom questions about functions

**Features:**
- Ask any security question about a function
- Quick actions:
  - Find vulnerabilities
  - Check for backdoors
  - Find hardcoded credentials
  - Security impact analysis
  - Suggest exploits

**Usage:**
```
Right-click in function > AI Security Chat > Ask custom question...
```

**Example Questions:**
- "What vulnerabilities exist in this function?"
- "How could an attacker exploit this?"
- "Are there hardcoded passwords here?"
- "What does this obfuscated code do?"
- "Is this a backdoor?"
- "What's the worst-case scenario if I control these inputs?"

---

### 2. `binja_ai_explain.py` - Basic Function Explanation
**Best for:** Quick understanding of what code does

**Usage:**
```
Right-click in function > Plugins > AI > Explain function
```

---

### 3. `binja_ai_security_researcher.py` - Security-Focused Analysis
**Best for:** Automated security assessment of individual functions

**Usage:**
```
Right-click in function > Plugins > AI Security > Analyze for vulnerabilities
```

---

### 4. `binja_ai_vulnerability_scanner.py` - Bulk Scanner
Best for: Scanning entire binaries for specific vulnerability types

Scan Profiles:
- Network Functions: buffer overflows, injection, protocol flaws
- Authentication: bypass, weak crypto, hardcoded credentials
- Command Execution: injection, privilege escalation, RCE
- **Input Processing*]*: injection, buffer overflows, format string bugs
- **File Operations**: path traversal, arbitrary read/write

**Usage:**
```
Right-click anywhere > AI Vuln Scanner > Scan: [choose type]
```

**Custom Scan:**
```
Right-click > AI Vuln Scanner > Custom keyword scan...
Enter: recv,send,network  (or any keywords)
```

---

## 💡 Use Cases

### IoT/Firmware Analysis
```bash
# Extract firmware
unsquashfs firmware.bin

# Find executables
find squashfs-root -type f -executable | head -20

# Open in Binary Ninja
# Use AI Security Chat to find:
# - Backdoors
# - Hardcoded credentials
# - Remote code execution vulns
```

### Malware Analysis
- Identify obfuscated functionality
- Find anti-debugging techniques
- Detect network exfiltration
- Understand payload behavior

### CTF Competitions
- Quickly understand challenge binaries
- Find intended vulnerabilities
- Generate exploit ideas

### Vulnerability Research
- Automated initial triage
- Find common vulnerability patterns
- Generate proof-of-concept ideas

---

## ⚙️ Configuration

### Change AI Model

Edit any plugin file and modify:
```python
MODEL = "qwen2.5-coder:7b"  # Change to any Ollama model
```

**Recommended models:**
- `qwen2.5-coder:7b` - Fast, good for code (default) ⭐
- `qwen2.5-coder:14b` - More accurate, slower
- `codellama:13b` - Alternative code model
- `deepseek-coder:6.7b` - Lightweight option

### Adjust Context Window

```python
MAX_CHARS = 12000  # Increase for larger functions (uses more memory)
```

---

## 📁 Project Structure

```
binja-ai-toolkit/
├── extras/
│   ├── binja_ai_explain.py                  # Basic explanation
│   ├── binja_ai_security_researcher.py      # Security analysis
│   ├── binja_ai_security_chat.py            # Interactive chat (⭐ recommended)
│   └── binja_ai_vulnerability_scanner.py    # Bulk scanner
├── SECURITY_TEAM_GUIDE.md                    # This file
└── README.md                                 # Original toolkit docs
```

---

## 🔒 Security Notes

- **All analysis is local** - binaries and results never leave your machine
- **Verify AI findings** - AI can make mistakes, always validate results
- **No telemetry** - No data sent to external services
- Results are marked with `[AI-generated, verify]` reminders
- **For sensitive work**: Use temporary plugin installation (copy/delete each session)

---

## 🐛 Troubleshooting

### Plugin doesn't appear in menu
1. Check Binary Ninja log: **View > Show Log**
2. Look for Python errors
3. Verify plugin is in correct folder: `~/Library/Application Support/Binary Ninja/plugins/` (macOS)
4. Restart Binary Ninja

### "LLM request failed" error
```bash
# Check Ollama is running
ollama list

# Restart Ollama if needed
killall ollama
ollama serve

# Test connection
curl http://localhost:11434/api/tags
```

### Analysis takes too long
- Use smaller functions first
- Switch to faster model: `qwen2.5-coder:7b`
- Reduce `MAX_CHARS` in plugin file
- Close other Ollama sessions

### "No HLIL available"
- Some functions can't be decompiled
- Try switching to a different function
- Binary might be packed/obfuscated
- Wait for Binary Ninja analysis to complete

---

## 🎓 Tips for Teams

### Workflow Recommendation
1. **Extract firmware/binary**: `unsquashfs`, `binwalk`, etc.
2. **Initial triage**: Use bulk scanner to find suspicious functions
3. **Deep dive**: Use security chat for detailed analysis
4. **Document findings**: AI comments stay in Binary Ninja database
5. **Verify and test**: Always confirm AI findings manually

### Team Setup
```bash
# Each team member runs:
brew install ollama
ollama pull qwen2.5-coder:7b

# Share this toolkit folder
git clone <your-repo> binja-ai-toolkit

# Each person installs plugins as needed
```

### Best Practices
- **Always verify AI findings** before reporting
- Use AI as a **starting point**, not the final answer
- Document any false positives you find
- Share interesting prompts/questions with the team
- Keep track of which models work best for different tasks
- Remove plugins when analyzing highly sensitive binaries

### Collaborative Analysis
- AI comments are saved in the Binary Ninja database
- Can export and share `.bndb` files with team
- Screenshot or copy/paste AI responses for reports
- Build a library of effective prompts for your team

---

## 📝 Example Analysis Session

### Firmware Analysis Workflow

```bash
# 1. Extract firmware
unsquashfs router_firmware.bin

# 2. Find executables
find squashfs-root -type f -executable

# 3. Open in Binary Ninja
# File > Open > squashfs-root/bin/custom_daemon

# 4. Install plugin (if not already)
cp extras/binja_ai_security_chat.py ~/Library/Application\ Support/Binary\ Ninja/plugins/

# 5. Restart Binary Ninja and open the binary

# 6. Bulk scan first
# Right-click > AI Vuln Scanner > Scan: Command Execution
# (Scans for system(), exec(), shell injection vulns)

# 7. Review flagged functions
# Click through functions that the scanner found

# 8. Deep dive with chat
# Right-click in suspicious function
# AI Security Chat > Quick: Find vulnerabilities

# 9. Follow up with custom questions
# "How could I exploit the buffer overflow on line 0x4020c8?"
# "What would a proof-of-concept look like?"
# "Is this exploitable remotely or only locally?"

# 10. Document findings
# AI responses are saved as function comments
# Export or screenshot for your report
```

### Example Questions for Different Scenarios

**Backdoor Hunting:**
```
"Is this a backdoor or legitimate functionality?"
"Does this create an alternate authentication path?"
"Can this be triggered remotely?"
```

**Credential Search:**
```
"Are there hardcoded passwords, API keys, or secrets?"
"Where are credentials stored and how are they used?"
"Can I extract the credentials from the binary?"
```

**Vulnerability Analysis:**
```
"What's the most severe vulnerability here?"
"Is this remotely exploitable?"
"What primitives does this bug give an attacker?"
"How would I write a proof-of-concept exploit?"
```

**Obfuscation/Malware:**
```
"What does this obfuscated code actually do?"
"Is this anti-debugging or anti-analysis code?"
"What would trigger this behavior?"
```

---

## 🔬 Advanced Usage

### Custom Scan Patterns

Edit `binja_ai_vulnerability_scanner.py` to add your own scan profiles:

```python
"custom_profile": {
    "name": "Your Custom Scan",
    "keywords": ['keyword1', 'keyword2', 'etc'],
    "focus": "what to look for",
},
```

### Chaining Analysis

1. Run bulk scanner to find candidates
2. For each candidate, use security chat with progressive questions:
   - First: "What does this do?"
   - Then: "What could go wrong?"
   - Finally: "How do I exploit this?"

### Integration with Other Tools

- Export Binary Ninja's HLIL and feed to other analysis tools
- Use AI chat results as input for fuzzer target selection
- Generate attack hypotheses for manual exploitation
- Create automated triage pipelines

---

## 🚨 When to Use Each Plugin

| Scenario | Recommended Plugin | Why |
|----------|-------------------|-----|
| Quick overview of unknown binary | `binja_ai_explain.py` | Fast, gives general understanding |
| Looking for specific vuln types | `binja_ai_vulnerability_scanner.py` | Automated bulk scanning |
| Deep analysis of suspicious function | `binja_ai_security_chat.py` | Interactive, can ask follow-ups |
| Confirming a suspected vulnerability | `binja_ai_security_chat.py` | Detailed, can provide exploit scenarios |
| Large binary, need to prioritize | `binja_ai_vulnerability_scanner.py` | Finds high-risk functions first |
| Malware analysis | `binja_ai_security_chat.py` | Can explain obfuscation, anti-analysis |

---

## 📊 Expected Results

### What AI Does Well
✅ Identify common vulnerability patterns  
✅ Explain obfuscated code  
✅ Suggest attack scenarios  
✅ Find hardcoded strings (URLs, IPs, credentials)  
✅ Detect dangerous API usage  
✅ Provide context and explanations  

### What to Verify Manually
⚠️ Exploitability assessment (AI may overstate)  
⚠️ Complex dataflow analysis  
⚠️ Architectural security flaws  
⚠️ Timing/race conditions  
⚠️ Cryptographic implementation bugs  
⚠️ Context-dependent vulns  

---

## 🤝 Sharing with Team

### Package for Distribution

```bash
# Create distribution package
cd binja-ai-toolkit
zip -r binja-ai-toolkit-team.zip extras/ SECURITY_TEAM_GUIDE.md

# Share the zip with your team
# Include installation instructions
```

### Team Onboarding Checklist

- [ ] Install Binary Ninja
- [ ] Install Ollama
- [ ] Pull qwen2.5-coder:7b model
- [ ] Copy binja_ai_security_chat.py to plugins folder
- [ ] Restart Binary Ninja
- [ ] Test on sample binary
- [ ] Read security notes and best practices

---

## 📄 License

Free to use and modify. Share with your team!

---

## 🔗 Resources

- Binary Ninja: https://binary.ninja/
- Ollama: https://ollama.com/
- Ollama Models: https://ollama.com/library
- Binary Ninja API Docs: https://api.binary.ninja/
- Binary Ninja Python API: https://docs.binary.ninja/dev/

---

## 💬 Support

For team-specific setup help or questions, reach out to your team lead or security architect.

---

**Happy hunting! 🎯🔒**

*Built for security teams analyzing IoT firmware, malware, and vulnerable binaries.*

# 🚀 Quick Start: AI Agent Analyzer

## **5-Minute Setup**

---

## **Step 1: Get Claude API Key** (2 minutes)

1. Go to: **https://console.anthropic.com**
2. Sign up (free $5 credit for new users)
3. Click "Get API Keys"
4. Create a new key
5. Copy it (starts with `sk-ant-...`)

---

## **Step 2: Set API Key** (1 minute)

### **macOS/Linux:**
```bash
export ANTHROPIC_API_KEY="sk-ant-your-key-here"
```

**Make it permanent:**
```bash
echo 'export ANTHROPIC_API_KEY="sk-ant-your-key-here"' >> ~/.zshrc
source ~/.zshrc
```

### **Verify:**
```bash
echo $ANTHROPIC_API_KEY
# Should show your key
```

---

## **Step 3: Open Binary Ninja** (30 seconds)

1. Launch Binary Ninja
2. Open any binary (e.g., ConnectEZ firmware)
3. Wait for analysis to complete

---

## **Step 4: Run AI Agent** (30 seconds)

1. Click: **Plugins → AI Agent → Run AI Security Analysis**

2. **THAT'S IT!** The plugin now:
   - ✅ Automatically selects suspicious functions
   - ✅ Automatically calls Claude API
   - ✅ Automatically analyzes each function
   - ✅ Automatically writes findings as comments
   - ✅ Automatically shows summary in log

**NO MANUAL PROMPTING REQUIRED!**

---

## **Step 5: View Results** (1 minute)

### **In the Log Window:**
```
[AI Agent] ✅ Connected to Claude API (Sonnet 4.5)
[AI Agent] Selected 15 high-priority functions from 423 total
[AI Agent] 🤖 Analyzing: sub_3479084 @ 0x3479084
[AI Agent] 🔴 CRITICAL: sub_3479084 - Command injection vuln
[AI Agent] 🤖 Analyzing: handle_login @ 0x2a15c40
[AI Agent] 🟠 HIGH: handle_login - Auth bypass detected
...
[AI Agent] CRITICAL: 2 findings
[AI Agent] HIGH: 3 findings
[AI Agent] MEDIUM: 2 findings
```

### **In Binary Ninja:**
- Click any flagged function
- Read the detailed AI comment
- See:
  - 🔴 Severity
  - Type of vulnerability
  - Detailed explanation
  - Attack vectors
  - Testing steps
  - Recommendations

---

## **Example Output**

### **Function: sub_3479084**

**You click on it in Binary Ninja and see:**

```
🔴 AI SECURITY ANALYSIS - CRITICAL
Risk Level: CRITICAL
Confidence: HIGH
Type: Command Injection

Summary: Unreferenced function executes shell commands from 
environment variable without sanitization.

This function reads DEBUG_CMD environment variable and passes 
it directly to system() via /bin/sh -c. Any attacker controlling 
this environment variable can execute arbitrary commands.

The function is unreferenced (no normal callers) suggesting it 
may be a backdoor or debug interface left in production code.

Attack Vector:
- Set DEBUG_CMD via CGI injection
- Trigger function via hidden entry point
- Execute: whoami; cat /etc/shadow

Recommendation:
1. Trace how this function can be invoked
2. Check if DEBUG_CMD is ever set
3. Test: export DEBUG_CMD='id' and trigger
4. If confirmed, assign CVE

---
🤖 Analyzed by Claude AI Agent (Sonnet 4.5)
```

**ALL AUTOMATIC - NO ASKING CLAUDE CODE!**

---

## **What The User Does:**

1. ✅ Click plugin
2. ✅ Wait
3. ✅ Read results

**That's literally it!**

---

## **What The Plugin Does Automatically:**

1. ✅ Filters 423 functions → 15-20 most suspicious
2. ✅ Extracts function context (decompiled code, callers, callees)
3. ✅ Calls Claude API for each function
4. ✅ Parses AI response
5. ✅ Writes detailed comment to Binary Ninja
6. ✅ Shows summary in log
7. ✅ Color-codes by severity

**ZERO USER INPUT REQUIRED!**

---

## **The Flow:**

```
USER                    PLUGIN                     CLAUDE API
 │                        │                           │
 │  Click "Run"          │                           │
 ├──────────────────────>│                           │
 │                        │                           │
 │                        │  "Analyze function X"     │
 │                        ├──────────────────────────>│
 │                        │                           │
 │                        │  <AI analyzes code>       │
 │                        │                           │
 │                        │  "CRITICAL: Cmd injection"│
 │                        │<──────────────────────────┤
 │                        │                           │
 │                        │  <Write comment>          │
 │                        │                           │
 │  <See results>         │  "Analyze function Y"     │
 │<───────────────────────┤──────────────────────────>│
 │                        │                           │
```

**Everything after "Click Run" is automatic!**

---

## **NO Claude Code Interaction Needed!**

### **You DON'T:**
- ❌ Ask Claude Code to analyze
- ❌ Copy/paste function code
- ❌ Manually prompt for vulnerabilities
- ❌ Request analysis per-function

### **You DO:**
- ✅ Click plugin once
- ✅ Wait for automatic analysis
- ✅ View automatic results

---

## **Testing It Now:**

### **1. Set your API key:**
```bash
export ANTHROPIC_API_KEY="your-key"
```

### **2. Open Binary Ninja with ConnectEZ firmware**

### **3. Click:**
```
Plugins → AI Agent → Run AI Security Analysis
```

### **4. Watch the log:**
```
[AI Agent] 🤖 Analyzing...
[AI Agent] 🔴 CRITICAL: Found command injection
[AI Agent] 🟠 HIGH: Found auth bypass
...
```

### **5. Click on flagged functions to read detailed AI analysis**

**Done! Vulnerabilities automatically found and documented!**

---

## **Cost:**

- Free tier: $5 credit = ~500 functions
- Typical analysis: 15-20 functions = $0.15-0.20
- You can run it ~25 times on the free credit!

---

## **Troubleshooting:**

### **"No API key provided"**
```bash
export ANTHROPIC_API_KEY="sk-ant-..."
```

### **"Missing dependency"**
```bash
pip3 install anthropic --break-system-packages
```

### **Plugin doesn't appear**
- Restart Binary Ninja
- Check: `~/Library/Application Support/Binary Ninja/plugins/`
- Look for: `binja_ai_agent_analyzer.py`

---

## **That's It!**

**The plugin IS fully automatic!**

You click → It finds vulnerabilities → Done!

**No asking Claude Code for anything!**

---

🤖 Built with Claude AI

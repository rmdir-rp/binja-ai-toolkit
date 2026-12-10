# Install Anthropic SDK in Binary Ninja

## **The Problem**

Binary Ninja uses its own embedded Python, so installing with `pip3 install anthropic` from the terminal installs it in your system Python, not Binary Ninja's Python.

---

## **Solution: Install From Within Binary Ninja**

### **Method 1: Use Binary Ninja's Python Console** ⭐ EASIEST

1. **Open Binary Ninja**

2. **Open Python Console**
   - Menu: `View → Python Console`
   - Or press: `Cmd + Shift + P` (on Mac)

3. **Paste this code:**
```python
import subprocess
import sys
print(f"Installing anthropic for: {sys.executable}")
subprocess.check_call([sys.executable, "-m", "pip", "install", "anthropic"])
print("✅ Installation complete!")
```

4. **Press Enter and wait** (~30 seconds)

5. **You should see:**
```
Installing anthropic for: /Applications/Binary Ninja.app/Contents/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python
Collecting anthropic
  Downloading anthropic-2.12.0-py3-none-any.whl (2.6 MB)
...
Successfully installed anthropic-2.12.0
✅ Installation complete!
```

6. **Restart Binary Ninja**

---

### **Method 2: Install Via Terminal (Alternative)**

If Method 1 doesn't work, create an install script:

1. **Create install script:**
```bash
cat > /tmp/install_anthropic.py << 'EOF'
import subprocess
import sys
subprocess.check_call([sys.executable, "-m", "pip", "install", "anthropic"])
EOF
```

2. **Run from Binary Ninja's Python console:**
```python
exec(open('/tmp/install_anthropic.py').read())
```

---

### **Verify Installation**

After installing, verify in Binary Ninja's Python console:

```python
import anthropic
print(f"✅ Anthropic SDK installed: {anthropic.__version__}")
```

Should print:
```
✅ Anthropic SDK installed: 2.12.0
```

---

## **Then Use The Plugin**

Once installed:

1. Restart Binary Ninja
2. Load a binary
3. Click: **Plugins → AI Agent → Run AI Security Analysis**
4. Enter your API key when prompted (or set `ANTHROPIC_API_KEY` environment variable)
5. Watch the AI analyze your binary!

---

## **Troubleshooting**

### **"No module named 'anthropic'" even after install**

Restart Binary Ninja after installation.

### **"Could not find a version that satisfies the requirement"**

Binary Ninja's Python might be too old. Check version:
```python
import sys
print(sys.version)
```

Anthropic requires Python 3.8+.

### **Permission denied**

Try adding `--user` flag:
```python
subprocess.check_call([sys.executable, "-m", "pip", "install", "--user", "anthropic"])
```

---

## **Quick Copy-Paste**

**Just copy this entire block into Binary Ninja's Python console:**

```python
import subprocess
import sys
try:
    print(f"Installing anthropic SDK...")
    print(f"Python: {sys.executable}")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "anthropic"])
    print("✅ Success! Restart Binary Ninja now.")
except Exception as e:
    print(f"❌ Error: {e}")
    print("Try adding --user flag or check permissions")
```

Then restart Binary Ninja.

---

## **After Installation**

The AI Agent plugin will work and you'll see:

```
==================================================================
[Plugin] 🤖 AI Agent Analyzer READY!
[Plugin] 📍 Usage: Plugins → AI Agent → Run AI Security Analysis
[Plugin] 🎯 Uses: Claude Sonnet 4.5 API for real AI reasoning
[Plugin] 💡 THIS IS TRUE AI AGENTIC DEVELOPMENT!
==================================================================
```

Instead of:

```
[AI Agent] Install Anthropic SDK: pip3 install anthropic
```

---

🤖 All set! Your AI agent is ready to analyze binaries!

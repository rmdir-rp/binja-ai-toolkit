"""Binary Ninja plugin: Security researcher AI analysis using local LLM (Ollama).

Install: copy this file into your Binary Ninja plugins folder
(Plugins > Open Plugin Folder), then restart Binary Ninja.
Use: right-click in a function > Plugins > AI Security > Analyze for vulnerabilities.
"""
import json
import urllib.request

from binaryninja import BackgroundTaskThread, PluginCommand, log_error, log_info

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "qwen2.5-coder:7b"   # any model you've pulled with `ollama pull`
MAX_CHARS = 12000            # keep prompts inside the model's context window

PROMPT = """You are a cybersecurity researcher analyzing potentially malicious or vulnerable code.
Below is decompiled HLIL from Binary Ninja. Analyze this function for:

1. **Primary Purpose**: What does this function do?
2. **Security Concerns**: Vulnerabilities (buffer overflows, injection flaws, insecure crypto, race conditions)
3. **Suspicious Behavior**: Backdoors, obfuscation, anti-debugging, network exfiltration, privilege escalation
4. **Exploit Potential**: Attack vectors or weaknesses an adversary could leverage
5. **Recommended Function Name**: Descriptive name based on behavior

Be thorough but concise. Flag anything unusual for deeper investigation.

Function: {name}

{code}
"""


def ask_llm(prompt: str) -> str:
    body = json.dumps({
        "model": MODEL,
        "stream": False,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        OLLAMA_URL, data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=300) as resp:
        return json.load(resp)["message"]["content"]


def get_code(func) -> str:
    hlil = func.hlil
    if hlil is None:
        return ""
    lines = [f"{instr.address:#x}: {instr}" for instr in hlil.instructions]
    return "\n".join(lines)[:MAX_CHARS]


class SecurityAnalysisTask(BackgroundTaskThread):
    """Runs off the UI thread so Binary Ninja stays responsive."""

    def __init__(self, bv, func):
        super().__init__(f"AI Security: analyzing {func.name}", can_cancel=False)
        self.bv = bv
        self.func = func

    def run(self):
        code = get_code(self.func)
        if not code:
            log_error("No HLIL available for this function.")
            return
        try:
            answer = ask_llm(PROMPT.format(name=self.func.name, code=code))
        except Exception as exc:
            log_error(f"LLM request failed: {exc}")
            return
        self.func.comment = f"[AI Security Analysis - VERIFY FINDINGS]\n{answer}"
        log_info(f"Security analysis added to {self.func.name}")


def analyze_security(bv, func):
    SecurityAnalysisTask(bv, func).start()


PluginCommand.register_for_function(
    "AI Security\\Analyze for vulnerabilities",
    "Security researcher AI analysis - find vulnerabilities and suspicious behavior",
    analyze_security,
)

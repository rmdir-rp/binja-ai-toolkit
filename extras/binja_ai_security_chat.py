"""Binary Ninja plugin: Interactive AI Security Researcher Chat

Install: copy this file into your Binary Ninja plugins folder
(Plugins > Open Plugin Folder), then restart Binary Ninja.
Use: right-click in a function > Plugins > AI Security Chat > Ask security question
"""
import json
import urllib.request
from binaryninja import (
    BackgroundTaskThread,
    PluginCommand,
    log_error,
    log_info,
    get_text_line_input,
    interaction,
)

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "qwen2.5-coder:7b"
MAX_CHARS = 12000

SYSTEM_PROMPT = """You are an expert cybersecurity researcher specializing in:
- Binary analysis and reverse engineering
- Vulnerability research and exploit development
- Malware analysis
- IoT and firmware security
- Network protocol analysis

The user is analyzing a function in Binary Ninja. Answer their security questions about the code.
Be specific, technical, and actionable. If you identify vulnerabilities, explain:
1. What the vulnerability is
2. How it could be exploited
3. What the impact would be
4. How to fix or mitigate it"""


def ask_llm(prompt: str, system_prompt: str = SYSTEM_PROMPT) -> str:
    """Ask the LLM a question with system context."""
    body = json.dumps({
        "model": MODEL,
        "stream": False,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt}
        ],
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


class SecurityChatTask(BackgroundTaskThread):
    """Interactive chat with AI security researcher."""

    def __init__(self, bv, func, question):
        super().__init__(f"AI Security Chat", can_cancel=False)
        self.bv = bv
        self.func = func
        self.question = question

    def run(self):
        code = get_code(self.func)
        if not code:
            log_error("No HLIL available for this function")
            return

        # Build the full prompt with context
        full_prompt = f"""Function: {self.func.name}
Address: {self.func.start:#x}

HLIL Code:
{code}

Security Question: {self.question}

Provide a detailed security analysis answering the question."""

        try:
            log_info(f"Asking AI: '{self.question}'")
            answer = ask_llm(full_prompt)

            # Add answer as comment
            existing_comment = self.func.comment or ""
            separator = "\n\n---\n\n" if existing_comment else ""
            self.func.comment = f"{existing_comment}{separator}[AI Security Chat]\nQ: {self.question}\n\nA: {answer}"

            log_info(f"✓ Answer added to {self.func.name} comment")
            log_info(f"Preview: {answer[:200]}...")

        except Exception as exc:
            log_error(f"Chat failed: {exc}")


def security_chat(bv, func):
    """Ask the AI security researcher a question about this function."""
    question = get_text_line_input(
        "Ask the AI security researcher:",
        "AI Security Chat"
    )

    if not question:
        return

    question_text = question.decode().strip()
    if not question_text:
        return

    SecurityChatTask(bv, func, question_text).start()


def quick_vulnerability_check(bv, func):
    """Quick vulnerability assessment."""
    SecurityChatTask(
        bv, func,
        "What vulnerabilities exist in this function? Be specific about exploitability."
    ).start()


def check_for_backdoors(bv, func):
    """Check for backdoors or suspicious behavior."""
    SecurityChatTask(
        bv, func,
        "Is there any backdoor, hidden functionality, or suspicious behavior in this code?"
    ).start()


def check_credentials(bv, func):
    """Check for hardcoded credentials."""
    SecurityChatTask(
        bv, func,
        "Are there any hardcoded passwords, API keys, or credentials in this function?"
    ).start()


def explain_security_impact(bv, func):
    """Explain security impact of this function."""
    SecurityChatTask(
        bv, func,
        "What is the security impact if an attacker controlled the inputs to this function?"
    ).start()


def suggest_exploits(bv, func):
    """Suggest potential exploits."""
    SecurityChatTask(
        bv, func,
        "How could an attacker exploit this function? Provide a concrete attack scenario."
    ).start()


# Register chat command
PluginCommand.register_for_function(
    "AI Security Chat\\Ask custom question...",
    "Ask the AI security researcher anything about this function",
    security_chat,
)

# Register quick actions
PluginCommand.register_for_function(
    "AI Security Chat\\Quick: Find vulnerabilities",
    "Quick vulnerability assessment",
    quick_vulnerability_check,
)

PluginCommand.register_for_function(
    "AI Security Chat\\Quick: Check for backdoors",
    "Look for backdoors or suspicious behavior",
    check_for_backdoors,
)

PluginCommand.register_for_function(
    "AI Security Chat\\Quick: Find hardcoded credentials",
    "Search for hardcoded passwords or API keys",
    check_credentials,
)

PluginCommand.register_for_function(
    "AI Security Chat\\Quick: Security impact analysis",
    "Analyze what happens if attacker controls inputs",
    explain_security_impact,
)

PluginCommand.register_for_function(
    "AI Security Chat\\Quick: Suggest exploits",
    "Generate attack scenarios for this function",
    suggest_exploits,
)

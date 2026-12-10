"""Binary Ninja plugin: explain the current function with a local LLM (Ollama).

Install: copy this file into your Binary Ninja plugins folder
(Plugins > Open Plugin Folder), then restart Binary Ninja.
Use: right-click in a function > Plugins > AI > Explain function.
"""
import json
import urllib.request

from binaryninja import BackgroundTaskThread, PluginCommand, log_error, log_info

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "qwen2.5-coder:7b"   # any model you've pulled with `ollama pull`
MAX_CHARS = 12000            # keep prompts inside the model's context window

PROMPT = """You are helping with reverse engineering. Below is decompiled
HLIL for one function. Explain briefly what it does, suggest a descriptive
function name, and note anything suspicious. If unsure, say so rather than guess.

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


class ExplainTask(BackgroundTaskThread):
    """Runs off the UI thread so Binary Ninja stays responsive."""

    def __init__(self, bv, func):
        super().__init__(f"AI: explaining {func.name}", can_cancel=False)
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
        self.func.comment = f"[AI-generated, verify]\n{answer}"
        log_info(f"AI explanation added to {self.func.name}")


def explain_function(bv, func):
    ExplainTask(bv, func).start()


PluginCommand.register_for_function(
    "AI\\Explain function",
    "Explain the current function with a local LLM",
    explain_function,
)

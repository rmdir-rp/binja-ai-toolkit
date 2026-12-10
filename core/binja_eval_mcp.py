"""MCP bridge to the hardened Binary Ninja eval server (binja_eval_server.py).

Lets an AI assistant run Python inside a *live* Binary Ninja session
(GUI or headless) where `bv` is the open BinaryView.

Requirements: pip install "mcp[cli]"
Run (stdio):  python binja_eval_mcp.py
Never print to stdout here: stdout carries the MCP protocol.

Works with the original eval server as is. Auth is optional: if
BINJA_EVAL_TOKEN or a token file (~/.binja_eval_token, or
BINJA_EVAL_TOKEN_FILE) exists, it is sent as X-Eval-Token, which only
matters for a server that requires one.

WARNING: eval_python executes arbitrary Python as your user, and can modify
the database, read files, or run commands. Keep per-call approval ON in your
MCP client and review the code before approving.
"""
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("binja-eval")

BASE_PORT = 31337
PORT_RANGE = 100  # the server picks the next free port in this range
TOKEN_PATH = Path(os.environ.get("BINJA_EVAL_TOKEN_FILE",
                                 Path.home() / ".binja_eval_token"))


def _token():
    """Optional: only used if a token is configured."""
    env = os.environ.get("BINJA_EVAL_TOKEN")
    if env:
        return env
    if TOKEN_PATH.exists():
        return TOKEN_PATH.read_text().strip()
    return None


def _request(port, path, payload=None, timeout=120):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    token = _token()
    if token:
        headers["X-Eval-Token"] = token
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        method="POST" if data is not None else "GET",
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        return {"success": False, "error": f"HTTP {exc.code}: {exc.reason}"}
    except urllib.error.URLError as exc:
        return {"success": False,
                "error": f"Cannot reach eval server on port {port}: {exc.reason}"}


@mcp.tool()
def list_eval_servers() -> list:
    """Find running eval servers (one per open binary, ports 31337-31436)
    and report which binary each one has open."""
    found = []
    for port in range(BASE_PORT, BASE_PORT + PORT_RANGE):
        info = _request(port, "/health", timeout=0.5)
        if info.get("status") == "ok":
            found.append({"port": port, "binary": info.get("binary"),
                          "functions": info.get("functions")})
    return found


@mcp.tool()
def eval_python(code: str, port: int = BASE_PORT) -> dict:
    """Run Python inside the live Binary Ninja session on the given port.
    `bv` is the open BinaryView and `binaryninja` is imported. Like a REPL,
    the value of the last expression is returned (or `result` if the last
    statement isn't an expression); print() output is captured.
    This can change the database and run arbitrary code: prefer read-only
    queries and explain what the code does before running it."""
    return _request(port, "/eval", {"code": code})


@mcp.tool()
def list_checks(port: int = BASE_PORT) -> dict:
    """List the analysis checks the eval server offers (name_vs_behavior,
    prototype_mismatches, unsafe_api_callers, suspicious_strings, ...)."""
    return _request(port, "/checks")


@mcp.tool()
def run_check(name: str = "all", limit: int = 50, args: dict | None = None,
              port: int = BASE_PORT) -> dict:
    """Run one analysis check, or name='all' for a summary of every check.
    Results are CANDIDATES from heuristics: verify each one (for example by
    reading the function with eval_python) before calling it a real finding.
    `limit` caps findings per check; `args` passes check options such as
    {"min_blocks": 60} for complex_functions. Large binaries can take
    minutes, and the eval server is busy until the check finishes."""
    return _request(port, "/check",
                    {"name": name, "limit": limit, "args": args or {}},
                    timeout=900)


if __name__ == "__main__":
    mcp.run()

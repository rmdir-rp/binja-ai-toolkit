# ---------------------------------------------------------------------------
# Analysis checks, forwarded to binja_eval_server.py (separate port, 31337+).
#
# PASTE this block into the bridge file, just above the
#     if __name__ == "__main__":
# line. It reuses the `requests` import and the `mcp` object already there.
#
# Both servers must have the same binary open. Use list_eval_servers to see
# which binary each eval-server port has, and select_binary for the 9009 side.
# ---------------------------------------------------------------------------
EVAL_BASE_PORT = 31337


def _eval_call(port: int, path: str, payload: dict | None = None, timeout: float = 900):
    """GET (no payload) or POST JSON to the eval server; always returns a dict."""
    url = f"http://127.0.0.1:{port}{path}"
    try:
        if payload is None:
            response = requests.get(url, timeout=timeout)
        else:
            response = requests.post(url, json=payload, timeout=timeout)
        return response.json()
    except Exception as e:
        return {
            "success": False,
            "error": f"Eval server request failed on port {port}: {e!s}",
        }


@mcp.tool()
def list_eval_servers() -> list:
    """
    Find running eval servers (one per open binary, ports 31337-31436) and
    report which binary each has open. Use the port with the check tools.
    """
    found = []
    for port in range(EVAL_BASE_PORT, EVAL_BASE_PORT + 100):
        info = _eval_call(port, "/health", timeout=0.5)
        if info.get("status") == "ok":
            found.append(
                {"port": port, "binary": info.get("binary"), "functions": info.get("functions")}
            )
    return found


@mcp.tool()
def list_checks(port: int = EVAL_BASE_PORT) -> dict:
    """
    List the analysis checks available (name_vs_behavior, prototype_mismatches,
    unsafe_api_callers, suspicious_strings, unused_imports, ...).
    """
    return _eval_call(port, "/checks", timeout=10)


@mcp.tool()
def run_check(
    name: str = "all", limit: int = 50, args: dict | None = None, port: int = EVAL_BASE_PORT
) -> dict:
    """
    Run one analysis check, or name='all' for a summary of every check.
    Results are CANDIDATES from heuristics: verify each one (for example with
    decompile_function or get_xrefs_to) before calling it a real finding.
    `limit` caps findings per check; `args` passes options such as
    {"min_blocks": 60} for complex_functions. Large binaries can take minutes.
    """
    return _eval_call(port, "/check", {"name": name, "limit": limit, "args": args or {}})

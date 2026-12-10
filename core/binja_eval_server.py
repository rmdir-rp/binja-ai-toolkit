#!/usr/bin/env python3
"""Binary Ninja Python Eval HTTP Server.

Can be used as:
  1. Binary Ninja plugin: Copy to plugins folder, use Plugins menu
  2. Headless server: python binja_eval_server.py <binary> [--port PORT]

Endpoints:
  POST /eval    {"code": "<python>"}                         (original)
  GET  /health                                               (original)
  GET  /checks                          list available analysis checks
  POST /check   {"name": "all" | "<check>", "limit": 50, "args": {...}}

Checks return CANDIDATES to verify, not verdicts: they are heuristics and
will produce false positives. The server handles one request at a time, so a
long check blocks /eval until it finishes.
"""
import io
import re
import sys
import json
import time
import hashlib
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler

SERVER_PORT = 31337
_servers = {}  # bv_id -> (server_instance, server_thread, port, filename)
_headless = False


def _log(msg):
    """Log message to appropriate output."""
    if _headless:
        print(msg)
    else:
        from binaryninja import log_info
        log_info(msg)


def _log_error(msg):
    """Log error to appropriate output."""
    if _headless:
        print(msg, file=sys.stderr)
    else:
        from binaryninja import log_error
        log_error(msg)


def _eval_code(code, globals_dict):
    """Evaluate code like a REPL - return last expression's value."""
    import ast

    try:
        tree = ast.parse(code)
    except SyntaxError:
        raise

    if not tree.body:
        return None

    # If last statement is an expression, eval it separately
    if isinstance(tree.body[-1], ast.Expr):
        last_expr = tree.body.pop()
        if tree.body:
            exec(compile(tree, "<eval>", "exec"), globals_dict)
        return eval(compile(ast.Expression(last_expr.value), "<eval>", "eval"), globals_dict)
    else:
        # No trailing expression - exec all and return 'result' if set
        exec(compile(tree, "<eval>", "exec"), globals_dict)
        return globals_dict.get("result")


# ===========================================================================
# Analysis checks (added)
# Each check takes the BinaryView plus optional keyword args and returns a
# list of findings, or a dict with a "findings" list and/or a "summary".
# ===========================================================================

AUTO_NAME = re.compile(r"^(j_)?(sub|data|nullsub|thunk)_[0-9a-fA-F]+$")

# Capability inferred from what a function actually calls.
CAPS = {
    "network": ["socket", "connect", "send", "recv", "wsa", "internet",
                "http", "gethostby", "getaddrinfo", "urldownload"],
    "process": ["createprocess", "shellexecute", "winexec", "system",
                "execve", "fork", "createremotethread", "virtualalloc",
                "writeprocessmemory", "loadlibrary", "dlopen"],
    "crypto": ["crypt", "aes", "rc4", "sha", "md5", "bcrypt", "ssl",
               "tls", "evp_"],
    "file": ["fopen", "createfile", "readfile", "writefile", "unlink",
             "deletefile", "fwrite", "fread"],
    "registry": ["regopen", "regset", "regcreate", "regquery"],
}

# What a function's *name* claims it does.
NAME_HINTS = {
    "network": ["send", "recv", "connect", "socket", "http", "download",
                "upload", "beacon"],
    "process": ["exec", "spawn", "inject", "shell", "launch"],
    "crypto": ["crypt", "encrypt", "decrypt", "hash", "aes", "rc4", "sha",
               "md5", "cipher"],
    "file": ["file", "read", "write", "save", "delete"],
    "registry": ["reg", "registry"],
}
RISKY = {"network", "process", "registry", "crypto"}

# Classic risky C/WinAPI functions, for audit triage of code you own or are
# authorized to review. A hit means "look here", not "vulnerable".
UNSAFE_APIS = {
    "gets": "unbounded_input", "strcpy": "unbounded_copy",
    "strcat": "unbounded_copy", "sprintf": "unbounded_format",
    "vsprintf": "unbounded_format", "wcscpy": "unbounded_copy",
    "wcscat": "unbounded_copy", "lstrcpy": "unbounded_copy",
    "lstrcpya": "unbounded_copy", "lstrcpyw": "unbounded_copy",
    "lstrcat": "unbounded_copy", "lstrcata": "unbounded_copy",
    "lstrcatw": "unbounded_copy", "stpcpy": "unbounded_copy",
    "scanf": "unbounded_scan", "sscanf": "unbounded_scan",
    "fscanf": "unbounded_scan", "strncpy": "bounded_but_error_prone",
    "strncat": "bounded_but_error_prone", "mktemp": "insecure_temp_file",
    "tmpnam": "insecure_temp_file", "tempnam": "insecure_temp_file",
    "system": "command_execution", "popen": "command_execution",
    "alloca": "stack_allocation",
}

STRING_PATTERNS = [
    ("url", re.compile(r"https?://\S+", re.I)),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("windows_path", re.compile(r"\b[A-Za-z]:\\\S+")),
    ("registry", re.compile(r"HKEY_|\\SOFTWARE\\|\\CurrentVersion\\Run", re.I)),
    ("shell_command", re.compile(
        r"cmd\.exe|powershell|/bin/(?:ba)?sh|\bwget\b|\bcurl\b", re.I)),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")),
    ("base64_blob", re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")),
]


def _norm(name):
    """Normalize an API name: strip j_/__imp_ prefixes, @plt, @N, underscores."""
    n = name.lower()
    for prefix in ("j_", "__imp_", "_imp_", "imp_"):
        if n.startswith(prefix):
            n = n[len(prefix):]
    n = re.sub(r"(@plt|@got|@\d+)$", "", n)
    return n.lstrip("_")


def _callee_names(func):
    return sorted({c.name for c in func.callees})


def _string_map(bv):
    """function start address -> strings it references."""
    mapping = {}
    for s in bv.strings:
        for ref in bv.get_code_refs(s.start):
            if ref.function is not None:
                mapping.setdefault(ref.function.start, []).append(s.value)
    return mapping


def _capabilities(callee_names):
    low = [n.lower() for n in callee_names]
    return {
        cap for cap, needles in CAPS.items()
        if any(n in name for name in low for n in needles)
    }


def _declared(name):
    tokens = [t.lower() for t in
              re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name)]
    return {
        cat for cat, hints in NAME_HINTS.items()
        if any(tok.startswith(h) for tok in tokens for h in hints)
    }


def _calls(func):
    """Yield MLIL call instructions of a function."""
    mlil = func.mlil
    if mlil is None:
        return
    for ins in mlil.instructions:
        if ins.operation.name in ("MLIL_CALL", "MLIL_TAILCALL"):
            yield ins


def _call_target_name(bv, ins):
    """Name of a direct call target (function or import symbol), else None."""
    dest = ins.dest
    if dest.operation.name in ("MLIL_CONST_PTR", "MLIL_IMPORT"):
        addr = dest.constant
        fn = bv.get_function_at(addr)
        if fn is not None:
            return fn.name
        sym = bv.get_symbol_at(addr)
        if sym is not None:
            return sym.name
    return None


def check_name_vs_behavior(bv, **_):
    """Named functions whose name disagrees with the APIs they call."""
    strings = _string_map(bv)
    results = []
    for func in bv.functions:
        if AUTO_NAME.match(func.name):
            continue
        callees = _callee_names(func)
        caps = _capabilities(callees)
        declared = _declared(func.name)
        missing = sorted(c for c in declared if c not in caps) if callees else []
        undeclared = sorted((caps & RISKY) - declared)
        if missing or undeclared:
            results.append({
                "function": func.name,
                "address": hex(func.start),
                "name_claims": sorted(declared),
                "name_claims_but_no_matching_calls": missing,
                "uses_but_name_omits": undeclared,
                "callees": callees[:30],
                "strings": strings.get(func.start, [])[:10],
            })
    return results


def check_prototype_mismatches(bv, **_):
    """Call sites passing a different arg count than the callee's prototype."""
    results = []
    for func in bv.functions:
        for ins in _calls(func):
            if ins.dest.operation.name != "MLIL_CONST_PTR":
                continue
            callee = bv.get_function_at(ins.dest.constant)
            if callee is None:
                continue
            varargs = callee.type.has_variable_arguments
            if getattr(varargs, "value", varargs):
                continue
            expected = len(callee.type.parameters)
            actual = len(ins.params)
            if expected != actual:
                results.append({
                    "caller": func.name,
                    "call_site": hex(ins.address),
                    "callee": callee.name,
                    "declared_params": expected,
                    "args_passed": actual,
                })
    return results


def check_unreferenced_functions(bv, **_):
    """Functions nothing calls or points to: dead code or missed references."""
    entry = bv.entry_function
    out = []
    for f in bv.functions:
        if entry is not None and f.start == entry.start:
            continue
        if getattr(f, "is_thunk", False) or f.callers:
            continue
        if list(bv.get_code_refs(f.start)) or list(bv.get_data_refs(f.start)):
            continue
        out.append({"function": f.name, "address": hex(f.start),
                    "size": int(f.total_bytes),
                    "user_named": not AUTO_NAME.match(f.name)})
    return sorted(out, key=lambda x: -x["size"])


def check_indirect_calls(bv, min_count=1, **_):
    """Functions with calls through computed targets (function pointers,
    vtables, unresolved jump tables): where analysis may be incomplete."""
    out = []
    for f in bv.functions:
        sites = [hex(ins.address) for ins in _calls(f)
                 if ins.dest.operation.name not in ("MLIL_CONST_PTR",
                                                    "MLIL_IMPORT")]
        if len(sites) >= min_count:
            out.append({"function": f.name, "address": hex(f.start),
                        "indirect_calls": len(sites), "sites": sites[:10]})
    return sorted(out, key=lambda x: -x["indirect_calls"])


def check_unsafe_api_callers(bv, **_):
    """Callers of classic risky C/WinAPI functions (strcpy, gets, sprintf,
    system, ...). Audit triage: a hit means 'review', not 'vulnerable'."""
    out = []
    for f in bv.functions:
        hits = {}
        for ins in _calls(f):
            target = _call_target_name(bv, ins)
            if target and _norm(target) in UNSAFE_APIS:
                hits.setdefault(_norm(target), []).append(hex(ins.address))
        for api, sites in hits.items():
            out.append({"function": f.name, "address": hex(f.start),
                        "api": api, "category": UNSAFE_APIS[api],
                        "call_sites": sites[:10]})
    return out


def check_suspicious_strings(bv, **_):
    """Strings that look like URLs, IPs, paths, registry keys, shell
    commands, emails, or long base64 blobs, with the functions using them."""
    out = []
    for s in bv.strings:
        value = s.value
        if len(value) < 4:
            continue
        for category, pattern in STRING_PATTERNS:
            if pattern.search(value):
                users = sorted({r.function.name
                                for r in bv.get_code_refs(s.start)
                                if r.function is not None})
                out.append({"string": value[:120], "category": category,
                            "address": hex(s.start),
                            "referenced_by": users[:5]})
                break
    return out


def check_unused_imports(bv, **_):
    """Imported symbols with no references: dead imports, or dynamic use
    that static analysis missed (e.g. resolved via GetProcAddress)."""
    from binaryninja import SymbolType
    seen, out = set(), []
    for sym_type in (SymbolType.ImportedFunctionSymbol,
                     SymbolType.ImportAddressSymbol):
        for sym in bv.get_symbols_of_type(sym_type):
            if sym.name in seen:
                continue
            refs = (list(bv.get_code_refs(sym.address))
                    + list(bv.get_data_refs(sym.address)))
            if not refs:
                seen.add(sym.name)
                out.append({"import": sym.name, "address": hex(sym.address),
                            "type": sym_type.name})
    return out


def check_complex_functions(bv, min_blocks=40, **_):
    """Large or branchy functions worth manual attention (parsers, state
    machines, dispatchers, obfuscated code). Sorted by cyclomatic complexity."""
    out = []
    for f in bv.functions:
        blocks = list(f.basic_blocks)
        if len(blocks) < min_blocks:
            continue
        edges = sum(len(b.outgoing_edges) for b in blocks)
        out.append({"function": f.name, "address": hex(f.start),
                    "blocks": len(blocks),
                    "cyclomatic": edges - len(blocks) + 2,
                    "size": int(f.total_bytes), "callees": len(f.callees)})
    return sorted(out, key=lambda x: -x["cyclomatic"])


def check_duplicate_functions(bv, min_instructions=8, **_):
    """Groups of functions with identical IL but different names: copy-paste
    code, statically linked library duplicates, or inconsistent naming."""
    groups = {}
    for f in bv.functions:
        il = f.mlil or f.llil
        if il is None:
            continue
        ops = [i.operation.name for i in il.instructions]
        if len(ops) < min_instructions:
            continue
        digest = hashlib.sha1(",".join(ops).encode()).hexdigest()
        groups.setdefault(digest, []).append(f)
    out = []
    for funcs in groups.values():
        if len(funcs) > 1:
            out.append({"count": len(funcs),
                        "functions": [{"name": f.name,
                                       "address": hex(f.start)}
                                      for f in funcs[:10]]})
    return sorted(out, key=lambda x: -x["count"])


def check_naming_coverage(bv, **_):
    """How much of the database still has auto-generated names."""
    total = named = 0
    for f in bv.functions:
        total += 1
        if not AUTO_NAME.match(f.name):
            named += 1
    pct = round(100.0 * named / total, 1) if total else 0.0
    return {"summary": {"functions": total, "user_or_symbol_named": named,
                        "auto_named": total - named, "named_percent": pct}}


CHECKS = {
    "name_vs_behavior": check_name_vs_behavior,
    "prototype_mismatches": check_prototype_mismatches,
    "unreferenced_functions": check_unreferenced_functions,
    "indirect_calls": check_indirect_calls,
    "unsafe_api_callers": check_unsafe_api_callers,
    "suspicious_strings": check_suspicious_strings,
    "unused_imports": check_unused_imports,
    "complex_functions": check_complex_functions,
    "duplicate_functions": check_duplicate_functions,
    "naming_coverage": check_naming_coverage,
}


def list_checks():
    return [{"name": name,
             "description": (fn.__doc__ or "").strip().split("\n\n")[0]
             .replace("\n", " ")}
            for name, fn in CHECKS.items()]


def run_check(bv, name, limit=50, args=None):
    """Run one check; cap the findings at `limit` and report totals."""
    fn = CHECKS.get(name)
    if fn is None:
        raise KeyError(f"Unknown check {name!r}. Available: {sorted(CHECKS)}")
    started = time.time()
    res = fn(bv, **(args or {}))
    if isinstance(res, list):
        res = {"findings": res}
    out = dict(res)
    findings = res.get("findings")
    if findings is not None:
        out["total"] = len(findings)
        out["findings"] = findings[:limit]
        out["truncated"] = len(findings) > limit
    out["check"] = name
    out["elapsed_s"] = round(time.time() - started, 2)
    return out


def run_all(bv, limit=10):
    """Run every check; one failing check never stops the others."""
    results = {}
    for name in CHECKS:
        try:
            results[name] = run_check(bv, name, limit)
        except Exception as e:
            results[name] = {"error": f"{type(e).__name__}: {e}"}
    return results


def _send_json(handler, obj, status=200):
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.end_headers()
    handler.wfile.write(json.dumps(obj).encode("utf-8"))


# ===========================================================================
# HTTP server
# ===========================================================================

def make_handler(bv):
    """Create a handler class bound to a specific BinaryView."""
    class EvalHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            _log(f"[EvalServer] {args[0]}")

        def _handle_check(self):
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            try:
                data = json.loads(body or "{}")
            except json.JSONDecodeError:
                _send_json(self, {"success": False,
                                  "error": "Body must be JSON"}, 400)
                return
            name = data.get("name", "all")
            try:
                if name == "all":
                    result = run_all(bv, int(data.get("limit", 10)))
                else:
                    result = run_check(bv, name, int(data.get("limit", 50)),
                                       data.get("args"))
                _send_json(self, {"success": True, "result": result})
            except Exception as e:
                _send_json(self, {"success": False,
                                  "error": f"{type(e).__name__}: {e}"})

        def do_POST(self):
            if self.path == "/check":
                self._handle_check()
                return
            if self.path != "/eval":
                self.send_error(404, "Not Found")
                return

            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")

            try:
                data = json.loads(body)
                code = data.get("code", "")
            except json.JSONDecodeError:
                code = body

            import binaryninja
            stdout_buf = io.StringIO()
            exec_globals = {
                "bv": bv,
                "binaryninja": binaryninja,
                "print": lambda *args, **kwargs: print(*args, **{**kwargs, "file": stdout_buf}),
            }

            try:
                result = _eval_code(code, exec_globals)
                output = stdout_buf.getvalue() + repr(result)
                response = {"success": True, "result": output}
            except Exception as e:
                output = stdout_buf.getvalue() + str(e)
                response = {"success": False, "error": output}

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(response).encode("utf-8"))

        def do_GET(self):
            if self.path == "/health":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                response = {
                    "status": "ok",
                    "binary": bv.file.filename if bv else None,
                    "functions": len(list(bv.functions)) if bv else 0,
                }
                self.wfile.write(json.dumps(response).encode("utf-8"))
            elif self.path == "/checks":
                _send_json(self, {"checks": list_checks()})
            else:
                self.send_error(404, "Not Found")
    return EvalHandler


def _get_bv_key(bv):
    """Get a hashable key for a BinaryView."""
    return id(bv)


def _find_free_port(start_port):
    """Find a free port starting from start_port."""
    import socket
    port = start_port
    while port < start_port + 100:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", port))
                return port
        except OSError:
            port += 1
    return None


def get_server_for_bv(bv):
    """Get server info (server, thread, port) for a BinaryView, or None if not running."""
    if bv is None:
        return None
    info = _servers.get(_get_bv_key(bv))
    if info:
        return info[:3]  # Return (server, thread, port) without filename
    return None


def start_server(bv, port=None):
    """Start the eval server with given BinaryView."""
    if bv is None:
        _log_error("[EvalServer] No BinaryView provided")
        return

    key = _get_bv_key(bv)
    if key in _servers:
        _, _, existing_port = _servers[key]
        _log(f"[EvalServer] Server already running on port {existing_port}")
        return

    # Find a free port
    if port is None:
        port = _find_free_port(SERVER_PORT)
    if port is None:
        _log_error("[EvalServer] No free port found")
        return

    try:
        server = HTTPServer(("127.0.0.1", port), make_handler(bv))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        filename = bv.file.filename if bv.file else None
        _servers[key] = (server, thread, port, filename)
        _log(f"[EvalServer] Started on http://127.0.0.1:{port}")
        _log("[EvalServer] POST /eval with JSON {\"code\": \"<python>\"} to evaluate")
        _log("[EvalServer] GET /checks lists analysis checks; POST /check runs them")
    except Exception as e:
        _log_error(f"[EvalServer] Failed to start: {e}")


def stop_server(bv=None):
    """Stop the eval server for given BinaryView."""
    if bv is None:
        _log("[EvalServer] No BinaryView provided")
        return

    key = _get_bv_key(bv)
    if key not in _servers:
        _log("[EvalServer] Server not running for this view")
        return

    server, thread, port, _ = _servers.pop(key)
    server.shutdown()
    _log(f"[EvalServer] Server stopped (port {port})")


def _run_headless():
    """Run as standalone headless server."""
    global _headless
    _headless = True

    import argparse
    import binaryninja

    parser = argparse.ArgumentParser(description="Headless Binary Ninja eval server")
    parser.add_argument("binary", help="Path to binary file to analyze")
    parser.add_argument("-p", "--port", type=int, default=SERVER_PORT, help="Server port")
    parser.add_argument("--no-wait", action="store_true", help="Don't wait for full analysis")
    args = parser.parse_args()

    print(f"[*] Loading {args.binary}...")
    bv = binaryninja.load(args.binary)

    if bv is None:
        print(f"[!] Failed to load binary: {args.binary}", file=sys.stderr)
        sys.exit(1)

    if not args.no_wait:
        print("[*] Waiting for analysis to complete...")
        bv.update_analysis_and_wait()

    print(f"[+] Analysis complete: {len(list(bv.functions))} functions found")

    start_server(bv, args.port)
    print("[*] Press Ctrl+C to stop")

    try:
        server_info = get_server_for_bv(bv)
        if server_info:
            server_info[1].join()  # join the thread
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")
        stop_server(bv)


# Plugin registration (only when loaded as plugin, not as script)
if __name__ != "__main__":
    from binaryninja import PluginCommand

    PluginCommand.register(
        "Eval Server\\Start Server",
        "Start the Python eval HTTP server",
        start_server
    )

    PluginCommand.register(
        "Eval Server\\Stop Server",
        "Stop the Python eval HTTP server",
        stop_server
    )

    # Status bar indicator
    _status_btn = None

    def _get_current_bv():
        """Get the current BinaryView from UI context."""
        from binaryninjaui import UIContext
        ctx = UIContext.activeContext()
        if not ctx:
            ctxs = UIContext.allContexts()
            ctx = ctxs[0] if ctxs else None
        if not ctx:
            return None
        vf = ctx.getCurrentViewFrame()
        if not vf:
            return None
        return vf.getCurrentBinaryView()

    def _toggle_from_status_bar():
        """Toggle server from status bar click."""
        bv = _get_current_bv()
        if bv is None:
            return
        server_info = get_server_for_bv(bv)
        if server_info is None:
            start_server(bv)
        else:
            stop_server(bv)
        _update_status_bar(bv)

    def _update_status_bar(bv):
        """Update the status bar button for current bv."""
        def do_update():
            if _status_btn is None:
                return
            server_info = get_server_for_bv(bv)
            if server_info is None:
                _status_btn.setText("Eval: OFF")
                _status_btn.setStyleSheet("")
            else:
                _, _, port = server_info
                _status_btn.setText(f"Eval: :{port}")
                _status_btn.setStyleSheet("color: #6a6;")
        import binaryninja
        binaryninja.execute_on_main_thread(do_update)

    def _init_status_bar():
        """Initialize the status bar widget."""
        global _status_btn
        from binaryninjaui import UIContext
        from PySide6.QtWidgets import QToolButton
        ctx = UIContext.allContexts()
        if not ctx:
            return
        mw = ctx[0].mainWindow()
        if not mw:
            return
        sb = mw.statusBar()
        _status_btn = QToolButton()
        _status_btn.setText("Eval: OFF")
        _status_btn.setAutoRaise(True)
        _status_btn.setObjectName("eval_server_status")
        _status_btn.clicked.connect(_toggle_from_status_bar)
        sb.addPermanentWidget(_status_btn)

    # View change notification to update status bar
    from binaryninjaui import UIContext, UIContextNotification

    class EvalServerNotification(UIContextNotification):
        def OnViewChange(self, context, frame, type):
            bv = _get_current_bv()
            _update_status_bar(bv)

        def OnBeforeCloseFile(self, context, file, frame):
            # Stop server for the view being closed
            if frame:
                bv = frame.getCurrentBinaryView()
                if bv:
                    key = _get_bv_key(bv)
                    if key in _servers:
                        server, thread, port, filename = _servers.pop(key)
                        threading.Thread(target=server.shutdown, daemon=True).start()
                        _log(f"[EvalServer] Server stopped (file closed, port {port})")
            _update_status_bar(_get_current_bv())
            return True  # Allow close to proceed

    _notification = EvalServerNotification()
    UIContext.registerNotification(_notification)

    # Initialize status bar on main thread
    import binaryninja
    binaryninja.execute_on_main_thread(_init_status_bar)

else:
    _run_headless()

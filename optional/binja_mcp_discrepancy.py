"""Binary Ninja MCP server with discrepancy-finding tools (headless, stdio).

Requirements:
  - Binary Ninja with a license that allows headless use
  - Binary Ninja's Python API on your path
    (run scripts/install_api.py from the Binary Ninja install folder)
  - pip install "mcp[cli]"

Run:  python binja_mcp_discrepancy.py
Never print to stdout in this file: stdout carries the MCP protocol.

Design: tools return evidence and *candidates*. The calling model (and you)
decide what is a real discrepancy. Heuristics here produce false positives.
"""
import hashlib
import re

import binaryninja
from binaryninja import MediumLevelILOperation
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("binja-discrepancy")

_views = {}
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


# ---------- helpers ----------

def _bv(path):
    if path not in _views:
        view = binaryninja.load(path)
        if view is None:
            raise ValueError(f"Could not load {path}")
        _views[path] = view
    return _views[path]


def _find_function(bv, ref):
    ref = ref.strip()
    if ref.lower().startswith("0x"):
        addr = int(ref, 16)
        found = bv.get_function_at(addr)
        if found is None:
            containing = bv.get_functions_containing(addr)
            found = containing[0] if containing else None
    else:
        matches = bv.get_functions_by_name(ref)
        found = matches[0] if matches else None
    if found is None:
        raise ValueError(f"No function matching {ref!r}")
    return found


def _hlil_text(func, limit=12000):
    hlil = func.hlil
    if hlil is None:
        return ""
    lines = [f"{i.address:#x}: {i}" for i in hlil.instructions]
    return "\n".join(lines)[:limit]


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


def _fingerprint(func):
    il = func.mlil or func.llil
    ops = [i.operation.name for i in il.instructions] if il else []
    digest = hashlib.sha1(",".join(ops).encode()).hexdigest()
    return {
        "hash": digest,
        "blocks": len(func.basic_blocks),
        "size": int(func.total_bytes),
        "callees": set(_callee_names(func)),
    }


# ---------- basic tools ----------

@mcp.tool()
def open_binary(path: str) -> dict:
    """Load a binary (or .bndb) and return a short summary."""
    bv = _bv(path)
    return {
        "path": path,
        "arch": bv.arch.name if bv.arch else None,
        "platform": str(bv.platform),
        "functions": len(bv.functions),
        "strings": len(bv.strings),
    }


@mcp.tool()
def list_functions(path: str, offset: int = 0, limit: int = 100,
                   named_only: bool = False) -> list:
    """List functions (name, address, size). Use offset/limit to page."""
    funcs = list(_bv(path).functions)
    if named_only:
        funcs = [f for f in funcs if not AUTO_NAME.match(f.name)]
    return [{"name": f.name, "address": hex(f.start),
             "size": int(f.total_bytes)}
            for f in funcs[offset:offset + limit]]


@mcp.tool()
def get_function(path: str, function: str) -> dict:
    """Evidence bundle for one function (name or 0xADDR): HLIL, callees,
    callers, referenced strings, comment. Compare this against any claim,
    name, or documentation to look for discrepancies."""
    bv = _bv(path)
    func = _find_function(bv, function)
    return {
        "name": func.name,
        "address": hex(func.start),
        "prototype": str(func.type),
        "comment": func.comment,
        "callees": _callee_names(func),
        "callers": sorted({c.name for c in func.callers}),
        "strings": _string_map(bv).get(func.start, [])[:50],
        "hlil": _hlil_text(func),
    }


@mcp.tool()
def rename_function(path: str, function: str, new_name: str) -> str:
    """Rename a function in the in-memory database (call save_database to keep)."""
    func = _find_function(_bv(path), function)
    old = func.name
    func.name = new_name
    return f"{old} -> {new_name}"


@mcp.tool()
def set_comment(path: str, function: str, comment: str) -> str:
    """Set a function comment (call save_database to keep)."""
    _find_function(_bv(path), function).comment = comment
    return "ok"


@mcp.tool()
def save_database(path: str) -> str:
    """Save analysis, renames, and comments to <path>.bndb."""
    out = path + ".bndb"
    _bv(path).create_database(out)
    return out


# ---------- discrepancy tools ----------

@mcp.tool()
def name_vs_behavior(path: str, limit: int = 50) -> list:
    """Find user-named functions whose name disagrees with what they call.

    Flags (a) name claims a capability (e.g. 'encrypt') but no matching
    calls exist, and (b) function uses a risky capability (network, process,
    registry, crypto) its name never mentions. Heuristic: verify each hit
    with get_function. Inline implementations (e.g. hand-rolled crypto)
    legitimately trigger (a)."""
    bv = _bv(path)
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
    return results[:limit]


@mcp.tool()
def prototype_mismatches(path: str, limit: int = 100) -> list:
    """Find call sites passing a different number of arguments than the
    callee's declared prototype (ignores variadic functions). Often points
    to wrong prototypes, misidentified functions, or analysis errors."""
    bv = _bv(path)
    results = []
    for func in bv.functions:
        mlil = func.mlil
        if mlil is None:
            continue
        for instr in mlil.instructions:
            if instr.operation not in (MediumLevelILOperation.MLIL_CALL,
                                       MediumLevelILOperation.MLIL_TAILCALL):
                continue
            dest = instr.dest
            if dest.operation != MediumLevelILOperation.MLIL_CONST_PTR:
                continue
            callee = bv.get_function_at(dest.constant)
            if callee is None or callee.type.has_variable_arguments.value:
                continue
            expected = len(callee.type.parameters)
            actual = len(instr.params)
            if expected != actual:
                results.append({
                    "caller": func.name,
                    "call_site": hex(instr.address),
                    "callee": callee.name,
                    "declared_params": expected,
                    "args_passed": actual,
                })
                if len(results) >= limit:
                    return results
    return results


@mcp.tool()
def diff_binaries(path_a: str, path_b: str, limit: int = 50) -> dict:
    """Compare two versions of a binary. Matches functions by user-assigned
    name, then by identical IL fingerprint for unnamed ones, and reports
    added, removed, and modified functions (size, block count, callee
    changes). Useful for patch diffing and spotting unexpected changes."""
    bva, bvb = _bv(path_a), _bv(path_b)
    fa = {f.name: f for f in bva.functions if not AUTO_NAME.match(f.name)}
    fb = {f.name: f for f in bvb.functions if not AUTO_NAME.match(f.name)}

    pairs = [(fa[n], fb[n]) for n in fa if n in fb]
    removed = [n for n in fa if n not in fb]
    added = [n for n in fb if n not in fa]

    # Fuzzy match unnamed functions by exact IL fingerprint (unique only).
    def unnamed(view):
        buckets = {}
        for f in view.functions:
            if AUTO_NAME.match(f.name):
                buckets.setdefault(_fingerprint(f)["hash"], []).append(f)
        return buckets

    ua, ub = unnamed(bva), unnamed(bvb)
    unmatched_a = unmatched_b = 0
    for h, lst in ua.items():
        if h in ub and len(lst) == 1 and len(ub[h]) == 1:
            continue  # identical unnamed function, no discrepancy
        unmatched_a += len(lst)
    for h, lst in ub.items():
        if not (h in ua and len(lst) == 1 and len(ua[h]) == 1):
            unmatched_b += len(lst)

    modified = []
    for a, b in pairs:
        pa, pb = _fingerprint(a), _fingerprint(b)
        if pa["hash"] == pb["hash"]:
            continue
        modified.append({
            "function": a.name,
            "size": [pa["size"], pb["size"]],
            "blocks": [pa["blocks"], pb["blocks"]],
            "callees_added": sorted(pb["callees"] - pa["callees"]),
            "callees_removed": sorted(pa["callees"] - pb["callees"]),
        })

    return {
        "named_removed": removed[:limit],
        "named_added": added[:limit],
        "named_modified": modified[:limit],
        "unnamed_functions_unmatched": {"a": unmatched_a, "b": unmatched_b},
        "note": "Hash differences can come from recompilation or analysis "
                "differences, not only real code changes.",
    }


if __name__ == "__main__":
    mcp.run()

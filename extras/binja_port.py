"""Draft-port a binary to another language, function by function.

Pipeline: Binary Ninja decompiles each function to HLIL -> an LLM rewrites it
in the target language -> results are assembled into one file. Callees are
translated before callers, so each prompt includes the signatures of the
already-translated functions it calls.

Usage:
  python binja_port.py sample.bin --lang python --out port_out
  python binja_port.py sample.bin --lang python --provider ollama \
      --model qwen2.5-coder:7b --limit 20

Static + dynamic workflow (run step 2 ONLY inside an isolated VM snapshot):
  1. python binja_port.py sample --hooks-only --out port_out
       -> writes port_out/hooks.js (Frida hooks for the functions to port)
  2. frida -f ./sample -l port_out/hooks.js -q -t 30 -- <args> > trace.log
       -> runs the sample; trace.log gets call counts + sample args/returns
  3. python binja_port.py sample --lang python --trace trace.log --out port_out
       -> translation prompts now include what each function did at runtime
Exercise the program with realistic inputs in step 2: functions that never
run get no runtime evidence. Check `frida --help` if flags differ by version.

Providers:
  anthropic  needs env var ANTHROPIC_API_KEY (sends decompiled code to a
             hosted API: only use on binaries you are allowed to share)
  ollama     local model at http://localhost:11434 (nothing leaves your machine)

Output is a ROUGH DRAFT. Verify against the original binary's behavior.
"""
import argparse
import json
import os
import re
import sys
import urllib.request

import binaryninja
from binaryninja import SymbolType

EXT = {"python": "py", "java": "java", "c": "c", "rust": "rs",
       "go": "go", "javascript": "js", "csharp": "cs"}

PROMPT = """You are porting decompiled code to {lang}. Below is Binary Ninja
HLIL for ONE function. Rewrite it as idiomatic {lang}, preserving behavior
exactly (integer widths, overflow, byte order, error paths).

Rules:
- Output ONLY code for this function. No markdown fences, no explanation.
- Name it `{name}`. Add a comment with the original address {addr}.
- Call already-ported functions using the signatures given below.
- Calls to external/library APIs: use the closest standard-library
  equivalent, or leave a clearly named stub.
- Give variables meaningful names only when the purpose is clear.
- Do not invent behavior. If something is unclear, keep it literal and add
  a `TODO(verify): ...` comment.
- Use the runtime observations to infer types and meaning (string vs
  pointer vs integer, argument roles), but never hardcode sample values.

Original prototype: {proto}
Referenced strings: {strings}
Runtime observations (real execution; first 4 argument slots only, extra
slots may hold garbage; coverage may be incomplete):
{runtime}
Already-ported callees (signatures):
{ported}
External/unported callees: {external}

HLIL:
{code}
"""


def call_llm(provider, model, prompt):
    if provider == "anthropic":
        body = {"model": model, "max_tokens": 4000,
                "messages": [{"role": "user", "content": prompt}]}
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=json.dumps(body).encode(),
            headers={"x-api-key": os.environ["ANTHROPIC_API_KEY"],
                     "anthropic-version": "2023-06-01",
                     "content-type": "application/json"})
        with urllib.request.urlopen(req, timeout=300) as r:
            return "".join(b.get("text", "") for b in json.load(r)["content"])
    body = {"model": model, "stream": False,
            "messages": [{"role": "user", "content": prompt}]}
    req = urllib.request.Request(
        "http://localhost:11434/api/chat", data=json.dumps(body).encode(),
        headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.load(r)["message"]["content"]


def strip_fences(text):
    return re.sub(r"^```[a-zA-Z]*\n|\n```\s*$", "", text.strip())


def is_internal(f):
    if f.symbol and f.symbol.type in (SymbolType.ImportedFunctionSymbol,
                                      SymbolType.ExternalSymbol):
        return False
    if getattr(f, "is_thunk", False):
        return False
    return len(f.basic_blocks) > 0


def bottom_up(funcs):
    """Callees first. Cycles are broken by the visited set."""
    internal = {f.start: f for f in funcs if is_internal(f)}
    seen, out = set(), []

    def visit(f):
        if f.start in seen:
            return
        seen.add(f.start)
        for c in f.callees:
            if c.start in internal:
                visit(internal[c.start])
        out.append(f)

    for f in sorted(internal.values(), key=lambda x: x.start):
        visit(f)
    return out, internal


def string_map(bv):
    m = {}
    for s in bv.strings:
        for ref in bv.get_code_refs(s.start):
            if ref.function is not None:
                m.setdefault(ref.function.start, []).append(s.value)
    return m


def first_signature(code):
    for line in code.splitlines():
        if "(" in line and not line.strip().startswith(("#", "//", "/*")):
            return line.strip()
    return "(unknown)"


HOOK_JS = r"""'use strict';
// Generated by binja_port.py --hooks-only. Run ONLY in an isolated VM:
//   frida -f ./sample -l hooks.js -q -t 30 -- <args> > trace.log
const MAIN = Process.enumerateModules()[0];
const HOOKS = __HOOKS__;
const MAX_SAMPLES = 3;
const stats = {};

function preview(p) {
  try {
    const s = p.readCString(64);
    if (s && /^[\x20-\x7e\t\n\r]+$/.test(s)) return JSON.stringify(s);
  } catch (e) {}
  return p.toString();
}

HOOKS.forEach(function (h) {
  stats[h.address] = { name: h.name, calls: 0, samples: [] };
  Interceptor.attach(MAIN.base.add(ptr(h.offset)), {
    onEnter: function (args) {
      const st = stats[h.address];
      st.calls++;
      this.sample = null;
      if (st.samples.length < MAX_SAMPLES) {
        this.sample = { args: [0, 1, 2, 3].map(function (i) { return preview(args[i]); }) };
      }
    },
    onLeave: function (retval) {
      if (this.sample) {
        this.sample.ret = retval.toString();
        stats[h.address].samples.push(this.sample);
      }
    }
  });
});

// No portable process-exit hook across Frida versions, so dump periodically;
// binja_port.py reads the last TRACE line.
function dump() { console.log('TRACE\t' + JSON.stringify(stats)); }
setInterval(dump, 2000);
"""


def write_hooks(path, bv, funcs, limit):
    """Write a Frida script hooking up to `limit` functions by module offset."""
    hooks = [{"name": f.name, "address": hex(f.start),
              "offset": hex(f.start - bv.start)} for f in funcs[:limit]]
    with open(path, "w") as fh:
        fh.write(HOOK_JS.replace("__HOOKS__", json.dumps(hooks)))
    return len(hooks)


def load_trace(path):
    """Return {function address: stats} from the last TRACE line in a log."""
    if not path:
        return {}
    last = None
    with open(path, errors="ignore") as fh:
        for line in fh:
            if "TRACE\t" in line:
                last = line.split("TRACE\t", 1)[1].strip()
    if not last:
        print(f"Warning: no TRACE line found in {path}", file=sys.stderr)
        return {}
    try:
        return json.loads(last)
    except json.JSONDecodeError:
        print("Warning: last TRACE line was cut off; no runtime evidence used",
              file=sys.stderr)
        return {}


def runtime_text(entry):
    if not entry or not entry.get("calls"):
        return "  (never observed running, or no trace supplied)"
    lines = [f"  called {entry['calls']} time(s)"]
    for s in entry.get("samples", []):
        lines.append(f"  sample: args={s.get('args')} -> ret={s.get('ret')}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--lang", default="python", choices=sorted(EXT))
    ap.add_argument("--out", default="port_out")
    ap.add_argument("--provider", default="anthropic",
                    choices=["anthropic", "ollama"])
    ap.add_argument("--model", default=None)
    ap.add_argument("--limit", type=int, default=0,
                    help="translate only the first N functions (0 = all)")
    ap.add_argument("--trace", default=None,
                    help="Frida log containing a TRACE line (dynamic evidence)")
    ap.add_argument("--hooks-only", action="store_true",
                    help="write hooks.js for Frida and exit (no translation)")
    ap.add_argument("--hook-limit", type=int, default=500,
                    help="max functions to hook with --hooks-only")
    args = ap.parse_args()
    model = args.model or ("claude-sonnet-5-5" if args.provider == "anthropic"
                           else "qwen2.5-coder:7b")

    sys.setrecursionlimit(10000)
    os.makedirs(os.path.join(args.out, "cache"), exist_ok=True)

    bv = binaryninja.load(args.binary)
    if bv is None:
        sys.exit(f"Could not load {args.binary}")

    ordered, internal = bottom_up(list(bv.functions))
    if args.hooks_only:
        hooks_path = os.path.join(args.out, "hooks.js")
        n = write_hooks(hooks_path, bv, ordered, args.hook_limit)
        print(f"Wrote {hooks_path} ({n} hooks). Run it in an isolated VM:\n"
              f"  frida -f ./<binary> -l {hooks_path} -q -t 30 -- <args> "
              "> trace.log", file=sys.stderr)
        return
    if args.limit:
        ordered = ordered[:args.limit]
    trace = load_trace(args.trace)
    if args.trace:
        print(f"Loaded runtime evidence for {len(trace)} functions",
              file=sys.stderr)
    strings = string_map(bv)
    print(f"{len(ordered)} functions to port ({args.lang}, {model})",
          file=sys.stderr)

    ported, manifest = {}, []
    for i, f in enumerate(ordered, 1):
        safe = re.sub(r"\W", "_", f.name)
        suffix = ".dyn" if trace else ""
        cache = os.path.join(args.out, "cache", f"{f.start:#x}{suffix}.txt")
        status = "ok"
        if os.path.exists(cache):                      # resume support
            code = open(cache).read()
        else:
            hlil = f.hlil
            if hlil is None:
                manifest.append({"address": hex(f.start), "name": f.name,
                                 "status": "no_hlil"})
                continue
            text = "\n".join(f"{ins.address:#x}: {ins}"
                             for ins in hlil.instructions)[:15000]
            callees = {c.start: c for c in f.callees}
            known = [f"  {ported[a][1]}" for a in callees if a in ported]
            ext = sorted({c.name for a, c in callees.items()
                          if a not in ported})
            prompt = PROMPT.format(
                lang=args.lang, name=safe, addr=hex(f.start),
                proto=str(f.type), strings=strings.get(f.start, [])[:15],
                ported="\n".join(known) or "  (none)",
                external=", ".join(ext) or "(none)", code=text,
                runtime=runtime_text(trace.get(hex(f.start))))
            try:
                code = strip_fences(call_llm(args.provider, model, prompt))
            except Exception as exc:
                manifest.append({"address": hex(f.start), "name": f.name,
                                 "status": f"error: {exc}"})
                continue
            with open(cache, "w") as fh:
                fh.write(code)
        ported[f.start] = (safe, first_signature(code), code)
        manifest.append({"address": hex(f.start), "name": f.name,
                         "ported_as": safe, "status": status})
        print(f"[{i}/{len(ordered)}] {f.name}", file=sys.stderr)

    out_file = os.path.join(args.out, f"ported.{EXT[args.lang]}")
    with open(out_file, "w") as fh:
        fh.write(f"# DRAFT PORT of {os.path.basename(args.binary)} - "
                 "machine-generated, unverified.\n"
                 "# Compare behavior against the original before relying "
                 "on it.\n\n")
        for _, (_, _, code) in ported.items():
            fh.write(code + "\n\n")
    with open(os.path.join(args.out, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=2)
    print(f"Wrote {out_file} and manifest.json", file=sys.stderr)


if __name__ == "__main__":
    main()

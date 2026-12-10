# Binja AI Toolkit - Cheat Sheet

## Quick Start

1. **Open Binary Ninja** with any binary file
2. **Start eval server**: Plugins → Eval Server → Start Server (or status bar button)
3. **Run analysis**: Use any method below

---

## Method 1: One-Click Security Scan

**Menu**: Plugins → Security → Quick Scan

Results appear in: View → Show Log

---

## Method 2: Python Console Commands

**Open console**: Press `` ` `` (backtick) or Cmd+`

### Quick Full Scan:
```python
bv = current_view
import binja_eval_server as server

# Run all checks
unsafe = server.check_unsafe_api_callers(bv)
strings = server.check_suspicious_strings(bv)
complex_funcs = server.check_complex_functions(bv, min_blocks=20)
unref = server.check_unreferenced_functions(bv)

print(f"Unsafe APIs: {len(unsafe)}")
print(f"Suspicious strings: {len(strings)}")
print(f"Complex functions: {len(complex_funcs)}")
print(f"Unreferenced: {len(unref)}")
```

### Individual Checks:

```python
bv = current_view
import binja_eval_server as server

# 1. Find buffer overflows, format strings, command injection
server.check_unsafe_api_callers(bv)

# 2. Find URLs, IPs, hardcoded credentials, shell commands
server.check_suspicious_strings(bv)

# 3. Find complex code (high bug probability)
server.check_complex_functions(bv, min_blocks=30)

# 4. Find hidden/unreferenced functions (backdoors?)
server.check_unreferenced_functions(bv)

# 5. Find functions whose name doesn't match behavior
server.check_name_vs_behavior(bv)

# 6. Find wrong argument counts (type confusion)
server.check_prototype_mismatches(bv)

# 7. Find indirect calls (analysis gaps)
server.check_indirect_calls(bv)

# 8. Find unused imports (anti-analysis?)
server.check_unused_imports(bv)

# 9. Find duplicate code
server.check_duplicate_functions(bv)

# 10. Show naming coverage stats
server.check_naming_coverage(bv)
```

---

## Method 3: HTTP API (from terminal)

```bash
# List all checks
curl http://127.0.0.1:31337/checks

# Run specific check
curl -X POST http://127.0.0.1:31337/check \
  -H "Content-Type: application/json" \
  -d '{"name": "unsafe_api_callers"}'

# Run ALL checks
curl -X POST http://127.0.0.1:31337/check \
  -H "Content-Type: application/json" \
  -d '{"name": "all"}' | python3 -m json.tool

# Check server health
curl http://127.0.0.1:31337/health
```

---

## Common Use Cases

### IoT Firmware Analysis:
```python
bv = current_view
import binja_eval_server as server

# Find backdoors
backdoors = server.check_unreferenced_functions(bv)
print("Possible backdoors:", [f['function'] for f in backdoors if f['user_named']])

# Find hardcoded credentials
strings = server.check_suspicious_strings(bv)
creds = [s for s in strings if 'password' in s['string'].lower() or 'key' in s['string'].lower()]
print("Possible credentials:", creds)
```

### Buffer Overflow Hunting:
```python
bv = current_view
import binja_eval_server as server

# Find unsafe string operations
unsafe = server.check_unsafe_api_callers(bv)
buffer_risks = [u for u in unsafe if 'copy' in u['category'] or 'format' in u['category']]
print(f"Found {len(buffer_risks)} potential buffer overflow sites")
for risk in buffer_risks:
    print(f"  {risk['function']}: {risk['api']} at {risk['call_sites'][0]}")
```

### Command Injection:
```python
bv = current_view
import binja_eval_server as server

# Find command execution
unsafe = server.check_unsafe_api_callers(bv)
cmd_exec = [u for u in unsafe if u['category'] == 'command_execution']
print(f"Found {len(cmd_exec)} command execution calls")
for cmd in cmd_exec:
    print(f"  {cmd['function']}: {cmd['api']}")
```

---

## Keyboard Shortcuts (Set in Binary Ninja)

Tools → Options → Keyboard Shortcuts

Search for "Quick Scan" and assign a shortcut like:
- **Cmd+Shift+S** (macOS)
- **Ctrl+Shift+S** (Windows/Linux)

---

## Troubleshooting

**Plugin not showing?**
- Quit Binary Ninja (Cmd+Q)
- Reopen
- Check View → Show Log for errors

**Server not starting?**
- Check port 31337 isn't in use: `lsof -i :31337`
- Restart Binary Ninja

**No results?**
- Make sure binary analysis is complete (status bar shows "Analysis complete")
- Try with a different binary like `/usr/bin/curl`

---

## Getting Help

- Check logs: View → Show Log
- Test server: `curl http://127.0.0.1:31337/health`
- Documentation: See README.md in toolkit folder

"""Quick Security Scan - Run all checks with one click"""
from binaryninja import PluginCommand, log_info
import binja_eval_server as server


def run_security_scan(bv):
    """Run all security checks and display results"""
    log_info("="*60)
    log_info("SECURITY ANALYSIS REPORT")
    log_info("="*60)

    # 1. Unsafe APIs
    log_info("\n[1] UNSAFE API CALLS:")
    unsafe = server.check_unsafe_api_callers(bv)
    if unsafe:
        for item in unsafe[:10]:
            log_info(f"  WARNING: {item['function']}: {item['api']} ({item['category']})")
    else:
        log_info("  OK: None found")

    # 2. Suspicious Strings
    log_info("\n[2] SUSPICIOUS STRINGS:")
    strings = server.check_suspicious_strings(bv)
    if strings:
        for item in strings[:10]:
            log_info(f"  FOUND: {item['category']}: {item['string'][:60]}")
    else:
        log_info("  OK: None found")

    # 3. Complex Functions
    log_info("\n[3] COMPLEX FUNCTIONS (High Bug Risk):")
    complex_funcs = server.check_complex_functions(bv, min_blocks=20)
    for item in complex_funcs[:5]:
        log_info(f"  COMPLEX: {item['function']}: Complexity={item['cyclomatic']}, Blocks={item['blocks']}")

    # 4. Unreferenced Functions
    log_info("\n[4] UNREFERENCED FUNCTIONS (Possible Backdoors):")
    unref = server.check_unreferenced_functions(bv)
    if unref:
        for item in unref[:5]:
            log_info(f"  ORPHAN: {item['function']} at {item['address']} ({item['size']} bytes)")
    else:
        log_info("  OK: None found")

    # 5. Name vs Behavior
    log_info("\n[5] SUSPICIOUS NAME/BEHAVIOR MISMATCHES:")
    mismatches = server.check_name_vs_behavior(bv)
    if mismatches:
        for item in mismatches[:5]:
            if item['uses_but_name_omits']:
                log_info(f"  MISMATCH: {item['function']} uses {item['uses_but_name_omits']} but name doesn't mention it")
    else:
        log_info("  OK: None found")

    log_info("\n" + "="*60)
    log_info("ANALYSIS COMPLETE - Check 'View > Show Log' for full results")
    log_info("="*60)


# Register the command
PluginCommand.register(
    "Security\\Quick Scan",
    "Run all security checks on current binary",
    run_security_scan
)

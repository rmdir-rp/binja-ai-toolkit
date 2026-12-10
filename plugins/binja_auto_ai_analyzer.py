"""
Binary Ninja Auto AI Analyzer
Automatically finds and tags suspicious code patterns
For public distribution - no external dependencies required
"""

from binaryninja import (
    PluginCommand,
    BackgroundTaskThread,
    log_info,
    log_warn,
    log_error
)

class AutoAIAnalyzer(BackgroundTaskThread):
    """Automatic AI-powered security analysis"""

    def __init__(self, bv):
        super().__init__("Running AI Security Analysis...", can_cancel=True)
        self.bv = bv
        self.findings = {
            'unreferenced': [],
            'complex': [],
            'suspicious_names': [],
            'indirect_calls': [],
            'total_analyzed': 0
        }

    def run(self):
        """Main analysis routine"""
        functions = list(self.bv.functions)
        total = len(functions)

        log_info(f"[AI] Starting analysis of {total} functions...")

        for i, func in enumerate(functions):
            if self.cancelled:
                log_warn("[AI] Analysis cancelled by user")
                return

            # Update progress
            self.progress = f"Analyzing {i+1}/{total}: {func.name}"

            # Run checks
            self.check_unreferenced(func)
            self.check_complexity(func)
            self.check_suspicious_patterns(func)
            self.check_indirect_calls(func)

            self.findings['total_analyzed'] += 1

        # Apply findings to Binary Ninja UI
        self.apply_findings()

        # Summary
        self.show_summary()

    def check_unreferenced(self, func):
        """Find functions with no callers"""
        if len(func.callers) == 0 and not func.symbol.auto:
            size = func.total_bytes
            blocks = len(list(func.basic_blocks))

            # Calculate basic complexity
            complexity = sum(len(list(bb.outgoing_edges)) for bb in func.basic_blocks)

            self.findings['unreferenced'].append({
                'function': func,
                'size': size,
                'blocks': blocks,
                'complexity': complexity
            })

    def check_complexity(self, func):
        """Find overly complex functions"""
        blocks = len(list(func.basic_blocks))

        # Simple cyclomatic complexity estimate
        complexity = sum(len(list(bb.outgoing_edges)) for bb in func.basic_blocks)

        # Flag if very complex
        if complexity > 30 or blocks > 50:
            self.findings['complex'].append({
                'function': func,
                'blocks': blocks,
                'complexity': complexity,
                'size': func.total_bytes
            })

    def check_suspicious_patterns(self, func):
        """Check for suspicious function characteristics"""
        name = func.name.lower()

        # Suspicious patterns
        suspicious_keywords = [
            'backdoor', 'shell', 'exec', 'eval', 'system',
            'debug', 'test', 'hidden', 'secret', 'admin',
            'password', 'auth', 'bypass', 'root'
        ]

        for keyword in suspicious_keywords:
            if keyword in name:
                self.findings['suspicious_names'].append({
                    'function': func,
                    'keyword': keyword
                })
                break

    def check_indirect_calls(self, func):
        """Find functions with indirect/computed calls"""
        indirect_count = 0

        for block in func.basic_blocks:
            for instr in block:
                # Check for indirect calls (simplified detection)
                if hasattr(instr, 'operation'):
                    op_name = str(instr.operation).lower()
                    if 'call' in op_name:
                        # This is a simplified check - real detection would be more complex
                        if not hasattr(instr, 'constant'):
                            indirect_count += 1

        if indirect_count > 0:
            self.findings['indirect_calls'].append({
                'function': func,
                'count': indirect_count
            })

    def apply_findings(self):
        """Apply findings to Binary Ninja UI - tags, comments, highlights"""
        log_info("[AI] Applying findings to Binary Ninja...")

        # Tag unreferenced functions
        for finding in self.findings['unreferenced']:
            func = finding['function']
            size = finding['size']
            complexity = finding['complexity']

            # Severity based on size and complexity
            if size > 1000 or complexity > 40:
                severity = "CRITICAL"
                emoji = "🔴"
                color = "red"
            elif size > 500 or complexity > 20:
                severity = "HIGH"
                emoji = "🟠"
                color = "orange"
            else:
                severity = "MEDIUM"
                emoji = "🟡"
                color = "yellow"

            # Add tag
            func.add_user_code_ref(func.start, func.start)

            # Add comment
            comment = (
                f"{emoji} AI ANALYSIS - {severity}\n"
                f"Status: UNREFERENCED (no callers found)\n"
                f"Size: {size} bytes\n"
                f"Complexity: {complexity}\n"
                f"Risk: Possible backdoor, dead code, or hidden functionality\n"
                f"Action: Manual reverse engineering required"
            )
            func.comment = comment

            log_info(f"[AI] Tagged {func.name} as {severity} unreferenced")

        # Tag complex functions
        for finding in self.findings['complex']:
            func = finding['function']

            if func not in [f['function'] for f in self.findings['unreferenced']]:
                comment = (
                    f"🟠 AI ANALYSIS - COMPLEX\n"
                    f"Blocks: {finding['blocks']}\n"
                    f"Complexity: {finding['complexity']}\n"
                    f"Size: {finding['size']} bytes\n"
                    f"Risk: Obfuscation, state machine, or convoluted logic\n"
                    f"Action: Review for hidden functionality"
                )
                func.comment = comment if not func.comment else func.comment + "\n\n" + comment

                log_info(f"[AI] Tagged {func.name} as complex")

        # Tag suspicious names
        for finding in self.findings['suspicious_names']:
            func = finding['function']
            keyword = finding['keyword']

            comment = (
                f"⚠️ AI ANALYSIS - SUSPICIOUS NAME\n"
                f"Keyword detected: '{keyword}'\n"
                f"Risk: Intentionally named for suspicious functionality\n"
                f"Action: Investigate purpose"
            )
            func.comment = comment if not func.comment else func.comment + "\n\n" + comment

            log_info(f"[AI] Tagged {func.name} for keyword '{keyword}'")

        # Tag indirect calls
        for finding in self.findings['indirect_calls']:
            func = finding['function']

            if func not in [f['function'] for f in self.findings['unreferenced']]:
                comment = (
                    f"ℹ️ AI ANALYSIS - INDIRECT CALLS\n"
                    f"Count: {finding['count']}\n"
                    f"Risk: Function pointers, incomplete analysis\n"
                    f"Action: Dynamic analysis recommended"
                )
                func.comment = comment if not func.comment else func.comment + "\n\n" + comment

    def show_summary(self):
        """Show analysis summary"""
        log_info("=" * 60)
        log_info("[AI] ANALYSIS COMPLETE")
        log_info("=" * 60)
        log_info(f"Functions analyzed: {self.findings['total_analyzed']}")
        log_info(f"Unreferenced functions: {len(self.findings['unreferenced'])}")
        log_info(f"Complex functions: {len(self.findings['complex'])}")
        log_info(f"Suspicious names: {len(self.findings['suspicious_names'])}")
        log_info(f"Indirect calls: {len(self.findings['indirect_calls'])}")
        log_info("")

        # Critical findings
        critical = [f for f in self.findings['unreferenced']
                   if f['size'] > 1000 or f['complexity'] > 40]

        if critical:
            log_warn(f"[AI] {len(critical)} CRITICAL findings require immediate attention!")
            for f in critical[:5]:
                func = f['function']
                log_warn(f"  - {func.name} @ {hex(func.start)} ({f['size']} bytes, complexity {f['complexity']})")
        else:
            log_info("[AI] No critical findings detected")

        log_info("=" * 60)
        log_info("[AI] Check function comments for detailed analysis")
        log_info("=" * 60)


def run_auto_analysis(bv):
    """Run automatic AI analysis on the binary"""
    analyzer = AutoAIAnalyzer(bv)
    analyzer.start()


# Register plugin
PluginCommand.register(
    "AI Security\\Run Auto Analysis",
    "Automatically find and tag suspicious code patterns with AI",
    run_auto_analysis
)

log_info("[AI] Auto AI Analyzer plugin loaded - Use 'AI Security > Run Auto Analysis' to scan")

"""Binary Ninja plugin: Autonomous Security Agent using LangGraph

This creates an autonomous AI agent that:
- Analyzes functions independently
- Chooses its own tools and analysis methods
- Builds multi-step exploitation chains
- Generates proof-of-concept exploits

Install:
pip install langgraph langchain langchain-community

Use: Right-click in function > AI Agent > Start autonomous analysis
"""
import json
import urllib.request
from typing import TypedDict, Annotated, List
from binaryninja import (
    BackgroundTaskThread,
    PluginCommand,
    log_error,
    log_info,
)

try:
    from langgraph.graph import StateGraph, END
    from langchain_community.llms import Ollama
    LANGGRAPH_AVAILABLE = True
except ImportError:
    LANGGRAPH_AVAILABLE = False
    log_error("LangGraph not installed. Run: pip install langgraph langchain langchain-community")

MODEL = "qwen2.5-coder:7b"
MAX_CHARS = 12000

# Agent state
class AgentState(TypedDict):
    function_code: str
    function_name: str
    analysis_step: str
    findings: List[dict]
    exploit_chain: List[str]
    current_analysis: str
    next_action: str


def get_code(func) -> str:
    """Get HLIL code."""
    hlil = func.hlil
    if not hlil:
        return ""
    lines = [f"{instr.address:#x}: {instr}" for instr in hlil.instructions]
    return "\n".join(lines)[:MAX_CHARS]


def call_ollama(prompt: str) -> str:
    """Call Ollama API."""
    body = json.dumps({
        "model": MODEL,
        "stream": False,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()

    req = urllib.request.Request(
        "http://localhost:11434/api/chat",
        data=body,
        headers={"Content-Type": "application/json"}
    )

    with urllib.request.urlopen(req, timeout=300) as resp:
        return json.load(resp)["message"]["content"]


# Agent nodes
def analyze_code_structure(state: AgentState) -> AgentState:
    """Step 1: Analyze code structure."""
    log_info("Agent: Analyzing code structure...")

    prompt = f"""Analyze this function's structure:

{state['function_code']}

Identify:
1. Input sources (parameters, network, files)
2. Dangerous functions called (strcpy, system, exec, etc.)
3. Buffer sizes and bounds
4. Control flow (loops, branches, error handling)

Output JSON:
{{"input_sources": [], "dangerous_calls": [], "buffers": [], "control_flow": ""}}"""

    try:
        analysis = call_ollama(prompt)
        state['current_analysis'] = analysis
        state['analysis_step'] = "structure_complete"
        state['next_action'] = "find_vulnerabilities"
        log_info("✓ Structure analysis complete")
    except Exception as e:
        log_error(f"Structure analysis failed: {e}")
        state['next_action'] = "end"

    return state


def find_vulnerabilities(state: AgentState) -> AgentState:
    """Step 2: Find vulnerabilities."""
    log_info("Agent: Finding vulnerabilities...")

    prompt = f"""Based on this code structure:
{state['current_analysis']}

Function code:
{state['function_code'][:1000]}

Find all vulnerabilities. For each:
1. Type (buffer overflow, injection, etc.)
2. Location (line/address)
3. Severity (LOW/MEDIUM/HIGH/CRITICAL)
4. Exploitability (local/remote, authenticated/unauthenticated)

Output JSON array:
[{{"type": "", "location": "", "severity": "", "exploitability": "", "details": ""}}]"""

    try:
        vulns = call_ollama(prompt)
        state['findings'].append({
            'step': 'vulnerability_scan',
            'results': vulns
        })
        state['analysis_step'] = "vulns_found"
        state['next_action'] = "build_exploit_chain"
        log_info(f"✓ Found vulnerabilities")
    except Exception as e:
        log_error(f"Vuln finding failed: {e}")
        state['next_action'] = "end"

    return state


def build_exploit_chain(state: AgentState) -> AgentState:
    """Step 3: Build exploitation chain."""
    log_info("Agent: Building exploit chain...")

    prompt = f"""Given these vulnerabilities:
{state['findings'][-1]['results']}

Build an exploit chain. Steps needed to achieve:
1. Code execution
2. Privilege escalation
3. Persistence

Output numbered steps:
1. First primitive (e.g., "Trigger buffer overflow to control RIP")
2. Second step (e.g., "ROP chain to bypass DEP")
3. ...

Be specific about what attacker does at each step."""

    try:
        chain = call_ollama(prompt)
        state['exploit_chain'].append(chain)
        state['analysis_step'] = "exploit_planned"
        state['next_action'] = "generate_poc"
        log_info("✓ Exploit chain built")
    except Exception as e:
        log_error(f"Chain building failed: {e}")
        state['next_action'] = "end"

    return state


def generate_poc(state: AgentState) -> AgentState:
    """Step 4: Generate proof-of-concept."""
    log_info("Agent: Generating PoC exploit...")

    prompt = f"""Generate a proof-of-concept exploit for:

Vulnerability: {state['findings'][-1]['results'][:500]}
Exploit chain: {state['exploit_chain'][-1]}

Provide:
1. Python PoC exploit code
2. Explanation of how it works
3. Expected outcome
4. Limitations/requirements

Make it working code, not pseudocode."""

    try:
        poc = call_ollama(prompt)
        state['findings'].append({
            'step': 'poc_exploit',
            'code': poc
        })
        state['analysis_step'] = "poc_complete"
        state['next_action'] = "generate_report"
        log_info("✓ PoC generated")
    except Exception as e:
        log_error(f"PoC generation failed: {e}")
        state['next_action'] = "end"

    return state


def generate_report(state: AgentState) -> AgentState:
    """Step 5: Generate final report."""
    log_info("Agent: Generating report...")

    prompt = f"""Create a security report:

Function: {state['function_name']}

Vulnerabilities found:
{state['findings']}

Exploit chain:
{state['exploit_chain']}

Generate:
# Security Analysis Report

## Executive Summary
[One paragraph overview]

## Vulnerabilities Found
[Detailed list]

## Exploitation Chain
[Step-by-step attack]

## Proof of Concept
[The exploit code]

## Impact Assessment
[What attacker can achieve]

## Recommendations
[How to fix]

## Risk Rating
[CRITICAL/HIGH/MEDIUM/LOW]"""

    try:
        report = call_ollama(prompt)
        state['findings'].append({
            'step': 'final_report',
            'report': report
        })
        state['analysis_step'] = "complete"
        state['next_action'] = "end"
        log_info("✓ Report generated")
    except Exception as e:
        log_error(f"Report generation failed: {e}")
        state['next_action'] = "end"

    return state


def route_next(state: AgentState) -> str:
    """Decide next node based on state."""
    action = state.get('next_action', 'end')

    if action == "find_vulnerabilities":
        return "find_vulns"
    elif action == "build_exploit_chain":
        return "build_chain"
    elif action == "generate_poc":
        return "gen_poc"
    elif action == "generate_report":
        return "gen_report"
    else:
        return "end"


def build_agent_graph():
    """Build the LangGraph workflow."""
    workflow = StateGraph(AgentState)

    # Add nodes
    workflow.add_node("analyze_structure", analyze_code_structure)
    workflow.add_node("find_vulns", find_vulnerabilities)
    workflow.add_node("build_chain", build_exploit_chain)
    workflow.add_node("gen_poc", generate_poc)
    workflow.add_node("gen_report", generate_report)

    # Set entry point
    workflow.set_entry_point("analyze_structure")

    # Add conditional edges (agent decides next step)
    workflow.add_conditional_edges(
        "analyze_structure",
        route_next,
        {
            "find_vulns": "find_vulns",
            "end": END
        }
    )

    workflow.add_conditional_edges(
        "find_vulns",
        route_next,
        {
            "build_chain": "build_chain",
            "end": END
        }
    )

    workflow.add_conditional_edges(
        "build_chain",
        route_next,
        {
            "gen_poc": "gen_poc",
            "end": END
        }
    )

    workflow.add_conditional_edges(
        "gen_poc",
        route_next,
        {
            "gen_report": "gen_report",
            "end": END
        }
    )

    workflow.add_edge("gen_report", END)

    return workflow.compile()


class AutonomousAgentTask(BackgroundTaskThread):
    """Run autonomous security agent."""

    def __init__(self, bv, func):
        super().__init__(f"Autonomous Agent: {func.name}", can_cancel=False)
        self.bv = bv
        self.func = func

    def run(self):
        if not LANGGRAPH_AVAILABLE:
            log_error("LangGraph not available")
            return

        code = get_code(self.func)
        if not code:
            log_error("No HLIL available")
            return

        log_info("="*60)
        log_info(f"🤖 Autonomous Agent Starting: {self.func.name}")
        log_info("="*60)

        try:
            # Build agent
            agent = build_agent_graph()

            # Initial state
            initial_state = AgentState(
                function_code=code,
                function_name=self.func.name,
                analysis_step="starting",
                findings=[],
                exploit_chain=[],
                current_analysis="",
                next_action="find_vulnerabilities"
            )

            # Run agent (autonomous execution)
            log_info("Agent is now running autonomously...")
            final_state = agent.invoke(initial_state)

            # Extract final report
            for finding in reversed(final_state['findings']):
                if finding.get('step') == 'final_report':
                    report = finding['report']
                    self.func.comment = f"[Autonomous Agent Analysis]\n\n{report}"
                    log_info("="*60)
                    log_info("✅ Autonomous analysis complete!")
                    log_info("="*60)
                    return

            # Fallback if no report
            summary = "\n\n".join([
                str(f) for f in final_state['findings']
            ])
            self.func.comment = f"[Autonomous Agent]\n{summary}"
            log_info("✅ Analysis complete")

        except Exception as e:
            log_error(f"Agent failed: {e}")
            import traceback
            log_error(traceback.format_exc())


def start_autonomous_agent(bv, func):
    """Start the autonomous security agent."""
    log_info("Starting autonomous security agent...")
    log_info("This will take several minutes (5+ AI calls)...")
    AutonomousAgentTask(bv, func).start()


# Register commands
PluginCommand.register_for_function(
    "AI Agent\\Start autonomous analysis",
    "Autonomous agent: analyze → find vulns → build exploit → generate PoC",
    start_autonomous_agent,
)

if LANGGRAPH_AVAILABLE:
    log_info("✅ LangGraph Autonomous Agent loaded")
else:
    log_error("❌ Install: pip install langgraph langchain langchain-community")

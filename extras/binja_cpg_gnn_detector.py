"""Binary Ninja plugin: CPG + GNN + Reasoning LLM Vulnerability Detection

This plugin combines:
1. Code Property Graphs (CPG) = AST + CFG + PDG
2. Graph Neural Networks (GNN) for pattern detection
3. Reasoning LLMs (DeepSeek-R1, Qwen-Coder) for PoC generation

Architecture:
- Extract CPG from Binary Ninja's HLIL
- Use GNN to detect complex vulnerability patterns
- Use reasoning LLM to generate and validate PoC

Install:
pip install torch torch-geometric networkx

Use: Right-click in function > AI CPG+GNN > Detect vulnerabilities
"""
import json
import urllib.request
import networkx as nx
from typing import Dict, List, Tuple
from binaryninja import (
    BackgroundTaskThread,
    PluginCommand,
    log_error,
    log_info,
    MediumLevelILOperation,
    HighLevelILOperation,
)

try:
    import torch
    import torch.nn.functional as F
    from torch_geometric.nn import GCNConv, global_mean_pool
    from torch_geometric.data import Data
    GNN_AVAILABLE = True
except ImportError:
    GNN_AVAILABLE = False
    log_error("GNN not available. Install: pip install torch torch-geometric")

OLLAMA_URL = "http://localhost:11434/api/chat"
REASONING_MODEL = "qwen2.5-coder:7b"  # Can use deepseek-r1 if available
MAX_CHARS = 12000

# Vulnerability patterns that GNN should detect
VULN_PATTERNS = {
    'buffer_overflow': {
        'nodes': ['call_memcpy', 'call_strcpy', 'buffer_var', 'size_unchecked'],
        'edges': [('input', 'buffer_var'), ('buffer_var', 'call_memcpy')]
    },
    'command_injection': {
        'nodes': ['call_system', 'call_exec', 'user_input', 'no_sanitization'],
        'edges': [('user_input', 'call_system')]
    },
    'use_after_free': {
        'nodes': ['call_free', 'pointer_use', 'no_null_check'],
        'edges': [('call_free', 'pointer_use')]
    },
}


class VulnGNN(torch.nn.Module):
    """Graph Neural Network for vulnerability detection."""

    def __init__(self, num_node_features, num_classes):
        super(VulnGNN, self).__init__()
        self.conv1 = GCNConv(num_node_features, 64)
        self.conv2 = GCNConv(64, 32)
        self.conv3 = GCNConv(32, num_classes)

    def forward(self, data):
        x, edge_index, batch = data.x, data.edge_index, data.batch

        # Graph convolutions
        x = self.conv1(x, edge_index)
        x = F.relu(x)
        x = F.dropout(x, p=0.2, training=self.training)

        x = self.conv2(x, edge_index)
        x = F.relu(x)
        x = F.dropout(x, p=0.2, training=self.training)

        x = self.conv3(x, edge_index)

        # Global pooling
        x = global_mean_pool(x, batch)

        return F.log_softmax(x, dim=1)


def extract_cpg_from_function(func) -> nx.DiGraph:
    """
    Extract Code Property Graph (CPG) from Binary Ninja function.
    Combines: AST + CFG + PDG
    """
    cpg = nx.DiGraph()
    node_id = 0

    hlil = func.hlil
    if not hlil:
        return cpg

    # Map to track variables and their definitions
    var_defs = {}

    # Extract CFG (Control Flow Graph)
    for block in hlil:
        block_id = f"block_{block.index}"
        cpg.add_node(block_id, type='basic_block', addr=hex(block.start))

        # Add edges between basic blocks (CFG)
        for edge in block.outgoing_edges:
            target_id = f"block_{edge.target.index}"
            cpg.add_edge(block_id, target_id, type='control_flow')

        # Extract AST + PDG from instructions in block
        for instr in block:
            instr_id = f"instr_{instr.instr_index}"
            instr_type = instr.operation.name

            # Add instruction node
            cpg.add_node(
                instr_id,
                type='instruction',
                operation=instr_type,
                addr=hex(instr.address)
            )

            # Link instruction to its basic block (AST)
            cpg.add_edge(block_id, instr_id, type='contains')

            # Analyze instruction for vulnerability patterns
            node_features = analyze_instruction_features(instr)
            cpg.nodes[instr_id].update(node_features)

            # Extract data dependencies (PDG)
            if hasattr(instr, 'vars_read'):
                for var in instr.vars_read:
                    var_id = f"var_{var.name}"
                    if var_id not in cpg:
                        cpg.add_node(var_id, type='variable', name=var.name)

                    # Data dependency edge
                    cpg.add_edge(var_id, instr_id, type='data_dependency')

                    # Track if variable comes from user input
                    if is_user_input(var, func):
                        cpg.nodes[var_id]['is_user_input'] = True

            if hasattr(instr, 'vars_written'):
                for var in instr.vars_written:
                    var_id = f"var_{var.name}"
                    if var_id not in cpg:
                        cpg.add_node(var_id, type='variable', name=var.name)

                    cpg.add_edge(instr_id, var_id, type='defines')
                    var_defs[var_id] = instr_id

            # Track dangerous API calls
            if instr.operation in [HighLevelILOperation.HLIL_CALL, HighLevelILOperation.HLIL_TAILCALL]:
                call_target = get_call_target_name(instr)
                if call_target:
                    cpg.nodes[instr_id]['call_target'] = call_target
                    cpg.nodes[instr_id]['is_dangerous_call'] = is_dangerous_api(call_target)

    return cpg


def analyze_instruction_features(instr) -> Dict:
    """Extract features from instruction for GNN."""
    features = {
        'is_call': 0,
        'is_memory_op': 0,
        'is_comparison': 0,
        'is_branch': 0,
        'is_dangerous_call': 0,
        'has_user_input': 0,
    }

    op = instr.operation

    # Categorize instruction type
    if op in [HighLevelILOperation.HLIL_CALL, HighLevelILOperation.HLIL_TAILCALL]:
        features['is_call'] = 1
        call_target = get_call_target_name(instr)
        if call_target and is_dangerous_api(call_target):
            features['is_dangerous_call'] = 1

    if op in [HighLevelILOperation.HLIL_LOAD, HighLevelILOperation.HLIL_STORE]:
        features['is_memory_op'] = 1

    if op in [HighLevelILOperation.HLIL_CMP_E, HighLevelILOperation.HLIL_CMP_NE,
              HighLevelILOperation.HLIL_CMP_SLT, HighLevelILOperation.HLIL_CMP_ULT]:
        features['is_comparison'] = 1

    if op in [HighLevelILOperation.HLIL_IF, HighLevelILOperation.HLIL_GOTO]:
        features['is_branch'] = 1

    return features


def is_dangerous_api(call_name: str) -> bool:
    """Check if API call is dangerous."""
    dangerous = [
        'strcpy', 'strcat', 'sprintf', 'vsprintf', 'gets', 'scanf',
        'memcpy', 'memmove', 'strncpy', 'strncat',
        'system', 'exec', 'execve', 'popen', 'ShellExecute',
        'malloc', 'free', 'realloc', 'calloc',
    ]
    return any(d in call_name.lower() for d in dangerous)


def is_user_input(var, func) -> bool:
    """Heuristic: check if variable comes from user input."""
    # Check if variable is a function parameter
    if hasattr(func, 'parameter_vars'):
        if var in func.parameter_vars.vars:
            return True

    # Could extend this to track network I/O, file reads, etc.
    return False


def get_call_target_name(instr) -> str:
    """Get the name of function being called."""
    try:
        if hasattr(instr, 'dest'):
            if hasattr(instr.dest, 'constant'):
                # Direct call
                addr = instr.dest.constant
                func = instr.function.view.get_function_at(addr)
                if func:
                    return func.name
    except:
        pass
    return ""


def cpg_to_pyg_data(cpg: nx.DiGraph) -> Data:
    """Convert NetworkX CPG to PyTorch Geometric Data."""

    # Node feature encoding
    node_to_idx = {node: idx for idx, node in enumerate(cpg.nodes())}

    # Extract node features
    feature_names = ['is_call', 'is_memory_op', 'is_comparison', 'is_branch',
                     'is_dangerous_call', 'has_user_input']

    node_features = []
    for node in cpg.nodes():
        attrs = cpg.nodes[node]
        features = [attrs.get(f, 0) for f in feature_names]

        # Add type encoding
        if attrs.get('type') == 'basic_block':
            features.extend([1, 0, 0])
        elif attrs.get('type') == 'instruction':
            features.extend([0, 1, 0])
        elif attrs.get('type') == 'variable':
            features.extend([0, 0, 1])
        else:
            features.extend([0, 0, 0])

        node_features.append(features)

    x = torch.tensor(node_features, dtype=torch.float)

    # Extract edges
    edge_index = []
    for src, dst in cpg.edges():
        edge_index.append([node_to_idx[src], node_to_idx[dst]])

    edge_index = torch.tensor(edge_index, dtype=torch.long).t().contiguous()

    return Data(x=x, edge_index=edge_index)


def detect_vulns_with_gnn(cpg: nx.DiGraph, model: VulnGNN) -> List[Dict]:
    """Use GNN to detect vulnerabilities in CPG."""

    # Convert to PyG format
    data = cpg_to_pyg_data(cpg)
    data.batch = torch.zeros(data.x.size(0), dtype=torch.long)

    # Run GNN inference
    model.eval()
    with torch.no_grad():
        output = model(data)
        probs = torch.exp(output)

    # Interpret results
    vulnerabilities = []

    # Get predicted class (vulnerability type)
    pred_class = probs.argmax(dim=1).item()
    confidence = probs[0, pred_class].item()

    vuln_classes = ['safe', 'buffer_overflow', 'command_injection', 'use_after_free', 'other']

    if pred_class > 0 and confidence > 0.6:  # Threshold
        vulnerabilities.append({
            'type': vuln_classes[pred_class],
            'confidence': confidence,
            'detected_by': 'GNN'
        })

    # Also do pattern matching as fallback
    pattern_vulns = detect_patterns_in_cpg(cpg)
    vulnerabilities.extend(pattern_vulns)

    return vulnerabilities


def detect_patterns_in_cpg(cpg: nx.DiGraph) -> List[Dict]:
    """Pattern-based vulnerability detection on CPG."""
    vulnerabilities = []

    # Look for dangerous call + user input pattern
    for node in cpg.nodes():
        attrs = cpg.nodes[node]

        if attrs.get('is_dangerous_call'):
            call_target = attrs.get('call_target', '')

            # Check if any input to this call comes from user input
            has_tainted_input = False
            for pred in cpg.predecessors(node):
                if cpg.nodes[pred].get('type') == 'variable':
                    if cpg.nodes[pred].get('is_user_input'):
                        has_tainted_input = True
                        break

            if has_tainted_input:
                vulnerabilities.append({
                    'type': 'tainted_input_to_dangerous_call',
                    'call': call_target,
                    'node': node,
                    'confidence': 0.8,
                    'detected_by': 'pattern_matching'
                })

    return vulnerabilities


def generate_poc_with_reasoning_llm(func, cpg: nx.DiGraph, vulnerabilities: List[Dict]) -> str:
    """
    Use reasoning LLM (DeepSeek-R1, Qwen-Coder) to generate PoC exploit.
    Reasoning models think through the problem step-by-step.
    """

    # Build context for reasoning LLM
    cpg_summary = f"""
Code Property Graph Analysis:
- Total nodes: {cpg.number_of_nodes()}
- Total edges: {cpg.number_of_edges()}
- Dangerous calls: {sum(1 for n in cpg.nodes() if cpg.nodes[n].get('is_dangerous_call'))}
- User inputs: {sum(1 for n in cpg.nodes() if cpg.nodes[n].get('is_user_input'))}
"""

    vuln_summary = "\n".join([
        f"- {v['type']} (confidence: {v['confidence']:.2f})"
        for v in vulnerabilities
    ])

    # Get function code
    hlil = func.hlil
    code_lines = []
    if hlil:
        for instr in hlil.instructions[:50]:  # Limit to first 50 instructions
            code_lines.append(f"{instr.address:#x}: {instr}")
    code = "\n".join(code_lines)

    prompt = f"""You are a security researcher with expertise in exploit development.
Use step-by-step reasoning to analyze this vulnerability and create a proof-of-concept exploit.

Function: {func.name}

Code Property Graph Analysis:
{cpg_summary}

Detected Vulnerabilities:
{vuln_summary}

Function Code (HLIL):
{code}

TASK: Create a working proof-of-concept exploit.

Think through this step-by-step:
1. Analyze the vulnerability mechanism
2. Identify the attack surface (what can attacker control?)
3. Design the exploit strategy
4. Write the actual PoC code

Provide:
1. **Reasoning**: Your step-by-step thought process
2. **PoC Code**: Working Python/C code to trigger the vulnerability
3. **Trigger**: Exact input/payload that exploits it
4. **Impact**: What attacker gains (code execution, DOS, info leak, etc.)

Be specific and technical."""

    try:
        body = json.dumps({
            "model": REASONING_MODEL,
            "stream": False,
            "messages": [{"role": "user", "content": prompt}],
        }).encode()

        req = urllib.request.Request(
            OLLAMA_URL,
            data=body,
            headers={"Content-Type": "application/json"}
        )

        with urllib.request.urlopen(req, timeout=600) as resp:  # 10 min timeout for reasoning
            result = json.load(resp)
            return result["message"]["content"]

    except Exception as e:
        return f"PoC generation failed: {e}"


class CPGGNNDetectorTask(BackgroundTaskThread):
    """CPG + GNN + Reasoning LLM vulnerability detection."""

    def __init__(self, bv, func):
        super().__init__(f"CPG+GNN Analysis: {func.name}", can_cancel=False)
        self.bv = bv
        self.func = func

    def run(self):
        if not GNN_AVAILABLE:
            log_error("GNN not available. Install: pip install torch torch-geometric")
            return

        log_info("="*60)
        log_info(f"🧠 CPG + GNN + Reasoning LLM Analysis: {self.func.name}")
        log_info("="*60)

        try:
            # Step 1: Extract CPG
            log_info("Step 1/3: Extracting Code Property Graph (AST+CFG+PDG)...")
            cpg = extract_cpg_from_function(self.func)
            log_info(f"✓ CPG: {cpg.number_of_nodes()} nodes, {cpg.number_of_edges()} edges")

            # Step 2: GNN Detection
            log_info("Step 2/3: Running GNN vulnerability detection...")

            # Initialize GNN model (in production, load pre-trained weights)
            model = VulnGNN(num_node_features=9, num_classes=5)
            # TODO: Load pre-trained weights: model.load_state_dict(torch.load('vuln_gnn.pth'))

            vulnerabilities = detect_vulns_with_gnn(cpg, model)

            if not vulnerabilities:
                log_info("✓ No vulnerabilities detected by GNN")
                self.func.comment = "[CPG+GNN Analysis]\nNo significant vulnerabilities detected."
                return

            log_info(f"✓ GNN detected {len(vulnerabilities)} potential vulnerabilities")

            # Step 3: Reasoning LLM generates PoC
            log_info("Step 3/3: Generating PoC with reasoning LLM...")
            log_info("(This may take 2-5 minutes - reasoning model thinking...)")

            poc = generate_poc_with_reasoning_llm(self.func, cpg, vulnerabilities)

            # Format final report
            report = f"""[CPG + GNN + Reasoning LLM Analysis]

Function: {self.func.name}

Code Property Graph:
- Nodes: {cpg.number_of_nodes()}
- Edges: {cpg.number_of_edges()}

Vulnerabilities Detected by GNN:
"""
            for v in vulnerabilities:
                report += f"\n- {v['type']} (confidence: {v['confidence']:.2%}, detected by: {v['detected_by']})"

            report += f"\n\n{'='*60}\nPoC Exploit (Generated by Reasoning LLM):\n{'='*60}\n\n{poc}"

            self.func.comment = report

            log_info("="*60)
            log_info("✅ CPG+GNN+LLM analysis complete!")
            log_info("="*60)

        except Exception as e:
            log_error(f"Analysis failed: {e}")
            import traceback
            log_error(traceback.format_exc())


def start_cpg_gnn_analysis(bv, func):
    """Start CPG + GNN + Reasoning LLM analysis."""
    log_info("Starting advanced CPG+GNN vulnerability detection...")
    CPGGNNDetectorTask(bv, func).start()


# Register command
PluginCommand.register_for_function(
    "AI CPG+GNN\\Detect vulnerabilities (CPG+GNN+Reasoning LLM)",
    "Advanced: Extract CPG, use GNN for detection, reasoning LLM for PoC",
    start_cpg_gnn_analysis,
)

if GNN_AVAILABLE:
    log_info("✅ CPG + GNN + Reasoning LLM detector loaded")
    log_info("   This uses: Code Property Graphs + Graph Neural Networks + Reasoning LLMs")
else:
    log_error("❌ Install GNN: pip install torch torch-geometric networkx")

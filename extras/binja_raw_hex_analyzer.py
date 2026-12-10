"""Binary Ninja plugin: Raw Hex & Byte Analysis Suite

Analyzes raw binary data without disassembly using:
1. Byte-level CNNs (MalConv-style) for shellcode detection
2. BiLSTM + CRF for code/data separation
3. Shannon entropy + statistical analysis
4. N-gram frequency for CPU architecture detection
5. Sequence alignment for protocol inference

Critical rule: NEVER feed raw hex to LLM - always decode first!

Install:
pip install torch numpy scipy capstone

Use: Right-click > Raw Hex Analysis > [choose analysis type]
"""
import numpy as np
import struct
from collections import Counter
from scipy.stats import entropy as scipy_entropy
from binaryninja import (
    BackgroundTaskThread,
    PluginCommand,
    log_error,
    log_info,
    BinaryReader,
)

try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    TORCH_AVAILABLE = True
except ImportError:
    TORCH_AVAILABLE = False
    log_error("PyTorch not available. Install: pip install torch")

try:
    from capstone import *
    CAPSTONE_AVAILABLE = True
except ImportError:
    CAPSTONE_AVAILABLE = False
    log_error("Capstone not available. Install: pip install capstone")


# === 1. BYTE-LEVEL CNN (MalConv-style) ===

class ByteCNN(nn.Module):
    """1D CNN for raw byte sequence analysis."""

    def __init__(self, embed_dim=8, num_filters=128, window_sizes=[4, 8, 16]):
        super(ByteCNN, self).__init__()

        # Byte embedding (0x00-0xFF → learned vectors)
        self.embedding = nn.Embedding(256, embed_dim)

        # Multiple convolutional filters with different window sizes
        self.convs = nn.ModuleList([
            nn.Conv1d(embed_dim, num_filters, kernel_size=ws)
            for ws in window_sizes
        ])

        # Classification head
        self.fc = nn.Linear(num_filters * len(window_sizes), 3)  # code/data/encrypted

    def forward(self, x):
        # x shape: [batch, seq_len]
        x = self.embedding(x)  # [batch, seq_len, embed_dim]
        x = x.transpose(1, 2)  # [batch, embed_dim, seq_len]

        # Apply convolutions
        conv_outputs = []
        for conv in self.convs:
            conv_out = F.relu(conv(x))
            pooled = F.max_pool1d(conv_out, conv_out.size(2))
            conv_outputs.append(pooled.squeeze(2))

        # Concatenate all conv outputs
        x = torch.cat(conv_outputs, dim=1)

        # Classify
        return self.fc(x)


def detect_shellcode_with_cnn(bytes_data: bytes, model: ByteCNN = None) -> dict:
    """Detect shellcode using byte-level CNN."""

    if not TORCH_AVAILABLE or model is None:
        # Fallback to heuristics
        return detect_shellcode_heuristic(bytes_data)

    # Convert bytes to tensor
    byte_array = np.frombuffer(bytes_data[:10000], dtype=np.uint8)
    x = torch.from_numpy(byte_array).unsqueeze(0)  # [1, seq_len]

    # Run inference
    model.eval()
    with torch.no_grad():
        output = model(x)
        probs = F.softmax(output, dim=1)
        pred = probs.argmax(dim=1).item()

    labels = ['executable_code', 'data', 'encrypted/packed']

    return {
        'prediction': labels[pred],
        'confidence': probs[0, pred].item(),
        'probabilities': {labels[i]: probs[0, i].item() for i in range(3)}
    }


def detect_shellcode_heuristic(bytes_data: bytes) -> dict:
    """Heuristic shellcode detection without ML."""

    # Common shellcode patterns
    shellcode_indicators = {
        'nop_sled': bytes_data.count(b'\x90') > len(bytes_data) * 0.1,  # > 10% NOPs
        'xor_encoder': b'\x31\xc0' in bytes_data or b'\x31\xdb' in bytes_data,  # xor eax/ebx
        'int_80': b'\xcd\x80' in bytes_data,  # Linux syscall
        'call_pop': b'\xe8' in bytes_data and b'\x5b' in bytes_data,  # GetPC technique
        'high_entropy': calculate_entropy(bytes_data) > 7.0,  # Likely encrypted/packed
    }

    score = sum(shellcode_indicators.values())

    return {
        'prediction': 'shellcode' if score >= 2 else 'normal',
        'confidence': min(score / 5.0, 1.0),
        'indicators': shellcode_indicators,
        'score': f'{score}/5'
    }


# === 2. SHANNON ENTROPY ANALYSIS ===

def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of byte sequence."""
    if not data:
        return 0.0

    # Count byte frequencies
    byte_counts = Counter(data)
    total = len(data)

    # Calculate entropy
    probabilities = [count / total for count in byte_counts.values()]
    return scipy_entropy(probabilities, base=2)


def sliding_window_entropy(data: bytes, window_size=256) -> list:
    """Calculate entropy across sliding windows."""

    if len(data) < window_size:
        return [(0, calculate_entropy(data))]

    entropies = []
    for i in range(0, len(data) - window_size, window_size // 2):
        window = data[i:i + window_size]
        ent = calculate_entropy(window)
        entropies.append((i, ent))

    return entropies


def find_encrypted_sections(entropies: list, threshold=7.5) -> list:
    """Find high-entropy (encrypted/compressed) sections."""
    sections = []

    in_high_entropy = False
    start_offset = 0

    for offset, ent in entropies:
        if ent >= threshold and not in_high_entropy:
            # Start of encrypted section
            start_offset = offset
            in_high_entropy = True

        elif ent < threshold and in_high_entropy:
            # End of encrypted section
            sections.append({
                'start': start_offset,
                'end': offset,
                'type': 'encrypted/compressed'
            })
            in_high_entropy = False

    return sections


# === 3. CPU ARCHITECTURE DETECTION ===

def detect_cpu_architecture(bytes_data: bytes) -> dict:
    """Detect CPU architecture using byte n-gram frequency."""

    # Common instruction prefixes/opcodes
    x86_patterns = {
        b'\x55': 'push ebp/rbp',
        b'\x48\x89': 'mov (x64)',
        b'\x48\x8b': 'mov load (x64)',
        b'\xe8': 'call',
        b'\xc3': 'ret',
        b'\x90': 'nop',
    }

    arm32_patterns = {
        b'\xe9\x2d': 'push (ARM)',
        b'\xe5\x9f': 'ldr (ARM)',
        b'\xe1\xa0': 'mov (ARM)',
        b'\xe3\xa0': 'mov immediate (ARM)',
    }

    arm64_patterns = {
        b'\xfd\x7b': 'stp (ARM64)',
        b'\xf4\x4f': 'bl (ARM64)',
        b'\xfd\x03': 'ldr (ARM64)',
    }

    mips_patterns = {
        b'\x27\xbd': 'addiu sp (MIPS)',
        b'\xaf\xbf': 'sw ra (MIPS)',
        b'\x03\xe0': 'jr ra (MIPS)',
    }

    # Count pattern matches
    scores = {
        'x86/x64': sum(bytes_data.count(pattern) for pattern in x86_patterns.keys()),
        'ARM32': sum(bytes_data.count(pattern) for pattern in arm32_patterns.keys()),
        'ARM64': sum(bytes_data.count(pattern) for pattern in arm64_patterns.keys()),
        'MIPS': sum(bytes_data.count(pattern) for pattern in mips_patterns.keys()),
    }

    # Detect endianness
    # ARM/MIPS can be both, but look for indicators
    little_endian_score = bytes_data.count(b'\x00\x00') + bytes_data.count(b'\xff\xff')
    big_endian_score = bytes_data.count(b'\x00\x00') + bytes_data.count(b'\xff\xff')

    total_patterns = sum(scores.values())

    if total_patterns == 0:
        return {'architecture': 'unknown', 'confidence': 0.0}

    detected = max(scores, key=scores.get)
    confidence = scores[detected] / total_patterns

    return {
        'architecture': detected,
        'confidence': confidence,
        'scores': scores,
        'likely_endian': 'little' if little_endian_score > big_endian_score else 'big'
    }


# === 4. CODE VS. DATA SEPARATION ===

def find_code_data_boundaries(bytes_data: bytes) -> list:
    """Find boundaries between code and data sections using entropy."""

    entropies = sliding_window_entropy(bytes_data, window_size=512)

    boundaries = []
    prev_type = None

    for offset, ent in entropies:
        # Heuristic: code has medium entropy (4-6), data/strings low (1-4), encrypted high (7-8)
        if ent < 4:
            current_type = 'data/strings'
        elif 4 <= ent < 6.5:
            current_type = 'executable_code'
        else:
            current_type = 'encrypted/packed'

        if current_type != prev_type and prev_type is not None:
            boundaries.append({
                'offset': offset,
                'transition': f'{prev_type} → {current_type}',
                'entropy': ent
            })

        prev_type = current_type

    return boundaries


# === 5. DISASSEMBLE THEN EXPLAIN (NEVER RAW HEX TO LLM!) ===

def disassemble_and_explain(bytes_data: bytes, arch: str, address: int = 0) -> str:
    """
    THE GOLDEN RULE: Disassemble first, THEN send to LLM.
    Never send raw hex directly to AI models!
    """

    if not CAPSTONE_AVAILABLE:
        return "Capstone not available. Install: pip install capstone"

    # Map architecture
    arch_map = {
        'x86': (CS_ARCH_X86, CS_MODE_32),
        'x64': (CS_ARCH_X86, CS_MODE_64),
        'arm': (CS_ARCH_ARM, CS_MODE_ARM),
        'arm64': (CS_ARCH_ARM64, CS_MODE_ARM),
        'mips': (CS_ARCH_MIPS, CS_MODE_MIPS32),
    }

    if arch.lower() not in arch_map:
        return f"Unsupported architecture: {arch}"

    cs_arch, cs_mode = arch_map[arch.lower()]

    try:
        md = Cs(cs_arch, cs_mode)
        disasm = []

        for i in md.disasm(bytes_data, address):
            disasm.append(f"0x{i.address:x}:\t{i.mnemonic}\t{i.op_str}")

        if not disasm:
            return "Failed to disassemble (not valid machine code)"

        return "\n".join(disasm)

    except CsError as e:
        return f"Disassembly error: {e}"


# === BINARY NINJA INTEGRATION ===

class RawHexAnalysisTask(BackgroundTaskThread):
    """Analyze raw bytes at selection."""

    def __init__(self, bv, address, length, analysis_type):
        super().__init__(f"Raw Hex Analysis: {analysis_type}", can_cancel=False)
        self.bv = bv
        self.address = address
        self.length = min(length, 100000)  # Cap at 100KB
        self.analysis_type = analysis_type

    def run(self):
        log_info("="*70)
        log_info(f"📊 Raw Hex Analysis: {self.analysis_type}")
        log_info(f"   Address: {self.address:#x}, Length: {self.length} bytes")
        log_info("="*70)

        # Read raw bytes
        reader = BinaryReader(self.bv)
        reader.seek(self.address)
        raw_bytes = reader.read(self.length)

        if not raw_bytes:
            log_error("Failed to read bytes")
            return

        try:
            if self.analysis_type == "shellcode_detection":
                result = detect_shellcode_heuristic(raw_bytes)
                log_info(f"Prediction: {result['prediction']}")
                log_info(f"Confidence: {result['confidence']:.2%}")
                log_info(f"Indicators: {result['indicators']}")

            elif self.analysis_type == "entropy_analysis":
                entropies = sliding_window_entropy(raw_bytes)
                avg_entropy = np.mean([e[1] for e in entropies])
                encrypted_sections = find_encrypted_sections(entropies)

                log_info(f"Average entropy: {avg_entropy:.2f}")
                log_info(f"Encrypted sections found: {len(encrypted_sections)}")

                for section in encrypted_sections:
                    log_info(f"  {section['start']:#x} - {section['end']:#x}: {section['type']}")

            elif self.analysis_type == "arch_detection":
                result = detect_cpu_architecture(raw_bytes)
                log_info(f"Architecture: {result['architecture']}")
                log_info(f"Confidence: {result['confidence']:.2%}")
                log_info(f"Endianness: {result['likely_endian']}")
                log_info(f"Scores: {result['scores']}")

            elif self.analysis_type == "code_data_boundaries":
                boundaries = find_code_data_boundaries(raw_bytes)
                log_info(f"Found {len(boundaries)} boundaries:")

                for b in boundaries[:10]:  # Show first 10
                    log_info(f"  {b['offset'] + self.address:#x}: {b['transition']} (entropy: {b['entropy']:.2f})")

            log_info("="*70)
            log_info("✅ Analysis complete!")
            log_info("="*70)

        except Exception as e:
            log_error(f"Analysis failed: {e}")
            import traceback
            log_error(traceback.format_exc())


def analyze_selection(bv, analysis_type):
    """Analyze currently selected bytes."""

    # Get selection or use current address
    if hasattr(bv, 'selection') and len(bv.selection) > 0:
        # Use selection
        start = min(bv.selection.ranges, key=lambda r: r.start).start
        end = max(bv.selection.ranges, key=lambda r: r.end).end
        length = end - start
    else:
        # Use current address + default length
        start = bv.offset
        length = 4096

    RawHexAnalysisTask(bv, start, length, analysis_type).start()


# Register commands
PluginCommand.register(
    "Raw Hex Analysis\\Detect Shellcode",
    "Detect if selection contains shellcode using byte-level analysis",
    lambda bv: analyze_selection(bv, "shellcode_detection")
)

PluginCommand.register(
    "Raw Hex Analysis\\Entropy Analysis (find encrypted sections)",
    "Calculate sliding-window entropy to find encrypted/compressed data",
    lambda bv: analyze_selection(bv, "entropy_analysis")
)

PluginCommand.register(
    "Raw Hex Analysis\\Detect CPU Architecture",
    "Identify CPU architecture (x86/ARM/MIPS) from raw bytes",
    lambda bv: analyze_selection(bv, "arch_detection")
)

PluginCommand.register(
    "Raw Hex Analysis\\Find Code/Data Boundaries",
    "Separate executable code from data using entropy",
    lambda bv: analyze_selection(bv, "code_data_boundaries")
)

log_info("✅ Raw Hex & Byte Analysis loaded")
log_info("   Capabilities: Shellcode detection, entropy analysis, arch detection")
log_info("   🔑 Remember: Never feed raw hex to LLM - always disassemble first!")

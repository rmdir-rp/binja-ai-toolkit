#!/bin/bash
# Binary Ninja Auto AI Analyzer - Easy Installer
# For public GitHub distribution

set -e

echo "=========================================="
echo "Binary Ninja Auto AI Analyzer Installer"
echo "=========================================="
echo ""

# Detect OS
if [[ "$OSTYPE" == "darwin"* ]]; then
    PLUGIN_DIR="$HOME/Library/Application Support/Binary Ninja/plugins"
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    PLUGIN_DIR="$HOME/.binaryninja/plugins"
else
    echo "❌ Unsupported OS: $OSTYPE"
    echo "Please manually copy plugins/*.py to your Binary Ninja plugins folder"
    exit 1
fi

echo "✓ Detected OS: $OSTYPE"
echo "✓ Plugin directory: $PLUGIN_DIR"
echo ""

# Check if Binary Ninja plugins directory exists
if [ ! -d "$PLUGIN_DIR" ]; then
    echo "⚠️  Binary Ninja plugins directory not found!"
    echo "   Creating: $PLUGIN_DIR"
    mkdir -p "$PLUGIN_DIR"
fi

# Copy plugins
echo "Installing plugins..."
for plugin in plugins/*.py; do
    if [ -f "$plugin" ]; then
        plugin_name=$(basename "$plugin")
        echo "  → $plugin_name"
        cp "$plugin" "$PLUGIN_DIR/"
    fi
done

echo ""
echo "=========================================="
echo "✅ Installation Complete!"
echo "=========================================="
echo ""
echo "What was installed:"
echo "  • binja_auto_ai_analyzer.py - Auto security analysis"
echo "  • binja_eval_server.py - Security checks server"
echo "  • binja_eval_mcp.py - MCP integration"
echo ""
echo "How to use:"
echo "  1. Open Binary Ninja"
echo "  2. Load any binary file"
echo "  3. Go to: Plugins → AI Security → Run Auto Analysis"
echo "  4. Wait for analysis (progress shown in log)"
echo "  5. View AI comments on suspicious functions!"
echo ""
echo "Features:"
echo "  ✓ Finds unreferenced functions (backdoors)"
echo "  ✓ Detects overly complex code (obfuscation)"
echo "  ✓ Tags suspicious function names"
echo "  ✓ Identifies indirect calls"
echo "  ✓ Adds detailed AI comments to functions"
echo "  ✓ No external dependencies required"
echo ""
echo "For advanced features (ML Triage, RAG), install:"
echo "  pip3 install lightgbm scikit-learn pandas"
echo ""
echo "Questions? Issues? https://github.com/yourname/binja-ai-analyzer"
echo ""

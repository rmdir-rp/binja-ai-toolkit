#!/bin/bash
# Binary Ninja AI Security Toolkit - Team Setup Script
# Run this to quickly set up the toolkit

set -e

echo "🔧 Binary Ninja AI Security Toolkit - Setup"
echo "=========================================="
echo ""

# Check if Ollama is installed
if ! command -v ollama &> /dev/null; then
    echo "❌ Ollama not found!"
    echo "   Install it first:"
    echo "   macOS:  brew install ollama"
    echo "   Linux:  curl -fsSL https://ollama.com/install.sh | sh"
    exit 1
fi

echo "✅ Ollama is installed"

# Check if model is downloaded
if ollama list | grep -q "qwen2.5-coder:7b"; then
    echo "✅ qwen2.5-coder:7b model is already downloaded"
else
    echo "📥 Downloading qwen2.5-coder:7b model (~4.7GB)..."
    echo "   This may take a few minutes..."
    ollama pull qwen2.5-coder:7b
    echo "✅ Model downloaded"
fi

echo ""
echo "🔍 Binary Ninja plugins folder:"

# Detect OS and show plugins folder
if [[ "$OSTYPE" == "darwin"* ]]; then
    PLUGIN_DIR="$HOME/Library/Application Support/Binary Ninja/plugins"
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    PLUGIN_DIR="$HOME/.binaryninja/plugins"
else
    echo "⚠️  Unknown OS - please manually locate your Binary Ninja plugins folder"
    exit 1
fi

echo "   $PLUGIN_DIR"
echo ""

# Check if Binary Ninja plugins folder exists
if [ ! -d "$PLUGIN_DIR" ]; then
    echo "⚠️  Binary Ninja plugins folder not found."
    echo "   Have you run Binary Ninja at least once?"
    echo "   Or manually find it via: Plugins > Open Plugin Folder"
    exit 1
fi

echo "✅ Binary Ninja plugins folder found"
echo ""

# Offer to install plugins
echo "📦 Available plugins:"
echo "   1. binja_ai_security_chat.py      (⭐ Interactive security researcher)"
echo "   2. binja_ai_explain.py            (Basic function explanation)"
echo "   3. binja_ai_security_researcher.py (Security analysis)"
echo "   4. binja_ai_vulnerability_scanner.py (Bulk scanner)"
echo ""

read -p "Install plugins? (y/n): " -n 1 -r
echo ""

if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "📋 Installing plugins..."

    SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

    for plugin in extras/*.py; do
        if [ -f "$plugin" ]; then
            cp "$plugin" "$PLUGIN_DIR/"
            echo "   ✅ Installed $(basename "$plugin")"
        fi
    done

    echo ""
    echo "✅ All plugins installed!"
    echo "   🔄 Remember to restart Binary Ninja"
else
    echo "⏭️  Skipping plugin installation"
    echo "   You can manually copy files from extras/ to:"
    echo "   $PLUGIN_DIR"
fi

echo ""
echo "═══════════════════════════════════════════"
echo "✨ Setup Complete!"
echo "═══════════════════════════════════════════"
echo ""
echo "Next steps:"
echo "  1. Restart Binary Ninja (if it's running)"
echo "  2. Open a binary file"
echo "  3. Right-click in a function"
echo "  4. Look for 'AI Security Chat' menu"
echo ""
echo "📖 Read SECURITY_TEAM_GUIDE.md for full documentation"
echo ""
echo "Happy hunting! 🎯"

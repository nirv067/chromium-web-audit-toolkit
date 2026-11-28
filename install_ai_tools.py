#!/usr/bin/env python3
"""
Installer for the Chromium Web Audit toolkit across supported MCP clients:
- Google Antigravity
- Claude Desktop
- Cursor IDE
- Windsurf (Codeium)
- Codex / OpenAI agents
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Add src to path so it can run standalone
sys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))

from chromium_audit.install import (
    install_all,
    install_antigravity,
    install_claude,
    install_cursor,
    install_windsurf,
    install_codex,
)


def main():
    parser = argparse.ArgumentParser(description="Configure Chromium Web Audit for supported MCP clients")
    parser.add_argument(
        '--target',
        choices=['all', 'antigravity', 'claude', 'cursor', 'windsurf', 'codex'],
        default='all',
        help='Target AI assistant to configure (default: all)',
    )
    parser.add_argument(
        '--state-dir',
        type=Path,
        default=Path(__file__).resolve().parent / 'work' / 'chromium-audit-state',
        help='State directory path',
    )
    parser.add_argument(
        '--output-dir',
        type=Path,
        default=Path(__file__).resolve().parents[1] / 'outputs' / 'audits',
        help='Output directory path',
    )
    args = parser.parse_args()

    project_dir = Path(__file__).resolve().parent
    state_dir = args.state_dir.resolve()
    output_dir = args.output_dir.resolve()

    print(f"📦 Installing Chromium Web Audit configuration for target: {args.target}")
    print(f"📁 Project: {project_dir}")
    print(f"📁 State Dir: {state_dir}")
    print(f"📁 Output Dir: {output_dir}\n")

    results = []
    if args.target == 'all':
        results = install_all(project_dir, state_dir, output_dir)
    elif args.target == 'antigravity':
        results = [install_antigravity(project_dir, state_dir, output_dir)]
    elif args.target == 'claude':
        results = [install_claude(project_dir, state_dir, output_dir)]
    elif args.target == 'cursor':
        results = [install_cursor(project_dir, state_dir, output_dir)]
    elif args.target == 'windsurf':
        results = [install_windsurf(project_dir, state_dir, output_dir)]
    elif args.target == 'codex':
        results = [install_codex(project_dir, state_dir, output_dir)]

    print(json.dumps(results, indent=2))
    print("\n✅ Configuration complete! Please restart or reload tools in your AI assistants.")


if __name__ == '__main__':
    main()

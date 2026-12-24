#!/usr/bin/env python3
"""Verifies Git index contains no /dev/ files or banned local AI agent configuration files."""

from pathlib import Path
import subprocess
import sys

BANNED_EXACT = {
    "AGENTS.md",
    "AGENTS.local.md",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "QWEN.md",
    "QWEN.local.md",
    "GEMINI.md",
    "GEMINI.local.md",
    ".mcp.json",
    ".aider.conf.yml",
    ".aiderignore",
    ".aider.input.history",
    ".aider.chat.history.md",
    ".github/copilot-instructions.md",
}

BANNED_SEGMENTS = {
    ".codex",
    ".qwen",
    ".claude",
    ".agents",
    ".agent",
    ".gemini",
    ".cursor",
    ".cursorrules",
    ".windsurf",
    ".windsurfrules",
    ".roo",
    ".roorules",
    ".cline",
    ".clinerules",
    ".continue",
    ".junie",
    ".openhands",
}


BANNED_EXACT_LOWER = {p.lower() for p in BANNED_EXACT}
BANNED_SEGMENTS_LOWER = {s.lower() for s in BANNED_SEGMENTS}


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    res = subprocess.run(["git", "ls-files", "-z"], cwd=repo_root, capture_output=True, check=True)
    violations: list[str] = []
    for raw in res.stdout.decode("utf-8", errors="surrogateescape").split("\0"):
        path = raw.strip().replace("\\", "/")
        if not path:
            continue
        lower_path = path.lower()
        if lower_path == "dev" or lower_path.startswith("dev/"):
            violations.append(f"Tracked /dev/ path: {path}")
            continue
        parts = lower_path.split("/")
        if parts[-1] in BANNED_EXACT_LOWER or lower_path in BANNED_EXACT_LOWER:
            violations.append(f"Banned local agent file: {path}")
            continue
        if any(seg in BANNED_SEGMENTS_LOWER for seg in parts):
            violations.append(f"Banned local agent dir/file: {path}")
            continue
        if lower_path.startswith((".github/instructions/", ".github/prompts/", ".github/agents/")):
            violations.append(f"Banned local agent workflow path: {path}")

    if violations:
        print("Repository hygiene check FAILED:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print("Repository hygiene check PASSED: clean Git index.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

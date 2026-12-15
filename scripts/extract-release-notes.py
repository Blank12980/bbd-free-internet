#!/usr/bin/env python3
"""Extract release notes for a given tag from CHANGELOG.md."""

from __future__ import annotations

import argparse
import pathlib
import re
import sys


def extract_section(changelog_text: str, version: str) -> str:
    """Return the markdown body for `## [<version>]` from Keep a Changelog text."""
    header_re = re.compile(
        rf"^## \[{re.escape(version)}\](?:\s*-\s*.*)?\s*$"
    )
    next_section_re = re.compile(r"^## ")

    lines = changelog_text.splitlines()
    capture = False
    collected: list[str] = []

    for line in lines:
        if not capture:
            if header_re.match(line):
                capture = True
            continue
        if next_section_re.match(line):
            break
        collected.append(line)

    if not capture:
        raise ValueError(f"Section '## [{version}]' not found in CHANGELOG.md")

    while collected and not collected[0].strip():
        collected.pop(0)
    while collected and not collected[-1].strip():
        collected.pop()

    if not collected:
        raise ValueError(f"Section '## [{version}]' in CHANGELOG.md is empty")

    return "\n".join(collected)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Extract release notes for a tag from CHANGELOG.md."
    )
    parser.add_argument("tag", help="Release tag (e.g. v1.0.5 or 1.0.5)")
    parser.add_argument(
        "output_path",
        nargs="?",
        help="Optional output markdown file path (prints to stdout when omitted)",
    )
    parser.add_argument(
        "--changelog",
        default="CHANGELOG.md",
        help="Path to CHANGELOG.md (default: CHANGELOG.md)",
    )
    args = parser.parse_args()

    raw_tag = args.tag.strip()
    version = raw_tag.lstrip("vV")
    if not version:
        print("Error: tag cannot be empty", file=sys.stderr)
        return 1

    display_tag = raw_tag if raw_tag.lower().startswith("v") else f"v{version}"

    changelog_path = pathlib.Path(args.changelog)
    if not changelog_path.is_file():
        print(f"Error: changelog not found: {changelog_path}", file=sys.stderr)
        return 1

    changelog_text = changelog_path.read_text(encoding="utf-8")
    try:
        body = extract_section(changelog_text, version)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    rendered = f"## Изменено в {display_tag}\n\n{body}\n"

    if args.output_path:
        out_path = pathlib.Path(args.output_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

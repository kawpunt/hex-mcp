#!/usr/bin/env python3
"""Offline static source-code route & dangerous-sink indexer.

100% offline, Python standard library only. Indexes candidate sinks and route
definitions (file:line + snippet) for manual white-box source-to-sink tracing.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any, Dict, Iterable, List, Sequence, Tuple


SOURCE_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".php",
    ".java", ".kt", ".go", ".cs", ".rb",
}

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build",
    "venv", ".venv", "__pycache__", "target", ".next",
}

# (Category, Priority, Pattern)
SINK_RULES: List[Tuple[str, int, re.Pattern[str]]] = [
    (
        "Command Exec",
        1,
        re.compile(
            r"\b(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output)|"
            r"child_process\.(?:exec|execSync|spawn)|Runtime\.getRuntime\(\)\.exec|"
            r"shell_exec|passthru|proc_open)\s*\("
        ),
    ),
    (
        "Deserialization",
        1,
        re.compile(
            r"\b(?:pickle\.loads?|yaml\.unsafe_load|yaml\.load\s*\(|"
            r"ObjectInputStream|readObject\s*\(|unserialize\s*\(|BinaryFormatter|Marshal\.load)\b"
        ),
    ),
    (
        "SQLi/ORM",
        2,
        re.compile(
            r"(?:\.(?:raw|extra|execute|exec|query)\s*\([^)]*(?:\+|%|\$\{|f[\"'])|"
            r"\bSELECT\b.+\bFROM\b.*(?:\+|\$\{|%s|\{\})|\$where\b)"
        ),
    ),
    (
        "SSRF",
        2,
        re.compile(
            r"\b(?:requests\.(?:get|post|put|request)|urllib\.request\.urlopen|"
            r"httpx\.(?:get|post|request)|axios\.(?:get|post|request)|"
            r"RestTemplate|WebClient|http\.Get|curl_exec)\s*\("
        ),
    ),
    (
        "SSTI/Template",
        2,
        re.compile(
            r"\b(?:render_template_string|jinja2\.Template|Template\s*\([^)]*req|"
            r"ejs\.render|pug\.render|Handlebars\.compile)\b"
        ),
    ),
    (
        "Path Traversal",
        3,
        re.compile(
            r"\b(?:sendFile|send_file|send_from_directory|FileResponse|"
            r"os\.path\.join|path\.join|path\.resolve|FileInputStream)\s*\("
        ),
    ),
    (
        "Auth/JWT",
        2,
        re.compile(
            r"(?:verify_signature[\"']?\s*:\s*False|verify\s*=\s*False|"
            r"algorithms\s*=\s*\[[^\]]*none|jwt\.decode\s*\()"
        ),
    ),
    (
        "Route Definition",
        4,
        re.compile(
            r"(?:@(?:app|router|bp)\.(?:route|get|post|put|patch|delete)|"
            r"\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\(|"
            r"@(?:GetMapping|PostMapping|PutMapping|DeleteMapping|RequestMapping)|"
            r"\[Http(?:Get|Post|Put|Delete|Patch)\]|http\.HandleFunc)"
        ),
    ),
]


def iter_source_files(inputs: Sequence[str]) -> Iterable[pathlib.Path]:
    for p_str in inputs:
        p = pathlib.Path(p_str)
        if p.is_file():
            yield p
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if any(part in SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file() and child.suffix.lower() in SOURCE_EXTENSIONS:
                    if child.name.endswith(".min.js"):
                        continue
                    yield child
        else:
            print(f"[audit_sinks] warning: path not found: {p}", file=sys.stderr)


def cmd_scan(args: argparse.Namespace) -> int:
    candidates: List[Dict[str, Any]] = []

    for fpath in iter_source_files(args.input):
        lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
        fname = str(fpath)
        for lineno, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("//", "#", "*")):
                continue
            for cat, prio, pat in SINK_RULES:
                if pat.search(raw_line):
                    snippet = stripped[:140].replace("|", "\\|")
                    candidates.append({
                        "priority": prio,
                        "category": cat,
                        "file": fname,
                        "line": lineno,
                        "snippet": snippet,
                    })
                    break

    candidates.sort(key=lambda c: (c["priority"], c["file"], c["line"]))
    if args.max_findings and args.max_findings > 0:
        candidates = candidates[: args.max_findings]

    counts: Dict[str, int] = {}
    for c in candidates:
        counts[c["category"]] = counts.get(c["category"], 0) + 1

    md_lines = [
        "# White-Box Source-Code Sink & Route Candidates",
        "",
        f"- **Indexed Candidates:** {len(candidates)} (trace user input & auth middleware manually before confirming)",
        "",
        "## Summary by Category",
        "",
        "| Category | Count |",
        "| :--- | :---: |",
    ]
    for cat, cnt in sorted(counts.items(), key=lambda x: (-x[1], x[0])):
        md_lines.append(f"| {cat} | {cnt} |")

    md_lines.extend([
        "",
        "## Prioritized Locations",
        "",
        "| Priority | Category | Location | Code Snippet |",
        "| :---: | :--- | :--- | :--- |",
    ])
    for c in candidates:
        md_lines.append(f"| P{c['priority']} | {c['category']} | `{c['file']}:{c['line']}` | `{c['snippet']}` |")

    md_text = "\n".join(md_lines) + "\n"
    data = {"counts": counts, "candidates": candidates}

    if args.json_out:
        jp = pathlib.Path(args.json_out)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    if args.output:
        op = pathlib.Path(args.output)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(md_text, encoding="utf-8")
        print(f"[audit_sinks] wrote {len(candidates)} candidates to {op}", file=sys.stderr)
    else:
        sys.stdout.write(md_text)

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Offline source-code route and sink indexer.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="Scan source files/directories for routes and dangerous sinks.")
    p_scan.add_argument("--input", nargs="+", required=True, help="Source files or directories.")
    p_scan.add_argument("--max-findings", type=int, default=300, help="Cap indexed findings.")
    p_scan.add_argument("-o", "--output", help="Markdown report output file.")
    p_scan.add_argument("--json-out", help="Optional JSON output file.")
    p_scan.set_defaults(func=cmd_scan)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

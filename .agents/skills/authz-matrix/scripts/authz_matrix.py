#!/usr/bin/env python3
"""Authorization matrix generator and differential HTTP response comparer.

100% offline, Python standard library only. Supports IDOR/BOLA, BFLA,
multi-tenant, and legacy API version differential testing.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any, Dict, List, Set, Tuple


HIGH_RISK_METHODS = {"DELETE", "PUT", "PATCH", "POST"}


def risk_score(method: str, endpoint: str) -> int:
    score = 0
    low = endpoint.lower()
    if method.upper() in HIGH_RISK_METHODS:
        score += 2
    if re.search(r"\{[^}]+\}|:[a-z_]+|/\d+|_id\b|id=", low):
        score += 3
    if any(k in low for k in ("admin", "internal", "role", "billing", "export", "delete", "grant")):
        score += 3
    if "/v1/" in low or "/mobile" in low:
        score += 1
    return score


def parse_endpoints(ep_path: pathlib.Path) -> List[Tuple[str, str]]:
    text = ep_path.read_text(encoding="utf-8", errors="ignore").strip()
    if not text:
        return []

    # Try OpenAPI / Swagger JSON auto-detection
    if ep_path.suffix.lower() == ".json" or text.startswith("{"):
        try:
            spec = json.loads(text)
            if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
                items: List[Tuple[str, str]] = []
                for path_str, path_obj in spec["paths"].items():
                    if not isinstance(path_obj, dict):
                        continue
                    for m in path_obj:
                        if m.lower() in {"get", "post", "put", "patch", "delete"}:
                            items.append((m.upper(), path_str))
                return items
        except json.JSONDecodeError:
            pass

    parsed: List[Tuple[str, str]] = []
    seen: set[Tuple[str, str]] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            pair = (parts[0].upper(), parts[1].strip())
        else:
            pair = ("GET", line)
        if pair not in seen:
            seen.add(pair)
            parsed.append(pair)
    return parsed


def cmd_init(args: argparse.Namespace) -> int:
    ep_path = pathlib.Path(args.endpoints)
    if not ep_path.is_file():
        print(f"[authz_matrix] error: endpoints file not found: {ep_path}", file=sys.stderr)
        return 1

    roles = [r.strip() for r in args.roles.split(",") if r.strip()]
    endpoints = parse_endpoints(ep_path)
    endpoints.sort(key=lambda item: (-risk_score(item[0], item[1]), item[1], item[0]))

    headers = ["Method", "Endpoint", *roles, "API Diff (v1/v2 or Mobile/Web)", "Status", "Notes"]
    lines = [
        "# Authorization & Differential Testing Matrix",
        "",
        f"- **Source:** `{ep_path}`",
        f"- **Roles:** {', '.join(f'`{r}`' for r in roles)}",
        f"- **Total Endpoints:** {len(endpoints)}",
        "",
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join([":---"] * len(headers)) + " |",
    ]

    for method, ep in endpoints:
        role_cells = ["[ ]" for _ in roles]
        row = [f"`{method}`", f"`{ep}`", *role_cells, "Not tested", "Pending", ""]
        lines.append("| " + " | ".join(row) + " |")

    md = "\n".join(lines) + "\n"
    if args.output:
        out_p = pathlib.Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md, encoding="utf-8")
        print(f"[authz_matrix] wrote matrix ({len(endpoints)} endpoints) to {out_p}", file=sys.stderr)
    else:
        sys.stdout.write(md)
    return 0


def split_http_response(raw: str) -> Tuple[str, str]:
    """Split optional HTTP status/headers from body on first blank line."""
    lines = raw.splitlines()
    if lines and lines[0].upper().startswith("HTTP/"):
        status_line = lines[0].strip()
        for idx, line in enumerate(lines[1:], start=1):
            if line.strip() == "":
                return status_line, "\n".join(lines[idx + 1 :])
        return status_line, ""
    return "(no HTTP status line)", raw


def collect_json_keys(obj: Any, prefix: str = "") -> Set[str]:
    keys: Set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            keys.add(full)
            keys |= collect_json_keys(v, full)
    elif isinstance(obj, list) and obj:
        keys |= collect_json_keys(obj[0], f"{prefix}[]")
    return keys


def cmd_diff(args: argparse.Namespace) -> int:
    base_p = pathlib.Path(args.baseline)
    test_p = pathlib.Path(args.test)
    if not base_p.is_file() or not test_p.is_file():
        print("[authz_matrix] error: baseline or test file not found", file=sys.stderr)
        return 1

    base_status, base_body = split_http_response(base_p.read_text(encoding="utf-8", errors="ignore"))
    test_status, test_body = split_http_response(test_p.read_text(encoding="utf-8", errors="ignore"))

    markers = [m.strip() for m in (args.sensitive_markers or "").split(",") if m.strip()]
    leaked_markers = [m for m in markers if m in test_body]

    identical_body = base_body.strip() == test_body.strip()
    if leaked_markers:
        verdict = "POTENTIAL_LEAK"
    elif identical_body and base_body.strip():
        verdict = "IDENTICAL_BODY"
    else:
        verdict = "DIFFERENT"

    print(f"Verdict: {verdict}")
    print(f"Baseline Status: {base_status} | Body Bytes: {len(base_body)}")
    print(f"Test Status:     {test_status} | Body Bytes: {len(test_body)}")
    print(f"Length Delta:    {len(test_body) - len(base_body):+d} bytes")

    if markers:
        print(f"Canary Markers Found in Test: {leaked_markers if leaked_markers else 'None'}")

    try:
        j_base = json.loads(base_body)
        j_test = json.loads(test_body)
        k_base = collect_json_keys(j_base)
        k_test = collect_json_keys(j_test)
        shared = sorted(k_base & k_test)
        only_base = sorted(k_base - k_test)
        only_test = sorted(k_test - k_base)
        print(f"JSON Keys Shared ({len(shared)}): {shared[:15]}")
        if only_base:
            print(f"JSON Keys Only in Baseline ({len(only_base)}): {only_base[:10]}")
        if only_test:
            print(f"JSON Keys Only in Test ({len(only_test)}): {only_test[:10]}")
    except json.JSONDecodeError:
        pass

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate authorization test matrices and compare HTTP responses offline."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Build a Markdown role/version authz testing matrix.")
    p_init.add_argument("--endpoints", required=True, help="Endpoints file (METHOD /path) or OpenAPI JSON.")
    p_init.add_argument("--roles", default="Unauth,UserA,UserB,Admin", help="Comma-separated test roles.")
    p_init.add_argument("-o", "--output", help="Markdown matrix output file.")
    p_init.set_defaults(func=cmd_init)

    p_diff = sub.add_parser("diff", help="Compare baseline vs test HTTP response files for IDOR/BFLA.")
    p_diff.add_argument("--baseline", required=True, help="Authorized baseline response file (e.g., UserA).")
    p_diff.add_argument("--test", required=True, help="Cross-user or lower-privilege response file.")
    p_diff.add_argument("--sensitive-markers", help="Comma-separated canary strings owned by UserA.")
    p_diff.set_defaults(func=cmd_diff)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

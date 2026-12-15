#!/usr/bin/env python3
"""Engagement scaffolding, programmatic scope validation, and tool preflight CLI.

100% offline, Python standard library only.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import pathlib
import re
import shutil
import sys
from typing import Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse


TOOL_CATEGORIES = {
    "Core": ["python", "git", "curl"],
    "Recon": ["subfinder", "amass", "assetfinder", "alterx", "puredns", "dnsx", "asnmap"],
    "Probing & Ports": ["httpx", "naabu", "masscan", "gowitness"],
    "Crawling & Secrets": ["katana", "gau", "waybackurls", "trufflehog"],
    "Fuzzing & Templates": ["ffuf", "nuclei"],
}


def load_list_arg(raw_values: Sequence[str] | None) -> List[str]:
    if not raw_values:
        return []
    out: List[str] = []
    seen: set[str] = set()
    for val in raw_values:
        for part in val.split(","):
            part = part.strip()
            if not part:
                continue
            if part.startswith("@"):
                p = pathlib.Path(part[1:])
                if not p.is_file():
                    raise FileNotFoundError(f"Scope list file not found: {p}")
                for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                    clean = line.strip()
                    if clean and not clean.startswith("#") and clean not in seen:
                        seen.add(clean)
                        out.append(clean)
            elif part not in seen:
                seen.add(part)
                out.append(part)
    return out


def extract_host(target: str) -> str:
    """Normalize a domain, IP, CIDR, or URL into a bare host/IP string."""
    t = target.strip()
    if "://" in t:
        parsed = urlparse(t)
        host = parsed.hostname or ""
        return host.lower().strip(".")
    # Strip path if given like example.com/api
    t = t.split("/", 1)[0]
    # Handle IPv6 bracketed host:port or plain host:port (not CIDR)
    if t.startswith("["):
        return t.split("]")[0].lstrip("[").lower()
    if t.count(":") == 1:
        t = t.split(":", 1)[0]
    return t.lower().strip(".")


def match_rule(host: str, raw_rule: str) -> bool:
    """Check whether a normalized host/IP matches a domain, wildcard, IP, or CIDR rule."""
    rule = raw_rule.strip().lower()
    if not rule:
        return False

    # Try IP / CIDR match first
    try:
        ip_obj = ipaddress.ip_address(host)
        try:
            net = ipaddress.ip_network(rule, strict=False)
            return ip_obj in net
        except ValueError:
            return False
    except ValueError:
        pass

    # Normalize URL-style rule if provided
    if "://" in rule:
        rule = (urlparse(rule).hostname or "").lower()
    rule = rule.strip(".")

    if rule.startswith("*."):
        suffix = rule[2:]
        return host.endswith("." + suffix) and len(host) > len(suffix) + 1
    return host == rule


def evaluate_target(
    target: str, in_rules: Sequence[str], out_rules: Sequence[str]
) -> Tuple[bool, str]:
    """Return (is_in_scope, reason). Out-of-scope rules always win."""
    host = extract_host(target)
    if not host:
        return False, "invalid empty host"
    for r in out_rules:
        if match_rule(host, r):
            return False, f"matched out-of-scope rule: {r}"
    for r in in_rules:
        if match_rule(host, r):
            return True, f"matched in-scope rule: {r}"
    return False, "no matching in-scope rule"


def cmd_init(args: argparse.Namespace) -> int:
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", args.name.strip()).strip("-")
    if not slug:
        print("[engagement_cli] error: invalid engagement name", file=sys.stderr)
        return 1

    root = pathlib.Path(args.base_dir) / slug
    for sub in ("recon", "findings", "evidence", "custom-templates", "state"):
        (root / sub).mkdir(parents=True, exist_ok=True)

    in_scope = load_list_arg(args.in_scope)
    out_of_scope = load_list_arg(args.out_of_scope)

    scope_data = {
        "name": slug,
        "authorization_confirmed": True,
        "rate_limit_rps": args.rate_limit,
        "required_header": args.header or "",
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "notes": "Verify wildcard vs apex coverage and out-of-scope exclusions before active probing.",
    }
    scope_path = root / "scope.json"
    scope_path.write_text(json.dumps(scope_data, indent=2) + "\n", encoding="utf-8")

    targets_md = root / "targets.md"
    if not targets_md.exists():
        lines = [
            f"# Engagement Targets — {slug}",
            "",
            f"- **Rate Limit:** `{args.rate_limit}` req/s",
            f"- **Required Header:** `{args.header or 'None'}`",
            f"- **In-Scope Rules:** {', '.join(f'`{x}`' for x in in_scope) or 'None'}",
            f"- **Out-of-Scope Rules:** {', '.join(f'`{x}`' for x in out_of_scope) or 'None'}",
            "",
            "## Prioritized Asset Scoring (0–12)",
            "",
            "| Asset / URL | Surface Tag | Score (0–12) | Stack | Status | Notes |",
            "| :--- | :--- | :---: | :--- | :--- | :--- |",
            "| | | | | | |",
            "",
        ]
        targets_md.write_text("\n".join(lines), encoding="utf-8")

    ledger_path = root / "state" / "ledger.json"
    if not ledger_path.exists():
        ledger_path.write_text(
            json.dumps({"runs": [], "disabled_sources": {}}, indent=2) + "\n",
            encoding="utf-8",
        )

    mission_md = root / "mission.md"
    if not mission_md.exists():
        mission_lines = [
            f"# Mission Charter — {slug}",
            "",
            "## Primary Goal",
            "- Identify verified High/Critical security findings strictly within `scope.json`.",
            "",
            "## Active Hypothesis",
            "- **Current Hypothesis:** *(Set 1 focused hypothesis before probing)*",
            "- **Target Surface:** *(e.g., Legacy API / Staging / Non-Standard Port / Origin IP)*",
            "",
            "## Budget & Stop Criteria",
            "- Max `25-30` active tool calls or `10` minutes without a new confirmed signal -> mark `DEAD_SURFACE` and pivot.",
            "- `2x` CLI/TTY failures on the same tool -> `2-Strike Fallback` (switch library/method or mark `TOOL_BLOCKED`).",
            "- `2x HTTP 429` or `1x Quota Exceeded` -> disable source via `ledger disable-source`.",
            "",
            "## Checkpoint Log",
            "- *(Record verified signals, pivoted hypotheses, and DEAD_SURFACE decisions here.)*",
            "",
            "## Blocked Tools / Disabled Sources",
            "- *(None yet)*",
            "",
        ]
        mission_md.write_text("\n".join(mission_lines), encoding="utf-8")

    print(f"[engagement_cli] initialized workspace at {root}")
    return 0


def cmd_check_scope(args: argparse.Namespace) -> int:
    scope_path = pathlib.Path(args.scope)
    if not scope_path.is_file():
        print(f"[engagement_cli] error: scope file not found: {scope_path}", file=sys.stderr)
        return 1

    scope = json.loads(scope_path.read_text(encoding="utf-8"))
    in_rules = scope.get("in_scope", [])
    out_rules = scope.get("out_of_scope", [])

    if args.target:
        allowed, reason = evaluate_target(args.target, in_rules, out_rules)
        status = "IN_SCOPE" if allowed else "OUT_OF_SCOPE"
        print(f"{status} | {args.target} | {reason}")
        return 0 if allowed else 2

    if not args.input:
        print("[engagement_cli] error: provide either --target or --input", file=sys.stderr)
        return 1

    in_path = pathlib.Path(args.input)
    if not in_path.is_file():
        print(f"[engagement_cli] error: input file not found: {in_path}", file=sys.stderr)
        return 1

    in_hits: List[str] = []
    out_hits: List[str] = []
    for raw in in_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        item = raw.strip()
        if not item or item.startswith("#"):
            continue
        allowed, _ = evaluate_target(item, in_rules, out_rules)
        if allowed:
            in_hits.append(item)
        else:
            out_hits.append(item)

    if args.output_in:
        p_in = pathlib.Path(args.output_in)
        p_in.parent.mkdir(parents=True, exist_ok=True)
        p_in.write_text("\n".join(in_hits) + ("\n" if in_hits else ""), encoding="utf-8")
    else:
        for line in in_hits:
            print(line)

    if args.output_out:
        p_out = pathlib.Path(args.output_out)
        p_out.parent.mkdir(parents=True, exist_ok=True)
        p_out.write_text("\n".join(out_hits) + ("\n" if out_hits else ""), encoding="utf-8")

    print(
        f"[engagement_cli] scope filter: {len(in_hits)} in-scope, {len(out_hits)} out-of-scope",
        file=sys.stderr,
    )
    return 0


def cmd_preflight(args: argparse.Namespace) -> int:
    report = {}
    for category, tools in TOOL_CATEGORIES.items():
        report[category] = {}
        for tool in tools:
            resolved = shutil.which(tool)
            report[category][tool] = resolved

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    for category, entries in report.items():
        print(f"\n## {category}")
        for tool, path in entries.items():
            mark = "OK  " if path else "MISS"
            detail = path if path else "not in PATH"
            print(f"  [{mark}] {tool:<14} {detail}")
    return 0


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _load_ledger(engagement_dir: str) -> Tuple[pathlib.Path, dict]:
    eng_root = pathlib.Path(engagement_dir)
    state_dir = eng_root / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = state_dir / "ledger.json"
    if not ledger_path.is_file():
        data = {"runs": [], "disabled_sources": {}}
        ledger_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return ledger_path, data
    data = json.loads(ledger_path.read_text(encoding="utf-8"))
    if "runs" not in data:
        data["runs"] = []
    if "disabled_sources" not in data:
        data["disabled_sources"] = {}
    return ledger_path, data


def cmd_ledger_check(args: argparse.Namespace) -> int:
    _, data = _load_ledger(args.engagement)
    disabled = data.get("disabled_sources", {})

    if args.source:
        src_key = args.source.strip().lower()
        if src_key in disabled:
            reason = disabled[src_key].get("reason", "disabled")
            print(f"SOURCE_DISABLED | {args.source} | {reason}")
            return 3

    if args.key:
        for run in reversed(data.get("runs", [])):
            if run.get("key") == args.key:
                print(
                    f"ALREADY_RUN | {args.key} | status={run.get('status')} "
                    f"hits={run.get('hits')} at={run.get('timestamp')}"
                )
                return 2

    print(f"OK_TO_RUN | key={args.key or '-'} source={args.source or '-'}")
    return 0


def cmd_ledger_record(args: argparse.Namespace) -> int:
    ledger_path, data = _load_ledger(args.engagement)
    entry = {
        "timestamp": _utc_now_iso(),
        "key": args.key,
        "target": args.target,
        "phase": args.phase,
        "status": args.status,
        "hits": args.hits,
        "notes": args.notes or "",
    }
    data["runs"].append(entry)
    ledger_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    # Check trailing consecutive zero-hit runs for the same (target, phase)
    streak = 0
    for run in reversed(data["runs"]):
        if run.get("target") == args.target and run.get("phase") == args.phase:
            if run.get("hits", 0) == 0 or run.get("status") in ("empty", "dead"):
                streak += 1
            else:
                break
    if streak >= 3:
        print(
            f"[STOP-LOSS WARNING] {streak} consecutive zero-hit runs on {args.target} "
            f"({args.phase}) — consider marking DEAD_SURFACE and pivoting.",
            file=sys.stderr,
        )

    print(f"[engagement_cli] recorded run '{args.key}' (status={args.status}, hits={args.hits})")
    return 0


def cmd_ledger_disable_source(args: argparse.Namespace) -> int:
    ledger_path, data = _load_ledger(args.engagement)
    src_key = args.source.strip().lower()
    data["disabled_sources"][src_key] = {
        "reason": args.reason,
        "disabled_at": _utc_now_iso(),
    }
    ledger_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"[engagement_cli] disabled source '{args.source}': {args.reason}")
    return 0


def cmd_ledger_status(args: argparse.Namespace) -> int:
    _, data = _load_ledger(args.engagement)
    runs = data.get("runs", [])
    disabled = data.get("disabled_sources", {})
    summary = {
        "total_runs": len(runs),
        "total_hits": sum(int(r.get("hits", 0)) for r in runs),
        "empty_runs": sum(1 for r in runs if r.get("status") == "empty"),
        "dead_runs": sum(1 for r in runs if r.get("status") == "dead"),
        "error_or_blocked_runs": sum(1 for r in runs if r.get("status") in ("error", "blocked")),
        "disabled_sources": disabled,
    }
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    print(
        f"Runs: {summary['total_runs']} | Total Hits: {summary['total_hits']} | "
        f"Empty: {summary['empty_runs']} | Dead: {summary['dead_runs']} | "
        f"Error/Blocked: {summary['error_or_blocked_runs']}"
    )
    if disabled:
        print("Disabled Sources:")
        for src, info in disabled.items():
            print(f"  - {src}: {info.get('reason')} ({info.get('disabled_at')})")
    else:
        print("Disabled Sources: None")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Manage authorized engagement workspaces, scope filtering, and local tool preflight."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Scaffold engagements/<target>/ directory and scope.json.")
    p_init.add_argument("--name", required=True, help="Engagement/target slug.")
    p_init.add_argument("--in-scope", nargs="+", required=True, help="Comma-separated domains/wildcards/CIDRs or @file.")
    p_init.add_argument("--out-of-scope", nargs="*", help="Comma-separated exclusions or @file.")
    p_init.add_argument("--rate-limit", type=int, default=30, help="Max requests/sec allowed by program.")
    p_init.add_argument("--header", default="", help="Optional custom identification header.")
    p_init.add_argument("--base-dir", default="engagements", help="Base directory for engagements.")
    p_init.set_defaults(func=cmd_init)

    p_chk = sub.add_parser("check-scope", help="Validate single target or filter a target list against scope.json.")
    p_chk.add_argument("--scope", required=True, help="Path to scope.json.")
    p_chk.add_argument("--target", help="Single domain, IP, or URL to check.")
    p_chk.add_argument("--input", help="File with one domain/IP/URL per line.")
    p_chk.add_argument("--output-in", help="Write in-scope items to this file.")
    p_chk.add_argument("--output-out", help="Write out-of-scope items to this file.")
    p_chk.set_defaults(func=cmd_check_scope)

    p_pre = sub.add_parser("preflight", help="Check installed security CLI binaries in PATH.")
    p_pre.add_argument("--json", action="store_true", help="Output preflight report as JSON.")
    p_pre.set_defaults(func=cmd_preflight)

    p_led = sub.add_parser("ledger", help="Manage zero-repeat run ledger and source circuit breakers.")
    led_sub = p_led.add_subparsers(dest="ledger_command", required=True)

    p_lchk = led_sub.add_parser("check", help="Check if an action key was already run or a source is disabled.")
    p_lchk.add_argument("--engagement", required=True, help="Engagement directory (e.g. engagements/acme).")
    p_lchk.add_argument("--key", help="Unique action key (e.g. 'ffuf:api-stg:paths-v1').")
    p_lchk.add_argument("--source", help="External source name (e.g. 'grep.app').")
    p_lchk.set_defaults(func=cmd_ledger_check)

    p_lrec = led_sub.add_parser("record", help="Record a completed action run and check stop-loss streaks.")
    p_lrec.add_argument("--engagement", required=True)
    p_lrec.add_argument("--key", required=True)
    p_lrec.add_argument("--target", required=True)
    p_lrec.add_argument("--phase", required=True)
    p_lrec.add_argument("--status", required=True, choices=["ok", "empty", "error", "dead", "blocked"])
    p_lrec.add_argument("--hits", type=int, required=True)
    p_lrec.add_argument("--notes", default="")
    p_lrec.set_defaults(func=cmd_ledger_record)

    p_ldis = led_sub.add_parser("disable-source", help="Trip circuit breaker for a rate-limited/broken source.")
    p_ldis.add_argument("--engagement", required=True)
    p_ldis.add_argument("--source", required=True)
    p_ldis.add_argument("--reason", required=True)
    p_ldis.set_defaults(func=cmd_ledger_disable_source)

    p_lstat = led_sub.add_parser("status", help="Show run ledger summary and disabled sources.")
    p_lstat.add_argument("--engagement", required=True)
    p_lstat.add_argument("--json", action="store_true")
    p_lstat.set_defaults(func=cmd_ledger_status)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

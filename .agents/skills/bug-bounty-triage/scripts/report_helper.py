#!/usr/bin/env python3
"""Offline CVSS v3.1 calculator, HTTP evidence sanitizer, and report packager.

100% offline, Python standard library only.
"""

from __future__ import annotations

import argparse
import math
import pathlib
import re
import sys
from typing import Dict, Tuple


AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHTS = {"L": 0.77, "H": 0.44}
UI_WEIGHTS = {"N": 0.85, "R": 0.62}
CIA_WEIGHTS = {"N": 0.00, "L": 0.22, "H": 0.56}
PR_WEIGHTS_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_WEIGHTS_C = {"N": 0.85, "L": 0.68, "H": 0.50}


def roundup_cvss(value: float) -> float:
    """Official CVSS v3.1 Roundup using integer scaling to avoid float drift."""
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000.0) + 1) / 10.0


def parse_cvss_vector(vector: str) -> Dict[str, str]:
    vec = vector.strip()
    if vec.upper().startswith("CVSS:3.1/") or vec.upper().startswith("CVSS:3.0/"):
        vec = vec.split("/", 1)[1]
    metrics: Dict[str, str] = {}
    for part in vec.split("/"):
        if ":" not in part:
            raise ValueError(f"Invalid CVSS metric segment: {part}")
        k, v = part.split(":", 1)
        metrics[k.upper()] = v.upper()

    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    missing = [m for m in required if m not in metrics]
    if missing:
        raise ValueError(f"Missing CVSS base metrics: {', '.join(missing)}")
    return metrics


def calculate_cvss_v31(vector: str) -> Tuple[float, str]:
    """Compute official CVSS v3.1 Base Score and qualitative severity rating."""
    m = parse_cvss_vector(vector)
    av = AV_WEIGHTS[m["AV"]]
    ac = AC_WEIGHTS[m["AC"]]
    scope = m["S"]
    if scope not in ("U", "C"):
        raise ValueError(f"Invalid Scope metric: {scope}")
    pr = PR_WEIGHTS_C[m["PR"]] if scope == "C" else PR_WEIGHTS_U[m["PR"]]
    ui = UI_WEIGHTS[m["UI"]]
    c_val = CIA_WEIGHTS[m["C"]]
    i_val = CIA_WEIGHTS[m["I"]]
    a_val = CIA_WEIGHTS[m["A"]]

    iss = 1.0 - ((1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        base_score = 0.0
    elif scope == "U":
        base_score = roundup_cvss(min(impact + exploitability, 10.0))
    else:
        base_score = roundup_cvss(min(1.08 * (impact + exploitability), 10.0))

    if base_score == 0.0:
        severity = "None"
    elif base_score <= 3.9:
        severity = "Low"
    elif base_score <= 6.9:
        severity = "Medium"
    elif base_score <= 8.9:
        severity = "High"
    else:
        severity = "Critical"

    return base_score, severity


def sanitize_text(raw: str) -> str:
    """Redact Bearer tokens, cookies, API keys, JWTs, and credential fields."""
    text = raw
    # HTTP headers (Authorization, Cookie, Set-Cookie, X-API-Key, X-Auth-Token)
    text = re.sub(
        r"(?im)^((?:Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token)\s*:\s*)(.+)$",
        r"\1<REDACTED>",
        text,
    )
    # JWTs
    text = re.sub(
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        "<REDACTED_JWT>",
        text,
    )
    # AWS / Stripe / GCP tokens
    text = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "<REDACTED_AWS_KEY>", text)
    text = re.sub(r"\bsk_live_[0-9a-zA-Z]{16,}\b", "<REDACTED_STRIPE_KEY>", text)
    text = re.sub(r"\bAIza[0-9A-Za-z_-]{35}\b", "<REDACTED_GCP_KEY>", text)
    # JSON key-values for password/secret/token
    text = re.sub(
        r'(?i)("(?:password|passwd|secret|token|access_token|refresh_token|api_key|apiKey)"\s*:\s*")([^"]+)(")',
        r"\1<REDACTED>\3",
        text,
    )
    # Form/query params for password/secret/token
    text = re.sub(
        r"(?i)(\b(?:password|passwd|secret|token|access_token|api_key)=)([^&\s]+)",
        r"\1<REDACTED>",
        text,
    )
    return text


def cmd_cvss(args: argparse.Namespace) -> int:
    score, severity = calculate_cvss_v31(args.vector)
    norm_vec = args.vector.strip()
    if not norm_vec.upper().startswith("CVSS:3."):
        norm_vec = f"CVSS:3.1/{norm_vec}"
    print(f"Vector:   {norm_vec}")
    print(f"Score:    {score:.1f}")
    print(f"Severity: {severity}")
    return 0


def cmd_sanitize(args: argparse.Namespace) -> int:
    in_p = pathlib.Path(args.input)
    if not in_p.is_file():
        print(f"[report_helper] error: input file not found: {in_p}", file=sys.stderr)
        return 1
    cleaned = sanitize_text(in_p.read_text(encoding="utf-8", errors="ignore"))
    if args.output:
        out_p = pathlib.Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(cleaned, encoding="utf-8")
        print(f"[report_helper] wrote sanitized evidence to {out_p}", file=sys.stderr)
    else:
        sys.stdout.write(cleaned)
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    score, severity = calculate_cvss_v31(args.vector)
    norm_vec = args.vector.strip()
    if not norm_vec.upper().startswith("CVSS:3."):
        norm_vec = f"CVSS:3.1/{norm_vec}"

    poc_path = pathlib.Path(args.poc)
    if poc_path.is_file():
        poc_text = poc_path.read_text(encoding="utf-8", errors="ignore")
    else:
        poc_text = args.poc

    if args.sanitize_poc:
        poc_text = sanitize_text(poc_text)

    report = "\n".join([
        "## Title",
        args.title.strip(),
        "",
        "## Severity & Justification",
        f"- **Severity:** {severity} (CVSS v3.1: `{score:.1f}` — `{norm_vec}`)",
        f"- **Affected Asset:** `{args.asset.strip()}`",
        "",
        "## Summary & Root Cause",
        args.summary.strip(),
        "",
        "## Minimal Non-Destructive Proof of Concept (PoC)",
        poc_text.strip(),
        "",
        "## Impact",
        args.impact.strip(),
        "",
        "## Remediation",
        args.remediation.strip(),
        "",
    ])

    if args.output:
        out_p = pathlib.Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(report, encoding="utf-8")
        print(f"[report_helper] wrote report ({severity} {score:.1f}) to {out_p}", file=sys.stderr)
    else:
        sys.stdout.write(report)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="CVSS v3.1 calculator, evidence sanitizer, and triager-ready report generator."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_cvss = sub.add_parser("cvss", help="Calculate CVSS v3.1 Base Score and Severity.")
    p_cvss.add_argument("--vector", required=True, help="CVSS v3.1 vector string.")
    p_cvss.set_defaults(func=cmd_cvss)

    p_san = sub.add_parser("sanitize", help="Redact sensitive tokens/cookies/keys from captured HTTP logs.")
    p_san.add_argument("--input", required=True, help="Raw evidence file.")
    p_san.add_argument("-o", "--output", help="Sanitized output file.")
    p_san.set_defaults(func=cmd_sanitize)

    p_ren = sub.add_parser("render", help="Render a triager-ready Markdown report with CVSS and sanitized PoC.")
    p_ren.add_argument("--title", required=True)
    p_ren.add_argument("--asset", required=True)
    p_ren.add_argument("--vector", required=True)
    p_ren.add_argument("--summary", required=True)
    p_ren.add_argument("--poc", required=True, help="PoC markdown text or path to PoC file.")
    p_ren.add_argument("--impact", required=True)
    p_ren.add_argument("--remediation", required=True)
    p_ren.add_argument("--no-sanitize-poc", dest="sanitize_poc", action="store_false", default=True)
    p_ren.add_argument("-o", "--output")
    p_ren.set_defaults(func=cmd_render)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

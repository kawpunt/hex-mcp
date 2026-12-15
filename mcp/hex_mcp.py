#!/usr/bin/env python3
"""HEX Authorized Pentest & Bug Bounty Local MCP Server (Stdio JSON-RPC 2.0).

Zero external dependencies (Python standard library only). Implements:
- Dual stdio framing auto-detection (newline-delimited JSON and Content-Length)
- 11 native tools wrapping HEX offline skills & engagement workflows
- REA-style Evidence Envelopes with a strict 32 KiB context budget
- Paginated hex_query_evidence reader for retained JSON evidence files
- Typed failure classes and deterministic recovery actions
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import uuid
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


SERVER_NAME = "hex-pentest-mcp"
SERVER_VERSION = "1.0.0"
MAX_RESULT_BYTES = 32768

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = {
    "engagement": REPO_ROOT / ".agents" / "skills" / "engagement-manager" / "scripts" / "engagement_cli.py",
    "wordlist": REPO_ROOT / ".agents" / "skills" / "wordlist-crafting" / "scripts" / "craft_wordlist.py",
    "js_api": REPO_ROOT / ".agents" / "skills" / "js-api-analysis" / "scripts" / "analyze_js_api.py",
    "mobile": REPO_ROOT / ".agents" / "skills" / "mobile-api-triage" / "scripts" / "triage_mobile.py",
    "source": REPO_ROOT / ".agents" / "skills" / "source-code-audit" / "scripts" / "audit_sinks.py",
    "authz": REPO_ROOT / ".agents" / "skills" / "authz-matrix" / "scripts" / "authz_matrix.py",
    "report": REPO_ROOT / ".agents" / "skills" / "bug-bounty-triage" / "scripts" / "report_helper.py",
}


def _run_script(script_key: str, args: Sequence[str], timeout_sec: int = 120) -> subprocess.CompletedProcess[str]:
    script_path = SCRIPTS[script_key]
    if not script_path.is_file():
        raise FileNotFoundError(f"Helper script missing: {script_path}")
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    return subprocess.run(
        [sys.executable, str(script_path), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        env=env,
        check=False,
    )


def _error_envelope(
    failure_class: str,
    message: str,
    recovery_action: str,
    details: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], bool]:
    payload: Dict[str, Any] = {
        "ok": False,
        "failure_class": failure_class,
        "message": message,
        "recovery_action": recovery_action,
    }
    if details:
        payload["details"] = details
    return payload, True


def _bounded_json_text(envelope: Dict[str, Any]) -> str:
    """Serialize envelope strictly within MAX_RESULT_BYTES (32 KiB)."""
    raw = json.dumps(envelope, ensure_ascii=False)
    if len(raw.encode("utf-8")) <= MAX_RESULT_BYTES:
        return raw

    trimmed = dict(envelope)
    trimmed["truncated"] = True
    trimmed["hint"] = (
        "Response exceeded 32 KiB budget and inline data was trimmed. "
        "Use hex_query_evidence(evidence_path, section, offset, limit, fields) to inspect full retained evidence."
    )

    data = trimmed.get("data")
    if isinstance(data, dict):
        slim_data: Dict[str, Any] = {}
        for k, v in data.items():
            if isinstance(v, list):
                slim_data[k] = v[:5]
            elif isinstance(v, str) and len(v) > 2048:
                slim_data[k] = v[:2048] + "...<trimmed>"
            else:
                slim_data[k] = v
        trimmed["data"] = slim_data
    elif isinstance(data, list):
        trimmed["data"] = data[:5]
    elif isinstance(data, str) and len(data) > 4096:
        trimmed["data"] = data[:4096] + "...<trimmed>"

    raw2 = json.dumps(trimmed, ensure_ascii=False)
    if len(raw2.encode("utf-8")) <= MAX_RESULT_BYTES:
        return raw2

    # Final hard clamp if metadata itself was unusually large
    trimmed.pop("data", None)
    return json.dumps(trimmed, ensure_ascii=False)[: MAX_RESULT_BYTES - 64]


def _resolve_evidence_path(evidence_dir: Optional[str], prefix: str) -> pathlib.Path:
    if evidence_dir:
        base = pathlib.Path(evidence_dir)
    else:
        base = pathlib.Path(tempfile.gettempdir()) / "hex_mcp_evidence"
    base.mkdir(parents=True, exist_ok=True)
    return base / f"{prefix}_{uuid.uuid4().hex[:8]}.json"


def _build_evidence_envelope(
    tool_name: str,
    summary: str,
    coverage: str,
    evidence_path: pathlib.Path,
    data: Dict[str, Any],
    limitations: Optional[List[str]] = None,
    unknowns: Optional[List[str]] = None,
    preview_limit: int = 15,
) -> Dict[str, Any]:
    sections: Dict[str, int] = {}
    preview: Dict[str, Any] = {}
    for key, val in data.items():
        if isinstance(val, list):
            sections[key] = len(val)
            preview[key] = val[:preview_limit]
        elif isinstance(val, dict):
            sections[key] = len(val)
            preview[key] = val
        else:
            preview[key] = val

    return {
        "ok": True,
        "tool": tool_name,
        "summary": summary,
        "coverage": coverage,
        "limitations": limitations or [],
        "unknowns": unknowns or [],
        "evidence_path": str(evidence_path),
        "sections": sections,
        "preview": preview,
        "hint": "Use hex_query_evidence(evidence_path, section, offset, limit, fields, filter_contains) to paginate full retained records.",
    }


# ---------------------------------------------------------------------------
# Tool Implementations
# ---------------------------------------------------------------------------


def tool_preflight(_args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    res = _run_script("engagement", ["preflight", "--json"])
    if res.returncode != 0:
        return _error_envelope("TOOL_ENV_BROKEN", res.stderr.strip(), "Verify Python installation and engagement_cli.py.")
    report = json.loads(res.stdout)
    installed = [name for cat in report.values() for name, path in cat.items() if path]
    missing = [name for cat in report.values() for name, path in cat.items() if not path]
    return {
        "ok": True,
        "tool": "hex_preflight",
        "summary": f"{len(installed)} installed, {len(missing)} missing on PATH.",
        "installed": installed,
        "missing": missing,
        "by_category": report,
        "limitations": ["Only checks binaries discoverable via current process PATH."],
    }, False


def tool_init_engagement(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    cli_args = [
        "init",
        "--name", str(args["name"]),
        "--in-scope", *[str(x) for x in args["in_scope"]],
        "--rate-limit", str(int(args.get("rate_limit", 30))),
    ]
    if args.get("out_of_scope"):
        cli_args.extend(["--out-of-scope", *[str(x) for x in args["out_of_scope"]]])
    if args.get("header"):
        cli_args.extend(["--header", str(args["header"])])
    if args.get("base_dir"):
        cli_args.extend(["--base-dir", str(args["base_dir"])])

    res = _run_script("engagement", cli_args)
    if res.returncode != 0:
        return _error_envelope("EXECUTION_ERROR", res.stderr.strip() or res.stdout.strip(), "Check engagement name and scope inputs.")
    return {
        "ok": True,
        "tool": "hex_init_engagement",
        "summary": res.stdout.strip(),
    }, False


def tool_check_scope(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    cli_args = ["check-scope", "--scope", str(args["scope"])]
    if args.get("target"):
        cli_args.extend(["--target", str(args["target"])])
        res = _run_script("engagement", cli_args)
        if res.returncode == 0:
            return {
                "ok": True,
                "tool": "hex_check_scope",
                "verdict": "IN_SCOPE",
                "detail": res.stdout.strip(),
            }, False
        if res.returncode == 2:
            return {
                "ok": True,
                "tool": "hex_check_scope",
                "verdict": "OUT_OF_SCOPE",
                "failure_class": "SCOPE_EXCLUDED",
                "detail": res.stdout.strip(),
                "recovery_action": "Drop this target immediately; never probe out-of-scope assets.",
            }, False
        return _error_envelope("INVALID_INPUT", res.stderr.strip(), "Verify --scope path exists.")

    if not args.get("input_file"):
        return _error_envelope("INVALID_INPUT", "Provide either 'target' or 'input_file'.", "Pass target or input_file.")

    cli_args.extend(["--input", str(args["input_file"])])
    if args.get("output_in"):
        cli_args.extend(["--output-in", str(args["output_in"])])
    if args.get("output_out"):
        cli_args.extend(["--output-out", str(args["output_out"])])
    res = _run_script("engagement", cli_args)
    if res.returncode != 0:
        return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Check scope and input_file paths.")
    return {
        "ok": True,
        "tool": "hex_check_scope",
        "summary": res.stderr.strip(),
        "stdout_preview": res.stdout.splitlines()[:25],
    }, False


def tool_ledger(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    action = str(args["action"])
    cli_args = ["ledger", action, "--engagement", str(args["engagement"])]

    if action == "check":
        if args.get("key"):
            cli_args.extend(["--key", str(args["key"])])
        if args.get("source"):
            cli_args.extend(["--source", str(args["source"])])
        res = _run_script("engagement", cli_args)
        if res.returncode == 0:
            return {"ok": True, "verdict": "OK_TO_RUN", "detail": res.stdout.strip()}, False
        if res.returncode == 2:
            return {
                "ok": True,
                "verdict": "ALREADY_RUN",
                "failure_class": "ALREADY_RUN",
                "detail": res.stdout.strip(),
                "recovery_action": "Do not repeat this command; reuse prior output or pivot.",
            }, False
        if res.returncode == 3:
            return {
                "ok": True,
                "verdict": "SOURCE_DISABLED",
                "failure_class": "SOURCE_DISABLED",
                "detail": res.stdout.strip(),
                "recovery_action": "Circuit breaker active for this source; switch to an alternate source.",
            }, False
        return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Verify engagement path.")

    if action == "record":
        for req_key in ("key", "target", "phase", "status"):
            if not args.get(req_key):
                return _error_envelope("INVALID_INPUT", f"Missing '{req_key}' for ledger record.", "Supply key, target, phase, status, hits.")
        if "hits" not in args:
            return _error_envelope("INVALID_INPUT", "Missing 'hits' for ledger record.", "Supply integer hits count.")
        cli_args.extend([
            "--key", str(args["key"]),
            "--target", str(args["target"]),
            "--phase", str(args["phase"]),
            "--status", str(args["status"]),
            "--hits", str(int(args["hits"])),
        ])
        if args.get("notes"):
            cli_args.extend(["--notes", str(args["notes"])])
        res = _run_script("engagement", cli_args)
        if res.returncode != 0:
            return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Check ledger record arguments.")
        return {
            "ok": True,
            "summary": res.stdout.strip(),
            "stop_loss_warning": res.stderr.strip() if "[STOP-LOSS WARNING]" in res.stderr else "",
        }, False

    if action == "disable-source":
        if not args.get("source") or not args.get("reason"):
            return _error_envelope("INVALID_INPUT", "Provide 'source' and 'reason'.", "Supply source and reason.")
        cli_args.extend(["--source", str(args["source"]), "--reason", str(args["reason"])])
        res = _run_script("engagement", cli_args)
        if res.returncode != 0:
            return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Check disable-source args.")
        return {"ok": True, "summary": res.stdout.strip()}, False

    if action == "status":
        cli_args.append("--json")
        res = _run_script("engagement", cli_args)
        if res.returncode != 0:
            return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Check engagement path.")
        return {"ok": True, "status": json.loads(res.stdout)}, False

    return _error_envelope("INVALID_INPUT", f"Unknown ledger action: {action}", "Use check, record, disable-source, or status.")


def tool_craft_wordlist(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    subcmd = str(args["subcommand"])
    cli_args = [subcmd]

    if subcmd in ("ffuf-paths", "ffuf-params", "ffuf-vhosts", "passwords") and args.get("keywords"):
        cli_args.extend(["--keywords", *[str(x) for x in args["keywords"]]])
    if subcmd == "ffuf-paths":
        if args.get("stack"):
            cli_args.extend(["--stack", str(args["stack"])])
        if args.get("api_versions"):
            cli_args.extend(["--api-versions", str(args["api_versions"])])
        if args.get("include_backups"):
            cli_args.append("--include-backups")
    elif subcmd == "ffuf-params" and args.get("corpus"):
        cli_args.extend(["--corpus", *[str(x) for x in args["corpus"]]])
    elif subcmd == "ffuf-vhosts" and args.get("domain"):
        cli_args.extend(["--domain", str(args["domain"])])
    elif subcmd == "extract":
        cli_args.extend(["--input", *[str(x) for x in args["inputs"]]])
        if args.get("mode"):
            cli_args.extend(["--mode", str(args["mode"])])
    elif subcmd == "passwords":
        if args.get("years"):
            cli_args.extend(["--years", str(args["years"])])
        if args.get("seasons"):
            cli_args.append("--seasons")
        if args.get("leet"):
            cli_args.append("--leet")
        if args.get("min_len") is not None:
            cli_args.extend(["--min-len", str(int(args["min_len"]))])
        for flag, arg_name in (
            ("require_upper", "--require-upper"),
            ("require_lower", "--require-lower"),
            ("require_digit", "--require-digit"),
            ("require_special", "--require-special"),
        ):
            if args.get(flag):
                cli_args.append(arg_name)
    elif subcmd == "usernames":
        if args.get("input_file"):
            cli_args.extend(["--input", str(args["input_file"])])
        if args.get("names"):
            cli_args.extend(["--names", str(args["names"])])
        if args.get("domain"):
            cli_args.extend(["--domain", str(args["domain"])])
    elif subcmd == "clean":
        cli_args.extend(["--inputs", *[str(x) for x in args["inputs"]]])
        if args.get("lower"):
            cli_args.append("--lower")
        if args.get("min_len") is not None:
            cli_args.extend(["--min-len", str(int(args["min_len"]))])

    if args.get("limit") is not None:
        cli_args.extend(["--limit", str(int(args["limit"]))])
    if args.get("output"):
        cli_args.extend(["--output", str(args["output"])])

    res = _run_script("wordlist", cli_args)
    if res.returncode != 0:
        return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Check craft_wordlist arguments.")

    if args.get("output"):
        out_p = pathlib.Path(str(args["output"]))
        lines = out_p.read_text(encoding="utf-8", errors="ignore").splitlines() if out_p.is_file() else []
        return {
            "ok": True,
            "tool": "hex_craft_wordlist",
            "output_path": str(out_p),
            "count": len(lines),
            "preview": lines[:25],
        }, False

    lines = res.stdout.splitlines()
    return {
        "ok": True,
        "tool": "hex_craft_wordlist",
        "count": len(lines),
        "preview": lines[:25],
    }, False


def tool_analyze_api(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    mode = str(args["mode"])
    inputs = [str(x) for x in args["inputs"]]
    ev_path = _resolve_evidence_path(args.get("evidence_dir"), f"api_{mode}")

    if mode == "js":
        cli_args = ["js", "--input", *inputs, "--json-out", str(ev_path)]
    elif mode in ("openapi", "graphql", "har", "burp"):
        cli_args = [mode, "--input", inputs[0], "--json-out", str(ev_path)]
        if mode in ("har", "burp"):
            if args.get("include_static"):
                cli_args.append("--include-static")
            if args.get("endpoints_out"):
                cli_args.extend(["--endpoints-out", str(args["endpoints_out"])])
            if args.get("params_out"):
                cli_args.extend(["--params-out", str(args["params_out"])])
    else:
        return _error_envelope("INVALID_INPUT", f"Unsupported mode: {mode}", "Use js, openapi, graphql, har, or burp.")

    if args.get("markdown_out"):
        cli_args.extend(["-o", str(args["markdown_out"])])

    res = _run_script("js_api", cli_args)
    if res.returncode != 0:
        return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Verify input files exist and match mode format.")

    data = json.loads(ev_path.read_text(encoding="utf-8"))
    return _build_evidence_envelope(
        tool_name="hex_analyze_api",
        summary=f"Analyzed {mode} artifact(s) into {ev_path.name}.",
        coverage=f"Examined local inputs: {', '.join(inputs)}. Empty results apply only to examined inputs.",
        evidence_path=ev_path,
        data=data,
        limitations=["Static/offline inspection only; extracted secrets are redacted and UNVERIFIED."],
    ), False


def tool_triage_mobile(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    inputs = [str(x) for x in args["inputs"]]
    ev_path = _resolve_evidence_path(args.get("evidence_dir"), "mobile")
    cli_args = ["scan", "--input", *inputs, "--json-out", str(ev_path)]
    if args.get("endpoints_out"):
        cli_args.extend(["--endpoints-out", str(args["endpoints_out"])])
    if args.get("markdown_out"):
        cli_args.extend(["-o", str(args["markdown_out"])])

    res = _run_script("mobile", cli_args)
    if res.returncode != 0:
        return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Verify decompiled APK/IPA directory or files exist.")

    data = json.loads(ev_path.read_text(encoding="utf-8"))
    return _build_evidence_envelope(
        tool_name="hex_triage_mobile",
        summary=f"Triaged decompiled mobile files into {ev_path.name}.",
        coverage=f"Scanned local paths: {', '.join(inputs)}.",
        evidence_path=ev_path,
        data=data,
        limitations=["Static analysis of decompiled files only; extracted secrets are redacted and UNVERIFIED."],
    ), False


def tool_audit_source(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    inputs = [str(x) for x in args["inputs"]]
    ev_path = _resolve_evidence_path(args.get("evidence_dir"), "source_audit")
    cli_args = [
        "scan", "--input", *inputs,
        "--max-findings", str(int(args.get("max_findings", 300))),
        "--json-out", str(ev_path),
    ]
    if args.get("markdown_out"):
        cli_args.extend(["-o", str(args["markdown_out"])])

    res = _run_script("source", cli_args)
    if res.returncode != 0:
        return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Verify source paths exist.")

    data = json.loads(ev_path.read_text(encoding="utf-8"))
    return _build_evidence_envelope(
        tool_name="hex_audit_source",
        summary=f"Indexed source-code routes and candidate sinks into {ev_path.name}.",
        coverage=f"Scanned source paths: {', '.join(inputs)} (capped at {args.get('max_findings', 300)} candidates).",
        evidence_path=ev_path,
        data=data,
        limitations=["Pattern matches are candidates only; trace untrusted input and authz middleware manually before confirming."],
    ), False


def tool_authz_matrix(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    action = str(args["action"])
    if action == "init":
        cli_args = ["init", "--endpoints", str(args["endpoints"])]
        if args.get("roles"):
            cli_args.extend(["--roles", str(args["roles"])])
        if args.get("output"):
            cli_args.extend(["-o", str(args["output"])])
        res = _run_script("authz", cli_args)
        if res.returncode != 0:
            return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Check endpoints file path.")
        return {
            "ok": True,
            "tool": "hex_authz_matrix",
            "summary": res.stderr.strip() or "Generated authz matrix.",
            "output_path": args.get("output", ""),
            "preview": res.stdout.splitlines()[:25] if not args.get("output") else [],
        }, False

    if action == "diff":
        cli_args = ["diff", "--baseline", str(args["baseline"]), "--test", str(args["test"])]
        if args.get("sensitive_markers"):
            cli_args.extend(["--sensitive-markers", str(args["sensitive_markers"])])
        res = _run_script("authz", cli_args)
        if res.returncode != 0:
            return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Verify baseline and test response files exist.")
        return {"ok": True, "tool": "hex_authz_matrix", "diff_report": res.stdout.strip()}, False

    return _error_envelope("INVALID_INPUT", f"Unknown authz action: {action}", "Use init or diff.")


def tool_report_helper(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    action = str(args["action"])
    if action == "cvss":
        res = _run_script("report", ["cvss", "--vector", str(args["vector"])])
        if res.returncode != 0:
            return _error_envelope("INVALID_INPUT", res.stderr.strip(), "Provide a valid CVSS:3.1 vector string.")
        return {"ok": True, "tool": "hex_report_helper", "result": res.stdout.strip()}, False

    if action == "sanitize":
        cli_args = ["sanitize", "--input", str(args["input_file"])]
        if args.get("output"):
            cli_args.extend(["-o", str(args["output"])])
        res = _run_script("report", cli_args)
        if res.returncode != 0:
            return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Check input_file path.")
        return {
            "ok": True,
            "tool": "hex_report_helper",
            "output_path": args.get("output", ""),
            "sanitized_preview": res.stdout[:4096] if not args.get("output") else res.stderr.strip(),
        }, False

    if action == "render":
        cli_args = [
            "render",
            "--title", str(args["title"]),
            "--asset", str(args["asset"]),
            "--vector", str(args["vector"]),
            "--summary", str(args["summary"]),
            "--poc", str(args["poc"]),
            "--impact", str(args["impact"]),
            "--remediation", str(args["remediation"]),
        ]
        if args.get("output"):
            cli_args.extend(["-o", str(args["output"])])
        res = _run_script("report", cli_args)
        if res.returncode != 0:
            return _error_envelope("EXECUTION_ERROR", res.stderr.strip(), "Check render parameters and CVSS vector.")
        return {
            "ok": True,
            "tool": "hex_report_helper",
            "output_path": args.get("output", ""),
            "report_preview": res.stdout[:4096] if not args.get("output") else res.stderr.strip(),
        }, False

    return _error_envelope("INVALID_INPUT", f"Unknown report action: {action}", "Use cvss, sanitize, or render.")


def tool_query_evidence(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    ev_path = pathlib.Path(str(args["evidence_path"]))
    if not ev_path.is_file():
        return _error_envelope("INVALID_INPUT", f"Evidence file not found: {ev_path}", "Run an analysis tool first to obtain evidence_path.")

    data = json.loads(ev_path.read_text(encoding="utf-8"))
    section = str(args["section"])
    if section not in data:
        return _error_envelope(
            "INVALID_INPUT",
            f"Section '{section}' not found in {ev_path.name}.",
            f"Available sections: {', '.join(data.keys())}",
        )

    raw_items = data[section]
    if not isinstance(raw_items, list):
        return {
            "ok": True,
            "evidence_path": str(ev_path),
            "section": section,
            "value": raw_items,
        }, False

    offset = max(0, int(args.get("offset", 0)))
    limit = min(max(1, int(args.get("limit", 25))), 100)
    filter_str = (args.get("filter_contains") or "").strip().lower()
    fields = args.get("fields")

    filtered = raw_items
    if filter_str:
        filtered = [
            item for item in raw_items
            if filter_str in json.dumps(item, ensure_ascii=False).lower()
        ]

    page = filtered[offset : offset + limit]
    if fields and isinstance(fields, list):
        projected = []
        for item in page:
            if isinstance(item, dict):
                projected.append({f: item.get(f) for f in fields if f in item})
            else:
                projected.append(item)
        page = projected

    has_more = (offset + len(page)) < len(filtered)
    return {
        "ok": True,
        "evidence_path": str(ev_path),
        "section": section,
        "total_in_section": len(raw_items),
        "filtered_count": len(filtered),
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "next_offset": (offset + len(page)) if has_more else None,
        "items": page,
    }, False


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "hex_preflight",
        "description": "Check which local recon/fuzzing CLI tools are installed in PATH.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "hex_init_engagement",
        "description": "Scaffold engagements/<target>/ with scope.json, targets.md, mission.md, and state/ledger.json.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "in_scope": {"type": "array", "items": {"type": "string"}},
                "out_of_scope": {"type": "array", "items": {"type": "string"}},
                "rate_limit": {"type": "integer", "default": 30},
                "header": {"type": "string"},
                "base_dir": {"type": "string"},
            },
            "required": ["name", "in_scope"],
        },
    },
    {
        "name": "hex_check_scope",
        "description": "Validate a single URL/domain/IP or batch target list against scope.json.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope": {"type": "string"},
                "target": {"type": "string"},
                "input_file": {"type": "string"},
                "output_in": {"type": "string"},
                "output_out": {"type": "string"},
            },
            "required": ["scope"],
        },
    },
    {
        "name": "hex_ledger",
        "description": "Manage zero-repeat run ledger and 429/quota source circuit breakers (check, record, disable-source, status).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["check", "record", "disable-source", "status"]},
                "engagement": {"type": "string"},
                "key": {"type": "string"},
                "source": {"type": "string"},
                "target": {"type": "string"},
                "phase": {"type": "string"},
                "status": {"type": "string", "enum": ["ok", "empty", "error", "dead", "blocked"]},
                "hits": {"type": "integer"},
                "notes": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["action", "engagement"],
        },
    },
    {
        "name": "hex_craft_wordlist",
        "description": "Craft offline target-specific wordlists (ffuf-paths, ffuf-params, ffuf-vhosts, extract, passwords, usernames, clean).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "subcommand": {
                    "type": "string",
                    "enum": ["ffuf-paths", "ffuf-params", "ffuf-vhosts", "extract", "passwords", "usernames", "clean"],
                },
                "keywords": {"type": "array", "items": {"type": "string"}},
                "inputs": {"type": "array", "items": {"type": "string"}},
                "corpus": {"type": "array", "items": {"type": "string"}},
                "stack": {"type": "string"},
                "api_versions": {"type": "string"},
                "include_backups": {"type": "boolean"},
                "domain": {"type": "string"},
                "mode": {"type": "string"},
                "years": {"type": "string"},
                "seasons": {"type": "boolean"},
                "leet": {"type": "boolean"},
                "min_len": {"type": "integer"},
                "require_upper": {"type": "boolean"},
                "require_lower": {"type": "boolean"},
                "require_digit": {"type": "boolean"},
                "require_special": {"type": "boolean"},
                "input_file": {"type": "string"},
                "names": {"type": "string"},
                "lower": {"type": "boolean"},
                "limit": {"type": "integer"},
                "output": {"type": "string"},
            },
            "required": ["subcommand"],
        },
    },
    {
        "name": "hex_analyze_api",
        "description": "Analyze JS bundles, OpenAPI/Swagger, GraphQL introspection, Chrome HAR, or Burp XML offline and return a bounded 32 KiB Evidence Envelope.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["js", "openapi", "graphql", "har", "burp"]},
                "inputs": {"type": "array", "items": {"type": "string"}},
                "evidence_dir": {"type": "string"},
                "include_static": {"type": "boolean"},
                "endpoints_out": {"type": "string"},
                "params_out": {"type": "string"},
                "markdown_out": {"type": "string"},
            },
            "required": ["mode", "inputs"],
        },
    },
    {
        "name": "hex_triage_mobile",
        "description": "Scan decompiled APK/IPA files for AndroidManifest flags, deep links, mobile APIs, cloud URLs, and redacted secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inputs": {"type": "array", "items": {"type": "string"}},
                "evidence_dir": {"type": "string"},
                "endpoints_out": {"type": "string"},
                "markdown_out": {"type": "string"},
            },
            "required": ["inputs"],
        },
    },
    {
        "name": "hex_audit_source",
        "description": "Index routes and dangerous sinks (SQLi/ORM, Command Exec, Deserialization, SSRF, SSTI, Auth/JWT) across local source code.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "inputs": {"type": "array", "items": {"type": "string"}},
                "max_findings": {"type": "integer", "default": 300},
                "evidence_dir": {"type": "string"},
                "markdown_out": {"type": "string"},
            },
            "required": ["inputs"],
        },
    },
    {
        "name": "hex_authz_matrix",
        "description": "Generate role/API-version authz matrices (init) or diff baseline vs test HTTP responses (diff).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["init", "diff"]},
                "endpoints": {"type": "string"},
                "roles": {"type": "string"},
                "output": {"type": "string"},
                "baseline": {"type": "string"},
                "test": {"type": "string"},
                "sensitive_markers": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "hex_report_helper",
        "description": "Calculate CVSS v3.1 scores (cvss), sanitize HTTP logs (sanitize), or render triager-ready Markdown reports (render).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["cvss", "sanitize", "render"]},
                "vector": {"type": "string"},
                "input_file": {"type": "string"},
                "output": {"type": "string"},
                "title": {"type": "string"},
                "asset": {"type": "string"},
                "summary": {"type": "string"},
                "poc": {"type": "string"},
                "impact": {"type": "string"},
                "remediation": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "hex_query_evidence",
        "description": "Paginate, filter, and field-project any complete JSON Evidence file saved by hex_* analysis tools within 32 KiB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "evidence_path": {"type": "string"},
                "section": {"type": "string"},
                "offset": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 25},
                "fields": {"type": "array", "items": {"type": "string"}},
                "filter_contains": {"type": "string"},
            },
            "required": ["evidence_path", "section"],
        },
    },
]

TOOL_HANDLERS: Dict[str, Callable[[Dict[str, Any]], Tuple[Dict[str, Any], bool]]] = {
    "hex_preflight": tool_preflight,
    "hex_init_engagement": tool_init_engagement,
    "hex_check_scope": tool_check_scope,
    "hex_ledger": tool_ledger,
    "hex_craft_wordlist": tool_craft_wordlist,
    "hex_analyze_api": tool_analyze_api,
    "hex_triage_mobile": tool_triage_mobile,
    "hex_audit_source": tool_audit_source,
    "hex_authz_matrix": tool_authz_matrix,
    "hex_report_helper": tool_report_helper,
    "hex_query_evidence": tool_query_evidence,
}


# ---------------------------------------------------------------------------
# Stdio Transport Loop (Dual Framing: Newline JSON & Content-Length)
# ---------------------------------------------------------------------------


def _read_message(stream: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    while True:
        first_line = stream.readline()
        if not first_line:
            return None, "newline"
        stripped = first_line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            return json.loads(body.decode("utf-8")), "lsp"

        return json.loads(stripped.decode("utf-8")), "newline"


def _write_message(stream: Any, payload: Dict[str, Any], framing: str) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stream.write(header + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


def handle_request(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or msg_id is None:
        return None

    if method == "initialize":
        proto = params.get("protocolVersion", "2024-11-05")
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOL_DEFINITIONS}}

    if method == "tools/call":
        tname = params.get("name", "")
        targs = params.get("arguments") or {}
        handler = TOOL_HANDLERS.get(tname)
        if not handler:
            err_env, _ = _error_envelope("INVALID_INPUT", f"Unknown tool: {tname}", "Call tools/list for valid hex_* tools.")
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"content": [{"type": "text", "text": _bounded_json_text(err_env)}], "isError": True},
            }
        try:
            envelope, is_err = handler(targs)
        except subprocess.TimeoutExpired:
            envelope, is_err = _error_envelope(
                "CLIENT_TIMEOUT",
                f"Subprocess timed out executing {tname}.",
                "Narrow target input size or split directories before retrying.",
            )
        except Exception as exc:
            envelope, is_err = _error_envelope(
                "EXECUTION_ERROR",
                f"{type(exc).__name__}: {exc}",
                "Inspect arguments and file paths, then retry.",
            )

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [{"type": "text", "text": _bounded_json_text(envelope)}],
                "isError": is_err,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> int:
    in_buf = sys.stdin.buffer
    out_buf = sys.stdout.buffer
    detected_framing = "newline"

    while True:
        try:
            msg, framing = _read_message(in_buf)
        except Exception as exc:
            print(f"[hex_mcp] framing/parse error: {exc}", file=sys.stderr)
            break
        if msg is None:
            break
        detected_framing = framing
        reply = handle_request(msg)
        if reply is not None:
            _write_message(out_buf, reply, detected_framing)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Offline JS bundle, OpenAPI/Swagger, and GraphQL introspection analyzer.

100% offline, Python standard library only. Extracts prioritized API routes,
risk tags (IDOR, BFLA, SSRF, Mass Assignment, Upload), source maps, and
redacted candidate secrets for authorized security review.
"""

from __future__ import annotations

import argparse
import base64
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterable, List, Sequence, Tuple
from urllib.parse import parse_qs, urlparse


SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("GCP API Key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
    ("Stripe Live Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{16,})\b")),
    ("Slack Token", re.compile(r"\b(xox[baprs]-[0-9a-zA-Z-]{10,})\b")),
    ("Private Key Block", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    ("JWT Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b")),
    (
        "Hardcoded Secret Literal",
        re.compile(r"""(?i)\b(?:api[_-]?key|client[_-]?secret|auth[_-]?token|secret[_-]?key)\b\s*[:=]\s*["']([^"'\s]{8,80})["']"""),
    ),
]

SENSITIVE_GQL_FIELDS = {
    "email", "phone", "ssn", "password", "passwordhash", "hash", "token",
    "accesstoken", "refreshtoken", "secret", "apikey", "api_key", "privatekey",
    "role", "permissions", "isadmin", "balance", "creditcard",
}


def redact_secret(val: str) -> str:
    if len(val) <= 8:
        return "****"
    return f"{val[:4]}****{val[-4:]}"


def iter_files(inputs: Sequence[str]) -> Iterable[pathlib.Path]:
    for p_str in inputs:
        p = pathlib.Path(p_str)
        if p.is_file():
            yield p
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file():
                    yield child
        else:
            print(f"[analyze_js_api] warning: path not found: {p}", file=sys.stderr)


def tag_route(path_str: str, method: str = "", params: Sequence[str] = ()) -> List[str]:
    low_path = path_str.lower()
    low_params = " ".join(params).lower()
    combined = f"{low_path} {low_params}"
    tags: List[str] = []

    if re.search(r"\{[^}]+\}|:[a-z_]+|/[0-9]+|\b(?:user|account|org|tenant|order|invoice)_?id\b|\bid\b", combined):
        tags.append("IDOR")
    if any(k in low_path for k in ("admin", "internal", "manage", "role", "permission", "staff", "billing", "delete")):
        tags.append("BFLA/Admin")
    if any(k in combined for k in ("url", "uri", "webhook", "callback", "redirect", "next", "fetch", "proxy", "import")):
        tags.append("SSRF")
    if any(k in combined for k in ("upload", "export", "download", "file", "attachment", "pdf", "avatar")):
        tags.append("Upload/Export")
    if any(k in low_path for k in ("auth", "login", "oauth", "token", "jwt", "sso", "reset", "otp", "2fa")):
        tags.append("Auth/Token")
    if "/v1/" in low_path or "/mobile" in low_path:
        tags.append("Legacy/Mobile")
    if method.upper() in ("POST", "PUT", "PATCH") and any(
        k in combined for k in ("user", "profile", "account", "role", "org", "settings")
    ):
        tags.append("Mass Assignment")

    return tags or ["General"]


def cmd_js(args: argparse.Namespace) -> Tuple[str, Dict[str, Any]]:
    route_re = re.compile(
        r"""["'`]((?:https?://[^"'`\s]+)?/(?:api|v\d+|mobile-api|graphql|admin|internal|auth|oauth|actuator)[^"'`\s]{0,140})["'`]"""
    )
    sourcemap_re = re.compile(r"sourceMappingURL=([^\s*]+)")

    routes: Dict[str, Dict[str, Any]] = {}
    sourcemaps: List[Dict[str, str]] = []
    secrets: List[Dict[str, str]] = []
    seen_secrets: set[Tuple[str, str, str]] = set()

    for fpath in iter_files(args.input):
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        fname = str(fpath)

        for m in route_re.findall(text):
            if m not in routes:
                routes[m] = {"route": m, "tags": tag_route(m), "source": fname}

        for sm in sourcemap_re.findall(text):
            sourcemaps.append({"file": fname, "map": sm})

        for label, pat in SECRET_PATTERNS:
            for m in pat.findall(text):
                raw = m if isinstance(m, str) else m[0]
                red = redact_secret(raw)
                key = (fname, label, red)
                if key not in seen_secrets:
                    seen_secrets.add(key)
                    secrets.append({
                        "file": fname,
                        "type": label,
                        "redacted": red,
                        "status": "UNVERIFIED — confirm safely",
                    })

    sorted_routes = sorted(routes.values(), key=lambda r: (-len(r["tags"]), r["route"]))

    lines = [
        "# JS Bundle & Route Analysis",
        "",
        f"- **Extracted Routes:** {len(sorted_routes)}",
        f"- **Source Maps Found:** {len(sourcemaps)}",
        f"- **Candidate Secrets (Redacted):** {len(secrets)}",
        "",
        "## Prioritized Routes",
        "",
        "| Route / Endpoint | Risk Tags | Source File |",
        "| :--- | :--- | :--- |",
    ]
    for r in sorted_routes:
        lines.append(f"| `{r['route']}` | {', '.join(r['tags'])} | `{r['source']}` |")

    if sourcemaps:
        lines.extend(["", "## Source Map References", ""])
        for sm in sourcemaps:
            lines.append(f"- `{sm['file']}` -> `{sm['map']}`")

    if secrets:
        lines.extend([
            "",
            "## Candidate Secrets (Redacted)",
            "",
            "| Type | Redacted Value | File | Verification Status |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for s in secrets:
            lines.append(f"| {s['type']} | `{s['redacted']}` | `{s['file']}` | {s['status']} |")

    data = {"routes": sorted_routes, "sourcemaps": sourcemaps, "secrets": secrets}
    return "\n".join(lines) + "\n", data


def cmd_openapi(args: argparse.Namespace) -> Tuple[str, Dict[str, Any]]:
    spec_path = pathlib.Path(args.input)
    spec = json.loads(spec_path.read_text(encoding="utf-8", errors="ignore"))
    global_security = bool(spec.get("security"))
    paths = spec.get("paths", {})

    endpoints: List[Dict[str, Any]] = []
    http_methods = {"get", "post", "put", "patch", "delete", "options", "head"}

    for path_str, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        shared_params = [
            p.get("name", "") for p in path_item.get("parameters", []) if isinstance(p, dict)
        ]
        for method, op in path_item.items():
            if method.lower() not in http_methods or not isinstance(op, dict):
                continue
            op_params = list(shared_params)
            for p in op.get("parameters", []):
                if isinstance(p, dict) and p.get("name"):
                    op_params.append(p["name"])
            if "requestBody" in op:
                op_params.append("<body:json>")

            if "security" in op:
                auth_status = "None/Optional" if not op["security"] else "Required"
            else:
                auth_status = "Required (Global)" if global_security else "Unspecified"

            tags = tag_route(path_str, method=method, params=op_params)
            if auth_status in ("None/Optional", "Unspecified") and "Unauthenticated" not in tags:
                tags.insert(0, "Unauthenticated")

            endpoints.append({
                "method": method.upper(),
                "path": path_str,
                "auth": auth_status,
                "params": sorted(set(x for x in op_params if x)),
                "tags": tags,
            })

    endpoints.sort(key=lambda e: (-len(e["tags"]), e["path"], e["method"]))

    lines = [
        f"# OpenAPI / Swagger Endpoint Triage (`{spec_path.name}`)",
        "",
        f"- **Total Operations:** {len(endpoints)}",
        "",
        "| Method | Path | Auth | Params | Risk Tags |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for e in endpoints:
        p_str = ", ".join(f"`{p}`" for p in e["params"]) if e["params"] else "-"
        lines.append(f"| `{e['method']}` | `{e['path']}` | {e['auth']} | {p_str} | {', '.join(e['tags'])} |")

    return "\n".join(lines) + "\n", {"endpoints": endpoints}


def cmd_graphql(args: argparse.Namespace) -> Tuple[str, Dict[str, Any]]:
    gql_path = pathlib.Path(args.input)
    raw = json.loads(gql_path.read_text(encoding="utf-8", errors="ignore"))
    schema = raw.get("data", {}).get("__schema") or raw.get("__schema") or {}

    query_type = (schema.get("queryType") or {}).get("name")
    mutation_type = (schema.get("mutationType") or {}).get("name")
    types = schema.get("types", [])

    operations: List[Dict[str, Any]] = []
    sensitive_types: List[Dict[str, Any]] = []

    for t in types:
        if not isinstance(t, dict):
            continue
        t_name = t.get("name", "")
        if t_name.startswith("__"):
            continue
        fields = t.get("fields") or []

        if t_name in (query_type, mutation_type):
            op_kind = "Mutation" if t_name == mutation_type else "Query"
            for f in fields:
                f_name = f.get("name", "")
                arg_names = [a.get("name", "") for a in (f.get("args") or []) if isinstance(a, dict)]
                tags = tag_route(f_name, method="POST" if op_kind == "Mutation" else "GET", params=arg_names)
                if op_kind == "Mutation" and any(
                    k in f_name.lower() for k in ("admin", "delete", "role", "grant", "billing", "invite", "reset", "update")
                ):
                    if "BFLA/Admin" not in tags:
                        tags.insert(0, "BFLA/Admin")
                operations.append({
                    "kind": op_kind,
                    "name": f_name,
                    "args": arg_names,
                    "tags": tags,
                })
        elif t.get("kind") == "OBJECT":
            sens = [
                f.get("name", "")
                for f in fields
                if f.get("name", "").lower() in SENSITIVE_GQL_FIELDS
            ]
            if sens:
                sensitive_types.append({"type": t_name, "fields": sens})

    operations.sort(key=lambda o: (o["kind"] != "Mutation", -len(o["tags"]), o["name"]))

    lines = [
        f"# GraphQL Introspection Triage (`{gql_path.name}`)",
        "",
        f"- **Queries & Mutations:** {len(operations)}",
        f"- **Types with Sensitive Fields:** {len(sensitive_types)}",
        "",
        "## Operations",
        "",
        "| Kind | Name | Arguments | Risk Tags |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for o in operations:
        a_str = ", ".join(f"`{a}`" for a in o["args"]) if o["args"] else "-"
        lines.append(f"| {o['kind']} | `{o['name']}` | {a_str} | {', '.join(o['tags'])} |")

    if sensitive_types:
        lines.extend([
            "",
            "## Object Types Containing Sensitive Fields",
            "",
            "| Type | Sensitive Fields |",
            "| :--- | :--- |",
        ])
        for st in sensitive_types:
            lines.append(f"| `{st['type']}` | {', '.join(f'`{f}`' for f in st['fields'])} |")

    return "\n".join(lines) + "\n", {"operations": operations, "sensitive_types": sensitive_types}


STATIC_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".css", ".map",
}

AUTH_HEADER_NAMES = {"authorization", "cookie", "x-api-key", "x-auth-token"}


def _is_static_asset(path_str: str) -> bool:
    low = path_str.lower().split("?", 1)[0]
    return any(low.endswith(ext) for ext in STATIC_EXTENSIONS)


def _normalize_path(path_str: str) -> str:
    clean = path_str or "/"
    clean = re.sub(
        r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)",
        "/{id}",
        clean,
    )
    clean = re.sub(r"/\d+(?=/|$)", "/{id}", clean)
    return clean


def _collect_body_keys(body_text: str, content_type: str = "") -> List[str]:
    keys: List[str] = []
    stripped = body_text.strip()
    if not stripped:
        return keys
    if "json" in content_type.lower() or stripped.startswith("{") or stripped.startswith("["):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                keys.extend(str(k) for k in obj.keys())
            elif isinstance(obj, list) and obj and isinstance(obj[0], dict):
                keys.extend(str(k) for k in obj[0].keys())
            return keys
        except json.JSONDecodeError:
            pass
    if "x-www-form-urlencoded" in content_type.lower() or ("=" in stripped and "&" in stripped and "<" not in stripped):
        keys.extend(parse_qs(stripped, keep_blank_values=True).keys())
    return keys


def _render_traffic_report(
    source_label: str,
    records: List[Dict[str, Any]],
    args: argparse.Namespace,
) -> Tuple[str, Dict[str, Any]]:
    dedup: Dict[Tuple[str, str], Dict[str, Any]] = {}
    all_params: set[str] = set()

    for rec in records:
        method = rec["method"].upper()
        norm_path = _normalize_path(rec["path"])
        if not args.include_static and _is_static_asset(norm_path):
            continue
        params = sorted(set(p for p in rec.get("params", []) if p))
        all_params.update(params)
        key = (method, norm_path)
        if key not in dedup:
            tags = tag_route(norm_path, method=method, params=params)
            if not rec.get("has_auth") and "Unauthenticated" not in tags:
                tags.insert(0, "Unauthenticated")
            dedup[key] = {
                "method": method,
                "path": norm_path,
                "hosts": {rec.get("host", "")} if rec.get("host") else set(),
                "has_auth": bool(rec.get("has_auth")),
                "params": set(params),
                "tags": tags,
            }
        else:
            if rec.get("host"):
                dedup[key]["hosts"].add(rec["host"])
            dedup[key]["has_auth"] = dedup[key]["has_auth"] or bool(rec.get("has_auth"))
            dedup[key]["params"].update(params)

    endpoints = []
    for item in dedup.values():
        endpoints.append({
            "method": item["method"],
            "path": item["path"],
            "hosts": sorted(item["hosts"]),
            "auth": "Observed" if item["has_auth"] else "None Observed",
            "params": sorted(item["params"]),
            "tags": item["tags"],
        })
    endpoints.sort(key=lambda e: (-len(e["tags"]), e["path"], e["method"]))

    if getattr(args, "endpoints_out", None):
        ep_path = pathlib.Path(args.endpoints_out)
        ep_path.parent.mkdir(parents=True, exist_ok=True)
        ep_lines = [f"{e['method']} {e['path']}" for e in endpoints]
        ep_path.write_text("\n".join(ep_lines) + ("\n" if ep_lines else ""), encoding="utf-8")

    if getattr(args, "params_out", None):
        pm_path = pathlib.Path(args.params_out)
        pm_path.parent.mkdir(parents=True, exist_ok=True)
        pm_lines = sorted(all_params)
        pm_path.write_text("\n".join(pm_lines) + ("\n" if pm_lines else ""), encoding="utf-8")

    lines = [
        f"# Captured Traffic Triage (`{source_label}`)",
        "",
        f"- **Unique Normalized Endpoints:** {len(endpoints)}",
        f"- **Unique Parameter / Body Keys:** {len(all_params)}",
        "",
        "| Method | Normalized Path | Auth | Params | Risk Tags |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for e in endpoints:
        p_str = ", ".join(f"`{p}`" for p in e["params"][:10]) if e["params"] else "-"
        lines.append(f"| `{e['method']}` | `{e['path']}` | {e['auth']} | {p_str} | {', '.join(e['tags'])} |")

    return "\n".join(lines) + "\n", {"endpoints": endpoints, "params": sorted(all_params)}


def cmd_har(args: argparse.Namespace) -> Tuple[str, Dict[str, Any]]:
    har_path = pathlib.Path(args.input)
    har_data = json.loads(har_path.read_text(encoding="utf-8", errors="ignore"))
    entries = har_data.get("log", {}).get("entries", [])
    records: List[Dict[str, Any]] = []

    for entry in entries:
        req = entry.get("request") or {}
        url_str = req.get("url") or ""
        parsed = urlparse(url_str)
        method = req.get("method") or "GET"
        headers = {str(h.get("name", "")).lower(): str(h.get("value", "")) for h in (req.get("headers") or [])}
        has_auth = any(h in headers for h in AUTH_HEADER_NAMES)

        params = list(parse_qs(parsed.query, keep_blank_values=True).keys())
        for qp in req.get("queryString") or []:
            if isinstance(qp, dict) and qp.get("name"):
                params.append(str(qp["name"]))

        post_data = req.get("postData") or {}
        for fp in post_data.get("params") or []:
            if isinstance(fp, dict) and fp.get("name"):
                params.append(str(fp["name"]))
        body_text = post_data.get("text") or ""
        mime = post_data.get("mimeType") or headers.get("content-type", "")
        params.extend(_collect_body_keys(body_text, mime))

        records.append({
            "method": method,
            "host": parsed.hostname or "",
            "path": parsed.path or "/",
            "has_auth": has_auth,
            "params": params,
        })

    return _render_traffic_report(har_path.name, records, args)


def cmd_burp(args: argparse.Namespace) -> Tuple[str, Dict[str, Any]]:
    xml_path = pathlib.Path(args.input)
    tree = ET.parse(xml_path)
    root = tree.getroot()
    records: List[Dict[str, Any]] = []

    for item in root.findall(".//item"):
        url_str = (item.findtext("url") or "").strip()
        parsed = urlparse(url_str)
        method = (item.findtext("method") or "GET").strip().upper()
        req_el = item.find("request")
        raw_req = ""
        if req_el is not None and req_el.text:
            if req_el.attrib.get("base64", "").lower() == "true":
                raw_req = base64.b64decode(req_el.text).decode("utf-8", errors="ignore")
            else:
                raw_req = req_el.text

        headers_part, _, body_part = raw_req.partition("\r\n\r\n")
        if not body_part and "\n\n" in raw_req:
            headers_part, _, body_part = raw_req.partition("\n\n")

        headers_map: Dict[str, str] = {}
        for hline in headers_part.splitlines()[1:]:
            if ":" in hline:
                k, v = hline.split(":", 1)
                headers_map[k.strip().lower()] = v.strip()

        has_auth = any(h in headers_map for h in AUTH_HEADER_NAMES)
        params = list(parse_qs(parsed.query, keep_blank_values=True).keys())
        params.extend(_collect_body_keys(body_part, headers_map.get("content-type", "")))

        records.append({
            "method": method,
            "host": parsed.hostname or "",
            "path": parsed.path or "/",
            "has_auth": has_auth,
            "params": params,
        })

    return _render_traffic_report(xml_path.name, records, args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Offline JS, OpenAPI, and GraphQL endpoint & secret triage analyzer."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_js = sub.add_parser("js", help="Extract routes, source maps, and redacted candidate secrets from JS files.")
    p_js.add_argument("--input", nargs="+", required=True, help="JS files or directories.")
    p_js.add_argument("-o", "--output", help="Markdown report output file.")
    p_js.add_argument("--json-out", help="Optional JSON output file.")
    p_js.set_defaults(func=cmd_js)

    p_oa = sub.add_parser("openapi", help="Triage OpenAPI 3.x / Swagger 2.0 JSON spec.")
    p_oa.add_argument("--input", required=True, help="Path to openapi.json / swagger.json.")
    p_oa.add_argument("-o", "--output", help="Markdown report output file.")
    p_oa.add_argument("--json-out", help="Optional JSON output file.")
    p_oa.set_defaults(func=cmd_openapi)

    p_gql = sub.add_parser("graphql", help="Triage GraphQL introspection JSON.")
    p_gql.add_argument("--input", required=True, help="Path to GraphQL introspection JSON.")
    p_gql.add_argument("-o", "--output", help="Markdown report output file.")
    p_gql.add_argument("--json-out", help="Optional JSON output file.")
    p_gql.set_defaults(func=cmd_graphql)

    for cmd_name, help_msg, fn in (
        ("har", "Import Chrome/Browser HAR capture into endpoint/param triage.", cmd_har),
        ("burp", "Import Burp Suite XML items export into endpoint/param triage.", cmd_burp),
    ):
        p_tr = sub.add_parser(cmd_name, help=help_msg)
        p_tr.add_argument("--input", required=True, help=f"Path to .{cmd_name} / export file.")
        p_tr.add_argument("--include-static", action="store_true", help="Include static asset extensions.")
        p_tr.add_argument("--endpoints-out", help="Write 'METHOD /path' lines for authz_matrix.py.")
        p_tr.add_argument("--params-out", help="Write unique parameter names for craft_wordlist.py.")
        p_tr.add_argument("-o", "--output", help="Markdown report output file.")
        p_tr.add_argument("--json-out", help="Optional JSON output file.")
        p_tr.set_defaults(func=fn)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    md_text, data = args.func(args)

    if args.json_out:
        jp = pathlib.Path(args.json_out)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    if args.output:
        op = pathlib.Path(args.output)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(md_text, encoding="utf-8")
        print(f"[analyze_js_api] wrote report to {op}", file=sys.stderr)
    else:
        sys.stdout.write(md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

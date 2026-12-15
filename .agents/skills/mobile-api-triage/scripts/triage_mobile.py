#!/usr/bin/env python3
"""Offline static triage for decompiled mobile apps (APK/IPA sources).

100% offline, Python standard library only. Parses AndroidManifest.xml flags,
exported components, deep links, mobile/cloud API endpoints, and redacted
secret candidates.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterable, List, Sequence, Tuple


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
SCAN_EXTENSIONS = {".java", ".kt", ".smali", ".xml", ".json", ".plist", ".strings", ".js", ".ts"}
SKIP_DIRS = {".git", "build", "node_modules"}

CLOUD_PATTERNS = [
    ("Firebase RTDB", re.compile(r"https?://[a-zA-Z0-9._-]+\.firebaseio\.com[^\s\"'<>]*")),
    ("AWS S3", re.compile(r"https?://[a-zA-Z0-9._-]*s3[a-zA-Z0-9._-]*\.amazonaws\.com[^\s\"'<>]*|s3://[a-zA-Z0-9._-]+")),
    ("GCP Storage", re.compile(r"https?://storage\.googleapis\.com/[^\s\"'<>]+")),
    ("Azure Blob", re.compile(r"https?://[a-zA-Z0-9._-]+\.blob\.core\.windows\.net[^\s\"'<>]*")),
]

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("GCP API Key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
    ("Stripe Live Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{16,})\b")),
    ("Slack Token", re.compile(r"\b(xox[baprs]-[0-9a-zA-Z-]{10,})\b")),
    (
        "Hardcoded Secret Literal",
        re.compile(r"""(?i)\b(?:api[_-]?key|client[_-]?secret|auth[_-]?token|secret[_-]?key)\b\s*[:=]\s*["']([^"'\s]{8,80})["']"""),
    ),
]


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
                if any(part in SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file():
                    yield child
        else:
            print(f"[triage_mobile] warning: path not found: {p}", file=sys.stderr)


def parse_android_manifest(manifest_path: pathlib.Path) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    deeplinks: List[str] = []

    try:
        tree = ET.parse(manifest_path)
        root = tree.getroot()
    except ET.ParseError as exc:
        return {"file": str(manifest_path), "flags": [{"issue": f"XML parse error: {exc}", "detail": ""}], "deeplinks": []}

    app = root.find("application")
    if app is not None:
        for attr, label in (
            ("debuggable", "android:debuggable=true"),
            ("allowBackup", "android:allowBackup=true"),
            ("usesCleartextTraffic", "android:usesCleartextTraffic=true"),
        ):
            val = app.attrib.get(f"{ANDROID_NS}{attr}", "").lower()
            if val == "true":
                findings.append({"issue": label, "detail": "<application>"})

        for comp_tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for el in app.findall(comp_tag):
                name = el.attrib.get(f"{ANDROID_NS}name", "(unnamed)")
                exported = el.attrib.get(f"{ANDROID_NS}exported", "").lower()
                has_intent = el.find("intent-filter") is not None
                if exported == "true" or (exported == "" and has_intent):
                    findings.append({
                        "issue": f"Exported {comp_tag}",
                        "detail": name,
                    })
                for ifilter in el.findall("intent-filter"):
                    for data_el in ifilter.findall("data"):
                        scheme = data_el.attrib.get(f"{ANDROID_NS}scheme", "")
                        host = data_el.attrib.get(f"{ANDROID_NS}host", "")
                        path_p = data_el.attrib.get(f"{ANDROID_NS}pathPrefix", "") or data_el.attrib.get(f"{ANDROID_NS}path", "")
                        if scheme:
                            deeplinks.append(f"{scheme}://{host}{path_p}")

    return {"file": str(manifest_path), "flags": findings, "deeplinks": sorted(set(deeplinks))}


def cmd_scan(args: argparse.Namespace) -> int:
    url_re = re.compile(r"""["'`](https?://[^"'`\s<>]{6,180}|/(?:api|v\d+|mobile-api|graphql|internal|auth)[^"'`\s<>]{1,120})["'`]""")

    manifests: List[Dict[str, Any]] = []
    endpoints: Dict[str, str] = {}
    cloud_hits: List[Dict[str, str]] = []
    seen_cloud: set[Tuple[str, str]] = set()
    secrets: List[Dict[str, str]] = []
    seen_secrets: set[Tuple[str, str, str]] = set()

    for fpath in iter_files(args.input):
        if fpath.name == "AndroidManifest.xml":
            manifests.append(parse_android_manifest(fpath))

        if fpath.suffix.lower() not in SCAN_EXTENSIONS:
            continue

        text = fpath.read_text(encoding="utf-8", errors="ignore")
        fname = str(fpath)

        for match in url_re.findall(text):
            if match not in endpoints:
                endpoints[match] = fname

        for cloud_type, c_pat in CLOUD_PATTERNS:
            for m in c_pat.findall(text):
                key = (cloud_type, m)
                if key not in seen_cloud:
                    seen_cloud.add(key)
                    cloud_hits.append({"provider": cloud_type, "url": m, "file": fname})

        for label, s_pat in SECRET_PATTERNS:
            for m in s_pat.findall(text):
                raw = m if isinstance(m, str) else m[0]
                red = redact_secret(raw)
                skey = (fname, label, red)
                if skey not in seen_secrets:
                    seen_secrets.add(skey)
                    secrets.append({
                        "type": label,
                        "redacted": red,
                        "file": fname,
                        "status": "UNVERIFIED — confirm scope & sensitivity",
                    })

    sorted_endpoints = sorted(endpoints.items(), key=lambda x: x[0])

    if args.endpoints_out:
        ep_p = pathlib.Path(args.endpoints_out)
        ep_p.parent.mkdir(parents=True, exist_ok=True)
        ep_p.write_text(
            "\n".join(ep for ep, _ in sorted_endpoints) + ("\n" if sorted_endpoints else ""),
            encoding="utf-8",
        )

    lines = [
        "# Mobile Static Triage Report",
        "",
        f"- **Manifests Parsed:** {len(manifests)}",
        f"- **Mobile / API Endpoints:** {len(sorted_endpoints)}",
        f"- **Cloud / Firebase URLs:** {len(cloud_hits)}",
        f"- **Candidate Secrets (Redacted):** {len(secrets)}",
        "",
    ]

    if manifests:
        lines.append("## AndroidManifest Analysis")
        for man in manifests:
            lines.append(f"\n### `{man['file']}`")
            if man["flags"]:
                lines.append("\n| Finding | Component / Tag |")
                lines.append("| :--- | :--- |")
                for fl in man["flags"]:
                    lines.append(f"| {fl['issue']} | `{fl['detail']}` |")
            if man["deeplinks"]:
                lines.append("\n**Deep Links:** " + ", ".join(f"`{d}`" for d in man["deeplinks"]))
        lines.append("")

    if sorted_endpoints:
        lines.extend([
            "## Extracted API & Mobile Endpoints",
            "",
            "| Endpoint / URL | Source File |",
            "| :--- | :--- |",
        ])
        for ep, src in sorted_endpoints:
            lines.append(f"| `{ep}` | `{src}` |")
        lines.append("")

    if cloud_hits:
        lines.extend([
            "## Cloud & Firebase Assets",
            "",
            "| Provider | URL | Source File |",
            "| :--- | :--- | :--- |",
        ])
        for ch in cloud_hits:
            lines.append(f"| {ch['provider']} | `{ch['url']}` | `{ch['file']}` |")
        lines.append("")

    if secrets:
        lines.extend([
            "## Candidate Secrets (Redacted)",
            "",
            "| Type | Redacted | Source File | Status |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for s in secrets:
            lines.append(f"| {s['type']} | `{s['redacted']}` | `{s['file']}` | {s['status']} |")
        lines.append("")

    md = "\n".join(lines)
    data = {
        "manifests": manifests,
        "endpoints": [{"endpoint": ep, "file": src} for ep, src in sorted_endpoints],
        "cloud_hits": cloud_hits,
        "secrets": secrets,
    }

    if args.json_out:
        jp = pathlib.Path(args.json_out)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    if args.output:
        op = pathlib.Path(args.output)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(md, encoding="utf-8")
        print(f"[triage_mobile] wrote report to {op}", file=sys.stderr)
    else:
        sys.stdout.write(md)

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Offline mobile APK/IPA static triage CLI.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="Scan decompiled APK/IPA directory or files.")
    p_scan.add_argument("--input", nargs="+", required=True, help="Files or directories to scan.")
    p_scan.add_argument("--endpoints-out", help="Write extracted URLs/paths to a text file.")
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

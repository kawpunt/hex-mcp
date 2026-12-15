#!/usr/bin/env python3
"""Offline custom wordlist crafting CLI for authorized pentesting & bug bounty assessments.

Uses Python standard library only (zero network access). Generates deduplicated,
target-tailored wordlists for ffuf path/API/parameter/vhost fuzzing, offline
JS/HTML/URL corpus extraction, corporate username formatting, and
policy-filtered password-audit wordlists.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
from typing import Iterable, List, Sequence
from urllib.parse import parse_qs, urlparse


STACK_EXTENSIONS = {
    "generic": ["", ".json", ".xml", ".txt", ".html", ".yml", ".yaml", ".conf"],
    "php": ["", ".php", ".php5", ".phtml", ".inc", ".json", ".xml"],
    "java": ["", ".jsp", ".jspx", ".do", ".action", ".json", ".xml", ".properties"],
    "node": ["", ".js", ".mjs", ".json", ".map", ".yml", ".env"],
    "python": ["", ".py", ".json", ".yml", ".yaml", ".toml", ".ini"],
    "dotnet": ["", ".aspx", ".ashx", ".asmx", ".svc", ".json", ".config", ".xml"],
    "go": ["", ".json", ".yml", ".yaml", ".toml", ".html"],
}

STACK_SEED_PATHS = {
    "generic": [
        "admin", "internal", "health", "healthz", "status", "metrics",
        "swagger", "swagger-ui", "openapi.json", "api-docs", "graphql",
        "debug", "config", "version", "robots.txt", ".well-known/security.txt",
    ],
    "php": ["phpinfo.php", "info.php", "composer.json", "vendor", "wp-json", ".htaccess"],
    "java": [
        "actuator", "actuator/env", "actuator/health", "actuator/heapdump",
        "actuator/mappings", "v2/api-docs", "v3/api-docs", "swagger-ui.html",
        "webjars", "jolokia",
    ],
    "node": ["package.json", "package-lock.json", "api-docs", "graphql", "graphiql", "metrics"],
    "python": ["docs", "redoc", "openapi.json", "__debug__", "admin/", "static", "metrics"],
    "dotnet": ["swagger", "swagger/v1/swagger.json", "elmah.axd", "trace.axd", "web.config"],
    "go": ["debug/pprof", "debug/vars", "metrics", "healthz", "readyz", "swagger/index.html"],
}

BACKUP_SUFFIXES = [
    ".bak", ".old", ".orig", ".save", ".swp", "~",
    ".sql", ".zip", ".tar.gz", ".tgz", ".7z", ".json", ".yml", ".env",
]

HIGH_SIGNAL_PARAMS = [
    "id", "user_id", "userId", "account_id", "accountId", "org_id", "orgId",
    "tenant_id", "tenantId", "url", "uri", "redirect", "redirect_uri", "next",
    "returnUrl", "callback", "file", "filename", "path", "template", "view",
    "page", "role", "is_admin", "isAdmin", "admin", "permissions", "status",
    "debug", "test", "verbose", "fields", "include", "expand", "filter",
    "sort", "order", "query", "q", "search", "token", "api_key", "format",
]

VHOST_ENVS = [
    "dev", "stg", "stage", "staging", "uat", "qa", "sandbox", "preprod",
    "prod", "internal", "int", "corp", "admin", "api", "mobile", "legacy",
    "beta", "alpha", "test", "v1", "v2", "old", "new",
]

SEASONS = ["Spring", "Summer", "Fall", "Autumn", "Winter"]
SPECIAL_CHARS = ["!", "@", "#", "$", "?", "*"]


def dedupe_preserve_order(items: Iterable[str], limit: int | None = None) -> List[str]:
    """Return unique non-empty lines preserving first-seen order."""
    seen: set[str] = set()
    out: List[str] = []
    for raw in items:
        item = raw.strip()
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
        if limit is not None and limit > 0 and len(out) >= limit:
            break
    return out


def load_keywords(raw_values: Sequence[str] | None) -> List[str]:
    """Parse comma-separated keywords or @file references."""
    if not raw_values:
        return []
    tokens: List[str] = []
    for val in raw_values:
        for part in val.split(","):
            part = part.strip()
            if not part:
                continue
            if part.startswith("@"):
                path = pathlib.Path(part[1:])
                if not path.is_file():
                    raise FileNotFoundError(f"Keyword file not found: {path}")
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    clean = line.strip()
                    if clean and not clean.startswith("#"):
                        tokens.append(clean)
            else:
                tokens.append(part)
    return dedupe_preserve_order(tokens)


def iter_input_files(paths: Sequence[str]) -> Iterable[pathlib.Path]:
    """Yield files from explicit file paths or recursive directories."""
    for p_str in paths:
        p = pathlib.Path(p_str)
        if p.is_file():
            yield p
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file():
                    yield child
        else:
            print(f"[craft_wordlist] warning: input not found: {p}", file=sys.stderr)


def to_camel(word: str) -> str:
    parts = [p for p in re.split(r"[_\-\s]+", word) if p]
    if not parts:
        return word
    return parts[0].lower() + "".join(p.capitalize() for p in parts[1:])


def to_snake(word: str) -> str:
    s1 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", word)
    s2 = re.sub(r"[-\s]+", "_", s1)
    return s2.strip("_").lower()


def extract_from_files(paths: Sequence[str], mode: str, min_len: int, max_len: int) -> List[str]:
    """Extract URL path segments, query parameters, and code identifiers from local files."""
    collected: List[str] = []
    url_re = re.compile(r"""https?://[^\s"'<>`\\)]+|/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=-]{2,}""")
    ident_re = re.compile(r"\b[a-zA-Z][a-zA-Z0-9_]{1,40}\b")
    json_key_re = re.compile(r"""["']([a-zA-Z_][a-zA-Z0-9_-]{1,40})["']\s*:""")

    for fpath in iter_input_files(paths):
        text = fpath.read_text(encoding="utf-8", errors="ignore")

        if mode in ("paths", "params", "all"):
            for match in url_re.findall(text):
                parsed = urlparse(match)
                if mode in ("paths", "all") and parsed.path:
                    clean_path = parsed.path.lstrip("/")
                    if clean_path:
                        collected.append(clean_path)
                    for seg in clean_path.split("/"):
                        if seg:
                            collected.append(seg)
                if mode in ("params", "all") and parsed.query:
                    for key in parse_qs(parsed.query, keep_blank_values=True).keys():
                        collected.append(key)

        if mode in ("params", "all"):
            for key in json_key_re.findall(text):
                collected.append(key)

        if mode in ("words", "all"):
            for tok in ident_re.findall(text):
                collected.append(tok)
                if "_" in tok:
                    collected.extend(t for t in tok.split("_") if t)
                camel_parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)", tok)
                if len(camel_parts) > 1:
                    collected.extend(p.lower() for p in camel_parts)

    filtered = [
        item for item in collected
        if min_len <= len(item) <= max_len
    ]
    return dedupe_preserve_order(filtered)


def cmd_ffuf_paths(args: argparse.Namespace) -> List[str]:
    keywords = load_keywords(args.keywords)
    api_versions = [v.strip().strip("/") for v in args.api_versions.split(",") if v.strip()]
    exts = STACK_EXTENSIONS[args.stack]
    candidates: List[str] = []

    candidates.extend(STACK_SEED_PATHS[args.stack])

    for kw in keywords:
        base = kw.strip("/")
        if not base:
            continue
        for ext in exts:
            candidates.append(f"{base}{ext}")
        for prefix in ("admin", "internal", "private", "manage", "debug", "export", "import"):
            candidates.append(f"{prefix}/{base}")
            candidates.append(f"{prefix}-{base}")
            candidates.append(f"{base}-{prefix}")
        for ver in api_versions:
            candidates.append(f"api/{ver}/{base}")
            candidates.append(f"{ver}/{base}")
        candidates.append(f"api/{base}")
        candidates.append(f"mobile-api/{base}")
        if args.include_backups:
            for suf in BACKUP_SUFFIXES:
                candidates.append(f"{base}{suf}")

    if args.include_backups:
        for noun in ("backup", "dump", "db", "database", "config", "settings", "archive", "env"):
            for suf in BACKUP_SUFFIXES:
                candidates.append(f"{noun}{suf}")

    return dedupe_preserve_order(candidates, limit=args.limit)


def cmd_ffuf_params(args: argparse.Namespace) -> List[str]:
    keywords = load_keywords(args.keywords)
    candidates: List[str] = list(HIGH_SIGNAL_PARAMS)

    if args.corpus:
        extracted = extract_from_files(args.corpus, mode="params", min_len=2, max_len=40)
        candidates.extend(extracted)

    for kw in keywords:
        snake = to_snake(kw)
        camel = to_camel(kw)
        candidates.extend([
            kw, snake, camel,
            f"{snake}_id", f"{camel}Id",
            f"{snake}_url", f"{camel}Url",
            f"{snake}_file", f"{camel}File",
            f"{snake}_path", f"{camel}Path",
            f"{snake}_token", f"{camel}Token",
            f"{snake}_role", f"{camel}Role",
            f"is_{snake}", f"is{camel[:1].upper() + camel[1:]}" if camel else "",
        ])

    return dedupe_preserve_order(candidates, limit=args.limit)


def cmd_ffuf_vhosts(args: argparse.Namespace) -> List[str]:
    keywords = load_keywords(args.keywords)
    labels: List[str] = list(VHOST_ENVS)

    for kw in keywords:
        clean_kw = kw.lower().strip(".")
        if not clean_kw:
            continue
        labels.append(clean_kw)
        for env in VHOST_ENVS:
            labels.extend([
                f"{env}-{clean_kw}",
                f"{clean_kw}-{env}",
                f"{env}.{clean_kw}",
                f"{clean_kw}.{env}",
                f"{env}{clean_kw}",
            ])
        for num in ("1", "2", "01", "02"):
            labels.append(f"{clean_kw}{num}")
            labels.append(f"{clean_kw}-{num}")

    unique_labels = dedupe_preserve_order(labels, limit=args.limit)
    if args.domain:
        dom = args.domain.strip().lstrip(".")
        return dedupe_preserve_order((f"{lbl}.{dom}" for lbl in unique_labels), limit=args.limit)
    return unique_labels


def cmd_extract(args: argparse.Namespace) -> List[str]:
    items = extract_from_files(args.input, mode=args.mode, min_len=args.min_len, max_len=args.max_len)
    return dedupe_preserve_order(items, limit=args.limit)


def leet_variants(word: str) -> List[str]:
    table = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"})
    lower_leet = word.lower().translate(table)
    cap_leet = lower_leet[:1].upper() + lower_leet[1:] if lower_leet else lower_leet
    return [lower_leet, cap_leet]


def meets_password_policy(
    pw: str,
    min_len: int,
    max_len: int,
    req_upper: bool,
    req_lower: bool,
    req_digit: bool,
    req_special: bool,
) -> bool:
    if not (min_len <= len(pw) <= max_len):
        return False
    if req_upper and not any(c.isupper() for c in pw):
        return False
    if req_lower and not any(c.islower() for c in pw):
        return False
    if req_digit and not any(c.isdigit() for c in pw):
        return False
    if req_special and not any(not c.isalnum() for c in pw):
        return False
    return True


def cmd_passwords(args: argparse.Namespace) -> List[str]:
    keywords = load_keywords(args.keywords)
    years = [y.strip() for y in args.years.split(",") if y.strip()]
    short_years = [y[-2:] for y in years if len(y) >= 2]
    all_years = dedupe_preserve_order([*years, *short_years])

    base_words: List[str] = []
    for kw in keywords:
        base_words.extend([kw, kw.capitalize(), kw.lower(), kw.upper()])
        if args.leet:
            base_words.extend(leet_variants(kw))
    base_words = dedupe_preserve_order(base_words)

    raw_candidates: List[str] = []

    # High-probability patterns first so small --limit remains effective
    for w in base_words:
        for yr in all_years:
            for sp in SPECIAL_CHARS:
                raw_candidates.append(f"{w}{yr}{sp}")
                raw_candidates.append(f"{w}{sp}{yr}")
            raw_candidates.append(f"{w}{yr}")

    if args.seasons:
        for season in SEASONS:
            for yr in all_years:
                for sp in SPECIAL_CHARS:
                    raw_candidates.append(f"{season}{yr}{sp}")
                    for kw in keywords:
                        raw_candidates.append(f"{kw.capitalize()}{season}{yr}{sp}")
                raw_candidates.append(f"{season}{yr}")

    for w in base_words:
        for num in ("123", "1234", "1", "01", "99"):
            for sp in SPECIAL_CHARS:
                raw_candidates.append(f"{w}{num}{sp}")
            raw_candidates.append(f"{w}{num}")
        for sp in SPECIAL_CHARS:
            raw_candidates.append(f"{w}{sp}")
        raw_candidates.append(w)

    filtered = [
        pw for pw in raw_candidates
        if meets_password_policy(
            pw,
            min_len=args.min_len,
            max_len=args.max_len,
            req_upper=args.require_upper,
            req_lower=args.require_lower,
            req_digit=args.require_digit,
            req_special=args.require_special,
        )
    ]
    return dedupe_preserve_order(filtered, limit=args.limit)


def cmd_usernames(args: argparse.Namespace) -> List[str]:
    raw_names: List[str] = []
    if args.input:
        for fpath in iter_input_files([args.input]):
            raw_names.extend(fpath.read_text(encoding="utf-8", errors="ignore").splitlines())
    if args.names:
        raw_names.extend(part.strip() for part in args.names.split(","))

    users: List[str] = []
    for line in raw_names:
        parts = [re.sub(r"[^a-zA-Z0-9]", "", p).lower() for p in line.strip().split()]
        parts = [p for p in parts if p]
        if not parts:
            continue
        if len(parts) == 1:
            users.append(parts[0])
            continue
        first, last = parts[0], parts[-1]
        variants = [
            f"{first}.{last}",
            f"{first[0]}{last}",
            f"{first}{last[0]}",
            f"{first}_{last}",
            f"{first}-{last}",
            f"{last}.{first}",
            first,
            last,
        ]
        users.extend(variants)
        if args.domain:
            dom = args.domain.strip().lstrip("@")
            users.extend(f"{v}@{dom}" for v in variants)

    return dedupe_preserve_order(users, limit=args.limit)


def cmd_clean(args: argparse.Namespace) -> List[str]:
    include_re = re.compile(args.regex) if args.regex else None
    exclude_re = re.compile(args.exclude_regex) if args.exclude_regex else None

    entries: List[str] = []
    for fpath in iter_input_files(args.inputs):
        for line in fpath.read_text(encoding="utf-8", errors="ignore").splitlines():
            item = line.strip()
            if not item:
                continue
            if args.lower:
                item = item.lower()
            if args.min_len and len(item) < args.min_len:
                continue
            if args.max_len and len(item) > args.max_len:
                continue
            if include_re and not include_re.search(item):
                continue
            if exclude_re and exclude_re.search(item):
                continue
            entries.append(item)

    return dedupe_preserve_order(entries, limit=args.limit)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Offline custom wordlist crafting CLI for authorized security testing."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # ffuf-paths
    p_paths = sub.add_parser("ffuf-paths", help="Craft target-aware path/API/backup wordlist for ffuf.")
    p_paths.add_argument("--keywords", nargs="+", required=True, help="Comma-separated nouns or @file.")
    p_paths.add_argument("--stack", choices=sorted(STACK_EXTENSIONS), default="generic")
    p_paths.add_argument("--api-versions", default="v1,v2,v3")
    p_paths.add_argument("--include-backups", action="store_true")
    p_paths.add_argument("--limit", type=int, default=10000)
    p_paths.add_argument("-o", "--output", help="Output file path (stdout if omitted).")
    p_paths.set_defaults(func=cmd_ffuf_paths)

    # ffuf-params
    p_params = sub.add_parser("ffuf-params", help="Craft hidden query/body parameter wordlist for ffuf.")
    p_params.add_argument("--keywords", nargs="*", help="Comma-separated domain nouns or @file.")
    p_params.add_argument("--corpus", nargs="*", help="Local JS/JSON/URL files or directories to mine.")
    p_params.add_argument("--limit", type=int, default=5000)
    p_params.add_argument("-o", "--output")
    p_params.set_defaults(func=cmd_ffuf_params)

    # ffuf-vhosts
    p_vhosts = sub.add_parser("ffuf-vhosts", help="Craft VHost and staging subdomain permutations.")
    p_vhosts.add_argument("--domain", help="Optional root domain (e.g., target.com) to append.")
    p_vhosts.add_argument("--keywords", nargs="*", help="Service/brand tokens or @file.")
    p_vhosts.add_argument("--limit", type=int, default=5000)
    p_vhosts.add_argument("-o", "--output")
    p_vhosts.set_defaults(func=cmd_ffuf_vhosts)

    # extract
    p_ext = sub.add_parser("extract", help="Extract tokens, paths, and params from local JS/HTML/URLs.")
    p_ext.add_argument("--input", nargs="+", required=True, help="Local files or directories.")
    p_ext.add_argument("--mode", choices=["words", "paths", "params", "all"], default="all")
    p_ext.add_argument("--min-len", type=int, default=3)
    p_ext.add_argument("--max-len", type=int, default=40)
    p_ext.add_argument("--limit", type=int, default=20000)
    p_ext.add_argument("-o", "--output")
    p_ext.set_defaults(func=cmd_extract)

    # passwords
    p_pw = sub.add_parser("passwords", help="Craft policy-filtered password-audit wordlists.")
    p_pw.add_argument("--keywords", nargs="+", required=True, help="Org/brand/product terms or @file.")
    p_pw.add_argument("--years", default="2024,2025,2026")
    p_pw.add_argument("--seasons", action="store_true")
    p_pw.add_argument("--leet", action="store_true")
    p_pw.add_argument("--min-len", type=int, default=8)
    p_pw.add_argument("--max-len", type=int, default=64)
    p_pw.add_argument("--require-upper", action="store_true")
    p_pw.add_argument("--require-lower", action="store_true")
    p_pw.add_argument("--require-digit", action="store_true")
    p_pw.add_argument("--require-special", action="store_true")
    p_pw.add_argument("--limit", type=int, default=5000)
    p_pw.add_argument("-o", "--output")
    p_pw.set_defaults(func=cmd_passwords)

    # usernames
    p_user = sub.add_parser("usernames", help="Generate corporate username variations from names.")
    p_user.add_argument("--input", help="File containing 'First Last' per line.")
    p_user.add_argument("--names", help="Comma-separated 'First Last' names.")
    p_user.add_argument("--domain", help="Optional email domain to append.")
    p_user.add_argument("--limit", type=int, default=5000)
    p_user.add_argument("-o", "--output")
    p_user.set_defaults(func=cmd_usernames)

    # clean
    p_clean = sub.add_parser("clean", help="Merge, filter, and deduplicate wordlists.")
    p_clean.add_argument("--inputs", nargs="+", required=True, help="Wordlist files or directories.")
    p_clean.add_argument("--lower", action="store_true")
    p_clean.add_argument("--min-len", type=int, default=1)
    p_clean.add_argument("--max-len", type=int, default=256)
    p_clean.add_argument("--regex", help="Keep only entries matching regex.")
    p_clean.add_argument("--exclude-regex", help="Drop entries matching regex.")
    p_clean.add_argument("--limit", type=int, default=50000)
    p_clean.add_argument("-o", "--output")
    p_clean.set_defaults(func=cmd_clean)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    results = args.func(args)

    payload = "\n".join(results) + ("\n" if results else "")
    if args.output:
        out_path = pathlib.Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
        print(f"[craft_wordlist] wrote {len(results)} unique entries to {out_path}", file=sys.stderr)
    else:
        sys.stdout.write(payload)
        print(f"[craft_wordlist] emitted {len(results)} unique entries to stdout", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

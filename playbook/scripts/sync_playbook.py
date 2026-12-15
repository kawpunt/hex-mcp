#!/usr/bin/env python3
"""Update upstream playbook repositories (optional) and regenerate playbook/INDEX.md."""

from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys
from urllib.parse import quote


SKIP_DIRS = {
    ".git", ".github", ".gitbook", "Images", "images",
    "Files", "files", "_template_vuln", ".vscode",
}

UPSTREAM_REPOS = {
    "pentest-book": "https://github.com/six2dez/pentest-book.git",
    "PayloadsAllTheThings": "https://github.com/swisskyrepo/PayloadsAllTheThings.git",
}


def md_link(path_obj: pathlib.Path, base: pathlib.Path, is_dir: bool = False) -> str:
    rel = path_obj.relative_to(base).as_posix()
    if is_dir and not rel.endswith("/"):
        rel += "/"
    return quote(rel, safe="/-_.~")


def git_clone_shallow(url: str, dest: pathlib.Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ["git", "-c", "core.longpaths=true", "clone", "--depth", "1", "--single-branch", url, str(dest)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0:
        print(f"[sync_playbook] cloned {dest.name}")
    else:
        print(f"[sync_playbook] warning: clone failed for {dest.name}: {res.stderr.strip()}", file=sys.stderr)


def git_pull_ff(repo_dir: pathlib.Path) -> None:
    if not (repo_dir / ".git").exists():
        print(f"[sync_playbook] warning: {repo_dir} is not a git repo, skipping pull", file=sys.stderr)
        return
    res = subprocess.run(
        ["git", "-C", str(repo_dir), "pull", "--ff-only"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0:
        msg = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "up to date"
        print(f"[sync_playbook] {repo_dir.name}: {msg}")
    else:
        print(f"[sync_playbook] warning: git pull failed for {repo_dir.name}: {res.stderr.strip()}", file=sys.stderr)


def build_index(playbook_dir: pathlib.Path) -> pathlib.Path:
    pb_dir = playbook_dir / "resources" / "pentest-book"
    patt_dir = playbook_dir / "resources" / "PayloadsAllTheThings"

    lines = [
        "# Playbook Resource Index",
        "",
        "Auto-generated local index of upstream reference repositories under `playbook/resources/`.",
        "Consult this index to locate exact topic files before reading them into context.",
        "",
        "## 1. six2dez/pentest-book",
        "",
        "Path: [`resources/pentest-book/`](resources/pentest-book/)",
        "",
    ]

    if pb_dir.is_dir():
        for p in sorted(pb_dir.iterdir(), key=lambda x: (x.is_file(), x.name.lower())):
            if p.name in SKIP_DIRS or p.name.startswith("."):
                continue
            if p.is_file() and p.suffix.lower() == ".md":
                lines.append(f"- [{p.name}]({md_link(p, playbook_dir)})")
            elif p.is_dir():
                sub_items = sorted(
                    [c for c in p.iterdir() if c.name not in SKIP_DIRS and not c.name.startswith(".")],
                    key=lambda x: (not x.is_dir(), x.name.lower()),
                )
                readme = p / "README.md"
                if readme.exists():
                    lines.append(f"- **{p.name}/** ([README.md]({md_link(readme, playbook_dir)}))")
                else:
                    lines.append(f"- **{p.name}/** ([{p.name}/]({md_link(p, playbook_dir, is_dir=True)}))")
                for c in sub_items:
                    if c.is_file() and c.suffix.lower() == ".md" and c.name != "README.md":
                        lines.append(f"  - [{c.name}]({md_link(c, playbook_dir)})")
                    elif c.is_dir():
                        c_readme = c / "README.md"
                        if c_readme.exists():
                            lines.append(f"  - [{c.name}/README.md]({md_link(c_readme, playbook_dir)})")
                        else:
                            mds = sorted(c.rglob("*.md"))
                            if mds:
                                lines.append(
                                    f"  - **{c.name}/** ({len(mds)} md files, e.g. [{mds[0].name}]({md_link(mds[0], playbook_dir)}))"
                                )

    lines.extend([
        "",
        "## 2. swisskyrepo/PayloadsAllTheThings",
        "",
        "Path: [`resources/PayloadsAllTheThings/`](resources/PayloadsAllTheThings/)",
        "",
    ])

    if patt_dir.is_dir():
        for p in sorted(patt_dir.iterdir(), key=lambda x: x.name.lower()):
            if p.name in SKIP_DIRS or p.name.startswith(".") or not p.is_dir():
                continue
            readme = p / "README.md"
            if readme.exists():
                lines.append(f"- **{p.name}**: [README.md]({md_link(readme, playbook_dir)})")
            else:
                mds = sorted(p.glob("*.md"))
                if mds:
                    lines.append(f"- **{p.name}**: [{mds[0].name}]({md_link(mds[0], playbook_dir)})")
                else:
                    lines.append(f"- **{p.name}**: [{p.name}/]({md_link(p, playbook_dir, is_dir=True)})")

    out_path = playbook_dir / "INDEX.md"
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[sync_playbook] wrote {out_path} ({len(lines)} lines)")
    return out_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync upstream playbook repos and regenerate INDEX.md.")
    parser.add_argument("--no-pull", action="store_true", help="Skip git pull and only regenerate INDEX.md.")
    parser.add_argument(
        "--bootstrap",
        action="store_true",
        help="Clone missing upstream repos into playbook/resources/ before indexing.",
    )
    args = parser.parse_args()

    playbook_dir = pathlib.Path(__file__).resolve().parents[1]
    for name, url in UPSTREAM_REPOS.items():
        repo_dir = playbook_dir / "resources" / name
        if args.bootstrap and not repo_dir.exists():
            git_clone_shallow(url, repo_dir)
        elif not args.no_pull:
            git_pull_ff(repo_dir)

    build_index(playbook_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

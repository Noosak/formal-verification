#!/usr/bin/env python3
"""
Zero-dependency pre-release sanitization & hygiene gate for AI coding agent
plugins, skill bundles, and formal audit artifacts.

Checks for:
  - Forbidden local artifacts (venvs/, .venv/, __pycache__/, *.token, .env, private keys)
  - Hardcoded local user paths (drive-letter, home-directory, or URL-encoded file paths)
  - Hardcoded RFC1918 LAN IPs and URL embedded credentials
  - Machine-specific container/VM distro pins or leaked API/token prefixes
  - Optional project/platform decoupling checks on SKILL.md and rules/*.md

Usage:
    python3 preflight_sanitize.py --root <dir> [--check-skill-decoupling] [--forbid-term <word>]
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_DIRS = {"venvs", ".venv", "__pycache__", "node_modules"}
FORBIDDEN_FILE_PATTERNS = (
    re.compile(r"^\.env(\..+)?$", re.IGNORECASE),
    re.compile(r".*\.token$", re.IGNORECASE),
    re.compile(r"^\.[A-Za-z0-9_-]*token$", re.IGNORECASE),
    re.compile(r".*\.(pem|key|p12|pfx)$", re.IGNORECASE),
    re.compile(r".*\.py[cod]$", re.IGNORECASE),
)

TEXT_EXTENSIONS = {
    ".md", ".json", ".py", ".ps1", ".sh", ".toml", ".txt", ".yaml", ".yml",
    ".tla", ".cfg", ".smt2", ".js", ".ts", ".html", ".css", ".gitignore",
}
EXTENSIONLESS_TEXT_NAMES = {"Makefile", "Dockerfile", "Jenkinsfile", ".gitignore", "LICENSE"}

DECOUPLING_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PLATFORM_COUPLING", re.compile(r"\b(?:wsl|wsl\.exe|ubuntu|powershell|pwsh|git\s+bash)\b", re.IGNORECASE)),
)
CONTENT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("WIN_ABS_PATH", re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/][A-Za-z0-9._\\/\-]+")),
    ("WIN_URL_ABS_PATH", re.compile(r"(?:file:///[A-Za-z]|[A-Za-z]%3[Aa](?:%5[Cc]|%2[Ff]))[^\s\"'<>|]+")),
    ("UNIX_HOME_PATH", re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/[A-Za-z0-9._-]+/[^\s\"'<>|]+")),
    ("LAN_IPV4", re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")),
    ("WSL_DISTRO_PIN", re.compile(r"\bUbuntu-\d{2}\.\d{2}\b")),
    ("SECRET_KEY_HDR", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("BASIC_AUTH_URL", re.compile(r"https?://[^/\s:@\"'<>]+:[^/\s:@\"'<>]+@[^\s\"'<>]+")),
    (
        "TOKEN_PREFIX",
        re.compile(
            r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gh[our]_[A-Za-z0-9]{20,}|"
            r"glpat-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})\b"
        ),
    ),
)

# Strictly exempt only the intentional negative JSON fixture demonstrating leak detection.
DEFAULT_ALLOW_PATHS = {
    "examples/minimal-fail-bundle.json",
}


def _git_unignored_files(root: Path) -> list[Path] | None:
    """Return tracked + unignored untracked files under `root` when inside a Git work tree."""
    try:
        probe = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if probe.returncode != 0 or probe.stdout.strip() != "true":
            return None
        listing = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if listing.returncode != 0:
            return None
    except OSError:
        return None

    files: list[Path] = []
    for raw_rel in listing.stdout.split(b"\x00"):
        if not raw_rel:
            continue
        rel = raw_rel.decode("utf-8", errors="surrogateescape")
        p = root / rel
        if p.is_file():
            files.append(p)
    return sorted(files)


def _is_scannable_file(item: Path) -> tuple[bool, bool]:
    """Return `(should_scan_text, check_crlf_shell)` for a candidate file."""
    suffix = item.suffix.lower()
    if suffix == ".sh":
        return True, True
    if suffix in TEXT_EXTENSIONS or item.name in EXTENSIONLESS_TEXT_NAMES:
        return True, False
    if suffix == "":
        try:
            with item.open("rb") as fh:
                head = fh.read(256)
        except OSError:
            return True, False
        if head.startswith(b"#!"):
            first_line = head.splitlines()[0]
            is_shell = any(tok in first_line for tok in (b"/sh", b"/bash", b"/zsh", b"env sh", b"env bash"))
            return True, is_shell
    return False, False


def scan_root(
    root: Path,
    allow_rel: set[str],
    check_skill_decoupling: bool = False,
    forbid_terms: list[str] | None = None,
    include_ignored: bool = False,
) -> list[str]:
    findings: list[str] = []
    root = root.resolve()
    custom_pats = [
        (t, re.compile(rf"\b{re.escape(t)}\b", re.IGNORECASE))
        for t in (forbid_terms or [])
        if t.strip()
    ]

    git_files = None if include_ignored else _git_unignored_files(root)
    if git_files is not None:
        reported_forbidden_dirs: set[str] = set()
        candidates: list[Path] = []
        for item in git_files:
            parts = item.relative_to(root).parts
            blocked_idx = next((idx for idx, p in enumerate(parts[:-1]) if p in FORBIDDEN_DIRS), None)
            if blocked_idx is not None:
                dir_rel = "/".join(parts[: blocked_idx + 1])
                if dir_rel not in reported_forbidden_dirs:
                    reported_forbidden_dirs.add(dir_rel)
                    findings.append(f"FORBIDDEN_DIR: {dir_rel}")
                continue
            candidates.append(item)
    else:
        candidates = []
        for item in sorted(root.rglob("*")):
            parts = item.relative_to(root).parts
            if ".git" in parts:
                continue
            if item.is_dir():
                if item.name in FORBIDDEN_DIRS:
                    findings.append(f"FORBIDDEN_DIR: {item.relative_to(root).as_posix()}")
                continue
            if any(p in FORBIDDEN_DIRS for p in parts[:-1]):
                continue
            candidates.append(item)

    for item in candidates:
        rel = item.relative_to(root).as_posix()
        parts = item.relative_to(root).parts

        for pat in FORBIDDEN_FILE_PATTERNS:
            if pat.match(item.name):
                findings.append(f"FORBIDDEN_FILE: {rel}")
                break

        scannable, check_crlf = _is_scannable_file(item)
        if check_crlf:
            try:
                if b"\r\n" in item.read_bytes():
                    findings.append(f"CRLF_SHELL_SCRIPT: {rel}")
            except OSError:
                pass

        if any(rel.endswith(allowed) for allowed in allow_rel):
            continue

        if not scannable:
            continue

        try:
            text = item.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            findings.append(f"READ_ERROR: {rel}: {exc}")
            continue

        is_skill_doc = item.suffix.lower() == ".md" and (
            item.name in ("SKILL.md", "README.md")
            or any(p in ("skills", "rules", "references") for p in parts)
        )
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule_id, pat in CONTENT_RULES:
                m = pat.search(line)
                if m:
                    findings.append(f"{rule_id}: {rel}:{lineno}: matched '{m.group(0)}'")
            for term, pat in custom_pats:
                m = pat.search(line)
                if m:
                    findings.append(f"FORBIDDEN_TERM({term}): {rel}:{lineno}: matched '{m.group(0)}'")
            if check_skill_decoupling and is_skill_doc:
                for rule_id, pat in DECOUPLING_RULES:
                    m = pat.search(line)
                    if m:
                        findings.append(f"{rule_id}: {rel}:{lineno}: matched '{m.group(0)}'")

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Pre-release sanitization check for plugins/audits.")
    parser.add_argument("--root", required=True, help="Directory to scan")
    parser.add_argument(
        "--check-skill-decoupling",
        action="store_true",
        help="Also verify SKILL.md and rules/*.md have zero OS/platform coupling.",
    )
    parser.add_argument(
        "--forbid-term",
        action="append",
        default=[],
        help="Forbid custom project/private identifier across all scanned files (repeatable).",
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        help="Additional relative path suffix to exempt (repeatable)",
    )
    parser.add_argument(
        "--include-ignored",
        action="store_true",
        help="Scan gitignored files/directories instead of respecting .gitignore in Git repos.",
    )
    args = parser.parse_args()

    allow = set(DEFAULT_ALLOW_PATHS) | {a.replace("\\", "/") for a in args.allow}
    root = Path(args.root)
    if not root.is_dir():
        print(f"ERROR: root directory does not exist: {root}", file=sys.stderr)
        return 1

    findings = scan_root(
        root,
        allow,
        check_skill_decoupling=args.check_skill_decoupling,
        forbid_terms=args.forbid_term,
        include_ignored=args.include_ignored,
    )
    if findings:
        print(f"PREFLIGHT FAILED ({len(findings)} finding(s)) under {root}:")
        for f in findings:
            print(f"  - {f}")
        return 2

    print(f"PREFLIGHT PASSED (0 findings) under {root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

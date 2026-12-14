#!/usr/bin/env python3
"""
Zero-dependency pre-release sanitization & hygiene gate for AI coding agent
plugins, skill bundles, and formal audit artifacts.

Checks for:
  - Forbidden local artifacts (venvs/, .venv/, __pycache__/, *.token, .env, private keys)
  - Hardcoded local user paths (drive-letter paths, home directory paths)
  - Hardcoded RFC1918 LAN IPs
  - Machine-specific container/VM distro pins or leaked token patterns
  - Optional project/platform decoupling checks on SKILL.md and rules/*.md

Usage:
    python3 preflight_sanitize.py --root <dir> [--check-skill-decoupling] [--forbid-term <word>]
"""

from __future__ import annotations

import argparse
import re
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

DECOUPLING_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PLATFORM_COUPLING", re.compile(r"\b(?:wsl|wsl\.exe|ubuntu|powershell|pwsh|git\s+bash)\b", re.IGNORECASE)),
)
CONTENT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("WIN_ABS_PATH", re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/][A-Za-z0-9._\\/\-]+")),
    ("UNIX_HOME_PATH", re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/[A-Za-z0-9._-]+/[^\s\"'<>|]+")),
    ("LAN_IPV4", re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")),
    ("WSL_DISTRO_PIN", re.compile(r"\bUbuntu-\d{2}\.\d{2}\b")),
    ("SECRET_KEY_HDR", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("TOKEN_PREFIX", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,})\b")),
)

# Intentional negative test fixtures that demonstrate leak detection.
DEFAULT_ALLOW_PATHS = {
    "examples/minimal-fail-bundle.json",
    "scripts/preflight_sanitize.py",
    "scripts/export_publish_bundle.py",
    "skills/arch-boundary-audit/scripts/render_audit_report.py",
}


def scan_root(
    root: Path,
    allow_rel: set[str],
    check_skill_decoupling: bool = False,
    forbid_terms: list[str] | None = None,
) -> list[str]:
    findings: list[str] = []
    root = root.resolve()
    custom_pats = [
        (t, re.compile(rf"\b{re.escape(t)}\b", re.IGNORECASE))
        for t in (forbid_terms or [])
        if t.strip()
    ]

    for item in sorted(root.rglob("*")):
        rel = item.relative_to(root).as_posix()
        parts = item.relative_to(root).parts
        if ".git" in parts:
            continue

        if item.is_dir():
            if item.name in FORBIDDEN_DIRS:
                findings.append(f"FORBIDDEN_DIR: {rel}")
            continue

        if any(p in FORBIDDEN_DIRS for p in parts[:-1]):
            continue

        for pat in FORBIDDEN_FILE_PATTERNS:
            if pat.match(item.name):
                findings.append(f"FORBIDDEN_FILE: {rel}")
                break

        if item.suffix.lower() == ".sh":
            try:
                if b"\r\n" in item.read_bytes():
                    findings.append(f"CRLF_SHELL_SCRIPT: {rel}")
            except OSError:
                pass

        if any(rel.endswith(allowed) for allowed in allow_rel):
            continue

        if item.suffix.lower() not in TEXT_EXTENSIONS and item.name not in (".gitignore", "LICENSE"):
            continue

        try:
            text = item.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            findings.append(f"READ_ERROR: {rel}: {exc}")
            continue

        is_skill_doc = item.name == "SKILL.md" or ("rules" in parts and item.suffix.lower() == ".md")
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

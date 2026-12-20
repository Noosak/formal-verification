#!/usr/bin/env python3
"""Fail-closed plugin verification gate and Git hook installer for `formal-verification`.

Usage:
    python scripts/verify_plugin.py
    python scripts/verify_plugin.py --install-hooks
    python scripts/verify_plugin.py --allow-missing-z3
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MD_MAX_LINE_CHARS = 600
PY_MAX_LINES = 800
SKIP_DIRS = {".git", ".venv", "venvs", "__pycache__", "node_modules"}
LF_REQUIRED_SUFFIXES = {".md", ".py", ".sh", ".json", ".toml", ".tla", ".cfg", ".gitignore", ".smt2", ".ps1", ".yaml", ".yml"}
LF_REQUIRED_NAMES = {"LICENSE", ".gitignore", "pre-commit"}


def _repo_files(root: Path) -> list[Path]:
    probe = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if probe.returncode == 0:
        out: list[Path] = []
        for rel_b in probe.stdout.split(b"\x00"):
            if not rel_b:
                continue
            p = root / rel_b.decode("utf-8", errors="surrogateescape")
            if p.is_file() and not any(part in SKIP_DIRS for part in p.parts):
                out.append(p)
        return sorted(out)

    return sorted(
        p
        for p in root.rglob("*")
        if p.is_file() and not any(part in SKIP_DIRS for part in p.parts)
    )


BOUNDARY_HEADING = "## Boundary & Stop Conditions"
BOUNDARY_STOP_TOKENS = (
    "[OUT_OF_BOUNDARY]",
    "[BLOCKED_SPEC_UNANCHORED]",
    "[BLOCKED_MISSING_PREREQ]",
    "[ESCALATE_TO_PLANNER]",
    "PARTIAL / UNVERIFIED",
)


def _check_boundary_section(skill_md: Path, rel: str) -> list[str]:
    text = skill_md.read_text(encoding="utf-8", errors="replace")
    errs: list[str] = []
    if BOUNDARY_HEADING not in text:
        errs.append(f"missing '{BOUNDARY_HEADING}' section in {rel}")
    elif not any(tok in text for tok in BOUNDARY_STOP_TOKENS):
        errs.append(f"missing canonical stop token in {rel}")
    return errs


def check_repo_budgets(root: Path) -> list[str]:
    errors: list[str] = []
    for item in _repo_files(root):
        rel = item.relative_to(root).as_posix()
        suffix = item.suffix.lower()
        check_lf = (
            suffix in LF_REQUIRED_SUFFIXES
            or item.name in LF_REQUIRED_NAMES
            or ".githooks/" in f"/{rel}"
        )
        if check_lf and b"\r" in item.read_bytes():
            errors.append(f"CR/CRLF line endings found in {rel}")

        if suffix == ".md":
            lines = item.read_text(encoding="utf-8", errors="replace").splitlines()
            for lineno, line in enumerate(lines, 1):
                if len(line) >= MD_MAX_LINE_CHARS:
                    errors.append(
                        f"Markdown line too long ({len(line)} >= {MD_MAX_LINE_CHARS}): {rel}:{lineno}"
                    )
        elif suffix == ".py":
            line_count = len(item.read_text(encoding="utf-8", errors="replace").splitlines())
            if line_count >= PY_MAX_LINES:
                errors.append(f"Python file too large ({line_count} >= {PY_MAX_LINES} lines): {rel}")

    skills_dir = root / "skills"
    if skills_dir.is_dir():
        for skill_md in sorted(skills_dir.glob("*/SKILL.md")):
            rel = skill_md.relative_to(root).as_posix()
            errors.extend(_check_boundary_section(skill_md, rel))

    if not (root / "CONTRIBUTING.md").is_file():
        errors.append("missing CONTRIBUTING.md")
    if not (root / ".githooks" / "pre-commit").is_file():
        errors.append("missing .githooks/pre-commit")
    return errors


def _has_z3_and_mcp(py_exe: Path) -> bool:
    proc = subprocess.run(
        [str(py_exe), "-B", "-c", "import z3, mcp"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    return proc.returncode == 0


def resolve_z3_python(root: Path) -> Path | None:
    candidates = [
        root / ".venv" / "Scripts" / "python.exe",
        root / ".venv" / "bin" / "python",
        root / "venvs" / "z3" / "Scripts" / "python.exe",
        root / "venvs" / "z3" / "bin" / "python",
        Path(sys.executable),
    ]
    seen: set[Path] = set()
    for cand in candidates:
        if not cand.is_file():
            continue
        resolved = cand.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if _has_z3_and_mcp(cand):
            return cand
    return None


def install_hooks(root: Path) -> int:
    proc = subprocess.run(
        ["git", "-C", str(root), "config", "core.hooksPath", ".githooks"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(f"ERROR: git config core.hooksPath failed: {proc.stderr.strip()}", file=sys.stderr)
        return proc.returncode
    print(f"Configured git core.hooksPath=.githooks for {root}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Fail-closed verification gate for formal-verification.")
    parser.add_argument("--install-hooks", action="store_true", help="Set git core.hooksPath=.githooks and exit")
    parser.add_argument(
        "--allow-missing-z3",
        action="store_true",
        help="Allow running without z3-solver/mcp virtualenv (emits PARTIAL / UNVERIFIED status)",
    )
    args = parser.parse_args()

    if args.install_hooks:
        return install_hooks(REPO_ROOT)

    budget_errors = check_repo_budgets(REPO_ROOT)
    if budget_errors:
        print("VERIFY FAILED (budget/LF errors):", file=sys.stderr)
        for err in budget_errors:
            print(f"  - {err}", file=sys.stderr)
        return 2

    z3_py = resolve_z3_python(REPO_ROOT)
    if z3_py is None and not args.allow_missing_z3:
        print(
            "VERIFY FAILED: z3-solver + mcp Python environment not found (.venv / venvs/z3). "
            "Run `python scripts/setup.py` or pass --allow-missing-z3.",
            file=sys.stderr,
        )
        return 2

    test_py = str(z3_py) if z3_py is not None else sys.executable
    test_env = os.environ.copy()
    if z3_py is not None:
        test_env["FV_REQUIRE_Z3_MCP"] = "1"
    else:
        test_env.pop("FV_REQUIRE_Z3_MCP", None)

    test_proc = subprocess.run(
        [test_py, "-B", "-m", "unittest", "discover", "-s", str(REPO_ROOT / "tests"), "-v"],
        cwd=str(REPO_ROOT),
        env=test_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    print(test_proc.stdout, end="")
    if test_proc.returncode != 0 or (z3_py is not None and "skipped=" in test_proc.stdout):
        print("VERIFY FAILED (unit tests failed or skipped)", file=sys.stderr)
        return 2

    audit_dir = REPO_ROOT / "skills" / "arch-boundary-audit"
    with tempfile.TemporaryDirectory() as tmp:
        out_html = Path(tmp) / "minimal-pass-verify.html"
        render_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(audit_dir / "scripts" / "render_audit_report.py"),
                "--input",
                str(audit_dir / "examples" / "minimal-pass-bundle.json"),
                "--output",
                str(out_html),
                "--repo-root",
                str(audit_dir),
                "--reject-abs-paths",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        print(render_proc.stdout, end="")
        if render_proc.returncode != 0 or "Gate=PASSED" not in render_proc.stdout:
            print("VERIFY FAILED (golden fixture HTML render gate failed)", file=sys.stderr)
            return 2

    san_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(REPO_ROOT / "scripts" / "preflight_sanitize.py"),
            "--root",
            str(REPO_ROOT),
            "--check-skill-decoupling",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    print(san_proc.stdout, end="")
    if san_proc.returncode != 0:
        print("VERIFY FAILED (preflight_sanitize rejected repo)", file=sys.stderr)
        return san_proc.returncode

    if z3_py is None:
        print("VERIFY PARTIAL / UNVERIFIED (z3-solver/mcp missing; skipped Z3 MCP tests)")
        return 0

    print("VERIFY PASSED (formal-verification: budgets, Z3 tests, golden HTML, and preflight clean)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

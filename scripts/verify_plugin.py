#!/usr/bin/env python3
"""Fail-closed plugin verification wrapper for `formal-verification`."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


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


def _run_sanitize(root: Path) -> int:
    return subprocess.run(
        [
            sys.executable, "-B",
            str(root / "scripts" / "preflight_sanitize.py"),
            "--root", str(root),
            "--check-skill-decoupling",
        ],
        check=False,
    ).returncode


def main() -> int:
    shared_dir = REPO_ROOT.parent / "scripts"
    allow_missing_z3 = "--allow-missing-z3" in sys.argv[1:]
    if "--install-hooks" in sys.argv[1:]:
        return subprocess.run(
            ["git", "-C", str(REPO_ROOT), "config", "core.hooksPath", ".githooks"],
            check=False,
        ).returncode
    z3_py = resolve_z3_python(REPO_ROOT)
    if z3_py is None and not allow_missing_z3:
        print(
            "VERIFY FAILED: z3-solver + mcp Python environment not found (.venv / venvs/z3). "
            "Run `python scripts/setup.py` or pass --allow-missing-z3.",
            file=sys.stderr,
        )
        return 2
    extra_env = {"FV_REQUIRE_Z3_MCP": "1"} if z3_py is not None else None
    if (shared_dir / "_plugin_verifier.py").is_file():
        sys.path.insert(0, str(shared_dir))
        import _plugin_verifier  # noqa: E402

        rc = _plugin_verifier.run_verification(
            REPO_ROOT,
            allow_rules_agents_md=False,
            test_python=str(z3_py) if z3_py is not None else sys.executable,
            extra_test_env=extra_env,
            extra_check_fn=_run_sanitize,
        )
        if rc == 0 and z3_py is None:
            print("VERIFY PARTIAL / UNVERIFIED (z3-solver/mcp missing; skipped Z3 MCP tests)")
        elif rc == 0:
            print(f"PLUGIN VERIFY PASSED | root={REPO_ROOT} | errors=0")
        return rc

    tp = subprocess.run(
        [str(z3_py) if z3_py else sys.executable, "-B", "-m", "unittest", "discover", "-s", str(REPO_ROOT / "tests"), "-v"],
        cwd=str(REPO_ROOT),
        check=False,
    )
    if tp.returncode != 0:
        return tp.returncode
    return _run_sanitize(REPO_ROOT)


if __name__ == "__main__":
    sys.exit(main())

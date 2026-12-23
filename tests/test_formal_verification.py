#!/usr/bin/env python3
"""Automated verification tests for formal-verification plugin."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
AUDIT_DIR = REPO_ROOT / "skills" / "arch-boundary-audit"
RUN_TLC = AUDIT_DIR / "scripts" / "run_tlc.py"

sys.path.insert(0, str(SCRIPTS_DIR))

import preflight_sanitize  # noqa: E402

try:
    import z3_mcp_server  # noqa: E402
except ImportError:
    z3_mcp_server = None

REMOVED_PATHS = (
    "tools/agy-formal",
    "bin",
    "skills/arch-boundary-audit/scripts/audit_report_template.py",
    "skills/arch-boundary-audit/scripts/render_audit_report.py",
    "skills/arch-boundary-audit/scripts/collect_tlc_results.py",
    "skills/arch-boundary-audit/scripts/_tla_lint.py",
    "skills/arch-boundary-audit/examples/minimal-pass-bundle.json",
    "skills/arch-boundary-audit/examples/minimal-fail-bundle.json",
)
STALE_REFS = (
    "agy-formal",
    "agy-gate",
    "render_audit_report.py",
    "audit_report_template.py",
    "collect_tlc_results.py",
)


class FormalVerificationSelfTest(unittest.TestCase):
    def test_preflight_sanitize_zero_exemptions_and_leaks(self) -> None:
        self.assertEqual(preflight_sanitize.DEFAULT_ALLOW_PATHS, set())
        findings_fv = preflight_sanitize.scan_root(REPO_ROOT, set(), check_skill_decoupling=True)
        self.assertEqual(findings_fv, [], f"unexpected findings in formal-verification: {findings_fv}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_py = tmp_path / "sample.py"
            sample_py.write_text(
                "\n".join([
                    "a = '" + "D" + ":\\\\private\\\\build.log'",
                    "b = 'file:///c" + "%3A/Users/alice/secret'",
                    "c = '" + "github_" + "pat_" + "1234567890abcdefghijklmno'",
                    "d = '" + "AKIA" + "1234567890ABCDEF'",
                    "e = 'https://" + "dev:pass123" + "@example.com/repo.git'",
                ]) + "\n",
                encoding="utf-8",
            )
            hook_file = tmp_path / "pre-commit"
            hook_file.write_bytes(b"#!/bin/sh\r\necho '/home/" + b"alice/work/run'\r\n")
            joined = "\n".join(preflight_sanitize.scan_root(tmp_path, set()))
            for tag in ("WIN_ABS_PATH", "WIN_URL_ABS_PATH", "TOKEN_PREFIX", "BASIC_AUTH_URL", "CRLF_SHELL_SCRIPT", "UNIX_HOME_PATH"):
                self.assertIn(tag, joined)

    def test_removed_engines_and_html_scripts(self) -> None:
        for rel in REMOVED_PATHS:
            self.assertFalse((REPO_ROOT / rel).exists(), f"removed path still exists: {rel}")

    def test_skills_frontmatter_lf_and_no_stale_refs(self) -> None:
        skills = sorted((REPO_ROOT / "skills").glob("*/SKILL.md"))
        self.assertEqual(len(skills), 4)
        for smd in skills:
            raw = smd.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR/CRLF in {smd}")
            text = raw.decode("utf-8")
            self.assertTrue(text.startswith("---\n") and "name:" in text and "description:" in text, smd)
            for dead in STALE_REFS:
                self.assertNotIn(dead, text, f"stale reference '{dead}' in {smd}")

    def test_z3_mcp_server_proved_and_vacuous(self) -> None:
        if z3_mcp_server is None:
            if os.environ.get("FV_REQUIRE_Z3_MCP") == "1":
                self.fail("z3_mcp_server could not be imported while FV_REQUIRE_Z3_MCP=1")
            self.skipTest("z3-solver / mcp not installed in current Python")
        res = z3_mcp_server.prove_property(
            "(declare-const x (_ BitVec 8))\n(assert (bvult x (_ bv10 8)))",
            "(bvult (bvadd x (_ bv1 8)) (_ bv20 8)) ; trailing comment",
        )
        self.assertEqual(res["verdict"], "PROVED", res)
        self.assertTrue(res.get("vacuity_checked"))
        vac = z3_mcp_server.prove_property(
            "(declare-const x (_ BitVec 8))\n(assert (bvult x (_ bv5 8)))\n(assert (bvugt x (_ bv10 8)))",
            "(= x (_ bv0 8))",
        )
        self.assertEqual(vac["verdict"], "VACUOUS_ASSUMPTIONS", vac)

    def test_run_tlc_thin_line_cap_and_token_lease(self) -> None:
        lines = RUN_TLC.read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 150, f"run_tlc.py={len(lines)} exceeds 150L")
        self.assertNotIn(b"\r", RUN_TLC.read_bytes(), "run_tlc.py must use strict LF")
        proc = subprocess.run(
            [sys.executable, "-B", str(RUN_TLC), "--spec", str(AUDIT_DIR / "examples" / "TokenLease.tla")],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("TLC PASS", proc.stdout)
        self.assertIn("distinct_states=34", proc.stdout)
        self.assertIn("mutations_killed=1/1", proc.stdout)


if __name__ == "__main__":
    unittest.main()

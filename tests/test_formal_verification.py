#!/usr/bin/env python3
"""Automated verification tests for formal-verification plugin."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
AUDIT_DIR = REPO_ROOT / "skills" / "arch-boundary-audit"
RUN_TLC = AUDIT_DIR / "scripts" / "run_tlc.py"

sys.path.insert(0, str(SCRIPTS_DIR))

try:
    import z3_mcp_server  # noqa: E402
except ImportError:
    z3_mcp_server = None

REMOVED_PATHS = (
    "tools/agy-formal",
    "bin",
    "scripts/preflight_sanitize.py",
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
    "preflight_sanitize.py",
    "render_audit_report.py",
    "audit_report_template.py",
    "collect_tlc_results.py",
)


class FormalVerificationSelfTest(unittest.TestCase):
    def test_removed_engines_and_html_scripts(self) -> None:
        for rel in REMOVED_PATHS:
            self.assertFalse((REPO_ROOT / rel).exists(), f"removed path still exists: {rel}")

    def test_skills_frontmatter_lf_length_and_no_stale_refs(self) -> None:
        skills = sorted((REPO_ROOT / "skills").glob("*/SKILL.md"))
        self.assertEqual(len(skills), 4)
        for smd in skills:
            raw = smd.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR/CRLF in {smd}")
            text = raw.decode("utf-8")
            self.assertTrue(text.startswith("---\n") and "name:" in text and "description:" in text, smd)
            for dead in STALE_REFS:
                self.assertNotIn(dead, text, f"stale reference '{dead}' in {smd}")
        for rel in ("skills/formal-verification/SKILL.md", "skills/arch-boundary-audit/SKILL.md"):
            body = (REPO_ROOT / rel).read_text(encoding="utf-8").split("\n---\n", 1)[1]
            in_fence = False
            for idx, ln in enumerate(body.splitlines(), 1):
                if ln.lstrip().startswith("```"):
                    in_fence = not in_fence
                    continue
                if not in_fence and not ln.lstrip().startswith("|"):
                    self.assertLess(len(ln), 340, f"{rel} body line {idx} len={len(ln)} >= 340")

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

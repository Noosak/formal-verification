#!/usr/bin/env python3
"""Automated verification tests for formal-verification scripts and fixtures."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
AUDIT_DIR = REPO_ROOT / "skills" / "arch-boundary-audit"
AUDIT_SCRIPTS = AUDIT_DIR / "scripts"
EXAMPLES_DIR = AUDIT_DIR / "examples"

sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(AUDIT_SCRIPTS))

import collect_tlc_results  # noqa: E402
import preflight_sanitize  # noqa: E402
import render_audit_report  # noqa: E402
import run_tlc  # noqa: E402

try:
    import z3_mcp_server  # noqa: E402
except ImportError:
    z3_mcp_server = None


class FormalVerificationSelfTest(unittest.TestCase):
    def test_preflight_sanitize_defaults_and_leaks(self) -> None:
        self.assertEqual(
            preflight_sanitize.DEFAULT_ALLOW_PATHS,
            {"examples/minimal-fail-bundle.json"},
            "Production scripts must never be exempted from sanitization",
        )
        findings_fv = preflight_sanitize.scan_root(
            REPO_ROOT,
            set(preflight_sanitize.DEFAULT_ALLOW_PATHS),
            check_skill_decoupling=True,
        )
        self.assertEqual(findings_fv, [], f"unexpected findings in formal-verification: {findings_fv}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Construct leak samples dynamically so this test file itself stays clean.
            sample_py = tmp_path / "sample.py"
            sample_py.write_text(
                "\n".join(
                    [
                        "a = '" + "D" + ":\\\\private\\\\build.log'",
                        "b = 'file:///c" + "%3A/Users/alice/secret'",
                        "c = '" + "github_" + "pat_" + "1234567890abcdefghijklmno'",
                        "d = '" + "AKIA" + "1234567890ABCDEF'",
                        "e = 'https://" + "dev:pass123" + "@example.com/repo.git'",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            hook_file = tmp_path / "pre-commit"
            hook_file.write_bytes(b"#!/bin/sh\r\necho '/home/" + b"alice/work/run'\r\n")

            findings = preflight_sanitize.scan_root(tmp_path, set())
            joined = "\n".join(findings)
            for tag in (
                "WIN_ABS_PATH",
                "WIN_URL_ABS_PATH",
                "TOKEN_PREFIX",
                "BASIC_AUTH_URL",
                "CRLF_SHELL_SCRIPT",
                "UNIX_HOME_PATH",
            ):
                self.assertIn(tag, joined, f"missing expected preflight finding {tag} in:\n{joined}")

    def test_z3_mcp_server_comment_and_batch_isolation(self) -> None:
        if z3_mcp_server is None:
            if os.environ.get("FV_REQUIRE_Z3_MCP") == "1":
                self.fail("z3_mcp_server could not be imported while FV_REQUIRE_Z3_MCP=1 (use plugin venv python)")
            self.skipTest("z3-solver / mcp not installed in current Python")
        assert z3_mcp_server is not None
        res_comment = z3_mcp_server.prove_property(
            "(declare-const x (_ BitVec 8))\n(assert (bvult x (_ bv10 8)))",
            "(bvult (bvadd x (_ bv1 8)) (_ bv20 8)) ; trailing comment must not break parens",
        )
        self.assertEqual(res_comment["verdict"], "PROVED", res_comment)
        self.assertTrue(res_comment["vacuity_checked"])
        self.assertIn("vacuity_witness", res_comment)

        res_vac = z3_mcp_server.prove_property(
            "(declare-const x Int)\n(assert (> x 10))\n(assert (< x 5))",
            "(= x 0)",
        )
        self.assertEqual(res_vac["verdict"], "VACUOUS_ASSUMPTIONS")

        batch = z3_mcp_server.prove_batch(
            [
                {
                    "id": "valid",
                    "declarations_and_assumptions_smt2": "(declare-const a Int)\n(assert (> a 0))",
                    "property_smt2": "(>= a 1)",
                    "check_vacuity": "true",
                },
                {
                    "id": "bad_timeout",
                    "declarations_and_assumptions_smt2": "(declare-const a Int)",
                    "property_smt2": "(= a a)",
                    "timeout_ms": "not_an_int",
                },
                {
                    "id": "bad_bool",
                    "declarations_and_assumptions_smt2": "(declare-const a Int)",
                    "property_smt2": "(= a a)",
                    "check_vacuity": "maybe",
                },
                "not_a_dict",  # type: ignore[list-item]
            ]
        )
        self.assertEqual(batch["total"], 4)
        self.assertEqual(batch["proved"], 1)
        self.assertEqual(batch["results"][0]["verdict"], "PROVED")
        self.assertEqual(batch["results"][1]["verdict"], "PARSE_ERROR")
        self.assertEqual(batch["results"][2]["verdict"], "PARSE_ERROR")
        self.assertEqual(batch["results"][3]["verdict"], "PARSE_ERROR")

    def test_run_tlc_parsing_and_unreferenced_wrappers(self) -> None:
        win_cfg = "C" + r":\work\Model_Buggy.cfg"
        cfg_p, toggle, inv = run_tlc._parse_mutation_spec(
            f"{win_cfg}:[mode |-> a:b]:NoStaleRelease"
        )
        self.assertEqual(str(cfg_p), win_cfg)
        self.assertEqual(toggle, "[mode |-> a:b]")
        self.assertEqual(inv, "NoStaleRelease")

        cfg_s, toggle_s, inv_s, log_s = collect_tlc_results._parse_mutation_arg(
            f"{win_cfg}:[mode |-> a:b]:NoStaleRelease:D" + r":\logs\mut.log"
        )
        self.assertEqual(cfg_s, win_cfg)
        self.assertEqual(toggle_s, "[mode |-> a:b]")
        self.assertEqual(inv_s, "NoStaleRelease")
        self.assertTrue(str(log_s).endswith("mut.log"))

        cfg_p2, toggle_p2, inv_p2, log_p2 = collect_tlc_results._parse_mutation_arg(
            "Model_Buggy.cfg:[x |-> 1:2]:NoBad:/tmp/mut.log"
        )
        self.assertEqual(cfg_p2, "Model_Buggy.cfg")
        self.assertEqual(toggle_p2, "[x |-> 1:2]")
        self.assertEqual(inv_p2, "NoBad")
        self.assertEqual(log_p2.as_posix(), "/tmp/mut.log")

        tla_with_wrapper = """
---- MODULE WrapperTest ----
CONSTANTS Actors, EnableGuard, FixEpochRace
VARIABLE x
Init == x = 0
InnerStep == x' = 1
UnwiredWrapper == InnerStep
DeadLeaf == x' = 2
Next == InnerStep
Spec == Init /\\ [][Next]_x
====
"""
        cfg_txt = "SPECIFICATION Spec\n"
        unused = run_tlc.find_unreferenced_tla_actions(tla_with_wrapper, cfg_txt)
        self.assertIn("DeadLeaf", unused)
        self.assertIn("UnwiredWrapper", unused)
        self.assertNotIn("Spec", unused)
        self.assertNotIn("Init", unused)

        self.assertEqual(
            run_tlc.find_tla_defense_toggles(tla_with_wrapper),
            ["EnableGuard", "FixEpochRace"],
        )
        cfg_partial = "SPECIFICATION Spec\nCONSTANTS\n    EnableGuard = FALSE\n    FixEpochRace = TRUE\n"
        self.assertEqual(
            run_tlc.find_unmutated_tla_toggles(tla_with_wrapper, [cfg_partial]),
            ["FixEpochRace"],
        )
        cfg_fix = "SPECIFICATION Spec\nCONSTANTS\n    EnableGuard = TRUE\n    FixEpochRace = FALSE\n"
        self.assertEqual(
            run_tlc.find_unmutated_tla_toggles(tla_with_wrapper, [cfg_partial, cfg_fix]),
            [],
        )

    def test_tla_lint_flag_echo_and_umbrella_toggles(self) -> None:
        token_lease = (EXAMPLES_DIR / "TokenLease.tla").read_text(encoding="utf-8")
        self.assertEqual(run_tlc.find_flag_echo_toggles(token_lease), [])

        echo_spec = """
---- MODULE EchoTest ----
CONSTANTS FixA, BUG_STUCK
VARIABLES x, badFlag, stuckFlag
Init == x = 0 /\\ badFlag = FALSE /\\ stuckFlag = FALSE
Act1 ==
    /\\ IF FixA THEN x' = 1 ELSE badFlag' = TRUE
    /\\ UNCHANGED stuckFlag
Act2 ==
    /\\ stuckFlag' = IF BUG_STUCK THEN TRUE ELSE FALSE
    /\\ UNCHANGED <<x, badFlag>>
Next == Act1 \\/ Act2
Spec == Init /\\ [][Next]_<<x, badFlag, stuckFlag>>
NoBad == ~badFlag /\\ ~stuckFlag
====
"""
        echo_hits = run_tlc.find_flag_echo_toggles(echo_spec)
        self.assertIn("Act1:badFlag", echo_hits)
        self.assertIn("Act2:stuckFlag", echo_hits)

        umbrella_spec = """
---- MODULE UmbrellaTest ----
CONSTANTS FixAll
VARIABLES a, b, c
Init == a = 0 /\\ b = 0 /\\ c = 0
Op1 == (IF FixAll THEN a' = 1 ELSE a' = 2) /\\ UNCHANGED <<b, c>>
Op2 == (IF FixAll THEN b' = 1 ELSE b' = 2) /\\ UNCHANGED <<a, c>>
Op3 == (IF FixAll THEN c' = 1 ELSE c' = 2) /\\ UNCHANGED <<a, b>>
Next == Op1 \\/ Op2 \\/ Op3
Spec == Init /\\ [][Next]_<<a, b, c>>
====
"""
        one_cfg = ["CONSTANTS FixAll = FALSE\n"]
        dup_cfgs = ["CONSTANTS FixAll = FALSE\n"] * 3
        distinct_cfgs = [f"CONSTANTS FixAll = FALSE\n Which = {i}\n" for i in (1, 2, 3)]
        hits = run_tlc.find_umbrella_tla_toggles(umbrella_spec, one_cfg)
        self.assertEqual(len(hits), 1)
        self.assertIn("FixAll", hits[0])
        dup_hits = run_tlc.find_umbrella_tla_toggles(umbrella_spec, dup_cfgs)
        self.assertEqual(len(dup_hits), 1)
        self.assertIn("FixAll", dup_hits[0])
        self.assertEqual(run_tlc.find_umbrella_tla_toggles(umbrella_spec, distinct_cfgs), [])

    def test_tla_lint_toggle_polarities_orphans_and_noops(self) -> None:
        spec = """
---- MODULE PolarityTest ----
CONSTANTS EnforceLimit, BUG_SKIP_CHECK
VARIABLES x, y
Init == x = 0 /\\ y = 0
Act1 == (IF EnforceLimit THEN x' = 1 ELSE x' = 2) /\\ UNCHANGED y
Act2 == (IF BUG_SKIP_CHECK THEN y' = 2 ELSE y' = 1) /\\ UNCHANGED x
Act3 == (IF BUG_SKIP_CHECK THEN y' = 3 ELSE y' = 1) /\\ UNCHANGED x
Next == Act1 \\/ Act2 \\/ Act3
Spec == Init /\\ [][Next]_<<x, y>>
====
"""
        self.assertEqual(
            run_tlc.find_tla_defense_toggles(spec),
            ["EnforceLimit", "BUG_SKIP_CHECK"],
        )
        # Wrong polarity must fail unmutated toggle check.
        wrong_cfg = "CONSTANTS\n  EnforceLimit = TRUE\n  BUG_SKIP_CHECK = FALSE\n"
        self.assertEqual(
            run_tlc.find_unmutated_tla_toggles(spec, [wrong_cfg]),
            ["EnforceLimit", "BUG_SKIP_CHECK"],
        )
        right_a = "CONSTANTS\n  EnforceLimit = FALSE\n  BUG_SKIP_CHECK = FALSE\n"
        right_b = "CONSTANTS\n  EnforceLimit = TRUE\n  BUG_SKIP_CHECK = TRUE\n  Mode = 1\n"
        self.assertEqual(run_tlc.find_unmutated_tla_toggles(spec, [right_a, right_b]), [])
        umbrella_hits = run_tlc.find_umbrella_tla_toggles(spec, [right_a, right_b, right_b])
        self.assertEqual(len(umbrella_hits), 1)
        self.assertIn("BUG_SKIP_CHECK", umbrella_hits[0])
        right_c = "CONSTANTS\n  EnforceLimit = TRUE\n  BUG_SKIP_CHECK = TRUE\n  Mode = 2\n"
        self.assertEqual(run_tlc.find_umbrella_tla_toggles(spec, [right_a, right_b, right_c]), [])

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            spec_path = tdir / "MyModel.tla"
            spec_path.write_text(spec, encoding="utf-8")
            (tdir / "MyModel_Buggy.cfg").write_text(right_a, encoding="utf-8")
            (tdir / "MyModel_buggy2.cfg").write_text(right_b, encoding="utf-8")
            (tdir / "MyModel.cfg").write_text(wrong_cfg, encoding="utf-8")
            (tdir / "Other_Buggy.cfg").write_text(right_a, encoding="utf-8")
            self.assertEqual(
                run_tlc.find_orphan_buggy_cfgs(spec_path, ["C" + r":\some\dir\MyModel_Buggy.cfg"]),
                ["MyModel_buggy2.cfg"],
            )

        pos_cfg = "SPECIFICATION Spec\nCONSTANTS\n  EnforceLimit = TRUE\n  BUG_SKIP_CHECK = FALSE\nINVARIANT Safe\n"
        noop_same = "\\* forgot flip\nSPECIFICATION Spec\nCONSTANTS\n  BUG_SKIP_CHECK = FALSE\n  EnforceLimit = TRUE\nINVARIANT Safe\n"
        noop_consts = "SPECIFICATION Spec\nCONSTANTS\n  EnforceLimit = TRUE\n  BUG_SKIP_CHECK = FALSE\nINVARIANT Narrow\n"
        real_mut = "SPECIFICATION Spec\nCONSTANTS\n  EnforceLimit = FALSE\n  BUG_SKIP_CHECK = FALSE\nINVARIANT Safe\n"
        self.assertEqual(
            run_tlc.find_noop_buggy_cfgs(
                pos_cfg,
                [("same.cfg", noop_same), ("consts.cfg", noop_consts), ("real.cfg", real_mut)],
            ),
            ["same.cfg", "consts.cfg"],
        )
        self.assertEqual(
            run_tlc.find_noop_buggy_cfgs(
                "SPECIFICATION Spec\n",
                [("same_nc.cfg", "SPECIFICATION  Spec\n"), ("diff_nc.cfg", "SPECIFICATION BuggySpec\n")],
            ),
            ["same_nc.cfg"],
        )

    def test_collect_tlc_results_fail_closed_and_preserve_plausibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pos_log = tmp_path / "pos.log"
            mut_log = tmp_path / "mut.log"
            out_json = tmp_path / "bundle.json"

            pos_log.write_text(
                "Model checking completed. No error has been found.\n"
                "10 states generated, 5 distinct states found\n"
                "The depth of the complete state graph search is 2\n"
                "<Acquire line 1, col 1 to line 2, col 2 of module M>: 5:5\n",
                encoding="utf-8",
            )
            mut_log.write_text(
                "Model checking completed. No error has been found.\n"
                "10 states generated, 5 distinct states found\n",
                encoding="utf-8",
            )

            proc_fail = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(AUDIT_SCRIPTS / "collect_tlc_results.py"),
                    "--model-id",
                    "M",
                    "--spec",
                    "M.tla",
                    "--positive-log",
                    str(pos_log),
                    "--mutation",
                    f"M_Buggy.cfg:EnableGuard = FALSE:NoBad:{mut_log}",
                    "--output",
                    str(out_json),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(proc_fail.returncode, 2)
            self.assertNotIn(b"\r\n", out_json.read_bytes())

            existing_model = {
                "mutations": [
                    {
                        "config": "M_Buggy.cfg",
                        "toggle": "EnableGuard = FALSE",
                        "expected_invariant": "NoBad",
                        "actual_invariant": "NoBad",
                        "killed": True,
                        "plausibility_checked": True,
                    }
                ]
            }
            new_model = {
                "mutations": [
                    {
                        "config": "M_Buggy.cfg",
                        "toggle": "EnableGuard = FALSE",
                        "expected_invariant": "NoBad",
                        "actual_invariant": "NoBad",
                        "killed": True,
                        "plausibility_checked": False,
                    }
                ]
            }
            collect_tlc_results.merge_preserved_plausibility(existing_model, new_model)
            self.assertTrue(new_model["mutations"][0]["plausibility_checked"])

    def test_collect_tlc_orphan_check_and_merge_into_inplace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            spec_p = tdir / "M.tla"
            spec_p.write_text(
                "---- MODULE M ----\nCONSTANTS EnableGuard\nVARIABLE x\n"
                "Init == x = 0\nStep == (IF EnableGuard THEN x' = 1 ELSE x' = 2)\n"
                "Next == Step\nSpec == Init /\\ [][Next]_x\nNoBad == x < 2\n====\n",
                encoding="utf-8",
            )
            (tdir / "M_Buggy.cfg").write_text("SPECIFICATION Spec\nCONSTANTS EnableGuard = FALSE\n", encoding="utf-8")
            pos_log = tdir / "pos.log"
            mut_log = tdir / "mut.log"
            bundle_p = tdir / "bundle.json"
            pos_log.write_text(
                "Model checking completed. No error has been found.\n"
                "4 states generated, 2 distinct states found\n"
                "The depth of the complete state graph search is 1\n"
                "<Step line 1, col 1 to line 2, col 2 of module M>: 2:2\n",
                encoding="utf-8",
            )
            mut_log.write_text(
                "Error: Invariant NoBad is violated.\n"
                "State 1: <Initial predicate>\n/\\ x = 0\n"
                "State 2: <Step line 1, col 1 to line 2, col 2 of module M>\n/\\ x = 2\n",
                encoding="utf-8",
            )
            bundle_p.write_text(json.dumps({"project": "Test", "tla_models": []}), encoding="utf-8")

            # Clean --merge-into without --output updates bundle.json in place.
            proc_ok = subprocess.run(
                [
                    sys.executable, "-B",
                    str(AUDIT_SCRIPTS / "collect_tlc_results.py"),
                    "--model-id", "M",
                    "--spec", str(spec_p),
                    "--positive-log", str(pos_log),
                    "--mutation", f"M_Buggy.cfg:EnableGuard = FALSE:NoBad:{mut_log}",
                    "--merge-into", str(bundle_p),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertNotIn(b"\r\n", bundle_p.read_bytes())
            merged = json.loads(bundle_p.read_text(encoding="utf-8"))
            self.assertEqual(merged["tla_models"][0]["id"], "M")
            self.assertEqual(merged["tla_models"][0]["orphan_buggy_cfgs"], [])

            # Adding an unexecuted orphan *_Buggy2.cfg fails closed with exit 2.
            (tdir / "M_Buggy2.cfg").write_text("SPECIFICATION Spec\nCONSTANTS EnableGuard = FALSE\n", encoding="utf-8")
            proc_orphan = subprocess.run(
                [
                    sys.executable, "-B",
                    str(AUDIT_SCRIPTS / "collect_tlc_results.py"),
                    "--model-id", "M",
                    "--spec", str(spec_p),
                    "--positive-log", str(pos_log),
                    "--mutation", f"M_Buggy.cfg:EnableGuard = FALSE:NoBad:{mut_log}",
                    "--merge-into", str(bundle_p),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            self.assertEqual(proc_orphan.returncode, 2)
            self.assertIn("M_Buggy2.cfg", proc_orphan.stderr)
            merged_orphan = json.loads(bundle_p.read_text(encoding="utf-8"))
            self.assertEqual(merged_orphan["tla_models"][0]["orphan_buggy_cfgs"], ["M_Buggy2.cfg"])

    def test_render_audit_report_flags_orphan_buggy_cfg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            import shutil

            tdir = Path(tmp)
            ex_copy = tdir / "examples"
            shutil.copytree(EXAMPLES_DIR, ex_copy)
            (ex_copy / "TokenLease_BuggyExtra.cfg").write_text(
                "SPECIFICATION Spec\nCONSTANTS EnableGuard = FALSE\n", encoding="utf-8"
            )
            out_html = tdir / "report.html"
            proc = subprocess.run(
                [
                    sys.executable, "-B",
                    str(AUDIT_SCRIPTS / "render_audit_report.py"),
                    "--input", str(ex_copy / "minimal-pass-bundle.json"),
                    "--output", str(out_html),
                    "--repo-root", str(tdir),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("Gate=ATTENTION", proc.stdout)
            pass_bundle = json.loads((ex_copy / "minimal-pass-bundle.json").read_text(encoding="utf-8"))
            norm = render_audit_report.normalize_bundle(pass_bundle, repo_roots=[str(tdir)])
            self.assertTrue(
                any("TokenLease_BuggyExtra.cfg" in d for d in norm["computed"]["fidelity_gap_details"]),
                norm["computed"]["fidelity_gap_details"],
            )

    def test_render_audit_report_split_size_and_fail_closed_gates(self) -> None:
        render_lines = len((AUDIT_SCRIPTS / "render_audit_report.py").read_text(encoding="utf-8").splitlines())
        tmpl_lines = len((AUDIT_SCRIPTS / "audit_report_template.py").read_text(encoding="utf-8").splitlines())
        self.assertLess(render_lines, 1200)
        self.assertLess(tmpl_lines, 1200)

        pass_bundle = json.loads((EXAMPLES_DIR / "minimal-pass-bundle.json").read_text(encoding="utf-8"))
        res_pass = render_audit_report.normalize_bundle(
            copy.deepcopy(pass_bundle),
            repo_roots=[str(AUDIT_DIR)],
            reject_abs_paths=True,
        )
        self.assertTrue(res_pass["computed"]["gate_passed"], res_pass["computed"]["fidelity_gap_details"])

        # Malformed anchor without :line must fail closed even without repo_roots
        no_line = copy.deepcopy(pass_bundle)
        no_line["nodes"][0]["anchors"][0]["file"] = "examples/sample_lease.py"
        res_noline = render_audit_report.normalize_bundle(no_line)
        self.assertFalse(res_noline["computed"]["gate_passed"])
        self.assertGreater(res_noline["computed"]["drift_count"], 0)

        malformed = copy.deepcopy(pass_bundle)
        malformed["smt_proofs"][0]["anchors"] = ["bad :: anchor"]
        res_bad_anchor = render_audit_report.normalize_bundle(malformed)
        self.assertFalse(res_bad_anchor["computed"]["gate_passed"])
        self.assertGreater(res_bad_anchor["computed"]["drift_count"], 0)

        # atomicity assumption without handoff must fail closed
        missing_handoff = copy.deepcopy(pass_bundle)
        del missing_handoff["assumptions"][0]["handoff"]
        res_handoff = render_audit_report.normalize_bundle(missing_handoff, repo_roots=[str(AUDIT_DIR)])
        self.assertFalse(res_handoff["computed"]["gate_passed"])
        self.assertTrue(
            any("handoff" in g for g in res_handoff["computed"]["fidelity_gap_details"]),
            res_handoff["computed"]["fidelity_gap_details"],
        )

        # Minimal fail fixture must fail Gate=ATTENTION
        fail_bundle = json.loads((EXAMPLES_DIR / "minimal-fail-bundle.json").read_text(encoding="utf-8"))
        res_fail = render_audit_report.normalize_bundle(
            fail_bundle,
            repo_roots=[str(AUDIT_DIR)],
            reject_abs_paths=True,
        )
        self.assertFalse(res_fail["computed"]["gate_passed"])
        self.assertGreater(res_fail["computed"]["abs_path_leaks"], 0)

    def test_repo_budgets_and_lf_hygiene(self) -> None:
        self.assertTrue((REPO_ROOT / "CONTRIBUTING.md").is_file())
        hook_path = REPO_ROOT / ".githooks" / "pre-commit"
        self.assertTrue(hook_path.is_file())
        self.assertNotIn(b"\r\n", hook_path.read_bytes())
        verify_py = REPO_ROOT / "scripts" / "verify_plugin.py"
        self.assertTrue(verify_py.is_file())
        self.assertNotIn(b"\r\n", verify_py.read_bytes())

        skip_dirs = {".git", ".venv", "venvs", "__pycache__"}
        for p in sorted(REPO_ROOT.rglob("*")):
            if not p.is_file() or any(part in skip_dirs for part in p.parts):
                continue
            rel = p.relative_to(REPO_ROOT).as_posix()
            if p.suffix.lower() in {".md", ".py", ".sh", ".json", ".toml", ".tla", ".cfg"}:
                self.assertNotIn(b"\r\n", p.read_bytes(), f"CRLF line endings found in {rel}")
            if p.suffix.lower() == ".md":
                md_text = p.read_text(encoding="utf-8")
                for lineno, line in enumerate(md_text.splitlines(), 1):
                    self.assertLess(len(line), 650, f"Markdown line >= 650 chars: {rel}:{lineno}")
                offset, body = 0, md_text
                if md_text.startswith("---\n"):
                    end_fm = md_text.find("\n---\n", 4)
                    if end_fm != -1:
                        offset = md_text[: end_fm + 5].count("\n")
                        body = md_text[end_fm + 5 :]
                in_fence = False
                for idx, line in enumerate(body.splitlines(), 1):
                    stripped = line.lstrip()
                    if stripped.startswith(("```", "~~~")):
                        in_fence = not in_fence
                        continue
                    if not in_fence and not stripped.startswith("|"):
                        self.assertLess(len(line), 360, f"Markdown prose line >= 360 chars: {rel}:{offset + idx}")
            elif p.suffix.lower() == ".py":
                line_count = len(p.read_text(encoding="utf-8").splitlines())
                self.assertLess(line_count, 1200, f"Python file >= 1200 lines: {rel}")

    def test_scaling_and_batch_flush_fidelity_rules_present_and_decoupled(self) -> None:
        skill_text = (AUDIT_DIR / "SKILL.md").read_text(encoding="utf-8")
        tmpl_text = (AUDIT_DIR / "references" / "audit-templates.md").read_text(encoding="utf-8")
        fv_text = (REPO_ROOT / "skills" / "formal-verification" / "SKILL.md").read_text(encoding="utf-8")
        for needle in ("flush-before-idle", "0-Hz", "Reactor(M)", "BoundedPool(M)", "anti-shallow-fragmentation", "pub(super)"):
            self.assertIn(needle, skill_text)
        for needle in ("FlushToTransport", "Entities `N >= M + 1`", "flush-before-idle", "anti-shallow-fragmentation", "pub(super)"):
            self.assertIn(needle, tmpl_text)
        self.assertIn("flush-before-wait", fv_text)
        self.assertIn("`1-to-N` multiplexed pool scheduling", fv_text)

        findings = preflight_sanitize.scan_root(
            REPO_ROOT,
            set(preflight_sanitize.DEFAULT_ALLOW_PATHS),
            check_skill_decoupling=True,
        )
        self.assertEqual(findings, [], f"decoupling findings in {REPO_ROOT}: {findings}")

    def test_run_tlc_uses_os_temp_metadir_for_non_prefixed_engines(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            spec_dir = Path(tmp) / "formal"
            spec_dir.mkdir()
            spec_file = spec_dir / "Mini.tla"
            cfg_file = spec_dir / "Mini.cfg"
            mut_file = spec_dir / "Mini_Buggy.cfg"
            spec_file.write_text(
                "---- MODULE Mini ----\n"
                "CONSTANT EnableGuard\n"
                "VARIABLE x\n"
                "Init == x = 0\n"
                "Next == IF EnableGuard THEN x' = 0 ELSE x' = 1\n"
                "Spec == Init /\\ [][Next]_x\n"
                "Safe == x = 0\n"
                "====\n",
                encoding="utf-8",
            )
            cfg_file.write_text("SPECIFICATION Spec\nCONSTANT EnableGuard = TRUE\nINVARIANT Safe\n", encoding="utf-8")
            mut_file.write_text("SPECIFICATION Spec\nCONSTANT EnableGuard = FALSE\nINVARIANT Safe\n", encoding="utf-8")

            recorded_metadirs: list[str] = []

            def fake_run_tool(engine, tool, args, cwd, heap_mb=None, timeout_sec=None):
                if tool == "sany":
                    return 0, "Semantic processing finished."
                idx = args.index("-metadir")
                recorded_metadirs.append(args[idx + 1])
                cfg_name = args[args.index("-config") + 1]
                if "Buggy" in cfg_name:
                    return (
                        12,
                        "Error: Invariant Safe is violated.\n"
                        "Error: The behavior up to this point is:\n"
                        "State 1: <Initial predicate>\n/\\ x = 0\n"
                        "2 states generated, 2 distinct states found\n",
                    )
                return (
                    0,
                    "Model checking completed. No error has been found.\n"
                    "1 states generated, 1 distinct states found\n"
                    "The coverage statistics at 00:00:00\n"
                    "<Next line 5, col 1 to line 5, col 48 of module Mini>: 1:1\n",
                )

            fake_engine = run_tlc.TlcEngine(mode="java_jar", java_exe="java", jar_path="tla2tools.jar")
            out_json = Path(tmp) / "out.json"
            argv = [
                "run_tlc.py",
                "--spec", str(spec_file),
                "--config", str(cfg_file),
                "--invariant", "Safe",
                "--mutation", f"{mut_file.name}:EnableGuard = FALSE:Safe",
                "--output", str(out_json),
            ]
            with (
                mock.patch.object(run_tlc, "discover_engine", return_value=fake_engine),
                mock.patch.object(run_tlc, "_run_tool", side_effect=fake_run_tool),
                mock.patch.object(sys, "argv", argv),
            ):
                rc = run_tlc.main()

            self.assertEqual(rc, 0)
            self.assertNotIn(b"\r\n", out_json.read_bytes())
            self.assertEqual(len(recorded_metadirs), 2)
            for md in recorded_metadirs:
                md_path = Path(md).resolve()
                self.assertNotEqual(md_path.parent, spec_dir.resolve())
                self.assertTrue(md_path.name.startswith((".tlc-pos-", ".tlc-mut-")))
            self.assertEqual([p.name for p in spec_dir.iterdir() if p.name.startswith(".tlc-")], [])

    def test_render_audit_report_symbol_and_snippet_window_drift(self) -> None:
        base = json.loads((EXAMPLES_DIR / "minimal-pass-bundle.json").read_text(encoding="utf-8"))

        # Matching #snippet, dict {file, line, symbol/match} across all three anchor kinds pass.
        ok = copy.deepcopy(base)
        ok["tla_models"][0]["action_anchors"][0] = {
            "action": "Acquire",
            "file": "examples/sample_lease.py",
            "line": 13,
            "match": "def acquire(self, actor: str)",
            "atomicity_note": "Single-thread critical section.",
            "status": "ok",
        }
        ok["smt_proofs"][0]["anchors"] = [
            "examples/sample_lease.py:5#MAX_GEN = 3",
            {"file": "examples/sample_lease.py", "line": 14, "match": "self.gen >= MAX_GEN"},
        ]
        ok["assumptions"][0]["evidence"] = "examples/sample_lease.py:13#self.gen += 1, locked"
        res_ok = render_audit_report.normalize_bundle(ok, repo_roots=[str(AUDIT_DIR)])
        self.assertTrue(res_ok["computed"]["gate_passed"], res_ok["computed"]["fidelity_gap_details"])
        self.assertEqual(res_ok["computed"]["drift_count"], 0)

        # Unrooted syntax check accepts #snippet and rejects bare #.
        unrooted = copy.deepcopy(base)
        unrooted["smt_proofs"][0]["anchors"] = ["examples/sample_lease.py:5#MAX_GEN = 3"]
        res_unrooted = render_audit_report.normalize_bundle(unrooted)
        self.assertTrue(res_unrooted["computed"]["gate_passed"], res_unrooted["computed"]["fidelity_gap_details"])
        bare_hash = copy.deepcopy(base)
        bare_hash["smt_proofs"][0]["anchors"] = ["examples/sample_lease.py:5#"]
        self.assertGreater(render_audit_report.normalize_bundle(bare_hash)["computed"]["drift_count"], 0)
        bare_ev_hash = copy.deepcopy(base)
        bare_ev_hash["assumptions"][0]["evidence"] = "examples/sample_lease.py:5#"
        res_bare_ev = render_audit_report.normalize_bundle(bare_ev_hash, repo_roots=[str(AUDIT_DIR)])
        self.assertFalse(res_bare_ev["computed"]["gate_passed"])
        self.assertGreater(res_bare_ev["computed"]["drift_count"], 0)

        # Shifted/mismatched symbol or snippet outside +-3 lines triggers Drift for each kind.
        bad_aa = copy.deepcopy(base)
        bad_aa["tla_models"][0]["action_anchors"][0]["symbol"] = "def release"  # line 23 vs 13..18
        res_aa = render_audit_report.normalize_bundle(bad_aa, repo_roots=[str(AUDIT_DIR)])
        self.assertFalse(res_aa["computed"]["gate_passed"])
        self.assertGreater(res_aa["computed"]["drift_count"], 0)

        bad_smt_frag = copy.deepcopy(base)
        bad_smt_frag["smt_proofs"][0]["anchors"] = ["examples/sample_lease.py:5#def release"]
        res_smt_frag = render_audit_report.normalize_bundle(bad_smt_frag, repo_roots=[str(AUDIT_DIR)])
        self.assertFalse(res_smt_frag["computed"]["gate_passed"])
        self.assertGreater(res_smt_frag["computed"]["drift_count"], 0)

        bad_smt_dict = copy.deepcopy(base)
        bad_smt_dict["smt_proofs"][0]["anchors"] = [
            {"file": "examples/sample_lease.py", "line": 5, "symbol": "def acquire"}
        ]
        res_smt_dict = render_audit_report.normalize_bundle(bad_smt_dict, repo_roots=[str(AUDIT_DIR)])
        self.assertFalse(res_smt_dict["computed"]["gate_passed"])
        self.assertGreater(res_smt_dict["computed"]["drift_count"], 0)

        bad_ev_frag = copy.deepcopy(base)
        bad_ev_frag["assumptions"][0]["evidence"] = "examples/sample_lease.py:5#self.gen += 1"
        res_ev_frag = render_audit_report.normalize_bundle(bad_ev_frag, repo_roots=[str(AUDIT_DIR)])
        self.assertFalse(res_ev_frag["computed"]["gate_passed"])
        self.assertGreater(res_ev_frag["computed"]["drift_count"], 0)

        bad_ev_dict = copy.deepcopy(base)
        bad_ev_dict["assumptions"][0]["evidence"] = {
            "file": "examples/sample_lease.py",
            "line": 5,
            "match": "def release",
        }
        res_ev_dict = render_audit_report.normalize_bundle(bad_ev_dict, repo_roots=[str(AUDIT_DIR)])
        self.assertFalse(res_ev_dict["computed"]["gate_passed"])
        self.assertGreater(res_ev_dict["computed"]["drift_count"], 0)

        ok_ev_dict = copy.deepcopy(base)
        ok_ev_dict["assumptions"][0]["evidence"] = {
            "file": "examples/sample_lease.py",
            "line": 13,
            "match": "def acquire",
        }
        res_ev_ok = render_audit_report.normalize_bundle(ok_ev_dict, repo_roots=[str(AUDIT_DIR)])
        self.assertTrue(res_ev_ok["computed"]["gate_passed"], res_ev_ok["computed"]["fidelity_gap_details"])
        self.assertEqual(res_ev_ok["computed"]["drift_count"], 0)

    def test_run_tlc_skip_deadlock_flag_never_masks_deadlock_mutation(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "formal"
            sdir.mkdir()
            spec_f, cfg_f = sdir / "Mini.tla", sdir / "Mini.cfg"
            mut_safe, mut_dl = sdir / "Mini_Buggy.cfg", sdir / "Mini_DeadlockBuggy.cfg"
            spec_f.write_text(
                "---- MODULE Mini ----\nCONSTANTS EnableGuard, BUG_DEADLOCK\nVARIABLE x\n"
                "Init == x = 0\nAct1 == IF EnableGuard THEN x' = 0 ELSE x' = 1\n"
                "Act2 == ~BUG_DEADLOCK /\\ x' = 0\nNext == Act1 \\/ Act2\n"
                "Spec == Init /\\ [][Next]_x\nSafe == x = 0\n====\n",
                encoding="utf-8",
            )
            cfg_f.write_text("SPECIFICATION Spec\nCONSTANTS EnableGuard = TRUE BUG_DEADLOCK = FALSE\nINVARIANT Safe\n", encoding="utf-8")
            mut_safe.write_text("SPECIFICATION Spec\nCONSTANTS EnableGuard = FALSE BUG_DEADLOCK = FALSE\nINVARIANT Safe\n", encoding="utf-8")
            mut_dl.write_text("SPECIFICATION Spec\nCONSTANTS EnableGuard = TRUE BUG_DEADLOCK = TRUE\nINVARIANT Safe\n", encoding="utf-8")

            def run_case(extra: list[str]) -> dict[str, list[str]]:
                seen: dict[str, list[str]] = {}
                def fake_tool(_eng, tool, args, cwd, heap_mb=None, timeout_sec=None):
                    if tool == "sany":
                        return 0, "Semantic processing finished."
                    cname = args[args.index("-config") + 1]
                    seen[cname] = list(args)
                    if cname == mut_dl.name:
                        return 11, "Error: Deadlock reached.\nState 1: <Initial predicate>\n/\\ x = 0\n1 states generated, 1 distinct states found\n"
                    if cname == mut_safe.name:
                        return 12, "Error: Invariant Safe is violated.\nState 1: <Initial predicate>\n/\\ x = 0\n2 states generated, 2 distinct states found\n"
                    return 0, "Model checking completed. No error has been found.\n1 states generated, 1 distinct states found\n<Act1 line 5, col 1 to line 5, col 42 of module Mini>: 1:1\n"
                argv = [
                    "run_tlc.py", "--spec", str(spec_f), "--config", str(cfg_f), "--invariant", "Safe",
                    "--mutation", f"{mut_safe.name}:EnableGuard = FALSE:Safe",
                    "--mutation", f"{mut_dl.name}:BUG_DEADLOCK = TRUE:Deadlock",
                    *extra,
                ]
                eng = run_tlc.TlcEngine(mode="java_jar", java_exe="java", jar_path="tla2tools.jar")
                with mock.patch.object(run_tlc, "discover_engine", return_value=eng), mock.patch.object(run_tlc, "_run_tool", side_effect=fake_tool), mock.patch.object(sys, "argv", argv):
                    self.assertEqual(run_tlc.main(), 0)
                return seen

            default_args = run_case([])
            for cfg_name in (cfg_f.name, mut_safe.name, mut_dl.name):
                self.assertNotIn("-deadlock", default_args[cfg_name], cfg_name)

            skip_args = run_case(["--skip-deadlock"])
            self.assertIn("-deadlock", skip_args[cfg_f.name])
            self.assertIn("-deadlock", skip_args[mut_safe.name])
            self.assertNotIn("-deadlock", skip_args[mut_dl.name])


if __name__ == "__main__":
    unittest.main()

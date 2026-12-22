#!/usr/bin/env python3
"""
Zero-dependency TLC output collector for `arch-boundary-audit`.

Parses positive TLC runs (`-coverage 1`) and paired `*_Buggy*.cfg` mutation runs
into structured `tla_models[]` JSON entries compatible with `render_audit_report.py`.

Usage:
    python collect_tlc_results.py \
      --model-id TokenLease \
      --spec formal/TokenLease.tla \
      --positive-log TokenLease_pos.log \
      --mutation "TokenLease_Buggy.cfg:EnableGuard = FALSE:NoStaleRelease:TokenLease_buggy.log" \
      --output tla_fragment.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _tla_lint import (  # noqa: E402
    find_flag_echo_toggles,
    find_orphan_buggy_cfgs,
    find_umbrella_tla_toggles,
    find_unmutated_tla_toggles,
)
from render_audit_report import parse_tlc_raw_trace, redact_bundle_paths  # noqa: E402

STATES_RE = re.compile(
    r"([\d,]+)\s+states\s+generated,\s+([\d,]+)\s+distinct\s+states\s+found"
)
DIAMETER_RE = re.compile(r"The\s+depth\s+of\s+the\s+complete\s+state\s+graph\s+search\s+is\s+(\d+)")
COVERAGE_ACTION_RE = re.compile(
    r"^<([A-Za-z_][A-Za-z0-9_]*)\s+line\s+\d+,\s+col\s+\d+\s+to\s+line\s+\d+,\s+col\s+\d+\s+of\s+module\s+[^>]+>:\s+(\d+):(\d+)\s*$"
)
NO_ERROR_RE = re.compile(r"Model\s+checking\s+completed\.\s+No\s+error\s+has\s+been\s+found\.")
_ARG_CFG_PREFIX_RE = re.compile(r"^(?P<cfg>(?:[A-Za-z]:[\\/])?[^:]+):(?P<rest>.+)$")
_ARG_WIN_LOG_SUFFIX_RE = re.compile(r"^(?P<head>.+):(?P<log>[A-Za-z]:[\\/][^:]+)$")
_ARG_INV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def parse_positive_tlc_log(raw_text: str) -> dict[str, Any]:
    generated_states = 0
    distinct_states = 0
    diameter = 0

    for m in STATES_RE.finditer(raw_text):
        generated_states = int(m.group(1).replace(",", ""))
        distinct_states = int(m.group(2).replace(",", ""))

    m_diam = DIAMETER_RE.search(raw_text)
    if m_diam:
        diameter = int(m_diam.group(1))

    actions_seen = 0
    dead_actions: list[str] = []
    for line in raw_text.splitlines():
        m_cov = COVERAGE_ACTION_RE.match(line.strip())
        if m_cov:
            actions_seen += 1
            action_name = m_cov.group(1)
            total_hits = int(m_cov.group(3))
            if total_hits == 0 and action_name not in dead_actions:
                dead_actions.append(action_name)

    violated, trace_steps = parse_tlc_raw_trace(raw_text)
    passed = bool(NO_ERROR_RE.search(raw_text)) and violated is None

    out: dict[str, Any] = {
        "status": "PASS" if passed else "FAIL",
        "generated_states": generated_states,
        "distinct_states": distinct_states,
        "diameter": diameter,
        "coverage_checked": actions_seen > 0,
        "actions_covered": actions_seen,
        "dead_actions": dead_actions,
    }
    if not passed:
        if violated:
            out["violated_invariant"] = violated
        if trace_steps:
            out["trace_steps"] = trace_steps
    return out


def parse_mutation_tlc_log(
    config: str,
    toggle: str,
    expected_invariant: str,
    raw_text: str,
    liveness_props: list[str] | None = None,
) -> dict[str, Any]:
    violated, trace_steps = parse_tlc_raw_trace(raw_text)
    actual = violated or ""
    if actual == "TemporalProperty" and expected_invariant in (liveness_props or []):
        actual = expected_invariant
    killed = bool(actual) and actual == expected_invariant and bool(trace_steps)
    return {
        "config": config,
        "toggle": toggle,
        "expected_invariant": expected_invariant,
        "actual_invariant": actual,
        "killed": killed,
        "plausibility_checked": False,
        "trace_steps": trace_steps,
    }


def merge_preserved_plausibility(existing_model: dict[str, Any], new_model: dict[str, Any]) -> None:
    """Preserve prior plausibility_checked=True when an unchanged killed mutation matches."""
    prior_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for mut in existing_model.get("mutations") or []:
        key = (
            str(mut.get("config", "")).strip(),
            str(mut.get("toggle", "")).strip(),
            str(mut.get("expected_invariant", "")).strip(),
        )
        prior_by_key[key] = mut

    for mut in new_model.get("mutations") or []:
        key = (
            str(mut.get("config", "")).strip(),
            str(mut.get("toggle", "")).strip(),
            str(mut.get("expected_invariant", "")).strip(),
        )
        prev = prior_by_key.get(key)
        if (
            prev
            and prev.get("plausibility_checked") is True
            and mut.get("killed") is True
            and prev.get("actual_invariant") == mut.get("actual_invariant")
        ):
            mut["plausibility_checked"] = True


def _parse_mutation_arg(spec: str) -> tuple[str, str, str, Path]:
    m = _ARG_CFG_PREFIX_RE.match(spec.strip())
    if m:
        cfg_s = m.group("cfg").strip()
        rest = m.group("rest")
        m_win_log = _ARG_WIN_LOG_SUFFIX_RE.match(rest)
        if m_win_log:
            head, log_s = m_win_log.group("head"), m_win_log.group("log").strip()
        elif ":" in rest:
            head, log_raw = rest.rsplit(":", 1)
            log_s = log_raw.strip()
        else:
            head, log_s = "", ""
        if ":" in head and log_s:
            toggle, inv = head.rsplit(":", 1)
            toggle_s, inv_s = toggle.strip(), inv.strip()
            if toggle_s and _ARG_INV_NAME_RE.match(inv_s):
                return cfg_s, toggle_s, inv_s, Path(log_s)
    raise ValueError(
        f"invalid --mutation '{spec}', expected 'Config.cfg:ToggleDesc:ExpectedInvariant:LogPath'"
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Collect TLC positive + _Buggy mutation logs into a tla_models[] JSON entry."
    )
    parser.add_argument("--model-id", required=True, help="Logical model ID (e.g. TokenLease)")
    parser.add_argument("--spec", required=True, help="Relative path to .tla spec")
    parser.add_argument("--positive-log", required=True, help="Path to TLC positive run log")
    parser.add_argument(
        "--invariant",
        action="append",
        default=[],
        help="Checked safety invariant name (repeatable)",
    )
    parser.add_argument(
        "--liveness",
        action="append",
        default=[],
        help="Checked liveness/temporal property name (repeatable)",
    )
    parser.add_argument(
        "--node",
        action="append",
        default=[],
        help="Bound architecture node ID (repeatable)",
    )
    parser.add_argument(
        "--mutation",
        action="append",
        default=[],
        help="Mutation spec 'Config.cfg:ToggleDesc:ExpectedInvariant:LogPath' (repeatable)",
    )
    parser.add_argument("--redact-prefix", action="append", default=[], help="Strip local path prefix(es)")
    parser.add_argument(
        "--reset-plausibility",
        action="store_true",
        help="Reset preserved plausibility_checked flags when merging into an existing bundle",
    )
    parser.add_argument(
        "--allow-fail",
        action="store_true",
        help="Return exit code 0 even if TLC positive check fails, dead actions exist, or a mutation survived",
    )
    parser.add_argument("--output", help="Output JSON file path (defaults to --merge-into when omitted)")
    parser.add_argument("--merge-into", help="Optional existing audit-bundle.json to upsert this model entry into")
    args = parser.parse_args()
    if not args.output and not args.merge_into:
        parser.error("at least one of --output or --merge-into is required")

    pos_text = Path(args.positive_log).read_text(encoding="utf-8", errors="replace")
    entry = parse_positive_tlc_log(pos_text)
    entry["id"] = args.model_id
    entry["spec"] = args.spec.replace("\\", "/")
    entry["invariants"] = list(args.invariant)
    entry["liveness"] = list(args.liveness)
    entry["nodes"] = list(args.node)
    entry["mutations"] = []

    mut_cfgs: list[str] = []
    for m_arg in args.mutation:
        cfg, toggle, exp_inv, log_path = _parse_mutation_arg(m_arg)
        mut_cfgs.append(cfg)
        mut_text = log_path.read_text(encoding="utf-8", errors="replace")
        entry["mutations"].append(
            parse_mutation_tlc_log(cfg, toggle, exp_inv, mut_text, liveness_props=args.liveness)
        )

    lint_ok = True
    spec_file = next(
        (
            c
            for c in (
                Path(args.spec),
                Path(args.positive_log).resolve().parent / Path(args.spec).name,
            )
            if c.is_file()
        ),
        None,
    )
    if spec_file is not None:
        spec_text = spec_file.read_text(encoding="utf-8", errors="replace")
        mut_cfg_texts: list[str] = []
        for cfg in mut_cfgs:
            cfg_file = next(
                (
                    c
                    for c in (
                        Path(cfg),
                        spec_file.parent / Path(cfg.replace("\\", "/")).name,
                    )
                    if c.is_file()
                ),
                None,
            )
            if cfg_file is not None:
                mut_cfg_texts.append(cfg_file.read_text(encoding="utf-8", errors="replace"))

        orphan_cfgs = find_orphan_buggy_cfgs(spec_file, mut_cfgs)
        flag_echo_findings = find_flag_echo_toggles(spec_text)
        unmutated_toggles = find_unmutated_tla_toggles(spec_text, mut_cfg_texts)
        umbrella_toggles = find_umbrella_tla_toggles(spec_text, mut_cfg_texts)
        entry["orphan_buggy_cfgs"] = orphan_cfgs
        entry["flag_echo_findings"] = flag_echo_findings
        entry["unmutated_toggles"] = unmutated_toggles
        entry["umbrella_toggles"] = umbrella_toggles
        for label, items in (
            ("Unexecuted orphan _Buggy config(s) on disk", orphan_cfgs),
            ("Flag-Echo toggle shortcut(s) detected in .tla actions", flag_echo_findings),
            ("TLA+ defense/fault toggle(s) missing paired _Buggy.cfg mutation", unmutated_toggles),
            ("1:N umbrella toggle(s) missing distinct per-action _Buggy.cfg mutations", umbrella_toggles),
        ):
            if items:
                print(f"ERROR: {label}: {', '.join(items)}", file=sys.stderr)
                lint_ok = False

    if args.redact_prefix:
        entry = redact_bundle_paths(entry, args.redact_prefix)

    out_path = Path(args.output or args.merge_into)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if args.merge_into:
        bundle = json.loads(Path(args.merge_into).read_text(encoding="utf-8"))
        models = bundle.setdefault("tla_models", [])
        replaced = False
        for idx, existing in enumerate(models):
            if existing.get("id") == args.model_id:
                for preserve_key in ("action_anchors", "reachability_witnesses"):
                    if preserve_key in existing and preserve_key not in entry:
                        entry[preserve_key] = existing[preserve_key]
                if not args.reset_plausibility:
                    merge_preserved_plausibility(existing, entry)
                models[idx] = entry
                replaced = True
                break
        if not replaced:
            models.append(entry)
        out_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    else:
        out_path.write_text(json.dumps(entry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")

    killed = sum(1 for m in entry["mutations"] if m["killed"])
    gate_ok = (
        lint_ok
        and entry["status"] == "PASS"
        and not entry["dead_actions"]
        and all(m["killed"] for m in entry["mutations"])
    )
    print(
        f"Collected {entry['id']} | status={entry['status']} | "
        f"states={entry['generated_states']:,} ({entry['distinct_states']:,} distinct, depth={entry['diameter']}) | "
        f"coverage={entry['coverage_checked']} (actions={entry['actions_covered']}, dead={len(entry['dead_actions'])}) | "
        f"mutations={killed}/{len(entry['mutations'])}"
    )
    return 0 if (gate_ok or args.allow_fail) else 2


if __name__ == "__main__":
    sys.exit(main())

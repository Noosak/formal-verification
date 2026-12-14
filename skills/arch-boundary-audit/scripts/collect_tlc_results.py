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

from render_audit_report import parse_tlc_raw_trace, redact_bundle_paths  # noqa: E402

STATES_RE = re.compile(
    r"([\d,]+)\s+states\s+generated,\s+([\d,]+)\s+distinct\s+states\s+found"
)
DIAMETER_RE = re.compile(r"The\s+depth\s+of\s+the\s+complete\s+state\s+graph\s+search\s+is\s+(\d+)")
COVERAGE_ACTION_RE = re.compile(
    r"^<([A-Za-z_][A-Za-z0-9_]*)\s+line\s+\d+,\s+col\s+\d+\s+to\s+line\s+\d+,\s+col\s+\d+\s+of\s+module\s+[^>]+>:\s+(\d+):(\d+)\s*$"
)
NO_ERROR_RE = re.compile(r"Model\s+checking\s+completed\.\s+No\s+error\s+has\s+been\s+found\.")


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


def _parse_mutation_arg(spec: str) -> tuple[str, str, str, Path]:
    parts = spec.split(":", 3)
    if len(parts) != 4:
        raise ValueError(
            f"invalid --mutation '{spec}', expected 'Config.cfg:ToggleDesc:ExpectedInvariant:LogPath'"
        )
    return parts[0].strip(), parts[1].strip(), parts[2].strip(), Path(parts[3].strip())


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
    parser.add_argument(
        "--redact-prefix",
        action="append",
        default=[],
        help="Strip local path prefix(es) from emitted JSON",
    )
    parser.add_argument("--output", required=True, help="Output JSON file path")
    parser.add_argument(
        "--merge-into",
        help="Optional existing audit-bundle.json to upsert this model entry into",
    )
    args = parser.parse_args()

    pos_text = Path(args.positive_log).read_text(encoding="utf-8", errors="replace")
    entry = parse_positive_tlc_log(pos_text)
    entry["id"] = args.model_id
    entry["spec"] = args.spec.replace("\\", "/")
    entry["invariants"] = list(args.invariant)
    entry["liveness"] = list(args.liveness)
    entry["nodes"] = list(args.node)
    entry["mutations"] = []

    for m_arg in args.mutation:
        cfg, toggle, exp_inv, log_path = _parse_mutation_arg(m_arg)
        mut_text = log_path.read_text(encoding="utf-8", errors="replace")
        entry["mutations"].append(
            parse_mutation_tlc_log(cfg, toggle, exp_inv, mut_text, liveness_props=args.liveness)
        )

    if args.redact_prefix:
        entry = redact_bundle_paths(entry, args.redact_prefix)

    out_path = Path(args.output)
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
                models[idx] = entry
                replaced = True
                break
        if not replaced:
            models.append(entry)
        out_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    else:
        out_path.write_text(json.dumps(entry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    killed = sum(1 for m in entry["mutations"] if m["killed"])
    print(
        f"Collected {entry['id']} | status={entry['status']} | "
        f"states={entry['generated_states']:,} ({entry['distinct_states']:,} distinct, depth={entry['diameter']}) | "
        f"coverage={entry['coverage_checked']} (actions={entry['actions_covered']}, dead={len(entry['dead_actions'])}) | "
        f"mutations={killed}/{len(entry['mutations'])}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

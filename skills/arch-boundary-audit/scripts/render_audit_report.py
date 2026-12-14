#!/usr/bin/env python3
"""
Zero-dependency single-file interactive HTML report generator for the
`arch-boundary-audit` skill.

Usage:
    python render_audit_report.py --input audit-bundle.json --output audit-report.html
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from pathlib import Path
from typing import Any


STATE_HEADER_RE = re.compile(r"^State\s+(\d+):\s*<(.+?)>\s*$")
BACK_TO_STATE_RE = re.compile(r"^Back\s+to\s+state\s+(\d+):\s*(.*)$")
VAR_ASSIGN_RE = re.compile(r"^(?:/\\\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
VIOLATED_INV_RE = re.compile(r"Invariant\s+([A-Za-z_][A-Za-z0-9_]*)\s+is\s+violated")
VIOLATED_PROP_RE = re.compile(
    r"(?:Action\s+)?[Pp]roperty\s+([A-Za-z_][A-Za-z0-9_]*)\s+is\s+violated"
)
TEMPORAL_VIOLATED_RE = re.compile(r"Temporal\s+properties\s+were\s+violated", re.IGNORECASE)
DEADLOCK_RE = re.compile(r"Deadlock\s+reached", re.IGNORECASE)
ABS_PATH_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/][^\s\"'<>|]+"),
    re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/[A-Za-z0-9._-]+/[^\s\"'<>|]+"),
    re.compile(r"file:///[A-Za-z0-9_.:/%-]+"),
)
ANCHOR_LOC_RE = re.compile(
    r"^(?P<path>[^:\s][^:]*?)(?::(?P<start>\d+)(?:(?:\.\.|-)(?P<end>\d+))?)?$"
)
TLC_TRACE_END_RE = re.compile(
    r"^(?:\d[\d,]*\s+states\s+generated\b|The\s+depth\s+of\b|The\s+average\s+outdegree\b|"
    r"Finished\s+|Progress\(|Model\s+checking\b|Estimates\s+of\b|The\s+coverage\s+statistics\b|"
    r"End\s+of\s+statistics\b|@!@!@|Error:|Warning:)"
)


def parse_tlc_raw_trace(raw_text: str) -> tuple[str | None, list[dict[str, Any]]]:
    """Parse TLC invariant, liveness (temporal/lasso), or deadlock counterexamples into frames."""
    if not raw_text:
        return None, []

    violated: str | None = None
    m_inv = VIOLATED_INV_RE.search(raw_text)
    if m_inv:
        violated = m_inv.group(1)
    else:
        m_prop = VIOLATED_PROP_RE.search(raw_text)
        if m_prop:
            violated = m_prop.group(1)
        elif TEMPORAL_VIOLATED_RE.search(raw_text):
            violated = "TemporalProperty"
        elif DEADLOCK_RE.search(raw_text):
            violated = "Deadlock"

    steps: list[dict[str, Any]] = []
    cur_step: dict[str, Any] | None = None
    cur_var: str | None = None

    for raw_line in raw_text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue

        m_hdr = STATE_HEADER_RE.match(stripped)
        if m_hdr:
            if cur_step is not None:
                steps.append(cur_step)
            step_num = int(m_hdr.group(1))
            action_desc = m_hdr.group(2).strip()
            actor = "System"
            m_act = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", action_desc)
            if m_act and step_num > 1:
                actor = m_act.group(1)
            cur_step = {
                "step": step_num,
                "action": action_desc,
                "actor": actor,
                "state": {},
            }
            cur_var = None
            continue

        m_back = BACK_TO_STATE_RE.match(stripped)
        if m_back:
            if cur_step is not None:
                steps.append(cur_step)
                cur_step = None
                cur_var = None
            target_state = int(m_back.group(1))
            desc = m_back.group(2).strip()
            target_snapshot = next(
                (dict(s.get("state", {})) for s in steps if s.get("step") == target_state),
                {},
            )
            steps.append(
                {
                    "step": len(steps) + 1,
                    "action": f"Back to state {target_state}" + (f": {desc}" if desc else ""),
                    "actor": "Lasso",
                    "lasso_to": target_state,
                    "state": target_snapshot,
                }
            )
            continue

        if cur_step is None:
            continue

        if stripped.startswith("The behavior up to") or stripped.startswith("State ") and "Stuttering" in stripped:
            if "Stuttering" in stripped:
                steps.append(cur_step)
                cur_step = None
                cur_var = None
                steps.append(
                    {
                        "step": len(steps) + 1,
                        "action": "Stuttering",
                        "actor": "Stuttering",
                        "state": dict(steps[-1].get("state", {})) if steps else {},
                    }
                )
            continue
        if TLC_TRACE_END_RE.match(stripped):
            steps.append(cur_step)
            cur_step = None
            cur_var = None
            break

        m_var = VAR_ASSIGN_RE.match(stripped)
        if m_var:
            cur_var = m_var.group(1)
            cur_step["state"][cur_var] = m_var.group(2).strip()
        elif cur_var is not None:
            prev = cur_step["state"][cur_var]
            cur_step["state"][cur_var] = f"{prev} {stripped}".strip()

    if cur_step is not None:
        steps.append(cur_step)

    return violated, steps


def _redact_string(text: str, prefixes: list[str]) -> str:
    out = text
    for raw_pref in prefixes:
        if not raw_pref:
            continue
        variants = {
            raw_pref,
            raw_pref.rstrip("/\\") + "/",
            raw_pref.rstrip("/\\") + "\\",
            raw_pref.replace("\\", "/"),
            raw_pref.replace("\\", "/").rstrip("/") + "/",
            raw_pref.replace("/", "\\"),
            raw_pref.replace("/", "\\").rstrip("\\") + "\\",
        }
        for v in sorted(variants, key=len, reverse=True):
            if v and v in out:
                out = out.replace(v, "")
    return out


def redact_bundle_paths(obj: Any, prefixes: list[str]) -> Any:
    """Recursively strip local directory prefixes from all strings in a bundle."""
    if not prefixes:
        return obj
    if isinstance(obj, str):
        return _redact_string(obj, prefixes)
    if isinstance(obj, list):
        return [redact_bundle_paths(v, prefixes) for v in obj]
    if isinstance(obj, dict):
        return {k: redact_bundle_paths(v, prefixes) for k, v in obj.items()}
    return obj


def find_abs_path_leaks(obj: Any, where: str = "$") -> list[str]:
    """Return concrete locations of leaked absolute local paths inside a bundle."""
    leaks: list[str] = []
    if isinstance(obj, str):
        for pat in ABS_PATH_PATTERNS:
            for m in pat.finditer(obj):
                leaks.append(f"{where}: leaked local path '{m.group(0)}'")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            leaks.extend(find_abs_path_leaks(item, f"{where}[{idx}]"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k == "computed":
                continue
            leaks.extend(find_abs_path_leaks(v, f"{where}.{k}"))
    return leaks


def _parse_repo_roots(raw_roots: list[str]) -> tuple[Path | None, dict[str, Path]]:
    default_root: Path | None = None
    named_roots: dict[str, Path] = {}
    for entry in raw_roots:
        if "=" in entry and not Path(entry).exists():
            name, path_str = entry.split("=", 1)
            named_roots[name.strip()] = Path(path_str.strip()).resolve()
        else:
            p = Path(entry).resolve()
            if default_root is None:
                default_root = p
            named_roots.setdefault(p.name, p)
    return default_root, named_roots


def _verify_single_anchor(
    anchor_text: str,
    default_root: Path | None,
    named_roots: dict[str, Path],
    symbol: str | None = None,
) -> str | None:
    """Verify a `path[:start[..end]]` source anchor exists and line bounds/symbol match."""
    cleaned = anchor_text.strip()
    if not cleaned:
        return "empty anchor"
    m = ANCHOR_LOC_RE.match(cleaned)
    if not m:
        return None
    rel_path = m.group("path").replace("\\", "/").lstrip("./")
    start = int(m.group("start")) if m.group("start") else None
    end = int(m.group("end")) if m.group("end") else start

    candidates: list[Path] = []
    if "/" in rel_path:
        first, rest = rel_path.split("/", 1)
        if first in named_roots:
            candidates.append(named_roots[first] / rest)
    if default_root is not None:
        candidates.append(default_root / rel_path)
    for root in named_roots.values():
        cand = root / rel_path
        if cand not in candidates:
            candidates.append(cand)

    target = next((c for c in candidates if c.is_file()), None)
    if target is None:
        return f"anchored file not found: '{rel_path}'"

    if start is not None:
        try:
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return f"failed reading '{rel_path}': {exc}"
        if start < 1 or start > len(lines) or (end is not None and (end < start or end > len(lines))):
            return f"anchor line out of range ({start}..{end} vs {len(lines)} lines) in '{rel_path}'"
        if symbol and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", symbol.strip()):
            lo = max(0, start - 4)
            hi = min(len(lines), (end or start) + 3)
            window = "\n".join(lines[lo:hi])
            if symbol.strip() not in window:
                return f"symbol '{symbol.strip()}' not found near {rel_path}:{start}..{end}"
    return None


def verify_source_anchors(bundle: dict[str, Any], raw_roots: list[str]) -> list[str]:
    """Verify source anchors against real files and auto-flag drift."""
    if not raw_roots:
        return []
    default_root, named_roots = _parse_repo_roots(raw_roots)
    issues: list[str] = []

    for n in bundle.get("nodes", []):
        nid = n.get("id", "<unnamed-node>")
        for a in n.get("anchors") or []:
            fref = str(a.get("file", "")).strip()
            if not fref:
                continue
            err = _verify_single_anchor(fref, default_root, named_roots, symbol=a.get("symbol"))
            if err:
                a["status"] = "drift"
                issues.append(f"node '{nid}' anchor '{a.get('symbol', fref)}': {err}")

    for p in bundle.get("smt_proofs", []):
        pid = p.get("id", "<unnamed-smt>")
        for fref in p.get("anchors") or []:
            err = _verify_single_anchor(str(fref), default_root, named_roots)
            if err:
                issues.append(f"SMT {pid}: {err}")

    for m in bundle.get("tla_models", []):
        mid = m.get("id", "<unnamed>")
        for aa in m.get("action_anchors") or []:
            fref = str(aa.get("file", "")).strip()
            if not fref:
                continue
            err = _verify_single_anchor(fref, default_root, named_roots)
            if err:
                aa["status"] = "drift"
                issues.append(f"TLA+ {mid} action '{aa.get('action', '?')}': {err}")

    for a in bundle.get("assumptions", []):
        if str(a.get("status", "")).lower() != "backed":
            continue
        ev = str(a.get("evidence", "")).strip()
        if ev and (":" in ev or "/" in ev or "\\" in ev):
            first_ref = ev.split(",")[0].strip().split(" ")[0].strip()
            if re.search(r"\.[A-Za-z0-9_]+(?::\d+)?$", first_ref):
                err = _verify_single_anchor(first_ref, default_root, named_roots)
                if err:
                    a["status"] = "drift"
                    issues.append(f"assumption {a.get('id', '?')}: {err}")

    return issues


def normalize_bundle(
    bundle: dict[str, Any],
    repo_roots: list[str] | None = None,
    reject_abs_paths: bool = False,
    redact_prefixes: list[str] | None = None,
) -> dict[str, Any]:
    """Normalize defaults, parse raw TLC traces, verify anchors/paths, and compute summary KPIs."""
    if redact_prefixes:
        redacted = redact_bundle_paths(bundle, redact_prefixes)
        bundle.clear()
        bundle.update(redacted)

    bundle.setdefault("project", "Unnamed Project")
    bundle.setdefault("generated_at", "")
    bundle.setdefault("git_ref", "")
    bundle.setdefault("summary_notes", "")
    bundle.setdefault("layers", [])
    bundle.setdefault("nodes", [])
    bundle.setdefault("edges", [])
    bundle.setdefault("dag_violations", [])
    bundle.setdefault("assumptions", [])
    bundle.setdefault("smt_proofs", [])
    bundle.setdefault("tla_models", [])

    anchor_verify_issues = verify_source_anchors(bundle, repo_roots or [])
    abs_path_leaks = find_abs_path_leaks(bundle) if reject_abs_paths else []

    traces: list[dict[str, Any]] = []

    for model in bundle["tla_models"]:
        model.setdefault("mutations", [])
        model.setdefault("dead_actions", [])
        model.setdefault("invariants", [])
        model.setdefault("liveness", [])
        model.setdefault("nodes", [])
        model.setdefault("action_anchors", [])
        model.setdefault("reachability_witnesses", [])

        if model.get("raw_tlc_output") and not model.get("trace_steps"):
            viol, parsed = parse_tlc_raw_trace(model["raw_tlc_output"])
            if parsed:
                model["trace_steps"] = parsed
                if viol and not model.get("violated_invariant"):
                    model["violated_invariant"] = viol

        if model.get("trace_steps"):
            traces.append(
                {
                    "id": f"{model['id']}::positive",
                    "title": f"{model['id']} ({model.get('status', 'FAIL')})",
                    "kind": "failure" if model.get("status") != "PASS" else "trace",
                    "model_id": model["id"],
                    "config": model.get("spec", ""),
                    "toggle": "Positive run",
                    "violated_invariant": model.get("violated_invariant", ""),
                    "steps": model["trace_steps"],
                }
            )

        for idx, mut in enumerate(model["mutations"]):
            if mut.get("raw_tlc_output") and not mut.get("trace_steps"):
                viol, parsed = parse_tlc_raw_trace(mut["raw_tlc_output"])
                if parsed:
                    mut["trace_steps"] = parsed
                if viol and not mut.get("actual_invariant"):
                    mut["actual_invariant"] = viol

            exp_inv = str(mut.get("expected_invariant", "")).strip()
            act_inv = str(mut.get("actual_invariant", "")).strip()
            liveness_props = {str(p).strip() for p in (model.get("liveness") or []) if str(p).strip()}
            if act_inv == "TemporalProperty" and exp_inv in liveness_props:
                act_inv = exp_inv
                mut["actual_invariant"] = exp_inv
            has_trace = bool(mut.get("trace_steps"))
            inv_match = bool(exp_inv) and bool(act_inv) and (exp_inv == act_inv)
            eff_killed = bool(mut.get("killed")) and inv_match and has_trace
            mut["_effective_killed"] = eff_killed
            mut["_inv_match"] = inv_match
            mut["_has_trace"] = has_trace

            if has_trace:
                traces.append(
                    {
                        "id": f"{model['id']}::mut::{idx}",
                        "title": f"{model['id']} / {mut.get('config', 'Buggy.cfg')}",
                        "kind": "mutation_killed" if eff_killed else "mutation_survived",
                        "model_id": model["id"],
                        "config": mut.get("config", ""),
                        "toggle": mut.get("toggle", ""),
                        "violated_invariant": act_inv or exp_inv,
                        "plausibility_checked": mut.get("plausibility_checked"),
                        "steps": mut["trace_steps"],
                    }
                )

    smt_total = len(bundle["smt_proofs"])
    smt_proved = sum(1 for p in bundle["smt_proofs"] if p.get("status") == "PROVED")
    smt_vacuity = sum(
        1
        for p in bundle["smt_proofs"]
        if p.get("vacuity_checked") is True and bool(str(p.get("sat_witness", "")).strip())
    )

    tla_total = len(bundle["tla_models"])
    tla_pass = sum(1 for m in bundle["tla_models"] if m.get("status") == "PASS")
    tla_distinct = sum(int(m.get("distinct_states", 0) or 0) for m in bundle["tla_models"])
    dead_actions = sum(len(m.get("dead_actions", [])) for m in bundle["tla_models"])

    mut_total = sum(len(m.get("mutations", [])) for m in bundle["tla_models"])
    mut_killed = sum(
        1
        for m in bundle["tla_models"]
        for mut in m.get("mutations", [])
        if mut.get("_effective_killed")
    )

    blind_spots = sum(1 for n in bundle["nodes"] if n.get("status") == "partial")
    broken_nodes = sum(1 for n in bundle["nodes"] if str(n.get("status", "")).lower() == "broken")
    viol_pairs = {
        (v.get("from"), v.get("to"))
        for v in bundle["dag_violations"]
        if v.get("from") and v.get("to")
    }
    unlisted_forbidden_edges = sum(
        1
        for e in bundle["edges"]
        if str(e.get("kind", "")).lower() == "forbidden"
        and (e.get("from"), e.get("to")) not in viol_pairs
    )
    drift_anchors = sum(
        1
        for n in bundle["nodes"]
        for a in n.get("anchors", [])
        if a.get("status") not in (None, "ok") or not str(a.get("file", "")).strip()
    )
    # Count drift nodes only when they have zero drift anchors of their own (avoid double-counting).
    drift_nodes_only = sum(
        1
        for n in bundle["nodes"]
        if n.get("status") == "drift"
        and not any(
            a.get("status") not in (None, "ok") or not str(a.get("file", "")).strip()
            for a in n.get("anchors", [])
        )
    )
    action_anchors_total = sum(len(m.get("action_anchors", [])) for m in bundle["tla_models"])
    action_anchors_drift = sum(
        1
        for m in bundle["tla_models"]
        for aa in m.get("action_anchors", [])
        if aa.get("status") not in (None, "ok")
        or not str(aa.get("file", "")).strip()
        or not str(aa.get("atomicity_note", "")).strip()
    )
    assumptions_total = len(bundle["assumptions"])
    assumptions_drift = sum(
        1
        for a in bundle["assumptions"]
        if str(a.get("status", "")).lower() == "drift"
    )
    assumptions_unbacked = sum(
        1
        for a in bundle["assumptions"]
        if str(a.get("status", "")).lower() not in ("backed", "contract", "ok", "drift")
        or (
            str(a.get("status", "")).lower() != "drift"
            and not str(a.get("evidence", "")).strip()
        )
    )

    layer_ids = {l.get("id") for l in bundle["layers"] if l.get("id")}
    node_ids = {n.get("id") for n in bundle["nodes"] if n.get("id")}
    smt_id_set = {p.get("id") for p in bundle["smt_proofs"] if p.get("id")}
    model_id_set = {m.get("id") for m in bundle["tla_models"] if m.get("id")}

    fidelity_gap_details: list[str] = []
    fidelity_gap_details.extend(anchor_verify_issues)
    fidelity_gap_details.extend(abs_path_leaks)

    if smt_total == 0 and tla_total == 0:
        fidelity_gap_details.append(
            "audit-bundle: empty audit (zero SMT proofs and zero TLA+ models)"
        )

    for p in bundle["smt_proofs"]:
        pid = p.get("id", "<unnamed-smt>")
        if p.get("vacuity_checked") is not True or not str(p.get("sat_witness", "")).strip():
            fidelity_gap_details.append(
                f"SMT {pid}: missing vacuity_checked=true or non-empty sat_witness"
            )
        anchors = [a for a in (p.get("anchors") or []) if str(a).strip()]
        if not anchors:
            fidelity_gap_details.append(f"SMT {pid}: missing file:line source anchors")

    for n in bundle["nodes"]:
        nid = n.get("id", "<unnamed-node>")
        if n.get("layer") not in layer_ids:
            fidelity_gap_details.append(
                f"node '{nid}': references unknown layer '{n.get('layer')}'"
            )
        for sid in n.get("smt_ids") or []:
            if sid not in smt_id_set:
                fidelity_gap_details.append(f"node '{nid}': references unknown SMT '{sid}'")
        for mid in n.get("tla_ids") or []:
            if mid not in model_id_set:
                fidelity_gap_details.append(f"node '{nid}': references unknown TLA+ '{mid}'")
        for a in n.get("anchors") or []:
            if not str(a.get("file", "")).strip():
                fidelity_gap_details.append(
                    f"node '{nid}': anchor '{a.get('symbol', '?')}' missing file:line"
                )
        if str(n.get("status", "")).lower() == "verified":
            bound_smt = any(
                (p.get("id") in (n.get("smt_ids") or [])) or (nid in (p.get("nodes") or []))
                for p in bundle["smt_proofs"]
            )
            bound_tla = any(
                (m.get("id") in (n.get("tla_ids") or [])) or (nid in (m.get("nodes") or []))
                for m in bundle["tla_models"]
            )
            if not bound_smt and not bound_tla:
                fidelity_gap_details.append(
                    f"node '{nid}': marked verified with zero bound SMT or TLA+ proofs"
                )

    for e in bundle["edges"]:
        if e.get("from") not in node_ids or e.get("to") not in node_ids:
            fidelity_gap_details.append(
                f"edge '{e.get('from')} -> {e.get('to')}': references unknown node"
            )

    for a in bundle["assumptions"]:
        amid = a.get("model_id")
        if amid and amid not in model_id_set:
            fidelity_gap_details.append(
                f"assumption {a.get('id', '?')}: references unknown model_id '{amid}'"
            )

    for m in bundle["tla_models"]:
        mid = m.get("id", "<unnamed>")
        if int(m.get("distinct_states", 0) or 0) <= 1:
            fidelity_gap_details.append(
                f"{mid}: distinct_states <= 1 (trivial or unexplored state space)"
            )
        if m.get("coverage_checked") is not True:
            fidelity_gap_details.append(
                f"{mid}: coverage_checked is not true (run TLC with -coverage 1)"
            )
        non_typeok_invs = [
            inv
            for inv in (m.get("invariants") or [])
            if str(inv).strip() and str(inv).strip().lower() != "typeok"
        ]
        if not non_typeok_invs:
            fidelity_gap_details.append(
                f"{mid}: invariants must include at least one non-TypeOK boundary invariant"
            )
        m_assumptions = [a for a in bundle["assumptions"] if a.get("model_id") == mid]
        if not m_assumptions:
            fidelity_gap_details.append(f"{mid}: missing assumption ledger entries")
        if not m.get("action_anchors"):
            fidelity_gap_details.append(f"{mid}: missing action_anchors source mapping")
        else:
            for aa in m["action_anchors"]:
                if not str(aa.get("file", "")).strip() or not str(aa.get("atomicity_note", "")).strip():
                    fidelity_gap_details.append(
                        f"{mid}: action_anchor '{aa.get('action', '?')}' missing file:line or atomicity_note"
                    )
        witnesses = m.get("reachability_witnesses", [])
        if not witnesses:
            fidelity_gap_details.append(f"{mid}: missing reachability_witnesses")
        else:
            for w in witnesses:
                if not w.get("reachable"):
                    fidelity_gap_details.append(
                        f"{mid}: unreachable milestone '{w.get('milestone', '?')}'"
                    )
        muts = m.get("mutations", [])
        if not muts:
            fidelity_gap_details.append(f"{mid}: missing paired _Buggy mutation")
        else:
            for mut in muts:
                cfg = mut.get("config", "Buggy.cfg")
                if not mut.get("_inv_match"):
                    fidelity_gap_details.append(
                        f"{mid} / {cfg}: expected_invariant '{mut.get('expected_invariant', '')}' != actual_invariant '{mut.get('actual_invariant', '')}'"
                    )
                if not mut.get("_has_trace"):
                    fidelity_gap_details.append(
                        f"{mid} / {cfg}: missing counterexample trace (trace_steps or raw_tlc_output)"
                    )
                if mut.get("plausibility_checked") is not True:
                    fidelity_gap_details.append(
                        f"{mid} / {cfg}: plausibility_checked is not true"
                    )

    dag_total_violations = len(bundle["dag_violations"]) + unlisted_forbidden_edges
    drift_count = drift_nodes_only + drift_anchors + action_anchors_drift + assumptions_drift
    gate_passed = (
        dag_total_violations == 0
        and broken_nodes == 0
        and smt_proved == smt_total
        and smt_vacuity == smt_total
        and tla_pass == tla_total
        and mut_killed == mut_total
        and dead_actions == 0
        and drift_count == 0
        and assumptions_unbacked == 0
        and len(fidelity_gap_details) == 0
    )

    bundle["computed"] = {
        "gate_passed": gate_passed,
        "dag_violations": dag_total_violations,
        "broken_nodes": broken_nodes,
        "smt_total": smt_total,
        "smt_proved": smt_proved,
        "smt_vacuity": smt_vacuity,
        "tla_total": tla_total,
        "tla_pass": tla_pass,
        "tla_distinct_states": tla_distinct,
        "dead_actions": dead_actions,
        "mut_total": mut_total,
        "mut_killed": mut_killed,
        "blind_spots": blind_spots,
        "drift_count": drift_count,
        "assumptions_total": assumptions_total,
        "assumptions_unbacked": assumptions_unbacked,
        "action_anchors_total": action_anchors_total,
        "fidelity_gaps": len(fidelity_gap_details),
        "fidelity_gap_details": fidelity_gap_details,
        "abs_path_leaks": len(abs_path_leaks),
        "anchor_verify_issues": len(anchor_verify_issues),
        "traces": traces,
    }
    return bundle


def safe_json_for_script(data: Any) -> str:
    """Serialize JSON safely for embedding inside an HTML <script> block."""
    raw = json.dumps(data, ensure_ascii=False)
    return raw.replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Tri-Pillar Architecture Audit — __TITLE__</title>
<style>
  :root {
    --bg: #0d1117;
    --panel: #161b22;
    --panel-2: #1f2630;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --green: #2ea043;
    --green-bg: rgba(46, 160, 67, 0.14);
    --yellow: #d29922;
    --yellow-bg: rgba(210, 153, 34, 0.14);
    --orange: #db6d28;
    --orange-bg: rgba(219, 109, 40, 0.16);
    --red: #f85149;
    --red-bg: rgba(248, 81, 73, 0.15);
    --blue: #58a6ff;
    --blue-bg: rgba(88, 166, 255, 0.14);
    --gray: #6e7681;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
  }
  header {
    padding: 18px 24px;
    border-bottom: 1px solid var(--border);
    background: var(--panel);
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
  }
  header h1 { margin: 0; font-size: 18px; letter-spacing: 0.2px; }
  .meta { color: var(--muted); font-size: 12px; font-family: var(--mono); }
  .wrap { max-width: 1440px; margin: 0 auto; padding: 18px 24px 48px; }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }
  .kpi {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .kpi .label { color: var(--muted); font-size: 12px; }
  .kpi .val { font-size: 22px; font-weight: 700; margin-top: 4px; font-family: var(--mono); }
  .kpi.ok .val { color: var(--green); }
  .kpi.warn .val { color: var(--yellow); }
  .kpi.bad .val { color: var(--red); }
  .tabs {
    display: flex;
    gap: 8px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 16px;
  }
  .tab-btn {
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    padding: 10px 14px;
    cursor: pointer;
    font-size: 14px;
    font-weight: 600;
  }
  .tab-btn.active { color: var(--text); border-bottom-color: var(--blue); }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 12px;
    font-size: 12px;
    color: var(--muted);
  }
  .dot {
    display: inline-block;
    width: 10px;
    height: 10px;
    border-radius: 50%;
    margin-right: 5px;
    vertical-align: middle;
  }
  .arch-layout {
    display: grid;
    grid-template-columns: 1fr 380px;
    gap: 16px;
    align-items: start;
  }
  @media (max-width: 1020px) {
    .arch-layout { grid-template-columns: 1fr; }
  }
  .layer-stack { display: flex; flex-direction: column; gap: 12px; }
  .layer-box {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .layer-title {
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    color: var(--muted);
    margin-bottom: 10px;
    display: flex;
    justify-content: space-between;
  }
  .node-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(195px, 1fr));
    gap: 10px;
  }
  .node-card {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-left: 4px solid var(--gray);
    border-radius: 6px;
    padding: 10px 11px;
    cursor: pointer;
    transition: transform 0.1s, border-color 0.15s;
  }
  .node-card:hover { transform: translateY(-1px); border-color: var(--blue); }
  .node-card.selected { outline: 2px solid var(--blue); }
  .node-card.st-verified { border-left-color: var(--green); background: var(--green-bg); }
  .node-card.st-partial { border-left-color: var(--yellow); background: var(--yellow-bg); }
  .node-card.st-drift { border-left-color: var(--orange); background: var(--orange-bg); }
  .node-card.st-broken { border-left-color: var(--red); background: var(--red-bg); }
  .node-name { font-weight: 600; font-size: 13px; margin-bottom: 4px; }
  .node-sub { font-size: 11px; color: var(--muted); font-family: var(--mono); }
  .pill-row { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 6px; }
  .pill {
    font-size: 10px;
    font-family: var(--mono);
    padding: 2px 6px;
    border-radius: 999px;
    background: rgba(255,255,255,0.06);
    border: 1px solid var(--border);
    color: var(--text);
  }
  .inspector {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
    position: sticky;
    top: 16px;
  }
  .inspector h3 { margin: 0 0 8px; font-size: 15px; }
  .inspector h4 {
    margin: 14px 0 6px;
    font-size: 12px;
    color: var(--muted);
    text-transform: uppercase;
  }
  .inspector ul { margin: 0; padding-left: 18px; }
  .inspector li { margin-bottom: 4px; font-size: 12px; }
  code { font-family: var(--mono); font-size: 12px; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    font-family: var(--mono);
  }
  .b-ok { background: var(--green-bg); color: var(--green); border: 1px solid var(--green); }
  .b-warn { background: var(--yellow-bg); color: var(--yellow); border: 1px solid var(--yellow); }
  .b-drift { background: var(--orange-bg); color: var(--orange); border: 1px solid var(--orange); }
  .b-bad { background: var(--red-bg); color: var(--red); border: 1px solid var(--red); }
  .b-muted { background: rgba(110,118,129,0.2); color: var(--muted); border: 1px solid var(--border); }
  table {
    width: 100%;
    border-collapse: collapse;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
    margin-bottom: 18px;
  }
  th, td {
    text-align: left;
    padding: 9px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
    font-size: 12.5px;
  }
  th { background: var(--panel-2); color: var(--muted); font-size: 11.5px; text-transform: uppercase; }
  .trace-controls {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
    margin-bottom: 14px;
  }
  select, button.ctrl {
    background: var(--panel-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 13px;
    cursor: pointer;
  }
  button.ctrl:hover { border-color: var(--blue); }
  .timeline {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 14px;
  }
  .step-pill {
    padding: 5px 10px;
    border-radius: 6px;
    background: var(--panel);
    border: 1px solid var(--border);
    cursor: pointer;
    font-size: 12px;
    font-family: var(--mono);
  }
  .step-pill.active { background: var(--blue-bg); border-color: var(--blue); color: var(--blue); font-weight: 700; }
  .step-pill.violated { border-color: var(--red); color: var(--red); }
  .swimlane {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 8px;
    margin-bottom: 14px;
  }
  .lane-card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 12px;
  }
  .lane-card.active-lane { border-color: var(--blue); background: var(--blue-bg); }
  .diff-changed { background: rgba(210, 153, 34, 0.16); }
  .old-val { color: var(--muted); text-decoration: line-through; margin-right: 6px; }
  .new-val { color: var(--yellow); font-weight: 600; }
  .banner {
    padding: 10px 14px;
    border-radius: 6px;
    margin-bottom: 12px;
    font-size: 13px;
  }
  .banner.note { background: var(--blue-bg); border: 1px solid var(--blue); }
  .banner.err { background: var(--red-bg); border: 1px solid var(--red); color: #ffb4ae; }
</style>
</head>
<body>
<header>
  <div>
    <h1 id="hdr-title">Tri-Pillar Architectural Boundary Audit</h1>
    <div class="meta" id="hdr-meta"></div>
  </div>
  <div id="hdr-overall"></div>
</header>

<div class="wrap">
  <div id="summary-note" class="banner note" style="display:none"></div>
  <div class="kpi-grid" id="kpi-grid"></div>

  <div class="tabs">
    <button class="tab-btn active" data-tab="arch">1. Architecture &amp; Proof Coverage</button>
    <button class="tab-btn" data-tab="traces">2. Counterexample &amp; Mutation Stepper</button>
    <button class="tab-btn" data-tab="matrix">3. Anti-Vacuity, SMT &amp; TLC Matrix</button>
    <button class="tab-btn" data-tab="fidelity">4. Assumptions &amp; Traceability</button>
  </div>

  <section id="tab-arch" class="tab-panel active">
    <div class="legend">
      <span><i class="dot" style="background:var(--green)"></i>Tri-Verified</span>
      <span><i class="dot" style="background:var(--yellow)"></i>Partial / Proof Blind Spot</span>
      <span><i class="dot" style="background:var(--orange)"></i>Model-Code Drift</span>
      <span><i class="dot" style="background:var(--red)"></i>Broken / Violation</span>
      <span><i class="dot" style="background:var(--gray)"></i>Exempt / Leaf</span>
    </div>
    <div id="dag-viol-banner"></div>
    <div class="arch-layout">
      <div class="layer-stack" id="layer-stack"></div>
      <aside class="inspector" id="node-inspector">
        <h3>Module Inspector</h3>
        <div style="color:var(--muted);font-size:12.5px">Click any module card on the left to inspect its DAG boundary rules, bound SMT theorems, TLA+ models, outgoing/incoming edges, and source anchors.</div>
      </aside>
    </div>
  </section>

  <section id="tab-traces" class="tab-panel">
    <div class="trace-controls">
      <label for="trace-select">Trace:</label>
      <select id="trace-select"></select>
      <button class="ctrl" id="btn-prev">&larr; Prev</button>
      <button class="ctrl" id="btn-next">Next &rarr;</button>
      <label style="font-size:12.5px;color:var(--muted);margin-left:auto">
        <input type="checkbox" id="chk-diff-only" /> Show only changed variables
      </label>
    </div>
    <div id="trace-meta"></div>
    <div class="timeline" id="trace-timeline"></div>
    <div class="swimlane" id="trace-lanes"></div>
    <div id="trace-state-table"></div>
  </section>

  <section id="tab-matrix" class="tab-panel">
    <h3>Pillar 1 — Structural DAG Violations</h3>
    <div id="tbl-dag"></div>
    <h3>Pillar 2 — Z3 SMT Invariant Proofs (Vacuity &amp; Anchors)</h3>
    <div id="tbl-smt"></div>
    <h3>Pillar 3 — TLA+ / TLC Models &amp; Paired Mutation Kills</h3>
    <div id="tbl-tla"></div>
  </section>

  <section id="tab-fidelity" class="tab-panel">
    <div id="fidelity-gap-banner"></div>
    <h3>Modeling Assumption Ledger (Code / Contract Backing)</h3>
    <div id="tbl-assumptions"></div>
    <h3>Action-to-Code Traceability (TLA+ Actions &amp; Atomicity Boundaries)</h3>
    <div id="tbl-action-anchors"></div>
    <h3>Reachability Witnesses &amp; Counterexample Plausibility Audit</h3>
    <div id="tbl-fidelity-checks"></div>
  </section>
</div>

<script>
const BUNDLE = __BUNDLE_JSON__;

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function statusBadge(st) {
  const s = String(st || "").toUpperCase();
  if (["VERIFIED", "PASS", "PROVED", "OK", "KILLED", "BACKED", "CONTRACT", "REACHABLE"].includes(s)) return `<span class="badge b-ok">${esc(s)}</span>`;
  if (["PARTIAL", "WARN", "UNMAPPED"].includes(s)) return `<span class="badge b-warn">${esc(s)}</span>`;
  if (["DRIFT"].includes(s)) return `<span class="badge b-drift">${esc(s)}</span>`;
  if (["BROKEN", "FAIL", "COUNTEREXAMPLE", "SURVIVED", "VACUOUS", "UNBACKED", "UNREACHABLE", "UNVERIFIED", "MISSING", "MISMATCH", "NO TRACE"].includes(s)) return `<span class="badge b-bad">${esc(s)}</span>`;
  return `<span class="badge b-muted">${esc(s || "EXEMPT")}</span>`;
}

function initHeaderAndKpis() {
  const c = BUNDLE.computed;
  document.getElementById("hdr-title").textContent = `Tri-Pillar Audit — ${BUNDLE.project}`;
  document.getElementById("hdr-meta").textContent =
    [BUNDLE.git_ref, BUNDLE.generated_at].filter(Boolean).join("  |  ");

  document.getElementById("hdr-overall").innerHTML = c.gate_passed
    ? '<span class="badge b-ok">GATE PASSED</span>'
    : '<span class="badge b-bad">ATTENTION REQUIRED</span>';

  if (BUNDLE.summary_notes) {
    const n = document.getElementById("summary-note");
    n.style.display = "block";
    n.textContent = BUNDLE.summary_notes;
  }

  const missingAssumptions = c.tla_total > 0 && c.assumptions_total === 0;
  const kpis = [
    { label: "DAG Violations", val: c.dag_violations, cls: c.dag_violations === 0 ? "ok" : "bad" },
    { label: "SMT Proved (Vacuity)", val: `${c.smt_proved}/${c.smt_total} (${c.smt_vacuity})`, cls: c.smt_proved === c.smt_total && c.smt_vacuity === c.smt_total ? "ok" : "bad" },
    { label: "TLA+ Models Passed", val: `${c.tla_pass}/${c.tla_total}`, cls: c.tla_pass === c.tla_total ? "ok" : "bad" },
    { label: "Distinct States Explored", val: c.tla_distinct_states.toLocaleString(), cls: "ok" },
    { label: "Mutation (_Buggy) Kills", val: `${c.mut_killed}/${c.mut_total}`, cls: (c.tla_total === 0 || (c.mut_total > 0 && c.mut_killed === c.mut_total)) ? "ok" : "bad" },
    { label: "Unbacked Assumptions", val: missingAssumptions ? "MISSING" : `${c.assumptions_unbacked}/${c.assumptions_total}`, cls: (!missingAssumptions && c.assumptions_unbacked === 0) ? "ok" : "bad" },
    { label: "Fidelity Gaps", val: c.fidelity_gaps, cls: c.fidelity_gaps === 0 ? "ok" : "bad" },
    { label: "Dead Actions / Drift", val: `${c.dead_actions} / ${c.drift_count}`, cls: c.dead_actions === 0 && c.drift_count === 0 ? "ok" : "bad" },
    { label: "Proof Blind Spots", val: c.blind_spots, cls: c.blind_spots === 0 ? "ok" : "warn" }
  ];
  document.getElementById("kpi-grid").innerHTML = kpis.map(k =>
    `<div class="kpi ${k.cls}"><div class="label">${esc(k.label)}</div><div class="val">${esc(k.val)}</div></div>`
  ).join("");
}

function renderArchitecture() {
  if (BUNDLE.dag_violations.length > 0) {
    document.getElementById("dag-viol-banner").innerHTML =
      `<div class="banner err"><strong>${BUNDLE.dag_violations.length} structural DAG violation(s) detected.</strong> Check the Matrix tab for exact file:line locations.</div>`;
  }
  const layers = [...BUNDLE.layers].sort((a, b) => (b.order ?? 0) - (a.order ?? 0));
  const stack = document.getElementById("layer-stack");
  stack.innerHTML = layers.map(layer => {
    const nodes = BUNDLE.nodes.filter(n => n.layer === layer.id);
    return `
      <div class="layer-box">
        <div class="layer-title">
          <span>${esc(layer.name || layer.id)}</span>
          <span>${nodes.length} module(s)</span>
        </div>
        <div class="node-grid">
          ${nodes.map(n => `
            <div class="node-card st-${esc(n.status || 'exempt')}" data-node="${esc(n.id)}">
              <div class="node-name">${esc(n.label || n.id)}</div>
              <div class="node-sub">${esc([n.repo, n.sublayer].filter(Boolean).join(" · "))}</div>
              <div class="pill-row">
                ${(n.smt_ids || []).length ? `<span class="pill">SMT:${n.smt_ids.length}</span>` : ""}
                ${(n.tla_ids || []).length ? `<span class="pill">TLA:${n.tla_ids.length}</span>` : ""}
                ${(n.anchors || []).length ? `<span class="pill">Anchors:${n.anchors.length}</span>` : ""}
              </div>
            </div>
          `).join("")}
        </div>
      </div>`;
  }).join("");

  stack.querySelectorAll(".node-card").forEach(el => {
    el.addEventListener("click", () => {
      stack.querySelectorAll(".node-card").forEach(c => c.classList.remove("selected"));
      el.classList.add("selected");
      showInspector(el.dataset.node);
    });
  });
  if (BUNDLE.nodes.length > 0) {
    const first = stack.querySelector(".node-card");
    if (first) first.click();
  }
}

function showInspector(nodeId) {
  const n = BUNDLE.nodes.find(x => x.id === nodeId);
  if (!n) return;
  const smts = BUNDLE.smt_proofs.filter(p => (n.smt_ids || []).includes(p.id) || (p.nodes || []).includes(nodeId));
  const tlas = BUNDLE.tla_models.filter(m => (n.tla_ids || []).includes(m.id) || (m.nodes || []).includes(nodeId));
  const modelIds = new Set(tlas.map(m => m.id));
  const assumptions = (BUNDLE.assumptions || []).filter(a => modelIds.has(a.model_id) || a.node_id === nodeId);
  const outEdges = BUNDLE.edges.filter(e => e.from === nodeId);
  const inEdges = BUNDLE.edges.filter(e => e.to === nodeId);

  document.getElementById("node-inspector").innerHTML = `
    <h3>${esc(n.label || n.id)} ${statusBadge(n.status)}</h3>
    <div class="meta">${esc([n.repo, n.layer, n.sublayer].filter(Boolean).join(" / "))}</div>
    ${(n.paths || []).length ? `<h4>Paths</h4><ul>${n.paths.map(p => `<li><code>${esc(p)}</code></li>`).join("")}</ul>` : ""}
    ${(n.dag_rules || []).length ? `<h4>Boundary Rules</h4><ul>${n.dag_rules.map(r => `<li>${esc(r)}</li>`).join("")}</ul>` : ""}
    <h4>SMT Theorems (${smts.length})</h4>
    ${smts.length ? `<ul>${smts.map(p => `<li><code>${esc(p.id)}</code> ${esc(p.name)} ${statusBadge(p.status)}</li>`).join("")}</ul>` : '<div class="meta">None bound</div>'}
    <h4>TLA+ Models (${tlas.length})</h4>
    ${tlas.length ? `<ul>${tlas.map(m => `<li><code>${esc(m.id)}</code> (${Number(m.distinct_states || 0).toLocaleString()} states) ${statusBadge(m.status)}</li>`).join("")}</ul>` : '<div class="meta">None bound</div>'}
    <h4>Model Assumptions (${assumptions.length})</h4>
    ${assumptions.length ? `<ul>${assumptions.map(a => `<li><code>${esc(a.id)}</code> ${esc(a.statement)} ${statusBadge(a.status)}</li>`).join("")}</ul>` : '<div class="meta">None registered</div>'}
    <h4>Source Anchors (${(n.anchors || []).length})</h4>
    ${(n.anchors || []).length ? `<ul>${n.anchors.map(a => `<li><code>${esc(a.symbol)}</code> = <code>${esc(a.value)}</code> @ <code>${esc(a.file)}</code> ${statusBadge(a.status || "ok")}</li>`).join("")}</ul>` : '<div class="meta">None registered</div>'}
    <h4>Edges (Out ${outEdges.length} / In ${inEdges.length})</h4>
    <ul>
      ${outEdges.map(e => `<li>&rarr; <code>${esc(e.to)}</code> ${e.kind === "forbidden" ? statusBadge("BROKEN") : ""} <span class="meta">${esc(e.evidence || "")}</span></li>`).join("")}
      ${inEdges.map(e => `<li>&larr; <code>${esc(e.from)}</code> <span class="meta">${esc(e.evidence || "")}</span></li>`).join("")}
    </ul>
  `;
}

let activeTraceIdx = 0;
let activeStepIdx = 0;

function initTraces() {
  const traces = BUNDLE.computed.traces || [];
  const sel = document.getElementById("trace-select");
  if (!traces.length) {
    sel.innerHTML = "<option>No counterexample or mutation traces included</option>";
    document.getElementById("trace-state-table").innerHTML =
      '<div class="banner note">Add <code>trace_steps</code> or <code>raw_tlc_output</code> to any TLA+ model or <code>_Buggy</code> mutation in <code>audit-bundle.json</code> to enable interactive swimlane stepping.</div>';
    return;
  }
  sel.innerHTML = traces.map((t, i) => `<option value="${i}">${esc(t.title)}</option>`).join("");
  sel.addEventListener("change", () => {
    activeTraceIdx = Number(sel.value);
    activeStepIdx = 0;
    renderTraceStep();
  });
  document.getElementById("btn-prev").addEventListener("click", () => {
    if (activeStepIdx > 0) { activeStepIdx--; renderTraceStep(); }
  });
  document.getElementById("btn-next").addEventListener("click", () => {
    const t = traces[activeTraceIdx];
    if (t && activeStepIdx < t.steps.length - 1) { activeStepIdx++; renderTraceStep(); }
  });
  document.getElementById("chk-diff-only").addEventListener("change", renderTraceStep);
  renderTraceStep();
}

function renderTraceStep() {
  const traces = BUNDLE.computed.traces || [];
  const t = traces[activeTraceIdx];
  if (!t || !t.steps.length) return;
  const step = t.steps[activeStepIdx];
  const prev = activeStepIdx > 0 ? t.steps[activeStepIdx - 1] : null;
  const isLast = activeStepIdx === t.steps.length - 1;
  const diffOnly = document.getElementById("chk-diff-only").checked;

  const plausHtml = t.kind.startsWith("mutation_")
    ? (t.plausibility_checked === true
      ? ' &middot; <span class="badge b-ok">PLAUSIBILITY VERIFIED</span>'
      : ' &middot; <span class="badge b-bad">PLAUSIBILITY UNVERIFIED</span>')
    : "";

  document.getElementById("trace-meta").innerHTML = `
    <div class="banner ${isLast && t.violated_invariant ? 'err' : 'note'}">
      <strong>${esc(t.model_id)}</strong> &middot; Config: <code>${esc(t.config)}</code>
      &middot; Toggle: <code>${esc(t.toggle)}</code>
      ${t.violated_invariant ? ` &middot; Violated Invariant: <code>${esc(t.violated_invariant)}</code>` : ""}${plausHtml}
      ${isLast && t.violated_invariant ? " <strong>(INVARIANT VIOLATED AT THIS STEP)</strong>" : ""}
    </div>`;

  document.getElementById("trace-timeline").innerHTML = t.steps.map((s, i) => `
    <div class="step-pill ${i === activeStepIdx ? 'active' : ''} ${i === t.steps.length - 1 && t.violated_invariant ? 'violated' : ''}" data-idx="${i}">
      #${esc(s.step)}: ${esc(s.actor || s.action)}
    </div>`).join("");
  document.querySelectorAll(".step-pill").forEach(el => {
    el.addEventListener("click", () => { activeStepIdx = Number(el.dataset.idx); renderTraceStep(); });
  });

  const actors = [...new Set(t.steps.map(s => s.actor || "System"))];
  document.getElementById("trace-lanes").innerHTML = actors.map(a => `
    <div class="lane-card ${a === (step.actor || 'System') ? 'active-lane' : ''}">
      <div class="meta">ACTOR / LANE</div>
      <div><strong>${esc(a)}</strong></div>
      <div class="meta">${a === (step.actor || 'System') ? esc(step.action) : "idle"}</div>
    </div>`).join("");

  const keys = Object.keys(step.state || {});
  const rows = keys.filter(k => !diffOnly || !prev || prev.state[k] !== step.state[k]).map(k => {
    const changed = prev && prev.state[k] !== step.state[k];
    return `<tr class="${changed ? 'diff-changed' : ''}">
      <td><code>${esc(k)}</code></td>
      <td>${changed ? `<span class="old-val"><code>${esc(prev.state[k])}</code></span><span class="new-val"><code>${esc(step.state[k])}</code></span>` : `<code>${esc(step.state[k])}</code>`}</td>
      <td>${changed ? '<span class="badge b-warn">CHANGED</span>' : '<span class="badge b-muted">SAME</span>'}</td>
    </tr>`;
  });

  document.getElementById("trace-state-table").innerHTML = `
    <table>
      <thead><tr><th>State Variable</th><th>Value at Step #${esc(step.step)} (${esc(step.action)})</th><th>Delta</th></tr></thead>
      <tbody>${rows.join("") || '<tr><td colspan="3" class="meta">No state changes at this step.</td></tr>'}</tbody>
    </table>`;
}

function renderMatrices() {
  document.getElementById("tbl-dag").innerHTML = BUNDLE.dag_violations.length
    ? `<table><thead><tr><th>Rule</th><th>Edge</th><th>Location</th><th>Detail</th></tr></thead><tbody>${
        BUNDLE.dag_violations.map(v => `<tr><td><code>${esc(v.rule)}</code></td><td><code>${esc(v.from)} &rarr; ${esc(v.to)}</code></td><td><code>${esc(v.file)}</code></td><td>${esc(v.detail)}</td></tr>`).join("")
      }</tbody></table>`
    : '<div class="banner note">0 structural DAG violations detected.</div>';

  document.getElementById("tbl-smt").innerHTML = `<table>
    <thead><tr><th>ID</th><th>Theorem</th><th>Logic</th><th>Status</th><th>Vacuity / SAT Witness</th><th>Source Anchors</th></tr></thead>
    <tbody>${BUNDLE.smt_proofs.map(p => `<tr>
      <td><code>${esc(p.id)}</code></td>
      <td><strong>${esc(p.name)}</strong><div class="meta">${esc(p.summary || "")}</div></td>
      <td><code>${esc(p.logic || "QF_BV")}</code></td>
      <td>${statusBadge(p.status)}</td>
      <td>${p.vacuity_checked && String(p.sat_witness || "").trim() ? statusBadge("OK") : statusBadge("MISSING")}<div class="meta">${esc(p.sat_witness || "(missing SAT witness)")}</div></td>
      <td>${(p.anchors || []).filter(a => String(a).trim()).length ? (p.anchors || []).map(a => `<div><code>${esc(a)}</code></div>`).join("") : statusBadge("MISSING")}</td>
    </tr>`).join("")}</tbody></table>`;

  document.getElementById("tbl-tla").innerHTML = `<table>
    <thead><tr><th>Model</th><th>Status</th><th>States (Gen / Distinct / Diam)</th><th>Dead Actions</th><th>Paired _Buggy Mutations</th></tr></thead>
    <tbody>${BUNDLE.tla_models.map(m => `<tr>
      <td><strong>${esc(m.id)}</strong><div class="meta">${esc(m.spec || "")}</div></td>
      <td>${statusBadge(m.status)}</td>
      <td><code>${Number(m.generated_states || 0).toLocaleString()} / ${Number(m.distinct_states || 0).toLocaleString()} / d=${esc(m.diameter ?? "-")}</code></td>
      <td>${m.coverage_checked !== true ? statusBadge("UNVERIFIED") : ((m.dead_actions || []).length ? statusBadge("WARN") + " " + esc(m.dead_actions.join(", ")) : statusBadge("OK"))}</td>
      <td>${(m.mutations || []).length ? m.mutations.map(mut => {
        const badge = mut._effective_killed
          ? statusBadge("KILLED")
          : (!mut.killed ? statusBadge("SURVIVED") : (!mut._inv_match ? statusBadge("MISMATCH") : statusBadge("NO TRACE")));
        return `<div style="margin-bottom:4px"><code>${esc(mut.config)}</code> (${esc(mut.toggle || "")}) &rarr; ${badge} <code>${esc(mut.actual_invariant || mut.expected_invariant || "")}</code></div>`;
      }).join("") : statusBadge("MISSING")}</td>
    </tr>`).join("")}</tbody></table>`;
}

function renderFidelity() {
  const gaps = BUNDLE.computed.fidelity_gap_details || [];
  document.getElementById("fidelity-gap-banner").innerHTML = gaps.length
    ? `<div class="banner err"><strong>${gaps.length} strict modeling fidelity gap(s) blocking GATE PASSED:</strong><ul style="margin:6px 0 0;padding-left:18px">${gaps.map(g => `<li><code>${esc(g)}</code></li>`).join("")}</ul></div>`
    : '<div class="banner note">All TLA+ models satisfy strict fidelity requirements (assumptions backed, actions anchored, milestones reachable, _Buggy plausibility verified).</div>';

  const assumptions = BUNDLE.assumptions || [];
  document.getElementById("tbl-assumptions").innerHTML = assumptions.length
    ? `<table>
        <thead><tr><th>ID</th><th>Model</th><th>Category</th><th>Assumption Statement</th><th>Code / Contract Evidence</th><th>Status</th></tr></thead>
        <tbody>${assumptions.map(a => {
          const ev = String(a.evidence || "").trim();
          const st = ev ? (a.status || "unbacked") : "unbacked";
          return `<tr>
            <td><code>${esc(a.id)}</code></td>
            <td><code>${esc(a.model_id || "-")}</code></td>
            <td><code>${esc(a.category || "environment")}</code></td>
            <td>${esc(a.statement)}</td>
            <td>${ev ? `<code>${esc(ev)}</code>` : '<span class="meta">(missing evidence)</span>'}</td>
            <td>${statusBadge(st)}</td>
          </tr>`;
        }).join("")}</tbody></table>`
    : '<div class="banner err"><strong>Missing Assumption Ledger:</strong> every TLA+ model requires explicit code/contract-backed entries in <code>assumptions</code>.</div>';

  const anchorRows = [];
  for (const m of BUNDLE.tla_models || []) {
    for (const aa of m.action_anchors || []) {
      anchorRows.push({ model: m.id, ...aa });
    }
  }
  document.getElementById("tbl-action-anchors").innerHTML = anchorRows.length
    ? `<table>
        <thead><tr><th>Model</th><th>TLA+ Action / Var</th><th>Source Span</th><th>Atomicity / Split Note</th><th>Status</th></tr></thead>
        <tbody>${anchorRows.map(r => {
          const hasFile = Boolean(String(r.file || "").trim());
          const hasNote = Boolean(String(r.atomicity_note || "").trim());
          const st = (hasFile && hasNote) ? (r.status || "ok") : "missing";
          return `<tr>
          <td><code>${esc(r.model)}</code></td>
          <td><code>${esc(r.action)}</code></td>
          <td>${hasFile ? `<code>${esc(r.file)}</code>` : '<span class="meta">(missing file:line)</span>'}</td>
          <td>${hasNote ? esc(r.atomicity_note) : '<span class="meta">(missing atomicity note)</span>'}</td>
          <td>${statusBadge(st)}</td>
        </tr>`;
        }).join("")}</tbody></table>`
    : '<div class="banner err"><strong>Missing Action-to-Code Traceability:</strong> populate <code>tla_models[].action_anchors</code> for every modeled transition.</div>';

  const fidelityRows = (BUNDLE.tla_models || []).map(m => {
    const wits = m.reachability_witnesses || [];
    const witHtml = wits.length
      ? wits.map(w => `<div><code>${esc(w.milestone)}</code> ${w.reachable ? statusBadge("REACHABLE") : statusBadge("UNREACHABLE")} ${w.steps ? `<span class="meta">(${esc(w.steps)} steps)</span>` : ""}</div>`).join("")
      : statusBadge("MISSING");
    const muts = m.mutations || [];
    const plausHtml = muts.length
      ? muts.map(mut => {
          const badge = mut.plausibility_checked === true
            ? statusBadge("VERIFIED")
            : statusBadge("UNVERIFIED");
          return `<div><code>${esc(mut.config)}</code> ${badge}</div>`;
        }).join("")
      : statusBadge("MISSING");
    return `<tr><td><strong>${esc(m.id)}</strong></td><td>${witHtml}</td><td>${plausHtml}</td></tr>`;
  });

  document.getElementById("tbl-fidelity-checks").innerHTML = fidelityRows.length
    ? `<table>
        <thead><tr><th>Model</th><th>Reachability Witnesses</th><th>_Buggy Counterexample Plausibility</th></tr></thead>
        <tbody>${fidelityRows.join("")}</tbody></table>`
    : '<div class="banner note">No TLA+ models in bundle.</div>';
}

document.querySelectorAll(".tab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

initHeaderAndKpis();
renderArchitecture();
initTraces();
renderMatrices();
renderFidelity();
</script>
</body>
</html>
"""


def render_html(
    bundle: dict[str, Any],
    repo_roots: list[str] | None = None,
    reject_abs_paths: bool = False,
    redact_prefixes: list[str] | None = None,
) -> str:
    norm = normalize_bundle(
        bundle,
        repo_roots=repo_roots,
        reject_abs_paths=reject_abs_paths,
        redact_prefixes=redact_prefixes,
    )
    title = html.escape(str(norm.get("project", "Audit Report")))
    payload = safe_json_for_script(norm)
    return HTML_TEMPLATE.replace("__TITLE__", title).replace("__BUNDLE_JSON__", payload)


def main() -> int:
    parser = argparse.ArgumentParser(description="Render a tri-pillar audit HTML report.")
    parser.add_argument("--input", required=True, help="Path to audit-bundle.json")
    parser.add_argument("--output", required=True, help="Path to output HTML file")
    parser.add_argument(
        "--repo-root",
        action="append",
        default=[],
        help="Verify source file:line anchors against real repo root(s) (format: PATH or NAME=PATH).",
    )
    parser.add_argument(
        "--reject-abs-paths",
        action="store_true",
        help="Fail Gate=ATTENTION if any local absolute filesystem path appears in the bundle.",
    )
    parser.add_argument(
        "--redact-prefix",
        action="append",
        default=[],
        help="Strip specified local path prefix(es) from all bundle strings before validation and rendering.",
    )
    parser.add_argument(
        "--allow-fail",
        action="store_true",
        help="Return exit code 0 even when Gate=ATTENTION (still renders HTML).",
    )
    args = parser.parse_args()

    in_path = Path(args.input)
    out_path = Path(args.output)
    data = json.loads(in_path.read_text(encoding="utf-8"))
    html_out = render_html(
        data,
        repo_roots=args.repo_root,
        reject_abs_paths=args.reject_abs_paths,
        redact_prefixes=args.redact_prefix,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_out, encoding="utf-8")

    c = data["computed"]
    gate_str = "PASSED" if c["gate_passed"] else "ATTENTION"
    print(
        f"Rendered {out_path} | Gate={gate_str} | "
        f"DAG violations={c['dag_violations']} | "
        f"Broken nodes={c['broken_nodes']} | "
        f"SMT={c['smt_proved']}/{c['smt_total']} (vacuity={c['smt_vacuity']}) | "
        f"TLC={c['tla_pass']}/{c['tla_total']} ({c['tla_distinct_states']:,} distinct states) | "
        f"Mutations killed={c['mut_killed']}/{c['mut_total']} | "
        f"Unbacked assumptions={c['assumptions_unbacked']}/{c['assumptions_total']} | "
        f"Fidelity gaps={c['fidelity_gaps']} | AbsPathLeaks={c['abs_path_leaks']} | "
        f"Dead actions={c['dead_actions']} | Drift={c['drift_count']} | Blind spots={c['blind_spots']}"
    )
    if not c["gate_passed"] and not args.allow_fail:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

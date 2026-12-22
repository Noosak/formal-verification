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

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _tla_lint import find_orphan_buggy_cfgs  # noqa: E402
from audit_report_template import HTML_TEMPLATE, safe_json_for_script  # noqa: E402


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
    re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]%3[Aa](?:%5[Cc]|%2[Ff])[^\s\"'<>|]+"),
)
ANCHOR_LOC_RE = re.compile(
    r"^(?P<path>[^:\s][^:]*?)(?::(?P<start>\d+)(?:(?:\.\.|-)(?P<end>\d+))?)?$"
)
HANDOFF_REQUIRED_CATEGORIES = {"atomicity", "abstraction"}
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


def _extract_anchor(entry: Any) -> tuple[str, str | None]:
    if isinstance(entry, dict):
        ref = str(entry.get("file") or entry.get("path") or "").strip()
        line = entry.get("line")
        if ref and line is not None and not re.search(r":\d+(?:(?:\.\.|-)\d+)?(?:#.*)?$", ref):
            ref = f"{ref}:{str(line).strip()}"
        sym = entry.get("symbol") or entry.get("match")
        return ref, (str(sym).strip() if sym is not None and str(sym).strip() else None)
    return str(entry).strip(), None


def _check_anchor_syntax(anchor_text: str, require_line: bool = True) -> tuple[str, int | None, int | None, str | None] | str:
    cleaned = anchor_text.strip()
    if not cleaned:
        return "empty anchor"
    loc_part, sep, frag_raw = cleaned.partition("#")
    frag = frag_raw.strip() or None
    if sep and frag is None:
        return f"empty #symbol/match fragment in '{cleaned}'"
    m = ANCHOR_LOC_RE.match(loc_part.strip())
    if not m:
        return f"malformed anchor syntax '{cleaned}' (expected path:line[#symbol] or path:start..end)"
    rel_path = m.group("path").replace("\\", "/").lstrip("./")
    start = int(m.group("start")) if m.group("start") else None
    end = int(m.group("end")) if m.group("end") else start
    if require_line and start is None:
        return f"anchor '{cleaned}' missing required :line span"
    return rel_path, start, end, frag


def _verify_single_anchor(
    anchor_text: str,
    default_root: Path | None,
    named_roots: dict[str, Path],
    symbol: str | None = None,
    require_line: bool = True,
) -> str | None:
    """Verify a `path:start[..end][#symbol]` anchor exists and line bounds/symbol match."""
    parsed = _check_anchor_syntax(anchor_text, require_line=require_line)
    if isinstance(parsed, str):
        return parsed
    rel_path, start, end, frag = parsed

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
        win = "\n".join(ln.strip() for ln in lines[max(0, start - 4) : min(len(lines), (end or start) + 3)])
        for tok in (frag, symbol):
            needle = (tok or "").strip()
            if needle and needle not in win:
                return f"symbol '{needle}' not found near {rel_path}:{start}..{end}"
    return None


def verify_source_anchors(bundle: dict[str, Any], raw_roots: list[str]) -> tuple[list[str], int]:
    """Verify source anchors against real files (or syntax when unrooted) and flag drift."""
    issues: list[str] = []
    smt_drift = 0
    has_roots = bool(raw_roots)
    default_root, named_roots = _parse_repo_roots(raw_roots) if has_roots else (None, {})

    def _validate(ref: str, symbol: str | None = None, require_line: bool = True) -> str | None:
        if has_roots:
            return _verify_single_anchor(ref, default_root, named_roots, symbol=symbol, require_line=require_line)
        parsed = _check_anchor_syntax(ref, require_line=require_line)
        return parsed if isinstance(parsed, str) else None

    for n in bundle.get("nodes", []):
        nid = n.get("id", "<unnamed-node>")
        for a in n.get("anchors") or []:
            fref, sym = _extract_anchor(a)
            if not fref:
                continue
            err = _validate(fref, symbol=sym, require_line=True)
            if err:
                a["status"] = "drift"
                issues.append(f"node '{nid}' anchor '{sym or fref}': {err}")
    for p in bundle.get("smt_proofs", []):
        pid = p.get("id", "<unnamed-smt>")
        for raw_ref in p.get("anchors") or []:
            fref, sym = _extract_anchor(raw_ref)
            if not fref:
                continue
            err = _validate(fref, symbol=sym, require_line=True)
            if err:
                smt_drift += 1
                issues.append(f"SMT {pid}: {err}")
    for m in bundle.get("tla_models", []):
        mid = m.get("id", "<unnamed>")
        for aa in m.get("action_anchors") or []:
            fref, sym = _extract_anchor(aa)
            if not fref:
                continue
            err = _validate(fref, symbol=sym, require_line=True)
            if err:
                aa["status"] = "drift"
                issues.append(f"TLA+ {mid} action '{aa.get('action', '?')}': {err}")
    for a in bundle.get("assumptions", []):
        if str(a.get("status", "")).lower() != "backed":
            continue
        raw_ev = a.get("evidence", "")
        if isinstance(raw_ev, dict):
            fref, sym = _extract_anchor(raw_ev)
            err = _validate(fref, symbol=sym, require_line=True) if fref else "empty evidence anchor"
        else:
            ev = str(raw_ev).strip()
            first_ref = ev.split(",", 1)[0].strip() if ev and (":" in ev or "/" in ev or "\\" in ev) else ""
            if first_ref and "#" not in first_ref:
                first_ref = first_ref.split(" ", 1)[0].strip()
            err = (
                _validate(first_ref, require_line=True)
                if re.search(r"\.[A-Za-z0-9_]+(?::\d+(?:(?:\.\.|-)\d+)?)?(?:#.*)?$", first_ref)
                else None
            )
        if err:
            a["status"] = "drift"
            issues.append(f"assumption {a.get('id', '?')}: {err}")
    return issues, smt_drift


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

    anchor_verify_issues, smt_anchors_drift = verify_source_anchors(bundle, repo_roots or [])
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
        1 for n in bundle["nodes"] for a in n.get("anchors", [])
        if a.get("status") not in (None, "ok") or not _extract_anchor(a)[0]
    )
    drift_nodes_only = sum(
        1 for n in bundle["nodes"] if n.get("status") == "drift"
        and not any(a.get("status") not in (None, "ok") or not _extract_anchor(a)[0] for a in n.get("anchors", []))
    )
    action_anchors_total = sum(len(m.get("action_anchors", [])) for m in bundle["tla_models"])
    action_anchors_drift = sum(
        1 for m in bundle["tla_models"] for aa in m.get("action_anchors", [])
        if aa.get("status") not in (None, "ok") or not _extract_anchor(aa)[0] or not str(aa.get("atomicity_note", "")).strip()
    )
    assumptions_total = len(bundle["assumptions"])
    assumptions_drift = sum(1 for a in bundle["assumptions"] if str(a.get("status", "")).lower() == "drift")
    assumptions_unbacked = sum(
        1 for a in bundle["assumptions"]
        if str(a.get("status", "")).lower() not in ("backed", "contract", "ok", "drift")
        or (str(a.get("status", "")).lower() != "drift" and not str(a.get("evidence", "")).strip())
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
        anchors = [a for a in (p.get("anchors") or []) if _extract_anchor(a)[0]]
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
            if not _extract_anchor(a)[0]:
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
        aid = a.get("id", "?")
        amid = a.get("model_id")
        if amid and amid not in model_id_set:
            fidelity_gap_details.append(
                f"assumption {aid}: references unknown model_id '{amid}'"
            )
        cat = str(a.get("category", "")).strip().lower()
        if cat in HANDOFF_REQUIRED_CATEGORIES and not str(a.get("handoff", "")).strip():
            fidelity_gap_details.append(
                f"assumption {aid}: missing lower-level verifier handoff for '{cat}' assumption"
            )

    _def_root, _named_roots = _parse_repo_roots(repo_roots) if repo_roots else (None, {})
    _spec_roots = ([_def_root] if _def_root else []) + [r for r in _named_roots.values() if r != _def_root]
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
                if not _extract_anchor(aa)[0] or not str(aa.get("atomicity_note", "")).strip():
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
                        f"{mid} / {cfg}: expected_invariant '{mut.get('expected_invariant', '')}'"
                        f" != actual_invariant '{mut.get('actual_invariant', '')}'"
                    )
                if not mut.get("_has_trace"):
                    fidelity_gap_details.append(
                        f"{mid} / {cfg}: missing counterexample trace (trace_steps or raw_tlc_output)"
                    )
                if mut.get("plausibility_checked") is not True:
                    fidelity_gap_details.append(
                        f"{mid} / {cfg}: plausibility_checked is not true"
                    )
        if m.get("spec") and repo_roots:
            sp = str(m["spec"]).replace("\\", "/").lstrip("./")
            sp_named = (
                _named_roots[sp.split("/", 1)[0]] / sp.split("/", 1)[1]
                if "/" in sp and sp.split("/", 1)[0] in _named_roots
                else None
            )
            cands = ([sp_named] if sp_named else []) + [r / sp for r in _spec_roots]
            spec_on_disk = next((c for c in cands if c and c.is_file()), None)
            if spec_on_disk:
                for ocfg in find_orphan_buggy_cfgs(spec_on_disk, [mut.get("config", "") for mut in muts]):
                    fidelity_gap_details.append(f"{mid}: unexecuted orphan _Buggy config on disk '{ocfg}'")

    dag_total_violations = len(bundle["dag_violations"]) + unlisted_forbidden_edges
    drift_count = (
        drift_nodes_only
        + drift_anchors
        + action_anchors_drift
        + assumptions_drift
        + smt_anchors_drift
    )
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
    out_path.write_text(html_out, encoding="utf-8", newline="\n")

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

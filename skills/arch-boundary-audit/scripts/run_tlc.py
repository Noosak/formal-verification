#!/usr/bin/env python3
"""
Cross-platform, zero-dependency SANY + TLC runner and parallel mutation falsifier
for `arch-boundary-audit`.

Works natively on macOS, Linux, and Windows (no shell wrappers required) by
auto-discovering:
  1. Explicit `--jar` or `$TLA2TOOLS_JAR` + `java`
  2. `~/.tla/tla2tools.jar` or `<plugin>/tools/tla2tools.jar` + `java`
  3. Native `tlc` + `sany` executables in `PATH` (or `$TLC_DIR`)
  4. Optional `--cmd-prefix` (e.g. container or remote shell wrapper)

Emits structured `tla_models[]` JSON directly compatible with `render_audit_report.py`.

Usage:
    python3 run_tlc.py \
      --spec examples/TokenLease.tla \
      --config examples/TokenLease.cfg \
      --model-id TokenLease \
      --invariant TypeOK --invariant NoStaleRelease \
      --mutation "examples/TokenLease_Buggy.cfg:EnableGuard = FALSE:NoStaleRelease" \
      --output tla_fragment.json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _tla_lint import (  # noqa: E402
    find_flag_echo_toggles,
    find_noop_buggy_cfgs,
    find_orphan_buggy_cfgs,
    find_tla_defense_toggles,
    find_umbrella_tla_toggles,
    find_unmutated_tla_toggles,
    find_unreferenced_tla_actions as _find_unreferenced_tla_actions,
    strip_tla_comments_and_strings as _strip_tla_comments_and_strings,
)
from collect_tlc_results import (  # noqa: E402
    merge_preserved_plausibility,
    parse_mutation_tlc_log,
    parse_positive_tlc_log,
)
from render_audit_report import redact_bundle_paths  # noqa: E402


@dataclass(frozen=True)
class TlcEngine:
    mode: str  # "java_jar" | "cli" | "prefixed_cli"
    java_exe: str | None = None
    jar_path: str | None = None
    tlc_exe: str | None = None
    sany_exe: str | None = None
    cmd_prefix: tuple[str, ...] = ()

    def describe(self) -> str:
        if self.mode == "java_jar":
            return f"java ({self.java_exe}) -cp {self.jar_path}"
        if self.mode == "prefixed_cli":
            return f"{' '.join(self.cmd_prefix)} {self.tlc_exe}"
        return f"cli ({self.tlc_exe})"


def discover_engine(
    explicit_jar: str | None = None,
    explicit_tlc_dir: str | None = None,
    cmd_prefix: str | None = None,
) -> TlcEngine:
    if cmd_prefix:
        prefix_tokens = tuple(shlex.split(cmd_prefix, posix=(os.name != "nt")))
        tlc_name = f"{explicit_tlc_dir.rstrip('/')}/tlc" if explicit_tlc_dir else "tlc"
        sany_name = f"{explicit_tlc_dir.rstrip('/')}/sany" if explicit_tlc_dir else "sany"
        return TlcEngine(
            mode="prefixed_cli",
            tlc_exe=tlc_name,
            sany_exe=sany_name,
            cmd_prefix=prefix_tokens,
        )

    java_exe = shutil.which("java")
    plugin_tools_jar = SCRIPT_DIR.parent.parent.parent / "tools" / "tla2tools.jar"
    jar_candidates = [
        explicit_jar,
        os.environ.get("TLA2TOOLS_JAR"),
        str(Path.home() / ".tla" / "tla2tools.jar"),
        str(plugin_tools_jar),
    ]
    if java_exe:
        for cand in jar_candidates:
            if cand and Path(cand).is_file():
                return TlcEngine(
                    mode="java_jar",
                    java_exe=java_exe,
                    jar_path=str(Path(cand).resolve()),
                )

    search_dirs: list[Path] = []
    if explicit_tlc_dir:
        search_dirs.append(Path(explicit_tlc_dir))
    env_dir = os.environ.get("TLC_DIR", "").strip()
    if env_dir:
        search_dirs.append(Path(env_dir))

    for d in search_dirs:
        tlc_c = d / ("tlc.cmd" if os.name == "nt" and (d / "tlc.cmd").is_file() else "tlc")
        sany_c = d / ("sany.cmd" if os.name == "nt" and (d / "sany.cmd").is_file() else "sany")
        if tlc_c.is_file() and sany_c.is_file():
            return TlcEngine(mode="cli", tlc_exe=str(tlc_c), sany_exe=str(sany_c))

    tlc_path = shutil.which("tlc")
    sany_path = shutil.which("sany")
    if tlc_path and sany_path:
        return TlcEngine(mode="cli", tlc_exe=tlc_path, sany_exe=sany_path)

    raise RuntimeError(
        "Unable to locate TLA+ toolchain. Install Java 11+ and place tla2tools.jar at "
        "~/.tla/tla2tools.jar (or set TLA2TOOLS_JAR), or add tlc/sany to PATH."
    )


def _run_tool(
    engine: TlcEngine,
    tool: str,  # "sany" | "tlc"
    args: list[str],
    cwd: Path,
    heap_mb: int | None = None,
    timeout_sec: float | None = 300.0,
) -> tuple[int, str]:
    if engine.mode == "java_jar":
        assert engine.java_exe and engine.jar_path
        main_cls = "tla2sany.SANY" if tool == "sany" else "tlc2.TLC"
        cmd = [engine.java_exe, "-XX:+UseParallelGC"]
        if heap_mb and heap_mb > 0:
            cmd.append(f"-Xmx{heap_mb}m")
        cmd.extend(["-cp", engine.jar_path, main_cls, *args])
    else:
        exe = engine.sany_exe if tool == "sany" else engine.tlc_exe
        assert exe
        cmd = [*engine.cmd_prefix, exe, *args]

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec if timeout_sec and timeout_sec > 0 else None,
            check=False,
        )
        return proc.returncode, proc.stdout
    except subprocess.TimeoutExpired as exc:
        partial = exc.stdout if isinstance(exc.stdout, str) else ""
        return 124, f"{partial}\nERROR: {tool} timed out after {timeout_sec}s".strip()


_CFG_PREFIX_RE = re.compile(r"^(?P<cfg>(?:[A-Za-z]:[\\/])?[^:]+):(?P<rest>.+)$")
_INV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _parse_mutation_spec(raw: str) -> tuple[Path, str, str]:
    m = _CFG_PREFIX_RE.match(raw.strip())
    if m and ":" in m.group("rest"):
        toggle, inv = m.group("rest").rsplit(":", 1)
        toggle_s = toggle.strip()
        inv_s = inv.strip()
        if toggle_s and _INV_NAME_RE.match(inv_s):
            return Path(m.group("cfg").strip()), toggle_s, inv_s
    raise ValueError(
        f"invalid --mutation '{raw}', expected 'Config.cfg:ToggleDesc:ExpectedInvariant'"
    )


_CFG_ROOT_DIRECTIVES = {
    "SPECIFICATION", "NEXT", "INIT", "INVARIANT", "INVARIANTS", "PROPERTY",
    "PROPERTIES", "SYMMETRY", "VIEW", "CONSTRAINT", "CONSTRAINTS",
    "ACTION_CONSTRAINT", "ACTION_CONSTRAINTS", "POSTCONDITION", "ALIAS",
}
_CFG_OTHER_DIRECTIVES = {"CONSTANT", "CONSTANTS", "CHECK_DEADLOCK"}


def _parse_cfg_roots(cfg_text: str) -> set[str]:
    cleaned = _strip_tla_comments_and_strings(cfg_text, strip_strings=True)
    roots: set[str] = set()
    mode = "none"
    for line in cleaned.splitlines():
        tokens = re.findall(r"<-|=|[A-Za-z_][A-Za-z0-9_]*", line)
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            upper = tok.upper()
            if upper in _CFG_ROOT_DIRECTIVES:
                mode = "root"
                idx += 1
                continue
            if upper in _CFG_OTHER_DIRECTIVES:
                mode = "const" if upper.startswith("CONSTANT") else "other"
                idx += 1
                continue
            if mode == "root" and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", tok):
                roots.add(tok)
            elif mode == "const" and tok == "<-" and idx + 1 < len(tokens):
                rhs = tokens[idx + 1]
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", rhs):
                    roots.add(rhs)
                idx += 2
                continue
            idx += 1
    return roots


def find_unreferenced_tla_actions(spec_text: str, cfg_text: str) -> list[str]:
    """Return top-level TLA+ action/wrapper operators unreachable from Spec/Next/.cfg roots."""
    return _find_unreferenced_tla_actions(spec_text, cfg_text, _parse_cfg_roots(cfg_text))


__all__ = [
    "find_flag_echo_toggles",
    "find_noop_buggy_cfgs",
    "find_orphan_buggy_cfgs",
    "find_tla_defense_toggles",
    "find_umbrella_tla_toggles",
    "find_unmutated_tla_toggles",
    "find_unreferenced_tla_actions",
]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run SANY + TLC (+coverage) + parallel _Buggy mutations natively."
    )
    parser.add_argument("--spec", required=True, help="Path to .tla specification file")
    parser.add_argument("--config", required=True, help="Path to positive .cfg file")
    parser.add_argument("--model-id", help="Model ID (defaults to spec stem)")
    parser.add_argument(
        "--spec-label",
        help="Relative spec path recorded in JSON (defaults to spec filename)",
    )
    parser.add_argument("--invariant", action="append", default=[], help="Expected safety invariant")
    parser.add_argument("--liveness", action="append", default=[], help="Expected liveness property")
    parser.add_argument("--node", action="append", default=[], help="Bound architecture node ID")
    parser.add_argument(
        "--mutation",
        action="append",
        default=[],
        help="Paired mutation 'Config.cfg:ToggleDesc:ExpectedInvariant' (repeatable)",
    )
    parser.add_argument("--jar", help="Explicit path to tla2tools.jar")
    parser.add_argument("--tlc-dir", help="Explicit directory containing tlc and sany")
    parser.add_argument("--cmd-prefix", help="Optional command prefix before tlc/sany")
    parser.add_argument("--workers", default="auto", help="TLC workers for positive run (default: auto)")
    parser.add_argument("--max-parallel", type=int, default=4, help="Parallel _Buggy mutation workers")
    parser.add_argument("--heap-mb", type=int, default=0, help="Optional JVM -Xmx in MiB (0 = JVM default)")
    parser.add_argument(
        "--timeout-sec",
        type=float,
        default=300.0,
        help="Per-invocation SANY/TLC timeout in seconds (0 disables; default: 300)",
    )
    parser.add_argument("--skip-coverage", action="store_true", help="Omit -coverage 1 on positive run")
    parser.add_argument(
        "--skip-deadlock",
        action="store_true",
        help="Pass -deadlock to TLC on positive runs and non-Deadlock mutations",
    )
    parser.add_argument(
        "--allow-unused-ops",
        action="store_true",
        help="Do not fail when unreferenced TLA+ action operators are omitted from Next/Spec",
    )
    parser.add_argument(
        "--allow-unmutated-toggles",
        action="store_true",
        help="Do not fail when Enable*/Fix*/Enforce*/BUG_* toggles lack a paired mutation .cfg",
    )
    parser.add_argument(
        "--allow-flag-echo",
        action="store_true",
        help="Do not fail when Flag-Echo toggle shortcuts are detected in .tla actions",
    )
    parser.add_argument(
        "--allow-umbrella-toggles",
        action="store_true",
        help="Do not fail when a single toggle gates >=2 actions with fewer distinct mutations",
    )
    parser.add_argument(
        "--allow-orphan-mutations",
        action="store_true",
        help="Do not fail when sibling *_Buggy*.cfg files are omitted from --mutation",
    )
    parser.add_argument(
        "--reset-plausibility",
        action="store_true",
        help="Reset preserved plausibility_checked flags when merging into an existing bundle",
    )
    parser.add_argument("--redact-prefix", action="append", default=[], help="Strip local path prefix(es)")
    parser.add_argument("--output", help="Write tla_models[] JSON entry (or merged bundle) to path")
    parser.add_argument("--merge-into", help="Upsert result into existing audit-bundle.json")
    args = parser.parse_args()

    spec_path = Path(args.spec).resolve()
    cfg_path = Path(args.config).resolve()
    if not spec_path.is_file():
        print(f"ERROR: spec not found: {spec_path}", file=sys.stderr)
        return 1
    if not cfg_path.is_file():
        print(f"ERROR: config not found: {cfg_path}", file=sys.stderr)
        return 1

    try:
        engine = discover_engine(args.jar, args.tlc_dir, args.cmd_prefix)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    timeout_val = args.timeout_sec if args.timeout_sec and args.timeout_sec > 0 else None
    cwd = spec_path.parent
    model_id = args.model_id or spec_path.stem
    print(f"Using TLA+ engine: {engine.describe()}")

    rc_sany, out_sany = _run_tool(engine, "sany", [spec_path.name], cwd=cwd, timeout_sec=timeout_val)
    if rc_sany != 0:
        print(out_sany, file=sys.stderr)
        print(f"ERROR: SANY syntax check failed for {spec_path.name} (exit {rc_sany})", file=sys.stderr)
        return 2

    spec_text = spec_path.read_text(encoding="utf-8", errors="replace")
    cfg_text = cfg_path.read_text(encoding="utf-8", errors="replace")

    mut_specs = [_parse_mutation_spec(m) for m in args.mutation]
    resolved_muts: list[tuple[Path, str, str]] = []
    mut_cfg_texts: list[str] = []
    for m_cfg_raw, toggle, expected_inv in mut_specs:
        m_cfg = m_cfg_raw if m_cfg_raw.is_absolute() else (cwd / m_cfg_raw)
        if not m_cfg.is_file():
            m_cfg = m_cfg_raw.resolve()
        if not m_cfg.is_file():
            print(f"ERROR: mutation config not found: {m_cfg}", file=sys.stderr)
            return 1
        resolved_muts.append((m_cfg, toggle, expected_inv))
        mut_cfg_texts.append(m_cfg.read_text(encoding="utf-8", errors="replace"))

    orphan_cfgs = find_orphan_buggy_cfgs(spec_path, [m_cfg for m_cfg, _, _ in resolved_muts])
    if orphan_cfgs and not args.allow_orphan_mutations:
        print(
            "ERROR: Unexecuted orphan _Buggy config(s) on disk omitted from --mutation: "
            + ", ".join(orphan_cfgs),
            file=sys.stderr,
        )
        return 2
    if orphan_cfgs:
        print(
            "WARNING: PARTIAL / UNVERIFIED orphan _Buggy config(s) allowed via --allow-orphan-mutations: "
            + ", ".join(orphan_cfgs),
            file=sys.stderr,
        )

    noop_cfgs = find_noop_buggy_cfgs(
        cfg_text, [(m_cfg.name, txt) for (m_cfg, _, _), txt in zip(resolved_muts, mut_cfg_texts)]
    )
    if noop_cfgs:
        print(
            "ERROR: No-op _Buggy mutation config(s) identical to positive config: "
            + ", ".join(noop_cfgs),
            file=sys.stderr,
        )
        return 2

    unmutated_toggles = find_unmutated_tla_toggles(spec_text, mut_cfg_texts)
    if unmutated_toggles and not args.allow_unmutated_toggles:
        print(
            "ERROR: TLA+ defense/fault toggle(s) missing 1:1 _Buggy.cfg mutation: "
            + ", ".join(unmutated_toggles),
            file=sys.stderr,
        )
        return 2
    if unmutated_toggles:
        print(
            "WARNING: Unmutated TLA+ defense toggle(s) allowed via --allow-unmutated-toggles: "
            + ", ".join(unmutated_toggles),
            file=sys.stderr,
        )

    flag_echo_findings = find_flag_echo_toggles(spec_text)
    if flag_echo_findings and not args.allow_flag_echo:
        print(
            "ERROR: Flag-Echo toggle shortcut(s) detected in .tla actions: "
            + ", ".join(flag_echo_findings),
            file=sys.stderr,
        )
        return 2
    if flag_echo_findings:
        print(
            "WARNING: Flag-Echo finding(s) allowed via --allow-flag-echo: "
            + ", ".join(flag_echo_findings),
            file=sys.stderr,
        )

    umbrella_toggles = find_umbrella_tla_toggles(spec_text, mut_cfg_texts)
    if umbrella_toggles and not args.allow_umbrella_toggles:
        print(
            "ERROR: 1:N umbrella defense toggle(s) missing per-action _Buggy.cfg mutations: "
            + "; ".join(umbrella_toggles),
            file=sys.stderr,
        )
        return 2
    if umbrella_toggles:
        print(
            "WARNING: Umbrella toggle(s) allowed via --allow-umbrella-toggles: "
            + "; ".join(umbrella_toggles),
            file=sys.stderr,
        )

    unused_actions = find_unreferenced_tla_actions(spec_text, cfg_text)
    if unused_actions and not args.allow_unused_ops:
        print(
            "ERROR: Unreferenced TLA+ action operator(s) omitted from Next/Spec: "
            + ", ".join(unused_actions),
            file=sys.stderr,
        )
        return 2
    if unused_actions:
        print(
            "WARNING: Unreferenced TLA+ action operator(s) allowed via --allow-unused-ops: "
            + ", ".join(unused_actions),
            file=sys.stderr,
        )

    def _rel_cfg(p: Path) -> str:
        try:
            return os.path.relpath(p, cwd).replace("\\", "/")
        except ValueError:
            return str(p)

    use_os_temp = engine.mode != "prefixed_cli"
    meta_parent = None if use_os_temp else str(cwd)
    with tempfile.TemporaryDirectory(prefix=f".tlc-pos-{model_id}-", dir=meta_parent) as tmp_meta:
        meta_arg = str(Path(tmp_meta)) if use_os_temp else Path(tmp_meta).name
        pos_args = ["-cleanup", "-metadir", meta_arg, "-workers", str(args.workers)]
        if args.skip_deadlock:
            pos_args.append("-deadlock")
        if not args.skip_coverage:
            pos_args.extend(["-coverage", "1"])
        pos_args.extend(["-config", _rel_cfg(cfg_path), spec_path.name])
        rc_pos, out_pos = _run_tool(
            engine,
            "tlc",
            pos_args,
            cwd=cwd,
            heap_mb=args.heap_mb or None,
            timeout_sec=timeout_val,
        )

    entry = parse_positive_tlc_log(out_pos)
    entry["id"] = model_id
    entry["spec"] = (args.spec_label or spec_path.name).replace("\\", "/")
    entry["invariants"] = list(args.invariant)
    entry["liveness"] = list(args.liveness)
    entry["nodes"] = list(args.node)
    entry["unused_actions"] = unused_actions
    entry["unmutated_toggles"] = unmutated_toggles
    entry["flag_echo_findings"] = flag_echo_findings
    entry["umbrella_toggles"] = umbrella_toggles
    entry["orphan_buggy_cfgs"] = orphan_cfgs
    entry["noop_buggy_cfgs"] = noop_cfgs
    entry["mutations"] = []

    gate_ok = rc_pos == 0 and entry["status"] == "PASS" and not entry["dead_actions"]
    if not args.skip_coverage and not entry["coverage_checked"]:
        gate_ok = False
    if rc_pos != 0:
        print(out_pos, file=sys.stderr)

    def _run_mutation(item: tuple[Path, str, str]) -> dict[str, Any]:
        m_cfg, toggle, expected_inv = item
        with tempfile.TemporaryDirectory(prefix=f".tlc-mut-{m_cfg.stem}-", dir=meta_parent) as mut_meta:
            mut_meta_arg = str(Path(mut_meta)) if use_os_temp else Path(mut_meta).name
            m_args = [
                "-cleanup",
                "-metadir",
                mut_meta_arg,
                "-workers",
                "1",
                "-config",
                _rel_cfg(m_cfg),
                spec_path.name,
            ]
            if args.skip_deadlock and expected_inv != "Deadlock":
                m_args.append("-deadlock")
            _rc_m, out_m = _run_tool(
                engine,
                "tlc",
                m_args,
                cwd=cwd,
                heap_mb=args.heap_mb or None,
                timeout_sec=timeout_val,
            )
        return parse_mutation_tlc_log(
            config=m_cfg.name,
            toggle=toggle,
            expected_invariant=expected_inv,
            raw_text=out_m,
            liveness_props=args.liveness,
        )

    if resolved_muts:
        workers = max(1, min(args.max_parallel, len(resolved_muts)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            mut_results = list(pool.map(_run_mutation, resolved_muts))
        entry["mutations"] = mut_results
        if any(not m["killed"] for m in mut_results):
            gate_ok = False

    if args.redact_prefix:
        entry = redact_bundle_paths(entry, args.redact_prefix)

    target_out = (
        Path(args.output)
        if args.output
        else (Path(args.merge_into) if args.merge_into else None)
    )
    if target_out is not None:
        target_out.parent.mkdir(parents=True, exist_ok=True)
        if args.merge_into:
            bundle = json.loads(Path(args.merge_into).read_text(encoding="utf-8"))
            models = bundle.setdefault("tla_models", [])
            replaced = False
            for idx, existing in enumerate(models):
                if existing.get("id") == model_id:
                    for keep in ("action_anchors", "reachability_witnesses"):
                        if keep in existing and keep not in entry:
                            entry[keep] = existing[keep]
                    if not args.reset_plausibility:
                        merge_preserved_plausibility(existing, entry)
                    models[idx] = entry
                    replaced = True
                    break
            if not replaced:
                models.append(entry)
            target_out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        else:
            target_out.write_text(json.dumps(entry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")

    killed = sum(1 for m in entry["mutations"] if m["killed"])
    print(
        f"TLC {entry['id']} | status={entry['status']} | "
        f"states={entry['generated_states']:,} ({entry['distinct_states']:,} distinct, depth={entry['diameter']}) | "
        f"coverage={entry['coverage_checked']} (actions={entry['actions_covered']}, dead={len(entry['dead_actions'])}) | "
        f"mutations={killed}/{len(entry['mutations'])}"
    )
    return 0 if gate_ok else 2


if __name__ == "__main__":
    sys.exit(main())

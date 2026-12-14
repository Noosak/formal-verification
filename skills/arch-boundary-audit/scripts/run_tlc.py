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
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from collect_tlc_results import (  # noqa: E402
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
) -> tuple[int, str]:
    if engine.mode == "java_jar":
        assert engine.java_exe and engine.jar_path
        main_cls = "tla2sany.SANY" if tool == "sany" else "tlc2.TLC"
        cmd = [engine.java_exe, "-XX:+UseParallelGC"]
        if heap_mb and heap_mb > 0:
            cmd.append(f"-Xmx{heap_mb}m")
        cmd.extend(["-cp", engine.jar_path, main_cls, *args])
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        return proc.returncode, proc.stdout

    exe = engine.sany_exe if tool == "sany" else engine.tlc_exe
    assert exe
    cmd = [*engine.cmd_prefix, exe, *args]
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.returncode, proc.stdout


def _parse_mutation_spec(raw: str) -> tuple[Path, str, str]:
    parts = raw.split(":", 2)
    if len(parts) != 3:
        raise ValueError(
            f"invalid --mutation '{raw}', expected 'Config.cfg:ToggleDesc:ExpectedInvariant'"
        )
    return Path(parts[0].strip()), parts[1].strip(), parts[2].strip()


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
        help="Paired mutation 'Buggy.cfg:ToggleDesc:ExpectedInvariant' (repeatable)",
    )
    parser.add_argument("--jar", help="Explicit path to tla2tools.jar")
    parser.add_argument("--tlc-dir", help="Explicit directory containing tlc and sany")
    parser.add_argument("--cmd-prefix", help="Optional command prefix before tlc/sany")
    parser.add_argument("--workers", default="auto", help="TLC workers for positive run (default: auto)")
    parser.add_argument("--max-parallel", type=int, default=4, help="Parallel _Buggy mutation workers")
    parser.add_argument("--heap-mb", type=int, default=0, help="Optional JVM -Xmx in MiB (0 = JVM default)")
    parser.add_argument("--skip-coverage", action="store_true", help="Omit -coverage 1 on positive run")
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

    cwd = spec_path.parent
    model_id = args.model_id or spec_path.stem
    print(f"Using TLA+ engine: {engine.describe()}")

    # 1. SANY syntax check
    rc_sany, out_sany = _run_tool(engine, "sany", [spec_path.name], cwd=cwd)
    if rc_sany != 0:
        print(out_sany, file=sys.stderr)
        print(f"ERROR: SANY syntax check failed for {spec_path.name} (exit {rc_sany})", file=sys.stderr)
        return 2

    # 2. Positive exhaustive TLC run
    with tempfile.TemporaryDirectory(prefix=f"tlc-pos-{model_id}-") as tmp_meta:
        pos_args = [
            "-cleanup",
            "-metadir",
            tmp_meta,
            "-workers",
            str(args.workers),
        ]
        if not args.skip_coverage:
            pos_args.extend(["-coverage", "1"])
        pos_args.extend(["-config", str(cfg_path), spec_path.name])
        rc_pos, out_pos = _run_tool(engine, "tlc", pos_args, cwd=cwd, heap_mb=args.heap_mb or None)

    entry = parse_positive_tlc_log(out_pos)
    entry["id"] = model_id
    entry["spec"] = (args.spec_label or spec_path.name).replace("\\", "/")
    entry["invariants"] = list(args.invariant)
    entry["liveness"] = list(args.liveness)
    entry["nodes"] = list(args.node)
    entry["mutations"] = []

    gate_ok = rc_pos == 0 and entry["status"] == "PASS" and not entry["dead_actions"]
    if not args.skip_coverage and not entry["coverage_checked"]:
        gate_ok = False
    if rc_pos != 0:
        print(out_pos, file=sys.stderr)

    # 3. Parallel paired _Buggy mutation falsification
    mut_specs = [_parse_mutation_spec(m) for m in args.mutation]

    def _run_mutation(item: tuple[Path, str, str]) -> dict[str, Any]:
        m_cfg_raw, toggle, expected_inv = item
        m_cfg = m_cfg_raw if m_cfg_raw.is_absolute() else (cwd / m_cfg_raw)
        if not m_cfg.is_file():
            m_cfg = m_cfg_raw.resolve()
        with tempfile.TemporaryDirectory(prefix=f"tlc-mut-{m_cfg.stem}-") as mut_meta:
            m_args = [
                "-cleanup",
                "-metadir",
                mut_meta,
                "-workers",
                "1",
                "-config",
                str(m_cfg),
                spec_path.name,
            ]
            _rc_m, out_m = _run_tool(engine, "tlc", m_args, cwd=cwd, heap_mb=args.heap_mb or None)
        return parse_mutation_tlc_log(
            config=m_cfg.name,
            toggle=toggle,
            expected_invariant=expected_inv,
            raw_text=out_m,
            liveness_props=args.liveness,
        )

    if mut_specs:
        workers = max(1, min(args.max_parallel, len(mut_specs)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            mut_results = list(pool.map(_run_mutation, mut_specs))
        entry["mutations"] = mut_results
        if any(not m["killed"] for m in mut_results):
            gate_ok = False

    if args.redact_prefix:
        entry = redact_bundle_paths(entry, args.redact_prefix)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if args.merge_into:
            bundle = json.loads(Path(args.merge_into).read_text(encoding="utf-8"))
            models = bundle.setdefault("tla_models", [])
            replaced = False
            for idx, existing in enumerate(models):
                if existing.get("id") == model_id:
                    for keep in ("action_anchors", "reachability_witnesses"):
                        if keep in existing and keep not in entry:
                            entry[keep] = existing[keep]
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
        f"TLC {entry['id']} | status={entry['status']} | "
        f"states={entry['generated_states']:,} ({entry['distinct_states']:,} distinct, depth={entry['diameter']}) | "
        f"coverage={entry['coverage_checked']} (actions={entry['actions_covered']}, dead={len(entry['dead_actions'])}) | "
        f"mutations={killed}/{len(entry['mutations'])}"
    )
    return 0 if gate_ok else 2


if __name__ == "__main__":
    sys.exit(main())

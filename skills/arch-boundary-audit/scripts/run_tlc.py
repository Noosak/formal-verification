#!/usr/bin/env python3
"""Thin native TLA+/TLC + paired *_Buggy.cfg runner (<= 150 L, pure stdlib)."""
from __future__ import annotations

import argparse, concurrent.futures, os, re, shlex, shutil, subprocess, sys, tempfile
from pathlib import Path

STATES_RE = re.compile(r"([\d,]+)\s+states\s+generated,\s+([\d,]+)\s+distinct\s+states\s+found")
COV_RE = re.compile(r"^<([A-Za-z0-9_]+)\s+line\s+\d+.*?:\s+(\d+)\s+(\d+)")
VIOL_RE = re.compile(r"Error:\s+(?:Invariant\s+\S+\s+is\s+violated|Temporal\s+properties\s+were\s+violated|Deadlock\s+reached)\.")


def _win_to_wsl(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    return f"/mnt/{s[0].lower()}{s[2:]}" if len(s) >= 2 and s[1] == ":" else s


def _discover_engine(jar_arg: str | None) -> tuple[str, list[str]] | None:
    java = shutil.which("java")
    for c in (jar_arg, os.environ.get("TLA2TOOLS_JAR"), str(Path.home() / ".tla" / "tla2tools.jar")):
        if java and c and Path(c).is_file():
            return ("jar", [java, str(Path(c).resolve())])
    tlc, sany = shutil.which("tlc"), shutil.which("sany")
    if tlc and sany:
        return ("cli", [tlc, sany])
    if os.name == "nt" and shutil.which("wsl.exe"):
        probe = (
            't=$(command -v tlc 2>/dev/null); s=$(command -v sany 2>/dev/null); '
            'if [ -n "$t" ] && [ -n "$s" ]; then printf "CLI:%s:%s\\n" "$t" "$s"; '
            'elif command -v java >/dev/null 2>&1 && [ -f "$HOME/.tla/tla2tools.jar" ]; then '
            'printf "JAR:%s\\n" "$HOME/.tla/tla2tools.jar"; fi'
        )
        p = subprocess.run(["wsl.exe", "--exec", "sh", "-lc", probe], capture_output=True, text=True, check=False)
        for ln in p.stdout.splitlines():
            if ln.startswith("CLI:") and len(ln.split(":", 2)) == 3:
                _, t_p, s_p = ln.split(":", 2)
                if t_p and s_p:
                    return ("wsl_cli", [t_p, s_p])
            if ln.startswith("JAR:") and ln[4:].strip():
                return ("wsl_jar", [ln[4:].strip()])
    return None


def _run(eng: tuple[str, list[str]], tool: str, args: list[str], cwd: Path, timeout: int) -> tuple[int, str]:
    kind, info = eng
    main_cls = "tla2sany.SANY" if tool == "sany" else "tlc2.TLC"
    if kind == "jar":
        cmd = [info[0], "-XX:+UseParallelGC", "-cp", info[1], main_cls, *args]
    elif kind == "cli":
        cmd = [info[0 if tool == "tlc" else 1], *args]
    else:
        parts = [info[0 if tool == "tlc" else 1], *args] if kind == "wsl_cli" else ["java", "-XX:+UseParallelGC", "-cp", info[1], main_cls, *args]
        cmd = ["wsl.exe", "--exec", "sh", "-lc", f"cd {shlex.quote(_win_to_wsl(cwd))} && " + " ".join(shlex.quote(x) for x in parts)]
    try:
        p = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, f"TIMEOUT after {timeout}s"


def _cfg_arg(kind: str, cfg: Path, cwd: Path) -> str:
    try:
        return cfg.resolve().relative_to(cwd.resolve()).as_posix()
    except ValueError:
        return _win_to_wsl(cfg) if kind.startswith("wsl") else str(cfg.resolve())


def _run_tlc(eng: tuple[str, list[str]], cwd: Path, spec_name: str, cfg: Path, extra: list[str], timeout: int, skip_dl: bool, prefix: str) -> tuple[int, str]:
    is_wsl = eng[0].startswith("wsl")
    td = tempfile.mkdtemp(prefix=prefix, dir=str(cwd) if is_wsl else None)
    try:
        args = ["-cleanup", "-metadir", Path(td).name if is_wsl else td, *extra, "-config", _cfg_arg(eng[0], cfg, cwd), spec_name]
        if skip_dl:
            args.insert(0, "-deadlock")
        return _run(eng, "tlc", args, cwd, timeout)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _run_mut(eng: tuple[str, list[str]], cwd: Path, spec_name: str, m_cfg: Path, timeout: int, skip_dl: bool) -> tuple[str, bool, str]:
    rc, out = _run_tlc(eng, cwd, spec_name, m_cfg, ["-workers", "1"], timeout, skip_dl, ".tlc-mut-")
    m = VIOL_RE.search(out)
    return m_cfg.name, (rc != 0 and bool(m)), (m.group(0) if m else f"rc={rc}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Thin native TLA+/TLC + *_Buggy.cfg runner")
    ap.add_argument("--spec", required=True)
    ap.add_argument("--config")
    ap.add_argument("--buggy", action="append", default=[])
    ap.add_argument("--buggy-dir")
    ap.add_argument("--jar")
    ap.add_argument("--workers", default="auto")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--skip-deadlock", action="store_true")
    a = ap.parse_args(argv)
    spec = Path(a.spec).resolve()
    cfg = Path(a.config).resolve() if a.config else spec.with_suffix(".cfg")
    if not spec.is_file() or not cfg.is_file():
        print(f"ERROR: missing spec or config ({spec}, {cfg})", file=sys.stderr)
        return 2
    eng = _discover_engine(a.jar)
    if eng is None:
        print("[BLOCKED_MISSING_PREREQ] TLA+/TLC not found (java+tla2tools.jar or tlc/sany)", file=sys.stderr)
        return 2
    cwd = spec.parent
    rc_s, out_s = _run(eng, "sany", [spec.name], cwd, a.timeout)
    if rc_s != 0:
        print(f"TLC FAIL | SANY failed (rc={rc_s})\n{out_s}", file=sys.stderr)
        return 2
    rc_p, out_p = _run_tlc(eng, cwd, spec.name, cfg, ["-workers", a.workers, "-coverage", "1"], a.timeout, a.skip_deadlock, ".tlc-pos-")
    found = STATES_RE.findall(out_p)
    distinct = int(found[-1][1].replace(",", "")) if found else 0
    dead = [m.group(1) for ln in out_p.splitlines() if (m := COV_RE.match(ln.strip())) and int(m.group(2)) == 0]
    pos_ok = rc_p == 0 and "Model checking completed. No error has been found." in out_p and distinct > 0 and not dead
    muts = [Path(b).resolve() for b in a.buggy]
    if not muts:
        bdir = Path(a.buggy_dir).resolve() if a.buggy_dir else cwd
        muts = sorted(bdir.glob("*_Buggy*.cfg" if a.buggy_dir else f"{spec.stem}_Buggy*.cfg"))
    results: list[tuple[str, bool, str]] = []
    if muts:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(muts))) as ex:
            results = list(ex.map(lambda p: _run_mut(eng, cwd, spec.name, p, a.timeout, a.skip_deadlock), muts))
    killed = sum(1 for _, ok, _ in results if ok)
    all_ok = pos_ok and len(muts) > 0 and killed == len(muts)
    print(f"TLC {'PASS' if all_ok else 'FAIL'} | spec={spec.name} | distinct_states={distinct} | dead_actions={len(dead)} | mutations_killed={killed}/{len(muts)}")
    if not all_ok:
        if not muts:
            print("  [MISSING MUTATIONS] zero *_Buggy*.cfg files found", file=sys.stderr)
        for name, ok, note in results:
            if not ok:
                print(f"  [UNTOUCHED/FAILED MUTATION] {name}: {note}", file=sys.stderr)
        if not pos_ok:
            print(out_p[-1200:], file=sys.stderr)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
Cross-platform zero-dependency setup helper for the `formal-verification` plugin.

Creates a plugin-local Python virtual environment (`.venv`), installs the bundled
`z3_mcp_server.py` dependencies (`z3-solver`, `mcp`), verifies imports, and writes
a working machine-local `mcp_config.json` (no global PATH or `uv` required).

Usage:
    python3 scripts/setup.py
    python3 scripts/setup.py --dry-run
    python3 scripts/setup.py --check-tla
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path


def plugin_root() -> Path:
    return Path(__file__).resolve().parent.parent


def venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def build_mcp_config(py_exe: Path, server_script: Path) -> dict[str, object]:
    return {
        "mcpServers": {
            "z3_smt": {
                "command": str(py_exe.resolve()),
                "args": [str(server_script.resolve())],
            }
        }
    }


def check_tla_environment() -> tuple[bool, str]:
    jar_env = os.environ.get("TLA2TOOLS_JAR", "").strip()
    java_exe = shutil.which("java")
    default_jar = Path.home() / ".tla" / "tla2tools.jar"

    if jar_env and Path(jar_env).is_file() and java_exe:
        return True, f"java ({java_exe}) + TLA2TOOLS_JAR ({jar_env})"
    if default_jar.is_file() and java_exe:
        return True, f"java ({java_exe}) + {default_jar}"

    tlc_exe = shutil.which("tlc")
    sany_exe = shutil.which("sany")
    if tlc_exe and sany_exe:
        return True, f"tlc ({tlc_exe}) + sany ({sany_exe})"

    if not java_exe:
        return (
            False,
            "Java 11+ not found in PATH. Install OpenJDK/Temurin and place tla2tools.jar at ~/.tla/tla2tools.jar (or set TLA2TOOLS_JAR).",
        )
    return (
        False,
        f"Java found ({java_exe}), but tla2tools.jar / tlc not found. Download tla2tools.jar to ~/.tla/tla2tools.jar or set TLA2TOOLS_JAR.",
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Install formal-verification Z3 MCP dependencies and generate local mcp_config.json."
    )
    parser.add_argument(
        "--venv-dir",
        default=".venv",
        help="Virtual environment directory relative to plugin root (default: .venv)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned actions and mcp_config.json without creating files or installing packages.",
    )
    parser.add_argument(
        "--check-tla",
        action="store_true",
        help="Only check TLA+/TLC (Java + tla2tools.jar or tlc/sany) availability and exit.",
    )
    args = parser.parse_args()

    if args.check_tla:
        ok, detail = check_tla_environment()
        print(f"TLA+ check: {'OK' if ok else 'MISSING'} - {detail}")
        return 0 if ok else 2

    root = plugin_root()
    venv_dir = (root / args.venv_dir).resolve()
    py_exe = venv_python(venv_dir)
    server_script = (root / "scripts" / "z3_mcp_server.py").resolve()
    mcp_cfg_path = root / "mcp_config.json"

    if not server_script.is_file():
        print(f"ERROR: missing server script: {server_script}", file=sys.stderr)
        return 1

    cfg_obj = build_mcp_config(py_exe, server_script)

    if args.dry_run:
        print(f"[dry-run] plugin_root: {root}")
        print(f"[dry-run] venv_dir:    {venv_dir}")
        print(f"[dry-run] mcp_config:  {mcp_cfg_path}")
        print(json.dumps(cfg_obj, indent=2))
        ok, detail = check_tla_environment()
        print(f"[dry-run] TLA+ status: {'OK' if ok else 'MISSING'} - {detail}")
        return 0

    if not py_exe.is_file():
        print(f"Creating virtual environment at {venv_dir} ...")
        venv.EnvBuilder(with_pip=True).create(str(venv_dir))

    print("Installing z3-solver and mcp into plugin virtual environment ...")
    install_cmd = [str(py_exe), "-m", "pip", "install", "--upgrade", str(root)]
    rc = subprocess.run(install_cmd, check=False).returncode
    if rc != 0:
        print("ERROR: pip install failed.", file=sys.stderr)
        return rc

    verify_cmd = [
        str(py_exe),
        "-c",
        "import z3, mcp; print('Verified z3', z3.get_version_string())",
    ]
    rc = subprocess.run(verify_cmd, check=False).returncode
    if rc != 0:
        print("ERROR: verification import of z3/mcp failed.", file=sys.stderr)
        return rc

    mcp_cfg_path.write_text(json.dumps(cfg_obj, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote local MCP configuration to {mcp_cfg_path}")

    ok, detail = check_tla_environment()
    print(f"TLA+ status: {'OK' if ok else 'OPTIONAL/MISSING'} - {detail}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

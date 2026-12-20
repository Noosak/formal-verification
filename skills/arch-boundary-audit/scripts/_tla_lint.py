"""Static TLA+ hygiene and mutation-fidelity checks for `run_tlc.py`."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable
from pathlib import Path

_TLA_TOP_DECL_RE = re.compile(
    r"^(?:EXTENDS|CONSTANTS?|VARIABLES?|ASSUME|ASSUMPTION|AXIOM|THEOREM|"
    r"LEMMA|PROPOSITION|COROLLARY|RECURSIVE|INSTANCE|LOCAL\s+INSTANCE)\b|^-{4,}|^={4,}"
)
_TLA_RESERVED_WORDS = {
    "THEOREM", "LEMMA", "PROPOSITION", "COROLLARY", "ASSUME", "ASSUMPTION", "AXIOM",
    "LET", "IN", "IF", "THEN", "ELSE", "CASE", "OTHER", "CHOOSE", "EXCEPT",
    "ENABLED", "UNCHANGED", "SUBSET", "UNION", "DOMAIN", "WITH", "RECURSIVE",
    "INSTANCE", "LOCAL", "EXTENDS", "CONSTANT", "CONSTANTS", "VARIABLE", "VARIABLES",
}
_CONST_DECL_START_RE = re.compile(r"^CONSTANTS?\b(.*)$")
_POSITIVE_TOGGLE_RE = re.compile(r"^(?:Enable|Fix|Enforce)[A-Za-z0-9_]*$")
_FAULT_TOGGLE_RE = re.compile(r"^BUG_[A-Za-z0-9_]+$")
_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
_ACTION_TRANSITION_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\s*'|\bUNCHANGED\b")
_TEMPORAL_OP_RE = re.compile(r"\[\]\s*\[|\[\]\s*<<|<>|~>")
_FLAG_ECHO_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)'\s*=\s*"
    r"(?:IF\s+(?:BUG_[A-Za-z0-9_]+|~\s*(?:Enable|Fix|Enforce)[A-Za-z0-9_]*)\s+THEN\s+TRUE\s+ELSE\s+FALSE|"
    r"~\s*(?:Enable|Fix|Enforce)[A-Za-z0-9_]*)"
)
_IF_TOGGLE_ELSE_TRUE_RE = re.compile(
    r"\bIF\s+(?:~\s*)?(?:Enable|Fix|Enforce|BUG_)[A-Za-z0-9_]*\b.*?\bELSE\b[^/\\\n]*(?:\n\s*(?:/\\|\s)*)?\b([A-Za-z_][A-Za-z0-9_]*)'\s*=\s*TRUE\b",
    re.DOTALL,
)
_SELF_LATCH_OR_PRIME_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)'\s*=\s*\(?\s*\1\s*\\/")
_CFG_DIRECTIVES = {
    "SPECIFICATION", "NEXT", "INIT", "INVARIANT", "INVARIANTS", "PROPERTY",
    "PROPERTIES", "SYMMETRY", "VIEW", "CONSTRAINT", "CONSTRAINTS",
    "ACTION_CONSTRAINT", "ACTION_CONSTRAINTS", "POSTCONDITION", "ALIAS",
    "CONSTANT", "CONSTANTS", "CHECK_DEADLOCK",
}
_CFG_CONST_ASSIGN_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)\s*(<-|=)\s*(.+?)(?=\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:<-|=)|$)"
)


def _toggle_expected_value(toggle: str) -> str | None:
    if _POSITIVE_TOGGLE_RE.match(toggle):
        return "FALSE"
    if _FAULT_TOGGLE_RE.match(toggle):
        return "TRUE"
    return None


def strip_tla_comments_and_strings(text: str, strip_strings: bool = True) -> str:
    """Strip TLA+ nested (* ... *) comments, \\* line comments, and string literals."""
    out: list[str] = []
    n = len(text)
    i = 0
    block_depth = 0
    in_string = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_string:
            if ch == "\\" and i + 1 < n:
                out.append("\n" if ch == "\n" else (" " if strip_strings else ch))
                out.append("\n" if nxt == "\n" else (" " if strip_strings else nxt))
                i += 2
                continue
            if ch == '"':
                in_string = False
                out.append(" " if strip_strings else '"')
                i += 1
                continue
            out.append("\n" if ch == "\n" else (" " if strip_strings else ch))
            i += 1
            continue
        if block_depth > 0:
            if ch == "(" and nxt == "*":
                block_depth += 1
                out.extend((" ", " "))
                i += 2
                continue
            if ch == "*" and nxt == ")":
                block_depth -= 1
                out.extend((" ", " "))
                i += 2
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        if ch == "(" and nxt == "*":
            block_depth = 1
            out.extend((" ", " "))
            i += 2
            continue
        if ch == "\\" and nxt == "*":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(" " if strip_strings else '"')
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_tla_module_body(cleaned: str) -> str:
    lines = cleaned.splitlines()
    start_idx = 0
    end_idx = len(lines)
    for idx, line in enumerate(lines):
        if re.match(r"^-{4,}\s*MODULE\s+[A-Za-z_][A-Za-z0-9_]*\s*-{4,}", line):
            start_idx = idx + 1
            break
    for idx in range(start_idx, len(lines)):
        if re.match(r"^={4,}\s*$", lines[idx]):
            end_idx = idx
            break
    return "\n".join(lines[start_idx:end_idx])


def _match_top_level_op(line: str) -> tuple[str, str] | None:
    if not line or line[0].isspace() or _TLA_TOP_DECL_RE.match(line):
        return None
    m = re.match(r"^(?:LOCAL\s+)?([A-Za-z_][A-Za-z0-9_]*)(.*)$", line)
    if not m:
        return None
    name = m.group(1)
    if name in _TLA_RESERVED_WORDS:
        return None
    rest = m.group(2).lstrip()
    if rest.startswith("(") or rest.startswith("["):
        open_ch = rest[0]
        close_ch = ")" if open_ch == "(" else "]"
        depth = 0
        pos = 0
        while pos < len(rest):
            if rest[pos] == open_ch:
                depth += 1
            elif rest[pos] == close_ch:
                depth -= 1
                if depth == 0:
                    pos += 1
                    break
            pos += 1
        if depth != 0:
            return None
        rest = rest[pos:].lstrip()
    if not rest.startswith("==") or rest.startswith("==="):
        return None
    return name, rest[2:]


def parse_tla_top_level_ops(spec_text: str) -> dict[str, str]:
    cleaned = strip_tla_comments_and_strings(spec_text, strip_strings=True)
    body_text = _extract_tla_module_body(cleaned)
    ops: dict[str, list[str]] = {}
    current_op: str | None = None
    for line in body_text.splitlines():
        if line and not line[0].isspace():
            if _TLA_TOP_DECL_RE.match(line):
                current_op = None
                continue
            matched = _match_top_level_op(line)
            if matched:
                op_name, tail = matched
                current_op = op_name
                ops[op_name] = [tail]
                continue
        if current_op is not None:
            ops[current_op].append(line)
    return {name: "\n".join(parts) for name, parts in ops.items()}


def _classify_action_ops(ops: dict[str, str]) -> tuple[set[str], set[str]]:
    temporal_ops = {name for name, body in ops.items() if _TEMPORAL_OP_RE.search(body)}
    direct_actions = {
        op_name
        for op_name, op_body in ops.items()
        if op_name not in temporal_ops and _ACTION_TRANSITION_RE.search(op_body)
    }
    return temporal_ops, direct_actions


def find_unreferenced_tla_actions(spec_text: str, cfg_text: str, cfg_roots: set[str]) -> list[str]:
    """Return top-level TLA+ action/wrapper operators unreachable from Spec/Next/.cfg roots."""
    del cfg_text
    ops = parse_tla_top_level_ops(spec_text)
    if not ops:
        return []
    reachable: set[str] = set()
    queue: deque[str] = deque()
    for root in cfg_roots:
        if root in ops and root not in reachable:
            reachable.add(root)
            queue.append(root)
    callers: dict[str, set[str]] = {name: set() for name in ops}
    for caller, body in ops.items():
        for tok in _IDENT_RE.findall(body):
            if tok in ops and tok != caller:
                callers[tok].add(caller)

    while queue:
        cur = queue.popleft()
        for tok in _IDENT_RE.findall(ops[cur]):
            if tok in ops and tok not in reachable:
                reachable.add(tok)
                queue.append(tok)
            elif tok.startswith(("WF_", "SF_")):
                sub = tok[3:]
                if sub in ops and sub not in reachable:
                    reachable.add(sub)
                    queue.append(sub)

    temporal_ops, action_ops = _classify_action_ops(ops)
    act_q = deque(action_ops)
    while act_q:
        callee = act_q.popleft()
        for caller in callers.get(callee, ()):
            if caller not in action_ops and caller not in temporal_ops:
                action_ops.add(caller)
                act_q.append(caller)

    return [op_name for op_name in ops if op_name not in reachable and op_name in action_ops]


def find_tla_defense_toggles(spec_text: str) -> list[str]:
    """Return declared `Enable*` / `Fix*` / `Enforce*` / `BUG_*` constants in a `.tla` module."""
    cleaned = strip_tla_comments_and_strings(spec_text, strip_strings=True)
    body_text = _extract_tla_module_body(cleaned)
    toggles: list[str] = []
    seen: set[str] = set()
    in_const = False
    for line in body_text.splitlines():
        if line and not line[0].isspace():
            m_const = _CONST_DECL_START_RE.match(line)
            if m_const:
                in_const = True
                chunk = m_const.group(1)
            elif _TLA_TOP_DECL_RE.match(line) or _match_top_level_op(line) or "==" in line:
                in_const = False
                continue
            else:
                in_const = False
                continue
        elif in_const:
            if "==" in line:
                in_const = False
                continue
            chunk = line
        else:
            continue
        for tok in _IDENT_RE.findall(chunk):
            if _toggle_expected_value(tok) is not None and tok not in seen:
                seen.add(tok)
                toggles.append(tok)
    return toggles


def find_unmutated_tla_toggles(spec_text: str, mutation_cfg_texts: list[str]) -> list[str]:
    """Return toggles missing a paired mutation (`= FALSE` for guards, `= TRUE` for `BUG_*`)."""
    toggles = find_tla_defense_toggles(spec_text)
    if not toggles:
        return []
    cleaned_cfgs = [strip_tla_comments_and_strings(cfg, strip_strings=True) for cfg in mutation_cfg_texts]
    missing: list[str] = []
    for toggle in toggles:
        expected = _toggle_expected_value(toggle)
        pat = re.compile(rf"\b{re.escape(toggle)}\s*=\s*{expected}\b")
        if not any(pat.search(cfg) for cfg in cleaned_cfgs):
            missing.append(toggle)
    return missing


def _var_read_in_action_guard(var: str, ops: dict[str, str], actions: set[str]) -> bool:
    unprimed_pat = re.compile(rf"\b{re.escape(var)}\b(?!\s*')")
    unchanged_pat = re.compile(rf"\bUNCHANGED\b[^\n/\\]*\b{re.escape(var)}\b")
    for name in actions:
        body = ops[name]
        # Strip self-latching `var' = var \/ ...` and `UNCHANGED var` before checking guard reads.
        scrubbed = _SELF_LATCH_OR_PRIME_RE.sub(
            lambda m: "" if m.group(1) == var else m.group(0),
            body,
        )
        scrubbed = unchanged_pat.sub("", scrubbed)
        if unprimed_pat.search(scrubbed):
            return True
    return False


def find_flag_echo_toggles(spec_text: str) -> list[str]:
    """Detect TLA+ Flag-Echo shortcuts directly assigning `var' = TRUE` on a toggle."""
    ops = parse_tla_top_level_ops(spec_text)
    if not ops:
        return []
    _temporal, actions = _classify_action_ops(ops)
    findings: list[str] = []
    seen: set[tuple[str, str]] = set()
    for name in sorted(actions):
        body = ops[name]
        for pat in (_FLAG_ECHO_ASSIGN_RE, _IF_TOGGLE_ELSE_TRUE_RE):
            for m in pat.finditer(body):
                var = m.group(1)
                if (name, var) in seen:
                    continue
                if not _var_read_in_action_guard(var, ops, actions):
                    seen.add((name, var))
                    findings.append(f"{name}:{var}")
    return findings


def find_umbrella_tla_toggles(spec_text: str, mutation_cfg_texts: list[str]) -> list[str]:
    """Detect `1:N` umbrella toggles gating K>=2 actions with <K distinct mutation cfgs."""
    toggles = find_tla_defense_toggles(spec_text)
    if not toggles:
        return []
    ops = parse_tla_top_level_ops(spec_text)
    _temporal, actions = _classify_action_ops(ops)
    norm_cfgs = [
        re.sub(r"\s+", " ", strip_tla_comments_and_strings(cfg, strip_strings=True)).strip()
        for cfg in mutation_cfg_texts
    ]
    findings: list[str] = []
    for toggle in toggles:
        t_pat = re.compile(rf"\b{re.escape(toggle)}\b")
        gated = sorted(a for a in actions if t_pat.search(ops[a]))
        if len(gated) < 2:
            continue
        expected = _toggle_expected_value(toggle)
        mut_pat = re.compile(rf"\b{re.escape(toggle)}\s*=\s*{expected}\b")
        mut_count = len({cfg for cfg in norm_cfgs if mut_pat.search(cfg)})
        if mut_count < len(gated):
            findings.append(
                f"{toggle} (gates {len(gated)} actions: {', '.join(gated)}, {mut_count} distinct {expected} mutation cfg(s))"
            )
    return findings


def find_orphan_buggy_cfgs(spec_path: Path, registered_cfgs: Iterable[Path | str]) -> list[str]:
    """Return sibling `<spec>_buggy*.cfg` files absent from registered mutation configs."""
    if not spec_path.parent.is_dir():
        return []
    prefix = f"{spec_path.stem.lower()}_buggy"
    registered_names = {
        Path(str(c).replace("\\", "/")).name for c in registered_cfgs if str(c).strip()
    }
    return sorted(
        p.name
        for p in spec_path.parent.iterdir()
        if p.is_file()
        and p.name.lower().startswith(prefix)
        and p.name.lower().endswith(".cfg")
        and p.name not in registered_names
    )


def _extract_cfg_constants(cleaned_cfg: str) -> tuple[tuple[str, str, str], ...]:
    chunks: list[str] = []
    in_const = False
    for line in cleaned_cfg.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        first = stripped.split(None, 1)
        head = first[0].upper()
        if head in _CFG_DIRECTIVES:
            if head in ("CONSTANT", "CONSTANTS"):
                in_const = True
                if len(first) > 1:
                    chunks.append(first[1])
            else:
                in_const = False
            continue
        if in_const:
            chunks.append(stripped)
    blob = re.sub(r"\s+", " ", " ".join(chunks)).strip()
    if not blob:
        return ()
    return tuple(
        sorted(
            (name, op, re.sub(r"\s+", " ", rhs).rstrip(",").strip())
            for name, op, rhs in _CFG_CONST_ASSIGN_RE.findall(blob)
        )
    )


def find_noop_buggy_cfgs(
    pos_cfg_text: str, named_mut_cfg_texts: list[tuple[str, str]]
) -> list[str]:
    """Return mutation config names whose normalized CONSTANTS or full body match `pos_cfg_text`."""
    pos_clean = strip_tla_comments_and_strings(pos_cfg_text, strip_strings=True)
    pos_norm = re.sub(r"\s+", " ", pos_clean).strip()
    pos_consts = _extract_cfg_constants(pos_clean)
    noops: list[str] = []
    for name, mut_text in named_mut_cfg_texts:
        mut_clean = strip_tla_comments_and_strings(mut_text, strip_strings=True)
        mut_norm = re.sub(r"\s+", " ", mut_clean).strip()
        mut_consts = _extract_cfg_constants(mut_clean)
        if mut_norm == pos_norm or (pos_consts and mut_consts == pos_consts):
            noops.append(name)
    return noops

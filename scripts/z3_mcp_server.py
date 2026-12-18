from typing import Any
import z3
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("z3_smt")

MAX_BATCH_THEOREMS = 32


def _clamp_timeout(timeout_ms: int) -> int:
    return max(100, min(int(timeout_ms), 60000))


def _parse_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool):
        raise ValueError(f"{field_name} must be an integer, got bool")
    try:
        return int(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer: {exc}") from exc


def _parse_bool(val: Any, field_name: str) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        lowered = val.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    raise ValueError(f"{field_name} must be a boolean, got {val!r}")


def _format_model(model: z3.ModelRef) -> dict[str, str]:
    out: dict[str, str] = {}
    for decl in model.decls():
        try:
            val = model[decl]
            out[decl.name()] = str(val)
        except Exception as exc:
            out[decl.name()] = f"<unprintable: {exc}>"
    return out


def _build_solver(timeout_ms: int, unsat_core: bool = False) -> z3.Solver:
    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", _clamp_timeout(timeout_ms))
    if unsat_core:
        solver.set("unsat_core", True)
    return solver


def _prove_single(
    declarations_and_assumptions_smt2: str,
    property_smt2: str,
    timeout_ms: int = 10000,
    check_vacuity: bool = True,
    return_witness: bool = True,
) -> dict[str, Any]:
    t_ms = _clamp_timeout(timeout_ms)
    vacuity_witness: dict[str, str] | None = None

    if check_vacuity:
        vac_solver = _build_solver(t_ms)
        try:
            vac_solver.from_string(declarations_and_assumptions_smt2)
        except Exception as exc:
            return {"verdict": "PARSE_ERROR", "stage": "assumptions", "error": str(exc)}
        vac_res = vac_solver.check()
        if vac_res == z3.unsat:
            return {
                "verdict": "VACUOUS_ASSUMPTIONS",
                "detail": "Assumptions are unsatisfiable on their own; any property would hold vacuously. Fix preconditions before trusting a proof.",
            }
        if vac_res == z3.unknown:
            return {
                "verdict": "UNKNOWN",
                "stage": "vacuity_check",
                "reason_unknown": vac_solver.reason_unknown(),
            }
        if vac_res == z3.sat and return_witness:
            vacuity_witness = _format_model(vac_solver.model())

    # Isolate property_smt2 on its own lines so trailing SMT `;` comments never swallow `))`.
    negated_script = (
        f"{declarations_and_assumptions_smt2}\n"
        f"(assert (not\n{property_smt2}\n))\n"
    )
    proof_solver = _build_solver(t_ms)
    try:
        proof_solver.from_string(negated_script)
    except Exception as exc:
        return {"verdict": "PARSE_ERROR", "stage": "property", "error": str(exc)}

    res = proof_solver.check()
    if res == z3.unsat:
        out: dict[str, Any] = {
            "verdict": "PROVED",
            "vacuity_checked": check_vacuity,
            "detail": "Negated property is UNSAT under satisfiable assumptions.",
        }
        if vacuity_witness is not None:
            out["vacuity_witness"] = vacuity_witness
        return out
    if res == z3.sat:
        return {
            "verdict": "COUNTEREXAMPLE",
            "vacuity_checked": check_vacuity,
            "counterexample": _format_model(proof_solver.model()),
        }
    return {
        "verdict": "UNKNOWN",
        "vacuity_checked": check_vacuity,
        "reason_unknown": proof_solver.reason_unknown(),
    }


@mcp.tool()
def z3_info() -> dict[str, Any]:
    """Return Z3 solver version and recommended SMT-LIB2 theories."""
    return {
        "z3_version": z3.get_version_string(),
        "recommended_theories": [
            "QF_BV (fixed-width bit-vectors: wrap-around, bitfields, CRC, masks)",
            "QF_LIA / QF_NIA (integer arithmetic, buffer/window bounds)",
            "QF_AUFBV (arrays + bit-vectors: ring buffers, memory models)",
            "UF / Datatypes (finite state machines, protocol enums)",
        ],
        "max_timeout_ms": 60000,
        "max_batch_theorems": MAX_BATCH_THEOREMS,
    }


@mcp.tool()
def check_smt2(
    smt2: str,
    timeout_ms: int = 10000,
    get_model: bool = True,
    get_unsat_core: bool = False,
) -> dict[str, Any]:
    """Check satisfiability of an SMT-LIB2 script with Z3 and return model or unsat core.

    Do not include (check-sat) or (get-model) commands; provide declarations and (assert ...) forms.
    """
    solver = _build_solver(timeout_ms, unsat_core=get_unsat_core)
    try:
        solver.from_string(smt2)
    except Exception as exc:
        return {"status": "parse_error", "error": str(exc)}

    res = solver.check()
    result: dict[str, Any] = {"status": str(res)}
    if res == z3.sat and get_model:
        result["model"] = _format_model(solver.model())
    elif res == z3.unsat and get_unsat_core:
        result["unsat_core"] = [str(c) for c in solver.unsat_core()]
    elif res == z3.unknown:
        result["reason_unknown"] = solver.reason_unknown()
    return result


@mcp.tool()
def prove_property(
    declarations_and_assumptions_smt2: str,
    property_smt2: str,
    timeout_ms: int = 10000,
    check_vacuity: bool = True,
    return_witness: bool = True,
) -> dict[str, Any]:
    """Prove that `property_smt2` holds under `declarations_and_assumptions_smt2`.

    By default, first checks that the assumptions alone are satisfiable (anti-vacuity check)
    and returns a concrete `vacuity_witness` model alongside `PROVED`, then checks whether
    `assumptions AND (not property_smt2)` is UNSAT.
    Returns PROVED, COUNTEREXAMPLE (with concrete witness), VACUOUS_ASSUMPTIONS, UNKNOWN, or PARSE_ERROR.
    """
    return _prove_single(
        declarations_and_assumptions_smt2=declarations_and_assumptions_smt2,
        property_smt2=property_smt2,
        timeout_ms=timeout_ms,
        check_vacuity=check_vacuity,
        return_witness=return_witness,
    )


@mcp.tool()
def prove_batch(
    theorems: list[dict[str, Any]],
    default_timeout_ms: int = 10000,
    check_vacuity: bool = True,
    return_witness: bool = True,
) -> dict[str, Any]:
    """Prove up to 32 independent SMT-LIB2 theorems in a single round-trip.

    Each item must contain `declarations_and_assumptions_smt2` and `property_smt2`,
    and may optionally specify `id`, `timeout_ms`, `check_vacuity`, and `return_witness`.
    """
    if len(theorems) > MAX_BATCH_THEOREMS:
        return {
            "error": f"batch size {len(theorems)} exceeds limit {MAX_BATCH_THEOREMS}",
            "max_batch_theorems": MAX_BATCH_THEOREMS,
        }

    results: list[dict[str, Any]] = []
    proved = 0
    for idx, item in enumerate(theorems):
        if not isinstance(item, dict):
            results.append(
                {
                    "id": f"T{idx + 1}",
                    "verdict": "PARSE_ERROR",
                    "error": "theorem entry must be a mapping/object",
                }
            )
            continue

        tid = str(item.get("id") or f"T{idx + 1}")
        decls = item.get("declarations_and_assumptions_smt2")
        prop = item.get("property_smt2")
        if not isinstance(decls, str) or not isinstance(prop, str):
            results.append(
                {
                    "id": tid,
                    "verdict": "PARSE_ERROR",
                    "error": "item requires string fields declarations_and_assumptions_smt2 and property_smt2",
                }
            )
            continue

        try:
            t_ms = _parse_int(item.get("timeout_ms", default_timeout_ms), "timeout_ms")
            vac_flag = _parse_bool(item.get("check_vacuity", check_vacuity), "check_vacuity")
            wit_flag = _parse_bool(item.get("return_witness", return_witness), "return_witness")
        except ValueError as exc:
            results.append({"id": tid, "verdict": "PARSE_ERROR", "error": str(exc)})
            continue

        res = _prove_single(
            declarations_and_assumptions_smt2=decls,
            property_smt2=prop,
            timeout_ms=t_ms,
            check_vacuity=vac_flag,
            return_witness=wit_flag,
        )
        res["id"] = tid
        if res.get("verdict") == "PROVED":
            proved += 1
        results.append(res)

    total = len(results)
    return {
        "total": total,
        "proved": proved,
        "failed": total - proved,
        "all_proved": total > 0 and proved == total,
        "results": results,
    }


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()

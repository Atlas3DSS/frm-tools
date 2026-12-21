"""Layer 2 CLI: Inspect/invoke Layer-0 atomics, list Layer-1 functionals, run blind self-audit and ripple-plan."""
from __future__ import annotations

import argparse
import inspect
import json
import sys
from collections.abc import Sequence
from fractions import Fraction
from pathlib import Path
from typing import Any

from frm_tools.atomics import ATOMIC_MODULES, get_atomic, list_atomics
from frm_tools.atomics.integrity import loads_strict_json
from frm_tools.functionals import FUNCTIONAL_MODULES, list_functionals
from frm_tools.functionals.ripple_plan import build_ripple_manifest
from frm_tools.functionals.self_audit import audit_frm_repo

EXIT_PASS = 0
EXIT_FAIL = 2


def _json_normalize(obj: Any) -> Any:
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, Fraction):
        return {"fraction": f"{obj.numerator}/{obj.denominator}", "float": float(obj)}
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, dict):
        return {str(k): _json_normalize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_normalize(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return sorted(_json_normalize(v) for v in obj)
    return str(obj)


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(_json_normalize(payload), indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False))


def _coerce_arg(val: Any) -> Any:
    if isinstance(val, dict) and set(val.keys()) == {"fraction"} and isinstance(val["fraction"], str):
        return Fraction(val["fraction"])
    if isinstance(val, dict) and set(val.keys()) == {"bytes_utf8"} and isinstance(val["bytes_utf8"], str):
        return val["bytes_utf8"].encode("utf-8")
    return val


class _FailClosedParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise ValueError(message)


def build_parser() -> argparse.ArgumentParser:
    """Build strict CLI parser for Layer-0/1/2 operations."""
    p = _FailClosedParser(
        prog="frm-tools",
        description="Deterministic FRM Tools CLI (Layer 0 atomics, Layer 1 functionals, self-audit, ripple-plan).",
    )
    sub = p.add_subparsers(dest="command")

    p_la = sub.add_parser("list-atomics", help="List Layer-0 atomic modules and callables.")
    p_la.add_argument("--module", default=None, choices=sorted(ATOMIC_MODULES))

    p_lf = sub.add_parser("list-functionals", help="List Layer-1 functional modules and callables.")
    p_lf.add_argument("--module", default=None, choices=sorted(FUNCTIONAL_MODULES))

    p_ins = sub.add_parser("inspect-atomic", help="Inspect signature and docstring of a Layer-0 atomic.")
    p_ins.add_argument("name", help="Qualified atomic name (e.g. belnap.belnap_join).")

    p_inv = sub.add_parser("invoke", help="Invoke a Layer-0 atomic with strict RFC 8259 JSON args/kwargs.")
    p_inv.add_argument("name", help="Qualified atomic name (e.g. polytope.evaluate_halfspace).")
    p_inv.add_argument("--args", default="[]", help="JSON array of positional arguments.")
    p_inv.add_argument("--kwargs", default="{}", help="JSON object of keyword arguments.")

    p_sa = sub.add_parser("self-audit", help="Run deterministic blind FRM self-audit on a repository.")
    p_sa.add_argument("--root", default=".", help="Repository root directory.")

    p_rp = sub.add_parser("ripple-plan", help="Generate deterministic ripple manifest over ECOSYSTEM.md derivatives.")
    p_rp.add_argument("--root", default=".", help="Repository root directory.")
    p_rp.add_argument(
        "--changed-atomics",
        default=None,
        help="Comma-separated list of changed Layer-0 atomic modules for early-cutoff planning.",
    )
    p_rp.add_argument("--out", default=None, help="Optional output file path for canonical JSON manifest.")

    return p


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 on pass and 2 on fail-closed error."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_FAIL
        return EXIT_PASS if code == 0 else EXIT_FAIL
    except ValueError as exc:
        _emit({
            "schema": "frm_tools_cli/v1",
            "passed": False,
            "error": "CLI_ARGUMENT_ERROR",
            "message": str(exc),
            "certifies_zero_unknowns": False,
        })
        return EXIT_FAIL

    if not args.command:
        _emit({
            "schema": "frm_tools_cli/v1",
            "passed": False,
            "error": "MISSING_SUBCOMMAND",
            "message": "Specify a subcommand (--help for usage).",
            "certifies_zero_unknowns": False,
        })
        return EXIT_FAIL

    try:
        if args.command == "list-atomics":
            all_a = list_atomics()
            filtered = {args.module: all_a[args.module]} if args.module else all_a
            _emit({
                "schema": "frm_tools_cli/v1",
                "command": "list-atomics",
                "passed": True,
                "module_count": len(filtered),
                "atomic_count": sum(len(v) for v in filtered.values()),
                "atomics": filtered,
                "certifies_zero_unknowns": False,
            })
            return EXIT_PASS

        if args.command == "list-functionals":
            all_f = list_functionals()
            filtered = {args.module: all_f[args.module]} if args.module else all_f
            _emit({
                "schema": "frm_tools_cli/v1",
                "command": "list-functionals",
                "passed": True,
                "module_count": len(filtered),
                "functional_count": sum(len(v) for v in filtered.values()),
                "functionals": filtered,
                "certifies_zero_unknowns": False,
            })
            return EXIT_PASS

        if args.command == "inspect-atomic":
            fn = get_atomic(args.name)
            _emit({
                "schema": "frm_tools_cli/v1",
                "command": "inspect-atomic",
                "passed": True,
                "name": args.name,
                "module": fn.__module__,
                "signature": str(inspect.signature(fn)),
                "doc": inspect.getdoc(fn) or "",
                "certifies_zero_unknowns": False,
            })
            return EXIT_PASS

        if args.command == "invoke":
            fn = get_atomic(args.name)
            pos_raw = loads_strict_json(args.args)
            kw_raw = loads_strict_json(args.kwargs)
            if not isinstance(pos_raw, list):
                raise ValueError("--args must be a JSON array")
            if not isinstance(kw_raw, dict):
                raise ValueError("--kwargs must be a JSON object")
            pos = [_coerce_arg(v) for v in pos_raw]
            kw = {k: _coerce_arg(v) for k, v in kw_raw.items()}
            res = fn(*pos, **kw)
            _emit({
                "schema": "frm_tools_cli/v1",
                "command": "invoke",
                "passed": True,
                "atomic": args.name,
                "result": res,
                "certifies_zero_unknowns": False,
            })
            return EXIT_PASS

        if args.command == "self-audit":
            rep = audit_frm_repo(args.root)
            _emit(rep)
            return EXIT_PASS if rep["passed"] else EXIT_FAIL

        if args.command == "ripple-plan":
            changed = None
            if args.changed_atomics is not None:
                changed = [s.strip() for s in args.changed_atomics.split(",") if s.strip()]
            manifest = build_ripple_manifest(args.root, changed_atomics=changed)
            if args.out:
                out_p = Path(args.out)
                if ".." in out_p.parts:
                    raise ValueError("Parent traversal '..' forbidden in --out")
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(
                    json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n",
                    encoding="utf-8",
                )
            _emit(manifest)
            return EXIT_PASS

        raise ValueError(f"Unknown subcommand: {args.command}")
    except (ValueError, TypeError, OSError, KeyError) as exc:
        _emit({
            "schema": "frm_tools_cli/v1",
            "command": args.command,
            "passed": False,
            "error": type(exc).__name__,
            "message": str(exc),
            "certifies_zero_unknowns": False,
        })
        return EXIT_FAIL


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

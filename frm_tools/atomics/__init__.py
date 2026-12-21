"""Layer 0: Pure stdlib, deterministic, single-responsibility FRM atomics registry."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from . import belnap, graph_peel, holes, integrity, polytope, quotient, simplex, statistics, wald

ATOMIC_MODULES: dict[str, Any] = {
    "belnap": belnap,
    "graph_peel": graph_peel,
    "holes": holes,
    "integrity": integrity,
    "polytope": polytope,
    "quotient": quotient,
    "simplex": simplex,
    "statistics": statistics,
    "wald": wald,
}


def list_atomics() -> dict[str, list[str]]:
    """Return sorted mapping of atomic module name -> exported callable atomic names."""
    out: dict[str, list[str]] = {}
    for mod_name in sorted(ATOMIC_MODULES):
        mod = ATOMIC_MODULES[mod_name]
        fns = [
            name
            for name in sorted(getattr(mod, "__all__", ()))
            if callable(getattr(mod, name, None))
        ]
        out[mod_name] = fns
    return out


def get_atomic(qualified_name: str) -> Callable[..., Any]:
    """Resolve 'module.function' to a Layer 0 atomic callable (fail-closed)."""
    if not isinstance(qualified_name, str) or "." not in qualified_name:
        raise ValueError(f"Expected 'module.function', got {qualified_name!r}")
    mod_name, fn_name = qualified_name.split(".", 1)
    if mod_name not in ATOMIC_MODULES:
        raise ValueError(f"Unknown atomic module {mod_name!r}")
    mod = ATOMIC_MODULES[mod_name]
    if fn_name not in getattr(mod, "__all__", ()):
        raise ValueError(f"Unknown atomic {qualified_name!r}")
    fn = getattr(mod, fn_name)
    if not callable(fn):
        raise ValueError(f"Symbol {qualified_name!r} is not callable")
    return fn


__all__ = [
    "ATOMIC_MODULES",
    "belnap",
    "get_atomic",
    "graph_peel",
    "holes",
    "integrity",
    "list_atomics",
    "polytope",
    "quotient",
    "simplex",
    "statistics",
    "wald",
]

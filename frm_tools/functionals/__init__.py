"""Layer 1: Higher-order FRM functionals composed strictly from Layer 0 atomics."""
from __future__ import annotations

from . import (
    belnap_ledger,
    flat_projection_gate,
    polytope_filter,
    review_budget,
    ripple_plan,
    self_audit,
    sequential_test,
)

FUNCTIONAL_MODULES = {
    "belnap_ledger": belnap_ledger,
    "flat_projection_gate": flat_projection_gate,
    "polytope_filter": polytope_filter,
    "review_budget": review_budget,
    "ripple_plan": ripple_plan,
    "self_audit": self_audit,
    "sequential_test": sequential_test,
}


def list_functionals() -> dict[str, list[str]]:
    """Return sorted mapping of functional module name -> exported callable names."""
    out: dict[str, list[str]] = {}
    for mod_name in sorted(FUNCTIONAL_MODULES):
        mod = FUNCTIONAL_MODULES[mod_name]
        out[mod_name] = [
            name
            for name in sorted(getattr(mod, "__all__", ()))
            if callable(getattr(mod, name, None))
        ]
    return out


__all__ = [
    "FUNCTIONAL_MODULES",
    "belnap_ledger",
    "flat_projection_gate",
    "list_functionals",
    "polytope_filter",
    "review_budget",
    "ripple_plan",
    "self_audit",
    "sequential_test",
]

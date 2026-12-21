"""Layer 2 Facade: Unified backward-compatible surface across Layer 0 atomics, Layer 1 functionals, and t=0 CLI tools."""
from __future__ import annotations

import frm_experiment_gate
import frm_primitives
import frm_ratchet
import frm_review_budget
from frm_tools import atomics, functionals

LEGACY_MODULES = {
    "frm_experiment_gate": frm_experiment_gate,
    "frm_primitives": frm_primitives,
    "frm_ratchet": frm_ratchet,
    "frm_review_budget": frm_review_budget,
}

__all__ = [
    "LEGACY_MODULES",
    "atomics",
    "frm_experiment_gate",
    "frm_primitives",
    "frm_ratchet",
    "frm_review_budget",
    "functionals",
]

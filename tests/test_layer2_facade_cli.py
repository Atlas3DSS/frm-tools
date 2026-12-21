"""Unit and subprocess tests for Layer 2 facade and frm_tools CLI."""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from frm_tools import cli, facade

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(args: list[str]) -> tuple[int, dict]:
    proc = subprocess.run(
        [sys.executable, "-B", "-W", "error", "-m", "frm_tools", *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    payload = json.loads(proc.stdout)
    return proc.returncode, payload


class TestLayer2FacadeAndCli(unittest.TestCase):
    def test_facade_preserves_legacy_exports(self) -> None:
        for name in ("frm_ratchet", "frm_experiment_gate", "frm_review_budget", "frm_primitives"):
            self.assertIn(name, facade.LEGACY_MODULES)
            self.assertTrue(hasattr(facade, name))
        self.assertTrue(callable(facade.frm_ratchet.evaluate_family))
        self.assertTrue(callable(facade.frm_experiment_gate.exact_mcnemar_pvalue))
        self.assertTrue(callable(facade.frm_review_budget.check_repo_tiers))
        self.assertTrue(callable(facade.frm_primitives.validate_ratchet))

    def test_cli_list_inspect_and_invoke(self) -> None:
        rc, rep = _run_cli(["list-atomics"])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["module_count"], 9)
        self.assertGreaterEqual(rep["atomic_count"], 40)

        rc_f, rep_f = _run_cli(["list-functionals"])
        self.assertEqual(rc_f, 0)
        self.assertEqual(rep_f["module_count"], 7)

        rc_i, rep_i = _run_cli(["inspect-atomic", "belnap.belnap_join"])
        self.assertEqual(rc_i, 0)
        self.assertEqual(rep_i["module"], "frm_tools.atomics.belnap")

        rc_v, rep_v = _run_cli(["invoke", "belnap.belnap_join", "--args", '["10", "01"]'])
        self.assertEqual(rc_v, 0)
        self.assertEqual(rep_v["result"], "11")

        rc_p, rep_p = _run_cli([
            "invoke",
            "polytope.evaluate_halfspace",
            "--args",
            "[[3, 4], 10, [1, 1]]",
        ])
        self.assertEqual(rc_p, 0)
        self.assertTrue(rep_p["result"]["feasible"])
        self.assertEqual(rep_p["result"]["feasibility_bit"], 1)

    def test_cli_self_audit_and_ripple_plan(self) -> None:
        rc_sa, rep_sa = _run_cli(["self-audit", "--root", str(REPO_ROOT)])
        self.assertEqual(rc_sa, 0)
        self.assertTrue(rep_sa["passed"])

        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "ripple.json"
            rc_rp, rep_rp = _run_cli([
                "ripple-plan",
                "--root",
                str(REPO_ROOT),
                "--changed-atomics",
                "polytope,wald",
                "--out",
                str(out_file),
            ])
            self.assertEqual(rc_rp, 0)
            self.assertEqual(rep_rp["spawn_count"], 4)
            self.assertEqual(rep_rp["early_cutoff_count"], 15)
            written = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(written["manifest_sha256"], rep_rp["manifest_sha256"])

    def test_cli_fail_closed_errors(self) -> None:
        rc_bad, rep_bad = _run_cli(["invoke", "belnap.nope"])
        self.assertEqual(rc_bad, 2)
        self.assertFalse(rep_bad["passed"])

        rc_nan, rep_nan = _run_cli(["invoke", "belnap.belnap_join", "--args", "[NaN]"])
        self.assertEqual(rc_nan, 2)
        self.assertFalse(rep_nan["passed"])

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_empty = cli.main([])
        self.assertEqual(rc_empty, 2)
        self.assertEqual(json.loads(buf.getvalue())["error"], "MISSING_SUBCOMMAND")


if __name__ == "__main__":
    unittest.main()

"""Unit tests for pure-stdlib stress_fuzz_harness.py (Python 3.9-3.13)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import audit
import cli_hygiene
import stress_fuzz_harness as sfh


class StressFuzzHarnessTests(unittest.TestCase):
    def test_valid_and_cyclic_dag_generators_including_large_seeds(self) -> None:
        for seed in (42, 10**40):
            doc = sfh.generate_valid_dag_doc(seed, num_jobs=12)
            audit.validate_document(doc)
        boundary = sfh.generate_valid_dag_doc(43, num_jobs=6, boundary_minutes=True)
        audit.validate_document(boundary)
        deep = sfh.generate_valid_dag_doc(44, num_jobs=30, deep_chain=True)
        audit.validate_document(deep)

        for seed in (0, 1, 2, 10**40):
            cyc = sfh.generate_cyclic_dag_doc(seed)
            with self.assertRaisesRegex(ValueError, "cyclic"):
                audit.validate_document(cyc)

    def test_dag_aux_and_decoupled_congestion_smoke_and_worker_parity(self) -> None:
        r1 = sfh.evaluate_stress_report(
            dag_count=205,
            aux_count=60,
            congestion_count=80,
            seed=2026,
            brute_force_every=10,
            latency_sweep_every=10,
            workers=1,
        )
        r2 = sfh.evaluate_stress_report(
            dag_count=205,
            aux_count=60,
            congestion_count=80,
            seed=2026,
            brute_force_every=10,
            latency_sweep_every=10,
            workers=2,
        )
        self.assertEqual(r1["schema"], sfh.SCHEMA)
        self.assertEqual(r1["status"], "pass")
        self.assertEqual(r1["bg_gates_status"], "BG-001..015 UNRESOLVED")
        self.assertEqual(r1["authorizes"], [])
        self.assertEqual(r1["total_counterexamples"], 0)
        # Worker=1 vs Worker=2 must produce identical deterministic results SHA-256
        self.assertEqual(r1["deterministic_results_sha256"], r2["deterministic_results_sha256"])
        for k, v in cli_hygiene.FAIL_CLOSED_FLAGS.items():
            self.assertEqual(r1[k], v, f"flag mismatch: {k}")

        dag = r1["dag_fuzz"]
        self.assertEqual(dag["total_cases"], 205)
        self.assertGreater(dag["valid_dags_checked"], 0)
        self.assertGreater(dag["cyclic_dags_rejected"], 0)
        self.assertGreater(dag["brute_force_parity_checked"], 0)
        self.assertGreater(dag["latency_sweeps_checked"], 0)
        self.assertGreater(dag["boundary_0_10080_checked"], 0)
        self.assertGreater(dag["deep_chain_checked"], 0)
        self.assertFalse(dag["counterexamples_truncated"])
        self.assertEqual([r["nodes"] for r in dag["scaling_curve"]], [10, 50, 100, 250, 500])

        aux = r1["aux_fuzz"]
        self.assertEqual(aux["pack_idempotence_checked"], 60)
        self.assertEqual(aux["compaction_checked"], 60)
        self.assertEqual(aux["oracle_hygiene_checked"], 60)
        self.assertEqual(aux["counterexample_count"], 0)

        cong = r1["congestion_sweep"]
        self.assertEqual(cong["regime_count"], 16)
        self.assertEqual(cong["total_scenarios"], 80)
        # Decoupled invariance check: irreversible_violation_scenario_pct must be invariant across lag_max for fixed depth
        by_depth: dict[int, set[float]] = {}
        for row in cong["regimes"]:
            self.assertEqual(row["fixed_job_count"], sfh.CONGESTION_FIXED_JOBS)
            self.assertEqual(row["fixed_survey_lag_max_min"], sfh.CONGESTION_FIXED_SURVEY_LAG_MAX)
            by_depth.setdefault(row["cascade_depth"], set()).add(row["irreversible_violation_scenario_pct"])
        for depth, vals in by_depth.items():
            self.assertEqual(len(vals), 1, f"depth={depth} irreversible violation varied across evidence lag: {vals}")

    def test_zero_counts_and_counterexample_truncation_path(self) -> None:
        r0 = sfh.evaluate_stress_report(dag_count=0, aux_count=0, congestion_count=0, workers=1)
        self.assertEqual(r0["status"], "pass")
        self.assertEqual(r0["dag_fuzz"]["total_cases"], 0)
        self.assertEqual(r0["dag_fuzz"]["scaling_curve"], [])
        self.assertEqual(r0["congestion_sweep"]["total_scenarios"], 0)
        self.assertEqual(r0["congestion_sweep"]["regimes"], [])

        # Counterexample failure path (exit code 1) + truncation beyond MAX_COUNTEREXAMPLES
        with mock.patch.object(sfh.explorer_compaction, "compact_js", side_effect=RuntimeError("boom")):
            aux_fail = sfh.run_aux_fuzz(15, seed=2026)
            self.assertEqual(aux_fail["counterexample_count"], 15)
            self.assertTrue(aux_fail["counterexamples_truncated"])
            self.assertEqual(len(aux_fail["counterexamples"]), sfh.MAX_COUNTEREXAMPLES)

    def test_cli_json_exclusive_out_trailing_slash_symlink_and_negative_flags(self) -> None:
        script = str(REPO_ROOT / "stress_fuzz_harness.py")
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "stress-out.json"
            proc = subprocess.run(
                [sys.executable, "-B", script, "run", "--dag-count", "10", "--aux-count", "10",
                 "--congestion-count", "0", "--json", "--out", str(out_path)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            stdout_doc = json.loads(proc.stdout)
            file_doc = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(stdout_doc, file_doc)
            self.assertEqual(file_doc["status"], "pass")
            self.assertEqual(file_doc["congestion_sweep"]["total_scenarios"], 0)
            self.assertIsNone(cli_hygiene.find_host_path_leak(out_path.read_text(encoding="utf-8")))

            # Existing file, trailing slash, trailing /., directory, and symlink must ALL exit 2 cleanly
            symlink_target = Path(td) / "sym.json"
            os.symlink(str(Path(td) / "target.json"), str(symlink_target))
            bad_outs = [
                str(out_path),
                str(Path(td) / "slash_out") + "/",
                str(Path(td) / "dot_out") + "/.",
                str(Path(td)),
                str(symlink_target),
            ]
            for bad_out in bad_outs:
                p_bad = subprocess.run(
                    [sys.executable, "-B", script, "run", "--dag-count", "1", "--aux-count", "1",
                     "--congestion-count", "0", "--out", bad_out],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_bad.returncode, 2, f"expected rc=2 for {bad_out}, got {p_bad.returncode}")
                self.assertIn("error:", p_bad.stderr)
                self.assertNotIn("Traceback", p_bad.stderr)
                self.assertIsNone(cli_hygiene.find_host_path_leak(p_bad.stderr))

            # Negative counts, workers, and strides rejected fail-closed with rc=2
            for bad_args in (
                ["--dag-count", "-1"],
                ["--workers", "-2"],
                ["--brute-force-every", "-1"],
                ["--latency-sweep-every", "-1"],
            ):
                p_neg = subprocess.run(
                    [sys.executable, "-B", script, "run", *bad_args],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_neg.returncode, 2, f"expected rc=2 for {bad_args}")
                self.assertNotIn("Traceback", p_neg.stderr)

            # Plain OSError / ValueError in output handling returns clean rc=2 (no AttributeError)
            with mock.patch.object(sfh.safe_outputs, "preflight_exclusive_target", side_effect=OSError("disk full")):
                rc = sfh.main(["run", "--dag-count", "1", "--aux-count", "1", "--congestion-count", "0", "--out", "x.json"])
                self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()

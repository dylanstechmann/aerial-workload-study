"""Unit tests for pure-stdlib stress_fuzz_harness.py (Python 3.9-3.13)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import audit
import cli_hygiene
import stress_fuzz_harness as sfh


class StressFuzzHarnessTests(unittest.TestCase):
    def test_valid_and_cyclic_dag_generators(self) -> None:
        doc = sfh.generate_valid_dag_doc(42, num_jobs=12)
        audit.validate_document(doc)
        boundary = sfh.generate_valid_dag_doc(43, num_jobs=6, boundary_minutes=True)
        audit.validate_document(boundary)
        deep = sfh.generate_valid_dag_doc(44, num_jobs=30, deep_chain=True)
        audit.validate_document(deep)

        for seed in range(5):
            cyc = sfh.generate_cyclic_dag_doc(seed)
            with self.assertRaises(Exception):
                audit.validate_document(cyc)

    def test_dag_aux_and_congestion_smoke_zero_counterexamples(self) -> None:
        report = sfh.evaluate_stress_report(
            dag_count=60,
            aux_count=60,
            congestion_count=80,
            seed=2026,
            brute_force_every=5,
            latency_sweep_every=5,
            workers=1,
        )
        self.assertEqual(report["schema"], sfh.SCHEMA)
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["total_counterexamples"], 0)
        for k, v in cli_hygiene.FAIL_CLOSED_FLAGS.items():
            self.assertEqual(report[k], v, f"flag mismatch: {k}")

        dag = report["dag_fuzz"]
        self.assertEqual(dag["total_cases"], 60)
        self.assertGreater(dag["valid_dags_checked"], 0)
        self.assertGreater(dag["cyclic_dags_rejected"], 0)
        self.assertGreater(dag["brute_force_parity_checked"], 0)
        self.assertGreater(dag["latency_sweeps_checked"], 0)
        self.assertEqual([r["nodes"] for r in dag["scaling_curve"]], [10, 50, 100, 250, 500])

        aux = report["aux_fuzz"]
        self.assertEqual(aux["pack_idempotence_checked"], 60)
        self.assertEqual(aux["compaction_checked"], 60)
        self.assertEqual(aux["oracle_hygiene_checked"], 60)
        self.assertEqual(aux["counterexample_count"], 0)

        cong = report["congestion_sweep"]
        self.assertEqual(cong["regime_count"], 16)
        self.assertEqual(cong["total_scenarios"], 80)

    def test_cli_check_and_exclusive_out_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "stress-out.json"
            proc = subprocess.run(
                [sys.executable, "-B", str(REPO_ROOT / "stress_fuzz_harness.py"), "check", "--out", str(out_path)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("PASS:", proc.stdout)
            written = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(written["status"], "pass")
            self.assertEqual(written["total_counterexamples"], 0)
            self.assertIsNone(cli_hygiene.find_host_path_leak(out_path.read_text(encoding="utf-8")))

            # Exclusive target must refuse overwriting existing file
            proc_dup = subprocess.run(
                [sys.executable, "-B", str(REPO_ROOT / "stress_fuzz_harness.py"), "check", "--out", str(out_path)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_dup.returncode, 0)

            # Negative counts rejected fail-closed
            proc_neg = subprocess.run(
                [sys.executable, "-B", str(REPO_ROOT / "stress_fuzz_harness.py"), "run", "--dag-count", "-1"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_neg.returncode, 2)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for pure-stdlib stress_fuzz_harness.py (Python 3.9-3.13)."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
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
        self.assertGreater(aux["triage_checked"], 0)
        self.assertGreater(aux["staffing_checked"], 0)
        self.assertGreater(aux["report_verify_checked"], 0)
        self.assertEqual(aux["counterexample_count"], 0)

        cong = r1["congestion_sweep"]
        self.assertEqual(cong["regime_count"], 16)
        self.assertEqual(cong["total_scenarios"], 80)
        self.assertIs(cong["lag_invariance_verified"], True)
        self.assertEqual(cong["counterexample_count"], 0)
        self.assertEqual(cong["counterexamples"], [])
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
        self.assertEqual(r0["aux_fuzz"]["triage_checked"], 0)
        self.assertEqual(r0["aux_fuzz"]["staffing_checked"], 0)
        self.assertEqual(r0["aux_fuzz"]["report_verify_checked"], 0)
        self.assertEqual(r0["congestion_sweep"]["total_scenarios"], 0)
        self.assertEqual(r0["congestion_sweep"]["regimes"], [])
        self.assertIs(r0["congestion_sweep"]["lag_invariance_verified"], True)

        # Counterexample failure path (exit code 1) + truncation beyond MAX_COUNTEREXAMPLES
        with mock.patch.object(sfh.explorer_compaction, "compact_js", side_effect=RuntimeError("boom")):
            aux_fail = sfh.run_aux_fuzz(15, seed=2026)
            self.assertEqual(aux_fail["counterexample_count"], 15)
            self.assertTrue(aux_fail["counterexamples_truncated"])
            self.assertEqual(len(aux_fail["counterexamples"]), sfh.MAX_COUNTEREXAMPLES)

    def _make_valid_congestion_grid(self) -> dict[str, object]:
        rows = []
        for lag in sfh.CONGESTION_LAG_SCALES:
            for depth in sfh.CONGESTION_CASCADE_DEPTHS:
                rows.append(
                    {
                        "evidence_lag_max_min": lag,
                        "cascade_depth": depth,
                        "fixed_job_count": sfh.CONGESTION_FIXED_JOBS,
                        "fixed_survey_lag_max_min": sfh.CONGESTION_FIXED_SURVEY_LAG_MAX,
                        "scenarios": 2,
                        "peak_queue_p50": 2.0,
                        "peak_queue_p95": 3.0,
                        "peak_queue_max": 3,
                        "queue_job_minutes_p50": 40.0,
                        "queue_job_minutes_p95": 50.0,
                        "irreversible_violation_scenario_pct": 50.0,
                        "cascade_only_job_pct": 10.0,
                        "strict_on_time_upstream_receipt_only_job_pct": 2.0,
                    }
                )
        return {
            "total_scenarios": 32,
            "regime_count": 16,
            "regimes": rows,
            "elapsed_s": 0.001,
        }

    def test_fail_closed_lag_invariance_mismatch_fails_report_and_cli(self) -> None:
        good_sweep = self._make_valid_congestion_grid()
        with mock.patch.object(sfh, "run_congestion_sweep", return_value=good_sweep):
            rep_good = sfh.evaluate_stress_report(
                dag_count=0, aux_count=0, congestion_count=32, workers=1
            )
            self.assertEqual(rep_good["status"], "pass")
            self.assertIs(rep_good["congestion_sweep"]["lag_invariance_verified"], True)

        # Mutate one lag cell at cascade_depth=3 on an otherwise complete 16-regime grid.
        bad_sweep = json.loads(json.dumps(good_sweep))
        for row in bad_sweep["regimes"]:
            if row["cascade_depth"] == 3 and row["evidence_lag_max_min"] == 60:
                row["irreversible_violation_scenario_pct"] = 75.0
        with mock.patch.object(sfh, "run_congestion_sweep", return_value=bad_sweep):
            rep = sfh.evaluate_stress_report(
                dag_count=0, aux_count=0, congestion_count=32, workers=1
            )
            self.assertEqual(rep["status"], "fail")
            self.assertIs(rep["congestion_sweep"]["lag_invariance_verified"], False)
            self.assertEqual(rep["congestion_sweep"]["counterexample_count"], 1)
            self.assertEqual(rep["total_counterexamples"], 1)
            self.assertEqual(
                rep["congestion_sweep"]["counterexamples"][0]["kind"],
                "congestion_lag_invariance",
            )
            self.assertEqual(
                rep["congestion_sweep"]["counterexamples"][0]["cascade_depth"], 3
            )
            self.assertNotEqual(
                rep["deterministic_results_sha256"],
                rep_good["deterministic_results_sha256"],
            )

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = sfh.main(
                    ["run", "--dag-count", "0", "--aux-count", "0", "--congestion-count", "32"]
                )
            self.assertEqual(rc, 1)
            self.assertIn("FAIL:", out_buf.getvalue())
            self.assertIn("lag_inv=False", out_buf.getvalue())
            self.assertIn("(dag=0, aux=0, congestion=1)", out_buf.getvalue())
            stderr_fail = err_buf.getvalue()
            self.assertIn("- congestion_sweep [congestion_lag_invariance cascade_depth=3]:", stderr_fail)
            self.assertNotIn("elapsed=", stderr_fail)
            self.assertNotIn("sha256=", stderr_fail)
            self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_fail))

        # Partial, single-lag, duplicate, zero-regime, missing-key, bool, out-of-range,
        # non-numeric, non-list, and non-finite (NaN/Inf) grids must ALL fail closed cleanly
        # without uncaught exceptions and still emit valid canonical JSON.
        base_rows = good_sweep["regimes"]
        malformed_cases = [
            ("single-lag", {"total_scenarios": 2, "regime_count": 1, "regimes": [dict(base_rows[0])], "elapsed_s": 0.0}),
            ("missing-cell", {"total_scenarios": 30, "regime_count": 16, "regimes": [dict(r) for r in base_rows[:-1]], "elapsed_s": 0.0}),
            ("duplicate-cell", {"total_scenarios": 32, "regime_count": 16, "regimes": [dict(base_rows[0])] + [dict(r) for r in base_rows[:-1]], "elapsed_s": 0.0}),
            ("zero-regime-nonzero-count", {"total_scenarios": 0, "regime_count": 0, "regimes": [], "elapsed_s": 0.0}),
            ("non-list-regimes", {"total_scenarios": 32, "regime_count": 16, "regimes": 123, "elapsed_s": 0.0}),
            ("missing-pct-key", {"total_scenarios": 32, "regime_count": 16, "regimes": [{k: v for k, v in base_rows[0].items() if k != "irreversible_violation_scenario_pct"}] + [dict(r) for r in base_rows[1:]], "elapsed_s": 0.0}),
            ("string-pct", {"total_scenarios": 32, "regime_count": 16, "regimes": [{**base_rows[0], "irreversible_violation_scenario_pct": "bad"}] + [dict(r) for r in base_rows[1:]], "elapsed_s": 0.0}),
            ("bool-pct", {"total_scenarios": 32, "regime_count": 16, "regimes": [{**r, "irreversible_violation_scenario_pct": True} for r in base_rows], "elapsed_s": 0.0}),
            ("negative-pct", {"total_scenarios": 32, "regime_count": 16, "regimes": [{**r, "irreversible_violation_scenario_pct": -5.0} for r in base_rows], "elapsed_s": 0.0}),
            ("gt100-pct", {"total_scenarios": 32, "regime_count": 16, "regimes": [{**r, "irreversible_violation_scenario_pct": 150.0} for r in base_rows], "elapsed_s": 0.0}),
            ("nan-pct", {"total_scenarios": 32, "regime_count": 16, "regimes": [{**base_rows[0], "irreversible_violation_scenario_pct": float("nan")}] + [dict(r) for r in base_rows[1:]], "elapsed_s": 0.0}),
            ("inf-pct", {"total_scenarios": 32, "regime_count": 16, "regimes": [{**r, "irreversible_violation_scenario_pct": float("inf")} for r in base_rows], "elapsed_s": 0.0}),
            ("nan-peak-queue", {"total_scenarios": 32, "regime_count": 16, "regimes": [{**base_rows[0], "peak_queue_p50": float("nan")}] + [dict(r) for r in base_rows[1:]], "elapsed_s": 0.0}),
            ("nan-total-scenarios", {"total_scenarios": float("nan"), "regime_count": 16, "regimes": [dict(r) for r in base_rows], "elapsed_s": 0.0}),
            ("nan-elapsed-s", {"total_scenarios": 32, "regime_count": 16, "regimes": [dict(r) for r in base_rows], "elapsed_s": float("nan")}),
        ]
        cyclic_cong: dict[str, object] = {
            "total_scenarios": 32,
            "regime_count": 16,
            "regimes": [dict(r) for r in base_rows],
            "elapsed_s": 0.0,
        }
        cyclic_cong["self_ref"] = cyclic_cong
        malformed_cases.append(("cyclic-cong", cyclic_cong))

        class _BoomKey:
            def __str__(self) -> str:
                raise RuntimeError("boom str")

            def __repr__(self) -> str:
                raise RuntimeError("boom repr")

        path_key_cong: dict[object, object] = {
            "total_scenarios": 32,
            "regime_count": 16,
            "regimes": [dict(r) for r in base_rows],
            "elapsed_s": 0.0,
            Path("/" + "home/alice/secret"): "val",
            _BoomKey(): "val2",
        }
        malformed_cases.append(("hostile-non-str-keys", path_key_cong))
        malformed_cases.append(
            (
                "huge-int-pct",
                {
                    "total_scenarios": 32,
                    "regime_count": 16,
                    "regimes": [{**base_rows[0], "irreversible_violation_scenario_pct": 10**400}]
                    + [dict(r) for r in base_rows[1:]],
                    "elapsed_s": 0.0,
                },
            )
        )
        malformed_cases.append(
            (
                "boom-repr-regime-count",
                {
                    "total_scenarios": 32,
                    "regime_count": _BoomKey(),
                    "regimes": [dict(r) for r in base_rows],
                    "elapsed_s": 0.0,
                },
            )
        )
        malformed_cases.append(
            (
                "boom-repr-row-fields",
                {
                    "total_scenarios": 32,
                    "regime_count": 16,
                    "regimes": [
                        {**base_rows[0], "cascade_depth": _BoomKey()},
                        {**base_rows[1], "irreversible_violation_scenario_pct": _BoomKey()},
                    ]
                    + [dict(r) for r in base_rows[2:]],
                    "elapsed_s": 0.0,
                },
            )
        )

        class _BoomFloat(float):
            def __repr__(self) -> str:
                raise RuntimeError("boom float repr")

        class _BoomStr(str):
            def __str__(self) -> str:
                raise RuntimeError("boom str str")

        class _BoomEqStr(str):
            def __eq__(self, other: object) -> bool:
                raise RuntimeError("boom str eq")

            __hash__ = str.__hash__

        class _BoomList(list):
            def __len__(self) -> int:
                raise RuntimeError("boom list len")

            def __iter__(self):
                raise RuntimeError("boom list iter")

        class _BoomDict(dict):
            def keys(self):
                raise RuntimeError("boom dict keys")

            def get(self, key: object, default: object = None) -> object:
                raise RuntimeError("boom dict get")

            def __contains__(self, key: object) -> bool:
                raise RuntimeError("boom dict contains")

        class _BoomDictGetOnly(dict):
            def get(self, key: object, default: object = None) -> object:
                raise RuntimeError("boom dict get")

        malformed_cases.extend(
            [
                (
                    "oversized-int-lag-5000",
                    {
                        "total_scenarios": 32,
                        "regime_count": 16,
                        "regimes": [{**base_rows[0], "evidence_lag_max_min": 10**5000}]
                        + [dict(r) for r in base_rows[1:]],
                        "elapsed_s": 0.0,
                    },
                ),
                (
                    "oversized-int-extra-5000",
                    {
                        "total_scenarios": 32,
                        "regime_count": 16,
                        "regimes": [dict(r) for r in base_rows],
                        "elapsed_s": 0.0,
                        "extra": -(10**5000),
                    },
                ),
                (
                    "hostile-float-and-str-subclasses",
                    {
                        "total_scenarios": 32,
                        "regime_count": 16,
                        "regimes": [dict(r) for r in base_rows],
                        "elapsed_s": 0.0,
                        _BoomStr("k"): _BoomFloat("nan"),
                    },
                ),
                (
                    "boom-list-regimes",
                    {
                        "total_scenarios": 32,
                        "regime_count": 16,
                        "regimes": _BoomList(base_rows),
                        "elapsed_s": 0.0,
                    },
                ),
                (
                    "boom-dict-row",
                    {
                        "total_scenarios": 32,
                        "regime_count": 16,
                        "regimes": [_BoomDict(base_rows[0])] + [dict(r) for r in base_rows[1:]],
                        "elapsed_s": 0.0,
                    },
                ),
                ("boom-dict-top-level", _BoomDict(good_sweep)),
                (
                    "boom-eq-str-key",
                    {
                        _BoomEqStr("regime_count"): 16,
                        "regimes": [dict(r) for r in base_rows],
                    },
                ),
                ("empty-dict-missing-total-scenarios", {}),
                ("none-payload", None),
                ("list-payload", []),
                ("bool-total-scenarios", {"total_scenarios": True, "regime_count": 16, "regimes": [dict(r) for r in base_rows], "elapsed_s": 0.0}),
                ("negative-total-scenarios", {"total_scenarios": -5, "regime_count": 16, "regimes": [dict(r) for r in base_rows], "elapsed_s": 0.0}),
                ("under-count-total-scenarios", {"total_scenarios": 15, "regime_count": 16, "regimes": [dict(r) for r in base_rows], "elapsed_s": 0.0}),
                ("surrogate-string-value", {"total_scenarios": 32, "regime_count": 16, "regimes": [dict(r) for r in base_rows], "elapsed_s": 0.0, "extra": "bad\udcff"}),
                ("host-leak-string-value", {"total_scenarios": 32, "regime_count": 16, "regimes": [dict(r) for r in base_rows], "elapsed_s": 0.0, "extra": "/" + "home/alice/secret"}),
                ("unc-leak-string-value", {"total_scenarios": 32, "regime_count": 16, "regimes": [dict(r) for r in base_rows], "elapsed_s": 0.0, "extra": "\\\\" + "server\\share\\Users\\dave\\secret.json"}),
                ("tab-leak-string-value", {"total_scenarios": 32, "regime_count": 16, "regimes": [dict(r) for r in base_rows], "elapsed_s": 0.0, "extra": "/" + "home/\talice/secret.json"}),
                ("surrogate-str-key", {"total_scenarios": 32, "regime_count": 16, "regimes": [dict(r) for r in base_rows], "elapsed_s": 0.0, "bad\udcff": 1}),
                ("host-leak-str-key", {"total_scenarios": 32, "regime_count": 16, "regimes": [dict(r) for r in base_rows], "elapsed_s": 0.0, "/" + "home/alice/k": 1}),
            ]
        )

        cyclic_list: list[object] = []
        cyclic_list.append(cyclic_list)
        malformed_cases.append(
            (
                "cyclic-list",
                {
                    "total_scenarios": 32,
                    "regime_count": 16,
                    "regimes": [dict(r) for r in base_rows],
                    "elapsed_s": 0.0,
                    "cyc": cyclic_list,
                },
            )
        )

        # Shared-reference exponential DAG (depth 25 -> 2^25 paths), wide list/dict (50k-100k items),
        # and colliding keys must stay fast, retain keys, and emit bounded JSON << MAX_OUTPUT_BYTES.
        shared_dag: dict[str, object] = {"leaf": 1}
        for _ in range(25):
            shared_dag = {"a": shared_dag, "b": shared_dag}
        t0_dag = time.perf_counter()
        with mock.patch.object(
            sfh,
            "run_congestion_sweep",
            return_value={
                "total_scenarios": 32,
                "regime_count": 16,
                "regimes": [dict(r) for r in base_rows],
                "elapsed_s": 0.0,
                "dag": shared_dag,
            },
        ):
            rep_dag = sfh.evaluate_stress_report(dag_count=0, aux_count=0, congestion_count=32, workers=1)
        self.assertLess(time.perf_counter() - t0_dag, 3.0)
        self.assertEqual(rep_dag["status"], "fail")
        self.assertIs(rep_dag["congestion_sweep"]["lag_invariance_verified"], False)
        dag_bytes = cli_hygiene.canonical_json_bytes(rep_dag)
        self.assertLess(len(dag_bytes), sfh.MAX_OUTPUT_BYTES)
        self.assertIsInstance(json.loads(dag_bytes.decode("utf-8")), dict)

        for wide_label, wide_payload in (
            ("wide-100k-list", {"total_scenarios": 32, "regime_count": 16, "regimes": [0] * 100_000, "elapsed_s": 0.0}),
            ("wide-50k-dict", {f"k{i}": i for i in range(50_000)}),
        ):
            t0_w = time.perf_counter()
            with mock.patch.object(sfh, "run_congestion_sweep", return_value=wide_payload):
                rep_w = sfh.evaluate_stress_report(dag_count=0, aux_count=0, congestion_count=32, workers=1)
            self.assertLess(time.perf_counter() - t0_w, 3.0, wide_label)
            self.assertEqual(rep_w["status"], "fail", wide_label)
            w_bytes = cli_hygiene.canonical_json_bytes(rep_w)
            self.assertLess(len(w_bytes), sfh.MAX_OUTPUT_BYTES, wide_label)

        class _CollidingKey:
            pass

        colliding_dict: dict[object, object] = {
            "total_scenarios": 32,
            "regime_count": 16,
            "regimes": [dict(r) for r in base_rows],
            "elapsed_s": 0.0,
        }
        for idx_k in range(1500):
            colliding_dict[_CollidingKey()] = idx_k
        with mock.patch.object(sfh, "run_congestion_sweep", return_value=colliding_dict):
            rep_col = sfh.evaluate_stress_report(dag_count=0, aux_count=0, congestion_count=32, workers=1)
        self.assertEqual(rep_col["status"], "fail")
        col_keys = [k for k in rep_col["congestion_sweep"] if k.startswith("<non-str-key:_CollidingKey>")]
        self.assertEqual(len(col_keys), 1500)
        self.assertIsInstance(json.loads(cli_hygiene.canonical_json_bytes(rep_col).decode("utf-8")), dict)

        # Deterministic O(1) amortized lookup check on _sanitize_json_key() via counting dict.
        class _CountingDict(dict):
            def __init__(self) -> None:
                super().__init__()
                self.lookups = 0

            def __contains__(self, key: object) -> bool:
                self.lookups += 1
                return super().__contains__(key)

        cd = _CountingDict()
        ns: dict[str, int] = {}
        for idx_c in range(500):
            sk = sfh._sanitize_json_key(_CollidingKey(), cd, ns)
            cd[sk] = idx_c
        self.assertEqual(len(cd), 500)
        self.assertLessEqual(cd.lookups, 1500)

        # _emit_failure_diagnostics() redacts hostile details, interleaves sections round-robin,
        # and emits truncation footer when any single section hit counterexamples_truncated=True.
        synth_report = {
            "status": "fail",
            "total_counterexamples": 13,
            "dag_fuzz": {
                "counterexample_count": 12,
                "counterexamples_truncated": True,
                "counterexamples": [
                    {"kind": "dag_err", "seed": s, "detail": f"err \x1b[31m /" + f"home/alice/f{s}.json"}
                    for s in range(10)
                ],
            },
            "aux_fuzz": {
                "counterexample_count": 1,
                "counterexamples_truncated": False,
                "counterexamples": [
                    {"kind": "aux_err", "index": 0, "detail": "aux fail \\\\" + "server\\share\\Users\\dave\\x.json"}
                ],
            },
            "congestion_sweep": {"counterexample_count": 0, "counterexamples_truncated": False, "counterexamples": [], "lag_invariance_verified": True},
        }
        diag_buf = io.StringIO()
        with contextlib.redirect_stderr(diag_buf):
            sfh._emit_failure_diagnostics(synth_report)
        diag_txt = diag_buf.getvalue()
        self.assertIn("- dag_fuzz [dag_err seed=0]:", diag_txt)
        self.assertIn("- aux_fuzz [aux_err index=0]:", diag_txt)
        self.assertIn("additional counterexamples truncated (total=13)", diag_txt)
        for forbidden in ("alice", "dave", "server", "\x1b"):
            self.assertNotIn(forbidden, diag_txt)

        # Single-section >10 truncation (len(lines) == 10 <= limit) MUST still print truncation footer.
        single_sec_report = {
            "status": "fail",
            "total_counterexamples": 15,
            "dag_fuzz": {
                "counterexample_count": 15,
                "counterexamples_truncated": True,
                "counterexamples": [{"kind": "dag_err", "seed": s, "detail": f"d{s}"} for s in range(10)],
            },
            "aux_fuzz": {"counterexample_count": 0, "counterexamples_truncated": False, "counterexamples": []},
            "congestion_sweep": {"counterexample_count": 0, "counterexamples_truncated": False, "counterexamples": [], "lag_invariance_verified": True},
        }
        diag_single = io.StringIO()
        with contextlib.redirect_stderr(diag_single):
            sfh._emit_failure_diagnostics(single_sec_report)
        self.assertIn("additional counterexamples truncated (total=15)", diag_single.getvalue())

        # CLI non-json mode must also survive empty/non-dict cong_res without KeyError and emit stderr diagnostics.
        with mock.patch.object(sfh, "run_congestion_sweep", return_value={}):
            out_buf_empty = io.StringIO()
            err_buf_empty = io.StringIO()
            with contextlib.redirect_stdout(out_buf_empty), contextlib.redirect_stderr(err_buf_empty):
                rc_empty = sfh.main(
                    ["run", "--dag-count", "0", "--aux-count", "0", "--congestion-count", "32"]
                )
            self.assertEqual(rc_empty, 1)
            self.assertIn("FAIL:", out_buf_empty.getvalue())
            self.assertIn("- congestion_sweep", err_buf_empty.getvalue())

        # Top-level dict subclass with congestion_count=0 must NOT silently coerce to plain dict.
        with mock.patch.object(
            sfh,
            "run_congestion_sweep",
            return_value=_BoomDictGetOnly({"total_scenarios": 0, "regime_count": 0, "regimes": [], "elapsed_s": 0.0}),
        ):
            rep_sub0 = sfh.evaluate_stress_report(dag_count=0, aux_count=0, congestion_count=0, workers=1)
            self.assertEqual(rep_sub0["status"], "fail")
            self.assertIs(rep_sub0["congestion_sweep"]["lag_invariance_verified"], False)

        # BoomList in regimes with congestion_count=0 must also fail closed without raising.
        with mock.patch.object(
            sfh,
            "run_congestion_sweep",
            return_value={"total_scenarios": 0, "regime_count": 0, "regimes": _BoomList(), "elapsed_s": 0.0},
        ):
            rep_list0 = sfh.evaluate_stress_report(dag_count=0, aux_count=0, congestion_count=0, workers=1)
            self.assertEqual(rep_list0["status"], "fail")
            self.assertIs(rep_list0["congestion_sweep"]["lag_invariance_verified"], False)

        deep_nan: dict[str, object] = {"leaf": float("nan")}
        for _ in range(1500):
            deep_nan = {"n": deep_nan}
        malformed_cases.append(
            (
                "deep-1500-nan",
                {
                    "total_scenarios": 32,
                    "regime_count": 16,
                    "regimes": [dict(r) for r in base_rows],
                    "elapsed_s": 0.0,
                    "deep": deep_nan,
                },
            )
        )

        for label, bad_payload in malformed_cases:
            with self.subTest(malformed_grid=label):
                with mock.patch.object(sfh, "run_congestion_sweep", return_value=bad_payload):
                    rep_bad = sfh.evaluate_stress_report(
                        dag_count=0, aux_count=0, congestion_count=32, workers=1
                    )
                    self.assertEqual(rep_bad["status"], "fail", label)
                    self.assertIs(rep_bad["congestion_sweep"]["lag_invariance_verified"], False, label)
                    self.assertGreaterEqual(rep_bad["congestion_sweep"]["counterexample_count"], 1, label)
                    raw = cli_hygiene.canonical_json_bytes(rep_bad)
                    raw_text = raw.decode("utf-8")
                    self.assertIsNone(cli_hygiene.find_host_path_leak(raw_text), label)
                    self.assertNotIn("alice", raw_text, label)
                    self.assertIsInstance(json.loads(raw_text), dict)

        # congestion_count == 0 must also fail closed on non-empty 16-row grids, bool/non-zero regime_count,
        # non-list empty regimes (None, {}, ()), and non-finite total_scenarios/elapsed_s.
        zero_count_malformed = [
            ("zero-with-16-rows", json.loads(json.dumps(good_sweep))),
            ("zero-with-bool-count", {"total_scenarios": 0, "regime_count": False, "regimes": [], "elapsed_s": 0.0}),
            ("zero-with-nonzero-total", {"total_scenarios": 5, "regime_count": 0, "regimes": [], "elapsed_s": 0.0}),
            ("zero-with-bool-total", {"total_scenarios": False, "regime_count": 0, "regimes": [], "elapsed_s": 0.0}),
            ("zero-with-missing-total", {"regime_count": 0, "regimes": [], "elapsed_s": 0.0}),
            ("zero-with-none-regimes", {"total_scenarios": 0, "regime_count": 0, "regimes": None, "elapsed_s": 0.0}),
            ("zero-with-dict-regimes", {"total_scenarios": 0, "regime_count": 0, "regimes": {}, "elapsed_s": 0.0}),
            ("zero-with-tuple-regimes", {"total_scenarios": 0, "regime_count": 0, "regimes": (), "elapsed_s": 0.0}),
            ("zero-with-nan-total", {"total_scenarios": float("nan"), "regime_count": 0, "regimes": [], "elapsed_s": 0.0}),
            ("zero-with-inf-elapsed", {"total_scenarios": 0, "regime_count": 0, "regimes": [], "elapsed_s": float("inf")}),
        ]
        for label, bad_zero in zero_count_malformed:
            with self.subTest(malformed_zero=label):
                with mock.patch.object(sfh, "run_congestion_sweep", return_value=bad_zero):
                    rep_bad = sfh.evaluate_stress_report(
                        dag_count=0, aux_count=0, congestion_count=0, workers=1
                    )
                    self.assertEqual(rep_bad["status"], "fail", label)
                    self.assertIs(rep_bad["congestion_sweep"]["lag_invariance_verified"], False, label)
                    self.assertGreaterEqual(rep_bad["congestion_sweep"]["counterexample_count"], 1, label)
                    raw = cli_hygiene.canonical_json_bytes(rep_bad)
                    self.assertIsInstance(json.loads(raw.decode("utf-8")), dict)

    def test_expanded_aux_fuzz_engines_and_fail_closed_detection(self) -> None:
        aux = sfh.run_aux_fuzz(25, seed=2026)
        self.assertEqual(aux["triage_checked"], 2)
        self.assertEqual(aux["staffing_checked"], 2)
        self.assertEqual(aux["report_verify_checked"], 2)
        self.assertEqual(aux["counterexample_count"], 0)

        # Prove each new engine check catches injected violations fail-closed.
        with mock.patch.object(
            sfh.review_triage, "simulate_review_triage", side_effect=RuntimeError("triage boom")
        ):
            bad_rt = sfh.run_aux_fuzz(1, seed=2026)
            self.assertEqual(bad_rt["counterexample_count"], 1)
            self.assertEqual(bad_rt["counterexamples"][0]["kind"], "review_triage_exception")

        with mock.patch.object(
            sfh.staffing_envelope, "sweep_document", side_effect=RuntimeError("staffing boom")
        ):
            bad_se = sfh.run_aux_fuzz(1, seed=2026)
            self.assertEqual(bad_se["counterexample_count"], 1)
            self.assertEqual(bad_se["counterexamples"][0]["kind"], "staffing_envelope_exception")

        with mock.patch.object(
            sfh.explorer_report_verify,
            "verify_report_bundle_bytes",
            side_effect=RuntimeError("verify boom"),
        ):
            bad_erv = sfh.run_aux_fuzz(1, seed=2026)
            self.assertEqual(bad_erv["counterexample_count"], 1)
            self.assertEqual(bad_erv["counterexamples"][0]["kind"], "report_verify_exception")

        # Return-value invariant mutations (both structural and deep non-early-return paths)
        # must trigger invariant/parity counterexamples without leaking raw paths.
        orig_triage = sfh.review_triage.simulate_review_triage

        def _drop_pol_cmp(*a, **kw):
            out = orig_triage(*a, **kw)
            out["policy_comparison"] = None
            return out

        with mock.patch.object(sfh.review_triage, "simulate_review_triage", side_effect=_drop_pol_cmp):
            inv_rt = sfh.run_aux_fuzz(1, seed=2026)
            self.assertEqual(inv_rt["counterexample_count"], 1)
            self.assertEqual(inv_rt["counterexamples"][0]["kind"], "review_triage_invariant")

        orig_cmp = sfh.review_triage.compare_handoff_documents

        def _flip_self_diff(doc_a, doc_b, *a, **kw):
            out = orig_cmp(doc_a, doc_b, *a, **kw)
            if doc_a is doc_b:
                out["changed_job_count"] = 1
            return out

        with mock.patch.object(sfh.review_triage, "compare_handoff_documents", side_effect=_flip_self_diff):
            inv_cmp = sfh.run_aux_fuzz(1, seed=2026)
            self.assertEqual(inv_cmp["counterexample_count"], 1)
            self.assertEqual(inv_cmp["counterexamples"][0]["kind"], "review_triage_invariant")
            self.assertIn("self-diff", inv_cmp["counterexamples"][0]["detail"])

        orig_sweep = sfh.staffing_envelope.sweep_document

        def _corrupt_frontier_threshold(*a, **kw):
            out = orig_sweep(*a, **kw)
            first_f = out["document"]["frontiers"][0]
            first_key = next(iter(first_f["min_shift_duration_for_zero_carryover_by_start"]))
            first_f["min_shift_duration_for_zero_carryover_by_start"][first_key] = 99999
            return out

        with mock.patch.object(sfh.staffing_envelope, "sweep_document", side_effect=_corrupt_frontier_threshold):
            inv_se = sfh.run_aux_fuzz(1, seed=2026)
            self.assertEqual(inv_se["counterexample_count"], 1)
            self.assertEqual(inv_se["counterexamples"][0]["kind"], "staffing_envelope_invariant")
            self.assertIn("frontier zero-carryover mismatch", inv_se["counterexamples"][0]["detail"])

        with mock.patch.object(
            sfh.staffing_envelope,
            "verify_wait_times_against_audit",
            return_value=["synthetic wait mismatch"],
        ):
            inv_wait = sfh.run_aux_fuzz(1, seed=2026)
            self.assertEqual(inv_wait["counterexample_count"], 1)
            self.assertEqual(inv_wait["counterexamples"][0]["kind"], "staffing_envelope_invariant")
            self.assertIn("synthetic wait mismatch", inv_wait["counterexamples"][0]["detail"])

        orig_verify = sfh.explorer_report_verify.verify_report_bundle_bytes
        mutated_artifacts = {"hits": 0}

        def _flip_unsafe_io_and_name(items, *a, **kw):
            out = orig_verify(items, *a, **kw)
            if (
                not kw
                and isinstance(items, list)
                and items
                and isinstance(items[0][1], bytes)
                and len(items[0][1]) < 1024
            ):
                out["unsafe_io"] = not bool(out.get("unsafe_io"))
                self.assertTrue(out.get("artifacts"), "expected non-empty artifacts in mocked verifier output")
                mutated_artifacts["hits"] += 1
                out["artifacts"][0]["name"] = "\\\\" + "server\\share\\Users\\dave\\leak.json"
            return out

        with mock.patch.object(
            sfh.explorer_report_verify, "verify_report_bundle_bytes", side_effect=_flip_unsafe_io_and_name
        ):
            inv_erv = sfh.run_aux_fuzz(1, seed=2026)
            self.assertGreaterEqual(mutated_artifacts["hits"], 1)
            self.assertEqual(inv_erv["counterexample_count"], 1)
            self.assertEqual(inv_erv["counterexamples"][0]["kind"], "report_verify_parity")
            detail_erv = inv_erv["counterexamples"][0]["detail"]
            self.assertIn("unsafe_io parity mismatch", detail_erv)
            self.assertIn("artifact display-name parity mismatch", detail_erv)
            self.assertNotIn("dave", detail_erv.lower())

        # Direct entrypoints wire _resolve_workers() into ProcessPoolExecutor for workers=0 and absurdly large values.
        seen_pool_workers: list[int] = []

        class _SpyPool:
            def __init__(self, *, max_workers: int) -> None:
                seen_pool_workers.append(max_workers)

            def __enter__(self) -> "_SpyPool":
                return self

            def __exit__(self, *exc: object) -> bool:
                return False

            def map(self, fn, iterable):
                return [fn(item) for item in iterable]

        cpu_n = os.cpu_count() or 1
        max_w = max(1, cpu_n * 2)
        with mock.patch.object(sfh, "ProcessPoolExecutor", _SpyPool):
            sfh.run_congestion_sweep(16, seed=2026, workers=0)
            sfh.run_congestion_sweep(16, seed=2026, workers=10_000)
            sfh.run_dag_fuzz(max_w * 4, seed=2026, brute_force_every=0, latency_sweep_every=0, workers=10_000)
        if cpu_n > 1:
            self.assertIn(min(cpu_n, 16), seen_pool_workers)
        self.assertIn(min(max_w, 16), seen_pool_workers)
        self.assertIn(max_w, seen_pool_workers)
        self.assertEqual(sfh.GENERATOR_VERSION, "3")

        # Direct Python APIs must reject negative or bool counts fail-closed.
        for bad_val in (-1, True, False):
            with self.assertRaises(ValueError):
                sfh.run_dag_fuzz(bad_val)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                sfh.run_aux_fuzz(bad_val)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                sfh.run_aux_fuzz(1, bundle_pipeline_every=bad_val)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                sfh.run_congestion_sweep(bad_val)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                sfh.evaluate_stress_report(dag_count=bad_val, aux_count=0, congestion_count=0)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                sfh.evaluate_stress_report(dag_count=0, aux_count=0, congestion_count=0, bundle_pipeline_every=bad_val)  # type: ignore[arg-type]

        # Hygiene helpers redact host paths, control chars, and lone surrogates.
        sample = "err \x1b[31m\x9b\udcff at /" + "home/\udcffalice/secret.json"
        cleaned = sfh._redact_cli_error(sample, REPO_ROOT)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x9b", cleaned)
        self.assertFalse(cli_hygiene.has_surrogates(cleaned))
        self.assertIsNone(cli_hygiene.find_host_path_leak(cleaned))
        self.assertNotIn("alice", cleaned)
        fin, trunc = sfh._finalize_errors([sample], REPO_ROOT)
        self.assertFalse(trunc)
        self.assertEqual(len(fin), 1)
        self.assertFalse(cli_hygiene.has_surrogates(fin[0]))
        self.assertIsNone(cli_hygiene.find_host_path_leak(fin[0]))

    def test_cli_check_subprocess_deterministic_atomic_out_and_surrogate_rejection(self) -> None:
        script = str(REPO_ROOT / "stress_fuzz_harness.py")
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "nested" / "check-out.json"
            p1 = subprocess.run(
                [sys.executable, "-B", script, "check", "--json", "--out", str(out_path)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)
            self.assertEqual(p1.stderr, "")
            doc1 = json.loads(p1.stdout)
            self.assertEqual(doc1, json.loads(out_path.read_text(encoding="utf-8")))
            self.assertEqual(doc1["status"], "pass")
            self.assertEqual(doc1["total_counterexamples"], 0)
            self.assertIs(doc1["congestion_sweep"]["lag_invariance_verified"], True)
            self.assertGreater(doc1["aux_fuzz"]["triage_checked"], 0)
            self.assertGreater(doc1["aux_fuzz"]["staffing_checked"], 0)
            self.assertGreater(doc1["aux_fuzz"]["report_verify_checked"], 0)
            self.assertIsNone(cli_hygiene.find_host_path_leak(p1.stdout))
            self.assertEqual(list(out_path.parent.glob("*.tmp")), [])

            # check --out must atomically overwrite an existing regular file with identical det_sha256.
            out_buf2 = io.StringIO()
            err_buf2 = io.StringIO()
            with contextlib.redirect_stdout(out_buf2), contextlib.redirect_stderr(err_buf2):
                rc2 = sfh.main(["check", "--json", "--out", str(out_path)])
            self.assertEqual(rc2, 0, err_buf2.getvalue())
            self.assertEqual(err_buf2.getvalue(), "")
            doc2 = json.loads(out_buf2.getvalue())
            self.assertEqual(doc1["deterministic_results_sha256"], doc2["deterministic_results_sha256"])
            self.assertEqual(doc2, json.loads(out_path.read_text(encoding="utf-8")))

            # check --out must reject symlinks, directories, trailing slash, and /. with REPORT_WRITE_FAILED:
            sym_path = Path(td) / "sym-check.json"
            os.symlink(str(out_path), str(sym_path))
            for bad_out in (
                str(sym_path),
                str(Path(td)),
                str(Path(td) / "slash_dir") + "/",
                str(Path(td) / "dot_dir") + "/.",
            ):
                err_bad = io.StringIO()
                with contextlib.redirect_stderr(err_bad):
                    rc_bad = sfh.main(["check", "--out", bad_out])
                self.assertEqual(rc_bad, 2, f"expected rc=2 for {bad_out}: {err_bad.getvalue()}")
                err_txt_bad = err_bad.getvalue()
                self.assertIn("REPORT_WRITE_FAILED:", err_txt_bad)
                self.assertNotIn("Traceback", err_txt_bad)
                self.assertFalse(cli_hygiene.has_surrogates(err_txt_bad))
                self.assertIsNone(cli_hygiene.find_host_path_leak(err_txt_bad))

            # Lone UTF-16 surrogate --out rejected at preflight for both check and run.
            surr_out = f"{td}/bad\udcff.json"
            for argv in (["check", "--out", surr_out], ["run", "--out", surr_out]):
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    rc = sfh.main(argv)
                self.assertEqual(rc, 2)
                err_txt = err_buf.getvalue()
                self.assertIn("REPORT_WRITE_FAILED:", err_txt)
                self.assertIn("surrogate", err_txt)
                self.assertFalse(cli_hygiene.has_surrogates(err_txt))
                self.assertIsNone(cli_hygiene.find_host_path_leak(err_txt))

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
            self.assertIs(file_doc["congestion_sweep"]["lag_invariance_verified"], True)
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
                err_bad = io.StringIO()
                with contextlib.redirect_stderr(err_bad):
                    rc_bad = sfh.main(
                        ["run", "--dag-count", "1", "--aux-count", "1", "--congestion-count", "0", "--out", bad_out]
                    )
                self.assertEqual(rc_bad, 2, f"expected rc=2 for {bad_out}, got {rc_bad}")
                err_txt_bad = err_bad.getvalue()
                self.assertIn("REPORT_WRITE_FAILED:", err_txt_bad)
                self.assertNotIn("Traceback", err_txt_bad)
                self.assertIsNone(cli_hygiene.find_host_path_leak(err_txt_bad))

            # Symlink-parent and non-directory-parent --out rejected cleanly for both check and run.
            sym_parent = Path(td) / "sym_parent"
            os.symlink(str(Path(td) / "nested"), str(sym_parent))
            file_parent = Path(td) / "file_parent"
            file_parent.write_text("not a dir", encoding="utf-8")
            for subcmd in ("check", "run"):
                for parent_bad in (str(sym_parent / "out.json"), str(file_parent / "out.json")):
                    err_buf = io.StringIO()
                    with contextlib.redirect_stderr(err_buf):
                        rc = sfh.main([subcmd, "--out", parent_bad])
                    self.assertEqual(rc, 2, f"{subcmd} {parent_bad}: {err_buf.getvalue()}")
                    self.assertIn("REPORT_WRITE_FAILED:", err_buf.getvalue())
                    self.assertIsNone(cli_hygiene.find_host_path_leak(err_buf.getvalue()))

            # Negative counts, workers, and strides rejected fail-closed with rc=2 and USAGE_ERROR:
            for bad_args in (
                ["--dag-count", "-1"],
                ["--aux-count", "-1"],
                ["--congestion-count", "-1"],
                ["--workers", "-2"],
                ["--brute-force-every", "-1"],
                ["--latency-sweep-every", "-1"],
            ):
                err_neg = io.StringIO()
                with contextlib.redirect_stderr(err_neg):
                    rc_neg = sfh.main(["run", *bad_args])
                self.assertEqual(rc_neg, 2, f"expected rc=2 for {bad_args}")
                err_txt_neg = err_neg.getvalue()
                self.assertIn("USAGE_ERROR:", err_txt_neg)
                self.assertNotIn("Traceback", err_txt_neg)
                self.assertIsNone(cli_hygiene.find_host_path_leak(err_txt_neg))

            # Non-integer --seed and leading/mid-username control-split / repr()-escaped host paths never leak usernames.
            for adv_argv in (
                ["run", "--seed", "abc"],
                ["/" + "home/\udcffalice/bad"],
                ["/" + "home/al\udcffzelda/bad"],
                ["run", "--seed", "/" + "home/\talice/bad"],
                ["run", "--seed", "/" + "home/al\tzelda/bad"],
                ["check", "--bad-/" + "home/\talice/bad"],
                ["check", "--bad-/" + "home/al\tzelda/bad"],
                ["check", "--bad-/" + "home/al\nzelda/bad"],
                ["check", "--bad-/" + "Users/al\nzelda/bad"],
                ["check", "--bad-C:\\" + "Users\\al\nzelda\\bad"],
                ["check", "--bad-C:\\" + "Users\\al\nzelda"],
                ["check", "--bad-C:\\" + "Users\\al\nzelda/bad"],
                ["run", "--seed", "C:/" + "Users\\al\tzelda\\bad"],
                ["run", "--seed", "C:\\" + "Users\\First Zelda/bad"],
                ["run", "--seed", "C:/" + "Users/First Zelda\\bad"],
                ["check", "--bad-C:\\" + "Users\\First Zelda/bad"],
                ["check", "--bad-C:/" + "Users/First Zelda\\bad"],
                ["run", "--seed", "C:/" + "Users/First Zelda/bad"],
                ["check", "--bad-C:/" + "Users/First Zelda/bad"],
                ["run", "--seed", "C:\\" + "Users\\al\tzelda\\bad"],
                ["run", "--seed", "C:\\" + "Users\\al\udcffzelda\\bad"],
                [
                    "run",
                    "--dag-count",
                    "0",
                    "--aux-count",
                    "0",
                    "--congestion-count",
                    "0",
                    "--out",
                    "/" + "home/\talice/missing_dir_xyz/out.json",
                ],
                [
                    "run",
                    "--dag-count",
                    "0",
                    "--aux-count",
                    "0",
                    "--congestion-count",
                    "0",
                    "--out",
                    "/" + "home/al\tzelda/missing_dir_xyz/out.json",
                ],
                [
                    "run",
                    "--dag-count",
                    "0",
                    "--aux-count",
                    "0",
                    "--congestion-count",
                    "0",
                    "--out",
                    "/" + "home/al\nzelda/missing_dir_xyz/out.json",
                ],
            ):
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    try:
                        rc = sfh.main(adv_argv)
                    except SystemExit as exc:
                        rc = exc.code
                self.assertEqual(rc, 2, f"expected rc=2 for {adv_argv!r}")
                err_txt = err_buf.getvalue()
                for secret in ("alice", "zelda", "Zelda"):
                    self.assertNotIn(secret, err_txt, f"username leaked for {adv_argv!r}: {err_txt!r}")
                self.assertFalse(cli_hygiene.has_surrogates(err_txt))
                self.assertIsNone(cli_hygiene.find_host_path_leak(err_txt))

            # Plain OSError / ValueError in output handling returns clean rc=2 with REPORT_WRITE_FAILED:
            err_buf = io.StringIO()
            with mock.patch.object(sfh.safe_outputs, "preflight_exclusive_target", side_effect=OSError("disk full")):
                with contextlib.redirect_stderr(err_buf):
                    rc = sfh.main(["run", "--dag-count", "1", "--aux-count", "1", "--congestion-count", "0", "--out", "x.json"])
            self.assertEqual(rc, 2)
            self.assertIn("REPORT_WRITE_FAILED:", err_buf.getvalue())

            # Wide dict starting with 6 non-string keys must trigger upfront MAX_CONGESTION_JSON_NODES bound
            # and return early WITHOUT ever invoking _exact_str_lookup; a non-oversized dict starting with
            # 6 non-string keys must also return early on len(json_issues) >= max_json_issues without scanning.
            wide_early_bad = {i: i for i in range(6)}
            for j in range(sfh.MAX_CONGESTION_JSON_NODES + 500):
                wide_early_bad[f"k{j}"] = 0
            narrow_early_bad = {i: i for i in range(6)}
            for j in range(100):
                narrow_early_bad[f"k{j}"] = 0
            with mock.patch.object(sfh, "_exact_str_lookup", side_effect=AssertionError("must not scan")):
                ok_wide, ce_wide, tot_wide = sfh._verify_congestion_lag_invariance(wide_early_bad, 16)
                self.assertFalse(ok_wide)
                self.assertEqual(tot_wide, 1)
                self.assertTrue(any("node count exceeds" in c.get("detail", "") for c in ce_wide), ce_wide)

                ok_narrow, ce_narrow, tot_narrow = sfh._verify_congestion_lag_invariance(narrow_early_bad, 16)
                self.assertFalse(ok_narrow)
                self.assertEqual(tot_narrow, 5)
                self.assertEqual(len(ce_narrow), 5)

    def test_wave29_v3_bundle_pipeline_cli_hygiene_deep_and_oracle_roundtrip(self) -> None:
        import explorer_bundle_oracle as ebo
        import explorer_report_verify as erv

        self.assertEqual(sfh.GENERATOR_VERSION, "3")
        rep = sfh.evaluate_stress_report(
            dag_count=20,
            aux_count=20,
            congestion_count=32,
            seed=2026,
            brute_force_every=10,
            latency_sweep_every=10,
            bundle_pipeline_every=20,
            workers=1,
        )
        self.assertEqual(rep["status"], "pass")
        self.assertEqual(rep["generator_version"], "3")
        self.assertEqual(rep["aux_fuzz"]["bundle_pipeline_checked"], 1)
        self.assertEqual(rep["aux_fuzz"]["cli_hygiene_deep_checked"], 20)
        self.assertEqual(rep["total_counterexamples"], 0)

        # Round-trip real v3 stress-fuzz report through both Python Oracle and CLI report verifier.
        raw = cli_hygiene.canonical_json_bytes(rep)
        o_res = ebo.verify_v8_bundle_bytes([("stress-v3.json", raw)])
        v_res = erv.verify_report_bundle_bytes([("stress-v3.json", raw)], repo_root=REPO_ROOT)
        self.assertIs(o_res["valid"], True, o_res["errors"])
        self.assertIs(v_res["valid"], True, v_res["errors"])
        self.assertIs(o_res["artifacts"][0]["summary"]["deterministic_results_sha256_verified"], True)
        self.assertIs(o_res["artifacts"][0]["summary"]["lag_invariance_verified"], True)
        self.assertFalse(cli_hygiene.contains_float(v_res))

        # Negative --bundle-pipeline-every rejected fail-closed with rc=2 and USAGE_ERROR:.
        err_neg = io.StringIO()
        with contextlib.redirect_stderr(err_neg):
            rc_neg = sfh.main(["run", "--bundle-pipeline-every", "-1"])
        self.assertEqual(rc_neg, 2)
        self.assertIn("USAGE_ERROR:", err_neg.getvalue())
        self.assertIsNone(cli_hygiene.find_host_path_leak(err_neg.getvalue()))

        # Mocked failure returns & exceptions in v3 fuzzers record counterexamples, advance bundle_ord, and fail-close status.
        seen_ords: list[int] = []
        def _fake_bp(case_ord: int, _seed: int) -> list[str]:
            seen_ords.append(case_ord)
            if case_ord == 0:
                raise RuntimeError("boom0")
            return [f"case_ord={case_ord}: synthetic mismatch"]

        with (
            mock.patch.object(sfh, "_check_bundle_pipeline_fuzz_case", side_effect=_fake_bp),
            mock.patch.object(sfh, "_check_cli_hygiene_deep_fuzz_case", return_value=["sample=0 leaked"]),
        ):
            fail_rep = sfh.evaluate_stress_report(
                dag_count=0,
                aux_count=2,
                congestion_count=0,
                seed=11,
                bundle_pipeline_every=1,
                workers=1,
            )
        self.assertEqual(seen_ords, [0, 1])
        self.assertEqual(fail_rep["status"], "fail")
        self.assertEqual(fail_rep["aux_fuzz"]["bundle_pipeline_checked"], 1)
        kinds = [c["kind"] for c in fail_rep["aux_fuzz"]["counterexamples"]]
        self.assertIn("cli_hygiene_deep_invariant", kinds)
        self.assertIn("bundle_pipeline_exception", kinds)
        self.assertIn("bundle_pipeline_invariant", kinds)
        o_fail = ebo.verify_v8_bundle_bytes([("fail.json", cli_hygiene.canonical_json_bytes(fail_rep))])
        self.assertIs(o_fail["valid"], True, o_fail["errors"])

        # Multi-worker run_aux_fuzz parity for bundle_pipeline_every > 0
        r_w1 = sfh.evaluate_stress_report(
            dag_count=0, aux_count=2, congestion_count=0, seed=19, bundle_pipeline_every=1, workers=1
        )
        r_w2 = sfh.evaluate_stress_report(
            dag_count=0, aux_count=2, congestion_count=0, seed=19, bundle_pipeline_every=1, workers=2
        )
        self.assertEqual(r_w1["deterministic_results_sha256"], r_w2["deterministic_results_sha256"])
        self.assertEqual(r_w2["aux_fuzz"]["bundle_pipeline_checked"], 2)


if __name__ == "__main__":
    unittest.main()

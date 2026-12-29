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
            with contextlib.redirect_stdout(out_buf):
                rc = sfh.main(
                    ["run", "--dag-count", "0", "--aux-count", "0", "--congestion-count", "32"]
                )
            self.assertEqual(rc, 1)
            self.assertIn("FAIL:", out_buf.getvalue())
            self.assertIn("lag_inv=False", out_buf.getvalue())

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
            ]
        )

        # CLI non-json mode must also survive empty/non-dict cong_res without KeyError.
        with mock.patch.object(sfh, "run_congestion_sweep", return_value={}):
            out_buf_empty = io.StringIO()
            with contextlib.redirect_stdout(out_buf_empty):
                rc_empty = sfh.main(
                    ["run", "--dag-count", "0", "--aux-count", "0", "--congestion-count", "32"]
                )
            self.assertEqual(rc_empty, 1)
            self.assertIn("FAIL:", out_buf_empty.getvalue())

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

        # Return-value invariant mutations (non-exception paths) must trigger invariant counterexamples.
        orig_triage = sfh.review_triage.simulate_review_triage

        def _drop_pol_cmp(*a, **kw):
            out = orig_triage(*a, **kw)
            out["policy_comparison"] = None
            return out

        with mock.patch.object(sfh.review_triage, "simulate_review_triage", side_effect=_drop_pol_cmp):
            inv_rt = sfh.run_aux_fuzz(1, seed=2026)
            self.assertEqual(inv_rt["counterexample_count"], 1)
            self.assertEqual(inv_rt["counterexamples"][0]["kind"], "review_triage_invariant")

        orig_sweep = sfh.staffing_envelope.sweep_document

        def _empty_frontiers(*a, **kw):
            out = orig_sweep(*a, **kw)
            out["document"]["frontiers"] = []
            return out

        with mock.patch.object(sfh.staffing_envelope, "sweep_document", side_effect=_empty_frontiers):
            inv_se = sfh.run_aux_fuzz(1, seed=2026)
            self.assertEqual(inv_se["counterexample_count"], 1)
            self.assertEqual(inv_se["counterexamples"][0]["kind"], "staffing_envelope_invariant")

        orig_verify = sfh.explorer_report_verify.verify_report_bundle_bytes

        def _leak_mv_item(items, *a, **kw):
            out = orig_verify(items, *a, **kw)
            if isinstance(items, list) and items and isinstance(items[0][1], memoryview):
                out["errors"] = list(out.get("errors", [])) + ["leaked /" + "home/alice/x.json"]
            return out

        with mock.patch.object(sfh.explorer_report_verify, "verify_report_bundle_bytes", side_effect=_leak_mv_item):
            inv_erv = sfh.run_aux_fuzz(1, seed=2026)
            self.assertEqual(inv_erv["counterexample_count"], 1)
            self.assertEqual(inv_erv["counterexamples"][0]["kind"], "report_verify_parity")

        # Direct Python APIs must reject negative or bool counts fail-closed.
        for bad_val in (-1, True, False):
            with self.assertRaises(ValueError):
                sfh.run_dag_fuzz(bad_val)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                sfh.run_aux_fuzz(bad_val)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                sfh.run_congestion_sweep(bad_val)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                sfh.evaluate_stress_report(dag_count=bad_val, aux_count=0, congestion_count=0)  # type: ignore[arg-type]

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
            p2 = subprocess.run(
                [sys.executable, "-B", script, "check", "--json", "--out", str(out_path)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            self.assertEqual(p2.stderr, "")
            doc2 = json.loads(p2.stdout)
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
                p_bad = subprocess.run(
                    [sys.executable, "-B", script, "check", "--out", bad_out],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_bad.returncode, 2, f"expected rc=2 for {bad_out}: {p_bad.stderr}")
                self.assertIn("REPORT_WRITE_FAILED:", p_bad.stderr)
                self.assertNotIn("Traceback", p_bad.stderr)
                self.assertFalse(cli_hygiene.has_surrogates(p_bad.stderr))
                self.assertIsNone(cli_hygiene.find_host_path_leak(p_bad.stderr))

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
                p_bad = subprocess.run(
                    [sys.executable, "-B", script, "run", "--dag-count", "1", "--aux-count", "1",
                     "--congestion-count", "0", "--out", bad_out],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_bad.returncode, 2, f"expected rc=2 for {bad_out}, got {p_bad.returncode}")
                self.assertIn("REPORT_WRITE_FAILED:", p_bad.stderr)
                self.assertNotIn("Traceback", p_bad.stderr)
                self.assertIsNone(cli_hygiene.find_host_path_leak(p_bad.stderr))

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
                p_neg = subprocess.run(
                    [sys.executable, "-B", script, "run", *bad_args],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_neg.returncode, 2, f"expected rc=2 for {bad_args}")
                self.assertIn("USAGE_ERROR:", p_neg.stderr)
                self.assertNotIn("Traceback", p_neg.stderr)
                self.assertIsNone(cli_hygiene.find_host_path_leak(p_neg.stderr))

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


if __name__ == "__main__":
    unittest.main()

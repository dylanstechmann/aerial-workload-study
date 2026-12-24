from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import artifact_bundle_diff as abd
import artifact_bundle_export as abe
import artifact_bundle_series as abs_mod
import artifact_bundle_verify as abv
import cli_hygiene
import explorer_report_inspector as eri
import review_triage
import safe_outputs
from tests import _node_harness


ROOT = Path(__file__).resolve().parent.parent
BASE_PATH = ROOT / "handoffs.json"
DEP_PATH = ROOT / "handoffs-with-dependencies.json"
DELAYED_PATH = ROOT / "handoffs-with-delayed-evidence.json"


def _contains_float(obj) -> bool:
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, float):
            return True
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _export_bundle(
    out_dir: Path,
    *,
    handoffs_path: Path,
    baseline_path: Path | None = None,
    shifts=None,
    triage_policy: str = review_triage.POLICY_ROOT_CAUSE_FIRST,
    triage_review_minutes: int = 10,
    as_of: int | None = 55,
    compare_from: int | None = 46,
    envelope_shift_starts=None,
    envelope_shift_durations=None,
    envelope_review_minutes=None,
    envelope_sla_max_wait: int | None = 20,
    decision_job_id: str | None = None,
    decision: str | None = None,
    decision_as_of: int | None = None,
    include_handoffs: bool = True,
) -> dict:
    return abe.export_bundle(
        handoffs_path=handoffs_path,
        out_dir=out_dir,
        baseline_path=baseline_path,
        as_of=as_of,
        compare_from=compare_from,
        shifts=shifts if shifts is not None else [("shift-01", 55, 75)],
        triage_policy=triage_policy,
        triage_review_minutes=triage_review_minutes,
        envelope_shift_starts=envelope_shift_starts if envelope_shift_starts is not None else [55],
        envelope_shift_durations=(
            envelope_shift_durations if envelope_shift_durations is not None else [20, 30]
        ),
        envelope_review_minutes=(
            envelope_review_minutes if envelope_review_minutes is not None else [10]
        ),
        envelope_sla_max_wait=envelope_sla_max_wait,
        decision_job_id=decision_job_id,
        decision=decision,
        decision_as_of=decision_as_of,
        include_handoffs=include_handoffs,
        repo_root=ROOT,
    )


def _assert_hygiene_and_flags(tc: unittest.TestCase, report: dict) -> None:
    tc.assertFalse(_contains_float(report))
    for flag, expected in cli_hygiene.FAIL_CLOSED_FLAGS.items():
        tc.assertIs(report[flag], expected, flag)
    tc.assertEqual(report["authorizes"], [])
    tc.assertEqual(report["bg_gates_status"], "BG-001..015 UNRESOLVED")
    raw_text = cli_hygiene.canonical_json_bytes(report).decode("utf-8")
    tc.assertIsNone(cli_hygiene.find_host_path_leak(raw_text), raw_text)
    tc.assertNotIn(str(ROOT), raw_text)
    tc.assertEqual(cli_hygiene.find_forbidden_privacy_keys(report), [])


def _assert_pair_parity(
    tc: unittest.TestCase,
    pair_entry: dict,
    direct_diff_report: dict,
    label: str,
) -> None:
    tc.assertIs(direct_diff_report["valid"], True, direct_diff_report["errors"])
    dd = direct_diff_report["diff"]
    tc.assertEqual(pair_entry["summary"], direct_diff_report["summary"], f"{label}: summary")
    tc.assertEqual(pair_entry["identical"], dd["identical"], f"{label}: identical")
    tc.assertEqual(pair_entry["regressions"], dd["regressions"], f"{label}: regressions")
    tc.assertEqual(pair_entry["improvements"], dd["improvements"], f"{label}: improvements")
    tc.assertEqual(
        pair_entry["handoffs_lineage_diff"],
        dd["handoffs_lineage_diff"],
        f"{label}: handoffs_lineage_diff",
    )
    tc.assertEqual(
        pair_entry["schema_inventory"], dd["schema_inventory"], f"{label}: schema_inventory"
    )
    tc.assertEqual(
        pair_entry["generator_drift"], dd["generator_drift"], f"{label}: generator_drift"
    )


def _assert_series_reversal_antisymmetry(
    tc: unittest.TestCase, fwd: dict, rev: dict
) -> None:
    tc.assertIs(fwd["valid"], True, fwd["errors"])
    tc.assertIs(rev["valid"], True, rev["errors"])
    n = fwd["summary"]["bundle_count"]
    tc.assertEqual(rev["summary"]["bundle_count"], n)
    n_steps = n - 1
    tc.assertEqual(fwd["summary"]["step_count"], n_steps)
    tc.assertEqual(rev["summary"]["step_count"], n_steps)

    fs, rs = fwd["summary"], rev["summary"]
    tc.assertEqual(fs["all_identical"], rs["all_identical"])
    tc.assertEqual(fs["total_step_regressions"], rs["total_step_improvements"])
    tc.assertEqual(fs["total_step_improvements"], rs["total_step_regressions"])
    tc.assertEqual(fs["net_regression_count"], rs["net_improvement_count"])
    tc.assertEqual(fs["net_improvement_count"], rs["net_regression_count"])
    tc.assertEqual(fs["tracked_metric_count"], rs["tracked_metric_count"])
    tc.assertEqual(fs["non_monotonic_metric_count"], rs["non_monotonic_metric_count"])
    tc.assertEqual(fs["boolean_step_regression_count"], rs["boolean_step_improvement_count"])
    tc.assertEqual(fs["boolean_step_improvement_count"], rs["boolean_step_regression_count"])
    tc.assertEqual(fs["boolean_net_regression_count"], rs["boolean_net_improvement_count"])
    tc.assertEqual(fs["boolean_net_improvement_count"], rs["boolean_net_regression_count"])
    tc.assertEqual(
        fs["non_monotonic_boolean_metric_count"], rs["non_monotonic_boolean_metric_count"]
    )
    tc.assertEqual(fs["telescoping_exact"], rs["telescoping_exact"])
    tc.assertEqual(fs["generator_drift_step_count"], rs["generator_drift_step_count"])

    fser, rser = fwd["series"], rev["series"]
    tc.assertEqual(fser["telescoping_audit"], rser["telescoping_audit"])

    # Exact ledger reconciliation: metric_series + boolean_cell_summary == total step ledgers
    for label_side, rep_side in (("fwd", fwd), ("rev", rev)):
        ms_list = rep_side["series"]["metric_series"]
        bcs = rep_side["series"]["boolean_cell_summary"]
        tc.assertEqual(
            sum(m["regressing_steps"] for m in ms_list) + bcs["step_regression_count"],
            rep_side["summary"]["total_step_regressions"],
            f"{label_side}: step regression reconciliation",
        )
        tc.assertEqual(
            sum(m["improving_steps"] for m in ms_list) + bcs["step_improvement_count"],
            rep_side["summary"]["total_step_improvements"],
            f"{label_side}: step improvement reconciliation",
        )

    # Campaign drift step indices map i -> (n_steps - 1 - i)
    for drift_key in ("lineage_change_steps", "schema_churn_steps", "generator_drift_steps"):
        expected_rev = sorted((n_steps - 1 - i) for i in fser["campaign_drift"][drift_key])
        tc.assertEqual(rser["campaign_drift"][drift_key], expected_rev, drift_key)
    tc.assertEqual(
        fser["campaign_drift"]["all_bundles_identical"],
        rser["campaign_drift"]["all_bundles_identical"],
    )

    def _inv_ledger(entries: list[dict]) -> list[dict]:
        return [
            {
                "after": e["before"],
                "before": e["after"],
                "delta": (-e["delta"] if e["delta"] is not None else None),
                "metric": e["metric"],
                "schema": e["schema"],
                "scope": e["scope"],
            }
            for e in entries
        ]

    def _strip_dir(entries: list[dict]) -> list[dict]:
        return [{k: v for k, v in e.items() if k != "direction"} for e in entries]

    # Step-by-step reversal
    for i in range(n_steps):
        f_step = fser["steps"][i]
        r_step = rser["steps"][n_steps - 1 - i]
        tc.assertEqual(f_step["from_label"], r_step["to_label"])
        tc.assertEqual(f_step["to_label"], r_step["from_label"])
        tc.assertEqual(f_step["identical"], r_step["identical"])
        tc.assertEqual(
            _strip_dir(f_step["regressions"]), _inv_ledger(r_step["improvements"])
        )
        tc.assertEqual(
            _strip_dir(f_step["improvements"]), _inv_ledger(r_step["regressions"])
        )

    # Net reversal
    tc.assertEqual(fser["net"]["from_label"], rser["net"]["to_label"])
    tc.assertEqual(fser["net"]["to_label"], rser["net"]["from_label"])
    tc.assertEqual(
        _strip_dir(fser["net"]["regressions"]), _inv_ledger(rser["net"]["improvements"])
    )
    tc.assertEqual(
        _strip_dir(fser["net"]["improvements"]), _inv_ledger(rser["net"]["regressions"])
    )

    # Metric series reversal
    traj_swap = {
        "constant": "constant",
        "strictly_improving": "strictly_regressing",
        "strictly_regressing": "strictly_improving",
        "monotonically_non_worsening": "monotonically_non_improving",
        "monotonically_non_improving": "monotonically_non_worsening",
        "non_monotonic": "non_monotonic",
        "partial_presence": "partial_presence",
    }
    tc.assertEqual(len(fser["metric_series"]), len(rser["metric_series"]))
    for fm, rm in zip(fser["metric_series"], rser["metric_series"]):
        key = (fm["schema"], fm["scope"], fm["metric"])
        tc.assertEqual((rm["schema"], rm["scope"], rm["metric"]), key)
        tc.assertEqual(fm["direction"], rm["direction"], key)
        tc.assertEqual(fm["kind"], rm["kind"], key)
        tc.assertEqual(fm["values"], list(reversed(rm["values"])), key)
        tc.assertEqual(fm["present"], list(reversed(rm["present"])), key)
        tc.assertEqual(
            fm["step_deltas"],
            [(-d if d is not None else None) for d in reversed(rm["step_deltas"])],
            key,
        )
        if fm["net_delta"] is None:
            tc.assertIsNone(rm["net_delta"], key)
        else:
            tc.assertEqual(fm["net_delta"], -rm["net_delta"], key)
        if fm["step_delta_sum"] is None:
            tc.assertIsNone(rm["step_delta_sum"], key)
        else:
            tc.assertEqual(fm["step_delta_sum"], -rm["step_delta_sum"], key)
        tc.assertEqual(fm["telescoping_exact"], rm["telescoping_exact"], key)
        tc.assertEqual(fm["improving_steps"], rm["regressing_steps"], key)
        tc.assertEqual(fm["regressing_steps"], rm["improving_steps"], key)
        tc.assertEqual(fm["unchanged_steps"], rm["unchanged_steps"], key)
        tc.assertEqual(fm["null_transition_steps"], rm["null_transition_steps"], key)
        tc.assertEqual(fm["trajectory"], traj_swap[rm["trajectory"]], key)

        # Feasibility transitions swap cleanly
        tc.assertEqual(
            len(fm["feasibility_transitions"]), len(rm["feasibility_transitions"]), key
        )
        ft_swap = {
            "feasible -> infeasible": "infeasible -> feasible",
            "infeasible -> feasible": "feasible -> infeasible",
        }
        for fx, rx in zip(
            fm["feasibility_transitions"], reversed(rm["feasibility_transitions"])
        ):
            tc.assertEqual(fx["step_index"], n_steps - 1 - rx["step_index"], key)
            tc.assertEqual(fx["from_label"], rx["to_label"], key)
            tc.assertEqual(fx["to_label"], rx["from_label"], key)
            tc.assertEqual(fx["before"], rx["after"], key)
            tc.assertEqual(fx["after"], rx["before"], key)
            tc.assertEqual(fx["transition"], ft_swap[rx["transition"]], key)

    # Entry-by-entry reversal antisymmetry on non_monotonic_metrics
    fnm = fser["non_monotonic_metrics"]
    rnm = rser["non_monotonic_metrics"]
    tc.assertEqual(len(fnm), len(rnm))
    for fx, rx in zip(fnm, rnm):
        nm_key = (fx["schema"], fx["scope"], fx["metric"])
        tc.assertEqual((rx["schema"], rx["scope"], rx["metric"]), nm_key)
        tc.assertEqual(fx["kind"], rx["kind"], nm_key)
        tc.assertEqual(fx["direction"], rx["direction"], nm_key)
        tc.assertEqual(fx["present"], list(reversed(rx["present"])), nm_key)
        tc.assertEqual(fx["values"], list(reversed(rx["values"])), nm_key)
        tc.assertEqual(
            fx["step_deltas"],
            [(-d if d is not None else None) for d in reversed(rx["step_deltas"])],
            nm_key,
        )
        if fx["net_delta"] is None:
            tc.assertIsNone(rx["net_delta"], nm_key)
        else:
            tc.assertEqual(fx["net_delta"], -rx["net_delta"], nm_key)
        tc.assertEqual(fx["improving_steps"], rx["regressing_steps"], nm_key)
        tc.assertEqual(fx["regressing_steps"], rx["improving_steps"], nm_key)
        tc.assertEqual(fx["null_transition_steps"], rx["null_transition_steps"], nm_key)
        tc.assertEqual(fx["round_trip_zero_net"], rx["round_trip_zero_net"], nm_key)

    # Entry-by-entry reversal antisymmetry on boolean_cell_summary
    fbcs = fser["boolean_cell_summary"]
    rbcs = rser["boolean_cell_summary"]
    tc.assertEqual(fbcs["tracked_cell_count"], rbcs["tracked_cell_count"])
    tc.assertEqual(fbcs["step_regression_count"], rbcs["step_improvement_count"])
    tc.assertEqual(fbcs["step_improvement_count"], rbcs["step_regression_count"])
    tc.assertEqual(fbcs["net_regression_count"], rbcs["net_improvement_count"])
    tc.assertEqual(fbcs["net_improvement_count"], rbcs["net_regression_count"])
    fbnm = fbcs["non_monotonic_boolean_metrics"]
    rbnm = rbcs["non_monotonic_boolean_metrics"]
    tc.assertEqual(len(fbnm), len(rbnm))
    for fx, rx in zip(fbnm, rbnm):
        b_key = (fx["schema"], fx["scope"], fx["metric"])
        tc.assertEqual((rx["schema"], rx["scope"], rx["metric"]), b_key)
        tc.assertEqual(fx["kind"], rx["kind"], b_key)
        tc.assertEqual(fx["direction"], rx["direction"], b_key)
        tc.assertEqual(fx["present"], list(reversed(rx["present"])), b_key)
        tc.assertEqual(fx["values"], list(reversed(rx["values"])), b_key)
        tc.assertEqual(fx["improving_steps"], rx["regressing_steps"], b_key)
        tc.assertEqual(fx["regressing_steps"], rx["improving_steps"], b_key)
        tc.assertEqual(fx["unchanged_steps"], rx["unchanged_steps"], b_key)
        tc.assertEqual(fx["null_transition_steps"], rx["null_transition_steps"], b_key)
        tc.assertEqual(fx["round_trip_zero_net"], rx["round_trip_zero_net"], b_key)


class ArtifactBundleSeriesTests(unittest.TestCase):
    def test_identical_three_bundle_series_is_constant_and_float_free(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b = tmp / "bundle"
            _export_bundle(
                b,
                handoffs_path=DEP_PATH,
                baseline_path=BASE_PATH,
                shifts=[("shift-01", 55, 75)],
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
                include_handoffs=True,
            )

            rep = abs_mod.analyze_series(
                [b, b, b],
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertIs(rep["valid"], True, rep["errors"])
            self.assertIs(rep["unsafe_io"], False)
            self.assertEqual(rep["schema"], abs_mod.SCHEMA_SERIES)
            self.assertEqual(
                rep["checks"], {k: abs_mod.CHECK_PASS for k in abs_mod.SERIES_CHECK_KEYS}
            )
            self.assertEqual([m["label"] for m in rep["bundles"]], ["b00", "b01", "b02"])
            self.assertEqual([m["index"] for m in rep["bundles"]], [0, 1, 2])
            self.assertIs(rep["summary"]["all_identical"], True)
            self.assertEqual(rep["summary"]["bundle_count"], 3)
            self.assertEqual(rep["summary"]["step_count"], 2)
            self.assertEqual(rep["summary"]["steps_with_regressions"], 0)
            self.assertEqual(rep["summary"]["total_step_regressions"], 0)
            self.assertEqual(rep["summary"]["total_step_improvements"], 0)
            self.assertEqual(rep["summary"]["net_regression_count"], 0)
            self.assertEqual(rep["summary"]["net_improvement_count"], 0)
            self.assertEqual(rep["summary"]["non_monotonic_metric_count"], 0)
            self.assertIs(rep["summary"]["telescoping_exact"], True)
            self.assertIs(rep["series"]["campaign_drift"]["all_bundles_identical"], True)
            self.assertEqual(rep["series"]["campaign_drift"]["lineage_change_steps"], [])
            self.assertEqual(rep["series"]["campaign_drift"]["schema_churn_steps"], [])
            self.assertEqual(rep["series"]["campaign_drift"]["generator_drift_steps"], [])
            self.assertEqual(rep["series"]["non_monotonic_metrics"], [])
            self.assertGreater(rep["series"]["telescoping_audit"]["checked_metric_count"], 0)
            self.assertEqual(rep["series"]["telescoping_audit"]["mismatch_count"], 0)
            self.assertIs(rep["series"]["telescoping_audit"]["all_exact"], True)

            for m in rep["series"]["metric_series"]:
                self.assertEqual(m["trajectory"], "constant", (m["schema"], m["scope"], m["metric"]))
                if m["kind"] == "integer":
                    self.assertEqual(m["step_deltas"], [0, 0])
                    self.assertEqual(m["net_delta"], 0)
                    self.assertEqual(m["step_delta_sum"], 0)
                    self.assertIs(m["telescoping_exact"], True)
                self.assertEqual(m["improving_steps"], 0)
                self.assertEqual(m["regressing_steps"], 0)
            _assert_hygiene_and_flags(self, rep)

    def test_four_bundle_progression_pairwise_parity_telescoping_and_reversal(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dirs: list[tuple[str, Path]] = []
            for idx, dur in enumerate((10, 20, 30, 40)):
                label = f"dur-{dur}"
                bdir = tmp / f"bundle-{idx}-{dur}"
                _export_bundle(
                    bdir,
                    handoffs_path=DEP_PATH,
                    baseline_path=BASE_PATH,
                    shifts=[("shift-01", 46, 46 + dur)],
                    decision_job_id="bw-016-restoration-photos",
                    decision="acknowledged_in_simulation",
                    decision_as_of=55,
                    include_handoffs=True,
                )
                dirs.append((label, bdir))

            fwd = abs_mod.analyze_series(
                dirs,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            rev = abs_mod.analyze_series(
                list(reversed(dirs)),
                replay=False,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertIs(fwd["valid"], True, fwd["errors"])
            self.assertIs(rev["valid"], True, rev["errors"])
            _assert_hygiene_and_flags(self, fwd)
            _assert_hygiene_and_flags(self, rev)

            # 1. Exact 100% pairwise parity vs artifact_bundle_diff.diff_bundles()
            for i in range(len(dirs) - 1):
                direct = abd.diff_bundles(
                    before_dir=dirs[i][1],
                    after_dir=dirs[i + 1][1],
                    replay=False,
                    check_generator_sha256=False,
                    repo_root=ROOT,
                )
                _assert_pair_parity(self, fwd["series"]["steps"][i], direct, f"step-{i}")
            direct_net = abd.diff_bundles(
                before_dir=dirs[0][1],
                after_dir=dirs[-1][1],
                replay=False,
                check_generator_sha256=False,
                repo_root=ROOT,
            )
            _assert_pair_parity(self, fwd["series"]["net"], direct_net, "net")

            # 2. Exact telescoping conservation & trajectory classification
            by_key = {
                (m["schema"], m["scope"], m["metric"]): m
                for m in fwd["series"]["metric_series"]
            }
            untriaged = by_key[(abv.SCHEMA_REVIEW_TRIAGE, "document", "untriaged_persistent_count")]
            self.assertEqual(untriaged["values"], [3, 2, 1, 0])
            self.assertEqual(untriaged["step_deltas"], [-1, -1, -1])
            self.assertEqual(untriaged["net_delta"], -3)
            self.assertEqual(untriaged["step_delta_sum"], -3)
            self.assertIs(untriaged["telescoping_exact"], True)
            self.assertEqual(untriaged["improving_steps"], 3)
            self.assertEqual(untriaged["regressing_steps"], 0)
            self.assertEqual(untriaged["trajectory"], "strictly_improving")

            irrev = by_key[(abv.SCHEMA_REVIEW_TRIAGE, "document", "irreversible_untriaged_count")]
            self.assertEqual(irrev["values"], [1, 1, 1, 0])
            self.assertEqual(irrev["step_deltas"], [0, 0, -1])
            self.assertEqual(irrev["net_delta"], -1)
            self.assertEqual(irrev["step_delta_sum"], -1)
            self.assertIs(irrev["telescoping_exact"], True)
            self.assertEqual(irrev["trajectory"], "monotonically_non_worsening")

            # Check 1-to-1 parity between metric_series step counts and step ledgers
            for m in fwd["series"]["metric_series"]:
                mkey = (m["schema"], m["scope"], m["metric"])
                imp_in_steps = sum(
                    1
                    for st in fwd["series"]["steps"]
                    if any((e["schema"], e["scope"], e["metric"]) == mkey for e in st["improvements"])
                )
                reg_in_steps = sum(
                    1
                    for st in fwd["series"]["steps"]
                    if any((e["schema"], e["scope"], e["metric"]) == mkey for e in st["regressions"])
                )
                self.assertEqual(m["improving_steps"], imp_in_steps, mkey)
                self.assertEqual(m["regressing_steps"], reg_in_steps, mkey)

            # 3. Exact series-reversal antisymmetry
            _assert_series_reversal_antisymmetry(self, fwd, rev)
            rev_by_key = {
                (m["schema"], m["scope"], m["metric"]): m
                for m in rev["series"]["metric_series"]
            }
            self.assertEqual(
                rev_by_key[(abv.SCHEMA_REVIEW_TRIAGE, "document", "untriaged_persistent_count")][
                    "trajectory"
                ],
                "strictly_regressing",
            )
            self.assertEqual(
                rev_by_key[(abv.SCHEMA_REVIEW_TRIAGE, "document", "irreversible_untriaged_count")][
                    "trajectory"
                ],
                "monotonically_non_improving",
            )

    def test_non_monotonic_round_trip_and_graham_oscillation_detection(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            # Case A: Regression-then-recovery where net_delta == 0
            b_good = tmp / "b-good"
            b_worse = tmp / "b-worse"
            _export_bundle(b_good, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 85)])
            _export_bundle(b_worse, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 75)])

            rt_rep = abs_mod.analyze_series(
                [("start", b_good), ("dip", b_worse), ("recovered", b_good)],
                repo_root=ROOT,
            )
            self.assertIs(rt_rep["valid"], True, rt_rep["errors"])
            self.assertIs(rt_rep["series"]["net"]["identical"], True)
            self.assertEqual(rt_rep["summary"]["net_regression_count"], 0)
            self.assertEqual(rt_rep["summary"]["net_improvement_count"], 0)
            self.assertGreater(rt_rep["summary"]["total_step_regressions"], 0)
            self.assertGreater(rt_rep["summary"]["total_step_improvements"], 0)
            self.assertGreater(rt_rep["summary"]["non_monotonic_metric_count"], 0)
            for nm in rt_rep["series"]["non_monotonic_metrics"]:
                self.assertEqual(nm["net_delta"], 0)
                self.assertIs(nm["round_trip_zero_net"], True)
                self.assertGreater(nm["improving_steps"], 0)
                self.assertGreater(nm["regressing_steps"], 0)

            # Case B: Genuine Graham-oscillation multi-shift progression
            # shift 40..50 (churn=0) -> 40..60 (churn=1, Graham regression!) -> 55..75 (churn=0) -> 55..85 (churn=0)
            g_specs = [
                ("s40-d10", [("shift-01", 40, 50)], [40], [10, 15]),
                ("s40-d20", [("shift-01", 40, 60)], [40], [10, 20]),
                ("s55-d20", [("shift-01", 55, 75)], [55], [20, 30]),
                ("s55-d30", [("shift-01", 55, 85)], [55], [20, 30]),
            ]
            g_bundles: list[tuple[str, Path]] = []
            for lbl, shifts, env_starts, env_durs in g_specs:
                bdir = tmp / f"g-{lbl}"
                _export_bundle(
                    bdir,
                    handoffs_path=DEP_PATH,
                    shifts=shifts,
                    envelope_shift_starts=env_starts,
                    envelope_shift_durations=env_durs,
                )
                g_bundles.append((lbl, bdir))

            g_fwd = abs_mod.analyze_series(g_bundles, repo_root=ROOT)
            g_rev = abs_mod.analyze_series(list(reversed(g_bundles)), repo_root=ROOT)
            self.assertIs(g_fwd["valid"], True, g_fwd["errors"])
            _assert_series_reversal_antisymmetry(self, g_fwd, g_rev)

            nm_keys = {
                (m["schema"], m["scope"], m["metric"]): m
                for m in g_fwd["series"]["non_monotonic_metrics"]
            }
            churn_key = (
                abv.SCHEMA_REVIEW_TRIAGE,
                "document",
                "triaged_transient_churn_count",
            )
            self.assertIn(churn_key, nm_keys)
            self.assertEqual(nm_keys[churn_key]["values"], [0, 1, 0, 0])
            self.assertEqual(nm_keys[churn_key]["step_deltas"], [1, -1, 0])
            self.assertEqual(nm_keys[churn_key]["net_delta"], 0)
            self.assertIs(nm_keys[churn_key]["round_trip_zero_net"], True)

            graham_key = (
                abv.SCHEMA_STAFFING_ENVELOPE,
                "document",
                "document_graham_anomaly_count",
            )
            self.assertIn(graham_key, nm_keys)
            self.assertEqual(nm_keys[graham_key]["values"][0], 0)
            self.assertGreater(nm_keys[graham_key]["values"][1], 0)
            self.assertEqual(nm_keys[graham_key]["values"][2], 0)

    def test_nullable_frontier_partial_presence_schema_churn_and_reversal(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b_base = tmp / "b-base"
            b_dep = tmp / "b-dep"
            b_nosla = tmp / "b-nosla"
            _export_bundle(
                b_base,
                handoffs_path=BASE_PATH,
                shifts=[("shift-01", 55, 75)],
                envelope_sla_max_wait=20,
            )
            _export_bundle(
                b_dep,
                handoffs_path=DEP_PATH,
                baseline_path=BASE_PATH,
                shifts=[("shift-01", 55, 75)],
                envelope_sla_max_wait=20,
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
            )
            _export_bundle(
                b_nosla,
                handoffs_path=DELAYED_PATH,
                as_of=None,
                compare_from=None,
                shifts=[("shift-01", 42, 72)],
                envelope_shift_starts=[42],
                envelope_shift_durations=[20, 30],
                envelope_sla_max_wait=None,
                include_handoffs=False,
            )

            # 1. Frontier feasible -> infeasible -> feasible oscillation (non_monotonic)
            osc_fwd = abs_mod.analyze_series(
                [("base0", b_base), ("dep1", b_dep), ("base2", b_base)],
                repo_root=ROOT,
            )
            osc_rev = abs_mod.analyze_series(
                [("base2", b_base), ("dep1", b_dep), ("base0", b_base)],
                repo_root=ROOT,
            )
            self.assertIs(osc_fwd["valid"], True, osc_fwd["errors"])
            _assert_series_reversal_antisymmetry(self, osc_fwd, osc_rev)
            sla_key = (
                abv.SCHEMA_STAFFING_ENVELOPE,
                "frontier:audit_queue_order:d0:r10:start55",
                "min_shift_duration_for_sla",
            )
            by_key = {
                (m["schema"], m["scope"], m["metric"]): m
                for m in osc_fwd["series"]["metric_series"]
            }
            self.assertIn(sla_key, by_key)
            sla_m = by_key[sla_key]
            self.assertEqual(sla_m["present"], [True, True, True])
            self.assertIsNotNone(sla_m["values"][0])
            self.assertIsNone(sla_m["values"][1])
            self.assertEqual(sla_m["values"][2], sla_m["values"][0])
            self.assertEqual(sla_m["improving_steps"], 1)
            self.assertEqual(sla_m["regressing_steps"], 1)
            self.assertEqual(sla_m["null_transition_steps"], 2)
            self.assertEqual(sla_m["trajectory"], "non_monotonic")
            self.assertEqual(len(sla_m["feasibility_transitions"]), 2)
            self.assertEqual(
                sla_m["feasibility_transitions"][0]["transition"], "feasible -> infeasible"
            )
            self.assertEqual(
                sla_m["feasibility_transitions"][1]["transition"], "infeasible -> feasible"
            )
            self.assertEqual(osc_fwd["series"]["campaign_drift"]["schema_churn_steps"], [0, 1])
            self.assertEqual(osc_fwd["series"]["campaign_drift"]["lineage_change_steps"], [0, 1])

            # Boolean cell SLA True -> False -> True flips reconciled & surfaced as non-monotonic
            bcs = osc_fwd["series"]["boolean_cell_summary"]
            self.assertGreater(bcs["step_regression_count"], 0)
            self.assertGreater(bcs["step_improvement_count"], 0)
            self.assertEqual(bcs["net_regression_count"], 0)
            self.assertEqual(bcs["net_improvement_count"], 0)
            self.assertGreater(bcs["non_monotonic_boolean_metric_count"], 0)
            for bm in bcs["non_monotonic_boolean_metrics"]:
                self.assertEqual(bm["metric"], "sla_satisfied")
                self.assertEqual(bm["values"], [True, False, True])
                self.assertEqual(bm["present"], [True, True, True])
                self.assertEqual(bm["improving_steps"], 1)
                self.assertEqual(bm["regressing_steps"], 1)
                self.assertIs(bm["round_trip_zero_net"], True)

            # Real sla_max_wait=None vs sla_max_wait=20 series exercising boolean SLA null transitions
            b_base_nosla = tmp / "b-base-nosla"
            _export_bundle(
                b_base_nosla,
                handoffs_path=BASE_PATH,
                shifts=[("shift-01", 55, 75)],
                envelope_sla_max_wait=None,
            )
            bn_fwd = abs_mod.analyze_series(
                [("s0", b_base), ("s1", b_dep), ("s2", b_base), ("s3", b_base_nosla)],
                repo_root=ROOT,
            )
            bn_rev = abs_mod.analyze_series(
                [("s3", b_base_nosla), ("s2", b_base), ("s1", b_dep), ("s0", b_base)],
                repo_root=ROOT,
            )
            self.assertIs(bn_fwd["valid"], True, bn_fwd["errors"])
            _assert_series_reversal_antisymmetry(self, bn_fwd, bn_rev)
            bn_metrics = bn_fwd["series"]["boolean_cell_summary"]["non_monotonic_boolean_metrics"]
            self.assertGreater(len(bn_metrics), 0)
            self.assertTrue(
                any(
                    bm["values"] == [True, False, True, None]
                    and bm["present"] == [True, True, True, True]
                    and bm["null_transition_steps"] == 1
                    and bm["improving_steps"] == 1
                    and bm["regressing_steps"] == 1
                    and bm["round_trip_zero_net"] is False
                    for bm in bn_metrics
                ),
                bn_metrics,
            )

            # 2. Frontier feasible -> infeasible -> absent -> feasible (partial_presence + schema churn)
            mix_fwd = abs_mod.analyze_series(
                [("b0", b_base), ("b1", b_dep), ("b2", b_nosla), ("b3", b_base)],
                repo_root=ROOT,
            )
            mix_rev = abs_mod.analyze_series(
                [("b3", b_base), ("b2", b_nosla), ("b1", b_dep), ("b0", b_base)],
                repo_root=ROOT,
            )
            self.assertIs(mix_fwd["valid"], True, mix_fwd["errors"])
            _assert_series_reversal_antisymmetry(self, mix_fwd, mix_rev)
            for i in range(3):
                pair = [b_base, b_dep, b_nosla, b_base]
                direct = abd.diff_bundles(
                    before_dir=pair[i], after_dir=pair[i + 1], repo_root=ROOT
                )
                _assert_pair_parity(self, mix_fwd["series"]["steps"][i], direct, f"mix-{i}")

            mix_by_key = {
                (m["schema"], m["scope"], m["metric"]): m
                for m in mix_fwd["series"]["metric_series"]
            }
            sla_mix = mix_by_key[sla_key]
            self.assertEqual(sla_mix["present"], [True, True, False, True])
            self.assertEqual(sla_mix["trajectory"], "partial_presence")
            self.assertEqual(sla_mix["regressing_steps"], 1)
            self.assertEqual(sla_mix["improving_steps"], 0)
            self.assertIsNone(sla_mix["telescoping_exact"])

            # 3. Contiguous non-null sub-span across absent middle
            span_m, sub_cnt = abs_mod._classify_metric_series(
                schema=abv.SCHEMA_QUEUE_LIFECYCLE,
                scope="document",
                metric="total_queue_job_minutes",
                kind=abs_mod.KIND_INTEGER,
                present=[True, True, False, True, True],
                values=[10, 7, None, 5, 3],
                labels=["b0", "b1", "b2", "b3", "b4"],
            )
            self.assertEqual(sub_cnt, 2)
            self.assertEqual(span_m["step_deltas"], [-3, None, None, -2])
            self.assertEqual(span_m["net_delta"], -7)
            self.assertIsNone(span_m["step_delta_sum"])
            self.assertIsNone(span_m["telescoping_exact"])
            self.assertEqual(span_m["trajectory"], "partial_presence")

            # 4. Real 3-bundle [b_dep, b_base, b_dep] infeasible -> feasible -> infeasible ([None, 20, None])
            inf_fwd = abs_mod.analyze_series(
                [("dep0", b_dep), ("base1", b_base), ("dep2", b_dep)],
                repo_root=ROOT,
            )
            inf_rev = abs_mod.analyze_series(
                [("dep2", b_dep), ("base1", b_base), ("dep0", b_dep)],
                repo_root=ROOT,
            )
            self.assertIs(inf_fwd["valid"], True, inf_fwd["errors"])
            _assert_series_reversal_antisymmetry(self, inf_fwd, inf_rev)
            inf_nm = {
                (m["schema"], m["scope"], m["metric"]): m
                for m in inf_fwd["series"]["non_monotonic_metrics"]
            }
            self.assertIn(sla_key, inf_nm)
            self.assertEqual(inf_nm[sla_key]["kind"], abs_mod.KIND_FRONTIER_INTEGER)
            self.assertEqual(inf_nm[sla_key]["present"], [True, True, True])
            self.assertIsNone(inf_nm[sla_key]["values"][0])
            self.assertIsNotNone(inf_nm[sla_key]["values"][1])
            self.assertIsNone(inf_nm[sla_key]["values"][2])
            self.assertIsNone(inf_nm[sla_key]["net_delta"])
            self.assertIs(inf_nm[sla_key]["round_trip_zero_net"], True)
            self.assertEqual(inf_nm[sla_key]["improving_steps"], 1)
            self.assertEqual(inf_nm[sla_key]["regressing_steps"], 1)

    def test_frontier_trajectories_direct_validation_and_contains_float_tuples(self):
        # Frontier integer trajectories distinguish present-infeasible from absent
        cases = [
            ("all-infeasible", [True, True, True], [None, None, None], "constant", "constant"),
            (
                "strict-imp",
                [True, True, True],
                [None, 30, 20],
                "strictly_improving",
                "strictly_regressing",
            ),
            (
                "non-worsening",
                [True, True, True],
                [None, 30, 30],
                "monotonically_non_worsening",
                "monotonically_non_improving",
            ),
            (
                "infeas-feas-infeas",
                [True, True, True],
                [None, 30, None],
                "non_monotonic",
                "non_monotonic",
            ),
            (
                "absent-step",
                [True, True, False],
                [20, None, None],
                "partial_presence",
                "partial_presence",
            ),
        ]
        labels = ["b0", "b1", "b2"]
        for name, pres, vals, exp_fwd, exp_rev in cases:
            with self.subTest(case=name):
                mf, _ = abs_mod._classify_metric_series(
                    schema=abv.SCHEMA_STAFFING_ENVELOPE,
                    scope="frontier:audit_queue_order:d0:r10:start55",
                    metric="min_shift_duration_for_sla",
                    kind=abs_mod.KIND_FRONTIER_INTEGER,
                    present=pres,
                    values=vals,
                    labels=labels,
                )
                mr, _ = abs_mod._classify_metric_series(
                    schema=abv.SCHEMA_STAFFING_ENVELOPE,
                    scope="frontier:audit_queue_order:d0:r10:start55",
                    metric="min_shift_duration_for_sla",
                    kind=abs_mod.KIND_FRONTIER_INTEGER,
                    present=list(reversed(pres)),
                    values=list(reversed(vals)),
                    labels=list(reversed(labels)),
                )
                self.assertEqual(mf["direction"], "lower_is_better")
                self.assertEqual(mf["trajectory"], exp_fwd)
                self.assertEqual(mr["trajectory"], exp_rev)
                self.assertEqual(mf["improving_steps"], mr["regressing_steps"])
                self.assertEqual(mf["regressing_steps"], mr["improving_steps"])
                self.assertEqual(mf["unchanged_steps"], mr["unchanged_steps"])
                self.assertEqual(mf["null_transition_steps"], mr["null_transition_steps"])
                self.assertIsNone(mf["telescoping_exact"])

        # Direct-caller type validation in _classify_metric_series
        bad_calls = [
            ("non-bool-present", abs_mod.KIND_INTEGER, [1, True], [10, 20]),
            ("bool-value", abs_mod.KIND_INTEGER, [True, True], [True, 20]),
            ("float-value", abs_mod.KIND_INTEGER, [True, True], [1.5, 20]),
            ("str-value", abs_mod.KIND_INTEGER, [True, True], ["10", 20]),
            ("absent-non-null", abs_mod.KIND_INTEGER, [False, True], [10, 20]),
            ("present-int-null", abs_mod.KIND_INTEGER, [True, True], [None, 20]),
        ]
        for name, kind, pres, vals in bad_calls:
            with self.subTest(bad_call=name):
                with self.assertRaises(abs_mod.ValidationError):
                    abs_mod._classify_metric_series(
                        schema=abv.SCHEMA_QUEUE_LIFECYCLE,
                        scope="document",
                        metric="total_queue_job_minutes",
                        kind=kind,
                        present=pres,
                        values=vals,
                        labels=["a", "b"],
                    )

        # _contains_float traverses tuples as well as lists/dicts
        self.assertTrue(abs_mod._contains_float((1, 2.5)))
        self.assertTrue(abs_mod._contains_float({"a": (1, (2, 3.0))}))
        self.assertFalse(abs_mod._contains_float({"a": (1, [2, None, True, "x"])}))

        # Explicit schema dispatch rejects unknown schemas rather than falling through
        with self.assertRaises(abs_mod.ValidationError):
            fake_disc = {
                "by_schema": {
                    "synthetic-aerial-unknown/99": {
                        "bytes": 10,
                        "name": "99-unknown.json",
                        "parsed": {"generator": None},
                        "sha256": "a" * 64,
                    }
                }
            }
            with mock.patch.object(
                abs_mod,
                "SUPPORTED_ARTIFACT_SCHEMAS",
                ("synthetic-aerial-unknown/99",),
            ):
                abs_mod._compute_pair_diff(
                    fake_disc,
                    {"valid": True, "unsafe_io": False},
                    fake_disc,
                    {"valid": True, "unsafe_io": False},
                )

    def test_cross_directory_symlink_generator_and_malformed_envelope_and_equals_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b0 = tmp / "dir=with=equals-0"
            b1 = tmp / "dir=with=equals-1"
            _export_bundle(b0, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 75)])
            _export_bundle(b1, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 85)])

            # Real subprocess invocation via cross-directory symlink fails closed (exit 2)
            sym_script = tmp / "artifact_bundle_series.py"
            os.symlink(ROOT / "artifact_bundle_series.py", sym_script)
            p_chk = subprocess.run(
                [sys.executable, "-B", str(sym_script), "check", "--json"],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_chk.returncode, 2, p_chk.stderr)
            self.assertIsNone(cli_hygiene.find_host_path_leak(p_chk.stdout), p_chk.stdout)
            self.assertIsNone(cli_hygiene.find_host_path_leak(p_chk.stderr), p_chk.stderr)
            chk_obj = json.loads(p_chk.stdout)
            self.assertIs(chk_obj["valid"], False)
            self.assertIs(chk_obj["unsafe_io"], True)
            self.assertEqual(chk_obj["checks"]["strict_regular_file"], abs_mod.CHECK_FAIL)
            self.assertIsNone(chk_obj["generator"]["sha256"])

            p_ana = subprocess.run(
                [sys.executable, "-B", str(sym_script), "analyze", str(b0), str(b1), "--json"],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ana.returncode, 2, p_ana.stderr)
            self.assertIsNone(cli_hygiene.find_host_path_leak(p_ana.stdout), p_ana.stdout)
            ana_obj = json.loads(p_ana.stdout)
            self.assertIs(ana_obj["valid"], False)
            self.assertIs(ana_obj["unsafe_io"], True)
            self.assertEqual(ana_obj["checks"]["strict_regular_file"], abs_mod.CHECK_FAIL)
            self.assertIsNone(ana_obj["series"])
            self.assertIsNone(ana_obj["generator"]["sha256"])

            # Relative sym/../repo/artifact_bundle_series.py traversal must not collapse symlink parent
            real_sub = tmp / "real-sub"
            real_sub.mkdir()
            sym_sub = tmp / "sym-sub"
            os.symlink(real_sub, sym_sub, target_is_directory=True)
            rel_to_repo = os.path.relpath(ROOT, tmp)
            p_dotdot = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    f"{sym_sub.name}/../{rel_to_repo}/artifact_bundle_series.py",
                    "analyze",
                    str(b0),
                    str(b1),
                    "--json",
                ],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_dotdot.returncode, 2, p_dotdot.stderr)
            dd_obj = json.loads(p_dotdot.stdout)
            self.assertIs(dd_obj["valid"], False)
            self.assertIs(dd_obj["unsafe_io"], True)
            self.assertEqual(dd_obj["checks"]["no_symlink_parent"], abs_mod.CHECK_FAIL)

            # Paths containing '=' succeed in both --bundle and positional forms;
            # empty label '=/path' and dot label '.=/path' fail closed with exit 2.
            p_eq_named = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_series.py",
                    "analyze",
                    "--bundle",
                    f"lbl0={b0}",
                    "--bundle",
                    f"lbl1={b1}",
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_eq_named.returncode, 0, p_eq_named.stderr)
            self.assertIs(json.loads(p_eq_named.stdout)["valid"], True)

            p_eq_pos = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_series.py",
                    "analyze",
                    str(b0),
                    str(b1),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_eq_pos.returncode, 0, p_eq_pos.stderr)
            self.assertIs(json.loads(p_eq_pos.stdout)["valid"], True)

            for bad_spec in (f"={b0}", f".={b0}"):
                with self.subTest(bad_spec=bad_spec):
                    eb = io.StringIO()
                    with contextlib.redirect_stderr(eb):
                        rc = abs_mod.main(
                            ["analyze", "--bundle", bad_spec, "--bundle", f"ok={b1}"]
                        )
                    self.assertEqual(rc, 2)
                    self.assertIn("USAGE_ERROR", eb.getvalue())

            # replay=False verified-but-malformed 06-staffing-envelope.json fails closed cleanly (exit 1),
            # including oversized policy DoS and non-canonical start-minute keys.
            def _mut_oversized_policy(o):
                o["document"]["frontiers"][0]["policy"] = "a" * 500_000

            def _mut_too_many_frontiers(o):
                base_f = o["document"]["frontiers"][0]
                o["document"]["frontiers"] = [dict(base_f) for _ in range(513)]

            def _mut_bad_key(bad_k):
                def _fn(o):
                    o["document"]["frontiers"][0][
                        "min_shift_duration_for_zero_carryover_by_start"
                    ] = {bad_k: 30}

                return _fn

            def _mut_bad_delta(o):
                o["document"]["frontiers"][0]["receipt_delta"] = 99999

            def _mut_bad_rate(o):
                o["document"]["frontiers"][0]["review_minutes_per_item"] = 999

            def _mut_cumulative_zc_dos(o):
                # 100 unique frontiers x 400 canonical keys = 40,000 cumulative entries (<4 MiB, <100k nodes)
                base_f = o["document"]["frontiers"][0]
                zc_400 = {str(m): 30 for m in range(400)}
                frontiers_100 = []
                for pol in review_triage.POLICIES:
                    for delta in range(25):
                        f = dict(base_f)
                        f["policy"] = pol
                        f["receipt_delta"] = delta
                        f["review_minutes_per_item"] = 10
                        f["min_shift_duration_for_zero_carryover_by_start"] = dict(zc_400)
                        f["min_shift_duration_for_sla_by_start"] = None
                        frontiers_100.append(f)
                o["document"]["frontiers"] = frontiers_100

            def _mut_cumulative_sla_dos(o):
                base_f = o["document"]["frontiers"][0]
                sla_200 = {str(m): 20 for m in range(200)}
                frontiers_4 = []
                for idx, pol in enumerate(review_triage.POLICIES):
                    f = dict(base_f)
                    f["policy"] = pol
                    f["receipt_delta"] = idx
                    f["review_minutes_per_item"] = 10
                    f["min_shift_duration_for_zero_carryover_by_start"] = {"55": 30}
                    f["min_shift_duration_for_sla_by_start"] = dict(sla_200)
                    frontiers_4.append(f)
                o["document"]["frontiers"] = frontiers_4

            def _mut_huge_cell_shift_duration(o):
                # 4,300-digit integer whose sum with shift_start stays exactly 4,300 digits
                huge = int("1" + "0" * 4299)
                c0 = o["document"]["cells"][0]
                c0["shift_duration"] = huge
                c0["shift_end"] = c0["shift_start"] + huge

            def _mut_cell_shift_end_overflow(o):
                c0 = o["document"]["cells"][0]
                c0["shift_start"] = 10070
                c0["shift_duration"] = 20
                c0["shift_end"] = 10090

            def _mut_zc_val(bad_v):
                def _fn(o):
                    o["document"]["frontiers"][0][
                        "min_shift_duration_for_zero_carryover_by_start"
                    ]["55"] = bad_v

                return _fn

            def _mut_sla_val(bad_v):
                def _fn(o):
                    o["document"]["frontiers"][0]["min_shift_duration_for_sla_by_start"][
                        "55"
                    ] = bad_v

                return _fn

            malformed_cases = [
                (
                    "duplicate-frontier",
                    lambda o: o["document"]["frontiers"].append(
                        dict(o["document"]["frontiers"][0])
                    ),
                ),
                (
                    "bool-frontier-duration",
                    lambda o: o["document"]["frontiers"][0][
                        "min_shift_duration_for_zero_carryover_by_start"
                    ].__setitem__("55", True),
                ),
                ("oversized-policy-dos", _mut_oversized_policy),
                ("too-many-frontiers", _mut_too_many_frontiers),
                ("cumulative-zc-dos-40k", _mut_cumulative_zc_dos),
                ("cumulative-sla-dos-800", _mut_cumulative_sla_dos),
                ("cell-4300-digit-shift-duration", _mut_huge_cell_shift_duration),
                ("cell-shift-end-gt-max-minute", _mut_cell_shift_end_overflow),
                ("zc-min-dur-zero", _mut_zc_val(0)),
                ("zc-min-dur-neg", _mut_zc_val(-1)),
                ("zc-min-dur-gt-max", _mut_zc_val(10081)),
                ("sla-min-dur-zero", _mut_sla_val(0)),
                ("key-newline", _mut_bad_key("\n55")),
                ("key-plus", _mut_bad_key("+55")),
                ("key-underscore", _mut_bad_key("5_5")),
                ("key-leading-zero", _mut_bad_key("05")),
                ("out-of-range-delta", _mut_bad_delta),
                ("out-of-range-rate", _mut_bad_rate),
            ]
            for tag, mutate in malformed_cases:
                with self.subTest(malformed=tag):
                    bad_b = tmp / f"bad-{tag}"
                    shutil.copytree(b0, bad_b)
                    ep = bad_b / "06-staffing-envelope.json"
                    eobj = json.loads(ep.read_text(encoding="utf-8"))
                    mutate(eobj)
                    ep.write_bytes(cli_hygiene.canonical_json_bytes(eobj))
                    rep_bad = abs_mod.analyze_series([b0, bad_b], replay=False, repo_root=ROOT)
                    self.assertIs(rep_bad["valid"], False)
                    self.assertIs(rep_bad["unsafe_io"], False)
                    self.assertEqual(
                        rep_bad["checks"]["all_bundles_verified"], abs_mod.CHECK_PASS
                    )
                    self.assertEqual(rep_bad["checks"]["series_computed"], abs_mod.CHECK_FAIL)
                    self.assertIsNone(rep_bad["series"])
                    self.assertTrue(
                        any("bundle 'b01'" in e for e in rep_bad["errors"]), rep_bad["errors"]
                    )
                    self.assertEqual(
                        abs_mod._compute_series_exit_code(
                            rep_bad,
                            fail_on_step_regression=False,
                            fail_on_net_regression=False,
                        ),
                        1,
                    )
                    _assert_hygiene_and_flags(self, rep_bad)

    def test_handoffs_source_replay_on_default_bundles_and_failure_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b0 = tmp / "default-b0"
            b1 = tmp / "default-b1"
            _export_bundle(
                b0,
                handoffs_path=BASE_PATH,
                shifts=[("shift-01", 55, 75)],
                include_handoffs=False,
            )
            _export_bundle(
                b1,
                handoffs_path=DEP_PATH,
                baseline_path=BASE_PATH,
                shifts=[("shift-01", 55, 85)],
                include_handoffs=False,
            )

            # Without --handoffs-source, --replay fails closed with rewritten actionable guidance
            # (never forwarding nonexistent '--handoffs' / '--baseline' CLI flag wording verbatim)
            rep_no_src = abs_mod.analyze_series([b0, b1], replay=True, repo_root=ROOT)
            self.assertIs(rep_no_src["valid"], False)
            self.assertIs(rep_no_src["unsafe_io"], False)
            self.assertIsNone(rep_no_src["series"])
            self.assertTrue(
                any(
                    "--include-handoffs" in e and "--handoffs-source" in e
                    for e in rep_no_src["errors"]
                ),
                rep_no_src["errors"],
            )
            for err in rep_no_src["errors"]:
                self.assertNotIn("requires --handoffs", err)
                self.assertNotIn("requires both --baseline and --candidate", err)

            # With --handoffs-source supplying both primary and baseline handoffs, --replay passes!
            p_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_series.py",
                    "analyze",
                    str(b0),
                    str(b1),
                    "--handoffs-source",
                    str(BASE_PATH),
                    "--handoffs-source",
                    str(DEP_PATH),
                    "--replay",
                    "--check-generator-sha256",
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            parsed_ok = json.loads(p_ok.stdout)
            self.assertIs(parsed_ok["valid"], True, parsed_ok["errors"])
            self.assertEqual(parsed_ok["options"]["handoffs_source_count"], 2)
            for bm in parsed_ok["bundles"]:
                self.assertEqual(bm["checks"]["deterministic_replay"], abs_mod.CHECK_PASS)
                self.assertEqual(bm["checks"]["generator_provenance"], abs_mod.CHECK_PASS)
            _assert_hygiene_and_flags(self, parsed_ok)

            # Unmatched --handoffs-source fails closed (exit 1)
            rep_unmatched = abs_mod.analyze_series(
                [b0, b1],
                handoffs_sources=[DELAYED_PATH],
                replay=False,
                repo_root=ROOT,
            )
            self.assertIs(rep_unmatched["valid"], False)
            self.assertIs(rep_unmatched["unsafe_io"], False)
            self.assertIsNone(rep_unmatched["series"])

            # Symlinked --handoffs-source fails closed with unsafe_io=True (exit 2)
            sym_h = tmp / "sym-handoffs.json"
            os.symlink(BASE_PATH, sym_h)
            rep_sym_h = abs_mod.analyze_series(
                [b0, b1],
                handoffs_sources=[sym_h],
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(rep_sym_h["valid"], False)
            self.assertIs(rep_sym_h["unsafe_io"], True)
            self.assertIsNone(rep_sym_h["series"])

            # Trailing slash, '.', '..' in --handoffs-source fail closed with unsafe_io=True (exit 2)
            for bad_h in (f"{BASE_PATH}/", ".", "..", f"{tmp}/."):
                with self.subTest(bad_handoffs_source=bad_h):
                    rep_bh = abs_mod.analyze_series(
                        [b0, b1],
                        handoffs_sources=[bad_h],
                        replay=False,
                        repo_root=ROOT,
                    )
                    self.assertIs(rep_bh["valid"], False)
                    self.assertIs(rep_bh["unsafe_io"], True)
                    self.assertIsNone(rep_bh["series"])

            # os.getcwd() OSError handled cleanly in _load_handoffs_sources and _generator_sha256_with_kind
            with mock.patch("artifact_bundle_series.os.getcwd", side_effect=OSError("no cwd")):
                rep_cwd = abs_mod.analyze_series(
                    [b0, b1],
                    handoffs_sources=["handoffs.json"],
                    replay=False,
                    repo_root=ROOT,
                )
            self.assertIs(rep_cwd["valid"], False)
            self.assertIs(rep_cwd["unsafe_io"], True)

            with mock.patch("artifact_bundle_series.__file__", "artifact_bundle_series.py"), mock.patch(
                "artifact_bundle_series.os.getcwd", side_effect=OSError("no cwd")
            ):
                sha_cwd, kind_cwd = abs_mod._generator_sha256_with_kind()
            self.assertIsNone(sha_cwd)
            self.assertEqual(kind_cwd, abs_mod.strict_inputs.KIND_READ_ERROR)

            # --out overlapping --handoffs-source refused at preflight before analyze_series
            local_h = tmp / "local-handoffs.json"
            shutil.copy2(BASE_PATH, local_h)
            eb_ov = io.StringIO()
            with mock.patch(
                "artifact_bundle_series.analyze_series",
                side_effect=AssertionError("analyze_series must not run on --handoffs-source overlap"),
            ), contextlib.redirect_stderr(eb_ov):
                rc_ov = abs_mod.main(
                    [
                        "analyze",
                        str(b0),
                        str(b1),
                        "--handoffs-source",
                        str(local_h),
                        "--out",
                        str(tmp / "LOCAL-HANDOFFS.JSON"),
                    ]
                )
            self.assertEqual(rc_ov, 2)
            self.assertIn("REPORT_WRITE_FAILED", eb_ov.getvalue())

    def test_verify_bundle_called_strictly_once_per_bundle_and_max_16_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundles: list[Path] = []
            for idx, dur in enumerate((10, 20, 30, 40)):
                bdir = tmp / f"b-{idx}"
                _export_bundle(
                    bdir,
                    handoffs_path=DEP_PATH,
                    shifts=[("shift-01", 46, 46 + dur)],
                )
                bundles.append(bdir)

            with mock.patch(
                "artifact_bundle_series.artifact_bundle_verify.verify_bundle",
                wraps=abv.verify_bundle,
            ) as spy:
                rep = abs_mod.analyze_series(
                    bundles,
                    replay=True,
                    check_generator_sha256=True,
                    repo_root=ROOT,
                )
            self.assertIs(rep["valid"], True, rep["errors"])
            self.assertEqual(spy.call_count, 4)
            for bmeta in rep["bundles"]:
                self.assertIs(bmeta["verified"], True)
                self.assertEqual(bmeta["checks"]["deterministic_replay"], abs_mod.CHECK_PASS)
                self.assertEqual(bmeta["checks"]["generator_provenance"], abs_mod.CHECK_PASS)

            # Boundary: exactly MAX_SERIES_BUNDLES (16) succeeds with 16 verify_bundle calls
            sixteen = [bundles[i % 4] for i in range(abs_mod.MAX_SERIES_BUNDLES)]
            with mock.patch(
                "artifact_bundle_series.artifact_bundle_verify.verify_bundle",
                wraps=abv.verify_bundle,
            ) as spy16:
                rep16 = abs_mod.analyze_series(sixteen, repo_root=ROOT)
            self.assertIs(rep16["valid"], True, rep16["errors"])
            self.assertEqual(rep16["summary"]["bundle_count"], 16)
            self.assertEqual(rep16["summary"]["step_count"], 15)
            self.assertEqual(spy16.call_count, 16)

    def test_cli_regression_gate_exit_codes_and_out_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b_good = tmp / "b-good"
            b_worse = tmp / "b-worse"
            _export_bundle(b_good, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 85)])
            _export_bundle(b_worse, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 75)])

            # Round-trip series [good, worse, good]:
            # total_step_regressions > 0, net_regression_count == 0
            out_json = tmp / "series-out.json"
            base_cmd = [
                sys.executable,
                "-B",
                "artifact_bundle_series.py",
                "analyze",
                "--bundle",
                f"s0={b_good}",
                "--bundle",
                f"s1={b_worse}",
                "--bundle",
                f"s2={b_good}",
                "--replay",
                "--check-generator-sha256",
            ]
            # 1. No fail flags -> exit 0, writes --out identically to --json stdout
            p_ok = subprocess.run(
                base_cmd + ["--json", "--out", str(out_json)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertEqual(out_json.read_text(encoding="utf-8"), p_ok.stdout)
            parsed = json.loads(p_ok.stdout)
            self.assertIs(parsed["valid"], True)
            self.assertEqual([b["label"] for b in parsed["bundles"]], ["s0", "s1", "s2"])
            _assert_hygiene_and_flags(self, parsed)

            # 2. --fail-on-net-regression -> exit 0 (net_regression_count == 0!)
            p_net = subprocess.run(
                base_cmd + ["--fail-on-net-regression"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_net.returncode, 0, p_net.stderr)
            self.assertIn("OK:", p_net.stdout)

            # 3. --fail-on-step-regression -> exit 1 (intermediate step regressed, naming step pair!)
            p_step = subprocess.run(
                base_cmd + ["--fail-on-step-regression"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_step.returncode, 1)
            self.assertIn("REGRESSION:", p_step.stderr)
            self.assertIn("s0->s1", p_step.stderr)

            # 4. Positional dirs [b_good, b_worse] with --fail-on-net-regression -> exit 1
            p_pos = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_series.py",
                    "analyze",
                    str(b_good),
                    str(b_worse),
                    "--fail-on-net-regression",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_pos.returncode, 1)
            self.assertIn("REGRESSION:", p_pos.stderr)

            # 5. Strictly improving [b_worse, b_good] with BOTH fail flags -> exit 0
            p_imp = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_series.py",
                    "analyze",
                    str(b_worse),
                    str(b_good),
                    "--fail-on-step-regression",
                    "--fail-on-net-regression",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_imp.returncode, 0, p_imp.stderr)
            self.assertIn("OK:", p_imp.stdout)

    def test_adversarial_fail_closed_cyclic_symlinks_out_overlap_and_redaction(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b0 = tmp / "b0"
            b1 = tmp / "b1"
            b2 = tmp / "b2"
            _export_bundle(b0, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 75)])
            _export_bundle(b1, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 85)])
            shutil.copytree(b1, b2)

            # 1. Tampered mid-series bundle -> valid=False, unsafe_io=False, series=None, exit 1
            rt_p = b2 / "04-review-triage.json"
            rt_obj = json.loads(rt_p.read_text(encoding="utf-8"))
            rt_obj["summary"]["untriaged_persistent_count"] += 1
            rt_p.write_bytes(cli_hygiene.canonical_json_bytes(rt_obj))
            r_tamper = abs_mod.analyze_series([b0, b2, b1], repo_root=ROOT)
            self.assertIs(r_tamper["valid"], False)
            self.assertIs(r_tamper["unsafe_io"], False)
            self.assertIsNone(r_tamper["series"])
            self.assertEqual(r_tamper["checks"]["all_bundles_verified"], abs_mod.CHECK_FAIL)
            self.assertEqual(
                abs_mod._compute_series_exit_code(
                    r_tamper, fail_on_step_regression=False, fail_on_net_regression=False
                ),
                1,
            )
            _assert_hygiene_and_flags(self, r_tamper)

            # 2. Symlink bundle dir & symlinked parent -> unsafe_io=True, exit 2
            sym_b = tmp / "sym-bundle"
            os.symlink(b0, sym_b, target_is_directory=True)
            r_sym = abs_mod.analyze_series([b0, sym_b], repo_root=ROOT)
            self.assertIs(r_sym["valid"], False)
            self.assertIs(r_sym["unsafe_io"], True)
            self.assertIsNone(r_sym["series"])
            self.assertEqual(
                abs_mod._compute_series_exit_code(
                    r_sym, fail_on_step_regression=False, fail_on_net_regression=False
                ),
                2,
            )

            real_parent = tmp / "real-parent"
            real_parent.mkdir()
            nested_b = real_parent / "nested"
            shutil.copytree(b0, nested_b)
            sym_parent = tmp / "sym-parent"
            os.symlink(real_parent, sym_parent, target_is_directory=True)
            r_sym_par = abs_mod.analyze_series([b0, sym_parent / "nested"], repo_root=ROOT)
            self.assertIs(r_sym_par["valid"], False)
            self.assertIs(r_sym_par["unsafe_io"], True)
            self.assertEqual(r_sym_par["checks"]["no_symlink_parent"], abs_mod.CHECK_FAIL)

            # 3. Cyclic symlinks (Python 3.9-3.12 Path.resolve RuntimeError safe!)
            cyc_a = tmp / "cyc-a"
            cyc_b = tmp / "cyc-b"
            os.symlink(cyc_b, cyc_a)
            os.symlink(cyc_a, cyc_b)
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            cyc_out_report = tmp / "out-cyc.json"
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc_cyc_in = abs_mod.main(
                    [
                        "analyze",
                        str(b0),
                        str(cyc_a),
                        "--out",
                        str(cyc_out_report),
                        "--json",
                    ]
                )
            self.assertEqual(rc_cyc_in, 2)
            self.assertIsNone(cli_hygiene.find_host_path_leak(out_buf.getvalue()))
            self.assertIsNone(cli_hygiene.find_host_path_leak(err_buf.getvalue()))
            self.assertEqual(cyc_out_report.read_text(encoding="utf-8"), out_buf.getvalue())
            cyc_parsed = json.loads(out_buf.getvalue())
            self.assertIs(cyc_parsed["valid"], False)
            self.assertIs(cyc_parsed["unsafe_io"], True)
            self.assertIsNone(cyc_parsed["series"])
            # Discovery errors must not duplicate '{label}: {label}' prefix
            for err in cyc_parsed["errors"]:
                self.assertNotIn("b01: b01", err)

            # Cyclic symlink traversal overlapping input bundle dir STILL caught at preflight
            err_buf_ov = io.StringIO()
            overlap_via_cyc = b1 / "cyc-overlap.json"
            with contextlib.redirect_stderr(err_buf_ov):
                rc_cyc_ov = abs_mod.main(
                    [
                        "analyze",
                        str(b0),
                        str(tmp / "cyc-a" / ".." / "b1"),
                        "--out",
                        str(overlap_via_cyc),
                    ]
                )
            self.assertEqual(rc_cyc_ov, 2)
            self.assertIn("REPORT_WRITE_FAILED", err_buf_ov.getvalue())
            self.assertFalse(overlap_via_cyc.exists())

            err_buf2 = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err_buf2):
                rc_cyc_out = abs_mod.main(
                    ["analyze", str(b0), str(b1), "--out", str(cyc_a / "report.json")]
                )
            self.assertEqual(rc_cyc_out, 2)
            self.assertIn("REPORT_WRITE_FAILED", err_buf2.getvalue())

            # 4. --out overlapping ANY input bundle dir (including sym/.. & casefold) refused BEFORE analyze_series
            sym_to_b1 = tmp / "link-to-b1"
            os.symlink(b1, sym_to_b1, target_is_directory=True)
            overlap_targets = [
                str(b0 / "report.json"),
                str(b1 / "sub" / "report.json"),
                str(b1),
                str(tmp / "B1" / "report.json"),
                str(sym_to_b1 / ".." / "b1" / "report.json"),
            ]
            for bad_out in overlap_targets:
                with self.subTest(bad_out=bad_out):
                    eb = io.StringIO()
                    with mock.patch(
                        "artifact_bundle_series.analyze_series",
                        side_effect=AssertionError("analyze_series must not run on overlapping --out"),
                    ), contextlib.redirect_stderr(eb):
                        rc = abs_mod.main(["analyze", str(b0), str(b1), "--out", bad_out])
                    self.assertEqual(rc, 2)
                    self.assertIn("REPORT_WRITE_FAILED", eb.getvalue())

            # 3-bundle --bundle s0=... s1=... s2=... --out overlap hitting middle (s1) and last (s2)
            b_third = tmp / "b-third"
            shutil.copytree(b1, b_third)
            for mid_or_last_out in (str(b1 / "inside-s1.json"), str(b_third / "inside-s2.json")):
                with self.subTest(three_bundle_overlap=mid_or_last_out):
                    eb3 = io.StringIO()
                    with mock.patch(
                        "artifact_bundle_series.analyze_series",
                        side_effect=AssertionError("analyze_series must not run on 3-bundle overlap"),
                    ), contextlib.redirect_stderr(eb3):
                        rc3 = abs_mod.main(
                            [
                                "analyze",
                                "--bundle",
                                f"s0={b0}",
                                "--bundle",
                                f"s1={b1}",
                                "--bundle",
                                f"s2={b_third}",
                                "--out",
                                mid_or_last_out,
                            ]
                        )
                    self.assertEqual(rc3, 2)
                    self.assertIn("REPORT_WRITE_FAILED", eb3.getvalue())

            # Existing --out file refused (exclusive create-new)
            existing = tmp / "existing.json"
            existing.write_text("{}\n", encoding="utf-8")
            eb_ex = io.StringIO()
            with mock.patch(
                "artifact_bundle_series.analyze_series",
                side_effect=AssertionError("analyze_series must not run on existing --out"),
            ), contextlib.redirect_stderr(eb_ex):
                rc_ex = abs_mod.main(["analyze", str(b0), str(b1), "--out", str(existing)])
            self.assertEqual(rc_ex, 2)
            self.assertIn("REPORT_WRITE_FAILED", eb_ex.getvalue())

            # 5. CLI usage errors (<2, >16, duplicate label, invalid labels, mixed forms, bad --max-output-bytes)
            usage_argvs = [
                ["analyze"],
                ["analyze", str(b0)],
                ["analyze"] + [str(b0)] * 17,
                ["analyze", "--bundle", f"dup={b0}", "--bundle", f"dup={b1}"],
                ["analyze", "--bundle", f"bad label={b0}", "--bundle", f"ok={b1}"],
                ["analyze", "--bundle", f"bad/lbl={b0}", "--bundle", f"ok={b1}"],
                ["analyze", "--bundle", f"..={b0}", "--bundle", f"ok={b1}"],
                ["analyze", "--bundle", f"{'a' * 49}={b0}", "--bundle", f"ok={b1}"],
                ["analyze", "--bundle", "noequals", "--bundle", f"ok={b1}"],
                ["analyze", "--bundle", f"empty=", "--bundle", f"ok={b1}"],
                ["analyze", "--bundle", f"a={b0}", str(b1)],
                ["analyze", str(b0), str(b1), "--max-output-bytes", "0"],
            ]
            for argv in usage_argvs:
                with self.subTest(argv=argv[:4]):
                    eb_u = io.StringIO()
                    with contextlib.redirect_stderr(eb_u):
                        rc_u = abs_mod.main(argv)
                    self.assertEqual(rc_u, 2)
                    self.assertIn("USAGE_ERROR", eb_u.getvalue())

            # Direct-API analyze_series() UsageError validation loop
            bad_api_calls = [
                ("raw-str", (str(b0),), {}),
                ("raw-path", (b0,), {}),
                ("single-bundle", ([b0],), {}),
                ("seventeen-bundles", ([b0] * 17,), {}),
                ("mixed-tuple-and-path", ([("a", b0), b1],), {}),
                ("three-tuple", ([("a", b0, "x"), ("b", b1)],), {}),
                ("dup-labels", ([("dup", b0), ("dup", b1)],), {}),
                ("int-replay", ([b0, b1],), {"replay": 1}),
                ("int-check-gen", ([b0, b1],), {"check_generator_sha256": 1}),
                ("str-handoffs-sources", ([b0, b1],), {"handoffs_sources": str(BASE_PATH)}),
            ]
            for name, pos_args, kw_args in bad_api_calls:
                with self.subTest(api_usage=name):
                    with self.assertRaises(abs_mod.UsageError):
                        abs_mod.analyze_series(*pos_args, repo_root=ROOT, **kw_args)

            # CLI analyze on malformed JSON (DiscoveryValidationError -> exit 1, FAIL:, unsafe_io=False)
            b_mal = tmp / "b-malformed"
            shutil.copytree(b0, b_mal)
            (b_mal / "01-strict-audit.json").write_text("{not valid json\n", encoding="utf-8")
            eb_mal = io.StringIO()
            ob_mal = io.StringIO()
            with contextlib.redirect_stdout(ob_mal), contextlib.redirect_stderr(eb_mal):
                rc_mal = abs_mod.main(["analyze", str(b0), str(b_mal)])
            self.assertEqual(rc_mal, 1)
            self.assertIn("FAIL:", eb_mal.getvalue())
            r_mal = abs_mod.analyze_series([b0, b_mal], repo_root=ROOT)
            self.assertIs(r_mal["valid"], False)
            self.assertIs(r_mal["unsafe_io"], False)
            self.assertEqual(r_mal["checks"]["strict_bundle_discovery"], abs_mod.CHECK_FAIL)

            # CLI analyze on empty bundle dir (UnsafeIOError -> exit 2, UNSAFE_IO:, unsafe_io=True, strict_regular_file=pass)
            b_empty = tmp / "b-empty"
            b_empty.mkdir()
            eb_emp = io.StringIO()
            with contextlib.redirect_stderr(eb_emp):
                rc_emp = abs_mod.main(["analyze", str(b0), str(b_empty)])
            self.assertEqual(rc_emp, 2)
            self.assertIn("UNSAFE_IO:", eb_emp.getvalue())
            r_emp = abs_mod.analyze_series([b0, b_empty], repo_root=ROOT)
            self.assertIs(r_emp["valid"], False)
            self.assertIs(r_emp["unsafe_io"], True)
            self.assertEqual(r_emp["checks"]["strict_regular_file"], abs_mod.CHECK_PASS)

            # Upstream errors_truncated propagation & ASCII control-char escaping in stderr
            orig_verify = abv.verify_bundle

            def _trunc_verify(*args, **kwargs):
                res = orig_verify(*args, **kwargs)
                res["valid"] = False
                res["errors"] = ["synthetic error with\x1b[31mESC\x07bell"]
                res["errors_truncated"] = True
                return res

            with mock.patch(
                "artifact_bundle_series.artifact_bundle_verify.verify_bundle",
                side_effect=_trunc_verify,
            ):
                r_trunc = abs_mod.analyze_series([b0, b1], repo_root=ROOT)
            self.assertIs(r_trunc["valid"], False)
            self.assertIs(r_trunc["errors_truncated"], True)
            eb_ctl = io.StringIO()
            with contextlib.redirect_stderr(eb_ctl):
                abs_mod._emit_series_summary(
                    r_trunc, fail_on_step_regression=False, fail_on_net_regression=False
                )
            self.assertNotIn("\x1b", eb_ctl.getvalue())
            self.assertNotIn("\x07", eb_ctl.getvalue())
            self.assertIn("\\x1b", eb_ctl.getvalue())
            # C1 control characters (0x80..0x9F) escaped in _sanitize_terminal_text and USAGE_ERROR
            self.assertEqual(abs_mod._sanitize_terminal_text("ok\x9b[31m\x80"), "ok\\x9b[31m\\x80")
            eb_c1 = io.StringIO()
            with contextlib.redirect_stderr(eb_c1):
                rc_c1 = abs_mod.main(
                    ["analyze", str(b0), str(b1), "--repo-root", str(tmp / "bad\x9broot")]
                )
            self.assertEqual(rc_c1, 2)
            self.assertNotIn("\x9b", eb_c1.getvalue())
            self.assertIn("\\x9b", eb_c1.getvalue())

            # Windows drive-root regex requires trailing slash(es) so relative 'C:' is excluded
            self.assertIsNotNone(safe_outputs._WIN_DRIVE_ROOT_RE.fullmatch("C:/"))
            self.assertIsNotNone(safe_outputs._WIN_DRIVE_ROOT_RE.fullmatch("C:\\"))
            self.assertIsNotNone(safe_outputs._WIN_DRIVE_ROOT_RE.fullmatch("C:\\\\"))
            self.assertIsNone(safe_outputs._WIN_DRIVE_ROOT_RE.fullmatch("C:"))
            self.assertIsNone(safe_outputs._WIN_DRIVE_ROOT_RE.fullmatch("C:/sub"))

            # 6. Output byte cap enforced before writing --out or stdout
            out_cap = tmp / "capped.json"
            ob_cap = io.StringIO()
            eb_cap = io.StringIO()
            with contextlib.redirect_stdout(ob_cap), contextlib.redirect_stderr(eb_cap):
                rc_cap = abs_mod.main(
                    [
                        "analyze",
                        str(b0),
                        str(b1),
                        "--max-output-bytes",
                        "64",
                        "--json",
                        "--out",
                        str(out_cap),
                    ]
                )
            self.assertEqual(rc_cap, 2)
            self.assertEqual(ob_cap.getvalue(), "")
            self.assertIn("REPORT_WRITE_FAILED", eb_cap.getvalue())
            self.assertFalse(out_cap.exists())

            # 7. Generator self-hash failure & TOCTOU failure -> unsafe_io=True, exit 2
            with mock.patch(
                "artifact_bundle_series._generator_sha256_with_kind",
                return_value=(None, "symlink"),
            ):
                r_gen = abs_mod.analyze_series([b0, b1], repo_root=ROOT)
            self.assertIs(r_gen["valid"], False)
            self.assertIs(r_gen["unsafe_io"], True)
            self.assertIsNone(r_gen["series"])
            self.assertEqual(r_gen["checks"]["strict_regular_file"], abs_mod.CHECK_FAIL)

            with mock.patch(
                "artifact_bundle_series.artifact_bundle_diff.check_verify_toctou",
                return_value="b0/01-strict-audit.json: file bytes changed concurrently during verification",
            ):
                r_toc = abs_mod.analyze_series([b0, b1], repo_root=ROOT)
            self.assertIs(r_toc["valid"], False)
            self.assertIs(r_toc["unsafe_io"], True)
            self.assertIsNone(r_toc["series"])

            # 8. Host-path redaction on stderr (including argparse & --repo-root errors)
            for bad_root in (
                "/" + "home/alice/repo",
                "/" + "Users/bob/repo",
                "C:\\" + "Users\\alice\\repo",
                str(ROOT / "missing-subdir"),
            ):
                with self.subTest(bad_root=bad_root):
                    eb_r = io.StringIO()
                    with contextlib.redirect_stderr(eb_r):
                        rc_r = abs_mod.main(
                            ["analyze", str(b0), str(b1), "--repo-root", bad_root]
                        )
                    self.assertEqual(rc_r, 2)
                    self.assertIsNone(cli_hygiene.find_host_path_leak(eb_r.getvalue()), eb_r.getvalue())
                    self.assertNotIn("alice", eb_r.getvalue())
                    self.assertNotIn("bob", eb_r.getvalue())

            # RedactingArgumentParser redacts host paths in argparse usage errors
            eb_ap = io.StringIO()
            with contextlib.redirect_stderr(eb_ap):
                with self.assertRaises(SystemExit) as cm:
                    abs_mod.main(["analyze", "--unknown-flag", "/" + "home/alice/secret"])
            self.assertEqual(cm.exception.code, 2)
            self.assertIsNone(cli_hygiene.find_host_path_leak(eb_ap.getvalue()), eb_ap.getvalue())
            self.assertNotIn("alice", eb_ap.getvalue())

            # 9. Byte-exact determinism across repeated runs
            d1 = abs_mod.analyze_series([b0, b1], replay=True, check_generator_sha256=True, repo_root=ROOT)
            d2 = abs_mod.analyze_series([b0, b1], replay=True, check_generator_sha256=True, repo_root=ROOT)
            self.assertEqual(
                cli_hygiene.canonical_json_bytes(d1),
                cli_hygiene.canonical_json_bytes(d2),
            )

    def test_local_inspector_receipt_and_generator_drift_series(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b0 = tmp / "b0"
            b1 = tmp / "b1"
            b2 = tmp / "b2"
            _export_bundle(b0, handoffs_path=BASE_PATH, include_handoffs=True)
            _export_bundle(b1, handoffs_path=DEP_PATH, baseline_path=BASE_PATH, include_handoffs=True)
            _export_bundle(b2, handoffs_path=DELAYED_PATH, include_handoffs=True)

            # Attach real local-inspector-receipt/1 to all 3 bundles
            for bdir, src_path in ((b0, BASE_PATH), (b1, DEP_PATH), (b2, DELAYED_PATH)):
                raw = src_path.read_bytes()
                ins = abv._build_local_inspector_receipt_for_check(
                    json.loads(raw),
                    raw=raw,
                    source_name=src_path.name,
                    compare_from=46,
                    as_of=55,
                )
                (bdir / "07-local-inspector.json").write_bytes(
                    cli_hygiene.canonical_json_bytes(ins)
                )

            # Induce generator SHA-256 drift on middle bundle (valid when check_generator_sha256=False)
            ql_p = b1 / "02-queue-lifecycle.json"
            ql_obj = json.loads(ql_p.read_text(encoding="utf-8"))
            ql_obj["generator"]["sha256"] = "0" * 64
            ql_p.write_bytes(cli_hygiene.canonical_json_bytes(ql_obj))

            fwd = abs_mod.analyze_series(
                [("base", b0), ("dep", b1), ("delayed", b2)],
                replay=False,
                check_generator_sha256=False,
                repo_root=ROOT,
            )
            rev = abs_mod.analyze_series(
                [("delayed", b2), ("dep", b1), ("base", b0)],
                replay=False,
                check_generator_sha256=False,
                repo_root=ROOT,
            )
            self.assertIs(fwd["valid"], True, fwd["errors"])
            self.assertEqual(fwd["series"]["campaign_drift"]["generator_drift_steps"], [0, 1])
            self.assertEqual(fwd["summary"]["generator_drift_step_count"], 2)
            _assert_series_reversal_antisymmetry(self, fwd, rev)

            # Exact pairwise parity vs artifact_bundle_diff.diff_bundles() on both steps and net
            pair_dirs = [b0, b1, b2]
            for i in range(2):
                direct = abd.diff_bundles(
                    before_dir=pair_dirs[i],
                    after_dir=pair_dirs[i + 1],
                    replay=False,
                    check_generator_sha256=False,
                    repo_root=ROOT,
                )
                _assert_pair_parity(self, fwd["series"]["steps"][i], direct, f"local-step-{i}")
            direct_net = abd.diff_bundles(
                before_dir=b0,
                after_dir=b2,
                replay=False,
                check_generator_sha256=False,
                repo_root=ROOT,
            )
            _assert_pair_parity(self, fwd["series"]["net"], direct_net, "local-net")

            # Verify generator_drift entry fields and before/after swap under reversal
            gd0_f = fwd["series"]["steps"][0]["generator_drift"]
            gd1_r = rev["series"]["steps"][1]["generator_drift"]
            self.assertEqual(len(gd0_f), 1)
            self.assertEqual(len(gd1_r), 1)
            self.assertEqual(gd0_f[0]["schema"], abv.SCHEMA_QUEUE_LIFECYCLE)
            self.assertIs(gd0_f[0]["sha256_changed"], True)
            self.assertEqual(gd0_f[0]["after"]["sha256"], "0" * 64)
            self.assertEqual(gd0_f[0]["before"], gd1_r[0]["after"])
            self.assertEqual(gd0_f[0]["after"], gd1_r[0]["before"])

            by_key = {
                (m["schema"], m["scope"], m["metric"]): m
                for m in fwd["series"]["metric_series"]
            }
            for metric_name in ("total_queue_job_minutes", "max_queue_depth"):
                k = (abv.SCHEMA_LOCAL_INSPECTOR_RECEIPT, "receipt", metric_name)
                self.assertIn(k, by_key)
                self.assertIs(by_key[k]["telescoping_exact"], True)

            # With check_generator_sha256=True, drifted middle bundle fails closed (exit 1)
            strict = abs_mod.analyze_series(
                [("base", b0), ("dep", b1), ("delayed", b2)],
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertIs(strict["valid"], False)
            self.assertIs(strict["unsafe_io"], False)
            self.assertIsNone(strict["series"])

    def test_evaluate_check_passes_deterministically_and_detects_pin_tamper(self):
        c1 = abs_mod.evaluate_check(ROOT)
        self.assertIs(c1["valid"], True, c1["errors"])
        self.assertIs(c1["unsafe_io"], False)
        self.assertEqual(c1["schema"], abs_mod.SCHEMA_CHECK)
        self.assertEqual(
            c1["checks"], {k: abs_mod.CHECK_PASS for k in abs_mod.SELF_CHECK_KEYS}
        )
        self.assertEqual(c1["summary"]["pin_count"], 7)
        self.assertEqual(c1["summary"]["pin_verified_count"], 7)
        self.assertEqual(c1["summary"]["adversarial_passed_count"], 4)
        self.assertEqual(c1["summary"]["adversarial_total_count"], 4)
        _assert_hygiene_and_flags(self, c1)

        # CLI `check --json --out` cross-process determinism round-trip & symlink --out preflight
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            chk_out = tmp / "nested" / "series-check.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_series.py",
                    "check",
                    "--json",
                    "--out",
                    str(chk_out),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(chk_out.read_text(encoding="utf-8"), proc.stdout)
            self.assertEqual(chk_out.read_bytes(), cli_hygiene.canonical_json_bytes(c1))

            # Symlink --out rejected BEFORE evaluate_check() runs
            sym_chk_out = tmp / "sym-check.json"
            os.symlink(tmp / "target-check.json", sym_chk_out)
            eb_sym = io.StringIO()
            with mock.patch(
                "artifact_bundle_series.evaluate_check",
                side_effect=AssertionError("evaluate_check must not run on symlink --out"),
            ), contextlib.redirect_stderr(eb_sym):
                rc_sym_chk = abs_mod.main(["check", "--out", str(sym_chk_out)])
            self.assertEqual(rc_sym_chk, 2)
            self.assertIn("REPORT_WRITE_FAILED", eb_sym.getvalue())

            # Isolated repo tamper on a pinned file -> valid=False, pinned_inputs=fail, exit 1
            iso = tmp / "iso-repo"

            def _ignore(_src, names):
                return [n for n in names if n in (".git", "__pycache__")]

            shutil.copytree(ROOT, iso, symlinks=False, ignore=_ignore)
            hp = iso / "handoffs.json"
            hp.write_bytes(hp.read_bytes() + b"\n")
            c_bad = abs_mod.evaluate_check(iso)
            self.assertIs(c_bad["valid"], False)
            self.assertIs(c_bad["unsafe_io"], False)
            self.assertEqual(c_bad["checks"]["pinned_inputs"], abs_mod.CHECK_FAIL)
            self.assertEqual(c_bad["summary"]["pin_failure_count"], 1)
            _assert_hygiene_and_flags(self, c_bad)

            # CLI `check --repo-root <tampered>` exits 1 with FAIL: on stderr
            eb_chk_bad = io.StringIO()
            ob_chk_bad = io.StringIO()
            with contextlib.redirect_stdout(ob_chk_bad), contextlib.redirect_stderr(eb_chk_bad):
                rc_chk_bad = abs_mod.main(["check", "--repo-root", str(iso)])
            self.assertEqual(rc_chk_bad, 1)
            self.assertEqual(ob_chk_bad.getvalue(), "")
            self.assertIn("FAIL:", eb_chk_bad.getvalue())

        # evaluate_check propagates unsafe_io / no_symlink_parent from analyze_series
        orig_analyze = abs_mod.analyze_series

        def _fake_unsafe(*args, **kwargs):
            rep = orig_analyze(*args, **kwargs)
            rep["unsafe_io"] = True
            rep["checks"]["no_symlink_parent"] = abs_mod.CHECK_FAIL
            return rep

        with mock.patch("artifact_bundle_series.analyze_series", side_effect=_fake_unsafe):
            c_uns = abs_mod.evaluate_check(ROOT)
        self.assertIs(c_uns["valid"], False)
        self.assertIs(c_uns["unsafe_io"], True)
        self.assertEqual(c_uns["checks"]["no_symlink_parent"], abs_mod.CHECK_FAIL)

    @unittest.skipUnless(
        shutil.which("node"),
        "node not available for Explorer v8 bundle-series drop-in compatibility test",
    )
    def test_explorer_v8_nodejs_bundle_series_drop_in_compatibility(self) -> None:
        html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        engine_js = _node_harness.extract_audit_engine_js(html)

        # Verify temp-file runner avoids the 131 KiB Linux MAX_ARG_STRLEN (E2BIG) cliff.
        oversized_probe = _node_harness.run_node_script(
            ("// " + ("x" * 145_000) + "\n")
            + "process.stdout.write(JSON.stringify({ ok: true }));\n"
        )
        self.assertEqual(oversized_probe.returncode, 0, oversized_probe.stderr)
        self.assertEqual(json.loads(oversized_probe.stdout), {"ok": True})

        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        raw_dep = DEP_PATH.read_bytes()
        sha_dep = hashlib.sha256(raw_dep).hexdigest()

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dir_good = tmp / "bundle-good"
            dir_worse = tmp / "bundle-worse"
            dir_other = tmp / "bundle-other"

            rcpt_good = _export_bundle(
                dir_good,
                handoffs_path=DEP_PATH,
                shifts=[("shift-01", 55, 85)],
                envelope_shift_starts=[55],
                envelope_shift_durations=[20, 30],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                include_handoffs=True,
            )
            rcpt_worse = _export_bundle(
                dir_worse,
                handoffs_path=DEP_PATH,
                shifts=[("shift-01", 55, 75)],
                envelope_shift_starts=[55],
                envelope_shift_durations=[10, 20],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                include_handoffs=True,
            )
            rcpt_other = _export_bundle(
                dir_other,
                handoffs_path=DELAYED_PATH,
                include_handoffs=True,
            )

            ser_id = abs_mod.analyze_series(
                [dir_good, dir_good, dir_good],
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertIs(ser_id["valid"], True, ser_id["errors"])
            self.assertIs(ser_id["summary"]["all_identical"], True)

            cli_ser_out = tmp / "cli-series-out.json"
            cli_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_series.py",
                    "analyze",
                    "--bundle",
                    f"s0={dir_good}",
                    "--bundle",
                    f"s1={dir_worse}",
                    "--bundle",
                    f"s2={dir_good}",
                    "--replay",
                    "--check-generator-sha256",
                    "--out",
                    str(cli_ser_out),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_proc.returncode, 0, cli_proc.stderr)
            cli_ser_bytes = cli_ser_out.read_bytes()
            cli_ser_obj = json.loads(cli_ser_bytes.decode("utf-8"))
            self.assertIs(cli_ser_obj["valid"], True, cli_ser_obj["errors"])
            self.assertGreater(cli_ser_obj["summary"]["non_monotonic_metric_count"], 0)
            self.assertEqual(cli_ser_obj["summary"]["net_regression_count"], 0)

            diff_step0 = abd.diff_bundles(
                before_dir=dir_good,
                after_dir=dir_worse,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            diff_net = abd.diff_bundles(
                before_dir=dir_good,
                after_dir=dir_good,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            diff_other = abd.diff_bundles(
                before_dir=dir_other,
                after_dir=dir_other,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            for d_obj in (diff_step0, diff_net, diff_other):
                self.assertIs(d_obj["valid"], True, d_obj["errors"])

            id_bytes = cli_hygiene.canonical_json_bytes(ser_id)
            diff_step0_bytes = cli_hygiene.canonical_json_bytes(diff_step0)
            diff_net_bytes = cli_hygiene.canonical_json_bytes(diff_net)
            diff_other_bytes = cli_hygiene.canonical_json_bytes(diff_other)
            rcpt_good_bytes = cli_hygiene.canonical_json_bytes(rcpt_good)

            tamper_flag_obj = copy.deepcopy(cli_ser_obj)
            tamper_flag_obj["controls_flight"] = True
            tamper_flag_bytes = cli_hygiene.canonical_json_bytes(tamper_flag_obj)

            tamper_tel_obj = copy.deepcopy(cli_ser_obj)
            tamper_tel_obj["series"]["metric_series"][0]["step_deltas"][0] += 1
            tamper_tel_bytes = cli_hygiene.canonical_json_bytes(tamper_tel_obj)

            worse_reports = [
                (f["name"], (dir_worse / f["name"]).read_bytes())
                for f in rcpt_worse["bundle"]["files"]
                if f["role"] == "report"
            ]
            other_reports = [
                (f["name"], (dir_other / f["name"]).read_bytes())
                for f in rcpt_other["bundle"]["files"]
                if f["role"] == "report"
            ]
            h_dep = [{"name": DEP_PATH.name, "bytes": len(raw_dep), "sha256": sha_dep}]

            # (label, items, opts, expected_valid, expected_bundles, expected_transition)
            cases: list[
                tuple[str, list[tuple[str, bytes]], dict, bool, list[str] | None, str | None]
            ] = [
                ("standalone-cli-out", [("cli-series-out.json", cli_ser_bytes)], {}, True, None, None),
                ("standalone-identity", [("series-id.json", id_bytes)], {}, True, None, None),
                (
                    "codrop-cli-with-s0-export-and-handoffs",
                    [("cli-series-out.json", cli_ser_bytes), ("bundle-export-receipt.json", rcpt_good_bytes)],
                    {
                        "handoffFiles": h_dep,
                        "handoffsSha256": sha_dep,
                        "handoffsBytes": len(raw_dep),
                    },
                    True,
                    ["s0", "s2"],
                    None,
                ),
                (
                    "codrop-cli-with-s1-reports-and-step0-diff",
                    [("cli-series-out.json", cli_ser_bytes), ("diff-step0.json", diff_step0_bytes)] + worse_reports,
                    {
                        "handoffFiles": h_dep,
                        "handoffsSha256": sha_dep,
                        "handoffsBytes": len(raw_dep),
                    },
                    True,
                    ["s1"],
                    "step:0 (s0->s1)",
                ),
                (
                    "codrop-cli-with-net-diff",
                    [("cli-series-out.json", cli_ser_bytes), ("diff-net.json", diff_net_bytes)],
                    {},
                    True,
                    None,
                    "net (s0->s2)",
                ),
                ("tamper-fail-closed-flag", [("tamper-flag.json", tamper_flag_bytes)], {}, False, None, None),
                ("tamper-telescoping-conservation", [("tamper-tel.json", tamper_tel_bytes)], {}, False, None, None),
                (
                    "tamper-unrelated-codrop-bundle",
                    [("cli-series-out.json", cli_ser_bytes)] + other_reports,
                    {},
                    False,
                    None,
                    None,
                ),
                (
                    "tamper-unrelated-codrop-diff",
                    [("cli-series-out.json", cli_ser_bytes), ("diff-other.json", diff_other_bytes)],
                    {},
                    False,
                    None,
                    None,
                ),
            ]

            batch = []
            py_by_label = {}
            expected_by_label = {}
            for lbl, items, opts, exp_valid, exp_buns, exp_trans in cases:
                py_res = eri.verify_v8_bundle_bytes(
                    items,
                    handoff_files=opts.get("handoffFiles"),
                    handoffs_sha256=opts.get("handoffsSha256"),
                    handoffs_bytes=opts.get("handoffsBytes"),
                )
                self.assertIs(py_res["valid"], exp_valid, f"{lbl}: {py_res['errors']}")
                if exp_valid:
                    self.assertEqual(py_res["lineage"].get("series_matched_bundles"), exp_buns, lbl)
                    self.assertEqual(py_res["lineage"].get("series_matched_transition"), exp_trans, lbl)
                py_by_label[lbl] = py_res
                expected_by_label[lbl] = (exp_valid, exp_buns, exp_trans)
                batch.append(
                    {
                        "label": lbl,
                        "items": [
                            {"name": name, "b64": base64.b64encode(raw).decode("ascii")}
                            for name, raw in items
                        ],
                        "options": opts,
                    }
                )

            js_harness = (
                engine_js
                + "\nconst batch = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
                + "const out = batch.map(c => {\n"
                + "  const items = c.items.map(it => ({ name: it.name, bytes: Uint8Array.from(Buffer.from(it.b64, 'base64')) }));\n"
                + "  const res = verifyReportBundle(items, c.options || {});\n"
                + "  return {\n"
                + "    label: c.label,\n"
                + "    valid: res.valid,\n"
                + "    unsafe_io: res.unsafe_io,\n"
                + "    checks: res.checks,\n"
                + "    series_matched_bundles: res.lineage && res.lineage.series_matched_bundles !== undefined ? res.lineage.series_matched_bundles : null,\n"
                + "    series_matched_transition: res.lineage && res.lineage.series_matched_transition !== undefined ? res.lineage.series_matched_transition : null,\n"
                + "    errors: res.errors,\n"
                + "  };\n"
                + "});\n"
                + "process.stdout.write(JSON.stringify(out));\n"
            )
            proc = _node_harness.run_node_script(js_harness, stdin_text=json.dumps(batch))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            js_results = json.loads(proc.stdout)
            self.assertEqual(len(js_results), len(cases))

            for js_res in js_results:
                lbl = js_res["label"]
                py_res = py_by_label[lbl]
                exp_valid, exp_buns, exp_trans = expected_by_label[lbl]
                with self.subTest(case=lbl):
                    self.assertIs(js_res["valid"], exp_valid, js_res["errors"])
                    self.assertEqual(js_res["valid"], py_res["valid"])
                    self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"])
                    self.assertEqual(js_res["series_matched_bundles"], exp_buns)
                    self.assertEqual(js_res["series_matched_transition"], exp_trans)
                    self.assertEqual(
                        js_res["series_matched_bundles"],
                        py_res["lineage"].get("series_matched_bundles"),
                    )
                    self.assertEqual(
                        js_res["series_matched_transition"],
                        py_res["lineage"].get("series_matched_transition"),
                    )
                    for ck in check_keys:
                        self.assertEqual(
                            js_res["checks"][ck],
                            py_res["checks"][ck],
                            f"{lbl} check {ck}: js={js_res['checks'][ck]} py={py_res['checks'][ck]}",
                        )

    def test_non_utf8_surrogateescape_filenames_fail_closed_without_unicode_encode_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            clean = tmp / "clean"
            _export_bundle(clean, handoffs_path=BASE_PATH, include_handoffs=True)

            bad_dir = tmp / "bad-surrogate-dir"
            shutil.copytree(clean, bad_dir)
            raw_json = os.fsencode(str(bad_dir)) + b"/bad\xff.json"
            try:
                with open(raw_json, "wb") as fh:
                    fh.write(b"{}\n")
            except OSError:
                self.skipTest("filesystem does not allow non-UTF-8 raw byte filenames")

            rep = abs_mod.analyze_series([bad_dir, clean], repo_root=ROOT)
            self.assertIs(rep["valid"], False)
            self.assertIs(rep["unsafe_io"], True)
            self.assertEqual(rep["checks"]["strict_regular_file"], abs_mod.CHECK_FAIL)
            self.assertEqual(rep["checks"]["strict_bundle_discovery"], abs_mod.CHECK_FAIL)
            self.assertIsNone(rep["series"])
            raw_out = cli_hygiene.canonical_json_bytes(rep).decode("utf-8")
            self.assertFalse(cli_hygiene.has_surrogates(raw_out))
            self.assertIsNone(cli_hygiene.find_host_path_leak(raw_out))

            # Surrogate --handoffs-source path also fails closed cleanly without UnicodeEncodeError.
            rep_src = abs_mod.analyze_series(
                [clean, clean],
                handoffs_sources=[os.fsdecode(raw_json)],
                repo_root=ROOT,
            )
            self.assertIs(rep_src["valid"], False)
            self.assertIs(rep_src["unsafe_io"], True)
            self.assertEqual(rep_src["checks"]["strict_regular_file"], abs_mod.CHECK_FAIL)
            raw_src_out = cli_hygiene.canonical_json_bytes(rep_src).decode("utf-8")
            self.assertFalse(cli_hygiene.has_surrogates(raw_src_out))
            self.assertIsNone(cli_hygiene.find_host_path_leak(raw_src_out))

    def test_uniform_redact_cli_error_stderr_bullets_and_error_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dirty_err = "leak at /" + "home/\udcffalice/secret.json and " + str(tmp) + "/x\x1b[31m\x9b\x7f"

            # Direct helper check matches cli_hygiene.redact_cli_text contract.
            cleaned = abs_mod._redact_cli_error(dirty_err, tmp)
            self.assertNotIn("alice", cleaned)
            self.assertNotIn(str(tmp), cleaned)
            self.assertNotIn("\x1b", cleaned)
            self.assertNotIn("\x9b", cleaned)
            self.assertNotIn("\x7f", cleaned)
            self.assertFalse(cli_hygiene.has_surrogates(cleaned))
            self.assertIsNone(cli_hygiene.find_host_path_leak(cleaned))
            self.assertIn("\\x1b", cleaned)
            self.assertIn("\\x9b", cleaned)
            self.assertIn("\\x7f", cleaned)
            self.assertIn("<host>/secret.json", cleaned)

            # _emit_series_summary and _emit_check_summary both redact report["errors"] bullets.
            fake_series_report = {
                "valid": False,
                "unsafe_io": False,
                "series": None,
                "summary": {
                    "bundle_count": 2,
                    "step_count": 1,
                    "all_identical": False,
                    "total_step_regressions": 0,
                    "total_step_improvements": 0,
                    "net_regression_count": 0,
                    "net_improvement_count": 0,
                    "non_monotonic_metric_count": 0,
                    "non_monotonic_boolean_metric_count": 0,
                    "telescoping_exact": False,
                },
                "errors": [dirty_err],
            }
            eb_s = io.StringIO()
            with contextlib.redirect_stderr(eb_s):
                abs_mod._emit_series_summary(
                    fake_series_report,
                    fail_on_step_regression=False,
                    fail_on_net_regression=False,
                    repo_root=tmp,
                )
            txt_s = eb_s.getvalue()
            self.assertNotIn("alice", txt_s)
            self.assertNotIn("\x1b", txt_s)
            self.assertNotIn("\x9b", txt_s)
            self.assertFalse(cli_hygiene.has_surrogates(txt_s))
            self.assertIsNone(cli_hygiene.find_host_path_leak(txt_s))
            self.assertIn("<host>/secret.json", txt_s)

            fake_check_report = {
                "valid": False,
                "unsafe_io": False,
                "summary": {
                    "pin_verified_count": 7,
                    "pin_count": 7,
                    "adversarial_passed_count": 4,
                    "adversarial_total_count": 4,
                },
                "checks": {
                    "pairwise_parity_telescoping_and_antisymmetry": "pass",
                    "non_monotonic_and_replay_gate": "pass",
                    "determinism_and_hygiene": "fail",
                },
                "errors": [dirty_err],
            }
            eb_c = io.StringIO()
            with contextlib.redirect_stderr(eb_c):
                abs_mod._emit_check_summary(fake_check_report, repo_root=tmp)
            txt_c = eb_c.getvalue()
            self.assertNotIn("alice", txt_c)
            self.assertNotIn("\x1b", txt_c)
            self.assertNotIn("\x9b", txt_c)
            self.assertFalse(cli_hygiene.has_surrogates(txt_c))
            self.assertIsNone(cli_hygiene.find_host_path_leak(txt_c))
            self.assertIn("<host>/secret.json", txt_c)

            # analyze --out and check --out with lone UTF-16 surrogates fail closed (exit 2) cleanly.
            bad_out = f"{tmp}/series\udcff.json"
            for label, argv in (
                ("check-surrogate-out", ["check", "--out", bad_out]),
                ("analyze-surrogate-out", ["analyze", str(tmp / "a"), str(tmp / "b"), "--out", bad_out]),
            ):
                with self.subTest(case=label):
                    eb_o = io.StringIO()
                    with contextlib.redirect_stderr(eb_o):
                        rc = abs_mod.main(argv)
                    self.assertEqual(rc, 2)
                    txt_o = eb_o.getvalue()
                    self.assertIn("REPORT_WRITE_FAILED:", txt_o)
                    self.assertIn("surrogate", txt_o)
                    self.assertFalse(cli_hygiene.has_surrogates(txt_o))
                    self.assertIsNone(cli_hygiene.find_host_path_leak(txt_o))
                    self.assertEqual(list(tmp.iterdir()), [])


if __name__ == "__main__":
    unittest.main()

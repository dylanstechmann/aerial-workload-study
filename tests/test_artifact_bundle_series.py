from __future__ import annotations

import contextlib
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
import review_triage


ROOT = Path(__file__).resolve().parent.parent
HOST_MARKER = "/" + "workspace/"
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
        elif isinstance(cur, list):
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
    tc.assertEqual(fs["telescoping_exact"], rs["telescoping_exact"])
    tc.assertEqual(fs["generator_drift_step_count"], rs["generator_drift_step_count"])

    fser, rser = fwd["series"], rev["series"]
    tc.assertEqual(fser["telescoping_audit"], rser["telescoping_audit"])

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
        tc.assertEqual(fx["direction"], rx["direction"], nm_key)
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

            # 3. Direct classifier unit test for higher_is_better and contiguous sub-span telescoping
            hi_fwd, sub_f = abs_mod._classify_metric_series(
                schema="test/1",
                scope="doc",
                metric="feasible_cell_count",
                direction="higher_is_better",
                kind="integer",
                present=[True, True, True],
                values=[2, 4, 6],
                labels=["a", "b", "c"],
            )
            hi_rev, sub_r = abs_mod._classify_metric_series(
                schema="test/1",
                scope="doc",
                metric="feasible_cell_count",
                direction="higher_is_better",
                kind="integer",
                present=[True, True, True],
                values=[6, 4, 2],
                labels=["c", "b", "a"],
            )
            self.assertEqual(sub_f, 1)
            self.assertEqual(sub_r, 1)
            self.assertEqual(hi_fwd["trajectory"], "strictly_improving")
            self.assertEqual(hi_rev["trajectory"], "strictly_regressing")
            self.assertEqual(hi_fwd["step_deltas"], [2, 2])
            self.assertEqual(hi_rev["step_deltas"], [-2, -2])
            self.assertEqual(hi_fwd["net_delta"], 4)
            self.assertIs(hi_fwd["telescoping_exact"], True)

            # Contiguous non-null sub-span across absent middle
            span_m, sub_cnt = abs_mod._classify_metric_series(
                schema="test/1",
                scope="doc",
                metric="m",
                direction="lower_is_better",
                kind="integer",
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
            self.assertIsNone(inf_nm[sla_key]["values"][0])
            self.assertIsNotNone(inf_nm[sla_key]["values"][1])
            self.assertIsNone(inf_nm[sla_key]["values"][2])
            self.assertIsNone(inf_nm[sla_key]["net_delta"])
            self.assertIs(inf_nm[sla_key]["round_trip_zero_net"], True)
            self.assertEqual(inf_nm[sla_key]["improving_steps"], 1)
            self.assertEqual(inf_nm[sla_key]["regressing_steps"], 1)

    def test_frontier_trajectories_direct_validation_and_contains_float_tuples(self):
        # I-1: frontier_integer trajectories distinguish present-infeasible from absent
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
                    schema="test/1",
                    scope="frontier:p:d0:r10:start55",
                    metric="min_shift_duration_for_sla",
                    direction="lower_is_better",
                    kind=abs_mod.KIND_FRONTIER_INTEGER,
                    present=pres,
                    values=vals,
                    labels=labels,
                )
                mr, _ = abs_mod._classify_metric_series(
                    schema="test/1",
                    scope="frontier:p:d0:r10:start55",
                    metric="min_shift_duration_for_sla",
                    direction="lower_is_better",
                    kind=abs_mod.KIND_FRONTIER_INTEGER,
                    present=list(reversed(pres)),
                    values=list(reversed(vals)),
                    labels=list(reversed(labels)),
                )
                self.assertEqual(mf["trajectory"], exp_fwd)
                self.assertEqual(mr["trajectory"], exp_rev)
                self.assertEqual(mf["improving_steps"], mr["regressing_steps"])
                self.assertEqual(mf["regressing_steps"], mr["improving_steps"])
                self.assertEqual(mf["unchanged_steps"], mr["unchanged_steps"])
                self.assertEqual(mf["null_transition_steps"], mr["null_transition_steps"])
                self.assertIsNone(mf["telescoping_exact"])

        # M-3: Direct-caller type validation in _classify_metric_series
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
                        schema="test/1",
                        scope="doc",
                        metric="m",
                        direction="lower_is_better",
                        kind=kind,
                        present=pres,
                        values=vals,
                        labels=["a", "b"],
                    )

        # M-4: _contains_float traverses tuples as well as lists/dicts
        self.assertTrue(abs_mod._contains_float((1, 2.5)))
        self.assertTrue(abs_mod._contains_float({"a": (1, (2, 3.0))}))
        self.assertFalse(abs_mod._contains_float({"a": (1, [2, None, True, "x"])}))

    def test_cross_directory_symlink_generator_and_malformed_envelope_and_equals_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b0 = tmp / "dir=with=equals-0"
            b1 = tmp / "dir=with=equals-1"
            _export_bundle(b0, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 75)])
            _export_bundle(b1, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 85)])

            # I-2: Real subprocess invocation via cross-directory symlink must fail closed (exit 2)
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

            # M-1: Paths containing '=' succeed in both --bundle and positional forms;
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

            # M-1: replay=False verified-but-malformed 06-staffing-envelope.json fails closed cleanly (exit 1)
            for tag, mutate in (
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
            ):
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
                    self.assertEqual(
                        abs_mod._compute_series_exit_code(
                            rep_bad,
                            fail_on_step_regression=False,
                            fail_on_net_regression=False,
                        ),
                        1,
                    )
                    _assert_hygiene_and_flags(self, rep_bad)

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

            # 3. --fail-on-step-regression -> exit 1 (intermediate step regressed!)
            p_step = subprocess.run(
                base_cmd + ["--fail-on-step-regression"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_step.returncode, 1)
            self.assertIn("REGRESSION:", p_step.stderr)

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
            os.symlink(b0, sym_b)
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
            os.symlink(real_parent, sym_parent)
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
            cyc_parsed = json.loads(out_buf.getvalue())
            self.assertIs(cyc_parsed["valid"], False)
            self.assertIs(cyc_parsed["unsafe_io"], True)
            self.assertIsNone(cyc_parsed["series"])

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
            os.symlink(b1, sym_to_b1)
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
                "artifact_bundle_series.artifact_bundle_diff._check_verify_toctou",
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


if __name__ == "__main__":
    unittest.main()

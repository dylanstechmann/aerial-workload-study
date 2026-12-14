from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import audit
import cli_hygiene
import review_triage as rt
import staffing_envelope as se


ROOT = Path(__file__).resolve().parent.parent
HOST_MARKER = "/" + "workspace/"


def _load_fixture(rel_path: str) -> tuple[dict, bytes, str]:
    path = ROOT / rel_path
    raw = path.read_bytes()
    return json.loads(raw.decode("utf-8")), raw, hashlib.sha256(raw).hexdigest()


def _copy_pins_for_check(dest: Path) -> Path:
    repo = dest / "repo"
    for rel_path, _, _ in se.PINNED_CHECK_FILES:
        src = ROOT / rel_path
        dst = repo / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return repo


class ActiveQueueEntryAndWaitTests(unittest.TestCase):
    def test_active_queue_entry_uses_current_contiguous_spell_not_earlier_cleared_spell(self):
        # Synthetic multi-spell intervals: job entered [5..10], cleared at 11, re-entered [20..40].
        multi_spells = [
            {"start_minute": 5, "end_minute": 10, "duration_minutes": 6},
            {"start_minute": 20, "end_minute": 40, "duration_minutes": 21},
        ]
        # Inside second spell -> must return 20 (NOT 5), giving wait 25 - 20 = 5.
        self.assertEqual(se.active_queue_entry_minute(multi_spells, 20), 20)
        self.assertEqual(se.active_queue_entry_minute(multi_spells, 25), 20)
        self.assertEqual(se.active_queue_entry_minute(multi_spells, 40), 20)
        # Inside first spell -> returns 5.
        self.assertEqual(se.active_queue_entry_minute(multi_spells, 5), 5)
        self.assertEqual(se.active_queue_entry_minute(multi_spells, 10), 5)
        # Inside cleared gap [11..19] or outside all spells -> fail closed!
        for outside in (0, 4, 11, 15, 19, 41):
            with self.subTest(outside=outside):
                with self.assertRaises(se.ValidationError):
                    se.active_queue_entry_minute(multi_spells, outside)

        # Adjacent unmerged segments [5..10] and [11..20] form one contiguous spell starting at 5.
        adjacent = [
            {"start_minute": 5, "end_minute": 10, "duration_minutes": 6},
            {"start_minute": 11, "end_minute": 20, "duration_minutes": 10},
        ]
        self.assertEqual(se.active_queue_entry_minute(adjacent, 15), 5)

        # Overlapping intervals fail closed.
        overlapping = [
            {"start_minute": 5, "end_minute": 12},
            {"start_minute": 10, "end_minute": 20},
        ]
        with self.assertRaises(se.ValidationError):
            se.active_queue_entry_minute(overlapping, 11)

        # Non-int / bool triage_start_minute rejected.
        with self.assertRaises(se.ValidationError):
            se.active_queue_entry_minute(multi_spells, True)  # type: ignore[arg-type]

    def test_continuous_multi_reason_spell_and_wait_edge_cases(self):
        # Job j1 is overdue [11..19], then unconfirmed [20..29], then clears at 30.
        # Single contiguous spell [11..29]; triaged at m=22 gives wait = 22 - 11 = 11.
        doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "spell-transition",
                    "jobs": [{"id": "j1", "ready_minute": 0, "due_minute": 10}],
                    "handoffs": [
                        {
                            "job_id": "j1",
                            "completed_minute": 20,
                            "evidence_recorded": True,
                            "evidence_minute": 30,
                        }
                    ],
                }
            ],
        }
        rep = se.sweep_document(
            doc,
            shift_starts=[22, 35],
            shift_durations=[10],
            review_minutes=[10],
            policies=[rt.POLICY_AUDIT_QUEUE_ORDER],
            sla_max_wait=11,
        )
        cells = {c["shift_start"]: c for c in rep["scenarios"][0]["cells"]}
        # At shift_start=22: j1 triaged at 22 (entered at 11 -> wait=11, transient churn=1, untriaged=0).
        self.assertEqual(cells[22]["triaged_transient_churn_count"], 1)
        self.assertEqual(cells[22]["untriaged_persistent_count"], 0)
        self.assertEqual(cells[22]["max_triage_wait_minutes"], 11)
        self.assertIs(cells[22]["sla_satisfied"], True)
        # At shift_start=35: 0 jobs triaged and 0 persistent untriaged -> max_triage_wait_minutes == 0!
        self.assertEqual(cells[35]["total_triage_minutes"], 0)
        self.assertEqual(cells[35]["untriaged_persistent_count"], 0)
        self.assertEqual(cells[35]["organically_cleared_without_triage_count"], 1)
        self.assertEqual(cells[35]["max_triage_wait_minutes"], 0)
        self.assertIs(cells[35]["sla_satisfied"], True)

        # Verify minute-by-minute brute-force wait parity against unmodified audit.py.
        bf_errors = se.verify_wait_times_against_audit(
            doc,
            shift_start=22,
            shift_duration=10,
            review_minutes_per_item=10,
            policy=rt.POLICY_AUDIT_QUEUE_ORDER,
            horizon=rep["parameters"]["horizon_minute"],
        )
        self.assertEqual(bf_errors, [])

    def test_untriaged_persistent_forces_null_wait_and_false_sla(self):
        doc, raw, sha = _load_fixture("examples/multi-job-retrieval-handoffs.json")
        rep = se.sweep_document(
            doc,
            shift_starts=[15, 31],
            shift_durations=[20, 40],
            review_minutes=[10],
            policies=[rt.POLICY_AUDIT_QUEUE_ORDER],
            sla_max_wait=20,
            input_name="examples/multi-job-retrieval-handoffs.json",
            input_sha256=sha,
            input_bytes=len(raw),
        )
        cells = {
            (c["shift_start"], c["shift_duration"]): c
            for c in rep["scenarios"][0]["cells"]
        }
        # Partial shift [15, 35) leaves 2 persistent untriaged -> max_triage_wait=None, sla_satisfied=False.
        self.assertEqual(cells[(15, 20)]["untriaged_persistent_count"], 2)
        self.assertIsNone(cells[(15, 20)]["max_triage_wait_minutes"])
        self.assertIs(cells[(15, 20)]["sla_satisfied"], False)
        # Full shift [15, 55) clears all 4 with wait=14 <= 20 -> sla_satisfied=True.
        self.assertEqual(cells[(15, 40)]["untriaged_persistent_count"], 0)
        self.assertEqual(cells[(15, 40)]["max_triage_wait_minutes"], 14)
        self.assertIs(cells[(15, 40)]["sla_satisfied"], True)
        # Late shift [31, 71) clears all 4 with wait=30 > 20 -> sla_satisfied=False.
        self.assertEqual(cells[(31, 40)]["untriaged_persistent_count"], 0)
        self.assertEqual(cells[(31, 40)]["max_triage_wait_minutes"], 30)
        self.assertIs(cells[(31, 40)]["sla_satisfied"], False)

        frontier = rep["scenarios"][0]["frontiers"][0]
        self.assertEqual(
            frontier["min_shift_duration_for_zero_carryover_by_start"],
            {"15": 40, "31": 40},
        )
        self.assertEqual(
            frontier["min_shift_duration_for_sla_by_start"],
            {"15": 40, "31": None},
        )


class FrontiersDominanceAndGrahamTests(unittest.TestCase):
    def test_policy_divergence_on_handoffs_with_dependencies(self):
        doc, raw, sha = _load_fixture("handoffs-with-dependencies.json")
        rep = se.sweep_document(
            doc,
            shift_starts=[55],
            shift_durations=[20, 30],
            review_minutes=[10],
            sla_max_wait=20,
            input_name="handoffs-with-dependencies.json",
            input_sha256=sha,
            input_bytes=len(raw),
        )
        # Document-level divergence at dur=30 on max_triage_wait_minutes (20 vs 29)!
        doc_divs = rep["document"]["policy_dominance"]["policy_divergence_cells"]
        self.assertEqual(len(doc_divs), 1)
        div30 = doc_divs[0]
        self.assertEqual(div30["shift_start"], 55)
        self.assertEqual(div30["shift_duration"], 30)
        self.assertEqual(div30["diverging_metrics"], ["max_triage_wait_minutes"])
        self.assertEqual(
            div30["best_policies_by_metric"]["max_triage_wait_minutes"],
            [rt.POLICY_IRREVERSIBLE_FIRST, rt.POLICY_OLDEST_ENTRY_FIRST],
        )
        self.assertEqual(
            div30["metrics_by_policy"][rt.POLICY_AUDIT_QUEUE_ORDER]["max_triage_wait_minutes"],
            29,
        )
        self.assertEqual(
            div30["metrics_by_policy"][rt.POLICY_IRREVERSIBLE_FIRST]["max_triage_wait_minutes"],
            20,
        )

        # SLA frontier differs by policy at shift_start=55:
        doc_frontiers = {f["policy"]: f for f in rep["document"]["frontiers"]}
        self.assertEqual(
            doc_frontiers[rt.POLICY_IRREVERSIBLE_FIRST]["min_shift_duration_for_sla_by_start"],
            {"55": 30},
        )
        self.assertEqual(
            doc_frontiers[rt.POLICY_OLDEST_ENTRY_FIRST]["min_shift_duration_for_sla_by_start"],
            {"55": 30},
        )
        self.assertEqual(
            doc_frontiers[rt.POLICY_AUDIT_QUEUE_ORDER]["min_shift_duration_for_sla_by_start"],
            {"55": None},
        )
        self.assertEqual(
            doc_frontiers[rt.POLICY_ROOT_CAUSE_FIRST]["min_shift_duration_for_sla_by_start"],
            {"55": None},
        )

        # Per-scenario divergence on both construction-imagery and last-mile-delivery at dur=20 & dur=30.
        sc_map = {sc["scenario_id"]: sc for sc in rep["scenarios"]}
        ci_divs = sc_map["construction-imagery"]["policy_dominance"]["policy_divergence_cells"]
        lm_divs = sc_map["last-mile-delivery"]["policy_dominance"]["policy_divergence_cells"]
        self.assertEqual(len(ci_divs), 2)
        self.assertEqual(len(lm_divs), 2)
        self.assertEqual(
            ci_divs[0]["best_policies_by_metric"]["untriaged_persistent_count"],
            [rt.POLICY_IRREVERSIBLE_FIRST, rt.POLICY_OLDEST_ENTRY_FIRST],
        )
        self.assertEqual(
            lm_divs[0]["best_policies_by_metric"]["untriaged_persistent_count"],
            [rt.POLICY_AUDIT_QUEUE_ORDER, rt.POLICY_ROOT_CAUSE_FIRST],
        )

    def test_zero_churn_shift_start_and_duration_graham_anomaly_on_delayed_evidence(self):
        doc, raw, sha = _load_fixture("handoffs-with-delayed-evidence.json")
        rep = se.sweep_document(
            doc,
            shift_starts=[30, 42, 52],
            shift_durations=[10, 20],
            review_minutes=[10],
            receipt_deltas=[0, 10],
            policies=[rt.POLICY_AUDIT_QUEUE_ORDER],
            input_name="handoffs-with-delayed-evidence.json",
            input_sha256=sha,
            input_bytes=len(raw),
        )
        frontiers = {
            f["receipt_delta"]: f for f in rep["scenarios"][0]["frontiers"]
        }
        # At delta=0: start=30 has churn, start=42 achieves 0 carryover & 0 churn!
        self.assertEqual(frontiers[0]["earliest_zero_churn_shift_start"], 42)
        self.assertEqual(frontiers[0]["earliest_zero_churn_min_shift_duration"], 10)
        # Duration extension [30, 40) -> [30, 50) worsens BOTH churn (1->2) and max wait (2->5)!
        self.assertEqual(len(frontiers[0]["graham_anomalies"]), 1)
        anom = frontiers[0]["graham_anomalies"][0]
        self.assertEqual(anom["shift_start"], 30)
        self.assertEqual(anom["dur_small"], 10)
        self.assertEqual(anom["dur_large"], 20)
        self.assertEqual(
            anom["metrics_worsened"],
            ["max_triage_wait_minutes", "triaged_transient_churn_count"],
        )
        self.assertEqual(anom["values_at_dur_small"]["triaged_transient_churn_count"], 1)
        self.assertEqual(anom["values_at_dur_large"]["triaged_transient_churn_count"], 2)
        self.assertEqual(anom["values_at_dur_small"]["max_triage_wait_minutes"], 2)
        self.assertEqual(anom["values_at_dur_large"]["max_triage_wait_minutes"], 5)

        # At delta=10: receipt moves 42 -> 52, pushing earliest zero-churn start from 42 to 52!
        self.assertEqual(frontiers[10]["earliest_zero_churn_shift_start"], 52)
        self.assertEqual(frontiers[10]["earliest_zero_churn_min_shift_duration"], 10)

    def test_classical_graham_non_preemptive_anomaly_fixture(self):
        # Transient blip t1 active ONLY at minute 5 (due=1, comp=5, ev_min=6) alongside
        # persistent p1 (due=10) and p2 (due=20) queued at minute 0.
        # In shift [0, 12): R=6 triages p1 [0,6) + p2 [6,12) -> 0 untriaged, 0 churn, wait=6;
        # Faster reviewer R=5 triages p1 [0,5) then lands on transient t1 [5,10) -> 1 untriaged, 1 churn, wait=None!
        # Also extending [0, 5) -> [0, 10) at R=5 worsens churn (0 -> 1).
        doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "graham-classic",
                    "jobs": [
                        {"id": "t1", "ready_minute": 0, "due_minute": 1},
                        {"id": "p1", "ready_minute": 0, "due_minute": 10},
                        {"id": "p2", "ready_minute": 0, "due_minute": 20},
                    ],
                    "handoffs": [
                        {
                            "job_id": "t1",
                            "completed_minute": 5,
                            "evidence_recorded": True,
                            "evidence_minute": 6,
                        },
                        {"job_id": "p1", "completed_minute": 0, "evidence_recorded": False},
                        {"job_id": "p2", "completed_minute": 0, "evidence_recorded": False},
                    ],
                }
            ],
        }
        rep = se.sweep_document(
            doc,
            shift_starts=[0],
            shift_durations=[5, 10, 12],
            review_minutes=[5, 6],
            policies=[rt.POLICY_AUDIT_QUEUE_ORDER],
        )
        sc = rep["scenarios"][0]
        # Duration-extension anomaly at R=5: dur=5 -> dur=10 worsens churn (0 -> 1)!
        f_r5 = [f for f in sc["frontiers"] if f["review_minutes_per_item"] == 5][0]
        self.assertTrue(
            any(
                a["shift_start"] == 0
                and a["dur_small"] == 5
                and a["dur_large"] == 10
                and "triaged_transient_churn_count" in a["metrics_worsened"]
                for a in f_r5["graham_anomalies"]
            ),
            f_r5["graham_anomalies"],
        )
        # Faster-reviewer Graham anomaly at [0, 12): R=5 vs R=6 worsens ALL 3 metrics!
        rate_anoms = sc["review_rate_graham_anomalies"]
        matching = [
            a
            for a in rate_anoms
            if a["shift_start"] == 0
            and a["shift_duration"] == 12
            and a["review_minutes_small"] == 5
            and a["review_minutes_large"] == 6
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(
            matching[0]["metrics_worsened"],
            [
                "max_triage_wait_minutes",
                "triaged_transient_churn_count",
                "untriaged_persistent_count",
            ],
        )
        self.assertEqual(matching[0]["values_at_review_minutes_large"]["untriaged_persistent_count"], 0)
        self.assertEqual(matching[0]["values_at_review_minutes_small"]["untriaged_persistent_count"], 1)
        self.assertEqual(matching[0]["values_at_review_minutes_large"]["max_triage_wait_minutes"], 6)
        self.assertIsNone(matching[0]["values_at_review_minutes_small"]["max_triage_wait_minutes"])

    def test_handoffs_receipt_latency_exposes_three_metric_policy_dominance(self):
        # On handoffs.json at receipt_delta=+10, bw-009's receipt shifts 49->59.
        # At shift [58, 88) (dur=30, R=10), irreversible_first prioritizes overdue parcel-03
        # during [58, 68) while bw-009 clears organically at m=59, strictly dominating the
        # other 3 policies on ALL 3 metrics (untriaged 0 vs 1, churn 0 vs 1, wait 22 vs None)!
        doc, raw, sha = _load_fixture("handoffs.json")
        rep = se.sweep_document(
            doc,
            shift_starts=[58, 60],
            shift_durations=[30, 40],
            review_minutes=[10],
            receipt_deltas=[0, 10],
            sla_max_wait=25,
            input_name="handoffs.json",
            input_sha256=sha,
            input_bytes=len(raw),
        )
        divs = [
            d
            for d in rep["document"]["policy_dominance"]["policy_divergence_cells"]
            if d["receipt_delta"] == 10 and d["shift_start"] == 58 and d["shift_duration"] == 30
        ]
        self.assertEqual(len(divs), 1)
        d30 = divs[0]
        self.assertEqual(
            d30["diverging_metrics"],
            [
                "max_triage_wait_minutes",
                "triaged_transient_churn_count",
                "untriaged_persistent_count",
            ],
        )
        for metric in d30["diverging_metrics"]:
            self.assertEqual(
                d30["best_policies_by_metric"][metric], [rt.POLICY_IRREVERSIBLE_FIRST]
            )
        f_by_pol = {
            f["policy"]: f
            for f in rep["document"]["frontiers"]
            if f["receipt_delta"] == 10
        }
        self.assertEqual(f_by_pol[rt.POLICY_IRREVERSIBLE_FIRST]["earliest_zero_churn_shift_start"], 58)
        self.assertEqual(f_by_pol[rt.POLICY_AUDIT_QUEUE_ORDER]["earliest_zero_churn_shift_start"], 60)

    def test_zero_queue_document_and_max_minute_boundary_shifts(self):
        zero_q_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "all-clean",
                    "jobs": [{"id": "ok-1", "ready_minute": 0, "due_minute": 10}],
                    "handoffs": [
                        {"job_id": "ok-1", "completed_minute": 5, "evidence_recorded": True}
                    ],
                }
            ],
        }
        rep = se.sweep_document(
            zero_q_doc,
            shift_starts=[0, 10079],
            shift_durations=[1],
            review_minutes=[1],
            policies=[rt.POLICY_AUDIT_QUEUE_ORDER],
            sla_max_wait=0,
        )
        for cell in rep["document"]["cells"]:
            self.assertEqual(cell["ever_queued_job_count"], 0)
            self.assertEqual(cell["never_queued_job_count"], 1)
            self.assertEqual(cell["max_triage_wait_minutes"], 0)
            self.assertIs(cell["sla_satisfied"], True)
            self.assertEqual(cell["shift_utilization_ratio"], 0.0)
            self.assertEqual(cell["audit_py_auto_cleared_count"], 0)
        # Full-span shift [0, 10080) is accepted cleanly.
        rep_full = se.sweep_document(
            zero_q_doc,
            shift_starts=[0],
            shift_durations=[10080],
            review_minutes=[10],
            policies=[rt.POLICY_AUDIT_QUEUE_ORDER],
        )
        self.assertEqual(rep_full["parameters"]["horizon_minute"], 10080)
        self.assertEqual(rep_full["document"]["cells"][0]["shift_end"], 10080)


class ValidationBudgetAndReceiptTests(unittest.TestCase):
    def test_receipt_delta_above_max_minute_fails_closed_and_unconfirmed_not_fabricated(self):
        near_max_confirmed = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "near-max",
                    "jobs": [{"id": "j1", "ready_minute": 0, "due_minute": 10080}],
                    "handoffs": [
                        {
                            "job_id": "j1",
                            "completed_minute": 10075,
                            "evidence_recorded": True,
                        }
                    ],
                }
            ],
        }
        original_snapshot = json.dumps(near_max_confirmed, sort_keys=True)
        with self.assertRaises(se.ValidationError):
            se.sweep_document(
                near_max_confirmed,
                shift_starts=[0],
                shift_durations=[10],
                review_minutes=[10],
                receipt_deltas=[0, 10],
                policies=[rt.POLICY_AUDIT_QUEUE_ORDER],
            )
        # Input doc must not be mutated.
        self.assertEqual(json.dumps(near_max_confirmed, sort_keys=True), original_snapshot)

        # Unconfirmed job at minute 10075 must NOT be shifted or fabricated when receipt_delta=10!
        near_max_unconfirmed = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "unconf-near-max",
                    "jobs": [{"id": "j1", "ready_minute": 0, "due_minute": 10080}],
                    "handoffs": [
                        {
                            "job_id": "j1",
                            "completed_minute": 10075,
                            "evidence_recorded": False,
                        }
                    ],
                }
            ],
        }
        rep = se.sweep_document(
            near_max_unconfirmed,
            shift_starts=[10070],
            shift_durations=[10],
            review_minutes=[5],
            receipt_deltas=[0, 10],
            policies=[rt.POLICY_AUDIT_QUEUE_ORDER],
        )
        cells = {c["receipt_delta"]: c for c in rep["scenarios"][0]["cells"]}
        self.assertEqual(cells[0]["triaged_persistent_count"], 1)
        self.assertEqual(cells[10]["triaged_persistent_count"], 1)
        self.assertEqual(cells[10]["audit_py_auto_cleared_count"], 0)

    def test_grid_cell_budget_512_allowed_and_513_fails_closed(self):
        tiny_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "tiny",
                    "jobs": [{"id": "j1", "ready_minute": 0, "due_minute": 10}],
                    "handoffs": [
                        {"job_id": "j1", "completed_minute": 5, "evidence_recorded": False}
                    ],
                }
            ],
        }
        # 513 cells (1 * 1 * 513 * 1 * 1) fails closed before running!
        with self.assertRaises(se.UsageError):
            se.sweep_document(
                tiny_doc,
                shift_starts=list(range(513)),
                shift_durations=[10],
                review_minutes=[10],
                receipt_deltas=[0],
                policies=[rt.POLICY_AUDIT_QUEUE_ORDER],
            )
        # Exactly 512 cells (1 * 1 * 16 * 8 * 4) succeeds!
        rep_512 = se.sweep_document(
            tiny_doc,
            shift_starts=list(range(10, 26)),
            shift_durations=[5, 6, 7, 8, 9, 10, 11, 12],
            review_minutes=[5],
            receipt_deltas=[0],
            policies=list(rt.POLICIES),
        )
        self.assertEqual(rep_512["parameters"]["grid_cell_count"], 512)
        self.assertEqual(rep_512["summary"]["grid_cell_count"], 512)

    def test_strict_parameter_validation_rejects_bools_bounds_and_duplicates(self):
        doc, _, _ = _load_fixture("handoffs-with-delayed-evidence.json")
        bad_kwargs_list = [
            {"shift_starts": [True], "shift_durations": [10], "review_minutes": [10]},
            {"shift_starts": [-1], "shift_durations": [10], "review_minutes": [10]},
            {"shift_starts": [10081], "shift_durations": [10], "review_minutes": [10]},
            {"shift_starts": [10, 10], "shift_durations": [10], "review_minutes": [10]},
            {"shift_starts": [], "shift_durations": [10], "review_minutes": [10]},
            {"shift_starts": [10], "shift_durations": [0], "review_minutes": [10]},
            {"shift_starts": [10], "shift_durations": [True], "review_minutes": [10]},
            {"shift_starts": [10], "shift_durations": [10, 10], "review_minutes": [10]},
            {"shift_starts": [10080], "shift_durations": [1], "review_minutes": [10]},
            {"shift_starts": [10000], "shift_durations": [81], "review_minutes": [10]},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [0]},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [121]},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [True]},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [10, 10]},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [10], "receipt_deltas": [-1]},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [10], "receipt_deltas": [0, 0]},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [10], "sla_max_wait": True},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [10], "sla_max_wait": -1},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [10], "sla_max_wait": 10081},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [10], "policies": ["unknown"]},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [10], "policies": []},
            {
                "shift_starts": [10],
                "shift_durations": [10],
                "review_minutes": [10],
                "policies": [rt.POLICY_AUDIT_QUEUE_ORDER, rt.POLICY_AUDIT_QUEUE_ORDER],
            },
            {"shift_starts": [50], "shift_durations": [20], "review_minutes": [10], "horizon": 60},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [10], "horizon": True},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [10], "input_name": "/etc/passwd"},
            {"shift_starts": [10], "shift_durations": [10], "review_minutes": [10], "input_name": "../a.json"},
        ]
        for idx, kw in enumerate(bad_kwargs_list):
            with self.subTest(case=idx, kw=kw):
                with self.assertRaises(se.UsageError):
                    se.sweep_document(doc, **kw)


class Settlement007EnvelopeTests(unittest.TestCase):
    def test_settlement_007_72h_envelope_parity_and_min_daily_capacities(self):
        handoffs_doc, _, _ = _load_fixture("handoffs.json")
        s007_doc, _, _ = _load_fixture(
            "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json"
        )
        env = se.evaluate_settlement_007_envelope(handoffs_doc, s007_doc)
        bp = env["baseline_parity"]
        self.assertIs(bp["parity_verified"], True)
        self.assertEqual(bp["day1_review_minutes"], 30)
        self.assertEqual(bp["day1_carryover_out"], 0)
        self.assertEqual(bp["day2_review_minutes"], 10)
        self.assertEqual(bp["day2_carryover_out"], 2)
        self.assertEqual(bp["day3_morning_review_minutes"], 20)
        self.assertEqual(bp["day3_morning_carryover_out"], 0)
        self.assertEqual(bp["day3_evening_review_minutes"], 30)
        self.assertEqual(bp["day3_review_minutes"], 50)
        self.assertEqual(bp["day3_carryover_out"], 0)
        self.assertEqual(bp["total_review_minutes_72h"], 90)
        self.assertEqual(bp["audit_py_auto_cleared_count"], 0)
        self.assertEqual(bp["storm_overlap_minutes"], 0)
        self.assertEqual(bp["max_triage_wait_minutes"], 1184)

        # Check exact minimum uniform per-day capacity eliminating Day-2 & Day-3 carryover!
        expected_min_cap = {5: 30, 10: 30, 15: 50, 20: 60}
        by_rate_pol = {
            (f["review_minutes_per_item"], f["policy"]): f
            for f in env["frontiers"]
        }
        for rate, exp_cap in expected_min_cap.items():
            for pol in rt.POLICIES:
                f = by_rate_pol[(rate, pol)]
                self.assertEqual(
                    f["min_daily_capacity_for_zero_day2_and_day3_carryover"],
                    exp_cap,
                    f"rate={rate} pol={pol}",
                )
        # At R=10, uniform C=30 slashes max_triage_wait_minutes from 1184 -> 444!
        self.assertEqual(
            by_rate_pol[(10, rt.POLICY_AUDIT_QUEUE_ORDER)][
                "max_triage_wait_at_min_zero_carryover_capacity"
            ],
            444,
        )
        # Every swept cell has 0 storm overlap and 0 auto-clear.
        self.assertEqual(len(env["cells"]), 96)
        self.assertTrue(all(c["storm_overlap_minutes"] == 0 for c in env["cells"]))
        self.assertTrue(all(c["audit_py_auto_cleared_count"] == 0 for c in env["cells"]))


class CliHygienePreflightAndCheckTests(unittest.TestCase):
    def test_cli_sweep_roundtrip_expect_sha256_and_byte_caps(self):
        _, _, sha = _load_fixture("handoffs-with-delayed-evidence.json")
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            out = tmp / "envelope.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "staffing_envelope.py",
                    "sweep",
                    "handoffs-with-delayed-evidence.json",
                    "--shift-starts",
                    "30,42",
                    "--shift-durations",
                    "10,20",
                    "--review-minutes",
                    "10",
                    "--receipt-deltas",
                    "0,10",
                    "--sla-max-wait",
                    "10",
                    "--policies",
                    "audit_queue_order",
                    "--expect-sha256",
                    sha,
                    "--out",
                    str(out),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(out.read_text(encoding="utf-8"), proc.stdout)
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["schema"], se.SCHEMA_ENVELOPE)
            self.assertEqual(parsed["authorizes"], [])
            self.assertEqual(parsed["bg_gates_status"], "BG-001..015 UNRESOLVED")
            self.assertIsNone(cli_hygiene.find_host_path_leak(proc.stdout))

            # SHA-256 mismatch exits 1 with VALIDATION_ERROR.
            proc_bad_sha = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "staffing_envelope.py",
                    "sweep",
                    "handoffs-with-delayed-evidence.json",
                    "--shift-starts",
                    "30",
                    "--shift-durations",
                    "10",
                    "--review-minutes",
                    "10",
                    "--expect-sha256",
                    "0" * 64,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad_sha.returncode, 1)
            self.assertIn("VALIDATION_ERROR", proc_bad_sha.stderr)

            # --max-output-bytes enforced uniformly on BOTH stdout and --out!
            out_capped = tmp / "capped.json"
            proc_cap = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "staffing_envelope.py",
                    "sweep",
                    "handoffs-with-delayed-evidence.json",
                    "--shift-starts",
                    "30",
                    "--shift-durations",
                    "10",
                    "--review-minutes",
                    "10",
                    "--max-output-bytes",
                    "100",
                    "--out",
                    str(out_capped),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_cap.returncode, 2)
            self.assertEqual(proc_cap.stdout, "")
            self.assertIn("REPORT_WRITE_FAILED", proc_cap.stderr)
            self.assertFalse(out_capped.exists())

            proc_cap_stdout = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "staffing_envelope.py",
                    "sweep",
                    "handoffs-with-delayed-evidence.json",
                    "--shift-starts",
                    "30",
                    "--shift-durations",
                    "10",
                    "--review-minutes",
                    "10",
                    "--max-output-bytes",
                    "100",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_cap_stdout.returncode, 2)
            self.assertEqual(proc_cap_stdout.stdout, "")
            self.assertIn("REPORT_WRITE_FAILED", proc_cap_stdout.stderr)

    def test_early_out_preflight_rejects_fifo_symlink_slash_dot_and_existing_before_work(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            existing = tmp / "exists.json"
            existing.write_text("{}\n", encoding="utf-8")
            sym = tmp / "sym.json"
            os.symlink(tmp / "target.json", sym)
            fifo = tmp / "pipe.json"
            os.mkfifo(fifo)

            bad_sweep_outs = [
                str(existing),
                str(sym),
                str(fifo),
                f"{tmp / 'dir_slash'}/",
                f"{tmp / 'dir_dot'}/.",
            ]
            for bad_out in bad_sweep_outs:
                with self.subTest(sweep_bad_out=bad_out):
                    err_buf: list[str] = []
                    with mock.patch(
                        "staffing_envelope.sweep_document",
                        side_effect=AssertionError("should not sweep on bad --out"),
                    ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                        rc = se.main(
                            [
                                "sweep",
                                str(ROOT / "handoffs-with-delayed-evidence.json"),
                                "--shift-starts",
                                "30",
                                "--shift-durations",
                                "10",
                                "--review-minutes",
                                "10",
                                "--out",
                                bad_out,
                            ]
                        )
                    self.assertEqual(rc, 2)
                    stderr_text = "".join(err_buf)
                    self.assertIn("REPORT_WRITE_FAILED", stderr_text)
                    self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_text))

            bad_check_outs = [
                str(sym),
                str(fifo),
                f"{tmp / 'chk_slash'}/",
                f"{tmp / 'chk_dot'}/.",
            ]
            for bad_out in bad_check_outs:
                with self.subTest(check_bad_out=bad_out):
                    err_buf = []
                    with mock.patch(
                        "staffing_envelope.evaluate_check",
                        side_effect=AssertionError("should not evaluate_check on bad --out"),
                    ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                        rc = se.main(["check", "--out", bad_out])
                    self.assertEqual(rc, 2)
                    stderr_text = "".join(err_buf)
                    self.assertIn("REPORT_WRITE_FAILED", stderr_text)
                    self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_text))

    def test_host_path_redaction_on_cli_errors_and_check_repo_root(self):
        for bad_root in (
            str(ROOT / "nonexistent-root"),
            "/" + "home/alice/repo",
            "/" + "Users/bob/repo",
            "C:\\" + "Users\\alice\\repo",
            "/" + "home/alice\x00/repo",
        ):
            with self.subTest(bad_root=bad_root):
                err_buf: list[str] = []
                with mock.patch("sys.stderr.write", side_effect=err_buf.append):
                    rc = se.main(["check", "--repo-root", bad_root])
                stderr_text = "".join(err_buf)
                self.assertEqual(rc, 2)
                self.assertIn("USAGE_ERROR", stderr_text)
                self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_text), stderr_text)
                self.assertNotIn("alice", stderr_text)
                self.assertNotIn("bob", stderr_text)

        # Check stdout byte cap enforcement on check --json.
        fake_check = {"valid": True, "unsafe_io": False, "summary": {}, "errors": []}
        out_buf: list[str] = []
        err_buf = []
        with mock.patch("staffing_envelope.evaluate_check", return_value=fake_check), mock.patch(
            "staffing_envelope.MAX_CHECK_OUTPUT_BYTES", 10
        ), mock.patch("sys.stdout.write", side_effect=out_buf.append), mock.patch(
            "sys.stderr.write", side_effect=err_buf.append
        ):
            rc = se.main(["check", "--json"])
        self.assertEqual(rc, 2)
        self.assertEqual("".join(out_buf), "")
        self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))

        # TOCTOU UsageError inside evaluate_check is caught and host-path redacted.
        toctou_buf: list[str] = []
        with mock.patch(
            "staffing_envelope.evaluate_check",
            side_effect=se.UsageError(
                "--repo-root has a symlinked parent component: " + "/" + "home/alice"
            ),
        ), mock.patch("sys.stderr.write", side_effect=toctou_buf.append):
            rc_toctou = se.main(["check"])
        toctou_stderr = "".join(toctou_buf)
        self.assertEqual(rc_toctou, 2)
        self.assertIn("USAGE_ERROR", toctou_stderr)
        self.assertIsNone(cli_hygiene.find_host_path_leak(toctou_stderr), toctou_stderr)
        self.assertNotIn("alice", toctou_stderr)

        # CLI bad CSV tokens and out-of-range integer options fail closed with exit 2.
        bad_cli_argvs = [
            ["sweep", "handoffs.json", "--shift-starts", "", "--shift-durations", "10", "--review-minutes", "10"],
            ["sweep", "handoffs.json", "--shift-starts", "10,,20", "--shift-durations", "10", "--review-minutes", "10"],
            ["sweep", "handoffs.json", "--shift-starts", "-5", "--shift-durations", "10", "--review-minutes", "10"],
            ["sweep", "handoffs.json", "--shift-starts", "010", "--shift-durations", "10", "--review-minutes", "10"],
            ["sweep", "handoffs.json", "--shift-starts", "10,10", "--shift-durations", "10", "--review-minutes", "10"],
            ["sweep", "handoffs.json", "--shift-starts", "10", "--shift-durations", "10", "--review-minutes", "10", "--policies", ""],
            ["sweep", "handoffs.json", "--shift-starts", "10", "--shift-durations", "10", "--review-minutes", "10", "--policies", "unknown"],
            ["sweep", "handoffs.json", "--shift-starts", "10", "--shift-durations", "10", "--review-minutes", "10", "--max-output-bytes", "0"],
            ["sweep", "handoffs.json", "--shift-starts", "10", "--shift-durations", "10", "--review-minutes", "10", "--sla-max-wait", "-1"],
            ["sweep", "handoffs.json", "--shift-starts", "10", "--shift-durations", "10", "--review-minutes", "10", "--horizon", "10081"],
        ]
        for argv in bad_cli_argvs:
            with self.subTest(bad_argv=argv):
                eb: list[str] = []
                with mock.patch("sys.stderr.write", side_effect=eb.append):
                    rc_bad = se.main(argv)
                self.assertEqual(rc_bad, 2)
                self.assertIn("USAGE_ERROR", "".join(eb))

    def test_check_command_passes_deterministically_and_catches_pin_drift(self):
        first = se.evaluate_check(ROOT)
        second = se.evaluate_check(ROOT)
        self.assertEqual(
            cli_hygiene.canonical_json_bytes(first),
            cli_hygiene.canonical_json_bytes(second),
        )
        self.assertIs(first["valid"], True, first["errors"])
        self.assertIs(first["unsafe_io"], False)
        self.assertEqual(first["schema"], se.SCHEMA_CHECK)
        self.assertEqual(first["error_count"], 0)
        self.assertEqual(
            first["checks"],
            {k: se.CHECK_PASS for k in se.CHECK_KEYS},
        )
        for flag, expected in cli_hygiene.FAIL_CLOSED_FLAGS.items():
            self.assertIs(first[flag], expected)
        serialized = cli_hygiene.canonical_json_bytes(first).decode("utf-8")
        self.assertIsNone(cli_hygiene.find_host_path_leak(serialized))
        self.assertNotIn(str(ROOT), serialized)

        # CLI check summary line & --json --out roundtrip.
        proc = subprocess.run(
            [sys.executable, "-B", "staffing_envelope.py", "check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            proc.stdout.strip(),
            "OK: staffing-envelope check | pins=7/7 | fixtures=4/4 | s007_envelope=pass | frontiers=pass",
        )

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            out = tmp / "nested" / "check.json"
            proc_json = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "staffing_envelope.py",
                    "check",
                    "--json",
                    "--out",
                    str(out),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
            self.assertEqual(out.read_text(encoding="utf-8"), proc_json.stdout)
            self.assertEqual(list(out.parent.glob("*.tmp")), [])

            # Tampered pinned fixture fails closed with exit 1.
            isolated = _copy_pins_for_check(tmp)
            (isolated / "handoffs-with-delayed-evidence.json").write_text(
                (isolated / "handoffs-with-delayed-evidence.json").read_text(encoding="utf-8")
                + " ",
                encoding="utf-8",
            )
            proc_drift = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "staffing_envelope.py",
                    "check",
                    "--repo-root",
                    str(isolated),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_drift.returncode, 1)
            self.assertIn("FAIL:", proc_drift.stderr)


class RandomizedDifferentialFuzzTests(unittest.TestCase):
    def test_randomized_differential_parity_with_review_triage_and_audit(self):
        rng = random.Random(20261214)
        for trial in range(12):
            num_scenarios = rng.randint(1, 2)
            scenarios = []
            for s_idx in range(num_scenarios):
                num_jobs = rng.randint(2, 5)
                jobs = []
                handoffs = []
                for j_idx in range(num_jobs):
                    ready = rng.randint(0, 10)
                    due = rng.randint(ready, 25)
                    job = {"id": f"j{s_idx}-{j_idx}", "ready_minute": ready, "due_minute": due}
                    if j_idx > 0 and rng.random() < 0.55:
                        deps = [f"j{s_idx}-{k}" for k in range(j_idx) if rng.random() < 0.5]
                        if deps:
                            job["depends_on"] = deps
                    jobs.append(job)
                    if rng.random() < 0.85:
                        comp = rng.randint(ready, 32)
                        ev = rng.random() < 0.65
                        rec = {
                            "job_id": f"j{s_idx}-{j_idx}",
                            "completed_minute": comp,
                            "evidence_recorded": ev,
                        }
                        if ev and rng.random() < 0.65:
                            rec["evidence_minute"] = rng.randint(comp, 42)
                        handoffs.append(rec)
                scenarios.append({"id": f"sc-{s_idx}", "jobs": jobs, "handoffs": handoffs})
            doc = {"schema": audit.SCHEMA_ID, "scenarios": scenarios}

            starts = sorted(rng.sample(range(5, 45), 2))
            durs = sorted(rng.sample([5, 10, 15, 20, 25], 2))
            rates = sorted(rng.sample([5, 8, 10], 2))
            deltas = [0, 5] if trial % 2 == 0 else [0]
            sla = rng.choice([None, 10, 20])
            rep = se.sweep_document(
                doc,
                shift_starts=starts,
                shift_durations=durs,
                review_minutes=rates,
                receipt_deltas=deltas,
                sla_max_wait=sla,
                policies=list(rt.POLICIES),
            )
            horizon = rep["parameters"]["horizon_minute"]
            self.assertEqual(rep["summary"]["audit_py_auto_cleared_total"], 0)
            self.assertIs(rep["invariants"]["all_cells_four_way_job_conservation_exact"], True)

            # Spot-check every cell at delta=0 directly against review_triage + minute-by-minute audit.py.
            bf_queues_by_min = {
                t: {
                    r["scenario"]: set(r["review_queue"])
                    for r in audit.audit_document(doc, as_of=t)
                }
                for t in range(0, horizon + 1)
            }
            doc_cells = {
                (
                    c["receipt_delta"],
                    c["review_minutes_per_item"],
                    c["shift_start"],
                    c["shift_duration"],
                    c["policy"],
                ): c
                for c in rep["document"]["cells"]
            }
            for rate in rates:
                for start in starts:
                    for dur in durs:
                        for pol in rt.POLICIES:
                            direct = rt.simulate_review_triage(
                                doc,
                                shifts=[("shift-01", start, start + dur)],
                                review_minutes_per_item=rate,
                                policy=pol,
                                horizon=horizon,
                                include_policy_comparison=False,
                            )
                            cell = doc_cells[(0, rate, start, dur, pol)]
                            self.assertEqual(
                                cell["untriaged_persistent_count"],
                                direct["summary"]["untriaged_persistent_count"],
                            )
                            self.assertEqual(
                                cell["triaged_persistent_count"],
                                direct["summary"]["triaged_persistent_count"],
                            )
                            self.assertEqual(
                                cell["triaged_transient_churn_count"],
                                direct["summary"]["triaged_transient_churn_count"],
                            )
                            self.assertEqual(
                                cell["organically_cleared_without_triage_count"],
                                direct["summary"]["organically_cleared_without_triage_count"],
                            )
                            self.assertEqual(
                                cell["total_triage_minutes"],
                                direct["summary"]["total_triage_minutes"],
                            )
                            # Recompute exact max_triage_wait_minutes from minute-by-minute audit.py.
                            if direct["summary"]["untriaged_persistent_count"] > 0:
                                exp_wait = None
                            elif not direct["triage_schedule"]:
                                exp_wait = 0
                            else:
                                waits = []
                                for slot in direct["triage_schedule"]:
                                    t_s = slot["triage_start_minute"]
                                    sc_id = slot["scenario_id"]
                                    jid = slot["job_id"]
                                    self.assertIn(jid, bf_queues_by_min[t_s][sc_id])
                                    entry = t_s
                                    while entry > 0 and jid in bf_queues_by_min[entry - 1][sc_id]:
                                        entry -= 1
                                    waits.append(t_s - entry)
                                exp_wait = max(waits)
                            self.assertEqual(cell["max_triage_wait_minutes"], exp_wait)
                            if sla is None:
                                self.assertIsNone(cell["sla_satisfied"])
                            else:
                                self.assertEqual(
                                    cell["sla_satisfied"],
                                    (
                                        cell["untriaged_persistent_count"] == 0
                                        and exp_wait is not None
                                        and exp_wait <= sla
                                    ),
                                )


if __name__ == "__main__":
    unittest.main()

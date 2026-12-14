import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import audit
import queue_lifecycle as ql
import review_decision
import review_triage as rt
import settlement_007_dispatch_audit as s007_audit

ROOT = Path(__file__).resolve().parent.parent
HOST_MARKER = "/" + "workspace/"


def _copy_repo_for_isolation(dest: Path) -> Path:
    """Copy the repository without .git or __pycache__ into an isolated temp directory."""
    target = dest / "repo"

    def ignore_dirs(_src, names):
        return [n for n in names if n in (".git", "__pycache__")]

    shutil.copytree(ROOT, target, symlinks=False, ignore=ignore_dirs)
    return target


def _load_fixture(rel_path: str) -> tuple:
    raw = (ROOT / rel_path).read_bytes()
    return json.loads(raw.decode("utf-8")), raw, hashlib.sha256(raw).hexdigest()


class ShiftParsingAndValidationTests(unittest.TestCase):
    def test_parse_shift_spec_valid_and_invalid(self):
        self.assertEqual(rt.parse_shift_spec("10:30", default_index=1), ("shift-01", 10, 30))
        self.assertEqual(rt.parse_shift_spec("d1-eve=1170:1200", default_index=2), ("d1-eve", 1170, 1200))
        self.assertEqual(rt.parse_shift_spec("0:10080", default_index=3), ("shift-03", 0, 10080))

        for bad in (
            "",
            "10",
            "10:20:30",
            "20:20",
            "30:20",
            "-1:10",
            "0:10081",
            "+10:20",
            "10.0:20",
            " 10:20",
            "10:20 ",
            "bad label=10:20",
            "/workspace/x=10:20",
            "=10:20",
            "a" * 41 + "=10:20",
            "00:10",
            "01:10",
            "\u0661\u0660:20",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(rt.UsageError):
                    rt.parse_shift_spec(bad, default_index=1)

    def test_normalize_shifts_adjacent_allowed_and_overlaps_or_duplicates_rejected(self):
        # Unsorted adjacent shifts are normalized in chronological order.
        norm = rt.normalize_shifts([("s2", 20, 35), ("s1", 10, 20)])
        self.assertEqual(
            norm,
            [
                {"duration_minutes": 10, "end_minute": 20, "label": "s1", "shift_index": 0, "start_minute": 10},
                {"duration_minutes": 15, "end_minute": 35, "label": "s2", "shift_index": 1, "start_minute": 20},
            ],
        )

        # Overlapping shifts fail closed.
        with self.assertRaises(rt.UsageError):
            rt.normalize_shifts([("s1", 10, 25), ("s2", 24, 40)])

        # Duplicate shift labels fail closed.
        with self.assertRaises(rt.UsageError):
            rt.normalize_shifts([("dup", 10, 20), ("dup", 30, 40)])

        # Too many shifts fail closed.
        too_many = [(f"s{i}", i * 2, i * 2 + 1) for i in range(rt.MAX_SHIFTS + 1)]
        with self.assertRaises(rt.UsageError):
            rt.normalize_shifts(too_many)

        # Boolean bounds rejected.
        with self.assertRaises(rt.UsageError):
            rt.normalize_shifts([("s1", False, True)])  # type: ignore[list-item]


class ReviewTriageSimulationTests(unittest.TestCase):
    def test_dependencies_tight_shift_diverges_across_all_four_causal_policies(self):
        doc, raw, sha = _load_fixture("handoffs-with-dependencies.json")

        results = {}
        for pol in rt.POLICIES:
            sim = rt.simulate_review_triage(
                doc,
                shifts=[("tight", 55, 75)],
                review_minutes_per_item=10,
                policy=pol,
                include_policy_comparison=(pol == rt.POLICY_AUDIT_QUEUE_ORDER),
                input_name="handoffs-with-dependencies.json",
                input_sha256=sha,
                input_bytes=len(raw),
            )
            results[pol] = sim
            s = sim["summary"]
            self.assertEqual(s["ever_queued_job_count"], 4)
            self.assertEqual(s["triaged_persistent_count"], 2)
            self.assertEqual(s["triaged_transient_churn_count"], 0)
            self.assertEqual(s["untriaged_persistent_count"], 1)
            self.assertEqual(s["organically_cleared_without_triage_count"], 1)
            self.assertEqual(s["audit_auto_cleared_count"], 0)
            self.assertEqual(s["total_triage_minutes"], 20)
            self.assertEqual(s["idle_shift_minutes"], 0)
            self.assertEqual(s["shift_utilization_pct"], 100.0)
            self.assertEqual(s["peak_active_untriaged_depth"], 3)

        # Policy orders diverge meaningfully at minute 55:
        self.assertEqual(
            [s["job_id"] for s in results[rt.POLICY_AUDIT_QUEUE_ORDER]["triage_schedule"]],
            ["parcel-02", "parcel-03"],
        )
        self.assertEqual(
            results[rt.POLICY_AUDIT_QUEUE_ORDER]["summary"]["irreversible_untriaged_count"], 1
        )
        self.assertEqual(
            [s["job_id"] for s in results[rt.POLICY_IRREVERSIBLE_FIRST]["triage_schedule"]],
            ["bw-016-restoration-photos", "parcel-02"],
        )
        self.assertEqual(
            results[rt.POLICY_IRREVERSIBLE_FIRST]["summary"]["irreversible_triaged_count"], 1
        )
        self.assertEqual(
            results[rt.POLICY_IRREVERSIBLE_FIRST]["summary"]["irreversible_untriaged_count"], 0
        )
        self.assertEqual(
            [s["job_id"] for s in results[rt.POLICY_OLDEST_ENTRY_FIRST]["triage_schedule"]],
            ["parcel-02", "bw-016-restoration-photos"],
        )
        self.assertEqual(
            [s["job_id"] for s in results[rt.POLICY_ROOT_CAUSE_FIRST]["triage_schedule"]],
            ["parcel-02", "parcel-03"],
        )
        # Verify policy_comparison matches individual runs exactly.
        pc = results[rt.POLICY_AUDIT_QUEUE_ORDER]["policy_comparison"]
        for pol in rt.POLICIES:
            self.assertEqual(
                pc[pol]["triage_order"],
                [f"{s['scenario_id']}/{s['job_id']}" for s in results[pol]["triage_schedule"]],
            )

        # Cross-verify against frozen review_decision.py: simulated acknowledgement never auto-clears.
        for slot in results[rt.POLICY_IRREVERSIBLE_FIRST]["triage_schedule"]:
            rd = review_decision.build_review_decision(
                doc,
                queue_sha256=sha,
                job_id=slot["job_id"],
                decision="acknowledged_in_simulation",
                as_of=int(slot["triage_start_minute"]),
            )
            self.assertEqual(rd["status"], slot["audit_status_at_triage"])
            self.assertIs(rd["in_review_queue"], True)
            self.assertIs(rd["resolves_human_gate"], False)
            self.assertIs(rd["human_review_still_required"], True)
            self.assertIs(rd["physical_operation_authorized"], False)

    def test_avoidable_transient_churn_and_mid_triage_organic_clearance(self):
        doc, raw, sha = _load_fixture("handoffs-with-delayed-evidence.json")

        # Early shift [30, 50) triages both transient items before m=42 receipt -> 20 min churn.
        early = rt.simulate_review_triage(
            doc,
            shifts=[("early", 30, 50)],
            review_minutes_per_item=10,
            policy=rt.POLICY_AUDIT_QUEUE_ORDER,
            input_name="handoffs-with-delayed-evidence.json",
            input_sha256=sha,
            input_bytes=len(raw),
        )
        self.assertEqual(early["summary"]["triaged_persistent_count"], 0)
        self.assertEqual(early["summary"]["triaged_transient_churn_count"], 2)
        self.assertEqual(early["summary"]["untriaged_persistent_count"], 0)
        self.assertEqual(early["summary"]["organically_cleared_without_triage_count"], 0)
        self.assertEqual(early["summary"]["total_triage_minutes"], 20)
        # Second slot [40, 50) sees organic clearance at m=42 mid-triage!
        self.assertIs(early["triage_schedule"][0]["cleared_organically_during_triage"], False)
        self.assertIs(early["triage_schedule"][1]["cleared_organically_during_triage"], True)
        self.assertIs(early["triage_schedule"][1]["audit_in_review_queue_at_horizon"], False)

        # Post-receipt shift [45, 75) costs 0 crew S3 minutes.
        post = rt.simulate_review_triage(
            doc,
            shifts=[("post", 45, 75)],
            review_minutes_per_item=10,
            policy=rt.POLICY_AUDIT_QUEUE_ORDER,
            input_name="handoffs-with-delayed-evidence.json",
            input_sha256=sha,
            input_bytes=len(raw),
        )
        self.assertEqual(post["summary"]["total_triaged_items"], 0)
        self.assertEqual(post["summary"]["total_triage_minutes"], 0)
        self.assertEqual(post["summary"]["idle_shift_minutes"], 30)
        self.assertEqual(post["summary"]["shift_utilization_pct"], 0.0)
        self.assertIsNone(post["summary"]["mean_wait_minutes"])
        self.assertIsNone(post["summary"]["max_wait_minutes"])
        self.assertEqual(post["summary"]["organically_cleared_without_triage_count"], 2)

    def test_idle_wait_inside_shift_short_shift_zero_capacity_and_boundary_horizons(self):
        # Single job enters at m=15, persistent.
        doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "idle-test",
                    "jobs": [{"id": "j1", "ready_minute": 0, "due_minute": 30}],
                    "handoffs": [
                        {"job_id": "j1", "completed_minute": 15, "evidence_recorded": False}
                    ],
                }
            ],
        }
        # Shift [0, 60): reviewer waits idle [0, 15), triages j1 during [15, 25), idle [25, 60).
        sim = rt.simulate_review_triage(doc, shifts=[("wide", 0, 60)], review_minutes_per_item=10)
        self.assertEqual(len(sim["triage_schedule"]), 1)
        slot = sim["triage_schedule"][0]
        self.assertEqual(slot["triage_start_minute"], 15)
        self.assertEqual(slot["triage_end_minute"], 25)
        self.assertEqual(slot["wait_minutes"], 0)
        self.assertEqual(sim["summary"]["idle_shift_minutes"], 50)
        self.assertEqual(sim["summary"]["peak_active_untriaged_depth"], 1)

        # Shift shorter than review_minutes_per_item -> 0 triaged, all idle.
        short = rt.simulate_review_triage(doc, shifts=[("short", 15, 20)], review_minutes_per_item=10)
        self.assertEqual(short["summary"]["total_triaged_items"], 0)
        self.assertEqual(short["summary"]["idle_shift_minutes"], 5)
        self.assertEqual(short["summary"]["untriaged_persistent_count"], 1)

        # Zero capacity -> 0 shift minutes, 1 untriaged persistent.
        zero = rt.simulate_review_triage(doc, shifts=[], review_minutes_per_item=10)
        self.assertEqual(zero["summary"]["total_shift_capacity_minutes"], 0)
        self.assertEqual(zero["summary"]["untriaged_persistent_count"], 1)
        self.assertEqual(zero["summary"]["shift_utilization_pct"], 0.0)

        # Shift ending strictly after explicit horizon fails closed with UsageError.
        with self.assertRaises(rt.UsageError):
            rt.simulate_review_triage(
                doc, shifts=[("late", 20, 40)], review_minutes_per_item=10, horizon=30
            )

        # Immediate triage at shift start (q_start == shift_start) satisfies peak >= active_at_start.
        imm = rt.simulate_review_triage(doc, shifts=[("imm", 15, 25)], review_minutes_per_item=10)
        self.assertEqual(imm["shift_reports"][0]["active_untriaged_at_shift_start"], 1)
        self.assertEqual(imm["shift_reports"][0]["active_untriaged_at_shift_end"], 0)
        self.assertEqual(imm["summary"]["peak_active_untriaged_depth"], 1)

        # Horizon = 0 boundary with job unconfirmed at minute 0.
        doc_zero = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "m0",
                    "jobs": [{"id": "j0", "ready_minute": 0, "due_minute": 0}],
                    "handoffs": [
                        {"job_id": "j0", "completed_minute": 0, "evidence_recorded": False}
                    ],
                }
            ],
        }
        sim0 = rt.simulate_review_triage(doc_zero, shifts=[], horizon=0)
        self.assertEqual(sim0["parameters"]["horizon_minute"], 0)
        self.assertEqual(sim0["summary"]["untriaged_persistent_count"], 1)
        self.assertEqual(sim0["summary"]["peak_active_untriaged_depth"], 1)

        # MAX_MINUTE (10080) boundary shift [10070, 10080).
        doc_max = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "m10080",
                    "jobs": [{"id": "jmax", "ready_minute": 0, "due_minute": 10080}],
                    "handoffs": [
                        {"job_id": "jmax", "completed_minute": 10070, "evidence_recorded": False}
                    ],
                }
            ],
        }
        sim_max = rt.simulate_review_triage(
            doc_max, shifts=[("final", 10070, 10080)], review_minutes_per_item=10
        )
        self.assertEqual(sim_max["parameters"]["horizon_minute"], 10080)
        self.assertEqual(sim_max["summary"]["triaged_persistent_count"], 1)
        self.assertEqual(sim_max["shift_reports"][0]["active_untriaged_at_shift_end"], 0)

    def test_duplicate_job_id_across_distinct_scenarios_has_zero_collision(self):
        doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "sc-a",
                    "jobs": [{"id": "shared-job", "ready_minute": 0, "due_minute": 10}],
                    "handoffs": [
                        {"job_id": "shared-job", "completed_minute": 5, "evidence_recorded": False}
                    ],
                },
                {
                    "id": "sc-b",
                    "jobs": [{"id": "shared-job", "ready_minute": 0, "due_minute": 10}],
                    "handoffs": [
                        {"job_id": "shared-job", "completed_minute": 5, "evidence_recorded": False}
                    ],
                },
            ],
        }
        sim = rt.simulate_review_triage(doc, shifts=[("s1", 10, 30)], review_minutes_per_item=10)
        self.assertEqual(sim["summary"]["triaged_persistent_count"], 2)
        self.assertEqual(
            [(s["scenario_id"], s["job_id"]) for s in sim["triage_schedule"]],
            [("sc-a", "shared-job"), ("sc-b", "shared-job")],
        )

    def test_graham_anomaly_with_transient_blip_and_append_shift_monotonicity(self):
        # Transient blip T1 queued only at minute 5 (completes m=5, receipt m=6) with due=1,
        # alongside two persistent jobs P1 (due=10) and P2 (due=20) queued at m=0.
        doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "graham",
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
        # In shift [0, 12): R=6 triages p1 [0,6) then p2 [6,12) (2 persistent);
        # R=5 triages p1 [0,5) then gets preempted by t1 at m=5 [5,10) (1 persistent + 1 churn).
        r6 = rt.simulate_review_triage(doc, shifts=[("s", 0, 12)], review_minutes_per_item=6)
        r5 = rt.simulate_review_triage(doc, shifts=[("s", 0, 12)], review_minutes_per_item=5)
        self.assertEqual(r6["summary"]["triaged_persistent_count"], 2)
        self.assertEqual(r5["summary"]["triaged_persistent_count"], 1)
        self.assertEqual(r5["summary"]["triaged_transient_churn_count"], 1)

        # Appending a later shift ALWAYS decreases or preserves untriaged_persistent_count.
        r5_ext = rt.simulate_review_triage(
            doc, shifts=[("s", 0, 12), ("extra", 20, 30)], review_minutes_per_item=5
        )
        self.assertLessEqual(
            r5_ext["summary"]["untriaged_persistent_count"],
            r5["summary"]["untriaged_persistent_count"],
        )
        self.assertEqual(r5_ext["summary"]["untriaged_persistent_count"], 0)

    def test_exact_settlement_007_three_day_carryover_parity(self):
        base_doc, _, _ = _load_fixture("handoffs.json")
        s007_doc, _, _ = _load_fixture(
            "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json"
        )
        expected = s007_doc["multiday_3day_storm_recovery_audit"]
        doc_72h, _ = s007_audit._build_72h_multiday_handoffs_document(base_doc)

        sim = rt.simulate_review_triage(
            doc_72h,
            shifts=rt.S007_REVIEW_SHIFTS,
            review_minutes_per_item=10,
            policy=rt.POLICY_AUDIT_QUEUE_ORDER,
            horizon=4320,
            include_policy_comparison=False,
        )
        sh = {s["label"]: s for s in sim["shift_reports"]}
        self.assertEqual(sh["d1-evening"]["triage_minutes"], 30)
        self.assertEqual(sh["d1-evening"]["active_untriaged_at_shift_end"], 0)
        self.assertEqual(sh["d2-evening"]["triage_minutes"], 10)
        self.assertEqual(sh["d2-evening"]["active_untriaged_at_shift_end"], 2)
        self.assertEqual(sh["d3-morning"]["triage_minutes"], 20)
        self.assertEqual(sh["d3-morning"]["active_untriaged_at_shift_end"], 0)
        self.assertEqual(sh["d3-evening"]["triage_minutes"], 30)
        self.assertEqual(sh["d3-evening"]["active_untriaged_at_shift_end"], 0)
        self.assertEqual(sim["summary"]["total_triage_minutes"], expected["total_crew_review_minutes_72h"])
        self.assertEqual(sim["summary"]["triaged_persistent_count"], 9)
        self.assertEqual(sim["summary"]["organically_cleared_without_triage_count"], 3)
        self.assertEqual(sim["summary"]["audit_auto_cleared_count"], 0)

    def test_root_cause_first_prioritizes_upstream_chain_head_causally(self):
        # Chain a -> b -> c where all 3 are unconfirmed at m=10, with deliberately inverted due dates
        # (c due 15, b due 25, a due 35) so root_cause_first must pick a before b before c.
        doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "chain",
                    "jobs": [
                        {"id": "a", "ready_minute": 0, "due_minute": 35},
                        {"id": "b", "ready_minute": 0, "due_minute": 25, "depends_on": ["a"]},
                        {"id": "c", "ready_minute": 0, "due_minute": 15, "depends_on": ["b"]},
                    ],
                    "handoffs": [
                        {"job_id": "a", "completed_minute": 5, "evidence_recorded": False},
                        {"job_id": "b", "completed_minute": 6, "evidence_recorded": False},
                        {"job_id": "c", "completed_minute": 7, "evidence_recorded": False},
                    ],
                }
            ],
        }
        rc = rt.simulate_review_triage(
            doc, shifts=[("s", 10, 40)], review_minutes_per_item=10, policy=rt.POLICY_ROOT_CAUSE_FIRST
        )
        aq = rt.simulate_review_triage(
            doc, shifts=[("s", 10, 40)], review_minutes_per_item=10, policy=rt.POLICY_AUDIT_QUEUE_ORDER
        )
        self.assertEqual([s["job_id"] for s in rc["triage_schedule"]], ["a", "b", "c"])
        self.assertEqual([s["job_id"] for s in aq["triage_schedule"]], ["c", "b", "a"])


class DifferentialComparisonTests(unittest.TestCase):
    def test_compare_identity_antisymmetry_and_added_removed_scenarios(self):
        base_doc, base_raw, base_sha = _load_fixture("handoffs.json")
        deps_doc, deps_raw, deps_sha = _load_fixture("handoffs-with-dependencies.json")
        del_doc, del_raw, del_sha = _load_fixture("handoffs-with-delayed-evidence.json")

        # Identity: A vs A has all zero deltas and 0 changed jobs.
        same = rt.compare_handoff_documents(
            base_doc, base_doc,
            baseline_name="handoffs.json", candidate_name="handoffs.json",
            baseline_sha256=base_sha, candidate_sha256=base_sha,
            baseline_bytes=len(base_raw), candidate_bytes=len(base_raw),
        )
        self.assertEqual(same["changed_job_count"], 0)
        for k, v in same["document_deltas"]["deltas"].items():
            if k == "dwell_by_reason":
                self.assertTrue(all(x == 0 for x in v.values()))
            else:
                self.assertEqual(v, 0, k)

        # Antisymmetry on shared scenarios (handoffs.json vs handoffs-with-dependencies.json).
        ab = rt.compare_handoff_documents(
            base_doc, deps_doc,
            baseline_name="handoffs.json", candidate_name="handoffs-with-dependencies.json",
            baseline_sha256=base_sha, candidate_sha256=deps_sha,
            baseline_bytes=len(base_raw), candidate_bytes=len(deps_raw),
        )
        ba = rt.compare_handoff_documents(
            deps_doc, base_doc,
            baseline_name="handoffs-with-dependencies.json", candidate_name="handoffs.json",
            baseline_sha256=deps_sha, candidate_sha256=base_sha,
            baseline_bytes=len(deps_raw), candidate_bytes=len(base_raw),
        )
        self.assertEqual(ab["common_horizon_minute"], 58)
        self.assertEqual(ba["common_horizon_minute"], 58)
        self.assertEqual(ab["changed_job_count"], 2)
        for k, v in ab["document_deltas"]["deltas"].items():
            if k == "dwell_by_reason":
                for r, rv in v.items():
                    self.assertEqual(rv, -ba["document_deltas"]["deltas"]["dwell_by_reason"][r])
            else:
                self.assertEqual(v, -ba["document_deltas"]["deltas"][k])

        # Antisymmetry across disjoint scenarios (handoffs.json vs handoffs-with-delayed-evidence.json).
        dis_ab = rt.compare_handoff_documents(
            base_doc, del_doc,
            baseline_name="handoffs.json", candidate_name="handoffs-with-delayed-evidence.json",
            baseline_sha256=base_sha, candidate_sha256=del_sha,
            baseline_bytes=len(base_raw), candidate_bytes=len(del_raw),
        )
        dis_ba = rt.compare_handoff_documents(
            del_doc, base_doc,
            baseline_name="handoffs-with-delayed-evidence.json", candidate_name="handoffs.json",
            baseline_sha256=del_sha, candidate_sha256=base_sha,
            baseline_bytes=len(del_raw), candidate_bytes=len(base_raw),
        )
        presences = {sc["scenario_id"]: sc["presence"] for sc in dis_ab["scenario_comparisons"]}
        self.assertEqual(presences["parcel-receipts"], "added_in_candidate")
        self.assertEqual(presences["construction-imagery"], "removed_in_candidate")
        for k, v in dis_ab["document_deltas"]["deltas"].items():
            if k == "dwell_by_reason":
                for r, rv in v.items():
                    self.assertEqual(rv, -dis_ba["document_deltas"]["deltas"]["dwell_by_reason"][r])
            else:
                self.assertEqual(v, -dis_ba["document_deltas"]["deltas"][k])

        # Explicit truncated horizon preserves exact antisymmetry.
        tr_ab = rt.compare_handoff_documents(base_doc, deps_doc, horizon=48)
        tr_ba = rt.compare_handoff_documents(deps_doc, base_doc, horizon=48)
        self.assertEqual(tr_ab["common_horizon_minute"], 48)
        for k, v in tr_ab["document_deltas"]["deltas"].items():
            if k == "dwell_by_reason":
                for r, rv in v.items():
                    self.assertEqual(rv, -tr_ba["document_deltas"]["deltas"]["dwell_by_reason"][r])
            else:
                self.assertEqual(v, -tr_ba["document_deltas"]["deltas"][k])


class ReviewTriageCliAndStrictIOTests(unittest.TestCase):
    def test_cli_simulate_compare_and_check_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            sim_out = tmp / "sim.json"
            cmp_out = tmp / "cmp.json"
            chk_out = tmp / "nested" / "chk.json"

            p_sim = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "simulate",
                    "handoffs-with-dependencies.json",
                    "--shift", "tight=55:75",
                    "--policy", "irreversible_first",
                    "--out", str(sim_out),
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_sim.returncode, 0, p_sim.stderr)
            self.assertEqual(sim_out.read_text(encoding="utf-8"), p_sim.stdout)
            sim_obj = json.loads(p_sim.stdout)
            self.assertEqual(sim_obj["schema"], rt.TRIAGE_SCHEMA)
            self.assertNotIn(HOST_MARKER, p_sim.stdout)

            # Existing --out refused by write_exclusive_new_bytes (exit 2).
            p_exists = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "simulate",
                    "handoffs-with-dependencies.json",
                    "--shift", "55:75",
                    "--out", str(sim_out),
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_exists.returncode, 2)
            self.assertIn("REPORT_WRITE_FAILED", p_exists.stderr)

            # --zero-capacity works and combining --zero-capacity + --shift fails with exit 2.
            p_zero = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "simulate",
                    "handoffs.json", "--zero-capacity",
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_zero.returncode, 0, p_zero.stderr)
            self.assertEqual(json.loads(p_zero.stdout)["summary"]["total_shift_capacity_minutes"], 0)

            p_both = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "simulate",
                    "handoffs.json", "--zero-capacity", "--shift", "58:68",
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_both.returncode, 2)
            self.assertIn("USAGE_ERROR", p_both.stderr)

            p_cmp = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "compare",
                    "--baseline", "handoffs.json",
                    "--candidate", "handoffs-with-dependencies.json",
                    "--out", str(cmp_out),
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_cmp.returncode, 0, p_cmp.stderr)
            self.assertEqual(cmp_out.read_text(encoding="utf-8"), p_cmp.stdout)
            self.assertEqual(json.loads(p_cmp.stdout)["schema"], rt.COMPARE_SCHEMA)

            p_chk = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "check",
                    "--json", "--out", str(chk_out),
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_chk.returncode, 0, p_chk.stderr)
            self.assertEqual(chk_out.read_text(encoding="utf-8"), p_chk.stdout)
            chk_obj = json.loads(p_chk.stdout)
            self.assertIs(chk_obj["valid"], True)
            self.assertEqual(chk_obj["checks"], {k: rt.CHECK_PASS for k in rt.CHECK_KEYS})
            self.assertNotIn(HOST_MARKER, p_chk.stdout)

            # Invalid CLI usage bounds exit 2 with USAGE_ERROR.
            for bad_argv in (
                ["simulate", "handoffs.json"],
                ["simulate", "handoffs.json", "--zero-capacity", "--review-minutes-per-item", "0"],
                ["simulate", "handoffs.json", "--zero-capacity", "--review-minutes-per-item", "1441"],
                ["simulate", "handoffs.json", "--zero-capacity", "--horizon", "-1"],
                ["simulate", "handoffs.json", "--zero-capacity", "--horizon", "10081"],
                ["simulate", "handoffs.json", "--shift", "50:60", "--horizon", "55"],
            ):
                with self.subTest(bad_argv=bad_argv):
                    p_bad = subprocess.run(
                        [sys.executable, "-B", "review_triage.py", *bad_argv],
                        cwd=ROOT, capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(p_bad.returncode, 2)
                    self.assertIn("USAGE_ERROR", p_bad.stderr)

            # Compare CLI rejects existing --out (exit 2) and SHA-256 mismatch (exit 1).
            p_cmp_exists = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "compare",
                    "--baseline", "handoffs.json",
                    "--candidate", "handoffs-with-dependencies.json",
                    "--out", str(cmp_out),
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_cmp_exists.returncode, 2)
            self.assertIn("REPORT_WRITE_FAILED", p_cmp_exists.stderr)

            p_cmp_sha = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "compare",
                    "--baseline", "handoffs.json",
                    "--candidate", "handoffs-with-dependencies.json",
                    "--expect-candidate-sha256", "0" * 64,
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_cmp_sha.returncode, 1)
            self.assertIn("VALIDATION_ERROR", p_cmp_sha.stderr)

            # Uniform output byte limit enforced before writing to --out or stdout.
            capped_out = tmp / "capped.json"
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            with mock.patch.object(rt, "MAX_SIMULATE_OUTPUT_BYTES", 64):
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    rc = rt.main(
                        [
                            "simulate",
                            str(ROOT / "handoffs.json"),
                            "--zero-capacity",
                            "--out",
                            str(capped_out),
                        ]
                    )
            self.assertEqual(rc, 2)
            self.assertFalse(capped_out.exists())
            self.assertEqual(buf_out.getvalue(), "")
            self.assertIn("REPORT_WRITE_FAILED", buf_err.getvalue())

    def test_strict_io_and_python39_large_integer_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)

            # 1. Symlink input rejected with exit 2 (UNSAFE_IO).
            sym = tmp / "sym.json"
            os.symlink(ROOT / "handoffs.json", sym)
            p_sym = subprocess.run(
                [sys.executable, "-B", "review_triage.py", "simulate", str(sym), "--zero-capacity"],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_sym.returncode, 2)
            self.assertIn("UNSAFE_IO", p_sym.stderr)

            # 2. Symlinked parent rejected with exit 2.
            real_sub = tmp / "real"
            real_sub.mkdir()
            shutil.copy2(ROOT / "handoffs.json", real_sub / "h.json")
            link_dir = tmp / "linkdir"
            os.symlink(real_sub, link_dir)
            p_parent = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "simulate",
                    str(link_dir / "h.json"), "--zero-capacity",
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_parent.returncode, 2)
            self.assertIn("UNSAFE_IO", p_parent.stderr)

            # 3. Trailing slash and FIFO rejected non-blockingly with exit 2.
            p_slash = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "simulate",
                    str(real_sub / "h.json") + "/", "--zero-capacity",
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_slash.returncode, 2)
            self.assertIn("UNSAFE_IO", p_slash.stderr)

            if hasattr(os, "mkfifo"):
                fifo = tmp / "pipe.json"
                os.mkfifo(fifo)
                p_fifo = subprocess.run(
                    [
                        sys.executable, "-B", "review_triage.py", "simulate",
                        str(fifo), "--zero-capacity",
                    ],
                    cwd=ROOT, capture_output=True, text=True, check=False, timeout=5,
                )
                self.assertEqual(p_fifo.returncode, 2)
                self.assertIn("UNSAFE_IO", p_fifo.stderr)

            # 4. >4300-digit integer (portable across Python 3.9-3.13) -> exit 1 (VALIDATION_ERROR).
            big_int = tmp / "bigint.json"
            big_int.write_text(
                '{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s","jobs":'
                '[{"id":"j","ready_minute":0,"due_minute":' + ("9" * 4500) + '}],"handoffs":[]}]}',
                encoding="utf-8",
            )
            p_big = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "simulate",
                    str(big_int), "--zero-capacity",
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_big.returncode, 1)
            self.assertIn("VALIDATION_ERROR", p_big.stderr)

            # 5. Duplicate JSON keys & NaN -> exit 1 (VALIDATION_ERROR).
            dup = tmp / "dup.json"
            dup.write_text('{"schema":"synthetic-aerial-handoffs/1","schema":"x"}', encoding="utf-8")
            p_dup = subprocess.run(
                [sys.executable, "-B", "review_triage.py", "simulate", str(dup), "--zero-capacity"],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_dup.returncode, 1)
            self.assertIn("VALIDATION_ERROR", p_dup.stderr)

            # 6. SHA-256 mismatch -> exit 1 (VALIDATION_ERROR).
            p_sha = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "simulate",
                    "handoffs.json", "--zero-capacity", "--expect-sha256", "0" * 64,
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_sha.returncode, 1)
            self.assertIn("VALIDATION_ERROR", p_sha.stderr)

            # 7. --repo-root symlink and symlinked parent -> exit 2 (USAGE_ERROR).
            sym_root = tmp / "symroot"
            os.symlink(ROOT, sym_root)
            p_r1 = subprocess.run(
                [sys.executable, "-B", "review_triage.py", "check", "--repo-root", str(sym_root)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_r1.returncode, 2)
            self.assertIn("USAGE_ERROR", p_r1.stderr)

            p_r2 = subprocess.run(
                [
                    sys.executable, "-B", "review_triage.py", "check",
                    "--repo-root", str(link_dir / "child"),
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_r2.returncode, 2)
            self.assertIn("USAGE_ERROR", p_r2.stderr)

    def test_host_path_redaction_and_isolated_repo_tamper_detection(self):
        # Verify hardened host-path redaction across Unix and Windows patterns.
        sample = (
            "failed at " + "/" + "workspace/aerial-workload-study/handoffs.json and "
            + "/" + "home/alice/secret and C:\\Users\\Jane Doe\\file.json"
        )
        redacted = rt._redact_host_paths(sample, ROOT)
        self.assertIsNone(rt._find_host_path_leak(redacted), redacted)
        self.assertIn("handoffs.json", redacted)

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            repo = _copy_repo_for_isolation(tmp)

            # Clean isolated repo passes check.
            ok_rep = rt.evaluate_check(repo)
            self.assertIs(ok_rep["valid"], True, ok_rep["errors"])
            self.assertEqual(ok_rep["summary"]["pin_verified_count"], 7)

            # Tamper settlement-007 audit JSON -> pin drift fails closed (exit 1).
            for rel_tamper in (
                "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json",
                "audit.py",
                "review_decision.py",
            ):
                t_path = repo / rel_tamper
                orig_bytes = t_path.read_bytes()
                t_path.write_bytes(orig_bytes + b" ")
                bad_rep = rt.evaluate_check(repo)
                self.assertIs(bad_rep["valid"], False, rel_tamper)
                self.assertEqual(bad_rep["checks"]["pinned_inputs"], rt.CHECK_FAIL, rel_tamper)
                self.assertIs(bad_rep["unsafe_io"], False, rel_tamper)
                t_path.write_bytes(orig_bytes)

            # Replace handoffs.json with symlink -> unsafe_io=True and exit 2.
            h_path = repo / "handoffs.json"
            backup = tmp / "handoffs.bak"
            shutil.copy2(h_path, backup)
            h_path.unlink()
            os.symlink(backup, h_path)
            sym_rep = rt.evaluate_check(repo)
            self.assertIs(sym_rep["valid"], False)
            self.assertIs(sym_rep["unsafe_io"], True)
            self.assertEqual(sym_rep["checks"]["strict_regular_file"], rt.CHECK_FAIL)
            serialized = rt.canonical_json_bytes(sym_rep).decode("utf-8")
            self.assertIsNone(rt._find_host_path_leak(serialized), serialized)

    def test_api_validation_rejects_malformed_shifts_nonbool_flag_and_unsafe_input_names(self):
        base_doc, _, _ = _load_fixture("handoffs.json")

        for bad_shifts in (
            123,
            "10:20",
            b"10:20",
            {"label": "a", "start_minute": 1, "end_minute": 2},
            [{"label": "a", "start_minute": 1, "end_minute": 2, "extra": 99}],
        ):
            with self.subTest(bad_shifts=bad_shifts):
                with self.assertRaises(rt.UsageError):
                    rt.normalize_shifts(bad_shifts)  # type: ignore[arg-type]

        with self.assertRaises(rt.UsageError):
            rt.simulate_review_triage(
                base_doc, shifts=[], include_policy_comparison="no"  # type: ignore[arg-type]
            )
        for bad_cap in (-1, True, "100"):
            with self.subTest(bad_cap=bad_cap):
                with self.assertRaises(rt.UsageError):
                    rt.simulate_review_triage(
                        base_doc, shifts=[], max_output_bytes=bad_cap  # type: ignore[arg-type]
                    )
                with self.assertRaises(rt.UsageError):
                    rt.compare_handoff_documents(
                        base_doc, base_doc, max_output_bytes=bad_cap  # type: ignore[arg-type]
                    )

        for bad_name in ("../etc/passwd", "sub\\file.json", "bad\nname.json", "/abs/file.json"):
            with self.subTest(bad_name=bad_name):
                with self.assertRaises(rt.UsageError):
                    rt._validate_input_name(bad_name)

    def test_event_driven_scheduler_matches_bruteforce_oracle_and_boundary_collisions(self):
        # 1. Exact causal transition: missing_prerequisite_handoff (m=10) -> handoff_before_prerequisite (m=15).
        causal_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "causal-irrev",
                    "jobs": [
                        {"id": "a", "ready_minute": 0, "due_minute": 20},
                        {"id": "b", "ready_minute": 0, "due_minute": 20, "depends_on": ["a"]},
                        {"id": "c", "ready_minute": 0, "due_minute": 25},
                    ],
                    "handoffs": [
                        {"job_id": "a", "completed_minute": 15, "evidence_recorded": True},
                        {"job_id": "b", "completed_minute": 5, "evidence_recorded": True},
                        {"job_id": "c", "completed_minute": 5, "evidence_recorded": False},
                    ],
                }
            ],
        }
        early_irrev = rt.simulate_review_triage(
            causal_doc,
            shifts=[("s", 10, 15)],
            review_minutes_per_item=5,
            policy=rt.POLICY_IRREVERSIBLE_FIRST,
            include_policy_comparison=False,
        )
        self.assertEqual([s["job_id"] for s in early_irrev["triage_schedule"]], ["c"])
        late_irrev = rt.simulate_review_triage(
            causal_doc,
            shifts=[("s", 15, 20)],
            review_minutes_per_item=5,
            policy=rt.POLICY_IRREVERSIBLE_FIRST,
            include_policy_comparison=False,
        )
        self.assertEqual([s["job_id"] for s in late_irrev["triage_schedule"]], ["b"])
        self.assertEqual(
            late_irrev["triage_schedule"][0]["active_reasons_at_triage"],
            ["handoff_before_prerequisite"],
        )

        # 2. Exact minute boundary: j1 clears at m=10 (q_end=9) while j2 arrives at m=10 inside shift [10, 20).
        boundary_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "boundary",
                    "jobs": [
                        {"id": "j1", "ready_minute": 0, "due_minute": 0},
                        {"id": "j2", "ready_minute": 0, "due_minute": 50},
                    ],
                    "handoffs": [
                        {
                            "job_id": "j1",
                            "completed_minute": 0,
                            "evidence_recorded": True,
                            "evidence_minute": 10,
                        },
                        {"job_id": "j2", "completed_minute": 10, "evidence_recorded": False},
                    ],
                }
            ],
        }
        b_sim = rt.simulate_review_triage(
            boundary_doc, shifts=[("s", 10, 20)], review_minutes_per_item=10
        )
        self.assertEqual([s["job_id"] for s in b_sim["triage_schedule"]], ["j2"])
        self.assertEqual(b_sim["summary"]["organically_cleared_without_triage_count"], 1)
        self.assertEqual(b_sim["summary"]["peak_active_untriaged_depth"], 1)
        self.assertEqual(b_sim["shift_reports"][0]["active_untriaged_at_shift_start"], 1)
        self.assertEqual(b_sim["shift_reports"][0]["active_untriaged_at_shift_end"], 0)

        # 3. Deterministic 25-DAG x 4-policy brute-force minute-by-minute oracle parity.
        rng = random.Random(2026121499)
        for trial in range(25):
            scenarios = []
            for s_idx in range(rng.randint(1, 2)):
                n_jobs = rng.randint(2, 7)
                jids = [f"j-{i}" for i in range(n_jobs)]
                jobs = []
                handoffs = []
                for i, jid in enumerate(jids):
                    ready = rng.randint(0, 10)
                    due = rng.randint(ready, 22)
                    deps = [jids[k] for k in range(i) if rng.random() < 0.45]
                    job_obj = {"id": jid, "ready_minute": ready, "due_minute": due}
                    if deps:
                        job_obj["depends_on"] = deps
                    jobs.append(job_obj)
                    if rng.random() < 0.85:
                        comp = rng.randint(ready, 22)
                        ev_rec = rng.random() < 0.65
                        h_obj = {"job_id": jid, "completed_minute": comp, "evidence_recorded": ev_rec}
                        if ev_rec and rng.random() < 0.65:
                            h_obj["evidence_minute"] = rng.randint(comp, 25)
                        handoffs.append(h_obj)
                scenarios.append({"id": f"sc-{s_idx}", "jobs": jobs, "handoffs": handoffs})
            doc = {"schema": audit.SCHEMA_ID, "scenarios": scenarios}
            ss = ql.compute_steady_state_minute(doc)
            horizon = rng.choice([ss, max(ss, 22), rng.randint(0, max(ss, 1))])
            pts = sorted(rng.sample(range(0, horizon + 1), k=min(horizon + 1, rng.randint(0, 6))))
            shifts = []
            idx_pt = 0
            while idx_pt + 1 < len(pts):
                if pts[idx_pt] < pts[idx_pt + 1]:
                    shifts.append((f"s{len(shifts)}", pts[idx_pt], pts[idx_pt + 1]))
                idx_pt += rng.choice([1, 2])
            rate = rng.choice([1, 2, 4])

            aud_by_m = {
                m: {r["scenario"]: r for r in audit.audit_document(doc, as_of=m)}
                for m in range(horizon + 1)
            }
            first_q = {}
            topo = {}
            due_map = {}
            for sc in doc["scenarios"]:
                sc_id = sc["id"]
                sc_life = ql.analyze_scenario(
                    sc, horizon=horizon, _include_transitions=False, _include_transitive_dag=False
                )
                for jl in sc_life["job_lifecycles"]:
                    k = (sc_id, jl["job_id"])
                    topo[k] = jl["topological_depth"]
                    due_map[k] = jl["due_minute"]
                    if jl["queued_intervals"]:
                        first_q[k] = jl["queued_intervals"][0]["start_minute"]

            for pol in rt.POLICIES:
                sim = rt.simulate_review_triage(
                    doc,
                    shifts=shifts,
                    review_minutes_per_item=rate,
                    policy=pol,
                    horizon=horizon,
                    include_policy_comparison=False,
                )
                triaged_bf = set()
                bf_slots = []
                bf_se = []
                for sh in rt.normalize_shifts(shifts):
                    s_s, s_e = sh["start_minute"], sh["end_minute"]
                    act_s = sum(
                        1
                        for sc_id, rep in aud_by_m[s_s].items()
                        for jid in rep["review_queue"]
                        if (sc_id, jid) not in triaged_bf
                    )
                    cur = s_s
                    while cur + rate <= s_e:
                        elig = [
                            (sc_id, jid)
                            for sc_id, rep in aud_by_m[cur].items()
                            for jid in rep["review_queue"]
                            if (sc_id, jid) not in triaged_bf
                        ]
                        if not elig:
                            cur += 1
                            continue

                        def _bf_key(pair, cur_m=cur, p=pol):
                            sc_i, j_i = pair
                            rep_m = aud_by_m[cur_m][sc_i]
                            j_obj = next(x for x in rep_m["jobs"] if x["job_id"] == j_i)
                            issues_m = rep_m.get("dependency_issues", [])
                            if p == rt.POLICY_AUDIT_QUEUE_ORDER:
                                return (due_map[pair], sc_i, j_i)
                            if p == rt.POLICY_OLDEST_ENTRY_FIRST:
                                return (first_q[pair], due_map[pair], sc_i, j_i)
                            if p == rt.POLICY_ROOT_CAUSE_FIRST:
                                down = sum(1 for x in issues_m if x["prerequisite_id"] == j_i)
                                return (-down, topo[pair], due_map[pair], sc_i, j_i)
                            has_irr = any(
                                x["job_id"] == j_i and x["reason"] == "handoff_before_prerequisite"
                                for x in issues_m
                            )
                            sev = (
                                0
                                if has_irr
                                else (
                                    1
                                    if j_obj["status"] == "overdue"
                                    else (2 if j_obj["status"] == "unconfirmed" else 3)
                                )
                            )
                            return (sev, due_map[pair], sc_i, j_i)

                        chosen = min(elig, key=_bf_key)
                        triaged_bf.add(chosen)
                        bf_slots.append((chosen[0], chosen[1], cur, cur + rate))
                        cur += rate
                    end_p = min(s_e, horizon)
                    act_e = sum(
                        1
                        for sc_id, rep in aud_by_m[end_p].items()
                        for jid in rep["review_queue"]
                        if (sc_id, jid) not in triaged_bf
                    )
                    bf_se.append((act_s, act_e))

                got_slots = [
                    (s["scenario_id"], s["job_id"], s["triage_start_minute"], s["triage_end_minute"])
                    for s in sim["triage_schedule"]
                ]
                got_se = [
                    (sr["active_untriaged_at_shift_start"], sr["active_untriaged_at_shift_end"])
                    for sr in sim["shift_reports"]
                ]
                self.assertEqual(got_slots, bf_slots, f"trial={trial} pol={pol}")
                self.assertEqual(got_se, bf_se, f"trial={trial} pol={pol}")

    def test_large_dag_scaling_and_early_output_limit_guards(self):
        n_jobs = 1000
        jobs = []
        handoffs = []
        for i in range(n_jobs):
            job_obj = {"id": f"j{i}", "ready_minute": 0, "due_minute": 100}
            if i > 0:
                job_obj["depends_on"] = [f"j{k}" for k in range(max(0, i - 5), i)]
            jobs.append(job_obj)
            handoffs.append({"job_id": f"j{i}", "completed_minute": 1, "evidence_recorded": False})
        big_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [{"id": "scale", "jobs": jobs, "handoffs": handoffs}],
        }

        # Event-driven O((N + E) log(N + E)) scheduler handles 1,000 jobs x 5 edges across all 4 policies quickly.
        t0 = time.perf_counter()
        rep = rt.simulate_review_triage(
            big_doc,
            shifts=[("all", 0, 10080)],
            review_minutes_per_item=1,
            policy=rt.POLICY_ROOT_CAUSE_FIRST,
            include_policy_comparison=True,
        )
        elapsed = time.perf_counter() - t0
        self.assertEqual(rep["summary"]["triaged_persistent_count"], n_jobs)
        self.assertLess(elapsed, 5.0, f"expected fast O((N+E) log N) run, took {elapsed:.2f}s")

        # Early max_output_bytes guards fail closed before serializing megabytes.
        with self.assertRaises(rt.OutputLimitError):
            rt.simulate_review_triage(
                big_doc,
                shifts=[("all", 0, 10080)],
                review_minutes_per_item=1,
                max_output_bytes=100_000,
            )
        with self.assertRaises(rt.OutputLimitError):
            rt.compare_handoff_documents(big_doc, big_doc, max_output_bytes=100_000)

    def test_cli_preflights_bad_out_before_simulating_comparing_or_checking(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            existing = root / "exists.json"
            existing.write_text("keep\n", encoding="utf-8")
            sym = root / "sym.json"
            os.symlink(existing, sym)

            err_buf: list[str] = []
            with mock.patch(
                "review_triage.simulate_review_triage",
                side_effect=AssertionError("should not simulate on bad --out"),
            ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                rc_sim = rt.main(
                    [
                        "simulate",
                        str(ROOT / "handoffs.json"),
                        "--zero-capacity",
                        "--out",
                        str(existing),
                    ]
                )
            self.assertEqual(rc_sim, 2)
            self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))

            err_buf.clear()
            with mock.patch(
                "review_triage.compare_handoff_documents",
                side_effect=AssertionError("should not compare on bad --out"),
            ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                rc_cmp = rt.main(
                    [
                        "compare",
                        "--baseline",
                        str(ROOT / "handoffs.json"),
                        "--candidate",
                        str(ROOT / "handoffs-with-dependencies.json"),
                        "--out",
                        str(existing),
                    ]
                )
            self.assertEqual(rc_cmp, 2)
            self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))

            err_buf.clear()
            with mock.patch(
                "review_triage.evaluate_check",
                side_effect=AssertionError("should not evaluate_check on bad --out"),
            ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                rc_chk = rt.main(["check", "--out", str(sym)])
            self.assertEqual(rc_chk, 2)
            self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import random
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import audit
import queue_lifecycle as ql


ROOT = Path(__file__).resolve().parent.parent
HOST_MARKER = "/" + "workspace/"


def _copy_minimal_repo(dest: Path) -> Path:
    """Copy audit.py and the 4 canonical handoff fixtures into an isolated temp repo."""
    repo = dest / "repo"
    repo.mkdir()
    for rel, _, _ in (ql.PINNED_AUDIT_MODULE, *ql.CANONICAL_FIXTURE_PINS):
        src = ROOT / rel
        dst = repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return repo


def _run_cli(*args: str, cwd: Path = ROOT, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(ROOT / "queue_lifecycle.py"), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


class QueueLifecycleMathAndFixtureTests(unittest.TestCase):
    def test_canonical_fixtures_exact_metrics_and_brute_force_parity(self):
        expected_totals = {
            "handoffs.json": (58, 30, 0, 2, 3),
            "handoffs-with-dependencies.json": (55, 24, 11, 2, 3),
            "handoffs-with-delayed-evidence.json": (42, 21, 7, 2, 0),
            "examples/multi-job-retrieval-handoffs.json": (31, 64, 0, 4, 4),
        }

        for rel_path, expected_bytes, expected_sha in ql.CANONICAL_FIXTURE_PINS:
            with self.subTest(fixture=rel_path):
                doc, raw, digest = ql.read_handoffs_file(
                    ROOT / rel_path, expected_sha256=expected_sha
                )
                self.assertEqual(len(raw), expected_bytes)
                self.assertEqual(digest, expected_sha)

                before = copy.deepcopy(doc)
                report = ql.analyze_document(
                    doc,
                    input_name=rel_path,
                    input_sha256=digest,
                    input_bytes=len(raw),
                )
                self.assertEqual(doc, before, "analyzer must never mutate input document")
                self.assertEqual(report["schema"], ql.LIFECYCLE_SCHEMA)
                self.assertEqual(report["bg_gates_status"], "BG-001..015 UNRESOLVED")
                self.assertEqual(report["authorizes"], [])
                for flag, val in ql.FAIL_CLOSED_FLAGS.items():
                    self.assertIs(report[flag], val)

                # Brute-force minute-by-minute parity must be exact.
                self.assertEqual(ql.verify_brute_force_parity(doc, report), [])

                # Determinism & zero host-path leaks.
                report2 = ql.analyze_document(
                    doc,
                    input_name=rel_path,
                    input_sha256=digest,
                    input_bytes=len(raw),
                )
                b1 = ql.canonical_json_bytes(report)
                b2 = ql.canonical_json_bytes(report2)
                self.assertEqual(b1, b2)
                text = b1.decode("utf-8")
                self.assertNotIn(HOST_MARKER, text)
                self.assertNotIn(str(ROOT), text)

                hz, total_q, cascade_q, peak_max, persist_n = expected_totals[rel_path]
                self.assertEqual(report["horizon_minute"], hz)
                self.assertEqual(report["observed_snapshot_minutes"], hz + 1)
                self.assertIs(report["horizon_truncates_events"], False)
                ds = report["document_summary"]
                self.assertEqual(ds["total_queue_job_minutes"], total_q)
                self.assertEqual(ds["total_cascade_only_queue_minutes"], cascade_q)
                self.assertEqual(ds["peak_review_queue_depth_max"], peak_max)
                self.assertEqual(ds["persistent_queued_job_count_at_horizon"], persist_n)

                # Also verify brute-force parity on truncated horizons (0, 30, 41).
                for trunc_h in (0, 30, 41):
                    trunc_rep = ql.analyze_document(
                        doc,
                        input_name=rel_path,
                        input_sha256=digest,
                        input_bytes=len(raw),
                        horizon=trunc_h,
                        include_latency_sweep=False,
                    )
                    self.assertEqual(ql.verify_brute_force_parity(doc, trunc_rep), [])
                    self.assertIs(trunc_rep["horizon_truncates_events"], trunc_h < hz)

    def test_delayed_evidence_and_dependencies_root_cause_attribution(self):
        # handoffs-with-delayed-evidence.json
        doc_de, raw_de, sha_de = ql.read_handoffs_file(ROOT / "handoffs-with-delayed-evidence.json")
        rep_de = ql.analyze_document(
            doc_de,
            input_name="handoffs-with-delayed-evidence.json",
            input_sha256=sha_de,
            input_bytes=len(raw_de),
            latency_scope=ql.LATENCY_SCOPE_DELAYED_ONLY,
        )
        sc = rep_de["scenarios"][0]
        jobs = {j["job_id"]: j for j in sc["job_lifecycles"]}
        dt = jobs["depot-transfer"]
        rd = jobs["recipient-delivery"]
        self.assertEqual(dt["evidence_latency_minutes"], 14)
        self.assertEqual(dt["queued_minutes"], 14)
        self.assertEqual(dt["own_cause_queued_minutes"], 14)
        self.assertEqual(dt["cascade_only_queued_minutes"], 0)
        self.assertEqual(dt["first_queued_minute"], 28)
        self.assertEqual(dt["final_cleared_minute"], 42)
        self.assertEqual(dt["queued_intervals"], [{"start_minute": 28, "end_minute": 41, "duration_minutes": 14}])
        self.assertEqual(dt["downstream_edge_issue_minutes"], 7)
        self.assertEqual(dt["downstream_cascade_only_edge_minutes"], 7)
        self.assertEqual(dt["affected_downstream_jobs"], ["recipient-delivery"])

        self.assertEqual(rd["queued_minutes"], 7)
        self.assertEqual(rd["own_cause_queued_minutes"], 0)
        self.assertEqual(rd["cascade_only_queued_minutes"], 7)
        self.assertEqual(rd["dwell_by_reason"]["unconfirmed_prerequisite"], 7)
        self.assertEqual(rd["first_queued_minute"], 35)
        self.assertEqual(rd["final_cleared_minute"], 42)
        self.assertEqual(rd["delay_minutes_if_completed"], 0)

        sweep = rep_de["receipt_latency_sweep"]
        self.assertEqual(sweep["scope"], ql.LATENCY_SCOPE_DELAYED_ONLY)
        for row in sweep["rows"]:
            d = row["delta_minutes"]
            self.assertEqual(row["eligible_handoff_count"], 1)
            self.assertEqual(row["shifted_handoff_count"], 1 if d > 0 else 0)
            self.assertEqual(row["extra_queue_job_minutes_vs_baseline"], 2 * d)
            self.assertEqual(row["extra_own_cause_queue_minutes_vs_baseline"], d)
            self.assertEqual(row["extra_cascade_only_queue_minutes_vs_baseline"], d)
            if d > 0:
                self.assertEqual(row["net_queue_minutes_per_shifted_handoff_minute"], 2.0)
            else:
                self.assertIsNone(row["net_queue_minutes_per_shifted_handoff_minute"])

        # handoffs-with-dependencies.json
        doc_dep, raw_dep, sha_dep = ql.read_handoffs_file(ROOT / "handoffs-with-dependencies.json")
        rep_dep = ql.analyze_document(
            doc_dep,
            input_name="handoffs-with-dependencies.json",
            input_sha256=sha_dep,
            input_bytes=len(raw_dep),
            latency_scope=ql.LATENCY_SCOPE_ALL_RECORDED,
        )
        by_sc = {s["scenario"]: s for s in rep_dep["scenarios"]}
        ci_jobs = {j["job_id"]: j for j in by_sc["construction-imagery"]["job_lifecycles"]}
        bw16 = ci_jobs["bw-016-restoration-photos"]
        self.assertIs(bw16["has_irreversible_order_violation"], True)
        self.assertEqual(bw16["dwell_by_reason"]["missing_prerequisite_handoff"], 3)
        self.assertEqual(bw16["dwell_by_reason"]["handoff_before_prerequisite"], 7)
        self.assertEqual(bw16["cascade_only_queued_minutes"], 10)
        self.assertEqual(bw16["own_cause_queued_minutes"], 0)
        self.assertIs(bw16["remains_queued_at_horizon"], True)

        # Under +30m all_recorded latency, peak depth jumps from 2 to 3.
        sweep_dep = {r["delta_minutes"]: r for r in rep_dep["receipt_latency_sweep"]["rows"]}
        self.assertEqual(sweep_dep[0]["peak_review_queue_depth_max"], 2)
        self.assertEqual(sweep_dep[30]["peak_review_queue_depth_max"], 3)
        self.assertEqual(sweep_dep[60]["peak_review_queue_depth_max"], 3)

    def test_adversarial_dag_topologies_and_minute_boundaries(self):
        # 1. Diamond DAG with simultaneous dual-prerequisite unconfirmed_prerequisite (no double count!)
        diamond_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "diamond-dag",
                    "jobs": [
                        {"id": "root-a", "ready_minute": 0, "due_minute": 10},
                        {"id": "branch-b", "ready_minute": 5, "due_minute": 20, "depends_on": ["root-a"]},
                        {"id": "branch-c", "ready_minute": 5, "due_minute": 20, "depends_on": ["root-a"]},
                        {
                            "id": "sink-d",
                            "ready_minute": 10,
                            "due_minute": 30,
                            "depends_on": ["branch-b", "branch-c"],
                        },
                    ],
                    "handoffs": [
                        {"job_id": "root-a", "completed_minute": 5, "evidence_recorded": True, "evidence_minute": 15},
                        {"job_id": "branch-b", "completed_minute": 10, "evidence_recorded": True, "evidence_minute": 25},
                        {"job_id": "branch-c", "completed_minute": 10, "evidence_recorded": True, "evidence_minute": 30},
                        {"job_id": "sink-d", "completed_minute": 12, "evidence_recorded": True},
                    ],
                }
            ],
        }
        sha_zero = "0" * 64
        rep = ql.analyze_document(
            diamond_doc,
            input_name="diamond.json",
            input_sha256=sha_zero,
            input_bytes=100,
        )
        self.assertEqual(ql.verify_brute_force_parity(diamond_doc, rep), [])
        sc = rep["scenarios"][0]
        jobs = {j["job_id"]: j for j in sc["job_lifecycles"]}
        self.assertEqual(jobs["root-a"]["topological_depth"], 0)
        self.assertEqual(jobs["branch-b"]["topological_depth"], 1)
        self.assertEqual(jobs["branch-c"]["topological_depth"], 1)
        self.assertEqual(jobs["sink-d"]["topological_depth"], 2)
        self.assertEqual(jobs["root-a"]["transitive_dependents"], ["branch-b", "branch-c", "sink-d"])
        self.assertEqual(jobs["sink-d"]["transitive_prerequisites"], ["branch-b", "branch-c", "root-a"])
        # sink-d is queued from m=12..29 (18 minutes total), never double-counted even while both B & C unconfirmed (m=12..24).
        self.assertEqual(jobs["sink-d"]["queued_minutes"], 18)
        self.assertEqual(jobs["sink-d"]["dwell_by_reason"]["unconfirmed_prerequisite"], 18)
        self.assertEqual(jobs["sink-d"]["cascade_only_queued_minutes"], 18)
        # Edge attribution credits B for m=12..24 (13) and C for m=12..29 (18).
        self.assertEqual(jobs["branch-b"]["downstream_edge_issue_minutes"], 13)
        self.assertEqual(jobs["branch-c"]["downstream_edge_issue_minutes"], 18)

        # 2. Boundary horizon = 0 with unconfirmed job at minute 0.
        h0_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "zero-min",
                    "jobs": [{"id": "job-0", "ready_minute": 0, "due_minute": 0}],
                    "handoffs": [{"job_id": "job-0", "completed_minute": 0, "evidence_recorded": False}],
                }
            ],
        }
        rep_h0 = ql.analyze_document(
            h0_doc,
            input_name="h0.json",
            input_sha256=sha_zero,
            input_bytes=50,
            horizon=0,
            include_latency_sweep=False,
        )
        self.assertEqual(ql.verify_brute_force_parity(h0_doc, rep_h0), [])
        self.assertEqual(rep_h0["observed_snapshot_minutes"], 1)
        j0 = rep_h0["scenarios"][0]["job_lifecycles"][0]
        self.assertEqual(j0["queued_minutes"], 1)
        self.assertEqual(j0["queued_intervals"], [{"start_minute": 0, "end_minute": 0, "duration_minutes": 1}])
        self.assertIs(j0["remains_queued_at_horizon"], True)

        # 3. Empty handoffs list & due_minute = 0 (pending at 0, overdue at 1).
        empty_h_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "no-handoffs",
                    "jobs": [
                        {"id": "immediate-due", "ready_minute": 0, "due_minute": 0},
                        {"id": "later-due", "ready_minute": 5, "due_minute": 10},
                    ],
                    "handoffs": [],
                }
            ],
        }
        rep_empty = ql.analyze_document(
            empty_h_doc,
            input_name="empty.json",
            input_sha256=sha_zero,
            input_bytes=50,
        )
        self.assertEqual(ql.verify_brute_force_parity(empty_h_doc, rep_empty), [])
        self.assertEqual(rep_empty["horizon_minute"], 11)
        self.assertEqual(rep_empty["receipt_latency_sweep"]["rows"][0]["shifted_handoff_count"], 0)
        em_jobs = {j["job_id"]: j for j in rep_empty["scenarios"][0]["job_lifecycles"]}
        self.assertEqual(em_jobs["immediate-due"]["queued_minutes"], 11)  # m=1..11
        self.assertEqual(em_jobs["later-due"]["queued_minutes"], 1)  # m=11 only

        # 4. Boundary due_minute == audit.MAX_MINUTE (10080) with missing handoff never calls as_of=10081.
        max_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "max-due",
                    "jobs": [{"id": "job-max", "ready_minute": 10075, "due_minute": audit.MAX_MINUTE}],
                    "handoffs": [],
                }
            ],
        }
        rep_max = ql.analyze_document(
            max_doc,
            input_name="max.json",
            input_sha256=sha_zero,
            input_bytes=50,
            include_latency_sweep=False,
        )
        # Exact earliest steady-state minute is 10075 (not_ready -> pending; never overdue <= 10080).
        self.assertEqual(rep_max["horizon_minute"], 10075)
        self.assertEqual(
            audit.audit_document(max_doc, as_of=10075),
            audit.audit_document(max_doc, as_of=audit.MAX_MINUTE),
        )
        self.assertNotEqual(
            audit.audit_document(max_doc, as_of=10074),
            audit.audit_document(max_doc, as_of=10075),
        )
        j_max = rep_max["scenarios"][0]["job_lifecycles"][0]
        self.assertEqual(j_max["queued_minutes"], 0)
        self.assertEqual(j_max["status_at_horizon"], "pending")

        # Explicit horizon == MAX_MINUTE (10080) also succeeds cleanly without calling 10081.
        rep_max_explicit = ql.analyze_document(
            max_doc,
            input_name="max.json",
            input_sha256=sha_zero,
            input_bytes=50,
            horizon=audit.MAX_MINUTE,
            include_latency_sweep=False,
        )
        self.assertEqual(rep_max_explicit["horizon_minute"], audit.MAX_MINUTE)
        self.assertIs(rep_max_explicit["horizon_truncates_events"], False)
        self.assertEqual(rep_max_explicit["scenarios"][0]["job_lifecycles"][0]["queued_minutes"], 0)

        # Early completion with distant due_minute reaches steady state at completion, not due_minute + 1.
        early_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "early-complete",
                    "jobs": [{"id": "j1", "ready_minute": 0, "due_minute": 10000}],
                    "handoffs": [{"job_id": "j1", "completed_minute": 10, "evidence_recorded": False}],
                }
            ],
        }
        rep_early = ql.analyze_document(
            early_doc,
            input_name="early.json",
            input_sha256=sha_zero,
            input_bytes=80,
            horizon=100,
            include_latency_sweep=False,
        )
        self.assertEqual(rep_early["document_steady_state_minute"], 10)
        self.assertIs(rep_early["horizon_truncates_events"], False)
        self.assertEqual(ql.verify_brute_force_parity(early_doc, rep_early), [])

        # 5. Simultaneous dual-cause overlap (unconfirmed + unconfirmed_prerequisite).
        doc_ret, raw_ret, sha_ret = ql.read_handoffs_file(
            ROOT / "examples/multi-job-retrieval-handoffs.json"
        )
        rep_ret = ql.analyze_document(
            doc_ret,
            input_name="examples/multi-job-retrieval-handoffs.json",
            input_sha256=sha_ret,
            input_bytes=len(raw_ret),
        )
        ret_jobs = {j["job_id"]: j for j in rep_ret["scenarios"][0]["job_lifecycles"]}
        r2 = ret_jobs["retrieval-02"]
        self.assertEqual(r2["queued_minutes"], 21)
        self.assertEqual(r2["own_cause_queued_minutes"], 21)
        self.assertEqual(r2["cascade_only_queued_minutes"], 0)
        self.assertEqual(r2["dwell_by_reason"]["unconfirmed"], 21)
        self.assertEqual(r2["dwell_by_reason"]["unconfirmed_prerequisite"], 21)

        # 6. Explicit evidence_minute == completed_minute (zero lag, in delayed_only scope).
        zero_lag_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "zero-lag",
                    "jobs": [{"id": "j1", "ready_minute": 0, "due_minute": 25}],
                    "handoffs": [
                        {
                            "job_id": "j1",
                            "completed_minute": 20,
                            "evidence_recorded": True,
                            "evidence_minute": 20,
                        }
                    ],
                }
            ],
        }
        rep_zl = ql.analyze_document(
            zero_lag_doc,
            input_name="zero-lag.json",
            input_sha256=sha_zero,
            input_bytes=80,
            latency_deltas=(0, 5),
            latency_scope=ql.LATENCY_SCOPE_DELAYED_ONLY,
        )
        self.assertEqual(ql.verify_brute_force_parity(zero_lag_doc, rep_zl), [])
        j1_zl = rep_zl["scenarios"][0]["job_lifecycles"][0]
        self.assertEqual(j1_zl["evidence_latency_minutes"], 0)
        self.assertEqual(j1_zl["queued_minutes"], 0)
        self.assertEqual(rep_zl["receipt_latency_sweep"]["rows"][1]["shifted_handoff_count"], 1)
        self.assertEqual(
            rep_zl["receipt_latency_sweep"]["rows"][1]["extra_queue_job_minutes_vs_baseline"], 5
        )

        # 7. verify_brute_force_parity catches tampered or empty transitions AND metadata/job tampers.
        tampered_empty = copy.deepcopy(rep_zl)
        tampered_empty["scenarios"][0]["transitions"] = []
        self.assertTrue(ql.verify_brute_force_parity(zero_lag_doc, tampered_empty))

        tampered_bad_q = copy.deepcopy(rep_zl)
        tampered_bad_q["scenarios"][0]["summary"]["total_queue_job_minutes"] = 999
        self.assertTrue(ql.verify_brute_force_parity(zero_lag_doc, tampered_bad_q))

        doc_de_t, raw_de_t, sha_de_t = ql.read_handoffs_file(ROOT / "handoffs-with-delayed-evidence.json")
        rep_de_t = ql.analyze_document(
            doc_de_t,
            input_name="handoffs-with-delayed-evidence.json",
            input_sha256=sha_de_t,
            input_bytes=len(raw_de_t),
        )
        for desc, mutator in (
            ("first_queued_minute", lambda r: r["scenarios"][0]["job_lifecycles"][0].__setitem__("first_queued_minute", 999)),
            ("final_cleared_minute", lambda r: r["scenarios"][0]["job_lifecycles"][0].__setitem__("final_cleared_minute", 999)),
            ("queue_entry_count", lambda r: r["scenarios"][0]["job_lifecycles"][0].__setitem__("queue_entry_count", 99)),
            ("remains_queued_at_horizon", lambda r: r["scenarios"][0]["job_lifecycles"][0].__setitem__("remains_queued_at_horizon", True)),
            ("status_at_horizon", lambda r: r["scenarios"][0]["job_lifecycles"][0].__setitem__("status_at_horizon", "overdue")),
            ("document_summary", lambda r: r["document_summary"].__setitem__("total_queue_job_minutes", 9999)),
            ("root_cause_prerequisites", lambda r: r["scenarios"][0]["cascade_analysis"].__setitem__("root_cause_prerequisites", [])),
        ):
            with self.subTest(tamper=desc):
                tampered = copy.deepcopy(rep_de_t)
                mutator(tampered)
                self.assertTrue(ql.verify_brute_force_parity(doc_de_t, tampered))

    def test_multi_cause_overlap_and_randomized_dag_differential_parity(self):
        # Single job simultaneously experiencing all 4 causes across 3 prerequisites + multi-scenario doc.
        multi_cause_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "sc-all-causes",
                    "jobs": [
                        {"id": "p-missing", "ready_minute": 0, "due_minute": 10},
                        {"id": "p-unconf", "ready_minute": 0, "due_minute": 10},
                        {"id": "p-late-order", "ready_minute": 0, "due_minute": 30},
                        {
                            "id": "target-j",
                            "ready_minute": 5,
                            "due_minute": 12,
                            "depends_on": ["p-missing", "p-unconf", "p-late-order"],
                        },
                    ],
                    "handoffs": [
                        {"job_id": "p-unconf", "completed_minute": 5, "evidence_recorded": False},
                        {"job_id": "p-late-order", "completed_minute": 25, "evidence_recorded": True, "evidence_minute": 30},
                        {"job_id": "target-j", "completed_minute": 15, "evidence_recorded": False},
                    ],
                },
                {
                    "id": "sc-delayed-clear",
                    "jobs": [
                        {"id": "d1", "ready_minute": 0, "due_minute": 20},
                        {"id": "d2", "ready_minute": 5, "due_minute": 25, "depends_on": ["d1"]},
                    ],
                    "handoffs": [
                        {"job_id": "d1", "completed_minute": 10, "evidence_recorded": True, "evidence_minute": 22},
                        {"job_id": "d2", "completed_minute": 12, "evidence_recorded": True},
                    ],
                },
            ],
        }
        rep_mc = ql.analyze_document(
            multi_cause_doc, input_name="mc.json", input_sha256="0" * 64, input_bytes=200
        )
        self.assertEqual(ql.verify_brute_force_parity(multi_cause_doc, rep_mc), [])
        tj = {j["job_id"]: j for j in rep_mc["scenarios"][0]["job_lifecycles"]}["target-j"]
        self.assertEqual(tj["dwell_by_reason"]["overdue"], 2)  # m=13..14
        self.assertEqual(tj["dwell_by_reason"]["unconfirmed"], 16)  # m=15..30
        self.assertEqual(tj["dwell_by_reason"]["missing_prerequisite_handoff"], 16)  # m=15..30
        self.assertEqual(tj["dwell_by_reason"]["unconfirmed_prerequisite"], 16)  # m=15..30
        self.assertEqual(tj["dwell_by_reason"]["handoff_before_prerequisite"], 6)  # m=25..30
        self.assertEqual(tj["queued_minutes"], 18)  # m=13..30
        self.assertEqual(tj["own_cause_queued_minutes"], 18)
        self.assertEqual(tj["cascade_only_queued_minutes"], 0)

        # Minute-0 dependency completion boundary.
        m0_dep = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "m0-dep",
                    "jobs": [
                        {"id": "p0", "ready_minute": 0, "due_minute": 0},
                        {"id": "c0", "ready_minute": 0, "due_minute": 0, "depends_on": ["p0"]},
                    ],
                    "handoffs": [
                        {"job_id": "p0", "completed_minute": 0, "evidence_recorded": True, "evidence_minute": 5},
                        {"job_id": "c0", "completed_minute": 0, "evidence_recorded": True, "evidence_minute": 0},
                    ],
                }
            ],
        }
        for h in (0, 4, 5, None):
            rep_m0 = ql.analyze_document(
                m0_dep,
                input_name="m0.json",
                input_sha256="0" * 64,
                input_bytes=100,
                horizon=h,
                include_latency_sweep=(h is None),
            )
            self.assertEqual(ql.verify_brute_force_parity(m0_dep, rep_m0), [])

        # Deterministic randomized differential fuzzing against unmodified audit.audit().
        rng = random.Random(20261213)
        for trial in range(40):
            n_jobs = rng.randint(1, 10)
            jobs = []
            handoffs = []
            for j_idx in range(n_jobs):
                jid = f"j{j_idx}"
                ready = rng.choice([0, 0, rng.randint(0, 25)])
                due = rng.choice([ready, min(45, ready + rng.randint(0, 20))])
                job = {"id": jid, "ready_minute": ready, "due_minute": due}
                if j_idx > 0:
                    prereqs = [f"j{k}" for k in range(j_idx) if rng.random() < 0.35]
                    if prereqs:
                        job["depends_on"] = prereqs
                jobs.append(job)
                if rng.random() < 0.8:
                    comp = rng.choice([ready, due, min(60, ready + rng.randint(0, 25))])
                    ev_rec = rng.random() < 0.7
                    h_row = {"job_id": jid, "completed_minute": comp, "evidence_recorded": ev_rec}
                    if ev_rec and rng.random() < 0.55:
                        h_row["evidence_minute"] = rng.choice([comp, min(75, comp + rng.randint(0, 15))])
                    handoffs.append(h_row)
            doc = {"schema": audit.SCHEMA_ID, "scenarios": [{"id": f"fuzz-{trial}", "jobs": jobs, "handoffs": handoffs}]}
            rep_f = ql.analyze_document(
                doc,
                input_name="fuzz.json",
                input_sha256="0" * 64,
                input_bytes=100,
                latency_deltas=(0, 5, 15),
                latency_scope=rng.choice(ql.LATENCY_SCOPES),
            )
            self.assertEqual(ql.verify_brute_force_parity(doc, rep_f), [])

    def test_receipt_latency_sweep_bounds_and_validation(self):
        # Near MAX_MINUTE boundary: 10070 + 10 == 10080 succeeds; 10070 + 11 == 10081 fails closed.
        near_max = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                {
                    "id": "near-max",
                    "jobs": [{"id": "j1", "ready_minute": 10000, "due_minute": 10070}],
                    "handoffs": [
                        {
                            "job_id": "j1",
                            "completed_minute": 10060,
                            "evidence_recorded": True,
                            "evidence_minute": 10070,
                        }
                    ],
                }
            ],
        }
        sw_ok = ql.sweep_receipt_latency(near_max, deltas=(0, 10), scope=ql.LATENCY_SCOPE_DELAYED_ONLY)
        self.assertEqual(sw_ok["sweep_horizon_minute"], audit.MAX_MINUTE)
        self.assertEqual(sw_ok["rows"][1]["extra_queue_job_minutes_vs_baseline"], 10)

        with self.assertRaises(ql.ValidationError):
            ql.sweep_receipt_latency(near_max, deltas=(0, 11), scope=ql.LATENCY_SCOPE_DELAYED_ONLY)

        # Delta list omitting 0 still computes exact extra minutes vs baseline.
        doc_de, _, _ = ql.read_handoffs_file(ROOT / "handoffs-with-delayed-evidence.json")
        sw_no_zero = ql.sweep_receipt_latency(
            doc_de, deltas=(10, 25), scope=ql.LATENCY_SCOPE_DELAYED_ONLY
        )
        self.assertEqual([r["delta_minutes"] for r in sw_no_zero["rows"]], [10, 25])
        self.assertEqual(sw_no_zero["rows"][0]["extra_queue_job_minutes_vs_baseline"], 20)
        self.assertEqual(sw_no_zero["rows"][1]["extra_queue_job_minutes_vs_baseline"], 50)

        # Explicit short horizon records receipts_past_horizon_count > 0.
        sw_trunc = ql.sweep_receipt_latency(
            doc_de, deltas=(0, 10), scope=ql.LATENCY_SCOPE_DELAYED_ONLY, horizon=45
        )
        self.assertEqual(sw_trunc["rows"][0]["receipts_past_horizon_count"], 0)
        self.assertEqual(sw_trunc["rows"][1]["receipts_past_horizon_count"], 1)

        # Invalid parameters rejected cleanly.
        for bad_deltas in ([], [5, 5], [-1], [True], [audit.MAX_MINUTE + 1]):
            with self.subTest(bad_deltas=bad_deltas):
                with self.assertRaises(ql.UsageError):
                    ql.sweep_receipt_latency(doc_de, deltas=bad_deltas)
        with self.assertRaises(ql.UsageError):
            ql.sweep_receipt_latency(doc_de, scope="bogus")
        with self.assertRaises(ql.UsageError):
            ql.analyze_document(
                doc_de, input_name=f"{HOST_MARKER}evil.json", input_sha256="0" * 64, input_bytes=10
            )
        with self.assertRaises(ql.UsageError):
            ql.analyze_document(
                doc_de, input_name="/tmp/abs.json", input_sha256="0" * 64, input_bytes=10
            )


class QueueLifecycleStrictAuditAndCLITests(unittest.TestCase):
    def test_strict_audit_matches_audit_py_and_rejects_py39_and_io_hazards(self):
        # 1. Exact parity on delayed-evidence compare_from=41 as_of=42
        proc = _run_cli(
            "strict-audit",
            "handoffs-with-delayed-evidence.json",
            "--compare-from",
            "41",
            "--as-of",
            "42",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["schema"], ql.STRICT_AUDIT_SCHEMA)
        self.assertEqual(parsed["as_of_minute"], 42)
        self.assertEqual(parsed["compare_from_minute"], 41)
        self.assertEqual(parsed["bg_gates_status"], "BG-001..015 UNRESOLVED")
        self.assertEqual(parsed["authorizes"], [])
        for flag, expected in ql.FAIL_CLOSED_FLAGS.items():
            self.assertIs(parsed[flag], expected)

        doc = json.loads((ROOT / "handoffs-with-delayed-evidence.json").read_text(encoding="utf-8"))
        expected_audits = audit.audit_document(doc, as_of=42)
        for sc, cur in zip(doc["scenarios"], expected_audits):
            earlier = audit.audit(sc, as_of=41)["review_queue"]
            cur["review_queue_changes"] = audit.review_queue_changes(earlier, cur["review_queue"])
        self.assertEqual(parsed["audits"], expected_audits)

        # Unconditional strict-audit (no --as-of) and equal compare_from == as_of == 0
        p_uncond = _run_cli("strict-audit", "handoffs.json")
        self.assertEqual(p_uncond.returncode, 0, p_uncond.stderr)
        uncond_doc = json.loads(p_uncond.stdout)
        self.assertNotIn("as_of_minute", uncond_doc)
        self.assertNotIn("compare_from_minute", uncond_doc)
        self.assertEqual(
            uncond_doc["audits"],
            audit.audit_document(json.loads((ROOT / "handoffs.json").read_text(encoding="utf-8"))),
        )

        p_zero_eq = _run_cli(
            "strict-audit", "handoffs.json", "--compare-from", "0", "--as-of", "0"
        )
        self.assertEqual(p_zero_eq.returncode, 0, p_zero_eq.stderr)
        z_doc = json.loads(p_zero_eq.stdout)
        self.assertEqual(z_doc["as_of_minute"], 0)
        self.assertEqual(z_doc["compare_from_minute"], 0)
        for sc_rep in z_doc["audits"]:
            self.assertEqual(sc_rep["review_queue_changes"]["entered"], [])
            self.assertEqual(sc_rep["review_queue_changes"]["cleared"], [])

        # Boolean minute rejected by Python API
        with self.assertRaises(ql.UsageError):
            ql.run_strict_audit_file(ROOT / "handoffs.json", as_of=True)
        with self.assertRaises(ql.UsageError):
            ql.run_strict_audit_file(ROOT / "handoffs.json", as_of=10, compare_from=False)

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)

            # 2. >4300-digit integer rejected portably even on Python 3.9 (exit 1)
            big_int = tmp / "big-int.json"
            big_int.write_text(
                '{"schema": "synthetic-aerial-handoffs/1", "scenarios": [{"id": "s1", '
                '"jobs": [{"id": "j1", "ready_minute": 0, "due_minute": '
                + ("9" * 5000)
                + '}], "handoffs": []}]}',
                encoding="utf-8",
            )
            p_big = _run_cli("strict-audit", str(big_int))
            self.assertEqual(p_big.returncode, 1)
            self.assertIn("VALIDATION_ERROR", p_big.stderr)

            # 3. Duplicate key, NaN, overflowing float, invalid UTF-8, deep nesting rejected (exit 1)
            dup = tmp / "dup.json"
            dup.write_text('{"schema": "synthetic-aerial-handoffs/1", "schema": "x"}\n', encoding="utf-8")
            not_created = tmp / "must-not-exist.json"
            self.assertEqual(_run_cli("analyze", str(dup), "--out", str(not_created)).returncode, 1)
            self.assertFalse(not_created.exists(), "--out must not be created when input validation fails")

            nan_file = tmp / "nan.json"
            nan_file.write_text('{"schema": NaN}\n', encoding="utf-8")
            self.assertEqual(_run_cli("strict-audit", str(nan_file)).returncode, 1)

            ovf_file = tmp / "overflow.json"
            ovf_file.write_text('{"schema": 1e400}\n', encoding="utf-8")
            self.assertEqual(_run_cli("strict-audit", str(ovf_file)).returncode, 1)

            bad_utf8 = tmp / "bad-utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe{}")
            self.assertEqual(_run_cli("strict-audit", str(bad_utf8)).returncode, 1)

            deep_json = tmp / "deep.json"
            deep_json.write_text("[" * 70 + "]" * 70, encoding="utf-8")
            self.assertEqual(_run_cli("strict-audit", str(deep_json)).returncode, 1)

            # Oversized input (> 1,000,000 bytes) rejected with UNSAFE_IO (exit 2)
            huge = tmp / "huge.json"
            huge.write_bytes(b" " * (ql.MAX_INPUT_BYTES + 1))
            p_huge = _run_cli("analyze", str(huge), "--out", str(not_created))
            self.assertEqual(p_huge.returncode, 2)
            self.assertIn("UNSAFE_IO", p_huge.stderr)
            self.assertFalse(not_created.exists())

            # 4. Symlink input, symlinked parent, FIFO, directory, trailing slash rejected (exit 2)
            real_sub = tmp / "real"
            real_sub.mkdir()
            real_log = real_sub / "handoffs.json"
            shutil.copy2(ROOT / "handoffs.json", real_log)

            sym_log = tmp / "link.json"
            os.symlink(real_log, sym_log)
            p_sym = _run_cli("strict-audit", str(sym_log))
            self.assertEqual(p_sym.returncode, 2)
            self.assertIn("UNSAFE_IO", p_sym.stderr)

            sym_parent = tmp / "sym-dir"
            os.symlink(real_sub, sym_parent)
            p_sp = _run_cli("analyze", str(sym_parent / "handoffs.json"))
            self.assertEqual(p_sp.returncode, 2)
            self.assertIn("UNSAFE_IO", p_sp.stderr)

            p_slash = _run_cli("strict-audit", f"{real_log}/")
            self.assertEqual(p_slash.returncode, 2)
            self.assertIn("UNSAFE_IO", p_slash.stderr)

            p_dir = _run_cli("analyze", str(real_sub))
            self.assertEqual(p_dir.returncode, 2)
            self.assertIn("UNSAFE_IO", p_dir.stderr)

            if hasattr(os, "mkfifo"):
                fifo = tmp / "pipe.json"
                os.mkfifo(fifo)
                p_fifo = _run_cli("strict-audit", str(fifo), timeout=5)
                self.assertEqual(p_fifo.returncode, 2)
                self.assertIn("UNSAFE_IO", p_fifo.stderr)

            # 5. SHA-256 pin mismatch (exit 1) & malformed SHA-256 (exit 2)
            p_wrong_sha = _run_cli("analyze", str(real_log), "--expect-sha256", "0" * 64)
            self.assertEqual(p_wrong_sha.returncode, 1)
            self.assertIn("VALIDATION_ERROR", p_wrong_sha.stderr)

            p_bad_sha = _run_cli("analyze", str(real_log), "--expect-sha256", "not-hex")
            self.assertEqual(p_bad_sha.returncode, 2)
            self.assertIn("USAGE_ERROR", p_bad_sha.stderr)

            # 6. Invalid --compare-from usage (exit 2)
            self.assertEqual(
                _run_cli("strict-audit", str(real_log), "--compare-from", "10").returncode, 2
            )
            self.assertEqual(
                _run_cli(
                    "strict-audit", str(real_log), "--compare-from", "20", "--as-of", "10"
                ).returncode,
                2,
            )
            self.assertEqual(
                _run_cli("analyze", str(real_log), "--horizon", "-1").returncode, 2
            )
            # --no-latency-sweep still rejects invalid --latency-deltas (exit 2)
            p_bad_delta = _run_cli(
                "analyze", str(real_log), "--no-latency-sweep", "--latency-deltas", "-5"
            )
            self.assertEqual(p_bad_delta.returncode, 2)
            self.assertIn("USAGE_ERROR", p_bad_delta.stderr)
            p_dup_delta = _run_cli(
                "analyze", str(real_log), "--no-latency-sweep", "--latency-deltas", "5", "5"
            )
            self.assertEqual(p_dup_delta.returncode, 2)
            self.assertIn("USAGE_ERROR", p_dup_delta.stderr)

            # Non-ASCII, spaces, and relative ../ paths work cleanly; host-path filename fails closed.
            space_dir = tmp / "sub dir"
            space_dir.mkdir()
            for fname in ("my file.json", "über-log.json"):
                target_f = space_dir / fname
                shutil.copy2(ROOT / "handoffs.json", target_f)
                p_ok_name = _run_cli("strict-audit", str(target_f))
                self.assertEqual(p_ok_name.returncode, 0, p_ok_name.stderr)
            p_rel = _run_cli(
                "analyze", "../sub dir/my file.json", "--no-latency-sweep", cwd=space_dir
            )
            self.assertEqual(p_rel.returncode, 0, p_rel.stderr)
            win_name = space_dir / ("C:\\" + "Users" + "\\alice.json")
            shutil.copy2(ROOT / "handoffs.json", win_name)
            p_win = _run_cli("strict-audit", str(win_name))
            self.assertEqual(p_win.returncode, 2)
            self.assertIn("USAGE_ERROR", p_win.stderr)

            # CLI stderr redacts host home / workspace paths.
            home_probe = "/" + "home/alice/nonexistent/handoffs.json"
            p_home = _run_cli("analyze", home_probe)
            self.assertEqual(p_home.returncode, 2)
            self.assertNotIn("/" + "home/alice", p_home.stderr)
            self.assertIn("<host>", p_home.stderr)

    def test_large_graph_scaling_and_uniform_output_byte_cap(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)

            def _make_chain(n_jobs: int) -> Path:
                jobs = []
                handoffs = []
                for i in range(n_jobs):
                    jid = f"job-{i:04d}"
                    j = {"id": jid, "ready_minute": i * 2, "due_minute": i * 2 + 10}
                    if i > 0:
                        j["depends_on"] = [f"job-{i - 1:04d}"]
                    jobs.append(j)
                    handoffs.append(
                        {
                            "job_id": jid,
                            "completed_minute": i * 2 + 12,
                            "evidence_recorded": True,
                            "evidence_minute": i * 2 + 20,
                        }
                    )
                p = tmp / f"chain-{n_jobs}.json"
                p.write_text(
                    json.dumps({"schema": audit.SCHEMA_ID, "scenarios": [{"id": "s", "jobs": jobs, "handoffs": handoffs}]}),
                    encoding="utf-8",
                )
                return p

            # 100-job chain fits cleanly under 2 MiB and matches identically on stdout and --out.
            p100 = _make_chain(100)
            out100 = tmp / "out100.json"
            r100_std = _run_cli("analyze", str(p100), timeout=15)
            r100_out = _run_cli("analyze", str(p100), "--out", str(out100), timeout=15)
            self.assertEqual(r100_std.returncode, 0, r100_std.stderr)
            self.assertEqual(r100_out.returncode, 0, r100_out.stderr)
            self.assertEqual(out100.read_text(encoding="utf-8"), r100_std.stdout)

            # 250-job chain exceeds MAX_OUTPUT_BYTES: MUST fail closed identically on stdout AND --out!
            p250 = _make_chain(250)
            out250 = tmp / "out250.json"
            r250_std = _run_cli("analyze", str(p250), timeout=15)
            r250_out = _run_cli("analyze", str(p250), "--out", str(out250), timeout=15)
            self.assertEqual(r250_std.returncode, 2)
            self.assertEqual(r250_out.returncode, 2)
            self.assertIn("REPORT_WRITE_FAILED", r250_std.stderr)
            self.assertIn("REPORT_WRITE_FAILED", r250_out.stderr)
            self.assertEqual(r250_std.stdout, "")
            self.assertEqual(r250_out.stdout, "")
            self.assertFalse(out250.exists())

            # 500-job chain succeeds cleanly on strict-audit (bounded under 4 MiB).
            p500 = _make_chain(500)
            out500 = tmp / "sa500.json"
            r500_sa = _run_cli("strict-audit", str(p500), "--as-of", "50", "--out", str(out500), timeout=15)
            self.assertEqual(r500_sa.returncode, 0, r500_sa.stderr)
            self.assertEqual(out500.read_text(encoding="utf-8"), r500_sa.stdout)

    def test_cli_out_safety_exclusive_and_atomic(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            out_analyze = tmp / "lifecycle.json"
            p_ok = _run_cli(
                "analyze",
                "handoffs-with-delayed-evidence.json",
                "--out",
                str(out_analyze),
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertEqual(out_analyze.read_text(encoding="utf-8"), p_ok.stdout)

            # Exclusive create-new refuses existing file (exit 2)
            p_exists = _run_cli(
                "analyze",
                "handoffs-with-delayed-evidence.json",
                "--out",
                str(out_analyze),
            )
            self.assertEqual(p_exists.returncode, 2)
            self.assertIn("REPORT_WRITE_FAILED", p_exists.stderr)

            # strict-audit --out roundtrip & exclusive refusal
            out_sa = tmp / "strict-audit.json"
            p_sa = _run_cli(
                "strict-audit",
                "handoffs.json",
                "--as-of",
                "50",
                "--out",
                str(out_sa),
            )
            self.assertEqual(p_sa.returncode, 0, p_sa.stderr)
            self.assertEqual(out_sa.read_text(encoding="utf-8"), p_sa.stdout)
            self.assertEqual(
                _run_cli("strict-audit", "handoffs.json", "--as-of", "50", "--out", str(out_sa)).returncode,
                2,
            )

            # Trailing '/', '/.', symlink, and symlinked parent refused on analyze/check --out
            real_sub = tmp / "real-out"
            real_sub.mkdir()
            sym_parent = tmp / "sym-out-parent"
            os.symlink(real_sub, sym_parent)
            sym_file = tmp / "sym-out.json"
            os.symlink(out_analyze, sym_file)

            for cmd_prefix in (
                ("analyze", "handoffs.json"),
                ("strict-audit", "handoffs.json"),
                ("check",),
            ):
                for bad_out in (
                    str(sym_file),
                    str(sym_parent / "new.json"),
                    f"{tmp / 'dir_slash'}/",
                    f"{tmp / 'dir_dot'}/.",
                ):
                    with self.subTest(cmd=cmd_prefix[0], bad_out=bad_out):
                        p = _run_cli(*cmd_prefix, "--out", bad_out)
                        self.assertEqual(p.returncode, 2)
                        self.assertIn("REPORT_WRITE_FAILED", p.stderr)

            # check --out writes atomically and leaves zero .tmp files
            check_out = tmp / "nested" / "check.json"
            p_chk = _run_cli("check", "--json", "--out", str(check_out))
            self.assertEqual(p_chk.returncode, 0, p_chk.stderr)
            self.assertEqual(check_out.read_text(encoding="utf-8"), p_chk.stdout)
            self.assertEqual(list(check_out.parent.glob("*.tmp")), [])


class QueueLifecycleCheckAdversarialTests(unittest.TestCase):
    def test_isolated_repo_check_tamper_symlink_and_tristate_semantics(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            repo = _copy_minimal_repo(base)

            # 1. Clean isolated repo passes with anchored=False
            clean = ql.evaluate_check(repo)
            self.assertIs(clean["valid"], True, clean["errors"])
            self.assertIs(clean["unsafe_io"], False)
            self.assertIs(clean["repo_root"]["anchored"], False)
            self.assertEqual(clean["checks"], {k: ql.CHECK_PASS for k in ql.CHECK_KEYS})
            serialized = ql.canonical_json_bytes(clean).decode("utf-8")
            self.assertNotIn(HOST_MARKER, serialized)
            self.assertNotIn(str(repo), serialized)

            # 2. Tampering handoffs.json fails pinned_inputs & keeps partial checks not_evaluated (no false pass)
            hf = repo / "handoffs.json"
            orig_hf = hf.read_bytes()
            hf.write_bytes(orig_hf + b"\n")
            rep_tamper = ql.evaluate_check(repo)
            self.assertIs(rep_tamper["valid"], False)
            self.assertIs(rep_tamper["unsafe_io"], False)
            self.assertEqual(rep_tamper["checks"]["pinned_inputs"], ql.CHECK_FAIL)
            self.assertEqual(rep_tamper["checks"]["brute_force_parity"], ql.CHECK_NOT_EVALUATED)
            self.assertEqual(rep_tamper["checks"]["determinism"], ql.CHECK_NOT_EVALUATED)
            p_tamper = _run_cli("check", "--repo-root", str(repo))
            self.assertEqual(p_tamper.returncode, 1)
            self.assertIn("FAIL:", p_tamper.stderr)
            hf.write_bytes(orig_hf)

            # 3. Tampering audit.py fails pinned_inputs (exit 1)
            aud = repo / "audit.py"
            orig_aud = aud.read_bytes()
            aud.write_bytes(orig_aud + b"# drift\n")
            rep_aud = ql.evaluate_check(repo)
            self.assertIs(rep_aud["valid"], False)
            self.assertEqual(rep_aud["checks"]["pinned_inputs"], ql.CHECK_FAIL)
            aud.write_bytes(orig_aud)

            # 4. Symlinked fixture fails unsafe_io=True, strict_regular_file=fail, exit 2, zero path leak
            outside = base / "outside-handoffs.json"
            outside.write_bytes(orig_hf)
            hf.unlink()
            os.symlink(outside, hf)
            rep_sym = ql.evaluate_check(repo)
            self.assertIs(rep_sym["valid"], False)
            self.assertIs(rep_sym["unsafe_io"], True)
            self.assertEqual(rep_sym["checks"]["strict_regular_file"], ql.CHECK_FAIL)
            ser_sym = ql.canonical_json_bytes(rep_sym).decode("utf-8")
            self.assertNotIn(str(repo), ser_sym)
            self.assertNotIn(HOST_MARKER, ser_sym)
            p_sym = _run_cli("check", "--repo-root", str(repo))
            self.assertEqual(p_sym.returncode, 2)
            self.assertIn("UNSAFE_IO", p_sym.stderr)
            hf.unlink()
            hf.write_bytes(orig_hf)

            # 5. FIFO fixture inside isolated repo fails non-blocking with unsafe_io=True (exit 2)
            if hasattr(os, "mkfifo"):
                hf.unlink()
                os.mkfifo(hf)
                p_fifo = _run_cli("check", "--repo-root", str(repo), timeout=5)
                self.assertEqual(p_fifo.returncode, 2)
                self.assertIn("UNSAFE_IO", p_fifo.stderr)
                hf.unlink()
                hf.write_bytes(orig_hf)

            # 6. Symlinked parent directory (examples/) fails no_symlink_parent=fail, unsafe_io=True, exit 2
            outside_examples = base / "outside-examples"
            shutil.move(str(repo / "examples"), str(outside_examples))
            os.symlink(outside_examples, repo / "examples")
            rep_sp = ql.evaluate_check(repo)
            self.assertIs(rep_sp["valid"], False)
            self.assertIs(rep_sp["unsafe_io"], True)
            self.assertEqual(rep_sp["checks"]["no_symlink_parent"], ql.CHECK_FAIL)
            ser_sp = ql.canonical_json_bytes(rep_sp).decode("utf-8")
            self.assertNotIn(str(repo), ser_sp)
            self.assertNotIn(HOST_MARKER, ser_sp)
            p_sp = _run_cli("check", "--repo-root", str(repo))
            self.assertEqual(p_sp.returncode, 2)

            # 7. Invalid --repo-root (missing, empty, symlinked, trailing-slash symlink, symlinked parent) exits 2
            sym_root = base / "sym-root"
            os.symlink(repo, sym_root)
            real_parent = base / "real-parent"
            real_parent.mkdir()
            nested_repo = _copy_minimal_repo(real_parent)
            sym_root_parent = base / "sym-root-parent"
            os.symlink(real_parent, sym_root_parent)
            for bad_root in (
                str(base / "absent"),
                "",
                str(sym_root),
                f"{sym_root}/",
                f"{sym_root}/.",
                str(sym_root_parent / nested_repo.name),
            ):
                with self.subTest(bad_root=bad_root):
                    p_bad = _run_cli("check", "--repo-root", bad_root)
                    self.assertEqual(p_bad.returncode, 2)
                    self.assertIn("USAGE_ERROR", p_bad.stderr)

            with self.assertRaises(ql.UsageError):
                ql.evaluate_check(123)  # type: ignore[arg-type]

            # 8. Host-path detection and redaction work with AND without trailing slashes and remove usernames.
            for raw_sample in (
                "symlinked parent: " + "/" + "home/alice",
                "symlinked parent: " + "/" + "home/alice/repo",
                "symlinked parent: " + "/" + "Users/bob",
                "symlinked parent: " + "/" + "workspace",
                "symlinked parent: C:\\" + "Users" + "\\alice",
                "symlinked parent: C:\\" + "Users" + "\\alice\\sub",
            ):
                with self.subTest(sample=raw_sample):
                    self.assertIsNotNone(ql._find_host_path_leak(raw_sample))
                    red = ql._redact_host_paths(raw_sample, Path("/" + "home/alice/other"))
                    self.assertIsNone(ql._find_host_path_leak(red), red)
                    self.assertNotIn("alice", red)
                    self.assertNotIn("bob", red)


class QueueLifecycleWave6HygieneTests(unittest.TestCase):
    def test_check_catches_toctou_usage_error_and_redacts_custom_repo_root(self):
        with tempfile.TemporaryDirectory() as directory:
            custom_root = Path(directory) / "custom-repo"
            custom_root.mkdir()
            err_buf: list[str] = []

            def toctou_usage_error(_root):
                raise ql.UsageError(
                    f"--repo-root must not be a symlink: {custom_root}/sub and /"
                    + "home/alice/secret"
                )

            with mock.patch("queue_lifecycle.evaluate_check", side_effect=toctou_usage_error), mock.patch(
                "sys.stderr.write", side_effect=err_buf.append
            ):
                rc = ql.main(["check", "--repo-root", str(custom_root)])

            stderr_text = "".join(err_buf)
            self.assertEqual(rc, 2)
            self.assertIn("USAGE_ERROR:", stderr_text)
            self.assertNotIn(str(custom_root), stderr_text)
            self.assertNotIn("alice", stderr_text)
            self.assertIsNone(ql._find_host_path_leak(stderr_text), stderr_text)

    def test_resolve_repo_root_handles_bad_fspath_and_default_parents(self):
        class _BadPathLike:
            def __fspath__(self):
                raise TypeError("bad fspath")

        with self.assertRaises(ql.UsageError):
            ql._resolve_repo_root(_BadPathLike())  # type: ignore[arg-type]

        real_lstat = os.lstat
        default_parent = ql.REPO_ROOT.parent

        class _FakeSymStat:
            st_mode = stat.S_IFLNK | 0o777

        def fake_lstat(p):
            if Path(p) == default_parent:
                return _FakeSymStat()
            return real_lstat(p)

        with mock.patch("cli_hygiene.os.lstat", side_effect=fake_lstat):
            with self.assertRaises(ql.UsageError) as ctx:
                ql._resolve_repo_root(None)
        self.assertIn("symlinked parent", str(ctx.exception).lower())

    def test_validate_input_name_rejects_control_chars_backslashes_and_dotdot(self):
        for bad in (
            "../etc/passwd",
            "a/../b.json",
            "sub\\file.json",
            "bad\nname.json",
            "bad\tname.json",
            "bad\x7fname.json",
            "/abs/file.json",
            "rel/" + "home/alice/x.json",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ql.UsageError):
                    ql._validate_input_name(bad)

    def test_redact_host_paths_preserves_sibling_prefix_and_windows_repr(self):
        sibling = f"dir: {ROOT}-copy/a.json"
        red = ql._redact_host_paths(sibling, ROOT)
        self.assertNotIn("<repo>-copy", red)
        self.assertIsNone(ql._find_host_path_leak(red), red)

        win_repr = "invalid: 'C:\\\\" + "Users\\\\First Last\\\\project' and /" + "home/u@host/x"
        red_win = ql._redact_host_paths(win_repr, Path("/"))
        self.assertIsNone(ql._find_host_path_leak(red_win), red_win)
        self.assertNotIn("First Last", red_win)
        self.assertNotIn("u@host", red_win)

    def test_cli_preflights_bad_out_before_analyzing_or_checking(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            existing = root / "exists.json"
            existing.write_text("keep\n", encoding="utf-8")
            sym = root / "sym.json"
            os.symlink(existing, sym)

            err_buf: list[str] = []
            with mock.patch(
                "queue_lifecycle.analyze_document",
                side_effect=AssertionError("should not analyze on bad --out"),
            ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                rc = ql.main(
                    ["analyze", str(ROOT / "handoffs.json"), "--out", str(existing)]
                )
            self.assertEqual(rc, 2)
            self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))

            err_buf.clear()
            with mock.patch(
                "queue_lifecycle.evaluate_check",
                side_effect=AssertionError("should not evaluate_check on bad --out"),
            ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                rc2 = ql.main(["check", "--out", str(sym)])
            self.assertEqual(rc2, 2)
            self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))


if __name__ == "__main__":
    unittest.main()

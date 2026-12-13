import copy
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import settlement_007_contract as s7
import settlement_007_contribution as s7c
import settlement_007_dispatch_audit as da


ROOT = Path(__file__).resolve().parent
S006_DIR = ROOT / "examples" / "settlement-006"
S007_DIR = ROOT / "examples" / "settlement-007"
SCENARIO_PATH = S007_DIR / "scenario.json"
DISPATCH_AUDIT_PATH = S007_DIR / "multiday-recovery-and-16orbit-leo-audit.json"
CONTRIBUTION_PATH = S007_DIR / "operations-contribution.json"
CONTRACT_PATH = ROOT / "settlement_007_contract.py"
HANDOFFS_PATH = ROOT / "handoffs.json"

PINNED_S007_SCENARIO_BYTES = 16908
PINNED_S007_SCENARIO_SHA256 = (
    "c116fd948ed6bd31aa4b4f4145330ab20ae06b77cb656273a021050c145ab475"
)
PINNED_CONTRACT_BYTES = 107744
PINNED_CONTRACT_SHA256 = (
    "90c3245a41067833281c309ffb885be0e30c7be7a5256885f92b5f444c2f511e"
)
PINNED_DISPATCH_AUDIT_BYTES = 43824
PINNED_DISPATCH_AUDIT_SHA256 = (
    "f4b799e715b43a8cdef79fc6171737552a27a78e4d913bdef33d8757844ae4d9"
)
PINNED_S007_CONTRIBUTION_BYTES = 13085
PINNED_S007_CONTRIBUTION_SHA256 = (
    "4c3c00ae133e7ec7b0f5ca4d651b405ddf9bf944f275a392b245f6c7edff3703"
)

# Protected untouched prior invariants.
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)
PINNED_S006_SCENARIO_SHA256 = (
    "ede4fbba0218b1fc2a05c4cf329e0730f952c81094161a45395d13ed16e92ff8"
)
PINNED_S006_CONTRIBUTION_SHA256 = (
    "87ebf5fe6fb2c2653b0ab4121c4950a9546a009f976e479ff5339ebc49fb74d0"
)
PINNED_S006_AUDIT_SHA256 = (
    "d8b8784aeaaaf5347a1f45b18fd5177910f7464daa51575d3eb2f62f0d1b5f6a"
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Settlement007Tests(unittest.TestCase):
    def test_vendored_contract_pins_and_untouched_prior_artifacts(self):
        scenario_raw = SCENARIO_PATH.read_bytes()
        self.assertNotIn(b"\r", scenario_raw)
        self.assertEqual(len(scenario_raw), PINNED_S007_SCENARIO_BYTES)
        self.assertEqual(s7.sha256_bytes(scenario_raw), PINNED_S007_SCENARIO_SHA256)

        contract_raw = CONTRACT_PATH.read_bytes()
        self.assertNotIn(b"\r", contract_raw)
        self.assertEqual(len(contract_raw), PINNED_CONTRACT_BYTES)
        self.assertEqual(s7.sha256_bytes(contract_raw), PINNED_CONTRACT_SHA256)
        self.assertEqual(da.verify_vendored_contract_pin(CONTRACT_PATH), PINNED_CONTRACT_SHA256)

        # Protected untouched files remain bit-identical.
        self.assertEqual(sha256_file(HANDOFFS_PATH), PINNED_HANDOFFS_SHA256)
        self.assertEqual(sha256_file(S006_DIR / "scenario.json"), PINNED_S006_SCENARIO_SHA256)
        self.assertEqual(
            sha256_file(S006_DIR / "operations-contribution.json"),
            PINNED_S006_CONTRIBUTION_SHA256,
        )
        self.assertEqual(
            sha256_file(S006_DIR / "multisite-storm-workshop-dispatch-audit.json"),
            PINNED_S006_AUDIT_SHA256,
        )

    def test_reemit_matches_committed_artifacts_pins_and_no_host_paths(self):
        audit_obj = da.build_dispatch_audit()
        audit_bytes = s7.canonical_json_bytes(audit_obj)
        self.assertEqual(len(audit_bytes), PINNED_DISPATCH_AUDIT_BYTES)
        self.assertEqual(s7.sha256_bytes(audit_bytes), PINNED_DISPATCH_AUDIT_SHA256)
        self.assertEqual(DISPATCH_AUDIT_PATH.read_bytes(), audit_bytes)
        self.assertEqual(s7.canonical_json_bytes(da.build_dispatch_audit()), audit_bytes)

        contrib_obj = s7c.build_operations_contribution()
        contrib_bytes = s7.canonical_json_bytes(contrib_obj)
        self.assertEqual(len(contrib_bytes), PINNED_S007_CONTRIBUTION_BYTES)
        self.assertEqual(s7.sha256_bytes(contrib_bytes), PINNED_S007_CONTRIBUTION_SHA256)
        self.assertEqual(CONTRIBUTION_PATH.read_bytes(), contrib_bytes)
        self.assertEqual(
            s7.canonical_json_bytes(s7c.build_operations_contribution()), contrib_bytes
        )

        host_prefix = "/" + "workspace/"
        for path in (
            SCENARIO_PATH,
            DISPATCH_AUDIT_PATH,
            CONTRIBUTION_PATH,
            ROOT / "settlement_007_dispatch_audit.py",
            ROOT / "settlement_007_contribution.py",
            ROOT / "docs" / "settlement-007.md",
            ROOT / "test_settlement_007.py",
        ):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(host_prefix, text, f"host path leaked into {path.name}")
            self.assertNotIn(str(ROOT), text, f"repo root leaked into {path.name}")

    def test_check_window_contained_merges_overlapping_intervals_zero_double_counting(self):
        # Overlapping allowed windows [0, 60) and [30, 90) cover only 90 of 100 minutes (not 120!).
        self.assertEqual(
            da.merge_intervals([(30, 90), (0, 60), (90, 95), (120, 140), (125, 130)]),
            [(0, 95), (120, 140)],
        )
        res = da.check_window_contained(
            {"id": "test-0-100", "start_minute": 0, "end_minute": 100},
            [
                {"id": "a", "start_minute": 0, "end_minute": 60},
                {"id": "b", "start_minute": 30, "end_minute": 90},
            ],
        )
        self.assertEqual(res["covered_minutes"], 90)
        self.assertEqual(res["uncovered_minutes"], 10)
        self.assertIs(res["fully_covered_minutes"], False)
        self.assertIs(res["contained_in_merged_union"], False)
        self.assertEqual(res["merged_allowed_interval_count"], 1)

        # Duplicate identical allowed windows [0, 50) x 3 must not inflate [0, 100) to 150 min!
        res_dup = da.check_window_contained(
            {"id": "test-dup", "start_minute": 0, "end_minute": 100},
            [
                {"id": "w1", "start_minute": 0, "end_minute": 50},
                {"id": "w2", "start_minute": 0, "end_minute": 50},
                {"id": "w3", "start_minute": 0, "end_minute": 50},
            ],
        )
        self.assertEqual(res_dup["covered_minutes"], 50)
        self.assertEqual(res_dup["uncovered_minutes"], 50)
        self.assertIs(res_dup["fully_covered_minutes"], False)

        # Adjacent/overlapping windows that DO cover [10, 80) report 100% coverage cleanly.
        res_full = da.check_window_contained(
            {"id": "test-full", "start_minute": 10, "end_minute": 80},
            [
                {"id": "w1", "start_minute": 0, "end_minute": 50},
                {"id": "w2", "start_minute": 40, "end_minute": 90},
            ],
        )
        self.assertEqual(res_full["covered_minutes"], 70)
        self.assertEqual(res_full["uncovered_minutes"], 0)
        self.assertIs(res_full["fully_covered_minutes"], True)
        self.assertIs(res_full["contained_in_merged_union"], True)
        self.assertIs(res_full["contained_in_single_window"], False)

    def test_3day_post_storm_recovery_and_16orbit_leo_audit(self):
        doc, _ = s7.load_strict_json(DISPATCH_AUDIT_PATH)
        self.assertEqual(doc["schema"], "aerial-multiday-recovery-and-16orbit-leo-audit/1")
        self.assertEqual(doc["scenario_id"], "settlement-007")
        self.assertEqual(doc["scenario_sha256"], PINNED_S007_SCENARIO_SHA256)
        self.assertIs(doc["controls_robot"], False)
        self.assertIs(doc["controls_flight"], False)
        self.assertIs(doc["physical_flight_ready"], False)
        self.assertIs(doc["habitability_assessed"], False)
        self.assertIs(doc["physical_operation_authorized"], False)
        self.assertIs(doc["construction_authorized"], False)
        self.assertIs(doc["site_approved"], False)
        self.assertIs(doc["resolves_human_gate"], False)
        self.assertIs(doc["human_review_still_required"], True)
        self.assertEqual(doc["sustainability"], "not_assessed")
        self.assertEqual(doc["summary"]["total_unmitigated_collisions"], 0)

        # 1. 3-day consecutive post-storm recovery queue replay (72h via unmodified audit.py).
        rec = doc["multiday_3day_storm_recovery_audit"]
        self.assertIs(rec["handoffs_untouched"], True)
        self.assertEqual(rec["handoffs_sha256"], PINNED_HANDOFFS_SHA256)
        self.assertIs(rec["unmodified_audit_document_invoked"], True)
        self.assertIs(rec["software_auto_clears_unconfirmed_or_overdue"], False)
        self.assertIs(rec["human_adjudication_required"], True)
        self.assertEqual(rec["horizon_days"], 3)
        self.assertEqual(rec["horizon_hours"], 72)
        self.assertEqual(rec["horizon_minutes"], 4320)
        self.assertEqual(rec["total_jobs_audited_72h"], 20)
        self.assertEqual(rec["peak_cumulative_raw_audit_queue_depth"], 10)
        self.assertEqual(rec["peak_crew_review_day"], "storm-day-3")
        self.assertEqual(rec["peak_crew_review_minutes_per_day"], 50)
        self.assertEqual(rec["total_crew_review_minutes_72h"], 90)
        self.assertEqual(rec["recovery_and_review_storm_collision_count"], 0)

        days = rec["day_by_day_recovery"]
        self.assertEqual([d["day_label"] for d in days], ["storm-day-1", "storm-day-2", "storm-day-3"])
        self.assertEqual(days[0]["storm_duration_hours"], "4")
        self.assertEqual(days[1]["storm_duration_hours"], "7")
        self.assertEqual(days[1]["storm_window_day_hhmm"], "12:00-19:00")
        self.assertEqual(days[2]["storm_duration_hours"], "4")
        self.assertEqual(days[1]["carryover_out_count"], 2)
        self.assertEqual(days[1]["full_backlog_drain_minutes_from_storm_end"], 800)
        self.assertEqual(days[2]["carryover_in_count"], 2)
        self.assertEqual(days[2]["carryover_out_count"], 0)
        self.assertEqual(days[2]["crew_review_minutes_total"], 50)

        # At horizon end (as_of=4320), all 9 persistent unconfirmed/overdue exceptions remain queued in audit.py.
        end_snap = rec["checkpoints"][-1]
        self.assertEqual(end_snap["as_of_minute"], 4320)
        self.assertEqual(end_snap["review_queue_count"], 9)
        self.assertEqual(end_snap["dependency_issue_count"], 0)

        # 2. 16-orbit/day 90-min LEO (54 min sunlit / 36 min eclipse) free-flyer & S0 downlink audit.
        leo = doc["leo_16orbit_schedule_audit"]
        self.assertEqual(leo["applicability"], "limited_envelope")
        self.assertIs(leo["controls_flight"], False)
        self.assertIs(leo["controls_robot"], False)
        self.assertIs(leo["physical_flight_ready"], False)
        self.assertIs(leo["microgravity_exposed_prop_drone_claimed"], False)
        self.assertIs(leo["external_vacuum_rotorcraft_flight_claimed"], False)
        self.assertEqual(leo["leo_orbits_per_day"], 16)
        self.assertEqual(leo["leo_orbit_period_minutes"], 90)
        self.assertEqual(leo["leo_sunlit_minutes_per_orbit"], 54)
        self.assertEqual(leo["leo_eclipse_minutes_per_orbit"], 36)
        self.assertEqual(len(leo["leo_sunlit_windows"]), 16)
        self.assertEqual(len(leo["leo_eclipse_windows"]), 16)
        self.assertEqual(leo["free_flyer_minutes_per_day"], 20)
        self.assertEqual(leo["crew_supervision_minutes_per_day"], 30)
        self.assertEqual(leo["s0_downlink_count_per_day"], 18)
        self.assertEqual(leo["s0_downlink_minutes_per_day"], 90)
        self.assertIs(leo["all_sorties_strictly_inside_coarse_and_leo_sunlit"], True)
        self.assertIs(leo["all_supervision_strictly_inside_coarse_and_leo_sunlit"], True)
        self.assertIs(leo["all_downlinks_strictly_inside_leo_sunlit"], True)
        self.assertEqual(leo["leo_eclipse_collision_count"], 0)
        self.assertEqual(leo["coarse_sortie_and_supervision_eclipse_collision_count"], 0)
        self.assertEqual(leo["leo_eclipse_counterfactual_collision_count"], 3)
        self.assertIs(
            leo["check_window_contained_overlap_merge_self_check"]["zero_double_counting_verified"],
            True,
        )

        bridge = leo["coarse_to_16orbit_bridge"]
        self.assertEqual(bridge["hub_shared_bus_leo_eclipse_hours_ref"], "0.6")
        self.assertEqual(bridge["leo_16orbit_sunlit_minutes_per_day"], 864)
        self.assertEqual(bridge["leo_16orbit_eclipse_minutes_per_day"], 576)
        self.assertEqual(bridge["single_eclipse_duration_reduction_factor"], "10")
        self.assertEqual(bridge["legacy_s006_coarse_timestamp_aliasing_collision_count"], 4)

        cit = leo["multisite_citation"]
        self.assertEqual(cit["file"], "settlement_multisite.py")
        self.assertEqual(cit["start_line"], 645)
        self.assertEqual(cit["end_line"], 679)
        self.assertEqual(cit["line_range"], "645-679")
        self.assertIs(cit["verified_contains_orbital_station_limited_envelope"], True)

    def test_validate_contribution_v5_and_fail_closed_mutations(self):
        scenario, scenario_sha = s7.load_scenario(SCENARIO_PATH)
        self.assertEqual(scenario_sha, PINNED_S007_SCENARIO_SHA256)
        self.assertEqual(scenario["primary_tie_break_mode"], "prefer_non_humanoid_stationary_first")

        contrib, _ = s7.load_strict_json(CONTRIBUTION_PATH)
        self.assertEqual(
            s7.validate_contribution(
                contrib, scenario, scenario_sha, repo_root=ROOT, raise_on_error=False
            ),
            [],
        )
        self.assertEqual(contrib["schema"], "operations-contribution/5")
        self.assertEqual(contrib["scenario_id"], "settlement-007")
        self.assertEqual(contrib["scenario_sha256"], PINNED_S007_SCENARIO_SHA256)
        self.assertEqual(contrib["repo"], "aerial-workload-study")
        self.assertEqual(contrib["zone_id"], "drone-ops")
        self.assertEqual(contrib["longevity_links"], [])
        self.assertTrue(contrib["longevity_note"].strip())

        tasks_by_id = {t["task_id"]: t for t in contrib["tasks"]}
        self.assertEqual(len(tasks_by_id), 7)
        for tid in (
            "aerial-workload-study:multisite-dispatch-charging-and-spares-queue-audit",
            "aerial-workload-study:orbital-station-telemetry-and-freeflyer-schedule-audit",
        ):
            self.assertEqual(
                tasks_by_id[tid]["source_ref"],
                "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json",
            )
        for task in contrib["tasks"]:
            self.assertTrue((ROOT / task["source_ref"]).is_file())

        # Symmetry invariant: every automated data_review_evidence site has paired S3 human review.
        auto_review_sites = sorted(
            {
                site
                for t in contrib["tasks"]
                if t["safety_class"] == "S0_software_only"
                and "data_review_evidence" in t["required_skills"]
                for site in t["site_ids"]
            }
        )
        s3_sites = sorted(
            {
                site
                for t in contrib["tasks"]
                if t["safety_class"] == "S3_crew_judgement_only"
                for site in t["site_ids"]
            }
        )
        self.assertEqual(s3_sites, auto_review_sites)

        # Live dependencies only (5 active, 0 retired).
        retired = {r["repo"] for r in scenario["retired_repos"]}
        dep_repos = [d["on_repo"] for d in contrib["dependencies"]]
        self.assertEqual(len(dep_repos), 5)
        self.assertEqual(set(dep_repos) & retired, set())

        # Fail closed on retired dependency or wrong schema.
        bad_retired = copy.deepcopy(contrib)
        bad_retired["dependencies"].append({"on_repo": "open-perfusion-rig", "reason": "retired"})
        errs = s7.validate_contribution(
            bad_retired, scenario, scenario_sha, repo_root=ROOT, raise_on_error=False
        )
        self.assertTrue(any("retired" in e for e in errs))

        bad_schema = copy.deepcopy(contrib)
        bad_schema["schema"] = "operations-contribution/4"
        errs_s = s7.validate_contribution(
            bad_schema, scenario, scenario_sha, repo_root=ROOT, raise_on_error=False
        )
        self.assertTrue(errs_s)

    def test_cli_emit_and_check_round_trips(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            out_audit = tmp_dir / "audit.json"
            out_contrib = tmp_dir / "contrib.json"

            for cmd in (
                [sys.executable, "-B", str(ROOT / "settlement_007_dispatch_audit.py"), "emit", "--out", str(out_audit)],
                [sys.executable, "-B", str(ROOT / "settlement_007_dispatch_audit.py"), "check", "--file", str(out_audit)],
                [sys.executable, "-B", str(ROOT / "settlement_007_dispatch_audit.py"), "check"],
                [sys.executable, "-B", str(ROOT / "settlement_007_contribution.py"), "emit-settlement-007", "--out", str(out_contrib)],
                [sys.executable, "-B", str(ROOT / "settlement_007_contribution.py"), "check", "--contribution", str(out_contrib)],
                [sys.executable, "-B", str(ROOT / "settlement_007_contribution.py"), "check"],
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "settlement_007_contract.py"),
                    "validate-contribution",
                    str(CONTRIBUTION_PATH),
                    "--scenario",
                    str(SCENARIO_PATH),
                    "--repo-root",
                    str(ROOT),
                ],
            ):
                proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"command failed: {cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}",
                )

            self.assertEqual(out_audit.read_bytes(), DISPATCH_AUDIT_PATH.read_bytes())
            self.assertEqual(out_contrib.read_bytes(), CONTRIBUTION_PATH.read_bytes())

            # Tampered audit fails check fail-closed.
            bad_audit = tmp_dir / "bad_audit.json"
            bad_audit.write_bytes(
                DISPATCH_AUDIT_PATH.read_bytes().replace(
                    b'"controls_flight": false', b'"controls_flight": true', 1
                )
            )
            proc_bad = subprocess.run(
                [sys.executable, "-B", str(ROOT / "settlement_007_dispatch_audit.py"), "check", "--file", str(bad_audit)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_bad.returncode, 0)

    def test_cli_check_rejects_symlinked_contribution(self):
        import os

        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "contribution-link.json"
            os.symlink(CONTRIBUTION_PATH, link)
            script = ROOT / "settlement_007_contribution.py"
            proc = subprocess.run(
                [sys.executable, "-B", str(script), "check", "--contribution", str(link)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("symlink", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)

    def test_dispatch_audit_strict_io_rejects_symlinks_fifo_dir_and_big_int(self):
        import os

        script = ROOT / "settlement_007_dispatch_audit.py"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # Symlinked audit file & symlinked parent rejected with legacy symlink diagnostic
            audit_link = tmp_dir / "audit-link.json"
            os.symlink(DISPATCH_AUDIT_PATH, audit_link)
            proc_link = subprocess.run(
                [sys.executable, "-B", str(script), "check", "--file", str(audit_link)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_link.returncode, 2)
            self.assertIn("symlink", proc_link.stderr.lower())
            self.assertNotIn("Traceback", proc_link.stderr)

            real_sub = tmp_dir / "real-sub"
            real_sub.mkdir()
            (real_sub / "scenario.json").write_bytes(SCENARIO_PATH.read_bytes())
            parent_link = tmp_dir / "parent-link"
            os.symlink(real_sub, parent_link)
            proc_parent = subprocess.run(
                [
                    sys.executable, "-B", str(script), "check",
                    "--scenario", str(parent_link / "scenario.json"),
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_parent.returncode, 2)
            self.assertIn("symlink", proc_parent.stderr.lower())
            self.assertNotIn("Traceback", proc_parent.stderr)

            # Directory & FIFO rejected without blocking
            proc_dir = subprocess.run(
                [sys.executable, "-B", str(script), "check", "--file", str(real_sub)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_dir.returncode, 2)
            self.assertIn("regular file", proc_dir.stderr.lower())

            if hasattr(os, "mkfifo"):
                fifo = tmp_dir / "pipe.json"
                os.mkfifo(fifo)
                proc_fifo = subprocess.run(
                    [sys.executable, "-B", str(script), "check", "--file", str(fifo)],
                    cwd=ROOT, capture_output=True, text=True, check=False, timeout=5,
                )
                self.assertEqual(proc_fifo.returncode, 2)
                self.assertIn("regular file", proc_fifo.stderr.lower())

            # Portable >4300-digit integer rejected on Python 3.9-3.13
            big_int = tmp_dir / "big-int.json"
            big_int.write_text('{"n": ' + ("9" * 4301) + "}", encoding="utf-8")
            proc_big = subprocess.run(
                [sys.executable, "-B", str(script), "check", "--file", str(big_int)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_big.returncode, 2)
            self.assertIn("4300", proc_big.stderr)
            self.assertNotIn("Traceback", proc_big.stderr)

            # emit --out rejects symlink, symlinked parent, missing-dir-then-'..' symlink bypass,
            # directory, and FIFO without hanging or creating directories in symlink target
            sneaky_out = tmp_dir / "missing-before-dotdot" / ".." / "parent-link" / "escaped" / "out.json"
            proc_sneaky = subprocess.run(
                [sys.executable, "-B", str(script), "emit", "--out", str(sneaky_out)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_sneaky.returncode, 2)
            self.assertNotIn("Traceback", proc_sneaky.stderr)
            self.assertFalse((tmp_dir / "missing-before-dotdot").exists())
            self.assertFalse((real_sub / "escaped").exists())

            proc_sym_out = subprocess.run(
                [sys.executable, "-B", str(script), "emit", "--out", str(parent_link / "sub" / "out.json")],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_sym_out.returncode, 2)
            self.assertIn("symlink", proc_sym_out.stderr.lower())
            self.assertFalse((real_sub / "sub").exists())

            if hasattr(os, "mkfifo"):
                out_fifo = tmp_dir / "out-pipe.json"
                os.mkfifo(out_fifo)
                proc_out_fifo = subprocess.run(
                    [sys.executable, "-B", str(script), "emit", "--out", str(out_fifo)],
                    cwd=ROOT, capture_output=True, text=True, check=False, timeout=5,
                )
                self.assertEqual(proc_out_fifo.returncode, 2)
                self.assertIn("non-regular", proc_out_fifo.stderr.lower())

            # emit --allow-unpinned-scenario rejects >4300-digit scenario & non-UTF-8 multisite
            bad_utf8 = tmp_dir / "bad-utf8.py"
            bad_utf8.write_bytes(b"\xff\xfe\xfd" * 200)
            proc_unpinned_big = subprocess.run(
                [
                    sys.executable, "-B", str(script), "emit",
                    "--allow-unpinned-scenario", "--scenario", str(big_int),
                ],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_unpinned_big.returncode, 2)
            self.assertIn("4300", proc_unpinned_big.stderr)
            self.assertNotIn("Traceback", proc_unpinned_big.stderr)

            proc_bad_utf8 = subprocess.run(
                [sys.executable, "-B", str(script), "emit", "--multisite-script", str(bad_utf8)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_bad_utf8.returncode, 2)
            self.assertNotIn("Traceback", proc_bad_utf8.stderr)

    def test_contribution_cli_strict_io_and_atomic_out_parity(self):
        import os

        script = ROOT / "settlement_007_contribution.py"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            real_sub = tmp_dir / "real-sub"
            real_sub.mkdir()
            (real_sub / "contrib.json").write_bytes(CONTRIBUTION_PATH.read_bytes())
            parent_link = tmp_dir / "parent-link"
            os.symlink(real_sub, parent_link)

            # validate & check reject symlinked parent, directory, FIFO, and >4300-digit int
            proc_sym = subprocess.run(
                [sys.executable, "-B", str(script), "validate", "--contribution", str(parent_link / "contrib.json")],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_sym.returncode, 2)
            self.assertIn("symlink", proc_sym.stderr.lower())

            proc_dir = subprocess.run(
                [sys.executable, "-B", str(script), "check", "--contribution", str(real_sub)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_dir.returncode, 2)
            self.assertIn("regular file", proc_dir.stderr.lower())

            if hasattr(os, "mkfifo"):
                fifo = tmp_dir / "pipe.json"
                os.mkfifo(fifo)
                proc_fifo = subprocess.run(
                    [sys.executable, "-B", str(script), "validate", "--contribution", str(fifo)],
                    cwd=ROOT, capture_output=True, text=True, check=False, timeout=5,
                )
                self.assertEqual(proc_fifo.returncode, 2)
                self.assertIn("regular file", proc_fifo.stderr.lower())

                proc_fifo_out = subprocess.run(
                    [sys.executable, "-B", str(script), "emit-settlement-007", "--out", str(fifo)],
                    cwd=ROOT, capture_output=True, text=True, check=False, timeout=5,
                )
                self.assertEqual(proc_fifo_out.returncode, 2)
                self.assertIn("non-regular", proc_fifo_out.stderr.lower())

            big_int = tmp_dir / "big-int.json"
            big_int.write_text('{"n": ' + ("7" * 4301) + "}", encoding="utf-8")
            proc_big = subprocess.run(
                [sys.executable, "-B", str(script), "validate", "--contribution", str(big_int)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_big.returncode, 2)
            self.assertIn("4300", proc_big.stderr)
            self.assertNotIn("Traceback", proc_big.stderr)

            # emit --out rejects missing-dir-then-'..' & symlinked parent without creating dirs
            sneaky = tmp_dir / "missing" / ".." / "parent-link" / "escaped" / "out.json"
            proc_sneaky = subprocess.run(
                [sys.executable, "-B", str(script), "emit-settlement-007", "--out", str(sneaky)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_sneaky.returncode, 2)
            self.assertFalse((tmp_dir / "missing").exists())
            self.assertFalse((real_sub / "escaped").exists())

            nested_out = tmp_dir / "nested" / "dir" / "contrib.json"
            proc_ok = subprocess.run(
                [sys.executable, "-B", str(script), "emit-settlement-007", "--out", str(nested_out)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertEqual(nested_out.read_bytes(), CONTRIBUTION_PATH.read_bytes())
            self.assertEqual(list(nested_out.parent.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()

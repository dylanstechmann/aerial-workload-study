import copy
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import settlement_006_contract as s6
import settlement_006_contribution as s6c
import settlement_006_dispatch_audit as da


ROOT = Path(__file__).resolve().parent
S005_DIR = ROOT / "examples" / "settlement-005"
S006_DIR = ROOT / "examples" / "settlement-006"
SCENARIO_PATH = S006_DIR / "scenario.json"
DISPATCH_AUDIT_PATH = S006_DIR / "multisite-storm-workshop-dispatch-audit.json"
CONTRIBUTION_PATH = S006_DIR / "operations-contribution.json"
CONTRACT_PATH = ROOT / "settlement_006_contract.py"
HANDOFFS_PATH = ROOT / "handoffs.json"

PINNED_S006_SCENARIO_BYTES = 16069
PINNED_S006_SCENARIO_SHA256 = (
    "ede4fbba0218b1fc2a05c4cf329e0730f952c81094161a45395d13ed16e92ff8"
)
PINNED_CONTRACT_BYTES = 96957
PINNED_CONTRACT_SHA256 = (
    "334ecabac318a5b1de02e80c9c0de48862f680bea3ca8269428d02e5cadc6aca"
)
PINNED_DISPATCH_AUDIT_BYTES = 21337
PINNED_DISPATCH_AUDIT_SHA256 = (
    "d8b8784aeaaaf5347a1f45b18fd5177910f7464daa51575d3eb2f62f0d1b5f6a"
)
PINNED_S006_CONTRIBUTION_BYTES = 12541
PINNED_S006_CONTRIBUTION_SHA256 = (
    "87ebf5fe6fb2c2653b0ab4121c4950a9546a009f976e479ff5339ebc49fb74d0"
)

# Protected untouched prior invariants.
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)
PINNED_S004_CONTRIBUTION_SCRIPT_SHA256 = (
    "30fc3b129be255bb782f263320dd3f0a8aa8f392dd494a8ae89e2d37136c5b4c"
)
PINNED_S005_SCENARIO_SHA256 = (
    "0be359efe13d7fd471f9e825d8a384507638dda0080895e984ff94ad61611217"
)
PINNED_S005_CONTRIBUTION_SHA256 = (
    "73fe1949bd1e4ccb5e4c871b4a68e727ff6b8c2371bb831e8cee92d29d7040e6"
)
PINNED_S005_CONTRIBUTION_SCRIPT_SHA256 = (
    "66a15abd312f1ab321663847b332a94c8c0936c554136d7b026ba2338edf4426"
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Settlement006Tests(unittest.TestCase):
    def test_vendored_contract_pins_and_untouched_prior_artifacts(self):
        scenario_raw = SCENARIO_PATH.read_bytes()
        self.assertNotIn(b"\r", scenario_raw)
        self.assertEqual(len(scenario_raw), PINNED_S006_SCENARIO_BYTES)
        self.assertEqual(s6.sha256_bytes(scenario_raw), PINNED_S006_SCENARIO_SHA256)

        contract_raw = CONTRACT_PATH.read_bytes()
        self.assertNotIn(b"\r", contract_raw)
        self.assertEqual(len(contract_raw), PINNED_CONTRACT_BYTES)
        self.assertEqual(s6.sha256_bytes(contract_raw), PINNED_CONTRACT_SHA256)
        self.assertEqual(da.verify_vendored_contract_pin(CONTRACT_PATH), PINNED_CONTRACT_SHA256)

        # Protected untouched files remain bit-identical.
        self.assertEqual(sha256_file(HANDOFFS_PATH), PINNED_HANDOFFS_SHA256)
        self.assertEqual(
            sha256_file(ROOT / "settlement_004_contribution.py"),
            PINNED_S004_CONTRIBUTION_SCRIPT_SHA256,
        )
        self.assertEqual(
            sha256_file(ROOT / "settlement_005_contribution.py"),
            PINNED_S005_CONTRIBUTION_SCRIPT_SHA256,
        )
        self.assertEqual(sha256_file(S005_DIR / "scenario.json"), PINNED_S005_SCENARIO_SHA256)
        self.assertEqual(
            sha256_file(S005_DIR / "operations-contribution.json"),
            PINNED_S005_CONTRIBUTION_SHA256,
        )

    def test_reemit_matches_committed_artifacts_pins_and_no_host_paths(self):
        audit_obj = da.build_dispatch_audit()
        audit_bytes = s6.canonical_json_bytes(audit_obj)
        self.assertEqual(len(audit_bytes), PINNED_DISPATCH_AUDIT_BYTES)
        self.assertEqual(s6.sha256_bytes(audit_bytes), PINNED_DISPATCH_AUDIT_SHA256)
        self.assertEqual(DISPATCH_AUDIT_PATH.read_bytes(), audit_bytes)
        self.assertEqual(s6.canonical_json_bytes(da.build_dispatch_audit()), audit_bytes)

        contrib_obj = s6c.build_operations_contribution()
        contrib_bytes = s6.canonical_json_bytes(contrib_obj)
        self.assertEqual(len(contrib_bytes), PINNED_S006_CONTRIBUTION_BYTES)
        self.assertEqual(s6.sha256_bytes(contrib_bytes), PINNED_S006_CONTRIBUTION_SHA256)
        self.assertEqual(CONTRIBUTION_PATH.read_bytes(), contrib_bytes)
        self.assertEqual(
            s6.canonical_json_bytes(s6c.build_operations_contribution()), contrib_bytes
        )

        host_prefix = "/" + "workspace/"
        for path in (
            SCENARIO_PATH,
            DISPATCH_AUDIT_PATH,
            CONTRIBUTION_PATH,
            ROOT / "settlement_006_dispatch_audit.py",
            ROOT / "settlement_006_contribution.py",
            ROOT / "docs" / "settlement-006.md",
            ROOT / "test_settlement_006.py",
        ):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(host_prefix, text, f"host path leaked into {path.name}")
            self.assertNotIn(str(ROOT), text, f"repo root leaked into {path.name}")

    def test_interval_collision_primitives_and_audit_domains(self):
        # Verify half-open minute interval math directly.
        self.assertEqual(da.interval_overlap_minutes(690, 720, 720, 1140), 0)
        self.assertEqual(da.interval_overlap_minutes(690, 750, 720, 1140), 30)
        self.assertEqual(da.interval_overlap_minutes(420, 430, 360, 720), 10)
        with self.assertRaises(ValueError):
            da.interval_overlap_minutes(100, 90, 0, 10)

        doc, _ = s6.load_strict_json(DISPATCH_AUDIT_PATH)
        self.assertEqual(doc["schema"], "aerial-multisite-storm-workshop-dispatch-audit/1")
        self.assertEqual(doc["scenario_id"], "settlement-006")
        self.assertEqual(doc["scenario_sha256"], PINNED_S006_SCENARIO_SHA256)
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

        # 1. Florida storm & extended Day-2 convective deferral (11:30-12:00, 0 unmitigated).
        fl = doc["florida_storm_deferral_audit"]
        self.assertEqual(fl["unmitigated_collisions_in_mitigated_plan"], 0)
        day2 = fl["day2_extended_storm_1200_1900"]
        self.assertEqual(day2["outage_window_hhmm"], "12:00-19:00")
        self.assertEqual(day2["unmitigated_counterfactual_collision_count"], 2)
        self.assertEqual(day2["mitigated_schedule_collision_count"], 0)
        pre = day2["mitigated_prestorm_charge_window"]
        self.assertEqual(pre["start_hhmm"], "11:30")
        self.assertEqual(pre["end_hhmm"], "12:00")
        self.assertEqual(pre["available_energy_kwh"], "0.5")
        self.assertEqual(pre["required_daily_lipo_kwh"], "0.250729")
        self.assertEqual(pre["margin_kwh"], "0.249271")
        self.assertIs(pre["covers_full_daily_lipo_demand"], True)

        # 2. OCE WO-DRN-001 workshop coupling (0.480382 h/wk headroom, 0 collisions).
        wo = doc["oce_wo_drn_001_workshop_audit"]
        self.assertEqual(wo["oce_work_order_id"], "WO-DRN-001")
        self.assertEqual(wo["oce_slot_budget_hours_per_week"], "3.5")
        self.assertEqual(wo["envelope_hours_per_week"], "3.019618")
        self.assertEqual(wo["envelope_headroom_hours_per_week"], "0.480382")
        self.assertIs(wo["envelope_fits_within_wo_drn_001"], True)
        self.assertEqual(wo["workshop_interval_collision_count"], 0)
        self.assertIs(wo["double_counting_prevented"], True)

        # 3. orbital-station limited_envelope sunlit generation windows & lines 645-679 citation.
        orb = doc["orbital_station_sunlit_window_audit"]
        self.assertEqual(orb["applicability"], "limited_envelope")
        self.assertEqual(orb["free_flyer_minutes_per_day"], 20)
        self.assertEqual(orb["sunlit_generation_minutes_per_day"], 720)
        self.assertIs(orb["all_sorties_strictly_inside_sunlit_windows"], True)
        self.assertIs(orb["all_supervision_strictly_inside_sunlit_windows"], True)
        self.assertEqual(orb["eclipse_collision_count"], 0)
        self.assertEqual(orb["eclipse_counterfactual_collision_count"], 1)
        self.assertIs(orb["microgravity_exposed_prop_drone_claimed"], False)
        self.assertIs(orb["external_vacuum_rotorcraft_flight_claimed"], False)
        cit = orb["multisite_citation"]
        self.assertEqual(cit["file"], "settlement_multisite.py")
        self.assertEqual(cit["start_line"], 645)
        self.assertEqual(cit["end_line"], 679)
        self.assertEqual(cit["line_range"], "645-679")
        self.assertIs(cit["verified_contains_orbital_station_limited_envelope"], True)

        # 4. audit.py handoffs.json baseline + storm-deferred queue delta analysis.
        ho = doc["handoffs_baseline_and_storm_deferred_audit"]
        self.assertIs(ho["handoffs_untouched"], True)
        self.assertEqual(ho["handoffs_sha256"], PINNED_HANDOFFS_SHA256)
        self.assertEqual(ho["baseline_as_of_60"]["review_queue_count"], 3)
        self.assertEqual(
            ho["baseline_as_of_60"]["review_queue"],
            ["bw-016-restoration-photos", "parcel-02", "parcel-03"],
        )
        sd = ho["storm_deferred_counterfactual"]
        self.assertEqual(sd["deferral_shift_minutes"], 420)
        self.assertEqual(sd["as_of_61_post_deadline_spike"]["review_queue_count"], 4)
        self.assertEqual(sd["max_review_queue_spike_delta"], 1)
        self.assertEqual(
            sd["delta_baseline_60_vs_storm_61"]["entered"],
            ["bw-009-stockpile-photos"],
        )
        self.assertEqual(
            sd["delta_storm_61_vs_recovery_500"]["cleared"],
            ["bw-009-stockpile-photos"],
        )
        self.assertEqual(sd["as_of_500_post_recovery"]["review_queue_count"], 3)
        self.assertIs(sd["software_auto_clears_unconfirmed_or_overdue"], False)

    def test_validate_contribution_v4_and_fail_closed_mutations(self):
        scenario, scenario_sha = s6.load_scenario(SCENARIO_PATH)
        self.assertEqual(scenario_sha, PINNED_S006_SCENARIO_SHA256)
        self.assertEqual(scenario["primary_tie_break_mode"], "prefer_non_humanoid_stationary_first")

        contrib, _ = s6.load_strict_json(CONTRIBUTION_PATH)
        self.assertEqual(
            s6.validate_contribution(
                contrib, scenario, scenario_sha, repo_root=ROOT, raise_on_error=False
            ),
            [],
        )
        self.assertEqual(contrib["schema"], "operations-contribution/4")
        self.assertEqual(contrib["scenario_id"], "settlement-006")
        self.assertEqual(contrib["scenario_sha256"], PINNED_S006_SCENARIO_SHA256)
        self.assertEqual(contrib["repo"], "aerial-workload-study")
        self.assertEqual(contrib["zone_id"], "drone-ops")
        self.assertEqual(contrib["longevity_links"], [])
        self.assertTrue(contrib["longevity_note"].strip())

        tasks_by_id = {t["task_id"]: t for t in contrib["tasks"]}
        self.assertEqual(len(tasks_by_id), 7)
        self.assertEqual(
            tasks_by_id["aerial-workload-study:multisite-dispatch-charging-and-spares-queue-audit"][
                "source_ref"
            ],
            "examples/settlement-006/multisite-storm-workshop-dispatch-audit.json",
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

        # Gates cite exact settlement_multisite.py lines 645-679 and safety invariants.
        gates_text = "\n".join(contrib["gates"])
        for marker in (
            "BG-001..015 remain UNRESOLVED",
            "settlement_multisite.py lines 645-679",
            "0.480382 h/wk headroom",
            "11:30-12:00",
            "controls_robot=false",
            "controls_flight=false",
            "physical_flight_ready=false",
            "habitability_assessed=false",
            "prefer_non_humanoid_stationary_first",
        ):
            self.assertIn(marker, gates_text)

        # Live dependencies only (5 active, 0 retired).
        retired = {r["repo"] for r in scenario["retired_repos"]}
        dep_repos = [d["on_repo"] for d in contrib["dependencies"]]
        self.assertEqual(len(dep_repos), 5)
        self.assertEqual(set(dep_repos) & retired, set())

        # Fail closed on retired dependency or wrong schema.
        bad_retired = copy.deepcopy(contrib)
        bad_retired["dependencies"].append({"on_repo": "open-perfusion-rig", "reason": "retired"})
        errs = s6.validate_contribution(
            bad_retired, scenario, scenario_sha, repo_root=ROOT, raise_on_error=False
        )
        self.assertTrue(any("retired" in e for e in errs))

        bad_schema = copy.deepcopy(contrib)
        bad_schema["schema"] = "operations-contribution/3"
        errs_s = s6.validate_contribution(
            bad_schema, scenario, scenario_sha, repo_root=ROOT, raise_on_error=False
        )
        self.assertTrue(errs_s)

    def test_cli_emit_and_check_round_trips(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            out_audit = tmp_dir / "audit.json"
            out_contrib = tmp_dir / "contrib.json"

            for cmd in (
                [sys.executable, "-B", str(ROOT / "settlement_006_dispatch_audit.py"), "emit", "--out", str(out_audit)],
                [sys.executable, "-B", str(ROOT / "settlement_006_dispatch_audit.py"), "check", "--file", str(out_audit)],
                [sys.executable, "-B", str(ROOT / "settlement_006_dispatch_audit.py"), "check"],
                [sys.executable, "-B", str(ROOT / "settlement_006_contribution.py"), "emit-settlement-006", "--out", str(out_contrib)],
                [sys.executable, "-B", str(ROOT / "settlement_006_contribution.py"), "check", "--contribution", str(out_contrib)],
                [sys.executable, "-B", str(ROOT / "settlement_006_contribution.py"), "check"],
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "settlement_006_contract.py"),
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
                [sys.executable, "-B", str(ROOT / "settlement_006_dispatch_audit.py"), "check", "--file", str(bad_audit)],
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
            script = ROOT / "settlement_006_contribution.py"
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

        script = ROOT / "settlement_006_dispatch_audit.py"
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

        script = ROOT / "settlement_006_contribution.py"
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
                    [sys.executable, "-B", str(script), "emit-settlement-006", "--out", str(fifo)],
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
                [sys.executable, "-B", str(script), "emit-settlement-006", "--out", str(sneaky)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_sneaky.returncode, 2)
            self.assertFalse((tmp_dir / "missing").exists())
            self.assertFalse((real_sub / "escaped").exists())

            nested_out = tmp_dir / "nested" / "dir" / "contrib.json"
            proc_ok = subprocess.run(
                [sys.executable, "-B", str(script), "emit-settlement-006", "--out", str(nested_out)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertEqual(nested_out.read_bytes(), CONTRIBUTION_PATH.read_bytes())
            self.assertEqual(list(nested_out.parent.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()

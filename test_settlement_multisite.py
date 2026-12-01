import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import settlement_multisite as sm


ROOT = Path(__file__).parent
S001_DIR = ROOT / "examples" / "settlement-001"
S002_DIR = ROOT / "examples" / "settlement-002"
SCENARIO_PATH = S002_DIR / "scenario.json"
CONTRIBUTION_PATH = S002_DIR / "contribution.json"
FEASIBILITY_PATH = S002_DIR / "site-feasibility.json"
HANDOFFS_PATH = ROOT / "handoffs.json"
ORBITAL_FIXTURE_PATH = ROOT / "examples" / "habitat-orbital-resource-exploration.json"

PINNED_S002_SCENARIO_BYTES = 9129
PINNED_S002_SCENARIO_SHA256 = (
    "6ea84242c01b3dfdb44ce62723e6de99651c0ccab531f7f120cfd0ea1b35e9ea"
)
PINNED_S002_CONTRIBUTION_BYTES = 30857
PINNED_S002_CONTRIBUTION_SHA256 = (
    "4897a48c44a1628d604bf675bd65a240abd220a4dddd601334ced1e8346f1a53"
)
PINNED_S002_FEASIBILITY_BYTES = 17300
PINNED_S002_FEASIBILITY_SHA256 = (
    "abc54cd94d8ac7a4650d36f6ba5ac9232e4e6da6aa5e9415da2a46d23ba24564"
)
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)
PINNED_ORBITAL_FIXTURE_SHA256 = (
    "7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc"
)

# Pinned untouched invariants from prior work.
PINNED_DOMAIN_ADAPTER_SHA256 = (
    "5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6"
)
PINNED_S001_SCENARIO_SHA256 = (
    "7f0afd3e4553a3ba2560fba8256aba6ba68c4c8fb0c75b495e51cb2317f73e00"
)
PINNED_S001_CONTRIBUTION_SHA256 = (
    "a3739f8d3668e39cf8e2f393772cc5158e0959f2aee1b7cd921ddefd9734af5b"
)
PINNED_S001_DISPATCH_QUEUE_SHA256 = (
    "4921d8288b16ae00f3d3b68cfe94158573b10838fa140218f2b364fd8fee143f"
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SettlementMultisiteTests(unittest.TestCase):
    def test_vendored_scenario_pin_and_untouched_repo_invariants(self):
        raw = SCENARIO_PATH.read_bytes()
        self.assertEqual(len(raw), PINNED_S002_SCENARIO_BYTES)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), PINNED_S002_SCENARIO_SHA256)

        # Confirm domain_survey_evidence.py and all settlement-001 files are untouched.
        self.assertEqual(
            sha256_file(ROOT / "domain_survey_evidence.py"),
            PINNED_DOMAIN_ADAPTER_SHA256,
        )
        self.assertEqual(
            sha256_file(S001_DIR / "scenario.json"),
            PINNED_S001_SCENARIO_SHA256,
        )
        self.assertEqual(
            sha256_file(S001_DIR / "contribution.json"),
            PINNED_S001_CONTRIBUTION_SHA256,
        )
        self.assertEqual(
            sha256_file(S001_DIR / "dispatch-queue.json"),
            PINNED_S001_DISPATCH_QUEUE_SHA256,
        )
        self.assertEqual(sha256_file(HANDOFFS_PATH), PINNED_HANDOFFS_SHA256)
        self.assertEqual(sha256_file(ORBITAL_FIXTURE_PATH), PINNED_ORBITAL_FIXTURE_SHA256)

    def test_deterministic_emitter_matches_committed_contribution_and_feasibility(self):
        contribution, feasibility = sm.build_multisite_artifacts()

        contrib_bytes = sm.canonical_json_bytes(contribution)
        self.assertEqual(len(contrib_bytes), PINNED_S002_CONTRIBUTION_BYTES)
        self.assertEqual(sm.sha256_bytes(contrib_bytes), PINNED_S002_CONTRIBUTION_SHA256)
        self.assertEqual(CONTRIBUTION_PATH.read_bytes(), contrib_bytes)

        feas_bytes = sm.canonical_json_bytes(feasibility)
        self.assertEqual(len(feas_bytes), PINNED_S002_FEASIBILITY_BYTES)
        self.assertEqual(sm.sha256_bytes(feas_bytes), PINNED_S002_FEASIBILITY_SHA256)
        self.assertEqual(FEASIBILITY_PATH.read_bytes(), feas_bytes)

        # No host workspace path leaked into emitted JSON.
        self.assertNotIn(str(ROOT), contrib_bytes.decode("utf-8"))
        self.assertNotIn(str(ROOT), feas_bytes.decode("utf-8"))

        # Repeated run is byte-identical.
        contribution_2, feasibility_2 = sm.build_multisite_artifacts()
        self.assertEqual(sm.canonical_json_bytes(contribution_2), contrib_bytes)
        self.assertEqual(sm.canonical_json_bytes(feasibility_2), feas_bytes)

    def test_seven_site_contribution_invariants_and_no_imputation(self):
        scenario, scenario_sha = sm.load_scenario_v2(SCENARIO_PATH)
        contribution, _ = sm.build_multisite_artifacts()

        self.assertEqual(sm.validate_contribution_v2(contribution, scenario, scenario_sha), [])
        self.assertEqual(set(contribution.keys()), sm.REQUIRED_CONTRIBUTION_V2_KEYS)
        self.assertEqual(contribution["schema"], "settlement-contribution/2")
        self.assertEqual(contribution["scenario_id"], "settlement-002")
        self.assertEqual(contribution["scenario_sha256"], PINNED_S002_SCENARIO_SHA256)
        self.assertEqual(contribution["repo"], "aerial-workload-study")
        self.assertEqual(contribution["zone_id"], "drone-ops")
        self.assertIs(contribution["synthetic"], True)
        self.assertEqual(contribution["generated_by"], sm.GENERATED_BY)

        site_profiles = contribution["site_profiles"]
        self.assertEqual(len(site_profiles), 7)
        self.assertEqual(
            [sp["site_id"] for sp in site_profiles],
            list(sm.EXPECTED_SITE_IDS),
        )

        expected_sites = {
            "earth-subsurface": ("applicable", 180.0, 1.833333, "derived", "handoffs.json"),
            "sky-island": (
                "applicable",
                90.0,
                1.0,
                "declared_assumption",
                "examples/settlement-002/site-feasibility.json",
            ),
            "mars-subsurface": (
                "limited_envelope",
                30.0,
                0.5,
                "declared_assumption",
                "examples/settlement-002/site-feasibility.json",
            ),
            "orbital-station": (
                "limited_envelope",
                20.0,
                0.5,
                "declared_assumption",
                "examples/habitat-orbital-resource-exploration.json",
            ),
            "moon-subsurface": (
                "not_applicable",
                0.0,
                0.0,
                "declared_assumption",
                "examples/settlement-002/site-feasibility.json",
            ),
            "earth-underwater": (
                "not_applicable",
                0.0,
                0.0,
                "declared_assumption",
                "examples/settlement-002/site-feasibility.json",
            ),
            "satellite-platform": (
                "not_applicable",
                0.0,
                0.0,
                "declared_assumption",
                "examples/settlement-002/site-feasibility.json",
            ),
        }
        unmodeled_resources = [
            "electricity_kwh_per_day",
            "water_l_per_day",
            "floor_area_m2",
            "robot_hours_per_day",
            "oxygen_kg_per_day",
            "consumables_kg_per_day",
            "food_kcal_per_day",
        ]

        for sp in site_profiles:
            sid = sp["site_id"]
            self.assertEqual(set(sp.keys()), sm.REQUIRED_SITE_PROFILE_KEYS)
            app, exp_drone, exp_crew, exp_status, exp_src = expected_sites[sid]
            self.assertEqual(sp["applicability"], app)
            self.assertEqual(
                [r["resource"] for r in sp["resources"]],
                scenario["resources"],
            )
            by_name = {r["resource"]: r for r in sp["resources"]}

            # Strict null iff not_assessed across all 9 canonical resources.
            for r in sp["resources"]:
                self.assertEqual(set(r.keys()), sm.REQUIRED_RESOURCE_KEYS)
                self.assertTrue((ROOT / r["source_ref"]).is_file(), r["source_ref"])
                if r["status"] == "not_assessed":
                    self.assertIsNone(r["value"])
                else:
                    self.assertIsNotNone(r["value"])

            self.assertEqual(by_name["drone_flight_minutes_per_day"]["direction"], "demand")
            self.assertEqual(by_name["drone_flight_minutes_per_day"]["value"], exp_drone)
            self.assertEqual(by_name["drone_flight_minutes_per_day"]["status"], exp_status)
            self.assertEqual(by_name["drone_flight_minutes_per_day"]["source_ref"], exp_src)

            self.assertEqual(by_name["crew_hours_per_day"]["direction"], "demand")
            self.assertEqual(by_name["crew_hours_per_day"]["value"], exp_crew)
            self.assertEqual(by_name["crew_hours_per_day"]["status"], exp_status)
            self.assertEqual(by_name["crew_hours_per_day"]["source_ref"], exp_src)

            for res_name in unmodeled_resources:
                self.assertEqual(by_name[res_name]["status"], "not_assessed")
                self.assertIsNone(by_name[res_name]["value"])

            if app == "not_applicable":
                self.assertIn("outside rotorcraft scope", sp["applicability_note"])

        # Declared services contract.
        service_tuples = [
            (s["service_id"], s["direction"], s["counterpart_zone"], s["status"])
            for s in contribution["services"]
        ]
        self.assertEqual(
            service_tuples,
            [
                ("aerial_task_scheduling", "provides", None, "derived"),
                ("aerial_inspection", "needs", "drone-ops", "derived"),
                ("power_and_water_utilities", "needs", "life-support", "not_assessed"),
                ("crew_training", "needs", "training-center", "planned"),
            ],
        )

        gates_text = "\n".join(contribution["gates"])
        self.assertIn("BG-001..015 remain UNRESOLVED", gates_text)
        self.assertIn("deep-space-ship", gates_text)
        self.assertIn("not_assessed", gates_text)
        self.assertIn("controls_robot=false", gates_text)
        self.assertIn("controls_flight=false", gates_text)
        self.assertIn("physical_operation_authorized=false", gates_text)

    def test_fleet_sizing_gap_analysis_and_non_authorization_markers(self):
        _, feasibility = sm.build_multisite_artifacts()

        self.assertEqual(feasibility["schema"], sm.SITE_FEASIBILITY_SCHEMA)
        self.assertEqual(feasibility["scenario_id"], "settlement-002")
        self.assertEqual(feasibility["scenario_sha256"], PINNED_S002_SCENARIO_SHA256)
        self.assertEqual(feasibility["as_of_minute"], 60)
        self.assertEqual(feasibility["sources"]["handoffs_sha256"], PINNED_HANDOFFS_SHA256)
        self.assertEqual(
            feasibility["sources"]["orbital_fixture_sha256"],
            PINNED_ORBITAL_FIXTURE_SHA256,
        )
        self.assertEqual(feasibility["sources"]["orbital_fixture_generation_window_hours"], 12.0)

        # Baseline workload derived from handoffs.json.
        bw = feasibility["baseline_workload"]
        self.assertEqual(bw["scheduled_job_count"], 6)
        self.assertEqual(bw["drone_flight_minutes_per_day"], 180.0)
        self.assertEqual(bw["dispatch_span_minutes_per_day"], 110)
        self.assertEqual(bw["crew_hours_per_day"], 1.833333)
        self.assertEqual(bw["review_queue_count"], 3)

        # Fleet-sizing gap closure under 10 min/sortie nominal endurance.
        gap = feasibility["fleet_sizing_gap_analysis"]
        self.assertEqual(gap["baseline_demand_minutes_per_day"], 180.0)
        self.assertEqual(gap["reference_settlement_001_supply_minutes_per_day"], 1.5)
        self.assertEqual(gap["settlement_001_gap_minutes_per_day"], 178.5)
        self.assertEqual(gap["nominal_endurance_minutes_per_sortie"], 10.0)
        self.assertEqual(gap["packs_per_sortie"], 1)
        self.assertEqual(gap["exact_total_sorties_per_day"], 18.0)
        self.assertEqual(gap["total_sorties_needed_per_day"], 18)
        self.assertEqual(gap["total_battery_packs_needed_per_day"], 18)
        self.assertEqual(gap["exact_additional_sorties_to_close_gap"], 17.85)
        self.assertEqual(gap["additional_sorties_to_close_gap"], 18)
        self.assertEqual(gap["additional_battery_packs_to_close_gap"], 18)
        self.assertEqual(gap["post_closure_capacity_minutes_per_day"], 181.5)
        self.assertEqual(gap["post_closure_headroom_minutes_per_day"], 1.5)
        self.assertIsNone(gap["charging_electricity_kwh_per_day"])
        self.assertEqual(gap["charging_electricity_status"], "not_assessed")
        self.assertIsNone(gap["battery_pack_mass_kg_per_day"])
        self.assertEqual(gap["battery_pack_mass_status"], "not_assessed")

        # Per-site feasibility counts.
        by_site = {s["site_id"]: s for s in feasibility["sites"]}
        self.assertEqual(list(by_site.keys()), list(sm.EXPECTED_SITE_IDS))
        self.assertEqual(by_site["earth-subsurface"]["sorties_needed_per_day"], 18)
        self.assertEqual(by_site["earth-subsurface"]["additional_sorties_to_close_gap"], 18)
        self.assertEqual(by_site["sky-island"]["sorties_needed_per_day"], 9)
        self.assertEqual(by_site["sky-island"]["gap_vs_reference_supply_minutes_per_day"], 88.5)
        self.assertEqual(by_site["sky-island"]["additional_sorties_to_close_gap"], 9)
        self.assertEqual(by_site["mars-subsurface"]["sorties_needed_per_day"], 3)
        self.assertIsNone(by_site["mars-subsurface"]["additional_sorties_to_close_gap"])
        self.assertEqual(by_site["orbital-station"]["sorties_needed_per_day"], 2)
        self.assertEqual(
            by_site["orbital-station"]["orbital_fixture_ref"],
            "examples/habitat-orbital-resource-exploration.json",
        )
        self.assertEqual(
            by_site["orbital-station"]["orbital_generation_window_hours_per_day"], 12.0
        )
        for na_site in ("earth-underwater", "moon-subsurface", "satellite-platform"):
            self.assertEqual(by_site[na_site]["applicability"], "not_applicable")
            self.assertEqual(by_site[na_site]["sorties_needed_per_day"], 0)
            self.assertEqual(by_site[na_site]["battery_packs_needed_per_day"], 0)
            self.assertIs(by_site[na_site]["reference_supply_applicable"], False)

        # Summary counts and deferred site.
        summary = feasibility["summary"]
        self.assertEqual(summary["site_count"], 7)
        self.assertEqual(
            summary["applicability_counts"],
            {"applicable": 2, "limited_envelope": 2, "not_applicable": 3},
        )
        self.assertEqual(
            [d["site_id"] for d in summary["deferred_sites"]], ["deep-space-ship"]
        )

        # Fail-closed non-authorization markers.
        self.assertIs(feasibility["synthetic"], True)
        self.assertEqual(feasibility["sustainability"], "not_assessed")
        self.assertIs(feasibility["controls_robot"], False)
        self.assertIs(feasibility["controls_flight"], False)
        self.assertIs(feasibility["physical_operation_authorized"], False)
        self.assertIs(feasibility["construction_authorized"], False)
        self.assertIs(feasibility["site_approved"], False)
        self.assertIs(feasibility["resolves_human_gate"], False)
        self.assertIs(feasibility["gate_status_changed"], False)
        self.assertEqual(feasibility["resolved_gates"], [])
        self.assertIs(feasibility["human_review_still_required"], True)
        self.assertEqual(feasibility["unresolved_bg_gates"], list(sm.UNRESOLVED_BG_GATES))

    def test_custom_endurance_and_supply_parameters_recalculate_cleanly(self):
        contribution, feasibility = sm.build_multisite_artifacts(
            nominal_endurance_min=15.0,
            baseline_supply_min=30.0,
        )
        gap = feasibility["fleet_sizing_gap_analysis"]
        self.assertEqual(gap["settlement_001_gap_minutes_per_day"], 150.0)
        self.assertEqual(gap["additional_sorties_to_close_gap"], 10)
        self.assertEqual(gap["total_sorties_needed_per_day"], 12)
        self.assertIn("15-min", gap["fleet_dispatch_illustrations"][0]["note"])

        sky_profile = next(
            sp for sp in contribution["site_profiles"] if sp["site_id"] == "sky-island"
        )
        sky_drone = next(
            r for r in sky_profile["resources"] if r["resource"] == "drone_flight_minutes_per_day"
        )
        self.assertIn("6 nominal 15-min sorties/day", sky_drone["basis"])

        with self.assertRaises(ValueError):
            sm.build_multisite_artifacts(nominal_endurance_min=0.0)
        with self.assertRaises(ValueError):
            sm.build_multisite_artifacts(nominal_endurance_min=float("nan"))
        with self.assertRaises(ValueError):
            sm.build_multisite_artifacts(baseline_supply_min=-1.0)

    def test_validation_fails_closed_on_tampered_contributions(self):
        scenario, scenario_sha = sm.load_scenario_v2(SCENARIO_PATH)
        contribution, _ = sm.build_multisite_artifacts()

        mutations = [
            ("extra-top-key", lambda c: c.update(extra=1)),
            ("synthetic-false", lambda c: c.update(synthetic=False)),
            ("bad-sha", lambda c: c.update(scenario_sha256="0" * 64)),
            ("missing-site", lambda c: c["site_profiles"].pop()),
            (
                "duplicate-site",
                lambda c: c["site_profiles"].append(copy.deepcopy(c["site_profiles"][0])),
            ),
            (
                "invalid-applicability",
                lambda c: c["site_profiles"][0].update(applicability="maybe"),
            ),
            (
                "not-assessed-nonzero",
                lambda c: c["site_profiles"][0]["resources"][0].update(value=1.0),
            ),
            (
                "derived-null",
                lambda c: c["site_profiles"][0]["resources"][3].update(value=None),
            ),
            (
                "missing-resource",
                lambda c: c["site_profiles"][0]["resources"].pop(),
            ),
            (
                "bad-service-id",
                lambda c: c["services"][0].update(service_id="InvalidService"),
            ),
            (
                "bad-counterpart-zone",
                lambda c: c["services"][1].update(counterpart_zone="unknown-zone"),
            ),
            (
                "duplicate-gate",
                lambda c: c["gates"].append(c["gates"][0]),
            ),
        ]

        for label, mutate in mutations:
            with self.subTest(mutation=label):
                tampered = copy.deepcopy(contribution)
                mutate(tampered)
                errors = sm.validate_contribution_v2(tampered, scenario, scenario_sha)
                self.assertTrue(errors, f"expected error for {label}")

    def test_cli_emit_feasibility_validate_and_symlink_safety(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            out_contrib = root / "contribution.json"
            out_feas = root / "site-feasibility.json"

            emit = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_multisite.py",
                    "emit",
                    "--out",
                    str(out_contrib),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(emit.returncode, 0, emit.stderr)
            self.assertEqual(out_contrib.read_bytes(), CONTRIBUTION_PATH.read_bytes())

            feas = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_multisite.py",
                    "site-feasibility",
                    "--out",
                    str(out_feas),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(feas.returncode, 0, feas.stderr)
            self.assertEqual(out_feas.read_bytes(), FEASIBILITY_PATH.read_bytes())

            # Stdout mode matches committed file bytes exactly.
            emit_stdout = subprocess.run(
                [sys.executable, "-B", "settlement_multisite.py", "emit"],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(emit_stdout.returncode, 0, emit_stdout.stderr)
            self.assertEqual(
                emit_stdout.stdout.encode("utf-8"), CONTRIBUTION_PATH.read_bytes()
            )

            # Local validate subcommand exits 0.
            val = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_multisite.py",
                    "validate",
                    "--contribution",
                    str(out_contrib),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(val.returncode, 0, val.stderr)
            self.assertIn("OK:", val.stdout)

            # Tampered scenario fails pinned SHA-256 check.
            bad_scenario = root / "bad-scenario.json"
            bad_scenario.write_text(
                SCENARIO_PATH.read_text(encoding="utf-8") + "\n", encoding="utf-8"
            )
            bad_run = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_multisite.py",
                    "emit",
                    "--scenario",
                    str(bad_scenario),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_run.returncode, 2)
            self.assertIn("SHA-256 mismatch", bad_run.stderr)

            # Symlink output path fails closed.
            real_target = root / "real.json"
            real_target.write_bytes(b"keep")
            link_target = root / "link.json"
            os.symlink(real_target, link_target)
            sym_run = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_multisite.py",
                    "emit",
                    "--out",
                    str(link_target),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(sym_run.returncode, 2)
            self.assertIn("symlink", sym_run.stderr)
            self.assertEqual(real_target.read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()

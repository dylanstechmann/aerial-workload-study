import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import batch_domain_rollup
from domain_survey_evidence import (
    TARGET_AGRICULTURE_YARD,
    TARGET_HUMANOID_WORKSPACE,
    TARGET_OCE_HUMANOID,
    attach_domain_provenance,
)
import settlement_contribution as sc
from test_domain_survey_evidence import (
    make_agriculture_yard_target,
    make_coverage_summary,
    make_humanoid_workspace_target,
    make_oce_humanoid_result,
    sha256_bytes as fixture_sha256_bytes,
)


ROOT = Path(__file__).parent
SETTLEMENT_DIR = ROOT / "examples" / "settlement-001"
SCENARIO_PATH = SETTLEMENT_DIR / "scenario.json"
CONTRIBUTION_PATH = SETTLEMENT_DIR / "contribution.json"
DISPATCH_QUEUE_PATH = SETTLEMENT_DIR / "dispatch-queue.json"
HANDOFFS_PATH = ROOT / "handoffs.json"

PINNED_SCENARIO_BYTES = 6432
PINNED_SCENARIO_SHA256 = (
    "7f0afd3e4553a3ba2560fba8256aba6ba68c4c8fb0c75b495e51cb2317f73e00"
)
PINNED_CONTRIBUTION_BYTES = 7408
PINNED_CONTRIBUTION_SHA256 = (
    "a3739f8d3668e39cf8e2f393772cc5158e0959f2aee1b7cd921ddefd9734af5b"
)
PINNED_DISPATCH_QUEUE_BYTES = 7805
PINNED_DISPATCH_QUEUE_SHA256 = (
    "4921d8288b16ae00f3d3b68cfe94158573b10838fa140218f2b364fd8fee143f"
)
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)
PINNED_DOMAIN_ADAPTER_SHA256 = (
    "5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6"
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SettlementContributionTests(unittest.TestCase):
    def test_vendored_scenario_pin_and_existing_repo_pins_are_intact(self):
        raw = SCENARIO_PATH.read_bytes()
        self.assertEqual(len(raw), PINNED_SCENARIO_BYTES)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), PINNED_SCENARIO_SHA256)

        # Confirm domain_survey_evidence.py and all pinned fixtures remain untouched.
        self.assertEqual(
            sha256_file(ROOT / "domain_survey_evidence.py"),
            PINNED_DOMAIN_ADAPTER_SHA256,
        )
        self.assertEqual(sha256_file(HANDOFFS_PATH), PINNED_HANDOFFS_SHA256)
        self.assertEqual(
            sha256_file(ROOT / "examples" / "survey-evidence.json"),
            sc.VENDORED_BASELINE_MANIFEST_SHA256,
        )
        self.assertEqual(
            sha256_file(ROOT / "examples" / "gap-cluster-survey-evidence.json"),
            sc.VENDORED_GAP_CLUSTER_MANIFEST_SHA256,
        )
        self.assertEqual(
            sha256_file(ROOT / "examples" / "gap-cluster-survey-coverage.json"),
            sc.VENDORED_GAP_CLUSTER_COVERAGE_SHA256,
        )
        self.assertEqual(
            sha256_file(ROOT / "examples" / "gap-spread-survey-evidence.json"),
            sc.VENDORED_GAP_SPREAD_MANIFEST_SHA256,
        )
        self.assertEqual(
            sha256_file(ROOT / "examples" / "gap-spread-survey-coverage.json"),
            sc.VENDORED_GAP_SPREAD_COVERAGE_SHA256,
        )
        self.assertEqual(
            sha256_file(ROOT / "examples" / "oce-humanoid-work-packages.json"),
            sc.VENDORED_OCE_HUMANOID_TARGET_SHA256,
        )

    def test_deterministic_emitter_matches_committed_contribution_and_dispatch_queue(self):
        contribution, dispatch_summary = sc.build_settlement_contribution()

        contrib_bytes = sc.canonical_json_bytes(contribution)
        self.assertEqual(len(contrib_bytes), PINNED_CONTRIBUTION_BYTES)
        self.assertEqual(sc.sha256_bytes(contrib_bytes), PINNED_CONTRIBUTION_SHA256)
        self.assertEqual(CONTRIBUTION_PATH.read_bytes(), contrib_bytes)

        queue_bytes = sc.canonical_json_bytes(dispatch_summary)
        self.assertEqual(len(queue_bytes), PINNED_DISPATCH_QUEUE_BYTES)
        self.assertEqual(sc.sha256_bytes(queue_bytes), PINNED_DISPATCH_QUEUE_SHA256)
        self.assertEqual(DISPATCH_QUEUE_PATH.read_bytes(), queue_bytes)

        # No host workspace paths leaked into emitted JSON.
        self.assertNotIn(str(ROOT), contrib_bytes.decode("utf-8"))
        self.assertNotIn(str(ROOT), queue_bytes.decode("utf-8"))

        # Second call is byte-identical.
        contribution_2, dispatch_summary_2 = sc.build_settlement_contribution()
        self.assertEqual(sc.canonical_json_bytes(contribution_2), contrib_bytes)
        self.assertEqual(sc.canonical_json_bytes(dispatch_summary_2), queue_bytes)

    def test_contribution_schema_resources_services_and_gates_invariants(self):
        scenario, scenario_sha = sc.load_scenario(SCENARIO_PATH)
        contribution, _ = sc.build_settlement_contribution()

        self.assertEqual(sc.validate_contribution(contribution, scenario, scenario_sha), [])
        self.assertEqual(set(contribution.keys()), sc.REQUIRED_CONTRIBUTION_KEYS)
        self.assertEqual(contribution["schema"], "settlement-contribution/1")
        self.assertEqual(contribution["scenario_id"], "settlement-001")
        self.assertEqual(contribution["scenario_sha256"], PINNED_SCENARIO_SHA256)
        self.assertEqual(contribution["repo"], "aerial-workload-study")
        self.assertEqual(contribution["zone_id"], "drone-ops")
        self.assertEqual(contribution["site"], "earth-subsurface")
        self.assertIs(contribution["synthetic"], True)
        self.assertEqual(contribution["generated_by"], sc.GENERATED_BY)

        resources = contribution["resources"]
        self.assertEqual(
            [r["resource"] for r in resources],
            scenario["resources"],
        )
        by_name = {r["resource"]: r for r in resources}

        # Derived metrics from handoffs.json.
        self.assertEqual(by_name["drone_flight_minutes_per_day"]["direction"], "demand")
        self.assertEqual(by_name["drone_flight_minutes_per_day"]["status"], "derived")
        self.assertEqual(by_name["drone_flight_minutes_per_day"]["value"], 180.0)
        self.assertEqual(by_name["drone_flight_minutes_per_day"]["source_ref"], "handoffs.json")

        self.assertEqual(by_name["crew_hours_per_day"]["direction"], "demand")
        self.assertEqual(by_name["crew_hours_per_day"]["status"], "derived")
        self.assertEqual(by_name["crew_hours_per_day"]["value"], 1.833333)
        self.assertEqual(by_name["crew_hours_per_day"]["source_ref"], "handoffs.json")

        # Remaining 7 unmodeled physical resources stay not_assessed with null value.
        unmodeled = [
            "electricity_kwh_per_day",
            "water_l_per_day",
            "floor_area_m2",
            "robot_hours_per_day",
            "oxygen_kg_per_day",
            "consumables_kg_per_day",
            "food_kcal_per_day",
        ]
        for res_name in unmodeled:
            self.assertEqual(by_name[res_name]["status"], "not_assessed")
            self.assertIsNone(by_name[res_name]["value"])

        # Every source_ref points to an actual local file in the repo.
        for entry in resources:
            self.assertTrue((ROOT / entry["source_ref"]).is_file(), entry["source_ref"])

        # Declared services contract.
        service_tuples = [
            (s["service_id"], s["direction"], s["counterpart_zone"])
            for s in contribution["services"]
        ]
        self.assertEqual(
            service_tuples,
            [
                ("aerial_task_scheduling", "provides", None),
                ("aerial_inspection", "needs", "drone-ops"),
                ("power_and_water_utilities", "needs", "life-support"),
                ("crew_training", "needs", "training-center"),
            ],
        )

        # Gates explicitly keep BG-001..015 unresolved and sustainability not_assessed.
        gates_text = "\n".join(contribution["gates"])
        self.assertIn("BG-001..015 remain UNRESOLVED", gates_text)
        self.assertIn("not_assessed", gates_text)
        self.assertIn("controls_robot=false", gates_text)

    def test_dispatch_queue_summary_groups_zones_and_enforces_non_authorization(self):
        _, summary = sc.build_settlement_contribution()

        self.assertEqual(summary["schema"], sc.DISPATCH_QUEUE_SCHEMA)
        self.assertEqual(summary["scenario_id"], "settlement-001")
        self.assertEqual(summary["scenario_sha256"], PINNED_SCENARIO_SHA256)
        self.assertEqual(summary["as_of_minute"], 60)
        self.assertEqual(summary["sources"]["handoffs_sha256"], PINNED_HANDOFFS_SHA256)
        self.assertEqual(summary["sources"]["rollup_source"], "vendored_examples_batch_rollup")

        # Fail-closed non-authorization markers.
        self.assertIs(summary["synthetic"], True)
        self.assertEqual(summary["sustainability"], "not_assessed")
        self.assertIs(summary["controls_robot"], False)
        self.assertIs(summary["controls_flight"], False)
        self.assertIs(summary["physical_operation_authorized"], False)
        self.assertIs(summary["construction_authorized"], False)
        self.assertIs(summary["site_approved"], False)
        self.assertIs(summary["resolves_human_gate"], False)
        self.assertIs(summary["gate_status_changed"], False)
        self.assertEqual(summary["resolved_gates"], [])
        self.assertIs(summary["human_review_still_required"], True)
        self.assertEqual(summary["unresolved_bg_gates"], list(sc.UNRESOLVED_BG_GATES))

        totals = summary["totals"]
        self.assertEqual(totals["zone_count"], 2)
        self.assertEqual(totals["scheduled_job_count"], 6)
        self.assertEqual(totals["scheduled_window_minutes"], 180)
        self.assertEqual(totals["dispatch_span_minutes"], 110)
        self.assertEqual(totals["crew_review_hours_per_day"], 1.833333)
        self.assertEqual(totals["review_queue_count"], 3)
        self.assertEqual(totals["unconfirmed_job_count"], 2)
        self.assertEqual(totals["overdue_job_count"], 1)
        self.assertEqual(totals["pending_job_count"], 0)
        self.assertEqual(totals["rollup_receipt_count"], 3)
        self.assertEqual(totals["flagged_rollup_receipt_count"], 2)
        self.assertEqual(totals["rollup_duration_s"], 32.0)
        self.assertEqual(totals["total_pending_review_items"], 5)

        by_zone = {z["target_zone"]: z for z in summary["zones"]}
        self.assertEqual(sorted(by_zone), ["drone-ops", "fabrication-yard"])

        drone = by_zone["drone-ops"]
        self.assertEqual(drone["domains"], ["last-mile-delivery"])
        self.assertEqual(drone["scheduled_job_count"], 3)
        self.assertEqual(drone["scheduled_window_minutes"], 100)
        self.assertEqual(drone["dispatch_span_minutes"], 50)
        self.assertEqual(drone["review_queue_count"], 2)
        self.assertEqual(
            [item["job_id"] for item in drone["handoff_scenarios"][0]["review_queue"]],
            ["parcel-02", "parcel-03"],
        )

        fab = by_zone["fabrication-yard"]
        self.assertEqual(
            fab["domains"], ["construction-imagery", "oce-humanoid-work-packages"]
        )
        self.assertEqual(fab["scheduled_job_count"], 3)
        self.assertEqual(fab["scheduled_window_minutes"], 80)
        self.assertEqual(fab["dispatch_span_minutes"], 60)
        self.assertEqual(fab["review_queue_count"], 1)
        self.assertEqual(fab["rollup_receipt_count"], 3)
        self.assertEqual(fab["flagged_rollup_receipt_count"], 2)
        self.assertEqual(fab["rollup_duration_s"], 32.0)
        self.assertEqual(fab["pending_review_item_count"], 3)
        self.assertTrue(any("BG-001..015" in g for g in fab["pending_gates"]))

    def test_dispatch_queue_routes_multidomain_batch_rollup_across_four_zones(self):
        manifest_path = ROOT / "examples" / "survey-evidence.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest_sha = sha256_file(manifest_path)

        ag_target = make_agriculture_yard_target()
        _, ag_sha = fixture_sha256_bytes(ag_target)
        cov = make_coverage_summary(manifest)
        _, cov_sha = fixture_sha256_bytes(cov)
        ag_report = attach_domain_provenance(
            manifest,
            ag_target,
            target_mode=TARGET_AGRICULTURE_YARD,
            manifest_sha256=manifest_sha,
            target_sha256=ag_sha,
            coverage=cov,
            coverage_sha256=cov_sha,
        )

        ws_target = make_humanoid_workspace_target()
        _, ws_sha = fixture_sha256_bytes(ws_target)
        ws_report = attach_domain_provenance(
            manifest,
            ws_target,
            target_mode=TARGET_HUMANOID_WORKSPACE,
            manifest_sha256=manifest_sha,
            target_sha256=ws_sha,
        )

        oce_target = make_oce_humanoid_result()
        _, oce_sha = fixture_sha256_bytes(oce_target)
        oce_report = attach_domain_provenance(
            manifest,
            oce_target,
            target_mode=TARGET_OCE_HUMANOID,
            manifest_sha256=manifest_sha,
            target_sha256=oce_sha,
        )

        rollup = batch_domain_rollup.build_rollup(
            [
                (ag_report, fixture_sha256_bytes(ag_report)[1]),
                (ws_report, fixture_sha256_bytes(ws_report)[1]),
                (oce_report, fixture_sha256_bytes(oce_report)[1]),
            ]
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rollup_path = root / "multidomain-rollup.json"
            rollup_bytes = sc.canonical_json_bytes(rollup)
            rollup_path.write_bytes(rollup_bytes)

            run = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_contribution.py",
                    "dispatch-queue",
                    "--rollup",
                    str(rollup_path),
                    "--as-of",
                    "50",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            summary = json.loads(run.stdout)
            self.assertEqual(summary["as_of_minute"], 50)
            self.assertEqual(summary["sources"]["rollup_source"], "supplied_rollup_file")
            self.assertEqual(
                summary["sources"]["rollup_sha256"], sc.sha256_bytes(rollup_bytes)
            )
            zone_ids = [z["target_zone"] for z in summary["zones"]]
            self.assertEqual(
                zone_ids,
                ["drone-ops", "fabrication-yard", "farm", "robotics-bay"],
            )
            by_zone = {z["target_zone"]: z for z in summary["zones"]}
            self.assertEqual(by_zone["farm"]["domains"], ["agriculture-yard"])
            self.assertEqual(by_zone["farm"]["rollup_receipt_count"], 1)
            self.assertEqual(by_zone["robotics-bay"]["domains"], ["humanoid-workspace"])
            self.assertEqual(by_zone["robotics-bay"]["rollup_receipt_count"], 1)
            # At minute 50, bw-016-restoration-photos (due 60, completed 58) is pending, not queued.
            self.assertEqual(by_zone["fabrication-yard"]["pending_job_count"], 1)
            self.assertEqual(by_zone["fabrication-yard"]["review_queue_count"], 0)
            self.assertIs(summary["controls_robot"], False)
            self.assertIs(summary["resolves_human_gate"], False)

    def test_validation_and_rollup_checks_fail_closed(self):
        scenario, scenario_sha = sc.load_scenario(SCENARIO_PATH)
        contribution, _ = sc.build_settlement_contribution()

        # Contribution tampering cases.
        mutations = [
            ("extra-top-key", lambda c: c.update(extra=1)),
            ("synthetic-false", lambda c: c.update(synthetic=False)),
            ("bad-sha", lambda c: c.update(scenario_sha256="0" * 64)),
            (
                "not-assessed-nonzero",
                lambda c: c["resources"][0].update(value=1.0),
            ),
            (
                "derived-null",
                lambda c: c["resources"][3].update(value=None),
            ),
            (
                "missing-resource",
                lambda c: c["resources"].pop(),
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
            with self.subTest(contribution_mutation=label):
                tampered = copy.deepcopy(contribution)
                mutate(tampered)
                errors = sc.validate_contribution(tampered, scenario, scenario_sha)
                self.assertTrue(errors, f"expected error for {label}")

        # Rollup tampering cases.
        rollup, _ = sc.build_default_domain_rollup()
        rollup_mutations = [
            ("controls-robot", lambda r: r.update(controls_robot=True)),
            ("physical-op", lambda r: r.update(physical_operation_authorized=True)),
            ("resolves-gate", lambda r: r.update(resolves_human_gate=True)),
            ("human-review", lambda r: r.update(human_review_still_required=False)),
            ("skipped-flag", lambda r: r["receipts"][1].update(review_flags=[])),
            ("count-mismatch", lambda r: r.update(receipt_count=99)),
            (
                "duplicate-receipt",
                lambda r: r["receipts"][1].update(
                    receipt_sha256=r["receipts"][0]["receipt_sha256"]
                ),
            ),
        ]
        for label, mutate in rollup_mutations:
            with self.subTest(rollup_mutation=label):
                tampered = copy.deepcopy(rollup)
                mutate(tampered)
                with self.assertRaises(ValueError):
                    sc.validate_rollup_document(tampered)

    def test_cli_emit_validate_and_symlink_safety(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            out_contrib = root / "contribution.json"
            emit = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_contribution.py",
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

            # Stdout mode matches file bytes exactly.
            emit_stdout = subprocess.run(
                [sys.executable, "-B", "settlement_contribution.py", "emit"],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(emit_stdout.returncode, 0, emit_stdout.stderr)
            self.assertEqual(
                emit_stdout.stdout.encode("utf-8"), CONTRIBUTION_PATH.read_bytes()
            )

            # Validate subcommand exits 0 on valid contribution.
            val = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_contribution.py",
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

            # Tampered scenario fails pinned SHA check.
            bad_scenario = root / "bad-scenario.json"
            bad_scenario.write_text(
                SCENARIO_PATH.read_text(encoding="utf-8") + "\n", encoding="utf-8"
            )
            bad_run = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_contribution.py",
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
                    "settlement_contribution.py",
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

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import cli_hygiene
import domain_rollup_v2
from domain_rollup_v2 import (
    MAX_RECEIPT_BYTES,
    MAX_RECEIPTS,
    MAX_ROLLUP_BYTES,
    ROLLUP_SCHEMA,
    TARGET_AGRICULTURE_YARD,
    TARGET_HABITAT_SITE,
    TARGET_HUMANOID_WORKSPACE,
    TARGET_MODES,
    TARGET_OCE_HUMANOID,
    build_rollup,
    validate_domain_receipt,
)
from domain_survey_evidence import (
    COVERAGE_SCHEMA,
    attach_domain_provenance,
)
from test_domain_survey_evidence import (
    make_agriculture_yard_target,
    make_coverage_summary,
    make_humanoid_workspace_target,
    make_oce_humanoid_result,
    sha256_bytes,
)


ROOT = Path(__file__).parent
MANIFEST_PATH = ROOT / "examples" / "survey-evidence.json"
HABITAT_TARGET_PATH = ROOT / "examples" / "habitat-orbital-resource-exploration.json"

PINNED_DIGESTS = {
    "batch_domain_rollup.py": "0ef4aef4a57f4595574a909572ae11377c13d2ca4a80c3b1197867c266806ae9",
    "domain_survey_evidence.py": "5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6",
    "review_decision.py": "eb3f316595886d786b7194241051a8cd7715a79fbc4ef2a0ac4d15abed6967a5",
    "examples/settlement-001/dispatch-queue.json": "4921d8288b16ae00f3d3b68cfe94158573b10838fa140218f2b364fd8fee143f",
}

ROLLUP_FIELDS = {
    "schema",
    "receipt_count",
    "counts_by_target_mode",
    "receipts",
    "synthetic",
    "aggregate_only_scope",
    "controls_robot",
    "physical_operation_authorized",
    "resolves_human_gate",
    "human_review_still_required",
    "notice",
}

ROW_FIELDS = {
    "receipt_sha256",
    "target_mode",
    "target_sha256",
    "manifest_sha256",
    "fixture_id",
    "review_flags",
    "has_skipped_points",
    "skipped",
    "fixes",
    "duration_s",
    "coverage_attached",
    "has_unlocated_skips",
}

CONFIRMATION_KEYS = {
    "evidence_recorded",
    "confirmed",
    "coverage_confirmed",
    "gate_resolved",
}


class DomainRollupV2Tests(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.manifest_digest = hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest()

        self.ag_target = make_agriculture_yard_target()
        _, self.ag_digest = sha256_bytes(self.ag_target)
        coverage = make_coverage_summary(self.manifest)
        _, coverage_digest = sha256_bytes(coverage)
        self.ag_report = attach_domain_provenance(
            self.manifest,
            self.ag_target,
            target_mode=TARGET_AGRICULTURE_YARD,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.ag_digest,
            coverage=coverage,
            coverage_sha256=coverage_digest,
        )

        self.ws_target = make_humanoid_workspace_target()
        _, self.ws_digest = sha256_bytes(self.ws_target)
        self.ws_report = attach_domain_provenance(
            self.manifest,
            self.ws_target,
            target_mode=TARGET_HUMANOID_WORKSPACE,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.ws_digest,
        )

        self.oce_target = make_oce_humanoid_result()
        _, self.oce_digest = sha256_bytes(self.oce_target)
        self.oce_report = attach_domain_provenance(
            self.manifest,
            self.oce_target,
            target_mode=TARGET_OCE_HUMANOID,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.oce_digest,
        )

        self.hab_target = json.loads(HABITAT_TARGET_PATH.read_text(encoding="utf-8"))
        self.hab_digest = hashlib.sha256(HABITAT_TARGET_PATH.read_bytes()).hexdigest()
        self.hab_report = attach_domain_provenance(
            self.manifest,
            self.hab_target,
            target_mode=TARGET_HABITAT_SITE,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.hab_digest,
        )

        self.ag_report = json.loads(json.dumps(self.ag_report))
        self.ws_report = json.loads(json.dumps(self.ws_report))
        self.oce_report = json.loads(json.dumps(self.oce_report))
        self.hab_report = json.loads(json.dumps(self.hab_report))

        self.ag_receipt = (self.ag_report, sha256_bytes(self.ag_report)[1])
        self.ws_receipt = (self.ws_report, sha256_bytes(self.ws_report)[1])
        self.oce_receipt = (self.oce_report, sha256_bytes(self.oce_report)[1])
        self.hab_receipt = (self.hab_report, sha256_bytes(self.hab_report)[1])

    def test_all_four_target_modes_rollup_deterministically(self):
        all_four = [self.ag_receipt, self.ws_receipt, self.oce_receipt, self.hab_receipt]
        rollup = build_rollup(all_four)
        self.assertEqual(set(rollup), ROLLUP_FIELDS)
        self.assertEqual(rollup["schema"], ROLLUP_SCHEMA)
        self.assertEqual(rollup["receipt_count"], 4)
        self.assertEqual(
            rollup["counts_by_target_mode"],
            {
                TARGET_OCE_HUMANOID: 1,
                TARGET_AGRICULTURE_YARD: 1,
                TARGET_HUMANOID_WORKSPACE: 1,
                TARGET_HABITAT_SITE: 1,
            },
        )
        self.assertEqual(set(rollup["counts_by_target_mode"]), set(TARGET_MODES))
        self.assertIs(rollup["synthetic"], True)
        self.assertIs(rollup["aggregate_only_scope"], True)
        self.assertIs(rollup["controls_robot"], False)
        self.assertIs(rollup["physical_operation_authorized"], False)
        self.assertIs(rollup["resolves_human_gate"], False)
        self.assertIs(rollup["human_review_still_required"], True)

        for row, (report, digest) in zip(rollup["receipts"], all_four):
            self.assertEqual(set(row), ROW_FIELDS)
            self.assertEqual(row["receipt_sha256"], digest)
            self.assertEqual(row["target_mode"], report["target_mode"])
            self.assertEqual(row["target_sha256"], report["source"]["targetSha256"])
            self.assertEqual(row["manifest_sha256"], self.manifest_digest)
            self.assertEqual(row["fixture_id"], self.manifest["fixture_id"])
            self.assertEqual(row["review_flags"], [])
            self.assertIs(row["has_skipped_points"], False)
            self.assertEqual(row["skipped"], 0)
            self.assertEqual(row["fixes"], self.manifest["fixes"])
            self.assertEqual(row["duration_s"], self.manifest["duration_s"])
            self.assertIs(row["has_unlocated_skips"], False)

        self.assertEqual(
            [row["coverage_attached"] for row in rollup["receipts"]],
            [True, False, False, False],
        )
        self.assertEqual(build_rollup(all_four), rollup)
        reversed_rollup = build_rollup(list(reversed(all_four)))
        self.assertEqual(
            [row["target_mode"] for row in reversed_rollup["receipts"]],
            [
                TARGET_HABITAT_SITE,
                TARGET_OCE_HUMANOID,
                TARGET_HUMANOID_WORKSPACE,
                TARGET_AGRICULTURE_YARD,
            ],
        )

    def test_minimal_optional_target_metadata_receipts_are_accepted(self):
        minimal_ag = {"controls_robot": False, "site_approved": False}
        _, ag_digest = sha256_bytes(minimal_ag)
        ag_report = attach_domain_provenance(
            self.manifest,
            minimal_ag,
            target_mode=TARGET_AGRICULTURE_YARD,
            manifest_sha256=self.manifest_digest,
            target_sha256=ag_digest,
        )

        minimal_ws = {"scope": "simulation_only", "controls_robot": False}
        _, ws_digest = sha256_bytes(minimal_ws)
        ws_report = attach_domain_provenance(
            self.manifest,
            minimal_ws,
            target_mode=TARGET_HUMANOID_WORKSPACE,
            manifest_sha256=self.manifest_digest,
            target_sha256=ws_digest,
        )

        partial_ag = {"schema": "synthetic-farm-yard/1", "component": {"component_id": "BF-002"}}
        _, partial_digest = sha256_bytes(partial_ag)
        partial_report = attach_domain_provenance(
            self.manifest,
            partial_ag,
            target_mode=TARGET_AGRICULTURE_YARD,
            manifest_sha256=self.manifest_digest,
            target_sha256=partial_digest,
        )

        rollup = build_rollup([
            (ag_report, sha256_bytes(ag_report)[1]),
            (ws_report, sha256_bytes(ws_report)[1]),
            (partial_report, sha256_bytes(partial_report)[1]),
        ])
        self.assertEqual(rollup["receipt_count"], 3)
        self.assertEqual(rollup["counts_by_target_mode"][TARGET_AGRICULTURE_YARD], 2)
        self.assertEqual(rollup["counts_by_target_mode"][TARGET_HUMANOID_WORKSPACE], 1)
        self.assertEqual(rollup["counts_by_target_mode"][TARGET_HABITAT_SITE], 0)

    def test_oce_receipt_with_schedule_comparison_is_accepted_and_checked(self):
        graph = {"BW-015": [], "BW-019": [], "BW-020": ["BW-019"]}
        graph_sha = hashlib.sha256(
            json.dumps(graph, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        comparison = {
            "schemaVersion": "1.0.0",
            "comparisonScope": "work package IDs and direct prerequisites",
            "referenceGraphSha256": graph_sha,
            "suppliedGraphSha256": graph_sha,
            "referencePackageCount": 3,
            "suppliedPackageCount": 3,
            "missingPackageIds": [],
            "extraPackageIds": [],
            "sharedPackageDifferences": [],
            "graphMatches": True,
        }
        _, comp_sha = sha256_bytes(comparison)
        oce_compared = attach_domain_provenance(
            self.manifest,
            self.oce_target,
            target_mode=TARGET_OCE_HUMANOID,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.oce_digest,
            comparison=comparison,
            comparison_sha256=comp_sha,
        )
        rollup = build_rollup([(oce_compared, sha256_bytes(oce_compared)[1])])
        self.assertEqual(rollup["receipt_count"], 1)

        missing_sha = copy.deepcopy(oce_compared)
        del missing_sha["source"]["scheduleComparisonSha256"]
        with self.assertRaisesRegex(ValueError, "scheduleComparisonSha256"):
            validate_domain_receipt(missing_sha)

        stray_comparison = copy.deepcopy(self.oce_report)
        stray_comparison["dependency_scope"]["register_comparison"] = comparison
        with self.assertRaisesRegex(ValueError, "register_comparison"):
            validate_domain_receipt(stray_comparison)

        # Uncompared receipt cannot claim complete/partial/different schedule
        fake_complete = copy.deepcopy(self.oce_report)
        fake_complete["dependency_scope"]["canonical_schedule_completeness"] = "complete"
        with self.assertRaisesRegex(ValueError, "unverified"):
            validate_domain_receipt(fake_complete)

        # Compared receipt cannot claim unverified or carry malformed register_comparison
        bad_compared_cases = [
            (
                "compared-unverified",
                lambda r: r["dependency_scope"].update(canonical_schedule_completeness="unverified"),
                "cannot be 'unverified'",
            ),
            (
                "empty-register-comparison",
                lambda r: r["dependency_scope"].update(register_comparison={}),
                "missing required fields",
            ),
            (
                "supplied-graph-sha-drift",
                lambda r: r["dependency_scope"]["register_comparison"].update(suppliedGraphSha256="0" * 64),
                "disagrees with dependency_scope.supplied_graph_sha256",
            ),
            (
                "supplied-count-drift",
                lambda r: r["dependency_scope"]["register_comparison"].update(suppliedPackageCount=2),
                "disagrees with included_package_ids",
            ),
            (
                "graph-matches-contradiction",
                lambda r: r["dependency_scope"]["register_comparison"].update(graphMatches=False),
                "contradicts declared differences",
            ),
            (
                "completeness-contradiction",
                lambda r: r["dependency_scope"].update(canonical_schedule_completeness="partial"),
                "must be 'complete'",
            ),
            (
                "digest-contradicts-match",
                lambda r: r["dependency_scope"]["register_comparison"].update(referenceGraphSha256="f" * 64),
                "contradict graphMatches",
            ),
        ]
        for label, mutate, pattern in bad_compared_cases:
            with self.subTest(compared_case=label):
                tampered = copy.deepcopy(oce_compared)
                mutate(tampered)
                with self.assertRaisesRegex(ValueError, pattern):
                    validate_domain_receipt(tampered)

        # Valid partial comparison (missing canonical package BW-021) is accepted
        partial_comparison = {
            "schemaVersion": "1.0.0",
            "comparisonScope": "work package IDs and direct prerequisites",
            "referenceGraphSha256": "e" * 64,
            "suppliedGraphSha256": graph_sha,
            "referencePackageCount": 4,
            "suppliedPackageCount": 3,
            "missingPackageIds": ["BW-021"],
            "extraPackageIds": [],
            "sharedPackageDifferences": [],
            "graphMatches": False,
        }
        _, partial_comp_sha = sha256_bytes(partial_comparison)
        oce_partial = attach_domain_provenance(
            self.manifest,
            self.oce_target,
            target_mode=TARGET_OCE_HUMANOID,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.oce_digest,
            comparison=partial_comparison,
            comparison_sha256=partial_comp_sha,
        )
        self.assertEqual(
            oce_partial["dependency_scope"]["canonical_schedule_completeness"], "partial"
        )
        self.assertEqual(build_rollup([(oce_partial, sha256_bytes(oce_partial)[1])])["receipt_count"], 1)

        # Claiming 'different' on a 'partial' comparison fails closed
        wrong_partial = copy.deepcopy(oce_partial)
        wrong_partial["dependency_scope"]["canonical_schedule_completeness"] = "different"
        with self.assertRaisesRegex(ValueError, "must be 'partial'"):
            validate_domain_receipt(wrong_partial)

        # Dropping a required OCE humanoid package fails closed
        dropped_pkg = copy.deepcopy(self.oce_report)
        dropped_pkg["evidence"].pop()
        with self.assertRaisesRegex(ValueError, "missing BW-020"):
            validate_domain_receipt(dropped_pkg)

    def test_skipped_receipts_never_pool_into_confirmations(self):
        skipped_manifest = copy.deepcopy(self.manifest)
        skipped_manifest["skipped"] = 2
        _, skipped_digest = sha256_bytes(skipped_manifest)
        producer_coverage = {
            "schema": COVERAGE_SCHEMA,
            "fixture_id": skipped_manifest["fixture_id"],
            "domain_target": "habitat-site",
            "gpx_sha256": "b" * 64,
            "evidence_sha256": skipped_digest,
            "fixes": skipped_manifest["fixes"],
            "skipped": 2,
            "duration_s": skipped_manifest["duration_s"],
            "gap_threshold_s": 2.0,
            "max_inter_fix_gap_s": 3.0,
            "gap_count_over_threshold": 1,
            "has_unlocated_skips": True,
            "aggregate_only_scope": True,
            "controls_robot_or_flight": False,
            "resolves_human_gate": False,
        }
        _, coverage_digest = sha256_bytes(producer_coverage)
        report = attach_domain_provenance(
            skipped_manifest,
            self.hab_target,
            target_mode=TARGET_HABITAT_SITE,
            manifest_sha256=skipped_digest,
            target_sha256=self.hab_digest,
            coverage=producer_coverage,
            coverage_sha256=coverage_digest,
        )
        rollup = build_rollup([(report, sha256_bytes(report)[1])])
        row = rollup["receipts"][0]
        self.assertEqual(row["target_mode"], TARGET_HABITAT_SITE)
        self.assertIs(row["has_skipped_points"], True)
        self.assertEqual(row["review_flags"], ["skipped_points_present"])
        self.assertEqual(row["skipped"], 2)
        self.assertIs(row["has_unlocated_skips"], True)
        self.assertIs(row["coverage_attached"], True)

        def check_no_confirmation_keys(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    self.assertNotIn(key, CONFIRMATION_KEYS)
                    check_no_confirmation_keys(child)
            elif isinstance(value, list):
                for child in value:
                    check_no_confirmation_keys(child)

        check_no_confirmation_keys(rollup)

        # Half-producer coverage mixing & contradictory gap stats fail closed
        coverage_mutations = [
            (
                "missing-evidence-sha",
                lambda r: r["coverage"].pop("evidence_sha256"),
                "mixes producer and legacy fields",
            ),
            (
                "missing-controls-flag",
                lambda r: r["coverage"].pop("controls_robot_or_flight"),
                "mixes producer and legacy fields",
            ),
            (
                "gap-exceeds-threshold-with-zero-count",
                lambda r: r["coverage"].update(gap_threshold_s=2.0, max_inter_fix_gap_s=5.0, gap_count_over_threshold=0),
                "contradicts",
            ),
            (
                "gap-within-threshold-with-nonzero-count",
                lambda r: r["coverage"].update(gap_threshold_s=2.0, max_inter_fix_gap_s=2.0, gap_count_over_threshold=1),
                "contradicts",
            ),
            (
                "gap-count-exceeds-intervals",
                lambda r: r["coverage"].update(gap_threshold_s=2.0, max_inter_fix_gap_s=3.0, gap_count_over_threshold=skipped_manifest["fixes"]),
                "inter-fix intervals",
            ),
        ]
        for label, mutate, pattern in coverage_mutations:
            with self.subTest(coverage_mutation=label):
                tampered = copy.deepcopy(report)
                mutate(tampered)
                with self.assertRaisesRegex(ValueError, pattern):
                    validate_domain_receipt(tampered)

        # Negative zero inputs canonicalize to +0.0 (never emit -0.0 in JSON)
        neg_zero = copy.deepcopy(self.ag_report)
        neg_zero["survey"]["duration_s"] = -0.0
        neg_zero["coverage"]["duration_s"] = -0.0
        neg_rollup = build_rollup([(neg_zero, "c" * 64)])
        self.assertNotIn("-0.0", json.dumps(neg_rollup, sort_keys=True, allow_nan=False))

    def test_survey_and_oce_evidence_consistency_defects_fail_closed(self):
        survey_mutations = [
            ("reversed-band", lambda r: r["survey"].update(band_m=[5.05, 3.79]), "lower bound"),
            ("short-band", lambda r: r["survey"].update(band_m=[3.79]), "two finite numbers"),
            ("degraded-mismatch", lambda r: r["survey"].update(degraded_s=0.0), "seconds_in_mode.degraded"),
            ("missing-degraded-mode", lambda r: r["survey"].update(seconds_in_mode={"tracking": 9.5}), "degraded"),
            ("empty-statement", lambda r: r["survey"]["statements"].update(not_flight_evidence=""), "nonempty string"),
            ("missing-statement-key", lambda r: r["survey"]["statements"].pop("not_flight_evidence"), "missing required fields"),
        ]
        for label, mutate, pattern in survey_mutations:
            with self.subTest(scope="survey", mutation=label):
                report = copy.deepcopy(self.ag_report)
                mutate(report)
                with self.assertRaisesRegex(ValueError, pattern):
                    validate_domain_receipt(report)

        oce_evidence_mutations = [
            ("evidence-reversed-band", lambda r: r["evidence"][0].update(band_m=[5.05, 3.79]), "lower bound"),
            ("evidence-drifted-band", lambda r: r["evidence"][0].update(band_m=[1.0, 2.0]), "band_m disagrees"),
            ("evidence-drifted-degraded", lambda r: r["evidence"][0].update(degraded_s=0.0), "degraded_s"),
            ("evidence-drifted-statements", lambda r: r["evidence"][0]["statements"].update(not_flight_evidence="tampered"), "statements disagree"),
            ("evidence-unscoped-package", lambda r: r["evidence"][0].update(package_id="BW-999"), "included_package_ids"),
            ("evidence-unknown-gate", lambda r: r["evidence"][0]["required_gates"][0].update(gate_id="BG-999"), "unresolved_gates"),
            ("oce-result-sha-drift", lambda r: r["source"].update(oceResultSha256="0" * 64), "oceResultSha256"),
        ]
        for label, mutate, pattern in oce_evidence_mutations:
            with self.subTest(scope="oce-evidence", mutation=label):
                report = copy.deepcopy(self.oce_report)
                mutate(report)
                with self.assertRaisesRegex(ValueError, pattern):
                    validate_domain_receipt(report)

    def test_farm_digest_and_target_source_agreement_defects_fail_closed(self):
        ag_mutations = [
            ("bad-farm-sha-target", lambda r: (r["target"].update(farmReportSha256="not-a-digest"), r["source"].update(farmReportSha256="not-a-digest")), "SHA-256"),
            ("target-only-farm-sha", lambda r: r["source"].pop("farmReportSha256"), "must appear together"),
            ("source-only-component", lambda r: r["target"].pop("componentId"), "must appear together"),
            ("drifted-component", lambda r: r["source"].update(componentId="BF-999"), "disagrees"),
            ("drifted-farm-sha", lambda r: r["source"].update(farmReportSha256="f" * 64), "disagrees"),
            ("drifted-area", lambda r: r["source"].update(screenhouseAreaM2=999), "disagrees"),
            ("cross-mode-source-key", lambda r: r["source"].update(robotId="pocket-pal"), "unknown fields"),
            ("coverage-modes-drift", lambda r: r["coverage"]["seconds_in_mode"].update(degraded=0.0), "seconds_in_mode disagrees"),
            ("coverage-acc-drift", lambda r: r["coverage"]["accuracy_from"].update(default=999), "accuracy_from disagrees"),
            ("coverage-bad-schema", lambda r: r["source"].update(coverageSchema="other/1"), "coverageSchema"),
        ]
        for label, mutate, pattern in ag_mutations:
            with self.subTest(scope="agriculture-yard", mutation=label):
                report = copy.deepcopy(self.ag_report)
                mutate(report)
                with self.assertRaisesRegex(ValueError, pattern):
                    validate_domain_receipt(report)

        ws_mutations = [
            ("drifted-robot", lambda r: r["source"].update(robotId="other-bot"), "disagrees"),
            ("source-only-zone", lambda r: r["target"].pop("zone"), "must appear together"),
            ("empty-task-id", lambda r: (r["target"].update(taskId=""), r["source"].update(taskId="")), "nonempty string"),
        ]
        for label, mutate, pattern in ws_mutations:
            with self.subTest(scope="humanoid-workspace", mutation=label):
                report = copy.deepcopy(self.ws_report)
                mutate(report)
                with self.assertRaisesRegex(ValueError, pattern):
                    validate_domain_receipt(report)

        hab_mutations = [
            ("human-review-false", lambda r: r.update(human_review_still_required=False), "must be true"),
            ("resolves-gate-true", lambda r: r.update(resolves_human_gate=True), "must be False"),
            ("site-approved-true", lambda r: r.update(site_approved=True), "must be False"),
            ("wrong-target-schema", lambda r: (r["target"].update(targetSchema="other/1"), r["source"].update(targetSchema="other/1")), "targetSchema"),
            ("scenario-count-mismatch", lambda r: (r["target"].update(scenarioCount=2), r["source"].update(scenarioCount=2)), "scenarioCount"),
            ("duplicate-scenario-ids", lambda r: (r["target"].update(scenarioCount=2, scenarioIds=["dup", "dup"]), r["source"].update(scenarioCount=2, scenarioIds=["dup", "dup"])), "duplicates"),
            ("source-scenario-drift", lambda r: r["source"].update(scenarioIds=["different-id"]), "disagrees"),
        ]
        for label, mutate, pattern in hab_mutations:
            with self.subTest(scope="habitat-site", mutation=label):
                report = copy.deepcopy(self.hab_report)
                mutate(report)
                with self.assertRaisesRegex(ValueError, pattern):
                    validate_domain_receipt(report)

    def test_duplicate_receipt_cap_and_bounded_write(self):
        with self.assertRaisesRegex(ValueError, "duplicate receipt"):
            build_rollup([self.hab_receipt, self.hab_receipt])
        with self.assertRaisesRegex(ValueError, "at least one receipt"):
            build_rollup([])
        with self.assertRaisesRegex(ValueError, "at most"):
            build_rollup([(self.hab_receipt[0], f"{i:064x}") for i in range(MAX_RECEIPTS + 1)])

        rollup = build_rollup([(self.hab_receipt[0], f"{i:064x}") for i in range(MAX_RECEIPTS)])
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "rollup.json"
            with self.assertRaisesRegex(ValueError, "output limit"):
                domain_rollup_v2._write_new_json_file(
                    out, rollup, label="domain rollup output", maximum=MAX_ROLLUP_BYTES
                )
            self.assertFalse(out.exists())

    def test_cli_roundtrip_and_strict_io(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt_paths = []
            for name, receipt in (
                ("ag", self.ag_receipt),
                ("ws", self.ws_receipt),
                ("oce", self.oce_receipt),
                ("hab", self.hab_receipt),
            ):
                path = root / f"{name}-receipt.json"
                path.write_bytes(sha256_bytes(receipt[0])[0])
                receipt_paths.append(path)

            out_path = root / "rollup-v2.json"
            emit = subprocess.run(
                [
                    sys.executable, "-B", "domain_rollup_v2.py",
                    "--receipt", str(receipt_paths[0]),
                    "--receipt", str(receipt_paths[1]),
                    "--receipt", str(receipt_paths[2]),
                    "--receipt", str(receipt_paths[3]),
                    "--out", str(out_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(emit.returncode, 0, emit.stderr)
            document = json.loads(emit.stdout)
            self.assertEqual(document["schema"], ROLLUP_SCHEMA)
            self.assertEqual(document["receipt_count"], 4)
            self.assertEqual(document["counts_by_target_mode"][TARGET_HABITAT_SITE], 1)
            self.assertEqual(out_path.read_text(encoding="utf-8"), emit.stdout)

            # Reject symlink input
            in_link = root / "in-link.json"
            os.symlink(receipt_paths[0], in_link)
            refused_in = subprocess.run(
                [
                    sys.executable, "-B", "domain_rollup_v2.py",
                    "--receipt", str(in_link),
                    "--out", str(root / "in-link-out.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused_in.returncode, 2)
            self.assertIn("regular file", refused_in.stderr)

            # Reject existing destination
            refused_existing = subprocess.run(
                [
                    sys.executable, "-B", "domain_rollup_v2.py",
                    "--receipt", str(receipt_paths[0]),
                    "--out", str(out_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused_existing.returncode, 2)
            self.assertIn("already exists", refused_existing.stderr)

            # Reject NaN token
            nan_file = root / "nan.json"
            nan_file.write_text('{"schema": NaN}', encoding="utf-8")
            refused_nan = subprocess.run(
                [
                    sys.executable, "-B", "domain_rollup_v2.py",
                    "--receipt", str(nan_file),
                    "--out", str(root / "nan-out.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused_nan.returncode, 2)
            self.assertIn("nonstandard JSON number", refused_nan.stderr)

            # Reject duplicate JSON keys
            dup_file = root / "dup.json"
            dup_file.write_text('{"schema":"a","schema":"b"}', encoding="utf-8")
            refused_dup = subprocess.run(
                [
                    sys.executable, "-B", "domain_rollup_v2.py",
                    "--receipt", str(dup_file),
                    "--out", str(root / "dup-out.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused_dup.returncode, 2)
            self.assertIn("duplicate JSON key", refused_dup.stderr)

            # Reject oversized receipt
            big_file = root / "big.json"
            big_file.write_bytes(b" " * (MAX_RECEIPT_BYTES + 1))
            refused_big = subprocess.run(
                [
                    sys.executable, "-B", "domain_rollup_v2.py",
                    "--receipt", str(big_file),
                    "--out", str(root / "big-out.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused_big.returncode, 2)
            self.assertIn("byte input limit", refused_big.stderr)

            # Reject symlinked parent on --out (must not write into symlink target)
            out_real = root / "out-real"
            out_real.mkdir()
            out_parent_link = root / "out-parent-link"
            os.symlink(out_real, out_parent_link)
            refused_out_parent = subprocess.run(
                [
                    sys.executable, "-B", "domain_rollup_v2.py",
                    "--receipt", str(receipt_paths[0]),
                    "--out", str(out_parent_link / "rollup.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused_out_parent.returncode, 2)
            self.assertIn("symlinked parent", refused_out_parent.stderr)
            self.assertFalse((out_real / "rollup.json").exists())

            # Reject symlinked parent on --receipt input
            in_real = root / "in-real"
            in_real.mkdir()
            (in_real / "r0.json").write_bytes(receipt_paths[0].read_bytes())
            in_parent_link = root / "in-parent-link"
            os.symlink(in_real, in_parent_link)
            refused_in_parent = subprocess.run(
                [
                    sys.executable, "-B", "domain_rollup_v2.py",
                    "--receipt", str(in_parent_link / "r0.json"),
                    "--out", str(root / "in-parent-out.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused_in_parent.returncode, 2)
            self.assertIn("regular file", refused_in_parent.stderr)

            # Reject >4300-digit integer in --receipt input across Python 3.9-3.13
            big_int_receipt = root / "big-int-receipt.json"
            big_int_receipt.write_text('{"n": ' + ("7" * 4301) + "}", encoding="utf-8")
            refused_big_int = subprocess.run(
                [
                    sys.executable, "-B", "domain_rollup_v2.py",
                    "--receipt", str(big_int_receipt),
                    "--out", str(root / "big-int-out.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused_big_int.returncode, 2)
            self.assertIn("4300", refused_big_int.stderr)

            # Reject missing parent directory on --out
            refused_missing_parent = subprocess.run(
                [
                    sys.executable, "-B", "domain_rollup_v2.py",
                    "--receipt", str(receipt_paths[0]),
                    "--out", str(root / "does-not-exist" / "rollup.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused_missing_parent.returncode, 2)
            self.assertIn("parent directory does not exist", refused_missing_parent.stderr)

    def test_pinned_v1_artifacts_remain_byte_identical(self):
        for rel_path, expected_sha in PINNED_DIGESTS.items():
            with self.subTest(path=rel_path):
                actual = hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
                self.assertEqual(actual, expected_sha)

    def test_cli_preflight_out_redaction_and_stdout_byte_limit(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            existing = root / "existing.json"
            existing.write_text("{}", encoding="utf-8")
            sym_target = root / "sym-out.json"
            os.symlink(root / "real-out.json", sym_target)
            real_dir = root / "real-dir"
            real_dir.mkdir()
            sym_parent = root / "sym-parent"
            os.symlink(real_dir, sym_parent)

            for bad_out in (existing, sym_target, sym_parent / "rollup.json"):
                with self.subTest(bad_out=bad_out.name):
                    err_buf = []
                    with mock.patch(
                        "domain_rollup_v2.read_json_file",
                        side_effect=AssertionError("should preflight --out before reading"),
                    ), mock.patch(
                        "domain_rollup_v2.build_rollup",
                        side_effect=AssertionError("should preflight --out before rollup"),
                    ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                        with self.assertRaises(SystemExit) as ctx:
                            domain_rollup_v2.main([
                                "--receipt", str(root / "does-not-matter.json"),
                                "--out", str(bad_out),
                            ])
                    self.assertEqual(ctx.exception.code, 2)
                    stderr_text = "".join(err_buf)
                    self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_text), stderr_text)

            # Host paths in CLI errors and argparse errors are redacted.
            for argv in (
                [
                    "--receipt", "/" + "home/alice/missing.json",
                    "--out", str(root / "out-missing.json"),
                ],
                [
                    "--unknown-flag", "/" + "home/alice/bad",
                ],
            ):
                with self.subTest(argv=argv):
                    err_buf = []
                    with mock.patch("sys.stderr.write", side_effect=err_buf.append):
                        with self.assertRaises(SystemExit) as ctx:
                            domain_rollup_v2.main(argv)
                    self.assertEqual(ctx.exception.code, 2)
                    stderr_text = "".join(err_buf)
                    self.assertNotIn("alice", stderr_text)
                    self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_text), stderr_text)

            # Output byte limit enforced before writing or printing stdout.
            receipt_path = root / "r0.json"
            receipt_path.write_text(json.dumps(self.oce_report), encoding="utf-8")
            capped_out = root / "capped-out.json"
            out_buf = []
            err_buf = []
            with mock.patch.object(domain_rollup_v2, "MAX_ROLLUP_BYTES", 64), mock.patch(
                "sys.stdout.write", side_effect=out_buf.append
            ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                with self.assertRaises(SystemExit) as ctx:
                    domain_rollup_v2.main([
                        "--receipt", str(receipt_path),
                        "--out", str(capped_out),
                    ])
            self.assertEqual(ctx.exception.code, 2)
            self.assertFalse(capped_out.exists())
            self.assertEqual("".join(out_buf), "")
            self.assertIn("output limit", "".join(err_buf))


if __name__ == "__main__":
    unittest.main()

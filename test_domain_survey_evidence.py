import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import audit
from domain_survey_evidence import (
    COVERAGE_SCHEMA,
    HABITAT_RESOURCES_SCHEMA,
    MAX_COVERAGE_BYTES,
    OCE_HUMANOID_PACKAGES,
    REPORT_SCHEMA,
    TARGET_AGRICULTURE_YARD,
    TARGET_HABITAT_SITE,
    TARGET_HUMANOID_WORKSPACE,
    TARGET_OCE_HUMANOID,
    attach_domain_provenance,
    build_handoff_queue_document,
    validate_files,
)
from oce_evidence import MAX_JSON_BYTES as MAX_TARGET_BYTES
from survey_evidence import MANIFEST_SCHEMA, MAX_MANIFEST_BYTES


ROOT = Path(__file__).parent
MANIFEST_PATH = ROOT / "examples" / "survey-evidence.json"
VENDORED_MANIFEST_SHA256 = "e75cb33acd935201ad55d92549a81b07e7c70f14111c198fe1cb1ad7e2efe973"
HABITAT_TARGET_PATH = ROOT / "examples" / "habitat-orbital-resource-exploration.json"
VENDORED_HABITAT_SHA256 = "7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc"


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def make_oce_humanoid_result():
    """Minimal original synthetic OCE result containing BW-015, BW-019, BW-020."""
    gates = [f"BG-{i:03d}" for i in range(1, 16)]
    return {
        "schemaVersion": "1.0.0",
        "sourceCommit": "0123456789abcdef0123456789abcdef01234567",
        "sourceVersion": "synthetic-humanoid-packages-1",
        "projectId": "BUNKER-01",
        "constructionAuthorized": False,
        "physicalValidationPerformed": False,
        "readinessStatus": "BLOCKED_UNRESOLVED_HUMAN_GATES",
        "syntheticPlanningOnly": True,
        "unresolvedGateIds": gates,
        "schedule": {
            "packages": [
                {
                    "packageId": "BW-015",
                    "dependencies": [],
                    "requiredGateIds": ["BG-009", "BG-010"],
                },
                {
                    "packageId": "BW-019",
                    "dependencies": [],
                    "requiredGateIds": ["BG-010", "BG-012"],
                },
                {
                    "packageId": "BW-020",
                    "dependencies": ["BW-019"],
                    "requiredGateIds": ["BG-010", "BG-012"],
                },
            ]
        },
        "evidenceHandoff": {
            "schemaVersion": "1.0.0",
            "exportType": "SYNTHETIC_EVIDENCE_HANDOFF",
            "status": "SYNTHETIC_UNREVIEWED",
            "constructionAuthorized": False,
            "physicalValidationPerformed": False,
            "humanAcceptancePerformed": False,
            "canonicalRegisters": {
                "workBreakdown": "projects/bunker01/construction/work-breakdown.csv",
                "qualityGates": "projects/bunker01/construction/quality-gates.csv",
            },
            "workPackages": [
                {
                    "packageId": "BW-015",
                    "requiredGateIds": ["BG-009", "BG-010"],
                    "evidenceStatus": "TBD",
                },
                {
                    "packageId": "BW-019",
                    "requiredGateIds": ["BG-010", "BG-012"],
                    "evidenceStatus": "TBD",
                },
                {
                    "packageId": "BW-020",
                    "requiredGateIds": ["BG-010", "BG-012"],
                    "evidenceStatus": "CONCEPT_ONLY",
                },
            ],
            "qualityGates": [{"gateId": gid, "status": "UNRESOLVED"} for gid in gates],
            "notice": "Original synthetic OCE humanoid work-package fixture; gates remain unresolved.",
        },
    }


def make_agriculture_yard_target():
    return {
        "schema": "synthetic-farm-yard-energy/1",
        "task": "above-ground dry-yard tagged tote transfer rehearsal",
        "scenario": {"name": "synthetic-dry-yard-screenhouse"},
        "component": {"component_id": "BF-001"},
        "campus": {"screenhouse_area_m2": 300},
        "farm_report_sha256": "a" * 64,
        "controls_robot": False,
        "site_approved": False,
        "coverage_gaps_located": False,
    }


def make_humanoid_workspace_target():
    return {
        "schema": "humanoid-robotics/task-rehearsal/1",
        "task_id": "earth-farm-inert-tote-handoff",
        "scope": "simulation_only",
        "robot": {"id": "pocket-pal"},
        "object": {"id": "farm-tote-label", "inert": True},
        "environment": {"site": "synthetic-earth-farm", "zone": "C"},
        "controls_robot": False,
        "physical_operation_authorized": False,
        "manufacturing_release": False,
    }


def make_coverage_summary(manifest):
    return {
        "schema": COVERAGE_SCHEMA,
        "fixture_id": manifest["fixture_id"],
        "receipt_sha256": manifest["receipt_sha256"],
        "trace_sha256": manifest["trace_sha256"],
        "sample_count": manifest["sample_count"],
        "sample_interval_s": manifest["sample_interval_s"],
        "fixes": manifest["fixes"],
        "skipped": manifest["skipped"],
        "duration_s": manifest["duration_s"],
        "path_m": manifest["path_m"],
        "band_m": manifest["band_m"],
        "seconds_in_mode": manifest["seconds_in_mode"],
        "degraded_s": manifest["degraded_s"],
        "accuracy_from": manifest["accuracy_from"],
        "coverage_gaps_located": False,
        "controls_robot": False,
        "site_approved": False,
        "physical_operation_authorized": False,
        "synthetic": True,
        "boundaries": {
            "not_survey_control": True,
            "not_gate_acceptance": True,
            "not_flight_evidence": True,
        },
        "notice": "Synthetic aggregate coverage summary only; skipped counts do not locate gaps.",
    }


def sha256_bytes(obj):
    raw = (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode("utf-8")
    return raw, hashlib.sha256(raw).hexdigest()


class DomainSurveyEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.manifest = load_json(MANIFEST_PATH)
        self.manifest_digest = hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest()
        self.oce_humanoid = make_oce_humanoid_result()
        _, self.oce_digest = sha256_bytes(self.oce_humanoid)
        self.ag_yard = make_agriculture_yard_target()
        _, self.ag_digest = sha256_bytes(self.ag_yard)
        self.humanoid_ws = make_humanoid_workspace_target()
        _, self.ws_digest = sha256_bytes(self.humanoid_ws)
        self.habitat_target = load_json(HABITAT_TARGET_PATH)
        self.habitat_digest = hashlib.sha256(HABITAT_TARGET_PATH.read_bytes()).hexdigest()

    def test_vendored_manifest_pin_is_untouched(self):
        self.assertEqual(self.manifest_digest, VENDORED_MANIFEST_SHA256)

    def test_oce_humanoid_work_packages_mode_preserves_unresolved_gates_and_aggregates(self):
        original_manifest = copy.deepcopy(self.manifest)
        original_target = copy.deepcopy(self.oce_humanoid)
        report = attach_domain_provenance(
            self.manifest,
            self.oce_humanoid,
            target_mode=TARGET_OCE_HUMANOID,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.oce_digest,
            expected_manifest_sha256=self.manifest_digest,
            expected_target_sha256=self.oce_digest,
        )
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        self.assertEqual(report["target_mode"], TARGET_OCE_HUMANOID)
        self.assertEqual([row["package_id"] for row in report["evidence"]], list(OCE_HUMANOID_PACKAGES))
        self.assertEqual(report["resolvedGates"], [])
        self.assertIs(report["gateStatusChanged"], False)
        self.assertIs(report["controls_robot"], False)
        self.assertIs(report["physical_operation_authorized"], False)
        for flag in (
            "constructionAuthorized",
            "physicalValidationPerformed",
            "humanAcceptancePerformed",
            "surveyAcceptancePerformed",
            "constructionAcceptancePerformed",
            "specialistAcceptancePerformed",
        ):
            self.assertIs(report[flag], False)

        for row in report["evidence"]:
            self.assertIs(row["gate_status_changed"], False)
            self.assertIs(row["has_skipped_points"], False)
            for field in ("fixes", "skipped", "duration_s", "seconds_in_mode", "accuracy_from"):
                self.assertEqual(row[field], self.manifest[field])
            self.assertTrue(row["required_gates"])
            for gate in row["required_gates"]:
                self.assertEqual(gate["status"], "UNRESOLVED")
                self.assertIs(gate["acceptance_performed"], False)

        self.assertEqual(
            [g["gate_id"] for g in report["unresolved_gates"]],
            [f"BG-{i:03d}" for i in range(1, 16)],
        )
        self.assertEqual(report["source"]["oceResultSha256"], self.oce_digest)
        self.assertEqual(report["source"]["targetSha256"], self.oce_digest)
        self.assertEqual(report["source"]["manifestSchema"], MANIFEST_SCHEMA)
        self.assertEqual(
            report["dependency_scope"]["included_package_ids"],
            ["BW-015", "BW-019", "BW-020"],
        )
        self.assertEqual(self.manifest, original_manifest)
        self.assertEqual(self.oce_humanoid, original_target)

    def test_oce_humanoid_mode_rejects_missing_packages_and_resolved_gates(self):
        for pkg in OCE_HUMANOID_PACKAGES:
            changed = copy.deepcopy(self.oce_humanoid)
            changed["schedule"]["packages"] = [
                row for row in changed["schedule"]["packages"] if row["packageId"] != pkg
            ]
            for row in changed["schedule"]["packages"]:
                row["dependencies"] = [d for d in row["dependencies"] if d != pkg]
            changed["evidenceHandoff"]["workPackages"] = [
                row for row in changed["evidenceHandoff"]["workPackages"] if row["packageId"] != pkg
            ]
            with self.subTest(missing_package=pkg), self.assertRaisesRegex(
                ValueError, f"missing required humanoid work packages: {pkg}"
            ):
                attach_domain_provenance(
                    self.manifest,
                    changed,
                    target_mode=TARGET_OCE_HUMANOID,
                    manifest_sha256=self.manifest_digest,
                    target_sha256=self.oce_digest,
                )

        accepted = copy.deepcopy(self.oce_humanoid)
        accepted["evidenceHandoff"]["qualityGates"][9]["status"] = "ACCEPTED"
        with self.assertRaisesRegex(ValueError, "must be 'UNRESOLVED'"):
            attach_domain_provenance(
                self.manifest,
                accepted,
                target_mode=TARGET_OCE_HUMANOID,
                manifest_sha256=self.manifest_digest,
                target_sha256=self.oce_digest,
            )

    def test_agriculture_yard_mode_and_optional_coverage_summary(self):
        coverage = make_coverage_summary(self.manifest)
        _, coverage_digest = sha256_bytes(coverage)
        report = attach_domain_provenance(
            self.manifest,
            self.ag_yard,
            target_mode=TARGET_AGRICULTURE_YARD,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.ag_digest,
            expected_target_sha256=self.ag_digest,
            coverage=coverage,
            coverage_sha256=coverage_digest,
            expected_coverage_sha256=coverage_digest,
        )
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        self.assertEqual(report["target_mode"], TARGET_AGRICULTURE_YARD)
        self.assertIs(report["controls_robot"], False)
        self.assertIs(report["site_approved"], False)
        self.assertIs(report["coverage_gaps_located"], False)
        self.assertIs(report["has_skipped_points"], False)
        self.assertEqual(report["review_flags"], [])
        self.assertEqual(report["target"]["artifact_sha256"], self.ag_digest)
        self.assertEqual(report["target"]["componentId"], "BF-001")
        self.assertEqual(report["target"]["screenhouseAreaM2"], 300.0)
        self.assertEqual(report["source"]["coverageSha256"], coverage_digest)
        self.assertEqual(report["source"]["coverageSchema"], COVERAGE_SCHEMA)
        self.assertEqual(report["coverage"]["schema"], COVERAGE_SCHEMA)
        self.assertIs(report["coverage"]["coverage_gaps_located"], False)
        for field in ("fixes", "skipped", "duration_s", "seconds_in_mode", "accuracy_from"):
            self.assertEqual(report["survey"][field], self.manifest[field])
            self.assertEqual(report["coverage"][field], self.manifest[field])

        for bad_flag in ("controls_robot", "site_approved", "coverage_gaps_located"):
            changed = copy.deepcopy(self.ag_yard)
            changed[bad_flag] = True
            with self.subTest(bad_flag=bad_flag), self.assertRaisesRegex(
                ValueError, f"agriculture-yard target.{bad_flag} must be False"
            ):
                attach_domain_provenance(
                    self.manifest,
                    changed,
                    target_mode=TARGET_AGRICULTURE_YARD,
                    manifest_sha256=self.manifest_digest,
                    target_sha256=self.ag_digest,
                )

    def test_humanoid_workspace_mode_preserves_non_operational_boundaries(self):
        report = attach_domain_provenance(
            self.manifest,
            self.humanoid_ws,
            target_mode=TARGET_HUMANOID_WORKSPACE,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.ws_digest,
            expected_target_sha256=self.ws_digest,
        )
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        self.assertEqual(report["target_mode"], TARGET_HUMANOID_WORKSPACE)
        self.assertIs(report["controls_robot"], False)
        self.assertIs(report["physical_operation_authorized"], False)
        self.assertIs(report["manufacturing_release"], False)
        self.assertEqual(report["target"]["taskId"], "earth-farm-inert-tote-handoff")
        self.assertEqual(report["target"]["robotId"], "pocket-pal")
        self.assertEqual(report["target"]["site"], "synthetic-earth-farm")
        self.assertEqual(report["target"]["zone"], "C")

        for bad_flag in ("controls_robot", "physical_operation_authorized", "manufacturing_release"):
            changed = copy.deepcopy(self.humanoid_ws)
            changed[bad_flag] = True
            with self.subTest(bad_flag=bad_flag), self.assertRaisesRegex(
                ValueError, f"humanoid-workspace target.{bad_flag} must be False"
            ):
                attach_domain_provenance(
                    self.manifest,
                    changed,
                    target_mode=TARGET_HUMANOID_WORKSPACE,
                    manifest_sha256=self.manifest_digest,
                    target_sha256=self.ws_digest,
                )

        non_sim = copy.deepcopy(self.humanoid_ws)
        non_sim["scope"] = "physical_operation"
        with self.assertRaisesRegex(ValueError, "simulation_only"):
            attach_domain_provenance(
                self.manifest,
                non_sim,
                target_mode=TARGET_HUMANOID_WORKSPACE,
                manifest_sha256=self.manifest_digest,
                target_sha256=self.ws_digest,
            )

    def test_coverage_summary_consistency_and_boundary_rejections(self):
        coverage = make_coverage_summary(self.manifest)
        _, coverage_digest = sha256_bytes(coverage)

        disagreeing = copy.deepcopy(coverage)
        disagreeing["skipped"] = 2
        with self.assertRaisesRegex(ValueError, "skipped disagrees"):
            attach_domain_provenance(
                self.manifest,
                self.ag_yard,
                target_mode=TARGET_AGRICULTURE_YARD,
                manifest_sha256=self.manifest_digest,
                target_sha256=self.ag_digest,
                coverage=disagreeing,
                coverage_sha256=coverage_digest,
            )

        bad_gap = copy.deepcopy(coverage)
        bad_gap["coverage_gaps_located"] = True
        with self.assertRaisesRegex(ValueError, "coverage_gaps_located must be False"):
            attach_domain_provenance(
                self.manifest,
                self.ag_yard,
                target_mode=TARGET_AGRICULTURE_YARD,
                manifest_sha256=self.manifest_digest,
                target_sha256=self.ag_digest,
                coverage=bad_gap,
                coverage_sha256=coverage_digest,
            )

        wrong_schema = copy.deepcopy(coverage)
        wrong_schema["schema"] = "wrong/1"
        with self.assertRaisesRegex(ValueError, "schema must be"):
            attach_domain_provenance(
                self.manifest,
                self.ag_yard,
                target_mode=TARGET_AGRICULTURE_YARD,
                manifest_sha256=self.manifest_digest,
                target_sha256=self.ag_digest,
                coverage=wrong_schema,
                coverage_sha256=coverage_digest,
            )

    def test_skipped_points_flagging_and_queue_holding(self):
        skipped_manifest = copy.deepcopy(self.manifest)
        skipped_manifest["skipped"] = 3
        raw, skipped_digest = sha256_bytes(skipped_manifest)
        report = attach_domain_provenance(
            skipped_manifest,
            self.ag_yard,
            target_mode=TARGET_AGRICULTURE_YARD,
            manifest_sha256=skipped_digest,
            target_sha256=self.ag_digest,
        )
        self.assertIs(report["has_skipped_points"], True)
        self.assertIs(report["survey"]["has_skipped_points"], True)
        self.assertEqual(report["survey"]["skipped"], 3)
        self.assertEqual(report["review_flags"], ["skipped_points_present"])

        queue_doc = build_handoff_queue_document(
            report,
            job_id="yard-survey-01",
            due_minute=15,
            evidence_minute=10,
        )
        handoff = queue_doc["scenarios"][0]["handoffs"][0]
        self.assertIs(handoff["evidence_recorded"], False)
        self.assertNotIn("evidence_minute", handoff)
        # Even after evidence_minute=10, audit.py keeps the skipped-point survey in the review queue.
        audited = audit.audit_document(queue_doc, as_of=12)[0]
        self.assertEqual(audited["review_queue"], ["yard-survey-01"])
        self.assertEqual(audited["jobs"][0]["status"], "unconfirmed")

    def test_fail_closed_file_hardening_symlinks_oversize_duplicate_keys_and_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ag_path = root / "ag.json"
            ag_bytes, ag_sha = sha256_bytes(self.ag_yard)
            ag_path.write_bytes(ag_bytes)

            # Digest mismatch on target and manifest
            wrong_sha = "0" * 64
            with self.assertRaisesRegex(ValueError, "target_sha256 SHA-256 mismatch"):
                validate_files(
                    MANIFEST_PATH,
                    ag_path,
                    target_mode=TARGET_AGRICULTURE_YARD,
                    expected_target_sha256=wrong_sha,
                )
            with self.assertRaisesRegex(ValueError, "manifest_sha256 SHA-256 mismatch"):
                validate_files(
                    MANIFEST_PATH,
                    ag_path,
                    target_mode=TARGET_AGRICULTURE_YARD,
                    expected_manifest_sha256=wrong_sha,
                )

            # Symlinks rejected for manifest, target, coverage, and handoff queue out
            manifest_link = root / "manifest-link.json"
            os.symlink(MANIFEST_PATH, manifest_link)
            with self.assertRaisesRegex(ValueError, "regular file"):
                validate_files(manifest_link, ag_path, target_mode=TARGET_AGRICULTURE_YARD)

            target_link = root / "target-link.json"
            os.symlink(ag_path, target_link)
            with self.assertRaisesRegex(ValueError, "regular file"):
                validate_files(MANIFEST_PATH, target_link, target_mode=TARGET_AGRICULTURE_YARD)

            cov_path = root / "coverage.json"
            cov_bytes, _ = sha256_bytes(make_coverage_summary(self.manifest))
            cov_path.write_bytes(cov_bytes)
            cov_link = root / "coverage-link.json"
            os.symlink(cov_path, cov_link)
            with self.assertRaisesRegex(ValueError, "regular file"):
                validate_files(
                    MANIFEST_PATH,
                    ag_path,
                    target_mode=TARGET_AGRICULTURE_YARD,
                    coverage_path=cov_link,
                )

            # Oversized files rejected for manifest, target, coverage
            big_manifest = root / "big-manifest.json"
            big_manifest.write_bytes(b" " * (MAX_MANIFEST_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "byte input limit"):
                validate_files(big_manifest, ag_path, target_mode=TARGET_AGRICULTURE_YARD)

            big_target = root / "big-target.json"
            big_target.write_bytes(b" " * (MAX_TARGET_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "byte input limit"):
                validate_files(MANIFEST_PATH, big_target, target_mode=TARGET_AGRICULTURE_YARD)

            big_cov = root / "big-cov.json"
            big_cov.write_bytes(b" " * (MAX_COVERAGE_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "byte input limit"):
                validate_files(
                    MANIFEST_PATH,
                    ag_path,
                    target_mode=TARGET_AGRICULTURE_YARD,
                    coverage_path=big_cov,
                )

            # Duplicate JSON keys rejected in manifest, target, coverage
            dup_manifest = root / "dup-manifest.json"
            dup_manifest.write_text('{"schema":"a","schema":"b"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON key: schema"):
                validate_files(dup_manifest, ag_path, target_mode=TARGET_AGRICULTURE_YARD)

            dup_target = root / "dup-target.json"
            dup_target.write_text('{"controls_robot":false,"controls_robot":true}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON key: controls_robot"):
                validate_files(MANIFEST_PATH, dup_target, target_mode=TARGET_AGRICULTURE_YARD)

            dup_cov = root / "dup-cov.json"
            dup_cov.write_text('{"schema":"a","schema":"b"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON key: schema"):
                validate_files(
                    MANIFEST_PATH,
                    ag_path,
                    target_mode=TARGET_AGRICULTURE_YARD,
                    coverage_path=dup_cov,
                )

            # Nonfinite JSON numbers rejected
            nan_target = root / "nan-target.json"
            nan_target.write_text('{"value": NaN}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "nonstandard JSON number"):
                validate_files(MANIFEST_PATH, nan_target, target_mode=TARGET_AGRICULTURE_YARD)

            # Symlink target rejected for --handoff-queue-out
            real_out = root / "real-out.json"
            real_out.write_text("{}", encoding="utf-8")
            out_link = root / "out-link.json"
            os.symlink(real_out, out_link)
            proc = subprocess.run(
                [
                    sys.executable, "-B", "domain_survey_evidence.py",
                    "--manifest", str(MANIFEST_PATH),
                    "--target-mode", TARGET_AGRICULTURE_YARD,
                    "--target", str(ag_path),
                    "--expect-target-sha256", ag_sha,
                    "--handoff-queue-out", str(out_link),
                    "--job-id", "yard-survey-01",
                    "--due-minute", "15",
                    "--evidence-minute", "10",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("regular non-symlink file", proc.stderr)

    def test_cli_roundtrip_into_audit_before_and_after_evidence_minute(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ws_path = root / "rehearsal.json"
            ws_bytes, ws_sha = sha256_bytes(self.humanoid_ws)
            ws_path.write_bytes(ws_bytes)
            queue_path = root / "survey-queue.json"

            emit = subprocess.run(
                [
                    sys.executable, "-B", "domain_survey_evidence.py",
                    "--manifest", str(MANIFEST_PATH),
                    "--expect-manifest-sha256", VENDORED_MANIFEST_SHA256,
                    "--target-mode", TARGET_HUMANOID_WORKSPACE,
                    "--target", str(ws_path),
                    "--expect-target-sha256", ws_sha,
                    "--handoff-queue-out", str(queue_path),
                    "--job-id", "humanoid-corridor-survey",
                    "--due-minute", "10",
                    "--evidence-minute", "25",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(emit.returncode, 0, emit.stderr)
            provenance = json.loads(emit.stdout)
            self.assertEqual(provenance["schema"], REPORT_SCHEMA)
            self.assertIs(provenance["controls_robot"], False)
            self.assertIs(provenance["physical_operation_authorized"], False)
            self.assertIs(provenance["has_skipped_points"], False)

            queue_doc = load_json(queue_path)
            self.assertEqual(queue_doc["schema"], audit.SCHEMA_ID)
            audit.validate_document(queue_doc)
            # duration_s=9.0 -> ceil(9/60)=1 completed_minute, ready=0, due=10, evidence_minute=25
            handoff = queue_doc["scenarios"][0]["handoffs"][0]
            self.assertEqual(handoff["completed_minute"], 1)
            self.assertIs(handoff["evidence_recorded"], True)
            self.assertEqual(handoff["evidence_minute"], 25)

            # Audit BEFORE evidence_minute (as_of=24): job is visible, unconfirmed, in review_queue
            before = subprocess.run(
                [sys.executable, "-B", "audit.py", str(queue_path), "--as-of", "24"],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(before.returncode, 0, before.stderr)
            before_report = json.loads(before.stdout)
            before_audit = before_report["audits"][0]
            self.assertEqual(before_audit["review_queue"], ["humanoid-corridor-survey"])
            self.assertEqual(before_audit["jobs"][0]["status"], "unconfirmed")
            self.assertIs(before_audit["jobs"][0]["evidence_recorded"], False)
            self.assertNotIn("evidence_minute", before_audit["jobs"][0])

            # Audit AT/AFTER evidence_minute with --compare-from 24 --as-of 25: clears review_queue, confirmed_on_time
            after = subprocess.run(
                [
                    sys.executable, "-B", "audit.py", str(queue_path),
                    "--compare-from", "24", "--as-of", "25",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(after.returncode, 0, after.stderr)
            after_report = json.loads(after.stdout)
            after_audit = after_report["audits"][0]
            self.assertEqual(after_audit["review_queue"], [])
            self.assertEqual(
                after_audit["review_queue_changes"],
                {"entered": [], "cleared": ["humanoid-corridor-survey"], "still_queued": []},
            )
            self.assertEqual(after_audit["jobs"][0]["status"], "confirmed_on_time")
            self.assertEqual(after_audit["jobs"][0]["completed_minute"], 1)
            self.assertEqual(after_audit["jobs"][0]["evidence_minute"], 25)
            self.assertEqual(after_audit["jobs"][0]["delay_minutes"], 0)

    def test_cli_roundtrip_skipped_points_stays_queued_after_evidence_minute(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            skipped_manifest = copy.deepcopy(self.manifest)
            skipped_manifest["skipped"] = 2
            manifest_path = root / "skipped-survey.json"
            m_bytes, m_sha = sha256_bytes(skipped_manifest)
            manifest_path.write_bytes(m_bytes)

            oce_path = root / "oce-humanoid.json"
            oce_bytes, oce_sha = sha256_bytes(self.oce_humanoid)
            oce_path.write_bytes(oce_bytes)
            queue_path = root / "oce-queue.json"

            emit = subprocess.run(
                [
                    sys.executable, "-B", "domain_survey_evidence.py",
                    "--manifest", str(manifest_path),
                    "--expect-manifest-sha256", m_sha,
                    "--target-mode", TARGET_OCE_HUMANOID,
                    "--target", str(oce_path),
                    "--expect-target-sha256", oce_sha,
                    "--handoff-queue-out", str(queue_path),
                    "--job-id", "bw-015-survey",
                    "--due-minute", "10",
                    "--evidence-minute", "25",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(emit.returncode, 0, emit.stderr)
            provenance = json.loads(emit.stdout)
            self.assertIs(provenance["has_skipped_points"], True)
            self.assertEqual(provenance["resolvedGates"], [])
            self.assertIs(provenance["gateStatusChanged"], False)

            audited = subprocess.run(
                [
                    sys.executable, "-B", "audit.py", str(queue_path),
                    "--compare-from", "24", "--as-of", "25",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(audited.returncode, 0, audited.stderr)
            audit_obj = json.loads(audited.stdout)["audits"][0]
            self.assertEqual(audit_obj["review_queue"], ["bw-015-survey"])
            self.assertEqual(
                audit_obj["review_queue_changes"],
                {"entered": [], "cleared": [], "still_queued": ["bw-015-survey"]},
            )
            self.assertEqual(audit_obj["jobs"][0]["status"], "unconfirmed")

    def test_report_never_leaks_paths_coordinates_or_ticks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ag_path = root / "ag.json"
            ag_bytes, ag_sha = sha256_bytes(self.ag_yard)
            ag_path.write_bytes(ag_bytes)
            report = validate_files(
                MANIFEST_PATH,
                ag_path,
                target_mode=TARGET_AGRICULTURE_YARD,
                expected_target_sha256=ag_sha,
            )
            forbidden_keys = {
                "lat", "lng", "lon", "latitude", "longitude", "coordinates", "coordinate",
                "ticks", "timestamp", "timestamps", "recorded_at", "path", "file",
                "filename", "directory", "route", "world", "readings",
            }

            def walk(value):
                if isinstance(value, dict):
                    for key, item in value.items():
                        self.assertNotIn(key, forbidden_keys)
                        walk(item)
                elif isinstance(value, list):
                    for item in value:
                        walk(item)
                elif isinstance(value, str):
                    self.assertFalse(value.startswith("/"))
                    for marker in ("/tmp", "/workspace", ".json", "file://", ".."):
                        self.assertNotIn(marker, value)

            walk(report)


    def test_habitat_site_mode_accepts_vendored_target_and_preserves_boundaries(self):
        original_manifest = copy.deepcopy(self.manifest)
        original_target = copy.deepcopy(self.habitat_target)
        report = attach_domain_provenance(
            self.manifest,
            self.habitat_target,
            target_mode=TARGET_HABITAT_SITE,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.habitat_digest,
            expected_manifest_sha256=self.manifest_digest,
            expected_target_sha256=self.habitat_digest,
        )
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        self.assertEqual(report["target_mode"], TARGET_HABITAT_SITE)
        self.assertEqual(report["source"]["targetMode"], TARGET_HABITAT_SITE)
        self.assertEqual(report["source"]["targetSha256"], self.habitat_digest)
        self.assertEqual(report["source"]["targetSchema"], HABITAT_RESOURCES_SCHEMA)
        self.assertEqual(report["source"]["scenarioCount"], 1)
        self.assertEqual(report["source"]["scenarioIds"], ["orbital-resource-exploration"])
        self.assertEqual(report["target"]["domain"], "habitat-site")
        self.assertEqual(report["target"]["artifact_sha256"], self.habitat_digest)
        self.assertIs(report["synthetic"], True)
        self.assertIs(report["controls_robot"], False)
        self.assertIs(report["site_approved"], False)
        self.assertIs(report["physical_operation_authorized"], False)
        self.assertIs(report["resolves_human_gate"], False)
        self.assertIs(report["human_review_still_required"], True)
        self.assertIs(report["humanAcceptancePerformed"], False)
        self.assertIs(report["surveyAcceptancePerformed"], False)
        self.assertIs(report["has_skipped_points"], False)
        self.assertEqual(report["review_flags"], [])
        for field in ("fixes", "skipped", "duration_s", "seconds_in_mode", "accuracy_from"):
            self.assertEqual(report["survey"][field], self.manifest[field])
        serialized = json.dumps(report)
        for marker in ("/workspace", "/tmp", ".json", "gpx_path", "latitude", "longitude"):
            self.assertNotIn(marker, serialized)
        self.assertEqual(self.manifest, original_manifest)
        self.assertEqual(self.habitat_target, original_target)

    def test_habitat_site_mode_rejects_tampered_digest_and_invalid_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            habitat_path = root / "habitat.json"
            habitat_path.write_bytes(HABITAT_TARGET_PATH.read_bytes())
            with self.assertRaisesRegex(ValueError, "target_sha256 SHA-256 mismatch"):
                validate_files(
                    MANIFEST_PATH,
                    habitat_path,
                    target_mode=TARGET_HABITAT_SITE,
                    expected_target_sha256="0" * 64,
                )
            report = validate_files(
                MANIFEST_PATH,
                habitat_path,
                target_mode=TARGET_HABITAT_SITE,
                expected_target_sha256=self.habitat_digest,
            )
            self.assertEqual(report["target_mode"], TARGET_HABITAT_SITE)

        wrong_schema = copy.deepcopy(self.habitat_target)
        wrong_schema["schema"] = "synthetic-habitat-resources/2"
        with self.assertRaisesRegex(ValueError, "schema must be"):
            attach_domain_provenance(
                self.manifest,
                wrong_schema,
                target_mode=TARGET_HABITAT_SITE,
                manifest_sha256=self.manifest_digest,
                target_sha256=self.habitat_digest,
            )

        for bad_flag in (
            "controls_robot", "physical_operation_authorized",
            "resolves_human_gate", "site_approved",
        ):
            changed = copy.deepcopy(self.habitat_target)
            changed[bad_flag] = True
            with self.subTest(bad_flag=bad_flag), self.assertRaisesRegex(
                ValueError, f"habitat-site target.{bad_flag} must be False"
            ):
                attach_domain_provenance(
                    self.manifest,
                    changed,
                    target_mode=TARGET_HABITAT_SITE,
                    manifest_sha256=self.manifest_digest,
                    target_sha256=self.habitat_digest,
                )

        over_capacity = copy.deepcopy(self.habitat_target)
        over_capacity["scenarios"][0]["initial_energy_kwh"] = 25
        with self.assertRaisesRegex(ValueError, "exceeds its energy capacity"):
            attach_domain_provenance(
                self.manifest,
                over_capacity,
                target_mode=TARGET_HABITAT_SITE,
                manifest_sha256=self.manifest_digest,
                target_sha256=self.habitat_digest,
            )

        duplicated = copy.deepcopy(self.habitat_target)
        duplicated["scenarios"].append(copy.deepcopy(duplicated["scenarios"][0]))
        with self.assertRaisesRegex(ValueError, "scenario IDs must be unique"):
            attach_domain_provenance(
                self.manifest,
                duplicated,
                target_mode=TARGET_HABITAT_SITE,
                manifest_sha256=self.manifest_digest,
                target_sha256=self.habitat_digest,
            )

        no_scenarios = copy.deepcopy(self.habitat_target)
        no_scenarios["scenarios"] = []
        with self.assertRaisesRegex(ValueError, "1 to 32 scenarios"):
            attach_domain_provenance(
                self.manifest,
                no_scenarios,
                target_mode=TARGET_HABITAT_SITE,
                manifest_sha256=self.manifest_digest,
                target_sha256=self.habitat_digest,
            )

    def test_cli_habitat_site_roundtrip_with_pinned_target(self):
        completed = subprocess.run(
            [
                sys.executable, "-B", "domain_survey_evidence.py",
                "--manifest", str(MANIFEST_PATH),
                "--expect-manifest-sha256", VENDORED_MANIFEST_SHA256,
                "--target-mode", TARGET_HABITAT_SITE,
                "--target", str(HABITAT_TARGET_PATH),
                "--expect-target-sha256", VENDORED_HABITAT_SHA256,
            ],
            cwd=ROOT, check=False, capture_output=True, text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        report = json.loads(completed.stdout)
        self.assertEqual(report["target_mode"], TARGET_HABITAT_SITE)
        self.assertIs(report["human_review_still_required"], True)
        self.assertIs(report["resolves_human_gate"], False)
        tampered = subprocess.run(
            [
                sys.executable, "-B", "domain_survey_evidence.py",
                "--manifest", str(MANIFEST_PATH),
                "--target-mode", TARGET_HABITAT_SITE,
                "--target", str(HABITAT_TARGET_PATH),
                "--expect-target-sha256", "0" * 64,
            ],
            cwd=ROOT, check=False, capture_output=True, text=True,
        )
        self.assertEqual(tampered.returncode, 2)
        self.assertIn("target_sha256 SHA-256 mismatch", tampered.stderr)

    def test_vendored_habitat_target_matches_pinned_copy(self):
        self.assertEqual(self.habitat_digest, VENDORED_HABITAT_SHA256)
        self.assertEqual(self.habitat_target["schema"], HABITAT_RESOURCES_SCHEMA)
        self.assertEqual(
            [scenario["id"] for scenario in self.habitat_target["scenarios"]],
            ["orbital-resource-exploration"],
        )
        self.assertEqual(len(self.habitat_target["scenarios"][0]["steps"]), 4)

    def test_cli_validates_queue_option_combinations_and_schedule_comparison(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ag_path = root / "ag.json"
            ag_bytes, _ = sha256_bytes(self.ag_yard)
            ag_path.write_bytes(ag_bytes)

            # Queue flag without --handoff-queue-out fails closed
            rejected = subprocess.run(
                [
                    sys.executable, "-B", "domain_survey_evidence.py",
                    "--manifest", str(MANIFEST_PATH),
                    "--target-mode", TARGET_AGRICULTURE_YARD,
                    "--target", str(ag_path),
                    "--job-id", "yard-01",
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rejected.returncode, 2)
            self.assertIn("queue options require --handoff-queue-out", rejected.stderr)

            # --handoff-queue-out without --job-id or --due-minute fails closed
            queue_path = root / "q.json"
            rejected_missing = subprocess.run(
                [
                    sys.executable, "-B", "domain_survey_evidence.py",
                    "--manifest", str(MANIFEST_PATH),
                    "--target-mode", TARGET_AGRICULTURE_YARD,
                    "--target", str(ag_path),
                    "--handoff-queue-out", str(queue_path),
                    "--job-id", "yard-01",
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rejected_missing.returncode, 2)
            self.assertIn("requires --job-id and --due-minute", rejected_missing.stderr)
            self.assertFalse(queue_path.exists())

            # --schedule-comparison works for oce-humanoid-work-packages and is rejected for other modes
            graph = {"BW-015": [], "BW-019": [], "BW-020": ["BW-019"]}
            graph_sha = hashlib.sha256(
                json.dumps(graph, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            comparison = {
                "schemaVersion": "1.0.0",
                "comparisonScope": "work package IDs and direct prerequisites",
                "suppliedGraphSha256": graph_sha,
                "suppliedPackageCount": 3,
                "referenceGraphSha256": graph_sha,
                "referencePackageCount": 3,
                "missingPackageIds": [],
                "extraPackageIds": [],
                "sharedPackageDifferences": [],
                "graphMatches": True,
            }
            comp_path = root / "comparison.json"
            comp_bytes, comp_sha = sha256_bytes(comparison)
            comp_path.write_bytes(comp_bytes)

            oce_path = root / "oce.json"
            oce_bytes, oce_sha = sha256_bytes(self.oce_humanoid)
            oce_path.write_bytes(oce_bytes)

            oce_report = validate_files(
                MANIFEST_PATH,
                oce_path,
                target_mode=TARGET_OCE_HUMANOID,
                expected_target_sha256=oce_sha,
                comparison_path=comp_path,
            )
            self.assertEqual(oce_report["source"]["scheduleComparisonSha256"], comp_sha)
            self.assertEqual(
                oce_report["dependency_scope"]["canonical_schedule_completeness"], "complete"
            )

            with self.assertRaisesRegex(ValueError, "only supported for oce-humanoid-work-packages"):
                validate_files(
                    MANIFEST_PATH,
                    ag_path,
                    target_mode=TARGET_AGRICULTURE_YARD,
                    comparison_path=comp_path,
                )

    def test_build_handoff_queue_rejects_inconsistent_times_and_mismatched_skipped_flag(self):
        report = attach_domain_provenance(
            self.manifest,
            self.humanoid_ws,
            target_mode=TARGET_HUMANOID_WORKSPACE,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.ws_digest,
        )
        with self.assertRaisesRegex(ValueError, "evidence_minute cannot precede completed_minute"):
            build_handoff_queue_document(
                report,
                job_id="survey-01",
                due_minute=10,
                completed_minute=5,
                evidence_minute=4,
            )
        with self.assertRaisesRegex(ValueError, "ready_minute cannot exceed due_minute"):
            build_handoff_queue_document(
                report,
                job_id="survey-01",
                ready_minute=12,
                due_minute=10,
            )
        tampered = copy.deepcopy(report)
        tampered["has_skipped_points"] = True
        with self.assertRaisesRegex(ValueError, "has_skipped_points must equal skipped > 0"):
            build_handoff_queue_document(tampered, job_id="survey-01", due_minute=10)

    def test_producer_coverage_summary_shape_and_fail_closed_checks(self):
        producer_coverage = {
            "schema": COVERAGE_SCHEMA,
            "fixture_id": self.manifest["fixture_id"],
            "domain_target": "agriculture-yard",
            "gpx_sha256": "b" * 64,
            "evidence_sha256": self.manifest_digest,
            "fixes": self.manifest["fixes"],
            "skipped": self.manifest["skipped"],
            "duration_s": self.manifest["duration_s"],
            "gap_threshold_s": 2.0,
            "max_inter_fix_gap_s": 2.0,
            "gap_count_over_threshold": 0,
            "has_unlocated_skips": False,
            "aggregate_only_scope": True,
            "controls_robot_or_flight": False,
            "resolves_human_gate": False,
        }
        _, cov_digest = sha256_bytes(producer_coverage)
        report = attach_domain_provenance(
            self.manifest,
            self.ag_yard,
            target_mode=TARGET_AGRICULTURE_YARD,
            manifest_sha256=self.manifest_digest,
            target_sha256=self.ag_digest,
            coverage=producer_coverage,
            coverage_sha256=cov_digest,
        )
        self.assertEqual(report["coverage"]["evidence_sha256"], self.manifest_digest)
        self.assertEqual(report["coverage"]["domain_target"], "agriculture-yard")
        self.assertEqual(report["coverage"]["max_inter_fix_gap_s"], 2.0)
        self.assertIs(report["coverage"]["controls_robot_or_flight"], False)
        self.assertIs(report["coverage"]["resolves_human_gate"], False)

        # Reject evidence_sha256 mismatch
        bad_sha = copy.deepcopy(producer_coverage)
        bad_sha["evidence_sha256"] = "c" * 64
        with self.assertRaisesRegex(ValueError, "evidence_sha256 disagrees"):
            attach_domain_provenance(
                self.manifest,
                self.ag_yard,
                target_mode=TARGET_AGRICULTURE_YARD,
                manifest_sha256=self.manifest_digest,
                target_sha256=self.ag_digest,
                coverage=bad_sha,
                coverage_sha256=cov_digest,
            )

        # Reject controls_robot_or_flight=True and resolves_human_gate=True
        for flag in ("controls_robot_or_flight", "resolves_human_gate"):
            bad_flag = copy.deepcopy(producer_coverage)
            bad_flag[flag] = True
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, f"{flag} must be False"):
                attach_domain_provenance(
                    self.manifest,
                    self.ag_yard,
                    target_mode=TARGET_AGRICULTURE_YARD,
                    manifest_sha256=self.manifest_digest,
                    target_sha256=self.ag_digest,
                    coverage=bad_flag,
                    coverage_sha256=cov_digest,
                )


if __name__ == "__main__":
    unittest.main()

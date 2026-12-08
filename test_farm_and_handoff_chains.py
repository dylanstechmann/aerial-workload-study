import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import audit
import domain_rollup_v2
import domain_survey_evidence
import review_decision


ROOT = Path(__file__).parent
EXAMPLES = ROOT / "examples"

FARM_EVIDENCE_PATH = EXAMPLES / "farm-gap-survey-evidence.json"
FARM_COVERAGE_PATH = EXAMPLES / "farm-gap-survey-coverage.json"
AG_TARGET_PATH = EXAMPLES / "agriculture-yard-target.json"
MULTI_JOB_PATH = EXAMPLES / "multi-job-retrieval-handoffs.json"
HABITAT_TARGET_PATH = EXAMPLES / "habitat-orbital-resource-exploration.json"
SURVEY_EVIDENCE_PATH = EXAMPLES / "survey-evidence.json"

FARM_EVIDENCE_SHA256 = "0134ab87d1b94af3bc8bea17ec35553b22109ea71d2fba404b421cc04d6ef140"
FARM_COVERAGE_SHA256 = "3a174f6f03de6bc2136bc0c5303ddb0f687f6806afbe74a9af5f1df014228971"
AG_TARGET_SHA256 = "c3bff86b683f883b976bb1c0162c052504aae85e3ce036b5e9ddc1384518cffc"
MULTI_JOB_SHA256 = "984340cd386754326bc0af14088ee6b63c0e3182a5402a29ec9f19735d24c017"
HABITAT_TARGET_SHA256 = "7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc"

FORBIDDEN_PRIVACY_KEYS = {
    "lat",
    "lon",
    "latitude",
    "longitude",
    "coordinates",
    "gps",
    "route",
    "ticks",
    "gpx_path",
    "skipped_indices",
    "gap_locations",
    "timestamp",
    "recorded_at",
}


def _walk_keys_and_strings(obj):
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield key, None
            yield from _walk_keys_and_strings(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk_keys_and_strings(item)
    elif isinstance(obj, str):
        yield None, obj


class FarmGapAndHandoffChainTests(unittest.TestCase):
    def test_vendored_fixture_digests_and_aggregate_only_hygiene(self):
        expected = (
            (FARM_EVIDENCE_PATH, 913, FARM_EVIDENCE_SHA256),
            (FARM_COVERAGE_PATH, 594, FARM_COVERAGE_SHA256),
            (AG_TARGET_PATH, 642, AG_TARGET_SHA256),
            (MULTI_JOB_PATH, 1313, MULTI_JOB_SHA256),
        )
        host_prefix = "/" + "workspace/"
        for path, byte_len, expected_sha in expected:
            with self.subTest(fixture=path.name):
                raw = path.read_bytes()
                self.assertEqual(len(raw), byte_len)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), expected_sha)
                doc = json.loads(raw.decode("utf-8"))
                for key, text in _walk_keys_and_strings(doc):
                    if key is not None:
                        self.assertNotIn(key, FORBIDDEN_PRIVACY_KEYS)
                        self.assertNotIn(host_prefix, key)
                    if text is not None:
                        self.assertNotIn(host_prefix, text)

        coverage = json.loads(FARM_COVERAGE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(coverage["evidence_sha256"], FARM_EVIDENCE_SHA256)
        self.assertEqual(coverage["domain_target"], "agriculture-yard")
        self.assertEqual(coverage["fixes"], 11)
        self.assertEqual(coverage["skipped"], 2)
        self.assertIs(coverage["has_unlocated_skips"], True)
        self.assertIs(coverage["aggregate_only_scope"], True)
        self.assertIs(coverage["controls_robot_or_flight"], False)
        self.assertIs(coverage["resolves_human_gate"], False)

    def test_farm_gap_end_to_end_cli_chain_with_v2_rollup_and_review_decision(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            farm_receipt_path = tmp / "farm-gap-receipt.json"
            hab_receipt_path = tmp / "habitat-receipt.json"
            queue_path = tmp / "farm-gap-queue.json"
            rollup_path = tmp / "domain-rollup-v2.json"

            # 1. Attach farm-gap survey provenance to standalone agriculture-yard target + emit queue
            attach_farm = subprocess.run(
                [
                    sys.executable, "-B", "domain_survey_evidence.py",
                    "--manifest", str(FARM_EVIDENCE_PATH),
                    "--expect-manifest-sha256", FARM_EVIDENCE_SHA256,
                    "--target-mode", "agriculture-yard",
                    "--target", str(AG_TARGET_PATH),
                    "--expect-target-sha256", AG_TARGET_SHA256,
                    "--coverage", str(FARM_COVERAGE_PATH),
                    "--expect-coverage-sha256", FARM_COVERAGE_SHA256,
                    "--handoff-queue-out", str(queue_path),
                    "--job-id", "farm-gap-01",
                    "--due-minute", "10",
                    "--evidence-minute", "25",
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(attach_farm.returncode, 0, attach_farm.stderr)
            farm_receipt = json.loads(attach_farm.stdout)
            farm_receipt_path.write_text(attach_farm.stdout, encoding="utf-8")

            self.assertEqual(farm_receipt["schema"], domain_survey_evidence.REPORT_SCHEMA)
            self.assertEqual(farm_receipt["target_mode"], "agriculture-yard")
            self.assertIs(farm_receipt["has_skipped_points"], True)
            self.assertEqual(farm_receipt["review_flags"], ["skipped_points_present"])
            self.assertIs(farm_receipt["site_approved"], False)
            self.assertIs(farm_receipt["coverage_gaps_located"], False)
            self.assertIs(farm_receipt["controls_robot"], False)
            self.assertIs(farm_receipt["physical_operation_authorized"], False)
            self.assertNotIn("farmReportSha256", farm_receipt["target"])

            # 2. Also attach a habitat-site receipt so domain_rollup_v2 exercises mixed modes
            attach_hab = subprocess.run(
                [
                    sys.executable, "-B", "domain_survey_evidence.py",
                    "--manifest", str(SURVEY_EVIDENCE_PATH),
                    "--target-mode", "habitat-site",
                    "--target", str(HABITAT_TARGET_PATH),
                    "--expect-target-sha256", HABITAT_TARGET_SHA256,
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(attach_hab.returncode, 0, attach_hab.stderr)
            hab_receipt_path.write_text(attach_hab.stdout, encoding="utf-8")

            # 3. Roll up both receipts via domain_rollup_v2.py
            rollup_run = subprocess.run(
                [
                    sys.executable, "-B", "domain_rollup_v2.py",
                    "--receipt", str(farm_receipt_path),
                    "--receipt", str(hab_receipt_path),
                    "--out", str(rollup_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rollup_run.returncode, 0, rollup_run.stderr)
            rollup = json.loads(rollup_run.stdout)
            self.assertEqual(rollup["schema"], domain_rollup_v2.ROLLUP_SCHEMA)
            self.assertEqual(rollup["receipt_count"], 2)
            self.assertEqual(
                rollup["counts_by_target_mode"],
                {
                    "oce-humanoid-work-packages": 0,
                    "agriculture-yard": 1,
                    "humanoid-workspace": 0,
                    "habitat-site": 1,
                },
            )
            farm_row = rollup["receipts"][0]
            self.assertEqual(farm_row["fixture_id"], "farm-screenhouse-yard-gap-survey")
            self.assertEqual(farm_row["fixes"], 11)
            self.assertEqual(farm_row["skipped"], 2)
            self.assertIs(farm_row["has_skipped_points"], True)
            self.assertIs(farm_row["has_unlocated_skips"], True)
            self.assertIs(farm_row["coverage_attached"], True)
            self.assertIs(rollup["human_review_still_required"], True)
            self.assertIs(rollup["physical_operation_authorized"], False)
            self.assertIs(rollup["resolves_human_gate"], False)

            # 4. Audit emitted queue via audit.py CLI (skipped points stay unconfirmed)
            audit_run = subprocess.run(
                [sys.executable, "-B", "audit.py", str(queue_path), "--as-of", "25"],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(audit_run.returncode, 0, audit_run.stderr)
            audit_report = json.loads(audit_run.stdout)
            scenario_audit = audit_report["audits"][0]
            self.assertEqual(scenario_audit["review_queue"], ["farm-gap-01"])
            self.assertEqual(scenario_audit["jobs"][0]["status"], "unconfirmed")
            self.assertIs(scenario_audit["jobs"][0]["evidence_recorded"], False)
            self.assertNotIn("evidence_minute", scenario_audit["jobs"][0])

            # 5. Simulated review decisions never confirm the skipped-point survey
            for decision_kind in review_decision.DECISIONS:
                with self.subTest(decision=decision_kind):
                    dec_path = tmp / f"farm-gap-{decision_kind}.json"
                    dec_run = subprocess.run(
                        [
                            sys.executable, "-B", "review_decision.py",
                            "--queue", str(queue_path),
                            "--job-id", "farm-gap-01",
                            "--decision", decision_kind,
                            "--as-of", "25",
                            "--out", str(dec_path),
                        ],
                        cwd=ROOT, check=False, capture_output=True, text=True,
                    )
                    self.assertEqual(dec_run.returncode, 0, dec_run.stderr)
                    dec = json.loads(dec_run.stdout)
                    self.assertEqual(dec["schema"], review_decision.DECISION_SCHEMA)
                    self.assertEqual(dec["status"], "unconfirmed")
                    self.assertIs(dec["evidence_recorded"], False)
                    self.assertIs(dec["in_review_queue"], True)
                    self.assertIs(dec["human_review_still_required"], True)
                    self.assertIs(dec["physical_operation_authorized"], False)
                    self.assertIs(dec["resolves_human_gate"], False)

    def test_multi_job_sequential_retrieval_handoffs_audit_and_compare_from(self):
        doc = json.loads(MULTI_JOB_PATH.read_text(encoding="utf-8"))
        audit.validate_document(doc)

        # Snapshot progression across the sequential 4-job chain
        at_0 = audit.audit_document(doc, as_of=0)[0]
        self.assertEqual(at_0["scenario"], "retrieval-batch-01")
        self.assertEqual(at_0["review_queue"], [])
        self.assertEqual(at_0["dependency_issues"], [])
        self.assertEqual(at_0["summary"]["pending"], 1)
        self.assertEqual(at_0["summary"]["not_ready"], 3)

        at_1 = audit.audit_document(doc, as_of=1)[0]
        self.assertEqual(at_1["review_queue"], ["retrieval-01"])
        self.assertEqual(at_1["dependency_issues"], [])
        self.assertEqual(at_1["summary"]["unconfirmed"], 1)

        at_11 = audit.audit_document(doc, as_of=11)[0]
        self.assertEqual(at_11["review_queue"], ["retrieval-01", "retrieval-02"])
        self.assertEqual(
            at_11["dependency_issues"],
            [
                {
                    "job_id": "retrieval-02",
                    "prerequisite_id": "retrieval-01",
                    "reason": "unconfirmed_prerequisite",
                }
            ],
        )

        at_31 = audit.audit_document(doc, as_of=31)[0]
        self.assertEqual(
            at_31["review_queue"],
            ["retrieval-01", "retrieval-02", "retrieval-03", "retrieval-04"],
        )
        self.assertEqual(len(at_31["dependency_issues"]), 3)
        self.assertEqual(
            [issue["reason"] for issue in at_31["dependency_issues"]],
            ["unconfirmed_prerequisite"] * 3,
        )

        # CLI --compare-from / --as-of transitions
        transitions = (
            (0, 1, {"entered": ["retrieval-01"], "cleared": [], "still_queued": []}),
            (1, 11, {"entered": ["retrieval-02"], "cleared": [], "still_queued": ["retrieval-01"]}),
            (11, 21, {"entered": ["retrieval-03"], "cleared": [], "still_queued": ["retrieval-01", "retrieval-02"]}),
            (21, 31, {"entered": ["retrieval-04"], "cleared": [], "still_queued": ["retrieval-01", "retrieval-02", "retrieval-03"]}),
            (0, 31, {"entered": ["retrieval-01", "retrieval-02", "retrieval-03", "retrieval-04"], "cleared": [], "still_queued": []}),
        )
        for earlier, current, expected_delta in transitions:
            with self.subTest(compare_from=earlier, as_of=current):
                run = subprocess.run(
                    [
                        sys.executable, "-B", "audit.py",
                        str(MULTI_JOB_PATH),
                        "--compare-from", str(earlier),
                        "--as-of", str(current),
                    ],
                    cwd=ROOT, check=False, capture_output=True, text=True,
                )
                self.assertEqual(run.returncode, 0, run.stderr)
                parsed = json.loads(run.stdout)
                self.assertEqual(parsed["compare_from_minute"], earlier)
                self.assertEqual(parsed["as_of_minute"], current)
                self.assertEqual(parsed["audits"][0]["review_queue_changes"], expected_delta)

        # Simulated review decision on a dependent job keeps it unconfirmed & queued
        with tempfile.TemporaryDirectory() as directory:
            out_dec = Path(directory) / "retrieval-02-decision.json"
            dec_run = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(MULTI_JOB_PATH),
                    "--job-id", "retrieval-02",
                    "--decision", "acknowledged_in_simulation",
                    "--as-of", "11",
                    "--out", str(out_dec),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(dec_run.returncode, 0, dec_run.stderr)
            dec = json.loads(dec_run.stdout)
            self.assertEqual(dec["scenario_id"], "retrieval-batch-01")
            self.assertEqual(dec["status"], "unconfirmed")
            self.assertIs(dec["evidence_recorded"], False)
            self.assertIs(dec["in_review_queue"], True)
            self.assertIs(dec["human_review_still_required"], True)

    def test_provenance_and_chain_docs_have_zero_host_workspace_paths(self):
        host_prefix = "/" + "workspace/"
        for rel in (
            "examples/PROVENANCE.md",
            "docs/survey-evidence-chain.md",
            "docs/settlement-001.md",
            "docs/settlement-002.md",
            "docs/settlement-003.md",
            "docs/settlement-004.md",
        ):
            with self.subTest(path=rel):
                text = (ROOT / rel).read_text(encoding="utf-8")
                self.assertNotIn(host_prefix, text)


if __name__ == "__main__":
    unittest.main()

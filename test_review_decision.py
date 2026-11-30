import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import audit
import review_decision
from review_decision import DECISION_SCHEMA, REVIEWER, build_review_decision


ROOT = Path(__file__).parent


def canonical_bytes(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode("utf-8")


def make_queue(*, evidence_recorded, evidence_minute=None, job_id="yard-survey-01"):
    handoff = {
        "job_id": job_id,
        "completed_minute": 1,
        "evidence_recorded": evidence_recorded,
    }
    if evidence_minute is not None:
        handoff["evidence_minute"] = evidence_minute
    return {
        "schema": audit.SCHEMA_ID,
        "scenarios": [
            {
                "id": "survey-agriculture-yard",
                "jobs": [{"id": job_id, "ready_minute": 0, "due_minute": 10}],
                "handoffs": [handoff],
            }
        ],
    }


class ReviewDecisionTests(unittest.TestCase):
    def test_confirmed_job_decision_mirrors_audit_snapshot(self):
        queue = make_queue(evidence_recorded=True, evidence_minute=25)
        digest = hashlib.sha256(canonical_bytes(queue)).hexdigest()
        decision = build_review_decision(
            queue,
            queue_sha256=digest,
            job_id="yard-survey-01",
            decision="acknowledged_in_simulation",
            as_of=25,
        )
        self.assertEqual(decision["schema"], DECISION_SCHEMA)
        self.assertEqual(decision["job_id"], "yard-survey-01")
        self.assertEqual(decision["scenario_id"], "survey-agriculture-yard")
        self.assertEqual(decision["queue_sha256"], digest)
        self.assertEqual(decision["decision"], "acknowledged_in_simulation")
        self.assertEqual(decision["as_of_minute"], 25)
        self.assertEqual(decision["reviewer"], REVIEWER)
        self.assertIs(decision["evidence_recorded"], True)
        self.assertEqual(decision["status"], "confirmed_on_time")
        self.assertIs(decision["in_review_queue"], False)
        self.assertIs(decision["human_review_still_required"], True)
        self.assertIs(decision["physical_operation_authorized"], False)
        self.assertIs(decision["resolves_human_gate"], False)
        self.assertIs(decision["synthetic"], True)

        # Before the evidence minute the same job is unconfirmed and queued.
        before = build_review_decision(
            queue,
            queue_sha256=digest,
            job_id="yard-survey-01",
            decision="deferred",
            as_of=24,
        )
        self.assertIs(before["evidence_recorded"], False)
        self.assertEqual(before["status"], "unconfirmed")
        self.assertIs(before["in_review_queue"], True)
        self.assertIs(before["human_review_still_required"], True)
        self.assertEqual(before["decision"], "deferred")

        # Repeated calls are deterministic.
        self.assertEqual(
            decision,
            build_review_decision(
                queue,
                queue_sha256=digest,
                job_id="yard-survey-01",
                decision="acknowledged_in_simulation",
                as_of=25,
            ),
        )

    def test_skipped_point_survey_stays_unconfirmed_after_simulated_decision(self):
        # A skipped-point survey is queued with evidence_recorded=false and no
        # evidence_minute; a simulated decision must never convert it.
        queue = make_queue(evidence_recorded=False)
        digest = hashlib.sha256(canonical_bytes(queue)).hexdigest()
        audited = audit.audit_document(queue, as_of=25)[0]
        self.assertEqual(audited["jobs"][0]["status"], "unconfirmed")
        self.assertEqual(audited["review_queue"], ["yard-survey-01"])

        for choice in review_decision.DECISIONS:
            with self.subTest(decision=choice):
                decision = build_review_decision(
                    queue,
                    queue_sha256=digest,
                    job_id="yard-survey-01",
                    decision=choice,
                    as_of=25,
                )
                self.assertIs(decision["evidence_recorded"], False)
                self.assertEqual(decision["status"], "unconfirmed")
                self.assertIs(decision["in_review_queue"], True)
                self.assertIs(decision["human_review_still_required"], True)
                self.assertIs(decision["resolves_human_gate"], False)

    def test_unknown_ambiguous_and_invalid_inputs_fail_closed(self):
        queue = make_queue(evidence_recorded=False)
        digest = hashlib.sha256(canonical_bytes(queue)).hexdigest()

        with self.assertRaisesRegex(ValueError, "unknown queue job"):
            build_review_decision(
                queue,
                queue_sha256=digest,
                job_id="missing-job",
                decision="deferred",
                as_of=25,
            )

        ambiguous = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [
                make_queue(evidence_recorded=False)["scenarios"][0],
                {
                    **make_queue(evidence_recorded=False)["scenarios"][0],
                    "id": "second-yard",
                },
            ],
        }
        with self.assertRaisesRegex(ValueError, "multiple scenarios"):
            build_review_decision(
                ambiguous,
                queue_sha256=digest,
                job_id="yard-survey-01",
                decision="deferred",
                as_of=25,
            )

        with self.assertRaisesRegex(ValueError, "decision must be one of"):
            build_review_decision(
                queue,
                queue_sha256=digest,
                job_id="yard-survey-01",
                decision="accepted_for_real",
                as_of=25,
            )
        with self.assertRaisesRegex(ValueError, "queue_sha256"):
            build_review_decision(
                queue,
                queue_sha256="not-a-digest",
                job_id="yard-survey-01",
                decision="deferred",
                as_of=25,
            )
        with self.assertRaisesRegex(ValueError, "as_of"):
            build_review_decision(
                queue,
                queue_sha256=digest,
                job_id="yard-survey-01",
                decision="deferred",
                as_of=10_081,
            )

    def test_cli_roundtrip_stdout_matches_file_and_is_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            queue_path = root / "queue.json"
            queue = make_queue(evidence_recorded=True, evidence_minute=25)
            queue_path.write_bytes(canonical_bytes(queue))
            first_path = root / "decision-a.json"

            first = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(queue_path),
                    "--job-id", "yard-survey-01",
                    "--decision", "acknowledged_in_simulation",
                    "--as-of", "25",
                    "--out", str(first_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(first.returncode, 0, first.stderr)
            document = json.loads(first.stdout)
            self.assertEqual(document["schema"], DECISION_SCHEMA)
            self.assertEqual(
                document["queue_sha256"],
                hashlib.sha256(queue_path.read_bytes()).hexdigest(),
            )
            self.assertEqual(first_path.read_text(encoding="utf-8"), first.stdout)

            second_path = root / "decision-b.json"
            second = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(queue_path),
                    "--job-id", "yard-survey-01",
                    "--decision", "acknowledged_in_simulation",
                    "--as-of", "25",
                    "--out", str(second_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(second.stdout, first.stdout)
            self.assertEqual(second_path.read_bytes(), first_path.read_bytes())

    def test_cli_exit_codes_for_fail_closed_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            queue_path = root / "queue.json"
            queue_path.write_bytes(canonical_bytes(make_queue(evidence_recorded=False)))
            out_path = root / "decision.json"

            unknown = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(queue_path),
                    "--job-id", "missing-job",
                    "--decision", "deferred",
                    "--as-of", "25",
                    "--out", str(out_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(unknown.returncode, 2)
            self.assertIn("unknown queue job", unknown.stderr)
            self.assertFalse(out_path.exists())

            bad_choice = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(queue_path),
                    "--job-id", "yard-survey-01",
                    "--decision", "approved",
                    "--as-of", "25",
                    "--out", str(out_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(bad_choice.returncode, 2)
            self.assertFalse(out_path.exists())

            bad_as_of = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(queue_path),
                    "--job-id", "yard-survey-01",
                    "--decision", "deferred",
                    "--as-of", "10081",
                    "--out", str(out_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(bad_as_of.returncode, 2)
            self.assertIn("as_of", bad_as_of.stderr)
            self.assertFalse(out_path.exists())

            wrong_schema = root / "wrong-schema.json"
            wrong_schema.write_bytes(canonical_bytes({"schema": "other/1", "scenarios": []}))
            rejected = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(wrong_schema),
                    "--job-id", "yard-survey-01",
                    "--decision", "deferred",
                    "--as-of", "25",
                    "--out", str(out_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rejected.returncode, 2)
            self.assertIn("synthetic-aerial-handoffs/1", rejected.stderr)

            duplicate_keys = root / "duplicate-keys.json"
            duplicate_keys.write_text(
                '{"schema":"a","schema":"b"}', encoding="utf-8",
            )
            rejected_dup = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(duplicate_keys),
                    "--job-id", "yard-survey-01",
                    "--decision", "deferred",
                    "--as-of", "25",
                    "--out", str(out_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rejected_dup.returncode, 2)
            self.assertIn("duplicate JSON key: schema", rejected_dup.stderr)

            queue_link = root / "queue-link.json"
            os.symlink(queue_path, queue_link)
            rejected_link = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(queue_link),
                    "--job-id", "yard-survey-01",
                    "--decision", "deferred",
                    "--as-of", "25",
                    "--out", str(out_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rejected_link.returncode, 2)
            self.assertIn("regular file", rejected_link.stderr)

            big_queue = root / "big-queue.json"
            big_queue.write_bytes(b" " * (review_decision.MAX_QUEUE_BYTES + 1))
            rejected_big = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(big_queue),
                    "--job-id", "yard-survey-01",
                    "--decision", "deferred",
                    "--as-of", "25",
                    "--out", str(out_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rejected_big.returncode, 2)
            self.assertIn("byte input limit", rejected_big.stderr)

    def test_cli_refuses_existing_and_symlink_destinations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            queue_path = root / "queue.json"
            queue_path.write_bytes(canonical_bytes(make_queue(evidence_recorded=False)))

            existing = root / "decision.json"
            existing.write_bytes(b"keep this archive")
            refused = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(queue_path),
                    "--job-id", "yard-survey-01",
                    "--decision", "deferred",
                    "--as-of", "25",
                    "--out", str(existing),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused.returncode, 2)
            self.assertIn("already exists", refused.stderr)
            self.assertEqual(existing.read_bytes(), b"keep this archive")

            real_out = root / "real-out.json"
            real_out.write_bytes(b"{}")
            out_link = root / "out-link.json"
            os.symlink(real_out, out_link)
            refused_link = subprocess.run(
                [
                    sys.executable, "-B", "review_decision.py",
                    "--queue", str(queue_path),
                    "--job-id", "yard-survey-01",
                    "--decision", "deferred",
                    "--as-of", "25",
                    "--out", str(out_link),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused_link.returncode, 2)
            self.assertIn("regular non-symlink file", refused_link.stderr)
            self.assertEqual(real_out.read_bytes(), b"{}")

    def test_decision_document_never_contains_paths_or_timestamps(self):
        queue = make_queue(evidence_recorded=False)
        decision = build_review_decision(
            queue,
            queue_sha256=hashlib.sha256(canonical_bytes(queue)).hexdigest(),
            job_id="yard-survey-01",
            decision="acknowledged_in_simulation",
            as_of=25,
        )
        text = json.dumps(decision)
        for marker in ("/tmp", "/workspace", ".json", "file://", ".."):
            self.assertNotIn(marker, text)


if __name__ == "__main__":
    unittest.main()

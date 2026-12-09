import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from audit import MAX_LOG_BYTES, SCHEMA_ID, audit, audit_document, validate_document


FIXTURES = Path(__file__).parent


def load_fixture(name):
    return json.loads(FIXTURES.joinpath(name).read_text(encoding="utf-8"))


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.construction, self.delivery = load_fixture("handoffs.json")["scenarios"]

    def test_cutoff_is_inclusive_for_ready_due_and_completed_times(self):
        before_ready = audit(self.delivery, as_of=9)
        self.assertEqual(before_ready["summary"]["not_ready"], 2)
        self.assertEqual(audit(self.delivery, as_of=10)["summary"]["pending"], 3)
        at_deadline = audit(self.delivery, as_of=45)
        self.assertEqual(at_deadline["summary"]["confirmed_on_time"], 1)
        self.assertEqual(at_deadline["summary"]["pending"], 2)
        self.assertIsNone(at_deadline["jobs"][1]["completed_minute"])
        self.assertIsNone(at_deadline["jobs"][1]["evidence_recorded"])

    def test_evidence_and_review_queue(self):
        construction = audit(self.construction, as_of=50)
        delivery = audit(self.delivery, as_of=50)
        self.assertEqual(construction["summary"]["confirmed_late"], 1)
        self.assertEqual(construction["review_queue"], [])
        self.assertEqual(delivery["summary"]["unconfirmed"], 1)
        self.assertEqual(delivery["summary"]["overdue"], 1)
        self.assertEqual(delivery["review_queue"], ["parcel-02", "parcel-03"])
        reordered = {**self.delivery, "jobs": list(reversed(self.delivery["jobs"]))}
        self.assertEqual(audit(reordered, as_of=50)["review_queue"], delivery["review_queue"])

    def test_invalid_future_records_are_rejected_and_default_report_still_works(self):
        full = audit(self.delivery)
        self.assertEqual(full["summary"]["no_record"], 1)
        self.assertNotIn("review_queue", full)
        self.assertNotIn("dependency_issues", full)
        duplicate = {**self.delivery, "handoffs": self.delivery["handoffs"] * 2}
        with self.assertRaisesRegex(ValueError, "exactly once"):
            audit(duplicate, as_of=0)
        with self.assertRaisesRegex(ValueError, "as_of"):
            audit(self.delivery, as_of=10081)

    def test_records_without_evidence_minute_preserve_output_shape(self):
        for cutoff in (0, 30, 45, 50, None):
            with self.subTest(cutoff=cutoff):
                report = audit(self.delivery, as_of=cutoff)
                for job in report["jobs"]:
                    self.assertNotIn("evidence_minute", job)
        at_completion = audit(self.delivery, as_of=30)["jobs"][0]
        self.assertTrue(at_completion["evidence_recorded"])
        self.assertEqual(at_completion["status"], "confirmed_on_time")


class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.construction, self.delivery = load_fixture("handoffs-with-dependencies.json")["scenarios"]

    def test_snapshot_flags_only_visible_handoffs_and_prior_evidence(self):
        self.assertEqual(audit(self.construction, as_of=45)["dependency_issues"], [])
        issue = {"job_id": "bw-016-restoration-photos", "prerequisite_id": "bw-009-stockpile-photos"}
        visible_early = audit(self.construction, as_of=46)
        self.assertEqual(visible_early["dependency_issues"], [{**issue, "reason": "missing_prerequisite_handoff"}])
        self.assertEqual(visible_early["jobs"][2]["status"], "confirmed_on_time")
        self.assertIn(issue["job_id"], visible_early["review_queue"])
        self.assertEqual(audit(self.construction, as_of=49)["dependency_issues"], [
            {**issue, "reason": "handoff_before_prerequisite"},
        ])
        self.assertEqual(audit(self.construction)["dependency_issues"], audit(self.construction, as_of=49)["dependency_issues"])

    def test_unconfirmed_prerequisite_and_simultaneous_completions(self):
        report = audit(self.delivery, as_of=55)
        self.assertEqual(report["dependency_issues"], [{
            "job_id": "parcel-03", "prerequisite_id": "parcel-02", "reason": "unconfirmed_prerequisite",
        }])
        self.assertEqual(report["review_queue"], ["parcel-02", "parcel-03"])

        handoffs = self.delivery["handoffs"].copy()
        handoffs[1] = {**handoffs[1], "completed_minute": 55, "evidence_recorded": True}
        changed = {**self.delivery, "handoffs": handoffs, "jobs": list(reversed(self.delivery["jobs"]))}
        self.assertEqual(audit(changed, as_of=55)["dependency_issues"], [])

    def test_invalid_graphs_fail_even_when_no_handoff_is_visible(self):
        for prerequisites, message in (
            ("parcel-03", "must list"),
            (["unknown-parcel"], "unknown prerequisite"),
            (["parcel-03", "parcel-03"], "duplicate prerequisite"),
            (["parcel-01"], "cannot depend on itself"),
            (["parcel-03"], "cyclic job dependencies"),
        ):
            with self.subTest(prerequisites=prerequisites):
                jobs = self.delivery["jobs"].copy()
                jobs[0] = {**jobs[0], "depends_on": prerequisites}
                with self.assertRaisesRegex(ValueError, message):
                    audit({**self.delivery, "jobs": jobs}, as_of=0)


class DelayedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.scenario, = load_fixture("handoffs-with-delayed-evidence.json")["scenarios"]

    def test_receipt_visibility_and_dependency_review_at_boundaries(self):
        before = audit(self.scenario, as_of=27)["jobs"][0]
        self.assertIsNone(before["completed_minute"])
        self.assertIsNone(before["evidence_recorded"])
        self.assertNotIn("evidence_minute", before)

        at_completion = audit(self.scenario, as_of=28)["jobs"][0]
        self.assertEqual(at_completion["completed_minute"], 28)
        self.assertEqual(at_completion["status"], "unconfirmed")
        self.assertFalse(at_completion["evidence_recorded"])
        self.assertNotIn("evidence_minute", at_completion)

        before_receipt = audit(self.scenario, as_of=41)
        self.assertEqual(before_receipt["review_queue"], ["depot-transfer", "recipient-delivery"])
        self.assertEqual(before_receipt["dependency_issues"], [{
            "job_id": "recipient-delivery", "prerequisite_id": "depot-transfer",
            "reason": "unconfirmed_prerequisite",
        }])
        self.assertEqual(before_receipt["summary"]["unconfirmed"], 1)
        self.assertNotIn("evidence_minute", before_receipt["jobs"][0])

        confirmed = audit(self.scenario, as_of=42)
        self.assertEqual(confirmed["review_queue"], [])
        self.assertEqual(confirmed["dependency_issues"], [])
        self.assertEqual(confirmed["summary"]["confirmed_on_time"], 2)
        self.assertEqual(confirmed["jobs"][0]["evidence_minute"], 42)
        self.assertNotIn("evidence_minute", confirmed["jobs"][1])
        self.assertEqual(confirmed["jobs"], audit(self.scenario)["jobs"])

        historical = audit(self.scenario, as_of=41)
        self.assertEqual(historical, before_receipt)
        self.assertFalse(historical["jobs"][0]["evidence_recorded"])

    def test_deadline_status_uses_original_completion_not_receipt(self):
        scenario = copy.deepcopy(self.scenario)
        scenario["jobs"][0]["due_minute"] = 20
        before = audit(scenario, as_of=41)["jobs"][0]
        after = audit(scenario, as_of=42)["jobs"][0]
        self.assertEqual(before["completed_minute"], 28)
        self.assertEqual(before["delay_minutes"], 8)
        self.assertEqual(before["status"], "unconfirmed")
        self.assertEqual(after["completed_minute"], 28)
        self.assertEqual(after["evidence_minute"], 42)
        self.assertEqual(after["delay_minutes"], 8)
        self.assertEqual(after["status"], "confirmed_late")

    def test_receipt_cannot_fix_out_of_order_completion(self):
        transfer, delivery = self.scenario["handoffs"]
        scenario = {**self.scenario, "handoffs": [{**transfer, "completed_minute": 40}, delivery]}
        for cutoff in (41, 42, None):
            with self.subTest(cutoff=cutoff):
                result = audit(scenario, as_of=cutoff)
                self.assertEqual(result["dependency_issues"][0]["reason"], "handoff_before_prerequisite")

    def test_evidence_minute_validation_includes_future_records(self):
        transfer, delivery = self.scenario["handoffs"]
        for stamp, flag in (
            (27, True), (-1, True), (10081, True), (True, True), (42.0, True),
            (None, True), ("42", True), (42, False),
        ):
            with self.subTest(stamp=stamp, flag=flag):
                changed = {**transfer, "evidence_minute": stamp, "evidence_recorded": flag}
                with self.assertRaisesRegex(ValueError, "evidence_minute"):
                    audit({**self.scenario, "handoffs": [changed, delivery]}, as_of=0)

        on_completion = {**transfer, "evidence_minute": 28}
        result = audit({**self.scenario, "handoffs": [on_completion, delivery]}, as_of=28)
        self.assertTrue(result["jobs"][0]["evidence_recorded"])
        self.assertEqual(result["jobs"][0]["evidence_minute"], 28)

        at_maximum = {**transfer, "evidence_minute": 10080}
        changed = {**self.scenario, "handoffs": [at_maximum, delivery]}
        self.assertFalse(audit(changed, as_of=10079)["jobs"][0]["evidence_recorded"])
        self.assertEqual(audit(changed, as_of=10080)["jobs"][0]["evidence_minute"], 10080)

    def test_cli_compares_review_queue_cutoffs(self):
        folder = Path(__file__).resolve().parent
        cli = [sys.executable, str(folder / "audit.py"), str(folder / "handoffs-with-delayed-evidence.json")]
        for earlier, current, expected in (
            (28, 35, {"entered": ["recipient-delivery"], "cleared": [], "still_queued": ["depot-transfer"]}),
            (41, 42, {"entered": [], "cleared": ["depot-transfer", "recipient-delivery"], "still_queued": []}),
        ):
            with self.subTest(earlier=earlier, current=current):
                report = json.loads(subprocess.check_output(
                    cli + ["--compare-from", str(earlier), "--as-of", str(current)]
                ))
                self.assertEqual(report["compare_from_minute"], earlier)
                self.assertEqual(report["as_of_minute"], current)
                current_audit = report["audits"][0]
                self.assertEqual(current_audit.pop("review_queue_changes"), expected)
                self.assertEqual(current_audit, audit(self.scenario, as_of=current))

        for options, message in (
            (["--compare-from", "41"], "requires --as-of"),
            (["--compare-from", "42", "--as-of", "41"], "at or before --as-of"),
            (["--compare-from", "-1", "--as-of", "41"], "compare_from must be a relative integer minute"),
        ):
            with self.subTest(options=options):
                invalid = subprocess.run(cli + options, capture_output=True, text=True)
                self.assertEqual(invalid.returncode, 2)
                self.assertIn(message, invalid.stderr)

    def test_output_is_deterministic_and_handoff_order_does_not_matter(self):
        expected = json.dumps(audit(self.scenario, as_of=42), indent=2)
        self.assertEqual(json.dumps(audit(self.scenario, as_of=42), indent=2), expected)
        reordered = {**self.scenario, "handoffs": list(reversed(self.scenario["handoffs"]))}
        self.assertEqual(json.dumps(audit(reordered, as_of=42), indent=2), expected)


class DocumentValidationTests(unittest.TestCase):
    def setUp(self):
        self.document = load_fixture("handoffs.json")

    def test_all_examples_and_versioned_schema_agree(self):
        schema = load_fixture("handoffs.schema.json")
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertIn("/synthetic-aerial-handoffs/1/", schema["$id"])
        self.assertEqual(schema["properties"]["schema"]["const"], SCHEMA_ID)
        for name in (
            "handoffs.json", "handoffs-with-dependencies.json", "handoffs-with-delayed-evidence.json",
        ):
            with self.subTest(name=name):
                validate_document(load_fixture(name))

    def test_malformed_top_level_structures_are_value_errors(self):
        malformed = (
            None, [], "document", 1, {}, {"schema": SCHEMA_ID}, {"scenarios": []},
            {"schema": "wrong", "scenarios": self.document["scenarios"]},
            {**self.document, "extra": True},
            {**self.document, "scenarios": {}},
            {**self.document, "scenarios": []},
            {**self.document, "scenarios": [None]},
        )
        for value in malformed:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_document(value)

    def test_malformed_nested_structures_and_unknown_fields_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "scenario must be an object"):
            audit([])
        for field, value in (("jobs", {}), ("handoffs", None)):
            scenario = {**self.document["scenarios"][0], field: value}
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "must be an array"):
                    audit(scenario)
        with self.assertRaisesRegex(ValueError, "no jobs"):
            audit({**self.document["scenarios"][0], "jobs": []})
        with self.assertRaisesRegex(ValueError, "unknown fields"):
            audit_document({**self.document, "unexpected": []})
        scenario = copy.deepcopy(self.document["scenarios"][0])
        scenario["jobs"][0]["unexpected"] = True
        with self.assertRaisesRegex(ValueError, "unknown fields"):
            audit(scenario)
        scenario = copy.deepcopy(self.document["scenarios"][0])
        del scenario["handoffs"][0]["evidence_recorded"]
        with self.assertRaisesRegex(ValueError, "required fields"):
            audit(scenario)

    def test_duplicate_and_unknown_records_are_rejected(self):
        scenario = copy.deepcopy(self.document["scenarios"][0])
        scenario["jobs"].append(scenario["jobs"][0])
        with self.assertRaisesRegex(ValueError, "duplicate job"):
            audit(scenario)
        scenario = copy.deepcopy(self.document["scenarios"][0])
        scenario["handoffs"].append(scenario["handoffs"][0])
        with self.assertRaisesRegex(ValueError, "exactly once"):
            audit(scenario)
        scenario = copy.deepcopy(self.document["scenarios"][0])
        scenario["handoffs"][0]["job_id"] = "unknown-job"
        with self.assertRaisesRegex(ValueError, "known job"):
            audit(scenario)
        duplicated = {**self.document, "scenarios": [self.document["scenarios"][0]] * 2}
        with self.assertRaisesRegex(ValueError, "unique scenario IDs"):
            validate_document(duplicated)

    def test_invalid_scalars_and_ready_after_due_are_rejected(self):
        for value in (True, 1.0, -1, 10081, None, "1"):
            with self.subTest(value=value):
                scenario = copy.deepcopy(self.document["scenarios"][0])
                scenario["jobs"][0]["ready_minute"] = value
                with self.assertRaisesRegex(ValueError, "ready_minute"):
                    audit(scenario)
        scenario = copy.deepcopy(self.document["scenarios"][0])
        scenario["jobs"][0]["ready_minute"] = 26
        with self.assertRaisesRegex(ValueError, "ready minute follows"):
            audit(scenario)
        scenario = copy.deepcopy(self.document["scenarios"][0])
        scenario["handoffs"][0]["evidence_recorded"] = 1
        with self.assertRaisesRegex(ValueError, "must be a boolean"):
            audit(scenario)
        for cutoff in (True, -1, 10081, 1.5):
            with self.subTest(cutoff=cutoff):
                with self.assertRaisesRegex(ValueError, "as_of"):
                    audit(self.document["scenarios"][0], as_of=cutoff)

    def test_zero_and_10080_boundaries_are_accepted(self):
        at_zero = {
            "id": "zero", "jobs": [{"id": "job", "ready_minute": 0, "due_minute": 0}],
            "handoffs": [{"job_id": "job", "completed_minute": 0, "evidence_recorded": True, "evidence_minute": 0}],
        }
        self.assertEqual(audit(at_zero, as_of=0)["jobs"][0]["status"], "confirmed_on_time")
        at_maximum = {
            "id": "maximum", "jobs": [{"id": "job", "ready_minute": 10080, "due_minute": 10080}],
            "handoffs": [{"job_id": "job", "completed_minute": 10080, "evidence_recorded": True, "evidence_minute": 10080}],
        }
        document = {"schema": SCHEMA_ID, "scenarios": [at_zero, at_maximum]}
        validate_document(document)
        report = audit_document(document, as_of=10080)
        self.assertEqual([job["jobs"][0]["status"] for job in report], ["confirmed_on_time", "confirmed_on_time"])


class CLIHardeningTests(unittest.TestCase):
    def _run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(FIXTURES / "audit.py"), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_valid_cli_outputs_preserve_expected_format(self):
        for fixture, extra in (
            ("handoffs.json", []),
            ("handoffs.json", ["--as-of", "50"]),
            ("handoffs-with-dependencies.json", ["--as-of", "55"]),
            ("handoffs-with-delayed-evidence.json", ["--compare-from", "41", "--as-of", "42"]),
        ):
            with self.subTest(fixture=fixture, extra=extra):
                result = self._run_cli(str(FIXTURES / fixture), *extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                parsed = json.loads(result.stdout)
                self.assertEqual(parsed["data_kind"], "synthetic")
                self.assertEqual(result.stdout, json.dumps(parsed, indent=2, allow_nan=False) + "\n")

    def test_cli_rejects_symlinks_nonregular_and_missing_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "valid.json"
            target.write_bytes((FIXTURES / "handoffs.json").read_bytes())
            link = root / "link.json"
            os.symlink(target, link)

            sym = self._run_cli(str(link))
            self.assertEqual(sym.returncode, 2)
            self.assertIn("regular file", sym.stderr)
            self.assertNotIn("Traceback", sym.stderr)

            subdir = root / "subdir"
            subdir.mkdir()
            directory_res = self._run_cli(str(subdir))
            self.assertEqual(directory_res.returncode, 2)
            self.assertIn("regular file", directory_res.stderr)
            self.assertNotIn("Traceback", directory_res.stderr)

            missing = self._run_cli(str(root / "does-not-exist.json"))
            self.assertEqual(missing.returncode, 2)
            self.assertIn("readable regular file", missing.stderr)
            self.assertNotIn("Traceback", missing.stderr)

            dangling = root / "dangling-link.json"
            os.symlink(root / "missing-target.json", dangling)
            dangling_res = self._run_cli(str(dangling))
            self.assertEqual(dangling_res.returncode, 2)
            self.assertIn("regular file", dangling_res.stderr)
            self.assertNotIn("Traceback", dangling_res.stderr)

            if hasattr(os, "mkfifo"):
                fifo = root / "fifo.json"
                os.mkfifo(fifo)
                fifo_res = subprocess.run(
                    [sys.executable, "-B", str(FIXTURES / "audit.py"), str(fifo)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                self.assertEqual(fifo_res.returncode, 2)
                self.assertIn("regular file", fifo_res.stderr)
                self.assertNotIn("Traceback", fifo_res.stderr)

    def test_cli_rejects_oversized_duplicate_keys_nonfinite_and_malformed_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            oversized = root / "oversized.json"
            oversized.write_bytes(b" " * (MAX_LOG_BYTES + 1))
            over_res = self._run_cli(str(oversized))
            self.assertEqual(over_res.returncode, 2)
            self.assertIn("byte input limit", over_res.stderr)
            self.assertNotIn("Traceback", over_res.stderr)

            cases = (
                (
                    "top-level-dup",
                    '{"schema":"synthetic-aerial-handoffs/1","schema":"synthetic-aerial-handoffs/1","scenarios":[]}',
                    "duplicate JSON key: schema",
                ),
                (
                    "nested-dup",
                    '{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s","jobs":[{"id":"j","ready_minute":0,"ready_minute":1,"due_minute":5}],"handoffs":[]}]}',
                    "duplicate JSON key: ready_minute",
                ),
                (
                    "nan-token",
                    '{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s","jobs":[{"id":"j","ready_minute":NaN,"due_minute":5}],"handoffs":[]}]}',
                    "nonstandard JSON number: NaN",
                ),
                (
                    "infinity-token",
                    '{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s","jobs":[{"id":"j","ready_minute":Infinity,"due_minute":5}],"handoffs":[]}]}',
                    "nonstandard JSON number: Infinity",
                ),
                (
                    "neg-infinity-token",
                    '{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s","jobs":[{"id":"j","ready_minute":-Infinity,"due_minute":5}],"handoffs":[]}]}',
                    "nonstandard JSON number: -Infinity",
                ),
                (
                    "overflowing-float",
                    '{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s","jobs":[{"id":"j","ready_minute":1e400,"due_minute":5}],"handoffs":[]}]}',
                    "nonfinite JSON number: 1e400",
                ),
                (
                    "malformed-syntax",
                    "{not-json",
                    "malformed handoff log JSON",
                ),
            )
            for label, payload, expected_err in cases:
                with self.subTest(case=label):
                    path = root / f"{label}.json"
                    path.write_text(payload, encoding="utf-8")
                    res = self._run_cli(str(path))
                    self.assertEqual(res.returncode, 2)
                    self.assertIn(expected_err, res.stderr)
                    self.assertNotIn("Traceback", res.stderr)

            bad_utf8 = root / "bad-utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe{}")
            utf8_res = self._run_cli(str(bad_utf8))
            self.assertEqual(utf8_res.returncode, 2)
            self.assertIn("malformed handoff log JSON", utf8_res.stderr)
            self.assertNotIn("Traceback", utf8_res.stderr)

            deep_json = root / "deep.json"
            deep_json.write_text("[" * 50000 + "]" * 50000, encoding="utf-8")
            deep_res = self._run_cli(str(deep_json))
            self.assertEqual(deep_res.returncode, 2)
            self.assertIn("malformed handoff log JSON", deep_res.stderr)
            self.assertNotIn("Traceback", deep_res.stderr)

            huge_int = root / "huge-int.json"
            huge_int.write_text(
                '{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s","jobs":[{"id":"j","ready_minute":'
                + ("9" * 5000)
                + ',"due_minute":5}],"handoffs":[]}]}',
                encoding="utf-8",
            )
            huge_res = self._run_cli(str(huge_int))
            self.assertEqual(huge_res.returncode, 2)
            self.assertNotIn("Traceback", huge_res.stderr)


if __name__ == "__main__":
    unittest.main()

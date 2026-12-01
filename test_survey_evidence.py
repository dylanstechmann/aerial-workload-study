import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from survey_evidence import (
    MANIFEST_SCHEMA,
    MAX_MANIFEST_BYTES,
    REPORT_SCHEMA,
    validate_files,
    validate_manifest,
    validate_survey_manifest,
)


ROOT = Path(__file__).parent
MANIFEST_PATH = ROOT / "examples" / "survey-evidence.json"
OCE_RESULT_PATH = ROOT / "oce-result-survey-fixture.json"
VENDORED_MANIFEST_SHA256 = "e75cb33acd935201ad55d92549a81b07e7c70f14111c198fe1cb1ad7e2efe973"
VENDORED_RECEIPT_SHA256 = "6be4cf94785f865b84f008bccf9c9bd20b970fb8af8fdb189c709c87b5a9e272"
VENDORED_TRACE_SHA256 = "be08325f83cfb019deeb311ed0ea3dbd7684b2dd2d6fd0dcbed61ddd43a73582"
SMOKE_COMMAND = (
    sys.executable, "-B", "survey_evidence.py",
    "--manifest", "examples/survey-evidence.json",
    "--oce-result", "oce-result-survey-fixture.json",
)
SMOKE_REPORT_SHA256 = "09972b612a1e18af108dd7cbf40df76ab206dfb2a2ac94e4c1df00b0f191272f"


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


class SurveyEvidenceAdapterTests(unittest.TestCase):
    def setUp(self):
        self.manifest = load_json(MANIFEST_PATH)
        self.result = load_json(OCE_RESULT_PATH)
        self.manifest_digest = hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest()
        self.result_digest = hashlib.sha256(OCE_RESULT_PATH.read_bytes()).hexdigest()

    def validate(self, manifest=None, result=None):
        return validate_manifest(
            self.manifest if manifest is None else manifest,
            self.result if result is None else result,
            manifest_sha256=self.manifest_digest,
            oce_result_sha256=self.result_digest,
        )

    def test_valid_manifest_attaches_synthetic_provenance_to_bw005_and_bw021(self):
        original_manifest = copy.deepcopy(self.manifest)
        original_result = copy.deepcopy(self.result)
        report = self.validate()
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        scope = report["dependency_scope"]
        self.assertEqual(scope["included_package_ids"], ["BW-005", "BW-021"])
        self.assertFalse(scope["canonical_register_comparison_performed"])
        self.assertEqual(scope["canonical_schedule_completeness"], "unverified")
        changed = copy.deepcopy(self.result)
        changed["schedule"]["packages"][1]["dependencies"] = ["BW-005"]
        self.assertNotEqual(scope["supplied_graph_sha256"],
                            self.validate(result=changed)["dependency_scope"]["supplied_graph_sha256"])
        self.assertEqual(report["source"]["manifestSha256"], self.manifest_digest)
        self.assertEqual(report["source"]["oceResultSha256"], self.result_digest)
        self.assertEqual(report["source"]["manifestSchema"], MANIFEST_SCHEMA)
        self.assertEqual([row["package_id"] for row in report["evidence"]], ["BW-005", "BW-021"])
        for row in report["evidence"]:
            self.assertEqual(row["evidence_kind"], "SYNTHETIC_PROVENANCE")
            self.assertIs(row["synthetic"], True)
            self.assertEqual(row["fixture_id"], "bunker-corridor-survey")
            self.assertEqual(row["receipt_sha256"], VENDORED_RECEIPT_SHA256)
            self.assertEqual(row["trace_sha256"], VENDORED_TRACE_SHA256)
            self.assertEqual(row["sample_count"], 19)
            self.assertEqual(row["fixes"], 10)
            self.assertEqual(row["skipped"], 0)
            self.assertEqual(row["duration_s"], 9.0)
            self.assertEqual(row["path_m"], 901.9)
            self.assertEqual(row["band_m"], [3.79, 5.05])
            self.assertEqual(row["degraded_s"], 9.5)
            self.assertEqual(row["seconds_in_mode"], self.manifest["seconds_in_mode"])
            self.assertEqual(row["accuracy_from"], self.manifest["accuracy_from"])
            self.assertEqual(row["boundaries"], {
                "not_survey_control": True,
                "not_gate_acceptance": True,
                "not_flight_evidence": True,
            })
            self.assertEqual(row["statements"], {
                "not_survey_control": (
                    "Synthetic fixture provenance only; does not establish survey control."
                ),
                "not_gate_acceptance": (
                    "Evidence presence does not resolve or accept any BG quality gate."
                ),
                "not_flight_evidence": "Fixture replay is not flight evidence.",
            })
        self.assertEqual(self.manifest, original_manifest)
        self.assertEqual(self.result, original_result)
        self.assertEqual(report, self.validate())

    def test_skipped_points_remain_visible_in_each_provenance_attachment(self):
        changed = copy.deepcopy(self.manifest)
        changed["skipped"] = 1
        with tempfile.TemporaryDirectory() as directory:
            manifest_path = Path(directory) / "skipped.json"
            manifest_path.write_text(json.dumps(changed), encoding="utf-8")
            report = validate_files(manifest_path, OCE_RESULT_PATH)
            self.assertEqual(
                report["source"]["manifestSha256"],
                hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
            )
        for row in report["evidence"]:
            self.assertEqual(row["fixes"], changed["fixes"])
            self.assertEqual(row["skipped"], 1)
            self.assertEqual(row["duration_s"], changed["duration_s"])
            self.assertEqual(row["seconds_in_mode"], changed["seconds_in_mode"])
            self.assertEqual(row["accuracy_from"], changed["accuracy_from"])

    def test_required_gate_status_and_acceptance_flags_never_change(self):
        report = self.validate()
        self.assertEqual(
            [gate["gate_id"] for gate in report["evidence"][0]["required_gates"]],
            ["BG-002", "BG-003"],
        )
        self.assertEqual(
            [gate["gate_id"] for gate in report["evidence"][1]["required_gates"]],
            ["BG-011", "BG-012", "BG-013"],
        )
        for row in report["evidence"]:
            self.assertIs(row["gate_status_changed"], False)
            for gate in row["required_gates"]:
                self.assertEqual(gate["status"], "UNRESOLVED")
                self.assertIs(gate["acceptance_performed"], False)
        self.assertEqual(
            [gate["gate_id"] for gate in report["unresolved_gates"]],
            [f"BG-{index:03d}" for index in range(1, 16)],
        )
        for gate in report["unresolved_gates"]:
            self.assertEqual(gate["status"], "UNRESOLVED")
        self.assertEqual(report["resolvedGates"], [])
        self.assertIs(report["gateStatusChanged"], False)
        for flag in (
            "constructionAuthorized", "physicalValidationPerformed", "humanAcceptancePerformed",
            "surveyAcceptancePerformed", "constructionAcceptancePerformed",
            "specialistAcceptancePerformed",
        ):
            self.assertIs(report[flag], False)

    def test_oce_authorization_acceptance_and_gate_assertions_fail_closed(self):
        for location, key in (
            ("result", "constructionAuthorized"),
            ("result", "physicalValidationPerformed"),
            ("handoff", "constructionAuthorized"),
            ("handoff", "physicalValidationPerformed"),
            ("handoff", "humanAcceptancePerformed"),
        ):
            changed = copy.deepcopy(self.result)
            container = changed if location == "result" else changed["evidenceHandoff"]
            container[key] = True
            with self.subTest(location=location, key=key), self.assertRaisesRegex(
                ValueError, "must be False"
            ):
                self.validate(result=changed)
        accepted = copy.deepcopy(self.result)
        accepted["evidenceHandoff"]["qualityGates"][0]["status"] = "ACCEPTED"
        with self.assertRaisesRegex(ValueError, "must be 'UNRESOLVED'"):
            self.validate(result=accepted)

    def test_missing_provenance_packages_fail_closed(self):
        for package_id in ("BW-005", "BW-021"):
            changed = copy.deepcopy(self.result)
            changed["schedule"]["packages"] = [
                row for row in changed["schedule"]["packages"]
                if row["packageId"] != package_id
            ]
            changed["evidenceHandoff"]["workPackages"] = [
                row for row in changed["evidenceHandoff"]["workPackages"]
                if row["packageId"] != package_id
            ]
            with self.subTest(package_id=package_id), self.assertRaisesRegex(
                ValueError, f"missing required work packages: {package_id}"
            ):
                self.validate(result=changed)

    def test_wrong_schema_unknown_fields_and_missing_fields_are_rejected(self):
        for manifest in (
            {**self.manifest, "schema": "wrong"},
            {**self.manifest, "extra": True},
            {**self.manifest, "synthetic": False},
        ):
            with self.subTest(manifest=repr(manifest)[:120]), self.assertRaises(ValueError):
                validate_survey_manifest(manifest)
        missing = copy.deepcopy(self.manifest)
        del missing["band_m"]
        with self.assertRaisesRegex(ValueError, "missing required fields"):
            validate_survey_manifest(missing)
        extra = copy.deepcopy(self.manifest)
        extra["boundaries"]["accepted"] = True
        with self.assertRaisesRegex(ValueError, "unknown fields"):
            validate_survey_manifest(extra)

    def test_synthetic_and_all_boundary_flags_must_be_exactly_true(self):
        for key in ("not_survey_control", "not_gate_acceptance", "not_flight_evidence"):
            for value in (False, 1, "true", None):
                changed = copy.deepcopy(self.manifest)
                changed["boundaries"][key] = value
                with self.subTest(key=key, value=value), self.assertRaisesRegex(
                    ValueError, f"boundaries.{key}"
                ):
                    validate_survey_manifest(changed)
            changed = copy.deepcopy(self.manifest)
            del changed["boundaries"][key]
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "missing required fields"):
                validate_survey_manifest(changed)
        for value in (False, 0, 1, "true", None):
            changed = copy.deepcopy(self.manifest)
            changed["synthetic"] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "synthetic"):
                validate_survey_manifest(changed)

    def test_hashes_and_fixture_identifier_are_validated(self):
        for field in ("receipt_sha256", "trace_sha256"):
            for value in ("A" * 64, "a" * 63, "g" * 64, 1, None):
                changed = copy.deepcopy(self.manifest)
                changed[field] = value
                with self.subTest(field=field, value=value), self.assertRaisesRegex(
                    ValueError, field
                ):
                    validate_survey_manifest(changed)
        for value in ("Bunker", "bad id", "x" * 65, 1, None):
            changed = copy.deepcopy(self.manifest)
            changed["fixture_id"] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "fixture_id"):
                validate_survey_manifest(changed)

    def test_numeric_bounds_and_cross_field_consistency_are_enforced(self):
        cases = (
            ("sample_count", 0, "sample_count"),
            ("sample_count", True, "sample_count"),
            ("sample_count", 1.0, "sample_count"),
            ("sample_interval_s", 0, "sample_interval_s"),
            ("sample_interval_s", -1, "sample_interval_s"),
            ("duration_s", -1, "duration_s"),
            ("path_m", -1, "path_m"),
            ("min_distance_m", -1, "min_distance_m"),
            ("in_band_share", 1.01, "in_band_share"),
            ("in_band_share", -0.01, "in_band_share"),
            ("too_close_share", 1.01, "too_close_share"),
            ("degraded_s", 9.0, "degraded_s"),
            ("return_home_requested", 1, "return_home_requested"),
        )
        for field, value, message in cases:
            changed = copy.deepcopy(self.manifest)
            changed[field] = value
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, message):
                validate_survey_manifest(changed)
        for field in ("min_distance_m", "median_distance_m", "max_distance_m", "path_m"):
            changed = copy.deepcopy(self.manifest)
            changed[field] = float("nan")
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "finite"):
                validate_survey_manifest(changed)
        changed = copy.deepcopy(self.manifest)
        changed["path_m"] = float("inf")
        with self.assertRaisesRegex(ValueError, "finite"):
            validate_survey_manifest(changed)
        ordered = copy.deepcopy(self.manifest)
        ordered["min_distance_m"] = 300.0
        with self.assertRaisesRegex(ValueError, "ordered"):
            validate_survey_manifest(ordered)
        band = copy.deepcopy(self.manifest)
        band["band_m"] = [5.05, 3.79]
        with self.assertRaisesRegex(ValueError, "lower bound exceeds"):
            validate_survey_manifest(band)
        band = copy.deepcopy(self.manifest)
        band["band_m"] = [3.79]
        with self.assertRaisesRegex(ValueError, "exactly two"):
            validate_survey_manifest(band)

    def test_mode_objects_are_bounded_and_degraded_must_agree(self):
        for field in ("seconds_in_mode", "accuracy_from"):
            changed = copy.deepcopy(self.manifest)
            changed[field] = {}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "1 to 8 modes"):
                validate_survey_manifest(changed)
        changed = copy.deepcopy(self.manifest)
        changed["seconds_in_mode"] = {"follow": 1.0}
        with self.assertRaisesRegex(ValueError, "must include degraded"):
            validate_survey_manifest(changed)
        changed = copy.deepcopy(self.manifest)
        changed["seconds_in_mode"] = {"Degraded": 9.5}
        with self.assertRaisesRegex(ValueError, "invalid mode name"):
            validate_survey_manifest(changed)
        changed = copy.deepcopy(self.manifest)
        changed["seconds_in_mode"] = {"degraded": float("inf")}
        with self.assertRaisesRegex(ValueError, "finite"):
            validate_survey_manifest(changed)
        changed = copy.deepcopy(self.manifest)
        changed["accuracy_from"] = {"default": -1}
        with self.assertRaisesRegex(ValueError, "at least 0.0"):
            validate_survey_manifest(changed)

    def test_file_reader_rejects_oversize_duplicate_keys_nonfinite_and_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            oversized = root / "oversized.json"
            oversized.write_bytes(b" " * (MAX_MANIFEST_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "byte input limit"):
                validate_files(oversized, OCE_RESULT_PATH)

            duplicate = root / "duplicate.json"
            duplicate.write_text(
                '{"schema":"' + MANIFEST_SCHEMA + '","schema":"duplicate"}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "duplicate JSON key: schema"):
                validate_files(duplicate, OCE_RESULT_PATH)

            for name, text, message in (
                ("nan.json", '{"value": NaN}', "nonstandard JSON number"),
                ("infinity.json", '{"value": Infinity}', "nonstandard JSON number"),
                ("overflow.json", '{"value": 1e999}', "nonfinite JSON number"),
            ):
                path = root / name
                path.write_text(text, encoding="utf-8")
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, message):
                    validate_files(path, OCE_RESULT_PATH)

            link = root / "link.json"
            os.symlink(MANIFEST_PATH, link)
            with self.assertRaisesRegex(ValueError, "regular file"):
                validate_files(link, OCE_RESULT_PATH)

            with self.assertRaisesRegex(ValueError, "regular file"):
                validate_files(root, OCE_RESULT_PATH)

    def test_cli_accepts_explicit_paths_and_rejects_invalid_manifests(self):
        command = [
            sys.executable, "-B", "survey_evidence.py",
            "--manifest", str(MANIFEST_PATH), "--oce-result", str(OCE_RESULT_PATH),
        ]
        completed = subprocess.run(
            command, cwd=ROOT, check=False, capture_output=True, text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        report = json.loads(completed.stdout)
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        self.assertEqual(report["source"]["manifestSha256"], self.manifest_digest)
        self.assertEqual(report["source"]["oceResultSha256"], self.result_digest)
        second = subprocess.run(
            command, cwd=ROOT, check=False, capture_output=True, text=True,
        )
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(second.stdout, completed.stdout)

        with tempfile.TemporaryDirectory() as directory:
            invalid = Path(directory) / "invalid.json"
            changed = copy.deepcopy(self.manifest)
            changed["boundaries"]["not_survey_control"] = False
            invalid.write_text(json.dumps(changed), encoding="utf-8")
            rejected = subprocess.run(
                [
                    sys.executable, "-B", "survey_evidence.py",
                    "--manifest", str(invalid), "--oce-result", str(OCE_RESULT_PATH),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rejected.returncode, 2)
            self.assertEqual(rejected.stdout, "")
            self.assertIn("boundaries.not_survey_control", rejected.stderr)

    def test_documented_smoke_command_pins_report_bytes_and_unresolved_gates(self):
        """Pin the exact documented smoke bytes; see docs/survey-evidence-chain.md.

        The 2026-11-28 portfolio ledger recorded 5b77d0d2... for this command
        before commit c1d5096 added dependency_scope and the extended provenance
        fields; the pin below tracks the current revision's bytes.
        """
        completed = subprocess.run(
            SMOKE_COMMAND, cwd=ROOT, check=False, capture_output=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(
            hashlib.sha256(completed.stdout).hexdigest(), SMOKE_REPORT_SHA256
        )
        report = json.loads(completed.stdout)
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        self.assertEqual(report["source"]["manifestSha256"], VENDORED_MANIFEST_SHA256)
        self.assertEqual(
            [gate["gate_id"] for gate in report["unresolved_gates"]],
            [f"BG-{index:03d}" for index in range(1, 16)],
        )
        for gate in report["unresolved_gates"]:
            self.assertEqual(gate["status"], "UNRESOLVED")
        self.assertEqual(report["resolvedGates"], [])
        self.assertIs(report["gateStatusChanged"], False)
        for row in report["evidence"]:
            self.assertIs(row["gate_status_changed"], False)
            for gate in row["required_gates"]:
                self.assertEqual(gate["status"], "UNRESOLVED")
                self.assertIs(gate["acceptance_performed"], False)
        for flag in (
            "constructionAuthorized", "physicalValidationPerformed",
            "humanAcceptancePerformed", "surveyAcceptancePerformed",
            "constructionAcceptancePerformed", "specialistAcceptancePerformed",
        ):
            self.assertIs(report[flag], False)

    def test_report_contains_no_coordinates_ticks_timestamps_or_paths(self):
        report = self.validate()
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
        self.assertEqual(
            set(report["source"]),
            {
                "manifestSha256", "manifestSchema", "oceResultSha256",
                "resultSchemaVersion", "evidenceHandoffSchemaVersion",
                "sourceCommit", "sourceVersion",
            },
        )

    def test_vendored_fixture_matches_pinned_drone_provenance(self):
        self.assertEqual(hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest(), VENDORED_MANIFEST_SHA256)
        self.assertEqual(self.manifest["schema"], MANIFEST_SCHEMA)
        self.assertEqual(self.manifest["fixture_id"], "bunker-corridor-survey")
        self.assertEqual(self.manifest["receipt_sha256"], VENDORED_RECEIPT_SHA256)
        self.assertEqual(self.manifest["trace_sha256"], VENDORED_TRACE_SHA256)
        self.assertEqual(self.manifest["synthetic"], True)
        self.assertEqual(self.manifest["boundaries"], {
            "not_survey_control": True,
            "not_gate_acceptance": True,
            "not_flight_evidence": True,
        })


if __name__ == "__main__":
    unittest.main()

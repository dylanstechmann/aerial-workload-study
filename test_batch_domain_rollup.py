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
from batch_domain_rollup import (
    MAX_RECEIPT_BYTES,
    MAX_RECEIPTS,
    MAX_ROLLUP_BYTES,
    ROLLUP_SCHEMA,
    TARGET_AGRICULTURE_YARD,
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
VENDORED_MANIFEST_SHA256 = "e75cb33acd935201ad55d92549a81b07e7c70f14111c198fe1cb1ad7e2efe973"
DOMAIN_ADAPTER_SHA256 = "3455901ce46c5ce000e9cb6df2e8dd669b14541490e90d5c2fedb5e0f05ff396"

ROLLUP_FIELDS = {
    "schema", "receipt_count", "counts_by_target_mode", "receipts", "synthetic",
    "aggregate_only_scope", "controls_robot", "physical_operation_authorized",
    "resolves_human_gate", "human_review_still_required", "notice",
}

ROW_FIELDS = {
    "receipt_sha256", "target_mode", "target_sha256", "manifest_sha256",
    "fixture_id", "review_flags", "has_skipped_points", "skipped", "fixes",
    "duration_s", "coverage_attached", "has_unlocated_skips",
}

CONFIRMATION_KEYS = {"evidence_recorded", "confirmed", "coverage_confirmed", "gate_resolved"}


class BatchDomainRollupTests(unittest.TestCase):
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

        self.ag_receipt = (self.ag_report, sha256_bytes(self.ag_report)[1])
        self.ws_receipt = (self.ws_report, sha256_bytes(self.ws_report)[1])
        self.oce_receipt = (self.oce_report, sha256_bytes(self.oce_report)[1])

    def test_rollup_rows_counts_and_flags(self):
        rollup = build_rollup([self.ag_receipt, self.ws_receipt, self.oce_receipt])
        self.assertEqual(set(rollup), ROLLUP_FIELDS)
        self.assertEqual(rollup["schema"], ROLLUP_SCHEMA)
        self.assertEqual(rollup["receipt_count"], 3)
        self.assertEqual(
            rollup["counts_by_target_mode"],
            {TARGET_OCE_HUMANOID: 1, TARGET_AGRICULTURE_YARD: 1, TARGET_HUMANOID_WORKSPACE: 1},
        )
        self.assertEqual(set(rollup["counts_by_target_mode"]), set(TARGET_MODES))
        self.assertIs(rollup["synthetic"], True)
        self.assertIs(rollup["aggregate_only_scope"], True)
        self.assertIs(rollup["controls_robot"], False)
        self.assertIs(rollup["physical_operation_authorized"], False)
        self.assertIs(rollup["resolves_human_gate"], False)
        self.assertIs(rollup["human_review_still_required"], True)

        for row, (report, digest) in zip(
            rollup["receipts"],
            [self.ag_receipt, self.ws_receipt, self.oce_receipt],
        ):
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

        self.assertIs(rollup["receipts"][0]["coverage_attached"], True)
        self.assertIs(rollup["receipts"][1]["coverage_attached"], False)
        self.assertIs(rollup["receipts"][2]["coverage_attached"], False)

        # Deterministic and order-preserving.
        self.assertEqual(
            build_rollup([self.ag_receipt, self.ws_receipt, self.oce_receipt]),
            rollup,
        )
        reversed_rollup = build_rollup(
            [self.oce_receipt, self.ws_receipt, self.ag_receipt]
        )
        self.assertEqual(
            [row["target_mode"] for row in reversed_rollup["receipts"]],
            [TARGET_OCE_HUMANOID, TARGET_HUMANOID_WORKSPACE, TARGET_AGRICULTURE_YARD],
        )

    def test_skipped_receipts_are_flagged_and_never_pooled_into_confirmations(self):
        skipped_manifest = copy.deepcopy(self.manifest)
        skipped_manifest["skipped"] = 3
        _, skipped_digest = sha256_bytes(skipped_manifest)
        producer_coverage = {
            "schema": COVERAGE_SCHEMA,
            "fixture_id": skipped_manifest["fixture_id"],
            "domain_target": "agriculture-yard",
            "gpx_sha256": "b" * 64,
            "evidence_sha256": skipped_digest,
            "fixes": skipped_manifest["fixes"],
            "skipped": 3,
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
            self.ag_target,
            target_mode=TARGET_AGRICULTURE_YARD,
            manifest_sha256=skipped_digest,
            target_sha256=self.ag_digest,
            coverage=producer_coverage,
            coverage_sha256=coverage_digest,
        )
        self.assertIs(report["has_skipped_points"], True)
        self.assertEqual(report["review_flags"], ["skipped_points_present"])

        rollup = build_rollup([(report, sha256_bytes(report)[1])])
        row = rollup["receipts"][0]
        self.assertIs(row["has_skipped_points"], True)
        self.assertEqual(row["review_flags"], ["skipped_points_present"])
        self.assertEqual(row["skipped"], 3)
        self.assertIs(row["has_unlocated_skips"], True)
        self.assertIs(row["coverage_attached"], True)
        self.assertIs(rollup["human_review_still_required"], True)

        def check(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    self.assertNotIn(key, CONFIRMATION_KEYS)
                    check(child)
            elif isinstance(value, list):
                for child in value:
                    check(child)

        check(rollup)

    def test_tampered_receipts_fail_closed(self):
        mutations = [
            ("wrong-schema", lambda r: r.update(schema="other/1")),
            ("unknown-field", lambda r: r.update(unexpected=True)),
            ("review-flags", lambda r: r.update(review_flags=["skipped_points_present"])),
            ("skipped-flag", lambda r: r.update(has_skipped_points=True)),
            ("synthetic", lambda r: r.update(synthetic=False)),
            ("controls-robot", lambda r: r.update(controls_robot=True)),
            ("target-digest", lambda r: r["target"].update(artifact_sha256="0" * 64)),
            ("source-mode", lambda r: r["source"].update(targetMode=TARGET_HUMANOID_WORKSPACE)),
            ("source-schema", lambda r: r["source"].update(manifestSchema="other/1")),
            ("coverage-gaps", lambda r: r["coverage"].update(coverage_gaps_located=True)),
            ("coverage-fixes", lambda r: r["coverage"].update(fixes=r["coverage"]["fixes"] + 1)),
            ("survey-skipped", lambda r: r["survey"].update(skipped=1)),
            ("survey-digest", lambda r: r["survey"].update(receipt_sha256="z" * 64)),
            ("survey-boundary", lambda r: r["survey"]["boundaries"].update(not_flight_evidence=False)),
            ("notice", lambda r: r.update(notice="")),
        ]
        for label, mutate in mutations:
            with self.subTest(receipt="agriculture-yard", mutation=label):
                report = copy.deepcopy(self.ag_report)
                mutate(report)
                with self.assertRaises(ValueError):
                    validate_domain_receipt(report)

        oce_mutations = [
            ("resolved-gates", lambda r: r.update(resolvedGates=["BG-001"])),
            ("unresolved-status", lambda r: r["unresolved_gates"][0].update(status="ACCEPTED")),
            ("evidence-gate-status", lambda r: r["evidence"][0]["required_gates"][0].update(status="ACCEPTED")),
            ("evidence-gate-acceptance", lambda r: r["evidence"][0]["required_gates"][0].update(acceptance_performed=True)),
            ("evidence-changed", lambda r: r["evidence"][0].update(gate_status_changed=True)),
            ("construction-authorized", lambda r: r.update(constructionAuthorized=True)),
        ]
        for label, mutate in oce_mutations:
            with self.subTest(receipt="oce-humanoid", mutation=label):
                report = copy.deepcopy(self.oce_report)
                mutate(report)
                with self.assertRaises(ValueError):
                    validate_domain_receipt(report)

        ws_mutations = [
            ("physical-op", lambda r: r.update(physical_operation_authorized=True)),
            ("manufacturing", lambda r: r.update(manufacturing_release=True)),
            ("target-domain", lambda r: r["target"].update(domain="agriculture-yard")),
        ]
        for label, mutate in ws_mutations:
            with self.subTest(receipt="humanoid-workspace", mutation=label):
                report = copy.deepcopy(self.ws_report)
                mutate(report)
                with self.assertRaises(ValueError):
                    validate_domain_receipt(report)

    def test_duplicate_receipt_and_cap_limits(self):
        with self.assertRaisesRegex(ValueError, "duplicate receipt"):
            build_rollup([self.ag_receipt, self.ag_receipt])
        with self.assertRaisesRegex(ValueError, "duplicate receipt"):
            build_rollup([
                (self.ag_report, "a" * 64),
                (copy.deepcopy(self.ag_report), "a" * 64),
            ])
        with self.assertRaisesRegex(ValueError, "at least one receipt"):
            build_rollup([])
        with self.assertRaisesRegex(ValueError, "at most"):
            build_rollup(
                [(self.ag_report, f"{i:064x}") for i in range(MAX_RECEIPTS + 1)]
            )

    def test_rollup_output_write_is_bounded(self):
        receipts = [(self.ag_report, f"{i:064x}") for i in range(MAX_RECEIPTS)]
        rollup = build_rollup(receipts)
        encoded = (
            json.dumps(rollup, indent=2, sort_keys=True, allow_nan=False) + "\n"
        ).encode("utf-8")
        self.assertGreater(len(encoded), MAX_ROLLUP_BYTES)
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "rollup.json"
            with self.assertRaisesRegex(ValueError, "output limit"):
                batch_domain_rollup._write_new_json_file(
                    out, rollup, label="domain rollup output", maximum=MAX_ROLLUP_BYTES,
                )
            self.assertFalse(out.exists())

    def test_cli_roundtrip_and_fail_closed_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt_paths = []
            for name, receipt in (
                ("ag", self.ag_receipt),
                ("ws", self.ws_receipt),
                ("oce", self.oce_receipt),
            ):
                path = root / f"{name}-receipt.json"
                path.write_bytes(sha256_bytes(receipt[0])[0])
                receipt_paths.append(path)

            out_path = root / "rollup.json"
            emit = subprocess.run(
                [
                    sys.executable, "-B", "batch_domain_rollup.py",
                    "--receipt", str(receipt_paths[0]),
                    "--receipt", str(receipt_paths[1]),
                    "--receipt", str(receipt_paths[2]),
                    "--out", str(out_path),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(emit.returncode, 0, emit.stderr)
            document = json.loads(emit.stdout)
            self.assertEqual(document["schema"], ROLLUP_SCHEMA)
            self.assertEqual(document["receipt_count"], 3)
            self.assertEqual(
                document["receipts"][0]["receipt_sha256"],
                hashlib.sha256(receipt_paths[0].read_bytes()).hexdigest(),
            )
            self.assertEqual(out_path.read_text(encoding="utf-8"), emit.stdout)

            duplicate = subprocess.run(
                [
                    sys.executable, "-B", "batch_domain_rollup.py",
                    "--receipt", str(receipt_paths[0]),
                    "--receipt", str(receipt_paths[0]),
                    "--out", str(root / "duplicate.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(duplicate.returncode, 2)
            self.assertIn("duplicate receipt", duplicate.stderr)
            self.assertFalse((root / "duplicate.json").exists())

            tampered = root / "tampered.json"
            wrong = copy.deepcopy(self.ag_report)
            wrong["schema"] = "other/1"
            tampered.write_bytes(sha256_bytes(wrong)[0])
            rejected = subprocess.run(
                [
                    sys.executable, "-B", "batch_domain_rollup.py",
                    "--receipt", str(tampered),
                    "--out", str(root / "tampered-out.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rejected.returncode, 2)
            self.assertIn("synthetic-aerial-domain-provenance/1", rejected.stderr)

            existing = root / "existing.json"
            existing.write_bytes(b"keep this archive")
            refused = subprocess.run(
                [
                    sys.executable, "-B", "batch_domain_rollup.py",
                    "--receipt", str(receipt_paths[0]),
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
                    sys.executable, "-B", "batch_domain_rollup.py",
                    "--receipt", str(receipt_paths[0]),
                    "--out", str(out_link),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(refused_link.returncode, 2)
            self.assertIn("regular non-symlink file", refused_link.stderr)

            big_receipt = root / "big-receipt.json"
            big_receipt.write_bytes(b" " * (MAX_RECEIPT_BYTES + 1))
            rejected_big = subprocess.run(
                [
                    sys.executable, "-B", "batch_domain_rollup.py",
                    "--receipt", str(big_receipt),
                    "--out", str(root / "big-out.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rejected_big.returncode, 2)
            self.assertIn("byte input limit", rejected_big.stderr)

            malformed = root / "malformed.json"
            malformed.write_text("{", encoding="utf-8")
            rejected_malformed = subprocess.run(
                [
                    sys.executable, "-B", "batch_domain_rollup.py",
                    "--receipt", str(malformed),
                    "--out", str(root / "malformed-out.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rejected_malformed.returncode, 2)
            self.assertIn("malformed", rejected_malformed.stderr)

            duplicate_keys = root / "duplicate-keys.json"
            duplicate_keys.write_text('{"schema":"a","schema":"b"}', encoding="utf-8")
            rejected_dup_keys = subprocess.run(
                [
                    sys.executable, "-B", "batch_domain_rollup.py",
                    "--receipt", str(duplicate_keys),
                    "--out", str(root / "dupkeys-out.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rejected_dup_keys.returncode, 2)
            self.assertIn("duplicate JSON key: schema", rejected_dup_keys.stderr)

            missing = subprocess.run(
                [
                    sys.executable, "-B", "batch_domain_rollup.py",
                    "--receipt", str(root / "absent.json"),
                    "--out", str(root / "absent-out.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(missing.returncode, 2)
            self.assertIn("readable regular file", missing.stderr)

            no_receipt = subprocess.run(
                [
                    sys.executable, "-B", "batch_domain_rollup.py",
                    "--out", str(root / "no-receipt.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(no_receipt.returncode, 2)

    def test_pinned_artifacts_are_untouched(self):
        self.assertEqual(
            hashlib.sha256((ROOT / "domain_survey_evidence.py").read_bytes()).hexdigest(),
            DOMAIN_ADAPTER_SHA256,
        )
        self.assertEqual(
            hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest(),
            VENDORED_MANIFEST_SHA256,
        )


if __name__ == "__main__":
    unittest.main()

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import settlement_preflight as sp
import settlement_preflight_coverage as cov


ROOT = Path(__file__).resolve().parent.parent
CANONICAL = ROOT / "examples" / "settlement-preflight-coverage"
LEGACY = ROOT / "examples" / "settlement-preflight"

FLAGS = {
    "synthetic": True,
    "controls_robot": False,
    "controls_flight": False,
    "physical_operation_authorized": False,
    "construction_authorized": False,
    "site_approved": False,
    "resolves_human_gate": False,
    "human_review_still_required": True,
    "software_auto_clears_unconfirmed_or_overdue": False,
}

CHECKS = set(cov.CHECK_KEYS)

PAIRS = {
    ("001", "contribution"): (
        "examples/settlement-001/contribution.json",
        7408,
        2,
    ),
    ("001", "dispatch-queue"): (
        "examples/settlement-001/dispatch-queue.json",
        7805,
        3,
    ),
    ("002", "contribution"): (
        "examples/settlement-002/contribution.json",
        30857,
        2,
    ),
    ("002", "site-feasibility"): (
        "examples/settlement-002/site-feasibility.json",
        17300,
        4,
    ),
    ("003", "operations-contribution"): (
        "examples/settlement-003/operations-contribution.json",
        5844,
        6,
    ),
    ("006", "dispatch-audit"): (
        "examples/settlement-006/multisite-storm-workshop-dispatch-audit.json",
        21337,
        6,
    ),
    ("007", "dispatch-audit"): (
        "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json",
        43824,
        6,
    ),
}

PIN_COUNTS = {"003": 1, "006": 9, "007": 11}

ROOT_SOURCE_FILES = (
    "handoffs.json",
    "audit.py",
    "domain_survey_evidence.py",
    "review_decision.py",
    "settlement_multisite.py",
)


def _run(*args, timeout=120):
    return _run_cwd(ROOT, *args, timeout=timeout)


def _run_cwd(cwd, *args, timeout=120):
    return subprocess.run(
        [sys.executable, "-B", str(ROOT / "settlement_preflight_coverage.py"), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _run_main(*args):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = cov.main(list(args))
    return code, stdout.getvalue(), stderr.getvalue()


def _scenario(settlement):
    return ROOT / "examples" / f"settlement-{settlement}" / "scenario.json"


def _artifact(settlement, kind):
    return ROOT / PAIRS[(settlement, kind)][0]


def _coverage_args(settlement, kind, artifact=None, scenario=None):
    return (
        "coverage",
        "--settlement",
        settlement,
        "--artifact-kind",
        kind,
        "--scenario",
        str(scenario or _scenario(settlement).relative_to(ROOT)),
        "--artifact",
        str(artifact or _artifact(settlement, kind).relative_to(ROOT)),
    )


def _copy_receipts(tmp):
    target = Path(tmp)
    for settlement, kind in PAIRS:
        shutil.copyfile(
            CANONICAL / f"settlement-{settlement}-{kind}.json",
            target / f"settlement-{settlement}-{kind}.json",
        )
    return target


def _isolated_root(tmp):
    root = Path(tmp) / "root"
    shutil.copytree(ROOT / "examples", root / "examples")
    for name in ROOT_SOURCE_FILES:
        shutil.copyfile(ROOT / name, root / name)
    return root


def _mutated_artifact(tmp, settlement, kind, mutate):
    source = json.loads(_artifact(settlement, kind).read_bytes())
    mutate(source)
    path = Path(tmp) / "artifact.json"
    path.write_bytes(json.dumps(source).encode("utf-8"))
    return path


class CanonicalCoverageTests(unittest.TestCase):
    def assert_flags(self, receipt):
        for key, expected in FLAGS.items():
            self.assertIs(receipt[key], expected, key)
        self.assertEqual(receipt["authorizes"], [])
        self.assertEqual(receipt["schema"], cov.SCHEMA)
        self.assertEqual(receipt["generator"]["name"], cov.GENERATOR_NAME)
        self.assertEqual(receipt["generator"]["version"], cov.GENERATOR_VERSION)

    def test_all_seven_canonical_pairs_are_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            for settlement, kind in sorted(PAIRS):
                with self.subTest(settlement=settlement, kind=kind):
                    artifact_rel, artifact_bytes, identity_count = PAIRS[(settlement, kind)]
                    out = Path(tmp) / f"{settlement}-{kind}.json"
                    proc = _run(*_coverage_args(settlement, kind), "--out", str(out))
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    receipt = json.loads(out.read_bytes())
                    self.assertTrue(receipt["valid"])
                    self.assertEqual(receipt["error_count"], 0)
                    self.assertEqual(receipt["errors"], [])
                    self.assertFalse(receipt["errors_truncated"])
                    self.assertEqual(set(receipt["checks"]), CHECKS)
                    self.assertEqual(set(receipt["checks"].values()), {cov.CHECK_PASS})
                    self.assertEqual(receipt["artifact_kind"], kind)
                    self.assertEqual(receipt["pin_count"], PIN_COUNTS.get(settlement, 0))
                    self.assertEqual(receipt["pin_failures"], 0)
                    self.assertEqual(receipt["identity_pin_count"], identity_count)
                    self.assertEqual(receipt["identity_pin_failures"], 0)
                    self.assert_flags(receipt)
                    self.assertEqual(receipt["settlement"], settlement)
                    self.assertEqual(receipt["artifact"]["bytes"], artifact_bytes)
                    artifact = ROOT / artifact_rel
                    expected_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
                    self.assertEqual(receipt["artifact"]["sha256"], expected_sha)
                    self.assertEqual(receipt["artifact"]["sha256"], receipt["artifact"]["pinned_sha256"])
                    self.assertFalse(receipt["scenario"]["path"].startswith("/"))
                    self.assertNotIn("\\", receipt["artifact"]["path"])

    def test_receipt_records_generator_contract_and_root_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            proc = _run(
                *_coverage_args("003", "operations-contribution"),
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            receipt = json.loads(out.read_bytes())
            payload = out.read_bytes().decode("utf-8")
        self.assertEqual(receipt["contract"]["name"], "settlement_operations.py")
        self.assertEqual(receipt["contract"]["sha256"], cov.CONTRACT_PINS["settlement_operations.py"][1])
        self.assertEqual(
            receipt["contract"]["pinned_sha256"],
            cov.CONTRACT_PINS["settlement_operations.py"][1],
        )
        self.assertEqual(receipt["generator"]["sha256"], hashlib.sha256(Path(cov.__file__).read_bytes()).hexdigest())
        self.assertEqual(receipt["repo_root"], {"marker": cov.GENERATOR_NAME, "anchored": True})
        self.assertNotIn("/workspace/", payload)

    def test_receipts_are_byte_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            for settlement, kind in sorted(PAIRS):
                with self.subTest(settlement=settlement, kind=kind):
                    first = Path(tmp) / f"{settlement}-{kind}-a.json"
                    second = Path(tmp) / f"{settlement}-{kind}-b.json"
                    args = _coverage_args(settlement, kind)
                    self.assertEqual(_run(*args, "--out", str(first)).returncode, 0)
                    self.assertEqual(_run(*args, "--out", str(second)).returncode, 0)
                    self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_fresh_receipts_match_committed_canonical_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            for settlement, kind in sorted(PAIRS):
                with self.subTest(settlement=settlement, kind=kind):
                    out = Path(tmp) / f"{settlement}-{kind}.json"
                    proc = _run(*_coverage_args(settlement, kind), "--out", str(out))
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    fresh = json.loads(out.read_bytes())
                    committed_bytes = (
                        CANONICAL / f"settlement-{settlement}-{kind}.json"
                    ).read_bytes()
                    committed = json.loads(committed_bytes)
                    self.assertEqual(fresh["python_version"], cov.platform.python_version())
                    self.assertEqual(
                        {k: v for k, v in fresh.items() if k != "python_version"},
                        {k: v for k, v in committed.items() if k != "python_version"},
                    )
                    committed["python_version"] = fresh["python_version"]
                    self.assertEqual(cov.serialize_receipt(committed), out.read_bytes())

    def test_documented_receipt_digests_match_committed_bytes(self):
        documentation = (ROOT / "docs" / "settlement-preflight-coverage.md").read_text(
            encoding="utf-8"
        )
        pattern = re.compile(
            r"^\| `examples/settlement-preflight-coverage/settlement-(\d{3})-([a-z-]+)\.json` "
            r"\| (\d+) \| `([0-9a-f]{64})` \|$",
            re.MULTILINE,
        )
        rows = pattern.findall(documentation)
        self.assertEqual(len(rows), 7)
        for settlement, kind, documented_bytes, documented_sha in rows:
            with self.subTest(settlement=settlement, kind=kind):
                canonical = CANONICAL / f"settlement-{settlement}-{kind}.json"
                committed = canonical.read_bytes()
                self.assertEqual(int(documented_bytes), len(committed))
                self.assertEqual(documented_sha, hashlib.sha256(committed).hexdigest())

    def test_check_reports_all_seven_ok(self):
        proc = _run("check")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [line for line in proc.stdout.splitlines() if line.startswith("OK:")]
        self.assertEqual(len(lines), 7)
        for settlement, kind in PAIRS:
            self.assertIn(f"settlement-{settlement}-{kind}.json", proc.stdout)

    def test_receipts_contain_no_workspace_paths(self):
        for settlement, kind in PAIRS:
            with self.subTest(settlement=settlement, kind=kind):
                payload = (
                    CANONICAL / f"settlement-{settlement}-{kind}.json"
                ).read_text(encoding="utf-8")
                self.assertNotIn("/workspace/", payload)
                self.assertNotIn(str(ROOT) + "/", payload)

    def test_legacy_preflight_receipts_stay_valid_and_byte_identical(self):
        self.assertEqual(sp.GENERATOR_VERSION, "2")
        self.assertEqual(sp.check_receipts(LEGACY), 0)
        scenario = ROOT / "examples" / "settlement-007" / "scenario.json"
        artifact = ROOT / "examples" / "settlement-007" / "operations-contribution.json"
        fresh = sp.evaluate("007", scenario, artifact, ROOT)
        committed = json.loads((LEGACY / "settlement-007.json").read_bytes())
        committed["python_version"] = fresh["python_version"]
        self.assertEqual(sp.serialize_receipt(committed), sp.serialize_receipt(fresh))


class InvalidCoverageTests(unittest.TestCase):
    def _coverage(self, artifact, settlement="001", kind="contribution", scenario=None):
        out = Path(artifact).parent / "receipt.json"
        proc = _run(
            "coverage",
            "--settlement",
            settlement,
            "--artifact-kind",
            kind,
            "--scenario",
            str(scenario or _scenario(settlement)),
            "--artifact",
            str(artifact),
            "--out",
            str(out),
        )
        receipt = json.loads(out.read_bytes()) if out.exists() else None
        return proc, receipt

    def test_tampered_artifact_digest_fails_identity_and_regeneration(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = _mutated_artifact(
                tmp,
                "001",
                "contribution",
                lambda obj: obj["gates"].append("tampered"),
            )
            proc, receipt = self._coverage(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["identity_pins"], cov.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["regeneration"], cov.CHECK_FAIL)
            self.assertGreater(receipt["identity_pin_failures"], 0)
            self.assertTrue(any("identity artifact" in error for error in receipt["errors"]))
            self.assertTrue(any("regeneration" in error for error in receipt["errors"]))

    def test_bad_scenario_sha_crosslink_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = _mutated_artifact(
                tmp,
                "001",
                "contribution",
                lambda obj: obj.__setitem__("scenario_sha256", "0" * 64),
            )
            proc, receipt = self._coverage(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["artifact_validator"], cov.CHECK_FAIL)
            self.assertTrue(
                any("scenario_sha256 does not match" in error for error in receipt["errors"])
            )

    def test_wrong_schema_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = _mutated_artifact(
                tmp,
                "001",
                "contribution",
                lambda obj: obj.__setitem__("schema", "settlement-contribution/2"),
            )
            proc, receipt = self._coverage(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["schema"], cov.CHECK_FAIL)

    def test_wrong_generation_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(_artifact("002", "contribution").read_bytes())
            proc, receipt = self._coverage(artifact, settlement="003", kind="operations-contribution")
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["schema"], cov.CHECK_FAIL)

    def test_contribution_receipt_is_not_a_dispatch_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(_artifact("006", "dispatch-audit").read_bytes())
            proc, receipt = self._coverage(artifact, settlement="006", kind="dispatch-audit")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(receipt["artifact_kind"], "dispatch-audit")
            self.assertNotEqual(receipt["artifact_kind"], "contribution")

            dispatch_as_contribution = _artifact("006", "dispatch-audit")
            proc, receipt = self._coverage(
                dispatch_as_contribution, settlement="006", kind="contribution"
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("not valid for settlement-006", proc.stderr)

    def test_dispatch_audit_safety_invariants(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = _mutated_artifact(
                tmp,
                "006",
                "dispatch-audit",
                lambda obj: obj["summary"].__setitem__("total_unmitigated_collisions", 1),
            )
            proc, receipt = self._coverage(artifact, settlement="006", kind="dispatch-audit")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["safety_invariants"], cov.CHECK_FAIL)
            self.assertTrue(
                any("total_unmitigated_collisions" in error for error in receipt["errors"])
            )

    def test_007_non_auto_clear_invariant(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = _mutated_artifact(
                tmp,
                "007",
                "dispatch-audit",
                lambda obj: obj["summary"].__setitem__(
                    "software_auto_clears_unconfirmed_or_overdue", True
                ),
            )
            proc, receipt = self._coverage(artifact, settlement="007", kind="dispatch-audit")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["safety_invariants"], cov.CHECK_FAIL)

    def test_002_contribution_invalid_applicability(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = _mutated_artifact(
                tmp,
                "002",
                "contribution",
                lambda obj: obj["site_profiles"][0].__setitem__("applicability", "bogus"),
            )
            proc, receipt = self._coverage(artifact, settlement="002", kind="contribution")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["artifact_validator"], cov.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["identity_pins"], cov.CHECK_FAIL)

    def test_003_source_ref_without_identity_pin_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = _mutated_artifact(
                tmp,
                "003",
                "operations-contribution",
                lambda obj: obj["tasks"][0].__setitem__("source_ref", "missing.py"),
            )
            proc, receipt = self._coverage(
                artifact, settlement="003", kind="operations-contribution"
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["identity_pins"], cov.CHECK_FAIL)
            self.assertTrue(
                any("no identity pin" in error for error in receipt["errors"])
            )

    def test_dispatch_audit_scenario_crosslink(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = _mutated_artifact(
                tmp,
                "007",
                "dispatch-audit",
                lambda obj: obj.__setitem__("scenario_sha256", "0" * 64),
            )
            proc, receipt = self._coverage(artifact, settlement="007", kind="dispatch-audit")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["artifact_validator"], cov.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["safety_invariants"], cov.CHECK_FAIL)

    def test_duplicate_key_artifact_is_invalid_with_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b'{"schema": "x", "schema": "y"}')
            proc, receipt = self._coverage(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["duplicate_keys"], cov.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["nonfinite_numbers"], cov.CHECK_NOT_EVALUATED)

    def test_nonfinite_artifact_is_invalid_with_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b'{"n": 1e999}')
            proc, receipt = self._coverage(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["nonfinite_numbers"], cov.CHECK_FAIL)

    def test_invalid_utf8_artifact_is_invalid_with_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b"\xff\xfe{}")
            proc, receipt = self._coverage(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["utf8"], cov.CHECK_FAIL)

    def test_null_artifact_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b"null")
            proc, receipt = self._coverage(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["schema"], cov.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["artifact_validator"], cov.CHECK_NOT_EVALUATED)
            self.assertTrue(
                any("artifact root must be a JSON object" in error for error in receipt["errors"])
            )

    def test_missing_artifact_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = _run(
                "coverage",
                "--settlement",
                "001",
                "--artifact-kind",
                "contribution",
                "--scenario",
                str(_scenario("001")),
                "--artifact",
                str(Path(tmp) / "missing.json"),
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("does not exist", proc.stderr)

    def test_symlinked_artifact_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "artifact.json"
            os.symlink(_artifact("001", "contribution"), link)
            proc = _run(
                "coverage",
                "--settlement",
                "001",
                "--artifact-kind",
                "contribution",
                "--scenario",
                str(_scenario("001")),
                "--artifact",
                str(link),
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("symlink", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)

    def test_missing_scenario_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = _run(
                "coverage",
                "--settlement",
                "001",
                "--artifact-kind",
                "contribution",
                "--scenario",
                str(Path(tmp) / "missing.json"),
                "--artifact",
                str(_artifact("001", "contribution")),
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("does not exist", proc.stderr)

    def test_errors_are_bounded_to_twenty(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = _mutated_artifact(
                tmp,
                "003",
                "operations-contribution",
                lambda obj: obj.__setitem__("tasks", [{} for _ in range(40)]),
            )
            proc, receipt = self._coverage(
                artifact, settlement="003", kind="operations-contribution"
            )
            self.assertEqual(proc.returncode, 1)
            self.assertGreater(receipt["error_count"], 20)
            self.assertEqual(len(receipt["errors"]), 20)
            self.assertTrue(receipt["errors_truncated"])


class StructuralValidatorTests(unittest.TestCase):
    def _load(self, settlement, kind):
        artifact = json.loads(_artifact(settlement, kind).read_bytes())
        scenario_path = _scenario(settlement)
        scenario = json.loads(scenario_path.read_bytes())
        scenario_sha = hashlib.sha256(scenario_path.read_bytes()).hexdigest()
        return artifact, scenario, scenario_sha

    def test_flag_errors_reports_value_and_type_mismatch(self):
        errors = []
        cov._flag_errors(
            {"controls_flight": True, "synthetic": 1},
            cov.SAFETY_FLAGS,
            {"controls_flight", "synthetic"},
            errors,
        )
        self.assertIn("controls_flight must be False, got True", errors)
        self.assertIn("synthetic must be True, got 1", errors)

    def test_dispatch_queue_rejects_gate_status_change(self):
        artifact, scenario, scenario_sha = self._load("001", "dispatch-queue")
        artifact["gate_status_changed"] = True
        errors = cov._validate_dispatch_queue(
            artifact, scenario, scenario_sha, "001", ROOT
        )
        self.assertIn("gate_status_changed must be false", errors)

    def test_dispatch_queue_rejects_bad_bg_gate_list(self):
        artifact, scenario, scenario_sha = self._load("001", "dispatch-queue")
        artifact["unresolved_bg_gates"] = ["BG-001"]
        errors = cov._validate_dispatch_queue(
            artifact, scenario, scenario_sha, "001", ROOT
        )
        self.assertIn("unresolved_bg_gates must list BG-001..015", errors)

    def test_dispatch_queue_rejects_zone_count_mismatch(self):
        artifact, scenario, scenario_sha = self._load("001", "dispatch-queue")
        artifact["totals"]["zone_count"] = 0
        errors = cov._validate_dispatch_queue(
            artifact, scenario, scenario_sha, "001", ROOT
        )
        self.assertIn("totals.zone_count must equal len(zones)", errors)

    def test_dispatch_queue_rejects_safety_flag(self):
        artifact, scenario, scenario_sha = self._load("001", "dispatch-queue")
        artifact["controls_flight"] = True
        errors = cov._validate_dispatch_queue(
            artifact, scenario, scenario_sha, "001", ROOT
        )
        self.assertIn("controls_flight must be False, got True", errors)

    def test_dispatch_queue_rejects_malformed_totals(self):
        artifact, scenario, scenario_sha = self._load("001", "dispatch-queue")
        artifact["totals"] = []
        errors = cov._validate_dispatch_queue(
            artifact, scenario, scenario_sha, "001", ROOT
        )
        self.assertIn("totals must be an object", errors)

    def test_dispatch_queue_rejects_nonfinite_zone_count(self):
        artifact, scenario, scenario_sha = self._load("001", "dispatch-queue")
        artifact["totals"]["zone_count"] = float("inf")
        errors = cov._validate_dispatch_queue(
            artifact, scenario, scenario_sha, "001", ROOT
        )
        self.assertIn("totals.zone_count must be a non-negative integer", errors)

    def test_structural_validators_reject_non_object_root(self):
        artifact, scenario, scenario_sha = self._load("002", "site-feasibility")
        self.assertIn(
            "artifact root must be a JSON object",
            cov._validate_dispatch_queue([], scenario, scenario_sha, "001", ROOT),
        )
        self.assertIn(
            "artifact root must be a JSON object",
            cov._validate_site_feasibility([], scenario, scenario_sha, "002", ROOT),
        )

    def test_site_feasibility_rejects_site_count(self):
        artifact, scenario, scenario_sha = self._load("002", "site-feasibility")
        artifact["summary"]["site_count"] = 6
        errors = cov._validate_site_feasibility(
            artifact, scenario, scenario_sha, "002", ROOT
        )
        self.assertIn("summary.site_count must be 7", errors)

    def test_site_feasibility_rejects_applicability_counts(self):
        artifact, scenario, scenario_sha = self._load("002", "site-feasibility")
        artifact["summary"]["applicability_counts"] = {}
        errors = cov._validate_site_feasibility(
            artifact, scenario, scenario_sha, "002", ROOT
        )
        self.assertIn(
            "summary.applicability_counts must be applicable=2 limited_envelope=2 not_applicable=3",
            errors,
        )

    def test_site_feasibility_rejects_gate_status_change(self):
        artifact, scenario, scenario_sha = self._load("002", "site-feasibility")
        artifact["gate_status_changed"] = True
        errors = cov._validate_site_feasibility(
            artifact, scenario, scenario_sha, "002", ROOT
        )
        self.assertIn("gate_status_changed must be false", errors)

    def test_site_feasibility_rejects_malformed_summary(self):
        artifact, scenario, scenario_sha = self._load("002", "site-feasibility")
        artifact["summary"] = "bad"
        errors = cov._validate_site_feasibility(
            artifact, scenario, scenario_sha, "002", ROOT
        )
        self.assertIn("summary must be an object", errors)

    def test_audit_rejects_mutated_sources(self):
        for settlement in ("006", "007"):
            with self.subTest(settlement=settlement):
                artifact, scenario, scenario_sha = self._load(settlement, "dispatch-audit")
                artifact["sources"] = ["audit.py"]
                validate = (
                    cov._validate_audit_006 if settlement == "006" else cov._validate_audit_007
                )
                errors = validate(
                    artifact, scenario, scenario_sha, settlement, ROOT
                )
                self.assertTrue(
                    any(f"sources must list the {settlement} scenario" in error for error in errors)
                )

    def test_audit_rejects_safety_flag(self):
        artifact, scenario, scenario_sha = self._load("007", "dispatch-audit")
        artifact["controls_robot"] = True
        errors = cov._validate_audit_007(
            artifact, scenario, scenario_sha, "007", ROOT
        )
        self.assertIn("controls_robot must be False, got True", errors)

    def test_validate_safety_uses_passed_repo_root(self):
        root = Path("/tmp/passed-root")
        with mock.patch.object(cov, "_validate_dispatch_queue", return_value=[]) as fake:
            cov._validate_safety("001", "dispatch-queue", {}, {}, "", root, [])
        self.assertIs(fake.call_args.args[4], root)

    def test_cli_wiring_maps_structural_failure_to_artifact_validator(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = _mutated_artifact(
                tmp,
                "001",
                "dispatch-queue",
                lambda obj: obj.__setitem__("gate_status_changed", True),
            )
            proc = _run(
                "coverage",
                "--settlement",
                "001",
                "--artifact-kind",
                "dispatch-queue",
                "--scenario",
                str(_scenario("001")),
                "--artifact",
                str(artifact),
                "--out",
                str(Path(tmp) / "receipt.json"),
            )
            receipt = json.loads((Path(tmp) / "receipt.json").read_bytes())
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["artifact_validator"], cov.CHECK_FAIL)
            self.assertTrue(
                any("gate_status_changed must be false" in error for error in receipt["errors"])
            )


class PinVerificationTests(unittest.TestCase):
    def _coverage_in(self, root, settlement, kind):
        out = root / "receipt.json"
        artifact = ROOT / PAIRS[(settlement, kind)][0]
        proc = _run(
            "coverage",
            "--settlement",
            settlement,
            "--artifact-kind",
            kind,
            "--scenario",
            f"examples/settlement-{settlement}/scenario.json",
            "--artifact",
            str(artifact),
            "--repo-root",
            str(root),
            "--out",
            str(out),
        )
        return proc, json.loads(out.read_bytes())

    def test_isolated_copy_still_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            for settlement, kind in sorted(PAIRS):
                with self.subTest(settlement=settlement, kind=kind):
                    proc, receipt = self._coverage_in(root, settlement, kind)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertTrue(receipt["valid"])
                    self.assertEqual(receipt["identity_pin_failures"], 0)

    def test_missing_003_base_pin_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            scenario = root / "examples" / "settlement-003" / "scenario.json"
            data = json.loads(scenario.read_bytes())
            data.pop("base_scenario")
            scenario.write_bytes(json.dumps(data).encode("utf-8"))
            proc, receipt = self._coverage_in(root, "003", "operations-contribution")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["pins"], cov.CHECK_FAIL)
            self.assertTrue(any("base_scenario" in error for error in receipt["errors"]))

    def test_insufficient_006_retired_pins_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            scenario = root / "examples" / "settlement-006" / "scenario.json"
            data = json.loads(scenario.read_bytes())
            data["retired_repos"].pop()
            scenario.write_bytes(json.dumps(data).encode("utf-8"))
            proc, receipt = self._coverage_in(root, "006", "dispatch-audit")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["pins"], cov.CHECK_FAIL)
            self.assertLess(receipt["pin_count"], cov.MIN_EMBEDDED_PINS["006"])
            self.assertTrue(any("insufficient pin coverage" in error for error in receipt["errors"]))

    def test_missing_006_pin_file_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            (root / "examples" / "settlement-005" / "scenario.json").unlink()
            proc, receipt = self._coverage_in(root, "006", "dispatch-audit")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["pins"], cov.CHECK_FAIL)
            self.assertTrue(any("does not exist" in error for error in receipt["errors"]))

    def test_corrupt_embedded_pin_digest_is_a_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            scenario = root / "examples" / "settlement-007" / "scenario.json"
            data = json.loads(scenario.read_bytes())
            data["base_scenario"]["bus_closure_sha256"] = "0" * 64
            scenario.write_bytes(json.dumps(data).encode("utf-8"))
            proc, receipt = self._coverage_in(root, "007", "dispatch-audit")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["pins"], cov.CHECK_FAIL)
            self.assertTrue(any("sha256 mismatch" in error for error in receipt["errors"]))

    def test_missing_identity_source_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            (
                root / "examples" / "habitat-orbital-resource-exploration.json"
            ).unlink()
            proc, receipt = self._coverage_in(root, "002", "site-feasibility")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["identity_pins"], cov.CHECK_FAIL)
            self.assertTrue(any("orbital_fixture" in error for error in receipt["errors"]))

    def test_tampered_identity_pin_digest_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            handoffs = root / "handoffs.json"
            handoffs.write_bytes(handoffs.read_bytes() + b" ")
            proc, receipt = self._coverage_in(root, "001", "dispatch-queue")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["identity_pins"], cov.CHECK_FAIL)
            self.assertTrue(any("identity handoffs" in error for error in receipt["errors"]))


class ContractPinTests(unittest.TestCase):
    def test_contract_module_resolves_from_repo_directory(self):
        cov._module_cache.clear()
        module = cov._module("settlement_multisite.py")
        self.assertEqual(Path(module.__file__).resolve(), ROOT / "settlement_multisite.py")

    def test_unexpected_contract_digest_flips_check(self):
        scenario = _scenario("002")
        artifact = _artifact("002", "contribution")
        with mock.patch.dict(
            cov.CONTRACT_PINS,
            {"settlement_multisite.py": (73828, "0" * 64)},
        ):
            receipt = cov.evaluate("002", "contribution", scenario, artifact, ROOT)
        self.assertFalse(receipt["valid"])
        self.assertEqual(receipt["checks"]["contract_pin"], cov.CHECK_FAIL)
        self.assertEqual(receipt["checks"]["artifact_validator"], cov.CHECK_NOT_EVALUATED)
        self.assertTrue(any("sha256 mismatch" in error for error in receipt["errors"]))

    def test_missing_contract_module_flips_check(self):
        scenario = _scenario("002")
        artifact = _artifact("002", "contribution")
        with tempfile.TemporaryDirectory() as tmp:
            cov._module_cache.clear()
            with mock.patch.object(cov, "MODULE_DIR", Path(tmp)):
                receipt = cov.evaluate("002", "contribution", scenario, artifact, ROOT)
            cov._module_cache.clear()
        self.assertEqual(receipt["checks"]["contract_pin"], cov.CHECK_FAIL)
        self.assertIsNone(receipt["contract"]["bytes"])


class CheckGateTests(unittest.TestCase):
    def test_check_tolerates_differing_valid_python_version_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = _copy_receipts(tmp)
            with mock.patch.object(cov, "CANONICAL_DIR", target), mock.patch.object(
                cov.platform, "python_version", return_value="3.11.18"
            ):
                code, stdout, stderr = _run_main("check")
            self.assertEqual(code, 0, stderr)
            self.assertEqual(
                len([line for line in stdout.splitlines() if line.startswith("OK:")]), 7
            )
            self.assertIn("WARNING:", stderr)
            self.assertNotIn("DRIFT", stderr)

    def test_check_detects_substantive_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = _copy_receipts(tmp)
            receipt = target / "settlement-007-dispatch-audit.json"
            receipt.write_bytes(
                receipt.read_bytes().replace(b'"artifact_kind": "dispatch-audit"', b'"artifact_kind": "contribution"')
            )
            with mock.patch.object(cov, "CANONICAL_DIR", target):
                code, _, stderr = _run_main("check")
            self.assertEqual(code, 1)
            self.assertIn("DRIFT:", stderr)
            self.assertIn("artifact_kind", stderr)

    def test_check_detects_byte_identical_invalid_receipt(self):
        scenario = _scenario("001")
        artifact = _artifact("001", "contribution")
        original_evaluate = cov.evaluate

        def fake_evaluate(settlement, kind, scenario_path, artifact_path, repo_root):
            receipt = original_evaluate(settlement, kind, scenario_path, artifact_path, repo_root)
            receipt["valid"] = False
            receipt["error_count"] = 1
            receipt["errors"] = ["forced invalid"]
            return receipt

        with tempfile.TemporaryDirectory() as tmp:
            target = _copy_receipts(tmp)
            forced = fake_evaluate("001", "contribution", scenario, artifact, ROOT)
            (target / "settlement-001-contribution.json").write_bytes(
                cov.serialize_receipt(forced)
            )
            with mock.patch.object(cov, "CANONICAL_DIR", target), mock.patch.object(
                cov, "evaluate", fake_evaluate
            ):
                code, _, stderr = _run_main("check")
            self.assertEqual(code, 1)
            self.assertIn("INVALID:", stderr)
            self.assertIn("settlement-001-contribution.json", stderr)

    def test_check_fails_on_symlinked_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            for settlement, kind in PAIRS:
                if (settlement, kind) == ("001", "contribution"):
                    continue
                shutil.copyfile(
                    CANONICAL / f"settlement-{settlement}-{kind}.json",
                    target / f"settlement-{settlement}-{kind}.json",
                )
            os.symlink(
                CANONICAL / "settlement-001-contribution.json",
                target / "settlement-001-contribution.json",
            )
            with mock.patch.object(cov, "CANONICAL_DIR", target):
                code, stdout, stderr = _run_main("check")
            self.assertEqual(code, 2)
            self.assertIn("CHECK_ERROR:", stderr)
            self.assertNotIn("OK:", stdout)

    def test_check_fails_on_corrupt_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = _copy_receipts(tmp)
            (target / "settlement-001-contribution.json").write_bytes(
                b'{"valid": true, "valid": false}'
            )
            with mock.patch.object(cov, "CANONICAL_DIR", target):
                code, _, stderr = _run_main("check")
            self.assertEqual(code, 2)
            self.assertIn("CHECK_ERROR:", stderr)
            self.assertIn("duplicate JSON object key", stderr)

    def test_check_fails_on_oversized_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = _copy_receipts(tmp)
            (target / "settlement-001-contribution.json").write_bytes(
                b" " * (cov.strict_inputs.MAX_INPUT_BYTES + 1)
            )
            with mock.patch.object(cov, "CANONICAL_DIR", target):
                code, _, stderr = _run_main("check")
            self.assertEqual(code, 2)
            self.assertIn("CHECK_ERROR:", stderr)
            self.assertIn("byte limit", stderr)


if __name__ == "__main__":
    unittest.main()

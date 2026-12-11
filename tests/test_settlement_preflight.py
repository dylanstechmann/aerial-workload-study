import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import settlement_preflight as sp


ROOT = Path(__file__).resolve().parent.parent
CANONICAL = ROOT / "examples" / "settlement-preflight"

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

CHECKS = set(sp.CHECK_KEYS)

PIN_COUNTS = {"004": 2, "005": 9, "006": 9, "007": 11}

ROOT_SOURCE_FILES = (
    "audit.py",
    "domain_survey_evidence.py",
    "review_decision.py",
    "settlement_multisite.py",
)


def _run(*args, timeout=60):
    return _run_cwd(ROOT, *args, timeout=timeout)


def _run_cwd(cwd, *args, timeout=60):
    return subprocess.run(
        [sys.executable, "-B", str(ROOT / "settlement_preflight.py"), *args],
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
        code = sp.main(list(args))
    return code, stdout.getvalue(), stderr.getvalue()


def _pair(settlement):
    base = ROOT / "examples" / f"settlement-{settlement}"
    return base / "scenario.json", base / "operations-contribution.json"


def _copy_receipts(tmp):
    target = Path(tmp)
    for settlement in sp.SETTLEMENTS:
        shutil.copyfile(
            CANONICAL / f"settlement-{settlement}.json", target / f"settlement-{settlement}.json"
        )
    return target


def _isolated_root(tmp):
    """Copy examples plus the root source files the validators reference."""
    root = Path(tmp) / "root"
    shutil.copytree(ROOT / "examples", root / "examples")
    for name in ROOT_SOURCE_FILES:
        source = ROOT / name
        if source.is_file():
            shutil.copyfile(source, root / name)
    return root


class CanonicalPreflightTests(unittest.TestCase):
    def assert_flags(self, receipt):
        for key, expected in FLAGS.items():
            self.assertIs(receipt[key], expected, key)
        self.assertEqual(receipt["authorizes"], [])
        self.assertEqual(receipt["schema"], sp.SCHEMA)

    def test_all_four_canonical_pairs_are_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            for settlement in ("004", "005", "006", "007"):
                with self.subTest(settlement=settlement):
                    scenario, artifact = _pair(settlement)
                    out = Path(tmp) / f"{settlement}.json"
                    proc = _run(
                        "preflight",
                        "--settlement",
                        settlement,
                        "--scenario",
                        str(scenario.relative_to(ROOT)),
                        "--artifact",
                        str(artifact.relative_to(ROOT)),
                        "--out",
                        str(out),
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    receipt = json.loads(out.read_bytes())
                    self.assertTrue(receipt["valid"])
                    self.assertEqual(receipt["error_count"], 0)
                    self.assertEqual(receipt["errors"], [])
                    self.assertFalse(receipt["errors_truncated"])
                    self.assertEqual(set(receipt["checks"]), CHECKS)
                    self.assertEqual(set(receipt["checks"].values()), {sp.CHECK_PASS})
                    self.assertEqual(receipt["pin_count"], PIN_COUNTS[settlement])
                    self.assertEqual(receipt["pin_failures"], 0)
                    self.assert_flags(receipt)
                    self.assertEqual(receipt["settlement"], settlement)
                    self.assertEqual(receipt["artifact"]["bytes"], artifact.stat().st_size)
                    expected_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
                    self.assertEqual(receipt["artifact"]["sha256"], expected_sha)
                    self.assertFalse(receipt["scenario"]["path"].startswith("/"))
                    self.assertNotIn("\\", receipt["scenario"]["path"])

    def test_receipt_records_generator_contract_and_root_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            scenario, artifact = _pair("007")
            out = Path(tmp) / "receipt.json"
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(scenario),
                "--artifact",
                str(artifact),
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            receipt = json.loads(out.read_bytes())
            payload = out.read_bytes().decode("utf-8")
        self.assertEqual(receipt["generator"]["name"], "settlement_preflight.py")
        self.assertEqual(receipt["generator"]["version"], sp.GENERATOR_VERSION)
        module_digest = hashlib.sha256(Path(sp.__file__).read_bytes()).hexdigest()
        self.assertEqual(receipt["generator"]["sha256"], module_digest)
        self.assertEqual(receipt["contract"]["name"], "settlement_007_contract.py")
        self.assertEqual(receipt["contract"]["sha256"], sp.CONTRACT_PINS["007"][1])
        self.assertEqual(receipt["contract"]["pinned_sha256"], sp.CONTRACT_PINS["007"][1])
        self.assertTrue(receipt["python_version"])
        self.assertEqual(receipt["repo_root"], {"marker": "settlement_preflight.py", "anchored": True})
        self.assertNotIn("/workspace/", payload)

    def test_receipts_are_byte_deterministic(self):
        scenario, artifact = _pair("007")
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a.json"
            second = Path(tmp) / "b.json"
            args = (
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(scenario),
                "--artifact",
                str(artifact),
            )
            self.assertEqual(_run(*args, "--out", str(first)).returncode, 0)
            self.assertEqual(_run(*args, "--out", str(second)).returncode, 0)
            self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_fresh_receipts_match_committed_canonical_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            for settlement in ("004", "005", "006", "007"):
                with self.subTest(settlement=settlement):
                    scenario, artifact = _pair(settlement)
                    out = Path(tmp) / f"{settlement}.json"
                    proc = _run(
                        "preflight",
                        "--settlement",
                        settlement,
                        "--scenario",
                        str(scenario),
                        "--artifact",
                        str(artifact),
                        "--out",
                        str(out),
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    fresh = json.loads(out.read_bytes())
                    committed_bytes = (CANONICAL / f"settlement-{settlement}.json").read_bytes()
                    committed = json.loads(committed_bytes)
                    self.assertEqual(out.read_bytes(), sp.serialize_receipt(fresh))
                    self.assertEqual(fresh["python_version"], sp.platform.python_version())
                    self.assertEqual(
                        {k: v for k, v in fresh.items() if k != "python_version"},
                        {k: v for k, v in committed.items() if k != "python_version"},
                    )
                    committed["python_version"] = fresh["python_version"]
                    self.assertEqual(sp.serialize_receipt(committed), out.read_bytes())

    def test_documented_receipt_digests_match_committed_bytes(self):
        documentation = (ROOT / "docs" / "settlement-preflight.md").read_text(encoding="utf-8")
        pattern = re.compile(
            r"^\| `examples/settlement-preflight/settlement-(\d{3})\.json` "
            r"\| (\d+) \| `([0-9a-f]{64})` \|$",
            re.MULTILINE,
        )
        rows = pattern.findall(documentation)
        self.assertEqual([row[0] for row in rows], ["004", "005", "006", "007"])
        self.assertEqual(len(rows), 4)
        for settlement, documented_bytes, documented_sha in rows:
            with self.subTest(settlement=settlement):
                canonical = CANONICAL / f"settlement-{settlement}.json"
                committed = canonical.read_bytes()
                self.assertEqual(int(documented_bytes), len(committed))
                self.assertEqual(documented_sha, hashlib.sha256(committed).hexdigest())

    def test_check_reports_all_four_ok(self):
        proc = _run("check")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [line for line in proc.stdout.splitlines() if line.startswith("OK:")]
        self.assertEqual(len(lines), 4)
        for settlement in ("004", "005", "006", "007"):
            self.assertIn(f"settlement-{settlement}.json", proc.stdout)

    def test_receipts_contain_no_workspace_paths(self):
        for settlement in ("004", "005", "006", "007"):
            with self.subTest(settlement=settlement):
                payload = (CANONICAL / f"settlement-{settlement}.json").read_text(encoding="utf-8")
                self.assertNotIn("/workspace/", payload)
                self.assertNotIn(str(ROOT) + "/", payload)

    def test_canonical_receipt_has_documented_limits_and_notes(self):
        receipt = json.loads((CANONICAL / "settlement-004.json").read_bytes())
        self.assertEqual(receipt["max_input_bytes"], 1_048_576)
        self.assertEqual(receipt["max_json_depth"], sp.strict_inputs.MAX_JSON_DEPTH)
        self.assertEqual(receipt["max_json_nodes"], sp.strict_inputs.MAX_JSON_NODES)
        self.assertEqual(
            receipt["max_container_entries"], sp.strict_inputs.MAX_CONTAINER_ENTRIES
        )
        self.assertTrue(receipt["notes"])
        self.assertEqual(receipt["notes"], list(sp.NOTES))


class InvalidPreflightTests(unittest.TestCase):
    def _artifact(self, tmp, mutate):
        source = json.loads(_pair("007")[1].read_bytes())
        mutate(source)
        path = Path(tmp) / "artifact.json"
        path.write_bytes(json.dumps(source).encode("utf-8"))
        return path

    def _preflight(self, artifact, settlement="007", scenario=None):
        tmp_out = Path(artifact).parent / "receipt.json"
        proc = _run(
            "preflight",
            "--settlement",
            settlement,
            "--scenario",
            str(scenario or _pair(settlement)[0]),
            "--artifact",
            str(artifact),
            "--out",
            str(tmp_out),
        )
        receipt = json.loads(tmp_out.read_bytes()) if tmp_out.exists() else None
        return proc, receipt

    def test_bad_scenario_sha_is_invalid_with_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = self._artifact(tmp, lambda obj: obj.__setitem__("scenario_sha256", "0" * 64))
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertFalse(receipt["unsafe_io"])
            self.assertGreater(receipt["error_count"], 0)
            self.assertTrue(any("scenario_sha256 mismatch" in error for error in receipt["errors"]))
            self.assertTrue(any("INVALID" in line for line in proc.stderr.splitlines()))

    def test_wrong_schema_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = self._artifact(
                tmp, lambda obj: obj.__setitem__("schema", "operations-contribution/4")
            )
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["schema"], sp.CHECK_FAIL)

    def test_extra_key_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = self._artifact(tmp, lambda obj: obj.__setitem__("extra_key", True))
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertTrue(any("unexpected keys" in error for error in receipt["errors"]))

    def test_wrong_generation_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(_pair("006")[1].read_bytes())
            proc, receipt = self._preflight(artifact, settlement="005")
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["schema"], sp.CHECK_FAIL)

    def test_duplicate_key_artifact_is_invalid_with_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b'{"schema": "x", "schema": "y"}')
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["duplicate_keys"], sp.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["nonfinite_numbers"], sp.CHECK_NOT_EVALUATED)

    def test_nonfinite_artifact_is_invalid_with_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b'{"n": 1e999}')
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["nonfinite_numbers"], sp.CHECK_FAIL)

    def test_too_many_integer_digits_maps_to_nonfinite_exactly(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b'{"n": ' + b"9" * 4301 + b"}")
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["nonfinite_numbers"], sp.CHECK_FAIL)
            self.assertTrue(receipt["errors"][0].endswith("digits, above 4300"))

    def test_invalid_utf8_artifact_is_invalid_with_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b"\xff\xfe{}")
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["utf8"], sp.CHECK_FAIL)

    def test_errors_are_bounded_to_twenty(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = self._artifact(tmp, lambda obj: obj.__setitem__("tasks", [{} for _ in range(40)]))
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertGreater(receipt["error_count"], 20)
            self.assertEqual(len(receipt["errors"]), 20)
            self.assertTrue(receipt["errors_truncated"])
            self.assertIn("more", proc.stderr)

    def test_null_artifact_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b"null")
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertGreater(receipt["error_count"], 0)
            self.assertTrue(any("artifact root must be a JSON object" in error for error in receipt["errors"]))
            expected_checks = {key: sp.CHECK_PASS for key in CHECKS}
            expected_checks.update(
                {
                    "schema": sp.CHECK_FAIL,
                    "contribution_contract": sp.CHECK_NOT_EVALUATED,
                }
            )
            self.assertEqual(receipt["checks"], expected_checks)

    def test_null_scenario_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            scenario = Path(tmp) / "scenario.json"
            artifact = Path(tmp) / "artifact.json"
            scenario.write_bytes(b"null")
            artifact.write_bytes(_pair("007")[1].read_bytes())
            proc, receipt = self._preflight(artifact, scenario=scenario)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["error_count"], 1)
            self.assertEqual(len(receipt["errors"]), 1)
            self.assertEqual(
                receipt["errors"],
                [
                    "scenario %s: scenario root must be a JSON object"
                    % sp._repo_relative(scenario, ROOT)
                ],
            )
            expected_checks = {key: sp.CHECK_PASS for key in CHECKS}
            expected_checks.update(
                {
                    "schema": sp.CHECK_FAIL,
                    "pins": sp.CHECK_NOT_EVALUATED,
                    "contribution_contract": sp.CHECK_NOT_EVALUATED,
                }
            )
            self.assertEqual(receipt["checks"], expected_checks)
            self.assertEqual(receipt["pin_count"], 0)

    def test_both_null_are_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            scenario = Path(tmp) / "scenario.json"
            artifact = Path(tmp) / "artifact.json"
            scenario.write_bytes(b"null")
            artifact.write_bytes(b"null")
            proc, receipt = self._preflight(artifact, scenario=scenario)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["error_count"], 2)
            self.assertEqual(len(receipt["errors"]), 2)
            self.assertTrue(any("scenario root must be a JSON object" in error for error in receipt["errors"]))
            self.assertTrue(any("artifact root must be a JSON object" in error for error in receipt["errors"]))
            expected_checks = {key: sp.CHECK_PASS for key in CHECKS}
            expected_checks.update(
                {
                    "schema": sp.CHECK_FAIL,
                    "pins": sp.CHECK_NOT_EVALUATED,
                    "contribution_contract": sp.CHECK_NOT_EVALUATED,
                }
            )
            self.assertEqual(receipt["checks"], expected_checks)

    def test_huge_extra_key_receipt_stays_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = self._artifact(tmp, lambda obj: obj.__setitem__("x" * 20000, True))
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertTrue(receipt["errors_truncated"])
            self.assertLessEqual(len(receipt["errors"][0]), sp.MAX_ERROR_CHARS)
            self.assertLess(len(sp.serialize_receipt(receipt)), 20 * 1024)


class WorkBoundPreflightTests(unittest.TestCase):
    def test_million_element_array_gets_bounded_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            scenario = Path(tmp) / "scenario.json"
            scenario.write_bytes(b"[" + b",".join([b"0"] * 1_000_000) + b"]")
            out = Path(tmp) / "receipt.json"
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(scenario),
                "--artifact",
                str(_pair("007")[1]),
                "--out",
                str(out),
            )
            self.assertNotIn("Traceback", proc.stderr)
            self.assertEqual(proc.returncode, 2)
            receipt = json.loads(out.read_bytes())
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["byte_cap"], sp.CHECK_FAIL)
            self.assertLessEqual(len(receipt["errors"]), sp.MAX_ERRORS)

    def test_large_flat_array_trips_entry_cap_below_byte_cap(self):
        scenario = json.loads(_pair("007")[0].read_bytes())
        scenario["sites"] = [0] * 200_000
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scenario.json"
            path.write_bytes(json.dumps(scenario).encode("utf-8"))
            self.assertLess(path.stat().st_size, sp.strict_inputs.MAX_INPUT_BYTES)
            out = Path(tmp) / "receipt.json"
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(path),
                "--artifact",
                str(_pair("007")[1]),
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            receipt = json.loads(out.read_bytes())
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["work_cap"], sp.CHECK_FAIL)
            self.assertTrue(any("entries" in error for error in receipt["errors"]))
            self.assertLessEqual(len(receipt["errors"]), sp.MAX_ERRORS)

    def test_node_cap_trips_before_entry_cap_for_small_containers(self):
        items = ['{"a":0,"b":0,"c":0,"d":0}'] * 12_000
        payload = ("[" + ",".join(items) + "]").encode()
        with self.assertRaises(sp.strict_inputs.StrictInputError) as caught:
            sp.strict_inputs.parse_strict_json(payload, "doc.json")
        self.assertEqual(caught.exception.kind, sp.strict_inputs.KIND_WORK_CAP)
        self.assertIn("nodes", caught.exception.reason)

    def test_deep_nesting_is_rejected_before_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            scenario = Path(tmp) / "scenario.json"
            scenario.write_bytes(b"[" * 500 + b"]" * 500)
            out = Path(tmp) / "receipt.json"
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(scenario),
                "--artifact",
                str(_pair("007")[1]),
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            receipt = json.loads(out.read_bytes())
            self.assertEqual(receipt["checks"]["work_cap"], sp.CHECK_FAIL)
            self.assertTrue(any("depth" in error for error in receipt["errors"]))

    def test_forced_memoryerror_yields_invalid_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            with mock.patch.object(
                sp.strict_inputs, "parse_strict_json", side_effect=MemoryError
            ):
                code, _, stderr = _run_main(
                    "preflight",
                    "--settlement",
                    "007",
                    "--scenario",
                    "examples/settlement-007/scenario.json",
                    "--artifact",
                    "examples/settlement-007/operations-contribution.json",
                    "--out",
                    str(out),
                )
            self.assertEqual(code, 1)
            receipt = json.loads(out.read_bytes())
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["work_cap"], sp.CHECK_FAIL)
            self.assertTrue(any("out of memory" in error for error in receipt["errors"]))
            self.assertIn("INVALID", stderr)


class PinVerificationTests(unittest.TestCase):
    def _preflight_in(self, root, settlement="007"):
        out = root / "receipt.json"
        proc = _run(
            "preflight",
            "--settlement",
            settlement,
            "--scenario",
            f"examples/settlement-{settlement}/scenario.json",
            "--artifact",
            f"examples/settlement-{settlement}/operations-contribution.json",
            "--repo-root",
            str(root),
            "--out",
            str(out),
        )
        return proc, json.loads(out.read_bytes())

    def test_isolated_copy_still_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            proc, receipt = self._preflight_in(root)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(receipt["valid"])
            self.assertEqual(receipt["pin_failures"], 0)

    def test_missing_pin_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            (root / "examples" / "settlement-006" / "scenario.json").unlink()
            proc, receipt = self._preflight_in(root)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["pins"], sp.CHECK_FAIL)
            self.assertEqual(receipt["pin_failures"], 1)
            self.assertTrue(any("does not exist" in error for error in receipt["errors"]))

    def test_truncated_pin_is_a_byte_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            pin = root / "examples" / "settlement-006" / "scenario.json"
            pin.write_bytes(pin.read_bytes()[:-1])
            proc, receipt = self._preflight_in(root)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertEqual(receipt["checks"]["pins"], sp.CHECK_FAIL)
            self.assertTrue(any("byte mismatch" in error for error in receipt["errors"]))

    def test_corrupt_digest_is_a_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            scenario = root / "examples" / "settlement-007" / "scenario.json"
            data = json.loads(scenario.read_bytes())
            data["base_scenario"]["deep_space_ledgers_sha256"] = "0" * 64
            scenario.write_bytes(json.dumps(data).encode("utf-8"))
            proc, receipt = self._preflight_in(root)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertEqual(receipt["checks"]["pins"], sp.CHECK_FAIL)
            self.assertTrue(any("sha256 mismatch" in error for error in receipt["errors"]))


class ContractPinTests(unittest.TestCase):
    def test_contract_module_resolves_from_repo_directory(self):
        sp._contract_cache.clear()
        module = sp._contract("007")
        self.assertEqual(Path(module.__file__).resolve(), ROOT / "settlement_007_contract.py")

    def test_unexpected_contract_digest_flips_check(self):
        scenario, artifact = _pair("007")
        with mock.patch.dict(sp.CONTRACT_PINS, {"007": (107744, "0" * 64)}):
            receipt = sp.evaluate("007", scenario, artifact, ROOT)
        self.assertFalse(receipt["valid"])
        self.assertEqual(receipt["checks"]["contract_pin"], sp.CHECK_FAIL)
        self.assertTrue(any("sha256 mismatch" in error for error in receipt["errors"]))
        self.assertEqual(receipt["checks"]["contribution_contract"], sp.CHECK_NOT_EVALUATED)

    def test_missing_contract_module_flips_check(self):
        scenario, artifact = _pair("007")
        with tempfile.TemporaryDirectory() as tmp:
            sp._contract_cache.clear()
            with mock.patch.object(sp, "MODULE_DIR", Path(tmp)):
                receipt = sp.evaluate("007", scenario, artifact, ROOT)
            sp._contract_cache.clear()
        self.assertEqual(receipt["checks"]["contract_pin"], sp.CHECK_FAIL)
        self.assertIsNone(receipt["contract"]["bytes"])
        self.assertTrue(any("does not exist" in error for error in receipt["errors"]))


class ErrorBoundTests(unittest.TestCase):
    def test_bounding_caps_aggregate_error_text(self):
        bounded, truncated = sp._bound_errors(["\U0001f600" * 400 for _ in range(20)])
        self.assertTrue(truncated)
        self.assertLess(len(bounded), 20)
        self.assertLessEqual(
            sum(len(error.encode("utf-8")) for error in bounded), sp.MAX_ERROR_TEXT_BYTES
        )

    def test_short_errors_are_untruncated(self):
        bounded, truncated = sp._bound_errors(["a", "b"])
        self.assertEqual(bounded, ["a", "b"])
        self.assertFalse(truncated)

    def test_dedupe_preserves_first_seen_order(self):
        self.assertEqual(sp._dedupe_errors(["a", "b", "a", "c", "b"]), ["a", "b", "c"])
        self.assertEqual(sp._dedupe_errors([]), [])


class CheckGateTests(unittest.TestCase):
    def test_check_fails_on_byte_identical_invalid_receipt(self):
        scenario, artifact = _pair("007")
        original_evaluate = sp.evaluate

        def fake_evaluate(settlement, scenario_path, artifact_path, repo_root):
            receipt = original_evaluate(settlement, scenario_path, artifact_path, repo_root)
            if settlement == "007":
                receipt["valid"] = False
                receipt["error_count"] = 1
                receipt["errors"] = ["forced invalid"]
            return receipt

        with tempfile.TemporaryDirectory() as tmp:
            target = _copy_receipts(tmp)
            forced = fake_evaluate("007", scenario, artifact, ROOT)
            self.assertFalse(forced["valid"])
            (target / "settlement-007.json").write_bytes(sp.serialize_receipt(forced))

            with mock.patch.object(sp, "CANONICAL_DIR", target), mock.patch.object(
                sp, "evaluate", fake_evaluate
            ):
                code, _, stderr = _run_main("check")
            self.assertEqual(code, 1)
            self.assertIn("INVALID:", stderr)
            self.assertIn("settlement-007.json", stderr)
            self.assertIn("valid=false", stderr)

    def test_check_tolerates_differing_valid_python_version_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = _copy_receipts(tmp)
            with mock.patch.object(sp, "CANONICAL_DIR", target), mock.patch.object(
                sp.platform, "python_version", return_value="3.11.18"
            ):
                code, stdout, stderr = _run_main("check")
            self.assertEqual(code, 0, stderr)
            self.assertEqual(len([line for line in stdout.splitlines() if line.startswith("OK:")]), 4)
            self.assertNotIn("DRIFT", stderr)
            self.assertIn("WARNING:", stderr)
            self.assertIn("3.11.18", stderr)

    def test_check_detects_null_python_version_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = _copy_receipts(tmp)
            receipt_path = target / "settlement-004.json"
            receipt = json.loads(receipt_path.read_bytes())
            receipt["python_version"] = None
            receipt_path.write_bytes(sp.serialize_receipt(receipt))
            with mock.patch.object(sp, "CANONICAL_DIR", target):
                code, _, stderr = _run_main("check")
            self.assertEqual(code, 1)
            self.assertIn("DRIFT:", stderr)
            self.assertIn("settlement-004.json", stderr)
            self.assertIn("python_version", stderr)

    def test_check_detects_malformed_python_version_tags(self):
        cases = {
            "missing": lambda receipt: receipt.pop("python_version"),
            "null": lambda receipt: receipt.__setitem__("python_version", None),
            "numeric": lambda receipt: receipt.__setitem__("python_version", 311),
            "empty": lambda receipt: receipt.__setitem__("python_version", ""),
            "banana": lambda receipt: receipt.__setitem__("python_version", "banana"),
            "leading_space": lambda receipt: receipt.__setitem__("python_version", " 3.12.3"),
            "trailing_space": lambda receipt: receipt.__setitem__("python_version", "3.12.3 "),
            "extra_field": lambda receipt: receipt.__setitem__("python_version", "3.12.3.1"),
            "two_fields": lambda receipt: receipt.__setitem__("python_version", "3.12"),
            "v_prefix": lambda receipt: receipt.__setitem__("python_version", "v3.12.3"),
            "leading_zero": lambda receipt: receipt.__setitem__("python_version", "3.012.3"),
        }
        for label, mutate in cases.items():
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    target = _copy_receipts(tmp)
                    receipt_path = target / "settlement-004.json"
                    receipt = json.loads(receipt_path.read_bytes())
                    runtime_version = receipt["python_version"]
                    mutate(receipt)
                    receipt_path.write_bytes(sp.serialize_receipt(receipt))
                    with mock.patch.object(sp, "CANONICAL_DIR", target), mock.patch.object(
                        sp.platform, "python_version", return_value=runtime_version
                    ):
                        code, _, stderr = _run_main("check")
                self.assertEqual(code, 1)
                self.assertIn("DRIFT:", stderr)
                self.assertIn("settlement-004.json", stderr)
                self.assertIn("python_version", stderr)
                self.assertNotIn("WARNING:", stderr)

    def test_check_detects_version_plus_substantive_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = _copy_receipts(tmp)
            receipt_path = target / "settlement-007.json"
            receipt = json.loads(receipt_path.read_bytes())
            runtime_version = receipt["python_version"]
            receipt["python_version"] = "3.11.99"
            receipt["settlement"] = "008"
            receipt_path.write_bytes(sp.serialize_receipt(receipt))
            with mock.patch.object(sp, "CANONICAL_DIR", target), mock.patch.object(
                sp.platform, "python_version", return_value=runtime_version
            ):
                code, _, stderr = _run_main("check")
            self.assertEqual(code, 1)
            drift_lines = [line for line in stderr.splitlines() if line.startswith("DRIFT:")]
            self.assertEqual(len(drift_lines), 1)
            self.assertIn("settlement-007.json", drift_lines[0])
            self.assertIn("python_version, settlement)", drift_lines[0])
            self.assertNotIn("WARNING:", stderr)

    def test_check_version_tolerance_still_hits_invalid_gate(self):
        scenario, artifact = _pair("007")
        original_evaluate = sp.evaluate

        def fake_evaluate(settlement, scenario_path, artifact_path, repo_root):
            receipt = original_evaluate(settlement, scenario_path, artifact_path, repo_root)
            if settlement == "007":
                receipt["valid"] = False
                receipt["error_count"] = 1
                receipt["errors"] = ["forced invalid"]
            return receipt

        with tempfile.TemporaryDirectory() as tmp:
            target = _copy_receipts(tmp)
            with mock.patch.object(sp.platform, "python_version", return_value="3.11.18"):
                forced = fake_evaluate("007", scenario, artifact, ROOT)
                self.assertFalse(forced["valid"])
                (target / "settlement-007.json").write_bytes(sp.serialize_receipt(forced))
                with mock.patch.object(sp, "CANONICAL_DIR", target), mock.patch.object(
                    sp, "evaluate", fake_evaluate
                ):
                    code, _, stderr = _run_main("check")
            self.assertEqual(code, 1)
            self.assertEqual(stderr.count("WARNING:"), 3)
            self.assertIn("INVALID:", stderr)
            self.assertIn("settlement-007.json", stderr)

    def test_check_detects_single_byte_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = _copy_receipts(tmp)
            receipt = target / "settlement-007.json"
            receipt.write_bytes(receipt.read_bytes().replace(b'"settlement": "007"', b'"settlement": "008"'))
            with mock.patch.object(sp, "CANONICAL_DIR", target):
                code, _, stderr = _run_main("check")
            self.assertEqual(code, 1)
            self.assertIn("DRIFT:", stderr)
            self.assertIn("settlement-007.json", stderr)
            self.assertIn("settlement", stderr)

    def test_check_fails_on_symlinked_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            for settlement in ("005", "006", "007"):
                shutil.copyfile(
                    CANONICAL / f"settlement-{settlement}.json",
                    target / f"settlement-{settlement}.json",
                )
            os.symlink(CANONICAL / "settlement-004.json", target / "settlement-004.json")
            with mock.patch.object(sp, "CANONICAL_DIR", target):
                code, stdout, stderr = _run_main("check")
            self.assertEqual(code, 2)
            self.assertIn("CHECK_ERROR:", stderr)
            self.assertIn("settlement-004.json", stderr)
            self.assertIn("symlink", stderr)
            self.assertNotIn("OK:", stdout)

    def test_check_fails_on_corrupt_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            for settlement in ("005", "006", "007"):
                shutil.copyfile(
                    CANONICAL / f"settlement-{settlement}.json",
                    target / f"settlement-{settlement}.json",
                )
            (target / "settlement-004.json").write_bytes(b'{"valid": true, "valid": false}')
            with mock.patch.object(sp, "CANONICAL_DIR", target):
                code, _, stderr = _run_main("check")
            self.assertEqual(code, 2)
            self.assertIn("CHECK_ERROR:", stderr)
            self.assertIn("duplicate JSON object key", stderr)

    def test_check_fails_on_oversized_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            for settlement in ("005", "006", "007"):
                shutil.copyfile(
                    CANONICAL / f"settlement-{settlement}.json",
                    target / f"settlement-{settlement}.json",
                )
            (target / "settlement-004.json").write_bytes(
                b" " * (sp.strict_inputs.MAX_INPUT_BYTES + 1)
            )
            with mock.patch.object(sp, "CANONICAL_DIR", target):
                code, _, stderr = _run_main("check")
            self.assertEqual(code, 2)
            self.assertIn("CHECK_ERROR:", stderr)
            self.assertIn("settlement-004.json", stderr)
            self.assertIn("byte limit", stderr)


class UnsafeInputTests(unittest.TestCase):
    def test_symlinked_scenario_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "scenario.json"
            os.symlink(_pair("007")[0], link)
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(link),
                "--artifact",
                str(_pair("007")[1]),
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("symlink", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)

    def test_missing_scenario_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(Path(tmp) / "missing.json"),
                "--artifact",
                str(_pair("007")[1]),
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("does not exist", proc.stderr)

    def test_fifo_artifact_exits_two_without_blocking(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("os.mkfifo unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "fifo.json"
            os.mkfifo(fifo)
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(_pair("007")[0]),
                "--artifact",
                str(fifo),
                timeout=5,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("not a regular file", proc.stderr)

    def test_oversized_artifact_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b" " * (sp.strict_inputs.MAX_INPUT_BYTES + 1))
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(_pair("007")[0]),
                "--artifact",
                str(artifact),
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("byte limit", proc.stderr)

    def test_out_refuses_symlink_and_directory_destinations(self):
        scenario, artifact = _pair("007")
        with tempfile.TemporaryDirectory() as tmp:
            directory_dest = Path(tmp) / "dest"
            directory_dest.mkdir()
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(scenario),
                "--artifact",
                str(artifact),
                "--out",
                str(directory_dest),
            )
            self.assertEqual(proc.returncode, 2)

            target = Path(tmp) / "target.json"
            target.write_bytes(b"x")
            link = Path(tmp) / "link.json"
            os.symlink(target, link)
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(scenario),
                "--artifact",
                str(artifact),
                "--out",
                str(link),
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("symlink", proc.stderr.lower())

    def test_out_allows_symlinked_parent_directory(self):
        scenario, artifact = _pair("007")
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            real.mkdir()
            link = Path(tmp) / "linked"
            os.symlink(real, link)
            out = link / "receipt.json"
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(scenario),
                "--artifact",
                str(artifact),
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((real / "receipt.json").is_file())
            self.assertFalse(out.is_symlink())

    def test_out_requires_existing_parent(self):
        scenario, artifact = _pair("007")
        with tempfile.TemporaryDirectory() as tmp:
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(scenario),
                "--artifact",
                str(artifact),
                "--out",
                str(Path(tmp) / "missing" / "receipt.json"),
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("does not exist", proc.stderr)

    def test_read_oserror_records_read_error(self):
        scenario, artifact = _pair("007")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            with mock.patch.object(
                sp.strict_inputs.os, "read", side_effect=OSError(5, "Input/output error")
            ):
                code, _, stderr = _run_main(
                    "preflight",
                    "--settlement",
                    "007",
                    "--scenario",
                    str(scenario),
                    "--artifact",
                    str(artifact),
                    "--out",
                    str(out),
                )
            self.assertEqual(code, 2)
            receipt = json.loads(out.read_bytes())
            self.assertEqual(receipt["checks"]["strict_regular_file"], sp.CHECK_FAIL)
            self.assertTrue(receipt["unsafe_io"])
            self.assertTrue(any("cannot be read" in error for error in receipt["errors"]))
            self.assertIn("INVALID", stderr)

    def test_close_oserror_records_read_error(self):
        scenario, artifact = _pair("007")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            with mock.patch.object(
                sp.strict_inputs.os, "close", side_effect=OSError(5, "Input/output error")
            ):
                code, _, _ = _run_main(
                    "preflight",
                    "--settlement",
                    "007",
                    "--scenario",
                    str(scenario),
                    "--artifact",
                    str(artifact),
                    "--out",
                    str(out),
                )
            self.assertEqual(code, 2)
            receipt = json.loads(out.read_bytes())
            self.assertTrue(any("cannot be closed" in error for error in receipt["errors"]))

    def test_out_write_failure_keeps_verdict_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b'{"schema": "x"}')
            out = Path(tmp) / "receipt.json"
            with mock.patch.object(
                sp.strict_inputs.os, "write", side_effect=OSError(28, "No space left on device")
            ):
                code, _, stderr = _run_main(
                    "preflight",
                    "--settlement",
                    "007",
                    "--scenario",
                    str(_pair("007")[0]),
                    "--artifact",
                    str(artifact),
                    "--out",
                    str(out),
                )
            self.assertEqual(code, 2)
            self.assertIn("RECEIPT_WRITE_FAILED", stderr)
            self.assertIn("valid=false", stderr)
            self.assertEqual(sum(1 for line in stderr.splitlines() if line.startswith("- ")) > 0, True)

    def test_out_write_failure_on_valid_input_still_reports_valid(self):
        scenario, artifact = _pair("007")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            with mock.patch.object(
                sp.strict_inputs.os, "write", side_effect=OSError(28, "No space left on device")
            ):
                code, _, stderr = _run_main(
                    "preflight",
                    "--settlement",
                    "007",
                    "--scenario",
                    str(scenario),
                    "--artifact",
                    str(artifact),
                    "--out",
                    str(out),
                )
            self.assertEqual(code, 2)
            self.assertIn("RECEIPT_WRITE_FAILED", stderr)
            self.assertIn("valid=true", stderr)


class PathResolutionTests(unittest.TestCase):
    def test_relative_inputs_resolve_against_default_repo_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            proc = _run_cwd(
                tmp,
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                "examples/settlement-007/scenario.json",
                "--artifact",
                "examples/settlement-007/operations-contribution.json",
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            receipt = json.loads(out.read_bytes())
            self.assertEqual(receipt["scenario"]["path"], "examples/settlement-007/scenario.json")
            self.assertTrue(receipt["repo_root"]["anchored"])

    def test_relative_inputs_resolve_against_explicit_repo_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            out = Path(tmp) / "receipt.json"
            proc = _run_cwd(
                tmp,
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                "examples/settlement-007/scenario.json",
                "--artifact",
                "examples/settlement-007/operations-contribution.json",
                "--repo-root",
                str(root),
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            receipt = json.loads(out.read_bytes())
            self.assertFalse(receipt["repo_root"]["anchored"])
            self.assertEqual(receipt["scenario"]["path"], "examples/settlement-007/scenario.json")

    def test_invalid_repo_root_is_usage_error(self):
        scenario, artifact = _pair("007")
        with tempfile.TemporaryDirectory() as tmp:
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                str(scenario),
                "--artifact",
                str(artifact),
                "--repo-root",
                str(Path(tmp) / "missing"),
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("--repo-root", proc.stderr)

    def test_out_stays_relative_to_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = _run_cwd(
                tmp,
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                "examples/settlement-007/scenario.json",
                "--artifact",
                "examples/settlement-007/operations-contribution.json",
                "--out",
                "receipt.json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((Path(tmp) / "receipt.json").is_file())

class MalformedPinTests(unittest.TestCase):
    def _mutate(self, root, key, value):
        scenario = root / "examples" / "settlement-007" / "scenario.json"
        data = json.loads(scenario.read_bytes())
        data["base_scenario"][key] = value
        scenario.write_bytes(json.dumps(data).encode("utf-8"))

    def _run_root(self, root):
        out = root / "receipt.json"
        proc = _run(
            "preflight",
            "--settlement",
            "007",
            "--scenario",
            "examples/settlement-007/scenario.json",
            "--artifact",
            "examples/settlement-007/operations-contribution.json",
            "--repo-root",
            str(root),
            "--out",
            str(out),
        )
        return proc, json.loads(out.read_bytes()) if out.is_file() else None

    def _assert_malformed(self, value, fragment):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            self._mutate(root, "scenario_bytes", value)
            proc, receipt = self._run_root(root)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["pins"], sp.CHECK_FAIL)
            self.assertTrue(any(fragment in error for error in receipt["errors"]))

    def test_negative_pin_bytes_is_invalid(self):
        self._assert_malformed(-5, "max_bytes must be positive")

    def test_bool_pin_bytes_is_invalid(self):
        self._assert_malformed(True, "max_bytes must be an integer")

    def test_string_pin_bytes_is_invalid(self):
        self._assert_malformed("abc", "max_bytes must be an integer")


class InvalidPathTests(unittest.TestCase):
    def test_nul_in_pin_path_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            scenario = root / "examples" / "settlement-007" / "scenario.json"
            data = json.loads(scenario.read_bytes())
            data["base_scenario"]["deep_space_ledgers_path"] = "examples/led\u0000gers.json"
            scenario.write_bytes(json.dumps(data).encode("utf-8"))
            out = Path(tmp) / "receipt.json"
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                "examples/settlement-007/scenario.json",
                "--artifact",
                "examples/settlement-007/operations-contribution.json",
                "--repo-root",
                str(root),
                "--out",
                str(out),
            )
            self.assertNotIn("Traceback", proc.stderr)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            receipt = json.loads(out.read_bytes())
            self.assertEqual(receipt["checks"]["pins"], sp.CHECK_FAIL)
            self.assertTrue(any("not usable" in error for error in receipt["errors"]))

    def test_nul_in_parent_component_leaves_parent_check_unverified(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            code, _, stderr = _run_main(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                "examples/settlement-007/\x00/scenario.json",
                "--artifact",
                "examples/settlement-007/operations-contribution.json",
                "--out",
                str(out),
            )
            self.assertNotIn("Traceback", stderr)
            self.assertEqual(code, 1, stderr)
            receipt = json.loads(out.read_bytes())
            self.assertEqual(receipt["checks"]["no_symlink_parent"], sp.CHECK_NOT_EVALUATED)
            self.assertTrue(any("parent path is not usable" in e for e in receipt["errors"]))

    def test_nul_in_scenario_argument_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            code, _, stderr = _run_main(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                "examples/settlement-007/scen\x00ario.json",
                "--artifact",
                "examples/settlement-007/operations-contribution.json",
                "--out",
                str(out),
            )
            self.assertNotIn("Traceback", stderr)
            self.assertEqual(code, 1, stderr)
            receipt = json.loads(out.read_bytes())
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["strict_regular_file"], sp.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["no_symlink_parent"], sp.CHECK_NOT_EVALUATED)
            self.assertTrue(any("not usable" in error for error in receipt["errors"]))


class OutputParentFailureTests(unittest.TestCase):
    def _args(self, out):
        scenario, artifact = _pair("007")
        return (
            "preflight",
            "--settlement",
            "007",
            "--scenario",
            str(scenario),
            "--artifact",
            str(artifact),
            "--out",
            str(out),
        )

    def test_symlink_loop_parent_is_write_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a"
            b = Path(tmp) / "b"
            os.symlink(b, a)
            os.symlink(a, b)
            code, _, stderr = _run_main(*self._args(a / "receipt.json"))
            self.assertNotIn("Traceback", stderr)
            self.assertEqual(code, 2)
            self.assertIn("RECEIPT_WRITE_FAILED", stderr)
            self.assertIn("valid=true", stderr)
            self.assertNotIn("OK:", stderr)

    def test_dangling_parent_is_write_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "dangling"
            os.symlink(Path(tmp) / "missing", link)
            code, _, stderr = _run_main(*self._args(link / "receipt.json"))
            self.assertEqual(code, 2)
            self.assertIn("RECEIPT_WRITE_FAILED", stderr)
            self.assertIn("does not exist", stderr)

    def test_permission_denied_parent_is_write_failure(self):
        if os.geteuid() == 0:
            self.skipTest("root bypasses directory permissions")
        with tempfile.TemporaryDirectory() as tmp:
            denied = Path(tmp) / "denied"
            denied.mkdir()
            os.chmod(denied, 0)
            try:
                code, _, stderr = _run_main(*self._args(denied / "receipt.json"))
            finally:
                os.chmod(denied, 0o755)
            self.assertEqual(code, 2)
            self.assertIn("RECEIPT_WRITE_FAILED", stderr)


class FailedReadCascadeTests(unittest.TestCase):
    def _preflight(self, tmp, artifact, scenario=None):
        out = Path(tmp) / "receipt.json"
        proc = _run(
            "preflight",
            "--settlement",
            "007",
            "--scenario",
            str(scenario or _pair("007")[0]),
            "--artifact",
            str(artifact),
            "--out",
            str(out),
        )
        return proc, json.loads(out.read_bytes())

    def _assert_not_evaluated(self, receipt):
        for key in ("utf8", "duplicate_keys", "nonfinite_numbers"):
            self.assertEqual(receipt["checks"][key], sp.CHECK_NOT_EVALUATED, key)

    def test_missing_artifact_does_not_pass_parse_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, receipt = self._preflight(tmp, Path(tmp) / "missing.json")
            self._assert_not_evaluated(receipt)

    def test_directory_artifact_does_not_pass_parse_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "dir"
            directory.mkdir()
            _, receipt = self._preflight(tmp, directory)
            self._assert_not_evaluated(receipt)

    def test_symlinked_parent_does_not_pass_parse_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            real.mkdir()
            shutil.copyfile(_pair("007")[1], real / "artifact.json")
            link = Path(tmp) / "linked"
            os.symlink(real, link)
            _, receipt = self._preflight(tmp, link / "artifact.json")
            self._assert_not_evaluated(receipt)
            self.assertEqual(receipt["checks"]["no_symlink_parent"], sp.CHECK_FAIL)

    def test_oversized_artifact_does_not_pass_parse_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b" " * (sp.strict_inputs.MAX_INPUT_BYTES + 1))
            _, receipt = self._preflight(tmp, artifact)
            self._assert_not_evaluated(receipt)
            self.assertEqual(receipt["checks"]["byte_cap"], sp.CHECK_FAIL)


class SymlinkedRepoRootTests(unittest.TestCase):
    def test_symlinked_repo_root_is_resolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "root-link"
            os.symlink(ROOT, link)
            out = Path(tmp) / "receipt.json"
            proc = _run(
                "preflight",
                "--settlement",
                "007",
                "--scenario",
                "examples/settlement-007/scenario.json",
                "--artifact",
                "examples/settlement-007/operations-contribution.json",
                "--repo-root",
                str(link),
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            receipt = json.loads(out.read_bytes())
            self.assertTrue(receipt["valid"])
            self.assertTrue(receipt["repo_root"]["anchored"])


class GeneratorDigestFailureTests(unittest.TestCase):
    def test_memoryerror_on_read_makes_receipt_invalid(self):
        real = sp.strict_inputs.read_regular_file

        def fake(path, *, max_bytes, label):
            if label == "generator":
                raise MemoryError
            return real(path, max_bytes=max_bytes, label=label)

        scenario, artifact = _pair("007")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            with mock.patch.object(sp.strict_inputs, "read_regular_file", side_effect=fake):
                code, _, _ = _run_main(
                    "preflight",
                    "--settlement",
                    "007",
                    "--scenario",
                    str(scenario),
                    "--artifact",
                    str(artifact),
                    "--out",
                    str(out),
                )
            self.assertEqual(code, 1)
            receipt = json.loads(out.read_bytes())
            self.assertFalse(receipt["valid"])
            self.assertIsNone(receipt["generator"]["sha256"])
            self.assertEqual(receipt["checks"]["generator_hash"], sp.CHECK_FAIL)
            self.assertTrue(any("generator identity unverified" in e for e in receipt["errors"]))
            self.assertNotIn("Traceback", _)

class HashFailureTests(unittest.TestCase):
    """A forced MemoryError from hashing must not escape as a traceback."""

    def _run_raising_at(self, call_number, settlement="007"):
        real = sp.hashlib.sha256
        calls = {"count": 0}

        def fake(data):
            calls["count"] += 1
            if calls["count"] == call_number:
                raise MemoryError
            return real(data)

        scenario, artifact = _pair(settlement)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name) / "receipt.json"
        with mock.patch.object(sp.hashlib, "sha256", side_effect=fake):
            code, _, stderr = _run_main(
                "preflight",
                "--settlement",
                settlement,
                "--scenario",
                str(scenario),
                "--artifact",
                str(artifact),
                "--out",
                str(out),
            )
        self.assertNotIn("Traceback", stderr)
        self.assertEqual(code, 1, stderr)
        return json.loads(out.read_bytes())

    def test_scenario_digest_memoryerror(self):
        receipt = self._run_raising_at(2)
        self.assertIsNone(receipt["scenario"]["sha256"])
        self.assertEqual(receipt["checks"]["strict_regular_file"], sp.CHECK_FAIL)
        self.assertEqual(
            receipt["checks"]["contribution_contract"], sp.CHECK_NOT_EVALUATED
        )
        self.assertFalse(receipt["unsafe_io"])
        self.assertTrue(any("out of memory while hashing" in e for e in receipt["errors"]))

    def test_artifact_digest_memoryerror(self):
        receipt = self._run_raising_at(3)
        self.assertIsNone(receipt["artifact"]["sha256"])
        self.assertEqual(receipt["checks"]["strict_regular_file"], sp.CHECK_FAIL)
        self.assertFalse(receipt["unsafe_io"])

    def test_pin_digest_memoryerror(self):
        receipt = self._run_raising_at(4)
        self.assertEqual(receipt["checks"]["pins"], sp.CHECK_FAIL)
        self.assertEqual(receipt["pin_failures"], 1)
        self.assertTrue(any("out of memory while hashing" in e for e in receipt["errors"]))

    def test_generator_digest_memoryerror(self):
        receipt = self._run_raising_at(15)
        self.assertIsNone(receipt["generator"]["sha256"])
        self.assertEqual(receipt["checks"]["generator_hash"], sp.CHECK_FAIL)
        self.assertFalse(receipt["unsafe_io"])
        self.assertTrue(any("generator identity unverified" in e for e in receipt["errors"]))

    def test_contract_digest_memoryerror(self):
        receipt = self._run_raising_at(1)
        self.assertIsNone(receipt["contract"]["sha256"])
        self.assertEqual(receipt["checks"]["contract_pin"], sp.CHECK_FAIL)
        self.assertFalse(receipt["unsafe_io"])
        self.assertTrue(any("out of memory while hashing" in e for e in receipt["errors"]))


class VersionTagGrammarTests(unittest.TestCase):
    def test_version_tag_grammar(self):
        for good in ("3.12.3", "3.9.0", "3.11.18", "10.0.1", "0.0.0"):
            with self.subTest(tag=good):
                self.assertTrue(sp._is_version_tag(good))
        for bad in (
            "banana",
            " 3.12.3",
            "3.12.3 ",
            "3.12.3.1",
            "3.12",
            "v3.12.3",
            "3.012.3",
            "",
            None,
            311,
        ):
            with self.subTest(tag=bad):
                self.assertFalse(sp._is_version_tag(bad))

    def test_committed_receipt_tags_match_the_strict_grammar(self):
        for settlement in ("004", "005", "006", "007"):
            with self.subTest(settlement=settlement):
                receipt = json.loads((CANONICAL / f"settlement-{settlement}.json").read_bytes())
                self.assertTrue(sp._is_version_tag(receipt["python_version"]))

    def test_different_valid_tags_still_match_only_the_version(self):
        base = {"python_version": "3.12.3", "valid": True}
        other = {"python_version": "3.11.18", "valid": True}
        self.assertTrue(sp._python_version_only_difference(base, other))
        base["valid"] = False
        self.assertFalse(sp._python_version_only_difference(base, other))


class PinMetadataTests(unittest.TestCase):
    def _run_root(self, root, settlement="007"):
        out = root / "receipt.json"
        proc = _run(
            "preflight",
            "--settlement",
            settlement,
            "--scenario",
            f"examples/settlement-{settlement}/scenario.json",
            "--artifact",
            f"examples/settlement-{settlement}/operations-contribution.json",
            "--repo-root",
            str(root),
            "--out",
            str(out),
        )
        receipt = json.loads(out.read_bytes()) if out.is_file() else None
        return proc, receipt

    def _mutate_base(self, root, settlement, mutate):
        scenario = root / "examples" / f"settlement-{settlement}" / "scenario.json"
        data = json.loads(scenario.read_bytes())
        mutate(data["base_scenario"])
        scenario.write_bytes(json.dumps(data).encode("utf-8"))

    def _assert_pin_failure(self, receipt, fragment):
        self.assertIsNotNone(receipt)
        self.assertFalse(receipt["valid"])
        self.assertGreaterEqual(receipt["pin_failures"], 1)
        self.assertEqual(receipt["checks"]["pins"], sp.CHECK_FAIL)
        self.assertTrue(any(fragment in error for error in receipt["errors"]), receipt["errors"])

    def test_missing_pin_digest_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            self._mutate_base(
                root, "007", lambda base: base.pop("deep_space_ledgers_sha256")
            )
            proc, receipt = self._run_root(root)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self._assert_pin_failure(receipt, "sha256 metadata is missing")

    def test_missing_pin_size_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            self._mutate_base(root, "007", lambda base: base.pop("deep_space_ledgers_bytes"))
            proc, receipt = self._run_root(root)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self._assert_pin_failure(receipt, "size metadata is missing")

    def test_missing_pin_size_and_digest_are_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            self._mutate_base(
                root,
                "007",
                lambda base: (
                    base.pop("deep_space_ledgers_bytes"),
                    base.pop("deep_space_ledgers_sha256"),
                ),
            )
            proc, receipt = self._run_root(root)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self._assert_pin_failure(receipt, "size metadata is missing")
            self.assertTrue(
                any("sha256 metadata is missing" in error for error in receipt["errors"])
            )

    def test_zero_pin_scenario_fails_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            scenario = root / "examples" / "settlement-007" / "scenario.json"
            data = json.loads(scenario.read_bytes())
            data.pop("base_scenario")
            data.pop("retired_repos", None)
            scenario.write_bytes(json.dumps(data).encode("utf-8"))
            proc, receipt = self._run_root(root)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertEqual(receipt["pin_count"], 0)
            self._assert_pin_failure(receipt, "insufficient pin coverage")
            self.assertTrue(any("expected at least 11, found 0" in error for error in receipt["errors"]))

    def test_insufficient_pin_coverage_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            scenario = root / "examples" / "settlement-007" / "scenario.json"
            data = json.loads(scenario.read_bytes())
            data["retired_repos"] = data["retired_repos"][:1]
            scenario.write_bytes(json.dumps(data).encode("utf-8"))
            proc, receipt = self._run_root(root)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertEqual(receipt["pin_count"], 6)
            self._assert_pin_failure(receipt, "insufficient pin coverage")
            self.assertTrue(any("found 6" in error for error in receipt["errors"]))

    def test_malformed_pin_paths_are_invalid(self):
        cases = {
            "absolute": "/tmp/ledgers.json",
            "parent": "examples/../ledgers.json",
            "empty": "",
            "non_string": 42,
        }
        for label, value in cases.items():
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    root = _isolated_root(tmp)
                    self._mutate_base(
                        root,
                        "007",
                        lambda base, v=value: base.__setitem__("deep_space_ledgers_path", v),
                    )
                    proc, receipt = self._run_root(root)
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    self._assert_pin_failure(receipt, "path")
                    self.assertIn(
                        receipt["pin_count"], (10, 11)
                    )

    def test_malformed_pin_digest_metadata_is_invalid(self):
        cases = {"non_string": 42, "short": "abc", "uppercase": "A" * 64}
        for label, value in cases.items():
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    root = _isolated_root(tmp)
                    self._mutate_base(
                        root,
                        "007",
                        lambda base, v=value: base.__setitem__("deep_space_ledgers_sha256", v),
                    )
                    proc, receipt = self._run_root(root)
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    self._assert_pin_failure(receipt, "sha256 metadata")

    def test_non_object_retired_entry_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            scenario = root / "examples" / "settlement-007" / "scenario.json"
            data = json.loads(scenario.read_bytes())
            data["retired_repos"][0] = []
            scenario.write_bytes(json.dumps(data).encode("utf-8"))
            proc, receipt = self._run_root(root)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self._assert_pin_failure(receipt, "retired_repos[0] must be an object")

    def test_symlinked_pin_parent_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            source = root / "examples" / "settlement-006"
            moved = root / "settlement-006-real"
            source.rename(moved)
            os.symlink(moved, source)
            proc, receipt = self._run_root(root)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self._assert_pin_failure(receipt, "symlinked parent component")

    def test_minimum_coverage_is_derived_from_contracts_and_fixtures(self):
        for settlement, minimum in sp.EXPECTED_MIN_PINS.items():
            with self.subTest(settlement=settlement):
                module = sp._contract(settlement)
                required = getattr(module, "REQUIRED_BASE_SCENARIO_KEYS", frozenset())
                if "scenario_path" in required:
                    expected = sum(1 for key in required if key.endswith("_path"))
                else:
                    expected = 2
                data = json.loads(_pair(settlement)[0].read_bytes())
                expected += len(data.get("retired_repos") or [])
                self.assertEqual(minimum, expected)


class AtomicReceiptWriteTests(unittest.TestCase):
    def _receipt(self):
        return json.loads((CANONICAL / "settlement-004.json").read_bytes())

    def _temps(self, directory, name):
        return sorted(Path(directory).glob(f".{name}.*.tmp"))

    def test_successful_write_replaces_destination_without_temp_leftovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            out.write_bytes(b"old")
            receipt = self._receipt()
            sp._write_receipt(out, receipt)
            self.assertEqual(out.read_bytes(), sp.serialize_receipt(receipt))
            self.assertEqual(self._temps(tmp, "receipt.json"), [])

    def test_existing_destination_permissions_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            out.write_bytes(b"old")
            os.chmod(out, 0o600)
            sp._write_receipt(out, self._receipt())
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)

    def test_new_destination_gets_readable_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            sp._write_receipt(out, self._receipt())
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o644)

    def test_short_write_is_retried_until_complete(self):
        real_write = os.write
        calls = {"done": False}

        def short_then_real(descriptor, data):
            if not calls["done"]:
                calls["done"] = True
                return real_write(descriptor, bytes(data[:1]))
            return real_write(descriptor, data)

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            receipt = self._receipt()
            with mock.patch.object(sp.os, "write", side_effect=short_then_real):
                sp._write_receipt(out, receipt)
            self.assertEqual(out.read_bytes(), sp.serialize_receipt(receipt))
            self.assertEqual(self._temps(tmp, "receipt.json"), [])

    def test_write_failure_preserves_destination_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            out.write_bytes(b"old")
            with mock.patch.object(sp.os, "write", side_effect=OSError(28, "No space left on device")):
                with self.assertRaises(sp.strict_inputs.StrictInputError) as caught:
                    sp._write_receipt(out, self._receipt())
            self.assertIn("cannot write", caught.exception.reason)
            self.assertEqual(out.read_bytes(), b"old")
            self.assertEqual(self._temps(tmp, "receipt.json"), [])

    def test_fsync_failure_cleans_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            with mock.patch.object(sp.os, "fsync", side_effect=OSError(5, "I/O error")):
                with self.assertRaises(sp.strict_inputs.StrictInputError) as caught:
                    sp._write_receipt(out, self._receipt())
            self.assertIn("cannot flush", caught.exception.reason)
            self.assertFalse(out.exists())
            self.assertEqual(self._temps(tmp, "receipt.json"), [])

    def test_replace_failure_preserves_destination_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            out.write_bytes(b"old")
            with mock.patch.object(sp.os, "replace", side_effect=OSError(5, "I/O error")):
                with self.assertRaises(sp.strict_inputs.StrictInputError) as caught:
                    sp._write_receipt(out, self._receipt())
            self.assertIn("cannot replace", caught.exception.reason)
            self.assertEqual(out.read_bytes(), b"old")
            self.assertEqual(self._temps(tmp, "receipt.json"), [])

    def test_fchmod_failure_cleans_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            with mock.patch.object(sp.os, "fchmod", side_effect=OSError(5, "I/O error")):
                with self.assertRaises(sp.strict_inputs.StrictInputError) as caught:
                    sp._write_receipt(out, self._receipt())
            self.assertIn("cannot set output permissions", caught.exception.reason)
            self.assertFalse(out.exists())
            self.assertEqual(self._temps(tmp, "receipt.json"), [])

    def test_missing_fchmod_falls_back_to_chmod_on_temporary_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            out.write_bytes(b"old")
            os.chmod(out, 0o640)
            receipt = self._receipt()
            with mock.patch.object(sp.os, "fchmod", None), mock.patch.object(
                sp.os, "chmod", wraps=os.chmod
            ) as chmod:
                sp._write_receipt(out, receipt)
            self.assertEqual(chmod.call_count, 1)
            self.assertEqual(chmod.call_args.args[1], 0o640)
            self.assertEqual(out.read_bytes(), sp.serialize_receipt(receipt))
            self.assertEqual(self._temps(tmp, "receipt.json"), [])

    def test_close_error_after_successful_replace_does_not_fail(self):
        real_close = os.close

        def close_then_raise(descriptor):
            real_close(descriptor)
            raise OSError(5, "I/O error")

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            receipt = self._receipt()
            with mock.patch.object(sp.os, "close", side_effect=close_then_raise):
                sp._write_receipt(out, receipt)
            self.assertEqual(out.read_bytes(), sp.serialize_receipt(receipt))
            self.assertEqual(self._temps(tmp, "receipt.json"), [])

    def test_temp_create_failure_is_wrapped(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "receipt.json"
            with mock.patch.object(sp.tempfile, "mkstemp", side_effect=OSError(28, "No space left on device")):
                with self.assertRaises(sp.strict_inputs.StrictInputError) as caught:
                    sp._write_receipt(out, self._receipt())
            self.assertIn("cannot create temporary output", caught.exception.reason)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()

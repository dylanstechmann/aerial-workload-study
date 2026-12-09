import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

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

CHECKS = {
    "strict_regular_file",
    "no_symlink_parent",
    "byte_cap",
    "utf8",
    "duplicate_keys",
    "nonfinite_numbers",
    "schema",
    "contribution_contract",
}


def _run(*args, timeout=60):
    return subprocess.run(
        [sys.executable, "-B", str(ROOT / "settlement_preflight.py"), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _pair(settlement):
    base = ROOT / "examples" / f"settlement-{settlement}"
    return base / "scenario.json", base / "operations-contribution.json"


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
                    self.assertTrue(all(receipt["checks"].values()))
                    self.assert_flags(receipt)
                    self.assertEqual(receipt["settlement"], settlement)
                    self.assertEqual(receipt["artifact"]["bytes"], artifact.stat().st_size)
                    expected_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
                    self.assertEqual(receipt["artifact"]["sha256"], expected_sha)
                    self.assertFalse(receipt["scenario"]["path"].startswith("/"))
                    self.assertNotIn("\\", receipt["scenario"]["path"])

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
                    self.assertEqual(
                        out.read_bytes(), (CANONICAL / f"settlement-{settlement}.json").read_bytes()
                    )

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
            self.assertFalse(receipt["checks"]["schema"])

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
            self.assertFalse(receipt["checks"]["schema"])

    def test_duplicate_key_artifact_is_invalid_with_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b'{"schema": "x", "schema": "y"}')
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertFalse(receipt["checks"]["duplicate_keys"])

    def test_nonfinite_artifact_is_invalid_with_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b'{"n": 1e999}')
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertFalse(receipt["checks"]["nonfinite_numbers"])

    def test_invalid_utf8_artifact_is_invalid_with_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "artifact.json"
            artifact.write_bytes(b"\xff\xfe{}")
            proc, receipt = self._preflight(artifact)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertFalse(receipt["checks"]["utf8"])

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


if __name__ == "__main__":
    unittest.main()

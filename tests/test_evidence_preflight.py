from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import evidence_preflight as ep
import settlement_preflight as sp
import settlement_preflight_coverage as cov


ROOT = Path(__file__).resolve().parent.parent
CANONICAL = ROOT / "examples" / "evidence-preflight"
LEGACY_PREFLIGHT = ROOT / "examples" / "settlement-preflight"
LEGACY_COVERAGE = ROOT / "examples" / "settlement-preflight-coverage"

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

CHECKS = set(ep.CHECK_KEYS)

EXPECTED_COUNTS = {
    "domain-gap-rollup": (10, 4, 0, 0),
    "handoffs-audit": (2, 1, 0, 0),
    "oce-survey-provenance": (1, 0, 0, 0),
    "provenance-manifest": (24, 0, 24, 14),
    "sensitivity-sweep-parity": (2, 1, 0, 0),
}

ROOT_COPY_FILES = (
    "handoffs.json",
    "handoffs-with-dependencies.json",
    "handoffs-with-delayed-evidence.json",
    "handoffs.schema.json",
    "aerial-oce-evidence.json",
    "oce-result-fixture.json",
    "oce-result-survey-fixture.json",
)


def _run(*args: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return _run_cwd(ROOT, *args, timeout=timeout)


def _run_cwd(cwd: Path | str, *args: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(ROOT / "evidence_preflight.py"), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _run_main(*args: str) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = ep.main(list(args))
    return code, stdout.getvalue(), stderr.getvalue()


def _copy_receipts(tmp: Path | str) -> Path:
    target = Path(tmp)
    for chain in sorted(ep.CHAINS):
        shutil.copyfile(CANONICAL / f"{chain}.json", target / f"{chain}.json")
    return target


def _isolated_root(tmp: Path | str) -> Path:
    root = Path(tmp) / "repo"
    root.mkdir()
    shutil.copytree(ROOT / "examples", root / "examples")
    for name in ROOT_COPY_FILES:
        shutil.copyfile(ROOT / name, root / name)
    return root


class CanonicalEvidencePreflightTests(unittest.TestCase):
    def assert_flags(self, receipt: dict) -> None:
        for key, expected in FLAGS.items():
            self.assertIs(receipt[key], expected, key)
        self.assertEqual(receipt["authorizes"], [])
        self.assertEqual(receipt["schema"], ep.SCHEMA)
        self.assertEqual(receipt["generator"]["name"], ep.GENERATOR_NAME)
        self.assertEqual(receipt["generator"]["version"], ep.GENERATOR_VERSION)

    def test_all_five_canonical_chains_are_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for chain in sorted(ep.CHAINS):
                with self.subTest(chain=chain):
                    out = Path(tmp) / f"{chain}.json"
                    proc = _run("preflight", "--chain", chain, "--out", str(out))
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    receipt = json.loads(out.read_bytes())
                    self.assertTrue(receipt["valid"])
                    self.assertFalse(receipt["unsafe_io"])
                    self.assertEqual(receipt["error_count"], 0)
                    self.assertEqual(receipt["errors"], [])
                    self.assertFalse(receipt["errors_truncated"])
                    self.assertEqual(set(receipt["checks"]), CHECKS)
                    self.assertEqual(set(receipt["checks"].values()), {ep.CHECK_PASS})
                    id_pins, mod_pins, prov_files, emb_digests = EXPECTED_COUNTS[chain]
                    self.assertEqual(receipt["identity_pin_count"], id_pins)
                    self.assertEqual(receipt["identity_pin_failures"], 0)
                    self.assertEqual(receipt["module_pin_count"], mod_pins)
                    self.assertEqual(receipt["module_pin_failures"], 0)
                    self.assertEqual(receipt["provenance_file_count"], prov_files)
                    self.assertEqual(receipt["provenance_file_failures"], 0)
                    self.assertEqual(receipt["embedded_digest_count"], emb_digests)
                    self.assertEqual(receipt["embedded_digest_failures"], 0)
                    self.assertEqual(
                        receipt["repo_root"],
                        {"marker": ep.GENERATOR_NAME, "anchored": True},
                    )
                    self.assertEqual(
                        receipt["generator"]["sha256"],
                        hashlib.sha256(Path(ep.__file__).read_bytes()).hexdigest(),
                    )
                    self.assert_flags(receipt)
                    for role_info in receipt["inputs"].values():
                        self.assertFalse(role_info["path"].startswith("/"))
                        self.assertNotIn("\\", role_info["path"])

    def test_receipts_are_byte_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for chain in sorted(ep.CHAINS):
                with self.subTest(chain=chain):
                    first = Path(tmp) / f"{chain}-a.json"
                    second = Path(tmp) / f"{chain}-b.json"
                    self.assertEqual(
                        _run("preflight", "--chain", chain, "--out", str(first)).returncode, 0
                    )
                    self.assertEqual(
                        _run("preflight", "--chain", chain, "--out", str(second)).returncode, 0
                    )
                    self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_fresh_receipts_match_committed_canonical_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for chain in sorted(ep.CHAINS):
                with self.subTest(chain=chain):
                    out = Path(tmp) / f"{chain}.json"
                    proc = _run("preflight", "--chain", chain, "--out", str(out))
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    fresh = json.loads(out.read_bytes())
                    committed = json.loads((CANONICAL / f"{chain}.json").read_bytes())
                    self.assertEqual(fresh["python_version"], platform.python_version())
                    self.assertEqual(
                        {k: v for k, v in fresh.items() if k != "python_version"},
                        {k: v for k, v in committed.items() if k != "python_version"},
                    )
                    committed["python_version"] = fresh["python_version"]
                    self.assertEqual(ep.serialize_receipt(committed), out.read_bytes())

    def test_documented_receipt_digests_match_committed_bytes(self) -> None:
        documentation = (ROOT / "docs" / "evidence-preflight.md").read_text(encoding="utf-8")
        pattern = re.compile(
            r"^\| `examples/evidence-preflight/([a-z-]+)\.json` \| (\d+) \| `([0-9a-f]{64})` \|$",
            re.MULTILINE,
        )
        rows = pattern.findall(documentation)
        self.assertEqual(len(rows), 5)
        self.assertEqual([row[0] for row in rows], sorted(ep.CHAINS))
        for chain, documented_bytes, documented_sha in rows:
            with self.subTest(chain=chain):
                committed = (CANONICAL / f"{chain}.json").read_bytes()
                self.assertEqual(int(documented_bytes), len(committed))
                self.assertEqual(documented_sha, hashlib.sha256(committed).hexdigest())

    def test_check_reports_all_five_ok(self) -> None:
        proc = _run("check")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ok_lines = [line for line in proc.stdout.splitlines() if line.startswith("OK:")]
        self.assertEqual(len(ok_lines), 5)
        for chain in ep.CHAINS:
            self.assertIn(f"examples/evidence-preflight/{chain}.json", proc.stdout)

    def test_receipts_contain_no_workspace_paths(self) -> None:
        host_marker = "/" + "workspace/"
        for chain in ep.CHAINS:
            with self.subTest(chain=chain):
                payload = (CANONICAL / f"{chain}.json").read_text(encoding="utf-8")
                self.assertNotIn(host_marker, payload)
                self.assertNotIn(str(ROOT) + "/", payload)

    def test_stdout_emission_when_out_omitted(self) -> None:
        proc = _run("preflight", "--chain", "handoffs-audit")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["valid"])
        self.assertIn("OK: evidence handoffs-audit preflight passed", proc.stderr)

    def test_legacy_settlement_preflights_stay_valid(self) -> None:
        self.assertEqual(sp.check_receipts(LEGACY_PREFLIGHT), 0)
        self.assertEqual(cov.check_receipts(LEGACY_COVERAGE), 0)


class StrictFrontingAuditTests(unittest.TestCase):
    def _preflight_override(
        self, chain: str, role: str, target: Path
    ) -> tuple[subprocess.CompletedProcess[str], dict | None]:
        out = target.parent / "receipt.json"
        proc = _run(
            "preflight",
            "--chain",
            chain,
            "--input",
            f"{role}={target}",
            "--out",
            str(out),
        )
        receipt = json.loads(out.read_bytes()) if out.is_file() else None
        return proc, receipt

    def test_4301_digit_integer_rejected_before_pinned_audit_py(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "huge-int.json"
            bad.write_bytes(b'{"schema": "synthetic-aerial-handoffs/1", "n": ' + b"9" * 4301 + b"}")
            proc, receipt = self._preflight_override("handoffs-audit", "handoffs", bad)
            self.assertEqual(proc.returncode, 1)
            self.assertIsNotNone(receipt)
            self.assertFalse(receipt["valid"])
            self.assertFalse(receipt["unsafe_io"])
            self.assertEqual(receipt["checks"]["nonfinite_numbers"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_NOT_EVALUATED)
            self.assertTrue(any(e.endswith("digits, above 4300") for e in receipt["errors"]))

    def test_4301_digit_integer_rejected_on_sensitivity_and_oce_chains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "huge.json"
            bad.write_bytes(b'{"x": ' + b"1" * 4301 + b"}")
            for chain, role in (
                ("sensitivity-sweep-parity", "handoffs"),
                ("oce-survey-provenance", "oce_manifest"),
                ("domain-gap-rollup", "gap_cluster_evidence"),
            ):
                with self.subTest(chain=chain):
                    proc, receipt = self._preflight_override(chain, role, bad)
                    self.assertEqual(proc.returncode, 1)
                    self.assertEqual(receipt["checks"]["nonfinite_numbers"], ep.CHECK_FAIL)
                    self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_NOT_EVALUATED)

    def test_duplicate_keys_rejected_on_handoffs_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "dup.json"
            bad.write_bytes(b'{"schema": "a", "schema": "b"}')
            proc, receipt = self._preflight_override("handoffs-audit", "handoffs", bad)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["duplicate_keys"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["nonfinite_numbers"], ep.CHECK_NOT_EVALUATED)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_NOT_EVALUATED)

    def test_nonfinite_and_overflowing_floats_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name, payload in (
                ("nan.json", b'{"schema": "synthetic-aerial-handoffs/1", "x": NaN}'),
                ("inf.json", b'{"schema": "synthetic-aerial-handoffs/1", "x": Infinity}'),
                ("overflow.json", b'{"schema": "synthetic-aerial-handoffs/1", "x": 1e999}'),
            ):
                with self.subTest(name=name):
                    bad = Path(tmp) / name
                    bad.write_bytes(payload)
                    proc, receipt = self._preflight_override("handoffs-audit", "handoffs", bad)
                    self.assertEqual(proc.returncode, 1)
                    self.assertEqual(receipt["checks"]["nonfinite_numbers"], ep.CHECK_FAIL)
                    self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_NOT_EVALUATED)

    def test_structural_work_caps_rejected_before_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            deep = Path(tmp) / "deep.json"
            deep.write_bytes(b"[" * 70 + b"0" + b"]" * 70)
            proc, receipt = self._preflight_override("handoffs-audit", "handoffs", deep)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["work_cap"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_NOT_EVALUATED)

            wide = Path(tmp) / "wide.json"
            wide.write_bytes(b"[" + b",".join(b"0" for _ in range(20_005)) + b"]")
            proc_w, receipt_w = self._preflight_override("handoffs-audit", "handoffs", wide)
            self.assertEqual(proc_w.returncode, 1)
            self.assertEqual(receipt_w["checks"]["work_cap"], ep.CHECK_FAIL)
            self.assertEqual(receipt_w["checks"]["chain_validator"], ep.CHECK_NOT_EVALUATED)

    def test_invalid_utf8_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad-utf8.json"
            bad.write_bytes(b"\xff\xfe{}")
            proc, receipt = self._preflight_override("handoffs-audit", "handoffs", bad)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["utf8"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_NOT_EVALUATED)

    def test_null_root_leaves_downstream_validators_not_evaluated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "null.json"
            bad.write_bytes(b"null")
            proc, receipt = self._preflight_override("handoffs-audit", "handoffs", bad)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["schema"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_NOT_EVALUATED)
            self.assertEqual(receipt["checks"]["safety_invariants"], ep.CHECK_NOT_EVALUATED)

    def test_cyclic_dependency_rejected_by_pinned_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "cycle.json"
            bad.write_bytes(
                json.dumps(
                    {
                        "schema": "synthetic-aerial-handoffs/1",
                        "scenarios": [
                            {
                                "id": "cycle-case",
                                "jobs": [
                                    {"id": "j1", "ready_minute": 0, "due_minute": 10, "depends_on": ["j2"]},
                                    {"id": "j2", "ready_minute": 0, "due_minute": 10, "depends_on": ["j1"]},
                                ],
                                "handoffs": [],
                            }
                        ],
                    }
                ).encode("utf-8")
            )
            proc, receipt = self._preflight_override("handoffs-audit", "handoffs_dependencies", bad)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_FAIL)
            self.assertTrue(any("cyclic job dependencies" in e for e in receipt["errors"]))

    def test_tampered_pinned_module_fails_module_pins_without_running_validator(self) -> None:
        tampered_pins = dict(ep.PINNED_MODULES)
        tampered_pins["audit.py"] = (12753, "0" * 64)
        with mock.patch.dict(ep.PINNED_MODULES, tampered_pins, clear=True):
            receipt = ep.evaluate("handoffs-audit", ROOT)
        self.assertFalse(receipt["valid"])
        self.assertEqual(receipt["checks"]["module_pins"], ep.CHECK_FAIL)
        self.assertEqual(receipt["module_pin_failures"], 1)
        self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_NOT_EVALUATED)


class UnsafeIoAndOutputTests(unittest.TestCase):
    def test_symlink_file_is_unsafe_io_exit_2_with_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "handoffs-link.json"
            os.symlink(ROOT / "handoffs.json", link)
            out = Path(tmp) / "receipt.json"
            proc = _run(
                "preflight",
                "--chain",
                "handoffs-audit",
                "--input",
                f"handoffs={link}",
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 2)
            receipt = json.loads(out.read_bytes())
            self.assertFalse(receipt["valid"])
            self.assertTrue(receipt["unsafe_io"])
            self.assertEqual(receipt["checks"]["strict_regular_file"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_NOT_EVALUATED)

    def test_symlinked_parent_is_unsafe_io_exit_2_with_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            target = real_dir / "handoffs.json"
            shutil.copyfile(ROOT / "handoffs.json", target)
            link_dir = Path(tmp) / "symdir"
            os.symlink(real_dir, link_dir)
            out = Path(tmp) / "receipt.json"
            proc = _run(
                "preflight",
                "--chain",
                "handoffs-audit",
                "--input",
                f"handoffs={link_dir / 'handoffs.json'}",
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 2)
            receipt = json.loads(out.read_bytes())
            self.assertTrue(receipt["unsafe_io"])
            self.assertEqual(receipt["checks"]["strict_regular_file"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["no_symlink_parent"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_NOT_EVALUATED)

    def test_directory_fifo_missing_and_oversized_inputs_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Directory
            sub = tmp_path / "adir"
            sub.mkdir()
            out_dir = tmp_path / "r-dir.json"
            p_dir = _run("preflight", "--chain", "handoffs-audit", "--input", f"handoffs={sub}", "--out", str(out_dir))
            self.assertEqual(p_dir.returncode, 2)
            self.assertTrue(json.loads(out_dir.read_bytes())["unsafe_io"])

            # FIFO (must not block)
            fifo = tmp_path / "pipe.json"
            os.mkfifo(fifo)
            out_fifo = tmp_path / "r-fifo.json"
            p_fifo = _run(
                "preflight", "--chain", "handoffs-audit", "--input", f"handoffs={fifo}", "--out", str(out_fifo), timeout=10
            )
            self.assertEqual(p_fifo.returncode, 2)
            self.assertTrue(json.loads(out_fifo.read_bytes())["unsafe_io"])

            # Missing
            out_miss = tmp_path / "r-miss.json"
            p_miss = _run(
                "preflight",
                "--chain",
                "handoffs-audit",
                "--input",
                f"handoffs={tmp_path / 'missing.json'}",
                "--out",
                str(out_miss),
            )
            self.assertEqual(p_miss.returncode, 2)
            self.assertTrue(json.loads(out_miss.read_bytes())["unsafe_io"])

            # Oversized (> 1 MiB)
            big = tmp_path / "big.json"
            big.write_bytes(b" " * (ep.strict_inputs.MAX_INPUT_BYTES + 1))
            out_big = tmp_path / "r-big.json"
            p_big = _run(
                "preflight", "--chain", "handoffs-audit", "--input", f"handoffs={big}", "--out", str(out_big)
            )
            self.assertEqual(p_big.returncode, 2)
            r_big = json.loads(out_big.read_bytes())
            self.assertTrue(r_big["unsafe_io"])
            self.assertEqual(r_big["checks"]["byte_cap"], ep.CHECK_FAIL)

    def test_nul_byte_in_input_path_emits_content_invalid_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nul-receipt.json"
            code, _, _ = _run_main(
                "preflight",
                "--chain",
                "handoffs-audit",
                "--input",
                "handoffs=bad\x00path.json",
                "--out",
                str(out),
            )
            self.assertEqual(code, 1)
            receipt = json.loads(out.read_bytes())
            self.assertFalse(receipt["valid"])
            self.assertFalse(receipt["unsafe_io"])
            self.assertEqual(receipt["checks"]["strict_regular_file"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["no_symlink_parent"], ep.CHECK_NOT_EVALUATED)

    def test_atomic_out_rejects_symlink_dir_missing_parent_loop_and_preserves_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Symlink --out
            real_out = tmp_path / "real.json"
            real_out.write_text("keep", encoding="utf-8")
            sym_out = tmp_path / "sym.json"
            os.symlink(real_out, sym_out)
            proc_sym = _run("preflight", "--chain", "handoffs-audit", "--out", str(sym_out))
            self.assertEqual(proc_sym.returncode, 2)
            self.assertIn("RECEIPT_WRITE_FAILED", proc_sym.stderr)
            self.assertIn("VALID:", proc_sym.stderr)
            self.assertEqual(real_out.read_text(encoding="utf-8"), "keep")

            # Directory --out
            out_dir = tmp_path / "outdir"
            out_dir.mkdir()
            proc_dir = _run("preflight", "--chain", "handoffs-audit", "--out", str(out_dir))
            self.assertEqual(proc_dir.returncode, 2)
            self.assertIn("RECEIPT_WRITE_FAILED", proc_dir.stderr)

            # Missing parent
            proc_miss = _run(
                "preflight",
                "--chain",
                "handoffs-audit",
                "--out",
                str(tmp_path / "no-such-parent" / "r.json"),
            )
            self.assertEqual(proc_miss.returncode, 2)
            self.assertIn("RECEIPT_WRITE_FAILED", proc_miss.stderr)

            # Symlink loop parent
            loop_a = tmp_path / "loop_a"
            loop_b = tmp_path / "loop_b"
            os.symlink(loop_b, loop_a)
            os.symlink(loop_a, loop_b)
            proc_loop = _run(
                "preflight", "--chain", "handoffs-audit", "--out", str(loop_a / "r.json")
            )
            self.assertEqual(proc_loop.returncode, 2)
            self.assertIn("RECEIPT_WRITE_FAILED", proc_loop.stderr)

            # Mid-write OSError preserves prior content
            existing = tmp_path / "existing.json"
            existing.write_bytes(b'{"prior": true}\n')
            with mock.patch.object(
                ep.strict_inputs.os, "write", side_effect=OSError(28, "No space left on device")
            ):
                code, _, stderr = _run_main(
                    "preflight", "--chain", "handoffs-audit", "--out", str(existing)
                )
            self.assertEqual(code, 2)
            self.assertIn("RECEIPT_WRITE_FAILED", stderr)
            self.assertIn("valid=true", stderr)
            self.assertEqual(existing.read_bytes(), b'{"prior": true}\n')

    def test_usage_errors_and_relative_out_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for bad_args in (
                ("preflight", "--chain", "handoffs-audit", "--repo-root", str(Path(tmp) / "nope")),
                ("preflight", "--chain", "handoffs-audit", "--input", "no-equals-sign"),
                ("preflight", "--chain", "handoffs-audit", "--input", "=path.json"),
                ("preflight", "--chain", "handoffs-audit", "--input", "unknown_role=handoffs.json"),
                (
                    "preflight",
                    "--chain",
                    "handoffs-audit",
                    "--input",
                    "handoffs=handoffs.json",
                    "--input",
                    "handoffs=handoffs.json",
                ),
            ):
                with self.subTest(bad_args=bad_args):
                    proc = _run(*bad_args)
                    self.assertEqual(proc.returncode, 2)
                    self.assertIn("ERROR:", proc.stderr)

            # Relative --out resolves against CWD while default --repo-root stays anchored
            proc = _run_cwd(tmp, "preflight", "--chain", "handoffs-audit", "--out", "rel.json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((Path(tmp) / "rel.json").is_file())


class TamperedChainTests(unittest.TestCase):
    def test_tampered_oce_result_fails_chain_validator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            obj = json.loads((ROOT / "oce-result-fixture.json").read_bytes())
            obj["constructionAuthorized"] = True
            tampered = Path(tmp) / "oce.json"
            tampered.write_bytes(json.dumps(obj).encode("utf-8"))
            out = Path(tmp) / "receipt.json"
            proc = _run(
                "preflight",
                "--chain",
                "oce-survey-provenance",
                "--input",
                f"oce_result={tampered}",
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 1)
            receipt = json.loads(out.read_bytes())
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["safety_invariants"], ep.CHECK_NOT_EVALUATED)

    def test_tampered_domain_coverage_fails_identity_and_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            obj = json.loads((ROOT / "examples" / "gap-cluster-survey-coverage.json").read_bytes())
            obj["resolves_human_gate"] = True
            tampered = Path(tmp) / "cov.json"
            tampered.write_bytes(json.dumps(obj).encode("utf-8"))
            out = Path(tmp) / "receipt.json"
            proc = _run(
                "preflight",
                "--chain",
                "domain-gap-rollup",
                "--input",
                f"gap_cluster_coverage={tampered}",
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 1)
            receipt = json.loads(out.read_bytes())
            self.assertEqual(receipt["checks"]["identity_pins"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["safety_invariants"], ep.CHECK_NOT_EVALUATED)

    def test_tampered_settlement_007_baseline_breaks_sensitivity_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            obj = json.loads(
                (ROOT / "examples" / "settlement-007" / "multiday-recovery-and-16orbit-leo-audit.json").read_bytes()
            )
            obj["leo_16orbit_schedule_audit"]["leo_eclipse_collision_count"] = 3
            tampered = Path(tmp) / "s007.json"
            tampered.write_bytes(json.dumps(obj).encode("utf-8"))
            out = Path(tmp) / "receipt.json"
            proc = _run(
                "preflight",
                "--chain",
                "sensitivity-sweep-parity",
                "--input",
                f"settlement_007_audit={tampered}",
                "--out",
                str(out),
            )
            self.assertEqual(proc.returncode, 1)
            receipt = json.loads(out.read_bytes())
            self.assertEqual(receipt["checks"]["identity_pins"], ep.CHECK_FAIL)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_FAIL)
            self.assertTrue(any("drifted from settlement-007 baseline" in e for e in receipt["errors"]))

    def test_sensitivity_sweep_leaves_handoffs_and_s007_untouched(self) -> None:
        handoffs_before = hashlib.sha256((ROOT / "handoffs.json").read_bytes()).hexdigest()
        s007_path = ROOT / "examples" / "settlement-007" / "multiday-recovery-and-16orbit-leo-audit.json"
        s007_before = hashlib.sha256(s007_path.read_bytes()).hexdigest()
        receipt = ep.evaluate("sensitivity-sweep-parity", ROOT)
        self.assertTrue(receipt["valid"])
        self.assertEqual(hashlib.sha256((ROOT / "handoffs.json").read_bytes()).hexdigest(), handoffs_before)
        self.assertEqual(hashlib.sha256(s007_path.read_bytes()).hexdigest(), s007_before)

    def test_safety_invariants_never_silently_pass_when_chain_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # sensitivity-sweep-parity: broken handoffs + tampered s007 safety flags -> safety FAIL
            bad_h = tmp_path / "bad-h.json"
            bad_h.write_text('{"schema": "synthetic-aerial-handoffs/1", "scenarios": []}', encoding="utf-8")
            bad_s007 = json.loads(
                (ROOT / "examples" / "settlement-007" / "multiday-recovery-and-16orbit-leo-audit.json").read_bytes()
            )
            bad_s007["controls_flight"] = True
            bad_s007["resolved_gates"] = ["BG-001"]
            bad_s007_p = tmp_path / "bad-s007.json"
            bad_s007_p.write_text(json.dumps(bad_s007), encoding="utf-8")
            rec_s = ep.evaluate(
                "sensitivity-sweep-parity",
                ROOT,
                {"handoffs": bad_h, "settlement_007_audit": bad_s007_p},
            )
            self.assertFalse(rec_s["valid"])
            self.assertEqual(rec_s["checks"]["chain_validator"], ep.CHECK_FAIL)
            self.assertEqual(rec_s["checks"]["safety_invariants"], ep.CHECK_FAIL)

            # sensitivity-sweep-parity: broken handoffs + intact s007 -> safety NOT_EVALUATED
            rec_s2 = ep.evaluate("sensitivity-sweep-parity", ROOT, {"handoffs": bad_h})
            self.assertEqual(rec_s2["checks"]["safety_invariants"], ep.CHECK_NOT_EVALUATED)

            # handoffs-audit: broken dependencies + tampered retrieval evidence_recorded=True -> safety FAIL
            bad_ret = json.loads((ROOT / "examples" / "multi-job-retrieval-handoffs.json").read_bytes())
            for h in bad_ret["scenarios"][0]["handoffs"]:
                h["evidence_recorded"] = True
            bad_ret_p = tmp_path / "bad-ret.json"
            bad_ret_p.write_text(json.dumps(bad_ret), encoding="utf-8")
            rec_h = ep.evaluate(
                "handoffs-audit",
                ROOT,
                {"handoffs_dependencies": bad_h, "multi_job_retrieval": bad_ret_p},
            )
            self.assertEqual(rec_h["checks"]["chain_validator"], ep.CHECK_FAIL)
            self.assertEqual(rec_h["checks"]["safety_invariants"], ep.CHECK_FAIL)

            # handoffs-audit: broken dependencies + intact retrieval -> safety NOT_EVALUATED
            rec_h2 = ep.evaluate("handoffs-audit", ROOT, {"handoffs_dependencies": bad_h})
            self.assertEqual(rec_h2["checks"]["safety_invariants"], ep.CHECK_NOT_EVALUATED)

    def test_bool_as_int_rejected_in_schema_and_sensitivity_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            schema = json.loads((ROOT / "handoffs.schema.json").read_bytes())
            schema["$defs"]["minute"]["minimum"] = False
            schema_p = tmp_path / "schema.json"
            schema_p.write_text(json.dumps(schema), encoding="utf-8")
            rec = ep.evaluate("handoffs-audit", ROOT, {"handoffs_schema": schema_p})
            self.assertFalse(rec["valid"])
            self.assertEqual(rec["checks"]["chain_validator"], ep.CHECK_FAIL)

            s007 = json.loads(
                (ROOT / "examples" / "settlement-007" / "multiday-recovery-and-16orbit-leo-audit.json").read_bytes()
            )
            s007["leo_16orbit_schedule_audit"]["leo_eclipse_collision_count"] = False
            s007_p = tmp_path / "s007.json"
            s007_p.write_text(json.dumps(s007), encoding="utf-8")
            rec2 = ep.evaluate("sensitivity-sweep-parity", ROOT, {"settlement_007_audit": s007_p})
            self.assertFalse(rec2["valid"])
            self.assertEqual(rec2["checks"]["chain_validator"], ep.CHECK_FAIL)

    def test_sensitivity_sweep_pins_strict_read_sha_against_toctou(self) -> None:
        sweep_mod = ep._load_repo_module("sensitivity_sweep.py")
        real_builder = sweep_mod.build_sensitivity_report
        captured: list[str | None] = []

        def spy_builder(path, *, expected_handoffs_sha256=None, **kwargs):
            captured.append(expected_handoffs_sha256)
            return real_builder(path, expected_handoffs_sha256=expected_handoffs_sha256, **kwargs)

        with mock.patch.object(sweep_mod, "build_sensitivity_report", side_effect=spy_builder):
            rec = ep.evaluate("sensitivity-sweep-parity", ROOT)
        self.assertTrue(rec["valid"])
        expected_sha = hashlib.sha256((ROOT / "handoffs.json").read_bytes()).hexdigest()
        self.assertEqual(captured, [expected_sha, expected_sha])

    def test_memory_and_recursion_errors_stay_contained_in_evaluate(self) -> None:
        with mock.patch.object(ep.copy, "deepcopy", side_effect=MemoryError("oom")):
            rec = ep.evaluate("sensitivity-sweep-parity", ROOT)
        self.assertFalse(rec["valid"])
        self.assertEqual(rec["checks"]["work_cap"], ep.CHECK_FAIL)

        audit_mod = ep._load_repo_module("audit.py")
        real_audit = audit_mod.audit_document

        def boom_as_of(doc, as_of=None):
            if as_of == 50:
                raise RecursionError("deep")
            return real_audit(doc, as_of=as_of)

        with mock.patch.object(audit_mod, "audit_document", side_effect=boom_as_of):
            rec2 = ep.evaluate("handoffs-audit", ROOT)
        self.assertFalse(rec2["valid"])
        self.assertEqual(rec2["checks"]["work_cap"], ep.CHECK_FAIL)

        # Generator hash MemoryError fails generator_hash cleanly
        real_read = ep.strict_inputs.read_regular_file

        def fail_generator(path, *, max_bytes, label):
            if label == "generator":
                raise MemoryError("oom")
            return real_read(path, max_bytes=max_bytes, label=label)

        with mock.patch.object(ep.strict_inputs, "read_regular_file", side_effect=fail_generator):
            rec3 = ep.evaluate("handoffs-audit", ROOT)
        self.assertFalse(rec3["valid"])
        self.assertEqual(rec3["checks"]["generator_hash"], ep.CHECK_FAIL)
        self.assertIsNone(rec3["generator"]["sha256"])


class ProvenanceManifestTests(unittest.TestCase):
    def _run_prov(self, root: Path) -> tuple[subprocess.CompletedProcess[str], dict | None]:
        out = root.parent / "prov-receipt.json"
        proc = _run(
            "preflight",
            "--chain",
            "provenance-manifest",
            "--repo-root",
            str(root),
            "--out",
            str(out),
        )
        receipt = json.loads(out.read_bytes()) if out.is_file() else None
        return proc, receipt

    def test_isolated_repo_copy_passes_with_anchored_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            proc, receipt = self._run_prov(root)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(receipt["valid"])
            self.assertFalse(receipt["repo_root"]["anchored"])
            self.assertEqual(receipt["provenance_file_count"], 24)
            self.assertEqual(receipt["embedded_digest_count"], 14)

    def test_drifted_provenance_size_and_sha_in_prose_and_table_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            prov = root / "examples" / "PROVENANCE.md"
            original = prov.read_text(encoding="utf-8")

            # Prose byte-size drift
            prov.write_text(original.replace("899 bytes", "900 bytes", 1), encoding="utf-8")
            proc, receipt = self._run_prov(root)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["identity_pins"], ep.CHECK_FAIL)
            self.assertEqual(receipt["provenance_file_failures"], 1)

            # Table SHA drift
            prov.write_text(
                original.replace(
                    "03122bf6e83c49f1d98fe61b181196f859a70617f59e6a5668a1f9b4c1a41fac",
                    "f" * 64,
                    1,
                ),
                encoding="utf-8",
            )
            proc2, receipt2 = self._run_prov(root)
            self.assertEqual(proc2.returncode, 1)
            self.assertEqual(receipt2["checks"]["identity_pins"], ep.CHECK_FAIL)
            self.assertEqual(receipt2["provenance_file_failures"], 1)

    def test_tampered_embedded_digest_with_matching_file_sha_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            host = root / "examples" / "gap-cluster-survey-evidence.json"
            old_bytes = host.read_bytes()
            old_sha = hashlib.sha256(old_bytes).hexdigest()
            obj = json.loads(old_bytes)
            obj["receipt_sha256"] = "a" * 64
            new_bytes = (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
            host.write_bytes(new_bytes)
            new_sha = hashlib.sha256(new_bytes).hexdigest()

            # Also update the host file's size/SHA and sibling coverage's evidence_sha256
            # in PROVENANCE.md so ONLY the embedded receipt_sha256 disagrees.
            prov = root / "examples" / "PROVENANCE.md"
            text = prov.read_text(encoding="utf-8")
            text = text.replace(f"({len(old_bytes)} bytes,", f"({len(new_bytes)} bytes,", 1)
            text = text.replace(f"- SHA-256: `{old_sha}`", f"- SHA-256: `{new_sha}`", 1)
            prov.write_text(text, encoding="utf-8")

            proc, receipt = self._run_prov(root)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertEqual(receipt["checks"]["identity_pins"], ep.CHECK_PASS)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_FAIL)
            self.assertGreaterEqual(receipt["embedded_digest_failures"], 1)
            self.assertTrue(
                any("gap-cluster-survey-evidence.json.receipt_sha256" in e for e in receipt["errors"])
            )

    def test_drifted_embedded_digest_line_in_provenance_md_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            prov = root / "examples" / "PROVENANCE.md"
            text = prov.read_text(encoding="utf-8")
            text = text.replace(
                "6be4cf94785f865b84f008bccf9c9bd20b970fb8af8fdb189c709c87b5a9e272",
                "b" * 64,
                1,
            )
            prov.write_text(text, encoding="utf-8")
            proc, receipt = self._run_prov(root)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["chain_validator"], ep.CHECK_FAIL)
            self.assertEqual(receipt["embedded_digest_failures"], 1)

    def test_symlinked_and_symlink_parent_referenced_files_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            target = root / "examples" / "survey-evidence.json"
            backup = Path(tmp) / "real-survey.json"
            shutil.copyfile(target, backup)
            target.unlink()
            os.symlink(backup, target)
            proc, receipt = self._run_prov(root)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["identity_pins"], ep.CHECK_FAIL)
            self.assertTrue(any("symlink" in e for e in receipt["errors"]))

        with tempfile.TemporaryDirectory() as tmp2:
            root2 = _isolated_root(tmp2)
            alloc_dir = root2 / "examples" / "settlement-003" / "allocation"
            moved = Path(tmp2) / "moved-alloc"
            shutil.move(str(alloc_dir), str(moved))
            os.symlink(moved, alloc_dir)
            proc2, receipt2 = self._run_prov(root2)
            self.assertEqual(proc2.returncode, 1)
            self.assertEqual(receipt2["checks"]["identity_pins"], ep.CHECK_FAIL)
            self.assertEqual(receipt2["checks"]["no_symlink_parent"], ep.CHECK_FAIL)

        with tempfile.TemporaryDirectory() as tmp3:
            root3 = _isolated_root(tmp3)
            (root3 / "examples" / "oce-humanoid-work-packages.json").unlink()
            proc3, receipt3 = self._run_prov(root3)
            self.assertEqual(proc3.returncode, 1)
            self.assertEqual(receipt3["checks"]["identity_pins"], ep.CHECK_FAIL)
            self.assertEqual(receipt3["checks"]["safety_invariants"], ep.CHECK_NOT_EVALUATED)
            self.assertEqual(receipt3["provenance_file_failures"], 1)

    def test_host_fixture_duplicate_key_and_4301_digits_fail_in_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            host = root / "examples" / "agriculture-yard-target.json"
            bad_bytes = b'{"synthetic": true, "synthetic": true}\n'
            host.write_bytes(bad_bytes)
            prov = root / "examples" / "PROVENANCE.md"
            text = prov.read_text(encoding="utf-8")
            text = text.replace("(642 bytes)", f"({len(bad_bytes)} bytes)", 1)
            text = text.replace(
                "c3bff86b683f883b976bb1c0162c052504aae85e3ce036b5e9ddc1384518cffc",
                hashlib.sha256(bad_bytes).hexdigest(),
                1,
            )
            prov.write_text(text, encoding="utf-8")
            proc, receipt = self._run_prov(root)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["duplicate_keys"], ep.CHECK_FAIL)

        with tempfile.TemporaryDirectory() as tmp2:
            root2 = _isolated_root(tmp2)
            host2 = root2 / "examples" / "agriculture-yard-target.json"
            bad_int = b'{"synthetic": true, "n": ' + b"9" * 4301 + b"}\n"
            host2.write_bytes(bad_int)
            prov2 = root2 / "examples" / "PROVENANCE.md"
            text2 = prov2.read_text(encoding="utf-8")
            text2 = text2.replace("(642 bytes)", f"({len(bad_int)} bytes)", 1)
            text2 = text2.replace(
                "c3bff86b683f883b976bb1c0162c052504aae85e3ce036b5e9ddc1384518cffc",
                hashlib.sha256(bad_int).hexdigest(),
                1,
            )
            prov2.write_text(text2, encoding="utf-8")
            proc2, receipt2 = self._run_prov(root2)
            self.assertEqual(proc2.returncode, 1)
            self.assertEqual(receipt2["checks"]["nonfinite_numbers"], ep.CHECK_FAIL)

    def test_malformed_provenance_markdown_cases_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            prov = root / "examples" / "PROVENANCE.md"
            original = prov.read_text(encoding="utf-8")

            # Conflicting inline vs File size
            prov.write_text(
                original.replace("- File size: 1127 bytes", "- File size: 999 bytes", 1),
                encoding="utf-8",
            )
            proc, receipt = self._run_prov(root)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(receipt["checks"]["schema"], ep.CHECK_FAIL)
            self.assertTrue(any("conflicting byte sizes" in e for e in receipt["errors"]))

            # Unparsed orphan 64-hex digest
            prov.write_text(original + "\nExtra note with digest `" + "c" * 64 + "`.\n", encoding="utf-8")
            proc2, receipt2 = self._run_prov(root)
            self.assertEqual(proc2.returncode, 1)
            self.assertEqual(receipt2["checks"]["schema"], ep.CHECK_FAIL)
            self.assertTrue(any("64-hex digest audit mismatch" in e for e in receipt2["errors"]))

            # Negative byte size
            prov.write_text(original.replace("(899 bytes,", "(-5 bytes,", 1), encoding="utf-8")
            proc3, receipt3 = self._run_prov(root)
            self.assertEqual(proc3.returncode, 1)
            self.assertEqual(receipt3["checks"]["schema"], ep.CHECK_FAIL)

            # Empty PROVENANCE.md must not silently pass JSON checks or safety
            prov.write_text("", encoding="utf-8")
            proc4, receipt4 = self._run_prov(root)
            self.assertEqual(proc4.returncode, 1)
            self.assertEqual(receipt4["checks"]["schema"], ep.CHECK_FAIL)
            self.assertEqual(receipt4["checks"]["duplicate_keys"], ep.CHECK_NOT_EVALUATED)
            self.assertEqual(receipt4["checks"]["safety_invariants"], ep.CHECK_NOT_EVALUATED)

            # Invalid UTF-8 PROVENANCE.md
            prov.write_bytes(b"\xff\xfe# broken\n")
            proc5, receipt5 = self._run_prov(root)
            self.assertEqual(proc5.returncode, 1)
            self.assertEqual(receipt5["checks"]["utf8"], ep.CHECK_FAIL)

            # Unsafe .. path in PROVENANCE.md table row
            prov.write_text(
                original.replace(
                    "`examples/settlement-003/allocation/allocation.json`",
                    "`examples/../handoffs.json`",
                    1,
                ),
                encoding="utf-8",
            )
            proc7, receipt7 = self._run_prov(root)
            self.assertEqual(proc7.returncode, 1)
            self.assertEqual(receipt7["checks"]["schema"], ep.CHECK_FAIL)
            self.assertEqual(receipt7["checks"]["identity_pins"], ep.CHECK_FAIL)

            # Duplicate file declaration in PROVENANCE.md
            dup_row = (
                "\n| `examples/settlement-003/allocation/allocation.json` | 292932 | "
                "`03122bf6e83c49f1d98fe61b181196f859a70617f59e6a5668a1f9b4c1a41fac` |\n"
            )
            prov.write_text(original + dup_row, encoding="utf-8")
            proc8, receipt8 = self._run_prov(root)
            self.assertEqual(proc8.returncode, 1)
            self.assertEqual(receipt8["checks"]["schema"], ep.CHECK_FAIL)
            self.assertTrue(any("duplicate file declaration" in e for e in receipt8["errors"]))

            # Symlinked PROVENANCE.md itself -> unsafe_io exit 2
            backup = Path(tmp) / "real-prov.md"
            backup.write_text(original, encoding="utf-8")
            prov.unlink()
            os.symlink(backup, prov)
            proc6, receipt6 = self._run_prov(root)
            self.assertEqual(proc6.returncode, 2)
            self.assertTrue(receipt6["unsafe_io"])
            self.assertEqual(receipt6["checks"]["strict_regular_file"], ep.CHECK_FAIL)

    def test_provenance_errors_are_bounded_to_twenty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            # Delete all 24 referenced files so errors exceed MAX_ERRORS (20)
            prov_path = root / "examples" / "PROVENANCE.md"
            entries, _ = ep.parse_provenance_markdown(prov_path.read_text(encoding="utf-8"))
            for entry in entries:
                (root / entry["path"]).unlink()
            proc, receipt = self._run_prov(root)
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(receipt["valid"])
            self.assertGreater(receipt["error_count"], ep.sp.MAX_ERRORS)
            self.assertEqual(len(receipt["errors"]), ep.sp.MAX_ERRORS)
            self.assertTrue(receipt["errors_truncated"])
            self.assertIn("more or truncated", proc.stderr)

    def test_adversarial_provenance_markdown_edge_cases_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            prov = root / "examples" / "PROVENANCE.md"
            original = prov.read_text(encoding="utf-8")

            cases = (
                (
                    "unicode_superscript_size",
                    original.replace("- File size: 856 bytes", "- File size: \u00b2 bytes", 1),
                    "positive ASCII integer",
                ),
                (
                    "5000_digit_table_size",
                    original.replace("| 292932 |", "| " + "9" * 5000 + " |", 1),
                    "5000 digits",
                ),
                (
                    "5000_digit_bullet_size",
                    original.replace("(899 bytes,", "(" + "9" * 5000 + " bytes,", 1),
                    "5000 digits",
                ),
                (
                    "unclosed_fence",
                    original + "\n```sh\necho unclosed\n",
                    "unclosed fenced code block",
                ),
                (
                    "dangling_sha_eof",
                    original + "\n- `examples/extra.json` (10 bytes):\n  - SHA-256:\n",
                    "dangling digest heading",
                ),
                (
                    "uppercase_hex_digest",
                    original.replace(
                        "b4b8119c8b09d721f995f27025eee2ca2bbf50a1204f0baa592670a067976c9c",
                        "B4B8119C8B09D721F995F27025EEE2CA2BBF50A1204F0BAA592670A067976C9C",
                        1,
                    ),
                    "malformed SHA-256",
                ),
                (
                    "unsupported_embedded_field",
                    original.replace(
                        "Embedded `receipt_sha256`:",
                        "Embedded `foo_sha256`:",
                        1,
                    ),
                    "unsupported embedded digest field",
                ),
                (
                    "duplicate_via_dot_slash",
                    original
                    + "\n| `./examples/settlement-003/allocation/allocation.json` | 292932 | "
                    "`03122bf6e83c49f1d98fe61b181196f859a70617f59e6a5668a1f9b4c1a41fac` |\n",
                    "unsafe or non-canonical provenance path",
                ),
                (
                    "backslash_path",
                    original.replace(
                        "| `examples/settlement-003/allocation/allocation.json` |",
                        "| `examples\\settlement-003/allocation/allocation.json` |",
                        1,
                    ),
                    "unsafe or non-canonical provenance path",
                ),
                (
                    "truncated_table_row",
                    original + "\n| `examples/bogus.json` | 100 | `" + "a" * 63 + "`\n",
                    "malformed provenance table row",
                ),
                (
                    "underscore_adjacent_orphan_hex",
                    original + "\nNote: digest_" + "d" * 64 + " leaked.\n",
                    "64-hex digest audit mismatch",
                ),
            )
            for name, mutated, expected_substr in cases:
                with self.subTest(case=name):
                    prov.write_text(mutated, encoding="utf-8")
                    rec = ep.evaluate("provenance-manifest", root)
                    self.assertFalse(rec["valid"])
                    self.assertEqual(rec["checks"]["schema"], ep.CHECK_FAIL)
                    self.assertTrue(
                        any(expected_substr in e for e in rec["errors"]),
                        f"{name}: expected {expected_substr!r} in {rec['errors']}",
                    )
                    if name == "uppercase_hex_digest":
                        self.assertEqual(rec["checks"]["identity_pins"], ep.CHECK_FAIL)
                        self.assertGreaterEqual(rec["provenance_file_failures"], 1)

    def test_oversized_non_settlement_and_embedded_fixtures_fail_byte_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            host = root / "examples" / "agriculture-yard-target.json"
            payload = (
                b'{"controls_robot": true, "lat": 1.0, "synthetic": false, "synthetic": false, "pad": "'
                + b"a" * (ep.strict_inputs.MAX_INPUT_BYTES + 100)
                + b'"}\n'
            )
            host.write_bytes(payload)
            prov = root / "examples" / "PROVENANCE.md"
            text = prov.read_text(encoding="utf-8")
            text = text.replace("(642 bytes)", f"({len(payload)} bytes)", 1)
            text = text.replace(
                "c3bff86b683f883b976bb1c0162c052504aae85e3ce036b5e9ddc1384518cffc",
                hashlib.sha256(payload).hexdigest(),
                1,
            )
            prov.write_text(text, encoding="utf-8")
            rec = ep.evaluate("provenance-manifest", root)
            self.assertFalse(rec["valid"])
            self.assertEqual(rec["checks"]["byte_cap"], ep.CHECK_FAIL)
            self.assertEqual(rec["checks"]["identity_pins"], ep.CHECK_FAIL)
            self.assertEqual(rec["checks"]["safety_invariants"], ep.CHECK_NOT_EVALUATED)

        with tempfile.TemporaryDirectory() as tmp2:
            root2 = _isolated_root(tmp2)
            host2 = root2 / "examples" / "survey-evidence.json"
            payload2 = (
                b'{"receipt_sha256": "6be4cf94785f865b84f008bccf9c9bd20b970fb8af8fdb189c709c87b5a9e272", '
                b'"trace_sha256": "be08325f83cfb019deeb311ed0ea3dbd7684b2dd2d6fd0dcbed61ddd43a73582", '
                b'"pad": "' + b"b" * (ep.strict_inputs.MAX_INPUT_BYTES + 100) + b'"}\n'
            )
            host2.write_bytes(payload2)
            prov2 = root2 / "examples" / "PROVENANCE.md"
            text2 = prov2.read_text(encoding="utf-8")
            text2 = text2.replace("- File size: 856 bytes", f"- File size: {len(payload2)} bytes", 1)
            text2 = text2.replace(
                "e75cb33acd935201ad55d92549a81b07e7c70f14111c198fe1cb1ad7e2efe973",
                hashlib.sha256(payload2).hexdigest(),
                1,
            )
            prov2.write_text(text2, encoding="utf-8")
            rec2 = ep.evaluate("provenance-manifest", root2)
            self.assertFalse(rec2["valid"])
            self.assertEqual(rec2["checks"]["byte_cap"], ep.CHECK_FAIL)
            self.assertEqual(rec2["checks"]["chain_validator"], ep.CHECK_FAIL)

    def test_sibling_evidence_sha256_disagreement_fails_when_coverage_and_doc_agree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _isolated_root(tmp)
            ev_path = root / "examples" / "gap-cluster-survey-evidence.json"
            old_bytes = ev_path.read_bytes()
            old_sha = hashlib.sha256(old_bytes).hexdigest()
            new_bytes = old_bytes + b"\n"
            new_sha = hashlib.sha256(new_bytes).hexdigest()
            ev_path.write_bytes(new_bytes)

            prov = root / "examples" / "PROVENANCE.md"
            text = prov.read_text(encoding="utf-8")
            text = text.replace(f"({len(old_bytes)} bytes,", f"({len(new_bytes)} bytes,", 1)
            text = text.replace(f"  - SHA-256: `{old_sha}`", f"  - SHA-256: `{new_sha}`", 1)
            prov.write_text(text, encoding="utf-8")

            rec = ep.evaluate("provenance-manifest", root)
            self.assertFalse(rec["valid"])
            self.assertEqual(rec["checks"]["identity_pins"], ep.CHECK_PASS)
            self.assertEqual(rec["checks"]["chain_validator"], ep.CHECK_FAIL)
            self.assertEqual(rec["embedded_digest_failures"], 1)
            self.assertTrue(any("disagrees with disk" in e for e in rec["errors"]))


class CheckGateTests(unittest.TestCase):
    def test_cross_version_python_version_difference_is_tolerated_with_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = _copy_receipts(tmp)
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch.object(ep.platform, "python_version", return_value="3.9.18"):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = ep.check_receipts(copied, ROOT)
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertEqual(
                len([l for l in stdout.getvalue().splitlines() if l.startswith("OK:")]), 5
            )
            self.assertEqual(
                len([l for l in stderr.getvalue().splitlines() if l.startswith("WARNING:")]), 5
            )
            self.assertNotIn("DRIFT:", stderr.getvalue())

    def test_malformed_python_version_tags_drift(self) -> None:
        for bad_tag in (None, "", "3.12", " 3.12.3", "3.12.3rc1", 312):
            with self.subTest(bad_tag=bad_tag):
                with tempfile.TemporaryDirectory() as tmp:
                    copied = _copy_receipts(tmp)
                    target = copied / "handoffs-audit.json"
                    data = json.loads(target.read_bytes())
                    data["python_version"] = bad_tag
                    target.write_bytes(ep.serialize_receipt(data))
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                        code = ep.check_receipts(copied, ROOT)
                    self.assertEqual(code, 1)
                    self.assertIn("DRIFT:", stderr.getvalue())
                    self.assertIn("python_version", stderr.getvalue())

    def test_formatting_only_drift_with_equal_python_version_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = _copy_receipts(tmp)
            target = copied / "handoffs-audit.json"
            data = json.loads(target.read_bytes())
            data["python_version"] = platform.python_version()
            target.write_bytes(json.dumps(data, sort_keys=True).encode("utf-8"))
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                code = ep.check_receipts(copied, ROOT)
            self.assertEqual(code, 1)
            self.assertIn("<serialization>", stderr.getvalue())

    def test_formatting_drift_with_differing_python_version_still_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = _copy_receipts(tmp)
            target = copied / "handoffs-audit.json"
            data = json.loads(target.read_bytes())
            data["python_version"] = (
                "3.9.18" if platform.python_version() != "3.9.18" else "3.11.18"
            )
            target.write_bytes(json.dumps(data, sort_keys=False).encode("utf-8"))
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                code = ep.check_receipts(copied, ROOT)
            self.assertEqual(code, 1)
            self.assertIn("DRIFT:", stderr.getvalue())
            self.assertIn("<serialization>", stderr.getvalue())

    def test_check_receipts_handles_evaluator_resource_exhaustion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = _copy_receipts(tmp)
            for exc_type in (MemoryError, RecursionError):
                with self.subTest(exc_type=exc_type.__name__):
                    stderr = io.StringIO()
                    with mock.patch.object(ep, "evaluate", side_effect=exc_type("exhausted")):
                        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                            code = ep.check_receipts(copied, ROOT)
                    self.assertEqual(code, 2)
                    self.assertIn("CHECK_ERROR:", stderr.getvalue())
                    self.assertIn(exc_type.__name__, stderr.getvalue())

    def test_symlink_duplicate_key_and_missing_receipt_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = _copy_receipts(tmp)
            target = copied / "handoffs-audit.json"
            real = Path(tmp) / "real.json"
            shutil.copyfile(target, real)
            target.unlink()
            os.symlink(real, target)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                code = ep.check_receipts(copied, ROOT)
            self.assertEqual(code, 2)
            self.assertIn("CHECK_ERROR:", stderr.getvalue())

            target.unlink()
            target.write_bytes(b'{"a": 1, "a": 2}\n')
            stderr2 = io.StringIO()
            with contextlib.redirect_stderr(stderr2), contextlib.redirect_stdout(io.StringIO()):
                code2 = ep.check_receipts(copied, ROOT)
            self.assertEqual(code2, 2)
            self.assertIn("CHECK_ERROR:", stderr2.getvalue())

            target.unlink()
            stderr3 = io.StringIO()
            with contextlib.redirect_stderr(stderr3), contextlib.redirect_stdout(io.StringIO()):
                code3 = ep.check_receipts(copied, ROOT)
            self.assertEqual(code3, 2)
            self.assertIn("CHECK_ERROR:", stderr3.getvalue())

    def test_valid_false_byte_identical_receipt_reports_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = _copy_receipts(tmp)
            fake_invalid = ep.evaluate("handoffs-audit", ROOT)
            fake_invalid["valid"] = False
            fake_invalid["checks"]["schema"] = ep.CHECK_FAIL
            fake_invalid["error_count"] = 1
            fake_invalid["errors"] = ["synthetic invalid baseline"]
            (copied / "handoffs-audit.json").write_bytes(ep.serialize_receipt(fake_invalid))

            real_evaluate = ep.evaluate

            def fake_eval(chain: str, repo_root: Path, overrides=None) -> dict:
                if chain == "handoffs-audit":
                    return fake_invalid
                return real_evaluate(chain, repo_root, overrides)

            stderr = io.StringIO()
            with mock.patch.object(ep, "evaluate", side_effect=fake_eval):
                with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                    code = ep.check_receipts(copied, ROOT)
            self.assertEqual(code, 1)
            self.assertIn("INVALID:", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()

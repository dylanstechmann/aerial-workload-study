from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import artifact_bundle_verify
import cli_hygiene
import safe_outputs
from tests import _node_harness

try:
    import artifact_bundle_export as abe
except ImportError:
    abe = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parent.parent


def _assert_float_free(case: unittest.TestCase, obj: object, path: str = "$") -> None:
    stack: list[tuple[str, object]] = [(path, obj)]
    while stack:
        cur_path, cur = stack.pop()
        case.assertNotIsInstance(cur, float, f"unexpected float at {cur_path}: {cur!r}")
        if isinstance(cur, dict):
            for k, v in cur.items():
                stack.append((f"{cur_path}.{k}", v))
        elif isinstance(cur, list):
            for idx, v in enumerate(cur):
                stack.append((f"{cur_path}[{idx}]", v))


def _extract_explorer_engine_js(html: str) -> str:
    return _node_harness.extract_audit_engine_js(html)


def _copy_isolated_repo(dst_root: Path) -> Path:
    iso = dst_root / "isolated-repo"
    iso.mkdir(parents=True, exist_ok=True)
    needed_rel = [rel for rel, _, _ in artifact_bundle_verify.PINNED_CHECK_FILES] + [
        "queue_lifecycle.py",
        "review_triage.py",
        "staffing_envelope.py",
        "artifact_bundle_verify.py",
        "artifact_bundle_export.py",
    ]
    for rel in needed_rel:
        src = ROOT / rel
        if not src.exists():
            continue
        target = iso / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    return iso


class ArtifactBundleExportTests(unittest.TestCase):
    def setUp(self) -> None:
        if abe is None:
            self.fail("artifact_bundle_export module is not implemented yet")

    def test_full_6_report_export_with_include_handoffs_and_self_verify(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            out_dir = tmp / "full-bundle"
            receipt_out = tmp / "export-receipt.json"
            dep_path = ROOT / "handoffs-with-dependencies.json"
            base_path = ROOT / "handoffs.json"
            dep_sha = hashlib.sha256(dep_path.read_bytes()).hexdigest()
            base_sha = hashlib.sha256(base_path.read_bytes()).hexdigest()

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "export",
                    str(dep_path),
                    "--out-dir",
                    str(out_dir),
                    "--baseline",
                    str(base_path),
                    "--expect-handoffs-sha256",
                    dep_sha,
                    "--expect-baseline-sha256",
                    base_sha,
                    "--as-of",
                    "55",
                    "--compare-from",
                    "46",
                    "--shift",
                    "shift-01=55:75",
                    "--triage-policy",
                    "root_cause_first",
                    "--triage-review-minutes",
                    "10",
                    "--envelope-shift-starts",
                    "55",
                    "--envelope-shift-durations",
                    "20,30",
                    "--envelope-review-minutes",
                    "10",
                    "--envelope-sla-max-wait",
                    "20",
                    "--decision-job",
                    "bw-016-restoration-photos",
                    "--decision",
                    "acknowledged_in_simulation",
                    "--decision-as-of",
                    "55",
                    "--include-handoffs",
                    "--receipt-out",
                    str(receipt_out),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            self.assertTrue(receipt_out.is_file())
            self.assertEqual(proc.stdout.encode("utf-8"), receipt_out.read_bytes())

            receipt = json.loads(proc.stdout)
            self.assertEqual(receipt["schema"], abe.SCHEMA_EXPORT)
            self.assertEqual(receipt["authorizes"], [])
            self.assertEqual(receipt["bg_gates_status"], "BG-001..015 UNRESOLVED")
            for flag, expected in cli_hygiene.FAIL_CLOSED_FLAGS.items():
                self.assertIs(receipt[flag], expected, flag)
            _assert_float_free(self, receipt)
            self.assertIsNone(cli_hygiene.find_host_path_leak(proc.stdout))
            self.assertEqual(cli_hygiene.find_forbidden_privacy_keys(receipt), [])
            self.assertIs(receipt["self_verification"]["valid"], True)
            self.assertEqual(
                receipt["self_verification"]["checks"]["deterministic_replay"], "pass"
            )
            self.assertEqual(
                receipt["self_verification"]["checks"]["generator_provenance"], "pass"
            )

            expected_files = {
                "01-strict-audit.json",
                "02-queue-lifecycle.json",
                "03-review-decision.json",
                "04-review-triage.json",
                "05-lifecycle-comparison.json",
                "06-staffing-envelope.json",
                "handoffs-with-dependencies.json",
                "handoffs.json",
            }
            actual_files = {p.name for p in out_dir.iterdir()}
            self.assertEqual(actual_files, expected_files)
            # Export receipt must NEVER be written inside --out-dir.
            for p in out_dir.iterdir():
                doc = json.loads(p.read_text(encoding="utf-8"))
                self.assertNotEqual(doc.get("schema"), abe.SCHEMA_EXPORT)

            # Independently verify exported reports via unmodified artifact_bundle_verify.py CLI.
            report_files = [
                str(out_dir / name)
                for name in (
                    "01-strict-audit.json",
                    "02-queue-lifecycle.json",
                    "03-review-decision.json",
                    "04-review-triage.json",
                    "05-lifecycle-comparison.json",
                    "06-staffing-envelope.json",
                )
            ]
            vproc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_verify.py",
                    "verify",
                    *report_files,
                    "--handoffs",
                    str(out_dir / "handoffs-with-dependencies.json"),
                    "--baseline",
                    str(out_dir / "handoffs.json"),
                    "--candidate",
                    str(out_dir / "handoffs-with-dependencies.json"),
                    "--replay",
                    "--check-generator-sha256",
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(vproc.returncode, 0, vproc.stderr)
            vrep = json.loads(vproc.stdout)
            self.assertIs(vrep["valid"], True, vrep["errors"])
            self.assertEqual(vrep["summary"]["verified_artifact_count"], 6)
            self.assertEqual(vrep["summary"]["replayed_artifact_count"], 6)

    def test_default_4_report_export_and_default_decision_as_of(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            out_dir = tmp / "default-bundle"
            delayed = ROOT / "handoffs-with-delayed-evidence.json"

            receipt = abe.export_bundle(handoffs_path=delayed, out_dir=out_dir)
            self.assertEqual(receipt["schema"], abe.SCHEMA_EXPORT)
            self.assertIs(receipt["self_verification"]["valid"], True)
            self.assertEqual(
                {p.name for p in out_dir.iterdir()},
                {
                    "01-strict-audit.json",
                    "02-queue-lifecycle.json",
                    "04-review-triage.json",
                    "06-staffing-envelope.json",
                },
            )
            _assert_float_free(self, receipt)

            # Decision without explicit decision_as_of defaults cleanly to doc_steady,
            # and dict-form shifts (matching the public API signature) work cleanly.
            out_dec = tmp / "decision-default-as-of"
            rec_dec = abe.export_bundle(
                handoffs_path=ROOT / "handoffs-with-dependencies.json",
                out_dir=out_dec,
                shifts=[{"label": "custom-1", "start_minute": 55, "end_minute": 75}],
                decision_job_id="bw-016-restoration-photos",
                decision="deferred",
            )
            self.assertIs(rec_dec["self_verification"]["valid"], True)
            dec_doc = json.loads((out_dec / "03-review-decision.json").read_text(encoding="utf-8"))
            self.assertEqual(dec_doc["as_of_minute"], 55)
            self.assertEqual(dec_doc["decision"], "deferred")
            self.assertEqual(rec_dec["options"]["triage_shifts"][0]["label"], "custom-1")

    def test_near_max_minute_defaults_clamp_safely_within_audit_max_minute(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            late_log = tmp / "late-handoffs.json"
            late_doc = {
                "schema": "synthetic-aerial-handoffs/1",
                "scenarios": [
                    {
                        "id": "late-day",
                        "jobs": [
                            {"id": "job-late", "ready_minute": 10050, "due_minute": 10065},
                        ],
                        "handoffs": [
                            {
                                "job_id": "job-late",
                                "completed_minute": 10070,
                                "evidence_recorded": True,
                                "evidence_minute": 10075,
                            }
                        ],
                    }
                ],
            }
            late_log.write_bytes(cli_hygiene.canonical_json_bytes(late_doc))
            out_dir = tmp / "late-out"
            receipt = abe.export_bundle(handoffs_path=late_log, out_dir=out_dir)
            self.assertIs(receipt["self_verification"]["valid"], True)
            self.assertEqual(
                receipt["self_verification"]["checks"]["deterministic_replay"], "pass"
            )

    def test_include_handoffs_disambiguates_same_basename_same_content_and_reserved_names(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dir_a = tmp / "dir-a"
            dir_b = tmp / "dir-b"
            dir_c = tmp / "dir-c"
            dir_a.mkdir()
            dir_b.mkdir()
            dir_c.mkdir()

            base_copy = dir_a / "handoffs.json"
            cand_copy = dir_b / "handoffs.json"
            same_copy = dir_c / "handoffs.json"
            base_bytes = (ROOT / "handoffs.json").read_bytes()
            cand_bytes = (ROOT / "handoffs-with-dependencies.json").read_bytes()
            base_copy.write_bytes(base_bytes)
            cand_copy.write_bytes(cand_bytes)
            same_copy.write_bytes(cand_bytes)

            # 1. Different content, same basename -> handoffs.json + baseline-handoffs.json
            out_same_name = tmp / "out-same-name"
            rec1 = abe.export_bundle(
                handoffs_path=cand_copy,
                baseline_path=base_copy,
                out_dir=out_same_name,
                include_handoffs=True,
            )
            self.assertIs(rec1["self_verification"]["valid"], True)
            self.assertIn("handoffs.json", {p.name for p in out_same_name.iterdir()})
            self.assertIn("baseline-handoffs.json", {p.name for p in out_same_name.iterdir()})
            self.assertEqual((out_same_name / "handoffs.json").read_bytes(), cand_bytes)
            self.assertEqual((out_same_name / "baseline-handoffs.json").read_bytes(), base_bytes)

            # 2. Identical content -> single handoffs copy so Explorer v6 has no duplicate match
            out_same_bytes = tmp / "out-same-bytes"
            rec2 = abe.export_bundle(
                handoffs_path=cand_copy,
                baseline_path=same_copy,
                out_dir=out_same_bytes,
                include_handoffs=True,
            )
            self.assertIs(rec2["self_verification"]["valid"], True)
            handoff_copies = [
                p.name
                for p in out_same_bytes.iterdir()
                if p.name not in abe.RESERVED_REPORT_FILENAMES
            ]
            self.assertEqual(handoff_copies, ["handoffs.json"])

            # 3. Input filename colliding with reserved 01-strict-audit.json -> disambiguated cleanly
            colliding = dir_a / "01-strict-audit.json"
            colliding.write_bytes(cand_bytes)
            out_collide = tmp / "out-collide"
            rec3 = abe.export_bundle(
                handoffs_path=colliding,
                out_dir=out_collide,
                include_handoffs=True,
            )
            self.assertIs(rec3["self_verification"]["valid"], True)
            self.assertTrue((out_collide / "01-strict-audit.json").is_file())
            self.assertTrue((out_collide / "handoffs-01-strict-audit.json").is_file())
            self.assertEqual(
                (out_collide / "handoffs-01-strict-audit.json").read_bytes(), cand_bytes
            )
            self.assertEqual(
                json.loads((out_collide / "01-strict-audit.json").read_text(encoding="utf-8"))[
                    "schema"
                ],
                artifact_bundle_verify.SCHEMA_STRICT_AUDIT,
            )

    def test_byte_exact_determinism_across_two_out_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            out1 = tmp / "det-1"
            out2 = tmp / "det-2"
            kwargs = dict(
                handoffs_path=ROOT / "handoffs-with-dependencies.json",
                baseline_path=ROOT / "handoffs.json",
                as_of=55,
                compare_from=46,
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
                include_handoffs=True,
            )
            rec1 = abe.export_bundle(out_dir=out1, **kwargs)
            rec2 = abe.export_bundle(out_dir=out2, **kwargs)

            names1 = sorted(p.name for p in out1.iterdir())
            names2 = sorted(p.name for p in out2.iterdir())
            self.assertEqual(names1, names2)
            for name in names1:
                self.assertEqual((out1 / name).read_bytes(), (out2 / name).read_bytes(), name)
            self.assertEqual(
                cli_hygiene.canonical_json_bytes(rec1),
                cli_hygiene.canonical_json_bytes(rec2),
            )

    def test_unsafe_out_dir_and_receipt_out_fail_closed_before_reading_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dep = ROOT / "handoffs-with-dependencies.json"
            missing_input = tmp / "does-not-exist-input.json"

            # 1. Non-empty --out-dir rejected before reading inputs (exit 2).
            non_empty = tmp / "non-empty"
            non_empty.mkdir()
            keep = non_empty / "keep.txt"
            keep.write_text("preserve", encoding="utf-8")
            p_ne = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "export",
                    str(missing_input),
                    "--out-dir",
                    str(non_empty),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ne.returncode, 2)
            self.assertIn("empty", p_ne.stderr.lower())
            self.assertEqual(keep.read_text(encoding="utf-8"), "preserve")

            # 2. Symlinked --out-dir rejected (exit 2).
            real_empty = tmp / "real-empty"
            real_empty.mkdir()
            sym_out = tmp / "sym-out"
            os.symlink(real_empty, sym_out)
            p_sym = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "export",
                    str(dep),
                    "--out-dir",
                    str(sym_out),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_sym.returncode, 2)
            self.assertEqual(list(real_empty.iterdir()), [])

            # 3. Symlinked parent rejected even with --create-parents (exit 2).
            p_sp = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "export",
                    str(dep),
                    "--out-dir",
                    str(sym_out / "nested"),
                    "--create-parents",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_sp.returncode, 2)
            self.assertEqual(list(real_empty.iterdir()), [])

            # 4. --receipt-out inside existing empty --out-dir rejected before touching disk.
            empty_out = tmp / "empty-out"
            empty_out.mkdir()
            p_inside = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "export",
                    str(dep),
                    "--out-dir",
                    str(empty_out),
                    "--receipt-out",
                    str(empty_out / "receipt.json"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_inside.returncode, 2)
            self.assertIn("outside", p_inside.stderr.lower())
            self.assertEqual(list(empty_out.iterdir()), [])

            # 5. --out-dir nested inside --receipt-out with --create-parents rejected pre-flight.
            p_nested_under = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "export",
                    str(dep),
                    "--out-dir",
                    str(tmp / "clash" / "sub"),
                    "--create-parents",
                    "--receipt-out",
                    str(tmp / "clash"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_nested_under.returncode, 2)
            self.assertFalse((tmp / "clash").exists())

            # 6. Missing parent fails without --create-parents, succeeds with --create-parents.
            nested = tmp / "new-parent" / "bundle"
            p_no_cp = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "export",
                    str(dep),
                    "--out-dir",
                    str(nested),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_no_cp.returncode, 2)
            self.assertFalse((tmp / "new-parent").exists())

            p_cp = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "export",
                    str(dep),
                    "--out-dir",
                    str(nested),
                    "--create-parents",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_cp.returncode, 0, p_cp.stderr)
            self.assertTrue((nested / "01-strict-audit.json").is_file())

    def test_fail_closed_cli_pairings_toctou_self_verify_redaction_and_byte_caps(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dep = ROOT / "handoffs-with-dependencies.json"

            # 1. Invalid decision/compare/baseline flag pairings -> exit 2, out_dir untouched.
            bad_cases = [
                ("orphan-decision-job", ["--decision-job", "bw-016-restoration-photos"]),
                ("orphan-decision", ["--decision", "deferred"]),
                ("orphan-decision-as-of", ["--decision-as-of", "55"]),
                ("compare-without-as-of", ["--compare-from", "46"]),
                ("compare-after-as-of", ["--as-of", "40", "--compare-from", "46"]),
                ("baseline-sha-without-baseline", ["--expect-baseline-sha256", "0" * 64]),
                ("bad-handoffs-sha-hex", ["--expect-handoffs-sha256", "not-a-sha"]),
            ]
            for tag, extra in bad_cases:
                with self.subTest(case=tag):
                    out_case = tmp / f"bad-{tag}"
                    proc = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            "artifact_bundle_export.py",
                            "export",
                            str(dep),
                            "--out-dir",
                            str(out_case),
                            *extra,
                        ],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertFalse(out_case.exists())

            # 2. Wrong valid 64-hex --expect-handoffs-sha256 -> exit 1, out_dir not created.
            out_bad_sha = tmp / "bad-sha"
            p_sha = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "export",
                    str(dep),
                    "--out-dir",
                    str(out_bad_sha),
                    "--expect-handoffs-sha256",
                    "0" * 64,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_sha.returncode, 1)
            self.assertFalse(out_bad_sha.exists())

            # 3. TOCTOU: run_strict_audit_file MUST receive expected_sha256 == handoffs_sha.
            expected_dep_sha = hashlib.sha256(dep.read_bytes()).hexdigest()
            seen_expected_sha: list[str | None] = []
            real_run_sa = abe.queue_lifecycle.run_strict_audit_file

            def spy_run_sa(path, *, as_of=None, compare_from=None, expected_sha256=None):
                seen_expected_sha.append(expected_sha256)
                return real_run_sa(
                    path,
                    as_of=as_of,
                    compare_from=compare_from,
                    expected_sha256=expected_sha256,
                )

            out_spy = tmp / "spy-toctou"
            with mock.patch(
                "artifact_bundle_export.queue_lifecycle.run_strict_audit_file",
                side_effect=spy_run_sa,
            ):
                abe.export_bundle(handoffs_path=dep, out_dir=out_spy)
            self.assertEqual(seen_expected_sha, [expected_dep_sha])

            # 4. Failed self-verification fails closed (exit 1) and leaves no unverified files.
            out_fail_ver = tmp / "fail-ver"
            receipt_fail_ver = tmp / "fail-ver-receipt.json"
            fake_bad_verify = {
                "valid": False,
                "unsafe_io": False,
                "checks": {k: "fail" for k in artifact_bundle_verify.VERIFY_CHECK_KEYS},
                "error_count": 1,
                "errors": ["simulated replay mismatch"],
                "summary": {
                    "artifact_count": 4,
                    "verified_artifact_count": 0,
                    "replayed_artifact_count": 0,
                },
                "lineage": {},
                "generator": {"name": "artifact_bundle_verify.py", "sha256": "0" * 64, "version": "1"},
            }
            err_buf = io.StringIO()
            with mock.patch(
                "artifact_bundle_export.artifact_bundle_verify.verify_bundle",
                return_value=fake_bad_verify,
            ), mock.patch("sys.stderr", err_buf):
                rc = abe.main(
                    [
                        "export",
                        str(dep),
                        "--out-dir",
                        str(out_fail_ver),
                        "--receipt-out",
                        str(receipt_fail_ver),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("VALIDATION_ERROR", err_buf.getvalue())
            self.assertFalse(out_fail_ver.exists())
            self.assertFalse(receipt_fail_ver.exists())

            # 5. Host-path redaction via _RedactingArgumentParser & stderr errors.
            fake_home = "/" + "home/alice/secret/handoffs.json"
            fake_ws_flag = "--bogus-flag-with-" + "/" + "workspace/secret"
            p_redact = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "export",
                    fake_home,
                    "--out-dir",
                    str(tmp / "redact-out"),
                    fake_ws_flag,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_redact.returncode, 2)
            self.assertIsNone(cli_hygiene.find_host_path_leak(p_redact.stderr))

            # 6. Output byte limits enforced on BOTH stdout and --receipt-out (and check --json).
            out_cap = tmp / "cap-out"
            rcpt_cap = tmp / "cap-receipt.json"
            out_buf = io.StringIO()
            err_buf2 = io.StringIO()
            with mock.patch("artifact_bundle_export.MAX_EXPORT_RECEIPT_BYTES", 16), mock.patch(
                "sys.stdout", out_buf
            ), mock.patch("sys.stderr", err_buf2):
                rc_cap = abe.main(
                    [
                        "export",
                        str(dep),
                        "--out-dir",
                        str(out_cap),
                        "--receipt-out",
                        str(rcpt_cap),
                        "--json",
                    ]
                )
            self.assertEqual(rc_cap, 2)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertFalse(rcpt_cap.exists())
            self.assertFalse(out_cap.exists())
            self.assertIn("REPORT_WRITE_FAILED", err_buf2.getvalue())

            out_bundle_cap = tmp / "bundle-cap-out"
            with mock.patch("artifact_bundle_export.MAX_BUNDLE_BYTES", 100):
                with self.assertRaises(abe.OutputLimitError):
                    abe.export_bundle(handoffs_path=dep, out_dir=out_bundle_cap)
            self.assertFalse(out_bundle_cap.exists())

            chk_out_buf = io.StringIO()
            chk_err_buf = io.StringIO()
            with mock.patch("artifact_bundle_export.MAX_CHECK_OUTPUT_BYTES", 16), mock.patch(
                "sys.stdout", chk_out_buf
            ), mock.patch("sys.stderr", chk_err_buf):
                rc_chk = abe.main(["check", "--json"])
            self.assertEqual(rc_chk, 2)
            self.assertEqual(chk_out_buf.getvalue(), "")
            self.assertIn("REPORT_WRITE_FAILED", chk_err_buf.getvalue())

    def test_evaluate_check_passes_deterministically_and_fails_on_isolated_pin_tamper(self) -> None:
        rep1 = abe.evaluate_check(ROOT)
        rep2 = abe.evaluate_check(ROOT)
        self.assertIs(rep1["valid"], True, rep1["errors"])
        self.assertIs(rep1["unsafe_io"], False)
        self.assertEqual(rep1["schema"], abe.SCHEMA_CHECK)
        self.assertEqual(rep1["checks"], {k: abe.CHECK_PASS for k in abe.SELF_CHECK_KEYS})
        self.assertEqual(rep1["authorizes"], [])
        self.assertEqual(rep1["bg_gates_status"], "BG-001..015 UNRESOLVED")
        for flag, expected in cli_hygiene.FAIL_CLOSED_FLAGS.items():
            self.assertIs(rep1[flag], expected, flag)
        self.assertEqual(
            cli_hygiene.canonical_json_bytes(rep1),
            cli_hygiene.canonical_json_bytes(rep2),
        )
        _assert_float_free(self, rep1)
        serialized = cli_hygiene.canonical_json_bytes(rep1).decode("utf-8")
        self.assertIsNone(cli_hygiene.find_host_path_leak(serialized))
        self.assertEqual(cli_hygiene.find_forbidden_privacy_keys(rep1), [])

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            # CLI check --out atomic overwrite.
            chk_out = tmp / "check-report.json"
            chk_out.write_text('{"old": true}\n', encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "check",
                    "--json",
                    "--out",
                    str(chk_out),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.encode("utf-8"), chk_out.read_bytes())

            # Clean isolated repo passes with anchored=False; tampered pin fails closed.
            iso = _copy_isolated_repo(tmp)
            clean_iso = abe.evaluate_check(iso)
            self.assertIs(clean_iso["valid"], True, clean_iso["errors"])
            self.assertIs(clean_iso["repo_root"]["anchored"], False)

            (iso / "handoffs.json").write_text("{}\n", encoding="utf-8")
            tampered = abe.evaluate_check(iso)
            self.assertIs(tampered["valid"], False)
            self.assertEqual(tampered["checks"]["pinned_inputs"], abe.CHECK_FAIL)
            _assert_float_free(self, tampered)
            t_json = cli_hygiene.canonical_json_bytes(tampered).decode("utf-8")
            self.assertNotIn(str(iso), t_json)
            self.assertIsNone(cli_hygiene.find_host_path_leak(t_json))

    @unittest.skipUnless(
        shutil.which("node"), "node not available for Explorer v6 drop-in compatibility test"
    )
    def test_explorer_v6_nodejs_drop_in_compatibility(self) -> None:
        html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        engine_js = _extract_explorer_engine_js(html)

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()

            # Bundle 1: analytical-only 4-report bundle (no --include-handoffs).
            b1_dir = tmp / "b1-analytical-only"
            abe.export_bundle(
                handoffs_path=ROOT / "handoffs-with-delayed-evidence.json",
                out_dir=b1_dir,
            )

            # Bundle 2: full 6-report + --include-handoffs with baseline + decision.
            b2_dir = tmp / "b2-full-with-handoffs"
            abe.export_bundle(
                handoffs_path=ROOT / "handoffs-with-dependencies.json",
                baseline_path=ROOT / "handoffs.json",
                out_dir=b2_dir,
                as_of=55,
                compare_from=46,
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
                include_handoffs=True,
            )

            # Bundle 3: same-basename baseline/candidate with different contents + --include-handoffs.
            d_base = tmp / "same-a"
            d_cand = tmp / "same-b"
            d_base.mkdir()
            d_cand.mkdir()
            (d_base / "handoffs.json").write_bytes((ROOT / "handoffs.json").read_bytes())
            (d_cand / "handoffs.json").write_bytes(
                (ROOT / "handoffs-with-dependencies.json").read_bytes()
            )
            b3_dir = tmp / "b3-same-basename"
            abe.export_bundle(
                handoffs_path=d_cand / "handoffs.json",
                baseline_path=d_base / "handoffs.json",
                include_handoffs=True,
                out_dir=b3_dir,
            )

            # Bundle 4: identical baseline/candidate + --include-handoffs (must not duplicate).
            d_dup = tmp / "same-c"
            d_dup.mkdir()
            (d_dup / "handoffs.json").write_bytes(
                (ROOT / "handoffs-with-dependencies.json").read_bytes()
            )
            b4_dir = tmp / "b4-identical-baseline"
            abe.export_bundle(
                handoffs_path=d_cand / "handoffs.json",
                baseline_path=d_dup / "handoffs.json",
                include_handoffs=True,
                out_dir=b4_dir,
            )

            payload_cases = []
            for label, bdir in (
                ("analytical-only", b1_dir),
                ("full-with-handoffs", b2_dir),
                ("same-basename-with-handoffs", b3_dir),
                ("identical-baseline-with-handoffs", b4_dir),
            ):
                files = [
                    {
                        "name": p.name,
                        "b64": base64.b64encode(p.read_bytes()).decode("ascii"),
                    }
                    for p in sorted(bdir.iterdir(), key=lambda x: x.name)
                ]
                payload_cases.append({"label": label, "files": files})

            # Mirror Explorer v6 Section 10's exact multi-file drop classification + verifyReportBundle().
            js_harness = (
                engine_js
                + "\nconst cases = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
                + "const out = cases.map(c => {\n"
                + "  const entries = c.files.map(f => ({ name: f.name, bytes: Uint8Array.from(Buffer.from(f.b64, 'base64')) }));\n"
                + "  const reportItems = [], handoffValid = [], handoffErrors = [];\n"
                + "  for (const e of entries) {\n"
                + "    let parsed = null, floatMarkers = null;\n"
                + "    try {\n"
                + "      const resP = parseStrictJsonBytes(e.bytes, REPORT_MAX_ARTIFACT_BYTES);\n"
                + "      parsed = resP.value; floatMarkers = resP.floatMarkers;\n"
                + "    } catch (err) { parsed = null; }\n"
                + "    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && parsed.schema === AUDIT_SCHEMA_ID) {\n"
                + "      try {\n"
                + "        if (e.bytes.byteLength > AUDIT_MAX_LOG_BYTES) throw new Error('too large');\n"
                + "        validateDocument(parsed, floatMarkers);\n"
                + "        handoffValid.push({ name: e.name, byteLen: e.bytes.byteLength, sha256: sha256Hex(e.bytes) });\n"
                + "      } catch (err) { handoffErrors.push(e.name + ': ' + String(err.message || err)); }\n"
                + "    } else {\n"
                + "      reportItems.push({ name: e.name, bytes: e.bytes, parsed });\n"
                + "    }\n"
                + "  }\n"
                + "  const singleShas = new Set(), baseShas = new Set(), candShas = new Set();\n"
                + "  let hasCompare = false;\n"
                + "  for (const ri of reportItems) {\n"
                + "    const p = ri.parsed;\n"
                + "    if (!p || typeof p !== 'object' || Array.isArray(p)) continue;\n"
                + "    if (p.schema === 'synthetic-aerial-lifecycle-comparison/1') {\n"
                + "      hasCompare = true;\n"
                + "      if (p.baseline && typeof p.baseline.sha256 === 'string') baseShas.add(p.baseline.sha256);\n"
                + "      if (p.candidate && typeof p.candidate.sha256 === 'string') candShas.add(p.candidate.sha256);\n"
                + "    } else if (p.schema === 'synthetic-aerial-review-decision/1' && typeof p.queue_sha256 === 'string') {\n"
                + "      singleShas.add(p.queue_sha256);\n"
                + "    } else if (p.input && typeof p.input.sha256 === 'string') {\n"
                + "      singleShas.add(p.input.sha256);\n"
                + "    }\n"
                + "  }\n"
                + "  const opts = {};\n"
                + "  if (handoffValid.length === 1) {\n"
                + "    opts.handoffsSha256 = handoffValid[0].sha256; opts.handoffsBytes = handoffValid[0].byteLen;\n"
                + "  } else if (handoffValid.length > 1) {\n"
                + "    if (!hasCompare) { handoffErrors.push('extra handoffs without compare'); opts.handoffsFailed = true; }\n"
                + "    else {\n"
                + "      const pm = handoffValid.filter(h => singleShas.has(h.sha256));\n"
                + "      const bm = handoffValid.filter(h => baseShas.has(h.sha256));\n"
                + "      const cm = handoffValid.filter(h => candShas.has(h.sha256));\n"
                + "      if (pm.length === 1) { opts.handoffsSha256 = pm[0].sha256; opts.handoffsBytes = pm[0].byteLen; } else { handoffErrors.push('primary mismatch'); opts.handoffsFailed = true; }\n"
                + "      if (bm.length === 1) { opts.baselineSha256 = bm[0].sha256; opts.baselineBytes = bm[0].byteLen; } else { handoffErrors.push('baseline mismatch'); opts.baselineFailed = true; }\n"
                + "      if (cm.length === 1) { opts.candidateSha256 = cm[0].sha256; opts.candidateBytes = cm[0].byteLen; } else { handoffErrors.push('candidate mismatch'); opts.candidateFailed = true; }\n"
                + "    }\n"
                + "  }\n"
                + "  const res = verifyReportBundle(reportItems.map(r => ({ name: r.name, bytes: r.bytes })), opts);\n"
                + "  return {\n"
                + "    label: c.label,\n"
                + "    handoffCount: handoffValid.length,\n"
                + "    reportCount: reportItems.length,\n"
                + "    handoffErrors,\n"
                + "    valid: res.valid,\n"
                + "    checks: res.checks,\n"
                + "    errors: res.errors,\n"
                + "    primarySha: res.lineage.primary_handoffs_sha256,\n"
                + "    baselineSha: res.lineage.baseline_sha256,\n"
                + "    candidateSha: res.lineage.candidate_sha256,\n"
                + "  };\n"
                + "});\n"
                + "process.stdout.write(JSON.stringify(out));\n"
            )
            proc = _node_harness.run_node_script(
                js_harness,
                stdin_text=json.dumps(payload_cases),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            results = json.loads(proc.stdout)
            expected_checks = {
                "strict_json": "pass",
                "schema_and_fail_closed": "pass",
                "hygiene_and_privacy": "pass",
                "internal_conservation": "pass",
                "lineage_consistency": "pass",
            }
            for item in results:
                with self.subTest(bundle=item["label"]):
                    self.assertEqual(item["handoffErrors"], [])
                    self.assertIs(item["valid"], True, item["errors"])
                    self.assertEqual(item["checks"], expected_checks)

    def test_round1_case_insensitive_and_samestat_receipt_out_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dep = ROOT / "handoffs-with-dependencies.json"

            # 1. Case-insensitive overlap when neither exists yet under same parent.
            with self.assertRaises(abe.UsageError):
                abe._validate_receipt_outside_out_dir(
                    tmp / "bundle",
                    tmp / "Bundle",
                )

            # 2. Case-insensitive prefix overlap: out_dir=/tmp/Bundle, receipt=/tmp/bundle/receipt.json
            lower_dir = tmp / "bundle"
            lower_dir.mkdir()
            with self.assertRaises(abe.UsageError):
                abe._validate_receipt_outside_out_dir(
                    lower_dir / "receipt.json",
                    tmp / "Bundle",
                )

            # 3. Simulated bind-mount samestat match between existing out_dir and receipt parent.
            out_real = tmp / "mount-a"
            out_real.mkdir()
            alias_parent = tmp / "mount-b"
            alias_parent.mkdir()
            real_samestat = os.path.samestat

            def fake_samestat(s1, s2):
                if (
                    s1.st_ino == os.lstat(out_real).st_ino
                    and s2.st_ino == os.lstat(alias_parent).st_ino
                ):
                    return True
                return real_samestat(s1, s2)

            with mock.patch("artifact_bundle_export.os.path.samestat", side_effect=fake_samestat):
                with self.assertRaises(abe.UsageError):
                    abe._validate_receipt_outside_out_dir(
                        alias_parent / "receipt.json",
                        out_real,
                    )

            # 4. Distinct sibling names under same parent still pass.
            coerced_out, coerced_rcpt = abe._validate_receipt_outside_out_dir(
                tmp / "export-receipt.json",
                tmp / "export-bundle",
            )
            self.assertEqual(coerced_out, tmp / "export-bundle")
            self.assertEqual(coerced_rcpt, tmp / "export-receipt.json")
            self.assertFalse((tmp / "export-bundle").exists())
            self.assertFalse((tmp / "export-receipt.json").exists())

            # Clean smoke check that distinct --receipt-out succeeds on CLI.
            out_buf = io.StringIO()
            with mock.patch("sys.stdout", out_buf):
                rc = abe.main(
                    [
                        "export",
                        str(dep),
                        "--out-dir",
                        str(tmp / "ok-bundle"),
                        "--receipt-out",
                        str(tmp / "ok-receipt.json"),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("OK: artifact-bundle-export", out_buf.getvalue())
            self.assertTrue((tmp / "ok-receipt.json").is_file())

    def test_round1_horizon_bounds_and_explicit_envelope_starts_clamping(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dep = ROOT / "handoffs-with-dependencies.json"

            # --horizon 0 rejected upfront with exit 2 before reading inputs.
            out_h0 = tmp / "h0"
            p_h0 = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "export",
                    str(tmp / "missing-input.json"),
                    "--out-dir",
                    str(out_h0),
                    "--horizon",
                    "0",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_h0.returncode, 2)
            self.assertIn("USAGE_ERROR", p_h0.stderr)
            self.assertFalse(out_h0.exists())

            # --horizon 1 succeeds cleanly with self-verification!
            out_h1 = tmp / "h1"
            rec_h1 = abe.export_bundle(handoffs_path=dep, out_dir=out_h1, horizon=1)
            self.assertIs(rec_h1["self_verification"]["valid"], True)
            self.assertEqual(rec_h1["options"]["envelope_shift_starts"], [0])
            self.assertEqual(rec_h1["options"]["envelope_shift_durations"], [1])

            # --horizon 60 --envelope-shift-starts 55 clamps default durations to [5].
            out_clamp = tmp / "h60-s55"
            rec_clamp = abe.export_bundle(
                handoffs_path=dep,
                out_dir=out_clamp,
                horizon=60,
                envelope_shift_starts=[55],
            )
            self.assertIs(rec_clamp["self_verification"]["valid"], True)
            self.assertEqual(rec_clamp["options"]["envelope_shift_starts"], [55])
            self.assertEqual(rec_clamp["options"]["envelope_shift_durations"], [5])

            # --horizon 60 --envelope-shift-starts 60 leaves avail_dur=0 -> UsageError upfront.
            with self.assertRaises(abe.UsageError):
                abe.export_bundle(
                    handoffs_path=tmp / "missing-input.json",
                    out_dir=tmp / "h60-s60",
                    horizon=60,
                    envelope_shift_starts=[60],
                )
            self.assertFalse((tmp / "h60-s60").exists())

    def test_round1_rollback_preserves_preexisting_dir_cleans_nested_parents_and_receipt_write_failure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dep = ROOT / "handoffs-with-dependencies.json"

            # (a) Pre-existing empty --out-dir is preserved (empty) when verification fails.
            pre_empty = tmp / "preexisting-empty"
            pre_empty.mkdir()
            fake_bad = {
                "valid": False,
                "unsafe_io": False,
                "checks": {k: "fail" for k in artifact_bundle_verify.VERIFY_CHECK_KEYS},
                "error_count": 1,
                "errors": ["simulated failure"],
                "summary": {"artifact_count": 4, "verified_artifact_count": 0, "replayed_artifact_count": 0},
                "lineage": {},
                "generator": {"name": "artifact_bundle_verify.py", "sha256": "0" * 64, "version": "1"},
            }
            with mock.patch(
                "artifact_bundle_export.artifact_bundle_verify.verify_bundle",
                return_value=fake_bad,
            ):
                with self.assertRaises(abe.ValidationError):
                    abe.export_bundle(handoffs_path=dep, out_dir=pre_empty)
            self.assertTrue(pre_empty.is_dir())
            self.assertEqual(list(pre_empty.iterdir()), [])

            # (b) Mid-bundle write failure with --create-parents cleans ALL newly created nested dirs
            #     without touching pre-existing ancestors.
            pre_ancestor = tmp / "pre-ancestor"
            pre_ancestor.mkdir()
            nested_out = pre_ancestor / "new-l1" / "new-l2" / "bundle"
            real_write = safe_outputs.write_exclusive_new_bytes
            write_calls = {"n": 0}

            def fail_on_third_write(path, payload, **kwargs):
                write_calls["n"] += 1
                if write_calls["n"] == 3:
                    raise safe_outputs.SafeOutputError(path, "disk full", safe_outputs.KIND_WRITE_ERROR)
                return real_write(path, payload, **kwargs)

            with mock.patch(
                "artifact_bundle_export.safe_outputs.write_exclusive_new_bytes",
                side_effect=fail_on_third_write,
            ):
                with self.assertRaises(abe.UnsafeIOError):
                    abe.export_bundle(handoffs_path=dep, out_dir=nested_out, create_parents=True)
            self.assertTrue(pre_ancestor.is_dir())
            self.assertFalse((pre_ancestor / "new-l1").exists())

            # (c) --receipt-out write failure rolls back --out-dir (including newly created nested dirs).
            nested_rcpt_out = pre_ancestor / "rcpt-l1" / "bundle"
            rcpt_path = tmp / "failing-receipt.json"

            def fail_on_receipt(path, payload, **kwargs):
                if Path(path) == rcpt_path:
                    raise safe_outputs.SafeOutputError(
                        path, "simulated receipt write failure", safe_outputs.KIND_WRITE_ERROR
                    )
                return real_write(path, payload, **kwargs)

            err_buf = io.StringIO()
            with mock.patch(
                "artifact_bundle_export.safe_outputs.write_exclusive_new_bytes",
                side_effect=fail_on_receipt,
            ), mock.patch("sys.stderr", err_buf):
                rc = abe.main(
                    [
                        "export",
                        str(dep),
                        "--out-dir",
                        str(nested_rcpt_out),
                        "--create-parents",
                        "--receipt-out",
                        str(rcpt_path),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertFalse((pre_ancestor / "rcpt-l1").exists())
            self.assertFalse(rcpt_path.exists())

    def test_round1_evaluate_check_symlink_generator_reports_unsafe_io_and_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            iso = _copy_isolated_repo(tmp)
            # Replace unpinned generator queue_lifecycle.py with a symlink.
            real_ql = tmp / "external-ql.py"
            shutil.copy2(iso / "queue_lifecycle.py", real_ql)
            (iso / "queue_lifecycle.py").unlink()
            os.symlink(real_ql, iso / "queue_lifecycle.py")

            rep = abe.evaluate_check(iso)
            self.assertIs(rep["valid"], False)
            self.assertIs(rep["unsafe_io"], True)
            self.assertEqual(rep["checks"]["strict_regular_file"], abe.CHECK_FAIL)

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_export.py",
                    "check",
                    "--repo-root",
                    str(iso),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("UNSAFE_IO", proc.stderr)

            # Also verify KIND_SYMLINK_PARENT is preserved when verify_bundle flags no_symlink_parent.
            dep = ROOT / "handoffs-with-dependencies.json"
            fake_sym_parent = {
                "valid": False,
                "unsafe_io": True,
                "checks": {
                    **{k: "pass" for k in artifact_bundle_verify.VERIFY_CHECK_KEYS},
                    "no_symlink_parent": "fail",
                    "strict_regular_file": "fail",
                },
                "error_count": 1,
                "errors": ["symlinked parent"],
                "summary": {"artifact_count": 4, "verified_artifact_count": 0, "replayed_artifact_count": 0},
                "lineage": {},
                "generator": {"name": "artifact_bundle_verify.py", "sha256": "0" * 64, "version": "1"},
            }
            with mock.patch(
                "artifact_bundle_export.artifact_bundle_verify.verify_bundle",
                return_value=fake_sym_parent,
            ):
                with self.assertRaises(abe.UnsafeIOError) as ctx:
                    abe.export_bundle(handoffs_path=dep, out_dir=tmp / "sym-parent-ver")
            self.assertEqual(ctx.exception.kind, abe.strict_inputs.KIND_SYMLINK_PARENT)
            self.assertFalse((tmp / "sym-parent-ver").exists())

    def test_round1_case_insensitive_copy_names_and_canonical_envelope_policies(self) -> None:
        # Case-insensitive reserved report name and same-basename collision disambiguation.
        p1, b1 = abe._plan_handoff_copy_names("01-STRICT-AUDIT.JSON", None, same_content=False)
        self.assertEqual(p1, "handoffs-01-STRICT-AUDIT.JSON")
        self.assertIsNone(b1)

        p2, b2 = abe._plan_handoff_copy_names(
            "handoffs.json", "HANDOFFS.JSON", same_content=False
        )
        self.assertEqual(p2, "handoffs.json")
        self.assertEqual(b2, "baseline-HANDOFFS.JSON")

        # Canonical policy ordering makes export receipts order-independent.
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dep = ROOT / "handoffs-with-dependencies.json"
            rec_a = abe.export_bundle(
                handoffs_path=dep,
                out_dir=tmp / "pol-a",
                envelope_policies=["oldest_entry_first", "root_cause_first"],
            )
            rec_b = abe.export_bundle(
                handoffs_path=dep,
                out_dir=tmp / "pol-b",
                envelope_policies=["root_cause_first", "oldest_entry_first"],
            )
            self.assertEqual(
                rec_a["options"]["envelope_policies"],
                ["root_cause_first", "oldest_entry_first"],
            )
            self.assertEqual(
                cli_hygiene.canonical_json_bytes(rec_a),
                cli_hygiene.canonical_json_bytes(rec_b),
            )

    def test_round2_create_parents_symlink_race_rollback_never_deletes_victim_dir(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dep = ROOT / "handoffs-with-dependencies.json"

            victim = tmp / "victim"
            victim_bundle = victim / "bundle"
            victim_bundle.mkdir(parents=True)

            base = tmp / "base"
            base.mkdir()
            raced_parent = base / "new-l1"
            nested_out = raced_parent / "bundle"

            real_mkdir = os.mkdir

            def plant_symlink_on_mkdir(path, *args, **kwargs):
                if Path(path) == raced_parent:
                    os.symlink(victim, raced_parent)
                    raise FileExistsError("raced symlink planted")
                return real_mkdir(path, *args, **kwargs)

            with mock.patch("safe_outputs.os.mkdir", side_effect=plant_symlink_on_mkdir):
                with self.assertRaises(abe.UnsafeIOError) as ctx:
                    abe.export_bundle(
                        handoffs_path=dep,
                        out_dir=nested_out,
                        create_parents=True,
                    )
            self.assertEqual(ctx.exception.kind, safe_outputs.KIND_SYMLINK_PARENT)
            self.assertTrue(
                victim_bundle.is_dir(),
                "rollback must never follow a planted intermediate symlink to delete victim/bundle",
            )

            # Subtest 2: non-contiguous created_dirs with real l1 and symlink l1/l2 -> victim
            # must never delete victim/bundle, and _list_missing_dirs must return contiguous tail.
            with self.subTest(case="non-contiguous-created-dirs-and-list-missing-dirs"):
                l1 = tmp / "real-l1"
                l1.mkdir()
                l2 = l1 / "l2"
                os.symlink(victim, l2)
                abe._cleanup_written_bundle([], [l1, l2 / "bundle"])
                self.assertTrue(
                    victim_bundle.is_dir(),
                    "non-contiguous created_dirs must check ancestors on every entry",
                )

                # _list_missing_dirs returns contiguous tail from first FileNotFoundError.
                tail = abe._list_missing_dirs(
                    tmp / "absent-a" / "absent-b" / "bundle", create_parents=True
                )
                self.assertEqual(
                    tail,
                    [
                        tmp / "absent-a",
                        tmp / "absent-a" / "absent-b",
                        tmp / "absent-a" / "absent-b" / "bundle",
                    ],
                )
                # Selective PermissionError on absent-a only proves _list_missing_dirs
                # aborts cleanly (returns []) instead of falling through to FileNotFoundError.
                real_lstat = os.lstat

                def deny_absent_a(p, *args, **kwargs):
                    if Path(p) == tmp / "absent-a":
                        raise PermissionError("denied")
                    return real_lstat(p, *args, **kwargs)

                with mock.patch("artifact_bundle_export.os.lstat", side_effect=deny_absent_a):
                    self.assertEqual(
                        abe._list_missing_dirs(
                            tmp / "absent-a" / "bundle", create_parents=True
                        ),
                        [],
                    )

            # Subtest 3: written_paths rollback refuses to unlink through a swapped symlinked
            # out_dir AND refuses to unlink a target file swapped to a symlink.
            with self.subTest(case="written-paths-symlink-guards"):
                victim_file = victim / "keep.json"
                victim_file.write_text('{"keep": true}\n', encoding="utf-8")

                swapped_dir = tmp / "swapped-out-dir"
                os.symlink(victim, swapped_dir)
                abe._cleanup_written_bundle([swapped_dir / "keep.json"], [])
                self.assertTrue(victim_file.is_file())

                real_out = tmp / "real-out-for-sym-file"
                real_out.mkdir()
                sym_file = real_out / "01-strict-audit.json"
                os.symlink(victim_file, sym_file)
                abe._cleanup_written_bundle([sym_file], [])
                self.assertTrue(sym_file.is_symlink())
                self.assertTrue(victim_file.is_file())

                # Deleted CWD / OSError in abspath during rollback must not raise or delete an
                # empty directory (using an empty dir ensures ENOTEMPTY cannot mask the guard).
                empty_dir = tmp / "empty-dir-for-abspath-err"
                empty_dir.mkdir()
                with mock.patch(
                    "artifact_bundle_export.os.path.abspath",
                    side_effect=FileNotFoundError("deleted cwd"),
                ):
                    self.assertFalse(abe._ancestors_are_real_dirs(empty_dir))
                    abe._cleanup_written_bundle([sym_file], [empty_dir])
                self.assertTrue(empty_dir.is_dir())

            # Subtest 4: internal '..' lexical-collapse symlink race during rollback must never
            # delete sibling existing/out for either create_parents=False or create_parents=True.
            with self.subTest(case="dotdot-lexical-collapse-symlink-race"):
                for cp in (False, True):
                    existing = tmp / f"dotdot-existing-{cp}"
                    existing.mkdir()
                    existing_out = existing / "out"
                    existing_out.mkdir()
                    sub_dir = existing / "sub"
                    sub_dir.mkdir()
                    other = tmp / f"dotdot-other-{cp}"
                    other.mkdir()
                    dotdot_target = existing / "sub" / ".." / "out"

                    # Replace sub with a symlink to `other` (where `other/..` == tmp,
                    # and `tmp/out` does NOT exist while `existing/out` DOES exist!).
                    sub_dir.rmdir()
                    os.symlink(other, sub_dir)

                    # _list_missing_dirs must see symlinked `sub` and return [] (not [dotdot_target]).
                    self.assertEqual(
                        abe._list_missing_dirs(dotdot_target, create_parents=cp),
                        [],
                    )
                    # Even if _cleanup_written_bundle is called directly with [dotdot_target],
                    # _ancestors_are_real_dirs(dotdot_target) must inspect unnormalized `sub`
                    # before abspath collapses `sub/..`, leaving existing/out intact!
                    abe._cleanup_written_bundle([], [dotdot_target])
                    self.assertTrue(
                        existing_out.is_dir(),
                        f"dotdot lexical collapse deleted existing/out (create_parents={cp})",
                    )

            # Subtest 5: non-OutputLimitError during receipt canonicalization rolls back --out-dir.
            with self.subTest(case="receipt-serialization-runtime-error-rolls-back"):
                out_rt = tmp / "rt-nested" / "bundle"
                real_canon = cli_hygiene.canonical_json_bytes

                def boom_on_export_receipt(obj):
                    if isinstance(obj, dict) and obj.get("schema") == abe.SCHEMA_EXPORT:
                        raise RuntimeError("simulated serialization failure")
                    return real_canon(obj)

                with mock.patch(
                    "artifact_bundle_export.cli_hygiene.canonical_json_bytes",
                    side_effect=boom_on_export_receipt,
                ):
                    with self.assertRaises(RuntimeError):
                        abe.export_bundle(
                            handoffs_path=dep,
                            out_dir=out_rt,
                            create_parents=True,
                        )
                self.assertFalse((tmp / "rt-nested").exists())

    def test_surrogate_out_dir_and_receipt_out_rejected_at_preflight_and_stderr_sanitized(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            handoffs = ROOT / "handoffs-with-dependencies.json"

            # --out-dir containing lone UTF-16 surrogate fails fast with exit 2 and no disk mutation.
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = abe.main(
                    [
                        "export",
                        str(handoffs),
                        "--out-dir",
                        f"{tmp}/dir\udcff",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 2)
            stderr_txt = err_buf.getvalue()
            self.assertIn("UNSAFE_IO:", stderr_txt)
            self.assertIn("surrogate", stderr_txt)
            self.assertFalse(cli_hygiene.has_surrogates(stderr_txt))
            self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_txt))
            self.assertEqual(list(tmp.iterdir()), [])

            # --receipt-out containing lone UTF-16 surrogate fails fast with exit 2 and no disk mutation.
            err_buf2 = io.StringIO()
            with contextlib.redirect_stderr(err_buf2):
                rc2 = abe.main(
                    [
                        "export",
                        str(handoffs),
                        "--out-dir",
                        str(tmp / "bundle-ok"),
                        "--receipt-out",
                        f"{tmp}/r\udcff.json",
                        "--json",
                    ]
                )
            self.assertEqual(rc2, 2)
            stderr_txt2 = err_buf2.getvalue()
            self.assertIn("UNSAFE_IO:", stderr_txt2)
            self.assertIn("surrogate", stderr_txt2)
            self.assertFalse(cli_hygiene.has_surrogates(stderr_txt2))
            self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_txt2))
            self.assertEqual(list(tmp.iterdir()), [])

            # check --out containing lone UTF-16 surrogate + control char escapes stderr cleanly.
            err_buf3 = io.StringIO()
            with contextlib.redirect_stderr(err_buf3):
                rc3 = abe.main(["check", "--out", f"{tmp}/c\x1b[31m\udcff.json"])
            self.assertEqual(rc3, 2)
            stderr_txt3 = err_buf3.getvalue()
            self.assertIn("REPORT_WRITE_FAILED:", stderr_txt3)
            self.assertFalse(cli_hygiene.has_surrogates(stderr_txt3))
            self.assertNotIn("\x1b", stderr_txt3)
            self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_txt3))


if __name__ == "__main__":
    unittest.main()

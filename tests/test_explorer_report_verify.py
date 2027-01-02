from __future__ import annotations

import base64
from collections.abc import Sequence as AbcSequence
import copy
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import artifact_bundle_diff as abd
import artifact_bundle_export as abe
import artifact_bundle_series as abs_mod
import artifact_bundle_verify as abv
import cli_hygiene
import explorer_bundle_oracle as ebo
import explorer_report_verify as erv
import strict_inputs
from tests import _node_harness


ROOT = Path(__file__).resolve().parent.parent
INDEX_HTML = ROOT / "docs" / "index.html"


def _write_json(path: Path, obj: object) -> Path:
    path.write_bytes(cli_hygiene.canonical_json_bytes(obj))
    return path


def _export_fast_bundle(
    *,
    handoffs_path: Path,
    out_dir: Path,
    receipt_out: Path,
    baseline_path: Path | None = None,
    as_of: int = 55,
    compare_from: int = 46,
    shift_start: int = 55,
    shift_end: int = 75,
    decision_job_id: str | None = None,
    decision: str | None = None,
    decision_as_of: int | None = None,
    include_handoffs: bool = True,
) -> dict:
    return abe.export_bundle(
        handoffs_path=handoffs_path,
        out_dir=out_dir,
        baseline_path=baseline_path,
        as_of=as_of,
        compare_from=compare_from,
        shifts=[("shift-01", shift_start, shift_end)],
        triage_policy="root_cause_first",
        triage_review_minutes=10,
        envelope_shift_starts=[shift_start],
        envelope_shift_durations=[shift_end - shift_start],
        envelope_review_minutes=[10],
        envelope_receipt_deltas=[0],
        envelope_sla_max_wait=20,
        envelope_policies=["root_cause_first"],
        decision_job_id=decision_job_id,
        decision=decision,
        decision_as_of=decision_as_of,
        include_handoffs=include_handoffs,
        receipt_out=receipt_out,
        repo_root=ROOT,
    )


class ExplorerReportVerifyCoreTests(unittest.TestCase):
    def test_public_contract_and_standalone_meta_and_codrop_verification(self):
        self.assertEqual(erv.SCHEMA_VERIFY, "synthetic-aerial-explorer-report-verify/1")
        self.assertEqual(erv.SCHEMA_CHECK, "synthetic-aerial-explorer-report-verify-check/1")
        self.assertEqual(
            erv.VERIFY_CHECK_KEYS,
            (
                "strict_regular_file",
                "no_symlink_parent",
                "strict_json",
                "schema_and_fail_closed",
                "hygiene_and_privacy",
                "internal_conservation",
                "lineage_consistency",
            ),
        )
        self.assertEqual(
            erv.SELF_CHECK_KEYS,
            (
                "pinned_inputs",
                "meta_and_codrop_verification",
                "deep_analytical_delegation",
                "adversarial_rejections",
                "determinism_and_safety",
            ),
        )

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            h_del = ROOT / "handoffs-with-delayed-evidence.json"
            h_deps = ROOT / "handoffs-with-dependencies.json"

            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            _export_fast_bundle(handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a)

            dir_b = tmp / "bundle-b"
            rcpt_b = tmp / "receipt-b.json"
            _export_fast_bundle(
                handoffs_path=h_del,
                out_dir=dir_b,
                receipt_out=rcpt_b,
                as_of=40,
                compare_from=30,
                shift_start=40,
                shift_end=60,
            )

            # Full 6-report bundle with baseline + decision + 2 co-located handoffs
            dir_full = tmp / "bundle-full"
            rcpt_full = tmp / "receipt-full.json"
            _export_fast_bundle(
                handoffs_path=h_deps,
                baseline_path=h_base,
                out_dir=dir_full,
                receipt_out=rcpt_full,
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
            )

            diff_ab = abd.diff_bundles(
                before_dir=dir_a,
                after_dir=dir_b,
                replay=False,
                check_generator_sha256=False,
                repo_root=ROOT,
            )
            self.assertTrue(diff_ab["valid"], diff_ab["errors"])
            diff_path = _write_json(tmp / "diff-ab.json", diff_ab)

            ser_aba = abs_mod.analyze_series(
                [("a0", dir_a), ("b1", dir_b), ("a2", dir_a)],
                replay=False,
                check_generator_sha256=False,
                repo_root=ROOT,
            )
            self.assertTrue(ser_aba["valid"], ser_aba["errors"])
            ser_path = _write_json(tmp / "series-aba.json", ser_aba)

            # 1. Standalone export receipt
            r_exp = erv.verify_report_paths([rcpt_a], repo_root=ROOT)
            self.assertIs(r_exp["valid"], True, r_exp["errors"])
            self.assertIs(r_exp["unsafe_io"], False)
            self.assertEqual(r_exp["schema"], erv.SCHEMA_VERIFY)
            self.assertEqual(r_exp["authorizes"], [])
            self.assertEqual(r_exp["bg_gates_status"], "BG-001..015 UNRESOLVED")
            for k, v in cli_hygiene.FAIL_CLOSED_FLAGS.items():
                self.assertIs(r_exp[k], v, k)
            self.assertEqual(r_exp["checks"], {k: erv.CHECK_PASS for k in erv.VERIFY_CHECK_KEYS})
            self.assertEqual(r_exp["summary"]["meta_artifact_count"], 1)
            self.assertEqual(r_exp["summary"]["deep_analytical_verified_count"], 0)
            self.assertFalse(r_exp["replay_hint"]["replay_performed"])
            self.assertTrue(
                any("artifact_bundle_verify.py" in c and "--replay" in c for c in r_exp["replay_hint"]["commands"])
            )
            self.assertFalse(cli_hygiene.contains_float(r_exp))
            self.assertIsNone(
                cli_hygiene.find_host_path_leak(erv.canonical_json_bytes(r_exp).decode("utf-8"))
            )

            # 2. Standalone receipt + explicit --handoffs with original source filename != 'handoffs.json'
            r_exp_h = erv.verify_report_paths(
                [rcpt_full],
                handoffs_paths=[h_deps],
                baseline_path=h_base,
                expect_handoffs_sha256=hashlib.sha256(h_deps.read_bytes()).hexdigest(),
                repo_root=ROOT,
            )
            self.assertIs(r_exp_h["valid"], True, r_exp_h["errors"])

            # 3. Standalone diff report
            r_diff = erv.verify_report_paths([diff_path], repo_root=ROOT)
            self.assertIs(r_diff["valid"], True, r_diff["errors"])
            diff_cmds = [
                c
                for c in r_diff["replay_hint"]["commands"]
                if "artifact_bundle_diff.py" in c
            ]
            self.assertEqual(len(diff_cmds), 1, r_diff["replay_hint"]["commands"])
            diff_cmd = diff_cmds[0]
            self.assertIn("--before-dir", diff_cmd)
            self.assertIn("--after-dir", diff_cmd)
            self.assertIn("--replay", diff_cmd)
            diff_tokens = shlex.split(diff_cmd)
            self.assertEqual(diff_tokens[:3], ["python3", "-B", "artifact_bundle_diff.py"])
            parsed_diff_args = abd.build_parser().parse_args(diff_tokens[3:])
            self.assertEqual(parsed_diff_args.command, "diff")
            self.assertEqual(parsed_diff_args.before_dir, "<before-dir>")
            self.assertEqual(parsed_diff_args.after_dir, "<after-dir>")
            self.assertTrue(parsed_diff_args.check_generator_sha256)
            self.assertTrue(parsed_diff_args.replay)

            # 4. Standalone series report
            r_ser = erv.verify_report_paths([ser_path], repo_root=ROOT)
            self.assertIs(r_ser["valid"], True, r_ser["errors"])
            ser_cmds = [
                c
                for c in r_ser["replay_hint"]["commands"]
                if "artifact_bundle_series.py" in c
            ]
            self.assertEqual(len(ser_cmds), 1, r_ser["replay_hint"]["commands"])
            self.assertIn("--replay", ser_cmds[0])
            ser_tokens = shlex.split(ser_cmds[0])
            self.assertEqual(ser_tokens[:3], ["python3", "-B", "artifact_bundle_series.py"])
            parsed_ser_args = abs_mod.build_parser().parse_args(ser_tokens[3:])
            self.assertEqual(parsed_ser_args.command, "analyze")
            self.assertTrue(parsed_ser_args.check_generator_sha256)
            self.assertTrue(parsed_ser_args.replay)

            # 5. Directory + export receipt co-drop (4 reports + 1 handoff + receipt)
            r_codrop = erv.verify_report_paths([dir_a, rcpt_a], repo_root=ROOT)
            self.assertIs(r_codrop["valid"], True, r_codrop["errors"])
            self.assertEqual(r_codrop["summary"]["artifact_count"], 5)
            self.assertEqual(r_codrop["summary"]["verified_artifact_count"], 5)
            self.assertEqual(r_codrop["summary"]["deep_analytical_verified_count"], 4)
            self.assertEqual(r_codrop["summary"]["meta_artifact_count"], 1)
            for rec in r_codrop["artifacts"]:
                self.assertNotIn("parsed", rec)
                self.assertIs(rec["valid"], True)

            # 6. Full 6-report directory (with baseline + decision + 2 co-located handoffs) + receipt
            r_full = erv.verify_report_paths([dir_full, rcpt_full], repo_root=ROOT)
            self.assertIs(r_full["valid"], True, r_full["errors"])
            self.assertEqual(r_full["summary"]["deep_analytical_verified_count"], 6)
            self.assertEqual(r_full["summary"]["handoff_file_count"], 2)

            # 7. Diff + series co-drop (matches step[0] transition)
            r_ds = erv.verify_report_paths([diff_path, ser_path], repo_root=ROOT)
            self.assertIs(r_ds["valid"], True, r_ds["errors"])
            self.assertEqual(r_ds["lineage"]["series_matched_transition"], "step:0 (a0->b1)")
            self.assertTrue(any("artifact_bundle_diff.py" in c for c in r_ds["replay_hint"]["commands"]))
            self.assertTrue(any("artifact_bundle_series.py" in c for c in r_ds["replay_hint"]["commands"]))

            # 8. Deterministic double-run byte equality
            r_codrop_2 = erv.verify_report_paths([dir_a, rcpt_a], repo_root=ROOT)
            self.assertEqual(
                erv.canonical_json_bytes(r_codrop),
                erv.canonical_json_bytes(r_codrop_2),
            )

    def test_single_read_zero_toctou_each_input_file_read_exactly_once(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            _export_fast_bundle(handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a)

            real_read = strict_inputs.read_regular_file
            read_counts: dict[Path, int] = {}

            def counting_read(path, *args, **kwargs):
                resolved = Path(path).resolve()
                read_counts[resolved] = read_counts.get(resolved, 0) + 1
                return real_read(path, *args, **kwargs)

            with mock.patch("strict_inputs.read_regular_file", side_effect=counting_read):
                rep = erv.verify_report_paths(
                    [dir_a, rcpt_a],
                    baseline_path=h_base,
                    repo_root=ROOT,
                )

            self.assertIs(rep["valid"], True, rep["errors"])
            expected_files = sorted(list(dir_a.glob("*.json")) + [rcpt_a, h_base])
            for fpath in expected_files:
                self.assertEqual(
                    read_counts.get(fpath.resolve(), 0),
                    1,
                    f"expected exactly 1 read for {fpath.name}, got {read_counts.get(fpath.resolve(), 0)}",
                )


class ExplorerReportVerifyDeepDelegationTests(unittest.TestCase):
    def test_deep_analytical_conservation_tamper_caught_when_raw_oracle_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            receipt_obj = _export_fast_bundle(handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a)

            # Tamper 04-review-triage.json inner conservation field while updating manifest SHA/bytes
            triage_path = dir_a / "04-review-triage.json"
            triage_obj = json.loads(triage_path.read_text(encoding="utf-8"))
            triage_obj["summary"]["untriaged_persistent_count"] += 1
            triage_bytes = cli_hygiene.canonical_json_bytes(triage_obj)
            triage_path.write_bytes(triage_bytes)

            tampered_rcpt = copy.deepcopy(receipt_obj)
            for mf in tampered_rcpt["bundle"]["files"]:
                if mf["name"] == "04-review-triage.json":
                    mf["bytes"] = len(triage_bytes)
                    mf["sha256"] = hashlib.sha256(triage_bytes).hexdigest()
            tampered_rcpt["bundle"]["total_bytes"] = sum(
                mf["bytes"] for mf in tampered_rcpt["bundle"]["files"]
            )
            rcpt_tampered = _write_json(tmp / "receipt-tampered.json", tampered_rcpt)

            # 1. Confirm raw shallow explorer_bundle_oracle alone does NOT flag this inner conservation tamper
            raw_items = [
                (p.name, p.read_bytes())
                for p in sorted(dir_a.glob("*.json"))
                if p.name != "handoffs.json"
            ] + [(rcpt_tampered.name, rcpt_tampered.read_bytes())]
            h_bytes = (dir_a / "handoffs.json").read_bytes()
            oracle_only = ebo.verify_v8_bundle_bytes(
                raw_items,
                handoff_files=[
                    {
                        "name": "handoffs.json",
                        "bytes": len(h_bytes),
                        "sha256": hashlib.sha256(h_bytes).hexdigest(),
                    }
                ],
                handoffs_sha256=hashlib.sha256(h_bytes).hexdigest(),
                handoffs_bytes=len(h_bytes),
            )
            self.assertIs(oracle_only["valid"], True, oracle_only["errors"])

            # 2. Confirm explorer_report_verify catches it via deep analytical delegation
            rep = erv.verify_report_paths([dir_a, rcpt_tampered], repo_root=ROOT)
            self.assertIs(rep["valid"], False)
            self.assertIs(rep["unsafe_io"], False)
            self.assertEqual(rep["checks"]["schema_and_fail_closed"], erv.CHECK_PASS)
            self.assertEqual(rep["checks"]["internal_conservation"], erv.CHECK_FAIL)
            triage_rec = next(a for a in rep["artifacts"] if a["name"] == "04-review-triage.json")
            self.assertIs(triage_rec["valid"], False)
            self.assertNotIn("parsed", triage_rec)
            self.assertEqual(rep["summary"]["deep_analytical_verified_count"], 3)

            # 3. CLI returns exit code 1 (validation failure, not unsafe_io)
            proc = subprocess.run(
                [sys.executable, "-B", "explorer_report_verify.py", "verify", str(dir_a), str(rcpt_tampered)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)

    def test_deep_analytical_schema_failure_sets_conservation_not_evaluated(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            _export_fast_bundle(handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a)

            # Corrupt an inner schema field (not checked by shallow oracle) with 0 cons_errs
            triage_path = dir_a / "04-review-triage.json"
            triage_obj = json.loads(triage_path.read_text(encoding="utf-8"))
            triage_obj["parameters"]["review_minutes_per_item"] = "ten"
            triage_path.write_bytes(cli_hygiene.canonical_json_bytes(triage_obj))

            rep = erv.verify_report_paths([triage_path], repo_root=ROOT)
            self.assertIs(rep["valid"], False)
            self.assertIs(rep["unsafe_io"], False)
            self.assertEqual(rep["checks"]["schema_and_fail_closed"], erv.CHECK_FAIL)
            self.assertEqual(rep["checks"]["internal_conservation"], erv.CHECK_NOT_EVALUATED)


class ExplorerReportVerifyAdversarialTests(unittest.TestCase):
    def test_directory_and_file_hardening_rejections(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            _export_fast_bundle(handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a)

            # 1. Symlink input file -> unsafe_io=True, exit 2
            sym_file = tmp / "sym-receipt.json"
            os.symlink(rcpt_a, sym_file)
            r_sym = erv.verify_report_paths([sym_file], repo_root=ROOT)
            self.assertIs(r_sym["valid"], False)
            self.assertIs(r_sym["unsafe_io"], True)
            self.assertEqual(r_sym["checks"]["strict_regular_file"], erv.CHECK_FAIL)

            # 2. Symlinked parent directory -> no_symlink_parent=fail, unsafe_io=True
            sym_parent = tmp / "sym-parent"
            os.symlink(dir_a, sym_parent, target_is_directory=True)
            r_sp = erv.verify_report_paths([sym_parent / "01-strict-audit.json"], repo_root=ROOT)
            self.assertIs(r_sp["valid"], False)
            self.assertIs(r_sp["unsafe_io"], True)
            self.assertEqual(r_sp["checks"]["no_symlink_parent"], erv.CHECK_FAIL)

            # 3. Symlinked directory passed directly -> strict_regular_file=fail, unsafe_io=True
            r_sdir = erv.verify_report_paths([sym_parent], repo_root=ROOT)
            self.assertIs(r_sdir["valid"], False)
            self.assertIs(r_sdir["unsafe_io"], True)
            self.assertEqual(r_sdir["checks"]["strict_regular_file"], erv.CHECK_FAIL)

            # 4. Subdirectory inside scanned dir -> unsafe_io=True
            dir_sub = tmp / "dir-sub"
            shutil.copytree(dir_a, dir_sub)
            (dir_sub / "nested").mkdir()
            r_sub = erv.verify_report_paths([dir_sub], repo_root=ROOT)
            self.assertIs(r_sub["valid"], False)
            self.assertIs(r_sub["unsafe_io"], True)

            # 5. Stray non-.json file inside scanned dir -> unsafe_io=True
            dir_stray = tmp / "dir-stray"
            shutil.copytree(dir_a, dir_stray)
            (dir_stray / "notes.txt").write_text("stray", encoding="utf-8")
            r_stray = erv.verify_report_paths([dir_stray], repo_root=ROOT)
            self.assertIs(r_stray["valid"], False)
            self.assertIs(r_stray["unsafe_io"], True)

            # 6. Symlink file inside scanned dir -> unsafe_io=True
            dir_sym_in = tmp / "dir-sym-in"
            shutil.copytree(dir_a, dir_sym_in)
            os.symlink(rcpt_a, dir_sym_in / "link.json")
            r_symin = erv.verify_report_paths([dir_sym_in], repo_root=ROOT)
            self.assertIs(r_symin["valid"], False)
            self.assertIs(r_symin["unsafe_io"], True)

            # 7. FIFO input and FIFO inside scanned dir (POSIX)
            if hasattr(os, "mkfifo"):
                fifo_p = tmp / "pipe.json"
                os.mkfifo(fifo_p)
                r_fifo = erv.verify_report_paths([fifo_p], repo_root=ROOT)
                self.assertIs(r_fifo["valid"], False)
                self.assertIs(r_fifo["unsafe_io"], True)
                self.assertEqual(r_fifo["checks"]["strict_regular_file"], erv.CHECK_FAIL)

                dir_fifo = tmp / "dir-fifo"
                shutil.copytree(dir_a, dir_fifo)
                os.mkfifo(dir_fifo / "pipe.json")
                r_dfifo = erv.verify_report_paths([dir_fifo], repo_root=ROOT)
                self.assertIs(r_dfifo["valid"], False)
                self.assertIs(r_dfifo["unsafe_io"], True)

            # 8. Duplicate basenames across positional inputs -> unsafe_io=True
            dup_dir = tmp / "dup-dir"
            dup_dir.mkdir()
            shutil.copyfile(rcpt_a, dup_dir / rcpt_a.name)
            r_dup = erv.verify_report_paths([rcpt_a, dup_dir / rcpt_a.name], repo_root=ROOT)
            self.assertIs(r_dup["valid"], False)
            self.assertIs(r_dup["unsafe_io"], True)

            # 9. Empty directory -> valid=False
            empty_dir = tmp / "empty-dir"
            empty_dir.mkdir()
            r_empty = erv.verify_report_paths([empty_dir], repo_root=ROOT)
            self.assertIs(r_empty["valid"], False)

            # 10. > MAX_ARTIFACTS inside a directory -> unsafe_io=True
            dir_many = tmp / "dir-many"
            dir_many.mkdir()
            raw_r = rcpt_a.read_bytes()
            for idx in range(erv.MAX_ARTIFACTS + 1):
                (dir_many / f"r-{idx:02d}.json").write_bytes(raw_r)
            r_many = erv.verify_report_paths([dir_many], repo_root=ROOT)
            self.assertIs(r_many["valid"], False)
            self.assertIs(r_many["unsafe_io"], True)

            # 11. Cumulative > MAX_BUNDLE_BYTES -> unsafe_io=True
            chunk = b" " * (erv.MAX_ARTIFACT_BYTES - 10) + b"{}"
            big_items = [(f"b-{i}.json", chunk) for i in range(5)]
            r_big = erv.verify_report_bundle_bytes(big_items, repo_root=ROOT)
            self.assertIs(r_big["valid"], False)
            self.assertIs(r_big["unsafe_io"], True)

    def test_host_path_leak_redaction_float_rejection_and_json_hazards(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            receipt_obj = _export_fast_bundle(handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a)

            # 1. Host-path leak in manifest filename AND note -> hygiene fail, ZERO leak in output report!
            leak_str = "/" + "home/alice/secret.json"
            leaked_rcpt = copy.deepcopy(receipt_obj)
            leaked_rcpt["notes"][0] = f"leaked {leak_str}"
            leaked_rcpt["bundle"]["files"][0]["name"] = leak_str
            leaked_path = _write_json(tmp / "leaked.json", leaked_rcpt)

            r_leak = erv.verify_report_paths([leaked_path], repo_root=ROOT)
            self.assertIs(r_leak["valid"], False)
            self.assertIs(r_leak["unsafe_io"], False)
            self.assertEqual(r_leak["checks"]["hygiene_and_privacy"], erv.CHECK_FAIL)
            serialized = erv.canonical_json_bytes(r_leak).decode("utf-8")
            self.assertIsNone(cli_hygiene.find_host_path_leak(serialized), serialized)
            self.assertNotIn("alice", serialized)

            # 2. Float spoof in meta-report -> schema fail, ZERO float in verifier output!
            float_rcpt = copy.deepcopy(receipt_obj)
            float_rcpt["bundle"]["report_file_count"] = 4.0
            float_path = _write_json(tmp / "float-rcpt.json", float_rcpt)
            r_flt = erv.verify_report_paths([float_path], repo_root=ROOT)
            self.assertIs(r_flt["valid"], False)
            self.assertIs(r_flt["unsafe_io"], False)
            self.assertEqual(r_flt["checks"]["schema_and_fail_closed"], erv.CHECK_FAIL)
            self.assertFalse(cli_hygiene.contains_float(r_flt))

            # 3. Duplicate JSON key -> unsafe_io=True, exit 2 (strict_regular_file remains pass)
            dup_json = tmp / "dup-key.json"
            dup_json.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
            r_dk = erv.verify_report_paths([dup_json], repo_root=ROOT)
            self.assertIs(r_dk["valid"], False)
            self.assertIs(r_dk["unsafe_io"], True)
            self.assertEqual(r_dk["checks"]["strict_regular_file"], erv.CHECK_PASS)
            self.assertEqual(r_dk["checks"]["strict_json"], erv.CHECK_FAIL)

            # 4. Invalid --handoffs (corrupted handoff doc) -> exit 1
            bad_h = _write_json(tmp / "bad-handoffs.json", {"schema": "synthetic-aerial-handoffs/1", "scenarios": []})
            r_bh = erv.verify_report_paths([rcpt_a], handoffs_paths=[bad_h], repo_root=ROOT)
            self.assertIs(r_bh["valid"], False)
            self.assertIs(r_bh["unsafe_io"], False)
            self.assertEqual(r_bh["checks"]["lineage_consistency"], erv.CHECK_FAIL)

            # 5. Symlinked --handoffs -> unsafe_io=True, strict_regular_file=fail
            sym_h = tmp / "sym-handoffs.json"
            os.symlink(h_base, sym_h)
            r_sh = erv.verify_report_paths([rcpt_a], handoffs_paths=[sym_h], repo_root=ROOT)
            self.assertIs(r_sh["valid"], False)
            self.assertIs(r_sh["unsafe_io"], True)
            self.assertEqual(r_sh["checks"]["strict_regular_file"], erv.CHECK_FAIL)

            # 6. --expect-handoffs-sha256 mismatch -> valid=False, unsafe_io=False
            r_mis = erv.verify_report_paths(
                [rcpt_a], expect_handoffs_sha256="0" * 64, repo_root=ROOT
            )
            self.assertIs(r_mis["valid"], False)
            self.assertIs(r_mis["unsafe_io"], False)
            self.assertEqual(r_mis["checks"]["lineage_consistency"], erv.CHECK_FAIL)

            # 7. Positional handoffs-only input (no report artifacts) -> valid=False
            r_honly = erv.verify_report_paths([h_base], repo_root=ROOT)
            self.assertIs(r_honly["valid"], False)
            self.assertIs(r_honly["unsafe_io"], False)

            # 8. Multiple explicit --handoffs with an extraneous unmatched log -> lineage fail
            h_deps = ROOT / "handoffs-with-dependencies.json"
            h_del = ROOT / "handoffs-with-delayed-evidence.json"
            dir_cmp = tmp / "bundle-cmp"
            rcpt_cmp = tmp / "receipt-cmp.json"
            _export_fast_bundle(
                handoffs_path=h_deps,
                baseline_path=h_base,
                out_dir=dir_cmp,
                receipt_out=rcpt_cmp,
                include_handoffs=False,
            )
            r_extra_h = erv.verify_report_paths(
                [rcpt_cmp], handoffs_paths=[h_deps, h_del], repo_root=ROOT
            )
            self.assertIs(r_extra_h["valid"], False)
            self.assertIs(r_extra_h["unsafe_io"], False)
            self.assertEqual(r_extra_h["checks"]["lineage_consistency"], erv.CHECK_FAIL)

            # 9. Invalid SHA-256 kwargs raise UsageError fail-closed
            with self.assertRaises(erv.UsageError):
                erv.verify_report_bundle_bytes(
                    [(rcpt_a.name, rcpt_a.read_bytes())],
                    handoffs_sha256="not-a-sha",
                    repo_root=ROOT,
                )
            with self.assertRaises(erv.UsageError):
                erv.verify_report_paths(
                    [rcpt_a], expect_handoffs_sha256="BADHEX", repo_root=ROOT
                )

    def test_cli_out_preflight_overlap_and_output_byte_caps(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            _export_fast_bundle(handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a)

            # 1. --out overlapping input dir rejected BEFORE reading inputs (rc=2)
            overlap = dir_a / "verify-out.json"
            proc_ov = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "explorer_report_verify.py",
                    "verify",
                    str(dir_a),
                    str(rcpt_a),
                    "--out",
                    str(overlap),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ov.returncode, 2, proc_ov.stderr)
            self.assertIn("REPORT_WRITE_FAILED", proc_ov.stderr)
            self.assertEqual(proc_ov.stdout, "")
            self.assertFalse(overlap.exists())

            # 2. --out to existing file refused (exclusive create)
            existing = tmp / "existing.json"
            existing.write_text("keep", encoding="utf-8")
            proc_ex = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "explorer_report_verify.py",
                    "verify",
                    str(rcpt_a),
                    "--out",
                    str(existing),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ex.returncode, 2, proc_ex.stderr)
            self.assertIn("REPORT_WRITE_FAILED", proc_ex.stderr)
            self.assertEqual(existing.read_text(encoding="utf-8"), "keep")

            # 3. --max-output-bytes exceeded -> rc=2, REPORT_WRITE_FAILED
            cap_out = tmp / "cap-out.json"
            proc_cap = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "explorer_report_verify.py",
                    "verify",
                    str(rcpt_a),
                    "--max-output-bytes",
                    "32",
                    "--out",
                    str(cap_out),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_cap.returncode, 2, proc_cap.stderr)
            self.assertIn("REPORT_WRITE_FAILED", proc_cap.stderr)
            self.assertEqual(proc_cap.stdout, "")
            self.assertFalse(cap_out.exists())

            # 4. Valid CLI verify with --json and --out writes exact canonical JSON
            good_out = tmp / "verified.json"
            proc_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "explorer_report_verify.py",
                    "verify",
                    str(dir_a),
                    str(rcpt_a),
                    "--out",
                    str(good_out),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertEqual(good_out.read_text(encoding="utf-8"), proc_ok.stdout)
            parsed = json.loads(proc_ok.stdout)
            self.assertIs(parsed["valid"], True)
            self.assertEqual(parsed["summary"]["deep_analytical_verified_count"], 4)


class ExplorerReportVerifySelfCheckAndPreviewParityTests(unittest.TestCase):
    def test_evaluate_check_passes_deterministically_and_cli_roundtrip(self):
        first = erv.evaluate_check(ROOT)
        second = erv.evaluate_check(ROOT)
        b1 = erv.canonical_json_bytes(first)
        b2 = erv.canonical_json_bytes(second)
        self.assertEqual(b1, b2)

        self.assertEqual(first["schema"], erv.SCHEMA_CHECK)
        self.assertIs(first["valid"], True, first["errors"])
        self.assertIs(first["unsafe_io"], False)
        self.assertEqual(first["error_count"], 0)
        self.assertEqual(first["errors"], [])
        self.assertEqual(first["authorizes"], [])
        self.assertEqual(first["bg_gates_status"], "BG-001..015 UNRESOLVED")
        self.assertEqual(first["checks"], {k: erv.CHECK_PASS for k in erv.SELF_CHECK_KEYS})
        self.assertFalse(cli_hygiene.contains_float(first))
        self.assertIsNone(cli_hygiene.find_host_path_leak(b1.decode("utf-8")))
        for k, v in cli_hygiene.FAIL_CLOSED_FLAGS.items():
            self.assertIs(first[k], v, k)

        with tempfile.TemporaryDirectory() as directory:
            out_p = Path(directory) / "nested" / "check.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "explorer_report_verify.py",
                    "check",
                    "--json",
                    "--out",
                    str(out_p),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(out_p.read_bytes(), b1)
            self.assertEqual(proc.stdout.encode("utf-8"), b1)

    def test_evaluate_check_fails_closed_on_tampered_or_symlinked_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            iso = tmp / "iso-repo"
            iso.mkdir()
            (iso / "examples").mkdir()
            for rel_path, _, _ in erv.PINNED_CHECK_FILES:
                dst = iso / rel_path
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / rel_path, dst)

            # 1. Content drift on handoffs.json -> valid=False, unsafe_io=False, pinned_inputs=fail
            (iso / "handoffs.json").write_text('{"schema": "synthetic-aerial-handoffs/1"}\n', encoding="utf-8")
            r_drift = erv.evaluate_check(iso)
            self.assertIs(r_drift["valid"], False)
            self.assertIs(r_drift["unsafe_io"], False)
            self.assertEqual(r_drift["checks"]["pinned_inputs"], erv.CHECK_FAIL)

            # 2. Symlinked pinned file -> valid=False, unsafe_io=True, pinned_inputs=fail
            (iso / "handoffs.json").unlink()
            os.symlink(ROOT / "handoffs.json", iso / "handoffs.json")
            r_sym = erv.evaluate_check(iso)
            self.assertIs(r_sym["valid"], False)
            self.assertIs(r_sym["unsafe_io"], True)
            self.assertEqual(r_sym["checks"]["pinned_inputs"], erv.CHECK_FAIL)

    @unittest.skipUnless(shutil.which("node"), "node not available for Section 10 preview CLI parity")
    def test_explorer_section10_synthetic_previews_verify_via_standalone_cli(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _node_harness.extract_audit_engine_js(html)
        match = html.find('<script id="explorer-data" type="application/json">')
        self.assertNotEqual(match, -1)
        start = match + len('<script id="explorer-data" type="application/json">')
        end = html.find("</script>", start)
        data = json.loads(html[start:end].replace("<\\/", "</"))
        fx = next((f for f in data["fixtures"] if f["id"] == "handoffs-deps"), data["fixtures"][0])

        js_script = (
            engine_js
            + "\nconst fx = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const out = {};\n"
            + "for (const k of ['export', 'diff', 'series']) {\n"
            + "  const p = buildSyntheticSamplePreview(k, fx);\n"
            + "  out[k] = { filename: p.filename, text: JSON.stringify(p.payload, null, 2) + '\\n' };\n"
            + "}\n"
            + "process.stdout.write(JSON.stringify(out));\n"
        )
        proc = _node_harness.run_node_script(js_script, stdin_text=json.dumps(fx))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        previews = json.loads(proc.stdout)

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            for kind in ("export", "diff", "series"):
                with self.subTest(preview_kind=kind):
                    item = previews[kind]
                    fp = tmp / item["filename"]
                    fp.write_bytes(item["text"].encode("utf-8"))
                    rep = erv.verify_report_paths([fp], repo_root=ROOT)
                    self.assertIs(rep["valid"], True, rep["errors"])
                    self.assertIs(rep["unsafe_io"], False)
                    self.assertEqual(rep["summary"]["meta_artifact_count"], 1)


class ExplorerReportVerifyRound1HardeningTests(unittest.TestCase):
    def test_i1_post_truncation_host_path_synthesis_redacted_without_runtime_error(self):
        # Craft a 400+ char error where slicing at char 397 turns '/workspaceXXXXX' into '/workspace...'
        # which matches find_host_path_leak() unless re-redacted post-truncation.
        pad = "a" * 387
        tricky_token = "/" + "workspaceXXXXX"
        synthetic_err = pad + tricky_token + "tail"
        self.assertIsNone(cli_hygiene.find_host_path_leak(synthetic_err))

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            _export_fast_bundle(handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a)

            real_oracle = ebo.verify_v8_bundle_bytes

            def inject_long_err(*args, **kwargs):
                res = real_oracle(*args, **kwargs)
                res["valid"] = False
                res["errors"] = [synthetic_err]
                return res

            with mock.patch("explorer_bundle_oracle.verify_v8_bundle_bytes", side_effect=inject_long_err):
                rep = erv.verify_report_paths([rcpt_a], repo_root=ROOT)

            self.assertIs(rep["valid"], False)
            serialized = erv.canonical_json_bytes(rep).decode("utf-8")
            self.assertIsNone(cli_hygiene.find_host_path_leak(serialized), serialized)
            self.assertEqual(len(rep["errors"]), 1)

    def test_i2_non_utf8_surrogateescape_filenames_fail_closed_without_unicode_error(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()

            # 1. Directory containing non-UTF-8 stray file
            dir_stray = tmp / "dir-nonutf8-stray"
            dir_stray.mkdir()
            stray_bytes = os.fsencode(str(dir_stray)) + b"/stray\xff.txt"
            try:
                with open(stray_bytes, "wb") as fh:
                    fh.write(b"x")
            except OSError:
                self.skipTest("filesystem does not allow non-UTF-8 raw byte filenames")

            r_stray = erv.verify_report_paths([dir_stray], repo_root=ROOT)
            self.assertIs(r_stray["valid"], False)
            self.assertIs(r_stray["unsafe_io"], True)
            self.assertTrue(erv.canonical_json_bytes(r_stray))

            # 2. Directory containing non-UTF-8 .json regular file
            dir_json = tmp / "dir-nonutf8-json"
            dir_json.mkdir()
            bad_json_bytes = os.fsencode(str(dir_json)) + b"/bad\xff.json"
            with open(bad_json_bytes, "wb") as fh:
                fh.write(b"{}\n")

            r_djson = erv.verify_report_paths([dir_json], repo_root=ROOT)
            self.assertIs(r_djson["valid"], False)
            self.assertIs(r_djson["unsafe_io"], True)
            self.assertTrue(erv.canonical_json_bytes(r_djson))

            # 3. Direct positional non-UTF-8 .json regular file
            bad_pos = os.fsdecode(bad_json_bytes)
            r_pos = erv.verify_report_paths([bad_pos], repo_root=ROOT)
            self.assertIs(r_pos["valid"], False)
            self.assertIs(r_pos["unsafe_io"], True)
            self.assertEqual(r_pos["checks"]["strict_regular_file"], erv.CHECK_FAIL)
            self.assertTrue(erv.canonical_json_bytes(r_pos))

    def test_i3_standalone_include_handoffs_receipt_with_two_explicit_handoffs_flags(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            h_deps = ROOT / "handoffs-with-dependencies.json"
            dir_full = tmp / "bundle-full"
            rcpt_full = tmp / "receipt-full.json"
            _export_fast_bundle(
                handoffs_path=h_deps,
                baseline_path=h_base,
                out_dir=dir_full,
                receipt_out=rcpt_full,
                include_handoffs=True,
            )

            # Copy source handoffs under different filenames than copied manifest basenames
            src_cand = tmp / "source-candidate-v2.json"
            src_base = tmp / "source-baseline-v1.json"
            shutil.copyfile(h_deps, src_cand)
            shutil.copyfile(h_base, src_base)

            rep = erv.verify_report_paths(
                [rcpt_full],
                handoffs_paths=[src_cand, src_base],
                repo_root=ROOT,
            )
            self.assertIs(rep["valid"], True, rep["errors"])
            self.assertIs(rep["unsafe_io"], False)

    def test_i4_verify_report_bundle_bytes_strict_input_validation(self):
        valid_item = ("a.json", b"{}")

        # Bad items element shapes
        for bad_items in (
            [123],
            [("only-one",)],
            [("a", b"{}", "extra")],
            ["not-a-pair"],
        ):
            with self.subTest(bad_items=bad_items):
                with self.assertRaises(erv.UsageError):
                    erv.verify_report_bundle_bytes(bad_items, repo_root=ROOT)

        # Bad handoff_files container/element/cap
        for bad_hf in (
            "not-a-seq",
            {"name": "h.json"},
            [123],
            [{} for _ in range(erv.MAX_HANDOFFS_SOURCES + 1)],
        ):
            with self.subTest(bad_hf=type(bad_hf).__name__):
                with self.assertRaises(erv.UsageError):
                    erv.verify_report_bundle_bytes(
                        [valid_item], handoff_files=bad_hf, repo_root=ROOT
                    )

        # Bad *_bytes (float, bool, negative, str)
        for kw in ("handoffs_bytes", "baseline_bytes", "candidate_bytes"):
            for bad_b in (1.5, 0.0, True, False, -1, "10"):
                with self.subTest(kw=kw, bad_b=bad_b):
                    with self.assertRaises(erv.UsageError):
                        erv.verify_report_bundle_bytes(
                            [valid_item], repo_root=ROOT, **{kw: bad_b}
                        )

        # Bad *_failed (non-bool)
        for kw in ("handoffs_failed", "baseline_failed", "candidate_failed"):
            for bad_f in (1, 0, "true", None):
                with self.subTest(kw=kw, bad_f=bad_f):
                    with self.assertRaises(erv.UsageError):
                        erv.verify_report_bundle_bytes(
                            [valid_item], repo_root=ROOT, **{kw: bad_f}
                        )

    def test_m1_deep_analytical_verified_count_never_exceeds_verified_artifact_count(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            _export_fast_bundle(handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a)

            # Force lineage failure on a structurally valid analytical artifact via mismatched --expect-handoffs-sha256
            audit_p = dir_a / "01-strict-audit.json"
            rep = erv.verify_report_paths(
                [audit_p], expect_handoffs_sha256="0" * 64, repo_root=ROOT
            )
            self.assertIs(rep["valid"], False)
            self.assertEqual(rep["summary"]["verified_artifact_count"], 0)
            self.assertEqual(rep["summary"]["deep_analytical_verified_count"], 0)
            self.assertLessEqual(
                rep["summary"]["deep_analytical_verified_count"],
                rep["summary"]["verified_artifact_count"],
            )

    def test_m2_mixed_empty_dir_and_valid_receipt_never_reports_all_checks_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            _export_fast_bundle(handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a)

            empty_dir = tmp / "empty-dir"
            empty_dir.mkdir()
            rep = erv.verify_report_paths([empty_dir, rcpt_a], repo_root=ROOT)
            self.assertIs(rep["valid"], False)
            self.assertIs(rep["unsafe_io"], True)
            self.assertFalse(all(v == erv.CHECK_PASS for v in rep["checks"].values()))

    def test_m3_handoff_source_cap_and_short_circuit_after_max_bundle_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            h_bytes = h_base.read_bytes()
            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            _export_fast_bundle(handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a)

            # 1. Combined discovered + explicit handoffs > MAX_HANDOFFS_SOURCES fails closed with unsafe_io=True
            h_dir = tmp / "many-handoffs"
            h_dir.mkdir()
            for i in range(20):
                (h_dir / f"h-{i:02d}.json").write_bytes(h_bytes)
            explicit_list = [h_base] * 13  # 20 + 13 = 33 > MAX_HANDOFFS_SOURCES (32)
            rep_cap = erv.verify_report_paths(
                [h_dir, rcpt_a], handoffs_paths=explicit_list, repo_root=ROOT
            )
            self.assertIs(rep_cap["valid"], False)
            self.assertIs(rep_cap["unsafe_io"], True)

            # 2. Short-circuit explicit --handoffs/--baseline/--candidate once MAX_BUNDLE_BYTES exceeded
            big_dir = tmp / "big-bundle"
            big_dir.mkdir()
            chunk = b" " * (erv.MAX_ARTIFACT_BYTES - 10) + b"{}"
            for i in range(5):
                (big_dir / f"big-{i}.json").write_bytes(chunk)

            explicit_h = tmp / "explicit-h.json"
            explicit_b = tmp / "explicit-b.json"
            explicit_c = tmp / "explicit-c.json"
            for p in (explicit_h, explicit_b, explicit_c):
                p.write_bytes(h_bytes)

            real_read = strict_inputs.read_regular_file
            read_targets: list[Path] = []

            def spy_read(path, *args, **kwargs):
                read_targets.append(Path(path).resolve())
                return real_read(path, *args, **kwargs)

            with mock.patch("strict_inputs.read_regular_file", side_effect=spy_read):
                rep_big = erv.verify_report_paths(
                    [big_dir],
                    handoffs_paths=[explicit_h],
                    baseline_path=explicit_b,
                    candidate_path=explicit_c,
                    repo_root=ROOT,
                )

            self.assertIs(rep_big["valid"], False)
            self.assertIs(rep_big["unsafe_io"], True)
            for p in (explicit_h, explicit_b, explicit_c):
                self.assertNotIn(
                    p.resolve(),
                    read_targets,
                    f"explicit {p.name} should not be read after MAX_BUNDLE_BYTES exceeded",
                )


class ExplorerReportVerifyRound2HardeningTests(unittest.TestCase):
    def test_i_r2_1_surrogate_item_name_rejected_in_verify_report_bundle_bytes(self):
        surrogate_name = "bad\udcff.json"
        for bad_items in (
            [(surrogate_name, b"{}")],
            [{"name": surrogate_name, "bytes": b"{}"}],
        ):
            with self.subTest(kind=type(bad_items[0]).__name__):
                with self.assertRaises(erv.UsageError):
                    erv.verify_report_bundle_bytes(bad_items, repo_root=ROOT)

    def test_i_r2_2_handoff_files_dict_fields_validated_fail_closed(self):
        valid_item = ("a.json", b"{}")
        good_sha = "a" * 64
        surrogate_name = "h\udcff.json"
        bad_records = [
            {},
            {"sha256": "BADSHA", "bytes": 10, "name": "h.json"},
            {"sha256": good_sha, "bytes": 10.0, "name": "h.json"},
            {"sha256": good_sha, "bytes": True, "name": "h.json"},
            {"sha256": good_sha, "bytes": -1, "name": "h.json"},
            {"sha256": good_sha, "bytes": 10, "name": 123},
            {"sha256": good_sha, "bytes": 10, "name": "bad\x00.json"},
            {"sha256": good_sha, "bytes": 10, "name": surrogate_name},
        ]
        for bad_hf in bad_records:
            with self.subTest(bad_hf=bad_hf):
                with self.assertRaises(erv.UsageError):
                    erv.verify_report_bundle_bytes(
                        [valid_item], handoff_files=[bad_hf], repo_root=ROOT
                    )

        # Valid handoff_files entry with name=None or clean string does NOT raise UsageError
        for ok_name in (None, "handoffs.json"):
            res = erv.verify_report_bundle_bytes(
                [valid_item],
                handoff_files=[{"sha256": good_sha, "bytes": 10, "name": ok_name}],
                repo_root=ROOT,
            )
            self.assertEqual(res["summary"]["handoff_file_count"], 1)

    def test_m_r2_1_finalize_errors_enforces_max_error_chars_after_pass2_redaction(self):
        # Verify Pass-2 redaction expansion past MAX_ERROR_CHARS is re-truncated and leak-checked.
        short_root = Path("/tmp")
        long_msg = "x" * (cli_hygiene.MAX_ERROR_CHARS + 20)
        call_count = {"n": 0}

        def expanding_redact(text, *roots):
            call_count["n"] += 1
            if call_count["n"] == 2:
                return text + "EXTRA_EXPANSION"
            return text

        with mock.patch("cli_hygiene.redact_host_paths", side_effect=expanding_redact):
            finalized, _ = erv._finalize_errors([long_msg], short_root)

        self.assertEqual(len(finalized), 1)
        self.assertLessEqual(len(finalized[0]), cli_hygiene.MAX_ERROR_CHARS)
        self.assertIsNone(cli_hygiene.find_host_path_leak(finalized[0]))

    def test_m_r2_2_verify_report_paths_type_checks_handoffs_paths(self):
        h_base = ROOT / "handoffs.json"
        for bad_hp in (
            str(h_base),
            h_base,
            b"handoffs.json",
            bytearray(b"handoffs.json"),
            {"path": str(h_base)},
            123,
        ):
            with self.subTest(bad_hp=type(bad_hp).__name__):
                with self.assertRaises(erv.UsageError):
                    erv.verify_report_paths([h_base], handoffs_paths=bad_hp, repo_root=ROOT)

    def test_m_r3_2_verify_report_paths_checks_handoffs_len_before_list_materialization(self):
        h_base = ROOT / "handoffs.json"

        class _HugeLazySequence(AbcSequence):
            def __len__(self) -> int:
                return 10**9

            def __getitem__(self, index):
                raise AssertionError("must check len(handoffs_paths) before calling list()")

        with self.assertRaises(erv.UsageError):
            erv.verify_report_paths([h_base], handoffs_paths=_HugeLazySequence(), repo_root=ROOT)

    def test_w20_r1_i1_redact_structure_redacts_host_paths_before_escaping_surrogates(self):
        surrogate_root = Path("/opt/dir\udcff")
        payload = {
            "a": "/" + "home/\udcffalice/secret.json",
            "b": "/" + "home/al\udcffice/secret.json",
            "c": "/" + "Users/\udcffbob/secret.json",
            "d": "C:\\" + "Users\\\udcffalice\\secret.json",
            "e": f"{surrogate_root}/sub/report.json",
            "/" + "home/\udcffkey/k": "v",
        }
        cleaned = erv._redact_structure(payload, surrogate_root)
        serialized = erv.canonical_json_bytes(cleaned).decode("utf-8")
        self.assertFalse(cli_hygiene.has_surrogates(serialized))
        self.assertIsNone(cli_hygiene.find_host_path_leak(serialized), serialized)
        for secret in ("alice", "bob", "al\\udcffice", "opt/dir"):
            self.assertNotIn(secret, serialized, serialized)

    def test_oracle_core_display_name_16mib_cap_and_surrogate_error_finalization(self) -> None:
        import strict_dir_inputs as sdi

        # 1. Exact display-name parity between strict_dir_inputs and explorer_bundle_oracle.
        name_cases = (
            ("/" + "home/alice", "<redacted>"),
            ("\\" + "home\\alice", "<redacted>"),
            ("/" + "home/alice/", "<redacted>"),
            ("/" + "home/\ufeffalice", "<redacted>"),
            ("/" + "home/\u0085alice", "<redacted>"),
            ("/" + "home/\u0085alice/secret.json", "secret.json"),
            ("/" + "Users/bob", "<redacted>"),
            ("\\" + "Users\\bob", "<redacted>"),
            ("C:\\" + "Users\\Jane Doe", "<redacted>"),
            ("C:\\" + "Users\\alice\\", "<redacted>"),
            ("C:\\" + "Users\\\talice", "<redacted>"),
            ("C:\\" + "Users\\\nalice", "<redacted>"),
            ("C:\\" + "Users\\\ralice", "<redacted>"),
            ("C:\\" + "Users\\\x0balice", "<redacted>"),
            ("C:\\" + "Users\\\x0calice", "<redacted>"),
            ("C:\\" + "Users\\\x1calice", "<redacted>"),
            ("C:\\" + "Users\\\x1falice", "<redacted>"),
            ("C:\\" + "Users\\\x85alice", "<redacted>"),
            ("\\\\wsl.localhost\\Ubuntu\\" + "home\\alice", "<redacted>"),
            ("/" + "workspace", "<redacted>"),
            ("/" + "workspace\x07foo", "<redacted>"),
            ("/" + "work\x07space", "<redacted>"),
            ("/" + "ho\x07me/alice", "<redacted>"),
            ("/" + "home/alice/project/report.json", "report.json"),
            ("C:\\" + "Users\\Jane Doe\\report.json", "report.json"),
            ("dir/bad\x07\n\x1b\x7f\x9bfile.json", "badfile.json"),
            ("dir/\x07\x1b\x7f", "<file>"),
            ("/", "<file>"),
            ("\\", "<file>"),
            ("", "<invalid-path>"),
            ("bad\x00.json", "<invalid-path>"),
            ("bad\ud800.json", "<invalid-path>"),
            ("bad\udcff.json", "<invalid-path>"),
            ("/" + "ho\ud800me/alice", "<invalid-path>"),
            (None, "<invalid-path>"),
            (123, "<invalid-path>"),
            ("report-\U0001f680.json", "report-\U0001f680.json"),
        )
        for raw_name, expected in name_cases:
            with self.subTest(display_name=repr(raw_name)):
                self.assertEqual(sdi.safe_display_name(raw_name), expected)
                self.assertEqual(ebo._py_safe_display_name(raw_name), expected)

        # 2. Direct core 16 MiB (MAX_BUNDLE_BYTES) cumulative cap rejects fail-closed BEFORE hashing/parsing.
        four_mib = ebo.MAX_ARTIFACT_BYTES
        chunk = b" " * (four_mib - 2) + b"{}"
        self.assertEqual(len(chunk), four_mib)
        five_items = [(f"part-{i}.json", chunk) for i in range(5)]
        with mock.patch("explorer_bundle_oracle.hashlib.sha256", side_effect=AssertionError("must not hash")), \
             mock.patch("explorer_bundle_oracle.strict_inputs.parse_strict_json", side_effect=AssertionError("must not parse")):
            res_over = ebo.verify_v8_bundle_bytes(five_items)
        self.assertIs(res_over["valid"], False)
        self.assertIs(res_over["unsafe_io"], True)
        self.assertIs(res_over["usage_error"], False)
        self.assertEqual(res_over["artifacts"], [])
        self.assertIs(res_over["errors_truncated"], False)
        for ck, val in res_over["checks"].items():
            self.assertEqual(val, "not_evaluated", f"check {ck} should be not_evaluated")
        self.assertEqual(
            res_over["errors"],
            [f"bundle cumulative size ({5 * four_mib} bytes) exceeds MAX_BUNDLE_BYTES ({ebo.MAX_BUNDLE_BYTES})"],
        )

        # Attached handoff_files / handoffs_bytes / baseline_bytes / candidate_bytes pushing over 16 MiB
        # ALSO reject before hashing/parsing.
        four_items = [(f"part-{i}.json", chunk) for i in range(4)]
        dummy_sha = "0" * 64
        base_sha = "1" * 64
        cand_sha = "2" * 64
        for label, extra_kw in (
            ("handoff_files_plus_1", {"handoff_files": [{"name": "h.json", "bytes": 1, "sha256": dummy_sha}]}),
            ("handoffs_bytes_plus_1", {"handoffs_sha256": dummy_sha, "handoffs_bytes": 1}),
            ("baseline_bytes_plus_1", {"baseline_sha256": dummy_sha, "baseline_bytes": 1}),
            ("candidate_bytes_plus_1", {"candidate_sha256": dummy_sha, "candidate_bytes": 1}),
        ):
            with self.subTest(cap_variant=label):
                with mock.patch("explorer_bundle_oracle.hashlib.sha256", side_effect=AssertionError("must not hash")):
                    res_att = ebo.verify_v8_bundle_bytes(four_items, **extra_kw)
                self.assertIs(res_att["valid"], False)
                self.assertIs(res_att["unsafe_io"], True)
                self.assertIs(res_att["usage_error"], False)
                self.assertEqual(res_att["artifacts"], [])
                self.assertEqual(
                    res_att["errors"],
                    [f"bundle cumulative size ({ebo.MAX_BUNDLE_BYTES + 1} bytes) exceeds MAX_BUNDLE_BYTES ({ebo.MAX_BUNDLE_BYTES})"],
                )

        # Deduplicated compare bundle (~16.70 MB <= 16 MiB): baseline + candidate in BOTH handoff_files
        # and scalar baseline_bytes/candidate_bytes/handoffs_bytes must NOT double-count!
        cmp_chunk = b" " * (4_150_000 - 2) + b"{}"
        cmp_items = [(f"cmp-{i}.json", cmp_chunk) for i in range(4)]  # 16,600,000 B
        res_cmp_ok = ebo.verify_v8_bundle_bytes(
            cmp_items,
            handoff_files=[
                {"name": "base.json", "bytes": 50_000, "sha256": base_sha},
                {"name": "cand.json", "bytes": 50_000, "sha256": cand_sha},
            ],
            handoffs_sha256=cand_sha,
            handoffs_bytes=50_000,
            baseline_sha256=base_sha,
            baseline_bytes=50_000,
            candidate_sha256=cand_sha,
            candidate_bytes=50_000,
        )
        self.assertEqual(len(res_cmp_ok["artifacts"]), 4)
        self.assertFalse(any("MAX_BUNDLE_BYTES" in e for e in res_cmp_ok["errors"]))

        # Oversized scalar handoffs_bytes is STILL rejected even when handoff_files is non-empty!
        res_scalar_over = ebo.verify_v8_bundle_bytes(
            [("a.json", b"{}")],
            handoff_files=[{"name": "h.json", "bytes": 100, "sha256": dummy_sha}],
            handoffs_sha256=dummy_sha,
            handoffs_bytes=ebo.MAX_BUNDLE_BYTES,
        )
        self.assertIs(res_scalar_over["valid"], False)
        self.assertIs(res_scalar_over["unsafe_io"], True)
        self.assertEqual(res_scalar_over["artifacts"], [])
        self.assertTrue(any("MAX_BUNDLE_BYTES" in e for e in res_scalar_over["errors"]))

        # Huge int (10**5000) formats safely as ">16777216" without Python 3.11+ int_max_str_digits ValueError.
        res_huge = ebo.verify_v8_bundle_bytes(
            [("a.json", b"{}")],
            handoffs_sha256=dummy_sha,
            handoffs_bytes=10**5000,
        )
        self.assertIs(res_huge["valid"], False)
        self.assertIs(res_huge["unsafe_io"], True)
        self.assertEqual(
            res_huge["errors"],
            [f"bundle cumulative size (>{ebo.MAX_BUNDLE_BYTES} bytes) exceeds MAX_BUNDLE_BYTES ({ebo.MAX_BUNDLE_BYTES})"],
        )

        # Non-sequence items / handoff_files (including memoryview) -> usage_error=True (no TypeError);
        # handoff_files > MAX_HANDOFFS_SOURCES -> usage_error=True;
        # malformed item elements -> fail-closed without TypeError;
        # dict with empty/null name -> "<invalid-path>".
        for bad_seq in ("abc", b"abc", bytearray(b"abc"), memoryview(b"abc"), {"a": 1}, 123, None):
            with self.subTest(bad_items_seq=repr(bad_seq)):
                self.assertEqual(ebo.compute_bundle_total_bytes(bad_seq), 0)  # type: ignore[arg-type]
                r_bad = ebo.verify_v8_bundle_bytes(bad_seq)  # type: ignore[arg-type]
                self.assertIs(r_bad["valid"], False)
                self.assertIs(r_bad["usage_error"], True)
                self.assertIs(r_bad["unsafe_io"], False)
        for bad_hf in ("abc", b"abc", bytearray(b"abc"), memoryview(b"abc"), {"a": 1}, 123):
            with self.subTest(bad_handoff_files=repr(bad_hf)):
                self.assertEqual(
                    ebo.compute_bundle_total_bytes([("a.json", b"{}")], handoff_files=bad_hf),  # type: ignore[arg-type]
                    2,
                )
                r_bad_hf = ebo.verify_v8_bundle_bytes([("a.json", b"{}")], handoff_files=bad_hf)  # type: ignore[arg-type]
                self.assertIs(r_bad_hf["valid"], False)
                self.assertIs(r_bad_hf["usage_error"], True)
                self.assertIs(r_bad_hf["unsafe_io"], False)
        with self.assertRaisesRegex(erv.UsageError, "items must be a non-empty sequence"):
            erv.verify_report_bundle_bytes(memoryview(b"abc"), repo_root=ROOT)  # type: ignore[arg-type]
        for mv_hf in (memoryview(b"abc"), memoryview(b"")):
            with self.subTest(mv_handoff_files=bytes(mv_hf)):
                with self.assertRaisesRegex(erv.UsageError, "handoff_files must be a sequence"):
                    erv.verify_report_bundle_bytes(
                        [("a.json", b"{}")], handoff_files=mv_hf, repo_root=ROOT  # type: ignore[arg-type]
                    )
        with self.assertRaisesRegex(erv.UsageError, "paths must be a non-empty sequence"):
            erv.verify_report_paths(memoryview(b"abc"), repo_root=ROOT)  # type: ignore[arg-type]
        for mv_hp in (memoryview(b"abc"), memoryview(b"")):
            with self.subTest(mv_handoffs_paths=bytes(mv_hp)):
                with self.assertRaisesRegex(erv.UsageError, "handoffs_paths must be a sequence"):
                    erv.verify_report_paths(
                        [ROOT / "handoffs.json"], handoffs_paths=mv_hp, repo_root=ROOT  # type: ignore[arg-type]
                    )
        too_many_hf = [
            {"name": f"h-{i}.json", "bytes": 10, "sha256": dummy_sha}
            for i in range(ebo.MAX_HANDOFFS_SOURCES + 1)
        ]
        r_many_hf = ebo.verify_v8_bundle_bytes([("a.json", b"{}")], handoff_files=too_many_hf)
        self.assertIs(r_many_hf["valid"], False)
        self.assertIs(r_many_hf["usage_error"], True)
        self.assertIs(r_many_hf["unsafe_io"], False)

        # Over-cap rejection occurs BEFORE running _py_safe_display_name over handoff_files,
        # and compute_bundle_total_bytes() stops early once total_bytes > MAX_BUNDLE_BYTES.
        self.assertEqual(ebo.MAX_EXACT_BYTES_FORMAT, 10**18)
        self.assertEqual(
            ebo.compute_bundle_total_bytes([(f"p-{i}.json", chunk) for i in range(6)]),
            5 * four_mib,
        )
        with mock.patch("explorer_bundle_oracle._py_safe_display_name", side_effect=AssertionError("must not format names before cap")), \
             mock.patch("explorer_bundle_oracle.hashlib.sha256", side_effect=AssertionError("must not hash")):
            r_pre_name_cap = ebo.verify_v8_bundle_bytes(
                four_items,
                handoff_files=[{"name": "/" + "home/alice", "bytes": 1, "sha256": dummy_sha}],
            )
        self.assertIs(r_pre_name_cap["valid"], False)
        self.assertIs(r_pre_name_cap["unsafe_io"], True)

        for mal_items in ([None], [123], [("a.json",)]):
            with self.subTest(malformed_items=repr(mal_items)):
                r_mal = ebo.verify_v8_bundle_bytes(mal_items)  # type: ignore[arg-type]
                self.assertIs(r_mal["valid"], False)
                self.assertIs(r_mal["unsafe_io"], True)
                self.assertEqual(r_mal["artifacts"][0]["name"], "artifact-0.json")
        for empty_name in ("", None):
            r_empty = ebo.verify_v8_bundle_bytes([{"name": empty_name, "bytes": b"{}"}])
            self.assertEqual(r_empty["artifacts"][0]["name"], "<invalid-path>")

        # _verify_core() sets checks["strict_regular_file"] == "fail" AND returns all-None empty lineage
        # matching Oracle/JS when companion bytes tip over 16 MiB (and does not emit a duplicate generic
        # cap error when verify_report_paths already recorded MAX_BUNDLE_BYTES in pre_errors).
        empty_lin = {
            "baseline_sha256": None,
            "candidate_sha256": None,
            "compare_artifact_count": 0,
            "comparison_links": [],
            "expect_handoffs_sha256": None,
            "primary_handoffs_bytes": None,
            "primary_handoffs_sha256": None,
            "single_source_artifact_count": 0,
        }
        rep_companion_over = erv.verify_report_bundle_bytes(
            four_items,
            handoff_files=[{"name": "h.json", "bytes": 1, "sha256": dummy_sha}],
            handoffs_sha256=dummy_sha,
            handoffs_bytes=1,
            baseline_sha256=base_sha,
            candidate_sha256=cand_sha,
            expected_handoffs_sha256=dummy_sha,
            repo_root=ROOT,
        )
        self.assertIs(rep_companion_over["valid"], False)
        self.assertIs(rep_companion_over["unsafe_io"], True)
        self.assertEqual(rep_companion_over["checks"]["strict_regular_file"], erv.CHECK_FAIL)
        self.assertEqual(rep_companion_over["lineage"], empty_lin)
        rep_oracle_cap = erv._verify_core(
            four_items,
            handoff_files=[{"name": "h.json", "bytes": 1, "sha256": dummy_sha}],
            total_bytes_override=100,
            resolved_root=ROOT,
            gen_sha=None,
        )
        self.assertIs(rep_oracle_cap["valid"], False)
        self.assertIs(rep_oracle_cap["unsafe_io"], True)
        self.assertEqual(rep_oracle_cap["checks"]["strict_regular_file"], erv.CHECK_FAIL)
        with tempfile.TemporaryDirectory() as td_cap:
            tdp = Path(td_cap)
            cap_files = []
            for i in range(5):
                fp = tdp / f"big-{i}.json"
                fp.write_bytes(chunk)
                cap_files.append(fp)
            rep_paths_cap = erv.verify_report_paths(
                cap_files,
                expect_handoffs_sha256=dummy_sha,
                repo_root=ROOT,
            )
            self.assertIs(rep_paths_cap["valid"], False)
            self.assertIs(rep_paths_cap["unsafe_io"], True)
            self.assertEqual(rep_paths_cap["lineage"], empty_lin)
            cap_errs = [e for e in rep_paths_cap["errors"] if "MAX_BUNDLE_BYTES" in e]
            self.assertEqual(len(cap_errs), 1, rep_paths_cap["errors"])

        # 3. Non-vacuous two-pass finalize_redacted_errors() inside verify_v8_bundle_bytes():
        #    (a) duplicate JSON key positioned so 397-char truncation synthesizes "/workspace..."
        #        (clean BEFORE truncation, caught and redacted to "<host>..." AFTER truncation!).
        dup_prefix = "artifact[0] (ok.json): duplicate JSON object key: '"
        marker_tok = "/" + "work" + "space"
        pad_len = (cli_hygiene.MAX_ERROR_CHARS - 3) - len(dup_prefix) - len(marker_tok)
        synth_key = ("a" * pad_len) + marker_tok + "XXXXXtail"
        self.assertIsNone(cli_hygiene.find_host_path_leak(dup_prefix + synth_key + "'"))
        synth_payload = f'{{"{synth_key}": 1, "{synth_key}": 2}}'.encode("utf-8")
        res_synth = ebo.verify_v8_bundle_bytes([("ok.json", synth_payload)])
        self.assertIs(res_synth["valid"], False)
        self.assertIs(res_synth["unsafe_io"], True)
        self.assertEqual(len(res_synth["errors"]), 1)
        self.assertTrue(res_synth["errors"][0].endswith("<host>..."), res_synth["errors"][0])
        self.assertIsNone(cli_hygiene.find_host_path_leak(res_synth["errors"][0]))
        #    (b) lone-surrogate display name still rejected cleanly with zero leaks.
        res_surr = ebo.verify_v8_bundle_bytes(
            [("bad\udcffname.json", b'{"schema": "bad-schema", "k": "/' + b'home/alice/secret"}\n')]
        )
        self.assertIs(res_surr["valid"], False)
        self.assertEqual(res_surr["artifacts"][0]["name"], "<invalid-path>")
        encoded = cli_hygiene.canonical_json_bytes(res_surr).decode("utf-8")
        self.assertNotIn("alice", encoded)
        self.assertIsNone(cli_hygiene.find_host_path_leak(encoded))


@unittest.skipUnless(shutil.which("node"), "node not available for 3-way JS/Oracle/CLI parity")
class ExplorerReportVerifyThreeWayParityTests(unittest.TestCase):
    """3-way check-by-check parity: in-page JS verifyReportBundle <-> Oracle <-> CLI subprocess."""

    SHARED_CHECKS = (
        "strict_json",
        "schema_and_fail_closed",
        "hygiene_and_privacy",
        "internal_conservation",
        "lineage_consistency",
    )

    @staticmethod
    def _load_explorer_js_and_fixture() -> tuple[str, dict]:
        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _node_harness.extract_audit_engine_js(html)
        marker = '<script id="explorer-data" type="application/json">'
        start = html.find(marker)
        if start == -1:
            raise AssertionError("missing embedded explorer-data JSON")
        start += len(marker)
        end = html.find("</script>", start)
        data = json.loads(html[start:end].replace("<\\/", "</"))
        fx = next((f for f in data["fixtures"] if f["id"] == "handoffs-deps"), data["fixtures"][0])
        return engine_js, fx

    def _run_js_verify_batch(self, engine_js: str, cases: list[dict]) -> dict[str, dict]:
        js_harness = (
            engine_js
            + "\nconst batch = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const out = batch.map(c => {\n"
            + "  const items = c.items.map(it => ({ name: it.name, bytes: Uint8Array.from(Buffer.from(it.b64, 'base64')) }));\n"
            + "  const res = verifyReportBundle(items, c.options || {});\n"
            + "  return {\n"
            + "    label: c.label,\n"
            + "    valid: res.valid,\n"
            + "    unsafe_io: res.unsafe_io,\n"
            + "    checks: res.checks,\n"
            + "    artifacts: res.artifacts.map(a => ({\n"
            + "      name: a.name, schema: a.schema, bytes: a.bytes, sha256: a.sha256, valid: a.valid\n"
            + "    })),\n"
            + "    lineage: {\n"
            + "      diff_matched_side: res.lineage && res.lineage.diff_matched_side !== undefined ? res.lineage.diff_matched_side : null,\n"
            + "      series_matched_bundles: res.lineage && res.lineage.series_matched_bundles !== undefined ? res.lineage.series_matched_bundles : null,\n"
            + "      series_matched_transition: res.lineage && res.lineage.series_matched_transition !== undefined ? res.lineage.series_matched_transition : null,\n"
            + "    },\n"
            + "    errors: res.errors,\n"
            + "  };\n"
            + "});\n"
            + "process.stdout.write(JSON.stringify(out));\n"
        )
        proc = _node_harness.run_node_script(js_harness, stdin_text=json.dumps(cases))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return {entry["label"]: entry for entry in json.loads(proc.stdout)}

    def _run_cli_verify(self, cli_args: list[str]) -> tuple[int, dict]:
        proc = subprocess.run(
            [sys.executable, "-B", "explorer_report_verify.py", "verify", *cli_args, "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertTrue(proc.stdout.strip(), f"CLI produced empty stdout (rc={proc.returncode}): {proc.stderr}")
        return proc.returncode, json.loads(proc.stdout)

    def _assert_3way_equal(
        self,
        *,
        label: str,
        js_res: dict,
        oracle_res: dict,
        cli_rc: int,
        cli_res: dict,
        expected_valid: bool,
        expected_unsafe_io: bool,
        expected_failed_check: str | None = None,
        check_lineage_extras: bool = False,
    ) -> None:
        expected_rc = 0 if expected_valid else (2 if expected_unsafe_io else 1)
        self.assertEqual(cli_rc, expected_rc, f"{label}: cli rc={cli_rc}, errors={cli_res.get('errors')}")
        self.assertIs(js_res["valid"], expected_valid, f"{label} JS errors={js_res['errors']}")
        self.assertIs(oracle_res["valid"], expected_valid, f"{label} Oracle errors={oracle_res['errors']}")
        self.assertIs(cli_res["valid"], expected_valid, f"{label} CLI errors={cli_res['errors']}")
        self.assertIs(js_res["unsafe_io"], expected_unsafe_io, label)
        self.assertIs(oracle_res["unsafe_io"], expected_unsafe_io, label)
        self.assertIs(cli_res["unsafe_io"], expected_unsafe_io, label)

        for ck in self.SHARED_CHECKS:
            self.assertEqual(
                js_res["checks"][ck],
                oracle_res["checks"][ck],
                f"{label} check {ck}: js={js_res['checks'][ck]} oracle={oracle_res['checks'][ck]}",
            )
            self.assertEqual(
                oracle_res["checks"][ck],
                cli_res["checks"][ck],
                f"{label} check {ck}: oracle={oracle_res['checks'][ck]} cli={cli_res['checks'][ck]}",
            )
            if expected_valid:
                self.assertEqual(cli_res["checks"][ck], erv.CHECK_PASS, f"{label}: {ck}")

        if expected_failed_check is not None:
            self.assertEqual(
                js_res["checks"][expected_failed_check],
                erv.CHECK_FAIL,
                f"{label}: expected JS check {expected_failed_check}=fail, got {js_res['checks']}",
            )
            self.assertEqual(
                oracle_res["checks"][expected_failed_check],
                erv.CHECK_FAIL,
                f"{label}: expected Oracle check {expected_failed_check}=fail, got {oracle_res['checks']}",
            )
            self.assertEqual(
                cli_res["checks"][expected_failed_check],
                erv.CHECK_FAIL,
                f"{label}: expected CLI check {expected_failed_check}=fail, got {cli_res['checks']}",
            )

        def _art_sig(res_obj: dict) -> list[tuple]:
            return sorted(
                (a["name"], a["schema"], a["bytes"], a["sha256"], bool(a["valid"]))
                for a in res_obj["artifacts"]
            )

        self.assertEqual(_art_sig(js_res), _art_sig(oracle_res), f"{label}: JS vs Oracle artifacts")
        self.assertEqual(_art_sig(oracle_res), _art_sig(cli_res), f"{label}: Oracle vs CLI artifacts")

        if check_lineage_extras:
            for lk in ("diff_matched_side", "series_matched_bundles", "series_matched_transition"):
                self.assertEqual(
                    js_res["lineage"].get(lk),
                    oracle_res["lineage"].get(lk),
                    f"{label} lineage.{lk}: js vs oracle",
                )
                self.assertEqual(
                    oracle_res["lineage"].get(lk),
                    cli_res["lineage"].get(lk),
                    f"{label} lineage.{lk}: oracle vs cli",
                )

    def test_3way_parity_section10_previews_standalone_codropped_and_tampered(self) -> None:
        engine_js, fx = self._load_explorer_js_and_fixture()

        # Generate all 3 Section 10 synthetic previews + matching handoffs document from JS.
        gen_js = (
            engine_js
            + "\nconst fx = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const enc = new TextEncoder();\n"
            + "const hText = JSON.stringify({ schema: AUDIT_SCHEMA_ID, scenarios: fx.scenarios }, null, 2) + '\\n';\n"
            + "const hBytes = enc.encode(hText);\n"
            + "const previews = {};\n"
            + "for (const k of ['export', 'diff', 'series']) {\n"
            + "  const p = buildSyntheticSamplePreview(k, fx);\n"
            + "  previews[k] = { filename: p.filename, payload: p.payload, text: JSON.stringify(p.payload, null, 2) + '\\n' };\n"
            + "}\n"
            + "process.stdout.write(JSON.stringify({\n"
            + "  handoffsName: previews.export.payload.inputs.handoffs.copied_as,\n"
            + "  handoffsText: hText,\n"
            + "  handoffsSha: sha256Hex(hBytes),\n"
            + "  handoffsBytes: hBytes.byteLength,\n"
            + "  previews,\n"
            + "}));\n"
        )
        gen_proc = _node_harness.run_node_script(gen_js, stdin_text=json.dumps(fx))
        self.assertEqual(gen_proc.returncode, 0, gen_proc.stderr)
        gen = json.loads(gen_proc.stdout)

        h_name: str = gen["handoffsName"]
        h_bytes: bytes = gen["handoffsText"].encode("utf-8")
        h_sha: str = gen["handoffsSha"]
        self.assertEqual(h_sha, hashlib.sha256(h_bytes).hexdigest())
        self.assertEqual(gen["handoffsBytes"], len(h_bytes))

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_path = tmp / h_name
            h_path.write_bytes(h_bytes)

            js_batch: list[dict] = []
            specs: list[dict] = []

            def _add_case(
                *,
                label: str,
                items: list[tuple[str, bytes]],
                js_opts: dict,
                oracle_kwargs: dict,
                cli_args: list[str],
                expected_valid: bool,
                expected_unsafe_io: bool,
                expected_failed_check: str | None = None,
            ) -> None:
                js_batch.append(
                    {
                        "label": label,
                        "items": [
                            {"name": n, "b64": base64.b64encode(b).decode("ascii")}
                            for n, b in items
                        ],
                        "options": js_opts,
                    }
                )
                specs.append(
                    {
                        "label": label,
                        "items": items,
                        "oracle_kwargs": oracle_kwargs,
                        "cli_args": cli_args,
                        "expected_valid": expected_valid,
                        "expected_unsafe_io": expected_unsafe_io,
                        "expected_failed_check": expected_failed_check,
                    }
                )

            for kind in ("export", "diff", "series"):
                p_info = gen["previews"][kind]
                p_name = p_info["filename"]
                p_bytes = p_info["text"].encode("utf-8")
                p_path = tmp / p_name
                p_path.write_bytes(p_bytes)

                # 1. Standalone preview
                _add_case(
                    label=f"preview-{kind}-standalone",
                    items=[(p_name, p_bytes)],
                    js_opts={},
                    oracle_kwargs={},
                    cli_args=[str(p_path)],
                    expected_valid=True,
                    expected_unsafe_io=False,
                )

                # 2. Handoff-co-dropped preview
                hf_rec = {"name": h_name, "bytes": len(h_bytes), "sha256": h_sha}
                if kind == "export":
                    js_codrop_opts = {
                        "handoffsSha256": h_sha,
                        "handoffsBytes": len(h_bytes),
                        "handoffFiles": [hf_rec],
                    }
                    oracle_codrop_kw = {
                        "handoffs_sha256": h_sha,
                        "handoffs_bytes": len(h_bytes),
                        "handoff_files": [hf_rec],
                    }
                else:
                    js_codrop_opts = {"handoffFiles": [hf_rec]}
                    oracle_codrop_kw = {"handoff_files": [hf_rec]}
                _add_case(
                    label=f"preview-{kind}-codropped-handoffs",
                    items=[(p_name, p_bytes)],
                    js_opts=js_codrop_opts,
                    oracle_kwargs=oracle_codrop_kw,
                    cli_args=[str(p_path), str(h_path)],
                    expected_valid=True,
                    expected_unsafe_io=False,
                )

                # 3. Tampered conservation preview
                tamp_cons = copy.deepcopy(p_info["payload"])
                if kind == "export":
                    tamp_cons["bundle"]["total_bytes"] += 1
                elif kind == "diff":
                    tamp_cons["summary"]["regression_count"] += 1
                else:
                    tamp_cons["summary"]["total_step_regressions"] += 1
                tc_name = f"tampered-cons-{kind}.json"
                tc_bytes = cli_hygiene.canonical_json_bytes(tamp_cons)
                tc_path = tmp / tc_name
                tc_path.write_bytes(tc_bytes)
                _add_case(
                    label=f"preview-{kind}-tampered-conservation",
                    items=[(tc_name, tc_bytes)],
                    js_opts={},
                    oracle_kwargs={},
                    cli_args=[str(tc_path)],
                    expected_valid=False,
                    expected_unsafe_io=False,
                    expected_failed_check="internal_conservation",
                )

                # 4. Tampered hygiene preview (host-path leak in notes)
                tamp_hyg = copy.deepcopy(p_info["payload"])
                tamp_hyg["notes"][0] = "leaked /" + "home/alice/secret.json"
                th_name = f"tampered-hygiene-{kind}.json"
                th_bytes = cli_hygiene.canonical_json_bytes(tamp_hyg)
                th_path = tmp / th_name
                th_path.write_bytes(th_bytes)
                _add_case(
                    label=f"preview-{kind}-tampered-hygiene",
                    items=[(th_name, th_bytes)],
                    js_opts={},
                    oracle_kwargs={},
                    cli_args=[str(th_path)],
                    expected_valid=False,
                    expected_unsafe_io=False,
                    expected_failed_check="hygiene_and_privacy",
                )

            # 5. Tampered export lineage with co-dropped handoffs (mismatching SHA-256)
            bad_lin = copy.deepcopy(gen["previews"]["export"]["payload"])
            bad_lin["inputs"]["handoffs"]["sha256"] = "0" * 64
            bad_lin["self_verification"]["lineage"]["primary_handoffs_sha256"] = "0" * 64
            bad_lin["self_verification"]["lineage"]["expect_handoffs_sha256"] = "0" * 64
            for mf in bad_lin["bundle"]["files"]:
                if mf["role"] == "handoffs":
                    mf["sha256"] = "0" * 64
            bl_name = "tampered-lineage-export.json"
            bl_bytes = cli_hygiene.canonical_json_bytes(bad_lin)
            bl_path = tmp / bl_name
            bl_path.write_bytes(bl_bytes)
            _add_case(
                label="preview-export-tampered-lineage",
                items=[(bl_name, bl_bytes)],
                js_opts={
                    "handoffsSha256": h_sha,
                    "handoffsBytes": len(h_bytes),
                    "handoffFiles": [{"name": h_name, "bytes": len(h_bytes), "sha256": h_sha}],
                },
                oracle_kwargs={
                    "handoffs_sha256": h_sha,
                    "handoffs_bytes": len(h_bytes),
                    "handoff_files": [{"name": h_name, "bytes": len(h_bytes), "sha256": h_sha}],
                },
                cli_args=[str(bl_path), str(h_path)],
                expected_valid=False,
                expected_unsafe_io=False,
                expected_failed_check="lineage_consistency",
            )

            # 6. Strict JSON duplicate-key hazard (unsafe_io=True, strict_json=fail across all 3)
            dup_name = "dup-key.json"
            dup_bytes = b'{"a": 1, "a": 2}\n'
            dup_path = tmp / dup_name
            dup_path.write_bytes(dup_bytes)
            _add_case(
                label="strict-json-duplicate-key",
                items=[(dup_name, dup_bytes)],
                js_opts={},
                oracle_kwargs={},
                cli_args=[str(dup_path)],
                expected_valid=False,
                expected_unsafe_io=True,
                expected_failed_check="strict_json",
            )

            js_by_label = self._run_js_verify_batch(engine_js, js_batch)
            for spec in specs:
                with self.subTest(case=spec["label"]):
                    oracle_res = ebo.verify_v8_bundle_bytes(spec["items"], **spec["oracle_kwargs"])
                    cli_rc, cli_res = self._run_cli_verify(spec["cli_args"])
                    self._assert_3way_equal(
                        label=spec["label"],
                        js_res=js_by_label[spec["label"]],
                        oracle_res=oracle_res,
                        cli_rc=cli_rc,
                        cli_res=cli_res,
                        expected_valid=spec["expected_valid"],
                        expected_unsafe_io=spec["expected_unsafe_io"],
                        expected_failed_check=spec["expected_failed_check"],
                    )

    def test_3way_parity_real_multifile_bundles_and_intentional_deep_delegation_divergence(
        self,
    ) -> None:
        engine_js, _ = self._load_explorer_js_and_fixture()

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            h_base = ROOT / "handoffs.json"
            h_del = ROOT / "handoffs-with-delayed-evidence.json"
            h_deps = ROOT / "handoffs-with-dependencies.json"

            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            receipt_a_obj = _export_fast_bundle(
                handoffs_path=h_base, out_dir=dir_a, receipt_out=rcpt_a
            )

            dir_b = tmp / "bundle-b"
            rcpt_b = tmp / "receipt-b.json"
            _export_fast_bundle(
                handoffs_path=h_del,
                out_dir=dir_b,
                receipt_out=rcpt_b,
                as_of=40,
                compare_from=30,
                shift_start=40,
                shift_end=60,
            )

            dir_full = tmp / "bundle-full"
            rcpt_full = tmp / "receipt-full.json"
            _export_fast_bundle(
                handoffs_path=h_deps,
                baseline_path=h_base,
                out_dir=dir_full,
                receipt_out=rcpt_full,
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
            )

            diff_ab = abd.diff_bundles(
                before_dir=dir_a,
                after_dir=dir_b,
                replay=False,
                check_generator_sha256=False,
                repo_root=ROOT,
            )
            self.assertIs(diff_ab["valid"], True, diff_ab["errors"])
            diff_path = _write_json(tmp / "diff-ab.json", diff_ab)

            ser_aba = abs_mod.analyze_series(
                [("a0", dir_a), ("b1", dir_b), ("a2", dir_a)],
                replay=False,
                check_generator_sha256=False,
                repo_root=ROOT,
            )
            self.assertIs(ser_aba["valid"], True, ser_aba["errors"])
            ser_path = _write_json(tmp / "series-aba.json", ser_aba)

            def _dir_items_and_handoffs(bdir: Path) -> tuple[list[tuple[str, bytes]], list[dict]]:
                rep_items: list[tuple[str, bytes]] = []
                hf_list: list[dict] = []
                for p in sorted(bdir.glob("*.json")):
                    raw = p.read_bytes()
                    parsed = json.loads(raw.decode("utf-8"))
                    if parsed.get("schema") == ebo.SCHEMA_HANDOFFS:
                        hf_list.append(
                            {
                                "name": p.name,
                                "bytes": len(raw),
                                "sha256": hashlib.sha256(raw).hexdigest(),
                            }
                        )
                    else:
                        rep_items.append((p.name, raw))
                return rep_items, hf_list

            a_items, a_hfs = _dir_items_and_handoffs(dir_a)
            full_items, full_hfs = _dir_items_and_handoffs(dir_full)
            a_h = a_hfs[0]
            h_deps_sha = hashlib.sha256(h_deps.read_bytes()).hexdigest()
            h_base_sha = hashlib.sha256(h_base.read_bytes()).hexdigest()
            full_primary = next(h for h in full_hfs if h["sha256"] == h_deps_sha)
            full_base = next(h for h in full_hfs if h["sha256"] == h_base_sha)

            # Build intentional deep-delegation divergence bundle (inner triage conservation tamper)
            tamper_dir = tmp / "bundle-tamper"
            shutil.copytree(dir_a, tamper_dir)
            triage_p = tamper_dir / "04-review-triage.json"
            triage_obj = json.loads(triage_p.read_text(encoding="utf-8"))
            triage_obj["summary"]["untriaged_persistent_count"] += 1
            triage_bytes = cli_hygiene.canonical_json_bytes(triage_obj)
            triage_p.write_bytes(triage_bytes)

            tampered_rcpt = copy.deepcopy(receipt_a_obj)
            for mf in tampered_rcpt["bundle"]["files"]:
                if mf["name"] == "04-review-triage.json":
                    mf["bytes"] = len(triage_bytes)
                    mf["sha256"] = hashlib.sha256(triage_bytes).hexdigest()
            tampered_rcpt["bundle"]["total_bytes"] = sum(
                mf["bytes"] for mf in tampered_rcpt["bundle"]["files"]
            )
            rcpt_tampered = _write_json(tmp / "receipt-tampered.json", tampered_rcpt)
            tamper_items, tamper_hfs = _dir_items_and_handoffs(tamper_dir)
            tamper_h = tamper_hfs[0]

            parity_cases = [
                {
                    "label": "real-dir-only",
                    "items": a_items,
                    "js_opts": {
                        "handoffsSha256": a_h["sha256"],
                        "handoffsBytes": a_h["bytes"],
                        "handoffFiles": a_hfs,
                    },
                    "oracle_kwargs": {
                        "handoffs_sha256": a_h["sha256"],
                        "handoffs_bytes": a_h["bytes"],
                        "handoff_files": a_hfs,
                    },
                    "cli_args": [str(dir_a)],
                    "lineage_extras": False,
                },
                {
                    "label": "real-dir-plus-export-receipt",
                    "items": a_items + [(rcpt_a.name, rcpt_a.read_bytes())],
                    "js_opts": {
                        "handoffsSha256": a_h["sha256"],
                        "handoffsBytes": a_h["bytes"],
                        "handoffFiles": a_hfs,
                    },
                    "oracle_kwargs": {
                        "handoffs_sha256": a_h["sha256"],
                        "handoffs_bytes": a_h["bytes"],
                        "handoff_files": a_hfs,
                    },
                    "cli_args": [str(dir_a), str(rcpt_a)],
                    "lineage_extras": False,
                },
                {
                    "label": "real-full-6-report-plus-export-receipt",
                    "items": full_items + [(rcpt_full.name, rcpt_full.read_bytes())],
                    "js_opts": {
                        "handoffsSha256": full_primary["sha256"],
                        "handoffsBytes": full_primary["bytes"],
                        "baselineSha256": full_base["sha256"],
                        "baselineBytes": full_base["bytes"],
                        "candidateSha256": full_primary["sha256"],
                        "candidateBytes": full_primary["bytes"],
                        "handoffFiles": full_hfs,
                    },
                    "oracle_kwargs": {
                        "handoffs_sha256": full_primary["sha256"],
                        "handoffs_bytes": full_primary["bytes"],
                        "baseline_sha256": full_base["sha256"],
                        "baseline_bytes": full_base["bytes"],
                        "candidate_sha256": full_primary["sha256"],
                        "candidate_bytes": full_primary["bytes"],
                        "handoff_files": full_hfs,
                    },
                    "cli_args": [str(dir_full), str(rcpt_full)],
                    "lineage_extras": False,
                },
                {
                    "label": "real-bundle-diff-standalone",
                    "items": [(diff_path.name, diff_path.read_bytes())],
                    "js_opts": {},
                    "oracle_kwargs": {},
                    "cli_args": [str(diff_path)],
                    "lineage_extras": True,
                },
                {
                    "label": "real-bundle-series-standalone",
                    "items": [(ser_path.name, ser_path.read_bytes())],
                    "js_opts": {},
                    "oracle_kwargs": {},
                    "cli_args": [str(ser_path)],
                    "lineage_extras": True,
                },
                {
                    "label": "real-diff-plus-series-codrop",
                    "items": [
                        (diff_path.name, diff_path.read_bytes()),
                        (ser_path.name, ser_path.read_bytes()),
                    ],
                    "js_opts": {},
                    "oracle_kwargs": {},
                    "cli_args": [str(diff_path), str(ser_path)],
                    "lineage_extras": True,
                },
                {
                    "label": "real-dir-plus-diff-and-series-codrop",
                    "items": a_items
                    + [
                        (diff_path.name, diff_path.read_bytes()),
                        (ser_path.name, ser_path.read_bytes()),
                    ],
                    "js_opts": {
                        "handoffsSha256": a_h["sha256"],
                        "handoffsBytes": a_h["bytes"],
                        "handoffFiles": a_hfs,
                    },
                    "oracle_kwargs": {
                        "handoffs_sha256": a_h["sha256"],
                        "handoffs_bytes": a_h["bytes"],
                        "handoff_files": a_hfs,
                    },
                    "cli_args": [str(dir_a), str(diff_path), str(ser_path)],
                    "lineage_extras": True,
                },
            ]

            deep_case = {
                "label": "intentional-deep-delegation-divergence",
                "items": tamper_items + [(rcpt_tampered.name, rcpt_tampered.read_bytes())],
                "js_opts": {
                    "handoffsSha256": tamper_h["sha256"],
                    "handoffsBytes": tamper_h["bytes"],
                    "handoffFiles": tamper_hfs,
                },
                "oracle_kwargs": {
                    "handoffs_sha256": tamper_h["sha256"],
                    "handoffs_bytes": tamper_h["bytes"],
                    "handoff_files": tamper_hfs,
                },
                "cli_args": [str(tamper_dir), str(rcpt_tampered)],
            }

            js_batch = [
                {
                    "label": c["label"],
                    "items": [
                        {"name": n, "b64": base64.b64encode(b).decode("ascii")}
                        for n, b in c["items"]
                    ],
                    "options": c["js_opts"],
                }
                for c in [*parity_cases, deep_case]
            ]
            js_by_label = self._run_js_verify_batch(engine_js, js_batch)

            for case in parity_cases:
                with self.subTest(case=case["label"]):
                    oracle_res = ebo.verify_v8_bundle_bytes(case["items"], **case["oracle_kwargs"])
                    cli_rc, cli_res = self._run_cli_verify(case["cli_args"])
                    self._assert_3way_equal(
                        label=case["label"],
                        js_res=js_by_label[case["label"]],
                        oracle_res=oracle_res,
                        cli_rc=cli_rc,
                        cli_res=cli_res,
                        expected_valid=True,
                        expected_unsafe_io=False,
                        check_lineage_extras=case["lineage_extras"],
                    )

            # Intentional deep-delegation boundary: raw shallow Oracle passes inner analytical
            # conservation tamper, while BOTH in-page JS verifyReportBundle() AND CLI
            # explorer_report_verify.py catch it with identical check-by-check verdicts!
            with self.subTest(case=deep_case["label"]):
                js_deep = js_by_label[deep_case["label"]]
                oracle_deep = ebo.verify_v8_bundle_bytes(
                    deep_case["items"], **deep_case["oracle_kwargs"]
                )
                cli_rc, cli_deep = self._run_cli_verify(deep_case["cli_args"])

                # 1. Raw shallow Oracle intentionally passes inner analytical conservation tamper.
                self.assertIs(oracle_deep["valid"], True, oracle_deep["errors"])
                for ck in self.SHARED_CHECKS:
                    self.assertEqual(oracle_deep["checks"][ck], "pass")

                # 2. Both in-page JS and CLI catch it with exact check-by-check parity!
                self.assertEqual(cli_rc, 1)
                self.assertIs(js_deep["valid"], False)
                self.assertIs(cli_deep["valid"], False)
                self.assertIs(js_deep["unsafe_io"], False)
                self.assertIs(cli_deep["unsafe_io"], False)
                for ck in self.SHARED_CHECKS:
                    self.assertEqual(
                        js_deep["checks"][ck],
                        cli_deep["checks"][ck],
                        f"deep tamper check {ck}: js={js_deep['checks'][ck]} cli={cli_deep['checks'][ck]}",
                    )
                self.assertEqual(cli_deep["checks"]["strict_json"], erv.CHECK_PASS)
                self.assertEqual(cli_deep["checks"]["schema_and_fail_closed"], erv.CHECK_PASS)
                self.assertEqual(cli_deep["checks"]["hygiene_and_privacy"], erv.CHECK_PASS)
                self.assertEqual(cli_deep["checks"]["internal_conservation"], erv.CHECK_FAIL)
                self.assertEqual(cli_deep["checks"]["lineage_consistency"], erv.CHECK_PASS)
                triage_js = next(a for a in js_deep["artifacts"] if a["name"] == "04-review-triage.json")
                triage_or = next(a for a in oracle_deep["artifacts"] if a["name"] == "04-review-triage.json")
                triage_cli = next(a for a in cli_deep["artifacts"] if a["name"] == "04-review-triage.json")
                self.assertIs(triage_or["valid"], True)
                self.assertIs(triage_js["valid"], False)
                self.assertIs(triage_cli["valid"], False)
                self.assertEqual(cli_deep["summary"]["deep_analytical_verified_count"], 3)

    def test_3way_parity_display_names_core_16mib_cap_and_surrogate_errors(self) -> None:
        import strict_dir_inputs as sdi

        engine_js, _ = self._load_explorer_js_and_fixture()

        # 1. 3-way display-name parity across bare-home, BOM, UNC, WSL, surrogates, and C0/DEL/C1 controls.
        # Encode raw test strings as UTF-16 code-unit arrays so lone surrogates cross JSON intact.
        disp_cases = [
            ("/" + "home/alice", "<redacted>"),
            ("\\" + "home\\alice", "<redacted>"),
            ("/" + "home/alice/", "<redacted>"),
            ("/" + "home/\ufeffalice", "<redacted>"),
            ("/" + "home/\u0085alice", "<redacted>"),
            ("/" + "home/\u0085alice/secret.json", "secret.json"),
            ("/" + "Users/bob", "<redacted>"),
            ("\\" + "Users\\bob", "<redacted>"),
            ("C:\\" + "Users\\Jane Doe", "<redacted>"),
            ("C:\\" + "Users\\alice\\", "<redacted>"),
            ("C:\\" + "Users\\\talice", "<redacted>"),
            ("C:\\" + "Users\\\nalice", "<redacted>"),
            ("C:\\" + "Users\\\ralice", "<redacted>"),
            ("C:\\" + "Users\\\x0balice", "<redacted>"),
            ("C:\\" + "Users\\\x0calice", "<redacted>"),
            ("C:\\" + "Users\\\x1calice", "<redacted>"),
            ("C:\\" + "Users\\\x1falice", "<redacted>"),
            ("C:\\" + "Users\\\x85alice", "<redacted>"),
            ("\\\\wsl.localhost\\Ubuntu\\" + "home\\alice", "<redacted>"),
            ("/" + "workspace", "<redacted>"),
            ("/" + "workspace\x07foo", "<redacted>"),
            ("/" + "work\x07space", "<redacted>"),
            ("/" + "ho\x07me/alice", "<redacted>"),
            ("/" + "home/alice/project/report.json", "report.json"),
            ("C:\\" + "Users\\Jane Doe\\report.json", "report.json"),
            ("dir/bad\x07\n\x1b\x7f\x9bfile.json", "badfile.json"),
            ("dir/\x07\x1b\x7f", "<file>"),
            ("/", "<file>"),
            ("\\", "<file>"),
            ("", "<invalid-path>"),
            ("bad\x00.json", "<invalid-path>"),
            ("bad\ud800.json", "<invalid-path>"),
            ("bad\udcff.json", "<invalid-path>"),
            ("/" + "ho\ud800me/alice", "<invalid-path>"),
            ("report-\U0001f680.json", "report-\U0001f680.json"),
        ]

        def _to_utf16_units(s: str) -> list[int]:
            units: list[int] = []
            for ch in s:
                cp = ord(ch)
                if cp <= 0xFFFF:
                    units.append(cp)
                else:
                    cp2 = cp - 0x10000
                    units.append(0xD800 + (cp2 >> 10))
                    units.append(0xDC00 + (cp2 & 0x3FF))
            return units

        # Non-vacuous Part 3 error-finalization inputs:
        # (a) surviving lone surrogate outside host path -> exact escaped "\udcff"
        plain_surr_raw = "bad \udcff err"
        # (b) true post-truncation host-path synthesizer: clean BEFORE truncation, matches "/workspace" AFTER
        post_trunc_synth_raw = "a" * 387 + "/" + "work" + "spaceXXXXXtail"
        self.assertIsNone(cli_hygiene.find_host_path_leak(post_trunc_synth_raw))
        # (c) astral UTF-16 pair straddling REPORT_MAX_ERROR_CHARS - 3 (397) boundary
        astral_boundary_raw = "a" * 396 + "\U0001f680" + "zzzz"
        # (d) lone-surrogate-split host path for _cleanDl / _vn / rawCliName rejection
        surr_split_host_raw = "/" + "ho\ud800me/alice"

        js_script = (
            engine_js
            + "\nconst inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const fromUnits = us => String.fromCharCode(...us);\n"
            + "const dispResults = inp.dispUnits.map(us => {\n"
            + "  const raw = fromUnits(us);\n"
            + "  const bRes = verifyReportBundle([{ name: raw, bytes: new Uint8Array([123, 125]) }], {});\n"
            + "  return { direct: _rSafeDisplayName(raw), artName: bRes.artifacts[0].name };\n"
            + "});\n"
            + "const nullNameRes = verifyReportBundle([{ name: null, bytes: new Uint8Array([123, 125]) }], {});\n"
            + "const malNullItem = verifyReportBundle([null], {});\n"
            + "const malStrItems = verifyReportBundle('abc', {});\n"
            + "const fourMiB = REPORT_MAX_ARTIFACT_BYTES;\n"
            + "const chunk = new Uint8Array(fourMiB);\n"
            + "chunk.fill(32); chunk[fourMiB - 2] = 123; chunk[fourMiB - 1] = 125;\n"
            + "const fourItems = Array.from({ length: 4 }, (_, i) => ({ name: 'p-' + i + '.json', bytes: chunk }));\n"
            + "const dummySha = '0'.repeat(64), baseSha = '1'.repeat(64), candSha = '2'.repeat(64);\n"
            + "const badHfType = verifyReportBundle([{ name: 'a.json', bytes: new Uint8Array([123, 125]) }], { handoffFiles: 'abc' });\n"
            + "const tooManyHf = verifyReportBundle([{ name: 'a.json', bytes: new Uint8Array([123, 125]) }], { handoffFiles: Array.from({ length: REPORT_MAX_HANDOFFS_SOURCES + 1 }, (_, i) => ({ name: 'h-' + i + '.json', bytes: 10, sha256: dummySha })) });\n"
            + "// Prove zero display-name formatting, hashing, or JSON parsing before over-cap rejection.\n"
            + "const _origSha = sha256Hex, _origParse = parseStrictJsonBytes, _origDisp = _rSafeDisplayName;\n"
            + "let _parseStubCalls = 0;\n"
            + "let capOver5, capHFiles, capHBytes, capBBytes, capCBytes, scalarOverWithHFiles, capUnsafe2p53, capBigIntHuge, capInfinity;\n"
            + "try {\n"
            + "  sha256Hex = () => { throw new Error('must not hash over-cap bundle'); };\n"
            + "  parseStrictJsonBytes = () => { _parseStubCalls += 1; throw new Error('must not parse over-cap bundle'); };\n"
            + "  _rSafeDisplayName = () => { throw new Error('must not format names before cap'); };\n"
            + "  capOver5 = verifyReportBundle(Array.from({ length: 5 }, (_, i) => ({ name: 'p-' + i + '.json', bytes: chunk })), {});\n"
            + "  capHFiles = verifyReportBundle(fourItems, { handoffFiles: [{ name: '/' + 'home/alice', bytes: 1, sha256: dummySha }] });\n"
            + "  capHBytes = verifyReportBundle(fourItems, { handoffsSha256: dummySha, handoffsBytes: 1 });\n"
            + "  capBBytes = verifyReportBundle(fourItems, { baselineSha256: dummySha, baselineBytes: 1 });\n"
            + "  capCBytes = verifyReportBundle(fourItems, { candidateSha256: dummySha, candidateBytes: 1 });\n"
            + "  scalarOverWithHFiles = verifyReportBundle(\n"
            + "    [{ name: 'a.json', bytes: new Uint8Array([123, 125]) }],\n"
            + "    { handoffFiles: [{ name: 'h.json', bytes: 100, sha256: dummySha }], handoffsSha256: dummySha, handoffsBytes: REPORT_MAX_BUNDLE_BYTES }\n"
            + "  );\n"
            + "  capUnsafe2p53 = verifyReportBundle([{ name: 'a.json', bytes: new Uint8Array([123, 125]) }], { handoffsSha256: dummySha, handoffsBytes: 2 ** 53 });\n"
            + "  capBigIntHuge = verifyReportBundle([{ name: 'a.json', bytes: new Uint8Array([123, 125]) }], { handoffsSha256: dummySha, handoffsBytes: 10n ** 5000n });\n"
            + "  capInfinity = verifyReportBundle([{ name: 'a.json', bytes: new Uint8Array([123, 125]) }], { handoffsSha256: dummySha, handoffsBytes: Infinity });\n"
            + "} finally {\n"
            + "  sha256Hex = _origSha;\n"
            + "  parseStrictJsonBytes = _origParse;\n"
            + "  _rSafeDisplayName = _origDisp;\n"
            + "}\n"
            + "const almost = new Uint8Array(fourMiB - 25); almost.fill(32); almost[almost.length - 2] = 123; almost[almost.length - 1] = 125;\n"
            + "const exactCap = verifyReportBundle(\n"
            + "  Array.from({ length: 4 }, (_, i) => ({ name: 'e-' + i + '.json', bytes: almost })),\n"
            + "  { handoffFiles: [{ name: 'h.json', bytes: 100, sha256: dummySha }], handoffsSha256: dummySha, handoffsBytes: 100 }\n"
            + ");\n"
            + "// Valid compare bundle ~16.70 MB <= 16 MiB must NOT double-count baseline/candidate alongside handoffFiles.\n"
            + "const cmpChunk = new Uint8Array(4150000); cmpChunk.fill(32); cmpChunk[cmpChunk.length - 2] = 123; cmpChunk[cmpChunk.length - 1] = 125;\n"
            + "const cmpDedupOk = verifyReportBundle(\n"
            + "  Array.from({ length: 4 }, (_, i) => ({ name: 'c-' + i + '.json', bytes: cmpChunk })),\n"
            + "  {\n"
            + "    handoffFiles: [{ name: 'base.json', bytes: 50000, sha256: baseSha }, { name: 'cand.json', bytes: 50000, sha256: candSha }],\n"
            + "    handoffsSha256: candSha, handoffsBytes: 50000,\n"
            + "    baselineSha256: baseSha, baselineBytes: 50000,\n"
            + "    candidateSha256: candSha, candidateBytes: 50000,\n"
            + "  }\n"
            + ");\n"
            + "// Non-vacuous Part 3 error finalization, lone-surrogate fast-paths, NEL parity & _cleanDl/_vn guards.\n"
            + "const plainSurr = fromUnits(inp.plainSurrUnits);\n"
            + "const postTruncSynth = fromUnits(inp.postTruncSynthUnits);\n"
            + "const astralBoundary = fromUnits(inp.astralBoundaryUnits);\n"
            + "const surrSplitHost = fromUnits(inp.surrSplitHostUnits);\n"
            + "const manyErrs = _rBoundErrors(Array.from({ length: 200 }, (_, i) => 'err-' + i));\n"
            + "const boundParts = {\n"
            + "  plainSurr: _rBoundErrors([plainSurr]),\n"
            + "  postTruncSynth: _rBoundErrors([postTruncSynth]),\n"
            + "  astralBoundary: _rBoundErrors([astralBoundary]),\n"
            + "  astralHasLoneSurr: _rHasLoneSurrogate(_rBoundErrors([astralBoundary]).errors[0]),\n"
            + "  manyErrCount: manyErrs.errors.length,\n"
            + "  manyErrTrunc: manyErrs.truncated,\n"
            + "  manyErrLast: manyErrs.errors[manyErrs.errors.length - 1],\n"
            + "  cleanAsciiHasSurr: _rHasLoneSurrogate('clean-ascii'),\n"
            + "  validAstralHasSurr: _rHasLoneSurrogate('a\\ud83d\\ude80b'),\n"
            + "  validAstralEsc: _rEscapeLoneSurrogates('a\\ud83d\\ude80b'),\n"
            + "  loneHighBeforeAstral: _rEscapeLoneSurrogates(fromUnits([0xd800, 0xd83d, 0xde80])),\n"
            + "  loneHighAtEnd: _rHasLoneSurrogate(fromUnits([97, 0xd800])),\n"
            + "};\n"
            + "const surrGuards = {\n"
            + "  cleanDlSurrSplit: _cleanDl(surrSplitHost),\n"
            + "  sanSurrSplit: sanitizeDownloadFilename(surrSplitHost, 'report.json'),\n"
            + "  vnSurrSplit: _vn(surrSplitHost, 'src'),\n"
            + "  vnPlainSurr: _vn(plainSurr, 'src'),\n"
            + "  bomRedacted: _rRedactHostPaths('/' + 'home/\\ufeffalice'),\n"
            + "  nelRedacted: _rRedactHostPaths('/' + 'home/\\u0085alice/secret.json'),\n"
            + "  nelLeak: _rFindHostPathLeak('/' + 'home/\\u0085alice/secret.json'),\n"
            + "};\n"
            + "process.stdout.write(JSON.stringify({\n"
            + "  dispResults, nullNameArt: nullNameRes.artifacts[0].name,\n"
            + "  malNullItem, malStrItems, badHfType, tooManyHf, parseStubCalls: _parseStubCalls,\n"
            + "  capOver5, capHFiles, capHBytes, capBBytes, capCBytes,\n"
            + "  exactArtCount: exactCap.artifacts.length, exactErrors: exactCap.errors,\n"
            + "  cmpDedupArtCount: cmpDedupOk.artifacts.length, cmpDedupErrors: cmpDedupOk.errors,\n"
            + "  scalarOverWithHFiles, capUnsafe2p53, capBigIntHuge, capInfinity,\n"
            + "  boundParts, surrGuards,\n"
            + "}));\n"
        )
        proc = _node_harness.run_node_script(
            js_script,
            stdin_text=json.dumps({
                "dispUnits": [_to_utf16_units(raw) for raw, _ in disp_cases],
                "plainSurrUnits": _to_utf16_units(plain_surr_raw),
                "postTruncSynthUnits": _to_utf16_units(post_trunc_synth_raw),
                "astralBoundaryUnits": _to_utf16_units(astral_boundary_raw),
                "surrSplitHostUnits": _to_utf16_units(surr_split_host_raw),
            }),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        js_out = json.loads(proc.stdout)

        for idx, (raw_name, expected) in enumerate(disp_cases):
            with self.subTest(disp_3way=repr(raw_name)):
                py_sdi = sdi.safe_display_name(raw_name)
                py_ora = ebo._py_safe_display_name(raw_name)
                py_bundle = ebo.verify_v8_bundle_bytes([{"name": raw_name, "bytes": b"{}"}])
                js_direct = js_out["dispResults"][idx]["direct"]
                js_art = js_out["dispResults"][idx]["artName"]
                self.assertEqual(py_sdi, expected)
                self.assertEqual(py_ora, expected)
                self.assertEqual(js_direct, expected)
                self.assertEqual(py_bundle["artifacts"][0]["name"], expected)
                self.assertEqual(js_art, expected)

        # Null dict name, malformed items, non-array & over-cap handoffFiles parity.
        self.assertEqual(js_out["nullNameArt"], "<invalid-path>")
        self.assertIs(js_out["malNullItem"]["valid"], False)
        self.assertIs(js_out["malNullItem"]["unsafe_io"], True)
        self.assertEqual(js_out["malNullItem"]["artifacts"][0]["name"], "artifact-0.json")
        self.assertIs(js_out["malStrItems"]["valid"], False)
        self.assertIs(js_out["malStrItems"]["usage_error"], True)
        self.assertIs(js_out["badHfType"]["valid"], False)
        self.assertIs(js_out["badHfType"]["usage_error"], True)
        self.assertIs(js_out["badHfType"]["unsafe_io"], False)
        self.assertIs(js_out["tooManyHf"]["valid"], False)
        self.assertIs(js_out["tooManyHf"]["usage_error"], True)
        self.assertIs(js_out["tooManyHf"]["unsafe_io"], False)

        self.assertEqual(js_out["parseStubCalls"], 0)
        # 2. Core 16 MiB cumulative cap parity between JS verifyReportBundle() and Oracle verify_v8_bundle_bytes().
        four_mib = ebo.MAX_ARTIFACT_BYTES
        chunk = b" " * (four_mib - 2) + b"{}"
        dummy_sha = "0" * 64
        cap_pairs = (
            ("5x4MiB", js_out["capOver5"], ebo.verify_v8_bundle_bytes([(f"p-{i}.json", chunk) for i in range(5)]), str(5 * four_mib)),
            ("4x4MiB+handoffFiles", js_out["capHFiles"], ebo.verify_v8_bundle_bytes([(f"p-{i}.json", chunk) for i in range(4)], handoff_files=[{"name": "h.json", "bytes": 1, "sha256": dummy_sha}]), str(ebo.MAX_BUNDLE_BYTES + 1)),
            ("4x4MiB+handoffsBytes", js_out["capHBytes"], ebo.verify_v8_bundle_bytes([(f"p-{i}.json", chunk) for i in range(4)], handoffs_sha256=dummy_sha, handoffs_bytes=1), str(ebo.MAX_BUNDLE_BYTES + 1)),
            ("4x4MiB+baselineBytes", js_out["capBBytes"], ebo.verify_v8_bundle_bytes([(f"p-{i}.json", chunk) for i in range(4)], baseline_sha256=dummy_sha, baseline_bytes=1), str(ebo.MAX_BUNDLE_BYTES + 1)),
            ("4x4MiB+candidateBytes", js_out["capCBytes"], ebo.verify_v8_bundle_bytes([(f"p-{i}.json", chunk) for i in range(4)], candidate_sha256=dummy_sha, candidate_bytes=1), str(ebo.MAX_BUNDLE_BYTES + 1)),
            ("scalarOverWithHFiles", js_out["scalarOverWithHFiles"], ebo.verify_v8_bundle_bytes([("a.json", b"{}")], handoff_files=[{"name": "h.json", "bytes": 100, "sha256": dummy_sha}], handoffs_sha256=dummy_sha, handoffs_bytes=ebo.MAX_BUNDLE_BYTES), str(ebo.MAX_BUNDLE_BYTES + 102)),
            ("unsafe2p53", js_out["capUnsafe2p53"], ebo.verify_v8_bundle_bytes([("a.json", b"{}")], handoffs_sha256=dummy_sha, handoffs_bytes=2**53), str(2**53 + 2)),
            ("huge10p5000", js_out["capBigIntHuge"], ebo.verify_v8_bundle_bytes([("a.json", b"{}")], handoffs_sha256=dummy_sha, handoffs_bytes=10**5000), f">{ebo.MAX_BUNDLE_BYTES}"),
        )
        for label, js_res, py_res, exp_sz in cap_pairs:
            with self.subTest(cap_2way=label):
                self.assertIs(js_res["valid"], False)
                self.assertIs(py_res["valid"], False)
                self.assertIs(js_res["unsafe_io"], True)
                self.assertIs(py_res["unsafe_io"], True)
                self.assertIs(js_res["usage_error"], False)
                self.assertIs(py_res["usage_error"], False)
                self.assertEqual(js_res["artifacts"], [])
                self.assertEqual(py_res["artifacts"], [])
                self.assertIs(js_res["errors_truncated"], False)
                self.assertIs(py_res["errors_truncated"], False)
                self.assertEqual(js_res["checks"], py_res["checks"])
                for ck in self.SHARED_CHECKS:
                    self.assertEqual(js_res["checks"][ck], "not_evaluated")
                self.assertEqual(
                    js_res["errors"],
                    [f"bundle cumulative size ({exp_sz} bytes) exceeds REPORT_MAX_BUNDLE_BYTES ({ebo.MAX_BUNDLE_BYTES})"],
                )
                self.assertEqual(
                    py_res["errors"],
                    [f"bundle cumulative size ({exp_sz} bytes) exceeds MAX_BUNDLE_BYTES ({ebo.MAX_BUNDLE_BYTES})"],
                )

        # +Infinity byte count in JS also trips REPORT_MAX_BUNDLE_BYTES cleanly.
        self.assertIs(js_out["capInfinity"]["valid"], False)
        self.assertIs(js_out["capInfinity"]["unsafe_io"], True)
        self.assertEqual(
            js_out["capInfinity"]["errors"],
            [f"bundle cumulative size (>{ebo.MAX_BUNDLE_BYTES} bytes) exceeds REPORT_MAX_BUNDLE_BYTES ({ebo.MAX_BUNDLE_BYTES})"],
        )

        # CLI verify_report_bundle_bytes() must also serialize 10**5000 without int_max_str_digits ValueError.
        for huge_label, huge_kwargs in (
            ("handoffs_bytes", {"handoffs_sha256": dummy_sha, "handoffs_bytes": 10**5000}),
            ("handoff_files", {"handoff_files": [{"name": "h.json", "bytes": 10**5000, "sha256": dummy_sha}]}),
        ):
            with self.subTest(cli_huge_10p5000=huge_label):
                cli_huge = erv.verify_report_bundle_bytes(
                    [("a.json", b"{}")],
                    repo_root=ROOT,
                    **huge_kwargs,
                )
                self.assertIs(cli_huge["valid"], False)
                self.assertIs(cli_huge["unsafe_io"], True)
                self.assertIsNone(cli_huge["lineage"]["primary_handoffs_bytes"])
                self.assertEqual(cli_huge["summary"]["total_bytes"], 10**18)
                self.assertEqual(cli_huge["checks"]["strict_regular_file"], "fail")
                self.assertEqual(
                    cli_huge["errors"],
                    [f"bundle cumulative size (>{ebo.MAX_BUNDLE_BYTES} bytes) exceeds MAX_BUNDLE_BYTES ({ebo.MAX_BUNDLE_BYTES})"],
                )

        # Exact 16 MiB boundary and valid ~16.70 MB deduplicated compare bundle do NOT trip cumulative cap.
        self.assertEqual(js_out["exactArtCount"], 4)
        self.assertFalse(any("REPORT_MAX_BUNDLE_BYTES" in e for e in js_out["exactErrors"]))
        self.assertEqual(js_out["cmpDedupArtCount"], 4)
        self.assertFalse(any("REPORT_MAX_BUNDLE_BYTES" in e for e in js_out["cmpDedupErrors"]))

        # 3. Non-vacuous surrogate-safe, post-truncation-synthesis, astral-boundary, BOM & _cleanDl/_vn parity.
        py_plain, _ = cli_hygiene.finalize_redacted_errors([plain_surr_raw])
        self.assertEqual(py_plain, ["bad \\udcff err"])
        self.assertEqual(js_out["boundParts"]["plainSurr"]["errors"], ["bad \\udcff err"])

        py_synth, _ = cli_hygiene.finalize_redacted_errors([post_trunc_synth_raw])
        js_synth = js_out["boundParts"]["postTruncSynth"]["errors"]
        self.assertEqual(py_synth, ["a" * 387 + "<host>..."])
        self.assertEqual(js_synth, ["a" * 387 + "<host>..."])

        py_astral, _ = cli_hygiene.finalize_redacted_errors([astral_boundary_raw])
        js_astral = js_out["boundParts"]["astralBoundary"]["errors"]
        self.assertFalse(cli_hygiene.has_surrogates(py_astral[0]))
        self.assertIs(js_out["boundParts"]["astralHasLoneSurr"], False)
        self.assertLessEqual(len(js_astral[0]), cli_hygiene.MAX_ERROR_CHARS)
        self.assertEqual(js_astral[0], "a" * 396 + "...")

        self.assertEqual(js_out["boundParts"]["manyErrCount"], cli_hygiene.MAX_ERRORS)
        self.assertIs(js_out["boundParts"]["manyErrTrunc"], True)
        self.assertEqual(js_out["boundParts"]["manyErrLast"], f"err-{cli_hygiene.MAX_ERRORS - 1}")
        self.assertIs(js_out["boundParts"]["cleanAsciiHasSurr"], False)
        self.assertIs(js_out["boundParts"]["validAstralHasSurr"], False)
        self.assertEqual(js_out["boundParts"]["validAstralEsc"], "a\U0001f680b")
        self.assertEqual(js_out["boundParts"]["loneHighBeforeAstral"], "\\ud800\U0001f680")
        self.assertIs(js_out["boundParts"]["loneHighAtEnd"], True)

        self.assertEqual(js_out["surrGuards"]["cleanDlSurrSplit"], "")
        self.assertEqual(js_out["surrGuards"]["sanSurrSplit"], "report.json")
        self.assertIsNotNone(js_out["surrGuards"]["vnSurrSplit"])
        self.assertIsNotNone(js_out["surrGuards"]["vnPlainSurr"])
        self.assertEqual(js_out["surrGuards"]["bomRedacted"], "<host>")
        self.assertEqual(cli_hygiene.redact_host_paths("/" + "home/\ufeffalice"), "<host>")
        self.assertEqual(js_out["surrGuards"]["nelRedacted"], "<host>/secret.json")
        self.assertEqual(cli_hygiene.redact_host_paths("/" + "home/\u0085alice/secret.json"), "<host>/secret.json")
        self.assertEqual(js_out["surrGuards"]["nelLeak"], cli_hygiene.find_host_path_leak("/" + "home/\u0085alice/secret.json"))
        self.assertIsNotNone(js_out["surrGuards"]["nelLeak"])

    def test_wave29_stress_fuzz_standalone_codrop_and_self_check_7_adversarials(self):
        import stress_fuzz_harness as sfh

        chk = erv.evaluate_check(ROOT)
        self.assertIs(chk["valid"], True, chk["errors"])
        self.assertEqual(chk["summary"]["supported_schema_count"], 11)
        self.assertEqual(chk["summary"]["adversarial_passed_count"], 7)
        self.assertEqual(chk["summary"]["adversarial_total_count"], 7)
        self.assertFalse(cli_hygiene.contains_float(chk))

        sf_rep = sfh.evaluate_stress_report(
            dag_count=10,
            aux_count=10,
            congestion_count=32,
            seed=2026,
            bundle_pipeline_every=0,
            workers=1,
        )
        sf_bytes = cli_hygiene.canonical_json_bytes(sf_rep)

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            sf_path = tmp / "stress-fuzz.json"
            sf_path.write_bytes(sf_bytes)

            # 1. Standalone stress-fuzz/1 verification via file path
            r_sf = erv.verify_report_paths([sf_path], repo_root=ROOT)
            self.assertIs(r_sf["valid"], True, r_sf["errors"])
            self.assertFalse(cli_hygiene.contains_float(r_sf))
            self.assertEqual(r_sf["summary"]["meta_artifact_count"], 1)
            self.assertIn("python3 -B stress_fuzz_harness.py check", r_sf["replay_hint"]["commands"])

            # 2. Co-drop stress-fuzz/1 alongside an exported bundle receipt (with and without include_handoffs + --baseline)
            dir_a = tmp / "bundle-a"
            rcpt_a = tmp / "receipt-a.json"
            _export_fast_bundle(handoffs_path=ROOT / "handoffs.json", out_dir=dir_a, receipt_out=rcpt_a)
            r_co = erv.verify_report_paths([rcpt_a, sf_path], repo_root=ROOT)
            self.assertIs(r_co["valid"], True, r_co["errors"])
            self.assertFalse(cli_hygiene.contains_float(r_co))
            self.assertEqual(r_co["summary"]["meta_artifact_count"], 2)
            self.assertIn("python3 -B stress_fuzz_harness.py check", r_co["replay_hint"]["commands"])

            dir_b = tmp / "bundle-b"
            rcpt_b = tmp / "receipt-b.json"
            _export_fast_bundle(
                handoffs_path=ROOT / "handoffs-with-dependencies.json",
                baseline_path=ROOT / "handoffs.json",
                out_dir=dir_b,
                receipt_out=rcpt_b,
                include_handoffs=True,
            )
            r_co_base = erv.verify_report_paths(
                [rcpt_b, sf_path],
                handoffs_paths=[ROOT / "handoffs-with-dependencies.json"],
                baseline_path=ROOT / "handoffs.json",
                repo_root=ROOT,
            )
            self.assertIs(r_co_base["valid"], True, r_co_base["errors"])

            # 3. Standalone stress-fuzz/1 with --handoffs, co-dropped handoffs, or 2 handoffs MUST fail closed
            for label_hf, r_hf in (
                (
                    "flag_handoffs",
                    erv.verify_report_paths([sf_path], handoffs_paths=[ROOT / "handoffs.json"], repo_root=ROOT),
                ),
                (
                    "codrop_handoffs",
                    erv.verify_report_paths([ROOT / "handoffs.json", sf_path], repo_root=ROOT),
                ),
                (
                    "two_handoffs",
                    erv.verify_report_paths(
                        [ROOT / "handoffs.json", ROOT / "handoffs-with-dependencies.json", sf_path],
                        repo_root=ROOT,
                    ),
                ),
            ):
                self.assertIs(r_hf["valid"], False, label_hf)
                self.assertEqual(r_hf["checks"]["lineage_consistency"], erv.CHECK_FAIL, label_hf)

            # 4. Tampered deterministic_results_sha256 fails closed
            bad_sf = copy.deepcopy(sf_rep)
            bad_sf["deterministic_results_sha256"] = "0" * 64
            bad_path = tmp / "stress-fuzz-bad.json"
            bad_path.write_bytes(cli_hygiene.canonical_json_bytes(bad_sf))
            r_bad = erv.verify_report_paths([bad_path], repo_root=ROOT)
            self.assertIs(r_bad["valid"], False)
            self.assertEqual(r_bad["checks"]["internal_conservation"], erv.CHECK_FAIL)


if __name__ == "__main__":
    unittest.main()

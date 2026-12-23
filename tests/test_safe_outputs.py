from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import safe_outputs

ROOT = Path(__file__).resolve().parent.parent


class SafeOutputsParentValidationTests(unittest.TestCase):
    def test_validate_and_ensure_parent_dirs_happy_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "nested" / "deep" / "out.json"
            self.assertFalse(
                safe_outputs.validate_parent_dirs(target, label="out", allow_missing=True)
            )
            with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                safe_outputs.validate_parent_dirs(target, label="out", allow_missing=False)
            self.assertEqual(ctx.exception.kind, safe_outputs.KIND_PARENT_MISSING)

            safe_outputs.ensure_parent_dirs(target, label="out")
            self.assertTrue(target.parent.is_dir())
            self.assertTrue(
                safe_outputs.validate_parent_dirs(target, label="out", allow_missing=False)
            )

    def test_rejects_symlinked_parent_before_mkdir(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real"
            real.mkdir()
            link = root / "link"
            os.symlink(real, link)

            nested = link / "sub" / "out.json"
            with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                safe_outputs.ensure_parent_dirs(nested, label="out")
            self.assertEqual(ctx.exception.kind, safe_outputs.KIND_SYMLINK_PARENT)
            self.assertIn("symlink", str(ctx.exception).lower())
            self.assertFalse((real / "sub").exists())

    def test_rejects_dotdot_after_missing_directory_without_creating_anything(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real"
            real.mkdir()
            link = root / "link"
            os.symlink(real, link)

            sneaky = root / "missing" / ".." / "link" / "escaped" / "out.json"
            with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                safe_outputs.validate_parent_dirs(sneaky, label="out", allow_missing=True)
            self.assertEqual(ctx.exception.kind, safe_outputs.KIND_DOTDOT_AFTER_MISSING)
            self.assertIn("..", str(ctx.exception))

            with self.assertRaises(safe_outputs.SafeOutputError) as ctx2:
                safe_outputs.ensure_parent_dirs(sneaky, label="out")
            self.assertEqual(ctx2.exception.kind, safe_outputs.KIND_DOTDOT_AFTER_MISSING)
            self.assertFalse((root / "missing").exists())
            self.assertFalse((real / "escaped").exists())

    def test_rejects_non_directory_parent_and_invalid_path_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")

            with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                safe_outputs.ensure_parent_dirs(plain / "sub" / "out.json", label="out")
            self.assertEqual(ctx.exception.kind, safe_outputs.KIND_PARENT_NOT_DIR)

            for bad in ("", ".", "..", "/", f"{root}/", f"{root}/.", f"{root}/..", f"{root}/a\x00b"):
                with self.subTest(bad=bad):
                    with self.assertRaises(safe_outputs.SafeOutputError) as bad_ctx:
                        safe_outputs.write_atomic_bytes(
                            bad, b"ok", max_bytes=16, label="out"
                        )
                    self.assertEqual(bad_ctx.exception.kind, safe_outputs.KIND_INVALID_PATH)


class WriteAtomicBytesTests(unittest.TestCase):
    def test_atomic_create_overwrite_umask_mode_preservation_and_zero_tmp(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "a" / "b" / "report.json"

            if hasattr(os, "umask"):
                prev = os.umask(0o077)
                try:
                    written = safe_outputs.write_atomic_bytes(
                        target, b'{"ok": true}\n', max_bytes=1024, label="report"
                    )
                finally:
                    os.umask(prev)
                self.assertEqual(written, b'{"ok": true}\n')
                self.assertEqual(stat.S_IMODE(os.lstat(target).st_mode), 0o600)
            else:
                written = safe_outputs.write_atomic_bytes(
                    target, b'{"ok": true}\n', max_bytes=1024, label="report"
                )
                self.assertEqual(written, b'{"ok": true}\n')

            os.chmod(target, 0o640)
            safe_outputs.write_atomic_bytes(
                target, b'{"ok": 2}\n', max_bytes=1024, label="report"
            )
            self.assertEqual(target.read_bytes(), b'{"ok": 2}\n')
            self.assertEqual(stat.S_IMODE(os.lstat(target).st_mode), 0o640)
            self.assertEqual(list(target.parent.glob("*.tmp")), [])

    def test_atomic_enforces_byte_cap_and_limit_types_before_mkdir(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "uncreated" / "out.json"

            # Exact cap passes; cap + 1 fails before creating parent dirs.
            with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                safe_outputs.write_atomic_bytes(target, b"12345", max_bytes=4, label="out")
            self.assertEqual(ctx.exception.kind, safe_outputs.KIND_TOO_LARGE)
            self.assertFalse((root / "uncreated").exists())

            for bad_limit in (-1, True, False, "10", None):
                with self.subTest(bad_limit=bad_limit):
                    with self.assertRaises(safe_outputs.SafeOutputError) as l_ctx:
                        safe_outputs.write_atomic_bytes(
                            target, b"x", max_bytes=bad_limit, label="out"
                        )
                    self.assertEqual(l_ctx.exception.kind, safe_outputs.KIND_LIMIT)

            safe_outputs.write_atomic_bytes(target, b"1234", max_bytes=4, label="out")
            self.assertEqual(target.read_bytes(), b"1234")

    def test_atomic_rejects_symlink_dangling_symlink_dir_fifo_and_toctou_swap(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real.json"
            real.write_bytes(b"original")

            sym = root / "sym.json"
            os.symlink(real, sym)
            with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                safe_outputs.write_atomic_bytes(sym, b"new", max_bytes=64, label="out")
            self.assertEqual(ctx.exception.kind, safe_outputs.KIND_SYMLINK)
            self.assertEqual(real.read_bytes(), b"original")

            dangling = root / "dangling.json"
            os.symlink(root / "missing-target.json", dangling)
            with self.assertRaises(safe_outputs.SafeOutputError) as d_ctx:
                safe_outputs.write_atomic_bytes(dangling, b"new", max_bytes=64, label="out")
            self.assertEqual(d_ctx.exception.kind, safe_outputs.KIND_SYMLINK)
            self.assertFalse((root / "missing-target.json").exists())

            subdir = root / "subdir"
            subdir.mkdir()
            with self.assertRaises(safe_outputs.SafeOutputError) as dir_ctx:
                safe_outputs.write_atomic_bytes(subdir, b"new", max_bytes=64, label="out")
            self.assertEqual(dir_ctx.exception.kind, safe_outputs.KIND_NOT_REGULAR)

            if hasattr(os, "mkfifo"):
                fifo = root / "pipe.json"
                os.mkfifo(fifo)
                with self.assertRaises(safe_outputs.SafeOutputError) as fifo_ctx:
                    safe_outputs.write_atomic_bytes(fifo, b"new", max_bytes=64, label="out")
                self.assertEqual(fifo_ctx.exception.kind, safe_outputs.KIND_NOT_REGULAR)

            # Simulate TOCTOU symlink swap right before os.replace and confirm cleanup.
            race_target = root / "race.json"
            real_lstat = os.lstat
            call_count = {"n": 0}

            def swapped_lstat(p):
                if Path(p) == race_target:
                    call_count["n"] += 1
                    if call_count["n"] >= 3:
                        os.symlink(real, race_target)
                return real_lstat(p)

            with mock.patch("safe_outputs.os.lstat", side_effect=swapped_lstat):
                with self.assertRaises(safe_outputs.SafeOutputError) as race_ctx:
                    safe_outputs.write_atomic_bytes(
                        race_target, b"swapped", max_bytes=64, label="out"
                    )
            self.assertEqual(race_ctx.exception.kind, safe_outputs.KIND_SYMLINK)
            self.assertEqual(real.read_bytes(), b"original")
            self.assertEqual(list(root.glob("*.tmp")), [])

    def test_atomic_cleans_up_temp_file_on_write_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "fail.json"
            with mock.patch("safe_outputs.os.write", side_effect=OSError("disk full")):
                with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                    safe_outputs.write_atomic_bytes(target, b"hello", max_bytes=64, label="out")
            self.assertEqual(ctx.exception.kind, safe_outputs.KIND_WRITE_ERROR)
            self.assertFalse(target.exists())
            self.assertEqual(list(root.glob("*.tmp")), [])

    def test_atomic_long_filename_bytes_pathlike_special_bits_and_umask_fallbacks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            # Valid 250-byte POSIX filename must not fail mkstemp with ENAMETOOLONG.
            long_target = root / ("a" * 245 + ".json")
            written = safe_outputs.write_atomic_bytes(
                long_target, b'{"long": true}\n', max_bytes=64, label="long"
            )
            self.assertEqual(written, b'{"long": true}\n')
            self.assertEqual(long_target.read_bytes(), b'{"long": true}\n')
            self.assertEqual(list(root.glob("*.tmp")), [])

            # SafeOutputError handles PathLike objects returning bytes without TypeError.
            class _BytesPathLike:
                def __fspath__(self):
                    return b"/tmp/bytes-path"

            err = safe_outputs.SafeOutputError(_BytesPathLike(), "bad path")
            self.assertEqual(err.path, Path("."))

            # Existing special mode bits (e.g. setgid 0o2640) are masked to 0o777.
            mode_target = root / "mode.json"
            mode_target.write_bytes(b"old")
            real_lstat = os.lstat

            class _FakeStat:
                def __init__(self, orig, mode_val):
                    self.st_mode = mode_val
                    self._orig = orig

            def fake_lstat(p):
                st = real_lstat(p)
                if Path(p) == mode_target:
                    return _FakeStat(st, stat.S_IFREG | 0o2640)
                return st

            recorded_modes = []
            real_fchmod = os.fchmod

            def spy_fchmod(fd, mode):
                recorded_modes.append(mode)
                return real_fchmod(fd, mode)

            with mock.patch("safe_outputs.os.lstat", side_effect=fake_lstat), mock.patch(
                "safe_outputs.os.fchmod", side_effect=spy_fchmod
            ):
                safe_outputs.write_atomic_bytes(mode_target, b"new", max_bytes=64, label="mode")
            self.assertEqual(recorded_modes, [0o640])

            # default_file_mode() exercises os.umask fallback when /proc/self/status is unavailable.
            with mock.patch("builtins.open", side_effect=FileNotFoundError):
                prev = os.umask(0o027)
                try:
                    self.assertEqual(safe_outputs.default_file_mode(), 0o640)
                finally:
                    os.umask(prev)

            # default_file_mode() returns 0o644 when both /proc/self/status and os.umask are absent.
            with mock.patch("builtins.open", side_effect=FileNotFoundError), mock.patch(
                "safe_outputs.hasattr", return_value=False, create=True
            ):
                self.assertEqual(safe_outputs.default_file_mode(), 0o644)

    def test_atomic_rejects_parent_symlink_swap_right_before_replace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent = root / "sub"
            parent.mkdir()
            target = parent / "race.json"
            real_lstat = os.lstat
            parent_calls = {"n": 0}

            class _FakeSymlinkStat:
                st_mode = stat.S_IFLNK | 0o777

            def parent_swapped_lstat(p):
                if Path(p) == parent:
                    parent_calls["n"] += 1
                    # Final pre-replace validate_parent_dirs call sees parent turned into symlink.
                    if parent_calls["n"] >= 4:
                        return _FakeSymlinkStat()
                return real_lstat(p)

            with mock.patch("safe_outputs.os.lstat", side_effect=parent_swapped_lstat):
                with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                    safe_outputs.write_atomic_bytes(target, b"data", max_bytes=64, label="out")
            self.assertEqual(ctx.exception.kind, safe_outputs.KIND_SYMLINK_PARENT)
            self.assertFalse(target.exists())
            self.assertEqual(list(parent.glob("*.tmp")), [])

    def test_unpinned_clis_reject_trailing_slash_and_dot_out_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            cli_commands = [
                ("repo_integrity_audit", ["repo_integrity_audit.py", "static-check", "--out"]),
                ("settlement_003", ["settlement_operations_contribution.py", "emit-settlement-003", "--out"]),
                ("settlement_006", ["settlement_006_contribution.py", "emit-settlement-006", "--out"]),
                ("settlement_007", ["settlement_007_contribution.py", "emit-settlement-007", "--out"]),
                ("audit_006", ["settlement_006_dispatch_audit.py", "emit", "--out"]),
                ("audit_007", ["settlement_007_dispatch_audit.py", "emit", "--out"]),
                ("build_explorer", ["build_explorer.py", "--out"]),
                ("build_explorer_check", ["build_explorer.py", "--check", "--out"]),
                ("explorer_report_verify_check", ["explorer_report_verify.py", "check", "--out"]),
                ("sensitivity_sweep", ["sensitivity_sweep.py", "--out"]),
            ]
            for name, prefix in cli_commands:
                for tag, suffix in (("slash", "/"), ("dot", "/.")):
                    target_raw = f"{tmp / f'{name}_{tag}'}{suffix}"
                    with self.subTest(cli=name, suffix=suffix):
                        proc = subprocess.run(
                            [sys.executable, "-B", *prefix, target_raw],
                            cwd=ROOT,
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(proc.returncode, 2, proc.stderr)
                        self.assertFalse(Path(target_raw.rstrip("/.")).exists())

            # Also verify domain_rollup_v2.py rejects trailing '/' and '/.' on --out.
            receipt_path = tmp / "ag-receipt.json"
            proc_dse = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "domain_survey_evidence.py",
                    "--manifest",
                    "examples/farm-gap-survey-evidence.json",
                    "--coverage",
                    "examples/farm-gap-survey-coverage.json",
                    "--target-mode",
                    "agriculture-yard",
                    "--target",
                    "examples/agriculture-yard-target.json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            receipt_path.write_text(proc_dse.stdout, encoding="utf-8")
            for tag, suffix in (("slash", "/"), ("dot", "/.")):
                target_raw = f"{tmp / f'domain_rollup_{tag}'}{suffix}"
                with self.subTest(cli="domain_rollup_v2", suffix=suffix):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            "domain_rollup_v2.py",
                            "--receipt",
                            str(receipt_path),
                            "--out",
                            target_raw,
                        ],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertFalse(Path(target_raw.rstrip("/.")).exists())


class WriteExclusiveNewBytesTests(unittest.TestCase):
    def test_exclusive_creates_new_refuses_existing_symlink_fifo_missing_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "fresh.json"

            safe_outputs.write_exclusive_new_bytes(
                target, b'{"a": 1}\n', max_bytes=64, label="new output"
            )
            self.assertEqual(target.read_bytes(), b'{"a": 1}\n')

            with self.assertRaises(safe_outputs.SafeOutputError) as ex_ctx:
                safe_outputs.write_exclusive_new_bytes(
                    target, b'{"a": 2}\n', max_bytes=64, label="new output"
                )
            self.assertEqual(ex_ctx.exception.kind, safe_outputs.KIND_EXISTS)
            self.assertEqual(target.read_bytes(), b'{"a": 1}\n')

            link = root / "link.json"
            os.symlink(target, link)
            with self.assertRaises(safe_outputs.SafeOutputError) as sym_ctx:
                safe_outputs.write_exclusive_new_bytes(
                    link, b"{}\n", max_bytes=64, label="new output"
                )
            self.assertEqual(sym_ctx.exception.kind, safe_outputs.KIND_SYMLINK)

            if hasattr(os, "mkfifo"):
                fifo = root / "fifo.json"
                os.mkfifo(fifo)
                with self.assertRaises(safe_outputs.SafeOutputError) as fifo_ctx:
                    safe_outputs.write_exclusive_new_bytes(
                        fifo, b"{}\n", max_bytes=64, label="new output"
                    )
                self.assertEqual(fifo_ctx.exception.kind, safe_outputs.KIND_NOT_REGULAR)

            with self.assertRaises(safe_outputs.SafeOutputError) as mp_ctx:
                safe_outputs.write_exclusive_new_bytes(
                    root / "absent" / "fresh.json", b"{}\n", max_bytes=64, label="new output"
                )
            self.assertEqual(mp_ctx.exception.kind, safe_outputs.KIND_PARENT_MISSING)

    def test_exclusive_unlinks_partial_file_if_write_fails_mid_stream(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "partial.json"

            real_write = os.write
            calls = {"count": 0}

            def partial_then_fail(fd, data):
                calls["count"] += 1
                if calls["count"] == 1:
                    return real_write(fd, bytes(data[:2]))
                raise OSError("simulated I/O error mid-write")

            with mock.patch("safe_outputs.os.write", side_effect=partial_then_fail):
                with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                    safe_outputs.write_exclusive_new_bytes(
                        target, b"0123456789", max_bytes=64, label="new output"
                    )
            self.assertEqual(ctx.exception.kind, safe_outputs.KIND_WRITE_ERROR)
            self.assertFalse(
                target.exists(),
                "exclusive create-new write must unlink newly created partial file on error",
            )


class PreflightTargetTests(unittest.TestCase):
    def test_preflight_atomic_target_happy_paths_create_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            existing = root / "existing.json"
            existing.write_bytes(b"keep")

            self.assertEqual(
                safe_outputs.preflight_atomic_target(existing, label="out"),
                existing,
            )
            self.assertEqual(existing.read_bytes(), b"keep")

            fresh = root / "fresh.json"
            self.assertEqual(
                safe_outputs.preflight_atomic_target(fresh, label="out"),
                fresh,
            )
            self.assertFalse(fresh.exists())

            nested = root / "uncreated" / "deep" / "out.json"
            self.assertEqual(
                safe_outputs.preflight_atomic_target(nested, label="out"),
                nested,
            )
            self.assertFalse((root / "uncreated").exists())
            self.assertEqual(list(root.glob("*.tmp")), [])

            with self.assertRaises(safe_outputs.SafeOutputError) as mp_ctx:
                safe_outputs.preflight_atomic_target(
                    nested, label="out", create_parents=False
                )
            self.assertEqual(mp_ctx.exception.kind, safe_outputs.KIND_PARENT_MISSING)
            self.assertFalse((root / "uncreated").exists())

    def test_preflight_atomic_target_rejects_bad_paths_and_special_targets_without_creating(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            class _BadPathLike:
                def __fspath__(self):
                    raise TypeError("bad fspath")

            class _BytesPathLike:
                def __fspath__(self):
                    return b"/tmp/out.json"

            for bad in (
                "",
                ".",
                "..",
                "/",
                f"{root}/",
                f"{root}/.",
                f"{root}/..",
                f"{root}/bad\x00name",
                b"bytes.json",
                123,
                _BadPathLike(),
                _BytesPathLike(),
            ):
                with self.subTest(bad=bad):
                    with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                        safe_outputs.preflight_atomic_target(bad, label="out")
                    self.assertEqual(ctx.exception.kind, safe_outputs.KIND_INVALID_PATH)

            real = root / "real.json"
            real.write_bytes(b"orig")
            sym = root / "sym.json"
            os.symlink(real, sym)
            with self.assertRaises(safe_outputs.SafeOutputError) as sym_ctx:
                safe_outputs.preflight_atomic_target(sym, label="out")
            self.assertEqual(sym_ctx.exception.kind, safe_outputs.KIND_SYMLINK)

            dangling = root / "dangling.json"
            os.symlink(root / "no-such.json", dangling)
            with self.assertRaises(safe_outputs.SafeOutputError) as d_ctx:
                safe_outputs.preflight_atomic_target(dangling, label="out")
            self.assertEqual(d_ctx.exception.kind, safe_outputs.KIND_SYMLINK)

            real_dir = root / "real-dir"
            real_dir.mkdir()
            link_dir = root / "link-dir"
            os.symlink(real_dir, link_dir)
            with self.assertRaises(safe_outputs.SafeOutputError) as sp_ctx:
                safe_outputs.preflight_atomic_target(
                    link_dir / "nested" / "out.json", label="out"
                )
            self.assertEqual(sp_ctx.exception.kind, safe_outputs.KIND_SYMLINK_PARENT)
            self.assertFalse((real_dir / "nested").exists())

            sneaky = root / "missing" / ".." / "link-dir" / "escaped" / "out.json"
            with self.assertRaises(safe_outputs.SafeOutputError) as dd_ctx:
                safe_outputs.preflight_atomic_target(sneaky, label="out")
            self.assertEqual(dd_ctx.exception.kind, safe_outputs.KIND_DOTDOT_AFTER_MISSING)
            self.assertFalse((root / "missing").exists())
            self.assertFalse((real_dir / "escaped").exists())

            with self.assertRaises(safe_outputs.SafeOutputError) as nd_ctx:
                safe_outputs.preflight_atomic_target(real / "sub" / "out.json", label="out")
            self.assertEqual(nd_ctx.exception.kind, safe_outputs.KIND_PARENT_NOT_DIR)

            with self.assertRaises(safe_outputs.SafeOutputError) as dir_ctx:
                safe_outputs.preflight_atomic_target(real_dir, label="out")
            self.assertEqual(dir_ctx.exception.kind, safe_outputs.KIND_NOT_REGULAR)

            if hasattr(os, "mkfifo"):
                fifo = root / "pipe.json"
                os.mkfifo(fifo)
                with self.assertRaises(safe_outputs.SafeOutputError) as fifo_ctx:
                    safe_outputs.preflight_atomic_target(fifo, label="out")
                self.assertEqual(fifo_ctx.exception.kind, safe_outputs.KIND_NOT_REGULAR)

            self.assertEqual(list(root.glob("*.tmp")), [])

    def test_preflight_exclusive_target_validates_without_creating_or_overwriting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fresh = root / "fresh.json"
            self.assertEqual(
                safe_outputs.preflight_exclusive_target(fresh, label="exclusive"),
                fresh,
            )
            self.assertFalse(fresh.exists())

            existing = root / "existing.json"
            existing.write_bytes(b"immutable")
            with self.assertRaises(safe_outputs.SafeOutputError) as ex_ctx:
                safe_outputs.preflight_exclusive_target(existing, label="exclusive")
            self.assertEqual(ex_ctx.exception.kind, safe_outputs.KIND_EXISTS)
            self.assertEqual(existing.read_bytes(), b"immutable")

            with self.assertRaises(safe_outputs.SafeOutputError) as mp_ctx:
                safe_outputs.preflight_exclusive_target(
                    root / "absent" / "out.json", label="exclusive"
                )
            self.assertEqual(mp_ctx.exception.kind, safe_outputs.KIND_PARENT_MISSING)
            self.assertFalse((root / "absent").exists())

            with self.assertRaises(safe_outputs.SafeOutputError) as dd_ctx:
                safe_outputs.preflight_exclusive_target(
                    root / "absent" / ".." / "out.json", label="exclusive"
                )
            self.assertEqual(dd_ctx.exception.kind, safe_outputs.KIND_DOTDOT_AFTER_MISSING)
            self.assertFalse((root / "absent").exists())

            for bad in ("", ".", "..", f"{root}/", f"{root}/.", f"{root}/.."):
                with self.subTest(bad=bad):
                    with self.assertRaises(safe_outputs.SafeOutputError) as bad_ctx:
                        safe_outputs.preflight_exclusive_target(bad, label="exclusive")
                    self.assertEqual(bad_ctx.exception.kind, safe_outputs.KIND_INVALID_PATH)

            sym = root / "sym.json"
            os.symlink(existing, sym)
            with self.assertRaises(safe_outputs.SafeOutputError) as sym_ctx:
                safe_outputs.preflight_exclusive_target(sym, label="exclusive")
            self.assertEqual(sym_ctx.exception.kind, safe_outputs.KIND_SYMLINK)

            real_dir = root / "dir"
            real_dir.mkdir()
            link_dir = root / "link-dir"
            os.symlink(real_dir, link_dir)
            with self.assertRaises(safe_outputs.SafeOutputError) as sp_ctx:
                safe_outputs.preflight_exclusive_target(
                    link_dir / "fresh.json", label="exclusive"
                )
            self.assertEqual(sp_ctx.exception.kind, safe_outputs.KIND_SYMLINK_PARENT)

            with self.assertRaises(safe_outputs.SafeOutputError) as dir_ctx:
                safe_outputs.preflight_exclusive_target(real_dir, label="exclusive")
            self.assertEqual(dir_ctx.exception.kind, safe_outputs.KIND_NOT_REGULAR)

            if hasattr(os, "mkfifo"):
                fifo = root / "pipe.json"
                os.mkfifo(fifo)
                with self.assertRaises(safe_outputs.SafeOutputError) as fifo_ctx:
                    safe_outputs.preflight_exclusive_target(fifo, label="exclusive")
                self.assertEqual(fifo_ctx.exception.kind, safe_outputs.KIND_NOT_REGULAR)


class EmptyOrNewDirTests(unittest.TestCase):
    def test_preflight_and_ensure_new_and_preexisting_empty_dirs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()

            # Brand-new directory: preflight validates without creating.
            fresh = root / "bundle-out"
            self.assertEqual(
                safe_outputs.preflight_empty_or_new_dir(fresh, label="out dir"),
                fresh,
            )
            self.assertFalse(fresh.exists())

            # Trailing slash on a valid new directory path normalizes cleanly.
            self.assertEqual(
                safe_outputs.preflight_empty_or_new_dir(f"{fresh}/", label="out dir"),
                fresh,
            )
            self.assertFalse(fresh.exists())

            if hasattr(os, "umask"):
                prev = os.umask(0o027)
                try:
                    created = safe_outputs.ensure_empty_regular_dir(fresh, label="out dir")
                finally:
                    os.umask(prev)
                self.assertEqual(created, fresh)
                self.assertTrue(fresh.is_dir())
                self.assertEqual(stat.S_IMODE(os.lstat(fresh).st_mode), 0o750)
            else:
                created = safe_outputs.ensure_empty_regular_dir(fresh, label="out dir")
                self.assertEqual(created, fresh)
                self.assertTrue(fresh.is_dir())

            # Pre-existing empty directory succeeds for both preflight and ensure.
            self.assertEqual(
                safe_outputs.preflight_empty_or_new_dir(fresh, label="out dir"),
                fresh,
            )
            self.assertEqual(
                safe_outputs.ensure_empty_regular_dir(f"{fresh}/", label="out dir"),
                fresh,
            )

    def test_missing_parent_without_and_with_create_parents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            nested = root / "level1" / "level2" / "bundle"

            with self.assertRaises(safe_outputs.SafeOutputError) as mp_ctx:
                safe_outputs.preflight_empty_or_new_dir(nested, label="out dir")
            self.assertEqual(mp_ctx.exception.kind, safe_outputs.KIND_PARENT_MISSING)
            self.assertFalse((root / "level1").exists())

            with self.assertRaises(safe_outputs.SafeOutputError) as mp_ensure_ctx:
                safe_outputs.ensure_empty_regular_dir(nested, label="out dir")
            self.assertEqual(mp_ensure_ctx.exception.kind, safe_outputs.KIND_PARENT_MISSING)
            self.assertFalse((root / "level1").exists())

            # With create_parents=True, preflight still mutates nothing.
            self.assertEqual(
                safe_outputs.preflight_empty_or_new_dir(
                    nested, label="out dir", create_parents=True
                ),
                nested,
            )
            self.assertFalse((root / "level1").exists())

            # ensure_empty_regular_dir creates missing parents and target safely.
            created = safe_outputs.ensure_empty_regular_dir(
                nested, label="out dir", create_parents=True
            )
            self.assertEqual(created, nested)
            self.assertTrue(nested.is_dir())

    def test_rejects_non_empty_symlinks_non_dirs_dotdot_and_invalid_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()

            # Non-empty directory (including dotfile).
            non_empty = root / "non-empty"
            non_empty.mkdir()
            (non_empty / ".hidden").write_text("x", encoding="utf-8")
            with self.assertRaises(safe_outputs.SafeOutputError) as ne_ctx:
                safe_outputs.preflight_empty_or_new_dir(non_empty, label="out dir")
            self.assertEqual(ne_ctx.exception.kind, safe_outputs.KIND_DIR_NOT_EMPTY)
            with self.assertRaises(safe_outputs.SafeOutputError) as ne_ensure_ctx:
                safe_outputs.ensure_empty_regular_dir(non_empty, label="out dir")
            self.assertEqual(ne_ensure_ctx.exception.kind, safe_outputs.KIND_DIR_NOT_EMPTY)

            # Symlink to empty directory (with and without trailing slash) and dangling symlink.
            empty_real = root / "empty-real"
            empty_real.mkdir()
            sym_dir = root / "sym-dir"
            os.symlink(empty_real, sym_dir)
            for candidate in (sym_dir, f"{sym_dir}/"):
                with self.subTest(candidate=candidate):
                    with self.assertRaises(safe_outputs.SafeOutputError) as sym_ctx:
                        safe_outputs.preflight_empty_or_new_dir(candidate, label="out dir")
                    self.assertEqual(sym_ctx.exception.kind, safe_outputs.KIND_SYMLINK)

            dangling = root / "dangling-dir"
            os.symlink(root / "does-not-exist", dangling)
            with self.assertRaises(safe_outputs.SafeOutputError) as dang_ctx:
                safe_outputs.preflight_empty_or_new_dir(dangling, label="out dir")
            self.assertEqual(dang_ctx.exception.kind, safe_outputs.KIND_SYMLINK)

            # Symlinked parent must be rejected before creating anything.
            with self.assertRaises(safe_outputs.SafeOutputError) as sp_ctx:
                safe_outputs.ensure_empty_regular_dir(
                    sym_dir / "nested" / "out", label="out dir", create_parents=True
                )
            self.assertEqual(sp_ctx.exception.kind, safe_outputs.KIND_SYMLINK_PARENT)
            self.assertFalse((empty_real / "nested").exists())

            # Regular file target (with and without trailing slash) and non-dir parent.
            plain = root / "plain.json"
            plain.write_text("{}", encoding="utf-8")
            for candidate in (plain, f"{plain}/"):
                with self.subTest(candidate=candidate):
                    with self.assertRaises(safe_outputs.SafeOutputError) as reg_ctx:
                        safe_outputs.preflight_empty_or_new_dir(candidate, label="out dir")
                    self.assertEqual(reg_ctx.exception.kind, safe_outputs.KIND_NOT_REGULAR)

            with self.assertRaises(safe_outputs.SafeOutputError) as nd_ctx:
                safe_outputs.preflight_empty_or_new_dir(
                    plain / "child", label="out dir", create_parents=True
                )
            self.assertEqual(nd_ctx.exception.kind, safe_outputs.KIND_PARENT_NOT_DIR)

            if hasattr(os, "mkfifo"):
                fifo = root / "pipe-dir"
                os.mkfifo(fifo)
                with self.assertRaises(safe_outputs.SafeOutputError) as fifo_ctx:
                    safe_outputs.preflight_empty_or_new_dir(fifo, label="out dir")
                self.assertEqual(fifo_ctx.exception.kind, safe_outputs.KIND_NOT_REGULAR)

            # '..' after missing directory must fail without creating anything.
            sneaky = root / "missing" / ".." / "sym-dir" / "escaped"
            with self.assertRaises(safe_outputs.SafeOutputError) as dd_ctx:
                safe_outputs.preflight_empty_or_new_dir(
                    sneaky, label="out dir", create_parents=True
                )
            self.assertEqual(dd_ctx.exception.kind, safe_outputs.KIND_DOTDOT_AFTER_MISSING)
            with self.assertRaises(safe_outputs.SafeOutputError) as dd_ensure_ctx:
                safe_outputs.ensure_empty_regular_dir(
                    sneaky, label="out dir", create_parents=True
                )
            self.assertEqual(dd_ensure_ctx.exception.kind, safe_outputs.KIND_DOTDOT_AFTER_MISSING)
            self.assertFalse((root / "missing").exists())
            self.assertFalse((empty_real / "escaped").exists())

            # Invalid paths.
            for bad in (
                "",
                ".",
                "..",
                "./",
                "../",
                "/",
                "///",
                f"{root}/.",
                f"{root}/./",
                f"{root}/..",
                f"{root}/../",
                f"{root}/bad\x00dir",
                b"bytes-dir",
                42,
            ):
                with self.subTest(bad=bad):
                    with self.assertRaises(safe_outputs.SafeOutputError) as bad_ctx:
                        safe_outputs.preflight_empty_or_new_dir(bad, label="out dir")
                    self.assertEqual(bad_ctx.exception.kind, safe_outputs.KIND_INVALID_PATH)

    def test_ensure_empty_regular_dir_catches_toctou_symlink_race(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            real_target = root / "real"
            real_target.mkdir()
            race_dir = root / "race-out"

            real_mkdir = os.mkdir

            def racing_mkdir(p, *args, **kwargs):
                if Path(p) == race_dir:
                    os.symlink(real_target, race_dir)
                    raise FileExistsError("raced")
                return real_mkdir(p, *args, **kwargs)

            with mock.patch("safe_outputs.os.mkdir", side_effect=racing_mkdir):
                with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                    safe_outputs.ensure_empty_regular_dir(race_dir, label="out dir")
            self.assertEqual(ctx.exception.kind, safe_outputs.KIND_SYMLINK)

    def test_check_dir_empty_uses_fd_open_and_maps_eloop_enotdir_enoent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            empty = root / "empty"
            empty.mkdir()

            if hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW") and os.scandir in getattr(os, "supports_fd", ()):
                seen_scandir_arg_types = []
                real_scandir = os.scandir

                def spy_scandir(arg):
                    seen_scandir_arg_types.append(type(arg))
                    return real_scandir(arg)

                with mock.patch("safe_outputs.os.scandir", side_effect=spy_scandir):
                    safe_outputs.preflight_empty_or_new_dir(empty, label="out dir")
                self.assertEqual(seen_scandir_arg_types, [int])

                import errno

                # ELOOP from os.open -> KIND_SYMLINK
                with mock.patch(
                    "safe_outputs.os.open",
                    side_effect=OSError(errno.ELOOP, "Too many levels of symbolic links"),
                ):
                    with self.assertRaises(safe_outputs.SafeOutputError) as eloop_ctx:
                        safe_outputs._check_dir_empty(empty, label="out dir")
                self.assertEqual(eloop_ctx.exception.kind, safe_outputs.KIND_SYMLINK)

                # ENOTDIR on non-symlink -> KIND_NOT_REGULAR
                plain = root / "plain.txt"
                plain.write_text("x", encoding="utf-8")
                with self.assertRaises(safe_outputs.SafeOutputError) as enotdir_ctx:
                    safe_outputs._check_dir_empty(plain, label="out dir")
                self.assertEqual(enotdir_ctx.exception.kind, safe_outputs.KIND_NOT_REGULAR)

                # ENOTDIR on symlink (Linux kernel behavior for O_DIRECTORY|O_NOFOLLOW) -> KIND_SYMLINK
                sym = root / "sym-empty"
                os.symlink(empty, sym)
                with self.assertRaises(safe_outputs.SafeOutputError) as sym_enotdir_ctx:
                    safe_outputs._check_dir_empty(sym, label="out dir")
                self.assertEqual(sym_enotdir_ctx.exception.kind, safe_outputs.KIND_SYMLINK)

                # ENOENT during open -> KIND_WRITE_ERROR
                with self.assertRaises(safe_outputs.SafeOutputError) as enoent_ctx:
                    safe_outputs._check_dir_empty(root / "vanished", label="out dir")
                self.assertEqual(enoent_ctx.exception.kind, safe_outputs.KIND_WRITE_ERROR)


class SafeOutputsOverlapGuardTests(unittest.TestCase):
    def test_collect_lexical_and_resolved_paths_cyclic_symlink_and_sym_dotdot(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            real_a = root / "real-a"
            real_b = root / "real-b"
            real_a.mkdir()
            real_b.mkdir()

            if hasattr(os, "symlink"):
                # sym -> real-b, so root/sym/../real-a resolves symlink-first to root/real-a
                # AND lexically to root/real-a; test cross-depth sym -> sub/deep so lexical != resolved!
                sub_dir = root / "nested" / "deep"
                sub_dir.mkdir(parents=True)
                sym = root / "link_deep"
                os.symlink(sub_dir, sym)
                tricky = str(sym / ".." / "sibling.json")
                cands = safe_outputs.collect_lexical_and_resolved_paths(tricky)
                self.assertIn(Path(os.path.abspath(tricky)), cands)
                self.assertIn((root / "nested" / "sibling.json").resolve(), cands)

                # Cyclic symlink: Python 3.9-3.12 raises RuntimeError, 3.13+ resolves or OSError.
                loop_a = root / "loop-a"
                loop_b = root / "loop-b"
                os.symlink(loop_b, loop_a)
                os.symlink(loop_a, loop_b)
                loop_cands = safe_outputs.collect_lexical_and_resolved_paths(str(loop_a))
                self.assertIn(Path(os.path.abspath(str(loop_a))), loop_cands)

            # Simulate Python 3.9-3.12 RuntimeError from Path.resolve directly.
            with mock.patch.object(Path, "resolve", side_effect=RuntimeError("Symlink loop")):
                cands_rt = safe_outputs.collect_lexical_and_resolved_paths(str(real_a))
                self.assertEqual(cands_rt, [Path(os.path.abspath(str(real_a)))])
                self.assertTrue(safe_outputs.same_existing_dir(real_a, real_a))
                self.assertFalse(safe_outputs.same_existing_dir(real_a, real_b))

            # Partial error: os.path.abspath fails -> Path.resolve() candidate still retained.
            expected_res = real_a.resolve()
            with mock.patch(
                "safe_outputs.os.path.abspath", side_effect=OSError("deleted cwd")
            ), mock.patch.object(Path, "resolve", return_value=expected_res):
                cands_abs_fail = safe_outputs.collect_lexical_and_resolved_paths(str(real_a))
            self.assertEqual(cands_abs_fail, [expected_res])

    def test_preflight_target_outside_dirs_overlap_casefold_samestat_and_sym_dotdot(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            protected = root / "bundle-a"
            protected.mkdir()
            other_dir = root / "other"
            other_dir.mkdir()

            # Non-overlapping target passes.
            safe_outputs.preflight_target_outside_dirs(
                other_dir / "report.json", [protected], label="report"
            )

            # Direct child inside protected fails with SafeOutputError(KIND_INVALID_PATH).
            with self.assertRaises(safe_outputs.SafeOutputError) as ctx_in:
                safe_outputs.preflight_target_outside_dirs(
                    protected / "report.json", [protected], label="report"
                )
            self.assertEqual(ctx_in.exception.kind, safe_outputs.KIND_INVALID_PATH)

            # Exact same path fails.
            with self.assertRaises(safe_outputs.SafeOutputError):
                safe_outputs.preflight_target_outside_dirs(
                    protected, [protected], label="report"
                )

            # Reverse overlap (protected lies inside target) uses reverse_overlap_message & custom error_cls.
            class _CustomErr(ValueError):
                pass

            with self.assertRaises(_CustomErr) as ctx_rev:
                safe_outputs.preflight_target_outside_dirs(
                    root / "receipt",
                    [root / "receipt" / "sub-bundle"],
                    label="receipt",
                    error_cls=_CustomErr,
                    overlap_message="forward overlap",
                    reverse_overlap_message="reverse overlap",
                )
            self.assertEqual(str(ctx_rev.exception), "reverse overlap")

            # Casefold non-existent overlap under same existing parent (both directions).
            with self.assertRaises(_CustomErr) as ctx_cf_fwd:
                safe_outputs.preflight_target_outside_dirs(
                    root / "NewDir" / "out.json",
                    [root / "newdir"],
                    label="report",
                    error_cls=_CustomErr,
                    overlap_message="casefold forward",
                    reverse_overlap_message="casefold reverse",
                )
            self.assertEqual(str(ctx_cf_fwd.exception), "casefold forward")

            with self.assertRaises(_CustomErr) as ctx_cf_rev:
                safe_outputs.preflight_target_outside_dirs(
                    root / "Receipt",
                    [root / "receipt" / "child"],
                    label="receipt",
                    error_cls=_CustomErr,
                    overlap_message="casefold forward",
                    reverse_overlap_message="casefold reverse",
                )
            self.assertEqual(str(ctx_cf_rev.exception), "casefold reverse")

            # os.path.samestat bind-mount style overlap on distinct lexical directories.
            fake_bind = root / "bind-alias"
            fake_bind.mkdir()
            prot_st = os.lstat(protected)
            real_lstat = os.lstat

            def _bind_lstat(p):
                if Path(p) == fake_bind:
                    return prot_st
                return real_lstat(p)

            with mock.patch("safe_outputs.os.lstat", side_effect=_bind_lstat):
                with self.assertRaises(safe_outputs.SafeOutputError):
                    safe_outputs.preflight_target_outside_dirs(
                        fake_bind / "out.json", [protected], label="report"
                    )

            # sym/.. symlink-first traversal landing inside protected directory.
            if hasattr(os, "symlink"):
                nested_sub = protected / "sub"
                nested_sub.mkdir()
                sym_link = other_dir / "escape"
                os.symlink(nested_sub, sym_link)
                with self.assertRaises(safe_outputs.SafeOutputError):
                    safe_outputs.preflight_target_outside_dirs(
                        sym_link / ".." / "out.json", [protected], label="report"
                    )

                # Cyclic symlink inside protected list does not crash and still blocks lexical match.
                cyc_a = root / "cyc-a"
                cyc_b = root / "cyc-b"
                os.symlink(cyc_b, cyc_a)
                os.symlink(cyc_a, cyc_b)
                with self.assertRaises(safe_outputs.SafeOutputError):
                    safe_outputs.preflight_target_outside_dirs(
                        cyc_a / "out.json", [cyc_a], label="report"
                    )

    def test_preflight_target_outside_dirs_windows_drive_root_guards(self) -> None:
        # Simulate Windows path separator on POSIX to verify C:/ and \\?\C: drive-root handling.
        with mock.patch.object(safe_outputs.os, "sep", "\\"):
            # Matching drive roots must reject (C:/, C:\, C:\\, \\?\C:, \\?\C:\, \\?\C:/, //?/C:/).
            for prot in (
                "C:/",
                "C:\\",
                "C:\\\\",
                "\\\\?\\C:",
                "\\\\?\\C:\\",
                "\\\\?\\C:/",
                "//?/C:/",
            ):
                for target in ("C:/out/report.json", "c:\\report.json", "\\\\?\\C:\\out.json"):
                    with self.subTest(protected=prot, target=target):
                        with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                            safe_outputs.preflight_target_outside_dirs(
                                target, [prot], label="report"
                            )
                        self.assertEqual(ctx.exception.kind, safe_outputs.KIND_INVALID_PATH)

            # Different drive letter (D: vs C: or \\?\C:) must NOT falsely reject.
            for prot in ("C:/", "\\\\?\\C:", "\\\\?\\C:\\"):
                with self.subTest(different_drive_prot=prot):
                    safe_outputs.preflight_target_outside_dirs(
                        "D:/out/report.json", [prot], label="report"
                    )

            # Extended-length non-root directory vs plain drive path overlap.
            with self.assertRaises(safe_outputs.SafeOutputError):
                safe_outputs.preflight_target_outside_dirs(
                    "C:/bundles/b0/out.json",
                    ["\\\\?\\C:\\bundles\\b0"],
                    label="report",
                )

            # Bare drive-relative 'C:' (no slash) is NOT a whole-drive root.
            self.assertIsNone(safe_outputs._WIN_DRIVE_ROOT_RE.fullmatch("C:"))
            self.assertIsNone(safe_outputs._WIN_EXTENDED_DRIVE_ROOT_RE.fullmatch("C:"))

            # I-4: reverse Windows drive-root guard (target="\\?\C:" or "C:/" vs protected="C:/bundles/b0").
            # Mock distinct non-overlapping resolved paths so ONLY the explicit drive-root guard triggers.
            def _win_disjoint_candidates(raw_p: str) -> list[Path]:
                if "bundles" in raw_p:
                    return [Path("/win-sim-protected/bundles/b0")]
                return [Path("/win-sim-target/cwd")]

            with mock.patch(
                "safe_outputs.collect_lexical_and_resolved_paths",
                side_effect=_win_disjoint_candidates,
            ):
                for target_root in ("\\\\?\\C:", "\\\\?\\C:\\", "C:/", "C:\\"):
                    with self.subTest(target_root=target_root):
                        with self.assertRaises(safe_outputs.SafeOutputError) as ctx_rev_win:
                            safe_outputs.preflight_target_outside_dirs(
                                target_root,
                                ["C:/bundles/b0"],
                                label="report",
                                overlap_message="forward-win",
                                reverse_overlap_message="reverse-win",
                            )
                        self.assertEqual(ctx_rev_win.exception.kind, safe_outputs.KIND_INVALID_PATH)
                        self.assertEqual(str(ctx_rev_win.exception), "reverse-win")

                # Reverse drive-root guard does not falsely reject a different drive.
                safe_outputs.preflight_target_outside_dirs(
                    "\\\\?\\C:",
                    ["D:/bundles/b0"],
                    label="report",
                )

    def test_empty_dir_candidates_fails_closed_and_same_existing_dir_symlink_bind_mount(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            real_a = root / "real-a"
            real_b = root / "real-b"
            real_a.mkdir()
            real_b.mkdir()

            # I-4: valid non-empty protected path whose candidates cannot be resolved fails closed.
            real_collect = safe_outputs.collect_lexical_and_resolved_paths
            call_count = {"n": 0}

            def _second_call_empty(raw_p: str):
                call_count["n"] += 1
                if call_count["n"] == 1:
                    return real_collect(raw_p)
                return []

            with mock.patch(
                "safe_outputs.collect_lexical_and_resolved_paths",
                side_effect=_second_call_empty,
            ):
                with self.assertRaises(safe_outputs.SafeOutputError) as ctx_empty:
                    safe_outputs.preflight_target_outside_dirs(
                        real_a / "out.json",
                        [real_b],
                        label="report",
                        overlap_message="cannot-verify-protected",
                    )
            self.assertEqual(ctx_empty.exception.kind, safe_outputs.KIND_INVALID_PATH)
            self.assertEqual(str(ctx_empty.exception), "cannot-verify-protected")

            # M-1: same_existing_dir matches symlink pointing to bind-mounted dir via os.stat.
            if hasattr(os, "symlink"):
                bind_alias = root / "bind-alias"
                bind_alias.mkdir()
                sym_to_alias = root / "sym-to-alias"
                os.symlink(bind_alias, sym_to_alias)
                real_a_st = os.stat(real_a)
                real_stat = os.stat

                def _bind_stat(p, *args, **kwargs):
                    if Path(p) == bind_alias:
                        return real_a_st
                    return real_stat(p, *args, **kwargs)

                with mock.patch("safe_outputs.os.stat", side_effect=_bind_stat):
                    self.assertTrue(safe_outputs.same_existing_dir(sym_to_alias, real_a))

            # Wave 15 R2: two hard-linked regular files must NOT match as same_existing_dir.
            if hasattr(os, "link"):
                reg_a = root / "reg-a.txt"
                reg_b = root / "reg-b.txt"
                reg_a.write_text("x", encoding="utf-8")
                os.link(reg_a, reg_b)
                self.assertFalse(safe_outputs.same_existing_dir(reg_a, reg_b))
                with mock.patch("safe_outputs.os.stat", side_effect=OSError("no stat")):
                    self.assertFalse(safe_outputs.same_existing_dir(reg_a, reg_b))


class FormatAndWriteJsonOutTests(unittest.TestCase):
    def test_format_safe_output_error_preserves_symlink_and_non_regular_diagnostics(self) -> None:
        fake_root = Path("/" + "tmp/study-root")
        sym_exc = safe_outputs.SafeOutputError(
            fake_root / "link.json", "out must be a regular non-symlink file", safe_outputs.KIND_SYMLINK
        )
        sym_msg = safe_outputs.format_safe_output_error(sym_exc, extra_roots=(fake_root,))
        self.assertEqual(sym_msg, "refusing to write through symlink path: link.json")

        parent_sym_exc = safe_outputs.SafeOutputError(
            Path("/" + "home/alice/sym/out.json"),
            "out symlinked parent",
            safe_outputs.KIND_SYMLINK_PARENT,
        )
        parent_sym_msg = safe_outputs.format_safe_output_error(parent_sym_exc)
        self.assertIn("symlink", parent_sym_msg)
        self.assertIn("<host>/sym/out.json", parent_sym_msg)
        self.assertNotIn("alice", parent_sym_msg)

        for kind in (safe_outputs.KIND_NOT_REGULAR, safe_outputs.KIND_INVALID_PATH):
            with self.subTest(kind=kind):
                exc = safe_outputs.SafeOutputError(
                    Path("/" + "home/alice/pipe.json"), "not regular", kind
                )
                msg = safe_outputs.format_safe_output_error(exc)
                self.assertIn("non-regular", msg.lower())
                self.assertIn("<host>/pipe.json", msg)
                self.assertNotIn("alice", msg)

        other_exc = safe_outputs.SafeOutputError(
            fake_root / "big.json",
            f"out at {fake_root}/big.json exceeds limit\x1b[31m",
            safe_outputs.KIND_TOO_LARGE,
        )
        other_msg = safe_outputs.format_safe_output_error(other_exc, extra_roots=(fake_root,))
        self.assertEqual(other_msg, "out at big.json exceeds limit\\x1b[31m")

    def test_write_json_out_atomic_roundtrip_limits_and_error_mapping(self) -> None:
        class _CustomWriteErr(ValueError):
            pass

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            nested = root / "nested" / "out.json"

            # create_parents=False fails closed when parent directory does not exist.
            with self.assertRaises(safe_outputs.SafeOutputError) as missing_ctx:
                safe_outputs.write_json_out(
                    nested,
                    {"ok": True},
                    max_bytes=4096,
                    create_parents=False,
                    serializer=lambda obj: json.dumps(obj, sort_keys=True).encode("utf-8") + b"\n",
                    extra_roots=(root,),
                )
            self.assertEqual(missing_ctx.exception.kind, safe_outputs.KIND_PARENT_MISSING)
            self.assertFalse(nested.parent.exists())

            # create_parents=True writes atomically and returns exact byte count.
            written = safe_outputs.write_json_out(
                nested,
                {"b": 2, "a": 1},
                max_bytes=4096,
                create_parents=True,
                serializer=lambda obj: json.dumps(obj, sort_keys=True).encode("utf-8") + b"\n",
                extra_roots=(root,),
            )
            self.assertEqual(written, len(b'{"a": 1, "b": 2}\n'))
            self.assertEqual(nested.read_bytes(), b'{"a": 1, "b": 2}\n')
            self.assertEqual(list(nested.parent.glob("*.tmp")), [])

            # Exceeding max_bytes maps onto custom error_cls with redacted text.
            with self.assertRaises(_CustomWriteErr) as cap_ctx:
                safe_outputs.write_json_out(
                    root / "too-big.json",
                    {"payload": "x" * 100},
                    max_bytes=16,
                    create_parents=True,
                    serializer=lambda obj: json.dumps(obj).encode("utf-8"),
                    error_cls=_CustomWriteErr,
                    extra_roots=(root,),
                )
            self.assertIn("16-byte output limit", str(cap_ctx.exception))
            self.assertFalse((root / "too-big.json").exists())

            # FIFO target maps onto custom error_cls preserving "non-regular" diagnostic.
            if hasattr(os, "mkfifo"):
                fifo = root / "pipe.json"
                os.mkfifo(fifo)
                with self.assertRaises(_CustomWriteErr) as fifo_ctx:
                    safe_outputs.write_json_out(
                        fifo,
                        {"ok": True},
                        max_bytes=4096,
                        create_parents=True,
                        serializer=lambda obj: b"{}\n",
                        error_cls=_CustomWriteErr,
                        extra_roots=(root,),
                    )
                self.assertIn("non-regular", str(fifo_ctx.exception).lower())
                self.assertNotIn(str(root), str(fifo_ctx.exception))

            # Symlink target maps onto custom error_cls preserving "symlink" diagnostic.
            sym = root / "sym.json"
            os.symlink(nested, sym)
            with self.assertRaises(_CustomWriteErr) as sym_ctx:
                safe_outputs.write_json_out(
                    sym,
                    {"ok": True},
                    max_bytes=4096,
                    create_parents=True,
                    serializer=lambda obj: b"{}\n",
                    error_cls=_CustomWriteErr,
                    extra_roots=(root,),
                )
            self.assertIn("symlink", str(sym_ctx.exception).lower())

            # Serializer failure maps onto custom error_cls with host path redaction.
            def _boom(_obj: object) -> bytes:
                raise ValueError("cannot serialize " + "/" + "home/alice/secret\x1b[0m")

            with self.assertRaises(_CustomWriteErr) as ser_ctx:
                safe_outputs.write_json_out(
                    root / "ser-fail.json",
                    {"x": 1},
                    max_bytes=4096,
                    create_parents=True,
                    serializer=_boom,
                    error_cls=_CustomWriteErr,
                    extra_roots=(root,),
                )
            self.assertIn("<host>/secret\\x1b[0m", str(ser_ctx.exception))
            self.assertNotIn("alice", str(ser_ctx.exception))
            self.assertFalse((root / "ser-fail.json").exists())

            # Invalid max_bytes (bool / negative) fails fast with KIND_LIMIT BEFORE calling serializer.
            called = {"count": 0}

            def _spy_serializer(_obj: object) -> bytes:
                called["count"] += 1
                return b"{}\n"

            for bad_limit in (True, False, -1):
                with self.subTest(bad_limit=bad_limit):
                    with self.assertRaises(safe_outputs.SafeOutputError) as lim_ctx:
                        safe_outputs.write_json_out(
                            root / "bad-limit.json",
                            {"ok": True},
                            max_bytes=bad_limit,  # type: ignore[arg-type]
                            create_parents=True,
                            serializer=_spy_serializer,
                            extra_roots=(root,),
                        )
                    self.assertEqual(lim_ctx.exception.kind, safe_outputs.KIND_LIMIT)
                    self.assertEqual(called["count"], 0)

            # Default error_cls=SafeOutputError preserves exc.kind across symlink, non-regular, and too-large.
            with self.assertRaises(safe_outputs.SafeOutputError) as def_sym_ctx:
                safe_outputs.write_json_out(
                    sym,
                    {"ok": True},
                    max_bytes=4096,
                    create_parents=True,
                    serializer=_spy_serializer,
                    extra_roots=(root,),
                )
            self.assertEqual(def_sym_ctx.exception.kind, safe_outputs.KIND_SYMLINK)
            self.assertIn("symlink", str(def_sym_ctx.exception).lower())
            self.assertEqual(called["count"], 0)

            if hasattr(os, "mkfifo"):
                with self.assertRaises(safe_outputs.SafeOutputError) as def_fifo_ctx:
                    safe_outputs.write_json_out(
                        fifo,
                        {"ok": True},
                        max_bytes=4096,
                        create_parents=True,
                        serializer=_spy_serializer,
                        extra_roots=(root,),
                    )
                self.assertEqual(def_fifo_ctx.exception.kind, safe_outputs.KIND_NOT_REGULAR)
                self.assertIn("non-regular", str(def_fifo_ctx.exception).lower())
                self.assertEqual(called["count"], 0)

            with self.assertRaises(safe_outputs.SafeOutputError) as def_big_ctx:
                safe_outputs.write_json_out(
                    root / "too-big-default.json",
                    {"payload": "x" * 50},
                    max_bytes=8,
                    create_parents=True,
                    serializer=lambda obj: json.dumps(obj).encode("utf-8"),
                    extra_roots=(root,),
                )
            self.assertEqual(def_big_ctx.exception.kind, safe_outputs.KIND_TOO_LARGE)

            # Non-str / non-PathLike path fails fast with KIND_INVALID_PATH before calling serializer.
            for bad_path in (123, b"/tmp/out.json", None):
                with self.subTest(bad_path=bad_path):
                    with self.assertRaises(safe_outputs.SafeOutputError) as bad_p_ctx:
                        safe_outputs.write_json_out(
                            bad_path,  # type: ignore[arg-type]
                            {"ok": True},
                            max_bytes=4096,
                            create_parents=True,
                            serializer=_spy_serializer,
                            extra_roots=(root,),
                        )
                    self.assertEqual(bad_p_ctx.exception.kind, safe_outputs.KIND_INVALID_PATH)
                    self.assertEqual(called["count"], 0)

    def test_surrogate_paths_rejected_at_preflight_and_nonblock_flags(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            surr_file = f"{root}/r\udcff.json"
            surr_dir = f"{root}/dir\udcff"
            empty_dir = root / "empty-dir"
            empty_dir.mkdir()

            # SafeOutputError never stores a lone-surrogate path in self.path.
            err_obj = safe_outputs.SafeOutputError(surr_file, "bad", safe_outputs.KIND_INVALID_PATH)
            self.assertEqual(err_obj.path, Path("."))

            # File-target preflights and writers reject lone UTF-16 surrogates before touching disk.
            for label, fn in (
                ("preflight_atomic", lambda: safe_outputs.preflight_atomic_target(surr_file, label="out")),
                ("preflight_exclusive", lambda: safe_outputs.preflight_exclusive_target(surr_file, label="out")),
                ("write_atomic", lambda: safe_outputs.write_atomic_bytes(surr_file, b"{}\n", max_bytes=1024, label="out")),
                ("write_exclusive", lambda: safe_outputs.write_exclusive_new_bytes(surr_file, b"{}\n", max_bytes=1024, label="out")),
            ):
                with self.subTest(file_op=label):
                    with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                        fn()
                    self.assertEqual(ctx.exception.kind, safe_outputs.KIND_INVALID_PATH)
                    self.assertIn("surrogate", str(ctx.exception))
                    self.assertEqual(ctx.exception.path, Path("."))

            # write_json_out rejects surrogate target before invoking serializer and formats cleanly.
            ser_calls = {"n": 0}

            def _spy_ser(_obj: object) -> bytes:
                ser_calls["n"] += 1
                return b"{}\n"

            with self.assertRaises(safe_outputs.SafeOutputError) as wjo_ctx:
                safe_outputs.write_json_out(
                    surr_file,
                    {"ok": True},
                    max_bytes=1024,
                    serializer=_spy_ser,
                    extra_roots=(root,),
                )
            self.assertEqual(wjo_ctx.exception.kind, safe_outputs.KIND_INVALID_PATH)
            self.assertEqual(ser_calls["n"], 0)
            self.assertIsInstance(str(wjo_ctx.exception).encode("utf-8"), bytes)

            # Directory-target preflights and creators reject lone UTF-16 surrogates before touching disk.
            for label, fn in (
                ("preflight_empty_or_new_dir", lambda: safe_outputs.preflight_empty_or_new_dir(surr_dir, label="out dir")),
                ("ensure_empty_regular_dir", lambda: safe_outputs.ensure_empty_regular_dir(surr_dir, label="out dir")),
            ):
                with self.subTest(dir_op=label):
                    with self.assertRaises(safe_outputs.SafeOutputError) as ctx:
                        fn()
                    self.assertEqual(ctx.exception.kind, safe_outputs.KIND_INVALID_PATH)
                    self.assertIn("surrogate", str(ctx.exception))
                    self.assertEqual(ctx.exception.path, Path("."))

            # preflight_target_outside_dirs also rejects surrogate target cleanly.
            with self.assertRaises(safe_outputs.SafeOutputError) as ov_ctx:
                safe_outputs.preflight_target_outside_dirs(surr_file, [empty_dir], label="out")
            self.assertEqual(ov_ctx.exception.kind, safe_outputs.KIND_INVALID_PATH)
            self.assertIn("surrogate", str(ov_ctx.exception))

            # Verify no surrogate files or dirs were created on disk.
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["empty-dir"])

            # Verify O_NONBLOCK is OR'd into os.open in both _check_dir_empty() and fsync_directory().
            if getattr(os, "O_DIRECTORY", 0) and getattr(os, "O_NONBLOCK", 0):
                seen_flags: list[int] = []
                real_open = os.open

                def spy_open(path, flags, *args, **kwargs):
                    seen_flags.append(flags)
                    return real_open(path, flags, *args, **kwargs)

                with mock.patch("safe_outputs.os.open", side_effect=spy_open):
                    safe_outputs.fsync_directory(empty_dir)
                self.assertEqual(len(seen_flags), 1)
                self.assertTrue(bool(seen_flags[0] & os.O_DIRECTORY))
                self.assertTrue(bool(seen_flags[0] & os.O_NONBLOCK))

                if getattr(os, "O_NOFOLLOW", 0) and os.scandir in getattr(os, "supports_fd", ()):
                    seen_flags.clear()
                    with mock.patch("safe_outputs.os.open", side_effect=spy_open):
                        safe_outputs._check_dir_empty(empty_dir, label="out dir")
                    self.assertEqual(len(seen_flags), 1)
                    self.assertTrue(bool(seen_flags[0] & os.O_DIRECTORY))
                    self.assertTrue(bool(seen_flags[0] & os.O_NOFOLLOW))
                    self.assertTrue(bool(seen_flags[0] & os.O_NONBLOCK))

            # M-R1-3: fsync_directory and preflight_target_outside_dirs tolerate ValueError from os.open/os.lstat.
            with mock.patch("safe_outputs.os.open", side_effect=ValueError("embedded null byte")):
                self.assertIsNone(safe_outputs.fsync_directory(empty_dir))
            with mock.patch("safe_outputs.os.lstat", side_effect=ValueError("embedded null byte")):
                safe_outputs.preflight_target_outside_dirs(root / "outside.json", [empty_dir], label="out")


if __name__ == "__main__":
    unittest.main()

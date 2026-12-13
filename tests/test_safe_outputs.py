import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import safe_outputs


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


if __name__ == "__main__":
    unittest.main()

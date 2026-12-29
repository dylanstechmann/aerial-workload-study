from __future__ import annotations

import ast
import errno
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import cli_hygiene
import strict_dir_inputs as sdi
import strict_inputs

ROOT = Path(__file__).resolve().parent.parent


class StrictDirInputsArchitectureTests(unittest.TestCase):
    def test_acyclic_minimal_imports_only_stdlib_strict_inputs_and_cli_hygiene(self) -> None:
        source = (ROOT / "strict_dir_inputs.py").read_text(encoding="utf-8")
        tree = ast.parse(source, filename="strict_dir_inputs.py", feature_version=(3, 9))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])

        local_py = {p.stem for p in ROOT.glob("*.py") if p.stem != "strict_dir_inputs"}
        local_imported = imported & local_py
        self.assertEqual(local_imported, {"cli_hygiene", "strict_inputs"})


class SafeDisplayNameTests(unittest.TestCase):
    def test_safe_display_name_rejects_invalid_and_surrogates(self) -> None:
        class _BadFspath:
            def __fspath__(self):
                raise TypeError("broken")

        for bad in (
            None,
            123,
            b"foo.json",
            "",
            "bad\x00.json",
            "bad\udcff.json",
            "hi\ud800.json",
            _BadFspath(),
        ):
            with self.subTest(bad=repr(bad)):
                self.assertEqual(sdi.safe_display_name(bad), "<invalid-path>")

    def test_safe_display_name_strips_controls_redacts_hosts_and_supports_repo_relative(self) -> None:
        fake_root = Path("/" + "tmp/study-root")
        # Basename mode (default)
        self.assertEqual(
            sdi.safe_display_name("/" + "home/alice/project/report.json"),
            "report.json",
        )
        self.assertEqual(
            sdi.safe_display_name("C:\\" + "Users\\alice\\report.json"),
            "report.json",
        )
        # Control characters stripped (C0, DEL, C1)
        cleaned_ctrl = sdi.safe_display_name("dir/bad\x07\n\x1b\x7f\x9bfile.json")
        self.assertEqual(cleaned_ctrl, "badfile.json")
        self.assertEqual(sdi.safe_display_name("dir/\x07\x1b\x7f"), "<file>")

        # Control-char strip cannot synthesize a host leak
        synthesized = sdi.safe_display_name("/" + "work\x07space")
        self.assertIsNone(cli_hygiene.find_host_path_leak(synthesized), synthesized)

        # Repo-relative mode (artifact_bundle_verify semantics)
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            nested = tmp / "examples" / "demo.json"
            self.assertEqual(
                sdi.safe_display_name(nested, repo_root=tmp, prefer_repo_relative=True),
                "examples/demo.json",
            )
            self.assertEqual(
                sdi.safe_display_name(nested, repo_root=str(tmp), prefer_repo_relative=True),
                "examples/demo.json",
            )
            self.assertEqual(
                sdi.safe_display_name(nested, repo_root=tmp, prefer_repo_relative=False),
                "demo.json",
            )
            # Outside repo_root falls back to basename
            outside = Path("/" + "home/alice/outside.json")
            self.assertEqual(
                sdi.safe_display_name(outside, repo_root=tmp, prefer_repo_relative=True),
                "outside.json",
            )
            # Host marker inside basename is redacted
            host_base = sdi.safe_display_name(
                "/" + "workspace", repo_root=fake_root, prefer_repo_relative=False
            )
            self.assertEqual(host_base, "<redacted>")
            self.assertIsNone(cli_hygiene.find_host_path_leak(host_base))

        # Bare-home / bare-workspace / UNC / WSL / control-synthesized host paths NEVER leak usernames
        bare_host_cases = (
            "/" + "home/alice",
            "\\" + "home\\alice",
            "/" + "home/alice/",
            "/" + "home/\u0085alice",
            "/" + "Users/bob",
            "\\" + "Users\\bob",
            "C:\\" + "Users\\Jane Doe",
            "C:\\" + "Users\\alice\\",
            "C:\\" + "Users\\\talice",
            "C:\\" + "Users\\\nalice",
            "C:\\" + "Users\\\ralice",
            "C:\\" + "Users\\\x0balice",
            "C:\\" + "Users\\\x0calice",
            "C:\\" + "Users\\\x1calice",
            "C:\\" + "Users\\\x1falice",
            "C:\\" + "Users\\\x85alice",
            "\\\\wsl.localhost\\Ubuntu\\" + "home\\alice",
            "/" + "workspace",
            "/" + "workspace\x07foo",
            "/" + "work\x07space",
            "/" + "ho\x07me/alice",
        )
        for raw_host in bare_host_cases:
            with self.subTest(bare_host=raw_host):
                for prefer_rel in (False, True):
                    got = sdi.safe_display_name(
                        raw_host, repo_root=fake_root, prefer_repo_relative=prefer_rel
                    )
                    self.assertEqual(got, "<redacted>")
                    self.assertNotIn("alice", got.lower())
                    self.assertNotIn("bob", got.lower())
                    self.assertNotIn("jane", got.lower())
                    self.assertIsNone(cli_hygiene.find_host_path_leak(got))
        self.assertEqual(sdi.safe_display_name("/" + "home/\u0085alice/secret.json"), "secret.json")
        self.assertIsNotNone(cli_hygiene.find_host_path_leak("/" + "home/\u0085alice/secret.json"))
        self.assertEqual(cli_hygiene.redact_host_paths("/" + "home/\u0085alice/secret.json"), "<host>/secret.json")
        self.assertEqual(sdi.safe_display_name("/"), "<file>")
        self.assertEqual(sdi.safe_display_name("\\"), "<file>")

        # POSIX backslash/UNC/drive/sentinel leak guard when repo_root == Path.cwd() & prefer_repo_relative=True
        cwd_root = Path.cwd()
        cwd_redacted_cases = (
            ("\\" + "home\\alice", "<redacted>"),
            ("\\" + "Users\\bob", "<redacted>"),
            ("\\\\wsl.localhost\\Ubuntu\\" + "home\\alice", "<redacted>"),
            ("\\" + "workspace", "<redacted>"),
            ("C:\\" + "Users\\Jane Doe", "<redacted>"),
            ("C:\\" + "Users\\\talice", "<redacted>"),
            ("\x07C:\\" + "Users\\\talice", "<redacted>"),
            ("./C:\\" + "Users\\\talice", "<redacted>"),
            ("<host>", "<redacted>"),
            ("<repo>", "<redacted>"),
            ("<redacted>", "<redacted>"),
            ("\\", "<file>"),
            ("\x07C:\\secret\\x.json", "x.json"),
            ("./C:\\secret\\x.json", "x.json"),
            ("\x07\\\\server\\share\\file.json", "file.json"),
            ("./\\\\server\\share\\file.json", "file.json"),
        )
        for raw_path, expected in cwd_redacted_cases:
            with self.subTest(cwd_prefer_rel=repr(raw_path)):
                got = sdi.safe_display_name(
                    raw_path, repo_root=cwd_root, prefer_repo_relative=True
                )
                self.assertEqual(got, expected)
                self.assertNotIn("alice", got.lower())
                self.assertNotIn("bob", got.lower())
                self.assertNotIn("jane", got.lower())
                self.assertNotIn("<host>", got)
                self.assertNotIn("<repo>", got)
                self.assertIsNone(cli_hygiene.find_host_path_leak(got))


class ValidateRegularFilePathTests(unittest.TestCase):
    def test_validate_regular_file_path_accepts_clean_and_rejects_hazards(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            real_sub = tmp / "sub"
            real_sub.mkdir()
            target = real_sub / "report.json"
            target.write_text("{}\n", encoding="utf-8")

            res = sdi.validate_regular_file_path(target, label="report")
            self.assertEqual(res, target)

            # Invalid types / NUL / surrogate / trailing slash / dot / dotdot
            for bad in (
                123,
                b"report.json",
                "",
                "bad\x00.json",
                str(real_sub / "bad\udcff.json"),
                f"{target}/",
                ".",
                "..",
                f"{real_sub}/.",
                f"{real_sub}/..",
            ):
                with self.subTest(bad=repr(bad)):
                    with self.assertRaises(sdi.StrictDirInputError) as ctx:
                        sdi.validate_regular_file_path(bad, label="report")
                    self.assertEqual(ctx.exception.kind, strict_inputs.KIND_PATH)

            # Symlinked parent AND unnormalized sym/.. dual-chain traversal
            sym_parent = tmp / "sym-sub"
            os.symlink(real_sub, sym_parent)
            for bad_sym in (
                sym_parent / "report.json",
                sym_parent / ".." / "sub" / "report.json",
            ):
                with self.subTest(bad_sym=str(bad_sym)):
                    with self.assertRaises(sdi.StrictDirInputError) as ctx:
                        sdi.validate_regular_file_path(bad_sym, label="report")
                    self.assertEqual(ctx.exception.kind, strict_inputs.KIND_SYMLINK_PARENT)

            # Missing parent directory
            with self.assertRaises(sdi.StrictDirInputError) as miss_ctx:
                sdi.validate_regular_file_path(tmp / "no-such-dir" / "a.json", label="report")
            self.assertEqual(miss_ctx.exception.kind, strict_inputs.KIND_PARENT_MISSING)

            # Non-directory parent component
            with self.assertRaises(sdi.StrictDirInputError) as notdir_ctx:
                sdi.validate_regular_file_path(target / "child.json", label="report")
            self.assertEqual(notdir_ctx.exception.kind, strict_inputs.KIND_PARENT_NOT_DIR)

            # UTF-8 filename byte cap
            long_name = real_sub / ("a" * 256 + ".json")
            with self.assertRaises(sdi.StrictDirInputError) as cap_ctx:
                sdi.validate_regular_file_path(long_name, label="report", max_name_utf8_bytes=255)
            self.assertEqual(cap_ctx.exception.kind, strict_inputs.KIND_PATH)

            # Invalid max_name_utf8_bytes bound
            for bad_cap in (0, -1, True):
                with self.assertRaises(sdi.StrictDirInputError) as lim_ctx:
                    sdi.validate_regular_file_path(target, max_name_utf8_bytes=bad_cap)
                self.assertEqual(lim_ctx.exception.kind, strict_inputs.KIND_LIMIT)

            # os.getcwd() OSError handled cleanly on relative path
            with mock.patch("strict_dir_inputs.os.getcwd", side_effect=OSError("no cwd")):
                with self.assertRaises(sdi.StrictDirInputError) as cwd_ctx:
                    sdi.validate_regular_file_path("report.json", label="report")
                self.assertEqual(cwd_ctx.exception.kind, strict_inputs.KIND_READ_ERROR)


class InspectStrictPathTests(unittest.TestCase):
    def test_inspect_strict_path_file_dir_symlinks_fifo_and_flags(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            sub = tmp / "bundle"
            sub.mkdir()
            reg = sub / "a.json"
            reg.write_text("{}\n", encoding="utf-8")

            # Regular dir & regular file
            d_path, d_is_dir = sdi.inspect_strict_path(sub, allow_dir=True, allow_file=True)
            self.assertEqual(d_path, sub)
            self.assertIs(d_is_dir, True)

            d_slash, d_slash_is_dir = sdi.inspect_strict_path(f"{sub}/", allow_dir=True, allow_file=False)
            self.assertEqual(d_slash, sub)
            self.assertIs(d_slash_is_dir, True)

            f_path, f_is_dir = sdi.inspect_strict_path(reg, allow_dir=True, allow_file=True)
            self.assertEqual(f_path, reg)
            self.assertIs(f_is_dir, False)

            # Mode restrictions
            with self.assertRaises(sdi.StrictDirInputError) as no_dir:
                sdi.inspect_strict_path(sub, allow_dir=False, allow_file=True)
            self.assertEqual(no_dir.exception.kind, strict_inputs.KIND_NOT_REGULAR)

            with self.assertRaises(sdi.StrictDirInputError) as no_file:
                sdi.inspect_strict_path(reg, allow_dir=True, allow_file=False)
            self.assertEqual(no_file.exception.kind, strict_inputs.KIND_NOT_REGULAR)

            with self.assertRaises(sdi.StrictDirInputError) as neither:
                sdi.inspect_strict_path(reg, allow_dir=False, allow_file=False)
            self.assertEqual(neither.exception.kind, strict_inputs.KIND_LIMIT)

            # Trailing slash on regular file rejected
            with self.assertRaises(sdi.StrictDirInputError) as f_slash:
                sdi.inspect_strict_path(f"{reg}/", allow_dir=True, allow_file=True)
            self.assertEqual(f_slash.exception.kind, strict_inputs.KIND_PATH)

            # Symlink file & symlink dir rejected
            sym_f = tmp / "sym.json"
            os.symlink(reg, sym_f)
            sym_d = tmp / "sym-dir"
            os.symlink(sub, sym_d)
            for sym_p in (sym_f, sym_d, f"{sym_d}/"):
                with self.subTest(sym_p=str(sym_p)):
                    with self.assertRaises(sdi.StrictDirInputError) as s_ctx:
                        sdi.inspect_strict_path(sym_p)
                    self.assertEqual(s_ctx.exception.kind, strict_inputs.KIND_SYMLINK)

            # Unnormalized sym/.. parent rejected as KIND_SYMLINK_PARENT
            with self.assertRaises(sdi.StrictDirInputError) as sp_ctx:
                sdi.inspect_strict_path(sym_d / ".." / "bundle")
            self.assertEqual(sp_ctx.exception.kind, strict_inputs.KIND_SYMLINK_PARENT)

            # Missing path -> KIND_MISSING
            with self.assertRaises(sdi.StrictDirInputError) as m_ctx:
                sdi.inspect_strict_path(tmp / "absent.json")
            self.assertEqual(m_ctx.exception.kind, strict_inputs.KIND_MISSING)

            # Lone surrogate rejected -> KIND_PATH
            with self.assertRaises(sdi.StrictDirInputError) as sur_ctx:
                sdi.inspect_strict_path(str(sub / "bad\udcff.json"))
            self.assertEqual(sur_ctx.exception.kind, strict_inputs.KIND_PATH)

            # FIFO -> KIND_NOT_REGULAR
            if hasattr(os, "mkfifo"):
                fifo = tmp / "pipe.json"
                os.mkfifo(fifo)
                with self.assertRaises(sdi.StrictDirInputError) as fifo_ctx:
                    sdi.inspect_strict_path(fifo)
                self.assertEqual(fifo_ctx.exception.kind, strict_inputs.KIND_NOT_REGULAR)


class ScanRegularJsonDirTests(unittest.TestCase):
    def test_scan_regular_json_dir_happy_path_and_all_adversarial_cases(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            clean = tmp / "clean"
            clean.mkdir()
            (clean / "02-b.json").write_text("{}\n", encoding="utf-8")
            (clean / "01-a.json").write_text("{}\n", encoding="utf-8")

            # Sorted lexicographic output (both POSIX fd path and fallback path)
            self.assertEqual(sdi.scan_regular_json_dir(clean), ["01-a.json", "02-b.json"])
            with mock.patch.object(sdi, "_SCANDIR_SUPPORTS_FD", False):
                self.assertEqual(sdi.scan_regular_json_dir(clean), ["01-a.json", "02-b.json"])

            # Empty directory: allow_empty=False fails, allow_empty=True returns []
            empty = tmp / "empty"
            empty.mkdir()
            with self.assertRaises(sdi.StrictDirInputError) as emp_ctx:
                sdi.scan_regular_json_dir(empty, allow_empty=False)
            self.assertEqual(emp_ctx.exception.kind, strict_inputs.KIND_OTHER)
            self.assertEqual(sdi.scan_regular_json_dir(empty, allow_empty=True), [])

            # Symlink target dir & symlink parent
            sym_dir = tmp / "sym-clean"
            os.symlink(clean, sym_dir)
            with self.assertRaises(sdi.StrictDirInputError) as sd_ctx:
                sdi.scan_regular_json_dir(sym_dir)
            self.assertEqual(sd_ctx.exception.kind, strict_inputs.KIND_SYMLINK)

            nested_parent = tmp / "real-parent"
            nested_parent.mkdir()
            inner = nested_parent / "inner"
            inner.mkdir()
            (inner / "a.json").write_text("{}\n", encoding="utf-8")
            sym_parent = tmp / "sym-parent"
            os.symlink(nested_parent, sym_parent)
            with self.assertRaises(sdi.StrictDirInputError) as sp_ctx:
                sdi.scan_regular_json_dir(sym_parent / "inner")
            self.assertEqual(sp_ctx.exception.kind, strict_inputs.KIND_SYMLINK_PARENT)

            # Symlink file inside directory
            d_sym = tmp / "d-sym"
            d_sym.mkdir()
            os.symlink(clean / "01-a.json", d_sym / "link.json")
            with self.assertRaises(sdi.StrictDirInputError) as sf_ctx:
                sdi.scan_regular_json_dir(d_sym)
            self.assertEqual(sf_ctx.exception.kind, strict_inputs.KIND_SYMLINK)

            # Subdirectory inside directory
            d_sub = tmp / "d-sub"
            d_sub.mkdir()
            (d_sub / "nested").mkdir()
            with self.assertRaises(sdi.StrictDirInputError) as sub_ctx:
                sdi.scan_regular_json_dir(d_sub)
            self.assertEqual(sub_ctx.exception.kind, strict_inputs.KIND_NOT_REGULAR)

            # FIFO inside directory
            if hasattr(os, "mkfifo"):
                d_fifo = tmp / "d-fifo"
                d_fifo.mkdir()
                os.mkfifo(d_fifo / "pipe.json")
                with self.assertRaises(sdi.StrictDirInputError) as fifo_ctx:
                    sdi.scan_regular_json_dir(d_fifo)
                self.assertEqual(fifo_ctx.exception.kind, strict_inputs.KIND_NOT_REGULAR)

            # Stray non-.json file: rejected when strict_json_only=True, skipped when False
            d_stray = tmp / "d-stray"
            d_stray.mkdir()
            (d_stray / "01-a.json").write_text("{}\n", encoding="utf-8")
            (d_stray / "notes.txt").write_text("hi\n", encoding="utf-8")
            with self.assertRaises(sdi.StrictDirInputError) as stray_ctx:
                sdi.scan_regular_json_dir(d_stray, strict_json_only=True)
            self.assertEqual(stray_ctx.exception.kind, strict_inputs.KIND_OTHER)
            self.assertEqual(
                sdi.scan_regular_json_dir(d_stray, strict_json_only=False),
                ["01-a.json"],
            )

            # Non-UTF-8 surrogateescape filename (both .txt and .json) fails closed cleanly
            d_nonutf8 = tmp / "d-nonutf8"
            d_nonutf8.mkdir()
            raw_bad = os.fsencode(str(d_nonutf8)) + b"/bad\xff.json"
            try:
                with open(raw_bad, "wb") as fh:
                    fh.write(b"{}\n")
            except OSError:
                pass
            else:
                with self.assertRaises(sdi.StrictDirInputError) as nu_ctx:
                    sdi.scan_regular_json_dir(d_nonutf8)
                self.assertEqual(nu_ctx.exception.kind, strict_inputs.KIND_PATH)
                self.assertFalse(cli_hygiene.has_surrogates(str(nu_ctx.exception)))
                self.assertIsInstance(str(nu_ctx.exception).encode("utf-8"), bytes)

            # Entry cap and JSON file cap
            d_cap = tmp / "d-cap"
            d_cap.mkdir()
            for i in range(4):
                (d_cap / f"f{i}.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaises(sdi.StrictDirInputError) as ec_ctx:
                sdi.scan_regular_json_dir(d_cap, max_entries=3, max_json_files=10)
            self.assertEqual(ec_ctx.exception.kind, strict_inputs.KIND_WORK_CAP)
            with self.assertRaises(sdi.StrictDirInputError) as jc_ctx:
                sdi.scan_regular_json_dir(d_cap, max_entries=10, max_json_files=3)
            self.assertEqual(jc_ctx.exception.kind, strict_inputs.KIND_WORK_CAP)

    def test_scan_regular_json_dir_fd_hardening_samestat_eloop_and_duplicate_names(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            clean = tmp / "clean"
            clean.mkdir()
            (clean / "a.json").write_text("{}\n", encoding="utf-8")

            # O_NOFOLLOW ELOOP race translated to KIND_SYMLINK
            if getattr(os, "O_DIRECTORY", 0) and getattr(os, "O_NOFOLLOW", 0):
                with mock.patch(
                    "strict_dir_inputs.os.open",
                    side_effect=OSError(errno.ELOOP, "Too many levels of symbolic links"),
                ):
                    with self.assertRaises(sdi.StrictDirInputError) as eloop_ctx:
                        sdi.scan_regular_json_dir(clean)
                    self.assertEqual(eloop_ctx.exception.kind, strict_inputs.KIND_SYMLINK)

                # samestat mismatch (directory swapped concurrently) fails closed AND closes fd!
                closed_fds: list[int] = []
                real_close = os.close

                def tracking_close(fd: int) -> None:
                    closed_fds.append(fd)
                    real_close(fd)

                with mock.patch("strict_dir_inputs.os.path.samestat", return_value=False), mock.patch(
                    "strict_dir_inputs.os.close", side_effect=tracking_close
                ):
                    with self.assertRaises(sdi.StrictDirInputError) as swap_ctx:
                        sdi.scan_regular_json_dir(clean)
                    self.assertEqual(swap_ctx.exception.kind, strict_inputs.KIND_READ_ERROR)
                self.assertEqual(len(closed_fds), 1)

            # Duplicate entry names from filesystem / mocked scandir rejected fail-closed
            class _FakeEntry:
                def __init__(self, name: str) -> None:
                    self.name = name

                def stat(self, *, follow_symlinks: bool = True):
                    class _St:
                        st_mode = stat.S_IFREG | 0o644

                    return _St()

            class _FakeScandir:
                def __enter__(self):
                    return iter([_FakeEntry("dup.json"), _FakeEntry("dup.json")])

                def __exit__(self, *args):
                    return False

            with mock.patch("strict_dir_inputs.os.scandir", return_value=_FakeScandir()):
                with self.assertRaises(sdi.StrictDirInputError) as dup_ctx:
                    sdi.scan_regular_json_dir(clean)
                self.assertEqual(dup_ctx.exception.kind, strict_inputs.KIND_OTHER)


class Round1HardeningTests(unittest.TestCase):
    def test_i2_dot_and_dotdot_directory_paths_and_symlink_kind_precision(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = tmp / "bundle"
            bundle.mkdir()
            reg = bundle / "01-a.json"
            reg.write_text("{}\n", encoding="utf-8")
            nested = bundle / "nested"
            nested.mkdir()

            sym = tmp / "sym-bundle"
            os.symlink(bundle, sym)

            # '.', './', '..', and 'bundle/.' succeed when allow_dir=True!
            old_cwd = os.getcwd()
            try:
                os.chdir(bundle)
                p_dot, is_d_dot = sdi.inspect_strict_path(".", allow_dir=True, allow_file=False)
                self.assertEqual(p_dot, bundle)
                self.assertIs(is_d_dot, True)

                p_slash, is_d_slash = sdi.inspect_strict_path("./", allow_dir=True, allow_file=True)
                self.assertEqual(p_slash, bundle)
                self.assertIs(is_d_slash, True)

                os.chdir(nested)
                p_up, is_d_up = sdi.inspect_strict_path("..", allow_dir=True, allow_file=False)
                self.assertEqual(p_up, bundle)
                self.assertIs(is_d_up, True)
            finally:
                os.chdir(old_cwd)

            p_bdot, is_d_bdot = sdi.inspect_strict_path(
                f"{bundle}/.", allow_dir=True, allow_file=True
            )
            self.assertEqual(p_bdot, bundle)
            self.assertIs(is_d_bdot, True)

            # file.json/ and file.json/. rejected as KIND_PATH even when allow_dir=True!
            for bad_file in (f"{reg}/", f"{reg}/."):
                with self.subTest(bad_file=bad_file):
                    with self.assertRaises(sdi.StrictDirInputError) as f_ctx:
                        sdi.inspect_strict_path(bad_file, allow_dir=True, allow_file=True)
                    self.assertEqual(f_ctx.exception.kind, strict_inputs.KIND_PATH)

            # '.' / '..' / 'bundle/.' rejected upfront when allow_dir=False (file-only mode).
            for bad_fonly in (".", "..", f"{bundle}/."):
                with self.subTest(bad_fonly=bad_fonly):
                    with self.assertRaises(sdi.StrictDirInputError) as fo_ctx:
                        sdi.inspect_strict_path(bad_fonly, allow_dir=False, allow_file=True)
                    self.assertEqual(fo_ctx.exception.kind, strict_inputs.KIND_PATH)

            # sym/. -> KIND_SYMLINK; sym/.. -> KIND_SYMLINK_PARENT (not masked as KIND_PATH)!
            with self.assertRaises(sdi.StrictDirInputError) as sym_dot_ctx:
                sdi.inspect_strict_path(f"{sym}/.", allow_dir=True, allow_file=False)
            self.assertEqual(sym_dot_ctx.exception.kind, strict_inputs.KIND_SYMLINK)

            with self.assertRaises(sdi.StrictDirInputError) as sym_up_ctx:
                sdi.inspect_strict_path(f"{sym}/..", allow_dir=True, allow_file=False)
            self.assertEqual(sym_up_ctx.exception.kind, strict_inputs.KIND_SYMLINK_PARENT)

            # Tailored wording when allow_file=False on non-regular FIFO
            if hasattr(os, "mkfifo"):
                fifo = tmp / "pipe"
                os.mkfifo(fifo)
                with self.assertRaises(sdi.StrictDirInputError) as fifo_dir_ctx:
                    sdi.inspect_strict_path(fifo, allow_dir=True, allow_file=False)
                self.assertEqual(fifo_dir_ctx.exception.kind, strict_inputs.KIND_NOT_REGULAR)
                self.assertNotIn("file or directory", str(fifo_dir_ctx.exception))

    def test_m1_samestat_raw_vs_abs_expected_stat_single_walk_and_nonblock(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = tmp / "bundle"
            bundle.mkdir()
            (bundle / "01-a.json").write_text("{}\n", encoding="utf-8")

            # 1. open_and_scan_regular_json_dir performs a single ancestor walk and returns (abs_dir, names).
            lstat_calls: list[Path] = []
            real_lstat = os.lstat

            def spy_lstat(p, *args, **kwargs):
                lstat_calls.append(Path(p))
                return real_lstat(p, *args, **kwargs)

            with mock.patch("strict_dir_inputs.os.lstat", side_effect=spy_lstat):
                abs_d, names = sdi.open_and_scan_regular_json_dir(bundle)
            self.assertEqual(abs_d, bundle)
            self.assertEqual(names, ["01-a.json"])
            # Each ancestor + target stat'd at most once (single ancestor walk).
            self.assertEqual(lstat_calls.count(bundle), 1)
            self.assertEqual(lstat_calls.count(tmp), 1)

            # 2. inspect_or_scan_regular_json_dir performs a single ancestor walk for BOTH dirs and files!
            lstat_calls.clear()
            with mock.patch("strict_dir_inputs.os.lstat", side_effect=spy_lstat):
                abs_p, is_dir, scanned = sdi.inspect_or_scan_regular_json_dir(bundle)
            self.assertEqual(abs_p, bundle)
            self.assertIs(is_dir, True)
            self.assertEqual(scanned, ["01-a.json"])
            self.assertEqual(lstat_calls.count(bundle), 1)
            self.assertEqual(lstat_calls.count(tmp), 1)

            reg_file = bundle / "01-a.json"
            lstat_calls.clear()
            with mock.patch("strict_dir_inputs.os.lstat", side_effect=spy_lstat):
                abs_f, is_f_dir, f_scanned = sdi.inspect_or_scan_regular_json_dir(reg_file)
            self.assertEqual(abs_f, reg_file)
            self.assertIs(is_f_dir, False)
            self.assertIsNone(f_scanned)
            self.assertEqual(lstat_calls.count(reg_file), 1)
            self.assertEqual(lstat_calls.count(bundle), 1)
            self.assertEqual(lstat_calls.count(tmp), 1)

            # 2a. inspect_or_scan_regular_json_dir honors custom dir_label on empty dir and allow_dir=False on dir.
            empty_dir = tmp / "empty-bundle"
            empty_dir.mkdir()
            with self.assertRaises(sdi.StrictDirInputError) as empty_ctx:
                sdi.inspect_or_scan_regular_json_dir(
                    empty_dir,
                    label="input item",
                    dir_label="custom bundle dir",
                    allow_empty=False,
                )
            self.assertEqual(empty_ctx.exception.kind, strict_inputs.KIND_OTHER)
            self.assertIn("custom bundle dir", str(empty_ctx.exception))
            self.assertNotIn("input item", str(empty_ctx.exception))

            with self.assertRaises(sdi.StrictDirInputError) as no_dir_ctx:
                sdi.inspect_or_scan_regular_json_dir(
                    bundle,
                    label="single file input",
                    allow_dir=False,
                    allow_file=True,
                )
            self.assertEqual(no_dir_ctx.exception.kind, strict_inputs.KIND_NOT_REGULAR)
            self.assertIn("single file input", str(no_dir_ctx.exception))

            # 2b. inspect_strict_path_stat + scan_regular_json_dir(expected_stat=...) binds initial stat
            #     and detects concurrent directory swap via samestat!
            abs_s, is_s_dir, initial_st = sdi.inspect_strict_path_stat(bundle)
            self.assertEqual(abs_s, bundle)
            self.assertIs(is_s_dir, True)
            self.assertEqual(
                sdi.scan_regular_json_dir(abs_s, expected_stat=initial_st),
                ["01-a.json"],
            )

            other_dir = tmp / "other"
            other_dir.mkdir()
            other_st = os.lstat(other_dir)
            with self.assertRaises(sdi.StrictDirInputError) as swap_ctx:
                sdi.scan_regular_json_dir(abs_p, expected_stat=other_st)
            self.assertEqual(swap_ctx.exception.kind, strict_inputs.KIND_READ_ERROR)

            # 3. _inspect_strict_path_with_stat verifies samestat when raw_obj != abs_path.
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                with mock.patch("strict_dir_inputs.os.path.samestat", return_value=False):
                    with self.assertRaises(sdi.StrictDirInputError) as raw_abs_ctx:
                        sdi.inspect_strict_path("bundle")
                    self.assertEqual(raw_abs_ctx.exception.kind, strict_inputs.KIND_SYMLINK)
            finally:
                os.chdir(old_cwd)

            # 4. O_NONBLOCK is OR'd into os.open flags when available.
            if getattr(os, "O_DIRECTORY", 0) and getattr(os, "O_NOFOLLOW", 0) and getattr(os, "O_NONBLOCK", 0):
                seen_flags: list[int] = []
                real_open = os.open

                def spy_open(path, flags, *args, **kwargs):
                    seen_flags.append(flags)
                    return real_open(path, flags, *args, **kwargs)

                with mock.patch("strict_dir_inputs.os.open", side_effect=spy_open):
                    sdi.scan_regular_json_dir(bundle)
                self.assertEqual(len(seen_flags), 1)
                self.assertTrue(bool(seen_flags[0] & os.O_NONBLOCK))

    def test_m3_windows_drive_root_and_bare_drive_handling(self) -> None:
        # Bare 'C:', 'C:.', 'C:..', 'C:\', 'C:/' rejected under os.sep == '\\'.
        with mock.patch("strict_dir_inputs.os.sep", "\\"):
            for bad_win in ("C:", "d:", "C:.", "C:..", "d:.", "d:..", "C:\\", "C:/"):
                with self.subTest(bad_win=bad_win):
                    with self.assertRaises(sdi.StrictDirInputError) as ctx:
                        sdi.validate_regular_file_path(bad_win, label="win-input")
                    self.assertEqual(ctx.exception.kind, strict_inputs.KIND_PATH)

            for bad_fonly in ("C:", "C:.", "C:.."):
                with self.subTest(file_only_win=bad_fonly):
                    with self.assertRaises(sdi.StrictDirInputError) as f_ctx:
                        sdi.inspect_strict_path(bad_fonly, allow_dir=False, allow_file=True)
                    self.assertEqual(f_ctx.exception.kind, strict_inputs.KIND_PATH)

            # Under os.sep == '\\', drive root 'C:\\' / 'C://' is preserved as 'C:/' (not 'C:')
            # and does NOT trip had_trailing_slash when allow_dir=True.
            class _FakeDirStat:
                st_mode = stat.S_IFDIR | 0o755
                st_ino = 1
                st_dev = 1

            seen_abspath_args: list[str] = []

            def fake_abspath(p: str) -> str:
                seen_abspath_args.append(p)
                return p

            with mock.patch("strict_dir_inputs.os.path.abspath", side_effect=fake_abspath), mock.patch(
                "strict_dir_inputs.os.lstat", return_value=_FakeDirStat()
            ):
                res_p, res_is_dir = sdi.inspect_strict_path("C:\\\\", allow_dir=True, allow_file=False)
            self.assertIs(res_is_dir, True)
            self.assertEqual(seen_abspath_args, ["C:/"])
            self.assertEqual(res_p, Path("C:/"))

    def test_r2_expected_stat_never_bypasses_ancestors_and_fallback_errors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            real_parent = tmp / "real-parent"
            real_parent.mkdir()
            inner = real_parent / "inner"
            inner.mkdir()
            reg = inner / "01-a.json"
            reg.write_text("{}\n", encoding="utf-8")
            sym_parent = tmp / "sym-parent"
            os.symlink(real_parent, sym_parent)

            # I-R2-2: Passing expected_stat must NEVER bypass symlinked parents or sym/.. checks!
            inner_st = os.lstat(inner)
            for bad_dir in (sym_parent / "inner", sym_parent / ".." / "real-parent" / "inner"):
                with self.subTest(bad_dir=str(bad_dir)):
                    with self.assertRaises(sdi.StrictDirInputError) as sp_ctx:
                        sdi.scan_regular_json_dir(bad_dir, expected_stat=inner_st)
                    self.assertEqual(sp_ctx.exception.kind, strict_inputs.KIND_SYMLINK_PARENT)

            # I-R2-2 & M-R2-3: Non-directory os.stat_result AND non-stat_result expected_stat fail with KIND_LIMIT.
            for bad_st in (os.lstat(reg), "not-a-stat", 123):
                with self.subTest(bad_expected_stat=type(bad_st).__name__):
                    with self.assertRaises(sdi.StrictDirInputError) as lim_ctx:
                        sdi.scan_regular_json_dir(inner, expected_stat=bad_st)  # type: ignore[arg-type]
                    self.assertEqual(lim_ctx.exception.kind, strict_inputs.KIND_LIMIT)

            # M-R2-3: missing/.. -> KIND_PARENT_MISSING; file.json/.. -> KIND_PARENT_NOT_DIR
            with self.assertRaises(sdi.StrictDirInputError) as mp_ctx:
                sdi.inspect_strict_path(tmp / "missing" / "..", allow_dir=True, allow_file=False)
            self.assertEqual(mp_ctx.exception.kind, strict_inputs.KIND_PARENT_MISSING)

            with self.assertRaises(sdi.StrictDirInputError) as fp_ctx:
                sdi.inspect_strict_path(reg / "..", allow_dir=True, allow_file=False)
            self.assertEqual(fp_ctx.exception.kind, strict_inputs.KIND_PARENT_NOT_DIR)

            # M-R2-3: Non-fd fallback error branches (_SCANDIR_SUPPORTS_FD = False)
            class _FakeSymSt:
                st_mode = stat.S_IFLNK | 0o777

            class _FakeRegSt:
                st_mode = stat.S_IFREG | 0o644

            real_lstat = os.lstat

            def _make_race_lstat(on_target_second_call):
                seen_target = {"n": 0}

                def _raced(p, *args, **kwargs):
                    if Path(p) == inner:
                        seen_target["n"] += 1
                        if seen_target["n"] == 2:
                            return on_target_second_call()
                    return real_lstat(p, *args, **kwargs)

                return _raced

            with mock.patch.object(sdi, "_SCANDIR_SUPPORTS_FD", False):
                # 1. FileNotFoundError -> KIND_MISSING
                def _raise_enoent():
                    raise FileNotFoundError(errno.ENOENT, "gone")

                with mock.patch("strict_dir_inputs.os.lstat", side_effect=_make_race_lstat(_raise_enoent)):
                    with self.assertRaises(sdi.StrictDirInputError) as m_ctx:
                        sdi.scan_regular_json_dir(inner)
                    self.assertEqual(m_ctx.exception.kind, strict_inputs.KIND_MISSING)

                # 2. S_ISLNK -> KIND_SYMLINK
                with mock.patch("strict_dir_inputs.os.lstat", side_effect=_make_race_lstat(_FakeSymSt)):
                    with self.assertRaises(sdi.StrictDirInputError) as s_ctx:
                        sdi.scan_regular_json_dir(inner)
                    self.assertEqual(s_ctx.exception.kind, strict_inputs.KIND_SYMLINK)

                # 3. not S_ISDIR -> KIND_NOT_REGULAR
                with mock.patch("strict_dir_inputs.os.lstat", side_effect=_make_race_lstat(_FakeRegSt)):
                    with self.assertRaises(sdi.StrictDirInputError) as nr_ctx:
                        sdi.scan_regular_json_dir(inner)
                    self.assertEqual(nr_ctx.exception.kind, strict_inputs.KIND_NOT_REGULAR)

                # 4. samestat=False -> KIND_READ_ERROR
                with mock.patch("strict_dir_inputs.os.path.samestat", return_value=False):
                    with self.assertRaises(sdi.StrictDirInputError) as ss_ctx:
                        sdi.scan_regular_json_dir(inner)
                    self.assertEqual(ss_ctx.exception.kind, strict_inputs.KIND_READ_ERROR)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import cli_hygiene
import repo_integrity_audit
import strict_inputs

ROOT = Path(__file__).resolve().parent.parent


class _CustomError(ValueError):
    """Sentinel exception type to verify error_cls plumbing."""


class CliHygieneConstantsAndJsonTests(unittest.TestCase):
    def test_fail_closed_flags_and_patterns_contract(self):
        self.assertEqual(
            cli_hygiene.FAIL_CLOSED_FLAGS,
            {
                "synthetic": True,
                "controls_robot": False,
                "controls_flight": False,
                "physical_operation_authorized": False,
                "construction_authorized": False,
                "site_approved": False,
                "resolves_human_gate": False,
                "human_review_still_required": True,
                "software_auto_clears_unconfirmed_or_overdue": False,
            },
        )
        self.assertIsInstance(cli_hygiene.HOST_PATH_PATTERNS, tuple)
        self.assertGreaterEqual(len(cli_hygiene.HOST_PATH_PATTERNS), 4)
        for pat in cli_hygiene.HOST_PATH_PATTERNS:
            self.assertIsInstance(pat, re.Pattern)

    def test_forbidden_privacy_keys_shared_and_iterative_scanner(self):
        expected_keys = frozenset(
            {
                "lat",
                "lon",
                "latitude",
                "longitude",
                "coordinates",
                "gps",
                "route",
                "ticks",
                "gpx_path",
                "skipped_indices",
                "gap_locations",
                "timestamp",
                "recorded_at",
            }
        )
        self.assertEqual(cli_hygiene.FORBIDDEN_PRIVACY_KEYS, expected_keys)
        self.assertEqual(len(cli_hygiene.FORBIDDEN_PRIVACY_KEYS), 13)
        self.assertEqual(
            cli_hygiene.FORBIDDEN_PRIVACY_KEYS,
            repo_integrity_audit.FORBIDDEN_PRIVACY_KEYS,
        )
        self.assertIs(
            repo_integrity_audit.FORBIDDEN_PRIVACY_KEYS,
            cli_hygiene.FORBIDDEN_PRIVACY_KEYS,
        )

        self.assertEqual(
            cli_hygiene.find_forbidden_privacy_keys(
                {"a": [{"LAT": 1}, {"nested": {"gpx_path": "x"}}]}
            ),
            ["/a/0/LAT", "/a/1/nested/gpx_path"],
        )
        self.assertEqual(
            cli_hygiene.find_forbidden_privacy_keys(
                {"clean": [{"job_id": "j-1", "status": "pending"}, {"nested": {"count": 2}}]}
            ),
            [],
        )
        # RFC 6901 pointer escaping and nested forbidden keys + max_hits bound.
        self.assertEqual(
            cli_hygiene.find_forbidden_privacy_keys(
                {"a/b~c": {"gps": {"lat": 1}, "timestamp": 2}}, max_hits=2
            ),
            ["/a~1b~0c/gps", "/a~1b~0c/gps/lat"],
        )
        # Host paths inside ancestor JSON keys (including raw newline-split / trailing-space /
        # pre-escaped bare keys), cross-key host-path synthesis, oversized post-redaction keys,
        # lone-surrogate keys, and post-truncation leak-synthesizing keys must all be bounded
        # and redacted BEFORE RFC 6901 ~1 escaping in O(depth) memory.
        synth_key = ("x" * (cli_hygiene.MAX_ERROR_CHARS - 13)) + "/" + "work" + "spaceXYZ1"
        host_key_hits = cli_hygiene.find_forbidden_privacy_keys(
            {
                "/" + "home/alice/secret": {"lat": 0},
                "/" + "home/\nsecretalice": {"lat": 1},
                "/" + "home/\n   secretalice": {"lat": 2},
                "/" + "home/\n   secretalice\n   ": {"lat": 3},
                "/" + "home/\\x0a   secretalice": {"lat": 4},
                "/" + "Users/\nsecretbob": {"lat": 5},
                "//" + "secretserver/secretshare/Users/\nsecretdave": {"lat": 6},
                "//" + "secretserver/secretshare/Users/\n   secretdave ": {"lat": 7},
                "/" + "home/al\nsecretice": {"lat": 8},
                "C:/" + "Users/\nsecretcarol": {"lat": 9},
                "C:\\" + "Users\\\nsecretcarol": {"lat": 10},
                "/" + "home/alice/" + ("a" * 50_000): {"lon": 1},
                "bad\ud800key": {"lon": 2},
                synth_key: {"lon": 3},
                "home": {"\nsecretalice": {"lat": 11}},
                "Users": {"\tsecretbob": {"lat": 12}},
                "work" + "space": {"lat": 13},
                "C:\\" + "Users\\First Zelda": {"lat": 14},
                "\\\\" + "secretserver\\secretshare\\Users\\First Zelda": {"lat": 15},
                "/" + "home/al\\x0a   secretice": {"lat": 16},
                "C:\\" + "Users\\al\\x0a   secretcarol": {"lat": 17},
                "\\\\" + "secretserver\\secretshare\\Users": {"secretdave": {"lat": 18}},
                "\\\\" + "secretserver\\secretshare\\Users\\": {"secretdave": {"lat": 19}},
            },
            max_hits=30,
        )
        self.assertEqual(len(host_key_hits), 23)
        for ptr in host_key_hits:
            for secret in ("alice", "bob", "dave", "carol", "zelda", "secretice", "secretserver", "secretshare"):
                self.assertNotIn(secret, ptr.lower(), ptr)
            self.assertLessEqual(len(ptr), cli_hygiene.MAX_ERROR_CHARS + 32, ptr)
            self.assertFalse(cli_hygiene.has_surrogates(ptr), ptr)
            self.assertIsNone(cli_hygiene.find_host_path_leak(ptr), ptr)
            self.assertIsNone(cli_hygiene.find_host_path_leak(repr(ptr)), ptr)
        # Verify the post-redaction oversized key actually truncated and cross-key/control keys collapsed.
        self.assertTrue(any("..." in ptr and ptr.endswith("/lon") for ptr in host_key_hits), host_key_hits)
        self.assertGreaterEqual(sum(1 for ptr in host_key_hits if ptr.startswith("/<redacted>/")), 21, host_key_hits)

        # Ancestor-segment memoization must avoid O(max_hits * len(ancestor)) CPU amplification.
        t_memo = time.monotonic()
        memo_hits = cli_hygiene.find_forbidden_privacy_keys(
            {"\x01" + ("k" * 200_000): [{"lat": i} for i in range(50)]}, max_hits=50
        )
        self.assertEqual(len(memo_hits), 50)
        self.assertLess(time.monotonic() - t_memo, 2.0)

        # Deep nested wide structure (O(depth) lazy pointer memory, zero O(width*depth) amplification).
        deep_wide: dict = {"a": [[] for _ in range(2_000)]}
        for _ in range(55):
            deep_wide = {"~" * 400: deep_wide}
        self.assertEqual(cli_hygiene.find_forbidden_privacy_keys(deep_wide), [])
        self.assertEqual(
            cli_hygiene.find_forbidden_privacy_keys({"lat": 1}, max_hits=0),
            [],
        )
        for bad_hits in (-1, True, False, "2"):
            with self.subTest(bad_hits=bad_hits):
                with self.assertRaises(ValueError):
                    cli_hygiene.find_forbidden_privacy_keys({"lat": 1}, max_hits=bad_hits)

        # Deeply nested structure must not hit RecursionError (iterative traversal).
        deep: dict = {"lat": 1}
        for _ in range(1500):
            deep = {"n": deep}
        hits = cli_hygiene.find_forbidden_privacy_keys(deep)
        self.assertEqual(len(hits), 1)
        self.assertTrue(hits[0].endswith("/lat"))

    def test_canonical_json_bytes_and_output_byte_limit(self):
        payload = cli_hygiene.canonical_json_bytes({"b": 2, "a": 1})
        self.assertEqual(payload, b'{\n  "a": 1,\n  "b": 2\n}\n')

        with self.assertRaises(ValueError):
            cli_hygiene.canonical_json_bytes({"bad": float("nan")})

        # Exact limit passes; cap + 1 raises custom error_cls.
        cli_hygiene.check_output_byte_limit(
            b"1234", max_bytes=4, label="report", error_cls=_CustomError
        )
        with self.assertRaises(_CustomError) as ctx:
            cli_hygiene.check_output_byte_limit(
                b"12345", max_bytes=4, label="report", error_cls=_CustomError
            )
        self.assertIn("4-byte output limit", str(ctx.exception))

        for bad_limit in (-1, True, False, "4"):
            with self.subTest(bad_limit=bad_limit):
                with self.assertRaises(_CustomError):
                    cli_hygiene.check_output_byte_limit(
                        b"x", max_bytes=bad_limit, label="report", error_cls=_CustomError
                    )

        for bad_payload in ("str", None, 123):
            with self.subTest(bad_payload=bad_payload):
                with self.assertRaises(_CustomError):
                    cli_hygiene.check_output_byte_limit(
                        bad_payload,  # type: ignore[arg-type]
                        max_bytes=16,
                        label="report",
                        error_cls=_CustomError,
                    )


class HostPathLeakAndRedactionTests(unittest.TestCase):
    def test_find_and_redact_host_paths_covers_all_edge_cases(self):
        repo_root = Path("/" + "workspace/aerial-workload-study")
        leaks = [
            ("ws-double-slash", "path: //" + "workspace/secret.json"),
            ("ws-bare", 'cwd="' + "/" + 'workspace"'),
            ("home-at", "err: /" + "home/u@host/x.json"),
            ("home-plus", "err: /" + "home/alice+dev/x.json"),
            ("users-mac", "err: /" + "Users/bob/proj/a.json"),
            ("win-space-bs", "err: C:\\" + "Users\\first last\\file.json"),
            ("win-space-fwd", "err: C:/" + "Users/First Last/file.json"),
            ("win-repr", "invalid: 'C:\\\\" + "Users\\\\alice\\\\x'"),
            ("win-repr-space", "invalid: 'C:\\\\" + "Users\\\\First Last\\\\project'"),
            ("win-at", "err: C:\\" + "Users\\alice@corp\\x"),
            ("win-lower", "err: c:\\" + "users\\alice\\x"),
        ]
        for label, sample in leaks:
            with self.subTest(case=label):
                self.assertIsNotNone(cli_hygiene.find_host_path_leak(sample))
                redacted = cli_hygiene.redact_host_paths(sample, repo_root)
                self.assertIsNone(cli_hygiene.find_host_path_leak(redacted), redacted)
                for secret in ("alice", "bob", "u@host", "first", "last", "First", "Last"):
                    self.assertNotIn(secret, redacted, f"{label}: {redacted!r}")
        self.assertEqual(
            cli_hygiene.redact_host_paths("err: C:/" + "Users/First Last/file.json", repo_root),
            "err: <host>/file.json",
        )

        # Sibling directory sharing repo_root as prefix must NOT collapse to '<repo>-copy'.
        sibling = f"dir: {repo_root}-copy/a.json"
        sibling_redacted = cli_hygiene.redact_host_paths(sibling, repo_root)
        self.assertNotIn("<repo>-copy", sibling_redacted)
        self.assertIn("-copy/a.json", sibling_redacted)
        self.assertIsNone(cli_hygiene.find_host_path_leak(sibling_redacted))

        # Filesystem root Path("/") and relative paths must never mangle or defeat redaction.
        sample = "boom at /" + "home/alice/secret and /" + "workspace/file"
        for safe_root in (Path("/"), Path("rel"), Path("a"), Path("w")):
            with self.subTest(safe_root=str(safe_root)):
                res = cli_hygiene.redact_host_paths(sample, safe_root)
                self.assertEqual(res, "boom at <host>/secret and <host>/file")
                self.assertIsNone(cli_hygiene.find_host_path_leak(res))

        # Duplicate roots passed in wrong length order still match longest root first.
        short_root = Path("/" + "workspace")
        long_root = Path("/" + "workspace/aerial-workload-study")
        in_repo = f"file: {long_root}/handoffs.json"
        self.assertEqual(
            cli_hygiene.redact_host_paths(in_repo, short_root, long_root, short_root),
            "file: handoffs.json",
        )
        self.assertEqual(
            cli_hygiene.redact_host_paths(f"dir: {long_root}/", long_root),
            "dir: <repo>/",
        )

        # Clean samples must not false-positive.
        for clean in (
            "handoffs.json",
            "examples/multi-job-retrieval-handoffs.json",
            "see /workspaces/demo",
            "see /workspace-guide",
            "see C:\\Users2\\foo",
            "host /home path",
        ):
            with self.subTest(clean=clean):
                self.assertIsNone(cli_hygiene.find_host_path_leak(clean))


class ResolveRepoRootTests(unittest.TestCase):
    def test_resolve_repo_root_checks_bad_fspath_and_default_parents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real_dir = root / "repo"
            real_dir.mkdir()

            self.assertEqual(
                cli_hygiene.resolve_repo_root(
                    None, default_root=real_dir, error_cls=_CustomError
                ),
                real_dir.resolve(),
            )
            self.assertEqual(
                cli_hygiene.resolve_repo_root(
                    str(real_dir), default_root=root, error_cls=_CustomError
                ),
                real_dir.resolve(),
            )

            # PathLike whose __fspath__ raises TypeError must raise error_cls.
            class _BadPathLike:
                def __fspath__(self):
                    raise TypeError("broken fspath")

            with self.assertRaises(_CustomError):
                cli_hygiene.resolve_repo_root(
                    _BadPathLike(), default_root=real_dir, error_cls=_CustomError
                )

            # Symlinked root rejected.
            sym_root = root / "sym-repo"
            os.symlink(real_dir, sym_root)
            with self.assertRaises(_CustomError) as sym_ctx:
                cli_hygiene.resolve_repo_root(
                    sym_root, default_root=real_dir, error_cls=_CustomError
                )
            self.assertIn("symlink", str(sym_ctx.exception).lower())

            # Symlinked parent rejected even when value is None (default_root used).
            nested = real_dir / "nested"
            nested.mkdir()
            real_lstat = os.lstat

            class _FakeSymStat:
                st_mode = stat.S_IFLNK | 0o777

            def fake_lstat(p):
                if Path(p) == real_dir:
                    return _FakeSymStat()
                return real_lstat(p)

            with mock.patch("cli_hygiene.os.lstat", side_effect=fake_lstat):
                with self.assertRaises(_CustomError) as parent_ctx:
                    cli_hygiene.resolve_repo_root(
                        None, default_root=nested, error_cls=_CustomError
                    )
            self.assertIn("symlinked parent", str(parent_ctx.exception).lower())

            # Non-directory, empty, NUL, and non-PathLike rejected.
            plain_file = root / "file.txt"
            plain_file.write_text("x", encoding="utf-8")
            for bad in ("", "a\x00b", b"/tmp", 42, plain_file, root / "missing"):
                with self.subTest(bad=bad):
                    with self.assertRaises(_CustomError):
                        cli_hygiene.resolve_repo_root(
                            bad, default_root=real_dir, error_cls=_CustomError
                        )


class ValidateInputNameAndErrorsTests(unittest.TestCase):
    def test_validate_input_name_accepts_clean_and_rejects_unsafe(self):
        self.assertEqual(
            cli_hygiene.validate_input_name(
                "examples/handoffs.json", field="input_name", error_cls=_CustomError
            ),
            "examples/handoffs.json",
        )
        bad_names = [
            "",
            123,
            "a\x00b.json",
            "bad\nname.json",
            "bad\tname.json",
            "bad\x7fname.json",
            "sub\\file.json",
            "..",
            "../etc/passwd",
            "a/../b.json",
            "/abs/file.json",
            "C:\\file.json",
            "C:/file.json",
            "rel/" + "workspace/a.json",
            "rel/" + "home/alice/a.json",
            "rel/" + "Users/bob/a.json",
        ]
        for bad in bad_names:
            with self.subTest(bad=bad):
                with self.assertRaises(_CustomError):
                    cli_hygiene.validate_input_name(
                        bad, field="input_name", error_cls=_CustomError
                    )

    def test_dedupe_and_bound_errors(self):
        raw = ["err-1", "err-1", "err-2", "x" * 500, "err-3"]
        bounded = cli_hygiene.dedupe_and_bound_errors(raw, limit=3)
        self.assertIsInstance(bounded, list)
        self.assertEqual(len(bounded), 3)
        self.assertEqual(bounded[0], "err-1")
        self.assertEqual(bounded[1], "err-2")
        self.assertEqual(len(bounded[2]), 400)
        self.assertTrue(bounded[2].endswith("..."))

        bounded2, truncated = cli_hygiene.dedupe_and_bound_errors_with_flag(raw, limit=3)
        self.assertEqual(bounded2, bounded)
        self.assertTrue(truncated)

        small, trunc_small = cli_hygiene.dedupe_and_bound_errors_with_flag(
            ["a", "a", "b"], limit=5
        )
        self.assertEqual(small, ["a", "b"])
        self.assertFalse(trunc_small)

    def test_generator_sha256_with_kind(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "gen.py"
            payload = b"print('ok')\n"
            script.write_bytes(payload)

            digest, kind = cli_hygiene.generator_sha256_with_kind(script)
            self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
            self.assertIsNone(kind)

            sym = root / "sym.py"
            os.symlink(script, sym)
            d_sym, k_sym = cli_hygiene.generator_sha256_with_kind(sym)
            self.assertIsNone(d_sym)
            self.assertEqual(k_sym, strict_inputs.KIND_SYMLINK)

            d_miss, k_miss = cli_hygiene.generator_sha256_with_kind(root / "absent.py")
            self.assertIsNone(d_miss)
            self.assertEqual(k_miss, strict_inputs.KIND_MISSING)

            sub = root / "dir.py"
            sub.mkdir()
            d_dir, k_dir = cli_hygiene.generator_sha256_with_kind(sub)
            self.assertIsNone(d_dir)
            self.assertEqual(k_dir, strict_inputs.KIND_NOT_REGULAR)


class TerminalSanitizeContainsFloatAndParserTests(unittest.TestCase):
    def test_sanitize_terminal_text_escapes_c0_del_and_c1(self) -> None:
        self.assertEqual(cli_hygiene.sanitize_terminal_text("clean text ~ \u00a0 café"), "clean text ~ \u00a0 café")
        sample = "a\x00\x07\t\n\r\x1b[31m\x7f\x80\x9b2J\x9fz"
        sanitized = cli_hygiene.sanitize_terminal_text(sample)
        self.assertEqual(
            sanitized,
            "a\\x00\\x07\\x09\\x0a\\x0d\\x1b[31m\\x7f\\x80\\x9b2J\\x9fz",
        )
        for ch in ("\x00", "\x07", "\t", "\n", "\r", "\x1b", "\x7f", "\x80", "\x9b", "\x9f"):
            self.assertNotIn(ch, sanitized)

    def test_contains_float_iterative_dicts_lists_tuples(self) -> None:
        self.assertTrue(cli_hygiene.contains_float(0.0))
        self.assertTrue(cli_hygiene.contains_float(float("nan")))
        self.assertTrue(cli_hygiene.contains_float({"a": 1.5}))
        self.assertTrue(cli_hygiene.contains_float({1.5: "val"}))
        self.assertTrue(cli_hygiene.contains_float((1, 2.5)))
        self.assertTrue(cli_hygiene.contains_float({"a": [1, (2, {3: 4.0})]}))

        self.assertFalse(cli_hygiene.contains_float(None))
        self.assertFalse(cli_hygiene.contains_float(True))
        self.assertFalse(cli_hygiene.contains_float(42))
        self.assertFalse(cli_hygiene.contains_float("3.14"))
        self.assertFalse(cli_hygiene.contains_float({"a": (1, [2, None, False, "x"])}))

        # Deeply nested structure must not hit RecursionError.
        deep: object = (1, 2)
        for _ in range(1500):
            deep = [deep]
        self.assertFalse(cli_hygiene.contains_float(deep))
        deep_f: object = (1, 2.5)
        for _ in range(1500):
            deep_f = {"k": deep_f}
        self.assertTrue(cli_hygiene.contains_float(deep_f))

        # Cyclic list/dict and shared-DAG containers terminate in linear time (I-1).
        cyc_list: list = []
        cyc_list.append(cyc_list)
        self.assertFalse(cli_hygiene.contains_float(cyc_list))
        cyc_list_f: list = [1.25]
        cyc_list_f.append(cyc_list_f)
        self.assertTrue(cli_hygiene.contains_float(cyc_list_f))

        cyc_dict: dict = {}
        cyc_dict["self"] = cyc_dict
        self.assertFalse(cli_hygiene.contains_float(cyc_dict))
        cyc_dict_f: dict = {"leaf": 0.5}
        cyc_dict_f["self"] = cyc_dict_f
        self.assertTrue(cli_hygiene.contains_float(cyc_dict_f))

        dag: tuple = (1, 2)
        for _ in range(40):
            dag = (dag, dag)
        self.assertFalse(cli_hygiene.contains_float(dag))
        dag_f: tuple = (1, 2.5)
        for _ in range(40):
            dag_f = (dag_f, dag_f)
        self.assertTrue(cli_hygiene.contains_float(dag_f))

    def test_redacting_argument_parser_top_level_and_subparsers(self) -> None:
        fake_root = Path("/" + "workspace/aerial-workload-study")
        parser = cli_hygiene.RedactingArgumentParser(
            prog="demo-cli",
            redact_roots=(fake_root,),
        )
        sub = parser.add_subparsers(dest="cmd", required=True)
        p_run = sub.add_parser("run")
        p_run.add_argument("--flag")

        bad_choice = "/" + "home/alice/secret\x1b[31m\x9b"
        bad_arg = "--bad-/" + "home/alice/secret\x1b[31m\x9b"
        for argv in ([bad_choice], ["run", bad_arg]):
            with self.subTest(argv=argv):
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    with self.assertRaises(SystemExit) as exit_ctx:
                        parser.parse_args(argv)
                self.assertEqual(exit_ctx.exception.code, 2)
                stderr_text = err_buf.getvalue()
                self.assertIn("<host>", stderr_text)
                self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_text), stderr_text)
                self.assertNotIn("alice", stderr_text)
                self.assertNotIn("\x1b", stderr_text)
                self.assertNotIn("\x9b", stderr_text)
                self.assertIn("\\x1b", stderr_text)
                self.assertIn("\\x9b", stderr_text)

        # sanitize_terminal=False still redacts host paths without escaping control chars.
        parser_raw = cli_hygiene.RedactingArgumentParser(
            prog="demo-raw",
            redact_roots=(fake_root,),
            sanitize_terminal=False,
        )
        err_raw = io.StringIO()
        with contextlib.redirect_stderr(err_raw):
            with self.assertRaises(SystemExit) as exit_raw:
                parser_raw.parse_args(["--bad-/" + "Users/bob/file"])
        self.assertEqual(exit_raw.exception.code, 2)
        self.assertIsNone(cli_hygiene.find_host_path_leak(err_raw.getvalue()))
        self.assertNotIn("bob", err_raw.getvalue())

        # I-2 & M-3: \r, \x0c, \x85 in prog are escaped (not split into raw newlines),
        # \u2028 is not split into a newline, genuine LF stays intact, and _print_message is used.
        captured_messages: list[str] = []

        class _SpyParser(cli_hygiene.RedactingArgumentParser):
            def _print_message(self, message, file=None):
                if message:
                    captured_messages.append(message)
                super()._print_message(message, file=file)

        spy_p = _SpyParser(
            prog="cli\r\x0c\x85\u2028name",
            redact_roots=(fake_root,),
        )
        err_ctrl = io.StringIO()
        with contextlib.redirect_stderr(err_ctrl):
            with self.assertRaises(SystemExit) as exit_ctrl:
                spy_p.parse_args(["--bad-/" + "home/alice/x"])
        self.assertEqual(exit_ctrl.exception.code, 2)
        ctrl_out = err_ctrl.getvalue()
        usage_msgs = [m for m in captured_messages if m.startswith("usage: ")]
        self.assertEqual(len(usage_msgs), 1, captured_messages)
        usage_msg = usage_msgs[0]
        for bad_ch, esc in (("\r", "\\x0d"), ("\x0c", "\\x0c"), ("\x85", "\\x85")):
            self.assertNotIn(bad_ch, ctrl_out, ctrl_out)
            self.assertIn(esc, ctrl_out, ctrl_out)
            self.assertNotIn(bad_ch, usage_msg, usage_msg)
            self.assertIn(esc, usage_msg, usage_msg)
        self.assertIn("\u2028", usage_msg)
        self.assertTrue(usage_msg.endswith("\n"), repr(usage_msg))
        self.assertEqual(usage_msg.count("\n"), 1, repr(usage_msg))

        # I-3: parser_class=None and nested subparsers preserve subclass & redaction settings.
        p_none = _SpyParser(prog="nested-cli", redact_roots=(fake_root,))
        sub1 = p_none.add_subparsers(dest="lvl1", required=True, parser_class=None)
        p_lvl1 = sub1.add_parser("group")
        self.assertIsInstance(p_lvl1, _SpyParser)
        sub2 = p_lvl1.add_subparsers(dest="lvl2", required=True, parser_class=None)
        p_lvl2 = sub2.add_parser("leaf")
        self.assertIsInstance(p_lvl2, _SpyParser)
        err_nested = io.StringIO()
        with contextlib.redirect_stderr(err_nested):
            with self.assertRaises(SystemExit) as exit_nested:
                p_none.parse_args(["group", "leaf", "--bad-/" + "home/alice/secret\x9b"])
        self.assertEqual(exit_nested.exception.code, 2)
        nested_out = err_nested.getvalue()
        self.assertIn("<host>", nested_out)
        self.assertNotIn("alice", nested_out)
        self.assertNotIn("\x9b", nested_out)
        self.assertIn("\\x9b", nested_out)

    def test_all_20_unpinned_clis_redact_host_paths_on_invalid_flags(self) -> None:
        bad_flag = "--bad-/" + "home/alice/secret"
        bad_cmd = "/" + "home/alice/secret"
        cli_invocations: list[tuple[str, list[str]]] = [
            # 8 bundle/explorer CLIs
            ("artifact_bundle_diff.py", [bad_cmd]),
            ("artifact_bundle_diff.py", ["check", bad_flag]),
            ("artifact_bundle_export.py", [bad_cmd]),
            ("artifact_bundle_export.py", ["check", bad_flag]),
            ("artifact_bundle_series.py", [bad_cmd]),
            ("artifact_bundle_series.py", ["check", bad_flag]),
            ("artifact_bundle_verify.py", [bad_cmd]),
            ("artifact_bundle_verify.py", ["check", bad_flag]),
            ("explorer_report_verify.py", [bad_cmd]),
            ("explorer_report_verify.py", ["verify", "r.json", bad_flag]),
            ("explorer_report_verify.py", ["check", bad_flag]),
            ("build_explorer.py", [bad_flag]),
            ("domain_rollup_v2.py", ["--receipt", "r.json", "--out", "o.json", bad_flag]),
            ("sensitivity_sweep.py", [bad_flag]),
            # 5 analytical/audit/fuzz CLIs
            ("queue_lifecycle.py", [bad_cmd]),
            ("queue_lifecycle.py", ["check", bad_flag]),
            ("review_triage.py", [bad_cmd]),
            ("review_triage.py", ["check", bad_flag]),
            ("staffing_envelope.py", [bad_cmd]),
            ("staffing_envelope.py", ["check", bad_flag]),
            ("repo_integrity_audit.py", [bad_cmd]),
            ("repo_integrity_audit.py", ["check", bad_flag]),
            ("stress_fuzz_harness.py", [bad_cmd]),
            ("stress_fuzz_harness.py", ["check", bad_flag]),
            ("stress_fuzz_harness.py", ["run", bad_flag]),
            # 7 legacy & settlement unpinned CLIs
            ("oce_evidence.py", ["--manifest", "m.json", "--oce-result", "r.json", bad_flag]),
            ("survey_evidence.py", ["--manifest", "m.json", "--oce-result", "r.json", bad_flag]),
            ("settlement_operations_contribution.py", [bad_cmd]),
            ("settlement_operations_contribution.py", ["emit-settlement-003", bad_flag]),
            ("settlement_006_contribution.py", [bad_cmd]),
            ("settlement_006_contribution.py", ["emit-settlement-006", bad_flag]),
            ("settlement_007_contribution.py", [bad_cmd]),
            ("settlement_007_contribution.py", ["emit-settlement-007", bad_flag]),
            ("settlement_006_dispatch_audit.py", [bad_cmd]),
            ("settlement_006_dispatch_audit.py", ["emit", bad_flag]),
            ("settlement_007_dispatch_audit.py", [bad_cmd]),
            ("settlement_007_dispatch_audit.py", ["emit", bad_flag]),
        ]
        distinct_scripts = {script for script, _ in cli_invocations}
        self.assertEqual(len(distinct_scripts), 20)

        for script, cli_args in cli_invocations:
            with self.subTest(script=script, args=cli_args):
                proc = subprocess.run(
                    [sys.executable, "-B", script, *cli_args],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("<host>", proc.stderr, proc.stderr)
                self.assertIsNone(
                    cli_hygiene.find_host_path_leak(proc.stderr),
                    f"{script} {cli_args} leaked host path: {proc.stderr!r}",
                )
                self.assertNotIn("alice", proc.stderr, proc.stderr)

    def test_five_unpinned_settlement_clis_preflight_out_early_and_redact(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            non_regular_dir = tmp / "out-is-dir"
            non_regular_dir.mkdir()
            missing_scenario = tmp / "definitely-missing-scenario.json"

            settlement_emit_cmds = [
                ("settlement_operations_contribution.py", "emit-settlement-003"),
                ("settlement_006_contribution.py", "emit-settlement-006"),
                ("settlement_007_contribution.py", "emit-settlement-007"),
                ("settlement_006_dispatch_audit.py", "emit"),
                ("settlement_007_dispatch_audit.py", "emit"),
            ]
            for script, subcmd in settlement_emit_cmds:
                with self.subTest(script=script):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            script,
                            subcmd,
                            "--scenario",
                            str(missing_scenario),
                            "--out",
                            str(non_regular_dir),
                        ],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    # Early --out preflight fails on non-regular target BEFORE missing --scenario!
                    self.assertIn("non-regular", proc.stderr.lower(), proc.stderr)
                    self.assertIsNone(cli_hygiene.find_host_path_leak(proc.stderr), proc.stderr)

    def test_redact_cli_text_redacts_host_paths_extra_roots_and_control_chars(self) -> None:
        fake_root = Path("/" + "tmp/custom-study-root")
        sample = (
            f"failed reading {fake_root}/examples/handoffs.json and "
            + "/"
            + "home/alice/secret\x1b[31m\x7f\x9b"
        )
        redacted_kw = cli_hygiene.redact_cli_text(sample, extra_roots=(fake_root,))
        redacted_pos = cli_hygiene.redact_cli_text(sample, (fake_root,))
        self.assertEqual(redacted_kw, redacted_pos)
        self.assertIn("examples/handoffs.json", redacted_kw)
        self.assertIn("<host>/secret", redacted_kw)
        self.assertNotIn("alice", redacted_kw)
        self.assertNotIn(str(fake_root), redacted_kw)
        self.assertIn("\\x1b[31m\\x7f\\x9b", redacted_kw)
        self.assertIsNone(cli_hygiene.find_host_path_leak(redacted_kw))

        # Default extra_roots=() still redacts host markers and escapes control characters.
        default_out = cli_hygiene.redact_cli_text(
            "bad " + "/" + "workspace/secret.json\r\n"
        )
        self.assertEqual(default_out, "bad <host>/secret.json\\x0d\\x0a")
        self.assertIsNone(cli_hygiene.find_host_path_leak(default_out))

        # Passing a single Path as extra_roots works without iterating characters.
        single_root = cli_hygiene.redact_cli_text(
            f"err at {fake_root}/a.json", extra_roots=fake_root  # type: ignore[arg-type]
        )
        self.assertEqual(single_root, "err at a.json")

        # Non-str inputs and extra_roots=None are coerced and redacted cleanly.
        self.assertEqual(
            cli_hygiene.redact_cli_text(
                Path("/" + "home/alice/secret.json"), extra_roots=None  # type: ignore[arg-type]
            ),
            "<host>/secret.json",
        )
        self.assertEqual(
            cli_hygiene.redact_cli_text(
                ValueError("boom at " + "/" + "workspace/secret\x1b[31m"),  # type: ignore[arg-type]
                extra_roots=None,  # type: ignore[arg-type]
            ),
            "boom at <host>/secret\\x1b[31m",
        )
        self.assertEqual(
            cli_hygiene.redact_cli_text(12345, extra_roots=None),  # type: ignore[arg-type]
            "12345",
        )

    def test_promoted_public_contracts_and_backward_compat_aliases(self) -> None:
        import artifact_bundle_verify
        import queue_lifecycle
        import review_triage
        import settlement_006_dispatch_audit
        import settlement_007_dispatch_audit
        import settlement_operations_contribution

        self.assertIs(
            artifact_bundle_verify.COMPARE_DOC_INT_KEYS,
            artifact_bundle_verify._COMPARE_DOC_INT_KEYS,
        )
        self.assertIs(
            queue_lifecycle.apply_receipt_latency,
            queue_lifecycle._apply_receipt_latency,
        )
        self.assertIs(review_triage.ScenarioCausalModel, review_triage._ScenarioCausalModel)
        self.assertIs(review_triage.build_triage_timeline, review_triage._build_triage_timeline)
        self.assertIs(
            review_triage.run_single_policy_simulation,
            review_triage._run_single_policy_simulation,
        )
        self.assertIs(
            settlement_007_dispatch_audit.build_72h_multiday_handoffs_document,
            settlement_007_dispatch_audit._build_72h_multiday_handoffs_document,
        )
        for mod in (settlement_006_dispatch_audit, settlement_007_dispatch_audit):
            self.assertIs(mod.load_strict_json_file, mod._load_strict_json_file)
            self.assertIs(mod.write_json_out, mod._write_json_out)
        self.assertIs(
            settlement_operations_contribution.write_json_out,
            settlement_operations_contribution._write_json_out,
        )


class SurrogateSafetyAndFinalizeErrorsTests(unittest.TestCase):
    def test_has_and_sanitize_surrogates_handles_all_surrogate_codepoints(self) -> None:
        self.assertFalse(cli_hygiene.has_surrogates(""))
        self.assertFalse(cli_hygiene.has_surrogates("clean ascii & café ☃"))
        self.assertFalse(cli_hygiene.has_surrogates("\ud7ff\ue000"))

        for sample in ("\ud800", "\udbff", "\udc00", "\udcff", "\udfff", "bad\udcff.json"):
            with self.subTest(sample=repr(sample)):
                self.assertTrue(cli_hygiene.has_surrogates(sample))
                cleaned = cli_hygiene.sanitize_surrogates(sample)
                self.assertFalse(cli_hygiene.has_surrogates(cleaned))
                # Must encode to UTF-8 cleanly without UnicodeEncodeError.
                self.assertIsInstance(cleaned.encode("utf-8"), bytes)

        self.assertEqual(cli_hygiene.sanitize_surrogates("plain text"), "plain text")
        self.assertEqual(cli_hygiene.sanitize_surrogates("bad\udcff.json"), "bad\\udcff.json")
        self.assertEqual(cli_hygiene.sanitize_surrogates("hi\ud800lo\udfff"), "hi\\ud800lo\\udfff")

    def test_validate_input_name_rejects_lone_utf16_surrogates(self) -> None:
        for bad in ("bad\udcff.json", "hi\ud800.json", "end\udfff.json", "\udc80"):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(_CustomError):
                    cli_hygiene.validate_input_name(
                        bad, field="input_name", error_cls=_CustomError
                    )

    def test_dedupe_and_bound_errors_handles_surrogates_without_unicode_encode_error(self) -> None:
        raw = [
            "bad file: stray\udcff.json",
            "bad file: stray\udcff.json",
            ("z" * 398) + "\udcff\udcfe",
        ]
        bounded, truncated = cli_hygiene.dedupe_and_bound_errors_with_flag(raw)
        self.assertFalse(truncated)
        self.assertEqual(len(bounded), 2)
        for item in bounded:
            self.assertFalse(cli_hygiene.has_surrogates(item))
            self.assertLessEqual(len(item), cli_hygiene.MAX_ERROR_CHARS)
            self.assertIsInstance(item.encode("utf-8"), bytes)

        bounded2 = cli_hygiene.dedupe_and_bound_errors(raw)
        self.assertEqual(bounded2, bounded)

    def test_sanitize_terminal_text_and_redact_cli_text_escape_surrogates(self) -> None:
        s = cli_hygiene.sanitize_terminal_text("bad\udcff\x1b[31m")
        self.assertFalse(cli_hygiene.has_surrogates(s))
        self.assertEqual(s, "bad\\udcff\\x1b[31m")
        self.assertIsInstance(s.encode("utf-8"), bytes)

        r = cli_hygiene.redact_cli_text("err /" + "home/alice/bad\udcff.json")
        self.assertFalse(cli_hygiene.has_surrogates(r))
        self.assertIsNone(cli_hygiene.find_host_path_leak(r))
        self.assertNotIn("alice", r)
        self.assertIsInstance(r.encode("utf-8"), bytes)

    def test_finalize_redacted_errors_handles_surrogates_post_truncation_leaks_and_bounds(self) -> None:
        # 1. Post-truncation '/workspace...' leak synthesis is re-redacted cleanly.
        pad = "a" * 387
        tricky = pad + "/" + "workspaceXXXXXtail"
        self.assertIsNone(cli_hygiene.find_host_path_leak(tricky))

        fake_root = Path("/" + "tmp/study-root")
        raw_errors = [
            tricky,
            f"read {fake_root}/bad\udcff.json from /" + "home/alice/secret",
            f"read {fake_root}/bad\udcff.json from /" + "home/alice/secret",
        ]
        finalized, truncated = cli_hygiene.finalize_redacted_errors(
            raw_errors, extra_roots=(fake_root,)
        )
        self.assertFalse(truncated)
        self.assertEqual(len(finalized), 2)
        for item in finalized:
            self.assertFalse(cli_hygiene.has_surrogates(item))
            self.assertLessEqual(len(item), cli_hygiene.MAX_ERROR_CHARS)
            self.assertIsNone(cli_hygiene.find_host_path_leak(item), item)
            self.assertNotIn("alice", item)
            self.assertIsInstance(item.encode("utf-8"), bytes)
        self.assertIn("<host>", finalized[0])
        self.assertIn("bad\\udcff.json", finalized[1])

        # 2. Custom expanding redactor in pass 2 is re-truncated and bounded <= MAX_ERROR_CHARS.
        calls = {"n": 0}

        def expanding_redactor(text: str) -> str:
            calls["n"] += 1
            if calls["n"] == 2:
                return text + "EXTRA_EXPANSION"
            return text

        long_msg = "x" * (cli_hygiene.MAX_ERROR_CHARS + 20)
        fin_exp, _ = cli_hygiene.finalize_redacted_errors(
            [long_msg], redactor=expanding_redactor
        )
        self.assertEqual(len(fin_exp), 1)
        self.assertLessEqual(len(fin_exp[0]), cli_hygiene.MAX_ERROR_CHARS)
        self.assertIsNone(cli_hygiene.find_host_path_leak(fin_exp[0]))

        # 3. Stubborn redactor that keeps emitting a host leak or > MAX_ERROR_CHARS falls back to "<redacted>".
        fin_leak, _ = cli_hygiene.finalize_redacted_errors(
            ["anything"],
            redactor=lambda _s: "/" + "home/alice/stubborn",
        )
        self.assertEqual(fin_leak, ["<redacted>"])

        fin_over, _ = cli_hygiene.finalize_redacted_errors(
            ["anything"],
            redactor=lambda _s: "q" * (cli_hygiene.MAX_ERROR_CHARS + 5),
        )
        self.assertEqual(fin_over, ["<redacted>"])

        # 4. Two distinct messages that both collapse to "<redacted>" are deduplicated.
        fin_dedup, _ = cli_hygiene.finalize_redacted_errors(
            ["first", "second"],
            redactor=lambda _s: "/" + "workspace/always",
        )
        self.assertEqual(fin_dedup, ["<redacted>"])

        # 5. Single Path extra_roots and None extra_roots work cleanly.
        fin_single, _ = cli_hygiene.finalize_redacted_errors(
            [f"err at {fake_root}/a.json"], extra_roots=fake_root  # type: ignore[arg-type]
        )
        self.assertEqual(fin_single, ["err at a.json"])
        fin_none, _ = cli_hygiene.finalize_redacted_errors(
            ["err /" + "home/alice/a.json"], extra_roots=None
        )
        self.assertEqual(fin_none, ["err <host>/a.json"])

    def test_finalize_redacted_errors_redacts_before_escaping_surrogates_and_validates_bounds(
        self,
    ) -> None:
        # I-1: Lone surrogates inside usernames or roots must NOT bypass host-path redaction.
        surrogate_root = Path("/opt/dir\udcff")
        cases = [
            ("home-prefix-surrogate", "/" + "home/\udcffalice/secret.json", "alice"),
            ("home-mid-surrogate", "/" + "home/al\udcffice/secret.json", "ice"),
            ("users-prefix-surrogate", "/" + "Users/\udcffbob/secret.json", "bob"),
            ("win-prefix-surrogate", "C:\\" + "Users\\\udcffalice\\secret.json", "alice"),
            ("surrogate-extra-root", f"{surrogate_root}/sub/report.json", "opt/dir"),
        ]
        for label, sample, leaked_token in cases:
            with self.subTest(case=label):
                fin, _ = cli_hygiene.finalize_redacted_errors(
                    [sample], extra_roots=(surrogate_root,)
                )
                self.assertEqual(len(fin), 1)
                self.assertFalse(cli_hygiene.has_surrogates(fin[0]))
                self.assertIsNone(cli_hygiene.find_host_path_leak(fin[0]), fin[0])
                self.assertNotIn(leaked_token, fin[0], fin[0])
                self.assertIsInstance(fin[0].encode("utf-8"), bytes)

        # Custom redactor receives raw text so host paths with surrogates are redacted before escape.
        fin_custom, _ = cli_hygiene.finalize_redacted_errors(
            ["/" + "home/\udcffalice/secret.json"],
            redactor=lambda s: cli_hygiene.redact_host_paths(s),
        )
        self.assertEqual(fin_custom, ["<host>/secret.json"])

        # Custom redactor that raises UnicodeEncodeError falls back safely WITHOUT leaking host paths (I-R2-1, M-R3-2).
        def strict_utf8_redactor(text: str) -> str:
            text.encode("utf-8")
            return cli_hygiene.redact_host_paths(text)

        non_redacting_utf8 = lambda s: (s.encode("utf-8"), s)[1]

        fin_fallback, _ = cli_hygiene.finalize_redacted_errors(
            ["err bad\udcff.json at /" + "workspace/x"],
            redactor=strict_utf8_redactor,
        )
        self.assertEqual(fin_fallback, ["err bad\\udcff.json at <host>/x"])

        for redactor_name, redactor_fn in (
            ("strict_utf8_redactor", strict_utf8_redactor),
            ("non_redacting_utf8", non_redacting_utf8),
        ):
            for lbl, sample, expected_exact in (
                ("utf8-home-prefix", "/" + "home/\udcffalice/secret.json", ["<host>/secret.json"]),
                ("utf8-users-prefix", "/" + "Users/\udcffbob/secret.json", ["<host>/secret.json"]),
                ("utf8-home-mid", "/" + "home/al\udcffice/secret.json", ["<host>/secret.json"]),
                ("utf8-win-mid", "C:\\" + "Users\\al\udcffice\\secret.json", ["<host>\\secret.json"]),
            ):
                # Test with extra_roots=() as well as non-empty extra_roots.
                for roots_label, roots_arg in (
                    ("empty_roots", ()),
                    ("with_surrogate_root", (surrogate_root,)),
                ):
                    with self.subTest(redactor=redactor_name, case=lbl, roots=roots_label):
                        fin_u, _ = cli_hygiene.finalize_redacted_errors(
                            [sample],
                            extra_roots=roots_arg,
                            redactor=redactor_fn,
                        )
                        self.assertEqual(fin_u, expected_exact)
                        self.assertFalse(cli_hygiene.has_surrogates(fin_u[0]))
                        self.assertIsNone(cli_hygiene.find_host_path_leak(fin_u[0]), fin_u[0])

            with self.subTest(redactor=redactor_name, case="utf8-surrogate-root"):
                fin_r, _ = cli_hygiene.finalize_redacted_errors(
                    [f"{surrogate_root}/sub/report.json"],
                    extra_roots=(surrogate_root,),
                    redactor=redactor_fn,
                )
                self.assertEqual(fin_r, ["sub/report.json"])
                self.assertFalse(cli_hygiene.has_surrogates(fin_r[0]))
                self.assertIsNone(cli_hygiene.find_host_path_leak(fin_r[0]), fin_r[0])

        # Stubborn / identity redactor with roots=() emitting a surrogate- or plain-host path fails closed to "<redacted>"
        # BEFORE truncation (so max_chars=5 returns "<reda", never a truncated leak prefix like "/h..." or "/w...").
        for lbl, sample, bad_redactor in (
            ("identity-prefix", "/" + "home/\udcffalice/stubborn", lambda s: s),
            ("stubborn-prefix", "/" + "home/\udcffalice/stubborn", lambda _s: "/" + "home/\udcffalice/stubborn"),
            ("stubborn-mid", "/" + "home/al\udcffice/stubborn", lambda _s: "/" + "home/al\udcffice/stubborn"),
            ("stubborn-plain-ws", "any", lambda _s: "/" + "workspace/always"),
        ):
            with self.subTest(stubborn_surrogate_redactor=lbl):
                fin_st, _ = cli_hygiene.finalize_redacted_errors(
                    [sample],
                    redactor=bad_redactor,
                )
                self.assertEqual(fin_st, ["<redacted>"])
                fin_trunc, _ = cli_hygiene.finalize_redacted_errors(
                    [sample],
                    redactor=bad_redactor,
                    max_chars=5,
                )
                self.assertEqual(fin_trunc, ["<reda"])

        # M-2: Invalid bounds fail BEFORE iterating errors or invoking redactor.
        called = {"n": 0}

        def spy_redactor(text: str) -> str:
            called["n"] += 1
            return text

        for bad_kw in (
            {"limit": -1},
            {"limit": True},
            {"max_chars": 0},
            {"max_chars": False},
            {"max_text_bytes": -1},
            {"max_text_bytes": True},
        ):
            with self.subTest(bad_kw=bad_kw):
                with self.assertRaises(ValueError):
                    cli_hygiene.finalize_redacted_errors(
                        ["err"], redactor=spy_redactor, **bad_kw
                    )
        self.assertEqual(called["n"], 0)

        # M-2 & M-R2-2: bytes / bytearray / memoryview extra_roots rejected with TypeError instead of iterating ints.
        for bad_roots in (b"/tmp", bytearray(b"/tmp"), memoryview(b"/tmp")):
            with self.subTest(bad_roots=type(bad_roots).__name__):
                with self.assertRaises(TypeError):
                    cli_hygiene.finalize_redacted_errors(
                        ["err"], extra_roots=bad_roots  # type: ignore[arg-type]
                    )

    def test_final_five_unpinned_clis_uniform_two_pass_surrogate_redaction_and_stderr(self) -> None:
        import artifact_bundle_diff
        import artifact_bundle_export
        import artifact_bundle_series
        import artifact_bundle_verify
        import build_explorer
        import queue_lifecycle
        import review_triage
        import staffing_envelope
        import stress_fuzz_harness

        handoffs = str(ROOT / "handoffs.json")
        mods = (
            ("artifact_bundle_export", artifact_bundle_export),
            ("queue_lifecycle", queue_lifecycle),
            ("review_triage", review_triage),
            ("staffing_envelope", staffing_envelope),
            ("repo_integrity_audit", repo_integrity_audit),
            ("stress_fuzz_harness", stress_fuzz_harness),
        )
        stderr_mods = mods + (
            ("artifact_bundle_verify", artifact_bundle_verify),
            ("artifact_bundle_diff", artifact_bundle_diff),
            ("artifact_bundle_series", artifact_bundle_series),
        )

        # 1. All 6 CLIs share two-pass surrogate-safe error finalization (host paths with
        #    embedded surrogates redacted BEFORE surrogate escape, and truncation cannot synthesize leaks).
        surr_root = Path("/opt/repo\udcff")
        samples = [
            "/" + "home/\udcffalice/secret.json",
            f"{surr_root}/sub/report.json",
            "x" * 392 + "/" + "home/bob/leak.json",
        ]
        for mod_name, mod in mods:
            with self.subTest(finalize_cli=mod_name):
                fin, _ = mod._finalize_errors(samples, surr_root)
                self.assertEqual(fin[0], "<host>/secret.json")
                self.assertEqual(fin[1], "sub/report.json")
                for item in fin:
                    self.assertFalse(cli_hygiene.has_surrogates(item), item)
                    self.assertIsNone(cli_hygiene.find_host_path_leak(item), item)
                    self.assertIsInstance(item.encode("utf-8"), bytes)

        # 2. All 10 CLI invocations reject surrogate --out at preflight (exit 2) and sanitize control chars +
        #    surrogates on stderr via cli_hygiene.redact_cli_text().
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bad_out = f"{tmp}/r\udcff.json"
            cli_invocations = (
                ("artifact_bundle_export", artifact_bundle_export, ["check", "--out", bad_out]),
                ("artifact_bundle_verify", artifact_bundle_verify, ["check", "--out", bad_out]),
                ("artifact_bundle_diff", artifact_bundle_diff, ["check", "--out", bad_out]),
                ("artifact_bundle_series", artifact_bundle_series, ["check", "--out", bad_out]),
                ("queue_lifecycle", queue_lifecycle, ["analyze", handoffs, "--out", bad_out]),
                ("review_triage", review_triage, ["simulate", handoffs, "--zero-capacity", "--out", bad_out]),
                (
                    "staffing_envelope",
                    staffing_envelope,
                    [
                        "sweep",
                        handoffs,
                        "--shift-starts",
                        "55",
                        "--shift-durations",
                        "20",
                        "--review-minutes",
                        "10",
                        "--out",
                        bad_out,
                    ],
                ),
                ("repo_integrity_audit", repo_integrity_audit, ["static-check", "--out", bad_out]),
                ("stress_fuzz_harness", stress_fuzz_harness, ["check", "--out", bad_out]),
                ("stress_fuzz_harness-run", stress_fuzz_harness, ["run", "--out", bad_out]),
            )
            for mod_name, mod, argv in cli_invocations:
                with self.subTest(cli_surrogate_out=mod_name):
                    err_buf = io.StringIO()
                    with contextlib.redirect_stderr(err_buf):
                        rc = mod.main(argv)
                    self.assertEqual(rc, 2)
                    stderr_txt = err_buf.getvalue()
                    self.assertIn("REPORT_WRITE_FAILED:", stderr_txt)
                    self.assertIn("surrogate", stderr_txt)
                    self.assertFalse(cli_hygiene.has_surrogates(stderr_txt))
                    self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_txt))
                    self.assertEqual(list(tmp.iterdir()), [])

            # build_explorer.py --check --out with control chars & host path escapes stderr cleanly.
            ctrl_missing = f"{tmp}/missing\x1b[31m\x9b.html"
            be_err = io.StringIO()
            with contextlib.redirect_stderr(be_err):
                be_rc = build_explorer.main(["--check", "--out", ctrl_missing])
            self.assertEqual(be_rc, 1)
            be_txt = be_err.getvalue()
            self.assertNotIn("\x1b", be_txt)
            self.assertNotIn("\x9b", be_txt)
            self.assertIn("\\x1b", be_txt)
            self.assertIn("\\x9b", be_txt)
            self.assertFalse(cli_hygiene.has_surrogates(be_txt))
            self.assertIsNone(cli_hygiene.find_host_path_leak(be_txt))

            # build_explorer.py --out with lone surrogate fails fast via parser.error (exit 2) without writing.
            be_surr_err = io.StringIO()
            with contextlib.redirect_stderr(be_surr_err):
                with self.assertRaises(SystemExit) as be_cm:
                    build_explorer.main(["--out", f"{tmp}/out\udcff.html"])
            self.assertEqual(be_cm.exception.code, 2)
            self.assertFalse(cli_hygiene.has_surrogates(be_surr_err.getvalue()))
            self.assertEqual(list(tmp.iterdir()), [])

            # Verify _redact_cli_error escapes C0/DEL/C1 control chars and lone surrogates on stderr.
            ctrl_sample = "bad \x1b[31m\x7f\x9b\udcff at /" + "home/\udcffalice/x"
            for mod_name, mod in stderr_mods:
                with self.subTest(cli_stderr_ctrl=mod_name):
                    cleaned = mod._redact_cli_error(ctrl_sample, tmp)
                    self.assertNotIn("\x1b", cleaned)
                    self.assertNotIn("\x7f", cleaned)
                    self.assertNotIn("\x9b", cleaned)
                    self.assertFalse(cli_hygiene.has_surrogates(cleaned))
                    self.assertIsNone(cli_hygiene.find_host_path_leak(cleaned))
                    self.assertNotIn("alice", cleaned)
                    self.assertIn("\\x1b", cleaned)
                    self.assertIn("\\x7f", cleaned)
                    self.assertIn("\\x9b", cleaned)
                    self.assertIn("\\udcff", cleaned)

    def test_control_split_and_repr_escaped_host_paths_never_leak_usernames(self) -> None:
        samples = [
            "/" + "home/\\udcffalice/bad",
            "/" + "home/\\talice/bad",
            "/" + "home/\talice/bad",
            "/" + "home/\nalice/bad",
            "/" + "home/al\udcffice/bad.txt",
            "/" + "home/al\tice/bad.txt",
            "/" + "home/al\nzelda/bad.txt",
            "/" + "home/al\x1bice/bad.txt",
            "/" + "home/al\x7fice/bad.txt",
            "/" + "home/al\x85ice/bad.txt",
            "/" + "home/al\x9bice/bad.txt",
            "/" + "home/al\x00ice/bad.txt",
            "/" + "home/al\\udcffice/bad.txt",
            "/" + "home/al\\tice/bad.txt",
            "/" + "Users/\\udcffalice/work",
            "/" + "Users/al\udcffice/work",
            "/" + "Users/al\nzelda/work",
            "/" + "Users/al\\tice/work",
            "C:\\" + "Users\\\talice\\bad",
            "C:\\" + "Users\\\nalice\\bad",
            "C:\\" + "Users\\al\tice\\bad.txt",
            "C:\\" + "Users\\al\nzelda\\bad",
            "C:\\" + "Users\\al \nzelda\\bad",
            "C:\\" + "Users\\al\x09ice\\bad.txt",
            "C:\\" + "Users\\al\udcffice\\bad.txt",
            "C:\\" + "Users\\al\x9bice\\bad.txt",
            "C:\\\\" + "Users\\\\al\\tice\\\\bad.txt",
            "C:\\\\" + "Users\\\\al\nzelda\\\\bad",
            "C:\\\\" + "Users\\\\al\\udcffice\\\\bad.txt",
            "C:/" + "Users/\\udcffalice/bad",
            "C:/" + "Users/al\udcffice/bad",
            "C:/" + "Users/al\nzelda/bad",
            "C:/" + "Users/al\\tice/bad",
            "C:\\" + "Users/al\tzelda/bad",
            "C:/" + "Users\\al\tzelda\\bad",
        ]
        for raw in samples:
            with self.subTest(sample=raw):
                cleaned = cli_hygiene.redact_cli_text(raw)
                for secret in ("alice", "ice", "zelda"):
                    self.assertNotIn(secret, cleaned, f"{raw!r} -> {cleaned!r}")
                self.assertNotIn("C:<host>", cleaned, f"{raw!r} -> {cleaned!r}")
                self.assertIsNone(cli_hygiene.find_host_path_leak(cleaned), cleaned)
                self.assertFalse(cli_hygiene.has_surrogates(cleaned), cleaned)

        self.assertEqual(
            cli_hygiene.redact_cli_text("C:/" + "Users/al\udcffzelda/bad"),
            "<host>/bad",
        )
        self.assertEqual(
            cli_hygiene.redact_cli_text("C:/" + "Users/First Last/file.json"),
            "<host>/file.json",
        )
        self.assertEqual(
            cli_hygiene.redact_cli_text("err: C:\\" + "Users\\alice is bad"),
            "err: <host> is bad",
        )

        # Full Windows slash x username x (raw, repr) matrix (272 suffixed + 112 bare single-token cases).
        seps = ("\\", "/")
        win_users_suffixed = [
            "zelda",
            "First Zelda",
            "\tzelda",
            "\nzelda",
            "\rzelda",
            "\udcffzelda",
            "al\tzelda",
            "al\nzelda",
            "al\rzelda",
            "al\x00zelda",
            "al\x1bzelda",
            "al\x7fzelda",
            "al\x85zelda",
            "al\x9bzelda",
            "al\udcffzelda",
            "al \tzelda",
            "al \nzelda",
        ]
        for s1 in seps:
            for s2 in seps:
                for s3 in seps:
                    for uname in win_users_suffixed:
                        raw_p = f"C:{s1}Users{s2}{uname}{s3}bad"
                        for text in (raw_p, repr(raw_p)):
                            out = cli_hygiene.redact_cli_text(text)
                            self.assertNotIn("zelda", out.lower(), f"{text!r} -> {out!r}")
                            self.assertIsNone(cli_hygiene.find_host_path_leak(out), out)
                            self.assertFalse(cli_hygiene.has_surrogates(out), out)

        bare_users = [u for u in win_users_suffixed if " " not in u]
        for s1 in seps:
            for s2 in seps:
                for uname in bare_users:
                    raw_bare = f"C:{s1}Users{s2}{uname}"
                    for text in (raw_bare, repr(raw_bare)):
                        out = cli_hygiene.redact_cli_text(text)
                        self.assertNotIn("zelda", out.lower(), f"{text!r} -> {out!r}")
                        self.assertIsNone(cli_hygiene.find_host_path_leak(out), out)
                        self.assertFalse(cli_hygiene.has_surrogates(out), out)

        # Bare colon-terminated, mixed-slash, and hex/unicode-named leaf paths must stay leak-free.
        for msg in (
            "err: C:\\" + "Users\\al\tzelda: permission denied",
            "C:\\" + "Users\\al\tzelda/bad",
            "C:\\" + "Users\\al\nzelda",
            "C:\\" + "Users\\First Zelda\\xab.txt",
            "C:\\" + "Users\\First Zelda\\x01.json",
            "C:\\" + "Users\\First Zelda\\u1234.txt",
            "C:\\" + "Users\\First Zelda\\U00001234.txt",
            "C:/" + "Users/First Zelda\\xab.txt",
            "C:/" + "Users\\\\First Zelda\\bad",
            "C:\\\\" + "Users\\\\First Zelda\\docs",
        ):
            out = cli_hygiene.redact_cli_text(msg)
            self.assertNotIn("zelda", out.lower(), f"{msg!r} -> {out!r}")
            self.assertIsNone(cli_hygiene.find_host_path_leak(out), out)

        # Normal multiline text and non-control Windows backslash subpaths (including printable \x64) stay intact.
        self.assertEqual(
            cli_hygiene.redact_host_paths("err: /" + "home/alice\nnext line"),
            "err: <host>\nnext line",
        )
        self.assertEqual(
            cli_hygiene.redact_host_paths("C:\\" + "Users\\alice\\temp.txt"),
            "<host>\\temp.txt",
        )
        self.assertEqual(
            cli_hygiene.redact_host_paths("C:\\" + "Users\\alice\\x64\\out.json"),
            "<host>\\x64\\out.json",
        )
        self.assertEqual(
            cli_hygiene.redact_cli_text("C:\\" + "Users\\alice\\x64\\out.json"),
            "<host>\\x64\\out.json",
        )
        self.assertEqual(
            cli_hygiene.redact_host_paths("'C:\\\\" + "Users\\\\alice\\\\temp.txt'"),
            "'<host>\\\\temp.txt'",
        )

        # ReDoS regression guard: repeated octal escapes, slash runs, and backslash runs scan in O(n).
        for prefix in ("C:/" + "Users/", "C:\\\\" + "Users\\\\", "//server/share/" + "Users/"):
            attack = prefix + "\\000" * 50 + " a"
            t0 = time.perf_counter()
            red = cli_hygiene.redact_cli_text(attack)
            elapsed = time.perf_counter() - t0
            self.assertEqual(red, "<host> a")
            self.assertLess(elapsed, 0.25, f"ReDoS regression for {prefix}: {elapsed:.3f}s")

        for long_run in (
            "/" * 20_000 + "home" + "/" * 20_000,
            "/" * 20_000 + "x",
            "\\" * 20_000 + "Users" + "\\" * 20_000,
        ):
            t0 = time.perf_counter()
            _ = cli_hygiene.redact_cli_text(long_run)
            _ = cli_hygiene.find_host_path_leak(long_run)
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 0.5, f"Slash/backslash O(n^2) regression: {elapsed:.3f}s")

        # UNC user-root paths (1..4 segments, extended-length, raw/repr/forward-slash) and multi-newline /
        # space+newline usernames across redact_host_paths(), redact_cli_text(), finalize_redacted_errors(),
        # and explorer_report_verify._finalize_errors().
        unc_exact_cases = [
            ("\\\\" + "server\\share\\Users\\dave\\out.json", "<host>\\out.json"),
            (repr("\\\\" + "server\\share\\Users\\dave\\out.json"), "'<host>\\\\out.json'"),
            ("//server/share/" + "Users/dave/out.json", "<host>/out.json"),
            ("\\\\" + "server\\Users\\dave\\out.json", "<host>\\out.json"),
            ("\\\\?\\UNC\\server\\share\\Users\\dave\\out.json", "<host>\\out.json"),
            ("\\\\" + "server\\share\\sub\\Users\\dave\\out.json", "<host>\\out.json"),
            ("\\\\" + "server\\share\\Users\\al\ndave\\out.json", "<host>\\out.json"),
        ]
        for raw_unc, expected_unc in unc_exact_cases:
            with self.subTest(unc_exact=raw_unc):
                self.assertEqual(cli_hygiene.redact_host_paths(raw_unc), expected_unc)
                self.assertEqual(cli_hygiene.redact_cli_text(raw_unc), expected_unc)
                fin_unc, _ = cli_hygiene.finalize_redacted_errors([raw_unc])
                self.assertEqual(fin_unc, [expected_unc])
                for forbidden in ("dave", "server", "share"):
                    self.assertNotIn(forbidden, fin_unc[0].lower())

        for sample in (
            "/" + "home/al\nzelda/secret.json",
            "/" + "home/\nalice/secret.json",
            "/" + "home/al \nzelda/secret.json",
            "/" + "Users/al \nzelda/secret.json",
            "/" + "home/al\n\nzelda/secret.json",
            "/" + "home/a\nb\nc/secret.json",
            "/" + "home/\n\nalice/secret.json",
            "C:\\" + "Users\\al\nzelda\\secret.json",
            "C:\\" + "Users\\al \nzelda\\secret.json",
            "C:\\" + "Users\\alice bob\nzelda\\secret.json",
            "C:\\" + "Users\\alice\nbob zelda\\secret.json",
        ):
            with self.subTest(cli_or_finalize=sample):
                cli_out = cli_hygiene.redact_cli_text(sample)
                fin_out, _ = cli_hygiene.finalize_redacted_errors([sample])
                for candidate in (cli_out, fin_out[0]):
                    for secret in ("dave", "zelda", "alice", "bob"):
                        self.assertNotIn(secret, candidate.lower(), f"{sample!r} -> {candidate!r}")
                    self.assertIsNone(cli_hygiene.find_host_path_leak(candidate), candidate)
        self.assertEqual(
            cli_hygiene.finalize_redacted_errors(["err: /" + "home/alice\nnext line"])[0],
            ["err: <host>\nnext line"],
        )

        # Two-stage pre-redaction & explorer_report_verify._finalize_errors() must never leak UNC or control-split users.
        import explorer_report_verify

        for adv_err in (
            "invalid path: \\\\" + "server\\share\\Users\\dave\\secret.json",
            "parent dir missing: /" + "home/al\tzelda/secret.json",
            "parent dir missing: /" + "home/al \nzelda/secret.json",
            # Lowercase extended UNC, 3+/4+ leading separators, RFC 8089 UNC file URI, WSL UNC / SMB home & workspace,
            # and argparse.HelpFormatter wrapped-line indentation spaces after newlines.
            "\\\\" + "?\\unc\\server\\share\\Users\\dave\\out.json",
            "\\\\" + "?\\Unc\\server\\share\\Users\\dave\\out.json",
            "\\\\\\" + "server\\share\\Users\\dave\\out.json",
            "\\\\\\\\" + "server\\share\\Users\\dave\\out.json",
            "file:////server/share/Users/dave/out.json",
            "///server/share/Users/dave/out.json",
            "//?/unc/server/share/Users/dave/out.json",
            "\\\\" + "wsl$\\Ubuntu\\home\\alice\\file.json",
            "\\\\" + "wsl.localhost\\Ubuntu-22.04\\home\\alice\\file.json",
            "\\\\" + "wsl.localhost\\Ubuntu-22.04\\workspace\\file.json",
            "\\\\" + "fileserver\\share\\home\\alice\\file.json",
            "usage: tool.py [-h]\n   C:\\" + "Users\\Alice\n   Zelda\\repo\\data.json",
            "usage: tool.py /" + "home/\n   alice/file.json",
            "usage: tool.py /" + "home/al\n   zelda/file.json",
            "usage: tool.py /" + "home/al\\x0a   zelda/file.json",
            "usage: tool.py /" + "home/\\x0a   alice/file.json",
            # Leading-newline multi-word and multi-wrap Windows/UNC/POSIX usernames (Iter 4 correctness).
            "\\\\" + "server\\share\\Users\\\n   Alice Zelda\\file.json",
            "//" + "server/share/Users/\n   Alice Zelda/file.json",
            "\\\\" + "wsl$\\Ubuntu\\home\\\n   Alice Zelda\\file.json",
            "\\\\" + "server\\share\\Users\\\n   al\n   zelda\\file.json",
            "C:\\" + "Users\\\n   Alice Zelda\\file.json",
            "/" + "home/\n   al\n   zelda/file.json",
            "/" + "Users/\n   al\n   zelda/file.json",
            "/" + "home/\\x0a   al\\x0a   zelda/file.json",
            repr("/" + "home/\n   al\n   zelda/file.json"),
            # Final scanner hardening: greedy UNC trailing Users/home retry, single-bs nl_esc boundaries,
            # max(best_sep_end, best_bare_end), trailing newline/indent before sep, blank lines, and terminal-escape backslash stepback.
            "\\\\" + "server\\share\\Users\\dave\\Users\\",
            "\\\\" + "server\\share\\Users\\dave\\Users\\ out.json",
            "\\\\" + "server\\share\\Users\\dave\\home\\",
            "\\\\" + "wsl$\\Ubuntu\\home\\alice\\home\\",
            "\\\\" + "wsl.localhost\\Ubuntu-22.04\\work" + "space\\home\\",
            "\\\\" + "server\\home\\Users\\alice\\out.json",
            "\\\\" + "?\\UNC\\server\\share\\Users\\dave\\Users\\",
            "\\\\\\\\" + "server\\\\share\\\\Users\\\\dave\\\\Users\\\\",
            "//" + "server/share/Users/dave/Users/",
            "//" + "server/share/HOME/alice/users/",
            "C:/" + "Users/First Zelda\\notes.txt",
            "//" + "server/share/Users/First Zelda\\notes.txt",
            "C:\\\\" + "Users\\\\First Zelda\\notes.txt",
            "C:\\" + "Users\\First Zelda\\x0a.txt",
            "\\\\" + "server\\share\\Users\\First Zelda\\x0a.txt",
            "C:/" + "Users/\nAlice\\notes.txt",
            "\\\\" + "server\\share\\Users\\\n   alice\\x0a.txt",
            repr("C:\\" + "Users\\Alice\nZelda\tDave"),
            "/" + "home/\n   alice\n   /out.json",
            "/" + "home/al\nzelda\n/out.json",
            "/" + "home/\n   \n   alice/out.json",
            "C:\\" + "Users\\\n   Alice Zelda\n   \\out.json",
            "\\\\" + "server\\share\\Users\\\n   Alice Zelda\n   \\out.json",
            "C:\\" + "Users\\First Zelda \\out.json",
            "C:/" + "Users\\\n   alice\\notes.txt",
            # Sign-off edge cases: trailing space/newline before escape-prefixed filenames,
            # pure double-backslash repr()/json.dumps() x86/u1234/uface usernames, and post-newline tab indent.
            "C:/" + "Users/First Zelda \\temp.txt",
            "C:/" + "Users/First Zelda \\notes.txt",
            "C:\\" + "Users\\First Zelda \\x0a.txt",
            "C:\\" + "Users\\First Zelda \\x09.txt",
            "C:\\" + "Users\\First Zelda \\x01.txt",
            "C:/" + "Users/\n   Alice\n   \\temp.txt",
            "\\\\" + "server\\share\\Users\\\n   Alice\n   \\x0a.txt",
            "\\\\" + "server\\share\\Users\\\n   First Zelda\n   \\x01.txt",
            "//" + "server/share/Users/\n   Alice \\temp.txt",
            "C:\\" + "Users\\First Zelda \n   \\x0a.txt",
            repr("C:\\" + "Users\\u1234\tzelda\\out.json"),
            repr("C:\\" + "Users\\u1234\nzelda\\out.json"),
            repr("\\\\" + "server\\share\\Users\\u1234\tzelda\\out.json"),
            repr("C:\\" + "Users\\x86\tdave\\out.json"),
            repr("C:\\" + "Users\\x86\ndave\\out.json"),
            repr("\\\\" + "server\\share\\Users\\x86\ndave\\out.json"),
            json.dumps("C:\\" + "Users\\uface\tdave\\out.json"),
            "\\\\\\\\" + "server\\\\share\\\\Users\\\\x0a next",
            "/" + "home/\n\t   alice/out.json",
            repr("/" + "home/\n\t   alice/out.json"),
        ):
            with self.subTest(adv_unc_or_wrapped=adv_err):
                pre = cli_hygiene.redact_host_paths(adv_err)
                cli_s = cli_hygiene.redact_cli_text(adv_err)
                fin_two, _ = cli_hygiene.finalize_redacted_errors([pre])
                fin_erv, _ = explorer_report_verify._finalize_errors([adv_err], ROOT)
                for out_s in (pre, cli_s, fin_two[0], fin_erv[0]):
                    for secret in ("dave", "zelda", "alice", "server", "share", "wsl$", "ubuntu", "fileserver"):
                        self.assertNotIn(secret, out_s.lower(), f"{adv_err!r} -> {out_s!r}")

        # Single-line terminal sanitization (redact_cli_text) escapes raw newlines before scanning,
        # so bare newline+escaped-control username tails never leak via shorter mixed_sep truncation.
        for cli_bare_err in (
            "C:\\" + "Users\\Alice\nZelda\tDave",
            "C:/" + "Users/\nAlice\x01Zelda",
            "C:\\" + "Users\\Alice\nZelda\ud800Dave",
            "\\\\" + "server\\Users\\Alice\nZelda\tDave",
            "/" + "home/\n\talice",
        ):
            with self.subTest(cli_bare_esc_tail=cli_bare_err):
                cli_out = cli_hygiene.redact_cli_text(cli_bare_err)
                self.assertEqual(cli_out, "<host>")

        # Prose preservation and Windows single-backslash filename preservation.
        self.assertEqual(
            cli_hygiene.redact_host_paths("err: /" + "home/alice\n   next\\x0afoo"),
            "err: <host>\n   next\\x0afoo",
        )
        self.assertEqual(
            cli_hygiene.redact_host_paths("C:\\" + "Users\\alice\\notes.txt"),
            "<host>\\notes.txt",
        )
        self.assertEqual(
            cli_hygiene.redact_cli_text("C:/" + "Users\\\talice\\temp.txt"),
            "<host>\\temp.txt",
        )
        self.assertEqual(
            cli_hygiene.redact_host_paths("C:\\" + "Users\\alice /tmp/foo"),
            "<host> /tmp/foo",
        )

        # Iterative O(n)-time, O(1)-memory scanner handles high-segment multi-word/wrapped/escape inputs
        # without CPython sre REPEAT backtracking stack amplification.
        for label, payload, expected in (
            ("win-500k-plain", "C:\\" + "Users\\" + ("a" * 500_000) + "\\out.json", "<host>\\out.json"),
            ("win-200k-words", "C:\\" + "Users\\" + ("a " * 200_000) + "z\\x", "<host>\\x"),
            ("posix-200k-nl", "/" + "home/" + ("a\n" * 200_000) + "z/x", "<host>/x"),
            ("posix-200k-esc", "/" + "home/" + ("a\\t" * 200_000) + "/x", "<host>/x"),
        ):
            with self.subTest(o1_mem_scanner=label):
                t_big = time.monotonic()
                big_out = cli_hygiene.redact_host_paths(payload)
                self.assertEqual(big_out, expected)
                self.assertLess(time.monotonic() - t_big, 2.0)

        # Stubborn custom redactor emitting a UNC leak still triggers fail-closed '<redacted>'.
        fin_stub_unc, _ = cli_hygiene.finalize_redacted_errors(
            ["x"], redactor=lambda _s: "\\\\" + "server\\share\\Users\\dave\\secret.json"
        )
        self.assertEqual(fin_stub_unc, ["<redacted>"])

        # RedactingArgumentParser.error() sanitizes self.prog, custom usage, and message before formatting/splitting.
        evil_prog = "/" + "home/\nalice/tool.py"
        evil_msg = "bad \\\\" + "server\\share\\Users\\dave\\x.json"
        for sanitize_term in (True, False):
            with self.subTest(prog_sanitize_terminal=sanitize_term):
                p_prog = cli_hygiene.RedactingArgumentParser(
                    prog=evil_prog,
                    usage="%(prog)s --cfg /" + "home/\nzelda/cfg.json",
                    sanitize_terminal=sanitize_term,
                )
                buf_prog = io.StringIO()
                with contextlib.redirect_stderr(buf_prog):
                    with self.assertRaises(SystemExit) as prog_cm:
                        p_prog.error(evil_msg)
                self.assertEqual(prog_cm.exception.code, 2)
                self.assertEqual(p_prog.prog, evil_prog)
                prog_txt = buf_prog.getvalue()
                for secret in ("alice", "zelda", "dave", "server", "share"):
                    self.assertNotIn(secret, prog_txt.lower(), prog_txt)
                self.assertIsNone(cli_hygiene.find_host_path_leak(prog_txt), prog_txt)
                self.assertTrue(prog_txt.startswith("usage: <host>/tool.py"), prog_txt)

        parser = cli_hygiene.RedactingArgumentParser(prog="probe.py")
        parser.add_argument("--seed", type=int)
        for bad_arg in (
            "/" + "home/\udcffalice/bad",
            "/" + "home/\talice/bad",
            "/" + "home/al\udcffzelda/bad",
            "/" + "home/al\tzelda/bad",
            "C:\\" + "Users\\al\tzelda\\bad",
            "C:\\" + "Users\\al\udcffzelda\\bad",
        ):
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                with self.assertRaises(SystemExit) as cm:
                    parser.parse_args(["--seed", bad_arg])
            self.assertEqual(cm.exception.code, 2)
            txt = err_buf.getvalue()
            for secret in ("alice", "zelda"):
                self.assertNotIn(secret, txt, f"{bad_arg!r} -> {txt!r}")
            self.assertIsNone(cli_hygiene.find_host_path_leak(txt), txt)
            self.assertFalse(cli_hygiene.has_surrogates(txt), txt)

    def test_wave29_o1_memory_find_host_path_leak_and_multiword_parity(self):
        import tracemalloc

        # LABELED_HOST_PATH_PATTERNS[2] must use O(1)-stack REPEAT_ONE without nested `(?: + ...)*`.
        win_label, win_pat = cli_hygiene.LABELED_HOST_PATH_PATTERNS[2]
        self.assertIn("Windows", win_label)
        self.assertNotIn("(?: +", win_pat.pattern)

        # Multi-word Windows username redaction + prose boundary preservation.
        self.assertEqual(
            cli_hygiene.redact_host_paths("C:\\" + "Users\\First Mid Last\\doc.json"),
            "<host>\\doc.json",
        )
        self.assertEqual(
            cli_hygiene.redact_host_paths("C:/" + "Users/First Last/doc.json"),
            "<host>/doc.json",
        )
        self.assertEqual(
            cli_hygiene.redact_host_paths("C:\\" + "Users\\First Last/doc.json"),
            "<host>/doc.json",
        )
        self.assertEqual(
            cli_hygiene.redact_host_paths("C:/" + "Users/First Last\\doc.json"),
            "<host>\\doc.json",
        )
        self.assertEqual(
            cli_hygiene.redact_host_paths("C:\\" + "Users\\Alice Bob plain prose"),
            "<host> Bob plain prose",
        )

        # 1 MB adversarial multi-word Windows payloads (with AND without trailing separator):
        # O(n) time and bounded memory in both find_host_path_leak() and redact_host_paths().
        adv_1mb = "C:\\" + "Users\\" + ("a " * 250_000) + "z\\out.json"
        adv_nosep = "C:\\" + "Users\\" + ("a " * 50_000) + "z"
        t0 = time.monotonic()
        leak = cli_hygiene.find_host_path_leak(adv_1mb)
        red = cli_hygiene.redact_host_paths(adv_1mb)
        leak_ns = cli_hygiene.find_host_path_leak(adv_nosep)
        red_ns = cli_hygiene.redact_host_paths(adv_nosep)
        elapsed = time.monotonic() - t0
        self.assertEqual(leak, win_label)
        self.assertEqual(red, "<host>\\out.json")
        self.assertEqual(leak_ns, win_label)
        self.assertTrue(red_ns.startswith("<host> a "))
        self.assertLess(elapsed, 2.0)

        # Measure peak traced heap separately (tracemalloc adds pure-Python hook overhead)
        # to verify zero CPython sre REPEAT backtracking memory explosion.
        adv_mem = "C:\\" + "Users\\" + ("a " * 50_000) + "z\\out.json"
        tracemalloc.start()
        try:
            self.assertEqual(cli_hygiene.find_host_path_leak(adv_mem), win_label)
            self.assertEqual(cli_hygiene.redact_host_paths(adv_mem), "<host>\\out.json")
            self.assertEqual(cli_hygiene.find_host_path_leak(adv_nosep), win_label)
            self.assertTrue(cli_hygiene.redact_host_paths(adv_nosep).startswith("<host> a "))
            _cur, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 4 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()

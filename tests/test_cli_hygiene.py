import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile
import unittest
from unittest import mock

import cli_hygiene
import repo_integrity_audit
import strict_inputs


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
                for secret in ("alice", "bob", "u@host", "first last", "First Last"):
                    self.assertNotIn(secret, redacted)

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


if __name__ == "__main__":
    unittest.main()

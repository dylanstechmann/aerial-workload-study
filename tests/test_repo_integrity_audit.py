from __future__ import annotations

import contextlib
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

import repo_integrity_audit as ria


ROOT = Path(__file__).resolve().parent.parent
HOST_MARKER = "/" + "workspace/"
_LIVE_STATIC_REPORT_CACHE: dict | None = None


def _get_live_static_report() -> dict:
    global _LIVE_STATIC_REPORT_CACHE
    if _LIVE_STATIC_REPORT_CACHE is None:
        _LIVE_STATIC_REPORT_CACHE = ria.evaluate(ROOT, run_cli_gates=False)
    return _LIVE_STATIC_REPORT_CACHE


def _copy_repo_for_isolation(dest: Path) -> Path:
    """Copy the repository without .git or __pycache__ into an isolated temp directory."""
    target = dest / "repo"

    def ignore_dirs(_src, names):
        return [n for n in names if n in (".git", "__pycache__")]

    shutil.copytree(ROOT, target, symlinks=False, ignore=ignore_dirs)
    return target


class RepoIntegrityStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._live_static_report = _get_live_static_report()

    def test_registry_counts_and_static_check_passes_deterministically(self):
        self.assertEqual(len(ria.FROZEN_FILES), 83)
        self.assertEqual(len(ria.IMMUTABLE_FILE_PATHS), 82)
        self.assertEqual(len(ria.REGISTERED_JSON_PATHS), 65)
        self.assertEqual(len(ria.CLI_GATES), 20)
        self.assertIn("staffing-envelope", [g[0] for g in ria.CLI_GATES])
        self.assertIn("artifact-bundle-verify", [g[0] for g in ria.CLI_GATES])
        self.assertIn("artifact-bundle-export", [g[0] for g in ria.CLI_GATES])
        self.assertIn("artifact-bundle-diff", [g[0] for g in ria.CLI_GATES])
        self.assertIn("artifact-bundle-series", [g[0] for g in ria.CLI_GATES])
        self.assertIn("explorer-report-verify", [g[0] for g in ria.CLI_GATES])
        self.assertIn("stress-fuzz-harness", [g[0] for g in ria.CLI_GATES])
        self.assertTrue(all("_" not in g[0] for g in ria.CLI_GATES))

        first = self._live_static_report
        second = ria.evaluate(ROOT, run_cli_gates=False)
        self.assertEqual(ria.canonical_json_bytes(first), ria.canonical_json_bytes(second))

        self.assertEqual(first["schema"], ria.SCHEMA)
        self.assertEqual(first["scope"], "static")
        self.assertIs(first["valid"], True)
        self.assertIs(first["unsafe_io"], False)
        self.assertEqual(first["error_count"], 0)
        self.assertEqual(first["errors"], [])
        self.assertEqual(first["authorizes"], [])
        self.assertEqual(first["bg_gates_status"], "BG-001..015 UNRESOLVED")
        self.assertIs(first["repo_root"]["anchored"], True)
        self.assertIsNotNone(first["generator"]["sha256"])

        for flag, expected in ria.FAIL_CLOSED_FLAGS.items():
            self.assertIs(first[flag], expected, f"fail-closed flag mismatch for {flag}")

        self.assertEqual(
            first["checks"],
            {key: ria.CHECK_PASS for key in ria.STATIC_CHECK_KEYS},
        )
        summary = first["summary"]
        self.assertEqual(summary["immutable_file_count"], 82)
        self.assertEqual(summary["immutable_verified_count"], 82)
        self.assertEqual(summary["frozen_file_count"], 83)
        self.assertEqual(summary["frozen_verified_count"], 83)
        self.assertEqual(summary["frozen_failure_count"], 0)
        self.assertEqual(summary["registered_json_count"], 65)
        self.assertEqual(summary["discovered_json_count"], 65)
        self.assertEqual(summary["privacy_scanned_json_count"], 65)
        self.assertEqual(summary["python39_ast_violation_count"], 0)
        self.assertEqual(summary["cross_module_private_import_count"], 0)
        self.assertEqual(summary["hygiene_violation_count"], 0)
        self.assertEqual(ria.audit_cross_module_private_imports(ROOT), [])
        self.assertIs(summary["offline_explorer_verified"], True)

        serialized = ria.canonical_json_bytes(first).decode("utf-8")
        self.assertNotIn(HOST_MARKER, serialized)
        self.assertNotIn(str(ROOT), serialized)

    def test_cli_static_check_and_atomic_out_roundtrip_and_safety(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            out = tmp / "nested" / "integrity.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "repo_integrity_audit.py",
                    "static-check",
                    "--json",
                    "--out",
                    str(out),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(out.read_text(encoding="utf-8"), proc.stdout)
            parsed = json.loads(proc.stdout)
            self.assertIs(parsed["valid"], True)
            self.assertEqual(parsed["summary"]["cross_module_private_import_count"], 0)
            self.assertEqual(list(out.parent.glob("*.tmp")), [])

            proc_text = subprocess.run(
                [sys.executable, "-B", "repo_integrity_audit.py", "static-check"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_text.returncode, 0, proc_text.stderr)
            self.assertIn("private_imports=0", proc_text.stdout)

            # Symlink --out rejected with exit 2 and REPORT_WRITE_FAILED
            sym_out = tmp / "link.json"
            os.symlink(out, sym_out)
            proc_sym = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "repo_integrity_audit.py",
                    "static-check",
                    "--out",
                    str(sym_out),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_sym.returncode, 2)
            self.assertIn("REPORT_WRITE_FAILED", proc_sym.stderr)

            # Invalid --repo-root (missing, empty, symlinked, trailing slash/dot,
            # symlinked parent, non-directory parent) rejected with exit 2 and USAGE_ERROR
            link_root = tmp / "link-root"
            os.symlink(ROOT, link_root)
            real_parent = tmp / "real-parent"
            real_parent.mkdir()
            nested_repo = _copy_repo_for_isolation(real_parent)
            sym_parent = tmp / "sym-parent"
            os.symlink(real_parent, sym_parent)
            not_a_dir = tmp / "not-a-dir"
            not_a_dir.write_text("x\n", encoding="utf-8")
            for bad_root in (
                str(tmp / "does-not-exist"),
                "",
                str(link_root),
                f"{link_root}/",
                f"{link_root}/.",
                str(sym_parent / nested_repo.name),
                f"{sym_parent / nested_repo.name}/",
                str(not_a_dir / "repo"),
            ):
                with self.subTest(bad_root=bad_root):
                    proc_bad_root = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            "repo_integrity_audit.py",
                            "static-check",
                            "--repo-root",
                            bad_root,
                        ],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc_bad_root.returncode, 2)
                    self.assertIn("USAGE_ERROR", proc_bad_root.stderr)
                    self.assertIsNone(
                        ria._find_host_path_leak(proc_bad_root.stderr), proc_bad_root.stderr
                    )

            for bad_type in (123, b"/tmp/repo"):
                with self.subTest(bad_type=bad_type):
                    with self.assertRaises(ria.UsageError):
                        ria.evaluate(bad_type, run_cli_gates=False)  # type: ignore[arg-type]

            class _BadFspathReturn:
                def __fspath__(self):
                    return 123

            class _BoomFspath:
                def __fspath__(self):
                    raise TypeError("boom")

            for bad_pathlike in (_BadFspathReturn(), _BoomFspath()):
                with self.subTest(bad_pathlike=type(bad_pathlike).__name__):
                    with self.assertRaises(ria.UsageError):
                        ria._resolve_repo_root(bad_pathlike)  # type: ignore[arg-type]

            # Default value=None also enforces parent os.lstat when REPO_ROOT has a symlinked parent.
            with mock.patch.object(ria, "REPO_ROOT", sym_parent / nested_repo.name):
                with self.assertRaises(ria.UsageError):
                    ria._resolve_repo_root(None)

            # Relative '..' traversal across a symlinked parent from a subdirectory fails closed,
            # while a real relative sibling path '../repo' succeeds.
            sub_dir = real_parent / "sub"
            sub_dir.mkdir()
            for rel_bad in (f"../../{sym_parent.name}/{nested_repo.name}", f"../../{link_root.name}/."):
                with self.subTest(rel_bad=rel_bad):
                    proc_rel_bad = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            str(ROOT / "repo_integrity_audit.py"),
                            "static-check",
                            "--repo-root",
                            rel_bad,
                        ],
                        cwd=sub_dir,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc_rel_bad.returncode, 2)
                    self.assertIn("USAGE_ERROR", proc_rel_bad.stderr)
            proc_rel_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "repo_integrity_audit.py"),
                    "static-check",
                    "--repo-root",
                    f"../{nested_repo.name}",
                ],
                cwd=sub_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_rel_ok.returncode, 0, proc_rel_ok.stderr)

            # Trailing '/' and '/.' on --out rejected with exit 2 and REPORT_WRITE_FAILED
            for bad_out in (f"{tmp / 'dir_slash'}/", f"{tmp / 'dir_dot'}/."):
                with self.subTest(bad_out=bad_out):
                    proc_bad_out = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            "repo_integrity_audit.py",
                            "static-check",
                            "--out",
                            bad_out,
                        ],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc_bad_out.returncode, 2)
                    self.assertIn("REPORT_WRITE_FAILED", proc_bad_out.stderr)
                    self.assertFalse(Path(bad_out.rstrip("/.")).exists())

    def test_python39_ast_detector_catches_310_plus_hazards_and_allows_valid_39(self):
        valid_39 = (
            "from __future__ import annotations\n"
            "import os\n"
            "def f(x: int | str) -> dict[str, int]:\n"
            "    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)\n"
            "    return {'f': flags}\n"
        )
        self.assertEqual(ria.audit_python39_ast_source(valid_39, "ok.py"), [])

        bad_cases = [
            ("match-case", "match x:\n    case 1:\n        pass\n", "syntax error"),
            ("except-star", "try:\n    pass\nexcept* ValueError:\n    pass\n", "syntax error"),
            ("type-stmt", "type Alias = int\n", "syntax error"),
            ("unannotated-union-arg", "def f(x: int | str):\n    return x\n", "PEP 604"),
            ("unannotated-union-ret", "def f() -> int | None:\n    return None\n", "PEP 604"),
            ("unannotated-union-var", "x: int | str = 1\n", "PEP 604"),
            (
                "runtime-isinstance-union",
                "from __future__ import annotations\ndef f(x):\n    return isinstance(x, int | str)\n",
                "isinstance",
            ),
            (
                "runtime-issubclass-union",
                "from __future__ import annotations\ndef f(c):\n    return issubclass(c, int | str)\n",
                "issubclass",
            ),
            ("zip-strict", "list(zip([1], [2], strict=True))\n", "zip"),
            ("tomllib-import", "import tomllib\n", "tomllib"),
            ("datetime-utc-from", "from datetime import UTC\n", "datetime.UTC"),
            ("datetime-utc-attr", "import datetime as dt\nx = dt.UTC\n", "datetime.UTC"),
            ("itertools-pairwise", "import itertools\nx = itertools.pairwise([1, 2])\n", "pairwise"),
            ("typing-self", "from typing import Self\n", "Self"),
            ("typing-attr-never", "import typing as t\nx = t.Never\n", "Never"),
            ("os-process-cpu-count", "import os\nx = os.process_cpu_count()\n", "process_cpu_count"),
            ("os-path-then-cpu-count", "import os.path\nx = os.process_cpu_count()\n", "process_cpu_count"),
            ("os-then-os-path-cpu-count", "import os\nimport os.path\nx = os.process_cpu_count()\n", "process_cpu_count"),
            ("runtime-type-alias-union", "from __future__ import annotations\nT = int | str\n", "PEP 604"),
            ("runtime-path-none-union", "from __future__ import annotations\nOpt = Path | None\n", "PEP 604"),
            ("dataclass-slots", "from dataclasses import dataclass\n@dataclass(slots=True)\nclass C:\n    x: int\n", "dataclass"),
            ("dataclass-kw-only", "import dataclasses\n@dataclasses.dataclass(kw_only=True)\nclass C:\n    x: int\n", "dataclass"),
            ("builtin-exception-group", "try:\n    pass\nexcept ExceptionGroup:\n    pass\n", "ExceptionGroup"),
            ("builtin-anext", "async def f(it):\n    return await anext(it)\n", "anext"),
            ("contextlib-chdir", "import contextlib\nwith contextlib.chdir('.'):\n    pass\n", "contextlib.chdir"),
            ("inspect-get-annotations", "from inspect import get_annotations\n", "get_annotations"),
            ("sys-stdlib-module-names", "import sys\nx = sys.stdlib_module_names\n", "stdlib_module_names"),
            ("method-bit-count", "x = (7).bit_count()\n", "bit_count"),
            ("method-is-junction", "from pathlib import Path\nPath('.').is_junction()\n", "is_junction"),
            ("bisect-key-from", "from bisect import bisect_left\nbisect_left([], 1, key=lambda x: x)\n", "bisect"),
            ("bisect-key-attr", "import bisect as b\nb.insort([], 1, key=lambda x: x)\n", "bisect"),
        ]
        for label, src, expected in bad_cases:
            with self.subTest(case=label):
                findings = ria.audit_python39_ast_source(src, f"{label}.py")
                self.assertTrue(findings, f"expected Python 3.9 violation for {label}")
                self.assertTrue(
                    any(expected in item for item in findings),
                    f"expected {expected!r} in {findings!r}",
                )

    def test_cross_module_private_import_ast_ratchet_catches_and_allows_expected_cases(self):
        local_mods = frozenset(
            {
                "cli_hygiene",
                "safe_outputs",
                "consumer",
                "pkg",
                "pkg.sub",
                "pkg._private",
                "_internal",
            }
        )

        # Allowed cases (must produce zero violations).
        allowed_cases = [
            (
                "public-and-dunder",
                "from cli_hygiene import redact_cli_text, __doc__\n"
                "import safe_outputs as so\n"
                "A = so.__file__\n"
                "B = getattr(so, '__name__')\n"
                "C = so.__a__\n"
                "D = so.format_safe_output_error\n",
                "consumer.py",
            ),
            (
                "self-and-object-private-attrs",
                "import cli_hygiene\n"
                "class Demo:\n"
                "    def run(self, obj):\n"
                "        self._state = obj._internal\n"
                "        return getattr(self, '_state')\n",
                "consumer.py",
            ),
            (
                "param-and-local-var-shadowing",
                "import cli_hygiene\n"
                "import safe_outputs as so\n"
                "def f(cli_hygiene):\n"
                "    return cli_hygiene._not_the_module\n"
                "def g():\n"
                "    so = object()\n"
                "    return getattr(so, '_not_the_module', None)\n",
                "consumer.py",
            ),
            (
                "self-module-reference",
                "import cli_hygiene\n"
                "X = cli_hygiene._escape_json_pointer_token('a')\n",
                "cli_hygiene.py",
            ),
            (
                "stdlib-non-local-module",
                "import os\n"
                "X = getattr(os, '_exit')\n",
                "consumer.py",
            ),
            # Round 2 I-2 negative: reassigned before def with no later import -> allowed.
            (
                "reassigned-before-def-no-later-import",
                "import cli_hygiene as ch\n"
                "ch = object()\n"
                "def f():\n"
                "    return ch._ok\n",
                "consumer.py",
            ),
            # Round 2 I-2 negative: eager top-level access before deferred import -> allowed.
            (
                "eager-top-level-before-later-import",
                "ch = object()\n"
                "X = ch._ok\n"
                "import cli_hygiene as ch\n",
                "consumer.py",
            ),
            # Round 2 M-2 part 2: post-try-finally normal exit preserves shadow -> allowed.
            (
                "post-try-finally-normal-exit-shadow",
                "import cli_hygiene\n"
                "try:\n"
                "    cli_hygiene = object()\n"
                "finally:\n"
                "    cleanup()\n"
                "X = cli_hygiene._ok\n",
                "consumer.py",
            ),
            # Round 2 I-5 negative: BoolOp And yields RHS non-module -> allowed.
            (
                "boolop-and-rhs-non-module",
                "import cli_hygiene\n"
                "X = (cli_hygiene and object())._ok\n",
                "consumer.py",
            ),
            # Round 2 I-1 negative: pkg/__init__.py importing own private symbol (not submodule) -> allowed.
            (
                "pkg-init-self-private-symbol",
                "from . import _own_helper\n",
                "pkg/__init__.py",
            ),
            # Round 3 I-1 negative: strict-suffix deferred imports in mutually exclusive branches & after shadow.
            (
                "try-except-fallback-def-not-poisoned",
                "try:\n"
                "    import cli_hygiene as ch\n"
                "except ImportError:\n"
                "    ch = Fallback()\n"
                "    def h():\n"
                "        return ch._ok\n",
                "consumer.py",
            ),
            (
                "if-else-mutually-exclusive-stub-not-poisoned",
                "if USE_STUB:\n"
                "    ch = Stub()\n"
                "    def h():\n"
                "        return ch._ok\n"
                "else:\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
            ),
            (
                "if-main-import-then-shadow-then-def-not-poisoned",
                "if __name__ == '__main__':\n"
                "    import cli_hygiene as ch\n"
                "    ch = object()\n"
                "    def main():\n"
                "        return ch._ok\n",
                "consumer.py",
            ),
            (
                "with-import-then-shadow-then-def-not-poisoned",
                "with ctx():\n"
                "    import cli_hygiene as ch\n"
                "    ch = object()\n"
                "    def main():\n"
                "        return ch._ok\n",
                "consumer.py",
            ),
            # Round 3 M-2 negative: eager list comprehension before deferred import -> allowed.
            (
                "eager-listcomp-before-deferred-import",
                "ch = object()\n"
                "LST = [ch._ok for _ in range(1)]\n"
                "import cli_hygiene as ch\n",
                "consumer.py",
            ),
            # Round 4 I-1 & M-1 negative: eager headers and eager GeneratorExp outermost iter -> allowed.
            (
                "eager-if-header-before-body-import",
                "ch = object()\n"
                "if ch._ok:\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
            ),
            (
                "eager-with-header-before-body-import",
                "ch = object()\n"
                "with ch._ok():\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
            ),
            (
                "eager-genexp-outermost-iter-before-deferred-import",
                "ch = object()\n"
                "GEN = (x for x in ch._ok)\n"
                "import cli_hygiene as ch\n",
                "consumer.py",
            ),
            # Wave 17 R5 M-1: eager for/except headers and multi-handler except strict-suffix negative.
            (
                "eager-for-header-before-body-import",
                "ch = object()\n"
                "for _ in ch._ok:\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
            ),
            (
                "eager-except-header-before-handler-import",
                "ch = object()\n"
                "try:\n"
                "    risky()\n"
                "except ch._ok:\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
            ),
            (
                "multi-handler-except-strict-suffix-h1-lambda-ignores-h0-import",
                "ch = object()\n"
                "try:\n"
                "    risky()\n"
                "except FirstError:\n"
                "    import cli_hygiene as ch\n"
                "except get_exc(lambda: ch._ok):\n"
                "    pass\n",
                "consumer.py",
            ),
        ]
        for label, src, rel in allowed_cases:
            with self.subTest(allowed=label):
                self.assertEqual(
                    ria.audit_cross_module_private_imports_source(src, rel, local_mods),
                    [],
                )

        # Violation cases (each must be caught with exact kind, target_module, symbol).
        violation_cases = [
            (
                "from-import-private",
                "from cli_hygiene import _escape_json_pointer_token\n",
                "consumer.py",
                ("from_import", "cli_hygiene", "_escape_json_pointer_token"),
            ),
            (
                "direct-mod-attr",
                "import cli_hygiene\nX = cli_hygiene._escape_json_pointer_token('a')\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_escape_json_pointer_token"),
            ),
            (
                "aliased-mod-attr",
                "import cli_hygiene as ch\nX = ch._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "reassigned-alias-attr",
                "import cli_hygiene as ch\nref = ch\nX = ref._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "store-attr-mutation",
                "import safe_outputs as so\nso._x = 1\n",
                "consumer.py",
                ("attribute", "safe_outputs", "_x"),
            ),
            (
                "getattr-private",
                "import cli_hygiene\nX = getattr(cli_hygiene, '_HOST_USER_TOKEN', None)\n",
                "consumer.py",
                ("getattr", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "setattr-private",
                "import safe_outputs as so\nsetattr(so, '_coerce_path', None)\n",
                "consumer.py",
                ("setattr", "safe_outputs", "_coerce_path"),
            ),
            (
                "hasattr-private",
                "import safe_outputs\nX = hasattr(safe_outputs, '_coerce_path')\n",
                "consumer.py",
                ("hasattr", "safe_outputs", "_coerce_path"),
            ),
            (
                "function-local-import",
                "def f():\n    import safe_outputs as so\n    return so._coerce_path\n",
                "consumer.py",
                ("attribute", "safe_outputs", "_coerce_path"),
            ),
            (
                "class-body-does-not-shadow-method-scope",
                "import cli_hygiene\n"
                "class C:\n"
                "    cli_hygiene = 123\n"
                "    def m(self):\n"
                "        return cli_hygiene._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "relative-from-import-private",
                "from .sub import _helper\n",
                "pkg/caller.py",
                ("from_import", "pkg.sub", "_helper"),
            ),
            (
                "relative-import-submodule-attr",
                "from . import sub\nX = sub._helper()\n",
                "pkg/caller.py",
                ("attribute", "pkg.sub", "_helper"),
            ),
            (
                "dotted-module-attr",
                "import pkg.sub\nX = pkg.sub._helper()\n",
                "consumer.py",
                ("attribute", "pkg.sub", "_helper"),
            ),
            # Round 1 I-1: try/except, for, while control-flow merges & M-1 frozenset branch union.
            (
                "try-except-import-error",
                "try:\n"
                "    import cli_hygiene as ch\n"
                "except ImportError:\n"
                "    ch = None\n"
                "X = ch._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "try-shadow-does-not-leak-into-except",
                "import cli_hygiene as ch\n"
                "try:\n"
                "    may_fail()\n"
                "    ch = None\n"
                "except Exception:\n"
                "    X = ch._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "try-shadow-does-not-leak-into-finally",
                "import cli_hygiene as ch\n"
                "try:\n"
                "    may_fail()\n"
                "    ch = None\n"
                "finally:\n"
                "    X = ch._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "for-zero-iter-shadow-preserved",
                "import cli_hygiene as ch\n"
                "for _ in ():\n"
                "    ch = None\n"
                "X = ch._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "while-false-shadow-preserved",
                "import cli_hygiene as ch\n"
                "while False:\n"
                "    ch = None\n"
                "X = ch._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "branch-union-self-mod-does-not-mask-other-mod",
                "import consumer\n"
                "import cli_hygiene\n"
                "if cond:\n"
                "    x = consumer\n"
                "else:\n"
                "    x = cli_hygiene\n"
                "Y = x._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Round 1 I-2: delattr.
            (
                "delattr-private",
                "import safe_outputs as so\n"
                "delattr(so, '_coerce_path')\n",
                "consumer.py",
                ("delattr", "safe_outputs", "_coerce_path"),
            ),
            # Round 1 I-3: tuple/list unpacking, bare AnnAssign, comprehension walrus,
            # deferred top-level import, global & nonlocal.
            (
                "tuple-unpack-tracks-alias",
                "import cli_hygiene\n"
                "m, _ = cli_hygiene, 1\n"
                "X = m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "tuple-unpack-self-rebind-does-not-untrack",
                "import cli_hygiene\n"
                "cli_hygiene, _ = cli_hygiene, 1\n"
                "X = cli_hygiene._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "tuple-swap-preserves-binding",
                "import cli_hygiene\n"
                "a, b = cli_hygiene, None\n"
                "a, b = b, a\n"
                "X = b._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "bare-annassign-does-not-shadow",
                "import cli_hygiene\n"
                "cli_hygiene: object\n"
                "X = cli_hygiene._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "comprehension-walrus-binds-enclosing-scope",
                "import cli_hygiene\n"
                "_ = [m := cli_hygiene for _ in (1,)]\n"
                "X = m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "deferred-top-level-import-seen-by-earlier-def",
                "def f():\n"
                "    return cli_hygiene._HOST_USER_TOKEN\n"
                "import cli_hygiene\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "global-declaration-tracks-module-alias",
                "import cli_hygiene\n"
                "m = None\n"
                "def bind_it():\n"
                "    global m\n"
                "    m = cli_hygiene\n"
                "def use_it():\n"
                "    return m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "global-lookup-bypasses-enclosing-local-shadow",
                "import cli_hygiene as ch\n"
                "def outer():\n"
                "    ch = None\n"
                "    def inner():\n"
                "        global ch\n"
                "        return ch._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "nonlocal-declaration-tracks-enclosing-alias",
                "import cli_hygiene\n"
                "def outer():\n"
                "    m = None\n"
                "    def inner():\n"
                "        nonlocal m\n"
                "        m = cli_hygiene\n"
                "    inner()\n"
                "    return m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Round 1 M-1: private segment in `import pkg._private as p`.
            (
                "import-private-submodule-segment",
                "import pkg._private as p\n",
                "consumer.py",
                ("import", "pkg", "_private"),
            ),
            # Round 2 I-1: private module segments in ImportFrom & pkg/__init__.py.
            (
                "from-import-private-module-segment",
                "from pkg._private import helper\n",
                "consumer.py",
                ("from_import", "pkg", "_private"),
            ),
            (
                "from-import-star-private-module-segment",
                "from pkg._private import *\n",
                "consumer.py",
                ("from_import", "pkg", "_private"),
            ),
            (
                "relative-from-import-private-module-segment",
                "from ._private import helper\n",
                "pkg/caller.py",
                ("from_import", "pkg", "_private"),
            ),
            (
                "pkg-init-relative-import-private-submodule",
                "from . import _private\n",
                "pkg/__init__.py",
                ("from_import", "pkg", "_private"),
            ),
            # Round 2 I-2: deferred top-level import after earlier placeholder assignment.
            (
                "placeholder-then-def-then-deferred-import",
                "ch = None\n"
                "def f():\n"
                "    return ch._HOST_USER_TOKEN\n"
                "import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "placeholder-then-def-global-then-deferred-import",
                "ch = None\n"
                "def f():\n"
                "    global ch\n"
                "    return ch._HOST_USER_TOKEN\n"
                "import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Round 2 I-3: mid-block exception points inside try -> except and try -> finally.
            (
                "try-mid-block-binding-reaches-except",
                "import cli_hygiene\n"
                "try:\n"
                "    m = cli_hygiene\n"
                "    may_fail()\n"
                "    m = None\n"
                "except Exception:\n"
                "    X = m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "try-mid-block-binding-reaches-finally",
                "import cli_hygiene\n"
                "try:\n"
                "    m = cli_hygiene\n"
                "    may_fail()\n"
                "    m = None\n"
                "finally:\n"
                "    X = m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Round 2 I-4: ast.Starred unpacking prefix/suffix/self-rebind.
            (
                "starred-unpack-prefix",
                "import cli_hygiene\n"
                "m, *rest = cli_hygiene, 1, 2\n"
                "X = m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "starred-unpack-suffix",
                "import cli_hygiene\n"
                "*head, m = 1, 2, cli_hygiene\n"
                "X = m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "starred-unpack-self-rebind",
                "import cli_hygiene\n"
                "cli_hygiene, *rest = cli_hygiene, 1, 2\n"
                "X = cli_hygiene._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Round 2 I-5: NamedExpr, IfExp, BoolOp, and inline getattr.
            (
                "inline-namedexpr-attribute",
                "import cli_hygiene\n"
                "X = (m := cli_hygiene)._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "inline-namedexpr-getattr",
                "import cli_hygiene\n"
                "X = getattr((m := cli_hygiene), '_HOST_USER_TOKEN')\n",
                "consumer.py",
                ("getattr", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "inline-ifexp-attribute",
                "import cli_hygiene\n"
                "X = (cli_hygiene if cond else None)._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "inline-boolop-or-attribute",
                "import cli_hygiene\n"
                "X = (None or cli_hygiene)._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "inline-boolop-and-attribute",
                "import cli_hygiene\n"
                "X = (cond and cli_hygiene)._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "boolop-short-circuit-walrus",
                "import cli_hygiene\n"
                "_ = cond and (m := cli_hygiene)\n"
                "X = m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Round 2 M-1: loop-carried 2nd iteration & mid-loop break exits.
            (
                "for-loop-carried-second-iteration",
                "import cli_hygiene\n"
                "m = None\n"
                "for _ in range(2):\n"
                "    if m is not None:\n"
                "        X = m._HOST_USER_TOKEN\n"
                "    m = cli_hygiene\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "while-loop-carried-second-iteration",
                "import cli_hygiene\n"
                "m = None\n"
                "while cond:\n"
                "    if m is not None:\n"
                "        X = m._HOST_USER_TOKEN\n"
                "    m = cli_hygiene\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "for-loop-mid-break-exit",
                "import cli_hygiene\n"
                "for x in items:\n"
                "    m = cli_hygiene\n"
                "    if x:\n"
                "        break\n"
                "    m = None\n"
                "X = m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Round 3 I-1 positive: later import in same if-branch or try->except handler reaches earlier def.
            (
                "if-same-branch-deferred-import-caught",
                "if cond:\n"
                "    ch = None\n"
                "    def f():\n"
                "        return ch._HOST_USER_TOKEN\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "try-def-reaches-except-deferred-import",
                "try:\n"
                "    ch = None\n"
                "    def f():\n"
                "        return ch._HOST_USER_TOKEN\n"
                "except ImportError:\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Round 3 M-1: continue carries binding to post-loop and 2nd iteration.
            (
                "for-loop-continue-post-loop",
                "import cli_hygiene\n"
                "for x in items:\n"
                "    m = cli_hygiene\n"
                "    if x:\n"
                "        continue\n"
                "    m = None\n"
                "X = m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "for-loop-continue-second-iteration",
                "import cli_hygiene\n"
                "m = None\n"
                "for x in items:\n"
                "    if m is not None:\n"
                "        Y = m._HOST_USER_TOKEN\n"
                "    m = cli_hygiene\n"
                "    if x:\n"
                "        continue\n"
                "    m = None\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Round 3 M-2: lazy generator expression sees deferred top-level import.
            (
                "lazy-genexp-sees-deferred-import",
                "ch = None\n"
                "GEN = (ch._HOST_USER_TOKEN for _ in range(1))\n"
                "import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Round 4 I-1: compound-statement header deferred callables see body/handler imports.
            (
                "for-header-genexp-sees-body-import",
                "ch = None\n"
                "for val in (ch._HOST_USER_TOKEN if ch else None for _ in range(2)):\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "for-header-lambda-sees-body-import",
                "ch = None\n"
                "for val in make_iter(lambda: ch._HOST_USER_TOKEN):\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "with-header-lambda-sees-body-import",
                "ch = None\n"
                "with on_exit(lambda: ch._HOST_USER_TOKEN):\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "if-header-walrus-lambda-sees-body-import",
                "ch = None\n"
                "if (cb := (lambda: ch._HOST_USER_TOKEN)):\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "while-header-lambda-sees-body-import-with-cleanup",
                "ch = None\n"
                "while register(lambda: ch._HOST_USER_TOKEN):\n"
                "    import cli_hygiene as ch\n"
                "    invoke()\n"
                "    ch = None\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "except-handler-type-lambda-sees-handler-import",
                "ch = None\n"
                "try:\n"
                "    risky()\n"
                "except get_exc(lambda: ch._HOST_USER_TOKEN):\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Round 4 M-1: lazy GeneratorExp inner filter, while-continue, and for-continue-else.
            (
                "lazy-genexp-inner-filter-sees-deferred-import",
                "ch = None\n"
                "GEN = (x for x in range(1) if ch._HOST_USER_TOKEN)\n"
                "import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "while-loop-continue-post-loop",
                "import cli_hygiene\n"
                "while cond:\n"
                "    m = cli_hygiene\n"
                "    if flag:\n"
                "        continue\n"
                "    m = None\n"
                "X = m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            (
                "for-loop-continue-reaches-orelse",
                "import cli_hygiene\n"
                "for x in items:\n"
                "    m = cli_hygiene\n"
                "    if x:\n"
                "        continue\n"
                "    m = None\n"
                "else:\n"
                "    X = m._HOST_USER_TOKEN\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
            # Wave 17 R5 M-1: multi-handler except strict-suffix positive (H0 lambda sees H1 import).
            (
                "multi-handler-except-strict-suffix-h0-lambda-sees-h1-import",
                "ch = None\n"
                "try:\n"
                "    risky()\n"
                "except get_exc(lambda: ch._HOST_USER_TOKEN):\n"
                "    pass\n"
                "except SecondError:\n"
                "    import cli_hygiene as ch\n",
                "consumer.py",
                ("attribute", "cli_hygiene", "_HOST_USER_TOKEN"),
            ),
        ]
        for label, src, rel, expected in violation_cases:
            with self.subTest(violation=label):
                hits = ria.audit_cross_module_private_imports_source(src, rel, local_mods)
                self.assertEqual(len(hits), 1, f"{label}: {hits!r}")
                hit = hits[0]
                self.assertEqual(
                    (hit["kind"], hit["target_module"], hit["symbol"]),
                    expected,
                )
                self.assertEqual(hit["file"], rel)
                self.assertGreaterEqual(hit["line"], 1)

        # Round 2 M-2 part 1: top-level private module formatting omits duplicated `_internal._internal`.
        for label, src, exp_kind in (
            ("top-level-import-private-mod", "import _internal\n", "import"),
            ("top-level-from-import-private-mod", "from _internal import helper\n", "from_import"),
        ):
            with self.subTest(top_level_private_mod=label):
                hits = ria.audit_cross_module_private_imports_source(src, "consumer.py", local_mods)
                self.assertEqual(len(hits), 1, f"{label}: {hits!r}")
                self.assertEqual(hits[0]["kind"], exp_kind)
                self.assertEqual(hits[0]["symbol"], "_internal")
                self.assertNotIn("_internal._internal", hits[0]["message"])
                self.assertTrue(hits[0]["message"].endswith(" _internal"), hits[0]["message"])

        # Round 1 I-4: strict dunder boundary identifiers.
        for bad_sym in ("_", "__", "___", "____", "_____", "___secret__", "__secret___", "__private"):
            with self.subTest(dunder_boundary_private=bad_sym):
                hits = ria.audit_cross_module_private_imports_source(
                    f"import cli_hygiene\nX = getattr(cli_hygiene, {bad_sym!r})\n",
                    "consumer.py",
                    local_mods,
                )
                self.assertEqual(len(hits), 1, f"expected violation for {bad_sym!r}: {hits!r}")
                self.assertEqual(hits[0]["symbol"], bad_sym)
        for ok_dunder in ("__a__", "__name__", "__file__", "__doc__"):
            with self.subTest(dunder_boundary_allowed=ok_dunder):
                hits = ria.audit_cross_module_private_imports_source(
                    f"import cli_hygiene\nX = getattr(cli_hygiene, {ok_dunder!r})\n",
                    "consumer.py",
                    local_mods,
                )
                self.assertEqual(hits, [], f"expected dunder {ok_dunder!r} allowed")

        # Frozen files and tests/ files are exempt when scanning a repo_root directly.
        with tempfile.TemporaryDirectory() as directory:
            mini = Path(directory)
            (mini / "strict_inputs.py").write_text(
                "import audit\nX = audit._internal_frozen_ref\n",
                encoding="utf-8",
            )
            (mini / "audit.py").write_text(
                "_internal_frozen_ref = 1\n",
                encoding="utf-8",
            )
            (mini / "tests").mkdir()
            (mini / "tests" / "test_sample.py").write_text(
                "import audit\nX = audit._internal_frozen_ref\n",
                encoding="utf-8",
            )
            self.assertEqual(ria.audit_cross_module_private_imports(mini), [])
            # Unpinned non-test module accessing frozen private attr IS caught.
            (mini / "unpinned_mod.py").write_text(
                "import audit\nX = audit._internal_frozen_ref\n",
                encoding="utf-8",
            )
            mini_hits = ria.audit_cross_module_private_imports(mini)
            self.assertEqual(len(mini_hits), 1)
            self.assertEqual(mini_hits[0]["file"], "unpinned_mod.py")
            self.assertEqual(mini_hits[0]["target_module"], "audit")
            self.assertEqual(mini_hits[0]["symbol"], "_internal_frozen_ref")

    def test_offline_html_auditor_and_host_path_scanner_reject_evasions(self):
        real_html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertEqual(ria._audit_offline_html(real_html, "docs/index.html"), [])

        html_evasions = [
            ("uppercase-script-src", real_html + '<SCRIPT SRC="/x.js"></SCRIPT>'),
            ("defer-script-src", real_html + '<script defer src="/x.js"></script>'),
            ("proto-rel-img", real_html + '<img src="//cdn.evil.invalid/p.png">'),
            ("reordered-link", real_html + '<link href="evil.css" rel="stylesheet">'),
            ("single-quote-link", real_html + "<link rel='stylesheet' href='evil.css'>"),
            ("eventsource", real_html + '<script>new EventSource("/sse")</script>'),
            ("sendbeacon", real_html + '<script>navigator.sendBeacon("/b")</script>'),
            ("css-proto-rel", real_html + "<style>body{background:url(//evil.invalid/a.png)}</style>"),
            ("iframe", real_html + '<iframe src="x.html"></iframe>'),
            (
                "comment-only-csp",
                "<!-- Content-Security-Policy default-src 'none' -->\n"
                + "\n".join(ria.REQUIRED_HTML_BADGES),
            ),
            (
                "permissive-csp",
                '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src https:">\n'
                + "\n".join(ria.REQUIRED_HTML_BADGES),
            ),
        ]
        for label, html_doc in html_evasions:
            with self.subTest(html_evasion=label):
                self.assertTrue(
                    ria._audit_offline_html(html_doc, "docs/index.html"),
                    f"expected HTML audit failure for {label}",
                )

        host_leaks = [
            ("workspace-slash", f"see {HOST_MARKER}repo/file.json"),
            ("workspace-bare", 'cwd="' + "/" + 'workspace"'),
            ("workspace-end", "dir: " + "/" + "workspace"),
            ("workspace-paren", "(" + "/" + "workspace)"),
            ("workspace-backtick", "see `" + "/" + "workspace` in docs"),
            ("workspace-html", "<code>" + "/" + "workspace</code>"),
            ("workspace-bracket", "[" + "/" + "workspace]"),
            ("workspace-period", "Located in " + "/" + "workspace."),
            ("workspace-dbl-slash", "see //" + "workspace/foo"),
            ("home-user-slash", "see " + "/" + "home/alice/project/file.json"),
            ("home-user-bare", "symlinked parent: " + "/" + "home/alice"),
            ("home-user-quoted", "invalid: '" + "/" + "home/alice'"),
            ("home-user-backtick", "see `" + "/" + "home/alice` in docs"),
            ("home-user-html", "<code>" + "/" + "home/alice</code>"),
            ("home-user-bracket", "[" + "/" + "home/alice]"),
            ("home-user-brace", "{" + "/" + "home/alice}"),
            ("home-user-angle", "<" + "/" + "home/alice>"),
            ("home-user-at", "see " + "/" + "home/alice@corp/project"),
            ("home-user-unicode", "see " + "/" + "home/Jos\u00e9/project"),
            ("home-user-dbl-slash", "see " + "/" + "home//alice/project"),
            ("macos-users-slash", "see " + "/" + "Users/bob/project/file.json"),
            ("macos-users-bare", "symlinked parent: " + "/" + "Users/bob"),
            ("macos-users-backtick", "see `" + "/" + "Users/bob` in docs"),
            ("macos-users-dbl-slash", "see " + "/" + "Users//bob/project"),
            ("win-users-slash", "see C:\\" + "Users\\alice\\project\\file.json"),
            ("win-users-bare", "symlinked parent: C:\\" + "Users\\alice"),
            ("win-users-repr", "invalid: 'C:\\\\" + "Users\\\\alice'"),
            ("win-users-root", "dir: C:\\" + "Users"),
            ("win-users-fwd", "see C:/" + "Users/alice/project"),
            ("win-users-dbl-fwd", "see C://" + "Users//alice/project"),
            ("win-users-mixed", "see C:\\" + "Users/alice\\project"),
            ("win-users-lower", "see c:\\" + "users\\alice"),
            ("win-users-backtick", "see `C:\\" + "Users\\alice` in docs"),
            ("win-users-html", "<code>C:\\" + "Users\\alice</code>"),
            ("win-users-bracket", "[C:\\" + "Users\\alice]"),
            ("win-users-at", "see C:\\" + "Users\\alice@corp\\project"),
            ("win-users-plus", "see C:\\" + "Users\\alice+dev\\project"),
            ("win-users-unicode", "see C:\\" + "Users\\Jos\u00e9\\project"),
            ("win-users-space-bs", "see C:\\" + "Users\\First Last\\project"),
            ("win-users-space-fwd", "see C:/" + "Users/First Last/project"),
            ("win-users-space-repr", "invalid: 'C:\\\\" + "Users\\\\First Last\\\\project'"),
        ]
        for label, sample in host_leaks:
            with self.subTest(host_leak=label):
                self.assertIsNotNone(ria._find_host_path_leak(sample))
                redacted = ria._redact_host_paths(sample, Path("/" + "home/alice/other"))
                self.assertIsNone(ria._find_host_path_leak(redacted), redacted)
                for secret in ("alice", "bob", "Last", "Jos\u00e9"):
                    self.assertNotIn(secret, redacted)
        self.assertEqual(
            ria._redact_host_paths('cwd="' + "/" + 'workspace"', None),
            'cwd="<host>"',
        )
        self.assertEqual(
            ria._redact_host_paths(
                "boom at C:\\" + "Users\\alice and " + "/" + "home/bob", None
            ),
            "boom at <host> and <host>",
        )
        self.assertEqual(
            ria._redact_host_paths(
                "in C:\\" + "Users\\First Last\\a and C:\\" + "Users\\Second User\\b", None
            ),
            "in <host>\\a and <host>\\b",
        )
        # Filesystem root and relative Path repo_root values must not mangle text or defeat redaction.
        for safe_root in (Path("/"), Path("a"), Path("w")):
            with self.subTest(safe_root=str(safe_root)):
                root_redacted = ria._redact_host_paths(
                    "boom at " + "/" + "home/alice/secret and " + "/" + "workspace/file",
                    safe_root,
                )
                self.assertEqual(root_redacted, "boom at <host>/secret and <host>/file")
                self.assertIsNone(ria._find_host_path_leak(root_redacted))
        # Sibling directory sharing REPO_ROOT as prefix must not collapse to '<repo>-other'.
        sibling_redacted = ria._redact_host_paths(f"dir: {ROOT}-other/file", ROOT)
        self.assertNotIn("<repo>-other", sibling_redacted)
        self.assertIsNone(ria._find_host_path_leak(sibling_redacted))
        # Trailing slash on repo_root preserves '<repo>/' rather than erasing the path.
        self.assertEqual(ria._redact_host_paths(f"dir: {ROOT}/", ROOT), "dir: <repo>/")
        for clean_sample in (
            "relative/examples/handoffs.json",
            "host /home path",
            "host /Users path",
            "see /workspaces/demo",
            "see /workspace-guide",
            "see C:\\Users2\\foo",
        ):
            with self.subTest(clean_sample=clean_sample):
                self.assertIsNone(ria._find_host_path_leak(clean_sample))


class RepoIntegrityAdversarialTests(unittest.TestCase):
    def test_isolated_repo_negative_cases_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            repo = _copy_repo_for_isolation(base)

            # 1. Consolidated positive baseline: isolated repo (anchored=False), real __pycache__
            #    holding only a regular .pyc, and cross-module private access inside tests/.
            pc_dir = repo / "__pycache__"
            pc_dir.mkdir()
            (pc_dir / "ok.cpython-312.pyc").write_bytes(b"\x00\x00")
            test_priv_py = repo / "tests" / "test_temp_private_access_allowed.py"
            test_priv_py.write_text(
                "from __future__ import annotations\n"
                "import cli_hygiene as ch\n"
                "VAL = ch._escape_json_pointer_token('a')\n",
                encoding="utf-8",
            )
            clean = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(clean["valid"], True, clean["errors"])
            self.assertIs(clean["repo_root"]["anchored"], False)
            self.assertEqual(clean["summary"]["cross_module_private_import_count"], 0)
            test_priv_py.unlink()

            # 2. Consolidated non-masking negative batch (all independent, distinct files/error kinds,
            #    well below MAX_ERRORS so errors_truncated stays False):
            #    - Tampered immutable file (handoffs.json -> immutable_pins fail, 81/82)
            #    - Stray uncatalogued uppercase JSON with privacy keys + directory *.json
            #    - Python 3.10+ construct (bad_py310_sample.py -> python39_ast_portability fail)
            #    - Host workspace path leak in Markdown (docs/leak-test.md -> hygiene_and_privacy fail)
            #    - Cross-module private access in unpinned module (unpinned_private_caller.py)
            #    - External URL injected into docs/index.html
            handoffs = repo / "handoffs.json"
            orig_handoffs = handoffs.read_bytes()
            handoffs.write_bytes(orig_handoffs + b"\n")

            stray = repo / "STRAY-EXTRA.JSON"
            stray.write_text('{"lat": 28.5, "lon": -81.3}\n', encoding="utf-8")

            bad_py = repo / "bad_py310_sample.py"
            bad_py.write_text("from datetime import UTC\nX = UTC\n", encoding="utf-8")

            leak_md = repo / "docs" / "leak-test.md"
            leak_md.write_text(f"leaked {HOST_MARKER}secret\n", encoding="utf-8")

            priv_py = repo / "unpinned_private_caller.py"
            priv_py.write_text(
                "from __future__ import annotations\n"
                "import cli_hygiene as ch\n"
                "VAL = ch._escape_json_pointer_token('a')\n",
                encoding="utf-8",
            )

            html_path = repo / "docs" / "index.html"
            orig_html = html_path.read_bytes()
            html_path.write_text(
                orig_html.decode("utf-8") + "<!-- https://cdn.example.invalid/x.js -->\n",
                encoding="utf-8",
            )

            rep_batch = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep_batch["valid"], False)
            self.assertIs(rep_batch["unsafe_io"], False)
            self.assertIs(rep_batch["errors_truncated"], False)
            self.assertEqual(rep_batch["checks"]["immutable_pins"], ria.CHECK_FAIL)
            self.assertEqual(rep_batch["summary"]["immutable_verified_count"], 81)
            self.assertEqual(rep_batch["checks"]["json_inventory_complete"], ria.CHECK_FAIL)
            self.assertEqual(rep_batch["checks"]["python39_ast_portability"], ria.CHECK_FAIL)
            self.assertEqual(rep_batch["checks"]["hygiene_and_privacy"], ria.CHECK_FAIL)
            self.assertEqual(rep_batch["summary"]["cross_module_private_import_count"], 1)
            self.assertTrue(any("handoffs.json" in e for e in rep_batch["errors"]))
            self.assertTrue(any("STRAY-EXTRA.JSON" in e for e in rep_batch["errors"]))
            self.assertTrue(any("privacy/coordinate key" in e for e in rep_batch["errors"]))
            self.assertTrue(any("bad_py310_sample.py" in e for e in rep_batch["errors"]))
            self.assertTrue(any("host workspace path leaked" in e for e in rep_batch["errors"]))
            self.assertTrue(any("cross-module private access" in e for e in rep_batch["errors"]))
            self.assertTrue(any("unexpected external URLs" in e for e in rep_batch["errors"]))

            handoffs.write_bytes(orig_handoffs)
            stray.unlink()
            bad_py.unlink()
            leak_md.unlink()
            priv_py.unlink()
            html_path.write_bytes(orig_html)

            # 3. Directory *.json, symlinked directory & .git / __pycache__ evasion checks fail closed.
            dir_json = repo / "dir-shadow.json"
            dir_json.mkdir()
            nested_git = repo / "examples" / ".git"
            nested_git.mkdir()
            (nested_git / "hidden.json").write_text('{"lat": 1}\n', encoding="utf-8")
            os.symlink(base, repo / ".git")
            (pc_dir / "hidden-in-pycache.json").write_text('{"synthetic": true}\n', encoding="utf-8")
            outside = base / "outside-dir"
            outside.mkdir()
            sym_dir = repo / "evil-link-dir"
            os.symlink(outside, sym_dir)

            rep_evade = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep_evade["valid"], False)
            self.assertIs(rep_evade["unsafe_io"], True)
            self.assertEqual(rep_evade["checks"]["no_symlink_parent"], ria.CHECK_FAIL)
            self.assertEqual(rep_evade["checks"]["strict_regular_file"], ria.CHECK_FAIL)
            self.assertEqual(rep_evade["checks"]["json_inventory_complete"], ria.CHECK_FAIL)
            self.assertTrue(any("dir-shadow.json" in e for e in rep_evade["errors"]))
            self.assertTrue(any("examples/.git/hidden.json" in e for e in rep_evade["errors"]))
            self.assertTrue(any("__pycache__/hidden-in-pycache.json" in e for e in rep_evade["errors"]))
            self.assertTrue(any("symlinked directory inside repository: .git" in e for e in rep_evade["errors"]))
            self.assertTrue(any("symlinked directory inside repository: evil-link-dir" in e for e in rep_evade["errors"]))
            dir_json.rmdir()
            shutil.rmtree(nested_git)
            (repo / ".git").unlink()
            shutil.rmtree(pc_dir)
            sym_dir.unlink()

            # 4. Symlinked pinned file fails strict_regular_file, immutable_pins, json_inventory_complete, unsafe_io (exit 2)
            outside_file = base / "outside-handoffs.json"
            outside_file.write_bytes(orig_handoffs)
            handoffs.unlink()
            os.symlink(outside_file, handoffs)
            rep_sym_pin = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep_sym_pin["valid"], False)
            self.assertIs(rep_sym_pin["unsafe_io"], True)
            self.assertEqual(rep_sym_pin["checks"]["immutable_pins"], ria.CHECK_FAIL)
            self.assertEqual(rep_sym_pin["checks"]["json_inventory_complete"], ria.CHECK_FAIL)
            self.assertEqual(rep_sym_pin["checks"]["strict_regular_file"], ria.CHECK_FAIL)
            proc_unsafe = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "repo_integrity_audit.py"),
                    "static-check",
                    "--repo-root",
                    str(repo),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_unsafe.returncode, 2)
            self.assertIn("UNSAFE_IO", proc_unsafe.stderr)
            handoffs.unlink()
            handoffs.write_bytes(orig_handoffs)

            # 5. Full check detects a failing CLI gate (exit 1) without leaking host paths
            html_path.write_bytes(orig_html + b"<!-- stale -->\n")
            rep_full_bad = ria.evaluate(repo, run_cli_gates=True)
            self.assertIs(rep_full_bad["valid"], False)
            self.assertEqual(rep_full_bad["checks"]["cli_gates"], ria.CHECK_FAIL)
            explorer_gate = [g for g in rep_full_bad["cli_gates"] if g["gate"] == "offline-explorer"][0]
            self.assertIs(explorer_gate["passed"], False)
            serialized = ria.canonical_json_bytes(rep_full_bad).decode("utf-8")
            self.assertNotIn(HOST_MARKER, serialized)

    def test_cli_gate_handles_non_utf8_and_redacts_host_paths(self):
        fake_proc = subprocess.CompletedProcess(
            args=["python"],
            returncode=1,
            stdout="",
            stderr=(
                "boom at "
                + "/"
                + "home/alice and C:\\"
                + "Users\\bob\\secret \ufffd\n"
            ),
        )
        errors = []
        with mock.patch("repo_integrity_audit.subprocess.run", return_value=fake_proc) as mocked:
            results, all_passed, unsafe_io = ria._run_cli_gates(ROOT, errors)
        self.assertIs(all_passed, False)
        self.assertIs(unsafe_io, False)
        self.assertEqual(len(results), len(ria.CLI_GATES))
        self.assertEqual(mocked.call_args.kwargs.get("encoding"), "utf-8")
        self.assertEqual(mocked.call_args.kwargs.get("errors"), "replace")
        self.assertTrue(errors)
        for err in errors:
            self.assertIsNone(ria._find_host_path_leak(err), err)
            self.assertNotIn("alice", err)
            self.assertNotIn("bob", err)

        # Whitespace-only stderr falls back to redacted stdout instead of dropping diagnostics.
        ws_proc = subprocess.CompletedProcess(
            args=["python"],
            returncode=1,
            stdout="stdout failure at " + "/" + "home/alice/proj\n",
            stderr="\n   \n",
        )
        ws_errors = []
        with mock.patch("repo_integrity_audit.subprocess.run", return_value=ws_proc):
            ria._run_cli_gates(ROOT, ws_errors)
        self.assertTrue(ws_errors)
        for err in ws_errors:
            self.assertIn("stdout failure at <host>/proj", err)
            self.assertNotIn("alice", err)

    def test_cli_stderr_and_report_errors_redact_host_paths_without_leaking_usernames(self):
        # 1. USAGE_ERROR stderr redacts host paths (including bare, Windows special/space, and NUL repr).
        for bad_root in (
            str(ROOT / "no-such-subdir"),
            "/" + "home/alice",
            "/" + "Users/bob/repo",
            "C:\\" + "Users\\alice\\repo",
            "C:\\" + "Users\\alice@corp\\repo",
            "C:\\" + "Users\\First Last\\repo",
        ):
            with self.subTest(usage_root=bad_root):
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "repo_integrity_audit.py",
                        "static-check",
                        "--repo-root",
                        bad_root,
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertIn("USAGE_ERROR", proc.stderr)
                self.assertIsNone(ria._find_host_path_leak(proc.stderr), proc.stderr)
                self.assertNotIn(str(ROOT), proc.stderr)
                self.assertNotIn("alice", proc.stderr)
                self.assertNotIn("bob", proc.stderr)
                self.assertNotIn("Last", proc.stderr)

        # In-process main() with NUL-bearing --repo-root paths redacts repr()-escaped host paths.
        for nul_root in (
            "/" + "home/alice\x00/repo",
            "/" + "workspace\x00",
            "/" + "Users/bob\x00",
            "C:\\" + "Users\\alice\x00",
        ):
            with self.subTest(nul_root=nul_root):
                err_chunks = []
                with mock.patch("sys.stderr.write", side_effect=err_chunks.append):
                    rc = ria.main(["static-check", "--repo-root", nul_root])
                stderr_out = "".join(err_chunks)
                self.assertEqual(rc, 2)
                self.assertIn("USAGE_ERROR", stderr_out)
                self.assertIsNone(ria._find_host_path_leak(stderr_out), stderr_out)
                self.assertNotIn("alice", stderr_out)
                self.assertNotIn("bob", stderr_out)

        # UsageError raised inside evaluate() (e.g. TOCTOU) is caught and redacted in _run_command.
        toctou_buf = []
        with mock.patch(
            "repo_integrity_audit.evaluate",
            side_effect=ria.UsageError(
                "--repo-root has a symlinked parent component: " + "/" + "home/alice"
            ),
        ), mock.patch("sys.stderr.write", side_effect=toctou_buf.append):
            rc = ria.main(["static-check"])
        toctou_stderr = "".join(toctou_buf)
        self.assertEqual(rc, 2)
        self.assertIn("USAGE_ERROR", toctou_stderr)
        self.assertIsNone(ria._find_host_path_leak(toctou_stderr), toctou_stderr)
        self.assertNotIn("alice", toctou_stderr)

        # 2. REPORT_WRITE_FAILED stderr redacts repo_root and host paths (both real CLI and mocked Windows error).
        for bad_out in (
            str(ROOT / "handoffs.json" / "out.json"),
            "/" + "home/alice/missing-dir/../out.json",
        ):
            with self.subTest(bad_out=bad_out):
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "repo_integrity_audit.py",
                        "static-check",
                        "--out",
                        bad_out,
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertIn("REPORT_WRITE_FAILED", proc.stderr)
                self.assertIsNone(ria._find_host_path_leak(proc.stderr), proc.stderr)
                self.assertNotIn(str(ROOT), proc.stderr)
                self.assertNotIn("alice", proc.stderr)

        err_buf = []
        with mock.patch(
            "repo_integrity_audit.safe_outputs.write_atomic_bytes",
            side_effect=ria.safe_outputs.SafeOutputError(
                "out.json",
                "repo integrity report has a symlinked parent component: C:\\"
                + "Users\\bob\\out",
            ),
        ), mock.patch(
            "sys.stderr.write", side_effect=err_buf.append
        ):
            rc = ria.main(["static-check", "--out", "out.json"])
        stderr_text = "".join(err_buf)
        self.assertEqual(rc, 2)
        self.assertIn("REPORT_WRITE_FAILED", stderr_text)
        self.assertIsNone(ria._find_host_path_leak(stderr_text), stderr_text)
        self.assertNotIn("bob", stderr_text)

        # 3. evaluate() redacts strict_inputs parent paths from report['errors'].
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            repo = _copy_repo_for_isolation(base)
            outside_examples = base / "outside-examples"
            shutil.move(str(repo / "examples"), str(outside_examples))
            os.symlink(outside_examples, repo / "examples")
            rep = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep["valid"], False)
            self.assertIs(rep["unsafe_io"], True)
            self.assertEqual(rep["checks"]["no_symlink_parent"], ria.CHECK_FAIL)
            serialized = ria.canonical_json_bytes(rep).decode("utf-8")
            self.assertNotIn(str(repo), serialized)
            self.assertIsNone(ria._find_host_path_leak(serialized), serialized)

    def test_full_check_passes_all_twenty_cli_gates_on_live_repo(self):
        report = ria.evaluate(ROOT, run_cli_gates=True)
        self.assertIs(report["valid"], True, report["errors"])
        self.assertEqual(report["scope"], "full")
        self.assertEqual(
            report["checks"],
            {key: ria.CHECK_PASS for key in ria.FULL_CHECK_KEYS},
        )
        self.assertEqual(report["summary"]["cli_gate_count"], 20)
        self.assertEqual(report["summary"]["cli_gates_passed"], 20)

    def test_stdout_json_enforces_max_report_bytes(self):
        fake_report = {"valid": True, "unsafe_io": False, "summary": {}, "errors": []}
        out_buf: list[str] = []
        err_buf: list[str] = []
        with mock.patch("repo_integrity_audit.evaluate", return_value=fake_report), mock.patch(
            "repo_integrity_audit.MAX_REPORT_BYTES", 10
        ), mock.patch("sys.stdout.write", side_effect=out_buf.append), mock.patch(
            "sys.stderr.write", side_effect=err_buf.append
        ):
            rc = ria.main(["static-check", "--json"])
        self.assertEqual(rc, 2)
        self.assertEqual("".join(out_buf), "")
        self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))
        self.assertIn("10-byte output limit", "".join(err_buf))

    def test_cli_preflights_bad_out_before_evaluating(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sym = root / "sym.json"
            os.symlink(root / "target.json", sym)
            err_buf: list[str] = []
            with mock.patch(
                "repo_integrity_audit.evaluate",
                side_effect=AssertionError("should not evaluate on bad --out"),
            ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                rc = ria.main(["static-check", "--out", str(sym)])
            self.assertEqual(rc, 2)
            self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))

    def test_wave22_permanent_static_ast_ratchets_node_eval_and_cli_hygiene(self):
        # 1. Live repo passes all 3 new AST ratchets with 0 violations and unchanged check keys.
        self.assertEqual(ria.audit_no_node_eval_calls(ROOT), [])
        self.assertEqual(ria.audit_cli_hygiene_ast(ROOT), [])
        live = _get_live_static_report()
        self.assertIs(live["valid"], True, live["errors"])
        self.assertEqual(
            tuple(live["checks"].keys()),
            ria.STATIC_CHECK_KEYS,
        )
        self.assertEqual(live["summary"]["node_eval_violation_count"], 0)
        self.assertEqual(live["summary"]["raw_argparser_violation_count"], 0)
        self.assertEqual(live["summary"]["direct_dedupe_error_violation_count"], 0)
        self.assertEqual(live["summary"]["cli_hygiene_ast_violation_count"], 0)

        # 2. Ratchet 1: audit_no_node_eval_calls_source catches all list/tuple/call/shell forms
        #    while allowing safe node --check, temp-file scripts, and post-'--' args.
        bad_node_cases = [
            ("list-short", 'subprocess.run(["node", "-e", "1"])\n'),
            ("tuple-long", 'subprocess.run(("node", "--eval", "1"))\n'),
            ("intermediate-flag", 'subprocess.run(["node", "--input-type=module", "-e", "1"])\n'),
            ("eval-equals", 'subprocess.run(["node", "--eval=1+1"])\n'),
            ("abs-path-node", 'subprocess.run(["/usr/bin/node", "-e", "1"])\n'),
            ("win-node-exe", 'subprocess.run(["C:\\\\node\\\\node.exe", "--eval", "1"])\n'),
            ("which-node", 'subprocess.run([shutil.which("node"), "-e", "1"])\n'),
            ("list-concat", 'cmd = ["node"] + ["-e", "1"]\n'),
            ("str-concat", 'cmd = ["no" + "de", "-" + "e", "1"]\n'),
            ("positional-call", 'asyncio.create_subprocess_exec("node", "-e", code)\n'),
            ("shell-true", 'subprocess.run("node -e 1", shell=True)\n'),
            ("os-system", 'os.system("node --eval 1")\n'),
        ]
        for label, src in bad_node_cases:
            with self.subTest(bad_node=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(len(hits), 1, f"{label}: {hits!r}")
                self.assertEqual(hits[0]["kind"], "node_eval")
                self.assertEqual(hits[0]["file"], "tests/test_sample.py")

        ok_node_cases = [
            ("node-check", 'subprocess.run(["node", "--check"], input=js)\n'),
            ("node-tempfile", 'subprocess.run(["node", str(tmp_script)])\n'),
            ("node-version", 'subprocess.run(("node", "--version"))\n'),
            ("after-double-dash", 'subprocess.run(["node", "--", "-e", "arg"])\n'),
            ("other-exe", 'subprocess.run(["python3", "-e", "x"])\n'),
            ("docstring-only", '"""Avoid node -e and --eval."""\n'),
        ]
        for label, src in ok_node_cases:
            with self.subTest(ok_node=label):
                self.assertEqual(ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py"), [])

        # 3. Ratchet 2 & 3: audit_cli_hygiene_ast_source catches raw ArgumentParser (direct,
        #    aliased, from-import, getattr, dynamic import, subclassing) and direct dedupe calls.
        bad_cli_cases = [
            ("raw-ap", "import argparse\np = argparse.ArgumentParser()\n", "mod.py", "raw_argparser"),
            ("aliased-ap", "import argparse as ap\np = ap.ArgumentParser()\n", "mod.py", "raw_argparser"),
            ("from-ap", "from argparse import ArgumentParser\np = ArgumentParser()\n", "mod.py", "raw_argparser"),
            ("from-ap-alias", "from argparse import ArgumentParser as AP\np = AP()\n", "mod.py", "raw_argparser"),
            ("var-alias-ap", "import argparse as ap\ncls = ap.ArgumentParser\np = cls()\n", "mod.py", "raw_argparser"),
            ("getattr-ap-call", 'import argparse\np = getattr(argparse, "ArgumentParser")()\n', "mod.py", "raw_argparser"),
            ("getattr-ap-ref", 'import argparse as ap\ncls = getattr(ap, "ArgumentParser")\n', "mod.py", "raw_argparser"),
            ("importlib-ap", 'import importlib\np = importlib.import_module("argparse").ArgumentParser()\n', "mod.py", "raw_argparser"),
            ("dunder-import-ap", 'p = __import__("argparse").ArgumentParser()\n', "mod.py", "raw_argparser"),
            ("subclass-ap", "import argparse\nclass Sub(argparse.ArgumentParser):\n    pass\n", "mod.py", "raw_argparser"),
            ("subclass-from-ap", "from argparse import ArgumentParser as AP\nclass Sub(AP):\n    pass\n", "mod.py", "raw_argparser"),
            ("type-subclass-ap", 'import argparse\nSub = type("Sub", (argparse.ArgumentParser,), {})\n', "mod.py", "raw_argparser"),
            ("deferred-import-ap", "def f():\n    return ap.ArgumentParser()\nimport argparse as ap\n", "mod.py", "raw_argparser"),
            ("raw-ap-in-cli-hygiene", "import argparse\np = argparse.ArgumentParser()\n", "cli_hygiene.py", "raw_argparser"),
            ("raw-ap-in-oracle", "import argparse\np = argparse.ArgumentParser()\n", "explorer_bundle_oracle.py", "raw_argparser"),
            ("direct-dedupe", "import cli_hygiene\ncli_hygiene.dedupe_and_bound_errors([])\n", "mod.py", "direct_dedupe_error"),
            ("aliased-dedupe-flag", "import cli_hygiene as ch\nch.dedupe_and_bound_errors_with_flag([])\n", "mod.py", "direct_dedupe_error"),
            ("from-dedupe-alias", "from cli_hygiene import dedupe_and_bound_errors as d\nd([])\n", "mod.py", "direct_dedupe_error"),
            ("from-dedupe-flag", "from cli_hygiene import dedupe_and_bound_errors_with_flag\ndedupe_and_bound_errors_with_flag([])\n", "mod.py", "direct_dedupe_error"),
            ("var-alias-dedupe", "import cli_hygiene as ch\nfn = ch.dedupe_and_bound_errors\nfn([])\n", "mod.py", "direct_dedupe_error"),
            ("getattr-dedupe", 'import cli_hygiene as ch\nfn = getattr(ch, "dedupe_and_bound_errors_with_flag")\n', "mod.py", "direct_dedupe_error"),
            ("rel-import-dedupe", "from . import cli_hygiene\ncli_hygiene.dedupe_and_bound_errors([])\n", "mod.py", "direct_dedupe_error"),
            (
                "oracle-dedupe-now-forbidden",
                "import cli_hygiene\ncli_hygiene.dedupe_and_bound_errors_with_flag([])\n",
                "explorer_bundle_oracle.py",
                "direct_dedupe_error",
            ),
        ]
        for label, src, rel, exp_kind in bad_cli_cases:
            with self.subTest(bad_cli=label):
                hits = ria.audit_cli_hygiene_ast_source(src, rel)
                self.assertEqual(len(hits), 1, f"{label}: {hits!r}")
                self.assertEqual(hits[0]["kind"], exp_kind)
                self.assertEqual(hits[0]["file"], rel)

        ok_cli_cases = [
            (
                "redacting-parser-and-annotation",
                "import argparse\nimport cli_hygiene\n"
                "def build() -> argparse.ArgumentParser:\n"
                "    return cli_hygiene.RedactingArgumentParser()\n",
                "mod.py",
            ),
            (
                "from-ap-annotation-only",
                "from argparse import ArgumentParser\n"
                "def helper(p: ArgumentParser) -> ArgumentParser:\n"
                "    return p\n",
                "mod.py",
            ),
            (
                "finalize-redacted-errors",
                "import cli_hygiene\ncli_hygiene.finalize_redacted_errors(['e'])\n",
                "mod.py",
            ),
            (
                "shadowed-param",
                "from argparse import ArgumentParser\n"
                "def f(ArgumentParser):\n"
                "    return ArgumentParser()\n",
                "mod.py",
            ),
            (
                "cli-hygiene-subclass-and-dedupe-exempt",
                "import argparse\n"
                "class RedactingArgumentParser(argparse.ArgumentParser):\n"
                "    pass\n"
                "def finalize():\n"
                "    return dedupe_and_bound_errors_with_flag([])\n"
                "from cli_hygiene import dedupe_and_bound_errors_with_flag\n",
                "cli_hygiene.py",
            ),
        ]
        for label, src, rel in ok_cli_cases:
            with self.subTest(ok_cli=label):
                self.assertEqual(ria.audit_cli_hygiene_ast_source(src, rel), [])

        import repo_ast_ratchets as rar

        self.assertEqual(rar._DEDUPE_ERROR_EXEMPT_FILES, frozenset({"cli_hygiene.py"}))
        oracle_src = (ROOT / "explorer_bundle_oracle.py").read_text(encoding="utf-8")
        self.assertEqual(
            ria.audit_cli_hygiene_ast_source(oracle_src, "explorer_bundle_oracle.py"),
            [],
        )

        # 4. Repo-level isolation: verify tests/ is scanned by node-eval ratchet while exempt
        #    from CLI hygiene ratchet, and unpinned modules trigger evaluate() hygiene_and_privacy=fail.
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            repo = _copy_repo_for_isolation(base)

            # Inject node -e inside tests/, raw ArgumentParser + direct dedupe in unpinned runtime module,
            # and raw ArgumentParser + direct dedupe inside tests/ (exempt from CLI hygiene ratchet).
            bad_test = repo / "tests" / "test_bad_node_eval_tmp.py"
            bad_test.write_text(
                "import subprocess\nsubprocess.run(['node', '-e', '1'])\n",
                encoding="utf-8",
            )
            bad_mod = repo / "unpinned_bad_cli_tmp.py"
            bad_mod.write_text(
                "import argparse as ap\n"
                "from cli_hygiene import dedupe_and_bound_errors_with_flag as dbf\n"
                "P = ap.ArgumentParser()\n"
                "E = dbf([])\n",
                encoding="utf-8",
            )
            ok_test = repo / "tests" / "test_ok_cli_usage_tmp.py"
            ok_test.write_text(
                "import argparse\n"
                "import cli_hygiene\n"
                "P = argparse.ArgumentParser()\n"
                "E = cli_hygiene.dedupe_and_bound_errors([])\n",
                encoding="utf-8",
            )
            rep_bad = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep_bad["valid"], False)
            self.assertEqual(rep_bad["checks"]["hygiene_and_privacy"], ria.CHECK_FAIL)
            self.assertEqual(rep_bad["summary"]["node_eval_violation_count"], 1)
            self.assertEqual(rep_bad["summary"]["raw_argparser_violation_count"], 1)
            self.assertEqual(rep_bad["summary"]["direct_dedupe_error_violation_count"], 1)
            self.assertEqual(rep_bad["summary"]["cli_hygiene_ast_violation_count"], 2)
            self.assertTrue(any("test_bad_node_eval_tmp.py" in e and "forbidden node -e/--eval" in e for e in rep_bad["errors"]))
            self.assertTrue(any("unpinned_bad_cli_tmp.py" in e for e in rep_bad["errors"]))
            self.assertFalse(any("test_ok_cli_usage_tmp.py" in e for e in rep_bad["errors"]))
            bad_test.unlink()
            bad_mod.unlink()

            # Removing the two bad injections leaves only tests/ CLI usage -> passes cleanly.
            rep_ok = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep_ok["valid"], True, rep_ok["errors"])
            self.assertEqual(rep_ok["summary"]["cli_hygiene_ast_violation_count"], 0)
            self.assertEqual(rep_ok["summary"]["node_eval_violation_count"], 0)

    def test_wave22_r1_ast_ratchet_control_flow_builtins_node_flags_and_fail_closed_io(self):
        # I-1: Control-flow scope isolation in _CliHygieneAstVisitor (If/Try/For/While).
        i1_cases = [
            (
                "try-except-rebind-dedupe",
                "try:\n    import cli_hygiene as ch\nexcept ImportError:\n    ch = None\n"
                "ch.dedupe_and_bound_errors([])\n",
                "direct_dedupe_error",
            ),
            (
                "if-false-rebind-argparse",
                "import argparse\nif False:\n    argparse = None\nargparse.ArgumentParser()\n",
                "raw_argparser",
            ),
            (
                "for-empty-rebind-argparse",
                "import argparse\nfor _ in ():\n    argparse = None\nargparse.ArgumentParser()\n",
                "raw_argparser",
            ),
            (
                "while-false-rebind-argparse",
                "import argparse\nwhile False:\n    argparse = None\nargparse.ArgumentParser()\n",
                "raw_argparser",
            ),
            (
                "for-loop-pass2-propagation",
                "import argparse\ncls = None\nfor _ in items:\n    if flag:\n        cls()\n"
                "    cls = argparse.ArgumentParser\n",
                "raw_argparser",
            ),
            (
                "while-loop-continue-preserves",
                "import cli_hygiene as ch\nfn = None\nwhile cond:\n    fn = ch.dedupe_and_bound_errors\n"
                "    if flag:\n        continue\n    fn = None\nfn([])\n",
                "direct_dedupe_error",
            ),
            (
                "try-finally-abrupt-preserves",
                "import argparse\ncls = None\ntry:\n    cls = argparse.ArgumentParser\n    risky()\n"
                "    cls = None\nfinally:\n    cls()\n",
                "raw_argparser",
            ),
        ]
        for label, src, exp_kind in i1_cases:
            with self.subTest(i1=label):
                hits = ria.audit_cli_hygiene_ast_source(src, "mod.py")
                self.assertEqual(len(hits), 1, f"{label}: {hits!r}")
                self.assertEqual(hits[0]["kind"], exp_kind)

        # I-2: Pre-import shadowing, global/nonlocal, comprehension walrus, compound exprs,
        #      keyword name=, aliased builtins, and starred bases/unpacking.
        i2_cases = [
            (
                "pre-import-shadow-deferred",
                "ap = None\ndef f():\n    return ap.ArgumentParser()\nimport argparse as ap\n",
                "raw_argparser",
            ),
            (
                "global-write-seen-module",
                'ap = None\ndef f():\n    global ap\n    ap = __import__("argparse")\nf()\n'
                "ap.ArgumentParser()\n",
                "raw_argparser",
            ),
            (
                "nonlocal-write-seen-outer",
                "import argparse\ndef outer():\n    cls = None\n    def inner():\n"
                "        nonlocal cls\n        cls = argparse.ArgumentParser\n"
                "    inner()\n    return cls()\n",
                "raw_argparser",
            ),
            (
                "comp-walrus-pep572",
                "import argparse\n[(AP := argparse.ArgumentParser) for _ in range(1)]\nAP()\n",
                "raw_argparser",
            ),
            (
                "ifexp-compound",
                "import argparse\np = (argparse.ArgumentParser if cond else Dummy)()\n",
                "raw_argparser",
            ),
            (
                "boolop-or-compound",
                "import argparse\np = (None or argparse.ArgumentParser)()\n",
                "raw_argparser",
            ),
            (
                "boolop-and-compound",
                "import argparse\np = (cond and argparse.ArgumentParser)()\n",
                "raw_argparser",
            ),
            (
                "namedexpr-compound",
                "import argparse\np = (ap := argparse).ArgumentParser()\n",
                "raw_argparser",
            ),
            (
                "import-module-kw-name",
                'import importlib\np = importlib.import_module(name="argparse").ArgumentParser()\n',
                "raw_argparser",
            ),
            (
                "dunder-import-kw-name",
                '__import__(name="cli_hygiene").dedupe_and_bound_errors([])\n',
                "direct_dedupe_error",
            ),
            (
                "builtins-alias-getattr",
                'import argparse\nimport builtins as b\ncls = b.getattr(argparse, "ArgumentParser")\n',
                "raw_argparser",
            ),
            (
                "from-builtins-getattr-alias",
                'import argparse\nfrom builtins import getattr as g\ncls = g(argparse, "ArgumentParser")\n',
                "raw_argparser",
            ),
            (
                "var-alias-getattr",
                'import argparse\ng = getattr\ncls = g(argparse, "ArgumentParser")\n',
                "raw_argparser",
            ),
            (
                "from-builtins-type-alias",
                'import argparse\nfrom builtins import type as T\nSub = T("Sub", (argparse.ArgumentParser,), {})\n',
                "raw_argparser",
            ),
            (
                "from-builtins-import-alias",
                'from builtins import __import__ as imp\np = imp("argparse").ArgumentParser()\n',
                "raw_argparser",
            ),
            (
                "starred-class-bases-literal",
                "import argparse\nclass Sub(*(argparse.ArgumentParser,)):\n    pass\n",
                "raw_argparser",
            ),
            (
                "starred-class-bases-var",
                "import argparse\nbases = (argparse.ArgumentParser,)\nclass Sub(*bases):\n    pass\n",
                "raw_argparser",
            ),
            (
                "starred-type-bases-literal",
                'import argparse\nSub = type("Sub", (*(argparse.ArgumentParser,),), {})\n',
                "raw_argparser",
            ),
            (
                "starred-type-bases-var",
                'import argparse\nbases = (argparse.ArgumentParser,)\nSub = type("Sub", bases, {})\n',
                "raw_argparser",
            ),
            (
                "starred-assign-head",
                "import argparse\na, *rest = [argparse.ArgumentParser, 1]\na()\n",
                "raw_argparser",
            ),
            (
                "starred-assign-tail",
                "import argparse\n*head, last = [1, argparse.ArgumentParser]\nlast()\n",
                "raw_argparser",
            ),
        ]
        for label, src, exp_kind in i2_cases:
            with self.subTest(i2=label):
                hits = ria.audit_cli_hygiene_ast_source(src, "mod.py")
                self.assertEqual(len(hits), 1, f"{label}: {hits!r}")
                self.assertEqual(hits[0]["kind"], exp_kind)

        # Clean negatives for I-1/I-2 (unconditional shadowing of builtin/module).
        for label, src in (
            (
                "shadowed-getattr-param",
                'import argparse\ndef f(getattr):\n    return getattr(argparse, "ArgumentParser")\n',
            ),
            (
                "unconditional-overwrite",
                "import argparse\nargparse = Dummy()\nargparse()\n",
            ),
        ):
            with self.subTest(i2_ok=label):
                self.assertEqual(ria.audit_cli_hygiene_ast_source(src, "mod.py"), [])

        # I-3: Variable-bound node/shutil.which, -p/--print/-pe/-ep, builders, env/KEY=VAL,
        #      keyword args=, direct os.system/popen imports, f-strings, and branch safety.
        i3_bad_cases = [
            ("var-which-node", 'import shutil, subprocess\nnode = shutil.which("node")\nsubprocess.run([node, "-e", "1"])\n'),
            ("which-or-node", 'import shutil, subprocess\nnode = shutil.which("node") or "node"\nsubprocess.run([node, "-e", "1"])\n'),
            ("ifexp-which-node", 'import shutil, subprocess\nnode = custom if cond else shutil.which("node")\nsubprocess.run([node, "--print", "1"])\n'),
            ("cmd-append", 'cmd = ["node"]\ncmd.append("-e")\n'),
            ("cmd-extend", 'cmd = ["node"]\ncmd.extend(["-e", "1"])\n'),
            ("cmd-iadd", 'cmd = ["node"]\ncmd += ["-p", "1"]\n'),
            ("cmd-binop-add", 'cmd = ["node"]\nsubprocess.run(cmd + ["--print=1"])\n'),
            ("flag-p", 'subprocess.run(["node", "-p", "1"])\n'),
            ("flag-print", 'subprocess.run(["node", "--print", "1"])\n'),
            ("flag-print-eq", 'subprocess.run(["node", "--print=1"])\n'),
            ("flag-pe", 'subprocess.run(["node", "-pe", "1"])\n'),
            ("flag-ep", 'subprocess.run(["node", "-ep", "1"])\n'),
            ("kw-args-shell", 'subprocess.run(args="node -e 1", shell=True)\n'),
            ("from-os-system", 'from os import system\nsystem("node -e 1")\n'),
            ("from-os-popen-alias", 'from os import popen as p\np("node --print 1")\n'),
            ("fstring-shell", 'subprocess.run(f"node -e {code}", shell=True)\n'),
            ("fstring-node-var-shell", 'import shutil\nnode = shutil.which("node")\nsubprocess.run(f"{node} -p {code}", shell=True)\n'),
            ("shell-env-assign", 'subprocess.run("NODE_ENV=test node -e 1", shell=True)\n'),
            ("list-usr-bin-env", 'subprocess.run(["/usr/bin/env", "node", "-e", "1"])\n'),
            ("list-env-with-assign", 'subprocess.run(["env", "NODE_ENV=test", "node", "-p", "1"])\n'),
            ("branch-safe-node-var", 'import shutil, subprocess\nnode = shutil.which("node")\nif False:\n    node = "python3"\nsubprocess.run([node, "-e", "1"])\n'),
            ("env-prefix-builder", 'cmd = ["/usr/bin/env"]\ncmd.append("node")\ncmd.append("-e")\n'),
        ]
        for label, src in i3_bad_cases:
            with self.subTest(i3_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        i3_ok_cases = [
            ("append-after-double-dash", 'cmd = ["node", "--"]\ncmd.append("-e")\n'),
            ("env-node-check", 'subprocess.run(["/usr/bin/env", "node", "--check"])\n'),
            ("shell-env-node-check", 'subprocess.run("NODE_ENV=test node --check", shell=True)\n'),
            ("env-node-script", 'subprocess.run(["env", "NODE_ENV=test", "node", str(path)])\n'),
        ]
        for label, src in i3_ok_cases:
            with self.subTest(i3_ok=label):
                self.assertEqual(ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py"), [])

        # M-2: Standalone audit_no_node_eval_calls(root) & audit_cli_hygiene_ast(root) fail closed
        #      on symlinked/non-UTF-8/SyntaxError .py files, while evaluate() avoids duplicate counts.
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            mini = base / "mini"
            mini.mkdir()
            (mini / "repo_integrity_audit.py").write_text("# marker\n", encoding="utf-8")

            # SyntaxError .py file
            syn_f = mini / "bad_syntax.py"
            syn_f.write_text("def broken(:\n", encoding="utf-8")
            # Non-UTF-8 .py file
            utf_f = mini / "bad_utf8.py"
            utf_f.write_bytes(b"\xff\xfe\x00\n")
            # Symlinked .py file
            outside_py = base / "outside.py"
            outside_py.write_text("x = 1\n", encoding="utf-8")
            sym_f = mini / "sym_mod.py"
            os.symlink(outside_py, sym_f)
            # Symlinked directory
            outside_dir = base / "outside_dir"
            outside_dir.mkdir()
            sym_d = mini / "sym_dir"
            os.symlink(outside_dir, sym_d)

            node_hits = ria.audit_no_node_eval_calls(mini)
            cli_hits = ria.audit_cli_hygiene_ast(mini)
            for name, hits in (("node", node_hits), ("cli", cli_hits)):
                by_file = {h["file"]: h["kind"] for h in hits}
                self.assertEqual(by_file.get("bad_syntax.py"), "syntax_error", f"{name}: {hits!r}")
                self.assertEqual(by_file.get("bad_utf8.py"), "decode_error", f"{name}: {hits!r}")
                self.assertEqual(by_file.get("sym_mod.py"), "unsafe_io", f"{name}: {hits!r}")
                self.assertEqual(by_file.get("sym_dir"), "unsafe_io", f"{name}: {hits!r}")

            # Confirm evaluate() keeps _audit_*_from_cache deduplicated on SyntaxError.
            iso = _copy_repo_for_isolation(base)
            (iso / "syntax_err_tmp.py").write_text("def broken(:\n", encoding="utf-8")
            rep_syn = ria.evaluate(iso, run_cli_gates=False)
            self.assertIs(rep_syn["valid"], False)
            self.assertEqual(rep_syn["checks"]["python39_ast_portability"], ria.CHECK_FAIL)
            self.assertEqual(rep_syn["summary"]["node_eval_violation_count"], 0)
            self.assertEqual(rep_syn["summary"]["cli_hygiene_ast_violation_count"], 0)

    def test_ast_ratchet_standalone_fail_closed_io(self):
        # I-R2-1: Standalone audit_no_node_eval_calls & audit_cli_hygiene_ast report
        #         unreadable directories and lstat failures (not dropped by .endswith('.py')).
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            mini = base / "mini"
            mini.mkdir()
            (mini / "repo_integrity_audit.py").write_text("# marker\n", encoding="utf-8")
            sub_unreadable = mini / "locked_dir"
            sub_unreadable.mkdir()
            (sub_unreadable / "hidden.py").write_text("x = 1\n", encoding="utf-8")
            lstat_target = mini / "unstat_entry.py"
            lstat_target.write_text("y = 2\n", encoding="utf-8")

            orig_scandir = os.scandir
            orig_lstat = os.lstat

            def mock_scandir(path):
                if Path(path).resolve() == sub_unreadable.resolve():
                    raise PermissionError("simulated unreadable dir")
                return orig_scandir(path)

            def mock_lstat(path, *args, **kwargs):
                if Path(path).name == "unstat_entry.py":
                    raise PermissionError("simulated lstat failure")
                return orig_lstat(path, *args, **kwargs)

            with mock.patch("repo_integrity_audit.os.scandir", side_effect=mock_scandir), mock.patch(
                "repo_integrity_audit.os.lstat", side_effect=mock_lstat
            ):
                node_io_hits = ria.audit_no_node_eval_calls(mini)
                cli_io_hits = ria.audit_cli_hygiene_ast(mini)

            for name, hits in (("node", node_io_hits), ("cli", cli_io_hits)):
                by_file = {h["file"]: h for h in hits}
                self.assertIn("locked_dir", by_file, f"{name}: {hits!r}")
                self.assertEqual(by_file["locked_dir"]["kind"], "unsafe_io")
                self.assertIn("unreadable directory", by_file["locked_dir"]["message"])
                self.assertIn("unstat_entry.py", by_file, f"{name}: {hits!r}")
                self.assertEqual(by_file["unstat_entry.py"]["kind"], "unsafe_io")
                self.assertIn("lstat failed", by_file["unstat_entry.py"]["message"])

        # M-R3-2: Real colon-named directories/files with os.scandir/os.lstat permission errors
        #         preserve ': ' in path names via sentinel split (without mocking _walk_repo).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "repo_integrity_audit.py").write_text("# marker\n", encoding="utf-8")
            colon_dir = root / "a: b"
            colon_dir.mkdir()
            (colon_dir / "inside.py").write_text("x = 1\n", encoding="utf-8")
            colon_file = root / "c: d.py"
            colon_file.write_text("y = 2\n", encoding="utf-8")

            orig_scandir = os.scandir
            orig_lstat = os.lstat

            def mock_colon_scandir(path):
                if Path(path).resolve() == colon_dir.resolve():
                    raise PermissionError("Permission denied")
                return orig_scandir(path)

            def mock_colon_lstat(path, *args, **kwargs):
                if Path(path).name == "c: d.py":
                    raise PermissionError("Permission denied")
                return orig_lstat(path, *args, **kwargs)

            with mock.patch(
                "repo_integrity_audit.os.scandir", side_effect=mock_colon_scandir
            ), mock.patch("repo_integrity_audit.os.lstat", side_effect=mock_colon_lstat):
                ne_colon = ria.audit_no_node_eval_calls(root)
                ch_colon = ria.audit_cli_hygiene_ast(root)
            self.assertEqual([v["file"] for v in ne_colon], ["a: b", "c: d.py"], ne_colon)
            self.assertTrue(all(v["kind"] == "unsafe_io" for v in ne_colon), ne_colon)
            self.assertEqual([v["file"] for v in ch_colon], ["a: b", "c: d.py"], ch_colon)
            self.assertTrue(all(v["kind"] == "unsafe_io" for v in ch_colon), ch_colon)

        # Finding #12: All 4 standalone fail-closed I/O branches in _scan_repo_python_files:
        # (a) FIFO .py entry, (b) .py-suffixed directory, (c) StrictInputError from read_regular_file,
        # (d) tests/ symlink .py file flagged by audit_no_node_eval_calls while excluded from audit_cli_hygiene_ast.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mini = base / "mini"
            mini.mkdir()
            (mini / "repo_integrity_audit.py").write_text("# marker\n", encoding="utf-8")

            # (a) FIFO .py entry
            if hasattr(os, "mkfifo"):
                os.mkfifo(mini / "fifo_mod.py")
            # (b) .py-suffixed directory
            (mini / "bad.py").mkdir()
            (mini / "bad.py" / "nested.py").write_text("x = 1\n", encoding="utf-8")
            # (c) Oversized .py file triggering StrictInputError from read_regular_file
            with open(mini / "oversize.py", "wb") as fh:
                fh.truncate(ria.strict_inputs.MAX_PIN_BYTES + 1)
            # (d) Symlinked .py file inside tests/
            outside_py = base / "outside.py"
            outside_py.write_text("x = 1\n", encoding="utf-8")
            (mini / "tests").mkdir()
            os.symlink(outside_py, mini / "tests" / "test_sym.py")

            ne_hits = {h["file"]: h for h in ria.audit_no_node_eval_calls(mini)}
            ch_hits = {h["file"]: h for h in ria.audit_cli_hygiene_ast(mini)}

            for name, by_file in (("node", ne_hits), ("cli", ch_hits)):
                if hasattr(os, "mkfifo"):
                    self.assertIn("fifo_mod.py", by_file, f"{name}: {by_file!r}")
                    self.assertEqual(by_file["fifo_mod.py"]["kind"], "unsafe_io")
                    self.assertIn("non-regular Python entry", by_file["fifo_mod.py"]["message"])
                self.assertIn("bad.py", by_file, f"{name}: {by_file!r}")
                self.assertEqual(by_file["bad.py"]["kind"], "unsafe_io")
                self.assertIn("directory has .py suffix", by_file["bad.py"]["message"])
                self.assertIn("oversize.py", by_file, f"{name}: {by_file!r}")
                self.assertEqual(by_file["oversize.py"]["kind"], "unsafe_io")
                self.assertIn("limit", by_file["oversize.py"]["message"])

            self.assertIn("tests/test_sym.py", ne_hits)
            self.assertEqual(ne_hits["tests/test_sym.py"]["kind"], "unsafe_io")
            self.assertIn("symlinked Python file", ne_hits["tests/test_sym.py"]["message"])
            self.assertNotIn("tests/test_sym.py", ch_hits)

    def test_ast_ratchet_cli_hygiene_scoping_del_and_parser_class(self):
        # I-R2-4: Left-to-right evaluation order before tag inspection (walrus in Call).
        for label, src, exp_kind in (
            (
                "cli-walrus-func-boolop",
                "import argparse\np = ((ap := argparse) and ap.ArgumentParser)()\n",
                "raw_argparser",
            ),
            (
                "cli-walrus-type-arg0-to-arg1",
                "import argparse\nSub = type((b := (argparse.ArgumentParser,)), b, {})\n",
                "raw_argparser",
            ),
            (
                "cli-walrus-getattr-func",
                'import argparse\ncls = ((g := getattr) and g)(argparse, "ArgumentParser")\n',
                "raw_argparser",
            ),
        ):
            with self.subTest(i_r2_4_cli=label):
                hits = ria.audit_cli_hygiene_ast_source(src, "mod.py")
                self.assertEqual(len(hits), 1, f"{label}: {hits!r}")
                self.assertEqual(hits[0]["kind"], exp_kind)

        # M-R2-3: del getattr / del (getattr, type) restores builtins.
        del_src = 'import argparse\ngetattr = custom\ndel getattr\ncls = getattr(argparse, "ArgumentParser")\n'
        del_hits = ria.audit_cli_hygiene_ast_source(del_src, "mod.py")
        self.assertEqual(len(del_hits), 1, del_hits)
        self.assertEqual(del_hits[0]["kind"], "raw_argparser")

        del_tup_src = (
            "import argparse\n"
            "getattr = custom\n"
            "type = custom\n"
            "del (getattr, type)\n"
            'C = type("C", (argparse.ArgumentParser,), {})\n'
        )
        del_tup_hits = ria.audit_cli_hygiene_ast_source(del_tup_src, "mod.py")
        self.assertEqual(len(del_tup_hits), 1, del_tup_hits)
        self.assertEqual(del_tup_hits[0]["kind"], "raw_argparser")

        # I-R3-2: _unbind_target preserves live hazardous bindings in outer global/nonlocal scopes.
        for label, src in (
            (
                "global-del-preserves-live-argparse",
                "import argparse\ndef cleanup():\n    global argparse\n    del argparse\nargparse.ArgumentParser()\n",
            ),
            (
                "nonlocal-del-preserves-live-cls",
                "import argparse\ndef outer():\n    cls = argparse.ArgumentParser\n    def inner():\n        nonlocal cls\n        del cls\n    cls()\n",
            ),
            (
                "global-del-clears-empty-builtin-shadow",
                'import argparse\ngetattr = custom\ndef restore():\n    global getattr\n    del getattr\ngetattr(argparse, "ArgumentParser")\n',
            ),
        ):
            with self.subTest(i_r3_2=label):
                hits = ria.audit_cli_hygiene_ast_source(src, "mod.py")
                self.assertEqual(len(hits), 1, f"{label}: {hits}")
                self.assertEqual(hits[0]["kind"], "raw_argparser")

        # M-R4-2: nonlocal del getattr inside outer function does not restore builtin (no false positive).
        nonlocal_del_src = (
            "import argparse\n"
            "def outer():\n"
            "    getattr = custom\n"
            "    def inner():\n"
            "        nonlocal getattr\n"
            "        del getattr\n"
            '    getattr(argparse, "ArgumentParser")\n'
        )
        nonlocal_del_hits = ria.audit_cli_hygiene_ast_source(nonlocal_del_src, "mod.py")
        self.assertEqual(nonlocal_del_hits, [], nonlocal_del_hits)

        # M-R5-3: function-local del keeps local shadowing (0 FP); class-body del restores builtin.
        fn_local_del_src = (
            "import argparse\n"
            "def outer(cond):\n"
            "    getattr = custom\n"
            "    if cond:\n"
            "        del getattr\n"
            '    getattr(argparse, "ArgumentParser")\n'
        )
        self.assertEqual(ria.audit_cli_hygiene_ast_source(fn_local_del_src, "mod.py"), [])

        cls_del_src = (
            "import argparse\n"
            "class C:\n"
            "    getattr = custom\n"
            "    del getattr\n"
            '    x = getattr(argparse, "ArgumentParser")\n'
        )
        cls_del_hits = ria.audit_cli_hygiene_ast_source(cls_del_src, "mod.py")
        self.assertEqual(len(cls_del_hits), 1, cls_del_hits)
        self.assertEqual(cls_del_hits[0]["kind"], "raw_argparser")

        # Finding #19: add_subparsers(parser_class=argparse.ArgumentParser) and **kwargs unpacking
        # are forbidden across all unpinned non-test files (including cli_hygiene.py).
        for label, src, rel in (
            (
                "kw-parser-class-ap",
                "import argparse\nsub.add_subparsers(parser_class=argparse.ArgumentParser)\n",
                "mod.py",
            ),
            (
                "kw-dict-literal-parser-class-ap",
                'import argparse as ap\nsub.add_subparsers(**{"parser_class": ap.ArgumentParser})\n',
                "mod.py",
            ),
            (
                "kw-dict-call-parser-class-ap",
                "from argparse import ArgumentParser\nsub.add_subparsers(**dict(parser_class=ArgumentParser))\n",
                "mod.py",
            ),
            (
                "kw-builtins-dict-call-parser-class-ap",
                "import argparse\nimport builtins as b\nsub.add_subparsers(**b.dict(parser_class=argparse.ArgumentParser))\n",
                "mod.py",
            ),
            (
                "kw-parser-class-ap-in-cli-hygiene",
                "import argparse\nsub.add_subparsers(parser_class=argparse.ArgumentParser)\n",
                "cli_hygiene.py",
            ),
        ):
            with self.subTest(parser_class_bad=label):
                hits = ria.audit_cli_hygiene_ast_source(src, rel)
                self.assertEqual(len(hits), 1, f"{label}: {hits!r}")
                self.assertEqual(hits[0]["kind"], "raw_argparser")
                self.assertEqual(hits[0]["symbol"], "argparse.ArgumentParser")

        for label, src, rel in (
            (
                "kw-parser-class-redacting",
                "import cli_hygiene\nsub.add_subparsers(parser_class=cli_hygiene.RedactingArgumentParser)\n",
                "mod.py",
            ),
            (
                "kw-dict-literal-redacting",
                'import cli_hygiene\nsub.add_subparsers(**{"parser_class": cli_hygiene.RedactingArgumentParser})\n',
                "mod.py",
            ),
            (
                "kw-dict-call-redacting",
                "import cli_hygiene\nsub.add_subparsers(**dict(parser_class=cli_hygiene.RedactingArgumentParser))\n",
                "mod.py",
            ),
        ):
            with self.subTest(parser_class_ok=label):
                self.assertEqual(ria.audit_cli_hygiene_ast_source(src, rel), [])

    def test_ast_ratchet_control_flow_lambda_loop_stack_nul_and_summary(self):
        # M-R2-3: deferred star import of os, arg annotation visited, POSIX path normalization.
        star_os_src = 'def f():\n    system("node -e 1")\nfrom os import *\n'
        star_hits = ria.audit_no_node_eval_calls_source(star_os_src, "tests/test_sample.py")
        self.assertEqual(len(star_hits), 1, star_hits)

        annot_src = 'def f(x: ["node", "-e", "1"]):\n    return x\n'
        annot_hits = ria.audit_no_node_eval_calls_source(annot_src, "tests/test_sample.py")
        self.assertEqual(len(annot_hits), 1, annot_hits)

        for raw_rel in ("tests\\sub\\sample.py", "tests/./sub/sample.py"):
            norm_hits = ria.audit_no_node_eval_calls_source(
                'subprocess.run(["node", "-e", "1"])\n', raw_rel
            )
            self.assertEqual(len(norm_hits), 1, raw_rel)
            self.assertEqual(norm_hits[0]["file"], "tests/sub/sample.py", raw_rel)

        # Finding #2: visit_Lambda inside nested loops preserves outer loop break/continue stacks
        # across both NoNodeEvalVisitor and CliHygieneAstVisitor.
        lambda_nested_node_src = (
            "for _ in outer_items:\n"
            "    fn = lambda: None\n"
            "    for _ in inner_items:\n"
            '        flag = "-e"\n'
            "        fn2 = lambda y: y\n"
            "        if c1:\n"
            "            break\n"
            '        flag = "--check"\n'
            "    if c2:\n"
            "        continue\n"
            '    subprocess.run(["node", flag, "1"])\n'
        )
        lambda_node_hits = ria.audit_no_node_eval_calls_source(
            lambda_nested_node_src, "tests/test_sample.py"
        )
        self.assertEqual([h["line"] for h in lambda_node_hits], [11], lambda_node_hits)

        lambda_nested_cli_src = (
            "import argparse\n"
            "cls = None\n"
            "for _ in outer_items:\n"
            "    for _ in inner_items:\n"
            "        cls = argparse.ArgumentParser\n"
            "        fn = lambda x: x\n"
            "        if c1:\n"
            "            break\n"
            "        cls = None\n"
            "    if c2:\n"
            "        continue\n"
            "    cls()\n"
        )
        lambda_cli_hits = ria.audit_cli_hygiene_ast_source(lambda_nested_cli_src, "mod.py")
        self.assertEqual([h["line"] for h in lambda_cli_hits], [12], lambda_cli_hits)

        # Finding #7: NUL-byte Python source handled cleanly across all 4 audit_*_source() functions
        # (Python 3.9/3.10 ast.parse raises ValueError instead of SyntaxError).
        for nul_src in ("x = '\x00'\n", "\x00"):
            with self.subTest(nul_src=repr(nul_src)):
                py39_hits = ria.audit_python39_ast_source(nul_src, "nul.py")
                self.assertEqual(len(py39_hits), 1, py39_hits)
                self.assertIn("Python 3.9 syntax error", py39_hits[0])

                self.assertEqual(
                    ria.audit_cross_module_private_imports_source(
                        nul_src, "nul.py", frozenset({"cli_hygiene"})
                    ),
                    [],
                )

                self.assertEqual(
                    ria.audit_no_node_eval_calls_source(
                        nul_src, "nul.py", report_syntax_error=False
                    ),
                    [],
                )
                ne_err = ria.audit_no_node_eval_calls_source(
                    nul_src, "nul.py", report_syntax_error=True
                )
                self.assertEqual(len(ne_err), 1, ne_err)
                self.assertEqual(ne_err[0]["kind"], "syntax_error")

                self.assertEqual(
                    ria.audit_cli_hygiene_ast_source(
                        nul_src, "nul.py", report_syntax_error=False
                    ),
                    [],
                )
                ch_err = ria.audit_cli_hygiene_ast_source(
                    nul_src, "nul.py", report_syntax_error=True
                )
                self.assertEqual(len(ch_err), 1, ch_err)
                self.assertEqual(ch_err[0]["kind"], "syntax_error")
                self.assertEqual(ch_err[0]["symbol"], "")

        # Finding #21: _emit_human_summary() prints node_eval=, cli_hygiene=, and errors_truncated notice.
        base_summary = {
            "immutable_verified_count": 82,
            "immutable_file_count": 82,
            "frozen_verified_count": 83,
            "frozen_file_count": 83,
            "discovered_json_count": 65,
            "registered_json_count": 65,
            "python_file_count": 79,
            "python39_ast_violation_count": 0,
            "cross_module_private_import_count": 0,
            "node_eval_violation_count": 0,
            "cli_hygiene_ast_violation_count": 0,
            "hygiene_violation_count": 0,
            "cli_gates_passed": 20,
            "cli_gate_count": 20,
        }
        ok_rep = {
            "valid": True,
            "unsafe_io": False,
            "scope": "static",
            "summary": dict(base_summary),
            "error_count": 0,
            "errors_truncated": False,
            "errors": [],
        }
        out_ok, err_ok = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_ok), contextlib.redirect_stderr(err_ok):
            ria._emit_human_summary(ok_rep)
        self.assertIn("node_eval=0", out_ok.getvalue())
        self.assertIn("cli_hygiene=0", out_ok.getvalue())
        self.assertEqual(err_ok.getvalue(), "")

        fail_summary = dict(base_summary)
        fail_summary["node_eval_violation_count"] = 2
        fail_summary["cli_hygiene_ast_violation_count"] = 3
        fail_summary["hygiene_violation_count"] = 5
        fail_rep = {
            "valid": False,
            "unsafe_io": False,
            "scope": "full",
            "summary": fail_summary,
            "error_count": 64,
            "errors_truncated": True,
            "errors": ["sample error 1"],
        }
        out_fail, err_fail = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_fail), contextlib.redirect_stderr(err_fail):
            ria._emit_human_summary(fail_rep)
        self.assertEqual(out_fail.getvalue(), "")
        self.assertIn("node_eval=2", err_fail.getvalue())
        self.assertIn("cli_hygiene=3", err_fail.getvalue())
        self.assertIn("- sample error 1", err_fail.getvalue())
        self.assertIn("errors truncated to first 64 entries", err_fail.getvalue())

    def test_ast_ratchet_node_eval_sequences_shell_and_enclosing_mutations(self):
        # I-R2-2: Pass 2 of 2-pass for/while loops re-evaluates list '+' concatenation.
        for label, src in (
            (
                "for-pass2-binop-concat",
                'flag = "--check"\nfor _ in items:\n    cmd = ["node"] + [flag, "1"]\n    flag = "-e"\n',
            ),
            (
                "while-pass2-binop-concat",
                'flag = "--check"\nwhile cond:\n    cmd = (["node"] + [flag]) + ["1"]\n    flag = "-p"\n',
            ),
        ):
            with self.subTest(i_r2_2=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected Pass-2 violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R2-4: Left-to-right evaluation order before tag inspection (walrus in List/Tuple/Call).
        for label, src in (
            (
                "node-walrus-in-list",
                'subprocess.run([(n := "node") and n, "-e", "1"])\n',
            ),
            (
                "node-walrus-in-tuple",
                'subprocess.run(((n := "node") and n, "--eval", "1"))\n',
            ),
            (
                "node-walrus-in-kw-args-shell",
                'subprocess.run(args=(c := "node -e 1") and c, shell=True)\n',
            ),
        ):
            with self.subTest(i_r2_4_node=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # M-R2-1: Deeply nested starred sequences stay bounded without RecursionError.
        deep_nested = "[*" * 25 + '["node", "-e", "1"]' + "]" * 25 + "\n"
        self.assertIsInstance(
            ria.audit_no_node_eval_calls_source(deep_nested, "tests/test_sample.py"), list
        )

        # M-R2-2: '--' stripping across += / extend / +, cmd_env_prefix preservation, and env -S.
        for label, src in (
            ("iadd-double-dash-then-flag", 'cmd = ["node"]\ncmd += ["--"]\ncmd += ["-e"]\n'),
            ("extend-double-dash-then-flag", 'cmd = ["node"]\ncmd.extend(["--"])\ncmd.extend(["-e"])\n'),
            ("binop-double-dash-then-flag", 'cmd = ["node"] + ["--"]\ncmd += ["-e"]\n'),
        ):
            with self.subTest(m_r2_2_ok=label):
                self.assertEqual(
                    ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py"), []
                )
        for label, src in (
            ("env-split-string-shell", 'subprocess.run("env -S \'node -e 1\'", shell=True)\n'),
            ("env-split-string-list", 'subprocess.run(["env", "-S", "node -e 1"])\n'),
            ("env-prefix-concat-preserved", 'cmd = ["/usr/bin/env"] + ["NODE_ENV=test"]\ncmd.append("node")\ncmd.append("-e")\n'),
            ("flag-before-double-dash-still-caught", 'cmd = ["node"]\ncmd += ["-e", "--"]\n'),
        ):
            with self.subTest(m_r2_2_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R3-1: Eval flags checked before '--' in _classify_seq_items.
        for label, src in (
            ("starred-eval-before-dd", 'rest = ["-e", "--"]\nsubprocess.run(["node", *rest])\n'),
            ("concat-starred-eval-before-dd", 'rest = ["-e", "--"]\nargs = [*rest, "1"]\nsubprocess.run(["node"] + args)\n'),
            ("branch-merged-eval-or-dd", 'flag = "-e" if cond else "--"\nsubprocess.run(["node", flag, "1"])\n'),
            ("branch-merged-dd-or-script", 'sep = "--" if cond else "safe.js"\nsubprocess.run(["node", sep, "-e", "1"])\n'),
            ("append-branch-merged-dd-or-script", 'cmd = ["node"]\ncmd.append("--" if cond else "safe.js")\ncmd.append("-e")\n'),
        ):
            with self.subTest(i_r3_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("starred-dd-before-eval-safe", 'rest = ["--", "-e"]\nsubprocess.run(["node", *rest])\n'),
        ):
            with self.subTest(i_r3_1_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # M-R3-1: Store/Del tuple/list unpacking targets do not trigger false positives.
        for label, src in (
            ("tuple-unpack-store", 'exe = "node"\nflag = "-e"\nexe, flag = "python3", "--version"\n'),
            ("list-unpack-store", 'exe = "node"\nflag = "-e"\n[exe, flag] = ["python3", "--version"]\n'),
            ("for-target-unpack", 'exe = "node"\nflag = "-e"\nfor exe, flag in pairs:\n    pass\n'),
        ):
            with self.subTest(m_r3_1_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # M-R3-2: env -S edge cases caught while bare list strings remain safe.
        for label, src in (
            ("env-s-env-assign-shell", 'subprocess.run(["env", "-S", "FOO=1 node -e 1"])\n'),
            ("env-s-append-shell", 'cmd = ["env", "-S"]\ncmd.append("node -e 1")\n'),
            ("env-s-append-env-assign-shell", 'cmd = ["env", "-S"]\ncmd.append("FOO=1 node -e 1")\n'),
            ("env-s-extend-shell", 'cmd = ["env", "-S"]\ncmd.extend(["node -e 1"])\n'),
            ("env-s-iadd-shell", 'cmd = ["env", "-S"]\ncmd += ["node -e 1"]\n'),
            ("env-s-add-shell", 'cmd = ["env", "-S"]\nsubprocess.run(cmd + ["node -e 1"])\n'),
        ):
            with self.subTest(m_r3_2_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("bare-list-with-shell-str", 'samples = ["FOO=1 node -e 1"]\n'),
            ("bare-env-assign-and-shell-str", 'samples = ["FOO=1", "node -e 1"]\n'),
        ):
            with self.subTest(m_r3_2_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R4-1: Lattice join for must-properties _MUST_DD_TAGS (double_dash / cmd_has_double_dash).
        for label, src in (
            ("dd-or-param", 'def f(x):\n    sep = "--" if cond else x\n    subprocess.run(["node", sep, "-e", "1"])\n'),
            ("dd-or-unknown-var", 'sep = "--" if cond else unknown_var\nsubprocess.run(["node", sep, "-e", "1"])\n'),
            ("dd-or-long-str", f'long_s = "{"a" * 300}"\nsep = "--" if cond else long_s\nsubprocess.run(["node", sep, "-e", "1"])\n'),
            ("dd-list-or-empty", 'rest = ["--"] if cond else []\nsubprocess.run(["node", *rest, "-e", "1"])\n'),
            ("dd-list-or-flag", 'rest = ["--"] if cond else ["--experimental-vm-modules"]\nsubprocess.run(["node", *rest, "-e", "1"])\n'),
            ("boolop-or-dd", 'def f(x):\n    sep = x or "--"\n    subprocess.run(["node", sep, "-e", "1"])\n'),
            ("boolop-and-dd", 'sep = cond and "--"\nsubprocess.run(["node", sep, "-e", "1"])\n'),
            ("fstring-wraps-maybe-dd", 'def f(x):\n    sep = "--" if cond else x\n    y = f"{sep}"\n    subprocess.run(["node", y, "-e", "1"])\n'),
            ("outer-global-never-injects-dd", 'def inner():\n    global sep\n    sep = "--"\nsubprocess.run(["node", sep, "-e", "1"])\n'),
            ("outer-global-write-clears-dd", 'sep = "--"\ndef mutate():\n    global sep\n    sep = "safe.js"\nmutate()\nsubprocess.run(["node", sep, "-e", "1"])\n'),
            ("single-branch-append-dd", 'cmd = ["node"]\nif cond:\n    cmd.append("--")\ncmd.append("-e")\n'),
        ):
            with self.subTest(i_r4_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("both-branches-must-dd", 'if cond:\n    sep = "--"\nelse:\n    sep = "--"\nsubprocess.run(["node", sep, "-e", "1"])\n'),
            ("both-branches-append-dd", 'cmd = ["node"]\nif cond:\n    cmd.append("--")\nelse:\n    cmd.append("--")\ncmd.append("-e")\n'),
        ):
            with self.subTest(i_r4_1_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R4-2: Starred cmd_env_prefix/cmd_env_exe prefixes and branch-merged node_exe.
        for label, src in (
            ("starred-env-s-shell", 'prefix = ["env", "-S"]\nsubprocess.run([*prefix, "node -e 1"])\n'),
            ("starred-env-s-node-args", 'prefix = ["env", "-S"]\nsubprocess.run([*prefix, "node", "-e", "1"])\n'),
            ("starred-env-assign-node", 'prefix = ["NODE_ENV=test"]\nsubprocess.run([*prefix, "node", "-e", "1"])\n'),
            ("starred-env-and-assign", 'p1 = ["env"]\np2 = ["FOO=1"]\nsubprocess.run([*p1, *p2, "node", "-e", "1"])\n'),
            ("branch-node-or-env", 'exe = "node" if cond else "env"\nsubprocess.run([exe, "-e", "1"])\n'),
            ("branch-node-or-assign", 'exe = "node" if cond else "FOO=1"\nsubprocess.run([exe, "-e", "1"])\n'),
            ("branch-node-or-env-opt-i", 'exe = "node" if cond else "-i"\nsubprocess.run(["env", exe, "-e", "1"])\n'),
            ("branch-node-or-env-opt-u", 'exe = "node" if cond else "-u"\nsubprocess.run(["env", exe, "-e", "1"])\n'),
            ("branch-node-or-dd", 'exe = "node" if cond else "--"\nsubprocess.run(["env", exe, "-e", "1"])\n'),
        ):
            with self.subTest(i_r4_2_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # M-R4-1: Clear sticky cmd_env_exe/cmd_env_prefix on transition & preserve across ["env"] + ["-S"].
        for label, src in (
            (
                "env-node-dd-then-shell-str-safe",
                'cmd = ["/usr/bin/env"]\ncmd.append("node")\ncmd.append("--")\ncmd.append("node -e 1")\n',
            ),
            (
                "env-python3-c-with-shell-str-safe",
                'cmd = ["/usr/bin/env"]\ncmd.append("python3")\ncmd.append("-c")\ncmd.append("x = \'a; node -e 1\'")\n',
            ),
            (
                "env-extend-python3-safe",
                'cmd = ["/usr/bin/env"]\ncmd.extend(["python3", "-c"])\ncmd.append("x = \'a; node -e 1\'")\n',
            ),
            (
                "env-iadd-node-dd-safe",
                'cmd = ["/usr/bin/env"]\ncmd += ["node"]\ncmd += ["--"]\ncmd += ["node -e 1"]\n',
            ),
        ):
            with self.subTest(m_r4_1_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        for label, src in (
            ("env-plus-s-literal-append", 'cmd = ["env"] + ["-S"]\ncmd.append("node -e 1")\n'),
            ("env-plus-s-vars-append", 'e = ["env"]\ns = ["-S"]\ncmd = e + s\ncmd.append("node -e 1")\n'),
            ("env-iadd-s-iadd-shell", 'cmd = ["env"]\ncmd += ["-S"]\ncmd += ["node -e 1"]\n'),
            ("env-extend-s-append-shell", 'cmd = ["env"]\ncmd.extend(["-S"])\ncmd.append("node -e 1")\n'),
        ):
            with self.subTest(m_r4_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R5-1: O(N) state worklist in _classify_seq_items + non-exclusive append/extend/+=.
        for label, src in (
            ("dual-node-or-env-with-s", 'exe = "node" if cond else "env"\nsubprocess.run([exe, "-S", "node -e 1"])\n'),
            ("dual-starred-node-or-env-s-shell", 'prefix = ["node"] if cond else ["env", "-S"]\nsubprocess.run([*prefix, "node -e 1"])\n'),
            ("dual-starred-node-or-env-s-flag", 'prefix = ["node"] if cond else ["env", "-S"]\nsubprocess.run([*prefix, "-e", "1"])\n'),
            ("dual-node-or-s-under-env", 'x = "node" if cond else "-S"\nsubprocess.run(["env", x, "node -e 1"])\n'),
            ("dual-u-or-i-direct-node", 'flag = "-u" if cond else "-i"\nsubprocess.run(["env", flag, "node", "-e", "1"])\n'),
            ("dual-u-or-i-with-arg-node", 'flag = "-u" if cond else "-i"\nsubprocess.run(["env", flag, "HOME", "node", "-e", "1"])\n'),
            ("starred-dd-under-env", 'dd = ["--"]\nsubprocess.run(["env", *dd, "node", "-e", "1"])\n'),
            ("dual-cmd-append-dd-keeps-env", 'cmd = ["node"] if cond else ["env", "-S"]\ncmd.append("--")\ncmd.append("node")\ncmd.append("-e")\n'),
            ("dual-cmd-extend-dd-keeps-env", 'cmd = ["node"] if cond else ["env", "-S"]\ncmd.extend(["--"])\ncmd.append("node")\ncmd.append("-e")\n'),
            ("append-node-or-env-non-exclusive", 'cmd = ["env"]\ncmd.append("node" if cond else "env")\ncmd.append("node -e 1")\n'),
            ("iadd-node-or-env-s-non-exclusive", 'cmd = ["env"]\ncmd += (["node"] if cond else ["env", "-S"])\ncmd.append("node -e 1")\n'),
        ):
            with self.subTest(i_r5_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R5-2: cmd_empty, cmd_env_dd, cmd_env_expect_arg, (-u|-C, arg) pairing.
        for label, src in (
            ("empty-var-extend", 'empty = []\ncmd = ["env", "-S"]\ncmd.extend(empty)\ncmd.append("node -e 1")\n'),
            ("empty-var-iadd", 'empty = []\ncmd = ["env", "-S"]\ncmd += empty\ncmd.append("node -e 1")\n'),
            ("empty-var-binop-add", 'empty = []\ncmd = ["env", "-S"] + empty\ncmd.append("node -e 1")\n'),
            ("env-append-u-home-node-e", 'cmd = ["env"]\ncmd.append("-u")\ncmd.append("HOME")\ncmd.append("node")\ncmd.append("-e")\n'),
            ("env-u-list-append-home-node-e", 'cmd = ["env", "-u"]\ncmd.append("HOME")\ncmd.append("node")\ncmd.append("-e")\n'),
            ("env-extend-u-foo-pair", 'cmd = ["env"]\ncmd.extend(["-u", "FOO"])\ncmd.append("node")\ncmd.append("-e")\n'),
            ("env-iadd-dd", 'cmd = ["env"]\ncmd += ["--"]\ncmd.append("node")\ncmd.append("-e")\n'),
            ("env-append-maybe-dd", 'def f(x):\n    cmd = ["env"]\n    cmd.append("--" if cond else x)\n    cmd.append("node")\n    cmd.append("-e")\n'),
            ("env-plus-u-plus-arg-vars", 'e = ["env"]\nu = ["-u"]\na = ["HOME"]\nc = e + u + a\nc.append("node")\nc.append("-e")\n'),
        ):
            with self.subTest(i_r5_2_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("env-extend-node-dd-safe", 'cmd = ["/usr/bin/env"]\ncmd.extend(["node", "--"])\ncmd.append("node -e 1")\n'),
            ("env-extend-python3-dd-safe", 'cmd = ["/usr/bin/env"]\ncmd.extend(["python3", "--"])\ncmd.append("node -e 1")\n'),
            ("env-extend-dd-python3-safe", 'cmd = ["/usr/bin/env"]\ncmd.extend(["--", "python3"])\ncmd.append("node -e 1")\n'),
            ("env-add-node-dd-safe", 'cmd = ["/usr/bin/env"] + ["node", "--"]\ncmd.append("node -e 1")\n'),
        ):
            with self.subTest(i_r5_2_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R5-3: Deferred lookup strips _MUST_DD_TAGS; outer-scope masking; AugAssign += / *=.
        for label, src in (
            ("deferred-fn-lookup-strips-dd", 'sep = "--"\ndef f():\n    subprocess.run(["node", sep, "-e", "1"])\nsep = "safe.js"\nf()\n'),
            ("deferred-nested-fn-strips-dd", 'def outer():\n    sep = "--"\n    def inner():\n        subprocess.run(["node", sep, "-e", "1"])\n    sep = "safe.js"\n    inner()\n'),
            ("deferred-genexp-strips-dd", 'sep = "--"\ng = (["node", sep, "-e", "1"] for _ in range(1))\nsep = "safe.js"\n'),
            ("deferred-lambda-strips-dd", 'sep = "--"\nfn = lambda: subprocess.run(["node", sep, "-e", "1"])\nsep = "safe.js"\n'),
            ("class-branch-masks-outer-must-dd", 'rest = ["a", "--"]\nclass C:\n    if cond:\n        rest = unknown_var\n    cmd = ["node", *rest, "-e", "1"]\n'),
            ("class-comp-walrus-masks-outer-dd", 'sep = "--"\nclass C:\n    _ = [(sep := unknown_var) for _ in items]\n    cmd = ["node", sep, "-e", "1"]\n'),
            ("augassign-str-add-clears-dd", 'sep = "--"\nsep += "x"\nsubprocess.run(["node", sep, "-e", "1"])\n'),
            ("augassign-list-mult-zero-clears-dd", 'rest = ["--"]\nrest *= 0\nsubprocess.run(["node", *rest, "-e", "1"])\n'),
            ("augassign-str-mult-two-clears-dd", 'sep = "--"\nsep *= 2\nsubprocess.run(["node", sep, "-e", "1"])\n'),
            ("augassign-str-builds-shell-eval", 'cmd = "node"\ncmd += " -e 1"\nos.system(cmd)\n'),
        ):
            with self.subTest(i_r5_3_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("augassign-str-add-empty-keeps-dd", 'sep = "--"\nsep += ""\nsubprocess.run(["node", sep, "-e", "1"])\n'),
        ):
            with self.subTest(i_r5_3_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # Finding #11: shell=True sequence calls flag head-position node -e only (0 FP on non-head).
        for label, src in (
            ("shell-true-list-head", 'subprocess.run(["node -e 1"], shell=True)\n'),
            ("shell-true-var-seq-head", 'cmd = ["node -e 1"]\nsubprocess.run(cmd, shell=True)\n'),
            ("shell-true-kw-args-seq-head", 'subprocess.run(args=["node -e 1"], shell=True)\n'),
            ("shell-true-starred-head", 'prefix = ["node -e 1"]\nsubprocess.run([*prefix, "extra"], shell=True)\n'),
        ):
            with self.subTest(shell_seq_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("shell-true-echo-then-node-safe", 'subprocess.run(["echo ok", "node -e 1"], shell=True)\n'),
            ("shell-true-env-assign-then-node-safe", 'subprocess.run(["FOO=1", "node -e 1"], shell=True)\n'),
            ("shell-true-var-seq-echo-then-node-safe", 'cmd = ["echo ok", "node -e 1"]\nsubprocess.run(cmd, shell=True)\n'),
        ):
            with self.subTest(shell_seq_safe=label):
                self.assertEqual(ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py"), [])

        # Finding #20: Enclosing-scope .append() / .extend() without global/nonlocal (incl. inside for loops).
        for label, src in (
            ("enclosing-append-no-global", 'cmd = ["node"]\ndef f():\n    cmd.append("-e")\n'),
            ("enclosing-extend-no-global", 'cmd = ["node"]\ndef f():\n    cmd.extend(["-e", "1"])\n'),
            (
                "enclosing-closure-append-no-nonlocal",
                'def outer():\n    cmd = ["node"]\n    def inner():\n        cmd.append("-e")\n    inner()\n    subprocess.run([*cmd, "1"])\n',
            ),
            (
                "enclosing-for-loop-append-triggers-pass2",
                'cmd = ["env"]\ndef f(items):\n    for _ in items:\n        if cond:\n            subprocess.run([*cmd, "-e", "1"])\n        cmd.append("node")\n',
            ),
            (
                "enclosing-for-loop-extend-triggers-pass2",
                'cmd = ["env"]\ndef f(items):\n    for _ in items:\n        if cond:\n            subprocess.run([*cmd, "-e", "1"])\n        cmd.extend(["node"])\n',
            ),
        ):
            with self.subTest(enclosing_mut_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R6-1: Stale sequence-shape tags cleared on .append() / .extend() / += / *=.
        for label, src in (
            (
                "stale-empty-append-python3",
                'extra = []\nextra.append("python3")\ncmd = ["/usr/bin/env"]\ncmd.extend(extra)\ncmd.append("node -e 1")\n',
            ),
            (
                "stale-empty-extend-python3",
                'extra = []\nextra.extend(["python3", "-c"])\ncmd = ["/usr/bin/env"]\ncmd.extend(extra)\ncmd.append("node -e 1")\n',
            ),
            (
                "stale-empty-starred-python3",
                'extra = []\nextra.append("python3")\nsubprocess.run(["/usr/bin/env", *extra, "node -e 1"])\n',
            ),
            (
                "stale-env-dd-append-python3",
                'tail = ["--"]\ntail.append("python3")\ncmd = ["/usr/bin/env"]\ncmd.extend(tail)\ncmd.append("node -e 1")\n',
            ),
            (
                "stale-env-opts-append-python3",
                'opts = ["-i"]\nopts.append("python3")\ncmd = ["/usr/bin/env"]\ncmd.extend(opts)\ncmd.append("node -e 1")\n',
            ),
            (
                "stale-single-arg-append-script",
                'a = ["python3"]\na.append("script.py")\ncmd = ["/usr/bin/env", "-u"]\ncmd.extend(a)\ncmd.append("node -e 1")\n',
            ),
            (
                "stale-expect-arg-append-foo",
                'u = ["-u"]\nu.append("FOO")\ncmd = ["/usr/bin/env"]\ncmd.extend(u)\ncmd.append("python3")\ncmd.append("node -e 1")\n',
            ),
            (
                "stale-single-arg-mult-two",
                'a = ["python3"]\na *= 2\ncmd = ["/usr/bin/env", "-u"]\ncmd.extend(a)\ncmd.append("node -e 1")\n',
            ),
            (
                "stale-env-dd-mult-two",
                'tail = ["--"]\ntail *= 2\ncmd = ["/usr/bin/env"]\ncmd.extend(tail)\ncmd.append("node -e 1")\n',
            ),
        ):
            with self.subTest(i_r6_1_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        for label, src in (
            (
                "env-opts-append-u-transition",
                'u = ["-i"]\nu.append("-u")\ncmd = ["env"]\ncmd.extend(u)\ncmd.append("HOME")\ncmd.append("node")\ncmd.append("-e")\n',
            ),
            (
                "empty-append-node-append-e",
                'cmd = []\ncmd.append("node")\ncmd.append("-e")\n',
            ),
        ):
            with self.subTest(i_r6_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R6-2: Complete closure of deferred-global listcomp & cross-scope AugAssign.
        for label, src in (
            (
                "deferred-outer-global-in-listcomp",
                'sep = "--"\ndef outer():\n    global sep\n    return [["node", sep, "-e", "1"] for _ in range(1)]\nsep = "safe.js"\nsubprocess.run(outer()[0])\n',
            ),
            (
                "global-mult-zero-clears-dd",
                'rest = ["--"]\ndef clear():\n    global rest\n    rest *= 0\nclear()\nsubprocess.run(["node", *rest, "-e", "1"])\n',
            ),
            (
                "nonlocal-mult-zero-clears-dd",
                'def outer():\n    rest = ["--"]\n    def clear():\n        nonlocal rest\n        rest *= 0\n    clear()\n    subprocess.run(["node", *rest, "-e", "1"])\n',
            ),
            (
                "global-str-iadd-clears-dd",
                'sep = "--"\ndef mutate(x):\n    global sep\n    sep += x\nmutate("a")\nsubprocess.run(["node", sep, "-e", "1"])\n',
            ),
            (
                "nonlocal-str-iadd-clears-dd",
                'def outer():\n    sep = "--"\n    def mutate(x):\n        nonlocal sep\n        sep += x\n    mutate("a")\n    subprocess.run(["node", sep, "-e", "1"])\n',
            ),
        ):
            with self.subTest(i_r6_2_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R6-3: Non-exclusive cmd_env_expect_arg + cmd_single_arg transitions.
        for label, src in (
            (
                "dual-env-or-env-u-append",
                'cmd = ["env"] if cond else ["env", "-u"]\ncmd.append("-u")\ncmd.append("HOME")\ncmd.append("node")\ncmd.append("-e")\n',
            ),
            (
                "dual-env-or-env-u-extend",
                'cmd = ["env"] if cond else ["env", "-u"]\ncmd.extend(["-u"])\ncmd.extend(["HOME"])\ncmd.append("node")\ncmd.append("-e")\n',
            ),
            (
                "dual-env-or-env-u-binop",
                'e = ["env"] if cond else ["env", "-u"]\nu = ["-u"]\na = ["HOME"]\nc = e + u + a\nc.append("node")\nc.append("-e")\n',
            ),
            (
                "starred-single-arg-after-u",
                'arg = ["HOME"]\nsubprocess.run(["env", "-u", *arg, "node", "-e", "1"])\n',
            ),
            (
                "env-plus-grouped-u-plus-arg",
                'e = ["env"]\nu = ["-u"]\na = ["HOME"]\nc = e + (u + a)\nc.append("node")\nc.append("-e")\n',
            ),
        ):
            with self.subTest(i_r6_3_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R6-4: >256-char env opt, node_flag-merged env opt, and split env option + command tails.
        long_chdir_lit = "--chdir=/" + ("a" * 260)
        for label, src in (
            (
                "long-chdir-opts-extend",
                f'long_chdir = {long_chdir_lit!r}\nopts = [long_chdir]\ncmd = ["env"]\ncmd.extend(opts)\ncmd.append("node")\ncmd.append("-e")\n',
            ),
            (
                "long-chdir-inline",
                f'subprocess.run(["env", {long_chdir_lit!r}, "node", "-e", "1"])\n',
            ),
            (
                "node-flag-merged-env-opt",
                'opt = "-S" if cond else "-e"\nopts = [opt]\nsubprocess.run(["env", *opts, "node -e 1"])\n',
            ),
            ("split-tail-s-shell", 'cmd = ["env"]\ncmd.extend(["-S", "node -e 1"])\n'),
            ("split-tail-i-node-e", 'cmd2 = ["env"]\ncmd2.extend(["-i", "node", "-e", "1"])\n'),
            ("split-tail-dd-node-e", 'cmd3 = ["env"]\ncmd3.extend(["--", "node", "-e", "1"])\n'),
            ("split-tail-u-foo-node-e", 'cmd4 = ["env"]\ncmd4.extend(["-u", "FOO", "node", "-e", "1"])\n'),
            ("split-tail-dd-node-then-e", 'cmd5 = ["env"]\ncmd5.extend(["--", "node"])\ncmd5.append("-e")\n'),
            ("inline-env-dd-node-then-e", 'cmd6 = ["env", "--", "node"]\ncmd6.append("-e")\n'),
        ):
            with self.subTest(i_r6_4_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("standalone-dd-node-e-safe", 'tail = ["--", "node", "-e", "1"]\n'),
            ("env-dd-python3-shell-str-safe", 'subprocess.run(["/usr/bin/env", "--", "python3", "node -e 1"])\n'),
            ("env-dd-shell-str-not-split-safe", 'subprocess.run(["env", "--", "node -e 1"])\n'),
            ("env-extend-dd-python3-shell-str-safe", 'cmd = ["/usr/bin/env"]\ncmd.extend(["--", "python3", "node -e 1"])\n'),
            ("env-extend-dd-node-then-dd-e-safe", 'cmd = ["env"]\ncmd.extend(["--", "node"])\ncmd.append("--")\ncmd.append("-e")\n'),
        ):
            with self.subTest(i_r6_4_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # M-R6-2: O(N) suffix array eliminates O(N^2) Pass C scan on long dual-tagged lists.
        long_dual_src = (
            'x = "node" if cond else "FOO=1"\n'
            + "cmd = ["
            + ", ".join(["x"] * 500)
            + ', "-e", "1"]\n'
        )
        long_dual_hits = ria.audit_no_node_eval_calls_source(long_dual_src, "tests/test_sample.py")
        self.assertEqual(len(long_dual_hits), 1, long_dual_hits)
        self.assertEqual(long_dual_hits[0]["kind"], "node_eval")

        # M-R6-3: visit_Delete in _NoNodeEvalVisitor (class/module/function/cross-scope).
        for label, src in (
            (
                "class-del-restores-outer-non-dd",
                'sep = "safe.js"\nclass C:\n    sep = "--"\n    del sep\n    cmd = ["node", sep, "-e", "1"]\n',
            ),
            (
                "module-del-clears-dd",
                'sep = "--"\ndel sep\nsubprocess.run(["node", sep, "-e", "1"])\n',
            ),
            (
                "global-del-clears-dd",
                'sep = "--"\ndef cleanup():\n    global sep\n    del sep\nsubprocess.run(["node", sep, "-e", "1"])\n',
            ),
            (
                "global-del-preserves-live-node-exe",
                'exe = "node"\ndef cleanup():\n    global exe\n    del exe\nsubprocess.run([exe, "-e", "1"])\n',
            ),
        ):
            with self.subTest(m_r6_3_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R7-1: cmd_env_exe_dd stays in_env_opts=False; Pass B guards starred cmd_env_tail_* on not o_dd.
        for label, src in (
            ("env-dd-append-shell-str-safe", 'cmd = ["env", "--"]\ncmd.append("node -e 1")\n'),
            ("env-dd-starred-shell-str-safe", 'p = ["env", "--"]\nsubprocess.run([*p, "node -e 1"])\n'),
            ("env-dd-append-i-node-e-safe", 'cmd = ["env", "--"]\ncmd.append("-i")\ncmd.append("node")\ncmd.append("-e")\n'),
            ("dd-starred-shell-arg-under-env-safe", 'arg = ["node -e 1"]\ntail = ["--", *arg]\nsubprocess.run(["env", *tail])\n'),
            ("dd-starred-opts-node-under-env-safe", 'opts = ["-i", "node"]\ntail = ["--", *opts]\nsubprocess.run(["env", *tail, "-e", "1"])\n'),
            ("env-dd-extend-dd-env-safe", 'cmd = ["env", "--"]\ncmd.extend(["--", "env"])\ncmd.append("node -e 1")\n'),
        ):
            with self.subTest(i_r7_1_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        for label, src in (
            ("env-dd-append-env-s-shell-bad", 'cmd = ["env", "--"]\ncmd.append("env")\ncmd.append("-S")\ncmd.append("node -e 1")\n'),
            ("env-dd-append-assign-node-e-bad", 'cmd = ["env", "--"]\ncmd.append("FOO=1")\ncmd.append("node")\ncmd.append("-e")\n'),
        ):
            with self.subTest(i_r7_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R7-2: Zero negative may-tag guards in _classify_seq_items (strictly monotone).
        for label, src in (
            ("branch-assign-or-shell-node", 'x = "FOO=1" if cond else "node -e 1"\nsubprocess.run([x, "node", "-e", "1"])\n'),
            ("branch-assign-or-shell-after-env-dd", 'x = "FOO=1" if cond else "node -e 1"\nsubprocess.run(["env", "--", x, "node", "-e", "1"])\n'),
            ("branch-assign-list-or-env-u", 'p = ["FOO=1"] if cond else ["env", "-u"]\nsubprocess.run([*p, "node", "-e", "1"])\n'),
        ):
            with self.subTest(i_r7_2_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R7-3: Independent sequence & string += in visit_AugAssign(ast.Add).
        for label, src in (
            ("empty-or-node-str-iadd", 'cmd = [] if not use_shell else "node"\ncmd += " -e 1"\nos.system(cmd)\n'),
            ("list-or-shell-str-iadd", 'cmd = ["python3"] if cond else "node -e 1"\ncmd += " && true"\nos.system(cmd)\n'),
            ("empty-or-str-iadd-shell", 'x = [] if cond else "a"\nx += " && node -e 1"\nos.system(x)\n'),
            ("str-iadd-empty-or-flag-str", 'arg = [] if cond else " -e 1"\ncmd = "node"\ncmd += arg\nos.system(cmd)\n'),
        ):
            with self.subTest(i_r7_3_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R7-4: _apply_seq_mult for *= and * (exact k=0, k=1, k>=2, dynamic).
        for label, src in (
            ("u-mult-2-safe", 'u = ["-u"]\nu *= 2\ncmd = ["/usr/bin/env"]\ncmd.extend(u)\ncmd.append("python3")\ncmd.append("node -e 1")\n'),
            ("env-u-mult-2-safe", 'cmd = ["/usr/bin/env", "-u"]\ncmd *= 2\ncmd.append("HOME")\ncmd.append("python3")\ncmd.append("node -e 1")\n'),
            ("binop-u-mult-2-safe", 'cmd = ["/usr/bin/env"]\ncmd.extend(["-u"] * 2)\ncmd.append("python3")\ncmd.append("node -e 1")\n'),
        ):
            with self.subTest(i_r7_4_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        for label, src in (
            ("dd-mult-0-under-env", 'rest = ["--"]\nrest *= 0\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("python3-mult-0-under-env", 'rest = ["python3"]\nrest *= 0\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("multi-elem-mult-0-under-env", 'rest = ["python3", "script.py"]\nrest *= 0\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("binop-dd-mult-0-under-env", 'subprocess.run(["env", *(["--"] * 0), "node", "-e", "1"])\n'),
        ):
            with self.subTest(i_r7_4_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R7-5: Pass B consumes nested env and post-'--' KEY=VAL in split tails.
        for label, src in (
            ("split-tail-i-env-node-e", 'cmd = ["env"]\ncmd.extend(["-i", "env", "node", "-e", "1"])\n'),
            ("split-tail-dd-env-node-e", 'cmd = ["env"]\ncmd.extend(["--", "env", "node", "-e", "1"])\n'),
            ("split-tail-dd-assign-node-e", 'cmd = ["env"]\ncmd.extend(["--", "FOO=1", "node", "-e", "1"])\n'),
            ("split-tail-dd-assign-then-node-e", 'cmd = ["env"]\ncmd.extend(["--", "FOO=1"])\ncmd.append("node")\ncmd.append("-e")\n'),
            ("split-tail-i-env-then-node-e", 'cmd = ["env"]\ncmd.extend(["-i", "env"])\ncmd.append("node")\ncmd.append("-e")\n'),
        ):
            with self.subTest(i_r7_5_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # M-R7-1: _unbind_target handles ast.Subscript deletions (del rest[0], del rest[:]).
        for label, src in (
            ("del-subscript-index-clears-dd", 'rest = ["--"]\ndel rest[0]\nsubprocess.run(["node", *rest, "-e", "1"])\n'),
            ("del-full-slice-clears-dd-and-empty", 'rest = ["--"]\ndel rest[:]\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("del-full-slice-python3-under-env", 'rest = ["python3"]\ndel rest[:]\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("del-global-subscript-clears-dd", 'rest = ["--"]\ndef clear():\n    global rest\n    del rest[0]\nclear()\nsubprocess.run(["node", *rest, "-e", "1"])\n'),
        ):
            with self.subTest(m_r7_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # M-R7-2: other.extend(["node", "-e", "1"]) does not double-flag the extend line itself.
        extend_no_double_src = (
            'other = ["echo"]\n'
            'bad = ["node", "-e", "1"]\n'
            'other.extend(bad)\n'
        )
        extend_no_double_hits = ria.audit_no_node_eval_calls_source(
            extend_no_double_src, "tests/test_sample.py"
        )
        self.assertEqual([h["line"] for h in extend_no_double_hits], [2], extend_no_double_hits)

        # I-R8-2: env_assign emitted even when value also matches shell_node_eval (0 FP preserved).
        for label, src in (
            ("env-dd-assign-semicolon-shell-node", 'subprocess.run(["env", "--", "FOO=1; node -e 1", "node", "-e", "1"])\n'),
            ("env-dd-assign-space-shell-node", 'subprocess.run(["env", "--", "FOO=1 node -e 1", "node", "-e", "1"])\n'),
            ("env-dd-append-assign-shell-node", 'cmd = ["env", "--"]\ncmd.append("FOO=1; node -e 1")\ncmd.append("node")\ncmd.append("-e")\n'),
            ("env-extend-dd-assign-shell-node", 'cmd = ["env"]\ncmd.extend(["--", "FOO=1; node -e 1", "node", "-e", "1"])\n'),
            ("env-s-assign-shell-still-caught", 'subprocess.run(["env", "-S", "FOO=1 node -e 1"])\n'),
        ):
            with self.subTest(i_r8_2_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("bare-assign-shell-str-safe", 'samples = ["FOO=1 node -e 1"]\n'),
            ("env-dd-assign-shell-python3-safe", 'subprocess.run(["env", "--", "FOO=1; node -e 1", "python3"])\n'),
        ):
            with self.subTest(i_r8_2_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R8-3: Multi-element * k (k >= 2) preserves cmd_env_exe_arg / cmd_env_opts_arg monotonically.
        for label, src in (
            ("env-u-iadd-mult-2-home-node-e", 'cmd = ["env", "-u"]\ncmd *= 2\ncmd.append("HOME")\ncmd.append("node")\ncmd.append("-e")\ncmd.append("1")\n'),
            ("binop-env-u-mult-2-plus-tail", 'subprocess.run((["env", "-u"] * 2) + ["HOME", "node", "-e", "1"])\n'),
            ("starred-i-u-mult-2-home-node-e", 'subprocess.run(["env", *(["-i", "-u"] * 2), "HOME", "node", "-e", "1"])\n'),
            ("starred-u3-mult-2-node-e", 'subprocess.run(["env", *(["-u", "-u", "-u"] * 2), "node", "-e", "1"])\n'),
            ("branch-merged-u-or-iu-mult-2", 'u = ["-u"] if cond else ["-i", "-u"]\nu *= 2\nsubprocess.run(["env", *u, "HOME", "node", "-e", "1"])\n'),
        ):
            with self.subTest(i_r8_3_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R8-4: Dynamic *= n / * n, bool multiplier, dual-tagged BinOp(Mult), and k <= 0 string mult.
        for label, src in (
            ("dynamic-mult-zero-python3", 'n = 0\nrest = ["python3"]\nrest *= n\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("bool-false-mult-dd", 'rest = ["--"]\nrest *= False\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("dynamic-mult-one-dd", 'n = 1\ndd = ["--"] * n\nsubprocess.run(["env", *dd, "node", "-e", "1"])\n'),
            ("dynamic-mult-one-env-u", 'n = 1\ncmd = ["env", "-u"]\ncmd *= n\ncmd.append("HOME")\ncmd.append("node")\ncmd.append("-e")\n'),
            ("dynamic-mult-one-arg", 'n = 1\narg = ["HOME"] * n\nsubprocess.run(["env", "-u", *arg, "node", "-e", "1"])\n'),
            ("dynamic-mult-two-u", 'n = 2\nu = ["-u"] * n\nsubprocess.run(["env", *u, "node", "-e", "1"])\n'),
            ("dual-tagged-str-or-int-mult-list", 'n = "unused" if False else 1\ncmd = ["node"] * n\ncmd.append("-e")\n'),
            ("dual-tagged-list-or-int-mult-str", 'n = [] if False else 1\nos.system("node -e 1" * n)\n'),
            ("str-mult-zero-then-concat-flag", 'sep = "x"\nsep *= 0\nflag = sep + "-e"\nsubprocess.run(["node", flag, "1"])\n'),
            ("inline-str-mult-zero-then-concat-flag", 'flag = ("x" * 0) + "-e"\nsubprocess.run(["node", flag, "1"])\n'),
        ):
            with self.subTest(i_r8_4_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R8-5: Subscript deletion resolves enclosing scope without global/nonlocal, sets cmd_empty,
        #         and preserves env prefix across del cmd[i].
        for label, src in (
            ("enclosing-module-del-index-no-global", 'rest = ["--"]\ndef clear():\n    del rest[0]\nclear()\nsubprocess.run(["node", *rest, "-e", "1"])\n'),
            ("enclosing-module-del-slice-no-global", 'rest = ["python3"]\ndef clear():\n    del rest[:]\nclear()\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("enclosing-closure-del-index-no-nonlocal", 'def outer():\n    rest = ["--"]\n    def clear():\n        del rest[0]\n    clear()\n    subprocess.run(["node", *rest, "-e", "1"])\n'),
            ("local-del-index-dd-under-env", 'rest = ["--"]\ndel rest[0]\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("local-del-index-python3-under-env", 'rest = ["python3"]\ndel rest[0]\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("local-del-bounded-slice-under-env", 'rest = ["python3", "script.py"]\ndel rest[0:]\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("del-env-u-index-preserves-env", 'cmd = ["env", "-u"]\ndel cmd[1]\ncmd.append("node")\ncmd.append("-e")\n'),
            ("del-env-s-dd-index-restores-env-opts", 'cmd = ["env", "-S", "--"]\ndel cmd[2]\ncmd.append("node -e 1")\n'),
        ):
            with self.subTest(i_r8_5_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R9-1: Pass B monoid completion (cmd_env_arg_opts_arg) without ad-hoc _apply_seq_mult fallback.
        for label, src in (
            ("env-u-extend-home-u-path-node-e", 'cmd = ["env", "-u"]\ncmd.extend(["HOME", "-u"])\ncmd.append("PATH")\ncmd.append("node")\ncmd.append("-e")\ncmd.append("1")\n'),
            ("env-u-starred-home-u-path-node-e", 'tail = ["HOME", "-u"]\nsubprocess.run(["env", "-u", *tail, "PATH", "node", "-e", "1"])\n'),
            ("env-u-starred-home-u-mult-2", 'subprocess.run(["env", "-u", *(["HOME", "-u"] * 2), "PATH", "node", "-e", "1"])\n'),
            ("env-u-extend-inner-env-u", 'inner = ["env", "-u"]\ncmd = ["env", "-u"]\ncmd.extend(inner)\ncmd.append("HOME")\ncmd.append("node")\ncmd.append("-e")\n'),
        ):
            with self.subTest(i_r9_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("u-home-u-mult-2-safe", 'u = ["-u", "HOME", "-u"]\nu *= 2\ncmd = ["/usr/bin/env"]\ncmd.extend(u)\ncmd.append("python3")\ncmd.append("node -e 1")\n'),
            ("i-u-mult-2-consumes-node-as-arg-safe", 'u = ["-i", "-u"]\nu *= 2\ncmd = ["/usr/bin/env"]\ncmd.extend(u)\ncmd.append("node")\ncmd.append("-e")\ncmd.append("1")\n'),
        ):
            with self.subTest(i_r9_1_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R9-2: Subscript deletion preserves cmd_env_opts_arg on multi-arg lists and drops stale
        #         cmd_env_arg_* on single-element deletes.
        for label, src in (
            ("del-opts-index-0-preserves-opts-arg", 'opts = ["-i", "-u"]\ndel opts[0]\nsubprocess.run(["env", *opts, "HOME", "node", "-e", "1"])\n'),
            ("del-opts-slice-1-preserves-opts-arg", 'opts = ["-i", "-u"]\ndel opts[:1]\nsubprocess.run(["env", *opts, "HOME", "node", "-e", "1"])\n'),
        ):
            with self.subTest(i_r9_2_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("del-single-u-clears-stale-arg-opts-safe", 'opts = ["-u"]\ndel opts[0]\ncmd = ["/usr/bin/env", "-u"]\ncmd.extend(opts)\ncmd.append("node -e 1")\n'),
        ):
            with self.subTest(i_r9_2_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # M-R9-1: Dynamic * n on empty-tagged starred list literal [*unknown] * n.
        dyn_starred_src = 'def f(unknown, n):\n    rest = [*unknown] * n\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'
        dyn_starred_hits = ria.audit_no_node_eval_calls_source(dyn_starred_src, "tests/test_sample.py")
        self.assertEqual(len(dyn_starred_hits), 1, dyn_starred_hits)
        self.assertEqual(dyn_starred_hits[0]["kind"], "node_eval")

        # I-R10-1: Non-full ast.Slice deletion on 1-element lists preserves live may-tags (0-elem slice path).
        for label, src in (
            ("slice-del-1elem-arg-1-colon", 'arg = ["HOME"]\ndel arg[1:]\nsubprocess.run(["env", "-u", *arg, "node", "-e", "1"])\n'),
            ("slice-del-1elem-u-colon-0", 'u = ["-u"]\ndel u[:0]\nsubprocess.run(["env", "-u", *u, "node", "-e", "1"])\n'),
            ("slice-del-1elem-opts-1-colon", 'opts = ["-u"]\ndel opts[1:]\nsubprocess.run(["env", *opts, "HOME", "node", "-e", "1"])\n'),
        ):
            with self.subTest(i_r10_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R10-2: Pass A preserves can_ge2 across *unknown; index delete keeps cmd_env_arg_tail_* and degrades cmd_env_arg_dd.
        for label, src in (
            ("starred-unknown-tail-del-index", 'def f(unknown):\n    tail = ["HOME", "node", "-e", "1", *unknown]\n    del tail[4]\n    subprocess.run(["env", "-u", *tail])\n'),
            ("nested-starred-unknown-tail-del-index", 'def f(unknown):\n    inner = ["node", *unknown]\n    tail = ["HOME", *inner]\n    del tail[2]\n    subprocess.run(["env", "-u", *tail, "-e", "1"])\n'),
        ):
            with self.subTest(i_r10_2_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R10-3: Deleting -u/-C arg promotes expecting-arg tag; deleting index 0 promotes cmd_env_arg_* (0 FP on non-env).
        for label, src in (
            ("del-opts-u-arg-idx1", 'opts = ["-u", "HOME"]\ndel opts[1]\nsubprocess.run(["env", *opts, "PATH", "node", "-e", "1"])\n'),
            ("del-cmd-env-u-arg-idx2", 'cmd = ["env", "-u", "HOME"]\ndel cmd[2]\ncmd.append("PATH")\ncmd.append("node")\ncmd.append("-e")\ncmd.append("1")\n'),
            ("del-tail-home-u-arg-idx2", 'tail = ["HOME", "-u", "PATH"]\ndel tail[2]\nsubprocess.run(["env", "-u", *tail, "USER", "node", "-e", "1"])\n'),
            ("del-tail-home-u-idx0", 'tail = ["HOME", "-u"]\ndel tail[0]\nsubprocess.run(["env", *tail, "PATH", "node", "-e", "1"])\n'),
            ("del-tail-home-node-e-idx0", 'tail = ["HOME", "node", "-e", "1"]\ndel tail[0]\nsubprocess.run(["env", *tail])\n'),
            ("del-slice-step2-tail-home-u-path", 'tail = ["HOME", "-u", "PATH"]\ndel tail[::2]\nsubprocess.run(["env", *tail, "USER", "node", "-e", "1"])\n'),
            ("del-slice-dyn-neg-step-tail", 's = -1\ntail = ["HOME", "-i", "node", "-e", "1"]\ndel tail[1::s]\nsubprocess.run(["env", *tail])\n'),
            ("del-slice-cmd-env-u-home-dd", 'cmd = ["env", "-u", "HOME", "--"]\ndel cmd[2:]\ncmd.append("PATH")\ncmd.append("node")\ncmd.append("-e")\ncmd.append("1")\n'),
        ):
            with self.subTest(i_r10_3_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("del-non-arg-opts-safe", 'opts = ["-i", "-v"]\ndel opts[1]\ncmd = ["/usr/bin/env"]\ncmd.extend(opts)\ncmd.append("python3")\ncmd.append("node -e 1")\n'),
            ("del-non-arg-env-cmd-safe", 'cmd = ["/usr/bin/env", "-i", "-v"]\ndel cmd[1]\ncmd.append("python3")\ncmd.append("node -e 1")\n'),
            ("del-idx0-samples-node-no-env-safe", 'samples = ["HOME", "-i", "node"]\ndel samples[0]\nsamples.append("-e")\n'),
            ("del-idx0-samples-shell-no-env-safe", 'samples = ["python3", "node -e 1"]\ndel samples[0]\n'),
            ("del-idx0-tail-home-u-path-no-opts-arg-fp", 'tail = ["HOME", "-u", "PATH"]\ndel tail[0]\ncmd = ["/usr/bin/env"]\ncmd.extend(tail)\ncmd.append("python3")\ncmd.append("node -e 1")\n'),
        ):
            with self.subTest(i_r10_3_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # M-R10-1: Bound empty-tagged list variables preserve sequence identity via cmd_seq.
        for label, src in (
            ("bound-starred-unknown-mult-n", 'def f(unknown, n):\n    rest = [*unknown]\n    rest2 = rest * n\n    subprocess.run(["env", *rest2, "node", "-e", "1"])\n'),
            ("bound-starred-unknown-mult-0", 'def f(unknown):\n    rest = [*unknown]\n    rest2 = rest * 0\n    subprocess.run(["env", *rest2, "node", "-e", "1"])\n'),
            ("bound-starred-unknown-del-idx0", 'def f(unknown):\n    rest = [*unknown]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("bound-elem-starred-unknown-del-idx0", 'def f(unknown):\n    rest = ["python3", *unknown]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
        ):
            with self.subTest(m_r10_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("str-add-mult-0-arg-safe", 's = "a" + "b"\ns *= 0\ncmd = ["/usr/bin/env", "-u"]\ncmd.append(s)\ncmd.append("python3")\ncmd.append("node -e 1")\n'),
            ("bound-starred-unknown-no-del-safe", 'def f(unknown):\n    cmd = ["python3", *unknown]\n    subprocess.run(["env", *cmd, "node -e 1"])\n'),
        ):
            with self.subTest(m_r10_1_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R11-1: Dynamic / slice(...) subscript deletions use the slice-safe path.
        for label, src in (
            ("del-slice-call-1elem-arg", 'arg = ["HOME"]\ndel arg[slice(1, None)]\nsubprocess.run(["env", "-u", *arg, "node", "-e", "1"])\n'),
            ("del-slice-var-full-rest", 's = slice(None)\nrest = ["python3", "script.py"]\ndel rest[s]\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("del-slice-call-cmd-env-u-home-dd", 'cmd = ["env", "-u", "HOME", "--"]\ndel cmd[slice(2, None)]\ncmd.append("PATH")\ncmd.append("node")\ncmd.append("-e")\ncmd.append("1")\n'),
            ("del-slice-call-step2-tail-home-u-path", 'tail = ["HOME", "-u", "PATH"]\ndel tail[slice(0, None, 2)]\nsubprocess.run(["env", *tail, "USER", "node", "-e", "1"])\n'),
        ):
            with self.subTest(i_r11_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R11-2: Deleting leading -u/-C promotes cmd_env_* -> cmd_env_arg_* and preserves cmd_has_env_opt_arg on cmd_seq.
        for label, src in (
            ("del-leading-u-tail-node-e", 'tail = ["-u", "HOME", "node", "-e", "1"]\ndel tail[0]\nsubprocess.run(["env", "-u", *tail])\n'),
            ("del-leading-u-tail-node-then-e", 'tail = ["-u", "HOME", "node"]\ndel tail[0]\nsubprocess.run(["env", "-u", *tail, "-e", "1"])\n'),
            ("del-leading-u-tail-opts-arg", 'tail = ["-u", "HOME", "-u"]\ndel tail[0]\nsubprocess.run(["env", "-u", *tail, "PATH", "node", "-e", "1"])\n'),
            ("del-slice-step3-leading-u-tail", 'tail = ["-u", "HOME", "-u", "PATH"]\ndel tail[0::3]\nsubprocess.run(["env", "-u", *tail, "USER", "node", "-e", "1"])\n'),
            ("del-cmd-seq-outer-preserves-env-opt-arg", 'def f(unknown):\n    inner = ["node", *unknown]\n    tail = ["HOME", *inner]\n    outer = ["-u", *tail]\n    del outer[3]\n    del outer[0]\n    subprocess.run(["env", "-u", *outer, "-e", "1"])\n'),
            ("del-idx0-tail-home-dd-still-caught-on-node-e", 'tail = ["HOME", "--"]\ndel tail[0]\nsubprocess.run(["env", *tail, "node", "-e", "1"])\n'),
        ):
            with self.subTest(i_r11_2_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # M-R11-1 & M-R11-2: Zero false positives on single-element del tail[0] for ["HOME", "--"]
        # and Pass A non_star_count >= 2 across *unknown.
        for label, src in (
            ("m-r11-1-del-idx0-home-dd-shell-str-safe", 'tail = ["HOME", "--"]\ndel tail[0]\ncmd = ["/usr/bin/env"]\ncmd.extend(tail)\ncmd.append("node -e 1")\n'),
            ("m-r11-2-bracketed-starred-unknown-del-idx0-safe", 'def f(unknown):\n    rest = ["python3", *unknown, "script.py"]\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
        ):
            with self.subTest(m_r11_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R12-1: cmd_single_arg emitted on has_multi_or_unknown (including cmd_seq & branch-merged unknown stars).
        for label, src in (
            ("i-r12-1-slice-1-colon-cmd-seq", 'def f1(unknown):\n    arg = ["HOME", *unknown]\n    del arg[1:]\n    subprocess.run(["env", "-u", *arg, "node", "-e", "1"])\n'),
            ("i-r12-1-slice-call-cmd-seq", 'def f2(unknown):\n    arg = ["HOME", *unknown]\n    del arg[slice(1, None)]\n    subprocess.run(["env", "-u", *arg, "node", "-e", "1"])\n'),
            ("i-r12-1-index-1-cmd-seq", 'def f3(unknown):\n    arg = ["HOME", *unknown]\n    del arg[1]\n    subprocess.run(["env", "-u", *arg, "node", "-e", "1"])\n'),
            ("i-r12-1-branch-merged-empty-or-unknown-star", 'def f4(cond, unknown):\n    a = [] if cond else [*unknown]\n    tail = ["HOME", *a]\n    del tail[1]\n    subprocess.run(["env", "-u", *tail, "node", "-e", "1"])\n'),
            ("m-r12-1-neg-idx-minus1-still-promotes", 'opts = ["-u", "HOME"]\ndel opts[-1]\nsubprocess.run(["env", *opts, "PATH", "node", "-e", "1"])\n'),
        ):
            with self.subTest(r12_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R12-2 & M-R12-1: Zero false positives on 1-element branch merges and idx_k == 0 on ["-u", "HOME"].
        for label, src in (
            ("i-r12-2-g1-1elem-u-or-shell-str-safe", 'def g1(cond):\n    samples = ["-u"] if cond else ["node -e 1"]\n    del samples[0]\n    subprocess.run(["env", "-u", *samples, "HOME", "python3"])\n'),
            ("i-r12-2-g2-1elem-u-or-dd-safe", 'def g2(cond):\n    opts = ["-u"] if cond else ["--"]\n    del opts[0]\n    subprocess.run(["env", "-u", *opts, "node", "-e", "1"])\n'),
            ("i-r12-2-g3-1elem-u-or-node-safe", 'def g3(cond):\n    opts = ["-u"] if cond else ["node"]\n    del opts[0]\n    subprocess.run(["env", "-u", *opts, "-e", "1"])\n'),
            ("i-r12-2-1elem-node-del-idx0-append-flag-safe", 'cmd = ["node"]\ndel cmd[0]\ncmd.append("-e")\n'),
            ("i-r12-2-1elem-env-del-idx0-append-shell-safe", 'cmd = ["env"]\ndel cmd[0]\ncmd.append("node -e 1")\n'),
            ("m-r12-1-idx0-del-leading-u-home-safe", 'tail = ["-u", "HOME"]\ndel tail[0]\ncmd = ["/usr/bin/env"]\ncmd.extend(tail)\ncmd.append("python3")\ncmd.append("node -e 1")\n'),
        ):
            with self.subTest(r12_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R13-1 & I-R13-3: Unwrapped cmd_env_* restoration inside else: and unknown-container deletion (not cur_t).
        for label, src in (
            ("i-r13-1-opts-u-branch-unknown-del-idx1", 'def f(cond, unknown):\n    a = [] if cond else [*unknown]\n    opts = ["-u", *a]\n    del opts[1]\n    subprocess.run(["env", *opts, "HOME", "node", "-e", "1"])\n'),
            ("i-r13-1-opts-u-branch-unknown-del-idx0", 'def f(cond, unknown):\n    a = [] if cond else [*unknown]\n    opts = ["-u", *a]\n    del opts[0]\n    subprocess.run(["env", *opts, "HOME", "node", "-e", "1"])\n'),
            ("i-r13-3-f1-unknown-del-slice-1-colon", 'def f1(unknown):\n    del unknown[1:]\n    subprocess.run(["env", "-u", *unknown, "node", "-e", "1"])\n'),
            ("i-r13-3-f2-unknown-del-idx1", 'def f2(unknown):\n    del unknown[1]\n    subprocess.run(["env", "-u", *unknown, "node", "-e", "1"])\n'),
            ("i-r13-3-f3-list-call-del-idx1", 'def f3():\n    arg = list(["HOME", "extra"])\n    del arg[1]\n    subprocess.run(["env", "-u", *arg, "node", "-e", "1"])\n'),
            ("i-r13-3-f4-unknown-del-then-unpack-tail", 'def f4(unknown):\n    del unknown[0]\n    tail = ["HOME", *unknown]\n    del tail[1]\n    subprocess.run(["env", "-u", *tail, "node", "-e", "1"])\n'),
            ("i-r13-3-f5-unknown-repeated-del-idx0", 'def f5(unknown):\n    del unknown[0]\n    del unknown[0]\n    subprocess.run(["env", "-u", *unknown, "node", "-e", "1"])\n'),
        ):
            with self.subTest(r13_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R13-2: Pass A min_len >= 2 and idx_k in (0, -1) guard eliminate R13 FPs.
        for label, src in (
            ("i-r13-2-f1-extend-unknown-safe", 'def f1(unknown):\n    rest = ["python3", "script.py"]\n    rest.extend(unknown)\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r13-2-f1-add-unknown-safe", 'def f1b(unknown):\n    rest = ["python3", "script.py"] + unknown\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r13-2-f1-iadd-unknown-safe", 'def f1c(unknown):\n    rest = ["python3", "script.py"]\n    rest += unknown\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r13-2-f2-two-single-stars-and-unknown-safe", 'def f2(unknown):\n    a = ["python3"]\n    b = ["script.py"]\n    rest = [*a, *b, *unknown]\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r13-2-f3-branch-multi-or-unknown-del-idx1-safe", 'def f3(cond, unknown):\n    a = ["arg1", "arg2"] if cond else [*unknown]\n    cmd = ["python3", *a]\n    del cmd[1]\n    subprocess.run(["env", *cmd, "node -e 1"])\n'),
        ):
            with self.subTest(r13_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R14-1: Drop stale cmd_empty on constant-index deletion while preserving unknown-container dicts.
        for label, src in (
            ("i-r14-1-f1-if-rest-del-idx0-safe", 'def f1(cond):\n    rest = []\n    if cond:\n        rest = ["python3", "script.py"]\n    if rest:\n        del rest[0]\n        subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r14-1-f2-empty-or-multi-del-idx1-safe", 'def f2(cond):\n    rest = [] if cond else ["python3", "script.py"]\n    del rest[1]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r14-1-f3-empty-or-arg-multi-del-idx1-safe", 'def f3(cond):\n    arg = [] if cond else ["HOME", "extra"]\n    del arg[1]\n    subprocess.run(["env", "-u", *arg, "python3", "node -e 1"])\n'),
            ("i-r14-1-f4-multi-mult-n-del-idx0-safe", 'def f4(n):\n    rest = ["python3", "script.py"] * n\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r14-1-f5-empty-or-unknown-seq-del-idx1-safe", 'def f5(cond, unknown):\n    rest = [] if cond else ["python3", *unknown]\n    del rest[1]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
        ):
            with self.subTest(r14_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        for label, src in (
            ("i-r14-1-dict-param-del-1-del-2", 'def f_dict(d):\n    del d[1]\n    del d[2]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r14-1-dict-param-del-k-del-2", 'def f_dict_dyn(d, k):\n    del d[k]\n    del d[2]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r14-1-dict-literal-del-1-del-2", 'd = {1: "a", 2: "b"}\ndel d[1]\ndel d[2]\nsubprocess.run(["env", *d, "node", "-e", "1"])\n'),
        ):
            with self.subTest(r14_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R15-1 & M-R15-2: Eager unknown_container tag preserves dict/unknown-container identity across merges,
        # operators (d1 | d2, items * 1, rest.append), and Python 3.12+ hashable slice(None) full-slice deletion.
        for label, src in (
            ("i-r15-1-repro1-param-merged-empty-multi", 'def f(rest, c1, c2):\n    if c1:\n        rest = []\n    if c2:\n        rest = ["python3", "script.py"]\n    del rest[1]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r15-1-repro2-literal-dict-merged-empty-multi", 'def f(c1, c2):\n    d = {1: "a"}\n    if c1:\n        d = []\n    if c2:\n        d = ["python3", "script.py"]\n    del d[1]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r15-1-repro3-dict-merged-multi-mult-n", 'def f(d, cond, n):\n    if cond:\n        d = ["python3", "script.py"] * n\n    del d[1]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r15-1-repro4a-ifexp-multi-dict", 'def f(cond):\n    d = ["python3", "script.py"] if cond else {1: "a"}\n    del d[1]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r15-1-repro4b-ifexp-empty-dict", 'def f(cond):\n    d = [] if cond else {1: "a"}\n    del d[1]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r15-1-repro4c-ifexp-1elem-dict", 'def f(cond):\n    d = ["python3"] if cond else {1: "a"}\n    del d[1]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r15-1-repro4d-ifexp-str-dict", 'def f(cond):\n    d = "x" if cond else {1: "a"}\n    del d[1]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r15-1-repro4e-boolop-or-param-multi", 'def f(d):\n    x = d or ["python3", "script.py"]\n    del x[1]\n    subprocess.run(["env", *x, "node", "-e", "1"])\n'),
            ("i-r15-1-dict-bitor-merge-with-multi", 'def f(d1, d2, cond):\n    d = d1 | d2\n    if cond:\n        d = ["python3", "script.py"]\n    del d[1]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r15-1-dict-bitor-augassign-merge", 'def f(d2, cond):\n    d = {1: "a"}\n    d |= d2\n    if cond:\n        d = ["python3", "script.py"]\n    del d[1]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r15-1-merged-param-mult-1-del-idx0", 'def f(items, cond):\n    if cond:\n        items = ["python3", "script.py"]\n    rest = items * 1\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r15-1-merged-param-append-del-idx0", 'def f(rest, cond):\n    if cond:\n        rest = ["python3", "script.py"]\n    rest.append("arg")\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r15-1-unbound-global-merged-multi", 'def f(cond):\n    d = EXT_DICT if cond else ["python3", "script.py"]\n    del d[1]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("m-r15-2-hashable-slice-none-dict-del-full-then-key", 'd = {slice(None): "a", 1: "b"}\ndel d[:]\ndel d[1]\nsubprocess.run(["env", *d, "node", "-e", "1"])\n'),
        ):
            with self.subTest(r15_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # M-R15-1 & I-R15-1 benign guards: list-only ops (* n, * 1, append, ListComp, None merge) strip unknown_container.
        for label, src in (
            ("m-r15-1-del-then-mult-n-then-del-idx1-safe", 'def f(items, n):\n    del items[1]\n    rest = items * n\n    del rest[1]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("m-r15-1-del-then-mult-1-then-del-idx1-safe", 'def f(items):\n    del items[1]\n    rest = items * 1\n    del rest[1]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r15-1-none-merged-multi-del-idx0-safe", 'def f(cond):\n    rest = None\n    if cond:\n        rest = ["python3", "script.py"]\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r15-1-param-mult-int-then-multi-mult-safe", 'def f(n):\n    m = n * 2\n    rest = ["python3", "script.py"] * m\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r15-1-merged-param-mult-1-del-idx1-safe", 'def f(items, cond):\n    if cond:\n        items = ["python3", "script.py"]\n    rest = items * 1\n    del rest[1]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r15-1-merged-param-append-del-idx1-safe", 'def f(rest, cond):\n    if cond:\n        rest = ["python3", "script.py"]\n    rest.append("arg")\n    del rest[1]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r15-1-listcomp-del-idx1-safe", 'def f(xs):\n    rest = [x for x in xs]\n    del rest[1]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
        ):
            with self.subTest(r15_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R16-1: unknown_seq eliminates benign FPs on list-only ops (* 1, * 2, *= 1, *= 2, * n, +, +=) + del rest[1].
        for label, src in (
            ("i-r16-1-items-mult-1-del-idx1-safe", 'def f(items):\n    rest = items * 1\n    del rest[1]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r16-1-items-mult-2-del-idx1-safe", 'def f(items):\n    rest = items * 2\n    del rest[1]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r16-1-items-imult-1-del-idx1-safe", 'def f(items):\n    items *= 1\n    del items[1]\n    subprocess.run(["env", *items, "node -e 1"])\n'),
            ("i-r16-1-items-imult-2-del-idx1-safe", 'def f(items):\n    items *= 2\n    del items[1]\n    subprocess.run(["env", *items, "node -e 1"])\n'),
            ("i-r16-1-items-mult-n-del-idx1-safe", 'def f(items, n):\n    rest = items * n\n    del rest[1]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r16-1-a-add-b-del-idx1-safe", 'def f(a, b):\n    rest = a + b\n    del rest[1]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r16-1-a-iadd-b-del-idx1-safe", 'def f(a, b):\n    a += b\n    del a[1]\n    subprocess.run(["env", *a, "node -e 1"])\n'),
        ):
            with self.subTest(r16_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R16-2, I-R16-3, I-R16-4, M-R16-1: unknown_seq bypass closures, ImportFrom unknown symbols,
        # Python 3.12+ full-slice dict cmd_single_arg/cmd_seq, and unbound AugAssign _lookup_bound.
        for label, src in (
            ("i-r16-2-imult-n-del-idx0", 'def f(items, n):\n    items *= n\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r16-2-str-merged-mult-1-del-idx0", 'def f(items, cond):\n    if cond:\n        items = "x"\n    rest = items * 1\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r16-2-items-mult-0", 'def f(items):\n    rest = items * 0\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r16-2-str-merged-mult-0", 'def f(items, cond):\n    if cond:\n        items = "x"\n    rest = items * 0\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r16-2-str-merged-imult-0", 'def f(items, cond):\n    if cond:\n        items = "x"\n    items *= 0\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r16-2-str-merged-mult-n", 'def f(items, n, cond):\n    if cond:\n        items = "x"\n    rest = items * n\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r16-2-str-merged-imult-n", 'def f(items, n, cond):\n    if cond:\n        items = "x"\n    items *= n\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r16-2-items-mult-n-unpack", 'def f(items, n):\n    rest = items * n\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r16-2-str-merged-iadd-empty-del-idx0", 'def f(items, cond):\n    if cond:\n        items = "x"\n    items += ""\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r16-2-str-merged-add-other-del-idx0", 'def f(items, other, cond):\n    if cond:\n        items = "x"\n        other = "y"\n    rest = items + other\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r16-3-importfrom-ext-dict-merged-multi", 'from ext import EXT_DICT\ndef f(cond):\n    d = EXT_DICT if cond else ["python3", "script.py"]\n    del d[1]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r16-3-importfrom-d1-bitor-d2-merged-multi", 'from ext import D1, D2\ndef f(cond):\n    d = D1 | D2\n    if cond:\n        d = ["python3", "script.py"]\n    del d[1]\n    subprocess.run(["env", *d, "node", "-e", "1"])\n'),
            ("i-r16-4-full-slice-dict-single-arg-env-u", 'd = {slice(None): "a", "HOME": "b"}\ndel d[:]\nsubprocess.run(["env", "-u", *d, "node", "-e", "1"])\n'),
            ("m-r16-1-star-import-bitor-augassign-merged", 'from ext import *\nEXT_DICT |= [(2, "b")]\nif cond:\n    EXT_DICT = ["python3", "script.py"]\ndel EXT_DICT[1]\nsubprocess.run(["env", *EXT_DICT, "node", "-e", "1"])\n'),
        ):
            with self.subTest(r16_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # i-r16-4-full-slice-dict-tail-env-u: assert line 4 itself fires (not only line 3),
        # plus tail without "-e" so only the subprocess.run call triggers.
        hits_tail_env_u = ria.audit_no_node_eval_calls_source(
            'd = {slice(None): "a", "HOME": "b"}\n'
            'del d[:]\n'
            'tail = [*d, "node", "-e", "1"]\n'
            'subprocess.run(["env", "-u", *tail])\n',
            "tests/test_sample.py",
        )
        self.assertIn(4, {h["line"] for h in hits_tail_env_u}, hits_tail_env_u)
        hits_tail_split_e = ria.audit_no_node_eval_calls_source(
            'd = {slice(None): "a", "HOME": "b"}\n'
            'del d[:]\n'
            'tail = [*d, "node"]\n'
            'subprocess.run(["env", "-u", *tail, "-e", "1"])\n',
            "tests/test_sample.py",
        )
        self.assertEqual([h["line"] for h in hits_tail_split_e], [4], hits_tail_split_e)

        # I-R17-1 & I-R17-3: maybe_int gates dynamic mult on mixed str/list-or-int multipliers,
        # and _unbind_target falls back to module scope for star-imported / forward-defined globals.
        for label, src in (
            ("i-r17-1-f-str-or-0-mult-items", 'def f(items, cond):\n    n = "unused" if cond else 0\n    rest = items * n\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r17-1-f-sym-n-mult-items", 'def f(items, cond):\n    n = "unused" if cond else 0\n    rest = n * items\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r17-1-g-str-or-1-mult-items-del-idx0", 'def g(items, cond):\n    n = "unused" if cond else 1\n    rest = items * n\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r17-1-g-sym-n-mult-items-del-idx0", 'def g(items, cond):\n    n = "unused" if cond else 1\n    rest = n * items\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r17-1-h-list-or-1-mult-items-del-idx0", 'def h(items, cond):\n    n = ["python3", "script.py"] if cond else 1\n    rest = items * n\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r17-1-h-sym-n-mult-items-del-idx0", 'def h(items, cond):\n    n = ["python3", "script.py"] if cond else 1\n    rest = n * items\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r17-3-star-import-del-idx1", 'from ext import *\ndel EXT_DICT[1]\nsubprocess.run(["env", *EXT_DICT, "node", "-e", "1"])\n'),
            ("i-r17-3-star-import-del-full-slice", 'from ext import *\ndel EXT_DICT[:]\nsubprocess.run(["env", "-u", *EXT_DICT, "node", "-e", "1"])\n'),
            ("i-r17-3-forward-defined-global-del-idx0", 'def clear_and_run():\n    del EXT_LIST[0]\n    subprocess.run(["env", *EXT_LIST, "node", "-e", "1"])\nEXT_LIST = ["python3"]\nclear_and_run()\n'),
        ):
            with self.subTest(r17_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R17-2: Integer arithmetic (+ 1, + offset, += 1, * 0 + 1) never pollutes sequence multiplication.
        for label, src in (
            ("i-r17-2-f-n-mul-k-plus-1-safe", 'def f(n, k):\n    m = n * k + 1\n    rest = ["python3", "script.py"] * m\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r17-2-f-n-mul-k-plus-offset-safe", 'def f(n, k, offset):\n    m = n * k + offset\n    rest = ["python3", "script.py"] * m\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r17-2-g-n-mul-0-plus-1-safe", 'def g(n):\n    m = n * 0 + 1\n    rest = ["python3", "script.py"] * m\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r17-2-h-n-mul-k-iadd-1-safe", 'def h(n, k):\n    m = n * k\n    m += 1\n    rest = ["python3", "script.py"] * m\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r17-2-int-imult-k-safe", 'def p(k):\n    m = 1\n    m *= k\n    rest = ["python3", "script.py"] * m\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
        ):
            with self.subTest(r17_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R18-1, I-R18-2, I-R18-3, M-R18-1: AugAssign(Mult) delegation, operand-aware Mod/Sub/BitXor/BitAnd
        # & non-destructive Add shortcut, BoolOp(And) short-circuit propagation, and forward nonlocal fallback.
        for label, src in (
            ("i-r18-1-int-0-imult-list", 'n = 0\nn *= ["python3", "script.py"]\nsubprocess.run(["env", *n, "node", "-e", "1"])\n'),
            ("i-r18-1-int-0-imult-items", 'def f(items):\n    n = 0\n    n *= items\n    subprocess.run(["env", *n, "node", "-e", "1"])\n'),
            ("i-r18-1-int-1-imult-shell-str", 'n = 1\nn *= "node -e 1"\nos.system(n)\n'),
            ("i-r18-1-int-1-imult-node-list", 'n = 1\nn *= ["node"]\nn.append("-e")\nsubprocess.run(n)\n'),
            ("i-r18-1-str-or-0-imult-items", 'def f(items, cond):\n    n = "unused" if cond else 0\n    n *= items\n    subprocess.run(["env", *n, "node", "-e", "1"])\n'),
            ("i-r18-2-shell-iadd-str-mod", 'cmd = "node -e 1"\ncmd += " # %s" % "ok"\nos.system(cmd)\n'),
            ("i-r18-2-str-mod-add-shell", 'os.system(("echo %s; " % "ok") + "node -e 1")\n'),
            ("i-r18-2-shell-add-str-mod", 'cmd = "node -e 1" + (" # %s" % "ok")\nos.system(cmd)\n'),
            ("i-r18-2-node-list-iadd-str-mod", 'cmd = ["node"]\ncmd += "%s" % ""\ncmd.append("-e")\nsubprocess.run(cmd)\n'),
            ("i-r18-2-node-list-iadd-set-sub", 'cmd = ["node"]\ncmd += {1} - {1}\ncmd.append("-e")\nsubprocess.run(cmd)\n'),
            ("i-r18-2-items-iadd-fmt-mod-1-del-idx0", 'def f(items, fmt):\n    items += fmt % 1\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r18-2-items-iadd-set-sub-del-idx0", 'def f(items, s1, s2):\n    items += s1 - s2\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r18-2-long-pad-or-0-add-shell", 'def f(cond):\n    pad = ("a" * 300) if cond else 0\n    cmd = pad + "; node -e 1"\n    os.system(cmd)\n'),
            ("i-r18-2-mixed-shell-or-x-add-fmt-mod-1", 'def f(x, cond1, cond2):\n    cmd = "node -e 1" if cond1 else x\n    fmt = "%s" if cond2 else 0\n    os.system(cmd + (fmt % 1))\n'),
            ("i-r18-3-cmp-and-str-mult-list", 'def f(cond):\n    n = (cond == 1) and "unused"\n    rest = ["python3", "script.py"] * n\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r18-3-zero-and-str-mult-list", 'n = 0 and "unused"\nrest = ["python3", "script.py"] * n\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r18-3-zero-and-list-mult-list", 'n = 0 and ["a", "b"]\nrest = ["python3", "script.py"] * n\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r18-3-cond-and-str-mult-items", 'def f(items, cond):\n    n = cond and "unused"\n    rest = items * n\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r18-3-empty-list-and-str", 'n = [] and "unused"\nsubprocess.run(["env", *n, "node", "-e", "1"])\n'),
            ("m-r18-1-forward-defined-nonlocal-del-idx0", 'def outer():\n    def clear_and_run():\n        nonlocal EXT_LIST\n        del EXT_LIST[0]\n        subprocess.run(["env", *EXT_LIST, "node", "-e", "1"])\n    EXT_LIST = ["python3"]\n    clear_and_run()\nouter()\n'),
        ):
            with self.subTest(r18_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        for label, src in (
            ("i-r18-2-mod-int-mult-list-safe", 'def f(n):\n    m = n % 2\n    rest = ["python3", "script.py"] * m\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r18-3-cond-and-multi-list-del-idx0-safe", 'def f(cond):\n    rest = cond and ["python3", "script.py"]\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
        ):
            with self.subTest(r18_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R19-1, I-R19-2, M-R19-1: Removed maybe_int Add shortcuts, _UNK_TAGS in Mod/Sub/BitXor/BitAnd,
        # and empty-string ("str:") short-circuit propagation in BoolOp(And).
        for label, src in (
            ("i-r19-1-f1-items-iadd-1-and-str-mod", 'def f1(items):\n    s = 1 and ("%s" % "")\n    items += s\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-1-f2-items-iadd-str-mod-or-0", 'def f2(items, cond):\n    s = ("%s" % "") if cond else 0\n    items += s\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-1-f2-items-iadd-1-and-set-sub", 'def f2b(items):\n    items += 1 and ({1} - {1})\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-1-f2-items-iadd-1-and-empty-set", 'def f2c(items):\n    items += 1 and {*()}\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-1-f2-items-iadd-1-and-genexpr", 'def f2d(items):\n    items += 1 and (x for x in ())\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-1-f2-items-iadd-1-and-bytes", 'def f2e(items):\n    items += 1 and b""\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-1-f3-items-iadd-set-or-0-sub", 'def f3(items, s2, cond):\n    s1 = {1} if cond else 0\n    items += s1 - s2\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-1-f4-items1-iadd-then-add-items2", 'def f4(items1, items2):\n    items1 += 1 and ("%s" % "")\n    rest = items1 + items2\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r19-2-g1-chained-set-sub", 'def g1(items, s1, s2, s3):\n    items += (s1 - s2) - s3\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-2-g1-chained-set-bitxor", 'def g1b(items, s1, s2, s3):\n    items += (s1 ^ s2) ^ s3\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-2-g1-chained-set-bitand", 'def g1c(items, s1, s2, s3):\n    items += (s1 & s2) & s3\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-2-g2-chained-fmt-mod", 'def g2(items, fmt):\n    items += (fmt % 0) % 1\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-2-g3-add-fmt-mod", 'def g3(items, fmt1, fmt2):\n    items += (fmt1 + fmt2) % 1\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r19-2-g4-mult-fmt-mod", 'def g4(items, fmt):\n    items += (fmt * 1) % 1\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("m-r19-1-node-plus-empty-str-and-x-list", 'subprocess.run(["node" + ("" and "x"), "-e", "1"])\n'),
            ("m-r19-1-node-plus-empty-str-and-x-shell", 'os.system("node" + ("" and "x") + " -e 1")\n'),
        ):
            with self.subTest(r19_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R20-1, I-R20-2, I-R20-3, M-R20-2: BoolOp(And) cmd_empty on _UNK_TAGS, bytes constant lengths &
        # Mod before int guard, starred empty-str ("str:"), and direct Mod * 0 regressions.
        for label, src in (
            ("i-r20-1-f1-items1-and-1-add-items2", 'def f1(items1, items2):\n    s = items1 and 1\n    rest = items2 + s\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r20-1-f2-items2-iadd-items1-and-list", 'def f2(items1, items2):\n    items2 += items1 and ["python3", "script.py"]\n    del items2[0]\n    subprocess.run(["env", *items2, "node", "-e", "1"])\n'),
            ("i-r20-1-f3-single-add-items1-and-list", 'def f3(items1):\n    rest = ["python3"] + (items1 and ["a", "b"])\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r20-2-g-mod-str-mul-0", 'def g_mod_str(fmt):\n    rest = (fmt % "a") * 0\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r20-2-g-mod-tuple-mul-0", 'def g_mod_tuple(fmt):\n    rest = (fmt % ()) * 0\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r20-2-g-mod-lit-mul-0", 'def g_mod_lit():\n    rest = ("%s" % 1) * 0\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r20-2-g-mod-chain-mul-0", 'def g_mod_chain(fmt):\n    rest = ((fmt % "a") % 1) * 0\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r20-2-g-add-and-bytes", 'def g_add_and_bytes(items):\n    rest = items + (1 and b"")\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r20-2-g-add-bytes", 'def g_add_bytes(items):\n    rest = items + b""\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r20-2-g-add-bytes-mod", 'def g_add_bytes_mod(items, fmt):\n    rest = items + (fmt % ())\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r20-3-star-empty-str-and-python3", 'subprocess.run(["env", *("" and "python3"), "node", "-e", "1"])\n'),
            ("i-r20-3-env-iadd-empty-str-and-python3", 'cmd = ["env"]\ncmd += ("" and "python3")\ncmd.append("node")\ncmd.append("-e")\ncmd.append("1")\nsubprocess.run(cmd)\n'),
            ("i-r20-3-env-u-star-empty-str-and-x", 'subprocess.run(["env", "-u", *("" and "x"), "HOME", "node", "-e", "1"])\n'),
            ("i-r20-3-env-star-empty-str-lit", 'subprocess.run(["env", *"", "node", "-e", "1"])\n'),
            ("i-r20-3-env-star-str-mul-0", 'subprocess.run(["env", *("a" * 0), "node", "-e", "1"])\n'),
            ("m-r20-2-direct-mod-nested-mul-0", 'def g_mod_nested(fmt):\n    rest = ((fmt % 0) % 1) * 0\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("m-r20-2-direct-mod-add-mul-0", 'def g_mod_add(fmt1, fmt2):\n    rest = ((fmt1 + fmt2) % 1) * 0\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("m-r20-2-direct-mod-mul-mul-0", 'def g_mod_mul(fmt):\n    rest = ((fmt * 1) % 1) * 0\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
        ):
            with self.subTest(r20_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R20-1, I-R20-3, M-R20-1 benign 0-FP guards.
        for label, src in (
            ("i-r20-1-cond-and-1-mult-list-del-idx0-safe", 'def f(cond):\n    m = cond and 1\n    rest = ["python3", "script.py"] * m\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r20-3-empty-str-or-multi-del-idx0-safe", 'def f(cond):\n    x = "" if cond else ["python3", "script.py"]\n    del x[0]\n    subprocess.run(["env", *x, "node -e 1"])\n'),
            ("i-r20-3-empty-str-or-single-del-idx1-safe", 'def f(cond):\n    x = "" if cond else ["python3"]\n    del x[1]\n    subprocess.run(["env", *x, "node -e 1"])\n'),
            ("m-r20-1-list-or-int-const-add-del-idx0-safe", 'def f(cond, n, k):\n    x = ["python3", "script.py"] if cond else (n * k + 1)\n    if cond:\n        del x[0]\n        subprocess.run(["env", *x, "node -e 1"])\n'),
        ):
            with self.subTest(r20_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R21-1, I-R21-2, I-R21-3, I-R21-4: 1-char/>=2-char string tags in Pass A/B/C,
        # visit_AugAssign(ast.Mod), str_long for >256-char strings, and BoolOp(And) cmd_seq/_UNK_TAGS.
        long_fmt = ("a" * 260) + "%s"
        for label, src in (
            ("i-r21-1-star-empty-or-1char-str-del-idx0", 'def f(cond):\n    s = "" if cond else "a"\n    rest = [*s]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r21-1-star-1char-mul-n-del-idx0", 'def f(n):\n    s = "a" * n\n    rest = [*s]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r21-1-tail-home-star-1char-del-idx1", 'def f(cond):\n    s = "" if cond else "a"\n    tail = ["HOME", *s]\n    del tail[1]\n    subprocess.run(["env", "-u", *tail, "node", "-e", "1"])\n'),
            ("i-r21-1-env-u-star-1char-str", 'subprocess.run(["env", "-u", *"x", "node", "-e", "1"])\n'),
            ("i-r21-2-bytes-imod-items-iadd-del-idx0", 'def g(items):\n    fmt = b"%s"\n    fmt %= b""\n    items += fmt\n    del items[0]\n    subprocess.run(["env", *items, "node", "-e", "1"])\n'),
            ("i-r21-2-bytes-imod-single-list-iadd-del-idx0", 'fmt = b"%s"\nfmt %= b""\ncmd = ["python3"]\ncmd += fmt\ndel cmd[0]\nsubprocess.run(["env", *cmd, "node", "-e", "1"])\n'),
            ("i-r21-2-shell-str-imod-preserves-shell", 'cmd = "node -e 1; # %s"\ncmd %= "ok"\nos.system(cmd)\n'),
            ("i-r21-3-long-fmt-or-0-mod-1-mul-0", f'def g(cond):\n    fmt = "{long_fmt}" if cond else 0\n    rest = (fmt % 1) * 0\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r21-3-str-mul-257-mul-0", 'rest = ("a" * 257) * 0\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r21-3-str-long-iadd-mul-0", 'pad = "a" * 260\npad += "x"\nrest = pad * 0\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r21-3-str-iadd-unknown-mul-0", 'def f(x):\n    s = "a"\n    s += x\n    rest = s * 0\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r21-3-shell-prefix-iadd-unknown", 'def f(x):\n    s = "node -e "\n    s += x\n    os.system(s)\n'),
            ("i-r21-3-bytearray-mul-mod-float-del-idx0", 'def f(n, k):\n    x = n * k % 1.0\n    del x[0]\n    subprocess.run(["env", *x, "node", "-e", "1"])\n'),
            ("i-r21-3-shell-str-binop-mod-preserves-shell", 'os.system("node -e 1; # %s" % "ok")\n'),
            ("i-r21-4-listcomp-and-list", 'def f(xs):\n    rest = [x for x in xs] and ["python3", "script.py"]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r21-4-listcomp-and-1-add-items2", 'def f(xs, items2):\n    s = [x for x in xs] and 1\n    rest = items2 + s\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r21-4-vararg-and-list", 'def f(*args):\n    rest = args and ["python3", "script.py"]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r21-4-items-add-bytes-and-list", 'def g(items):\n    rest = (items + b"") and ["python3", "script.py"]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r21-4-node-plus-str-mod-and-x-list", 'subprocess.run(["node" + (("%s" % "") and "x"), "-e", "1"])\n'),
            ("i-r21-4-node-plus-str-mod-and-x-shell", 'os.system("node" + (("%s" % "") and "x") + " -e 1")\n'),
            ("i-r21-4-node-plus-cond-and-x-list", 'def h(cond):\n    subprocess.run(["node" + (cond and "x"), "-e", "1"])\n'),
        ):
            with self.subTest(r21_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R21-1 / I-R21-3 benign 0-FP guards (>=2-char str unpack & non-format float-modulo).
        for label, src in (
            ("i-r21-1-env-u-star-2char-str-safe", 'subprocess.run(["env", "-u", *"xy", "node", "-e", "1"])\n'),
            ("i-r21-3-str-long-star-del-idx0-safe", 's = "a" * 260\nrest = [*s]\ndel rest[0]\nsubprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r21-3-int-const-add-mod-float-safe", 'def f(cond, n, k):\n    x = ["python3", "script.py"] if cond else ((n * k + 1) % 1.0)\n    if cond:\n        del x[0]\n        subprocess.run(["env", *x, "node -e 1"])\n'),
            ("i-r21-3-int-mod-float-safe", 'def f(cond):\n    x = ["python3", "script.py"] if cond else (10 % 3.5)\n    if cond:\n        del x[0]\n        subprocess.run(["env", *x, "node -e 1"])\n'),
            ("i-r21-3-float-mod-float-safe", 'def f(cond):\n    x = ["python3", "script.py"] if cond else (1.5 % 0.5)\n    if cond:\n        del x[0]\n        subprocess.run(["env", *x, "node -e 1"])\n'),
        ):
            with self.subTest(r21_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

    def test_ast_ratchet_node_eval_string_templates_and_sets(self):
        # I-R2-3: _NoNodeEvalVisitor template & string bypasses (long shell string > 256 B,
        #         truncated Name str vals, f"{shutil.which('node')} -e 1", "node -e " + code,
        #         chained node = cmd = [node]).
        long_pad = "x" * 300
        i_r2_3_cases = [
            (
                "long-shell-str-over-256",
                f'cmd = "node -e {long_pad}"\nsubprocess.run(cmd, shell=True)\n',
            ),
            (
                "many-str-branches-node-not-truncated",
                "import shutil, subprocess\n"
                + "".join(f'if c{i}:\n    n = "a{i}"\n' for i in range(10))
                + 'else:\n    n = shutil.which("node")\n'
                + 'subprocess.run(f"{n} -e 1", shell=True)\n',
            ),
            (
                "fstring-direct-which-call",
                'import shutil, subprocess\nsubprocess.run(f"{shutil.which(\'node\')} -e 1", shell=True)\n',
            ),
            (
                "str-binop-plus-dynamic-rhs",
                'subprocess.run("node -e " + code, shell=True)\n',
            ),
            (
                "str-binop-dynamic-lhs-plus-shell",
                'subprocess.run(prefix + " && node -p 1", shell=True)\n',
            ),
            (
                "chained-assign-node-cmd-self-rebind",
                'import shutil\nnode = shutil.which("node")\nnode = cmd = [node]\ncmd.append("-e")\n',
            ),
        ]
        for label, src in i_r2_3_cases:
            with self.subTest(i_r2_3=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R3-3: _resolve_template_strings hoists hazardous representatives ahead of benign vals.
        ten_branch_n = (
            "if c0:\n    n = 'a0'\n"
            + "".join(f"elif c{i}:\n    n = 'a{i}'\n" for i in range(1, 10))
            + "else:\n    n = 'node'\n"
            + 'os.system(f"{n} -e 1")\n'
        )
        four_by_four = (
            "if c0:\n    n = 'a0'\nelif c1:\n    n = 'a1'\nelif c2:\n    n = 'a2'\nelse:\n    n = 'node'\n"
            "if d0:\n    f = 'b0'\nelif d1:\n    f = 'b1'\nelif d2:\n    f = 'b2'\nelse:\n    f = '-e'\n"
            'os.system(f"{n} {f} 1")\n'
        )
        ten_branch_shell = (
            "if c0:\n    c = 'a0'\n"
            + "".join(f"elif c{i}:\n    c = 'a{i}'\n" for i in range(1, 10))
            + "else:\n    c = 'node -e 1'\n"
            + "os.system(c)\n"
        )
        for label, src in (
            ("10-branch-n-fstring", ten_branch_n),
            ("4x4-n-f-fstring", four_by_four),
            ("10-branch-shell-cmd", ten_branch_shell),
        ):
            with self.subTest(i_r3_3=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(len(hits), 1, f"{label}: {hits}")
                self.assertEqual(hits[0]["kind"], "node_eval")

        # I-R4-3: Shared _prioritize_template_vals across IfExp and BoolOp(Or).
        eight_benign_n = (
            "if c0:\n    n = 'a0'\n"
            + "".join(f"elif c{i}:\n    n = 'a{i}'\n" for i in range(1, 7))
            + "else:\n    n = 'a7'\n"
        )
        for label, tail in (
            ("ifexp-fstring", 'os.system(f"{n if cond else \'node\'} -e 1")\n'),
            ("boolop-or-fstring", 'os.system(f"{n or \'node\'} -e 1")\n'),
            ("ifexp-binop-add", 'os.system((n if cond else "node") + " -e 1")\n'),
        ):
            with self.subTest(i_r4_3_bad=label):
                hits = ria.audit_no_node_eval_calls_source(
                    eight_benign_n + tail, "tests/test_sample.py"
                )
                self.assertEqual(len(hits), 1, f"{label}: {hits}")
                self.assertEqual(hits[0]["kind"], "node_eval")

        # M-R5-2: env_exe bucket prioritized in _prioritize_template_vals.
        ten_branch_env = (
            "if c0:\n    e = 'a0'\n"
            + "".join(f"elif c{i}:\n    e = 'a{i}'\n" for i in range(1, 10))
            + "else:\n    e = '/usr/bin/env'\n"
            + 'os.system(f"{e} node -e 1")\n'
        )
        env_pri_hits = ria.audit_no_node_eval_calls_source(ten_branch_env, "tests/test_sample.py")
        self.assertEqual(len(env_pri_hits), 1, env_pri_hits)
        self.assertEqual(env_pri_hits[0]["kind"], "node_eval")

        # M-R6-1: visit_AugAssign string concat prioritization & stale node_flag clearing.
        eight_benign_plus_node = (
            "if c0:\n    cmd = 'a0'\n"
            + "".join(f"elif c{i}:\n    cmd = 'a{i}'\n" for i in range(1, 8))
            + "else:\n    cmd = 'node'\n"
            + 'cmd += " -e 1"\nos.system(cmd)\n'
        )
        for label, src in (
            ("which-node-str-iadd", 'import shutil\ncmd = shutil.which("node")\ncmd += " -e 1"\nos.system(cmd)\n'),
            ("8-benign-plus-node-str-iadd", eight_benign_plus_node),
            ("param-str-iadd-shell-eval", 'def f(x):\n    x += " && node -e 1"\n    os.system(x)\n'),
            ("which-node-str-iadd-empty-preserves", 'import shutil\ncmd = shutil.which("node")\ncmd += ""\nsubprocess.run([cmd, "-e", "1"])\n'),
        ):
            with self.subTest(m_r6_1_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        stale_flag_src = 'flag = "-e"\nflag += "xperimental-modules"\nsubprocess.run(["node", flag, "script.js"])\n'
        self.assertEqual(
            ria.audit_no_node_eval_calls_source(stale_flag_src, "tests/test_sample.py"),
            [],
        )

        # I-R8-1: Huge integer string/list multiplication never raises OverflowError.
        for label, src in (
            ("empty-str-huge-mult-binop", 'if False:\n    x = "" * 100000000000000000000\n'),
            ("empty-str-huge-mult-augassign", 's = ""\ns *= 100000000000000000000\n'),
            ("nonempty-str-huge-mult", 'x = "a" * 100000000000000000000\n'),
            ("list-huge-mult", 'x = ["a"] * 100000000000000000000\n'),
        ):
            with self.subTest(i_r8_1_no_crash=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R9-3: Dynamic string multiplication (* n / *= n) covers k in {2, 3}.
        for label, src in (
            ("dyn-str-mult-binop-eval", 'n = 2\nsubprocess.run(["node", ("-" * n) + "eval", "1"])\n'),
            ("dyn-str-mult-augassign-eval", 'n = 2\ns = "-"\ns *= n\nsubprocess.run(["node", s + "eval", "1"])\n'),
            ("dyn-str-mult-fstring-eval", 'n = 2\nos.system(f"node {\'-\' * n}eval 1")\n'),
        ):
            with self.subTest(i_r9_3_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R22-1..I-R22-4 & M-R22-1: __LONG__ vs __EXPR__ concrete lengths, _MOD_PRESERVED_STR_TAGS,
        # symmetric AugAssign(Add) unknown/str_long LHS, Set/SetComp & set ops, and all-dash *"-"/--".
        for label, src in (
            ("i-r22-1-fstring-star-del-idx0", 'def f(x):\n    s = f"{x}"\n    rest = [*s]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r22-1-a-plus-x-star-del-idx0", 'def f(x):\n    s = "a" + x\n    rest = [*s]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r22-1-a-iadd-x-star-del-idx0", 'def f(x):\n    s = "a"\n    s += x\n    rest = [*s]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r22-1-empty-plus-x-star-del-idx0", 'def f(x):\n    s = "" + x\n    rest = [*s]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r22-1-env-u-star-a-plus-x", 'def f(x):\n    subprocess.run(["env", "-u", *("a" + x), "node", "-e", "1"])\n'),
            ("i-r22-1-env-u-star-fstring-x", 'def f(x):\n    subprocess.run(["env", "-u", *f"{x}", "node", "-e", "1"])\n'),
            ("i-r22-1-node-plus-fstring-and-x", 'def f(x):\n    subprocess.run(["node" + (f"{x}" and "x"), "-e", "1"])\n'),
            ("i-r22-1-fstring-and-list", 'def f(x):\n    rest = f"{x}" and ["python3", "script.py"]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r22-1-fstring-mul-40-and-list", 'def f(x):\n    rest = (f"{x}" * 40) and ["python3", "script.py"]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r22-1-long-or-unk-plus-1char-del-idx0", 'def f(cond, x):\n    s = ("a" * 260) if cond else x\n    rest = [*(s + "b")]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r22-2-imod-eval-flag", 'flag = "--eval=%s"\nflag %= "1"\nsubprocess.run(["node", flag])\n'),
            ("i-r22-2-imod-node-path", 'exe = "%s/node"\nexe %= "/usr/bin"\nsubprocess.run([exe, "-e", "1"])\n'),
            ("i-r22-2-imod-node-literal", 'exe = "node"\nexe %= ()\nsubprocess.run([exe, "-e", "1"])\n'),
            ("i-r22-2-imod-env-assign", 'assign = "FOO=%s"\nassign %= "1"\nsubprocess.run(["env", "--", assign, "node", "-e", "1"])\n'),
            ("i-r22-2-binop-mod-eval-flag", 'subprocess.run(["node", "--eval=%s" % "1"])\n'),
            ("i-r22-2-binop-mod-node-path", 'subprocess.run(["%s/node" % "/usr/bin", "-e", "1"])\n'),
            ("i-r22-2-binop-mod-env-assign", 'subprocess.run(["env", "FOO=%s" % "1", "node", "-e", "1"])\n'),
            ("i-r22-3-long-iadd-slash-node", 'pad = "a" * 260\npad += "/node"\nsubprocess.run([pad, "-e", "1"])\n'),
            ("i-r22-3-long-iadd-shell-chain", 'pad = "a" * 260\npad += "; node "\npad += "-e 1"\nos.system(pad)\n'),
            ("i-r22-3-unknown-iadd-slash-node", 'def f(prefix):\n    prefix += "/node"\n    subprocess.run([prefix, "-e", "1"])\n'),
            ("i-r22-3-unknown-iadd-shell-chain", 'def f(prefix):\n    prefix += "; node "\n    prefix += "-e 1"\n    os.system(prefix)\n'),
            ("i-r22-4-setcomp-and-list", 'def f(xs):\n    rest = {x for x in xs} and ["python3", "script.py"]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r22-4-empty-star-set-and-list", 'rest = {*()} and ["python3", "script.py"]\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r22-4-env-star-empty-set", 'subprocess.run(["env", *{*()}, "node", "-e", "1"])\n'),
            ("i-r22-4-set-sub-and-list", 'rest = ({1} - {1}) and ["python3", "script.py"]\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r22-4-env-star-set-sub", 'subprocess.run(["env", *({1} - {1}), "node", "-e", "1"])\n'),
            ("i-r22-4-set-isub", 's = {1}\ns -= {1}\nsubprocess.run(["env", *s, "node", "-e", "1"])\n'),
            ("i-r22-4-set-ixor", 's = {1}\ns ^= {1}\nsubprocess.run(["env", *s, "node", "-e", "1"])\n'),
            ("i-r22-4-set-iand", 's = {1}\ns &= {2}\nsubprocess.run(["env", *s, "node", "-e", "1"])\n'),
            ("i-r22-4-empty-set-bitor", 'subprocess.run(["env", *({*()} | {*()}), "node", "-e", "1"])\n'),
            ("m-r22-1-env-star-single-dash", 'subprocess.run(["env", *"-", "node", "-e", "1"])\n'),
            ("m-r22-1-env-star-double-dash", 'subprocess.run(["env", *"--", "node", "-e", "1"])\n'),
        ):
            with self.subTest(r22_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # R22 benign 0-FP guards.
        for label, src in (
            ("i-r22-1-env-star-fstring-safe", 'def f(x):\n    subprocess.run(["env", *f"{x}", "node -e 1"])\n'),
            ("i-r22-1-env-u-star-fstring-python-safe", 'def f(x):\n    subprocess.run(["env", "-u", *f"{x}", "python3", "node -e 1"])\n'),
            ("i-r22-1-long-plus-x-del-idx0-safe", 'pad = "a" * 260\nrest = [*(pad + "x")]\ndel rest[0]\nsubprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r22-1-a-plus-long-del-idx0-safe", 'rest = [*("a" + ("b" * 260))]\ndel rest[0]\nsubprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r22-4-nonempty-set-and-list-safe", 'rest = {1} and ["python3", "script.py"]\nsubprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r22-4-nonempty-set-bitor-and-list-safe", 'rest = ({1} | {2}) and ["python3", "script.py"]\nsubprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r22-4-int-sub-float-safe", 'def f(cond):\n    x = ["python3", "script.py"] if cond else (10 - 3.5)\n    if cond:\n        del x[0]\n        subprocess.run(["env", *x, "node -e 1"])\n'),
            ("i-r22-4-n-mul-k-sub-1-safe", 'def f(n, k):\n    m = n * k - 1\n    rest = ["python3", "script.py"] * m\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("m-r22-1-env-star-dash-i-safe", 'subprocess.run(["env", *"-i", "node", "-e", "1"])\n'),
            ("m-r22-1-env-dd-star-dash-safe", 'subprocess.run(["env", "--", *"-", "node", "-e", "1"])\n'),
        ):
            with self.subTest(r22_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R23-1..I-R23-4 & M-R23-1: tightened __LONG__/format_spec, mixed concrete+unknown
        # templates/AugAssign, complete %/%= template & tag propagation, order-insensitive Set &
        # monotone set ops, and >256-char all_dash_str/node_flag/env_assign repetitions.
        for label, src in (
            ("i-r23-1-a-plus-fstring-mul-32-env-u", 'def f(x):\n    s = "a" + (f"{x}" * 32)\n    subprocess.run(["env", "-u", *s, "node", "-e", "1"])\n'),
            ("i-r23-1-a-plus-fstring-mul-32-del-idx0", 'def g(x):\n    s = "a" + (f"{x}" * 32)\n    rest = [*s]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r23-1-long-or-int-fstring-env-u", 'def f(cond):\n    x = ("a" * 260) if cond else 1\n    subprocess.run(["env", "-u", *f"{x}", "node", "-e", "1"])\n'),
            ("i-r23-1-long-or-int-fstring-del-idx0", 'def g(cond):\n    x = ("a" * 260) if cond else 1\n    rest = [*f"{x}"]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r23-1-long-format-spec-dot1-env-u", 's = "a" * 260\nsubprocess.run(["env", "-u", *f"{s:.1}", "node", "-e", "1"])\n'),
            ("i-r23-1-long-format-spec-dot0-and", 's = "a" * 260\nrest = f"{s:.0}" and ["python3", "script.py"]\nsubprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r23-1-dd-or-int-fstring-shell", 'def f(cond):\n    sep = "--" if cond else 1\n    os.system(f"node {sep} -e 1")\n'),
            ("i-r23-2-c-iadd-ab-or-suffix-del-idx0", 'def f(cond, suffix):\n    s = "c"\n    s += ("ab" if cond else suffix)\n    rest = [*s]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r23-2-ab-or-prefix-iadd-c-env-u", 'def f(cond, prefix):\n    s = "ab" if cond else prefix\n    s += "c"\n    subprocess.run(["env", "-u", *s, "node", "-e", "1"])\n'),
            ("i-r23-2-aa-or-x-plus-b-del-idx0", 'def f(cond, x):\n    s = "aa" if cond else x\n    rest = [*(s + "b")]\n    del rest[0]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r23-2-fstring-aa-or-x-and-list", 'def g(cond, x):\n    rest = f"{\'aa\' if cond else x}" and ["python3", "script.py"]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r23-2-dd-or-suffix-fstring-shell", 'def h(cond, suffix):\n    sep = "--" if cond else suffix\n    os.system(f"node {sep} -e 1")\n'),
            ("i-r23-3-mod-node-plus-eval-shell", 'os.system(("%s/node" % "/usr/bin") + " -e 1")\n'),
            ("i-r23-3-fstring-mod-node-shell", 'os.system(f"{\'%s/node\' % \'/usr/bin\'} -e 1")\n'),
            ("i-r23-3-node-plus-mod-eval-shell", 'os.system("node " + ("--eval=%s" % "1"))\n'),
            ("i-r23-3-fstring-node-mod-eval-shell", 'os.system(f"node {\'--eval=%s\' % \'1\'}")\n'),
            ("i-r23-3-node-iadd-mod-eval-shell", 'cmd = "node "\ncmd += ("--eval=%s" % "1")\nos.system(cmd)\n'),
            ("i-r23-3-env-dd-mod-empty-tuple", 'subprocess.run(["env", "--" % (), "node", "-e", "1"])\n'),
            ("i-r23-3-env-dd-imod-empty-tuple", 'sep = "--"\nsep %= ()\nsubprocess.run(["env", sep, "node", "-e", "1"])\n'),
            ("i-r23-3-env-u-star-mod-1char", 'subprocess.run(["env", "-u", *("%s" % "a"), "node", "-e", "1"])\n'),
            ("i-r23-3-env-u-star-imod-1char", 'arg = "%s"\narg %= "a"\nsubprocess.run(["env", "-u", *arg, "node", "-e", "1"])\n'),
            ("i-r23-4-set-dash-i", 'subprocess.run(["env", *{"-i"}, "node", "-e", "1"])\n'),
            ("i-r23-4-set-dd", 'subprocess.run(["env", *{"--"}, "node", "-e", "1"])\n'),
            ("i-r23-4-set-dash-u", 'subprocess.run(["env", *{"-u"}, "HOME", "node", "-e", "1"])\n'),
            ("i-r23-4-set-env-assign", 'subprocess.run(["env", *{"FOO=1"}, "node", "-e", "1"])\n'),
            ("i-r23-4-set-node-exe", 'subprocess.run([*{"node"}, "-e", "1"])\n'),
            ("i-r23-4-set-eval-flag", 'subprocess.run(["node", *{"-e"}, "1"])\n'),
            ("i-r23-4-set-env-exe", 'subprocess.run([*{"env"}, "node", "-e", "1"])\n'),
            ("i-r23-4-set-multi-env-opts", 'subprocess.run(["env", *{"-i", "-v"}, "node", "-e", "1"])\n'),
            ("i-r23-4-set-star-dd-and-eval", 'dd = ("--",)\nsubprocess.run(["node", *{*dd, "--eval=1"}])\n'),
            ("i-r23-4-env-u-set-sub", 'subprocess.run(["env", "-u", *({"HOME", "PATH"} - {"PATH"}), "node", "-e", "1"])\n'),
            ("i-r23-4-env-u-set-xor", 'subprocess.run(["env", "-u", *({"HOME"} ^ {"HOME", "PATH"}), "node", "-e", "1"])\n'),
            ("i-r23-4-env-u-set-and", 'subprocess.run(["env", "-u", *({"HOME", "PATH"} & {"HOME"}), "node", "-e", "1"])\n'),
            ("i-r23-4-env-u-set-isub", 's = {"HOME", "PATH"}\ns -= {"PATH"}\nsubprocess.run(["env", "-u", *s, "node", "-e", "1"])\n'),
            ("i-r23-4-env-u-branch-empty-or-home-bitor", 'def f(cond):\n    s = ({*()} if cond else {"HOME"}) | ({*()} if cond else {"HOME"})\n    subprocess.run(["env", "-u", *s, "node", "-e", "1"])\n'),
            ("i-r23-4-branch-set-or-0-sub", 'def f(cond):\n    a = {1} if cond else 0\n    b = {1} if cond else 0\n    s = a - b\n    subprocess.run(["env", *s, "node", "-e", "1"])\n'),
            ("i-r23-4-branch-set-or-0-isub", 'def f(cond):\n    s = {1} if cond else 0\n    s -= ({1} if cond else 0)\n    subprocess.run(["env", *s, "node", "-e", "1"])\n'),
            ("i-r23-4-branch-empty-set-or-x-bitor", 'def f(cond, x):\n    a = {*()} if cond else x\n    b = {*()} if cond else x\n    s = a | b\n    subprocess.run(["env", *s, "node", "-e", "1"])\n'),
            ("i-r23-4-branch-empty-set-or-x-ibitor", 'def f(cond, x):\n    s = {*()} if cond else x\n    s |= ({*()} if cond else x)\n    subprocess.run(["env", *s, "node", "-e", "1"])\n'),
            ("m-r23-1-dash-mul-257", 'subprocess.run(["env", *("-" * 257), "node", "-e", "1"])\n'),
            ("m-r23-1-dash-mul-257-mul-2", 'd = "-" * 257\nsubprocess.run(["env", *(d * 2), "node", "-e", "1"])\n'),
            ("m-r23-1-dash-mul-257-plus-dash", 'd = "-" * 257\nsubprocess.run(["env", *(d + "-"), "node", "-e", "1"])\n'),
            ("m-r23-1-eval-prefix-mul-50", 'subprocess.run(["node", "--eval=1//" * 50])\n'),
            ("m-r23-1-env-assign-mul-100", 'subprocess.run(["env", "FOO=" * 100, "node", "-e", "1"])\n'),
        ):
            with self.subTest(r23_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # R23 benign 0-FP guards.
        for label, src in (
            ("i-r23-4-node-set-dd-foo-before-eval-safe", 'subprocess.run(["node", *{"--", "foo"}, "-e", "1"])\n'),
            ("i-r23-4-env-set-dd-foo-before-node-safe", 'subprocess.run(["env", *{"--", "foo"}, "node", "-e", "1"])\n'),
            ("i-r23-4-int-n-sub-k-mult-list-safe", 'def f(n, k):\n    m = n - k\n    rest = ["python3", "script.py"] * m\n    del rest[0]\n    subprocess.run(["env", *rest, "node -e 1"])\n'),
            ("i-r23-4-int-bitor-mult-list-safe", 'm = 1 | 2\nrest = ["python3", "script.py"] * m\ndel rest[0]\nsubprocess.run(["env", *rest, "node -e 1"])\n'),
            ("m-r23-1-short-eval-flag-mul-2-safe", 'subprocess.run(["node", "-e" * 2])\n'),
        ):
            with self.subTest(r23_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")

        # I-R24-1 & I-R24-2: never let __LONG__ evict __EXPR__ at _MAX_TEMPLATE_COMBOS, and
        # preserve unknown_seq on BitOr / AugAssign(BitOr) when both operands also have _SET_OP_TAGS.
        r24_seven_branches = (
            '    if c1:\n        s = "11"\n'
            '    elif c2:\n        s = "22"\n'
            '    elif c3:\n        s = "33"\n'
            '    elif c4:\n        s = "44"\n'
            '    elif c5:\n        s = "55"\n'
            '    elif c6:\n        s = "66"\n'
            '    elif c7:\n        s = "77"\n'
            '    elif c8:\n        s = f"{x}"\n'
            '    else:\n        s = "z" * 260\n'
        )
        r24_seven_a = (
            '    if c1:\n        a = "11"\n'
            '    elif c2:\n        a = "22"\n'
            '    elif c3:\n        a = "33"\n'
            '    elif c4:\n        a = "44"\n'
            '    elif c5:\n        a = "55"\n'
            '    elif c6:\n        a = "66"\n'
            '    elif c7:\n        a = "77"\n'
            '    else:\n        a = f"{x}"\n'
        )
        for label, src in (
            ("i-r24-1-name-add-long-no-evict-expr", f'def f(c1, c2, c3, c4, c5, c6, c7, c8, x):\n{r24_seven_branches}    subprocess.run(["env", "-u", *(s + "b"), "node", "-e", "1"])\n'),
            ("i-r24-1-augassign-cur-long-no-evict-expr", f'def f(c1, c2, c3, c4, c5, c6, c7, c8, x):\n{r24_seven_branches}    s += "b"\n    subprocess.run(["env", "-u", *s, "node", "-e", "1"])\n'),
            ("i-r24-1-augassign-rhs-long-no-evict-expr", f'def f(c1, c2, c3, c4, c5, c6, c7, c8, x):\n{r24_seven_branches}    t = "b"\n    t += s\n    subprocess.run(["env", "-u", *t, "node", "-e", "1"])\n'),
            ("i-r24-1-ifexp-long-no-evict-expr", f'def f(c1, c2, c3, c4, c5, c6, c7, c8, x):\n{r24_seven_a}    subprocess.run(["env", "-u", *((a if c8 else ("z" * 260)) + "b"), "node", "-e", "1"])\n'),
            ("i-r24-1-boolop-or-unk-and-long-no-evict-expr", 'def f(x):\n    subprocess.run(["env", "-u", *(("11" or "22" or "33" or "44" or "55" or "66" or "77" or x or ("z" * 260)) + "b"), "node", "-e", "1"])\n'),
            ("i-r24-2-bitor-set-and-unknown-seq", 'def f(cond, s1, s2):\n    u = s1 - s2\n    a = {1} if cond else u\n    b = {2} if cond else u\n    s = a | b\n    rest = s and ["python3", "script.py"]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r24-2-ibitor-set-and-unknown-seq", 'def g(cond, s1, s2):\n    u = s1 - s2\n    s = {1} if cond else u\n    s |= ({2} if cond else u)\n    rest = s and ["python3", "script.py"]\n    subprocess.run(["env", *rest, "node", "-e", "1"])\n'),
            ("i-r25-1-name-fstring-or-long-in-set", 'def f(cond, x):\n    s = f"{x}" if cond else ("a" * 260)\n    t = f"{s}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
            ("i-r25-1-name-unk-or-long-in-set", 'def f2(cond, x):\n    s = x if cond else ("a" * 260)\n    t = f"{s}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
            ("i-r25-1-inline-unk-or-long-in-set", 'def f2b(cond, x):\n    t = f"{x if cond else (\'a\' * 260)}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
            ("i-r25-1-ifexp-fstring-or-long-in-set", 'def g(cond, x):\n    t = f"{f\'{x}\' if cond else (\'a\' * 260)}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
            ("i-r25-1-boolop-or-fstring-unk-long-in-set", 'def h(x, y):\n    t = f"{f\'{y}\' or x or (\'a\' * 260)}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
        ):
            with self.subTest(r24_r25_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # I-R26-1, I-R26-2, M-R26-1..3: defer benign __LONG__ behind non_long in
        # _prioritize_template_vals, route Add/JoinedStr products through it, unify
        # _placeholders_for_tags / _template_vals_from_tags, and test AugAssign(Add) Hunk 4.
        r26_four_a = (
            '    if c1:\n        a = "11"\n'
            '    elif c2:\n        a = "22"\n'
            '    elif c3:\n        a = "33"\n'
            '    elif c4:\n        a = "44"\n'
        )
        for label, src in (
            ("i-r26-1-1a-add-product-long-deferred", f'def f_add(c1, c2, c3, c4, c5, x, y):\n{r26_four_a}    else:\n        a = f"{{x}}"\n    b = f"{{y}}" if c5 else ("w" * 260)\n    subprocess.run(["env", "-u", *(a + b), "node", "-e", "1"])\n'),
            ("i-r26-1-1b-fstr-product-long-deferred", f'def f_fstr(c1, c2, c3, c4, c5, x):\n{r26_four_a}    else:\n        a = "h"\n    s = f"{{a}}{{x if c5 else (\'w\' * 260)}}"\n    subprocess.run(["env", "-u", *s, "node", "-e", "1"])\n'),
            ("i-r26-1-1c-shell-add-prioritized", 'def f_shell_add(c1, c2, c3, c4, c5, x):\n    if c1:\n        a = "11"\n    elif c2:\n        a = "22"\n    elif c3:\n        a = "33"\n    else:\n        a = "nod"\n    if c4:\n        b = "e -e 1"\n    elif c5:\n        b = f"{x}"\n    else:\n        b = "w" * 260\n    os.system(a + b)\n'),
            ("i-r26-1-1d-iadd-chain-long-deferred", 'def f_iadd_chain(c1, c2, c3, c4, c5, x):\n    if c1:\n        s = "11"\n    elif c2:\n        s = "22"\n    elif c3:\n        s = "33"\n    else:\n        s = "no"\n    if c4:\n        b = "d"\n    elif c5:\n        b = f"{x}"\n    else:\n        b = "w" * 260\n    s += b\n    s += "e -e 1"\n    os.system(s)\n'),
            ("i-r26-2-2a-branch-name-unk-or-long", 'def f_branch_name(c1, c2, x, y):\n    s = x if c1 else ("a" * 260)\n    t = f"{f\'{y}\' if c2 else s}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
            ("i-r26-2-2b-branch-or-unk-or-long", 'def f_branch_or(c1, x, y):\n    t = f"{f\'{y}\' or (x if c1 else (\'a\' * 260))}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
            ("i-r26-2-2c-branch-int-or-long", 'def f_branch_int(c1, c2, y):\n    s = 1 if c1 else ("a" * 260)\n    t = f"{f\'{y}\' if c2 else s}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
            ("i-r26-2-2d-add-in-fstr-unk-or-long", 'def f_add_in_fstr(cond, x, y):\n    s = x if cond else ("a" * 260)\n    t = f"{f\'{y}\' + s}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
            ("i-r26-2-2e-mult-in-fstr-fstr-or-long", 'def f_mult_in_fstr(cond, x):\n    s = f"{x}" if cond else ("a" * 260)\n    t = f"{s * 2}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
            ("m-r26-2-format-spec-s-preserves-long", 's = "a" * 260\nt = f"{s:s}"\nx_set = {"a", *t}\nsubprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
            ("m-r26-3-iadd-cur-unk-or-long-keeps-both", 'def f_iadd_cur(cond, x, y):\n    s = x if cond else ("a" * 260)\n    s += f"{y}"\n    t = f"{s}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
            ("m-r26-3-iadd-rhs-unk-or-long-keeps-both", 'def f_iadd_rhs(cond, x, y):\n    s = f"{y}"\n    s += (x if cond else ("a" * 260))\n    t = f"{s}"\n    x_set = {"a", *t}\n    subprocess.run(["env", "-u", *x_set, "node", "-e", "1"])\n'),
        ):
            with self.subTest(r26_bad=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertGreaterEqual(len(hits), 1, f"{label}: expected violation")
                self.assertTrue(all(h["kind"] == "node_eval" for h in hits), hits)

        # R26 benign 0-FP guard.
        for label, src in (
            ("m-r26-2-format-spec-s-env-star-safe", 's = "a" * 260\nsubprocess.run(["env", *f"{s:s}", "node -e 1"])\n'),
        ):
            with self.subTest(r26_safe=label):
                hits = ria.audit_no_node_eval_calls_source(src, "tests/test_sample.py")
                self.assertEqual(hits, [], f"{label}: unexpected {hits}")


if __name__ == "__main__":
    unittest.main()

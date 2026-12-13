import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import repo_integrity_audit as ria


ROOT = Path(__file__).resolve().parent.parent
HOST_MARKER = "/" + "workspace/"


def _copy_repo_for_isolation(dest: Path) -> Path:
    """Copy the repository without .git or __pycache__ into an isolated temp directory."""
    target = dest / "repo"

    def ignore_dirs(_src, names):
        return [n for n in names if n in (".git", "__pycache__")]

    shutil.copytree(ROOT, target, symlinks=False, ignore=ignore_dirs)
    return target


class RepoIntegrityStaticTests(unittest.TestCase):
    def test_registry_counts_and_static_check_passes_deterministically(self):
        self.assertEqual(len(ria.FROZEN_FILES), 83)
        self.assertEqual(len(ria.IMMUTABLE_FILE_PATHS), 82)
        self.assertEqual(len(ria.REGISTERED_JSON_PATHS), 65)
        self.assertEqual(len(ria.CLI_GATES), 11)

        first = ria.evaluate(ROOT, run_cli_gates=False)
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
        self.assertEqual(summary["hygiene_violation_count"], 0)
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
            self.assertEqual(list(out.parent.glob("*.tmp")), [])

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

            # Invalid --repo-root rejected with exit 2 and USAGE_ERROR
            proc_bad_root = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "repo_integrity_audit.py",
                    "static-check",
                    "--repo-root",
                    str(tmp / "does-not-exist"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad_root.returncode, 2)
            self.assertIn("USAGE_ERROR", proc_bad_root.stderr)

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


class RepoIntegrityAdversarialTests(unittest.TestCase):
    def test_isolated_repo_negative_cases_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            repo = _copy_repo_for_isolation(base)

            # Baseline isolated copy passes with anchored=False
            clean = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(clean["valid"], True, clean["errors"])
            self.assertIs(clean["repo_root"]["anchored"], False)

            # 1. Tampered immutable file fails immutable_pins
            handoffs = repo / "handoffs.json"
            orig_handoffs = handoffs.read_bytes()
            handoffs.write_bytes(orig_handoffs + b"\n")
            rep = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep["valid"], False)
            self.assertEqual(rep["checks"]["immutable_pins"], ria.CHECK_FAIL)
            self.assertEqual(rep["summary"]["immutable_verified_count"], 81)
            handoffs.write_bytes(orig_handoffs)

            # 2. Stray uncatalogued JSON file fails json_inventory_complete
            stray = repo / "stray-extra.json"
            stray.write_text('{"synthetic": true}\n', encoding="utf-8")
            rep_stray = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep_stray["valid"], False)
            self.assertEqual(rep_stray["checks"]["json_inventory_complete"], ria.CHECK_FAIL)
            self.assertTrue(any("uncatalogued JSON" in e for e in rep_stray["errors"]))
            stray.unlink()

            # 3. Forbidden privacy key in JSON fails hygiene_and_privacy
            privacy_bad = repo / "stray-gps.json"
            privacy_bad.write_text('{"lat": 28.5, "lon": -81.3}\n', encoding="utf-8")
            rep_priv = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep_priv["valid"], False)
            self.assertEqual(rep_priv["checks"]["hygiene_and_privacy"], ria.CHECK_FAIL)
            self.assertTrue(any("privacy/coordinate key" in e for e in rep_priv["errors"]))
            privacy_bad.unlink()

            # 4. Python 3.10+ construct in a .py file fails python39_ast_portability
            bad_py = repo / "bad_py310_sample.py"
            bad_py.write_text("from datetime import UTC\nX = UTC\n", encoding="utf-8")
            rep_py = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep_py["valid"], False)
            self.assertEqual(rep_py["checks"]["python39_ast_portability"], ria.CHECK_FAIL)
            bad_py.unlink()

            # 5. Host workspace path leak in Markdown fails hygiene_and_privacy
            leak_md = repo / "docs" / "leak-test.md"
            leak_md.write_text(f"leaked {HOST_MARKER}secret\n", encoding="utf-8")
            rep_leak = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep_leak["valid"], False)
            self.assertEqual(rep_leak["checks"]["hygiene_and_privacy"], ria.CHECK_FAIL)
            self.assertTrue(any("host workspace path leaked" in e for e in rep_leak["errors"]))
            leak_md.unlink()

            # 6. External URL injected into docs/index.html fails hygiene_and_privacy
            html_path = repo / "docs" / "index.html"
            orig_html = html_path.read_bytes()
            html_path.write_text(
                orig_html.decode("utf-8") + "<!-- https://cdn.example.invalid/x.js -->\n",
                encoding="utf-8",
            )
            rep_html = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep_html["valid"], False)
            self.assertEqual(rep_html["checks"]["hygiene_and_privacy"], ria.CHECK_FAIL)
            self.assertTrue(any("unexpected external URLs" in e for e in rep_html["errors"]))
            html_path.write_bytes(orig_html)

            # 7. Symlinked directory inside repo fails no_symlink_parent & unsafe_io
            outside = base / "outside-dir"
            outside.mkdir()
            sym_dir = repo / "evil-link-dir"
            os.symlink(outside, sym_dir)
            rep_sym = ria.evaluate(repo, run_cli_gates=False)
            self.assertIs(rep_sym["valid"], False)
            self.assertIs(rep_sym["unsafe_io"], True)
            self.assertEqual(rep_sym["checks"]["no_symlink_parent"], ria.CHECK_FAIL)
            sym_dir.unlink()

            # 8. Symlinked pinned file fails strict_regular_file, immutable_pins, unsafe_io (exit 2)
            outside_file = base / "outside-handoffs.json"
            outside_file.write_bytes(orig_handoffs)
            handoffs.unlink()
            os.symlink(outside_file, handoffs)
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

            # 9. Full check detects a failing CLI gate (exit 1) without leaking host paths
            html_path.write_bytes(orig_html + b"<!-- stale -->\n")
            rep_full_bad = ria.evaluate(repo, run_cli_gates=True)
            self.assertIs(rep_full_bad["valid"], False)
            self.assertEqual(rep_full_bad["checks"]["cli_gates"], ria.CHECK_FAIL)
            explorer_gate = [g for g in rep_full_bad["cli_gates"] if g["gate"] == "offline-explorer"][0]
            self.assertIs(explorer_gate["passed"], False)
            serialized = ria.canonical_json_bytes(rep_full_bad).decode("utf-8")
            self.assertNotIn(HOST_MARKER, serialized)

    def test_full_check_passes_all_eleven_cli_gates_on_live_repo(self):
        report = ria.evaluate(ROOT, run_cli_gates=True)
        self.assertIs(report["valid"], True, report["errors"])
        self.assertEqual(report["scope"], "full")
        self.assertEqual(
            report["checks"],
            {key: ria.CHECK_PASS for key in ria.FULL_CHECK_KEYS},
        )
        self.assertEqual(report["summary"]["cli_gate_count"], 11)
        self.assertEqual(report["summary"]["cli_gates_passed"], 11)


if __name__ == "__main__":
    unittest.main()

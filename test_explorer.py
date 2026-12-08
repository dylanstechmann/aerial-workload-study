import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import audit
import build_explorer as be


ROOT = Path(__file__).parent
INDEX_HTML = ROOT / "docs" / "index.html"


def _extract_embedded_json(html_text: str) -> dict:
    match = re.search(
        r'<script id="explorer-data" type="application/json">(.*?)</script>',
        html_text,
        re.DOTALL,
    )
    if not match:
        raise AssertionError("missing embedded explorer-data JSON script tag")
    raw = match.group(1).replace("<\\/", "</")
    return json.loads(raw)


class ExplorerTests(unittest.TestCase):
    def test_rendered_html_is_deterministic_and_matches_committed_docs_index(self):
        first = be.render_explorer_html()
        second = be.render_explorer_html()
        self.assertEqual(first, second)
        self.assertTrue(INDEX_HTML.is_file(), "docs/index.html must exist")
        self.assertEqual(INDEX_HTML.read_text(encoding="utf-8"), first)

        check = subprocess.run(
            [sys.executable, "-B", "build_explorer.py", "--check"],
            cwd=ROOT, check=False, capture_output=True, text=True,
        )
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertIn("explorer check OK", check.stdout)

    def test_zero_external_network_dependencies_and_fail_closed_badges(self):
        html = INDEX_HTML.read_text(encoding="utf-8")

        # Strict offline CSP & zero external URLs / fetch / CDN references
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("default-src 'none'", html)
        urls = set(re.findall(r"https?://[^\s\"'<>]+", html))
        self.assertLessEqual(
            urls,
            {"http://www.w3.org/2000/svg"},
            f"unexpected external URLs in offline explorer: {urls}",
        )
        for forbidden in (
            "<script src=",
            '<link rel="stylesheet"',
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "/" + "workspace/",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, html)

        # Fail-closed banners & badges must appear verbatim
        for required_badge in (
            "synthetic: true",
            "controls_flight: false",
            "controls_robot: false",
            "physical_operation_authorized: false",
            "resolves_human_gate: false",
            "BG-001..015 UNRESOLVED",
            "human_review_still_required: true",
            "software_auto_clears_unconfirmed_or_overdue: false",
        ):
            with self.subTest(badge=required_badge):
                self.assertIn(required_badge, html)

        # Embedded payload structure & boundaries
        data = _extract_embedded_json(html)
        b = data["boundaries"]
        self.assertIs(b["synthetic"], True)
        self.assertIs(b["controls_flight"], False)
        self.assertIs(b["controls_robot"], False)
        self.assertIs(b["physical_operation_authorized"], False)
        self.assertIs(b["resolves_human_gate"], False)
        self.assertIs(b["human_review_still_required"], True)
        self.assertIs(b["software_auto_clears_unconfirmed_or_overdue"], False)
        self.assertEqual(b["bg_gates_status"], "BG-001..015 UNRESOLVED")

        fixture_ids = [f["id"] for f in data["fixtures"]]
        self.assertEqual(
            fixture_ids,
            ["handoffs-delayed", "handoffs-deps", "handoffs-base", "retrieval-chain"],
        )
        self.assertEqual(data["storm_72h"]["peak_crew_review_minutes_per_day"], 50)
        self.assertEqual(data["leo_16orbit"]["leo_eclipse_collision_count"], 0)
        self.assertEqual(data["domain_rollup_v2"]["schema"], "synthetic-aerial-domain-rollup/2")
        self.assertEqual(data["domain_rollup_v2"]["receipt_count"], 3)

    def test_cli_check_detects_stale_missing_and_symlink_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            out = tmp / "explorer.html"

            # Fresh write + check passes
            write_run = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--out", str(out)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(write_run.returncode, 0, write_run.stderr)
            self.assertEqual(
                hashlib.sha256(out.read_bytes()).hexdigest(),
                hashlib.sha256(INDEX_HTML.read_bytes()).hexdigest(),
            )

            ok_check = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--check", "--out", str(out)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(ok_check.returncode, 0, ok_check.stderr)

            # Mutated file fails --check with exit code 1
            out.write_text(out.read_text(encoding="utf-8") + "<!-- drifted -->\n", encoding="utf-8")
            stale_check = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--check", "--out", str(out)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(stale_check.returncode, 1)
            self.assertIn("stale", stale_check.stderr)

            # Missing file fails --check with exit code 1
            missing_check = subprocess.run(
                [
                    sys.executable, "-B", "build_explorer.py", "--check",
                    "--out", str(tmp / "absent.html"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(missing_check.returncode, 1)
            self.assertIn("missing", missing_check.stderr)

            # Symlink target rejected with exit code 2
            link = tmp / "link.html"
            os.symlink(out, link)
            sym_write = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--out", str(link)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(sym_write.returncode, 2)
            self.assertIn("non-symlink", sym_write.stderr)

            sym_check = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--check", "--out", str(link)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(sym_check.returncode, 2)
            self.assertIn("symlink", sym_check.stderr)

            # FIFO / named pipe rejected without blocking in --check
            if hasattr(os, "mkfifo"):
                fifo = tmp / "pipe.html"
                os.mkfifo(fifo)
                fifo_check = subprocess.run(
                    [sys.executable, "-B", "build_explorer.py", "--check", "--out", str(fifo)],
                    cwd=ROOT, check=False, capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(fifo_check.returncode, 2)
                self.assertIn("regular file", fifo_check.stderr)

            # Directory target rejected cleanly in --check
            subdir = tmp / "subdir"
            subdir.mkdir()
            dir_check = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--check", "--out", str(subdir)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(dir_check.returncode, 2)
            self.assertIn("regular file", dir_check.stderr)

    @unittest.skipUnless(shutil.which("node"), "node not available for JS-vs-Python parity test")
    def test_embedded_js_audit_logic_matches_python_audit_py_exactly(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        data = _extract_embedded_json(html)
        script_match = re.search(
            r"(function auditScenario\(scenario, asOf\).*?function reviewQueueChanges\(earlier, current\) \{.*?\n      \})",
            html,
            re.DOTALL,
        )
        self.assertIsNotNone(script_match, "could not locate auditScenario / reviewQueueChanges in HTML")
        js_harness = (
            script_match.group(1)
            + "\nconst input = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const out = input.cases.map(c => ({\n"
            + "  as_of: auditScenario(c.scenario, c.as_of),\n"
            + "  delta: reviewQueueChanges(\n"
            + "    auditScenario(c.scenario, c.compare_from).review_queue,\n"
            + "    auditScenario(c.scenario, c.as_of).review_queue\n"
            + "  )\n"
            + "}));\n"
            + "process.stdout.write(JSON.stringify(out));\n"
        )

        cases = []
        for fx in data["fixtures"]:
            for sc in fx["scenarios"]:
                for preset in fx["presets"]:
                    cases.append({
                        "fixture": fx["id"],
                        "scenario": sc,
                        "compare_from": preset["compare_from"],
                        "as_of": preset["as_of"],
                    })
                # Also test boundary minutes 0 and max_minute
                cases.append({
                    "fixture": fx["id"],
                    "scenario": sc,
                    "compare_from": 0,
                    "as_of": fx["max_minute"],
                })

        proc = subprocess.run(
            ["node", "-e", js_harness],
            input=json.dumps({"cases": cases}),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        js_results = json.loads(proc.stdout)
        self.assertEqual(len(js_results), len(cases))

        for case, js_res in zip(cases, js_results):
            py_cur = audit.audit(case["scenario"], as_of=case["as_of"])
            py_ear = audit.audit(case["scenario"], as_of=case["compare_from"])
            py_delta = audit.review_queue_changes(py_ear["review_queue"], py_cur["review_queue"])

            with self.subTest(
                fixture=case["fixture"],
                scenario=case["scenario"]["id"],
                compare_from=case["compare_from"],
                as_of=case["as_of"],
            ):
                self.assertEqual(js_res["as_of"]["review_queue"], py_cur["review_queue"])
                self.assertEqual(
                    js_res["as_of"]["dependency_issues"],
                    py_cur.get("dependency_issues", []),
                )
                self.assertEqual(js_res["delta"], py_delta)
                for js_job, py_job in zip(js_res["as_of"]["jobs"], py_cur["jobs"]):
                    for field in (
                        "job_id",
                        "ready_minute",
                        "due_minute",
                        "completed_minute",
                        "delay_minutes",
                        "evidence_recorded",
                        "status",
                    ):
                        self.assertEqual(js_job[field], py_job[field])
                    self.assertEqual(js_job["evidence_minute"], py_job.get("evidence_minute"))


if __name__ == "__main__":
    unittest.main()

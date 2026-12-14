from __future__ import annotations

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
from unittest import mock

import audit
import build_explorer as be
import cli_hygiene
import queue_lifecycle as ql
import strict_inputs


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


def _extract_audit_engine_js(html_text: str) -> str:
    match = re.search(
        r"// BEGIN_AUDIT_ENGINE\n(.*?)// END_AUDIT_ENGINE",
        html_text,
        re.DOTALL,
    )
    if not match:
        raise AssertionError("missing // BEGIN_AUDIT_ENGINE .. // END_AUDIT_ENGINE block in HTML")
    return match.group(1)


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
        self.assertEqual(data["domain_rollup_v2"]["receipt_count"], 5)
        self.assertEqual(
            data["domain_rollup_v2"]["counts_by_target_mode"],
            {
                "agriculture-yard": 1,
                "habitat-site": 1,
                "humanoid-workspace": 0,
                "oce-humanoid-work-packages": 3,
            },
        )
        self.assertLess(len(html.encode("utf-8")), be.MAX_HTML_BYTES)

    def test_explorer_v2_sections_5_6_7_payload_and_rendering(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        data = _extract_embedded_json(html)

        # Section 5: gap-cluster (11.0 s) vs gap-spread (12.0 s) skipped-point contrast
        gc_section = data["domain_rollup_v2"]["gap_contrast"]
        self.assertEqual(
            gc_section["shared_signature"],
            {
                "fixes": 10,
                "skipped": 2,
                "gap_threshold_s": 2.0,
                "gap_count_over_threshold": 1,
                "max_inter_fix_gap_s": 3.0,
            },
        )
        self.assertEqual(len(gc_section["cases"]), 2)
        gc, gs = gc_section["cases"]
        self.assertEqual(gc["label"], "gap-cluster")
        self.assertEqual(gs["label"], "gap-spread")
        self.assertEqual(gc["duration_s"], 11.0)
        self.assertEqual(gs["duration_s"], 12.0)
        self.assertEqual(gc["fixes"], gs["fixes"])
        self.assertEqual(gc["skipped"], gs["skipped"])
        self.assertEqual(gc["max_inter_fix_gap_s"], gs["max_inter_fix_gap_s"])
        self.assertNotEqual(gc["evidence_sha256_short"], gs["evidence_sha256_short"])
        self.assertNotEqual(gc["coverage_sha256_short"], gs["coverage_sha256_short"])
        self.assertNotEqual(gc["gpx_sha256_short"], gs["gpx_sha256_short"])
        for item in (gc, gs):
            self.assertIs(item["has_unlocated_skips"], True)
            self.assertEqual(item["audit_status"], "unconfirmed")
            self.assertIs(item["evidence_recorded"], False)
            self.assertIs(item["in_review_queue"], True)
            self.assertIs(item["resolves_human_gate"], False)
            self.assertEqual(item["review_decision_status"], "unconfirmed")

        # Section 6: 16 canonical preflight receipts + PROVENANCE.md 24 files / 14 digests
        pf = data["preflight_ledger"]
        self.assertEqual(pf["receipt_count"], 16)
        self.assertEqual(pf["valid_count"], 16)
        self.assertEqual(
            pf["counts_by_family"],
            {
                "settlement-preflight": 4,
                "settlement-preflight-coverage": 7,
                "evidence-preflight": 5,
            },
        )
        self.assertEqual(pf["tri_state_totals"], {"pass": 218, "fail": 0, "not_evaluated": 0})
        self.assertEqual(len(pf["receipts"]), 16)
        for rec in pf["receipts"]:
            self.assertIs(rec["valid"], True)
            self.assertIs(rec["unsafe_io"], False)
            self.assertEqual(rec["error_count"], 0)
            self.assertEqual(rec["authorizes"], [])
            self.assertEqual(len(rec["sha256_short"]), 12)
            self.assertEqual(rec["pin_counts"]["failures"], 0)

        prov = pf["provenance"]
        self.assertEqual(prov["doc_path"], "examples/PROVENANCE.md")
        self.assertEqual(prov["file_count"], 24)
        self.assertEqual(prov["verified_file_count"], 24)
        self.assertEqual(prov["non_settlement_count"], 11)
        self.assertEqual(prov["settlement_base_pin_count"], 13)
        self.assertEqual(prov["embedded_digest_count"], 14)
        self.assertEqual(prov["verified_embedded_digest_count"], 14)
        self.assertEqual(len(prov["files"]), 24)
        self.assertTrue(all(f["disk_match"] is True for f in prov["files"]))
        self.assertTrue(all(f["embedded_match"] is True for f in prov["files"]))
        self.assertTrue(
            all(e["verified"] is True for f in prov["files"] for e in f["embedded_digests"])
        )

        # Section 7: settlement-001..007 cross-generation ledger
        sl = data["settlement_ledger"]
        self.assertEqual(sl["generation_count"], 7)
        self.assertEqual(sl["site_scope_progression"], "1 -> 7 -> 9 sites")
        self.assertIs(sl["all_bg_gates_unresolved"], True)
        self.assertIs(sl["all_fail_closed_non_authorizing"], True)
        self.assertEqual(
            [g["generation"] for g in sl["generations"]],
            [f"settlement-00{i}" for i in range(1, 8)],
        )
        self.assertEqual(
            [g["schema"] for g in sl["generations"]],
            [
                "settlement-contribution/1",
                "settlement-contribution/2",
                "operations-contribution/1",
                "operations-contribution/2",
                "operations-contribution/3",
                "operations-contribution/4",
                "operations-contribution/5",
            ],
        )
        self.assertEqual([g["modeled_sites"] for g in sl["generations"]], [1, 7, 9, 9, 9, 9, 9])
        self.assertEqual(
            [g["s0_hours_per_week"] for g in sl["generations"][2:]],
            [3.5, 4.5, 7.0, 7.0, 7.0],
        )
        self.assertEqual(
            [g["s3_hours_per_week"] for g in sl["generations"][2:]],
            [1.0, 1.5, 2.0, 2.0, 2.0],
        )
        self.assertEqual(
            [g["generation"] for g in sl["generations"] if g["companion"] is not None],
            ["settlement-001", "settlement-002", "settlement-006", "settlement-007"],
        )

        # HTML structure markers for Sections 5-7
        for marker in (
            'id="gapContrastBody"',
            'id="preflight"',
            'id="preflightFamilyFilters"',
            'id="preflightReceiptSelect"',
            'id="provenanceFilters"',
            'id="settlements"',
            'id="settlementFilters"',
            'id="settlementTableBody"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, html)

    def test_explorer_v3_sections_8_9_lifecycle_triage_and_diff(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        data = _extract_embedded_json(html)

        # Section 8: queue_lifecycle.py embedded payload across all 4 canonical fixtures
        ql = data["queue_lifecycle"]
        self.assertEqual(ql["schema"], "synthetic-aerial-queue-lifecycle/1")
        self.assertEqual(ql["fixture_count"], 4)
        self.assertEqual(
            [fx["id"] for fx in ql["fixtures"]],
            ["handoffs-delayed", "handoffs-deps", "handoffs-base", "retrieval-chain"],
        )
        by_fid = {fx["id"]: fx for fx in ql["fixtures"]}
        self.assertEqual(by_fid["handoffs-base"]["document_summary"]["steady_state_minute"], 58)
        self.assertEqual(by_fid["handoffs-base"]["document_summary"]["total_queue_job_minutes"], 30)
        self.assertEqual(by_fid["handoffs-deps"]["document_summary"]["steady_state_minute"], 55)
        self.assertEqual(by_fid["handoffs-deps"]["document_summary"]["total_queue_job_minutes"], 24)
        self.assertEqual(
            by_fid["handoffs-deps"]["document_summary"]["total_cascade_only_queue_minutes"], 11
        )
        self.assertEqual(
            by_fid["handoffs-deps"]["document_summary"]["irreversible_order_violation_job_count"], 1
        )
        self.assertEqual(by_fid["handoffs-delayed"]["document_summary"]["steady_state_minute"], 42)
        self.assertEqual(by_fid["handoffs-delayed"]["document_summary"]["total_queue_job_minutes"], 21)
        self.assertEqual(by_fid["retrieval-chain"]["document_summary"]["steady_state_minute"], 31)
        self.assertEqual(by_fid["retrieval-chain"]["document_summary"]["total_queue_job_minutes"], 64)
        for fx in ql["fixtures"]:
            self.assertEqual(set(fx["sweeps"]), {"all_recorded", "delayed_only"})
            for scope, sw in fx["sweeps"].items():
                inv = sw["invariants_verified"]
                self.assertIs(inv["monotonic_queue_workload"], True, (fx["id"], scope))
                self.assertIs(inv["completion_and_delay_invariant"], True, (fx["id"], scope))
                self.assertIs(inv["unconfirmed_never_fabricated"], True, (fx["id"], scope))
                self.assertIs(inv["order_violation_irreversible"], True, (fx["id"], scope))

        # Section 9: review_triage.py embedded cases, policy divergence, s007 parity & diff
        rt = data["review_triage"]
        self.assertEqual(rt["schema"], "synthetic-aerial-review-triage/1")
        self.assertEqual(rt["compare_schema"], "synthetic-aerial-lifecycle-comparison/1")
        self.assertEqual(
            rt["policies"],
            [
                "audit_queue_order",
                "root_cause_first",
                "irreversible_first",
                "oldest_entry_first",
            ],
        )
        cases = {c["id"]: c for c in rt["cases"]}
        self.assertEqual(
            set(cases),
            {"deps-tight", "s007-72h", "delayed-early", "delayed-post", "retrieval-partial"},
        )

        # Policy divergence on deps-tight [55, 75)
        deps_pc = cases["deps-tight"]["policy_comparison"]
        self.assertEqual(deps_pc["audit_queue_order"]["irreversible_untriaged_count"], 1)
        self.assertEqual(deps_pc["irreversible_first"]["irreversible_triaged_count"], 1)
        self.assertEqual(deps_pc["irreversible_first"]["irreversible_untriaged_count"], 0)
        self.assertEqual(deps_pc["oldest_entry_first"]["irreversible_triaged_count"], 1)

        # Exact settlement-007 72h carryover parity
        s007_sim = cases["s007-72h"]["by_policy"]["audit_queue_order"]
        self.assertEqual(s007_sim["summary"]["triaged_persistent_count"], 9)
        self.assertEqual(s007_sim["summary"]["triaged_transient_churn_count"], 0)
        self.assertEqual(s007_sim["summary"]["organically_cleared_without_triage_count"], 3)
        self.assertEqual(s007_sim["summary"]["untriaged_persistent_count"], 0)
        self.assertEqual(s007_sim["summary"]["total_triage_minutes"], 90)
        self.assertEqual(s007_sim["summary"]["audit_auto_cleared_count"], 0)

        # Avoidable transient churn contrast on delayed evidence
        self.assertEqual(
            cases["delayed-early"]["by_policy"]["audit_queue_order"]["summary"][
                "triaged_transient_churn_count"
            ],
            2,
        )
        self.assertEqual(
            cases["delayed-post"]["by_policy"]["audit_queue_order"]["summary"][
                "total_triage_minutes"
            ],
            0,
        )
        self.assertEqual(
            cases["delayed-post"]["by_policy"]["audit_queue_order"]["summary"][
                "organically_cleared_without_triage_count"
            ],
            2,
        )

        # Differential comparison (handoffs.json -> handoffs-with-dependencies.json)
        diff = rt["differential_example"]
        self.assertEqual(diff["common_horizon_minute"], 58)
        self.assertEqual(diff["changed_job_count"], 2)
        self.assertEqual(
            diff["document_deltas"]["deltas"]["irreversible_order_violation_job_count"], 1
        )
        self.assertGreater(
            diff["document_deltas"]["deltas"]["total_cascade_only_queue_minutes"], 0
        )

        # HTML structure markers for Sections 8-9
        for marker in (
            'id="lifecycle"',
            'id="lifecycleFixtureSelect"',
            'id="lifecycleScenarioSelect"',
            'id="latencyScopeButtons"',
            'id="lifecycleDepthSvgFrame"',
            'id="lifecycleJobsBody"',
            'id="lifecycleRootCauseBody"',
            'id="lifecycleSweepNote"',
            'id="lifecycleSweepBody"',
            'id="triage"',
            'id="triageScenarioSelect"',
            'id="triagePolicyButtons"',
            'id="triageSvgFrame"',
            'id="triagePolicyBody"',
            'id="triageScheduleBody"',
            'id="compareDiffBody"',
            "useZoomedPanels",
            "fmtSigned",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, html)
        # Guard against regression of the hardcoded '+-' sign bug on negative cascade-only sweep deltas.
        self.assertNotIn('" / +" + r.extra_cascade_only_queue_minutes_vs_baseline', html)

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

            # Directory target rejected cleanly in --check and --out
            subdir = tmp / "subdir"
            subdir.mkdir()
            dir_check = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--check", "--out", str(subdir)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(dir_check.returncode, 2)
            self.assertIn("regular file", dir_check.stderr)

            dir_write = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--out", str(subdir)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(dir_write.returncode, 2)
            self.assertIn("non-symlink", dir_write.stderr)

            # Symlinked parent directory rejected before mkdir on --out and on --check
            real_target = tmp / "real-target"
            real_target.mkdir()
            parent_link = tmp / "parent-link"
            os.symlink(real_target, parent_link)

            sym_parent_nested = parent_link / "new-sub" / "index.html"
            sym_parent_write = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--out", str(sym_parent_nested)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(sym_parent_write.returncode, 2)
            self.assertIn("symlink", sym_parent_write.stderr.lower())
            self.assertFalse(
                (real_target / "new-sub").exists(),
                "must reject symlinked parent before mkdir creates any subdirectory",
            )

            sym_parent_check = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--check", "--out", str(parent_link / "index.html")],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(sym_parent_check.returncode, 2)
            self.assertIn("symlink", sym_parent_check.stderr.lower())

            # Missing real parent directory in --check reports missing (exit 1)
            missing_parent_check = subprocess.run(
                [
                    sys.executable, "-B", "build_explorer.py", "--check",
                    "--out", str(tmp / "uncreated" / "nested" / "index.html"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(missing_parent_check.returncode, 1)
            self.assertIn("missing", missing_parent_check.stderr)

            # Missing directory followed by '..' into a symlinked parent must NOT create any dir
            sneaky_dotdot = tmp / "missing-before-dotdot" / ".." / "parent-link" / "escaped" / "index.html"
            sneaky_write = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--out", str(sneaky_dotdot)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(sneaky_write.returncode, 2)
            self.assertIn("..", sneaky_write.stderr)
            self.assertFalse((tmp / "missing-before-dotdot").exists())
            self.assertFalse((real_target / "escaped").exists())

            # Non-directory parent component rejected cleanly on --out and --check
            plain_parent = tmp / "not-a-dir.txt"
            plain_parent.write_text("x", encoding="utf-8")
            nondir_write = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--out", str(plain_parent / "sub" / "index.html")],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(nondir_write.returncode, 2)
            self.assertIn("directory", nondir_write.stderr.lower())

            # Relative filename in CWD works for both write and --check
            rel_write = subprocess.run(
                [sys.executable, "-B", str(ROOT / "build_explorer.py"), "--out", "rel-index.html"],
                cwd=tmp, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rel_write.returncode, 0, rel_write.stderr)
            rel_check = subprocess.run(
                [sys.executable, "-B", str(ROOT / "build_explorer.py"), "--check", "--out", "rel-index.html"],
                cwd=tmp, check=False, capture_output=True, text=True,
            )
            self.assertEqual(rel_check.returncode, 0, rel_check.stderr)

            # Atomic write respects process umask for new files and preserves existing file mode
            import stat as stat_mod

            if hasattr(os, "umask"):
                umask_target = tmp / "umask-fresh.html"
                prev_umask = os.umask(0o077)
                try:
                    be._write_html_file(umask_target, INDEX_HTML.read_text(encoding="utf-8"))
                finally:
                    os.umask(prev_umask)
                self.assertEqual(stat_mod.S_IMODE(os.lstat(umask_target).st_mode), 0o600)

                os.chmod(umask_target, 0o640)
                overwrite_mode = subprocess.run(
                    [sys.executable, "-B", "build_explorer.py", "--out", str(umask_target)],
                    cwd=ROOT, check=False, capture_output=True, text=True,
                )
                self.assertEqual(overwrite_mode.returncode, 0, overwrite_mode.stderr)
                self.assertEqual(stat_mod.S_IMODE(os.lstat(umask_target).st_mode), 0o640)

            # Atomic write into nested real directory + atomic overwrite leave zero .tmp files
            nested_out = tmp / "fresh" / "nested" / "index.html"
            nested_write = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--out", str(nested_out)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(nested_write.returncode, 0, nested_write.stderr)
            self.assertTrue(nested_out.is_file())
            self.assertEqual(list(nested_out.parent.glob("*.tmp")), [])

            overwrite_run = subprocess.run(
                [sys.executable, "-B", "build_explorer.py", "--out", str(nested_out)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(overwrite_run.returncode, 0, overwrite_run.stderr)
            self.assertEqual(list(nested_out.parent.glob("*.tmp")), [])
            self.assertEqual(nested_out.read_bytes(), INDEX_HTML.read_bytes())

    @unittest.skipUnless(shutil.which("node"), "node not available for JS-vs-Python parity test")
    def test_embedded_js_audit_logic_matches_python_audit_py_exactly(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        data = _extract_embedded_json(html)
        engine_js = _extract_audit_engine_js(html)
        js_harness = (
            engine_js
            + "\nconst input = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const out = input.cases.map(c => {\n"
            + "  const doc = { schema: AUDIT_SCHEMA_ID, scenarios: [c.scenario] };\n"
            + "  return {\n"
            + "    as_of: auditScenario(c.scenario, c.as_of),\n"
            + "    doc_as_of: auditDocument(doc, c.as_of)[0],\n"
            + "    doc_full: auditDocument(doc, null)[0],\n"
            + "    delta: c.compare_from === null ? null : reviewQueueChanges(\n"
            + "      auditScenario(c.scenario, c.compare_from).review_queue,\n"
            + "      auditScenario(c.scenario, c.as_of).review_queue\n"
            + "    )\n"
            + "  };\n"
            + "});\n"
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
                # Also test boundary minutes 0, max_minute, 10080, and null (full audit)
                cases.append({
                    "fixture": fx["id"],
                    "scenario": sc,
                    "compare_from": 0,
                    "as_of": fx["max_minute"],
                })
                cases.append({
                    "fixture": fx["id"],
                    "scenario": sc,
                    "compare_from": 0,
                    "as_of": audit.MAX_MINUTE,
                })
                cases.append({
                    "fixture": fx["id"],
                    "scenario": sc,
                    "compare_from": None,
                    "as_of": None,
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
            doc = {"schema": audit.SCHEMA_ID, "scenarios": [case["scenario"]]}
            py_cur = audit.audit_document(doc, as_of=case["as_of"])[0]
            py_full = audit.audit_document(doc, as_of=None)[0]

            with self.subTest(
                fixture=case["fixture"],
                scenario=case["scenario"]["id"],
                compare_from=case["compare_from"],
                as_of=case["as_of"],
            ):
                self.assertEqual(js_res["doc_as_of"], py_cur)
                self.assertEqual(js_res["doc_full"], py_full)
                self.assertEqual(
                    js_res["as_of"]["dependency_issues"],
                    py_cur.get("dependency_issues", []),
                )
                if case["as_of"] is not None:
                    self.assertEqual(js_res["as_of"]["review_queue"], py_cur["review_queue"])
                    py_ear = audit.audit(case["scenario"], as_of=case["compare_from"])
                    py_delta = audit.review_queue_changes(
                        py_ear["review_queue"], py_cur["review_queue"]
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

    def test_explorer_v4_section_10_offline_inspector_markers(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        for marker in (
            "// BEGIN_AUDIT_ENGINE",
            "// END_AUDIT_ENGINE",
            'id="inspector"',
            'id="inspector-file"',
            'id="inspector-template"',
            'id="inspector-json"',
            'id="inspectorValidateBtn"',
            'id="inspectorClearBtn"',
            'id="inspectorStatusBadge"',
            'id="inspectorBytes"',
            'id="inspectorSha256"',
            'id="inspectorErrorBox"',
            'id="inspectorScenarioSelect"',
            'id="inspectorCompareSlider"',
            'id="inspectorAsOfSlider"',
            'id="inspectorSteadyBtn"',
            'id="inspectorDepthSvgFrame"',
            'id="inspectorDwellBody"',
            'id="inspectorIssuesBody"',
            'id="inspectorReceiptPre"',
            'id="inspectorCopyBtn"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, html)

    @unittest.skipUnless(shutil.which("node"), "node not available for JS SHA-256 parity test")
    def test_explorer_js_sha256_matches_python_hashlib(self):
        import base64

        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        samples: list[tuple[str, bytes]] = [
            ("empty", b""),
            ("single-a", b"a"),
            ("abc", b"abc"),
            ("utf8-emoji", "héllo 🌍 café — synthetic\n".encode("utf-8")),
            ("len-55", b"x" * 55),
            ("len-56", b"x" * 56),
            ("len-63", b"x" * 63),
            ("len-64", b"x" * 64),
            ("len-65", b"x" * 65),
            ("len-128", bytes(range(128))),
        ]
        for rel in (
            "handoffs.json",
            "handoffs-with-dependencies.json",
            "handoffs-with-delayed-evidence.json",
            "examples/multi-job-retrieval-handoffs.json",
        ):
            samples.append((rel, (ROOT / rel).read_bytes()))

        js_harness = (
            engine_js
            + "\nconst items = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const out = items.map(it => sha256Hex(Uint8Array.from(Buffer.from(it.b64, 'base64'))));\n"
            + "process.stdout.write(JSON.stringify(out));\n"
        )
        payload = [
            {"label": label, "b64": base64.b64encode(raw).decode("ascii")}
            for label, raw in samples
        ]
        proc = subprocess.run(
            ["node", "-e", js_harness],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        js_hashes = json.loads(proc.stdout)
        for (label, raw), js_hex in zip(samples, js_hashes):
            with self.subTest(sample=label):
                self.assertEqual(js_hex, hashlib.sha256(raw).hexdigest())

    @unittest.skipUnless(shutil.which("node"), "node not available for JS adversarial parity test")
    def test_explorer_js_rejects_adversarial_inputs_matching_python(self):
        import base64

        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)

        def _valid_doc(ready=0, due=10, comp=5, ev=True, extra_job=None, extra_handoff=None):
            jobs = [{"id": "j1", "ready_minute": ready, "due_minute": due}]
            if extra_job:
                jobs.extend(extra_job)
            handoffs = [{"job_id": "j1", "completed_minute": comp, "evidence_recorded": ev}]
            if extra_handoff:
                handoffs.extend(extra_handoff)
            return {
                "schema": audit.SCHEMA_ID,
                "scenarios": [{"id": "s1", "jobs": jobs, "handoffs": handoffs}],
            }

        # (label, raw_bytes, as_of, expected_ok, expected_js_kind_or_None)
        cases: list[tuple[str, bytes, int | None, bool, str | None]] = [
            # Duplicate keys (top-level, nested, __proto__)
            (
                "dup-top-level",
                b'{"schema":"synthetic-aerial-handoffs/1","schema":"synthetic-aerial-handoffs/1","scenarios":[]}',
                None,
                False,
                "duplicate_key",
            ),
            (
                "dup-nested",
                b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","id":"s2","jobs":[{"id":"j1","ready_minute":0,"due_minute":10}],"handoffs":[]}]}',
                None,
                False,
                "duplicate_key",
            ),
            (
                "dup-proto",
                b'{"__proto__":1,"__proto__":2}',
                None,
                False,
                "duplicate_key",
            ),
            # Prototype-pollution probes (rejected cleanly by validator without mutating Object.prototype)
            (
                "single-proto-key",
                b'{"schema":"synthetic-aerial-handoffs/1","__proto__":{"polluted":true},"scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":0,"due_minute":10}],"handoffs":[]}]}',
                None,
                False,
                "validation",
            ),
            (
                "constructor-key",
                b'{"schema":"synthetic-aerial-handoffs/1","constructor":{"polluted":true},"scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":0,"due_minute":10}],"handoffs":[]}]}',
                None,
                False,
                "validation",
            ),
            # Float-as-integer tokens rejected in minute fields (1.0, 42.0, 1e2, 0.0)
            (
                "float-ready-1.0",
                b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":1.0,"due_minute":10}],"handoffs":[]}]}',
                None,
                False,
                "validation",
            ),
            (
                "float-due-42.0",
                b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":0,"due_minute":42.0}],"handoffs":[]}]}',
                None,
                False,
                "validation",
            ),
            (
                "float-due-1e2",
                b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":0,"due_minute":1e2}],"handoffs":[]}]}',
                None,
                False,
                "validation",
            ),
            (
                "float-ready-0.0",
                b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":0.0,"due_minute":10}],"handoffs":[]}]}',
                None,
                False,
                "validation",
            ),
            (
                "float-completed-5.0",
                b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":0,"due_minute":10}],"handoffs":[{"job_id":"j1","completed_minute":5.0,"evidence_recorded":true}]}]}',
                None,
                False,
                "validation",
            ),
            (
                "float-evidence-min-6.0",
                b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":0,"due_minute":10}],"handoffs":[{"job_id":"j1","completed_minute":5,"evidence_recorded":true,"evidence_minute":6.0}]}]}',
                None,
                False,
                "validation",
            ),
            # -0 integer normalization accepted by both Python & JS; -0.0 & 1e-400 float rejected in minute fields
            (
                "neg-zero-valid",
                b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":-0,"due_minute":10}],"handoffs":[{"job_id":"j1","completed_minute":-0,"evidence_recorded":true}]}]}',
                0,
                True,
                None,
            ),
            (
                "neg-zero-float-rejected",
                b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":-0.0,"due_minute":10}],"handoffs":[]}]}',
                None,
                False,
                "validation",
            ),
            (
                "float-underflow-1e-400-rejected-as-minute",
                b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":1e-400,"due_minute":10}],"handoffs":[]}]}',
                None,
                False,
                "validation",
            ),
            # Nonfinite numbers
            ("overflow-1e400", b'{"x":1e400}', None, False, "nonfinite_number"),
            ("neg-overflow-1e400", b'{"x":-1e400}', None, False, "nonfinite_number"),
            ("nan-token", b'{"x":NaN}', None, False, "nonfinite_number"),
            ("inf-token", b'{"x":Infinity}', None, False, "nonfinite_number"),
            ("neg-inf-token", b'{"x":-Infinity}', None, False, "nonfinite_number"),
            # Integer digit bound & BigInt (> MAX_SAFE_INTEGER) minute rejection
            ("int-4301-digits", ("{" + '"x":' + ("9" * 4301) + "}").encode("ascii"), None, False, "int_digits"),
            ("int-4300-digits-out-of-range-minute", ('{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":0,"due_minute":' + ("9" * 4300) + '}],"handoffs":[]}]}').encode("ascii"), None, False, "validation"),
            ("bigint-minute-rejected", b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[{"id":"s1","jobs":[{"id":"j1","ready_minute":0,"due_minute":9007199254740993}],"handoffs":[]}]}', None, False, "validation"),
            # Structural caps: depth 64 valid JSON (fails schema validation) vs 65 (max_depth), >20000 entries, >100000 nodes
            ("depth-64-parses-then-fails-validation", (b"[" * 64) + (b"]" * 64), None, False, "validation"),
            ("depth-65", (b"[" * 65) + (b"]" * 65), None, False, "max_depth"),
            ("entries-20001", b"[" + b",".join([b"0"] * 20001) + b"]", None, False, "max_entries"),
            ("nodes-over-100000", b"[" + b",".join([b"[" + b",".join([b"0"] * 10000) + b"]"] * 11) + b"]", None, False, "max_nodes"),
            # UTF-8 byte cap vs JS UTF-16 code units + malformed UTF-8 + RFC 8259 lexical edge cases
            ("ascii-over-1mb", b" " * (audit.MAX_LOG_BYTES + 1), None, False, "too_large"),
            (
                "multibyte-utf8-under-1m-chars-over-1m-bytes",
                ('{"a":"' + ("\u00e9" * 500_000) + '"}').encode("utf-8"),
                None,
                False,
                "too_large",
            ),
            ("invalid-utf8-fffe", b"\xff\xfe{}", None, False, "invalid_utf8"),
            ("utf8-bom-rejected", b"\xef\xbb\xbf{}", None, False, "invalid_json"),
            ("trailing-garbage", b"{} {}", None, False, "invalid_json"),
            ("leading-zero", b'{"a":01}', None, False, "invalid_json"),
            ("unescaped-ctrl-0x01", b'{"a":"\x01"}', None, False, "invalid_json"),
            ("invalid-escape-a", b'{"a":"\\a"}', None, False, "invalid_json"),
            ("invalid-escape-x20", b'{"a":"\\x20"}', None, False, "invalid_json"),
            ("trailing-comma-array", b"[1,]", None, False, "invalid_json"),
            ("trailing-comma-object", b'{"a":1,}', None, False, "invalid_json"),
            ("malformed-num-dot5", b'{"a":.5}', None, False, "invalid_json"),
            ("malformed-num-1dot", b'{"a":1.}', None, False, "invalid_json"),
            ("malformed-num-plus1", b'{"a":+1}', None, False, "invalid_json"),
            ("malformed-num-1eplus", b'{"a":1e+}', None, False, "invalid_json"),
            ("non-rfc-ws-nbsp", '{"a":\u00a01}'.encode("utf-8"), None, False, "invalid_json"),
            ("non-rfc-ws-vt", b'{"a":\x0b1}', None, False, "invalid_json"),
            ("non-rfc-ws-ff", b'{"a":\x0c1}', None, False, "invalid_json"),
            # Schema / field / ID errors
            ("wrong-schema", json.dumps({"schema": "other/1", "scenarios": []}).encode(), None, False, "validation"),
            ("missing-scenarios", b'{"schema":"synthetic-aerial-handoffs/1"}', None, False, "validation"),
            ("empty-scenarios", b'{"schema":"synthetic-aerial-handoffs/1","scenarios":[]}', None, False, "validation"),
            (
                "dup-scenario-id",
                json.dumps({
                    "schema": audit.SCHEMA_ID,
                    "scenarios": [
                        {"id": "s1", "jobs": [{"id": "j1", "ready_minute": 0, "due_minute": 5}], "handoffs": []},
                        {"id": "s1", "jobs": [{"id": "j2", "ready_minute": 0, "due_minute": 5}], "handoffs": []},
                    ],
                }).encode(),
                None,
                False,
                "validation",
            ),
            ("invalid-id-upper", json.dumps(_valid_doc(extra_job=[{"id": "A", "ready_minute": 0, "due_minute": 5}])).encode(), None, False, "validation"),
            ("invalid-id-newline", json.dumps(_valid_doc(extra_job=[{"id": "bad\n", "ready_minute": 0, "due_minute": 5}])).encode(), None, False, "validation"),
            ("invalid-id-41-chars", json.dumps(_valid_doc(extra_job=[{"id": "a" * 41, "ready_minute": 0, "due_minute": 5}])).encode(), None, False, "validation"),
            # Dependency errors (self-dep, 2-cycle, 3-cycle at as_of=0, unknown prereq, dup prereq)
            (
                "self-dep-at-as-of-0",
                json.dumps({
                    "schema": audit.SCHEMA_ID,
                    "scenarios": [{
                        "id": "s1",
                        "jobs": [{"id": "a", "ready_minute": 0, "due_minute": 10, "depends_on": ["a"]}],
                        "handoffs": [],
                    }],
                }).encode(),
                0,
                False,
                "validation",
            ),
            (
                "cycle-2-at-as-of-0",
                json.dumps({
                    "schema": audit.SCHEMA_ID,
                    "scenarios": [{
                        "id": "s1",
                        "jobs": [
                            {"id": "a", "ready_minute": 0, "due_minute": 10, "depends_on": ["b"]},
                            {"id": "b", "ready_minute": 0, "due_minute": 10, "depends_on": ["a"]},
                        ],
                        "handoffs": [],
                    }],
                }).encode(),
                0,
                False,
                "validation",
            ),
            (
                "cycle-3-at-as-of-0",
                json.dumps({
                    "schema": audit.SCHEMA_ID,
                    "scenarios": [{
                        "id": "s1",
                        "jobs": [
                            {"id": "a", "ready_minute": 0, "due_minute": 10, "depends_on": ["c"]},
                            {"id": "b", "ready_minute": 0, "due_minute": 10, "depends_on": ["a"]},
                            {"id": "c", "ready_minute": 0, "due_minute": 10, "depends_on": ["b"]},
                        ],
                        "handoffs": [],
                    }],
                }).encode(),
                0,
                False,
                "validation",
            ),
            (
                "unknown-prereq",
                json.dumps(_valid_doc(extra_job=[{"id": "j2", "ready_minute": 0, "due_minute": 5, "depends_on": ["ghost"]}])).encode(),
                None,
                False,
                "validation",
            ),
            ("dup-job-id", json.dumps(_valid_doc(extra_job=[{"id": "j1", "ready_minute": 0, "due_minute": 5}])).encode(), None, False, "validation"),
            (
                "dup-handoff-id",
                json.dumps(_valid_doc(extra_handoff=[{"job_id": "j1", "completed_minute": 6, "evidence_recorded": True}])).encode(),
                None,
                False,
                "validation",
            ),
            # Temporal & evidence errors (including future handoff invalid even at as_of=0!)
            ("completed-before-ready", json.dumps(_valid_doc(ready=10, due=20, comp=5)).encode(), 0, False, "validation"),
            (
                "evidence-minute-with-false",
                json.dumps({
                    "schema": audit.SCHEMA_ID,
                    "scenarios": [{
                        "id": "s1",
                        "jobs": [{"id": "j1", "ready_minute": 0, "due_minute": 10}],
                        "handoffs": [{"job_id": "j1", "completed_minute": 5, "evidence_recorded": False, "evidence_minute": 6}],
                    }],
                }).encode(),
                0,
                False,
                "validation",
            ),
            (
                "future-evidence-before-completion-at-as-of-0",
                json.dumps({
                    "schema": audit.SCHEMA_ID,
                    "scenarios": [{
                        "id": "s1",
                        "jobs": [{"id": "j1", "ready_minute": 0, "due_minute": 100}],
                        "handoffs": [{"job_id": "j1", "completed_minute": 50, "evidence_recorded": True, "evidence_minute": 40}],
                    }],
                }).encode(),
                0,
                False,
                "validation",
            ),
            # Valid boundary minutes (0 and 10080)
            (
                "valid-boundary-0-and-10080",
                json.dumps({
                    "schema": audit.SCHEMA_ID,
                    "scenarios": [{
                        "id": "s-bound",
                        "jobs": [
                            {"id": "j0", "ready_minute": 0, "due_minute": 0},
                            {"id": "jmax", "ready_minute": 10080, "due_minute": 10080},
                        ],
                        "handoffs": [
                            {"job_id": "j0", "completed_minute": 0, "evidence_recorded": True, "evidence_minute": 0},
                            {"job_id": "jmax", "completed_minute": 10080, "evidence_recorded": True, "evidence_minute": 10080},
                        ],
                    }],
                }).encode(),
                10080,
                True,
                None,
            ),
        ]

        js_harness = (
            engine_js
            + "\nconst cases = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const out = cases.map(c => {\n"
            + "  const bytes = Uint8Array.from(Buffer.from(c.b64, 'base64'));\n"
            + "  try {\n"
            + "    const parsed = parseStrictJsonBytes(bytes);\n"
            + "    auditDocument(parsed.value, c.as_of, parsed.floatMarkers);\n"
            + "    return { ok: true, kind: null, polluted: ({}).polluted === true };\n"
            + "  } catch (err) {\n"
            + "    const kind = err instanceof StrictJsonError ? err.kind : (err instanceof AuditValidationError ? 'validation' : 'other');\n"
            + "    return { ok: false, kind: kind, msg: err.message, polluted: ({}).polluted === true };\n"
            + "  }\n"
            + "});\n"
            + "process.stdout.write(JSON.stringify(out));\n"
        )
        js_in = [
            {"label": lbl, "b64": base64.b64encode(raw).decode("ascii"), "as_of": as_of}
            for lbl, raw, as_of, _, _ in cases
        ]
        proc = subprocess.run(
            ["node", "-e", js_harness],
            input=json.dumps(js_in),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        js_out = json.loads(proc.stdout)

        for (label, raw, as_of, expected_ok, expected_kind), js_res in zip(cases, js_out):
            # Run exact Python oracle: strict_inputs.parse_strict_json + audit.audit_document
            try:
                py_parsed = strict_inputs.parse_strict_json(
                    raw, f"{label}.json", max_bytes=audit.MAX_LOG_BYTES
                )
                audit.audit_document(py_parsed, as_of=as_of)
                py_ok = True
            except (strict_inputs.StrictInputError, ValueError, TypeError, KeyError):
                py_ok = False

            with self.subTest(case=label):
                self.assertEqual(py_ok, expected_ok, f"Python oracle mismatch on {label}")
                self.assertEqual(js_res["ok"], py_ok, f"JS vs Python parity mismatch on {label}: {js_res}")
                self.assertFalse(js_res["polluted"], f"prototype pollution on {label}")
                if expected_kind is not None:
                    self.assertEqual(js_res["kind"], expected_kind, js_res)

        # Verify RFC 6901 JSON Pointer escaping prevents NUL / slash / tilde key collisions in floatMarkers.
        ptr_harness = (
            engine_js
            + "\nconst p = parseStrictJsonBytes(new TextEncoder().encode("
            + "'{\"a\\\\u0000b\":1.0,\"a/b\":2.0,\"a~b\":3.0,\"a\":{\"b\":1}}'));\n"
            + "process.stdout.write(JSON.stringify({\n"
            + "  markers: Array.from(p.floatMarkers).sort(),\n"
            + "  nestedMarked: p.floatMarkers.has('/a/b')\n"
            + "}));\n"
        )
        ptr_proc = subprocess.run(
            ["node", "-e", ptr_harness],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ptr_proc.returncode, 0, ptr_proc.stderr)
        ptr_res = json.loads(ptr_proc.stdout)
        self.assertIs(ptr_res["nestedMarked"], False)
        self.assertEqual(ptr_res["markers"], ["/a\x00b", "/a~0b", "/a~1b"])

    @unittest.skipUnless(shutil.which("node"), "node not available for JS lifecycle parity test")
    def test_explorer_js_lifecycle_matches_python_queue_lifecycle(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)

        fixture_paths = (
            "handoffs.json",
            "handoffs-with-dependencies.json",
            "handoffs-with-delayed-evidence.json",
            "examples/multi-job-retrieval-handoffs.json",
        )
        cases = []
        for rel in fixture_paths:
            doc, raw, digest = ql.read_handoffs_file(ROOT / rel)
            py_doc_rep = ql.analyze_document(
                doc,
                input_name=Path(rel).name,
                input_sha256=digest,
                input_bytes=len(raw),
                include_latency_sweep=False,
            )
            doc_horizon = py_doc_rep["horizon_minute"]
            for sc, py_sc_doc in zip(doc["scenarios"], py_doc_rep["scenarios"]):
                sc_steady = ql.compute_scenario_steady_state_minute(sc)
                py_sc_own = ql.analyze_scenario(sc, horizon=sc_steady)
                cases.append((rel, "scenario_steady", sc, None, py_sc_own))
                cases.append((rel, "doc_horizon", sc, doc_horizon, py_sc_doc))

        js_harness = (
            engine_js
            + "\nconst items = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const out = items.map(it => analyzeLifecycleScenario(it.sc, it.horizon));\n"
            + "process.stdout.write(JSON.stringify(out));\n"
        )
        proc = subprocess.run(
            ["node", "-e", js_harness],
            input=json.dumps([{"sc": sc, "horizon": h} for _, _, sc, h, _ in cases]),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        js_out = json.loads(proc.stdout)

        for (rel, mode, sc, horizon, py_sc), js_sc in zip(cases, js_out):
            with self.subTest(fixture=rel, mode=mode, scenario=sc["id"]):
                py_s = py_sc["summary"]
                eff_horizon = py_sc["horizon_minute"]
                self.assertEqual(js_sc["steady_state_minute"], py_s["scenario_steady_state_minute"])
                self.assertEqual(js_sc["max_queue_depth"], py_s["peak_review_queue_depth"])
                self.assertEqual(
                    js_sc["critical_minutes"],
                    ql.critical_minutes_for_scenario(sc, eff_horizon),
                )
                self.assertEqual(js_sc["total_queue_job_minutes"], py_s["total_queue_job_minutes"])
                self.assertEqual(
                    js_sc["total_own_cause_queue_minutes"], py_s["total_own_cause_queue_minutes"]
                )
                self.assertEqual(
                    js_sc["total_cascade_only_queue_minutes"],
                    py_s["total_cascade_only_queue_minutes"],
                )
                self.assertEqual(
                    js_sc["root_cause_prerequisites"],
                    py_sc["cascade_analysis"]["root_cause_prerequisites"],
                )
                self.assertEqual(len(js_sc["jobs_dwell"]), len(py_sc["job_lifecycles"]))
                for js_j, py_j in zip(js_sc["jobs_dwell"], py_sc["job_lifecycles"]):
                    for field in (
                        "job_id",
                        "status_at_horizon",
                        "queued_minutes",
                        "own_cause_queued_minutes",
                        "cascade_only_queued_minutes",
                        "dwell_by_reason",
                        "remains_queued_at_horizon",
                        "has_irreversible_order_violation",
                    ):
                        self.assertEqual(js_j[field], py_j[field], (sc["id"], py_j["job_id"], field))
                for seg in js_sc["timeline"]:
                    self.assertEqual(
                        set(seg.keys()),
                        {"start_minute", "end_minute", "duration_minutes", "depth"},
                    )

    @unittest.skipUnless(shutil.which("node"), "node not available for JS lifecycle stress parity test")
    def test_explorer_js_lifecycle_boundaries_and_1000_job_stress_parity(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)

        boundary_scenarios = [
            {
                "id": "empty-handoffs",
                "jobs": [
                    {"id": "j1", "ready_minute": 5, "due_minute": 10},
                    {"id": "j2", "ready_minute": 10, "due_minute": 20, "depends_on": ["j1"]},
                ],
                "handoffs": [],
            },
            {
                "id": "steady-zero",
                "jobs": [{"id": "j0", "ready_minute": 0, "due_minute": 0}],
                "handoffs": [{"job_id": "j0", "completed_minute": 0, "evidence_recorded": False}],
            },
            {
                "id": "max-due-no-handoff",
                "jobs": [{"id": "jmax", "ready_minute": 100, "due_minute": 10080}],
                "handoffs": [],
            },
            {
                "id": "max-evidence-10080",
                "jobs": [
                    {"id": "j1", "ready_minute": 0, "due_minute": 10000},
                    {"id": "j2", "ready_minute": 0, "due_minute": 10050, "depends_on": ["j1"]},
                ],
                "handoffs": [
                    {
                        "job_id": "j1",
                        "completed_minute": 10000,
                        "evidence_recorded": True,
                        "evidence_minute": 10080,
                    },
                    {"job_id": "j2", "completed_minute": 10010, "evidence_recorded": True},
                ],
            },
        ]

        # Build a 1,000-job synthetic scenario spanning 0..10000 with multi-edge DAG & delayed receipts
        n_jobs = 1000
        stress_jobs = []
        stress_handoffs = []
        for i in range(n_jobs):
            ready = i * 9
            due = ready + 15
            job_obj: dict[str, object] = {"id": f"j-{i:04d}", "ready_minute": ready, "due_minute": due}
            if i >= 2:
                job_obj["depends_on"] = [f"j-{i - 2:04d}", f"j-{i - 1:04d}"]
            elif i == 1:
                job_obj["depends_on"] = ["j-0000"]
            stress_jobs.append(job_obj)
            if i % 7 == 0:
                continue  # missing handoff -> overdue
            comp = ready + (20 if i % 5 == 0 else 10)
            if i % 4 == 0:
                stress_handoffs.append(
                    {"job_id": f"j-{i:04d}", "completed_minute": comp, "evidence_recorded": False}
                )
            elif i % 3 == 0:
                stress_handoffs.append(
                    {
                        "job_id": f"j-{i:04d}",
                        "completed_minute": comp,
                        "evidence_recorded": True,
                        "evidence_minute": min(comp + 25, audit.MAX_MINUTE),
                    }
                )
            else:
                stress_handoffs.append(
                    {"job_id": f"j-{i:04d}", "completed_minute": comp, "evidence_recorded": True}
                )
        stress_scenario = {"id": "stress-1000", "jobs": stress_jobs, "handoffs": stress_handoffs}
        all_scenarios = boundary_scenarios + [stress_scenario]

        js_harness = (
            engine_js
            + "\nconst { performance } = require('perf_hooks');\n"
            + "const scenarios = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const out = scenarios.map(sc => {\n"
            + "  const t0 = performance.now();\n"
            + "  const res = analyzeLifecycleScenario(sc);\n"
            + "  const elapsed_ms = performance.now() - t0;\n"
            + "  return { elapsed_ms, res };\n"
            + "});\n"
            + "process.stdout.write(JSON.stringify(out));\n"
        )
        proc = subprocess.run(
            ["node", "-e", js_harness],
            input=json.dumps(all_scenarios),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        js_items = json.loads(proc.stdout)

        for sc, item in zip(all_scenarios, js_items):
            py_steady = ql.compute_scenario_steady_state_minute(sc)
            py_sc = ql.analyze_scenario(
                sc,
                horizon=py_steady,
                _include_transitions=False,
                _include_transitive_dag=False,
            )
            js_sc = item["res"]
            py_s = py_sc["summary"]
            with self.subTest(scenario=sc["id"]):
                self.assertEqual(js_sc["steady_state_minute"], py_s["scenario_steady_state_minute"])
                self.assertEqual(js_sc["max_queue_depth"], py_s["peak_review_queue_depth"])
                self.assertEqual(js_sc["total_queue_job_minutes"], py_s["total_queue_job_minutes"])
                self.assertEqual(
                    js_sc["total_own_cause_queue_minutes"], py_s["total_own_cause_queue_minutes"]
                )
                self.assertEqual(
                    js_sc["total_cascade_only_queue_minutes"],
                    py_s["total_cascade_only_queue_minutes"],
                )
                self.assertEqual(
                    js_sc["root_cause_prerequisites"],
                    py_sc["cascade_analysis"]["root_cause_prerequisites"],
                )
                for js_j, py_j in zip(js_sc["jobs_dwell"], py_sc["job_lifecycles"]):
                    for field in (
                        "job_id",
                        "status_at_horizon",
                        "queued_minutes",
                        "own_cause_queued_minutes",
                        "cascade_only_queued_minutes",
                        "dwell_by_reason",
                        "remains_queued_at_horizon",
                        "has_irreversible_order_violation",
                    ):
                        self.assertEqual(js_j[field], py_j[field])
                for seg in js_sc["timeline"]:
                    self.assertNotIn("review_queue", seg)
                if sc["id"] == "stress-1000":
                    self.assertLess(
                        item["elapsed_ms"],
                        200.0,
                        f"expected O((N+E) log N) <200ms for 1000 jobs, took {item['elapsed_ms']:.1f}ms",
                    )

    def test_write_mode_preflights_out_before_rendering(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            real = tmp / "real.html"
            real.write_text("orig", encoding="utf-8")
            sym = tmp / "sym.html"
            os.symlink(real, sym)
            real_dir = tmp / "real-dir"
            real_dir.mkdir()
            link_dir = tmp / "link-dir"
            os.symlink(real_dir, link_dir)

            bad_targets = [
                str(sym),
                f"{tmp / 'trailing'}/",
                f"{tmp / 'dot'}/.",
                str(link_dir / "uncreated" / "index.html"),
            ]
            if hasattr(os, "mkfifo"):
                fifo = tmp / "pipe.html"
                os.mkfifo(fifo)
                bad_targets.append(str(fifo))

            for bad_out in bad_targets:
                with self.subTest(bad_out=bad_out):
                    err_buf: list[str] = []
                    with mock.patch(
                        "build_explorer.render_explorer_html",
                        side_effect=AssertionError("should not render on bad --out"),
                    ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                        with self.assertRaises(SystemExit) as exit_ctx:
                            be.main(["--out", bad_out])
                    self.assertEqual(exit_ctx.exception.code, 2)
                    self.assertIsNone(
                        cli_hygiene.find_host_path_leak("".join(err_buf)),
                        "".join(err_buf),
                    )
            self.assertFalse((real_dir / "uncreated").exists())

    def test_embedded_json_leak_guard_catches_home_and_users_paths(self):
        for label, bad_val in (
            ("home", "/" + "home/alice/secret.json"),
            ("users-mac", "/" + "Users/bob/project"),
            ("users-win", "C:\\" + "Users\\First Last\\file.json"),
            ("ws-double", "//" + "workspace/aerial-workload-study/x.json"),
        ):
            with self.subTest(leak=label):
                with self.assertRaises(ValueError) as ctx:
                    be.render_explorer_html({"leak": bad_val})
                self.assertIn("host", str(ctx.exception).lower())

        # parser.error must redact host paths from stderr
        err_buf: list[str] = []
        with mock.patch(
            "build_explorer.safe_outputs.preflight_atomic_target",
            side_effect=ValueError("bad path: /" + "home/alice/out.html"),
        ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
            with self.assertRaises(SystemExit) as exit_ctx:
                be.main(["--out", "out.html"])
        self.assertEqual(exit_ctx.exception.code, 2)
        stderr_text = "".join(err_buf)
        self.assertNotIn("alice", stderr_text)
        self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_text), stderr_text)


if __name__ == "__main__":
    unittest.main()

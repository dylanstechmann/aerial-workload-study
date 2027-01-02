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

import artifact_bundle_diff as abd
import artifact_bundle_export as abe
import artifact_bundle_series as abs_mod
import artifact_bundle_verify as abv
import audit
import build_explorer as be
import cli_hygiene
import explorer_report_inspector as eri
import queue_lifecycle as ql
import review_decision
import review_triage
import staffing_envelope
import strict_inputs
from tests import _node_harness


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
    return _node_harness.extract_audit_engine_js(html_text)


def _inspector_ui_mock_dom_js() -> str:
    """Return a shared minimal Node.js mock DOM harness for Section 10 UI tests."""
    return (
        "const nodes = new Map();\n"
        "const body = {\n"
        "  tagName: 'BODY', id: 'body', isConnected: true, children: [],\n"
        "  appendChild: ch => { if (ch && typeof ch === 'object') ch.parentNode = body; body.children.push(ch); return ch; },\n"
        "  removeChild: ch => {\n"
        "    const idx = body.children.indexOf(ch);\n"
        "    if (idx !== -1) body.children.splice(idx, 1);\n"
        "    if (ch && typeof ch === 'object') {\n"
        "      if (document.activeElement && (document.activeElement === ch || (typeof ch.contains === 'function' && ch.contains(document.activeElement)))) {\n"
        "        document.activeElement = body;\n"
        "      }\n"
        "      ch.parentNode = null;\n"
        "    }\n"
        "    return ch;\n"
        "  },\n"
        "};\n"
        "const docEl = { tagName: 'HTML', id: 'html', isConnected: true };\n"
        "const document = {\n"
        "  body,\n"
        "  documentElement: docEl,\n"
        "  activeElement: body,\n"
        "  getElementById: id => nodes.get(id) || makeNode('div', id),\n"
        "  createElement: tag => makeNode(tag, ''),\n"
        "  createElementNS: (_ns, tag) => makeNode(tag, ''),\n"
        "  createTextNode: txt => String(txt),\n"
        "};\n"
        "function makeNode(tag, id) {\n"
        "  const cls = new Set();\n"
        "  const node = {\n"
        "    tagName: String(tag || 'div').toUpperCase(), id: id || '', parentNode: body, children: [], value: '',\n"
        "    disabled: false, hidden: false, tabIndex: 0, className: '', style: {}, attrs: {}, listeners: {},\n"
        "    get isConnected() { let cur = node; while (cur) { if (cur === body) return true; cur = cur.parentNode; } return false; },\n"
        "    classList: {\n"
        "      add: c => cls.add(c),\n"
        "      remove: c => cls.delete(c),\n"
        "      contains: c => cls.has(c),\n"
        "      toggle: (c, f) => (f === undefined ? (cls.has(c) ? cls.delete(c) : cls.add(c)) : (f ? cls.add(c) : cls.delete(c))),\n"
        "    },\n"
        "    setAttribute: (k, v) => { node.attrs[k] = String(v); if (k === 'id') { node.id = String(v); nodes.set(node.id, node); } },\n"
        "    removeAttribute: k => { delete node.attrs[k]; },\n"
        "    getAttribute: k => node.attrs[k] || null,\n"
        "    addEventListener: (ev, fn) => { (node.listeners[ev] = node.listeners[ev] || []).push(fn); },\n"
        "    focus: () => { document.activeElement = node; },\n"
        "    select: () => { document.activeElement = node; },\n"
        "    contains: target => { let cur = target; while (cur) { if (cur === node) return true; cur = cur.parentNode; } return false; },\n"
        "    closest: sel => {\n"
        "      let cur = node;\n"
        "      while (cur && cur !== body) {\n"
        "        if (sel.includes('.hidden') && cur.classList && cur.classList.contains('hidden')) return cur;\n"
        "        if (sel.includes('[hidden]') && cur.hidden) return cur;\n"
        "        cur = cur.parentNode;\n"
        "      }\n"
        "      return null;\n"
        "    },\n"
        "    querySelectorAll: () => [],\n"
        "    appendChild: ch => { if (ch && typeof ch === 'object') ch.parentNode = node; node.children.push(ch); return ch; },\n"
        "    removeChild: ch => {\n"
        "      const idx = node.children.indexOf(ch);\n"
        "      if (idx !== -1) node.children.splice(idx, 1);\n"
        "      if (ch && typeof ch === 'object') {\n"
        "        if (document.activeElement && (document.activeElement === ch || (typeof ch.contains === 'function' && ch.contains(document.activeElement)))) {\n"
        "          document.activeElement = body;\n"
        "        }\n"
        "        ch.parentNode = null;\n"
        "      }\n"
        "      return ch;\n"
        "    },\n"
        "    get textContent() { return node.children.map(c => typeof c === 'string' ? c : c.textContent).join(''); },\n"
        "    set textContent(v) {\n"
        "      for (const ch of node.children) if (ch && typeof ch === 'object') ch.parentNode = null;\n"
        "      node.children = v === '' ? [] : [String(v)];\n"
        "    },\n"
        "  };\n"
        "  if (id) nodes.set(id, node);\n"
        "  return node;\n"
        "}\n"
        "(function wireSection10Dom() {\n"
        "  const bp = makeNode('div', 'inspectorBundlePanel');\n"
        "  bp.appendChild(makeNode('div', 'inspectorBundleTray'));\n"
        "  bp.appendChild(makeNode('div', 'inspectorReportDetail'));\n"
        "  bp.appendChild(makeNode('div', 'inspectorReplayHint'));\n"
        "  bp.appendChild(makeNode('button', 'inspectorBundleDownloadBtn'));\n"
        "  const rw = makeNode('div', 'inspectorResults');\n"
        "  rw.appendChild(makeNode('button', 'inspectorDownloadReceiptBtn'));\n"
        "  rw.appendChild(makeNode('button', 'inspectorCopyBtn'));\n"
        "  rw.appendChild(makeNode('div', 'inspectorReceiptHint'));\n"
        "  makeNode('button', 'inspectorClearBtn');\n"
        "  makeNode('textarea', 'inspector-json');\n"
        "  makeNode('div', 'inspectorStatusLive');\n"
        "  makeNode('div', 'inspectorErrorBox');\n"
        "})();\n"
        "function el(tag, attrs, text) {\n"
        "  const n = document.createElement(tag);\n"
        "  if (attrs) for (const k of Object.keys(attrs)) n.setAttribute(k, attrs[k]);\n"
        "  if (text !== undefined) n.textContent = String(text);\n"
        "  return n;\n"
        "}\n"
        "function svgEl(tag, attrs, text) { return el(tag, attrs, text); }\n"
        "function renderChips() {}\n"
        "function statusBadgeClass() { return ''; }\n"
    )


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
        data = be.unpack_explorer_payload(_extract_embedded_json(html))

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
        data = be.unpack_explorer_payload(_extract_embedded_json(html))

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

        proc = _node_harness.run_node_script(
            js_harness,
            stdin_text=json.dumps({"cases": cases}),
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
        proc = _node_harness.run_node_script(
            js_harness,
            stdin_text=json.dumps(payload),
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
        proc = _node_harness.run_node_script(
            js_harness,
            stdin_text=json.dumps(js_in),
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
        ptr_proc = _node_harness.run_node_script(ptr_harness)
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
        proc = _node_harness.run_node_script(
            js_harness,
            stdin_text=json.dumps([{"sc": sc, "horizon": h} for _, _, sc, h, _ in cases]),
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
        proc = _node_harness.run_node_script(
            js_harness,
            stdin_text=json.dumps(all_scenarios),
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

    def test_cli_check_and_write_stdout_redacts_host_paths(self):
        out_buf: list[str] = []
        err_buf: list[str] = []
        with mock.patch("sys.stdout.write", side_effect=out_buf.append), mock.patch(
            "sys.stderr.write", side_effect=err_buf.append
        ):
            rc = be.main(["--check"])
        self.assertEqual(rc, 0)
        stdout_text = "".join(out_buf)
        self.assertIn("docs/index.html", stdout_text)
        self.assertIsNone(cli_hygiene.find_host_path_leak(stdout_text), stdout_text)
        self.assertEqual("".join(err_buf), "")

        # Argparse errors also redact host paths.
        err_buf = []
        with mock.patch("sys.stderr.write", side_effect=err_buf.append):
            with self.assertRaises(SystemExit) as exit_ctx:
                be.main(["--bogus", "/" + "home/alice/secret.html"])
        self.assertEqual(exit_ctx.exception.code, 2)
        stderr_text = "".join(err_buf)
        self.assertNotIn("alice", stderr_text)
        self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_text), stderr_text)

    def test_explorer_v5_section_11_markers_and_version(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        self.assertIn("Offline Audit Explorer (v8)", html)
        self.assertIn("Explorer v8 \u2014 Generated deterministically", html)
        self.assertNotIn("Explorer (v4)", html)
        self.assertNotIn("Explorer v4 \u2014", html)
        self.assertNotIn("Explorer (v5)", html)
        self.assertNotIn("Explorer v5 \u2014", html)
        self.assertNotIn("Explorer (v6)", html)
        self.assertNotIn("Explorer v6 \u2014", html)
        self.assertNotIn("Explorer (v7)", html)
        self.assertNotIn("Explorer v7 \u2014", html)
        self.assertIn('<a href="#staffing">11. Staffing Envelope', html)
        for marker in (
            '<section id="staffing" class="card" aria-labelledby="h-staffing">',
            'id="h-staffing"',
            'id="staffingFixtureSelect"',
            'id="staffingDeltaBtns"',
            'id="staffingRateBtns"',
            'id="staffingPolicyBtns"',
            'id="staffingSlaToggle"',
            'id="staffingKpis"',
            'id="staffingHeatmapFrame"',
            'id="staffingGridTable"',
            'id="staffingFrontierFrame"',
            'id="staffingFrontierBody"',
            'id="staffingGrahamHost"',
            'id="staffingDivergenceBody"',
            'id="staffingS007PolicyBtns"',
            'id="staffingS007Baseline" role="group"',
            'id="staffingS007Body"',
            "function staffingSlaSatisfied(untriaged, maxWait, slaMaxWait)",
            ".svg-frame:focus-visible{outline:2px solid var(--accent);outline-offset:2px}",
            ".preset-btn:disabled:hover{border-color:var(--border);background:var(--surface-alt);color:var(--text)}",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, html)
        for css_src_marker in (
            ".svg-frame:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }",
            ".preset-btn:disabled:hover { border-color: var(--border); background: var(--surface-alt); color: var(--text); }",
        ):
            with self.subTest(staffing_css_src_marker=css_src_marker):
                self.assertIn(css_src_marker, be._STAFFING_CSS)

        # Section ordering: Section 11 follows Section 10 and stays inside <main>.
        self.assertLess(html.index('<section id="inspector"'), html.index('<section id="staffing"'))
        self.assertLess(html.index('<section id="staffing"'), html.index("</main>"))
        # staffingSlaSatisfied is a pure helper inside the audit-engine block.
        engine_js = _extract_audit_engine_js(html)
        self.assertIn("function staffingSlaSatisfied(untriaged, maxWait, slaMaxWait)", engine_js)

        # Hardening invariants in Section 11 UI JS (I2, M1-M7): verify both readable source and compacted HTML.
        staffing_src = be._STAFFING_UI_JS
        self.assertIn("// Section 11: Staffing Envelope", staffing_src)
        render_all_src = re.search(r"function renderAll\(\)\s*\{(.*?)\n        \}", staffing_src, re.S)
        apply_fx_src = re.search(r"function applyFixture\(idx\)\s*\{(.*?)\n        \}", staffing_src, re.S)
        self.assertIsNotNone(render_all_src)
        self.assertIsNotNone(apply_fx_src)
        self.assertNotIn("renderCallouts(fx)", render_all_src.group(1))
        self.assertIn("renderCallouts(fx);", apply_fx_src.group(1))

        staffing_js = html[html.index("(function renderStaffingEnvelope()"):]
        render_all_comp = re.search(r"function renderAll\(\)\{(.*?)\}\n", staffing_js, re.S)
        apply_fx_comp = re.search(r"function applyFixture\(idx\)\{(.*?)\}\n", staffing_js, re.S)
        self.assertIsNotNone(render_all_comp)
        self.assertIsNotNone(apply_fx_comp)
        self.assertNotIn("renderCallouts(fx)", render_all_comp.group(1))
        self.assertIn("renderCallouts(fx);", apply_fx_comp.group(1))
        for js_needle in (
            'w === null ? "wait " + INF : "wait " + w + "m"',
            'bp.storm_overlap_minutes === 0 ? "ok" : "danger"',
            'bp.audit_py_auto_cleared_count === 0 ? "ok" : "danger"',
            'bp.max_triage_wait_minutes === null ? INF : bp.max_triage_wait_minutes + " min"',
            "if (!r) continue;",
            "Math.max(1, cw - 2)",
            "if (cw >= 26)",
            "failsSla && k === 0 ? cw - 36 : cw",
            ("shift start for \" + fx.title + \", ", "shift start for \"+fx.title+\", "),
            "if (lvl < 0) return;",
            'el("b", { "aria-hidden": "true" }, "\\u25cb")',
            "Number.isFinite(idx) ? Math.trunc(idx) : 0",
            "fixtureSelect.value = String(state.fx);",
            "applyFixture(Number(fixtureSelect.value) || 0);",
            '"Policy divergences (fixture)"',
            '"Graham anomalies (fixture)"',
            '"Earliest zero-churn start (selection)"',
            'SE.metric_names[idx] === "max_triage_wait_minutes"',
            'value + " min"',
            ('and " + TIMES + " mark)"', 'and "+TIMES+" mark)"'),
        ):
            src_needle, comp_needle = (
                js_needle if isinstance(js_needle, tuple) else (js_needle, eri.compact_js(js_needle))
            )
            with self.subTest(js_needle=src_needle):
                self.assertIn(src_needle, staffing_src)
                self.assertIn(comp_needle, staffing_js)
        self.assertNotIn("function startText(", staffing_src)
        self.assertNotIn("function waitPlain(", staffing_src)
        self.assertNotIn("function startText(", staffing_js)
        self.assertNotIn("function waitPlain(", staffing_js)

        section = html[html.index('<section id="staffing"'):html.index("</section>", html.index('<section id="staffing"'))]
        self.assertIn('class="local-notice"', section)
        for phrase in (
            "not a staffing recommendation",
            "infeasible within the swept grid",
            "BG-001..015",
            "owner review pending",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, section)
        self.assertGreaterEqual(section.count("aria-pressed"), 1)

        # No DOM HTML sinks or network primitives anywhere in the page.
        for forbidden in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "EventSource",
            "sendBeacon",
            "@import",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, html)
        # Section 11 never prints literal null/NaN text in static markup.
        self.assertNotIn(">null<", section)
        self.assertNotIn(">NaN<", section)

    def test_explorer_v5_section_11_grids_stay_inside_analyzer_caps(self):
        import staffing_envelope as se
        from oce_evidence import MAX_JSON_BYTES, read_json_file

        self.assertEqual(
            list(be.STAFFING_ENVELOPE_GRIDS),
            [
                "handoffs.json",
                "handoffs-with-dependencies.json",
                "handoffs-with-delayed-evidence.json",
                "examples/multi-job-retrieval-handoffs.json",
            ],
        )
        known_paths = {spec[2] for spec in be.FIXTURE_SPECS}
        for rel_path, grid in be.STAFFING_ENVELOPE_GRIDS.items():
            with self.subTest(fixture=rel_path):
                self.assertIn(rel_path, known_paths)
                doc, _ = read_json_file(ROOT / rel_path, rel_path, MAX_JSON_BYTES)
                scenario_count = len(doc["scenarios"])
                self.assertGreaterEqual(scenario_count, 1)
                cells = (
                    len(grid["receipt_deltas"])
                    * len(grid["review_minutes"])
                    * len(grid["shift_starts"])
                    * len(grid["shift_durations"])
                    * len(se.review_triage.POLICIES)
                )
                self.assertLessEqual(cells, se.MAX_GRID_CELLS)
                self.assertLessEqual(cells * scenario_count, se.MAX_SCENARIO_CELLS)

    def test_explorer_v5_assert_no_floats_rejects_nested_float(self):
        be._assert_no_floats(
            {"ok": [0, 1, True, False, None, "x", (2, {"k": 3})]},
            "root",
        )
        for bad in (
            1.5,
            0.0,
            {"nested": {"ratio": 0.75}},
            {"rows": [[0, 10, 2.5]]},
            {"tuple_nested": (1, [float("nan")])},
        ):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "float-free"):
                    be._assert_no_floats(bad, "staffing_envelope")

    def test_explorer_v5_section_11_payload_parity_and_hygiene(self):
        import review_triage
        import staffing_envelope as se
        from oce_evidence import MAX_JSON_BYTES, read_json_file

        html = INDEX_HTML.read_text(encoding="utf-8")
        data = _extract_embedded_json(html)
        sec = data["staffing_envelope"]
        compact = json.dumps(sec, sort_keys=True, separators=(",", ":"), allow_nan=False)

        # Hygiene: no generator coupling, no full digests, no floats, no host paths, size cap.
        self.assertLess(len(compact.encode("utf-8")), 120_000)
        self.assertIsNone(cli_hygiene.find_host_path_leak(compact))
        self.assertNotIn("generator", compact)
        self.assertNotIn("shift_utilization_ratio", compact)
        self.assertIsNone(re.search(r"[0-9a-f]{64}", compact), "full sha256 must not be embedded")

        def walk(node, path="staffing_envelope"):
            self.assertNotIsInstance(node, float, path)
            if isinstance(node, dict):
                for key, value in node.items():
                    self.assertNotIn(key, ("generator", "shift_utilization_ratio", "sha256", "input"))
                    walk(value, path + "." + key)
            elif isinstance(node, list):
                for idx, value in enumerate(node):
                    walk(value, f"{path}[{idx}]")

        walk(sec)

        self.assertEqual(sec["schema"], se.SCHEMA_ENVELOPE)
        self.assertEqual(sec["notes"], list(se.NOTES))
        self.assertEqual(sec["policies"], list(review_triage.POLICIES))
        self.assertEqual(
            sec["metric_names"],
            ["max_triage_wait_minutes", "triaged_transient_churn_count", "untriaged_persistent_count"],
        )
        self.assertEqual(
            sec["columns"],
            [
                "receipt_delta", "review_minutes", "shift_start", "shift_duration",
                "policy_idx", "untriaged_persistent", "triaged_persistent",
                "triaged_transient_churn", "organically_cleared",
                "total_triage_minutes", "max_triage_wait", "sla_satisfied",
            ],
        )
        for inv_key, inv_val in sec["invariants"].items():
            with self.subTest(invariant=inv_key):
                self.assertIs(inv_val, True)
        self.assertEqual(
            sorted(sec["invariants"]),
            [
                "all_cells_conservation_exact",
                "audit_py_auto_cleared_zero",
                "s007_baseline_all_policies_verified",
                "s007_storm_overlap_zero",
            ],
        )

        pol_idx = {name: i for i, name in enumerate(sec["policies"])}
        metric_idx = {name: i for i, name in enumerate(sec["metric_names"])}
        fixture_ids_by_path = {spec[2]: spec[0] for spec in be.FIXTURE_SPECS}
        titles_by_path = {spec[2]: spec[1] for spec in be.FIXTURE_SPECS}
        self.assertEqual(
            [fx["id"] for fx in sec["fixtures"]],
            [fixture_ids_by_path[p] for p in be.STAFFING_ENVELOPE_GRIDS],
        )

        def snap(values):
            return [values[name] for name in sec["metric_names"]]

        for fx, (rel_path, grid) in zip(sec["fixtures"], be.STAFFING_ENVELOPE_GRIDS.items()):
            with self.subTest(fixture=rel_path):
                doc, raw = read_json_file(ROOT / rel_path, rel_path, MAX_JSON_BYTES)
                fresh = se.sweep_document(doc, **grid)
                d = fresh["document"]
                self.assertEqual(fx["path"], rel_path)
                self.assertEqual(fx["title"], titles_by_path[rel_path])
                self.assertEqual(fx["sha256_short"], hashlib.sha256(raw).hexdigest()[:12])
                self.assertEqual(
                    fx["params"],
                    {
                        "horizon_minute": fresh["parameters"]["horizon_minute"],
                        "receipt_deltas": list(grid["receipt_deltas"]),
                        "review_minutes": list(grid["review_minutes"]),
                        "shift_durations": list(grid["shift_durations"]),
                        "shift_starts": list(grid["shift_starts"]),
                        "sla_max_wait": grid["sla_max_wait"],
                    },
                )
                self.assertEqual(
                    fx["summary"],
                    {
                        "audit_py_auto_cleared_total": 0,
                        "divergence_count": d["policy_dominance"]["policy_divergence_cell_count"],
                        "graham_count": sum(len(f["graham_anomalies"]) for f in d["frontiers"]),
                        "grid_cell_count": fresh["parameters"]["grid_cell_count"],
                        "review_rate_graham_count": len(d["review_rate_graham_anomalies"]),
                    },
                )
                self.assertEqual(len(fx["rows"]), fresh["parameters"]["grid_cell_count"])
                self.assertEqual(
                    fx["rows"],
                    [
                        [
                            c["receipt_delta"], c["review_minutes_per_item"], c["shift_start"],
                            c["shift_duration"], pol_idx[c["policy"]],
                            c["untriaged_persistent_count"], c["triaged_persistent_count"],
                            c["triaged_transient_churn_count"],
                            c["organically_cleared_without_triage_count"],
                            c["total_triage_minutes"], c["max_triage_wait_minutes"],
                            c["sla_satisfied"],
                        ]
                        for c in d["cells"]
                    ],
                )
                starts = list(grid["shift_starts"])
                self.assertEqual(
                    sec["frontier_columns"],
                    [
                        "receipt_delta", "review_minutes", "policy_idx", "zero_churn_start",
                        "zero_churn_min_duration", "min_duration_zero_by_start",
                        "min_duration_sla_by_start",
                    ],
                )
                self.assertEqual(
                    fx["frontiers"],
                    [
                        [
                            f["receipt_delta"], f["review_minutes_per_item"], pol_idx[f["policy"]],
                            f["earliest_zero_churn_shift_start"],
                            f["earliest_zero_churn_min_shift_duration"],
                            [f["min_shift_duration_for_zero_carryover_by_start"][str(s)] for s in starts],
                            None
                            if f["min_shift_duration_for_sla_by_start"] is None
                            else [f["min_shift_duration_for_sla_by_start"][str(s)] for s in starts],
                        ]
                        for f in d["frontiers"]
                    ],
                )
                self.assertEqual(
                    sec["graham_columns"],
                    [
                        "receipt_delta", "review_minutes", "policy_idx", "shift_start",
                        "duration_small", "duration_large", "worsened_metric_idx",
                        "values_small", "values_large",
                    ],
                )
                self.assertEqual(
                    fx["graham"],
                    [
                        [
                            f["receipt_delta"], f["review_minutes_per_item"], pol_idx[f["policy"]],
                            g["shift_start"], g["dur_small"], g["dur_large"],
                            [metric_idx[m] for m in g["metrics_worsened"]],
                            snap(g["values_at_dur_small"]), snap(g["values_at_dur_large"]),
                        ]
                        for f in d["frontiers"]
                        for g in f["graham_anomalies"]
                    ],
                )
                self.assertEqual(
                    sec["rate_graham_columns"],
                    [
                        "receipt_delta", "policy_idx", "shift_start", "shift_duration",
                        "review_small", "review_large", "worsened_metric_idx",
                        "values_small", "values_large",
                    ],
                )
                self.assertEqual(
                    fx["rate_graham"],
                    [
                        [
                            a["receipt_delta"], pol_idx[a["policy"]], a["shift_start"],
                            a["shift_duration"], a["review_minutes_small"], a["review_minutes_large"],
                            [metric_idx[m] for m in a["metrics_worsened"]],
                            snap(a["values_at_review_minutes_small"]),
                            snap(a["values_at_review_minutes_large"]),
                        ]
                        for a in d["review_rate_graham_anomalies"]
                    ],
                )
                self.assertEqual(
                    sec["divergence_columns"],
                    [
                        "receipt_delta", "review_minutes", "shift_start", "shift_duration",
                        "diverging_metric_idx", "untriaged_by_policy", "churn_by_policy",
                        "wait_by_policy", "sla_by_policy", "best_untriaged_policy_idx",
                        "best_churn_policy_idx", "best_wait_policy_idx",
                    ],
                )
                pols = sec["policies"]
                self.assertEqual(
                    fx["divergence"],
                    [
                        [
                            c["receipt_delta"], c["review_minutes_per_item"], c["shift_start"],
                            c["shift_duration"],
                            [metric_idx[m] for m in c["diverging_metrics"]],
                            [c["metrics_by_policy"][p]["untriaged_persistent_count"] for p in pols],
                            [c["metrics_by_policy"][p]["triaged_transient_churn_count"] for p in pols],
                            [c["metrics_by_policy"][p]["max_triage_wait_minutes"] for p in pols],
                            [c["metrics_by_policy"][p]["sla_satisfied"] for p in pols],
                            [pol_idx[p] for p in c["best_policies_by_metric"]["untriaged_persistent_count"]],
                            [pol_idx[p] for p in c["best_policies_by_metric"]["triaged_transient_churn_count"]],
                            [pol_idx[p] for p in c["best_policies_by_metric"]["max_triage_wait_minutes"]],
                        ]
                        for c in d["policy_dominance"]["policy_divergence_cells"]
                    ],
                )
                self.assertEqual(
                    len(fx["divergence"]), fx["summary"]["divergence_count"]
                )

        # Canonical staffing_envelope.evaluate_check findings are visible in the embedded grids.
        by_id = {fx["id"]: fx for fx in sec["fixtures"]}
        base = by_id["handoffs-base"]
        self.assertEqual(base["params"]["sla_max_wait"], 35)
        zc = {(f[0], f[1], f[2]): (f[3], f[4]) for f in base["frontiers"]}
        self.assertEqual(zc[(0, 10, pol_idx["audit_queue_order"])], (58, 30))
        self.assertEqual(zc[(10, 10, pol_idx["audit_queue_order"])], (60, 30))
        self.assertEqual(zc[(10, 10, pol_idx["irreversible_first"])], (58, 30))
        dom = [row for row in base["divergence"] if row[0] == 10 and row[2] == 58 and row[3] == 30]
        self.assertEqual(len(dom), 1)
        self.assertEqual(dom[0][5], [1, 1, 0, 1])  # irreversible_first alone leaves 0 untriaged
        self.assertEqual(dom[0][9], [pol_idx["irreversible_first"]])

        deps = by_id["handoffs-deps"]
        deps_div = [row for row in deps["divergence"] if row[0] == 0 and row[2] == 55 and row[3] == 30]
        self.assertEqual(len(deps_div), 1)
        self.assertEqual(deps_div[0][7], [29, 29, 20, 20])
        self.assertEqual(deps_div[0][8], [False, False, True, True])

        delayed = by_id["handoffs-delayed"]
        self.assertEqual(delayed["summary"]["graham_count"], 8)
        self.assertEqual({row[3] for row in delayed["graham"]}, {30})
        self.assertEqual({(row[4], row[5]) for row in delayed["graham"]}, {(10, 20)})
        dz = {(f[0], f[1], f[2]): (f[3], f[4]) for f in delayed["frontiers"]}
        self.assertEqual(dz[(0, 10, 0)], (42, 10))
        self.assertEqual(dz[(10, 10, 0)], (52, 10))
        self.assertGreater(delayed["summary"]["review_rate_graham_count"], 0)

        retrieval = by_id["retrieval-chain"]
        by_delta = {0: [], 10: []}
        for row in retrieval["rows"]:
            by_delta[row[0]].append(row[1:])
        self.assertEqual(by_delta[0], by_delta[10])
        self.assertEqual(retrieval["summary"]["divergence_count"], 0)
        self.assertEqual(retrieval["divergence"], [])

        # settlement-007 72h envelope parity against a fresh evaluation.
        base_doc, _ = read_json_file(ROOT / "handoffs.json", "handoffs.json", MAX_JSON_BYTES)
        s007_doc, _ = read_json_file(be.S007_AUDIT_PATH, "s007", MAX_JSON_BYTES)
        fresh7 = se.evaluate_settlement_007_envelope(base_doc, s007_doc)
        s7 = sec["s007"]
        self.assertEqual(
            s7["params"],
            {
                "daily_capacities": [30, 40, 50, 60, 70, 80],
                "evening_starts": [1170, 2610, 4050],
                "horizon_minute": fresh7["parameters"]["horizon_minute"],
                "review_minutes": [5, 10, 15, 20],
                "storm_windows": [[900, 1140], [2160, 2580], [3780, 4020]],
            },
        )
        self.assertEqual(
            s7["columns"],
            [
                "review_minutes", "daily_capacity", "policy_idx", "day1_carryover",
                "day2_carryover", "day3_carryover", "untriaged_persistent",
                "total_triage_minutes", "max_triage_wait", "storm_overlap_minutes",
            ],
        )
        self.assertEqual(
            s7["rows"],
            [
                [
                    c["review_minutes_per_item"], c["daily_capacity_minutes"], pol_idx[c["policy"]],
                    c["day1_carryover_out"], c["day2_carryover_out"], c["day3_carryover_out"],
                    c["untriaged_persistent_count"], c["total_triage_minutes"],
                    c["max_triage_wait_minutes"], c["storm_overlap_minutes"],
                ]
                for c in fresh7["cells"]
            ],
        )
        self.assertEqual(
            s7["frontier_columns"],
            [
                "review_minutes", "policy_idx", "min_capacity_zero_carryover",
                "min_capacity_zero_horizon", "max_wait_at_min_capacity",
            ],
        )
        self.assertEqual(
            s7["frontiers"],
            [
                [
                    f["review_minutes_per_item"], pol_idx[f["policy"]],
                    f["min_daily_capacity_for_zero_day2_and_day3_carryover"],
                    f["min_daily_capacity_for_zero_horizon_carryover"],
                    f["max_triage_wait_at_min_zero_carryover_capacity"],
                ]
                for f in fresh7["frontiers"]
            ],
        )
        for pol_i in range(len(sec["policies"])):
            mins = [f[2] for f in s7["frontiers"] if f[1] == pol_i]
            waits = [f[4] for f in s7["frontiers"] if f[1] == pol_i]
            with self.subTest(policy_idx=pol_i):
                self.assertEqual(mins, [30, 30, 50, 60])
                self.assertEqual(waits, [439, 444, 449, 459])
        bp = fresh7["baseline_parity"]
        self.assertEqual(
            s7["baseline_parity"],
            {
                "all_policies_parity_verified": True,
                "audit_py_auto_cleared_count": 0,
                "day1_carryover_out": bp["day1_carryover_out"],
                "day1_review_minutes": 30,
                "day2_carryover_out": bp["day2_carryover_out"],
                "day2_review_minutes": 10,
                "day3_carryover_out": 0,
                "day3_review_minutes": 50,
                "max_triage_wait_minutes": 1184,
                "policy_parity_verified": [
                    bp["by_policy"][p]["parity_verified"] for p in sec["policies"]
                ],
                "storm_overlap_minutes": 0,
                "total_review_minutes_72h": 90,
            },
        )
        self.assertEqual(bp["day2_carryover_out"], 2)
        self.assertEqual(s7["baseline_parity"]["policy_parity_verified"], [True] * 4)

    @unittest.skipUnless(shutil.which("node"), "node not available for JS SLA parity test")
    def test_explorer_v5_js_sla_predicate_matches_python_every_cell(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        data = _extract_embedded_json(html)
        sec = data["staffing_envelope"]
        engine_js = _extract_audit_engine_js(html)
        cases = []
        for fx in sec["fixtures"]:
            sla = fx["params"]["sla_max_wait"]
            for row in fx["rows"]:
                cases.append([row[5], row[10], sla, row[11]])
        # Explicit edge cases mirroring staffing_envelope._build_cell_record plus fail-closed non-int inputs.
        cases.extend([
            [0, 0, 0, True],
            [0, 35, 35, True],
            [0, 36, 35, False],
            [1, 0, 35, False],
            [1, None, 35, False],
            [0, None, 35, False],
            [0, 10, None, None],
            [0, None, None, None],
            # Fail-closed on booleans, strings, negatives, fractionals, and non-numeric objects.
            [False, 0, 35, False],
            [True, 0, 35, False],
            [0, False, 35, False],
            [0, True, 35, False],
            [0, 0, False, False],
            [0, 0, True, False],
            ["0", 10, 35, False],
            [0, "", 35, False],
            [0, "10", 35, False],
            [0, 10, "35", False],
            [-1, 0, 35, False],
            [0, -1, 35, False],
            [0, 0, -1, False],
            [0.5, 0, 35, False],
            [0, 10.5, 35, False],
            [0, 10, 35.5, False],
            [[], 0, 35, False],
            [0, {}, 35, False],
        ])
        self.assertGreater(len(cases), 290)
        js_harness = (
            engine_js
            + "\nconst input = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const out = input.map(c => staffingSlaSatisfied(c[0], c[1], c[2]));\n"
            + "const jsSpecial = [\n"
            + "  [0, NaN, 35, false],\n"
            + "  [NaN, 0, 35, false],\n"
            + "  [0, 0, NaN, false],\n"
            + "  [0, Infinity, 35, false],\n"
            + "  [0, -Infinity, 35, false],\n"
            + "  [0, 0, Infinity, false],\n"
            + "  [0, 0, -Infinity, false],\n"
            + "  [Infinity, 0, 35, false],\n"
            + "  [0, undefined, 35, false],\n"
            + "  [undefined, 0, 35, false],\n"
            + "  [0, 10, undefined, null],\n"
            + "  [0, 0, 9007199254740992, false],\n"
            + "  [0, 9007199254740992, 9007199254740992, false],\n"
            + "].map(c => ({ got: staffingSlaSatisfied(c[0], c[1], c[2]), want: c[3] }));\n"
            + "process.stdout.write(JSON.stringify({ out, jsSpecial }));\n"
        )
        proc = _node_harness.run_node_script(
            js_harness,
            stdin_text=json.dumps(cases),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        js_results = payload["out"]
        self.assertEqual(len(js_results), len(cases))
        for case, got in zip(cases, js_results):
            with self.subTest(case=case):
                self.assertEqual(got, case[3])
                self.assertIs(type(got), type(case[3]))
        for idx, item in enumerate(payload["jsSpecial"]):
            with self.subTest(js_special_idx=idx, item=item):
                self.assertEqual(item["got"], item["want"])
                self.assertIs(type(item["got"]), type(item["want"]))

    def test_explorer_v6_section_10_markers_and_version(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        html_bytes = html.encode("utf-8")
        self.assertLess(len(html_bytes), be.MAX_HTML_BYTES)
        self.assertLess(len(html_bytes), 600_000)
        self.assertIn("Offline Audit Explorer (v8)", html)
        self.assertIn("Explorer v8 \u2014 Generated deterministically", html)
        self.assertNotIn("Explorer (v5)", html)
        self.assertNotIn("Explorer v5 \u2014", html)
        self.assertNotIn("Explorer (v6)", html)
        self.assertNotIn("Explorer v6 \u2014", html)
        self.assertNotIn("Explorer (v7)", html)
        self.assertNotIn("Explorer v7 \u2014", html)
        self.assertIsNone(cli_hygiene.find_host_path_leak(html))
        for bad_dom in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
            self.assertNotIn(bad_dom, html)
        for marker in (
            'id="inspector"',
            'id="inspector-file"',
            'accept=".json,application/json" multiple',
            'id="inspector-template"',
            'id="inspector-json"',
            'id="inspectorValidateBtn"',
            'id="inspectorClearBtn"',
            'id="inspectorStatusBadge"',
            'id="inspectorSchemaBadge"',
            'id="inspectorBytes"',
            'id="inspectorSha256"',
            'id="inspectorErrorBox"',
            'id="inspectorBundlePanel" class="bundle-panel hidden">',
            'id="inspectorChecksGrid"',
            'id="inspectorLineageBanner" class="lineage-banner" aria-live="polite"',
            'id="inspectorBundleTray"',
            'id="inspectorReportDetail" class="report-detail" role="tabpanel"',
            'id="inspectorReplayHint"',
            'minmax(min(100%,175px),1fr)',
            'minmax(min(100%,220px),1fr)',
            '"aria-controls":"inspectorReportDetail"',
            'ev.key==="ArrowRight"',
            'ev.key==="ArrowLeft"',
            'id="inspectorResults"',
            'id="inspectorScenarioSelect"',
            'id="inspectorCompareSlider"',
            'id="inspectorAsOfSlider"',
            'id="inspectorSteadyBtn"',
            'id="inspectorKpis"',
            'id="inspectorQueueCurrent"',
            'id="inspectorQueueEntered"',
            'id="inspectorQueueCleared"',
            'id="inspectorQueueStill"',
            'id="inspectorDepthSvgFrame"',
            'id="inspectorDwellBody"',
            'id="inspectorIssuesBody"',
            'id="inspectorReceiptPre"',
            'id="inspectorCopyBtn"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, html)
        for src_marker in (
            '"aria-controls": "inspectorReportDetail"',
            'ev.key === "ArrowRight"',
            'ev.key === "ArrowLeft"',
        ):
            with self.subTest(inspector_src_marker=src_marker):
                self.assertIn(src_marker, eri.REPORT_INSPECTOR_UI_JS)
        for css_src_marker in (
            "minmax(min(100%, 175px), 1fr)",
            "minmax(min(100%, 220px), 1fr)",
        ):
            with self.subTest(inspector_css_src_marker=css_src_marker):
                self.assertIn(css_src_marker, eri.REPORT_INSPECTOR_CSS)
        engine_js = _extract_audit_engine_js(html)
        for symbol in (
            "REPORT_MAX_ARTIFACT_BYTES",
            "REPORT_MAX_ARTIFACTS",
            "REPORT_ANALYTICAL_SCHEMAS",
            "REPORT_SUPPORTED_SCHEMAS",
            "REPORT_SCHEMA_BUNDLE_EXPORT",
            "REPORT_SCHEMA_BUNDLE_DIFF",
            "function verifyReportBundle(",
            "function verifyReportArtifactBytes(",
            "function buildLocalInspectorReceipt(",
        ):
            with self.subTest(symbol=symbol):
                self.assertIn(symbol, engine_js)

    def _run_node_verify_bundles(self, engine_js: str, batch: list[dict]) -> list[dict]:
        js_harness = (
            engine_js
            + "\nconst batch = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const results = batch.map(c => {\n"
            + "  const items = c.items.map(it => ({ name: it.name, bytes: Uint8Array.from(Buffer.from(it.b64, 'base64')) }));\n"
            + "  const res = verifyReportBundle(items, c.options || {});\n"
            + "  const single = items.length === 1 ? verifyReportArtifactBytes(items[0].bytes, items[0].name) : null;\n"
            + "  return {\n"
            + "    label: c.label,\n"
            + "    valid: res.valid,\n"
            + "    unsafe_io: res.unsafe_io,\n"
            + "    usage_error: Boolean(res.usage_error),\n"
            + "    checks: res.checks,\n"
            + "    artifacts: res.artifacts.map(a => ({ index: a.index, name: a.name, bytes: a.bytes, sha256: a.sha256, schema: a.schema, valid: a.valid, codrop_matches: a.summary && a.summary.codrop_matches ? a.summary.codrop_matches : null, diff_matched_side: a.summary && a.summary.diff_matched_side !== undefined ? a.summary.diff_matched_side : null, series_matched_bundles: a.summary && a.summary.series_matched_bundles !== undefined ? a.summary.series_matched_bundles : null, series_matched_transition: a.summary && a.summary.series_matched_transition !== undefined ? a.summary.series_matched_transition : null })),\n"
            + "    lineage: {\n"
            + "      primary_handoffs_sha256: res.lineage.primary_handoffs_sha256,\n"
            + "      primary_handoffs_bytes: typeof res.lineage.primary_handoffs_bytes === 'bigint' ? res.lineage.primary_handoffs_bytes.toString() : res.lineage.primary_handoffs_bytes,\n"
            + "      baseline_sha256: res.lineage.baseline_sha256,\n"
            + "      candidate_sha256: res.lineage.candidate_sha256,\n"
            + "      single_source_artifact_count: res.lineage.single_source_artifact_count,\n"
            + "      compare_artifact_count: res.lineage.compare_artifact_count,\n"
            + "      comparison_links_len: res.lineage.comparison_links.length,\n"
            + "      has_diff_matched_side: Object.prototype.hasOwnProperty.call(res.lineage, 'diff_matched_side'),\n"
            + "      diff_matched_side: res.lineage.diff_matched_side !== undefined ? res.lineage.diff_matched_side : null,\n"
            + "      has_series_matched_bundles: Object.prototype.hasOwnProperty.call(res.lineage, 'series_matched_bundles'),\n"
            + "      series_matched_bundles: res.lineage.series_matched_bundles !== undefined ? res.lineage.series_matched_bundles : null,\n"
            + "      has_series_matched_transition: Object.prototype.hasOwnProperty.call(res.lineage, 'series_matched_transition'),\n"
            + "      series_matched_transition: res.lineage.series_matched_transition !== undefined ? res.lineage.series_matched_transition : null\n"
            + "    },\n"
            + "    single_valid: single ? single.valid : null,\n"
            + "    single_unsafe_io: single ? single.unsafe_io : null,\n"
            + "    errors: res.errors\n"
            + "  };\n"
            + "});\n"
            + "process.stdout.write(JSON.stringify(results));\n"
        )
        proc = _node_harness.run_node_script(
            js_harness,
            stdin_text=json.dumps(batch),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def _build_all_7_reports(self, handoffs_path: Path, candidate_path: Path) -> dict[str, dict]:
        raw_h = handoffs_path.read_bytes()
        doc_h = json.loads(raw_h.decode("utf-8"))
        sha_h = hashlib.sha256(raw_h).hexdigest()
        raw_c = candidate_path.read_bytes()
        doc_c = json.loads(raw_c.decode("utf-8"))
        sha_c = hashlib.sha256(raw_c).hexdigest()

        ql_sha = hashlib.sha256((ROOT / "queue_lifecycle.py").read_bytes()).hexdigest()
        audits_as_of = audit.audit_document(doc_h, as_of=50)
        for sc, cur in zip(doc_h["scenarios"], audits_as_of):
            ear_q = audit.audit(sc, as_of=45)["review_queue"]
            cur["review_queue_changes"] = audit.review_queue_changes(ear_q, cur["review_queue"])
        strict_audit_as_of = {
            "schema": ql.STRICT_AUDIT_SCHEMA,
            "data_kind": "synthetic",
            "audit_module_ref": "audit.py",
            "as_of_minute": 50,
            "compare_from_minute": 45,
            "input": {"name": "handoffs.json", "sha256": sha_h, "bytes": len(raw_h)},
            "generator": {"name": "queue_lifecycle.py", "version": ql.GENERATOR_VERSION, "sha256": ql_sha},
            "audits": audits_as_of,
            "authorizes": [],
            "bg_gates_status": "BG-001..015 UNRESOLVED",
            **cli_hygiene.FAIL_CLOSED_FLAGS,
        }
        strict_audit_full = {
            "schema": ql.STRICT_AUDIT_SCHEMA,
            "data_kind": "synthetic",
            "audit_module_ref": "audit.py",
            "input": {"name": "handoffs.json", "sha256": sha_h, "bytes": len(raw_h)},
            "generator": {"name": "queue_lifecycle.py", "version": ql.GENERATOR_VERSION, "sha256": ql_sha},
            "audits": audit.audit_document(doc_h),
            "authorizes": [],
            "bg_gates_status": "BG-001..015 UNRESOLVED",
            **cli_hygiene.FAIL_CLOSED_FLAGS,
        }
        q_life_default = ql.analyze_document(
            doc_h, input_name="handoffs.json", input_sha256=sha_h, input_bytes=len(raw_h),
            horizon=None, include_latency_sweep=True,
        )
        q_life_explicit = ql.analyze_document(
            doc_h, input_name="handoffs.json", input_sha256=sha_h, input_bytes=len(raw_h),
            horizon=50, include_latency_sweep=True,
        )
        q_life_no_sweep = ql.analyze_document(
            doc_h, input_name="handoffs.json", input_sha256=sha_h, input_bytes=len(raw_h),
            horizon=None, include_latency_sweep=False,
        )
        rev_dec = review_decision.build_review_decision(
            doc_h, queue_sha256=sha_h, job_id="parcel-02", decision="acknowledged_in_simulation", as_of=50
        )
        rev_triage = review_triage.simulate_review_triage(
            doc_h, shifts=[("s1", 45, 55)], review_minutes_per_item=5, policy="audit_queue_order",
            include_policy_comparison=True, input_name="handoffs.json", input_sha256=sha_h, input_bytes=len(raw_h),
        )
        rev_triage_no_cmp = review_triage.simulate_review_triage(
            doc_h, shifts=[("s1", 45, 55)], review_minutes_per_item=5, policy="irreversible_first",
            include_policy_comparison=False, input_name="handoffs.json", input_sha256=sha_h, input_bytes=len(raw_h),
        )
        life_cmp = review_triage.compare_handoff_documents(
            doc_h, doc_c, baseline_name="handoffs.json", candidate_name="handoffs-with-dependencies.json",
            baseline_sha256=sha_h, candidate_sha256=sha_c, baseline_bytes=len(raw_h), candidate_bytes=len(raw_c),
        )
        staff_env = staffing_envelope.sweep_document(
            doc_h, shift_starts=(46, 58), shift_durations=(20,), review_minutes=(5,),
            receipt_deltas=(0, 10), sla_max_wait=35, policies=("audit_queue_order", "irreversible_first"),
            input_name="handoffs.json", input_sha256=sha_h, input_bytes=len(raw_h),
        )
        staff_env_no_sla = staffing_envelope.sweep_document(
            doc_h, shift_starts=(46,), shift_durations=(20,), review_minutes=(5,),
            receipt_deltas=(0,), sla_max_wait=None, policies=("audit_queue_order",),
            input_name="handoffs.json", input_sha256=sha_h, input_bytes=len(raw_h),
        )
        sc0 = doc_h["scenarios"][0]
        sc0_steady = ql.compute_scenario_steady_state_minute(sc0)
        sc0_life = ql.analyze_scenario(sc0, horizon=sc0_steady, _include_transitions=False, _include_transitive_dag=False)
        cur0 = audit.audit(sc0, as_of=50)
        ear0 = audit.audit(sc0, as_of=45)
        receipt_7flag = {
            "schema": abv.SCHEMA_LOCAL_INSPECTOR_RECEIPT,
            "source_name": "handoffs.json",
            "input_bytes": len(raw_h),
            "input_sha256": sha_h,
            "scenario": sc0["id"],
            "as_of_minute": 50,
            "compare_from_minute": 45,
            "steady_state_minute": sc0_steady,
            "max_queue_depth": sc0_life["summary"]["peak_review_queue_depth"],
            "total_queue_job_minutes": sc0_life["summary"]["total_queue_job_minutes"],
            "review_queue": list(cur0["review_queue"]),
            "review_queue_changes": audit.review_queue_changes(ear0["review_queue"], cur0["review_queue"]),
            "dependency_issues": list(cur0.get("dependency_issues", [])),
            "synthetic": True,
            "controls_flight": False,
            "controls_robot": False,
            "physical_operation_authorized": False,
            "resolves_human_gate": False,
            "human_review_still_required": True,
            "software_auto_clears_unconfirmed_or_overdue": False,
            "bg_gates_status": "BG-001..015 UNRESOLVED",
            "authorizes": [],
        }
        receipt_9flag = {
            **receipt_7flag,
            "construction_authorized": False,
            "site_approved": False,
        }
        return {
            "strict_audit_as_of": strict_audit_as_of,
            "strict_audit_full": strict_audit_full,
            "queue_lifecycle_default": q_life_default,
            "queue_lifecycle_explicit": q_life_explicit,
            "queue_lifecycle_no_sweep": q_life_no_sweep,
            "review_decision": rev_dec,
            "review_triage": rev_triage,
            "review_triage_no_cmp": rev_triage_no_cmp,
            "lifecycle_comparison": life_cmp,
            "staffing_envelope": staff_env,
            "staffing_envelope_no_sla": staff_env_no_sla,
            "receipt_7flag": receipt_7flag,
            "receipt_9flag": receipt_9flag,
        }

    @unittest.skipUnless(shutil.which("node"), "node not available for Explorer v6 7-schema parity")
    def test_explorer_v6_js_7schema_valid_bundle_matches_python_oracle(self):
        import base64

        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        handoffs_path = ROOT / "handoffs.json"
        cand_path = ROOT / "handoffs-with-dependencies.json"
        reports = self._build_all_7_reports(handoffs_path, cand_path)
        raw_h = handoffs_path.read_bytes()
        raw_c = cand_path.read_bytes()
        sha_h = hashlib.sha256(raw_h).hexdigest()
        sha_c = hashlib.sha256(raw_c).hexdigest()

        # Also test empty-handoffs queue-lifecycle/1 (max_delay_minutes=None).
        empty_doc = {
            "schema": audit.SCHEMA_ID,
            "scenarios": [{"id": "s-empty", "jobs": [{"id": "j1", "ready_minute": 5, "due_minute": 10}], "handoffs": []}],
        }
        empty_raw = cli_hygiene.canonical_json_bytes(empty_doc)
        empty_sha = hashlib.sha256(empty_raw).hexdigest()
        empty_ql = ql.analyze_document(
            empty_doc, input_name="empty-handoffs.json", input_sha256=empty_sha, input_bytes=len(empty_raw),
            horizon=None, include_latency_sweep=True,
        )
        self.assertIsNone(empty_ql["scenarios"][0]["summary"]["max_delay_minutes"])

        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            written: dict[str, tuple[Path, bytes]] = {}
            for name, obj in reports.items():
                raw = cli_hygiene.canonical_json_bytes(obj)
                p = tmp / f"{name}.json"
                p.write_bytes(raw)
                written[name] = (p, raw)
            empty_ql_raw = cli_hygiene.canonical_json_bytes(empty_ql)
            empty_ql_path = tmp / "empty_ql.json"
            empty_ql_path.write_bytes(empty_ql_raw)
            empty_h_path = tmp / "empty_h.json"
            empty_h_path.write_bytes(empty_raw)

            all_13_keys = list(reports.keys())
            py_full = abv.verify_bundle(
                artifact_paths=[written[k][0] for k in all_13_keys],
                handoffs_path=handoffs_path,
                baseline_path=handoffs_path,
                candidate_path=cand_path,
                replay=False,
            )
            self.assertTrue(py_full["valid"], py_full["errors"])

            py_empty = abv.verify_bundle(
                artifact_paths=[empty_ql_path],
                handoffs_path=empty_h_path,
                replay=False,
            )
            self.assertTrue(py_empty["valid"], py_empty["errors"])

            batch = [
                {
                    "label": "full_13_artifact_7schema_bundle",
                    "items": [
                        {"name": f"{k}.json", "b64": base64.b64encode(written[k][1]).decode("ascii")}
                        for k in all_13_keys
                    ],
                    "options": {
                        "handoffsSha256": sha_h,
                        "handoffsBytes": len(raw_h),
                        "baselineSha256": sha_h,
                        "baselineBytes": len(raw_h),
                        "candidateSha256": sha_c,
                        "candidateBytes": len(raw_c),
                    },
                },
                {
                    "label": "empty_handoffs_nullable_max_delay",
                    "items": [{"name": "empty_ql.json", "b64": base64.b64encode(empty_ql_raw).decode("ascii")}],
                    "options": {"handoffsSha256": empty_sha, "handoffsBytes": len(empty_raw)},
                },
            ]
            # Also verify every one of the 13 individual artifacts standalone.
            py_singles: dict[str, dict] = {}
            for k in all_13_keys:
                py_singles[k] = abv.verify_bundle(artifact_paths=[written[k][0]], replay=False)
                self.assertTrue(py_singles[k]["valid"], py_singles[k]["errors"])
                batch.append({
                    "label": f"single_{k}",
                    "items": [{"name": f"{k}.json", "b64": base64.b64encode(written[k][1]).decode("ascii")}],
                    "options": {},
                })

            js_results = self._run_node_verify_bundles(engine_js, batch)
            py_by_label = {
                "full_13_artifact_7schema_bundle": py_full,
                "empty_handoffs_nullable_max_delay": py_empty,
                **{f"single_{k}": py_singles[k] for k in all_13_keys},
            }
            for js_res in js_results:
                lbl = js_res["label"]
                py_res = py_by_label[lbl]
                with self.subTest(case=lbl):
                    self.assertEqual(js_res["valid"], py_res["valid"], js_res["errors"])
                    self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"])
                    for ck in check_keys:
                        self.assertEqual(js_res["checks"][ck], py_res["checks"][ck], f"{lbl}/{ck}")
                    self.assertEqual(len(js_res["artifacts"]), len(py_res["artifacts"]))
                    for ja, pa in zip(js_res["artifacts"], py_res["artifacts"]):
                        self.assertEqual(ja["index"], pa["index"])
                        self.assertEqual(ja["name"], pa["name"])
                        self.assertEqual(ja["schema"], pa["schema"])
                        self.assertEqual(ja["sha256"], pa["sha256"])
                        self.assertEqual(ja["bytes"], pa["bytes"])
                        self.assertEqual(ja["valid"], pa["valid"])
                    for lk in (
                        "primary_handoffs_sha256",
                        "primary_handoffs_bytes",
                        "baseline_sha256",
                        "candidate_sha256",
                        "single_source_artifact_count",
                        "compare_artifact_count",
                    ):
                        self.assertEqual(js_res["lineage"][lk], py_res["lineage"][lk], f"{lbl}/lineage/{lk}")
                    if len(js_res["artifacts"]) == 1 and not batch[js_results.index(js_res)]["options"]:
                        self.assertEqual(js_res["single_valid"], py_res["valid"])
                        self.assertEqual(js_res["single_unsafe_io"], py_res["unsafe_io"])

    @unittest.skipUnless(shutil.which("node"), "node not available for Explorer v6 adversarial parity")
    def test_explorer_v6_js_adversarial_parity_against_python_oracle(self):
        import base64
        import copy

        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        handoffs_path = ROOT / "handoffs.json"
        cand_path = ROOT / "handoffs-with-dependencies.json"
        delayed_path = ROOT / "handoffs-with-delayed-evidence.json"
        reports = self._build_all_7_reports(handoffs_path, cand_path)
        raw_d = delayed_path.read_bytes()
        doc_d = json.loads(raw_d.decode("utf-8"))
        sha_d = hashlib.sha256(raw_d).hexdigest()
        other_ql = ql.analyze_document(
            doc_d, input_name="handoffs-with-delayed-evidence.json", input_sha256=sha_d, input_bytes=len(raw_d)
        )

        def to_bytes(obj: dict) -> bytes:
            return cli_hygiene.canonical_json_bytes(obj)

        cases: list[tuple[str, list[tuple[str, bytes]]]] = []

        # 1-4: strict-audit/1 adversarial
        c = copy.deepcopy(reports["strict_audit_as_of"])
        c["audits"][0]["summary"]["overdue"] += 1
        cases.append(("sa_tampered_summary", [("sa.json", to_bytes(c))]))

        c = copy.deepcopy(reports["strict_audit_as_of"])
        c["audits"][0]["jobs"][0]["evidence_recorded"] = False
        cases.append(("sa_status_evidence_mismatch", [("sa.json", to_bytes(c))]))

        c = copy.deepcopy(reports["strict_audit_as_of"])
        c["audits"][0]["jobs"].append(copy.deepcopy(c["audits"][0]["jobs"][0]))
        c["audits"][0]["job_count"] += 1
        cases.append(("sa_duplicate_job", [("sa.json", to_bytes(c))]))

        c = copy.deepcopy(reports["strict_audit_as_of"])
        c["compare_from_minute"] = 55
        cases.append(("sa_cmp_gt_as_of", [("sa.json", to_bytes(c))]))

        c = copy.deepcopy(reports["strict_audit_as_of"])
        c["audits"][0]["summary"]["overdue"] = 0.0
        cases.append(("sa_summary_float_zero", [("sa.json", to_bytes(c))]))

        c = copy.deepcopy(reports["strict_audit_as_of"])
        c["audits"][0]["summary"]["overdue"] = False
        cases.append(("sa_summary_bool_false", [("sa.json", to_bytes(c))]))

        # queue-lifecycle/1 adversarial
        c = copy.deepcopy(reports["queue_lifecycle_default"])
        c["scenarios"][0]["job_lifecycles"][0]["queued_minutes"] += 1
        cases.append(("ql_tampered_conservation", [("ql.json", to_bytes(c))]))

        c = copy.deepcopy(reports["queue_lifecycle_default"])
        c["scenarios"][0]["job_lifecycles"][0]["job_id"] = {}
        c["scenarios"][0]["job_lifecycles"][0]["queued_minutes"] += 1
        cases.append(("ql_job_id_obj", [("ql.json", to_bytes(c))]))

        c = copy.deepcopy(reports["queue_lifecycle_default"])
        del c["receipt_latency_sweep"]
        cases.append(("ql_omitted_sweep_key", [("ql.json", to_bytes(c))]))

        c = copy.deepcopy(reports["queue_lifecycle_default"])
        del c["scenarios"][0]["summary"]["max_delay_minutes"]
        cases.append(("ql_omitted_max_delay", [("ql.json", to_bytes(c))]))

        c = copy.deepcopy(reports["queue_lifecycle_default"])
        c["horizon_minute"] = float(c["horizon_minute"])
        cases.append(("ql_float_spoof_horizon", [("ql.json", to_bytes(c))]))

        c = copy.deepcopy(reports["queue_lifecycle_default"])
        c["scenarios"][0]["summary"]["unconfirmed_or_missing_jobs_auto_cleared"] = 1
        cases.append(("ql_auto_cleared_nonzero", [("ql.json", to_bytes(c))]))

        c = copy.deepcopy(reports["queue_lifecycle_default"])
        if len(c["receipt_latency_sweep"]["rows"]) >= 2:
            c["receipt_latency_sweep"]["rows"][1]["total_queue_job_minutes"] = 0
        cases.append(("ql_nonmonotonic_sweep", [("ql.json", to_bytes(c))]))

        # 11-15: review-decision/1 adversarial
        c = copy.deepcopy(reports["review_decision"])
        del c["evidence_recorded"]
        cases.append(("rd_omitted_evidence_recorded", [("rd.json", to_bytes(c))]))

        c = copy.deepcopy(reports["review_decision"])
        c["injected_extra"] = True
        cases.append(("rd_unknown_key", [("rd.json", to_bytes(c))]))

        c = copy.deepcopy(reports["review_decision"])
        c["as_of_minute"] = True
        cases.append(("rd_bool_spoof_as_of", [("rd.json", to_bytes(c))]))

        c = copy.deepcopy(reports["review_decision"])
        c["decision"] = []
        cases.append(("rd_unhashable_decision", [("rd.json", to_bytes(c))]))

        c = copy.deepcopy(reports["review_decision"])
        c["status"] = "overdue"
        c["evidence_recorded"] = None
        c["in_review_queue"] = False
        cases.append(("rd_overdue_not_in_queue", [("rd.json", to_bytes(c))]))

        # 16-21: review-triage/1 adversarial
        c = copy.deepcopy(reports["review_triage"])
        del c["policy_comparison"]
        cases.append(("rt_omitted_policy_comparison", [("rt.json", to_bytes(c))]))

        c = copy.deepcopy(reports["review_triage"])
        c["summary"]["ever_queued_job_count"] += 1
        cases.append(("rt_tampered_4way_conservation", [("rt.json", to_bytes(c))]))

        c = copy.deepcopy(reports["review_triage"])
        c["parameters"]["shifts"] = [
            {"label": "s1", "start_minute": 45, "end_minute": 55, "duration_minutes": 10, "shift_index": 0},
            {"label": "s2", "start_minute": 50, "end_minute": 60, "duration_minutes": 10, "shift_index": 1},
        ]
        cases.append(("rt_overlapping_shifts", [("rt.json", to_bytes(c))]))

        c = copy.deepcopy(reports["review_triage"])
        c["parameters"]["shifts"] = [
            {"label": "s2", "start_minute": 60, "end_minute": 70, "duration_minutes": 10, "shift_index": 0},
            {"label": "s1", "start_minute": 45, "end_minute": 55, "duration_minutes": 10, "shift_index": 1},
        ]
        cases.append(("rt_unsorted_shifts", [("rt.json", to_bytes(c))]))

        c = copy.deepcopy(reports["review_triage"])
        c["parameters"]["policy"] = {}
        cases.append(("rt_unhashable_policy", [("rt.json", to_bytes(c))]))

        c = copy.deepcopy(reports["review_triage"])
        c["parameters"]["review_minutes_per_item"] = 5.0
        cases.append(("rt_float_spoof_rate", [("rt.json", to_bytes(c))]))

        # 22-24: lifecycle-comparison/1 adversarial
        c = copy.deepcopy(reports["lifecycle_comparison"])
        c["document_deltas"]["deltas"]["total_queue_job_minutes"] += 3
        cases.append(("lc_tampered_delta", [("lc.json", to_bytes(c))]))

        c = copy.deepcopy(reports["lifecycle_comparison"])
        c["changed_job_count"] += 1
        cases.append(("lc_tampered_changed_count", [("lc.json", to_bytes(c))]))

        cases.append((
            "lc_unlinked_to_primary_handoffs",
            [("other_ql.json", to_bytes(other_ql)), ("lc.json", to_bytes(reports["lifecycle_comparison"]))],
        ))

        # 25-30: staffing-envelope/1 adversarial
        c = copy.deepcopy(reports["staffing_envelope"])
        c["document"]["cells"][0]["sla_satisfied"] = not c["document"]["cells"][0]["sla_satisfied"]
        cases.append(("se_tampered_sla_satisfied", [("se.json", to_bytes(c))]))

        c = copy.deepcopy(reports["staffing_envelope"])
        del c["parameters"]["sla_max_wait"]
        cases.append(("se_omitted_sla_max_wait", [("se.json", to_bytes(c))]))

        c = copy.deepcopy(reports["staffing_envelope"])
        c["parameters"]["max_grid_cells"] = 512.0
        cases.append(("se_float_spoof_max_grid", [("se.json", to_bytes(c))]))

        c = copy.deepcopy(reports["staffing_envelope"])
        c["parameters"]["shift_starts"] = list(range(1, 300))
        c["parameters"]["shift_durations"] = [1, 2]
        c["parameters"]["grid_cell_count"] = 299 * 2 * 1 * 2 * 2
        cases.append(("se_gt_512_grid", [("se.json", to_bytes(c))]))

        c = copy.deepcopy(reports["staffing_envelope"])
        c["summary"]["audit_py_auto_cleared_total"] = False
        cases.append(("se_bool_spoof_auto_cleared", [("se.json", to_bytes(c))]))

        c = copy.deepcopy(reports["staffing_envelope"])
        c["input"]["bytes"] = 10**400
        c["document"]["cells"][0]["total_jobs"] = 10**400
        cases.append(("se_huge_bigint_10_400", [("se.json", to_bytes(c))]))

        # 31-34: local-inspector-receipt/1 adversarial
        c = copy.deepcopy(reports["receipt_9flag"])
        c["physical_operation_authorized"] = True
        cases.append(("li_flipped_physical_auth", [("li.json", to_bytes(c))]))

        c = copy.deepcopy(reports["receipt_9flag"])
        c["construction_authorized"] = True
        cases.append(("li_flipped_construction_auth", [("li.json", to_bytes(c))]))

        c = copy.deepcopy(reports["receipt_9flag"])
        c["max_queue_depth"] = 500
        c["total_queue_job_minutes"] = 1
        cases.append(("li_tot_lt_max_depth", [("li.json", to_bytes(c))]))

        c = copy.deepcopy(reports["receipt_9flag"])
        c["source_name"] = "../escape.json"
        cases.append(("li_dotdot_source_name", [("li.json", to_bytes(c))]))

        # 35: mixed-source lineage
        cases.append((
            "mixed_source_sha256",
            [("ql_a.json", to_bytes(reports["queue_lifecycle_default"])), ("ql_b.json", to_bytes(other_ql))],
        ))

        # 36-38: forbidden privacy keys (lat, LAT, gpx_path)
        for p_lbl, p_key in (("priv_lat", "lat"), ("priv_LAT", "LAT"), ("priv_gpx_path", "gpx_path")):
            c = copy.deepcopy(reports["queue_lifecycle_default"])
            c["document_summary"][p_key] = 0
            cases.append((p_lbl, [("priv.json", to_bytes(c))]))

        # 39-41: host-path leaks (/home/alice, C:\Users\First Last, \u002fworkspace)
        c = copy.deepcopy(reports["receipt_9flag"])
        c["source_name"] = "/" + "home/alice/handoffs.json"
        cases.append(("leak_home_alice", [("leak1.json", to_bytes(c))]))

        c = copy.deepcopy(reports["queue_lifecycle_default"])
        c["notes"] = ["C:\\" + "Users\\First Last\\handoffs.json"]
        cases.append(("leak_win_users", [("leak2.json", to_bytes(c))]))

        raw_uni = to_bytes(reports["queue_lifecycle_default"]).replace(
            b'"handoffs.json"', b'"\\u002fwork' + b'space\\u002fhandoffs.json"'
        )
        cases.append(("leak_unicode_escaped_ws", [("leak3.json", raw_uni)]))

        # 42-45: strict JSON failures (duplicate key, >4300 int digits, NaN, malformed)
        cases.append(("json_dup_key", [("dup.json", b'{"schema": "a", "schema": "b"}')]))
        cases.append(("json_4301_digits", [("big.json", b'{"n": ' + (b"9" * 4301) + b"}")]))
        cases.append(("json_nan", [("nan.json", b'{"schema": NaN}')]))
        cases.append(("json_malformed", [("bad.json", b'{"schema":')]))

        # 46: oversized > 4,194,304 bytes
        cases.append(("oversized_4mb_plus_1", [("huge.json", b" " * (abv.MAX_ARTIFACT_BYTES + 1))]))

        self.assertGreaterEqual(len(cases), 45)
        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        py_results: dict[str, dict] = {}
        node_batch: list[dict] = []
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for idx, (label, file_specs) in enumerate(cases):
                case_dir = tmp / f"case_{idx}"
                case_dir.mkdir()
                paths: list[Path] = []
                js_items: list[dict] = []
                for fname, raw in file_specs:
                    p = case_dir / fname
                    p.write_bytes(raw)
                    paths.append(p)
                    js_items.append({"name": fname, "b64": base64.b64encode(raw).decode("ascii")})
                py_res = abv.verify_bundle(artifact_paths=paths, replay=False)
                self.assertFalse(py_res["valid"], f"Python oracle unexpectedly accepted {label}")
                py_results[label] = py_res
                node_batch.append({"label": label, "items": js_items, "options": {}})

            # Also verify >32 bundle files (33 files) fails closed in both Python and JS.
            one_raw = to_bytes(reports["review_decision"])
            one_p = tmp / "one_rd.json"
            one_p.write_bytes(one_raw)
            with self.assertRaises(abv.UsageError):
                abv.verify_bundle(artifact_paths=[one_p] * (abv.MAX_ARTIFACTS + 1), replay=False)
            node_batch.append({
                "label": "gt_32_bundle_files",
                "items": [{"name": f"r{i}.json", "b64": base64.b64encode(one_raw).decode("ascii")} for i in range(33)],
                "options": {},
            })

        js_results = self._run_node_verify_bundles(engine_js, node_batch)
        for js_res in js_results:
            lbl = js_res["label"]
            if lbl == "gt_32_bundle_files":
                self.assertFalse(js_res["valid"])
                self.assertTrue(js_res["usage_error"])
                continue
            py_res = py_results[lbl]
            with self.subTest(adversarial=lbl):
                self.assertEqual(js_res["valid"], py_res["valid"], lbl)
                self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"], lbl)
                for ck in check_keys:
                    self.assertEqual(
                        js_res["checks"][ck],
                        py_res["checks"][ck],
                        f"{lbl} check {ck}: js={js_res['checks'][ck]} py={py_res['checks'][ck]} js_errs={js_res['errors']} py_errs={py_res['errors']}",
                    )

    @unittest.skipUnless(shutil.which("node"), "node not available for 9-flag receipt replay test")
    def test_explorer_v6_9flag_receipt_roundtrips_python_replay_verifier(self):
        import base64

        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        js_harness = (
            engine_js
            + "\nconst req = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const raw = Uint8Array.from(Buffer.from(req.b64, 'base64'));\n"
            + "const parsed = parseStrictJsonBytes(raw);\n"
            + "validateDocument(parsed.value, parsed.floatMarkers);\n"
            + "const sc = parsed.value.scenarios[0];\n"
            + "const lc = analyzeLifecycleScenario(sc, null, parsed.floatMarkers, '/scenarios/0');\n"
            + "const cur = auditScenario(sc, req.as_of);\n"
            + "const ear = auditScenario(sc, req.compare_from);\n"
            + "const delta = reviewQueueChanges(ear.review_queue, cur.review_queue);\n"
            + "const receipt = buildLocalInspectorReceipt(req.source_name, raw.byteLength, sha256Hex(raw), sc.id, lc, req.as_of, req.compare_from, cur, delta);\n"
            + "process.stdout.write(JSON.stringify(receipt));\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for rel, cmp_from, as_of in (
                ("handoffs.json", 45, 50),
                ("handoffs-with-dependencies.json", 46, 55),
            ):
                with self.subTest(fixture=rel):
                    h_path = ROOT / rel
                    raw = h_path.read_bytes()
                    proc = _node_harness.run_node_script(
                        js_harness,
                        stdin_text=json.dumps({
                            "source_name": rel,
                            "b64": base64.b64encode(raw).decode("ascii"),
                            "compare_from": cmp_from,
                            "as_of": as_of,
                        }),
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    receipt = json.loads(proc.stdout)
                    # Verify all 9 FAIL_CLOSED_FLAGS are present with exact values.
                    for flag, expected in cli_hygiene.FAIL_CLOSED_FLAGS.items():
                        self.assertIn(flag, receipt)
                        self.assertIs(receipt[flag], expected)
                    self.assertIs(receipt["construction_authorized"], False)
                    self.assertIs(receipt["site_approved"], False)
                    receipt_path = tmp / f"receipt_{Path(rel).name}"
                    receipt_path.write_bytes(cli_hygiene.canonical_json_bytes(receipt))
                    py_rep = abv.verify_bundle(
                        artifact_paths=[receipt_path],
                        handoffs_path=h_path,
                        replay=True,
                    )
                    self.assertTrue(py_rep["valid"], py_rep["errors"])
                    self.assertEqual(py_rep["checks"]["deterministic_replay"], abv.CHECK_PASS)
                    for ck in abv.VERIFY_REQUIRED_CHECK_KEYS:
                        self.assertEqual(py_rep["checks"][ck], abv.CHECK_PASS)

            # M2: invalid/control-char/'..' source_name falls back cleanly to "local-handoffs.json",
            # and M3: _rCanonForScan escapes non-ASCII (0x7f..0xffff) matching Python ensure_ascii=True.
            h_path = ROOT / "handoffs.json"
            raw = h_path.read_bytes()
            for idx, (bad_src, expected_src) in enumerate((
                ("..", "local-handoffs.json"),
                ("\x01bad.json", "local-handoffs.json"),
                ("/" + "home/alice/handoffs.json", "handoffs.json"),
            )):
                with self.subTest(bad_source_name=bad_src):
                    proc = _node_harness.run_node_script(
                        js_harness,
                        stdin_text=json.dumps({
                            "source_name": bad_src,
                            "b64": base64.b64encode(raw).decode("ascii"),
                            "compare_from": 45,
                            "as_of": 50,
                        }),
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    receipt = json.loads(proc.stdout)
                    self.assertEqual(receipt["source_name"], expected_src)
                    receipt_path = tmp / f"receipt_fallback_{idx}.json"
                    receipt_path.write_bytes(cli_hygiene.canonical_json_bytes(receipt))
                    py_rep = abv.verify_bundle(artifact_paths=[receipt_path], handoffs_path=h_path, replay=True)
                    self.assertTrue(py_rep["valid"], py_rep["errors"])

            canon_probe = _node_harness.run_node_script(
                engine_js + "\nprocess.stdout.write(_rCanonForScan({a: '\\x7f\\u00e9\\u4e2d'}));\n"
            )
            self.assertEqual(canon_probe.returncode, 0, canon_probe.stderr)
            self.assertEqual(
                canon_probe.stdout,
                json.dumps({"a": "\x7f\u00e9\u4e2d"}, separators=(",", ":"), ensure_ascii=True),
            )

    @unittest.skipUnless(shutil.which("node"), "node not available for Explorer v7 export-receipt parity")
    def test_explorer_v7_export_receipt_valid_and_codrop_parity(self):
        import base64

        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        h_main = ROOT / "handoffs.json"
        h_deps = ROOT / "handoffs-with-dependencies.json"
        raw_main = h_main.read_bytes()
        raw_deps = h_deps.read_bytes()
        sha_main = hashlib.sha256(raw_main).hexdigest()
        sha_deps = hashlib.sha256(raw_deps).hexdigest()

        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            variants = [
                (
                    "v1_no_handoffs_no_base_no_dec",
                    dict(handoffs_path=h_main, out_dir=tmp / "b1", include_handoffs=False),
                    [{"name": h_main.name, "bytes": len(raw_main), "sha256": sha_main}],
                    {"handoffsSha256": sha_main, "handoffsBytes": len(raw_main)},
                ),
                (
                    "v2_inc_handoffs_decision",
                    dict(
                        handoffs_path=h_main,
                        out_dir=tmp / "b2",
                        include_handoffs=True,
                        decision_job_id="parcel-02",
                        decision="acknowledged_in_simulation",
                    ),
                    [{"name": h_main.name, "bytes": len(raw_main), "sha256": sha_main}],
                    {"handoffsSha256": sha_main, "handoffsBytes": len(raw_main)},
                ),
                (
                    "v3_inc_handoffs_same_baseline",
                    dict(
                        handoffs_path=h_main,
                        baseline_path=h_main,
                        out_dir=tmp / "b3",
                        include_handoffs=True,
                    ),
                    [{"name": h_main.name, "bytes": len(raw_main), "sha256": sha_main}],
                    {
                        "handoffsSha256": sha_main,
                        "handoffsBytes": len(raw_main),
                        "baselineSha256": sha_main,
                        "baselineBytes": len(raw_main),
                        "candidateSha256": sha_main,
                        "candidateBytes": len(raw_main),
                    },
                ),
                (
                    "v4_inc_handoffs_diff_baseline_decision",
                    dict(
                        handoffs_path=h_deps,
                        baseline_path=h_main,
                        out_dir=tmp / "b4",
                        include_handoffs=True,
                        decision_job_id="parcel-02",
                        decision="deferred",
                        as_of=55,
                        compare_from=46,
                    ),
                    [
                        {"name": h_deps.name, "bytes": len(raw_deps), "sha256": sha_deps},
                        {"name": h_main.name, "bytes": len(raw_main), "sha256": sha_main},
                    ],
                    {
                        "handoffsSha256": sha_deps,
                        "handoffsBytes": len(raw_deps),
                        "baselineSha256": sha_main,
                        "baselineBytes": len(raw_main),
                        "candidateSha256": sha_deps,
                        "candidateBytes": len(raw_deps),
                    },
                ),
            ]
            batch: list[dict] = []
            py_by_label: dict[str, dict] = {}
            for vname, kwargs, src_hfiles, h_opts in variants:
                receipt = abe.export_bundle(**kwargs)
                rcpt_bytes = cli_hygiene.canonical_json_bytes(receipt)
                out_dir = kwargs["out_dir"]
                report_items: list[tuple[str, bytes]] = []
                copied_hfiles: list[dict] = []
                for f_ent in receipt["bundle"]["files"]:
                    fpath = out_dir / f_ent["name"]
                    fraw = fpath.read_bytes()
                    if f_ent["role"] == "report":
                        report_items.append((f_ent["name"], fraw))
                    else:
                        copied_hfiles.append(
                            {"name": f_ent["name"], "bytes": len(fraw), "sha256": f_ent["sha256"]}
                        )
                eff_hfiles = copied_hfiles if receipt["bundle"]["include_handoffs"] else src_hfiles

                # Mode 1: standalone receipt
                lbl_s = f"{vname}_standalone"
                py_by_label[lbl_s] = eri.verify_v7_bundle_bytes([(f"{vname}-receipt.json", rcpt_bytes)])
                self.assertTrue(py_by_label[lbl_s]["valid"], py_by_label[lbl_s]["errors"])
                batch.append({
                    "label": lbl_s,
                    "items": [{"name": f"{vname}-receipt.json", "b64": base64.b64encode(rcpt_bytes).decode("ascii")}],
                    "options": {},
                })

                # Mode 2: receipt + handoffs only
                lbl_h = f"{vname}_plus_handoffs"
                py_by_label[lbl_h] = eri.verify_v7_bundle_bytes(
                    [(f"{vname}-receipt.json", rcpt_bytes)],
                    handoff_files=eff_hfiles,
                    handoffs_sha256=h_opts.get("handoffsSha256"),
                    handoffs_bytes=h_opts.get("handoffsBytes"),
                    baseline_sha256=h_opts.get("baselineSha256"),
                    baseline_bytes=h_opts.get("baselineBytes"),
                    candidate_sha256=h_opts.get("candidateSha256"),
                    candidate_bytes=h_opts.get("candidateBytes"),
                )
                self.assertTrue(py_by_label[lbl_h]["valid"], py_by_label[lbl_h]["errors"])
                batch.append({
                    "label": lbl_h,
                    "items": [{"name": f"{vname}-receipt.json", "b64": base64.b64encode(rcpt_bytes).decode("ascii")}],
                    "options": {**h_opts, "handoffFiles": eff_hfiles},
                })

                # Mode 3: full co-drop (receipt + all exported reports + handoffs)
                lbl_f = f"{vname}_full_codrop"
                full_items = [(f"{vname}-receipt.json", rcpt_bytes)] + report_items
                py_by_label[lbl_f] = eri.verify_v7_bundle_bytes(
                    full_items,
                    handoff_files=eff_hfiles,
                    handoffs_sha256=h_opts.get("handoffsSha256"),
                    handoffs_bytes=h_opts.get("handoffsBytes"),
                    baseline_sha256=h_opts.get("baselineSha256"),
                    baseline_bytes=h_opts.get("baselineBytes"),
                    candidate_sha256=h_opts.get("candidateSha256"),
                    candidate_bytes=h_opts.get("candidateBytes"),
                )
                self.assertTrue(py_by_label[lbl_f]["valid"], py_by_label[lbl_f]["errors"])
                batch.append({
                    "label": lbl_f,
                    "items": [
                        {"name": n, "b64": base64.b64encode(b).decode("ascii")} for n, b in full_items
                    ],
                    "options": {**h_opts, "handoffFiles": eff_hfiles},
                })

            js_results = self._run_node_verify_bundles(engine_js, batch)
            for js_res in js_results:
                lbl = js_res["label"]
                py_res = py_by_label[lbl]
                with self.subTest(case=lbl):
                    self.assertEqual(js_res["valid"], py_res["valid"], js_res["errors"])
                    self.assertTrue(js_res["valid"], js_res["errors"])
                    self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"])
                    for ck in check_keys:
                        self.assertEqual(js_res["checks"][ck], py_res["checks"][ck], f"{lbl}/{ck}")
                    self.assertEqual(
                        js_res["lineage"]["primary_handoffs_sha256"],
                        py_res["lineage"]["primary_handoffs_sha256"],
                    )
                    self.assertEqual(
                        js_res["lineage"]["primary_handoffs_bytes"],
                        py_res["lineage"]["primary_handoffs_bytes"],
                    )
                    if lbl.endswith("_full_codrop"):
                        rcpt_art = js_res["artifacts"][0]
                        self.assertIsNotNone(rcpt_art["codrop_matches"])
                        self.assertTrue(
                            all(v == "exact" for v in rcpt_art["codrop_matches"].values()),
                            rcpt_art["codrop_matches"],
                        )

    @unittest.skipUnless(shutil.which("node"), "node not available for Explorer v7 bundle-diff parity")
    def test_explorer_v7_bundle_diff_valid_and_codrop_parity(self):
        import base64

        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        h_main = ROOT / "handoffs.json"
        h_deps = ROOT / "handoffs-with-dependencies.json"
        raw_main = h_main.read_bytes()
        raw_deps = h_deps.read_bytes()
        sha_main = hashlib.sha256(raw_main).hexdigest()
        sha_deps = hashlib.sha256(raw_deps).hexdigest()

        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            dir_a = tmp / "bundle_a"
            dir_b = tmp / "bundle_b"
            dir_s1 = tmp / "bundle_shift_short"
            dir_s2 = tmp / "bundle_shift_long"
            dir_drift = tmp / "bundle_drift"

            rcpt_a = abe.export_bundle(handoffs_path=h_main, out_dir=dir_a, include_handoffs=True)
            rcpt_b = abe.export_bundle(
                handoffs_path=h_deps,
                baseline_path=h_main,
                out_dir=dir_b,
                include_handoffs=True,
                decision_job_id="parcel-02",
                decision="deferred",
            )
            abe.export_bundle(
                handoffs_path=h_deps,
                out_dir=dir_s1,
                shifts=[("shift-01", 46, 66)],
                envelope_shift_starts=[46],
                envelope_shift_durations=[10, 20],
                envelope_sla_max_wait=15,
                include_handoffs=True,
            )
            abe.export_bundle(
                handoffs_path=h_deps,
                out_dir=dir_s2,
                shifts=[("shift-01", 46, 106)],
                envelope_shift_starts=[46],
                envelope_shift_durations=[10, 20, 40],
                envelope_sla_max_wait=35,
                include_handoffs=True,
            )
            # Construct a valid generator-drift bundle (same reports, modified generator.version/sha256, replay=False).
            abe.export_bundle(handoffs_path=h_main, out_dir=dir_drift, include_handoffs=True)
            ql_p = dir_drift / "02-queue-lifecycle.json"
            ql_obj = json.loads(ql_p.read_text(encoding="utf-8"))
            ql_obj["generator"]["version"] = "2"
            ql_obj["generator"]["sha256"] = "a" * 64
            ql_p.write_bytes(cli_hygiene.canonical_json_bytes(ql_obj))

            diff_id = abd.diff_bundles(before_dir=dir_a, after_dir=dir_a, replay=True, check_generator_sha256=True)
            diff_ab = abd.diff_bundles(before_dir=dir_a, after_dir=dir_b, replay=True, check_generator_sha256=True)
            diff_ba = abd.diff_bundles(before_dir=dir_b, after_dir=dir_a, replay=True, check_generator_sha256=True)
            diff_shift = abd.diff_bundles(before_dir=dir_s1, after_dir=dir_s2, replay=True, check_generator_sha256=True)
            diff_drift = abd.diff_bundles(before_dir=dir_a, after_dir=dir_drift, replay=False, check_generator_sha256=False)

            for nm, dr in (
                ("id", diff_id),
                ("ab", diff_ab),
                ("ba", diff_ba),
                ("shift", diff_shift),
                ("drift", diff_drift),
            ):
                self.assertTrue(dr["valid"], f"{nm}: {dr['errors']}")
            self.assertTrue(diff_id["diff"]["identical"])
            self.assertGreater(len(diff_drift["diff"]["generator_drift"]), 0)
            self.assertGreater(
                len(diff_ab["diff"]["regressions"]) + len(diff_ab["diff"]["improvements"]), 0
            )
            self.assertGreater(
                len(diff_shift["diff"]["regressions"]) + len(diff_shift["diff"]["improvements"]), 0
            )

            id_bytes = cli_hygiene.canonical_json_bytes(diff_id)
            ab_bytes = cli_hygiene.canonical_json_bytes(diff_ab)
            ba_bytes = cli_hygiene.canonical_json_bytes(diff_ba)
            sh_bytes = cli_hygiene.canonical_json_bytes(diff_shift)
            dr_bytes = cli_hygiene.canonical_json_bytes(diff_drift)
            rcpt_a_bytes = cli_hygiene.canonical_json_bytes(rcpt_a)
            rcpt_b_bytes = cli_hygiene.canonical_json_bytes(rcpt_b)

            a_reports = [(f["name"], (dir_a / f["name"]).read_bytes()) for f in rcpt_a["bundle"]["files"] if f["role"] == "report"]
            b_reports = [(f["name"], (dir_b / f["name"]).read_bytes()) for f in rcpt_b["bundle"]["files"] if f["role"] == "report"]
            h_a = [{"name": h_main.name, "bytes": len(raw_main), "sha256": sha_main}]
            h_b = [
                {"name": h_deps.name, "bytes": len(raw_deps), "sha256": sha_deps},
                {"name": h_main.name, "bytes": len(raw_main), "sha256": sha_main},
            ]

            cases = [
                ("diff_identity_standalone", [("diff_id.json", id_bytes)], {}, None),
                ("diff_ab_standalone", [("diff_ab.json", ab_bytes)], {}, None),
                ("diff_ba_standalone", [("diff_ba.json", ba_bytes)], {}, None),
                ("diff_shift_standalone", [("diff_shift.json", sh_bytes)], {}, None),
                ("diff_drift_standalone", [("diff_drift.json", dr_bytes)], {}, None),
                ("diff_id_codrop_both", [("diff_id.json", id_bytes), a_reports[0]], {}, "both"),
                ("diff_ab_codrop_before_reports", [("diff_ab.json", ab_bytes)] + a_reports, {"handoffFiles": h_a, "handoffsSha256": sha_main, "handoffsBytes": len(raw_main)}, "before"),
                ("diff_ab_codrop_after_reports", [("diff_ab.json", ab_bytes)] + b_reports, {"handoffFiles": h_b, "handoffsSha256": sha_deps, "handoffsBytes": len(raw_deps), "baselineSha256": sha_main, "baselineBytes": len(raw_main), "candidateSha256": sha_deps, "candidateBytes": len(raw_deps)}, "after"),
                ("diff_ab_codrop_before_receipt", [("diff_ab.json", ab_bytes), ("rcpt_a.json", rcpt_a_bytes)], {}, "before"),
                ("diff_ab_codrop_after_receipt_and_bundle", [("diff_ab.json", ab_bytes), ("rcpt_b.json", rcpt_b_bytes)] + b_reports, {"handoffFiles": h_b, "handoffsSha256": sha_deps, "handoffsBytes": len(raw_deps), "baselineSha256": sha_main, "baselineBytes": len(raw_main), "candidateSha256": sha_deps, "candidateBytes": len(raw_deps)}, "after"),
                ("diff_ab_codrop_after_handoff_only", [("diff_ab.json", ab_bytes)], {"handoffFiles": [{"name": h_deps.name, "bytes": len(raw_deps), "sha256": sha_deps}]}, "after"),
            ]

            batch = []
            py_by_label = {}
            exp_side_by_label = {}
            for lbl, items, opts, exp_side in cases:
                py_res = eri.verify_v7_bundle_bytes(
                    items,
                    handoff_files=opts.get("handoffFiles"),
                    handoffs_sha256=opts.get("handoffsSha256"),
                    handoffs_bytes=opts.get("handoffsBytes"),
                    baseline_sha256=opts.get("baselineSha256"),
                    baseline_bytes=opts.get("baselineBytes"),
                    candidate_sha256=opts.get("candidateSha256"),
                    candidate_bytes=opts.get("candidateBytes"),
                )
                self.assertTrue(py_res["valid"], f"{lbl}: {py_res['errors']}")
                self.assertEqual(py_res["lineage"].get("diff_matched_side"), exp_side, lbl)
                py_by_label[lbl] = py_res
                exp_side_by_label[lbl] = exp_side
                batch.append({
                    "label": lbl,
                    "items": [{"name": n, "b64": base64.b64encode(b).decode("ascii")} for n, b in items],
                    "options": opts,
                })

            js_results = self._run_node_verify_bundles(engine_js, batch)
            for js_res in js_results:
                lbl = js_res["label"]
                py_res = py_by_label[lbl]
                with self.subTest(case=lbl):
                    self.assertEqual(js_res["valid"], py_res["valid"], js_res["errors"])
                    self.assertTrue(js_res["valid"], js_res["errors"])
                    self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"])
                    self.assertTrue(js_res["lineage"]["has_diff_matched_side"])
                    self.assertEqual(js_res["lineage"]["diff_matched_side"], exp_side_by_label[lbl])
                    for ck in check_keys:
                        self.assertEqual(js_res["checks"][ck], py_res["checks"][ck], f"{lbl}/{ck}")

    @unittest.skipUnless(shutil.which("node"), "node not available for Explorer v7 adversarial parity")
    def test_explorer_v7_adversarial_parity_export_and_diff(self):
        import base64
        import copy

        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        h_main = ROOT / "handoffs.json"
        h_deps = ROOT / "handoffs-with-dependencies.json"
        h_del = ROOT / "handoffs-with-delayed-evidence.json"
        raw_main = h_main.read_bytes()
        raw_deps = h_deps.read_bytes()
        raw_del = h_del.read_bytes()
        sha_main = hashlib.sha256(raw_main).hexdigest()
        sha_deps = hashlib.sha256(raw_deps).hexdigest()
        sha_del = hashlib.sha256(raw_del).hexdigest()

        def to_bytes(obj: dict) -> bytes:
            return cli_hygiene.canonical_json_bytes(obj)

        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            dir_a = tmp / "a"
            dir_b = tmp / "b"
            dir_c = tmp / "c"
            dir_bad = tmp / "bad"
            dir_bad.mkdir()
            (dir_bad / "01-strict-audit.json").write_text('{"schema": "bad/1"}\n', encoding="utf-8")

            rcpt_a = abe.export_bundle(handoffs_path=h_main, out_dir=dir_a, include_handoffs=False)
            rcpt_b = abe.export_bundle(
                handoffs_path=h_deps,
                baseline_path=h_main,
                out_dir=dir_b,
                include_handoffs=True,
                decision_job_id="parcel-02",
                decision="deferred",
                as_of=55,
                compare_from=46,
            )
            rcpt_c = abe.export_bundle(handoffs_path=h_del, out_dir=dir_c, include_handoffs=True)
            diff_ab = abd.diff_bundles(
                before_dir=dir_a,
                after_dir=dir_b,
                before_handoffs=h_main,
                replay=True,
                check_generator_sha256=True,
            )
            self.assertTrue(diff_ab["valid"], diff_ab["errors"])
            diff_failed = abd.diff_bundles(before_dir=dir_a, after_dir=dir_bad, before_handoffs=h_main, replay=False)
            self.assertFalse(diff_failed["valid"])

            a_reports = [(f["name"], (dir_a / f["name"]).read_bytes()) for f in rcpt_a["bundle"]["files"] if f["role"] == "report"]
            b_reports = [(f["name"], (dir_b / f["name"]).read_bytes()) for f in rcpt_b["bundle"]["files"] if f["role"] == "report"]
            c_reports = [(f["name"], (dir_c / f["name"]).read_bytes()) for f in rcpt_c["bundle"]["files"] if f["role"] == "report"]

            h_b = [
                {"name": h_deps.name, "bytes": len(raw_deps), "sha256": sha_deps},
                {"name": h_main.name, "bytes": len(raw_main), "sha256": sha_main},
            ]

            cases: list[tuple[str, list[tuple[str, bytes]], dict]] = []

            # --- bundle-export/1 adversarial (20 cases) ---
            c = copy.deepcopy(rcpt_b)
            c["bundle"]["total_bytes"] = float(c["bundle"]["total_bytes"])
            cases.append(("exp_float_injection", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["physical_operation_authorized"] = True
            cases.append(("exp_flipped_fc_flag", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["authorizes"] = ["flight"]
            cases.append(("exp_nonempty_authorizes", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["bundle"]["receipt_excluded_from_out_dir"] = False
            cases.append(("exp_receipt_not_excluded", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["extra_field"] = 1
            cases.append(("exp_unknown_top_key", [("exp.json", to_bytes(c))], {}))

            cases.append((
                "exp_proto_key",
                [("exp.json", to_bytes(rcpt_b)[:-2] + b', "__proto__": {"polluted": true}\n}\n')],
                {},
            ))

            c = copy.deepcopy(rcpt_b)
            c["bundle"]["total_bytes"] += 1
            cases.append(("exp_total_bytes_tamper", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["bundle"]["report_file_count"] += 1
            cases.append(("exp_report_count_tamper", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["bundle"]["files"][0]["sha256"] = "not-a-sha"
            cases.append(("exp_bad_file_sha", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["bundle"]["files"][0]["schema"] = abv.SCHEMA_QUEUE_LIFECYCLE
            cases.append(("exp_wrong_file_schema_map", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["bundle"]["files"] = [f for f in c["bundle"]["files"] if f["name"] != "04-review-triage.json"]
            c["bundle"]["report_file_count"] -= 1
            c["bundle"]["total_file_count"] -= 1
            c["bundle"]["total_bytes"] = sum(f["bytes"] for f in c["bundle"]["files"])
            cases.append(("exp_missing_required_04", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["inputs"]["baseline"]["shares_primary_bytes"] = True
            cases.append(("exp_shares_primary_lie", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["self_verification"]["valid"] = False
            cases.append(("exp_self_verify_false", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["self_verification"]["checks"]["deterministic_replay"] = "fail"
            cases.append(("exp_self_verify_replay_fail", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["self_verification"]["lineage"]["primary_handoffs_sha256"] = "0" * 64
            cases.append(("exp_self_verify_lineage_mismatch", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["options"]["compare_from_minute"] = 60
            cases.append(("exp_compare_gt_as_of", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(rcpt_b)
            c["options"]["decision"] = None
            cases.append(("exp_partial_decision_triple", [("exp.json", to_bytes(c))], {}))

            # Co-drop export receipt adversarial
            cases.append((
                "exp_codrop_missing_report",
                [("exp.json", to_bytes(rcpt_b))] + b_reports[:-1],
                {"handoffFiles": h_b},
            ))
            tampered_b0 = b_reports[0][1].replace(b"BG-001..015 UNRESOLVED", b"BG-001..015 UNRESOLVED ")
            cases.append((
                "exp_codrop_tampered_report",
                [("exp.json", to_bytes(rcpt_b)), (b_reports[0][0], tampered_b0)] + b_reports[1:],
                {"handoffFiles": h_b},
            ))
            cases.append((
                "exp_codrop_whitespace_tampered_report",
                [("exp.json", to_bytes(rcpt_b)), (b_reports[0][0], b_reports[0][1] + b"\n")] + b_reports[1:],
                {"handoffFiles": h_b},
            ))
            cases.append((
                "exp_codrop_unmanifested_report",
                [("exp.json", to_bytes(rcpt_a))] + a_reports + [("extra.json", a_reports[0][1])],
                {},
            ))
            cases.append((
                "exp_codrop_tampered_handoff",
                [("exp.json", to_bytes(rcpt_b))] + b_reports,
                {"handoffFiles": [h_b[0], {"name": h_b[1]["name"], "bytes": len(raw_del), "sha256": sha_del}]},
            ))
            cases.append((
                "exp_codrop_unmatched_src_handoff",
                [("exp.json", to_bytes(rcpt_a))],
                {"handoffFiles": [{"name": h_del.name, "bytes": len(raw_del), "sha256": sha_del}]},
            ))

            # --- bundle-diff/1 adversarial (22 cases) ---
            c = copy.deepcopy(diff_ab)
            c["summary"]["compared_schema_count"] = float(c["summary"]["compared_schema_count"])
            cases.append(("diff_float_injection", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            c["controls_flight"] = True
            cases.append(("diff_flipped_fc_flag", [("diff.json", to_bytes(c))], {}))

            cases.append((
                "diff_proto_key",
                [("diff.json", to_bytes(diff_ab)[:-2] + b', "__proto__": {"x": 1}\n}\n')],
                {},
            ))

            cases.append(("diff_genuine_failed_report", [("diff_fail.json", to_bytes(diff_failed))], {}))

            c = copy.deepcopy(diff_failed)
            c["valid"] = True
            cases.append(("diff_forged_valid_with_null_diff", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            c["error_count"] = 1
            cases.append(("diff_error_count_mismatch", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            c["summary"]["changed_schema_count"] += 1
            cases.append(("diff_summary_changed_mismatch", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            c["diff"]["schema_inventory"][abv.SCHEMA_STRICT_AUDIT]["bytes_delta"] += 7
            cases.append(("diff_inv_bytes_delta_tamper", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            c["diff"]["schema_inventory"][abv.SCHEMA_STRICT_AUDIT]["status"] = "identical"
            cases.append(("diff_inv_identical_on_diff_sha", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            c["diff"]["handoffs_lineage_diff"]["primary"]["changed"] = False
            cases.append(("diff_lineage_changed_lie", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            c["diff"]["handoffs_lineage_diff"]["primary"]["before_sha256"] = "f" * 64
            cases.append(("diff_lineage_bundles_mismatch", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            g_same = {"name": "queue_lifecycle.py", "sha256": "a" * 64, "version": "1"}
            c["diff"]["generator_drift"] = [{
                "after": g_same, "before": g_same, "name_changed": False,
                "schema": abv.SCHEMA_QUEUE_LIFECYCLE, "sha256_changed": False, "version_changed": False,
            }]
            c["summary"]["generator_drift_count"] = 1
            cases.append(("diff_noop_generator_drift", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            self.assertGreater(len(c["diff"]["regressions"]), 0)
            c["diff"]["regressions"][0]["delta"] = -abs(c["diff"]["regressions"][0]["delta"] or 1)
            cases.append(("diff_regression_wrong_sign", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            c["diff"]["regressions"][0]["direction"] = "improved"
            cases.append(("diff_regression_wrong_direction", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            if len(c["diff"]["regressions"]) >= 2:
                c["diff"]["regressions"][0], c["diff"]["regressions"][1] = (
                    c["diff"]["regressions"][1], c["diff"]["regressions"][0]
                )
            else:
                c["diff"]["regressions"].append(copy.deepcopy(c["diff"]["regressions"][0]))
                c["summary"]["regression_count"] += 1
            cases.append(("diff_regressions_unsorted", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            c["diff"]["identical"] = True
            c["summary"]["identical"] = True
            cases.append(("diff_identical_lie", [("diff.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            c["diff"]["schemas"][abv.SCHEMA_QUEUE_LIFECYCLE]["horizon_minute"]["delta"] += 5
            cases.append(("diff_schema_delta_tamper", [("diff.json", to_bytes(c))], {}))

            # Co-drop diff adversarial
            cases.append((
                "diff_codrop_unmatched_third_report",
                [("diff.json", to_bytes(diff_ab)), c_reports[0]],
                {},
            ))
            cases.append((
                "diff_codrop_mixed_before_and_after_reports",
                [("diff.json", to_bytes(diff_ab)), a_reports[0], b_reports[1]],
                {},
            ))
            cases.append((
                "diff_codrop_mixed_before_receipt_after_report",
                [("diff.json", to_bytes(diff_ab)), ("rcpt_a.json", to_bytes(rcpt_a)), b_reports[0]],
                {},
            ))
            cases.append((
                "diff_codrop_unmatched_handoff",
                [("diff.json", to_bytes(diff_ab))],
                {"handoffFiles": [{"name": h_del.name, "bytes": len(raw_del), "sha256": sha_del}]},
            ))

            # --- Hygiene / strict-JSON adversarial on export & diff (5 cases) ---
            c = copy.deepcopy(rcpt_a)
            c["repo_root"]["lat"] = 0
            cases.append(("exp_privacy_key_lat", [("exp.json", to_bytes(c))], {}))

            c = copy.deepcopy(diff_ab)
            c["notes"] = ["/" + "home/alice/bundle"]
            cases.append(("diff_host_path_leak", [("diff.json", to_bytes(c))], {}))

            cases.append((
                "exp_dup_key",
                [("exp.json", b'{"schema": "' + abe.SCHEMA_EXPORT.encode() + b'", "schema": "dup"}')],
                {},
            ))
            cases.append((
                "diff_nan_token",
                [("diff.json", b'{"schema": "' + abd.SCHEMA_DIFF.encode() + b'", "error_count": NaN}')],
                {},
            ))
            cases.append((
                "exp_4301_digit_int",
                [("exp.json", b'{"schema": "' + abe.SCHEMA_EXPORT.encode() + b'", "n": ' + (b"9" * 4301) + b"}")],
                {},
            ))

            self.assertGreaterEqual(len(cases), 40)

            py_results: dict[str, dict] = {}
            batch: list[dict] = []
            for lbl, items, opts in cases:
                py_res = eri.verify_v7_bundle_bytes(
                    items,
                    handoff_files=opts.get("handoffFiles"),
                    handoffs_sha256=opts.get("handoffsSha256"),
                    handoffs_bytes=opts.get("handoffsBytes"),
                )
                self.assertFalse(py_res["valid"], f"Python v7 oracle unexpectedly accepted {lbl}")
                py_results[lbl] = py_res
                batch.append({
                    "label": lbl,
                    "items": [{"name": n, "b64": base64.b64encode(b).decode("ascii")} for n, b in items],
                    "options": opts,
                })

            js_results = self._run_node_verify_bundles(engine_js, batch)
            for js_res in js_results:
                lbl = js_res["label"]
                py_res = py_results[lbl]
                with self.subTest(adversarial=lbl):
                    self.assertFalse(js_res["valid"], f"JS unexpectedly accepted {lbl}")
                    self.assertEqual(js_res["valid"], py_res["valid"], lbl)
                    self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"], lbl)
                    for ck in check_keys:
                        self.assertEqual(
                            js_res["checks"][ck],
                            py_res["checks"][ck],
                            f"{lbl} check {ck}: js={js_res['checks'][ck]} py={py_res['checks'][ck]} js_errs={js_res['errors']} py_errs={py_res['errors']}",
                        )

    @unittest.skipUnless(shutil.which("node"), "node not available for Explorer v7 Round 1 hardening")
    def test_explorer_v7_round1_hardening_and_compact_js(self):
        """TDD regression coverage for Round 1 review findings C-1..C-2, I-1..I-6, M-1..M-5."""
        import base64
        import copy
        import artifact_bundle_diff as abd
        import artifact_bundle_export as abe
        import explorer_report_inspector as eri

        # M-2: dead strip_js_lines helper removed
        self.assertFalse(hasattr(eri, "strip_js_lines"))

        # I-6: _compact_js hardening (block comments, strings, regexes after =>/keywords, division, ASI, backtick)
        src = (
            'const s1 = "// not comment /* also not */";\n'
            "const s2 = '/* keep */ // keep';\n"
            "/* block comment with [ and / and * */\n"
            "const f = x => /a\\/b[c/d]+/g.test(x);\n"
            "function g(a, b, c) {\n"
            "  const q = a / b / c;\n"
            "  if (q > 0) return /ok/i.test(s1);\n"
            "  const t = typeof /re/;\n"
            "  return\n"
            "  q;\n"
            "}\n"
            "const z = a/*c*/+b;\n"
        )
        compacted = eri._compact_js(src)
        self.assertIn('"// not comment /* also not */"', compacted)
        self.assertIn("'/* keep */ // keep'", compacted)
        self.assertNotIn("block comment", compacted)
        self.assertIn("=>/a\\/b[c/d]+/g", compacted)
        self.assertIn("a/b/c", compacted)
        self.assertIn("return\nq", compacted)
        node_chk = subprocess.run(["node", "--check"], input=compacted, text=True, capture_output=True)
        self.assertEqual(node_chk.returncode, 0, node_chk.stderr)

        self.assertEqual(eri._compact_js("a/*comment*/b"), "a b")
        self.assertEqual(eri._compact_js("a/*line1\nline2*/b"), "a\nb")
        with self.assertRaises(ValueError):
            eri._compact_js("const x = /* unterminated")
        with self.assertRaises(ValueError):
            eri._compact_js("const t = `template`;")
        # M-2: unterminated strings/regexes fail closed; extended regex preceders & ++/-- division.
        for bad_js in (
            'const s = "unterminated',
            "const s = 'unterminated",
            'const s = "raw\nnewline";',
            "const r = /unterminated",
            "const r = /unterminated\\",
            "const r = /raw\nnewline/;",
            "const r = /unterminated\\\nconst y = 1 / 2;",
            "const r = /bad\\\n/;",
            "const r = /bad\\\r/;",
            "const r = /bad\u2028/;",
            "const r = /bad\\\u2028/;",
            "const r = /bad\u2029/;",
            "const r = /bad\\\u2029/;",
        ):
            with self.subTest(bad_compact_js=bad_js):
                with self.assertRaises(ValueError):
                    eri.compact_js(bad_js)

        ext_src = (
            "const a = 1 + /x  \\/  y/g.source.length;\n"
            "const b = 1 - /a  b/i.source.length;\n"
            "const c = 2 * /b  c/.source.length;\n"
            "const d = 5 % /c  d/.source.length;\n"
            "const e = 1 ^ /d  e/.source.length;\n"
            "const f = ~ /e  f/.source.length;\n"
            "const g = 1 < /f  g/.source.length;\n"
            "const h = 2 > /g  h/.source.length;\n"
            "function kwChecks(x) {\n"
            "  let n = x;\n"
            "  const q1 = n++ / 2;\n"
            "  const q2 = n-- / 2;\n"
            "  const r1 = new /foo  bar/.constructor('bar');\n"
            "  const r2 = delete /foo  baz/.lastIndex;\n"
            "  const r3 = x instanceof /foo  qux/.constructor;\n"
            "  do /foo  do/.test('foo  do'); while (false);\n"
            "  return [q1, q2, r1, r2, r3];\n"
            "}\n"
            "function* gen() { yield /y  z/; }\n"
            "async function af() { await /w  v/; }\n"
        )
        ext_comp = eri.compact_js(ext_src)
        self.assertIn("+/x  \\/  y/g", ext_comp)
        self.assertIn("-/a  b/i", ext_comp)
        self.assertIn("*/b  c/", ext_comp)
        self.assertIn("%/c  d/", ext_comp)
        self.assertIn("^/d  e/", ext_comp)
        self.assertIn("~/e  f/", ext_comp)
        self.assertIn("</f  g/", ext_comp)
        self.assertIn(">/g  h/", ext_comp)
        self.assertIn("n++/2", ext_comp)
        self.assertIn("n--/2", ext_comp)
        self.assertIn("new/foo  bar/", ext_comp)
        self.assertIn("delete/foo  baz/", ext_comp)
        self.assertIn("instanceof/foo  qux/", ext_comp)
        self.assertIn("do/foo  do/", ext_comp)
        self.assertIn("yield/y  z/", ext_comp)
        self.assertIn("await/w  v/", ext_comp)
        ext_chk = subprocess.run(["node", "--check"], input=ext_comp, text=True, capture_output=True)
        self.assertEqual(ext_chk.returncode, 0, ext_chk.stderr)

        # C-2 & M-5: UI static safety and sign-formatting markers in source and compacted docs/index.html
        html = INDEX_HTML.read_text(encoding="utf-8")
        self.assertIn("a.valid === true && a.schema === REPORT_SCHEMA_BUNDLE_EXPORT", eri.REPORT_INSPECTOR_UI_JS)
        self.assertIn("a.valid===true&&a.schema===REPORT_SCHEMA_BUNDLE_EXPORT", html)
        self.assertIn("fmtSign(sd.total_review_queue_count.delta)", html)

        # C-1, I-1, I-2, I-3, I-4, I-5, M-1, M-3: Python-vs-JS Node.js parity tests
        engine_js = _extract_audit_engine_js(html)
        to_bytes = lambda obj: (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            dir_a = tmp / "r1_a"
            dir_b = tmp / "r1_b"
            h_main = ROOT / "handoffs.json"
            h_dep = ROOT / "handoffs-with-dependencies.json"
            raw_main = h_main.read_bytes()
            sha_main = hashlib.sha256(raw_main).hexdigest()
            raw_dep = h_dep.read_bytes()
            sha_dep = hashlib.sha256(raw_dep).hexdigest()

            rcpt_a = abe.export_bundle(
                handoffs_path=h_main,
                out_dir=dir_a,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 75)],
                triage_policy="root_cause_first",
                envelope_shift_starts=[55],
                envelope_shift_durations=[20, 30],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                include_handoffs=False,
            )
            rcpt_b = abe.export_bundle(
                handoffs_path=h_dep,
                out_dir=dir_b,
                baseline_path=h_main,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 75)],
                triage_policy="root_cause_first",
                envelope_shift_starts=[55],
                envelope_shift_durations=[20, 30],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
                include_handoffs=True,
            )
            diff_aa = abd.diff_bundles(
                before_dir=dir_a,
                after_dir=dir_a,
                before_handoffs=h_main,
                after_handoffs=h_main,
                replay=False,
                check_generator_sha256=True,
            )
            self.assertTrue(diff_aa["valid"], diff_aa["errors"])
            diff_ab = abd.diff_bundles(
                before_dir=dir_a,
                after_dir=dir_b,
                before_handoffs=h_main,
                replay=True,
                check_generator_sha256=True,
            )
            self.assertTrue(diff_ab["valid"], diff_ab["errors"])

            a_reports = [(p.name, p.read_bytes()) for p in sorted(dir_a.iterdir())]
            b_reports = [(p.name, p.read_bytes()) for p in sorted(dir_b.iterdir()) if p.name.startswith("0")]

            cases: list[tuple[str, list[tuple[str, bytes]], dict, dict[str, str]]] = []

            # C-1a: malformed bundle.files report entry (name={}) co-dropped with valid report (must NOT crash!)
            c = copy.deepcopy(rcpt_a)
            c["bundle"]["files"] = [{"role": "report", "name": {}}]
            cases.append(("c1_malformed_report_mf_codrop", [("exp.json", to_bytes(c)), a_reports[0]], {}, {"schema_and_fail_closed": "fail", "lineage_consistency": "fail"}))

            # C-1b: malformed bundle.files handoff entry (name={}) co-dropped with handoff file
            c = copy.deepcopy(rcpt_b)
            c["bundle"]["files"] = [{"role": "handoffs", "name": {}}]
            cases.append((
                "c1_malformed_handoff_mf_codrop",
                [("exp.json", to_bytes(c))],
                {"handoffFiles": [{"name": h_dep.name, "bytes": len(raw_dep), "sha256": sha_dep}]},
                {"schema_and_fail_closed": "fail", "lineage_consistency": "fail"},
            ))

            # C-1c: malformed bundle.files entry (name={}, schema={}) co-dropped with bundle-diff/1
            c = copy.deepcopy(rcpt_b)
            c["bundle"]["files"] = [{"role": "report", "name": {}, "schema": {}}]
            cases.append((
                "c1_malformed_exp_with_diff",
                [("diff.json", to_bytes(diff_ab)), ("exp.json", to_bytes(c))],
                {},
                {"schema_and_fail_closed": "fail", "lineage_consistency": "fail"},
            ))

            # I-1a: duplicate bundle-export/1 receipts dropped together
            cases.append((
                "i1_duplicate_export_receipts",
                [("exp1.json", to_bytes(rcpt_a)), ("exp2.json", to_bytes(rcpt_a))],
                {},
                {"lineage_consistency": "fail"},
            ))

            # I-1b: duplicate bundle-diff/1 reports dropped together
            cases.append((
                "i1_duplicate_diff_reports",
                [("diff1.json", to_bytes(diff_aa)), ("diff2.json", to_bytes(diff_aa)), a_reports[0]],
                {},
                {"lineage_consistency": "fail"},
            ))

            # I-2: uppercase/underscore decision_job_id rejected by both Python oracle and JS
            c = copy.deepcopy(rcpt_b)
            c["options"]["decision_job_id"] = "BAD_JOB_ID"
            cases.append(("i2_bad_decision_job_id_regex", [("exp.json", to_bytes(c))], {}, {"schema_and_fail_closed": "fail"}))

            # I-3: non-scalar value_change (dict before/after) rejected in schema_and_fail_closed by both
            c = copy.deepcopy(diff_aa)
            c["diff"]["schemas"][eri.SCHEMA_REVIEW_TRIAGE]["parameters_diff"]["policy"] = {
                "before": {},
                "after": {},
                "changed": False,
            }
            cases.append(("i3_nonscalar_value_change", [("diff.json", to_bytes(c))], {}, {"schema_and_fail_closed": "fail"}))

            # I-4: strict-audit/1 job_count_delta = False on identical diff (Python bool == int trap!)
            c = copy.deepcopy(diff_aa)
            c["diff"]["schemas"][eri.SCHEMA_STRICT_AUDIT]["scenarios"][0]["job_count_delta"] = False
            cases.append(("i4_strict_audit_bool_job_count_delta", [("diff.json", to_bytes(c))], {}, {"internal_conservation": "fail"}))

            # I-5a: invalid doc_steady_state_minute AND include_handoffs mismatch (must NOT short-circuit internal_conservation)
            c = copy.deepcopy(rcpt_a)
            c["options"]["doc_steady_state_minute"] = -1
            c["bundle"]["include_handoffs"] = True
            cases.append(("i5_opt_err_plus_inc_h_mismatch", [("exp.json", to_bytes(c))], {}, {"schema_and_fail_closed": "fail", "internal_conservation": "fail"}))

            # I-5b: receipt_excluded_from_out_dir=False AND include_handoffs mismatch
            c = copy.deepcopy(rcpt_a)
            c["bundle"]["receipt_excluded_from_out_dir"] = False
            c["bundle"]["include_handoffs"] = True
            cases.append(("i5_excl_false_plus_inc_h_mismatch", [("exp.json", to_bytes(c))], {}, {"schema_and_fail_closed": "fail", "internal_conservation": "fail"}))

            # M-1a: verified bundle inside bundle-diff/1 with explorer_html="fail"
            c = copy.deepcopy(diff_aa)
            c["bundles"]["before"]["checks"]["explorer_html"] = "fail"
            cases.append(("m1_diff_bundle_explorer_html_fail", [("diff.json", to_bytes(c))], {}, {"internal_conservation": "fail"}))

            # M-1b: verified bundle inside bundle-diff/1 (replay=False) with deterministic_replay="fail"
            c = copy.deepcopy(diff_aa)
            c["bundles"]["before"]["checks"]["deterministic_replay"] = "fail"
            cases.append(("m1_diff_bundle_replay_fail_even_when_opt_false", [("diff.json", to_bytes(c))], {}, {"internal_conservation": "fail"}))

            # M-1c: verified bundle inside bundle-diff/1 with check_generator_sha256=True and generator_provenance="not_evaluated"
            c = copy.deepcopy(diff_aa)
            c["bundles"]["before"]["checks"]["generator_provenance"] = "not_evaluated"
            cases.append(("m1_diff_bundle_gen_prov_not_evaluated", [("diff.json", to_bytes(c))], {}, {"internal_conservation": "fail"}))

            # M-3a: include_handoffs=False co-drop with case-insensitive duplicate handoff filenames
            cases.append((
                "m3_no_inc_h_case_dup_filename",
                [("exp.json", to_bytes(rcpt_a))],
                {"handoffFiles": [
                    {"name": "handoffs.json", "bytes": len(raw_main), "sha256": sha_main},
                    {"name": "HANDOFFS.JSON", "bytes": len(raw_main), "sha256": sha_main},
                ]},
                {"lineage_consistency": "fail"},
            ))

            # M-3b: include_handoffs=False co-drop with two differently named copies bound to the same primary role
            cases.append((
                "m3_no_inc_h_dup_role_binding",
                [("exp.json", to_bytes(rcpt_a))],
                {"handoffFiles": [
                    {"name": "h1.json", "bytes": len(raw_main), "sha256": sha_main},
                    {"name": "h2.json", "bytes": len(raw_main), "sha256": sha_main},
                ]},
                {"lineage_consistency": "fail"},
            ))

            py_results: dict[str, dict] = {}
            batch: list[dict] = []
            for lbl, items, opts, exp_checks in cases:
                py_res = eri.verify_v7_bundle_bytes(
                    items,
                    handoff_files=opts.get("handoffFiles"),
                    handoffs_sha256=opts.get("handoffsSha256"),
                    handoffs_bytes=opts.get("handoffsBytes"),
                )
                self.assertFalse(py_res["valid"], f"Python unexpectedly accepted {lbl}")
                for ck, want in exp_checks.items():
                    self.assertEqual(py_res["checks"][ck], want, f"Python {lbl} {ck}: {py_res['checks']}")
                if lbl == "i1_duplicate_diff_reports":
                    self.assertIsNone(py_res["lineage"].get("diff_matched_side"))
                    self.assertTrue(all(not a["valid"] for a in py_res["artifacts"][:2]))
                py_results[lbl] = py_res
                batch.append({
                    "label": lbl,
                    "items": [{"name": n, "b64": base64.b64encode(b).decode("ascii")} for n, b in items],
                    "options": opts,
                })

            js_results = self._run_node_verify_bundles(engine_js, batch)
            for js_res in js_results:
                lbl = js_res["label"]
                py_res = py_results[lbl]
                with self.subTest(round1=lbl):
                    self.assertFalse(js_res["valid"], f"JS unexpectedly accepted {lbl}")
                    self.assertEqual(js_res["valid"], py_res["valid"], lbl)
                    self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"], lbl)
                    if lbl == "i1_duplicate_diff_reports":
                        self.assertIsNone(js_res["lineage"].get("diff_matched_side"))
                    for ck in check_keys:
                        self.assertEqual(
                            js_res["checks"][ck],
                            py_res["checks"][ck],
                            f"{lbl} check {ck}: js={js_res['checks'][ck]} py={py_res['checks'][ck]} js_errs={js_res['errors']} py_errs={py_res['errors']}",
                        )

    @unittest.skipUnless(shutil.which("node"), "node not available for Explorer v7 Round 2 hardening")
    def test_explorer_v7_round2_hardening_parity(self):
        """TDD regression coverage for Round 2 review findings R2-C1, R2-M1, R2-M2."""
        import base64
        import copy
        import artifact_bundle_diff as abd
        import artifact_bundle_export as abe
        import explorer_report_inspector as eri

        # R2-M2: _compact_js must treat member-access keywords (obj.in / 2, obj.return / 2) as division, not regex!
        member_src = (
            "const a = obj.in / 2 + obj.return / 3 / 4;\n"
            "const b = obj . in / 2 + obj.of / 5;\n"
            "const c = obj.in / 2; /* keep division before comment */ const d = obj.return / 2;\n"
        )
        comp = eri._compact_js(member_src)
        self.assertIn("obj.in/2+obj.return/3/4", comp)
        self.assertIn("obj.in/2+obj.of/5", comp)
        self.assertNotIn("keep division", comp)
        self.assertIn("const d=obj.return/2;", comp)
        node_chk = subprocess.run(["node", "--check"], input=comp, text=True, capture_output=True)
        self.assertEqual(node_chk.returncode, 0, node_chk.stderr)

        # R2-C1 & R2-M1: Python-vs-JS parity on float/negative bundle.files[].bytes and strict-audit job_count_delta=0.0
        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        to_bytes = lambda obj: (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            dir_a = tmp / "r2_a"
            dir_b = tmp / "r2_b"
            h_main = ROOT / "handoffs.json"
            h_dep = ROOT / "handoffs-with-dependencies.json"
            raw_main = h_main.read_bytes()
            sha_main = hashlib.sha256(raw_main).hexdigest()
            raw_dep = h_dep.read_bytes()
            sha_dep = hashlib.sha256(raw_dep).hexdigest()

            rcpt_a = abe.export_bundle(
                handoffs_path=h_main,
                out_dir=dir_a,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 75)],
                triage_policy="root_cause_first",
                envelope_shift_starts=[55],
                envelope_shift_durations=[20, 30],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                include_handoffs=True,
            )
            rcpt_b = abe.export_bundle(
                handoffs_path=h_dep,
                out_dir=dir_b,
                baseline_path=h_main,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 75)],
                triage_policy="root_cause_first",
                envelope_shift_starts=[55],
                envelope_shift_durations=[20, 30],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
                include_handoffs=True,
            )
            diff_aa = abd.diff_bundles(before_dir=dir_a, after_dir=dir_a, replay=True, check_generator_sha256=True)
            self.assertTrue(diff_aa["valid"], diff_aa["errors"])
            diff_ab = abd.diff_bundles(before_dir=dir_a, after_dir=dir_b, replay=True, check_generator_sha256=True)
            self.assertTrue(diff_ab["valid"], diff_ab["errors"])

            b_reports = [(p.name, p.read_bytes()) for p in sorted(dir_b.iterdir()) if p.name.startswith("0")]
            h_b = [
                {"name": h_dep.name, "bytes": len(raw_dep), "sha256": sha_dep},
                {"name": h_main.name, "bytes": len(raw_main), "sha256": sha_main},
            ]
            rep_idx = next(i for i, f in enumerate(rcpt_b["bundle"]["files"]) if f["role"] == "report")
            hnd_idx = next(i for i, f in enumerate(rcpt_b["bundle"]["files"]) if f["role"] == "handoffs")

            cases: list[tuple[str, list[tuple[str, bytes]], dict, dict[str, str]]] = []

            # R2-C1 across all 3 co-drop loops (fractional float, integer-valued float, negative int)
            for tag, mutate in (
                ("frac_float", lambda v: v + 0.5),
                ("int_float", lambda v: float(v)),
                ("neg_int", lambda _v: -1),
            ):
                # 1) Export-report co-drop
                c = copy.deepcopy(rcpt_b)
                c["bundle"]["files"][rep_idx]["bytes"] = mutate(c["bundle"]["files"][rep_idx]["bytes"])
                cases.append((
                    f"r2_c1_report_codrop_{tag}",
                    [("exp.json", to_bytes(c))] + b_reports,
                    {"handoffFiles": h_b},
                    {"schema_and_fail_closed": "fail", "lineage_consistency": "fail"},
                ))
                # 2) Export-handoff co-drop
                c = copy.deepcopy(rcpt_b)
                c["bundle"]["files"][hnd_idx]["bytes"] = mutate(c["bundle"]["files"][hnd_idx]["bytes"])
                cases.append((
                    f"r2_c1_handoff_codrop_{tag}",
                    [("exp.json", to_bytes(c))],
                    {"handoffFiles": h_b},
                    {"schema_and_fail_closed": "fail", "lineage_consistency": "fail"},
                ))
                # 3) Diff-vs-export co-drop
                c = copy.deepcopy(rcpt_b)
                c["bundle"]["files"][rep_idx]["bytes"] = mutate(c["bundle"]["files"][rep_idx]["bytes"])
                cases.append((
                    f"r2_c1_diff_export_codrop_{tag}",
                    [("diff.json", to_bytes(diff_ab)), ("exp.json", to_bytes(c))],
                    {},
                    {"schema_and_fail_closed": "fail", "lineage_consistency": "fail"},
                ))

            # R2-M1: strict-audit/1 job_count_delta = 0.0 (and 0.5) on identical diff
            for tag, val in (("zero_float", 0.0), ("frac_float", 0.5)):
                c = copy.deepcopy(diff_aa)
                c["diff"]["schemas"][eri.SCHEMA_STRICT_AUDIT]["scenarios"][0]["job_count_delta"] = val
                cases.append((
                    f"r2_m1_strict_audit_job_count_delta_{tag}",
                    [("diff.json", to_bytes(c))],
                    {},
                    {"schema_and_fail_closed": "fail", "internal_conservation": "fail"},
                ))

            py_results: dict[str, dict] = {}
            batch: list[dict] = []
            for lbl, items, opts, exp_checks in cases:
                py_res = eri.verify_v7_bundle_bytes(
                    items,
                    handoff_files=opts.get("handoffFiles"),
                    handoffs_sha256=opts.get("handoffsSha256"),
                    handoffs_bytes=opts.get("handoffsBytes"),
                )
                self.assertFalse(py_res["valid"], f"Python unexpectedly accepted {lbl}")
                for ck, want in exp_checks.items():
                    self.assertEqual(py_res["checks"][ck], want, f"Python {lbl} {ck}: {py_res['checks']}")
                if lbl.startswith("r2_c1_diff_export_codrop_"):
                    self.assertIsNone(py_res["lineage"].get("diff_matched_side"), lbl)
                py_results[lbl] = py_res
                batch.append({
                    "label": lbl,
                    "items": [{"name": n, "b64": base64.b64encode(b).decode("ascii")} for n, b in items],
                    "options": opts,
                })

            js_results = self._run_node_verify_bundles(engine_js, batch)
            for js_res in js_results:
                lbl = js_res["label"]
                py_res = py_results[lbl]
                with self.subTest(round2=lbl):
                    self.assertFalse(js_res["valid"], f"JS unexpectedly accepted {lbl}")
                    self.assertEqual(js_res["valid"], py_res["valid"], lbl)
                    self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"], lbl)
                    if lbl.startswith("r2_c1_diff_export_codrop_"):
                        self.assertIsNone(js_res["lineage"].get("diff_matched_side"), lbl)
                    for ck in check_keys:
                        self.assertEqual(
                            js_res["checks"][ck],
                            py_res["checks"][ck],
                            f"{lbl} check {ck}: js={js_res['checks'][ck]} py={py_res['checks'][ck]} js_errs={js_res['errors']} py_errs={py_res['errors']}",
                        )

    @unittest.skipUnless(shutil.which("node"), "node not available for Explorer v7 Round 3 hardening")
    def test_explorer_v7_round3_hardening_parity(self):
        """TDD regression coverage for Round 3 review findings R3-C1, R3-m1, R3-m2."""
        import base64
        import copy
        import artifact_bundle_diff as abd
        import artifact_bundle_export as abe
        import explorer_report_inspector as eri

        # R3-m2: optional-chaining member-access keyword division in _compact_js
        opt_src = "const a = obj?.in / 2 + obj?.return / 3 / 4;\nconst b = obj ?. of / 5;\n"
        comp = eri._compact_js(opt_src)
        self.assertIn("obj?.in/2+obj?.return/3/4", comp)
        self.assertIn("obj?.of/5", comp)
        node_chk = subprocess.run(["node", "--check"], input=comp, text=True, capture_output=True)
        self.assertEqual(node_chk.returncode, 0, node_chk.stderr)

        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        to_bytes = lambda obj: (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            dir_a = tmp / "r3_a"
            dir_b = tmp / "r3_b"
            h_main = ROOT / "handoffs.json"
            h_dep = ROOT / "handoffs-with-dependencies.json"
            raw_main = h_main.read_bytes()
            sha_main = hashlib.sha256(raw_main).hexdigest()
            raw_dep = h_dep.read_bytes()
            sha_dep = hashlib.sha256(raw_dep).hexdigest()

            rcpt_a = abe.export_bundle(
                handoffs_path=h_main,
                out_dir=dir_a,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 75)],
                triage_policy="root_cause_first",
                envelope_shift_starts=[55],
                envelope_shift_durations=[20, 30],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                include_handoffs=True,
            )
            rcpt_b = abe.export_bundle(
                handoffs_path=h_dep,
                out_dir=dir_b,
                baseline_path=h_main,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 75)],
                triage_policy="root_cause_first",
                envelope_shift_starts=[55],
                envelope_shift_durations=[20, 30],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
                include_handoffs=True,
            )
            diff_aa = abd.diff_bundles(before_dir=dir_a, after_dir=dir_a, replay=True, check_generator_sha256=True)
            self.assertTrue(diff_aa["valid"], diff_aa["errors"])
            diff_bb = abd.diff_bundles(before_dir=dir_b, after_dir=dir_b, replay=True, check_generator_sha256=True)
            self.assertTrue(diff_bb["valid"], diff_bb["errors"])
            diff_ab = abd.diff_bundles(before_dir=dir_a, after_dir=dir_b, replay=True, check_generator_sha256=True)
            self.assertTrue(diff_ab["valid"], diff_ab["errors"])

            a_sa = ("01-strict-audit.json", (dir_a / "01-strict-audit.json").read_bytes())
            b_reports = [(p.name, p.read_bytes()) for p in sorted(dir_b.iterdir()) if p.name.startswith("0")]
            b_rd = ("03-review-decision.json", (dir_b / "03-review-decision.json").read_bytes())
            h_b = [
                {"name": h_dep.name, "bytes": len(raw_dep), "sha256": sha_dep},
                {"name": h_main.name, "bytes": len(raw_main), "sha256": sha_main},
            ]
            mf_rd = next(f for f in rcpt_b["bundle"]["files"] if f["schema"] == eri.SCHEMA_REVIEW_DECISION)
            actual_rd = mf_rd["bytes"]
            rep_idx = next(i for i, f in enumerate(rcpt_b["bundle"]["files"]) if f["role"] == "report")

            cases: list[tuple[str, list[tuple[str, bytes]], dict]] = []

            # R3-C1: unvalidated after_bytes on a "removed" inventory entry whose after_sha256/name match rcpt_b
            # (forces poss.after=False -> diff_matched_side=="before", catching both crashes and BigInt string/list/float coercions!)
            for tag, bad_bytes in (
                ("none", None),
                ("frac_float", 1.5),
                ("int_float", float(actual_rd)),
                ("dict", {}),
                ("str_alpha", "abc"),
                ("str_digits", str(actual_rd)),
                ("list_int", [actual_rd]),
                ("bool_false", False),
                ("neg_int", -1),
                ("bigint_1e20", 10**20),
            ):
                c = copy.deepcopy(diff_bb)
                ie = c["diff"]["schema_inventory"][eri.SCHEMA_REVIEW_DECISION]
                ie["status"] = "removed"
                ie["after_sha256"] = mf_rd["sha256"]
                ie["after_name"] = mf_rd["name"]
                ie["after_bytes"] = bad_bytes
                cases.append((
                    f"r3_c1_diff_export_removed_after_bytes_{tag}",
                    [("diff.json", to_bytes(c)), ("exp.json", to_bytes(rcpt_b))],
                    {},
                ))

            # R3-m1: diff-vs-analytical co-drop with float(actual) and str(actual) on unvalidated before_bytes
            for tag, bad_bytes in (("int_float", float(actual_rd)), ("str_digits", str(actual_rd))):
                c = copy.deepcopy(diff_ab)
                ie = c["diff"]["schema_inventory"][eri.SCHEMA_REVIEW_DECISION]
                ie["before_sha256"] = mf_rd["sha256"]
                ie["before_name"] = mf_rd["name"]
                ie["before_bytes"] = bad_bytes
                cases.append((
                    f"r3_m1_diff_analytical_before_bytes_{tag}",
                    [("diff.json", to_bytes(c)), a_sa, b_rd],
                    {},
                ))

            # R3-m2: BigInt (+/-10**20) on bundle.files[].bytes and strict-audit/1 job_count_delta
            for tag, big_val in (("pos_1e20", 10**20), ("neg_1e20", -(10**20))):
                c = copy.deepcopy(rcpt_b)
                c["bundle"]["files"][rep_idx]["bytes"] = big_val
                cases.append((
                    f"r3_m2_report_codrop_bigint_{tag}",
                    [("exp.json", to_bytes(c))] + b_reports,
                    {"handoffFiles": h_b},
                ))
                d = copy.deepcopy(diff_aa)
                d["diff"]["schemas"][eri.SCHEMA_STRICT_AUDIT]["scenarios"][0]["job_count_delta"] = big_val
                cases.append((
                    f"r3_m2_strict_audit_job_count_delta_bigint_{tag}",
                    [("diff.json", to_bytes(d))],
                    {},
                ))

            py_results: dict[str, dict] = {}
            batch: list[dict] = []
            for lbl, items, opts in cases:
                py_res = eri.verify_v7_bundle_bytes(
                    items,
                    handoff_files=opts.get("handoffFiles"),
                    handoffs_sha256=opts.get("handoffsSha256"),
                    handoffs_bytes=opts.get("handoffsBytes"),
                )
                self.assertFalse(py_res["valid"], f"Python unexpectedly accepted {lbl}")
                if lbl.startswith("r3_c1_"):
                    self.assertEqual(py_res["lineage"].get("diff_matched_side"), "before", lbl)
                if lbl.startswith("r3_m1_"):
                    self.assertEqual(py_res["checks"]["lineage_consistency"], "fail", lbl)
                    self.assertIsNone(py_res["lineage"].get("diff_matched_side"), lbl)
                py_results[lbl] = py_res
                batch.append({
                    "label": lbl,
                    "items": [{"name": n, "b64": base64.b64encode(b).decode("ascii")} for n, b in items],
                    "options": opts,
                })

            js_results = self._run_node_verify_bundles(engine_js, batch)
            for js_res in js_results:
                lbl = js_res["label"]
                py_res = py_results[lbl]
                with self.subTest(round3=lbl):
                    self.assertFalse(js_res["valid"], f"JS unexpectedly accepted {lbl}")
                    self.assertEqual(js_res["valid"], py_res["valid"], lbl)
                    self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"], lbl)
                    if lbl.startswith(("r3_c1_", "r3_m1_")):
                        self.assertEqual(
                            js_res["lineage"].get("diff_matched_side"),
                            py_res["lineage"].get("diff_matched_side"),
                            lbl,
                        )
                    for ck in check_keys:
                        self.assertEqual(
                            js_res["checks"][ck],
                            py_res["checks"][ck],
                            f"{lbl} check {ck}: js={js_res['checks'][ck]} py={py_res['checks'][ck]} js_errs={js_res['errors']} py_errs={py_res['errors']}",
                        )

    def test_compact_css_and_compact_html(self):
        import repo_integrity_audit as ria

        self.assertIn("compact_css", eri.__all__)
        self.assertIn("compact_html", eri.__all__)

        # compact_css positive & preservation cases
        css_cases = [
            (
                "basic-rule-trailing-semicolon",
                "  body {\n  color: var(--text);\n  margin: 0 -2px;\n}\n",
                "body{color:var(--text);margin:0 -2px}",
            ),
            (
                "combinators-and-comments",
                "/* header */\ndiv > p + span ~ a { border: 1px/*c*/solid red; ; }\n",
                "div>p+span~a{border:1px solid red}",
            ),
            (
                "quoted-strings-and-escapes",
                r""".a::before { content: "  /* keep */ ; { } \"q\" \\"; font-family: 'My  Font'; }""",
                r""".a::before{content:"  /* keep */ ; { } \"q\" \\";font-family:'My  Font'}""",
            ),
            (
                "calc-and-math-spacing",
                ".box { width: calc( 100% - ( 10px + 2px ) ); max-width: min(100% - 20px, 220px); font-size: clamp(1rem, 2vw + 1rem, 3rem); }",
                ".box{width:calc(100% - (10px + 2px));max-width:min(100% - 20px,220px);font-size:clamp(1rem,2vw + 1rem,3rem)}",
            ),
            (
                "calc-with-var",
                ".v { gap: calc( var(--a) + var(--b) ); }",
                ".v{gap:calc(var(--a) + var(--b))}",
            ),
            (
                "media-supports-keywords",
                "@media only screen and (max-width: 720px) and (min-width: 300px) { @supports not (display: grid) or (color: red) { .a { color: red; } } }",
                "@media only screen and (max-width:720px) and (min-width:300px){@supports not (display:grid) or (color:red){.a{color:red}}}",
            ),
            (
                "descendant-pseudo-class-space-before-colon",
                ".parent :hover, div :not(.x), ul ::before { color: blue; }",
                ".parent :hover,div :not(.x),ul ::before{color:blue}",
            ),
            (
                "grid-minmax-nesting",
                ".g { grid-template-columns: repeat(auto-fit, minmax(min(100%, 175px), 1fr)); }",
                ".g{grid-template-columns:repeat(auto-fit,minmax(min(100%,175px),1fr))}",
            ),
            # Round 1 I-1: CSS comments must not fabricate descendant combinators, yet still prevent token fusion.
            (
                "comment-no-descendant-fabrication",
                'div/*c*/.cls, a/*c*/:hover, input/*c*/[type="text"], button/*c*/#ok, .a/*c*/.b { border: 1px/*c*/solid red; }',
                'div.cls,a:hover,input[type="text"],button#ok,.a.b{border:1px solid red}',
            ),
            (
                "comment-token-fusion-guards",
                "@media screen and/*c*/(min-width: 0) { .x { margin: 1/*c*/.5; content: 10%/*c*/20%; z: a-/*c*/b; } }",
                "@media screen and (min-width:0){.x{margin:1 .5;content:10% 20%;z:a- b}}",
            ),
            (
                "comment-slash-star-guard",
                ".x { font: 12px//*c*/*1.5 sans-serif; }",
                ".x{font:12px/ *1.5 sans-serif}",
            ),
            # Round 1 M-2a: CSS hex escape consumes 1..6 hex digits + optional single trailing whitespace.
            (
                "hex-escape-preserves-descendant-space",
                r".\31  .b { color: red; }",
                r".\31  .b{color:red}",
            ),
            # Round 1 M-2b: custom-property whitespace toggle preserved between ':' and ';'/'}'.
            (
                "custom-property-space-toggle-trailing",
                ":root { --flag: ; }",
                ":root{--flag: }",
            ),
            (
                "custom-property-space-toggle-mid-block",
                ":root { --flag:   ; color: red; }",
                ":root{--flag: ;color:red}",
            ),
            # Round 1 I-2: unquoted url(...) containing comment-like sequences and escapes.
            (
                "unquoted-url-with-comment-markers",
                ".u1 { background: url(data:text/plain;utf8,/*unclosed); } .u2 { background: url(data:text/plain;utf8,/*keep*/); } .u3 { background: url(a\\)b.png); }",
                ".u1{background:url(data:text/plain;utf8,/*unclosed)}.u2{background:url(data:text/plain;utf8,/*keep*/)}.u3{background:url(a\\)b.png)}",
            ),
            (
                "quoted-url-with-leading-newline",
                '.q { background: url(\n  "data:text/plain;utf8,/*keep*/"\n); }',
                '.q{background:url("data:text/plain;utf8,/*keep*/")}',
            ),
            # Round 1 I-2: '+' whitespace preserved in declaration values & CSS Values 4 math functions, compacted in selectors.
            (
                "decl-value-and-values4-math-plus-spacing",
                ".a + .b { --w: 100% + 20px; width: abs(10px + 2px); height: -webkit-calc(50% + 4px); } @media (min-width: 1px) { div + span { --w: 100% + 20px; color: red; } }",
                ".a+.b{--w:100% + 20px;width:abs(10px + 2px);height:-webkit-calc(50% + 4px)}@media (min-width:1px){div+span{--w:100% + 20px;color:red}}",
            ),
            # Round 2 I-1: digit/hyphen before comment before class dot (not decimal digit) must not fabricate space.
            (
                "comment-before-class-dot-vs-decimal-dot",
                "h1/*c*/.title, .col-12/*c*/.active, .btn-/*c*/.active { margin: 1/*c*/.5 -/*c*/.5 +/*c*/.5; }",
                "h1.title,.col-12.active,.btn-.active{margin:1 .5 - .5 + .5}",
            ),
            # Round 2 I-2: trailing ';' before '}' drops post-';' whitespace so empty custom props stay empty.
            (
                "empty-custom-property-no-fabricated-space",
                ":root { --empty:; } :root {\n  --empty:;\n} :root { --empty:/*c*/; }",
                ":root{--empty:}:root{--empty:}:root{--empty:}",
            ),
            # Round 2 I-3: valid multiline unquoted url(...) compacts cleanly while mid-URL newline fails closed.
            (
                "multiline-unquoted-url-valid",
                ".m1 { background: url(\n  foo.png\n); } .m2 { background: url(foo.png \n); }",
                ".m1{background:url(foo.png)}.m2{background:url(foo.png)}",
            ),
            # Round 2 M-1: comment after hex escape without trailing WS emits two spaces when fusion would occur.
            (
                "comment-after-hex-escape-double-space",
                r"@media an\64/*c*/(min-width: 0) { .a { counter-reset: \31/*c*/2; } }",
                r"@media an\64  (min-width:0){.a{counter-reset:\31  2}}",
            ),
            # Round 2 M-2: @url(...) is an at-keyword, not a <url-token>.
            (
                "at-url-not-lexed-as-url-token",
                "@url(foo bar) { .a { color: red; } }",
                "@url(foo bar){.a{color:red}}",
            ),
            # Wave 18 R3 M-1: bare hex escape followed by comment + whitespace emits double space.
            (
                "bare-hex-escape-comment-plus-ws",
                r"a{content:\61/*c*/ b}",
                r"a{content:\61  b}",
            ),
            (
                "bare-hex-escape-media-comment-plus-ws",
                r"@media an\64/*c*/ (min-width: 0) { .a { color: red; } }",
                r"@media an\64  (min-width:0){.a{color:red}}",
            ),
            # Wave 18 R3 M-2: comment between '@'/'#' and unquoted url(...) preserves space.
            (
                "at-and-hash-comment-before-url-token",
                "@/*c*/url(foo.png) #/*c*/url(bar.png)",
                "@ url(foo.png) # url(bar.png)",
            ),
        ]
        for label, raw_css, expected_css in css_cases:
            with self.subTest(compact_css=label):
                self.assertEqual(eri.compact_css(raw_css), expected_css)

        # compact_css negative fail-closed cases
        for bad_css in (
            "body { /* unterminated comment",
            'body { content: "unterminated double; }',
            "body { content: 'unterminated single; }",
            'body { content: "line1\nline2"; }',
            'body { content: "trailing-backslash\\',
            ".u { background: url(unterminated; }",
            '.u { background: url(a"b.png); }',
            ".u { background: url(a'b.png); }",
            ".u { background: url(a(b.png); }",
            ".u { background: url(a\nb.png); }",
        ):
            with self.subTest(bad_css=bad_css):
                with self.assertRaises(ValueError):
                    eri.compact_css(bad_css)

        # compact_html positive & preservation cases
        html_cases = [
            (
                "block-collapse-and-text-normalize",
                "<!DOCTYPE html>\n<html>\n  <body>\n    <div>\n      <p>  Hello   world \n </p>\n    </div>\n  </body>\n</html>\n",
                "<!DOCTYPE html><html><body><div><p>Hello world</p></div></body></html>",
            ),
            (
                "inline-tag-spacing-preserved",
                "<div>\n  <span>A</span>\n  <span>B</span>\n  <a href=\"#1\">One</a>\n  <a href=\"#2\">Two</a>\n  <strong>Bold</strong>\n  <span>Text</span>\n  <code>x</code>\n  <span>y</span>\n  <button type=\"button\">1</button>\n  <button type=\"button\">2</button>\n</div>",
                "<div><span>A</span> <span>B</span> <a href=\"#1\">One</a> <a href=\"#2\">Two</a> <strong>Bold</strong> <span>Text</span> <code>x</code> <span>y</span> <button type=\"button\">1</button> <button type=\"button\">2</button></div>",
            ),
            (
                "verbatim-pre-textarea-code-script-style-mixed-case-and-attrs",
                '<div>\n  <PRE data-gt="a > b"   class="x">  line1\n    line2  </PRE>\n  <TEXTAREA id="t" placeholder="keep   attr">  val\n  2  </TEXTAREA>\n  <p>Run <CODE class="c">a   <CODE>b  c</CODE>   d</CODE> now</p>\n  <Style type="text/css">\n  .a { color: red; }\n  </Style>\n  <Script>\n  // BEGIN_AUDIT_ENGINE\n  const x = "  a   b  ";\n  // END_AUDIT_ENGINE\n  </Script>\n</div>',
                '<div><PRE data-gt="a > b" class="x">  line1\n    line2  </PRE><TEXTAREA id="t" placeholder="keep   attr">  val\n  2  </TEXTAREA><p>Run <CODE class="c">a   <CODE>b  c</CODE>   d</CODE> now</p><Style type="text/css">\n  .a { color: red; }\n  </Style><Script>\n  // BEGIN_AUDIT_ENGINE\n  const x = "  a   b  ";\n  // END_AUDIT_ENGINE\n  </Script></div>',
            ),
            (
                "pre-with-nested-code-and-lt",
                "<div>\n  <pre><code>  if (x < 5) {\n    return  1;\n  }</code></pre>\n</div>",
                "<div><pre><code>  if (x < 5) {\n    return  1;\n  }</code></pre></div>",
            ),
            (
                "strip-non-conditional-comment",
                "<div><!-- remove me --><p>Hi <!-- mid --> there</p></div>",
                "<div><p>Hi there</p></div>",
            ),
            # Round 1 I-4: unquoted trailing '/' attributes and non-void raw/verbatim start tags.
            (
                "unquoted-slash-attr-and-self-close-spacing",
                '<a href=/ class="home">Home</a> <input type=text /> <input type = text /> <input type="text" /> <input disabled /> <br />',
                '<a href=/ class="home">Home</a> <input type=text /> <input type = text /> <input type="text"/> <input disabled/><br/>',
            ),
            (
                "non-void-raw-and-pre-code-with-trailing-slash-attr",
                '<pre data-dir=/tmp/>  line1\n  line2  </pre><script data-x=/>// c\nconst x = 1;\n</script><code data-x=/>  a   b  </code>',
                '<pre data-dir=/tmp/>  line1\n  line2  </pre><script data-x=/>// c\nconst x = 1;\n</script><code data-x=/>  a   b  </code>',
            ),
            # Round 1 M-1: phrasing script/style whitespace and HTML5 comment closers.
            (
                "phrasing-script-style-inline-spacing-vs-block-collapse",
                "<head>\n  <title>T</title>\n  <style>.a{}</style>\n</head>\n<body>\n  <p>Hello <script>x=1;</script> world</p>\n  <p>A <style>.b{}</style> B</p>\n  <script>a=1;</script>\n  <script>b=2;</script>\n</body>",
                "<head><title>T</title><style>.a{}</style></head><body><p>Hello <script>x=1;</script> world</p><p>A <style>.b{}</style> B</p><script>a=1;</script><script>b=2;</script></body>",
            ),
            (
                "html5-comment-closers",
                "<div><!-->A<!---><p>Hi <!-- bang --!> there</p></div>",
                "<div>A<p>Hi there</p></div>",
            ),
        ]
        for label, raw_html, expected_html in html_cases:
            with self.subTest(compact_html=label):
                self.assertEqual(eri.compact_html(raw_html), expected_html)

        # compact_html negative fail-closed cases (including Round 1 I-3 EOF checks)
        for bad_html in (
            "<div><!-- unterminated comment",
            "<script>",
            "<style>",
            "<textarea>",
            "<div><script>",
            "<pre>  abc",
            "<code>  abc",
            "<script>const x = 1;",
            "<style>body{color:red}",
            "<textarea>unterminated",
            "<div class=\"unterminated",
        ):
            with self.subTest(bad_html=bad_html):
                with self.assertRaises(ValueError):
                    eri.compact_html(bad_html)

        # Built docs/index.html passes both offline HTML auditors and has compacted <style>
        built_html = INDEX_HTML.read_text(encoding="utf-8")
        self.assertEqual(ria._audit_offline_html(built_html, "docs/index.html"), [])
        self.assertEqual(abv._audit_offline_html(built_html, "docs/index.html"), [])
        style_m = re.search(r"<style>(.*?)</style>", built_html, re.DOTALL)
        self.assertIsNotNone(style_m)
        self.assertLess(len(style_m.group(1).encode("utf-8")), be.TARGET_CSS_BYTES)
        self.assertEqual(style_m.group(1), eri.compact_css(style_m.group(1)))

    @unittest.skipUnless(shutil.which("node"), "node not available for full-script syntax check")
    def test_explorer_after_engine_js_compaction_and_full_script_syntax(self):
        self.assertTrue(hasattr(eri, "compact_js"))
        self.assertIs(eri._compact_js, eri.compact_js)
        self.assertTrue(hasattr(be, "_EXPLORER_UI_JS"))
        self.assertTrue(hasattr(be, "_AFTER_ENGINE_JS"))

        raw_after = be._EXPLORER_UI_JS + "\n" + be._INSPECTOR_UI_JS + "\n" + be._STAFFING_UI_JS
        self.assertEqual(be._AFTER_ENGINE_JS, eri.compact_js(raw_after))
        self.assertLess(len(be._AFTER_ENGINE_JS.encode("utf-8")), len(raw_after.encode("utf-8")) - 35_000)

        html = INDEX_HTML.read_text(encoding="utf-8")
        html_bytes = html.encode("utf-8")
        self.assertLess(len(html_bytes), 575_000)
        self.assertLess(len(html_bytes), be.MAX_HTML_BYTES)

        script_match = re.search(r"<script>\s*(.*?)\s*</script>", html, re.DOTALL)
        self.assertIsNotNone(script_match, "could not locate inline <script> body in docs/index.html")
        node_chk = subprocess.run(
            ["node", "--check"],
            input=script_match.group(1),
            text=True,
            encoding="utf-8",
            capture_output=True,
            check=False,
        )
        self.assertEqual(node_chk.returncode, 0, node_chk.stderr)

    def test_explorer_v8_registry_and_alias_invariants(self):
        self.assertEqual(eri.SCHEMA_BUNDLE_SERIES, "synthetic-aerial-artifact-bundle-series/1")
        import explorer_bundle_oracle as ebo

        self.assertEqual(len(eri.ANALYTICAL_SCHEMAS), 7)
        self.assertEqual(len(eri.SUPPORTED_REPORT_SCHEMAS), 11)
        self.assertIn(eri.SCHEMA_BUNDLE_SERIES, eri.SUPPORTED_REPORT_SCHEMAS)
        self.assertNotIn(eri.SCHEMA_BUNDLE_SERIES, eri.ANALYTICAL_SCHEMAS)
        self.assertIn(eri.SCHEMA_STRESS_FUZZ, eri.SUPPORTED_REPORT_SCHEMAS)
        self.assertNotIn(eri.SCHEMA_STRESS_FUZZ, eri.ANALYTICAL_SCHEMAS)
        self.assertTrue(hasattr(eri, "verify_v8_bundle_bytes"))
        self.assertIs(eri.verify_v8_bundle_bytes, ebo.verify_v8_bundle_bytes)
        self.assertIs(eri.verify_v7_bundle_bytes, ebo.verify_v8_bundle_bytes)
        self.assertIs(eri.verify_v6_bundle_bytes, ebo.verify_v8_bundle_bytes)
        self.assertIs(ebo.verify_v7_bundle_bytes, ebo.verify_v8_bundle_bytes)
        self.assertIs(ebo.verify_v6_bundle_bytes, ebo.verify_v8_bundle_bytes)

        # Zero circular imports in explorer_bundle_oracle.py (stdlib + cli_hygiene + strict_inputs only)
        # and explorer_report_inspector.py (never imports artifact_bundle_* or build_explorer).
        import ast

        def _imported_roots(py_path: Path) -> set[str]:
            parsed_tree = ast.parse(py_path.read_text(encoding="utf-8"))
            mods: set[str] = set()
            for node in ast.walk(parsed_tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        mods.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    mods.add(node.module.split(".")[0])
            return mods

        oracle_imported = _imported_roots(ROOT / "explorer_bundle_oracle.py")
        self.assertTrue(
            oracle_imported <= {"__future__", "hashlib", "math", "re", "typing", "cli_hygiene", "strict_inputs"},
            f"unexpected imports in explorer_bundle_oracle.py: {sorted(oracle_imported)}",
        )
        self.assertNotIn("explorer_report_inspector", oracle_imported)

        imported = _imported_roots(ROOT / "explorer_report_inspector.py")
        for forbidden in (
            "artifact_bundle_verify",
            "artifact_bundle_export",
            "artifact_bundle_diff",
            "artifact_bundle_series",
            "build_explorer",
        ):
            self.assertNotIn(forbidden, imported)

        # Verify Section 10 Explorer v8 Series Inspector UI & SVG trajectory plot markers in docs/index.html.
        html = INDEX_HTML.read_text(encoding="utf-8")
        for marker in (
            "Explorer v8",
            "all 12 synthetic schemas",
            "synthetic-aerial-artifact-bundle-series/1",
            "synthetic-aerial-stress-fuzz/1",
            "seriesTrajFilter",
            "seriesMetricSelect",
            "seriesSvgFrame",
            "Multi-Step Metric Trajectory Plot",
            "Steps & Net Transitions",
            "Non-Monotonic / Graham Oscillations",
            "Boolean SLA Cell Summary",
            "artifact_bundle_series.py analyze",
            "For cryptographic deterministic --replay verification, bundle diffing, series analysis, or stress-fuzz checking against unmodified Python engines, run locally:",
            "10000n",
            "fmtVals",
        ):
            with self.subTest(v8_marker=marker):
                self.assertIn(marker, html)
        self.assertNotIn("Math.min(...pts)", html)

    @unittest.skipUnless(shutil.which("node"), "node not available for Explorer v8 bundle-series parity")
    def test_explorer_v8_bundle_series_valid_and_codrop_parity(self):
        import base64

        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        h_main = ROOT / "handoffs.json"
        h_deps = ROOT / "handoffs-with-dependencies.json"
        h_del = ROOT / "handoffs-with-delayed-evidence.json"
        raw_main = h_main.read_bytes()
        raw_deps = h_deps.read_bytes()
        raw_del = h_del.read_bytes()
        sha_main = hashlib.sha256(raw_main).hexdigest()
        sha_deps = hashlib.sha256(raw_deps).hexdigest()
        sha_del = hashlib.sha256(raw_del).hexdigest()

        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir).resolve()
            dir_a = tmp / "ser_a"
            dir_b = tmp / "ser_b"
            dir_c = tmp / "ser_c"
            dir_good = tmp / "ser_good"
            dir_worse = tmp / "ser_worse"

            rcpt_a = abe.export_bundle(handoffs_path=h_main, out_dir=dir_a, include_handoffs=True)
            rcpt_b = abe.export_bundle(
                handoffs_path=h_deps,
                baseline_path=h_main,
                out_dir=dir_b,
                as_of=55,
                compare_from=46,
                decision_job_id="parcel-02",
                decision="deferred",
                decision_as_of=55,
                include_handoffs=True,
            )
            rcpt_c = abe.export_bundle(handoffs_path=h_del, out_dir=dir_c, include_handoffs=True)
            rcpt_good = abe.export_bundle(
                handoffs_path=h_deps,
                out_dir=dir_good,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 85)],
                envelope_shift_starts=[55],
                envelope_shift_durations=[20, 30],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                include_handoffs=True,
            )
            rcpt_worse = abe.export_bundle(
                handoffs_path=h_deps,
                out_dir=dir_worse,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 75)],
                envelope_shift_starts=[55],
                envelope_shift_durations=[10, 20],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                include_handoffs=True,
            )

            ser_id = abs_mod.analyze_series([dir_a, dir_a, dir_a], replay=True, check_generator_sha256=True, repo_root=ROOT)
            ser_osc = abs_mod.analyze_series(
                [("s0", dir_good), ("s1", dir_worse), ("s2", dir_good)],
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            ser_cross = abs_mod.analyze_series(
                [("c0", dir_a), ("c1", dir_b), ("c2", dir_c)],
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            ser_proto = abs_mod.analyze_series(
                [("__proto__", dir_good), ("constructor", dir_worse), ("toString", dir_good)],
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            for nm, sr in (("id", ser_id), ("osc", ser_osc), ("cross", ser_cross), ("proto", ser_proto)):
                self.assertTrue(sr["valid"], f"{nm}: {sr['errors']}")
            self.assertTrue(ser_id["summary"]["all_identical"])
            self.assertGreater(ser_osc["summary"]["non_monotonic_metric_count"], 0)
            self.assertTrue(any(m["round_trip_zero_net"] for m in ser_osc["series"]["non_monotonic_metrics"]))

            diff_s0_s1 = abd.diff_bundles(before_dir=dir_good, after_dir=dir_worse, replay=True, check_generator_sha256=True, repo_root=ROOT)
            diff_s0_s2 = abd.diff_bundles(before_dir=dir_good, after_dir=dir_good, replay=True, check_generator_sha256=True, repo_root=ROOT)
            diff_ab = abd.diff_bundles(before_dir=dir_a, after_dir=dir_b, replay=True, check_generator_sha256=True, repo_root=ROOT)
            diff_ac = abd.diff_bundles(before_dir=dir_a, after_dir=dir_c, replay=True, check_generator_sha256=True, repo_root=ROOT)

            to_b = cli_hygiene.canonical_json_bytes
            a_rep0 = ("01-strict-audit.json", (dir_a / "01-strict-audit.json").read_bytes())
            b_reports = [(f["name"], (dir_b / f["name"]).read_bytes()) for f in rcpt_b["bundle"]["files"] if f["role"] == "report"]
            h_b = [
                {"name": h_deps.name, "bytes": len(raw_deps), "sha256": sha_deps},
                {"name": h_main.name, "bytes": len(raw_main), "sha256": sha_main},
            ]

            cases = [
                ("series_id_standalone", [("ser_id.json", to_b(ser_id))], {}, None, None),
                ("series_osc_standalone", [("ser_osc.json", to_b(ser_osc))], {}, None, None),
                ("series_osc_expected_sha_match", [("ser_osc.json", to_b(ser_osc))], {"expectedHandoffsSha256": sha_deps}, None, None),
                ("series_cross_standalone", [("ser_cross.json", to_b(ser_cross))], {}, None, None),
                ("series_proto_labels_standalone", [("ser_proto.json", to_b(ser_proto))], {}, None, None),
                ("series_id_codrop_rep", [("ser_id.json", to_b(ser_id)), a_rep0], {}, ["b00", "b01", "b02"], None),
                ("series_osc_codrop_rcpt_worse", [("ser_osc.json", to_b(ser_osc)), ("rcpt_w.json", to_b(rcpt_worse))], {}, ["s1"], None),
                ("series_osc_codrop_rcpt_good", [("ser_osc.json", to_b(ser_osc)), ("rcpt_g.json", to_b(rcpt_good))], {}, ["s0", "s2"], None),
                ("series_osc_codrop_diff_step0", [("ser_osc.json", to_b(ser_osc)), ("diff01.json", to_b(diff_s0_s1))], {}, None, "step:0 (s0->s1)"),
                ("series_osc_codrop_diff_net", [("ser_osc.json", to_b(ser_osc)), ("diff02.json", to_b(diff_s0_s2))], {}, None, "net (s0->s2)"),
                (
                    "series_cross_codrop_diff_export_reports_handoffs",
                    [("ser_cross.json", to_b(ser_cross)), ("diff_ab.json", to_b(diff_ab)), ("rcpt_b.json", to_b(rcpt_b))] + b_reports,
                    {"handoffFiles": h_b, "handoffsSha256": sha_deps, "handoffsBytes": len(raw_deps), "baselineSha256": sha_main, "baselineBytes": len(raw_main), "candidateSha256": sha_deps, "candidateBytes": len(raw_deps)},
                    ["c1"],
                    "step:0 (c0->c1)",
                ),
                ("series_cross_codrop_diff_net", [("ser_cross.json", to_b(ser_cross)), ("diff_ac.json", to_b(diff_ac))], {}, None, "net (c0->c2)"),
                ("series_cross_codrop_handoff_del", [("ser_cross.json", to_b(ser_cross))], {"handoffFiles": [{"name": h_del.name, "bytes": len(raw_del), "sha256": sha_del}]}, ["c2"], None),
                # Ensure v7 bundle without series does NOT attach series_matched_* lineage keys.
                ("v7_diff_no_series_keys", [("diff_ab.json", to_b(diff_ab))], {}, None, None),
            ]

            batch = []
            py_by_label = {}
            exp_by_label = {}
            for lbl, items, opts, exp_slots, exp_tr in cases:
                py_res = eri.verify_v8_bundle_bytes(
                    items,
                    expected_handoffs_sha256=opts.get("expectedHandoffsSha256"),
                    handoff_files=opts.get("handoffFiles"),
                    handoffs_sha256=opts.get("handoffsSha256"),
                    handoffs_bytes=opts.get("handoffsBytes"),
                    baseline_sha256=opts.get("baselineSha256"),
                    baseline_bytes=opts.get("baselineBytes"),
                    candidate_sha256=opts.get("candidateSha256"),
                    candidate_bytes=opts.get("candidateBytes"),
                )
                self.assertTrue(py_res["valid"], f"{lbl}: {py_res['errors']}")
                if lbl == "v7_diff_no_series_keys":
                    self.assertNotIn("series_matched_bundles", py_res["lineage"])
                    self.assertNotIn("series_matched_transition", py_res["lineage"])
                else:
                    self.assertEqual(py_res["lineage"]["series_matched_bundles"], exp_slots, lbl)
                    self.assertEqual(py_res["lineage"]["series_matched_transition"], exp_tr, lbl)
                py_by_label[lbl] = py_res
                exp_by_label[lbl] = (exp_slots, exp_tr)
                batch.append({
                    "label": lbl,
                    "items": [{"name": n, "b64": base64.b64encode(b).decode("ascii")} for n, b in items],
                    "options": opts,
                })

            js_results = self._run_node_verify_bundles(engine_js, batch)
            for js_res in js_results:
                lbl = js_res["label"]
                py_res = py_by_label[lbl]
                exp_slots, exp_tr = exp_by_label[lbl]
                with self.subTest(case=lbl):
                    self.assertTrue(js_res["valid"], f"{lbl}: {js_res['errors']}")
                    self.assertEqual(js_res["valid"], py_res["valid"])
                    self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"])
                    if lbl == "v7_diff_no_series_keys":
                        self.assertFalse(js_res["lineage"]["has_series_matched_bundles"])
                        self.assertFalse(js_res["lineage"]["has_series_matched_transition"])
                    else:
                        self.assertTrue(js_res["lineage"]["has_series_matched_bundles"])
                        self.assertTrue(js_res["lineage"]["has_series_matched_transition"])
                        self.assertEqual(js_res["lineage"]["series_matched_bundles"], exp_slots)
                        self.assertEqual(js_res["lineage"]["series_matched_transition"], exp_tr)
                    for ck in check_keys:
                        self.assertEqual(js_res["checks"][ck], py_res["checks"][ck], f"{lbl}/{ck}")

    @unittest.skipUnless(shutil.which("node"), "node not available for Explorer v8 adversarial parity")
    def test_explorer_v8_bundle_series_adversarial_parity(self):
        import base64
        import copy

        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        h_main = ROOT / "handoffs.json"
        h_deps = ROOT / "handoffs-with-dependencies.json"
        h_del = ROOT / "handoffs-with-delayed-evidence.json"
        to_b = lambda obj: (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir).resolve()
            dir_good = tmp / "adv_good"
            dir_worse = tmp / "adv_worse"
            dir_other = tmp / "adv_other"
            dir_sla_fail = tmp / "adv_sla_fail"
            dir_with_rd = tmp / "adv_with_rd"
            dir_no_env = tmp / "adv_no_env"
            rcpt_good = abe.export_bundle(
                handoffs_path=h_deps,
                out_dir=dir_good,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 85)],
                envelope_shift_starts=[55],
                envelope_shift_durations=[20, 30],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                include_handoffs=True,
            )
            rcpt_worse = abe.export_bundle(
                handoffs_path=h_deps,
                out_dir=dir_worse,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 75)],
                envelope_shift_starts=[55],
                envelope_shift_durations=[10, 20],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                include_handoffs=True,
            )
            rcpt_sla_fail = abe.export_bundle(
                handoffs_path=h_deps,
                out_dir=dir_sla_fail,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 75)],
                envelope_shift_starts=[55],
                envelope_shift_durations=[20, 30],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=5,
                include_handoffs=True,
            )
            rcpt_with_rd = abe.export_bundle(
                handoffs_path=h_deps,
                out_dir=dir_with_rd,
                as_of=55,
                compare_from=46,
                shifts=[("shift-01", 55, 85)],
                envelope_shift_starts=[55],
                envelope_shift_durations=[20, 30],
                envelope_review_minutes=[10],
                envelope_sla_max_wait=20,
                decision_job_id="parcel-02",
                decision="deferred",
                decision_as_of=55,
                include_handoffs=True,
            )
            for shared_name in (
                "01-strict-audit.json",
                "02-queue-lifecycle.json",
                "04-review-triage.json",
                "06-staffing-envelope.json",
            ):
                self.assertEqual(
                    hashlib.sha256((dir_good / shared_name).read_bytes()).hexdigest(),
                    hashlib.sha256((dir_with_rd / shared_name).read_bytes()).hexdigest(),
                    f"dir_good and dir_with_rd must match byte-identically on {shared_name}",
                )
            shutil.copytree(dir_good, dir_no_env)
            (dir_no_env / "06-staffing-envelope.json").unlink()
            rcpt_other = abe.export_bundle(handoffs_path=h_del, out_dir=dir_other, include_handoffs=True)

            ser_osc = abs_mod.analyze_series(
                [("s0", dir_good), ("s1", dir_worse), ("s2", dir_good)],
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertTrue(ser_osc["valid"], ser_osc["errors"])
            ser_sla_osc = abs_mod.analyze_series(
                [("s0", dir_good), ("s1", dir_sla_fail), ("s2", dir_good)],
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertTrue(ser_sla_osc["valid"], ser_sla_osc["errors"])
            self.assertGreater(ser_sla_osc["summary"]["non_monotonic_boolean_metric_count"], 0)
            ser_sla_noenv = abs_mod.analyze_series(
                [("s0", dir_good), ("s1", dir_sla_fail), ("s2", dir_good), ("s3", dir_no_env)],
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertTrue(ser_sla_noenv["valid"], ser_sla_noenv["errors"])
            ser_sla_4 = abs_mod.analyze_series(
                [("s0", dir_good), ("s1", dir_sla_fail), ("s2", dir_good), ("s3", dir_sla_fail)],
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertTrue(ser_sla_4["valid"], ser_sla_4["errors"])
            ser_rd = abs_mod.analyze_series(
                [("r0", dir_good), ("r1", dir_with_rd), ("r2", dir_good)],
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertTrue(ser_rd["valid"], ser_rd["errors"])
            ser_cross = abs_mod.analyze_series(
                [("c0", dir_other), ("c1", dir_good)],
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertTrue(ser_cross["valid"], ser_cross["errors"])

            sym_dir = tmp / "sym_bundle"
            os.symlink(dir_good, sym_dir, target_is_directory=True)
            ser_failed_unsafe = abs_mod.analyze_series([dir_good, sym_dir], repo_root=ROOT)
            self.assertFalse(ser_failed_unsafe["valid"])
            self.assertTrue(ser_failed_unsafe["unsafe_io"])

            diff_s0_s1 = abd.diff_bundles(before_dir=dir_good, after_dir=dir_worse, replay=True, check_generator_sha256=True, repo_root=ROOT)
            diff_other = abd.diff_bundles(before_dir=dir_good, after_dir=dir_other, replay=True, check_generator_sha256=True, repo_root=ROOT)
            rep_good_0 = ("04-review-triage.json", (dir_good / "04-review-triage.json").read_bytes())
            rep_worse_0 = ("04-review-triage.json", (dir_worse / "04-review-triage.json").read_bytes())

            cases: list[tuple[str, list[tuple[str, bytes]], dict]] = []

            # 1. Failed unsafe_io report (with valid null generator sha256) fails closed cleanly.
            c_fail_null_sha = copy.deepcopy(ser_failed_unsafe)
            c_fail_null_sha["generator"]["sha256"] = None
            cases.append(("failed_unsafe_io_null_gen_sha", [("ser.json", to_b(c_fail_null_sha))], {}))

            # 2. Failed report with non-zero summary count
            c_fail_bad_sum = copy.deepcopy(ser_failed_unsafe)
            c_fail_bad_sum["summary"]["total_step_regressions"] = 1
            cases.append(("failed_nonzero_summary", [("ser.json", to_b(c_fail_bad_sum))], {}))

            # 3. Valid report with null generator.sha256
            c = copy.deepcopy(ser_osc)
            c["generator"]["sha256"] = None
            cases.append(("valid_null_gen_sha", [("ser.json", to_b(c))], {}))

            # 4. Wrong generator version
            c = copy.deepcopy(ser_osc)
            c["generator"]["version"] = "2"
            cases.append(("wrong_gen_version", [("ser.json", to_b(c))], {}))

            # 5. options.handoffs_source_count > 32
            c = copy.deepcopy(ser_osc)
            c["options"]["handoffs_source_count"] = 33
            cases.append(("handoffs_source_count_over_cap", [("ser.json", to_b(c))], {}))

            # 6. Duplicate bundle label
            c = copy.deepcopy(ser_osc)
            c["bundles"][2]["label"] = "s0"
            cases.append(("dup_bundle_label", [("ser.json", to_b(c))], {}))

            # 7. Invalid bundle label
            for bad_lbl in (".", "..", "../escape", "bad/slash"):
                c = copy.deepcopy(ser_osc)
                c["bundles"][0]["label"] = bad_lbl
                cases.append((f"bad_label_{bad_lbl}", [("ser.json", to_b(c))], {}))

            # 8. Broken boundary continuity: steps[0].after_sha256 != steps[1].before_sha256
            c = copy.deepcopy(ser_osc)
            c["series"]["steps"][1]["schema_inventory"][eri.SCHEMA_STRICT_AUDIT]["before_sha256"] = "0" * 64
            cases.append(("broken_step_inv_continuity", [("ser.json", to_b(c))], {}))

            # 9. Broken net boundary continuity: net.after_sha256 != steps[-1].after_sha256
            c = copy.deepcopy(ser_osc)
            c["series"]["net"]["handoffs_lineage_diff"]["primary"]["after_sha256"] = "1" * 64
            cases.append(("broken_net_hld_continuity", [("ser.json", to_b(c))], {}))

            # 10. Tampered telescoping_exact / telescoping_audit
            c = copy.deepcopy(ser_osc)
            c["series"]["telescoping_audit"]["all_exact"] = False
            c["summary"]["telescoping_exact"] = False
            cases.append(("tampered_telescoping_audit_false", [("ser.json", to_b(c))], {}))

            c = copy.deepcopy(ser_osc)
            c["series"]["telescoping_audit"]["checked_subspan_count"] += 1
            cases.append(("tampered_subspan_count", [("ser.json", to_b(c))], {}))

            # 11. > 2^53 BigInt precision tamper (10**20 + 1 lost by IEEE 754 float64)
            big = 10**20
            c = copy.deepcopy(ser_osc)
            m0 = c["series"]["metric_series"][0]
            m0["values"] = [big, big + 7, big + 11]
            m0["step_deltas"] = [7, 3]
            m0["step_delta_sum"] = 10
            m0["net_delta"] = 10
            cases.append(("bigint_1e20_plus_1_telescoping_tamper", [("ser.json", to_b(c))], {}))

            # 12. Tampered trajectory classification
            c = copy.deepcopy(ser_osc)
            nm_row = next(m for m in c["series"]["metric_series"] if m["trajectory"] == "non_monotonic")
            nm_row["trajectory"] = "constant"
            cases.append(("tampered_trajectory", [("ser.json", to_b(c))], {}))

            # 13. Float spoofing & non-int types across BigInt call sites (zero _bi() crash!)
            for tag, bad_v in (("int_float", 1.0), ("frac_float", 0.5), ("str_digits", "5"), ("dict_val", {}), ("bool_true", True)):
                c = copy.deepcopy(ser_osc)
                c["series"]["metric_series"][0]["values"][0] = bad_v
                cases.append((f"ms_value_bad_{tag}", [("ser.json", to_b(c))], {}))

                c = copy.deepcopy(ser_osc)
                c["series"]["metric_series"][0]["step_deltas"][0] = bad_v
                cases.append((f"ms_delta_bad_{tag}", [("ser.json", to_b(c))], {}))

                c = copy.deepcopy(ser_osc)
                c["summary"]["total_step_regressions"] = bad_v
                cases.append((f"summary_count_bad_{tag}", [("ser.json", to_b(c))], {}))

            # 14. Tampered non_monotonic_metrics projection
            c = copy.deepcopy(ser_osc)
            c["series"]["non_monotonic_metrics"][0]["round_trip_zero_net"] = not c["series"]["non_monotonic_metrics"][0]["round_trip_zero_net"]
            cases.append(("tampered_round_trip_zero_net", [("ser.json", to_b(c))], {}))

            # 15. Tampered boolean_cell_summary
            c = copy.deepcopy(ser_osc)
            c["series"]["boolean_cell_summary"]["step_regression_count"] += 1
            c["summary"]["boolean_step_regression_count"] += 1
            cases.append(("tampered_boolean_cell_summary", [("ser.json", to_b(c))], {}))

            # 16. Tampered campaign_drift
            c = copy.deepcopy(ser_osc)
            c["series"]["campaign_drift"]["lineage_change_steps"] = [0]
            cases.append(("tampered_campaign_drift", [("ser.json", to_b(c))], {}))

            # 17. Duplicate bundle-series/1 co-drop
            cases.append(("duplicate_bundle_series", [("ser1.json", to_b(ser_osc)), ("ser2.json", to_b(ser_osc))], {}))

            # 18. Mismatched co-drop bundle-diff/1 (unrelated diff + subtle 1-field tamper)
            cases.append(("codrop_diff_unrelated", [("ser.json", to_b(ser_osc)), ("diff.json", to_b(diff_other))], {}))

            c_diff_tamp = copy.deepcopy(diff_s0_s1)
            c_diff_tamp["summary"]["regression_count"] += 1
            cases.append(("codrop_diff_tampered_summary", [("ser.json", to_b(ser_osc)), ("diff.json", to_b(c_diff_tamp))], {}))

            c_diff_float = copy.deepcopy(diff_s0_s1)
            c_diff_float["summary"]["compared_schema_count"] = float(c_diff_float["summary"]["compared_schema_count"])
            cases.append(("codrop_diff_float_spoof", [("ser.json", to_b(ser_osc)), ("diff.json", to_b(c_diff_float))], {}))

            c_diff_missing_reg = copy.deepcopy(diff_s0_s1)
            del c_diff_missing_reg["diff"]["regressions"]
            cases.append(("codrop_diff_missing_regressions_key", [("ser.json", to_b(ser_osc)), ("diff.json", to_b(c_diff_missing_reg))], {}))

            # 19. Mismatched co-drop bundle-export/1 (other bundle)
            cases.append(("codrop_export_unrelated", [("ser.json", to_b(ser_osc)), ("rcpt.json", to_b(rcpt_other))], {}))

            # 20. Mixed co-drop of same-handoffs reports from two different slots (s0 triage + s1 envelope -> empty slot intersection!)
            env_worse_0 = ("06-staffing-envelope.json", (dir_worse / "06-staffing-envelope.json").read_bytes())
            self.assertNotEqual(rep_good_0[1], rep_worse_0[1])
            self.assertNotEqual((dir_good / "06-staffing-envelope.json").read_bytes(), env_worse_0[1])
            cases.append(("codrop_mixed_slots_empty_intersection", [("ser.json", to_b(ser_osc)), rep_good_0, env_worse_0], {}))

            # 21. Unmatched handoffs co-drop
            cases.append(("codrop_unmatched_handoffs", [("ser.json", to_b(ser_osc))], {"handoffFiles": [{"name": h_main.name, "bytes": len(h_main.read_bytes()), "sha256": hashlib.sha256(h_main.read_bytes()).hexdigest()}]}))

            # 22. R1 C-1: Float-spoofing & bad byte types on unvalidated absent/removed schema_inventory entries during analytical & export co-drops
            rd_raw = (dir_with_rd / "03-review-decision.json").read_bytes()
            rd_rep = ("03-review-decision.json", rd_raw)
            mf_rd = next(f for f in rcpt_with_rd["bundle"]["files"] if f["schema"] == eri.SCHEMA_REVIEW_DECISION)
            actual_rd = mf_rd["bytes"]
            for tag, bad_bytes in (
                ("int_float", float(actual_rd)),
                ("frac_float", 1.5),
                ("str_digits", str(actual_rd)),
                ("none", None),
                ("neg_int", -1),
                ("bigint_1e20", 10**20),
                ("dict", {}),
            ):
                c_an = copy.deepcopy(ser_rd)
                ie0 = c_an["series"]["steps"][0]["schema_inventory"][eri.SCHEMA_REVIEW_DECISION]
                self.assertEqual(ie0["status"], "added")
                ie0["before_sha256"] = mf_rd["sha256"]
                ie0["before_name"] = mf_rd["name"]
                ie0["before_bytes"] = bad_bytes
                cases.append((f"r1_c1_analytical_spoof_{tag}", [("ser.json", to_b(c_an)), rd_rep], {}))

                c_ex = copy.deepcopy(ser_rd)
                ie1 = c_ex["series"]["steps"][1]["schema_inventory"][eri.SCHEMA_REVIEW_DECISION]
                self.assertEqual(ie1["status"], "removed")
                ie1["after_sha256"] = mf_rd["sha256"]
                ie1["after_name"] = mf_rd["name"]
                ie1["after_bytes"] = bad_bytes
                cases.append((f"r1_c1_export_spoof_{tag}", [("ser.json", to_b(c_ex)), ("exp.json", to_b(rcpt_with_rd))], {}))

            # 23. R1 I-2: Complete bidirectional reconciliation of boolean_cell_summary.non_monotonic_boolean_metrics
            c_del_nmb = copy.deepcopy(ser_sla_osc)
            c_del_nmb["series"]["boolean_cell_summary"]["non_monotonic_boolean_metrics"] = []
            c_del_nmb["series"]["boolean_cell_summary"]["non_monotonic_boolean_metric_count"] = 0
            c_del_nmb["summary"]["non_monotonic_boolean_metric_count"] = 0
            cases.append(("r1_i2_delete_oscillating_boolean_sla_cell", [("ser.json", to_b(c_del_nmb))], {}))

            c_forged_sc = copy.deepcopy(ser_sla_noenv)
            nmb0 = c_forged_sc["series"]["boolean_cell_summary"]["non_monotonic_boolean_metrics"][0]
            self.assertEqual(nmb0["present"], [True, True, True, False])
            nmb0["present"][3] = True
            nmb0["values"][3] = True
            nmb0["null_transition_steps"] = 0
            nmb0["unchanged_steps"] = 1
            nmb0["round_trip_zero_net"] = True
            cases.append(("r1_i2_forged_nmb_present_without_envelope", [("ser.json", to_b(c_forged_sc))], {}))

            c_net_drop = copy.deepcopy(ser_sla_4)
            osc_sc = c_net_drop["series"]["boolean_cell_summary"]["non_monotonic_boolean_metrics"][0]["scope"]
            net_regs = c_net_drop["series"]["net"]["regressions"]
            c_net_drop["series"]["net"]["regressions"] = [
                le for le in net_regs if not (le["schema"] == eri.SCHEMA_STAFFING_ENVELOPE and le["metric"] == "sla_satisfied" and le["scope"] == osc_sc)
            ]
            self.assertEqual(len(c_net_drop["series"]["net"]["regressions"]), len(net_regs) - 1)
            c_net_drop["series"]["net"]["summary"]["regression_count"] -= 1
            c_net_drop["series"]["boolean_cell_summary"]["net_regression_count"] -= 1
            c_net_drop["summary"]["net_regression_count"] -= 1
            c_net_drop["summary"]["boolean_net_regression_count"] -= 1
            cases.append(("r1_i2_nmb_net_endpoint_mismatch", [("ser.json", to_b(c_net_drop))], {}))

            c_sla_nonbool = copy.deepcopy(ser_sla_osc)
            for le in c_sla_nonbool["series"]["steps"][0]["regressions"]:
                if le["schema"] == eri.SCHEMA_STAFFING_ENVELOPE and le["metric"] == "sla_satisfied":
                    le["before"] = 0
                    le["after"] = 1
                    le["delta"] = 1
                    break
            cases.append(("r1_i2_sla_ledger_non_bool", [("ser.json", to_b(c_sla_nonbool))], {}))

            # 24. R1 M-1: expected_handoffs_sha256 checked on standalone and ineligible co-drop series slots
            raw_deps = h_deps.read_bytes()
            sha_deps = hashlib.sha256(raw_deps).hexdigest()
            sha_del = hashlib.sha256(h_del.read_bytes()).hexdigest()
            cases.append(("r1_m1_standalone_mismatched_expected_sha", [("ser.json", to_b(ser_osc))], {"expectedHandoffsSha256": "0" * 64}))
            cases.append(("r1_m1_codrop_ineligible_slot_expected_sha", [("ser.json", to_b(ser_cross)), rep_good_0], {"expectedHandoffsSha256": sha_del}))
            cases.append((
                "r1_m1_codrop_handoffs_only_ineligible_slot_expected_sha",
                [("ser.json", to_b(ser_cross))],
                {
                    "handoffFiles": [{"name": h_deps.name, "bytes": len(raw_deps), "sha256": sha_deps}],
                    "expectedHandoffsSha256": sha_del,
                },
            ))

            batch = []
            py_by_label = {}
            for lbl, items, opts in cases:
                py_res = eri.verify_v8_bundle_bytes(
                    items,
                    expected_handoffs_sha256=opts.get("expectedHandoffsSha256"),
                    handoff_files=opts.get("handoffFiles"),
                    handoffs_sha256=opts.get("handoffsSha256"),
                    handoffs_bytes=opts.get("handoffsBytes"),
                )
                self.assertFalse(py_res["valid"], f"Python unexpectedly accepted {lbl}")
                if lbl.startswith("r1_c1_"):
                    self.assertEqual(py_res["lineage"].get("series_matched_bundles"), ["r1"], lbl)
                if lbl in (
                    "r1_m1_codrop_ineligible_slot_expected_sha",
                    "r1_m1_codrop_handoffs_only_ineligible_slot_expected_sha",
                ):
                    self.assertEqual(py_res["checks"]["lineage_consistency"], "fail", lbl)
                    self.assertFalse(py_res["artifacts"][0]["valid"], lbl)
                    self.assertEqual(py_res["lineage"].get("series_matched_bundles"), ["c1"], lbl)
                py_by_label[lbl] = py_res
                batch.append({
                    "label": lbl,
                    "items": [{"name": n, "b64": base64.b64encode(b).decode("ascii")} for n, b in items],
                    "options": opts,
                })

            js_results = self._run_node_verify_bundles(engine_js, batch)
            for js_res in js_results:
                lbl = js_res["label"]
                py_res = py_by_label[lbl]
                with self.subTest(adv=lbl):
                    self.assertFalse(js_res["valid"], f"JS unexpectedly accepted {lbl}")
                    self.assertEqual(js_res["valid"], py_res["valid"], lbl)
                    self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"], lbl)
                    self.assertEqual(
                        [a["valid"] for a in js_res["artifacts"]],
                        [a["valid"] for a in py_res["artifacts"]],
                        lbl,
                    )
                    if lbl.startswith("r1_c1_"):
                        self.assertEqual(js_res["lineage"]["series_matched_bundles"], ["r1"], lbl)
                    self.assertEqual(
                        js_res["lineage"]["series_matched_bundles"],
                        py_res["lineage"].get("series_matched_bundles"),
                        lbl,
                    )
                    self.assertEqual(
                        js_res["lineage"]["series_matched_transition"],
                        py_res["lineage"].get("series_matched_transition"),
                        lbl,
                    )
                    for ck in check_keys:
                        self.assertEqual(
                            js_res["checks"][ck],
                            py_res["checks"][ck],
                            f"{lbl} check {ck}: js={js_res['checks'][ck]} py={py_res['checks'][ck]} js_errs={js_res['errors']} py_errs={py_res['errors']}",
                        )

    @unittest.skipUnless(shutil.which("node"), "node not available for Section 10 sample previews parity")
    def test_explorer_v8_sample_previews_markers_and_oracle_parity(self):
        import explorer_bundle_oracle as ebo

        self.assertIn("REPORT_INSPECTOR_PREVIEW_HTML", eri.__all__)
        html = INDEX_HTML.read_text(encoding="utf-8")
        html_bytes = html.encode("utf-8")
        # Net size comfortably under be.TARGET_HTML_BYTES (500,000 B) budget and hard 575,000 B cap.
        self.assertLess(len(html_bytes), be.TARGET_HTML_BYTES)
        self.assertLess(len(html_bytes), 575_000)

        for marker in (
            "Try built-in synthetic previews:",
            'id="inspectorPreviewExportBtn"',
            "Preview Export Receipt",
            'id="inspectorPreviewDiffBtn"',
            "Preview 2-Bundle Diff",
            'id="inspectorPreviewSeriesBtn"',
            "Preview 3-Bundle Series",
            'id="inspectorPreviewBanner"',
            'role="status"',
            "SYNTHETIC IN-BROWSER PREVIEW",
            "generated client-side from embedded study fixtures",
            "not an uploaded local file",
            "function buildSyntheticSamplePreview(",
        ):
            with self.subTest(preview_marker=marker):
                self.assertIn(marker, html)

        # Verify UI wiring invariants in readable source: banner clears on real file/validate/template/clear,
        # and preview clicks increment readSeq and route through inspectSingleBytes().
        ui_src = eri.REPORT_INSPECTOR_UI_JS
        for wiring in (
            "inspectorPreviewExportBtn",
            "inspectorPreviewDiffBtn",
            "inspectorPreviewSeriesBtn",
            "inspectorPreviewBanner",
            "setPreviewBanner",
            "setPreviewBanner(null)",
            "function loadSyntheticPreview(kind)",
            "isSyntheticPreview: true",
            "!activeBundleState.isSyntheticPreview",
            "buildSyntheticSamplePreview(",
        ):
            with self.subTest(ui_wiring=wiring):
                self.assertIn(wiring, ui_src)
        prev_fn = ui_src[ui_src.index("function loadSyntheticPreview(kind)"):]
        prev_fn = prev_fn[: prev_fn.index("\n  for (const [k, btn] of previewBtns)")]
        self.assertIn("readSeq += 1", prev_fn)
        self.assertIn("resetInspectorResults()", prev_fn)
        self.assertIn("inspectSingleBytes(", prev_fn)
        # Round 1 M-3: readLocalFiles must not clear preview banner before async read settles.
        rlf_fn = ui_src[ui_src.index("function readLocalFiles(fileList)"):]
        rlf_fn = rlf_fn[: rlf_fn.index("\n  function loadSyntheticPreview(kind)")]
        self.assertNotIn("setPreviewBanner(null)", rlf_fn)

        engine_js = _extract_audit_engine_js(html)
        self.assertIn("synthetic-preview-", engine_js)
        data = _extract_embedded_json(html)
        fixtures = data["fixtures"]
        fx = next((f for f in fixtures if f["id"] == "handoffs-deps"), fixtures[0])

        js_harness = (
            engine_js
            + "\nconst fx = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const enc = new TextEncoder();\n"
            + "const kinds = ['export', 'diff', 'series'];\n"
            + "const out = {};\n"
            + "for (const k of kinds) {\n"
            + "  const p1 = buildSyntheticSamplePreview(k, fx);\n"
            + "  const p2 = buildSyntheticSamplePreview(k, fx);\n"
            + "  const s1 = JSON.stringify(p1.payload, null, 2) + '\\n';\n"
            + "  const s2 = JSON.stringify(p2.payload, null, 2) + '\\n';\n"
            + "  const bytes = enc.encode(s1);\n"
            + "  const res = verifyReportBundle([{ name: p1.filename, bytes }], {});\n"
            + "  const hText = JSON.stringify({ schema: AUDIT_SCHEMA_ID, scenarios: fx.scenarios }, null, 2) + '\\n';\n"
            + "  const hBytes = enc.encode(hText);\n"
            + "  const hSha = sha256Hex(hBytes);\n"
            + "  const codropOpts = k === 'export'\n"
            + "    ? { handoffsSha256: hSha, handoffsBytes: hBytes.byteLength, handoffFiles: [{ name: p1.payload.inputs.handoffs.copied_as, bytes: hBytes.byteLength, sha256: hSha }] }\n"
            + "    : { handoffFiles: [{ name: 'handoffs.json', bytes: hBytes.byteLength, sha256: hSha }] };\n"
            + "  const codropRes = verifyReportBundle([{ name: p1.filename, bytes }], codropOpts);\n"
            + "  out[k] = {\n"
            + "    filename: p1.filename,\n"
            + "    deterministic: s1 === s2 && p1.filename === p2.filename,\n"
            + "    jsonText: s1,\n"
            + "    handoffsSha: hSha,\n"
            + "    handoffsBytes: hBytes.byteLength,\n"
            + "    jsValid: res.valid,\n"
            + "    jsUnsafeIo: res.unsafe_io,\n"
            + "    jsChecks: res.checks,\n"
            + "    jsErrors: res.errors,\n"
            + "    jsCodropValid: codropRes.valid,\n"
            + "    jsCodropErrors: codropRes.errors,\n"
            + "  };\n"
            + "}\n"
            + "let badThrew = false;\n"
            + "try { buildSyntheticSamplePreview('unknown-kind', fx); } catch (_e) { badThrew = true; }\n"
            + "out._badThrew = badThrew;\n"
            + "process.stdout.write(JSON.stringify(out));\n"
        )
        proc = _node_harness.run_node_script(js_harness, stdin_text=json.dumps(fx))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res_map = json.loads(proc.stdout)
        self.assertTrue(res_map["_badThrew"], "buildSyntheticSamplePreview must fail closed on unknown kind")

        expected_schemas = {
            "export": ebo.SCHEMA_BUNDLE_EXPORT,
            "diff": ebo.SCHEMA_BUNDLE_DIFF,
            "series": ebo.SCHEMA_BUNDLE_SERIES,
        }
        expected_checks = {
            "strict_json": "pass",
            "schema_and_fail_closed": "pass",
            "hygiene_and_privacy": "pass",
            "internal_conservation": "pass",
            "lineage_consistency": "pass",
        }
        for kind, exp_schema in expected_schemas.items():
            with self.subTest(preview_kind=kind):
                item = res_map[kind]
                self.assertTrue(item["deterministic"])
                self.assertEqual(item["filename"], f"synthetic-preview-{kind}.json")
                self.assertTrue(item["jsValid"], item["jsErrors"])
                self.assertFalse(item["jsUnsafeIo"])
                self.assertEqual(item["jsErrors"], [])
                self.assertEqual(item["jsChecks"], expected_checks)
                self.assertTrue(item["jsCodropValid"], item["jsCodropErrors"])

                raw_bytes = item["jsonText"].encode("utf-8")
                py_res = ebo.verify_v8_bundle_bytes([(item["filename"], raw_bytes)])
                self.assertTrue(py_res["valid"], py_res["errors"])
                self.assertFalse(py_res["unsafe_io"])
                self.assertEqual(py_res["errors"], [])
                self.assertEqual(py_res["checks"], expected_checks)
                self.assertEqual(py_res["artifacts"][0]["schema"], exp_schema)

                parsed = strict_inputs.parse_strict_json(raw_bytes, item["filename"])
                self.assertFalse(cli_hygiene.contains_float(parsed))
                self.assertEqual(cli_hygiene.find_forbidden_privacy_keys(parsed), [])
                self.assertIsNone(cli_hygiene.find_host_path_leak(item["jsonText"]))
                for flag, expected_val in cli_hygiene.FAIL_CLOSED_FLAGS.items():
                    self.assertIs(parsed[flag], expected_val, f"{kind} flag {flag}")
                self.assertEqual(parsed["authorizes"], [])
                self.assertEqual(parsed["bg_gates_status"], "BG-001..015 UNRESOLVED")

                if kind == "export":
                    self.assertEqual(parsed["inputs"]["handoffs"]["sha256"], item["handoffsSha"])
                    self.assertEqual(parsed["inputs"]["handoffs"]["bytes"], item["handoffsBytes"])
                    self.assertEqual(parsed["bundle"]["report_file_count"], 4)
                    self.assertEqual(parsed["bundle"]["handoff_file_count"], 1)
                    self.assertIs(parsed["self_verification"]["valid"], True)
                elif kind == "diff":
                    self.assertIs(parsed["diff"]["identical"], False)
                    self.assertEqual(parsed["summary"]["regression_count"], 1)
                    self.assertEqual(parsed["summary"]["improvement_count"], 1)
                    self.assertEqual(len(parsed["diff"]["regressions"]), 1)
                    self.assertEqual(len(parsed["diff"]["improvements"]), 1)
                elif kind == "series":
                    self.assertEqual(
                        [b["label"] for b in parsed["bundles"]],
                        ["s0-base", "s1-spike", "s2-recover"],
                    )
                    self.assertIs(parsed["summary"]["telescoping_exact"], True)
                    self.assertIs(parsed["series"]["telescoping_audit"]["all_exact"], True)
                    self.assertEqual(parsed["series"]["telescoping_audit"]["mismatch_count"], 0)
                    nm = parsed["series"]["non_monotonic_metrics"]
                    self.assertGreaterEqual(len(nm), 2)
                    self.assertTrue(any(m["round_trip_zero_net"] is True for m in nm))
                    self.assertTrue(any(m["round_trip_zero_net"] is False for m in nm))

    @unittest.skipUnless(shutil.which("node"), "node not available for Section 10 offline Blob download parity")
    def test_explorer_v8_offline_blob_downloads_cli_hints_and_roundtrip_parity(self):
        import contextlib
        import io
        import shlex
        import artifact_bundle_diff as abd
        import artifact_bundle_series as abs_mod
        import explorer_report_verify as erv
        import repo_integrity_audit as ria

        html = INDEX_HTML.read_text(encoding="utf-8")
        self.assertEqual(ria._audit_offline_html(html, "docs/index.html"), [])
        self.assertEqual(abv._audit_offline_html(html, "docs/index.html"), [])

        for marker in (
            'id="inspectorDownloadReceiptBtn"',
            "Download JSON Receipt",
            'id="inspectorReceiptHint"',
            'id="inspectorBundleDownloadBtn"',
            "Download Selected JSON",
            "Download Preview JSON",
            "function sanitizeDownloadFilename(",
            "function selectDownloadableArtifact(",
            "function buildReceiptVerifyCliHints(",
            "function buildBundleVerifyCliHint(",
            "function buildBundleReplayCliHint(",
            "URL.createObjectURL",
            "URL.revokeObjectURL",
            "explorer_report_verify.py verify ",
        ):
            with self.subTest(download_marker=marker):
                self.assertIn(marker, html)

        # Verify UI wiring invariants in readable source (zero innerHTML, fail-closed resets).
        ui_src = eri.REPORT_INSPECTOR_UI_JS
        self.assertNotIn("innerHTML", ui_src)
        for wiring in (
            "inspectorDownloadReceiptBtn",
            "inspectorReceiptHint",
            "inspectorBundleDownloadBtn",
            "selectDownloadableArtifact(activeBundleState, selectedArtifactIdx)",
            "buildReceiptVerifyCliHints(",
            "buildBundleVerifyCliHint(",
            "buildBundleReplayCliHint(",
            "setBDl(null)",
            "dlRcptBtn.disabled = true",
            'typeof URL.createObjectURL !== "function"',
            "if (a && a.parentNode)",
            "URL.createObjectURL",
            "URL.revokeObjectURL",
        ):
            with self.subTest(download_wiring=wiring):
                self.assertIn(wiring, ui_src)

        engine_js = _extract_audit_engine_js(html)
        data = _extract_embedded_json(html)
        fx = next((f for f in data["fixtures"] if f["id"] == "handoffs-deps"), data["fixtures"][0])
        handoffs_path = ROOT / "handoffs.json"
        handoffs_raw = handoffs_path.read_bytes()

        node_payload = {
            "fx": fx,
            "handoffsText": handoffs_raw.decode("utf-8"),
            "handoffsName": "handoffs.json",
            "hostCases": [
                "/" + "home/alice",
                "/" + "home/alice/my report (1).json",
                "C:\\" + "Users\\alice",
                "C:\\" + "Users\\alice\\sub\\01-strict-audit.json",
                "/" + "workspace",
                "/" + "workspace/dir/bad..name.json",
                "C:\\" + "Users\\Alice Smith",
                "/" + "workspace.json",
                "/" + "home/alice(1).json",
            ],
        }

        js_harness = (
            engine_js
            + "\nconst inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const enc = new TextEncoder();\n"
            + "const safeRe = /^[A-Za-z0-9][A-Za-z0-9._-]{0,74}\\.json$/;\n"
            + "const sanCases = [\n"
            + "  ['local-inspector-receipt.json', 'fallback.json', 'local-inspector-receipt.json'],\n"
            + "  ['synthetic-preview-export.json', 'fallback.json', 'synthetic-preview-export.json'],\n"
            + "  ['01-strict-audit.json', 'fallback.json', '01-strict-audit.json'],\n"
            + "  ['../../etc/passwd', 'report.json', 'passwd.json'],\n"
            + "  ['a..b..json', 'report.json', 'a.b.json'],\n"
            + "  ['--out.json', 'report.json', 'out.json'],\n"
            + "  ['.hidden.json', 'report.json', 'hidden.json'],\n"
            + "  ['CON.json', 'report.json', 'report.json'],\n"
            + "  ['nul.foo.json', 'report.json', 'report.json'],\n"
            + "  ['PRN', 'report.json', 'report.json'],\n"
            + "  ['AUX.json', 'report.json', 'report.json'],\n"
            + "  ['COM1.json', 'report.json', 'report.json'],\n"
            + "  ['LPT9.json', 'report.json', 'report.json'],\n"
            + "  ['', 'report.json', 'report.json'],\n"
            + "  [null, 'report.json', 'report.json'],\n"
            + "  ['...', 'report.json', 'report.json'],\n"
            + "  ['.json', 'report.json', 'report.json'],\n"
            + "  ['---.json', 'report.json', 'report.json'],\n"
            + "  ['bad\\x1b[31mfile.json', 'report.json', 'bad-31mfile.json'],\n"
            + "  ['bad\\x00\\x1b[31mfile.json', 'report.json', 'report.json'],\n"
            + "  ['C:plain.json', 'report.json', 'plain.json'],\n"
            + "  ['a'.repeat(120) + '.json', 'report.json', 'a'.repeat(75) + '.json'],\n"
            + "  [inp.hostCases[0], 'report.json', 'report.json'],\n"
            + "  [inp.hostCases[1], 'report.json', 'my-report-1.json'],\n"
            + "  [inp.hostCases[2], 'report.json', 'report.json'],\n"
            + "  [inp.hostCases[3], 'report.json', '01-strict-audit.json'],\n"
            + "  [inp.hostCases[4], 'report.json', 'report.json'],\n"
            + "  [inp.hostCases[5], 'report.json', 'bad.name.json'],\n"
            + "  [inp.hostCases[6], 'report.json', 'report.json'],\n"
            + "  [inp.hostCases[7], 'report.json', 'report.json'],\n"
            + "  [inp.hostCases[8], 'report.json', 'report.json'],\n"
            + "];\n"
            + "const sanResults = sanCases.map(([raw, fb, exp]) => {\n"
            + "  const got = sanitizeDownloadFilename(raw, fb);\n"
            + "  return { raw, got, exp, ok: got === exp && safeRe.test(got) && !got.includes('..') };\n"
            + "});\n"
            + "const surrGot = sanitizeDownloadFilename('bad\\udcffname.json', 'report.json');\n"
            + "const surrOk = safeRe.test(surrGot) && !surrGot.includes('\\udcff');\n"
            + "\n"
            + "// Build real local-inspector-receipt/1 from handoffs.json bytes\n"
            + "const hBytes = enc.encode(inp.handoffsText);\n"
            + "const hParsed = parseStrictJsonBytes(hBytes, AUDIT_MAX_LOG_BYTES);\n"
            + "validateDocument(hParsed.value, hParsed.floatMarkers);\n"
            + "const sc = hParsed.value.scenarios[0];\n"
            + "const lc = analyzeLifecycleScenario(sc, null, hParsed.floatMarkers, '/scenarios/0');\n"
            + "const asOf = lc.steady_state_minute, cmp = 0;\n"
            + "const curRep = auditScenario(sc, asOf), earRep = auditScenario(sc, cmp);\n"
            + "const delta = reviewQueueChanges(earRep.review_queue, curRep.review_queue);\n"
            + "const rcptObj = buildLocalInspectorReceipt(inp.handoffsName, hBytes.byteLength, sha256Hex(hBytes), sc.id, lc, asOf, cmp, curRep, delta);\n"
            + "const rcptText = JSON.stringify(rcptObj, null, 2) + '\\n';\n"
            + "const rcptBytes = enc.encode(rcptText);\n"
            + "const rcptRedrop = verifyReportBundle([{ name: 'local-inspector-receipt.json', bytes: rcptBytes }], { handoffsSha256: sha256Hex(hBytes), handoffsBytes: hBytes.byteLength });\n"
            + "const rcptHints = buildReceiptVerifyCliHints(inp.handoffsName, 'local-inspector-receipt.json');\n"
            + "\n"
            + "// Synthetic previews + fail-closed selectDownloadableArtifact checks\n"
            + "const previews = {};\n"
            + "for (const k of ['export', 'diff', 'series']) {\n"
            + "  const p = buildSyntheticSamplePreview(k, inp.fx);\n"
            + "  const text = JSON.stringify(p.payload, null, 2) + '\\n';\n"
            + "  const bytes = enc.encode(text);\n"
            + "  const items = [{ name: p.filename, bytes }];\n"
            + "  const res = verifyReportBundle(items, {});\n"
            + "  const st = { res, reportItems: items, isSyntheticPreview: true };\n"
            + "  const sel = selectDownloadableArtifact(st, 0);\n"
            + "  const redrop = verifyReportBundle([{ name: sel.filename, bytes: sel.bytes }], {});\n"
            + "  previews[k] = {\n"
            + "    filename: sel ? sel.filename : null,\n"
            + "    label: sel ? sel.label : null,\n"
            + "    jsonText: text,\n"
            + "    hint: buildBundleVerifyCliHint(sel.filename, null),\n"
            + "    redropValid: redrop.valid,\n"
            + "    redropErrors: redrop.errors,\n"
            + "  };\n"
            + "}\n"
            + "// Valid uploaded artifact -> Download Selected JSON\n"
            + "const validItems = [{ name: 'local-inspector-receipt.json', bytes: rcptBytes }];\n"
            + "const validSt = { res: verifyReportBundle(validItems, {}), reportItems: validItems, isSyntheticPreview: false };\n"
            + "const validSel = selectDownloadableArtifact(validSt, 0);\n"
            + "const bundleHintWithH = buildBundleVerifyCliHint(validSel.filename, inp.handoffsName);\n"
            + "// Fail-closed invalid / host-path-leaking / tampered-bytes artifacts MUST return null!\n"
            + "const badBytes = enc.encode(JSON.stringify({ schema: REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT, bad: inp.hostCases[1] }) + '\\n');\n"
            + "const badItems = [{ name: 'bad.json', bytes: badBytes }];\n"
            + "const badSt = { res: verifyReportBundle(badItems, {}), reportItems: badItems, isSyntheticPreview: false };\n"
            + "const tamperedBytes = enc.encode(rcptText + ' ');\n"
            + "const tamperedSt = { res: validSt.res, reportItems: [{ name: 'local-inspector-receipt.json', bytes: tamperedBytes }], isSyntheticPreview: false };\n"
            + "const failClosed = {\n"
            + "  invalidArt: selectDownloadableArtifact(badSt, 0),\n"
            + "  tamperedBytes: selectDownloadableArtifact(tamperedSt, 0),\n"
            + "  nullState: selectDownloadableArtifact(null, 0),\n"
            + "  negIdx: selectDownloadableArtifact(validSt, -1),\n"
            + "  oobIdx: selectDownloadableArtifact(validSt, 1),\n"
            + "  floatIdx: selectDownloadableArtifact(validSt, 0.5),\n"
            + "  emptyBytes: selectDownloadableArtifact({ res: validSt.res, reportItems: [{ name: 'x.json', bytes: new Uint8Array(0) }], isSyntheticPreview: false }, 0),\n"
            + "  missingShaNull: selectDownloadableArtifact({ res: { artifacts: [{ name: 'x.json', valid: true, sha256: null }] }, reportItems: validItems, isSyntheticPreview: false }, 0),\n"
            + "  missingShaUndef: selectDownloadableArtifact({ res: { artifacts: [{ name: 'x.json', valid: true }] }, reportItems: validItems, isSyntheticPreview: false }, 0),\n"
            + "  missingShaEmpty: selectDownloadableArtifact({ res: { artifacts: [{ name: 'x.json', valid: true, sha256: '' }] }, reportItems: validItems, isSyntheticPreview: false }, 0),\n"
            + "  badShaShort: selectDownloadableArtifact({ res: { artifacts: [{ name: 'x.json', valid: true, sha256: 'deadbeef' }] }, reportItems: validItems, isSyntheticPreview: false }, 0),\n"
            + "  oversizeBytes: selectDownloadableArtifact({ res: { artifacts: [{ name: 'x.json', valid: true, sha256: '0'.repeat(64) }] }, reportItems: [{ name: 'x.json', bytes: new Uint8Array(REPORT_MAX_ARTIFACT_BYTES + 1) }], isSyntheticPreview: false }, 0),\n"
            + "};\n"
            + "// I-R1-1: buildBundleReplayCliHint shell-injection & leading-dash flag hardening\n"
            + "const advNames = ['$(whoami).json', '`id`.json', 'a;id #.json', 'report\\nid.json', 'my report (1).json', '--out.json'];\n"
            + "const replayCmds = {\n"
            + "  advVerifySingle: buildBundleReplayCliHint(\n"
            + "    { artifacts: advNames.map((n, i) => ({ name: n, valid: true, schema: REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT, parsed: null })), lineage: { single_source_artifact_count: 1, compare_artifact_count: 0 } },\n"
            + "    [{ name: '$(evil).json' }],\n"
            + "    { primary: { name: '`pwn` #x.json' }, baseline: null, candidate: null }\n"
            + "  ),\n"
            + "  advVerifyCompare: buildBundleReplayCliHint(\n"
            + "    { artifacts: [{ name: '--evil.json', valid: true, schema: REPORT_SCHEMA_LIFECYCLE_COMPARISON, parsed: null }], lineage: { single_source_artifact_count: 0, compare_artifact_count: 1 } },\n"
            + "    [],\n"
            + "    { primary: null, baseline: { name: 'a;b (1).json' }, candidate: { name: 'c|d\\n$(x).json' } }\n"
            + "  ),\n"
            + "  advVerifyExport: buildBundleReplayCliHint(\n"
            + "    { artifacts: [{ name: 'exp.json', valid: true, schema: REPORT_SCHEMA_BUNDLE_EXPORT, parsed: {\n"
            + "      bundle: { files: [{ role: 'report', name: '$(whoami).json' }, { role: 'report', name: '--out.json' }] },\n"
            + "      inputs: { handoffs: { copied_as: 'my handoffs (1).json' }, baseline: { copied_as: 'a;id #.json' } }\n"
            + "    } }], lineage: { single_source_artifact_count: 1, compare_artifact_count: 1 } },\n"
            + "    [], {}\n"
            + "  ),\n"
            + "  advSeriesDash: buildBundleReplayCliHint(\n"
            + "    { artifacts: [{ name: 'ser.json', valid: true, schema: REPORT_SCHEMA_BUNDLE_SERIES, parsed: { bundles: [{ label: '-s0' }, { label: '-s1' }] } }], lineage: {} },\n"
            + "    [], {}\n"
            + "  ),\n"
            + "  advDiff: buildBundleReplayCliHint(\n"
            + "    { artifacts: [{ name: '$(x).json', valid: true, schema: REPORT_SCHEMA_BUNDLE_DIFF, parsed: null }], lineage: {} },\n"
            + "    [], {}\n"
            + "  ),\n"
            + "};\n"
            + "process.stdout.write(JSON.stringify({\n"
            + "  sanResults, surrOk, surrGot,\n"
            + "  rcptText, rcptHints, rcptRedropValid: rcptRedrop.valid, rcptRedropErrors: rcptRedrop.errors,\n"
            + "  validSelLabel: validSel ? validSel.label : null, validSelFilename: validSel ? validSel.filename : null,\n"
            + "  bundleHintWithH, previews, failClosed, replayCmds,\n"
            + "}));\n"
        )
        proc = _node_harness.run_node_script(js_harness, stdin_text=json.dumps(node_payload))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)

        for item in out["sanResults"]:
            with self.subTest(sanitize_raw=item["raw"]):
                self.assertTrue(item["ok"], item)
        self.assertTrue(out["surrOk"], out["surrGot"])

        self.assertTrue(out["rcptRedropValid"], out["rcptRedropErrors"])
        self.assertEqual(out["validSelLabel"], "Download Selected JSON")
        self.assertEqual(out["validSelFilename"], "local-inspector-receipt.json")
        for fc_name, fc_val in out["failClosed"].items():
            with self.subTest(fail_closed=fc_name):
                self.assertIsNone(fc_val)

        # Verify every emitted explorer_report_verify.py CLI hint parses cleanly under argparse.
        erv_parser = erv.build_parser()
        for hint_label, cmd in (
            ("receipt_with_handoffs", out["rcptHints"]["withHandoffs"]),
            ("receipt_standalone", out["rcptHints"]["standalone"]),
            ("bundle_with_handoffs", out["bundleHintWithH"]),
            ("preview_export", out["previews"]["export"]["hint"]),
            ("preview_diff", out["previews"]["diff"]["hint"]),
            ("preview_series", out["previews"]["series"]["hint"]),
        ):
            with self.subTest(cli_hint=hint_label):
                toks = shlex.split(cmd)
                self.assertEqual(toks[:4], ["python3", "-B", "explorer_report_verify.py", "verify"])
                parsed_args = erv_parser.parse_args(toks[3:])
                self.assertEqual(parsed_args.command, "verify")
                self.assertTrue(parsed_args.json)

        # I-R1-1: Verify every adversarial replay command has zero shell metacharacters and parses cleanly.
        shell_meta_chars = set("$`;|&'\"#()\n\r\t")
        replay_parsers = {
            "advVerifySingle": ("artifact_bundle_verify.py", abv.build_parser(), "verify"),
            "advVerifyCompare": ("artifact_bundle_verify.py", abv.build_parser(), "verify"),
            "advVerifyExport": ("artifact_bundle_verify.py", abv.build_parser(), "verify"),
            "advSeriesDash": ("artifact_bundle_series.py", abs_mod.build_parser(), "analyze"),
            "advDiff": ("artifact_bundle_diff.py", abd.build_parser(), "diff"),
        }
        for rc_name, (exp_script, parser_obj, exp_sub) in replay_parsers.items():
            with self.subTest(adv_replay_cmd=rc_name):
                cmd = out["replayCmds"][rc_name]
                self.assertFalse(any(ch in shell_meta_chars for ch in cmd), cmd)
                toks = shlex.split(cmd)
                self.assertEqual(toks[:3], ["python3", "-B", exp_script])
                parsed = parser_obj.parse_args(toks[3:])
                self.assertEqual(parsed.command, exp_sub)
                self.assertTrue(parsed.replay)
                if rc_name == "advSeriesDash":
                    self.assertIn("--bundle=-s0=<dir-0>", cmd)
                    self.assertIn("--bundle=-s1=<dir-1>", cmd)
                    self.assertEqual(parsed.bundle, ["-s0=<dir-0>", "-s1=<dir-1>"])
                elif rc_name == "advVerifySingle":
                    for a_tok in parsed.artifacts:
                        self.assertFalse(a_tok.startswith("-"), a_tok)
                        self.assertTrue(a_tok.endswith(".json"), a_tok)

        # Full Browser-to-CLI round-trip: downloaded receipt + all 3 synthetic previews verify cleanly
        # under explorer_report_verify.py verify --json!
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            rcpt_file = tmp / "local-inspector-receipt.json"
            rcpt_file.write_bytes(out["rcptText"].encode("utf-8"))

            for label, argv in (
                (
                    "receipt-with-handoffs",
                    ["verify", str(rcpt_file), "--handoffs", str(handoffs_path), "--json"],
                ),
                ("receipt-standalone", ["verify", str(rcpt_file), "--json"]),
            ):
                with self.subTest(cli_roundtrip=label):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = erv.main(argv)
                    self.assertEqual(rc, 0, buf.getvalue())
                    rep = json.loads(buf.getvalue())
                    self.assertIs(rep["valid"], True, rep["errors"])
                    self.assertEqual(rep["errors"], [])
                    self.assertEqual(rep["summary"]["deep_analytical_verified_count"], 1)

            for kind in ("export", "diff", "series"):
                with self.subTest(preview_roundtrip=kind):
                    pinfo = out["previews"][kind]
                    self.assertEqual(pinfo["filename"], f"synthetic-preview-{kind}.json")
                    self.assertEqual(pinfo["label"], "Download Preview JSON")
                    self.assertTrue(pinfo["redropValid"], pinfo["redropErrors"])
                    pfile = tmp / pinfo["filename"]
                    pfile.write_bytes(pinfo["jsonText"].encode("utf-8"))
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = erv.main(["verify", str(pfile), "--json"])
                    self.assertEqual(rc, 0, buf.getvalue())
                    rep = json.loads(buf.getvalue())
                    self.assertIs(rep["valid"], True, rep["errors"])
                    self.assertEqual(rep["errors"], [])
                    self.assertEqual(rep["summary"]["meta_artifact_count"], 1)

    def test_explorer_pack_unpack_python_invariants_and_guards(self):
        import copy

        raw = be.collect_explorer_payload(ROOT, packed=False)
        self.assertEqual(raw, be.collect_explorer_payload())
        raw_snapshot = copy.deepcopy(raw)
        packed = be.pack_explorer_payload(raw)
        # Purity: pack_explorer_payload must not mutate its input.
        self.assertEqual(raw, raw_snapshot)
        # Determinism & idempotence.
        self.assertEqual(packed, be.collect_explorer_payload(ROOT, packed=True))
        self.assertEqual(be.pack_explorer_payload(packed), packed)

        # Verify embedded JSON in committed docs/index.html matches packed payload exactly
        # and reclaims >= 100 KB losslessly under the <= 495,000 B HTML budget (< 500,000 B cap).
        html = INDEX_HTML.read_text(encoding="utf-8")
        html_byte_len = len(html.encode("utf-8"))
        self.assertLess(html_byte_len, be.TARGET_HTML_BYTES)
        self.assertLessEqual(html_byte_len, 495_000)
        self.assertIn("function unpackExplorerData(", html)
        self.assertIn("unpackExplorerData(JSON.parse(", html)
        embedded = _extract_embedded_json(html)
        self.assertEqual(embedded, packed)

        raw_json_bytes = json.dumps(raw, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        packed_json_bytes = json.dumps(packed, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        self.assertGreaterEqual(len(raw_json_bytes) - len(packed_json_bytes), 100_000)

        # Verify all 10 extended uniform tables/dicts are actually packed in `packed`.
        self.assertIn("policy_comparison_columns", packed["review_triage"])
        self.assertIn("summary_columns", packed["review_triage"])
        self.assertIn("invariants_columns", packed["review_triage"])
        self.assertIn("scenario_summary_columns", packed["queue_lifecycle"])
        for case in packed["review_triage"]["cases"]:
            self.assertIsInstance(case["policy_comparison"], dict)
            for pol_row in case["policy_comparison"].values():
                self.assertIsInstance(pol_row, list)
                self.assertEqual(len(pol_row), len(packed["review_triage"]["policy_comparison_columns"]))
            for val in case["by_policy"].values():
                if isinstance(val, dict):
                    self.assertIsInstance(val["summary"], list)
                    self.assertEqual(len(val["summary"]), len(packed["review_triage"]["summary_columns"]))
                    self.assertIsInstance(val["invariants"], list)
                    self.assertEqual(len(val["invariants"]), len(packed["review_triage"]["invariants_columns"]))
        for fx in packed["queue_lifecycle"]["fixtures"]:
            for sc in fx["scenarios"]:
                self.assertIsInstance(sc["summary"], list)
                self.assertEqual(len(sc["summary"]), len(packed["queue_lifecycle"]["scenario_summary_columns"]))
        for packed_tbl in (
            packed["preflight_ledger"]["receipts"],
            packed["preflight_ledger"]["provenance"]["files"],
            packed["settlement_ledger"]["generations"],
            packed["review_triage"]["differential_example"]["job_rows"],
            packed["domain_rollup_v2"]["receipts"],
            packed["leo_16orbit"]["legacy_aliasing_collisions"],
        ):
            self.assertIsInstance(packed_tbl, dict)
            self.assertEqual(set(packed_tbl.keys()), {"cols", "rows"})
            self.assertGreater(len(packed_tbl["rows"]), 0)

        # Verify review_triage keeps audit_queue_order as full object and aliases 12 identical copies.
        alias_count = 0
        for case in packed["review_triage"]["cases"]:
            bp = case["by_policy"]
            self.assertIsInstance(bp["audit_queue_order"], dict)
            for pol, val in bp.items():
                if isinstance(val, str):
                    alias_count += 1
                    self.assertIn(val, bp)
                    self.assertIsInstance(bp[val], dict)
        self.assertEqual(alias_count, 12)

        # Pure-Python unpack_explorer_payload parity, idempotence, purity, and mutation isolation.
        packed_snapshot = copy.deepcopy(packed)
        unpacked = be.unpack_explorer_payload(packed)
        self.assertEqual(unpacked, raw)
        self.assertEqual(packed, packed_snapshot)
        self.assertEqual(be.unpack_explorer_payload(embedded), raw)
        self.assertEqual(be.unpack_explorer_payload(raw), raw)
        self.assertEqual(be.unpack_explorer_payload(unpacked), raw)

        isolated_checks = 0
        for ci, case in enumerate(packed["review_triage"]["cases"]):
            p_bp = case["by_policy"]
            u_bp = unpacked["review_triage"]["cases"][ci]["by_policy"]
            for pol, val in p_bp.items():
                if not isinstance(val, str):
                    continue
                canon = val
                self.assertIsNot(u_bp[pol], u_bp[canon])
                self.assertIsNot(u_bp[pol]["summary"], u_bp[canon]["summary"])
                self.assertIsNot(u_bp[pol]["invariants"], u_bp[canon]["invariants"])
                self.assertIsNot(u_bp[pol]["triage_schedule"], u_bp[canon]["triage_schedule"])
                self.assertIsNot(u_bp[pol]["shift_reports"], u_bp[canon]["shift_reports"])
                orig_min = u_bp[canon]["summary"]["total_triage_minutes"]
                u_bp[pol]["summary"]["total_triage_minutes"] = -999
                self.assertEqual(u_bp[canon]["summary"]["total_triage_minutes"], orig_min)
                if u_bp[pol]["triage_schedule"]:
                    orig_job = u_bp[canon]["triage_schedule"][0]["job_id"]
                    u_bp[pol]["triage_schedule"][0]["job_id"] = "MUTATED"
                    self.assertEqual(u_bp[canon]["triage_schedule"][0]["job_id"], orig_job)
                if u_bp[pol]["shift_reports"]:
                    orig_lbl = u_bp[canon]["shift_reports"][0]["label"]
                    u_bp[pol]["shift_reports"][0]["label"] = "MUTATED"
                    self.assertEqual(u_bp[canon]["shift_reports"][0]["label"], orig_lbl)
                isolated_checks += 1
        self.assertEqual(isolated_checks, 12)

        # Shared-dict/list aliasing isolation in pack_explorer_payload & unpack_explorer_payload.
        shared_row = {"k": 1}
        shared_list = [shared_row]
        shared_pol = {
            "summary": {"total": 10},
            "triage_schedule": [{"job_id": "j1"}],
            "shift_reports": [{"label": "s1"}],
        }
        aliased_input = {
            "review_triage": {
                "policies": ["audit_queue_order", "p_alias"],
                "cases": [{"by_policy": {"audit_queue_order": shared_pol, "p_alias": shared_pol}}],
            },
            "sensitivity": {
                "leo_eclipse_matrix": shared_list,
                "continuous_outage_matrix": shared_list,
            },
        }
        packed_aliased = be.pack_explorer_payload(aliased_input)
        unpacked_aliased = be.unpack_explorer_payload(packed_aliased)
        shared_row["k"] = 999
        shared_pol["summary"]["total"] = -1
        shared_pol["triage_schedule"][0]["job_id"] = "DIRTY"
        self.assertEqual(packed_aliased["sensitivity"]["leo_eclipse_matrix"]["rows"], [[1]])
        self.assertEqual(packed_aliased["sensitivity"]["continuous_outage_matrix"]["rows"], [[1]])
        self.assertEqual(packed_aliased["review_triage"]["summary_columns"], ["total"])
        self.assertEqual(
            packed_aliased["review_triage"]["cases"][0]["by_policy"]["audit_queue_order"]["summary"],
            [10],
        )
        u_case_bp = unpacked_aliased["review_triage"]["cases"][0]["by_policy"]
        self.assertIsNot(u_case_bp["audit_queue_order"], u_case_bp["p_alias"])
        self.assertIsNot(u_case_bp["audit_queue_order"]["summary"], u_case_bp["p_alias"]["summary"])
        u_case_bp["p_alias"]["summary"]["total"] = 777
        self.assertEqual(u_case_bp["audit_queue_order"]["summary"]["total"], 10)
        self.assertIsNot(
            unpacked_aliased["sensitivity"]["leo_eclipse_matrix"],
            unpacked_aliased["sensitivity"]["continuous_outage_matrix"],
        )
        self.assertIsNot(
            unpacked_aliased["sensitivity"]["leo_eclipse_matrix"][0],
            unpacked_aliased["sensitivity"]["continuous_outage_matrix"][0],
        )

        # Cyclic-dict & cyclic-list rejection in both pack and unpack.
        cyc_dict: dict = {}
        cyc_dict["self"] = cyc_dict
        cyc_list: list = []
        cyc_list.append(cyc_list)
        for cyc_payload in (cyc_dict, {"nested": cyc_list}):
            with self.subTest(cyclic=type(cyc_payload).__name__):
                with self.assertRaises(ValueError):
                    be.pack_explorer_payload(cyc_payload)
                with self.assertRaises(ValueError):
                    be.unpack_explorer_payload(cyc_payload)

        # Symlinked repo_root, symlinked parent, missing/non-dir, and NUL-byte rejection via cli_hygiene.resolve_repo_root.
        with self.assertRaises(ValueError):
            be.collect_explorer_payload(ROOT.parent, packed=False)
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            sym_root = td_path / "sym-repo"
            os.symlink(ROOT, sym_root)
            not_dir = td_path / "file.txt"
            not_dir.write_text("x", encoding="utf-8")
            for bad_root in (
                sym_root,
                f"{sym_root}/",
                td_path / "missing-repo",
                not_dir,
                f"{ROOT}\x00",
            ):
                with self.subTest(bad_root=str(bad_root)):
                    with self.assertRaises(ValueError):
                        be.collect_explorer_payload(bad_root, packed=False)

        # Python fail-closed packing guards.
        for bad_payload in (
            "not-a-dict",
            {"__proto__": {"x": 1}},
            {"nested": [{"constructor": 1}]},
            {"nested_tuple": ({"__proto__": 1},)},
            {"x": float("nan")},
            {"x": float("inf")},
            {1: "x"},
            {"x": {1, 2}},
            {"sensitivity": {"leo_eclipse_matrix": [{"a": 1}, {"b": 2}]}},
            {"sensitivity": {"leo_eclipse_matrix": {"cols": ["a"], "rows": [[1, 2]]}}},
            {"review_triage": {"triage_schedule_columns": ["a"]}},
            {"review_triage": {"summary_columns": ["a"]}},
            {"review_triage": {"cases": [{"by_policy": {"a": {}}}]}},
            {"review_triage": {"cases": [{"by_policy": {"a": {"triage_schedule": []}}}]}},
            {
                "review_triage": {
                    "triage_schedule_columns": [],
                    "shift_report_columns": [],
                    "cases": [{"by_policy": {"a": "b", "b": "a"}}],
                }
            },
            {"queue_lifecycle": {"job_lifecycle_columns": ["a"]}},
            {"queue_lifecycle": {"scenario_summary_columns": ["a"]}},
            {"preflight_ledger": {"provenance": {"files": {"cols": ["a"], "rows": [[1, 2]]}}}},
            {"review_triage": {"differential_example": {"job_rows": [{"a": 1}, {"b": 2}]}}},
            # Heterogeneous keys across all 4 uniform-object packs.
            {"review_triage": {"cases": [{"policy_comparison": {"p1": {"a": 1}, "p2": {"b": 2}}, "by_policy": {"p1": {"triage_schedule": [], "shift_reports": []}}}]}},
            {"review_triage": {"cases": [{"by_policy": {"p1": {"triage_schedule": [], "shift_reports": [], "summary": {"a": 1}}, "p2": {"triage_schedule": [], "shift_reports": [], "summary": {"b": 2}}}}]}},
            {"review_triage": {"cases": [{"by_policy": {"p1": {"triage_schedule": [], "shift_reports": [], "invariants": {"a": True}}, "p2": {"triage_schedule": [], "shift_reports": [], "invariants": {"b": True}}}}]}},
            {"queue_lifecycle": {"fixtures": [{"scenarios": [{"job_lifecycles": [], "depth_steps": [], "summary": {"a": 1}}, {"job_lifecycles": [], "depth_steps": [], "summary": {"b": 2}}], "sweeps": {}}]}},
            # Inconsistent presence across cases/policies/scenarios for all 4 uniform-object packs.
            {"review_triage": {"cases": [{"policy_comparison": {"p1": {"a": 1}}, "by_policy": {"p1": {"triage_schedule": [], "shift_reports": []}}}, {"by_policy": {"p1": {"triage_schedule": [], "shift_reports": []}}}]}},
            {"review_triage": {"cases": [{"by_policy": {"p1": {"triage_schedule": [], "shift_reports": [], "summary": {"a": 1}}, "p2": {"triage_schedule": [], "shift_reports": []}}}]}},
            {"review_triage": {"cases": [{"by_policy": {"p1": {"triage_schedule": [], "shift_reports": [], "invariants": {"a": True}}, "p2": {"triage_schedule": [], "shift_reports": []}}}]}},
            {"queue_lifecycle": {"fixtures": [{"scenarios": [{"job_lifecycles": [], "depth_steps": [], "summary": {"a": 1}}, {"job_lifecycles": [], "depth_steps": []}], "sweeps": {}}]}},
            # Wrong-length already-packed rows across all 4 uniform-object packs.
            {"review_triage": {"triage_schedule_columns": [], "shift_report_columns": [], "policy_comparison_columns": ["a", "b"], "cases": [{"policy_comparison": {"p1": [1]}, "by_policy": {}}]}},
            {"review_triage": {"triage_schedule_columns": [], "shift_report_columns": [], "summary_columns": ["a", "b"], "cases": [{"by_policy": {"p1": {"triage_schedule": [], "shift_reports": [], "summary": [1]}}}]}},
            {"review_triage": {"triage_schedule_columns": [], "shift_report_columns": [], "invariants_columns": ["a", "b"], "cases": [{"by_policy": {"p1": {"triage_schedule": [], "shift_reports": [], "invariants": [True]}}}]}},
            {"queue_lifecycle": {"job_lifecycle_columns": [], "depth_step_columns": [], "sweep_row_columns": [], "scenario_summary_columns": ["a", "b"], "fixtures": [{"scenarios": [{"job_lifecycles": [], "depth_steps": [], "summary": [1]}], "sweeps": {}}]}},
            # Malformed/cyclic alias-only review_triage (no *_columns) must still fail closed.
            {"review_triage": {"cases": [{"by_policy": {"a": "b", "b": "a"}}]}},
            {"review_triage": {"cases": [{"by_policy": {"a": "missing_policy"}}]}},
        ):
            with self.subTest(bad_pack=repr(bad_payload)[:60]):
                with self.assertRaises(ValueError):
                    be.pack_explorer_payload(bad_payload)  # type: ignore[arg-type]

        # Canonical legacy-pack idempotence: strip new optional *_columns metadata & expand only
        # those 4 fields back to dicts while keeping legacy packed tables/aliases intact; re-packing
        # MUST produce the exact canonical packed payload.
        legacy_packed = copy.deepcopy(packed)
        rt_leg = legacy_packed["review_triage"]
        pc_cols_leg = rt_leg.pop("policy_comparison_columns")
        sum_cols_leg = rt_leg.pop("summary_columns")
        inv_cols_leg = rt_leg.pop("invariants_columns")
        for case_leg in rt_leg["cases"]:
            case_leg["policy_comparison"] = {
                pol: dict(zip(pc_cols_leg, row))
                for pol, row in case_leg["policy_comparison"].items()
            }
            for entry_leg in case_leg["by_policy"].values():
                if isinstance(entry_leg, dict):
                    entry_leg["summary"] = dict(zip(sum_cols_leg, entry_leg["summary"]))
                    entry_leg["invariants"] = dict(zip(inv_cols_leg, entry_leg["invariants"]))
        ql_leg = legacy_packed["queue_lifecycle"]
        ql_sum_cols_leg = ql_leg.pop("scenario_summary_columns")
        for fx_leg in ql_leg["fixtures"]:
            for sc_leg in fx_leg["scenarios"]:
                sc_leg["summary"] = dict(zip(ql_sum_cols_leg, sc_leg["summary"]))
        self.assertEqual(be.unpack_explorer_payload(legacy_packed), raw)
        self.assertEqual(be.pack_explorer_payload(legacy_packed), packed)
        self.assertEqual(
            be.pack_explorer_payload(legacy_packed),
            be.pack_explorer_payload(be.unpack_explorer_payload(legacy_packed)),
        )

        # Unconditional canonical idempotence: pack_explorer_payload(x) == pack(unpack(x))
        # on unsorted columns, chained by_policy aliases, and empty-slice packed metadata.
        for canon_label, non_canon in (
            (
                "unsorted-col-table",
                {"sensitivity": {"leo_eclipse_matrix": {"cols": ["z", "a"], "rows": [[2, 1]]}}},
            ),
            (
                "empty-col-table-metadata",
                {"sensitivity": {"leo_eclipse_matrix": {"cols": ["z", "a"], "rows": []}}},
            ),
            (
                "unsorted-rt-and-chained-aliases",
                {
                    "review_triage": {
                        "triage_schedule_columns": ["z", "a"],
                        "shift_report_columns": ["s2", "s1"],
                        "policy_comparison_columns": ["k2", "k1"],
                        "summary_columns": ["m2", "m1"],
                        "cases": [
                            {
                                "policy_comparison": {"p1": [2, 1], "p2": [2, 1]},
                                "by_policy": {
                                    "p2": "p1",
                                    "p3": "p2",
                                    "p1": {
                                        "triage_schedule": [[20, 10]],
                                        "shift_reports": [[4, 3]],
                                        "summary": [9, 8],
                                    },
                                },
                            }
                        ],
                    }
                },
            ),
            (
                "alias-only-rt-without-columns",
                {
                    "review_triage": {
                        "cases": [
                            {
                                "by_policy": {
                                    "audit_queue_order": {
                                        "triage_schedule": [{"a": 1}],
                                        "shift_reports": [{"b": 2}],
                                    },
                                    "irreversible_first": "audit_queue_order",
                                }
                            }
                        ]
                    }
                },
            ),
            (
                "empty-slice-rt-metadata",
                {
                    "review_triage": {
                        "triage_schedule_columns": ["x"],
                        "shift_report_columns": ["y"],
                        "cases": [
                            {
                                "by_policy": {
                                    "audit_queue_order": {
                                        "triage_schedule": [],
                                        "shift_reports": [],
                                    }
                                }
                            }
                        ],
                    }
                },
            ),
            (
                "unsorted-and-empty-slice-ql",
                {
                    "queue_lifecycle": {
                        "job_lifecycle_columns": ["z", "a"],
                        "depth_step_columns": ["stale_col"],
                        "sweep_row_columns": ["w2", "w1"],
                        "scenario_summary_columns": ["c2", "c1"],
                        "fixtures": [
                            {
                                "scenarios": [
                                    {
                                        "job_lifecycles": [[2, 1]],
                                        "depth_steps": [],
                                        "summary": [5, 4],
                                    }
                                ],
                                "sweeps": {"s": {"rows": [[9, 8]]}},
                            }
                        ],
                    }
                },
            ),
        ):
            with self.subTest(canonical_idempotence=canon_label):
                self.assertEqual(
                    be.pack_explorer_payload(non_canon),
                    be.pack_explorer_payload(be.unpack_explorer_payload(non_canon)),
                )

        # Python fail-closed unpack_explorer_payload guards mirroring JS unpackExplorerData.
        bad_unpack_cases = (
            ("none-root", None),
            ("list-root", []),
            ("proto-key", {"__proto__": {"polluted": 1}}),
            ("ctor-key", {"constructor": {"x": 1}}),
            ("prototype-key", {"prototype": {"x": 1}}),
            ("nan-float", {"x": float("nan")}),
            ("inf-float", {"x": float("inf")}),
            ("non-str-key", {1: "x"}),
            ("set-val", {"x": {1, 2}}),
            ("proto-col", {"sensitivity": {"leo_eclipse_matrix": {"cols": ["__proto__"], "rows": [[1]]}}}),
            ("ctor-col", {"sensitivity": {"leo_eclipse_matrix": {"cols": ["constructor"], "rows": [[1]]}}}),
            ("dup-col", {"sensitivity": {"leo_eclipse_matrix": {"cols": ["a", "a"], "rows": [[1, 2]]}}}),
            ("row-len-mismatch", {"sensitivity": {"leo_eclipse_matrix": {"cols": ["a", "b"], "rows": [[1]]}}}),
            ("extra-tbl-key", {"storm_72h": {"checkpoints": {"cols": ["a"], "rows": [[1]], "extra": 1}}}),
            ("rt-incomplete-cols", {"review_triage": {"triage_schedule_columns": ["a"], "cases": []}}),
            ("rt-sum-without-base-cols", {"review_triage": {"summary_columns": ["a"], "cases": []}}),
            ("rt-pc-row-mismatch", {"review_triage": {"triage_schedule_columns": [], "shift_report_columns": [], "policy_comparison_columns": ["a", "b"], "cases": [{"policy_comparison": {"p": [1]}, "by_policy": {}}]}}),
            ("rt-sum-missing", {"review_triage": {"triage_schedule_columns": [], "shift_report_columns": [], "summary_columns": ["a"], "cases": [{"by_policy": {"p": {"triage_schedule": [], "shift_reports": []}}}]}}),
            ("rt-inv-row-mismatch", {"review_triage": {"triage_schedule_columns": [], "shift_report_columns": [], "invariants_columns": ["a", "b"], "cases": [{"by_policy": {"p": {"triage_schedule": [], "shift_reports": [], "invariants": [1]}}}]}}),
            ("ql-incomplete-cols", {"queue_lifecycle": {"job_lifecycle_columns": ["a"], "fixtures": []}}),
            ("ql-sum-without-base-cols", {"queue_lifecycle": {"scenario_summary_columns": ["a"], "fixtures": []}}),
            ("ql-sum-row-mismatch", {"queue_lifecycle": {"job_lifecycle_columns": ["a"], "depth_step_columns": ["x"], "sweep_row_columns": ["y"], "scenario_summary_columns": ["s1", "s2"], "fixtures": [{"scenarios": [{"job_lifecycles": [], "depth_steps": [], "summary": [1]}], "sweeps": {}}]}}),
            ("dot-path-row-mismatch", {"preflight_ledger": {"provenance": {"files": {"cols": ["a", "b"], "rows": [[1]]}}}}),
            ("dot-path-diff-mismatch", {"review_triage": {"differential_example": {"job_rows": {"cols": ["a"], "rows": [[1, 2]]}}}}),
            ("missing-alias", {"review_triage": {"cases": [{"by_policy": {"a": "nope"}}]}}),
            ("ctor-alias", {"review_triage": {"cases": [{"by_policy": {"a": "constructor"}}]}}),
            ("self-cycle", {"review_triage": {"cases": [{"by_policy": {"a": "a"}}]}}),
            ("two-cycle", {"review_triage": {"cases": [{"by_policy": {"a": "b", "b": "a"}}]}}),
            ("lasso-cycle", {"review_triage": {"cases": [{"by_policy": {"a": "b", "b": "c", "c": "b"}}]}}),
            ("ql-row-mismatch", {"queue_lifecycle": {"job_lifecycle_columns": ["a", "b"], "depth_step_columns": ["x"], "sweep_row_columns": ["y"], "fixtures": [{"scenarios": [{"job_lifecycles": [[1]], "depth_steps": []}], "sweeps": {}}]}}),
            ("ql-missing-rows-prop", {"queue_lifecycle": {"job_lifecycle_columns": ["a"], "depth_step_columns": ["x"], "sweep_row_columns": ["y"], "fixtures": [{"scenarios": [], "sweeps": {"s": {}}}]}}),
            ("ql-missing-jl-prop", {"queue_lifecycle": {"job_lifecycle_columns": ["a"], "depth_step_columns": ["x"], "sweep_row_columns": ["y"], "fixtures": [{"scenarios": [{"depth_steps": []}], "sweeps": {}}]}}),
        )
        for label, bad_unpack in bad_unpack_cases:
            with self.subTest(bad_unpack=label):
                with self.assertRaises(ValueError):
                    be.unpack_explorer_payload(bad_unpack)  # type: ignore[arg-type]

        ql_no_fx = be.unpack_explorer_payload(
            {
                "queue_lifecycle": {
                    "job_lifecycle_columns": ["a"],
                    "depth_step_columns": ["x"],
                    "sweep_row_columns": ["y"],
                }
            }
        )
        self.assertEqual(ql_no_fx, {"queue_lifecycle": {}})

        # M-1: non-string elements in review_triage.policies are safely skipped without TypeError.
        packed_non_str_pol = be.pack_explorer_payload(
            {
                "review_triage": {
                    "policies": [["unhashable"], "audit_queue_order"],
                    "cases": [
                        {
                            "by_policy": {
                                "audit_queue_order": {
                                    "triage_schedule": [],
                                    "shift_reports": [],
                                }
                            }
                        }
                    ],
                }
            }
        )
        self.assertIn("audit_queue_order", packed_non_str_pol["review_triage"]["cases"][0]["by_policy"])

    @unittest.skipUnless(shutil.which("node"), "node not available for lossless DATA packing parity")
    def test_explorer_lossless_data_packing_deep_strict_equal_and_isolation(self):
        raw = be.collect_explorer_payload(ROOT, packed=False)
        packed = be.pack_explorer_payload(raw)
        html = INDEX_HTML.read_text(encoding="utf-8")
        embedded = _extract_embedded_json(html)

        # Node proof: assert.deepStrictEqual(unpackExplorerData(packed), raw) + deep-clone isolation
        # + adversarial negative cases (prototype pollution, mismatched rows, cyclic/missing aliases).
        engine_js = _extract_audit_engine_js(html)
        js_harness = (
            "const assert = require('assert');\n"
            + engine_js
            + "\nconst inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const packedBefore = JSON.parse(JSON.stringify(inp.packed));\n"
            + "const unpacked = unpackExplorerData(inp.packed);\n"
            + "assert.deepStrictEqual(unpacked, inp.raw);\n"
            + "assert.deepStrictEqual(inp.packed, packedBefore);\n"
            + "const unpackedEmb = unpackExplorerData(inp.embedded);\n"
            + "assert.deepStrictEqual(unpackedEmb, inp.raw);\n"
            + "const unpackedAlready = unpackExplorerData(inp.raw);\n"
            + "assert.deepStrictEqual(unpackedAlready, inp.raw);\n"
            + "\n"
            + "// Deep-clone mutation isolation on every aliased policy in review_triage.\n"
            + "let isolatedChecks = 0;\n"
            + "for (let ci = 0; ci < inp.packed.review_triage.cases.length; ci++) {\n"
            + "  const pBp = inp.packed.review_triage.cases[ci].by_policy;\n"
            + "  const uBp = unpacked.review_triage.cases[ci].by_policy;\n"
            + "  for (const pol of Object.keys(pBp)) {\n"
            + "    if (typeof pBp[pol] !== 'string') continue;\n"
            + "    const canon = pBp[pol];\n"
            + "    assert.notStrictEqual(uBp[pol], uBp[canon]);\n"
            + "    assert.notStrictEqual(uBp[pol].summary, uBp[canon].summary);\n"
            + "    assert.notStrictEqual(uBp[pol].invariants, uBp[canon].invariants);\n"
            + "    assert.notStrictEqual(uBp[pol].triage_schedule, uBp[canon].triage_schedule);\n"
            + "    assert.notStrictEqual(uBp[pol].shift_reports, uBp[canon].shift_reports);\n"
            + "    const origMin = uBp[canon].summary.total_triage_minutes;\n"
            + "    uBp[pol].summary.total_triage_minutes = -999;\n"
            + "    assert.strictEqual(uBp[canon].summary.total_triage_minutes, origMin);\n"
            + "    if (uBp[pol].triage_schedule.length) {\n"
            + "      const origJob = uBp[canon].triage_schedule[0].job_id;\n"
            + "      uBp[pol].triage_schedule[0].job_id = 'MUTATED';\n"
            + "      assert.strictEqual(uBp[canon].triage_schedule[0].job_id, origJob);\n"
            + "    }\n"
            + "    if (uBp[pol].shift_reports.length) {\n"
            + "      const origLbl = uBp[canon].shift_reports[0].label;\n"
            + "      uBp[pol].shift_reports[0].label = 'MUTATED';\n"
            + "      assert.strictEqual(uBp[canon].shift_reports[0].label, origLbl);\n"
            + "    }\n"
            + "    isolatedChecks += 1;\n"
            + "  }\n"
            + "}\n"
            + "assert.strictEqual(isolatedChecks, 12);\n"
            + "\n"
            + "// Negative fail-closed tests.\n"
            + "const badCases = [\n"
            + "  ['null-root', null],\n"
            + "  ['array-root', []],\n"
            + "  ['proto-key', JSON.parse('{\"__proto__\":{\"polluted\":1}}')],\n"
            + "  ['ctor-key', { constructor: { x: 1 } }],\n"
            + "  ['prototype-key', { prototype: { x: 1 } }],\n"
            + "  ['proto-col', { sensitivity: { leo_eclipse_matrix: { cols: ['__proto__'], rows: [[{ polluted: 1 }]] } } }],\n"
            + "  ['ctor-col', { sensitivity: { leo_eclipse_matrix: { cols: ['constructor'], rows: [[1]] } } }],\n"
            + "  ['dup-col', { sensitivity: { leo_eclipse_matrix: { cols: ['a', 'a'], rows: [[1, 2]] } } }],\n"
            + "  ['row-len-mismatch', { sensitivity: { leo_eclipse_matrix: { cols: ['a', 'b'], rows: [[1]] } } }],\n"
            + "  ['extra-tbl-key', { storm_72h: { checkpoints: { cols: ['a'], rows: [[1]], extra: 1 } } }],\n"
            + "  ['rt-incomplete-cols', { review_triage: { triage_schedule_columns: ['a'], cases: [] } }],\n"
            + "  ['rt-sum-without-base-cols', { review_triage: { summary_columns: ['a'], cases: [] } }],\n"
            + "  ['rt-pc-row-mismatch', { review_triage: { triage_schedule_columns: [], shift_report_columns: [], policy_comparison_columns: ['a', 'b'], cases: [{ policy_comparison: { p: [1] }, by_policy: {} }] } }],\n"
            + "  ['rt-sum-missing', { review_triage: { triage_schedule_columns: [], shift_report_columns: [], summary_columns: ['a'], cases: [{ by_policy: { p: { triage_schedule: [], shift_reports: [] } } }] } }],\n"
            + "  ['rt-inv-row-mismatch', { review_triage: { triage_schedule_columns: [], shift_report_columns: [], invariants_columns: ['a', 'b'], cases: [{ by_policy: { p: { triage_schedule: [], shift_reports: [], invariants: [1] } } }] } }],\n"
            + "  ['ql-incomplete-cols', { queue_lifecycle: { job_lifecycle_columns: ['a'], fixtures: [] } }],\n"
            + "  ['ql-sum-without-base-cols', { queue_lifecycle: { scenario_summary_columns: ['a'], fixtures: [] } }],\n"
            + "  ['ql-sum-row-mismatch', { queue_lifecycle: { job_lifecycle_columns: ['a'], depth_step_columns: ['x'], sweep_row_columns: ['y'], scenario_summary_columns: ['s1', 's2'], fixtures: [{ scenarios: [{ job_lifecycles: [], depth_steps: [], summary: [1] }], sweeps: {} }] } }],\n"
            + "  ['dot-path-row-mismatch', { preflight_ledger: { provenance: { files: { cols: ['a', 'b'], rows: [[1]] } } } }],\n"
            + "  ['dot-path-diff-mismatch', { review_triage: { differential_example: { job_rows: { cols: ['a'], rows: [[1, 2]] } } } }],\n"
            + "  ['missing-alias', { review_triage: { cases: [{ by_policy: { a: 'nope' } }] } }],\n"
            + "  ['proto-chain-alias', { review_triage: { cases: [{ by_policy: { a: 'toString' } }] } }],\n"
            + "  ['ctor-alias', { review_triage: { cases: [{ by_policy: { a: 'constructor' } }] } }],\n"
            + "  ['self-cycle', { review_triage: { cases: [{ by_policy: { a: 'a' } }] } }],\n"
            + "  ['two-cycle', { review_triage: { cases: [{ by_policy: { a: 'b', b: 'a' } }] } }],\n"
            + "  ['lasso-cycle', { review_triage: { cases: [{ by_policy: { a: 'b', b: 'c', c: 'b' } }] } }],\n"
            + "  ['ql-row-mismatch', { queue_lifecycle: { job_lifecycle_columns: ['a', 'b'], depth_step_columns: ['x'], sweep_row_columns: ['y'], fixtures: [{ scenarios: [{ job_lifecycles: [[1]], depth_steps: [] }], sweeps: {} }] } }],\n"
            + "  ['ql-missing-rows-prop', { queue_lifecycle: { job_lifecycle_columns: ['a'], depth_step_columns: ['x'], sweep_row_columns: ['y'], fixtures: [{ scenarios: [], sweeps: { s: {} } }] } }],\n"
            + "  ['ql-missing-jl-prop', { queue_lifecycle: { job_lifecycle_columns: ['a'], depth_step_columns: ['x'], sweep_row_columns: ['y'], fixtures: [{ scenarios: [{ depth_steps: [] }], sweeps: {} }] } }],\n"
            + "];\n"
            + "for (const [label, payload] of badCases) {\n"
            + "  assert.throws(() => unpackExplorerData(payload), /explorer unpack:/, label);\n"
            + "}\n"
            + "// M-1 symmetry: queue_lifecycle with column metadata and omitted fixtures succeeds like review_triage.\n"
            + "const qlNoFx = unpackExplorerData({ queue_lifecycle: { job_lifecycle_columns: ['a'], depth_step_columns: ['x'], sweep_row_columns: ['y'] } });\n"
            + "assert.deepStrictEqual(qlNoFx, { queue_lifecycle: {} });\n"
            + "assert.strictEqual(({}).polluted, undefined);\n"
            + "process.stdout.write(JSON.stringify({ ok: true, isolatedChecks, badCount: badCases.length }));\n"
        )
        proc = _node_harness.run_node_script(
            js_harness,
            stdin_text=json.dumps({"raw": raw, "packed": packed, "embedded": embedded}),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)
        self.assertIs(res["ok"], True)
        self.assertEqual(res["isolatedChecks"], 12)
        self.assertEqual(res["badCount"], 29)

    @unittest.skipUnless(shutil.which("node"), "node not available for Wave 21 R2 minor regressions")
    def test_explorer_wave22_r2_minors_lineage_banner_and_series_replay_hints(self):
        import shlex

        html = INDEX_HTML.read_text(encoding="utf-8")
        ui_src = eri.REPORT_INSPECTOR_UI_JS

        # M-R2-1 behavioral check: execute real REPORT_INSPECTOR_UI_JS against a minimal DOM harness
        # on both valid and invalid diff/series artifacts (where primary_handoffs_sha256 is null and
        # checks.lineage_consistency === "pass"), verifying the banner suppresses "verified" copy on invalid artifacts.
        engine_js = _extract_audit_engine_js(html)
        raw = be.collect_explorer_payload(ROOT, packed=False)
        fx = next((f for f in raw["fixtures"] if f["id"] == "handoffs-deps"), raw["fixtures"][0])
        m_r2_1_script = (
            engine_js
            + "\nconst fx = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const DATA = { fixtures: [fx] };\n"
            + _inspector_ui_mock_dom_js()
            + ui_src
            + "\nconst enc = new TextEncoder();\n"
            + "const diffValid = buildSyntheticSamplePreview('diff', fx).payload;\n"
            + "const altSha1 = '1'.repeat(64), altSha2 = '2'.repeat(64);\n"
            + "diffValid.bundles.after.lineage.primary_handoffs_sha256 = altSha1;\n"
            + "diffValid.diff.handoffs_lineage_diff.primary.after_sha256 = altSha1;\n"
            + "diffValid.diff.handoffs_lineage_diff.primary.changed = true;\n"
            + "const diffInvalid = JSON.parse(JSON.stringify(diffValid));\n"
            + "diffInvalid.controls_flight = true;\n"
            + "const serValid = JSON.parse(JSON.stringify(buildSyntheticSamplePreview('series', fx).payload));\n"
            + "serValid.bundles[1].lineage.primary_handoffs_sha256 = altSha2;\n"
            + "serValid.series.steps[0].handoffs_lineage_diff.primary.after_sha256 = altSha2;\n"
            + "serValid.series.steps[0].handoffs_lineage_diff.primary.changed = true;\n"
            + "serValid.series.steps[1].handoffs_lineage_diff.primary.before_sha256 = altSha2;\n"
            + "serValid.series.steps[1].handoffs_lineage_diff.primary.changed = true;\n"
            + "serValid.series.campaign_drift.lineage_change_steps = [0, 1];\n"
            + "const serInvalid = JSON.parse(JSON.stringify(serValid));\n"
            + "serInvalid.controls_flight = true;\n"
            + "const expCheckedInvalid = JSON.parse(JSON.stringify(buildSyntheticSamplePreview('export', fx).payload));\n"
            + "expCheckedInvalid.controls_flight = true;\n"
            + "const results = {};\n"
            + "const evalBanner = (label, obj) => {\n"
            + "  const bytes = enc.encode(JSON.stringify(obj) + '\\n');\n"
            + "  const res = verifyReportBundle([{ name: label + '.json', bytes }], {});\n"
            + "  const ta = document.getElementById('inspector-json');\n"
            + "  ta.value = JSON.stringify(obj) + '\\n';\n"
            + "  for (const fn of (document.getElementById('inspectorValidateBtn').listeners.click || [])) fn();\n"
            + "  results[label] = {\n"
            + "    valid: res.valid,\n"
            + "    artValid: res.artifacts[0].valid,\n"
            + "    linCheck: res.checks.lineage_consistency,\n"
            + "    primarySha: res.lineage.primary_handoffs_sha256,\n"
            + "    bannerClass: document.getElementById('inspectorLineageBanner').className,\n"
            + "    banner: document.getElementById('inspectorLineageBanner').textContent,\n"
            + "  };\n"
            + "};\n"
            + "evalBanner('diffValid', diffValid);\n"
            + "evalBanner('diffInvalid', diffInvalid);\n"
            + "evalBanner('serValid', serValid);\n"
            + "evalBanner('serInvalid', serInvalid);\n"
            + "evalBanner('expCheckedInvalid', expCheckedInvalid);\n"
            + "process.stdout.write(JSON.stringify(results));\n"
        )
        proc1 = _node_harness.run_node_script(m_r2_1_script, stdin_text=json.dumps(fx))
        self.assertEqual(proc1.returncode, 0, proc1.stderr)
        b_out = json.loads(proc1.stdout)
        self.assertIs(b_out["diffValid"]["artValid"], True)
        self.assertEqual(b_out["diffValid"]["linCheck"], "pass")
        self.assertIsNone(b_out["diffValid"]["primarySha"])
        self.assertIn("lineage-ok", b_out["diffValid"]["bannerClass"])
        self.assertIn("Cross-Artifact SHA-256 Lineage Verified: ", b_out["diffValid"]["banner"])
        self.assertIn("bundle-diff/1 internal before/after lineage verified", b_out["diffValid"]["banner"])

        self.assertIs(b_out["diffInvalid"]["artValid"], False)
        self.assertEqual(b_out["diffInvalid"]["linCheck"], "pass")
        self.assertIsNone(b_out["diffInvalid"]["primarySha"])
        self.assertIn("lineage-warn", b_out["diffInvalid"]["bannerClass"])
        self.assertNotIn("lineage-ok", b_out["diffInvalid"]["bannerClass"])
        self.assertNotIn("Verified", b_out["diffInvalid"]["banner"])
        self.assertNotIn("bundle-diff/1 internal before/after lineage verified", b_out["diffInvalid"]["banner"])
        self.assertIn("Lineage Not Evaluated: no valid source lineage extracted", b_out["diffInvalid"]["banner"])

        self.assertIs(b_out["serValid"]["artValid"], True)
        self.assertEqual(b_out["serValid"]["linCheck"], "pass")
        self.assertIsNone(b_out["serValid"]["primarySha"])
        self.assertIn("lineage-ok", b_out["serValid"]["bannerClass"])
        self.assertIn("Cross-Artifact SHA-256 Lineage Verified: ", b_out["serValid"]["banner"])
        self.assertIn("bundle-series/1 internal N-bundle lineage & telescoping verified", b_out["serValid"]["banner"])

        self.assertIs(b_out["serInvalid"]["artValid"], False)
        self.assertEqual(b_out["serInvalid"]["linCheck"], "pass")
        self.assertIsNone(b_out["serInvalid"]["primarySha"])
        self.assertIn("lineage-warn", b_out["serInvalid"]["bannerClass"])
        self.assertNotIn("lineage-ok", b_out["serInvalid"]["bannerClass"])
        self.assertNotIn("Verified", b_out["serInvalid"]["banner"])
        self.assertNotIn("bundle-series/1 internal N-bundle lineage & telescoping verified", b_out["serInvalid"]["banner"])
        self.assertIn("Lineage Not Evaluated: no valid source lineage extracted", b_out["serInvalid"]["banner"])

        self.assertIs(b_out["expCheckedInvalid"]["valid"], False)
        self.assertIs(b_out["expCheckedInvalid"]["artValid"], False)
        self.assertEqual(b_out["expCheckedInvalid"]["linCheck"], "pass")
        self.assertIsNotNone(b_out["expCheckedInvalid"]["primarySha"])
        self.assertIn("lineage-warn", b_out["expCheckedInvalid"]["bannerClass"])
        self.assertNotIn("lineage-ok", b_out["expCheckedInvalid"]["bannerClass"])
        self.assertNotIn("Verified", b_out["expCheckedInvalid"]["banner"])
        self.assertIn("Lineage Checked (Bundle Invalid): ", b_out["expCheckedInvalid"]["banner"])

        # M-R2-2: buildBundleReplayCliHint() valid-preferred series selection, deduplication, and >= 2 gate.
        m_r2_2_script = (
            engine_js
            + "\nconst mkSer = (valid, labels) => ({\n"
            + "  name: valid ? 'valid-ser.json' : 'invalid-ser.json',\n"
            + "  valid,\n"
            + "  schema: REPORT_SCHEMA_BUNDLE_SERIES,\n"
            + "  parsed: labels === null ? null : { bundles: labels.map(l => ({ label: l })) },\n"
            + "});\n"
            + "const manyLabels = ['b0', 'b0', 'b1', 'b1'];\n"
            + "for (let i = 2; i < 20; i++) manyLabels.push('b' + i);\n"
            + "const cases = {\n"
            + "  oneLabel: buildBundleReplayCliHint({ artifacts: [mkSer(true, ['solo'])], lineage: {} }, [], {}),\n"
            + "  dupOnly: buildBundleReplayCliHint({ artifacts: [mkSer(true, ['dup', 'dup', 'dup'])], lineage: {} }, [], {}),\n"
            + "  invalidPlusOne: buildBundleReplayCliHint({ artifacts: [mkSer(true, ['.', '..', 'bad lbl!', 'only'])], lineage: {} }, [], {}),\n"
            + "  mixedDup: buildBundleReplayCliHint({ artifacts: [mkSer(true, ['s0', 's0', '..', 's1', 's0', 's2', 's1'])], lineage: {} }, [], {}),\n"
            + "  capAfterDedup: buildBundleReplayCliHint({ artifacts: [mkSer(true, manyLabels)], lineage: {} }, [], {}),\n"
            + "  validPreferred: buildBundleReplayCliHint({ artifacts: [mkSer(false, ['bad0', 'bad1']), mkSer(true, ['good0', 'good1', 'good2'])], lineage: {} }, [], {}),\n"
            + "  invalidOnlyFallback: buildBundleReplayCliHint({ artifacts: [mkSer(false, ['fb0', 'fb1'])], lineage: {} }, [], {}),\n"
            + "  nullParsedFallback: buildBundleReplayCliHint({ artifacts: [mkSer(false, null)], lineage: {} }, [], {}),\n"
            + "};\n"
            + "process.stdout.write(JSON.stringify(cases));\n"
        )
        proc2 = _node_harness.run_node_script(m_r2_2_script)
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        hints = json.loads(proc2.stdout)

        expected_fallback = "python3 -B artifact_bundle_series.py analyze --bundle=s0=<dir-0> --bundle=s1=<dir-1> --replay --check-generator-sha256"
        self.assertEqual(hints["oneLabel"], expected_fallback)
        self.assertEqual(hints["dupOnly"], expected_fallback)
        self.assertEqual(hints["invalidPlusOne"], expected_fallback)
        self.assertEqual(hints["nullParsedFallback"], expected_fallback)
        self.assertEqual(
            hints["mixedDup"],
            "python3 -B artifact_bundle_series.py analyze --bundle=s0=<dir-0> --bundle=s1=<dir-1> --bundle=s2=<dir-2> --replay --check-generator-sha256",
        )
        self.assertEqual(
            hints["validPreferred"],
            "python3 -B artifact_bundle_series.py analyze --bundle=good0=<dir-0> --bundle=good1=<dir-1> --bundle=good2=<dir-2> --replay --check-generator-sha256",
        )
        self.assertEqual(
            hints["invalidOnlyFallback"],
            "python3 -B artifact_bundle_series.py analyze --bundle=fb0=<dir-0> --bundle=fb1=<dir-1> --replay --check-generator-sha256",
        )
        expected_16 = " ".join(f"--bundle=b{i}=<dir-{i}>" for i in range(16))
        self.assertEqual(
            hints["capAfterDedup"],
            f"python3 -B artifact_bundle_series.py analyze {expected_16} --replay --check-generator-sha256",
        )

        # Verify every emitted series replay hint parses cleanly under artifact_bundle_series.build_parser()
        # with >= 2 unique valid labels and <= 16 entries.
        ser_parser = abs_mod.build_parser()
        for cname, cmd in hints.items():
            with self.subTest(series_hint=cname):
                toks = shlex.split(cmd)
                self.assertEqual(toks[:4], ["python3", "-B", "artifact_bundle_series.py", "analyze"])
                parsed = ser_parser.parse_args(toks[3:])
                self.assertEqual(parsed.command, "analyze")
                self.assertTrue(parsed.replay)
                self.assertTrue(parsed.check_generator_sha256)
                self.assertGreaterEqual(len(parsed.bundle), 2)
                self.assertLessEqual(len(parsed.bundle), 16)
                labels = [entry.split("=", 1)[0] for entry in parsed.bundle]
                self.assertEqual(len(labels), len(set(labels)), f"duplicate labels in {cmd}")

    def test_explorer_modular_import_dag_zero_private_imports_and_reexport_parity(self):
        import ast
        import explorer_assets as ea
        import explorer_audit_engine as eae
        import explorer_compaction as ec
        import explorer_inspector_engine as eie
        import explorer_inspector_ui as eiu
        import explorer_payload as ep
        import explorer_sections_ui as esu
        import explorer_staffing_ui as est
        import explorer_styles as es
        import repo_ast_ratchets as rar

        def _imported_roots(py_path: Path) -> set[str]:
            parsed_tree = ast.parse(py_path.read_text(encoding="utf-8"))
            mods: set[str] = set()
            for node in ast.walk(parsed_tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        mods.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    mods.add(node.module.split(".")[0])
            return mods

        compaction_imports = _imported_roots(ROOT / "explorer_compaction.py")
        self.assertTrue(
            compaction_imports <= {"__future__", "re"},
            f"unexpected imports in explorer_compaction.py: {sorted(compaction_imports)}",
        )

        ui_imports = _imported_roots(ROOT / "explorer_inspector_ui.py")
        self.assertTrue(
            ui_imports <= {"__future__"},
            f"unexpected imports in explorer_inspector_ui.py: {sorted(ui_imports)}",
        )

        for zero_dep_leaf in (
            "explorer_styles.py",
            "explorer_sections_ui.py",
            "explorer_staffing_ui.py",
        ):
            leaf_imports = _imported_roots(ROOT / zero_dep_leaf)
            self.assertTrue(
                leaf_imports <= {"__future__"},
                f"unexpected imports in {zero_dep_leaf}: {sorted(leaf_imports)}",
            )

        audit_engine_imports = _imported_roots(ROOT / "explorer_audit_engine.py")
        self.assertTrue(
            audit_engine_imports <= {"__future__", "explorer_compaction"},
            f"unexpected imports in explorer_audit_engine.py: {sorted(audit_engine_imports)}",
        )

        engine_imports = _imported_roots(ROOT / "explorer_inspector_engine.py")
        self.assertTrue(
            engine_imports <= {"__future__", "explorer_compaction"},
            f"unexpected imports in explorer_inspector_engine.py: {sorted(engine_imports)}",
        )

        payload_imports = _imported_roots(ROOT / "explorer_payload.py")
        for forbidden in (
            "build_explorer",
            "explorer_assets",
            "explorer_audit_engine",
            "explorer_compaction",
            "explorer_inspector_engine",
            "explorer_inspector_ui",
            "explorer_report_inspector",
            "explorer_sections_ui",
            "explorer_staffing_ui",
            "explorer_styles",
            "explorer_bundle_oracle",
            "safe_outputs",
        ):
            self.assertNotIn(forbidden, payload_imports)

        assets_imports = _imported_roots(ROOT / "explorer_assets.py")
        self.assertTrue(
            assets_imports
            <= {
                "__future__",
                "json",
                "typing",
                "explorer_audit_engine",
                "explorer_compaction",
                "explorer_inspector_engine",
                "explorer_inspector_ui",
                "explorer_sections_ui",
                "explorer_staffing_ui",
                "explorer_styles",
            },
            f"unexpected imports in explorer_assets.py: {sorted(assets_imports)}",
        )
        for forbidden in (
            "build_explorer",
            "explorer_payload",
            "explorer_report_inspector",
            "explorer_bundle_oracle",
        ):
            self.assertNotIn(forbidden, assets_imports)

        inspector_imports = _imported_roots(ROOT / "explorer_report_inspector.py")
        self.assertTrue(
            inspector_imports
            <= {
                "__future__",
                "explorer_assets",
                "explorer_bundle_oracle",
                "explorer_compaction",
                "explorer_inspector_engine",
                "explorer_inspector_ui",
            },
            f"unexpected imports in explorer_report_inspector.py: {sorted(inspector_imports)}",
        )
        # explorer_assets is imported lazily inside compact_base_engine_js(), never at module top level.
        inspector_tree = ast.parse((ROOT / "explorer_report_inspector.py").read_text(encoding="utf-8"))
        top_level_inspector_imports: set[str] = set()
        for stmt in inspector_tree.body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    top_level_inspector_imports.add(alias.name.split(".")[0])
            elif isinstance(stmt, ast.ImportFrom) and stmt.module:
                top_level_inspector_imports.add(stmt.module.split(".")[0])
        self.assertNotIn("explorer_assets", top_level_inspector_imports)
        for forbidden in (
            "artifact_bundle_verify",
            "artifact_bundle_export",
            "artifact_bundle_diff",
            "artifact_bundle_series",
            "build_explorer",
            "explorer_payload",
        ):
            self.assertNotIn(forbidden, inspector_imports)

        builder_imports = _imported_roots(ROOT / "build_explorer.py")
        for required in (
            "explorer_payload",
            "explorer_assets",
            "explorer_compaction",
            "explorer_inspector_ui",
        ):
            self.assertIn(required, builder_imports)
        for forbidden in ("explorer_report_inspector", "explorer_bundle_oracle"):
            self.assertNotIn(forbidden, builder_imports)

        # Isolated subprocess check: static HTML/asset generation must NOT transitively import
        # explorer_bundle_oracle or the explorer_report_inspector compatibility facade.
        iso_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                (
                    "import sys, explorer_assets, build_explorer; "
                    "assert 'explorer_bundle_oracle' not in sys.modules, 'oracle imported'; "
                    "assert 'explorer_report_inspector' not in sys.modules, 'facade imported'; "
                    "print('OK')"
                ),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(iso_proc.returncode, 0, iso_proc.stderr)
        self.assertEqual(iso_proc.stdout.strip(), "OK")

        # Zero cross-module private imports & Python 3.9 AST clean across all 11 static/facade Explorer modules (excluding explorer_bundle_oracle.py).
        local_modules = frozenset(p.stem for p in ROOT.glob("*.py"))
        explorer_modules = (
            "explorer_compaction.py",
            "explorer_styles.py",
            "explorer_audit_engine.py",
            "explorer_sections_ui.py",
            "explorer_staffing_ui.py",
            "explorer_inspector_engine.py",
            "explorer_inspector_ui.py",
            "explorer_report_inspector.py",
            "explorer_payload.py",
            "explorer_assets.py",
            "build_explorer.py",
        )
        for rel in explorer_modules:
            src = (ROOT / rel).read_text(encoding="utf-8")
            violations = rar.audit_cross_module_private_imports_source(src, rel, local_modules)
            self.assertEqual(violations, [], f"{rel} has private cross-module imports: {violations}")
            ast_violations = rar.audit_python39_ast_source(src, rel)
            self.assertEqual(ast_violations, [], f"{rel} has py39 AST violations: {ast_violations}")

        # Exact __all__ parity & identity re-exports across all split Explorer modules.
        self.assertEqual(es.__all__, ["BASE_CSS", "BEFORE_ENGINE_JS_RAW", "STAFFING_CSS"])
        self.assertEqual(ea.BEFORE_ENGINE_JS, ec.compact_js(es.BEFORE_ENGINE_JS_RAW))
        self.assertEqual(eae.__all__, ["AUDIT_ENGINE_JS_TEMPLATE", "compact_base_engine_js"])
        self.assertEqual(esu.__all__, ["EXPLORER_UI_JS"])
        self.assertEqual(est.__all__, ["STAFFING_UI_JS"])
        self.assertEqual(
            ea.__all__,
            [
                "AFTER_ENGINE_JS",
                "AUDIT_ENGINE_JS_TEMPLATE",
                "BASE_CSS",
                "BEFORE_ENGINE_JS",
                "COMPACTED_CSS",
                "EXPLORER_UI_JS",
                "INSPECTOR_UI_JS",
                "STAFFING_CSS",
                "STAFFING_UI_JS",
                "compact_base_engine_js",
                "render_audit_engine_js",
            ],
        )
        self.assertIs(ea.BASE_CSS, es.BASE_CSS)
        self.assertIs(ea.STAFFING_CSS, es.STAFFING_CSS)
        self.assertIs(ea.AUDIT_ENGINE_JS_TEMPLATE, eae.AUDIT_ENGINE_JS_TEMPLATE)
        self.assertIs(ea.compact_base_engine_js, eae.compact_base_engine_js)
        self.assertIs(ea.EXPLORER_UI_JS, esu.EXPLORER_UI_JS)
        self.assertIs(ea.STAFFING_UI_JS, est.STAFFING_UI_JS)
        self.assertIs(ea.INSPECTOR_UI_JS, eiu.REPORT_INSPECTOR_UI_JS)
        self.assertEqual(
            ec.__all__,
            ["compact_css", "compact_html", "compact_js"],
        )
        self.assertFalse(hasattr(ec, "compact_base_engine_js"))
        self.assertEqual(eie.__all__, ["REPORT_VERIFY_JS"])
        self.assertEqual(
            eiu.__all__,
            [
                "REPORT_INSPECTOR_CSS",
                "REPORT_INSPECTOR_HTML",
                "REPORT_INSPECTOR_PREVIEW_HTML",
                "REPORT_INSPECTOR_UI_JS",
            ],
        )
        expected_eri_all = (
            "ANALYTICAL_SCHEMAS",
            "MAX_ARTIFACTS",
            "MAX_ARTIFACT_BYTES",
            "MAX_BUNDLE_BYTES",
            "MAX_FILENAME_UTF8_BYTES",
            "MAX_GRID_CELLS",
            "MAX_HANDOFFS_BYTES",
            "MAX_HANDOFFS_SOURCES",
            "MAX_LATENCY_DELTAS",
            "MAX_MINUTE",
            "MAX_REVIEW_MINUTES_ENVELOPE",
            "MAX_REVIEW_MINUTES_TRIAGE",
            "MAX_SCENARIO_CELLS",
            "MAX_SERIES_BUNDLES",
            "MAX_SHIFTS",
            "MIN_REVIEW_MINUTES_ENVELOPE",
            "MIN_SERIES_BUNDLES",
            "REPORT_INSPECTOR_CSS",
            "REPORT_INSPECTOR_HTML",
            "REPORT_INSPECTOR_PREVIEW_HTML",
            "REPORT_INSPECTOR_UI_JS",
            "REPORT_VERIFY_JS",
            "SCHEMA_BUNDLE_DIFF",
            "SCHEMA_BUNDLE_EXPORT",
            "SCHEMA_BUNDLE_SERIES",
            "SCHEMA_HANDOFFS",
            "SCHEMA_LIFECYCLE_COMPARISON",
            "SCHEMA_LOCAL_INSPECTOR_RECEIPT",
            "SCHEMA_QUEUE_LIFECYCLE",
            "SCHEMA_REVIEW_DECISION",
            "SCHEMA_REVIEW_TRIAGE",
            "SCHEMA_STAFFING_ENVELOPE",
            "SCHEMA_STRESS_FUZZ",
            "SCHEMA_STRICT_AUDIT",
            "SUPPORTED_REPORT_SCHEMAS",
            "compact_base_engine_js",
            "compact_css",
            "compact_html",
            "compact_js",
            "verify_v6_bundle_bytes",
            "verify_v7_bundle_bytes",
            "verify_v8_bundle_bytes",
        )
        self.assertEqual(len(eri.__all__), 42)
        self.assertEqual(tuple(eri.__all__), expected_eri_all)
        self.assertIs(eri.compact_js, ec.compact_js)
        self.assertIs(eri.compact_css, ec.compact_css)
        self.assertIs(eri.compact_html, ec.compact_html)
        self.assertIs(eri.REPORT_VERIFY_JS, eie.REPORT_VERIFY_JS)
        self.assertIs(eri.REPORT_INSPECTOR_CSS, eiu.REPORT_INSPECTOR_CSS)
        self.assertIs(eri.REPORT_INSPECTOR_HTML, eiu.REPORT_INSPECTOR_HTML)
        self.assertIs(eri.REPORT_INSPECTOR_PREVIEW_HTML, eiu.REPORT_INSPECTOR_PREVIEW_HTML)
        self.assertIs(eri.REPORT_INSPECTOR_UI_JS, eiu.REPORT_INSPECTOR_UI_JS)
        self.assertIs(eri._compact_js, eri.compact_js)
        self.assertIn("compact_base_engine_js", ea.__all__)
        sample_engine_snippet = (
            "function staffingSlaSatisfied(untriaged, maxWait, slaMaxWait) { return true; }"
        )
        self.assertEqual(
            eri.compact_base_engine_js(sample_engine_snippet),
            ea.compact_base_engine_js(sample_engine_snippet),
        )
        self.assertEqual(
            ea.compact_base_engine_js(sample_engine_snippet),
            "      // BEGIN_AUDIT_ENGINE\nfunction staffingSlaSatisfied(untriaged, maxWait, slaMaxWait){return true;}",
        )

        # Cross-chunk JS helper contract guard across AUDIT_ENGINE_JS_TEMPLATE -> REPORT_VERIFY_JS
        # -> EXPLORER_UI_JS -> REPORT_INSPECTOR_UI_JS so renames fail loudly at test time.
        def _strip_js_literals(src_js: str) -> str:
            s = ec.compact_js(src_js)
            out: list[str] = []
            i, n = 0, len(s)
            prev_kw = {
                "return", "case", "else", "throw", "typeof", "void", "in", "of",
                "new", "delete", "yield", "await", "do", "instanceof",
            }
            prev_p = set("=(,[!&|?:;{}+-*%^~<>")
            while i < n:
                ch = s[i]
                if ch in ('"', "'"):
                    q = ch
                    i += 1
                    out.append(" ")
                    while i < n:
                        if s[i] == "\\":
                            i += 2
                            continue
                        if s[i] == q:
                            i += 1
                            break
                        i += 1
                    continue
                if ch == "/":
                    j = len(out) - 1
                    while j >= 0 and out[j] in " \t\r\n":
                        j -= 1
                    pc = out[j] if j >= 0 else ""
                    inc_dec = pc in "+-" and j >= 1 and out[j - 1] == pc
                    is_p = bool(pc) and pc in prev_p and not inc_dec
                    is_kw = False
                    if pc and (pc.isalnum() or pc in "_$"):
                        k = j
                        while k >= 0 and (out[k].isalnum() or out[k] in "_$"):
                            k -= 1
                        m = k
                        while m >= 0 and out[m] in " \t\r\n":
                            m -= 1
                        is_kw = (m < 0 or out[m] != ".") and ("".join(out[k + 1 : j + 1]) in prev_kw)
                    if not pc or is_p or is_kw:
                        i += 1
                        out.append(" ")
                        in_cls = False
                        while i < n:
                            c2 = s[i]
                            if c2 == "\\":
                                i += 2
                                continue
                            if c2 == "[":
                                in_cls = True
                            elif c2 == "]":
                                in_cls = False
                            elif c2 == "/" and not in_cls:
                                i += 1
                                break
                            i += 1
                        continue
                out.append(ch)
                i += 1
            return "".join(out)

        def _top_level_js_decls(src_js: str) -> set[str]:
            s = _strip_js_literals(src_js)
            decls: set[str] = set()
            depth = 0
            i, n = 0, len(s)

            def _read_ident(pos: int) -> tuple[str, int]:
                j = pos
                while j < n and (s[j].isalnum() or s[j] in "_$"):
                    j += 1
                return s[pos:j], j

            while i < n:
                ch = s[i]
                if ch in "{([":
                    depth += 1
                    i += 1
                    continue
                if ch in "})]":
                    depth = max(0, depth - 1)
                    i += 1
                    continue
                if depth == 0 and (ch.isalpha() or ch in "_$"):
                    tok, j = _read_ident(i)
                    if tok in ("function", "class"):
                        while j < n and s[j] in " \t\r\n":
                            j += 1
                        name, j2 = _read_ident(j)
                        if name:
                            decls.add(name)
                        i = j2
                        continue
                    if tok in ("const", "let", "var"):
                        k = j
                        d = 0
                        expect_name = True
                        while k < n:
                            ck = s[k]
                            if ck in "{([":
                                d += 1
                                k += 1
                                continue
                            if ck in "})]":
                                d = max(0, d - 1)
                                k += 1
                                continue
                            if d == 0 and ck == ";":
                                k += 1
                                break
                            if d == 0 and ck == ",":
                                expect_name = True
                                k += 1
                                continue
                            if d == 0 and ck == "=":
                                expect_name = False
                                k += 1
                                continue
                            if expect_name and (ck.isalpha() or ck in "_$"):
                                nm, k2 = _read_ident(k)
                                if nm:
                                    decls.add(nm)
                                expect_name = False
                                k = k2
                                continue
                            k += 1
                        i = k
                        continue
                    i = j
                    continue
                i += 1
            return decls

        def _js_ident_refs(src_js: str) -> set[str]:
            s = _strip_js_literals(src_js)
            return {m.group(1) for m in re.finditer(r"(?<!\.)\b([A-Za-z_$][A-Za-z0-9_$]*)\b", s)}

        d_eng = _top_level_js_decls(ea.AUDIT_ENGINE_JS_TEMPLATE)
        d_ver = _top_level_js_decls(eie.REPORT_VERIFY_JS)
        d_exp = _top_level_js_decls(ea.EXPLORER_UI_JS)
        r_ver = _js_ident_refs(eie.REPORT_VERIFY_JS)
        r_ui = _js_ident_refs(eiu.REPORT_INSPECTOR_UI_JS)
        r_exp = _js_ident_refs(esu.EXPLORER_UI_JS)
        r_stf = _js_ident_refs(est.STAFFING_UI_JS)

        verify_from_engine = {
            "AUDIT_DWELL_REASONS", "AUDIT_ID_RE", "AUDIT_MAX_LOG_BYTES", "AUDIT_MAX_MINUTE",
            "AUDIT_SCHEMA_ID", "_escapeJsonPointer", "_hasOwn", "parseStrictJsonBytes",
            "sha256Hex", "staffingSlaSatisfied",
        }
        ui_from_engine = {
            "AUDIT_MAX_LOG_BYTES", "AUDIT_SCHEMA_ID", "_hasOwn", "analyzeLifecycleScenario",
            "auditScenario", "parseStrictJsonBytes", "reviewQueueChanges", "sha256Hex",
            "staffingSlaSatisfied", "validateDocument",
        }
        ui_from_verify = {
            "REPORT_ANALYTICAL_SCHEMAS", "REPORT_MAX_ARTIFACTS", "REPORT_MAX_ARTIFACT_BYTES",
            "REPORT_MAX_BUNDLE_BYTES", "REPORT_MAX_SERIES_BUNDLES",
            "REPORT_SCHEMA_BUNDLE_DIFF", "REPORT_SCHEMA_BUNDLE_EXPORT",
            "REPORT_SCHEMA_BUNDLE_SERIES", "REPORT_SCHEMA_LIFECYCLE_COMPARISON",
            "REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT", "REPORT_SCHEMA_QUEUE_LIFECYCLE",
            "REPORT_SCHEMA_REVIEW_DECISION", "REPORT_SCHEMA_REVIEW_TRIAGE",
            "REPORT_SCHEMA_STAFFING_ENVELOPE", "REPORT_SCHEMA_STRESS_FUZZ",
            "REPORT_SCHEMA_STRICT_AUDIT",
            "_R_CMP_DOC_KEYS", "_R_DCHK_KEYS", "_R_DIFF_HROLES", "_R_POLICIES",
            "_R_SCHK_KEYS", "_R_SUPPORTED", "_R_VCHK_KEYS", "_bi", "_isBI", "_rBig",
            "_rCanonForScan", "_rHasLoneSurrogate", "_rIsSha", "_rObj", "_rOwnNull",
            "_rRedactHostPaths", "_rSafeDisplayName", "_rSafeStr",
            "buildBundleReplayCliHint", "buildBundleVerifyCliHint",
            "buildLocalInspectorReceipt", "buildReceiptVerifyCliHints",
            "buildSyntheticSamplePreview", "sanitizeDownloadFilename",
            "selectDownloadableArtifact", "verifyReportBundle",
        }
        ui_from_explorer = {"DATA", "el", "renderChips", "statusBadgeClass", "svgEl"}
        explorer_from_engine = {"auditScenario", "reviewQueueChanges", "unpackExplorerData"}
        staffing_from_engine = {"staffingSlaSatisfied"}
        staffing_from_explorer = {"DATA", "el", "svgEl"}

        self.assertEqual((r_ver & d_eng) - d_ver, verify_from_engine)
        self.assertEqual(r_ui & d_eng, ui_from_engine)
        self.assertEqual(r_ui & d_ver, ui_from_verify)
        self.assertTrue(ui_from_explorer <= d_exp, sorted(ui_from_explorer - d_exp))
        self.assertTrue(ui_from_explorer <= r_ui, sorted(ui_from_explorer - r_ui))
        self.assertEqual(r_exp & d_eng, explorer_from_engine)
        self.assertEqual(r_stf & d_eng, staffing_from_engine)
        self.assertTrue(staffing_from_explorer <= (r_stf & d_exp), sorted(staffing_from_explorer - (r_stf & d_exp)))

        # Prefix guard: any shared-namespace identifier referenced in a downstream chunk
        # must be declared in its upstream chunk (catches silent cross-chunk renames).
        ver_shared_re = re.compile(r"^(?:AUDIT_|_hasOwn$|_escapeJsonPointer$)")
        ui_shared_re = re.compile(r"^(?:_r[A-Z]|_R_|REPORT_|AUDIT_|_hasOwn$|_bi$|_isBI$)")
        ver_unresolved = sorted(
            ident for ident in r_ver if ver_shared_re.match(ident) and ident not in d_eng and ident not in d_ver
        )
        ui_unresolved = sorted(
            ident for ident in r_ui if ui_shared_re.match(ident) and ident not in d_eng and ident not in d_ver
        )
        self.assertEqual(ver_unresolved, [], f"unresolved engine symbols in REPORT_VERIFY_JS: {ver_unresolved}")
        self.assertEqual(ui_unresolved, [], f"unresolved upstream symbols in REPORT_INSPECTOR_UI_JS: {ui_unresolved}")

        # Shared HTML/CSS target budget constants on build_explorer enforced in render_explorer_html().
        self.assertEqual(be.TARGET_HTML_BYTES, 500_000)
        self.assertEqual(be.TARGET_CSS_BYTES, 15_000)
        self.assertLess(be.TARGET_HTML_BYTES, be.MAX_HTML_BYTES)
        with mock.patch.object(be, "TARGET_HTML_BYTES", 1_000):
            with self.assertRaises(ValueError) as html_cap_ctx:
                be.render_explorer_html({"note": "small"})
            self.assertIn("target", str(html_cap_ctx.exception))
        with mock.patch.object(be, "TARGET_CSS_BYTES", 100):
            with self.assertRaises(ValueError) as css_cap_ctx:
                be.render_explorer_html({"note": "small"})
            self.assertIn("CSS", str(css_cap_ctx.exception))

        # Public re-export and legacy local-alias parity on build_explorer.
        self.assertEqual(be.REPO_ROOT, ep.REPO_ROOT)
        self.assertIs(be.FIXTURE_SPECS, ep.FIXTURE_SPECS)
        self.assertEqual(be.S007_AUDIT_PATH, ep.S007_AUDIT_PATH)
        self.assertIs(be.STAFFING_ENVELOPE_GRIDS, ep.STAFFING_ENVELOPE_GRIDS)
        restored_constants = (
            "AG_TARGET_PATH",
            "FARM_COVERAGE_PATH",
            "FARM_EVIDENCE_PATH",
            "GAP_CLUSTER_COVERAGE_PATH",
            "GAP_CLUSTER_EVIDENCE_PATH",
            "GAP_SPREAD_COVERAGE_PATH",
            "GAP_SPREAD_EVIDENCE_PATH",
            "HABITAT_TARGET_PATH",
            "MAX_STAFFING_SECTION_BYTES",
            "OCE_TARGET_PATH",
            "PREFLIGHT_RECEIPT_DIRS",
            "PROVENANCE_DOC_PATH",
            "SETTLEMENT_LEDGER_SPECS",
            "SURVEY_EVIDENCE_PATH",
        )
        for const_name in restored_constants:
            with self.subTest(restored_constant=const_name):
                self.assertIn(const_name, ep.__all__)
                self.assertTrue(hasattr(be, const_name), f"build_explorer missing {const_name}")
                self.assertEqual(getattr(be, const_name), getattr(ep, const_name))
        for removed_facade_sym in (
            "COL_PACK_SPECS",
            "PACK_DANGEROUS_KEYS",
            "assert_no_floats",
            "clone_plain_json",
            "_BASE_CSS",
        ):
            with self.subTest(removed_facade_symbol=removed_facade_sym):
                self.assertFalse(hasattr(be, removed_facade_sym))
        for private_payload_sym in ("PACK_DANGEROUS_KEYS", "clone_plain_json"):
            self.assertNotIn(private_payload_sym, ep.__all__)
            self.assertFalse(hasattr(ep, private_payload_sym))

        self.assertIs(be._assert_no_floats, ep.assert_no_floats)
        self.assertIs(be.pack_explorer_payload, ep.pack_explorer_payload)
        self.assertIs(be.unpack_explorer_payload, ep.unpack_explorer_payload)
        self.assertIs(be.collect_explorer_payload, ep.collect_explorer_payload)

        self.assertIs(be._BEFORE_ENGINE_JS, ea.BEFORE_ENGINE_JS)
        self.assertIs(be._INSPECTOR_UI_JS, ea.INSPECTOR_UI_JS)
        self.assertIs(be._STAFFING_UI_JS, ea.STAFFING_UI_JS)
        self.assertIs(be._EXPLORER_UI_JS, ea.EXPLORER_UI_JS)
        self.assertIs(be._AFTER_ENGINE_JS, ea.AFTER_ENGINE_JS)
        self.assertIs(be._STAFFING_CSS, ea.STAFFING_CSS)
        self.assertIs(be._COMPACTED_CSS, ea.COMPACTED_CSS)
        self.assertEqual(be._AUDIT_ENGINE_JS, ea.render_audit_engine_js(ep.COL_PACK_SPECS))
        self.assertNotIn("__COL_PACK_SPECS_JSON__", be._AUDIT_ENGINE_JS)
        self.assertFalse(hasattr(ea, "AUDIT_ENGINE_JS"))
        self.assertNotIn("AUDIT_ENGINE_JS", ea.__all__)
        self.assertIn("AUDIT_ENGINE_JS_TEMPLATE", ea.__all__)
        self.assertIn("__COL_PACK_SPECS_JSON__", ea.AUDIT_ENGINE_JS_TEMPLATE)
        with self.assertRaises(ValueError):
            ea.render_audit_engine_js((("sec", ("</script>",)),))

        # Single-replace injection & script-data '<' escaping invariants (pure Python).
        rendered_placeholder = ea.render_audit_engine_js(
            (("sec", ("__COL_PACK_SPECS_JSON__",)),)
        )
        self.assertIn(
            'for(const pair of[["sec",["__COL_PACK_SPECS_JSON__"]]])',
            rendered_placeholder,
        )
        self.assertEqual(rendered_placeholder.count("__COL_PACK_SPECS_JSON__"), 1)
        rendered_comment = ea.render_audit_engine_js((("sec", ("<!--<script>",)),))
        self.assertNotIn("<!--", rendered_comment)
        self.assertNotIn("<script", rendered_comment)
        self.assertIn(r"\u003c!--\u003cscript>", rendered_comment)
        html_comment = be.render_explorer_html({"note": "<!--<script>"})
        data_match = re.search(
            r'<script id="explorer-data" type="application/json">(.*?)</script>',
            html_comment,
            re.DOTALL,
        )
        self.assertIsNotNone(data_match)
        raw_embedded = data_match.group(1)
        self.assertNotIn("<!--", raw_embedded)
        self.assertNotIn("<script", raw_embedded)
        self.assertIn(r"\u003c!--\u003cscript>", raw_embedded)
        self.assertEqual(json.loads(raw_embedded), {"note": "<!--<script>"})

    @unittest.skipUnless(shutil.which("node"), "node not available for render_audit_engine_js syntax check")
    def test_explorer_render_audit_engine_js_injection_and_script_escaping_node_check(self):
        import explorer_assets as ea

        for label, specs in (
            ("placeholder_injection", (("sec", ("__COL_PACK_SPECS_JSON__",)),)),
            ("html_comment_script_open", (("sec", ("<!--<script>",)),)),
        ):
            with self.subTest(case=label):
                rendered = ea.render_audit_engine_js(specs)
                self.assertNotIn("<!--", rendered)
                self.assertNotIn("<script", rendered)
                with tempfile.TemporaryDirectory() as tmpdir:
                    js_path = Path(tmpdir) / f"{label}.js"
                    js_path.write_text(rendered, encoding="utf-8")
                    proc = subprocess.run(
                        ["node", "--check", str(js_path)],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        check=False,
                        timeout=30,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_explorer_wcag_1411_control_border_contrast_and_live_region_hygiene(self):
        from html.parser import HTMLParser

        html = INDEX_HTML.read_text(encoding="utf-8")
        html_bytes = html.encode("utf-8")
        self.assertLess(len(html_bytes), be.TARGET_HTML_BYTES)

        style_match = re.search(r"<style>(.*?)</style>", html, re.S)
        self.assertIsNotNone(style_match)
        css = style_match.group(1)

        def _split_selectors(header: str) -> list[str]:
            parts: list[str] = []
            buf: list[str] = []
            paren = 0
            bracket = 0
            in_q: str | None = None
            for ch in header:
                if in_q is not None:
                    buf.append(ch)
                    if ch == in_q:
                        in_q = None
                elif ch in ('"', "'"):
                    in_q = ch
                    buf.append(ch)
                elif ch == "(":
                    paren += 1
                    buf.append(ch)
                elif ch == ")":
                    paren = max(0, paren - 1)
                    buf.append(ch)
                elif ch == "[":
                    bracket += 1
                    buf.append(ch)
                elif ch == "]":
                    bracket = max(0, bracket - 1)
                    buf.append(ch)
                elif ch == "," and paren == 0 and bracket == 0:
                    tok = " ".join("".join(buf).split())
                    if tok:
                        parts.append(tok)
                    buf = []
                else:
                    buf.append(ch)
            tok = " ".join("".join(buf).split())
            if tok:
                parts.append(tok)
            return parts

        def _norm_media(header: str) -> str:
            return re.sub(r"\s*:\s*", ":", " ".join(header.split()))

        def _parse_css_rules(stylesheet: str) -> list[tuple[list[str], dict[str, str], str | None]]:
            rules: list[tuple[list[str], dict[str, str], str | None]] = []

            def _walk(text: str, current_media: str | None = None) -> None:
                i = 0
                n = len(text)
                while i < n:
                    while i < n and text[i] in " \t\r\n;":
                        i += 1
                    if i >= n:
                        break
                    brace = text.find("{", i)
                    if brace == -1:
                        break
                    header = text[i:brace].strip()
                    depth = 1
                    j = brace + 1
                    in_q: str | None = None
                    while j < n and depth > 0:
                        ch = text[j]
                        if in_q is not None:
                            if ch == "\\":
                                j += 2
                                continue
                            if ch == in_q:
                                in_q = None
                        elif ch in ('"', "'"):
                            in_q = ch
                        elif ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                        j += 1
                    body = text[brace + 1 : j - 1].strip()
                    if header.startswith("@"):
                        next_media = _norm_media(header) if header.startswith("@media") else current_media
                        _walk(body, next_media)
                    else:
                        decls: dict[str, str] = {}
                        for part in body.split(";"):
                            if ":" in part:
                                prop, val = part.split(":", 1)
                                decls[prop.strip().lower()] = " ".join(val.split())
                        rules.append((_split_selectors(header), decls, current_media))
                    i = j

            _walk(stylesheet)
            return rules

        css_rules = _parse_css_rules(css)

        def _decls_for(selector: str, media: str | None = None) -> dict[str, str]:
            merged: dict[str, str] = {}
            target_media = _norm_media(media) if media is not None else None
            for sels, decls, rule_media in css_rules:
                if selector in sels and rule_media == target_media:
                    merged.update(decls)
            return merged

        def _extract_hex_vars(decls: dict[str, str]) -> dict[str, str]:
            return {
                k: v.lower()
                for k, v in decls.items()
                if k.startswith("--") and re.fullmatch(r"#[0-9a-fA-F]{6}", v)
            }

        light_vars = _extract_hex_vars(_decls_for(":root"))
        dark_vars = _extract_hex_vars(_decls_for('[data-theme="dark"]'))
        media_dark_vars = _extract_hex_vars(
            _decls_for(':root:not([data-theme="light"])', media="@media (prefers-color-scheme:dark)")
        )
        self.assertTrue(light_vars)
        self.assertEqual(dark_vars, media_dark_vars)

        def _rel_luminance(hex_color: str) -> float:
            h = hex_color.lstrip("#")
            if len(h) == 3:
                h = "".join(c * 2 for c in h)
            channels = []
            for idx in (0, 2, 4):
                c = int(h[idx : idx + 2], 16) / 255.0
                channels.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
            return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]

        def _contrast_ratio(fg: str, bg: str) -> float:
            l1 = _rel_luminance(fg)
            l2 = _rel_luminance(bg)
            hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
            return (hi + 0.05) / (lo + 0.05)

        def _resolve_color(expr: str, tvars: dict[str, str]) -> str:
            var_m = re.fullmatch(r"var\(\s*(--[a-z0-9-]+)\s*\)", expr)
            if var_m:
                token = var_m.group(1)
                self.assertIn(token, tvars)
                return tvars[token]
            self.assertRegex(expr, r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
            return expr.lower()

        skip_decls = _decls_for(".skip-link")
        self.assertIn("color", skip_decls)
        self.assertIn("background", skip_decls)

        for theme_name, tvars in (("light", light_vars), ("dark", dark_vars)):
            for key in ("--control-border", "--surface", "--surface-alt", "--bg", "--muted", "--accent"):
                self.assertIn(key, tvars, f"{theme_name} missing {key}")
            for bg_key in ("--surface", "--surface-alt", "--bg"):
                ctrl_ratio = _contrast_ratio(tvars["--control-border"], tvars[bg_key])
                self.assertGreaterEqual(
                    ctrl_ratio,
                    3.0,
                    f"{theme_name} --control-border vs {bg_key} contrast {ctrl_ratio:.2f}:1 < 3.0:1",
                )
                muted_ratio = _contrast_ratio(tvars["--muted"], tvars[bg_key])
                self.assertGreaterEqual(
                    muted_ratio,
                    4.5,
                    f"{theme_name} --muted vs {bg_key} contrast {muted_ratio:.2f}:1 < 4.5:1",
                )
            skip_fg = _resolve_color(skip_decls["color"], tvars)
            skip_bg = _resolve_color(skip_decls["background"], tvars)
            skip_ratio = _contrast_ratio(skip_fg, skip_bg)
            self.assertGreaterEqual(
                skip_ratio,
                4.5,
                f"{theme_name} .skip-link contrast {skip_ratio:.2f}:1 < 4.5:1",
            )

        # Verify parsed CSS declarations cleanly without brittle raw-substring coupling.
        ph_decls = _decls_for("::placeholder")
        self.assertEqual(ph_decls.get("color"), "var(--muted)")
        self.assertEqual(ph_decls.get("opacity"), "1")

        for ctrl_sel in (
            ".theme-btn",
            "nav.toc a",
            ".control select",
            ".preset-btn",
            ".dropzone",
            ".inspector-file-input::file-selector-button",
            ".inspector-textarea",
        ):
            with self.subTest(control_selector=ctrl_sel):
                border_val = _decls_for(ctrl_sel).get("border", "")
                self.assertIn("var(--control-border)", border_val)

        bundle_tab_border = _decls_for(".bundle-tab").get("border", "")
        self.assertRegex(
            bundle_tab_border,
            r"var\(--control-border,\s*var\(--border\)\)",
        )

        dis_decls = _decls_for(".preset-btn:disabled")
        dis_hover_decls = _decls_for(".preset-btn:disabled:hover")
        self.assertEqual(dis_decls.get("border-color"), "var(--border)")
        self.assertEqual(dis_hover_decls.get("border-color"), dis_decls.get("border-color"))
        self.assertEqual(dis_hover_decls.get("background"), "var(--surface-alt)")
        self.assertEqual(dis_hover_decls.get("color"), "var(--text)")

        for focus_sel in (
            ".control input:focus-visible",
            ".skip-link:focus-visible",
            ".inspector-file-input:focus-visible",
            ".receipt-pre:focus-visible",
            ".svg-frame:focus-visible",
        ):
            focus_decls = _decls_for(focus_sel)
            self.assertEqual(focus_decls.get("outline"), "2px solid var(--accent)", focus_sel)
            self.assertEqual(focus_decls.get("outline-offset"), "2px", focus_sel)

        self.assertEqual(
            _decls_for(".svg-frame svg", media="@media (max-width:720px)").get("min-width"),
            "760px",
        )

        sr_decls = _decls_for(".sr-only")
        self.assertEqual(sr_decls.get("position"), "absolute")
        self.assertEqual(sr_decls.get("overflow"), "hidden")

        # Parse HTML elements and verify both explicit aria-live, implicit live-region roles,
        # 8/8 .svg-frame + #inspectorReceiptPre keyboard regions, and 22/22 static <table> captions.
        implicit_live_roles = frozenset({"status", "alert", "log", "marquee", "timer"})

        class _AriaAuditParser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.live_nodes: list[dict[str, str]] = []
                self.implicit_live_nodes: list[dict[str, str]] = []
                self.by_id: dict[str, dict[str, str]] = {}
                self.delta_grids: list[dict[str, str]] = []
                self.inspector_diags: list[dict[str, str]] = []
                self.svg_frames: list[dict[str, str]] = []
                self.tables: list[dict[str, object]] = []
                self._table_stack: list[dict[str, object]] = []
                self._capturing_caption_for: dict[str, object] | None = None

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                amap = {k: ("" if v is None else v) for k, v in attrs}
                classes = set(amap.get("class", "").split())
                if "aria-live" in amap:
                    self.live_nodes.append(amap)
                if amap.get("role") in implicit_live_roles:
                    self.implicit_live_nodes.append(amap)
                if "id" in amap:
                    self.by_id[amap["id"]] = amap
                if "delta-grid" in classes:
                    self.delta_grids.append(amap)
                if "inspector-diag" in classes:
                    self.inspector_diags.append(amap)
                if "svg-frame" in classes:
                    self.svg_frames.append(amap)
                if tag == "table":
                    entry: dict[str, object] = {
                        "attrs": amap,
                        "first_child_tag": None,
                        "first_child_attrs": None,
                        "caption_text": "",
                    }
                    self._table_stack.append(entry)
                elif self._table_stack:
                    top = self._table_stack[-1]
                    if top["first_child_tag"] is None:
                        top["first_child_tag"] = tag
                        top["first_child_attrs"] = amap
                        if tag == "caption":
                            self._capturing_caption_for = top

            def handle_data(self, data: str) -> None:
                if self._capturing_caption_for is not None:
                    self._capturing_caption_for["caption_text"] = (
                        str(self._capturing_caption_for["caption_text"]) + data
                    )

            def handle_endtag(self, tag: str) -> None:
                if tag == "caption":
                    self._capturing_caption_for = None
                elif tag == "table" and self._table_stack:
                    self._capturing_caption_for = None
                    self.tables.append(self._table_stack.pop())

        parser = _AriaAuditParser()
        parser.feed(html)
        parser.close()

        self.assertGreaterEqual(len(parser.delta_grids), 3)
        for dg in parser.delta_grids:
            self.assertNotIn("aria-live", dg, f".delta-grid must not carry aria-live: {dg}")
        self.assertEqual(len(parser.inspector_diags), 1)
        self.assertNotIn("aria-live", parser.inspector_diags[0])
        self.assertNotIn("aria-live", parser.by_id["preflightChecksDetail"])
        self.assertNotIn("aria-live", parser.by_id["staffingGrahamHost"])

        self.assertEqual(len(parser.svg_frames), 8)
        for frame in parser.svg_frames:
            with self.subTest(svg_frame_id=frame.get("id")):
                self.assertEqual(frame.get("tabindex"), "0")
                self.assertEqual(frame.get("role"), "region")
                self.assertTrue(bool((frame.get("aria-label") or "").strip()))

        receipt_pre = parser.by_id["inspectorReceiptPre"]
        self.assertEqual(receipt_pre.get("tabindex"), "0")
        self.assertEqual(receipt_pre.get("role"), "region")
        self.assertTrue(bool((receipt_pre.get("aria-label") or "").strip()))

        self.assertEqual(len(parser.tables), 22)
        for idx, tbl in enumerate(parser.tables):
            with self.subTest(table_index=idx):
                self.assertEqual(tbl["first_child_tag"], "caption")
                first_attrs = tbl["first_child_attrs"]
                self.assertIsInstance(first_attrs, dict)
                self.assertIn("sr-only", str(first_attrs.get("class", "")).split())
                self.assertTrue(bool(str(tbl["caption_text"]).strip()))

        self.assertEqual(parser.by_id["themeStatus"].get("role"), "status")
        self.assertEqual(parser.by_id["themeStatus"].get("aria-live"), "polite")
        self.assertEqual(parser.by_id["themeStatus"].get("aria-atomic"), "true")
        self.assertIn("sr-only", parser.by_id["themeStatus"].get("class", "").split())
        self.assertIn('<span id="themeStatus" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></span>', html)
        for slider_id in ("compareSlider", "asOfSlider", "inspectorCompareSlider", "inspectorAsOfSlider"):
            self.assertEqual(
                parser.by_id[slider_id].get("aria-valuetext"),
                "minute 0",
                f"slider {slider_id} missing initial aria-valuetext",
            )
        self.assertEqual(parser.by_id["inspectorPreviewBanner"].get("role"), "status")
        self.assertEqual(parser.by_id["inspectorPreviewBanner"].get("aria-live"), "polite")
        self.assertEqual(parser.by_id["inspectorLineageBanner"].get("aria-live"), "polite")
        self.assertEqual(parser.by_id["inspectorStatusLive"].get("role"), "status")
        self.assertEqual(parser.by_id["inspectorStatusLive"].get("aria-live"), "polite")
        self.assertEqual(parser.by_id["inspectorStatusLive"].get("aria-atomic"), "true")
        self.assertIn("sr-only", parser.by_id["inspectorStatusLive"].get("class", "").split())
        self.assertEqual(parser.by_id["inspectorErrorBox"].get("role"), "alert")
        self.assertEqual(
            {n.get("id") for n in parser.live_nodes},
            {"themeStatus", "inspectorPreviewBanner", "inspectorLineageBanner", "inspectorStatusLive"},
        )
        self.assertEqual(
            {n.get("id") for n in parser.implicit_live_nodes},
            {"themeStatus", "inspectorPreviewBanner", "inspectorStatusLive", "inspectorErrorBox"},
        )

    @unittest.skipUnless(shutil.which("node"), "node not available for Clear Local Data focus retention test")
    def test_explorer_inspector_clear_btn_focus_retention(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        ui_src = eri.compact_js(eri.REPORT_INSPECTOR_UI_JS)
        raw = be.collect_explorer_payload(ROOT, packed=False)
        fx = next((f for f in raw["fixtures"] if f["id"] == "handoffs-deps"), raw["fixtures"][0])

        focus_script = (
            engine_js
            + "\nconst fx = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const DATA = { fixtures: [fx] };\n"
            + _inspector_ui_mock_dom_js()
            + ui_src
            + "\nconst click = n => { for (const fn of (n.listeners.click || [])) fn(); };\n"
            + "const bDlBtn = document.getElementById('inspectorBundleDownloadBtn');\n"
            + "const dlRcptBtn = document.getElementById('inspectorDownloadReceiptBtn');\n"
            + "const copyBtn = document.getElementById('inspectorCopyBtn');\n"
            + "const clearBtn = document.getElementById('inspectorClearBtn');\n"
            + "const jsonArea = document.getElementById('inspector-json');\n"
            + "const statusLive = document.getElementById('inspectorStatusLive');\n"
            + "const validateBtn = document.getElementById('inspectorValidateBtn');\n"
            + "const out = { initialLive: statusLive.textContent };\n"
            + "// 1. Focus inside bundleTray tab (detached on clear) -> retains focus on clearBtn.\n"
            + "click(document.getElementById('inspectorPreviewSeriesBtn'));\n"
            + "out.seriesValidLive = statusLive.textContent;\n"
            + "const tab0 = document.getElementById('inspectorBundleTab-0');\n"
            + "tab0.focus();\n"
            + "click(clearBtn);\n"
            + "out.fromDetachedTab = document.activeElement.id;\n"
            + "out.clearedLive = statusLive.textContent;\n"
            + "// 2. Focus on hidden/disabled bundle download button -> retains focus on clearBtn.\n"
            + "click(document.getElementById('inspectorPreviewExportBtn'));\n"
            + "bDlBtn.focus();\n"
            + "click(clearBtn);\n"
            + "out.fromBundleDlBtn = document.activeElement.id;\n"
            + "// 3. Focus inside inspectorResults download receipt button -> retains focus on clearBtn.\n"
            + "const tplSel = document.getElementById('inspector-template');\n"
            + "tplSel.value = fx.id;\n"
            + "for (const fn of (tplSel.listeners.change || [])) fn();\n"
            + "out.handoffValidLive = statusLive.textContent;\n"
            + "dlRcptBtn.focus();\n"
            + "click(clearBtn);\n"
            + "out.fromReceiptDlBtn = document.activeElement.id;\n"
            + "// 4. Focus on enabled ancestor-hidden copyBtn inside inspectorResults -> retains focus on clearBtn.\n"
            + "tplSel.value = fx.id;\n"
            + "for (const fn of (tplSel.listeners.change || [])) fn();\n"
            + "out.copyBtnDisabledBeforeClear = copyBtn.disabled;\n"
            + "copyBtn.focus();\n"
            + "click(clearBtn);\n"
            + "out.fromCopyBtn = document.activeElement.id;\n"
            + "// 5. Rejected/invalid JSON clears statusLive so role='alert' errorBox avoids duplication.\n"
            + "jsonArea.value = '{bad';\n"
            + "click(validateBtn);\n"
            + "out.rejectedLive = statusLive.textContent;\n"
            + "// 6. Focus dropped to document.body, null, or documentElement -> retains focus on clearBtn.\n"
            + "document.activeElement = document.body;\n"
            + "click(clearBtn);\n"
            + "out.fromBody = document.activeElement.id;\n"
            + "document.activeElement = null;\n"
            + "click(clearBtn);\n"
            + "out.fromNull = document.activeElement.id;\n"
            + "document.activeElement = document.documentElement;\n"
            + "click(clearBtn);\n"
            + "out.fromDocEl = document.activeElement.id;\n"
            + "// 7. Focus already on clearBtn -> stays on clearBtn.\n"
            + "clearBtn.focus();\n"
            + "click(clearBtn);\n"
            + "out.fromClearBtn = document.activeElement.id;\n"
            + "// 8. Focus on visible enabled textarea -> stays on textarea (never falls to body).\n"
            + "jsonArea.focus();\n"
            + "click(clearBtn);\n"
            + "out.fromVisibleTextarea = document.activeElement.id;\n"
            + "process.stdout.write(JSON.stringify(out));\n"
        )
        proc = _node_harness.run_node_script(focus_script, stdin_text=json.dumps(fx))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)
        self.assertEqual(res["initialLive"], "")
        self.assertEqual(res["seriesValidLive"], "VALID \u2014 synthetic-aerial-artifact-bundle-series/1")
        self.assertEqual(res["clearedLive"], "IDLE \u2014 local data cleared")
        self.assertEqual(res["handoffValidLive"], "VALID \u2014 synthetic-aerial-handoffs/1")
        self.assertEqual(res["rejectedLive"], "")
        self.assertIs(res["copyBtnDisabledBeforeClear"], False)
        self.assertEqual(res["fromDetachedTab"], "inspectorClearBtn")
        self.assertEqual(res["fromBundleDlBtn"], "inspectorClearBtn")
        self.assertEqual(res["fromReceiptDlBtn"], "inspectorClearBtn")
        self.assertEqual(res["fromCopyBtn"], "inspectorClearBtn")
        self.assertEqual(res["fromBody"], "inspectorClearBtn")
        self.assertEqual(res["fromNull"], "inspectorClearBtn")
        self.assertEqual(res["fromDocEl"], "inspectorClearBtn")
        self.assertEqual(res["fromClearBtn"], "inspectorClearBtn")
        self.assertEqual(res["fromVisibleTextarea"], "inspector-json")

    @unittest.skipUnless(shutil.which("node"), "node not available for CLI copy buttons and dynamic table caption test")
    def test_explorer_inspector_cli_copy_buttons_dynamic_a11y_and_clear_focus(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        ui_src = eri.compact_js(eri.REPORT_INSPECTOR_UI_JS)
        raw = be.collect_explorer_payload(ROOT, packed=False)
        fx = next((f for f in raw["fixtures"] if f["id"] == "handoffs-deps"), raw["fixtures"][0])

        cli_script = (
            engine_js
            + "\nconst fx = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const DATA = { fixtures: [fx] };\n"
            + "let nextTimerId = 1;\n"
            + "const activeTimers = new Map();\n"
            + "const scheduledDelays = [];\n"
            + "const canceledTimerIds = [];\n"
            + "globalThis.setTimeout = (fn, delay) => {\n"
            + "  const id = nextTimerId++;\n"
            + "  activeTimers.set(id, { fn, delay });\n"
            + "  scheduledDelays.push(delay);\n"
            + "  return id;\n"
            + "};\n"
            + "globalThis.clearTimeout = id => {\n"
            + "  if (activeTimers.has(id)) { activeTimers.delete(id); canceledTimerIds.push(id); }\n"
            + "};\n"
            + "const flushTimers = () => {\n"
            + "  const pending = Array.from(activeTimers.entries());\n"
            + "  activeTimers.clear();\n"
            + "  for (const [, entry] of pending) entry.fn();\n"
            + "};\n"
            + "const flushMicrotasks = async () => { await Promise.resolve(); await Promise.resolve(); };\n"
            + _inspector_ui_mock_dom_js()
            + ui_src
            + "\nconst click = n => { for (const fn of (n.listeners.click || [])) fn(); };\n"
            + "const findByClass = (root, clsName) => {\n"
            + "  const found = [];\n"
            + "  const walk = n => {\n"
            + "    if (!n || typeof n !== 'object') return;\n"
            + "    const c = (n.attrs && n.attrs.class) ? n.attrs.class.split(/\\s+/) : [];\n"
            + "    if (c.includes(clsName) || (n.classList && n.classList.contains(clsName))) found.push(n);\n"
            + "    for (const ch of (n.children || [])) walk(ch);\n"
            + "  };\n"
            + "  walk(root);\n"
            + "  return found;\n"
            + "};\n"
            + "const findByTag = (root, tagUpper) => {\n"
            + "  const found = [];\n"
            + "  const walk = n => {\n"
            + "    if (!n || typeof n !== 'object') return;\n"
            + "    if (n.tagName === tagUpper) found.push(n);\n"
            + "    for (const ch of (n.children || [])) walk(ch);\n"
            + "  };\n"
            + "  walk(root);\n"
            + "  return found;\n"
            + "};\n"
            + "async function run() {\n"
            + "  const statusLive = document.getElementById('inspectorStatusLive');\n"
            + "  const copyBtn = document.getElementById('inspectorCopyBtn');\n"
            + "  const clearBtn = document.getElementById('inspectorClearBtn');\n"
            + "  const copiedLog = [];\n"
            + "  Object.defineProperty(globalThis, 'navigator', {\n"
            + "    value: { clipboard: { writeText: async t => { copiedLog.push(t); } } },\n"
            + "    configurable: true, writable: true,\n"
            + "  });\n"
            + "  // 1. Clicking #inspectorCopyBtn when empty is a strict no-op.\n"
            + "  click(copyBtn);\n"
            + "  await flushMicrotasks();\n"
            + "  const emptyCopyCount = copiedLog.length;\n"
            + "  const emptyCopyLabel = copyBtn.textContent;\n"
            + "  const emptyCopyTimers = activeTimers.size;\n"
            + "  // 2. Load template -> test #inspectorCopyBtn populated, repeat-click cancel & re-announce, 1400ms reset.\n"
            + "  const tplSel = document.getElementById('inspector-template');\n"
            + "  const receiptPre = document.getElementById('inspectorReceiptPre');\n"
            + "  const compareSlider = document.getElementById('inspectorCompareSlider');\n"
            + "  tplSel.value = fx.id;\n"
            + "  for (const fn of (tplSel.listeners.change || [])) fn();\n"
            + "  const receiptPreText = receiptPre.textContent;\n"
            + "  click(copyBtn);\n"
            + "  await flushMicrotasks();\n"
            + "  const copiedReceiptText = copiedLog[0];\n"
            + "  const copyBtnLabel1 = copyBtn.textContent;\n"
            + "  const copyBtnLive1 = statusLive.textContent;\n"
            + "  const firstCopyTid = Array.from(activeTimers.keys())[0];\n"
            + "  click(copyBtn);\n"
            + "  await flushMicrotasks();\n"
            + "  const copyBtnLive2 = statusLive.textContent;\n"
            + "  const repeatCanceledFirst = canceledTimerIds.includes(firstCopyTid);\n"
            + "  flushTimers();\n"
            + "  const copyBtnResetLabel = copyBtn.textContent;\n"
            + "  // 3a. Scoped clearCopyTimersIn(rcptHint): slider input cancels only rcptBtns[0]'s timer, keeping copyBtn's timer active.\n"
            + "  const rcptHint = document.getElementById('inspectorReceiptHint');\n"
            + "  const rcptBtnsInit = findByClass(rcptHint, 'cli-copy-btn');\n"
            + "  click(copyBtn);\n"
            + "  await flushMicrotasks();\n"
            + "  const copyTidScoped = Array.from(activeTimers.keys())[0];\n"
            + "  click(rcptBtnsInit[0]);\n"
            + "  await flushMicrotasks();\n"
            + "  const rcptBtnInitLive = statusLive.textContent;\n"
            + "  const cliTidScoped = Array.from(activeTimers.keys()).find(id => id !== copyTidScoped);\n"
            + "  compareSlider.value = '1';\n"
            + "  for (const fn of (compareSlider.listeners.input || [])) fn();\n"
            + "  const scopedCanceledCliOnly = canceledTimerIds.includes(cliTidScoped) && activeTimers.has(copyTidScoped) && activeTimers.size === 1;\n"
            + "  // 3b. #inspectorReceiptHint Copy CLI buttons & Clear cancelling both #inspectorCopyBtn and dynamic .cli-copy-btn timers.\n"
            + "  const rcptBtns = findByClass(rcptHint, 'cli-copy-btn');\n"
            + "  const rcptCodes = findByTag(rcptHint, 'CODE').map(n => n.textContent);\n"
            + "  const expRcpt = buildReceiptVerifyCliHints(fx.path, 'local-inspector-receipt.json');\n"
            + "  click(rcptBtns[0]);\n"
            + "  await flushMicrotasks();\n"
            + "  const rcptBtn0Label = rcptBtns[0].textContent;\n"
            + "  const rcptBtn0Live = statusLive.textContent;\n"
            + "  const timersBeforeRcptClear = activeTimers.size;\n"
            + "  rcptBtns[0].focus();\n"
            + "  click(clearBtn);\n"
            + "  const timersAfterRcptClear = activeTimers.size;\n"
            + "  const clearFocusFromRcptHint = document.activeElement.id;\n"
            + "  // 4. Preview Series: #seriesSvgFrame region, appendTable <caption class='sr-only'>, #inspectorReplayHint CLI copy buttons.\n"
            + "  click(document.getElementById('inspectorPreviewSeriesBtn'));\n"
            + "  const seriesFrame = document.getElementById('seriesSvgFrame');\n"
            + "  const reportDetail = document.getElementById('inspectorReportDetail');\n"
            + "  const dynTables = findByTag(reportDetail, 'TABLE');\n"
            + "  const dynCaptionsOk = dynTables.length > 0 && dynTables.every(t => {\n"
            + "    const first = t.children[0];\n"
            + "    return first && first.tagName === 'CAPTION' && first.getAttribute('class') === 'sr-only' && first.textContent.trim().length > 0;\n"
            + "  });\n"
            + "  const replayHint = document.getElementById('inspectorReplayHint');\n"
            + "  const replayBtns = findByClass(replayHint, 'cli-copy-btn');\n"
            + "  const replayCodes = findByTag(replayHint, 'CODE').map(n => n.textContent);\n"
            + "  const replayIntro = typeof replayHint.children[0] === 'string' ? replayHint.children[0] : '';\n"
            + "  const samplePrev = buildSyntheticSamplePreview('series', fx);\n"
            + "  const expVerifyCmd = buildBundleVerifyCliHint(samplePrev.filename, null);\n"
            + "  const expReplayCmd = buildBundleReplayCliHint({ artifacts: [{ name: samplePrev.filename, valid: true, schema: REPORT_SCHEMA_BUNDLE_SERIES, parsed: samplePrev.payload }], lineage: {} }, [], {});\n"
            + "  // 5. Fallback copy: rejected clipboard -> execCommand ok, focus retained, ta removed & top='0'.\n"
            + "  Object.defineProperty(globalThis, 'navigator', {\n"
            + "    value: { clipboard: { writeText: async () => { throw new Error('blocked'); } } },\n"
            + "    configurable: true, writable: true,\n"
            + "  });\n"
            + "  let execCalls = 0;\n"
            + "  const capturedTaValues = [];\n"
            + "  const capturedTaTops = [];\n"
            + "  document.execCommand = cmd => {\n"
            + "    execCalls += 1;\n"
            + "    const ta = document.body.children[document.body.children.length - 1];\n"
            + "    if (ta) { capturedTaValues.push(ta.value); capturedTaTops.push(ta.style.top); }\n"
            + "    return cmd === 'copy';\n"
            + "  };\n"
            + "  replayBtns[0].focus();\n"
            + "  click(replayBtns[0]);\n"
            + "  await flushMicrotasks();\n"
            + "  const fbOkLabel = replayBtns[0].textContent;\n"
            + "  const fbOkFocusKept = document.activeElement === replayBtns[0];\n"
            + "  const fbOkBodyClean = document.body.children.length === 0;\n"
            + "  const fbOkLive = statusLive.textContent;\n"
            + "  // Verify 1400ms reset back to 'Copy CLI'.\n"
            + "  flushTimers();\n"
            + "  const cliResetLabel = replayBtns[0].textContent;\n"
            + "  // 6. Fallback copy: execCommand returns false -> 'Copy unavailable', live announcement, focus kept.\n"
            + "  document.execCommand = () => { execCalls += 1; return false; };\n"
            + "  replayBtns[1].focus();\n"
            + "  click(replayBtns[1]);\n"
            + "  await flushMicrotasks();\n"
            + "  const fbFailLabel = replayBtns[1].textContent;\n"
            + "  const fbFailLive = statusLive.textContent;\n"
            + "  const fbFailFocusKept = document.activeElement === replayBtns[1];\n"
            + "  const fbFailBodyClean = document.body.children.length === 0;\n"
            + "  // 7. Fallback copy: throwing execCommand STILL removes textarea from body & retains focus.\n"
            + "  document.execCommand = () => { execCalls += 1; throw new Error('exec boom'); };\n"
            + "  replayBtns[0].focus();\n"
            + "  click(replayBtns[0]);\n"
            + "  await flushMicrotasks();\n"
            + "  const fbThrowLabel = replayBtns[0].textContent;\n"
            + "  const fbThrowBodyClean = document.body.children.length === 0;\n"
            + "  const fbThrowFocusKept = document.activeElement === replayBtns[0];\n"
            + "  // 8. Non-tautological no-body fallback: reset replayBtns[0] to 'Copy CLI', then disable appendChild.\n"
            + "  flushTimers();\n"
            + "  const labelBeforeNoBody = replayBtns[0].textContent;\n"
            + "  const liveBeforeNoBody = statusLive.textContent;\n"
            + "  const execBeforeNoBody = execCalls;\n"
            + "  const savedAppend = document.body.appendChild;\n"
            + "  document.body.appendChild = null;\n"
            + "  click(replayBtns[0]);\n"
            + "  await flushMicrotasks();\n"
            + "  const fbNoBodyLabel = replayBtns[0].textContent;\n"
            + "  const fbNoBodyLive = statusLive.textContent;\n"
            + "  const execAfterNoBody = execCalls;\n"
            + "  document.body.appendChild = savedAppend;\n"
            + "  // 9. Synchronous file:// path (navigator.clipboard === undefined) with focus({preventScroll}) fallback.\n"
            + "  flushTimers();\n"
            + "  Object.defineProperty(globalThis, 'navigator', {\n"
            + "    value: { clipboard: undefined },\n"
            + "    configurable: true, writable: true,\n"
            + "  });\n"
            + "  document.execCommand = cmd => {\n"
            + "    execCalls += 1;\n"
            + "    const ta = document.body.children[document.body.children.length - 1];\n"
            + "    if (ta) capturedTaValues.push(ta.value);\n"
            + "    return cmd === 'copy';\n"
            + "  };\n"
            + "  let plainFocusCalls = 0;\n"
            + "  const origFocus1 = replayBtns[1].focus;\n"
            + "  replayBtns[1].focus = opts => {\n"
            + "    if (opts !== undefined) throw new TypeError('options unsupported');\n"
            + "    plainFocusCalls += 1;\n"
            + "    origFocus1();\n"
            + "  };\n"
            + "  replayBtns[1].focus();\n"
            + "  click(replayBtns[1]);\n"
            + "  const fileSyncLabel = replayBtns[1].textContent;\n"
            + "  const fileSyncFocusKept = document.activeElement === replayBtns[1];\n"
            + "  const fileSyncBodyClean = document.body.children.length === 0;\n"
            + "  replayBtns[1].focus = origFocus1;\n"
            + "  // 10. Post-Clear rejected clipboard promise no-op (both dynamic .cli-copy-btn and static #inspectorCopyBtn).\n"
            + "  let rejectDyn = null;\n"
            + "  Object.defineProperty(globalThis, 'navigator', {\n"
            + "    value: { clipboard: { writeText: () => new Promise((_, rej) => { rejectDyn = rej; }) } },\n"
            + "    configurable: true, writable: true,\n"
            + "  });\n"
            + "  click(replayBtns[0]);\n"
            + "  const execBeforeDynClear = execCalls;\n"
            + "  replayBtns[0].focus();\n"
            + "  click(clearBtn);\n"
            + "  const clearFocusFromReplayHint = document.activeElement.id;\n"
            + "  const timersAfterReplayClear = activeTimers.size;\n"
            + "  rejectDyn(new Error('late reject'));\n"
            + "  await flushMicrotasks();\n"
            + "  const postClearDynNoop = execCalls === execBeforeDynClear && activeTimers.size === 0 && statusLive.textContent === 'IDLE \\u2014 local data cleared';\n"
            + "  // Static #inspectorCopyBtn stays connected (hidden) after Clear -> readSeq guard blocks fallbackCopy().\n"
            + "  tplSel.value = fx.id;\n"
            + "  for (const fn of (tplSel.listeners.change || [])) fn();\n"
            + "  let rejectStatic = null;\n"
            + "  Object.defineProperty(globalThis, 'navigator', {\n"
            + "    value: { clipboard: { writeText: () => new Promise((_, rej) => { rejectStatic = rej; }) } },\n"
            + "    configurable: true, writable: true,\n"
            + "  });\n"
            + "  click(copyBtn);\n"
            + "  const execBeforeStaticClear = execCalls;\n"
            + "  click(clearBtn);\n"
            + "  rejectStatic(new Error('late static reject'));\n"
            + "  await flushMicrotasks();\n"
            + "  const postClearStaticNoop = execCalls === execBeforeStaticClear && copyBtn.textContent === 'Copy JSON Receipt' && activeTimers.size === 0 && statusLive.textContent === 'IDLE \\u2014 local data cleared';\n"
            + "  // 11. activateHandoffDoc() via #inspectorValidateBtn or single-file handoffs/1 drop immediately resets #inspectorCopyBtn idle label.\n"
            + "  Object.defineProperty(globalThis, 'navigator', {\n"
            + "    value: { clipboard: { writeText: async () => {} } },\n"
            + "    configurable: true, writable: true,\n"
            + "  });\n"
            + "  const validateBtn = document.getElementById('inspectorValidateBtn');\n"
            + "  const fileInput = document.getElementById('inspector-file');\n"
            + "  const resultsWrap = document.getElementById('inspectorResults');\n"
            + "  tplSel.value = fx.id;\n"
            + "  for (const fn of (tplSel.listeners.change || [])) fn();\n"
            + "  click(copyBtn);\n"
            + "  await flushMicrotasks();\n"
            + "  const validateResetBefore = copyBtn.textContent;\n"
            + "  const validateResetTimersBefore = activeTimers.size;\n"
            + "  click(validateBtn);\n"
            + "  const validateResetAfter = copyBtn.textContent;\n"
            + "  const validateResetTimersAfter = activeTimers.size;\n"
            + "  flushTimers();\n"
            + "  const validateResetAfterFlush = copyBtn.textContent;\n"
            + "  const handoffsBytes = new TextEncoder().encode(JSON.stringify({ schema: AUDIT_SCHEMA_ID, scenarios: fx.scenarios }) + '\\n');\n"
            + "  const mkHandoffBuf = () => handoffsBytes.buffer.slice(handoffsBytes.byteOffset, handoffsBytes.byteOffset + handoffsBytes.byteLength);\n"
            + "  click(copyBtn);\n"
            + "  await flushMicrotasks();\n"
            + "  const dropResetBefore = copyBtn.textContent;\n"
            + "  fileInput.files = [{ name: 'drop-handoffs.json', size: handoffsBytes.byteLength, arrayBuffer: async () => mkHandoffBuf() }];\n"
            + "  for (const fn of (fileInput.listeners.change || [])) fn();\n"
            + "  await flushMicrotasks();\n"
            + "  const dropResetAfter = copyBtn.textContent;\n"
            + "  const dropResetTimersAfter = activeTimers.size;\n"
            + "  // 12. Independent copySeq + stale-resolved .then() guard when readSeq does NOT change after click and copyBtn stays connected/visible.\n"
            + "  let resolveAb = null;\n"
            + "  let resolveClip = null;\n"
            + "  fileInput.files = [{ name: 'deferred-handoffs.json', size: handoffsBytes.byteLength, arrayBuffer: () => new Promise(r => { resolveAb = r; }) }];\n"
            + "  for (const fn of (fileInput.listeners.change || [])) fn();\n"
            + "  Object.defineProperty(globalThis, 'navigator', {\n"
            + "    value: { clipboard: { writeText: () => new Promise(r => { resolveClip = r; }) } },\n"
            + "    configurable: true, writable: true,\n"
            + "  });\n"
            + "  click(copyBtn);\n"
            + "  resolveAb(mkHandoffBuf());\n"
            + "  await flushMicrotasks();\n"
            + "  const copySeqStillVisible = !resultsWrap.classList.contains('hidden') && copyBtn.isConnected !== false && copyBtn.closest('.hidden,[hidden]') === null;\n"
            + "  resolveClip();\n"
            + "  await flushMicrotasks();\n"
            + "  const copySeqStaleThenLabel = copyBtn.textContent;\n"
            + "  const copySeqStaleThenTimers = activeTimers.size;\n"
            + "  process.stdout.write(JSON.stringify({\n"
            + "    emptyCopyCount, emptyCopyLabel, emptyCopyTimers,\n"
            + "    receiptPreText, copiedReceiptText, scopedCanceledCliOnly,\n"
            + "    copyBtnLabel1, copyBtnLive1, copyBtnLive2, repeatCanceledFirst, copyBtnResetLabel,\n"
            + "    rcptCodes, expRcpt: [expRcpt.withHandoffs, expRcpt.standalone],\n"
            + "    rcptAria: rcptBtns.map(b => b.getAttribute('aria-label')),\n"
            + "    copiedLogCount: copiedLog.length, copiedRcptCli: copiedLog[copiedLog.length - 1],\n"
            + "    rcptBtnInitLive, rcptBtn0Label, rcptBtn0Live, timersBeforeRcptClear, timersAfterRcptClear, clearFocusFromRcptHint,\n"
            + "    seriesClass: seriesFrame.getAttribute('class'), seriesRole: seriesFrame.getAttribute('role'), seriesTabIndex: seriesFrame.getAttribute('tabindex'), seriesAria: seriesFrame.getAttribute('aria-label'),\n"
            + "    dynTableCount: dynTables.length, dynCaptionsOk,\n"
            + "    replayCodes, expReplay: [expVerifyCmd, expReplayCmd], replayAria: replayBtns.map(b => b.getAttribute('aria-label')), replayIntro,\n"
            + "    execCalls, capturedTaValues, capturedTaTops,\n"
            + "    fbOkLabel, fbOkFocusKept, fbOkBodyClean, fbOkLive, cliResetLabel,\n"
            + "    fbFailLabel, fbFailLive, fbFailFocusKept, fbFailBodyClean,\n"
            + "    fbThrowLabel, fbThrowBodyClean, fbThrowFocusKept,\n"
            + "    labelBeforeNoBody, liveBeforeNoBody, fbNoBodyLabel, fbNoBodyLive, noBodySkippedExec: execAfterNoBody === execBeforeNoBody,\n"
            + "    fileSyncLabel, fileSyncFocusKept, fileSyncBodyClean, plainFocusCalls,\n"
            + "    clearFocusFromReplayHint, timersAfterReplayClear, postClearDynNoop, postClearStaticNoop,\n"
            + "    validateResetBefore, validateResetTimersBefore, validateResetAfter, validateResetTimersAfter, validateResetAfterFlush,\n"
            + "    dropResetBefore, dropResetAfter, dropResetTimersAfter,\n"
            + "    copySeqStillVisible, copySeqStaleThenLabel, copySeqStaleThenTimers,\n"
            + "    allDelays1400: scheduledDelays.length > 0 && scheduledDelays.every(d => d === 1400),\n"
            + "  }));\n"
            + "}\n"
            + "run();\n"
        )
        proc = _node_harness.run_node_script(cli_script, stdin_text=json.dumps(fx))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)
        self.assertEqual(res["emptyCopyCount"], 0)
        self.assertEqual(res["emptyCopyLabel"], "Copy JSON Receipt")
        self.assertEqual(res["emptyCopyTimers"], 0)
        self.assertEqual(res["copiedLogCount"], 5)
        self.assertEqual(res["copiedReceiptText"], res["receiptPreText"])
        self.assertEqual(json.loads(res["copiedReceiptText"])["schema"], eri.SCHEMA_LOCAL_INSPECTOR_RECEIPT)
        self.assertIs(res["scopedCanceledCliOnly"], True)
        self.assertEqual(res["copyBtnLabel1"], "Copied Receipt")
        self.assertEqual(res["copyBtnLive1"], "Copied JSON receipt to clipboard")
        self.assertNotEqual(res["copyBtnLive2"], res["copyBtnLive1"])
        self.assertEqual(res["copyBtnLive2"].strip(), "Copied JSON receipt to clipboard")
        self.assertIs(res["repeatCanceledFirst"], True)
        self.assertEqual(res["copyBtnResetLabel"], "Copy JSON Receipt")
        self.assertEqual(res["rcptCodes"], res["expRcpt"])
        self.assertEqual(
            res["rcptAria"],
            ["Copy CLI verify command with handoffs", "Copy CLI standalone verify command"],
        )
        self.assertEqual(res["copiedRcptCli"], res["expRcpt"][0])
        self.assertEqual(res["rcptBtnInitLive"], "Copied CLI to clipboard")
        self.assertEqual(res["rcptBtn0Label"], "Copied CLI")
        self.assertNotEqual(res["rcptBtn0Live"], res["rcptBtnInitLive"])
        self.assertEqual(res["rcptBtn0Live"].strip(), "Copied CLI to clipboard")
        self.assertEqual(res["timersBeforeRcptClear"], 2)
        self.assertEqual(res["timersAfterRcptClear"], 0)
        self.assertEqual(res["clearFocusFromRcptHint"], "inspectorClearBtn")
        self.assertIn("svg-frame", (res["seriesClass"] or "").split())
        self.assertEqual(res["seriesRole"], "region")
        self.assertEqual(res["seriesTabIndex"], "0")
        self.assertEqual(res["seriesAria"], "Multi-step metric trajectory plot")
        self.assertGreaterEqual(res["dynTableCount"], 3)
        self.assertIs(res["dynCaptionsOk"], True)
        self.assertEqual(res["replayCodes"], res["expReplay"])
        self.assertEqual(
            res["replayAria"],
            ["Copy CLI bundle verify command", "Copy CLI replay command"],
        )
        self.assertIn(
            "For cryptographic deterministic --replay verification, bundle diffing, series analysis, or stress-fuzz checking against unmodified Python engines, run locally:",
            res["replayIntro"],
        )
        self.assertEqual(res["execCalls"], 4)
        self.assertEqual(res["capturedTaValues"], [res["expReplay"][0], res["expReplay"][1]])
        self.assertEqual(res["capturedTaTops"], ["0"])
        self.assertEqual(res["fbOkLabel"], "Copied CLI")
        self.assertIs(res["fbOkFocusKept"], True)
        self.assertIs(res["fbOkBodyClean"], True)
        self.assertEqual(res["fbOkLive"], "Copied CLI to clipboard")
        self.assertEqual(res["cliResetLabel"], "Copy CLI")
        self.assertEqual(res["fbFailLabel"], "Copy unavailable")
        self.assertEqual(res["fbFailLive"].strip(), "Clipboard copy unavailable; select text to copy")
        self.assertIs(res["fbFailFocusKept"], True)
        self.assertIs(res["fbFailBodyClean"], True)
        self.assertEqual(res["fbThrowLabel"], "Copy unavailable")
        self.assertIs(res["fbThrowBodyClean"], True)
        self.assertIs(res["fbThrowFocusKept"], True)
        self.assertEqual(res["labelBeforeNoBody"], "Copy CLI")
        self.assertEqual(res["fbNoBodyLabel"], "Copy unavailable")
        self.assertNotEqual(res["fbNoBodyLive"], res["liveBeforeNoBody"])
        self.assertEqual(res["fbNoBodyLive"].strip(), "Clipboard copy unavailable; select text to copy")
        self.assertIs(res["noBodySkippedExec"], True)
        self.assertEqual(res["fileSyncLabel"], "Copied CLI")
        self.assertIs(res["fileSyncFocusKept"], True)
        self.assertIs(res["fileSyncBodyClean"], True)
        self.assertGreaterEqual(res["plainFocusCalls"], 2)
        self.assertEqual(res["clearFocusFromReplayHint"], "inspectorClearBtn")
        self.assertEqual(res["timersAfterReplayClear"], 0)
        self.assertIs(res["postClearDynNoop"], True)
        self.assertIs(res["postClearStaticNoop"], True)
        self.assertEqual(res["validateResetBefore"], "Copied Receipt")
        self.assertEqual(res["validateResetTimersBefore"], 1)
        self.assertEqual(res["validateResetAfter"], "Copy JSON Receipt")
        self.assertEqual(res["validateResetTimersAfter"], 0)
        self.assertEqual(res["validateResetAfterFlush"], "Copy JSON Receipt")
        self.assertEqual(res["dropResetBefore"], "Copied Receipt")
        self.assertEqual(res["dropResetAfter"], "Copy JSON Receipt")
        self.assertEqual(res["dropResetTimersAfter"], 0)
        self.assertIs(res["copySeqStillVisible"], True)
        self.assertEqual(res["copySeqStaleThenLabel"], "Copy JSON Receipt")
        self.assertEqual(res["copySeqStaleThenTimers"], 0)
        self.assertIs(res["allDelays1400"], True)

    @unittest.skipUnless(shutil.which("node"), "node not available for host-path, bundle-cap, and error-truncation test")
    def test_explorer_inspector_host_path_bundle_cap_and_error_truncation(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        engine_js = _extract_audit_engine_js(html)
        ui_src = eri.compact_js(eri.REPORT_INSPECTOR_UI_JS)
        raw = be.collect_explorer_payload(ROOT, packed=False)
        fx = next((f for f in raw["fixtures"] if f["id"] == "handoffs-deps"), raw["fixtures"][0])
        h_raw = (ROOT / "handoffs.json").read_bytes()
        h_doc = strict_inputs.parse_strict_json(h_raw, "handoffs.json")
        h_sha = hashlib.sha256(h_raw).hexdigest()
        ql_sha = hashlib.sha256((ROOT / "queue_lifecycle.py").read_bytes()).hexdigest()
        strict_audit_obj = {
            "schema": ql.STRICT_AUDIT_SCHEMA,
            "data_kind": "synthetic",
            "audit_module_ref": "audit.py",
            "input": {"name": "handoffs.json", "sha256": h_sha, "bytes": len(h_raw)},
            "generator": {"name": "queue_lifecycle.py", "version": ql.GENERATOR_VERSION, "sha256": ql_sha},
            "audits": audit.audit_document(h_doc),
            "authorizes": [],
            "bg_gates_status": "BG-001..015 UNRESOLVED",
            **cli_hygiene.FAIL_CLOSED_FLAGS,
        }
        payload_in = {
            "fx": fx,
            "handoffsText": h_raw.decode("utf-8"),
            "strictAuditText": json.dumps(strict_audit_obj, sort_keys=True, indent=2) + "\n",
            "bareHostCases": [
                {"raw": "/" + "home/alice", "expDisp": "<redacted>"},
                {"raw": "/" + "home/\ufeffalice", "expDisp": "<redacted>"},
                {"raw": "/" + "Users/alice", "expDisp": "<redacted>"},
                {"raw": "C:\\" + "Users\\alice", "expDisp": "<redacted>"},
                {"raw": "\\\\wsl.localhost\\Ubuntu\\" + "home\\alice", "expDisp": "<redacted>"},
                {"raw": "\\" + "Users\\alice", "expDisp": "<redacted>"},
                {"raw": "\\" + "home\\alice", "expDisp": "<redacted>"},
                {"raw": "foo\x00bar", "expDisp": "<invalid-path>"},
                {"rawUnits": [ord(c) for c in ("/" + "ho\ud800me/alice")], "expDisp": "<invalid-path>"},
                {"raw": "/", "expDisp": "<file>"},
            ],
        }

        script = (
            engine_js
            + "\nconst inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const DATA = { fixtures: [inp.fx] };\n"
            + _inspector_ui_mock_dom_js()
            + ui_src
            + "\nconst enc = new TextEncoder();\n"
            + "const click = n => { for (const fn of (n.listeners.click || [])) fn(); };\n"
            + "const flushMicrotasks = async () => { await Promise.resolve(); await Promise.resolve(); await Promise.resolve(); };\n"
            + "const findByTag = (root, tagUpper) => {\n"
            + "  const found = [];\n"
            + "  const walk = n => {\n"
            + "    if (!n || typeof n !== 'object') return;\n"
            + "    if (n.tagName === tagUpper) found.push(n);\n"
            + "    for (const ch of (n.children || [])) walk(ch);\n"
            + "  };\n"
            + "  walk(root);\n"
            + "  return found;\n"
            + "};\n"
            + "const mkFile = (name, bytes, withSize) => {\n"
            + "  const f = { name, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) };\n"
            + "  if (withSize !== false) f.size = bytes.byteLength;\n"
            + "  return f;\n"
            + "};\n"
            + "async function run() {\n"
            + "  const fileInput = document.getElementById('inspector-file');\n"
            + "  const clearBtn = document.getElementById('inspectorClearBtn');\n"
            + "  const replayHint = document.getElementById('inspectorReplayHint');\n"
            + "  const rcptHint = document.getElementById('inspectorReceiptHint');\n"
            + "  const rcptPre = document.getElementById('inspectorReceiptPre');\n"
            + "  const errBox = document.getElementById('inspectorErrorBox');\n"
            + "  const statusBadge = document.getElementById('inspectorStatusBadge');\n"
            + "  const bytesEl = document.getElementById('inspectorBytes');\n"
            + "  const resultsWrap = document.getElementById('inspectorResults');\n"
            + "  const prevExport = buildSyntheticSamplePreview('export', inp.fx);\n"
            + "  const exportBytes = enc.encode(JSON.stringify(prevExport.payload, null, 2) + '\\n');\n"
            + "  const handoffsBytes = enc.encode(inp.handoffsText);\n"
            + "  const strictAuditBytes = enc.encode(inp.strictAuditText);\n"
            + "  // 1. Bare host paths (Unix, macOS, Windows, UNC/WSL, backslash) & sentinels (NUL, '/') NEVER leak\n"
            + "  //    usernames or sentinel filenames into #inspectorReplayHint, #inspectorReceiptHint, downloads, or receipts.\n"
            + "  const hostChecks = [];\n"
            + "  for (const hc of inp.bareHostCases) {\n"
            + "    const rawHost = hc.rawUnits ? String.fromCharCode(...hc.rawUnits) : hc.raw;\n"
            + "    click(clearBtn);\n"
            + "    fileInput.files = [mkFile(rawHost, exportBytes)];\n"
            + "    for (const fn of (fileInput.listeners.change || [])) fn();\n"
            + "    await flushMicrotasks();\n"
            + "    const replayCodes = findByTag(replayHint, 'CODE').map(n => n.textContent);\n"
            + "    const vRes = verifyReportBundle([{ name: rawHost, bytes: exportBytes }], {});\n"
            + "    const sel = selectDownloadableArtifact({ res: vRes, reportItems: [{ name: rawHost, bytes: exportBytes }], isSyntheticPreview: false }, 0);\n"
            + "    click(clearBtn);\n"
            + "    // Standalone handoffs/1 file with bare host / sentinel name.\n"
            + "    fileInput.files = [mkFile(rawHost, handoffsBytes)];\n"
            + "    for (const fn of (fileInput.listeners.change || [])) fn();\n"
            + "    await flushMicrotasks();\n"
            + "    const rcptCodes = findByTag(rcptHint, 'CODE').map(n => n.textContent);\n"
            + "    const rcptParsed = JSON.parse(rcptPre.textContent);\n"
            + "    click(clearBtn);\n"
            + "    // Co-drop non-export strict-audit/1 + handoffs/1 to exercise buildBundleReplayCliHint() else branch.\n"
            + "    fileInput.files = [mkFile(rawHost, strictAuditBytes), mkFile(rawHost, handoffsBytes)];\n"
            + "    for (const fn of (fileInput.listeners.change || [])) fn();\n"
            + "    await flushMicrotasks();\n"
            + "    const codropReplayCodes = findByTag(replayHint, 'CODE').map(n => n.textContent);\n"
            + "    hostChecks.push({\n"
            + "      rawHost,\n"
            + "      expDisp: hc.expDisp,\n"
            + "      dispName: vRes.artifacts[0].name,\n"
            + "      dlFilename: sel ? sel.filename : null,\n"
            + "      replayCodes,\n"
            + "      rcptCodes,\n"
            + "      codropReplayCodes,\n"
            + "      rcptSourceName: rcptParsed.source_name,\n"
            + "    });\n"
            + "  }\n"
            + "  // 2a. Cumulative > 16 MiB (5 x 4 MiB = 20 MiB) rejects fail-closed BEFORE reading bytes.\n"
            + "  click(clearBtn);\n"
            + "  let readCalled = 0;\n"
            + "  const fourMiB = 4 * 1024 * 1024;\n"
            + "  fileInput.files = Array.from({ length: 5 }, (_, i) => ({\n"
            + "    name: 'part-' + i + '.json',\n"
            + "    size: fourMiB,\n"
            + "    arrayBuffer: async () => { readCalled += 1; return new ArrayBuffer(fourMiB); },\n"
            + "  }));\n"
            + "  for (const fn of (fileInput.listeners.change || [])) fn();\n"
            + "  await flushMicrotasks();\n"
            + "  const preCapStatus = statusBadge.textContent;\n"
            + "  const preCapErr = errBox.textContent;\n"
            + "  const preCapBytes = bytesEl.textContent;\n"
            + "  const preCapReadCalled = readCalled;\n"
            + "  // 2b. Clear back to IDLE, then test post-Promise.all cumulative > 16 MiB rejection when file.size is absent.\n"
            + "  click(clearBtn);\n"
            + "  const clearedBeforePostCap = statusBadge.textContent;\n"
            + "  const errBeforePostCap = errBox.textContent;\n"
            + "  let postReadCalled = 0;\n"
            + "  const postBuf = new ArrayBuffer(fourMiB);\n"
            + "  fileInput.files = Array.from({ length: 5 }, (_, i) => ({\n"
            + "    name: 'nosize-' + i + '.json',\n"
            + "    arrayBuffer: async () => { postReadCalled += 1; return postBuf; },\n"
            + "  }));\n"
            + "  for (const fn of (fileInput.listeners.change || [])) fn();\n"
            + "  await flushMicrotasks();\n"
            + "  const postCapStatus = statusBadge.textContent;\n"
            + "  const postCapErr = errBox.textContent;\n"
            + "  const postCapBytes = bytesEl.textContent;\n"
            + "  // 2c. Sequential inspectSingleBytes() linking rejecting cumulative prior + new handoffs > 16 MiB.\n"
            + "  click(clearBtn);\n"
            + "  const bundlePanel = document.getElementById('inspectorBundlePanel');\n"
            + "  const padLen = Math.max(0, 4194000 - strictAuditBytes.byteLength);\n"
            + "  const paddedAuditBytes = enc.encode(inp.strictAuditText + ' '.repeat(padLen));\n"
            + "  fileInput.files = Array.from({ length: 4 }, (_, i) => mkFile('audit-' + i + '.json', paddedAuditBytes));\n"
            + "  for (const fn of (fileInput.listeners.change || [])) fn();\n"
            + "  await flushMicrotasks();\n"
            + "  const seqPriorStatus = statusBadge.textContent;\n"
            + "  const seqPriorBundleVisible = !bundlePanel.classList.contains('hidden');\n"
            + "  const paddedHandoffsBytes = enc.encode(inp.handoffsText + ' '.repeat(3000));\n"
            + "  fileInput.files = [mkFile('handoffs.json', paddedHandoffsBytes)];\n"
            + "  for (const fn of (fileInput.listeners.change || [])) fn();\n"
            + "  await flushMicrotasks();\n"
            + "  const seqCapStatus = statusBadge.textContent;\n"
            + "  const seqCapErr = errBox.textContent;\n"
            + "  const seqCapBytes = bytesEl.textContent;\n"
            + "  const seqResultsHidden = resultsWrap.classList.contains('hidden');\n"
            + "  const seqBundleHidden = bundlePanel.classList.contains('hidden');\n"
            + "  // 3. verifyReportArtifactBytes propagates errors_truncated and UI appends truncation notice.\n"
            + "  const badJobs = [];\n"
            + "  for (let i = 0; i < 65; i++) badJobs.push({ job_id: 'BAD_' + i });\n"
            + "  const manyErrObj = {\n"
            + "    schema: REPORT_SCHEMA_STRICT_AUDIT,\n"
            + "    audits: [{ scenario: 's0', job_count: 65, jobs: badJobs, summary: {}, review_queue: [], dependency_issues: [] }],\n"
            + "  };\n"
            + "  const manyErrText = JSON.stringify(manyErrObj) + '\\n';\n"
            + "  const manyErrBytes = enc.encode(manyErrText);\n"
            + "  const artRes = verifyReportArtifactBytes(manyErrBytes, 'many-errs.json');\n"
            + "  const jsonArea = document.getElementById('inspector-json');\n"
            + "  jsonArea.value = manyErrText;\n"
            + "  for (const fn of (document.getElementById('inspectorValidateBtn').listeners.click || [])) fn();\n"
            + "  const uiTruncErrText = errBox.textContent;\n"
            + "  process.stdout.write(JSON.stringify({\n"
            + "    hostChecks,\n"
            + "    preCapStatus, preCapErr, preCapBytes, preCapReadCalled,\n"
            + "    clearedBeforePostCap, errBeforePostCap, postReadCalled, postCapStatus, postCapErr, postCapBytes,\n"
            + "    seqPriorStatus, seqPriorBundleVisible, seqCapStatus, seqCapErr, seqCapBytes, seqResultsHidden, seqBundleHidden,\n"
            + "    artErrorsTruncated: artRes.errors_truncated,\n"
            + "    artErrCount: artRes.errors.length,\n"
            + "    uiTruncErrText,\n"
            + "  }));\n"
            + "}\n"
            + "run();\n"
        )
        proc = _node_harness.run_node_script(script, stdin_text=json.dumps(payload_in))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)

        for hc in res["hostChecks"]:
            with self.subTest(bare_host_name=hc["rawHost"]):
                self.assertEqual(hc["dispName"], hc["expDisp"])
                self.assertEqual(hc["dlFilename"], "selected-report.json")
                self.assertEqual(hc["rcptSourceName"], "local-handoffs.json")
                self.assertEqual(len(hc["replayCodes"]), 2)
                self.assertEqual(len(hc["rcptCodes"]), 2)
                self.assertEqual(len(hc["codropReplayCodes"]), 2)
                self.assertEqual(
                    hc["codropReplayCodes"][0],
                    "python3 -B explorer_report_verify.py verify report.json --handoffs handoffs.json --json",
                )
                self.assertEqual(
                    hc["codropReplayCodes"][1],
                    "python3 -B artifact_bundle_verify.py verify report.json --handoffs handoffs.json --replay",
                )
                for cmd in hc["replayCodes"] + hc["rcptCodes"] + hc["codropReplayCodes"]:
                    low = cmd.lower()
                    self.assertNotIn("alice", low, cmd)
                    self.assertNotIn("invalid-path.json", low, cmd)
                    self.assertNotIn("file.json", low, cmd)
                    self.assertNotIn("foobar.json", low, cmd)

        self.assertEqual(res["preCapStatus"], "REJECTED")
        self.assertIn("[too_large]", res["preCapErr"])
        self.assertIn("16777216", res["preCapErr"])
        self.assertIn("B total)", res["preCapBytes"])
        self.assertEqual(res["preCapReadCalled"], 0)
        self.assertEqual(res["clearedBeforePostCap"], "IDLE")
        self.assertEqual(res["errBeforePostCap"], "")
        self.assertEqual(res["postReadCalled"], 5)
        self.assertEqual(res["postCapStatus"], "REJECTED")
        self.assertIn("[too_large]", res["postCapErr"])
        self.assertIn("16777216", res["postCapErr"])
        self.assertIn("B total)", res["postCapBytes"])
        self.assertEqual(res["seqPriorStatus"], "VALID")
        self.assertIs(res["seqPriorBundleVisible"], True)
        self.assertEqual(res["seqCapStatus"], "REJECTED")
        self.assertIn("[too_large]", res["seqCapErr"])
        self.assertIn("16777216", res["seqCapErr"])
        self.assertIn("B total)", res["seqCapBytes"])
        self.assertIs(res["seqResultsHidden"], True)
        self.assertIs(res["seqBundleHidden"], True)
        self.assertIs(res["artErrorsTruncated"], True)
        self.assertEqual(res["artErrCount"], 50)
        self.assertIn("... (additional errors truncated)", res["uiTruncErrText"])

    @unittest.skipUnless(shutil.which("node"), "node not available for slider aria-valuetext & themeToggle test")
    def test_explorer_sliders_aria_valuetext_and_theme_toggle_announcement(self):
        import explorer_assets as ea
        import explorer_sections_ui as esu

        html = INDEX_HTML.read_text(encoding="utf-8")
        # WCAG 2.5.3 Label in Name on #themeToggle + <output aria-hidden="true"> outside <label> on all 4 sliders.
        self.assertIn(
            'id="themeToggle" class="theme-btn" type="button" aria-label="Theme: Auto — toggle color theme">Theme: Auto</button>',
            html,
        )
        for slider_id, out_id, label_txt in (
            ("compareSlider", "compareVal", "--compare-from"),
            ("asOfSlider", "asOfVal", "--as-of"),
            ("inspectorCompareSlider", "inspectorCompareVal", "--compare-from"),
            ("inspectorAsOfSlider", "inspectorAsOfVal", "--as-of"),
        ):
            self.assertIn(
                f'<div class="range-label"><label for="{slider_id}">{label_txt}</label><output id="{out_id}" class="mono" aria-hidden="true">',
                html,
            )
            self.assertNotIn(f'<label class="range-label" for="{slider_id}"', html)

        engine_js = _extract_audit_engine_js(html)
        ui_src = eri.compact_js(eri.REPORT_INSPECTOR_UI_JS)
        sec1_marker = "// Section 2: 72-Hour Post-Storm Carryover"
        self.assertIn(sec1_marker, esu.EXPLORER_UI_JS)
        sec1_src = eri.compact_js(esu.EXPLORER_UI_JS.split(sec1_marker, 1)[0])
        raw = be.collect_explorer_payload(ROOT, packed=False)
        packed = be.pack_explorer_payload(raw)
        h_raw = (ROOT / "handoffs-with-dependencies.json").read_bytes()

        # Execute Section 1 scrubber sliders, Section 10 inspector sliders, AND #themeToggle
        # in Node: initial load, preset click, fixture/scenario switches, cross-clamping input,
        # #inspectorSteadyBtn, <output> parity, Clear reset, and 4th themeToggle wrap-around.
        script = (
            "const inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + _inspector_ui_mock_dom_js()
            + "\nconst explorerDataNode = makeNode('script', 'explorer-data');\n"
            + "explorerDataNode.textContent = JSON.stringify(inp.packed);\n"
            + "const presetBtnsHost = makeNode('div', 'presetButtons');\n"
            + "presetBtnsHost.querySelectorAll = () => presetBtnsHost.children.filter(c => c && c.tagName === 'BUTTON');\n"
            + "const themeBtn = document.getElementById('themeToggle');\n"
            + "const themeStatus = document.getElementById('themeStatus');\n"
            + "const schemeMeta = { attrs: {}, setAttribute(k, v) { this.attrs[k] = String(v); } };\n"
            + "document.querySelector = sel => sel.includes('color-scheme') ? schemeMeta : null;\n"
            + "document.documentElement.attrs = {};\n"
            + "document.documentElement.setAttribute = function(k, v) { this.attrs[k] = String(v); };\n"
            + "document.documentElement.removeAttribute = function(k) { delete this.attrs[k]; };\n"
            + ea.BEFORE_ENGINE_JS + "\n})();\n"
            + "const initialThemeStatus = themeStatus.textContent;\n"
            + "const themeLog = [];\n"
            + "for (let i = 0; i < 4; i++) {\n"
            + "  for (const fn of (themeBtn.listeners.click || [])) fn();\n"
            + "  themeLog.push({ btn: themeBtn.textContent, ariaLabel: themeBtn.attrs['aria-label'], status: themeStatus.textContent, attr: document.documentElement.attrs['data-theme'] || null, meta: schemeMeta.attrs.content });\n"
            + "}\n"
            + engine_js + "\n"
            + sec1_src + "\n"
            + ui_src + "\n"
            + "const snapSec1 = () => ({\n"
            + "  cmpVal: document.getElementById('compareVal').textContent,\n"
            + "  asOfVal: document.getElementById('asOfVal').textContent,\n"
            + "  cmpAria: document.getElementById('compareSlider').attrs['aria-valuetext'],\n"
            + "  asOfAria: document.getElementById('asOfSlider').attrs['aria-valuetext'],\n"
            + "});\n"
            + "const sec1Init = snapSec1();\n"
            + "// Click 2nd preset button on initial fixture (handoffs-delayed: 41 -> 42).\n"
            + "const pBtns0 = presetButtons.querySelectorAll('button');\n"
            + "for (const fn of (pBtns0[1].listeners.click || [])) fn();\n"
            + "const sec1Preset = snapSec1();\n"
            + "// Switch fixture to handoffs-deps (default preset 45 -> 46) and switch scenario.\n"
            + "const fxSel = document.getElementById('fixtureSelect');\n"
            + "const scSel = document.getElementById('scenarioSelect');\n"
            + "fxSel.value = 'handoffs-deps';\n"
            + "for (const fn of (fxSel.listeners.change || [])) fn();\n"
            + "const sec1FxSwitch = snapSec1();\n"
            + "scSel.value = scSel.children[1].attrs.value;\n"
            + "for (const fn of (scSel.listeners.change || [])) fn();\n"
            + "const sec1ScSwitch = snapSec1();\n"
            + "// Cross-clamp compareSlider > asOfSlider, then asOfSlider < compareSlider.\n"
            + "const s1Cmp = document.getElementById('compareSlider'), s1AsOf = document.getElementById('asOfSlider');\n"
            + "s1Cmp.value = '52';\n"
            + "for (const fn of (s1Cmp.listeners.input || [])) fn();\n"
            + "const sec1ClampUp = snapSec1();\n"
            + "s1AsOf.value = '18';\n"
            + "for (const fn of (s1AsOf.listeners.input || [])) fn();\n"
            + "const sec1ClampDown = snapSec1();\n"
            + "// Section 10 inspector sliders.\n"
            + "const enc = new TextEncoder();\n"
            + "const fileInput = document.getElementById('inspector-file');\n"
            + "const hBytes = enc.encode(inp.handoffsText);\n"
            + "fileInput.files = [{ name: 'handoffs.json', size: hBytes.byteLength, arrayBuffer: async () => hBytes.buffer.slice(hBytes.byteOffset, hBytes.byteOffset + hBytes.byteLength) }];\n"
            + "const snapSec10 = () => ({\n"
            + "  cmpVal: document.getElementById('inspectorCompareVal').textContent,\n"
            + "  asOfVal: document.getElementById('inspectorAsOfVal').textContent,\n"
            + "  cmpAria: document.getElementById('inspectorCompareSlider').attrs['aria-valuetext'],\n"
            + "  asOfAria: document.getElementById('inspectorAsOfSlider').attrs['aria-valuetext'],\n"
            + "});\n"
            + "async function run() {\n"
            + "  for (const fn of (fileInput.listeners.change || [])) fn();\n"
            + "  await new Promise(r => setImmediate(r));\n"
            + "  const afterLoad = snapSec10();\n"
            + "  const inspScSel = document.getElementById('inspectorScenarioSelect');\n"
            + "  inspScSel.value = '1';\n"
            + "  for (const fn of (inspScSel.listeners.change || [])) fn();\n"
            + "  const afterScSwitch = snapSec10();\n"
            + "  const cmpS = document.getElementById('inspectorCompareSlider');\n"
            + "  const asOfS = document.getElementById('inspectorAsOfSlider');\n"
            + "  cmpS.value = '12';\n"
            + "  for (const fn of (cmpS.listeners.input || [])) fn();\n"
            + "  asOfS.value = '41';\n"
            + "  for (const fn of (asOfS.listeners.input || [])) fn();\n"
            + "  const afterInput = snapSec10();\n"
            + "  cmpS.value = '50';\n"
            + "  for (const fn of (cmpS.listeners.input || [])) fn();\n"
            + "  const afterClampUp = snapSec10();\n"
            + "  asOfS.value = '20';\n"
            + "  for (const fn of (asOfS.listeners.input || [])) fn();\n"
            + "  const afterClampDown = snapSec10();\n"
            + "  for (const fn of (document.getElementById('inspectorSteadyBtn').listeners.click || [])) fn();\n"
            + "  const afterSteady = snapSec10();\n"
            + "  for (const fn of (document.getElementById('inspectorClearBtn').listeners.click || [])) fn();\n"
            + "  const afterClear = snapSec10();\n"
            + "  process.stdout.write(JSON.stringify({\n"
            + "    initialThemeStatus, themeLog,\n"
            + "    sec1Init, sec1Preset, sec1FxSwitch, sec1ScSwitch, sec1ClampUp, sec1ClampDown,\n"
            + "    afterLoad, afterScSwitch, afterInput, afterClampUp, afterClampDown, afterSteady, afterClear,\n"
            + "  }));\n"
            + "}\n"
            + "run();\n"
        )
        proc = _node_harness.run_node_script(
            script,
            stdin_text=json.dumps({"packed": packed, "handoffsText": h_raw.decode("utf-8")}),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)
        self.assertEqual(res["initialThemeStatus"], "")
        self.assertEqual(
            res["themeLog"],
            [
                {"btn": "Theme: Light", "ariaLabel": "Theme: Light \u2014 toggle color theme", "status": "Color theme set to Light", "attr": "light", "meta": "light"},
                {"btn": "Theme: Dark", "ariaLabel": "Theme: Dark \u2014 toggle color theme", "status": "Color theme set to Dark", "attr": "dark", "meta": "dark"},
                {"btn": "Theme: Auto", "ariaLabel": "Theme: Auto \u2014 toggle color theme", "status": "Color theme set to Auto", "attr": None, "meta": "light dark"},
                {"btn": "Theme: Light", "ariaLabel": "Theme: Light \u2014 toggle color theme", "status": "Color theme set to Light", "attr": "light", "meta": "light"},
            ],
        )
        # Section 1 scrubber assertions (exact <output> + aria-valuetext parity across all transitions).
        self.assertEqual(res["sec1Init"], {"cmpVal": "28", "asOfVal": "41", "cmpAria": "minute 28", "asOfAria": "minute 41"})
        self.assertEqual(res["sec1Preset"], {"cmpVal": "41", "asOfVal": "42", "cmpAria": "minute 41", "asOfAria": "minute 42"})
        self.assertEqual(res["sec1FxSwitch"], {"cmpVal": "45", "asOfVal": "46", "cmpAria": "minute 45", "asOfAria": "minute 46"})
        self.assertEqual(res["sec1ScSwitch"], {"cmpVal": "45", "asOfVal": "46", "cmpAria": "minute 45", "asOfAria": "minute 46"})
        self.assertEqual(res["sec1ClampUp"], {"cmpVal": "52", "asOfVal": "52", "cmpAria": "minute 52", "asOfAria": "minute 52"})
        self.assertEqual(res["sec1ClampDown"], {"cmpVal": "18", "asOfVal": "18", "cmpAria": "minute 18", "asOfAria": "minute 18"})
        # Section 10 inspector slider assertions (load, scenario switch, input, cross-clamp, steady btn, clear).
        self.assertEqual(res["afterLoad"], {"cmpVal": "m=0", "asOfVal": "m=49", "cmpAria": "minute 0", "asOfAria": "minute 49"})
        self.assertEqual(res["afterScSwitch"], {"cmpVal": "m=0", "asOfVal": "m=55", "cmpAria": "minute 0", "asOfAria": "minute 55"})
        self.assertEqual(res["afterInput"], {"cmpVal": "m=12", "asOfVal": "m=41", "cmpAria": "minute 12", "asOfAria": "minute 41"})
        self.assertEqual(res["afterClampUp"], {"cmpVal": "m=50", "asOfVal": "m=50", "cmpAria": "minute 50", "asOfAria": "minute 50"})
        self.assertEqual(res["afterClampDown"], {"cmpVal": "m=20", "asOfVal": "m=20", "cmpAria": "minute 20", "asOfAria": "minute 20"})
        self.assertEqual(res["afterSteady"], {"cmpVal": "m=20", "asOfVal": "m=55", "cmpAria": "minute 20", "asOfAria": "minute 55"})
        self.assertEqual(res["afterClear"], {"cmpVal": "m=0", "asOfVal": "m=0", "cmpAria": "minute 0", "asOfAria": "minute 0"})

    @unittest.skipUnless(shutil.which("node"), "node not available for stress-fuzz 3-way parity test")
    def test_wave29_stress_fuzz_schema_3way_parity_ui_and_win_redaction(self):
        import base64
        import copy
        import hashlib
        import cli_hygiene
        import explorer_bundle_oracle as ebo
        import explorer_report_verify as erv
        import stress_fuzz_harness as sfh

        def _resign(doc):
            doc["deterministic_results_sha256"] = hashlib.sha256(
                cli_hygiene.canonical_json_bytes(ebo.stress_fuzz_deterministic_view(doc))
            ).hexdigest()
            return doc

        html = INDEX_HTML.read_text(encoding="utf-8")
        rep = sfh.evaluate_stress_report(
            dag_count=20,
            aux_count=20,
            congestion_count=32,
            seed=2026,
            bundle_pipeline_every=0,
            workers=1,
        )
        raw_ok = cli_hygiene.canonical_json_bytes(rep)

        # Valid generator_version "1" (7-key deterministic view without generator_version) and "2"
        rep_v1 = copy.deepcopy(rep)
        rep_v1["generator_version"] = "1"
        for k in ("triage_checked", "staffing_checked", "report_verify_checked", "bundle_pipeline_checked", "cli_hygiene_deep_checked"):
            rep_v1["aux_fuzz"].pop(k, None)
        for k in ("lag_invariance_verified", "counterexample_count", "counterexamples_truncated", "counterexamples"):
            rep_v1["congestion_sweep"].pop(k, None)
        _resign(rep_v1)
        raw_v1 = cli_hygiene.canonical_json_bytes(rep_v1)

        rep_v2 = copy.deepcopy(rep)
        rep_v2["generator_version"] = "2"
        for k in ("bundle_pipeline_checked", "cli_hygiene_deep_checked"):
            rep_v2["aux_fuzz"].pop(k, None)
        _resign(rep_v2)
        raw_v2 = cli_hygiene.canonical_json_bytes(rep_v2)

        # Valid status == "fail" report with scientific-notation floats, astral/BMP keys, RFC-6901 escaped key, & 64-code-point astral key
        rep_fail_valid = copy.deepcopy(rep)
        rep_fail_valid["status"] = "fail"
        rep_fail_valid["total_counterexamples"] = 1
        rep_fail_valid["aux_fuzz"]["counterexample_count"] = 1
        rep_fail_valid["aux_fuzz"]["counterexamples"] = [
            {
                "kind": "sci_float_probe",
                "index": 3,
                "delta_small": 5e-5,
                "delta_tiny": 1e-7,
                "delta_big": 1e16,
                "delta_huge": 1e21,
                "\U0001f600": -0.0,
                "\uff00": -5e-5,
                "a/b~c": -1e16,
                "\U0001f600" + "k" * 63: "ok",
                "detail": "synthetic fail",
            }
        ]
        rep_fail_valid["congestion_sweep"]["regimes"][0]["irreversible_violation_scenario_pct"] = (
            round((rep_fail_valid["congestion_sweep"]["regimes"][0]["irreversible_violation_scenario_pct"] + 1.0) % 100.0, 3)
        )
        rep_fail_valid["congestion_sweep"]["lag_invariance_verified"] = False
        _resign(rep_fail_valid)
        raw_fail_valid = cli_hygiene.canonical_json_bytes(rep_fail_valid)

        # Valid 0-scenario congestion report
        rep_zero_cong = sfh.evaluate_stress_report(
            dag_count=4, aux_count=4, congestion_count=0, seed=7, bundle_pipeline_every=0, workers=1
        )
        raw_zero_cong = cli_hygiene.canonical_json_bytes(rep_zero_cong)

        # Tamper cases (re-signed where checking conservation rules directly!)
        bad_det = copy.deepcopy(rep)
        bad_det["deterministic_results_sha256"] = "0" * 64
        raw_bad_det = cli_hygiene.canonical_json_bytes(bad_det)

        bad_lag = copy.deepcopy(rep)
        bad_lag["congestion_sweep"]["lag_invariance_verified"] = False
        _resign(bad_lag)
        raw_bad_lag = cli_hygiene.canonical_json_bytes(bad_lag)

        bad_ce = copy.deepcopy(rep)
        bad_ce["total_counterexamples"] = 2
        _resign(bad_ce)
        raw_bad_ce = cli_hygiene.canonical_json_bytes(bad_ce)

        bad_status = copy.deepcopy(rep)
        bad_status["status"] = "fail"
        _resign(bad_status)
        raw_bad_status = cli_hygiene.canonical_json_bytes(bad_status)

        bad_leak = copy.deepcopy(rep)
        bad_leak["notes"] = list(bad_leak["notes"]) + ["/" + "home/alice/secret.json"]
        raw_bad_leak = cli_hygiene.canonical_json_bytes(bad_leak)

        # Security/Abuse tamper cases: __proto__ injection, 10**400 OverflowError int, nested counterexample bomb
        bad_proto = copy.deepcopy(rep)
        bad_proto["dag_fuzz"]["__proto__"] = {"polluted": True}
        raw_bad_proto = cli_hygiene.canonical_json_bytes(bad_proto)

        bad_huge_int = copy.deepcopy(rep)
        bad_huge_int["congestion_sweep"]["regimes"][0]["irreversible_violation_scenario_pct"] = 10**400
        raw_bad_huge_int = cli_hygiene.canonical_json_bytes(bad_huge_int)

        bad_nested_ce = copy.deepcopy(rep)
        bad_nested_ce["status"] = "fail"
        bad_nested_ce["total_counterexamples"] = 1
        bad_nested_ce["aux_fuzz"]["counterexample_count"] = 1
        bad_nested_ce["aux_fuzz"]["counterexamples"] = [{"kind": "bomb", "nested": {"a": [1, 2, 3]}}]
        _resign(bad_nested_ce)
        raw_bad_nested_ce = cli_hygiene.canonical_json_bytes(bad_nested_ce)

        bad_gver4 = copy.deepcopy(rep_v1)
        bad_gver4["generator_version"] = "4"
        bad_gver4["total_counterexamples"] = 999
        raw_bad_gver4 = cli_hygiene.canonical_json_bytes(bad_gver4)

        handoffs_raw = (ROOT / "handoffs.json").read_bytes()
        handoffs_sha = hashlib.sha256(handoffs_raw).hexdigest()
        import queue_lifecycle as ql
        strict_audit_raw = cli_hygiene.canonical_json_bytes(
            ql.run_strict_audit_file(ROOT / "handoffs.json")
        )

        o_ok = ebo.verify_v8_bundle_bytes([("stress-fuzz.json", raw_ok)])
        v_ok = erv.verify_report_bundle_bytes([("stress-fuzz.json", raw_ok)], repo_root=ROOT)
        self.assertIs(o_ok["valid"], True, o_ok["errors"])
        self.assertIs(v_ok["valid"], True, v_ok["errors"])
        self.assertEqual(set(o_ok["artifacts"][0]["summary"].keys()), {"deterministic_results_sha256_verified", "lag_invariance_verified"})
        self.assertFalse(cli_hygiene.contains_float(v_ok))
        self.assertIn("python3 -B stress_fuzz_harness.py check", v_ok["replay_hint"]["commands"])

        # Standalone stress-fuzz/1 must fail closed when bound to ANY handoffs input
        for label_hf, kw in (
            ("expected_sha", {"expected_handoffs_sha256": handoffs_sha}),
            ("handoffs_sha", {"handoffs_sha256": handoffs_sha, "handoffs_bytes": len(handoffs_raw)}),
            ("handoff_files", {"handoff_files": [{"name": "handoffs.json", "bytes": len(handoffs_raw), "sha256": handoffs_sha}]}),
        ):
            o_hf = ebo.verify_v8_bundle_bytes([("stress-fuzz.json", raw_ok)], **kw)
            self.assertIs(o_hf["valid"], False, label_hf)
            self.assertEqual(o_hf["checks"]["lineage_consistency"], "fail", label_hf)

        win_cases = [
            "C:\\" + "Users\\First Mid Last\\secret.json",
            "C:/" + "Users/First Last/out.json",
            "C:\\" + "Users\\First Last/doc.json",
            "C:/" + "Users/First Last\\doc.json",
            "C:\\" + "Users\\Alice   \\f.json",
            "C:\\" + "Users\\Alice Bob and plain prose",
            "C:\\" + "Users\\" + ("a " * 25_000) + "z\\x",
            "C:\\" + "Users\\" + ("a " * 25_000) + "z",
        ]

        engine_js = _extract_audit_engine_js(html)
        ui_src = eri.compact_js(eri.REPORT_INSPECTOR_UI_JS)
        script = (
            "const inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            + "const DATA = { fixtures: [] };\n"
            + _inspector_ui_mock_dom_js()
            + "\n"
            + engine_js
            + "\n"
            + ui_src
            + "\n"
            + "const dec = b => new Uint8Array(Buffer.from(b, 'base64'));\n"
            + "const bOk = dec(inp.ok), bV1 = dec(inp.v1), bV2 = dec(inp.v2), bFailV = dec(inp.failValid), bZero = dec(inp.zeroCong), bHf = dec(inp.hf), bSa = dec(inp.sa);\n"
            + "const jOk = verifyReportBundle([{name: 'stress-fuzz.json', bytes: bOk}], {});\n"
            + "const jV1 = verifyReportBundle([{name: 'sf-v1.json', bytes: bV1}], {});\n"
            + "const jV2 = verifyReportBundle([{name: 'sf-v2.json', bytes: bV2}], {});\n"
            + "const jFailV = verifyReportBundle([{name: 'sf-fail.json', bytes: bFailV}], {});\n"
            + "const jZero = verifyReportBundle([{name: 'sf-zero.json', bytes: bZero}], {});\n"
            + "const jHfSha = verifyReportBundle([{name: 'stress-fuzz.json', bytes: bOk}], {handoffsSha256: inp.hfSha, handoffsBytes: bHf.byteLength});\n"
            + "const jHfFiles = verifyReportBundle([{name: 'stress-fuzz.json', bytes: bOk}], {handoffFiles: [{name: 'handoffs.json', bytes: bHf.byteLength, sha256: inp.hfSha}]});\n"
            + "const jTampers = {};\n"
            + "for (const [k, v] of Object.entries(inp.tampers)) jTampers[k] = verifyReportBundle([{name: k + '.json', bytes: dec(v)}], {});\n"
            + "const hint = buildBundleReplayCliHint(jOk);\n"
            + "const mixedHint = buildBundleReplayCliHint({ artifacts: [{ name: '01-strict-audit.json', schema: REPORT_SCHEMA_STRICT_AUDIT, valid: true }, { name: 'stress-fuzz.json', schema: REPORT_SCHEMA_STRESS_FUZZ, valid: true }], lineage: { single_source_artifact_count: 1, compare_artifact_count: 0 } }, [{ name: 'handoffs.json' }], {});\n"
            + "const t0 = Date.now();\n"
            + "const slashLeak = _rFindHostPathLeak('/'.repeat(20000) + 'nope');\n"
            + "const slashMs = Date.now() - t0;\n"
            + "const winRed = inp.winCases.map(s => _rRedactHostPaths(s));\n"
            + "const fileInput = document.getElementById('inspector-file');\n"
            + "const mkF = (nm, buf) => ({ name: nm, size: buf.byteLength, arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) });\n"
            + "function collectText(node) { if (!node) return ''; if (typeof node === 'string') return node; let s = node.textContent || ''; for (const c of (node.children || [])) s += ' ' + collectText(c); return s; }\n"
            + "async function drop(files) {\n"
            + "  fileInput.files = files;\n"
            + "  for (const fn of (fileInput.listeners.change || [])) fn();\n"
            + "  await new Promise(r => setImmediate(r));\n"
            + "  await new Promise(r => setImmediate(r));\n"
            + "  return { detail: collectText(document.getElementById('inspectorReportDetail')), lineage: collectText(document.getElementById('inspectorLineageBanner')), status: document.getElementById('inspectorStatusBadge').textContent, hint: collectText(document.getElementById('inspectorReplayHint')) };\n"
            + "}\n"
            + "async function run() {\n"
            + "  const uiOk = await drop([mkF('stress-fuzz.json', bOk)]);\n"
            + "  const uiFail = await drop([mkF('sf-fail.json', bFailV)]);\n"
            + "  const uiZero = await drop([mkF('sf-zero.json', bZero)]);\n"
            + "  const uiHfAfterSf = await drop([mkF('handoffs.json', bHf)]);\n"
            + "  const uiSeq = await drop([mkF('stress-fuzz.json', bOk)]);\n"
            + "  const uiCoDrop = await drop([mkF('handoffs.json', bHf), mkF('stress-fuzz.json', bOk)]);\n"
            + "  const uiBadSchema = await drop([mkF('bad-nested.json', dec(inp.tampers.bad_nested_ce))]);\n"
            + "  await drop([mkF('handoffs.json', bHf), mkF('01-strict-audit.json', bSa), mkF('stress-fuzz.json', bOk)]);\n"
            + "  const sfTab = document.getElementById('inspectorBundleTab-1');\n"
            + "  for (const fn of (sfTab && sfTab.listeners && sfTab.listeners.click ? sfTab.listeners.click : [])) fn();\n"
            + "  const uiMixedSfHint = collectText(document.getElementById('inspectorReplayHint'));\n"
            + "  process.stdout.write(JSON.stringify({ jOk, jV1, jV2, jFailV, jZero, jHfSha, jHfFiles, jTampers, hint, mixedHint, slashLeak, slashMs, winRed, uiOk, uiFail, uiZero, uiHfAfterSf, uiSeq, uiCoDrop, uiBadSchema, uiMixedSfHint }, (_, x) => typeof x === 'bigint' ? Number(x) : x));\n"
            + "}\n"
            + "run();\n"
        )
        tampers = {
            "bad_det": raw_bad_det,
            "bad_lag": raw_bad_lag,
            "bad_ce": raw_bad_ce,
            "bad_status": raw_bad_status,
            "bad_leak": raw_bad_leak,
            "bad_proto": raw_bad_proto,
            "bad_huge_int": raw_bad_huge_int,
            "bad_nested_ce": raw_bad_nested_ce,
            "bad_gver4": raw_bad_gver4,
        }
        proc = _node_harness.run_node_script(
            script,
            stdin_text=json.dumps(
                {
                    "ok": base64.b64encode(raw_ok).decode("ascii"),
                    "v1": base64.b64encode(raw_v1).decode("ascii"),
                    "v2": base64.b64encode(raw_v2).decode("ascii"),
                    "failValid": base64.b64encode(raw_fail_valid).decode("ascii"),
                    "zeroCong": base64.b64encode(raw_zero_cong).decode("ascii"),
                    "hf": base64.b64encode(handoffs_raw).decode("ascii"),
                    "sa": base64.b64encode(strict_audit_raw).decode("ascii"),
                    "hfSha": handoffs_sha,
                    "tampers": {k: base64.b64encode(v).decode("ascii") for k, v in tampers.items()},
                    "winCases": win_cases,
                }
            ),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)

        # Valid v1, v2, v3, valid-fail (with scientific-notation floats), and 0-scenario reports pass 3-way parity
        for lbl_v, raw_v, j_v in (
            ("v3", raw_ok, res["jOk"]),
            ("v1", raw_v1, res["jV1"]),
            ("v2", raw_v2, res["jV2"]),
            ("fail_valid", raw_fail_valid, res["jFailV"]),
            ("zero_cong", raw_zero_cong, res["jZero"]),
        ):
            with self.subTest(stress_fuzz_valid=lbl_v):
                o_v = ebo.verify_v8_bundle_bytes([(f"{lbl_v}.json", raw_v)])
                v_v = erv.verify_report_bundle_bytes([(f"{lbl_v}.json", raw_v)], repo_root=ROOT)
                self.assertIs(o_v["valid"], True, (lbl_v, o_v["errors"]))
                self.assertIs(v_v["valid"], True, (lbl_v, v_v["errors"]))
                self.assertIs(j_v["valid"], True, (lbl_v, j_v["errors"]))
                self.assertEqual(j_v["checks"], o_v["checks"])
                self.assertEqual(j_v["artifacts"][0]["summary"], o_v["artifacts"][0]["summary"])

        self.assertIn("python3 -B stress_fuzz_harness.py check", res["hint"])
        self.assertNotIn("stress-fuzz.json", res["mixedHint"])
        self.assertIn("01-strict-audit.json", res["mixedHint"])
        self.assertIs(res["jHfSha"]["valid"], False)
        self.assertEqual(res["jHfSha"]["checks"]["lineage_consistency"], "fail")
        self.assertIs(res["jHfFiles"]["valid"], False)
        self.assertEqual(res["jHfFiles"]["checks"]["lineage_consistency"], "fail")
        self.assertIsNone(res["slashLeak"])
        self.assertLess(res["slashMs"], 500)

        for label, raw_bad, fail_chk, expected_err, expected_det in (
            ("bad_det", raw_bad_det, "internal_conservation", "deterministic_results_sha256", False),
            ("bad_lag", raw_bad_lag, "internal_conservation", "lag_inv", True),
            ("bad_ce", raw_bad_ce, "internal_conservation", "total_c", True),
            ("bad_status", raw_bad_status, "internal_conservation", "status", True),
            ("bad_leak", raw_bad_leak, "hygiene_and_privacy", "home", True),
            ("bad_proto", raw_bad_proto, "schema_and_fail_closed", "dag", None),
            ("bad_huge_int", raw_bad_huge_int, "schema_and_fail_closed", "reg", None),
            ("bad_nested_ce", raw_bad_nested_ce, "schema_and_fail_closed", "counterexamples", None),
            ("bad_gver4", raw_bad_gver4, "schema_and_fail_closed", "generator_version", None),
        ):
            with self.subTest(stress_fuzz_tamper=label):
                o_b = ebo.verify_v8_bundle_bytes([("bad.json", raw_bad)])
                v_b = erv.verify_report_bundle_bytes([("bad.json", raw_bad)], repo_root=ROOT)
                j_bad = res["jTampers"][label]
                self.assertIs(o_b["valid"], False)
                self.assertIs(v_b["valid"], False)
                self.assertIs(j_bad["valid"], False)
                self.assertEqual(o_b["checks"][fail_chk], "fail")
                self.assertEqual(v_b["checks"][fail_chk], "fail")
                self.assertEqual(j_bad["checks"][fail_chk], "fail")
                self.assertEqual(j_bad["checks"], o_b["checks"])
                self.assertEqual(j_bad["artifacts"][0]["summary"], o_b["artifacts"][0]["summary"])
                self.assertIs(o_b["artifacts"][0]["summary"]["deterministic_results_sha256_verified"], expected_det)
                self.assertTrue(
                    any(expected_err in e.lower() for e in o_b["errors"]),
                    (label, o_b["errors"]),
                )

        # Section 10 UI Stress-Fuzz Scorecard, counterexamples, banner accuracy, & handoffs isolation
        self.assertIn("Stress-Fuzz Provenance & Coverage", res["uiOk"]["detail"])
        self.assertIn("Decoupled Queue-Congestion Regimes (16)", res["uiOk"]["detail"])
        self.assertIn("Regime (Lag / Depth)", res["uiOk"]["detail"])
        self.assertIn("MATCHED", res["uiOk"]["detail"])
        self.assertIn("VERIFIED", res["uiOk"]["detail"])
        self.assertIn("4x4 lag invariance verified", res["uiOk"]["lineage"])

        self.assertIn("Stress-Fuzz Counterexamples (1)", res["uiFail"]["detail"])
        self.assertIn("sci_float_probe", res["uiFail"]["detail"])
        self.assertIn("lag invariance failed", res["uiFail"]["lineage"])
        self.assertNotIn("4x4 lag invariance verified", res["uiFail"]["lineage"])

        self.assertIn("0 congestion regimes", res["uiZero"]["lineage"])
        self.assertNotIn("4x4 lag invariance verified", res["uiZero"]["lineage"])

        self.assertEqual(res["uiHfAfterSf"]["status"].strip(), "VALID")
        self.assertEqual(res["uiHfAfterSf"]["detail"].strip(), "")
        self.assertEqual(res["uiSeq"]["status"].strip(), "VALID")
        self.assertNotIn("matched against loaded handoffs/1", res["uiSeq"]["lineage"])
        self.assertEqual(res["uiCoDrop"]["status"].strip(), "REJECTED")
        self.assertIn("NOT EVALUATED", res["uiBadSchema"]["detail"])
        self.assertNotIn("MISMATCH", res["uiBadSchema"]["detail"])
        self.assertIn("explorer_report_verify.py verify stress-fuzz.json --json", res["uiMixedSfHint"])
        self.assertNotIn("verify stress-fuzz.json --handoffs", res["uiMixedSfHint"])
        self.assertIn("artifact_bundle_verify.py verify 01-strict-audit.json --handoffs handoffs.json --replay", res["uiMixedSfHint"])
        self.assertIn("python3 -B stress_fuzz_harness.py check", res["uiMixedSfHint"])

        # Multi-word Windows username redaction parity (Python vs JS)
        for idx_w, raw_w in enumerate(win_cases):
            self.assertEqual(res["winRed"][idx_w], cli_hygiene.redact_host_paths(raw_w))


if __name__ == "__main__":
    unittest.main()

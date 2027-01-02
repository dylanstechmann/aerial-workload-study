#!/usr/bin/env python3
"""Build a self-contained, zero-dependency offline HTML explorer at ``docs/index.html``.

Pure Python standard library generator. Thin HTML renderer and CLI facade over
:mod:`explorer_payload` (fixture/report collection and lossless pack/unpack),
:mod:`explorer_assets` (embedded CSS and JavaScript templates),
:mod:`explorer_compaction` (safe HTML/JS/CSS compaction), and
:mod:`explorer_inspector_ui` (Section 10 offline report/bundle inspector HTML/UI
templates, avoiding any transitive import of :mod:`explorer_bundle_oracle`).
Never fetches external CDNs, fonts, scripts, or stylesheets, and never reads
sibling repositories at runtime.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.

Usage:
  python3 -B build_explorer.py
  python3 -B build_explorer.py --out docs/index.html
  python3 -B build_explorer.py --check
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any, Sequence

import cli_hygiene
import explorer_assets
import explorer_compaction
import explorer_inspector_ui
import explorer_payload
import safe_outputs


REPO_ROOT = explorer_payload.REPO_ROOT
DEFAULT_OUT_PATH = REPO_ROOT / "docs" / "index.html"
TARGET_HTML_BYTES = 500_000
TARGET_CSS_BYTES = 15_000
MAX_HTML_BYTES = 1_048_576

FIXTURE_SPECS = explorer_payload.FIXTURE_SPECS
STAFFING_ENVELOPE_GRIDS = explorer_payload.STAFFING_ENVELOPE_GRIDS
MAX_STAFFING_SECTION_BYTES = explorer_payload.MAX_STAFFING_SECTION_BYTES
S007_AUDIT_PATH = explorer_payload.S007_AUDIT_PATH
FARM_EVIDENCE_PATH = explorer_payload.FARM_EVIDENCE_PATH
FARM_COVERAGE_PATH = explorer_payload.FARM_COVERAGE_PATH
AG_TARGET_PATH = explorer_payload.AG_TARGET_PATH
SURVEY_EVIDENCE_PATH = explorer_payload.SURVEY_EVIDENCE_PATH
HABITAT_TARGET_PATH = explorer_payload.HABITAT_TARGET_PATH
OCE_TARGET_PATH = explorer_payload.OCE_TARGET_PATH
GAP_CLUSTER_EVIDENCE_PATH = explorer_payload.GAP_CLUSTER_EVIDENCE_PATH
GAP_CLUSTER_COVERAGE_PATH = explorer_payload.GAP_CLUSTER_COVERAGE_PATH
GAP_SPREAD_EVIDENCE_PATH = explorer_payload.GAP_SPREAD_EVIDENCE_PATH
GAP_SPREAD_COVERAGE_PATH = explorer_payload.GAP_SPREAD_COVERAGE_PATH
PROVENANCE_DOC_PATH = explorer_payload.PROVENANCE_DOC_PATH
PREFLIGHT_RECEIPT_DIRS = explorer_payload.PREFLIGHT_RECEIPT_DIRS
SETTLEMENT_LEDGER_SPECS = explorer_payload.SETTLEMENT_LEDGER_SPECS

pack_explorer_payload = explorer_payload.pack_explorer_payload
unpack_explorer_payload = explorer_payload.unpack_explorer_payload
collect_explorer_payload = explorer_payload.collect_explorer_payload

# Local module aliases preserved for existing test suites (all imported from
# strictly public symbols on explorer_payload and explorer_assets).
_assert_no_floats = explorer_payload.assert_no_floats
_BEFORE_ENGINE_JS = explorer_assets.BEFORE_ENGINE_JS
_AUDIT_ENGINE_JS = explorer_assets.render_audit_engine_js(explorer_payload.COL_PACK_SPECS)
_INSPECTOR_UI_JS = explorer_assets.INSPECTOR_UI_JS
_STAFFING_UI_JS = explorer_assets.STAFFING_UI_JS
_EXPLORER_UI_JS = explorer_assets.EXPLORER_UI_JS
_AFTER_ENGINE_JS = explorer_assets.AFTER_ENGINE_JS
_STAFFING_CSS = explorer_assets.STAFFING_CSS
_COMPACTED_CSS = explorer_assets.COMPACTED_CSS


def render_explorer_html(payload: dict[str, Any] | None = None) -> str:
    """Render deterministic, self-contained HTML with zero external network dependencies."""
    data = (
        collect_explorer_payload(packed=True)
        if payload is None
        else pack_explorer_payload(payload)
    )
    # Escape '<' so embedded JSON can never close <script> or enter HTML5 script-data escape states.
    embedded_json = json.dumps(
        data, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).replace("<", "\\u003c")

    host_leak = cli_hygiene.find_host_path_leak(embedded_json)
    if host_leak is not None:
        raise ValueError(f"explorer payload must not contain a {host_leak}")
    if "http://" in embedded_json or "https://" in embedded_json:
        raise ValueError("explorer payload must not contain external URLs")

    css_bytes = len(_COMPACTED_CSS.encode("utf-8"))
    if css_bytes >= TARGET_CSS_BYTES:
        raise ValueError(
            f"compacted explorer CSS is {css_bytes} bytes, must stay strictly below "
            f"{TARGET_CSS_BYTES}-byte target"
        )

    raw_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
  <meta name="color-scheme" content="light dark">
  <title>Aerial Workload Study — Offline Synthetic Audit Explorer</title>
  <style>{_COMPACTED_CSS}</style>
</head>
<body>
  <a class="skip-link" href="#main">Skip to main content</a>
  <div class="wrap">
    <header class="hero">
      <div class="hero-top">
        <div>
          <h1>Civilian Aerial Workload Study — Offline Audit Explorer (v8)</h1>
          <p>AI-assisted personal hobby and learning prototype (agent-run; owner review pending). Self-contained static view of deterministic <code>audit.py</code> snapshots, <code>settlement-007</code> 72-hour post-storm carryover &amp; 16-orbit LEO schedules, <code>sensitivity_sweep.py</code> matrices, <code>domain_rollup_v2.py</code> &amp; gap-distribution boundaries, 16 canonical strict preflight receipts &amp; <code>PROVENANCE.md</code> inventory, the <code>settlement-001..007</code> cross-generation ledger, <code>queue_lifecycle.py</code> cascade &amp; receipt-latency analytics, <code>review_triage.py</code> bounded S3 crew-review triage &amp; differential log comparisons, Section 10's 100%-offline multi-kind local handoff, analytical report, export-receipt, bundle-diff, series &amp; stress-fuzz inspector across all 12 synthetic schemas (with 9-flag receipts, telescoping conservation, SVG trajectory plots, stress-fuzz lag-invariance verification, and cross-file SHA-256 lineage), and Section 11's precomputed <code>staffing_envelope.py</code> inverse-capacity heat-maps, zero-churn frontiers &amp; policy anomalies. Zero external network requests.</p>
        </div>
        <button id="themeToggle" class="theme-btn" type="button" aria-label="Theme: Auto — toggle color theme">Theme: Auto</button>
        <span id="themeStatus" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></span>
      </div>
      <div class="boundary-banner" role="region" aria-label="Fail-closed synthetic boundaries">
        <div class="boundary-title">Fail-Closed Synthetic Bookkeeping Boundary — Non-Authorizing</div>
        <div class="badge-row" id="boundaryBadges">
          <span class="badge info">synthetic: true</span>
          <span class="badge danger">controls_flight: false</span>
          <span class="badge danger">controls_robot: false</span>
          <span class="badge danger">physical_operation_authorized: false</span>
          <span class="badge danger">resolves_human_gate: false</span>
          <span class="badge danger">BG-001..015 UNRESOLVED</span>
          <span class="badge warn">human_review_still_required: true</span>
          <span class="badge warn">software_auto_clears_unconfirmed_or_overdue: false</span>
        </div>
      </div>
    </header>

    <nav class="toc" aria-label="Explorer sections">
      <a href="#scrubber">1. audit.py Timeline &amp; DAG</a>
      <a href="#storm72h">2. 72h Storm Carryover</a>
      <a href="#leo16">3. 16-Orbit LEO Schedule</a>
      <a href="#sensitivity">4. Sensitivity Matrices</a>
      <a href="#rollupv2">5. Domain Rollup v2 &amp; Gap Contrast</a>
      <a href="#preflight">6. Preflight &amp; PROVENANCE Ledger</a>
      <a href="#settlements">7. Settlement 001..007 Ledger</a>
      <a href="#lifecycle">8. Queue Lifecycle &amp; Receipt Latency</a>
      <a href="#triage">9. S3 Crew Triage &amp; Log Diff</a>
      <a href="#inspector">10. Offline Local Handoff &amp; Bundle Inspector</a>
      <a href="#staffing">11. Staffing Envelope &amp; Zero-Churn Frontiers</a>
    </nav>

    <main id="main">
      <section id="scrubber" class="card" aria-labelledby="h-scrubber">
        <h2 id="h-scrubber">1. Interactive <code>audit.py</code> Timeline Scrubber &amp; Prerequisite DAG</h2>
        <p class="sub">Scrub <code>--compare-from</code> and <code>--as-of</code> relative minutes across embedded <code>synthetic-aerial-handoffs/1</code> fixtures. Logic mirrors <code>audit.py</code> exactly: delayed evidence confirms against original completion time, and prerequisites require visible evidence.</p>

        <div class="controls">
          <div class="control">
            <label for="fixtureSelect">Fixture</label>
            <select id="fixtureSelect"></select>
          </div>
          <div class="control">
            <label for="scenarioSelect">Scenario</label>
            <select id="scenarioSelect"></select>
          </div>
          <div class="control">
            <div class="range-label"><label for="compareSlider">--compare-from</label><output id="compareVal" class="mono" aria-hidden="true">0</output></div>
            <input id="compareSlider" type="range" min="0" max="60" value="0" aria-valuetext="minute 0">
          </div>
          <div class="control">
            <div class="range-label"><label for="asOfSlider">--as-of</label><output id="asOfVal" class="mono" aria-hidden="true">0</output></div>
            <input id="asOfSlider" type="range" min="0" max="60" value="0" aria-valuetext="minute 0">
          </div>
        </div>

        <div class="preset-row" id="presetButtons" aria-label="Snapshot presets"></div>

        <div class="delta-grid">
          <div class="delta-box">
            <h3>Review Queue @ --as-of</h3>
            <div class="chip-list" id="queueCurrent"></div>
          </div>
          <div class="delta-box">
            <h3>Entered Since --compare-from</h3>
            <div class="chip-list" id="queueEntered"></div>
          </div>
          <div class="delta-box">
            <h3>Cleared Since --compare-from</h3>
            <div class="chip-list" id="queueCleared"></div>
          </div>
          <div class="delta-box">
            <h3>Still Queued</h3>
            <div class="chip-list" id="queueStill"></div>
          </div>
        </div>

        <div class="legend" aria-label="Timeline and DAG legend">
          <span><i class="swatch" style="background:var(--accent-soft);border-color:var(--accent)"></i>Ready-to-due window</span>
          <span><i class="swatch dot" style="background:var(--ok)"></i>Confirmed handoff</span>
          <span><i class="swatch dot" style="background:var(--danger)"></i>Unconfirmed handoff</span>
          <span><i class="swatch diamond" style="background:var(--ok)"></i>Delayed evidence receipt</span>
          <span><i class="swatch" style="background:var(--warn)"></i>--compare-from</span>
          <span><i class="swatch" style="background:var(--accent)"></i>--as-of</span>
        </div>

        <div class="svg-frame" id="dagFrame" tabindex="0" role="region" aria-label="Prerequisite DAG and handoff timeline"></div>

        <div class="table-wrap" tabindex="0" role="region" aria-label="Audited job statuses">
          <table>
            <caption class="sr-only">Audited job statuses at --as-of and --compare-from</caption>
            <thead>
              <tr>
                <th scope="col">Job ID</th>
                <th scope="col">Ready</th>
                <th scope="col">Due</th>
                <th scope="col">Completed</th>
                <th scope="col">Delay</th>
                <th scope="col">Visible Evidence</th>
                <th scope="col">Status</th>
                <th scope="col">Dependency Issues</th>
              </tr>
            </thead>
            <tbody id="jobsTableBody"></tbody>
          </table>
        </div>
      </section>

      <section id="storm72h" class="card" aria-labelledby="h-storm">
        <h2 id="h-storm">2. 72-Hour Post-Storm Recovery &amp; Carryover (<code>settlement-007</code>)</h2>
        <p class="sub">Three consecutive storm days (4h -&gt; 7h -&gt; 4h) audited in-memory via unmodified <code>audit.audit_document()</code>. Software never auto-clears the 9 persistent S3 exceptions; Day-2 extended storm triage forces 2 items to carry over into Day-3 morning crew review.</p>

        <div class="kpi-grid" id="stormKpis"></div>

        <div class="controls">
          <div class="control">
            <label for="checkpointSelect">Inspect 72h Audit Checkpoint</label>
            <select id="checkpointSelect"></select>
          </div>
          <div class="control">
            <div class="control-label" id="carryoverInfoLabel">Checkpoint Snapshot (raw <code>audit.py</code> queue)</div>
            <div id="carryoverInfo" class="mono" role="region" aria-labelledby="carryoverInfoLabel" style="font-size:0.84rem; padding-top:4px;"></div>
          </div>
        </div>

        <div class="svg-frame" id="stormSvgFrame" tabindex="0" role="region" aria-label="72-hour storm and review schedule"></div>

        <div class="table-wrap" tabindex="0" role="region" aria-label="72-hour day-by-day recovery schedule">
          <table>
            <caption class="sr-only">settlement-007 72-hour day-by-day recovery schedule</caption>
            <thead>
              <tr>
                <th scope="col">Day</th>
                <th scope="col">Storm Window</th>
                <th scope="col">Carryover In</th>
                <th scope="col">Peak Active S3</th>
                <th scope="col">Morning Review</th>
                <th scope="col">Evening Review</th>
                <th scope="col">Total Review</th>
                <th scope="col">Carryover Out</th>
                <th scope="col">Full Drain (from storm end)</th>
              </tr>
            </thead>
            <tbody id="stormTableBody"></tbody>
          </table>
        </div>
      </section>

      <section id="leo16" class="card" aria-labelledby="h-leo">
        <h2 id="h-leo">3. 16-Orbit/Day 90-Min LEO Schedule &amp; Coarse-Fixture Bridge</h2>
        <p class="sub">Bridges the coarse 6h orbital fixture (<code>examples/habitat-orbital-resource-exploration.json</code>) against 16 LEO orbits/day (54 min sunlit / 36 min eclipse). Pressurized interior free-flyer sorties (2 x 10 min), crew supervision (30 min/d), and 18 S0 telemetry/evidence downlinks sit strictly inside sunlit passes (0 eclipse collisions).</p>

        <div class="kpi-grid" id="leoKpis"></div>

        <div class="preset-row">
          <button id="toggleLegacyBtn" class="preset-btn" type="button" aria-pressed="true">Show legacy settlement-006 aliased windows (4 collisions)</button>
        </div>

        <div class="legend">
          <span><i class="swatch" style="background:var(--sunlit)"></i>Sunlit pass (54 min/orbit)</span>
          <span><i class="swatch" style="background:var(--eclipse)"></i>Eclipse pass (36 min/orbit)</span>
          <span><i class="swatch" style="background:var(--ok)"></i>Interior free-flyer sortie (2 x 10 min, 0 collisions)</span>
          <span><i class="swatch" style="background:var(--accent)"></i>S0 telemetry &amp; evidence downlink (18 passes/d, 0 collisions)</span>
          <span><i class="swatch" style="background:var(--danger)"></i>Legacy coarse-aliased window (4 collisions)</span>
        </div>

        <div class="svg-frame" id="leoSvgFrame" tabindex="0" role="region" aria-label="16-orbit LEO sunlit and eclipse schedule"></div>
      </section>

      <section id="sensitivity" class="card" aria-labelledby="h-sens">
        <h2 id="h-sens">4. Parameterized Sensitivity Matrices (<code>sensitivity_sweep.py</code>)</h2>
        <p class="sub">Deterministic parameter sweeps built on unmodified <code>audit.audit_document()</code> without mutating <code>settlement-007</code> artifacts.</p>

        <div class="matrix-stack">
          <div>
            <h3 style="margin:0 0 6px; font-size:0.98rem;">A. Continuous Storm Outage (24–96 h) x Crew Review Rate</h3>
            <p class="sub" style="margin-bottom:8px;">Daily post-storm crew S3 review budget: <code>60 min/day</code>. Cells show required minutes, 24h recovery margin, and days to drain.</p>
            <div class="table-wrap" tabindex="0" role="region" aria-label="Continuous storm outage sensitivity matrix">
              <table id="outageMatrixTable"><caption class="sr-only">Continuous storm outage duration versus crew review rate matrix</caption></table>
            </div>
          </div>
          <div>
            <h3 style="margin:0 0 6px; font-size:0.98rem;">B. LEO Cadence (12–18 orbits/d) x Eclipse Fraction</h3>
            <p class="sub" style="margin-bottom:8px;">Fixed <code>settlement-007</code> baseline schedule collision count &amp; per-orbit sunlit margin (<code>>= 0</code> = zero-collision reschedulable). Blue outline = baseline (16 orbits, 40% eclipse).</p>
            <div class="table-wrap" tabindex="0" role="region" aria-label="LEO cadence and eclipse sensitivity matrix">
              <table id="leoMatrixTable"><caption class="sr-only">LEO orbit cadence versus eclipse fraction collision sensitivity matrix</caption></table>
            </div>
          </div>
        </div>

        <h3 style="margin:18px 0 6px; font-size:0.98rem;">C. Exact <code>settlement-007</code> 3-Day Carryover Sensitivity vs Review Minutes/Item</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Settlement-007 3-day carryover sensitivity table">
          <table>
            <caption class="sr-only">Exact settlement-007 3-day carryover sensitivity by review minutes per item</caption>
            <thead>
              <tr>
                <th scope="col">Review min/item</th>
                <th scope="col">Peak Active S3</th>
                <th scope="col">Day-2 Carryover Out</th>
                <th scope="col">Day-3 Carryover Out</th>
                <th scope="col">72h Margin (vs 90m cap)</th>
                <th scope="col">Drains by D3 24:00</th>
              </tr>
            </thead>
            <tbody id="s007SweepBody"></tbody>
          </table>
        </div>
      </section>

      <section id="rollupv2" class="card" aria-labelledby="h-rollup">
        <h2 id="h-rollup">5. Offline Multi-Mode Domain Rollup v2 &amp; Skipped-Point Gap Contrast</h2>
        <p class="sub">Generated offline via <code>domain_rollup_v2.py</code> (<code>synthetic-aerial-domain-rollup/2</code>) across 5 vendored receipts — <code>agriculture-yard</code> (farm screenhouse gap), <code>habitat-site</code>, baseline <code>oce-humanoid-work-packages</code>, plus the <code>gap-cluster</code> (<code>11.0 s</code>) vs <code>gap-spread</code> (<code>12.0 s</code>) skipped-point contrast — while preserving frozen v1 pins.</p>
        <div class="kpi-grid" id="rollupKpis"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Offline multi-mode domain rollup v2 receipts">
          <table>
            <caption class="sr-only">Offline multi-mode domain rollup v2 receipts</caption>
            <thead>
              <tr>
                <th scope="col">Target Mode</th>
                <th scope="col">Fixture ID</th>
                <th scope="col">Fixes</th>
                <th scope="col">Skipped</th>
                <th scope="col">Duration (s)</th>
                <th scope="col">Coverage</th>
                <th scope="col">Review Flags</th>
              </tr>
            </thead>
            <tbody id="rollupTableBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">Skipped-Point Gap-Distribution Contrast (<code>gap-cluster</code> vs <code>gap-spread</code>)</h3>
        <p class="sub">Identical aggregate counts (<code>fixes=10</code>, <code>skipped=2</code>, <code>gap_threshold_s=2.0</code>, <code>gap_count_over_threshold=1</code>, <code>max_inter_fix_gap_s=3.0</code>) with distinct durations and SHA-256 provenance digests. Both remain fail-closed (<code>has_unlocated_skips: true</code>, <code>status: unconfirmed</code>, <code>in_review_queue: true</code>, <code>resolves_human_gate: false</code>).</p>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Skipped-point gap-cluster versus gap-spread contrast">
          <table>
            <caption class="sr-only">Skipped-point gap-cluster versus gap-spread contrast</caption>
            <thead>
              <tr>
                <th scope="col">Metric / Boundary</th>
                <th scope="col">gap-cluster (11.0 s)</th>
                <th scope="col">gap-spread (12.0 s)</th>
                <th scope="col">Contrast / Invariant</th>
              </tr>
            </thead>
            <tbody id="gapContrastBody"></tbody>
          </table>
        </div>
      </section>

      <section id="preflight" class="card" aria-labelledby="h-preflight">
        <h2 id="h-preflight">6. Strict Preflight &amp; <code>PROVENANCE.md</code> Integrity Ledger</h2>
        <p class="sub">Read-only ledger of all 16 committed canonical preflight receipts across <code>settlement-preflight</code> (4), <code>settlement-preflight-coverage</code> (7), and <code>evidence-preflight</code> (5), paired with the 24-file / 14-embedded-digest <code>examples/PROVENANCE.md</code> inventory. Valid receipts record offline software bookkeeping only (<code>authorizes: []</code>).</p>

        <div class="kpi-grid" id="preflightKpis"></div>

        <h3 class="sub-heading">A. Canonical Preflight Receipts (16)</h3>
        <div class="preset-row" id="preflightFamilyFilters" role="group" aria-label="Filter canonical preflight receipts by family"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Canonical preflight receipts matrix">
          <table>
            <caption class="sr-only">Canonical strict preflight receipts matrix</caption>
            <thead>
              <tr>
                <th scope="col">Family</th>
                <th scope="col">Target / Chain</th>
                <th scope="col">Verdict</th>
                <th scope="col">Tri-State Checks</th>
                <th scope="col">Pins Verified</th>
                <th scope="col">Bytes</th>
                <th scope="col">Receipt SHA-256</th>
              </tr>
            </thead>
            <tbody id="preflightTableBody"></tbody>
          </table>
        </div>

        <div class="controls" style="margin-top:12px;">
          <div class="control">
            <label for="preflightReceiptSelect">Inspect Per-Check Tri-State Breakdown</label>
            <select id="preflightReceiptSelect"></select>
          </div>
          <div class="control">
            <div class="control-label" id="preflightChecksLabel">Receipt Checks (<code>pass</code> / <code>fail</code> / <code>not_evaluated</code>)</div>
            <div class="chip-list" id="preflightChecksDetail" role="region" aria-labelledby="preflightChecksLabel"></div>
          </div>
        </div>

        <h3 class="sub-heading">B. <code>examples/PROVENANCE.md</code> Verified Inventory (24 Files / 14 Embedded Digests)</h3>
        <div class="preset-row" id="provenanceFilters" role="group" aria-label="Filter PROVENANCE.md file inventory"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="PROVENANCE.md verified file inventory">
          <table>
            <caption class="sr-only">examples/PROVENANCE.md verified file inventory</caption>
            <thead>
              <tr>
                <th scope="col">Category</th>
                <th scope="col">Repo Path</th>
                <th scope="col">Bytes</th>
                <th scope="col">Disk SHA-256</th>
                <th scope="col">Embedded Digests</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody id="provenanceTableBody"></tbody>
          </table>
        </div>
      </section>

      <section id="settlements" class="card" aria-labelledby="h-settlements">
        <h2 id="h-settlements">7. Settlement-001..007 Cross-Generation Ledger</h2>
        <p class="sub">Read-only progression across all 7 synthetic settlement generations (<code>settlement-contribution/1..2</code> and <code>operations-contribution/1..5</code>): site scope scales <code>1 -&gt; 7 -&gt; 9</code> sites and weekly software/crew bookkeeping scales <code>S0: 3.5 -&gt; 4.5 -&gt; 7.0 h/wk</code> and <code>S3: 1.0 -&gt; 1.5 -&gt; 2.0 h/wk</code>, while every generation keeps <code>BG-001..015 UNRESOLVED</code> and all non-authorization flags active.</p>

        <div class="kpi-grid" id="settlementKpis"></div>
        <div class="preset-row" id="settlementFilters" role="group" aria-label="Filter settlement generations"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Settlement-001 through settlement-007 cross-generation ledger">
          <table>
            <caption class="sr-only">settlement-001 through settlement-007 cross-generation ledger</caption>
            <thead>
              <tr>
                <th scope="col">Gen</th>
                <th scope="col">Schema</th>
                <th scope="col">Site Scope</th>
                <th scope="col">Tasks / Svcs</th>
                <th scope="col">S0 Weekly</th>
                <th scope="col">S3 Crew</th>
                <th scope="col">Gates &amp; Fail-Closed</th>
                <th scope="col">Artifact / Companion SHA-256</th>
              </tr>
            </thead>
            <tbody id="settlementTableBody"></tbody>
          </table>
        </div>
      </section>

      <section id="lifecycle" class="card" aria-labelledby="h-lifecycle">
        <h2 id="h-lifecycle">8. Event-Driven Queue-Lifecycle, Cascade &amp; Receipt-Latency Analytics (<code>queue_lifecycle.py</code>)</h2>
        <p class="sub">Exact <code>O(N + E)</code> steady-state queue-lifecycle analysis over inclusive integer minutes <code>[0, steady_state_minute]</code> built on unmodified <code>audit.py</code>. Partitions every queued job into <code>own_cause</code> vs <code>cascade_only</code> dwell across all 5 review-queue causes, attributes downstream edge-minutes to root-cause prerequisites, and certifies 4 fail-closed receipt-latency sweep theorems.</p>

        <div class="controls">
          <div class="control">
            <label for="lifecycleFixtureSelect">Handoff Fixture</label>
            <select id="lifecycleFixtureSelect"></select>
          </div>
          <div class="control">
            <label for="lifecycleScenarioSelect">Scenario</label>
            <select id="lifecycleScenarioSelect"></select>
          </div>
          <div class="control">
            <div class="control-label" id="latencyScopeLabel">Receipt-Latency Sweep Scope</div>
            <div class="preset-row" id="latencyScopeButtons" role="group" aria-labelledby="latencyScopeLabel" style="margin-bottom:0;"></div>
          </div>
        </div>

        <div class="kpi-grid" id="lifecycleKpis"></div>
        <div class="svg-frame" id="lifecycleDepthSvgFrame" tabindex="0" role="region" aria-label="Review queue depth step function over steady-state horizon"></div>

        <h3 class="sub-heading">A. Per-Job 5-Cause Overlap-Aware Dwell Breakdown</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Per-job queue dwell breakdown across all 5 review-queue causes">
          <table>
            <caption class="sr-only">Per-job 5-cause overlap-aware queue dwell breakdown</caption>
            <thead>
              <tr>
                <th scope="col">Job ID</th>
                <th scope="col">Status @ Horizon</th>
                <th scope="col">Queued (min)</th>
                <th scope="col">Own / Cascade</th>
                <th scope="col">Overdue</th>
                <th scope="col">Unconf</th>
                <th scope="col">Missing Pre</th>
                <th scope="col">Before Pre</th>
                <th scope="col">Unconf Pre</th>
                <th scope="col">Boundary</th>
              </tr>
            </thead>
            <tbody id="lifecycleJobsBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">B. Root-Cause Prerequisite Edge Attribution</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Root-cause prerequisite downstream edge attribution">
          <table>
            <caption class="sr-only">Root-cause prerequisite downstream edge attribution</caption>
            <thead>
              <tr>
                <th scope="col">Prerequisite ID</th>
                <th scope="col">Downstream Edge-Min</th>
                <th scope="col">Cascade-Only Edge-Min</th>
                <th scope="col">Affected Downstream Jobs</th>
                <th scope="col">Reasons Caused</th>
              </tr>
            </thead>
            <tbody id="lifecycleRootCauseBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">C. Document-Wide Receipt-Latency Sensitivity Sweep (<code>+0..+60 min</code>)</h3>
        <p class="sub" id="lifecycleSweepNote"></p>
        <div class="badge-row" id="lifecycleSweepBadges" style="margin-bottom:10px;"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Receipt-latency sensitivity sweep matrix">
          <table>
            <caption class="sr-only">Document-wide receipt-latency sensitivity sweep</caption>
            <thead>
              <tr>
                <th scope="col">Latency Delta</th>
                <th scope="col">Shifted Handoffs</th>
                <th scope="col">Total Queue Job-Min</th>
                <th scope="col">Extra Job-Min vs +0</th>
                <th scope="col">Extra Own / Cascade</th>
                <th scope="col">Peak Depth</th>
                <th scope="col">Persistent @ Horizon</th>
              </tr>
            </thead>
            <tbody id="lifecycleSweepBody"></tbody>
          </table>
        </div>
      </section>

      <section id="triage" class="card" aria-labelledby="h-triage">
        <h2 id="h-triage">9. Bounded S3 Crew-Review Triage &amp; Differential Log Comparison (<code>review_triage.py</code>)</h2>
        <p class="sub">Strictly causal simulation-only S3 human review scheduling over declared disjoint half-open shift windows <code>[start, end)</code>. Proves 4-way job conservation, shift-minute conservation, exact <code>settlement-007</code> 3-day carryover parity, avoidable transient churn, and <code>audit.py</code> non-auto-clear (<code>software_auto_clears_unconfirmed_or_overdue: false</code>).</p>

        <div class="controls">
          <div class="control">
            <label for="triageScenarioSelect">Triage Case Preset</label>
            <select id="triageScenarioSelect"></select>
          </div>
          <div class="control">
            <div class="control-label" id="triagePolicyLabel">Causal Triage Policy (evaluated strictly at <code>triage_start_minute</code>)</div>
            <div class="preset-row" id="triagePolicyButtons" role="group" aria-labelledby="triagePolicyLabel" style="margin-bottom:0;"></div>
          </div>
        </div>
        <p class="sub" id="triageCaseDesc"></p>

        <div class="kpi-grid" id="triageKpis"></div>
        <div class="legend" aria-label="Triage timeline legend">
          <span><i class="swatch" style="background:var(--accent-soft);border-color:var(--accent)"></i>Declared shift window</span>
          <span><i class="swatch" style="background:var(--ok)"></i>Triaged persistent exception (stays queued in audit.py)</span>
          <span><i class="swatch" style="background:var(--warn)"></i>Triaged transient churn (clears organically later)</span>
        </div>
        <div class="svg-frame" id="triageSvgFrame" tabindex="0" role="region" aria-label="Shift windows and simulated S3 crew triage timeline"></div>

        <h3 class="sub-heading">A. 4-Policy Causal Comparison Matrix</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Comparison across all four causal triage policies">
          <table>
            <caption class="sr-only">Four-policy causal triage comparison matrix</caption>
            <thead>
              <tr>
                <th scope="col">Policy</th>
                <th scope="col">Triaged Persistent</th>
                <th scope="col">Transient Churn</th>
                <th scope="col">Untriaged Carryover</th>
                <th scope="col">Irrev. Triaged / Left</th>
                <th scope="col">Mean / Max Wait</th>
                <th scope="col">Triage Order</th>
              </tr>
            </thead>
            <tbody id="triagePolicyBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">B. Simulated Triage Assignments &amp; Non-Auto-Clear Proof</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Simulated crew triage slot schedule">
          <table>
            <caption class="sr-only">Simulated S3 crew triage slot schedule</caption>
            <thead>
              <tr>
                <th scope="col">Shift</th>
                <th scope="col">Slot [start, end)</th>
                <th scope="col">Scenario / Job</th>
                <th scope="col">Wait</th>
                <th scope="col">Active Reasons @ Triage</th>
                <th scope="col">Outcome</th>
                <th scope="col">audit.py @ Horizon</th>
              </tr>
            </thead>
            <tbody id="triageScheduleBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">C. Differential Lifecycle Comparison (<code>handoffs.json</code> -&gt; <code>handoffs-with-dependencies.json</code>)</h3>
        <p class="sub" id="compareDiffSummary"></p>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Per-job differential lifecycle comparison between baseline and dependency handoff logs">
          <table>
            <caption class="sr-only">Per-job differential lifecycle comparison</caption>
            <thead>
              <tr>
                <th scope="col">Scenario / Job</th>
                <th scope="col">Baseline Queued</th>
                <th scope="col">Candidate Queued</th>
                <th scope="col">Delta Queued</th>
                <th scope="col">Delta Own / Cascade</th>
                <th scope="col">Horizon Status Shift</th>
                <th scope="col">Boundary</th>
              </tr>
            </thead>
            <tbody id="compareDiffBody"></tbody>
          </table>
        </div>
      </section>

      <section id="inspector" class="card" aria-labelledby="h-inspector">
        <h2 id="h-inspector">10. Offline Local Handoff &amp; Analytical Report Bundle Inspector (Local Browser Only)</h2>
        <div class="local-notice" role="region" aria-label="Local browser privacy and non-authorization boundary">
          <strong>Local-only offline sandbox:</strong> Runs 100% in local browser memory — zero uploads, zero network requests. Inspects single or multi-file bundles (<code>&lt;= 32</code> files) across all 12 synthetic schemas: <code>synthetic-aerial-handoffs/1</code> (<code>&lt;= 1,000,000</code> UTF-8 bytes) plus all 7 read-only analytical report schemas, <code>synthetic-aerial-artifact-bundle-export/1</code> receipts, <code>synthetic-aerial-artifact-bundle-diff/1</code> reports, <code>synthetic-aerial-artifact-bundle-series/1</code> multi-step campaign series, and <code>synthetic-aerial-stress-fuzz/1</code> differential fuzz reports (<code>&lt;= 4,194,304</code> UTF-8 bytes each). Mirrors <code>artifact_bundle_verify.py</code> non-replay checks (strict RFC 8259 JSON, fail-closed flags, privacy/host-path hygiene, internal conservation, telescoping audit, and cross-file SHA-256 lineage); cryptographic <code>--replay</code> runs in Python CLI. Synthetic offline bookkeeping only; does not auto-clear jobs or resolve <code>BG-001..015</code>.
        </div>

        <div id="inspectorDropzone" class="dropzone">
          <div class="dropzone-row">
            <div class="control" style="flex:1 1 240px;">
              <label for="inspector-file">Load or Drop Local Handoff / Report JSON File(s) (1&ndash;32 files)</label>
              <input id="inspector-file" class="inspector-file-input" type="file" accept=".json,application/json" multiple>
            </div>
            <div class="control" style="flex:1 1 240px;">
              <label for="inspector-template">Or Clone Embedded Canonical Fixture Template</label>
              <select id="inspector-template"></select>
            </div>
          </div>
{explorer_inspector_ui.REPORT_INSPECTOR_PREVIEW_HTML}
        </div>

        <div class="control" style="margin-bottom:8px;">
          <label for="inspector-json">Local JSON Editor (UTF-8, strict RFC 8259 — handoffs, 7 analytical reports, bundle-export/1, bundle-diff/1, bundle-series/1, or stress-fuzz/1)</label>
          <textarea id="inspector-json" class="inspector-textarea" spellcheck="false" placeholder="Drop local handoffs/report JSON file(s) above, select a canonical fixture template, or paste any supported synthetic-aerial-* JSON here..."></textarea>
        </div>

        <div class="preset-row">
          <button id="inspectorValidateBtn" class="preset-btn" type="button">Validate &amp; Audit</button>
          <button id="inspectorClearBtn" class="preset-btn" type="button">Clear Local Data</button>
        </div>

        <div class="inspector-diag">
          <span id="inspectorStatusBadge" class="badge info">IDLE</span>
          <span id="inspectorSchemaBadge" class="badge">schema: —</span>
          <span id="inspectorBytes" class="badge">0 / 1,000,000 bytes</span>
          <span id="inspectorSha256" class="badge">sha256: —</span>
        </div>
        <div id="inspectorStatusLive" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></div>
        <div id="inspectorErrorBox" class="inspector-error hidden" role="alert"></div>
{explorer_inspector_ui.REPORT_INSPECTOR_HTML}

        <div id="inspectorResults" class="hidden">
          <div class="controls">
            <div class="control">
              <label for="inspectorScenarioSelect">Inspected Scenario</label>
              <select id="inspectorScenarioSelect"></select>
            </div>
            <div class="control">
              <div class="range-label"><label for="inspectorCompareSlider">--compare-from</label><output id="inspectorCompareVal" class="mono" aria-hidden="true">m=0</output></div>
              <input id="inspectorCompareSlider" type="range" min="0" max="60" value="0" aria-valuetext="minute 0">
            </div>
            <div class="control">
              <div class="range-label"><label for="inspectorAsOfSlider">--as-of</label><output id="inspectorAsOfVal" class="mono" aria-hidden="true">m=0</output></div>
              <input id="inspectorAsOfSlider" type="range" min="0" max="60" value="0" aria-valuetext="minute 0">
            </div>
            <div class="control" style="justify-content:flex-end;">
              <button id="inspectorSteadyBtn" class="preset-btn" type="button">Jump to Steady State</button>
            </div>
          </div>

          <div class="kpi-grid" id="inspectorKpis"></div>

          <div class="delta-grid">
            <div class="delta-box">
              <h3>Review Queue @ --as-of</h3>
              <div class="chip-list" id="inspectorQueueCurrent"></div>
            </div>
            <div class="delta-box">
              <h3>Entered Since --compare-from</h3>
              <div class="chip-list" id="inspectorQueueEntered"></div>
            </div>
            <div class="delta-box">
              <h3>Cleared Since --compare-from</h3>
              <div class="chip-list" id="inspectorQueueCleared"></div>
            </div>
            <div class="delta-box">
              <h3>Still Queued</h3>
              <div class="chip-list" id="inspectorQueueStill"></div>
            </div>
          </div>

          <div class="svg-frame" id="inspectorDepthSvgFrame" tabindex="0" role="region" aria-label="Local handoff review queue depth step function"></div>

          <h3 class="sub-heading">A. 5-Cause Overlap-Aware Dwell Breakdown</h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Local handoff per-job 5-cause dwell breakdown">
            <table>
              <caption class="sr-only">Local handoff per-job 5-cause dwell breakdown</caption>
              <thead>
                <tr>
                  <th scope="col">Job ID</th>
                  <th scope="col">Status @ Steady</th>
                  <th scope="col">Queued (min)</th>
                  <th scope="col">Own / Cascade</th>
                  <th scope="col">Overdue</th>
                  <th scope="col">Unconf</th>
                  <th scope="col">Missing Pre</th>
                  <th scope="col">Before Pre</th>
                  <th scope="col">Unconf Pre</th>
                </tr>
              </thead>
              <tbody id="inspectorDwellBody"></tbody>
            </table>
          </div>

          <h3 class="sub-heading">B. Visible Dependency Issues @ <code>--as-of</code></h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Local handoff visible dependency issues">
            <table>
              <caption class="sr-only">Local handoff visible dependency issues at --as-of</caption>
              <thead>
                <tr>
                  <th scope="col">Job ID</th>
                  <th scope="col">Prerequisite ID</th>
                  <th scope="col">Reason</th>
                </tr>
              </thead>
              <tbody id="inspectorIssuesBody"></tbody>
            </table>
          </div>

          <div class="receipt-head">
            <h3 class="sub-heading" style="margin:0;">C. Local Canonical Read-Only JSON Receipt</h3>
            <div class="receipt-actions">
              <button id="inspectorCopyBtn" class="preset-btn" type="button">Copy JSON Receipt</button>
              <button id="inspectorDownloadReceiptBtn" class="preset-btn" type="button" disabled>Download JSON Receipt</button>
            </div>
          </div>
          <pre id="inspectorReceiptPre" class="receipt-pre" tabindex="0" role="region" aria-label="Local canonical read-only JSON receipt"></pre>
          <div id="inspectorReceiptHint" class="replay-hint hidden"></div>
        </div>
      </section>

      <section id="staffing" class="card" aria-labelledby="h-staffing">
        <h2 id="h-staffing">11. Staffing Envelope — Inverse Capacity, Zero-Churn &amp; Policy Anomalies (<code>staffing_envelope.py</code>)</h2>
        <div class="local-notice" role="region" aria-label="Staffing envelope non-claims">
          <strong>Synthetic offline bookkeeping only.</strong> These grids sweep four small synthetic handoff fixtures plus the <code>settlement-007</code> 72h replay with one declared shift window and a constant review time per item. They are not a staffing recommendation, crew schedule, roster, or forecast. &ldquo;Infeasible&rdquo; means infeasible within the swept grid only, never in general. <code>audit.py</code> auto-clears nothing in any cell (auto-cleared = 0). <code>BG-001..015</code> remain UNRESOLVED. AI-assisted personal hobby and learning prototype, agent-run, owner review pending. Every number is precomputed in Python through the public API of <code>staffing_envelope.py</code> and embedded read-only; the browser only filters and draws it.
        </div>

        <div class="controls">
          <div class="control">
            <label for="staffingFixtureSelect">Fixture (swept grid)</label>
            <select id="staffingFixtureSelect"></select>
          </div>
          <div class="control">
            <div class="control-label" id="staffingDeltaLabel">Receipt delay (evidence receipts shifted later)</div>
            <div class="preset-row" id="staffingDeltaBtns" role="group" aria-labelledby="staffingDeltaLabel" style="margin-bottom:0;"></div>
          </div>
          <div class="control">
            <div class="control-label" id="staffingRateLabel">Review time per item</div>
            <div class="preset-row" id="staffingRateBtns" role="group" aria-labelledby="staffingRateLabel" style="margin-bottom:0;"></div>
          </div>
          <div class="control">
            <div class="control-label" id="staffingPolicyLabel">Causal triage policy</div>
            <div class="preset-row" id="staffingPolicyBtns" role="group" aria-labelledby="staffingPolicyLabel" style="margin-bottom:0;"></div>
          </div>
          <div class="control">
            <div class="control-label" id="staffingSlaLabel">SLA overlay</div>
            <div class="preset-row" role="group" aria-labelledby="staffingSlaLabel" style="margin-bottom:0;">
              <button id="staffingSlaToggle" class="preset-btn" type="button" aria-pressed="true">Highlight SLA failures</button>
            </div>
          </div>
        </div>

        <div class="kpi-grid" id="staffingKpis"></div>

        <h3 class="sub-heading">A. Shift Capacity Heat-Map (shift start &times; shift duration)</h3>
        <div class="legend" aria-label="Heat-map legend">
          <span><i class="swatch" style="background:var(--ok-soft);border-color:var(--ok)"></i>Zero carryover and zero churn</span>
          <span><i class="swatch" style="background:var(--warn-soft);border-color:var(--warn)"></i>Zero carryover, transient churn</span>
          <span><i class="swatch" style="background:var(--danger-soft);border-color:var(--danger)"></i>Untriaged carryover (wait is &infin;)</span>
          <span><i class="swatch hatch"></i>Hatch + dashed outline + &times; mark = SLA max wait not met (colour is never the only cue)</span>
        </div>
        <div class="svg-frame" id="staffingHeatmapFrame" tabindex="0" role="region" aria-label="Shift capacity heat-map"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Exact heat-map values as a table">
          <table id="staffingGridTable">
            <caption class="sr-only">Exact values behind the shift capacity heat-map for the selected fixture, receipt delay, review time, and policy</caption>
            <thead>
              <tr>
                <th scope="col">Shift [start, end)</th>
                <th scope="col">Untriaged carryover</th>
                <th scope="col">Triaged persistent</th>
                <th scope="col">Transient churn</th>
                <th scope="col">Organically cleared</th>
                <th scope="col">Triage minutes / shift</th>
                <th scope="col">Max wait</th>
                <th scope="col">SLA</th>
                <th scope="col">Cell state</th>
              </tr>
            </thead>
            <tbody id="staffingGridBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">B. Zero-Carryover Minimum-Duration Frontier</h3>
        <p class="sub">For each shift start, the shortest swept shift duration that leaves zero untriaged persistent carryover, per policy. Hollow markers on the dashed top line mean no swept duration works (infeasible in grid).</p>
        <div class="legend" id="staffingFrontierLegend" aria-label="Frontier legend"></div>
        <div class="svg-frame" id="staffingFrontierFrame" tabindex="0" role="region" aria-label="Zero-carryover minimum shift duration frontier"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Frontier values as a table">
          <table>
            <caption class="sr-only">Minimum shift durations per policy and shift start for the selected receipt delay and review time</caption>
            <thead>
              <tr>
                <th scope="col">Policy</th>
                <th scope="col">Shift start</th>
                <th scope="col">Min duration, zero carryover</th>
                <th scope="col">Min duration, SLA met</th>
                <th scope="col">Earliest zero-churn (start / min duration)</th>
              </tr>
            </thead>
            <tbody id="staffingFrontierBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">C. Graham Anomalies &amp; Policy Divergence</h3>
        <p class="sub">A Graham anomaly is a discrete non-preemptive scheduling effect: giving a shift more minutes, or reviewing faster, can make a metric worse. Both are reported for the whole fixture grid rather than hidden.</p>
        <div class="delta-grid" id="staffingGrahamHost"></div>
        <p class="sub" id="staffingDivergenceNote"></p>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Policy divergence cells">
          <table>
            <caption class="sr-only">Grid cells where the four causal triage policies disagree on at least one metric</caption>
            <thead>
              <tr>
                <th scope="col">Receipt delay</th>
                <th scope="col">Review time</th>
                <th scope="col">Shift [start, end)</th>
                <th scope="col">Diverging metrics</th>
                <th scope="col">Per-policy outcome</th>
                <th scope="col">Best policies</th>
              </tr>
            </thead>
            <tbody id="staffingDivergenceBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">D. <code>settlement-007</code> 72h Multi-Day Recovery Envelope</h3>
        <p class="sub">Uniform storm-free evening shift (19:30 start on each of the three days) swept over daily capacity and review time. Carryover is shown as Day 1 / Day 2 / Day 3 items still queued at the end of each evening shift. With 9 persistent items over 3 days the continuous floor is 3 items per day, i.e. 15 / 30 / 45 / 60 min per day at 5 / 10 / 15 / 20 min per item; the grid steps of 10 min per day round those up to 30 / 30 / 50 / 60.</p>
        <div class="control" style="margin-bottom:10px;">
          <div class="control-label" id="staffingS007PolicyLabel">Causal triage policy (matrix)</div>
          <div class="preset-row" id="staffingS007PolicyBtns" role="group" aria-labelledby="staffingS007PolicyLabel" style="margin-bottom:0;"></div>
        </div>
        <div class="badge-row" id="staffingS007Baseline" role="group" aria-label="Canonical settlement-007 baseline parity" style="margin-bottom:12px;"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="settlement-007 72h recovery envelope matrix">
          <table>
            <caption class="sr-only">Carryover per day for each review time and daily capacity, with the minimum zero-carryover capacity highlighted</caption>
            <thead id="staffingS007Head"></thead>
            <tbody id="staffingS007Body"></tbody>
          </table>
        </div>
      </section>
    </main>

    <footer>
      Explorer v8 — Generated deterministically by <code>build_explorer.py</code> from local synthetic repository fixtures. No telemetry, cookies, external scripts, uploads, or network requests.
    </footer>
  </div>

  <script id="explorer-data" type="application/json">{embedded_json}</script>
  <script>
{_BEFORE_ENGINE_JS}
{_AUDIT_ENGINE_JS}
{_AFTER_ENGINE_JS}
}})();
  </script>
</body>
</html>
"""
    out = explorer_compaction.compact_html(raw_html) + "\n"
    out_bytes = len(out.encode("utf-8"))
    if out_bytes >= TARGET_HTML_BYTES:
        raise ValueError(
            f"rendered explorer HTML is {out_bytes} bytes, must stay strictly below "
            f"{TARGET_HTML_BYTES}-byte target"
        )
    if out_bytes >= MAX_HTML_BYTES:
        raise ValueError(
            f"rendered explorer HTML is {out_bytes} bytes, exceeds {MAX_HTML_BYTES}-byte limit"
        )
    return out


def _write_html_file(path: Path | str, html_text: str) -> bytes:
    encoded = html_text.encode("utf-8")
    return safe_outputs.write_atomic_bytes(
        path,
        encoded,
        max_bytes=MAX_HTML_BYTES,
        label="explorer output path",
        create_parents=True,
        fsync=True,
    )


def _read_existing_html_file(path: Path | str) -> bytes | None:
    """Safely read an existing regular non-symlink HTML file with strict non-blocking bounds."""
    if not safe_outputs.validate_parent_dirs(
        path, label="explorer output path", allow_missing=True
    ):
        return None
    target = Path(path)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError("explorer output path is not accessible") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("explorer output path must not be a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(target, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError("explorer output path must be a readable regular file") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("explorer output path must be a regular file")
        chunks: list[bytes] = []
        remaining = MAX_HTML_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        existing = b"".join(chunks)
    finally:
        os.close(descriptor)
    if len(existing) > MAX_HTML_BYTES:
        raise ValueError(f"existing explorer HTML exceeds the {MAX_HTML_BYTES}-byte limit")
    return existing


def main(argv: Sequence[str] | None = None) -> int:
    parser = cli_hygiene.RedactingArgumentParser(description=__doc__, redact_roots=(REPO_ROOT,))
    parser.add_argument(
        "--out",
        default=DEFAULT_OUT_PATH,
        help="Destination HTML file (default: docs/index.html)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify that the target HTML file matches freshly generated bytes exactly",
    )
    args = parser.parse_args(argv)
    display_out = cli_hygiene.redact_cli_text(str(args.out), extra_roots=(REPO_ROOT,))
    try:
        if args.check:
            existing = _read_existing_html_file(args.out)
            if existing is None:
                print(f"explorer check FAILED: missing {display_out}", file=sys.stderr)
                return 1
            rendered_bytes = render_explorer_html().encode("utf-8")
            if existing != rendered_bytes:
                print(
                    f"explorer check FAILED: {display_out} is stale "
                    f"(expected {len(rendered_bytes)} bytes, got {len(existing)} bytes); "
                    "re-run `python3 -B build_explorer.py`",
                    file=sys.stderr,
                )
                return 1
            digest = hashlib.sha256(rendered_bytes).hexdigest()
            print(
                f"explorer check OK: {display_out} ({len(rendered_bytes)} bytes, sha256={digest})"
            )
            return 0
        safe_outputs.preflight_atomic_target(
            args.out, label="explorer output path", create_parents=True
        )
        rendered = render_explorer_html()
        written = _write_html_file(args.out, rendered)
        digest = hashlib.sha256(written).hexdigest()
        print(f"wrote {display_out} ({len(written)} bytes, sha256={digest})")
        return 0
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.error(cli_hygiene.redact_cli_text(str(exc), extra_roots=(REPO_ROOT,)))


if __name__ == "__main__":
    raise SystemExit(main())

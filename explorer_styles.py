#!/usr/bin/env python3
"""Static CSS and bootstrap JS templates for Offline Audit Explorer v8.

Zero-dependency pure Python standard library leaf module (Python 3.9-3.13
compatible). Imports no repository modules; consumed by :mod:`explorer_assets`
for CSS compaction and theme-toggle bootstrap assembly.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

__all__ = [
    "BASE_CSS",
    "BEFORE_ENGINE_JS_RAW",
    "STAFFING_CSS",
]


BASE_CSS = r"""    :root {
      color-scheme: light dark;
      --bg: #f6f8fa;
      --surface: #ffffff;
      --surface-alt: #f0f4f8;
      --border: #d0d7de;
      --control-border: #6e7781;
      --text: #1f2328;
      --muted: #59636e;
      --accent: #0969da;
      --accent-soft: #ddf4ff;
      --ok: #1a7f37;
      --ok-soft: #dafbe1;
      --warn: #9a6700;
      --warn-soft: #fff8c5;
      --danger: #cf222e;
      --danger-soft: #ffebe9;
      --eclipse: #384664;
      --sunlit: #f2b705;
      --shadow: 0 1px 2px rgba(31, 35, 40, 0.06);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    [data-theme="light"] {
      color-scheme: light;
    }
    [data-theme="dark"] {
      color-scheme: dark;
      --bg: #0d1117;
      --surface: #161b22;
      --surface-alt: #1c2128;
      --border: #30363d;
      --control-border: #7d8590;
      --text: #e6edf3;
      --muted: #8b949e;
      --accent: #58a6ff;
      --accent-soft: #13233a;
      --ok: #3fb950;
      --ok-soft: #12261e;
      --warn: #d29922;
      --warn-soft: #2e2410;
      --danger: #f85149;
      --danger-soft: #31171a;
      --eclipse: #263147;
      --sunlit: #d4a017;
      --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
    }
    @media (prefers-color-scheme: dark) {
      :root:not([data-theme="light"]) {
        --bg: #0d1117;
        --surface: #161b22;
        --surface-alt: #1c2128;
        --border: #30363d;
        --control-border: #7d8590;
        --text: #e6edf3;
        --muted: #8b949e;
        --accent: #58a6ff;
        --accent-soft: #13233a;
        --ok: #3fb950;
        --ok-soft: #12261e;
        --warn: #d29922;
        --warn-soft: #2e2410;
        --danger: #f85149;
        --danger-soft: #31171a;
        --eclipse: #263147;
        --sunlit: #d4a017;
        --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
      }
    }
    * { box-sizing: border-box; }
    ::placeholder { color: var(--muted); opacity: 1; }
    html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.5; }
    .wrap { max-width: 1220px; margin: 0 auto; padding: 16px; }
    .sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
    .skip-link { position: absolute; left: -9999px; top: 8px; background: var(--accent); color: var(--surface); padding: 8px 12px; border-radius: 6px; z-index: 100; }
    .skip-link:focus { left: 16px; }
    header.hero { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; box-shadow: var(--shadow); margin-bottom: 16px; }
    .hero-top { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; }
    .hero h1 { margin: 0 0 4px; font-size: 1.45rem; letter-spacing: -0.01em; }
    .hero p { margin: 0; color: var(--muted); font-size: 0.93rem; max-width: 78ch; }
    .theme-btn { border: 1px solid var(--control-border); background: var(--surface-alt); color: var(--text); border-radius: 8px; padding: 6px 12px; min-height: 32px; font-size: 0.85rem; cursor: pointer; font-weight: 600; }
    .theme-btn:hover, .inspector-file-input::file-selector-button:hover { border-color: var(--accent); }
    .theme-btn:focus-visible, .preset-btn:focus-visible, nav.toc a:focus-visible, .control select:focus-visible, .control input:focus-visible, .skip-link:focus-visible, .inspector-file-input:focus-visible, .receipt-pre:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .boundary-banner { margin-top: 14px; padding: 12px 14px; border-radius: 8px; border: 1px solid var(--danger); background: var(--danger-soft); }
    .boundary-title { font-weight: 700; font-size: 0.86rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--danger); margin-bottom: 8px; }
    .badge-row { display: flex; flex-wrap: wrap; gap: 6px; }
    .badge { display: inline-flex; align-items: center; gap: 4px; font-family: var(--mono); font-size: 0.76rem; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--border); background: var(--surface-alt); color: var(--text); max-width: 100%; overflow-wrap: anywhere; }
    .badge.danger { border-color: var(--danger); background: var(--surface); color: var(--danger); font-weight: 600; }
    .badge.warn { border-color: var(--warn); background: var(--warn-soft); color: var(--warn); font-weight: 600; }
    .badge.ok { border-color: var(--ok); background: var(--ok-soft); color: var(--ok); font-weight: 600; }
    .badge.info { border-color: var(--accent); background: var(--accent-soft); color: var(--accent); font-weight: 600; }
    .badge.nowrap { white-space: nowrap; }
    nav.toc { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
    nav.toc a { text-decoration: none; color: var(--text); background: var(--surface); border: 1px solid var(--control-border); border-radius: 8px; padding: 6px 12px; font-size: 0.86rem; font-weight: 600; }
    nav.toc a:hover { border-color: var(--accent); color: var(--accent); }
    section.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 18px; box-shadow: var(--shadow); }
    section.card h2 { margin: 0 0 6px; font-size: 1.18rem; }
    .sub { margin: 0 0 14px; color: var(--muted); font-size: 0.9rem; }
    .controls { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 12px; padding: 12px; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 12px; }
    .controls > *, .kpi-grid > *, .delta-grid > *, .matrix-stack > * { min-width: 0; }
    .control { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
    .control label, .control .control-label, .control .range-label { font-size: 0.82rem; font-weight: 600; color: var(--muted); display: block; }
    .control .range-label { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }
    .control select, .control input[type="range"] { width: 100%; max-width: 100%; accent-color: var(--accent); }
    .control select { padding: 6px 8px; border-radius: 6px; border: 1px solid var(--control-border); background: var(--surface); color: var(--text); font-size: 0.88rem; text-overflow: ellipsis; }
    #carryoverInfo { overflow-wrap: anywhere; }
    .preset-row { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 14px; }
    .preset-btn { border: 1px solid var(--control-border); background: var(--surface-alt); color: var(--text); border-radius: 6px; padding: 5px 10px; min-height: 28px; font-size: 0.8rem; font-weight: 600; cursor: pointer; }
    .preset-btn:hover, .preset-btn[aria-pressed="true"] { border-color: var(--accent); background: var(--accent-soft); color: var(--accent); }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 10px; margin-bottom: 14px; }
    .kpi { background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }
    .kpi.kpi-wide { grid-column: span 2; }
    @media (max-width: 560px) { .kpi.kpi-wide { grid-column: span 1; } }
    .kpi .k-label { font-size: 0.76rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }
    .kpi .k-val { font-family: var(--mono); font-size: 1.05rem; font-weight: 700; margin-top: 2px; overflow-wrap: anywhere; }
    .delta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; margin-bottom: 14px; }
    .delta-box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; background: var(--surface-alt); }
    .delta-box h3 { margin: 0 0 6px; font-size: 0.84rem; text-transform: uppercase; letter-spacing: 0.03em; color: var(--muted); }
    .chip-list { display: flex; flex-wrap: wrap; gap: 5px; min-height: 24px; }
    .svg-frame { width: 100%; overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; background: var(--surface-alt); padding: 8px; margin-bottom: 14px; }
    .svg-frame svg { display: block; width: 100%; height: auto; }
    .table-wrap { width: 100%; overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; }
    .table-wrap:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
    th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--border); white-space: nowrap; }
    th { background: var(--surface-alt); font-weight: 700; color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.03em; white-space: normal; }
    tbody th { text-transform: none; letter-spacing: 0; font-size: 0.82rem; color: var(--text); background: var(--surface); }
    tbody th.mono { white-space: nowrap; }
    td.wrap-cell { white-space: normal; overflow-wrap: anywhere; min-width: 170px; }
    td.wrap-compact, tbody th.wrap-compact { white-space: normal; overflow-wrap: break-word; }
    @media (max-width: 720px) { td.wrap-compact, tbody th.wrap-compact { min-width: 150px; } }
    .badge-stack { display: flex; flex-wrap: wrap; gap: 4px; }
    .sub-heading { margin: 18px 0 6px; font-size: 0.98rem; }
    tr:last-child td { border-bottom: none; }
    td.mono, th.mono { font-family: var(--mono); }
    .cell-ok { background: var(--ok-soft); color: var(--ok); font-weight: 700; }
    .cell-warn { background: var(--warn-soft); color: var(--warn); font-weight: 700; }
    .cell-danger { background: var(--danger-soft); color: var(--danger); font-weight: 700; }
    .cell-base { outline: 2px solid var(--accent); outline-offset: -2px; }
    tr.row-active td, tr.row-active th { background: var(--accent-soft); }
    .legend { display: flex; flex-wrap: wrap; gap: 12px; font-size: 0.8rem; color: var(--muted); margin: 8px 0 12px; }
    .legend span { display: inline-flex; align-items: center; gap: 5px; }
    .swatch { width: 12px; height: 12px; border-radius: 3px; display: inline-block; border: 1px solid var(--border); }
    .swatch.dot { border-radius: 50%; }
    .swatch.diamond { transform: rotate(45deg); width: 9px; height: 9px; border-radius: 1px; }
    .matrix-stack { display: flex; flex-direction: column; gap: 18px; }
    .local-notice { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--accent); background: var(--accent-soft); font-size: 0.85rem; margin-bottom: 12px; }
    .dropzone { border: 2px dashed var(--control-border); border-radius: 8px; padding: 12px; background: var(--surface-alt); margin-bottom: 12px; }
    .dropzone.drag-over { border-color: var(--accent); background: var(--accent-soft); }
    .dropzone-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    .inspector-file-input { max-width: 100%; font-size: 0.84rem; }
    .inspector-file-input::file-selector-button { border: 1px solid var(--control-border); background: var(--surface); color: var(--text); border-radius: 6px; padding: 4px 10px; font-size: 0.8rem; font-weight: 600; cursor: pointer; margin-right: 8px; }
    .inspector-textarea { width: 100%; min-height: 150px; font-family: var(--mono); font-size: 0.82rem; padding: 10px; border-radius: 8px; border: 1px solid var(--control-border); background: var(--surface); color: var(--text); resize: vertical; margin-bottom: 10px; }
    .inspector-textarea:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .inspector-diag { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 10px 12px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface-alt); margin-bottom: 12px; }
    .inspector-error { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--danger); background: var(--danger-soft); color: var(--danger); font-family: var(--mono); font-size: 0.82rem; margin-bottom: 12px; overflow-wrap: anywhere; }
    .receipt-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin: 16px 0 6px; }
    .receipt-pre { margin: 0; padding: 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-alt); font-family: var(--mono); font-size: 0.78rem; max-height: 260px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
    .hidden { display: none !important; }
    footer { text-align: center; color: var(--muted); font-size: 0.8rem; padding: 12px 0 24px; }
    code { font-family: var(--mono); font-size: 0.85em; }"""


STAFFING_CSS = r"""    .svg-frame:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .preset-btn:disabled { opacity: 0.55; cursor: not-allowed; border-color: var(--border); }
    .preset-btn:disabled:hover { border-color: var(--border); background: var(--surface-alt); color: var(--text); }
    .swatch.hatch { background: repeating-linear-gradient(45deg, var(--text) 0 2px, transparent 2px 6px); border: 1.5px dashed var(--text); }
    .callout-list { margin: 6px 0 0; padding-left: 18px; font-size: 0.82rem; }
    .callout-list li { margin-bottom: 4px; overflow-wrap: anywhere; }
    .delta-box h3 .badge { margin-left: 4px; text-transform: none; letter-spacing: 0; }
    #staffingFrontierLegend b { font-size: 0.95rem; }
    @media (max-width: 720px) { .svg-frame svg { min-width: 760px; } }"""



BEFORE_ENGINE_JS_RAW = r"""(function () {
  "use strict";
  const themeBtn = document.getElementById("themeToggle");
  const themeStatus = document.getElementById("themeStatus");
  const schemeMeta = document.querySelector('meta[name="color-scheme"]');
  const themeModes = ["auto", "light", "dark"];
  let themeIdx = 0;
  themeBtn.addEventListener("click", function () {
    themeIdx = (themeIdx + 1) % themeModes.length;
    const mode = themeModes[themeIdx];
    const label = mode === "auto" ? "Auto" : (mode === "dark" ? "Dark" : "Light");
    if (mode === "auto") {
      document.documentElement.removeAttribute("data-theme");
      if (schemeMeta) schemeMeta.setAttribute("content", "light dark");
    } else {
      document.documentElement.setAttribute("data-theme", mode);
      if (schemeMeta) schemeMeta.setAttribute("content", mode);
    }
    themeBtn.textContent = "Theme: " + label;
    themeBtn.setAttribute("aria-label", "Theme: " + label + " \u2014 toggle color theme");
    if (themeStatus) {
      const msg = "Color theme set to " + label;
      themeStatus.textContent = "";
      themeStatus.textContent = msg;
    }
  });"""

#!/usr/bin/env python3
"""Static Section 10 Inspector CSS, HTML, and DOM UI JS templates for Explorer v8.

Zero-dependency pure Python standard library leaf module (Python 3.9-3.13
compatible). Imports no repository modules so static HTML/asset generation
(:mod:`explorer_assets`, :mod:`build_explorer`) never transitively imports
:mod:`explorer_bundle_oracle`.

Design boundaries (hard):
- Zero ``innerHTML`` / ``outerHTML`` / ``insertAdjacentHTML`` / ``document.write`` /
  external network APIs; strict ``default-src 'none'`` CSP preserved.
- Zero host-path substrings in templates or comments.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

__all__ = [
    "REPORT_INSPECTOR_CSS",
    "REPORT_INSPECTOR_HTML",
    "REPORT_INSPECTOR_PREVIEW_HTML",
    "REPORT_INSPECTOR_UI_JS",
]


REPORT_INSPECTOR_CSS: str = r"""    .bundle-panel { margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--border); }
    .checks-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 175px), 1fr)); gap: 8px; margin-bottom: 12px; }
    .check-card { padding: 8px 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-alt); display: flex; flex-direction: column; gap: 4px; }
    .check-card .c-name { font-family: var(--mono); font-size: 0.74rem; color: var(--muted); overflow-wrap: anywhere; }
    .lineage-banner { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-alt); font-size: 0.84rem; margin-bottom: 12px; overflow-wrap: anywhere; }
    .lineage-banner.lineage-ok { border-color: var(--ok); background: var(--ok-soft); }
    .lineage-banner.lineage-warn { border-color: var(--warn); background: var(--warn-soft); }
    .lineage-banner.lineage-danger { border-color: var(--danger); background: var(--danger-soft); }
    .bundle-tray { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
    .bundle-tab { border: 1px solid var(--control-border, var(--border)); background: var(--surface-alt); color: var(--text); border-radius: 8px; padding: 6px 10px; font-size: 0.8rem; cursor: pointer; display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px; text-align: left; max-width: 100%; }
    .bundle-tab:hover { border-color: var(--accent); }
    .bundle-tab:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .bundle-tab[aria-selected="true"] { border-color: var(--accent); background: var(--accent-soft); font-weight: 600; }
    .report-detail { border: 1px solid var(--border); border-radius: 8px; padding: 12px; background: var(--surface); margin-bottom: 12px; }
    .replay-hint { padding: 10px 12px; border-radius: 8px; border: 1px dashed var(--border); background: var(--surface-alt); font-size: 0.82rem; color: var(--muted); overflow-wrap: anywhere; }
    .replay-hint code { display: block; margin-top: 6px; padding: 8px 10px; border-radius: 6px; background: var(--surface); border: 1px solid var(--border); color: var(--text); overflow-x: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
    .cli-hint-row { display: flex; flex-wrap: wrap; align-items: stretch; gap: 8px; margin-top: 6px; }
    .cli-hint-row code { flex: 1 1 260px; margin-top: 0; }
    .cli-hint-row .cli-copy-btn { flex: 0 0 auto; align-self: center; }
    .kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 8px; margin-bottom: 10px; }
    .kv-item { padding: 8px 10px; border-radius: 6px; border: 1px solid var(--border); background: var(--surface-alt); font-size: 0.82rem; overflow-wrap: anywhere; }
    .kv-item .kv-k { font-family: var(--mono); font-size: 0.72rem; color: var(--muted); display: block; }
    .kv-item .kv-v { font-family: var(--mono); font-size: 0.82rem; font-weight: 600; }
    .series-controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: end; margin-bottom: 10px; }
    .series-controls .control { flex: 1 1 210px; min-width: 0; }
    .series-controls select { width: 100%; max-width: 100%; }
    .preview-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: 10px; padding-top: 10px; border-top: 1px dashed var(--border); }
    .preview-bar-label { font-size: 0.82rem; font-weight: 600; color: var(--muted); }
    .preview-banner { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--warn); background: var(--warn-soft); color: var(--text); font-size: 0.84rem; margin-bottom: 12px; overflow-wrap: anywhere; }
    .preview-banner strong { color: var(--warn); font-family: var(--mono); letter-spacing: 0.02em; }
    .receipt-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .bundle-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 10px; }
"""


REPORT_INSPECTOR_PREVIEW_HTML: str = r"""          <div class="preview-bar" role="group" aria-label="Try built-in synthetic previews">
            <span class="preview-bar-label">Try built-in synthetic previews:</span>
            <button id="inspectorPreviewExportBtn" class="preset-btn" type="button" aria-pressed="false">Preview Export Receipt</button>
            <button id="inspectorPreviewDiffBtn" class="preset-btn" type="button" aria-pressed="false">Preview 2-Bundle Diff</button>
            <button id="inspectorPreviewSeriesBtn" class="preset-btn" type="button" aria-pressed="false">Preview 3-Bundle Series</button>
          </div>"""


REPORT_INSPECTOR_HTML: str = r"""        <div id="inspectorPreviewBanner" class="preview-banner hidden" role="status" aria-live="polite" hidden>
          <strong>SYNTHETIC IN-BROWSER PREVIEW</strong> &mdash; generated client-side from embedded study fixtures for offline exploration (not an uploaded local file). <span id="inspectorPreviewMeta" class="mono"></span>
        </div>
        <div id="inspectorBundlePanel" class="bundle-panel hidden">
          <div class="bundle-head">
            <h3 class="sub-heading" style="margin:0;">Offline Analytical Report &amp; Multi-File Bundle Verification (5 Read-Only Checks)</h3>
            <button id="inspectorBundleDownloadBtn" class="preset-btn hidden" type="button" disabled hidden>Download Selected JSON</button>
          </div>
          <div id="inspectorChecksGrid" class="checks-grid"></div>
          <div id="inspectorLineageBanner" class="lineage-banner" aria-live="polite"></div>
          <div id="inspectorBundleTray" class="bundle-tray" role="tablist" aria-label="Loaded analytical report artifacts"></div>
          <div id="inspectorReportDetail" class="report-detail" role="tabpanel"></div>
          <div id="inspectorReplayHint" class="replay-hint"></div>
        </div>
"""


REPORT_INSPECTOR_UI_JS: str = r"""// Section 10: Offline Local Handoff & Multi-Kind Report Bundle Inspector (Local Browser Only)
(function renderLocalInspector() {
  const $ = function (id) { return document.getElementById(id); };
  const fileInput = $("inspector-file"), dropzone = $("inspectorDropzone"), templateSelect = $("inspector-template");
  const jsonArea = $("inspector-json"), validateBtn = $("inspectorValidateBtn"), clearBtn = $("inspectorClearBtn");
  const statusBadge = $("inspectorStatusBadge"), statusLive = $("inspectorStatusLive"), schemaBadge = $("inspectorSchemaBadge"), bytesEl = $("inspectorBytes"), shaEl = $("inspectorSha256"), errorBox = $("inspectorErrorBox");
  const resultsWrap = $("inspectorResults"), scenarioSelect = $("inspectorScenarioSelect"), compareSlider = $("inspectorCompareSlider"), asOfSlider = $("inspectorAsOfSlider");
  const compareVal = $("inspectorCompareVal"), asOfVal = $("inspectorAsOfVal"), steadyBtn = $("inspectorSteadyBtn"), kpiHost = $("inspectorKpis");
  const qCur = $("inspectorQueueCurrent"), qEnt = $("inspectorQueueEntered"), qClr = $("inspectorQueueCleared"), qStl = $("inspectorQueueStill");
  const depthFrame = $("inspectorDepthSvgFrame"), dwellBody = $("inspectorDwellBody"), issuesBody = $("inspectorIssuesBody"), receiptPre = $("inspectorReceiptPre"), copyBtn = $("inspectorCopyBtn"), dlRcptBtn = $("inspectorDownloadReceiptBtn"), rcptHint = $("inspectorReceiptHint");
  const bundlePanel = $("inspectorBundlePanel"), bDlBtn = $("inspectorBundleDownloadBtn"), checksGrid = $("inspectorChecksGrid"), lineageBanner = $("inspectorLineageBanner"), bundleTray = $("inspectorBundleTray"), reportDetail = $("inspectorReportDetail"), replayHint = $("inspectorReplayHint");
  const previewBtns = [["export", $("inspectorPreviewExportBtn")], ["diff", $("inspectorPreviewDiffBtn")], ["series", $("inspectorPreviewSeriesBtn")]];
  const previewBanner = $("inspectorPreviewBanner"), previewMeta = $("inspectorPreviewMeta");

  let activeState = null, activeBundleState = null, selectedArtifactIdx = 0, readSeq = 0, copySeq = 0;
  const COPY_UNAVAIL_ANN = "Clipboard copy unavailable; select text to copy";
  const copyTimers = new Map();
  const rawCliName = s => (typeof s === "string" && (s.indexOf("\x00") !== -1 || _rHasLoneSurrogate(s))) ? "<invalid-path>" : s;
  function clearBtnCopyTimer(btn) {
    if (!btn) return;
    const entry = copyTimers.get(btn);
    if (entry !== undefined) { clearTimeout(entry.tid); copyTimers.delete(btn); }
  }
  function clearCopyTimersIn(root) {
    if (!root) return;
    for (const [btn, entry] of Array.from(copyTimers.entries())) {
      if (btn === root || btn.isConnected === false || (typeof root.contains === "function" && root.contains(btn))) {
        clearTimeout(entry.tid);
        copyTimers.delete(btn);
      }
    }
  }
  function clearAllCopyTimers() {
    copySeq += 1;
    for (const [btn, entry] of copyTimers.entries()) {
      clearTimeout(entry.tid);
      if (btn.isConnected !== false) btn.textContent = entry.idleLabel;
    }
    copyTimers.clear();
  }
  function announceCopyStatus(msg) {
    if (!statusLive || !msg) return;
    const next = statusLive.textContent === msg ? (msg + "\u00a0") : msg;
    statusLive.textContent = "";
    statusLive.textContent = next;
  }
  function setBtnCopyLabel(btn, label, idleLabel, liveMsg) {
    if (!btn || btn.isConnected === false) return;
    btn.textContent = label;
    announceCopyStatus(liveMsg);
    clearBtnCopyTimer(btn);
    const tid = setTimeout(function () {
      const cur = copyTimers.get(btn);
      if (cur && cur.tid === tid) copyTimers.delete(btn);
      if (btn.isConnected !== false) btn.textContent = idleLabel;
    }, 1400);
    copyTimers.set(btn, { tid: tid, idleLabel: idleLabel });
  }
  function restoreFocus(target) {
    if (!target || target.isConnected === false || typeof target.focus !== "function") return;
    try { target.focus({ preventScroll: true }); }
    catch (_e) { try { target.focus(); } catch (_e2) {} }
  }
  function fallbackCopy(text, btn, idleLabel, copiedLabel, copiedAnn) {
    if (!document.body || typeof document.body.appendChild !== "function") {
      setBtnCopyLabel(btn, "Copy unavailable", idleLabel, COPY_UNAVAIL_ANN);
      return;
    }
    const prev = document.activeElement;
    const ta = document.createElement("textarea");
    ta.value = text; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.top = "0"; ta.style.left = "-9999px";
    let ok = false;
    try {
      document.body.appendChild(ta);
      if (typeof ta.select === "function") ta.select();
      ok = Boolean(document.execCommand("copy"));
    } catch (_e) {
      ok = false;
    } finally {
      if (ta.parentNode && typeof ta.parentNode.removeChild === "function") ta.parentNode.removeChild(ta);
      const tgt = (prev && prev !== ta && prev !== document.body && prev !== document.documentElement && prev.isConnected !== false && typeof prev.focus === "function")
        ? prev
        : ((btn && btn.isConnected !== false && typeof btn.focus === "function") ? btn : null);
      restoreFocus(tgt);
    }
    setBtnCopyLabel(btn, ok ? copiedLabel : "Copy unavailable", idleLabel, ok ? copiedAnn : COPY_UNAVAIL_ANN);
  }
  function copyTextWithFeedback(text, btn, idleLabel, copiedLabel, copiedAnn) {
    if (!text || !btn || btn.isConnected === false) return;
    const seq = readSeq, cSeq = copySeq;
    const stale = () => btn.isConnected === false || seq !== readSeq || cSeq !== copySeq || Boolean(typeof btn.closest === "function" && btn.closest(".hidden,[hidden]"));
    if (typeof navigator !== "undefined" && navigator && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(function () {
        if (stale()) return;
        setBtnCopyLabel(btn, copiedLabel, idleLabel, copiedAnn);
      }).catch(function () {
        if (stale()) return;
        fallbackCopy(text, btn, idleLabel, copiedLabel, copiedAnn);
      });
    } else fallbackCopy(text, btn, idleLabel, copiedLabel, copiedAnn);
  }
  function copyCliCommand(text, btn) { copyTextWithFeedback(text, btn, "Copy CLI", "Copied CLI", "Copied CLI to clipboard"); }
  function appendCliHintRow(host, cmd, ariaLabel) {
    const row = el("div", { class: "cli-hint-row" });
    row.appendChild(el("code", null, cmd));
    const btn = el("button", { class: "preset-btn cli-copy-btn", type: "button", "aria-label": ariaLabel }, "Copy CLI");
    btn.addEventListener("click", function () { copyCliCommand(cmd, btn); });
    row.appendChild(btn);
    host.appendChild(row);
  }
  function fmtBundleErrs(errs, truncated) {
    const list = Array.isArray(errs) ? errs.slice() : [];
    if (truncated) list.push("... (additional errors truncated)");
    return list.join("\n");
  }

  const R_FILE = "local-inspector-receipt.json";
  function dlJson(data, name, fb) {
    if (typeof Blob !== "function" || typeof URL === "undefined" || !URL || typeof URL.createObjectURL !== "function") return;
    const p = data instanceof Uint8Array ? data : (data.endsWith("\n") ? data : data + "\n");
    const u = URL.createObjectURL(new Blob([p], { type: "application/json" }));
    let a = null;
    try {
      a = el("a", { href: u, download: sanitizeDownloadFilename(name, fb), rel: "noopener" });
      a.style.display = "none"; document.body.appendChild(a); a.click();
    } finally {
      if (a && a.parentNode) a.parentNode.removeChild(a);
      setTimeout(() => { try { URL.revokeObjectURL(u); } catch (_e) {} }, 1500);
    }
  }
  function setBDl(s) {
    if (!bDlBtn) return;
    const ok = s !== null;
    bDlBtn.disabled = bDlBtn.hidden = !ok; bDlBtn.classList.toggle("hidden", !ok);
    bDlBtn.textContent = ok ? s.label : "Download Selected JSON";
  }

  function setPreviewBanner(info) {
    const show = Boolean(info);
    if (previewBanner) { previewBanner.hidden = !show; previewBanner.classList.toggle("hidden", !show); }
    if (previewMeta) previewMeta.textContent = show ? ("[" + info.label + " | " + info.filename + "]") : "";
    for (const [k, btn] of previewBtns) if (btn) btn.setAttribute("aria-pressed", String(show && k === info.kind));
  }

  templateSelect.appendChild(el("option", { value: "" }, "-- Load a canonical fixture template --"));
  for (const fx of DATA.fixtures) templateSelect.appendChild(el("option", { value: fx.id }, fx.title + " (" + fx.path + ")"));

  function resetHandoffResults() {
    activeState = null;
    clearAllCopyTimers();
    for (const node of [scenarioSelect, kpiHost, qCur, qEnt, qClr, qStl, depthFrame, dwellBody, issuesBody, receiptPre]) node.textContent = "";
    compareSlider.max = asOfSlider.max = compareSlider.value = asOfSlider.value = "0";
    compareVal.textContent = asOfVal.textContent = "m=0";
    compareSlider.setAttribute("aria-valuetext", "minute 0");
    asOfSlider.setAttribute("aria-valuetext", "minute 0");
    copyBtn.textContent = "Copy JSON Receipt";
    if (dlRcptBtn) dlRcptBtn.disabled = true;
    if (rcptHint) { rcptHint.textContent = ""; rcptHint.classList.add("hidden"); }
    resultsWrap.classList.add("hidden");
  }
  function resetBundleResults() {
    activeBundleState = null; selectedArtifactIdx = 0;
    clearAllCopyTimers();
    for (const node of [checksGrid, lineageBanner, bundleTray, reportDetail, replayHint]) node.textContent = "";
    reportDetail.removeAttribute("aria-labelledby");
    lineageBanner.className = "lineage-banner";
    setBDl(null);
    bundlePanel.classList.add("hidden");
  }
  function resetInspectorResults() { clearAllCopyTimers(); setPreviewBanner(null); resetHandoffResults(); resetBundleResults(); }

  function setDiagnostic(statusText, badgeCls, byteLen, byteCap, shaHex, schemaText, errMsg, fileCount, liveText) {
    statusBadge.className = "badge " + badgeCls;
    statusBadge.textContent = statusText;
    const cap = byteCap || AUDIT_MAX_LOG_BYTES;
    if (typeof fileCount === "number" && fileCount > 1) {
      const unit = cap === REPORT_MAX_BUNDLE_BYTES ? " B total)" : " B/file)";
      bytesEl.textContent = (byteLen === null ? "0" : byteLen.toLocaleString("en-US")) + " bytes across " + fileCount + " files (\u2264 " + cap.toLocaleString("en-US") + unit;
    } else {
      bytesEl.textContent = (byteLen === null ? "0" : byteLen.toLocaleString("en-US")) + " / " + cap.toLocaleString("en-US") + " bytes";
    }
    shaEl.textContent = shaHex ? ("sha256: " + shaHex) : "sha256: \u2014";
    if (schemaBadge) schemaBadge.textContent = schemaText || "schema: \u2014";
    errorBox.textContent = errMsg || "";
    errorBox.classList.toggle("hidden", !errMsg);
    if (statusLive) {
      if (errMsg || statusText === "REJECTED" || statusText === "INVALID") {
        statusLive.textContent = "";
      } else if (typeof liveText === "string") {
        statusLive.textContent = liveText;
      } else if (statusText === "VALID") {
        const desc = schemaText ? String(schemaText).replace(/^schema:\s*/, "") : "";
        statusLive.textContent = desc ? ("VALID \u2014 " + desc) : "VALID";
      } else {
        statusLive.textContent = "";
      }
    }
  }

  function drawInspectorDepthSvg(lifecycle, asOf, compareFrom) {
    depthFrame.textContent = "";
    const W = 940, H = 178, padL = 56, padR = 24, padT = 26, padB = 34, cW = W - padL - padR, cH = H - padT - padB;
    const horizon = Math.max(lifecycle.steady_state_minute, 1), maxD = Math.max(lifecycle.max_queue_depth, 1);
    const sx = function (m) { return padL + (Math.min(m, horizon) / horizon) * cW; };
    const sy = function (d) { return padT + cH - (d / maxD) * cH; };
    const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Local handoff review queue depth step function for " + lifecycle.scenario });
    const yStep = Math.max(1, Math.ceil(maxD / 6)), yTicks = [];
    for (let d = 0; d <= maxD; d += yStep) yTicks.push(d);
    if (yTicks[yTicks.length - 1] !== maxD && Math.abs(sy(yTicks[yTicks.length - 1]) - sy(maxD)) >= 14) yTicks.push(maxD);
    for (const d of yTicks) {
      const y = sy(d);
      svg.appendChild(svgEl("line", { x1: padL, y1: y, x2: W - padR, y2: y, stroke: "var(--border)", "stroke-dasharray": "3 3" }));
      svg.appendChild(svgEl("text", { x: padL - 8, y: y + 4, "text-anchor": "end", fill: "var(--muted)", "font-size": "10.5", "font-family": "var(--mono)" }, String(d)));
    }
    const tickCount = Math.min(4, horizon), seenX = new Set();
    for (let i = 0; i <= tickCount; i++) {
      const m = Math.round((horizon * i) / Math.max(tickCount, 1));
      if (seenX.has(m)) continue;
      seenX.add(m);
      svg.appendChild(svgEl("text", { x: sx(m), y: H - 10, "text-anchor": m === 0 ? "start" : (m === horizon ? "end" : "middle"), fill: "var(--muted)", "font-size": "10.5", "font-family": "var(--mono)" }, "m=" + m));
    }
    if (lifecycle.timeline.length > 0) {
      let lineD = "", areaD = "";
      for (let i = 0; i < lifecycle.timeline.length; i++) {
        const seg = lifecycle.timeline[i], x0 = sx(seg.start_minute), x1 = i + 1 < lifecycle.timeline.length ? sx(lifecycle.timeline[i + 1].start_minute) : sx(horizon), y = sy(seg.depth);
        if (i === 0) { lineD += "M " + x0 + " " + y + " L " + x1 + " " + y; areaD += "M " + x0 + " " + sy(0) + " L " + x0 + " " + y + " L " + x1 + " " + y; }
        else { lineD += " L " + x0 + " " + y + " L " + x1 + " " + y; areaD += " L " + x0 + " " + y + " L " + x1 + " " + y; }
      }
      areaD += " L " + sx(horizon) + " " + sy(0) + " Z";
      svg.appendChild(svgEl("path", { d: areaD, fill: "var(--accent-soft)", opacity: "0.75" }));
      svg.appendChild(svgEl("path", { d: lineD, fill: "none", stroke: "var(--accent)", "stroke-width": "2.4" }));
    }
    svg.appendChild(svgEl("line", { x1: sx(compareFrom), y1: padT - 4, x2: sx(compareFrom), y2: padT + cH, stroke: "var(--warn)", "stroke-width": "1.8", "stroke-dasharray": "4 3" }));
    svg.appendChild(svgEl("line", { x1: sx(asOf), y1: padT - 4, x2: sx(asOf), y2: padT + cH, stroke: "var(--danger)", "stroke-width": "2" }));
    svg.appendChild(svgEl("text", { x: padL, y: 15, fill: "var(--muted)", "font-size": "11", "font-weight": "700" }, "Local Queue Depth [0.." + lifecycle.steady_state_minute + "]"));
    svg.appendChild(svgEl("text", { x: W - padR, y: 15, "text-anchor": "end", fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, "peak=" + lifecycle.max_queue_depth + " | job-min=" + lifecycle.total_queue_job_minutes));
    depthFrame.appendChild(svg);
  }

  function renderInspectorScenario() {
    if (!activeState) return;
    const idx = Math.max(0, Math.min(Number(scenarioSelect.value) || 0, activeState.doc.scenarios.length - 1));
    const scenario = activeState.doc.scenarios[idx], lifecycle = activeState.lifecycles[idx];
    const maxSlider = Math.max(lifecycle.steady_state_minute, 10);
    compareSlider.max = asOfSlider.max = String(maxSlider);
    if (Number(asOfSlider.value) > maxSlider) asOfSlider.value = String(maxSlider);
    if (Number(compareSlider.value) > Number(asOfSlider.value)) compareSlider.value = asOfSlider.value;
    const cmpMin = Number(compareSlider.value), asOfMin = Number(asOfSlider.value);
    compareVal.textContent = "m=" + cmpMin; asOfVal.textContent = "m=" + asOfMin;
    compareSlider.setAttribute("aria-valuetext", "minute " + cmpMin);
    asOfSlider.setAttribute("aria-valuetext", "minute " + asOfMin);
    const curRep = auditScenario(scenario, asOfMin), earRep = auditScenario(scenario, cmpMin);
    const delta = reviewQueueChanges(earRep.review_queue, curRep.review_queue);
    kpiHost.textContent = "";
    for (const [lbl, val] of [
      ["Scenarios", activeState.doc.scenarios.length], ["Scenario Jobs", scenario.jobs.length],
      ["Steady State", "m=" + lifecycle.steady_state_minute], ["Peak Queue Depth", lifecycle.max_queue_depth],
      ["Total Queue Job-Min", lifecycle.total_queue_job_minutes + " (" + lifecycle.total_own_cause_queue_minutes + " own / " + lifecycle.total_cascade_only_queue_minutes + " casc)"],
      ["Queued @ m=" + asOfMin, curRep.review_queue.length]
    ]) {
      const box = el("div", { class: "kpi" });
      box.appendChild(el("div", { class: "k-label" }, lbl));
      box.appendChild(el("div", { class: "k-val" }, String(val)));
      kpiHost.appendChild(box);
    }
    renderChips(qCur, curRep.review_queue, "danger");
    renderChips(qEnt, delta.entered, "warn");
    renderChips(qClr, delta.cleared, "ok");
    renderChips(qStl, delta.still_queued, "info");
    drawInspectorDepthSvg(lifecycle, asOfMin, cmpMin);

    dwellBody.textContent = "";
    for (const jd of lifecycle.jobs_dwell) {
      const tr = el("tr"), tdSt = el("td"), dbr = jd.dwell_by_reason;
      tr.appendChild(el("th", { scope: "row", class: "mono" }, jd.job_id));
      tdSt.appendChild(el("span", { class: "badge nowrap " + statusBadgeClass(jd.status_at_horizon) }, jd.status_at_horizon));
      tr.appendChild(tdSt);
      tr.appendChild(el("td", { class: "mono" }, jd.queued_minutes));
      tr.appendChild(el("td", { class: "mono" }, jd.own_cause_queued_minutes + " / " + jd.cascade_only_queued_minutes));
      tr.appendChild(el("td", { class: "mono" }, dbr.overdue));
      tr.appendChild(el("td", { class: "mono" }, dbr.unconfirmed));
      tr.appendChild(el("td", { class: "mono" }, dbr.missing_prerequisite_handoff));
      tr.appendChild(el("td", { class: "mono " + (dbr.handoff_before_prerequisite > 0 ? "cell-danger" : "") }, dbr.handoff_before_prerequisite));
      tr.appendChild(el("td", { class: "mono" }, dbr.unconfirmed_prerequisite));
      dwellBody.appendChild(tr);
    }
    issuesBody.textContent = "";
    if (!curRep.dependency_issues.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "3", class: "mono" }, "No dependency issues visible at m=" + asOfMin + "."));
      issuesBody.appendChild(tr);
    } else {
      for (const iss of curRep.dependency_issues) {
        const tr = el("tr"), tdR = el("td");
        tr.appendChild(el("th", { scope: "row", class: "mono" }, iss.job_id));
        tr.appendChild(el("td", { class: "mono" }, iss.prerequisite_id));
        tdR.appendChild(el("span", { class: "badge " + (iss.reason === "handoff_before_prerequisite" ? "danger" : "warn") }, iss.reason));
        tr.appendChild(tdR);
        issuesBody.appendChild(tr);
      }
    }
    const receipt = buildLocalInspectorReceipt(activeState.sourceName, activeState.byteLen, activeState.sha256, scenario.id, lifecycle, asOfMin, cmpMin, curRep, delta);
    receiptPre.textContent = JSON.stringify(receipt, null, 2);
    if (dlRcptBtn) dlRcptBtn.disabled = false;
    if (rcptHint) {
      const rh = buildReceiptVerifyCliHints(rawCliName(activeState.sourceName), R_FILE);
      clearCopyTimersIn(rcptHint);
      rcptHint.textContent = "";
      rcptHint.appendChild(document.createTextNode("Offline download (never uploaded). Verify with Python CLI:"));
      appendCliHintRow(rcptHint, rh.withHandoffs, "Copy CLI verify command with handoffs");
      appendCliHintRow(rcptHint, rh.standalone, "Copy CLI standalone verify command");
      rcptHint.classList.remove("hidden");
    }
  }

  function activateHandoffDoc(val, fm, bytes, sourceName, shaHex, isTemplateClone) {
    clearAllCopyTimers();
    const lifecycles = val.scenarios.map(function (sc, i) { return analyzeLifecycleScenario(sc, null, fm, "/scenarios/" + i); });
    activeState = { sourceName: sourceName, byteLen: bytes.byteLength, sha256: shaHex, doc: val, lifecycles: lifecycles, isTemplateClone: Boolean(isTemplateClone) };
    scenarioSelect.textContent = "";
    val.scenarios.forEach(function (sc, i) { scenarioSelect.appendChild(el("option", { value: String(i) }, sc.id + " (steady m=" + lifecycles[i].steady_state_minute + ")")); });
    const steady = lifecycles[0].steady_state_minute, maxS = String(Math.max(steady, 10));
    compareSlider.max = asOfSlider.max = maxS; compareSlider.value = "0"; asOfSlider.value = String(steady);
    resultsWrap.classList.remove("hidden");
    renderInspectorScenario();
  }

  function safeText(v) {
    if (v === null || v === undefined) return "\u2014";
    if (typeof v === "object") {
      try { return _rCanonForScan(v); } catch (_e) { return "[object]"; }
    }
    return String(v);
  }
  function safeJoin(arr) { return Array.isArray(arr) && arr.length ? arr.map(safeText).join(", ") : "none"; }
  function safeUnit(v, sfx) { return v === null || v === undefined ? "\u2014" : (safeText(v) + (sfx || "")); }
  function fmtSign(n) {
    if (typeof n === "bigint") return n > 0n ? "+" + n : String(n);
    if (typeof n === "number" && Number.isFinite(n)) return n > 0 ? "+" + n : String(n);
    return safeText(n);
  }
  function deltaClass(v) {
    if (typeof v === "bigint") return v > 0n ? "cell-warn" : (v < 0n ? "cell-ok" : "");
    if (typeof v === "number" && Number.isFinite(v)) return v > 0 ? "cell-warn" : (v < 0 ? "cell-ok" : "");
    return "";
  }
  function appendKpis(host, pairs) {
    const grid = el("div", { class: "kpi-grid" });
    for (const [k, v] of pairs) {
      const box = el("div", { class: "kpi" });
      box.appendChild(el("div", { class: "k-label" }, safeText(k)));
      box.appendChild(el("div", { class: "k-val" }, safeText(v)));
      grid.appendChild(box);
    }
    host.appendChild(grid);
  }
  function appendKvGrid(host, pairs) {
    const grid = el("div", { class: "kv-grid" });
    for (const [k, v] of pairs) {
      const box = el("div", { class: "kv-item" });
      box.appendChild(el("span", { class: "kv-k" }, safeText(k)));
      box.appendChild(el("span", { class: "kv-v" }, safeText(v)));
      grid.appendChild(box);
    }
    host.appendChild(grid);
  }
  function appendTable(host, ariaLabel, headers, rows) {
    const wrap = el("div", { class: "table-wrap", tabindex: "0", role: "region", "aria-label": ariaLabel });
    const tbl = el("table"), thead = el("thead"), htr = el("tr"), tbody = el("tbody");
    tbl.appendChild(el("caption", { class: "sr-only" }, ariaLabel));
    for (const h of headers) htr.appendChild(el("th", { scope: "col" }, safeText(h)));
    thead.appendChild(htr); tbl.appendChild(thead);
    if (!rows.length) {
      const tr = el("tr"); tr.appendChild(el("td", { colspan: String(headers.length), class: "mono" }, "No rows.")); tbody.appendChild(tr);
    } else {
      for (const row of rows) {
        const tr = el("tr");
        row.forEach(function (cell, c) {
          const tag = c === 0 ? "th" : "td";
          const isUiCell = cell !== null && typeof cell === "object" && Object.getPrototypeOf(cell) === Object.prototype;
          if (isUiCell && _hasOwn(cell, "badge")) {
            const td = el(tag, c === 0 ? { scope: "row" } : null);
            td.appendChild(el("span", { class: "badge nowrap " + (typeof cell.cls === "string" ? cell.cls : "") }, safeText(cell.badge)));
            tr.appendChild(td);
          } else if (isUiCell && _hasOwn(cell, "text")) {
            const attrs = { class: "mono wrap-compact " + (typeof cell.cls === "string" ? cell.cls : "") };
            if (c === 0) attrs.scope = "row";
            tr.appendChild(el(tag, attrs, safeText(cell.text)));
          } else {
            const attrs = { class: "mono wrap-compact" };
            if (c === 0) attrs.scope = "row";
            tr.appendChild(el(tag, attrs, safeText(cell)));
          }
        });
        tbody.appendChild(tr);
      }
    }
    tbl.appendChild(tbody); wrap.appendChild(tbl); host.appendChild(wrap);
  }

  function renderReportDetail(artRec) {
    reportDetail.textContent = "";
    if (!artRec) return;
    const T = safeText, h4 = t => reportDetail.appendChild(el("h4", { class: "sub-heading" }, t)), bdg = (t, c) => ({ badge: t, cls: c || "" });
    const tbl = (a, h, r) => appendTable(reportDetail, a, h, r), kpis = ps => appendKpis(reportDetail, ps), kv = ps => appendKvGrid(reportDetail, ps);
    const head = el("div", { class: "badge-row", style: "margin-bottom:10px;" });
    head.appendChild(el("span", { class: "badge " + (artRec.valid ? "ok" : "danger") }, artRec.valid ? "ARTIFACT VALID" : "ARTIFACT REJECTED"));
    head.appendChild(el("span", { class: "badge info" }, T(artRec.schema || "unknown schema")));
    head.appendChild(el("span", { class: "badge" }, T(artRec.name)));
    if (typeof artRec.bytes === "number") head.appendChild(el("span", { class: "badge" }, artRec.bytes.toLocaleString("en-US") + " B"));
    if (typeof artRec.sha256 === "string") head.appendChild(el("span", { class: "badge" }, "sha256: " + artRec.sha256.slice(0, 16) + "\u2026"));
    reportDetail.appendChild(head);
    const p = artRec.parsed;
    if (!_rObj(p) || !artRec.schema) {
      reportDetail.appendChild(el("p", { class: "mono" }, "Artifact failed strict JSON or schema detection; see fail-closed diagnostic errors above."));
      return;
    }

    if (artRec.schema === REPORT_SCHEMA_STRICT_AUDIT) {
      const audits = Array.isArray(p.audits) ? p.audits : [];
      kpis([
        ["Input Fixture", _rObj(p.input) ? T(p.input.name) : "\u2014"], ["Scenarios", audits.length],
        ["--as-of", _hasOwn(p, "as_of_minute") ? "m=" + T(p.as_of_minute) : "full-log"],
        ["--compare-from", _hasOwn(p, "compare_from_minute") ? "m=" + T(p.compare_from_minute) : "\u2014"],
        ["BG Gates", T(p.bg_gates_status)]
      ]);
      const scRows = [], jobRows = [];
      for (const a of audits) {
        if (!_rObj(a)) continue;
        scRows.push([T(a.scenario), T(a.job_count), Array.isArray(a.review_queue) ? a.review_queue.length : "\u2014", Array.isArray(a.review_queue) ? safeJoin(a.review_queue) : "n/a", Array.isArray(a.dependency_issues) ? a.dependency_issues.length : 0]);
        if (Array.isArray(a.jobs)) {
          for (const jr of a.jobs) {
            if (!_rObj(jr)) continue;
            jobRows.push([T(a.scenario) + "/" + T(jr.job_id), T(jr.ready_minute), T(jr.due_minute), T(jr.completed_minute), T(jr.delay_minutes), jr.evidence_recorded === null ? "null" : T(jr.evidence_recorded), bdg(T(jr.status), typeof jr.status === "string" ? statusBadgeClass(jr.status) : "")]);
          }
        }
      }
      h4("Scenario Audit Queue Summary");
      tbl("Strict audit scenarios", ["Scenario", "Jobs", "Queued", "Review Queue", "Dep Issues"], scRows);
      h4("Job Audit Rows");
      tbl("Strict audit jobs", ["Scenario / Job", "Ready", "Due", "Completed", "Delay", "Evidence", "Status"], jobRows);
    } else if (artRec.schema === REPORT_SCHEMA_QUEUE_LIFECYCLE) {
      const ds = _rObj(p.document_summary) ? p.document_summary : {};
      kpis([
        ["Horizon / Steady", "m=" + T(p.horizon_minute) + " / m=" + T(p.document_steady_state_minute)],
        ["Scenarios / Jobs", T(ds.scenario_count) + " / " + T(ds.total_jobs)],
        ["Peak Queue Depth", T(ds.peak_review_queue_depth_max)],
        ["Queue Job-Min (Own / Casc)", T(ds.total_queue_job_minutes) + " (" + T(ds.total_own_cause_queue_minutes) + " / " + T(ds.total_cascade_only_queue_minutes) + ")"],
        ["Persistent @ Horizon", T(ds.persistent_queued_job_count_at_horizon)], ["Irreversible Order Jobs", T(ds.irreversible_order_violation_job_count)]
      ]);
      const scRows = (Array.isArray(p.scenarios) ? p.scenarios : []).filter(_rObj).map(sc => {
        const s = _rObj(sc.summary) ? sc.summary : {};
        return [T(sc.scenario), T(s.job_count), T(s.scenario_steady_state_minute), T(s.peak_review_queue_depth), T(s.total_queue_job_minutes) + " (" + T(s.total_own_cause_queue_minutes) + "/" + T(s.total_cascade_only_queue_minutes) + ")", T(s.max_delay_minutes), T(s.unconfirmed_or_missing_jobs_auto_cleared)];
      });
      h4("Scenario Lifecycles");
      tbl("Queue lifecycle scenarios", ["Scenario", "Jobs", "Steady (m)", "Peak Depth", "Job-Min (Own/Casc)", "Max Delay", "Auto-Cleared"], scRows);
      if (_rObj(p.receipt_latency_sweep) && Array.isArray(p.receipt_latency_sweep.rows)) {
        const sw = p.receipt_latency_sweep;
        const swRows = sw.rows.filter(_rObj).map(r => ["+" + T(r.delta_minutes) + "m", T(r.total_queue_job_minutes), T(r.total_own_cause_queue_minutes) + " / " + T(r.total_cascade_only_queue_minutes), fmtSign(r.extra_queue_job_minutes_vs_baseline), T(r.peak_review_queue_depth_max), T(r.net_queue_minutes_per_shifted_handoff_minute)]);
        h4("Receipt-Latency Sweep (scope=" + T(sw.scope) + ", horizon m=" + T(sw.sweep_horizon_minute) + ")");
        tbl("Receipt latency sweep", ["Delta", "Total Job-Min", "Own / Casc", "Extra vs Base", "Peak Depth", "Net / Shifted Min"], swRows);
      }
    } else if (artRec.schema === REPORT_SCHEMA_REVIEW_DECISION) {
      kv([
        ["scenario_id / job_id", T(p.scenario_id) + " / " + T(p.job_id)], ["decision", T(p.decision)],
        ["status @ m=" + T(p.as_of_minute), T(p.status)], ["in_review_queue", T(p.in_review_queue)],
        ["evidence_recorded", p.evidence_recorded === null ? "null" : T(p.evidence_recorded)], ["reviewer", T(p.reviewer)],
        ["queue_sha256", T(p.queue_sha256)],
        ["fail-closed flags", "synthetic=" + T(p.synthetic) + ", human_review_still_required=" + T(p.human_review_still_required) + ", physical_operation_authorized=" + T(p.physical_operation_authorized) + ", resolves_human_gate=" + T(p.resolves_human_gate)]
      ]);
      reportDetail.appendChild(el("p", { class: "mono" }, p.notice !== undefined && p.notice !== null ? T(p.notice) : ""));
    } else if (artRec.schema === REPORT_SCHEMA_REVIEW_TRIAGE) {
      const par = _rObj(p.parameters) ? p.parameters : {}, s = _rObj(p.summary) ? p.summary : {};
      kpis([
        ["Policy", T(par.policy)], ["Rate / Horizon", T(par.review_minutes_per_item) + "m/item @ m=" + T(par.horizon_minute)],
        ["Triaged (Persist / Churn)", T(s.total_triaged_items) + " (" + T(s.triaged_persistent_count) + " / " + T(s.triaged_transient_churn_count) + ")"],
        ["Untriaged Persistent", T(s.untriaged_persistent_count)],
        ["Shift Utilization", T(s.shift_utilization_pct) + "% (" + T(s.total_triage_minutes) + "/" + T(s.total_shift_capacity_minutes) + "m)"],
        ["Wait (Mean / Max)", safeUnit(s.mean_wait_minutes, "m") + " / " + safeUnit(s.max_wait_minutes, "m")]
      ]);
      if (_rObj(p.policy_comparison)) {
        const pRows = _R_POLICIES.filter(pol => _rObj(p.policy_comparison[pol])).map(pol => {
          const pm = p.policy_comparison[pol];
          return [pol, T(pm.triaged_persistent_count), T(pm.triaged_transient_churn_count), T(pm.untriaged_persistent_count), T(pm.organically_cleared_without_triage_count), T(pm.total_triage_minutes)];
        });
        h4("4-Policy Comparison");
        tbl("Review triage 4-policy comparison", ["Policy", "Triaged Persist", "Transient Churn", "Untriaged Persist", "Organically Cleared", "Triage Min"], pRows);
      }
      if (Array.isArray(p.shift_reports)) {
        const srRows = p.shift_reports.filter(_rObj).map(sr => [sr.label ? T(sr.label) : ("shift-" + T(sr.shift_index)), "[" + T(sr.start_minute) + ", " + T(sr.end_minute) + ")", T(sr.duration_minutes) + "m", T(sr.triage_minutes) + "m", T(sr.idle_minutes) + "m", T(sr.triaged_count), T(sr.utilization_pct) + "%"]);
        h4("Shift Reports");
        tbl("Review triage shift reports", ["Shift", "Window", "Duration", "Triage", "Idle", "Items", "Util %"], srRows);
      }
      if (Array.isArray(p.triage_schedule)) {
        const tsRows = p.triage_schedule.slice(0, 64).filter(_rObj).map(sl => [T(sl.shift_label), "[" + T(sl.triage_start_minute) + ", " + T(sl.triage_end_minute) + ")", T(sl.scenario_id) + "/" + T(sl.job_id), T(sl.wait_minutes) + "m", bdg(T(sl.outcome), sl.outcome === "triaged_persistent" ? "ok" : "warn")]);
        h4("Triage Schedule (" + p.triage_schedule.length + " slots)");
        tbl("Review triage schedule", ["Shift", "Slot", "Scenario / Job", "Wait", "Outcome"], tsRows);
      }
    } else if (artRec.schema === REPORT_SCHEMA_LIFECYCLE_COMPARISON) {
      const dd = _rObj(p.document_deltas) ? p.document_deltas : {}, bt = _rObj(dd.baseline_totals) ? dd.baseline_totals : {}, ct = _rObj(dd.candidate_totals) ? dd.candidate_totals : {}, dl = _rObj(dd.deltas) ? dd.deltas : {};
      kpis([
        ["Baseline \u2192 Candidate", (_rObj(p.baseline) ? T(p.baseline.name) : "\u2014") + " \u2192 " + (_rObj(p.candidate) ? T(p.candidate.name) : "\u2014")],
        ["Common Horizon", "m=" + T(p.common_horizon_minute)], ["Changed Jobs", T(p.changed_job_count)],
        ["Delta Queue Job-Min", fmtSign(dl.total_queue_job_minutes)],
        ["Delta Own / Cascade", fmtSign(dl.total_own_cause_queue_minutes) + " / " + fmtSign(dl.total_cascade_only_queue_minutes)],
        ["Delta Irreversible Jobs", fmtSign(dl.irreversible_order_violation_job_count)]
      ]);
      const docRows = _R_CMP_DOC_KEYS.map(k => [k, T(bt[k]), T(ct[k]), { text: fmtSign(dl[k]), cls: deltaClass(dl[k]) }]);
      h4("Document Totals & Deltas");
      tbl("Lifecycle comparison document deltas", ["Metric", "Baseline", "Candidate", "Delta"], docRows);
      if (Array.isArray(p.scenario_comparisons)) {
        const scRows = p.scenario_comparisons.filter(_rObj).map(sc => {
          const sd = _rObj(sc.deltas) ? sc.deltas : {};
          return [T(sc.scenario_id !== undefined ? sc.scenario_id : sc.scenario), fmtSign(sd.total_queue_job_minutes), fmtSign(sd.total_own_cause_queue_minutes) + " / " + fmtSign(sd.total_cascade_only_queue_minutes), fmtSign(sd.peak_review_queue_depth), fmtSign(sd.persistent_queued_job_count), Array.isArray(sc.job_comparisons) ? sc.job_comparisons.filter(j => _rObj(j) && j.changed === true).length : 0];
        });
        h4("Scenario Comparisons");
        tbl("Lifecycle comparison scenarios", ["Scenario", "Delta Job-Min", "Delta Own / Casc", "Delta Peak", "Delta Persist", "Changed Jobs"], scRows);
      }
    } else if (artRec.schema === REPORT_SCHEMA_STAFFING_ENVELOPE) {
      const par = _rObj(p.parameters) ? p.parameters : {}, s = _rObj(p.summary) ? p.summary : {}, slaWait = _rOwnNull(par, "sla_max_wait");
      kpis([
        ["Grid Cells / Scenarios", T(s.grid_cell_count) + " / " + T(s.scenario_count)],
        ["Horizon / SLA Max Wait", "m=" + T(par.horizon_minute) + " / " + (slaWait === null ? "none" : T(slaWait) + "m")],
        ["Doc Graham Anomalies", T(s.document_graham_anomaly_count) + " dur / " + T(s.document_review_rate_graham_anomaly_count) + " rate"],
        ["Policy Divergence Cells", T(s.document_policy_divergence_cell_count) + " doc / " + T(s.scenario_policy_divergence_cell_count) + " sc"],
        ["audit.py Auto-Cleared", T(s.audit_py_auto_cleared_total)]
      ]);
      const docCells = _rObj(p.document) && Array.isArray(p.document.cells) ? p.document.cells : [], shown = docCells.slice(0, 128).filter(_rObj);
      const cellRows = shown.map(c => {
        const sla = staffingSlaSatisfied(c.untriaged_persistent_count, c.max_triage_wait_minutes, slaWait);
        const badge = sla === null ? bdg("n/a") : (sla ? bdg("SLA PASS", "ok") : bdg("SLA FAIL", "danger"));
        return ["[" + T(c.shift_start) + ", " + T(c.shift_end) + ") +" + T(c.receipt_delta) + "m", T(c.review_minutes_per_item) + "m", T(c.policy), T(c.triaged_persistent_count) + "/" + T(c.triaged_transient_churn_count) + "/" + T(c.untriaged_persistent_count), c.max_triage_wait_minutes === null ? "\u221e" : T(c.max_triage_wait_minutes) + "m", badge];
      });
      h4("Document Staffing Envelope Grid Cells (" + (docCells.length > shown.length ? ("first " + shown.length + " of " + docCells.length) : (docCells.length + " cells")) + ")");
      tbl("Staffing envelope document cells", ["Shift & Delay", "Rate", "Policy", "Persist/Churn/Untriaged", "Max Wait", "SLA"], cellRows);
    } else if (artRec.schema === REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT) {
      const flagsTxt = "synthetic=" + T(p.synthetic) + "; controls_flight=" + T(p.controls_flight) + "; controls_robot=" + T(p.controls_robot) + "; physical_operation_authorized=" + T(p.physical_operation_authorized) + "; construction_authorized=" + (_hasOwn(p, "construction_authorized") ? T(p.construction_authorized) : "(omitted/v4-v5)") + "; site_approved=" + (_hasOwn(p, "site_approved") ? T(p.site_approved) : "(omitted/v4-v5)") + "; resolves_human_gate=" + T(p.resolves_human_gate) + "; human_review_still_required=" + T(p.human_review_still_required) + "; software_auto_clears_unconfirmed_or_overdue=" + T(p.software_auto_clears_unconfirmed_or_overdue);
      kv([
        ["source_name / scenario", T(p.source_name) + " / " + T(p.scenario)], ["input_sha256", T(p.input_sha256)], ["input_bytes", T(p.input_bytes)],
        ["window (compare \u2192 as_of / steady)", "m=" + T(p.compare_from_minute) + " \u2192 m=" + T(p.as_of_minute) + " (steady m=" + T(p.steady_state_minute) + ")"],
        ["peak depth / total job-min", T(p.max_queue_depth) + " / " + T(p.total_queue_job_minutes)],
        ["review_queue", safeJoin(p.review_queue)],
        ["dependency_issues", Array.isArray(p.dependency_issues) ? p.dependency_issues.length : 0], ["fail-closed flags", flagsTxt]
      ]);
    } else if (artRec.schema === REPORT_SCHEMA_BUNDLE_EXPORT) {
      const b = _rObj(p.bundle) ? p.bundle : {}, sv = _rObj(p.self_verification) ? p.self_verification : {}, inp = _rObj(p.inputs) ? p.inputs : {}, opt = _rObj(p.options) ? p.options : {};
      const svOk = sv.valid === true && sv.unsafe_io === false && sv.error_count === 0;
      kpis([
        ["Report Files", T(b.report_file_count)],
        ["Handoff Copies", T(b.handoff_file_count) + (b.include_handoffs ? " (included)" : " (excluded)")],
        ["Total Bytes", typeof b.total_bytes === "number" ? b.total_bytes.toLocaleString("en-US") + " B" : T(b.total_bytes)],
        ["Self-Verify", svOk ? ("PASS (" + T(sv.replayed_artifact_count) + "/" + T(sv.artifact_count) + " replayed)") : "FAIL"]
      ]);
      const hIn = _rObj(inp.handoffs) ? inp.handoffs : null, bIn = _rObj(inp.baseline) ? inp.baseline : null;
      const g = _rObj(p.generator) ? p.generator : null, vg = _rObj(sv.verifier_generator) ? sv.verifier_generator : null;
      kv([
        ["inputs.handoffs", hIn ? (T(hIn.name) + " (" + T(hIn.bytes) + " B, sha=" + T(hIn.sha256).slice(0, 16) + "\u2026" + (hIn.copied_as ? ", copy=" + T(hIn.copied_as) : "") + ")") : "\u2014"],
        ["inputs.baseline", bIn ? (T(bIn.name) + " (" + T(bIn.bytes) + " B, sha=" + T(bIn.sha256).slice(0, 16) + "\u2026, shared=" + T(bIn.shares_primary_bytes) + (bIn.copied_as ? ", copy=" + T(bIn.copied_as) : "") + ")") : "none"],
        ["generator", g ? (T(g.name) + " v" + T(g.version) + " (" + T(g.sha256).slice(0, 12) + "\u2026)") : "\u2014"],
        ["verifier_generator", vg ? (T(vg.name) + " v" + T(vg.version) + " (" + T(vg.sha256).slice(0, 12) + "\u2026)") : "\u2014"],
        ["receipt_excluded_from_out_dir", T(b.receipt_excluded_from_out_dir)],
        ["BG Gates", T(p.bg_gates_status)]
      ]);
      if (_rObj(sv.checks)) {
        h4("Self-Verification Checks (10 Checks)");
        const crow = el("div", { class: "badge-row", style: "margin-bottom:10px;" });
        for (const ck of _R_VCHK_KEYS) {
          const st = T(sv.checks[ck]);
          crow.appendChild(el("span", { class: "badge " + (st === "pass" ? "ok" : (st === "fail" ? "danger" : "")) }, ck + ": " + st.toUpperCase()));
        }
        reportDetail.appendChild(crow);
      }
      const files = Array.isArray(b.files) ? b.files.filter(_rObj) : [];
      const cm = artRec.summary && _rObj(artRec.summary.codrop_matches) ? artRec.summary.codrop_matches : null;
      const fRows = files.map(f => {
        const m = cm && typeof f.name === "string" && _hasOwn(cm, f.name) ? cm[f.name] : "not_codropped";
        const mb = m === "exact" ? bdg("EXACT MATCH", "ok") : (m === "mismatch" ? bdg("MISMATCH", "danger") : bdg("not co-dropped"));
        return [T(f.name), T(f.role), T(f.schema), T(f.bytes), typeof f.sha256 === "string" ? f.sha256.slice(0, 16) + "\u2026" : T(f.sha256), mb];
      });
      h4("Exported Bundle File Manifest (" + files.length + " files)");
      tbl("Export bundle file manifest", ["File", "Role", "Schema", "Bytes", "SHA-256", "Co-Dropped Match"], fRows);
      h4("Export Options Summary");
      kv([
        ["as_of / compare_from", T(opt.as_of_minute) + " / " + T(opt.compare_from_minute)],
        ["horizon / steady_state", T(opt.horizon_minute) + " / m=" + T(opt.doc_steady_state_minute)],
        ["triage policy / rate", T(opt.triage_policy) + " / " + T(opt.triage_review_minutes) + "m"],
        ["decision", opt.decision_job_id ? (T(opt.decision_job_id) + " (" + T(opt.decision) + " @ m=" + T(opt.decision_as_of_minute) + ")") : "none"],
        ["envelope SLA / scope", T(opt.envelope_sla_max_wait) + " / " + T(opt.envelope_receipt_scope)],
        ["envelope policies", safeJoin(opt.envelope_policies)]
      ]);
    } else if (artRec.schema === REPORT_SCHEMA_BUNDLE_DIFF) {
      const s = _rObj(p.summary) ? p.summary : {}, d = _rObj(p.diff) ? p.diff : null, buns = _rObj(p.bundles) ? p.bundles : {};
      const stB = (p.valid !== true || p.unsafe_io !== false || !d) ? ["DIFF FAILED", "danger"] : (d.identical === true ? ["IDENTICAL", "ok"] : ["CHANGED", "warn"]);
      head.appendChild(el("span", { class: "badge " + stB[1] }, stB[0]));
      const mSide = artRec.summary && typeof artRec.summary.diff_matched_side === "string" ? artRec.summary.diff_matched_side : null;
      const dKpis = [
        ["Compared", T(s.compared_schema_count) + " (" + T(s.identical_schema_count) + " same / " + T(s.changed_schema_count) + " chg)"],
        ["Added / Removed", T(s.added_schema_count) + " / " + T(s.removed_schema_count)],
        ["Regressions", T(s.regression_count)],
        ["Improvements", T(s.improvement_count)],
        ["Generator Drift", T(s.generator_drift_count)]
      ];
      if (mSide) dKpis.push(["Co-Drop Side", mSide.toUpperCase()]);
      kpis(dKpis);
      if (_rObj(p.checks)) {
        h4("Pre-Verification Checks (5 Checks) & Bundle Sides");
        const crow = el("div", { class: "badge-row", style: "margin-bottom:10px;" });
        for (const ck of _R_DCHK_KEYS) {
          const st = T(p.checks[ck]);
          crow.appendChild(el("span", { class: "badge " + (st === "pass" ? "ok" : (st === "fail" ? "danger" : "")) }, ck + ": " + st.toUpperCase()));
        }
        reportDetail.appendChild(crow);
      }
      const bRows = ["before", "after"].filter(sd => _rObj(buns[sd])).map(sd => {
        const bm = buns[sd], bl = _rObj(bm.lineage) ? bm.lineage : null;
        return [sd + (mSide === sd || mSide === "both" ? " (co-dropped)" : ""), bdg(bm.verified === true ? "VERIFIED" : "FAILED", bm.verified === true ? "ok" : "danger"), T(bm.artifact_count), T(bm.handoff_file_count), T(bm.unsafe_io), bl && typeof bl.primary_handoffs_sha256 === "string" ? bl.primary_handoffs_sha256.slice(0, 16) + "\u2026" : "\u2014"];
      });
      tbl("Diff before and after bundle summaries", ["Side", "Verified", "Artifacts", "Handoffs", "Unsafe I/O", "Primary SHA-256"], bRows);
      if (p.valid !== true && Array.isArray(p.errors) && p.errors.length) {
        h4("Diff Report Diagnostic Errors (" + p.errors.length + ")");
        tbl("Diff diagnostic errors", ["#", "Error"], p.errors.map((e, i) => [String(i + 1), T(e)]));
      }
      if (d) {
        if (_rObj(d.handoffs_lineage_diff)) {
          const hRows = _R_DIFF_HROLES.filter(rk => _rObj(d.handoffs_lineage_diff[rk])).map(rk => {
            const he = d.handoffs_lineage_diff[rk];
            return [rk, typeof he.before_sha256 === "string" ? he.before_sha256.slice(0, 16) + "\u2026" : "\u2014", typeof he.after_sha256 === "string" ? he.after_sha256.slice(0, 16) + "\u2026" : "\u2014", he.bytes_delta === null ? "\u2014" : fmtSign(he.bytes_delta), bdg(he.changed ? "CHANGED" : "UNCHANGED", he.changed ? "warn" : "ok")];
          });
          h4("Handoffs Lineage Diff");
          tbl("Handoffs lineage diff", ["Role", "Before SHA-256", "After SHA-256", "Bytes Delta", "Status"], hRows);
        }
        if (_rObj(d.schema_inventory)) {
          const iRows = REPORT_ANALYTICAL_SCHEMAS.filter(sc => _rObj(d.schema_inventory[sc])).map(sc => {
            const ie = d.schema_inventory[sc], st = T(ie.status);
            const cls = st === "identical" ? "ok" : (st === "changed" ? "warn" : (st === "added" ? "info" : (st === "removed" ? "danger" : "")));
            return [sc.replace("synthetic-aerial-", ""), bdg(st.toUpperCase(), cls), ie.before_name ? (T(ie.before_name) + " (" + T(ie.before_bytes) + ")") : "\u2014", ie.after_name ? (T(ie.after_name) + " (" + T(ie.after_bytes) + ")") : "\u2014", ie.bytes_delta === null ? "\u2014" : fmtSign(ie.bytes_delta)];
          });
          h4("7-Schema Inventory Diff");
          tbl("7-schema inventory diff", ["Schema", "Status", "Before File (B)", "After File (B)", "Bytes Delta"], iRows);
        }
        const gd = Array.isArray(d.generator_drift) ? d.generator_drift.filter(_rObj) : [];
        h4("Generator Drift (" + gd.length + ")");
        tbl("Generator drift", ["Schema", "Before", "After", "Changed Flags"], gd.map(ge => {
          const fg = [ge.name_changed ? "name" : "", ge.version_changed ? "version" : "", ge.sha256_changed ? "sha256" : ""].filter(Boolean).join(", ");
          const fG = g => _rObj(g) ? (T(g.name) + " v" + T(g.version) + " (" + T(g.sha256).slice(0, 10) + "\u2026)") : "none";
          return [T(ge.schema).replace("synthetic-aerial-", ""), fG(ge.before), fG(ge.after), fg || "none"];
        }));
        for (const [title, list, cls] of [["Bookkeeping Regressions", d.regressions, "danger"], ["Bookkeeping Improvements", d.improvements, "ok"]]) {
          const arr = Array.isArray(list) ? list.filter(_rObj) : [];
          h4(title + " (" + arr.length + ")");
          tbl(title, ["Schema", "Scope", "Metric", "Before", "After", "Delta", "Direction"], arr.map(e => [T(e.schema).replace("synthetic-aerial-", ""), T(e.scope), T(e.metric), T(e.before), T(e.after), e.delta === null ? "\u2014" : fmtSign(e.delta), bdg(T(e.direction), cls)]));
        }
        if (_rObj(d.schemas)) {
          const mRows = REPORT_ANALYTICAL_SCHEMAS.filter(sc => _rObj(d.schemas[sc])).map(sc => {
            const sd = d.schemas[sc], st = T(sd.status);
            let det = st;
            if (st === "identical" || st === "changed") {
              if (sc === REPORT_SCHEMA_STRICT_AUDIT) det = "dep=" + (_rObj(sd.total_dependency_issues) ? fmtSign(sd.total_dependency_issues.delta) : "\u2014") + ", rq=" + (_rObj(sd.total_review_queue_count) ? fmtSign(sd.total_review_queue_count.delta) : "\u2014");
              else if (sc === REPORT_SCHEMA_QUEUE_LIFECYCLE && _rObj(sd.document_summary_deltas)) { const x = sd.document_summary_deltas; det = "job-min=" + (_rObj(x.total_queue_job_minutes) ? fmtSign(x.total_queue_job_minutes.delta) : "\u2014") + ", peak=" + (_rObj(x.max_scenario_peak_queue_depth) ? fmtSign(x.max_scenario_peak_queue_depth.delta) : "\u2014") + ", persist=" + (_rObj(x.persistent_queued_job_count_at_horizon) ? fmtSign(x.persistent_queued_job_count_at_horizon.delta) : "\u2014"); }
              else if (sc === REPORT_SCHEMA_REVIEW_DECISION) det = "decision=" + (_rObj(sd.decision) ? (sd.decision.changed ? T(sd.decision.before) + "\u2192" + T(sd.decision.after) : "same") : "\u2014");
              else if (sc === REPORT_SCHEMA_REVIEW_TRIAGE && _rObj(sd.outcome_count_deltas) && _rObj(sd.summary_deltas)) det = "untriaged=" + (_rObj(sd.outcome_count_deltas.untriaged_persistent_count) ? fmtSign(sd.outcome_count_deltas.untriaged_persistent_count.delta) : "\u2014") + ", churn=" + (_rObj(sd.outcome_count_deltas.triaged_transient_churn_count) ? fmtSign(sd.outcome_count_deltas.triaged_transient_churn_count.delta) : "\u2014") + ", triage-min=" + (_rObj(sd.summary_deltas.total_triage_minutes) ? fmtSign(sd.summary_deltas.total_triage_minutes.delta) : "\u2014");
              else if (sc === REPORT_SCHEMA_LIFECYCLE_COMPARISON) det = "changed-jobs=" + (_rObj(sd.changed_job_count) ? fmtSign(sd.changed_job_count.delta) : "\u2014") + ", horizon=" + (_rObj(sd.common_horizon_minute) ? fmtSign(sd.common_horizon_minute.delta) : "\u2014");
              else if (sc === REPORT_SCHEMA_STAFFING_ENVELOPE && _rObj(sd.matched_cell_diffs)) { const mc = sd.matched_cell_diffs; det = "changed-cells=" + T(mc.changed_cell_count) + "/" + T(mc.matched_cell_count) + ", sla T\u2192F=" + T(mc.sla_true_to_false_count) + ", F\u2192T=" + T(mc.sla_false_to_true_count); }
              else if (sc === REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT) det = "job-min=" + (_rObj(sd.total_queue_job_minutes) ? fmtSign(sd.total_queue_job_minutes.delta) : "\u2014") + ", max-depth=" + (_rObj(sd.max_queue_depth) ? fmtSign(sd.max_queue_depth.delta) : "\u2014");
            }
            return [sc.replace("synthetic-aerial-", ""), st, det];
          });
          h4("Per-Schema Metric Delta Summary");
          tbl("Per-schema metric delta summary", ["Schema", "Status", "Key Metric Deltas"], mRows);
        }
      }
    } else if (artRec.schema === REPORT_SCHEMA_BUNDLE_SERIES) {
      const sh = x => T(x).replace("synthetic-aerial-", "");
      const pos = v => typeof v === "bigint" ? v > 0n : (typeof v === "number" && v > 0), neg = v => typeof v === "bigint" ? v < 0n : (typeof v === "number" && v < 0);
      const fmtVals = (vs, ps) => Array.isArray(vs) ? vs.map((v, k) => (Array.isArray(ps) && ps[k] === false) ? "absent" : (v === null ? "null" : T(v))).join(" \u2192 ") : "\u2014";
      const s = _rObj(p.summary) ? p.summary : {}, ser = _rObj(p.series) ? p.series : null, buns = Array.isArray(p.bundles) ? p.bundles.filter(_rObj) : [];
      const stB = (p.valid !== true || p.unsafe_io !== false || !ser) ? ["SERIES FAILED", "danger"] : (s.all_identical === true ? ["ALL IDENTICAL", "ok"] : ((pos(s.total_step_regressions) || pos(s.net_regression_count)) ? ["REGRESSION DETECTED", "danger"] : ["PROGRESSION", "ok"]));
      head.appendChild(el("span", { class: "badge " + stB[1] }, stB[0]));
      const mSlots = artRec.summary && Array.isArray(artRec.summary.series_matched_bundles) ? artRec.summary.series_matched_bundles : null;
      const mSet = new Set(mSlots || []), mTrans = artRec.summary && typeof artRec.summary.series_matched_transition === "string" ? artRec.summary.series_matched_transition : null;
      const sKpis = [
        ["Bundles / Steps", T(s.bundle_count) + " / " + T(s.step_count)],
        ["Telescoping", s.telescoping_exact === true ? "EXACT" : (s.telescoping_exact === false ? "MISMATCH" : "\u2014")],
        ["Step Reg / Imp", T(s.total_step_regressions) + " / " + T(s.total_step_improvements)],
        ["Net Reg / Imp", T(s.net_regression_count) + " / " + T(s.net_improvement_count)],
        ["Non-Monotonic", T(s.non_monotonic_metric_count)],
        ["Boolean SLA Reg", T(s.boolean_step_regression_count) + " step / " + T(s.boolean_net_regression_count) + " net"],
        ["Gen Drift Steps", T(s.generator_drift_step_count)]
      ];
      if (mSlots && mSlots.length) sKpis.push(["Co-Drop Slots", mSlots.join(", ")]);
      if (mTrans) sKpis.push(["Co-Drop Transition", mTrans]);
      kpis(sKpis);
      if (_rObj(p.checks)) {
        h4("Pre-Verification Checks (5 Checks)");
        const crow = el("div", { class: "badge-row", style: "margin-bottom:10px;" });
        for (const ck of _R_SCHK_KEYS) {
          const st = T(p.checks[ck]);
          crow.appendChild(el("span", { class: "badge " + (st === "pass" ? "ok" : (st === "fail" ? "danger" : "")) }, ck + ": " + st.toUpperCase()));
        }
        reportDetail.appendChild(crow);
      }
      h4("Ordered Campaign Bundles (" + buns.length + ")");
      tbl("Ordered campaign bundles", ["Index", "Label", "Artifacts", "Handoffs", "Verified", "Co-Drop Match"], buns.slice(0, 128).map(bm => [T(bm.index), T(bm.label), T(bm.artifact_count), T(bm.handoff_file_count), bdg(bm.verified === true ? "VERIFIED" : "FAILED", bm.verified === true ? "ok" : "danger"), mSlots ? bdg(mSet.has(bm.label) ? "CO-DROPPED" : "\u2014", mSet.has(bm.label) ? "ok" : "") : bdg("not co-dropped")]));
      if (p.valid !== true && Array.isArray(p.errors) && p.errors.length) {
        h4("Series Report Diagnostic Errors (" + p.errors.length + ")");
        tbl("Series diagnostic errors", ["#", "Error"], p.errors.slice(0, 128).map((e, i) => [String(i + 1), T(e)]));
      }
      if (ser) {
        const cd = _rObj(ser.campaign_drift) ? ser.campaign_drift : {}, ta = _rObj(ser.telescoping_audit) ? ser.telescoping_audit : {}, opt = _rObj(p.options) ? p.options : {};
        h4("Campaign Drift & Telescoping Audit");
        kv([
          ["all_bundles_identical", T(cd.all_bundles_identical)],
          ["telescoping_audit", "all_exact=" + T(ta.all_exact) + " | metrics=" + T(ta.checked_metric_count) + " | subspans=" + T(ta.checked_subspan_count) + " | mismatches=" + T(ta.mismatch_count)],
          ["lineage_change_steps", safeJoin(cd.lineage_change_steps)],
          ["schema_churn_steps", safeJoin(cd.schema_churn_steps)],
          ["generator_drift_steps", safeJoin(cd.generator_drift_steps)],
          ["options", "replay=" + T(opt.replay) + ", check_gen=" + T(opt.check_generator_sha256) + ", handoffs=" + T(opt.handoffs_source_count)]
        ]);
        const msAll = Array.isArray(ser.metric_series) ? ser.metric_series.filter(_rObj) : [], bLbls = buns.slice(0, REPORT_MAX_SERIES_BUNDLES).map((bm, i) => typeof bm.label === "string" ? bm.label : ("b" + i));
        if (msAll.length && bLbls.length >= 2) {
          const prio = Object.assign(Object.create(null), { non_monotonic: 0, strictly_regressing: 1, monotonically_non_improving: 2, strictly_improving: 3, monotonically_non_worsening: 4, partial_presence: 5, constant: 6 });
          const msS = msAll.slice().sort((a, b) => {
            const d = (_hasOwn(prio, a.trajectory) ? prio[a.trajectory] : 9) - (_hasOwn(prio, b.trajectory) ? prio[b.trajectory] : 9);
            if (d) return d;
            const ka = T(a.schema) + "|" + T(a.scope) + "|" + T(a.metric), kb = T(b.schema) + "|" + T(b.scope) + "|" + T(b.metric);
            return ka < kb ? -1 : (ka > kb ? 1 : 0);
          });
          h4("Multi-Step Metric Trajectory Plot (" + msAll.length + " tracked metrics)");
          const ctrls = el("div", { class: "series-controls" }), fW = el("div", { class: "control" }), fSel = el("select", { id: "seriesTrajFilter" }), mW = el("div", { class: "control", style: "flex:2 1 320px;" }), mSel = el("select", { id: "seriesMetricSelect" });
          fW.appendChild(el("label", { for: "seriesTrajFilter" }, "Filter Trajectory"));
          for (const [v, l] of [["all", "All (" + msS.length + ")"], ["non_monotonic", "Non-Monotonic"], ["regressing", "Regressing"], ["improving", "Improving"], ["partial_presence", "Partial Presence"], ["constant", "Constant"]]) fSel.appendChild(el("option", { value: v }, l));
          fW.appendChild(fSel); mW.appendChild(el("label", { for: "seriesMetricSelect" }, "Metric Trajectory")); mW.appendChild(mSel);
          ctrls.appendChild(fW); ctrls.appendChild(mW); reportDetail.appendChild(ctrls);
          const svgHost = el("div", { id: "seriesSvgFrame", class: "svg-frame", tabindex: "0", role: "region", "aria-label": "Multi-step metric trajectory plot" }), mirHost = el("div");
          reportDetail.appendChild(svgHost); reportDetail.appendChild(mirHost);
          const flt = mode => mode === "all" ? msS : mode === "regressing" ? msS.filter(m => m.trajectory === "strictly_regressing" || m.trajectory === "monotonically_non_improving") : mode === "improving" ? msS.filter(m => m.trajectory === "strictly_improving" || m.trajectory === "monotonically_non_worsening") : msS.filter(m => m.trajectory === mode);
          const drawSvg = m => {
            svgHost.textContent = "";
            if (!m) { svgHost.appendChild(el("p", { class: "mono" }, "No metrics match the selected trajectory filter.")); return; }
            const W = 940, H = 214, pL = 68, pR = 28, pT = 34, pB = 46, cW = W - pL - pR, cH = H - pT - pB, nP = bLbls.length;
            const vals = Array.isArray(m.values) ? m.values : [], pres = Array.isArray(m.present) ? m.present : [], sds = Array.isArray(m.step_deltas) ? m.step_deltas : [];
            const bVals = [];
            let minB = null, maxB = null;
            for (let k = 0; k < nP; k++) {
              const vb = (pres[k] === true && _isBI(vals[k])) ? _bi(vals[k]) : null;
              bVals.push(vb);
              if (vb !== null) { if (minB === null || vb < minB) minB = vb; if (maxB === null || vb > maxB) maxB = vb; }
            }
            if (minB === null) { minB = 0n; maxB = 1n; }
            else if (minB === maxB) { minB = minB === 0n ? 0n : minB - 1n; maxB = maxB + 1n; }
            const spanB = maxB - minB, sx = k => pL + (nP > 1 ? (k / (nP - 1)) * cW : cW / 2);
            const syB = vb => pT + cH - (Number(((vb - minB) * 10000n) / spanB) / 10000) * cH;
            const fmtN = x => { const s = String(x); return s.length > 10 ? (s.slice(0, 9) + "\u2026") : s; };
            const ttl = sh(m.schema) + " | " + T(m.scope) + " | " + T(m.metric);
            const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Metric trajectory: " + ttl + " (" + T(m.trajectory) + ")" });
            const sa = (t, a, x) => svg.appendChild(svgEl(t, a, x));
            const seenY = new Set();
            for (let t = 0; t <= 4; t++) {
              const yv = minB + (spanB * BigInt(t)) / 4n;
              if (seenY.has(yv)) continue;
              seenY.add(yv);
              const y = syB(yv);
              sa("line", { x1: pL, y1: y, x2: W - pR, y2: y, stroke: "var(--border)", "stroke-dasharray": "3 3" });
              sa("text", { x: pL - 8, y: y + 4, "text-anchor": "end", fill: "var(--muted)", "font-size": "10.5", "font-family": "var(--mono)" }, fmtN(yv));
            }
            for (let k = 0; k < nP; k++) {
              const x = sx(k), lb = bLbls[k].length > 14 ? (bLbls[k].slice(0, 13) + "\u2026") : bLbls[k];
              sa("line", { x1: x, y1: pT, x2: x, y2: pT + cH, stroke: "var(--border)", opacity: "0.45" });
              sa("text", { x, y: H - 22, "text-anchor": k === 0 ? "start" : (k === nP - 1 ? "end" : "middle"), fill: "var(--muted)", "font-size": "10.5", "font-family": "var(--mono)" }, lb);
            }
            for (let k = 0, prev = null; k < nP; k++) if (bVals[k] !== null) {
              const cur = [sx(k), syB(bVals[k]), k];
              if (prev) { const adj = prev[2] === k - 1; sa("line", { x1: prev[0], y1: prev[1], x2: cur[0], y2: cur[1], stroke: adj ? "var(--accent)" : "var(--muted)", "stroke-width": adj ? "2.4" : "1.5", "stroke-dasharray": adj ? "" : "4 4" }); }
              prev = cur;
            }
            for (let k = 0; k < nP; k++) {
              const x = sx(k), vb = bVals[k];
              if (vb !== null) {
                const y = syB(vb), sd = k > 0 ? sds[k - 1] : null, col = pos(sd) ? "var(--danger)" : (neg(sd) ? "var(--ok)" : "var(--accent)");
                const c = sa("circle", { cx: x, cy: y, r: "5", fill: col, stroke: "var(--surface)", "stroke-width": "1.5" });
                c.appendChild(svgEl("title", null, bLbls[k] + ": " + T(vals[k])));
                if (nP <= 10) sa("text", { x, y: y - 9, "text-anchor": "middle", fill: "var(--text)", "font-size": "10", "font-family": "var(--mono)" }, fmtN(vb));
              } else {
                const isInf = pres[k] === true, c = sa("circle", { cx: x, cy: pT + 6, r: "5", fill: "var(--surface)", stroke: isInf ? "var(--warn)" : "var(--muted)", "stroke-width": "2", "stroke-dasharray": isInf ? "" : "2 2" });
                c.appendChild(svgEl("title", null, bLbls[k] + ": " + (!isInf ? "absent" : (vals[k] === null ? "infeasible (null)" : "invalid (" + T(vals[k]) + ")"))));
              }
            }
            sa("text", { x: pL, y: 15, fill: "var(--text)", "font-size": "11", "font-weight": "700" }, ttl.length > 74 ? (ttl.slice(0, 73) + "\u2026") : ttl);
            sa("text", { x: W - pR, y: 15, "text-anchor": "end", fill: "var(--muted)", "font-size": "10.5", "font-family": "var(--mono)" }, T(m.trajectory) + " | net=" + (m.net_delta === null ? "\u2014" : fmtSign(m.net_delta)) + " | tel=" + T(m.telescoping_exact));
            sa("text", { x: pL, y: H - 6, fill: "var(--muted)", "font-size": "9.8", "font-family": "var(--mono)" }, "Solid: defined (red=reg, green=imp, blue=same) | Hollow solid: infeasible | Hollow dashed: absent");
            svgHost.appendChild(svg);
          };
          const upd = () => {
            const list = flt(fSel.value), shown = list.slice(0, 128);
            mSel.textContent = "";
            shown.forEach((m, i) => mSel.appendChild(el("option", { value: String(i) }, "[" + T(m.trajectory) + "] " + sh(m.schema) + " / " + T(m.scope) + " / " + T(m.metric))));
            drawSvg(shown[0] || null);
            mirHost.textContent = "";
            mirHost.appendChild(el("h5", { class: "sub-heading", style: "margin-top:8px;" }, "Metric Series Table (" + (list.length > shown.length ? ("first " + shown.length + " of " + list.length) : (list.length + " rows")) + ")"));
            appendTable(mirHost, "Metric series accessible mirror table", ["Schema", "Scope", "Metric", "Trajectory", "Values", "Net Delta", "Telescoping"], shown.map(m => {
              const tc = m.trajectory === "non_monotonic" ? "warn" : ((m.trajectory === "strictly_regressing" || m.trajectory === "monotonically_non_improving") ? "danger" : ((m.trajectory === "strictly_improving" || m.trajectory === "monotonically_non_worsening") ? "ok" : ""));
              return [sh(m.schema), T(m.scope), T(m.metric), bdg(T(m.trajectory), tc), fmtVals(m.values, m.present), m.net_delta === null ? "\u2014" : { text: fmtSign(m.net_delta), cls: deltaClass(m.net_delta) }, T(m.telescoping_exact)];
            }));
          };
          fSel.addEventListener("change", upd);
          mSel.addEventListener("change", () => drawSvg(flt(fSel.value).slice(0, 128)[Number(mSel.value) || 0] || null));
          upd();
        }
        const trRow = (tag, o) => { const sm = _rObj(o.summary) ? o.summary : {}; return [tag, bdg(o.identical === true ? "IDENTICAL" : "CHANGED", o.identical === true ? "ok" : "warn"), T(sm.identical_schema_count) + "/" + T(sm.changed_schema_count) + "/" + T(sm.added_schema_count) + "/" + T(sm.removed_schema_count), T(sm.regression_count) + " / " + T(sm.improvement_count), T(sm.generator_drift_count), bdg(mTrans === tag ? "DIFF MATCH" : "\u2014", mTrans === tag ? "ok" : "")]; };
        const trRows = (Array.isArray(ser.steps) ? ser.steps.filter(_rObj).slice(0, 128) : []).map(st => trRow("step:" + T(st.step_index) + " (" + T(st.from_label) + "->" + T(st.to_label) + ")", st));
        if (_rObj(ser.net)) trRows.push(trRow("net (" + T(ser.net.from_label) + "->" + T(ser.net.to_label) + ")", ser.net));
        h4("Steps & Net Transitions (" + trRows.length + ")");
        tbl("Series steps and net transitions", ["Transition", "Status", "Schemas (Id/Chg/Add/Rem)", "Reg / Imp", "Gen Drift", "Co-Drop Diff"], trRows);
        const nm = Array.isArray(ser.non_monotonic_metrics) ? ser.non_monotonic_metrics.filter(_rObj) : [];
        h4("Non-Monotonic / Graham Oscillations (" + nm.length + ")");
        tbl("Non-monotonic oscillating metrics", ["Schema", "Scope", "Metric", "Kind", "Values", "Step Deltas", "Net Delta", "Round-Trip Zero-Net"], nm.slice(0, 128).map(e => [sh(e.schema), T(e.scope), T(e.metric), T(e.kind), fmtVals(e.values, e.present), Array.isArray(e.step_deltas) ? e.step_deltas.map(d => d === null ? "null" : fmtSign(d)).join(", ") : "\u2014", e.net_delta === null ? "\u2014" : fmtSign(e.net_delta), bdg(e.round_trip_zero_net === true ? "ZERO-NET CHURN" : "non-zero", e.round_trip_zero_net === true ? "warn" : "")]));
        if (_rObj(ser.boolean_cell_summary)) {
          const bcs = ser.boolean_cell_summary, nmb = Array.isArray(bcs.non_monotonic_boolean_metrics) ? bcs.non_monotonic_boolean_metrics.filter(_rObj) : [];
          h4("Boolean SLA Cell Summary");
          kv([["tracked_cell_count", T(bcs.tracked_cell_count)], ["step_reg / imp", T(bcs.step_regression_count) + " / " + T(bcs.step_improvement_count)], ["net_reg / imp", T(bcs.net_regression_count) + " / " + T(bcs.net_improvement_count)], ["non_monotonic_boolean", T(bcs.non_monotonic_boolean_metric_count)]]);
          tbl("Non-monotonic boolean SLA cells", ["Scope", "Values", "Reg / Imp / Unch", "Round-Trip Zero-Net"], nmb.slice(0, 128).map(e => [T(e.scope), fmtVals(e.values, e.present), T(e.regressing_steps) + " / " + T(e.improving_steps) + " / " + T(e.unchanged_steps), bdg(e.round_trip_zero_net === true ? "ZERO-NET FLIP" : "non-zero", e.round_trip_zero_net === true ? "warn" : "")]));
        }
      }
    } else if (artRec.schema === REPORT_SCHEMA_STRESS_FUZZ) {
      const sm = _rObj(artRec.summary) ? artRec.summary : {}, dag = _rObj(p.dag_fuzz) ? p.dag_fuzz : {}, aux = _rObj(p.aux_fuzz) ? p.aux_fuzz : {}, cong = _rObj(p.congestion_sweep) ? p.congestion_sweep : {};
      head.appendChild(el("span", { class: "badge " + (p.status === "pass" ? "ok" : "danger") }, p.status === "pass" ? "PASS" : "FAIL"));
      kpis([
        ["Generator Version", "v" + T(p.generator_version)],
        ["Seed", T(p.seed)],
        ["DAG Cases", T(dag.total_cases) + " (" + T(dag.valid_dags_checked) + " valid / " + T(dag.cyclic_dags_rejected) + " cyclic)"],
        ["Aux Cases", T(aux.total_cases)],
        ["Congestion", T(cong.total_scenarios) + " (" + T(cong.regime_count) + " regimes)"],
        ["Lag Invariance", sm.lag_invariance_verified === true ? "VERIFIED" : (sm.lag_invariance_verified === false ? "FAILED" : "\u2014")],
        ["Det SHA-256", sm.deterministic_results_sha256_verified === true ? "MATCHED" : "MISMATCH"],
        ["Counterexamples", T(p.total_counterexamples)]
      ]);
      h4("Stress-Fuzz Provenance & Coverage");
      kv([
        ["deterministic_results_sha256", T(p.deterministic_results_sha256)],
        ["dag_checks", "bf=" + T(dag.brute_force_parity_checked) + " | lat=" + T(dag.latency_sweeps_checked) + " | bnd=" + T(dag.boundary_0_10080_checked) + " | deep=" + T(dag.deep_chain_checked)],
        ["aux_checks", "pack=" + T(aux.pack_idempotence_checked) + " | cmp=" + T(aux.compaction_checked) + " | orc=" + T(aux.oracle_hygiene_checked) + (aux.triage_checked !== undefined ? (" | tri=" + T(aux.triage_checked) + " | stf=" + T(aux.staffing_checked) + " | ver=" + T(aux.report_verify_checked)) : "") + (aux.bundle_pipeline_checked !== undefined ? (" | bun=" + T(aux.bundle_pipeline_checked) + " | cli=" + T(aux.cli_hygiene_deep_checked)) : "")],
        ["environment", _rObj(p.environment) ? (T(p.environment.platform) + " / Py " + T(p.environment.python) + " / " + T(p.environment.cpu_count) + " CPU") : "\u2014"]
      ]);
      const regs = Array.isArray(cong.regimes) ? cong.regimes.filter(_rObj) : [];
      if (regs.length) {
        h4("Decoupled Queue-Congestion Regimes (" + regs.length + ")");
        tbl("Decoupled queue-congestion regimes", ["Max Lag (m)", "Depth", "Scenarios", "Peak p50 / p95", "Job-Min p50 / p95", "Irrev Order %", "Cascade-Only %"], regs.slice(0, 64).map(r => [T(r.evidence_lag_max_min), T(r.cascade_depth), T(r.scenarios), T(r.peak_queue_p50) + " / " + T(r.peak_queue_p95), T(r.queue_job_minutes_p50) + " / " + T(r.queue_job_minutes_p95), T(r.irreversible_violation_scenario_pct) + "%", T(r.cascade_only_job_pct) + "%"]));
      }
    }
  }
  function renderReportDetailSafe(artRec) {
    try { renderReportDetail(artRec); }
    catch (_e) {
      reportDetail.textContent = "";
      reportDetail.appendChild(el("p", { class: "mono" }, "Artifact preview unavailable for malformed structure; see fail-closed diagnostic errors above."));
    }
  }

  function renderBundleView(bundleRes, loadedHandoffs, reportItems, handoffRoles, isSyntheticPreview) {
    activeBundleState = { res: bundleRes, handoffs: loadedHandoffs || [], reportItems: reportItems || [], isSyntheticPreview: Boolean(isSyntheticPreview) };
    bundlePanel.classList.remove("hidden");
    checksGrid.textContent = "";
    for (const key of ["strict_json", "schema_and_fail_closed", "hygiene_and_privacy", "internal_conservation", "lineage_consistency"]) {
      const st = bundleRes.checks[key] || "not_evaluated", card = el("div", { class: "check-card" });
      card.appendChild(el("span", { class: "c-name" }, key));
      card.appendChild(el("span", { class: "badge " + (st === "pass" ? "ok" : (st === "fail" ? "danger" : "")) }, st.toUpperCase()));
      checksGrid.appendChild(card);
    }
    const lin = bundleRes.lineage, linOk = bundleRes.checks.lineage_consistency === "pass", linFail = bundleRes.checks.lineage_consistency === "fail";
    const parts = [];
    if (lin.primary_handoffs_sha256) parts.push("primary handoffs sha256=" + lin.primary_handoffs_sha256 + (lin.primary_handoffs_bytes !== null ? " (" + lin.primary_handoffs_bytes + " B)" : ""));
    if (loadedHandoffs && loadedHandoffs.length) parts.push((linOk ? "matched against loaded handoffs/1 (" : "checked against loaded handoffs/1 (") + loadedHandoffs.map(function (h) { return h.name; }).join(", ") + ")");
    if (lin.compare_artifact_count > 0) parts.push(lin.compare_artifact_count + (linOk && (lin.comparison_links || []).every(function (c) { return c.linked_to_primary === true; }) ? " comparison artifact(s) linked" : " comparison artifact(s) checked"));
    if (typeof lin.diff_matched_side === "string") parts.push("matched bundle-diff/1 side: " + lin.diff_matched_side);
    if (Array.isArray(lin.series_matched_bundles) && lin.series_matched_bundles.length) parts.push("matched bundle-series/1 slot(s): " + lin.series_matched_bundles.join(", "));
    if (typeof lin.series_matched_transition === "string") parts.push("matched bundle-series/1 transition: " + lin.series_matched_transition);
    const hasExpArt = bundleRes.artifacts.some(a => a.valid === true && a.schema === REPORT_SCHEMA_BUNDLE_EXPORT);
    const hasDiffArt = bundleRes.artifacts.some(a => a.valid === true && a.schema === REPORT_SCHEMA_BUNDLE_DIFF);
    const hasSeriesArt = bundleRes.artifacts.some(a => a.valid === true && a.schema === REPORT_SCHEMA_BUNDLE_SERIES);
    const hasStressArt = bundleRes.artifacts.some(a => a.valid === true && a.schema === REPORT_SCHEMA_STRESS_FUZZ);
    if (hasExpArt && linOk) parts.push("export manifest verified");
    if (hasDiffArt && !parts.length && linOk) parts.push("bundle-diff/1 internal before/after lineage verified");
    if (hasSeriesArt && !parts.length && linOk) parts.push("bundle-series/1 internal N-bundle lineage & telescoping verified");
    if (hasStressArt && !parts.length && linOk) parts.push("stress-fuzz/1 deterministic_results_sha256 & 4x4 lag invariance verified");
    const linVerified = linOk && parts.length > 0 && bundleRes.valid === true;
    const linCheckedInvalid = linOk && parts.length > 0 && bundleRes.valid !== true;
    lineageBanner.className = "lineage-banner " + (linFail ? "lineage-danger" : (linVerified ? "lineage-ok" : "lineage-warn"));
    lineageBanner.textContent = "";
    const linPrefix = linFail
      ? "Lineage Mismatch / Missing: "
      : (linVerified
        ? "Cross-Artifact SHA-256 Lineage Verified: "
        : (linCheckedInvalid ? "Lineage Checked (Bundle Invalid): " : "Lineage Not Evaluated: "));
    lineageBanner.appendChild(el("strong", null, linPrefix));
    lineageBanner.appendChild(document.createTextNode(parts.length ? parts.join(" | ") : "no valid source lineage extracted"));

    bundleTray.textContent = "";
    if (selectedArtifactIdx >= bundleRes.artifacts.length) selectedArtifactIdx = 0;
    const roles = handoffRoles || {}, replayCmd = buildBundleReplayCliHint(bundleRes, loadedHandoffs, roles);
    const verifyH = roles.primary ? rawCliName(roles.primary.rawName || roles.primary.name) : (loadedHandoffs && loadedHandoffs.length ? rawCliName(loadedHandoffs[0].rawName || loadedHandoffs[0].name) : null);
    function syncBundleSelectionAndHints() {
      setBDl(selectDownloadableArtifact(activeBundleState, selectedArtifactIdx));
      const sa = bundleRes.artifacts[selectedArtifactIdx] || bundleRes.artifacts[0] || null;
      const rawIt = (reportItems && reportItems[selectedArtifactIdx]) || (reportItems && reportItems[0]) || null;
      const isSent = sa && (sa.name === "<invalid-path>" || sa.name === "<redacted>" || sa.name === "<file>");
      const cliArtName = isSent ? sa.name : (rawCliName(rawIt && rawIt.name) || (sa ? sa.name : "report.json"));
      clearCopyTimersIn(replayHint);
      replayHint.textContent = "";
      replayHint.appendChild(document.createTextNode("Read-only offline check (no analytical solver ported to JS). Verify offline with Python CLI. For cryptographic deterministic --replay verification, bundle diffing, or series analysis against unmodified Python engines, run locally:"));
      appendCliHintRow(replayHint, buildBundleVerifyCliHint(cliArtName, verifyH), "Copy CLI bundle verify command");
      appendCliHintRow(replayHint, replayCmd, "Copy CLI replay command");
    }
    function selectTab(nextIdx, moveFocus) {
      if (!bundleRes.artifacts.length) return;
      selectedArtifactIdx = ((nextIdx % bundleRes.artifacts.length) + bundleRes.artifacts.length) % bundleRes.artifacts.length;
      bundleTray.querySelectorAll(".bundle-tab").forEach(function (tab, t) {
        const active = t === selectedArtifactIdx;
        tab.setAttribute("aria-selected", String(active));
        tab.setAttribute("tabindex", active ? "0" : "-1");
        if (active && moveFocus) tab.focus();
      });
      reportDetail.setAttribute("aria-labelledby", "inspectorBundleTab-" + selectedArtifactIdx);
      renderReportDetailSafe(bundleRes.artifacts[selectedArtifactIdx]);
      syncBundleSelectionAndHints();
    }
    bundleRes.artifacts.forEach(function (art, i) {
      const active = i === selectedArtifactIdx;
      const btn = el("button", { id: "inspectorBundleTab-" + i, class: "bundle-tab", type: "button", role: "tab", "aria-selected": String(active), "aria-controls": "inspectorReportDetail", tabindex: active ? "0" : "-1" });
      btn.appendChild(el("span", { class: "badge " + (art.valid ? "ok" : "danger") }, art.valid ? "PASS" : "FAIL"));
      btn.appendChild(el("span", { class: "mono" }, art.name));
      if (art.schema) btn.appendChild(el("span", { class: "badge info" }, art.schema.replace("synthetic-aerial-", "")));
      btn.addEventListener("click", function () { selectTab(i, false); });
      btn.addEventListener("keydown", function (ev) {
        if (ev.key === "ArrowRight") { ev.preventDefault(); selectTab(i + 1, true); }
        else if (ev.key === "ArrowLeft") { ev.preventDefault(); selectTab(i - 1, true); }
        else if (ev.key === "Home") { ev.preventDefault(); selectTab(0, true); }
        else if (ev.key === "End") { ev.preventDefault(); selectTab(bundleRes.artifacts.length - 1, true); }
      });
      bundleTray.appendChild(btn);
    });
    if (bundleRes.artifacts.length) {
      reportDetail.setAttribute("aria-labelledby", "inspectorBundleTab-" + selectedArtifactIdx);
      renderReportDetailSafe(bundleRes.artifacts[selectedArtifactIdx]);
    } else {
      reportDetail.removeAttribute("aria-labelledby");
      reportDetail.textContent = "";
    }
    syncBundleSelectionAndHints();
  }

  function extractSingleSha(p) {
    if (!_rObj(p) || typeof p.schema !== "string" || !_R_SUPPORTED.has(p.schema) || p.schema === REPORT_SCHEMA_LIFECYCLE_COMPARISON || p.schema === REPORT_SCHEMA_BUNDLE_DIFF || p.schema === REPORT_SCHEMA_BUNDLE_SERIES || p.schema === REPORT_SCHEMA_STRESS_FUZZ) return null;
    if (p.schema === REPORT_SCHEMA_BUNDLE_EXPORT) return (_rObj(p.inputs) && _rObj(p.inputs.handoffs) && _rIsSha(p.inputs.handoffs.sha256)) ? p.inputs.handoffs.sha256 : null;
    if (_rObj(p.input) && _rIsSha(p.input.sha256)) return p.input.sha256;
    if (_rIsSha(p.queue_sha256)) return p.queue_sha256;
    if (_rIsSha(p.input_sha256)) return p.input_sha256;
    return null;
  }

  function inspectSingleBytes(bytes, sourceName, singleOpts) {
    const isTpl = Boolean(singleOpts && singleOpts.isTemplateClone);
    const isPrev = Boolean(singleOpts && singleOpts.isSyntheticPreview);
    if (!isPrev) setPreviewBanner(null);
    const byteLen = bytes.byteLength;
    if (byteLen > REPORT_MAX_ARTIFACT_BYTES) {
      resetInspectorResults();
      setDiagnostic("REJECTED", "danger", byteLen, REPORT_MAX_ARTIFACT_BYTES, null, "schema: \u2014", "[too_large] input is " + byteLen + " bytes, above the " + REPORT_MAX_ARTIFACT_BYTES + "-byte limit");
      return;
    }
    const digest = sha256Hex(bytes);
    let parsed;
    try { parsed = parseStrictJsonBytes(bytes, REPORT_MAX_ARTIFACT_BYTES); }
    catch (err) {
      resetInspectorResults();
      setDiagnostic("REJECTED", "danger", byteLen, REPORT_MAX_ARTIFACT_BYTES, digest, "schema: \u2014", (err && err.kind ? "[" + err.kind + "] " : "") + _rRedactHostPaths(err && typeof err.message === "string" ? err.message : _rSafeStr(err)));
      return;
    }
    const val = parsed.value, schema = _rObj(val) && typeof val.schema === "string" ? val.schema : null;
    if (schema === AUDIT_SCHEMA_ID) {
      if (byteLen > AUDIT_MAX_LOG_BYTES) {
        resetInspectorResults();
        setDiagnostic("REJECTED", "danger", byteLen, AUDIT_MAX_LOG_BYTES, digest, "schema: " + AUDIT_SCHEMA_ID, "[too_large] handoffs input exceeds " + AUDIT_MAX_LOG_BYTES + "-byte limit");
        return;
      }
      try {
        validateDocument(val, parsed.floatMarkers);
        const prior = (!isTpl && activeBundleState && !activeBundleState.isSyntheticPreview && Array.isArray(activeBundleState.reportItems) && activeBundleState.reportItems.length) ? activeBundleState.reportItems : null;
        if (prior) {
          let priorTotal = byteLen;
          for (const pi of prior) priorTotal += (pi && pi.bytes && typeof pi.bytes.byteLength === "number") ? pi.bytes.byteLength : 0;
          if (priorTotal > REPORT_MAX_BUNDLE_BYTES) {
            resetInspectorResults();
            setDiagnostic("REJECTED", "danger", priorTotal, REPORT_MAX_BUNDLE_BYTES, digest, "bundle: rejected", "[too_large] total bundle size " + priorTotal + " bytes exceeds the " + REPORT_MAX_BUNDLE_BYTES + "-byte bundle limit", prior.length + 1);
            return;
          }
        }
        const priorOnlyDiffOrSer = Boolean(prior && activeBundleState && activeBundleState.res && activeBundleState.res.artifacts.length && activeBundleState.res.artifacts.every(function (a) { return a.schema === REPORT_SCHEMA_BUNDLE_DIFF || a.schema === REPORT_SCHEMA_BUNDLE_SERIES; }));
        activateHandoffDoc(val, parsed.floatMarkers, bytes, sourceName, digest, isTpl);
        if (prior) {
          const hEnt = { name: _rSafeDisplayName(sourceName), rawName: rawCliName(sourceName), sha256: digest, byteLen: byteLen };
          const linked = verifyReportBundle(prior, priorOnlyDiffOrSer
            ? { handoffFiles: [{ name: hEnt.name, bytes: byteLen, sha256: digest }] }
            : { handoffsSha256: digest, handoffsBytes: byteLen });
          setDiagnostic(linked.valid ? "VALID" : "REJECTED", linked.valid ? "ok" : "danger", byteLen, AUDIT_MAX_LOG_BYTES, digest, "schema: " + AUDIT_SCHEMA_ID + " + " + prior.length + " report(s)", linked.valid ? null : fmtBundleErrs(linked.errors, linked.errors_truncated));
          renderBundleView(linked, [hEnt], prior, { primary: hEnt, baseline: null, candidate: null });
        } else {
          resetBundleResults();
          setDiagnostic("VALID", "ok", byteLen, AUDIT_MAX_LOG_BYTES, digest, "schema: " + AUDIT_SCHEMA_ID, null);
        }
      } catch (err) {
        resetInspectorResults();
        setDiagnostic("REJECTED", "danger", byteLen, AUDIT_MAX_LOG_BYTES, digest, "schema: " + AUDIT_SCHEMA_ID, (err && err.kind ? "[" + err.kind + "] " : "") + _rRedactHostPaths(err && typeof err.message === "string" ? err.message : _rSafeStr(err)));
      }
      return;
    }
    if (schema && _R_SUPPORTED.has(schema)) {
      const singleItems = [{ name: sourceName, bytes: bytes }];
      let linkedH = [], roles = { primary: null, baseline: null, candidate: null }, res;
      if (activeState && activeState.isTemplateClone) {
        const probe = verifyReportBundle(singleItems, {});
        const hEnt = { name: _rSafeDisplayName(activeState.sourceName), rawName: rawCliName(activeState.sourceName), sha256: activeState.sha256, byteLen: activeState.byteLen };
        let matchesClone = false;
        if (schema === REPORT_SCHEMA_BUNDLE_DIFF || schema === REPORT_SCHEMA_BUNDLE_SERIES) {
          const dProbe = verifyReportBundle(singleItems, { handoffFiles: [{ name: hEnt.name, bytes: activeState.byteLen, sha256: activeState.sha256 }] });
          matchesClone = dProbe.valid && Boolean(dProbe.lineage && (schema === REPORT_SCHEMA_BUNDLE_DIFF ? dProbe.lineage.diff_matched_side : (Array.isArray(dProbe.lineage.series_matched_bundles) && dProbe.lineage.series_matched_bundles.length)));
          if (matchesClone) { linkedH = [hEnt]; roles.primary = hEnt; res = dProbe; }
        } else {
          const pSha = probe.lineage ? probe.lineage.primary_handoffs_sha256 : null;
          const pBytes = probe.lineage ? probe.lineage.primary_handoffs_bytes : null;
          matchesClone = pSha === activeState.sha256 && (pBytes === null || _rBig(pBytes) === BigInt(activeState.byteLen));
          if (matchesClone) {
            linkedH = [hEnt]; roles.primary = hEnt;
            res = verifyReportBundle(singleItems, { handoffsSha256: activeState.sha256, handoffsBytes: activeState.byteLen });
          }
        }
        if (!matchesClone) {
          resetHandoffResults();
          res = probe;
        }
      } else if (activeState) {
        const hEnt = { name: _rSafeDisplayName(activeState.sourceName), rawName: rawCliName(activeState.sourceName), sha256: activeState.sha256, byteLen: activeState.byteLen };
        linkedH = [hEnt]; roles.primary = hEnt;
        res = verifyReportBundle(singleItems, (schema === REPORT_SCHEMA_BUNDLE_DIFF || schema === REPORT_SCHEMA_BUNDLE_SERIES)
          ? { handoffFiles: [{ name: hEnt.name, bytes: activeState.byteLen, sha256: activeState.sha256 }] }
          : { handoffsSha256: activeState.sha256, handoffsBytes: activeState.byteLen });
      } else {
        res = verifyReportBundle(singleItems, {});
      }
      selectedArtifactIdx = 0;
      setDiagnostic(res.valid ? "VALID" : "REJECTED", res.valid ? "ok" : "danger", byteLen, REPORT_MAX_ARTIFACT_BYTES, digest, "schema: " + schema, res.valid ? null : fmtBundleErrs(res.errors, res.errors_truncated));
      renderBundleView(res, linkedH, singleItems, roles, isPrev);
      if (isPrev) setPreviewBanner({ kind: singleOpts.previewKind, filename: sourceName, label: singleOpts.previewLabel || singleOpts.previewKind });
      return;
    }
    resetInspectorResults();
    const probe = verifyReportBundle([{ name: sourceName, bytes: bytes }], {});
    const lines = ["expected '" + AUDIT_SCHEMA_ID + "' or one of the 11 supported report/export/diff/series/stress-fuzz schemas"].concat(probe.errors);
    setDiagnostic("REJECTED", "danger", byteLen, REPORT_MAX_ARTIFACT_BYTES, digest, "schema: unsupported", fmtBundleErrs(lines, probe.errors_truncated));
  }

  function inspectMultipleEntries(entries) {
    setPreviewBanner(null);
    if (entries.length === 1) { inspectSingleBytes(entries[0].bytes, entries[0].name); return; }
    resetInspectorResults();
    let totalBytes = 0;
    const handoffValid = [], handoffErrors = [], reportItems = [];
    for (const entry of entries) {
      totalBytes += entry.bytes.byteLength;
      const safeName = _rSafeDisplayName(entry.name);
      let sniff = null, sc = null;
      if (entry.bytes.byteLength <= REPORT_MAX_ARTIFACT_BYTES) {
        try { sniff = parseStrictJsonBytes(entry.bytes, REPORT_MAX_ARTIFACT_BYTES); if (_rObj(sniff.value) && typeof sniff.value.schema === "string") sc = sniff.value.schema; } catch (_e) { sniff = null; }
      }
      if (sc === AUDIT_SCHEMA_ID) {
        const hSha = sha256Hex(entry.bytes);
        if (entry.bytes.byteLength > AUDIT_MAX_LOG_BYTES) handoffErrors.push(safeName + ": handoffs input exceeds " + AUDIT_MAX_LOG_BYTES + "-byte limit");
        else {
          try {
            validateDocument(sniff.value, sniff.floatMarkers);
            handoffValid.push({ name: safeName, rawName: rawCliName(entry.name), bytes: entry.bytes, byteLen: entry.bytes.byteLength, sha256: hSha, doc: sniff.value, floatMarkers: sniff.floatMarkers });
          } catch (err) { handoffErrors.push(safeName + ": invalid handoffs document: " + _rRedactHostPaths(err && typeof err.message === "string" ? err.message : _rSafeStr(err))); }
        }
      } else reportItems.push({ name: entry.name, bytes: entry.bytes, parsedSniff: sniff ? sniff.value : null });
    }
    if (!reportItems.length) {
      if (handoffValid.length === 1 && !handoffErrors.length) { inspectSingleBytes(handoffValid[0].bytes, handoffValid[0].rawName || handoffValid[0].name); return; }
      setDiagnostic("REJECTED", "danger", totalBytes, REPORT_MAX_ARTIFACT_BYTES, null, "bundle: " + entries.length + " files", handoffErrors.length ? handoffErrors.join("\n") : "multiple handoffs/1 logs without analytical reports; select one handoffs log or add reports", entries.length);
      return;
    }
    const singleShas = new Set(), baseShas = new Set(), candShas = new Set();
    let hasCompare = false, hasDiff = false, hasNonDiff = false;
    for (const ri of reportItems) {
      const p = ri.parsedSniff;
      if (!_rObj(p) || typeof p.schema !== "string") continue;
      if (p.schema === REPORT_SCHEMA_BUNDLE_DIFF || p.schema === REPORT_SCHEMA_BUNDLE_SERIES) { hasDiff = true; continue; }
      hasNonDiff = true;
      if (p.schema === REPORT_SCHEMA_LIFECYCLE_COMPARISON) {
        hasCompare = true;
        if (_rObj(p.baseline) && _rIsSha(p.baseline.sha256)) baseShas.add(p.baseline.sha256);
        if (_rObj(p.candidate) && _rIsSha(p.candidate.sha256)) candShas.add(p.candidate.sha256);
      } else if (p.schema === REPORT_SCHEMA_BUNDLE_EXPORT) {
        if (_rObj(p.inputs) && _rObj(p.inputs.handoffs) && _rIsSha(p.inputs.handoffs.sha256)) singleShas.add(p.inputs.handoffs.sha256);
        if (_rObj(p.inputs) && _rObj(p.inputs.baseline) && _rIsSha(p.inputs.baseline.sha256)) {
          hasCompare = true;
          baseShas.add(p.inputs.baseline.sha256);
          if (_rObj(p.inputs.handoffs) && _rIsSha(p.inputs.handoffs.sha256)) candShas.add(p.inputs.handoffs.sha256);
        }
      } else {
        const sSha = extractSingleSha(p);
        if (sSha) singleShas.add(sSha);
      }
    }
    const opts = {}, handoffRoles = { primary: null, baseline: null, candidate: null };
    if (handoffValid.length) opts.handoffFiles = handoffValid.map(function (h) { return { name: h.name, bytes: h.byteLen, sha256: h.sha256 }; });
    if (handoffErrors.length) opts.handoffsFailed = true;
    if (handoffValid.length === 1) {
      const h = handoffValid[0];
      if (!hasDiff || hasNonDiff) { opts.handoffsSha256 = h.sha256; opts.handoffsBytes = h.byteLen; }
      handoffRoles.primary = h;
      if (hasCompare) {
        if (baseShas.has(h.sha256)) handoffRoles.baseline = h;
        if (candShas.has(h.sha256)) handoffRoles.candidate = h;
      }
    } else if (handoffValid.length > 1) {
      if (hasDiff && !hasNonDiff) {
        handoffRoles.primary = handoffValid[0];
      } else if (!hasCompare) {
        handoffErrors.push("multiple handoffs/1 logs (" + handoffValid.length + ") loaded without a lifecycle-comparison/1 artifact; cannot bind extra handoffs logs");
        opts.handoffsFailed = true;
        const pm = handoffValid.filter(function (h) { return singleShas.has(h.sha256); });
        if (pm.length === 1) { handoffRoles.primary = pm[0]; opts.handoffsSha256 = pm[0].sha256; opts.handoffsBytes = pm[0].byteLen; }
      } else {
        const primaryMatches = [], baseMatches = [], candMatches = [];
        for (const h of handoffValid) {
          let matched = false;
          if (singleShas.has(h.sha256)) { primaryMatches.push(h); matched = true; }
          if (baseShas.has(h.sha256)) { baseMatches.push(h); matched = true; }
          if (candShas.has(h.sha256)) { candMatches.push(h); matched = true; }
          if (!matched) {
            handoffErrors.push(h.name + ": unmatched/extraneous handoffs/1 log not referenced by bundle reports");
            opts.handoffsFailed = true;
          }
        }
        if (primaryMatches.length > 1) {
          handoffErrors.push("conflicting/duplicate primary handoffs/1 matches (" + primaryMatches.map(function (h) { return h.name; }).join(", ") + ")");
          opts.handoffsFailed = true;
        } else if (primaryMatches.length === 1) {
          handoffRoles.primary = primaryMatches[0];
          opts.handoffsSha256 = primaryMatches[0].sha256; opts.handoffsBytes = primaryMatches[0].byteLen;
        }
        if (baseMatches.length > 1) {
          handoffErrors.push("conflicting/duplicate baseline handoffs/1 matches (" + baseMatches.map(function (h) { return h.name; }).join(", ") + ")");
          opts.baselineFailed = true; opts.handoffsFailed = true;
        } else if (baseMatches.length === 1) {
          handoffRoles.baseline = baseMatches[0];
          opts.baselineSha256 = baseMatches[0].sha256; opts.baselineBytes = baseMatches[0].byteLen;
        }
        if (candMatches.length > 1) {
          handoffErrors.push("conflicting/duplicate candidate handoffs/1 matches (" + candMatches.map(function (h) { return h.name; }).join(", ") + ")");
          opts.candidateFailed = true; opts.handoffsFailed = true;
        } else if (candMatches.length === 1) {
          handoffRoles.candidate = candMatches[0];
          opts.candidateSha256 = candMatches[0].sha256; opts.candidateBytes = candMatches[0].byteLen;
        }
      }
    }
    const cleanItems = reportItems.map(function (ri) { return { name: ri.name, bytes: ri.bytes }; });
    const res = verifyReportBundle(cleanItems, opts);
    const allErrors = handoffErrors.concat(res.errors), ok = res.valid && !handoffErrors.length;
    if (handoffValid.length) {
      const ph = handoffRoles.primary || handoffRoles.baseline || handoffValid[0];
      activateHandoffDoc(ph.doc, ph.floatMarkers, ph.bytes, ph.rawName || ph.name, ph.sha256, false);
    }
    selectedArtifactIdx = 0;
    setDiagnostic(ok ? "VALID" : "REJECTED", ok ? "ok" : "danger", totalBytes, REPORT_MAX_ARTIFACT_BYTES, res.lineage.primary_handoffs_sha256 || (res.artifacts[0] ? res.artifacts[0].sha256 : null), "bundle: " + cleanItems.length + " report(s)" + (handoffValid.length ? " + " + handoffValid.length + " handoffs" : ""), ok ? null : fmtBundleErrs(allErrors, res.errors_truncated), entries.length);
    renderBundleView(res, handoffValid, cleanItems, handoffRoles);
  }

  function readFileToBytes(file) {
    return new Promise(function (resolve, reject) {
      if (typeof file.arrayBuffer === "function") {
        file.arrayBuffer().then(function (buf) { resolve({ name: file.name || "local-file.json", bytes: new Uint8Array(buf) }); }).catch(reject);
      } else {
        const reader = new FileReader();
        reader.onload = function () { resolve({ name: file.name || "local-file.json", bytes: new Uint8Array(reader.result) }); };
        reader.onerror = function () { reject(new Error("could not read local file bytes")); };
        reader.readAsArrayBuffer(file);
      }
    });
  }
  function rejectIfOversize(items, getLen) {
    let total = 0;
    for (const item of items) {
      const sz = getLen(item);
      if (typeof sz === "number") {
        if (sz > REPORT_MAX_ARTIFACT_BYTES) {
          jsonArea.value = ""; resetInspectorResults();
          setDiagnostic("REJECTED", "danger", sz, REPORT_MAX_ARTIFACT_BYTES, null, "schema: \u2014", "[too_large] " + _rSafeDisplayName(item.name || "file") + " is " + sz + " bytes, above the " + REPORT_MAX_ARTIFACT_BYTES + "-byte limit");
          return true;
        }
        if (sz > 0) total += sz;
      }
    }
    if (total > REPORT_MAX_BUNDLE_BYTES) {
      jsonArea.value = ""; resetInspectorResults();
      setDiagnostic("REJECTED", "danger", total, REPORT_MAX_BUNDLE_BYTES, null, "bundle: rejected", "[too_large] total bundle size " + total + " bytes exceeds the " + REPORT_MAX_BUNDLE_BYTES + "-byte bundle limit", items.length);
      return true;
    }
    return false;
  }
  function readLocalFiles(fileList) {
    if (!fileList || !fileList.length) return;
    const files = Array.from(fileList), token = ++readSeq;
    templateSelect.value = "";
    if (files.length > REPORT_MAX_ARTIFACTS) {
      jsonArea.value = ""; resetInspectorResults();
      setDiagnostic("REJECTED", "danger", 0, REPORT_MAX_ARTIFACT_BYTES, null, "bundle: rejected", "[too_many_files] loaded " + files.length + " files, above the " + REPORT_MAX_ARTIFACTS + "-file bundle limit");
      return;
    }
    if (rejectIfOversize(files, f => f.size)) return;
    Promise.all(files.map(readFileToBytes)).then(function (entries) {
      if (token !== readSeq) return;
      if (rejectIfOversize(entries, e => e.bytes.byteLength)) return;
      if (entries.length === 1 && entries[0].bytes.byteLength <= AUDIT_MAX_LOG_BYTES) {
        try { jsonArea.value = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(entries[0].bytes); } catch (_e) { jsonArea.value = ""; }
      } else jsonArea.value = "";
      inspectMultipleEntries(entries);
    }).catch(function () {
      if (token !== readSeq) return;
      jsonArea.value = ""; resetInspectorResults();
      setDiagnostic("REJECTED", "danger", 0, REPORT_MAX_ARTIFACT_BYTES, null, "schema: \u2014", "could not read local file bytes");
    });
  }

  function loadSyntheticPreview(kind) {
    readSeq += 1; fileInput.value = ""; templateSelect.value = ""; resetInspectorResults();
    const fx = DATA.fixtures.find(f => f.id === "handoffs-deps") || DATA.fixtures[0];
    const s = buildSyntheticSamplePreview(kind, fx), text = JSON.stringify(s.payload, null, 2) + "\n";
    jsonArea.value = text;
    inspectSingleBytes(new TextEncoder().encode(text), s.filename, { isSyntheticPreview: true, previewKind: kind, previewLabel: s.label });
  }
  for (const [k, btn] of previewBtns) if (btn) btn.addEventListener("click", () => loadSyntheticPreview(k));

  templateSelect.addEventListener("change", function () {
    readSeq += 1;
    setPreviewBanner(null);
    if (!templateSelect.value) return;
    fileInput.value = "";
    const fx = DATA.fixtures.find(function (f) { return f.id === templateSelect.value; });
    if (!fx) return;
    const text = JSON.stringify({ schema: AUDIT_SCHEMA_ID, scenarios: fx.scenarios }, null, 2) + "\n";
    jsonArea.value = text;
    resetInspectorResults();
    inspectSingleBytes(new TextEncoder().encode(text), fx.path, { isTemplateClone: true });
  });
  validateBtn.addEventListener("click", function () { readSeq += 1; setPreviewBanner(null); inspectSingleBytes(new TextEncoder().encode(jsonArea.value), "local-editor.json"); });
  function retainClearFocus() {
    const ae = document.activeElement;
    const lost = !ae || ae === document.body || ae === document.documentElement || ae.isConnected === false || ae.disabled || ae.hidden || (typeof ae.closest === "function" && ae.closest(".hidden,[hidden]")) || [resultsWrap, bundlePanel, errorBox, previewBanner].some(p => p && typeof p.contains === "function" && p.contains(ae));
    if (lost && clearBtn && typeof clearBtn.focus === "function") clearBtn.focus();
  }
  clearBtn.addEventListener("click", function () {
    readSeq += 1; fileInput.value = ""; templateSelect.value = ""; jsonArea.value = "";
    resetInspectorResults(); setDiagnostic("IDLE", "info", null, AUDIT_MAX_LOG_BYTES, null, "schema: \u2014", null, undefined, "IDLE \u2014 local data cleared");
    retainClearFocus();
  });
  fileInput.addEventListener("change", function () { if (fileInput.files && fileInput.files.length) readLocalFiles(fileInput.files); });
  dropzone.addEventListener("dragover", function (ev) { ev.preventDefault(); dropzone.classList.add("drag-over"); });
  dropzone.addEventListener("dragleave", function () { dropzone.classList.remove("drag-over"); });
  dropzone.addEventListener("drop", function (ev) {
    ev.preventDefault(); dropzone.classList.remove("drag-over");
    if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length) {
      fileInput.value = "";
      readLocalFiles(ev.dataTransfer.files);
    }
  });
  scenarioSelect.addEventListener("change", function () {
    if (!activeState) return;
    const idx = Math.max(0, Math.min(Number(scenarioSelect.value) || 0, activeState.lifecycles.length - 1));
    const steady = activeState.lifecycles[idx].steady_state_minute, maxS = String(Math.max(steady, 10));
    compareSlider.max = asOfSlider.max = maxS; compareSlider.value = "0"; asOfSlider.value = String(steady);
    renderInspectorScenario();
  });
  compareSlider.addEventListener("input", function () { if (Number(compareSlider.value) > Number(asOfSlider.value)) asOfSlider.value = compareSlider.value; renderInspectorScenario(); });
  asOfSlider.addEventListener("input", function () { if (Number(asOfSlider.value) < Number(compareSlider.value)) compareSlider.value = asOfSlider.value; renderInspectorScenario(); });
  steadyBtn.addEventListener("click", function () {
    if (!activeState) return;
    const idx = Math.max(0, Math.min(Number(scenarioSelect.value) || 0, activeState.lifecycles.length - 1));
    const steady = activeState.lifecycles[idx].steady_state_minute;
    asOfSlider.max = String(Math.max(steady, 10)); asOfSlider.value = String(steady); renderInspectorScenario();
  });
  copyBtn.addEventListener("click", function () {
    copyTextWithFeedback(receiptPre.textContent || "", copyBtn, "Copy JSON Receipt", "Copied Receipt", "Copied JSON receipt to clipboard");
  });
  if (dlRcptBtn) dlRcptBtn.addEventListener("click", () => { if (activeState && receiptPre.textContent) dlJson(receiptPre.textContent, R_FILE, R_FILE); });
  if (bDlBtn) bDlBtn.addEventListener("click", () => { const s = selectDownloadableArtifact(activeBundleState, selectedArtifactIdx); if (s) dlJson(s.bytes, s.filename, "selected-report.json"); });
  resetInspectorResults();
  setDiagnostic("IDLE", "info", null, AUDIT_MAX_LOG_BYTES, null, "schema: \u2014", null);
})();
"""

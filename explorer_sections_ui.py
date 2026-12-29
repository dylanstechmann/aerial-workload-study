#!/usr/bin/env python3
"""Embedded Sections 1-9 DOM/SVG UI JS for Offline Audit Explorer v8.

Zero-dependency pure Python standard library leaf module (Python 3.9-3.13
compatible). Imports no repository modules; assembled by :mod:`explorer_assets`
into ``AFTER_ENGINE_JS``.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

__all__ = [
    "EXPLORER_UI_JS",
]


EXPLORER_UI_JS = r"""      const DATA = unpackExplorerData(JSON.parse(document.getElementById("explorer-data").textContent));

      function el(tag, attrs, text) {
        const node = document.createElement(tag);
        if (attrs) {
          for (const k of Object.keys(attrs)) node.setAttribute(k, attrs[k]);
        }
        if (text !== undefined) node.textContent = String(text);
        return node;
      }

      function svgEl(tag, attrs, text) {
        const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
        if (attrs) {
          for (const k of Object.keys(attrs)) node.setAttribute(k, String(attrs[k]));
        }
        if (text !== undefined) node.textContent = String(text);
        return node;
      }

      function renderChips(container, items, cls) {
        container.textContent = "";
        if (!items.length) {
          container.appendChild(el("span", { class: "badge" }, "none"));
          return;
        }
        for (const item of items) {
          container.appendChild(el("span", { class: "badge " + cls }, item));
        }
      }

      function statusBadgeClass(status) {
        if (status === "confirmed_on_time") return "ok";
        if (status === "confirmed_late" || status === "pending") return "info";
        if (status === "unconfirmed" || status === "overdue") return "danger";
        return "";
      }

      // Section 1: Scrubber & DAG
      const fixtureSelect = document.getElementById("fixtureSelect");
      const scenarioSelect = document.getElementById("scenarioSelect");
      const compareSlider = document.getElementById("compareSlider");
      const asOfSlider = document.getElementById("asOfSlider");
      const compareVal = document.getElementById("compareVal");
      const asOfVal = document.getElementById("asOfVal");
      const presetButtons = document.getElementById("presetButtons");

      for (const fx of DATA.fixtures) {
        fixtureSelect.appendChild(el("option", { value: fx.id }, fx.title + " (" + fx.path + ")"));
      }

      function currentFixture() {
        return DATA.fixtures.find(function (f) { return f.id === fixtureSelect.value; }) || DATA.fixtures[0];
      }

      function currentScenario() {
        const fx = currentFixture();
        return fx.scenarios.find(function (s) { return s.id === scenarioSelect.value; }) || fx.scenarios[0];
      }

      function populateScenarios() {
        const fx = currentFixture();
        scenarioSelect.textContent = "";
        for (const sc of fx.scenarios) {
          scenarioSelect.appendChild(el("option", { value: sc.id }, sc.id + " (" + sc.jobs.length + " jobs)"));
        }
        compareSlider.max = String(fx.max_minute);
        asOfSlider.max = String(fx.max_minute);
        const firstPreset = fx.presets[0] || { compare_from: 0, as_of: fx.max_minute };
        compareSlider.value = String(firstPreset.compare_from);
        asOfSlider.value = String(firstPreset.as_of);

        presetButtons.textContent = "";
        for (const p of fx.presets) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-compare": String(p.compare_from),
            "data-as-of": String(p.as_of),
            "aria-pressed": "false"
          }, p.label);
          btn.addEventListener("click", function () {
            compareSlider.value = String(p.compare_from);
            asOfSlider.value = String(p.as_of);
            renderScrubber();
          });
          presetButtons.appendChild(btn);
        }
        renderScrubber();
      }

      function renderDagSvg(scenario, report, compareFrom, asOf, maxMin) {
        const frame = document.getElementById("dagFrame");
        frame.textContent = "";
        const rowH = 44;
        const topPad = 34;
        const leftLabel = 230;
        const rightPad = 24;
        const width = 940;
        const chartW = width - leftLabel - rightPad;
        const height = topPad + report.jobs.length * rowH + 26;
        const scaleX = function (m) { return leftLabel + (m / Math.max(maxMin, 1)) * chartW; };

        const svg = svgEl("svg", { viewBox: "0 0 " + width + " " + height, role: "img", "aria-label": "Handoff timeline and prerequisite dependency graph" });

        // Axis gridlines
        const ticks = 6;
        for (let i = 0; i <= ticks; i++) {
          const m = Math.round((maxMin * i) / ticks);
          const x = scaleX(m);
          svg.appendChild(svgEl("line", { x1: x, y1: topPad - 8, x2: x, y2: height - 16, stroke: "var(--border)", "stroke-dasharray": "3 3" }));
          svg.appendChild(svgEl("text", { x: x, y: topPad - 14, "text-anchor": "middle", fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, "m=" + m));
        }

        const issueMap = new Map();
        for (const iss of report.dependency_issues) {
          issueMap.set(iss.prerequisite_id + "->" + iss.job_id, iss.reason);
        }
        const yByJob = new Map();
        report.jobs.forEach(function (job, idx) {
          yByJob.set(job.job_id, topPad + idx * rowH + 20);
        });

        // Dependency connector arcs
        for (const job of report.jobs) {
          const yTo = yByJob.get(job.job_id);
          for (const pre of job.depends_on) {
            if (!yByJob.has(pre)) continue;
            const yFrom = yByJob.get(pre);
            const preJob = report.jobs.find(function (j) { return j.job_id === pre; });
            const x1 = scaleX(preJob.completed_minute !== null ? preJob.completed_minute : preJob.due_minute);
            const x2 = scaleX(job.ready_minute);
            const hasIssue = issueMap.has(pre + "->" + job.job_id);
            const stroke = hasIssue ? "var(--danger)" : "var(--ok)";
            const midX = (x1 + x2) / 2;
            const d = "M " + x1 + " " + yFrom + " C " + midX + " " + yFrom + ", " + midX + " " + yTo + ", " + x2 + " " + yTo;
            svg.appendChild(svgEl("path", { d: d, fill: "none", stroke: stroke, "stroke-width": hasIssue ? "2.4" : "1.8", "stroke-dasharray": hasIssue ? "5 3" : "none" }));
          }
        }

        // Job rows
        for (const job of report.jobs) {
          const y = yByJob.get(job.job_id);
          const xReady = scaleX(job.ready_minute);
          const xDue = scaleX(job.due_minute);
          const barW = Math.max(4, xDue - xReady);
          const fill = job.status === "confirmed_on_time" ? "var(--ok-soft)" :
                       (job.status === "unconfirmed" || job.status === "overdue") ? "var(--danger-soft)" :
                       "var(--accent-soft)";
          const stroke = job.status === "confirmed_on_time" ? "var(--ok)" :
                         (job.status === "unconfirmed" || job.status === "overdue") ? "var(--danger)" :
                         "var(--accent)";

          svg.appendChild(svgEl("text", { x: 10, y: y + 4, fill: "var(--text)", "font-size": "12", "font-family": "var(--mono)" }, job.job_id));
          const bar = svgEl("rect", { x: xReady, y: y - 10, width: barW, height: 20, rx: 4, fill: fill, stroke: stroke, "stroke-width": "1.5" });
          bar.appendChild(svgEl("title", null, job.job_id + ": ready=" + job.ready_minute + ", due=" + job.due_minute + ", status=" + job.status));
          svg.appendChild(bar);

          if (job.completed_minute !== null) {
            const cx = scaleX(job.completed_minute);
            const dot = svgEl("circle", { cx: cx, cy: y, r: 5.5, fill: job.evidence_recorded ? "var(--ok)" : "var(--danger)", stroke: "var(--surface)", "stroke-width": "1.5" });
            dot.appendChild(svgEl("title", null, job.job_id + " completed @ m=" + job.completed_minute + " (evidence=" + String(job.evidence_recorded) + ")"));
            svg.appendChild(dot);
          }
          if (job.evidence_minute !== null) {
            const ex = scaleX(job.evidence_minute);
            const dia = svgEl("rect", { x: ex - 4, y: y - 4, width: 8, height: 8, transform: "rotate(45 " + ex + " " + y + ")", fill: "var(--ok)" });
            dia.appendChild(svgEl("title", null, job.job_id + " evidence receipt @ m=" + job.evidence_minute));
            svg.appendChild(dia);
          }
        }

        // --compare-from & --as-of markers with right-edge clamping
        const xc = scaleX(compareFrom);
        const xa = scaleX(asOf);
        svg.appendChild(svgEl("line", { x1: xc, y1: topPad - 8, x2: xc, y2: height - 16, stroke: "var(--warn)", "stroke-width": "2", "stroke-dasharray": "4 2" }));
        svg.appendChild(svgEl("line", { x1: xa, y1: topPad - 8, x2: xa, y2: height - 16, stroke: "var(--accent)", "stroke-width": "2.4" }));
        const asOfAnchor = xa > width - 85 ? "end" : "start";
        const asOfX = asOfAnchor === "end" ? xa - 5 : xa + 5;
        svg.appendChild(svgEl("text", { x: asOfX, y: height - 4, "text-anchor": asOfAnchor, fill: "var(--accent)", "font-size": "11", "font-family": "var(--mono)" }, "as-of=" + asOf));
        if (Math.abs(xa - xc) > 80) {
          const cmpAnchor = xc > width - 85 ? "end" : "start";
          const cmpX = cmpAnchor === "end" ? xc - 5 : xc + 5;
          svg.appendChild(svgEl("text", { x: cmpX, y: height - 4, "text-anchor": cmpAnchor, fill: "var(--warn)", "font-size": "11", "font-family": "var(--mono)" }, "cmp=" + compareFrom));
        }
        frame.appendChild(svg);
      }

      function renderScrubber() {
        let c = parseInt(compareSlider.value, 10);
        let a = parseInt(asOfSlider.value, 10);
        if (c > a) {
          c = a;
          compareSlider.value = String(c);
        }
        compareVal.textContent = String(c);
        asOfVal.textContent = String(a);
        compareSlider.setAttribute("aria-valuetext", "minute " + c);
        asOfSlider.setAttribute("aria-valuetext", "minute " + a);
        for (const btn of presetButtons.querySelectorAll("button")) {
          const active = parseInt(btn.getAttribute("data-compare"), 10) === c &&
                         parseInt(btn.getAttribute("data-as-of"), 10) === a;
          btn.setAttribute("aria-pressed", String(active));
        }

        const fx = currentFixture();
        const sc = currentScenario();
        const earlier = auditScenario(sc, c);
        const current = auditScenario(sc, a);
        const delta = reviewQueueChanges(earlier.review_queue, current.review_queue);

        renderChips(document.getElementById("queueCurrent"), current.review_queue, "danger");
        renderChips(document.getElementById("queueEntered"), delta.entered, "warn");
        renderChips(document.getElementById("queueCleared"), delta.cleared, "ok");
        renderChips(document.getElementById("queueStill"), delta.still_queued, "info");

        renderDagSvg(sc, current, c, a, fx.max_minute);

        const tbody = document.getElementById("jobsTableBody");
        tbody.textContent = "";
        for (const job of current.jobs) {
          const jobIssues = current.dependency_issues.filter(function (i) { return i.job_id === job.job_id; });
          const tr = el("tr");
          tr.appendChild(el("td", { class: "mono" }, job.job_id));
          tr.appendChild(el("td", { class: "mono" }, job.ready_minute));
          tr.appendChild(el("td", { class: "mono" }, job.due_minute));
          tr.appendChild(el("td", { class: "mono" }, job.completed_minute === null ? "—" : job.completed_minute));
          tr.appendChild(el("td", { class: "mono" }, job.delay_minutes === null ? "—" : job.delay_minutes + "m"));
          const evText = job.evidence_recorded === null ? "—" : (job.evidence_recorded ? (job.evidence_minute !== null ? "true @ m=" + job.evidence_minute : "true") : "false");
          tr.appendChild(el("td", { class: "mono" }, evText));
          const stTd = el("td");
          stTd.appendChild(el("span", { class: "badge " + statusBadgeClass(job.status) }, job.status));
          tr.appendChild(stTd);
          const issText = jobIssues.length ? jobIssues.map(function (i) { return i.prerequisite_id + ": " + i.reason; }).join("; ") : "none";
          tr.appendChild(el("td", { class: "mono wrap-cell" }, issText));
          tbody.appendChild(tr);
        }
      }

      fixtureSelect.addEventListener("change", populateScenarios);
      scenarioSelect.addEventListener("change", renderScrubber);
      compareSlider.addEventListener("input", function () {
        if (parseInt(compareSlider.value, 10) > parseInt(asOfSlider.value, 10)) {
          asOfSlider.value = compareSlider.value;
        }
        renderScrubber();
      });
      asOfSlider.addEventListener("input", function () {
        if (parseInt(asOfSlider.value, 10) < parseInt(compareSlider.value, 10)) {
          compareSlider.value = asOfSlider.value;
        }
        renderScrubber();
      });
      populateScenarios();

      // Section 2: 72-Hour Post-Storm Carryover
      (function renderStorm72h() {
        const st = DATA.storm_72h;
        const kpiHost = document.getElementById("stormKpis");
        const kpis = [
          ["Horizon", st.horizon_minutes + " min (72 h)"],
          ["Jobs Audited", String(st.total_jobs_audited_72h)],
          ["Peak Crew S3 Review", st.peak_crew_review_minutes_per_day + " min/d (" + st.peak_crew_review_day + ")"],
          ["Day-2 Full Drain", st.max_backlog_drain_minutes_from_storm_end + " min"],
          ["Storm Collisions", String(st.recovery_and_review_storm_collision_count)],
          ["Software Auto-Clear", String(st.software_auto_clears_unconfirmed_or_overdue)]
        ];
        for (const pair of kpis) {
          const box = el("div", { class: "kpi" });
          box.appendChild(el("div", { class: "k-label" }, pair[0]));
          box.appendChild(el("div", { class: "k-val" }, pair[1]));
          kpiHost.appendChild(box);
        }

        const tbody = document.getElementById("stormTableBody");
        for (const d of st.day_by_day_recovery) {
          const tr = el("tr");
          tr.appendChild(el("td", { class: "mono" }, d.day_label));
          tr.appendChild(el("td", { class: "mono" }, d.storm_window_day_hhmm + " (" + d.storm_duration_hours + "h)"));
          tr.appendChild(el("td", { class: "mono" }, d.carryover_in_count));
          tr.appendChild(el("td", { class: "mono" }, d.active_s3_queue_peak_depth));
          tr.appendChild(el("td", { class: "mono" }, d.crew_review_minutes_morning + " min"));
          tr.appendChild(el("td", { class: "mono" }, d.crew_review_minutes_evening + " min"));
          tr.appendChild(el("td", { class: "mono" }, d.crew_review_minutes_total + " min"));
          tr.appendChild(el("td", { class: "mono " + (d.carryover_out_count > 0 ? "cell-warn" : "cell-ok") }, d.carryover_out_count));
          tr.appendChild(el("td", { class: "mono" }, d.full_backlog_drain_minutes_from_storm_end + " min"));
          tbody.appendChild(tr);
        }

        const cpSelect = document.getElementById("checkpointSelect");
        const cpInfo = document.getElementById("carryoverInfo");
        st.checkpoints.forEach(function (cp, idx) {
          cpSelect.appendChild(el("option", { value: String(idx) }, cp.as_of_day_hhmm + " (m=" + cp.as_of_minute + ") — " + cp.checkpoint_label));
        });
        cpSelect.value = String(st.checkpoints.length - 1);

        function drawStormSvg(selectedCp) {
          const frame = document.getElementById("stormSvgFrame");
          frame.textContent = "";
          const W = 940;
          const H = 200;
          const padL = 70;
          const padR = 20;
          const chartW = W - padL - padR;
          const sx = function (m) { return padL + (m / 4320) * chartW; };
          const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "72-hour storm outage and crew review timeline" });

          // Day bands
          for (let d = 0; d < 3; d++) {
            const x0 = sx(d * 1440);
            const w = sx((d + 1) * 1440) - x0;
            svg.appendChild(svgEl("rect", { x: x0, y: 24, width: w, height: 146, fill: d % 2 === 0 ? "var(--surface)" : "var(--surface-alt)", stroke: "var(--border)" }));
            svg.appendChild(svgEl("text", { x: x0 + w / 2, y: 17, "text-anchor": "middle", fill: "var(--muted)", "font-size": "12", "font-weight": "700" }, "Storm Day " + (d + 1)));
          }

          // Storm outage windows: D1 [900,1140), D2 [2160,2580), D3 [3780,4020)
          const storms = [[900, 1140, "4h storm"], [2160, 2580, "7h storm"], [3780, 4020, "4h storm"]];
          for (const s of storms) {
            const bar = svgEl("rect", { x: sx(s[0]), y: 48, width: sx(s[1]) - sx(s[0]), height: 22, rx: 4, fill: "var(--danger-soft)", stroke: "var(--danger)" });
            bar.appendChild(svgEl("title", null, s[2] + " [" + s[0] + ", " + s[1] + ") min"));
            svg.appendChild(bar);
            svg.appendChild(svgEl("text", { x: (sx(s[0]) + sx(s[1])) / 2, y: 42, "text-anchor": "middle", fill: "var(--danger)", "font-size": "10", "font-family": "var(--mono)" }, s[2]));
          }

          // Crew review & morning recovery windows (explicit non-overlapping label anchors)
          const reviews = [
            [1170, 1200, "30m", "middle", null],
            [2610, 2620, "10m", "middle", null],
            [3240, 3300, "Scout", "end", sx(3300)],
            [3360, 3380, "20m", "start", sx(3360)],
            [4050, 4080, "30m", "middle", null]
          ];
          for (const r of reviews) {
            const rw = Math.max(6, sx(r[1]) - sx(r[0]));
            const bar = svgEl("rect", { x: sx(r[0]), y: 118, width: rw, height: 22, rx: 3, fill: "var(--ok-soft)", stroke: "var(--ok)" });
            bar.appendChild(svgEl("title", null, r[2] + " [" + r[0] + ", " + r[1] + ") min"));
            svg.appendChild(bar);
            const lx = r[4] !== null ? r[4] : (sx(r[0]) + rw / 2);
            svg.appendChild(svgEl("text", { x: lx, y: 155, "text-anchor": r[3], fill: "var(--ok)", "font-size": "9.5", "font-family": "var(--mono)" }, r[2]));
          }

          // Day-2 -> Day-3 carryover arc (label sits cleanly above apex y=101)
          const xOut = sx(2620);
          const xIn = sx(3360);
          svg.appendChild(svgEl("path", { d: "M " + xOut + " 118 Q " + ((xOut + xIn) / 2) + " 84 " + xIn + " 118", fill: "none", stroke: "var(--warn)", "stroke-width": "2.2", "stroke-dasharray": "4 2" }));
          svg.appendChild(svgEl("text", { x: (xOut + xIn) / 2, y: 88, "text-anchor": "middle", fill: "var(--warn)", "font-size": "10", "font-weight": "700" }, "2 S3 carryover items"));

          // Labels
          svg.appendChild(svgEl("text", { x: 6, y: 63, fill: "var(--muted)", "font-size": "11" }, "Outages"));
          svg.appendChild(svgEl("text", { x: 6, y: 133, fill: "var(--muted)", "font-size": "11" }, "Crew S3"));

          // Selected checkpoint line with right-edge clamping
          const xcp = sx(selectedCp.as_of_minute);
          svg.appendChild(svgEl("line", { x1: xcp, y1: 24, x2: xcp, y2: 174, stroke: "var(--accent)", "stroke-width": "2.2" }));
          const cpAnchor = xcp > W - 140 ? "end" : "start";
          const cpX = cpAnchor === "end" ? xcp - 5 : xcp + 5;
          svg.appendChild(svgEl("text", { x: cpX, y: 190, "text-anchor": cpAnchor, fill: "var(--accent)", "font-size": "11", "font-family": "var(--mono)" }, selectedCp.as_of_day_hhmm + " (q=" + selectedCp.review_queue_count + ")"));
          frame.appendChild(svg);
        }

        function updateCheckpoint() {
          const cp = st.checkpoints[parseInt(cpSelect.value, 10)] || st.checkpoints[0];
          cpInfo.textContent = "queue=" + cp.review_queue_count + " items [" + (cp.review_queue.join(", ") || "empty") + "]";
          drawStormSvg(cp);
        }
        cpSelect.addEventListener("change", updateCheckpoint);
        updateCheckpoint();
      })();

      // Section 3: 16-Orbit LEO Schedule
      (function renderLeo16() {
        const leo = DATA.leo_16orbit;
        const kpiHost = document.getElementById("leoKpis");
        const kpis = [
          ["Orbits / Day", leo.leo_orbits_per_day + " x " + leo.leo_orbit_period_minutes + " min"],
          ["Sunlit / Eclipse", leo.leo_sunlit_minutes_per_orbit + "m / " + leo.leo_eclipse_minutes_per_orbit + "m"],
          ["Free-Flyer Sorties", leo.sorties.length + " x 10 min (Orbit 2 & 10)"],
          ["S0 Downlinks", leo.downlinks.length + " passes/day"],
          ["LEO Eclipse Collisions", String(leo.leo_eclipse_collision_count)],
          ["Legacy Coarse Aliasing", leo.legacy_aliasing_collisions.length + " collisions detected"]
        ];
        for (const pair of kpis) {
          const box = el("div", { class: "kpi" });
          box.appendChild(el("div", { class: "k-label" }, pair[0]));
          box.appendChild(el("div", { class: "k-val" }, pair[1]));
          kpiHost.appendChild(box);
        }

        let showLegacy = true;
        const toggleBtn = document.getElementById("toggleLegacyBtn");
        function drawLeoSvg() {
          const frame = document.getElementById("leoSvgFrame");
          frame.textContent = "";
          const W = 940;
          const H = 195;
          const padL = 115;
          const padR = 20;
          const chartW = W - padL - padR;
          const sx = function (m) { return padL + (m / 1440) * chartW; };
          const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "16-orbit LEO sunlit and eclipse schedule over 24 hours" });

          // Hour grid
          for (let h = 0; h <= 24; h += 3) {
            const x = sx(h * 60);
            svg.appendChild(svgEl("line", { x1: x, y1: 24, x2: x, y2: 174, stroke: "var(--border)", "stroke-dasharray": "3 3" }));
            svg.appendChild(svgEl("text", { x: x, y: 16, "text-anchor": "middle", fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, String(h).padStart(2, "0") + ":00"));
          }

          // Row 1: Coarse 6h fixture (step 0 sunlit [0,360), step 1 eclipse [360,720), step 2 sunlit [720,1080), step 3 eclipse [1080,1440))
          svg.appendChild(svgEl("text", { x: 6, y: 50, fill: "var(--muted)", "font-size": "11" }, "Coarse 6h"));
          const coarse = [[0, 360, true], [360, 720, false], [720, 1080, true], [1080, 1440, false]];
          for (const c of coarse) {
            svg.appendChild(svgEl("rect", { x: sx(c[0]), y: 34, width: sx(c[1]) - sx(c[0]), height: 22, fill: c[2] ? "var(--sunlit)" : "var(--eclipse)", opacity: c[2] ? "0.45" : "0.7" }));
          }

          // Row 2: 16-orbit LEO sunlit/eclipse
          svg.appendChild(svgEl("text", { x: 6, y: 92, fill: "var(--muted)", "font-size": "11" }, "16-Orbit LEO"));
          for (const w of leo.sunlit_windows) {
            svg.appendChild(svgEl("rect", { x: sx(w.start_minute), y: 74, width: sx(w.end_minute) - sx(w.start_minute), height: 28, fill: "var(--sunlit)", opacity: "0.75" }));
          }
          for (const w of leo.eclipse_windows) {
            svg.appendChild(svgEl("rect", { x: sx(w.start_minute), y: 74, width: sx(w.end_minute) - sx(w.start_minute), height: 28, fill: "var(--eclipse)", opacity: "0.85" }));
          }

          // Row 3: Re-timed sorties & S0 downlinks
          svg.appendChild(svgEl("text", { x: 6, y: 134, fill: "var(--muted)", "font-size": "11" }, "Sorties + S0"));
          for (const dl of leo.downlinks) {
            const rect = svgEl("rect", { x: sx(dl.start_minute), y: 118, width: Math.max(3, sx(dl.end_minute) - sx(dl.start_minute)), height: 18, rx: 2, fill: "var(--accent)" });
            rect.appendChild(svgEl("title", null, dl.window_id + " [" + dl.start_minute + ", " + dl.end_minute + ") min"));
            svg.appendChild(rect);
          }
          for (const s of leo.sorties) {
            const rect = svgEl("rect", { x: sx(s.start_minute), y: 114, width: Math.max(6, sx(s.end_minute) - sx(s.start_minute)), height: 26, rx: 3, fill: "var(--ok)" });
            rect.appendChild(svgEl("title", null, s.sortie_id + " [" + s.start_minute + ", " + s.end_minute + ") min"));
            svg.appendChild(rect);
          }

          // Row 4: Optional legacy settlement-006 aliased windows
          svg.appendChild(svgEl("text", { x: 6, y: 168, fill: "var(--muted)", "font-size": "11" }, "Legacy S006"));
          if (showLegacy) {
            for (const c of leo.legacy_aliasing_collisions) {
              const rect = svgEl("rect", { x: sx(c.overlap_start_minute), y: 152, width: Math.max(6, sx(c.overlap_end_minute) - sx(c.overlap_start_minute)), height: 18, rx: 3, fill: "var(--danger)" });
              rect.appendChild(svgEl("title", null, c.scheduled_id + " vs " + c.hazard_id + " overlap [" + c.overlap_start_minute + ", " + c.overlap_end_minute + ") min"));
              svg.appendChild(rect);
            }
          } else {
            svg.appendChild(svgEl("text", { x: padL + 8, y: 166, fill: "var(--muted)", "font-size": "11" }, "(legacy overlay hidden)"));
          }
          frame.appendChild(svg);
        }

        toggleBtn.addEventListener("click", function () {
          showLegacy = !showLegacy;
          toggleBtn.setAttribute("aria-pressed", String(showLegacy));
          drawLeoSvg();
        });
        drawLeoSvg();
      })();

      // Section 4: Sensitivity Matrices
      (function renderSensitivity() {
        const sens = DATA.sensitivity;
        const params = sens.parameters;

        // Table A: Outage x Review Rate
        const tOut = document.getElementById("outageMatrixTable");
        const theadA = el("thead");
        const htrA = el("tr");
        htrA.appendChild(el("th", { scope: "col" }, "Outage / Rate"));
        for (const r of params.review_minutes_per_item) {
          htrA.appendChild(el("th", { scope: "col", class: "mono" }, r + " min/item"));
        }
        theadA.appendChild(htrA);
        tOut.appendChild(theadA);
        const tbodyA = el("tbody");
        for (const h of params.outage_hours) {
          const tr = el("tr");
          tr.appendChild(el("th", { scope: "row", class: "mono" }, h + "h outage"));
          for (const r of params.review_minutes_per_item) {
            const cell = sens.continuous_outage_matrix.find(function (x) {
              return x.storm_outage_hours === h && x.review_minutes_per_item === r;
            });
            const cls = cell.recovery_margin_minutes > 0 ? "cell-ok" : (cell.recovery_margin_minutes === 0 ? "cell-warn" : "cell-danger");
            const sign = cell.recovery_margin_minutes > 0 ? "+" : "";
            const txt = cell.required_review_minutes + "m (" + sign + cell.recovery_margin_minutes + "m, " + cell.recovery_days_needed + "d)";
            tr.appendChild(el("td", { class: "mono " + cls }, txt));
          }
          tbodyA.appendChild(tr);
        }
        tOut.appendChild(tbodyA);

        // Table B: LEO Orbits x Eclipse Fraction
        const tLeo = document.getElementById("leoMatrixTable");
        const theadB = el("thead");
        const htrB = el("tr");
        htrB.appendChild(el("th", { scope: "col" }, "Orbits / Eclipse"));
        for (const f of params.leo_eclipse_fractions) {
          htrB.appendChild(el("th", { scope: "col", class: "mono" }, Math.round(f * 100) + "%"));
        }
        theadB.appendChild(htrB);
        tLeo.appendChild(theadB);
        const tbodyB = el("tbody");
        for (const o of params.leo_orbits_per_day) {
          const tr = el("tr");
          tr.appendChild(el("th", { scope: "row", class: "mono" }, o + "/d (" + Math.round(1440 / o) + "m)"));
          for (const f of params.leo_eclipse_fractions) {
            const cell = sens.leo_eclipse_matrix.find(function (x) {
              return x.orbits_per_day === o && x.eclipse_fraction === f;
            });
            const cls = (cell.fixed_schedule_collision_count === 0 ? "cell-ok" : (cell.reschedulable_zero_collision ? "cell-warn" : "cell-danger")) +
                        (cell.matches_settlement_007_baseline ? " cell-base" : "");
            const mSign = cell.sunlit_margin_minutes_per_orbit >= 0 ? "+" : "";
            const txt = cell.fixed_schedule_collision_count + " col (" + mSign + cell.sunlit_margin_minutes_per_orbit + "m)";
            tr.appendChild(el("td", { class: "mono " + cls }, txt));
          }
          tbodyB.appendChild(tr);
        }
        tLeo.appendChild(tbodyB);

        // Table C: settlement-007 3-day carryover sweep
        const sBody = document.getElementById("s007SweepBody");
        for (const row of sens.s007_three_day_carryover_sweep) {
          const tr = el("tr");
          tr.appendChild(el("td", { class: "mono" }, row.review_minutes_per_item + " min" + (row.review_minutes_per_item === 10 ? " (baseline)" : "")));
          tr.appendChild(el("td", { class: "mono" }, row.peak_active_s3_depth));
          tr.appendChild(el("td", { class: "mono" }, row.day2_carryover_out_count));
          tr.appendChild(el("td", { class: "mono " + (row.day3_carryover_out_count === 0 ? "cell-ok" : "cell-danger") }, row.day3_carryover_out_count));
          const sign = row.recovery_margin_minutes_72h > 0 ? "+" : "";
          tr.appendChild(el("td", { class: "mono" }, sign + row.recovery_margin_minutes_72h + " min"));
          tr.appendChild(el("td", { class: "mono " + (row.drains_by_horizon_end ? "cell-ok" : "cell-danger") }, row.drains_by_horizon_end ? "yes" : "no"));
          sBody.appendChild(tr);
        }
      })();

      // Section 5: Domain Rollup v2 Preview & Gap-Distribution Contrast
      (function renderRollupV2() {
        const rv2 = DATA.domain_rollup_v2;
        const kpiHost = document.getElementById("rollupKpis");
        const skippedReceipts = rv2.receipts.filter(function (r) { return r.has_skipped_points; }).length;
        const kpis = [
          ["Schema", rv2.schema],
          ["Receipts Rolled Up", String(rv2.receipt_count)],
          ["ag / hab / oce", rv2.counts_by_target_mode["agriculture-yard"] + " / " + rv2.counts_by_target_mode["habitat-site"] + " / " + rv2.counts_by_target_mode["oce-humanoid-work-packages"]],
          ["humanoid-workspace", String(rv2.counts_by_target_mode["humanoid-workspace"])],
          ["With Skipped Points", skippedReceipts + " / " + rv2.receipt_count]
        ];
        for (const pair of kpis) {
          const box = el("div", { class: pair[0] === "Schema" ? "kpi kpi-wide" : "kpi" });
          box.appendChild(el("div", { class: "k-label" }, pair[0]));
          box.appendChild(el("div", { class: "k-val" }, pair[1]));
          kpiHost.appendChild(box);
        }
        const tbody = document.getElementById("rollupTableBody");
        for (const r of rv2.receipts) {
          const tr = el("tr");
          tr.appendChild(el("td", { class: "mono wrap-compact" }, r.target_mode));
          tr.appendChild(el("td", { class: "mono wrap-compact" }, r.fixture_id));
          tr.appendChild(el("td", { class: "mono" }, r.fixes));
          tr.appendChild(el("td", { class: "mono " + (r.skipped > 0 ? "cell-warn" : "cell-ok") }, r.skipped));
          tr.appendChild(el("td", { class: "mono" }, r.duration_s));
          tr.appendChild(el("td", { class: "mono" }, String(r.coverage_attached)));
          tr.appendChild(el("td", { class: "mono wrap-compact" }, r.review_flags.length ? r.review_flags.join(", ") : "none"));
          tbody.appendChild(tr);
        }

        const gc = rv2.gap_contrast.cases[0];
        const gs = rv2.gap_contrast.cases[1];
        const cBody = document.getElementById("gapContrastBody");
        const contrastRows = [
          ["Fixture ID", gc.fixture_id, gs.fixture_id, "distinct fixture IDs", "info"],
          ["Fixes / Skipped", gc.fixes + " fixes / " + gc.skipped + " skipped", gs.fixes + " fixes / " + gs.skipped + " skipped", "identical aggregate counts", "warn"],
          ["Gap Threshold / Over / Max Gap", gc.gap_threshold_s.toFixed(1) + " s / " + gc.gap_count_over_threshold + " / " + gc.max_inter_fix_gap_s.toFixed(1) + " s", gs.gap_threshold_s.toFixed(1) + " s / " + gs.gap_count_over_threshold + " / " + gs.max_inter_fix_gap_s.toFixed(1) + " s", "identical max_inter_fix_gap_s=" + gc.max_inter_fix_gap_s.toFixed(1) + " s", "warn"],
          ["Duration (s)", gc.duration_s.toFixed(1) + " s", gs.duration_s.toFixed(1) + " s", "distinct duration (" + gc.duration_s.toFixed(1) + " s vs " + gs.duration_s.toFixed(1) + " s)", "info"],
          ["Evidence / Coverage / GPX SHA-256", gc.evidence_sha256_short + " / " + gc.coverage_sha256_short + " / " + gc.gpx_sha256_short, gs.evidence_sha256_short + " / " + gs.coverage_sha256_short + " / " + gs.gpx_sha256_short, "distinct provenance digests", "info"],
          ["has_unlocated_skips", String(gc.has_unlocated_skips), String(gs.has_unlocated_skips), "fail-closed: gaps remain unlocated", "danger"],
          ["Audit & Review Decision", gc.audit_status + " (queued=" + gc.in_review_queue + ", gate=" + gc.resolves_human_gate + ")", gs.audit_status + " (queued=" + gs.in_review_queue + ", gate=" + gs.resolves_human_gate + ")", "fail-closed: stays unconfirmed & queued", "danger"]
        ];
        for (const row of contrastRows) {
          const tr = el("tr");
          tr.appendChild(el("th", { scope: "row", class: "wrap-compact" }, row[0]));
          tr.appendChild(el("td", { class: "mono wrap-compact" }, row[1]));
          tr.appendChild(el("td", { class: "mono wrap-compact" }, row[2]));
          const tdNote = el("td", { class: "wrap-compact" });
          tdNote.appendChild(el("span", { class: "badge " + row[4] }, row[3]));
          tr.appendChild(tdNote);
          cBody.appendChild(tr);
        }
      })();

      // Section 6: Strict Preflight & PROVENANCE.md Integrity Ledger
      (function renderPreflightLedger() {
        const pf = DATA.preflight_ledger;
        const prov = pf.provenance;
        const kpiHost = document.getElementById("preflightKpis");
        const tri = pf.tri_state_totals;
        const kpis = [
          ["Canonical Receipts", pf.valid_count + " / " + pf.receipt_count + " valid"],
          ["Tri-State Checks", tri.pass + " pass / " + tri.fail + " fail / " + tri.not_evaluated + " n/e"],
          ["Preflight Families", "3 (" + pf.counts_by_family["settlement-preflight"] + " / " + pf.counts_by_family["settlement-preflight-coverage"] + " / " + pf.counts_by_family["evidence-preflight"] + ")"],
          ["PROVENANCE.md Files", prov.verified_file_count + " / " + prov.file_count + " verified"],
          ["Embedded Digests", prov.verified_embedded_digest_count + " / " + prov.embedded_digest_count + " verified"],
          ["Authorization", "none (authorizes: [])"]
        ];
        for (const pair of kpis) {
          const box = el("div", { class: "kpi" });
          box.appendChild(el("div", { class: "k-label" }, pair[0]));
          box.appendChild(el("div", { class: "k-val" }, pair[1]));
          kpiHost.appendChild(box);
        }

        const familyButtons = [
          ["all", "All (" + pf.receipt_count + ")"],
          ["settlement-preflight", "settlement-preflight (" + pf.counts_by_family["settlement-preflight"] + ")"],
          ["settlement-preflight-coverage", "settlement-preflight-coverage (" + pf.counts_by_family["settlement-preflight-coverage"] + ")"],
          ["evidence-preflight", "evidence-preflight (" + pf.counts_by_family["evidence-preflight"] + ")"]
        ];
        const filterHost = document.getElementById("preflightFamilyFilters");
        const tbody = document.getElementById("preflightTableBody");
        let activeFamily = "all";

        function renderReceiptRows() {
          tbody.textContent = "";
          for (const btn of filterHost.querySelectorAll("button")) {
            btn.setAttribute("aria-pressed", String(btn.getAttribute("data-filter") === activeFamily));
          }
          const rows = activeFamily === "all"
            ? pf.receipts
            : pf.receipts.filter(function (r) { return r.family === activeFamily; });
          for (const r of rows) {
            const tr = el("tr");
            tr.appendChild(el("td", { class: "mono wrap-compact" }, r.family));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, r.target));
            const tdV = el("td");
            tdV.appendChild(el("span", { class: "badge " + (r.valid ? "ok" : "danger") }, r.valid ? "valid: true" : "valid: false"));
            tr.appendChild(tdV);
            const tdTri = el("td", { class: "wrap-compact" });
            const stack = el("div", { class: "badge-stack" });
            stack.appendChild(el("span", { class: "badge ok nowrap" }, "pass:" + r.check_counts.pass));
            stack.appendChild(el("span", { class: "badge nowrap " + (r.check_counts.fail > 0 ? "danger" : "") }, "fail:" + r.check_counts.fail));
            stack.appendChild(el("span", { class: "badge nowrap " + (r.check_counts.not_evaluated > 0 ? "warn" : "") }, "n/e:" + r.check_counts.not_evaluated));
            tdTri.appendChild(stack);
            tr.appendChild(tdTri);
            tr.appendChild(el("td", { class: "mono wrap-compact" }, r.pin_counts.summary));
            tr.appendChild(el("td", { class: "mono" }, r.bytes));
            tr.appendChild(el("td", { class: "mono" }, r.sha256_short));
            tbody.appendChild(tr);
          }
        }

        for (const item of familyButtons) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-filter": item[0],
            "aria-pressed": String(item[0] === activeFamily)
          }, item[1]);
          btn.addEventListener("click", function () {
            activeFamily = item[0];
            renderReceiptRows();
          });
          filterHost.appendChild(btn);
        }
        renderReceiptRows();

        const recSelect = document.getElementById("preflightReceiptSelect");
        const checksDetail = document.getElementById("preflightChecksDetail");
        pf.receipts.forEach(function (r, idx) {
          recSelect.appendChild(el("option", { value: String(idx) }, r.family + " / " + r.target));
        });
        function renderCheckBreakdown() {
          const rec = pf.receipts[parseInt(recSelect.value, 10)] || pf.receipts[0];
          checksDetail.textContent = "";
          for (const key of Object.keys(rec.checks)) {
            const state = rec.checks[key];
            const cls = state === "pass" ? "ok" : (state === "fail" ? "danger" : "warn");
            checksDetail.appendChild(el("span", { class: "badge " + cls }, key + ": " + state));
          }
        }
        recSelect.addEventListener("change", renderCheckBreakdown);
        renderCheckBreakdown();

        const provWithEmb = prov.files.filter(function (f) { return f.embedded_digests.length > 0; }).length;
        const provFilterButtons = [
          ["all", "All Files (" + prov.file_count + ")"],
          ["non-settlement", "Non-Settlement (" + prov.non_settlement_count + ")"],
          ["settlement-base-pin", "Settlement Base Pins (" + prov.settlement_base_pin_count + ")"],
          ["embedded", "With Embedded Digests (" + provWithEmb + ")"]
        ];
        const provFilterHost = document.getElementById("provenanceFilters");
        const provBody = document.getElementById("provenanceTableBody");
        let activeProvFilter = "all";

        function renderProvenanceRows() {
          provBody.textContent = "";
          for (const btn of provFilterHost.querySelectorAll("button")) {
            btn.setAttribute("aria-pressed", String(btn.getAttribute("data-filter") === activeProvFilter));
          }
          const rows = prov.files.filter(function (f) {
            if (activeProvFilter === "all") return true;
            if (activeProvFilter === "embedded") return f.embedded_digests.length > 0;
            return f.category === activeProvFilter;
          });
          for (const f of rows) {
            const tr = el("tr");
            tr.appendChild(el("td", { class: "mono" }, f.category));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, f.path));
            tr.appendChild(el("td", { class: "mono" }, f.bytes));
            tr.appendChild(el("td", { class: "mono" }, f.sha256_short));
            const embText = f.embedded_digests.length
              ? f.embedded_digests.map(function (e) { return e.field + "=" + e.sha256_short; }).join("; ")
              : "none";
            tr.appendChild(el("td", { class: "mono wrap-compact" }, embText));
            const tdSt = el("td");
            const fileOk = f.disk_match && f.embedded_match;
            tdSt.appendChild(el("span", { class: "badge " + (fileOk ? "ok" : "danger") }, fileOk ? "verified" : "mismatch"));
            tr.appendChild(tdSt);
            provBody.appendChild(tr);
          }
        }

        for (const item of provFilterButtons) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-filter": item[0],
            "aria-pressed": String(item[0] === activeProvFilter)
          }, item[1]);
          btn.addEventListener("click", function () {
            activeProvFilter = item[0];
            renderProvenanceRows();
          });
          provFilterHost.appendChild(btn);
        }
        renderProvenanceRows();
      })();

      // Section 7: Settlement-001..007 Cross-Generation Ledger
      (function renderSettlementLedger() {
        const sl = DATA.settlement_ledger;
        const kpiHost = document.getElementById("settlementKpis");
        const kpis = [
          ["Generations", sl.generation_count + " (001..007)"],
          ["Site Progression", sl.site_scope_progression],
          ["S0 Software-Only", sl.s0_progression_h_per_week],
          ["S3 Crew-Judgement", sl.s3_progression_h_per_week],
          ["BG-001..015 Gates", sl.all_bg_gates_unresolved ? "UNRESOLVED (7/7)" : "CHECK"],
          ["Fail-Closed Non-Auth", sl.all_fail_closed_non_authorizing ? "7 / 7 verified" : "CHECK"]
        ];
        for (const pair of kpis) {
          const box = el("div", { class: "kpi" });
          box.appendChild(el("div", { class: "k-label" }, pair[0]));
          box.appendChild(el("div", { class: "k-val" }, pair[1]));
          kpiHost.appendChild(box);
        }

        const compCount = sl.generations.filter(function (g) { return g.companion !== null; }).length;
        const scCount = sl.generations.filter(function (g) { return g.family === "settlement-contribution"; }).length;
        const ocCount = sl.generations.filter(function (g) { return g.family === "operations-contribution"; }).length;
        const filterButtons = [
          ["all", "All Generations (" + sl.generation_count + ")"],
          ["settlement-contribution", "settlement-contribution (" + scCount + ")"],
          ["operations-contribution", "operations-contribution (" + ocCount + ")"],
          ["companion", "With Companion Audits (" + compCount + ")"]
        ];
        const filterHost = document.getElementById("settlementFilters");
        const tbody = document.getElementById("settlementTableBody");
        let activeFilter = "all";

        function renderRows() {
          tbody.textContent = "";
          for (const btn of filterHost.querySelectorAll("button")) {
            btn.setAttribute("aria-pressed", String(btn.getAttribute("data-filter") === activeFilter));
          }
          const rows = sl.generations.filter(function (g) {
            if (activeFilter === "all") return true;
            if (activeFilter === "companion") return g.companion !== null;
            return g.family === activeFilter;
          });
          for (const g of rows) {
            const tr = el("tr");
            tr.appendChild(el("th", { scope: "row", class: "mono" }, g.generation));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, g.schema));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, g.site_scope_label));
            const workLabel = g.task_count > 0 ? g.task_count + " tasks" : g.service_count + " services";
            tr.appendChild(el("td", { class: "mono" }, workLabel));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, g.s0_label));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, g.s3_label));
            const tdGate = el("td", { class: "wrap-compact" });
            const stack = el("div", { class: "badge-stack" });
            stack.appendChild(el("span", { class: "badge danger nowrap" }, g.bg_gates_unresolved ? "BG-001..015 UNRESOLVED" : "CHECK"));
            stack.appendChild(el("span", { class: "badge warn nowrap" }, g.gate_count + " gates"));
            stack.appendChild(el("span", { class: "badge info nowrap" }, g.fail_closed_non_authorizing ? "non-auth" : "CHECK"));
            tdGate.appendChild(stack);
            tr.appendChild(tdGate);
            const shaText = g.companion
              ? g.artifact_sha256_short + " + " + g.companion.kind + ":" + g.companion.sha256_short
              : g.artifact_sha256_short;
            tr.appendChild(el("td", { class: "mono wrap-compact" }, shaText));
            tbody.appendChild(tr);
          }
        }

        for (const item of filterButtons) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-filter": item[0],
            "aria-pressed": String(item[0] === activeFilter)
          }, item[1]);
          btn.addEventListener("click", function () {
            activeFilter = item[0];
            renderRows();
          });
          filterHost.appendChild(btn);
        }
        renderRows();
      })();

      // Section 8: Event-Driven Queue-Lifecycle, Cascade & Receipt-Latency Analytics
      (function renderQueueLifecycle() {
        const ql = DATA.queue_lifecycle;
        const fxSelect = document.getElementById("lifecycleFixtureSelect");
        const scSelect = document.getElementById("lifecycleScenarioSelect");
        const scopeHost = document.getElementById("latencyScopeButtons");
        let activeScope = "all_recorded";

        for (const fx of ql.fixtures) {
          fxSelect.appendChild(el("option", { value: fx.id }, fx.title + " (" + fx.path + ")"));
        }

        function currentLifecycleFixture() {
          return ql.fixtures.find(function (f) { return f.id === fxSelect.value; }) || ql.fixtures[0];
        }

        function currentLifecycleScenario() {
          const fx = currentLifecycleFixture();
          return fx.scenarios.find(function (s) { return s.scenario === scSelect.value; }) || fx.scenarios[0];
        }

        function drawDepthSvg(sc) {
          const frame = document.getElementById("lifecycleDepthSvgFrame");
          frame.textContent = "";
          const W = 940;
          const H = 210;
          const padL = 56;
          const padR = 24;
          const padT = 28;
          const padB = 34;
          const chartW = W - padL - padR;
          const chartH = H - padT - padB;
          const horizon = Math.max(sc.horizon_minute, 0);
          const span = horizon + 1;
          const maxD = Math.max(sc.summary.peak_review_queue_depth, 1);
          const sx = function (m) { return padL + (m / span) * chartW; };
          const sy = function (d) { return padT + chartH - (d / maxD) * chartH; };

          const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Step-function review queue depth over inclusive minutes 0 through " + horizon });

          svg.appendChild(svgEl("text", { x: padL, y: 16, fill: "var(--muted)", "font-size": "11", "font-weight": "700" }, "Review Queue Depth (jobs)"));
          svg.appendChild(svgEl("text", { x: W - padR, y: 16, "text-anchor": "end", fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, "peak=" + sc.summary.peak_review_queue_depth + " | workload=" + sc.summary.total_queue_job_minutes + " job-min"));

          // Horizontal integer depth gridlines
          for (let d = 0; d <= maxD; d++) {
            const y = sy(d);
            svg.appendChild(svgEl("line", { x1: padL, y1: y, x2: W - padR, y2: y, stroke: "var(--border)", "stroke-dasharray": d === 0 ? "none" : "3 3" }));
            svg.appendChild(svgEl("text", { x: padL - 8, y: y + 4, "text-anchor": "end", fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, String(d)));
          }

          // 5 evenly spaced x-axis ticks
          const tickCount = 4;
          const seenTicks = new Set();
          for (let i = 0; i <= tickCount; i++) {
            const m = Math.round((horizon * i) / tickCount);
            if (seenTicks.has(m)) continue;
            seenTicks.add(m);
            const x = sx(m);
            svg.appendChild(svgEl("line", { x1: x, y1: padT, x2: x, y2: padT + chartH, stroke: "var(--border)", "stroke-dasharray": "3 3" }));
            const anchor = i === 0 ? "start" : (i === tickCount ? "end" : "middle");
            svg.appendChild(svgEl("text", { x: x, y: H - 10, "text-anchor": anchor, fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, "m=" + m));
          }

          // Shaded peak intervals
          for (const iv of sc.summary.peak_review_queue_intervals) {
            const px = sx(iv.start_minute);
            const pw = Math.max(3, sx(iv.end_minute + 1) - px);
            const band = svgEl("rect", { x: px, y: padT, width: pw, height: chartH, fill: "var(--danger-soft)", opacity: "0.75" });
            band.appendChild(svgEl("title", null, "Peak depth " + sc.summary.peak_review_queue_depth + ": minutes [" + iv.start_minute + ", " + iv.end_minute + "] (" + iv.duration_minutes + " min)"));
            svg.appendChild(band);
          }

          // Step-function area and line
          if (sc.depth_steps.length > 0) {
            const pts = [];
            for (const step of sc.depth_steps) {
              const x0 = sx(step.start_minute);
              const x1 = sx(step.end_minute + 1);
              const y = sy(step.depth);
              pts.push(x0 + " " + y);
              pts.push(x1 + " " + y);
            }
            const areaD = "M " + sx(0) + " " + sy(0) + " L " + pts.join(" L ") + " L " + sx(span) + " " + sy(0) + " Z";
            svg.appendChild(svgEl("path", { d: areaD, fill: "var(--accent-soft)", opacity: "0.65" }));
            svg.appendChild(svgEl("path", { d: "M " + pts.join(" L "), fill: "none", stroke: "var(--accent)", "stroke-width": "2.4" }));
            for (const step of sc.depth_steps) {
              const cx = sx(step.start_minute);
              const cy = sy(step.depth);
              const dot = svgEl("circle", { cx: cx, cy: cy, r: 3.5, fill: step.depth === sc.summary.peak_review_queue_depth && step.depth > 0 ? "var(--danger)" : "var(--accent)" });
              dot.appendChild(svgEl("title", null, "minutes [" + step.start_minute + ", " + step.end_minute + "]: depth=" + step.depth));
              svg.appendChild(dot);
            }
          }
          frame.appendChild(svg);
        }

        function renderLifecycleView() {
          const fx = currentLifecycleFixture();
          const sc = currentLifecycleScenario();

          for (const btn of scopeHost.querySelectorAll("button")) {
            btn.setAttribute("aria-pressed", String(btn.getAttribute("data-scope") === activeScope));
          }

          const kpiHost = document.getElementById("lifecycleKpis");
          kpiHost.textContent = "";
          const fmtJobs = function (n) { return n === 1 ? "1 job" : String(n) + " jobs"; };
          const fmtSigned = function (n) { return n >= 0 ? "+" + n : String(n); };
          const horizonLabel = sc.horizon_minute === sc.summary.scenario_steady_state_minute
            ? ("m=" + sc.horizon_minute + " (" + sc.summary.observed_snapshot_minutes + " obs min)")
            : ("m=" + sc.horizon_minute + " (steady m=" + sc.summary.scenario_steady_state_minute + ")");
          const kpis = [
            ["Horizon / Steady-State", horizonLabel],
            ["Total Queue Job-Min", String(sc.summary.total_queue_job_minutes)],
            ["Own / Cascade-Only", sc.summary.total_own_cause_queue_minutes + " / " + sc.summary.total_cascade_only_queue_minutes],
            ["Peak Queue Depth", String(sc.summary.peak_review_queue_depth)],
            ["Persistent @ Horizon", fmtJobs(sc.summary.persistent_queued_jobs_at_horizon.length)],
            ["Irreversible Violations", fmtJobs(sc.cascade_analysis.irreversible_order_violation_jobs.length)]
          ];
          for (const pair of kpis) {
            const box = el("div", { class: "kpi" });
            box.appendChild(el("div", { class: "k-label" }, pair[0]));
            box.appendChild(el("div", { class: "k-val" }, pair[1]));
            kpiHost.appendChild(box);
          }

          drawDepthSvg(sc);

          const jBody = document.getElementById("lifecycleJobsBody");
          jBody.textContent = "";
          for (const jl of sc.job_lifecycles) {
            const d = jl.dwell_by_reason;
            const tr = el("tr");
            tr.appendChild(el("th", { scope: "row", class: "mono" }, jl.job_id));
            const tdSt = el("td");
            tdSt.appendChild(el("span", { class: "badge " + statusBadgeClass(jl.status_at_horizon) }, jl.status_at_horizon));
            tr.appendChild(tdSt);
            tr.appendChild(el("td", { class: "mono" }, jl.queued_minutes));
            tr.appendChild(el("td", { class: "mono" }, jl.own_cause_queued_minutes + " / " + jl.cascade_only_queued_minutes));
            tr.appendChild(el("td", { class: "mono" }, d.overdue));
            tr.appendChild(el("td", { class: "mono" }, d.unconfirmed));
            tr.appendChild(el("td", { class: "mono" }, d.missing_prerequisite_handoff));
            tr.appendChild(el("td", { class: "mono " + (d.handoff_before_prerequisite > 0 ? "cell-danger" : "") }, d.handoff_before_prerequisite));
            tr.appendChild(el("td", { class: "mono" }, d.unconfirmed_prerequisite));
            const tdB = el("td");
            if (jl.has_irreversible_order_violation) {
              tdB.appendChild(el("span", { class: "badge danger" }, "irreversible"));
            } else if (jl.remains_queued_at_horizon) {
              tdB.appendChild(el("span", { class: "badge warn" }, "persistent"));
            } else if (jl.queued_minutes > 0) {
              tdB.appendChild(el("span", { class: "badge ok" }, "cleared @ m=" + jl.final_cleared_minute));
            } else {
              tdB.appendChild(el("span", { class: "badge" }, "never queued"));
            }
            tr.appendChild(tdB);
            jBody.appendChild(tr);
          }

          const rcBody = document.getElementById("lifecycleRootCauseBody");
          rcBody.textContent = "";
          if (!sc.cascade_analysis.root_cause_prerequisites.length) {
            const tr = el("tr");
            tr.appendChild(el("td", { colspan: "5", class: "mono" }, "No downstream prerequisite edge issues in this scenario."));
            rcBody.appendChild(tr);
          } else {
            for (const rc of sc.cascade_analysis.root_cause_prerequisites) {
              const tr = el("tr");
              tr.appendChild(el("th", { scope: "row", class: "mono" }, rc.prerequisite_id));
              tr.appendChild(el("td", { class: "mono" }, rc.downstream_edge_issue_minutes));
              tr.appendChild(el("td", { class: "mono" }, rc.downstream_cascade_only_edge_minutes));
              tr.appendChild(el("td", { class: "mono wrap-compact" }, rc.affected_downstream_jobs.join(", ")));
              tr.appendChild(el("td", { class: "mono wrap-compact" }, rc.reasons_caused.join(", ")));
              rcBody.appendChild(tr);
            }
          }

          const sw = fx.sweeps[activeScope];
          document.getElementById("lifecycleSweepNote").textContent =
            "Aggregated across all " + fx.scenarios.length + " scenario" + (fx.scenarios.length === 1 ? "" : "s") +
            " in " + fx.path + " on common extended sweep horizon m=" + sw.sweep_horizon_minute +
            " (scope: " + activeScope + ").";
          const bRow = document.getElementById("lifecycleSweepBadges");
          bRow.textContent = "";
          const inv = sw.invariants_verified;
          const invEntries = [
            ["sweep_horizon: m=" + sw.sweep_horizon_minute, "info"],
            ["monotonic_workload: " + String(inv.monotonic_queue_workload), inv.monotonic_queue_workload ? "ok" : "danger"],
            ["timing_invariant: " + String(inv.completion_and_delay_invariant), inv.completion_and_delay_invariant ? "ok" : "danger"],
            ["unconfirmed_never_fabricated: " + String(inv.unconfirmed_never_fabricated), inv.unconfirmed_never_fabricated ? "ok" : "danger"],
            ["order_violation_irreversible: " + String(inv.order_violation_irreversible), inv.order_violation_irreversible ? "ok" : "danger"]
          ];
          for (const item of invEntries) {
            bRow.appendChild(el("span", { class: "badge " + item[1] }, item[0]));
          }

          const swBody = document.getElementById("lifecycleSweepBody");
          swBody.textContent = "";
          for (const r of sw.rows) {
            const tr = el("tr", r.delta_minutes === 0 ? { class: "row-active" } : null);
            tr.appendChild(el("th", { scope: "row", class: "mono" }, "+" + r.delta_minutes + " min"));
            tr.appendChild(el("td", { class: "mono" }, r.shifted_handoff_count + " / " + r.eligible_handoff_count));
            tr.appendChild(el("td", { class: "mono" }, r.total_queue_job_minutes));
            const exCls = r.extra_queue_job_minutes_vs_baseline > 0 ? "cell-warn" : "cell-ok";
            tr.appendChild(el("td", { class: "mono " + exCls }, fmtSigned(r.extra_queue_job_minutes_vs_baseline)));
            tr.appendChild(el("td", { class: "mono" }, fmtSigned(r.extra_own_cause_queue_minutes_vs_baseline) + " / " + fmtSigned(r.extra_cascade_only_queue_minutes_vs_baseline)));
            tr.appendChild(el("td", { class: "mono" }, r.peak_review_queue_depth_max));
            tr.appendChild(el("td", { class: "mono" }, r.persistent_queued_count_at_horizon));
            swBody.appendChild(tr);
          }
        }

        function populateLifecycleScenarios() {
          const fx = currentLifecycleFixture();
          scSelect.textContent = "";
          for (const sc of fx.scenarios) {
            scSelect.appendChild(el("option", { value: sc.scenario }, sc.scenario + " (steady m=" + sc.summary.scenario_steady_state_minute + ")"));
          }
          renderLifecycleView();
        }

        for (const item of [["all_recorded", "all_recorded"], ["delayed_only", "delayed_only"]]) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-scope": item[0],
            "aria-pressed": String(item[0] === activeScope)
          }, item[1]);
          btn.addEventListener("click", function () {
            activeScope = item[0];
            renderLifecycleView();
          });
          scopeHost.appendChild(btn);
        }
        fxSelect.addEventListener("change", populateLifecycleScenarios);
        scSelect.addEventListener("change", renderLifecycleView);
        populateLifecycleScenarios();
      })();

      // Section 9: Bounded S3 Crew-Review Triage & Differential Log Comparison
      (function renderReviewTriage() {
        const rt = DATA.review_triage;
        const caseSelect = document.getElementById("triageScenarioSelect");
        const polHost = document.getElementById("triagePolicyButtons");
        let activePolicy = "audit_queue_order";

        for (const c of rt.cases) {
          caseSelect.appendChild(el("option", { value: c.id }, c.title));
        }

        function currentCase() {
          return rt.cases.find(function (c) { return c.id === caseSelect.value; }) || rt.cases[0];
        }

        function drawTriageSvg(c, sim) {
          const frame = document.getElementById("triageSvgFrame");
          frame.textContent = "";
          const W = 940;
          const padL = 94;
          const padR = 24;
          const chartW = W - padL - padR;
          const horizon = Math.max(c.parameters.horizon_minute, 1);
          const sx = function (m) { return padL + (m / horizon) * chartW; };
          const minLinearShiftW = c.parameters.shifts.length
            ? Math.min.apply(null, c.parameters.shifts.map(function (sh) {
                return ((sh.end_minute - sh.start_minute) / horizon) * chartW;
              }))
            : chartW;
          const useZoomedPanels = c.parameters.shifts.length > 0 && minLinearShiftW < 36;
          const H = useZoomedPanels ? 248 : 185;
          const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Shift capacity windows and simulated S3 crew triage schedule for " + c.title });

          svg.appendChild(svgEl("text", { x: padL, y: 16, fill: "var(--muted)", "font-size": "11", "font-weight": "700" }, "Policy: " + activePolicy));
          svg.appendChild(svgEl("text", { x: W - padR, y: 16, "text-anchor": "end", fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, "triaged=" + sim.summary.total_triaged_items + " | carryover=" + sim.summary.untriaged_persistent_count + " | churn=" + sim.summary.triaged_transient_churn_count));

          const compactSlotLabel = function (jobId, maxChars) {
            let s = jobId.replace("-restoration-photos", "").replace("-stockpile-photos", "");
            if (s.length > maxChars) {
              s = s.replace("parcel-", "p").replace("bw-0", "bw").replace("retrieval-", "r");
            }
            return s.length > maxChars ? s.slice(0, Math.max(1, maxChars - 1)) + "…" : s;
          };

          if (useZoomedPanels) {
            // Tier 1: Macro horizon overview bar (shift locations across full horizon)
            svg.appendChild(svgEl("text", { x: 6, y: 49, fill: "var(--muted)", "font-size": "11" }, horizon === 4320 ? "72h Axis" : "Horizon"));
            svg.appendChild(svgEl("rect", { x: padL, y: 34, width: chartW, height: 22, rx: 4, fill: "var(--surface)", stroke: "var(--border)" }));
            if (horizon === 4320) {
              for (let h = 0; h <= 72; h += 12) {
                const x = sx(h * 60);
                svg.appendChild(svgEl("line", { x1: x, y1: 30, x2: x, y2: 60, stroke: "var(--border)", "stroke-dasharray": "2 2" }));
                const day = Math.floor(h / 24) + 1;
                const remH = h % 24;
                const lbl = h === 72 ? "D3 24:00" : ("D" + day + " " + String(remH).padStart(2, "0") + ":00");
                const anchor = h === 0 ? "start" : (h === 72 ? "end" : "middle");
                svg.appendChild(svgEl("text", { x: x, y: 74, "text-anchor": anchor, fill: "var(--muted)", "font-size": "10", "font-family": "var(--mono)" }, lbl));
              }
            }
            for (const sh of c.parameters.shifts) {
              const mx = sx(sh.start_minute);
              const mw = Math.max(7, sx(sh.end_minute) - mx);
              const mRect = svgEl("rect", { x: mx, y: 36, width: mw, height: 18, rx: 3, fill: "var(--accent)", opacity: "0.85" });
              mRect.appendChild(svgEl("title", null, sh.label + " [" + sh.start_minute + ", " + sh.end_minute + ") (" + sh.duration_minutes + " min)"));
              svg.appendChild(mRect);
            }

            // Tier 2: Zoomed per-shift triage panels (non-overlapping individual slots)
            svg.appendChild(svgEl("text", { x: 6, y: 154, fill: "var(--muted)", "font-size": "11" }, "Shift Detail"));
            const shifts = c.parameters.shifts;
            const gap = 12;
            const availW = chartW - gap * Math.max(shifts.length - 1, 0);
            const totalDur = shifts.reduce(function (acc, sh) { return acc + Math.max(sh.duration_minutes, 1); }, 0);
            const minPanelW = Math.min(168, availW / shifts.length);
            const rawWidths = shifts.map(function (sh) {
              return Math.max(minPanelW, (Math.max(sh.duration_minutes, 1) / totalDur) * availW);
            });
            const sumRawW = rawWidths.reduce(function (a, b) { return a + b; }, 0);
            const panelWidths = rawWidths.map(function (w) { return (w / sumRawW) * availW; });

            const slotsByShift = new Map();
            for (const slot of sim.triage_schedule) {
              if (!slotsByShift.has(slot.shift_label)) slotsByShift.set(slot.shift_label, []);
              slotsByShift.get(slot.shift_label).push(slot);
            }
            const shRepByLabel = new Map();
            for (const sr of sim.shift_reports) {
              shRepByLabel.set(sr.label, sr);
            }

            let curX = padL;
            for (let i = 0; i < shifts.length; i++) {
              const sh = shifts[i];
              const pw = panelWidths[i];
              const sr = shRepByLabel.get(sh.label);
              svg.appendChild(svgEl("rect", { x: curX, y: 92, width: pw, height: 124, rx: 6, fill: "var(--surface)", stroke: "var(--border)", "data-panel": sh.label }));
              svg.appendChild(svgEl("text", { x: curX + 8, y: 107, fill: "var(--text)", "font-size": "10.5", "font-weight": "700", "font-family": "var(--mono)" }, sh.label));
              svg.appendChild(svgEl("text", { x: curX + 8, y: 120, fill: "var(--muted)", "font-size": "9.5", "font-family": "var(--mono)" }, "[" + sh.start_minute + ", " + sh.end_minute + ") (" + sh.duration_minutes + "m)"));

              const innerX = curX + 8;
              const innerW = Math.max(20, pw - 16);
              const capRect = svgEl("rect", { x: innerX, y: 128, width: innerW, height: 16, rx: 3, fill: "var(--accent-soft)", stroke: "var(--accent)", "stroke-width": "1.2" });
              capRect.appendChild(svgEl("title", null, sh.label + " capacity: " + sh.duration_minutes + " min"));
              svg.appendChild(capRect);

              const shSlots = slotsByShift.get(sh.label) || [];
              const shDur = Math.max(sh.end_minute - sh.start_minute, 1);
              for (const slot of shSlots) {
                const sx0 = innerX + ((slot.triage_start_minute - sh.start_minute) / shDur) * innerW + 1;
                const sx1 = innerX + ((slot.triage_end_minute - sh.start_minute) / shDur) * innerW - 1;
                const sw = Math.max(8, sx1 - sx0);
                const fill = slot.outcome === "triaged_persistent" ? "var(--ok)" : "var(--warn)";
                const sRect = svgEl("rect", { x: sx0, y: 152, width: sw, height: 32, rx: 3, fill: fill });
                sRect.appendChild(svgEl("title", null, slot.scenario_id + "/" + slot.job_id + " [" + slot.triage_start_minute + ", " + slot.triage_end_minute + ") wait=" + slot.wait_minutes + "m (" + slot.outcome + ")"));
                svg.appendChild(sRect);
                if (sw >= 48) {
                  const maxChars = Math.max(5, Math.floor((sw - 6) / 5.8));
                  const lblTxt = compactSlotLabel(slot.job_id, maxChars);
                  svg.appendChild(svgEl("text", { x: sx0 + sw / 2, y: 171, "text-anchor": "middle", fill: "#ffffff", "font-size": "9.2", "font-weight": "700", "font-family": "var(--mono)" }, lblTxt));
                }
              }
              const footTxt = sr
                ? (sr.triaged_count + "x" + c.parameters.review_minutes_per_item + "m" + (sr.active_untriaged_at_shift_end > 0 ? " | " + sr.active_untriaged_at_shift_end + " carry" : " | 0 carry"))
                : (sh.duration_minutes + "m");
              svg.appendChild(svgEl("text", { x: curX + 8, y: 204, fill: "var(--muted)", "font-size": "9.5", "font-family": "var(--mono)" }, footTxt));
              curX += pw + gap;
            }
            svg.appendChild(svgEl("text", { x: padL, y: 236, fill: "var(--muted)", "font-size": "10", "font-family": "var(--mono)" }, "Macro axis shows true 72h timestamps; bottom panels zoom each shift proportionally with zero slot overlap."));
            frame.appendChild(svg);
            return;
          }

          // Standard linear timeline for short-horizon cases
          const ticks = 4;
          for (let i = 0; i <= ticks; i++) {
            const m = Math.round((horizon * i) / ticks);
            const x = sx(m);
            svg.appendChild(svgEl("line", { x1: x, y1: 26, x2: x, y2: 142, stroke: "var(--border)", "stroke-dasharray": "3 3" }));
            const anchor = i === 0 ? "start" : (i === ticks ? "end" : "middle");
            svg.appendChild(svgEl("text", { x: x, y: 156, "text-anchor": anchor, fill: "var(--muted)", "font-size": "10.5", "font-family": "var(--mono)" }, "m=" + m));
          }

          // Row 1: Shift capacity windows
          svg.appendChild(svgEl("text", { x: 6, y: 66, fill: "var(--muted)", "font-size": "11" }, "Shift Cap"));
          for (const sh of c.parameters.shifts) {
            const x = sx(sh.start_minute);
            const w = Math.max(8, sx(sh.end_minute) - x);
            const rect = svgEl("rect", { x: x, y: 46, width: w, height: 28, rx: 4, fill: "var(--accent-soft)", stroke: "var(--accent)", "stroke-width": "1.5" });
            rect.appendChild(svgEl("title", null, sh.label + " [" + sh.start_minute + ", " + sh.end_minute + ") (" + sh.duration_minutes + " min)"));
            svg.appendChild(rect);
          }

          // Row 2: Simulated triage slots
          svg.appendChild(svgEl("text", { x: 6, y: 120, fill: "var(--muted)", "font-size": "11" }, "Triage S3"));
          if (!sim.triage_schedule.length) {
            svg.appendChild(svgEl("text", { x: padL + 8, y: 120, fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, "(0 triage slots scheduled — all queued items cleared organically or zero capacity)"));
          } else {
            for (const slot of sim.triage_schedule) {
              const x0 = sx(slot.triage_start_minute) + 1;
              const x1 = sx(slot.triage_end_minute) - 1;
              const w = Math.max(4, x1 - x0);
              const fill = slot.outcome === "triaged_persistent" ? "var(--ok)" : "var(--warn)";
              const rect = svgEl("rect", { x: x0, y: 100, width: w, height: 28, rx: 3, fill: fill });
              rect.appendChild(svgEl("title", null, slot.scenario_id + "/" + slot.job_id + " [" + slot.triage_start_minute + ", " + slot.triage_end_minute + ") wait=" + slot.wait_minutes + "m (" + slot.outcome + ")"));
              svg.appendChild(rect);
              if (w >= 72) {
                const maxChars = Math.max(6, Math.floor((w - 10) / 6.2));
                const lblTxt = compactSlotLabel(slot.job_id, maxChars);
                svg.appendChild(svgEl("text", { x: x0 + w / 2, y: 118, "text-anchor": "middle", fill: "#ffffff", "font-size": "10", "font-weight": "700", "font-family": "var(--mono)" }, lblTxt));
              }
            }
          }

          const shiftSummary = c.parameters.shifts.map(function (s) {
            return s.label + " [" + s.start_minute + "," + s.end_minute + ")";
          }).join(" | ");
          svg.appendChild(svgEl("text", { x: padL, y: 176, fill: "var(--muted)", "font-size": "10", "font-family": "var(--mono)" }, "Shifts: " + shiftSummary));
          frame.appendChild(svg);
        }

        function renderTriageView() {
          const c = currentCase();
          const sim = c.by_policy[activePolicy];
          const s = sim.summary;

          for (const btn of polHost.querySelectorAll("button")) {
            btn.setAttribute("aria-pressed", String(btn.getAttribute("data-policy") === activePolicy));
          }
          document.getElementById("triageCaseDesc").textContent = c.description;

          const kpiHost = document.getElementById("triageKpis");
          kpiHost.textContent = "";
          const kpis = [
            ["Triaged Persistent", s.triaged_persistent_count + " (" + (s.triaged_persistent_count * c.parameters.review_minutes_per_item) + " min)"],
            ["Avoidable Churn", s.triaged_transient_churn_count + " (" + (s.triaged_transient_churn_count * c.parameters.review_minutes_per_item) + " min)"],
            ["Untriaged Carryover", String(s.untriaged_persistent_count)],
            ["Organically Cleared", String(s.organically_cleared_without_triage_count)],
            ["Shift Utilization", s.shift_utilization_pct.toFixed(1) + "% (" + s.total_triage_minutes + "/" + s.total_shift_capacity_minutes + "m)"],
            ["audit.py Auto-Cleared", String(s.audit_auto_cleared_count) + " (fail-closed)"]
          ];
          for (const pair of kpis) {
            const box = el("div", { class: "kpi" });
            box.appendChild(el("div", { class: "k-label" }, pair[0]));
            box.appendChild(el("div", { class: "k-val" }, pair[1]));
            kpiHost.appendChild(box);
          }

          drawTriageSvg(c, sim);

          const pBody = document.getElementById("triagePolicyBody");
          pBody.textContent = "";
          for (const pol of rt.policies) {
            const pm = c.policy_comparison[pol];
            const tr = el("tr", pol === activePolicy ? { class: "row-active" } : null);
            tr.appendChild(el("th", { scope: "row", class: "mono" }, pol));
            tr.appendChild(el("td", { class: "mono" }, pm.triaged_persistent_count));
            tr.appendChild(el("td", { class: "mono " + (pm.triaged_transient_churn_count > 0 ? "cell-warn" : "cell-ok") }, pm.triaged_transient_churn_count));
            tr.appendChild(el("td", { class: "mono " + (pm.untriaged_persistent_count > 0 ? "cell-warn" : "cell-ok") }, pm.untriaged_persistent_count));
            tr.appendChild(el("td", { class: "mono " + (pm.irreversible_untriaged_count > 0 ? "cell-danger" : "") }, pm.irreversible_triaged_count + " / " + pm.irreversible_untriaged_count));
            const waitTxt = pm.mean_wait_minutes === null ? "—" : (pm.mean_wait_minutes.toFixed(1) + "m / " + pm.max_wait_minutes + "m");
            tr.appendChild(el("td", { class: "mono" }, waitTxt));
            const orderTxt = pm.triage_order.length
              ? (pm.triage_order.length <= 4 ? pm.triage_order.join(" \u2192 ") : pm.triage_order.slice(0, 3).join(" \u2192 ") + " \u2192 \u2026 (" + pm.triage_order.length + " total)")
              : "none";
            tr.appendChild(el("td", { class: "mono wrap-compact" }, orderTxt));
            pBody.appendChild(tr);
          }

          const sBody = document.getElementById("triageScheduleBody");
          sBody.textContent = "";
          if (!sim.triage_schedule.length) {
            const tr = el("tr");
            tr.appendChild(el("td", { colspan: "7", class: "mono" }, "No triage slots scheduled for this shift configuration."));
            sBody.appendChild(tr);
          } else {
            for (const slot of sim.triage_schedule) {
              const tr = el("tr");
              tr.appendChild(el("td", { class: "mono" }, slot.shift_label));
              tr.appendChild(el("td", { class: "mono" }, "[" + slot.triage_start_minute + ", " + slot.triage_end_minute + ")"));
              tr.appendChild(el("th", { scope: "row", class: "mono wrap-compact" }, slot.scenario_id + "/" + slot.job_id));
              tr.appendChild(el("td", { class: "mono" }, slot.wait_minutes + "m"));
              tr.appendChild(el("td", { class: "mono wrap-compact" }, slot.active_reasons_at_triage.join(", ")));
              const tdOut = el("td");
              tdOut.appendChild(el("span", { class: "badge nowrap " + (slot.outcome === "triaged_persistent" ? "ok" : "warn") }, slot.outcome));
              tr.appendChild(tdOut);
              const tdAud = el("td");
              const stack = el("div", { class: "badge-stack" });
              stack.appendChild(el("span", { class: "badge nowrap " + statusBadgeClass(slot.audit_status_at_horizon) }, slot.audit_status_at_horizon));
              stack.appendChild(el("span", { class: "badge nowrap " + (slot.audit_in_review_queue_at_horizon ? "danger" : "info") }, "in_queue=" + String(slot.audit_in_review_queue_at_horizon)));
              tdAud.appendChild(stack);
              tr.appendChild(tdAud);
              sBody.appendChild(tr);
            }
          }
        }

        for (const pol of rt.policies) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-policy": pol,
            "aria-pressed": String(pol === activePolicy)
          }, pol);
          btn.addEventListener("click", function () {
            activePolicy = pol;
            renderTriageView();
          });
          polHost.appendChild(btn);
        }
        caseSelect.addEventListener("change", renderTriageView);
        renderTriageView();

        // Differential Comparison Table (handoffs.json -> handoffs-with-dependencies.json)
        const diff = rt.differential_example;
        const dd = diff.document_deltas.deltas;
        const fmtSign = function (n) { return n > 0 ? "+" + n : String(n); };
        document.getElementById("compareDiffSummary").textContent =
          "Shared common horizon m=" + diff.common_horizon_minute +
          " (" + diff.changed_job_count + " changed jobs): total queue job-min " +
          fmtSign(dd.total_queue_job_minutes) +
          " (own-cause " + fmtSign(dd.total_own_cause_queue_minutes) +
          ", cascade-only " + fmtSign(dd.total_cascade_only_queue_minutes) +
          ", irreversible jobs " + fmtSign(dd.irreversible_order_violation_job_count) + ").";

        const dBody = document.getElementById("compareDiffBody");
        for (const row of diff.job_rows) {
          const tr = el("tr");
          tr.appendChild(el("th", { scope: "row", class: "mono wrap-compact" }, row.scenario_id + "/" + row.job_id));
          tr.appendChild(el("td", { class: "mono" }, row.baseline_queued + "m"));
          tr.appendChild(el("td", { class: "mono" }, row.candidate_queued + "m"));
          const dCls = row.delta_queued > 0 ? "cell-warn" : (row.delta_queued < 0 ? "cell-ok" : "");
          tr.appendChild(el("td", { class: "mono " + dCls }, fmtSign(row.delta_queued) + "m"));
          tr.appendChild(el("td", { class: "mono" }, fmtSign(row.delta_own_cause) + " / " + fmtSign(row.delta_cascade_only)));
          tr.appendChild(el("td", { class: "mono wrap-compact" }, row.baseline_status + " \u2192 " + row.candidate_status));
          const tdB = el("td");
          if (row.candidate_irreversible) {
            tdB.appendChild(el("span", { class: "badge danger" }, "irreversible order"));
          } else if (row.changed) {
            tdB.appendChild(el("span", { class: "badge info" }, "changed"));
          } else {
            tdB.appendChild(el("span", { class: "badge" }, "unchanged"));
          }
          tr.appendChild(tdB);
          dBody.appendChild(tr);
        }
      })();"""

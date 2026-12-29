#!/usr/bin/env python3
"""Embedded Section 11 Staffing Envelope UI JS for Offline Audit Explorer v8.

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
    "STAFFING_UI_JS",
]


STAFFING_UI_JS = r"""      // Section 11: Staffing Envelope (precomputed read-only by staffing_envelope.py; browser only filters and draws)
      (function renderStaffingEnvelope() {
        const SE = DATA.staffing_envelope;
        const INF = "\u221e";
        const TIMES = "\u00d7";
        const ARROW = "\u2192";
        const METRIC_LABELS = {
          max_triage_wait_minutes: "max wait",
          triaged_transient_churn_count: "transient churn",
          untriaged_persistent_count: "untriaged carryover"
        };
        const POLICY_COLORS = ["var(--accent)", "var(--ok)", "var(--warn)", "var(--text)"];
        const POLICY_SHAPES = ["circle", "square", "diamond", "triangle"];
        const POLICY_GLYPHS = ["\u25cf", "\u25a0", "\u25c6", "\u25b2"];

        function indexMap(names) {
          const map = {};
          names.forEach(function (name, i) { map[name] = i; });
          return map;
        }
        const C = indexMap(SE.columns);
        const FC = indexMap(SE.frontier_columns);
        const GC = indexMap(SE.graham_columns);
        const RC = indexMap(SE.rate_graham_columns);
        const DC = indexMap(SE.divergence_columns);
        const S7C = indexMap(SE.s007.columns);
        const S7F = indexMap(SE.s007.frontier_columns);

        const fixtureSelect = document.getElementById("staffingFixtureSelect");
        const deltaHost = document.getElementById("staffingDeltaBtns");
        const rateHost = document.getElementById("staffingRateBtns");
        const policyHost = document.getElementById("staffingPolicyBtns");
        const slaToggle = document.getElementById("staffingSlaToggle");
        const s007PolicyHost = document.getElementById("staffingS007PolicyBtns");

        const state = { fx: 0, delta: 0, rate: 10, pol: 0, sla: true, s007Pol: 0 };
        let cellMap = new Map();
        let frontierMap = new Map();

        function waitText(wait, untriaged) {
          return wait === null ? INF + " (carry " + untriaged + ")" : wait + " min";
        }
        function durText(dur) {
          return dur === null ? "none in grid" : dur + " min";
        }
        function slaText(sat) {
          return sat === null ? "n/a" : (sat ? "pass" : "FAIL");
        }
        function deltaLabel(delta) {
          return delta === 0 ? "no delay" : "+" + delta + " min";
        }
        function nearestValue(values, wanted) {
          if (values.indexOf(wanted) >= 0) return wanted;
          let best = values[0];
          for (const v of values) {
            const dv = Math.abs(v - wanted);
            const db = Math.abs(best - wanted);
            if (dv < db || (dv === db && v < best)) best = v;
          }
          return best;
        }
        function textFits(text, width) {
          return width >= 42 && text.length * 7.4 + 8 <= width;
        }
        function cellKey(delta, rate, start, dur, pol) {
          return delta + "|" + rate + "|" + start + "|" + dur + "|" + pol;
        }
        function currentFixture() {
          return SE.fixtures[state.fx];
        }
        function indexFixture(fx) {
          cellMap = new Map();
          for (const row of fx.rows) {
            cellMap.set(cellKey(row[C.receipt_delta], row[C.review_minutes], row[C.shift_start], row[C.shift_duration], row[C.policy_idx]), row);
          }
          frontierMap = new Map();
          for (const row of fx.frontiers) {
            frontierMap.set(row[FC.receipt_delta] + "|" + row[FC.review_minutes] + "|" + row[FC.policy_idx], row);
          }
        }
        function cellState(row) {
          if (row[C.untriaged_persistent] > 0) return "danger";
          if (row[C.triaged_transient_churn] > 0) return "warn";
          return "ok";
        }
        function cellStateText(row) {
          if (row[C.untriaged_persistent] > 0) return "untriaged carryover";
          if (row[C.triaged_transient_churn] > 0) return "zero carryover, transient churn";
          return "zero carryover, zero churn";
        }
        function cellSla(row, fx) {
          return staffingSlaSatisfied(row[C.untriaged_persistent], row[C.max_triage_wait], fx.params.sla_max_wait);
        }

        function makeButtons(host, items, isActive, onPick) {
          host.textContent = "";
          for (const item of items) {
            const btn = el("button", { type: "button", class: "preset-btn", "data-value": String(item.value), "aria-pressed": isActive(item.value) ? "true" : "false" }, item.label);
            btn.addEventListener("click", function () {
              onPick(item.value);
              refreshPressed(host, isActive);
            });
            host.appendChild(btn);
          }
        }
        function refreshPressed(host, isActive) {
          for (const btn of host.children) {
            btn.setAttribute("aria-pressed", isActive(Number(btn.getAttribute("data-value"))) ? "true" : "false");
          }
        }

        function appendKpi(host, label, value, cls) {
          const box = el("div", { class: "kpi" });
          box.appendChild(el("div", { class: "k-label" }, label));
          box.appendChild(el("div", { class: "k-val" + (cls ? " " + cls : "") }, value));
          host.appendChild(box);
        }

        function renderKpis(fx) {
          const host = document.getElementById("staffingKpis");
          host.textContent = "";
          const sla = fx.params.sla_max_wait;
          let passing = 0;
          let total = 0;
          for (const dur of fx.params.shift_durations) {
            for (const start of fx.params.shift_starts) {
              const row = cellMap.get(cellKey(state.delta, state.rate, start, dur, state.pol));
              total += 1;
              if (row && cellSla(row, fx) === true) passing += 1;
            }
          }
          const fr = frontierMap.get(state.delta + "|" + state.rate + "|" + state.pol);
          const zcText = fr && fr[FC.zero_churn_start] !== null
            ? "m=" + fr[FC.zero_churn_start] + ", \u2265 " + fr[FC.zero_churn_min_duration] + " min"
            : "none in grid";
          appendKpi(host, "Grid cells (fixture)", String(fx.summary.grid_cell_count));
          appendKpi(host, "Policy divergences (fixture)", String(fx.summary.divergence_count));
          appendKpi(host, "Graham anomalies (fixture)", fx.summary.graham_count + " duration / " + fx.summary.review_rate_graham_count + " review-rate");
          appendKpi(host, "Earliest zero-churn start (selection)", zcText);
          appendKpi(host, "SLA max wait", sla === null ? "not set" : "\u2264 " + sla + " min");
          appendKpi(host, "SLA cells passing (selection)", sla === null ? "n/a" : passing + " / " + total);
          appendKpi(host, "audit.py auto-cleared", String(fx.summary.audit_py_auto_cleared_total));
        }

        function drawHeatmap(fx) {
          const frame = document.getElementById("staffingHeatmapFrame");
          frame.textContent = "";
          const starts = fx.params.shift_starts;
          const durs = fx.params.shift_durations;
          const sla = fx.params.sla_max_wait;
          const showSla = state.sla && sla !== null;
          const W = 940;
          const padL = 96;
          const padR = 16;
          const padT = 40;
          const padB = 14;
          const cw = (W - padL - padR) / starts.length;
          const ch = 70;
          const H = padT + durs.length * ch + padB;
          const polName = SE.policies[state.pol];
          const svg = svgEl("svg", {
            viewBox: "0 0 " + W + " " + H,
            role: "img",
            "aria-label": "Heat-map of shift start versus shift duration for " + fx.title + ", receipt delay " + deltaLabel(state.delta) + ", review " + state.rate + " min per item, policy " + polName + ". Exact values are in the table below."
          });
          const defs = svgEl("defs");
          const pat = svgEl("pattern", { id: "staffingHatch", width: 7, height: 7, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
          pat.appendChild(svgEl("line", { x1: 0, y1: 0, x2: 0, y2: 7, stroke: "var(--text)", "stroke-width": 2, opacity: 0.35 }));
          defs.appendChild(pat);
          svg.appendChild(defs);

          svg.appendChild(svgEl("text", { x: 6, y: padT - 14, fill: "var(--muted)", "font-size": 11 }, "dur \u2193 / start " + ARROW));
          const stride = Math.max(1, Math.ceil(42 / cw));
          starts.forEach(function (start, i) {
            if (i % stride !== 0) return;
            svg.appendChild(svgEl("text", { x: padL + i * cw + cw / 2, y: padT - 14, "text-anchor": "middle", fill: "var(--muted)", "font-size": 12, "font-family": "var(--mono)" }, "m=" + start));
          });
          durs.forEach(function (dur, j) {
            svg.appendChild(svgEl("text", { x: padL - 8, y: padT + j * ch + ch / 2 + 4, "text-anchor": "end", fill: "var(--muted)", "font-size": 12, "font-family": "var(--mono)" }, dur + " min"));
          });

          durs.forEach(function (dur, j) {
            starts.forEach(function (start, i) {
              const row = cellMap.get(cellKey(state.delta, state.rate, start, dur, state.pol));
              if (!row) return;
              const x = padL + i * cw;
              const y = padT + j * ch;
              const st = cellState(row);
              const sat = cellSla(row, fx);
              const failsSla = showSla && sat === false;
              const u = row[C.untriaged_persistent];
              const w = row[C.max_triage_wait];
              const g = svgEl("g");
              const tip = "Shift [" + start + ", " + (start + dur) + "): " + cellStateText(row) + "; untriaged " + u + ", churn " + row[C.triaged_transient_churn] +
                ", triage " + row[C.total_triage_minutes] + " of " + dur + " min, max wait " + waitText(w, u) +
                (sla === null ? "" : ", SLA \u2264 " + sla + " min: " + slaText(sat) + (failsSla ? " (hatched, dashed outline and " + TIMES + " mark)" : ""));
              g.appendChild(svgEl("title", {}, tip));
              const rectW = Math.max(1, cw - 2);
              g.appendChild(svgEl("rect", { x: x + 1, y: y + 1, width: rectW, height: ch - 2, rx: 4, fill: "var(--" + st + "-soft)", stroke: "var(--" + st + ")", "stroke-width": 1.5 }));
              if (failsSla) {
                g.appendChild(svgEl("rect", { x: x + 1, y: y + 1, width: rectW, height: ch - 2, rx: 4, fill: "url(#staffingHatch)", "pointer-events": "none" }));
                g.appendChild(svgEl("rect", { x: x + 5, y: y + 5, width: Math.max(1, cw - 10), height: ch - 10, rx: 3, fill: "none", stroke: "var(--text)", "stroke-width": 1.5, "stroke-dasharray": "6 3", "pointer-events": "none" }));
                if (cw >= 26) {
                  const mx = x + cw - 18;
                  const my = y + 9;
                  g.appendChild(svgEl("line", { x1: mx, y1: my, x2: mx + 9, y2: my + 9, stroke: "var(--text)", "stroke-width": 2.2, "stroke-linecap": "round" }));
                  g.appendChild(svgEl("line", { x1: mx + 9, y1: my, x2: mx, y2: my + 9, stroke: "var(--text)", "stroke-width": 2.2, "stroke-linecap": "round" }));
                }
              }
              const lines = [];
              if (u > 0) {
                lines.push(["carry " + u, 12, "700"]);
                lines.push(["wait " + INF, 12, "400"]);
              } else {
                lines.push([w === null ? "wait " + INF : "wait " + w + "m", 12, "700"]);
                lines.push(["churn " + row[C.triaged_transient_churn], 12, "400"]);
              }
              if (showSla) lines.push([sat ? "SLA ok" : "SLA fail", 11, "400"]);
              lines.forEach(function (ln, k) {
                if (!textFits(ln[0], failsSla && k === 0 ? cw - 36 : cw)) return;
                g.appendChild(svgEl("text", { x: x + cw / 2, y: y + 28 + k * 16, "text-anchor": "middle", fill: "var(--text)", "font-size": ln[1], "font-weight": ln[2], "font-family": "var(--mono)", "pointer-events": "none" }, ln[0]));
              });
              svg.appendChild(g);
            });
          });
          frame.appendChild(svg);
        }

        function renderGridTable(fx) {
          const body = document.getElementById("staffingGridBody");
          body.textContent = "";
          const sla = fx.params.sla_max_wait;
          for (const dur of fx.params.shift_durations) {
            for (const start of fx.params.shift_starts) {
              const row = cellMap.get(cellKey(state.delta, state.rate, start, dur, state.pol));
              if (!row) continue;
              const u = row[C.untriaged_persistent];
              const sat = cellSla(row, fx);
              const tr = el("tr");
              tr.appendChild(el("th", { scope: "row", class: "mono" }, "[" + start + ", " + (start + dur) + ")"));
              tr.appendChild(el("td", { class: "mono" }, String(u)));
              tr.appendChild(el("td", { class: "mono" }, String(row[C.triaged_persistent])));
              tr.appendChild(el("td", { class: "mono" }, String(row[C.triaged_transient_churn])));
              tr.appendChild(el("td", { class: "mono" }, String(row[C.organically_cleared])));
              tr.appendChild(el("td", { class: "mono" }, row[C.total_triage_minutes] + " / " + dur + " min (" + Math.round(100 * row[C.total_triage_minutes] / dur) + "%)"));
              tr.appendChild(el("td", { class: "mono" }, waitText(row[C.max_triage_wait], u)));
              const slaTd = el("td");
              slaTd.appendChild(el("span", { class: "badge " + (sat === null ? "" : (sat ? "ok" : "danger")) }, slaText(sat) + (sla === null ? "" : " (\u2264 " + sla + ")")));
              tr.appendChild(slaTd);
              const stTd = el("td");
              const st = cellState(row);
              stTd.appendChild(el("span", { class: "badge " + (st === "ok" ? "ok" : (st === "warn" ? "warn" : "danger")) }, cellStateText(row)));
              tr.appendChild(stTd);
              body.appendChild(tr);
            }
          }
        }

        function appendMarker(svg, shape, x, y, color, hollow, tip) {
          const g = svgEl("g");
          g.appendChild(svgEl("title", {}, tip));
          const fill = hollow ? "var(--surface)" : color;
          const common = { fill: fill, stroke: color, "stroke-width": hollow ? 2.2 : 1.2 };
          if (shape === "circle") {
            g.appendChild(svgEl("circle", Object.assign({ cx: x, cy: y, r: 5.5 }, common)));
          } else if (shape === "square") {
            g.appendChild(svgEl("rect", Object.assign({ x: x - 5, y: y - 5, width: 10, height: 10 }, common)));
          } else if (shape === "diamond") {
            g.appendChild(svgEl("polygon", Object.assign({ points: [x, y - 7, x + 7, y, x, y + 7, x - 7, y].join(" ") }, common)));
          } else {
            g.appendChild(svgEl("polygon", Object.assign({ points: [x, y - 6.5, x + 6.5, y + 5, x - 6.5, y + 5].join(" ") }, common)));
          }
          svg.appendChild(g);
        }

        function drawFrontier(fx) {
          const frame = document.getElementById("staffingFrontierFrame");
          frame.textContent = "";
          const starts = fx.params.shift_starts;
          const durs = fx.params.shift_durations;
          const levels = durs.length + 1;
          const W = 940;
          const padL = 124;
          const padR = 20;
          const padT = 22;
          const rowH = 38;
          const padB = 50;
          const H = padT + (levels - 1) * rowH + padB;
          const cwid = (W - padL - padR) / starts.length;
          const svg = svgEl("svg", {
            viewBox: "0 0 " + W + " " + H,
            role: "img",
            "aria-label": "Minimum shift duration reaching zero carryover by shift start for " + fx.title + ", four policies, receipt delay " + deltaLabel(state.delta) + ", review " + state.rate + " min per item. Hollow markers on the top line mean infeasible within the swept grid. Exact values are in the table below."
          });
          const levelY = function (i) { return padT + (levels - 1 - i) * rowH; };
          for (let i = 0; i < levels; i++) {
            const ceiling = i === levels - 1;
            svg.appendChild(svgEl("line", { x1: padL, y1: levelY(i), x2: W - padR, y2: levelY(i), stroke: ceiling ? "var(--danger)" : "var(--border)", "stroke-dasharray": ceiling ? "6 3" : "3 3" }));
            svg.appendChild(svgEl("text", { x: padL - 10, y: levelY(i) + 4, "text-anchor": "end", fill: ceiling ? "var(--danger)" : "var(--muted)", "font-size": 12, "font-family": "var(--mono)" }, ceiling ? "none in grid" : durs[i] + " min"));
          }
          const stride = Math.max(1, Math.ceil(42 / cwid));
          const spread = Math.min(16, cwid / (SE.policies.length + 1));
          starts.forEach(function (start, si) {
            const cx = padL + si * cwid + cwid / 2;
            if (si % stride === 0) {
              svg.appendChild(svgEl("text", { x: cx, y: H - 26, "text-anchor": "middle", fill: "var(--muted)", "font-size": 12, "font-family": "var(--mono)" }, "m=" + start));
            }
            SE.policies.forEach(function (pname, p) {
              const fr = frontierMap.get(state.delta + "|" + state.rate + "|" + p);
              if (!fr) return;
              const dur = fr[FC.min_duration_zero_by_start][si];
              const lvl = dur === null ? levels - 1 : durs.indexOf(dur);
              if (lvl < 0) return;
              const x = cx + (p - (SE.policies.length - 1) / 2) * spread;
              const tip = pname + ", shift start m=" + start + ": " + (dur === null ? "infeasible in grid (no swept duration reaches zero carryover)" : "min duration " + dur + " min for zero carryover");
              appendMarker(svg, POLICY_SHAPES[p], x, levelY(lvl), POLICY_COLORS[p], dur === null, tip);
            });
          });
          svg.appendChild(svgEl("text", { x: padL + (W - padL - padR) / 2, y: H - 6, "text-anchor": "middle", fill: "var(--muted)", "font-size": 11 }, "shift start (minute) " + ARROW));
          frame.appendChild(svg);

          const legend = document.getElementById("staffingFrontierLegend");
          legend.textContent = "";
          SE.policies.forEach(function (pname, p) {
            const span = el("span");
            const glyph = el("b", { "aria-hidden": "true" }, POLICY_GLYPHS[p]);
            glyph.style.color = POLICY_COLORS[p];
            span.appendChild(glyph);
            span.appendChild(document.createTextNode(" " + pname));
            legend.appendChild(span);
          });
          const hollowSpan = el("span");
          hollowSpan.appendChild(el("b", { "aria-hidden": "true" }, "\u25cb"));
          hollowSpan.appendChild(document.createTextNode(" hollow marker on the dashed top line = infeasible in grid"));
          legend.appendChild(hollowSpan);
        }

        function renderFrontierTable(fx) {
          const body = document.getElementById("staffingFrontierBody");
          body.textContent = "";
          const slaNull = fx.params.sla_max_wait === null;
          SE.policies.forEach(function (pname, p) {
            const fr = frontierMap.get(state.delta + "|" + state.rate + "|" + p);
            if (!fr) return;
            fx.params.shift_starts.forEach(function (start, si) {
              const tr = el("tr", p === state.pol ? { class: "row-active" } : {});
              tr.appendChild(el("th", { scope: "row", class: "mono" }, pname));
              tr.appendChild(el("td", { class: "mono" }, "m=" + start));
              tr.appendChild(el("td", { class: "mono" }, durText(fr[FC.min_duration_zero_by_start][si])));
              const slaList = fr[FC.min_duration_sla_by_start];
              tr.appendChild(el("td", { class: "mono" }, slaNull || slaList === null ? "n/a" : durText(slaList[si])));
              const zc = fr[FC.zero_churn_start] === null ? "none in grid" : "m=" + fr[FC.zero_churn_start] + " / " + fr[FC.zero_churn_min_duration] + " min";
              tr.appendChild(el("td", { class: "mono" }, zc));
              body.appendChild(tr);
            });
          });
        }

        function metricValueText(idx, value) {
          if (SE.metric_names[idx] === "max_triage_wait_minutes") return value === null ? INF : value + " min";
          return String(value);
        }
        function describeAnomaly(worsenedIdx, small, large, smallLabel, largeLabel) {
          const parts = worsenedIdx.map(function (mi) {
            const name = METRIC_LABELS[SE.metric_names[mi]];
            return name + " " + metricValueText(mi, small[mi]) + " " + ARROW + " " + metricValueText(mi, large[mi]);
          });
          return smallLabel + " " + ARROW + " " + largeLabel + " worsens " + parts.join("; ");
        }
        function anomalyBox(title, items, emptyText) {
          const box = el("div", { class: "delta-box" });
          const head = el("h3", {}, title + " ");
          head.appendChild(el("span", { class: "badge " + (items.length ? "warn" : "ok") }, items.length ? String(items.length) : emptyText));
          box.appendChild(head);
          if (items.length) {
            const ul = el("ul", { class: "callout-list" });
            for (const text of items) ul.appendChild(el("li", {}, text));
            box.appendChild(ul);
          }
          return box;
        }

        function renderCallouts(fx) {
          const host = document.getElementById("staffingGrahamHost");
          host.textContent = "";
          const dur = fx.graham.map(function (g) {
            return SE.policies[g[GC.policy_idx]] + ", receipt delay " + deltaLabel(g[GC.receipt_delta]) + ", review " + g[GC.review_minutes] + " min, start m=" + g[GC.shift_start] + ": duration " +
              describeAnomaly(g[GC.worsened_metric_idx], g[GC.values_small], g[GC.values_large], g[GC.duration_small] + " min", g[GC.duration_large] + " min");
          });
          const rate = fx.rate_graham.map(function (g) {
            return SE.policies[g[RC.policy_idx]] + ", receipt delay " + deltaLabel(g[RC.receipt_delta]) + ", shift [" + g[RC.shift_start] + ", " + (g[RC.shift_start] + g[RC.shift_duration]) + "): " +
              "reviewing faster (" + g[RC.review_small] + " min/item) is worse than slower (" + g[RC.review_large] + " min/item): " + g[RC.worsened_metric_idx].map(function (mi) {
                return METRIC_LABELS[SE.metric_names[mi]] + " " + metricValueText(mi, g[RC.values_small][mi]) + " vs " + metricValueText(mi, g[RC.values_large][mi]);
              }).join("; ");
          });
          host.appendChild(anomalyBox("Duration-extension Graham anomalies", dur, "0 in this grid"));
          host.appendChild(anomalyBox("Review-rate anomalies", rate, "0 in this grid"));

          const note = document.getElementById("staffingDivergenceNote");
          note.textContent = fx.divergence.length
            ? fx.divergence.length + " policy-divergence cell(s) in this grid (policies disagree on at least one metric)."
            : "0 in this grid: all four policies agree on every cell.";
          const body = document.getElementById("staffingDivergenceBody");
          body.textContent = "";
          if (!fx.divergence.length) {
            const tr = el("tr");
            const td = el("td", { colspan: "6" });
            td.appendChild(el("span", { class: "badge ok" }, "0 in this grid"));
            tr.appendChild(td);
            body.appendChild(tr);
            return;
          }
          for (const d of fx.divergence) {
            const tr = el("tr");
            tr.appendChild(el("td", { class: "mono" }, deltaLabel(d[DC.receipt_delta])));
            tr.appendChild(el("td", { class: "mono" }, d[DC.review_minutes] + " min"));
            tr.appendChild(el("td", { class: "mono" }, "[" + d[DC.shift_start] + ", " + (d[DC.shift_start] + d[DC.shift_duration]) + ")"));
            const metricTd = el("td", { class: "wrap-cell" });
            const metricStack = el("div", { class: "badge-stack" });
            for (const mi of d[DC.diverging_metric_idx]) metricStack.appendChild(el("span", { class: "badge info" }, METRIC_LABELS[SE.metric_names[mi]]));
            metricTd.appendChild(metricStack);
            tr.appendChild(metricTd);
            const polTd = el("td", { class: "wrap-cell" });
            const polStack = el("div", { class: "badge-stack" });
            SE.policies.forEach(function (pname, p) {
              const sat = d[DC.sla_by_policy][p];
              const text = pname + ": untriaged " + d[DC.untriaged_by_policy][p] + ", churn " + d[DC.churn_by_policy][p] + ", wait " + waitText(d[DC.wait_by_policy][p], d[DC.untriaged_by_policy][p]) +
                (fx.params.sla_max_wait === null ? "" : ", SLA " + slaText(sat));
              polStack.appendChild(el("span", { class: "badge " + (sat === false ? "danger" : (sat === true ? "ok" : "")) }, text));
            });
            polTd.appendChild(polStack);
            tr.appendChild(polTd);
            const bestTd = el("td", { class: "wrap-cell" });
            const bestStack = el("div", { class: "badge-stack" });
            const bestSets = [
              ["untriaged", d[DC.best_untriaged_policy_idx]],
              ["churn", d[DC.best_churn_policy_idx]],
              ["wait", d[DC.best_wait_policy_idx]]
            ];
            for (const bs of bestSets) {
              const names = bs[1].length === SE.policies.length ? "all tie" : (bs[1].length ? bs[1].map(function (pi) { return SE.policies[pi]; }).join(", ") : "none feasible");
              bestStack.appendChild(el("span", { class: "badge" }, "best " + bs[0] + ": " + names));
            }
            bestTd.appendChild(bestStack);
            tr.appendChild(bestTd);
            body.appendChild(tr);
          }
        }

        function renderAll() {
          const fx = currentFixture();
          renderKpis(fx);
          drawHeatmap(fx);
          renderGridTable(fx);
          drawFrontier(fx);
          renderFrontierTable(fx);
        }

        function rebuildGroups(fx) {
          const isDelta = function (v) { return v === state.delta; };
          const isRate = function (v) { return v === state.rate; };
          makeButtons(deltaHost, fx.params.receipt_deltas.map(function (v) { return { value: v, label: deltaLabel(v) }; }), isDelta, function (v) {
            state.delta = v;
            renderAll();
          });
          makeButtons(rateHost, fx.params.review_minutes.map(function (v) { return { value: v, label: v + " min/item" }; }), isRate, function (v) {
            state.rate = v;
            renderAll();
          });
          const sla = fx.params.sla_max_wait;
          slaToggle.textContent = sla === null ? "SLA highlight unavailable (no SLA set)" : "Highlight SLA failures (max wait \u2264 " + sla + " min)";
          slaToggle.disabled = sla === null;
          slaToggle.setAttribute("aria-pressed", state.sla && sla !== null ? "true" : "false");
        }

        function applyFixture(idx) {
          state.fx = Math.max(0, Math.min(Number.isFinite(idx) ? Math.trunc(idx) : 0, SE.fixtures.length - 1));
          fixtureSelect.value = String(state.fx);
          const fx = currentFixture();
          state.delta = nearestValue(fx.params.receipt_deltas, state.delta);
          state.rate = nearestValue(fx.params.review_minutes, state.rate);
          indexFixture(fx);
          rebuildGroups(fx);
          renderAll();
          renderCallouts(fx);
        }

        SE.fixtures.forEach(function (fx, idx) {
          fixtureSelect.appendChild(el("option", { value: String(idx) }, fx.title + " (" + fx.path + ", sha256 " + fx.sha256_short + ")"));
        });
        fixtureSelect.addEventListener("change", function () {
          applyFixture(Number(fixtureSelect.value) || 0);
        });
        makeButtons(policyHost, SE.policies.map(function (name, i) { return { value: i, label: name }; }), function (v) { return v === state.pol; }, function (v) {
          state.pol = v;
          renderAll();
        });
        slaToggle.addEventListener("click", function () {
          if (slaToggle.disabled) return;
          state.sla = !state.sla;
          slaToggle.setAttribute("aria-pressed", state.sla ? "true" : "false");
          renderAll();
        });

        // settlement-007 72h multi-day recovery envelope matrix
        function renderS007() {
          const s7 = SE.s007;
          const bp = s7.baseline_parity;
          const strip = document.getElementById("staffingS007Baseline");
          strip.textContent = "";
          const chips = [
            ["Day 1 / 2 / 3 review", bp.day1_review_minutes + " / " + bp.day2_review_minutes + " / " + bp.day3_review_minutes + " min", "info"],
            ["72h total", bp.total_review_minutes_72h + " min", "info"],
            ["Carryover out D1 / D2 / D3", bp.day1_carryover_out + " / " + bp.day2_carryover_out + " / " + bp.day3_carryover_out, "info"],
            ["Storm overlap", bp.storm_overlap_minutes + " min", bp.storm_overlap_minutes === 0 ? "ok" : "danger"],
            ["audit.py auto-cleared", String(bp.audit_py_auto_cleared_count), bp.audit_py_auto_cleared_count === 0 ? "ok" : "danger"],
            ["Max wait", bp.max_triage_wait_minutes === null ? INF : bp.max_triage_wait_minutes + " min", "info"],
            ["Parity verified", bp.policy_parity_verified.filter(Boolean).length + " / " + SE.policies.length + " policies", bp.all_policies_parity_verified ? "ok" : "danger"]
          ];
          for (const chip of chips) strip.appendChild(el("span", { class: "badge " + chip[2] }, chip[0] + ": " + chip[1]));

          const head = document.getElementById("staffingS007Head");
          head.textContent = "";
          const hr = el("tr");
          hr.appendChild(el("th", { scope: "col" }, "Review min / item"));
          for (const cap of s7.params.daily_capacities) hr.appendChild(el("th", { scope: "col" }, cap + " min/day (D1 / D2 / D3 carryover)"));
          hr.appendChild(el("th", { scope: "col" }, "Min zero-carryover capacity"));
          hr.appendChild(el("th", { scope: "col" }, "Max wait at that capacity"));
          head.appendChild(hr);

          const rowMap = new Map();
          for (const r of s7.rows) rowMap.set(r[S7C.review_minutes] + "|" + r[S7C.daily_capacity] + "|" + r[S7C.policy_idx], r);
          const body = document.getElementById("staffingS007Body");
          body.textContent = "";
          for (const rate of s7.params.review_minutes) {
            const fr = s7.frontiers.find(function (f) { return f[S7F.review_minutes] === rate && f[S7F.policy_idx] === state.s007Pol; });
            const minCap = fr ? fr[S7F.min_capacity_zero_carryover] : null;
            const tr = el("tr");
            tr.appendChild(el("th", { scope: "row", class: "mono" }, rate + " min"));
            for (const cap of s7.params.daily_capacities) {
              const r = rowMap.get(rate + "|" + cap + "|" + state.s007Pol);
              if (!r) continue;
              const d1 = r[S7C.day1_carryover];
              const d2 = r[S7C.day2_carryover];
              const d3 = r[S7C.day3_carryover];
              const u = r[S7C.untriaged_persistent];
              const clean = d1 === 0 && d2 === 0 && d3 === 0 && u === 0;
              const cls = "mono " + (clean ? "cell-ok" : (u > 0 ? "cell-danger" : "cell-warn")) + (cap === minCap ? " cell-base" : "");
              const text = d1 + " / " + d2 + " / " + d3 + (u > 0 ? " (carry " + u + ")" : "");
              const td = el("td", { class: cls, title: "Review " + rate + " min/item, " + cap + " min/day: carryover D1 " + d1 + ", D2 " + d2 + ", D3 " + d3 + ", untriaged at horizon " + u + ", max wait " + waitText(r[S7C.max_triage_wait], u) + (cap === minCap ? " (minimum zero-carryover capacity in the swept grid)" : "") }, text);
              tr.appendChild(td);
            }
            tr.appendChild(el("td", { class: "mono" }, minCap === null ? "none in grid" : minCap + " min/day"));
            tr.appendChild(el("td", { class: "mono" }, fr && fr[S7F.max_wait_at_min_capacity] !== null ? fr[S7F.max_wait_at_min_capacity] + " min" : "n/a"));
            body.appendChild(tr);
          }
        }
        makeButtons(s007PolicyHost, SE.policies.map(function (name, i) { return { value: i, label: name }; }), function (v) { return v === state.s007Pol; }, function (v) {
          state.s007Pol = v;
          renderS007();
        });

        applyFixture(Number(fixtureSelect.value) || 0);
        renderS007();
      })();"""

#!/usr/bin/env python3
"""Additive Explorer v6 multi-kind offline report & bundle inspector fragments.

Pure Python standard library (Python 3.9-3.13 compatible). Supplies read-only
browser verification JS (embedded inside ``BEGIN_AUDIT_ENGINE..END_AUDIT_ENGINE``),
Section 10 bundle/report inspector CSS, HTML markup, and DOM-only UI JS imported
by ``build_explorer.py`` to produce Offline Audit Explorer v6 at ``docs/index.html``.

Design boundaries (hard):
- Zero analytical solvers are ported to JavaScript (``AGENTS.md``). The browser
  performs strictly read-only strict-JSON, schema/fail-closed, hygiene/privacy,
  internal conservation, and cross-artifact SHA-256 lineage verification matching
  ``artifact_bundle_verify.verify_bundle(..., replay=False)``, and explicitly
  directs cryptographic ``--replay`` reproduction to the Python CLI.
- All host-path detection regular expressions are constructed from split/escaped
  character sequences so neither this Python module nor generated ``docs/index.html``
  embeds literal host-path substrings.
- Zero ``innerHTML`` / ``outerHTML`` / ``insertAdjacentHTML`` / ``document.write`` /
  external network APIs; strict ``default-src 'none'`` CSP preserved.
- Leaves all 83 frozen files (82 immutable files + ``strict_inputs.py``), the
  65/65 JSON inventory, ``queue_lifecycle.py``, ``review_triage.py``,
  ``staffing_envelope.py``, ``artifact_bundle_verify.py``, and
  ``repo_integrity_audit.py`` 100% byte-identical.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

REPORT_VERIFY_JS: str = r"""
// Read-only multi-kind report & bundle verifier (Explorer v6).
// Mirrors artifact_bundle_verify.verify_bundle(..., replay=False) across all 7
// analytical schemas without porting any analytical solver to JavaScript.
const REPORT_MAX_ARTIFACT_BYTES = 4194304;
const REPORT_MAX_ARTIFACTS = 32;
const REPORT_MAX_LATENCY_DELTAS = 64;
const REPORT_MAX_REVIEW_MINUTES_TRIAGE = 1440;
const REPORT_MAX_SHIFTS = 128;
const REPORT_MIN_REVIEW_MINUTES_ENVELOPE = 1;
const REPORT_MAX_REVIEW_MINUTES_ENVELOPE = 120;
const REPORT_MAX_GRID_CELLS = 512;
const REPORT_MAX_SCENARIO_CELLS = 4096;
const REPORT_MAX_ERRORS = 50;
const REPORT_MAX_ERROR_CHARS = 400;
const REPORT_MAX_ERROR_TEXT_BYTES = 24576;

const REPORT_SCHEMA_STRICT_AUDIT = "synthetic-aerial-strict-audit/1";
const REPORT_SCHEMA_QUEUE_LIFECYCLE = "synthetic-aerial-queue-lifecycle/1";
const REPORT_SCHEMA_REVIEW_DECISION = "synthetic-aerial-review-decision/1";
const REPORT_SCHEMA_REVIEW_TRIAGE = "synthetic-aerial-review-triage/1";
const REPORT_SCHEMA_LIFECYCLE_COMPARISON = "synthetic-aerial-lifecycle-comparison/1";
const REPORT_SCHEMA_STAFFING_ENVELOPE = "synthetic-aerial-staffing-envelope/1";
const REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT = "synthetic-aerial-local-inspector-receipt/1";

const REPORT_SUPPORTED_SCHEMAS = [
  REPORT_SCHEMA_STRICT_AUDIT,
  REPORT_SCHEMA_QUEUE_LIFECYCLE,
  REPORT_SCHEMA_REVIEW_DECISION,
  REPORT_SCHEMA_REVIEW_TRIAGE,
  REPORT_SCHEMA_LIFECYCLE_COMPARISON,
  REPORT_SCHEMA_STAFFING_ENVELOPE,
  REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT
];
const _R_SUPPORTED = new Set(REPORT_SUPPORTED_SCHEMAS);
const _R_GENS = new Set(["queue_lifecycle.py", "review_triage.py", "staffing_envelope.py"]);
const _R_FC9 = [
  ["synthetic", true], ["controls_robot", false], ["controls_flight", false],
  ["physical_operation_authorized", false], ["construction_authorized", false],
  ["site_approved", false], ["resolves_human_gate", false],
  ["human_review_still_required", true], ["software_auto_clears_unconfirmed_or_overdue", false]
];
const _R_RD_FC = [
  ["synthetic", true], ["human_review_still_required", true],
  ["physical_operation_authorized", false], ["resolves_human_gate", false]
];
const _R_RD_KEYS = new Set(
  "schema,job_id,scenario_id,queue_sha256,decision,as_of_minute,reviewer,evidence_recorded,status,in_review_queue,notice,synthetic,human_review_still_required,physical_operation_authorized,resolves_human_gate".split(",")
);
const _R_RD_DECISIONS = new Set(["acknowledged_in_simulation", "deferred"]);
const _R_RD_REVIEWER = "synthetic_simulation_only";
const _R_RD_NOTICE = "Synthetic simulation-only review-decision bookkeeping. It never resolves a human gate, never authorizes physical operation, and never converts an unconfirmed survey into a confirmed one; human review remains required.";
const _R_LI_FC = [
  ["synthetic", true], ["controls_flight", false], ["controls_robot", false],
  ["physical_operation_authorized", false], ["resolves_human_gate", false],
  ["human_review_still_required", true], ["software_auto_clears_unconfirmed_or_overdue", false]
];
const _R_LI_OPT_FALSE = ["construction_authorized", "site_approved"];
const _R_LI_KEYS = new Set(
  "schema,source_name,input_bytes,input_sha256,scenario,as_of_minute,compare_from_minute,steady_state_minute,max_queue_depth,total_queue_job_minutes,review_queue,review_queue_changes,dependency_issues,bg_gates_status,authorizes,synthetic,controls_flight,controls_robot,physical_operation_authorized,resolves_human_gate,human_review_still_required,software_auto_clears_unconfirmed_or_overdue,construction_authorized,site_approved".split(",")
);
const _R_PRIVACY_KEYS = new Set(
  "lat,lon,latitude,longitude,coordinates,gps,route,ticks,gpx_path,skipped_indices,gap_locations,timestamp,recorded_at".split(",")
);
const _R_SHA256 = /^[0-9a-f]{64}$/;
const _R_SHIFT_LBL = /^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/;
const _R_COUNTING = "inclusive_integer_minutes_0_through_horizon";
const _R_ST_NO_ASOF = new Set(["confirmed_on_time", "confirmed_late", "unconfirmed", "no_record"]);
const _R_ST_ASOF = new Set(["confirmed_on_time", "confirmed_late", "unconfirmed", "not_ready", "pending", "overdue"]);
const _R_DEP_REASONS = new Set(["missing_prerequisite_handoff", "handoff_before_prerequisite", "unconfirmed_prerequisite"]);
const _R_SCOPES = new Set(["all_recorded", "delayed_only"]);
const _R_POLICIES = ["audit_queue_order", "root_cause_first", "irreversible_first", "oldest_entry_first"];
const _R_POL_SET = new Set(_R_POLICIES);
const _R_OUTCOMES = new Set(["triaged_persistent", "triaged_transient_churn", "untriaged_persistent", "organically_cleared_without_triage", "never_queued"]);
const _R_CMP_DOC_KEYS = "irreversible_order_violation_job_count,job_count,max_scenario_peak_queue_depth,persistent_queued_job_count,scenario_count,steady_state_minute,total_cascade_only_queue_minutes,total_own_cause_queue_minutes,total_queue_job_minutes".split(",");
const _R_CMP_SC_KEYS = "irreversible_order_violation_job_count,job_count,peak_review_queue_depth,persistent_queued_job_count,scenario_steady_state_minute,total_cascade_only_queue_minutes,total_own_cause_queue_minutes,total_queue_job_minutes".split(",");
const _R_UNSAFE_JSON = new Set(["duplicate_key", "nonfinite_number", "int_digits", "max_depth", "max_entries", "max_nodes"]);

// Host-path detection RegExps built from split/escaped tokens (zero literal host paths).
const _R_UTOK = '[^\\s/\\\\"\'`,;:()\\[\\]{}<>?!]+';
const _R_HOST_PATS = [
  ["host work" + "space path", new RegExp("\\x2f+work" + "space(?![A-Za-z0-9_-])")],
  ["host " + "\x2fho" + "me path", new RegExp("\\x2f+ho" + "me\\x2f+" + _R_UTOK)],
  [
    "host Windows user path",
    new RegExp(
      "[A-Za-z]:(?:\\\\+|\\x2f+)[Uu][Ss][Ee]" + "[Rr][Ss](?:" +
      "\\\\+(?:" + _R_UTOK + "(?: +" + _R_UTOK + ")*(?=\\\\)|" + _R_UTOK + ")" +
      "|\\x2f+(?:" + _R_UTOK + "(?: +" + _R_UTOK + ")*(?=\\x2f)|" + _R_UTOK + ")" +
      "|(?![A-Za-z0-9_-]))"
    )
  ],
  ["host " + "\x2fUs" + "ers path", new RegExp("\\x2f+Us" + "ers\\x2f+" + _R_UTOK)]
];
const _R_HOST_GPATS = _R_HOST_PATS.map(function (p) { return new RegExp(p[1].source, "g"); });

function _rFindHostPathLeak(text) {
  if (typeof text !== "string") return null;
  for (const p of _R_HOST_PATS) if (p[1].test(text)) return p[0];
  return null;
}
function _rRedactHostPaths(text) {
  let out = _rSafeStr(text);
  for (const re of _R_HOST_GPATS) out = out.replace(re, "<host>");
  return out;
}
function _rSafeDisplayName(name) {
  if (typeof name !== "string" || !name || name.indexOf("\x00") !== -1) return "<invalid-path>";
  const parts = name.replace(/\\/g, "/").split("/").filter(Boolean);
  const cleaned = _rRedactHostPaths(parts.length ? parts[parts.length - 1] : "<file>");
  return _rFindHostPathLeak(cleaned) !== null ? "<redacted>" : cleaned;
}
function _rFindForbiddenPrivacyKeys(obj, maxHits) {
  const lim = maxHits === undefined ? 20 : maxHits;
  if (lim <= 0) return [];
  const hits = [];
  const stack = [["", obj, false]];
  while (stack.length > 0) {
    const [path, cur, isHit] = stack.pop();
    if (isHit) {
      hits.push(path);
      if (hits.length >= lim) return hits;
    }
    if (cur !== null && typeof cur === "object" && !Array.isArray(cur)) {
      const keys = Object.keys(cur).sort(function (a, b) { return a < b ? -1 : (a > b ? 1 : 0); });
      for (let i = keys.length - 1; i >= 0; i--) {
        const k = keys[i], v = cur[k];
        const hit = _R_PRIVACY_KEYS.has(k.toLowerCase());
        if (hit || (v !== null && typeof v === "object")) stack.push([path + "/" + _escapeJsonPointer(k), v, hit]);
      }
    } else if (Array.isArray(cur)) {
      for (let i = cur.length - 1; i >= 0; i--) {
        if (cur[i] !== null && typeof cur[i] === "object") stack.push([path + "/" + i, cur[i], false]);
      }
    }
  }
  return hits;
}
function _rCanonForScan(val) {
  const s = JSON.stringify(val, function (_k, v) { return typeof v === "bigint" ? v.toString() : v; });
  return typeof s === "string" ? s.replace(/[\u007f-\uffff]/g, function (ch) {
    return "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0");
  }) : String(s);
}
function _rSafeStr(v) {
  if (v === null || v === undefined) return String(v);
  if (typeof v === "object") {
    try { return _rCanonForScan(v); } catch (_e) { return "[object]"; }
  }
  return String(v);
}
function _rObj(v) { return typeof v === "object" && v !== null && !Array.isArray(v); }
function _rOwn(o, k) { return _hasOwn(o, k) ? o[k] : undefined; }
function _rOwnNull(o, k) { return _hasOwn(o, k) ? o[k] : null; }
function _rBig(v) { return typeof v === "bigint" ? v : BigInt(v); }
function _rPyEqInt(v, expBig) {
  if (typeof v === "bigint") return v === expBig;
  if (typeof v === "number") return Number.isFinite(v) && Number.isInteger(v) && BigInt(v) === expBig;
  if (typeof v === "boolean") return (v ? 1n : 0n) === expBig;
  return false;
}
function _rIsInt(v, p, fm) { return typeof v === "bigint" || (typeof v === "number" && Number.isSafeInteger(v) && !fm.has(p)); }
function _rIsNonneg(v, p, fm) { return typeof v === "bigint" ? v >= 0n : (typeof v === "number" && Number.isSafeInteger(v) && !fm.has(p) && v >= 0); }
function _rIsMin(v, p, fm) { return typeof v === "number" && Number.isSafeInteger(v) && !fm.has(p) && v >= 0 && v <= AUDIT_MAX_MINUTE; }
function _rIsFin(v) { return typeof v === "bigint" || (typeof v === "number" && Number.isFinite(v)); }
function _rIsSha(v) { return typeof v === "string" && _R_SHA256.test(v); }
function _rIsId(v) { return typeof v === "string" && AUDIT_ID_RE.test(v); }
function _rEqArr(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
function _rKeysEq(o, set) {
  const ks = Object.keys(o);
  if (ks.length !== set.size) return false;
  for (const k of ks) if (!set.has(k)) return false;
  return true;
}
function _rChkBools(o, pairs, lbl, pfx, errs) {
  for (const [k, exp] of pairs) {
    if (!_hasOwn(o, k) || o[k] !== exp) errs.push(lbl + ": " + pfx + k + " must be " + exp);
  }
}
function _rChkNonnegKeys(o, base, keys, lbl, pfx, errs, fm) {
  let ok = true;
  for (const k of keys) {
    if (!_rIsNonneg(o[k], base + "/" + k, fm)) {
      errs.push(lbl + ": " + pfx + k + " must be a non-negative integer");
      ok = false;
    }
  }
  return ok;
}
function _rValName(name, field) {
  if (typeof name !== "string" || !name || name.indexOf("\x00") !== -1) return field + " must be nonempty text without NUL";
  for (let i = 0; i < name.length; i++) { const c = name.charCodeAt(i); if (c < 32 || c === 127) return field + " has ASCII control char"; }
  if (name.charCodeAt(0) === 47 || /^[A-Za-z]:[/\\]/.test(name)) return field + " must be relative, not absolute host path";
  if (name.indexOf("\\") !== -1 || name.split("/").indexOf("..") !== -1) return field + " must be clean relative POSIX name";
  const leak = _rFindHostPathLeak(name);
  return leak !== null ? (field + " must not embed " + leak) : null;
}
function _rChkFC9(art, lbl, errs) {
  _rChkBools(art, _R_FC9, lbl, "fail-closed flag ", errs);
  if (!Array.isArray(art.authorizes) || art.authorizes.length !== 0) errs.push(lbl + ": authorizes must be []");
  if (art.bg_gates_status !== "BG-001..015 UNRESOLVED") errs.push(lbl + ": bg_gates_status must be 'BG-001..015 UNRESOLVED'");
}
function _rChkInput(art, field, lbl, errs, fm, reqSs) {
  const b = _rOwn(art, field);
  if (!_rObj(b)) { errs.push(lbl + ": " + field + " must be an object"); return null; }
  const base = "/" + _escapeJsonPointer(field);
  let ok = true;
  const ne = _rValName(_rOwn(b, "name"), field + ".name");
  if (ne) { errs.push(lbl + ": " + ne); ok = false; }
  if (!_rIsSha(b.sha256)) { errs.push(lbl + ": " + field + ".sha256 invalid"); ok = false; }
  if (!_rIsNonneg(b.bytes, base + "/bytes", fm)) { errs.push(lbl + ": " + field + ".bytes invalid"); ok = false; }
  if (reqSs && !_rIsMin(b.steady_state_minute, base + "/steady_state_minute", fm)) { errs.push(lbl + ": " + field + ".steady_state_minute invalid"); ok = false; }
  return ok ? { name: b.name, sha256: b.sha256, bytes: b.bytes } : null;
}
function _rChkGen(art, expScript, lbl, errs) {
  const g = _rOwn(art, "generator");
  if (!_rObj(g)) { errs.push(lbl + ": generator must be an object"); return null; }
  let ok = true;
  if (typeof g.name !== "string" || !_R_GENS.has(g.name) || g.name !== expScript) { errs.push(lbl + ": generator.name must be " + expScript); ok = false; }
  if (typeof g.version !== "string" || !g.version) { errs.push(lbl + ": generator.version invalid"); ok = false; }
  if (!_rIsSha(g.sha256)) { errs.push(lbl + ": generator.sha256 invalid"); ok = false; }
  return ok ? { name: g.name, sha256: g.sha256 } : null;
}
function _rChkIntList(val, path, field, lo, hi, lbl, errs, fm) {
  if (!Array.isArray(val) || !val.length) { errs.push(lbl + ": " + field + " must be non-empty int list"); return null; }
  const out = [], seen = new Set();
  for (let i = 0; i < val.length; i++) {
    const x = val[i];
    if (!_rIsInt(x, path + "/" + i, fm) || typeof x === "bigint" || x < lo || x > hi) { errs.push(lbl + ": " + field + "[" + i + "] out of range"); return null; }
    if (seen.has(x)) { errs.push(lbl + ": " + field + " duplicate " + x); return null; }
    if (out.length && x < out[out.length - 1]) { errs.push(lbl + ": " + field + " not sorted ascending"); return null; }
    seen.add(x);
    out.push(x);
  }
  return out;
}
function _rChkRqChanges(ch, rq, lbl, sErrs, cErrs) {
  if (!_rObj(ch)) { sErrs.push(lbl + ": review_queue_changes must be an object"); return; }
  if (!_rKeysEq(ch, new Set(["entered", "cleared", "still_queued"]))) { sErrs.push(lbl + ": review_queue_changes keys invalid"); return; }
  for (const k of ["entered", "cleared", "still_queued"]) {
    const l = ch[k];
    if (!Array.isArray(l) || l.some(function (x) { return !_rIsId(x); }) || new Set(l).size !== l.length) {
      sErrs.push(lbl + ": review_queue_changes." + k + " invalid");
      return;
    }
  }
  const ent = new Set(ch.entered), clr = new Set(ch.cleared), stl = new Set(ch.still_queued), cur = new Set(rq);
  let bad = false;
  ent.forEach(function (j) { if (stl.has(j) || clr.has(j)) bad = true; });
  stl.forEach(function (j) { if (clr.has(j)) bad = true; });
  if (bad) cErrs.push(lbl + ": review_queue_changes not disjoint");
  const u = new Set([...ent, ...stl]);
  if (u.size !== cur.size || rq.some(function (j) { return !u.has(j); })) cErrs.push(lbl + ": entered U still_queued != review_queue");
  if (!_rEqArr(rq.filter(function (j) { return ent.has(j); }), ch.entered) || !_rEqArr(rq.filter(function (j) { return stl.has(j); }), ch.still_queued)) {
    cErrs.push(lbl + ": review_queue_changes order mismatch");
  }
}
function _rChkDepIssues(issues, lbl, errs) {
  if (!Array.isArray(issues)) { errs.push(lbl + ": dependency_issues must be a list"); return null; }
  const req = new Set(["job_id", "prerequisite_id", "reason"]);
  for (let i = 0; i < issues.length; i++) {
    const it = issues[i];
    if (!_rObj(it) || !_rKeysEq(it, req) || !_rIsId(it.job_id) || !_rIsId(it.prerequisite_id) || typeof it.reason !== "string" || !_R_DEP_REASONS.has(it.reason)) {
      errs.push(lbl + ": dependency_issues[" + i + "] invalid");
      return null;
    }
  }
  return issues;
}

function _rValStrictAudit(art, lbl, fm) {
  const sErrs = [], cErrs = [];
  _rChkFC9(art, lbl, sErrs);
  if (art.data_kind !== "synthetic") sErrs.push(lbl + ": data_kind must be 'synthetic'");
  if (art.audit_module_ref !== "audit.py") sErrs.push(lbl + ": audit_module_ref must be 'audit.py'");
  const inp = _rChkInput(art, "input", lbl, sErrs, fm, false);
  const gen = _rChkGen(art, "queue_lifecycle.py", lbl, sErrs);
  const hasAsOf = _hasOwn(art, "as_of_minute"), hasCmp = _hasOwn(art, "compare_from_minute");
  let asOf = null, cmpFrom = null;
  if (hasAsOf) { if (_rIsMin(art.as_of_minute, "/as_of_minute", fm)) asOf = art.as_of_minute; else sErrs.push(lbl + ": as_of_minute invalid"); }
  if (hasCmp) {
    if (!hasAsOf) sErrs.push(lbl + ": compare_from_minute requires as_of_minute");
    if (_rIsMin(art.compare_from_minute, "/compare_from_minute", fm)) cmpFrom = art.compare_from_minute; else sErrs.push(lbl + ": compare_from_minute invalid");
  }
  if (asOf !== null && cmpFrom !== null && cmpFrom > asOf) cErrs.push(lbl + ": compare_from_minute > as_of_minute");
  const audits = art.audits;
  let totalJobs = 0, totalQueued = 0;
  if (!Array.isArray(audits) || !audits.length) {
    sErrs.push(lbl + ": audits must be a non-empty list");
  } else {
    const seenSc = new Set(), validSt = hasAsOf ? _R_ST_ASOF : _R_ST_NO_ASOF;
    for (let idx = 0; idx < audits.length; idx++) {
      const rep = audits[idx], rp = "/audits/" + idx;
      if (!_rObj(rep)) { sErrs.push(lbl + ": audits[" + idx + "] must be object"); continue; }
      const scId = rep.scenario;
      if (!_rIsId(scId)) { sErrs.push(lbl + ": audits[" + idx + "].scenario invalid"); continue; }
      if (seenSc.has(scId)) cErrs.push(lbl + ": duplicate scenario " + scId);
      seenSc.add(scId);
      const jc = rep.job_count, jobs = rep.jobs, sum = rep.summary;
      if (!_rIsInt(jc, rp + "/job_count", fm) || _rBig(jc) < 1n) sErrs.push(lbl + "/" + scId + ": job_count invalid");
      if (!Array.isArray(jobs) || !jobs.length) { sErrs.push(lbl + "/" + scId + ": jobs invalid"); continue; }
      totalJobs += jobs.length;
      if (_rIsInt(jc, rp + "/job_count", fm) && _rBig(jc) !== BigInt(jobs.length)) cErrs.push(lbl + "/" + scId + ": job_count != len(jobs)");
      if (!_rObj(sum)) { sErrs.push(lbl + "/" + scId + ": summary invalid"); continue; }
      const sumKeysOk = _rKeysEq(sum, validSt);
      if (!sumKeysOk || Object.keys(sum).some(function (k) { return !_rIsNonneg(sum[k], rp + "/summary/" + _escapeJsonPointer(k), fm); })) {
        sErrs.push(lbl + "/" + scId + ": summary keys or counts invalid");
      }
      const counts = Object.create(null), dueBy = Object.create(null), stBy = Object.create(null), seenJ = new Set();
      validSt.forEach(function (k) { counts[k] = 0; });
      for (let j = 0; j < jobs.length; j++) {
        const jr = jobs[j], jp = rp + "/jobs/" + j;
        if (!_rObj(jr)) { sErrs.push(lbl + "/" + scId + ": jobs[" + j + "] must be object"); continue; }
        const jid = jr.job_id, ready = jr.ready_minute, due = jr.due_minute, st = jr.status;
        const comp = _rOwnNull(jr, "completed_minute"), delay = _rOwnNull(jr, "delay_minutes"), ev = _rOwnNull(jr, "evidence_recorded");
        if (!_rIsId(jid) || !_rIsMin(ready, jp + "/ready_minute", fm) || !_rIsMin(due, jp + "/due_minute", fm) || typeof st !== "string" || !validSt.has(st)) {
          sErrs.push(lbl + "/" + scId + ": jobs[" + j + "] invalid core fields");
          continue;
        }
        if (seenJ.has(jid)) cErrs.push(lbl + "/" + scId + ": duplicate job_id " + jid);
        seenJ.add(jid);
        if (ready > due) cErrs.push(lbl + "/" + scId + "/" + jid + ": ready_minute > due_minute");
        let compOk = true;
        if (comp !== null && !_rIsMin(comp, jp + "/completed_minute", fm)) { sErrs.push(lbl + "/" + scId + "/" + jid + ": invalid completed_minute"); compOk = false; }
        else if (comp === null && delay !== null) cErrs.push(lbl + "/" + scId + "/" + jid + ": delay must be null when uncompleted");
        else if (comp !== null) {
          if (comp < ready) cErrs.push(lbl + "/" + scId + "/" + jid + ": completed_minute < ready_minute");
          if (!_rIsNonneg(delay, jp + "/delay_minutes", fm) || _rBig(delay) !== BigInt(Math.max(comp - due, 0))) cErrs.push(lbl + "/" + scId + "/" + jid + ": delay mismatch");
        }
        if (ev !== null && typeof ev !== "boolean") sErrs.push(lbl + "/" + scId + "/" + jid + ": evidence_recorded must be bool or null");
        else if (compOk) {
          if (st === "confirmed_on_time" && (comp === null || !_rIsNonneg(delay, jp + "/delay_minutes", fm) || _rBig(delay) !== 0n || ev !== true)) cErrs.push(lbl + "/" + scId + "/" + jid + ": confirmed_on_time mismatch");
          else if (st === "confirmed_late" && (comp === null || !_rIsNonneg(delay, jp + "/delay_minutes", fm) || _rBig(delay) <= 0n || ev !== true)) cErrs.push(lbl + "/" + scId + "/" + jid + ": confirmed_late mismatch");
          else if (st === "unconfirmed" && (comp === null || ev !== false)) cErrs.push(lbl + "/" + scId + "/" + jid + ": unconfirmed mismatch");
          else if (st !== "confirmed_on_time" && st !== "confirmed_late" && st !== "unconfirmed" && (comp !== null || delay !== null || ev !== null)) cErrs.push(lbl + "/" + scId + "/" + jid + ": " + st + " requires null completion/delay/evidence");
        }
        dueBy[jid] = due; stBy[jid] = st; counts[st] += 1;
      }
      if (sumKeysOk) {
        let match = true;
        validSt.forEach(function (k) { if (!_rPyEqInt(sum[k], BigInt(counts[k]))) match = false; });
        if (!match) cErrs.push(lbl + "/" + scId + ": summary counts mismatch");
      }
      let issClean = [];
      if (_hasOwn(rep, "dependency_issues")) {
        const pi = _rChkDepIssues(rep.dependency_issues, lbl + "/" + scId, sErrs);
        if (pi !== null) issClean = pi;
      }
      if (hasAsOf) {
        const rq = rep.review_queue;
        if (!Array.isArray(rq) || rq.some(function (x) { return !_rIsId(x); })) {
          sErrs.push(lbl + "/" + scId + ": review_queue invalid");
        } else {
          totalQueued += rq.length;
          const flagged = new Set(issClean.map(function (i) { return i.job_id; }));
          const expQ = Object.keys(stBy).filter(function (j) { return stBy[j] === "unconfirmed" || stBy[j] === "overdue" || flagged.has(j); })
            .sort(function (a, b) { return dueBy[a] !== dueBy[b] ? dueBy[a] - dueBy[b] : (a < b ? -1 : (a > b ? 1 : 0)); });
          if (!_rEqArr(rq, expQ)) cErrs.push(lbl + "/" + scId + ": review_queue mismatch");
          if (hasCmp) _rChkRqChanges(rep.review_queue_changes, rq, lbl + "/" + scId, sErrs, cErrs);
        }
      }
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: inp ? { kind: "single", sha256: inp.sha256, bytes: inp.bytes } : null, generator: gen, summary: { scenario_count: Array.isArray(audits) ? audits.length : 0, total_jobs: totalJobs, as_of_minute: asOf, compare_from_minute: cmpFrom, queued_jobs: hasAsOf ? totalQueued : null } };
}

function _rValQueueLifecycle(art, lbl, fm) {
  const sErrs = [], cErrs = [];
  _rChkFC9(art, lbl, sErrs);
  if (art.audit_module_ref !== "audit.py") sErrs.push(lbl + ": audit_module_ref must be 'audit.py'");
  if (art.counting_convention !== _R_COUNTING) sErrs.push(lbl + ": counting_convention mismatch");
  const inp = _rChkInput(art, "input", lbl, sErrs, fm, false);
  const gen = _rChkGen(art, "queue_lifecycle.py", lbl, sErrs);
  const hMin = art.horizon_minute, docSs = art.document_steady_state_minute, obsMin = art.observed_snapshot_minutes, trunc = art.horizon_truncates_events;
  const hOk = _rIsMin(hMin, "/horizon_minute", fm), ssOk = _rIsMin(docSs, "/document_steady_state_minute", fm), obsOk = _rIsNonneg(obsMin, "/observed_snapshot_minutes", fm);
  if (!hOk) sErrs.push(lbl + ": horizon_minute invalid");
  if (!ssOk) sErrs.push(lbl + ": document_steady_state_minute invalid");
  if (!obsOk) sErrs.push(lbl + ": observed_snapshot_minutes invalid");
  if (typeof trunc !== "boolean") sErrs.push(lbl + ": horizon_truncates_events must be boolean");
  if (hOk && obsOk && _rBig(obsMin) !== BigInt(hMin + 1)) cErrs.push(lbl + ": observed_snapshot_minutes != horizon + 1");
  if (hOk && ssOk && typeof trunc === "boolean" && trunc !== (hMin < docSs)) cErrs.push(lbl + ": horizon_truncates_events mismatch");

  const ds = art.document_summary;
  const dsKeys = "cascade_only_job_count,irreversible_order_violation_job_count,peak_review_queue_depth_max,persistent_queued_job_count_at_horizon,scenario_count,total_cascade_only_queue_minutes,total_jobs,total_own_cause_queue_minutes,total_queue_job_minutes,total_transitions".split(",");
  let dsOk = _rObj(ds);
  if (!dsOk) sErrs.push(lbl + ": document_summary must be object");
  else dsOk = _rChkNonnegKeys(ds, "/document_summary", dsKeys, lbl, "document_summary.", sErrs, fm);

  const scenarios = art.scenarios;
  const intSKeys = "cleared_before_or_at_horizon_count,critical_minute_count,ever_queued_job_count,job_count,observed_snapshot_minutes,peak_review_queue_depth,peak_review_queue_total_minutes,scenario_steady_state_minute,total_cascade_only_queue_minutes,total_own_cause_queue_minutes,total_queue_job_minutes,transition_count,unconfirmed_or_missing_jobs_auto_cleared".split(",");
  if (!Array.isArray(scenarios) || !scenarios.length) {
    sErrs.push(lbl + ": scenarios must be non-empty list");
  } else {
    let sumJ = 0n, sumTot = 0n, sumOwn = 0n, sumCas = 0n, maxPk = 0n, sumPers = 0n, sumCJ = 0n, sumIJ = 0n, sumTr = 0n, maxSs = 0n, scOk = true;
    const seen = new Set();
    for (let i = 0; i < scenarios.length; i++) {
      const sc = scenarios[i], sp = "/scenarios/" + i;
      if (!_rObj(sc)) { sErrs.push(lbl + ": scenarios[" + i + "] must be object"); scOk = false; continue; }
      const scId = sc.scenario;
      if (!_rIsId(scId)) { sErrs.push(lbl + ": scenarios[" + i + "].scenario invalid"); scOk = false; continue; }
      if (seen.has(scId)) cErrs.push(lbl + ": duplicate scenario " + scId);
      seen.add(scId);
      if (!_rIsMin(sc.horizon_minute, sp + "/horizon_minute", fm)) sErrs.push(lbl + "/" + scId + ": scenario horizon_minute invalid");
      else if (hOk && sc.horizon_minute !== hMin) cErrs.push(lbl + "/" + scId + ": scenario horizon_minute mismatch");
      const s = sc.summary, ca = sc.cascade_analysis, jls = sc.job_lifecycles, trs = sc.transitions;
      if (!_rObj(s) || !_rObj(ca) || !Array.isArray(jls) || !Array.isArray(trs)) { sErrs.push(lbl + "/" + scId + ": missing scenario blocks"); scOk = false; continue; }
      let badS = !_rChkNonnegKeys(s, sp + "/summary", intSKeys, lbl + "/" + scId, "summary.", sErrs, fm);
      if (!_hasOwn(s, "max_delay_minutes")) { sErrs.push(lbl + "/" + scId + ": missing required 'summary.max_delay_minutes'"); badS = true; }
      else if (s.max_delay_minutes !== null && !_rIsMin(s.max_delay_minutes, sp + "/summary/max_delay_minutes", fm)) { sErrs.push(lbl + "/" + scId + ": summary.max_delay_minutes invalid"); badS = true; }
      const pers = s.persistent_queued_jobs_at_horizon, casJ = ca.cascade_only_jobs, irrJ = ca.irreversible_order_violation_jobs, caMin = ca.total_cascade_only_queue_minutes;
      if (!Array.isArray(pers) || !Array.isArray(casJ) || !Array.isArray(irrJ) || !_rIsNonneg(caMin, sp + "/cascade_analysis/total_cascade_only_queue_minutes", fm)) {
        sErrs.push(lbl + "/" + scId + ": invalid cascade_analysis or persistent list");
        scOk = false;
        continue;
      }
      if (badS) { scOk = false; continue; }
      if (_rBig(s.unconfirmed_or_missing_jobs_auto_cleared) !== 0n) cErrs.push(lbl + "/" + scId + ": auto_cleared must be 0");
      if (hOk && _rBig(s.observed_snapshot_minutes) !== BigInt(hMin + 1)) cErrs.push(lbl + "/" + scId + ": observed_snapshot_minutes mismatch");
      if (_rBig(s.job_count) !== BigInt(jls.length)) cErrs.push(lbl + "/" + scId + ": job_count != len(job_lifecycles)");
      if (_rBig(s.transition_count) !== BigInt(trs.length)) cErrs.push(lbl + "/" + scId + ": transition_count != len(transitions)");
      let jOwn = 0n, jCas = 0n, jTot = 0n;
      for (let j = 0; j < jls.length; j++) {
        const jl = jls[j], jp = sp + "/job_lifecycles/" + j;
        if (!_rObj(jl)) { sErrs.push(lbl + "/" + scId + ": job_lifecycles[" + j + "] must be object"); scOk = false; continue; }
        if (!_rIsNonneg(jl.queued_minutes, jp + "/queued_minutes", fm) || !_rIsNonneg(jl.own_cause_queued_minutes, jp + "/own_cause_queued_minutes", fm) || !_rIsNonneg(jl.cascade_only_queued_minutes, jp + "/cascade_only_queued_minutes", fm)) {
          sErrs.push(lbl + "/" + scId + ": job_lifecycles[" + j + "] dwell minutes invalid");
          scOk = false;
          continue;
        }
        const bq = _rBig(jl.queued_minutes), bo = _rBig(jl.own_cause_queued_minutes), bc = _rBig(jl.cascade_only_queued_minutes);
        if (bq !== bo + bc) {
          const jLbl = typeof jl.job_id === "string" ? jl.job_id : _rSafeStr(jl.job_id);
          cErrs.push(lbl + "/" + scId + "/" + jLbl + ": queued != own + cascade");
        }
        jOwn += bo; jCas += bc; jTot += bq;
      }
      const sOwn = _rBig(s.total_own_cause_queue_minutes), sCas = _rBig(s.total_cascade_only_queue_minutes), sTot = _rBig(s.total_queue_job_minutes);
      if (sOwn !== jOwn) cErrs.push(lbl + "/" + scId + ": total_own_cause mismatch");
      if (sCas !== jCas) cErrs.push(lbl + "/" + scId + ": total_cascade_only mismatch");
      if (sTot !== jTot || sTot !== sOwn + sCas) cErrs.push(lbl + "/" + scId + ": total_queue_job_minutes mismatch");
      if (_rBig(caMin) !== sCas) cErrs.push(lbl + "/" + scId + ": cascade_analysis minutes mismatch");
      sumJ += _rBig(s.job_count); sumTot += sTot; sumOwn += sOwn; sumCas += sCas;
      if (_rBig(s.peak_review_queue_depth) > maxPk) maxPk = _rBig(s.peak_review_queue_depth);
      sumPers += BigInt(pers.length); sumCJ += BigInt(casJ.length); sumIJ += BigInt(irrJ.length); sumTr += _rBig(s.transition_count);
      if (_rBig(s.scenario_steady_state_minute) > maxSs) maxSs = _rBig(s.scenario_steady_state_minute);
    }
    if (scOk && dsOk) {
      const exp = { cascade_only_job_count: sumCJ, irreversible_order_violation_job_count: sumIJ, peak_review_queue_depth_max: maxPk, persistent_queued_job_count_at_horizon: sumPers, scenario_count: BigInt(scenarios.length), total_cascade_only_queue_minutes: sumCas, total_jobs: sumJ, total_own_cause_queue_minutes: sumOwn, total_queue_job_minutes: sumTot, total_transitions: sumTr };
      for (const k of dsKeys) if (_rBig(ds[k]) !== exp[k]) cErrs.push(lbl + ": document_summary." + k + " mismatch");
      if (ssOk && BigInt(docSs) !== maxSs) cErrs.push(lbl + ": document_steady_state_minute mismatch");
    }
  }

  let sweep = null;
  if (!_hasOwn(art, "receipt_latency_sweep")) sErrs.push(lbl + ": missing required 'receipt_latency_sweep'");
  else sweep = art.receipt_latency_sweep;
  if (sweep !== null) {
    if (!_rObj(sweep)) {
      sErrs.push(lbl + ": receipt_latency_sweep must be object or null");
    } else {
      if (typeof sweep.scope !== "string" || !_R_SCOPES.has(sweep.scope)) sErrs.push(lbl + ": receipt_latency_sweep.scope invalid");
      const deltas = _rChkIntList(sweep.deltas_minutes, "/receipt_latency_sweep/deltas_minutes", "receipt_latency_sweep.deltas_minutes", 0, AUDIT_MAX_MINUTE, lbl, sErrs, fm);
      if (deltas && deltas.length > REPORT_MAX_LATENCY_DELTAS) sErrs.push(lbl + ": deltas_minutes exceeds " + REPORT_MAX_LATENCY_DELTAS);
      const sh = sweep.sweep_horizon_minute, sobs = sweep.sweep_observed_snapshot_minutes;
      const shOk = _rIsMin(sh, "/receipt_latency_sweep/sweep_horizon_minute", fm);
      if (!shOk) sErrs.push(lbl + ": sweep_horizon_minute invalid");
      if (!_rIsNonneg(sobs, "/receipt_latency_sweep/sweep_observed_snapshot_minutes", fm)) sErrs.push(lbl + ": sweep_observed_snapshot_minutes invalid");
      else if (shOk && _rBig(sobs) !== BigInt(sh + 1)) cErrs.push(lbl + ": sweep_observed_snapshot_minutes != sweep_horizon + 1");
      const inv = sweep.invariants_verified;
      const rInv = ["completion_and_delay_invariant", "monotonic_queue_workload", "order_violation_irreversible", "unconfirmed_never_fabricated"];
      if (!_rObj(inv) || rInv.some(function (k) { return inv[k] !== true; })) sErrs.push(lbl + ": sweep invariants_verified failed");
      const bq = sweep.baseline_total_queue_job_minutes_at_sweep_horizon, bo = sweep.baseline_total_own_cause_queue_minutes_at_sweep_horizon, bc = sweep.baseline_total_cascade_only_queue_minutes_at_sweep_horizon;
      const baseOk = _rIsNonneg(bq, "/receipt_latency_sweep/baseline_total_queue_job_minutes_at_sweep_horizon", fm) &&
        _rIsNonneg(bo, "/receipt_latency_sweep/baseline_total_own_cause_queue_minutes_at_sweep_horizon", fm) &&
        _rIsNonneg(bc, "/receipt_latency_sweep/baseline_total_cascade_only_queue_minutes_at_sweep_horizon", fm);
      if (!baseOk) sErrs.push(lbl + ": sweep baseline totals invalid");
      else if (_rBig(bq) !== _rBig(bo) + _rBig(bc)) cErrs.push(lbl + ": sweep baseline total != own + cascade");
      const rows = sweep.rows;
      if (!Array.isArray(rows) || (deltas && rows.length !== deltas.length)) {
        sErrs.push(lbl + ": receipt_latency_sweep.rows length mismatch");
      } else if (deltas && baseOk) {
        const bBQ = _rBig(bq), bBO = _rBig(bo), bBC = _rBig(bc);
        let prevQ = null, prevPk = null;
        for (let r = 0; r < rows.length; r++) {
          const row = rows[r], rp = "/receipt_latency_sweep/rows/" + r;
          if (!_rObj(row)) { sErrs.push(lbl + ": sweep.rows[" + r + "] must be object"); break; }
          if (!_rIsInt(row.delta_minutes, rp + "/delta_minutes", fm)) sErrs.push(lbl + ": sweep.rows[" + r + "].delta_minutes invalid");
          else if (_rBig(row.delta_minutes) !== BigInt(deltas[r])) cErrs.push(lbl + ": sweep.rows[" + r + "].delta_minutes mismatch");
          const net = _rOwnNull(row, "net_queue_minutes_per_shifted_handoff_minute");
          if (net !== null && (!_rIsFin(net) || net < 0)) sErrs.push(lbl + ": sweep.rows[" + r + "] net ratio invalid");
          const tq = row.total_queue_job_minutes, to = row.total_own_cause_queue_minutes, tc = row.total_cascade_only_queue_minutes;
          const eq = row.extra_queue_job_minutes_vs_baseline, eo = row.extra_own_cause_queue_minutes_vs_baseline, ec = row.extra_cascade_only_queue_minutes_vs_baseline, pk = row.peak_review_queue_depth_max;
          if (!_rIsNonneg(tq, rp + "/total_queue_job_minutes", fm) || !_rIsNonneg(to, rp + "/total_own_cause_queue_minutes", fm) || !_rIsNonneg(tc, rp + "/total_cascade_only_queue_minutes", fm) || !_rIsNonneg(eq, rp + "/extra_queue_job_minutes_vs_baseline", fm) || !_rIsNonneg(pk, rp + "/peak_review_queue_depth_max", fm) || !_rIsInt(eo, rp + "/extra_own_cause_queue_minutes_vs_baseline", fm) || !_rIsInt(ec, rp + "/extra_cascade_only_queue_minutes_vs_baseline", fm)) {
            sErrs.push(lbl + ": sweep.rows[" + r + "] integer fields invalid");
            continue;
          }
          if (net !== null && _rIsFin(net) && net > eq) cErrs.push(lbl + ": sweep.rows[" + r + "] net ratio > extra queue minutes");
          const btq = _rBig(tq), bto = _rBig(to), btc = _rBig(tc), beq = _rBig(eq), beo = _rBig(eo), bec = _rBig(ec), bpk = _rBig(pk);
          if (btq !== bto + btc) cErrs.push(lbl + ": sweep.rows[" + r + "] total != own + cascade");
          if (beq !== btq - bBQ || beo !== bto - bBO || bec !== btc - bBC) cErrs.push(lbl + ": sweep.rows[" + r + "] extra vs baseline mismatch");
          if (prevQ !== null && btq < prevQ) cErrs.push(lbl + ": sweep.rows[" + r + "] non-monotonic queue minutes");
          if (prevPk !== null && bpk < prevPk) cErrs.push(lbl + ": sweep.rows[" + r + "] non-monotonic peak depth");
          prevQ = btq; prevPk = bpk;
        }
      }
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: inp ? { kind: "single", sha256: inp.sha256, bytes: inp.bytes } : null, generator: gen, summary: { horizon_minute: hOk ? hMin : null, document_steady_state_minute: ssOk ? docSs : null, scenario_count: Array.isArray(scenarios) ? scenarios.length : 0, has_latency_sweep: _rObj(sweep) } };
}

function _rValReviewDecision(art, lbl, fm) {
  const sErrs = [], cErrs = [];
  const unk = Object.keys(art).filter(function (k) { return !_R_RD_KEYS.has(k); }).sort();
  if (unk.length) sErrs.push(lbl + ": unknown fields in review-decision/1: " + unk.join(", "));
  const miss = [];
  _R_RD_KEYS.forEach(function (k) { if (!_hasOwn(art, k)) miss.push(k); });
  if (miss.length) sErrs.push(lbl + ": missing required fields in review-decision/1: " + miss.sort().join(", "));
  _rChkBools(art, _R_RD_FC, lbl, "fail-closed flag ", sErrs);
  if (typeof art.decision !== "string" || !_R_RD_DECISIONS.has(art.decision)) sErrs.push(lbl + ": decision invalid");
  if (art.reviewer !== _R_RD_REVIEWER) sErrs.push(lbl + ": reviewer invalid");
  if (art.notice !== _R_RD_NOTICE) sErrs.push(lbl + ": notice mismatch");
  if (!_rIsId(art.job_id)) sErrs.push(lbl + ": job_id invalid");
  if (!_rIsId(art.scenario_id)) sErrs.push(lbl + ": scenario_id invalid");
  if (!_rIsSha(art.queue_sha256)) sErrs.push(lbl + ": queue_sha256 invalid");
  if (!_rIsMin(art.as_of_minute, "/as_of_minute", fm)) sErrs.push(lbl + ": as_of_minute invalid");
  const ev = _rOwnNull(art, "evidence_recorded"), inRq = _rOwnNull(art, "in_review_queue"), st = art.status;
  if (ev !== null && typeof ev !== "boolean") sErrs.push(lbl + ": evidence_recorded invalid");
  if (typeof inRq !== "boolean") sErrs.push(lbl + ": in_review_queue invalid");
  if (typeof st !== "string" || !_R_ST_ASOF.has(st)) {
    sErrs.push(lbl + ": status invalid");
  } else {
    if ((st === "confirmed_on_time" || st === "confirmed_late") && ev !== true) cErrs.push(lbl + ": confirmed status requires evidence_recorded=true");
    else if (st === "unconfirmed") {
      if (ev !== false) cErrs.push(lbl + ": unconfirmed requires evidence_recorded=false");
      if (inRq !== true) cErrs.push(lbl + ": unconfirmed requires in_review_queue=true");
    } else if (st === "not_ready" || st === "pending" || st === "overdue") {
      if (ev !== null) cErrs.push(lbl + ": " + st + " requires evidence_recorded=null");
      if (st === "overdue" && inRq !== true) cErrs.push(lbl + ": overdue requires in_review_queue=true");
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: _rIsSha(art.queue_sha256) ? { kind: "single", sha256: art.queue_sha256, bytes: null } : null, generator: null, summary: { job_id: typeof art.job_id === "string" ? art.job_id : null, scenario_id: typeof art.scenario_id === "string" ? art.scenario_id : null, decision: typeof art.decision === "string" ? art.decision : null, status: typeof st === "string" ? st : null } };
}

function _rValShifts(shifts, lbl, sErrs, fm) {
  const sKeys = new Set(["duration_minutes", "end_minute", "label", "shift_index", "start_minute"]);
  const seen = new Set(), parsed = [];
  for (let i = 0; i < shifts.length; i++) {
    const sh = shifts[i], sp = "/parameters/shifts/" + i;
    if (!_rObj(sh) || typeof sh.label !== "string" || !_rIsMin(sh.start_minute, sp + "/start_minute", fm) || !_rIsMin(sh.end_minute, sp + "/end_minute", fm) || !_rIsInt(sh.duration_minutes, sp + "/duration_minutes", fm) || !_rIsInt(sh.shift_index, sp + "/shift_index", fm) || typeof sh.duration_minutes === "bigint" || typeof sh.shift_index === "bigint" || sh.shift_index !== i || sh.duration_minutes !== sh.end_minute - sh.start_minute) {
      sErrs.push(lbl + ": parameters.shifts[" + i + "] invalid");
      return { ok: false, maxEnd: 0 };
    }
    if (!_R_SHIFT_LBL.test(sh.label) || seen.has(sh.label) || !(0 <= sh.start_minute && sh.start_minute < sh.end_minute && sh.end_minute <= AUDIT_MAX_MINUTE)) {
      sErrs.push(lbl + ": invalid parameters.shifts entry " + i);
      return { ok: false, maxEnd: 0 };
    }
    seen.add(sh.label);
    parsed.push([sh.start_minute, sh.end_minute, sh.label, sh]);
  }
  const sorted = parsed.slice().sort(function (a, b) { return a[0] !== b[0] ? a[0] - b[0] : (a[1] !== b[1] ? a[1] - b[1] : (a[2] < b[2] ? -1 : (a[2] > b[2] ? 1 : 0))); });
  let maxEnd = 0;
  for (let i = 0; i < sorted.length; i++) {
    if (i > 0 && sorted[i][0] < sorted[i - 1][1]) { sErrs.push(lbl + ": overlapping shifts"); return { ok: false, maxEnd: 0 }; }
    if (sorted[i][1] > maxEnd) maxEnd = sorted[i][1];
    const orig = shifts[i];
    if (!_rKeysEq(orig, sKeys) || orig.start_minute !== sorted[i][0] || orig.end_minute !== sorted[i][1] || orig.label !== sorted[i][2]) {
      sErrs.push(lbl + ": parameters.shifts not canonically normalized");
      return { ok: false, maxEnd: 0 };
    }
  }
  return { ok: true, maxEnd: maxEnd };
}

function _rValReviewTriage(art, lbl, fm) {
  const sErrs = [], cErrs = [];
  _rChkFC9(art, lbl, sErrs);
  const inp = _rChkInput(art, "input", lbl, sErrs, fm, false);
  const gen = _rChkGen(art, "review_triage.py", lbl, sErrs);
  const inv = art.invariants;
  if (!_rObj(inv)) sErrs.push(lbl + ": invariants must be object");
  else _rChkBools(inv, [["all_triage_within_declared_shifts", true], ["conservation_jobs_exact", true], ["conservation_shift_minutes_exact", true], ["no_overlapping_triage_slots", true], ["software_auto_clears_unconfirmed_or_overdue", false], ["zero_future_peeking_causal_policy", true]], lbl, "invariants.", cErrs);

  const par = art.parameters;
  let rate = null, hMin = null, ssMin = null, policy = null;
  if (!_rObj(par)) {
    sErrs.push(lbl + ": parameters must be object");
  } else {
    if (typeof par.policy !== "string" || !_R_POL_SET.has(par.policy)) sErrs.push(lbl + ": parameters.policy invalid");
    else policy = par.policy;
    if (!_rIsInt(par.review_minutes_per_item, "/parameters/review_minutes_per_item", fm) || typeof par.review_minutes_per_item === "bigint" || par.review_minutes_per_item < 1 || par.review_minutes_per_item > REPORT_MAX_REVIEW_MINUTES_TRIAGE) sErrs.push(lbl + ": review_minutes_per_item out of range");
    else rate = par.review_minutes_per_item;
    if (!_rIsMin(par.horizon_minute, "/parameters/horizon_minute", fm)) sErrs.push(lbl + ": parameters.horizon_minute invalid");
    else hMin = par.horizon_minute;
    if (!_rIsMin(par.steady_state_minute, "/parameters/steady_state_minute", fm)) sErrs.push(lbl + ": parameters.steady_state_minute invalid");
    else ssMin = par.steady_state_minute;
    if (typeof par.horizon_truncates_events !== "boolean") sErrs.push(lbl + ": horizon_truncates_events must be boolean");
    else if (hMin !== null && ssMin !== null && par.horizon_truncates_events !== (hMin < ssMin)) cErrs.push(lbl + ": horizon_truncates_events mismatch");
    if (!Array.isArray(par.shifts) || par.shifts.length > REPORT_MAX_SHIFTS) sErrs.push(lbl + ": parameters.shifts invalid");
    else {
      const shRes = _rValShifts(par.shifts, lbl, sErrs, fm);
      if (shRes.ok && hMin !== null && shRes.maxEnd > hMin) sErrs.push(lbl + ": shift end_minute exceeds horizon_minute");
    }
  }

  const sum = art.summary, srs = art.shift_reports, jos = art.job_outcomes, tsch = art.triage_schedule;
  const sKeys = "audit_auto_cleared_count,ever_queued_job_count,idle_shift_minutes,irreversible_triaged_count,irreversible_untriaged_count,never_queued_job_count,organically_cleared_without_triage_count,peak_active_untriaged_depth,persistent_at_horizon_count,total_jobs,total_shift_capacity_minutes,total_triage_minutes,total_triaged_items,triaged_persistent_count,triaged_transient_churn_count,untriaged_persistent_count".split(",");
  let sumOk = _rObj(sum);
  if (!sumOk) {
    sErrs.push(lbl + ": summary must be object");
  } else {
    sumOk = _rChkNonnegKeys(sum, "/summary", sKeys, lbl, "summary.", sErrs, fm);
    const mw = _rOwnNull(sum, "max_wait_minutes"), meanW = _rOwnNull(sum, "mean_wait_minutes"), util = _rOwnNull(sum, "shift_utilization_pct");
    if (mw !== null && !_rIsMin(mw, "/summary/max_wait_minutes", fm)) { sErrs.push(lbl + ": summary.max_wait_minutes invalid"); sumOk = false; }
    if (meanW !== null && (!_rIsFin(meanW) || meanW < 0 || meanW > AUDIT_MAX_MINUTE)) { sErrs.push(lbl + ": summary.mean_wait_minutes invalid"); sumOk = false; }
    if (!_rIsFin(util) || util < 0 || util > 100) { sErrs.push(lbl + ": summary.shift_utilization_pct invalid"); sumOk = false; }
  }
  if (!Array.isArray(srs)) sErrs.push(lbl + ": shift_reports must be list");
  if (!Array.isArray(jos)) sErrs.push(lbl + ": job_outcomes must be list");
  if (!Array.isArray(tsch)) sErrs.push(lbl + ": triage_schedule must be list");

  if (sumOk) {
    if (_rBig(sum.audit_auto_cleared_count) !== 0n) cErrs.push(lbl + ": audit_auto_cleared_count must be 0");
    const tp = _rBig(sum.triaged_persistent_count), tt = _rBig(sum.triaged_transient_churn_count), up = _rBig(sum.untriaged_persistent_count), oc = _rBig(sum.organically_cleared_without_triage_count);
    const eq = _rBig(sum.ever_queued_job_count), nq = _rBig(sum.never_queued_job_count), tj = _rBig(sum.total_jobs);
    const tti = _rBig(sum.total_triaged_items), ttm = _rBig(sum.total_triage_minutes), ism = _rBig(sum.idle_shift_minutes), tscm = _rBig(sum.total_shift_capacity_minutes);
    if (tp + tt + up + oc !== eq) cErrs.push(lbl + ": 4-way ever-queued conservation failed");
    if (eq + nq !== tj) cErrs.push(lbl + ": total job conservation failed");
    if (_rBig(sum.persistent_at_horizon_count) !== tp + up) cErrs.push(lbl + ": persistent_at_horizon_count mismatch");
    if (tti !== tp + tt) cErrs.push(lbl + ": total_triaged_items mismatch");
    if (Array.isArray(tsch) && BigInt(tsch.length) !== tti) cErrs.push(lbl + ": len(triage_schedule) != total_triaged_items");
    if (rate !== null && ttm !== tti * BigInt(rate)) cErrs.push(lbl + ": total_triage_minutes != items * rate");
    if (ttm + ism !== tscm) cErrs.push(lbl + ": shift minute conservation failed");
    if (Array.isArray(jos)) {
      if (BigInt(jos.length) !== tj) cErrs.push(lbl + ": len(job_outcomes) != total_jobs");
      const ocCnt = { triaged_persistent: 0n, triaged_transient_churn: 0n, untriaged_persistent: 0n, organically_cleared_without_triage: 0n, never_queued: 0n };
      let badO = false;
      for (let j = 0; j < jos.length; j++) {
        if (!_rObj(jos[j]) || typeof jos[j].outcome !== "string" || !_R_OUTCOMES.has(jos[j].outcome)) { sErrs.push(lbl + ": job_outcomes[" + j + "] invalid"); badO = true; break; }
        ocCnt[jos[j].outcome] += 1n;
      }
      if (!badO && (ocCnt.triaged_persistent !== tp || ocCnt.triaged_transient_churn !== tt || ocCnt.untriaged_persistent !== up || ocCnt.organically_cleared_without_triage !== oc || ocCnt.never_queued !== nq)) {
        cErrs.push(lbl + ": job_outcomes partition mismatch");
      }
    }
    if (Array.isArray(srs)) {
      if (_rObj(par) && Array.isArray(par.shifts) && srs.length !== par.shifts.length) cErrs.push(lbl + ": len(shift_reports) != len(shifts)");
      let dS = 0n, tS = 0n, iS = 0n, srOk = true;
      for (let sIdx = 0; sIdx < srs.length; sIdx++) {
        const sr = srs[sIdx], sp = "/shift_reports/" + sIdx;
        if (!_rObj(sr) || !_rIsNonneg(sr.duration_minutes, sp + "/duration_minutes", fm) || !_rIsNonneg(sr.triage_minutes, sp + "/triage_minutes", fm) || !_rIsNonneg(sr.idle_minutes, sp + "/idle_minutes", fm) || !_rIsNonneg(sr.triaged_count, sp + "/triaged_count", fm) || !Array.isArray(sr.triaged_items) || !_rIsFin(sr.utilization_pct) || sr.utilization_pct < 0 || sr.utilization_pct > 100) {
          sErrs.push(lbl + ": shift_reports[" + sIdx + "] invalid"); srOk = false; break;
        }
        const bsd = _rBig(sr.duration_minutes), bst = _rBig(sr.triage_minutes), bsi = _rBig(sr.idle_minutes), btc = _rBig(sr.triaged_count);
        if (bst + bsi !== bsd) cErrs.push(lbl + ": shift_reports[" + sIdx + "] triage + idle != duration");
        if (btc !== BigInt(sr.triaged_items.length)) cErrs.push(lbl + ": shift_reports[" + sIdx + "] triaged_count mismatch");
        if (rate !== null && bst !== btc * BigInt(rate)) cErrs.push(lbl + ": shift_reports[" + sIdx + "] triage_minutes != count * rate");
        dS += bsd; tS += bst; iS += bsi;
      }
      if (srOk) {
        if (dS !== tscm) cErrs.push(lbl + ": shift_reports duration sum mismatch");
        if (tS !== ttm) cErrs.push(lbl + ": shift_reports triage sum mismatch");
        if (iS !== ism) cErrs.push(lbl + ": shift_reports idle sum mismatch");
      }
    }
  }

  let pc = null;
  if (!_hasOwn(art, "policy_comparison")) sErrs.push(lbl + ": missing required 'policy_comparison'");
  else pc = art.policy_comparison;
  if (pc !== null) {
    if (!_rObj(pc) || !_rKeysEq(pc, _R_POL_SET)) sErrs.push(lbl + ": policy_comparison must be null or keyed by all 4 policies");
    else if (sumOk && policy !== null) {
      const pp = pc[policy];
      if (!_rObj(pp)) sErrs.push(lbl + ": policy_comparison[" + policy + "] must be object");
      else {
        for (const k of ["triaged_persistent_count", "triaged_transient_churn_count", "untriaged_persistent_count", "organically_cleared_without_triage_count", "total_triage_minutes"]) {
          if (!_rIsNonneg(pp[k], "/policy_comparison/" + policy + "/" + k, fm)) sErrs.push(lbl + ": policy_comparison[" + policy + "]." + k + " invalid");
          else if (_rBig(pp[k]) !== _rBig(sum[k])) cErrs.push(lbl + ": policy_comparison[" + policy + "]." + k + " != summary." + k);
        }
      }
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: inp ? { kind: "single", sha256: inp.sha256, bytes: inp.bytes } : null, generator: gen, summary: { policy: policy, review_minutes_per_item: rate, horizon_minute: hMin, shift_count: _rObj(par) && Array.isArray(par.shifts) ? par.shifts.length : 0 } };
}

function _rValLifecycleComparison(art, lbl, fm) {
  const sErrs = [], cErrs = [];
  _rChkFC9(art, lbl, sErrs);
  const bInp = _rChkInput(art, "baseline", lbl, sErrs, fm, true);
  const cInp = _rChkInput(art, "candidate", lbl, sErrs, fm, true);
  const gen = _rChkGen(art, "review_triage.py", lbl, sErrs);
  const ch = art.common_horizon_minute, obs = art.observed_snapshot_minutes, cjc = art.changed_job_count;
  const chOk = _rIsMin(ch, "/common_horizon_minute", fm), obsOk = _rIsNonneg(obs, "/observed_snapshot_minutes", fm), cjcOk = _rIsNonneg(cjc, "/changed_job_count", fm);
  if (!chOk) sErrs.push(lbl + ": common_horizon_minute invalid");
  if (!obsOk) sErrs.push(lbl + ": observed_snapshot_minutes invalid");
  else if (chOk && _rBig(obs) !== BigInt(ch + 1)) cErrs.push(lbl + ": observed_snapshot_minutes != common_horizon + 1");
  if (!cjcOk) sErrs.push(lbl + ": changed_job_count invalid");
  if (!_rObj(art.invariants)) sErrs.push(lbl + ": invariants must be object");
  else _rChkBools(art.invariants, [["common_horizon_enforced", true], ["software_auto_clears_unconfirmed_or_overdue", false], ["zero_fabricated_receipts", true]], lbl, "invariants.", cErrs);

  const dd = art.document_deltas;
  if (!_rObj(dd)) sErrs.push(lbl + ": document_deltas must be object");
  else {
    const bt = dd.baseline_totals, ct = dd.candidate_totals, dl = dd.deltas;
    if (!_rObj(bt) || !_rObj(ct) || !_rObj(dl)) sErrs.push(lbl + ": document_deltas sub-objects missing");
    else {
      for (const k of _R_CMP_DOC_KEYS) {
        if (!_rIsNonneg(bt[k], "/document_deltas/baseline_totals/" + k, fm) || !_rIsNonneg(ct[k], "/document_deltas/candidate_totals/" + k, fm) || !_rIsInt(dl[k], "/document_deltas/deltas/" + k, fm)) sErrs.push(lbl + ": document_deltas." + k + " invalid");
        else if (_rBig(dl[k]) !== _rBig(ct[k]) - _rBig(bt[k])) cErrs.push(lbl + ": document_deltas.deltas." + k + " mismatch");
      }
      if (!_rObj(bt.dwell_by_reason) || !_rObj(ct.dwell_by_reason) || !_rObj(dl.dwell_by_reason)) sErrs.push(lbl + ": dwell_by_reason missing");
      else {
        for (const r of AUDIT_DWELL_REASONS) {
          if (!_rIsNonneg(bt.dwell_by_reason[r], "/document_deltas/baseline_totals/dwell_by_reason/" + r, fm) || !_rIsNonneg(ct.dwell_by_reason[r], "/document_deltas/candidate_totals/dwell_by_reason/" + r, fm) || !_rIsInt(dl.dwell_by_reason[r], "/document_deltas/deltas/dwell_by_reason/" + r, fm)) sErrs.push(lbl + ": dwell_by_reason." + r + " invalid");
          else if (_rBig(dl.dwell_by_reason[r]) !== _rBig(ct.dwell_by_reason[r]) - _rBig(bt.dwell_by_reason[r])) cErrs.push(lbl + ": dwell_by_reason." + r + " delta mismatch");
        }
      }
      if (bInp && _rIsInt(bt.steady_state_minute, "/document_deltas/baseline_totals/steady_state_minute", fm) && _rBig(bt.steady_state_minute) !== BigInt(art.baseline.steady_state_minute)) cErrs.push(lbl + ": baseline steady_state_minute mismatch");
      if (cInp && _rIsInt(ct.steady_state_minute, "/document_deltas/candidate_totals/steady_state_minute", fm) && _rBig(ct.steady_state_minute) !== BigInt(art.candidate.steady_state_minute)) cErrs.push(lbl + ": candidate steady_state_minute mismatch");
    }
  }
  const scs = art.scenario_comparisons;
  if (!Array.isArray(scs)) sErrs.push(lbl + ": scenario_comparisons must be list");
  else {
    let chg = 0n;
    for (let i = 0; i < scs.length; i++) {
      const sc = scs[i], sp = "/scenario_comparisons/" + i;
      if (!_rObj(sc)) { sErrs.push(lbl + ": scenario_comparisons[" + i + "] must be object"); continue; }
      const sb = _rOwnNull(sc, "baseline"), scc = _rOwnNull(sc, "candidate"), sd = sc.deltas, jcs = sc.job_comparisons;
      if (!_rObj(sd) || !Array.isArray(jcs)) { sErrs.push(lbl + ": scenario_comparisons[" + i + "] missing deltas/job_comparisons"); continue; }
      for (const k of _R_CMP_SC_KEYS) {
        const bv = sb === null ? 0 : (_rObj(sb) ? sb[k] : undefined);
        const cv = scc === null ? 0 : (_rObj(scc) ? scc[k] : undefined);
        const bOk = sb === null || (_rObj(sb) && _rIsNonneg(bv, sp + "/baseline/" + k, fm));
        const cOk = scc === null || (_rObj(scc) && _rIsNonneg(cv, sp + "/candidate/" + k, fm));
        const dOk = _rIsInt(sd[k], sp + "/deltas/" + k, fm);
        if (!(bOk && cOk && dOk)) sErrs.push(lbl + ": scenario_comparisons[" + i + "]." + k + " invalid");
        else if (_rBig(sd[k]) !== _rBig(cv) - _rBig(bv)) cErrs.push(lbl + ": scenario_comparisons[" + i + "].deltas." + k + " mismatch");
      }
      for (const jc of jcs) if (_rObj(jc) && jc.changed === true) chg += 1n;
    }
    if (cjcOk && chg !== _rBig(cjc)) cErrs.push(lbl + ": changed_job_count mismatch");
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: (bInp && cInp) ? { kind: "compare", baselineSha: bInp.sha256, baselineBytes: bInp.bytes, candidateSha: cInp.sha256, candidateBytes: cInp.bytes } : null, generator: gen, summary: { common_horizon_minute: chOk ? ch : null, changed_job_count: cjcOk ? cjc : null, scenario_count: Array.isArray(scs) ? scs.length : 0 } };
}

function _rChkEnvCell(c, cp, slaMax, lbl, sErrs, cErrs, fm) {
  if (!_rObj(c)) { sErrs.push(lbl + ": cell must be object"); return; }
  const iks = "audit_py_auto_cleared_count,ever_queued_job_count,never_queued_job_count,organically_cleared_without_triage_count,receipt_delta,review_minutes_per_item,shift_duration,shift_end,shift_start,total_jobs,total_triage_minutes,triaged_persistent_count,triaged_transient_churn_count,untriaged_persistent_count".split(",");
  for (const k of iks) if (!_rIsNonneg(c[k], cp + "/" + k, fm)) { sErrs.push(lbl + ": cell." + k + " invalid"); return; }
  if (typeof c.policy !== "string" || !_R_POL_SET.has(c.policy)) sErrs.push(lbl + ": cell.policy invalid");
  if (c.conservation_jobs_exact !== true) cErrs.push(lbl + ": cell.conservation_jobs_exact must be true");
  if (_rBig(c.audit_py_auto_cleared_count) !== 0n) cErrs.push(lbl + ": cell.audit_py_auto_cleared_count must be 0");
  const st = _rBig(c.shift_start), du = _rBig(c.shift_duration), en = _rBig(c.shift_end), tm = _rBig(c.total_triage_minutes);
  if (en !== st + du) cErrs.push(lbl + ": cell.shift_end != start + duration");
  if (tm > du) cErrs.push(lbl + ": cell.total_triage_minutes > duration");
  const tp = _rBig(c.triaged_persistent_count), tt = _rBig(c.triaged_transient_churn_count), up = _rBig(c.untriaged_persistent_count), oc = _rBig(c.organically_cleared_without_triage_count), eq = _rBig(c.ever_queued_job_count), nq = _rBig(c.never_queued_job_count), tj = _rBig(c.total_jobs);
  if (tm !== (tp + tt) * _rBig(c.review_minutes_per_item)) cErrs.push(lbl + ": cell.total_triage_minutes mismatch");
  if (tp + tt + up + oc !== eq || eq + nq !== tj) cErrs.push(lbl + ": cell 4-way conservation failed");
  if (!_rIsFin(c.shift_utilization_ratio) || c.shift_utilization_ratio < 0 || c.shift_utilization_ratio > 1) sErrs.push(lbl + ": cell.shift_utilization_ratio invalid");
  const mw = _rOwnNull(c, "max_triage_wait_minutes");
  if (mw !== null && !_rIsNonneg(mw, cp + "/max_triage_wait_minutes", fm)) { sErrs.push(lbl + ": cell.max_triage_wait_minutes invalid"); return; }
  if ((up > 0n) !== (mw === null)) cErrs.push(lbl + ": cell.max_triage_wait_minutes null mismatch");
  else if (up === 0n && tp + tt === 0n && _rBig(mw) !== 0n) cErrs.push(lbl + ": cell.max_triage_wait_minutes must be 0");
  const slaSat = _rOwnNull(c, "sla_satisfied");
  if (slaMax === null) { if (slaSat !== null) cErrs.push(lbl + ": cell.sla_satisfied must be null"); }
  else if (typeof slaSat !== "boolean") sErrs.push(lbl + ": cell.sla_satisfied must be boolean");
  else {
    const exp = staffingSlaSatisfied(up === 0n ? 0 : 1, (mw === null || typeof mw === "bigint") ? null : mw, slaMax) === true;
    if (slaSat !== exp) cErrs.push(lbl + ": cell.sla_satisfied mismatch");
  }
}

function _rValStaffingEnvelope(art, lbl, fm) {
  const sErrs = [], cErrs = [];
  _rChkFC9(art, lbl, sErrs);
  const inp = _rChkInput(art, "input", lbl, sErrs, fm, false);
  const gen = _rChkGen(art, "staffing_envelope.py", lbl, sErrs);
  if (!_rObj(art.invariants)) sErrs.push(lbl + ": invariants must be object");
  else _rChkBools(art.invariants, [["all_cells_four_way_job_conservation_exact", true], ["all_cells_zero_audit_py_auto_clear", true], ["audit_py_single_interval_contiguity_verified", true], ["common_horizon_enforced", true], ["receipt_shifting_never_clamps_above_max_minute", true], ["software_auto_clears_unconfirmed_or_overdue", false], ["zero_fabricated_receipts", true]], lbl, "invariants.", cErrs);

  const par = art.parameters;
  let parOk = true, gridProd = 0, slaMax = null;
  if (!_rObj(par)) { sErrs.push(lbl + ": parameters must be object"); parOk = false; }
  else {
    const starts = _rChkIntList(par.shift_starts, "/parameters/shift_starts", "parameters.shift_starts", 0, AUDIT_MAX_MINUTE, lbl, sErrs, fm);
    const durs = _rChkIntList(par.shift_durations, "/parameters/shift_durations", "parameters.shift_durations", 1, AUDIT_MAX_MINUTE, lbl, sErrs, fm);
    const rates = _rChkIntList(par.review_minutes, "/parameters/review_minutes", "parameters.review_minutes", REPORT_MIN_REVIEW_MINUTES_ENVELOPE, REPORT_MAX_REVIEW_MINUTES_ENVELOPE, lbl, sErrs, fm);
    const deltas = _rChkIntList(par.receipt_deltas, "/parameters/receipt_deltas", "parameters.receipt_deltas", 0, AUDIT_MAX_MINUTE, lbl, sErrs, fm);
    const pols = par.policies;
    const polOk = Array.isArray(pols) && pols.length > 0 && pols.every(function (p) { return typeof p === "string" && _R_POL_SET.has(p); }) && new Set(pols).size === pols.length && _rEqArr(pols, _R_POLICIES.filter(function (p) { return pols.indexOf(p) !== -1; }));
    if (!polOk) { sErrs.push(lbl + ": parameters.policies invalid"); parOk = false; }
    if (typeof par.receipt_scope !== "string" || !_R_SCOPES.has(par.receipt_scope)) { sErrs.push(lbl + ": parameters.receipt_scope invalid"); parOk = false; }
    if (!_hasOwn(par, "sla_max_wait")) { sErrs.push(lbl + ": missing required 'parameters.sla_max_wait'"); parOk = false; }
    else if (par.sla_max_wait !== null && !_rIsMin(par.sla_max_wait, "/parameters/sla_max_wait", fm)) { sErrs.push(lbl + ": parameters.sla_max_wait invalid"); parOk = false; }
    else slaMax = par.sla_max_wait;
    const hmOk = _rIsMin(par.horizon_minute, "/parameters/horizon_minute", fm), mssOk = _rIsMin(par.max_steady_state_minute, "/parameters/max_steady_state_minute", fm);
    if (!hmOk || !mssOk || typeof par.horizon_truncates_events !== "boolean") { sErrs.push(lbl + ": horizon/steady_state invalid"); parOk = false; }
    else if (par.horizon_truncates_events !== (par.horizon_minute < par.max_steady_state_minute)) cErrs.push(lbl + ": horizon_truncates_events mismatch");
    if (!_rIsInt(par.max_grid_cells, "/parameters/max_grid_cells", fm) || typeof par.max_grid_cells === "bigint" || par.max_grid_cells !== REPORT_MAX_GRID_CELLS) { sErrs.push(lbl + ": max_grid_cells must be " + REPORT_MAX_GRID_CELLS); parOk = false; }
    if (!_rIsInt(par.max_scenario_cells, "/parameters/max_scenario_cells", fm) || typeof par.max_scenario_cells === "bigint" || par.max_scenario_cells !== REPORT_MAX_SCENARIO_CELLS) { sErrs.push(lbl + ": max_scenario_cells must be " + REPORT_MAX_SCENARIO_CELLS); parOk = false; }
    if (!starts || !durs || !rates || !deltas) parOk = false;
    else if (parOk) {
      const maxEnd = starts[starts.length - 1] + durs[durs.length - 1];
      if (maxEnd > AUDIT_MAX_MINUTE || (hmOk && maxEnd > par.horizon_minute)) { sErrs.push(lbl + ": max shift end out of bounds"); parOk = false; }
      gridProd = deltas.length * rates.length * starts.length * durs.length * pols.length;
      if (gridProd > REPORT_MAX_GRID_CELLS) { sErrs.push(lbl + ": grid_cell_count exceeds " + REPORT_MAX_GRID_CELLS); parOk = false; }
      if (!_rIsNonneg(par.grid_cell_count, "/parameters/grid_cell_count", fm)) { sErrs.push(lbl + ": parameters.grid_cell_count invalid"); parOk = false; }
      else if (_rBig(par.grid_cell_count) !== BigInt(gridProd)) cErrs.push(lbl + ": parameters.grid_cell_count mismatch");
    }
  }
  const sum = art.summary, doc = art.document, scs = art.scenarios;
  const sKeys = "audit_py_auto_cleared_total,document_graham_anomaly_count,document_policy_divergence_cell_count,document_review_rate_graham_anomaly_count,evaluated_scenario_cell_count,grid_cell_count,scenario_count,scenario_graham_anomaly_count,scenario_policy_divergence_cell_count,scenario_review_rate_graham_anomaly_count".split(",");
  if (!_rObj(sum)) sErrs.push(lbl + ": summary must be object");
  else {
    _rChkNonnegKeys(sum, "/summary", sKeys, lbl, "summary.", sErrs, fm);
    if (!_rPyEqInt(sum.audit_py_auto_cleared_total, 0n)) cErrs.push(lbl + ": summary.audit_py_auto_cleared_total must be 0");
  }
  if (!_rObj(doc) || !Array.isArray(doc.cells)) sErrs.push(lbl + ": document.cells must be list");
  if (!Array.isArray(scs) || !scs.length) sErrs.push(lbl + ": scenarios must be non-empty list");
  if (parOk && _rObj(doc) && Array.isArray(doc.cells)) {
    if (doc.cells.length !== gridProd) cErrs.push(lbl + ": len(document.cells) != grid_cell_count");
    if (doc.cells.length <= REPORT_MAX_GRID_CELLS) {
      for (let i = 0; i < doc.cells.length; i++) _rChkEnvCell(doc.cells[i], "/document/cells/" + i, slaMax, lbl + "/doc.cells[" + i + "]", sErrs, cErrs, fm);
    }
  }
  if (parOk && Array.isArray(scs) && scs.length) {
    const scTot = gridProd * scs.length;
    if (scTot > REPORT_MAX_SCENARIO_CELLS) { sErrs.push(lbl + ": scenario cell count exceeds " + REPORT_MAX_SCENARIO_CELLS); parOk = false; }
    else if (_rObj(sum)) {
      if (!_rPyEqInt(sum.scenario_count, BigInt(scs.length))) cErrs.push(lbl + ": summary.scenario_count mismatch");
      if (!_rPyEqInt(sum.grid_cell_count, BigInt(gridProd))) cErrs.push(lbl + ": summary.grid_cell_count mismatch");
      if (!_rPyEqInt(sum.evaluated_scenario_cell_count, BigInt(scTot))) cErrs.push(lbl + ": summary.evaluated_scenario_cell_count mismatch");
      for (let s = 0; s < scs.length; s++) {
        const sc = scs[s];
        if (!_rObj(sc) || !Array.isArray(sc.cells)) { sErrs.push(lbl + ": scenarios[" + s + "].cells must be list"); continue; }
        if (sc.cells.length !== gridProd) cErrs.push(lbl + ": scenarios[" + s + "].cells length mismatch");
        if (sc.cells.length <= REPORT_MAX_GRID_CELLS) {
          for (let c = 0; c < sc.cells.length; c++) _rChkEnvCell(sc.cells[c], "/scenarios/" + s + "/cells/" + c, slaMax, lbl + "/sc[" + s + "].cells[" + c + "]", sErrs, cErrs, fm);
        }
      }
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: inp ? { kind: "single", sha256: inp.sha256, bytes: inp.bytes } : null, generator: gen, summary: { grid_cell_count: gridProd, scenario_count: Array.isArray(scs) ? scs.length : 0, sla_max_wait: slaMax } };
}

function _rValLocalReceipt(art, lbl, fm) {
  const sErrs = [], cErrs = [];
  const unk = Object.keys(art).filter(function (k) { return !_R_LI_KEYS.has(k); }).sort();
  if (unk.length) sErrs.push(lbl + ": unknown fields in local-inspector-receipt/1: " + unk.join(", "));
  _rChkBools(art, _R_LI_FC, lbl, "fail-closed flag ", sErrs);
  for (const f of _R_LI_OPT_FALSE) if (_hasOwn(art, f) && art[f] !== false) sErrs.push(lbl + ": optional flag " + f + " must be false");
  if (!Array.isArray(art.authorizes) || art.authorizes.length !== 0) sErrs.push(lbl + ": authorizes must be []");
  if (art.bg_gates_status !== "BG-001..015 UNRESOLVED") sErrs.push(lbl + ": bg_gates_status invalid");
  const snE = _rValName(art.source_name, "source_name");
  if (snE) sErrs.push(lbl + ": " + snE);
  const shaOk = _rIsSha(art.input_sha256), bytesOk = _rIsNonneg(art.input_bytes, "/input_bytes", fm);
  if (!shaOk) sErrs.push(lbl + ": input_sha256 invalid");
  if (!bytesOk) sErrs.push(lbl + ": input_bytes invalid");
  if (!_rIsId(art.scenario)) sErrs.push(lbl + ": scenario invalid");
  const asOk = _rIsMin(art.as_of_minute, "/as_of_minute", fm), cmOk = _rIsMin(art.compare_from_minute, "/compare_from_minute", fm), ssOk = _rIsMin(art.steady_state_minute, "/steady_state_minute", fm);
  const mdOk = _rIsNonneg(art.max_queue_depth, "/max_queue_depth", fm), tqOk = _rIsNonneg(art.total_queue_job_minutes, "/total_queue_job_minutes", fm);
  if (!asOk) sErrs.push(lbl + ": as_of_minute invalid");
  if (!cmOk) sErrs.push(lbl + ": compare_from_minute invalid");
  if (!ssOk) sErrs.push(lbl + ": steady_state_minute invalid");
  if (!mdOk) sErrs.push(lbl + ": max_queue_depth invalid");
  if (!tqOk) sErrs.push(lbl + ": total_queue_job_minutes invalid");
  const rq = art.review_queue;
  const rqOk = Array.isArray(rq) && !rq.some(function (x) { return !_rIsId(x); }) && new Set(rq).size === rq.length;
  if (!rqOk) sErrs.push(lbl + ": review_queue invalid");
  const issues = _rChkDepIssues(art.dependency_issues, lbl, sErrs);
  if (asOk && cmOk && art.compare_from_minute > art.as_of_minute) cErrs.push(lbl + ": compare_from_minute > as_of_minute");
  if (ssOk && mdOk && tqOk) {
    const bM = _rBig(art.max_queue_depth), bT = _rBig(art.total_queue_job_minutes);
    if (bM === 0n && bT !== 0n) cErrs.push(lbl + ": max_queue_depth=0 requires total_queue_job_minutes=0");
    if (bM > 0n && bT < bM) cErrs.push(lbl + ": total_queue_job_minutes < max_queue_depth");
    if (bT > bM * BigInt(art.steady_state_minute + 1)) cErrs.push(lbl + ": total_queue_job_minutes > max_depth * (steady + 1)");
  }
  if (rqOk) {
    if (mdOk && BigInt(rq.length) > _rBig(art.max_queue_depth)) cErrs.push(lbl + ": len(review_queue) > max_queue_depth");
    _rChkRqChanges(art.review_queue_changes, rq, lbl, sErrs, cErrs);
    if (issues) {
      const rqSet = new Set(rq);
      for (const iss of issues) if (!rqSet.has(iss.job_id)) cErrs.push(lbl + ": dependency_issues job missing from review_queue");
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: (shaOk && bytesOk) ? { kind: "single", sha256: art.input_sha256, bytes: art.input_bytes } : null, generator: null, summary: { scenario: typeof art.scenario === "string" ? art.scenario : null, as_of_minute: asOk ? art.as_of_minute : null, compare_from_minute: cmOk ? art.compare_from_minute : null, steady_state_minute: ssOk ? art.steady_state_minute : null } };
}

function _rBoundErrors(errors) {
  const seen = new Set(), uniq = [];
  for (const e of errors) {
    let s = _rRedactHostPaths(_rSafeStr(e));
    if (s.length > REPORT_MAX_ERROR_CHARS) s = s.slice(0, REPORT_MAX_ERROR_CHARS - 3) + "...";
    if (!seen.has(s)) { seen.add(s); uniq.push(s); }
  }
  let trunc = uniq.length > REPORT_MAX_ERRORS, tot = 0;
  const out = [], enc = new TextEncoder();
  for (const s of uniq.slice(0, REPORT_MAX_ERRORS)) {
    const sz = enc.encode(s).byteLength;
    if (out.length && tot + sz > REPORT_MAX_ERROR_TEXT_BYTES) { trunc = true; break; }
    out.push(s); tot += sz;
  }
  return { errors: out, truncated: trunc };
}
function _rBytes(b) {
  if (b instanceof Uint8Array) return b;
  if (b instanceof ArrayBuffer) return new Uint8Array(b);
  if (ArrayBuffer.isView(b)) return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
  return null;
}

function buildLocalInspectorReceipt(sourceName, byteLen, shaHex, scenarioId, lifecycle, asOfMin, cmpMin, curRep, delta) {
  let cleanSrc = _rValName(sourceName, "source_name") === null ? sourceName : _rSafeDisplayName(sourceName);
  if (_rValName(cleanSrc, "source_name") !== null) cleanSrc = "local-handoffs.json";
  return {
    schema: REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT,
    source_name: cleanSrc,
    input_bytes: byteLen,
    input_sha256: shaHex,
    scenario: scenarioId,
    as_of_minute: asOfMin,
    compare_from_minute: cmpMin,
    steady_state_minute: lifecycle.steady_state_minute,
    max_queue_depth: lifecycle.max_queue_depth,
    total_queue_job_minutes: lifecycle.total_queue_job_minutes,
    review_queue: curRep.review_queue,
    review_queue_changes: delta,
    dependency_issues: curRep.dependency_issues,
    synthetic: true,
    controls_flight: false,
    controls_robot: false,
    physical_operation_authorized: false,
    construction_authorized: false,
    site_approved: false,
    resolves_human_gate: false,
    human_review_still_required: true,
    software_auto_clears_unconfirmed_or_overdue: false,
    bg_gates_status: "BG-001..015 UNRESOLVED",
    authorizes: []
  };
}

function verifyReportBundle(items, options) {
  const opts = _rObj(options) ? options : {};
  const checks = { strict_json: "not_evaluated", schema_and_fail_closed: "not_evaluated", hygiene_and_privacy: "not_evaluated", internal_conservation: "not_evaluated", lineage_consistency: "not_evaluated" };
  const emptyLin = { primary_handoffs_sha256: null, primary_handoffs_bytes: null, baseline_sha256: null, candidate_sha256: null, expect_handoffs_sha256: null, single_source_artifact_count: 0, compare_artifact_count: 0, comparison_links: [] };
  if (!Array.isArray(items) || !items.length) return { valid: false, unsafe_io: false, usage_error: true, checks: checks, artifacts: [], lineage: emptyLin, errors: ["at least one artifact is required"], errors_truncated: false };
  if (items.length > REPORT_MAX_ARTIFACTS) return { valid: false, unsafe_io: false, usage_error: true, checks: checks, artifacts: [], lineage: emptyLin, errors: ["artifact count (" + items.length + ") exceeds MAX_ARTIFACTS (" + REPORT_MAX_ARTIFACTS + ")"], errors_truncated: false };
  const optExpSha = opts.expectedHandoffsSha256 !== undefined ? opts.expectedHandoffsSha256 : null;
  if (optExpSha !== null && !_rIsSha(optExpSha)) return { valid: false, unsafe_io: false, usage_error: true, checks: checks, artifacts: [], lineage: emptyLin, errors: ["expectedHandoffsSha256 invalid"], errors_truncated: false };

  const optHSha = _rIsSha(opts.handoffsSha256) ? opts.handoffsSha256 : null;
  const optHBytes = (typeof opts.handoffsBytes === "number" && Number.isSafeInteger(opts.handoffsBytes) && opts.handoffsBytes >= 0) ? opts.handoffsBytes : null;
  const optBSha = _rIsSha(opts.baselineSha256) ? opts.baselineSha256 : null;
  const optBBytes = (typeof opts.baselineBytes === "number" && Number.isSafeInteger(opts.baselineBytes) && opts.baselineBytes >= 0) ? opts.baselineBytes : null;
  const optCSha = _rIsSha(opts.candidateSha256) ? opts.candidateSha256 : null;
  const optCBytes = (typeof opts.candidateBytes === "number" && Number.isSafeInteger(opts.candidateBytes) && opts.candidateBytes >= 0) ? opts.candidateBytes : null;

  let evalJson = false, sawUnsafeFile = false, sawJsonErr = false, sawUnsafeJson = false;
  let schemaF = 0, hygF = 0, hygCnt = 0, consF = 0, linF = 0;
  const errs = [], recs = [], parsedArts = [], singles = [], compares = [];

  for (let idx = 0; idx < items.length; idx++) {
    const it = items[idx] || {}, disp = _rSafeDisplayName(it.name || ("artifact-" + idx + ".json")), lbl = "artifact[" + idx + "] (" + disp + ")";
    const rec = { index: idx, name: disp, bytes: null, sha256: null, schema: null, valid: false, summary: null, parsed: null };
    recs.push(rec);
    const raw = _rBytes(it.bytes);
    if (!raw) { sawUnsafeFile = true; errs.push(lbl + ": invalid binary payload"); continue; }
    if (raw.byteLength > REPORT_MAX_ARTIFACT_BYTES) { sawUnsafeFile = true; errs.push(lbl + ": exceeds " + REPORT_MAX_ARTIFACT_BYTES + "-byte limit"); continue; }
    rec.bytes = raw.byteLength;
    rec.sha256 = sha256Hex(raw);
    evalJson = true;
    let pObj, fm;
    try {
      const p = parseStrictJsonBytes(raw, REPORT_MAX_ARTIFACT_BYTES);
      pObj = p.value; fm = p.floatMarkers;
    } catch (e) {
      sawJsonErr = true;
      if (e && _R_UNSAFE_JSON.has(e.kind)) sawUnsafeJson = true;
      errs.push(lbl + ": " + (e && typeof e.message === "string" ? e.message : _rSafeStr(e)));
      continue;
    }

    let hygOk = true;
    const priv = _rFindForbiddenPrivacyKeys(pObj, 20);
    if (priv.length) {
      hygOk = false; hygF += priv.length;
      for (const ptr of priv) errs.push(lbl + ": forbidden privacy/coordinate key at '" + ptr + "'");
    }
    const rawTxt = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
    const leak = _rFindHostPathLeak(_rCanonForScan(pObj)) || _rFindHostPathLeak(rawTxt);
    if (leak !== null) { hygOk = false; hygF += 1; errs.push(lbl + ": " + leak + " leaked into artifact"); }
    hygCnt += 1;

    if (!_rObj(pObj)) { schemaF += 1; errs.push(lbl + ": top-level JSON must be object"); continue; }
    const sc = pObj.schema;
    if (typeof sc !== "string" || !_R_SUPPORTED.has(sc)) { schemaF += 1; errs.push(lbl + ": unsupported or missing schema"); continue; }
    rec.schema = sc; rec.parsed = pObj;

    const vRes = sc === REPORT_SCHEMA_STRICT_AUDIT ? _rValStrictAudit(pObj, lbl, fm)
      : sc === REPORT_SCHEMA_QUEUE_LIFECYCLE ? _rValQueueLifecycle(pObj, lbl, fm)
      : sc === REPORT_SCHEMA_REVIEW_DECISION ? _rValReviewDecision(pObj, lbl, fm)
      : sc === REPORT_SCHEMA_REVIEW_TRIAGE ? _rValReviewTriage(pObj, lbl, fm)
      : sc === REPORT_SCHEMA_LIFECYCLE_COMPARISON ? _rValLifecycleComparison(pObj, lbl, fm)
      : sc === REPORT_SCHEMA_STAFFING_ENVELOPE ? _rValStaffingEnvelope(pObj, lbl, fm)
      : _rValLocalReceipt(pObj, lbl, fm);
    rec.summary = vRes.summary;
    if (vRes.schemaErrs.length) { schemaF += vRes.schemaErrs.length; errs.push(...vRes.schemaErrs); }
    if (vRes.consErrs.length) { consF += vRes.consErrs.length; errs.push(...vRes.consErrs); }
    if (!vRes.lineage) { linF += 1; errs.push(lbl + ": missing valid source SHA-256 lineage"); }
    else if (vRes.lineage.kind === "single") singles.push({ idx: idx, lbl: lbl, sha: vRes.lineage.sha256, bytes: vRes.lineage.bytes });
    else compares.push({ idx: idx, lbl: lbl, bSha: vRes.lineage.baselineSha, bBytes: vRes.lineage.baselineBytes, cSha: vRes.lineage.candidateSha, cBytes: vRes.lineage.candidateBytes });

    parsedArts.push({ idx: idx, rec: rec, baseOk: hygOk && !vRes.schemaErrs.length && !vRes.consErrs.length && vRes.lineage !== null });
  }

  let pSha = optExpSha, pBytes = null;
  const badLin = new Set();
  if (optHSha !== null) {
    if (pSha !== null && optHSha !== pSha) { linF += 1; errs.push("lineage: handoffs SHA-256 != expected SHA-256"); }
    else pSha = optHSha;
    if (optHBytes !== null) pBytes = optHBytes;
  }
  if (opts.handoffsFailed === true) linF += 1;
  if (opts.baselineFailed === true) linF += 1;
  if (opts.candidateFailed === true) linF += 1;

  for (const s of singles) {
    if (pSha === null) pSha = s.sha;
    else if (s.sha !== pSha) { linF += 1; badLin.add(s.idx); errs.push(s.lbl + ": source SHA-256 (" + s.sha.slice(0, 12) + ") mismatches primary (" + pSha.slice(0, 12) + ")"); }
    if (s.bytes !== null) {
      if (pBytes === null) pBytes = s.bytes;
      else if (_rBig(s.bytes) !== _rBig(pBytes)) { linF += 1; badLin.add(s.idx); errs.push(s.lbl + ": source bytes (" + s.bytes + ") mismatches primary (" + pBytes + ")"); }
    }
  }
  const links = [];
  for (const c of compares) {
    if (optBSha !== null && (c.bSha !== optBSha || (optBBytes !== null && _rBig(c.bBytes) !== _rBig(optBBytes)))) { linF += 1; badLin.add(c.idx); errs.push(c.lbl + ": baseline digest/bytes mismatch"); }
    if (optCSha !== null && (c.cSha !== optCSha || (optCBytes !== null && _rBig(c.cBytes) !== _rBig(optCBytes)))) { linF += 1; badLin.add(c.idx); errs.push(c.lbl + ": candidate digest/bytes mismatch"); }
    let linked = null;
    if (pSha !== null) {
      const bm = c.bSha === pSha && (pBytes === null || _rBig(c.bBytes) === _rBig(pBytes));
      const cm = c.cSha === pSha && (pBytes === null || _rBig(c.cBytes) === _rBig(pBytes));
      linked = bm || cm;
      if (!linked) { linF += 1; badLin.add(c.idx); errs.push(c.lbl + ": neither baseline nor candidate links to primary handoffs (" + pSha.slice(0, 12) + ")"); }
    }
    links.push({ label: c.lbl, baseline_sha256: c.bSha, baseline_bytes: c.bBytes, candidate_sha256: c.cSha, candidate_bytes: c.cBytes, linked_to_primary: linked });
  }
  for (const pa of parsedArts) pa.rec.valid = pa.baseOk && !badLin.has(pa.idx);

  const allOk = parsedArts.length === items.length && !sawUnsafeFile && !sawJsonErr;
  checks.strict_json = sawJsonErr ? "fail" : (evalJson ? "pass" : "not_evaluated");
  checks.schema_and_fail_closed = schemaF > 0 ? "fail" : (allOk ? "pass" : "not_evaluated");
  checks.hygiene_and_privacy = hygF > 0 ? "fail" : (hygCnt === items.length && !sawJsonErr ? "pass" : "not_evaluated");
  checks.internal_conservation = consF > 0 ? "fail" : (allOk && schemaF === 0 ? "pass" : "not_evaluated");
  checks.lineage_consistency = linF > 0 ? "fail" : (allOk && (singles.length > 0 || compares.length > 0) ? "pass" : "not_evaluated");

  const unsafeIo = Boolean(sawUnsafeFile || sawUnsafeJson);
  const bounded = _rBoundErrors(errs);
  const valid = !unsafeIo && bounded.errors.length === 0 && Object.values(checks).every(function (v) { return v === "pass"; });
  return {
    valid: valid, unsafe_io: unsafeIo, usage_error: false, checks: checks, artifacts: recs,
    lineage: { primary_handoffs_sha256: pSha, primary_handoffs_bytes: pBytes, baseline_sha256: optBSha, candidate_sha256: optCSha, expect_handoffs_sha256: optExpSha, single_source_artifact_count: singles.length, compare_artifact_count: compares.length, comparison_links: links },
    errors: bounded.errors, errors_truncated: bounded.truncated
  };
}

function verifyReportArtifactBytes(inputBytes, sourceName) {
  const res = verifyReportBundle([{ name: sourceName || "local-report.json", bytes: inputBytes }], {});
  const a = res.artifacts[0] || null;
  return { valid: res.valid, unsafe_io: res.unsafe_io, schema: a ? a.schema : null, sha256: a ? a.sha256 : null, bytes: a ? a.bytes : null, checks: res.checks, errors: res.errors, summary: a ? a.summary : null, lineage: res.lineage, parsed: a ? a.parsed : null };
}
"""


REPORT_INSPECTOR_CSS: str = r"""    .bundle-panel { margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--border); }
    .checks-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 175px), 1fr)); gap: 8px; margin-bottom: 12px; }
    .check-card { padding: 8px 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-alt); display: flex; flex-direction: column; gap: 4px; }
    .check-card .c-name { font-family: var(--mono); font-size: 0.74rem; color: var(--muted); overflow-wrap: anywhere; }
    .lineage-banner { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-alt); font-size: 0.84rem; margin-bottom: 12px; overflow-wrap: anywhere; }
    .lineage-banner.lineage-ok { border-color: var(--ok); background: var(--ok-soft); }
    .lineage-banner.lineage-warn { border-color: var(--warn); background: var(--warn-soft); }
    .lineage-banner.lineage-danger { border-color: var(--danger); background: var(--danger-soft); }
    .bundle-tray { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
    .bundle-tab { border: 1px solid var(--border); background: var(--surface-alt); color: var(--text); border-radius: 8px; padding: 6px 10px; font-size: 0.8rem; cursor: pointer; display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px; text-align: left; max-width: 100%; }
    .bundle-tab:hover { border-color: var(--accent); }
    .bundle-tab:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .bundle-tab[aria-selected="true"] { border-color: var(--accent); background: var(--accent-soft); font-weight: 600; }
    .report-detail { border: 1px solid var(--border); border-radius: 8px; padding: 12px; background: var(--surface); margin-bottom: 12px; }
    .replay-hint { padding: 10px 12px; border-radius: 8px; border: 1px dashed var(--border); background: var(--surface-alt); font-size: 0.82rem; color: var(--muted); overflow-wrap: anywhere; }
    .replay-hint code { display: block; margin-top: 6px; padding: 8px 10px; border-radius: 6px; background: var(--surface); border: 1px solid var(--border); color: var(--text); overflow-x: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
    .kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 8px; margin-bottom: 10px; }
    .kv-item { padding: 8px 10px; border-radius: 6px; border: 1px solid var(--border); background: var(--surface-alt); font-size: 0.82rem; overflow-wrap: anywhere; }
    .kv-item .kv-k { font-family: var(--mono); font-size: 0.72rem; color: var(--muted); display: block; }
    .kv-item .kv-v { font-family: var(--mono); font-size: 0.82rem; font-weight: 600; }
"""


REPORT_INSPECTOR_HTML: str = r"""        <div id="inspectorBundlePanel" class="bundle-panel hidden">
          <h3 class="sub-heading" style="margin-top:0;">Offline Analytical Report &amp; Multi-File Bundle Verification (5 Read-Only Checks)</h3>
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
  const statusBadge = $("inspectorStatusBadge"), schemaBadge = $("inspectorSchemaBadge"), bytesEl = $("inspectorBytes"), shaEl = $("inspectorSha256"), errorBox = $("inspectorErrorBox");
  const resultsWrap = $("inspectorResults"), scenarioSelect = $("inspectorScenarioSelect"), compareSlider = $("inspectorCompareSlider"), asOfSlider = $("inspectorAsOfSlider");
  const compareVal = $("inspectorCompareVal"), asOfVal = $("inspectorAsOfVal"), steadyBtn = $("inspectorSteadyBtn"), kpiHost = $("inspectorKpis");
  const qCur = $("inspectorQueueCurrent"), qEnt = $("inspectorQueueEntered"), qClr = $("inspectorQueueCleared"), qStl = $("inspectorQueueStill");
  const depthFrame = $("inspectorDepthSvgFrame"), dwellBody = $("inspectorDwellBody"), issuesBody = $("inspectorIssuesBody"), receiptPre = $("inspectorReceiptPre"), copyBtn = $("inspectorCopyBtn");
  const bundlePanel = $("inspectorBundlePanel"), checksGrid = $("inspectorChecksGrid"), lineageBanner = $("inspectorLineageBanner"), bundleTray = $("inspectorBundleTray"), reportDetail = $("inspectorReportDetail"), replayHint = $("inspectorReplayHint");

  let activeState = null, activeBundleState = null, selectedArtifactIdx = 0, readSeq = 0, copyResetTimer = null;

  templateSelect.appendChild(el("option", { value: "" }, "-- Load a canonical fixture template --"));
  for (const fx of DATA.fixtures) templateSelect.appendChild(el("option", { value: fx.id }, fx.title + " (" + fx.path + ")"));

  function resetHandoffResults() {
    activeState = null;
    for (const node of [scenarioSelect, kpiHost, qCur, qEnt, qClr, qStl, depthFrame, dwellBody, issuesBody, receiptPre]) node.textContent = "";
    compareSlider.max = asOfSlider.max = compareSlider.value = asOfSlider.value = "0";
    compareVal.textContent = asOfVal.textContent = "m=0";
    if (copyResetTimer !== null) { clearTimeout(copyResetTimer); copyResetTimer = null; }
    copyBtn.textContent = "Copy JSON Receipt";
    resultsWrap.classList.add("hidden");
  }
  function resetBundleResults() {
    activeBundleState = null; selectedArtifactIdx = 0;
    for (const node of [checksGrid, lineageBanner, bundleTray, reportDetail, replayHint]) node.textContent = "";
    reportDetail.removeAttribute("aria-labelledby");
    lineageBanner.className = "lineage-banner";
    bundlePanel.classList.add("hidden");
  }
  function resetInspectorResults() { resetHandoffResults(); resetBundleResults(); }

  function setDiagnostic(statusText, badgeCls, byteLen, byteCap, shaHex, schemaText, errMsg, fileCount) {
    statusBadge.className = "badge " + badgeCls;
    statusBadge.textContent = statusText;
    const cap = byteCap || AUDIT_MAX_LOG_BYTES;
    if (typeof fileCount === "number" && fileCount > 1) {
      bytesEl.textContent = (byteLen === null ? "0" : byteLen.toLocaleString("en-US")) + " bytes across " + fileCount + " files (\u2264 " + cap.toLocaleString("en-US") + " B/file)";
    } else {
      bytesEl.textContent = (byteLen === null ? "0" : byteLen.toLocaleString("en-US")) + " / " + cap.toLocaleString("en-US") + " bytes";
    }
    shaEl.textContent = shaHex ? ("sha256: " + shaHex) : "sha256: \u2014";
    if (schemaBadge) schemaBadge.textContent = schemaText || "schema: \u2014";
    errorBox.textContent = errMsg || "";
    errorBox.classList.toggle("hidden", !errMsg);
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
  }

  function activateHandoffDoc(val, fm, bytes, sourceName, shaHex, isTemplateClone) {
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
    const head = el("div", { class: "badge-row", style: "margin-bottom:10px;" });
    head.appendChild(el("span", { class: "badge " + (artRec.valid ? "ok" : "danger") }, artRec.valid ? "ARTIFACT VALID" : "ARTIFACT REJECTED"));
    head.appendChild(el("span", { class: "badge info" }, safeText(artRec.schema || "unknown schema")));
    head.appendChild(el("span", { class: "badge" }, safeText(artRec.name)));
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
      appendKpis(reportDetail, [
        ["Input Fixture", _rObj(p.input) ? safeText(p.input.name) : "\u2014"], ["Scenarios", audits.length],
        ["--as-of", _hasOwn(p, "as_of_minute") ? "m=" + safeText(p.as_of_minute) : "full-log"],
        ["--compare-from", _hasOwn(p, "compare_from_minute") ? "m=" + safeText(p.compare_from_minute) : "\u2014"],
        ["BG Gates", safeText(p.bg_gates_status)]
      ]);
      const scRows = [], jobRows = [];
      for (const a of audits) {
        if (!_rObj(a)) continue;
        scRows.push([safeText(a.scenario), safeText(a.job_count), Array.isArray(a.review_queue) ? a.review_queue.length : "\u2014", Array.isArray(a.review_queue) ? safeJoin(a.review_queue) : "n/a", Array.isArray(a.dependency_issues) ? a.dependency_issues.length : 0]);
        if (Array.isArray(a.jobs)) {
          for (const jr of a.jobs) {
            if (!_rObj(jr)) continue;
            jobRows.push([safeText(a.scenario) + "/" + safeText(jr.job_id), safeText(jr.ready_minute), safeText(jr.due_minute), safeText(jr.completed_minute), safeText(jr.delay_minutes), jr.evidence_recorded === null ? "null" : safeText(jr.evidence_recorded), { badge: safeText(jr.status), cls: typeof jr.status === "string" ? statusBadgeClass(jr.status) : "" }]);
          }
        }
      }
      reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Scenario Audit Queue Summary"));
      appendTable(reportDetail, "Strict audit scenarios", ["Scenario", "Jobs", "Queued", "Review Queue", "Dep Issues"], scRows);
      reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Job Audit Rows"));
      appendTable(reportDetail, "Strict audit jobs", ["Scenario / Job", "Ready", "Due", "Completed", "Delay", "Evidence", "Status"], jobRows);
    } else if (artRec.schema === REPORT_SCHEMA_QUEUE_LIFECYCLE) {
      const ds = _rObj(p.document_summary) ? p.document_summary : {};
      appendKpis(reportDetail, [
        ["Horizon / Steady", "m=" + safeText(p.horizon_minute) + " / m=" + safeText(p.document_steady_state_minute)],
        ["Scenarios / Jobs", safeText(ds.scenario_count) + " / " + safeText(ds.total_jobs)],
        ["Peak Queue Depth", safeText(ds.peak_review_queue_depth_max)],
        ["Queue Job-Min (Own / Casc)", safeText(ds.total_queue_job_minutes) + " (" + safeText(ds.total_own_cause_queue_minutes) + " / " + safeText(ds.total_cascade_only_queue_minutes) + ")"],
        ["Persistent @ Horizon", safeText(ds.persistent_queued_job_count_at_horizon)], ["Irreversible Order Jobs", safeText(ds.irreversible_order_violation_job_count)]
      ]);
      const scRows = (Array.isArray(p.scenarios) ? p.scenarios : []).filter(_rObj).map(function (sc) {
        const s = _rObj(sc.summary) ? sc.summary : {};
        return [safeText(sc.scenario), safeText(s.job_count), safeText(s.scenario_steady_state_minute), safeText(s.peak_review_queue_depth), safeText(s.total_queue_job_minutes) + " (" + safeText(s.total_own_cause_queue_minutes) + "/" + safeText(s.total_cascade_only_queue_minutes) + ")", safeText(s.max_delay_minutes), safeText(s.unconfirmed_or_missing_jobs_auto_cleared)];
      });
      reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Scenario Lifecycles"));
      appendTable(reportDetail, "Queue lifecycle scenarios", ["Scenario", "Jobs", "Steady (m)", "Peak Depth", "Job-Min (Own/Casc)", "Max Delay", "Auto-Cleared"], scRows);
      if (_rObj(p.receipt_latency_sweep) && Array.isArray(p.receipt_latency_sweep.rows)) {
        const sw = p.receipt_latency_sweep;
        const swRows = sw.rows.filter(_rObj).map(function (r) { return ["+" + safeText(r.delta_minutes) + "m", safeText(r.total_queue_job_minutes), safeText(r.total_own_cause_queue_minutes) + " / " + safeText(r.total_cascade_only_queue_minutes), fmtSign(r.extra_queue_job_minutes_vs_baseline), safeText(r.peak_review_queue_depth_max), safeText(r.net_queue_minutes_per_shifted_handoff_minute)]; });
        reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Receipt-Latency Sweep (scope=" + safeText(sw.scope) + ", horizon m=" + safeText(sw.sweep_horizon_minute) + ")"));
        appendTable(reportDetail, "Receipt latency sweep", ["Delta", "Total Job-Min", "Own / Casc", "Extra vs Base", "Peak Depth", "Net / Shifted Min"], swRows);
      }
    } else if (artRec.schema === REPORT_SCHEMA_REVIEW_DECISION) {
      appendKvGrid(reportDetail, [
        ["scenario_id / job_id", safeText(p.scenario_id) + " / " + safeText(p.job_id)], ["decision", safeText(p.decision)],
        ["status @ m=" + safeText(p.as_of_minute), safeText(p.status)], ["in_review_queue", safeText(p.in_review_queue)],
        ["evidence_recorded", p.evidence_recorded === null ? "null" : safeText(p.evidence_recorded)], ["reviewer", safeText(p.reviewer)],
        ["queue_sha256", safeText(p.queue_sha256)],
        ["fail-closed flags", "synthetic=" + safeText(p.synthetic) + ", human_review_still_required=" + safeText(p.human_review_still_required) + ", physical_operation_authorized=" + safeText(p.physical_operation_authorized) + ", resolves_human_gate=" + safeText(p.resolves_human_gate)]
      ]);
      reportDetail.appendChild(el("p", { class: "mono" }, p.notice !== undefined && p.notice !== null ? safeText(p.notice) : ""));
    } else if (artRec.schema === REPORT_SCHEMA_REVIEW_TRIAGE) {
      const par = _rObj(p.parameters) ? p.parameters : {}, s = _rObj(p.summary) ? p.summary : {};
      appendKpis(reportDetail, [
        ["Policy", safeText(par.policy)], ["Rate / Horizon", safeText(par.review_minutes_per_item) + "m/item @ m=" + safeText(par.horizon_minute)],
        ["Triaged (Persist / Churn)", safeText(s.total_triaged_items) + " (" + safeText(s.triaged_persistent_count) + " / " + safeText(s.triaged_transient_churn_count) + ")"],
        ["Untriaged Persistent", safeText(s.untriaged_persistent_count)],
        ["Shift Utilization", safeText(s.shift_utilization_pct) + "% (" + safeText(s.total_triage_minutes) + "/" + safeText(s.total_shift_capacity_minutes) + "m)"],
        ["Wait (Mean / Max)", safeUnit(s.mean_wait_minutes, "m") + " / " + safeUnit(s.max_wait_minutes, "m")]
      ]);
      if (_rObj(p.policy_comparison)) {
        const pRows = _R_POLICIES.filter(function (pol) { return _rObj(p.policy_comparison[pol]); }).map(function (pol) {
          const pm = p.policy_comparison[pol];
          return [pol, safeText(pm.triaged_persistent_count), safeText(pm.triaged_transient_churn_count), safeText(pm.untriaged_persistent_count), safeText(pm.organically_cleared_without_triage_count), safeText(pm.total_triage_minutes)];
        });
        reportDetail.appendChild(el("h4", { class: "sub-heading" }, "4-Policy Comparison"));
        appendTable(reportDetail, "Review triage 4-policy comparison", ["Policy", "Triaged Persist", "Transient Churn", "Untriaged Persist", "Organically Cleared", "Triage Min"], pRows);
      }
      if (Array.isArray(p.shift_reports)) {
        const srRows = p.shift_reports.filter(_rObj).map(function (sr) { return [sr.label ? safeText(sr.label) : ("shift-" + safeText(sr.shift_index)), "[" + safeText(sr.start_minute) + ", " + safeText(sr.end_minute) + ")", safeText(sr.duration_minutes) + "m", safeText(sr.triage_minutes) + "m", safeText(sr.idle_minutes) + "m", safeText(sr.triaged_count), safeText(sr.utilization_pct) + "%"]; });
        reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Shift Reports"));
        appendTable(reportDetail, "Review triage shift reports", ["Shift", "Window", "Duration", "Triage", "Idle", "Items", "Util %"], srRows);
      }
      if (Array.isArray(p.triage_schedule)) {
        const tsRows = p.triage_schedule.slice(0, 64).filter(_rObj).map(function (sl) { return [safeText(sl.shift_label), "[" + safeText(sl.triage_start_minute) + ", " + safeText(sl.triage_end_minute) + ")", safeText(sl.scenario_id) + "/" + safeText(sl.job_id), safeText(sl.wait_minutes) + "m", { badge: safeText(sl.outcome), cls: sl.outcome === "triaged_persistent" ? "ok" : "warn" }]; });
        reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Triage Schedule (" + p.triage_schedule.length + " slots)"));
        appendTable(reportDetail, "Review triage schedule", ["Shift", "Slot", "Scenario / Job", "Wait", "Outcome"], tsRows);
      }
    } else if (artRec.schema === REPORT_SCHEMA_LIFECYCLE_COMPARISON) {
      const dd = _rObj(p.document_deltas) ? p.document_deltas : {}, bt = _rObj(dd.baseline_totals) ? dd.baseline_totals : {}, ct = _rObj(dd.candidate_totals) ? dd.candidate_totals : {}, dl = _rObj(dd.deltas) ? dd.deltas : {};
      appendKpis(reportDetail, [
        ["Baseline \u2192 Candidate", (_rObj(p.baseline) ? safeText(p.baseline.name) : "\u2014") + " \u2192 " + (_rObj(p.candidate) ? safeText(p.candidate.name) : "\u2014")],
        ["Common Horizon", "m=" + safeText(p.common_horizon_minute)], ["Changed Jobs", safeText(p.changed_job_count)],
        ["Delta Queue Job-Min", fmtSign(dl.total_queue_job_minutes)],
        ["Delta Own / Cascade", fmtSign(dl.total_own_cause_queue_minutes) + " / " + fmtSign(dl.total_cascade_only_queue_minutes)],
        ["Delta Irreversible Jobs", fmtSign(dl.irreversible_order_violation_job_count)]
      ]);
      const docRows = _R_CMP_DOC_KEYS.map(function (k) { return [k, safeText(bt[k]), safeText(ct[k]), { text: fmtSign(dl[k]), cls: deltaClass(dl[k]) }]; });
      reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Document Totals & Deltas"));
      appendTable(reportDetail, "Lifecycle comparison document deltas", ["Metric", "Baseline", "Candidate", "Delta"], docRows);
      if (Array.isArray(p.scenario_comparisons)) {
        const scRows = p.scenario_comparisons.filter(_rObj).map(function (sc) {
          const sd = _rObj(sc.deltas) ? sc.deltas : {};
          return [safeText(sc.scenario_id !== undefined ? sc.scenario_id : sc.scenario), fmtSign(sd.total_queue_job_minutes), fmtSign(sd.total_own_cause_queue_minutes) + " / " + fmtSign(sd.total_cascade_only_queue_minutes), fmtSign(sd.peak_review_queue_depth), fmtSign(sd.persistent_queued_job_count), Array.isArray(sc.job_comparisons) ? sc.job_comparisons.filter(function (j) { return _rObj(j) && j.changed === true; }).length : 0];
        });
        reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Scenario Comparisons"));
        appendTable(reportDetail, "Lifecycle comparison scenarios", ["Scenario", "Delta Job-Min", "Delta Own / Casc", "Delta Peak", "Delta Persist", "Changed Jobs"], scRows);
      }
    } else if (artRec.schema === REPORT_SCHEMA_STAFFING_ENVELOPE) {
      const par = _rObj(p.parameters) ? p.parameters : {}, s = _rObj(p.summary) ? p.summary : {}, slaWait = _rOwnNull(par, "sla_max_wait");
      appendKpis(reportDetail, [
        ["Grid Cells / Scenarios", safeText(s.grid_cell_count) + " / " + safeText(s.scenario_count)],
        ["Horizon / SLA Max Wait", "m=" + safeText(par.horizon_minute) + " / " + (slaWait === null ? "none" : safeText(slaWait) + "m")],
        ["Doc Graham Anomalies", safeText(s.document_graham_anomaly_count) + " dur / " + safeText(s.document_review_rate_graham_anomaly_count) + " rate"],
        ["Policy Divergence Cells", safeText(s.document_policy_divergence_cell_count) + " doc / " + safeText(s.scenario_policy_divergence_cell_count) + " sc"],
        ["audit.py Auto-Cleared", safeText(s.audit_py_auto_cleared_total)]
      ]);
      const docCells = _rObj(p.document) && Array.isArray(p.document.cells) ? p.document.cells : [], shown = docCells.slice(0, 128).filter(_rObj);
      const cellRows = shown.map(function (c) {
        const sla = staffingSlaSatisfied(c.untriaged_persistent_count, c.max_triage_wait_minutes, slaWait);
        const badge = sla === null ? { badge: "n/a", cls: "" } : (sla ? { badge: "SLA PASS", cls: "ok" } : { badge: "SLA FAIL", cls: "danger" });
        return ["[" + safeText(c.shift_start) + ", " + safeText(c.shift_end) + ") +" + safeText(c.receipt_delta) + "m", safeText(c.review_minutes_per_item) + "m", safeText(c.policy), safeText(c.triaged_persistent_count) + "/" + safeText(c.triaged_transient_churn_count) + "/" + safeText(c.untriaged_persistent_count), c.max_triage_wait_minutes === null ? "\u221e" : safeText(c.max_triage_wait_minutes) + "m", badge];
      });
      reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Document Staffing Envelope Grid Cells (" + (docCells.length > shown.length ? ("first " + shown.length + " of " + docCells.length) : (docCells.length + " cells")) + ")"));
      appendTable(reportDetail, "Staffing envelope document cells", ["Shift & Delay", "Rate", "Policy", "Persist/Churn/Untriaged", "Max Wait", "SLA"], cellRows);
    } else if (artRec.schema === REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT) {
      const flagsTxt = "synthetic=" + safeText(p.synthetic) + "; controls_flight=" + safeText(p.controls_flight) + "; controls_robot=" + safeText(p.controls_robot) + "; physical_operation_authorized=" + safeText(p.physical_operation_authorized) + "; construction_authorized=" + (_hasOwn(p, "construction_authorized") ? safeText(p.construction_authorized) : "(omitted/v4-v5)") + "; site_approved=" + (_hasOwn(p, "site_approved") ? safeText(p.site_approved) : "(omitted/v4-v5)") + "; resolves_human_gate=" + safeText(p.resolves_human_gate) + "; human_review_still_required=" + safeText(p.human_review_still_required) + "; software_auto_clears_unconfirmed_or_overdue=" + safeText(p.software_auto_clears_unconfirmed_or_overdue);
      appendKvGrid(reportDetail, [
        ["source_name / scenario", safeText(p.source_name) + " / " + safeText(p.scenario)], ["input_sha256", safeText(p.input_sha256)], ["input_bytes", safeText(p.input_bytes)],
        ["window (compare \u2192 as_of / steady)", "m=" + safeText(p.compare_from_minute) + " \u2192 m=" + safeText(p.as_of_minute) + " (steady m=" + safeText(p.steady_state_minute) + ")"],
        ["peak depth / total job-min", safeText(p.max_queue_depth) + " / " + safeText(p.total_queue_job_minutes)],
        ["review_queue", safeJoin(p.review_queue)],
        ["dependency_issues", Array.isArray(p.dependency_issues) ? p.dependency_issues.length : 0], ["fail-closed flags", flagsTxt]
      ]);
    }
  }
  function renderReportDetailSafe(artRec) {
    try { renderReportDetail(artRec); }
    catch (_e) {
      reportDetail.textContent = "";
      reportDetail.appendChild(el("p", { class: "mono" }, "Artifact preview unavailable for malformed structure; see fail-closed diagnostic errors above."));
    }
  }

  function renderBundleView(bundleRes, loadedHandoffs, reportItems, handoffRoles) {
    activeBundleState = { res: bundleRes, handoffs: loadedHandoffs || [], reportItems: reportItems || [] };
    bundlePanel.classList.remove("hidden");
    checksGrid.textContent = "";
    for (const key of ["strict_json", "schema_and_fail_closed", "hygiene_and_privacy", "internal_conservation", "lineage_consistency"]) {
      const st = bundleRes.checks[key] || "not_evaluated", card = el("div", { class: "check-card" });
      card.appendChild(el("span", { class: "c-name" }, key));
      card.appendChild(el("span", { class: "badge " + (st === "pass" ? "ok" : (st === "fail" ? "danger" : "")) }, st.toUpperCase()));
      checksGrid.appendChild(card);
    }
    const lin = bundleRes.lineage, linOk = bundleRes.checks.lineage_consistency === "pass", linFail = bundleRes.checks.lineage_consistency === "fail";
    lineageBanner.className = "lineage-banner " + (linFail ? "lineage-danger" : (linOk ? "lineage-ok" : "lineage-warn"));
    lineageBanner.textContent = "";
    lineageBanner.appendChild(el("strong", null, linFail ? "Lineage Mismatch / Missing: " : (linOk ? "Cross-Artifact SHA-256 Lineage Verified: " : "Lineage Not Evaluated: ")));
    const parts = [];
    if (lin.primary_handoffs_sha256) parts.push("primary handoffs sha256=" + lin.primary_handoffs_sha256 + (lin.primary_handoffs_bytes !== null ? " (" + lin.primary_handoffs_bytes + " B)" : ""));
    if (loadedHandoffs && loadedHandoffs.length) parts.push((linOk ? "matched against loaded handoffs/1 (" : "checked against loaded handoffs/1 (") + loadedHandoffs.map(function (h) { return h.name; }).join(", ") + ")");
    if (lin.compare_artifact_count > 0) parts.push(lin.compare_artifact_count + (linOk && (lin.comparison_links || []).every(function (c) { return c.linked_to_primary === true; }) ? " comparison artifact(s) linked" : " comparison artifact(s) checked"));
    lineageBanner.appendChild(document.createTextNode(parts.length ? parts.join(" | ") : "no valid source lineage extracted"));

    bundleTray.textContent = "";
    if (selectedArtifactIdx >= bundleRes.artifacts.length) selectedArtifactIdx = 0;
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

    replayHint.textContent = "";
    replayHint.appendChild(document.createTextNode("Read-only offline structural, fail-closed, hygiene, conservation, and SHA-256 lineage check only (matching artifact_bundle_verify.py non-replay checks; no analytical solver ported to JavaScript). For cryptographic deterministic --replay verification against unmodified Python engines, run locally:"));
    const roles = handoffRoles || {};
    const rArgs = bundleRes.artifacts.map(function (a) { return a.name; }).join(" ") || "report.json";
    const cliParts = ["python3 -B artifact_bundle_verify.py verify", rArgs];
    if (lin.single_source_artifact_count > 0 || (roles.primary && lin.compare_artifact_count === 0)) {
      const hName = roles.primary ? roles.primary.name : (loadedHandoffs && loadedHandoffs.length ? loadedHandoffs[0].name : "handoffs.json");
      cliParts.push("--handoffs " + hName);
    }
    if (lin.compare_artifact_count > 0) {
      const bName = roles.baseline ? roles.baseline.name : (roles.primary && roles.primary !== roles.candidate ? roles.primary.name : "baseline.json");
      const cName = roles.candidate ? roles.candidate.name : "candidate.json";
      cliParts.push("--baseline " + bName + " --candidate " + cName);
    }
    cliParts.push("--replay");
    replayHint.appendChild(el("code", null, cliParts.join(" ")));
  }

  function extractSingleSha(p) {
    if (!_rObj(p) || typeof p.schema !== "string" || !_R_SUPPORTED.has(p.schema) || p.schema === REPORT_SCHEMA_LIFECYCLE_COMPARISON) return null;
    if (_rObj(p.input) && _rIsSha(p.input.sha256)) return p.input.sha256;
    if (_rIsSha(p.queue_sha256)) return p.queue_sha256;
    if (_rIsSha(p.input_sha256)) return p.input_sha256;
    return null;
  }

  function inspectSingleBytes(bytes, sourceName, singleOpts) {
    const isTpl = Boolean(singleOpts && singleOpts.isTemplateClone);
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
        const prior = (!isTpl && activeBundleState && Array.isArray(activeBundleState.reportItems) && activeBundleState.reportItems.length) ? activeBundleState.reportItems : null;
        activateHandoffDoc(val, parsed.floatMarkers, bytes, sourceName, digest, isTpl);
        if (prior) {
          const hEnt = { name: _rSafeDisplayName(sourceName), sha256: digest, byteLen: byteLen };
          const linked = verifyReportBundle(prior, { handoffsSha256: digest, handoffsBytes: byteLen });
          setDiagnostic(linked.valid ? "VALID" : "REJECTED", linked.valid ? "ok" : "danger", byteLen, AUDIT_MAX_LOG_BYTES, digest, "schema: " + AUDIT_SCHEMA_ID + " + " + prior.length + " report(s)", linked.valid ? null : linked.errors.join("\n"));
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
        const pSha = probe.lineage ? probe.lineage.primary_handoffs_sha256 : null;
        const pBytes = probe.lineage ? probe.lineage.primary_handoffs_bytes : null;
        const matchesClone = pSha === activeState.sha256 && (pBytes === null || _rBig(pBytes) === BigInt(activeState.byteLen));
        if (matchesClone) {
          const hEnt = { name: _rSafeDisplayName(activeState.sourceName), sha256: activeState.sha256, byteLen: activeState.byteLen };
          linkedH = [hEnt]; roles.primary = hEnt;
          res = verifyReportBundle(singleItems, { handoffsSha256: activeState.sha256, handoffsBytes: activeState.byteLen });
        } else {
          resetHandoffResults();
          res = probe;
        }
      } else if (activeState) {
        const hEnt = { name: _rSafeDisplayName(activeState.sourceName), sha256: activeState.sha256, byteLen: activeState.byteLen };
        linkedH = [hEnt]; roles.primary = hEnt;
        res = verifyReportBundle(singleItems, { handoffsSha256: activeState.sha256, handoffsBytes: activeState.byteLen });
      } else {
        res = verifyReportBundle(singleItems, {});
      }
      selectedArtifactIdx = 0;
      setDiagnostic(res.valid ? "VALID" : "REJECTED", res.valid ? "ok" : "danger", byteLen, REPORT_MAX_ARTIFACT_BYTES, digest, "schema: " + schema, res.valid ? null : res.errors.join("\n"));
      renderBundleView(res, linkedH, singleItems, roles);
      return;
    }
    resetInspectorResults();
    const probe = verifyReportBundle([{ name: sourceName, bytes: bytes }], {});
    const lines = ["expected '" + AUDIT_SCHEMA_ID + "' or one of the 7 supported analytical report schemas"].concat(probe.errors);
    setDiagnostic("REJECTED", "danger", byteLen, REPORT_MAX_ARTIFACT_BYTES, digest, "schema: unsupported", lines.join("\n"));
  }

  function inspectMultipleEntries(entries) {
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
            handoffValid.push({ name: safeName, bytes: entry.bytes, byteLen: entry.bytes.byteLength, sha256: hSha, doc: sniff.value, floatMarkers: sniff.floatMarkers });
          } catch (err) { handoffErrors.push(safeName + ": invalid handoffs document: " + _rRedactHostPaths(err && typeof err.message === "string" ? err.message : _rSafeStr(err))); }
        }
      } else reportItems.push({ name: entry.name, bytes: entry.bytes, parsedSniff: sniff ? sniff.value : null });
    }
    if (!reportItems.length) {
      if (handoffValid.length === 1 && !handoffErrors.length) { inspectSingleBytes(handoffValid[0].bytes, handoffValid[0].name); return; }
      setDiagnostic("REJECTED", "danger", totalBytes, REPORT_MAX_ARTIFACT_BYTES, null, "bundle: " + entries.length + " files", handoffErrors.length ? handoffErrors.join("\n") : "multiple handoffs/1 logs without analytical reports; select one handoffs log or add reports", entries.length);
      return;
    }
    const singleShas = new Set(), baseShas = new Set(), candShas = new Set();
    let hasCompare = false;
    for (const ri of reportItems) {
      const p = ri.parsedSniff;
      if (!_rObj(p) || typeof p.schema !== "string") continue;
      if (p.schema === REPORT_SCHEMA_LIFECYCLE_COMPARISON) {
        hasCompare = true;
        if (_rObj(p.baseline) && _rIsSha(p.baseline.sha256)) baseShas.add(p.baseline.sha256);
        if (_rObj(p.candidate) && _rIsSha(p.candidate.sha256)) candShas.add(p.candidate.sha256);
      } else {
        const sSha = extractSingleSha(p);
        if (sSha) singleShas.add(sSha);
      }
    }
    const opts = {}, handoffRoles = { primary: null, baseline: null, candidate: null };
    if (handoffErrors.length) opts.handoffsFailed = true;
    if (handoffValid.length === 1) {
      const h = handoffValid[0];
      opts.handoffsSha256 = h.sha256; opts.handoffsBytes = h.byteLen;
      handoffRoles.primary = h;
      if (hasCompare) {
        if (baseShas.has(h.sha256)) handoffRoles.baseline = h;
        if (candShas.has(h.sha256)) handoffRoles.candidate = h;
      }
    } else if (handoffValid.length > 1) {
      if (!hasCompare) {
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
      activateHandoffDoc(ph.doc, ph.floatMarkers, ph.bytes, ph.name, ph.sha256, false);
    }
    selectedArtifactIdx = 0;
    setDiagnostic(ok ? "VALID" : "REJECTED", ok ? "ok" : "danger", totalBytes, REPORT_MAX_ARTIFACT_BYTES, res.lineage.primary_handoffs_sha256 || (res.artifacts[0] ? res.artifacts[0].sha256 : null), "bundle: " + cleanItems.length + " report(s)" + (handoffValid.length ? " + " + handoffValid.length + " handoffs" : ""), ok ? null : allErrors.join("\n"), entries.length);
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
  function readLocalFiles(fileList) {
    if (!fileList || !fileList.length) return;
    const files = Array.from(fileList), token = ++readSeq;
    templateSelect.value = "";
    if (files.length > REPORT_MAX_ARTIFACTS) {
      jsonArea.value = ""; resetInspectorResults();
      setDiagnostic("REJECTED", "danger", 0, REPORT_MAX_ARTIFACT_BYTES, null, "bundle: rejected", "[too_many_files] loaded " + files.length + " files, above the " + REPORT_MAX_ARTIFACTS + "-file bundle limit");
      return;
    }
    for (const f of files) {
      if (typeof f.size === "number" && f.size > REPORT_MAX_ARTIFACT_BYTES) {
        jsonArea.value = ""; resetInspectorResults();
        setDiagnostic("REJECTED", "danger", f.size, REPORT_MAX_ARTIFACT_BYTES, null, "schema: \u2014", "[too_large] " + _rSafeDisplayName(f.name || "file") + " is " + f.size + " bytes, above the " + REPORT_MAX_ARTIFACT_BYTES + "-byte limit");
        return;
      }
    }
    Promise.all(files.map(readFileToBytes)).then(function (entries) {
      if (token !== readSeq) return;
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

  templateSelect.addEventListener("change", function () {
    readSeq += 1;
    if (!templateSelect.value) return;
    fileInput.value = "";
    const fx = DATA.fixtures.find(function (f) { return f.id === templateSelect.value; });
    if (!fx) return;
    const text = JSON.stringify({ schema: AUDIT_SCHEMA_ID, scenarios: fx.scenarios }, null, 2) + "\n";
    jsonArea.value = text;
    resetInspectorResults();
    inspectSingleBytes(new TextEncoder().encode(text), fx.path, { isTemplateClone: true });
  });
  validateBtn.addEventListener("click", function () { readSeq += 1; inspectSingleBytes(new TextEncoder().encode(jsonArea.value), "local-editor.json"); });
  clearBtn.addEventListener("click", function () {
    readSeq += 1; fileInput.value = ""; templateSelect.value = ""; jsonArea.value = "";
    resetInspectorResults(); setDiagnostic("IDLE", "info", null, AUDIT_MAX_LOG_BYTES, null, "schema: \u2014", null);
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
  function setCopyLabel(label) {
    copyBtn.textContent = label;
    if (copyResetTimer !== null) { clearTimeout(copyResetTimer); copyResetTimer = null; }
    copyResetTimer = setTimeout(function () { copyBtn.textContent = "Copy JSON Receipt"; copyResetTimer = null; }, 1400);
  }
  function fallbackCopy(text) {
    const ta = document.createElement("textarea");
    ta.value = text; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.left = "-9999px";
    document.body.appendChild(ta); ta.select();
    let ok = false; try { ok = Boolean(document.execCommand("copy")); } catch (_e) { ok = false; }
    document.body.removeChild(ta); setCopyLabel(ok ? "Copied Receipt" : "Copy unavailable");
  }
  copyBtn.addEventListener("click", function () {
    const text = receiptPre.textContent || "";
    if (!text) return;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(function () { setCopyLabel("Copied Receipt"); }).catch(function () { fallbackCopy(text); });
    } else fallbackCopy(text);
  });
  resetInspectorResults();
  setDiagnostic("IDLE", "info", null, AUDIT_MAX_LOG_BYTES, null, "schema: \u2014", null);
})();
"""

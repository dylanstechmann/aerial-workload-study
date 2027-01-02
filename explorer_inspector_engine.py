#!/usr/bin/env python3
"""Embedded read-only multi-kind report and bundle verifier JS for Explorer v8.

Pure Python standard library (Python 3.9-3.13 compatible). Imports only
:func:`explorer_compaction.compact_js` and constructs all host-path detection
regular expressions from split/escaped character sequences so neither this
module nor generated ``docs/index.html`` embeds literal host-path substrings.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

from explorer_compaction import compact_js

__all__ = ["REPORT_VERIFY_JS"]


_REPORT_VERIFY_JS_SRC: str = r"""
// Read-only multi-kind report, export-receipt, bundle-diff, bundle-series & stress-fuzz verifier (Explorer v8).
// Mirrors artifact_bundle_verify.verify_bundle(..., replay=False) across all 7
// analytical schemas plus bundle-export/1, bundle-diff/1, bundle-series/1, and
// stress-fuzz/1 without porting any analytical solver to JavaScript.
const REPORT_MAX_ARTIFACT_BYTES = 4194304;
const REPORT_MAX_ARTIFACTS = 32;
const REPORT_MAX_BUNDLE_BYTES = 16777216;
const REPORT_MAX_FILENAME_UTF8_BYTES = 255;
const REPORT_MAX_LATENCY_DELTAS = 64;
const REPORT_MAX_REVIEW_MINUTES_TRIAGE = 1440;
const REPORT_MAX_SHIFTS = 128;
const REPORT_MIN_REVIEW_MINUTES_ENVELOPE = 1;
const REPORT_MAX_REVIEW_MINUTES_ENVELOPE = 120;
const REPORT_MAX_GRID_CELLS = 512;
const REPORT_MAX_SCENARIO_CELLS = 4096;
const REPORT_MIN_SERIES_BUNDLES = 2;
const REPORT_MAX_SERIES_BUNDLES = 16;
const REPORT_MAX_HANDOFFS_SOURCES = 32;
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
const REPORT_SCHEMA_BUNDLE_EXPORT = "synthetic-aerial-artifact-bundle-export/1";
const REPORT_SCHEMA_BUNDLE_DIFF = "synthetic-aerial-artifact-bundle-diff/1";
const REPORT_SCHEMA_BUNDLE_SERIES = "synthetic-aerial-artifact-bundle-series/1";
const REPORT_SCHEMA_STRESS_FUZZ = "synthetic-aerial-stress-fuzz/1";

const REPORT_ANALYTICAL_SCHEMAS = [
  REPORT_SCHEMA_STRICT_AUDIT,
  REPORT_SCHEMA_QUEUE_LIFECYCLE,
  REPORT_SCHEMA_REVIEW_DECISION,
  REPORT_SCHEMA_REVIEW_TRIAGE,
  REPORT_SCHEMA_LIFECYCLE_COMPARISON,
  REPORT_SCHEMA_STAFFING_ENVELOPE,
  REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT
];
const REPORT_SUPPORTED_SCHEMAS = REPORT_ANALYTICAL_SCHEMAS.concat([
  REPORT_SCHEMA_BUNDLE_EXPORT,
  REPORT_SCHEMA_BUNDLE_DIFF,
  REPORT_SCHEMA_BUNDLE_SERIES,
  REPORT_SCHEMA_STRESS_FUZZ
]);
function _rS(s) { return new Set(s.split(",")); }
const _ar = Array.isArray, _ts = x => typeof x === "string", _tb = x => typeof x === "boolean", _ep = _escapeJsonPointer, _ho = _hasOwn;
const _R_ANALYTICAL = new Set(REPORT_ANALYTICAL_SCHEMAS), _R_SUPPORTED = new Set(REPORT_SUPPORTED_SCHEMAS);
const _R_GENS = _rS("queue_lifecycle.py,review_triage.py,staffing_envelope.py"), _R_CHK_VALS = _rS("pass,fail,not_evaluated");
const _R_VCHK_KEYS = "strict_regular_file,no_symlink_parent,strict_json,schema_and_fail_closed,hygiene_and_privacy,internal_conservation,lineage_consistency,generator_provenance,deterministic_replay,explorer_html".split(",");
const _R_VCHK_SET = new Set(_R_VCHK_KEYS);
const _R_VLIN_KEYS = _rS("baseline_sha256,candidate_sha256,compare_artifact_count,expect_handoffs_sha256,primary_handoffs_bytes,primary_handoffs_sha256,single_source_artifact_count");
const _R_DCHK_KEYS = "strict_regular_file,no_symlink_parent,strict_bundle_discovery,both_bundles_verified,diff_computed".split(",");
const _R_DCHK_SET = new Set(_R_DCHK_KEYS), _R_GEN_KEYS = _rS("name,sha256,version"), _R_RR_KEYS = _rS("anchored,marker");
const _R_SCHK_KEYS = "strict_regular_file,no_symlink_parent,strict_bundle_discovery,all_bundles_verified,series_computed".split(",");
const _R_SCHK_SET = new Set(_R_SCHK_KEYS);
const _R_FC9 = [["synthetic", true], ["controls_robot", false], ["controls_flight", false], ["physical_operation_authorized", false], ["construction_authorized", false], ["site_approved", false], ["resolves_human_gate", false], ["human_review_still_required", true], ["software_auto_clears_unconfirmed_or_overdue", false]];
const _R_FC9_K = _R_FC9.map(x => x[0]).concat(["authorizes", "bg_gates_status", "schema"]);
const _rSK = s => new Set(_R_FC9_K.concat(s.split(",")));
const _R_EXP_KEYS = _rSK("bundle,generator,inputs,notes,options,repo_root,self_verification");
const _R_EXP_BKEYS = _rS("files,handoff_file_count,include_handoffs,receipt_excluded_from_out_dir,report_file_count,total_bytes,total_file_count");
const _R_EXP_FKEYS = _rS("bytes,name,role,schema,sha256"), _R_EXP_ROLES = _rS("report,handoffs,baseline_handoffs");
const _R_EXP_IKEYS = _rS("baseline,handoffs"), _R_EXP_IHKEYS = _rS("bytes,copied_as,name,sha256"), _R_EXP_IBKEYS = _rS("bytes,copied_as,name,sha256,shares_primary_bytes");
const _R_EXP_OKEYS = _rS("as_of_minute,compare_from_minute,decision,decision_as_of_minute,decision_job_id,doc_steady_state_minute,envelope_policies,envelope_receipt_deltas,envelope_receipt_scope,envelope_review_minutes,envelope_shift_durations,envelope_shift_starts,envelope_sla_max_wait,horizon_minute,include_handoffs,queue_lifecycle_latency_deltas,triage_policy,triage_review_minutes,triage_shifts");
const _R_EXP_SVKEYS = _rS("artifact_count,checks,error_count,lineage,replayed_artifact_count,unsafe_io,valid,verified_artifact_count,verifier_generator");
const _R_EXP_RMAP = Object.assign(Object.create(null), { "01-strict-audit.json": REPORT_SCHEMA_STRICT_AUDIT, "02-queue-lifecycle.json": REPORT_SCHEMA_QUEUE_LIFECYCLE, "03-review-decision.json": REPORT_SCHEMA_REVIEW_DECISION, "04-review-triage.json": REPORT_SCHEMA_REVIEW_TRIAGE, "05-lifecycle-comparison.json": REPORT_SCHEMA_LIFECYCLE_COMPARISON, "06-staffing-envelope.json": REPORT_SCHEMA_STAFFING_ENVELOPE });
const _R_EXP_REQ_FILES = ["01-strict-audit.json", "02-queue-lifecycle.json", "04-review-triage.json", "06-staffing-envelope.json"];
const _R_EXP_RES_LO = new Set(Object.keys(_R_EXP_RMAP).map(k => k.toLowerCase()));
const _R_DIFF_KEYS = _rSK("bundles,checks,diff,error_count,errors,errors_truncated,generator,notes,options,repo_root,summary,unsafe_io,valid");
const _R_DIFF_BMKEYS = _rS("artifact_count,checks,handoff_file_count,lineage,schemas,unsafe_io,verified");
const _R_DIFF_SCKS = "added_schema_count,changed_schema_count,compared_schema_count,generator_drift_count,identical_schema_count,improvement_count,regression_count,removed_schema_count".split(",");
const _R_DIFF_SKEYS = _rS("added_schema_count,changed_schema_count,compared_schema_count,generator_drift_count,identical,identical_schema_count,improvement_count,regression_count,removed_schema_count");
const _R_DIFF_DKEYS = _rS("generator_drift,handoffs_lineage_diff,identical,improvements,regressions,schema_inventory,schemas");
const _R_DIFF_IKEYS = _rS("after_bytes,after_name,after_sha256,before_bytes,before_name,before_sha256,bytes_delta,status");
const _R_DIFF_ISTS = _rS("absent,added,removed,identical,changed");
const _R_DIFF_HKEYS = _rS("after_bytes,after_sha256,before_bytes,before_sha256,bytes_delta,changed");
const _R_DIFF_GDKEYS = _rS("after,before,name_changed,schema,sha256_changed,version_changed");
const _R_DIFF_LKEYS = _rS("after,before,delta,direction,metric,schema,scope");
const _R_DIFF_IDKEYS = _rS("after,before,delta"), _R_DIFF_NIDKEYS = _rS("after,before,delta,transition"), _R_DIFF_VCKEYS = _rS("after,before,changed"), _R_DIFF_SDKEYS = _rS("added,removed");
const _R_DIFF_OPTKEYS = _rS("check_generator_sha256,replay"), _R_DIFF_BKEYS = _rS("after,before");
const _R_DIFF_HROLES = ["primary", "baseline", "candidate"], _R_DIFF_HROLE_SET = new Set(_R_DIFF_HROLES);
const _R_SER_KEYS = _rSK("bundles,checks,error_count,errors,errors_truncated,generator,notes,options,repo_root,series,summary,unsafe_io,valid");
const _R_SER_OPTKEYS = _rS("check_generator_sha256,handoffs_source_count,replay");
const _R_SER_BMKEYS = new Set([..._R_DIFF_BMKEYS, "index", "label"]);
const _R_SER_LBL = /^[A-Za-z0-9._-]{1,48}$/;
const _R_SER_SCKS = "boolean_net_improvement_count,boolean_net_regression_count,boolean_step_improvement_count,boolean_step_regression_count,generator_drift_step_count,net_improvement_count,net_regression_count,non_monotonic_boolean_metric_count,non_monotonic_metric_count,steps_with_regressions,total_step_improvements,total_step_regressions,tracked_metric_count".split(",");
const _R_SER_SKEYS = new Set([..._R_SER_SCKS, "all_identical", "bundle_count", "step_count", "telescoping_exact"]);
const _R_SER_SECKEYS = _rS("boolean_cell_summary,campaign_drift,metric_series,net,non_monotonic_metrics,steps,telescoping_audit");
const _R_SER_NETKEYS = _rS("from_index,from_label,generator_drift,handoffs_lineage_diff,identical,improvements,regressions,schema_inventory,summary,to_index,to_label");
const _R_SER_STEPKEYS = new Set([..._R_SER_NETKEYS, "step_index"]);
const _R_SER_NMC = "direction,improving_steps,kind,metric,null_transition_steps,present,regressing_steps,schema,scope,values";
const _R_SER_MSKEYS = _rS(_R_SER_NMC + ",feasibility_transitions,net_delta,step_delta_sum,step_deltas,telescoping_exact,trajectory,unchanged_steps");
const _R_SER_FTKEYS = _rS("after,before,from_label,step_index,to_label,transition");
const _R_SER_NMKEYS = _rS(_R_SER_NMC + ",net_delta,round_trip_zero_net,step_deltas");
const _R_SER_TAKEYS = _rS("all_exact,checked_metric_count,checked_subspan_count,mismatch_count");
const _R_SER_BCSCKS = "net_improvement_count,net_regression_count,non_monotonic_boolean_metric_count,step_improvement_count,step_regression_count,tracked_cell_count".split(",");
const _R_SER_BCSKEYS = new Set([..._R_SER_BCSCKS, "non_monotonic_boolean_metrics"]);
const _R_SER_NMBKEYS = _rS(_R_SER_NMC + ",round_trip_zero_net,unchanged_steps");
const _R_SER_CDKEYS = _rS("all_bundles_identical,generator_drift_steps,lineage_change_steps,schema_churn_steps");
const _R_SER_LSCH = new Set([REPORT_SCHEMA_QUEUE_LIFECYCLE, REPORT_SCHEMA_REVIEW_TRIAGE, REPORT_SCHEMA_STAFFING_ENVELOPE, REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT]);
const _R_SER_TRAJS = _rS("constant,strictly_improving,strictly_regressing,monotonically_non_worsening,monotonically_non_improving,non_monotonic,partial_presence");
const _R_DIFF_QL_DS = "cascade_only_job_count,irreversible_order_violation_job_count,max_scenario_peak_queue_depth,persistent_queued_job_count_at_horizon,scenario_count,total_cascade_only_queue_minutes,total_jobs,total_own_cause_queue_minutes,total_queue_job_minutes,total_transitions".split(",");
const _R_DIFF_RT_OC = "never_queued_job_count,organically_cleared_without_triage_count,triaged_persistent_count,triaged_transient_churn_count,untriaged_persistent_count".split(",");
const _R_DIFF_RT_SUM = "ever_queued_job_count,idle_shift_minutes,irreversible_triaged_count,irreversible_untriaged_count,peak_active_untriaged_depth,persistent_at_horizon_count,total_jobs,total_shift_capacity_minutes,total_triage_minutes,total_triaged_items".split(",");
const _R_DIFF_SE_SUM = "document_graham_anomaly_count,document_policy_divergence_cell_count,document_review_rate_graham_anomaly_count,evaluated_scenario_cell_count,grid_cell_count,scenario_count,scenario_graham_anomaly_count,scenario_policy_divergence_cell_count,scenario_review_rate_graham_anomaly_count".split(",");
const _R_RD_FC = [["synthetic", true], ["human_review_still_required", true], ["physical_operation_authorized", false], ["resolves_human_gate", false]];
const _R_RD_KEYS = _rS("schema,job_id,scenario_id,queue_sha256,decision,as_of_minute,reviewer,evidence_recorded,status,in_review_queue,notice,synthetic,human_review_still_required,physical_operation_authorized,resolves_human_gate");
const _R_RD_DECISIONS = _rS("acknowledged_in_simulation,deferred"), _R_RD_REVIEWER = "synthetic_simulation_only";
const _R_RD_NOTICE = "Synthetic simulation-only review-decision bookkeeping. It never resolves a human gate, never authorizes physical operation, and never converts an unconfirmed survey into a confirmed one; human review remains required.";
const _R_LI_FC = [["synthetic", true], ["controls_flight", false], ["controls_robot", false], ["physical_operation_authorized", false], ["resolves_human_gate", false], ["human_review_still_required", true], ["software_auto_clears_unconfirmed_or_overdue", false]];
const _R_LI_OPT_FALSE = ["construction_authorized", "site_approved"];
const _R_LI_KEYS = _rS("schema,source_name,input_bytes,input_sha256,scenario,as_of_minute,compare_from_minute,steady_state_minute,max_queue_depth,total_queue_job_minutes,review_queue,review_queue_changes,dependency_issues,bg_gates_status,authorizes,synthetic,controls_flight,controls_robot,physical_operation_authorized,resolves_human_gate,human_review_still_required,software_auto_clears_unconfirmed_or_overdue,construction_authorized,site_approved");
const _R_PRIVACY_KEYS = _rS("lat,lon,latitude,longitude,coordinates,gps,route,ticks,gpx_path,skipped_indices,gap_locations,timestamp,recorded_at");
const _R_SHA256 = /^[0-9a-f]{64}$/, _R_SHIFT_LBL = /^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/;
const _R_COUNTING = "inclusive_integer_minutes_0_through_horizon";
const _R_ST_NO_ASOF = _rS("confirmed_on_time,confirmed_late,unconfirmed,no_record");
const _R_ST_ASOF = _rS("confirmed_on_time,confirmed_late,unconfirmed,not_ready,pending,overdue");
const _R_DEP_REASONS = _rS("missing_prerequisite_handoff,handoff_before_prerequisite,unconfirmed_prerequisite");
const _R_SCOPES = _rS("all_recorded,delayed_only"), _R_POLICIES = "audit_queue_order,root_cause_first,irreversible_first,oldest_entry_first".split(","), _R_POL_SET = new Set(_R_POLICIES);
const _R_OUTCOMES = _rS("triaged_persistent,triaged_transient_churn,untriaged_persistent,organically_cleared_without_triage,never_queued");
const _R_CMP_DOC_KEYS = "irreversible_order_violation_job_count,job_count,max_scenario_peak_queue_depth,persistent_queued_job_count,scenario_count,steady_state_minute,total_cascade_only_queue_minutes,total_own_cause_queue_minutes,total_queue_job_minutes".split(",");
const _R_CMP_SC_KEYS = "irreversible_order_violation_job_count,job_count,peak_review_queue_depth,persistent_queued_job_count,scenario_steady_state_minute,total_cascade_only_queue_minutes,total_own_cause_queue_minutes,total_queue_job_minutes".split(",");
const _R_UNSAFE_JSON = _rS("duplicate_key,nonfinite_number,int_digits,max_depth,max_entries,max_nodes");

const _R_UTOK = '[^\\t\\n\\x0b\\x0c\\r \\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000/\\\\"\'`,;:()\\[\\]{}<>?!]+';
const _R_HOST_PATS = [
  ["host work" + "space path", new RegExp("(?<!\\x2f)\\x2f+work" + "space(?![A-Za-z0-9_-])")],
  ["host " + "\x2fho" + "me path", new RegExp("(?<!\\x2f)\\x2f+ho" + "me\\x2f+" + _R_UTOK)],
  ["host Windows user path", new RegExp("[A-Za-z]:(?:\\\\+|\\x2f+)[Uu][Ss][Ee]" + "[Rr][Ss](?:\\\\+" + _R_UTOK + "|\\x2f+" + _R_UTOK + "|(?![A-Za-z0-9_-]))")],
  ["host " + "\x2fUs" + "ers path", new RegExp("(?<!\\x2f)\\x2f+Us" + "ers\\x2f+" + _R_UTOK)]
];
const _R_HOST_GPATS = _R_HOST_PATS.map(p => new RegExp(p[1].source, "g"));
const _R_WP = new RegExp("[A-Za-z]:(?:\\\\+|\\x2f+)[Uu][Ss][Ee]" + "[Rr][Ss](?:\\\\+|\\x2f+)", "g");
const _R_UY = new RegExp(_R_UTOK, "y");
const _rIsSep = c => c === 47 || c === 92;
function _rRWU(s) {
  _R_WP.lastIndex = 0;
  let o = "", p = 0, m;
  while ((m = _R_WP.exec(s)) !== null) {
    const st = m.index, pe = st + m[0].length;
    _R_UY.lastIndex = pe;
    const t0 = _R_UY.exec(s);
    if (!t0) continue;
    let en = t0.index + t0[0].length, c = en;
    while (c < s.length && s.charCodeAt(c) === 32) {
      let sp = c;
      while (sp < s.length && s.charCodeAt(sp) === 32) sp++;
      if (sp < s.length && s.charCodeAt(sp) === 92) { en = sp; break; }
      _R_UY.lastIndex = sp;
      const tn = _R_UY.exec(s);
      if (!tn) break;
      c = tn.index + tn[0].length;
      if (c < s.length && _rIsSep(s.charCodeAt(c))) en = c;
    }
    o += s.slice(p, st) + "<host>";
    p = en;
    _R_WP.lastIndex = en;
  }
  return p ? o + s.slice(p) : s;
}

const _rFindHostPathLeak = t => { if (!_ts(t)) return null; for (const p of _R_HOST_PATS) if (p[1].test(t)) return p[0]; return null; };
function _rRedactHostPaths(t) { let o = _rRWU(_rSafeStr(t)); for (const re of _R_HOST_GPATS) o = o.replace(re, "<host>"); return o; }
function _rHasLoneSurrogate(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      if (i + 1 >= s.length) return true;
      const n = s.charCodeAt(i + 1);
      if (n < 0xdc00 || n > 0xdfff) return true;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) return true;
  }
  return false;
}
function _rEscapeLoneSurrogates(s) {
  let out = "", start = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const n = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (n >= 0xdc00 && n <= 0xdfff) { i++; continue; }
    } else if (c < 0xdc00 || c > 0xdfff) continue;
    out += s.slice(start, i) + "\\u" + c.toString(16).padStart(4, "0");
    start = i + 1;
  }
  return start === 0 ? s : out + s.slice(start);
}
const _rStripCtrl = s => s.replace(/[\x00-\x1f\x7f-\x9f]/g, "");
const _rHasRedactedTok = s => s.indexOf("<host>") !== -1 || s.indexOf("<repo>") !== -1 || s === "<redacted>" || _rFindHostPathLeak(s) !== null;
function _rSafeDisplayName(n) {
  if (!_ts(n) || !n || n.indexOf("\x00") !== -1 || _rHasLoneSurrogate(n)) return "<invalid-path>";
  const slash = n.replace(/\\/g, "/"), rawPs = slash.split("/").filter(Boolean);
  if (!rawPs.length || !_rStripCtrl(rawPs[rawPs.length - 1])) return "<file>";
  const a2 = _rStripCtrl(_rRedactHostPaths(_rStripCtrl(_rRedactHostPaths(slash))));
  const b2 = _rStripCtrl(_rRedactHostPaths(_rStripCtrl(_rRedactHostPaths(_rStripCtrl(slash)))));
  const pa = a2.split("/").filter(Boolean), pb = b2.split("/").filter(Boolean);
  const ba = pa.length ? pa[pa.length - 1] : "<file>", bb = pb.length ? pb[pb.length - 1] : "<file>";
  if (_rHasRedactedTok(ba) || _rHasRedactedTok(bb)) return "<redacted>";
  if (ba === "<invalid-path>" || ba === "<file>") return ba;
  if (bb === "<invalid-path>" || bb === "<file>") return bb;
  const cla = _rStripCtrl(_rRedactHostPaths(ba)), clb = _rStripCtrl(_rRedactHostPaths(bb));
  if (_rHasRedactedTok(cla) || _rHasRedactedTok(clb)) return "<redacted>";
  return !cla ? "<file>" : cla;
}
function _rFindForbiddenPrivacyKeys(obj, maxHits) {
  const lim = maxHits === undefined ? 20 : maxHits;
  if (lim <= 0) return [];
  const hits = [], st = [["", obj, false]];
  while (st.length) {
    const [p, cur, hit] = st.pop();
    if (hit) { hits.push(p); if (hits.length >= lim) return hits; }
    if (cur !== null && typeof cur === "object" && !_ar(cur)) {
      const ks = Object.keys(cur).sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
      for (let i = ks.length - 1; i >= 0; i--) {
        const k = ks[i], v = cur[k], h = _R_PRIVACY_KEYS.has(k.toLowerCase());
        if (h || (v !== null && typeof v === "object")) st.push([p + "/" + _ep(k), v, h]);
      }
    } else if (_ar(cur)) for (let i = cur.length - 1; i >= 0; i--) if (cur[i] !== null && typeof cur[i] === "object") st.push([p + "/" + i, cur[i], false]);
  }
  return hits;
}
const _rEscAscii = s => s.replace(/[\u007f-\uffff]/g, c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
function _rCanonForScan(val) {
  const s = JSON.stringify(val, (_k, v) => typeof v === "bigint" ? v.toString() : v);
  return _ts(s) ? _rEscAscii(s) : String(s);
}
function _rSafeStr(v) { if (v === null || v === undefined) return String(v); if (typeof v === "object") { try { return _rCanonForScan(v); } catch (_e) { return "[object]"; } } return String(v); }
function _rObj(v) { return typeof v === "object" && v !== null && !_ar(v); }
function _rOwnNull(o, k) { return _ho(o, k) ? o[k] : null; }
function _rBig(v) { return typeof v === "bigint" ? v : BigInt(v); }
function _rIsSha(v) { return _ts(v) && _R_SHA256.test(v); }
const _o = _rObj, _ow = (o, k) => _ho(o, k) ? o[k] : undefined, _on = _rOwnNull, _bi = _rBig, _sh = _rIsSha;
const _isBI = v => typeof v === "bigint" || (typeof v === "number" && Number.isSafeInteger(v));
const _eqNB = (a, b) => a === null ? b === null : (b !== null && _isBI(a) && _isBI(b) && _bi(a) === _bi(b));
const _lt3 = (a, b) => a[0] !== b[0] ? a[0] < b[0] : (a[1] !== b[1] ? a[1] < b[1] : a[2] < b[2]);
function _rEq(a, b) {
  if (a === b) return true;
  if (_isBI(a) && _isBI(b)) return _bi(a) === _bi(b);
  if (_ar(a) && _ar(b)) return a.length === b.length && a.every((x, i) => _rEq(x, b[i]));
  if (_o(a) && _o(b)) { const ka = Object.keys(a), kb = Object.keys(b); return ka.length === kb.length && ka.every(k => _ho(b, k) && _rEq(a[k], b[k])); }
  return false;
}
const _pe = (v, e) => typeof v === "bigint" ? v === e : typeof v === "number" ? Number.isFinite(v) && Number.isInteger(v) && BigInt(v) === e : _tb(v) ? (v ? 1n : 0n) === e : false;
const _in = (v, p, fm) => typeof v === "bigint" || (typeof v === "number" && Number.isSafeInteger(v) && !fm.has(p));
const _nn = (v, p, fm) => typeof v === "bigint" ? v >= 0n : (typeof v === "number" && Number.isSafeInteger(v) && !fm.has(p) && v >= 0);
const _rg = (v, p, lo, hi, fm) => typeof v === "number" && Number.isSafeInteger(v) && !fm.has(p) && v >= lo && v <= hi;
const _mi = (v, p, fm) => _rg(v, p, 0, AUDIT_MAX_MINUTE, fm);
const _fi = v => typeof v === "bigint" || (typeof v === "number" && Number.isFinite(v));
const _id = v => _ts(v) && AUDIT_ID_RE.test(v);
const _ea = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const _k = (o, s) => { const ks = Object.keys(o); return ks.length === s.size && ks.every(x => s.has(x)); };
const _vn = (n, f) => {
  if (!_ts(n) || !n || n.indexOf("\x00") !== -1 || _rHasLoneSurrogate(n)) return f + " bad";
  for (let i = 0; i < n.length; i++) { const c = n.charCodeAt(i); if (c < 32 || c === 127) return f + " ctrl"; }
  if (n.charCodeAt(0) === 47 || /^[A-Za-z]:[/\\]/.test(n) || n.indexOf("\\") !== -1 || n.split("/").indexOf("..") !== -1) return f + " path";
  const l = _rFindHostPathLeak(n);
  return l !== null ? (f + " " + l) : null;
};
const _vf = (n, f) => _vn(n, f) || (n.indexOf("/") !== -1 || n === "." || n === ".." || new TextEncoder().encode(n).byteLength > REPORT_MAX_FILENAME_UTF8_BYTES ? f + " file" : null);
const _cgx = (g, en, ans, l, p, e) => {
  if (!_o(g) || !_k(g, _R_GEN_KEYS)) { e.push(l + ": " + p); return false; }
  let ok = true;
  if ((en !== null ? g.name !== en : (!_ts(g.name) || !_R_GENS.has(g.name))) || !_ts(g.version) || !g.version || (!(ans && g.sha256 === null) && !_sh(g.sha256))) { e.push(l + ": " + p); ok = false; }
  return ok;
};
const _cno = (ns, l, e) => { if (!_ar(ns) || !ns.length || ns.some(x => !_ts(x) || !x)) e.push(l + ": notes"); };
const _crr = (rr, em, l, e) => { if (!_o(rr) || !_k(rr, _R_RR_KEYS) || !_tb(rr.anchored) || rr.marker !== em) e.push(l + ": repo_root"); };
const _cvc = (c, l, p, e) => { if (!_o(c) || !_k(c, _R_VCHK_SET) || _R_VCHK_KEYS.some(k => !_ts(c[k]) || !_R_CHK_VALS.has(c[k]))) { e.push(l + ": " + p); return false; } return true; };
const _cvl = (ln, b, l, p, e, fm) => {
  if (!_o(ln) || !_k(ln, _R_VLIN_KEYS)) { e.push(l + ": " + p); return false; }
  if (["primary_handoffs_sha256", "baseline_sha256", "candidate_sha256", "expect_handoffs_sha256"].some(k => ln[k] !== null && !_sh(ln[k])) || (ln.primary_handoffs_bytes !== null && !_nn(ln.primary_handoffs_bytes, b + "/primary_handoffs_bytes", fm)) || ["single_source_artifact_count", "compare_artifact_count"].some(k => !_rg(ln[k], b + "/" + k, 0, REPORT_MAX_ARTIFACTS, fm))) { e.push(l + ": " + p); return false; }
  return true;
};
const _cbo = (o, ps, l, p, e) => { for (const [k, v] of ps) if (!_ho(o, k) || o[k] !== v) e.push(l + ": " + p + k); };
const _cnk = (o, b, ks, l, p, e, fm) => { let ok = true; for (const k of ks) if (!_nn(o[k], b + "/" + k, fm)) { e.push(l + ": " + p + k); ok = false; } return ok; };
const _cfc = (a, l, e) => { _cbo(a, _R_FC9, l, "fc.", e); if (!_ar(a.authorizes) || a.authorizes.length) e.push(l + ": authorizes"); if (a.bg_gates_status !== "BG-001..015 UNRESOLVED") e.push(l + ": bg_gates"); };
const _cin = (a, f, l, e, fm, rs) => {
  const b = _ow(a, f);
  if (!_o(b)) { e.push(l + ": " + f); return null; }
  const bp = "/" + _ep(f);
  let ok = true;
  if (_vn(_ow(b, "name"), f) || !_sh(b.sha256) || !_nn(b.bytes, bp + "/bytes", fm) || (rs && !_mi(b.steady_state_minute, bp + "/steady_state_minute", fm))) { e.push(l + ": " + f); ok = false; }
  return ok ? { name: b.name, sha256: b.sha256, bytes: b.bytes } : null;
};
const _cgn = (a, es, l, e) => {
  const g = _ow(a, "generator");
  if (!_o(g) || !_ts(g.name) || !_R_GENS.has(g.name) || g.name !== es || !_ts(g.version) || !g.version || !_sh(g.sha256)) { e.push(l + ": gen"); return null; }
  return { name: g.name, sha256: g.sha256 };
};
const _cil = (v, p, f, lo, hi, l, e, fm) => {
  if (!_ar(v) || !v.length) { e.push(l + ": " + f); return null; }
  const out = [], seen = new Set();
  for (let i = 0; i < v.length; i++) {
    const x = v[i];
    if (!_in(x, p + "/" + i, fm) || typeof x === "bigint" || x < lo || x > hi || seen.has(x) || (out.length && x < out[out.length - 1])) { e.push(l + ": " + f); return null; }
    seen.add(x); out.push(x);
  }
  return out;
};
const _crq = (ch, rq, l, se, ce) => {
  if (!_o(ch) || !_k(ch, _rS("entered,cleared,still_queued"))) { se.push(l + ": rqc"); return; }
  for (const k of ["entered", "cleared", "still_queued"]) { const x = ch[k]; if (!_ar(x) || x.some(y => !_id(y)) || new Set(x).size !== x.length) { se.push(l + ": rqc." + k); return; } }
  const ent = new Set(ch.entered), clr = new Set(ch.cleared), stl = new Set(ch.still_queued), cur = new Set(rq);
  let bad = false;
  ent.forEach(j => { if (stl.has(j) || clr.has(j)) bad = true; }); stl.forEach(j => { if (clr.has(j)) bad = true; });
  if (bad) ce.push(l + ": rqc disj");
  const u = new Set([...ent, ...stl]);
  if (u.size !== cur.size || rq.some(j => !u.has(j)) || !_ea(rq.filter(j => ent.has(j)), ch.entered) || !_ea(rq.filter(j => stl.has(j)), ch.still_queued)) ce.push(l + ": rqc ord");
};
const _cdp = (is, l, e) => {
  if (!_ar(is)) { e.push(l + ": dep"); return null; }
  const rk = _rS("job_id,prerequisite_id,reason");
  for (let i = 0; i < is.length; i++) { const x = is[i]; if (!_o(x) || !_k(x, rk) || !_id(x.job_id) || !_id(x.prerequisite_id) || !_ts(x.reason) || !_R_DEP_REASONS.has(x.reason)) { e.push(l + ": dep[" + i + "]"); return null; } }
  return is;
};

function _rValStrictAudit(art, lbl, fm) {
  const sErrs = [], cErrs = [], se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  _cfc(art, lbl, sErrs);
  if (art.data_kind !== "synthetic" || art.audit_module_ref !== "audit.py") se("hdr");
  const inp = _cin(art, "input", lbl, sErrs, fm, false), gen = _cgn(art, "queue_lifecycle.py", lbl, sErrs);
  const hasAsOf = _ho(art, "as_of_minute"), hasCmp = _ho(art, "compare_from_minute");
  let asOf = null, cmpFrom = null;
  if (hasAsOf) { if (_mi(art.as_of_minute, "/as_of_minute", fm)) asOf = art.as_of_minute; else se("as_of"); }
  if (hasCmp) { if (!hasAsOf) se("cmp req as_of"); if (_mi(art.compare_from_minute, "/compare_from_minute", fm)) cmpFrom = art.compare_from_minute; else se("cmp"); }
  if (asOf !== null && cmpFrom !== null && cmpFrom > asOf) ce("cmp>as_of");
  const audits = art.audits;
  let totalJobs = 0, totalQueued = 0;
  if (!_ar(audits) || !audits.length) se("audits");
  else {
    const seenSc = new Set(), validSt = hasAsOf ? _R_ST_ASOF : _R_ST_NO_ASOF;
    for (let idx = 0; idx < audits.length; idx++) {
      const rep = audits[idx], rp = "/audits/" + idx;
      if (!_o(rep) || !_id(rep.scenario)) { se("audits[" + idx + "]"); continue; }
      const scId = rep.scenario;
      if (seenSc.has(scId)) ce("dup " + scId);
      seenSc.add(scId);
      const jc = rep.job_count, jobs = rep.jobs, sum = rep.summary;
      if (!_in(jc, rp + "/job_count", fm) || _bi(jc) < 1n) se(scId + " jc");
      if (!_ar(jobs) || !jobs.length) { se(scId + " jobs"); continue; }
      totalJobs += jobs.length;
      if (_in(jc, rp + "/job_count", fm) && _bi(jc) !== BigInt(jobs.length)) ce(scId + " jc");
      if (!_o(sum)) { se(scId + " sum"); continue; }
      const sumKeysOk = _k(sum, validSt);
      if (!sumKeysOk || Object.keys(sum).some(k => !_nn(sum[k], rp + "/summary/" + _ep(k), fm))) se(scId + " sum");
      const counts = Object.create(null), dueBy = Object.create(null), stBy = Object.create(null), seenJ = new Set();
      validSt.forEach(k => { counts[k] = 0; });
      for (let j = 0; j < jobs.length; j++) {
        const jr = jobs[j], jp = rp + "/jobs/" + j;
        if (!_o(jr)) { se(scId + " j" + j); continue; }
        const jid = jr.job_id, ready = jr.ready_minute, due = jr.due_minute, st = jr.status, comp = _on(jr, "completed_minute"), delay = _on(jr, "delay_minutes"), ev = _on(jr, "evidence_recorded");
        if (!_id(jid) || !_mi(ready, jp + "/ready_minute", fm) || !_mi(due, jp + "/due_minute", fm) || !_ts(st) || !validSt.has(st)) { se(scId + " j" + j); continue; }
        if (seenJ.has(jid)) ce(scId + " dup " + jid);
        seenJ.add(jid);
        if (ready > due) ce(scId + "/" + jid + " r>d");
        let compOk = true;
        if (comp !== null && !_mi(comp, jp + "/completed_minute", fm)) { se(scId + "/" + jid + " c"); compOk = false; }
        else if (comp === null && delay !== null) ce(scId + "/" + jid + " d");
        else if (comp !== null && (comp < ready || !_nn(delay, jp + "/delay_minutes", fm) || _bi(delay) !== BigInt(Math.max(comp - due, 0)))) ce(scId + "/" + jid + " cd");
        if (ev !== null && !_tb(ev)) se(scId + "/" + jid + " ev");
        else if (compOk) {
          if (st === "confirmed_on_time" && (comp === null || !_nn(delay, jp + "/delay_minutes", fm) || _bi(delay) !== 0n || ev !== true)) ce(scId + "/" + jid + " st");
          else if (st === "confirmed_late" && (comp === null || !_nn(delay, jp + "/delay_minutes", fm) || _bi(delay) <= 0n || ev !== true)) ce(scId + "/" + jid + " st");
          else if (st === "unconfirmed" && (comp === null || ev !== false)) ce(scId + "/" + jid + " st");
          else if (st !== "confirmed_on_time" && st !== "confirmed_late" && st !== "unconfirmed" && (comp !== null || delay !== null || ev !== null)) ce(scId + "/" + jid + " st");
        }
        dueBy[jid] = due; stBy[jid] = st; counts[st] += 1;
      }
      if (sumKeysOk) { let ok = true; validSt.forEach(k => { if (!_pe(sum[k], BigInt(counts[k]))) ok = false; }); if (!ok) ce(scId + " sum"); }
      let issClean = [];
      if (_ho(rep, "dependency_issues")) { const pi = _cdp(rep.dependency_issues, lbl + "/" + scId, sErrs); if (pi !== null) issClean = pi; }
      if (hasAsOf) {
        const rq = rep.review_queue;
        if (!_ar(rq) || rq.some(x => !_id(x))) se(scId + " rq");
        else {
          totalQueued += rq.length;
          const fl = new Set(issClean.map(i => i.job_id));
          const expQ = Object.keys(stBy).filter(j => stBy[j] === "unconfirmed" || stBy[j] === "overdue" || fl.has(j)).sort((a, b) => dueBy[a] !== dueBy[b] ? dueBy[a] - dueBy[b] : (a < b ? -1 : a > b ? 1 : 0));
          if (!_ea(rq, expQ)) ce(scId + " rq");
          if (hasCmp) _crq(rep.review_queue_changes, rq, lbl + "/" + scId, sErrs, cErrs);
        }
      }
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: inp ? { kind: "single", sha256: inp.sha256, bytes: inp.bytes } : null, generator: gen, summary: { scenario_count: _ar(audits) ? audits.length : 0, total_jobs: totalJobs, as_of_minute: asOf, compare_from_minute: cmpFrom, queued_jobs: hasAsOf ? totalQueued : null } };
}

function _rValQueueLifecycle(art, lbl, fm) {
  const sErrs = [], cErrs = [], se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  _cfc(art, lbl, sErrs);
  if (art.audit_module_ref !== "audit.py" || art.counting_convention !== _R_COUNTING) se("hdr");
  const inp = _cin(art, "input", lbl, sErrs, fm, false), gen = _cgn(art, "queue_lifecycle.py", lbl, sErrs);
  const hMin = art.horizon_minute, docSs = art.document_steady_state_minute, obsMin = art.observed_snapshot_minutes, trunc = art.horizon_truncates_events;
  const hOk = _mi(hMin, "/horizon_minute", fm), ssOk = _mi(docSs, "/document_steady_state_minute", fm), obsOk = _nn(obsMin, "/observed_snapshot_minutes", fm);
  if (!hOk || !ssOk || !obsOk || !_tb(trunc)) se("hor");
  if (hOk && obsOk && _bi(obsMin) !== BigInt(hMin + 1)) ce("obs");
  if (hOk && ssOk && _tb(trunc) && trunc !== (hMin < docSs)) ce("trunc");
  const ds = art.document_summary, dsKeys = "cascade_only_job_count,irreversible_order_violation_job_count,peak_review_queue_depth_max,persistent_queued_job_count_at_horizon,scenario_count,total_cascade_only_queue_minutes,total_jobs,total_own_cause_queue_minutes,total_queue_job_minutes,total_transitions".split(",");
  let dsOk = _o(ds) ? _cnk(ds, "/document_summary", dsKeys, lbl, "ds.", sErrs, fm) : (se("ds"), false);
  const scenarios = art.scenarios, intSKeys = "cleared_before_or_at_horizon_count,critical_minute_count,ever_queued_job_count,job_count,observed_snapshot_minutes,peak_review_queue_depth,peak_review_queue_total_minutes,scenario_steady_state_minute,total_cascade_only_queue_minutes,total_own_cause_queue_minutes,total_queue_job_minutes,transition_count,unconfirmed_or_missing_jobs_auto_cleared".split(",");
  if (!_ar(scenarios) || !scenarios.length) se("scenarios");
  else {
    let sumJ = 0n, sumTot = 0n, sumOwn = 0n, sumCas = 0n, maxPk = 0n, sumPers = 0n, sumCJ = 0n, sumIJ = 0n, sumTr = 0n, maxSs = 0n, scOk = true;
    const seen = new Set();
    for (let i = 0; i < scenarios.length; i++) {
      const sc = scenarios[i], sp = "/scenarios/" + i;
      if (!_o(sc) || !_id(sc.scenario)) { se("sc" + i); scOk = false; continue; }
      const scId = sc.scenario;
      if (seen.has(scId)) ce("dup " + scId);
      seen.add(scId);
      if (!_mi(sc.horizon_minute, sp + "/horizon_minute", fm)) se(scId + " hor");
      else if (hOk && sc.horizon_minute !== hMin) ce(scId + " hor");
      const s = sc.summary, ca = sc.cascade_analysis, jls = sc.job_lifecycles, trs = sc.transitions;
      if (!_o(s) || !_o(ca) || !_ar(jls) || !_ar(trs)) { se(scId + " blk"); scOk = false; continue; }
      let badS = !_cnk(s, sp + "/summary", intSKeys, lbl + "/" + scId, "s.", sErrs, fm);
      if (!_ho(s, "max_delay_minutes") || (s.max_delay_minutes !== null && !_mi(s.max_delay_minutes, sp + "/summary/max_delay_minutes", fm))) { se(scId + " md"); badS = true; }
      const pers = s.persistent_queued_jobs_at_horizon, casJ = ca.cascade_only_jobs, irrJ = ca.irreversible_order_violation_jobs, caMin = ca.total_cascade_only_queue_minutes;
      if (!_ar(pers) || !_ar(casJ) || !_ar(irrJ) || !_nn(caMin, sp + "/cascade_analysis/total_cascade_only_queue_minutes", fm)) { se(scId + " ca"); scOk = false; continue; }
      if (badS) { scOk = false; continue; }
      if (_bi(s.unconfirmed_or_missing_jobs_auto_cleared) !== 0n || (hOk && _bi(s.observed_snapshot_minutes) !== BigInt(hMin + 1)) || _bi(s.job_count) !== BigInt(jls.length) || _bi(s.transition_count) !== BigInt(trs.length)) ce(scId + " cnt");
      let jOwn = 0n, jCas = 0n, jTot = 0n;
      for (let j = 0; j < jls.length; j++) {
        const jl = jls[j], jp = sp + "/job_lifecycles/" + j;
        if (!_o(jl) || !_nn(jl.queued_minutes, jp + "/queued_minutes", fm) || !_nn(jl.own_cause_queued_minutes, jp + "/own_cause_queued_minutes", fm) || !_nn(jl.cascade_only_queued_minutes, jp + "/cascade_only_queued_minutes", fm)) { se(scId + " jl" + j); scOk = false; continue; }
        const bq = _bi(jl.queued_minutes), bo = _bi(jl.own_cause_queued_minutes), bc = _bi(jl.cascade_only_queued_minutes);
        if (bq !== bo + bc) ce(scId + " jl" + j);
        jOwn += bo; jCas += bc; jTot += bq;
      }
      const sOwn = _bi(s.total_own_cause_queue_minutes), sCas = _bi(s.total_cascade_only_queue_minutes), sTot = _bi(s.total_queue_job_minutes);
      if (sOwn !== jOwn || sCas !== jCas || sTot !== jTot || sTot !== sOwn + sCas || _bi(caMin) !== sCas) ce(scId + " dwell");
      sumJ += _bi(s.job_count); sumTot += sTot; sumOwn += sOwn; sumCas += sCas;
      if (_bi(s.peak_review_queue_depth) > maxPk) maxPk = _bi(s.peak_review_queue_depth);
      sumPers += BigInt(pers.length); sumCJ += BigInt(casJ.length); sumIJ += BigInt(irrJ.length); sumTr += _bi(s.transition_count);
      if (_bi(s.scenario_steady_state_minute) > maxSs) maxSs = _bi(s.scenario_steady_state_minute);
    }
    if (scOk && dsOk) {
      const exp = { cascade_only_job_count: sumCJ, irreversible_order_violation_job_count: sumIJ, peak_review_queue_depth_max: maxPk, persistent_queued_job_count_at_horizon: sumPers, scenario_count: BigInt(scenarios.length), total_cascade_only_queue_minutes: sumCas, total_jobs: sumJ, total_own_cause_queue_minutes: sumOwn, total_queue_job_minutes: sumTot, total_transitions: sumTr };
      for (const k of dsKeys) if (_bi(ds[k]) !== exp[k]) ce("ds." + k);
      if (ssOk && BigInt(docSs) !== maxSs) ce("docSs");
    }
  }
  let sweep = null;
  if (!_ho(art, "receipt_latency_sweep")) se("sweep");
  else sweep = art.receipt_latency_sweep;
  if (sweep !== null) {
    if (!_o(sweep)) se("sweep");
    else {
      if (!_ts(sweep.scope) || !_R_SCOPES.has(sweep.scope)) se("sw.scope");
      const deltas = _cil(sweep.deltas_minutes, "/receipt_latency_sweep/deltas_minutes", "deltas", 0, AUDIT_MAX_MINUTE, lbl, sErrs, fm);
      if (deltas && deltas.length > REPORT_MAX_LATENCY_DELTAS) se("sw.deltas");
      const sh = sweep.sweep_horizon_minute, sobs = sweep.sweep_observed_snapshot_minutes, shOk = _mi(sh, "/receipt_latency_sweep/sweep_horizon_minute", fm);
      if (!shOk || !_nn(sobs, "/receipt_latency_sweep/sweep_observed_snapshot_minutes", fm)) se("sw.hor");
      else if (_bi(sobs) !== BigInt(sh + 1)) ce("sw.obs");
      const inv = sweep.invariants_verified;
      if (!_o(inv) || ["completion_and_delay_invariant", "monotonic_queue_workload", "order_violation_irreversible", "unconfirmed_never_fabricated"].some(k => inv[k] !== true)) se("sw.inv");
      const bq = sweep.baseline_total_queue_job_minutes_at_sweep_horizon, bo = sweep.baseline_total_own_cause_queue_minutes_at_sweep_horizon, bc = sweep.baseline_total_cascade_only_queue_minutes_at_sweep_horizon;
      const baseOk = _nn(bq, "/receipt_latency_sweep/baseline_total_queue_job_minutes_at_sweep_horizon", fm) && _nn(bo, "/receipt_latency_sweep/baseline_total_own_cause_queue_minutes_at_sweep_horizon", fm) && _nn(bc, "/receipt_latency_sweep/baseline_total_cascade_only_queue_minutes_at_sweep_horizon", fm);
      if (!baseOk) se("sw.base");
      else if (_bi(bq) !== _bi(bo) + _bi(bc)) ce("sw.base");
      const rows = sweep.rows;
      if (!_ar(rows) || (deltas && rows.length !== deltas.length)) se("sw.rows");
      else if (deltas && baseOk) {
        const bBQ = _bi(bq), bBO = _bi(bo), bBC = _bi(bc);
        let prevQ = null, prevPk = null;
        for (let r = 0; r < rows.length; r++) {
          const row = rows[r], rp = "/receipt_latency_sweep/rows/" + r;
          if (!_o(row)) { se("sw.r" + r); break; }
          if (!_in(row.delta_minutes, rp + "/delta_minutes", fm)) se("sw.r" + r + "d");
          else if (_bi(row.delta_minutes) !== BigInt(deltas[r])) ce("sw.r" + r + "d");
          const net = _on(row, "net_queue_minutes_per_shifted_handoff_minute");
          if (net !== null && (!_fi(net) || net < 0)) se("sw.r" + r + "n");
          const tq = row.total_queue_job_minutes, to = row.total_own_cause_queue_minutes, tc = row.total_cascade_only_queue_minutes, eq = row.extra_queue_job_minutes_vs_baseline, eo = row.extra_own_cause_queue_minutes_vs_baseline, ec = row.extra_cascade_only_queue_minutes_vs_baseline, pk = row.peak_review_queue_depth_max;
          if (!_nn(tq, rp + "/total_queue_job_minutes", fm) || !_nn(to, rp + "/total_own_cause_queue_minutes", fm) || !_nn(tc, rp + "/total_cascade_only_queue_minutes", fm) || !_nn(eq, rp + "/extra_queue_job_minutes_vs_baseline", fm) || !_nn(pk, rp + "/peak_review_queue_depth_max", fm) || !_in(eo, rp + "/extra_own_cause_queue_minutes_vs_baseline", fm) || !_in(ec, rp + "/extra_cascade_only_queue_minutes_vs_baseline", fm)) { se("sw.r" + r); continue; }
          if (net !== null && _fi(net) && net > eq) ce("sw.r" + r + "n");
          const btq = _bi(tq), bto = _bi(to), btc = _bi(tc), beq = _bi(eq), beo = _bi(eo), bec = _bi(ec), bpk = _bi(pk);
          if (btq !== bto + btc || beq !== btq - bBQ || beo !== bto - bBO || bec !== btc - bBC || (prevQ !== null && btq < prevQ) || (prevPk !== null && bpk < prevPk)) ce("sw.r" + r);
          prevQ = btq; prevPk = bpk;
        }
      }
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: inp ? { kind: "single", sha256: inp.sha256, bytes: inp.bytes } : null, generator: gen, summary: { horizon_minute: hOk ? hMin : null, document_steady_state_minute: ssOk ? docSs : null, scenario_count: _ar(scenarios) ? scenarios.length : 0, has_latency_sweep: _o(sweep) } };
}

function _rValReviewDecision(art, lbl, fm) {
  const sErrs = [], cErrs = [], se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  if (!_k(art, _R_RD_KEYS)) se("keys");
  _cbo(art, _R_RD_FC, lbl, "fc.", sErrs);
  if (!_ts(art.decision) || !_R_RD_DECISIONS.has(art.decision) || art.reviewer !== _R_RD_REVIEWER || art.notice !== _R_RD_NOTICE || !_id(art.job_id) || !_id(art.scenario_id) || !_sh(art.queue_sha256) || !_mi(art.as_of_minute, "/as_of_minute", fm)) se("fields");
  const ev = _on(art, "evidence_recorded"), inRq = _on(art, "in_review_queue"), st = art.status;
  if ((ev !== null && !_tb(ev)) || !_tb(inRq)) se("ev/rq");
  if (!_ts(st) || !_R_ST_ASOF.has(st)) se("status");
  else if (((st === "confirmed_on_time" || st === "confirmed_late") && ev !== true) || (st === "unconfirmed" && (ev !== false || inRq !== true)) || ((st === "not_ready" || st === "pending" || st === "overdue") && (ev !== null || (st === "overdue" && inRq !== true)))) ce("status");
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: _sh(art.queue_sha256) ? { kind: "single", sha256: art.queue_sha256, bytes: null } : null, generator: null, summary: { job_id: _ts(art.job_id) ? art.job_id : null, scenario_id: _ts(art.scenario_id) ? art.scenario_id : null, decision: _ts(art.decision) ? art.decision : null, status: _ts(st) ? st : null } };
}

function _rValShifts(shifts, lbl, sErrs, fm, basePath) {
  const bp = basePath || "/parameters/shifts", sKeys = _rS("duration_minutes,end_minute,label,shift_index,start_minute"), seen = new Set(), parsed = [];
  for (let i = 0; i < shifts.length; i++) {
    const sh = shifts[i], sp = bp + "/" + i;
    if (!_o(sh) || !_ts(sh.label) || !_mi(sh.start_minute, sp + "/start_minute", fm) || !_mi(sh.end_minute, sp + "/end_minute", fm) || !_in(sh.duration_minutes, sp + "/duration_minutes", fm) || !_in(sh.shift_index, sp + "/shift_index", fm) || typeof sh.duration_minutes === "bigint" || typeof sh.shift_index === "bigint" || sh.shift_index !== i || sh.duration_minutes !== sh.end_minute - sh.start_minute || !_R_SHIFT_LBL.test(sh.label) || seen.has(sh.label) || !(0 <= sh.start_minute && sh.start_minute < sh.end_minute && sh.end_minute <= AUDIT_MAX_MINUTE)) { sErrs.push(lbl + ": sh" + i); return { ok: false, maxEnd: 0 }; }
    seen.add(sh.label); parsed.push([sh.start_minute, sh.end_minute, sh.label]);
  }
  const sorted = parsed.slice().sort((a, b) => a[0] !== b[0] ? a[0] - b[0] : (a[1] !== b[1] ? a[1] - b[1] : (a[2] < b[2] ? -1 : a[2] > b[2] ? 1 : 0)));
  let maxEnd = 0;
  for (let i = 0; i < sorted.length; i++) {
    if ((i > 0 && sorted[i][0] < sorted[i - 1][1]) || !_k(shifts[i], sKeys) || shifts[i].start_minute !== sorted[i][0] || shifts[i].end_minute !== sorted[i][1] || shifts[i].label !== sorted[i][2]) { sErrs.push(lbl + ": sh norm"); return { ok: false, maxEnd: 0 }; }
    if (sorted[i][1] > maxEnd) maxEnd = sorted[i][1];
  }
  return { ok: true, maxEnd: maxEnd };
}

function _rValReviewTriage(art, lbl, fm) {
  const sErrs = [], cErrs = [], se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  _cfc(art, lbl, sErrs);
  const inp = _cin(art, "input", lbl, sErrs, fm, false), gen = _cgn(art, "review_triage.py", lbl, sErrs);
  if (!_o(art.invariants)) se("inv");
  else _cbo(art.invariants, [["all_triage_within_declared_shifts", true], ["conservation_jobs_exact", true], ["conservation_shift_minutes_exact", true], ["no_overlapping_triage_slots", true], ["software_auto_clears_unconfirmed_or_overdue", false], ["zero_future_peeking_causal_policy", true]], lbl, "inv.", cErrs);
  const par = art.parameters;
  let rate = null, hMin = null, ssMin = null, policy = null;
  if (!_o(par)) se("par");
  else {
    if (_ts(par.policy) && _R_POL_SET.has(par.policy)) policy = par.policy; else se("pol");
    if (_rg(par.review_minutes_per_item, "/parameters/review_minutes_per_item", 1, REPORT_MAX_REVIEW_MINUTES_TRIAGE, fm)) rate = par.review_minutes_per_item; else se("rate");
    if (_mi(par.horizon_minute, "/parameters/horizon_minute", fm)) hMin = par.horizon_minute; else se("hor");
    if (_mi(par.steady_state_minute, "/parameters/steady_state_minute", fm)) ssMin = par.steady_state_minute; else se("ss");
    if (!_tb(par.horizon_truncates_events)) se("trunc");
    else if (hMin !== null && ssMin !== null && par.horizon_truncates_events !== (hMin < ssMin)) ce("trunc");
    if (!_ar(par.shifts) || par.shifts.length > REPORT_MAX_SHIFTS) se("shifts");
    else { const sr = _rValShifts(par.shifts, lbl, sErrs, fm); if (sr.ok && hMin !== null && sr.maxEnd > hMin) se("sh>hor"); }
  }
  const sum = art.summary, srs = art.shift_reports, jos = art.job_outcomes, tsch = art.triage_schedule;
  const sKeys = "audit_auto_cleared_count,ever_queued_job_count,idle_shift_minutes,irreversible_triaged_count,irreversible_untriaged_count,never_queued_job_count,organically_cleared_without_triage_count,peak_active_untriaged_depth,persistent_at_horizon_count,total_jobs,total_shift_capacity_minutes,total_triage_minutes,total_triaged_items,triaged_persistent_count,triaged_transient_churn_count,untriaged_persistent_count".split(",");
  let sumOk = _o(sum);
  if (!sumOk) se("sum");
  else {
    sumOk = _cnk(sum, "/summary", sKeys, lbl, "sum.", sErrs, fm);
    const mw = _on(sum, "max_wait_minutes"), meanW = _on(sum, "mean_wait_minutes"), util = _on(sum, "shift_utilization_pct");
    if ((mw !== null && !_mi(mw, "/summary/max_wait_minutes", fm)) || (meanW !== null && (!_fi(meanW) || meanW < 0 || meanW > AUDIT_MAX_MINUTE)) || !_fi(util) || util < 0 || util > 100) { se("sum.w"); sumOk = false; }
  }
  if (!_ar(srs) || !_ar(jos) || !_ar(tsch)) se("lists");
  if (sumOk) {
    if (_bi(sum.audit_auto_cleared_count) !== 0n) ce("auto");
    const tp = _bi(sum.triaged_persistent_count), tt = _bi(sum.triaged_transient_churn_count), up = _bi(sum.untriaged_persistent_count), oc = _bi(sum.organically_cleared_without_triage_count), eq = _bi(sum.ever_queued_job_count), nq = _bi(sum.never_queued_job_count), tj = _bi(sum.total_jobs), tti = _bi(sum.total_triaged_items), ttm = _bi(sum.total_triage_minutes), ism = _bi(sum.idle_shift_minutes), tscm = _bi(sum.total_shift_capacity_minutes);
    if (tp + tt + up + oc !== eq || eq + nq !== tj || _bi(sum.persistent_at_horizon_count) !== tp + up || tti !== tp + tt || (_ar(tsch) && BigInt(tsch.length) !== tti) || (rate !== null && ttm !== tti * BigInt(rate)) || ttm + ism !== tscm) ce("cons");
    if (_ar(jos)) {
      if (BigInt(jos.length) !== tj) ce("jos len");
      const ocCnt = { triaged_persistent: 0n, triaged_transient_churn: 0n, untriaged_persistent: 0n, organically_cleared_without_triage: 0n, never_queued: 0n };
      let badO = false;
      for (let j = 0; j < jos.length; j++) { if (!_o(jos[j]) || !_ts(jos[j].outcome) || !_R_OUTCOMES.has(jos[j].outcome)) { se("jo" + j); badO = true; break; } ocCnt[jos[j].outcome] += 1n; }
      if (!badO && (ocCnt.triaged_persistent !== tp || ocCnt.triaged_transient_churn !== tt || ocCnt.untriaged_persistent !== up || ocCnt.organically_cleared_without_triage !== oc || ocCnt.never_queued !== nq)) ce("jos part");
    }
    if (_ar(srs)) {
      if (_o(par) && _ar(par.shifts) && srs.length !== par.shifts.length) ce("srs len");
      let dS = 0n, tS = 0n, iS = 0n, srOk = true;
      for (let sIdx = 0; sIdx < srs.length; sIdx++) {
        const sr = srs[sIdx], sp = "/shift_reports/" + sIdx;
        if (!_o(sr) || !_nn(sr.duration_minutes, sp + "/duration_minutes", fm) || !_nn(sr.triage_minutes, sp + "/triage_minutes", fm) || !_nn(sr.idle_minutes, sp + "/idle_minutes", fm) || !_nn(sr.triaged_count, sp + "/triaged_count", fm) || !_ar(sr.triaged_items) || !_fi(sr.utilization_pct) || sr.utilization_pct < 0 || sr.utilization_pct > 100) { se("sr" + sIdx); srOk = false; break; }
        const bsd = _bi(sr.duration_minutes), bst = _bi(sr.triage_minutes), bsi = _bi(sr.idle_minutes), btc = _bi(sr.triaged_count);
        if (bst + bsi !== bsd || btc !== BigInt(sr.triaged_items.length) || (rate !== null && bst !== btc * BigInt(rate))) ce("sr" + sIdx);
        dS += bsd; tS += bst; iS += bsi;
      }
      if (srOk && (dS !== tscm || tS !== ttm || iS !== ism)) ce("sr sums");
    }
  }
  let pc = null;
  if (!_ho(art, "policy_comparison")) se("pc");
  else pc = art.policy_comparison;
  if (pc !== null) {
    if (!_o(pc) || !_k(pc, _R_POL_SET)) se("pc");
    else if (sumOk && policy !== null) {
      const pp = pc[policy];
      if (!_o(pp)) se("pc.p");
      else for (const k of ["triaged_persistent_count", "triaged_transient_churn_count", "untriaged_persistent_count", "organically_cleared_without_triage_count", "total_triage_minutes"]) {
        if (!_nn(pp[k], "/policy_comparison/" + policy + "/" + k, fm)) se("pc." + k);
        else if (_bi(pp[k]) !== _bi(sum[k])) ce("pc." + k);
      }
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: inp ? { kind: "single", sha256: inp.sha256, bytes: inp.bytes } : null, generator: gen, summary: { policy: policy, review_minutes_per_item: rate, horizon_minute: hMin, shift_count: _o(par) && _ar(par.shifts) ? par.shifts.length : 0 } };
}

function _rValLifecycleComparison(art, lbl, fm) {
  const sErrs = [], cErrs = [], se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  _cfc(art, lbl, sErrs);
  const bInp = _cin(art, "baseline", lbl, sErrs, fm, true), cInp = _cin(art, "candidate", lbl, sErrs, fm, true), gen = _cgn(art, "review_triage.py", lbl, sErrs);
  const ch = art.common_horizon_minute, obs = art.observed_snapshot_minutes, cjc = art.changed_job_count;
  const chOk = _mi(ch, "/common_horizon_minute", fm), obsOk = _nn(obs, "/observed_snapshot_minutes", fm), cjcOk = _nn(cjc, "/changed_job_count", fm);
  if (!chOk || !obsOk || !cjcOk) se("hor/cjc");
  if (chOk && obsOk && _bi(obs) !== BigInt(ch + 1)) ce("obs");
  if (!_o(art.invariants)) se("inv");
  else _cbo(art.invariants, [["common_horizon_enforced", true], ["software_auto_clears_unconfirmed_or_overdue", false], ["zero_fabricated_receipts", true]], lbl, "inv.", cErrs);
  const dd = art.document_deltas;
  if (!_o(dd) || !_o(dd.baseline_totals) || !_o(dd.candidate_totals) || !_o(dd.deltas)) se("dd");
  else {
    const bt = dd.baseline_totals, ct = dd.candidate_totals, dl = dd.deltas;
    for (const k of _R_CMP_DOC_KEYS) {
      if (!_nn(bt[k], "/document_deltas/baseline_totals/" + k, fm) || !_nn(ct[k], "/document_deltas/candidate_totals/" + k, fm) || !_in(dl[k], "/document_deltas/deltas/" + k, fm)) se("dd." + k);
      else if (_bi(dl[k]) !== _bi(ct[k]) - _bi(bt[k])) ce("dd." + k);
    }
    if (!_o(bt.dwell_by_reason) || !_o(ct.dwell_by_reason) || !_o(dl.dwell_by_reason)) se("dbr");
    else for (const r of AUDIT_DWELL_REASONS) {
      if (!_nn(bt.dwell_by_reason[r], "/document_deltas/baseline_totals/dwell_by_reason/" + r, fm) || !_nn(ct.dwell_by_reason[r], "/document_deltas/candidate_totals/dwell_by_reason/" + r, fm) || !_in(dl.dwell_by_reason[r], "/document_deltas/deltas/dwell_by_reason/" + r, fm)) se("dbr." + r);
      else if (_bi(dl.dwell_by_reason[r]) !== _bi(ct.dwell_by_reason[r]) - _bi(bt.dwell_by_reason[r])) ce("dbr." + r);
    }
    if (bInp && _in(bt.steady_state_minute, "/document_deltas/baseline_totals/steady_state_minute", fm) && _bi(bt.steady_state_minute) !== BigInt(art.baseline.steady_state_minute)) ce("b.ss");
    if (cInp && _in(ct.steady_state_minute, "/document_deltas/candidate_totals/steady_state_minute", fm) && _bi(ct.steady_state_minute) !== BigInt(art.candidate.steady_state_minute)) ce("c.ss");
  }
  const scs = art.scenario_comparisons;
  if (!_ar(scs)) se("scs");
  else {
    let chg = 0n;
    for (let i = 0; i < scs.length; i++) {
      const sc = scs[i], sp = "/scenario_comparisons/" + i;
      if (!_o(sc) || !_o(sc.deltas) || !_ar(sc.job_comparisons)) { se("sc" + i); continue; }
      const sb = _on(sc, "baseline"), scc = _on(sc, "candidate"), sd = sc.deltas;
      for (const k of _R_CMP_SC_KEYS) {
        const bv = sb === null ? 0 : (_o(sb) ? sb[k] : undefined), cv = scc === null ? 0 : (_o(scc) ? scc[k] : undefined);
        if (!((sb === null || (_o(sb) && _nn(bv, sp + "/baseline/" + k, fm))) && (scc === null || (_o(scc) && _nn(cv, sp + "/candidate/" + k, fm))) && _in(sd[k], sp + "/deltas/" + k, fm))) se("sc" + i + "." + k);
        else if (_bi(sd[k]) !== _bi(cv) - _bi(bv)) ce("sc" + i + "." + k);
      }
      for (const jc of sc.job_comparisons) if (_o(jc) && jc.changed === true) chg += 1n;
    }
    if (cjcOk && chg !== _bi(cjc)) ce("cjc");
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: (bInp && cInp) ? { kind: "compare", baselineSha: bInp.sha256, baselineBytes: bInp.bytes, candidateSha: cInp.sha256, candidateBytes: cInp.bytes } : null, generator: gen, summary: { common_horizon_minute: chOk ? ch : null, changed_job_count: cjcOk ? cjc : null, scenario_count: _ar(scs) ? scs.length : 0 } };
}

function _rChkEnvCell(c, cp, slaMax, lbl, sErrs, cErrs, fm) {
  if (!_o(c)) { sErrs.push(lbl + ": c"); return; }
  for (const k of "audit_py_auto_cleared_count,ever_queued_job_count,never_queued_job_count,organically_cleared_without_triage_count,receipt_delta,review_minutes_per_item,shift_duration,shift_end,shift_start,total_jobs,total_triage_minutes,triaged_persistent_count,triaged_transient_churn_count,untriaged_persistent_count".split(",")) {
    if (!_nn(c[k], cp + "/" + k, fm)) { sErrs.push(lbl + ": " + k); return; }
  }
  if (!_ts(c.policy) || !_R_POL_SET.has(c.policy)) sErrs.push(lbl + ": pol");
  const st = _bi(c.shift_start), du = _bi(c.shift_duration), en = _bi(c.shift_end), tm = _bi(c.total_triage_minutes), tp = _bi(c.triaged_persistent_count), tt = _bi(c.triaged_transient_churn_count), up = _bi(c.untriaged_persistent_count), oc = _bi(c.organically_cleared_without_triage_count), eq = _bi(c.ever_queued_job_count), nq = _bi(c.never_queued_job_count), tj = _bi(c.total_jobs);
  if (c.conservation_jobs_exact !== true || _bi(c.audit_py_auto_cleared_count) !== 0n || en !== st + du || tm > du || tm !== (tp + tt) * _bi(c.review_minutes_per_item) || tp + tt + up + oc !== eq || eq + nq !== tj) cErrs.push(lbl + ": cons");
  if (!_fi(c.shift_utilization_ratio) || c.shift_utilization_ratio < 0 || c.shift_utilization_ratio > 1) sErrs.push(lbl + ": util");
  const mw = _on(c, "max_triage_wait_minutes");
  if (mw !== null && !_nn(mw, cp + "/max_triage_wait_minutes", fm)) { sErrs.push(lbl + ": mw"); return; }
  if (((up > 0n) !== (mw === null)) || (up === 0n && tp + tt === 0n && _bi(mw) !== 0n)) cErrs.push(lbl + ": mw");
  const slaSat = _on(c, "sla_satisfied");
  if (slaMax === null) { if (slaSat !== null) cErrs.push(lbl + ": sla"); }
  else if (!_tb(slaSat)) sErrs.push(lbl + ": sla");
  else if (slaSat !== (staffingSlaSatisfied(up === 0n ? 0 : 1, (mw === null || typeof mw === "bigint") ? null : mw, slaMax) === true)) cErrs.push(lbl + ": sla");
}

function _rValStaffingEnvelope(art, lbl, fm) {
  const sErrs = [], cErrs = [], se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  _cfc(art, lbl, sErrs);
  const inp = _cin(art, "input", lbl, sErrs, fm, false), gen = _cgn(art, "staffing_envelope.py", lbl, sErrs);
  if (!_o(art.invariants)) se("inv");
  else _cbo(art.invariants, [["all_cells_four_way_job_conservation_exact", true], ["all_cells_zero_audit_py_auto_clear", true], ["audit_py_single_interval_contiguity_verified", true], ["common_horizon_enforced", true], ["receipt_shifting_never_clamps_above_max_minute", true], ["software_auto_clears_unconfirmed_or_overdue", false], ["zero_fabricated_receipts", true]], lbl, "inv.", cErrs);
  const par = art.parameters;
  let parOk = true, gridProd = 0, slaMax = null;
  if (!_o(par)) { se("par"); parOk = false; }
  else {
    const starts = _cil(par.shift_starts, "/parameters/shift_starts", "ss", 0, AUDIT_MAX_MINUTE, lbl, sErrs, fm);
    const durs = _cil(par.shift_durations, "/parameters/shift_durations", "sd", 1, AUDIT_MAX_MINUTE, lbl, sErrs, fm);
    const rates = _cil(par.review_minutes, "/parameters/review_minutes", "rm", REPORT_MIN_REVIEW_MINUTES_ENVELOPE, REPORT_MAX_REVIEW_MINUTES_ENVELOPE, lbl, sErrs, fm);
    const deltas = _cil(par.receipt_deltas, "/parameters/receipt_deltas", "rd", 0, AUDIT_MAX_MINUTE, lbl, sErrs, fm);
    const pols = par.policies;
    if (!_ar(pols) || !pols.length || pols.some(p => !_ts(p) || !_R_POL_SET.has(p)) || new Set(pols).size !== pols.length || !_ea(pols, _R_POLICIES.filter(p => pols.indexOf(p) !== -1)) || !_ts(par.receipt_scope) || !_R_SCOPES.has(par.receipt_scope)) { se("pol/sc"); parOk = false; }
    if (!_ho(par, "sla_max_wait") || (par.sla_max_wait !== null && !_mi(par.sla_max_wait, "/parameters/sla_max_wait", fm))) { se("sla"); parOk = false; } else slaMax = par.sla_max_wait;
    const hmOk = _mi(par.horizon_minute, "/parameters/horizon_minute", fm), mssOk = _mi(par.max_steady_state_minute, "/parameters/max_steady_state_minute", fm);
    if (!hmOk || !mssOk || !_tb(par.horizon_truncates_events)) { se("hor"); parOk = false; }
    else if (par.horizon_truncates_events !== (par.horizon_minute < par.max_steady_state_minute)) ce("trunc");
    if (!_rg(par.max_grid_cells, "/parameters/max_grid_cells", REPORT_MAX_GRID_CELLS, REPORT_MAX_GRID_CELLS, fm) || !_rg(par.max_scenario_cells, "/parameters/max_scenario_cells", REPORT_MAX_SCENARIO_CELLS, REPORT_MAX_SCENARIO_CELLS, fm)) { se("maxc"); parOk = false; }
    if (!starts || !durs || !rates || !deltas) parOk = false;
    else if (parOk) {
      if (starts[starts.length - 1] + durs[durs.length - 1] > AUDIT_MAX_MINUTE || (hmOk && starts[starts.length - 1] + durs[durs.length - 1] > par.horizon_minute)) { se("sh>hor"); parOk = false; }
      gridProd = deltas.length * rates.length * starts.length * durs.length * pols.length;
      if (gridProd > REPORT_MAX_GRID_CELLS || !_nn(par.grid_cell_count, "/parameters/grid_cell_count", fm)) { se("grid"); parOk = false; }
      else if (_bi(par.grid_cell_count) !== BigInt(gridProd)) ce("grid");
    }
  }
  const sum = art.summary, doc = art.document, scs = art.scenarios;
  if (!_o(sum)) se("sum");
  else { _cnk(sum, "/summary", _R_DIFF_SE_SUM.concat(["audit_py_auto_cleared_total"]), lbl, "sum.", sErrs, fm); if (!_pe(sum.audit_py_auto_cleared_total, 0n)) ce("auto"); }
  if (!_o(doc) || !_ar(doc.cells)) se("doc.cells");
  if (!_ar(scs) || !scs.length) se("scs");
  if (parOk && _o(doc) && _ar(doc.cells)) {
    if (doc.cells.length !== gridProd) ce("doc len");
    if (doc.cells.length <= REPORT_MAX_GRID_CELLS) for (let i = 0; i < doc.cells.length; i++) _rChkEnvCell(doc.cells[i], "/document/cells/" + i, slaMax, lbl + "/d" + i, sErrs, cErrs, fm);
  }
  if (parOk && _ar(scs) && scs.length) {
    const scTot = gridProd * scs.length;
    if (scTot > REPORT_MAX_SCENARIO_CELLS) { se("scTot"); parOk = false; }
    else if (_o(sum)) {
      if (!_pe(sum.scenario_count, BigInt(scs.length)) || !_pe(sum.grid_cell_count, BigInt(gridProd)) || !_pe(sum.evaluated_scenario_cell_count, BigInt(scTot))) ce("sum cnt");
      for (let s = 0; s < scs.length; s++) {
        const sc = scs[s];
        if (!_o(sc) || !_ar(sc.cells)) { se("sc" + s); continue; }
        if (sc.cells.length !== gridProd) ce("sc" + s + " len");
        if (sc.cells.length <= REPORT_MAX_GRID_CELLS) for (let c = 0; c < sc.cells.length; c++) _rChkEnvCell(sc.cells[c], "/scenarios/" + s + "/cells/" + c, slaMax, lbl + "/s" + s + "c" + c, sErrs, cErrs, fm);
      }
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: inp ? { kind: "single", sha256: inp.sha256, bytes: inp.bytes } : null, generator: gen, summary: { grid_cell_count: gridProd, scenario_count: _ar(scs) ? scs.length : 0, sla_max_wait: slaMax } };
}

function _rValLocalReceipt(art, lbl, fm) {
  const sErrs = [], cErrs = [], se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  if (Object.keys(art).some(k => !_R_LI_KEYS.has(k))) se("unk");
  _cbo(art, _R_LI_FC, lbl, "fc.", sErrs);
  for (const f of _R_LI_OPT_FALSE) if (_ho(art, f) && art[f] !== false) se(f);
  if (!_ar(art.authorizes) || art.authorizes.length || art.bg_gates_status !== "BG-001..015 UNRESOLVED" || _vn(art.source_name, "src")) se("hdr");
  const shaOk = _sh(art.input_sha256), bytesOk = _nn(art.input_bytes, "/input_bytes", fm), asOk = _mi(art.as_of_minute, "/as_of_minute", fm), cmOk = _mi(art.compare_from_minute, "/compare_from_minute", fm), ssOk = _mi(art.steady_state_minute, "/steady_state_minute", fm), mdOk = _nn(art.max_queue_depth, "/max_queue_depth", fm), tqOk = _nn(art.total_queue_job_minutes, "/total_queue_job_minutes", fm);
  if (!shaOk || !bytesOk || !_id(art.scenario) || !asOk || !cmOk || !ssOk || !mdOk || !tqOk) se("fields");
  const rq = art.review_queue, rqOk = _ar(rq) && !rq.some(x => !_id(x)) && new Set(rq).size === rq.length;
  if (!rqOk) se("rq");
  const issues = _cdp(art.dependency_issues, lbl, sErrs);
  if (asOk && cmOk && art.compare_from_minute > art.as_of_minute) ce("cmp>as");
  if (ssOk && mdOk && tqOk) {
    const bM = _bi(art.max_queue_depth), bT = _bi(art.total_queue_job_minutes);
    if ((bM === 0n && bT !== 0n) || (bM > 0n && bT < bM) || bT > bM * BigInt(art.steady_state_minute + 1)) ce("bounds");
  }
  if (rqOk) {
    if (mdOk && BigInt(rq.length) > _bi(art.max_queue_depth)) ce("rq>md");
    _crq(art.review_queue_changes, rq, lbl, sErrs, cErrs);
    if (issues) { const rs = new Set(rq); for (const i of issues) if (!rs.has(i.job_id)) ce("dep!rq"); }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: (shaOk && bytesOk) ? { kind: "single", sha256: art.input_sha256, bytes: art.input_bytes } : null, generator: null, summary: { scenario: _ts(art.scenario) ? art.scenario : null, as_of_minute: asOk ? art.as_of_minute : null, compare_from_minute: cmOk ? art.compare_from_minute : null, steady_state_minute: ssOk ? art.steady_state_minute : null } };
}

function _rValBundleExport(a, lbl, fm) {
  const sErrs = [], cErrs = [], se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  if (fm.size > 0) se("float");
  if (!_k(a, _R_EXP_KEYS)) se("keys");
  _cfc(a, lbl, sErrs); _cgx(a.generator, "artifact_bundle_export.py", false, lbl, "gen", sErrs);
  _crr(a.repo_root, "artifact_bundle_export.py", lbl, sErrs); _cno(a.notes, lbl, sErrs);
  const chkH = (o, ks, pf, isB) => {
    if (!_o(o) || !_k(o, ks) || _vf(o.name, pf) || !_sh(o.sha256) || !_rg(o.bytes, "/" + pf.replace(/\./g, "/") + "/bytes", 0, AUDIT_MAX_LOG_BYTES, fm) || (o.copied_as !== null && _vf(o.copied_as, pf)) || (isB && !_tb(o.shares_primary_bytes))) { se(pf); return null; }
    return o;
  };
  const inp = a.inputs;
  let hO = null, bO = null, bOk = false;
  if (!_o(inp) || !_k(inp, _R_EXP_IKEYS)) se("inputs");
  else {
    hO = chkH(inp.handoffs, _R_EXP_IHKEYS, "inputs.handoffs", false);
    if (inp.baseline === null) bOk = true;
    else {
      bO = chkH(inp.baseline, _R_EXP_IBKEYS, "inputs.baseline", true); bOk = bO !== null;
      if (bO && hO && (bO.shares_primary_bytes !== (bO.sha256 === hO.sha256) || (bO.shares_primary_bytes && bO.bytes !== hO.bytes))) ce("shares_primary");
    }
  }
  const o = a.options;
  let optOk = false, optIH = null, optDec = false;
  if (!_o(o) || !_k(o, _R_EXP_OKEYS)) se("options");
  else {
    let ok = true;
    const asOk = o.as_of_minute === null || _mi(o.as_of_minute, "/options/as_of_minute", fm), cmOk = o.compare_from_minute === null || _mi(o.compare_from_minute, "/options/compare_from_minute", fm);
    if (!asOk || !cmOk || (o.compare_from_minute !== null && o.as_of_minute === null)) { se("opt as_of"); ok = false; }
    if (asOk && cmOk && o.compare_from_minute !== null && o.as_of_minute !== null && o.compare_from_minute > o.as_of_minute) ce("cmp>as_of");
    const dn = (o.decision === null ? 1 : 0) + (o.decision_job_id === null ? 1 : 0) + (o.decision_as_of_minute === null ? 1 : 0);
    if (dn === 0) { optDec = true; if (!_ts(o.decision) || !_R_RD_DECISIONS.has(o.decision) || !_id(o.decision_job_id) || !_mi(o.decision_as_of_minute, "/options/decision_as_of_minute", fm)) { se("opt dec"); ok = false; } }
    else if (dn !== 3) { se("opt dec3"); ok = false; }
    const hOk = o.horizon_minute === null || _rg(o.horizon_minute, "/options/horizon_minute", 1, AUDIT_MAX_MINUTE, fm);
    if (_tb(o.include_handoffs)) optIH = o.include_handoffs;
    if (!_mi(o.doc_steady_state_minute, "/options/doc_steady_state_minute", fm) || !hOk || !_tb(o.include_handoffs) || !_ts(o.triage_policy) || !_R_POL_SET.has(o.triage_policy) || !_rg(o.triage_review_minutes, "/options/triage_review_minutes", 1, REPORT_MAX_REVIEW_MINUTES_TRIAGE, fm)) { se("opt core"); ok = false; }
    const wMax = (hOk && o.horizon_minute !== null) ? o.horizon_minute : AUDIT_MAX_MINUTE;
    if (!_ar(o.triage_shifts) || o.triage_shifts.length > REPORT_MAX_SHIFTS) { se("opt sh"); ok = false; }
    else { const sr = _rValShifts(o.triage_shifts, lbl, sErrs, fm, "/options/triage_shifts"); if (!sr.ok || sr.maxEnd > wMax) { if (sr.ok) se("sh>hor"); ok = false; } }
    const il = (k, lo, hi) => _cil(o[k], "/options/" + k, k, lo, hi, lbl, sErrs, fm);
    const qld = il("queue_lifecycle_latency_deltas", 0, AUDIT_MAX_MINUTE);
    if (!qld || qld.length > REPORT_MAX_LATENCY_DELTAS) { if (qld) se("qld"); ok = false; }
    const ep = o.envelope_policies;
    if (!_ar(ep) || !ep.length || ep.some(p => !_ts(p) || !_R_POL_SET.has(p)) || new Set(ep).size !== ep.length || !_ea(ep, _R_POLICIES.filter(p => ep.indexOf(p) !== -1)) || !_ts(o.envelope_receipt_scope) || !_R_SCOPES.has(o.envelope_receipt_scope) || (o.envelope_sla_max_wait !== null && !_mi(o.envelope_sla_max_wait, "/options/envelope_sla_max_wait", fm))) { se("opt env"); ok = false; }
    const es = il("envelope_shift_starts", 0, AUDIT_MAX_MINUTE), ed = il("envelope_shift_durations", 1, AUDIT_MAX_MINUTE), er = il("envelope_review_minutes", REPORT_MIN_REVIEW_MINUTES_ENVELOPE, REPORT_MAX_REVIEW_MINUTES_ENVELOPE), el2 = il("envelope_receipt_deltas", 0, AUDIT_MAX_MINUTE);
    if (!es || !ed || !er || !el2) ok = false;
    else if (ok && (es[es.length - 1] + ed[ed.length - 1] > wMax || es.length * ed.length * er.length * el2.length * ep.length > REPORT_MAX_GRID_CELLS)) { se("env bnd"); ok = false; }
    optOk = ok;
  }
  const bun = a.bundle;
  let bunOk = false, rCnt = null;
  if (!_o(bun) || !_k(bun, _R_EXP_BKEYS)) se("bundle");
  else {
    let ok = true;
    if (bun.receipt_excluded_from_out_dir !== true) { se("b.excl"); ok = false; }
    if (!_tb(bun.include_handoffs)) { se("b.ih"); ok = false; }
    else if (optIH !== null && bun.include_handoffs !== optIH) ce("inc_h");
    const cOk = _rg(bun.report_file_count, "/bundle/report_file_count", 0, REPORT_MAX_ARTIFACTS, fm) && _rg(bun.handoff_file_count, "/bundle/handoff_file_count", 0, REPORT_MAX_ARTIFACTS, fm) && _rg(bun.total_file_count, "/bundle/total_file_count", 0, REPORT_MAX_ARTIFACTS, fm) && _rg(bun.total_bytes, "/bundle/total_bytes", 0, REPORT_MAX_BUNDLE_BYTES, fm);
    if (!cOk) { se("b.cnt"); ok = false; } else rCnt = bun.report_file_count;
    const fs = bun.files;
    if (!_ar(fs) || !fs.length || fs.length > REPORT_MAX_ARTIFACTS) { se("b.files"); ok = false; }
    else {
      const seenLo = new Set(), rF = [], hF = [], bF = [];
      let sumB = 0n, fOk = true;
      for (let i = 0; i < fs.length; i++) {
        const f = fs[i];
        if (!_o(f) || !_k(f, _R_EXP_FKEYS) || _vf(f.name, "f") || !_ts(f.role) || !_R_EXP_ROLES.has(f.role) || !_sh(f.sha256) || !_rg(f.bytes, "/bundle/files/" + i + "/bytes", 0, f.role === "report" ? REPORT_MAX_ARTIFACT_BYTES : AUDIT_MAX_LOG_BYTES, fm)) { se("f" + i); fOk = false; continue; }
        if (f.role === "report") { if (_R_EXP_RMAP[f.name] !== f.schema) { se("f" + i + "m"); fOk = false; continue; } rF.push(f); }
        else { if (f.schema !== AUDIT_SCHEMA_ID || _R_EXP_RES_LO.has(f.name.toLowerCase())) { se("f" + i + "h"); fOk = false; continue; } (f.role === "handoffs" ? hF : bF).push(f); }
        const lo = f.name.toLowerCase(); if (seenLo.has(lo)) ce("dup " + f.name);
        seenLo.add(lo); sumB += _bi(f.bytes);
      }
      if (!fOk) ok = false;
      else {
        if (cOk && (bun.report_file_count !== rF.length || bun.handoff_file_count !== hF.length + bF.length || bun.total_file_count !== fs.length || bun.total_file_count !== bun.report_file_count + bun.handoff_file_count || sumB !== _bi(bun.total_bytes))) ce("b.sum");
        const rN = new Set(rF.map(x => x.name));
        if (_R_EXP_REQ_FILES.some(rn => !rN.has(rn)) || (optOk && rN.has("03-review-decision.json") !== optDec) || (bOk && rN.has("05-lifecycle-comparison.json") !== (bO !== null))) ce("rset");
        if (_tb(bun.include_handoffs) && hO && bOk) {
          if (!bun.include_handoffs) { if (hF.length || bF.length || hO.copied_as !== null || (bO && bO.copied_as !== null)) ce("noh"); }
          else {
            if (hF.length !== 1 || hO.copied_as !== hF[0].name || hF[0].sha256 !== hO.sha256 || hF[0].bytes !== hO.bytes) ce("ph");
            if (!bO) { if (bF.length) ce("exb"); }
            else if (bO.shares_primary_bytes) { if (bF.length || !hF.length || bO.copied_as !== hF[0].name) ce("shb"); }
            else if (bF.length !== 1 || bO.copied_as !== bF[0].name || bF[0].sha256 !== bO.sha256 || bF[0].bytes !== bO.bytes) ce("bh");
          }
        }
      }
    }
    bunOk = ok;
  }
  const sv = a.self_verification;
  if (!_o(sv) || !_k(sv, _R_EXP_SVKEYS)) se("sv");
  else {
    const svOk = _tb(sv.valid) && _tb(sv.unsafe_io) && _rg(sv.error_count, "/self_verification/error_count", 0, REPORT_MAX_ERRORS, fm) && _rg(sv.artifact_count, "/self_verification/artifact_count", 0, REPORT_MAX_ARTIFACTS, fm) && _rg(sv.verified_artifact_count, "/self_verification/verified_artifact_count", 0, REPORT_MAX_ARTIFACTS, fm) && _rg(sv.replayed_artifact_count, "/self_verification/replayed_artifact_count", 0, REPORT_MAX_ARTIFACTS, fm);
    if (!svOk) se("sv.f");
    const cOk = _cvc(sv.checks, lbl, "sv.chk", sErrs), lOk = _cvl(sv.lineage, "/self_verification/lineage", lbl, "sv.lin", sErrs, fm);
    _cgx(sv.verifier_generator, "artifact_bundle_verify.py", false, lbl, "vgen", sErrs);
    if (svOk && (sv.valid !== true || sv.unsafe_io !== false || sv.error_count !== 0 || (rCnt !== null && (sv.artifact_count !== rCnt || sv.verified_artifact_count !== rCnt || sv.replayed_artifact_count !== rCnt)))) ce("sv.cnt");
    if (cOk && (_R_VCHK_KEYS.slice(0, 9).some(k => sv.checks[k] !== "pass") || sv.checks.explorer_html === "fail")) ce("sv.chk");
    if (lOk && hO && bOk && rCnt !== null) {
      const sl = sv.lineage, okB = bO ? (sl.baseline_sha256 === bO.sha256 && sl.candidate_sha256 === hO.sha256 && sl.compare_artifact_count === 1 && sl.single_source_artifact_count === rCnt - 1) : (sl.baseline_sha256 === null && sl.candidate_sha256 === null && sl.compare_artifact_count === 0 && sl.single_source_artifact_count === rCnt);
      if (sl.primary_handoffs_sha256 !== hO.sha256 || sl.primary_handoffs_bytes !== hO.bytes || sl.expect_handoffs_sha256 !== hO.sha256 || !okB) ce("sv.lin");
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: (hO && bOk) ? { kind: "export", sha256: hO.sha256, bytes: hO.bytes, baselineSha: bO ? bO.sha256 : null, baselineBytes: bO ? bO.bytes : null } : null, generator: _o(a.generator) && _sh(a.generator.sha256) ? { name: a.generator.name, sha256: a.generator.sha256 } : null, summary: { report_file_count: rCnt, include_handoffs: bunOk ? bun.include_handoffs : null, codrop_matches: null } };
}

const _cid = (o, p, l, se, ce, fm, z) => {
  if (!_o(o) || !_k(o, _R_DIFF_IDKEYS) || !_in(o.before, p + "/before", fm) || !_in(o.after, p + "/after", fm) || !_in(o.delta, p + "/delta", fm)) { se.push(l + ": id"); return; }
  const d = _bi(o.after) - _bi(o.before); if (_bi(o.delta) !== d || (z && d !== 0n)) ce.push(l + ": id");
};
const _cnid = (o, p, l, se, ce, fm, z) => {
  if (!_o(o) || !_k(o, _R_DIFF_NIDKEYS) || !_ts(o.transition) || (o.before !== null && !_in(o.before, p + "/before", fm)) || (o.after !== null && !_in(o.after, p + "/after", fm)) || (o.delta !== null && !_in(o.delta, p + "/delta", fm))) { se.push(l + ": nid"); return; }
  const b = o.before, a = o.after, et = b === null && a === null ? "unchanged" : b === null ? "null_to_value" : a === null ? "value_to_null" : (_bi(b) === _bi(a) ? "unchanged" : "changed"), ed = b !== null && a !== null ? _bi(a) - _bi(b) : null;
  if (o.transition !== et || (ed === null ? o.delta !== null : (o.delta === null || _bi(o.delta) !== ed)) || (z && o.transition !== "unchanged")) ce.push(l + ": nid");
};
const _cvcv = (o, l, se, ce, z) => { if (!_o(o) || !_k(o, _R_DIFF_VCKEYS) || !_tb(o.changed) || (o.before !== null && !_ts(o.before) && !_tb(o.before)) || (o.after !== null && !_ts(o.after) && !_tb(o.after))) { se.push(l + ": vc"); return; } if (o.changed !== (o.before !== o.after) || (z && o.changed)) ce.push(l + ": vc"); };
const _csd = (o, l, se, ce, z) => { if (!_o(o) || !_k(o, _R_DIFF_SDKEYS) || !_ar(o.added) || !_ar(o.removed)) { se.push(l + ": sd"); return; } if (z && (o.added.length || o.removed.length)) ce.push(l + ": sd"); };
const _cidm = (m, ks, p, l, se, ce, fm, z) => { if (!_o(m) || !_k(m, new Set(ks))) { se.push(l + ": map"); return; } for (const k of ks) _cid(m[k], p + "/" + k, l + "." + k, se, ce, fm, z); };

function _rChkDiffSchema(sc, sd, ie, p, lbl, sErrs, cErrs, fm) {
  const st = ie.status, se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  if (!_o(sd)) { se(sc); return; }
  if (sd.status !== st) ce(sc + ".st");
  if (st === "absent") { if (!_k(sd, _rS("status"))) se("abs"); return; }
  if (st === "added" || st === "removed") { if (!_k(sd, _rS("after_sha256,before_sha256,status"))) { se(st); return; } if (sd.before_sha256 !== ie.before_sha256 || sd.after_sha256 !== ie.after_sha256) ce(st); return; }
  const z = st === "identical";
  const ids = (o, ks, bp) => { for (const k of ks.split(",")) _cid(o[k], bp + "/" + k, lbl + "/" + k, sErrs, cErrs, fm, z); };
  const nids = (o, ks, bp) => { for (const k of ks.split(",")) _cnid(o[k], bp + "/" + k, lbl + "/" + k, sErrs, cErrs, fm, z); };
  const vcs = (o, ks) => { for (const k of ks.split(",")) _cvcv(o[k], lbl + "/" + k, sErrs, cErrs, z); };
  const sds = (o, ks) => { for (const k of ks.split(",")) _csd(o[k], lbl + "/" + k, sErrs, cErrs, z); };
  if (sc === REPORT_SCHEMA_STRICT_AUDIT) {
    if (!_k(sd, _rS("as_of_minute,compare_from_minute,scenario_changes,scenarios,status,total_dependency_issues,total_review_queue_count"))) { se("sa"); return; }
    nids(sd, "as_of_minute,compare_from_minute,total_review_queue_count", p); ids(sd, "total_dependency_issues", p); sds(sd, "scenario_changes");
    if (!_ar(sd.scenarios)) se("sa.sc"); else if (z && sd.scenarios.some((x, i) => _o(x) && (!_in(x.job_count_delta, p + "/scenarios/" + i + "/job_count_delta", fm) || _bi(x.job_count_delta) !== 0n || (_ar(x.job_transitions) && x.job_transitions.length)))) ce("sa.id");
  } else if (sc === REPORT_SCHEMA_QUEUE_LIFECYCLE) {
    if (!_k(sd, _rS("document_summary_deltas,dwell_by_reason_deltas,horizon_minute,receipt_latency_sweep,scenario_changes,scenarios,status,steady_state_minute"))) { se("ql"); return; }
    ids(sd, "horizon_minute,steady_state_minute", p); sds(sd, "scenario_changes");
    _cidm(sd.document_summary_deltas, _R_DIFF_QL_DS, p + "/document_summary_deltas", lbl + "/ds", sErrs, cErrs, fm, z);
    _cidm(sd.dwell_by_reason_deltas, AUDIT_DWELL_REASONS, p + "/dwell_by_reason_deltas", lbl + "/dbr", sErrs, cErrs, fm, z);
    if (!_ar(sd.scenarios) || !_o(sd.receipt_latency_sweep)) se("ql.s"); else if (z && sd.receipt_latency_sweep.status !== "absent" && sd.receipt_latency_sweep.status !== "present") ce("ql.sw");
  } else if (sc === REPORT_SCHEMA_REVIEW_DECISION) {
    if (!_k(sd, _rS("as_of_minute,decision,evidence_recorded,in_review_queue,job_id,job_status,queue_sha256,scenario_id,status"))) { se("rd"); return; }
    ids(sd, "as_of_minute", p); vcs(sd, "decision,evidence_recorded,in_review_queue,job_id,job_status,queue_sha256,scenario_id");
  } else if (sc === REPORT_SCHEMA_REVIEW_TRIAGE) {
    if (!_k(sd, _rS("job_changes,job_outcome_transitions,outcome_count_deltas,parameters_diff,policy_comparison,shift_changes,shift_deltas,status,summary_deltas"))) { se("rt"); return; }
    sds(sd, "job_changes,shift_changes");
    if (!_ar(sd.job_outcome_transitions) || !_ar(sd.shift_deltas) || !_o(sd.policy_comparison)) se("rt.s"); else if (z && sd.job_outcome_transitions.length) ce("rt.tr");
    _cidm(sd.outcome_count_deltas, _R_DIFF_RT_OC, p + "/outcome_count_deltas", lbl + "/oc", sErrs, cErrs, fm, z);
    if (!_o(sd.summary_deltas) || !_k(sd.summary_deltas, new Set(_R_DIFF_RT_SUM.concat(["max_wait_minutes"])))) se("rt.sum");
    else { for (const k of _R_DIFF_RT_SUM) _cid(sd.summary_deltas[k], p + "/summary_deltas/" + k, lbl + "/" + k, sErrs, cErrs, fm, z); _cnid(sd.summary_deltas.max_wait_minutes, p + "/summary_deltas/max_wait_minutes", lbl + "/mw", sErrs, cErrs, fm, z); }
    const pd = sd.parameters_diff;
    if (!_o(pd) || !_k(pd, _rS("horizon_minute,policy,review_minutes_per_item,shift_count,shifts_changed,steady_state_minute"))) se("rt.p");
    else { ids(pd, "horizon_minute,review_minutes_per_item,shift_count,steady_state_minute", p + "/parameters_diff"); vcs(pd, "policy"); if (!_tb(pd.shifts_changed)) se("shc"); else if (z && pd.shifts_changed) ce("shc"); }
  } else if (sc === REPORT_SCHEMA_LIFECYCLE_COMPARISON) {
    if (!_k(sd, _rS("baseline_linkage,candidate_linkage,changed_job_count,common_horizon_minute,document_deltas_shift,dwell_by_reason_deltas_shift,status"))) { se("lc"); return; }
    ids(sd, "changed_job_count,common_horizon_minute", p);
    for (const lk of ["baseline_linkage", "candidate_linkage"]) { const lo = sd[lk]; if (!_o(lo) || !_k(lo, _rS("after_sha256,before_sha256,changed")) || !_sh(lo.before_sha256) || !_sh(lo.after_sha256) || !_tb(lo.changed)) se(lk); else if (lo.changed !== (lo.before_sha256 !== lo.after_sha256) || (z && lo.changed)) ce(lk); }
    _cidm(sd.document_deltas_shift, _R_CMP_DOC_KEYS, p + "/document_deltas_shift", lbl + "/lds", sErrs, cErrs, fm, z);
    _cidm(sd.dwell_by_reason_deltas_shift, AUDIT_DWELL_REASONS, p + "/dwell_by_reason_deltas_shift", lbl + "/ldbr", sErrs, cErrs, fm, z);
  } else if (sc === REPORT_SCHEMA_STAFFING_ENVELOPE) {
    if (!_k(sd, _rS("frontier_shifts,matched_cell_diffs,parameters_diff,status,summary_deltas"))) { se("se"); return; }
    _cidm(sd.summary_deltas, _R_DIFF_SE_SUM, p + "/summary_deltas", lbl + "/ses", sErrs, cErrs, fm, z);
    const pd = sd.parameters_diff;
    if (!_o(pd) || !_k(pd, _rS("grid_cell_count,horizon_minute,max_steady_state_minute,policies_diff,receipt_deltas_diff,receipt_scope,review_minutes_diff,shift_durations_diff,shift_starts_diff,sla_max_wait"))) se("se.p");
    else { ids(pd, "grid_cell_count,horizon_minute,max_steady_state_minute", p + "/parameters_diff"); nids(pd, "sla_max_wait", p + "/parameters_diff"); vcs(pd, "receipt_scope"); sds(pd, "policies_diff,receipt_deltas_diff,review_minutes_diff,shift_durations_diff,shift_starts_diff"); }
    const mc = sd.matched_cell_diffs, mk = "changed_cell_count,matched_cell_count,sla_false_to_true_count,sla_true_to_false_count".split(",");
    if (!_o(mc) || !_k(mc, _rS("changed_cell_count,changed_cells,matched_cell_count,sla_false_to_true_count,sla_true_to_false_count")) || !_ar(mc.changed_cells)) se("se.mc");
    else if (_cnk(mc, p + "/matched_cell_diffs", mk, lbl, "mc.", sErrs, fm) && (_bi(mc.changed_cell_count) !== _bi(mc.changed_cells.length) || _bi(mc.changed_cell_count) > _bi(mc.matched_cell_count) || (z && (_bi(mc.changed_cell_count) !== 0n || _bi(mc.sla_false_to_true_count) !== 0n || _bi(mc.sla_true_to_false_count) !== 0n)))) ce("se.mc");
    if (!_ar(sd.frontier_shifts)) se("se.fr");
  } else if (sc === REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT) {
    if (!_k(sd, _rS("as_of_minute,compare_from_minute,dependency_issue_count,max_queue_depth,review_queue_diff,scenario,source_name,status,steady_state_minute,total_queue_job_minutes"))) { se("li"); return; }
    ids(sd, "as_of_minute,compare_from_minute,dependency_issue_count,max_queue_depth,steady_state_minute,total_queue_job_minutes", p); vcs(sd, "scenario,source_name");
    const rq = sd.review_queue_diff;
    if (!_o(rq) || !_k(rq, _rS("count_delta,entered,exited")) || !_in(rq.count_delta, p + "/review_queue_diff/count_delta", fm) || !_ar(rq.entered) || !_ar(rq.exited)) se("li.rq");
    else if (_bi(rq.count_delta) !== _bi(rq.entered.length - rq.exited.length) || (z && (rq.entered.length || rq.exited.length || _bi(rq.count_delta) !== 0n))) ce("li.rq");
  }
}

function _rValDiffSum(sum, bp, lbl, sErrs, fm, allowNullId) {
  if (!_o(sum) || !_k(sum, _R_DIFF_SKEYS)) { sErrs.push(lbl + ": sum"); return false; }
  let ok = _cnk(sum, bp, _R_DIFF_SCKS, lbl, "sum.", sErrs, fm);
  if (allowNullId ? (sum.identical !== null && !_tb(sum.identical)) : !_tb(sum.identical)) { sErrs.push(lbl + ": sum.id"); ok = false; }
  return ok;
}

function _rValBundleMeta(bm, bp, tag, lbl, optOk, opt, isSer, expIdx, sErrs, cErrs, fm) {
  const se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  if (!_o(bm) || !_k(bm, isSer ? _R_SER_BMKEYS : _R_DIFF_BMKEYS)) { se(tag); return false; }
  let ok = _rg(bm.artifact_count, bp + "/artifact_count", 0, REPORT_MAX_ARTIFACTS, fm) && _rg(bm.handoff_file_count, bp + "/handoff_file_count", 0, REPORT_MAX_ARTIFACTS, fm) && _tb(bm.unsafe_io) && _tb(bm.verified) && _ar(bm.schemas) && bm.schemas.every(x => _ts(x) && _R_ANALYTICAL.has(x)) && new Set(bm.schemas).size === bm.schemas.length;
  if (isSer && (!_rg(bm.index, bp + "/index", 0, REPORT_MAX_SERIES_BUNDLES - 1, fm) || bm.index !== expIdx || !_ts(bm.label) || !_R_SER_LBL.test(bm.label) || bm.label === "." || bm.label === "..")) ok = false;
  if (!ok) se(tag);
  if (bm.checks !== null && !_cvc(bm.checks, lbl, tag, sErrs)) ok = false;
  if (bm.lineage !== null && !_cvl(bm.lineage, bp + "/lineage", lbl, tag, sErrs, fm)) ok = false;
  if (!ok) return false;
  if (bm.artifact_count !== bm.schemas.length) ce(tag);
  const hasGenSc = bm.schemas.some(sc => sc !== REPORT_SCHEMA_REVIEW_DECISION && sc !== REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT);
  if (bm.verified && (bm.unsafe_io || !bm.checks || !bm.lineage || _R_VCHK_KEYS.slice(0, 7).some(k => bm.checks[k] !== "pass") || bm.checks.generator_provenance === "fail" || bm.checks.deterministic_replay === "fail" || bm.checks.explorer_html === "fail" || (optOk && opt.check_generator_sha256 && hasGenSc && bm.checks.generator_provenance !== "pass") || (optOk && opt.replay && bm.checks.deterministic_replay !== "pass") || bm.lineage.single_source_artifact_count + bm.lineage.compare_artifact_count !== bm.artifact_count)) ce(tag + ".v");
  return true;
}

function _rValPairBlock(d, sum, sumOk, blkPfx, bMeta, aMeta, lbl, sErrs, cErrs, fm) {
  const se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  if (!_tb(d.identical)) se("d.id");
  const inv = d.schema_inventory;
  let invOk = false, hldOk = false, gdOk = false, regOk = false, impOk = false;
  let cmpC = 0, idC = 0, chgC = 0, addC = 0, remC = 0, hAnyChg = false;
  if (!_o(inv) || !_k(inv, _R_ANALYTICAL)) se("inv");
  else {
    let ok = true;
    const bSet = bMeta ? new Set(bMeta.schemas) : null, aSet = aMeta ? new Set(aMeta.schemas) : null;
    for (const sc of REPORT_ANALYTICAL_SCHEMAS) {
      const ie = inv[sc], ip = blkPfx + "/schema_inventory/" + _ep(sc);
      if (!_o(ie) || !_k(ie, _R_DIFF_IKEYS) || !_ts(ie.status) || !_R_DIFF_ISTS.has(ie.status)) { se("inv"); ok = false; continue; }
      const st = ie.status, bH = st === "removed" || st === "identical" || st === "changed", aH = st === "added" || st === "identical" || st === "changed";
      let eOk = true;
      if (bH) { if (!_rg(ie.before_bytes, ip + "/before_bytes", 0, REPORT_MAX_ARTIFACT_BYTES, fm) || !_sh(ie.before_sha256) || _vf(ie.before_name, "bn")) { se("inv.b"); eOk = false; } }
      else if (ie.before_bytes !== null || ie.before_sha256 !== null || ie.before_name !== null) ce("inv.bn");
      if (aH) { if (!_rg(ie.after_bytes, ip + "/after_bytes", 0, REPORT_MAX_ARTIFACT_BYTES, fm) || !_sh(ie.after_sha256) || _vf(ie.after_name, "an")) { se("inv.a"); eOk = false; } }
      else if (ie.after_bytes !== null || ie.after_sha256 !== null || ie.after_name !== null) ce("inv.an");
      if (bH && aH) {
        if (!_in(ie.bytes_delta, ip + "/bytes_delta", fm)) { se("inv.d"); eOk = false; }
        else if (eOk && (_bi(ie.bytes_delta) !== _bi(ie.after_bytes - ie.before_bytes) || (st === "identical" && (ie.before_sha256 !== ie.after_sha256 || _bi(ie.bytes_delta) !== 0n)) || (st === "changed" && ie.before_sha256 === ie.after_sha256))) ce("inv.st");
        cmpC += 1; if (st === "identical") idC += 1; else chgC += 1;
      } else { if (ie.bytes_delta !== null) ce("inv.dn"); if (st === "added") addC += 1; else if (st === "removed") remC += 1; }
      if ((bSet && bSet.has(sc) !== bH) || (aSet && aSet.has(sc) !== aH)) ce("inv.b");
      if (!eOk) ok = false;
    }
    invOk = ok;
    if (ok && sumOk && (_bi(sum.compared_schema_count) !== BigInt(cmpC) || _bi(sum.identical_schema_count) !== BigInt(idC) || _bi(sum.changed_schema_count) !== BigInt(chgC) || _bi(sum.added_schema_count) !== BigInt(addC) || _bi(sum.removed_schema_count) !== BigInt(remC))) ce("sum.c");
  }
  const hld = d.handoffs_lineage_diff;
  if (!_o(hld) || !_k(hld, _R_DIFF_HROLE_SET)) se("hld");
  else {
    let ok = true;
    for (const rk of _R_DIFF_HROLES) {
      const he = hld[rk], hp = blkPfx + "/handoffs_lineage_diff/" + rk;
      if (!_o(he) || !_k(he, _R_DIFF_HKEYS) || !_tb(he.changed) || (he.before_sha256 !== null && !_sh(he.before_sha256)) || (he.after_sha256 !== null && !_sh(he.after_sha256)) || (he.before_bytes !== null && !_nn(he.before_bytes, hp + "/before_bytes", fm)) || (he.after_bytes !== null && !_nn(he.after_bytes, hp + "/after_bytes", fm)) || (he.bytes_delta !== null && !_in(he.bytes_delta, hp + "/bytes_delta", fm))) { se("hld"); ok = false; continue; }
      const expBd = (he.before_bytes !== null && he.after_bytes !== null) ? (_bi(he.after_bytes) - _bi(he.before_bytes)) : null;
      const expChg = he.before_sha256 !== he.after_sha256 || !_eqNB(he.before_bytes, he.after_bytes);
      if ((expBd === null ? he.bytes_delta !== null : (he.bytes_delta === null || _bi(he.bytes_delta) !== expBd)) || he.changed !== expChg) ce("hld");
      if (he.changed) hAnyChg = true;
    }
    hldOk = ok;
    if (ok) for (const [sd, bm] of [["before", bMeta], ["after", aMeta]]) {
      const bl = bm ? bm.lineage : null;
      if (bl && (hld.primary[sd + "_sha256"] !== bl.primary_handoffs_sha256 || !_eqNB(hld.primary[sd + "_bytes"], bl.primary_handoffs_bytes) || (bl.baseline_sha256 !== null && hld.baseline[sd + "_sha256"] !== bl.baseline_sha256) || (bl.candidate_sha256 !== null && hld.candidate[sd + "_sha256"] !== bl.candidate_sha256))) ce("hld." + sd);
    }
  }
  const gd = d.generator_drift;
  if (!_ar(gd)) se("gd");
  else {
    let ok = true;
    if (sumOk && BigInt(gd.length) !== _bi(sum.generator_drift_count)) ce("gd.c");
    let prev = null;
    for (let i = 0; i < gd.length; i++) {
      const ge = gd[i];
      if (!_o(ge) || !_k(ge, _R_DIFF_GDKEYS) || !_ts(ge.schema) || !_R_ANALYTICAL.has(ge.schema) || !_tb(ge.name_changed) || !_tb(ge.sha256_changed) || !_tb(ge.version_changed)) { se("gd"); ok = false; continue; }
      const bg = ge.before === null || _cgx(ge.before, null, false, lbl, "gd.b", sErrs), ag = ge.after === null || _cgx(ge.after, null, false, lbl, "gd.a", sErrs);
      if (!bg || !ag) ok = false;
      if (prev !== null && !(prev < ge.schema)) ce("gd.s");
      prev = ge.schema;
      if (bg && ag) {
        const nc = (ge.before ? ge.before.name : null) !== (ge.after ? ge.after.name : null), sc2 = (ge.before ? ge.before.sha256 : null) !== (ge.after ? ge.after.sha256 : null), vc = (ge.before ? ge.before.version : null) !== (ge.after ? ge.after.version : null);
        if (ge.name_changed !== nc || ge.sha256_changed !== sc2 || ge.version_changed !== vc || (!nc && !sc2 && !vc)) ce("gd.f");
      }
      if (invOk && inv[ge.schema].status !== "changed") ce("gd.st");
    }
    gdOk = ok;
  }
  for (const [ln, dir, sk] of [["regressions", "regressed", "regression_count"], ["improvements", "improved", "improvement_count"]]) {
    const lst = d[ln];
    if (!_ar(lst)) { se(ln); continue; }
    let ok = true;
    if (sumOk && BigInt(lst.length) !== _bi(sum[sk])) ce(ln);
    let prev = null;
    for (let i = 0; i < lst.length; i++) {
      const le = lst[i], lp = blkPfx + "/" + ln + "/" + i;
      if (!_o(le) || !_k(le, _R_DIFF_LKEYS) || !_ts(le.schema) || !_R_ANALYTICAL.has(le.schema) || !_ts(le.scope) || !le.scope || !_ts(le.metric) || !le.metric || (le.direction !== "regressed" && le.direction !== "improved")) { se(ln); ok = false; continue; }
      if (le.direction !== dir || (invOk && inv[le.schema].status !== "changed")) ce(ln);
      const cur = [le.schema, le.scope, le.metric];
      if (prev !== null && !_lt3(prev, cur)) ce(ln + ".s");
      prev = cur;
      const bI = _in(le.before, lp + "/before", fm), aI = _in(le.after, lp + "/after", fm), reg = dir === "regressed";
      if (bI && aI) { if (!_in(le.delta, lp + "/delta", fm) || _bi(le.delta) !== _bi(le.after) - _bi(le.before) || (reg ? _bi(le.delta) <= 0n : _bi(le.delta) >= 0n)) ce(ln + ".d"); }
      else if ((le.before === null && aI) || (bI && le.after === null)) { if (le.delta !== null || (reg ? !(bI && le.after === null) : !(le.before === null && aI))) ce(ln + ".f"); }
      else if (_tb(le.before) && _tb(le.after)) { if (le.delta !== null || (reg ? !(le.before && !le.after) : !(!le.before && le.after))) ce(ln + ".b"); }
      else ce(ln + ".t");
    }
    if (ln === "regressions") regOk = ok; else impOk = ok;
  }
  if (_tb(d.identical) && sumOk && (d.identical !== sum.identical || (invOk && hldOk && _ar(gd) && _ar(d.regressions) && _ar(d.improvements) && d.identical !== (chgC === 0 && addC === 0 && remC === 0 && !gd.length && !hAnyChg && !d.regressions.length && !d.improvements.length)))) ce("id");
  return { invOk: invOk, hldOk: hldOk, gdOk: gdOk, regOk: regOk, impOk: impOk, hAnyChg: hAnyChg, addC: addC, remC: remC };
}

function _rValBundleDiff(a, lbl, fm) {
  const sErrs = [], cErrs = [], se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  if (fm.size > 0) se("float");
  if (!_k(a, _R_DIFF_KEYS)) se("keys");
  _cfc(a, lbl, sErrs); _crr(a.repo_root, "artifact_bundle_diff.py", lbl, sErrs); _cno(a.notes, lbl, sErrs);
  const vOk = _tb(a.valid), uOk = _tb(a.unsafe_io), ecOk = _rg(a.error_count, "/error_count", 0, REPORT_MAX_ERRORS, fm);
  if (!vOk || !uOk || !_tb(a.errors_truncated)) se("bools");
  if (!_ar(a.errors) || a.errors.length > REPORT_MAX_ERRORS || a.errors.some(x => !_ts(x)) || !ecOk) se("errs");
  else if (a.error_count !== a.errors.length) ce("ecnt");
  _cgx(a.generator, "artifact_bundle_diff.py", a.valid === false && a.unsafe_io === true, lbl, "gen", sErrs);
  const opt = a.options, optOk = _o(opt) && _k(opt, _R_DIFF_OPTKEYS) && _tb(opt.check_generator_sha256) && _tb(opt.replay);
  if (!optOk) se("opt");
  const chk = a.checks, chkOk = _o(chk) && _k(chk, _R_DCHK_SET) && _R_DCHK_KEYS.every(k => _ts(chk[k]) && _R_CHK_VALS.has(chk[k]));
  if (!chkOk) se("chk");
  const buns = a.bundles;
  let bunsOk = _o(buns) && _k(buns, _R_DIFF_BKEYS);
  if (!bunsOk) se("buns");
  else for (const side of ["before", "after"]) if (!_rValBundleMeta(buns[side], "/bundles/" + side, "b." + side, lbl, optOk, opt, false, 0, sErrs, cErrs, fm)) bunsOk = false;
  const sum = a.summary, sumOk = _rValDiffSum(sum, "/summary", lbl, sErrs, fm, true);
  const d = a.diff;
  if (d !== null && !_o(d)) se("diff");
  if (vOk && uOk && ecOk && chkOk && a.valid !== (a.unsafe_io === false && a.error_count === 0 && _R_DCHK_KEYS.every(k => chk[k] === "pass") && d !== null)) ce("valid");
  if (a.valid !== true || a.unsafe_io !== false || d === null) ce("diff failed");
  if (d === null) {
    if (sumOk && (sum.identical !== null || _R_DIFF_SCKS.some(k => _bi(sum[k]) !== 0n))) ce("null sum");
    return { schemaErrs: sErrs, consErrs: cErrs, lineage: null, generator: _o(a.generator) && _sh(a.generator.sha256) ? { name: a.generator.name, sha256: a.generator.sha256 } : null, summary: { valid_report: a.valid === true, identical: null, diff_matched_side: null } };
  }
  let invOk = false, hldOk = false;
  if (_o(d)) {
    if (!_k(d, _R_DIFF_DKEYS)) se("d.keys");
    if (bunsOk && a.valid === true && (!buns.before.verified || !buns.after.verified)) ce("b.unv");
    const pr = _rValPairBlock(d, sum, sumOk, "/diff", bunsOk ? buns.before : null, bunsOk ? buns.after : null, lbl, sErrs, cErrs, fm);
    invOk = pr.invOk; hldOk = pr.hldOk;
    if (!_o(d.schemas) || !_k(d.schemas, _R_ANALYTICAL)) se("d.sc");
    else if (invOk) for (const sc of REPORT_ANALYTICAL_SCHEMAS) _rChkDiffSchema(sc, d.schemas[sc], d.schema_inventory[sc], "/diff/schemas/" + _ep(sc), lbl, sErrs, cErrs, fm);
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: (invOk && hldOk) ? { kind: "diff", hld: d.handoffs_lineage_diff, inv: d.schema_inventory, identical: d.identical === true } : null, generator: _o(a.generator) && _sh(a.generator.sha256) ? { name: a.generator.name, sha256: a.generator.sha256 } : null, summary: { valid_report: a.valid === true, identical: _o(d) && _tb(d.identical) ? d.identical : null, diff_matched_side: null } };
}

function _rValBundleSeries(a, lbl, fm) {
  const sErrs = [], cErrs = [], se = m => sErrs.push(lbl + ": " + m), ce = m => cErrs.push(lbl + ": " + m);
  const MN = REPORT_MIN_SERIES_BUNDLES, MX = REPORT_MAX_SERIES_BUNDLES, SE = REPORT_SCHEMA_STAFFING_ENVELOPE, B = _bi, E = _eqNB, RG = _rg;
  if (fm.size > 0) se("float");
  if (!_k(a, _R_SER_KEYS)) se("keys");
  _cfc(a, lbl, sErrs); _crr(a.repo_root, "artifact_bundle_series.py", lbl, sErrs); _cno(a.notes, lbl, sErrs);
  const vOk = _tb(a.valid), uOk = _tb(a.unsafe_io), ecOk = RG(a.error_count, "/error_count", 0, REPORT_MAX_ERRORS, fm);
  if (!vOk || !uOk || !_tb(a.errors_truncated)) se("bools");
  if (!_ar(a.errors) || a.errors.length > REPORT_MAX_ERRORS || a.errors.some(x => !_ts(x)) || !ecOk) se("errs");
  else if (a.error_count !== a.errors.length) ce("ecnt");
  if (_cgx(a.generator, "artifact_bundle_series.py", a.valid === false && a.unsafe_io === true, lbl, "gen", sErrs) && a.generator.version !== "1") se("gen.v");
  const opt = a.options, optOk = _o(opt) && _k(opt, _R_SER_OPTKEYS) && _tb(opt.check_generator_sha256) && _tb(opt.replay) && RG(opt.handoffs_source_count, "/options/handoffs_source_count", 0, REPORT_MAX_HANDOFFS_SOURCES, fm);
  if (!optOk) se("opt");
  const chk = a.checks, chkOk = _o(chk) && _k(chk, _R_SCHK_SET) && _R_SCHK_KEYS.every(k => _ts(chk[k]) && _R_CHK_VALS.has(chk[k]));
  if (!chkOk) se("chk");
  const buns = a.bundles, labels = [];
  let bunsOk = _ar(buns) && buns.length >= MN && buns.length <= MX;
  const N = bunsOk ? buns.length : 0;
  if (!bunsOk) se("buns");
  else {
    const seen = new Set();
    for (let k = 0; k < N; k++) {
      if (!_rValBundleMeta(buns[k], "/bundles/" + k, "b" + k, lbl, optOk, opt, true, k, sErrs, cErrs, fm)) bunsOk = false;
      else { if (seen.has(buns[k].label)) ce("b.dup"); seen.add(buns[k].label); labels.push(buns[k].label); }
    }
  }
  const sum = a.summary;
  let sumOk = _o(sum) && _k(sum, _R_SER_SKEYS);
  if (!sumOk) se("sum");
  else {
    if (!RG(sum.bundle_count, "/summary/bundle_count", MN, MX, fm) || !RG(sum.step_count, "/summary/step_count", MN - 1, MX - 1, fm)) { se("sum.n"); sumOk = false; }
    if (!_cnk(sum, "/summary", _R_SER_SCKS, lbl, "sum.", sErrs, fm)) sumOk = false;
    if ((sum.all_identical !== null && !_tb(sum.all_identical)) || (sum.telescoping_exact !== null && !_tb(sum.telescoping_exact))) { se("sum.b"); sumOk = false; }
    if (sumOk && bunsOk && (sum.bundle_count !== N || sum.step_count !== N - 1)) ce("sum.n");
  }
  const ser = a.series;
  if (ser !== null && !_o(ser)) se("series");
  if (vOk && uOk && ecOk && chkOk && a.valid !== (a.unsafe_io === false && a.error_count === 0 && _R_SCHK_KEYS.every(k => chk[k] === "pass") && ser !== null)) ce("valid");
  if (a.valid !== true || a.unsafe_io !== false || ser === null) ce("series failed");
  const genOut = _o(a.generator) && _sh(a.generator.sha256) ? { name: a.generator.name, sha256: a.generator.sha256 } : null;
  if (ser === null) {
    if (sumOk && (sum.all_identical !== null || sum.telescoping_exact !== null || _R_SER_SCKS.some(k => B(sum[k]) !== 0n))) ce("null sum");
    return { schemaErrs: sErrs, consErrs: cErrs, lineage: null, generator: genOut, summary: { valid_report: a.valid === true, bundle_count: _ar(buns) ? buns.length : null, all_identical: null, series_matched_bundles: null, series_matched_transition: null } };
  }
  let slots = null, transitions = null;
  if (_o(ser)) {
    if (!_k(ser, _R_SER_SECKEYS)) se("ser.keys");
    if (bunsOk && a.valid === true && buns.some(bm => !bm.verified)) ce("b.unv");
    const steps = ser.steps, net = ser.net, stepRes = [];
    let stepsOk = _ar(steps) && (!bunsOk || steps.length === N - 1);
    const valPair = (ob, ks, p, tag, i0, i1, isSt) => {
      if (!_o(ob) || !_k(ob, ks) || (isSt && !RG(ob.step_index, p + "/step_index", 0, MX - 2, fm)) || !RG(ob.from_index, p + "/from_index", 0, MX - 1, fm) || !RG(ob.to_index, p + "/to_index", 0, MX - 1, fm) || !_ts(ob.from_label) || !_ts(ob.to_label)) { se(tag); return null; }
      if (bunsOk && ((isSt && ob.step_index !== i0) || ob.from_index !== i0 || ob.to_index !== i1 || ob.from_label !== labels[i0] || ob.to_label !== labels[i1])) ce(tag + ".idx");
      const sOk = _rValDiffSum(ob.summary, p + "/summary", lbl + "/" + tag, sErrs, fm, false);
      const pr = _rValPairBlock(ob, ob.summary, sOk, p, bunsOk ? buns[i0] : null, bunsOk ? buns[i1] : null, lbl + "/" + tag, sErrs, cErrs, fm);
      return { pr, ok: sOk && pr.invOk && pr.hldOk && pr.gdOk && pr.regOk && pr.impOk };
    };
    if (!stepsOk) se("steps");
    else for (let i = 0; i < steps.length; i++) {
      const r = valPair(steps[i], _R_SER_STEPKEYS, "/series/steps/" + i, "st" + i, i, i + 1, true);
      stepRes.push(r ? r.pr : null);
      if (!r || !r.ok) stepsOk = false;
    }
    const nr = valPair(net, _R_SER_NETKEYS, "/series/net", "net", 0, N - 1, false);
    const netOk = Boolean(nr && nr.ok), netRes = nr ? nr.pr : null;
    if (bunsOk && _ar(steps) && steps.length === N - 1 && stepRes.length === N - 1 && stepRes.every(r => r && r.invOk && r.hldOk) && netRes && netRes.invOk && netRes.hldOk) {
      const eqI = (x, sx, y, sy) => REPORT_ANALYTICAL_SCHEMAS.every(sc => { const p = x[sc], q = y[sc]; return p[sx + "_sha256"] === q[sy + "_sha256"] && E(p[sx + "_bytes"], q[sy + "_bytes"]) && p[sx + "_name"] === q[sy + "_name"]; });
      const eqH = (x, sx, y, sy) => _R_DIFF_HROLES.every(rk => { const p = x[rk], q = y[rk]; return p[sx + "_sha256"] === q[sy + "_sha256"] && E(p[sx + "_bytes"], q[sy + "_bytes"]); });
      for (let i = 0; i < N - 2; i++) {
        if (!eqI(steps[i].schema_inventory, "after", steps[i + 1].schema_inventory, "before")) ce("cont.inv." + i);
        if (!eqH(steps[i].handoffs_lineage_diff, "after", steps[i + 1].handoffs_lineage_diff, "before")) ce("cont.hld." + i);
      }
      if (!eqI(net.schema_inventory, "before", steps[0].schema_inventory, "before") || !eqI(net.schema_inventory, "after", steps[N - 2].schema_inventory, "after")) ce("cont.net.inv");
      if (!eqH(net.handoffs_lineage_diff, "before", steps[0].handoffs_lineage_diff, "before") || !eqH(net.handoffs_lineage_diff, "after", steps[N - 2].handoffs_lineage_diff, "after")) ce("cont.net.hld");
      slots = [];
      for (let k = 0; k < N; k++) {
        const stI = k === 0 ? 0 : k - 1, src = steps[stI], sd = k === 0 ? "before" : "after", sI = Object.create(null), sH = Object.create(null);
        for (const sc of REPORT_ANALYTICAL_SCHEMAS) {
          const z = src.schema_inventory[sc], bp = "/series/steps/" + stI + "/schema_inventory/" + _ep(sc) + "/" + sd + "_bytes";
          sI[sc] = { sha256: z[sd + "_sha256"], bytes: z[sd + "_bytes"], bytesOk: _nn(z[sd + "_bytes"], bp, fm), name: z[sd + "_name"] };
        }
        for (const rk of _R_DIFF_HROLES) { const z = src.handoffs_lineage_diff[rk]; sH[rk] = { sha256: z[sd + "_sha256"], bytes: z[sd + "_bytes"] }; }
        slots.push({ index: k, label: labels[k], inv: sI, hld: sH });
      }
      transitions = steps.map((st, i) => ({ tag: "step:" + i + " (" + st.from_label + "->" + st.to_label + ")", pair: st }));
      transitions.push({ tag: "net (" + net.from_label + "->" + net.to_label + ")", pair: net });
    }
    const ms = ser.metric_series, msMap = new Map(), expNM = [], bScSets = bunsOk ? buns.map(bm => new Set(bm.schemas)) : null;
    const expSR = bunsOk ? Array(N - 1).fill(0) : [], expSI = bunsOk ? Array(N - 1).fill(0) : [];
    const chkC = (o, p, ks) => ks.every(k => RG(o[k], p + "/" + k, 0, N - 1, fm));
    const chkIA = (arr, p, n) => _ar(arr) && arr.length === n && arr.every((v, i) => v === null || _in(v, p + "/" + i, fm));
    const chkMSH = (o, ks, p) => _o(o) && _k(o, ks) && _ts(o.schema) && _R_SER_LSCH.has(o.schema) && _ts(o.scope) && o.scope.length > 0 && _ts(o.metric) && o.metric.length > 0 && o.direction === "lower_is_better" && (o.kind === "integer" || o.kind === "frontier_integer") && _ar(o.present) && o.present.length === N && o.present.every(_tb) && chkIA(o.values, p + "/values", N) && chkIA(o.step_deltas, p + "/step_deltas", N - 1) && (o.net_delta === null || _in(o.net_delta, p + "/net_delta", fm)) && chkC(o, p, ["improving_steps", "regressing_steps", "null_transition_steps"]);
    let msOk = _ar(ms), expCM = 0, expSub = 0, sumMsR = 0n, sumMsI = 0n, expNR = 0, expNI = 0;
    if (!msOk) se("ms");
    else if (bunsOk) {
      let prevT = null;
      for (let mIdx = 0; mIdx < ms.length; mIdx++) {
        const m = ms[mIdx], mp = "/series/metric_series/" + mIdx;
        let ok = chkMSH(m, _R_SER_MSKEYS, mp) && _ts(m.trajectory) && _R_SER_TRAJS.has(m.trajectory) && (m.step_delta_sum === null || _in(m.step_delta_sum, mp + "/step_delta_sum", fm)) && (m.telescoping_exact === null || _tb(m.telescoping_exact)) && RG(m.unchanged_steps, mp + "/unchanged_steps", 0, N - 1, fm) && _ar(m.feasibility_transitions);
        if (ok) ok = m.feasibility_transitions.every((ft, fi) => { const fp = mp + "/feasibility_transitions/" + fi; return _o(ft) && _k(ft, _R_SER_FTKEYS) && RG(ft.step_index, fp + "/step_index", 0, N - 2, fm) && _ts(ft.from_label) && _ts(ft.to_label) && (ft.transition === "infeasible -> feasible" || ft.transition === "feasible -> infeasible") && (ft.before === null || _in(ft.before, fp + "/before", fm)) && (ft.after === null || _in(ft.after, fp + "/after", fm)); });
        if (!ok) { se("ms" + mIdx); msOk = false; continue; }
        const curT = [m.schema, m.scope, m.metric];
        if (prevT !== null && !_lt3(prevT, curT)) ce("ms.s");
        prevT = curT;
        msMap.set(m.schema + "\x00" + m.scope + "\x00" + m.metric, m);
        if (!m.present.some(Boolean)) ce("ms.empty");
        for (let k = 0; k < N; k++) {
          if (!m.present[k] && m.values[k] !== null) ce("ms.pv");
          if (m.kind === "integer" && m.present[k] && m.values[k] === null) ce("ms.iv");
          if (m.present[k] && !bScSets[k].has(m.schema)) ce("ms.sc");
        }
        const expD = [], expFt = [];
        let imp = 0, reg = 0, unch = 0, nt = 0;
        for (let i = 0; i < N - 1; i++) {
          const p0 = m.present[i], p1 = m.present[i + 1], v0 = m.values[i], v1 = m.values[i + 1];
          if (!p0 || !p1) { expD.push(null); if (p0 !== p1) nt++; else unch++; }
          else if (v0 !== null && v1 !== null) {
            const d = B(v1) - B(v0); expD.push(d);
            if (d === 0n) unch++; else if (d < 0n) { imp++; expSI[i]++; } else { reg++; expSR[i]++; }
          } else if (v0 === null && v1 === null) { expD.push(null); unch++; }
          else {
            expD.push(null); nt++;
            if (m.kind === "frontier_integer") {
              if (v0 === null) { imp++; expSI[i]++; expFt.push({ step_index: i, from_label: labels[i], to_label: labels[i + 1], before: null, after: B(v1), transition: "infeasible -> feasible" }); }
              else { reg++; expSR[i]++; expFt.push({ step_index: i, from_label: labels[i], to_label: labels[i + 1], before: B(v0), after: null, transition: "feasible -> infeasible" }); }
            }
          }
        }
        if (expD.some((d, i) => !E(m.step_deltas[i], d))) ce("ms.d");
        if (m.improving_steps !== imp || m.regressing_steps !== reg || m.unchanged_steps !== unch || m.null_transition_steps !== nt) ce("ms.cnt");
        if (!_rEq(m.feasibility_transitions, expFt)) ce("ms.ft");
        for (let k = 0, st = null; k <= N; k++) {
          const okK = k < N && m.present[k] && m.values[k] !== null;
          if (okK && st === null) st = k;
          else if (!okK && st !== null) {
            if (k - 1 > st) {
              let sub = 0n, bad = false;
              for (let j = st; j < k - 1; j++) { if (m.step_deltas[j] === null) { bad = true; break; } sub += B(m.step_deltas[j]); }
              if (bad || sub !== B(m.values[k - 1]) - B(m.values[st])) ce("ms.sub");
              expSub++;
            }
            st = null;
          }
        }
        const allDef = m.present.every((p, k) => p && m.values[k] !== null);
        const expNet = (m.present[0] && m.present[N - 1] && m.values[0] !== null && m.values[N - 1] !== null) ? (B(m.values[N - 1]) - B(m.values[0])) : null;
        if (!E(m.net_delta, expNet)) ce("ms.net");
        if (allDef) {
          let tot = 0n; for (const d of expD) tot += d;
          if (m.step_delta_sum === null || B(m.step_delta_sum) !== tot || B(m.step_delta_sum) !== expNet || m.telescoping_exact !== true) ce("ms.tel");
          expCM++;
        } else if (m.step_delta_sum !== null || m.telescoping_exact !== null) ce("ms.teln");
        if (m.present[0] && m.present[N - 1]) {
          const v0 = m.values[0], vN = m.values[N - 1];
          if ((v0 !== null && vN !== null && B(vN) > B(v0)) || (m.kind === "frontier_integer" && v0 !== null && vN === null)) expNR++;
          else if ((v0 !== null && vN !== null && B(vN) < B(v0)) || (m.kind === "frontier_integer" && v0 === null && vN !== null)) expNI++;
        }
        const allComp = m.kind === "frontier_integer" ? m.present.every(Boolean) : allDef;
        const expTraj = (imp > 0 && reg > 0) ? "non_monotonic" : !allComp ? "partial_presence" : (imp === 0 && reg === 0) ? "constant" : imp === N - 1 ? "strictly_improving" : imp > 0 ? "monotonically_non_worsening" : reg === N - 1 ? "strictly_regressing" : "monotonically_non_improving";
        if (m.trajectory !== expTraj) ce("ms.traj");
        sumMsR += BigInt(reg); sumMsI += BigInt(imp);
        if (expTraj === "non_monotonic") expNM.push(m);
      }
    }
    const ta = ser.telescoping_audit;
    const taOk = _o(ta) && _k(ta, _R_SER_TAKEYS) && _tb(ta.all_exact) && _cnk(ta, "/series/telescoping_audit", ["checked_metric_count", "checked_subspan_count", "mismatch_count"], lbl, "ta.", sErrs, fm);
    if (!taOk) se("ta");
    else if (msOk && bunsOk && (ta.all_exact !== true || B(ta.mismatch_count) !== 0n || B(ta.checked_metric_count) !== BigInt(expCM) || B(ta.checked_subspan_count) !== BigInt(expSub))) ce("ta");
    const nm = ser.non_monotonic_metrics;
    let nmOk = _ar(nm);
    if (!nmOk) se("nm");
    else if (bunsOk) {
      for (let i = 0; i < nm.length; i++) if (!chkMSH(nm[i], _R_SER_NMKEYS, "/series/non_monotonic_metrics/" + i) || !_tb(nm[i].round_trip_zero_net)) { se("nm" + i); nmOk = false; }
      if (nmOk && msOk) {
        if (nm.length !== expNM.length) ce("nm.len");
        else for (let i = 0; i < nm.length; i++) {
          const e = nm[i], m = expNM[i], expRt = Boolean(m.present[0] && m.present[N - 1] && E(m.values[0], m.values[N - 1]));
          if (["schema", "scope", "metric", "direction", "kind", "improving_steps", "regressing_steps", "null_transition_steps"].some(k => e[k] !== m[k]) || e.round_trip_zero_net !== expRt || !_rEq(e.present, m.present) || !_rEq(e.values, m.values) || !_rEq(e.step_deltas, m.step_deltas) || !E(e.net_delta, m.net_delta)) ce("nm" + i);
        }
      }
    }
    let lSR = 0, lSI = 0, lNR = 0, lNI = 0;
    const sSlaR = bunsOk ? Array.from({ length: N - 1 }, () => new Set()) : [], sSlaI = bunsOk ? Array.from({ length: N - 1 }, () => new Set()) : [], nSlaR = new Set(), nSlaI = new Set(), allSlaR = new Set(), allSlaI = new Set(), slaSc = new Set();
    if (stepsOk && netOk && bunsOk) {
      const chkLed = (pr, i0, i1, stI) => {
        let nrC = 0, niC = 0;
        for (const [arr, isR] of [[pr.regressions, true], [pr.improvements, false]]) {
          for (const le of arr) {
            if (le.schema === SE && le.metric === "sla_satisfied") {
              if (!_tb(le.before) || !_tb(le.after)) ce("sla.t");
              slaSc.add(le.scope);
              if (stI >= 0) { if (isR) { lSR++; sSlaR[stI].add(le.scope); allSlaR.add(le.scope); } else { lSI++; sSlaI[stI].add(le.scope); allSlaI.add(le.scope); } }
              else { if (isR) { lNR++; nSlaR.add(le.scope); } else { lNI++; nSlaI.add(le.scope); } }
            } else if (msOk) {
              if (isR) nrC++; else niC++;
              const m = msMap.get(le.schema + "\x00" + le.scope + "\x00" + le.metric), dExp = stI >= 0 ? (m && m.step_deltas[stI]) : (m && m.net_delta);
              if (!m || !m.present[i0] || !m.present[i1] || !E(m.values[i0], le.before) || !E(m.values[i1], le.after) || !E(dExp, le.delta)) ce(stI >= 0 ? ("ms.st" + stI) : "ms.netled");
            }
          }
        }
        if (msOk && (stI >= 0 ? (nrC !== expSR[stI] || niC !== expSI[stI]) : (nrC !== expNR || niC !== expNI))) ce(stI >= 0 ? ("ms.stcnt" + stI) : "ms.netcnt");
      };
      for (let i = 0; i < N - 1; i++) chkLed(steps[i], i, i + 1, i);
      chkLed(net, 0, N - 1, -1);
    }
    const bcs = ser.boolean_cell_summary;
    const bcsOk = _o(bcs) && _k(bcs, _R_SER_BCSKEYS) && _cnk(bcs, "/series/boolean_cell_summary", _R_SER_BCSCKS, lbl, "bcs.", sErrs, fm) && _ar(bcs.non_monotonic_boolean_metrics);
    if (!bcsOk) se("bcs");
    else if (bunsOk) {
      const nmb = bcs.non_monotonic_boolean_metrics, nmbSc = new Set();
      let prevSc = null, nmbOk = true;
      for (let i = 0; i < nmb.length; i++) {
        const e = nmb[i], ep = "/series/boolean_cell_summary/non_monotonic_boolean_metrics/" + i;
        if (!_o(e) || !_k(e, _R_SER_NMBKEYS) || e.schema !== SE || e.direction !== "true_is_better" || e.kind !== "boolean_sla" || e.metric !== "sla_satisfied" || !_ts(e.scope) || !e.scope || !_tb(e.round_trip_zero_net) || !chkC(e, ep, ["improving_steps", "regressing_steps", "unchanged_steps", "null_transition_steps"]) || !_ar(e.present) || e.present.length !== N || !e.present.every(_tb) || !_ar(e.values) || e.values.length !== N || !e.values.every(v => v === null || _tb(v))) { se("nmb" + i); nmbOk = false; continue; }
        if (prevSc !== null && !(prevSc < e.scope)) ce("nmb.s");
        prevSc = e.scope; nmbSc.add(e.scope);
        for (let k = 0; k < N; k++) { if (!e.present[k] && e.values[k] !== null) ce("nmb.pv"); if (e.present[k] && !bScSets[k].has(SE)) ce("nmb.sc"); }
        let imp = 0, reg = 0, unch = 0, nt = 0;
        for (let j = 0; j < N - 1; j++) {
          const p0 = e.present[j], p1 = e.present[j + 1], v0 = e.values[j], v1 = e.values[j + 1];
          const isR = Boolean(p0 && p1 && v0 === true && v1 === false), isI = Boolean(p0 && p1 && v0 === false && v1 === true);
          if (!p0 || !p1) { if (p0 !== p1) nt++; else unch++; }
          else if (isR) reg++; else if (isI) imp++; else if (v0 === v1) unch++; else nt++;
          if (stepsOk && netOk && (isR !== sSlaR[j].has(e.scope) || isI !== sSlaI[j].has(e.scope))) ce("nmb.led");
        }
        if (stepsOk && netOk) {
          const nR = Boolean(e.present[0] && e.present[N - 1] && e.values[0] === true && e.values[N - 1] === false);
          const nI = Boolean(e.present[0] && e.present[N - 1] && e.values[0] === false && e.values[N - 1] === true);
          if (nR !== nSlaR.has(e.scope) || nI !== nSlaI.has(e.scope)) ce("nmb.net");
        }
        if (e.improving_steps !== imp || e.regressing_steps !== reg || e.unchanged_steps !== unch || e.null_transition_steps !== nt || imp <= 0 || reg <= 0 || e.round_trip_zero_net !== Boolean(e.present[0] && e.present[N - 1] && e.values[0] === e.values[N - 1])) ce("nmb" + i);
      }
      if (nmbOk && (B(bcs.non_monotonic_boolean_metric_count) !== BigInt(nmb.length) || B(bcs.tracked_cell_count) < BigInt(nmb.length))) ce("bcs.nmb");
      if (stepsOk && netOk) {
        if (B(bcs.step_regression_count) !== BigInt(lSR) || B(bcs.step_improvement_count) !== BigInt(lSI) || B(bcs.net_regression_count) !== BigInt(lNR) || B(bcs.net_improvement_count) !== BigInt(lNI) || B(bcs.tracked_cell_count) < BigInt(slaSc.size)) ce("bcs.led");
        if (nmbOk) {
          const expNmb = new Set([...allSlaR].filter(sc => allSlaI.has(sc)));
          if (nmbSc.size !== expNmb.size || [...expNmb].some(sc => !nmbSc.has(sc))) ce("bcs.nmbset");
        }
      }
      if (bScSets.every(s => !s.has(SE)) && B(bcs.tracked_cell_count) !== 0n) ce("bcs.z");
    }
    const cd = ser.campaign_drift, chkIdx = (arr, bp) => _ar(arr) && arr.every((x, i) => RG(x, bp + "/" + i, 0, Math.max(0, N - 2), fm) && (i === 0 || arr[i - 1] < x));
    const cdOk = _o(cd) && _k(cd, _R_SER_CDKEYS) && _tb(cd.all_bundles_identical) && (!bunsOk || ["generator_drift_steps", "lineage_change_steps", "schema_churn_steps"].every(k => chkIdx(cd[k], "/series/campaign_drift/" + k)));
    if (!cdOk) se("cd");
    if (stepsOk && netOk && bunsOk) {
      const expLin = [], expCh = [], expGd = [];
      let totSR = 0n, totSI = 0n, stWithR = 0n;
      for (let i = 0; i < N - 1; i++) {
        if (stepRes[i].hAnyChg) expLin.push(i);
        if (stepRes[i].addC > 0 || stepRes[i].remC > 0) expCh.push(i);
        if (steps[i].generator_drift.length > 0) expGd.push(i);
        const sr = B(steps[i].summary.regression_count), si = B(steps[i].summary.improvement_count);
        totSR += sr; totSI += si; if (sr > 0n) stWithR += 1n;
      }
      const expId = steps.every(st => st.identical === true) && net.identical === true;
      if (cdOk && (cd.all_bundles_identical !== expId || !_ea(cd.lineage_change_steps, expLin) || !_ea(cd.schema_churn_steps, expCh) || !_ea(cd.generator_drift_steps, expGd))) ce("cd");
      if (msOk && bcsOk && (sumMsR + B(bcs.step_regression_count) !== totSR || sumMsI + B(bcs.step_improvement_count) !== totSI)) ce("rec");
      if (sumOk) {
        const pairs = [["generator_drift_step_count", expGd.length], ["net_regression_count", net.summary.regression_count], ["net_improvement_count", net.summary.improvement_count], ["total_step_regressions", totSR], ["total_step_improvements", totSI], ["steps_with_regressions", stWithR]];
        if (msOk) pairs.push(["tracked_metric_count", ms.length]);
        if (nmOk) pairs.push(["non_monotonic_metric_count", nm.length]);
        if (bcsOk) pairs.push(["boolean_step_regression_count", bcs.step_regression_count], ["boolean_step_improvement_count", bcs.step_improvement_count], ["boolean_net_regression_count", bcs.net_regression_count], ["boolean_net_improvement_count", bcs.net_improvement_count], ["non_monotonic_boolean_metric_count", bcs.non_monotonic_boolean_metric_count]);
        if (sum.all_identical !== expId || (taOk && sum.telescoping_exact !== ta.all_exact) || pairs.some(([k, v]) => B(sum[k]) !== B(v))) ce("sum.t");
      }
    }
  }
  return { schemaErrs: sErrs, consErrs: cErrs, lineage: (slots && transitions) ? { kind: "series", slots, transitions } : null, generator: genOut, summary: { valid_report: a.valid === true, bundle_count: _ar(buns) ? buns.length : null, all_identical: sumOk ? sum.all_identical : null, series_matched_bundles: null, series_matched_transition: null } };
}

function _rBoundErrors(errors) {
  const seen = new Set(), uniq = [];
  for (const e of errors) {
    let s = _rRedactHostPaths(_rSafeStr(e));
    const safe = _rEscapeLoneSurrogates(s);
    if (safe !== s) s = _rRedactHostPaths(safe);
    if (s.length > REPORT_MAX_ERROR_CHARS) {
      let cut = REPORT_MAX_ERROR_CHARS - 3;
      const last = s.charCodeAt(cut - 1);
      if (last >= 0xd800 && last <= 0xdbff) cut -= 1;
      s = s.slice(0, cut) + "...";
    }
    s = _rRedactHostPaths(s);
    if (s.length > REPORT_MAX_ERROR_CHARS || _rFindHostPathLeak(s) !== null || _rHasLoneSurrogate(s)) s = "<redacted>";
    if (!seen.has(s)) {
      seen.add(s);
      uniq.push(s);
      if (uniq.length > REPORT_MAX_ERRORS) break;
    }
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
const _rBytes = b => b instanceof Uint8Array ? b : b instanceof ArrayBuffer ? new Uint8Array(b) : ArrayBuffer.isView(b) ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength) : null;

function buildLocalInspectorReceipt(sourceName, byteLen, shaHex, scenarioId, lifecycle, asOfMin, cmpMin, curRep, delta) {
  let cleanSrc = (_ts(sourceName) && /[\x00-\x1f\x7f-\x9f]/.test(sourceName)) ? "local-handoffs.json" : (_vn(sourceName, "src") === null ? sourceName : _rSafeDisplayName(sourceName));
  if (cleanSrc === "<redacted>" || cleanSrc === "<invalid-path>" || cleanSrc === "<file>" || _vn(cleanSrc, "src") !== null) cleanSrc = "local-handoffs.json";
  return {
    schema: REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT, source_name: cleanSrc, input_bytes: byteLen, input_sha256: shaHex,
    scenario: scenarioId, as_of_minute: asOfMin, compare_from_minute: cmpMin, steady_state_minute: lifecycle.steady_state_minute,
    max_queue_depth: lifecycle.max_queue_depth, total_queue_job_minutes: lifecycle.total_queue_job_minutes,
    review_queue: curRep.review_queue, review_queue_changes: delta, dependency_issues: curRep.dependency_issues,
    synthetic: true, controls_flight: false, controls_robot: false, physical_operation_authorized: false,
    construction_authorized: false, site_approved: false, resolves_human_gate: false, human_review_still_required: true,
    software_auto_clears_unconfirmed_or_overdue: false, bg_gates_status: "BG-001..015 UNRESOLVED", authorizes: []
  };
}

const _R_MAX_FMT_BYTES = 1000000000000000000n;
const _R_CAP_BYTES_SENTINEL = _R_MAX_FMT_BYTES + 1n;
const _rToCountBytes = x => {
  if (typeof x === "bigint") return x >= 0n ? (x > _R_MAX_FMT_BYTES ? _R_CAP_BYTES_SENTINEL : x) : null;
  if (typeof x === "number") {
    if (x === Infinity) return _R_CAP_BYTES_SENTINEL;
    if (Number.isInteger(x) && x >= 0) return x > 1e18 ? _R_CAP_BYTES_SENTINEL : BigInt(x);
  }
  return null;
};

const _R_SF_K = _rSK("aux_fuzz,congestion_sweep,dag_fuzz,deterministic_results_sha256,environment,generated_utc,generator,generator_version,notes,seed,status,total_counterexamples,total_elapsed_s,workers");
const _R_SF_CEK = "counterexamples,counterexamples_truncated,elapsed_s".split(",");
const _R_SF_DI = "total_cases,valid_dags_checked,cyclic_dags_rejected,brute_force_parity_checked,latency_sweeps_checked,boundary_0_10080_checked,deep_chain_checked,counterexample_count".split(",");
const _R_SF_DK = new Set([..._R_SF_DI, ..._R_SF_CEK, "scaling_curve"]);
const _R_SF_SCI = "nodes,horizon_minute,critical_minutes_count,peak_queue_size".split(",");
const _R_SF_SCK = new Set([..._R_SF_SCI, "analyze_ms"]);
const _R_SF_A1 = "total_cases,pack_idempotence_checked,compaction_checked,oracle_hygiene_checked,counterexample_count".split(",");
const _R_SF_A2 = [..._R_SF_A1, "triage_checked", "staffing_checked", "report_verify_checked"];
const _R_SF_A3 = [..._R_SF_A2, "bundle_pipeline_checked", "cli_hygiene_deep_checked"];
const _R_SF_C1K = _rS("elapsed_s,regime_count,regimes,total_scenarios");
const _R_SF_C2K = new Set([..._R_SF_C1K, "lag_invariance_verified", "counterexample_count", ..._R_SF_CEK]);
const _R_SF_RI = "scenarios,fixed_job_count,fixed_survey_lag_max_min,peak_queue_max".split(",");
const _R_SF_RP = "irreversible_violation_scenario_pct,cascade_only_job_pct,strict_on_time_upstream_receipt_only_job_pct".split(",");
const _R_SF_RF = "peak_queue_p50,peak_queue_p95,queue_job_minutes_p50,queue_job_minutes_p95".split(",");
const _R_SF_RK = new Set(["evidence_lag_max_min", "cascade_depth", ..._R_SF_RI, ..._R_SF_RP, ..._R_SF_RF]);
const _R_SF_V = _rS("1,2,3"), _R_SF_D = [1, 3, 6, 10], _R_SF_C = new Set([0, 10, 25, 60].flatMap(l => _R_SF_D.map(d => l + ":" + d)));
const _rPE = s => _rEscAscii(JSON.stringify(s));
function _rPyF(v) {
  if (Object.is(v, -0)) return "-0.0";
  if (v === 0) return "0.0";
  const a = Math.abs(v), s = String(v);
  if (s.includes("e")) return s.replace(/e([+-])(\d)$/, "e$10$2");
  const sg = v < 0 ? "-" : "", d = v < 0 ? s.slice(1) : s, fm = m => m.length > 1 ? m[0] + "." + m.slice(1) : m;
  if (a >= 1e16) return sg + fm(d.replace(/0+$/, "")) + "e+" + (d.length - 1);
  if (a < 1e-4) { const r = d.slice(2); let i = 0; while (r[i] === "0") i++; return sg + fm(r.slice(i)) + "e-0" + (i + 1); }
  return s.includes(".") ? s : s + ".0";
}
function _rCpC(a, b) {
  for (let i = 0, j = 0; i < a.length && j < b.length;) {
    const x = a.codePointAt(i), y = b.codePointAt(j);
    if (x !== y) return x - y;
    i += x > 0xffff ? 2 : 1; j += y > 0xffff ? 2 : 1;
  }
  return a.length - b.length;
}
function _rPCJ(v, p, fm, n) {
  if (v === null) return "null";
  if (_tb(v)) return v ? "true" : "false";
  if (typeof v === "bigint") return String(v);
  if (typeof v === "number") return fm.has(p) ? _rPyF(v) : String(v);
  if (_ts(v)) return _rPE(v);
  const a = " ".repeat(n), b = a + "  ";
  if (_ar(v)) return v.length ? "[\n" + v.map((x, i) => b + _rPCJ(x, p + "/" + i, fm, n + 2)).join(",\n") + "\n" + a + "]" : "[]";
  const ks = Object.keys(v).sort(_rCpC);
  return ks.length ? "{\n" + ks.map(k => b + _rPE(k) + ": " + _rPCJ(v[k], p + "/" + _ep(k), fm, n + 2)).join(",\n") + "\n" + a + "}" : "{}";
}
const _rCpOk = (s, m) => s.length <= m || (s.length <= m * 2 && [...s].length <= m);
const _rSfCe = a => _ar(a) && a.length <= 64 && a.every(o => _o(o) && Object.keys(o).length > 0 && Object.keys(o).length <= 16 && Object.keys(o).every(k => k && _rCpOk(k, 64) && (o[k] === null || _tb(o[k]) || typeof o[k] === "bigint" || (typeof o[k] === "number" && Number.isFinite(o[k])) || (_ts(o[k]) && _rCpOk(o[k], 2048)))));
function _rValStressFuzz(art, lbl, fm) {
  const sE = [], cE = [], eS = m => sE.push(lbl + ": " + m), eC = m => cE.push(lbl + ": " + m);
  const ceB = (o, nm, c) => { let ok = true; if (!_fi(o.elapsed_s) || Number(o.elapsed_s) < 0) { eS(nm + ".elapsed_s"); ok = false; } if (c && (!_tb(o.counterexamples_truncated) || !_rSfCe(o.counterexamples))) { eS(nm + ".ce"); ok = false; } return ok; };
  const ceC = (o, nm) => { const n = _bi(o.counterexample_count), l = BigInt(o.counterexamples.length); if (l > n) eC(nm + " ce"); if (o.counterexamples_truncated !== (n > l)) eC(nm + " trunc"); };
  _cfc(art, lbl, sE);
  if (!_k(art, _R_SF_K)) eS("sf keys");
  if (art.generator !== "stress_fuzz_harness.py") eS("generator");
  const gv = art.generator_version, st = art.status, det = art.deterministic_results_sha256, env = art.environment;
  if (!_ts(gv) || !_R_SF_V.has(gv)) eS("gver");
  if (!_ts(art.generated_utc) || !art.generated_utc) eS("utc");
  if (st !== "pass" && st !== "fail") eS("status");
  if (!_in(art.seed, "/seed", fm)) eS("seed");
  if (!_nn(art.workers, "/workers", fm) || _bi(art.workers) < 1n) eS("workers");
  if (!_nn(art.total_counterexamples, "/total_counterexamples", fm)) eS("total_ce");
  if (!_fi(art.total_elapsed_s) || Number(art.total_elapsed_s) < 0) eS("elapsed");
  _cno(art.notes, lbl, sE);
  if (_ar(art.notes) && art.notes.length > 64) eS("notes len");
  if (!_o(env) || Object.keys(env).length !== 3 || !_ts(env.python) || !env.python || !_ts(env.platform) || !env.platform || !_nn(env.cpu_count, "/environment/cpu_count", fm) || _bi(env.cpu_count) < 1n) eS("env");
  if (!_sh(det)) eS("det_sha");
  const dag = art.dag_fuzz; let dOk = _o(dag);
  if (!dOk) eS("dag");
  else {
    if (!_k(dag, _R_SF_DK)) { eS("dag keys"); dOk = false; }
    if (!_cnk(dag, "/dag_fuzz", _R_SF_DI, lbl, "dag.", sE, fm)) dOk = false;
    if (!ceB(dag, "dag", true)) dOk = false;
    if (!_ar(dag.scaling_curve) || dag.scaling_curve.length > 64) { eS("dag.sc"); dOk = false; }
    else for (let i = 0; i < dag.scaling_curve.length; i++) {
      const r = dag.scaling_curve[i];
      if (!_o(r) || !_k(r, _R_SF_SCK) || !_cnk(r, "/dag_fuzz/scaling_curve/" + i, _R_SF_SCI, lbl, "sc.", sE, fm) || !_fi(r.analyze_ms) || Number(r.analyze_ms) < 0) { if (!_o(r) || !_k(r, _R_SF_SCK) || !_fi(r.analyze_ms) || Number(r.analyze_ms) < 0) eS("sc[" + i + "]"); dOk = false; break; }
    }
    if (dOk) { if (_bi(dag.total_cases) !== _bi(dag.valid_dags_checked) + _bi(dag.cyclic_dags_rejected)) eC("dag sum"); ceC(dag, "dag"); }
  }
  const aux = art.aux_fuzz; let aOk = _o(aux);
  const v23 = gv === "2" || gv === "3";
  if (!aOk) eS("aux");
  else {
    const aK = gv === "3" ? _R_SF_A3 : (gv === "2" ? _R_SF_A2 : _R_SF_A1);
    if (_R_SF_V.has(gv) && !_k(aux, new Set([...aK, ..._R_SF_CEK]))) { eS("aux keys"); aOk = false; }
    if (!_cnk(aux, "/aux_fuzz", aK, lbl, "aux.", sE, fm)) aOk = false;
    if (!ceB(aux, "aux", true)) aOk = false;
    if (aOk) ceC(aux, "aux");
  }
  const cong = art.congestion_sweep; let cOk = _o(cong), lagInv = null, cCe = 0n;
  if (!cOk) eS("cong");
  else {
    if (_R_SF_V.has(gv) && !_k(cong, gv === "1" ? _R_SF_C1K : _R_SF_C2K)) { eS("cong keys"); cOk = false; }
    if (!_cnk(cong, "/congestion_sweep", v23 ? ["total_scenarios", "regime_count", "counterexample_count"] : ["total_scenarios", "regime_count"], lbl, "cong.", sE, fm)) cOk = false;
    else if (v23) cCe = _bi(cong.counterexample_count);
    if (!ceB(cong, "cong", v23)) cOk = false;
    if (!_ar(cong.regimes) || cong.regimes.length > 64) { eS("cong.reg"); cOk = false; }
    if (v23 && !_tb(cong.lag_invariance_verified)) { eS("cong.lag"); cOk = false; }
    if (cOk) {
      if (v23) ceC(cong, "cong");
      const tS = _bi(cong.total_scenarios), rC = _bi(cong.regime_count), rs = cong.regimes;
      if (tS === 0n) { if (rC !== 0n || rs.length) { eC("cong 0"); lagInv = false; } else lagInv = true; }
      else if (rC !== 16n || rs.length !== 16) { eC("cong 16"); lagInv = false; }
      else {
        const sn = new Set(), bD = new Map(); let sS = 0n, rOk = true;
        for (let i = 0; i < rs.length; i++) {
          const r = rs[i], rp = "/congestion_sweep/regimes/" + i;
          if (!_o(r) || !_k(r, _R_SF_RK) || !_in(r.evidence_lag_max_min, rp + "/evidence_lag_max_min", fm) || !_in(r.cascade_depth, rp + "/cascade_depth", fm)) { eS("reg[" + i + "]"); rOk = false; break; }
          const cl = r.evidence_lag_max_min + ":" + r.cascade_depth;
          if (!_R_SF_C.has(cl) || sn.has(cl)) { eC("cell " + cl); rOk = false; break; }
          sn.add(cl);
          if (!_cnk(r, rp, _R_SF_RI, lbl, "reg.", sE, fm) || _bi(r.scenarios) < 1n || !_R_SF_RP.every(k => _fi(r[k]) && Number(r[k]) >= 0 && Number(r[k]) <= 100) || !_R_SF_RF.every(k => _fi(r[k]) && Number(r[k]) >= 0)) { eS("reg[" + i + "] m"); rOk = false; break; }
          sS += _bi(r.scenarios);
          const dk = Number(r.cascade_depth);
          if (!bD.has(dk)) bD.set(dk, new Set());
          bD.get(dk).add(Number(r.irreversible_violation_scenario_pct));
        }
        if (rOk) { if (sS !== tS) eC("cong sum"); lagInv = _R_SF_D.every(d => bD.has(d) && bD.get(d).size === 1); } else lagInv = false;
      }
      if (v23 && lagInv !== null && cong.lag_invariance_verified !== lagInv) eC("cong lag_inv");
    }
  }
  if (dOk && aOk && cOk && _nn(art.total_counterexamples, "/total_counterexamples", fm)) {
    const eCe = _bi(dag.counterexample_count) + _bi(aux.counterexample_count) + cCe;
    if (_bi(art.total_counterexamples) !== eCe) eC("total_ce");
    if (lagInv !== null && (st === "pass" || st === "fail") && st !== ((eCe === 0n && lagInv) ? "pass" : "fail")) eC("status");
  }
  let detOk = null;
  if (!sE.length && dOk && aOk && cOk) {
    try {
      const om = (o, k) => { const r = Object.create(null); for (const x of Object.keys(o)) if (x !== k) r[x] = o[x]; return r; };
      const dC = om(dag, "elapsed_s"); dC.scaling_curve = dag.scaling_curve.map(r => om(r, "analyze_ms"));
      const dv = Object.create(null);
      dv.schema = art.schema; if (gv !== "1") dv.generator_version = gv; dv.status = st; dv.seed = art.seed; dv.total_counterexamples = art.total_counterexamples; dv.dag_fuzz = dC; dv.aux_fuzz = om(aux, "elapsed_s"); dv.congestion_sweep = om(cong, "elapsed_s");
      const db = new TextEncoder().encode(_rPCJ(dv, "", fm, 0) + "\n");
      detOk = db.byteLength <= REPORT_MAX_ARTIFACT_BYTES && sha256Hex(db) === det;
      if (!detOk) eC("deterministic_results_sha256");
    } catch (_e) { detOk = false; eC("deterministic_results_sha256"); }
  }
  return {
    schemaErrs: sE, consErrs: cE, lineage: _sh(det) ? { kind: "stress_fuzz" } : null,
    summary: { deterministic_results_sha256_verified: detOk, lag_invariance_verified: lagInv }
  };
}

function verifyReportBundle(items, options) {
  const opts = _o(options) ? options : {};
  const checks = { strict_json: "not_evaluated", schema_and_fail_closed: "not_evaluated", hygiene_and_privacy: "not_evaluated", internal_conservation: "not_evaluated", lineage_consistency: "not_evaluated" };
  const emptyLin = { primary_handoffs_sha256: null, primary_handoffs_bytes: null, baseline_sha256: null, candidate_sha256: null, expect_handoffs_sha256: null, single_source_artifact_count: 0, compare_artifact_count: 0, comparison_links: [] };
  const uErr = msg => {
    const bnd = _rBoundErrors([msg]);
    return { valid: false, unsafe_io: false, usage_error: true, checks: checks, artifacts: [], lineage: emptyLin, errors: bnd.errors, errors_truncated: bnd.truncated };
  };
  if (!_ar(items) || !items.length) return uErr("at least one artifact required");
  if (items.length > REPORT_MAX_ARTIFACTS) return uErr("artifact count exceeds " + REPORT_MAX_ARTIFACTS);
  const hasHFiles = _ho(opts, "handoffFiles") && opts.handoffFiles !== undefined && opts.handoffFiles !== null;
  if (hasHFiles) {
    if (!_ar(opts.handoffFiles)) return uErr("handoffFiles must be an array");
    if (opts.handoffFiles.length > REPORT_MAX_HANDOFFS_SOURCES) return uErr("handoffFiles count exceeds " + REPORT_MAX_HANDOFFS_SOURCES);
  }
  const optExpSha = opts.expectedHandoffsSha256 !== undefined ? opts.expectedHandoffsSha256 : null;
  if (optExpSha !== null && !_sh(optExpSha)) return uErr("expectedHandoffsSha256 invalid");
  const isB = x => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
  const optHSha = _sh(opts.handoffsSha256) ? opts.handoffsSha256 : null, optHBytes = isB(opts.handoffsBytes) ? opts.handoffsBytes : null;
  const optBSha = _sh(opts.baselineSha256) ? opts.baselineSha256 : null, optBBytes = isB(opts.baselineBytes) ? opts.baselineBytes : null;
  const optCSha = _sh(opts.candidateSha256) ? opts.candidateSha256 : null, optCBytes = isB(opts.candidateBytes) ? opts.candidateBytes : null;

  const maxBundleBig = BigInt(REPORT_MAX_BUNDLE_BYTES);
  const addCap = (cur, inc) => cur + inc > _R_CAP_BYTES_SENTINEL ? _R_CAP_BYTES_SENTINEL : cur + inc;
  let totalBytes = 0n;
  for (let idx = 0; idx < items.length; idx++) {
    const it = _o(items[idx]) ? items[idx] : {};
    const raw = _rBytes(it.bytes);
    if (raw) {
      totalBytes = addCap(totalBytes, BigInt(raw.byteLength));
      if (totalBytes > maxBundleBig) break;
    }
  }
  const countedH = new Set();
  if (totalBytes <= maxBundleBig && hasHFiles) {
    for (const h of opts.handoffFiles) {
      if (_o(h) && _sh(h.sha256)) {
        const hb = _rToCountBytes(h.bytes);
        if (hb !== null) {
          totalBytes = addCap(totalBytes, hb);
          countedH.add(h.sha256 + ":" + hb.toString());
          if (totalBytes > maxBundleBig) break;
        }
      }
    }
  }
  if (totalBytes <= maxBundleBig) {
    for (const [sSha, rawB] of [[optHSha, opts.handoffsBytes], [optBSha, opts.baselineBytes], [optCSha, opts.candidateBytes]]) {
      const sb = _rToCountBytes(rawB);
      if (sb !== null) {
        const key = sSha !== null ? (sSha + ":" + sb.toString()) : null;
        if (key === null || !countedH.has(key)) {
          totalBytes = addCap(totalBytes, sb);
          if (key !== null) countedH.add(key);
          if (totalBytes > maxBundleBig) break;
        }
      }
    }
  }
  if (totalBytes > maxBundleBig) {
    const szStr = totalBytes > _R_MAX_FMT_BYTES ? (">" + REPORT_MAX_BUNDLE_BYTES) : totalBytes.toString();
    const bnd = _rBoundErrors(["bundle cumulative size (" + szStr + " bytes) exceeds REPORT_MAX_BUNDLE_BYTES (" + REPORT_MAX_BUNDLE_BYTES + ")"]);
    return {
      valid: false,
      unsafe_io: true,
      usage_error: false,
      checks: checks,
      artifacts: [],
      lineage: emptyLin,
      errors: bnd.errors,
      errors_truncated: bnd.truncated
    };
  }
  const optHFiles = hasHFiles ? opts.handoffFiles.filter(h => _o(h) && _sh(h.sha256) && isB(h.bytes)).map(h => ({ name: _ts(h.name) ? _rSafeDisplayName(h.name) : null, bytes: h.bytes, sha256: h.sha256 })) : [];

  let evalJson = false, sawUnsafeFile = false, sawJsonErr = false, sawUnsafeJson = false, schemaF = 0, hygF = 0, hygCnt = 0, consF = 0, linF = 0;
  const errs = [], recs = [], parsedArts = [], singles = [], compares = [], exportsList = [], diffsList = [], seriesList = [], stressFuzzList = [], analyticalRecs = [];
  for (let idx = 0; idx < items.length; idx++) {
    const it = _o(items[idx]) ? items[idx] : {};
    const disp = _rSafeDisplayName(_ho(it, "name") ? it.name : ("artifact-" + idx + ".json")), lbl = "artifact[" + idx + "] (" + disp + ")";
    const rec = { index: idx, name: disp, bytes: null, sha256: null, schema: null, valid: false, summary: null, parsed: null };
    recs.push(rec);
    const raw = _rBytes(it.bytes);
    if (!raw || raw.byteLength > REPORT_MAX_ARTIFACT_BYTES) { sawUnsafeFile = true; errs.push(lbl + ": payload/size invalid"); continue; }
    rec.bytes = raw.byteLength; rec.sha256 = sha256Hex(raw); evalJson = true;
    let pObj, fm;
    try { const p = parseStrictJsonBytes(raw, REPORT_MAX_ARTIFACT_BYTES); pObj = p.value; fm = p.floatMarkers; }
    catch (e) { sawJsonErr = true; if (e && _R_UNSAFE_JSON.has(e.kind)) sawUnsafeJson = true; errs.push(lbl + ": " + (e && _ts(e.message) ? e.message : _rSafeStr(e))); continue; }
    let hygOk = true;
    const priv = _rFindForbiddenPrivacyKeys(pObj, 20);
    if (priv.length) { hygOk = false; hygF += priv.length; for (const ptr of priv) errs.push(lbl + ": privacy key " + ptr); }
    const leak = _rFindHostPathLeak(_rCanonForScan(pObj)) || _rFindHostPathLeak(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw));
    if (leak !== null) { hygOk = false; hygF += 1; errs.push(lbl + ": " + leak); }
    hygCnt += 1;
    if (!_o(pObj) || !_ts(pObj.schema) || !_R_SUPPORTED.has(pObj.schema)) { schemaF += 1; errs.push(lbl + ": unsupported schema"); continue; }
    const sc = pObj.schema; rec.schema = sc; rec.parsed = pObj;
    const vRes = sc === REPORT_SCHEMA_STRICT_AUDIT ? _rValStrictAudit(pObj, lbl, fm) : sc === REPORT_SCHEMA_QUEUE_LIFECYCLE ? _rValQueueLifecycle(pObj, lbl, fm) : sc === REPORT_SCHEMA_REVIEW_DECISION ? _rValReviewDecision(pObj, lbl, fm) : sc === REPORT_SCHEMA_REVIEW_TRIAGE ? _rValReviewTriage(pObj, lbl, fm) : sc === REPORT_SCHEMA_LIFECYCLE_COMPARISON ? _rValLifecycleComparison(pObj, lbl, fm) : sc === REPORT_SCHEMA_STAFFING_ENVELOPE ? _rValStaffingEnvelope(pObj, lbl, fm) : sc === REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT ? _rValLocalReceipt(pObj, lbl, fm) : sc === REPORT_SCHEMA_BUNDLE_EXPORT ? _rValBundleExport(pObj, lbl, fm) : sc === REPORT_SCHEMA_BUNDLE_DIFF ? _rValBundleDiff(pObj, lbl, fm) : sc === REPORT_SCHEMA_STRESS_FUZZ ? _rValStressFuzz(pObj, lbl, fm) : _rValBundleSeries(pObj, lbl, fm);
    rec.summary = vRes.summary;
    if (vRes.schemaErrs.length) { schemaF += vRes.schemaErrs.length; errs.push(...vRes.schemaErrs); }
    if (vRes.consErrs.length) { consF += vRes.consErrs.length; errs.push(...vRes.consErrs); }
    if (_R_ANALYTICAL.has(sc)) analyticalRecs.push(rec);
    if (!vRes.lineage) { linF += 1; errs.push(lbl + ": missing lineage"); }
    else if (vRes.lineage.kind === "single") singles.push({ idx: idx, lbl: lbl, sha: vRes.lineage.sha256, bytes: vRes.lineage.bytes });
    else if (vRes.lineage.kind === "compare") compares.push({ idx: idx, lbl: lbl, bSha: vRes.lineage.baselineSha, bBytes: vRes.lineage.baselineBytes, cSha: vRes.lineage.candidateSha, cBytes: vRes.lineage.candidateBytes });
    else if (vRes.lineage.kind === "export") exportsList.push({ idx: idx, lbl: lbl, rec: rec, fm: fm, sha: vRes.lineage.sha256, bytes: vRes.lineage.bytes, bSha: vRes.lineage.baselineSha, bBytes: vRes.lineage.baselineBytes });
    else if (vRes.lineage.kind === "diff") diffsList.push({ idx: idx, lbl: lbl, rec: rec, fm: fm, hld: vRes.lineage.hld, inv: vRes.lineage.inv });
    else if (vRes.lineage.kind === "stress_fuzz") stressFuzzList.push(idx);
    else seriesList.push({ idx: idx, lbl: lbl, rec: rec, fm: fm, slots: vRes.lineage.slots, transitions: vRes.lineage.transitions });
    parsedArts.push({ idx: idx, rec: rec, baseOk: hygOk && !vRes.schemaErrs.length && !vRes.consErrs.length && vRes.lineage !== null });
  }

  let pSha = optExpSha, pBytes = null;
  const badLin = new Set();
  if (optHSha !== null) { if (pSha !== null && optHSha !== pSha) { linF += 1; errs.push("lineage: handoffs SHA mismatch"); } else pSha = optHSha; if (optHBytes !== null) pBytes = optHBytes; }
  if (opts.handoffsFailed === true) linF += 1;
  if (opts.baselineFailed === true) linF += 1;
  if (opts.candidateFailed === true) linF += 1;

  for (const s of singles) {
    if (pSha === null) pSha = s.sha; else if (s.sha !== pSha) { linF += 1; badLin.add(s.idx); errs.push(s.lbl + ": SHA mismatch"); }
    if (s.bytes !== null) { if (pBytes === null) pBytes = s.bytes; else if (_bi(s.bytes) !== _bi(pBytes)) { linF += 1; badLin.add(s.idx); errs.push(s.lbl + ": bytes mismatch"); } }
  }
  const isGoodMf = (mf, efm, i) => _o(mf) && _ts(mf.name) && _ts(mf.sha256) && _ts(mf.schema) && _ho(mf, "bytes") && _nn(mf.bytes, "/bundle/files/" + i + "/bytes", efm);
  if (exportsList.length > 1) {
    linF += 1; for (const ex of exportsList) badLin.add(ex.idx);
    errs.push("lineage: duplicate bundle-export/1 receipts (" + exportsList.length + ")");
  } else for (const ex of exportsList) {
    if (pSha === null) pSha = ex.sha; else if (ex.sha !== pSha) { linF += 1; badLin.add(ex.idx); errs.push(ex.lbl + ": primary SHA mismatch"); }
    if (pBytes === null) pBytes = ex.bytes; else if (_bi(ex.bytes) !== _bi(pBytes)) { linF += 1; badLin.add(ex.idx); errs.push(ex.lbl + ": primary bytes mismatch"); }
    if (ex.bSha !== null && optBSha !== null && (ex.bSha !== optBSha || (optBBytes !== null && _bi(ex.bBytes) !== _bi(optBBytes)))) { linF += 1; badLin.add(ex.idx); errs.push(ex.lbl + ": baseline mismatch"); }
    const ep = ex.rec.parsed, mFiles = (_o(ep.bundle) && _ar(ep.bundle.files)) ? ep.bundle.files : [], matches = Object.create(null);
    for (const mf of mFiles) if (_o(mf) && _ts(mf.name)) matches[mf.name] = "not_codropped";
    if (analyticalRecs.length && mFiles.length) {
      const byN = new Map();
      for (const ar of analyticalRecs) { if (byN.has(ar.name)) { linF += 1; badLin.add(ex.idx); badLin.add(ar.index); errs.push(ex.lbl + ": dup " + ar.name); } else byN.set(ar.name, ar); }
      const manR = new Set();
      for (let i = 0; i < mFiles.length; i++) {
        const mf = mFiles[i];
        if (!_o(mf)) { linF += 1; badLin.add(ex.idx); for (const ar of analyticalRecs) badLin.add(ar.index); errs.push(ex.lbl + ": malformed manifest entry"); continue; }
        if (mf.role !== "report") continue;
        if (!isGoodMf(mf, ex.fm, i)) { linF += 1; badLin.add(ex.idx); for (const ar of analyticalRecs) badLin.add(ar.index); errs.push(ex.lbl + ": malformed manifest report entry"); continue; }
        manR.add(mf.name); const ar = byN.get(mf.name);
        if (!ar || _bi(ar.bytes) !== _bi(mf.bytes) || ar.sha256 !== mf.sha256 || ar.schema !== mf.schema) { linF += 1; badLin.add(ex.idx); if (ar) badLin.add(ar.index); matches[mf.name] = "mismatch"; errs.push(ex.lbl + ": manifest mismatch " + mf.name); }
        else matches[mf.name] = "exact";
      }
      for (const ar of analyticalRecs) if (!manR.has(ar.name)) { linF += 1; badLin.add(ex.idx); badLin.add(ar.index); errs.push(ex.lbl + ": unmanifested " + ar.name); }
    }
    if (optHFiles.length && _o(ep.bundle) && _tb(ep.bundle.include_handoffs)) {
      if (ep.bundle.include_handoffs) {
        const hByN = new Map(), manH = new Set();
        for (const hf of optHFiles) { if (!hf.name || hByN.has(hf.name)) { linF += 1; badLin.add(ex.idx); errs.push(ex.lbl + ": dup handoff"); } else hByN.set(hf.name, hf); }
        for (let i = 0; i < mFiles.length; i++) {
          const mf = mFiles[i];
          if (!_o(mf)) { linF += 1; badLin.add(ex.idx); errs.push(ex.lbl + ": malformed manifest entry"); continue; }
          if (mf.role === "report") continue;
          if (!isGoodMf(mf, ex.fm, i)) { linF += 1; badLin.add(ex.idx); errs.push(ex.lbl + ": malformed manifest handoff entry"); continue; }
          manH.add(mf.name); const hf = hByN.get(mf.name);
          if (!hf || _bi(hf.bytes) !== _bi(mf.bytes) || hf.sha256 !== mf.sha256) { linF += 1; badLin.add(ex.idx); matches[mf.name] = "mismatch"; errs.push(ex.lbl + ": handoff mismatch " + mf.name); }
          else matches[mf.name] = "exact";
        }
        for (const hf of optHFiles) if (!hf.name || !manH.has(hf.name)) { linF += 1; badLin.add(ex.idx); errs.push(ex.lbl + ": extra handoff"); }
      } else {
        const seenLo = new Set(); let seenP = false, seenB = false;
        const distinctB = ex.bSha !== null && (ex.bSha !== ex.sha || _bi(ex.bBytes) !== _bi(ex.bytes));
        for (const hf of optHFiles) {
          if (hf.name) { const lo = hf.name.toLowerCase(); if (seenLo.has(lo)) { linF += 1; badLin.add(ex.idx); errs.push(ex.lbl + ": dup source handoff name"); continue; } seenLo.add(lo); }
          const okH = hf.sha256 === ex.sha && _bi(hf.bytes) === _bi(ex.bytes);
          const okB = distinctB && hf.sha256 === ex.bSha && _bi(hf.bytes) === _bi(ex.bBytes);
          if (okH) { if (seenP) { linF += 1; badLin.add(ex.idx); errs.push(ex.lbl + ": dup primary handoff binding"); } else seenP = true; }
          else if (okB) { if (seenB) { linF += 1; badLin.add(ex.idx); errs.push(ex.lbl + ": dup baseline handoff binding"); } else seenB = true; }
          else { linF += 1; badLin.add(ex.idx); errs.push(ex.lbl + ": source handoff mismatch"); }
        }
      }
    }
    if (ex.rec.summary) ex.rec.summary.codrop_matches = matches;
  }

  const links = [];
  for (const c of compares) {
    if (optBSha !== null && (c.bSha !== optBSha || (optBBytes !== null && _bi(c.bBytes) !== _bi(optBBytes)))) { linF += 1; badLin.add(c.idx); errs.push(c.lbl + ": baseline mismatch"); }
    if (optCSha !== null && (c.cSha !== optCSha || (optCBytes !== null && _bi(c.cBytes) !== _bi(optCBytes)))) { linF += 1; badLin.add(c.idx); errs.push(c.lbl + ": candidate mismatch"); }
    let linked = null;
    if (pSha !== null) {
      linked = (c.bSha === pSha && (pBytes === null || _bi(c.bBytes) === _bi(pBytes))) || (c.cSha === pSha && (pBytes === null || _bi(c.cBytes) === _bi(pBytes)));
      if (!linked) { linF += 1; badLin.add(c.idx); errs.push(c.lbl + ": unlinked compare"); }
    }
    links.push({ label: c.lbl, baseline_sha256: c.bSha, baseline_bytes: c.bBytes, candidate_sha256: c.cSha, candidate_bytes: c.cBytes, linked_to_primary: linked });
  }

  const coHFiles = optHFiles.length ? optHFiles : (optHSha !== null ? [{ name: null, bytes: optHBytes, sha256: optHSha }] : []);
  const expRepMap = ex => {
    const ep = ex.rec.parsed, byS = new Map();
    if (!(_o(ep.bundle) && _ar(ep.bundle.files))) return null;
    for (let i = 0; i < ep.bundle.files.length; i++) {
      const mf = ep.bundle.files[i];
      if (!_o(mf)) return null;
      if (mf.role !== "report") continue;
      if (!isGoodMf(mf, ex.fm, i) || byS.has(mf.schema)) return null;
      byS.set(mf.schema, mf);
    }
    return byS;
  };
  let diffMatchedSide = null;
  if (diffsList.length > 1) {
    linF += 1; for (const df of diffsList) badLin.add(df.idx);
    errs.push("lineage: duplicate bundle-diff/1 reports (" + diffsList.length + ")");
  } else if (diffsList.length === 1) {
    const df = diffsList[0], poss = { before: true, after: true }; let checked = false;
    for (const ar of analyticalRecs) {
      checked = true; const ie = df.inv[ar.schema], ip = "/diff/schema_inventory/" + _ep(ar.schema);
      const mB = Boolean(ie && ie.before_sha256 === ar.sha256 && _nn(ie.before_bytes, ip + "/before_bytes", df.fm) && _bi(ie.before_bytes) === _bi(ar.bytes) && ie.before_name === ar.name);
      const mA = Boolean(ie && ie.after_sha256 === ar.sha256 && _nn(ie.after_bytes, ip + "/after_bytes", df.fm) && _bi(ie.after_bytes) === _bi(ar.bytes) && ie.after_name === ar.name);
      if (!mB) poss.before = false; if (!mA) poss.after = false;
      if (!mB && !mA) { badLin.add(ar.index); errs.push(df.lbl + ": unmatched " + ar.name); }
    }
    for (const ex of exportsList) {
      checked = true; const byS = expRepMap(ex);
      if (!byS) { poss.before = poss.after = false; badLin.add(ex.idx); errs.push(df.lbl + ": malformed export"); continue; }
      for (const sd of ["before", "after"]) {
        let ok = df.hld.primary[sd + "_sha256"] === ex.sha && df.hld.primary[sd + "_bytes"] === ex.bytes && (ex.bSha !== null ? (df.hld.baseline[sd + "_sha256"] === ex.bSha && df.hld.baseline[sd + "_bytes"] === ex.bBytes && df.hld.candidate[sd + "_sha256"] === ex.sha && df.hld.candidate[sd + "_bytes"] === ex.bytes) : (df.hld.baseline[sd + "_sha256"] === null && df.hld.candidate[sd + "_sha256"] === null));
        for (const sc of REPORT_ANALYTICAL_SCHEMAS) {
          const ie = df.inv[sc], mf = byS.get(sc), bp = "/diff/schema_inventory/" + _ep(sc) + "/" + sd + "_bytes";
          if (ie[sd + "_sha256"] === null) { if (mf) ok = false; } else if (!mf || mf.sha256 !== ie[sd + "_sha256"] || !_nn(ie[sd + "_bytes"], bp, df.fm) || _bi(mf.bytes) !== _bi(ie[sd + "_bytes"]) || mf.name !== ie[sd + "_name"]) ok = false;
        }
        if (!ok) poss[sd] = false;
      }
    }
    for (const hf of coHFiles) {
      checked = true; let mB = false, mA = false;
      for (const rk of _R_DIFF_HROLES) {
        const he = df.hld[rk];
        if (he.before_sha256 === hf.sha256 && (he.before_bytes === null || hf.bytes === null || _bi(he.before_bytes) === _bi(hf.bytes))) mB = true;
        if (he.after_sha256 === hf.sha256 && (he.after_bytes === null || hf.bytes === null || _bi(he.after_bytes) === _bi(hf.bytes))) mA = true;
      }
      if (!mB) poss.before = false; if (!mA) poss.after = false;
      if (!mB && !mA) errs.push(df.lbl + ": unmatched handoffs");
    }
    if (checked) {
      if (!poss.before && !poss.after) { linF += 1; badLin.add(df.idx); for (const ar of analyticalRecs) badLin.add(ar.index); for (const ex of exportsList) badLin.add(ex.idx); errs.push(df.lbl + ": side intersection failed"); }
      else { const side = (poss.before && poss.after) ? "both" : (poss.before ? "before" : "after"); if (df.rec.summary) df.rec.summary.diff_matched_side = side; diffMatchedSide = side; if (pSha === null) { const pk = side === "after" ? "after" : "before"; pSha = df.hld.primary[pk + "_sha256"]; pBytes = df.hld.primary[pk + "_bytes"]; } }
    } else if (pSha === null && df.hld.primary.before_sha256 !== null && df.hld.primary.before_sha256 === df.hld.primary.after_sha256) { pSha = df.hld.primary.before_sha256; pBytes = df.hld.primary.before_bytes; }
  }

  let seriesMatchedBundles = null, seriesMatchedTransition = null;
  if (seriesList.length > 1) {
    linF += 1; for (const sr of seriesList) badLin.add(sr.idx);
    errs.push("lineage: duplicate bundle-series/1 (" + seriesList.length + ")");
  } else if (seriesList.length === 1) {
    const sr = seriesList[0], N = sr.slots.length, poss = Array(N).fill(true); let slotChk = false;
    for (const ar of analyticalRecs) {
      slotChk = true; let anyM = false;
      for (let k = 0; k < N; k++) {
        const se = sr.slots[k].inv[ar.schema];
        if (se && se.sha256 === ar.sha256 && se.bytesOk && _eqNB(se.bytes, ar.bytes) && se.name === ar.name) anyM = true; else poss[k] = false;
      }
      if (!anyM) { badLin.add(ar.index); errs.push(sr.lbl + ": unmatched " + ar.name); }
    }
    for (const ex of exportsList) {
      slotChk = true; const byS = expRepMap(ex);
      if (!byS) { poss.fill(false); badLin.add(ex.idx); errs.push(sr.lbl + ": malformed export"); continue; }
      for (let k = 0; k < N; k++) {
        const sl = sr.slots[k];
        let ok = sl.hld.primary.sha256 === ex.sha && _eqNB(sl.hld.primary.bytes, ex.bytes) && (ex.bSha !== null ? (sl.hld.baseline.sha256 === ex.bSha && _eqNB(sl.hld.baseline.bytes, ex.bBytes) && sl.hld.candidate.sha256 === ex.sha && _eqNB(sl.hld.candidate.bytes, ex.bytes)) : (sl.hld.baseline.sha256 === null && sl.hld.candidate.sha256 === null));
        for (const sc of REPORT_ANALYTICAL_SCHEMAS) {
          const se = sl.inv[sc], mf = byS.get(sc);
          if (se.sha256 === null) { if (mf) ok = false; } else if (!mf || mf.sha256 !== se.sha256 || !se.bytesOk || !_eqNB(mf.bytes, se.bytes) || mf.name !== se.name) ok = false;
        }
        if (!ok) poss[k] = false;
      }
    }
    for (const hf of coHFiles) {
      slotChk = true; let anyM = false;
      for (let k = 0; k < N; k++) {
        if (_R_DIFF_HROLES.some(rk => { const he = sr.slots[k].hld[rk]; return he.sha256 === hf.sha256 && (he.bytes === null || hf.bytes === null || _eqNB(he.bytes, hf.bytes)); })) anyM = true; else poss[k] = false;
      }
      if (!anyM) errs.push(sr.lbl + ": unmatched handoffs");
    }
    if (slotChk) {
      const mLabels = sr.slots.filter((_, k) => poss[k]).map(s => s.label);
      if (!mLabels.length) {
        linF += 1; badLin.add(sr.idx);
        for (const ar of analyticalRecs) badLin.add(ar.index);
        for (const ex of exportsList) badLin.add(ex.idx);
        errs.push(sr.lbl + ": slot intersection failed");
      } else {
        seriesMatchedBundles = mLabels;
        if (sr.rec.summary) sr.rec.summary.series_matched_bundles = mLabels;
        if (pSha === null) { const fk = poss.indexOf(true); pSha = sr.slots[fk].hld.primary.sha256; pBytes = sr.slots[fk].hld.primary.bytes; }
      }
    } else if (pSha === null && sr.slots[0].hld.primary.sha256 !== null && sr.slots.every(s => s.hld.primary.sha256 === sr.slots[0].hld.primary.sha256 && _eqNB(s.hld.primary.bytes, sr.slots[0].hld.primary.bytes))) {
      pSha = sr.slots[0].hld.primary.sha256; pBytes = sr.slots[0].hld.primary.bytes;
    }
    if (optExpSha !== null && !sr.slots.some((sl, k) => (!slotChk || poss[k]) && sl.hld.primary.sha256 === optExpSha)) {
      linF += 1; badLin.add(sr.idx); errs.push(sr.lbl + ": expected handoffs SHA mismatch");
    }
    if (diffsList.length === 1) {
      const df = diffsList[0], dp = df.rec.parsed, ks = ["schema_inventory", "handoffs_lineage_diff", "generator_drift", "regressions", "improvements"];
      const mTr = sr.transitions.find(({ pair: t }) => df.fm.size === 0 && sr.fm.size === 0 && _o(dp) && _o(dp.diff) && _ho(dp, "summary") && _ho(t, "summary") && _ho(dp.diff, "identical") && _ho(t, "identical") && dp.diff.identical === t.identical && _rEq(dp.summary, t.summary) && ks.every(k => _ho(dp.diff, k) && _ho(t, k) && _rEq(dp.diff[k], t[k])));
      if (!mTr) { linF += 1; badLin.add(sr.idx); badLin.add(df.idx); errs.push(sr.lbl + ": diff transition mismatch"); }
      else {
        seriesMatchedTransition = mTr.tag;
        if (sr.rec.summary) sr.rec.summary.series_matched_transition = mTr.tag;
        if (df.rec.summary) df.rec.summary.series_matched_transition = mTr.tag;
      }
    }
  }
  if (stressFuzzList.length && !(singles.length || compares.length || exportsList.length || diffsList.length || seriesList.length) && (optExpSha !== null || optHSha !== null || optBSha !== null || optCSha !== null || optHFiles.length > 0)) {
    linF += 1;
    for (const sfIdx of stressFuzzList) badLin.add(sfIdx);
    errs.push("lineage: stress-fuzz/1 report has no handoffs SHA-256 lineage to bind against handoffs inputs");
  }
  for (const pa of parsedArts) pa.rec.valid = pa.baseOk && !badLin.has(pa.idx);
  const allOk = parsedArts.length === items.length && !sawUnsafeFile && !sawJsonErr, hasLin = singles.length > 0 || compares.length > 0 || exportsList.length > 0 || diffsList.length > 0 || seriesList.length > 0 || stressFuzzList.length > 0;
  checks.strict_json = sawJsonErr ? "fail" : (evalJson ? "pass" : "not_evaluated");
  checks.schema_and_fail_closed = schemaF > 0 ? "fail" : (allOk ? "pass" : "not_evaluated");
  checks.hygiene_and_privacy = hygF > 0 ? "fail" : (hygCnt === items.length && !sawJsonErr ? "pass" : "not_evaluated");
  checks.internal_conservation = consF > 0 ? "fail" : (allOk && schemaF === 0 ? "pass" : "not_evaluated");
  checks.lineage_consistency = linF > 0 ? "fail" : (allOk && hasLin ? "pass" : "not_evaluated");
  const unsafeIo = Boolean(sawUnsafeFile || sawUnsafeJson), bounded = _rBoundErrors(errs);
  const valid = !unsafeIo && !bounded.errors.length && Object.values(checks).every(v => v === "pass");
  const linOut = { primary_handoffs_sha256: pSha, primary_handoffs_bytes: pBytes, baseline_sha256: optBSha, candidate_sha256: optCSha, expect_handoffs_sha256: optExpSha, single_source_artifact_count: singles.length, compare_artifact_count: compares.length, comparison_links: links };
  if (recs.some(r => r.schema === REPORT_SCHEMA_BUNDLE_DIFF)) linOut.diff_matched_side = diffMatchedSide;
  if (recs.some(r => r.schema === REPORT_SCHEMA_BUNDLE_SERIES)) { linOut.series_matched_bundles = seriesMatchedBundles; linOut.series_matched_transition = seriesMatchedTransition; }
  return { valid: valid, unsafe_io: unsafeIo, usage_error: false, checks: checks, artifacts: recs, lineage: linOut, errors: bounded.errors, errors_truncated: bounded.truncated };
}

function verifyReportArtifactBytes(inputBytes, sourceName) {
  const res = verifyReportBundle([{ name: sourceName || "local-report.json", bytes: inputBytes }], {});
  const a = res.artifacts[0] || null;
  return { valid: res.valid, unsafe_io: res.unsafe_io, schema: a ? a.schema : null, sha256: a ? a.sha256 : null, bytes: a ? a.bytes : null, checks: res.checks, errors: res.errors, errors_truncated: res.errors_truncated, summary: a ? a.summary : null, lineage: res.lineage, parsed: a ? a.parsed : null };
}

function buildSyntheticSamplePreview(kind, fixture) {
  if (kind !== "export" && kind !== "diff" && kind !== "series") throw new Error("bad preview kind");
  const f = _o(fixture) && _ar(fixture.scenarios) && fixture.scenarios.length ? fixture : { path: "handoffs.json", scenarios: [] };
  const E = new TextEncoder(), hN = _rSafeDisplayName(f.path || "handoffs.json");
  const hR = E.encode(JSON.stringify({ schema: AUDIT_SCHEMA_ID, scenarios: f.scenarios }, null, 2) + "\n");
  const hB = hR.byteLength, hS = sha256Hex(hR), H = t => sha256Hex(E.encode("synthetic-preview:" + t));
  const F = (ks, v, x) => { const o = {}; for (const k of ks) o[k] = v; return Object.assign(o, x); };
  const gen = (k, s) => ({ name: "artifact_bundle_" + k + ".py", version: "1", sha256: H("g:" + (s || k)) });
  const T = (sc, k, x) => ({ ...Object.fromEntries(_R_FC9), schema: sc, bg_gates_status: "BG-001..015 UNRESOLVED", authorizes: [], generator: gen(k), repo_root: { anchored: false, marker: "artifact_bundle_" + k + ".py" }, notes: ["SYNTHETIC IN-BROWSER PREVIEW generated client-side from embedded study fixtures (not an uploaded local file)."], ...x });
  const vC = F(_R_VCHK_KEYS, "pass", { explorer_html: "not_evaluated" });
  const vL = (n, e) => F(_R_VLIN_KEYS, null, { primary_handoffs_sha256: hS, primary_handoffs_bytes: hB, expect_handoffs_sha256: e ? hS : null, single_source_artifact_count: n, compare_artifact_count: 0 });
  const out = (label, payload) => ({ filename: "synthetic-preview-" + kind + ".json", label, payload });
  if (kind === "export") {
    const fs = _R_EXP_REQ_FILES.map((n, i) => ({ name: n, role: "report", schema: _R_EXP_RMAP[n], bytes: (i + 2) * 1024, sha256: H("e" + i) }));
    fs.push({ name: hN, role: "handoffs", schema: AUDIT_SCHEMA_ID, bytes: hB, sha256: hS });
    return out("Export Receipt (bundle-export/1)", T(REPORT_SCHEMA_BUNDLE_EXPORT, "export", {
      inputs: { handoffs: { name: hN, sha256: hS, bytes: hB, copied_as: hN }, baseline: null },
      options: F(_R_EXP_OKEYS, null, { as_of_minute: 55, compare_from_minute: 46, doc_steady_state_minute: 60, include_handoffs: true, queue_lifecycle_latency_deltas: [0, 15], triage_policy: "audit_queue_order", triage_review_minutes: 10, triage_shifts: [], envelope_policies: ["audit_queue_order"], envelope_receipt_deltas: [0], envelope_receipt_scope: "all_recorded", envelope_review_minutes: [10], envelope_shift_starts: [40], envelope_shift_durations: [20], envelope_sla_max_wait: 35 }),
      bundle: { files: fs, report_file_count: 4, handoff_file_count: 1, total_file_count: 5, total_bytes: fs.reduce((a, x) => a + x.bytes, 0), include_handoffs: true, receipt_excluded_from_out_dir: true },
      self_verification: { valid: true, unsafe_io: false, error_count: 0, artifact_count: 4, verified_artifact_count: 4, replayed_artifact_count: 4, checks: vC, lineage: vL(4, true), verifier_generator: gen("verify", "v") }
    }));
  }
  const [, QL, , RT, , , LI] = REPORT_ANALYTICAL_SCHEMAS;
  const D = (b, a) => ({ before: b, after: a, delta: a - b }), V = (b, a) => ({ before: b, after: a, changed: b !== a });
  const zH = F(_R_DIFF_HKEYS, null, { changed: false });
  const hld = { primary: { before_sha256: hS, after_sha256: hS, before_bytes: hB, after_bytes: hB, bytes_delta: 0, changed: false }, baseline: zH, candidate: zH };
  const I = (bM, aM) => {
    const inv = {}; let cmp = 0, idC = 0, chgC = 0;
    for (const s of REPORT_ANALYTICAL_SCHEMAS) {
      const bf = bM[s], af = aM[s];
      if (!bf && !af) inv[s] = F(_R_DIFF_IKEYS, null, { status: "absent" });
      else {
        const [bn, bb, bs] = bf, [an, ab, as] = af, eq = bs === as && bb === ab;
        inv[s] = { status: eq ? "identical" : "changed", before_name: bn, before_bytes: bb, before_sha256: bs, after_name: an, after_bytes: ab, after_sha256: as, bytes_delta: ab - bb };
        cmp++; if (eq) idC++; else chgC++;
      }
    }
    return { inv, cmp, idC, chgC };
  };
  const S = (c, i, ch, r, im, id) => F(_R_DIFF_SCKS, 0, { compared_schema_count: c, identical_schema_count: i, changed_schema_count: ch, regression_count: r, improvement_count: im, identical: id });
  const L = (schema, metric, b, a) => ({ schema, scope: "document", metric, before: b, after: a, delta: a - b, direction: a > b ? "regressed" : "improved" });
  const M = (scs, x) => ({ artifact_count: scs.length, handoff_file_count: 1, unsafe_io: false, verified: true, schemas: scs, checks: vC, lineage: vL(scs.length, false), ...x });
  const Z = (inv, regs, imps) => ({ schema_inventory: inv, handoffs_lineage_diff: hld, generator_drift: [], regressions: regs, improvements: imps });
  const ok = { valid: true, unsafe_io: false, error_count: 0, errors: [], errors_truncated: false }, G0 = { check_generator_sha256: true, replay: true };
  if (kind === "diff") {
    const liN = "07-local-receipt.json", scs = [LI], { inv } = I({ [LI]: [liN, 1024, H("li0")] }, { [LI]: [liN, 1056, H("li1")] }), scD = {}, d0 = v => D(v, v);
    for (const s of REPORT_ANALYTICAL_SCHEMAS) scD[s] = { status: "absent" };
    scD[LI] = { status: "changed", as_of_minute: d0(55), compare_from_minute: d0(46), dependency_issue_count: d0(2), max_queue_depth: D(2, 3), steady_state_minute: d0(60), total_queue_job_minutes: D(45, 38), scenario: V("s0", "s0"), source_name: V(hN, hN), review_queue_diff: { count_delta: 0, entered: [], exited: [] } };
    return out("2-Bundle Diff (bundle-diff/1)", T(REPORT_SCHEMA_BUNDLE_DIFF, "diff", {
      ...ok, options: G0, checks: F(_R_DCHK_KEYS, "pass"), bundles: { before: M(scs), after: M(scs) }, summary: S(1, 0, 1, 1, 1, false),
      diff: { identical: false, ...Z(inv, [L(LI, "max_queue_depth", 2, 3)], [L(LI, "total_queue_job_minutes", 45, 38)]), schemas: scD }
    }));
  }
  const scs = [QL, RT], B = ["s0-base", "s1-spike", "s2-recover"], qN = "02-queue-lifecycle.json", rN = "04-review-triage.json", rt0 = [rN, 3072, H("rt0")];
  const G = [{ [QL]: [qN, 4096, H("ql0")], [RT]: rt0 }, { [QL]: [qN, 4210, H("ql1")], [RT]: [rN, 3184, H("rt1")] }, { [QL]: [qN, 4052, H("ql2")], [RT]: rt0 }];
  const mD = [[QL, "total_queue_job_minutes", [42, 78, 30]], [RT, "triaged_transient_churn_count", [1, 3, 1]], [RT, "untriaged_persistent_count", [1, 4, 1]]];
  const P = (i0, i1, si) => {
    const { inv, cmp, idC, chgC } = I(G[i0], G[i1]), regs = [], imps = [];
    for (const [s, m, vs] of mD) { const b = vs[i0], a = vs[i1]; if (a > b) regs.push(L(s, m, b, a)); else if (a < b) imps.push(L(s, m, b, a)); }
    const id = !chgC && !regs.length && !imps.length, o = { from_index: i0, to_index: i1, from_label: B[i0], to_label: B[i1], identical: id, ...Z(inv, regs, imps), summary: S(cmp, idC, chgC, regs.length, imps.length, id) };
    if (si !== null) o.step_index = si;
    return o;
  };
  const mS = mD.map(([schema, metric, values]) => {
    const sd = [values[1] - values[0], values[2] - values[1]];
    return { schema, scope: "document", metric, direction: "lower_is_better", kind: "integer", present: [true, true, true], values, step_deltas: sd, net_delta: values[2] - values[0], step_delta_sum: sd[0] + sd[1], telescoping_exact: true, trajectory: "non_monotonic", improving_steps: 1, regressing_steps: 1, unchanged_steps: 0, null_transition_steps: 0, feasibility_transitions: [] };
  });
  const nmK = (_R_SER_NMC + ",net_delta,step_deltas").split(",");
  const nm = mS.map(m => { const o = { round_trip_zero_net: m.values[0] === m.values[2] }; for (const k of nmK) o[k] = m[k]; return o; });
  return out("3-Bundle Series (bundle-series/1)", T(REPORT_SCHEMA_BUNDLE_SERIES, "series", {
    ...ok, options: { ...G0, handoffs_source_count: 1 }, checks: F(_R_SCHK_KEYS, "pass"),
    bundles: B.map((label, index) => M(scs, { index, label })),
    summary: F(_R_SER_SCKS, 0, { bundle_count: 3, step_count: 2, all_identical: false, telescoping_exact: true, tracked_metric_count: 3, non_monotonic_metric_count: 3, total_step_regressions: 3, total_step_improvements: 3, steps_with_regressions: 1, net_improvement_count: 1 }),
    series: {
      steps: [P(0, 1, 0), P(1, 2, 1)], net: P(0, 2, null), metric_series: mS, non_monotonic_metrics: nm,
      telescoping_audit: { all_exact: true, checked_metric_count: 3, checked_subspan_count: 3, mismatch_count: 0 },
      boolean_cell_summary: F(_R_SER_BCSCKS, 0, { non_monotonic_boolean_metrics: [] }),
      campaign_drift: { all_bundles_identical: false, generator_drift_steps: [], lineage_change_steps: [], schema_churn_steps: [] }
    }
  }));
}

const _R_WIN_RES = /^(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])$/i, _R_ERV = "python3 -B explorer_report_verify.py verify ";
function _cleanDl(r) {
  if (!_ts(r) || r.indexOf("\x00") !== -1 || _rHasLoneSurrogate(r)) return "";
  const s = _rRedactHostPaths(r.replace(/[\x00-\x1f\x7f-\x9f]/g, "").replace(/\\/g, "/")).trim();
  if (!s) return "";
  const g = s.split(/[/\\]+/).filter(Boolean), l = g[g.length - 1];
  if (!l || l.indexOf("<host>") !== -1 || l.indexOf("<repo>") !== -1 || l.indexOf("<redacted>") !== -1 || l.indexOf("<invalid-path>") !== -1 || l.indexOf("<file>") !== -1) return "";
  const t = l.replace(/^[A-Za-z]:/, "").replace(/\.json$/i, "").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/\.{2,}/g, ".").replace(/-{2,}/g, "-").replace(/^[._-]+|[._-]+$/g, "").slice(0, 75).replace(/[._-]+$/g, "");
  return (!t || _R_WIN_RES.test(t.split(".")[0])) ? "" : t + ".json";
}
function sanitizeDownloadFilename(raw, fb) { return _cleanDl(raw) || _cleanDl(fb) || "artifact.json"; }
function selectDownloadableArtifact(st, i) {
  if (!_o(st) || !_o(st.res) || !_ar(st.res.artifacts) || !_ar(st.reportItems) || !Number.isInteger(i) || i < 0) return null;
  const a = st.res.artifacts[i], it = st.reportItems[i];
  if (!_o(a) || a.valid !== true || !_o(it) || !(it.bytes instanceof Uint8Array) || !it.bytes.byteLength) return null;
  if (!_sh(a.sha256) || it.bytes.byteLength > REPORT_MAX_ARTIFACT_BYTES || sha256Hex(it.bytes) !== a.sha256) return null;
  const p = Boolean(st.isSyntheticPreview), isSent = a.name === "<invalid-path>" || a.name === "<redacted>" || a.name === "<file>";
  const rawN = isSent ? a.name : ((_ts(it.name) && it.name) ? it.name : a.name);
  return { filename: sanitizeDownloadFilename(rawN, p ? "synthetic-preview.json" : "selected-report.json"), bytes: it.bytes, label: p ? "Download Preview JSON" : "Download Selected JSON" };
}
function buildBundleVerifyCliHint(selName, hName) {
  const sf = sanitizeDownloadFilename(selName, "report.json");
  return _R_ERV + sf + (_ts(hName) && hName ? " --handoffs " + sanitizeDownloadFilename(hName, "handoffs.json") : "") + " --json";
}
function buildReceiptVerifyCliHints(src, rName) {
  const rf = sanitizeDownloadFilename(rName, "local-inspector-receipt.json");
  return { receiptFilename: rf, withHandoffs: buildBundleVerifyCliHint(rf, sanitizeDownloadFilename(src, "handoffs.json")), standalone: buildBundleVerifyCliHint(rf, null) };
}
function buildBundleReplayCliHint(res, loadedH, roles) {
  const sd = sanitizeDownloadFilename, arts = _o(res) && _ar(res.artifacts) ? res.artifacts : [], lin = _o(res) && _o(res.lineage) ? res.lineage : {}, rl = _o(roles) ? roles : {}, lh = _ar(loadedH) ? loadedH : [];
  if (arts.some(a => _o(a) && a.schema === REPORT_SCHEMA_BUNDLE_SERIES)) {
    const isSer = a => _o(a) && a.schema === REPORT_SCHEMA_BUNDLE_SERIES && _o(a.parsed) && _ar(a.parsed.bundles);
    const sa = arts.find(a => isSer(a) && a.valid === true) || arts.find(isSer);
    const seen = new Set(), uLabels = [];
    if (sa) {
      for (const b of sa.parsed.bundles) {
        if (!_o(b) || !_ts(b.label) || !_R_SER_LBL.test(b.label) || b.label === "." || b.label === ".." || seen.has(b.label)) continue;
        seen.add(b.label);
        uLabels.push(b.label);
        if (uLabels.length >= 16) break;
      }
    }
    const bArgs = uLabels.length >= 2 ? uLabels.map((lbl, i) => "--bundle=" + lbl + "=<dir-" + i + ">").join(" ") : "";
    return "python3 -B artifact_bundle_series.py analyze " + (bArgs || "--bundle=s0=<dir-0> --bundle=s1=<dir-1>") + " --replay --check-generator-sha256";
  }
  if (arts.some(a => _o(a) && a.schema === REPORT_SCHEMA_BUNDLE_DIFF)) {
    return "python3 -B artifact_bundle_diff.py diff --before-dir <before-dir> --after-dir <after-dir> --replay --check-generator-sha256";
  }
  if (arts.length && arts.every(a => _o(a) && a.schema === REPORT_SCHEMA_STRESS_FUZZ)) {
    return "python3 -B stress_fuzz_harness.py check";
  }
  const ea = arts.find(a => _o(a) && a.valid === true && a.schema === REPORT_SCHEMA_BUNDLE_EXPORT && _o(a.parsed) && _o(a.parsed.bundle) && _ar(a.parsed.bundle.files));
  const eN = ea ? ea.parsed.bundle.files.filter(f => _o(f) && f.role === "report" && _ts(f.name)).map(f => sd(f.name, "report.json")) : [];
  const rNames = eN.length ? eN : arts.filter(a => _o(a) && a.schema !== REPORT_SCHEMA_STRESS_FUZZ).map(a => sd(a.name, "report.json"));
  const cp = ["python3 -B artifact_bundle_verify.py verify", rNames.length ? rNames.join(" ") : "report.json"];
  if (ea && _o(ea.parsed.inputs) && _o(ea.parsed.inputs.handoffs)) {
    const hIn = ea.parsed.inputs.handoffs, hCli = sd(_ts(hIn.copied_as) ? hIn.copied_as : (_ts(hIn.name) ? hIn.name : ""), "handoffs.json");
    cp.push("--handoffs " + hCli);
    if (_o(ea.parsed.inputs.baseline)) {
      const bIn = ea.parsed.inputs.baseline;
      cp.push("--baseline " + sd(_ts(bIn.copied_as) ? bIn.copied_as : (_ts(bIn.name) ? bIn.name : ""), "baseline.json"), "--candidate " + hCli);
    }
    cp.push("--replay --check-generator-sha256");
  } else {
    const hN = x => _o(x) ? ((_ts(x.rawName) && x.rawName) ? x.rawName : x.name) : "";
    if (lin.single_source_artifact_count > 0 || (rl.primary && lin.compare_artifact_count === 0)) {
      cp.push("--handoffs " + sd(hN(rl.primary) || hN(lh[0]), "handoffs.json"));
    }
    if (lin.compare_artifact_count > 0) {
      const bRaw = hN(rl.baseline) || (_o(rl.primary) && rl.primary !== rl.candidate ? hN(rl.primary) : "");
      cp.push("--baseline " + sd(bRaw, "baseline.json") + " --candidate " + sd(hN(rl.candidate), "candidate.json"));
    }
    cp.push("--replay");
  }
  return cp.join(" ");
}
"""

REPORT_VERIFY_JS: str = "\n" + compact_js(_REPORT_VERIFY_JS_SRC) + "\n"

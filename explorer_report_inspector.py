#!/usr/bin/env python3
"""Additive Explorer v8 multi-kind offline report, export-receipt, bundle-diff & series inspector.

Pure Python standard library (Python 3.9-3.13 compatible). Supplies read-only
browser verification JS (embedded inside ``BEGIN_AUDIT_ENGINE..END_AUDIT_ENGINE``),
Section 10 bundle/report inspector CSS, HTML markup, DOM-only UI JS imported
by ``build_explorer.py`` to produce Offline Audit Explorer v8 at ``docs/index.html``,
plus a pure-stdlib Python v8 reference oracle (:func:`verify_v8_bundle_bytes`,
aliased as :func:`verify_v7_bundle_bytes`) using only stdlib + :mod:`cli_hygiene`
+ :mod:`strict_inputs` (zero circular imports).

Design boundaries (hard):
- Zero analytical solvers are ported to JavaScript (``AGENTS.md``). The browser
  performs strictly read-only strict-JSON, schema/fail-closed, hygiene/privacy,
  internal conservation, and cross-artifact SHA-256 lineage verification matching
  ``artifact_bundle_verify.verify_bundle(..., replay=False)`` across all 7
  analytical schemas plus ``synthetic-aerial-artifact-bundle-export/1``,
  ``synthetic-aerial-artifact-bundle-diff/1``, and
  ``synthetic-aerial-artifact-bundle-series/1``, and explicitly directs
  cryptographic ``--replay`` reproduction to the Python CLI.
- All host-path detection regular expressions are constructed from split/escaped
  character sequences so neither this Python module nor generated ``docs/index.html``
  embeds literal host-path substrings.
- Zero ``innerHTML`` / ``outerHTML`` / ``insertAdjacentHTML`` / ``document.write`` /
  external network APIs; strict ``default-src 'none'`` CSP preserved.
- Leaves all 83 frozen files (82 immutable files + ``strict_inputs.py``) and the
  65/65 JSON inventory 100% byte-identical.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any, Sequence

import cli_hygiene
import strict_inputs

def compact_base_engine_js(code: str) -> str:
    """Compact base audit engine JS while preserving BEGIN_AUDIT_ENGINE & staffingSlaSatisfied signature."""
    marker = "function staffingSlaSatisfied(untriaged, maxWait, slaMaxWait)"
    out = compact_js(code)
    out = out.replace("function staffingSlaSatisfied(untriaged,maxWait,slaMaxWait)", marker)
    return "      // BEGIN_AUDIT_ENGINE\n" + out


_REGEX_PREV_KEYWORDS = frozenset(
    {
        "return",
        "case",
        "else",
        "throw",
        "typeof",
        "void",
        "in",
        "of",
        "new",
        "delete",
        "yield",
        "await",
        "do",
        "instanceof",
    }
)
_REGEX_PREV_PUNCT = frozenset("=(,[!&|?:;{}+-*%^~<>")


def compact_js(source: str) -> str:
    """Deterministically strip JS comments and redundant whitespace outside string/regex literals."""
    code = source
    out: list[str] = []
    i = 0
    n = len(code)
    in_str: str | None = None
    while i < n:
        ch = code[i]
        if in_str is not None:
            if ch in "\r\n":
                raise ValueError("unterminated string literal in compact_js")
            out.append(ch)
            if ch == "\\":
                if i + 1 >= n:
                    raise ValueError("unterminated string literal in compact_js")
                i += 1
                out.append(code[i])
            elif ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            end = code.find("\n", i)
            i = n if end == -1 else end
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            end = code.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated block comment in compact_js")
            has_nl = "\n" in code[i + 2 : end]
            i = end + 2
            if out and i < n:
                prev_c = out[-1]
                next_c = code[i]
                if has_nl:
                    if prev_c != "\n" and not (prev_c in "{;," and next_c != "/"):
                        out.append("\n")
                else:
                    prev_w = prev_c.isalnum() or prev_c in "_$"
                    next_w = next_c.isalnum() or next_c in "_$"
                    if (prev_w and next_w) or (prev_c == next_c and prev_c in "+-/"):
                        out.append(" ")
            continue
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "`":
            raise ValueError("template literals not supported by compact_js")
        if ch == "/":
            # Detect regex literal from previous emitted non-whitespace char/token.
            j = len(out) - 1
            while j >= 0 and out[j] in " \t\r\n":
                j -= 1
            prev_c = out[j] if j >= 0 else ""
            is_inc_dec = prev_c in "+-" and j >= 1 and out[j - 1] == prev_c
            is_punct = bool(prev_c) and (prev_c in _REGEX_PREV_PUNCT) and not is_inc_dec
            is_kw = False
            if prev_c and (prev_c.isalnum() or prev_c in "_$"):
                k = j
                while k >= 0 and (out[k].isalnum() or out[k] in "_$"):
                    k -= 1
                m = k
                while m >= 0 and out[m] in " \t\r\n":
                    m -= 1
                is_kw = (m < 0 or out[m] != ".") and ("".join(out[k + 1 : j + 1]) in _REGEX_PREV_KEYWORDS)
            if not prev_c or is_punct or is_kw:
                out.append(ch)
                i += 1
                in_cls = False
                closed_regex = False
                while i < n:
                    c2 = code[i]
                    if c2 in "\r\n\u2028\u2029":
                        raise ValueError("unterminated regex literal in compact_js")
                    out.append(c2)
                    if c2 == "\\":
                        if i + 1 >= n or code[i + 1] in "\r\n\u2028\u2029":
                            raise ValueError("unterminated regex literal in compact_js")
                        i += 1
                        out.append(code[i])
                    elif c2 == "[":
                        in_cls = True
                    elif c2 == "]":
                        in_cls = False
                    elif c2 == "/" and not in_cls:
                        closed_regex = True
                        i += 1
                        break
                    i += 1
                if not closed_regex:
                    raise ValueError("unterminated regex literal in compact_js")
                continue
        if ch in " \t\r\n":
            saw_nl = False
            while i < n and code[i] in " \t\r\n":
                if code[i] == "\n":
                    saw_nl = True
                i += 1
            if not out or i >= n:
                continue
            prev_c = out[-1]
            next_c = code[i]
            if saw_nl:
                if prev_c == "\n" or (prev_c in "{;," and next_c != "/"):
                    pass
                else:
                    out.append("\n")
            else:
                prev_w = prev_c.isalnum() or prev_c in "_$"
                next_w = next_c.isalnum() or next_c in "_$"
                if (prev_w and next_w) or (prev_c == next_c and prev_c in "+-/"):
                    out.append(" ")
            continue
        out.append(ch)
        i += 1
    if in_str is not None:
        raise ValueError("unterminated string literal in compact_js")
    return "".join(out)


_compact_js = compact_js


_REPORT_VERIFY_JS_SRC: str = r"""
// Read-only multi-kind report, export-receipt, bundle-diff & bundle-series verifier (Explorer v8).
// Mirrors artifact_bundle_verify.verify_bundle(..., replay=False) across all 7
// analytical schemas plus bundle-export/1, bundle-diff/1, and bundle-series/1 without
// porting any analytical solver to JavaScript.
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
  REPORT_SCHEMA_BUNDLE_SERIES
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

const _R_UTOK = '[^\\s/\\\\"\'`,;:()\\[\\]{}<>?!]+';
const _R_HOST_PATS = [
  ["host work" + "space path", new RegExp("\\x2f+work" + "space(?![A-Za-z0-9_-])")],
  ["host " + "\x2fho" + "me path", new RegExp("\\x2f+ho" + "me\\x2f+" + _R_UTOK)],
  ["host Windows user path", new RegExp("[A-Za-z]:(?:\\\\+|\\x2f+)[Uu][Ss][Ee]" + "[Rr][Ss](?:\\\\+(?:" + _R_UTOK + "(?: +" + _R_UTOK + ")*(?=\\\\)|" + _R_UTOK + ")|\\x2f+(?:" + _R_UTOK + "(?: +" + _R_UTOK + ")*(?=\\x2f)|" + _R_UTOK + ")|(?![A-Za-z0-9_-]))")],
  ["host " + "\x2fUs" + "ers path", new RegExp("\\x2f+Us" + "ers\\x2f+" + _R_UTOK)]
];
const _R_HOST_GPATS = _R_HOST_PATS.map(p => new RegExp(p[1].source, "g"));

const _rFindHostPathLeak = t => { if (!_ts(t)) return null; for (const p of _R_HOST_PATS) if (p[1].test(t)) return p[0]; return null; };
function _rRedactHostPaths(t) { let o = _rSafeStr(t); for (const re of _R_HOST_GPATS) o = o.replace(re, "<host>"); return o; }
function _rSafeDisplayName(n) {
  if (!_ts(n) || !n || n.indexOf("\x00") !== -1) return "<invalid-path>";
  const ps = n.replace(/\\/g, "/").split("/").filter(Boolean), cl = _rRedactHostPaths(ps.length ? ps[ps.length - 1] : "<file>");
  return _rFindHostPathLeak(cl) !== null ? "<redacted>" : cl;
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
function _rCanonForScan(val) {
  const s = JSON.stringify(val, (_k, v) => typeof v === "bigint" ? v.toString() : v);
  return _ts(s) ? s.replace(/[\u007f-\uffff]/g, c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")) : String(s);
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
  if (!_ts(n) || !n || n.indexOf("\x00") !== -1) return f + " bad";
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
const _rBytes = b => b instanceof Uint8Array ? b : b instanceof ArrayBuffer ? new Uint8Array(b) : ArrayBuffer.isView(b) ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength) : null;

function buildLocalInspectorReceipt(sourceName, byteLen, shaHex, scenarioId, lifecycle, asOfMin, cmpMin, curRep, delta) {
  let cleanSrc = _vn(sourceName, "src") === null ? sourceName : _rSafeDisplayName(sourceName);
  if (_vn(cleanSrc, "src") !== null) cleanSrc = "local-handoffs.json";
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

function verifyReportBundle(items, options) {
  const opts = _o(options) ? options : {};
  const checks = { strict_json: "not_evaluated", schema_and_fail_closed: "not_evaluated", hygiene_and_privacy: "not_evaluated", internal_conservation: "not_evaluated", lineage_consistency: "not_evaluated" };
  const emptyLin = { primary_handoffs_sha256: null, primary_handoffs_bytes: null, baseline_sha256: null, candidate_sha256: null, expect_handoffs_sha256: null, single_source_artifact_count: 0, compare_artifact_count: 0, comparison_links: [] };
  const uErr = msg => ({ valid: false, unsafe_io: false, usage_error: true, checks: checks, artifacts: [], lineage: emptyLin, errors: [msg], errors_truncated: false });
  if (!_ar(items) || !items.length) return uErr("at least one artifact required");
  if (items.length > REPORT_MAX_ARTIFACTS) return uErr("artifact count exceeds " + REPORT_MAX_ARTIFACTS);
  const optExpSha = opts.expectedHandoffsSha256 !== undefined ? opts.expectedHandoffsSha256 : null;
  if (optExpSha !== null && !_sh(optExpSha)) return uErr("expectedHandoffsSha256 invalid");
  const isB = x => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
  const optHSha = _sh(opts.handoffsSha256) ? opts.handoffsSha256 : null, optHBytes = isB(opts.handoffsBytes) ? opts.handoffsBytes : null;
  const optBSha = _sh(opts.baselineSha256) ? opts.baselineSha256 : null, optBBytes = isB(opts.baselineBytes) ? opts.baselineBytes : null;
  const optCSha = _sh(opts.candidateSha256) ? opts.candidateSha256 : null, optCBytes = isB(opts.candidateBytes) ? opts.candidateBytes : null;
  const optHFiles = _ar(opts.handoffFiles) ? opts.handoffFiles.filter(h => _o(h) && _sh(h.sha256) && isB(h.bytes)).map(h => ({ name: _ts(h.name) ? _rSafeDisplayName(h.name) : null, bytes: h.bytes, sha256: h.sha256 })) : [];

  let evalJson = false, sawUnsafeFile = false, sawJsonErr = false, sawUnsafeJson = false, schemaF = 0, hygF = 0, hygCnt = 0, consF = 0, linF = 0;
  const errs = [], recs = [], parsedArts = [], singles = [], compares = [], exportsList = [], diffsList = [], seriesList = [], analyticalRecs = [];
  for (let idx = 0; idx < items.length; idx++) {
    const it = items[idx] || {}, disp = _rSafeDisplayName(it.name || ("artifact-" + idx + ".json")), lbl = "artifact[" + idx + "] (" + disp + ")";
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
    const vRes = sc === REPORT_SCHEMA_STRICT_AUDIT ? _rValStrictAudit(pObj, lbl, fm) : sc === REPORT_SCHEMA_QUEUE_LIFECYCLE ? _rValQueueLifecycle(pObj, lbl, fm) : sc === REPORT_SCHEMA_REVIEW_DECISION ? _rValReviewDecision(pObj, lbl, fm) : sc === REPORT_SCHEMA_REVIEW_TRIAGE ? _rValReviewTriage(pObj, lbl, fm) : sc === REPORT_SCHEMA_LIFECYCLE_COMPARISON ? _rValLifecycleComparison(pObj, lbl, fm) : sc === REPORT_SCHEMA_STAFFING_ENVELOPE ? _rValStaffingEnvelope(pObj, lbl, fm) : sc === REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT ? _rValLocalReceipt(pObj, lbl, fm) : sc === REPORT_SCHEMA_BUNDLE_EXPORT ? _rValBundleExport(pObj, lbl, fm) : sc === REPORT_SCHEMA_BUNDLE_DIFF ? _rValBundleDiff(pObj, lbl, fm) : _rValBundleSeries(pObj, lbl, fm);
    rec.summary = vRes.summary;
    if (vRes.schemaErrs.length) { schemaF += vRes.schemaErrs.length; errs.push(...vRes.schemaErrs); }
    if (vRes.consErrs.length) { consF += vRes.consErrs.length; errs.push(...vRes.consErrs); }
    if (_R_ANALYTICAL.has(sc)) analyticalRecs.push(rec);
    if (!vRes.lineage) { linF += 1; errs.push(lbl + ": missing lineage"); }
    else if (vRes.lineage.kind === "single") singles.push({ idx: idx, lbl: lbl, sha: vRes.lineage.sha256, bytes: vRes.lineage.bytes });
    else if (vRes.lineage.kind === "compare") compares.push({ idx: idx, lbl: lbl, bSha: vRes.lineage.baselineSha, bBytes: vRes.lineage.baselineBytes, cSha: vRes.lineage.candidateSha, cBytes: vRes.lineage.candidateBytes });
    else if (vRes.lineage.kind === "export") exportsList.push({ idx: idx, lbl: lbl, rec: rec, fm: fm, sha: vRes.lineage.sha256, bytes: vRes.lineage.bytes, bSha: vRes.lineage.baselineSha, bBytes: vRes.lineage.baselineBytes });
    else if (vRes.lineage.kind === "diff") diffsList.push({ idx: idx, lbl: lbl, rec: rec, fm: fm, hld: vRes.lineage.hld, inv: vRes.lineage.inv });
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
  for (const pa of parsedArts) pa.rec.valid = pa.baseOk && !badLin.has(pa.idx);
  const allOk = parsedArts.length === items.length && !sawUnsafeFile && !sawJsonErr, hasLin = singles.length > 0 || compares.length > 0 || exportsList.length > 0 || diffsList.length > 0 || seriesList.length > 0;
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
  return { valid: res.valid, unsafe_io: res.unsafe_io, schema: a ? a.schema : null, sha256: a ? a.sha256 : null, bytes: a ? a.bytes : null, checks: res.checks, errors: res.errors, summary: a ? a.summary : null, lineage: res.lineage, parsed: a ? a.parsed : null };
}
"""

REPORT_VERIFY_JS: str = "\n" + compact_js(_REPORT_VERIFY_JS_SRC) + "\n"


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
    .series-controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: end; margin-bottom: 10px; }
    .series-controls .control { flex: 1 1 210px; min-width: 0; }
    .series-controls select { width: 100%; max-width: 100%; }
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
    } else if (artRec.schema === REPORT_SCHEMA_BUNDLE_EXPORT) {
      const b = _rObj(p.bundle) ? p.bundle : {}, sv = _rObj(p.self_verification) ? p.self_verification : {}, inp = _rObj(p.inputs) ? p.inputs : {}, opt = _rObj(p.options) ? p.options : {};
      const svOk = sv.valid === true && sv.unsafe_io === false && sv.error_count === 0;
      appendKpis(reportDetail, [
        ["Report Files", safeText(b.report_file_count)],
        ["Handoff Copies", safeText(b.handoff_file_count) + (b.include_handoffs ? " (included)" : " (excluded)")],
        ["Total Bytes", typeof b.total_bytes === "number" ? b.total_bytes.toLocaleString("en-US") + " B" : safeText(b.total_bytes)],
        ["Self-Verify", svOk ? ("PASS (" + safeText(sv.replayed_artifact_count) + "/" + safeText(sv.artifact_count) + " replayed)") : "FAIL"]
      ]);
      const hIn = _rObj(inp.handoffs) ? inp.handoffs : null, bIn = _rObj(inp.baseline) ? inp.baseline : null;
      const g = _rObj(p.generator) ? p.generator : null, vg = _rObj(sv.verifier_generator) ? sv.verifier_generator : null;
      appendKvGrid(reportDetail, [
        ["inputs.handoffs", hIn ? (safeText(hIn.name) + " (" + safeText(hIn.bytes) + " B, sha=" + safeText(hIn.sha256).slice(0, 16) + "\u2026" + (hIn.copied_as ? ", copy=" + safeText(hIn.copied_as) : "") + ")") : "\u2014"],
        ["inputs.baseline", bIn ? (safeText(bIn.name) + " (" + safeText(bIn.bytes) + " B, sha=" + safeText(bIn.sha256).slice(0, 16) + "\u2026, shared=" + safeText(bIn.shares_primary_bytes) + (bIn.copied_as ? ", copy=" + safeText(bIn.copied_as) : "") + ")") : "none"],
        ["generator", g ? (safeText(g.name) + " v" + safeText(g.version) + " (" + safeText(g.sha256).slice(0, 12) + "\u2026)") : "\u2014"],
        ["verifier_generator", vg ? (safeText(vg.name) + " v" + safeText(vg.version) + " (" + safeText(vg.sha256).slice(0, 12) + "\u2026)") : "\u2014"],
        ["receipt_excluded_from_out_dir", safeText(b.receipt_excluded_from_out_dir)],
        ["BG Gates", safeText(p.bg_gates_status)]
      ]);
      if (_rObj(sv.checks)) {
        reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Self-Verification Checks (10 Checks)"));
        const crow = el("div", { class: "badge-row", style: "margin-bottom:10px;" });
        for (const ck of _R_VCHK_KEYS) {
          const st = safeText(sv.checks[ck]);
          crow.appendChild(el("span", { class: "badge " + (st === "pass" ? "ok" : (st === "fail" ? "danger" : "")) }, ck + ": " + st.toUpperCase()));
        }
        reportDetail.appendChild(crow);
      }
      const files = Array.isArray(b.files) ? b.files.filter(_rObj) : [];
      const cm = artRec.summary && _rObj(artRec.summary.codrop_matches) ? artRec.summary.codrop_matches : null;
      const fRows = files.map(function (f) {
        const m = cm && typeof f.name === "string" && _hasOwn(cm, f.name) ? cm[f.name] : "not_codropped";
        const mb = m === "exact" ? { badge: "EXACT MATCH", cls: "ok" } : (m === "mismatch" ? { badge: "MISMATCH", cls: "danger" } : { badge: "not co-dropped", cls: "" });
        return [safeText(f.name), safeText(f.role), safeText(f.schema), safeText(f.bytes), typeof f.sha256 === "string" ? f.sha256.slice(0, 16) + "\u2026" : safeText(f.sha256), mb];
      });
      reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Exported Bundle File Manifest (" + files.length + " files)"));
      appendTable(reportDetail, "Export bundle file manifest", ["File", "Role", "Schema", "Bytes", "SHA-256", "Co-Dropped Match"], fRows);
      reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Export Options Summary"));
      appendKvGrid(reportDetail, [
        ["as_of / compare_from", safeText(opt.as_of_minute) + " / " + safeText(opt.compare_from_minute)],
        ["horizon / steady_state", safeText(opt.horizon_minute) + " / m=" + safeText(opt.doc_steady_state_minute)],
        ["triage policy / rate", safeText(opt.triage_policy) + " / " + safeText(opt.triage_review_minutes) + "m"],
        ["decision", opt.decision_job_id ? (safeText(opt.decision_job_id) + " (" + safeText(opt.decision) + " @ m=" + safeText(opt.decision_as_of_minute) + ")") : "none"],
        ["envelope SLA / scope", safeText(opt.envelope_sla_max_wait) + " / " + safeText(opt.envelope_receipt_scope)],
        ["envelope policies", safeJoin(opt.envelope_policies)]
      ]);
    } else if (artRec.schema === REPORT_SCHEMA_BUNDLE_DIFF) {
      const s = _rObj(p.summary) ? p.summary : {}, d = _rObj(p.diff) ? p.diff : null, buns = _rObj(p.bundles) ? p.bundles : {};
      const stB = (p.valid !== true || p.unsafe_io !== false || !d) ? ["DIFF FAILED", "danger"] : (d.identical === true ? ["IDENTICAL", "ok"] : ["CHANGED", "warn"]);
      head.appendChild(el("span", { class: "badge " + stB[1] }, stB[0]));
      const mSide = artRec.summary && typeof artRec.summary.diff_matched_side === "string" ? artRec.summary.diff_matched_side : null;
      const kpis = [
        ["Compared", safeText(s.compared_schema_count) + " (" + safeText(s.identical_schema_count) + " same / " + safeText(s.changed_schema_count) + " chg)"],
        ["Added / Removed", safeText(s.added_schema_count) + " / " + safeText(s.removed_schema_count)],
        ["Regressions", safeText(s.regression_count)],
        ["Improvements", safeText(s.improvement_count)],
        ["Generator Drift", safeText(s.generator_drift_count)]
      ];
      if (mSide) kpis.push(["Co-Drop Side", mSide.toUpperCase()]);
      appendKpis(reportDetail, kpis);
      if (_rObj(p.checks)) {
        reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Pre-Verification Checks (5 Checks) & Bundle Sides"));
        const crow = el("div", { class: "badge-row", style: "margin-bottom:10px;" });
        for (const ck of _R_DCHK_KEYS) {
          const st = safeText(p.checks[ck]);
          crow.appendChild(el("span", { class: "badge " + (st === "pass" ? "ok" : (st === "fail" ? "danger" : "")) }, ck + ": " + st.toUpperCase()));
        }
        reportDetail.appendChild(crow);
      }
      const bRows = ["before", "after"].filter(function (sd) { return _rObj(buns[sd]); }).map(function (sd) {
        const bm = buns[sd], bl = _rObj(bm.lineage) ? bm.lineage : null;
        return [sd + (mSide === sd || mSide === "both" ? " (co-dropped)" : ""), { badge: bm.verified === true ? "VERIFIED" : "FAILED", cls: bm.verified === true ? "ok" : "danger" }, safeText(bm.artifact_count), safeText(bm.handoff_file_count), safeText(bm.unsafe_io), bl && typeof bl.primary_handoffs_sha256 === "string" ? bl.primary_handoffs_sha256.slice(0, 16) + "\u2026" : "\u2014"];
      });
      appendTable(reportDetail, "Diff before and after bundle summaries", ["Side", "Verified", "Artifacts", "Handoffs", "Unsafe I/O", "Primary SHA-256"], bRows);
      if (p.valid !== true && Array.isArray(p.errors) && p.errors.length) {
        reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Diff Report Diagnostic Errors (" + p.errors.length + ")"));
        appendTable(reportDetail, "Diff diagnostic errors", ["#", "Error"], p.errors.map(function (e, i) { return [String(i + 1), safeText(e)]; }));
      }
      if (d) {
        if (_rObj(d.handoffs_lineage_diff)) {
          const hRows = _R_DIFF_HROLES.filter(function (rk) { return _rObj(d.handoffs_lineage_diff[rk]); }).map(function (rk) {
            const he = d.handoffs_lineage_diff[rk];
            return [rk, typeof he.before_sha256 === "string" ? he.before_sha256.slice(0, 16) + "\u2026" : "\u2014", typeof he.after_sha256 === "string" ? he.after_sha256.slice(0, 16) + "\u2026" : "\u2014", he.bytes_delta === null ? "\u2014" : fmtSign(he.bytes_delta), { badge: he.changed ? "CHANGED" : "UNCHANGED", cls: he.changed ? "warn" : "ok" }];
          });
          reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Handoffs Lineage Diff"));
          appendTable(reportDetail, "Handoffs lineage diff", ["Role", "Before SHA-256", "After SHA-256", "Bytes Delta", "Status"], hRows);
        }
        if (_rObj(d.schema_inventory)) {
          const iRows = REPORT_ANALYTICAL_SCHEMAS.filter(function (sc) { return _rObj(d.schema_inventory[sc]); }).map(function (sc) {
            const ie = d.schema_inventory[sc], st = safeText(ie.status);
            const cls = st === "identical" ? "ok" : (st === "changed" ? "warn" : (st === "added" ? "info" : (st === "removed" ? "danger" : "")));
            return [sc.replace("synthetic-aerial-", ""), { badge: st.toUpperCase(), cls: cls }, ie.before_name ? (safeText(ie.before_name) + " (" + safeText(ie.before_bytes) + ")") : "\u2014", ie.after_name ? (safeText(ie.after_name) + " (" + safeText(ie.after_bytes) + ")") : "\u2014", ie.bytes_delta === null ? "\u2014" : fmtSign(ie.bytes_delta)];
          });
          reportDetail.appendChild(el("h4", { class: "sub-heading" }, "7-Schema Inventory Diff"));
          appendTable(reportDetail, "7-schema inventory diff", ["Schema", "Status", "Before File (B)", "After File (B)", "Bytes Delta"], iRows);
        }
        const gd = Array.isArray(d.generator_drift) ? d.generator_drift.filter(_rObj) : [];
        reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Generator Drift (" + gd.length + ")"));
        appendTable(reportDetail, "Generator drift", ["Schema", "Before", "After", "Changed Flags"], gd.map(function (ge) {
          const fg = [ge.name_changed ? "name" : "", ge.version_changed ? "version" : "", ge.sha256_changed ? "sha256" : ""].filter(Boolean).join(", ");
          const fG = function (g) { return _rObj(g) ? (safeText(g.name) + " v" + safeText(g.version) + " (" + safeText(g.sha256).slice(0, 10) + "\u2026)") : "none"; };
          return [safeText(ge.schema).replace("synthetic-aerial-", ""), fG(ge.before), fG(ge.after), fg || "none"];
        }));
        for (const [title, list, cls] of [["Bookkeeping Regressions", d.regressions, "danger"], ["Bookkeeping Improvements", d.improvements, "ok"]]) {
          const arr = Array.isArray(list) ? list.filter(_rObj) : [];
          reportDetail.appendChild(el("h4", { class: "sub-heading" }, title + " (" + arr.length + ")"));
          appendTable(reportDetail, title, ["Schema", "Scope", "Metric", "Before", "After", "Delta", "Direction"], arr.map(function (e) {
            return [safeText(e.schema).replace("synthetic-aerial-", ""), safeText(e.scope), safeText(e.metric), safeText(e.before), safeText(e.after), e.delta === null ? "\u2014" : fmtSign(e.delta), { badge: safeText(e.direction), cls: cls }];
          }));
        }
        if (_rObj(d.schemas)) {
          const mRows = REPORT_ANALYTICAL_SCHEMAS.filter(function (sc) { return _rObj(d.schemas[sc]); }).map(function (sc) {
            const sd = d.schemas[sc], st = safeText(sd.status);
            let det = st;
            if (st === "identical" || st === "changed") {
              if (sc === REPORT_SCHEMA_STRICT_AUDIT) det = "dep=" + (_rObj(sd.total_dependency_issues) ? fmtSign(sd.total_dependency_issues.delta) : "\u2014") + ", rq=" + (_rObj(sd.total_review_queue_count) ? fmtSign(sd.total_review_queue_count.delta) : "\u2014");
              else if (sc === REPORT_SCHEMA_QUEUE_LIFECYCLE && _rObj(sd.document_summary_deltas)) { const x = sd.document_summary_deltas; det = "job-min=" + (_rObj(x.total_queue_job_minutes) ? fmtSign(x.total_queue_job_minutes.delta) : "\u2014") + ", peak=" + (_rObj(x.max_scenario_peak_queue_depth) ? fmtSign(x.max_scenario_peak_queue_depth.delta) : "\u2014") + ", persist=" + (_rObj(x.persistent_queued_job_count_at_horizon) ? fmtSign(x.persistent_queued_job_count_at_horizon.delta) : "\u2014"); }
              else if (sc === REPORT_SCHEMA_REVIEW_DECISION) det = "decision=" + (_rObj(sd.decision) ? (sd.decision.changed ? safeText(sd.decision.before) + "\u2192" + safeText(sd.decision.after) : "same") : "\u2014");
              else if (sc === REPORT_SCHEMA_REVIEW_TRIAGE && _rObj(sd.outcome_count_deltas) && _rObj(sd.summary_deltas)) det = "untriaged=" + (_rObj(sd.outcome_count_deltas.untriaged_persistent_count) ? fmtSign(sd.outcome_count_deltas.untriaged_persistent_count.delta) : "\u2014") + ", churn=" + (_rObj(sd.outcome_count_deltas.triaged_transient_churn_count) ? fmtSign(sd.outcome_count_deltas.triaged_transient_churn_count.delta) : "\u2014") + ", triage-min=" + (_rObj(sd.summary_deltas.total_triage_minutes) ? fmtSign(sd.summary_deltas.total_triage_minutes.delta) : "\u2014");
              else if (sc === REPORT_SCHEMA_LIFECYCLE_COMPARISON) det = "changed-jobs=" + (_rObj(sd.changed_job_count) ? fmtSign(sd.changed_job_count.delta) : "\u2014") + ", horizon=" + (_rObj(sd.common_horizon_minute) ? fmtSign(sd.common_horizon_minute.delta) : "\u2014");
              else if (sc === REPORT_SCHEMA_STAFFING_ENVELOPE && _rObj(sd.matched_cell_diffs)) { const mc = sd.matched_cell_diffs; det = "changed-cells=" + safeText(mc.changed_cell_count) + "/" + safeText(mc.matched_cell_count) + ", sla T\u2192F=" + safeText(mc.sla_true_to_false_count) + ", F\u2192T=" + safeText(mc.sla_false_to_true_count); }
              else if (sc === REPORT_SCHEMA_LOCAL_INSPECTOR_RECEIPT) det = "job-min=" + (_rObj(sd.total_queue_job_minutes) ? fmtSign(sd.total_queue_job_minutes.delta) : "\u2014") + ", max-depth=" + (_rObj(sd.max_queue_depth) ? fmtSign(sd.max_queue_depth.delta) : "\u2014");
            }
            return [sc.replace("synthetic-aerial-", ""), st, det];
          });
          reportDetail.appendChild(el("h4", { class: "sub-heading" }, "Per-Schema Metric Delta Summary"));
          appendTable(reportDetail, "Per-schema metric delta summary", ["Schema", "Status", "Key Metric Deltas"], mRows);
        }
      }
    } else if (artRec.schema === REPORT_SCHEMA_BUNDLE_SERIES) {
      const T = safeText, sh = x => T(x).replace("synthetic-aerial-", ""), h4 = t => reportDetail.appendChild(el("h4", { class: "sub-heading" }, t)), bdg = (t, c) => ({ badge: t, cls: c || "" });
      const pos = v => typeof v === "bigint" ? v > 0n : (typeof v === "number" && v > 0), neg = v => typeof v === "bigint" ? v < 0n : (typeof v === "number" && v < 0);
      const fmtVals = (vs, ps) => Array.isArray(vs) ? vs.map((v, k) => (Array.isArray(ps) && ps[k] === false) ? "absent" : (v === null ? "null" : T(v))).join(" \u2192 ") : "\u2014";
      const s = _rObj(p.summary) ? p.summary : {}, ser = _rObj(p.series) ? p.series : null, buns = Array.isArray(p.bundles) ? p.bundles.filter(_rObj) : [];
      const stB = (p.valid !== true || p.unsafe_io !== false || !ser) ? ["SERIES FAILED", "danger"] : (s.all_identical === true ? ["ALL IDENTICAL", "ok"] : ((pos(s.total_step_regressions) || pos(s.net_regression_count)) ? ["REGRESSION DETECTED", "danger"] : ["PROGRESSION", "ok"]));
      head.appendChild(el("span", { class: "badge " + stB[1] }, stB[0]));
      const mSlots = artRec.summary && Array.isArray(artRec.summary.series_matched_bundles) ? artRec.summary.series_matched_bundles : null;
      const mSet = new Set(mSlots || []), mTrans = artRec.summary && typeof artRec.summary.series_matched_transition === "string" ? artRec.summary.series_matched_transition : null;
      const kpis = [
        ["Bundles / Steps", T(s.bundle_count) + " / " + T(s.step_count)],
        ["Telescoping", s.telescoping_exact === true ? "EXACT" : (s.telescoping_exact === false ? "MISMATCH" : "\u2014")],
        ["Step Reg / Imp", T(s.total_step_regressions) + " / " + T(s.total_step_improvements)],
        ["Net Reg / Imp", T(s.net_regression_count) + " / " + T(s.net_improvement_count)],
        ["Non-Monotonic", T(s.non_monotonic_metric_count)],
        ["Boolean SLA Reg", T(s.boolean_step_regression_count) + " step / " + T(s.boolean_net_regression_count) + " net"],
        ["Gen Drift Steps", T(s.generator_drift_step_count)]
      ];
      if (mSlots && mSlots.length) kpis.push(["Co-Drop Slots", mSlots.join(", ")]);
      if (mTrans) kpis.push(["Co-Drop Transition", mTrans]);
      appendKpis(reportDetail, kpis);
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
      appendTable(reportDetail, "Ordered campaign bundles", ["Index", "Label", "Artifacts", "Handoffs", "Verified", "Co-Drop Match"], buns.slice(0, 128).map(bm => [T(bm.index), T(bm.label), T(bm.artifact_count), T(bm.handoff_file_count), bdg(bm.verified === true ? "VERIFIED" : "FAILED", bm.verified === true ? "ok" : "danger"), mSlots ? bdg(mSet.has(bm.label) ? "CO-DROPPED" : "\u2014", mSet.has(bm.label) ? "ok" : "") : bdg("not co-dropped")]));
      if (p.valid !== true && Array.isArray(p.errors) && p.errors.length) {
        h4("Series Report Diagnostic Errors (" + p.errors.length + ")");
        appendTable(reportDetail, "Series diagnostic errors", ["#", "Error"], p.errors.slice(0, 128).map((e, i) => [String(i + 1), T(e)]));
      }
      if (ser) {
        const cd = _rObj(ser.campaign_drift) ? ser.campaign_drift : {}, ta = _rObj(ser.telescoping_audit) ? ser.telescoping_audit : {}, opt = _rObj(p.options) ? p.options : {};
        h4("Campaign Drift & Telescoping Audit");
        appendKvGrid(reportDetail, [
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
          const svgHost = el("div", { id: "seriesSvgFrame", class: "svg-frame", tabindex: "0" }), mirHost = el("div");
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
        appendTable(reportDetail, "Series steps and net transitions", ["Transition", "Status", "Schemas (Id/Chg/Add/Rem)", "Reg / Imp", "Gen Drift", "Co-Drop Diff"], trRows);
        const nm = Array.isArray(ser.non_monotonic_metrics) ? ser.non_monotonic_metrics.filter(_rObj) : [];
        h4("Non-Monotonic / Graham Oscillations (" + nm.length + ")");
        appendTable(reportDetail, "Non-monotonic oscillating metrics", ["Schema", "Scope", "Metric", "Kind", "Values", "Step Deltas", "Net Delta", "Round-Trip Zero-Net"], nm.slice(0, 128).map(e => [sh(e.schema), T(e.scope), T(e.metric), T(e.kind), fmtVals(e.values, e.present), Array.isArray(e.step_deltas) ? e.step_deltas.map(d => d === null ? "null" : fmtSign(d)).join(", ") : "\u2014", e.net_delta === null ? "\u2014" : fmtSign(e.net_delta), bdg(e.round_trip_zero_net === true ? "ZERO-NET CHURN" : "non-zero", e.round_trip_zero_net === true ? "warn" : "")]));
        if (_rObj(ser.boolean_cell_summary)) {
          const bcs = ser.boolean_cell_summary, nmb = Array.isArray(bcs.non_monotonic_boolean_metrics) ? bcs.non_monotonic_boolean_metrics.filter(_rObj) : [];
          h4("Boolean SLA Cell Summary");
          appendKvGrid(reportDetail, [["tracked_cell_count", T(bcs.tracked_cell_count)], ["step_reg / imp", T(bcs.step_regression_count) + " / " + T(bcs.step_improvement_count)], ["net_reg / imp", T(bcs.net_regression_count) + " / " + T(bcs.net_improvement_count)], ["non_monotonic_boolean", T(bcs.non_monotonic_boolean_metric_count)]]);
          appendTable(reportDetail, "Non-monotonic boolean SLA cells", ["Scope", "Values", "Reg / Imp / Unch", "Round-Trip Zero-Net"], nmb.slice(0, 128).map(e => [T(e.scope), fmtVals(e.values, e.present), T(e.regressing_steps) + " / " + T(e.improving_steps) + " / " + T(e.unchanged_steps), bdg(e.round_trip_zero_net === true ? "ZERO-NET FLIP" : "non-zero", e.round_trip_zero_net === true ? "warn" : "")]));
        }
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
    if (typeof lin.diff_matched_side === "string") parts.push("matched bundle-diff/1 side: " + lin.diff_matched_side);
    if (Array.isArray(lin.series_matched_bundles) && lin.series_matched_bundles.length) parts.push("matched bundle-series/1 slot(s): " + lin.series_matched_bundles.join(", "));
    if (typeof lin.series_matched_transition === "string") parts.push("matched bundle-series/1 transition: " + lin.series_matched_transition);
    const hasExpArt = bundleRes.artifacts.some(function (a) { return a.schema === REPORT_SCHEMA_BUNDLE_EXPORT; });
    const hasDiffArt = bundleRes.artifacts.some(function (a) { return a.schema === REPORT_SCHEMA_BUNDLE_DIFF; });
    const hasSeriesArt = bundleRes.artifacts.some(function (a) { return a.schema === REPORT_SCHEMA_BUNDLE_SERIES; });
    if (hasExpArt && linOk) parts.push("export manifest verified");
    if (hasDiffArt && !parts.length && linOk) parts.push("bundle-diff/1 internal before/after lineage verified");
    if (hasSeriesArt && !parts.length && linOk) parts.push("bundle-series/1 internal N-bundle lineage & telescoping verified");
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
    replayHint.appendChild(document.createTextNode("Read-only offline structural, fail-closed, hygiene, conservation, and SHA-256 lineage check only (matching artifact_bundle_verify.py non-replay checks; no analytical solver ported to JavaScript). For cryptographic deterministic --replay verification, bundle diffing, or series analysis against unmodified Python engines, run locally:"));
    const roles = handoffRoles || {};
    if (hasSeriesArt) {
      const serArt = bundleRes.artifacts.find(function (a) { return a.schema === REPORT_SCHEMA_BUNDLE_SERIES && _rObj(a.parsed) && Array.isArray(a.parsed.bundles); });
      const bArgs = serArt ? serArt.parsed.bundles.filter(function (b) { return _rObj(b) && typeof b.label === "string" && _R_SER_LBL.test(b.label) && b.label !== "." && b.label !== ".."; }).slice(0, 16).map(function (b, i) { return "--bundle " + b.label + "=<dir-" + i + ">"; }).join(" ") : "--bundle s0=<dir-0> --bundle s1=<dir-1>";
      replayHint.appendChild(el("code", null, "python3 -B artifact_bundle_series.py analyze " + (bArgs || "--bundle s0=<dir-0> --bundle s1=<dir-1>") + " --replay --check-generator-sha256"));
    } else if (hasDiffArt) {
      replayHint.appendChild(el("code", null, "python3 -B artifact_bundle_diff.py diff --before-dir <before-dir> --after-dir <after-dir> --replay --check-generator-sha256"));
    } else {
      const expArt = bundleRes.artifacts.find(function (a) { return a.valid === true && a.schema === REPORT_SCHEMA_BUNDLE_EXPORT && _rObj(a.parsed) && _rObj(a.parsed.bundle) && Array.isArray(a.parsed.bundle.files); });
      const expNames = expArt ? expArt.parsed.bundle.files.filter(function (f) { return _rObj(f) && f.role === "report" && typeof f.name === "string"; }).map(function (f) { return _rSafeDisplayName(f.name); }) : [];
      const rArgs = expNames.length ? expNames.join(" ") : (bundleRes.artifacts.map(function (a) { return _rSafeDisplayName(a.name); }).join(" ") || "report.json");
      const cliParts = ["python3 -B artifact_bundle_verify.py verify", rArgs];
      if (expArt && _rObj(expArt.parsed.inputs) && _rObj(expArt.parsed.inputs.handoffs)) {
        const hIn = expArt.parsed.inputs.handoffs;
        const hCli = typeof hIn.copied_as === "string" ? _rSafeDisplayName(hIn.copied_as) : (typeof hIn.name === "string" ? _rSafeDisplayName(hIn.name) : "handoffs.json");
        cliParts.push("--handoffs " + hCli);
        if (_rObj(expArt.parsed.inputs.baseline)) {
          const bIn = expArt.parsed.inputs.baseline;
          const bCli = typeof bIn.copied_as === "string" ? _rSafeDisplayName(bIn.copied_as) : (typeof bIn.name === "string" ? _rSafeDisplayName(bIn.name) : "baseline.json");
          cliParts.push("--baseline " + bCli);
          cliParts.push("--candidate " + hCli);
        }
        cliParts.push("--replay --check-generator-sha256");
      } else {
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
      }
      replayHint.appendChild(el("code", null, cliParts.join(" ")));
    }
  }

  function extractSingleSha(p) {
    if (!_rObj(p) || typeof p.schema !== "string" || !_R_SUPPORTED.has(p.schema) || p.schema === REPORT_SCHEMA_LIFECYCLE_COMPARISON || p.schema === REPORT_SCHEMA_BUNDLE_DIFF || p.schema === REPORT_SCHEMA_BUNDLE_SERIES) return null;
    if (p.schema === REPORT_SCHEMA_BUNDLE_EXPORT) return (_rObj(p.inputs) && _rObj(p.inputs.handoffs) && _rIsSha(p.inputs.handoffs.sha256)) ? p.inputs.handoffs.sha256 : null;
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
        const priorOnlyDiffOrSer = Boolean(prior && activeBundleState && activeBundleState.res && activeBundleState.res.artifacts.length && activeBundleState.res.artifacts.every(function (a) { return a.schema === REPORT_SCHEMA_BUNDLE_DIFF || a.schema === REPORT_SCHEMA_BUNDLE_SERIES; }));
        activateHandoffDoc(val, parsed.floatMarkers, bytes, sourceName, digest, isTpl);
        if (prior) {
          const hEnt = { name: _rSafeDisplayName(sourceName), sha256: digest, byteLen: byteLen };
          const linked = verifyReportBundle(prior, priorOnlyDiffOrSer
            ? { handoffFiles: [{ name: hEnt.name, bytes: byteLen, sha256: digest }] }
            : { handoffsSha256: digest, handoffsBytes: byteLen });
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
        const hEnt = { name: _rSafeDisplayName(activeState.sourceName), sha256: activeState.sha256, byteLen: activeState.byteLen };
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
        const hEnt = { name: _rSafeDisplayName(activeState.sourceName), sha256: activeState.sha256, byteLen: activeState.byteLen };
        linkedH = [hEnt]; roles.primary = hEnt;
        res = verifyReportBundle(singleItems, (schema === REPORT_SCHEMA_BUNDLE_DIFF || schema === REPORT_SCHEMA_BUNDLE_SERIES)
          ? { handoffFiles: [{ name: hEnt.name, bytes: activeState.byteLen, sha256: activeState.sha256 }] }
          : { handoffsSha256: activeState.sha256, handoffsBytes: activeState.byteLen });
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
    const lines = ["expected '" + AUDIT_SCHEMA_ID + "' or one of the 10 supported report/export/diff/series schemas"].concat(probe.errors);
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


# ---------------------------------------------------------------------------
# Pure-stdlib Python v8 reference oracle (stdlib + cli_hygiene + strict_inputs)
# Zero circular imports (never imports artifact_bundle_* or build_explorer).
# ---------------------------------------------------------------------------

MAX_ARTIFACT_BYTES = 4 * 1024 * 1024
MAX_ARTIFACTS = 32
MAX_BUNDLE_BYTES = 16 * 1024 * 1024
MAX_HANDOFFS_BYTES = 1_000_000
MAX_MINUTE = 10_080
MAX_FILENAME_UTF8_BYTES = 255
MAX_LATENCY_DELTAS = 64
MAX_REVIEW_MINUTES_TRIAGE = 1440
MAX_SHIFTS = 128
MIN_REVIEW_MINUTES_ENVELOPE = 1
MAX_REVIEW_MINUTES_ENVELOPE = 120
MAX_GRID_CELLS = 512
MAX_SCENARIO_CELLS = 4096
MIN_SERIES_BUNDLES = 2
MAX_SERIES_BUNDLES = 16
MAX_HANDOFFS_SOURCES = 32

SCHEMA_HANDOFFS = "synthetic-aerial-handoffs/1"
SCHEMA_STRICT_AUDIT = "synthetic-aerial-strict-audit/1"
SCHEMA_QUEUE_LIFECYCLE = "synthetic-aerial-queue-lifecycle/1"
SCHEMA_REVIEW_DECISION = "synthetic-aerial-review-decision/1"
SCHEMA_REVIEW_TRIAGE = "synthetic-aerial-review-triage/1"
SCHEMA_LIFECYCLE_COMPARISON = "synthetic-aerial-lifecycle-comparison/1"
SCHEMA_STAFFING_ENVELOPE = "synthetic-aerial-staffing-envelope/1"
SCHEMA_LOCAL_INSPECTOR_RECEIPT = "synthetic-aerial-local-inspector-receipt/1"
SCHEMA_BUNDLE_EXPORT = "synthetic-aerial-artifact-bundle-export/1"
SCHEMA_BUNDLE_DIFF = "synthetic-aerial-artifact-bundle-diff/1"
SCHEMA_BUNDLE_SERIES = "synthetic-aerial-artifact-bundle-series/1"

ANALYTICAL_SCHEMAS: tuple[str, ...] = (
    SCHEMA_STRICT_AUDIT,
    SCHEMA_QUEUE_LIFECYCLE,
    SCHEMA_REVIEW_DECISION,
    SCHEMA_REVIEW_TRIAGE,
    SCHEMA_LIFECYCLE_COMPARISON,
    SCHEMA_STAFFING_ENVELOPE,
    SCHEMA_LOCAL_INSPECTOR_RECEIPT,
)
SUPPORTED_REPORT_SCHEMAS: tuple[str, ...] = ANALYTICAL_SCHEMAS + (
    SCHEMA_BUNDLE_EXPORT,
    SCHEMA_BUNDLE_DIFF,
    SCHEMA_BUNDLE_SERIES,
)
_ANALYTICAL_SET = frozenset(ANALYTICAL_SCHEMAS)
_SUPPORTED_SET = frozenset(SUPPORTED_REPORT_SCHEMAS)
_ALLOWED_GENS = frozenset({"queue_lifecycle.py", "review_triage.py", "staffing_envelope.py"})
_CHECK_VALS = frozenset({"pass", "fail", "not_evaluated"})
_VERIFY_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "strict_json",
    "schema_and_fail_closed",
    "hygiene_and_privacy",
    "internal_conservation",
    "lineage_consistency",
    "generator_provenance",
    "deterministic_replay",
    "explorer_html",
)
_VERIFY_CHECK_SET = frozenset(_VERIFY_CHECK_KEYS)
_VERIFY_LINEAGE_KEYS = frozenset(
    {
        "baseline_sha256",
        "candidate_sha256",
        "compare_artifact_count",
        "expect_handoffs_sha256",
        "primary_handoffs_bytes",
        "primary_handoffs_sha256",
        "single_source_artifact_count",
    }
)
_DIFF_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "strict_bundle_discovery",
    "both_bundles_verified",
    "diff_computed",
)
_DIFF_CHECK_SET = frozenset(_DIFF_CHECK_KEYS)
_SERIES_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "strict_bundle_discovery",
    "all_bundles_verified",
    "series_computed",
)
_SERIES_CHECK_SET = frozenset(_SERIES_CHECK_KEYS)
_DWELL_REASONS: tuple[str, ...] = (
    "overdue",
    "unconfirmed",
    "missing_prerequisite_handoff",
    "handoff_before_prerequisite",
    "unconfirmed_prerequisite",
)
_POLICIES: tuple[str, ...] = (
    "audit_queue_order",
    "root_cause_first",
    "irreversible_first",
    "oldest_entry_first",
)
_POLICY_SET = frozenset(_POLICIES)
_SCOPES = frozenset({"all_recorded", "delayed_only"})
_RD_DECISIONS = frozenset({"acknowledged_in_simulation", "deferred"})
_RD_REVIEWER = "synthetic_simulation_only"
_RD_NOTICE = (
    "Synthetic simulation-only review-decision bookkeeping. It never resolves a human gate, "
    "never authorizes physical operation, and never converts an unconfirmed survey into a "
    "confirmed one; human review remains required."
)
_ST_NO_ASOF = frozenset({"confirmed_on_time", "confirmed_late", "unconfirmed", "no_record"})
_ST_ASOF = frozenset(
    {"confirmed_on_time", "confirmed_late", "unconfirmed", "not_ready", "pending", "overdue"}
)
_DEP_REASONS = frozenset(
    {"missing_prerequisite_handoff", "handoff_before_prerequisite", "unconfirmed_prerequisite"}
)
_OUTCOMES = frozenset(
    {
        "triaged_persistent",
        "triaged_transient_churn",
        "untriaged_persistent",
        "organically_cleared_without_triage",
        "never_queued",
    }
)
_CMP_DOC_KEYS: tuple[str, ...] = (
    "irreversible_order_violation_job_count",
    "job_count",
    "max_scenario_peak_queue_depth",
    "persistent_queued_job_count",
    "scenario_count",
    "steady_state_minute",
    "total_cascade_only_queue_minutes",
    "total_own_cause_queue_minutes",
    "total_queue_job_minutes",
)
_CMP_SC_KEYS: tuple[str, ...] = (
    "irreversible_order_violation_job_count",
    "job_count",
    "peak_review_queue_depth",
    "persistent_queued_job_count",
    "scenario_steady_state_minute",
    "total_cascade_only_queue_minutes",
    "total_own_cause_queue_minutes",
    "total_queue_job_minutes",
)
_EXPORT_REPORT_MAP: dict[str, str] = {
    "01-strict-audit.json": SCHEMA_STRICT_AUDIT,
    "02-queue-lifecycle.json": SCHEMA_QUEUE_LIFECYCLE,
    "03-review-decision.json": SCHEMA_REVIEW_DECISION,
    "04-review-triage.json": SCHEMA_REVIEW_TRIAGE,
    "05-lifecycle-comparison.json": SCHEMA_LIFECYCLE_COMPARISON,
    "06-staffing-envelope.json": SCHEMA_STAFFING_ENVELOPE,
}
_EXPORT_REQ_FILES: tuple[str, ...] = (
    "01-strict-audit.json",
    "02-queue-lifecycle.json",
    "04-review-triage.json",
    "06-staffing-envelope.json",
)
_EXPORT_RES_LOWER = frozenset(k.lower() for k in _EXPORT_REPORT_MAP)
_EXPORT_TOP_KEYS = frozenset(
    {
        "authorizes",
        "bg_gates_status",
        "bundle",
        "construction_authorized",
        "controls_flight",
        "controls_robot",
        "generator",
        "human_review_still_required",
        "inputs",
        "notes",
        "options",
        "physical_operation_authorized",
        "repo_root",
        "resolves_human_gate",
        "schema",
        "self_verification",
        "site_approved",
        "software_auto_clears_unconfirmed_or_overdue",
        "synthetic",
    }
)
_EXPORT_BUNDLE_KEYS = frozenset(
    {
        "files",
        "handoff_file_count",
        "include_handoffs",
        "receipt_excluded_from_out_dir",
        "report_file_count",
        "total_bytes",
        "total_file_count",
    }
)
_EXPORT_FILE_KEYS = frozenset({"bytes", "name", "role", "schema", "sha256"})
_EXPORT_ROLES = frozenset({"report", "handoffs", "baseline_handoffs"})
_EXPORT_OPT_KEYS = frozenset(
    {
        "as_of_minute",
        "compare_from_minute",
        "decision",
        "decision_as_of_minute",
        "decision_job_id",
        "doc_steady_state_minute",
        "envelope_policies",
        "envelope_receipt_deltas",
        "envelope_receipt_scope",
        "envelope_review_minutes",
        "envelope_shift_durations",
        "envelope_shift_starts",
        "envelope_sla_max_wait",
        "horizon_minute",
        "include_handoffs",
        "queue_lifecycle_latency_deltas",
        "triage_policy",
        "triage_review_minutes",
        "triage_shifts",
    }
)
_EXPORT_SV_KEYS = frozenset(
    {
        "artifact_count",
        "checks",
        "error_count",
        "lineage",
        "replayed_artifact_count",
        "unsafe_io",
        "valid",
        "verified_artifact_count",
        "verifier_generator",
    }
)
_DIFF_TOP_KEYS = frozenset(
    {
        "authorizes",
        "bg_gates_status",
        "bundles",
        "checks",
        "construction_authorized",
        "controls_flight",
        "controls_robot",
        "diff",
        "error_count",
        "errors",
        "errors_truncated",
        "generator",
        "human_review_still_required",
        "notes",
        "options",
        "physical_operation_authorized",
        "repo_root",
        "resolves_human_gate",
        "schema",
        "site_approved",
        "software_auto_clears_unconfirmed_or_overdue",
        "summary",
        "synthetic",
        "unsafe_io",
        "valid",
    }
)
_DIFF_BM_KEYS = frozenset(
    {
        "artifact_count",
        "checks",
        "handoff_file_count",
        "lineage",
        "schemas",
        "unsafe_io",
        "verified",
    }
)
_DIFF_SUM_KEYS = frozenset(
    {
        "added_schema_count",
        "changed_schema_count",
        "compared_schema_count",
        "generator_drift_count",
        "identical",
        "identical_schema_count",
        "improvement_count",
        "regression_count",
        "removed_schema_count",
    }
)
_DIFF_DIFF_KEYS = frozenset(
    {
        "generator_drift",
        "handoffs_lineage_diff",
        "identical",
        "improvements",
        "regressions",
        "schema_inventory",
        "schemas",
    }
)
_DIFF_INV_KEYS = frozenset(
    {
        "after_bytes",
        "after_name",
        "after_sha256",
        "before_bytes",
        "before_name",
        "before_sha256",
        "bytes_delta",
        "status",
    }
)
_DIFF_INV_STATUSES = frozenset({"absent", "added", "removed", "identical", "changed"})
_DIFF_HLD_KEYS = frozenset(
    {"after_bytes", "after_sha256", "before_bytes", "before_sha256", "bytes_delta", "changed"}
)
_DIFF_HROLES: tuple[str, ...] = ("primary", "baseline", "candidate")
_DIFF_GD_KEYS = frozenset(
    {"after", "before", "name_changed", "schema", "sha256_changed", "version_changed"}
)
_DIFF_LEDGER_KEYS = frozenset(
    {"after", "before", "delta", "direction", "metric", "schema", "scope"}
)
_DIFF_QL_DS_KEYS: tuple[str, ...] = (
    "cascade_only_job_count",
    "irreversible_order_violation_job_count",
    "max_scenario_peak_queue_depth",
    "persistent_queued_job_count_at_horizon",
    "scenario_count",
    "total_cascade_only_queue_minutes",
    "total_jobs",
    "total_own_cause_queue_minutes",
    "total_queue_job_minutes",
    "total_transitions",
)
_DIFF_RT_OC_KEYS: tuple[str, ...] = (
    "never_queued_job_count",
    "organically_cleared_without_triage_count",
    "triaged_persistent_count",
    "triaged_transient_churn_count",
    "untriaged_persistent_count",
)
_DIFF_RT_SUM_KEYS: tuple[str, ...] = (
    "ever_queued_job_count",
    "idle_shift_minutes",
    "irreversible_triaged_count",
    "irreversible_untriaged_count",
    "peak_active_untriaged_depth",
    "persistent_at_horizon_count",
    "total_jobs",
    "total_shift_capacity_minutes",
    "total_triage_minutes",
    "total_triaged_items",
)
_DIFF_SE_SUM_KEYS: tuple[str, ...] = (
    "document_graham_anomaly_count",
    "document_policy_divergence_cell_count",
    "document_review_rate_graham_anomaly_count",
    "evaluated_scenario_cell_count",
    "grid_cell_count",
    "scenario_count",
    "scenario_graham_anomaly_count",
    "scenario_policy_divergence_cell_count",
    "scenario_review_rate_graham_anomaly_count",
)
_UNSAFE_JSON_KINDS = frozenset(
    {
        strict_inputs.KIND_DUPLICATE_KEY,
        strict_inputs.KIND_NONFINITE,
        strict_inputs.KIND_INT_DIGITS,
        strict_inputs.KIND_TOO_DEEP,
        strict_inputs.KIND_WORK_CAP,
        strict_inputs.KIND_MEMORY,
    }
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_SHIFT_LBL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")
_SERIES_LBL_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")

_DIFF_SUM_COUNT_KEYS: tuple[str, ...] = (
    "added_schema_count",
    "changed_schema_count",
    "compared_schema_count",
    "generator_drift_count",
    "identical_schema_count",
    "improvement_count",
    "regression_count",
    "removed_schema_count",
)
_SERIES_TOP_KEYS = frozenset(
    {
        "authorizes",
        "bg_gates_status",
        "bundles",
        "checks",
        "construction_authorized",
        "controls_flight",
        "controls_robot",
        "error_count",
        "errors",
        "errors_truncated",
        "generator",
        "human_review_still_required",
        "notes",
        "options",
        "physical_operation_authorized",
        "repo_root",
        "resolves_human_gate",
        "schema",
        "series",
        "site_approved",
        "software_auto_clears_unconfirmed_or_overdue",
        "summary",
        "synthetic",
        "unsafe_io",
        "valid",
    }
)
_SERIES_OPT_KEYS = frozenset({"check_generator_sha256", "handoffs_source_count", "replay"})
_SERIES_BM_KEYS = _DIFF_BM_KEYS | frozenset({"index", "label"})
_SERIES_SUM_COUNT_KEYS: tuple[str, ...] = (
    "boolean_net_improvement_count",
    "boolean_net_regression_count",
    "boolean_step_improvement_count",
    "boolean_step_regression_count",
    "generator_drift_step_count",
    "net_improvement_count",
    "net_regression_count",
    "non_monotonic_boolean_metric_count",
    "non_monotonic_metric_count",
    "steps_with_regressions",
    "total_step_improvements",
    "total_step_regressions",
    "tracked_metric_count",
)
_SERIES_SUM_KEYS = frozenset(_SERIES_SUM_COUNT_KEYS) | frozenset(
    {"all_identical", "bundle_count", "step_count", "telescoping_exact"}
)
_SERIES_SEC_KEYS = frozenset(
    {
        "boolean_cell_summary",
        "campaign_drift",
        "metric_series",
        "net",
        "non_monotonic_metrics",
        "steps",
        "telescoping_audit",
    }
)
_SERIES_STEP_KEYS = frozenset(
    {
        "from_index",
        "from_label",
        "generator_drift",
        "handoffs_lineage_diff",
        "identical",
        "improvements",
        "regressions",
        "schema_inventory",
        "step_index",
        "summary",
        "to_index",
        "to_label",
    }
)
_SERIES_NET_KEYS = _SERIES_STEP_KEYS - frozenset({"step_index"})
_SERIES_MS_KEYS = frozenset(
    {
        "direction",
        "feasibility_transitions",
        "improving_steps",
        "kind",
        "metric",
        "net_delta",
        "null_transition_steps",
        "present",
        "regressing_steps",
        "schema",
        "scope",
        "step_delta_sum",
        "step_deltas",
        "telescoping_exact",
        "trajectory",
        "unchanged_steps",
        "values",
    }
)
_SERIES_FT_KEYS = frozenset({"after", "before", "from_label", "step_index", "to_label", "transition"})
_SERIES_NM_KEYS = frozenset(
    {
        "direction",
        "improving_steps",
        "kind",
        "metric",
        "net_delta",
        "null_transition_steps",
        "present",
        "regressing_steps",
        "round_trip_zero_net",
        "schema",
        "scope",
        "step_deltas",
        "values",
    }
)
_SERIES_TA_KEYS = frozenset(
    {"all_exact", "checked_metric_count", "checked_subspan_count", "mismatch_count"}
)
_SERIES_BCS_COUNT_KEYS: tuple[str, ...] = (
    "net_improvement_count",
    "net_regression_count",
    "non_monotonic_boolean_metric_count",
    "step_improvement_count",
    "step_regression_count",
    "tracked_cell_count",
)
_SERIES_BCS_KEYS = frozenset(_SERIES_BCS_COUNT_KEYS) | frozenset({"non_monotonic_boolean_metrics"})
_SERIES_NMB_KEYS = frozenset(
    {
        "direction",
        "improving_steps",
        "kind",
        "metric",
        "null_transition_steps",
        "present",
        "regressing_steps",
        "round_trip_zero_net",
        "schema",
        "scope",
        "unchanged_steps",
        "values",
    }
)
_SERIES_CD_KEYS = frozenset(
    {"all_bundles_identical", "generator_drift_steps", "lineage_change_steps", "schema_churn_steps"}
)
_SERIES_LEDGER_SCHEMAS = frozenset(
    {
        SCHEMA_QUEUE_LIFECYCLE,
        SCHEMA_REVIEW_TRIAGE,
        SCHEMA_STAFFING_ENVELOPE,
        SCHEMA_LOCAL_INSPECTOR_RECEIPT,
    }
)
_SERIES_TRAJS = frozenset(
    {
        "constant",
        "strictly_improving",
        "strictly_regressing",
        "monotonically_non_worsening",
        "monotonically_non_improving",
        "non_monotonic",
        "partial_presence",
    }
)


def _py_eq_nb(a: Any, b: Any) -> bool:
    if a is None:
        return b is None
    return b is not None and type(a) is int and type(b) is int and a == b


def _py_eq(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_py_eq(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_py_eq(x, y) for x, y in zip(a, b))
    return bool(a == b)


def _py_is_int(v: Any) -> bool:
    return type(v) is int


def _py_is_nonneg(v: Any) -> bool:
    return type(v) is int and v >= 0


def _py_is_range(v: Any, lo: int, hi: int) -> bool:
    return type(v) is int and lo <= v <= hi


def _py_is_min(v: Any) -> bool:
    return _py_is_range(v, 0, MAX_MINUTE)


def _py_is_fin(v: Any) -> bool:
    return (type(v) is int) or (type(v) is float and math.isfinite(v))


def _py_is_sha(v: Any) -> bool:
    return isinstance(v, str) and bool(_SHA256_RE.fullmatch(v))


def _py_is_id(v: Any) -> bool:
    return isinstance(v, str) and bool(_ID_RE.fullmatch(v))


_py_contains_float = cli_hygiene.contains_float


def _py_safe_display_name(name: Any) -> str:
    if not isinstance(name, str) or not name or "\x00" in name:
        return "<invalid-path>"
    parts = [p for p in name.replace("\\", "/").split("/") if p]
    cleaned = cli_hygiene.redact_host_paths(parts[-1] if parts else "<file>")
    return "<redacted>" if cli_hygiene.find_host_path_leak(cleaned) is not None else cleaned


def _py_val_name(name: Any, field: str) -> str | None:
    try:
        cli_hygiene.validate_input_name(name, field=field)
        return None
    except ValueError as exc:
        return str(exc)


def _py_val_single_file(name: Any, field: str) -> str | None:
    err = _py_val_name(name, field)
    if err is not None:
        return err
    assert isinstance(name, str)
    if "/" in name or name in (".", ".."):
        return f"{field} must be a single clean filename"
    if len(name.encode("utf-8")) > MAX_FILENAME_UTF8_BYTES:
        return f"{field} exceeds {MAX_FILENAME_UTF8_BYTES}-byte limit"
    return None


def _py_chk_fc9(art: dict[str, Any], lbl: str, errs: list[str]) -> None:
    for k, exp in cli_hygiene.FAIL_CLOSED_FLAGS.items():
        if art.get(k) is not exp:
            errs.append(f"{lbl}: fail-closed flag {k} must be {exp}")
    if art.get("authorizes") != [] or not isinstance(art.get("authorizes"), list):
        errs.append(f"{lbl}: authorizes must be []")
    if art.get("bg_gates_status") != "BG-001..015 UNRESOLVED":
        errs.append(f"{lbl}: bg_gates_status must be 'BG-001..015 UNRESOLVED'")


def _py_chk_gen_exact(
    g: Any, exp_name: str | None, allow_null_sha: bool, lbl: str, pfx: str, errs: list[str]
) -> bool:
    if not isinstance(g, dict) or set(g.keys()) != {"name", "sha256", "version"}:
        errs.append(f"{lbl}: {pfx} must be 3-key generator object")
        return False
    ok = True
    if exp_name is not None:
        if g.get("name") != exp_name:
            errs.append(f"{lbl}: {pfx}.name invalid")
            ok = False
    else:
        if not isinstance(g.get("name"), str) or g["name"] not in _ALLOWED_GENS:
            errs.append(f"{lbl}: {pfx}.name invalid")
            ok = False
    if not isinstance(g.get("version"), str) or not g["version"]:
        errs.append(f"{lbl}: {pfx}.version invalid")
        ok = False
    if not (allow_null_sha and g.get("sha256") is None) and not _py_is_sha(g.get("sha256")):
        errs.append(f"{lbl}: {pfx}.sha256 invalid")
        ok = False
    return ok


def _py_chk_notes(notes: Any, lbl: str, errs: list[str]) -> None:
    if not isinstance(notes, list) or not notes or any(not isinstance(x, str) or not x for x in notes):
        errs.append(f"{lbl}: notes must be non-empty list of strings")


def _py_chk_repo_root(rr: Any, exp_marker: str, lbl: str, errs: list[str]) -> None:
    if (
        not isinstance(rr, dict)
        or set(rr.keys()) != {"anchored", "marker"}
        or type(rr.get("anchored")) is not bool
        or rr.get("marker") != exp_marker
    ):
        errs.append(f"{lbl}: repo_root invalid")


def _py_chk_vchecks(chk: Any, lbl: str, pfx: str, errs: list[str]) -> bool:
    if not isinstance(chk, dict) or set(chk.keys()) != _VERIFY_CHECK_SET:
        errs.append(f"{lbl}: {pfx} must have exact 10 verify check keys")
        return False
    for k in _VERIFY_CHECK_KEYS:
        if not isinstance(chk.get(k), str) or chk[k] not in _CHECK_VALS:
            errs.append(f"{lbl}: {pfx}.{k} invalid")
            return False
    return True


def _py_chk_vlin(lin: Any, lbl: str, pfx: str, errs: list[str]) -> bool:
    if not isinstance(lin, dict) or set(lin.keys()) != _VERIFY_LINEAGE_KEYS:
        errs.append(f"{lbl}: {pfx} must have exact 7 lineage keys")
        return False
    ok = True
    for k in ("primary_handoffs_sha256", "baseline_sha256", "candidate_sha256", "expect_handoffs_sha256"):
        if lin[k] is not None and not _py_is_sha(lin[k]):
            errs.append(f"{lbl}: {pfx}.{k} invalid")
            ok = False
    if lin["primary_handoffs_bytes"] is not None and not _py_is_nonneg(lin["primary_handoffs_bytes"]):
        errs.append(f"{lbl}: {pfx}.primary_handoffs_bytes invalid")
        ok = False
    for k in ("single_source_artifact_count", "compare_artifact_count"):
        if not _py_is_range(lin[k], 0, MAX_ARTIFACTS):
            errs.append(f"{lbl}: {pfx}.{k} invalid")
            ok = False
    return ok


def _py_chk_int_list(val: Any, field: str, lo: int, hi: int, lbl: str, errs: list[str]) -> list[int] | None:
    if not isinstance(val, list) or not val:
        errs.append(f"{lbl}: {field} must be non-empty int list")
        return None
    out: list[int] = []
    seen: set[int] = set()
    for i, x in enumerate(val):
        if not _py_is_range(x, lo, hi):
            errs.append(f"{lbl}: {field}[{i}] out of range")
            return None
        if x in seen:
            errs.append(f"{lbl}: {field} duplicate {x}")
            return None
        if out and x < out[-1]:
            errs.append(f"{lbl}: {field} not sorted ascending")
            return None
        seen.add(x)
        out.append(x)
    return out


def _py_val_shifts(shifts: list[Any], lbl: str, errs: list[str]) -> tuple[bool, int]:
    s_keys = {"duration_minutes", "end_minute", "label", "shift_index", "start_minute"}
    seen: set[str] = set()
    parsed: list[tuple[int, int, str, dict[str, Any]]] = []
    for i, sh in enumerate(shifts):
        if (
            not isinstance(sh, dict)
            or not isinstance(sh.get("label"), str)
            or not _py_is_min(sh.get("start_minute"))
            or not _py_is_min(sh.get("end_minute"))
            or not _py_is_int(sh.get("duration_minutes"))
            or not _py_is_int(sh.get("shift_index"))
            or sh["shift_index"] != i
            or sh["duration_minutes"] != sh["end_minute"] - sh["start_minute"]
        ):
            errs.append(f"{lbl}: shifts[{i}] invalid")
            return False, 0
        if (
            not _SHIFT_LBL_RE.fullmatch(sh["label"])
            or sh["label"] in seen
            or not (0 <= sh["start_minute"] < sh["end_minute"] <= MAX_MINUTE)
        ):
            errs.append(f"{lbl}: invalid shifts entry {i}")
            return False, 0
        seen.add(sh["label"])
        parsed.append((sh["start_minute"], sh["end_minute"], sh["label"], sh))
    ordered = sorted(parsed, key=lambda t: (t[0], t[1], t[2]))
    max_end = 0
    for i, item in enumerate(ordered):
        if i > 0 and item[0] < ordered[i - 1][1]:
            errs.append(f"{lbl}: overlapping shifts")
            return False, 0
        if item[1] > max_end:
            max_end = item[1]
        orig = shifts[i]
        if set(orig.keys()) != s_keys or (orig["start_minute"], orig["end_minute"], orig["label"]) != item[:3]:
            errs.append(f"{lbl}: shifts not canonically normalized")
            return False, 0
    return True, max_end


def _py_chk_input(
    art: dict[str, Any], field: str, lbl: str, errs: list[str], req_ss: bool = False
) -> dict[str, Any] | None:
    b = art.get(field)
    if not isinstance(b, dict):
        errs.append(f"{lbl}: {field} must be an object")
        return None
    ok = True
    ne = _py_val_name(b.get("name"), f"{field}.name")
    if ne is not None:
        errs.append(f"{lbl}: {ne}")
        ok = False
    if not _py_is_sha(b.get("sha256")):
        errs.append(f"{lbl}: {field}.sha256 invalid")
        ok = False
    if not _py_is_nonneg(b.get("bytes")):
        errs.append(f"{lbl}: {field}.bytes invalid")
        ok = False
    if req_ss and not _py_is_min(b.get("steady_state_minute")):
        errs.append(f"{lbl}: {field}.steady_state_minute invalid")
        ok = False
    return {"name": b["name"], "sha256": b["sha256"], "bytes": b["bytes"]} if ok else None


def _py_chk_gen(art: dict[str, Any], exp_script: str, lbl: str, errs: list[str]) -> dict[str, str] | None:
    g = art.get("generator")
    if not isinstance(g, dict):
        errs.append(f"{lbl}: generator must be an object")
        return None
    ok = True
    if not isinstance(g.get("name"), str) or g["name"] not in _ALLOWED_GENS or g["name"] != exp_script:
        errs.append(f"{lbl}: generator.name must be {exp_script}")
        ok = False
    if not isinstance(g.get("version"), str) or not g["version"]:
        errs.append(f"{lbl}: generator.version invalid")
        ok = False
    if not _py_is_sha(g.get("sha256")):
        errs.append(f"{lbl}: generator.sha256 invalid")
        ok = False
    return {"name": g["name"], "sha256": g["sha256"]} if ok else None


def _py_val_analytical_light(sc: str, art: dict[str, Any], lbl: str) -> dict[str, Any]:
    """Deliberately shallow analytical validator (headers, fail-closed flags, core fields,
    and lineage extraction) used by :func:`verify_v8_bundle_bytes` during export/diff/series co-drop
    parity without circularly importing ``artifact_bundle_verify.py``. Full 7-schema
    analytical parity is verified directly against unmodified
    ``artifact_bundle_verify.verify_bundle(..., replay=False)`` in ``test_explorer.py``."""
    s_errs: list[str] = []
    c_errs: list[str] = []
    lin: dict[str, Any] | None = None
    if sc == SCHEMA_REVIEW_DECISION:
        rd_keys = {
            "schema", "job_id", "scenario_id", "queue_sha256", "decision", "as_of_minute",
            "reviewer", "evidence_recorded", "status", "in_review_queue", "notice",
            "synthetic", "human_review_still_required", "physical_operation_authorized",
            "resolves_human_gate",
        }
        if set(art.keys()) != rd_keys:
            s_errs.append(f"{lbl}: review-decision/1 keys invalid")
        for k, exp in (
            ("synthetic", True), ("human_review_still_required", True),
            ("physical_operation_authorized", False), ("resolves_human_gate", False),
        ):
            if art.get(k) is not exp:
                s_errs.append(f"{lbl}: fail-closed flag {k} must be {exp}")
        if not isinstance(art.get("decision"), str) or art["decision"] not in _RD_DECISIONS:
            s_errs.append(f"{lbl}: decision invalid")
        if art.get("reviewer") != _RD_REVIEWER or art.get("notice") != _RD_NOTICE:
            s_errs.append(f"{lbl}: reviewer/notice invalid")
        if not _py_is_id(art.get("job_id")) or not _py_is_id(art.get("scenario_id")):
            s_errs.append(f"{lbl}: job_id/scenario_id invalid")
        if not _py_is_sha(art.get("queue_sha256")) or not _py_is_min(art.get("as_of_minute")):
            s_errs.append(f"{lbl}: queue_sha256/as_of_minute invalid")
        ev = art.get("evidence_recorded")
        in_rq = art.get("in_review_queue")
        st = art.get("status")
        if (ev is not None and type(ev) is not bool) or type(in_rq) is not bool or not isinstance(st, str) or st not in _ST_ASOF:
            s_errs.append(f"{lbl}: evidence_recorded/in_review_queue/status invalid")
        else:
            if st in ("confirmed_on_time", "confirmed_late") and ev is not True:
                c_errs.append(f"{lbl}: confirmed status requires evidence_recorded=true")
            elif st == "unconfirmed" and (ev is not False or in_rq is not True):
                c_errs.append(f"{lbl}: unconfirmed mismatch")
            elif st in ("not_ready", "pending", "overdue") and (ev is not None or (st == "overdue" and in_rq is not True)):
                c_errs.append(f"{lbl}: {st} mismatch")
        if _py_is_sha(art.get("queue_sha256")):
            lin = {"kind": "single", "sha256": art["queue_sha256"], "bytes": None}
        return {"schema_errs": s_errs, "cons_errs": c_errs, "lineage": lin, "summary": {}}
    if sc == SCHEMA_LOCAL_INSPECTOR_RECEIPT:
        li_keys = {
            "schema", "source_name", "input_bytes", "input_sha256", "scenario", "as_of_minute",
            "compare_from_minute", "steady_state_minute", "max_queue_depth", "total_queue_job_minutes",
            "review_queue", "review_queue_changes", "dependency_issues", "bg_gates_status", "authorizes",
            "synthetic", "controls_flight", "controls_robot", "physical_operation_authorized",
            "resolves_human_gate", "human_review_still_required", "software_auto_clears_unconfirmed_or_overdue",
            "construction_authorized", "site_approved",
        }
        if not set(art.keys()).issubset(li_keys):
            s_errs.append(f"{lbl}: unknown fields in local-inspector-receipt/1")
        for k in ("synthetic", "human_review_still_required"):
            if art.get(k) is not True:
                s_errs.append(f"{lbl}: {k} must be true")
        for k in (
            "controls_flight", "controls_robot", "physical_operation_authorized",
            "resolves_human_gate", "software_auto_clears_unconfirmed_or_overdue",
        ):
            if art.get(k) is not False:
                s_errs.append(f"{lbl}: {k} must be false")
        for k in ("construction_authorized", "site_approved"):
            if k in art and art[k] is not False:
                s_errs.append(f"{lbl}: {k} must be false")
        if art.get("authorizes") != [] or art.get("bg_gates_status") != "BG-001..015 UNRESOLVED":
            s_errs.append(f"{lbl}: authorizes/bg_gates_status invalid")
        if _py_val_name(art.get("source_name"), "source_name") is not None:
            s_errs.append(f"{lbl}: source_name invalid")
        sha_ok = _py_is_sha(art.get("input_sha256"))
        bytes_ok = _py_is_nonneg(art.get("input_bytes"))
        if not sha_ok or not bytes_ok or not _py_is_id(art.get("scenario")):
            s_errs.append(f"{lbl}: input_sha256/bytes/scenario invalid")
        if not all(_py_is_min(art.get(k)) for k in ("as_of_minute", "compare_from_minute", "steady_state_minute")):
            s_errs.append(f"{lbl}: minute fields invalid")
        elif art["compare_from_minute"] > art["as_of_minute"]:
            c_errs.append(f"{lbl}: compare_from_minute > as_of_minute")
        if not _py_is_nonneg(art.get("max_queue_depth")) or not _py_is_nonneg(art.get("total_queue_job_minutes")):
            s_errs.append(f"{lbl}: depth/job_minutes invalid")
        if sha_ok and bytes_ok:
            lin = {"kind": "single", "sha256": art["input_sha256"], "bytes": art["input_bytes"]}
        return {"schema_errs": s_errs, "cons_errs": c_errs, "lineage": lin, "summary": {}}
    if sc == SCHEMA_LIFECYCLE_COMPARISON:
        _py_chk_fc9(art, lbl, s_errs)
        b_inp = _py_chk_input(art, "baseline", lbl, s_errs, req_ss=True)
        c_inp = _py_chk_input(art, "candidate", lbl, s_errs, req_ss=True)
        _py_chk_gen(art, "review_triage.py", lbl, s_errs)
        if not _py_is_min(art.get("common_horizon_minute")) or not _py_is_nonneg(art.get("observed_snapshot_minutes")) or not _py_is_nonneg(art.get("changed_job_count")):
            s_errs.append(f"{lbl}: lifecycle-comparison core ints invalid")
        elif art["observed_snapshot_minutes"] != art["common_horizon_minute"] + 1:
            c_errs.append(f"{lbl}: observed_snapshot_minutes mismatch")
        if b_inp and c_inp:
            lin = {
                "kind": "compare",
                "baseline_sha": b_inp["sha256"],
                "baseline_bytes": b_inp["bytes"],
                "candidate_sha": c_inp["sha256"],
                "candidate_bytes": c_inp["bytes"],
            }
        return {"schema_errs": s_errs, "cons_errs": c_errs, "lineage": lin, "summary": {}}

    # strict-audit/1, queue-lifecycle/1, review-triage/1, staffing-envelope/1
    _py_chk_fc9(art, lbl, s_errs)
    inp = _py_chk_input(art, "input", lbl, s_errs)
    exp_gen = {
        SCHEMA_STRICT_AUDIT: "queue_lifecycle.py",
        SCHEMA_QUEUE_LIFECYCLE: "queue_lifecycle.py",
        SCHEMA_REVIEW_TRIAGE: "review_triage.py",
        SCHEMA_STAFFING_ENVELOPE: "staffing_envelope.py",
    }[sc]
    _py_chk_gen(art, exp_gen, lbl, s_errs)
    if sc == SCHEMA_STRICT_AUDIT:
        if art.get("data_kind") != "synthetic" or art.get("audit_module_ref") != "audit.py":
            s_errs.append(f"{lbl}: data_kind/audit_module_ref invalid")
        if not isinstance(art.get("audits"), list) or not art["audits"]:
            s_errs.append(f"{lbl}: audits must be non-empty list")
    elif sc == SCHEMA_QUEUE_LIFECYCLE:
        if art.get("audit_module_ref") != "audit.py" or art.get("counting_convention") != "inclusive_integer_minutes_0_through_horizon":
            s_errs.append(f"{lbl}: queue-lifecycle headers invalid")
        if not _py_is_min(art.get("horizon_minute")) or not _py_is_min(art.get("document_steady_state_minute")):
            s_errs.append(f"{lbl}: horizon/steady_state invalid")
    elif sc == SCHEMA_REVIEW_TRIAGE:
        if not isinstance(art.get("parameters"), dict) or not isinstance(art.get("summary"), dict):
            s_errs.append(f"{lbl}: review-triage parameters/summary invalid")
    elif sc == SCHEMA_STAFFING_ENVELOPE:
        if not isinstance(art.get("parameters"), dict) or not isinstance(art.get("summary"), dict) or not isinstance(art.get("document"), dict):
            s_errs.append(f"{lbl}: staffing-envelope blocks invalid")
    if inp is not None:
        lin = {"kind": "single", "sha256": inp["sha256"], "bytes": inp["bytes"]}
    return {"schema_errs": s_errs, "cons_errs": c_errs, "lineage": lin, "summary": {}}


def _py_val_bundle_export(art: dict[str, Any], lbl: str) -> dict[str, Any]:
    s_errs: list[str] = []
    c_errs: list[str] = []
    if _py_contains_float(art):
        s_errs.append(f"{lbl}: bundle-export/1 must not contain float literals")
    if set(art.keys()) != _EXPORT_TOP_KEYS:
        s_errs.append(f"{lbl}: bundle-export/1 must have exact 19 top-level keys")
    _py_chk_fc9(art, lbl, s_errs)
    _py_chk_gen_exact(art.get("generator"), "artifact_bundle_export.py", False, lbl, "generator", s_errs)
    _py_chk_repo_root(art.get("repo_root"), "artifact_bundle_export.py", lbl, s_errs)
    _py_chk_notes(art.get("notes"), lbl, s_errs)

    inp = art.get("inputs")
    h_ok = False
    b_ok = False
    h_obj: dict[str, Any] | None = None
    b_obj: dict[str, Any] | None = None
    if not isinstance(inp, dict) or set(inp.keys()) != {"baseline", "handoffs"}:
        s_errs.append(f"{lbl}: inputs must have exact keys (baseline, handoffs)")
    else:
        h = inp.get("handoffs")
        if not isinstance(h, dict) or set(h.keys()) != {"bytes", "copied_as", "name", "sha256"}:
            s_errs.append(f"{lbl}: inputs.handoffs invalid")
        else:
            ok = True
            ne = _py_val_single_file(h["name"], "inputs.handoffs.name")
            if ne is not None:
                s_errs.append(f"{lbl}: {ne}")
                ok = False
            if not _py_is_sha(h["sha256"]):
                s_errs.append(f"{lbl}: inputs.handoffs.sha256 invalid")
                ok = False
            if not _py_is_range(h["bytes"], 0, MAX_HANDOFFS_BYTES):
                s_errs.append(f"{lbl}: inputs.handoffs.bytes invalid")
                ok = False
            if h["copied_as"] is not None:
                ce = _py_val_single_file(h["copied_as"], "inputs.handoffs.copied_as")
                if ce is not None:
                    s_errs.append(f"{lbl}: {ce}")
                    ok = False
            h_ok = ok
            if ok:
                h_obj = h
        b = inp.get("baseline")
        if b is None:
            b_ok = True
        elif not isinstance(b, dict) or set(b.keys()) != {"bytes", "copied_as", "name", "sha256", "shares_primary_bytes"}:
            s_errs.append(f"{lbl}: inputs.baseline invalid")
        else:
            ok = True
            ne = _py_val_single_file(b["name"], "inputs.baseline.name")
            if ne is not None:
                s_errs.append(f"{lbl}: {ne}")
                ok = False
            if not _py_is_sha(b["sha256"]):
                s_errs.append(f"{lbl}: inputs.baseline.sha256 invalid")
                ok = False
            if not _py_is_range(b["bytes"], 0, MAX_HANDOFFS_BYTES):
                s_errs.append(f"{lbl}: inputs.baseline.bytes invalid")
                ok = False
            if b["copied_as"] is not None:
                ce = _py_val_single_file(b["copied_as"], "inputs.baseline.copied_as")
                if ce is not None:
                    s_errs.append(f"{lbl}: {ce}")
                    ok = False
            if type(b["shares_primary_bytes"]) is not bool:
                s_errs.append(f"{lbl}: inputs.baseline.shares_primary_bytes must be boolean")
                ok = False
            b_ok = ok
            if ok:
                b_obj = b
            if ok and h_ok and h_obj is not None:
                exp_same = b["sha256"] == h_obj["sha256"]
                if b["shares_primary_bytes"] is not exp_same:
                    c_errs.append(f"{lbl}: inputs.baseline.shares_primary_bytes mismatch")
                if b["shares_primary_bytes"] and b["bytes"] != h_obj["bytes"]:
                    c_errs.append(f"{lbl}: shared baseline bytes mismatch")

    opt = art.get("options")
    opt_ok = False
    opt_inc_h: bool | None = None
    opt_has_dec = False
    if not isinstance(opt, dict) or set(opt.keys()) != _EXPORT_OPT_KEYS:
        s_errs.append(f"{lbl}: options must have exact 19 keys")
    else:
        ok = True
        as_ok = opt["as_of_minute"] is None or _py_is_min(opt["as_of_minute"])
        if not as_ok:
            s_errs.append(f"{lbl}: options.as_of_minute invalid")
            ok = False
        cmp_ok = opt["compare_from_minute"] is None or _py_is_min(opt["compare_from_minute"])
        if not cmp_ok:
            s_errs.append(f"{lbl}: options.compare_from_minute invalid")
            ok = False
        if opt["compare_from_minute"] is not None and opt["as_of_minute"] is None:
            s_errs.append(f"{lbl}: options.compare_from_minute requires as_of_minute")
            ok = False
        if as_ok and cmp_ok and opt["compare_from_minute"] is not None and opt["as_of_minute"] is not None:
            if opt["compare_from_minute"] > opt["as_of_minute"]:
                c_errs.append(f"{lbl}: options.compare_from_minute > as_of_minute")
        d_nulls = (opt["decision"] is None, opt["decision_job_id"] is None, opt["decision_as_of_minute"] is None)
        if all(d_nulls):
            opt_has_dec = False
        elif not any(d_nulls):
            opt_has_dec = True
            if not isinstance(opt["decision"], str) or opt["decision"] not in _RD_DECISIONS:
                s_errs.append(f"{lbl}: options.decision invalid")
                ok = False
            if not _py_is_id(opt["decision_job_id"]):
                s_errs.append(f"{lbl}: options.decision_job_id invalid")
                ok = False
            if not _py_is_min(opt["decision_as_of_minute"]):
                s_errs.append(f"{lbl}: options.decision_as_of_minute invalid")
                ok = False
        else:
            s_errs.append(f"{lbl}: options decision triple must be all-null or all-set")
            ok = False
        if not _py_is_min(opt["doc_steady_state_minute"]):
            s_errs.append(f"{lbl}: options.doc_steady_state_minute invalid")
            ok = False
        h_min_ok = opt["horizon_minute"] is None or _py_is_range(opt["horizon_minute"], 1, MAX_MINUTE)
        if not h_min_ok:
            s_errs.append(f"{lbl}: options.horizon_minute invalid")
            ok = False
        win_max = opt["horizon_minute"] if (h_min_ok and opt["horizon_minute"] is not None) else MAX_MINUTE
        if type(opt["include_handoffs"]) is not bool:
            s_errs.append(f"{lbl}: options.include_handoffs must be boolean")
            ok = False
        else:
            opt_inc_h = opt["include_handoffs"]
        if not isinstance(opt["triage_policy"], str) or opt["triage_policy"] not in _POLICY_SET:
            s_errs.append(f"{lbl}: options.triage_policy invalid")
            ok = False
        if not _py_is_range(opt["triage_review_minutes"], 1, MAX_REVIEW_MINUTES_TRIAGE):
            s_errs.append(f"{lbl}: options.triage_review_minutes invalid")
            ok = False
        if not isinstance(opt["triage_shifts"], list) or len(opt["triage_shifts"]) > MAX_SHIFTS:
            s_errs.append(f"{lbl}: options.triage_shifts invalid")
            ok = False
        else:
            sh_ok, sh_max = _py_val_shifts(opt["triage_shifts"], lbl, s_errs)
            if not sh_ok:
                ok = False
            elif sh_max > win_max:
                s_errs.append(f"{lbl}: options.triage_shifts exceeds horizon")
                ok = False
        qld = _py_chk_int_list(opt["queue_lifecycle_latency_deltas"], "options.queue_lifecycle_latency_deltas", 0, MAX_MINUTE, lbl, s_errs)
        if qld is None or len(qld) > MAX_LATENCY_DELTAS:
            if qld is not None:
                s_errs.append(f"{lbl}: queue_lifecycle_latency_deltas too long")
            ok = False
        ep = opt["envelope_policies"]
        if (
            not isinstance(ep, list)
            or not ep
            or any(not isinstance(p, str) or p not in _POLICY_SET for p in ep)
            or len(set(ep)) != len(ep)
            or ep != [p for p in _POLICIES if p in set(ep)]
        ):
            s_errs.append(f"{lbl}: options.envelope_policies invalid")
            ok = False
        if not isinstance(opt["envelope_receipt_scope"], str) or opt["envelope_receipt_scope"] not in _SCOPES:
            s_errs.append(f"{lbl}: options.envelope_receipt_scope invalid")
            ok = False
        if opt["envelope_sla_max_wait"] is not None and not _py_is_min(opt["envelope_sla_max_wait"]):
            s_errs.append(f"{lbl}: options.envelope_sla_max_wait invalid")
            ok = False
        es = _py_chk_int_list(opt["envelope_shift_starts"], "options.envelope_shift_starts", 0, MAX_MINUTE, lbl, s_errs)
        ed = _py_chk_int_list(opt["envelope_shift_durations"], "options.envelope_shift_durations", 1, MAX_MINUTE, lbl, s_errs)
        er = _py_chk_int_list(opt["envelope_review_minutes"], "options.envelope_review_minutes", MIN_REVIEW_MINUTES_ENVELOPE, MAX_REVIEW_MINUTES_ENVELOPE, lbl, s_errs)
        el = _py_chk_int_list(opt["envelope_receipt_deltas"], "options.envelope_receipt_deltas", 0, MAX_MINUTE, lbl, s_errs)
        if es is None or ed is None or er is None or el is None:
            ok = False
        elif ok:
            if es[-1] + ed[-1] > win_max:
                s_errs.append(f"{lbl}: envelope shift window exceeds horizon")
                ok = False
            if len(es) * len(ed) * len(er) * len(el) * len(ep) > MAX_GRID_CELLS:
                s_errs.append(f"{lbl}: envelope grid exceeds {MAX_GRID_CELLS}")
                ok = False
        opt_ok = ok

    bun = art.get("bundle")
    bun_ok = False
    rep_cnt: int | None = None
    if not isinstance(bun, dict) or set(bun.keys()) != _EXPORT_BUNDLE_KEYS:
        s_errs.append(f"{lbl}: bundle must have exact 7 keys")
    else:
        ok = True
        if bun["receipt_excluded_from_out_dir"] is not True:
            s_errs.append(f"{lbl}: bundle.receipt_excluded_from_out_dir must be true")
            ok = False
        if type(bun["include_handoffs"]) is not bool:
            s_errs.append(f"{lbl}: bundle.include_handoffs must be boolean")
            ok = False
        elif opt_inc_h is not None and bun["include_handoffs"] is not opt_inc_h:
            c_errs.append(f"{lbl}: bundle.include_handoffs != options.include_handoffs")
        rc_ok = _py_is_range(bun["report_file_count"], 0, MAX_ARTIFACTS)
        hc_ok = _py_is_range(bun["handoff_file_count"], 0, MAX_ARTIFACTS)
        tc_ok = _py_is_range(bun["total_file_count"], 0, MAX_ARTIFACTS)
        tb_ok = _py_is_range(bun["total_bytes"], 0, MAX_BUNDLE_BYTES)
        if not (rc_ok and hc_ok and tc_ok and tb_ok):
            s_errs.append(f"{lbl}: bundle counts/total_bytes invalid")
            ok = False
        else:
            rep_cnt = bun["report_file_count"]
        files = bun["files"]
        if not isinstance(files, list) or not files or len(files) > MAX_ARTIFACTS:
            s_errs.append(f"{lbl}: bundle.files must be 1..{MAX_ARTIFACTS} entries")
            ok = False
        else:
            seen_lo: set[str] = set()
            r_files: list[dict[str, Any]] = []
            h_files: list[dict[str, Any]] = []
            b_files: list[dict[str, Any]] = []
            sum_b = 0
            f_ok = True
            for i, f in enumerate(files):
                if not isinstance(f, dict) or set(f.keys()) != _EXPORT_FILE_KEYS:
                    s_errs.append(f"{lbl}: bundle.files[{i}] keys invalid")
                    f_ok = False
                    continue
                fe = _py_val_single_file(f["name"], f"bundle.files[{i}].name")
                if fe is not None:
                    s_errs.append(f"{lbl}: {fe}")
                    f_ok = False
                    continue
                if not isinstance(f["role"], str) or f["role"] not in _EXPORT_ROLES:
                    s_errs.append(f"{lbl}: bundle.files[{i}].role invalid")
                    f_ok = False
                    continue
                if not _py_is_sha(f["sha256"]):
                    s_errs.append(f"{lbl}: bundle.files[{i}].sha256 invalid")
                    f_ok = False
                    continue
                cap = MAX_ARTIFACT_BYTES if f["role"] == "report" else MAX_HANDOFFS_BYTES
                if not _py_is_range(f["bytes"], 0, cap):
                    s_errs.append(f"{lbl}: bundle.files[{i}].bytes invalid")
                    f_ok = False
                    continue
                if f["role"] == "report":
                    if _EXPORT_REPORT_MAP.get(f["name"]) != f["schema"]:
                        s_errs.append(f"{lbl}: bundle.files[{i}] report (name,schema) invalid")
                        f_ok = False
                        continue
                    r_files.append(f)
                else:
                    if f["schema"] != SCHEMA_HANDOFFS or f["name"].lower() in _EXPORT_RES_LOWER:
                        s_errs.append(f"{lbl}: bundle.files[{i}] handoff file invalid")
                        f_ok = False
                        continue
                    if f["role"] == "handoffs":
                        h_files.append(f)
                    else:
                        b_files.append(f)
                lo = f["name"].lower()
                if lo in seen_lo:
                    c_errs.append(f"{lbl}: duplicate filename in bundle.files: {f['name']}")
                seen_lo.add(lo)
                sum_b += f["bytes"]
            if not f_ok:
                ok = False
            else:
                if rc_ok and hc_ok and tc_ok and tb_ok:
                    if bun["report_file_count"] != len(r_files):
                        c_errs.append(f"{lbl}: bundle.report_file_count mismatch")
                    if bun["handoff_file_count"] != len(h_files) + len(b_files):
                        c_errs.append(f"{lbl}: bundle.handoff_file_count mismatch")
                    if bun["total_file_count"] != len(files) or bun["total_file_count"] != bun["report_file_count"] + bun["handoff_file_count"]:
                        c_errs.append(f"{lbl}: bundle.total_file_count mismatch")
                    if sum_b != bun["total_bytes"]:
                        c_errs.append(f"{lbl}: bundle.total_bytes != sum(files.bytes)")
                r_names = {x["name"] for x in r_files}
                for rn in _EXPORT_REQ_FILES:
                    if rn not in r_names:
                        c_errs.append(f"{lbl}: missing required report {rn}")
                if opt_ok and ("03-review-decision.json" in r_names) is not opt_has_dec:
                    c_errs.append(f"{lbl}: 03-review-decision.json presence mismatch")
                if b_ok and ("05-lifecycle-comparison.json" in r_names) is not (b_obj is not None):
                    c_errs.append(f"{lbl}: 05-lifecycle-comparison.json presence mismatch")
                if type(bun["include_handoffs"]) is bool and h_ok and b_ok and h_obj is not None:
                    if not bun["include_handoffs"]:
                        if h_files or b_files or h_obj["copied_as"] is not None or (b_obj is not None and b_obj["copied_as"] is not None):
                            c_errs.append(f"{lbl}: include_handoffs=false forbids handoff copies")
                    else:
                        if len(h_files) != 1 or h_obj["copied_as"] != h_files[0]["name"] or h_files[0]["sha256"] != h_obj["sha256"] or h_files[0]["bytes"] != h_obj["bytes"]:
                            c_errs.append(f"{lbl}: primary handoff copy mismatch")
                        if b_obj is None:
                            if b_files:
                                c_errs.append(f"{lbl}: unexpected baseline_handoffs copy")
                        elif b_obj["shares_primary_bytes"]:
                            if b_files or not h_files or b_obj["copied_as"] != h_files[0]["name"]:
                                c_errs.append(f"{lbl}: shared baseline must reuse single handoff copy")
                        else:
                            if len(b_files) != 1 or b_obj["copied_as"] != b_files[0]["name"] or b_files[0]["sha256"] != b_obj["sha256"] or b_files[0]["bytes"] != b_obj["bytes"]:
                                c_errs.append(f"{lbl}: distinct baseline_handoffs copy mismatch")
        bun_ok = ok

    sv = art.get("self_verification")
    if not isinstance(sv, dict) or set(sv.keys()) != _EXPORT_SV_KEYS:
        s_errs.append(f"{lbl}: self_verification must have exact 9 keys")
    else:
        sv_ok = True
        if type(sv["valid"]) is not bool or type(sv["unsafe_io"]) is not bool:
            s_errs.append(f"{lbl}: self_verification bool flags invalid")
            sv_ok = False
        if not _py_is_range(sv["error_count"], 0, cli_hygiene.MAX_ERRORS):
            s_errs.append(f"{lbl}: self_verification.error_count invalid")
            sv_ok = False
        for k in ("artifact_count", "verified_artifact_count", "replayed_artifact_count"):
            if not _py_is_range(sv[k], 0, MAX_ARTIFACTS):
                s_errs.append(f"{lbl}: self_verification.{k} invalid")
                sv_ok = False
        c_ok = _py_chk_vchecks(sv["checks"], lbl, "self_verification.checks", s_errs)
        l_ok = _py_chk_vlin(sv["lineage"], lbl, "self_verification.lineage", s_errs)
        _py_chk_gen_exact(sv["verifier_generator"], "artifact_bundle_verify.py", False, lbl, "self_verification.verifier_generator", s_errs)
        if sv_ok:
            if sv["valid"] is not True or sv["unsafe_io"] is not False or sv["error_count"] != 0:
                c_errs.append(f"{lbl}: self_verification must report valid=true, unsafe_io=false, error_count=0")
            if rep_cnt is not None and (sv["artifact_count"] != rep_cnt or sv["verified_artifact_count"] != rep_cnt or sv["replayed_artifact_count"] != rep_cnt):
                c_errs.append(f"{lbl}: self_verification artifact counts mismatch")
        if c_ok:
            for k in _VERIFY_CHECK_KEYS[:9]:
                if sv["checks"][k] != "pass":
                    c_errs.append(f"{lbl}: self_verification.checks.{k} must be 'pass'")
            if sv["checks"]["explorer_html"] == "fail":
                c_errs.append(f"{lbl}: self_verification.checks.explorer_html failed")
        if l_ok and h_ok and b_ok and h_obj is not None and rep_cnt is not None:
            sl = sv["lineage"]
            if sl["primary_handoffs_sha256"] != h_obj["sha256"] or sl["primary_handoffs_bytes"] != h_obj["bytes"] or sl["expect_handoffs_sha256"] != h_obj["sha256"]:
                c_errs.append(f"{lbl}: self_verification.lineage primary mismatch")
            if b_obj is not None:
                if sl["baseline_sha256"] != b_obj["sha256"] or sl["candidate_sha256"] != h_obj["sha256"] or sl["compare_artifact_count"] != 1 or sl["single_source_artifact_count"] != rep_cnt - 1:
                    c_errs.append(f"{lbl}: self_verification.lineage baseline/compare mismatch")
            else:
                if sl["baseline_sha256"] is not None or sl["candidate_sha256"] is not None or sl["compare_artifact_count"] != 0 or sl["single_source_artifact_count"] != rep_cnt:
                    c_errs.append(f"{lbl}: self_verification.lineage single-source mismatch")

    lin = (
        {
            "kind": "export",
            "sha256": h_obj["sha256"],
            "bytes": h_obj["bytes"],
            "baseline_sha": b_obj["sha256"] if b_obj is not None else None,
            "baseline_bytes": b_obj["bytes"] if b_obj is not None else None,
        }
        if (h_ok and b_ok and h_obj is not None)
        else None
    )
    return {
        "schema_errs": s_errs,
        "cons_errs": c_errs,
        "lineage": lin,
        "summary": {
            "report_file_count": rep_cnt,
            "include_handoffs": bun["include_handoffs"] if bun_ok and isinstance(bun, dict) else None,
            "codrop_matches": None,
        },
    }


def _py_chk_id(o: Any, lbl: str, s_errs: list[str], c_errs: list[str], z: bool) -> None:
    if not isinstance(o, dict) or set(o.keys()) != {"after", "before", "delta"} or not (_py_is_int(o["before"]) and _py_is_int(o["after"]) and _py_is_int(o["delta"])):
        s_errs.append(f"{lbl}: invalid int delta")
        return
    d = o["after"] - o["before"]
    if o["delta"] != d:
        c_errs.append(f"{lbl}: delta != after - before")
    if z and d != 0:
        c_errs.append(f"{lbl}: non-zero delta on identical schema")


def _py_chk_nid(o: Any, lbl: str, s_errs: list[str], c_errs: list[str], z: bool) -> None:
    if not isinstance(o, dict) or set(o.keys()) != {"after", "before", "delta", "transition"} or not isinstance(o["transition"], str):
        s_errs.append(f"{lbl}: invalid nullable int delta")
        return
    b, a, dl = o["before"], o["after"], o["delta"]
    if not ((b is None or _py_is_int(b)) and (a is None or _py_is_int(a)) and (dl is None or _py_is_int(dl))):
        s_errs.append(f"{lbl}: invalid nullable int delta types")
        return
    if b is None and a is None:
        exp_t, exp_d = "unchanged", None
    elif b is None:
        exp_t, exp_d = "null_to_value", None
    elif a is None:
        exp_t, exp_d = "value_to_null", None
    else:
        exp_t, exp_d = ("unchanged" if b == a else "changed"), a - b
    if o["transition"] != exp_t or dl != exp_d:
        c_errs.append(f"{lbl}: nullable int delta mismatch")
    if z and o["transition"] != "unchanged":
        c_errs.append(f"{lbl}: changed nullable delta on identical schema")


def _py_chk_vc(o: Any, lbl: str, s_errs: list[str], c_errs: list[str], z: bool) -> None:
    if (
        not isinstance(o, dict)
        or set(o.keys()) != {"after", "before", "changed"}
        or type(o["changed"]) is not bool
        or (o["before"] is not None and type(o["before"]) not in (str, bool))
        or (o["after"] is not None and type(o["after"]) not in (str, bool))
    ):
        s_errs.append(f"{lbl}: invalid value_change")
        return
    exp = (type(o["before"]) is not type(o["after"])) or (o["before"] != o["after"])
    if o["changed"] is not exp:
        c_errs.append(f"{lbl}: value_change.changed mismatch")
    if z and o["changed"]:
        c_errs.append(f"{lbl}: value changed on identical schema")


def _py_chk_sd(o: Any, lbl: str, s_errs: list[str], c_errs: list[str], z: bool) -> None:
    if not isinstance(o, dict) or set(o.keys()) != {"added", "removed"} or not isinstance(o["added"], list) or not isinstance(o["removed"], list):
        s_errs.append(f"{lbl}: invalid set_diff")
        return
    if z and (o["added"] or o["removed"]):
        c_errs.append(f"{lbl}: non-empty set_diff on identical schema")


def _py_chk_diff_schema(
    sc: str, sd: Any, inv_ent: dict[str, Any], lbl: str, s_errs: list[str], c_errs: list[str]
) -> None:
    st = inv_ent["status"]
    if not isinstance(sd, dict):
        s_errs.append(f"{lbl}: diff.schemas[{sc}] must be object")
        return
    if sd.get("status") != st:
        c_errs.append(f"{lbl}: diff.schemas[{sc}].status mismatch")
    if st == "absent":
        if set(sd.keys()) != {"status"}:
            s_errs.append(f"{lbl}: absent schema diff keys invalid")
        return
    if st in ("added", "removed"):
        if set(sd.keys()) != {"after_sha256", "before_sha256", "status"}:
            s_errs.append(f"{lbl}: {st} schema diff keys invalid")
            return
        if sd["before_sha256"] != inv_ent["before_sha256"] or sd["after_sha256"] != inv_ent["after_sha256"]:
            c_errs.append(f"{lbl}: {st} schema sha256 mismatch")
        return
    z = st == "identical"
    if sc == SCHEMA_STRICT_AUDIT:
        if set(sd.keys()) != {"as_of_minute", "compare_from_minute", "scenario_changes", "scenarios", "status", "total_dependency_issues", "total_review_queue_count"}:
            s_errs.append(f"{lbl}: strict-audit diff keys invalid")
            return
        _py_chk_nid(sd["as_of_minute"], f"{lbl}/sa.as_of", s_errs, c_errs, z)
        _py_chk_nid(sd["compare_from_minute"], f"{lbl}/sa.cmp", s_errs, c_errs, z)
        _py_chk_nid(sd["total_review_queue_count"], f"{lbl}/sa.rq", s_errs, c_errs, z)
        _py_chk_id(sd["total_dependency_issues"], f"{lbl}/sa.dep", s_errs, c_errs, z)
        _py_chk_sd(sd["scenario_changes"], f"{lbl}/sa.sc", s_errs, c_errs, z)
        if not isinstance(sd["scenarios"], list):
            s_errs.append(f"{lbl}: strict-audit diff.scenarios invalid")
        elif z and any(isinstance(x, dict) and (type(x.get("job_count_delta")) is not int or x.get("job_count_delta") != 0 or (isinstance(x.get("job_transitions"), list) and len(x["job_transitions"]) > 0)) for x in sd["scenarios"]):
            c_errs.append(f"{lbl}: strict-audit scenarios changed on identical")
    elif sc == SCHEMA_QUEUE_LIFECYCLE:
        if set(sd.keys()) != {"document_summary_deltas", "dwell_by_reason_deltas", "horizon_minute", "receipt_latency_sweep", "scenario_changes", "scenarios", "status", "steady_state_minute"}:
            s_errs.append(f"{lbl}: queue-lifecycle diff keys invalid")
            return
        _py_chk_id(sd["horizon_minute"], f"{lbl}/ql.horizon", s_errs, c_errs, z)
        _py_chk_id(sd["steady_state_minute"], f"{lbl}/ql.steady", s_errs, c_errs, z)
        _py_chk_sd(sd["scenario_changes"], f"{lbl}/ql.sc", s_errs, c_errs, z)
        if not isinstance(sd["document_summary_deltas"], dict) or set(sd["document_summary_deltas"].keys()) != set(_DIFF_QL_DS_KEYS):
            s_errs.append(f"{lbl}: ql document_summary_deltas invalid")
        else:
            for k in _DIFF_QL_DS_KEYS:
                _py_chk_id(sd["document_summary_deltas"][k], f"{lbl}/ql.ds.{k}", s_errs, c_errs, z)
        if not isinstance(sd["dwell_by_reason_deltas"], dict) or set(sd["dwell_by_reason_deltas"].keys()) != set(_DWELL_REASONS):
            s_errs.append(f"{lbl}: ql dwell_by_reason_deltas invalid")
        else:
            for r in _DWELL_REASONS:
                _py_chk_id(sd["dwell_by_reason_deltas"][r], f"{lbl}/ql.dbr.{r}", s_errs, c_errs, z)
        if not isinstance(sd["scenarios"], list) or not isinstance(sd["receipt_latency_sweep"], dict):
            s_errs.append(f"{lbl}: ql scenarios/sweep invalid")
        elif z and sd["receipt_latency_sweep"].get("status") not in ("absent", "present"):
            c_errs.append(f"{lbl}: ql sweep changed on identical")
    elif sc == SCHEMA_REVIEW_DECISION:
        if set(sd.keys()) != {"as_of_minute", "decision", "evidence_recorded", "in_review_queue", "job_id", "job_status", "queue_sha256", "scenario_id", "status"}:
            s_errs.append(f"{lbl}: review-decision diff keys invalid")
            return
        _py_chk_id(sd["as_of_minute"], f"{lbl}/rd.as_of", s_errs, c_errs, z)
        for k in ("decision", "evidence_recorded", "in_review_queue", "job_id", "job_status", "queue_sha256", "scenario_id"):
            _py_chk_vc(sd[k], f"{lbl}/rd.{k}", s_errs, c_errs, z)
    elif sc == SCHEMA_REVIEW_TRIAGE:
        if set(sd.keys()) != {"job_changes", "job_outcome_transitions", "outcome_count_deltas", "parameters_diff", "policy_comparison", "shift_changes", "shift_deltas", "status", "summary_deltas"}:
            s_errs.append(f"{lbl}: review-triage diff keys invalid")
            return
        _py_chk_sd(sd["job_changes"], f"{lbl}/rt.jobs", s_errs, c_errs, z)
        _py_chk_sd(sd["shift_changes"], f"{lbl}/rt.shifts", s_errs, c_errs, z)
        if not isinstance(sd["job_outcome_transitions"], list) or not isinstance(sd["shift_deltas"], list) or not isinstance(sd["policy_comparison"], dict):
            s_errs.append(f"{lbl}: rt arrays/policy_comparison invalid")
        elif z and sd["job_outcome_transitions"]:
            c_errs.append(f"{lbl}: rt transitions on identical")
        if not isinstance(sd["outcome_count_deltas"], dict) or set(sd["outcome_count_deltas"].keys()) != set(_DIFF_RT_OC_KEYS):
            s_errs.append(f"{lbl}: rt outcome_count_deltas invalid")
        else:
            for k in _DIFF_RT_OC_KEYS:
                _py_chk_id(sd["outcome_count_deltas"][k], f"{lbl}/rt.oc.{k}", s_errs, c_errs, z)
        if not isinstance(sd["summary_deltas"], dict) or set(sd["summary_deltas"].keys()) != (set(_DIFF_RT_SUM_KEYS) | {"max_wait_minutes"}):
            s_errs.append(f"{lbl}: rt summary_deltas invalid")
        else:
            for k in _DIFF_RT_SUM_KEYS:
                _py_chk_id(sd["summary_deltas"][k], f"{lbl}/rt.sum.{k}", s_errs, c_errs, z)
            _py_chk_nid(sd["summary_deltas"]["max_wait_minutes"], f"{lbl}/rt.max_wait", s_errs, c_errs, z)
        pd = sd["parameters_diff"]
        if not isinstance(pd, dict) or set(pd.keys()) != {"horizon_minute", "policy", "review_minutes_per_item", "shift_count", "shifts_changed", "steady_state_minute"}:
            s_errs.append(f"{lbl}: rt parameters_diff invalid")
        else:
            for k in ("horizon_minute", "review_minutes_per_item", "shift_count", "steady_state_minute"):
                _py_chk_id(pd[k], f"{lbl}/rt.par.{k}", s_errs, c_errs, z)
            _py_chk_vc(pd["policy"], f"{lbl}/rt.par.policy", s_errs, c_errs, z)
            if type(pd["shifts_changed"]) is not bool:
                s_errs.append(f"{lbl}: rt shifts_changed invalid")
            elif z and pd["shifts_changed"]:
                c_errs.append(f"{lbl}: rt shifts_changed on identical")
    elif sc == SCHEMA_LIFECYCLE_COMPARISON:
        if set(sd.keys()) != {"baseline_linkage", "candidate_linkage", "changed_job_count", "common_horizon_minute", "document_deltas_shift", "dwell_by_reason_deltas_shift", "status"}:
            s_errs.append(f"{lbl}: lifecycle-comparison diff keys invalid")
            return
        _py_chk_id(sd["changed_job_count"], f"{lbl}/lc.chg", s_errs, c_errs, z)
        _py_chk_id(sd["common_horizon_minute"], f"{lbl}/lc.hor", s_errs, c_errs, z)
        for lk in ("baseline_linkage", "candidate_linkage"):
            lo = sd[lk]
            if not isinstance(lo, dict) or set(lo.keys()) != {"after_sha256", "before_sha256", "changed"} or not _py_is_sha(lo["before_sha256"]) or not _py_is_sha(lo["after_sha256"]) or type(lo["changed"]) is not bool:
                s_errs.append(f"{lbl}: lc.{lk} invalid")
            elif lo["changed"] is not (lo["before_sha256"] != lo["after_sha256"]) or (z and lo["changed"]):
                c_errs.append(f"{lbl}: lc.{lk} mismatch")
        if not isinstance(sd["document_deltas_shift"], dict) or set(sd["document_deltas_shift"].keys()) != set(_CMP_DOC_KEYS):
            s_errs.append(f"{lbl}: lc document_deltas_shift invalid")
        else:
            for k in _CMP_DOC_KEYS:
                _py_chk_id(sd["document_deltas_shift"][k], f"{lbl}/lc.ds.{k}", s_errs, c_errs, z)
        if not isinstance(sd["dwell_by_reason_deltas_shift"], dict) or set(sd["dwell_by_reason_deltas_shift"].keys()) != set(_DWELL_REASONS):
            s_errs.append(f"{lbl}: lc dwell_by_reason_deltas_shift invalid")
        else:
            for r in _DWELL_REASONS:
                _py_chk_id(sd["dwell_by_reason_deltas_shift"][r], f"{lbl}/lc.dbr.{r}", s_errs, c_errs, z)
    elif sc == SCHEMA_STAFFING_ENVELOPE:
        if set(sd.keys()) != {"frontier_shifts", "matched_cell_diffs", "parameters_diff", "status", "summary_deltas"}:
            s_errs.append(f"{lbl}: staffing-envelope diff keys invalid")
            return
        if not isinstance(sd["summary_deltas"], dict) or set(sd["summary_deltas"].keys()) != set(_DIFF_SE_SUM_KEYS):
            s_errs.append(f"{lbl}: se summary_deltas invalid")
        else:
            for k in _DIFF_SE_SUM_KEYS:
                _py_chk_id(sd["summary_deltas"][k], f"{lbl}/se.sum.{k}", s_errs, c_errs, z)
        pd = sd["parameters_diff"]
        if not isinstance(pd, dict) or set(pd.keys()) != {"grid_cell_count", "horizon_minute", "max_steady_state_minute", "policies_diff", "receipt_deltas_diff", "receipt_scope", "review_minutes_diff", "shift_durations_diff", "shift_starts_diff", "sla_max_wait"}:
            s_errs.append(f"{lbl}: se parameters_diff invalid")
        else:
            for k in ("grid_cell_count", "horizon_minute", "max_steady_state_minute"):
                _py_chk_id(pd[k], f"{lbl}/se.par.{k}", s_errs, c_errs, z)
            _py_chk_nid(pd["sla_max_wait"], f"{lbl}/se.sla", s_errs, c_errs, z)
            _py_chk_vc(pd["receipt_scope"], f"{lbl}/se.scope", s_errs, c_errs, z)
            for k in ("policies_diff", "receipt_deltas_diff", "review_minutes_diff", "shift_durations_diff", "shift_starts_diff"):
                _py_chk_sd(pd[k], f"{lbl}/se.{k}", s_errs, c_errs, z)
        mc = sd["matched_cell_diffs"]
        if (
            not isinstance(mc, dict)
            or set(mc.keys()) != {"changed_cell_count", "changed_cells", "matched_cell_count", "sla_false_to_true_count", "sla_true_to_false_count"}
            or not isinstance(mc["changed_cells"], list)
            or not all(_py_is_nonneg(mc[k]) for k in ("changed_cell_count", "matched_cell_count", "sla_false_to_true_count", "sla_true_to_false_count"))
        ):
            s_errs.append(f"{lbl}: se matched_cell_diffs invalid")
        else:
            if mc["changed_cell_count"] != len(mc["changed_cells"]) or mc["changed_cell_count"] > mc["matched_cell_count"]:
                c_errs.append(f"{lbl}: se matched_cell_diffs count mismatch")
            if z and (mc["changed_cell_count"] != 0 or mc["sla_false_to_true_count"] != 0 or mc["sla_true_to_false_count"] != 0):
                c_errs.append(f"{lbl}: se changed cells on identical")
        if not isinstance(sd["frontier_shifts"], list):
            s_errs.append(f"{lbl}: se frontier_shifts invalid")
    elif sc == SCHEMA_LOCAL_INSPECTOR_RECEIPT:
        if set(sd.keys()) != {"as_of_minute", "compare_from_minute", "dependency_issue_count", "max_queue_depth", "review_queue_diff", "scenario", "source_name", "status", "steady_state_minute", "total_queue_job_minutes"}:
            s_errs.append(f"{lbl}: local-inspector-receipt diff keys invalid")
            return
        for k in ("as_of_minute", "compare_from_minute", "dependency_issue_count", "max_queue_depth", "steady_state_minute", "total_queue_job_minutes"):
            _py_chk_id(sd[k], f"{lbl}/li.{k}", s_errs, c_errs, z)
        _py_chk_vc(sd["scenario"], f"{lbl}/li.sc", s_errs, c_errs, z)
        _py_chk_vc(sd["source_name"], f"{lbl}/li.src", s_errs, c_errs, z)
        rq = sd["review_queue_diff"]
        if not isinstance(rq, dict) or set(rq.keys()) != {"count_delta", "entered", "exited"} or not _py_is_int(rq["count_delta"]) or not isinstance(rq["entered"], list) or not isinstance(rq["exited"], list):
            s_errs.append(f"{lbl}: li review_queue_diff invalid")
        else:
            if rq["count_delta"] != len(rq["entered"]) - len(rq["exited"]):
                c_errs.append(f"{lbl}: li review_queue_diff.count_delta mismatch")
            if z and (rq["entered"] or rq["exited"] or rq["count_delta"] != 0):
                c_errs.append(f"{lbl}: li review_queue_diff changed on identical")


def _py_val_diff_summary(
    sm: Any, lbl: str, s_errs: list[str], *, allow_null_id: bool
) -> bool:
    if not isinstance(sm, dict) or set(sm.keys()) != _DIFF_SUM_KEYS:
        s_errs.append(f"{lbl}: summary must have exact 9 keys")
        return False
    ok = True
    for k in _DIFF_SUM_COUNT_KEYS:
        if not _py_is_nonneg(sm[k]):
            s_errs.append(f"{lbl}: summary.{k} invalid")
            ok = False
    if allow_null_id:
        if sm["identical"] is not None and type(sm["identical"]) is not bool:
            s_errs.append(f"{lbl}: summary.identical invalid")
            ok = False
    elif type(sm["identical"]) is not bool:
        s_errs.append(f"{lbl}: summary.identical must be boolean")
        ok = False
    return ok


def _py_val_bundle_meta(
    bm: Any,
    tag: str,
    lbl: str,
    opt_ok: bool,
    opt: Any,
    *,
    is_series: bool,
    exp_idx: int,
    s_errs: list[str],
    c_errs: list[str],
) -> bool:
    exp_keys = _SERIES_BM_KEYS if is_series else _DIFF_BM_KEYS
    if not isinstance(bm, dict) or set(bm.keys()) != exp_keys:
        s_errs.append(f"{lbl}: {tag} keys invalid")
        return False
    ok = True
    if (
        not _py_is_range(bm["artifact_count"], 0, MAX_ARTIFACTS)
        or not _py_is_range(bm["handoff_file_count"], 0, MAX_ARTIFACTS)
        or type(bm["unsafe_io"]) is not bool
        or type(bm["verified"]) is not bool
    ):
        s_errs.append(f"{lbl}: {tag} fields invalid")
        ok = False
    sc_list = bm["schemas"]
    if (
        not isinstance(sc_list, list)
        or any(not isinstance(x, str) or x not in _ANALYTICAL_SET for x in sc_list)
        or len(set(sc_list)) != len(sc_list)
    ):
        s_errs.append(f"{lbl}: {tag}.schemas invalid")
        ok = False
    if is_series:
        if (
            not _py_is_range(bm["index"], 0, MAX_SERIES_BUNDLES - 1)
            or bm["index"] != exp_idx
            or not isinstance(bm["label"], str)
            or not _SERIES_LBL_RE.fullmatch(bm["label"])
            or bm["label"] in (".", "..")
        ):
            s_errs.append(f"{lbl}: {tag} index/label invalid")
            ok = False
    c_ok = bm["checks"] is None or _py_chk_vchecks(bm["checks"], lbl, f"{tag}.checks", s_errs)
    l_ok = bm["lineage"] is None or _py_chk_vlin(bm["lineage"], lbl, f"{tag}.lineage", s_errs)
    if not (c_ok and l_ok):
        ok = False
    if not ok:
        return False
    if bm["artifact_count"] != len(sc_list):
        c_errs.append(f"{lbl}: {tag}.artifact_count != len(schemas)")
    if bm["verified"]:
        if bm["unsafe_io"] or bm["checks"] is None or bm["lineage"] is None:
            c_errs.append(f"{lbl}: verified bundle requires unsafe_io=false, checks, lineage")
        else:
            for k in _VERIFY_CHECK_KEYS[:7]:
                if bm["checks"][k] != "pass":
                    c_errs.append(f"{lbl}: {tag}.checks.{k} must be pass")
            if bm["checks"]["generator_provenance"] == "fail":
                c_errs.append(f"{lbl}: {tag}.checks.generator_provenance failed")
            if bm["checks"]["deterministic_replay"] == "fail":
                c_errs.append(f"{lbl}: {tag}.checks.deterministic_replay failed")
            if bm["checks"]["explorer_html"] == "fail":
                c_errs.append(f"{lbl}: {tag}.checks.explorer_html failed")
            has_gen_sc = any(sc not in (SCHEMA_REVIEW_DECISION, SCHEMA_LOCAL_INSPECTOR_RECEIPT) for sc in sc_list)
            if opt_ok and opt["check_generator_sha256"] and has_gen_sc and bm["checks"]["generator_provenance"] != "pass":
                c_errs.append(f"{lbl}: {tag}.checks.generator_provenance must be pass")
            if opt_ok and opt["replay"] and bm["checks"]["deterministic_replay"] != "pass":
                c_errs.append(f"{lbl}: {tag} replay check not pass")
            if bm["lineage"]["single_source_artifact_count"] + bm["lineage"]["compare_artifact_count"] != bm["artifact_count"]:
                c_errs.append(f"{lbl}: {tag} lineage count mismatch")
    return True


def _py_val_pair_block(
    d: dict[str, Any],
    sm: Any,
    sum_ok: bool,
    b_meta: dict[str, Any] | None,
    a_meta: dict[str, Any] | None,
    lbl: str,
    s_errs: list[str],
    c_errs: list[str],
) -> dict[str, Any]:
    if type(d.get("identical")) is not bool:
        s_errs.append(f"{lbl}: identical must be boolean")

    inv_ok = hld_ok = gd_ok = reg_ok = imp_ok = False
    cmp_c = id_c = chg_c = add_c = rem_c = 0
    inv = d.get("schema_inventory")
    if not isinstance(inv, dict) or set(inv.keys()) != _ANALYTICAL_SET:
        s_errs.append(f"{lbl}: schema_inventory must cover exact 7 analytical schemas")
    else:
        ok = True
        b_set = set(b_meta["schemas"]) if b_meta is not None else None
        a_set = set(a_meta["schemas"]) if a_meta is not None else None
        for sc in ANALYTICAL_SCHEMAS:
            ie = inv[sc]
            if not isinstance(ie, dict) or set(ie.keys()) != _DIFF_INV_KEYS or not isinstance(ie["status"], str) or ie["status"] not in _DIFF_INV_STATUSES:
                s_errs.append(f"{lbl}: schema_inventory[{sc}] invalid")
                ok = False
                continue
            st = ie["status"]
            b_has = st in ("removed", "identical", "changed")
            a_has = st in ("added", "identical", "changed")
            e_ok = True
            if b_has:
                if not _py_is_range(ie["before_bytes"], 0, MAX_ARTIFACT_BYTES) or not _py_is_sha(ie["before_sha256"]) or _py_val_single_file(ie["before_name"], "before_name") is not None:
                    s_errs.append(f"{lbl}: inv[{sc}] before fields invalid")
                    e_ok = False
            elif ie["before_bytes"] is not None or ie["before_sha256"] is not None or ie["before_name"] is not None:
                c_errs.append(f"{lbl}: inv[{sc}] before fields must be null")
            if a_has:
                if not _py_is_range(ie["after_bytes"], 0, MAX_ARTIFACT_BYTES) or not _py_is_sha(ie["after_sha256"]) or _py_val_single_file(ie["after_name"], "after_name") is not None:
                    s_errs.append(f"{lbl}: inv[{sc}] after fields invalid")
                    e_ok = False
            elif ie["after_bytes"] is not None or ie["after_sha256"] is not None or ie["after_name"] is not None:
                c_errs.append(f"{lbl}: inv[{sc}] after fields must be null")
            if b_has and a_has:
                if not _py_is_int(ie["bytes_delta"]):
                    s_errs.append(f"{lbl}: inv[{sc}].bytes_delta invalid")
                    e_ok = False
                elif e_ok:
                    if ie["bytes_delta"] != ie["after_bytes"] - ie["before_bytes"]:
                        c_errs.append(f"{lbl}: inv[{sc}].bytes_delta mismatch")
                    if st == "identical" and (ie["before_sha256"] != ie["after_sha256"] or ie["bytes_delta"] != 0):
                        c_errs.append(f"{lbl}: inv[{sc}] identical status mismatch")
                    if st == "changed" and ie["before_sha256"] == ie["after_sha256"]:
                        c_errs.append(f"{lbl}: inv[{sc}] changed status on identical sha256")
                cmp_c += 1
                if st == "identical":
                    id_c += 1
                else:
                    chg_c += 1
            else:
                if ie["bytes_delta"] is not None:
                    c_errs.append(f"{lbl}: inv[{sc}].bytes_delta must be null")
                if st == "added":
                    add_c += 1
                elif st == "removed":
                    rem_c += 1
            if b_set is not None and (sc in b_set) is not b_has:
                c_errs.append(f"{lbl}: inv[{sc}] vs before.schemas mismatch")
            if a_set is not None and (sc in a_set) is not a_has:
                c_errs.append(f"{lbl}: inv[{sc}] vs after.schemas mismatch")
            if not e_ok:
                ok = False
        inv_ok = ok
        if ok and sum_ok:
            if (
                sm["compared_schema_count"] != cmp_c
                or sm["identical_schema_count"] != id_c
                or sm["changed_schema_count"] != chg_c
                or sm["added_schema_count"] != add_c
                or sm["removed_schema_count"] != rem_c
            ):
                c_errs.append(f"{lbl}: summary schema counts mismatch")

    hld = d.get("handoffs_lineage_diff")
    h_any_chg = False
    if not isinstance(hld, dict) or set(hld.keys()) != set(_DIFF_HROLES):
        s_errs.append(f"{lbl}: handoffs_lineage_diff must have keys (primary, baseline, candidate)")
    else:
        ok = True
        for rk in _DIFF_HROLES:
            he = hld[rk]
            if not isinstance(he, dict) or set(he.keys()) != _DIFF_HLD_KEYS or type(he["changed"]) is not bool:
                s_errs.append(f"{lbl}: hld.{rk} invalid")
                ok = False
                continue
            if not (
                (he["before_sha256"] is None or _py_is_sha(he["before_sha256"]))
                and (he["after_sha256"] is None or _py_is_sha(he["after_sha256"]))
                and (he["before_bytes"] is None or _py_is_nonneg(he["before_bytes"]))
                and (he["after_bytes"] is None or _py_is_nonneg(he["after_bytes"]))
                and (he["bytes_delta"] is None or _py_is_int(he["bytes_delta"]))
            ):
                s_errs.append(f"{lbl}: hld.{rk} field types invalid")
                ok = False
                continue
            exp_bd = (he["after_bytes"] - he["before_bytes"]) if (he["before_bytes"] is not None and he["after_bytes"] is not None) else None
            if he["bytes_delta"] != exp_bd:
                c_errs.append(f"{lbl}: hld.{rk}.bytes_delta mismatch")
            exp_chg = he["before_sha256"] != he["after_sha256"] or he["before_bytes"] != he["after_bytes"]
            if he["changed"] is not exp_chg:
                c_errs.append(f"{lbl}: hld.{rk}.changed mismatch")
            if he["changed"]:
                h_any_chg = True
        hld_ok = ok
        if ok:
            for side, bm in (("before", b_meta), ("after", a_meta)):
                bl = bm["lineage"] if bm is not None else None
                if bl is None:
                    continue
                if hld["primary"][f"{side}_sha256"] != bl["primary_handoffs_sha256"] or hld["primary"][f"{side}_bytes"] != bl["primary_handoffs_bytes"]:
                    c_errs.append(f"{lbl}: hld.primary vs {side}.lineage mismatch")
                if bl["baseline_sha256"] is not None and hld["baseline"][f"{side}_sha256"] != bl["baseline_sha256"]:
                    c_errs.append(f"{lbl}: hld.baseline vs {side}.lineage mismatch")
                if bl["candidate_sha256"] is not None and hld["candidate"][f"{side}_sha256"] != bl["candidate_sha256"]:
                    c_errs.append(f"{lbl}: hld.candidate vs {side}.lineage mismatch")

    gd = d.get("generator_drift")
    if not isinstance(gd, list):
        s_errs.append(f"{lbl}: generator_drift must be list")
    else:
        ok = True
        if sum_ok and len(gd) != sm["generator_drift_count"]:
            c_errs.append(f"{lbl}: generator_drift length mismatch")
        prev_sc: str | None = None
        for i, ge in enumerate(gd):
            if (
                not isinstance(ge, dict)
                or set(ge.keys()) != _DIFF_GD_KEYS
                or not isinstance(ge["schema"], str)
                or ge["schema"] not in _ANALYTICAL_SET
                or type(ge["name_changed"]) is not bool
                or type(ge["sha256_changed"]) is not bool
                or type(ge["version_changed"]) is not bool
            ):
                s_errs.append(f"{lbl}: generator_drift[{i}] invalid")
                ok = False
                continue
            bg_ok = ge["before"] is None or _py_chk_gen_exact(ge["before"], None, False, lbl, f"generator_drift[{i}].before", s_errs)
            ag_ok = ge["after"] is None or _py_chk_gen_exact(ge["after"], None, False, lbl, f"generator_drift[{i}].after", s_errs)
            if not (bg_ok and ag_ok):
                ok = False
            if prev_sc is not None and not (prev_sc < ge["schema"]):
                c_errs.append(f"{lbl}: generator_drift not strictly sorted")
            prev_sc = ge["schema"]
            if bg_ok and ag_ok:
                nc = (ge["before"]["name"] if ge["before"] else None) != (ge["after"]["name"] if ge["after"] else None)
                sc2 = (ge["before"]["sha256"] if ge["before"] else None) != (ge["after"]["sha256"] if ge["after"] else None)
                vc = (ge["before"]["version"] if ge["before"] else None) != (ge["after"]["version"] if ge["after"] else None)
                if ge["name_changed"] is not nc or ge["sha256_changed"] is not sc2 or ge["version_changed"] is not vc or not (nc or sc2 or vc):
                    c_errs.append(f"{lbl}: generator_drift[{i}] flags/noop invalid")
            if inv_ok and isinstance(inv, dict) and inv[ge["schema"]]["status"] != "changed":
                c_errs.append(f"{lbl}: generator_drift on non-changed schema {ge['schema']}")
        gd_ok = ok

    for l_name, exp_dir, sum_k in (("regressions", "regressed", "regression_count"), ("improvements", "improved", "improvement_count")):
        lst = d.get(l_name)
        if not isinstance(lst, list):
            s_errs.append(f"{lbl}: {l_name} must be list")
            continue
        ok = True
        if sum_ok and len(lst) != sm[sum_k]:
            c_errs.append(f"{lbl}: {l_name} length mismatch")
        prev_t: tuple[str, str, str] | None = None
        for i, le in enumerate(lst):
            if (
                not isinstance(le, dict)
                or set(le.keys()) != _DIFF_LEDGER_KEYS
                or not isinstance(le["schema"], str)
                or le["schema"] not in _ANALYTICAL_SET
                or not isinstance(le["scope"], str)
                or not le["scope"]
                or not isinstance(le["metric"], str)
                or not le["metric"]
                or le["direction"] not in ("regressed", "improved")
            ):
                s_errs.append(f"{lbl}: {l_name}[{i}] invalid")
                ok = False
                continue
            if le["direction"] != exp_dir:
                c_errs.append(f"{lbl}: {l_name}[{i}].direction mismatch")
            if inv_ok and isinstance(inv, dict) and inv[le["schema"]]["status"] != "changed":
                c_errs.append(f"{lbl}: {l_name}[{i}] on non-changed schema")
            cur_t = (le["schema"], le["scope"], le["metric"])
            if prev_t is not None and not (prev_t < cur_t):
                c_errs.append(f"{lbl}: {l_name} not strictly sorted")
            prev_t = cur_t
            b_int, a_int = _py_is_int(le["before"]), _py_is_int(le["after"])
            if b_int and a_int:
                if not _py_is_int(le["delta"]):
                    c_errs.append(f"{lbl}: {l_name}[{i}] integer entry needs int delta")
                else:
                    dl = le["after"] - le["before"]
                    if le["delta"] != dl or (dl <= 0 if exp_dir == "regressed" else dl >= 0):
                        c_errs.append(f"{lbl}: {l_name}[{i}] delta/sign mismatch")
            elif (le["before"] is None and a_int) or (b_int and le["after"] is None):
                ok_tr = (b_int and le["after"] is None) if exp_dir == "regressed" else (le["before"] is None and a_int)
                if le["delta"] is not None or not ok_tr:
                    c_errs.append(f"{lbl}: {l_name}[{i}] frontier transition mismatch")
            elif type(le["before"]) is bool and type(le["after"]) is bool:
                ok_fl = (le["before"] is True and le["after"] is False) if exp_dir == "regressed" else (le["before"] is False and le["after"] is True)
                if le["delta"] is not None or not ok_fl:
                    c_errs.append(f"{lbl}: {l_name}[{i}] SLA boolean flip mismatch")
            else:
                c_errs.append(f"{lbl}: {l_name}[{i}] invalid before/after transition")
        if l_name == "regressions":
            reg_ok = ok
        else:
            imp_ok = ok

    if type(d.get("identical")) is bool and sum_ok:
        if d["identical"] is not sm["identical"]:
            c_errs.append(f"{lbl}: identical != summary.identical")
        if inv_ok and hld_ok and isinstance(gd, list) and isinstance(d.get("regressions"), list) and isinstance(d.get("improvements"), list):
            exp_id = (
                chg_c == 0 and add_c == 0 and rem_c == 0 and len(gd) == 0
                and not h_any_chg and len(d["regressions"]) == 0 and len(d["improvements"]) == 0
            )
            if d["identical"] is not exp_id:
                c_errs.append(f"{lbl}: identical formula mismatch")

    return {
        "inv_ok": inv_ok,
        "hld_ok": hld_ok,
        "gd_ok": gd_ok,
        "reg_ok": reg_ok,
        "imp_ok": imp_ok,
        "h_any_chg": h_any_chg,
        "add_c": add_c,
        "rem_c": rem_c,
    }


def _py_val_bundle_diff(art: dict[str, Any], lbl: str) -> dict[str, Any]:
    s_errs: list[str] = []
    c_errs: list[str] = []
    if _py_contains_float(art):
        s_errs.append(f"{lbl}: bundle-diff/1 must not contain float literals")
    if set(art.keys()) != _DIFF_TOP_KEYS:
        s_errs.append(f"{lbl}: bundle-diff/1 must have exact 25 top-level keys")
    _py_chk_fc9(art, lbl, s_errs)
    _py_chk_repo_root(art.get("repo_root"), "artifact_bundle_diff.py", lbl, s_errs)
    _py_chk_notes(art.get("notes"), lbl, s_errs)

    v_ok = type(art.get("valid")) is bool
    u_ok = type(art.get("unsafe_io")) is bool
    et_ok = type(art.get("errors_truncated")) is bool
    if not (v_ok and u_ok and et_ok):
        s_errs.append(f"{lbl}: valid/unsafe_io/errors_truncated must be booleans")
    e_arr = art.get("errors")
    e_arr_ok = isinstance(e_arr, list) and len(e_arr) <= cli_hygiene.MAX_ERRORS and all(isinstance(x, str) for x in e_arr)
    ec_ok = _py_is_range(art.get("error_count"), 0, cli_hygiene.MAX_ERRORS)
    if not (e_arr_ok and ec_ok):
        s_errs.append(f"{lbl}: errors/error_count invalid")
    elif art["error_count"] != len(e_arr):
        c_errs.append(f"{lbl}: error_count != len(errors)")

    _py_chk_gen_exact(
        art.get("generator"),
        "artifact_bundle_diff.py",
        art.get("valid") is False and art.get("unsafe_io") is True,
        lbl,
        "generator",
        s_errs,
    )
    opt = art.get("options")
    opt_ok = (
        isinstance(opt, dict)
        and set(opt.keys()) == {"check_generator_sha256", "replay"}
        and type(opt["check_generator_sha256"]) is bool
        and type(opt["replay"]) is bool
    )
    if not opt_ok:
        s_errs.append(f"{lbl}: options invalid")

    chk = art.get("checks")
    chk_ok = isinstance(chk, dict) and set(chk.keys()) == _DIFF_CHECK_SET
    if not chk_ok:
        s_errs.append(f"{lbl}: checks must have exact 5 diff check keys")
    else:
        for k in _DIFF_CHECK_KEYS:
            if not isinstance(chk[k], str) or chk[k] not in _CHECK_VALS:
                s_errs.append(f"{lbl}: checks.{k} invalid")
                chk_ok = False

    buns = art.get("bundles")
    buns_ok = isinstance(buns, dict) and set(buns.keys()) == {"before", "after"}
    if not buns_ok:
        s_errs.append(f"{lbl}: bundles must have exact keys (before, after)")
    else:
        for side in ("before", "after"):
            if not _py_val_bundle_meta(
                buns[side], f"bundles.{side}", lbl, opt_ok, opt, is_series=False, exp_idx=0, s_errs=s_errs, c_errs=c_errs
            ):
                buns_ok = False

    sm = art.get("summary")
    sum_ok = _py_val_diff_summary(sm, lbl, s_errs, allow_null_id=True)

    d = art.get("diff")
    if d is not None and not isinstance(d, dict):
        s_errs.append(f"{lbl}: diff must be object or null")
    if v_ok and u_ok and ec_ok and chk_ok:
        exp_v = (
            art["unsafe_io"] is False
            and art["error_count"] == 0
            and all(chk[k] == "pass" for k in _DIFF_CHECK_KEYS)
            and d is not None
        )
        if art["valid"] is not exp_v:
            c_errs.append(f"{lbl}: top-level valid inconsistent with checks/errors/diff")
    if art.get("valid") is not True or art.get("unsafe_io") is not False or d is None:
        c_errs.append(f"{lbl}: bundle-diff report failed or incomplete")
    if d is None:
        if sum_ok and isinstance(sm, dict):
            if sm["identical"] is not None or any(sm[k] != 0 for k in _DIFF_SUM_COUNT_KEYS):
                c_errs.append(f"{lbl}: null diff requires zeroed summary with identical=null")
        return {"schema_errs": s_errs, "cons_errs": c_errs, "lineage": None, "summary": {"diff_matched_side": None}}

    inv_ok = hld_ok = False
    if isinstance(d, dict):
        if set(d.keys()) != _DIFF_DIFF_KEYS:
            s_errs.append(f"{lbl}: diff must have exact 7 keys")
        if buns_ok and art.get("valid") is True and (not buns["before"]["verified"] or not buns["after"]["verified"]):
            c_errs.append(f"{lbl}: valid diff requires both bundles verified")
        pr = _py_val_pair_block(
            d,
            sm,
            sum_ok,
            buns["before"] if buns_ok else None,
            buns["after"] if buns_ok else None,
            lbl,
            s_errs,
            c_errs,
        )
        inv_ok, hld_ok = pr["inv_ok"], pr["hld_ok"]
        d_sc = d.get("schemas")
        if not isinstance(d_sc, dict) or set(d_sc.keys()) != _ANALYTICAL_SET:
            s_errs.append(f"{lbl}: diff.schemas must cover exact 7 analytical schemas")
        elif inv_ok and isinstance(d.get("schema_inventory"), dict):
            for sc in ANALYTICAL_SCHEMAS:
                _py_chk_diff_schema(sc, d_sc[sc], d["schema_inventory"][sc], lbl, s_errs, c_errs)

    lin = (
        {"kind": "diff", "hld": d["handoffs_lineage_diff"], "inv": d["schema_inventory"]}
        if (inv_ok and hld_ok and isinstance(d, dict))
        else None
    )
    return {"schema_errs": s_errs, "cons_errs": c_errs, "lineage": lin, "summary": {"diff_matched_side": None}}


def _py_val_bundle_series(art: dict[str, Any], lbl: str) -> dict[str, Any]:
    s_errs: list[str] = []
    c_errs: list[str] = []
    if _py_contains_float(art):
        s_errs.append(f"{lbl}: bundle-series/1 must not contain float literals")
    if set(art.keys()) != _SERIES_TOP_KEYS:
        s_errs.append(f"{lbl}: bundle-series/1 must have exact 25 top-level keys")
    _py_chk_fc9(art, lbl, s_errs)
    _py_chk_repo_root(art.get("repo_root"), "artifact_bundle_series.py", lbl, s_errs)
    _py_chk_notes(art.get("notes"), lbl, s_errs)

    v_ok = type(art.get("valid")) is bool
    u_ok = type(art.get("unsafe_io")) is bool
    et_ok = type(art.get("errors_truncated")) is bool
    if not (v_ok and u_ok and et_ok):
        s_errs.append(f"{lbl}: valid/unsafe_io/errors_truncated must be booleans")
    e_arr = art.get("errors")
    e_arr_ok = isinstance(e_arr, list) and len(e_arr) <= cli_hygiene.MAX_ERRORS and all(isinstance(x, str) for x in e_arr)
    ec_ok = _py_is_range(art.get("error_count"), 0, cli_hygiene.MAX_ERRORS)
    if not (e_arr_ok and ec_ok):
        s_errs.append(f"{lbl}: errors/error_count invalid")
    elif art["error_count"] != len(e_arr):
        c_errs.append(f"{lbl}: error_count != len(errors)")

    gen_ok = _py_chk_gen_exact(
        art.get("generator"),
        "artifact_bundle_series.py",
        art.get("valid") is False and art.get("unsafe_io") is True,
        lbl,
        "generator",
        s_errs,
    )
    if gen_ok and art["generator"]["version"] != "1":
        s_errs.append(f"{lbl}: generator.version must be '1'")

    opt = art.get("options")
    opt_ok = (
        isinstance(opt, dict)
        and set(opt.keys()) == _SERIES_OPT_KEYS
        and type(opt["check_generator_sha256"]) is bool
        and type(opt["replay"]) is bool
        and _py_is_range(opt["handoffs_source_count"], 0, MAX_HANDOFFS_SOURCES)
    )
    if not opt_ok:
        s_errs.append(f"{lbl}: options invalid")

    chk = art.get("checks")
    chk_ok = isinstance(chk, dict) and set(chk.keys()) == _SERIES_CHECK_SET
    if not chk_ok:
        s_errs.append(f"{lbl}: checks must have exact 5 series check keys")
    else:
        for k in _SERIES_CHECK_KEYS:
            if not isinstance(chk[k], str) or chk[k] not in _CHECK_VALS:
                s_errs.append(f"{lbl}: checks.{k} invalid")
                chk_ok = False

    buns = art.get("bundles")
    buns_ok = isinstance(buns, list) and MIN_SERIES_BUNDLES <= len(buns) <= MAX_SERIES_BUNDLES
    n = len(buns) if buns_ok else 0
    labels: list[str] = []
    if not buns_ok:
        s_errs.append(f"{lbl}: bundles must be list of 2..16 items")
    else:
        seen_l: set[str] = set()
        for k, bm in enumerate(buns):
            if not _py_val_bundle_meta(
                bm, f"bundles[{k}]", lbl, opt_ok, opt, is_series=True, exp_idx=k, s_errs=s_errs, c_errs=c_errs
            ):
                buns_ok = False
            else:
                if bm["label"] in seen_l:
                    c_errs.append(f"{lbl}: duplicate bundle label {bm['label']!r}")
                seen_l.add(bm["label"])
                labels.append(bm["label"])

    sm = art.get("summary")
    sum_ok = isinstance(sm, dict) and set(sm.keys()) == _SERIES_SUM_KEYS
    if not sum_ok:
        s_errs.append(f"{lbl}: summary must have exact 17 keys")
    else:
        if not _py_is_range(sm["bundle_count"], MIN_SERIES_BUNDLES, MAX_SERIES_BUNDLES) or not _py_is_range(
            sm["step_count"], MIN_SERIES_BUNDLES - 1, MAX_SERIES_BUNDLES - 1
        ):
            s_errs.append(f"{lbl}: summary.bundle_count/step_count invalid")
            sum_ok = False
        for k in _SERIES_SUM_COUNT_KEYS:
            if not _py_is_nonneg(sm[k]):
                s_errs.append(f"{lbl}: summary.{k} invalid")
                sum_ok = False
        if (sm["all_identical"] is not None and type(sm["all_identical"]) is not bool) or (
            sm["telescoping_exact"] is not None and type(sm["telescoping_exact"]) is not bool
        ):
            s_errs.append(f"{lbl}: summary.all_identical/telescoping_exact invalid")
            sum_ok = False
        if sum_ok and buns_ok and (sm["bundle_count"] != n or sm["step_count"] != n - 1):
            c_errs.append(f"{lbl}: summary bundle/step counts mismatch")

    ser = art.get("series")
    if ser is not None and not isinstance(ser, dict):
        s_errs.append(f"{lbl}: series must be object or null")
    if v_ok and u_ok and ec_ok and chk_ok:
        exp_v = (
            art["unsafe_io"] is False
            and art["error_count"] == 0
            and all(chk[k] == "pass" for k in _SERIES_CHECK_KEYS)
            and ser is not None
        )
        if art["valid"] is not exp_v:
            c_errs.append(f"{lbl}: top-level valid inconsistent with checks/errors/series")
    if art.get("valid") is not True or art.get("unsafe_io") is not False or ser is None:
        c_errs.append(f"{lbl}: bundle-series report failed or incomplete")
    if ser is None:
        if sum_ok and isinstance(sm, dict):
            if (
                sm["all_identical"] is not None
                or sm["telescoping_exact"] is not None
                or any(sm[k] != 0 for k in _SERIES_SUM_COUNT_KEYS)
            ):
                c_errs.append(f"{lbl}: null series requires zeroed summary with null booleans")
        return {
            "schema_errs": s_errs,
            "cons_errs": c_errs,
            "lineage": None,
            "summary": {"series_matched_bundles": None, "series_matched_transition": None},
        }

    slots: list[dict[str, Any]] | None = None
    transitions: list[dict[str, Any]] | None = None
    if isinstance(ser, dict):
        if set(ser.keys()) != _SERIES_SEC_KEYS:
            s_errs.append(f"{lbl}: series must have exact 7 keys")
        if buns_ok and art.get("valid") is True and any(not bm["verified"] for bm in buns):
            c_errs.append(f"{lbl}: valid series requires all bundles verified")

        steps = ser.get("steps")
        net = ser.get("net")
        step_res: list[dict[str, Any] | None] = []
        steps_ok = isinstance(steps, list) and (not buns_ok or len(steps) == n - 1)
        if not steps_ok:
            s_errs.append(f"{lbl}: series.steps invalid")
        else:
            for i, st in enumerate(steps):
                if (
                    not isinstance(st, dict)
                    or set(st.keys()) != _SERIES_STEP_KEYS
                    or not _py_is_range(st["step_index"], 0, MAX_SERIES_BUNDLES - 2)
                    or not _py_is_range(st["from_index"], 0, MAX_SERIES_BUNDLES - 1)
                    or not _py_is_range(st["to_index"], 0, MAX_SERIES_BUNDLES - 1)
                    or not isinstance(st["from_label"], str)
                    or not isinstance(st["to_label"], str)
                ):
                    s_errs.append(f"{lbl}: steps[{i}] invalid")
                    steps_ok = False
                    step_res.append(None)
                    continue
                if buns_ok and (
                    st["step_index"] != i
                    or st["from_index"] != i
                    or st["to_index"] != i + 1
                    or st["from_label"] != labels[i]
                    or st["to_label"] != labels[i + 1]
                ):
                    c_errs.append(f"{lbl}: steps[{i}] index/label mismatch")
                ss_ok = _py_val_diff_summary(st["summary"], f"{lbl}/step[{i}]", s_errs, allow_null_id=False)
                pr = _py_val_pair_block(
                    st,
                    st["summary"],
                    ss_ok,
                    buns[i] if buns_ok else None,
                    buns[i + 1] if buns_ok else None,
                    f"{lbl}/step[{i}]",
                    s_errs,
                    c_errs,
                )
                step_res.append(pr)
                if not (ss_ok and pr["inv_ok"] and pr["hld_ok"] and pr["gd_ok"] and pr["reg_ok"] and pr["imp_ok"]):
                    steps_ok = False

        net_ok = (
            isinstance(net, dict)
            and set(net.keys()) == _SERIES_NET_KEYS
            and _py_is_range(net["from_index"], 0, MAX_SERIES_BUNDLES - 1)
            and _py_is_range(net["to_index"], 0, MAX_SERIES_BUNDLES - 1)
            and isinstance(net["from_label"], str)
            and isinstance(net["to_label"], str)
        )
        net_res: dict[str, Any] | None = None
        if not net_ok:
            s_errs.append(f"{lbl}: series.net invalid")
        else:
            if buns_ok and (
                net["from_index"] != 0
                or net["to_index"] != n - 1
                or net["from_label"] != labels[0]
                or net["to_label"] != labels[n - 1]
            ):
                c_errs.append(f"{lbl}: net index/label mismatch")
            ns_ok = _py_val_diff_summary(net["summary"], f"{lbl}/net", s_errs, allow_null_id=False)
            net_res = _py_val_pair_block(
                net,
                net["summary"],
                ns_ok,
                buns[0] if buns_ok else None,
                buns[n - 1] if buns_ok else None,
                f"{lbl}/net",
                s_errs,
                c_errs,
            )
            if not (ns_ok and net_res["inv_ok"] and net_res["hld_ok"] and net_res["gd_ok"] and net_res["reg_ok"] and net_res["imp_ok"]):
                net_ok = False

        all_inv_hld = (
            buns_ok
            and isinstance(steps, list)
            and len(steps) == n - 1
            and len(step_res) == n - 1
            and all(r is not None and r["inv_ok"] and r["hld_ok"] for r in step_res)
            and isinstance(net, dict)
            and net_res is not None
            and net_res["inv_ok"]
            and net_res["hld_ok"]
        )
        if all_inv_hld:
            assert isinstance(steps, list) and isinstance(net, dict)
            for i in range(n - 2):
                s_a, s_b = steps[i], steps[i + 1]
                for sc in ANALYTICAL_SCHEMAS:
                    i_a, i_b = s_a["schema_inventory"][sc], s_b["schema_inventory"][sc]
                    if (
                        i_a["after_sha256"] != i_b["before_sha256"]
                        or not _py_eq_nb(i_a["after_bytes"], i_b["before_bytes"])
                        or i_a["after_name"] != i_b["before_name"]
                    ):
                        c_errs.append(f"{lbl}: step {i}->{i + 1} schema_inventory continuity mismatch")
                for rk in _DIFF_HROLES:
                    h_a, h_b = s_a["handoffs_lineage_diff"][rk], s_b["handoffs_lineage_diff"][rk]
                    if h_a["after_sha256"] != h_b["before_sha256"] or not _py_eq_nb(h_a["after_bytes"], h_b["before_bytes"]):
                        c_errs.append(f"{lbl}: step {i}->{i + 1} handoffs_lineage_diff continuity mismatch")
            for sc in ANALYTICAL_SCHEMAS:
                n_e, f_e, l_e = net["schema_inventory"][sc], steps[0]["schema_inventory"][sc], steps[n - 2]["schema_inventory"][sc]
                if (
                    n_e["before_sha256"] != f_e["before_sha256"]
                    or not _py_eq_nb(n_e["before_bytes"], f_e["before_bytes"])
                    or n_e["before_name"] != f_e["before_name"]
                    or n_e["after_sha256"] != l_e["after_sha256"]
                    or not _py_eq_nb(n_e["after_bytes"], l_e["after_bytes"])
                    or n_e["after_name"] != l_e["after_name"]
                ):
                    c_errs.append(f"{lbl}: net schema_inventory boundary mismatch")
            for rk in _DIFF_HROLES:
                n_h, f_h, l_h = net["handoffs_lineage_diff"][rk], steps[0]["handoffs_lineage_diff"][rk], steps[n - 2]["handoffs_lineage_diff"][rk]
                if (
                    n_h["before_sha256"] != f_h["before_sha256"]
                    or not _py_eq_nb(n_h["before_bytes"], f_h["before_bytes"])
                    or n_h["after_sha256"] != l_h["after_sha256"]
                    or not _py_eq_nb(n_h["after_bytes"], l_h["after_bytes"])
                ):
                    c_errs.append(f"{lbl}: net handoffs_lineage_diff boundary mismatch")
            slots = []
            for k in range(n):
                src = steps[0] if k == 0 else steps[k - 1]
                sd = "before" if k == 0 else "after"
                s_inv = {
                    sc: {
                        "sha256": src["schema_inventory"][sc][f"{sd}_sha256"],
                        "bytes": src["schema_inventory"][sc][f"{sd}_bytes"],
                        "name": src["schema_inventory"][sc][f"{sd}_name"],
                    }
                    for sc in ANALYTICAL_SCHEMAS
                }
                s_hld = {
                    rk: {
                        "sha256": src["handoffs_lineage_diff"][rk][f"{sd}_sha256"],
                        "bytes": src["handoffs_lineage_diff"][rk][f"{sd}_bytes"],
                    }
                    for rk in _DIFF_HROLES
                }
                slots.append({"index": k, "label": labels[k], "inv": s_inv, "hld": s_hld})
            transitions = [
                {"tag": f"step:{i} ({steps[i]['from_label']}->{steps[i]['to_label']})", "pair": steps[i]}
                for i in range(n - 1)
            ]
            transitions.append({"tag": f"net ({net['from_label']}->{net['to_label']})", "pair": net})

        ms = ser.get("metric_series")
        ms_ok = isinstance(ms, list)
        ms_map: dict[tuple[str, str, str], dict[str, Any]] = {}
        exp_non_mono: list[dict[str, Any]] = []
        exp_checked_metrics = 0
        exp_subspans = 0
        sum_ms_reg = 0
        sum_ms_imp = 0
        exp_net_reg = 0
        exp_net_imp = 0
        exp_step_reg = [0] * (n - 1) if buns_ok else []
        exp_step_imp = [0] * (n - 1) if buns_ok else []
        b_sc_sets = [set(bm["schemas"]) for bm in buns] if buns_ok else None
        if not ms_ok:
            s_errs.append(f"{lbl}: series.metric_series must be list")
        elif buns_ok:
            prev_t: tuple[str, str, str] | None = None
            for m_idx, m in enumerate(ms):
                ok = (
                    isinstance(m, dict)
                    and set(m.keys()) == _SERIES_MS_KEYS
                    and isinstance(m["schema"], str)
                    and m["schema"] in _SERIES_LEDGER_SCHEMAS
                    and isinstance(m["scope"], str)
                    and len(m["scope"]) > 0
                    and isinstance(m["metric"], str)
                    and len(m["metric"]) > 0
                    and m["direction"] == "lower_is_better"
                    and m["kind"] in ("integer", "frontier_integer")
                    and isinstance(m["trajectory"], str)
                    and m["trajectory"] in _SERIES_TRAJS
                    and isinstance(m["present"], list)
                    and len(m["present"]) == n
                    and all(type(x) is bool for x in m["present"])
                    and isinstance(m["values"], list)
                    and len(m["values"]) == n
                    and all(v is None or _py_is_int(v) for v in m["values"])
                    and isinstance(m["step_deltas"], list)
                    and len(m["step_deltas"]) == n - 1
                    and all(d is None or _py_is_int(d) for d in m["step_deltas"])
                    and (m["net_delta"] is None or _py_is_int(m["net_delta"]))
                    and (m["step_delta_sum"] is None or _py_is_int(m["step_delta_sum"]))
                    and (m["telescoping_exact"] is None or type(m["telescoping_exact"]) is bool)
                    and _py_is_range(m["improving_steps"], 0, n - 1)
                    and _py_is_range(m["regressing_steps"], 0, n - 1)
                    and _py_is_range(m["unchanged_steps"], 0, n - 1)
                    and _py_is_range(m["null_transition_steps"], 0, n - 1)
                    and isinstance(m["feasibility_transitions"], list)
                )
                if ok:
                    for ft in m["feasibility_transitions"]:
                        if (
                            not isinstance(ft, dict)
                            or set(ft.keys()) != _SERIES_FT_KEYS
                            or not _py_is_range(ft["step_index"], 0, n - 2)
                            or not isinstance(ft["from_label"], str)
                            or not isinstance(ft["to_label"], str)
                            or ft["transition"] not in ("infeasible -> feasible", "feasible -> infeasible")
                            or (ft["before"] is not None and not _py_is_int(ft["before"]))
                            or (ft["after"] is not None and not _py_is_int(ft["after"]))
                        ):
                            ok = False
                            break
                if not ok:
                    s_errs.append(f"{lbl}: metric_series[{m_idx}] invalid")
                    ms_ok = False
                    continue
                cur_t = (m["schema"], m["scope"], m["metric"])
                if prev_t is not None and not (prev_t < cur_t):
                    c_errs.append(f"{lbl}: metric_series not strictly sorted")
                prev_t = cur_t
                ms_map[cur_t] = m
                if not any(m["present"]):
                    c_errs.append(f"{lbl}: metric_series[{m_idx}] never present")
                for k in range(n):
                    if not m["present"][k] and m["values"][k] is not None:
                        c_errs.append(f"{lbl}: metric_series[{m_idx}] value present=false non-null")
                    if m["kind"] == "integer" and m["present"][k] and m["values"][k] is None:
                        c_errs.append(f"{lbl}: metric_series[{m_idx}] integer value null while present")
                    if m["present"][k] and b_sc_sets is not None and m["schema"] not in b_sc_sets[k]:
                        c_errs.append(f"{lbl}: metric_series[{m_idx}] present on bundle lacking schema")
                exp_d: list[int | None] = []
                exp_ft: list[dict[str, Any]] = []
                imp = reg = unch = nt = 0
                for i in range(n - 1):
                    p0, p1 = m["present"][i], m["present"][i + 1]
                    v0, v1 = m["values"][i], m["values"][i + 1]
                    if not p0 or not p1:
                        exp_d.append(None)
                        if p0 != p1:
                            nt += 1
                        else:
                            unch += 1
                    elif v0 is not None and v1 is not None:
                        dl = v1 - v0
                        exp_d.append(dl)
                        if dl == 0:
                            unch += 1
                        elif dl < 0:
                            imp += 1
                            exp_step_imp[i] += 1
                        else:
                            reg += 1
                            exp_step_reg[i] += 1
                    elif v0 is None and v1 is None:
                        exp_d.append(None)
                        unch += 1
                    elif v0 is None and v1 is not None:
                        exp_d.append(None)
                        nt += 1
                        if m["kind"] == "frontier_integer":
                            imp += 1
                            exp_step_imp[i] += 1
                            exp_ft.append({"step_index": i, "from_label": labels[i], "to_label": labels[i + 1], "before": None, "after": v1, "transition": "infeasible -> feasible"})
                    else:
                        exp_d.append(None)
                        nt += 1
                        if m["kind"] == "frontier_integer":
                            reg += 1
                            exp_step_reg[i] += 1
                            exp_ft.append({"step_index": i, "from_label": labels[i], "to_label": labels[i + 1], "before": v0, "after": None, "transition": "feasible -> infeasible"})
                for i in range(n - 1):
                    if not _py_eq_nb(m["step_deltas"][i], exp_d[i]):
                        c_errs.append(f"{lbl}: metric_series[{m_idx}].step_deltas[{i}] mismatch")
                if (m["improving_steps"], m["regressing_steps"], m["unchanged_steps"], m["null_transition_steps"]) != (imp, reg, unch, nt):
                    c_errs.append(f"{lbl}: metric_series[{m_idx}] step counts mismatch")
                if len(m["feasibility_transitions"]) != len(exp_ft) or any(
                    ft["step_index"] != ef["step_index"]
                    or ft["from_label"] != ef["from_label"]
                    or ft["to_label"] != ef["to_label"]
                    or ft["transition"] != ef["transition"]
                    or not _py_eq_nb(ft["before"], ef["before"])
                    or not _py_eq_nb(ft["after"], ef["after"])
                    for ft, ef in zip(m["feasibility_transitions"], exp_ft)
                ):
                    c_errs.append(f"{lbl}: metric_series[{m_idx}].feasibility_transitions mismatch")
                span_start: int | None = None
                for k in range(n + 1):
                    is_def = k < n and m["present"][k] and m["values"][k] is not None
                    if is_def and span_start is None:
                        span_start = k
                    elif not is_def and span_start is not None:
                        span_end = k - 1
                        if span_end > span_start:
                            sub_d = m["step_deltas"][span_start:span_end]
                            if any(x is None for x in sub_d) or sum(sub_d) != m["values"][span_end] - m["values"][span_start]:
                                c_errs.append(f"{lbl}: metric_series[{m_idx}] subspan telescoping mismatch")
                            exp_subspans += 1
                        span_start = None
                all_def = all(m["present"][k] and m["values"][k] is not None for k in range(n))
                exp_net = (m["values"][n - 1] - m["values"][0]) if (m["present"][0] and m["present"][n - 1] and m["values"][0] is not None and m["values"][n - 1] is not None) else None
                if not _py_eq_nb(m["net_delta"], exp_net):
                    c_errs.append(f"{lbl}: metric_series[{m_idx}].net_delta mismatch")
                if all_def:
                    tot = sum(d for d in exp_d if d is not None)
                    if m["step_delta_sum"] is None or m["step_delta_sum"] != tot or m["step_delta_sum"] != exp_net or m["telescoping_exact"] is not True:
                        c_errs.append(f"{lbl}: metric_series[{m_idx}] full telescoping mismatch")
                    exp_checked_metrics += 1
                elif m["step_delta_sum"] is not None or m["telescoping_exact"] is not None:
                    c_errs.append(f"{lbl}: metric_series[{m_idx}] partial telescoping must be null")
                if m["present"][0] and m["present"][n - 1]:
                    v0, vn = m["values"][0], m["values"][n - 1]
                    if (v0 is not None and vn is not None and vn > v0) or (m["kind"] == "frontier_integer" and v0 is not None and vn is None):
                        exp_net_reg += 1
                    elif (v0 is not None and vn is not None and vn < v0) or (m["kind"] == "frontier_integer" and v0 is None and vn is not None):
                        exp_net_imp += 1
                all_comp = all(m["present"]) if m["kind"] == "frontier_integer" else all_def
                if imp > 0 and reg > 0:
                    exp_traj = "non_monotonic"
                elif not all_comp:
                    exp_traj = "partial_presence"
                elif imp == 0 and reg == 0:
                    exp_traj = "constant"
                elif imp == n - 1:
                    exp_traj = "strictly_improving"
                elif imp > 0:
                    exp_traj = "monotonically_non_worsening"
                elif reg == n - 1:
                    exp_traj = "strictly_regressing"
                else:
                    exp_traj = "monotonically_non_improving"
                if m["trajectory"] != exp_traj:
                    c_errs.append(f"{lbl}: metric_series[{m_idx}].trajectory mismatch")
                sum_ms_reg += reg
                sum_ms_imp += imp
                if exp_traj == "non_monotonic":
                    exp_non_mono.append(m)

        ta = ser.get("telescoping_audit")
        ta_ok = (
            isinstance(ta, dict)
            and set(ta.keys()) == _SERIES_TA_KEYS
            and type(ta["all_exact"]) is bool
            and _py_is_nonneg(ta["checked_metric_count"])
            and _py_is_nonneg(ta["checked_subspan_count"])
            and _py_is_nonneg(ta["mismatch_count"])
        )
        if not ta_ok:
            s_errs.append(f"{lbl}: telescoping_audit invalid")
        elif ms_ok and buns_ok:
            if (
                ta["all_exact"] is not True
                or ta["mismatch_count"] != 0
                or ta["checked_metric_count"] != exp_checked_metrics
                or ta["checked_subspan_count"] != exp_subspans
            ):
                c_errs.append(f"{lbl}: telescoping_audit mismatch")

        nm = ser.get("non_monotonic_metrics")
        nm_ok = isinstance(nm, list)
        if not nm_ok:
            s_errs.append(f"{lbl}: non_monotonic_metrics must be list")
        elif buns_ok:
            for i, e in enumerate(nm):
                if (
                    not isinstance(e, dict)
                    or set(e.keys()) != _SERIES_NM_KEYS
                    or not isinstance(e["schema"], str)
                    or e["schema"] not in _SERIES_LEDGER_SCHEMAS
                    or not isinstance(e["scope"], str)
                    or not e["scope"]
                    or not isinstance(e["metric"], str)
                    or not e["metric"]
                    or e["direction"] != "lower_is_better"
                    or e["kind"] not in ("integer", "frontier_integer")
                    or type(e["round_trip_zero_net"]) is not bool
                    or not _py_is_range(e["improving_steps"], 0, n - 1)
                    or not _py_is_range(e["regressing_steps"], 0, n - 1)
                    or not _py_is_range(e["null_transition_steps"], 0, n - 1)
                    or not isinstance(e["present"], list)
                    or len(e["present"]) != n
                    or not all(type(x) is bool for x in e["present"])
                    or not isinstance(e["values"], list)
                    or len(e["values"]) != n
                    or not all(v is None or _py_is_int(v) for v in e["values"])
                    or not isinstance(e["step_deltas"], list)
                    or len(e["step_deltas"]) != n - 1
                    or not all(d is None or _py_is_int(d) for d in e["step_deltas"])
                    or (e["net_delta"] is not None and not _py_is_int(e["net_delta"]))
                ):
                    s_errs.append(f"{lbl}: non_monotonic_metrics[{i}] invalid")
                    nm_ok = False
            if nm_ok and ms_ok:
                if len(nm) != len(exp_non_mono):
                    c_errs.append(f"{lbl}: non_monotonic_metrics length mismatch")
                else:
                    for i, (e, m) in enumerate(zip(nm, exp_non_mono)):
                        exp_rt = bool(m["present"][0] and m["present"][n - 1] and _py_eq_nb(m["values"][0], m["values"][n - 1]))
                        if (
                            e["schema"] != m["schema"]
                            or e["scope"] != m["scope"]
                            or e["metric"] != m["metric"]
                            or e["direction"] != m["direction"]
                            or e["kind"] != m["kind"]
                            or e["improving_steps"] != m["improving_steps"]
                            or e["regressing_steps"] != m["regressing_steps"]
                            or e["null_transition_steps"] != m["null_transition_steps"]
                            or e["round_trip_zero_net"] is not exp_rt
                            or e["present"] != m["present"]
                            or any(not _py_eq_nb(a_v, b_v) for a_v, b_v in zip(e["values"], m["values"]))
                            or any(not _py_eq_nb(a_d, b_d) for a_d, b_d in zip(e["step_deltas"], m["step_deltas"]))
                            or not _py_eq_nb(e["net_delta"], m["net_delta"])
                        ):
                            c_errs.append(f"{lbl}: non_monotonic_metrics[{i}] mismatch")

        ledger_step_reg = ledger_step_imp = ledger_net_reg = ledger_net_imp = 0
        step_sla_reg: list[set[str]] = [set() for _ in range(n - 1)] if buns_ok else []
        step_sla_imp: list[set[str]] = [set() for _ in range(n - 1)] if buns_ok else []
        net_sla_reg: set[str] = set()
        net_sla_imp: set[str] = set()
        all_sla_reg: set[str] = set()
        all_sla_imp: set[str] = set()
        sla_scopes: set[str] = set()
        if steps_ok and net_ok and buns_ok:
            assert isinstance(steps, list) and isinstance(net, dict)
            for i in range(n - 1):
                ns_r = ns_i = 0
                for arr, is_r in ((steps[i]["regressions"], True), (steps[i]["improvements"], False)):
                    for le in arr:
                        if le["schema"] == SCHEMA_STAFFING_ENVELOPE and le["metric"] == "sla_satisfied":
                            if type(le["before"]) is not bool or type(le["after"]) is not bool:
                                c_errs.append(f"{lbl}: steps[{i}] sla_satisfied before/after must be bool")
                            sla_scopes.add(le["scope"])
                            if is_r:
                                ledger_step_reg += 1
                                step_sla_reg[i].add(le["scope"])
                                all_sla_reg.add(le["scope"])
                            else:
                                ledger_step_imp += 1
                                step_sla_imp[i].add(le["scope"])
                                all_sla_imp.add(le["scope"])
                        elif ms_ok:
                            if is_r:
                                ns_r += 1
                            else:
                                ns_i += 1
                            m = ms_map.get((le["schema"], le["scope"], le["metric"]))
                            if (
                                m is None
                                or not m["present"][i]
                                or not m["present"][i + 1]
                                or not _py_eq_nb(m["values"][i], le["before"])
                                or not _py_eq_nb(m["values"][i + 1], le["after"])
                                or not _py_eq_nb(m["step_deltas"][i], le["delta"])
                            ):
                                c_errs.append(f"{lbl}: steps[{i}] ledger vs metric_series mismatch")
                if ms_ok and (ns_r != exp_step_reg[i] or ns_i != exp_step_imp[i]):
                    c_errs.append(f"{lbl}: steps[{i}] ledger count vs metric_series mismatch")
            n_ns_r = n_ns_i = 0
            for arr, is_r in ((net["regressions"], True), (net["improvements"], False)):
                for le in arr:
                    if le["schema"] == SCHEMA_STAFFING_ENVELOPE and le["metric"] == "sla_satisfied":
                        if type(le["before"]) is not bool or type(le["after"]) is not bool:
                            c_errs.append(f"{lbl}: net sla_satisfied before/after must be bool")
                        sla_scopes.add(le["scope"])
                        if is_r:
                            ledger_net_reg += 1
                            net_sla_reg.add(le["scope"])
                        else:
                            ledger_net_imp += 1
                            net_sla_imp.add(le["scope"])
                    elif ms_ok:
                        if is_r:
                            n_ns_r += 1
                        else:
                            n_ns_i += 1
                        m = ms_map.get((le["schema"], le["scope"], le["metric"]))
                        if (
                            m is None
                            or not m["present"][0]
                            or not m["present"][n - 1]
                            or not _py_eq_nb(m["values"][0], le["before"])
                            or not _py_eq_nb(m["values"][n - 1], le["after"])
                            or not _py_eq_nb(m["net_delta"], le["delta"])
                        ):
                            c_errs.append(f"{lbl}: net ledger vs metric_series mismatch")
            if ms_ok and (n_ns_r != exp_net_reg or n_ns_i != exp_net_imp):
                c_errs.append(f"{lbl}: net ledger count vs metric_series mismatch")

        bcs = ser.get("boolean_cell_summary")
        bcs_ok = (
            isinstance(bcs, dict)
            and set(bcs.keys()) == _SERIES_BCS_KEYS
            and all(_py_is_nonneg(bcs[k]) for k in _SERIES_BCS_COUNT_KEYS)
            and isinstance(bcs["non_monotonic_boolean_metrics"], list)
        )
        if not bcs_ok:
            s_errs.append(f"{lbl}: boolean_cell_summary invalid")
        elif buns_ok:
            nmb = bcs["non_monotonic_boolean_metrics"]
            prev_sc: str | None = None
            nmb_ok = True
            nmb_scopes: set[str] = set()
            for i, e in enumerate(nmb):
                if (
                    not isinstance(e, dict)
                    or set(e.keys()) != _SERIES_NMB_KEYS
                    or e["schema"] != SCHEMA_STAFFING_ENVELOPE
                    or e["direction"] != "true_is_better"
                    or e["kind"] != "boolean_sla"
                    or e["metric"] != "sla_satisfied"
                    or not isinstance(e["scope"], str)
                    or not e["scope"]
                    or type(e["round_trip_zero_net"]) is not bool
                    or not _py_is_range(e["improving_steps"], 0, n - 1)
                    or not _py_is_range(e["regressing_steps"], 0, n - 1)
                    or not _py_is_range(e["unchanged_steps"], 0, n - 1)
                    or not _py_is_range(e["null_transition_steps"], 0, n - 1)
                    or not isinstance(e["present"], list)
                    or len(e["present"]) != n
                    or not all(type(x) is bool for x in e["present"])
                    or not isinstance(e["values"], list)
                    or len(e["values"]) != n
                    or not all(v is None or type(v) is bool for v in e["values"])
                ):
                    s_errs.append(f"{lbl}: non_monotonic_boolean_metrics[{i}] invalid")
                    nmb_ok = False
                    continue
                if prev_sc is not None and not (prev_sc < e["scope"]):
                    c_errs.append(f"{lbl}: non_monotonic_boolean_metrics not strictly sorted")
                prev_sc = e["scope"]
                nmb_scopes.add(e["scope"])
                for k in range(n):
                    if not e["present"][k] and e["values"][k] is not None:
                        c_errs.append(f"{lbl}: nmb[{i}] present=false non-null")
                    if e["present"][k] and b_sc_sets is not None and SCHEMA_STAFFING_ENVELOPE not in b_sc_sets[k]:
                        c_errs.append(f"{lbl}: nmb[{i}] present=true without staffing-envelope in bundle {k}")
                imp = reg = unch = nt = 0
                for j in range(n - 1):
                    p0, p1 = e["present"][j], e["present"][j + 1]
                    v0, v1 = e["values"][j], e["values"][j + 1]
                    is_reg_j = bool(p0 and p1 and v0 is True and v1 is False)
                    is_imp_j = bool(p0 and p1 and v0 is False and v1 is True)
                    if not p0 or not p1:
                        if p0 != p1:
                            nt += 1
                        else:
                            unch += 1
                    elif is_reg_j:
                        reg += 1
                    elif is_imp_j:
                        imp += 1
                    elif v0 == v1:
                        unch += 1
                    else:
                        nt += 1
                    if steps_ok and net_ok and (
                        is_reg_j != (e["scope"] in step_sla_reg[j])
                        or is_imp_j != (e["scope"] in step_sla_imp[j])
                    ):
                        c_errs.append(f"{lbl}: nmb[{i}] step {j} ledger mismatch")
                if steps_ok and net_ok:
                    net_reg_e = bool(e["present"][0] and e["present"][n - 1] and e["values"][0] is True and e["values"][n - 1] is False)
                    net_imp_e = bool(e["present"][0] and e["present"][n - 1] and e["values"][0] is False and e["values"][n - 1] is True)
                    if net_reg_e != (e["scope"] in net_sla_reg) or net_imp_e != (e["scope"] in net_sla_imp):
                        c_errs.append(f"{lbl}: nmb[{i}] net endpoint ledger mismatch")
                exp_rt = bool(e["present"][0] and e["present"][n - 1] and e["values"][0] is e["values"][n - 1])
                if (e["improving_steps"], e["regressing_steps"], e["unchanged_steps"], e["null_transition_steps"]) != (imp, reg, unch, nt) or imp <= 0 or reg <= 0 or e["round_trip_zero_net"] is not exp_rt:
                    c_errs.append(f"{lbl}: nmb[{i}] counts/round_trip mismatch")
            if nmb_ok and (bcs["non_monotonic_boolean_metric_count"] != len(nmb) or bcs["tracked_cell_count"] < len(nmb)):
                c_errs.append(f"{lbl}: boolean_cell_summary non_monotonic count mismatch")
            if steps_ok and net_ok:
                if (
                    bcs["step_regression_count"] != ledger_step_reg
                    or bcs["step_improvement_count"] != ledger_step_imp
                    or bcs["net_regression_count"] != ledger_net_reg
                    or bcs["net_improvement_count"] != ledger_net_imp
                    or bcs["tracked_cell_count"] < len(sla_scopes)
                ):
                    c_errs.append(f"{lbl}: boolean_cell_summary ledger reconciliation mismatch")
                if nmb_ok and nmb_scopes != (all_sla_reg & all_sla_imp):
                    c_errs.append(f"{lbl}: non_monotonic_boolean_metrics scope set mismatch")
            if b_sc_sets is not None and all(SCHEMA_STAFFING_ENVELOPE not in s for s in b_sc_sets) and bcs["tracked_cell_count"] != 0:
                c_errs.append(f"{lbl}: boolean_cell_summary tracked_cell_count must be 0 without staffing-envelope")

        cd = ser.get("campaign_drift")

        def _chk_idx_arr(arr: Any) -> bool:
            return isinstance(arr, list) and all(_py_is_range(x, 0, max(0, n - 2)) for x in arr) and all(arr[i] < arr[i + 1] for i in range(len(arr) - 1))

        cd_ok = (
            isinstance(cd, dict)
            and set(cd.keys()) == _SERIES_CD_KEYS
            and type(cd["all_bundles_identical"]) is bool
            and (
                not buns_ok
                or (
                    _chk_idx_arr(cd["generator_drift_steps"])
                    and _chk_idx_arr(cd["lineage_change_steps"])
                    and _chk_idx_arr(cd["schema_churn_steps"])
                )
            )
        )
        if not cd_ok:
            s_errs.append(f"{lbl}: campaign_drift invalid")

        if steps_ok and net_ok and buns_ok:
            assert isinstance(steps, list) and isinstance(net, dict)
            exp_lin = [i for i in range(n - 1) if step_res[i] is not None and step_res[i]["h_any_chg"]]
            exp_ch = [i for i in range(n - 1) if step_res[i] is not None and (step_res[i]["add_c"] > 0 or step_res[i]["rem_c"] > 0)]
            exp_gd = [i for i in range(n - 1) if len(steps[i]["generator_drift"]) > 0]
            tot_step_r = sum(st["summary"]["regression_count"] for st in steps)
            tot_step_i = sum(st["summary"]["improvement_count"] for st in steps)
            steps_with_r = sum(1 for st in steps if st["summary"]["regression_count"] > 0)
            exp_all_id = all(st["identical"] is True for st in steps) and net["identical"] is True
            if cd_ok and (
                cd["all_bundles_identical"] is not exp_all_id
                or cd["lineage_change_steps"] != exp_lin
                or cd["schema_churn_steps"] != exp_ch
                or cd["generator_drift_steps"] != exp_gd
            ):
                c_errs.append(f"{lbl}: campaign_drift mismatch")
            if ms_ok and bcs_ok and isinstance(bcs, dict):
                if sum_ms_reg + bcs["step_regression_count"] != tot_step_r or sum_ms_imp + bcs["step_improvement_count"] != tot_step_i:
                    c_errs.append(f"{lbl}: metric_series + boolean_cell_summary step total mismatch")
            if sum_ok and isinstance(sm, dict):
                if (
                    sm["all_identical"] is not exp_all_id
                    or (ta_ok and isinstance(ta, dict) and sm["telescoping_exact"] is not ta["all_exact"])
                    or (ms_ok and isinstance(ms, list) and sm["tracked_metric_count"] != len(ms))
                    or (nm_ok and isinstance(nm, list) and sm["non_monotonic_metric_count"] != len(nm))
                    or (
                        bcs_ok
                        and isinstance(bcs, dict)
                        and (
                            sm["boolean_step_regression_count"] != bcs["step_regression_count"]
                            or sm["boolean_step_improvement_count"] != bcs["step_improvement_count"]
                            or sm["boolean_net_regression_count"] != bcs["net_regression_count"]
                            or sm["boolean_net_improvement_count"] != bcs["net_improvement_count"]
                            or sm["non_monotonic_boolean_metric_count"] != bcs["non_monotonic_boolean_metric_count"]
                        )
                    )
                    or sm["generator_drift_step_count"] != len(exp_gd)
                    or sm["net_regression_count"] != net["summary"]["regression_count"]
                    or sm["net_improvement_count"] != net["summary"]["improvement_count"]
                    or sm["total_step_regressions"] != tot_step_r
                    or sm["total_step_improvements"] != tot_step_i
                    or sm["steps_with_regressions"] != steps_with_r
                ):
                    c_errs.append(f"{lbl}: summary totals mismatch")

    lin = (
        {"kind": "series", "slots": slots, "transitions": transitions}
        if (slots is not None and transitions is not None)
        else None
    )
    return {
        "schema_errs": s_errs,
        "cons_errs": c_errs,
        "lineage": lin,
        "summary": {"series_matched_bundles": None, "series_matched_transition": None},
    }


def verify_v8_bundle_bytes(
    items: Sequence[tuple[str, bytes] | dict[str, Any]],
    *,
    handoff_files: Sequence[dict[str, Any]] | None = None,
    handoffs_sha256: str | None = None,
    handoffs_bytes: int | None = None,
    baseline_sha256: str | None = None,
    baseline_bytes: int | None = None,
    candidate_sha256: str | None = None,
    candidate_bytes: int | None = None,
    expected_handoffs_sha256: str | None = None,
    handoffs_failed: bool = False,
    baseline_failed: bool = False,
    candidate_failed: bool = False,
) -> dict[str, Any]:
    """Pure-stdlib Python v8 reference oracle matching browser ``verifyReportBundle()``.

    Fully validates ``synthetic-aerial-artifact-bundle-export/1``,
    ``synthetic-aerial-artifact-bundle-diff/1``,
    ``synthetic-aerial-artifact-bundle-series/1``, and cross-file co-drop
    lineage/manifest/slot/transition rules without circularly importing
    ``artifact_bundle_verify.py``. Analytical schemas (the 7 v6 report schemas)
    are validated shallowly here for co-drop lineage parity; full 7-schema
    analytical parity is tested directly against unmodified
    ``artifact_bundle_verify.verify_bundle(..., replay=False)`` in ``test_explorer.py``.
    """
    checks: dict[str, str] = {
        "strict_json": "not_evaluated",
        "schema_and_fail_closed": "not_evaluated",
        "hygiene_and_privacy": "not_evaluated",
        "internal_conservation": "not_evaluated",
        "lineage_consistency": "not_evaluated",
    }
    empty_lin: dict[str, Any] = {
        "primary_handoffs_sha256": None,
        "primary_handoffs_bytes": None,
        "baseline_sha256": None,
        "candidate_sha256": None,
        "expect_handoffs_sha256": None,
        "single_source_artifact_count": 0,
        "compare_artifact_count": 0,
        "comparison_links": [],
    }
    if not items:
        return {"valid": False, "unsafe_io": False, "usage_error": True, "checks": checks, "artifacts": [], "lineage": empty_lin, "errors": ["at least one artifact is required"], "errors_truncated": False}
    if len(items) > MAX_ARTIFACTS:
        return {"valid": False, "unsafe_io": False, "usage_error": True, "checks": checks, "artifacts": [], "lineage": empty_lin, "errors": [f"artifact count ({len(items)}) exceeds MAX_ARTIFACTS ({MAX_ARTIFACTS})"], "errors_truncated": False}
    if expected_handoffs_sha256 is not None and not _py_is_sha(expected_handoffs_sha256):
        return {"valid": False, "unsafe_io": False, "usage_error": True, "checks": checks, "artifacts": [], "lineage": empty_lin, "errors": ["expected_handoffs_sha256 invalid"], "errors_truncated": False}

    opt_h_sha = handoffs_sha256 if _py_is_sha(handoffs_sha256) else None
    opt_h_bytes = handoffs_bytes if _py_is_nonneg(handoffs_bytes) else None
    opt_b_sha = baseline_sha256 if _py_is_sha(baseline_sha256) else None
    opt_b_bytes = baseline_bytes if _py_is_nonneg(baseline_bytes) else None
    opt_c_sha = candidate_sha256 if _py_is_sha(candidate_sha256) else None
    opt_c_bytes = candidate_bytes if _py_is_nonneg(candidate_bytes) else None
    opt_h_files: list[dict[str, Any]] = []
    if handoff_files:
        for hf in handoff_files:
            if isinstance(hf, dict) and _py_is_sha(hf.get("sha256")) and _py_is_nonneg(hf.get("bytes")):
                opt_h_files.append(
                    {
                        "name": _py_safe_display_name(hf["name"]) if isinstance(hf.get("name"), str) else None,
                        "bytes": hf["bytes"],
                        "sha256": hf["sha256"],
                    }
                )

    eval_json = False
    saw_unsafe_file = False
    saw_json_err = False
    saw_unsafe_json = False
    schema_f = hyg_f = hyg_cnt = cons_f = lin_f = 0
    errs: list[str] = []
    recs: list[dict[str, Any]] = []
    parsed_arts: list[dict[str, Any]] = []
    singles: list[dict[str, Any]] = []
    compares: list[dict[str, Any]] = []
    exports_list: list[dict[str, Any]] = []
    diffs_list: list[dict[str, Any]] = []
    series_list: list[dict[str, Any]] = []
    analytical_recs: list[dict[str, Any]] = []

    for idx, raw_item in enumerate(items):
        if isinstance(raw_item, dict):
            raw_name = raw_item.get("name", f"artifact-{idx}.json")
            raw_bytes = raw_item.get("bytes")
        else:
            raw_name, raw_bytes = raw_item
        disp = _py_safe_display_name(raw_name)
        lbl = f"artifact[{idx}] ({disp})"
        rec: dict[str, Any] = {"index": idx, "name": disp, "bytes": None, "sha256": None, "schema": None, "valid": False, "summary": None, "parsed": None}
        recs.append(rec)
        if not isinstance(raw_bytes, (bytes, bytearray)):
            saw_unsafe_file = True
            errs.append(f"{lbl}: invalid binary payload")
            continue
        payload = bytes(raw_bytes)
        if len(payload) > MAX_ARTIFACT_BYTES:
            saw_unsafe_file = True
            errs.append(f"{lbl}: exceeds {MAX_ARTIFACT_BYTES}-byte limit")
            continue
        rec["bytes"] = len(payload)
        rec["sha256"] = hashlib.sha256(payload).hexdigest()
        eval_json = True
        try:
            p_obj = strict_inputs.parse_strict_json(payload, disp, max_bytes=MAX_ARTIFACT_BYTES)
        except strict_inputs.StrictInputError as exc:
            saw_json_err = True
            if exc.kind in _UNSAFE_JSON_KINDS:
                saw_unsafe_json = True
            errs.append(f"{lbl}: {cli_hygiene.redact_host_paths(exc.reason)}")
            continue

        hyg_ok = True
        priv = cli_hygiene.find_forbidden_privacy_keys(p_obj, max_hits=20)
        if priv:
            hyg_ok = False
            hyg_f += len(priv)
            for ptr in priv:
                errs.append(f"{lbl}: forbidden privacy/coordinate key at {ptr!r}")
        canon_txt = cli_hygiene.canonical_json_bytes(p_obj).decode("utf-8")
        raw_txt = payload.decode("utf-8")
        leak = cli_hygiene.find_host_path_leak(canon_txt) or cli_hygiene.find_host_path_leak(raw_txt)
        if leak is not None:
            hyg_ok = False
            hyg_f += 1
            errs.append(f"{lbl}: {leak} leaked into artifact")
        hyg_cnt += 1

        if not isinstance(p_obj, dict):
            schema_f += 1
            errs.append(f"{lbl}: top-level JSON must be object")
            continue
        sc = p_obj.get("schema")
        if not isinstance(sc, str) or sc not in _SUPPORTED_SET:
            schema_f += 1
            errs.append(f"{lbl}: unsupported or missing schema")
            continue
        rec["schema"] = sc
        rec["parsed"] = p_obj

        if sc == SCHEMA_BUNDLE_EXPORT:
            v_res = _py_val_bundle_export(p_obj, lbl)
        elif sc == SCHEMA_BUNDLE_DIFF:
            v_res = _py_val_bundle_diff(p_obj, lbl)
        elif sc == SCHEMA_BUNDLE_SERIES:
            v_res = _py_val_bundle_series(p_obj, lbl)
        else:
            v_res = _py_val_analytical_light(sc, p_obj, lbl)

        rec["summary"] = v_res["summary"]
        if v_res["schema_errs"]:
            schema_f += len(v_res["schema_errs"])
            errs.extend(v_res["schema_errs"])
        if v_res["cons_errs"]:
            cons_f += len(v_res["cons_errs"])
            errs.extend(v_res["cons_errs"])
        if sc in _ANALYTICAL_SET:
            analytical_recs.append(rec)
        v_lin = v_res["lineage"]
        if v_lin is None:
            lin_f += 1
            errs.append(f"{lbl}: missing valid source SHA-256 lineage")
        elif v_lin["kind"] == "single":
            singles.append({"idx": idx, "lbl": lbl, "sha": v_lin["sha256"], "bytes": v_lin["bytes"]})
        elif v_lin["kind"] == "compare":
            compares.append({"idx": idx, "lbl": lbl, "b_sha": v_lin["baseline_sha"], "b_bytes": v_lin["baseline_bytes"], "c_sha": v_lin["candidate_sha"], "c_bytes": v_lin["candidate_bytes"]})
        elif v_lin["kind"] == "export":
            exports_list.append({"idx": idx, "lbl": lbl, "rec": rec, "sha": v_lin["sha256"], "bytes": v_lin["bytes"], "b_sha": v_lin["baseline_sha"], "b_bytes": v_lin["baseline_bytes"]})
        elif v_lin["kind"] == "diff":
            diffs_list.append({"idx": idx, "lbl": lbl, "rec": rec, "hld": v_lin["hld"], "inv": v_lin["inv"]})
        else:
            series_list.append({"idx": idx, "lbl": lbl, "rec": rec, "slots": v_lin["slots"], "transitions": v_lin["transitions"]})
        parsed_arts.append({"idx": idx, "rec": rec, "base_ok": hyg_ok and not v_res["schema_errs"] and not v_res["cons_errs"] and v_lin is not None})

    p_sha: str | None = expected_handoffs_sha256
    p_bytes: int | None = None
    bad_lin: set[int] = set()
    if opt_h_sha is not None:
        if p_sha is not None and opt_h_sha != p_sha:
            lin_f += 1
            errs.append("lineage: handoffs SHA-256 != expected SHA-256")
        else:
            p_sha = opt_h_sha
        if opt_h_bytes is not None:
            p_bytes = opt_h_bytes
    if handoffs_failed:
        lin_f += 1
    if baseline_failed:
        lin_f += 1
    if candidate_failed:
        lin_f += 1

    for s in singles:
        if p_sha is None:
            p_sha = s["sha"]
        elif s["sha"] != p_sha:
            lin_f += 1
            bad_lin.add(s["idx"])
            errs.append(f"{s['lbl']}: source SHA-256 mismatches primary")
        if s["bytes"] is not None:
            if p_bytes is None:
                p_bytes = s["bytes"]
            elif s["bytes"] != p_bytes:
                lin_f += 1
                bad_lin.add(s["idx"])
                errs.append(f"{s['lbl']}: source bytes mismatches primary")

    def _is_good_mf(mf: Any) -> bool:
        return (
            isinstance(mf, dict)
            and isinstance(mf.get("name"), str)
            and isinstance(mf.get("sha256"), str)
            and isinstance(mf.get("schema"), str)
            and type(mf.get("bytes")) is int
            and mf["bytes"] >= 0
        )

    if len(exports_list) > 1:
        lin_f += 1
        for ex in exports_list:
            bad_lin.add(ex["idx"])
        errs.append(f"lineage: duplicate bundle-export/1 receipts ({len(exports_list)})")
    else:
        for ex in exports_list:
            if p_sha is None:
                p_sha = ex["sha"]
            elif ex["sha"] != p_sha:
                lin_f += 1
                bad_lin.add(ex["idx"])
                errs.append(f"{ex['lbl']}: export inputs.handoffs SHA-256 mismatches primary")
            if p_bytes is None:
                p_bytes = ex["bytes"]
            elif ex["bytes"] != p_bytes:
                lin_f += 1
                bad_lin.add(ex["idx"])
                errs.append(f"{ex['lbl']}: export inputs.handoffs bytes mismatches primary")
            if ex["b_sha"] is not None and opt_b_sha is not None:
                if ex["b_sha"] != opt_b_sha or (opt_b_bytes is not None and ex["b_bytes"] != opt_b_bytes):
                    lin_f += 1
                    bad_lin.add(ex["idx"])
                    errs.append(f"{ex['lbl']}: export inputs.baseline mismatches loaded baseline")
            ep = ex["rec"]["parsed"]
            bun = ep.get("bundle") if isinstance(ep, dict) else None
            m_files = bun["files"] if isinstance(bun, dict) and isinstance(bun.get("files"), list) else []
            matches: dict[str, str] = {mf["name"]: "not_codropped" for mf in m_files if isinstance(mf, dict) and isinstance(mf.get("name"), str)}
            if analytical_recs and m_files:
                by_name: dict[str, dict[str, Any]] = {}
                for ar in analytical_recs:
                    if ar["name"] in by_name:
                        lin_f += 1
                        bad_lin.add(ex["idx"])
                        bad_lin.add(ar["index"])
                        errs.append(f"{ex['lbl']}: duplicate co-dropped report filename {ar['name']!r}")
                    else:
                        by_name[ar["name"]] = ar
                man_rep_names: set[str] = set()
                for mf in m_files:
                    if not isinstance(mf, dict):
                        lin_f += 1
                        bad_lin.add(ex["idx"])
                        for ar in analytical_recs:
                            bad_lin.add(ar["index"])
                        errs.append(f"{ex['lbl']}: malformed manifest entry")
                        continue
                    if mf.get("role") != "report":
                        continue
                    if not _is_good_mf(mf):
                        lin_f += 1
                        bad_lin.add(ex["idx"])
                        for ar in analytical_recs:
                            bad_lin.add(ar["index"])
                        errs.append(f"{ex['lbl']}: malformed manifest report entry")
                        continue
                    man_rep_names.add(mf["name"])
                    ar = by_name.get(mf["name"])
                    if ar is None:
                        lin_f += 1
                        bad_lin.add(ex["idx"])
                        matches[mf["name"]] = "mismatch"
                        errs.append(f"{ex['lbl']}: manifested report {mf['name']!r} missing from co-drop")
                    elif ar["bytes"] != mf["bytes"] or ar["sha256"] != mf["sha256"] or ar["schema"] != mf["schema"]:
                        lin_f += 1
                        bad_lin.add(ex["idx"])
                        bad_lin.add(ar["index"])
                        matches[mf["name"]] = "mismatch"
                        errs.append(f"{ex['lbl']}: co-dropped report {mf['name']!r} mismatches manifest")
                    else:
                        matches[mf["name"]] = "exact"
                for ar in analytical_recs:
                    if ar["name"] not in man_rep_names:
                        lin_f += 1
                        bad_lin.add(ex["idx"])
                        bad_lin.add(ar["index"])
                        errs.append(f"{ex['lbl']}: unmanifested co-dropped report {ar['name']!r}")
            if opt_h_files and isinstance(bun, dict) and type(bun.get("include_handoffs")) is bool:
                if bun["include_handoffs"]:
                    h_by_name: dict[str, dict[str, Any]] = {}
                    for hf in opt_h_files:
                        if not hf["name"] or hf["name"] in h_by_name:
                            lin_f += 1
                            bad_lin.add(ex["idx"])
                            errs.append(f"{ex['lbl']}: duplicate/unnamed co-dropped handoff file")
                        else:
                            h_by_name[hf["name"]] = hf
                    man_h_names: set[str] = set()
                    for mf in m_files:
                        if not isinstance(mf, dict):
                            lin_f += 1
                            bad_lin.add(ex["idx"])
                            errs.append(f"{ex['lbl']}: malformed manifest entry")
                            continue
                        if mf.get("role") == "report":
                            continue
                        if not _is_good_mf(mf):
                            lin_f += 1
                            bad_lin.add(ex["idx"])
                            errs.append(f"{ex['lbl']}: malformed manifest handoff entry")
                            continue
                        man_h_names.add(mf["name"])
                        hf = h_by_name.get(mf["name"])
                        if hf is None or hf["bytes"] != mf["bytes"] or hf["sha256"] != mf["sha256"]:
                            lin_f += 1
                            bad_lin.add(ex["idx"])
                            matches[mf["name"]] = "mismatch"
                            errs.append(f"{ex['lbl']}: manifested handoff copy {mf['name']!r} missing or mismatched")
                        else:
                            matches[mf["name"]] = "exact"
                    for hf in opt_h_files:
                        if not hf["name"] or hf["name"] not in man_h_names:
                            lin_f += 1
                            bad_lin.add(ex["idx"])
                            errs.append(f"{ex['lbl']}: unmanifested co-dropped handoff {hf['name']!r}")
                else:
                    seen_lo: set[str] = set()
                    seen_p = False
                    seen_b = False
                    distinct_b = ex["b_sha"] is not None and (ex["b_sha"] != ex["sha"] or ex["b_bytes"] != ex["bytes"])
                    for hf in opt_h_files:
                        if hf["name"]:
                            lo = hf["name"].lower()
                            if lo in seen_lo:
                                lin_f += 1
                                bad_lin.add(ex["idx"])
                                errs.append(f"{ex['lbl']}: duplicate source handoff filename")
                                continue
                            seen_lo.add(lo)
                        ok_h = hf["sha256"] == ex["sha"] and hf["bytes"] == ex["bytes"]
                        ok_b = distinct_b and hf["sha256"] == ex["b_sha"] and hf["bytes"] == ex["b_bytes"]
                        if ok_h:
                            if seen_p:
                                lin_f += 1
                                bad_lin.add(ex["idx"])
                                errs.append(f"{ex['lbl']}: duplicate primary handoff binding")
                            else:
                                seen_p = True
                        elif ok_b:
                            if seen_b:
                                lin_f += 1
                                bad_lin.add(ex["idx"])
                                errs.append(f"{ex['lbl']}: duplicate baseline handoff binding")
                            else:
                                seen_b = True
                        else:
                            lin_f += 1
                            bad_lin.add(ex["idx"])
                            errs.append(f"{ex['lbl']}: co-dropped source handoff does not match inputs")
            if isinstance(ex["rec"]["summary"], dict):
                ex["rec"]["summary"]["codrop_matches"] = matches

    links: list[dict[str, Any]] = []
    for c in compares:
        if opt_b_sha is not None and (c["b_sha"] != opt_b_sha or (opt_b_bytes is not None and c["b_bytes"] != opt_b_bytes)):
            lin_f += 1
            bad_lin.add(c["idx"])
            errs.append(f"{c['lbl']}: baseline digest/bytes mismatch")
        if opt_c_sha is not None and (c["c_sha"] != opt_c_sha or (opt_c_bytes is not None and c["c_bytes"] != opt_c_bytes)):
            lin_f += 1
            bad_lin.add(c["idx"])
            errs.append(f"{c['lbl']}: candidate digest/bytes mismatch")
        linked: bool | None = None
        if p_sha is not None:
            bm = c["b_sha"] == p_sha and (p_bytes is None or c["b_bytes"] == p_bytes)
            cm = c["c_sha"] == p_sha and (p_bytes is None or c["c_bytes"] == p_bytes)
            linked = bm or cm
            if not linked:
                lin_f += 1
                bad_lin.add(c["idx"])
                errs.append(f"{c['lbl']}: neither baseline nor candidate links to primary handoffs")
        links.append({"label": c["lbl"], "baseline_sha256": c["b_sha"], "baseline_bytes": c["b_bytes"], "candidate_sha256": c["c_sha"], "candidate_bytes": c["c_bytes"], "linked_to_primary": linked})

    diff_matched_side: str | None = None
    if len(diffs_list) > 1:
        lin_f += 1
        for df in diffs_list:
            bad_lin.add(df["idx"])
        errs.append(f"lineage: duplicate bundle-diff/1 reports ({len(diffs_list)})")
    elif len(diffs_list) == 1:
        diff_h_files = opt_h_files if opt_h_files else ([{"name": None, "bytes": opt_h_bytes, "sha256": opt_h_sha}] if opt_h_sha is not None else [])
        df = diffs_list[0]
        poss = {"before": True, "after": True}
        checked = False
        for ar in analytical_recs:
            checked = True
            ie = df["inv"][ar["schema"]]
            m_b = ie["before_sha256"] == ar["sha256"] and _py_is_nonneg(ie["before_bytes"]) and ie["before_bytes"] == ar["bytes"] and ie["before_name"] == ar["name"]
            m_a = ie["after_sha256"] == ar["sha256"] and _py_is_nonneg(ie["after_bytes"]) and ie["after_bytes"] == ar["bytes"] and ie["after_name"] == ar["name"]
            if not m_b:
                poss["before"] = False
            if not m_a:
                poss["after"] = False
            if not m_b and not m_a:
                bad_lin.add(ar["index"])
                errs.append(f"{df['lbl']}: co-dropped {ar['name']!r} matches neither before nor after side")
        for ex in exports_list:
            checked = True
            ep = ex["rec"]["parsed"]
            by_s: dict[str, dict[str, Any]] = {}
            bad_mf = not (isinstance(ep, dict) and isinstance(ep.get("bundle"), dict) and isinstance(ep["bundle"].get("files"), list))
            if not bad_mf:
                for mf in ep["bundle"]["files"]:
                    if not isinstance(mf, dict):
                        bad_mf = True
                        continue
                    if mf.get("role") != "report":
                        continue
                    if not _is_good_mf(mf) or mf["schema"] in by_s:
                        bad_mf = True
                        continue
                    by_s[mf["schema"]] = mf
            if bad_mf:
                poss["before"] = False
                poss["after"] = False
                bad_lin.add(ex["idx"])
                errs.append(f"{df['lbl']}: malformed co-dropped export manifest")
                continue
            for sd in ("before", "after"):
                ok = True
                for sc in ANALYTICAL_SCHEMAS:
                    ie = df["inv"][sc]
                    mf = by_s.get(sc)
                    if ie[f"{sd}_sha256"] is None:
                        if mf is not None:
                            ok = False
                    elif mf is None or mf["sha256"] != ie[f"{sd}_sha256"] or not _py_is_nonneg(ie[f"{sd}_bytes"]) or mf["bytes"] != ie[f"{sd}_bytes"] or mf["name"] != ie[f"{sd}_name"]:
                        ok = False
                if df["hld"]["primary"][f"{sd}_sha256"] != ex["sha"] or df["hld"]["primary"][f"{sd}_bytes"] != ex["bytes"]:
                    ok = False
                if ex["b_sha"] is not None:
                    if (
                        df["hld"]["baseline"][f"{sd}_sha256"] != ex["b_sha"]
                        or df["hld"]["baseline"][f"{sd}_bytes"] != ex["b_bytes"]
                        or df["hld"]["candidate"][f"{sd}_sha256"] != ex["sha"]
                        or df["hld"]["candidate"][f"{sd}_bytes"] != ex["bytes"]
                    ):
                        ok = False
                elif df["hld"]["baseline"][f"{sd}_sha256"] is not None or df["hld"]["candidate"][f"{sd}_sha256"] is not None:
                    ok = False
                if not ok:
                    poss[sd] = False
        for hf in diff_h_files:
            checked = True
            m_b = m_a = False
            for rk in _DIFF_HROLES:
                he = df["hld"][rk]
                if he["before_sha256"] == hf["sha256"] and (he["before_bytes"] is None or hf["bytes"] is None or he["before_bytes"] == hf["bytes"]):
                    m_b = True
                if he["after_sha256"] == hf["sha256"] and (he["after_bytes"] is None or hf["bytes"] is None or he["after_bytes"] == hf["bytes"]):
                    m_a = True
            if not m_b:
                poss["before"] = False
            if not m_a:
                poss["after"] = False
            if not m_b and not m_a:
                errs.append(f"{df['lbl']}: co-dropped handoffs matches neither before nor after lineage")
        if checked:
            if not poss["before"] and not poss["after"]:
                lin_f += 1
                bad_lin.add(df["idx"])
                for ar in analytical_recs:
                    bad_lin.add(ar["index"])
                for ex in exports_list:
                    bad_lin.add(ex["idx"])
                errs.append(f"{df['lbl']}: co-dropped files fail before/after side intersection")
            else:
                side = "both" if (poss["before"] and poss["after"]) else ("before" if poss["before"] else "after")
                if isinstance(df["rec"]["summary"], dict):
                    df["rec"]["summary"]["diff_matched_side"] = side
                diff_matched_side = side
                if p_sha is None:
                    pk = "after" if side == "after" else "before"
                    p_sha = df["hld"]["primary"][f"{pk}_sha256"]
                    p_bytes = df["hld"]["primary"][f"{pk}_bytes"]
        elif p_sha is None and df["hld"]["primary"]["before_sha256"] is not None and df["hld"]["primary"]["before_sha256"] == df["hld"]["primary"]["after_sha256"]:
            p_sha = df["hld"]["primary"]["before_sha256"]
            p_bytes = df["hld"]["primary"]["before_bytes"]

    series_matched_bundles: list[str] | None = None
    series_matched_transition: str | None = None
    if len(series_list) > 1:
        lin_f += 1
        for sr in series_list:
            bad_lin.add(sr["idx"])
        errs.append(f"lineage: duplicate bundle-series/1 reports ({len(series_list)})")
    elif len(series_list) == 1:
        ser_h_files = opt_h_files if opt_h_files else ([{"name": None, "bytes": opt_h_bytes, "sha256": opt_h_sha}] if opt_h_sha is not None else [])
        sr = series_list[0]
        n_slots = len(sr["slots"])
        poss_s = [True] * n_slots
        slot_checked = False
        for ar in analytical_recs:
            slot_checked = True
            any_m = False
            for k in range(n_slots):
                se = sr["slots"][k]["inv"][ar["schema"]]
                m_k = se["sha256"] == ar["sha256"] and _py_is_nonneg(se["bytes"]) and se["bytes"] == ar["bytes"] and se["name"] == ar["name"]
                if m_k:
                    any_m = True
                else:
                    poss_s[k] = False
            if not any_m:
                bad_lin.add(ar["index"])
                errs.append(f"{sr['lbl']}: co-dropped {ar['name']!r} matches no series slot")
        for ex in exports_list:
            slot_checked = True
            ep = ex["rec"]["parsed"]
            by_s2: dict[str, dict[str, Any]] = {}
            bad_mf2 = not (isinstance(ep, dict) and isinstance(ep.get("bundle"), dict) and isinstance(ep["bundle"].get("files"), list))
            if not bad_mf2:
                for mf in ep["bundle"]["files"]:
                    if not isinstance(mf, dict):
                        bad_mf2 = True
                        continue
                    if mf.get("role") != "report":
                        continue
                    if not _is_good_mf(mf) or mf["schema"] in by_s2:
                        bad_mf2 = True
                        continue
                    by_s2[mf["schema"]] = mf
            if bad_mf2:
                poss_s = [False] * n_slots
                bad_lin.add(ex["idx"])
                errs.append(f"{sr['lbl']}: malformed co-dropped export manifest")
                continue
            for k in range(n_slots):
                sl = sr["slots"][k]
                ok = sl["hld"]["primary"]["sha256"] == ex["sha"] and _py_eq_nb(sl["hld"]["primary"]["bytes"], ex["bytes"])
                if ex["b_sha"] is not None:
                    if (
                        sl["hld"]["baseline"]["sha256"] != ex["b_sha"]
                        or not _py_eq_nb(sl["hld"]["baseline"]["bytes"], ex["b_bytes"])
                        or sl["hld"]["candidate"]["sha256"] != ex["sha"]
                        or not _py_eq_nb(sl["hld"]["candidate"]["bytes"], ex["bytes"])
                    ):
                        ok = False
                elif sl["hld"]["baseline"]["sha256"] is not None or sl["hld"]["candidate"]["sha256"] is not None:
                    ok = False
                for sc in ANALYTICAL_SCHEMAS:
                    se = sl["inv"][sc]
                    mf = by_s2.get(sc)
                    if se["sha256"] is None:
                        if mf is not None:
                            ok = False
                    elif mf is None or mf["sha256"] != se["sha256"] or not _py_is_nonneg(se["bytes"]) or not _py_eq_nb(mf["bytes"], se["bytes"]) or mf["name"] != se["name"]:
                        ok = False
                if not ok:
                    poss_s[k] = False
        for hf in ser_h_files:
            slot_checked = True
            any_m = False
            for k in range(n_slots):
                m_k = False
                for rk in _DIFF_HROLES:
                    he = sr["slots"][k]["hld"][rk]
                    if he["sha256"] == hf["sha256"] and (he["bytes"] is None or hf["bytes"] is None or _py_eq_nb(he["bytes"], hf["bytes"])):
                        m_k = True
                if m_k:
                    any_m = True
                else:
                    poss_s[k] = False
            if not any_m:
                errs.append(f"{sr['lbl']}: co-dropped handoffs matches no series slot lineage")
        if slot_checked:
            m_labels = [sr["slots"][k]["label"] for k in range(n_slots) if poss_s[k]]
            if not m_labels:
                lin_f += 1
                bad_lin.add(sr["idx"])
                for ar in analytical_recs:
                    bad_lin.add(ar["index"])
                for ex in exports_list:
                    bad_lin.add(ex["idx"])
                errs.append(f"{sr['lbl']}: co-dropped files fail series slot intersection")
            else:
                series_matched_bundles = m_labels
                if isinstance(sr["rec"]["summary"], dict):
                    sr["rec"]["summary"]["series_matched_bundles"] = m_labels
                if p_sha is None:
                    fk = poss_s.index(True)
                    p_sha = sr["slots"][fk]["hld"]["primary"]["sha256"]
                    p_bytes = sr["slots"][fk]["hld"]["primary"]["bytes"]
        elif (
            p_sha is None
            and sr["slots"][0]["hld"]["primary"]["sha256"] is not None
            and all(
                sl["hld"]["primary"]["sha256"] == sr["slots"][0]["hld"]["primary"]["sha256"]
                and _py_eq_nb(sl["hld"]["primary"]["bytes"], sr["slots"][0]["hld"]["primary"]["bytes"])
                for sl in sr["slots"]
            )
        ):
            p_sha = sr["slots"][0]["hld"]["primary"]["sha256"]
            p_bytes = sr["slots"][0]["hld"]["primary"]["bytes"]

        if expected_handoffs_sha256 is not None and not any(
            (not slot_checked or poss_s[k]) and sr["slots"][k]["hld"]["primary"]["sha256"] == expected_handoffs_sha256
            for k in range(n_slots)
        ):
            lin_f += 1
            bad_lin.add(sr["idx"])
            errs.append(f"{sr['lbl']}: expected_handoffs_sha256 matches no eligible series slot")

        if len(diffs_list) == 1:
            df = diffs_list[0]
            dp = df["rec"]["parsed"]
            sr_p = sr["rec"]["parsed"]
            m_tag: str | None = None
            if (
                not _py_contains_float(dp)
                and not _py_contains_float(sr_p)
                and isinstance(dp, dict)
                and isinstance(dp.get("diff"), dict)
            ):
                dd = dp["diff"]
                tr_keys = ("schema_inventory", "handoffs_lineage_diff", "generator_drift", "regressions", "improvements")
                for tr in sr["transitions"]:
                    tp = tr["pair"]
                    if (
                        "summary" in dp
                        and "summary" in tp
                        and "identical" in dd
                        and "identical" in tp
                        and dd["identical"] is tp["identical"]
                        and _py_eq(dp["summary"], tp["summary"])
                        and all(k in dd and k in tp and _py_eq(dd[k], tp[k]) for k in tr_keys)
                    ):
                        m_tag = tr["tag"]
                        break
            if m_tag is None:
                lin_f += 1
                bad_lin.add(sr["idx"])
                bad_lin.add(df["idx"])
                errs.append(f"{sr['lbl']}: co-dropped bundle-diff/1 matches no step or net transition")
            else:
                series_matched_transition = m_tag
                if isinstance(sr["rec"]["summary"], dict):
                    sr["rec"]["summary"]["series_matched_transition"] = m_tag
                if isinstance(df["rec"]["summary"], dict):
                    df["rec"]["summary"]["series_matched_transition"] = m_tag

    for pa in parsed_arts:
        pa["rec"]["valid"] = pa["base_ok"] and (pa["idx"] not in bad_lin)

    all_ok = len(parsed_arts) == len(items) and not saw_unsafe_file and not saw_json_err
    has_lin = bool(singles or compares or exports_list or diffs_list or series_list)
    checks["strict_json"] = "fail" if saw_json_err else ("pass" if eval_json else "not_evaluated")
    checks["schema_and_fail_closed"] = "fail" if schema_f > 0 else ("pass" if all_ok else "not_evaluated")
    checks["hygiene_and_privacy"] = "fail" if hyg_f > 0 else ("pass" if (hyg_cnt == len(items) and not saw_json_err) else "not_evaluated")
    checks["internal_conservation"] = "fail" if cons_f > 0 else ("pass" if (all_ok and schema_f == 0) else "not_evaluated")
    checks["lineage_consistency"] = "fail" if lin_f > 0 else ("pass" if (all_ok and has_lin) else "not_evaluated")

    unsafe_io = bool(saw_unsafe_file or saw_unsafe_json)
    bounded, trunc = cli_hygiene.dedupe_and_bound_errors_with_flag([cli_hygiene.redact_host_paths(e) for e in errs])
    valid = not unsafe_io and len(bounded) == 0 and all(v == "pass" for v in checks.values())
    lin_out: dict[str, Any] = {
        "primary_handoffs_sha256": p_sha,
        "primary_handoffs_bytes": p_bytes,
        "baseline_sha256": opt_b_sha,
        "candidate_sha256": opt_c_sha,
        "expect_handoffs_sha256": expected_handoffs_sha256,
        "single_source_artifact_count": len(singles),
        "compare_artifact_count": len(compares),
        "comparison_links": links,
    }
    if any(r["schema"] == SCHEMA_BUNDLE_DIFF for r in recs):
        lin_out["diff_matched_side"] = diff_matched_side
    if any(r["schema"] == SCHEMA_BUNDLE_SERIES for r in recs):
        lin_out["series_matched_bundles"] = series_matched_bundles
        lin_out["series_matched_transition"] = series_matched_transition
    return {
        "valid": valid,
        "unsafe_io": unsafe_io,
        "usage_error": False,
        "checks": checks,
        "artifacts": recs,
        "lineage": lin_out,
        "errors": bounded,
        "errors_truncated": trunc,
    }


verify_v7_bundle_bytes = verify_v8_bundle_bytes

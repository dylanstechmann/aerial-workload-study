#!/usr/bin/env python3
"""Pure-stdlib Python v8 reference oracle for Offline Audit Explorer report bundles.

Pure Python standard library (Python 3.9-3.13 compatible). Uses only stdlib
plus :mod:`cli_hygiene` and :mod:`strict_inputs` (zero circular imports: never
imports :mod:`explorer_report_inspector`, ``artifact_bundle_*``, or
``build_explorer``).

Provides :func:`verify_v8_bundle_bytes` (aliased as
:func:`verify_v7_bundle_bytes` and :func:`verify_v6_bundle_bytes`), matching
``artifact_bundle_verify.verify_bundle(..., replay=False)`` and the browser
verifier in :mod:`explorer_inspector_engine` across all 7 analytical schemas
plus ``synthetic-aerial-artifact-bundle-export/1``,
``synthetic-aerial-artifact-bundle-diff/1``,
``synthetic-aerial-artifact-bundle-series/1``, and
``synthetic-aerial-stress-fuzz/1``.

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
SCHEMA_STRESS_FUZZ = "synthetic-aerial-stress-fuzz/1"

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
    SCHEMA_STRESS_FUZZ,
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
    return cli_hygiene.safe_display_basename(name)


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


MAX_EXACT_BYTES_FORMAT = 10**18


def _is_valid_seq(val: Any) -> bool:
    return isinstance(val, Sequence) and not isinstance(val, (str, bytes, bytearray, memoryview, dict))


def compute_bundle_total_bytes(
    items: Sequence[Any],
    *,
    handoff_files: Sequence[dict[str, Any]] | None = None,
    handoffs_sha256: str | None = None,
    handoffs_bytes: int | None = None,
    baseline_sha256: str | None = None,
    baseline_bytes: int | None = None,
    candidate_sha256: str | None = None,
    candidate_bytes: int | None = None,
) -> int:
    """Compute deduplicated cumulative byte count across items and companion handoffs.

    Accepted shapes:
    - ``items``: a non-string/bytes/dict ``Sequence`` of ``{"bytes": bytes|bytearray, ...}``
      dicts or 2-element ``(name, bytes|bytearray)`` pairs; invalid non-sequence inputs or
      malformed entries are safely ignored without raising ``TypeError``.
    - ``handoff_files``: optional ``Sequence`` of ``{"sha256": hex64, "bytes": int >= 0, ...}``
      dicts; each valid entry's ``(sha256, bytes)`` pair is tracked so scalar
      ``handoffs_*`` / ``baseline_*`` / ``candidate_*`` arguments referencing the same
      companion handoff are not double-counted.

    Per-entry contributions are clamped to ``MAX_EXACT_BYTES_FORMAT + 1`` (preventing
    huge-integer arithmetic or ``int_max_str_digits`` serialization errors) and
    accumulation stops early as soon as ``total_bytes > MAX_BUNDLE_BYTES``.
    """
    cap_sentinel = MAX_EXACT_BYTES_FORMAT + 1
    total_bytes = 0
    if _is_valid_seq(items):
        for raw_item in items:
            if isinstance(raw_item, dict):
                item_raw_bytes = raw_item.get("bytes")
            elif isinstance(raw_item, (tuple, list)) and len(raw_item) == 2:
                item_raw_bytes = raw_item[1]
            else:
                item_raw_bytes = None
            if isinstance(item_raw_bytes, (bytes, bytearray)):
                total_bytes = min(total_bytes + len(item_raw_bytes), cap_sentinel)
                if total_bytes > MAX_BUNDLE_BYTES:
                    break

    counted: set[tuple[str, int]] = set()
    if total_bytes <= MAX_BUNDLE_BYTES and handoff_files is not None and _is_valid_seq(handoff_files):
        for hf in handoff_files:
            if (
                isinstance(hf, dict)
                and _py_is_sha(hf.get("sha256"))
                and _py_is_nonneg(hf.get("bytes"))
            ):
                h_sha = hf["sha256"]
                h_bytes = min(hf["bytes"], cap_sentinel)
                total_bytes = min(total_bytes + h_bytes, cap_sentinel)
                counted.add((h_sha, h_bytes))
                if total_bytes > MAX_BUNDLE_BYTES:
                    break

    if total_bytes <= MAX_BUNDLE_BYTES:
        for raw_sha, raw_bytes in (
            (handoffs_sha256, handoffs_bytes),
            (baseline_sha256, baseline_bytes),
            (candidate_sha256, candidate_bytes),
        ):
            if _py_is_nonneg(raw_bytes):
                s_sha = raw_sha if _py_is_sha(raw_sha) else None
                s_bytes = min(raw_bytes, cap_sentinel)
                if s_sha is None or (s_sha, s_bytes) not in counted:
                    total_bytes = min(total_bytes + s_bytes, cap_sentinel)
                    if s_sha is not None:
                        counted.add((s_sha, s_bytes))
                    if total_bytes > MAX_BUNDLE_BYTES:
                        break
    return total_bytes


_STRESS_FUZZ_TOP_KEYS = frozenset(
    {
        "authorizes",
        "aux_fuzz",
        "bg_gates_status",
        "congestion_sweep",
        "construction_authorized",
        "controls_flight",
        "controls_robot",
        "dag_fuzz",
        "deterministic_results_sha256",
        "environment",
        "generated_utc",
        "generator",
        "generator_version",
        "human_review_still_required",
        "notes",
        "physical_operation_authorized",
        "resolves_human_gate",
        "schema",
        "seed",
        "site_approved",
        "software_auto_clears_unconfirmed_or_overdue",
        "status",
        "synthetic",
        "total_counterexamples",
        "total_elapsed_s",
        "workers",
    }
)
_STRESS_FUZZ_VERSIONS = frozenset({"1", "2", "3"})
_STRESS_FUZZ_LAGS: tuple[int, ...] = (0, 10, 25, 60)
_STRESS_FUZZ_DEPTHS: tuple[int, ...] = (1, 3, 6, 10)
_STRESS_FUZZ_EXPECTED_CELLS = frozenset(
    (lag, depth) for lag in _STRESS_FUZZ_LAGS for depth in _STRESS_FUZZ_DEPTHS
)
_STRESS_FUZZ_MAX_LIST_LEN = 64
_STRESS_FUZZ_MAX_CE_KEYS = 16
_STRESS_FUZZ_MAX_CE_KEY_LEN = 64
_STRESS_FUZZ_MAX_CE_STR_LEN = 2048
_STRESS_FUZZ_DAG_KEYS = frozenset(
    (
        "boundary_0_10080_checked",
        "brute_force_parity_checked",
        "counterexample_count",
        "counterexamples",
        "counterexamples_truncated",
        "cyclic_dags_rejected",
        "deep_chain_checked",
        "elapsed_s",
        "latency_sweeps_checked",
        "scaling_curve",
        "total_cases",
        "valid_dags_checked",
    )
)
_STRESS_FUZZ_SCALING_KEYS = frozenset(
    (
        "analyze_ms",
        "critical_minutes_count",
        "horizon_minute",
        "nodes",
        "peak_queue_size",
    )
)
_STRESS_FUZZ_AUX_V1_KEYS = frozenset(
    (
        "compaction_checked",
        "counterexample_count",
        "counterexamples",
        "counterexamples_truncated",
        "elapsed_s",
        "oracle_hygiene_checked",
        "pack_idempotence_checked",
        "total_cases",
    )
)
_STRESS_FUZZ_AUX_V2_KEYS = _STRESS_FUZZ_AUX_V1_KEYS | frozenset(
    ("report_verify_checked", "staffing_checked", "triage_checked")
)
_STRESS_FUZZ_AUX_V3_KEYS = _STRESS_FUZZ_AUX_V2_KEYS | frozenset(
    ("bundle_pipeline_checked", "cli_hygiene_deep_checked")
)
_STRESS_FUZZ_CONG_V1_KEYS = frozenset(
    ("elapsed_s", "regime_count", "regimes", "total_scenarios")
)
_STRESS_FUZZ_CONG_V23_KEYS = _STRESS_FUZZ_CONG_V1_KEYS | frozenset(
    (
        "counterexample_count",
        "counterexamples",
        "counterexamples_truncated",
        "lag_invariance_verified",
    )
)
_STRESS_FUZZ_REGIME_KEYS = frozenset(
    (
        "cascade_depth",
        "cascade_only_job_pct",
        "evidence_lag_max_min",
        "fixed_job_count",
        "fixed_survey_lag_max_min",
        "irreversible_violation_scenario_pct",
        "peak_queue_max",
        "peak_queue_p50",
        "peak_queue_p95",
        "queue_job_minutes_p50",
        "queue_job_minutes_p95",
        "scenarios",
        "strict_on_time_upstream_receipt_only_job_pct",
    )
)


def _py_is_valid_sf_counterexamples(val: Any) -> bool:
    if not isinstance(val, list) or len(val) > _STRESS_FUZZ_MAX_LIST_LEN:
        return False
    for item in val:
        if not isinstance(item, dict) or not (1 <= len(item) <= _STRESS_FUZZ_MAX_CE_KEYS):
            return False
        for k, v in item.items():
            if not isinstance(k, str) or not k or len(k) > _STRESS_FUZZ_MAX_CE_KEY_LEN:
                return False
            if v is None or type(v) is bool or _py_is_int(v):
                continue
            if _py_is_fin(v):
                continue
            if isinstance(v, str) and len(v) <= _STRESS_FUZZ_MAX_CE_STR_LEN:
                continue
            return False
    return True


def stress_fuzz_deterministic_view(art: dict[str, Any]) -> dict[str, Any]:
    """Return canonical timing- and environment-free view hashed for deterministic_results_sha256."""
    dag = art["dag_fuzz"]
    dag_clean = {k: v for k, v in dag.items() if k != "elapsed_s"}
    dag_clean["scaling_curve"] = [
        {k: v for k, v in row.items() if k != "analyze_ms"}
        for row in dag["scaling_curve"]
    ]
    aux_clean = {k: v for k, v in art["aux_fuzz"].items() if k != "elapsed_s"}
    cong_clean = {k: v for k, v in art["congestion_sweep"].items() if k != "elapsed_s"}
    view: dict[str, Any] = {
        "schema": art["schema"],
        "status": art["status"],
        "seed": art["seed"],
        "total_counterexamples": art["total_counterexamples"],
        "dag_fuzz": dag_clean,
        "aux_fuzz": aux_clean,
        "congestion_sweep": cong_clean,
    }
    if art.get("generator_version") != "1":
        view["generator_version"] = art["generator_version"]
    return view


_py_stress_det_view = stress_fuzz_deterministic_view


def _py_val_stress_fuzz(art: dict[str, Any], lbl: str) -> dict[str, Any]:
    s_errs: list[str] = []
    c_errs: list[str] = []
    _py_chk_fc9(art, lbl, s_errs)
    if set(art.keys()) != _STRESS_FUZZ_TOP_KEYS:
        s_errs.append(f"{lbl}: stress-fuzz/1 top-level keys invalid")
    if art.get("generator") != "stress_fuzz_harness.py":
        s_errs.append(f"{lbl}: generator must be 'stress_fuzz_harness.py'")
    gver = art.get("generator_version")
    if not isinstance(gver, str) or gver not in _STRESS_FUZZ_VERSIONS:
        s_errs.append(f"{lbl}: generator_version must be '1', '2', or '3'")
    gen_utc = art.get("generated_utc")
    if not isinstance(gen_utc, str) or not gen_utc:
        s_errs.append(f"{lbl}: generated_utc must be a non-empty string")
    st = art.get("status")
    if st not in ("pass", "fail"):
        s_errs.append(f"{lbl}: status must be 'pass' or 'fail'")
    if not _py_is_int(art.get("seed")):
        s_errs.append(f"{lbl}: seed must be an integer")
    if not _py_is_nonneg(art.get("workers")) or art.get("workers", 0) < 1:
        s_errs.append(f"{lbl}: workers must be a positive integer")
    if not _py_is_nonneg(art.get("total_counterexamples")):
        s_errs.append(f"{lbl}: total_counterexamples must be a non-negative integer")
    if not (_py_is_fin(art.get("total_elapsed_s")) and art["total_elapsed_s"] >= 0):
        s_errs.append(f"{lbl}: total_elapsed_s must be a finite non-negative number")
    notes = art.get("notes")
    if (
        not isinstance(notes, list)
        or not notes
        or len(notes) > _STRESS_FUZZ_MAX_LIST_LEN
        or not all(isinstance(n, str) and n for n in notes)
    ):
        s_errs.append(f"{lbl}: notes must be a non-empty list of <= 64 strings")
    env = art.get("environment")
    if (
        not isinstance(env, dict)
        or set(env.keys()) != {"cpu_count", "platform", "python"}
        or not isinstance(env.get("python"), str)
        or not env["python"]
        or not isinstance(env.get("platform"), str)
        or not env["platform"]
        or not (_py_is_nonneg(env.get("cpu_count")) and env["cpu_count"] >= 1)
    ):
        s_errs.append(f"{lbl}: environment object invalid")
    claimed_det = art.get("deterministic_results_sha256")
    if not _py_is_sha(claimed_det):
        s_errs.append(f"{lbl}: deterministic_results_sha256 must be 64-hex SHA-256")

    dag = art.get("dag_fuzz")
    dag_ok = isinstance(dag, dict)
    if not dag_ok:
        s_errs.append(f"{lbl}: dag_fuzz must be an object")
    else:
        if set(dag.keys()) != _STRESS_FUZZ_DAG_KEYS:
            s_errs.append(f"{lbl}: dag_fuzz keys invalid")
            dag_ok = False
        for k in (
            "total_cases",
            "valid_dags_checked",
            "cyclic_dags_rejected",
            "brute_force_parity_checked",
            "latency_sweeps_checked",
            "boundary_0_10080_checked",
            "deep_chain_checked",
            "counterexample_count",
        ):
            if not _py_is_nonneg(dag.get(k)):
                s_errs.append(f"{lbl}: dag_fuzz.{k} must be a non-negative integer")
                dag_ok = False
        if type(dag.get("counterexamples_truncated")) is not bool:
            s_errs.append(f"{lbl}: dag_fuzz.counterexamples_truncated must be a boolean")
            dag_ok = False
        if not _py_is_valid_sf_counterexamples(dag.get("counterexamples")):
            s_errs.append(f"{lbl}: dag_fuzz.counterexamples must be a bounded list of flat objects")
            dag_ok = False
        if not (_py_is_fin(dag.get("elapsed_s")) and dag["elapsed_s"] >= 0):
            s_errs.append(f"{lbl}: dag_fuzz.elapsed_s must be finite non-negative")
            dag_ok = False
        sc_list = dag.get("scaling_curve")
        if not isinstance(sc_list, list) or len(sc_list) > _STRESS_FUZZ_MAX_LIST_LEN:
            s_errs.append(f"{lbl}: dag_fuzz.scaling_curve must be a bounded list")
            dag_ok = False
        else:
            for idx_r, row in enumerate(sc_list):
                if not isinstance(row, dict) or set(row.keys()) != _STRESS_FUZZ_SCALING_KEYS:
                    s_errs.append(f"{lbl}: dag_fuzz.scaling_curve[{idx_r}] keys invalid")
                    dag_ok = False
                    break
                for rk in ("nodes", "horizon_minute", "critical_minutes_count", "peak_queue_size"):
                    if not _py_is_nonneg(row.get(rk)):
                        s_errs.append(f"{lbl}: dag_fuzz.scaling_curve[{idx_r}].{rk} invalid")
                        dag_ok = False
                if not (_py_is_fin(row.get("analyze_ms")) and row["analyze_ms"] >= 0):
                    s_errs.append(f"{lbl}: dag_fuzz.scaling_curve[{idx_r}].analyze_ms invalid")
                    dag_ok = False
        if dag_ok:
            if dag["total_cases"] != dag["valid_dags_checked"] + dag["cyclic_dags_rejected"]:
                c_errs.append(f"{lbl}: dag_fuzz.total_cases != valid_dags_checked + cyclic_dags_rejected")
            if len(dag["counterexamples"]) > dag["counterexample_count"]:
                c_errs.append(f"{lbl}: dag_fuzz.counterexamples exceeds counterexample_count")
            if dag["counterexamples_truncated"] is not (
                dag["counterexample_count"] > len(dag["counterexamples"])
            ):
                c_errs.append(f"{lbl}: dag_fuzz.counterexamples_truncated mismatch")

    aux = art.get("aux_fuzz")
    aux_ok = isinstance(aux, dict)
    if not aux_ok:
        s_errs.append(f"{lbl}: aux_fuzz must be an object")
    else:
        exp_aux_keys = (
            _STRESS_FUZZ_AUX_V1_KEYS
            if gver == "1"
            else (_STRESS_FUZZ_AUX_V2_KEYS if gver == "2" else _STRESS_FUZZ_AUX_V3_KEYS)
        )
        if gver in _STRESS_FUZZ_VERSIONS and set(aux.keys()) != exp_aux_keys:
            s_errs.append(f"{lbl}: aux_fuzz keys invalid")
            aux_ok = False
        aux_req = [
            "total_cases",
            "pack_idempotence_checked",
            "compaction_checked",
            "oracle_hygiene_checked",
            "counterexample_count",
        ]
        if gver in ("2", "3"):
            aux_req.extend(["triage_checked", "staffing_checked", "report_verify_checked"])
        if gver == "3":
            aux_req.extend(["bundle_pipeline_checked", "cli_hygiene_deep_checked"])
        for k in aux_req:
            if not _py_is_nonneg(aux.get(k)):
                s_errs.append(f"{lbl}: aux_fuzz.{k} must be a non-negative integer")
                aux_ok = False
        if type(aux.get("counterexamples_truncated")) is not bool:
            s_errs.append(f"{lbl}: aux_fuzz.counterexamples_truncated must be a boolean")
            aux_ok = False
        if not _py_is_valid_sf_counterexamples(aux.get("counterexamples")):
            s_errs.append(f"{lbl}: aux_fuzz.counterexamples must be a bounded list of flat objects")
            aux_ok = False
        if not (_py_is_fin(aux.get("elapsed_s")) and aux["elapsed_s"] >= 0):
            s_errs.append(f"{lbl}: aux_fuzz.elapsed_s must be finite non-negative")
            aux_ok = False
        if aux_ok:
            if len(aux["counterexamples"]) > aux["counterexample_count"]:
                c_errs.append(f"{lbl}: aux_fuzz.counterexamples exceeds counterexample_count")
            if aux["counterexamples_truncated"] is not (
                aux["counterexample_count"] > len(aux["counterexamples"])
            ):
                c_errs.append(f"{lbl}: aux_fuzz.counterexamples_truncated mismatch")

    cong = art.get("congestion_sweep")
    cong_ok = isinstance(cong, dict)
    computed_lag_inv: bool | None = None
    cong_ce = 0
    if not cong_ok:
        s_errs.append(f"{lbl}: congestion_sweep must be an object")
    else:
        exp_cong_keys = _STRESS_FUZZ_CONG_V1_KEYS if gver == "1" else _STRESS_FUZZ_CONG_V23_KEYS
        if gver in _STRESS_FUZZ_VERSIONS and set(cong.keys()) != exp_cong_keys:
            s_errs.append(f"{lbl}: congestion_sweep keys invalid")
            cong_ok = False
        for k in ("total_scenarios", "regime_count"):
            if not _py_is_nonneg(cong.get(k)):
                s_errs.append(f"{lbl}: congestion_sweep.{k} must be a non-negative integer")
                cong_ok = False
        if not (_py_is_fin(cong.get("elapsed_s")) and cong["elapsed_s"] >= 0):
            s_errs.append(f"{lbl}: congestion_sweep.elapsed_s must be finite non-negative")
            cong_ok = False
        if not isinstance(cong.get("regimes"), list) or len(cong["regimes"]) > _STRESS_FUZZ_MAX_LIST_LEN:
            s_errs.append(f"{lbl}: congestion_sweep.regimes must be a bounded list")
            cong_ok = False
        if gver in ("2", "3"):
            if type(cong.get("lag_invariance_verified")) is not bool:
                s_errs.append(f"{lbl}: congestion_sweep.lag_invariance_verified must be a boolean")
                cong_ok = False
            if not _py_is_nonneg(cong.get("counterexample_count")):
                s_errs.append(f"{lbl}: congestion_sweep.counterexample_count must be non-negative int")
                cong_ok = False
            else:
                cong_ce = cong["counterexample_count"]
            if type(cong.get("counterexamples_truncated")) is not bool:
                s_errs.append(f"{lbl}: congestion_sweep.counterexamples_truncated must be a boolean")
                cong_ok = False
            if not _py_is_valid_sf_counterexamples(cong.get("counterexamples")):
                s_errs.append(f"{lbl}: congestion_sweep.counterexamples must be a bounded list of flat objects")
                cong_ok = False
        if cong_ok:
            if gver in ("2", "3"):
                if len(cong["counterexamples"]) > cong["counterexample_count"]:
                    c_errs.append(f"{lbl}: congestion_sweep.counterexamples exceeds counterexample_count")
                if cong["counterexamples_truncated"] is not (
                    cong["counterexample_count"] > len(cong["counterexamples"])
                ):
                    c_errs.append(f"{lbl}: congestion_sweep.counterexamples_truncated mismatch")
            tot_sc = cong["total_scenarios"]
            reg_cnt = cong["regime_count"]
            regs = cong["regimes"]
            if tot_sc == 0:
                if reg_cnt != 0 or len(regs) != 0:
                    c_errs.append(f"{lbl}: congestion_sweep total_scenarios==0 requires empty regimes")
                    computed_lag_inv = False
                else:
                    computed_lag_inv = True
            else:
                if reg_cnt != len(_STRESS_FUZZ_EXPECTED_CELLS) or len(regs) != len(_STRESS_FUZZ_EXPECTED_CELLS):
                    c_errs.append(f"{lbl}: congestion_sweep must have 16 (4x4) regimes")
                    computed_lag_inv = False
                else:
                    seen_cells: set[tuple[int, int]] = set()
                    by_depth: dict[int, set[float]] = {}
                    sum_sc = 0
                    rows_valid = True
                    for r_idx, row in enumerate(regs):
                        if not isinstance(row, dict) or set(row.keys()) != _STRESS_FUZZ_REGIME_KEYS:
                            s_errs.append(f"{lbl}: congestion_sweep.regimes[{r_idx}] keys invalid")
                            rows_valid = False
                            break
                        lag_v = row.get("evidence_lag_max_min")
                        dep_v = row.get("cascade_depth")
                        sc_v = row.get("scenarios")
                        irr_v = row.get("irreversible_violation_scenario_pct")
                        if not (_py_is_int(lag_v) and _py_is_int(dep_v)):
                            s_errs.append(f"{lbl}: congestion_sweep.regimes[{r_idx}] lag/depth must be ints")
                            rows_valid = False
                            break
                        cell = (lag_v, dep_v)
                        if cell not in _STRESS_FUZZ_EXPECTED_CELLS or cell in seen_cells:
                            c_errs.append(f"{lbl}: congestion_sweep invalid or duplicate cell {cell}")
                            rows_valid = False
                            break
                        seen_cells.add(cell)
                        if not (
                            _py_is_nonneg(sc_v)
                            and sc_v >= 1
                            and _py_is_nonneg(row.get("fixed_job_count"))
                            and _py_is_nonneg(row.get("fixed_survey_lag_max_min"))
                            and _py_is_nonneg(row.get("peak_queue_max"))
                        ):
                            s_errs.append(f"{lbl}: congestion_sweep.regimes[{r_idx}] integer metrics invalid")
                            rows_valid = False
                            break
                        sum_sc += sc_v
                        if not (
                            _py_is_fin(irr_v)
                            and 0.0 <= irr_v <= 100.0
                            and _py_is_fin(row.get("cascade_only_job_pct"))
                            and 0.0 <= row["cascade_only_job_pct"] <= 100.0
                            and _py_is_fin(row.get("strict_on_time_upstream_receipt_only_job_pct"))
                            and 0.0 <= row["strict_on_time_upstream_receipt_only_job_pct"] <= 100.0
                            and _py_is_fin(row.get("peak_queue_p50"))
                            and row["peak_queue_p50"] >= 0
                            and _py_is_fin(row.get("peak_queue_p95"))
                            and row["peak_queue_p95"] >= 0
                            and _py_is_fin(row.get("queue_job_minutes_p50"))
                            and row["queue_job_minutes_p50"] >= 0
                            and _py_is_fin(row.get("queue_job_minutes_p95"))
                            and row["queue_job_minutes_p95"] >= 0
                        ):
                            s_errs.append(f"{lbl}: congestion_sweep.regimes[{r_idx}] float metrics invalid")
                            rows_valid = False
                            break
                        by_depth.setdefault(dep_v, set()).add(float(irr_v))
                    if rows_valid:
                        if sum_sc != tot_sc:
                            c_errs.append(f"{lbl}: congestion_sweep scenario sum ({sum_sc}) != total_scenarios ({tot_sc})")
                        computed_lag_inv = all(
                            len(by_depth.get(d, set())) == 1 for d in _STRESS_FUZZ_DEPTHS
                        )
                    else:
                        computed_lag_inv = False
            if gver in ("2", "3") and computed_lag_inv is not None:
                if cong["lag_invariance_verified"] is not computed_lag_inv:
                    c_errs.append(
                        f"{lbl}: congestion_sweep.lag_invariance_verified ({cong['lag_invariance_verified']}) "
                        f"!= computed ({computed_lag_inv})"
                    )

    if dag_ok and aux_ok and cong_ok and _py_is_nonneg(art.get("total_counterexamples")):
        exp_ce = dag["counterexample_count"] + aux["counterexample_count"] + cong_ce
        if art["total_counterexamples"] != exp_ce:
            c_errs.append(f"{lbl}: total_counterexamples ({art['total_counterexamples']}) != sum ({exp_ce})")
        if computed_lag_inv is not None and st in ("pass", "fail"):
            exp_st = "pass" if (exp_ce == 0 and computed_lag_inv) else "fail"
            if st != exp_st:
                c_errs.append(f"{lbl}: status ({st!r}) != expected ({exp_st!r})")

    det_ok: bool | None = None
    if not s_errs and dag_ok and aux_ok and cong_ok:
        try:
            det_bytes = cli_hygiene.canonical_json_bytes(stress_fuzz_deterministic_view(art))
            if len(det_bytes) > MAX_ARTIFACT_BYTES:
                det_ok = False
                c_errs.append(f"{lbl}: deterministic_results view exceeds byte cap")
            else:
                recomp = hashlib.sha256(det_bytes).hexdigest()
                det_ok = recomp == claimed_det
                if not det_ok:
                    c_errs.append(f"{lbl}: deterministic_results_sha256 mismatch")
        except (TypeError, ValueError, KeyError, OverflowError):
            det_ok = False
            c_errs.append(f"{lbl}: failed to recompute deterministic_results_sha256")

    summary: dict[str, Any] = {
        "deterministic_results_sha256_verified": det_ok,
        "lag_invariance_verified": computed_lag_inv,
    }
    lineage = {"kind": "stress_fuzz"} if _py_is_sha(claimed_det) else None
    return {"schema_errs": s_errs, "cons_errs": c_errs, "lineage": lineage, "summary": summary}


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
    def _usage_err(msg: str) -> dict[str, Any]:
        u_errs, u_trunc = cli_hygiene.finalize_redacted_errors([msg])
        return {
            "valid": False,
            "unsafe_io": False,
            "usage_error": True,
            "checks": checks,
            "artifacts": [],
            "lineage": empty_lin,
            "errors": u_errs,
            "errors_truncated": u_trunc,
        }

    if not _is_valid_seq(items):
        return _usage_err("items must be a non-empty sequence of artifacts")
    if not items:
        return _usage_err("at least one artifact is required")
    if len(items) > MAX_ARTIFACTS:
        return _usage_err(f"artifact count ({len(items)}) exceeds MAX_ARTIFACTS ({MAX_ARTIFACTS})")
    if handoff_files is not None:
        if not _is_valid_seq(handoff_files):
            return _usage_err("handoff_files must be a sequence")
        if len(handoff_files) > MAX_HANDOFFS_SOURCES:
            return _usage_err(
                f"handoff_files count ({len(handoff_files)}) exceeds MAX_HANDOFFS_SOURCES ({MAX_HANDOFFS_SOURCES})"
            )
    if expected_handoffs_sha256 is not None and not _py_is_sha(expected_handoffs_sha256):
        return _usage_err("expected_handoffs_sha256 invalid")

    opt_h_sha = handoffs_sha256 if _py_is_sha(handoffs_sha256) else None
    opt_h_bytes = handoffs_bytes if _py_is_nonneg(handoffs_bytes) else None
    opt_b_sha = baseline_sha256 if _py_is_sha(baseline_sha256) else None
    opt_b_bytes = baseline_bytes if _py_is_nonneg(baseline_bytes) else None
    opt_c_sha = candidate_sha256 if _py_is_sha(candidate_sha256) else None
    opt_c_bytes = candidate_bytes if _py_is_nonneg(candidate_bytes) else None

    total_bytes = compute_bundle_total_bytes(
        items,
        handoff_files=handoff_files,
        handoffs_sha256=opt_h_sha,
        handoffs_bytes=opt_h_bytes,
        baseline_sha256=opt_b_sha,
        baseline_bytes=opt_b_bytes,
        candidate_sha256=opt_c_sha,
        candidate_bytes=opt_c_bytes,
    )
    if total_bytes > MAX_BUNDLE_BYTES:
        size_str = f">{MAX_BUNDLE_BYTES}" if total_bytes > MAX_EXACT_BYTES_FORMAT else str(total_bytes)
        cap_errs, cap_trunc = cli_hygiene.finalize_redacted_errors(
            [f"bundle cumulative size ({size_str} bytes) exceeds MAX_BUNDLE_BYTES ({MAX_BUNDLE_BYTES})"]
        )
        return {
            "valid": False,
            "unsafe_io": True,
            "usage_error": False,
            "checks": checks,
            "artifacts": [],
            "lineage": empty_lin,
            "errors": cap_errs,
            "errors_truncated": cap_trunc,
        }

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
    stress_fuzz_list: list[dict[str, Any]] = []
    analytical_recs: list[dict[str, Any]] = []

    for idx, raw_item in enumerate(items):
        if isinstance(raw_item, dict):
            raw_name = raw_item.get("name", f"artifact-{idx}.json")
            raw_bytes = raw_item.get("bytes")
        elif isinstance(raw_item, (tuple, list)) and len(raw_item) == 2:
            raw_name, raw_bytes = raw_item
        else:
            raw_name, raw_bytes = f"artifact-{idx}.json", None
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
        elif sc == SCHEMA_STRESS_FUZZ:
            v_res = _py_val_stress_fuzz(p_obj, lbl)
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
        elif v_lin["kind"] == "stress_fuzz":
            stress_fuzz_list.append(idx)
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

    if (
        stress_fuzz_list
        and not (singles or compares or exports_list or diffs_list or series_list)
        and (
            expected_handoffs_sha256 is not None
            or opt_h_sha is not None
            or opt_b_sha is not None
            or opt_c_sha is not None
            or bool(opt_h_files)
        )
    ):
        lin_f += 1
        for sf_idx in stress_fuzz_list:
            bad_lin.add(sf_idx)
        errs.append("lineage: stress-fuzz/1 report has no handoffs SHA-256 lineage to bind against handoffs inputs")

    for pa in parsed_arts:
        pa["rec"]["valid"] = pa["base_ok"] and (pa["idx"] not in bad_lin)

    all_ok = len(parsed_arts) == len(items) and not saw_unsafe_file and not saw_json_err
    has_lin = bool(singles or compares or exports_list or diffs_list or series_list or stress_fuzz_list)
    checks["strict_json"] = "fail" if saw_json_err else ("pass" if eval_json else "not_evaluated")
    checks["schema_and_fail_closed"] = "fail" if schema_f > 0 else ("pass" if all_ok else "not_evaluated")
    checks["hygiene_and_privacy"] = "fail" if hyg_f > 0 else ("pass" if (hyg_cnt == len(items) and not saw_json_err) else "not_evaluated")
    checks["internal_conservation"] = "fail" if cons_f > 0 else ("pass" if (all_ok and schema_f == 0) else "not_evaluated")
    checks["lineage_consistency"] = "fail" if lin_f > 0 else ("pass" if (all_ok and has_lin) else "not_evaluated")

    unsafe_io = bool(saw_unsafe_file or saw_unsafe_json)
    bounded, trunc = cli_hygiene.finalize_redacted_errors(errs)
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
verify_v6_bundle_bytes = verify_v8_bundle_bytes

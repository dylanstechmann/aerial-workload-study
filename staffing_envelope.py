#!/usr/bin/env python3
"""Additive staffing-envelope, inverse capacity, SLA wait, policy-dominance & Graham-anomaly analyzer.

Pure Python standard library (Python 3.9-3.13 compatible). Built strictly on
unmodified frozen :mod:`audit`, frozen :mod:`review_decision`,
:mod:`queue_lifecycle`, :mod:`review_triage`, :mod:`settlement_007_dispatch_audit`,
:mod:`strict_inputs`, :mod:`safe_outputs`, and :mod:`cli_hygiene` without
mutating any input file, any of the 83 frozen files, the 65/65 JSON inventory,
or ``docs/index.html``.

Capabilities:
1. **Parameterized staffing-envelope sweep (``sweep``):**
   Sweeps ``receipt_deltas x review_minutes x shift_starts x shift_durations x policies``
   (strict ``MAX_GRID_CELLS = 512`` and ``MAX_SCENARIO_CELLS = 4096`` budgets)
   over any valid ``synthetic-aerial-handoffs/1`` log on a shared common horizon
   via unmodified :func:`audit.validate_document`, :func:`audit.audit_document`,
   lightweight :func:`queue_lifecycle.analyze_scenario`, and
   :mod:`review_triage` deterministic simulation. Computes exact per-scenario and
   document-wide counts, shift utilization ratio, exact ``max_triage_wait_minutes``
   from contiguous active queue spells, SLA feasibility, inverse capacity
   frontiers (``min_shift_duration_for_zero_carryover_by_start``,
   ``min_shift_duration_for_sla_by_start``, ``earliest_zero_churn_shift_start``),
   policy divergence cells with best-policy sets, and discrete non-preemptive
   scheduling anomalies (both duration-extension ``graham_anomalies`` and
   faster-reviewer ``review_rate_graham_anomalies``).
2. **Multi-day ``settlement-007`` 72h recovery envelope (``evaluate_settlement_007_envelope``):**
   Verifies exact baseline Day-1 / Day-2 / Day-3-morning / Day-3 carryover parity
   at ``10 min/item`` (``30 / 10 / 50 min/d``, ``90 min`` total, ``0`` storm
   overlap, ``0`` auto-cleared) against pinned
   ``examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json``, and
   sweeps ``review_minutes`` (``5, 10, 15, 20``) x uniform storm-free daily
   shift capacities (``30, 40, 50, 60, 70, 80 min/day``) across all 4 policies
   to determine the exact minimum per-day capacity eliminating Day-2 & Day-3
   carryover at each review rate.
3. **Canonical self-verification gate (``check``):**
   Verifies 7 pinned files via :mod:`strict_inputs`, runs canonical sweeps across
   all 4 handoff fixtures plus the ``settlement-007`` 72h recovery envelope,
   verifies policy divergence, zero-churn shift-start shifts, receipt-latency
   non-fabrication, minute-by-minute brute-force wait-time parity against
   unmodified :mod:`audit`, zero auto-clearing, exact 4-way job conservation,
   byte-exact determinism, and fail-closed safety invariants.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Strictly synthetic offline bookkeeping — never authorizes flight,
robotics, construction, site approval, or closure of any ``BG-001..015`` gate.

Usage:
    python3 -B staffing_envelope.py sweep handoffs-with-dependencies.json \\
      --shift-starts 55 --shift-durations 20,30 --review-minutes 10 --sla-max-wait 20
    python3 -B staffing_envelope.py check
    python3 -B staffing_envelope.py check --json --out /tmp/staffing-envelope-check.json
"""

from __future__ import annotations

import argparse
from decimal import Decimal, ROUND_HALF_EVEN
from fractions import Fraction
import hashlib
import os
from pathlib import Path
import platform
import re
import sys
from typing import Any, Sequence

import audit
import cli_hygiene
import queue_lifecycle
import review_triage
import safe_outputs
import settlement_007_dispatch_audit as s007_audit
import strict_inputs

SCHEMA_ENVELOPE = "synthetic-aerial-staffing-envelope/1"
SCHEMA_CHECK = "synthetic-aerial-staffing-envelope-check/1"
GENERATOR_NAME = "staffing_envelope.py"
GENERATOR_VERSION = "1"
MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR

MAX_GRID_CELLS = 512
MAX_SCENARIO_CELLS = 4096
MIN_CELL_JSON_BYTES = 600
MIN_REVIEW_MINUTES = 1
MAX_REVIEW_MINUTES = 120
DEFAULT_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
HARD_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_CHECK_OUTPUT_BYTES = 262_144
MAX_ERRORS = cli_hygiene.MAX_ERRORS
MAX_ERROR_CHARS = cli_hygiene.MAX_ERROR_CHARS
MAX_ERROR_TEXT_BYTES = cli_hygiene.MAX_ERROR_TEXT_BYTES

S007_ENVELOPE_REVIEW_MINUTES: tuple[int, ...] = (5, 10, 15, 20)
S007_ENVELOPE_DAILY_CAPACITIES: tuple[int, ...] = (30, 40, 50, 60, 70, 80)
S007_EVENING_STARTS: tuple[tuple[str, int], ...] = (
    ("d1-evening", 1170),
    ("d2-evening", 2610),
    ("d3-evening", 4050),
)
S007_MAX_EVENING_CAPACITY = 270  # 19:30..24:00 (strictly storm-free within each 24h day)
S007_STORM_WINDOWS: tuple[tuple[int, int], ...] = (
    (900, 1140),
    (2160, 2580),
    (3780, 4020),
)

CHECK_PASS = "pass"
CHECK_FAIL = "fail"
CHECK_NOT_EVALUATED = "not_evaluated"
CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "pinned_inputs",
    "canonical_fixture_sweeps",
    "policy_divergence_and_zero_churn_frontiers",
    "receipt_latency_and_non_fabrication",
    "wait_time_audit_brute_force_parity",
    "settlement_007_72h_envelope",
    "determinism",
    "safety_invariants",
)

FAIL_CLOSED_FLAGS: dict[str, bool] = dict(cli_hygiene.FAIL_CLOSED_FLAGS)
PINNED_CHECK_FILES: tuple[tuple[str, int, str], ...] = review_triage.PINNED_CHECK_FILES
UNSAFE_READ_KINDS = review_triage.UNSAFE_READ_KINDS

_UINT_TOKEN_RE = re.compile(r"^(?:0|[1-9][0-9]{0,8})$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

NOTES: tuple[str, ...] = (
    "additive offline staffing-envelope, inverse capacity, SLA max-wait, policy-dominance, and Graham-anomaly analyzer built on unmodified audit.py, queue_lifecycle.py, and review_triage.py",
    "every grid cell certifies exact 4-way job conservation and zero audit.py auto-clearing (audit_py_auto_cleared_count == 0)",
    "receipt-latency shifting fails closed rather than clamping above audit.MAX_MINUTE (10080) and never fabricates receipts for evidence_recorded: false",
    "discrete non-preemptive scheduling anomalies (duration-extension and review-rate Graham anomalies) are explicitly surfaced rather than hidden",
    "synthetic offline bookkeeping only; BG-001..015 remain UNRESOLVED and human review remains required",
)


class UsageError(ValueError):
    """Raised when CLI options, sweep grids, or bounds are invalid."""


class UnsafeIOError(ValueError):
    """Raised when input reading fails due to unsafe or inaccessible filesystem I/O."""

    def __init__(self, reason: str, kind: str = strict_inputs.KIND_READ_ERROR) -> None:
        self.kind = kind
        super().__init__(reason)


class ValidationError(ValueError):
    """Raised when input content, SHA-256 pin, receipt bounds, or invariants fail."""


class OutputLimitError(ValueError):
    """Raised when serialized report output exceeds the configured byte cap."""


def _redact_host_paths(text: str, repo_root: Path | None = None) -> str:
    return cli_hygiene.redact_host_paths(text, repo_root, REPO_ROOT)


def _redact_cli_error(text: Any, repo_root: Path | None = None) -> str:
    return cli_hygiene.redact_cli_text(text, extra_roots=(repo_root, REPO_ROOT))


def _resolve_repo_root(value: Path | str | None) -> Path:
    return cli_hygiene.resolve_repo_root(value, default_root=REPO_ROOT, error_cls=UsageError)


def _finalize_errors(
    errors: Sequence[str], resolved_root: Path | None
) -> tuple[list[str], bool]:
    return cli_hygiene.finalize_redacted_errors(
        errors,
        extra_roots=(resolved_root, REPO_ROOT),
        limit=MAX_ERRORS,
        max_chars=MAX_ERROR_CHARS,
        max_text_bytes=MAX_ERROR_TEXT_BYTES,
    )


def _generator_sha256_with_kind() -> tuple[str | None, str | None]:
    return cli_hygiene.generator_sha256_with_kind(
        Path(__file__).resolve(), label=GENERATOR_NAME
    )


def _generator_sha256() -> str | None:
    digest, _ = _generator_sha256_with_kind()
    return digest


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic LF-terminated UTF-8 JSON with ``allow_nan=False``."""
    return cli_hygiene.canonical_json_bytes(obj)


def _check_output_byte_limit(payload: bytes, *, max_bytes: int, label: str) -> None:
    cli_hygiene.check_output_byte_limit(
        payload, max_bytes=max_bytes, label=label, error_cls=OutputLimitError
    )


def _round_fraction(frac: Fraction, places: int = 4) -> float:
    quant = Decimal("1").scaleb(-places)
    dec = (Decimal(frac.numerator) / Decimal(frac.denominator)).quantize(
        quant, rounding=ROUND_HALF_EVEN
    )
    return float(dec)


def _validate_int_in_range(value: Any, name: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise UsageError(f"{name} must be an integer from {low} to {high}")
    return value


def _validate_unique_int_sequence(
    values: Any,
    *,
    name: str,
    low: int,
    high: int,
) -> tuple[int, ...]:
    if isinstance(values, (str, bytes, bytearray, dict)) or not isinstance(values, Sequence):
        raise UsageError(f"{name} must be a non-empty sequence of unique integers")
    if not values:
        raise UsageError(f"{name} must contain at least one integer")
    cleaned: list[int] = []
    seen: set[int] = set()
    for item in values:
        val = _validate_int_in_range(item, name, low, high)
        if val in seen:
            raise UsageError(f"{name} must not contain duplicate values: {val}")
        seen.add(val)
        cleaned.append(val)
    return tuple(sorted(cleaned))


def _validate_policies(policies: Any) -> tuple[str, ...]:
    if isinstance(policies, (str, bytes, bytearray, dict)) or not isinstance(policies, Sequence):
        raise UsageError("policies must be a non-empty sequence of triage policy names")
    if not policies:
        raise UsageError("policies must contain at least one triage policy")
    seen: set[str] = set()
    for item in policies:
        if not isinstance(item, str) or item not in review_triage.POLICIES:
            raise UsageError(
                f"policy must be one of: {', '.join(review_triage.POLICIES)}"
            )
        if item in seen:
            raise UsageError(f"policies must not contain duplicate values: {item}")
        seen.add(item)
    return tuple(p for p in review_triage.POLICIES if p in seen)


def _validate_sha256_hex(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise UsageError(f"{name} must be a 64-character lowercase hex SHA-256 digest")
    return value


def _validate_max_output_bytes(value: Any, *, allow_zero: bool = False) -> int:
    low = 0 if allow_zero else 1
    if type(value) is not int or not low <= value <= HARD_MAX_OUTPUT_BYTES:
        raise UsageError(
            f"max_output_bytes must be an integer from {low} to {HARD_MAX_OUTPUT_BYTES}"
        )
    return value


def _parse_int_csv(raw: str, *, name: str, low: int, high: int) -> tuple[int, ...]:
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise UsageError(f"{name} must be a non-empty comma-separated list of integers")
    parts = raw.split(",")
    parsed: list[int] = []
    for part in parts:
        tok = part.strip()
        if not _UINT_TOKEN_RE.fullmatch(tok):
            raise UsageError(
                f"{name} contains invalid integer token {part!r} (expected {low}..{high})"
            )
        parsed.append(int(tok))
    return _validate_unique_int_sequence(parsed, name=name, low=low, high=high)


def _parse_policies_csv(raw: str) -> tuple[str, ...]:
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise UsageError("policies must be a non-empty comma-separated list of policy names")
    parts = [p.strip() for p in raw.split(",")]
    if any(not p for p in parts):
        raise UsageError("policies contains an empty entry")
    return _validate_policies(parts)


def _read_handoffs_strict(
    path: Path | str,
    *,
    expected_sha256: str | None = None,
    label: str = "handoff log",
) -> tuple[dict[str, Any], bytes, str]:
    try:
        return queue_lifecycle.read_handoffs_file(
            path, expected_sha256=expected_sha256, label=label
        )
    except queue_lifecycle.UsageError as exc:
        raise UsageError(str(exc)) from exc
    except queue_lifecycle.UnsafeIOError as exc:
        raise UnsafeIOError(str(exc), exc.kind) from exc
    except queue_lifecycle.ValidationError as exc:
        raise ValidationError(str(exc)) from exc


def _shift_receipts_strict(
    doc: dict[str, Any], *, delta: int, scope: str
) -> tuple[dict[str, Any], int, int]:
    """Shift recorded receipts by ``+delta`` via :mod:`queue_lifecycle`, failing closed > 10080."""
    try:
        return queue_lifecycle.apply_receipt_latency(doc, delta=delta, scope=scope)
    except queue_lifecycle.ValidationError as exc:
        msg = str(exc)
        msg = msg.replace("latency delta ", "receipt delta ")
        msg = msg.replace(
            "pass smaller --latency-deltas or --no-latency-sweep",
            "pass smaller --receipt-deltas",
        )
        raise ValidationError(msg) from exc
    except (KeyError, TypeError, ValueError) as exc:
        raise ValidationError(str(exc)) from exc


def _prepare_document_triage_context(
    doc: dict[str, Any],
    *,
    horizon: int,
) -> dict[str, Any]:
    """Precompute lightweight O(N + E) lifecycle intervals, causal models, timeline, and horizon queues."""
    horizon_audit_reports = audit.audit_document(doc, as_of=horizon)
    audit_horizon_queues: dict[str, set[str]] = {
        str(rep["scenario"]): set(rep["review_queue"]) for rep in horizon_audit_reports
    }
    causal_models: dict[str, Any] = {}
    all_jobs: list[dict[str, Any]] = []
    intervals_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    single_interval_ok = True

    for scenario in doc["scenarios"]:
        sc_id = str(scenario["id"])
        causal_models[sc_id] = review_triage.ScenarioCausalModel(scenario)
        sc_life = queue_lifecycle.analyze_scenario(
            scenario,
            horizon=horizon,
            _include_transitions=False,
            _include_transitive_dag=False,
        )
        for jl in sc_life["job_lifecycles"]:
            intervals = list(jl["queued_intervals"])
            jid = str(jl["job_id"])
            key = (sc_id, jid)
            intervals_by_key[key] = intervals
            if len(intervals) > 1:
                single_interval_ok = False
                raise ValidationError(
                    f"internal single-interval invariant violated for {sc_id}/{jid}"
                )
            ever_queued = len(intervals) == 1
            q_start = int(intervals[0]["start_minute"]) if ever_queued else None
            q_end = int(intervals[0]["end_minute"]) if ever_queued else None
            all_jobs.append(
                {
                    "due_minute": int(jl["due_minute"]),
                    "ever_queued": ever_queued,
                    "final_cleared_minute": jl["final_cleared_minute"],
                    "has_irreversible_order_violation": bool(
                        jl["has_irreversible_order_violation"]
                    ),
                    "job_id": jid,
                    "key": key,
                    "q_end": q_end,
                    "q_start": q_start,
                    "remains_queued_at_horizon": bool(jl["remains_queued_at_horizon"]),
                    "scenario_id": sc_id,
                    "status_at_horizon": str(jl["status_at_horizon"]),
                    "topological_depth": int(jl["topological_depth"]),
                }
            )

    queued_items = [item for item in all_jobs if item["ever_queued"]]
    timeline = review_triage.build_triage_timeline(
        queued_items=queued_items,
        causal_models=causal_models,
        horizon=horizon,
    )
    return {
        "all_jobs": all_jobs,
        "audit_horizon_queues": audit_horizon_queues,
        "causal_models": causal_models,
        "intervals_by_key": intervals_by_key,
        "single_interval_ok": single_interval_ok,
        "timeline": timeline,
    }


def active_queue_entry_minute(
    queued_intervals: Sequence[dict[str, Any]],
    triage_start_minute: int,
) -> int:
    """Return the exact start minute of the contiguous active queue spell containing ``triage_start_minute``.

    Each interval in ``queued_intervals`` is an inclusive integer interval
    ``{"start_minute": s, "end_minute": e, ...}``. Adjacent intervals
    (``next_start == prev_end + 1``) coalesce into one contiguous spell;
    overlapping or inverted intervals fail closed with :class:`ValidationError`.
    """
    if type(triage_start_minute) is not int or not 0 <= triage_start_minute <= audit.MAX_MINUTE:
        raise ValidationError(
            f"triage_start_minute must be an integer minute from 0 to {audit.MAX_MINUTE}"
        )
    if isinstance(queued_intervals, (str, bytes, bytearray, dict)) or not isinstance(
        queued_intervals, Sequence
    ):
        raise ValidationError("queued_intervals must be a sequence of interval objects")

    parsed: list[tuple[int, int]] = []
    for idx, interval in enumerate(queued_intervals):
        if not isinstance(interval, dict):
            raise ValidationError(f"queued interval at index {idx} must be an object")
        start = interval.get("start_minute")
        end = interval.get("end_minute")
        if (
            type(start) is not int
            or type(end) is not int
            or not 0 <= start <= end <= audit.MAX_MINUTE
        ):
            raise ValidationError(
                f"queued interval at index {idx} has invalid bounds: {start!r}..{end!r}"
            )
        parsed.append((start, end))

    parsed.sort()
    merged: list[list[int]] = []
    for start, end in parsed:
        if merged:
            prev_end = merged[-1][1]
            if start <= prev_end:
                raise ValidationError(
                    f"queued intervals must not overlap: [{merged[-1][0]}, {prev_end}] vs [{start}, {end}]"
                )
            if start == prev_end + 1:
                merged[-1][1] = end
                continue
        merged.append([start, end])

    for start, end in merged:
        if start <= triage_start_minute <= end:
            return start

    raise ValidationError(
        f"triage_start_minute {triage_start_minute} is not inside any active queue spell"
    )


def _compute_max_triage_wait(
    *,
    triage_slots: Sequence[dict[str, Any]],
    untriaged_persistent_count: int,
    intervals_by_key: dict[tuple[str, str], list[dict[str, Any]]],
) -> int | None:
    """Compute exact ``max_triage_wait_minutes`` for a scenario or document cell."""
    if untriaged_persistent_count > 0:
        return None
    if not triage_slots:
        return 0
    max_wait = 0
    for slot in triage_slots:
        key = (str(slot["scenario_id"]), str(slot["job_id"]))
        t_start = int(slot["triage_start_minute"])
        intervals = intervals_by_key.get(key, [])
        entry = active_queue_entry_minute(intervals, t_start)
        wait = t_start - entry
        if wait < 0:
            raise ValidationError(f"negative triage wait computed for {key[0]}/{key[1]}")
        if wait > max_wait:
            max_wait = wait
    return max_wait


def _worsened_metrics(
    baseline_cell: dict[str, Any],
    candidate_cell: dict[str, Any],
) -> list[str]:
    """Return sorted metric names strictly worse in ``candidate_cell`` than ``baseline_cell``."""
    worsened: list[str] = []
    if (
        int(candidate_cell["untriaged_persistent_count"])
        > int(baseline_cell["untriaged_persistent_count"])
    ):
        worsened.append("untriaged_persistent_count")
    if (
        int(candidate_cell["triaged_transient_churn_count"])
        > int(baseline_cell["triaged_transient_churn_count"])
    ):
        worsened.append("triaged_transient_churn_count")
    base_wait = baseline_cell["max_triage_wait_minutes"]
    cand_wait = candidate_cell["max_triage_wait_minutes"]
    if base_wait is not None and (cand_wait is None or int(cand_wait) > int(base_wait)):
        worsened.append("max_triage_wait_minutes")
    worsened.sort()
    return worsened


def _metric_snapshot(cell: dict[str, Any]) -> dict[str, Any]:
    return {
        "max_triage_wait_minutes": cell["max_triage_wait_minutes"],
        "triaged_transient_churn_count": int(cell["triaged_transient_churn_count"]),
        "untriaged_persistent_count": int(cell["untriaged_persistent_count"]),
    }


def _aggregate_frontiers_and_dominance(
    *,
    cells: list[dict[str, Any]],
    receipt_deltas: tuple[int, ...],
    review_minutes: tuple[int, ...],
    shift_starts: tuple[int, ...],
    shift_durations: tuple[int, ...],
    policies: tuple[str, ...],
    sla_max_wait: int | None,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    """Aggregate inverse capacity frontiers, policy dominance, and Graham anomalies."""
    cell_map: dict[tuple[int, int, int, int, str], dict[str, Any]] = {
        (
            int(c["receipt_delta"]),
            int(c["review_minutes_per_item"]),
            int(c["shift_start"]),
            int(c["shift_duration"]),
            str(c["policy"]),
        ): c
        for c in cells
    }

    frontiers: list[dict[str, Any]] = []
    for delta in receipt_deltas:
        for rate in review_minutes:
            for pol in policies:
                min_dur_zero: dict[str, int | None] = {}
                min_dur_sla: dict[str, int | None] | None = (
                    {} if sla_max_wait is not None else None
                )
                earliest_zero_churn_start: int | None = None
                earliest_zero_churn_min_dur: int | None = None
                graham_anomalies: list[dict[str, Any]] = []

                for start in shift_starts:
                    row = [cell_map[(delta, rate, start, dur, pol)] for dur in shift_durations]
                    zero_durs = [
                        int(c["shift_duration"])
                        for c in row
                        if int(c["untriaged_persistent_count"]) == 0
                    ]
                    min_dur_zero[str(start)] = zero_durs[0] if zero_durs else None

                    if min_dur_sla is not None:
                        sla_durs = [
                            int(c["shift_duration"])
                            for c in row
                            if c["sla_satisfied"] is True
                        ]
                        min_dur_sla[str(start)] = sla_durs[0] if sla_durs else None

                    if earliest_zero_churn_start is None:
                        zc_durs = [
                            int(c["shift_duration"])
                            for c in row
                            if int(c["untriaged_persistent_count"]) == 0
                            and int(c["triaged_transient_churn_count"]) == 0
                        ]
                        if zc_durs:
                            earliest_zero_churn_start = start
                            earliest_zero_churn_min_dur = zc_durs[0]

                    for idx in range(len(row) - 1):
                        c_small = row[idx]
                        c_large = row[idx + 1]
                        worsened = _worsened_metrics(c_small, c_large)
                        if worsened:
                            graham_anomalies.append(
                                {
                                    "dur_large": int(c_large["shift_duration"]),
                                    "dur_small": int(c_small["shift_duration"]),
                                    "metrics_worsened": worsened,
                                    "shift_start": start,
                                    "values_at_dur_large": _metric_snapshot(c_large),
                                    "values_at_dur_small": _metric_snapshot(c_small),
                                }
                            )

                frontiers.append(
                    {
                        "earliest_zero_churn_min_shift_duration": earliest_zero_churn_min_dur,
                        "earliest_zero_churn_shift_start": earliest_zero_churn_start,
                        "graham_anomalies": graham_anomalies,
                        "min_shift_duration_for_sla_by_start": min_dur_sla,
                        "min_shift_duration_for_zero_carryover_by_start": min_dur_zero,
                        "policy": pol,
                        "receipt_delta": delta,
                        "review_minutes_per_item": rate,
                    }
                )

    # Policy dominance per (receipt_delta, review_minutes_per_item, shift_start, shift_duration).
    policy_divergence_cells: list[dict[str, Any]] = []
    evaluated_configs = 0
    for delta in receipt_deltas:
        for rate in review_minutes:
            for start in shift_starts:
                for dur in shift_durations:
                    evaluated_configs += 1
                    if len(policies) < 2:
                        continue
                    by_pol = {pol: cell_map[(delta, rate, start, dur, pol)] for pol in policies}
                    untriaged_vals = {
                        pol: int(by_pol[pol]["untriaged_persistent_count"]) for pol in policies
                    }
                    churn_vals = {
                        pol: int(by_pol[pol]["triaged_transient_churn_count"]) for pol in policies
                    }
                    wait_vals = {
                        pol: by_pol[pol]["max_triage_wait_minutes"] for pol in policies
                    }

                    diverging: list[str] = []
                    if len(set(untriaged_vals.values())) > 1:
                        diverging.append("untriaged_persistent_count")
                    if len(set(churn_vals.values())) > 1:
                        diverging.append("triaged_transient_churn_count")
                    if len(set(wait_vals.values())) > 1:
                        diverging.append("max_triage_wait_minutes")
                    if not diverging:
                        continue
                    diverging.sort()

                    min_untriaged = min(untriaged_vals.values())
                    min_churn = min(churn_vals.values())
                    finite_waits = [int(w) for w in wait_vals.values() if w is not None]
                    if finite_waits:
                        min_wait = min(finite_waits)
                        best_wait_pols = [
                            pol
                            for pol in policies
                            if wait_vals[pol] is not None and int(wait_vals[pol]) == min_wait
                        ]
                    else:
                        best_wait_pols = []

                    policy_divergence_cells.append(
                        {
                            "best_policies_by_metric": {
                                "max_triage_wait_minutes": best_wait_pols,
                                "triaged_transient_churn_count": [
                                    pol for pol in policies if churn_vals[pol] == min_churn
                                ],
                                "untriaged_persistent_count": [
                                    pol
                                    for pol in policies
                                    if untriaged_vals[pol] == min_untriaged
                                ],
                            },
                            "diverging_metrics": diverging,
                            "metrics_by_policy": {
                                pol: {
                                    "max_triage_wait_minutes": by_pol[pol][
                                        "max_triage_wait_minutes"
                                    ],
                                    "sla_satisfied": by_pol[pol]["sla_satisfied"],
                                    "triaged_transient_churn_count": int(
                                        by_pol[pol]["triaged_transient_churn_count"]
                                    ),
                                    "untriaged_persistent_count": int(
                                        by_pol[pol]["untriaged_persistent_count"]
                                    ),
                                }
                                for pol in policies
                            },
                            "receipt_delta": delta,
                            "review_minutes_per_item": rate,
                            "shift_duration": dur,
                            "shift_start": start,
                        }
                    )

    policy_dominance = {
        "evaluated_configurations": evaluated_configs,
        "policy_divergence_cell_count": len(policy_divergence_cells),
        "policy_divergence_cells": policy_divergence_cells,
    }

    # Review-rate Graham anomalies: faster review_minutes_small < review_minutes_large strictly worsens metrics.
    review_rate_anomalies: list[dict[str, Any]] = []
    if len(review_minutes) >= 2:
        for delta in receipt_deltas:
            for pol in policies:
                for start in shift_starts:
                    for dur in shift_durations:
                        for idx in range(len(review_minutes) - 1):
                            r_small = review_minutes[idx]
                            r_large = review_minutes[idx + 1]
                            c_small = cell_map[(delta, r_small, start, dur, pol)]
                            c_large = cell_map[(delta, r_large, start, dur, pol)]
                            worsened = _worsened_metrics(c_large, c_small)
                            if worsened:
                                review_rate_anomalies.append(
                                    {
                                        "metrics_worsened": worsened,
                                        "policy": pol,
                                        "receipt_delta": delta,
                                        "review_minutes_large": r_large,
                                        "review_minutes_small": r_small,
                                        "shift_duration": dur,
                                        "shift_start": start,
                                        "values_at_review_minutes_large": _metric_snapshot(
                                            c_large
                                        ),
                                        "values_at_review_minutes_small": _metric_snapshot(
                                            c_small
                                        ),
                                    }
                                )

    return frontiers, policy_dominance, review_rate_anomalies


def _build_cell_record(
    *,
    outcomes: Sequence[dict[str, Any]],
    triage_slots: Sequence[dict[str, Any]],
    audit_horizon_queues: dict[str, set[str]],
    intervals_by_key: dict[tuple[str, str], list[dict[str, Any]]],
    receipt_delta: int,
    review_minutes_per_item: int,
    shift_start: int,
    shift_duration: int,
    policy: str,
    sla_max_wait: int | None,
) -> dict[str, Any]:
    """Build and verify one exact cell summary (per-scenario or document-wide)."""
    triaged_persistent = 0
    triaged_transient = 0
    untriaged_persistent = 0
    organically_cleared = 0
    never_queued = 0
    auto_cleared = 0

    for row in outcomes:
        out = str(row["outcome"])
        sc_id = str(row["scenario_id"])
        jid = str(row["job_id"])
        in_live_queue = jid in audit_horizon_queues[sc_id]
        if out == review_triage.OUTCOME_TRIAGED_PERSISTENT:
            triaged_persistent += 1
            if not in_live_queue:
                auto_cleared += 1
        elif out == review_triage.OUTCOME_TRIAGED_TRANSIENT_CHURN:
            triaged_transient += 1
            if in_live_queue:
                raise ValidationError(
                    f"horizon queue parity mismatch for transient job {sc_id}/{jid}"
                )
        elif out == review_triage.OUTCOME_UNTRIAGED_PERSISTENT:
            untriaged_persistent += 1
            if not in_live_queue:
                auto_cleared += 1
        elif out == review_triage.OUTCOME_ORGANICALLY_CLEARED:
            organically_cleared += 1
            if in_live_queue:
                raise ValidationError(
                    f"horizon queue parity mismatch for cleared job {sc_id}/{jid}"
                )
        elif out == review_triage.OUTCOME_NEVER_QUEUED:
            never_queued += 1
            if in_live_queue:
                raise ValidationError(
                    f"horizon queue parity mismatch for never-queued job {sc_id}/{jid}"
                )
        else:
            raise ValidationError(f"unexpected triage outcome {out!r} for {sc_id}/{jid}")

    total_jobs = len(outcomes)
    ever_queued = total_jobs - never_queued
    conservation_exact = (
        triaged_persistent + triaged_transient + untriaged_persistent + organically_cleared
        == ever_queued
        and ever_queued + never_queued == total_jobs
        and triaged_persistent + triaged_transient == len(triage_slots)
    )
    if not conservation_exact or auto_cleared != 0:
        raise ValidationError(
            f"cell invariant failure at delta={receipt_delta} rate={review_minutes_per_item} "
            f"shift=[{shift_start},{shift_start + shift_duration}) policy={policy}"
        )

    total_triage_min = len(triage_slots) * review_minutes_per_item
    if total_triage_min > shift_duration:
        raise ValidationError(
            f"triage minutes {total_triage_min} exceed shift duration {shift_duration}"
        )
    util_ratio = _round_fraction(Fraction(total_triage_min, shift_duration), 4)
    max_wait = _compute_max_triage_wait(
        triage_slots=triage_slots,
        untriaged_persistent_count=untriaged_persistent,
        intervals_by_key=intervals_by_key,
    )
    if sla_max_wait is None:
        sla_sat: bool | None = None
    else:
        sla_sat = (
            untriaged_persistent == 0
            and max_wait is not None
            and max_wait <= sla_max_wait
        )

    return {
        "audit_py_auto_cleared_count": auto_cleared,
        "conservation_jobs_exact": conservation_exact,
        "ever_queued_job_count": ever_queued,
        "max_triage_wait_minutes": max_wait,
        "never_queued_job_count": never_queued,
        "organically_cleared_without_triage_count": organically_cleared,
        "policy": policy,
        "receipt_delta": receipt_delta,
        "review_minutes_per_item": review_minutes_per_item,
        "shift_duration": shift_duration,
        "shift_end": shift_start + shift_duration,
        "shift_start": shift_start,
        "shift_utilization_ratio": util_ratio,
        "sla_satisfied": sla_sat,
        "total_jobs": total_jobs,
        "total_triage_minutes": total_triage_min,
        "triaged_persistent_count": triaged_persistent,
        "triaged_transient_churn_count": triaged_transient,
        "untriaged_persistent_count": untriaged_persistent,
    }


def sweep_document(
    doc: dict[str, Any],
    *,
    shift_starts: Sequence[int],
    shift_durations: Sequence[int],
    review_minutes: Sequence[int],
    receipt_deltas: Sequence[int] = (0,),
    sla_max_wait: int | None = None,
    policies: Sequence[str] = review_triage.POLICIES,
    horizon: int | None = None,
    receipt_scope: str = queue_lifecycle.LATENCY_SCOPE_ALL_RECORDED,
    input_name: str = "in-memory-handoffs.json",
    input_sha256: str | None = None,
    input_bytes: int | None = None,
    max_output_bytes: int | None = None,
) -> dict[str, Any]:
    """Sweep a staffing-envelope parameter grid over a validated ``synthetic-aerial-handoffs/1`` doc."""
    clean_starts = _validate_unique_int_sequence(
        shift_starts, name="shift_starts", low=0, high=audit.MAX_MINUTE
    )
    clean_durations = _validate_unique_int_sequence(
        shift_durations, name="shift_durations", low=1, high=audit.MAX_MINUTE
    )
    clean_rates = _validate_unique_int_sequence(
        review_minutes,
        name="review_minutes",
        low=MIN_REVIEW_MINUTES,
        high=MAX_REVIEW_MINUTES,
    )
    clean_deltas = _validate_unique_int_sequence(
        receipt_deltas, name="receipt_deltas", low=0, high=audit.MAX_MINUTE
    )
    clean_policies = _validate_policies(policies)
    clean_sla = (
        None
        if sla_max_wait is None
        else _validate_int_in_range(sla_max_wait, "sla_max_wait", 0, audit.MAX_MINUTE)
    )
    clean_horizon = (
        None
        if horizon is None
        else _validate_int_in_range(horizon, "horizon", 0, audit.MAX_MINUTE)
    )
    if (
        not isinstance(receipt_scope, str)
        or receipt_scope not in queue_lifecycle.LATENCY_SCOPES
    ):
        raise UsageError(
            f"receipt_scope must be one of: {', '.join(queue_lifecycle.LATENCY_SCOPES)}"
        )
    clean_name = cli_hygiene.validate_input_name(
        input_name, field="input_name", error_cls=UsageError
    )
    if input_sha256 is not None:
        input_sha256 = _validate_sha256_hex(input_sha256, "input_sha256")
    if input_bytes is not None and (type(input_bytes) is not int or input_bytes < 0):
        raise UsageError("input_bytes must be a non-negative integer")
    if max_output_bytes is not None:
        max_output_bytes = _validate_max_output_bytes(max_output_bytes, allow_zero=True)

    max_shift_end = clean_starts[-1] + clean_durations[-1]
    if max_shift_end > audit.MAX_MINUTE:
        raise UsageError(
            f"shift window [{clean_starts[-1]}, {max_shift_end}) exceeds audit.MAX_MINUTE "
            f"({audit.MAX_MINUTE})"
        )
    if clean_horizon is not None and max_shift_end > clean_horizon:
        raise UsageError(
            f"shift end_minute {max_shift_end} exceeds explicit horizon {clean_horizon}"
        )

    grid_cell_count = (
        len(clean_deltas)
        * len(clean_rates)
        * len(clean_starts)
        * len(clean_durations)
        * len(clean_policies)
    )
    if grid_cell_count > MAX_GRID_CELLS:
        raise UsageError(
            f"requested sweep grid has {grid_cell_count} cells, exceeding MAX_GRID_CELLS "
            f"({MAX_GRID_CELLS})"
        )

    try:
        audit.validate_document(doc)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValidationError(str(exc)) from exc

    scenario_ids = [str(sc["id"]) for sc in doc["scenarios"]]
    scenario_cell_count = grid_cell_count * len(scenario_ids)
    if scenario_cell_count > MAX_SCENARIO_CELLS:
        raise UsageError(
            f"requested sweep has {scenario_cell_count} scenario cells "
            f"({grid_cell_count} grid cells x {len(scenario_ids)} scenarios), "
            f"exceeding MAX_SCENARIO_CELLS ({MAX_SCENARIO_CELLS})"
        )
    if max_output_bytes is not None:
        # Strict conservative lower bound: each cell inside JSON arrays serializes to > 700 bytes.
        min_est_bytes = grid_cell_count * (1 + len(scenario_ids)) * MIN_CELL_JSON_BYTES
        if min_est_bytes > max_output_bytes:
            raise OutputLimitError(
                f"staffing envelope output exceeds the {max_output_bytes}-byte output limit "
                f"(estimated {grid_cell_count} grid cells exceed {max_output_bytes} bytes)"
            )

    if input_sha256 is None or input_bytes is None:
        raw_doc = canonical_json_bytes(doc)
        if input_sha256 is None:
            input_sha256 = hashlib.sha256(raw_doc).hexdigest()
        if input_bytes is None:
            input_bytes = len(raw_doc)

    # Eagerly validate max receipt shift so >10080 fails closed before any heavy work.
    shifted_docs: dict[int, dict[str, Any]] = {}
    max_delta = clean_deltas[-1]
    if max_delta > 0:
        max_shifted, _, _ = _shift_receipts_strict(doc, delta=max_delta, scope=receipt_scope)
        shifted_docs[max_delta] = max_shifted
    for delta in clean_deltas:
        if delta == 0:
            shifted_docs[0] = doc
        elif delta not in shifted_docs:
            s_doc, _, _ = _shift_receipts_strict(doc, delta=delta, scope=receipt_scope)
            shifted_docs[delta] = s_doc

    max_steady_state = max(
        queue_lifecycle.compute_steady_state_minute(shifted_docs[d]) for d in clean_deltas
    )
    resolved_horizon = (
        clean_horizon if clean_horizon is not None else max(max_steady_state, max_shift_end)
    )

    # Precompute lightweight O(N + E) context once per receipt_delta (no O(N^2) transitive DAG or per-cell disk I/O).
    contexts_by_delta: dict[int, dict[str, Any]] = {}
    single_interval_ok = True
    for delta in clean_deltas:
        ctx = _prepare_document_triage_context(shifted_docs[delta], horizon=resolved_horizon)
        if not ctx["single_interval_ok"]:
            single_interval_ok = False
        contexts_by_delta[delta] = ctx

    doc_cells: list[dict[str, Any]] = []
    sc_cells_map: dict[str, list[dict[str, Any]]] = {sc_id: [] for sc_id in scenario_ids}
    total_auto_cleared = 0

    for delta in clean_deltas:
        s_doc = shifted_docs[delta]
        ctx = contexts_by_delta[delta]
        all_jobs = ctx["all_jobs"]
        causal_models = ctx["causal_models"]
        timeline = ctx["timeline"]
        imap = ctx["intervals_by_key"]
        h_queues = ctx["audit_horizon_queues"]
        for rate in clean_rates:
            for start in clean_starts:
                for dur in clean_durations:
                    clean_shifts = review_triage.normalize_shifts(
                        [("shift-01", start, start + dur)]
                    )
                    for pol in clean_policies:
                        try:
                            sim = review_triage.run_single_policy_simulation(
                                all_jobs=all_jobs,
                                causal_models=causal_models,
                                timeline=timeline,
                                shifts=clean_shifts,
                                review_minutes_per_item=rate,
                                policy=pol,
                                horizon=resolved_horizon,
                                audit_horizon_queues=h_queues,
                            )
                        except review_triage.ValidationError as exc:
                            raise ValidationError(str(exc)) from exc
                        except review_triage.UsageError as exc:
                            raise UsageError(str(exc)) from exc
                        outcomes = sim["job_outcomes"]
                        schedule = sim["triage_schedule"]
                        doc_cell = _build_cell_record(
                            outcomes=outcomes,
                            triage_slots=schedule,
                            audit_horizon_queues=h_queues,
                            intervals_by_key=imap,
                            receipt_delta=delta,
                            review_minutes_per_item=rate,
                            shift_start=start,
                            shift_duration=dur,
                            policy=pol,
                            sla_max_wait=clean_sla,
                        )
                        total_auto_cleared += int(doc_cell["audit_py_auto_cleared_count"])
                        doc_cells.append(doc_cell)

                        # Partition outcomes and schedule by scenario in a single O(J) pass.
                        outcomes_by_sc: dict[str, list[dict[str, Any]]] = {
                            sc_id: [] for sc_id in scenario_ids
                        }
                        for row in outcomes:
                            outcomes_by_sc[str(row["scenario_id"])].append(row)
                        slots_by_sc: dict[str, list[dict[str, Any]]] = {
                            sc_id: [] for sc_id in scenario_ids
                        }
                        for slot in schedule:
                            slots_by_sc[str(slot["scenario_id"])].append(slot)

                        for sc_id in scenario_ids:
                            sc_cell = _build_cell_record(
                                outcomes=outcomes_by_sc[sc_id],
                                triage_slots=slots_by_sc[sc_id],
                                audit_horizon_queues=h_queues,
                                intervals_by_key=imap,
                                receipt_delta=delta,
                                review_minutes_per_item=rate,
                                shift_start=start,
                                shift_duration=dur,
                                policy=pol,
                                sla_max_wait=clean_sla,
                            )
                            total_auto_cleared += int(sc_cell["audit_py_auto_cleared_count"])
                            sc_cells_map[sc_id].append(sc_cell)

        # Post-sweep non-mutation re-verification against unmodified audit.py.
        post_queues = {
            str(rep["scenario"]): set(rep["review_queue"])
            for rep in audit.audit_document(s_doc, as_of=resolved_horizon)
        }
        if post_queues != h_queues:
            raise ValidationError("post-sweep audit.py review queues drifted unexpectedly")

    doc_frontiers, doc_dominance, doc_rate_anomalies = _aggregate_frontiers_and_dominance(
        cells=doc_cells,
        receipt_deltas=clean_deltas,
        review_minutes=clean_rates,
        shift_starts=clean_starts,
        shift_durations=clean_durations,
        policies=clean_policies,
        sla_max_wait=clean_sla,
    )

    scenario_reports: list[dict[str, Any]] = []
    sc_graham_total = 0
    sc_div_total = 0
    sc_rate_anom_total = 0
    for sc_id in scenario_ids:
        sc_frontiers, sc_dominance, sc_rate_anoms = _aggregate_frontiers_and_dominance(
            cells=sc_cells_map[sc_id],
            receipt_deltas=clean_deltas,
            review_minutes=clean_rates,
            shift_starts=clean_starts,
            shift_durations=clean_durations,
            policies=clean_policies,
            sla_max_wait=clean_sla,
        )
        sc_graham_total += sum(len(f["graham_anomalies"]) for f in sc_frontiers)
        sc_div_total += int(sc_dominance["policy_divergence_cell_count"])
        sc_rate_anom_total += len(sc_rate_anoms)
        scenario_reports.append(
            {
                "cells": sc_cells_map[sc_id],
                "frontiers": sc_frontiers,
                "policy_dominance": sc_dominance,
                "review_rate_graham_anomalies": sc_rate_anoms,
                "scenario_id": sc_id,
            }
        )

    doc_graham_total = sum(len(f["graham_anomalies"]) for f in doc_frontiers)

    return {
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "document": {
            "cells": doc_cells,
            "frontiers": doc_frontiers,
            "policy_dominance": doc_dominance,
            "review_rate_graham_anomalies": doc_rate_anomalies,
        },
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": _generator_sha256(),
            "version": GENERATOR_VERSION,
        },
        "input": {
            "bytes": input_bytes,
            "name": clean_name,
            "sha256": input_sha256,
        },
        "invariants": {
            "all_cells_four_way_job_conservation_exact": True,
            "all_cells_zero_audit_py_auto_clear": total_auto_cleared == 0,
            "audit_py_single_interval_contiguity_verified": single_interval_ok,
            "common_horizon_enforced": True,
            "receipt_shifting_never_clamps_above_max_minute": True,
            "software_auto_clears_unconfirmed_or_overdue": False,
            "zero_fabricated_receipts": True,
        },
        "notes": list(NOTES),
        "parameters": {
            "grid_cell_count": grid_cell_count,
            "horizon_minute": resolved_horizon,
            "horizon_truncates_events": resolved_horizon < max_steady_state,
            "max_grid_cells": MAX_GRID_CELLS,
            "max_scenario_cells": MAX_SCENARIO_CELLS,
            "max_steady_state_minute": max_steady_state,
            "policies": list(clean_policies),
            "receipt_deltas": list(clean_deltas),
            "receipt_scope": receipt_scope,
            "review_minutes": list(clean_rates),
            "shift_durations": list(clean_durations),
            "shift_starts": list(clean_starts),
            "sla_max_wait": clean_sla,
        },
        "scenarios": scenario_reports,
        "schema": SCHEMA_ENVELOPE,
        "summary": {
            "audit_py_auto_cleared_total": total_auto_cleared,
            "document_graham_anomaly_count": doc_graham_total,
            "document_policy_divergence_cell_count": int(
                doc_dominance["policy_divergence_cell_count"]
            ),
            "document_review_rate_graham_anomaly_count": len(doc_rate_anomalies),
            "evaluated_scenario_cell_count": grid_cell_count * len(scenario_ids),
            "grid_cell_count": grid_cell_count,
            "scenario_count": len(scenario_ids),
            "scenario_graham_anomaly_count": sc_graham_total,
            "scenario_policy_divergence_cell_count": sc_div_total,
            "scenario_review_rate_graham_anomaly_count": sc_rate_anom_total,
        },
        **FAIL_CLOSED_FLAGS,
    }


def verify_wait_times_against_audit(
    doc: dict[str, Any],
    *,
    shift_start: int,
    shift_duration: int,
    review_minutes_per_item: int,
    policy: str,
    horizon: int,
) -> list[str]:
    """Cross-verify ``active_queue_entry_minute`` and ``max_triage_wait_minutes`` minute-by-minute against ``audit.py``."""
    clean_start = _validate_int_in_range(shift_start, "shift_start", 0, audit.MAX_MINUTE)
    clean_dur = _validate_int_in_range(shift_duration, "shift_duration", 1, audit.MAX_MINUTE)
    clean_rate = _validate_int_in_range(
        review_minutes_per_item,
        "review_minutes_per_item",
        MIN_REVIEW_MINUTES,
        MAX_REVIEW_MINUTES,
    )
    if not isinstance(policy, str) or policy not in review_triage.POLICIES:
        raise UsageError(f"policy must be one of: {', '.join(review_triage.POLICIES)}")
    clean_horizon = _validate_int_in_range(horizon, "horizon", 0, audit.MAX_MINUTE)
    shift_end = clean_start + clean_dur
    if shift_end > audit.MAX_MINUTE:
        raise UsageError(
            f"shift window [{clean_start}, {shift_end}) exceeds audit.MAX_MINUTE ({audit.MAX_MINUTE})"
        )
    if shift_end > clean_horizon:
        raise UsageError(f"shift end_minute {shift_end} exceeds explicit horizon {clean_horizon}")

    try:
        audit.validate_document(doc)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValidationError(str(exc)) from exc

    errors: list[str] = []
    ctx = _prepare_document_triage_context(doc, horizon=clean_horizon)
    clean_shifts = review_triage.normalize_shifts([("shift-01", clean_start, shift_end)])
    sim = review_triage.run_single_policy_simulation(
        all_jobs=ctx["all_jobs"],
        causal_models=ctx["causal_models"],
        timeline=ctx["timeline"],
        shifts=clean_shifts,
        review_minutes_per_item=clean_rate,
        policy=policy,
        horizon=clean_horizon,
        audit_horizon_queues=ctx["audit_horizon_queues"],
    )
    imap = ctx["intervals_by_key"]

    queues_by_min: list[dict[str, set[str]]] = [
        {
            str(rep["scenario"]): set(rep["review_queue"])
            for rep in audit.audit_document(doc, as_of=t)
        }
        for t in range(0, clean_horizon + 1)
    ]

    bf_waits: list[int] = []
    for slot in sim["triage_schedule"]:
        sc_id = str(slot["scenario_id"])
        jid = str(slot["job_id"])
        t_start = int(slot["triage_start_minute"])
        if jid not in queues_by_min[t_start][sc_id]:
            errors.append(f"{sc_id}/{jid}: not in audit.py review_queue at triage_start {t_start}")
            continue
        bf_entry = t_start
        while bf_entry > 0 and jid in queues_by_min[bf_entry - 1][sc_id]:
            bf_entry -= 1
        try:
            computed_entry = active_queue_entry_minute(imap[(sc_id, jid)], t_start)
        except ValidationError as exc:
            errors.append(f"{sc_id}/{jid}: {exc}")
            continue
        if computed_entry != bf_entry:
            errors.append(
                f"{sc_id}/{jid}@{t_start}: active_queue_entry_minute {computed_entry} != brute-force {bf_entry}"
            )
        bf_waits.append(t_start - bf_entry)

    untriaged = int(sim["summary"]["untriaged_persistent_count"])
    bf_max = None if untriaged > 0 else (max(bf_waits) if bf_waits else 0)
    computed_max = _compute_max_triage_wait(
        triage_slots=sim["triage_schedule"],
        untriaged_persistent_count=untriaged,
        intervals_by_key=imap,
    )
    if computed_max != bf_max:
        errors.append(f"max_triage_wait_minutes {computed_max!r} != brute-force {bf_max!r}")
    return errors


def _extract_s007_expected(s007_audit_doc: Any) -> dict[str, int]:
    """Strictly validate and extract expected baseline integers from ``s007_audit_doc``."""
    if not isinstance(s007_audit_doc, dict):
        raise ValidationError("s007_audit_doc must be a JSON object")
    section = s007_audit_doc.get("multiday_3day_storm_recovery_audit")
    if not isinstance(section, dict):
        raise ValidationError("s007_audit_doc missing multiday_3day_storm_recovery_audit object")
    days = section.get("day_by_day_recovery")
    if not isinstance(days, list) or len(days) < 3:
        raise ValidationError("s007_audit_doc day_by_day_recovery must list at least 3 days")
    for idx in range(3):
        if not isinstance(days[idx], dict):
            raise ValidationError(f"s007_audit_doc day_by_day_recovery[{idx}] must be an object")

    def _req_int(mapping: dict[str, Any], key: str, label: str) -> int:
        if key not in mapping:
            raise ValidationError(f"s007_audit_doc missing {label}.{key}")
        val = mapping[key]
        if type(val) is not int or val < 0:
            raise ValidationError(f"s007_audit_doc {label}.{key} must be a non-negative integer")
        return val

    return {
        "d1_carryover_out": _req_int(days[0], "carryover_out_count", "day_by_day_recovery[0]"),
        "d1_total_min": _req_int(days[0], "crew_review_minutes_total", "day_by_day_recovery[0]"),
        "d2_carryover_out": _req_int(days[1], "carryover_out_count", "day_by_day_recovery[1]"),
        "d2_total_min": _req_int(days[1], "crew_review_minutes_total", "day_by_day_recovery[1]"),
        "d3_carryover_out": _req_int(days[2], "carryover_out_count", "day_by_day_recovery[2]"),
        "d3_evening_min": _req_int(
            days[2], "crew_review_minutes_evening", "day_by_day_recovery[2]"
        ),
        "d3_morning_min": _req_int(
            days[2], "crew_review_minutes_morning", "day_by_day_recovery[2]"
        ),
        "peak_day_min": _req_int(
            section, "peak_crew_review_minutes_per_day", "multiday_3day_storm_recovery_audit"
        ),
        "total_72h_min": _req_int(
            section, "total_crew_review_minutes_72h", "multiday_3day_storm_recovery_audit"
        ),
    }


def evaluate_settlement_007_envelope(
    handoffs_doc: dict[str, Any],
    s007_audit_doc: dict[str, Any],
    *,
    review_minutes: Sequence[int] = S007_ENVELOPE_REVIEW_MINUTES,
    daily_capacities: Sequence[int] = S007_ENVELOPE_DAILY_CAPACITIES,
    policies: Sequence[str] = review_triage.POLICIES,
) -> dict[str, Any]:
    """Evaluate multi-day ``settlement-007`` 72h recovery carryover parity and daily-capacity envelope."""
    clean_rates = _validate_unique_int_sequence(
        review_minutes,
        name="review_minutes",
        low=MIN_REVIEW_MINUTES,
        high=MAX_REVIEW_MINUTES,
    )
    clean_caps = _validate_unique_int_sequence(
        daily_capacities,
        name="daily_capacities",
        low=1,
        high=S007_MAX_EVENING_CAPACITY,
    )
    clean_policies = _validate_policies(policies)
    total_cells = len(clean_rates) * len(clean_caps) * len(clean_policies)
    if total_cells > MAX_GRID_CELLS:
        raise UsageError(
            f"settlement-007 envelope grid has {total_cells} cells, exceeding MAX_GRID_CELLS "
            f"({MAX_GRID_CELLS})"
        )

    try:
        audit.validate_document(handoffs_doc)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValidationError(str(exc)) from exc
    exp = _extract_s007_expected(s007_audit_doc)
    try:
        doc_72h, _ = s007_audit.build_72h_multiday_handoffs_document(handoffs_doc)
        audit.validate_document(doc_72h)
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise ValidationError(f"failed to construct settlement-007 72h document: {exc}") from exc

    horizon_72h = s007_audit.HORIZON_MINUTES
    ctx_72h = _prepare_document_triage_context(doc_72h, horizon=horizon_72h)
    imap_72h = ctx_72h["intervals_by_key"]
    h_queues_72h = ctx_72h["audit_horizon_queues"]
    baseline_shifts = review_triage.normalize_shifts(review_triage.S007_REVIEW_SHIFTS)

    def _storm_overlap(schedule: Sequence[dict[str, Any]]) -> int:
        return sum(
            s007_audit.interval_overlap_minutes(
                int(slot["triage_start_minute"]),
                int(slot["triage_end_minute"]),
                s_start,
                s_end,
            )
            for slot in schedule
            for s_start, s_end in S007_STORM_WINDOWS
        )

    # 1. Canonical baseline 4-shift parity check at R=10 across all policies.
    baseline_by_policy: dict[str, dict[str, Any]] = {}
    baseline_parity_ok = True
    for pol in clean_policies:
        base_sim = review_triage.run_single_policy_simulation(
            all_jobs=ctx_72h["all_jobs"],
            causal_models=ctx_72h["causal_models"],
            timeline=ctx_72h["timeline"],
            shifts=baseline_shifts,
            review_minutes_per_item=10,
            policy=pol,
            horizon=horizon_72h,
            audit_horizon_queues=h_queues_72h,
        )
        sh = {str(s["label"]): s for s in base_sim["shift_reports"]}
        d1_min = int(sh["d1-evening"]["triage_minutes"])
        d2_min = int(sh["d2-evening"]["triage_minutes"])
        d3_morn_min = int(sh["d3-morning"]["triage_minutes"])
        d3_eve_min = int(sh["d3-evening"]["triage_minutes"])
        d3_total = d3_morn_min + d3_eve_min
        d1_co = int(sh["d1-evening"]["active_untriaged_at_shift_end"])
        d2_co = int(sh["d2-evening"]["active_untriaged_at_shift_end"])
        d3_morn_co = int(sh["d3-morning"]["active_untriaged_at_shift_end"])
        d3_co = int(sh["d3-evening"]["active_untriaged_at_shift_end"])
        overlap = _storm_overlap(base_sim["triage_schedule"])
        max_wait = _compute_max_triage_wait(
            triage_slots=base_sim["triage_schedule"],
            untriaged_persistent_count=int(base_sim["summary"]["untriaged_persistent_count"]),
            intervals_by_key=imap_72h,
        )
        pol_ok = (
            d1_min == exp["d1_total_min"]
            and d2_min == exp["d2_total_min"]
            and d3_morn_min == exp["d3_morning_min"]
            and d3_eve_min == exp["d3_evening_min"]
            and d3_total == exp["peak_day_min"]
            and d1_co == exp["d1_carryover_out"]
            and d2_co == exp["d2_carryover_out"]
            and d3_morn_co == 0
            and d3_co == exp["d3_carryover_out"]
            and int(base_sim["summary"]["total_triage_minutes"]) == exp["total_72h_min"]
            and int(base_sim["summary"]["triaged_persistent_count"]) == 9
            and int(base_sim["summary"]["triaged_transient_churn_count"]) == 0
            and int(base_sim["summary"]["organically_cleared_without_triage_count"]) == 3
            and int(base_sim["summary"]["untriaged_persistent_count"]) == 0
            and int(base_sim["summary"]["audit_auto_cleared_count"]) == 0
            and overlap == 0
        )
        if not pol_ok:
            baseline_parity_ok = False
        baseline_by_policy[pol] = {
            "audit_py_auto_cleared_count": int(base_sim["summary"]["audit_auto_cleared_count"]),
            "day1_carryover_out": d1_co,
            "day1_review_minutes": d1_min,
            "day2_carryover_out": d2_co,
            "day2_review_minutes": d2_min,
            "day3_carryover_out": d3_co,
            "day3_evening_review_minutes": d3_eve_min,
            "day3_morning_carryover_out": d3_morn_co,
            "day3_morning_review_minutes": d3_morn_min,
            "day3_review_minutes": d3_total,
            "max_triage_wait_minutes": max_wait,
            "organically_cleared_without_triage_count": int(
                base_sim["summary"]["organically_cleared_without_triage_count"]
            ),
            "parity_verified": pol_ok,
            "storm_overlap_minutes": overlap,
            "total_review_minutes_72h": int(base_sim["summary"]["total_triage_minutes"]),
            "triaged_persistent_count": int(base_sim["summary"]["triaged_persistent_count"]),
            "triaged_transient_churn_count": int(
                base_sim["summary"]["triaged_transient_churn_count"]
            ),
            "untriaged_persistent_count": int(base_sim["summary"]["untriaged_persistent_count"]),
        }

    ref_pol = (
        review_triage.POLICY_AUDIT_QUEUE_ORDER
        if review_triage.POLICY_AUDIT_QUEUE_ORDER in baseline_by_policy
        else clean_policies[0]
    )
    baseline_parity = dict(baseline_by_policy[ref_pol])
    baseline_parity["all_policies_parity_verified"] = baseline_parity_ok
    baseline_parity["by_policy"] = baseline_by_policy

    # 2. Uniform 3-day storm-free evening capacity sweep across rates x daily_capacities x policies.
    cells: list[dict[str, Any]] = []
    auto_cleared_total = 0
    storm_overlap_total = 0
    for rate in clean_rates:
        for cap in clean_caps:
            clean_shifts = review_triage.normalize_shifts(
                [(lbl, start, start + cap) for lbl, start in S007_EVENING_STARTS]
            )
            for pol in clean_policies:
                sim = review_triage.run_single_policy_simulation(
                    all_jobs=ctx_72h["all_jobs"],
                    causal_models=ctx_72h["causal_models"],
                    timeline=ctx_72h["timeline"],
                    shifts=clean_shifts,
                    review_minutes_per_item=rate,
                    policy=pol,
                    horizon=horizon_72h,
                    audit_horizon_queues=h_queues_72h,
                )
                sh = {str(s["label"]): s for s in sim["shift_reports"]}
                overlap = _storm_overlap(sim["triage_schedule"])
                storm_overlap_total += overlap

                # Independently verify non-auto-clear and 4-way conservation against audit.py.
                auto_cleared = 0
                for row in sim["job_outcomes"]:
                    out = str(row["outcome"])
                    in_q = str(row["job_id"]) in h_queues_72h[str(row["scenario_id"])]
                    if (
                        out
                        in (
                            review_triage.OUTCOME_TRIAGED_PERSISTENT,
                            review_triage.OUTCOME_UNTRIAGED_PERSISTENT,
                        )
                        and not in_q
                    ):
                        auto_cleared += 1
                if auto_cleared != 0 or not sim["invariants"]["conservation_jobs_exact"]:
                    raise ValidationError(
                        f"settlement-007 envelope invariant failure at R={rate} C={cap} pol={pol}"
                    )
                auto_cleared_total += auto_cleared

                s = sim["summary"]
                max_wait = _compute_max_triage_wait(
                    triage_slots=sim["triage_schedule"],
                    untriaged_persistent_count=int(s["untriaged_persistent_count"]),
                    intervals_by_key=imap_72h,
                )
                total_cap_72h = cap * len(S007_EVENING_STARTS)
                cells.append(
                    {
                        "audit_py_auto_cleared_count": auto_cleared,
                        "conservation_jobs_exact": True,
                        "daily_capacity_minutes": cap,
                        "day1_carryover_out": int(sh["d1-evening"]["active_untriaged_at_shift_end"]),
                        "day1_triage_minutes": int(sh["d1-evening"]["triage_minutes"]),
                        "day2_carryover_out": int(sh["d2-evening"]["active_untriaged_at_shift_end"]),
                        "day2_triage_minutes": int(sh["d2-evening"]["triage_minutes"]),
                        "day3_carryover_out": int(sh["d3-evening"]["active_untriaged_at_shift_end"]),
                        "day3_triage_minutes": int(sh["d3-evening"]["triage_minutes"]),
                        "max_triage_wait_minutes": max_wait,
                        "organically_cleared_without_triage_count": int(
                            s["organically_cleared_without_triage_count"]
                        ),
                        "policy": pol,
                        "review_minutes_per_item": rate,
                        "shift_utilization_ratio": _round_fraction(
                            Fraction(int(s["total_triage_minutes"]), total_cap_72h), 4
                        ),
                        "storm_overlap_minutes": overlap,
                        "total_triage_minutes": int(s["total_triage_minutes"]),
                        "triaged_persistent_count": int(s["triaged_persistent_count"]),
                        "triaged_transient_churn_count": int(s["triaged_transient_churn_count"]),
                        "untriaged_persistent_count": int(s["untriaged_persistent_count"]),
                    }
                )

    frontiers: list[dict[str, Any]] = []
    for rate in clean_rates:
        for pol in clean_policies:
            sub = [
                c
                for c in cells
                if int(c["review_minutes_per_item"]) == rate and str(c["policy"]) == pol
            ]
            zero_d2_d3 = [
                c
                for c in sub
                if int(c["day1_carryover_out"]) == 0
                and int(c["day2_carryover_out"]) == 0
                and int(c["day3_carryover_out"]) == 0
                and int(c["untriaged_persistent_count"]) == 0
            ]
            zero_horizon = [c for c in sub if int(c["untriaged_persistent_count"]) == 0]
            min_d2_d3_cap = int(zero_d2_d3[0]["daily_capacity_minutes"]) if zero_d2_d3 else None
            wait_at_min = zero_d2_d3[0]["max_triage_wait_minutes"] if zero_d2_d3 else None
            min_horizon_cap = (
                int(zero_horizon[0]["daily_capacity_minutes"]) if zero_horizon else None
            )
            frontiers.append(
                {
                    "max_triage_wait_at_min_zero_carryover_capacity": wait_at_min,
                    "min_daily_capacity_for_zero_day2_and_day3_carryover": min_d2_d3_cap,
                    "min_daily_capacity_for_zero_horizon_carryover": min_horizon_cap,
                    "policy": pol,
                    "review_minutes_per_item": rate,
                }
            )

    return {
        "baseline_parity": baseline_parity,
        "cells": cells,
        "frontiers": frontiers,
        "invariants": {
            "all_cells_four_way_job_conservation_exact": True,
            "all_cells_zero_audit_py_auto_clear": auto_cleared_total == 0,
            "all_cells_zero_storm_overlap": storm_overlap_total == 0,
            "baseline_parity_verified": baseline_parity_ok,
        },
        "parameters": {
            "daily_capacities_minutes": list(clean_caps),
            "evening_shift_starts": [
                {"label": lbl, "start_minute": st} for lbl, st in S007_EVENING_STARTS
            ],
            "horizon_minute": horizon_72h,
            "policies": list(clean_policies),
            "review_minutes": list(clean_rates),
        },
        "summary": {
            "audit_py_auto_cleared_total": auto_cleared_total,
            "cell_count": len(cells),
            "storm_overlap_total_minutes": storm_overlap_total,
        },
    }


def _verify_fail_closed_report(report: dict[str, Any], label: str) -> list[str]:
    errs: list[str] = []
    for flag, expected in FAIL_CLOSED_FLAGS.items():
        if report.get(flag) is not expected:
            errs.append(f"{label}: fail-closed flag {flag!r} != {expected!r}")
    if report.get("authorizes") != []:
        errs.append(f"{label}: authorizes must be []")
    if report.get("bg_gates_status") != "BG-001..015 UNRESOLVED":
        errs.append(f"{label}: bg_gates_status drifted")
    serialized = canonical_json_bytes(report).decode("utf-8")
    leak = cli_hygiene.find_host_path_leak(serialized)
    if leak is not None:
        errs.append(f"{label}: {leak} leaked into serialized report")
    return errs


def evaluate_check(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Run canonical self-verification across 7 pins, 4 fixtures, and ``settlement-007`` 72h envelope."""
    resolved_root = _resolve_repo_root(repo_root)
    anchored = resolved_root == REPO_ROOT.resolve()
    checks: dict[str, str] = {key: CHECK_NOT_EVALUATED for key in CHECK_KEYS}
    errors: list[str] = []
    unsafe_io = False
    saw_unsafe_file_io = False
    saw_symlink_parent = False
    evaluated_any_read = False

    gen_sha, gen_kind = _generator_sha256_with_kind()
    if gen_sha is None:
        saw_unsafe_file_io = True
        unsafe_io = True
        if gen_kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 1. Verify all 7 pinned files.
    pins_verified = 0
    pin_failures = 0
    raw_by_path: dict[str, bytes] = {}
    sha_by_path: dict[str, str] = {}
    for rel_path, expected_bytes, expected_sha in PINNED_CHECK_FILES:
        evaluated_any_read = True
        try:
            raw = strict_inputs.read_regular_file(
                resolved_root / rel_path,
                max_bytes=strict_inputs.MAX_PIN_BYTES,
                label=rel_path,
            )
        except strict_inputs.StrictInputError as exc:
            pin_failures += 1
            errors.append(f"pin {rel_path}: {exc.reason}")
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                saw_symlink_parent = True
            if exc.kind in UNSAFE_READ_KINDS:
                saw_unsafe_file_io = True
                unsafe_io = True
            continue
        actual_sha = hashlib.sha256(raw).hexdigest()
        if len(raw) != expected_bytes or actual_sha != expected_sha:
            pin_failures += 1
            errors.append(
                f"pin drift in {rel_path}: expected {expected_bytes} bytes ({expected_sha[:12]}), "
                f"got {len(raw)} bytes ({actual_sha[:12]})"
            )
            continue
        pins_verified += 1
        raw_by_path[rel_path] = raw
        sha_by_path[rel_path] = actual_sha

    checks["pinned_inputs"] = CHECK_PASS if pin_failures == 0 else CHECK_FAIL

    canonical_handoff_paths = (
        "handoffs.json",
        "handoffs-with-dependencies.json",
        "handoffs-with-delayed-evidence.json",
        "examples/multi-job-retrieval-handoffs.json",
    )
    fixture_summaries: list[dict[str, Any]] = []
    s007_summary: dict[str, Any] | None = None

    if pin_failures == 0:
        parsed_docs: dict[str, dict[str, Any]] = {}
        parse_ok = True
        for rel in canonical_handoff_paths + (
            "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json",
        ):
            try:
                parsed = strict_inputs.parse_strict_json(
                    raw_by_path[rel], resolved_root / rel, max_bytes=strict_inputs.MAX_PIN_BYTES
                )
            except strict_inputs.StrictInputError as exc:
                parse_ok = False
                errors.append(f"parse {rel}: {exc.reason}")
                continue
            if not isinstance(parsed, dict):
                parse_ok = False
                errors.append(f"parse {rel}: root must be an object")
                continue
            parsed_docs[rel] = parsed

        if parse_ok:
            sweep_failures = 0
            frontier_failures = 0
            receipt_failures = 0
            bf_wait_failures = 0
            s007_failures = 0
            determinism_failures = 0
            safety_failures = 0

            canonical_grids: dict[str, dict[str, Any]] = {
                "handoffs.json": {
                    "shift_starts": (46, 58, 60),
                    "shift_durations": (20, 30, 40),
                    "review_minutes": (10,),
                    "receipt_deltas": (0, 10),
                    "sla_max_wait": 35,
                },
                "handoffs-with-dependencies.json": {
                    "shift_starts": (55,),
                    "shift_durations": (20, 30),
                    "review_minutes": (10,),
                    "receipt_deltas": (0,),
                    "sla_max_wait": 20,
                },
                "handoffs-with-delayed-evidence.json": {
                    "shift_starts": (30, 42, 52),
                    "shift_durations": (10, 20),
                    "review_minutes": (10,),
                    "receipt_deltas": (0, 10),
                    "sla_max_wait": 10,
                },
                "examples/multi-job-retrieval-handoffs.json": {
                    "shift_starts": (15, 31),
                    "shift_durations": (20, 40),
                    "review_minutes": (10,),
                    "receipt_deltas": (0, 10),
                    "sla_max_wait": 20,
                },
            }

            reports_by_rel: dict[str, dict[str, Any]] = {}
            for rel in canonical_handoff_paths:
                doc = parsed_docs[rel]
                cfg = canonical_grids[rel]
                try:
                    rep1 = sweep_document(
                        doc,
                        shift_starts=cfg["shift_starts"],
                        shift_durations=cfg["shift_durations"],
                        review_minutes=cfg["review_minutes"],
                        receipt_deltas=cfg["receipt_deltas"],
                        sla_max_wait=cfg["sla_max_wait"],
                        input_name=rel,
                        input_sha256=sha_by_path[rel],
                        input_bytes=len(raw_by_path[rel]),
                    )
                    rep2 = sweep_document(
                        doc,
                        shift_starts=cfg["shift_starts"],
                        shift_durations=cfg["shift_durations"],
                        review_minutes=cfg["review_minutes"],
                        receipt_deltas=cfg["receipt_deltas"],
                        sla_max_wait=cfg["sla_max_wait"],
                        input_name=rel,
                        input_sha256=sha_by_path[rel],
                        input_bytes=len(raw_by_path[rel]),
                    )
                except (UsageError, ValidationError, OutputLimitError) as exc:
                    sweep_failures += 1
                    errors.append(f"{rel}: sweep failed: {exc}")
                    continue

                if canonical_json_bytes(rep1) != canonical_json_bytes(rep2):
                    determinism_failures += 1
                    errors.append(f"{rel}: non-deterministic staffing envelope report")

                if (
                    rep1["summary"]["audit_py_auto_cleared_total"] != 0
                    or not rep1["invariants"]["all_cells_four_way_job_conservation_exact"]
                    or not rep1["invariants"]["all_cells_zero_audit_py_auto_clear"]
                ):
                    sweep_failures += 1
                    errors.append(f"{rel}: sweep cell conservation or non-auto-clear failed")

                s_errs = _verify_fail_closed_report(rep1, f"envelope:{rel}")
                if s_errs:
                    safety_failures += len(s_errs)
                    errors.extend(s_errs)

                # Brute-force minute-by-minute wait-time parity on representative cells.
                horizon_m = int(rep1["parameters"]["horizon_minute"])
                for pol in review_triage.POLICIES:
                    bf_errs = verify_wait_times_against_audit(
                        doc,
                        shift_start=int(cfg["shift_starts"][0]),
                        shift_duration=int(cfg["shift_durations"][-1]),
                        review_minutes_per_item=int(cfg["review_minutes"][0]),
                        policy=pol,
                        horizon=horizon_m,
                    )
                    if bf_errs:
                        bf_wait_failures += len(bf_errs)
                        errors.extend(f"{rel} ({pol}): {msg}" for msg in bf_errs)

                reports_by_rel[rel] = rep1
                fixture_summaries.append(
                    {
                        "document_graham_anomaly_count": rep1["summary"][
                            "document_graham_anomaly_count"
                        ],
                        "document_policy_divergence_cell_count": rep1["summary"][
                            "document_policy_divergence_cell_count"
                        ],
                        "grid_cell_count": rep1["summary"]["grid_cell_count"],
                        "path": rel,
                        "scenario_policy_divergence_cell_count": rep1["summary"][
                            "scenario_policy_divergence_cell_count"
                        ],
                        "sha256_short": sha_by_path[rel][:12],
                    }
                )

            # Verify canonical frontier, divergence, and receipt-latency properties.
            if "handoffs-with-dependencies.json" in reports_by_rel:
                dep_rep = reports_by_rel["handoffs-with-dependencies.json"]
                if (
                    dep_rep["summary"]["document_policy_divergence_cell_count"] < 1
                    or dep_rep["summary"]["scenario_policy_divergence_cell_count"] < 4
                ):
                    frontier_failures += 1
                    errors.append(
                        "handoffs-with-dependencies.json: expected policy divergence not detected"
                    )

            if "handoffs-with-delayed-evidence.json" in reports_by_rel:
                del_rep = reports_by_rel["handoffs-with-delayed-evidence.json"]
                del_f = {
                    (f["receipt_delta"], f["policy"]): f
                    for f in del_rep["document"]["frontiers"]
                }
                f0 = del_f[(0, review_triage.POLICY_AUDIT_QUEUE_ORDER)]
                f10 = del_f[(10, review_triage.POLICY_AUDIT_QUEUE_ORDER)]
                if (
                    f0["earliest_zero_churn_shift_start"] != 42
                    or f0["earliest_zero_churn_min_shift_duration"] != 10
                    or len(f0["graham_anomalies"]) < 1
                ):
                    frontier_failures += 1
                    errors.append(
                        "handoffs-with-delayed-evidence.json: zero-churn frontier or Graham anomaly mismatch at delta=0"
                    )
                if (
                    f10["earliest_zero_churn_shift_start"] != 52
                    or f10["earliest_zero_churn_min_shift_duration"] != 10
                ):
                    receipt_failures += 1
                    errors.append(
                        "handoffs-with-delayed-evidence.json: receipt-latency shift did not move zero-churn start 42->52"
                    )

            if "handoffs.json" in reports_by_rel:
                h_rep = reports_by_rel["handoffs.json"]
                h_f = {
                    (f["receipt_delta"], f["policy"]): f
                    for f in h_rep["document"]["frontiers"]
                }
                hf0 = h_f[(0, review_triage.POLICY_AUDIT_QUEUE_ORDER)]
                hf10 = h_f[(10, review_triage.POLICY_AUDIT_QUEUE_ORDER)]
                if (
                    hf0["earliest_zero_churn_shift_start"] != 58
                    or hf10["earliest_zero_churn_shift_start"] != 60
                ):
                    receipt_failures += 1
                    errors.append(
                        "handoffs.json: receipt-latency shift did not move zero-churn start 58->60"
                    )

            if "examples/multi-job-retrieval-handoffs.json" in reports_by_rel:
                m_rep = reports_by_rel["examples/multi-job-retrieval-handoffs.json"]
                m_cells = m_rep["document"]["cells"]
                d0_cells = [c for c in m_cells if c["receipt_delta"] == 0]
                d10_cells = [c for c in m_cells if c["receipt_delta"] == 10]
                for c0, c10 in zip(d0_cells, d10_cells):
                    for key in (
                        "triaged_persistent_count",
                        "untriaged_persistent_count",
                        "triaged_transient_churn_count",
                        "max_triage_wait_minutes",
                    ):
                        if c0[key] != c10[key]:
                            receipt_failures += 1
                            errors.append(
                                f"multi-job-retrieval-handoffs.json: evidence_recorded=false drifted under receipt_delta=+10 on {key}"
                            )
                            break

            # Verify settlement-007 72h recovery envelope & determinism.
            s007_evaluated = False
            try:
                s007_env1 = evaluate_settlement_007_envelope(
                    parsed_docs["handoffs.json"],
                    parsed_docs[
                        "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json"
                    ],
                )
                s007_env2 = evaluate_settlement_007_envelope(
                    parsed_docs["handoffs.json"],
                    parsed_docs[
                        "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json"
                    ],
                )
                s007_evaluated = True
                if canonical_json_bytes(s007_env1) != canonical_json_bytes(s007_env2):
                    determinism_failures += 1
                    errors.append("settlement-007 72h envelope non-deterministic")
                inv = s007_env1["invariants"]
                if not all(inv.values()):
                    s007_failures += 1
                    errors.append("settlement-007 72h envelope invariants failed")
                expected_caps = {5: 30, 10: 30, 15: 50, 20: 60}
                observed_caps_by_rate_pol: dict[str, dict[str, int | None]] = {}
                for f in s007_env1["frontiers"]:
                    rate = int(f["review_minutes_per_item"])
                    pol_name = str(f["policy"])
                    obs_cap = f["min_daily_capacity_for_zero_day2_and_day3_carryover"]
                    observed_caps_by_rate_pol.setdefault(str(rate), {})[pol_name] = obs_cap
                    if obs_cap != expected_caps[rate]:
                        s007_failures += 1
                        errors.append(
                            f"settlement-007 envelope min capacity mismatch at R={rate} ({pol_name})"
                        )
                observed_min_caps: dict[str, Any] = {}
                for rate_key, pol_map in sorted(
                    observed_caps_by_rate_pol.items(), key=lambda kv: int(kv[0])
                ):
                    unique_vals = set(pol_map.values())
                    if len(unique_vals) == 1:
                        observed_min_caps[rate_key] = next(iter(unique_vals))
                    else:
                        observed_min_caps[rate_key] = dict(pol_map)
                bp = s007_env1["baseline_parity"]
                s007_summary = {
                    "all_policies_parity_verified": bp["all_policies_parity_verified"],
                    "audit_py_auto_cleared_total": s007_env1["summary"][
                        "audit_py_auto_cleared_total"
                    ],
                    "baseline_day1_review_minutes": bp["day1_review_minutes"],
                    "baseline_day2_carryover_out": bp["day2_carryover_out"],
                    "baseline_day2_review_minutes": bp["day2_review_minutes"],
                    "baseline_day3_review_minutes": bp["day3_review_minutes"],
                    "baseline_max_triage_wait_minutes": bp["max_triage_wait_minutes"],
                    "baseline_total_review_minutes_72h": bp["total_review_minutes_72h"],
                    "cell_count": s007_env1["summary"]["cell_count"],
                    "min_daily_capacity_by_review_rate": observed_min_caps,
                    "storm_overlap_total_minutes": s007_env1["summary"][
                        "storm_overlap_total_minutes"
                    ],
                }
            except (IndexError, KeyError, TypeError, UsageError, ValidationError, ValueError) as exc:
                s007_failures += 1
                errors.append(f"settlement-007 72h envelope failed: {exc}")

            all_fixtures_verified = len(reports_by_rel) == len(canonical_handoff_paths)
            checks["canonical_fixture_sweeps"] = (
                CHECK_FAIL
                if sweep_failures > 0
                else (CHECK_PASS if all_fixtures_verified else CHECK_NOT_EVALUATED)
            )
            checks["policy_divergence_and_zero_churn_frontiers"] = (
                CHECK_FAIL
                if frontier_failures > 0
                else (CHECK_PASS if all_fixtures_verified else CHECK_NOT_EVALUATED)
            )
            checks["receipt_latency_and_non_fabrication"] = (
                CHECK_FAIL
                if receipt_failures > 0
                else (CHECK_PASS if all_fixtures_verified else CHECK_NOT_EVALUATED)
            )
            checks["wait_time_audit_brute_force_parity"] = (
                CHECK_FAIL
                if bf_wait_failures > 0
                else (CHECK_PASS if all_fixtures_verified else CHECK_NOT_EVALUATED)
            )
            checks["settlement_007_72h_envelope"] = (
                CHECK_FAIL
                if s007_failures > 0
                else (CHECK_PASS if s007_evaluated else CHECK_NOT_EVALUATED)
            )
            checks["determinism"] = (
                CHECK_FAIL
                if determinism_failures > 0
                else (
                    CHECK_PASS
                    if (all_fixtures_verified and s007_evaluated)
                    else CHECK_NOT_EVALUATED
                )
            )
            checks["safety_invariants"] = (
                CHECK_FAIL
                if safety_failures > 0
                else (CHECK_PASS if all_fixtures_verified else CHECK_NOT_EVALUATED)
            )

    checks["no_symlink_parent"] = (
        CHECK_FAIL
        if saw_symlink_parent
        else (CHECK_PASS if evaluated_any_read else CHECK_NOT_EVALUATED)
    )
    checks["strict_regular_file"] = (
        CHECK_FAIL
        if saw_unsafe_file_io
        else (CHECK_PASS if evaluated_any_read else CHECK_NOT_EVALUATED)
    )

    bounded_errors, truncated = _finalize_errors(errors, resolved_root)
    valid = (
        not unsafe_io
        and len(bounded_errors) == 0
        and all(checks[key] == CHECK_PASS for key in CHECK_KEYS)
    )

    return {
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "checks": checks,
        "error_count": len(bounded_errors),
        "errors": bounded_errors,
        "errors_truncated": truncated,
        "fixtures": fixture_summaries,
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": gen_sha,
            "version": GENERATOR_VERSION,
        },
        "notes": list(NOTES),
        "python_version": platform.python_version(),
        "repo_root": {
            "anchored": anchored,
            "marker": GENERATOR_NAME,
        },
        "schema": SCHEMA_CHECK,
        "settlement_007_envelope": s007_summary,
        "summary": {
            "canonical_fixture_count": len(canonical_handoff_paths),
            "canonical_fixture_verified_count": len(fixture_summaries),
            "pin_count": len(PINNED_CHECK_FILES),
            "pin_failure_count": pin_failures,
            "pin_verified_count": pins_verified,
        },
        "unsafe_io": unsafe_io,
        "valid": valid,
        **FAIL_CLOSED_FLAGS,
    }


def _cmd_sweep(args: argparse.Namespace) -> int:
    if args.out is not None:
        try:
            safe_outputs.preflight_exclusive_target(
                args.out, label="staffing envelope output"
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), REPO_ROOT)}",
                file=sys.stderr,
            )
            return 2

    try:
        shift_starts = _parse_int_csv(
            args.shift_starts, name="shift_starts", low=0, high=audit.MAX_MINUTE
        )
        shift_durations = _parse_int_csv(
            args.shift_durations, name="shift_durations", low=1, high=audit.MAX_MINUTE
        )
        review_minutes = _parse_int_csv(
            args.review_minutes,
            name="review_minutes",
            low=MIN_REVIEW_MINUTES,
            high=MAX_REVIEW_MINUTES,
        )
        receipt_deltas = (
            (0,)
            if args.receipt_deltas is None
            else _parse_int_csv(
                args.receipt_deltas, name="receipt_deltas", low=0, high=audit.MAX_MINUTE
            )
        )
        policies = (
            review_triage.POLICIES
            if args.policies is None
            else _parse_policies_csv(args.policies)
        )
        sla_max_wait = (
            None
            if args.sla_max_wait is None
            else _validate_int_in_range(args.sla_max_wait, "sla_max_wait", 0, audit.MAX_MINUTE)
        )
        horizon = (
            None
            if args.horizon is None
            else _validate_int_in_range(args.horizon, "horizon", 0, audit.MAX_MINUTE)
        )
        max_out_bytes = _validate_max_output_bytes(args.max_output_bytes, allow_zero=False)

        # Fail closed on grid budget and shift bounds BEFORE reading the input file.
        max_shift_end = shift_starts[-1] + shift_durations[-1]
        if max_shift_end > audit.MAX_MINUTE:
            raise UsageError(
                f"shift window [{shift_starts[-1]}, {max_shift_end}) exceeds audit.MAX_MINUTE "
                f"({audit.MAX_MINUTE})"
            )
        if horizon is not None and max_shift_end > horizon:
            raise UsageError(
                f"shift end_minute {max_shift_end} exceeds explicit horizon {horizon}"
            )
        grid_cells = (
            len(receipt_deltas)
            * len(review_minutes)
            * len(shift_starts)
            * len(shift_durations)
            * len(policies)
        )
        if grid_cells > MAX_GRID_CELLS:
            raise UsageError(
                f"requested sweep grid has {grid_cells} cells, exceeding MAX_GRID_CELLS "
                f"({MAX_GRID_CELLS})"
            )

        doc, raw, digest = _read_handoffs_strict(
            args.log, expected_sha256=args.expect_sha256, label="handoff log"
        )
        report = sweep_document(
            doc,
            shift_starts=shift_starts,
            shift_durations=shift_durations,
            review_minutes=review_minutes,
            receipt_deltas=receipt_deltas,
            sla_max_wait=sla_max_wait,
            policies=policies,
            horizon=horizon,
            receipt_scope=args.receipt_scope,
            input_name=Path(os.fspath(args.log)).name,
            input_sha256=digest,
            input_bytes=len(raw),
            max_output_bytes=max_out_bytes,
        )
        payload = canonical_json_bytes(report)
        _check_output_byte_limit(
            payload, max_bytes=max_out_bytes, label="staffing envelope output"
        )
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_cli_error(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2
    except UnsafeIOError as exc:
        print(f"UNSAFE_IO: {_redact_cli_error(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2
    except OutputLimitError as exc:
        print(f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2
    except ValidationError as exc:
        print(f"VALIDATION_ERROR: {_redact_cli_error(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 1

    if args.out is not None:
        try:
            safe_outputs.write_exclusive_new_bytes(
                args.out,
                payload,
                max_bytes=max_out_bytes,
                label="staffing envelope output",
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), REPO_ROOT)}",
                file=sys.stderr,
            )
            return 2

    sys.stdout.write(payload.decode("utf-8"))
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    repo_root: Path | None = None
    try:
        repo_root = _resolve_repo_root(args.repo_root)
        if args.out is not None:
            try:
                safe_outputs.preflight_atomic_target(
                    args.out,
                    label="staffing envelope check report",
                    create_parents=True,
                )
            except (safe_outputs.SafeOutputError, OSError) as exc:
                print(
                    f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}",
                    file=sys.stderr,
                )
                return 2
        report = evaluate_check(repo_root)
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_cli_error(str(exc), repo_root)}", file=sys.stderr)
        return 2

    payload = canonical_json_bytes(report)
    try:
        _check_output_byte_limit(
            payload, max_bytes=MAX_CHECK_OUTPUT_BYTES, label="staffing envelope check report"
        )
    except OutputLimitError as exc:
        print(f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}", file=sys.stderr)
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_atomic_bytes(
                args.out,
                payload,
                max_bytes=MAX_CHECK_OUTPUT_BYTES,
                label="staffing envelope check report",
                create_parents=True,
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}",
                file=sys.stderr,
            )
            return 2

    if args.json:
        sys.stdout.write(payload.decode("utf-8"))
    else:
        status = "OK" if report["valid"] else ("UNSAFE_IO" if report["unsafe_io"] else "FAIL")
        stream = sys.stdout if report["valid"] else sys.stderr
        s = report["summary"]
        s007_status = report["checks"]["settlement_007_72h_envelope"]
        frontier_checks = (
            report["checks"]["policy_divergence_and_zero_churn_frontiers"],
            report["checks"]["receipt_latency_and_non_fabrication"],
            report["checks"]["wait_time_audit_brute_force_parity"],
        )
        if any(c == CHECK_FAIL for c in frontier_checks):
            frontier_status = CHECK_FAIL
        elif all(c == CHECK_PASS for c in frontier_checks):
            frontier_status = CHECK_PASS
        else:
            frontier_status = CHECK_NOT_EVALUATED
        print(
            f"{status}: staffing-envelope check | "
            f"pins={s['pin_verified_count']}/{s['pin_count']} | "
            f"fixtures={s['canonical_fixture_verified_count']}/{s['canonical_fixture_count']} | "
            f"s007_envelope={s007_status} | "
            f"frontiers={frontier_status}",
            file=stream,
        )
        for err in report["errors"]:
            print(f"- {_redact_cli_error(err)}", file=sys.stderr)

    if report["valid"]:
        return 0
    return 2 if report["unsafe_io"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = cli_hygiene.RedactingArgumentParser(description=__doc__, redact_roots=(REPO_ROOT,))
    sub = parser.add_subparsers(dest="command", required=True)

    p_sweep = sub.add_parser(
        "sweep",
        help="Sweep staffing-envelope grid (inverse capacity, SLA wait, policy dominance, Graham anomalies).",
    )
    p_sweep.add_argument("log", help="Path to a synthetic-aerial-handoffs/1 JSON file.")
    p_sweep.add_argument(
        "--shift-starts",
        required=True,
        help="Comma-separated unique shift start minutes in 0..10080 (e.g. 30,42,52).",
    )
    p_sweep.add_argument(
        "--shift-durations",
        required=True,
        help="Comma-separated unique shift durations in 1..10080 (e.g. 10,20,30).",
    )
    p_sweep.add_argument(
        "--review-minutes",
        required=True,
        help="Comma-separated unique review minutes per item in 1..120 (e.g. 5,10,15).",
    )
    p_sweep.add_argument(
        "--receipt-deltas",
        default=None,
        help="Optional comma-separated unique additive receipt-latency deltas in 0..10080 (default: 0).",
    )
    p_sweep.add_argument(
        "--receipt-scope",
        choices=queue_lifecycle.LATENCY_SCOPES,
        default=queue_lifecycle.LATENCY_SCOPE_ALL_RECORDED,
        help=(
            "Which confirmed handoffs receive additive receipt-delta shifts "
            "(all_recorded shifts omitted evidence_minute from completed_minute; "
            "delayed_only shifts only explicit evidence_minute; default: all_recorded)."
        ),
    )
    p_sweep.add_argument(
        "--sla-max-wait",
        type=int,
        default=None,
        help="Optional SLA maximum triage wait in minutes (0..10080).",
    )
    p_sweep.add_argument(
        "--policies",
        default=None,
        help=f"Optional comma-separated subset of policies (default: {','.join(review_triage.POLICIES)}).",
    )
    p_sweep.add_argument(
        "--horizon",
        type=int,
        default=None,
        help="Optional explicit common horizon minute (0..10080).",
    )
    p_sweep.add_argument(
        "--expect-sha256",
        default=None,
        help="Optional 64-char lowercase hex SHA-256 digest required for the input handoffs file.",
    )
    p_sweep.add_argument(
        "--max-output-bytes",
        type=int,
        default=DEFAULT_MAX_OUTPUT_BYTES,
        help=f"Maximum serialized JSON output bytes (1..{HARD_MAX_OUTPUT_BYTES}; default: {DEFAULT_MAX_OUTPUT_BYTES}).",
    )
    p_sweep.add_argument(
        "--out",
        default=None,
        help="Optional exclusive create-new JSON output path (must not already exist).",
    )
    p_sweep.set_defaults(func=_cmd_sweep)

    p_check = sub.add_parser(
        "check",
        help="Verify 7 pinned files, canonical fixture sweeps, wait parity, and settlement-007 72h envelope.",
    )
    p_check.add_argument(
        "--repo-root",
        default=None,
        help="Repository root to verify (default: directory containing staffing_envelope.py).",
    )
    p_check.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic JSON check report to stdout.",
    )
    p_check.add_argument(
        "--out",
        default=None,
        help="Optional path to atomically write deterministic JSON check report.",
    )
    p_check.set_defaults(func=_cmd_check)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

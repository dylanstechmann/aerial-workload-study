#!/usr/bin/env python3
"""Parameterized post-storm recovery and LEO eclipse sensitivity analyzer.

Pure Python standard library analyzer built directly on ``audit.audit_document()``
without mutating ``handoffs.json`` or any ``settlement-001..007`` fixture.

Sweeps:
1. Continuous storm outage duration (24..96 h) x S3 crew review duration per item
   (e.g., 5..20 min/item), invoking unmodified ``audit.audit_document()`` in memory
   to compute raw backlog peaks, persistent S3 exceptions, and post-storm recovery
   margins.
2. Exact ``settlement-007`` 3-day consecutive storm-carryover schedule across crew
   review durations per item (verifying exact parity with ``settlement-007`` at
   10 min/item).
3. LEO orbital cadence (orbits/day) x eclipse fraction, computing fixed-baseline
   schedule eclipse collisions (both count and overlap minutes) alongside sunlit
   re-timing feasibility margins.

AI-assisted personal hobby and learning prototype (agent-run; owner review pending).
All outputs remain strictly synthetic bookkeeping (``synthetic: true``,
``controls_robot: false``, ``controls_flight: false``,
``physical_operation_authorized: false``, ``resolves_human_gate: false``,
``human_review_still_required: true``, ``BG-001..015 UNRESOLVED``).
"""

from __future__ import annotations

import argparse
from fractions import Fraction
import hashlib
import json
import math
import os
from pathlib import Path
import stat
from typing import Any, Sequence

import audit
from oce_evidence import MAX_JSON_BYTES, read_json_file


SWEEP_SCHEMA = "synthetic-aerial-sensitivity-sweep/1"
REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_HANDOFFS_PATH = REPO_ROOT / "handoffs.json"
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)

MINUTES_PER_DAY = 1440
STORM_ONSET_OFFSET_MIN = 30
DAY1_CYCLE_START_OF_DAY = 870  # 14:30 -> storm onset 15:00 (+30)
DEFAULT_DAILY_REVIEW_BUDGET_MIN = 60

DEFAULT_OUTAGE_HOURS: tuple[int, ...] = (24, 48, 72, 96)
DEFAULT_REVIEW_MINUTES_PER_ITEM: tuple[int, ...] = (5, 10, 15, 20)
DEFAULT_LEO_ORBITS_PER_DAY: tuple[int, ...] = (12, 15, 16, 18)
DEFAULT_LEO_ECLIPSE_FRACTIONS: tuple[float, ...] = (0.20, 0.30, 0.40, 0.50)

# Exact settlement-007 3-day storm schedule constants (read-only mirror; no mutation).
S007_DAY_SPECS: tuple[dict[str, Any], ...] = (
    {
        "day_index": 1,
        "label": "storm-day-1",
        "cycle_start_of_day": 870,
        "storm_start_of_day": 900,
        "storm_end_of_day": 1140,
        "morning_review_capacity_min": 0,
        "evening_review_capacity_min": 30,
    },
    {
        "day_index": 2,
        "label": "storm-day-2",
        "cycle_start_of_day": 690,
        "storm_start_of_day": 720,
        "storm_end_of_day": 1140,
        "morning_review_capacity_min": 0,
        "evening_review_capacity_min": 10,
    },
    {
        "day_index": 3,
        "label": "storm-day-3",
        "cycle_start_of_day": 870,
        "storm_start_of_day": 900,
        "storm_end_of_day": 1140,
        "morning_review_capacity_min": 20,
        "evening_review_capacity_min": 30,
    },
)

# Exact settlement-007 baseline 16-orbit LEO fixed windows (minutes within 24h day).
BASELINE_LEO_SORTIES: tuple[tuple[str, int, int], ...] = (
    ("leo-orb-ff-01", 100, 110),
    ("leo-orb-ff-02", 820, 830),
)
BASELINE_LEO_SUPERVISION: tuple[tuple[str, int, int], ...] = (
    ("leo-orb-sup-01", 95, 110),
    ("leo-orb-sup-02", 815, 830),
)
BASELINE_LEO_EVIDENCE_DOWNLINKS: tuple[tuple[str, int, int], ...] = (
    ("leo-s0-evdl-orb02", 110, 115),
    ("leo-s0-evdl-orb10", 830, 835),
)
BASELINE_LEO_ROUTINE_DOWNLINKS: tuple[tuple[str, int, int], ...] = tuple(
    (f"leo-s0-telem-orb{k + 1:02d}", k * 90 + 44, k * 90 + 49) for k in range(16)
)

MAX_SWEEP_OUTPUT_BYTES = 262_144

NOTICE = (
    "Synthetic offline sensitivity sweep built on unmodified audit.audit_document(). "
    "Bookkeeping exploration only: never resolves BG-001..015 human gates, never "
    "controls a robot or aircraft, never authorizes physical operation, and never "
    "auto-clears unconfirmed or overdue review-queue items."
)


def _positive_int(value: Any, name: str, *, minimum: int = 1, maximum: int = 10_080) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer from {minimum} to {maximum}")
    return value


def _eclipse_fraction(value: Any, name: str) -> Fraction:
    if isinstance(value, bool) or not isinstance(value, (int, float, Fraction)):
        raise ValueError(f"{name} must be a finite fraction strictly between 0 and 1")
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{name} must be finite")
        frac = Fraction(str(value))
    elif isinstance(value, int):
        frac = Fraction(value, 1)
    else:
        frac = value
    if not (Fraction(0) < frac < Fraction(1)):
        raise ValueError(f"{name} must be strictly between 0 and 1")
    return frac


def _unique_sorted_ints(values: Sequence[int], name: str, *, minimum: int, maximum: int) -> tuple[int, ...]:
    if not values:
        raise ValueError(f"{name} must contain at least one value")
    cleaned = [_positive_int(v, name, minimum=minimum, maximum=maximum) for v in values]
    if len(set(cleaned)) != len(cleaned):
        raise ValueError(f"{name} must not contain duplicate values")
    return tuple(sorted(cleaned))


def _unique_sorted_fractions(values: Sequence[float | Fraction], name: str) -> tuple[Fraction, ...]:
    if not values:
        raise ValueError(f"{name} must contain at least one value")
    cleaned = [_eclipse_fraction(v, name) for v in values]
    if len(set(cleaned)) != len(cleaned):
        raise ValueError(f"{name} must not contain duplicate values")
    return tuple(sorted(cleaned))


def _frac_overlap(a_start: Fraction, a_end: Fraction, b_start: Fraction, b_end: Fraction) -> Fraction:
    low = max(a_start, b_start)
    high = min(a_end, b_end)
    return high - low if high > low else Fraction(0)


def _build_continuous_outage_document(
    handoffs_obj: dict[str, Any],
    outage_hours: int,
) -> tuple[dict[str, Any], int, int, int]:
    """Build an in-memory multi-day ``synthetic-aerial-handoffs/1`` doc for a continuous outage.

    Instantiates one baseline ``handoffs.json`` stream per 24h day inside the outage
    (``days = math.ceil(outage_hours / 24)``), preserving ``depends_on`` edges and
    optional ``evidence_minute`` receipts while deferring every post-onset handoff
    until after the continuous ``outage_hours`` storm clears. Never mutates
    ``handoffs_obj``.
    """
    outage_min = outage_hours * 60
    storm_start = DAY1_CYCLE_START_OF_DAY + STORM_ONSET_OFFSET_MIN  # 900 (D1 15:00)
    storm_end = storm_start + outage_min
    days = max(1, math.ceil(outage_hours / 24))
    if storm_end + 120 > audit.MAX_MINUTE:
        raise ValueError("outage horizon exceeds audit.MAX_MINUTE")

    base_by_id = {sc["id"]: sc for sc in handoffs_obj["scenarios"]}
    for required_id in ("construction-imagery", "last-mile-delivery"):
        if required_id not in base_by_id:
            raise ValueError(f"handoffs fixture missing required scenario: {required_id}")
    ci_jobs: list[dict[str, Any]] = []
    ci_handoffs: list[dict[str, Any]] = []
    lm_jobs: list[dict[str, Any]] = []
    lm_handoffs: list[dict[str, Any]] = []
    max_event_minute = storm_end

    for day_idx in range(1, days + 1):
        day_base = (day_idx - 1) * MINUTES_PER_DAY
        cycle_t0 = day_base + DAY1_CYCLE_START_OF_DAY
        prefix = f"d{day_idx}-"
        for sc_id, target_jobs, target_handoffs in (
            ("construction-imagery", ci_jobs, ci_handoffs),
            ("last-mile-delivery", lm_jobs, lm_handoffs),
        ):
            src = base_by_id[sc_id]
            for job in src["jobs"]:
                ready_abs = cycle_t0 + int(job["ready_minute"])
                due_abs = cycle_t0 + int(job["due_minute"])
                max_event_minute = max(max_event_minute, due_abs)
                job_entry: dict[str, Any] = {
                    "id": f"{prefix}{job['id']}",
                    "ready_minute": ready_abs,
                    "due_minute": due_abs,
                }
                if "depends_on" in job and job["depends_on"]:
                    job_entry["depends_on"] = [f"{prefix}{dep}" for dep in job["depends_on"]]
                target_jobs.append(job_entry)
            for handoff in src["handoffs"]:
                orig_abs = cycle_t0 + int(handoff["completed_minute"])
                if orig_abs > storm_start and orig_abs < storm_end:
                    # Deferred until storm ends plus its post-onset offset within its cycle.
                    rel_offset = int(handoff["completed_minute"]) - STORM_ONSET_OFFSET_MIN
                    comp_abs = storm_end + max(1, rel_offset)
                else:
                    comp_abs = orig_abs
                max_event_minute = max(max_event_minute, comp_abs)
                rec_entry: dict[str, Any] = {
                    "job_id": f"{prefix}{handoff['job_id']}",
                    "completed_minute": comp_abs,
                    "evidence_recorded": bool(handoff["evidence_recorded"]),
                }
                if "evidence_minute" in handoff:
                    receipt_delay = int(handoff["evidence_minute"]) - int(handoff["completed_minute"])
                    ev_abs = comp_abs + receipt_delay
                    if ev_abs > storm_start and ev_abs < storm_end:
                        ev_offset = int(handoff["evidence_minute"]) - STORM_ONSET_OFFSET_MIN
                        ev_abs = max(comp_abs, storm_end + max(1, ev_offset))
                    max_event_minute = max(max_event_minute, ev_abs)
                    rec_entry["evidence_minute"] = ev_abs
                target_handoffs.append(rec_entry)

    if max_event_minute > audit.MAX_MINUTE:
        raise ValueError("deferred outage events exceed audit.MAX_MINUTE")

    doc = {
        "schema": audit.SCHEMA_ID,
        "scenarios": [
            {
                "id": f"construction-imagery-{outage_hours}h",
                "jobs": ci_jobs,
                "handoffs": ci_handoffs,
            },
            {
                "id": f"last-mile-delivery-{outage_hours}h",
                "jobs": lm_jobs,
                "handoffs": lm_handoffs,
            },
        ],
    }
    return doc, storm_start, storm_end, max_event_minute


def _audit_queue_at(doc: dict[str, Any], as_of_min: int) -> list[str]:
    reports = audit.audit_document(doc, as_of=as_of_min)
    queue: list[str] = []
    for rep in sorted(reports, key=lambda item: item["scenario"]):
        queue.extend(rep["review_queue"])
    return queue


def sweep_continuous_storm_outages(
    handoffs_obj: dict[str, Any],
    *,
    outage_hours_values: Sequence[int] = DEFAULT_OUTAGE_HOURS,
    review_minutes_values: Sequence[int] = DEFAULT_REVIEW_MINUTES_PER_ITEM,
    daily_review_budget_min: int = DEFAULT_DAILY_REVIEW_BUDGET_MIN,
) -> list[dict[str, Any]]:
    """Sweep continuous storm outage duration (24..96 h) x crew review duration/item."""
    audit.validate_document(handoffs_obj)
    outages = _unique_sorted_ints(outage_hours_values, "outage_hours", minimum=24, maximum=96)
    review_mins = _unique_sorted_ints(
        review_minutes_values, "review_minutes_per_item", minimum=1, maximum=120
    )
    budget = _positive_int(daily_review_budget_min, "daily_review_budget_min", minimum=1, maximum=1440)

    rows: list[dict[str, Any]] = []
    for outage_h in outages:
        doc, storm_start, storm_end, max_event_minute = _build_continuous_outage_document(
            handoffs_obj, outage_h
        )
        # Validate full document unconditionally through audit.audit_document().
        full_reports = audit.audit_document(doc, as_of=None)
        total_jobs = sum(int(rep["job_count"]) for rep in full_reports)

        peak_queue = _audit_queue_at(doc, storm_end - 1)
        post_storm_min = min(audit.MAX_MINUTE, max(storm_end + 60, max_event_minute))
        post_storm_queue = _audit_queue_at(doc, post_storm_min)
        horizon_end_queue = _audit_queue_at(
            doc, min(audit.MAX_MINUTE, post_storm_min + MINUTES_PER_DAY)
        )
        auto_cleared_persistent = len(set(post_storm_queue) - set(horizon_end_queue)) > 0

        transient_cleared = len(peak_queue) - len(post_storm_queue)
        persistent_count = len(post_storm_queue)

        for rev_min in review_mins:
            required_min = persistent_count * rev_min
            margin_min = budget - required_min
            days_needed = math.ceil(required_min / budget) if required_min > 0 else 0
            rows.append({
                "backlog_peak_items": len(peak_queue),
                "daily_review_budget_minutes": budget,
                "drains_within_24h": margin_min >= 0,
                "persistent_s3_items": persistent_count,
                "recovery_days_needed": days_needed,
                "recovery_margin_minutes": margin_min,
                "required_review_minutes": required_min,
                "review_minutes_per_item": rev_min,
                "software_auto_clears_persistent_items": auto_cleared_persistent,
                "storm_end_minute": storm_end,
                "storm_outage_hours": outage_h,
                "storm_start_minute": storm_start,
                "total_jobs_audited": total_jobs,
                "transient_confirmed_late_cleared": transient_cleared,
            })
    return rows


def sweep_s007_three_day_carryover(
    handoffs_obj: dict[str, Any],
    *,
    review_minutes_values: Sequence[int] = DEFAULT_REVIEW_MINUTES_PER_ITEM,
) -> list[dict[str, Any]]:
    """Sweep crew review duration per item over the exact settlement-007 3-day storm schedule."""
    audit.validate_document(handoffs_obj)
    review_mins = _unique_sorted_ints(
        review_minutes_values, "review_minutes_per_item", minimum=1, maximum=120
    )
    base_by_id = {sc["id"]: sc for sc in handoffs_obj["scenarios"]}
    for required_id in ("construction-imagery", "last-mile-delivery"):
        if required_id not in base_by_id:
            raise ValueError(f"handoffs fixture missing required scenario: {required_id}")
    ci_jobs: list[dict[str, Any]] = []
    ci_handoffs: list[dict[str, Any]] = []
    lm_jobs: list[dict[str, Any]] = []
    lm_handoffs: list[dict[str, Any]] = []
    day_max_event: dict[int, int] = {}

    for spec in S007_DAY_SPECS:
        d_idx = int(spec["day_index"])
        day_base = (d_idx - 1) * MINUTES_PER_DAY
        cycle_t0 = day_base + int(spec["cycle_start_of_day"])
        storm_start_abs = day_base + int(spec["storm_start_of_day"])
        storm_end_abs = day_base + int(spec["storm_end_of_day"])
        storm_dur = storm_end_abs - storm_start_abs
        prefix = f"d{d_idx}-"
        max_ev = day_base + 1200
        for sc_id, target_jobs, target_handoffs in (
            ("construction-imagery", ci_jobs, ci_handoffs),
            ("last-mile-delivery", lm_jobs, lm_handoffs),
        ):
            src = base_by_id[sc_id]
            for job in src["jobs"]:
                due_abs = cycle_t0 + int(job["due_minute"])
                max_ev = max(max_ev, due_abs)
                job_entry: dict[str, Any] = {
                    "id": f"{prefix}{job['id']}",
                    "ready_minute": cycle_t0 + int(job["ready_minute"]),
                    "due_minute": due_abs,
                }
                if "depends_on" in job and job["depends_on"]:
                    job_entry["depends_on"] = [f"{prefix}{dep}" for dep in job["depends_on"]]
                target_jobs.append(job_entry)
            for handoff in src["handoffs"]:
                rel_comp = int(handoff["completed_minute"])
                orig_abs = cycle_t0 + rel_comp
                comp_abs = orig_abs + storm_dur if rel_comp > STORM_ONSET_OFFSET_MIN else orig_abs
                max_ev = max(max_ev, comp_abs)
                rec_entry: dict[str, Any] = {
                    "job_id": f"{prefix}{handoff['job_id']}",
                    "completed_minute": comp_abs,
                    "evidence_recorded": bool(handoff["evidence_recorded"]),
                }
                if "evidence_minute" in handoff:
                    receipt_delay = int(handoff["evidence_minute"]) - rel_comp
                    ev_abs = comp_abs + receipt_delay
                    if ev_abs > storm_start_abs and ev_abs < storm_end_abs:
                        ev_abs = max(comp_abs, ev_abs + storm_dur)
                    max_ev = max(max_ev, ev_abs)
                    rec_entry["evidence_minute"] = ev_abs
                target_handoffs.append(rec_entry)
        day_max_event[d_idx] = min(audit.MAX_MINUTE, max_ev)

    doc_72h = {
        "schema": audit.SCHEMA_ID,
        "scenarios": [
            {"id": "construction-imagery-72h", "jobs": ci_jobs, "handoffs": ci_handoffs},
            {"id": "last-mile-delivery-72h", "jobs": lm_jobs, "handoffs": lm_handoffs},
        ],
    }
    audit.audit_document(doc_72h, as_of=None)

    day_post_queues: dict[int, list[str]] = {}
    day_peak_queues: dict[int, list[str]] = {}
    for spec in S007_DAY_SPECS:
        d_idx = int(spec["day_index"])
        day_base = (d_idx - 1) * MINUTES_PER_DAY
        prefix = f"d{d_idx}-"
        peak_min = day_base + int(spec["storm_start_of_day"]) + 31
        post_min = day_max_event[d_idx]
        day_peak_queues[d_idx] = [
            j for j in _audit_queue_at(doc_72h, peak_min) if j.startswith(prefix)
        ]
        day_post_queues[d_idx] = [
            j for j in _audit_queue_at(doc_72h, post_min) if j.startswith(prefix)
        ]

    total_capacity_72h = sum(
        int(s["morning_review_capacity_min"]) + int(s["evening_review_capacity_min"])
        for s in S007_DAY_SPECS
    )
    rows: list[dict[str, Any]] = []
    for rev_min in review_mins:
        carryover: list[str] = []
        peak_active_depth = 0
        peak_day_review_min = 0
        total_review_min = 0
        day2_carryover_out = 0
        day_summaries: list[dict[str, Any]] = []

        for spec in S007_DAY_SPECS:
            d_idx = int(spec["day_index"])
            m_cap_items = int(spec["morning_review_capacity_min"]) // rev_min
            m_cleared = carryover[:m_cap_items]
            carryover = carryover[m_cap_items:]
            m_used = len(m_cleared) * rev_min

            active_peak = len(carryover) + len(day_peak_queues[d_idx])
            peak_active_depth = max(peak_active_depth, active_peak)

            pending = list(carryover) + list(day_post_queues[d_idx])
            e_cap_items = int(spec["evening_review_capacity_min"]) // rev_min
            e_cleared = pending[:e_cap_items]
            carryover = pending[e_cap_items:]
            e_used = len(e_cleared) * rev_min

            day_total = m_used + e_used
            peak_day_review_min = max(peak_day_review_min, day_total)
            total_review_min += day_total
            if d_idx == 2:
                day2_carryover_out = len(carryover)
            day_summaries.append({
                "active_peak_depth": active_peak,
                "carryover_out_count": len(carryover),
                "crew_review_minutes": day_total,
                "day_index": d_idx,
                "day_label": spec["label"],
            })

        total_persistent = sum(len(day_post_queues[d]) for d in (1, 2, 3))
        rows.append({
            "day2_carryover_out_count": day2_carryover_out,
            "day3_carryover_out_count": len(carryover),
            "day_summaries": day_summaries,
            "drains_by_horizon_end": len(carryover) == 0,
            "peak_active_s3_depth": peak_active_depth,
            "peak_crew_review_minutes_per_day": peak_day_review_min,
            "recovery_margin_minutes_72h": total_capacity_72h - total_persistent * rev_min,
            "review_minutes_per_item": rev_min,
            "total_capacity_minutes_72h": total_capacity_72h,
            "total_crew_review_minutes_used_72h": total_review_min,
            "total_persistent_s3_items_72h": total_persistent,
        })
    return rows


def sweep_leo_eclipse_sensitivity(
    *,
    orbits_per_day_values: Sequence[int] = DEFAULT_LEO_ORBITS_PER_DAY,
    eclipse_fraction_values: Sequence[float | Fraction] = DEFAULT_LEO_ECLIPSE_FRACTIONS,
) -> list[dict[str, Any]]:
    """Sweep LEO orbital cadence and eclipse fraction against the fixed baseline schedule."""
    orbits_list = _unique_sorted_ints(
        orbits_per_day_values, "orbits_per_day", minimum=1, maximum=32
    )
    fracs = _unique_sorted_fractions(eclipse_fraction_values, "eclipse_fraction")

    fixed_windows = (
        *BASELINE_LEO_SORTIES,
        *BASELINE_LEO_SUPERVISION,
        *BASELINE_LEO_EVIDENCE_DOWNLINKS,
        *BASELINE_LEO_ROUTINE_DOWNLINKS,
    )
    # Contiguous sunlit block needed per sortie orbit: 15 min supervision (covering 10 min sortie)
    # + 5 min post-sortie downlink + 5 min routine downlink = 25 min.
    min_sunlit_required_per_sortie_orbit = Fraction(25, 1)

    rows: list[dict[str, Any]] = []
    for orbits in orbits_list:
        period = Fraction(MINUTES_PER_DAY, orbits)
        for e_frac in fracs:
            eclipse_min = period * e_frac
            sunlit_min = period - eclipse_min
            eclipse_windows: list[tuple[Fraction, Fraction]] = []
            for k in range(orbits):
                o_start = period * k
                eclipse_windows.append((o_start + sunlit_min, o_start + period))

            collision_count = 0
            sortie_collision_count = 0
            downlink_collision_count = 0
            total_overlap = Fraction(0)

            for win_id, w_start, w_end in fixed_windows:
                ws = Fraction(w_start, 1)
                we = Fraction(w_end, 1)
                win_hit = False
                for ec_start, ec_end in eclipse_windows:
                    ov = _frac_overlap(ws, we, ec_start, ec_end)
                    if ov > 0:
                        win_hit = True
                        total_overlap += ov
                if win_hit:
                    collision_count += 1
                    if win_id.startswith("leo-orb-"):
                        sortie_collision_count += 1
                    else:
                        downlink_collision_count += 1

            daily_sunlit_min = sunlit_min * orbits
            daily_eclipse_min = eclipse_min * orbits
            sunlit_margin = sunlit_min - min_sunlit_required_per_sortie_orbit
            rows.append({
                "daily_eclipse_minutes": round(float(daily_eclipse_min), 4),
                "daily_sunlit_minutes": round(float(daily_sunlit_min), 4),
                "downlink_eclipse_collision_count": downlink_collision_count,
                "eclipse_fraction": round(float(e_frac), 4),
                "eclipse_minutes_per_orbit": round(float(eclipse_min), 4),
                "fixed_schedule_collision_count": collision_count,
                "fixed_schedule_collision_minutes": round(float(total_overlap), 4),
                "matches_settlement_007_baseline": (
                    orbits == 16 and e_frac == Fraction(2, 5)
                ),
                "orbit_period_minutes": round(float(period), 4),
                "orbits_per_day": orbits,
                "reschedulable_zero_collision": sunlit_margin >= 0,
                "sortie_and_supervision_collision_count": sortie_collision_count,
                "sunlit_margin_minutes_per_orbit": round(float(sunlit_margin), 4),
                "sunlit_minutes_per_orbit": round(float(sunlit_min), 4),
            })
    return rows


def build_sensitivity_report(
    handoffs_path: Path = DEFAULT_HANDOFFS_PATH,
    *,
    expected_handoffs_sha256: str | None = PINNED_HANDOFFS_SHA256,
    outage_hours_values: Sequence[int] = DEFAULT_OUTAGE_HOURS,
    review_minutes_values: Sequence[int] = DEFAULT_REVIEW_MINUTES_PER_ITEM,
    daily_review_budget_min: int = DEFAULT_DAILY_REVIEW_BUDGET_MIN,
    orbits_per_day_values: Sequence[int] = DEFAULT_LEO_ORBITS_PER_DAY,
    eclipse_fraction_values: Sequence[float | Fraction] = DEFAULT_LEO_ECLIPSE_FRACTIONS,
) -> dict[str, Any]:
    """Run all deterministic sensitivity sweeps and return a canonical report object."""
    handoffs_obj, raw = read_json_file(handoffs_path, "handoffs fixture", MAX_JSON_BYTES)
    handoffs_sha = hashlib.sha256(raw).hexdigest()
    if expected_handoffs_sha256 is not None and handoffs_sha != expected_handoffs_sha256:
        raise ValueError(
            f"handoffs SHA-256 mismatch: expected {expected_handoffs_sha256}, got {handoffs_sha}"
        )
    audit.validate_document(handoffs_obj)

    outage_matrix = sweep_continuous_storm_outages(
        handoffs_obj,
        outage_hours_values=outage_hours_values,
        review_minutes_values=review_minutes_values,
        daily_review_budget_min=daily_review_budget_min,
    )
    if any(r["software_auto_clears_persistent_items"] for r in outage_matrix):
        raise ValueError("invariant violated: audit auto-cleared persistent review-queue items")
    carryover_sweep = sweep_s007_three_day_carryover(
        handoffs_obj,
        review_minutes_values=review_minutes_values,
    )
    leo_matrix = sweep_leo_eclipse_sensitivity(
        orbits_per_day_values=orbits_per_day_values,
        eclipse_fraction_values=eclipse_fraction_values,
    )

    return {
        "audit_module_ref": "audit.py",
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "construction_authorized": False,
        "controls_flight": False,
        "controls_robot": False,
        "continuous_outage_matrix": outage_matrix,
        "handoffs_file": handoffs_path.name,
        "handoffs_sha256": handoffs_sha,
        "human_review_still_required": True,
        "leo_eclipse_matrix": leo_matrix,
        "notice": NOTICE,
        "parameters": {
            "daily_review_budget_minutes": daily_review_budget_min,
            "leo_eclipse_fractions": [
                round(float(_eclipse_fraction(v, "eclipse_fraction")), 4)
                for v in _unique_sorted_fractions(eclipse_fraction_values, "eclipse_fraction")
            ],
            "leo_orbits_per_day": list(
                _unique_sorted_ints(orbits_per_day_values, "orbits_per_day", minimum=1, maximum=32)
            ),
            "outage_hours": list(
                _unique_sorted_ints(outage_hours_values, "outage_hours", minimum=24, maximum=96)
            ),
            "review_minutes_per_item": list(
                _unique_sorted_ints(
                    review_minutes_values, "review_minutes_per_item", minimum=1, maximum=120
                )
            ),
        },
        "physical_flight_ready": False,
        "physical_operation_authorized": False,
        "resolves_human_gate": False,
        "s007_three_day_carryover_sweep": carryover_sweep,
        "schema": SWEEP_SCHEMA,
        "site_approved": False,
        "software_auto_clears_unconfirmed_or_overdue": False,
        "summary": {
            "continuous_outage_cells": len(outage_matrix),
            "continuous_outage_cells_draining_within_24h": sum(
                1 for r in outage_matrix if r["drains_within_24h"]
            ),
            "leo_cells": len(leo_matrix),
            "leo_cells_zero_fixed_collisions": sum(
                1 for r in leo_matrix if r["fixed_schedule_collision_count"] == 0
            ),
            "leo_cells_reschedulable_zero_collision": sum(
                1 for r in leo_matrix if r["reschedulable_zero_collision"]
            ),
            "max_backlog_peak_items": max(r["backlog_peak_items"] for r in outage_matrix),
            "s007_carryover_review_rates_draining_72h": [
                r["review_minutes_per_item"]
                for r in carryover_sweep
                if r["drains_by_horizon_end"]
            ],
        },
        "synthetic": True,
    }


def _validate_parent_dirs(path: Path, *, label: str) -> None:
    """Reject missing, non-directory, or symlinked parent components via lstat."""
    for parent in reversed(Path(path).parents):
        try:
            parent_stat = os.lstat(parent)
        except FileNotFoundError as exc:
            raise ValueError(f"{label} parent directory does not exist") from exc
        except OSError as exc:
            raise ValueError(f"{label} parent directory is not accessible") from exc
        if stat.S_ISLNK(parent_stat.st_mode):
            raise ValueError(
                f"{label} must be a regular non-symlink file (symlinked parent component)"
            )
        if not stat.S_ISDIR(parent_stat.st_mode):
            raise ValueError(f"{label} parent path is not a directory")


def _write_new_json_file(path: Path, payload_obj: dict[str, Any], *, label: str, maximum: int) -> bytes:
    encoded = (
        json.dumps(payload_obj, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    if len(encoded) > maximum:
        raise ValueError(f"{label} exceeds the {maximum}-byte output limit")
    _validate_parent_dirs(path, label=label)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise ValueError(f"{label} path is not accessible") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular non-symlink file")
        raise ValueError(f"{label} already exists")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(path, flags, 0o644)
    except FileExistsError as exc:
        raise ValueError(f"{label} already exists") from exc
    except OSError as exc:
        raise ValueError(f"{label} could not be created safely") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(f"{label} must be a regular file")
        view = memoryview(encoded)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise ValueError(f"{label} write made no progress")
            view = view[written:]
    finally:
        os.close(descriptor)
    return encoded


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--handoffs",
        type=Path,
        default=DEFAULT_HANDOFFS_PATH,
        help="Path to synthetic-aerial-handoffs/1 input fixture (default: handoffs.json)",
    )
    parser.add_argument(
        "--outage-hours",
        type=int,
        nargs="+",
        default=list(DEFAULT_OUTAGE_HOURS),
        help="Continuous storm outage durations in hours (24..96)",
    )
    parser.add_argument(
        "--review-minutes",
        type=int,
        nargs="+",
        default=list(DEFAULT_REVIEW_MINUTES_PER_ITEM),
        help="Crew review minutes per S3 exception item (1..120)",
    )
    parser.add_argument(
        "--daily-budget-minutes",
        type=int,
        default=DEFAULT_DAILY_REVIEW_BUDGET_MIN,
        help="Post-storm daily S3 crew review budget in minutes (default: 60)",
    )
    parser.add_argument(
        "--leo-orbits",
        type=int,
        nargs="+",
        default=list(DEFAULT_LEO_ORBITS_PER_DAY),
        help="LEO orbital cadences in orbits per day (1..32)",
    )
    parser.add_argument(
        "--leo-eclipse-fractions",
        type=float,
        nargs="+",
        default=list(DEFAULT_LEO_ECLIPSE_FRACTIONS),
        help="LEO eclipse fractions strictly between 0 and 1",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="Optional path to write canonical JSON output (refuses existing files/symlinks)",
    )
    args = parser.parse_args(argv)
    try:
        expected_sha = (
            PINNED_HANDOFFS_SHA256
            if os.path.abspath(args.handoffs) == os.path.abspath(DEFAULT_HANDOFFS_PATH)
            else None
        )
        report = build_sensitivity_report(
            args.handoffs,
            expected_handoffs_sha256=expected_sha,
            outage_hours_values=args.outage_hours,
            review_minutes_values=args.review_minutes,
            daily_review_budget_min=args.daily_budget_minutes,
            orbits_per_day_values=args.leo_orbits,
            eclipse_fraction_values=args.leo_eclipse_fractions,
        )
        if args.out is not None:
            _write_new_json_file(
                args.out,
                report,
                label="sensitivity sweep output",
                maximum=MAX_SWEEP_OUTPUT_BYTES,
            )
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

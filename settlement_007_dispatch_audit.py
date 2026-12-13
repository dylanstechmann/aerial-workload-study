#!/usr/bin/env python3
"""Deterministic 3-day consecutive post-storm recovery queue replay and 16-orbit/day
90-min LEO (54 min sunlit / 36 min eclipse) free-flyer & S0 telemetry downlink schedule
auditor for ``aerial-workload-study`` (``settlement-007``).

Pure Python standard library (Python 3.11+ compatible, ``timezone.utc``). Reads only local
repository files (``examples/settlement-007/scenario.json``, ``handoffs.json``,
``examples/habitat-orbital-resource-exploration.json``, and ``settlement_multisite.py``);
never modifies ``handoffs.json`` or any ``settlement-001..006`` artifact and never reads
sibling repository paths at runtime.

Audits two coupled settlement-007 operational domains at 1-minute half-open interval
resolution with merged-interval containment (zero double-counting):
1. **3-day consecutive post-storm recovery queue replay (72 hours, ``0..4320 min``):**
   ``storm-day-1`` (4h ``15:00-19:00``) -> ``storm-day-2`` (7h ``12:00-19:00``) ->
   ``storm-day-3`` (4h recovery day with calm morning scouting ``06:00-10:00`` and
   afternoon ``15:00-19:00`` storm), invoking unmodified ``audit.audit_document()``
   in-memory across 72 hours, tracking day-by-day ``S3_crew_judgement_only`` review
   queue depth, backlog drain time, peak crew review minutes/day, and verifying
   ``software_auto_clears_unconfirmed_or_overdue=false``.
2. **16-orbit/day 90-min LEO (54 min sunlit / 36 min eclipse = 0.6 h eclipse, matching
   Hub ``shared_bus_closure_study.py``) free-flyer & ``S0`` telemetry downlink schedule
   audit:** bridges the coarse 6h fixture (``examples/habitat-orbital-resource-exploration.json``)
   against 16 orbital passes/day, detects coarse-fixture eclipse aliasing of legacy
   ``settlement-006`` timestamps, schedules ``2 x 10 min`` pressurized interior
   free-flyer sorties, ``30 min/d`` crew supervision, and ``S0`` telemetry/evidence
   downlinks strictly inside sunlit passes (``0`` eclipse collisions), and verifies
   merged-interval containment in ``check_window_contained()`` with zero double-counting.

AI-assisted personal hobby and learning prototype (agent-run; owner review pending).
Fail-closed non-authorization flags remain active (``controls_robot=false``,
``controls_flight=false``, ``physical_operation_authorized=false``,
``construction_authorized=false``, ``site_approved=false``, ``resolves_human_gate=false``,
``human_review_still_required=true``). ``BG-001..015`` remain UNRESOLVED,
``sustainability`` remains ``not_assessed``, ``physical_flight_ready`` remains ``false``,
and ``habitability_assessed`` remains ``false``.

Usage:
  python3 -B settlement_007_dispatch_audit.py emit --out examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json
  python3 -B settlement_007_dispatch_audit.py check
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_EVEN
from fractions import Fraction
import os
from pathlib import Path
import stat
import sys
import tempfile
from typing import Any

import audit
import settlement_007_contract as s7
import settlement_multisite as sm
import strict_inputs

REPO_ROOT = Path(__file__).resolve().parent
REPO_NAME = "aerial-workload-study"
ZONE_ID = "drone-ops"

AUDIT_SCHEMA = "aerial-multiday-recovery-and-16orbit-leo-audit/1"
SYNTHETIC_EPOCH_UTC = datetime(2026, 12, 3, 0, 0, tzinfo=timezone.utc).strftime(
    "%Y-%m-%dT%H:%M:%SZ"
)

DEFAULT_SCENARIO_PATH = REPO_ROOT / "examples" / "settlement-007" / "scenario.json"
DEFAULT_HANDOFFS_PATH = REPO_ROOT / "handoffs.json"
DEFAULT_ORBITAL_FIXTURE_PATH = (
    REPO_ROOT / "examples" / "habitat-orbital-resource-exploration.json"
)
DEFAULT_MULTISITE_SCRIPT_PATH = REPO_ROOT / "settlement_multisite.py"
DEFAULT_AUDIT_OUT_PATH = (
    REPO_ROOT
    / "examples"
    / "settlement-007"
    / "multiday-recovery-and-16orbit-leo-audit.json"
)
VENDORED_CONTRACT_PATH = REPO_ROOT / "settlement_007_contract.py"

PINNED_SCENARIO_BYTES = 16908
PINNED_SCENARIO_SHA256 = (
    "c116fd948ed6bd31aa4b4f4145330ab20ae06b77cb656273a021050c145ab475"
)
PINNED_CONTRACT_BYTES = 107744
PINNED_CONTRACT_SHA256 = (
    "90c3245a41067833281c309ffb885be0e30c7be7a5256885f92b5f444c2f511e"
)
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)

ORBITAL_MULTISITE_LINE_START = 645
ORBITAL_MULTISITE_LINE_END = 679
ORBITAL_MULTISITE_LINE_REF = "settlement_multisite.py:645-679"

GENERATED_BY = (
    "python3 -B settlement_007_dispatch_audit.py emit "
    "--out examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json"
)

# 3-day consecutive post-storm recovery constants (72h = 4320 min <= audit.MAX_MINUTE 10080).
MINUTES_PER_DAY = 1440
HORIZON_DAYS = 3
HORIZON_MINUTES = MINUTES_PER_DAY * HORIZON_DAYS  # 4320
STORM_ONSET_OFFSET_MIN = 30
CREW_REVIEW_MINUTES_PER_S3_ITEM = 10  # Declared illustrative assumption (10 min/item)

# Day specs: (day_index, label, storm_start_of_day, storm_end_of_day, cycle_start_of_day,
#             evening_review_start_of_day, evening_review_capacity_min, morning_review_start_of_day,
#             morning_review_capacity_min)
STORM_DAY_SPECS: tuple[dict[str, Any], ...] = (
    {
        "cycle_start_of_day": 870,  # 14:30 -> storm onset 15:00 at +30
        "day_index": 1,
        "evening_review_capacity_min": 30,  # 19:30-20:00 (clears 3 items)
        "evening_review_start_of_day": 1170,  # 19:30
        "label": "storm-day-1",
        "morning_review_capacity_min": 0,
        "morning_review_start_of_day": None,
        "storm_end_of_day": 1140,  # 19:00
        "storm_start_of_day": 900,  # 15:00 (4h = 240 min)
    },
    {
        "cycle_start_of_day": 690,  # 11:30 -> extended storm onset 12:00 at +30
        "day_index": 2,
        "evening_review_capacity_min": 10,  # 19:30-19:40 (extended storm triage: 1 item; 2 carry over)
        "evening_review_start_of_day": 1170,  # 19:30
        "label": "storm-day-2",
        "morning_review_capacity_min": 0,
        "morning_review_start_of_day": None,
        "storm_end_of_day": 1140,  # 19:00
        "storm_start_of_day": 720,  # 12:00 (7h = 420 min)
    },
    {
        "cycle_start_of_day": 870,  # 14:30 -> afternoon 4h storm onset 15:00 at +30
        "day_index": 3,
        "evening_review_capacity_min": 30,  # 19:30-20:00 (clears 3 Day-3 items)
        "evening_review_start_of_day": 1170,  # 19:30
        "label": "storm-day-3",
        "morning_review_capacity_min": 20,  # 08:00-08:20 (drains 2 Day-2 carryover items)
        "morning_review_start_of_day": 480,  # 08:00
        "storm_end_of_day": 1140,  # 19:00
        "storm_start_of_day": 900,  # 15:00 (4h = 240 min)
    },
)

# 16-orbit/day 90-min LEO parameters (matching Hub shared_bus_closure_study.py 0.6 h eclipse).
LEO_ORBITS_PER_DAY = 16
LEO_ORBIT_PERIOD_MIN = 90
LEO_SUNLIT_MIN_PER_ORBIT = 54  # 0.9 h = 60% insolation
LEO_ECLIPSE_MIN_PER_ORBIT = 36  # 0.6 h = 40% eclipse (0p6h_36min_leo_eclipse_window)
LEO_ROUTINE_DOWNLINK_OFFSET_MIN = 44  # [90*k + 44, 90*k + 49) strictly inside [90*k, 90*k + 54)
LEO_DOWNLINK_DURATION_MIN = 5

# Re-timed 16-orbit LEO pressurized interior free-flyer sorties (2 x 10 min = 20 min/d)
# placed strictly inside BOTH 16-orbit LEO sunlit passes AND coarse 6h sunlit windows:
# - Orbit 2 sunlit [90, 144) inside coarse sunlit [0, 360)
# - Orbit 10 sunlit [810, 864) inside coarse sunlit [720, 1080)
LEO_SORTIES: tuple[dict[str, Any], ...] = (
    {
        "end_minute": 110,
        "notes": "Pressurized-cabin interior free-flyer sortie 1 inside LEO orbit 2 sunlit [90, 144) and coarse step 0 [0, 360).",
        "orbit_number": 2,
        "sortie_id": "leo-orb-ff-01",
        "start_minute": 100,
        "window_role": "interior_free_flyer_sortie",
    },
    {
        "end_minute": 830,
        "notes": "Pressurized-cabin interior free-flyer sortie 2 inside LEO orbit 10 sunlit [810, 864) and coarse step 2 [720, 1080).",
        "orbit_number": 10,
        "sortie_id": "leo-orb-ff-02",
        "start_minute": 820,
        "window_role": "interior_free_flyer_sortie",
    },
)
LEO_SUPERVISION_WINDOWS: tuple[dict[str, Any], ...] = (
    {
        "end_minute": 110,
        "notes": "Crew supervision & receipt window for leo-orb-ff-01 (15 min) strictly inside LEO orbit 2 sunlit [90, 144).",
        "orbit_number": 2,
        "start_minute": 95,
        "window_id": "leo-orb-sup-01",
    },
    {
        "end_minute": 830,
        "notes": "Crew supervision & receipt window for leo-orb-ff-02 (15 min) strictly inside LEO orbit 10 sunlit [810, 864).",
        "orbit_number": 10,
        "start_minute": 815,
        "window_id": "leo-orb-sup-02",
    },
)
LEO_SORTIE_EVIDENCE_DOWNLINKS: tuple[dict[str, Any], ...] = (
    {
        "end_minute": 115,
        "notes": "S0 post-sortie telemetry/evidence downlink for leo-orb-ff-01 strictly inside LEO orbit 2 sunlit [90, 144).",
        "orbit_number": 2,
        "start_minute": 110,
        "window_id": "leo-s0-evdl-orb02",
        "window_role": "s0_sortie_evidence_downlink",
    },
    {
        "end_minute": 835,
        "notes": "S0 post-sortie telemetry/evidence downlink for leo-orb-ff-02 strictly inside LEO orbit 10 sunlit [810, 864).",
        "orbit_number": 10,
        "start_minute": 830,
        "window_id": "leo-s0-evdl-orb10",
        "window_role": "s0_sortie_evidence_downlink",
    },
)

# Legacy settlement-006 coarse-fixture timestamps (demonstrates 16-orbit eclipse aliasing).
LEGACY_S006_COARSE_WINDOWS: tuple[dict[str, Any], ...] = (
    {"end_minute": 70, "id": "legacy-s006-orb-ff-01", "start_minute": 60},
    {"end_minute": 790, "id": "legacy-s006-orb-ff-02", "start_minute": 780},
    {"end_minute": 70, "id": "legacy-s006-orb-sup-01", "start_minute": 55},
    {"end_minute": 790, "id": "legacy-s006-orb-sup-02", "start_minute": 775},
)

# OCE WO-DRN-001 reconciled recurring spares constants (exact Fractions; zero sibling reads).
OCE_WO_DRN_001_SLOT_HOURS_PER_WEEK = Fraction(7, 2)
CAD_WEEKLY_HOURS_EXACT = (
    Fraction(2402 + 2292 + 10564, 3600 * 12)
    + Fraction(4793, 3600 * 8)
    + Fraction(1, 4) * (Fraction(3, 12) + Fraction(1, 8))
)
BOM_WEEKLY_HOURS_EXACT = (
    (Fraction(150, 15) + Fraction(1, 4)) / 8
    + (Fraction(30, 15) + Fraction(1, 4)) / 4
    + (Fraction(30, 15) + Fraction(1, 4)) / 4
)
WO_DRN_001_RECURRING_ENVELOPE_HOURS = CAD_WEEKLY_HOURS_EXACT + BOM_WEEKLY_HOURS_EXACT
WO_DRN_001_HEADROOM_HOURS = (
    OCE_WO_DRN_001_SLOT_HOURS_PER_WEEK - WO_DRN_001_RECURRING_ENVELOPE_HOURS
)

_HOST_WORKSPACE_ROOT = "/" + "workspace"
_HOST_WORKSPACE_PREFIX = _HOST_WORKSPACE_ROOT + "/"


def _fmt_hhmm(minute: int) -> str:
    return f"{minute // 60:02d}:{minute % 60:02d}"


def _fmt_day_hhmm(abs_minute: int) -> str:
    day = abs_minute // MINUTES_PER_DAY + 1
    rem = abs_minute % MINUTES_PER_DAY
    return f"D{day} {_fmt_hhmm(rem)}"


def _fmt_frac(value: Fraction) -> str:
    dec = Decimal(value.numerator) / Decimal(value.denominator)
    return s7.fmt_decimal(dec)


def _fmt_pct_4dp(ratio: Fraction) -> str:
    pct = (Decimal(ratio.numerator * 100) / Decimal(ratio.denominator)).quantize(
        Decimal("0.0001"), rounding=ROUND_HALF_EVEN
    )
    return s7.fmt_decimal(pct)


def _default_file_mode() -> int:
    umask = os.umask(0o077)
    os.umask(umask)
    return 0o644 & ~umask


def _fsync_directory(parent: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        descriptor = os.open(parent, flags)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass


def _ensure_safe_output_parent_dirs(out_path: Path) -> None:
    """Validate existing parent components via lstat and create missing tail dirs safely."""
    parents_top_down = list(reversed(out_path.parents))
    for idx, parent in enumerate(parents_top_down):
        try:
            parent_stat = os.lstat(parent)
        except FileNotFoundError as exc:
            if any(rem.name == ".." for rem in parents_top_down[idx:]):
                raise s7.ContractError(
                    f"refusing to traverse '..' after a missing directory in output path: {out_path}"
                ) from exc
            for rem in parents_top_down[idx:]:
                try:
                    os.mkdir(rem)
                except FileExistsError:
                    rem_stat = os.lstat(rem)
                    if stat.S_ISLNK(rem_stat.st_mode):
                        raise s7.ContractError(
                            f"refusing to write through symlink path: {out_path}"
                        ) from None
                    if not stat.S_ISDIR(rem_stat.st_mode):
                        raise s7.ContractError(
                            f"refusing to write under non-directory parent: {rem}"
                        ) from None
                except OSError as mkdir_exc:
                    raise s7.ContractError(
                        f"could not create output parent directory safely: {rem}"
                    ) from mkdir_exc
            break
        except OSError as exc:
            raise s7.ContractError(f"output parent directory is not accessible: {parent}") from exc
        if stat.S_ISLNK(parent_stat.st_mode):
            raise s7.ContractError(f"refusing to write through symlink path: {out_path}")
        if not stat.S_ISDIR(parent_stat.st_mode):
            raise s7.ContractError(f"refusing to write under non-directory parent: {parent}")

    for parent in parents_top_down:
        try:
            parent_stat = os.lstat(parent)
        except OSError as exc:
            raise s7.ContractError(f"output parent directory is not accessible: {parent}") from exc
        if stat.S_ISLNK(parent_stat.st_mode):
            raise s7.ContractError(f"refusing to write through symlink path: {out_path}")
        if not stat.S_ISDIR(parent_stat.st_mode):
            raise s7.ContractError(f"refusing to write under non-directory parent: {parent}")


def _write_json_out(out_path: Path, obj: Any) -> int:
    """Atomically write canonical JSON to a regular non-symlink output path."""
    out_path = Path(out_path)
    try:
        if out_path.name in ("", ".", ".."):
            raise s7.ContractError(f"refusing to write to non-regular file path: {out_path}")
        _ensure_safe_output_parent_dirs(out_path)
        try:
            existing = os.lstat(out_path)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise s7.ContractError(f"output path is not accessible: {out_path}") from exc
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise s7.ContractError(f"refusing to write through symlink path: {out_path}")
            if not stat.S_ISREG(existing.st_mode):
                raise s7.ContractError(
                    f"refusing to write to non-regular file path: {out_path}"
                )
            mode = stat.S_IMODE(existing.st_mode)
        else:
            mode = _default_file_mode()

        payload = s7.canonical_json_bytes(obj)
        if len(payload) > strict_inputs.MAX_INPUT_BYTES:
            raise s7.ContractError(
                f"output exceeds {strict_inputs.MAX_INPUT_BYTES}-byte limit: {len(payload)}"
            )

        descriptor, tmp_name = tempfile.mkstemp(
            dir=out_path.parent, prefix=f".{out_path.name}.", suffix=".tmp"
        )
        tmp_path = Path(tmp_name)
        closed = False
        try:
            view = memoryview(payload)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise s7.ContractError(f"output write made no progress: {out_path}")
                view = view[written:]
            fchmod = getattr(os, "fchmod", None)
            if fchmod is not None:
                fchmod(descriptor, mode)
            else:
                os.chmod(tmp_path, mode)
            os.fsync(descriptor)
            os.close(descriptor)
            closed = True
            try:
                pre_replace = os.lstat(out_path)
            except FileNotFoundError:
                pre_replace = None
            if pre_replace is not None:
                if stat.S_ISLNK(pre_replace.st_mode):
                    raise s7.ContractError(f"refusing to write through symlink path: {out_path}")
                if not stat.S_ISREG(pre_replace.st_mode):
                    raise s7.ContractError(
                        f"refusing to write to non-regular file path: {out_path}"
                    )
            os.replace(tmp_path, out_path)
        except BaseException:
            if not closed:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        _fsync_directory(out_path.parent)
    except (OSError, s7.ContractError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {out_path} ({len(payload)} bytes, sha256={s7.sha256_bytes(payload)})")
    return 0


def _read_regular_bytes(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a bounded regular file via strict_inputs while preserving symlink diagnostics."""
    try:
        return strict_inputs.read_regular_file(path, max_bytes=max_bytes, label=label)
    except strict_inputs.StrictInputError as exc:
        if exc.kind in (strict_inputs.KIND_SYMLINK, strict_inputs.KIND_SYMLINK_PARENT):
            raise s7.ContractError(f"refusing to read through symlink path: {path}") from exc
        raise s7.ContractError(str(exc)) from exc


def _load_strict_json_file(
    path: Path, *, max_bytes: int = strict_inputs.MAX_INPUT_BYTES, label: str
) -> tuple[Any, bytes]:
    raw = _read_regular_bytes(path, max_bytes=max_bytes, label=label)
    try:
        parsed = strict_inputs.parse_strict_json(raw, path, max_bytes=max_bytes)
    except strict_inputs.StrictInputError as exc:
        raise s7.ContractError(str(exc)) from exc
    return parsed, raw


def verify_vendored_contract_pin(path: Path = VENDORED_CONTRACT_PATH) -> str:
    """Verify byte length and SHA-256 digest of vendored ``settlement_007_contract.py``."""
    raw = _read_regular_bytes(
        path, max_bytes=strict_inputs.MAX_PIN_BYTES, label="vendored contract"
    )
    actual_sha = s7.sha256_bytes(raw)
    if len(raw) != PINNED_CONTRACT_BYTES:
        raise s7.ContractError(
            f"{path}: vendored contract byte-length mismatch "
            f"(expected {PINNED_CONTRACT_BYTES}, got {len(raw)})"
        )
    if actual_sha != PINNED_CONTRACT_SHA256:
        raise s7.ContractError(
            f"{path}: vendored contract SHA-256 mismatch "
            f"(expected {PINNED_CONTRACT_SHA256}, got {actual_sha})"
        )
    return actual_sha


def load_pinned_scenario(
    scenario_path: Path = DEFAULT_SCENARIO_PATH,
    *,
    expected_sha256: str | None = PINNED_SCENARIO_SHA256,
) -> tuple[dict[str, Any], str]:
    """Load, validate, and optionally SHA-256-pin ``examples/settlement-007/scenario.json``."""
    raw = _read_regular_bytes(
        scenario_path, max_bytes=strict_inputs.MAX_INPUT_BYTES, label="scenario"
    )
    if expected_sha256 is not None and len(raw) != PINNED_SCENARIO_BYTES:
        raise s7.ContractError(
            f"scenario byte-length mismatch: expected {PINNED_SCENARIO_BYTES}, got {len(raw)}"
        )
    try:
        strict_inputs.parse_strict_json(
            raw, scenario_path, max_bytes=strict_inputs.MAX_INPUT_BYTES
        )
    except strict_inputs.StrictInputError as exc:
        raise s7.ContractError(str(exc)) from exc
    scenario, scenario_sha = s7.load_scenario(scenario_path)
    if expected_sha256 is not None and scenario_sha != expected_sha256:
        raise s7.ContractError(
            f"scenario SHA-256 mismatch: expected {expected_sha256}, got {scenario_sha}"
        )
    return scenario, scenario_sha


def interval_overlap_minutes(a_start: int, a_end: int, b_start: int, b_end: int) -> int:
    """Return exact overlap minutes for two half-open intervals ``[a_start, a_end)`` and ``[b_start, b_end)``."""
    if a_start > a_end or b_start > b_end:
        raise ValueError("interval start_minute must be <= end_minute")
    return max(0, min(a_end, b_end) - max(a_start, b_start))


def merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge overlapping or adjacent half-open intervals ``[start, end)`` deterministically.

    Eliminates double-counting when computing coverage over a union of allowed windows.
    """
    cleaned: list[tuple[int, int]] = []
    for start, end in intervals:
        s_i = int(start)
        e_i = int(end)
        if s_i > e_i:
            raise ValueError("interval start_minute must be <= end_minute")
        if s_i < e_i:
            cleaned.append((s_i, e_i))
    if not cleaned:
        return []
    cleaned.sort()
    merged: list[tuple[int, int]] = [cleaned[0]]
    for start, end in cleaned[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def find_interval_collisions(
    scheduled_windows: list[dict[str, Any]],
    hazard_windows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return deterministic list of minute-level overlaps between scheduled and hazard intervals."""
    collisions: list[dict[str, Any]] = []
    for sched in scheduled_windows:
        s_start = int(sched["start_minute"])
        s_end = int(sched["end_minute"])
        s_id = str(sched["id"])
        for haz in hazard_windows:
            h_start = int(haz["start_minute"])
            h_end = int(haz["end_minute"])
            h_id = str(haz["id"])
            overlap = interval_overlap_minutes(s_start, s_end, h_start, h_end)
            if overlap > 0:
                ov_start = max(s_start, h_start)
                ov_end = min(s_end, h_end)
                collisions.append(
                    {
                        "hazard_id": h_id,
                        "overlap_end_hhmm": _fmt_hhmm(ov_end),
                        "overlap_end_minute": ov_end,
                        "overlap_minutes": overlap,
                        "overlap_start_hhmm": _fmt_hhmm(ov_start),
                        "overlap_start_minute": ov_start,
                        "scheduled_id": s_id,
                    }
                )
    collisions.sort(
        key=lambda c: (c["overlap_start_minute"], c["scheduled_id"], c["hazard_id"])
    )
    return collisions


def check_window_contained(
    scheduled: dict[str, Any],
    allowed_windows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Verify whether a scheduled interval is 100% covered by the merged union of allowed windows.

    Merges overlapping or adjacent allowed intervals BEFORE summing coverage so there is
    strictly zero double-counting.
    """
    s_start = int(scheduled["start_minute"])
    s_end = int(scheduled["end_minute"])
    if s_start > s_end:
        raise ValueError("scheduled start_minute must be <= end_minute")
    duration = s_end - s_start

    covered_by = [
        str(w["id"])
        for w in allowed_windows
        if int(w["start_minute"]) <= s_start and s_end <= int(w["end_minute"])
    ]
    merged_allowed = merge_intervals(
        [(int(w["start_minute"]), int(w["end_minute"])) for w in allowed_windows]
    )
    covered_minutes = sum(
        interval_overlap_minutes(s_start, s_end, m_start, m_end)
        for m_start, m_end in merged_allowed
    )
    contained_in_merged = any(
        m_start <= s_start and s_end <= m_end for m_start, m_end in merged_allowed
    )
    return {
        "contained_in_merged_union": contained_in_merged,
        "contained_in_single_window": bool(covered_by),
        "covered_minutes": covered_minutes,
        "covering_window_ids": covered_by,
        "duration_minutes": duration,
        "end_hhmm": _fmt_hhmm(s_end),
        "end_minute": s_end,
        "fully_covered_minutes": covered_minutes == duration,
        "id": str(scheduled["id"]),
        "merged_allowed_interval_count": len(merged_allowed),
        "start_hhmm": _fmt_hhmm(s_start),
        "start_minute": s_start,
        "uncovered_minutes": duration - covered_minutes,
    }


def _verify_multisite_orbital_citation(multisite_path: Path) -> dict[str, Any]:
    """Verify ``settlement_multisite.py`` lines 645-679 contain the orbital-station block."""
    raw = _read_regular_bytes(
        multisite_path, max_bytes=strict_inputs.MAX_PIN_BYTES, label="multisite script"
    )
    lines = raw.decode("utf-8").splitlines()
    if len(lines) < ORBITAL_MULTISITE_LINE_END:
        raise s7.ContractError(
            f"{multisite_path}: fewer than {ORBITAL_MULTISITE_LINE_END} lines"
        )
    start_line = lines[ORBITAL_MULTISITE_LINE_START - 1]
    end_line = lines[ORBITAL_MULTISITE_LINE_END - 1]
    block_text = "\n".join(
        lines[ORBITAL_MULTISITE_LINE_START - 1 : ORBITAL_MULTISITE_LINE_END]
    )
    if '"orbital-station": {' not in start_line:
        raise s7.ContractError(
            f"{multisite_path}:{ORBITAL_MULTISITE_LINE_START} does not open 'orbital-station' block"
        )
    if "limited_envelope" not in block_text or "20.0" not in block_text or "}," not in end_line:
        raise s7.ContractError(
            f"{ORBITAL_MULTISITE_LINE_REF} missing expected orbital-station limited_envelope spec"
        )
    return {
        "end_line": ORBITAL_MULTISITE_LINE_END,
        "file": "settlement_multisite.py",
        "line_range": f"{ORBITAL_MULTISITE_LINE_START}-{ORBITAL_MULTISITE_LINE_END}",
        "sha256": s7.sha256_bytes(raw),
        "source_ref": ORBITAL_MULTISITE_LINE_REF,
        "start_line": ORBITAL_MULTISITE_LINE_START,
        "verified_contains_orbital_station_limited_envelope": True,
    }


def _build_72h_multiday_handoffs_document(
    handoffs_obj: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Build an in-memory 72-hour ``synthetic-aerial-handoffs/1`` document from ``handoffs.json``.

    Instantiates the two baseline ``handoffs.json`` streams across all three consecutive
    storm days (``storm-day-1`` 4h, ``storm-day-2`` 7h ``12:00-19:00``, ``storm-day-3`` 4h
    recovery) plus two Day-3 calm-morning post-storm recovery scouting jobs chained via
    ``depends_on`` after Day-2's confirmed-late recovery handoff. Never modifies
    ``handoffs.json``.
    """
    base_by_id = {sc["id"]: sc for sc in handoffs_obj["scenarios"]}
    ci_jobs: list[dict[str, Any]] = []
    ci_handoffs: list[dict[str, Any]] = []
    lm_jobs: list[dict[str, Any]] = []
    lm_handoffs: list[dict[str, Any]] = []
    shifted_records: list[dict[str, Any]] = []

    for spec in STORM_DAY_SPECS:
        d_idx = int(spec["day_index"])
        day_base = (d_idx - 1) * MINUTES_PER_DAY
        cycle_t0 = day_base + int(spec["cycle_start_of_day"])
        storm_dur = int(spec["storm_end_of_day"]) - int(spec["storm_start_of_day"])
        prefix = f"d{d_idx}-"

        if d_idx == 3:
            # Calm morning recovery window on storm-day-3 (06:00-07:00 = [3240, 3300)).
            rec1_ready = day_base + 360  # 06:00
            rec1_due = day_base + 390  # 06:30
            rec1_done = day_base + 385  # 06:25
            rec2_ready = day_base + 390  # 06:30
            rec2_due = day_base + 420  # 07:00
            rec2_done = day_base + 415  # 06:55
            ci_jobs.append(
                {
                    "depends_on": ["d2-bw-009-stockpile-photos"],
                    "due_minute": rec1_due,
                    "id": "d3-rec-01-parcel-damage-scout",
                    "ready_minute": rec1_ready,
                }
            )
            ci_handoffs.append(
                {
                    "completed_minute": rec1_done,
                    "evidence_recorded": True,
                    "job_id": "d3-rec-01-parcel-damage-scout",
                }
            )
            ci_jobs.append(
                {
                    "depends_on": ["d3-rec-01-parcel-damage-scout"],
                    "due_minute": rec2_due,
                    "id": "d3-rec-02-screenhouse-drainage-scout",
                    "ready_minute": rec2_ready,
                }
            )
            ci_handoffs.append(
                {
                    "completed_minute": rec2_done,
                    "evidence_recorded": True,
                    "job_id": "d3-rec-02-screenhouse-drainage-scout",
                }
            )

        for sc_id, target_jobs, target_handoffs in (
            ("construction-imagery", ci_jobs, ci_handoffs),
            ("last-mile-delivery", lm_jobs, lm_handoffs),
        ):
            src = base_by_id[sc_id]
            for job in src["jobs"]:
                new_job = {
                    "due_minute": cycle_t0 + int(job["due_minute"]),
                    "id": f"{prefix}{job['id']}",
                    "ready_minute": cycle_t0 + int(job["ready_minute"]),
                }
                target_jobs.append(new_job)
            for h in src["handoffs"]:
                rel_comp = int(h["completed_minute"])
                orig_abs = cycle_t0 + rel_comp
                if rel_comp > STORM_ONSET_OFFSET_MIN:
                    comp_abs = orig_abs + storm_dur
                    shifted_records.append(
                        {
                            "day_label": spec["label"],
                            "deferred_completed_minute": comp_abs,
                            "evidence_recorded": bool(h["evidence_recorded"]),
                            "job_id": f"{prefix}{h['job_id']}",
                            "original_completed_minute": orig_abs,
                            "shift_minutes": storm_dur,
                        }
                    )
                else:
                    comp_abs = orig_abs
                target_handoffs.append(
                    {
                        "completed_minute": comp_abs,
                        "evidence_recorded": bool(h["evidence_recorded"]),
                        "job_id": f"{prefix}{h['job_id']}",
                    }
                )

    doc_72h = {
        "schema": audit.SCHEMA_ID,
        "scenarios": [
            {
                "handoffs": ci_handoffs,
                "id": "construction-imagery-72h",
                "jobs": ci_jobs,
            },
            {
                "handoffs": lm_handoffs,
                "id": "last-mile-delivery-72h",
                "jobs": lm_jobs,
            },
        ],
    }
    shifted_records.sort(key=lambda r: (r["deferred_completed_minute"], r["job_id"]))
    return doc_72h, shifted_records


def _audit_3day_post_storm_recovery(handoffs_path: Path) -> dict[str, Any]:
    """Run 3-day consecutive post-storm recovery replay via unmodified ``audit.audit_document``."""
    handoffs_obj, raw = _load_strict_json_file(handoffs_path, label="handoffs fixture")
    handoffs_sha = s7.sha256_bytes(raw)
    if handoffs_sha != PINNED_HANDOFFS_SHA256:
        raise s7.ContractError(
            f"{handoffs_path}: handoffs.json SHA-256 mismatch "
            f"(expected {PINNED_HANDOFFS_SHA256}, got {handoffs_sha})"
        )

    doc_72h, shifted_records = _build_72h_multiday_handoffs_document(handoffs_obj)
    # Full-horizon structural validation through unmodified audit.audit_document().
    full_reports = audit.audit_document(doc_72h, as_of=None)
    total_jobs_72h = sum(int(r["job_count"]) for r in full_reports)

    def _snapshot(as_of_min: int, label: str) -> dict[str, Any]:
        reps = audit.audit_document(doc_72h, as_of=as_of_min)
        queue: list[str] = []
        status_totals: dict[str, int] = {}
        dep_issues_total = 0
        for rep in sorted(reps, key=lambda r: r["scenario"]):
            queue.extend(rep["review_queue"])
            for k, v in rep["summary"].items():
                status_totals[k] = status_totals.get(k, 0) + int(v)
            dep_issues_total += len(rep.get("dependency_issues", []))
        return {
            "as_of_day_hhmm": _fmt_day_hhmm(as_of_min),
            "as_of_minute": as_of_min,
            "checkpoint_label": label,
            "dependency_issue_count": dep_issues_total,
            "review_queue": queue,
            "review_queue_count": len(queue),
            "status_counts": dict(sorted(status_totals.items())),
        }

    checkpoints_spec: tuple[tuple[int, str], ...] = (
        (900, "day1_storm_onset_1500"),
        (931, "day1_storm_peak_1531"),
        (1159, "day1_transient_late_cleared_1919"),
        (1200, "day1_post_storm_2000"),
        (1440, "day1_end_2400"),
        (2160, "day2_extended_storm_onset_1200"),
        (2191, "day2_extended_storm_peak_1231"),
        (2599, "day2_transient_late_cleared_1919"),
        (2640, "day2_post_storm_2000"),
        (2880, "day2_end_2400"),
        (3300, "day3_morning_recovery_scouts_complete_0700"),
        (3480, "day3_morning_window_end_1000"),
        (3811, "day3_storm_peak_1531"),
        (4039, "day3_transient_late_cleared_1919"),
        (4080, "day3_post_storm_2000"),
        (4320, "day3_horizon_end_2400"),
    )
    snapshots = [_snapshot(m, lbl) for m, lbl in checkpoints_spec]
    snap_by_label = {s["checkpoint_label"]: s for s in snapshots}

    # Verify mathematically that audit.audit_document() NEVER auto-clears any unconfirmed
    # or overdue exception across the entire 72h horizon.
    persistent_exception_ids = [
        "d1-bw-016-restoration-photos",
        "d1-parcel-02",
        "d1-parcel-03",
        "d2-bw-016-restoration-photos",
        "d2-parcel-02",
        "d2-parcel-03",
        "d3-bw-016-restoration-photos",
        "d3-parcel-02",
        "d3-parcel-03",
    ]
    end_queue_set = set(snap_by_label["day3_horizon_end_2400"]["review_queue"])
    all_persistent_remain_queued_in_audit = all(
        jid in end_queue_set for jid in persistent_exception_ids
    )
    if not all_persistent_remain_queued_in_audit or len(end_queue_set) != len(
        persistent_exception_ids
    ):
        raise s7.ContractError(
            "72h audit replay failed persistent unconfirmed/overdue non-auto-clear invariant"
        )

    # Storm outage hazard intervals across 72h (absolute minutes).
    storm_hazard_windows: list[dict[str, Any]] = []
    for spec in STORM_DAY_SPECS:
        d_idx = int(spec["day_index"])
        day_base = (d_idx - 1) * MINUTES_PER_DAY
        storm_hazard_windows.append(
            {
                "end_minute": day_base + int(spec["storm_end_of_day"]),
                "id": f"{spec['label']}-convective-outage",
                "start_minute": day_base + int(spec["storm_start_of_day"]),
            }
        )

    # Day-by-day S3 crew review queue & backlog drain accounting (paired with audit.py output).
    carryover_items: list[str] = []
    carryover_origin_storm_end: dict[str, int] = {}
    day_reports: list[dict[str, Any]] = []
    scheduled_recovery_and_review_windows: list[dict[str, Any]] = [
        {
            "end_minute": 2 * MINUTES_PER_DAY + 420,  # D3 07:00
            "id": "day3-morning-post-storm-recovery-scouting-0600-0700",
            "start_minute": 2 * MINUTES_PER_DAY + 360,  # D3 06:00
        }
    ]

    for spec in STORM_DAY_SPECS:
        d_idx = int(spec["day_index"])
        lbl = str(spec["label"])
        day_base = (d_idx - 1) * MINUTES_PER_DAY
        storm_start_abs = day_base + int(spec["storm_start_of_day"])
        storm_end_abs = day_base + int(spec["storm_end_of_day"])
        storm_dur_min = storm_end_abs - storm_start_abs
        prefix = f"d{d_idx}-"

        peak_snap = snap_by_label[
            f"day{d_idx}_{'extended_' if d_idx == 2 else ''}storm_peak_"
            f"{'1231' if d_idx == 2 else '1531'}"
        ]
        post_snap = snap_by_label[f"day{d_idx}_post_storm_2000"]
        late_clear_snap = snap_by_label[f"day{d_idx}_transient_late_cleared_1919"]

        day_peak_items = [j for j in peak_snap["review_queue"] if j.startswith(prefix)]
        day_persistent_items = [j for j in post_snap["review_queue"] if j.startswith(prefix)]
        transient_cleared_items = sorted(set(day_peak_items) - set(day_persistent_items))

        # Morning S3 crew review window (if any) drains prior-day carryover.
        carryover_in_count = len(carryover_items)
        morning_cleared: list[str] = []
        morning_review_min = 0
        prior_day_backlog_drain_min: int | None = None
        if spec["morning_review_capacity_min"] > 0 and carryover_items:
            m_start_abs = day_base + int(spec["morning_review_start_of_day"])
            m_cap_items = int(spec["morning_review_capacity_min"]) // CREW_REVIEW_MINUTES_PER_S3_ITEM
            morning_cleared = carryover_items[:m_cap_items]
            carryover_items = carryover_items[m_cap_items:]
            morning_review_min = len(morning_cleared) * CREW_REVIEW_MINUTES_PER_S3_ITEM
            m_end_abs = m_start_abs + morning_review_min
            scheduled_recovery_and_review_windows.append(
                {
                    "end_minute": m_end_abs,
                    "id": f"{lbl}-morning-s3-crew-review",
                    "start_minute": m_start_abs,
                }
            )
            if morning_cleared:
                origin_end = min(carryover_origin_storm_end[j] for j in morning_cleared)
                prior_day_backlog_drain_min = m_end_abs - origin_end

        # Active S3 queue during day's storm peak = remaining carryover + day's storm-peak items.
        active_peak_s3_depth = len(carryover_items) + len(day_peak_items)
        # Queue after transient confirmed_late item drains = remaining carryover + day's persistent items.
        pending_for_evening = list(carryover_items) + list(day_persistent_items)
        for j in day_persistent_items:
            carryover_origin_storm_end[j] = storm_end_abs

        e_start_abs = day_base + int(spec["evening_review_start_of_day"])
        e_cap_items = int(spec["evening_review_capacity_min"]) // CREW_REVIEW_MINUTES_PER_S3_ITEM
        evening_cleared = pending_for_evening[:e_cap_items]
        carryover_items = pending_for_evening[e_cap_items:]
        evening_review_min = len(evening_cleared) * CREW_REVIEW_MINUTES_PER_S3_ITEM
        e_end_abs = e_start_abs + evening_review_min
        scheduled_recovery_and_review_windows.append(
            {
                "end_minute": e_end_abs,
                "id": f"{lbl}-evening-s3-crew-review",
                "start_minute": e_start_abs,
            }
        )

        same_day_drained = len(carryover_items) == 0
        same_day_drain_min = (e_end_abs - storm_end_abs) if same_day_drained else None
        total_day_crew_review_min = morning_review_min + evening_review_min

        day_reports.append(
            {
                "active_s3_queue_peak_depth": active_peak_s3_depth,
                "backlog_drained_same_day": same_day_drained,
                "carryover_in_count": carryover_in_count,
                "carryover_out_count": len(carryover_items),
                "carryover_out_job_ids": list(carryover_items),
                "crew_review_minutes_evening": evening_review_min,
                "crew_review_minutes_morning": morning_review_min,
                "crew_review_minutes_total": total_day_crew_review_min,
                "cumulative_raw_audit_queue_at_storm_peak": peak_snap["review_queue_count"],
                "cumulative_raw_audit_queue_post_storm": post_snap["review_queue_count"],
                "day_index": d_idx,
                "day_label": lbl,
                "evening_cleared_s3_job_ids": evening_cleared,
                "morning_cleared_carryover_job_ids": morning_cleared,
                "new_persistent_s3_exception_count": len(day_persistent_items),
                "new_persistent_s3_job_ids": day_persistent_items,
                "prior_day_backlog_drain_minutes_from_storm_end": prior_day_backlog_drain_min,
                "same_day_backlog_drain_minutes_from_storm_end": same_day_drain_min,
                "storm_duration_hours": _fmt_frac(Fraction(storm_dur_min, 60)),
                "storm_duration_minutes": storm_dur_min,
                "storm_window_day_hhmm": f"{_fmt_hhmm(spec['storm_start_of_day'])}-{_fmt_hhmm(spec['storm_end_of_day'])}",
                "transient_confirmed_late_cleared_at_minute": late_clear_snap["as_of_minute"],
                "transient_confirmed_late_job_ids": transient_cleared_items,
            }
        )

    # Record Day-2 full backlog drain time explicitly (completed during Day-3 morning review).
    day2_drain_min = day_reports[2]["prior_day_backlog_drain_minutes_from_storm_end"]
    if day2_drain_min is None:
        raise s7.ContractError("expected Day-2 carryover drain during Day-3 morning review")
    day_reports[1]["full_backlog_drain_minutes_from_storm_end"] = day2_drain_min
    day_reports[1]["full_backlog_drain_hours_from_storm_end"] = _fmt_frac(
        Fraction(day2_drain_min, 60)
    )
    day_reports[0]["full_backlog_drain_minutes_from_storm_end"] = day_reports[0][
        "same_day_backlog_drain_minutes_from_storm_end"
    ]
    day_reports[0]["full_backlog_drain_hours_from_storm_end"] = _fmt_frac(
        Fraction(day_reports[0]["same_day_backlog_drain_minutes_from_storm_end"], 60)
    )
    day_reports[2]["full_backlog_drain_minutes_from_storm_end"] = day_reports[2][
        "same_day_backlog_drain_minutes_from_storm_end"
    ]
    day_reports[2]["full_backlog_drain_hours_from_storm_end"] = _fmt_frac(
        Fraction(day_reports[2]["same_day_backlog_drain_minutes_from_storm_end"], 60)
    )

    recovery_collisions = find_interval_collisions(
        scheduled_recovery_and_review_windows, storm_hazard_windows
    )

    # Queue deltas between key transitions via unmodified audit.review_queue_changes().
    queue_deltas = {
        "day1_peak_to_day1_post_storm": audit.review_queue_changes(
            snap_by_label["day1_storm_peak_1531"]["review_queue"],
            snap_by_label["day1_post_storm_2000"]["review_queue"],
        ),
        "day1_post_storm_to_day2_peak": audit.review_queue_changes(
            snap_by_label["day1_post_storm_2000"]["review_queue"],
            snap_by_label["day2_extended_storm_peak_1231"]["review_queue"],
        ),
        "day2_peak_to_day2_post_storm": audit.review_queue_changes(
            snap_by_label["day2_extended_storm_peak_1231"]["review_queue"],
            snap_by_label["day2_post_storm_2000"]["review_queue"],
        ),
        "day2_post_storm_to_day3_peak": audit.review_queue_changes(
            snap_by_label["day2_post_storm_2000"]["review_queue"],
            snap_by_label["day3_storm_peak_1531"]["review_queue"],
        ),
        "day3_peak_to_day3_horizon_end": audit.review_queue_changes(
            snap_by_label["day3_storm_peak_1531"]["review_queue"],
            snap_by_label["day3_horizon_end_2400"]["review_queue"],
        ),
    }

    peak_crew_review_min_per_day = max(d["crew_review_minutes_total"] for d in day_reports)
    total_crew_review_min_72h = sum(d["crew_review_minutes_total"] for d in day_reports)
    max_backlog_drain_min = max(
        int(d["full_backlog_drain_minutes_from_storm_end"]) for d in day_reports
    )

    return {
        "audit_module_ref": "audit.py",
        "checkpoints": snapshots,
        "crew_review_minutes_per_s3_item_assumption": CREW_REVIEW_MINUTES_PER_S3_ITEM,
        "day_by_day_recovery": day_reports,
        "handoffs_bytes": len(raw),
        "handoffs_file": "handoffs.json",
        "handoffs_sha256": handoffs_sha,
        "handoffs_untouched": True,
        "horizon_days": HORIZON_DAYS,
        "horizon_hours": HORIZON_DAYS * 24,
        "horizon_minutes": HORIZON_MINUTES,
        "human_adjudication_required": True,
        "max_backlog_drain_hours_from_storm_end": _fmt_frac(Fraction(max_backlog_drain_min, 60)),
        "max_backlog_drain_minutes_from_storm_end": max_backlog_drain_min,
        "peak_crew_review_day": max(
            day_reports, key=lambda d: d["crew_review_minutes_total"]
        )["day_label"],
        "peak_crew_review_minutes_per_day": peak_crew_review_min_per_day,
        "peak_cumulative_raw_audit_queue_depth": max(
            s["review_queue_count"] for s in snapshots
        ),
        "queue_deltas": queue_deltas,
        "recovery_and_review_storm_collision_count": len(recovery_collisions),
        "recovery_and_review_storm_collisions": recovery_collisions,
        "shifted_handoffs_count": len(shifted_records),
        "software_auto_clears_unconfirmed_or_overdue": False,
        "total_crew_review_hours_72h": _fmt_frac(Fraction(total_crew_review_min_72h, 60)),
        "total_crew_review_minutes_72h": total_crew_review_min_72h,
        "total_jobs_audited_72h": total_jobs_72h,
        "unmodified_audit_document_invoked": True,
    }


def _audit_16orbit_leo_schedule(
    orbital_fixture_path: Path,
    multisite_path: Path,
) -> dict[str, Any]:
    """Audit 16-orbit/day 90-min LEO (54 min sunlit / 36 min eclipse) free-flyer & S0
    telemetry downlink schedule bridged against the coarse 6h orbital fixture."""
    doc, _ = _load_strict_json_file(orbital_fixture_path, label="orbital fixture")
    orbital_summary = sm.load_orbital_fixture_summary(orbital_fixture_path)
    citation = _verify_multisite_orbital_citation(multisite_path)
    entry = doc["scenarios"][0]
    step_hours = int(entry["step_hours"])
    step_minutes = step_hours * 60

    coarse_sunlit_windows: list[dict[str, Any]] = []
    coarse_eclipse_windows: list[dict[str, Any]] = []
    for idx, step in enumerate(entry["steps"]):
        start_min = idx * step_minutes
        end_min = (idx + 1) * step_minutes
        supply_kw = Decimal(str(step["supply_kw"]))
        rec = {
            "end_hhmm": _fmt_hhmm(end_min),
            "end_minute": end_min,
            "id": f"coarse-6h-step-{idx}-{'sunlit' if supply_kw > 0 else 'eclipse'}",
            "start_hhmm": _fmt_hhmm(start_min),
            "start_minute": start_min,
            "step_index": idx,
        }
        if supply_kw > 0:
            coarse_sunlit_windows.append(rec)
        else:
            coarse_eclipse_windows.append(rec)

    # Generate all 16 LEO orbits (90 min = 54 min sunlit + 36 min eclipse = 0.6 h eclipse).
    leo_sunlit_windows: list[dict[str, Any]] = []
    leo_eclipse_windows: list[dict[str, Any]] = []
    routine_s0_downlinks: list[dict[str, Any]] = []
    for k in range(LEO_ORBITS_PER_DAY):
        orbit_num = k + 1
        o_start = k * LEO_ORBIT_PERIOD_MIN
        sun_end = o_start + LEO_SUNLIT_MIN_PER_ORBIT
        o_end = (k + 1) * LEO_ORBIT_PERIOD_MIN
        leo_sunlit_windows.append(
            {
                "end_hhmm": _fmt_hhmm(sun_end),
                "end_minute": sun_end,
                "id": f"leo-orbit-{orbit_num:02d}-sunlit",
                "orbit_number": orbit_num,
                "start_hhmm": _fmt_hhmm(o_start),
                "start_minute": o_start,
            }
        )
        leo_eclipse_windows.append(
            {
                "end_hhmm": _fmt_hhmm(o_end),
                "end_minute": o_end,
                "id": f"leo-orbit-{orbit_num:02d}-eclipse",
                "orbit_number": orbit_num,
                "start_hhmm": _fmt_hhmm(sun_end),
                "start_minute": sun_end,
            }
        )
        dl_start = o_start + LEO_ROUTINE_DOWNLINK_OFFSET_MIN
        dl_end = dl_start + LEO_DOWNLINK_DURATION_MIN
        routine_s0_downlinks.append(
            {
                "end_minute": dl_end,
                "id": f"leo-s0-telem-orb{orbit_num:02d}",
                "orbit_number": orbit_num,
                "start_minute": dl_start,
                "window_role": "s0_routine_telemetry_downlink",
            }
        )

    scheduled_sorties = [
        {
            "end_minute": int(s["end_minute"]),
            "id": str(s["sortie_id"]),
            "orbit_number": int(s["orbit_number"]),
            "start_minute": int(s["start_minute"]),
        }
        for s in LEO_SORTIES
    ]
    scheduled_supervision = [
        {
            "end_minute": int(w["end_minute"]),
            "id": str(w["window_id"]),
            "orbit_number": int(w["orbit_number"]),
            "start_minute": int(w["start_minute"]),
        }
        for w in LEO_SUPERVISION_WINDOWS
    ]
    scheduled_evidence_downlinks = [
        {
            "end_minute": int(w["end_minute"]),
            "id": str(w["window_id"]),
            "orbit_number": int(w["orbit_number"]),
            "start_minute": int(w["start_minute"]),
            "window_role": str(w["window_role"]),
        }
        for w in LEO_SORTIE_EVIDENCE_DOWNLINKS
    ]
    all_s0_downlinks = sorted(
        [*routine_s0_downlinks, *scheduled_evidence_downlinks],
        key=lambda w: (w["start_minute"], w["id"]),
    )

    # Containment checks using merged-interval check_window_contained() (zero double-counting).
    sortie_leo_containment = [
        check_window_contained(s, leo_sunlit_windows) for s in scheduled_sorties
    ]
    sortie_coarse_containment = [
        check_window_contained(s, coarse_sunlit_windows) for s in scheduled_sorties
    ]
    supervision_leo_containment = [
        check_window_contained(w, leo_sunlit_windows) for w in scheduled_supervision
    ]
    supervision_coarse_containment = [
        check_window_contained(w, coarse_sunlit_windows) for w in scheduled_supervision
    ]
    downlink_leo_containment = [
        check_window_contained(d, leo_sunlit_windows) for d in all_s0_downlinks
    ]

    # Eclipse collision checks against all 16 LEO eclipse windows (and coarse 6h fixture for sorties/sup).
    sortie_leo_collisions = find_interval_collisions(scheduled_sorties, leo_eclipse_windows)
    supervision_leo_collisions = find_interval_collisions(
        scheduled_supervision, leo_eclipse_windows
    )
    downlink_leo_collisions = find_interval_collisions(all_s0_downlinks, leo_eclipse_windows)
    sortie_coarse_collisions = find_interval_collisions(
        scheduled_sorties, coarse_eclipse_windows
    )
    supervision_coarse_collisions = find_interval_collisions(
        scheduled_supervision, coarse_eclipse_windows
    )

    # Bridge analysis: coarse 6h sunlit vs 16-orbit LEO sunlit intersection + legacy aliasing check.
    coarse_and_leo_sunlit_intersection_min = sum(
        interval_overlap_minutes(
            int(cw["start_minute"]),
            int(cw["end_minute"]),
            int(lw["start_minute"]),
            int(lw["end_minute"]),
        )
        for cw in coarse_sunlit_windows
        for lw in leo_sunlit_windows
    )
    legacy_aliasing_collisions = find_interval_collisions(
        list(LEGACY_S006_COARSE_WINDOWS), leo_eclipse_windows
    )

    # Explicit 16-orbit eclipse counterfactual (sortie + downlink placed inside LEO eclipse).
    eclipse_counterfactual_windows = [
        {"end_minute": 70, "id": "cf-leo-sortie-orb01-eclipse", "start_minute": 60},
        {"end_minute": 155, "id": "cf-leo-s0-dl-orb02-eclipse", "start_minute": 150},
        {"end_minute": 790, "id": "cf-leo-sortie-orb09-eclipse", "start_minute": 780},
    ]
    counterfactual_collisions = find_interval_collisions(
        eclipse_counterfactual_windows, leo_eclipse_windows
    )

    # Explicit self-check verifying check_window_contained merges overlapping allowed windows
    # first (zero double-counting).
    overlap_self_check = check_window_contained(
        {"end_minute": 100, "id": "self-check-0-100", "start_minute": 0},
        [
            {"end_minute": 60, "id": "allow-a-0-60", "start_minute": 0},
            {"end_minute": 90, "id": "allow-b-30-90", "start_minute": 30},
        ],
    )
    if (
        overlap_self_check["covered_minutes"] != 90
        or overlap_self_check["uncovered_minutes"] != 10
        or overlap_self_check["fully_covered_minutes"] is not False
        or overlap_self_check["merged_allowed_interval_count"] != 1
    ):
        raise s7.ContractError(
            "check_window_contained failed overlapping-allowed-interval zero-double-counting check"
        )

    total_sortie_min = sum(s["end_minute"] - s["start_minute"] for s in scheduled_sorties)
    total_supervision_min = sum(
        w["end_minute"] - w["start_minute"] for w in scheduled_supervision
    )
    total_downlink_min = sum(d["end_minute"] - d["start_minute"] for d in all_s0_downlinks)
    total_leo_sunlit_min = LEO_ORBITS_PER_DAY * LEO_SUNLIT_MIN_PER_ORBIT  # 864
    total_leo_eclipse_min = LEO_ORBITS_PER_DAY * LEO_ECLIPSE_MIN_PER_ORBIT  # 576
    total_coarse_sunlit_min = sum(
        w["end_minute"] - w["start_minute"] for w in coarse_sunlit_windows
    )  # 720
    total_leo_collisions = (
        len(sortie_leo_collisions)
        + len(supervision_leo_collisions)
        + len(downlink_leo_collisions)
    )

    return {
        "all_downlinks_strictly_inside_leo_sunlit": all(
            c["contained_in_single_window"] and c["fully_covered_minutes"]
            for c in downlink_leo_containment
        ),
        "all_sorties_strictly_inside_coarse_and_leo_sunlit": all(
            c["contained_in_single_window"] for c in sortie_leo_containment
        )
        and all(c["contained_in_single_window"] for c in sortie_coarse_containment),
        "all_supervision_strictly_inside_coarse_and_leo_sunlit": all(
            c["contained_in_single_window"] for c in supervision_leo_containment
        )
        and all(c["contained_in_single_window"] for c in supervision_coarse_containment),
        "applicability": "limited_envelope",
        "check_window_contained_overlap_merge_self_check": {
            **overlap_self_check,
            "naive_unmerged_sum_would_have_been": 120,
            "zero_double_counting_verified": True,
        },
        "coarse_to_16orbit_bridge": {
            "coarse_6h_eclipse_hours_per_day": s7.fmt_decimal(
                orbital_summary["eclipse_hours_per_day"]
            ),
            "coarse_6h_single_eclipse_minutes": 360,
            "coarse_6h_sunlit_hours_per_day": s7.fmt_decimal(
                orbital_summary["generation_window_hours_per_day"]
            ),
            "coarse_6h_sunlit_minutes_per_day": total_coarse_sunlit_min,
            "coarse_and_leo_sunlit_intersection_hours_per_day": _fmt_frac(
                Fraction(coarse_and_leo_sunlit_intersection_min, 60)
            ),
            "coarse_and_leo_sunlit_intersection_minutes_per_day": coarse_and_leo_sunlit_intersection_min,
            "hub_shared_bus_leo_eclipse_hours_ref": "0.6",
            "hub_shared_bus_leo_eclipse_label_ref": "0p6h_36min_leo_eclipse_window",
            "legacy_s006_coarse_timestamp_aliasing_collision_count": len(
                legacy_aliasing_collisions
            ),
            "legacy_s006_coarse_timestamp_aliasing_collisions": legacy_aliasing_collisions,
            "leo_16orbit_eclipse_hours_per_day": _fmt_frac(Fraction(total_leo_eclipse_min, 60)),
            "leo_16orbit_eclipse_minutes_per_day": total_leo_eclipse_min,
            "leo_16orbit_single_eclipse_minutes": LEO_ECLIPSE_MIN_PER_ORBIT,
            "leo_16orbit_sunlit_hours_per_day": _fmt_frac(Fraction(total_leo_sunlit_min, 60)),
            "leo_16orbit_sunlit_minutes_per_day": total_leo_sunlit_min,
            "single_eclipse_duration_reduction_factor": _fmt_frac(
                Fraction(360, LEO_ECLIPSE_MIN_PER_ORBIT)
            ),
            "sunlit_daily_delta_minutes_leo_minus_coarse": (
                total_leo_sunlit_min - total_coarse_sunlit_min
            ),
        },
        "coarse_fixture": {
            "cycle_hours": s7.fmt_decimal(orbital_summary["cycle_hours"]),
            "fixture_id": orbital_summary["fixture_id"],
            "sha256": orbital_summary["sha256"],
            "source_ref": orbital_summary["source_ref"],
            "step_count": orbital_summary["step_count"],
            "step_hours": s7.fmt_decimal(orbital_summary["step_hours"]),
        },
        "coarse_sortie_and_supervision_eclipse_collision_count": (
            len(sortie_coarse_collisions) + len(supervision_coarse_collisions)
        ),
        "controls_flight": False,
        "controls_robot": False,
        "crew_supervision_hours_per_day": _fmt_frac(Fraction(total_supervision_min, 60)),
        "crew_supervision_minutes_per_day": total_supervision_min,
        "dispatch_mode": "pressurized_microgravity_free_flyer_placeholder",
        "external_vacuum_rotorcraft_flight_claimed": False,
        "free_flyer_minutes_per_day": total_sortie_min,
        "leo_eclipse_collision_count": total_leo_collisions,
        "leo_eclipse_counterfactual_collision_count": len(counterfactual_collisions),
        "leo_eclipse_counterfactual_collisions": counterfactual_collisions,
        "leo_eclipse_minutes_per_orbit": LEO_ECLIPSE_MIN_PER_ORBIT,
        "leo_eclipse_windows": leo_eclipse_windows,
        "leo_insolation_fraction": _fmt_frac(
            Fraction(LEO_SUNLIT_MIN_PER_ORBIT, LEO_ORBIT_PERIOD_MIN)
        ),
        "leo_orbit_period_minutes": LEO_ORBIT_PERIOD_MIN,
        "leo_orbits_per_day": LEO_ORBITS_PER_DAY,
        "leo_sunlit_minutes_per_orbit": LEO_SUNLIT_MIN_PER_ORBIT,
        "leo_sunlit_utilization_by_sorties_percent": _fmt_pct_4dp(
            Fraction(total_sortie_min, total_leo_sunlit_min)
        ),
        "leo_sunlit_utilization_by_s0_downlinks_percent": _fmt_pct_4dp(
            Fraction(total_downlink_min, total_leo_sunlit_min)
        ),
        "leo_sunlit_windows": leo_sunlit_windows,
        "microgravity_exposed_prop_drone_claimed": False,
        "multisite_citation": citation,
        "physical_flight_ready": False,
        "s0_downlink_count_per_day": len(all_s0_downlinks),
        "s0_downlink_minutes_per_day": total_downlink_min,
        "scheduled_s0_downlinks": downlink_leo_containment,
        "scheduled_sorties": sortie_leo_containment,
        "scheduled_supervision_windows": supervision_leo_containment,
        "site_id": "orbital-station",
    }


def _check_no_host_workspace_paths(obj: Any) -> None:
    def _walk(val: Any) -> None:
        if isinstance(val, str):
            if _HOST_WORKSPACE_PREFIX in val or val.strip() == _HOST_WORKSPACE_ROOT:
                raise s7.ContractError("output must not contain host workspace path")
        elif isinstance(val, dict):
            for k, v in val.items():
                if isinstance(k, str) and (
                    _HOST_WORKSPACE_PREFIX in k or k.strip() == _HOST_WORKSPACE_ROOT
                ):
                    raise s7.ContractError("output key must not contain host workspace path")
                _walk(v)
        elif isinstance(val, list):
            for item in val:
                _walk(item)

    _walk(obj)


def build_dispatch_audit(
    scenario_path: Path = DEFAULT_SCENARIO_PATH,
    handoffs_path: Path = DEFAULT_HANDOFFS_PATH,
    orbital_fixture_path: Path = DEFAULT_ORBITAL_FIXTURE_PATH,
    multisite_path: Path = DEFAULT_MULTISITE_SCRIPT_PATH,
    *,
    expected_scenario_sha256: str | None = PINNED_SCENARIO_SHA256,
) -> dict[str, Any]:
    """Build deterministic ``aerial-multiday-recovery-and-16orbit-leo-audit/1`` artifact."""
    scenario, scenario_sha = load_pinned_scenario(
        scenario_path, expected_sha256=expected_scenario_sha256
    )
    recovery_3day = _audit_3day_post_storm_recovery(handoffs_path)
    leo_16orbit = _audit_16orbit_leo_schedule(orbital_fixture_path, multisite_path)

    total_unmitigated_collisions = (
        recovery_3day["recovery_and_review_storm_collision_count"]
        + leo_16orbit["leo_eclipse_collision_count"]
        + leo_16orbit["coarse_sortie_and_supervision_eclipse_collision_count"]
    )

    result: dict[str, Any] = {
        "construction_authorized": False,
        "controls_flight": False,
        "controls_robot": False,
        "disclaimer": (
            "AI-assisted personal hobby and learning deterministic 3-day consecutive "
            "post-storm recovery queue replay and 16-orbit/day 90-min LEO (54 min sunlit "
            "/ 36 min eclipse = 0.6 h eclipse) free-flyer & S0 telemetry downlink "
            "schedule audit for aerial-workload-study (settlement-007, zone: drone-ops). "
            "Invokes unmodified audit.audit_document() in-memory across 72 hours "
            "(storm-day-1 4h -> storm-day-2 7h 12:00-19:00 -> storm-day-3 4h recovery) "
            "with software_auto_clears_unconfirmed_or_overdue=false and handoffs.json "
            "untouched, and bridges examples/habitat-orbital-resource-exploration.json "
            "(coarse 6h steps) against 16 LEO orbits/day with merged-interval "
            "check_window_contained() (zero double-counting), citing "
            "settlement_multisite.py lines 645-679 (limited_envelope, 0 eclipse "
            "collisions, never claiming exposed-prop drone flight in microgravity or "
            "external vacuum flight). All quantities are synthetic and illustrative "
            "(evidence-only workload simulation; owner review pending). BG-001..015 "
            "remain UNRESOLVED, sustainability remains not_assessed, "
            "physical_flight_ready remains false, habitability_assessed remains false, "
            "controls_robot remains false, and controls_flight remains false."
        ),
        "gate_status_changed": False,
        "generated_by": GENERATED_BY,
        "habitability_assessed": False,
        "human_review_still_required": True,
        "leo_16orbit_schedule_audit": leo_16orbit,
        "multiday_3day_storm_recovery_audit": recovery_3day,
        "oce_wo_drn_001_headroom_hours_per_week": _fmt_frac(WO_DRN_001_HEADROOM_HOURS),
        "physical_flight_ready": False,
        "physical_operation_authorized": False,
        "repo": REPO_NAME,
        "resolved_gates": [],
        "resolves_human_gate": False,
        "scenario_id": scenario["scenario_id"],
        "scenario_sha256": scenario_sha,
        "schema": AUDIT_SCHEMA,
        "site_approved": False,
        "sources": [
            "examples/settlement-007/scenario.json",
            "audit.py",
            "handoffs.json",
            "examples/habitat-orbital-resource-exploration.json",
            "settlement_multisite.py",
        ],
        "summary": {
            "check_window_contained_zero_double_counting_verified": leo_16orbit[
                "check_window_contained_overlap_merge_self_check"
            ]["zero_double_counting_verified"],
            "day1_active_s3_peak_depth": recovery_3day["day_by_day_recovery"][0][
                "active_s3_queue_peak_depth"
            ],
            "day2_active_s3_peak_depth": recovery_3day["day_by_day_recovery"][1][
                "active_s3_queue_peak_depth"
            ],
            "day2_carryover_out_count": recovery_3day["day_by_day_recovery"][1][
                "carryover_out_count"
            ],
            "day2_full_backlog_drain_minutes": recovery_3day["day_by_day_recovery"][1][
                "full_backlog_drain_minutes_from_storm_end"
            ],
            "day3_active_s3_peak_depth": recovery_3day["day_by_day_recovery"][2][
                "active_s3_queue_peak_depth"
            ],
            "legacy_s006_coarse_aliasing_collisions_detected": leo_16orbit[
                "coarse_to_16orbit_bridge"
            ]["legacy_s006_coarse_timestamp_aliasing_collision_count"],
            "leo_16orbit_eclipse_collisions": leo_16orbit["leo_eclipse_collision_count"],
            "leo_16orbit_eclipse_counterfactual_collisions": leo_16orbit[
                "leo_eclipse_counterfactual_collision_count"
            ],
            "leo_16orbit_s0_downlink_count_per_day": leo_16orbit[
                "s0_downlink_count_per_day"
            ],
            "oce_wo_drn_001_headroom_hours_per_week": _fmt_frac(WO_DRN_001_HEADROOM_HOURS),
            "orbital_station_multisite_line_range": leo_16orbit["multisite_citation"][
                "line_range"
            ],
            "peak_crew_review_day": recovery_3day["peak_crew_review_day"],
            "peak_crew_review_minutes_per_day": recovery_3day[
                "peak_crew_review_minutes_per_day"
            ],
            "peak_cumulative_raw_audit_queue_depth": recovery_3day[
                "peak_cumulative_raw_audit_queue_depth"
            ],
            "software_auto_clears_unconfirmed_or_overdue": recovery_3day[
                "software_auto_clears_unconfirmed_or_overdue"
            ],
            "total_unmitigated_collisions": total_unmitigated_collisions,
        },
        "sustainability": "not_assessed",
        "synthetic": True,
        "synthetic_epoch_utc": SYNTHETIC_EPOCH_UTC,
        "zone_id": ZONE_ID,
    }
    _check_no_host_workspace_paths(result)
    return result


def _cmd_emit(args: argparse.Namespace) -> int:
    expected_sha = None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
    try:
        doc = build_dispatch_audit(
            Path(args.scenario),
            Path(args.handoffs),
            Path(args.orbital_fixture),
            Path(args.multisite_script),
            expected_scenario_sha256=expected_sha,
        )
        if args.out is not None:
            return _write_json_out(Path(args.out), doc)
        sys.stdout.write(s7.canonical_json(doc))
    except (OSError, ValueError, s7.ContractError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    audit_path = Path(args.file)
    try:
        verify_vendored_contract_pin()
        load_pinned_scenario(Path(args.scenario))
        rebuilt = build_dispatch_audit(
            Path(args.scenario),
            Path(args.handoffs),
            Path(args.orbital_fixture),
            Path(args.multisite_script),
        )
        rebuilt_bytes = s7.canonical_json_bytes(rebuilt)
        committed_obj, committed_bytes = _load_strict_json_file(
            audit_path, label="dispatch audit"
        )
    except (OSError, ValueError, s7.ContractError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if rebuilt_bytes != committed_bytes:
        print(
            f"DRIFT: {audit_path} differs from re-emitted bytes "
            f"(committed={s7.sha256_bytes(committed_bytes)}, "
            f"rebuilt={s7.sha256_bytes(rebuilt_bytes)})",
            file=sys.stderr,
        )
        return 2
    summary = committed_obj.get("summary", {}) if isinstance(committed_obj, dict) else {}
    if (
        not isinstance(committed_obj, dict)
        or committed_obj.get("controls_robot") is not False
        or committed_obj.get("controls_flight") is not False
        or committed_obj.get("physical_flight_ready") is not False
        or summary.get("total_unmitigated_collisions") != 0
        or summary.get("leo_16orbit_eclipse_collisions") != 0
        or summary.get("software_auto_clears_unconfirmed_or_overdue") is not False
        or summary.get("check_window_contained_zero_double_counting_verified") is not True
    ):
        print(
            f"INVALID: {audit_path} violates safety, non-auto-clear, or zero-collision invariants",
            file=sys.stderr,
        )
        return 2

    print(
        f"OK: {audit_path} ({len(committed_bytes)} bytes, "
        f"sha256={s7.sha256_bytes(committed_bytes)}, "
        f"total_unmitigated_collisions=0, leo_16orbit_eclipse_collisions=0, "
        f"controls_robot=false, controls_flight=false)"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Emit and verify settlement-007 3-day consecutive post-storm recovery queue "
            "replay and 16-orbit/day 90-min LEO free-flyer & S0 downlink schedule audit."
        )
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def _add_inputs(p: argparse.ArgumentParser) -> None:
        p.add_argument("--scenario", default=str(DEFAULT_SCENARIO_PATH))
        p.add_argument("--handoffs", default=str(DEFAULT_HANDOFFS_PATH))
        p.add_argument("--orbital-fixture", default=str(DEFAULT_ORBITAL_FIXTURE_PATH))
        p.add_argument("--multisite-script", default=str(DEFAULT_MULTISITE_SCRIPT_PATH))

    p_emit = sub.add_parser(
        "emit",
        help="Emit canonical aerial-multiday-recovery-and-16orbit-leo-audit/1 JSON.",
    )
    _add_inputs(p_emit)
    p_emit.add_argument("--out", default=None)
    p_emit.add_argument("--allow-unpinned-scenario", action="store_true")
    p_emit.set_defaults(func=_cmd_emit)

    p_chk = sub.add_parser(
        "check",
        help="Verify pinned scenario, byte-exact re-emission, and zero unmitigated collisions.",
    )
    _add_inputs(p_chk)
    p_chk.add_argument("--file", default=str(DEFAULT_AUDIT_OUT_PATH))
    p_chk.set_defaults(func=_cmd_check)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Deterministic minute-level multisite storm, workshop, orbital sunlit-window, and
handoffs queue-delta collision auditor for ``aerial-workload-study`` (``settlement-006``).

Pure Python standard library (Python 3.11+ compatible). Reads only local repository files
(``examples/settlement-006/scenario.json``, ``handoffs.json``,
``examples/habitat-orbital-resource-exploration.json``, and ``settlement_multisite.py``);
never modifies ``handoffs.json`` or any ``settlement-001..005`` artifact and never reads
sibling repository paths at runtime.

Audits four coupled operational domains at 1-minute resolution:
1. Florida wet-season & Day-2 extended convective storm deferral (``12:00-19:00`` outage,
   ``11:30-12:00`` mitigated partial pre-storm charging window with ``0.5 kWh >= 0.250729 kWh``
   and ``0`` unmitigated collisions).
2. OCE ``WO-DRN-001`` workshop coupling (``3.019618 h/wk`` recurring spares envelope inside
   ``3.5 h/wk`` slot -> ``0.480382 h/wk`` headroom, ``0`` collisions against aerial/charging
   and storm windows).
3. ``orbital-station`` ``limited_envelope`` pressurized-interior free-flyer placeholder
   (``20 min/d`` scheduled strictly inside ``examples/habitat-orbital-resource-exploration.json``
   sunlit generation windows ``[0, 360)`` and ``[720, 1080)`` with ``0`` eclipse collisions,
   citing ``settlement_multisite.py`` lines ``645-679``).
4. ``audit.py`` ``handoffs.json`` baseline + synthetic storm-deferred queue delta analysis.

AI-assisted personal hobby and learning prototype (agent-run; owner review pending).
Fail-closed non-authorization flags remain active (``controls_robot=false``,
``controls_flight=false``, ``physical_operation_authorized=false``,
``construction_authorized=false``, ``site_approved=false``, ``resolves_human_gate=false``,
``human_review_still_required=true``). ``BG-001..015`` remain UNRESOLVED,
``sustainability`` remains ``not_assessed``, ``physical_flight_ready`` remains ``false``,
and ``habitability_assessed`` remains ``false``.

Usage:
  python3 -B settlement_006_dispatch_audit.py emit --out examples/settlement-006/multisite-storm-workshop-dispatch-audit.json
  python3 -B settlement_006_dispatch_audit.py check
"""

from __future__ import annotations

import argparse
import copy
from decimal import Decimal, ROUND_HALF_EVEN
from fractions import Fraction
import os
from pathlib import Path
import stat
import sys
import tempfile
from typing import Any

import audit
import settlement_006_contract as s6
import settlement_multisite as sm
import strict_inputs

REPO_ROOT = Path(__file__).resolve().parent
REPO_NAME = "aerial-workload-study"
ZONE_ID = "drone-ops"

AUDIT_SCHEMA = "aerial-multisite-storm-workshop-dispatch-audit/1"

DEFAULT_SCENARIO_PATH = REPO_ROOT / "examples" / "settlement-006" / "scenario.json"
DEFAULT_HANDOFFS_PATH = REPO_ROOT / "handoffs.json"
DEFAULT_ORBITAL_FIXTURE_PATH = (
    REPO_ROOT / "examples" / "habitat-orbital-resource-exploration.json"
)
DEFAULT_MULTISITE_SCRIPT_PATH = REPO_ROOT / "settlement_multisite.py"
DEFAULT_AUDIT_OUT_PATH = (
    REPO_ROOT / "examples" / "settlement-006" / "multisite-storm-workshop-dispatch-audit.json"
)
VENDORED_CONTRACT_PATH = REPO_ROOT / "settlement_006_contract.py"

PINNED_SCENARIO_BYTES = 16069
PINNED_SCENARIO_SHA256 = (
    "ede4fbba0218b1fc2a05c4cf329e0730f952c81094161a45395d13ed16e92ff8"
)
PINNED_CONTRACT_BYTES = 96957
PINNED_CONTRACT_SHA256 = (
    "334ecabac318a5b1de02e80c9c0de48862f680bea3ca8269428d02e5cadc6aca"
)
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)

ORBITAL_MULTISITE_LINE_START = 645
ORBITAL_MULTISITE_LINE_END = 679
ORBITAL_MULTISITE_LINE_REF = "settlement_multisite.py:645-679"

GENERATED_BY = (
    "python3 -B settlement_006_dispatch_audit.py emit "
    "--out examples/settlement-006/multisite-storm-workshop-dispatch-audit.json"
)

# Florida storm & charging schedule constants (exact integer minutes & Fractions).
FL_MORNING_FLIGHT_START = 360  # 06:00
FL_MORNING_FLIGHT_END = 600  # 10:00
FL_NOMINAL_CHARGE_START = 690  # 11:30
FL_NOMINAL_CHARGE_END = 750  # 12:30
FL_MITIGATED_CHARGE_START = 690  # 11:30
FL_MITIGATED_CHARGE_END = 720  # 12:00
FL_BASE_STORM_START = 900  # 15:00
FL_BASE_STORM_END = 1140  # 19:00
FL_DAY2_EXTENDED_STORM_START = 720  # 12:00
FL_DAY2_EXTENDED_STORM_END = 1140  # 19:00
FL_DOCK_POWER_KW = Fraction(1, 1)
FL_PACK_NOMINAL_WH = Fraction(222, 10)  # 22.2 Wh
FL_PACK_USABLE_DOD = Fraction(80, 100)  # 80%
FL_CHARGER_EFF = Fraction(85, 100)  # 85%
FL_PACKS_PER_OP_DAY = 12  # 2 h/op-day * 6 packs/h = 12 packs/op-day (72 packs/wk over Mon-Sat)
FL_OPERATING_DAYS_PER_WEEK = 6

# OCE WO-DRN-001 workshop slot coupling constants (exact Fractions; zero sibling reads).
OCE_WO_DRN_001_SLOT_HOURS_PER_WEEK = Fraction(7, 2)  # 3.5 h/wk (0.5 h/day * 7)
OCE_WO_DRN_001_SLOT_MINUTES_PER_DAY = 30
OCE_WO_DRN_001_DAILY_START = 600  # 10:00
OCE_WO_DRN_001_DAILY_END = 630  # 10:30
# Reconciled recurring envelope from follow-me-drone-agent R2 CAD + BOM airframe/mount spares:
# CAD: (2402+2292+10564)/3600/12 + 4793/3600/8 + (3/12 + 1/8)*0.25 = 0.613368055555...
# BOM: (150/15 + 0.25)/8 + (30/15 + 0.25)/4 + (30/15 + 0.25)/4 = 2.40625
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
WO_DRN_001_ONE_TIME_KIT_PRINT_HOURS = Fraction(2402 + 2292 + 10564 + 4793, 3600)
WO_DRN_001_ONE_TIME_KIT_SETUP_HOURS = Fraction(1, 1)

# Orbital-station pressurized interior free-flyer placeholder schedule (20 min/d = 2 x 10 min).
ORBITAL_SORTIES: tuple[dict[str, Any], ...] = (
    {
        "end_minute": 70,
        "notes": "Pressurized-cabin interior free-flyer sortie 1 inside sunlit generation step 0 [0, 360).",
        "sortie_id": "orb-ff-01",
        "start_minute": 60,
        "window_role": "interior_free_flyer_sortie",
    },
    {
        "end_minute": 790,
        "notes": "Pressurized-cabin interior free-flyer sortie 2 inside sunlit generation step 2 [720, 1080).",
        "sortie_id": "orb-ff-02",
        "start_minute": 780,
        "window_role": "interior_free_flyer_sortie",
    },
)
ORBITAL_SUPERVISION_WINDOWS: tuple[dict[str, Any], ...] = (
    {
        "end_minute": 70,
        "notes": "Crew supervision and receipt review window for orb-ff-01 (15 min).",
        "window_id": "orb-sup-01",
        "start_minute": 55,
    },
    {
        "end_minute": 790,
        "notes": "Crew supervision and receipt review window for orb-ff-02 (15 min).",
        "window_id": "orb-sup-02",
        "start_minute": 775,
    },
)

BASELINE_EARLY_AS_OF_MINUTE = 45
BASELINE_AUDIT_AS_OF_MINUTE = 60
STORM_ONSET_RELATIVE_MINUTE = 30
STORM_DEFERRAL_SHIFT_MINUTES = 420  # 7h Day-2 convective outage (12:00-19:00)
STORM_POST_DEADLINE_AS_OF_MINUTE = 61
STORM_RECOVERY_AS_OF_MINUTE = 500

_HOST_WORKSPACE_ROOT = "/" + "workspace"
_HOST_WORKSPACE_PREFIX = _HOST_WORKSPACE_ROOT + "/"


def _fmt_hhmm(minute: int) -> str:
    return f"{minute // 60:02d}:{minute % 60:02d}"


def _fmt_frac(value: Fraction) -> str:
    dec = Decimal(value.numerator) / Decimal(value.denominator)
    return s6.fmt_decimal(dec)


def _fmt_pct_4dp(ratio: Fraction) -> str:
    pct = (Decimal(ratio.numerator * 100) / Decimal(ratio.denominator)).quantize(
        Decimal("0.0001"), rounding=ROUND_HALF_EVEN
    )
    return s6.fmt_decimal(pct)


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
                raise s6.ContractError(
                    f"refusing to traverse '..' after a missing directory in output path: {out_path}"
                ) from exc
            for rem in parents_top_down[idx:]:
                try:
                    os.mkdir(rem)
                except FileExistsError:
                    rem_stat = os.lstat(rem)
                    if stat.S_ISLNK(rem_stat.st_mode):
                        raise s6.ContractError(
                            f"refusing to write through symlink path: {out_path}"
                        ) from None
                    if not stat.S_ISDIR(rem_stat.st_mode):
                        raise s6.ContractError(
                            f"refusing to write under non-directory parent: {rem}"
                        ) from None
                except OSError as mkdir_exc:
                    raise s6.ContractError(
                        f"could not create output parent directory safely: {rem}"
                    ) from mkdir_exc
            break
        except OSError as exc:
            raise s6.ContractError(f"output parent directory is not accessible: {parent}") from exc
        if stat.S_ISLNK(parent_stat.st_mode):
            raise s6.ContractError(f"refusing to write through symlink path: {out_path}")
        if not stat.S_ISDIR(parent_stat.st_mode):
            raise s6.ContractError(f"refusing to write under non-directory parent: {parent}")

    for parent in parents_top_down:
        try:
            parent_stat = os.lstat(parent)
        except OSError as exc:
            raise s6.ContractError(f"output parent directory is not accessible: {parent}") from exc
        if stat.S_ISLNK(parent_stat.st_mode):
            raise s6.ContractError(f"refusing to write through symlink path: {out_path}")
        if not stat.S_ISDIR(parent_stat.st_mode):
            raise s6.ContractError(f"refusing to write under non-directory parent: {parent}")


def _write_json_out(out_path: Path, obj: Any) -> int:
    """Atomically write canonical JSON to a regular non-symlink output path."""
    out_path = Path(out_path)
    try:
        if out_path.name in ("", ".", ".."):
            raise s6.ContractError(f"refusing to write to non-regular file path: {out_path}")
        _ensure_safe_output_parent_dirs(out_path)
        try:
            existing = os.lstat(out_path)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise s6.ContractError(f"output path is not accessible: {out_path}") from exc
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise s6.ContractError(f"refusing to write through symlink path: {out_path}")
            if not stat.S_ISREG(existing.st_mode):
                raise s6.ContractError(
                    f"refusing to write to non-regular file path: {out_path}"
                )
            mode = stat.S_IMODE(existing.st_mode)
        else:
            mode = _default_file_mode()

        payload = s6.canonical_json_bytes(obj)
        if len(payload) > strict_inputs.MAX_INPUT_BYTES:
            raise s6.ContractError(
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
                    raise s6.ContractError(f"output write made no progress: {out_path}")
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
                    raise s6.ContractError(f"refusing to write through symlink path: {out_path}")
                if not stat.S_ISREG(pre_replace.st_mode):
                    raise s6.ContractError(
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
    except (OSError, s6.ContractError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {out_path} ({len(payload)} bytes, sha256={s6.sha256_bytes(payload)})")
    return 0


def _read_regular_bytes(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a bounded regular file via strict_inputs while preserving symlink diagnostics."""
    try:
        return strict_inputs.read_regular_file(path, max_bytes=max_bytes, label=label)
    except strict_inputs.StrictInputError as exc:
        if exc.kind in (strict_inputs.KIND_SYMLINK, strict_inputs.KIND_SYMLINK_PARENT):
            raise s6.ContractError(f"refusing to read through symlink path: {path}") from exc
        raise s6.ContractError(str(exc)) from exc


def _load_strict_json_file(
    path: Path, *, max_bytes: int = strict_inputs.MAX_INPUT_BYTES, label: str
) -> tuple[Any, bytes]:
    raw = _read_regular_bytes(path, max_bytes=max_bytes, label=label)
    try:
        parsed = strict_inputs.parse_strict_json(raw, path, max_bytes=max_bytes)
    except strict_inputs.StrictInputError as exc:
        raise s6.ContractError(str(exc)) from exc
    return parsed, raw


def verify_vendored_contract_pin(path: Path = VENDORED_CONTRACT_PATH) -> str:
    """Verify byte length and SHA-256 digest of vendored ``settlement_006_contract.py``."""
    raw = _read_regular_bytes(
        path, max_bytes=strict_inputs.MAX_PIN_BYTES, label="vendored contract"
    )
    actual_sha = s6.sha256_bytes(raw)
    if len(raw) != PINNED_CONTRACT_BYTES:
        raise s6.ContractError(
            f"{path}: vendored contract byte-length mismatch "
            f"(expected {PINNED_CONTRACT_BYTES}, got {len(raw)})"
        )
    if actual_sha != PINNED_CONTRACT_SHA256:
        raise s6.ContractError(
            f"{path}: vendored contract SHA-256 mismatch "
            f"(expected {PINNED_CONTRACT_SHA256}, got {actual_sha})"
        )
    return actual_sha


def load_pinned_scenario(
    scenario_path: Path = DEFAULT_SCENARIO_PATH,
    *,
    expected_sha256: str | None = PINNED_SCENARIO_SHA256,
) -> tuple[dict[str, Any], str]:
    """Load, validate, and optionally SHA-256-pin ``examples/settlement-006/scenario.json``."""
    raw = _read_regular_bytes(
        scenario_path, max_bytes=strict_inputs.MAX_INPUT_BYTES, label="scenario"
    )
    if expected_sha256 is not None and len(raw) != PINNED_SCENARIO_BYTES:
        raise s6.ContractError(
            f"scenario byte-length mismatch: expected {PINNED_SCENARIO_BYTES}, got {len(raw)}"
        )
    try:
        strict_inputs.parse_strict_json(
            raw, scenario_path, max_bytes=strict_inputs.MAX_INPUT_BYTES
        )
    except strict_inputs.StrictInputError as exc:
        raise s6.ContractError(str(exc)) from exc
    scenario, scenario_sha = s6.load_scenario(scenario_path)
    if expected_sha256 is not None and scenario_sha != expected_sha256:
        raise s6.ContractError(
            f"scenario SHA-256 mismatch: expected {expected_sha256}, got {scenario_sha}"
        )
    return scenario, scenario_sha


def interval_overlap_minutes(a_start: int, a_end: int, b_start: int, b_end: int) -> int:
    """Return exact overlap minutes for two half-open intervals ``[a_start, a_end)`` and ``[b_start, b_end)``."""
    if a_start > a_end or b_start > b_end:
        raise ValueError("interval start_minute must be <= end_minute")
    return max(0, min(a_end, b_end) - max(a_start, b_start))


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
    """Verify whether a scheduled interval is 100% covered by one or more allowed intervals."""
    s_start = int(scheduled["start_minute"])
    s_end = int(scheduled["end_minute"])
    duration = s_end - s_start
    covered_by = [
        str(w["id"])
        for w in allowed_windows
        if int(w["start_minute"]) <= s_start and s_end <= int(w["end_minute"])
    ]
    total_overlap = sum(
        interval_overlap_minutes(s_start, s_end, int(w["start_minute"]), int(w["end_minute"]))
        for w in allowed_windows
    )
    return {
        "contained_in_single_window": bool(covered_by),
        "covering_window_ids": covered_by,
        "duration_minutes": duration,
        "end_hhmm": _fmt_hhmm(s_end),
        "end_minute": s_end,
        "fully_covered_minutes": total_overlap == duration,
        "id": str(scheduled["id"]),
        "start_hhmm": _fmt_hhmm(s_start),
        "start_minute": s_start,
        "uncovered_minutes": max(0, duration - total_overlap),
    }


def _verify_multisite_orbital_citation(multisite_path: Path) -> dict[str, Any]:
    """Verify ``settlement_multisite.py`` lines 645-679 contain the orbital-station block."""
    raw = _read_regular_bytes(
        multisite_path, max_bytes=strict_inputs.MAX_PIN_BYTES, label="multisite script"
    )
    lines = raw.decode("utf-8").splitlines()
    if len(lines) < ORBITAL_MULTISITE_LINE_END:
        raise s6.ContractError(
            f"{multisite_path}: fewer than {ORBITAL_MULTISITE_LINE_END} lines"
        )
    start_line = lines[ORBITAL_MULTISITE_LINE_START - 1]
    end_line = lines[ORBITAL_MULTISITE_LINE_END - 1]
    block_text = "\n".join(
        lines[ORBITAL_MULTISITE_LINE_START - 1 : ORBITAL_MULTISITE_LINE_END]
    )
    if '"orbital-station": {' not in start_line:
        raise s6.ContractError(
            f"{multisite_path}:{ORBITAL_MULTISITE_LINE_START} does not open 'orbital-station' block"
        )
    if "limited_envelope" not in block_text or "20.0" not in block_text or "}," not in end_line:
        raise s6.ContractError(
            f"{ORBITAL_MULTISITE_LINE_REF} missing expected orbital-station limited_envelope spec"
        )
    return {
        "end_line": ORBITAL_MULTISITE_LINE_END,
        "file": "settlement_multisite.py",
        "line_range": f"{ORBITAL_MULTISITE_LINE_START}-{ORBITAL_MULTISITE_LINE_END}",
        "sha256": s6.sha256_bytes(raw),
        "source_ref": ORBITAL_MULTISITE_LINE_REF,
        "start_line": ORBITAL_MULTISITE_LINE_START,
        "verified_contains_orbital_station_limited_envelope": True,
    }


def _audit_florida_storm_deferral() -> dict[str, Any]:
    """Minute-level collision audit for Florida baseline/wet storm and Day-2 12:00-19:00 outage."""
    pack_usable_wh = FL_PACK_NOMINAL_WH * FL_PACK_USABLE_DOD
    wall_wh_per_pack = pack_usable_wh / FL_CHARGER_EFF
    daily_lipo_kwh = (FL_PACKS_PER_OP_DAY * wall_wh_per_pack) / 1000
    weekly_lipo_kwh = daily_lipo_kwh * FL_OPERATING_DAYS_PER_WEEK

    base_outage = [
        {
            "end_minute": FL_BASE_STORM_END,
            "id": "florida-base-convective-outage-1500-1900",
            "start_minute": FL_BASE_STORM_START,
        }
    ]
    day2_outage = [
        {
            "end_minute": FL_DAY2_EXTENDED_STORM_END,
            "id": "florida-day2-extended-convective-outage-1200-1900",
            "start_minute": FL_DAY2_EXTENDED_STORM_START,
        }
    ]

    nominal_schedule = [
        {
            "end_minute": FL_MORNING_FLIGHT_END,
            "id": "fl-morning-aerial-scouting-0600-1000",
            "start_minute": FL_MORNING_FLIGHT_START,
        },
        {
            "end_minute": FL_NOMINAL_CHARGE_END,
            "id": "fl-nominal-drone-dock-charge-1130-1230",
            "start_minute": FL_NOMINAL_CHARGE_START,
        },
    ]
    unmitigated_day2_with_contrast = [
        *nominal_schedule,
        {
            "end_minute": 960,
            "id": "fl-unmitigated-afternoon-storm-contrast-1500-1600",
            "start_minute": 900,
        },
    ]
    mitigated_day2_schedule = [
        {
            "end_minute": FL_MORNING_FLIGHT_END,
            "id": "fl-day2-morning-aerial-scouting-0600-1000",
            "start_minute": FL_MORNING_FLIGHT_START,
        },
        {
            "end_minute": FL_MITIGATED_CHARGE_END,
            "id": "fl-day2-mitigated-prestorm-charge-1130-1200",
            "start_minute": FL_MITIGATED_CHARGE_START,
        },
    ]
    recovery_day3_schedule = [
        {
            "end_minute": FL_MORNING_FLIGHT_END,
            "id": "fl-day3-post-storm-recovery-scouting-0600-1000",
            "start_minute": FL_MORNING_FLIGHT_START,
        },
        {
            "end_minute": FL_NOMINAL_CHARGE_END,
            "id": "fl-day3-nominal-drone-dock-charge-1130-1230",
            "start_minute": FL_NOMINAL_CHARGE_START,
        },
    ]

    base_collisions = find_interval_collisions(nominal_schedule, base_outage)
    unmitigated_day2_collisions = find_interval_collisions(
        unmitigated_day2_with_contrast, day2_outage
    )
    mitigated_day2_collisions = find_interval_collisions(
        mitigated_day2_schedule, day2_outage
    )
    recovery_day3_collisions = find_interval_collisions(
        recovery_day3_schedule, base_outage
    )

    prestorm_duration_h = Fraction(
        FL_MITIGATED_CHARGE_END - FL_MITIGATED_CHARGE_START, 60
    )
    prestorm_energy_kwh = FL_DOCK_POWER_KW * prestorm_duration_h  # 0.5 kWh
    prestorm_margin_kwh = prestorm_energy_kwh - daily_lipo_kwh  # 0.249271 kWh
    prestorm_util = daily_lipo_kwh / prestorm_energy_kwh  # 50.1459%

    return {
        "baseline_and_wet_day_1500_1900": {
            "collision_count": len(base_collisions),
            "collisions": base_collisions,
            "outage_window_hhmm": f"{_fmt_hhmm(FL_BASE_STORM_START)}-{_fmt_hhmm(FL_BASE_STORM_END)}",
            "scheduled_windows": [
                {
                    "end_hhmm": _fmt_hhmm(w["end_minute"]),
                    "end_minute": w["end_minute"],
                    "id": w["id"],
                    "start_hhmm": _fmt_hhmm(w["start_minute"]),
                    "start_minute": w["start_minute"],
                }
                for w in nominal_schedule
            ],
        },
        "contract_references": [
            "rural-florida-agriculture/config/storm-sequence-example.json",
            "rural-florida-agriculture/config/florida-elevated-humid-storm.json",
            "rural-florida-agriculture/examples/settlement-003/weekly-operations-calendar.json",
            "rural-florida-agriculture/examples/settlement-005/compound-microgrid-stress.json",
            "follow-me-drone-agent/examples/settlement-006/r3-tolerance-and-weather-analysis.json",
        ],
        "day2_extended_storm_1200_1900": {
            "mitigated_prestorm_charge_window": {
                "available_energy_kwh": _fmt_frac(prestorm_energy_kwh),
                "covers_full_daily_lipo_demand": prestorm_energy_kwh >= daily_lipo_kwh,
                "duration_minutes": FL_MITIGATED_CHARGE_END - FL_MITIGATED_CHARGE_START,
                "end_hhmm": _fmt_hhmm(FL_MITIGATED_CHARGE_END),
                "end_minute": FL_MITIGATED_CHARGE_END,
                "margin_kwh": _fmt_frac(prestorm_margin_kwh),
                "required_daily_lipo_kwh": _fmt_frac(daily_lipo_kwh),
                "required_weekly_lipo_kwh": _fmt_frac(weekly_lipo_kwh),
                "start_hhmm": _fmt_hhmm(FL_MITIGATED_CHARGE_START),
                "start_minute": FL_MITIGATED_CHARGE_START,
                "utilization_percent": _fmt_pct_4dp(prestorm_util),
            },
            "mitigated_schedule_collision_count": len(mitigated_day2_collisions),
            "mitigated_schedule_collisions": mitigated_day2_collisions,
            "mitigated_windows": [
                {
                    "end_hhmm": _fmt_hhmm(w["end_minute"]),
                    "end_minute": w["end_minute"],
                    "id": w["id"],
                    "start_hhmm": _fmt_hhmm(w["start_minute"]),
                    "start_minute": w["start_minute"],
                }
                for w in mitigated_day2_schedule
            ],
            "outage_duration_minutes": FL_DAY2_EXTENDED_STORM_END
            - FL_DAY2_EXTENDED_STORM_START,
            "outage_window_hhmm": (
                f"{_fmt_hhmm(FL_DAY2_EXTENDED_STORM_START)}-"
                f"{_fmt_hhmm(FL_DAY2_EXTENDED_STORM_END)}"
            ),
            "unmitigated_counterfactual_collision_count": len(
                unmitigated_day2_collisions
            ),
            "unmitigated_counterfactual_collisions": unmitigated_day2_collisions,
        },
        "day3_post_storm_recovery": {
            "collision_count": len(recovery_day3_collisions),
            "collisions": recovery_day3_collisions,
            "deferred_scouting_window_hhmm": (
                f"{_fmt_hhmm(FL_MORNING_FLIGHT_START)}-{_fmt_hhmm(FL_MORNING_FLIGHT_END)}"
            ),
        },
        "site_id": "earth-surface-rural-florida",
        "unmitigated_collisions_in_mitigated_plan": (
            len(base_collisions)
            + len(mitigated_day2_collisions)
            + len(recovery_day3_collisions)
        ),
    }


def _audit_oce_wo_drn_001_workshop() -> dict[str, Any]:
    """Minute-level & weekly budget collision audit for OCE WO-DRN-001 workshop coupling."""
    headroom_h = OCE_WO_DRN_001_SLOT_HOURS_PER_WEEK - WO_DRN_001_RECURRING_ENVELOPE_HOURS
    util_frac = WO_DRN_001_RECURRING_ENVELOPE_HOURS / OCE_WO_DRN_001_SLOT_HOURS_PER_WEEK

    site_flight_h = (
        ("earth-subsurface", Fraction(14, 1)),
        ("earth-surface-rural-florida", Fraction(12, 1)),
        ("sky-island", Fraction(7, 1)),
    )
    ref_h = Fraction(14, 1)
    per_site: list[dict[str, Any]] = []
    for site_id, fh in site_flight_h:
        scale = fh / ref_h
        duty_h = WO_DRN_001_RECURRING_ENVELOPE_HOURS * scale
        duty_headroom = OCE_WO_DRN_001_SLOT_HOURS_PER_WEEK - duty_h
        per_site.append(
            {
                "drone_flight_hours_per_week": _fmt_frac(fh),
                "duty_scale": _fmt_frac(scale),
                "duty_scaled_headroom_hours_per_week": _fmt_frac(duty_headroom),
                "duty_scaled_hours_per_week": _fmt_frac(duty_h),
                "envelope_headroom_hours_per_week": _fmt_frac(headroom_h),
                "envelope_hours_per_week": _fmt_frac(WO_DRN_001_RECURRING_ENVELOPE_HOURS),
                "fits_within_wo_drn_001": duty_h <= OCE_WO_DRN_001_SLOT_HOURS_PER_WEEK,
                "site_id": site_id,
            }
        )

    workshop_window = [
        {
            "end_minute": OCE_WO_DRN_001_DAILY_END,
            "id": "oce-wo-drn-001-daily-bay-fab-01-slot-1000-1030",
            "start_minute": OCE_WO_DRN_001_DAILY_START,
        }
    ]
    external_windows = [
        {
            "end_minute": FL_MORNING_FLIGHT_END,
            "id": "fl-morning-aerial-scouting-0600-1000",
            "start_minute": FL_MORNING_FLIGHT_START,
        },
        {
            "end_minute": FL_MITIGATED_CHARGE_END,
            "id": "fl-day2-mitigated-prestorm-charge-1130-1200",
            "start_minute": FL_MITIGATED_CHARGE_START,
        },
        {
            "end_minute": FL_DAY2_EXTENDED_STORM_END,
            "id": "florida-day2-extended-convective-outage-1200-1900",
            "start_minute": FL_DAY2_EXTENDED_STORM_START,
        },
    ]
    workshop_collisions = find_interval_collisions(workshop_window, external_windows)

    return {
        "contract_references": [
            "open-construction-equipment:BAY-FAB-01/WO-DRN-001",
            "follow-me-drone-agent/examples/settlement-005/spares-fab-coupling-v2.json",
            "follow-me-drone-agent/examples/settlement-006/r3-tolerance-and-weather-analysis.json",
        ],
        "daily_slot_window": {
            "duration_minutes": OCE_WO_DRN_001_SLOT_MINUTES_PER_DAY,
            "end_hhmm": _fmt_hhmm(OCE_WO_DRN_001_DAILY_END),
            "end_minute": OCE_WO_DRN_001_DAILY_END,
            "start_hhmm": _fmt_hhmm(OCE_WO_DRN_001_DAILY_START),
            "start_minute": OCE_WO_DRN_001_DAILY_START,
        },
        "double_counting_prevented": True,
        "envelope_fits_within_wo_drn_001": (
            WO_DRN_001_RECURRING_ENVELOPE_HOURS <= OCE_WO_DRN_001_SLOT_HOURS_PER_WEEK
        ),
        "envelope_headroom_hours_per_week": _fmt_frac(headroom_h),
        "envelope_headroom_minutes_per_week": _fmt_frac(headroom_h * 60),
        "envelope_hours_per_week": _fmt_frac(WO_DRN_001_RECURRING_ENVELOPE_HOURS),
        "envelope_minutes_per_week": _fmt_frac(WO_DRN_001_RECURRING_ENVELOPE_HOURS * 60),
        "envelope_utilization_percent": _fmt_pct_4dp(util_frac),
        "oce_slot_budget_hours_per_week": _fmt_frac(OCE_WO_DRN_001_SLOT_HOURS_PER_WEEK),
        "oce_slot_budget_minutes_per_week": int(OCE_WO_DRN_001_SLOT_HOURS_PER_WEEK * 60),
        "oce_slot_category": "drone_airframe_and_mount_spares",
        "oce_station_id": "BAY-FAB-01",
        "oce_work_order_id": "WO-DRN-001",
        "one_time_cad_commissioning_kit_separate": {
            "bay_hours_per_kit": _fmt_frac(
                WO_DRN_001_ONE_TIME_KIT_PRINT_HOURS + WO_DRN_001_ONE_TIME_KIT_SETUP_HOURS
            ),
            "oce_job_id": "DRONE-PRINTABLE-SPARES-KIT",
            "print_hours_per_kit": _fmt_frac(WO_DRN_001_ONE_TIME_KIT_PRINT_HOURS),
            "r3_printed": False,
            "setup_hours_per_kit": _fmt_frac(WO_DRN_001_ONE_TIME_KIT_SETUP_HOURS),
        },
        "per_site_breakdown": per_site,
        "workshop_interval_collision_count": len(workshop_collisions),
        "workshop_interval_collisions": workshop_collisions,
    }


def _audit_orbital_station_sunlit_windows(
    orbital_fixture_path: Path,
    multisite_path: Path,
) -> dict[str, Any]:
    """Minute-level containment and eclipse-collision audit for orbital-station limited_envelope."""
    doc, _ = _load_strict_json_file(orbital_fixture_path, label="orbital fixture")
    orbital_summary = sm.load_orbital_fixture_summary(orbital_fixture_path)
    citation = _verify_multisite_orbital_citation(multisite_path)
    entry = doc["scenarios"][0]
    step_hours = int(entry["step_hours"])
    step_minutes = step_hours * 60

    sunlit_windows: list[dict[str, Any]] = []
    eclipse_windows: list[dict[str, Any]] = []
    for idx, step in enumerate(entry["steps"]):
        start_min = idx * step_minutes
        end_min = (idx + 1) * step_minutes
        supply_kw = Decimal(str(step["supply_kw"]))
        load_kw = Decimal(str(step["load_kw"]))
        rec = {
            "end_hhmm": _fmt_hhmm(end_min),
            "end_minute": end_min,
            "event": str(step["event"]),
            "id": f"orbital-step-{idx}-{'sunlit' if supply_kw > 0 else 'eclipse'}",
            "load_kw": s6.fmt_decimal(load_kw),
            "net_kw": s6.fmt_decimal(supply_kw - load_kw),
            "start_hhmm": _fmt_hhmm(start_min),
            "start_minute": start_min,
            "step_index": idx,
            "supply_kw": s6.fmt_decimal(supply_kw),
        }
        if supply_kw > 0:
            sunlit_windows.append(rec)
        else:
            eclipse_windows.append(rec)

    scheduled_sorties = [
        {
            "end_minute": int(s["end_minute"]),
            "id": str(s["sortie_id"]),
            "notes": str(s["notes"]),
            "start_minute": int(s["start_minute"]),
        }
        for s in ORBITAL_SORTIES
    ]
    scheduled_supervision = [
        {
            "end_minute": int(w["end_minute"]),
            "id": str(w["window_id"]),
            "notes": str(w["notes"]),
            "start_minute": int(w["start_minute"]),
        }
        for w in ORBITAL_SUPERVISION_WINDOWS
    ]

    sortie_containment = [
        check_window_contained(s, sunlit_windows) for s in scheduled_sorties
    ]
    supervision_containment = [
        check_window_contained(w, sunlit_windows) for w in scheduled_supervision
    ]
    sortie_eclipse_collisions = find_interval_collisions(
        scheduled_sorties, eclipse_windows
    )
    supervision_eclipse_collisions = find_interval_collisions(
        scheduled_supervision, eclipse_windows
    )

    # Unmitigated eclipse counterfactual: placing a 10-min sortie inside step 1 eclipse [360, 720).
    eclipse_counterfactual_sortie = [
        {
            "end_minute": 430,
            "id": "orb-ff-eclipse-counterfactual",
            "start_minute": 420,
        }
    ]
    counterfactual_collisions = find_interval_collisions(
        eclipse_counterfactual_sortie, eclipse_windows
    )

    total_sortie_min = sum(s["end_minute"] - s["start_minute"] for s in scheduled_sorties)
    total_supervision_min = sum(
        w["end_minute"] - w["start_minute"] for w in scheduled_supervision
    )
    total_sunlit_min = sum(w["end_minute"] - w["start_minute"] for w in sunlit_windows)
    sunlit_util = Fraction(total_sortie_min, total_sunlit_min)

    return {
        "all_sorties_strictly_inside_sunlit_windows": all(
            c["contained_in_single_window"] for c in sortie_containment
        ),
        "all_supervision_strictly_inside_sunlit_windows": all(
            c["contained_in_single_window"] for c in supervision_containment
        ),
        "applicability": "limited_envelope",
        "crew_supervision_hours_per_day": _fmt_frac(Fraction(total_supervision_min, 60)),
        "crew_supervision_minutes_per_day": total_supervision_min,
        "dispatch_mode": "pressurized_microgravity_free_flyer_placeholder",
        "eclipse_collision_count": len(sortie_eclipse_collisions)
        + len(supervision_eclipse_collisions),
        "eclipse_counterfactual_collision_count": len(counterfactual_collisions),
        "eclipse_counterfactual_collisions": counterfactual_collisions,
        "eclipse_windows": eclipse_windows,
        "external_vacuum_rotorcraft_flight_claimed": False,
        "free_flyer_minutes_per_day": total_sortie_min,
        "microgravity_exposed_prop_drone_claimed": False,
        "multisite_citation": citation,
        "orbital_fixture": {
            "cycle_hours": s6.fmt_decimal(orbital_summary["cycle_hours"]),
            "eclipse_hours_per_day": s6.fmt_decimal(orbital_summary["eclipse_hours_per_day"]),
            "fixture_id": orbital_summary["fixture_id"],
            "generation_window_hours_per_day": s6.fmt_decimal(
                orbital_summary["generation_window_hours_per_day"]
            ),
            "sha256": orbital_summary["sha256"],
            "source_ref": orbital_summary["source_ref"],
            "step_count": orbital_summary["step_count"],
            "step_hours": s6.fmt_decimal(orbital_summary["step_hours"]),
        },
        "scheduled_sorties": sortie_containment,
        "scheduled_supervision_windows": supervision_containment,
        "site_id": "orbital-station",
        "sortie_eclipse_collisions": sortie_eclipse_collisions,
        "sunlit_generation_minutes_per_day": total_sunlit_min,
        "sunlit_utilization_percent": _fmt_pct_4dp(sunlit_util),
        "sunlit_windows": sunlit_windows,
        "supervision_eclipse_collisions": supervision_eclipse_collisions,
    }


def _audit_handoffs_baseline_and_storm_deferred(handoffs_path: Path) -> dict[str, Any]:
    """Run ``audit.py`` on untouched ``handoffs.json`` plus a synthetic storm-deferred counterfactual."""
    handoffs_obj, raw = _load_strict_json_file(handoffs_path, label="handoffs fixture")
    handoffs_sha = s6.sha256_bytes(raw)
    if handoffs_sha != PINNED_HANDOFFS_SHA256:
        raise s6.ContractError(
            f"{handoffs_path}: handoffs.json SHA-256 mismatch "
            f"(expected {PINNED_HANDOFFS_SHA256}, got {handoffs_sha})"
        )

    baseline_45 = audit.audit_document(handoffs_obj, as_of=BASELINE_EARLY_AS_OF_MINUTE)
    baseline_60 = audit.audit_document(handoffs_obj, as_of=BASELINE_AUDIT_AS_OF_MINUTE)

    # Construct in-memory synthetic storm-deferred counterfactual (never writes handoffs.json):
    # Convective storm onset at relative minute 30 shifts any handoff completing > 30 by +420 min
    # (7h Day-2 convective outage 12:00-19:00), keeping original ready/due deadlines fixed.
    deferred_doc = copy.deepcopy(handoffs_obj)
    shifted_jobs: list[dict[str, Any]] = []
    for scenario in deferred_doc["scenarios"]:
        for h in scenario["handoffs"]:
            orig_min = int(h["completed_minute"])
            if orig_min > STORM_ONSET_RELATIVE_MINUTE:
                new_min = orig_min + STORM_DEFERRAL_SHIFT_MINUTES
                h["completed_minute"] = new_min
                shifted_jobs.append(
                    {
                        "deferred_completed_minute": new_min,
                        "evidence_recorded": bool(h["evidence_recorded"]),
                        "job_id": str(h["job_id"]),
                        "original_completed_minute": orig_min,
                        "scenario": str(scenario["id"]),
                        "shift_minutes": STORM_DEFERRAL_SHIFT_MINUTES,
                    }
                )
    shifted_jobs.sort(key=lambda r: (r["scenario"], r["job_id"]))

    deferred_60 = audit.audit_document(deferred_doc, as_of=BASELINE_AUDIT_AS_OF_MINUTE)
    deferred_61 = audit.audit_document(
        deferred_doc, as_of=STORM_POST_DEADLINE_AS_OF_MINUTE
    )
    deferred_500 = audit.audit_document(deferred_doc, as_of=STORM_RECOVERY_AS_OF_MINUTE)

    def _flatten_queue(reports: list[dict[str, Any]]) -> list[str]:
        out: list[str] = []
        for rep in sorted(reports, key=lambda r: r["scenario"]):
            out.extend(rep["review_queue"])
        return out

    def _summarize_snapshot(reports: list[dict[str, Any]]) -> dict[str, Any]:
        rows = []
        for rep in sorted(reports, key=lambda r: r["scenario"]):
            rows.append(
                {
                    "job_count": int(rep["job_count"]),
                    "review_queue": list(rep["review_queue"]),
                    "review_queue_count": len(rep["review_queue"]),
                    "scenario": str(rep["scenario"]),
                    "status_counts": dict(rep["summary"]),
                }
            )
        return {
            "job_count": sum(r["job_count"] for r in rows),
            "review_queue": _flatten_queue(reports),
            "review_queue_count": sum(r["review_queue_count"] for r in rows),
            "scenarios": rows,
        }

    base_45_sum = _summarize_snapshot(baseline_45)
    base_60_sum = _summarize_snapshot(baseline_60)
    def_60_sum = _summarize_snapshot(deferred_60)
    def_61_sum = _summarize_snapshot(deferred_61)
    def_500_sum = _summarize_snapshot(deferred_500)

    return {
        "audit_module_ref": "audit.py",
        "baseline_as_of_45": base_45_sum,
        "baseline_as_of_60": base_60_sum,
        "baseline_queue_delta_45_to_60": audit.review_queue_changes(
            base_45_sum["review_queue"], base_60_sum["review_queue"]
        ),
        "handoffs_bytes": len(raw),
        "handoffs_file": "handoffs.json",
        "handoffs_sha256": handoffs_sha,
        "handoffs_untouched": True,
        "storm_deferred_counterfactual": {
            "as_of_60_during_storm": def_60_sum,
            "as_of_61_post_deadline_spike": def_61_sum,
            "as_of_500_post_recovery": def_500_sum,
            "delta_baseline_60_vs_storm_60": audit.review_queue_changes(
                base_60_sum["review_queue"], def_60_sum["review_queue"]
            ),
            "delta_baseline_60_vs_storm_61": audit.review_queue_changes(
                base_60_sum["review_queue"], def_61_sum["review_queue"]
            ),
            "delta_storm_61_vs_recovery_500": audit.review_queue_changes(
                def_61_sum["review_queue"], def_500_sum["review_queue"]
            ),
            "deferral_shift_minutes": STORM_DEFERRAL_SHIFT_MINUTES,
            "max_review_queue_spike_delta": (
                def_61_sum["review_queue_count"] - base_60_sum["review_queue_count"]
            ),
            "shifted_handoffs": shifted_jobs,
            "software_auto_clears_unconfirmed_or_overdue": False,
            "storm_onset_relative_minute": STORM_ONSET_RELATIVE_MINUTE,
        },
    }


def _check_no_host_workspace_paths(obj: Any) -> None:
    def _walk(val: Any) -> None:
        if isinstance(val, str):
            if _HOST_WORKSPACE_PREFIX in val or val.strip() == _HOST_WORKSPACE_ROOT:
                raise s6.ContractError("output must not contain host workspace path")
        elif isinstance(val, dict):
            for k, v in val.items():
                if isinstance(k, str) and (
                    _HOST_WORKSPACE_PREFIX in k or k.strip() == _HOST_WORKSPACE_ROOT
                ):
                    raise s6.ContractError("output key must not contain host workspace path")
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
    """Build deterministic ``aerial-multisite-storm-workshop-dispatch-audit/1`` artifact."""
    scenario, scenario_sha = load_pinned_scenario(
        scenario_path, expected_sha256=expected_scenario_sha256
    )
    florida = _audit_florida_storm_deferral()
    workshop = _audit_oce_wo_drn_001_workshop()
    orbital = _audit_orbital_station_sunlit_windows(
        orbital_fixture_path, multisite_path
    )
    handoffs_delta = _audit_handoffs_baseline_and_storm_deferred(handoffs_path)

    total_mitigated_collisions = (
        florida["unmitigated_collisions_in_mitigated_plan"]
        + workshop["workshop_interval_collision_count"]
        + orbital["eclipse_collision_count"]
    )

    result: dict[str, Any] = {
        "construction_authorized": False,
        "controls_flight": False,
        "controls_robot": False,
        "disclaimer": (
            "AI-assisted personal hobby and learning deterministic minute-level interval "
            "collision audit for aerial-workload-study (settlement-006, zone: drone-ops). "
            "Audits Florida storm and Day-2 extended convective outage (12:00-19:00) "
            "pre-storm charging mitigation (11:30-12:00, 0.5 kWh >= 0.250729 kWh, 0 "
            "unmitigated collisions), OCE WO-DRN-001 workshop coupling (3.019618 h/wk "
            "within 3.5 h/wk slot = 0.480382 h/wk headroom), orbital-station "
            "limited_envelope pressurized-interior free-flyer placeholder (20 min/d "
            "strictly inside habitat-orbital-resource-exploration.json sunlit generation "
            "windows, citing settlement_multisite.py lines 645-679, 0 eclipse collisions, "
            "never claiming exposed-prop drone flight in microgravity or external vacuum "
            "flight), and audit.py handoffs.json baseline plus storm-deferred queue delta "
            "analysis. All quantities are synthetic and illustrative (evidence-only "
            "workload simulation; owner review pending). BG-001..015 remain UNRESOLVED, "
            "sustainability remains not_assessed, physical_flight_ready remains false, "
            "habitability_assessed remains false, controls_robot remains false, and "
            "controls_flight remains false."
        ),
        "florida_storm_deferral_audit": florida,
        "gate_status_changed": False,
        "generated_by": GENERATED_BY,
        "habitability_assessed": False,
        "handoffs_baseline_and_storm_deferred_audit": handoffs_delta,
        "human_review_still_required": True,
        "oce_wo_drn_001_workshop_audit": workshop,
        "orbital_station_sunlit_window_audit": orbital,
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
            "examples/settlement-006/scenario.json",
            "audit.py",
            "handoffs.json",
            "examples/habitat-orbital-resource-exploration.json",
            "settlement_multisite.py",
        ],
        "summary": {
            "florida_day2_mitigated_collisions": florida["day2_extended_storm_1200_1900"][
                "mitigated_schedule_collision_count"
            ],
            "florida_day2_unmitigated_counterfactual_collisions": florida[
                "day2_extended_storm_1200_1900"
            ]["unmitigated_counterfactual_collision_count"],
            "handoffs_baseline_as_of_60_review_queue_count": handoffs_delta[
                "baseline_as_of_60"
            ]["review_queue_count"],
            "handoffs_storm_deferred_as_of_61_review_queue_count": handoffs_delta[
                "storm_deferred_counterfactual"
            ]["as_of_61_post_deadline_spike"]["review_queue_count"],
            "oce_wo_drn_001_headroom_hours_per_week": workshop[
                "envelope_headroom_hours_per_week"
            ],
            "oce_wo_drn_001_workshop_collisions": workshop[
                "workshop_interval_collision_count"
            ],
            "orbital_station_eclipse_collisions": orbital["eclipse_collision_count"],
            "orbital_station_eclipse_counterfactual_collisions": orbital[
                "eclipse_counterfactual_collision_count"
            ],
            "orbital_station_multisite_line_range": orbital["multisite_citation"][
                "line_range"
            ],
            "total_unmitigated_collisions": total_mitigated_collisions,
        },
        "sustainability": "not_assessed",
        "synthetic": True,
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
        sys.stdout.write(s6.canonical_json(doc))
    except (OSError, ValueError, s6.ContractError) as exc:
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
        rebuilt_bytes = s6.canonical_json_bytes(rebuilt)
        committed_obj, committed_bytes = _load_strict_json_file(
            audit_path, label="dispatch audit"
        )
    except (OSError, ValueError, s6.ContractError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if rebuilt_bytes != committed_bytes:
        print(
            f"DRIFT: {audit_path} differs from re-emitted bytes "
            f"(committed={s6.sha256_bytes(committed_bytes)}, "
            f"rebuilt={s6.sha256_bytes(rebuilt_bytes)})",
            file=sys.stderr,
        )
        return 2
    if (
        not isinstance(committed_obj, dict)
        or committed_obj.get("controls_robot") is not False
        or committed_obj.get("controls_flight") is not False
        or committed_obj.get("physical_flight_ready") is not False
        or committed_obj.get("summary", {}).get("total_unmitigated_collisions") != 0
    ):
        print(
            f"INVALID: {audit_path} violates safety or zero-unmitigated-collision invariants",
            file=sys.stderr,
        )
        return 2

    print(
        f"OK: {audit_path} ({len(committed_bytes)} bytes, "
        f"sha256={s6.sha256_bytes(committed_bytes)}, "
        f"total_unmitigated_collisions=0, controls_robot=false, controls_flight=false)"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Emit and verify settlement-006 minute-level multisite storm, workshop, "
            "orbital sunlit-window, and handoffs queue-delta collision audit."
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
        help="Emit canonical aerial-multisite-storm-workshop-dispatch-audit/1 JSON.",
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

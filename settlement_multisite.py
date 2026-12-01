#!/usr/bin/env python3
"""Synthetic settlement-002 multi-site contribution and aerial dispatch feasibility CLI.

AI-assisted hobby and learning prototype for ``aerial-workload-study``
(zone ``drone-ops``) spanning all 7 comparative sites in ``settlement-002``
(``earth-subsurface``, ``earth-underwater``, ``mars-subsurface``,
``moon-subsurface``, ``orbital-station``, ``satellite-platform``,
``sky-island``) while keeping ``deep-space-ship`` explicitly deferred.

All quantities, fleet-sizing estimates, and site profiles are synthetic and
illustrative. This module reads explicit local JSON files only, never resolves
any BG-001..015 human quality gate, leaves sustainability ``not_assessed``,
never imputes unmodeled physical resources, and never authorizes flight, robot,
site, or construction operations.
"""

from __future__ import annotations

import argparse
from decimal import Decimal
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any

import audit
from oce_evidence import read_json_file


SCENARIO_V2_SCHEMA = "settlement-scenario/2"
CONTRIBUTION_V2_SCHEMA = "settlement-contribution/2"
SITE_FEASIBILITY_SCHEMA = "synthetic-aerial-multisite-feasibility/2"
ORBITAL_FIXTURE_SCHEMA = "synthetic-habitat-resources/1"

SCENARIO_ID = "settlement-002"
PINNED_SCENARIO_BYTES = 9129
PINNED_SCENARIO_SHA256 = (
    "6ea84242c01b3dfdb44ce62723e6de99651c0ccab531f7f120cfd0ea1b35e9ea"
)
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)
PINNED_ORBITAL_FIXTURE_SHA256 = (
    "7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc"
)

REPO_NAME = "aerial-workload-study"
ZONE_ID = "drone-ops"

GENERATED_BY = (
    "python3 -B settlement_multisite.py emit "
    "--out examples/settlement-002/contribution.json"
)
SITE_FEASIBILITY_SOURCE_REF = "examples/settlement-002/site-feasibility.json"
ORBITAL_FIXTURE_SOURCE_REF = "examples/habitat-orbital-resource-exploration.json"

DEFAULT_NOMINAL_ENDURANCE_MIN = Decimal("10.0")
DEFAULT_SETTLEMENT_001_SUPPLY_MIN = Decimal("1.5")

MAX_SCENARIO_BYTES = 65_536
MAX_HANDOFFS_BYTES = 65_536
MAX_ORBITAL_FIXTURE_BYTES = 65_536
MAX_OUTPUT_BYTES = 131_072

UNRESOLVED_BG_GATES = tuple(f"BG-{i:03d}" for i in range(1, 16))

EXPECTED_SITE_IDS = (
    "earth-subsurface",
    "earth-underwater",
    "mars-subsurface",
    "moon-subsurface",
    "orbital-station",
    "satellite-platform",
    "sky-island",
)

VALID_SITE_TIERS = frozenset({"priority_integrated", "comparative_exploration"})
VALID_APPLICABILITIES = frozenset({"applicable", "limited_envelope", "not_applicable"})
VALID_DIRECTIONS = frozenset({"demand", "supply"})
VALID_RESOURCE_STATUSES = frozenset({"derived", "declared_assumption", "not_assessed"})
VALID_SERVICE_DIRECTIONS = frozenset({"provides", "needs"})
VALID_SERVICE_STATUSES = frozenset(
    {"derived", "declared_assumption", "not_assessed", "evidence_only", "planned"}
)

REQUIRED_SCENARIO_V2_KEYS = frozenset(
    {
        "schema",
        "scenario_id",
        "synthetic",
        "disclaimer",
        "horizon_days",
        "population",
        "resources",
        "sites",
        "deferred_sites",
        "zones",
        "services",
    }
)
REQUIRED_SITE_META_KEYS = frozenset(
    {
        "site_id",
        "title",
        "tier",
        "gravity_g",
        "atmosphere_mode",
        "resupply_mode",
        "source_fixture",
    }
)
REQUIRED_CONTRIBUTION_V2_KEYS = frozenset(
    {
        "schema",
        "scenario_id",
        "scenario_sha256",
        "repo",
        "zone_id",
        "synthetic",
        "site_profiles",
        "services",
        "dependencies",
        "gates",
        "generated_by",
    }
)
REQUIRED_SITE_PROFILE_KEYS = frozenset(
    {"site_id", "applicability", "applicability_note", "resources"}
)
REQUIRED_RESOURCE_KEYS = frozenset(
    {"resource", "direction", "value", "status", "basis", "source_ref"}
)
REQUIRED_SERVICE_KEYS = frozenset(
    {"service_id", "direction", "counterpart_zone", "status", "description"}
)
REQUIRED_DEPENDENCY_KEYS = frozenset({"on_repo", "reason"})

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_EXTENSION_SERVICE_RE = re.compile(r"^x_[a-z0-9]+(?:_[a-z0-9]+)*$")

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_SCENARIO_PATH = REPO_ROOT / "examples" / "settlement-002" / "scenario.json"
DEFAULT_HANDOFFS_PATH = REPO_ROOT / "handoffs.json"
DEFAULT_ORBITAL_FIXTURE_PATH = REPO_ROOT / ORBITAL_FIXTURE_SOURCE_REF

FEASIBILITY_NOTICE = (
    "Synthetic 7-site aerial dispatch feasibility and fleet-sizing gap analysis "
    "for settlement-002 only (AI-assisted hobby/learning prototype; owner review "
    "pending). All schedules, site subsets, and 10 min/sortie fleet-sizing counts "
    "are illustrative. BG-001..015 remain UNRESOLVED, integrated deep-space-ship "
    "remains deferred, sustainability remains not_assessed, unmodeled physical "
    "resources are never imputed, and no flight, robot, site, or construction "
    "authorization is granted."
)


def canonical_json_bytes(obj: Any) -> bytes:
    """Return canonical UTF-8 LF JSON bytes with sorted keys and 2-space indent."""
    text = (
        json.dumps(
            obj,
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    )
    return text.encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _decimal_to_float(value: Decimal) -> float:
    return float(round(value, 6))


def _format_num(value: Decimal) -> str:
    if value == value.to_integral_value():
        return str(int(value))
    return f"{float(round(value, 6)):g}"


def _ceil_div_decimal(numerator: Decimal, denominator: Decimal) -> int:
    if numerator <= 0:
        return 0
    quotient, remainder = divmod(numerator, denominator)
    return int(quotient) + (1 if remainder > 0 else 0)


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_valid_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )


def _parse_positive_decimal(value: float | int | str | Decimal, label: str) -> Decimal:
    if isinstance(value, bool):
        raise ValueError(f"{label} must be a positive finite number")
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value))
    except Exception as exc:
        raise ValueError(f"{label} must be a valid decimal number") from exc
    if not dec.is_finite() or dec <= 0:
        raise ValueError(f"{label} must be a positive finite number")
    return dec


def _parse_non_negative_decimal(value: float | int | str | Decimal, label: str) -> Decimal:
    if isinstance(value, bool):
        raise ValueError(f"{label} must be a non-negative finite number")
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value))
    except Exception as exc:
        raise ValueError(f"{label} must be a valid decimal number") from exc
    if not dec.is_finite() or dec < 0:
        raise ValueError(f"{label} must be a non-negative finite number")
    return dec


def validate_scenario_v2(obj: Any) -> dict[str, Any]:
    """Validate a settlement-scenario/2 object and verify drone-ops membership."""
    if not isinstance(obj, dict):
        raise ValueError("settlement scenario must be a JSON object")

    keys = set(obj.keys())
    missing = sorted(REQUIRED_SCENARIO_V2_KEYS - keys)
    extra = sorted(keys - REQUIRED_SCENARIO_V2_KEYS)
    if missing:
        raise ValueError(f"settlement scenario missing required keys: {', '.join(missing)}")
    if extra:
        raise ValueError(f"settlement scenario unexpected keys: {', '.join(extra)}")
    if obj["schema"] != SCENARIO_V2_SCHEMA:
        raise ValueError(f"settlement scenario schema must be {SCENARIO_V2_SCHEMA!r}")
    if not _is_non_empty_str(obj["scenario_id"]):
        raise ValueError("settlement scenario scenario_id must be a non-empty string")
    if obj["synthetic"] is not True:
        raise ValueError("settlement scenario synthetic must be true")
    if not _is_non_empty_str(obj["disclaimer"]):
        raise ValueError("settlement scenario disclaimer must be a non-empty string")

    horizon = obj["horizon_days"]
    if type(horizon) is not int or horizon <= 0:
        raise ValueError("settlement scenario horizon_days must be a positive integer")

    pop = obj["population"]
    if not isinstance(pop, dict) or type(pop.get("residents")) is not int or pop["residents"] <= 0:
        raise ValueError("settlement scenario population.residents must be a positive integer")

    resources = obj["resources"]
    if (
        not isinstance(resources, list)
        or not resources
        or not all(_is_non_empty_str(r) for r in resources)
        or len(set(resources)) != len(resources)
    ):
        raise ValueError("settlement scenario resources must be unique non-empty strings")

    sites = obj["sites"]
    if not isinstance(sites, list) or not sites:
        raise ValueError("settlement scenario sites must be a non-empty list")
    seen_sites: set[str] = set()
    for idx, site in enumerate(sites):
        if not isinstance(site, dict) or set(site.keys()) != REQUIRED_SITE_META_KEYS:
            raise ValueError(
                f"settlement scenario sites[{idx}] must have exact keys "
                f"{sorted(REQUIRED_SITE_META_KEYS)}"
            )
        sid = site["site_id"]
        if not _is_non_empty_str(sid) or sid in seen_sites:
            raise ValueError(f"settlement scenario sites[{idx}].site_id must be unique non-empty")
        seen_sites.add(sid)
        if site["tier"] not in VALID_SITE_TIERS:
            raise ValueError(
                f"settlement scenario sites[{idx}].tier must be in {sorted(VALID_SITE_TIERS)}"
            )
        if not _is_valid_number(site["gravity_g"]):
            raise ValueError(
                f"settlement scenario sites[{idx}].gravity_g must be a finite non-negative number"
            )
        for key in ("title", "atmosphere_mode", "resupply_mode", "source_fixture"):
            if not _is_non_empty_str(site[key]):
                raise ValueError(f"settlement scenario sites[{idx}].{key} must be non-empty")

    if seen_sites != set(EXPECTED_SITE_IDS):
        raise ValueError(
            f"settlement scenario sites must match {sorted(EXPECTED_SITE_IDS)}, "
            f"got {sorted(seen_sites)}"
        )

    deferred = obj["deferred_sites"]
    if not isinstance(deferred, list):
        raise ValueError("settlement scenario deferred_sites must be a list")
    for idx, item in enumerate(deferred):
        if not isinstance(item, dict):
            raise ValueError(f"settlement scenario deferred_sites[{idx}] must be an object")
        for key in ("site_id", "status", "boundary_ref", "reason"):
            if not _is_non_empty_str(item.get(key)):
                raise ValueError(
                    f"settlement scenario deferred_sites[{idx}].{key} must be non-empty"
                )

    zones = obj["zones"]
    if not isinstance(zones, list) or not zones:
        raise ValueError("settlement scenario zones must be a non-empty list")
    zone_map: dict[str, set[str]] = {}
    seen_repos: set[str] = set()
    for idx, zone in enumerate(zones):
        if not isinstance(zone, dict):
            raise ValueError(f"settlement scenario zones[{idx}] must be an object")
        zid = zone.get("zone_id")
        if not _is_non_empty_str(zid) or zid in zone_map:
            raise ValueError(f"settlement scenario zones[{idx}].zone_id must be unique non-empty")
        if not _is_non_empty_str(zone.get("title")):
            raise ValueError(f"settlement scenario zones[{idx}].title must be non-empty")
        repos = zone.get("repos")
        if not isinstance(repos, list) or not repos or not all(_is_non_empty_str(r) for r in repos):
            raise ValueError(f"settlement scenario zones[{idx}].repos must be non-empty strings")
        for repo in repos:
            if repo in seen_repos:
                raise ValueError(f"duplicate repo across settlement scenario zones: {repo!r}")
            seen_repos.add(repo)
        zone_map[zid] = set(repos)

    if ZONE_ID not in zone_map or REPO_NAME not in zone_map[ZONE_ID]:
        raise ValueError(
            f"settlement scenario must list {REPO_NAME!r} under zone {ZONE_ID!r}"
        )

    services = obj["services"]
    if not isinstance(services, list) or not services:
        raise ValueError("settlement scenario services must be a non-empty list")
    seen_services: set[str] = set()
    for idx, svc in enumerate(services):
        if not isinstance(svc, dict):
            raise ValueError(f"settlement scenario services[{idx}] must be an object")
        sid = svc.get("service_id")
        if not _is_non_empty_str(sid) or sid in seen_services:
            raise ValueError(f"settlement scenario services[{idx}].service_id must be unique")
        seen_services.add(sid)
        if svc.get("provider_zone") not in zone_map:
            raise ValueError(
                f"settlement scenario services[{idx}].provider_zone is not declared in zones"
            )
        if not _is_non_empty_str(svc.get("description")):
            raise ValueError(f"settlement scenario services[{idx}].description must be non-empty")

    return obj


def load_scenario_v2(
    path: Path = DEFAULT_SCENARIO_PATH,
    *,
    expected_sha256: str | None = PINNED_SCENARIO_SHA256,
) -> tuple[dict[str, Any], str]:
    """Read, validate, and optionally SHA-256 verify a settlement-scenario/2 file."""
    doc, raw = read_json_file(path, "settlement-002 scenario", MAX_SCENARIO_BYTES)
    digest = sha256_bytes(raw)
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256):
            raise ValueError("expected_sha256 must be a lowercase SHA-256 digest")
        if digest != expected_sha256:
            raise ValueError(
                f"settlement-002 scenario SHA-256 mismatch: expected {expected_sha256}, got {digest}"
            )
    validated = validate_scenario_v2(doc)
    return validated, digest


def load_orbital_fixture_summary(path: Path = DEFAULT_ORBITAL_FIXTURE_PATH) -> dict[str, Any]:
    """Read and summarize examples/habitat-orbital-resource-exploration.json."""
    doc, raw = read_json_file(path, "orbital habitat fixture", MAX_ORBITAL_FIXTURE_BYTES)
    if not isinstance(doc, dict) or doc.get("schema") != ORBITAL_FIXTURE_SCHEMA:
        raise ValueError(
            f"orbital habitat fixture schema must be {ORBITAL_FIXTURE_SCHEMA!r}"
        )
    scenarios = doc.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("orbital habitat fixture must contain a non-empty scenarios list")
    entry = scenarios[0]
    if not isinstance(entry, dict) or not _is_non_empty_str(entry.get("id")):
        raise ValueError("orbital habitat fixture scenario[0] must be an object with non-empty id")
    step_hours = _parse_positive_decimal(entry.get("step_hours"), "orbital fixture step_hours")
    steps = entry.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ValueError("orbital habitat fixture steps must be a non-empty list")

    generation_steps = 0
    eclipse_steps = 0
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            raise ValueError(f"orbital habitat fixture steps[{idx}] must be an object")
        supply_kw = _parse_non_negative_decimal(
            step.get("supply_kw"), f"orbital fixture steps[{idx}].supply_kw"
        )
        _parse_non_negative_decimal(
            step.get("load_kw"), f"orbital fixture steps[{idx}].load_kw"
        )
        if supply_kw > 0:
            generation_steps += 1
        else:
            eclipse_steps += 1

    cycle_hours = step_hours * Decimal(len(steps))
    generation_hours = step_hours * Decimal(generation_steps)
    eclipse_hours = step_hours * Decimal(eclipse_steps)

    return {
        "fixture_id": entry["id"],
        "source_ref": ORBITAL_FIXTURE_SOURCE_REF,
        "sha256": sha256_bytes(raw),
        "step_hours": _decimal_to_float(step_hours),
        "step_count": len(steps),
        "cycle_hours": _decimal_to_float(cycle_hours),
        "generation_step_count": generation_steps,
        "eclipse_step_count": eclipse_steps,
        "generation_window_hours_per_day": _decimal_to_float(generation_hours),
        "eclipse_hours_per_day": _decimal_to_float(eclipse_hours),
    }


def compute_handoffs_horizon(handoffs_doc: dict[str, Any]) -> int:
    """Return the latest relative minute referenced across all jobs and handoffs."""
    audit.validate_document(handoffs_doc)
    horizon = 0
    for scenario in handoffs_doc["scenarios"]:
        for job in scenario["jobs"]:
            horizon = max(horizon, job["ready_minute"], job["due_minute"])
        for handoff in scenario["handoffs"]:
            horizon = max(horizon, handoff["completed_minute"])
            if "evidence_minute" in handoff:
                horizon = max(horizon, handoff["evidence_minute"])
    return horizon


def compute_baseline_workload(
    handoffs_doc: dict[str, Any],
    *,
    as_of: int | None = None,
) -> dict[str, Any]:
    """Derive daily aerial flight windows and dispatch crew hours from handoffs.json."""
    effective_as_of = (
        compute_handoffs_horizon(handoffs_doc)
        if as_of is None
        else audit.minute(as_of, "as_of")
    )
    audits = audit.audit_document(handoffs_doc, as_of=effective_as_of)

    scenario_rows: list[dict[str, Any]] = []
    total_jobs = 0
    total_window_minutes = 0
    total_span_minutes = 0
    total_review_queue = 0
    total_unconfirmed = 0
    total_overdue = 0

    for audited in audits:
        jobs = audited["jobs"]
        window_minutes = sum(job["due_minute"] - job["ready_minute"] for job in jobs)
        min_ready = min(job["ready_minute"] for job in jobs)
        max_endpoint = max(
            max(
                job["due_minute"],
                job["completed_minute"] if job["completed_minute"] is not None else 0,
                job.get("evidence_minute", 0),
            )
            for job in jobs
        )
        span_minutes = max_endpoint - min_ready
        review_queue = list(audited["review_queue"])

        total_jobs += audited["job_count"]
        total_window_minutes += window_minutes
        total_span_minutes += span_minutes
        total_review_queue += len(review_queue)
        total_unconfirmed += audited["summary"]["unconfirmed"]
        total_overdue += audited["summary"]["overdue"]

        scenario_rows.append(
            {
                "scenario": audited["scenario"],
                "job_count": audited["job_count"],
                "scheduled_window_minutes": window_minutes,
                "dispatch_span_minutes": span_minutes,
                "review_queue_count": len(review_queue),
                "review_queue": review_queue,
                "status_counts": dict(audited["summary"]),
            }
        )

    scenario_rows.sort(key=lambda row: row["scenario"])
    drone_minutes_dec = Decimal(total_window_minutes)
    crew_hours_dec = Decimal(total_span_minutes) / Decimal(60)

    return {
        "as_of_minute": effective_as_of,
        "scheduled_job_count": total_jobs,
        "drone_flight_minutes_per_day": _decimal_to_float(drone_minutes_dec),
        "drone_flight_minutes_decimal": drone_minutes_dec,
        "dispatch_span_minutes_per_day": total_span_minutes,
        "crew_hours_per_day": _decimal_to_float(crew_hours_dec),
        "crew_hours_decimal": crew_hours_dec,
        "review_queue_count": total_review_queue,
        "unconfirmed_job_count": total_unconfirmed,
        "overdue_job_count": total_overdue,
        "scenarios": scenario_rows,
    }


def _build_site_specifications(
    *,
    baseline: dict[str, Any],
    orbital: dict[str, Any],
    endurance_dec: Decimal,
) -> dict[str, dict[str, Any]]:
    """Return site-specific aerial dispatch applicability and workload rules for all 7 sites."""
    earth_drone_dec: Decimal = baseline["drone_flight_minutes_decimal"]
    earth_crew_dec: Decimal = baseline["crew_hours_decimal"]
    earth_drone_f = baseline["drone_flight_minutes_per_day"]
    earth_crew_f = baseline["crew_hours_per_day"]
    endurance_label = _format_num(endurance_dec)
    sky_sorties = _ceil_div_decimal(Decimal("90.0"), endurance_dec)
    mars_sorties = _ceil_div_decimal(Decimal("30.0"), endurance_dec)
    orbital_sorties = _ceil_div_decimal(Decimal("20.0"), endurance_dec)

    scenario_window_parts = [
        f"{row['scenario']} ({row['scheduled_window_minutes']} min across {row['job_count']} jobs)"
        for row in baseline["scenarios"]
    ]
    scenario_span_parts = [
        f"{row['scenario']} ({row['dispatch_span_minutes']} min)"
        for row in baseline["scenarios"]
    ]

    return {
        "earth-subsurface": {
            "applicability": "applicable",
            "applicability_note": (
                "Priority terrestrial subsurface bunker surface and corridor domain directly "
                f"modeled by handoffs.json ({earth_drone_f} drone-min/d scheduled job windows "
                f"and {earth_crew_f} crew-h/d active oversight span across "
                f"{baseline['scheduled_job_count']} jobs; synthetic/illustrative, "
                "controls_flight=false)."
            ),
            "dispatch_mode": "full_surface_and_corridor_rotorcraft",
            "substitution_note": None,
            "reference_supply_applicable": True,
            "drone_minutes": earth_drone_dec,
            "drone_status": "derived",
            "drone_source_ref": "handoffs.json",
            "drone_basis": (
                "Full derived baseline from one daily synthetic cycle of handoffs.json: "
                f"{' + '.join(scenario_window_parts)} = {earth_drone_f} min/day across "
                f"{baseline['scheduled_job_count']} jobs (matches settlement-001 earth-subsurface "
                "demand)."
            ),
            "crew_hours": earth_crew_dec,
            "crew_status": "derived",
            "crew_source_ref": "handoffs.json",
            "crew_basis": (
                "Full derived active dispatch and handoff-review oversight span from "
                f"handoffs.json ({' + '.join(scenario_span_parts)} = "
                f"{baseline['dispatch_span_minutes_per_day']} min / 60 = {earth_crew_f} "
                f"crew-h/day, covering {baseline['scheduled_job_count']} jobs with "
                f"{baseline['review_queue_count']} queued for review at minute "
                f"{baseline['as_of_minute']})."
            ),
        },
        "sky-island": {
            "applicability": "applicable",
            "applicability_note": (
                "High-altitude terrestrial atmosphere with intermittent wind-window dispatch "
                "subset (declared assumption: 90.0 drone-min/d — 50% of Earth baseline — and "
                "1.0 crew-h/d across calm operating windows; synthetic/illustrative, "
                "controls_flight=false)."
            ),
            "dispatch_mode": "wind_window_rotorcraft_subset",
            "substitution_note": (
                "High-wind outage windows defer external rotorcraft sorties rather than "
                "substituting non-aerial vehicles; wind-envelope flight physics are not modeled."
            ),
            "reference_supply_applicable": True,
            "drone_minutes": Decimal("90.0"),
            "drone_status": "declared_assumption",
            "drone_source_ref": SITE_FEASIBILITY_SOURCE_REF,
            "drone_basis": (
                "Declared assumption for high-altitude sky-island wind-window dispatch subset: "
                f"90.0 min/day (50% of the {earth_drone_f} min/day Earth baseline from "
                f"handoffs.json, {sky_sorties} nominal {endurance_label}-min sorties/day "
                "scheduled during calm windows)."
            ),
            "crew_hours": Decimal("1.0"),
            "crew_status": "declared_assumption",
            "crew_source_ref": SITE_FEASIBILITY_SOURCE_REF,
            "crew_basis": (
                "Declared assumption for sky-island wind-window aerial dispatch and handoff "
                "review oversight: 1.0 crew-h/day covering the reduced calm-window sortie cadence."
            ),
        },
        "mars-subsurface": {
            "applicability": "limited_envelope",
            "applicability_note": (
                "Pressurized interior corridor survey only (declared assumption: 30.0 drone-min/d "
                "and 0.5 crew-h/d inside 1-bar habitat bays). External thin-CO2 Martian "
                "atmosphere rotorcraft flight is explicitly out of scope for this terrestrial "
                "workload model."
            ),
            "dispatch_mode": "pressurized_interior_corridor_only",
            "substitution_note": (
                "External thin-CO2 Martian rotorcraft flight is out of scope; exterior "
                "excavation/perimeter telemetry requires non-terrestrial rotorcraft or surface "
                "rovers outside this repository."
            ),
            "reference_supply_applicable": False,
            "drone_minutes": Decimal("30.0"),
            "drone_status": "declared_assumption",
            "drone_source_ref": SITE_FEASIBILITY_SOURCE_REF,
            "drone_basis": (
                "Declared assumption for pressurized interior Mars subsurface corridor inspection "
                f"only: 30.0 min/day ({mars_sorties} nominal {endurance_label}-min interior "
                "sorties/day); external thin-CO2 rotorcraft flight is out of scope."
            ),
            "crew_hours": Decimal("0.5"),
            "crew_status": "declared_assumption",
            "crew_source_ref": SITE_FEASIBILITY_SOURCE_REF,
            "crew_basis": (
                "Declared assumption for Mars pressurized interior corridor survey dispatch and "
                "evidence review: 0.5 crew-h/day; external surface operations out of scope."
            ),
        },
        "orbital-station": {
            "applicability": "limited_envelope",
            "applicability_note": (
                "Pressurized microgravity interior free-flyer / orbital inspection schedule "
                "placeholder only (declared assumption: 20.0 drone-min/d and 0.5 crew-h/d, "
                f"timed within the {orbital['generation_window_hours_per_day']} h/d generation "
                f"windows of {ORBITAL_FIXTURE_SOURCE_REF}). External vacuum rotorcraft flight "
                "is physically impossible."
            ),
            "dispatch_mode": "pressurized_microgravity_free_flyer_placeholder",
            "substitution_note": (
                "External vacuum rotorcraft flight is impossible; interior schedule placeholder "
                "represents pressurized-cabin free-flyer inspection only and does not model "
                "microgravity propulsion or EVA robotics."
            ),
            "reference_supply_applicable": False,
            "drone_minutes": Decimal("20.0"),
            "drone_status": "declared_assumption",
            "drone_source_ref": ORBITAL_FIXTURE_SOURCE_REF,
            "drone_basis": (
                "Declared assumption for internal microgravity free-flyer / orbital inspection "
                f"schedule placeholder: 20.0 min/day ({orbital_sorties} nominal "
                f"{endurance_label}-min cabin sorties/day aligned "
                f"with the {orbital['generation_window_hours_per_day']} h/d generation windows "
                f"in {ORBITAL_FIXTURE_SOURCE_REF}); external vacuum flight is out of scope."
            ),
            "crew_hours": Decimal("0.5"),
            "crew_status": "declared_assumption",
            "crew_source_ref": ORBITAL_FIXTURE_SOURCE_REF,
            "crew_basis": (
                "Declared assumption for orbital-station internal free-flyer inspection "
                "supervision and receipt review: 0.5 crew-h/day referenced against "
                f"{ORBITAL_FIXTURE_SOURCE_REF}."
            ),
        },
        "moon-subsurface": {
            "applicability": "not_applicable",
            "applicability_note": (
                "Non-aerodynamic external lunar vacuum environment: aerial rotorcraft flight "
                "demand is 0.0 min/d and local aerial crew dispatch is 0.0 crew-h/d (declared "
                "assumption). Wheeled/legged rover or tethered inspection substitution is "
                "explicitly outside rotorcraft scope."
            ),
            "dispatch_mode": "non_aerodynamic_out_of_scope",
            "substitution_note": (
                "External lunar vacuum precludes aerodynamic rotorcraft flight; surface/subsurface "
                "rover or tethered inspection substitution is outside rotorcraft scope."
            ),
            "reference_supply_applicable": False,
            "drone_minutes": Decimal("0.0"),
            "drone_status": "declared_assumption",
            "drone_source_ref": SITE_FEASIBILITY_SOURCE_REF,
            "drone_basis": (
                "Declared assumption (0.0 min/day): non-aerodynamic lunar vacuum precludes "
                "rotorcraft aerial flight; rover or tethered inspection substitution is outside "
                "rotorcraft scope."
            ),
            "crew_hours": Decimal("0.0"),
            "crew_status": "declared_assumption",
            "crew_source_ref": SITE_FEASIBILITY_SOURCE_REF,
            "crew_basis": (
                "Declared assumption (0.0 crew-h/day): no local aerial rotorcraft dispatch on "
                "moon-subsurface; rover/ground-inspection oversight is outside rotorcraft scope."
            ),
        },
        "earth-underwater": {
            "applicability": "not_applicable",
            "applicability_note": (
                "Non-aerodynamic subsea pressurized habitat environment: aerial rotorcraft flight "
                "demand is 0.0 min/d and local aerial crew dispatch is 0.0 crew-h/d (declared "
                "assumption). Tethered/untethered ROV or AUV subsea inspection substitution is "
                "explicitly outside rotorcraft scope."
            ),
            "dispatch_mode": "non_aerodynamic_out_of_scope",
            "substitution_note": (
                "Subsea habitat environment precludes aerial rotorcraft operations; ROV/AUV "
                "underwater inspection substitution is outside rotorcraft scope."
            ),
            "reference_supply_applicable": False,
            "drone_minutes": Decimal("0.0"),
            "drone_status": "declared_assumption",
            "drone_source_ref": SITE_FEASIBILITY_SOURCE_REF,
            "drone_basis": (
                "Declared assumption (0.0 min/day): non-aerodynamic subsea domain precludes "
                "rotorcraft aerial flight; ROV/AUV subsea inspection substitution is outside "
                "rotorcraft scope."
            ),
            "crew_hours": Decimal("0.0"),
            "crew_status": "declared_assumption",
            "crew_source_ref": SITE_FEASIBILITY_SOURCE_REF,
            "crew_basis": (
                "Declared assumption (0.0 crew-h/day): no local aerial rotorcraft dispatch on "
                "earth-underwater; ROV/AUV subsea operator oversight is outside rotorcraft scope."
            ),
        },
        "satellite-platform": {
            "applicability": "not_applicable",
            "applicability_note": (
                "Uncrewed / periodically tended microgravity vacuum platform: aerial rotorcraft "
                "flight demand is 0.0 min/d and local crew dispatch is 0.0 crew-h/d (declared "
                "assumption). Ground-link telemetry and robotic servicing substitution are "
                "explicitly outside rotorcraft scope."
            ),
            "dispatch_mode": "non_aerodynamic_out_of_scope",
            "substitution_note": (
                "Uncrewed microgravity vacuum platform precludes aerodynamic rotorcraft flight "
                "and local resident crew dispatch; ground-link telemetry and robotic inspection "
                "substitution are outside rotorcraft scope."
            ),
            "reference_supply_applicable": False,
            "drone_minutes": Decimal("0.0"),
            "drone_status": "declared_assumption",
            "drone_source_ref": SITE_FEASIBILITY_SOURCE_REF,
            "drone_basis": (
                "Declared assumption (0.0 min/day): uncrewed vacuum satellite platform precludes "
                "aerodynamic rotorcraft flight; ground-link telemetry and robotic inspection "
                "substitution are outside rotorcraft scope."
            ),
            "crew_hours": Decimal("0.0"),
            "crew_status": "declared_assumption",
            "crew_source_ref": SITE_FEASIBILITY_SOURCE_REF,
            "crew_basis": (
                "Declared assumption (0.0 crew-h/day): uncrewed/tended satellite platform has no "
                "resident aerial dispatch crew; ground-link operations are outside rotorcraft "
                "scope."
            ),
        },
    }


def _unmodeled_resource_entries(site_id: str) -> dict[str, dict[str, Any]]:
    """Return the 7 unmodeled physical resources with status=not_assessed and value=null."""
    return {
        "electricity_kwh_per_day": {
            "resource": "electricity_kwh_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                f"aerial-workload-study models synthetic dispatch scheduling and provenance "
                f"bookkeeping only; workstation and drone battery charging electricity at "
                f"{site_id} are not modeled and never imputed."
            ),
            "source_ref": "README.md",
        },
        "water_l_per_day": {
            "resource": "water_l_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                f"aerial-workload-study does not model potable, process, or cooling water "
                f"consumption at {site_id}; not imputed."
            ),
            "source_ref": "README.md",
        },
        "floor_area_m2": {
            "resource": "floor_area_m2",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                f"aerial-workload-study does not model dispatch console, hangar, or staging "
                f"floor area at {site_id}; not imputed."
            ),
            "source_ref": "README.md",
        },
        "robot_hours_per_day": {
            "resource": "robot_hours_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                f"aerial-workload-study attaches inert provenance receipts (controls_robot=false) "
                f"without allocating robot operating hours at {site_id}; not imputed."
            ),
            "source_ref": "domain_survey_evidence.py",
        },
        "oxygen_kg_per_day": {
            "resource": "oxygen_kg_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                f"aerial-workload-study does not model crew metabolic or cabin oxygen demand at "
                f"{site_id}; not imputed."
            ),
            "source_ref": "README.md",
        },
        "consumables_kg_per_day": {
            "resource": "consumables_kg_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                f"aerial-workload-study does not model airframe spares, battery pack mass, or "
                f"daily consumables mass at {site_id}; not imputed."
            ),
            "source_ref": "README.md",
        },
        "food_kcal_per_day": {
            "resource": "food_kcal_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                f"aerial-workload-study does not model crew caloric food demand at {site_id}; "
                "not imputed."
            ),
            "source_ref": "README.md",
        },
    }


def _validate_resource_list(
    resources: Any,
    canonical_resources: list[str],
    prefix: str,
) -> list[str]:
    errors: list[str] = []
    canonical_set = set(canonical_resources)
    seen_resources: set[str] = set()
    seen_pairs: set[tuple[str, str]] = set()
    if not isinstance(resources, list):
        return [f"{prefix} must be a list"]

    for idx, entry in enumerate(resources):
        ep = f"{prefix}[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{ep} must be an object")
            continue
        ekeys = set(entry.keys())
        if ekeys != REQUIRED_RESOURCE_KEYS:
            missing = sorted(REQUIRED_RESOURCE_KEYS - ekeys)
            extra = sorted(ekeys - REQUIRED_RESOURCE_KEYS)
            if missing:
                errors.append(f"{ep} missing keys: {', '.join(missing)}")
            if extra:
                errors.append(f"{ep} unexpected keys: {', '.join(extra)}")

        res = entry.get("resource")
        if res not in canonical_set:
            errors.append(f"{ep}.resource {res!r} is not in scenario.resources")
        else:
            seen_resources.add(res)

        direction = entry.get("direction")
        if direction not in VALID_DIRECTIONS:
            errors.append(f"{ep}.direction must be 'demand' or 'supply'")
        elif res in canonical_set:
            pair = (res, direction)
            if pair in seen_pairs:
                errors.append(f"{ep} duplicates resource+direction {pair}")
            seen_pairs.add(pair)

        status = entry.get("status")
        value = entry.get("value")
        if status not in VALID_RESOURCE_STATUSES:
            errors.append(
                f"{ep}.status must be one of {sorted(VALID_RESOURCE_STATUSES)}"
            )
        elif status == "not_assessed":
            if value is not None:
                errors.append(f"{ep}.value must be null when status is 'not_assessed'")
        else:
            if value is None:
                errors.append(f"{ep}.value must be a number when status is {status!r}")
            elif not _is_valid_number(value):
                errors.append(
                    f"{ep}.value must be a finite non-negative number, got {value!r}"
                )

        if not _is_non_empty_str(entry.get("basis")):
            errors.append(f"{ep}.basis must be a non-empty string")
        if not _is_non_empty_str(entry.get("source_ref")):
            errors.append(f"{ep}.source_ref must be a non-empty string")

    missing_res = [r for r in canonical_resources if r not in seen_resources]
    if missing_res:
        errors.append(
            f"{prefix} must cover all {len(canonical_resources)} canonical resources; "
            f"missing: {', '.join(missing_res)}"
        )
    return errors


def validate_contribution_v2(
    obj: Any,
    scenario: dict[str, Any],
    expected_scenario_sha256: str,
) -> list[str]:
    """Validate a settlement-contribution/2 object against a loaded settlement-scenario/2."""
    errors: list[str] = []
    if not isinstance(obj, dict):
        return ["contribution root must be a JSON object"]

    keys = set(obj.keys())
    missing = sorted(REQUIRED_CONTRIBUTION_V2_KEYS - keys)
    extra = sorted(keys - REQUIRED_CONTRIBUTION_V2_KEYS)
    if missing:
        errors.append(f"missing required top-level keys: {', '.join(missing)}")
    if extra:
        errors.append(f"unexpected top-level keys: {', '.join(extra)}")

    if obj.get("schema") != CONTRIBUTION_V2_SCHEMA:
        errors.append(
            f"schema must be {CONTRIBUTION_V2_SCHEMA!r}, got {obj.get('schema')!r}"
        )
    if obj.get("scenario_id") != scenario["scenario_id"]:
        errors.append(
            f"scenario_id must be {scenario['scenario_id']!r}, got {obj.get('scenario_id')!r}"
        )

    sha = obj.get("scenario_sha256")
    if not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha):
        errors.append("scenario_sha256 must be a 64-character lowercase hex string")
    elif sha != expected_scenario_sha256:
        errors.append(
            f"scenario_sha256 mismatch: expected {expected_scenario_sha256}, got {sha}"
        )

    if obj.get("synthetic") is not True:
        errors.append("synthetic must be boolean true")

    zone_map = {z["zone_id"]: set(z["repos"]) for z in scenario["zones"]}
    zone_id = obj.get("zone_id")
    repo = obj.get("repo")
    if not _is_non_empty_str(zone_id) or zone_id not in zone_map:
        errors.append(f"zone_id {zone_id!r} is not declared in scenario.zones")
    if not _is_non_empty_str(repo):
        errors.append("repo must be a non-empty string")
    elif zone_id in zone_map and repo not in zone_map[zone_id]:
        errors.append(
            f"repo {repo!r} is not listed under zone {zone_id!r} "
            f"(expected one of {sorted(zone_map[zone_id])})"
        )

    if not _is_non_empty_str(obj.get("generated_by")):
        errors.append("generated_by must be a non-empty string")

    expected_site_ids = [s["site_id"] for s in scenario["sites"]]
    expected_site_set = set(expected_site_ids)
    canonical_resources = list(scenario["resources"])
    site_profiles = obj.get("site_profiles")
    seen_sites: set[str] = set()
    if not isinstance(site_profiles, list):
        errors.append("site_profiles must be a list")
    else:
        for idx, sp in enumerate(site_profiles):
            sp_prefix = f"site_profiles[{idx}]"
            if not isinstance(sp, dict):
                errors.append(f"{sp_prefix} must be an object")
                continue
            sp_keys = set(sp.keys())
            smissing = sorted(REQUIRED_SITE_PROFILE_KEYS - sp_keys)
            sextra = sorted(sp_keys - REQUIRED_SITE_PROFILE_KEYS)
            if smissing:
                errors.append(f"{sp_prefix} missing keys: {', '.join(smissing)}")
            if sextra:
                errors.append(f"{sp_prefix} unexpected keys: {', '.join(sextra)}")

            sid = sp.get("site_id")
            if sid not in expected_site_set:
                errors.append(
                    f"{sp_prefix}.site_id {sid!r} is not declared in scenario.sites"
                )
            elif sid in seen_sites:
                errors.append(f"{sp_prefix} duplicates site_id {sid!r}")
            else:
                seen_sites.add(sid)

            if sp.get("applicability") not in VALID_APPLICABILITIES:
                errors.append(
                    f"{sp_prefix}.applicability must be one of {sorted(VALID_APPLICABILITIES)}"
                )
            if not _is_non_empty_str(sp.get("applicability_note")):
                errors.append(f"{sp_prefix}.applicability_note must be a non-empty string")

            errors.extend(
                _validate_resource_list(
                    sp.get("resources"),
                    canonical_resources,
                    f"{sp_prefix}.resources",
                )
            )

        missing_sites = [s for s in expected_site_ids if s not in seen_sites]
        if missing_sites:
            errors.append(
                f"site_profiles must cover all {len(expected_site_ids)} scenario sites; "
                f"missing: {', '.join(missing_sites)}"
            )

    canonical_service_ids = {s["service_id"] for s in scenario["services"]}
    services = obj.get("services")
    seen_svc: set[tuple[str, str, str | None]] = set()
    if not isinstance(services, list):
        errors.append("services must be a list")
    else:
        for idx, entry in enumerate(services):
            prefix = f"services[{idx}]"
            if not isinstance(entry, dict):
                errors.append(f"{prefix} must be an object")
                continue
            ekeys = set(entry.keys())
            if ekeys != REQUIRED_SERVICE_KEYS:
                errors.append(
                    f"{prefix} must have exact keys {sorted(REQUIRED_SERVICE_KEYS)}"
                )
            sid = entry.get("service_id")
            if not isinstance(sid, str) or (
                sid not in canonical_service_ids
                and not _EXTENSION_SERVICE_RE.fullmatch(sid)
            ):
                errors.append(f"{prefix}.service_id {sid!r} is invalid")
            direction = entry.get("direction")
            if direction not in VALID_SERVICE_DIRECTIONS:
                errors.append(f"{prefix}.direction is invalid")
            czone = entry.get("counterpart_zone")
            if czone is not None and czone not in zone_map:
                errors.append(f"{prefix}.counterpart_zone {czone!r} is invalid")
            if entry.get("status") not in VALID_SERVICE_STATUSES:
                errors.append(f"{prefix}.status is invalid")
            if not _is_non_empty_str(entry.get("description")):
                errors.append(f"{prefix}.description must be non-empty")
            if (
                isinstance(sid, str)
                and isinstance(direction, str)
                and (czone is None or isinstance(czone, str))
            ):
                key = (sid, direction, czone)
                if key in seen_svc:
                    errors.append(f"{prefix} duplicates service entry {key}")
                seen_svc.add(key)

    dependencies = obj.get("dependencies")
    seen_deps: set[tuple[str, str]] = set()
    if not isinstance(dependencies, list):
        errors.append("dependencies must be a list")
    else:
        for idx, entry in enumerate(dependencies):
            prefix = f"dependencies[{idx}]"
            if not isinstance(entry, dict) or set(entry.keys()) != REQUIRED_DEPENDENCY_KEYS:
                errors.append(
                    f"{prefix} must have exact keys {sorted(REQUIRED_DEPENDENCY_KEYS)}"
                )
                continue
            on_repo = entry.get("on_repo")
            reason = entry.get("reason")
            if not _is_non_empty_str(on_repo) or not _is_non_empty_str(reason):
                errors.append(f"{prefix} fields must be non-empty strings")
            elif (on_repo, reason) in seen_deps:
                errors.append(f"{prefix} duplicates dependency {(on_repo, reason)}")
            else:
                seen_deps.add((on_repo, reason))

    gates = obj.get("gates")
    if not isinstance(gates, list) or not all(_is_non_empty_str(g) for g in gates):
        errors.append("gates must be a list of non-empty strings")
    elif len(set(gates)) != len(gates):
        errors.append("gates must not contain duplicates")

    return errors


def build_multisite_artifacts(
    *,
    scenario_path: Path = DEFAULT_SCENARIO_PATH,
    handoffs_path: Path = DEFAULT_HANDOFFS_PATH,
    orbital_fixture_path: Path = DEFAULT_ORBITAL_FIXTURE_PATH,
    nominal_endurance_min: Decimal | float | int = DEFAULT_NOMINAL_ENDURANCE_MIN,
    baseline_supply_min: Decimal | float | int = DEFAULT_SETTLEMENT_001_SUPPLY_MIN,
    as_of: int | None = None,
    expected_scenario_sha256: str | None = PINNED_SCENARIO_SHA256,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build settlement-002 contribution.json and site-feasibility.json deterministically."""
    scenario, scenario_sha = load_scenario_v2(
        scenario_path, expected_sha256=expected_scenario_sha256
    )
    handoffs_doc, handoffs_raw = read_json_file(
        handoffs_path, "aerial handoffs fixture", MAX_HANDOFFS_BYTES
    )
    handoffs_sha = sha256_bytes(handoffs_raw)
    orbital = load_orbital_fixture_summary(orbital_fixture_path)

    endurance_dec = _parse_positive_decimal(
        nominal_endurance_min, "nominal_endurance_min"
    )
    supply_dec = _parse_non_negative_decimal(
        baseline_supply_min, "baseline_supply_min"
    )

    baseline = compute_baseline_workload(handoffs_doc, as_of=as_of)
    earth_demand_dec: Decimal = baseline["drone_flight_minutes_decimal"]
    gap_dec = max(Decimal("0"), earth_demand_dec - supply_dec)

    exact_total_sorties = earth_demand_dec / endurance_dec
    total_sorties_needed = _ceil_div_decimal(earth_demand_dec, endurance_dec)
    exact_gap_sorties = gap_dec / endurance_dec
    gap_sorties_needed = _ceil_div_decimal(gap_dec, endurance_dec)
    post_closure_capacity_dec = supply_dec + Decimal(gap_sorties_needed) * endurance_dec
    post_closure_headroom_dec = max(
        Decimal("0"), post_closure_capacity_dec - earth_demand_dec
    )

    site_specs = _build_site_specifications(
        baseline=baseline, orbital=orbital, endurance_dec=endurance_dec
    )
    site_meta_by_id = {s["site_id"]: s for s in scenario["sites"]}
    sorted_site_ids = sorted(site_meta_by_id.keys())

    site_profiles: list[dict[str, Any]] = []
    feasibility_sites: list[dict[str, Any]] = []
    app_counts = {"applicable": 0, "limited_envelope": 0, "not_applicable": 0}
    grouped_sites: dict[str, list[str]] = {
        "applicable": [],
        "limited_envelope": [],
        "not_applicable": [],
    }

    for site_id in sorted_site_ids:
        meta = site_meta_by_id[site_id]
        spec = site_specs[site_id]
        applicability = spec["applicability"]
        app_counts[applicability] += 1
        grouped_sites[applicability].append(site_id)

        drone_dec: Decimal = spec["drone_minutes"]
        crew_dec: Decimal = spec["crew_hours"]
        drone_f = _decimal_to_float(drone_dec)
        crew_f = _decimal_to_float(crew_dec)

        exact_site_sorties = drone_dec / endurance_dec
        site_sorties_needed = _ceil_div_decimal(drone_dec, endurance_dec)
        fraction_of_earth = (
            _decimal_to_float(drone_dec / earth_demand_dec)
            if earth_demand_dec > 0
            else 0.0
        )

        if spec["reference_supply_applicable"]:
            site_gap_dec = max(Decimal("0"), drone_dec - supply_dec)
            site_gap_f: float | None = _decimal_to_float(site_gap_dec)
            site_gap_exact: float | None = _decimal_to_float(site_gap_dec / endurance_dec)
            site_gap_sorties: int | None = _ceil_div_decimal(site_gap_dec, endurance_dec)
            site_gap_packs: int | None = site_gap_sorties
        else:
            site_gap_f = None
            site_gap_exact = None
            site_gap_sorties = None
            site_gap_packs = None

        resource_map = _unmodeled_resource_entries(site_id)
        resource_map["drone_flight_minutes_per_day"] = {
            "resource": "drone_flight_minutes_per_day",
            "direction": "demand",
            "value": drone_f,
            "status": spec["drone_status"],
            "basis": spec["drone_basis"],
            "source_ref": spec["drone_source_ref"],
        }
        resource_map["crew_hours_per_day"] = {
            "resource": "crew_hours_per_day",
            "direction": "demand",
            "value": crew_f,
            "status": spec["crew_status"],
            "basis": spec["crew_basis"],
            "source_ref": spec["crew_source_ref"],
        }
        ordered_resources = [resource_map[name] for name in scenario["resources"]]

        site_profiles.append(
            {
                "site_id": site_id,
                "applicability": applicability,
                "applicability_note": spec["applicability_note"],
                "resources": ordered_resources,
            }
        )

        site_feasibility_entry: dict[str, Any] = {
            "site_id": site_id,
            "title": meta["title"],
            "tier": meta["tier"],
            "gravity_g": meta["gravity_g"],
            "atmosphere_mode": meta["atmosphere_mode"],
            "resupply_mode": meta["resupply_mode"],
            "applicability": applicability,
            "applicability_note": spec["applicability_note"],
            "dispatch_mode": spec["dispatch_mode"],
            "substitution_note": spec["substitution_note"],
            "drone_flight_minutes_per_day": drone_f,
            "drone_flight_status": spec["drone_status"],
            "crew_hours_per_day": crew_f,
            "crew_hours_status": spec["crew_status"],
            "fraction_of_earth_baseline": fraction_of_earth,
            "exact_sorties_per_day": _decimal_to_float(exact_site_sorties),
            "sorties_needed_per_day": site_sorties_needed,
            "battery_packs_needed_per_day": site_sorties_needed,
            "reference_supply_applicable": spec["reference_supply_applicable"],
            "gap_vs_reference_supply_minutes_per_day": site_gap_f,
            "exact_additional_sorties_to_close_gap": site_gap_exact,
            "additional_sorties_to_close_gap": site_gap_sorties,
            "additional_battery_packs_to_close_gap": site_gap_packs,
        }
        if site_id == "orbital-station":
            site_feasibility_entry["orbital_fixture_ref"] = ORBITAL_FIXTURE_SOURCE_REF
            site_feasibility_entry["orbital_generation_window_hours_per_day"] = orbital[
                "generation_window_hours_per_day"
            ]
        feasibility_sites.append(site_feasibility_entry)

    gates = [
        (
            "Owner review and approval of synthetic settlement-002 7-site contribution and "
            "aerial dispatch feasibility summary pending (AI-assisted, agent-run)."
        ),
        (
            "BG-001..015 remain UNRESOLVED (human authority required; "
            "gateStatusChanged=false, resolvedGates=[], constructionAuthorized=false)."
        ),
        (
            "Integrated deep-space-ship remains explicitly deferred pending the five physical "
            "ledgers in examples/spaceship-concept-boundary.json."
        ),
        (
            "Sustainability remains not_assessed across all 7 modeled sites and aerial "
            "workload fixtures."
        ),
        (
            "Fail-closed non-authorization boundaries remain active: controls_robot=false, "
            "controls_flight=false, physical_operation_authorized=false, "
            "site_approved=false, resolves_human_gate=false, "
            "human_review_still_required=true."
        ),
        (
            f"Unconfirmed and overdue handoff jobs in handoffs.json "
            f"({baseline['review_queue_count']} queued at minute "
            f"{baseline['as_of_minute']}) require human review and are never auto-confirmed; "
            "non-aerodynamic sites (moon-subsurface, earth-underwater, satellite-platform) "
            "require rover, ROV/AUV, or ground-link alternatives outside rotorcraft scope."
        ),
    ]

    contribution: dict[str, Any] = {
        "schema": CONTRIBUTION_V2_SCHEMA,
        "scenario_id": scenario["scenario_id"],
        "scenario_sha256": scenario_sha,
        "repo": REPO_NAME,
        "zone_id": ZONE_ID,
        "synthetic": True,
        "site_profiles": site_profiles,
        "services": [
            {
                "service_id": "aerial_task_scheduling",
                "direction": "provides",
                "counterpart_zone": None,
                "status": "derived",
                "description": (
                    "Synthetic aerial handoff auditing (audit.py), multi-domain survey "
                    "provenance bookkeeping (domain_survey_evidence.py, "
                    "batch_domain_rollup.py), and 7-site aerial dispatch feasibility and "
                    "fleet-sizing gap analysis (settlement_multisite.py) with fail-closed "
                    "non-authorization markers."
                ),
            },
            {
                "service_id": "aerial_inspection",
                "direction": "needs",
                "counterpart_zone": "drone-ops",
                "status": "derived",
                "description": (
                    "Consumes synthetic aerial survey manifests "
                    "(follow-me-synthetic-survey-evidence/1), coverage summaries "
                    "(follow-me-synthetic-survey-coverage/1), and sortie supply capacity "
                    "from follow-me-drone-agent to close dispatch gaps on applicable sites."
                ),
            },
            {
                "service_id": "power_and_water_utilities",
                "direction": "needs",
                "counterpart_zone": "life-support",
                "status": "not_assessed",
                "description": (
                    "Requires settlement electrical bus and utility support for dispatch "
                    "workstations and drone-ops coordination across applicable and "
                    "limited-envelope sites; quantitative power and water loads remain "
                    "not_assessed in this repository."
                ),
            },
            {
                "service_id": "crew_training",
                "direction": "needs",
                "counterpart_zone": "training-center",
                "status": "planned",
                "description": (
                    "Requires operator training for aerial handoff snapshot audits, "
                    "multi-site dispatch envelope boundaries, delayed evidence review "
                    "queues, and human-gate procedures."
                ),
            },
        ],
        "dependencies": [
            {
                "on_repo": "follow-me-drone-agent",
                "reason": (
                    "Supplies synthetic aerial survey manifests, coverage summaries, and "
                    "baseline sortie supply capacity (1.5 min/day in settlement-001) used "
                    "in the fleet-sizing gap analysis."
                ),
            },
            {
                "on_repo": "open-construction-equipment",
                "reason": (
                    "Defines canonical BUNKER-01 work-package IDs (BW-005, BW-009, "
                    "BW-015, BW-016, BW-019, BW-020, BW-021) and unresolved quality "
                    "gates (BG-001..015) referenced by handoffs and provenance adapters."
                ),
            },
            {
                "on_repo": "habitat-resource-sandbox",
                "reason": (
                    "Hosts the canonical settlement-002 7-site scenario contract, "
                    "multi-site validator, and vendored synthetic-habitat-resources/1 "
                    "orbital exploration fixture."
                ),
            },
            {
                "on_repo": "humanoid-robotics",
                "reason": (
                    "Downstream consumer of humanoid-workspace provenance targets and "
                    "terminal inert audit-custody verification (controls_robot=false)."
                ),
            },
            {
                "on_repo": "rural-florida-agriculture",
                "reason": (
                    "Downstream target domain (agriculture-yard) supported by "
                    "domain_survey_evidence.py and batch_domain_rollup.py."
                ),
            },
            {
                "on_repo": "uniStemCourseSimulators",
                "reason": (
                    "Provides planned operator training simulations for multi-site aerial "
                    "dispatch, envelope limits, and review-queue procedures."
                ),
            },
        ],
        "gates": gates,
        "generated_by": GENERATED_BY,
    }

    errors = validate_contribution_v2(contribution, scenario, scenario_sha)
    if errors:
        raise ValueError(
            "built settlement-002 contribution failed validation: " + "; ".join(errors)
        )

    endurance_label = _format_num(endurance_dec)
    fleet_illustrations = [
        {
            "fleet_size_vehicles": n_vehicles,
            "sorties_per_vehicle_per_day": _ceil_div_decimal(
                Decimal(gap_sorties_needed), Decimal(n_vehicles)
            ),
            "battery_packs_per_vehicle_per_day": _ceil_div_decimal(
                Decimal(gap_sorties_needed), Decimal(n_vehicles)
            ),
            "note": (
                f"Arithmetic split of {gap_sorties_needed} additional nominal "
                f"{endurance_label}-min sorties/day across {n_vehicles} vehicle(s); "
                "illustrative count only, not hardware sizing or turnaround certification."
            ),
        }
        for n_vehicles in (1, 3, 6)
    ]

    site_feasibility: dict[str, Any] = {
        "schema": SITE_FEASIBILITY_SCHEMA,
        "scenario_id": scenario["scenario_id"],
        "scenario_sha256": scenario_sha,
        "repo": REPO_NAME,
        "zone_id": ZONE_ID,
        "as_of_minute": baseline["as_of_minute"],
        "sources": {
            "handoffs_ref": "handoffs.json",
            "handoffs_sha256": handoffs_sha,
            "orbital_fixture_ref": orbital["source_ref"],
            "orbital_fixture_sha256": orbital["sha256"],
            "orbital_fixture_id": orbital["fixture_id"],
            "orbital_fixture_cycle_hours": orbital["cycle_hours"],
            "orbital_fixture_generation_window_hours": orbital[
                "generation_window_hours_per_day"
            ],
            "orbital_fixture_eclipse_hours": orbital["eclipse_hours_per_day"],
        },
        "baseline_workload": {
            "scheduled_job_count": baseline["scheduled_job_count"],
            "drone_flight_minutes_per_day": baseline["drone_flight_minutes_per_day"],
            "dispatch_span_minutes_per_day": baseline["dispatch_span_minutes_per_day"],
            "crew_hours_per_day": baseline["crew_hours_per_day"],
            "review_queue_count": baseline["review_queue_count"],
            "unconfirmed_job_count": baseline["unconfirmed_job_count"],
            "overdue_job_count": baseline["overdue_job_count"],
            "scenarios": baseline["scenarios"],
        },
        "fleet_sizing_gap_analysis": {
            "baseline_demand_minutes_per_day": baseline["drone_flight_minutes_per_day"],
            "baseline_demand_status": "derived",
            "reference_settlement_001_supply_minutes_per_day": _decimal_to_float(supply_dec),
            "reference_settlement_001_supply_status": "declared_assumption",
            "reference_settlement_001_supply_note": (
                "Reference settlement-001 Earth baseline supply from follow-me-drone-agent "
                "(4 pinned replay fixtures = 90 s = 1.5 min/day)."
            ),
            "settlement_001_gap_minutes_per_day": _decimal_to_float(gap_dec),
            "nominal_endurance_minutes_per_sortie": _decimal_to_float(endurance_dec),
            "packs_per_sortie": 1,
            "endurance_status": "declared_assumption",
            "exact_total_sorties_per_day": _decimal_to_float(exact_total_sorties),
            "total_sorties_needed_per_day": total_sorties_needed,
            "total_battery_packs_needed_per_day": total_sorties_needed,
            "exact_additional_sorties_to_close_gap": _decimal_to_float(exact_gap_sorties),
            "additional_sorties_to_close_gap": gap_sorties_needed,
            "additional_battery_packs_to_close_gap": gap_sorties_needed,
            "post_closure_capacity_minutes_per_day": _decimal_to_float(
                post_closure_capacity_dec
            ),
            "post_closure_headroom_minutes_per_day": _decimal_to_float(
                post_closure_headroom_dec
            ),
            "charging_electricity_kwh_per_day": None,
            "charging_electricity_status": "not_assessed",
            "battery_pack_mass_kg_per_day": None,
            "battery_pack_mass_status": "not_assessed",
            "fleet_dispatch_illustrations": fleet_illustrations,
        },
        "sites": feasibility_sites,
        "summary": {
            "site_count": len(feasibility_sites),
            "applicability_counts": app_counts,
            "applicable_sites": grouped_sites["applicable"],
            "limited_envelope_sites": grouped_sites["limited_envelope"],
            "not_applicable_sites": grouped_sites["not_applicable"],
            "deferred_sites": list(scenario["deferred_sites"]),
            "max_site_drone_minutes_per_day": max(
                s["drone_flight_minutes_per_day"] for s in feasibility_sites
            ),
            "max_site_sorties_per_day": max(
                s["sorties_needed_per_day"] for s in feasibility_sites
            ),
        },
        "unresolved_bg_gates": list(UNRESOLVED_BG_GATES),
        "pending_gates": gates,
        "sustainability": "not_assessed",
        "synthetic": True,
        "controls_robot": False,
        "controls_flight": False,
        "physical_operation_authorized": False,
        "construction_authorized": False,
        "site_approved": False,
        "resolves_human_gate": False,
        "gate_status_changed": False,
        "resolved_gates": [],
        "human_review_still_required": True,
        "notice": FEASIBILITY_NOTICE,
    }

    return contribution, site_feasibility


def _check_safe_output_path(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"refusing to write through symlink: {path}")
    for parent in path.parents:
        if parent.is_symlink():
            raise ValueError(f"refusing to write under symlink parent: {parent}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"output path must be a regular non-symlink file: {path}")


def write_canonical_json(path: Path, obj: Any, *, label: str) -> bytes:
    """Write canonical sorted UTF-8 LF JSON safely, refusing symlinks and oversize output."""
    _check_safe_output_path(path)
    payload = canonical_json_bytes(obj)
    if len(payload) > MAX_OUTPUT_BYTES:
        raise ValueError(f"{label} exceeds the {MAX_OUTPUT_BYTES}-byte output limit")
    path.parent.mkdir(parents=True, exist_ok=True)
    _check_safe_output_path(path)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(path, flags, 0o644)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{label} must be a regular file")
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise ValueError(f"{label} write made no progress")
            view = view[written:]
    finally:
        os.close(fd)
    return payload


def _cmd_emit(args: argparse.Namespace) -> int:
    try:
        contribution, _ = build_multisite_artifacts(
            scenario_path=Path(args.scenario),
            handoffs_path=Path(args.handoffs),
            orbital_fixture_path=Path(args.orbital_fixture),
            nominal_endurance_min=args.nominal_endurance_min,
            baseline_supply_min=args.baseline_supply_min,
            as_of=args.as_of,
            expected_scenario_sha256=(
                None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
            ),
        )
        if args.out is not None:
            out_path = Path(args.out)
            payload = write_canonical_json(
                out_path, contribution, label="settlement-002 contribution"
            )
            print(
                f"Wrote {out_path} ({len(payload)} bytes, sha256={sha256_bytes(payload)})"
            )
        else:
            sys.stdout.write(canonical_json_bytes(contribution).decode("utf-8"))
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_site_feasibility(args: argparse.Namespace) -> int:
    try:
        _, site_feasibility = build_multisite_artifacts(
            scenario_path=Path(args.scenario),
            handoffs_path=Path(args.handoffs),
            orbital_fixture_path=Path(args.orbital_fixture),
            nominal_endurance_min=args.nominal_endurance_min,
            baseline_supply_min=args.baseline_supply_min,
            as_of=args.as_of,
            expected_scenario_sha256=(
                None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
            ),
        )
        if args.out is not None:
            out_path = Path(args.out)
            payload = write_canonical_json(
                out_path, site_feasibility, label="settlement-002 site feasibility"
            )
            print(
                f"Wrote {out_path} ({len(payload)} bytes, sha256={sha256_bytes(payload)})"
            )
        else:
            sys.stdout.write(canonical_json_bytes(site_feasibility).decode("utf-8"))
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    try:
        scenario, scenario_sha = load_scenario_v2(
            Path(args.scenario),
            expected_sha256=(
                None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
            ),
        )
        contrib, _ = read_json_file(
            Path(args.contribution), "settlement-002 contribution", MAX_OUTPUT_BYTES
        )
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    errors = validate_contribution_v2(contrib, scenario, scenario_sha)
    if errors:
        print(f"INVALID: {args.contribution}", file=sys.stderr)
        for err in errors:
            print(f"- {err}", file=sys.stderr)
        return 2
    print(
        f"OK: {args.contribution} "
        f"(repo={contrib['repo']}, zone={contrib['zone_id']}, "
        f"sites={len(contrib['site_profiles'])})"
    )
    return 0


def _add_common_input_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-scenario/2 JSON (default: examples/settlement-002/scenario.json).",
    )
    parser.add_argument(
        "--handoffs",
        default=str(DEFAULT_HANDOFFS_PATH),
        help="Path to synthetic-aerial-handoffs/1 JSON (default: handoffs.json).",
    )
    parser.add_argument(
        "--orbital-fixture",
        default=str(DEFAULT_ORBITAL_FIXTURE_PATH),
        help=(
            "Path to synthetic-habitat-resources/1 orbital fixture "
            "(default: examples/habitat-orbital-resource-exploration.json)."
        ),
    )
    parser.add_argument(
        "--nominal-endurance-min",
        type=float,
        default=float(DEFAULT_NOMINAL_ENDURANCE_MIN),
        help="Nominal flight endurance in minutes per sortie/pack (default: 10.0).",
    )
    parser.add_argument(
        "--baseline-supply-min",
        type=float,
        default=float(DEFAULT_SETTLEMENT_001_SUPPLY_MIN),
        help="Reference settlement-001 daily aerial supply in minutes (default: 1.5).",
    )
    parser.add_argument(
        "--as-of",
        type=int,
        default=None,
        metavar="MINUTE",
        help="Optional relative audit cutoff minute (default: full handoffs horizon).",
    )
    parser.add_argument(
        "--allow-unpinned-scenario",
        action="store_true",
        help="Skip the pinned settlement-002 scenario SHA-256 check (for custom scenarios).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Emit settlement-002 7-site contribution JSON and aerial dispatch feasibility / "
            "fleet-sizing gap analysis for aerial-workload-study."
        )
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_emit = sub.add_parser(
        "emit", help="Emit settlement-contribution/2 JSON for aerial-workload-study."
    )
    _add_common_input_args(p_emit)
    p_emit.add_argument(
        "--out",
        default=None,
        help="Optional output path for canonical JSON (prints to stdout when omitted).",
    )
    p_emit.set_defaults(func=_cmd_emit)

    p_feas = sub.add_parser(
        "site-feasibility",
        help="Emit synthetic-aerial-multisite-feasibility/2 7-site feasibility and gap analysis.",
    )
    _add_common_input_args(p_feas)
    p_feas.add_argument(
        "--out",
        default=None,
        help="Optional output path for canonical JSON (prints to stdout when omitted).",
    )
    p_feas.set_defaults(func=_cmd_site_feasibility)

    p_val = sub.add_parser(
        "validate",
        help="Validate a settlement-contribution/2 file against settlement-002 scenario.json.",
    )
    p_val.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-scenario/2 JSON.",
    )
    p_val.add_argument(
        "--contribution",
        required=True,
        help="Path to settlement-contribution/2 JSON.",
    )
    p_val.add_argument(
        "--allow-unpinned-scenario",
        action="store_true",
        help="Skip the pinned settlement-002 scenario SHA-256 check.",
    )
    p_val.set_defaults(func=_cmd_validate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

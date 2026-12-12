#!/usr/bin/env python3
"""Additive strict preflight coverage for settlement-001..003 and the 006/007 dispatch audits.

Extends the additive :mod:`settlement_preflight` layer without changing it. Reads
the canonical scenario/artifact pairs with :mod:`strict_inputs`, verifies their
pinned identity requirements and embedded scenario pins, and calls the matching
pinned validators in memory for contribution kinds (the pinned contracts and
artifacts are never modified). Other kinds record structural/safety checks
under ``artifact_validator`` and are re-emitted byte-exactly; contribution
receipts and dispatch-audit artifacts stay distinct through the
``artifact_kind`` receipt field and separate receipt files.

Relative ``--scenario``/``--artifact`` inputs resolve against ``--repo-root``
(default: this repository). ``--out`` stays relative to the current working
directory.

Usage:
    python3 -B settlement_preflight_coverage.py coverage --settlement 001 \
        --artifact-kind contribution \
        --scenario examples/settlement-001/scenario.json \
        --artifact examples/settlement-001/contribution.json --out /tmp/receipt.json
    python3 -B settlement_preflight_coverage.py check
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import sys
from typing import Any, Callable

import settlement_preflight as sp
import strict_inputs

SCHEMA = "synthetic-aerial-settlement-preflight-coverage/1"
GENERATOR_NAME = "settlement_preflight_coverage.py"
GENERATOR_VERSION = "1"
MAX_ERROR_CHARS = sp.MAX_ERROR_CHARS
MAX_ERROR_TEXT_BYTES = sp.MAX_ERROR_TEXT_BYTES
MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR
CANONICAL_DIR = REPO_ROOT / "examples" / "settlement-preflight-coverage"

CHECK_PASS = sp.CHECK_PASS
CHECK_FAIL = sp.CHECK_FAIL
CHECK_NOT_EVALUATED = sp.CHECK_NOT_EVALUATED

PIN_SHA256_RE = re.compile(r"[0-9a-f]{64}")
SCENARIO_ID_RE = re.compile(r"settlement-[0-9]{3}")

CONTRACT_PINS: dict[str, tuple[int, str]] = {
    "settlement_contribution.py": (
        61130,
        "09b098cc8518ba190680c0e4bdb04a67234897c7b490f652ce4800ddbb5c3d1e",
    ),
    "settlement_multisite.py": (
        73828,
        "303ac60cfe14b04afacfc4b64c71e3cc3211de03e90dfaeb768a9eb817891f23",
    ),
    "settlement_operations.py": (
        43666,
        "fb45a5010c0db2917913efa9fc7dfab8d63b81b9a0612ff7718751b9122ec402",
    ),
    "settlement_006_contract.py": (
        96957,
        "334ecabac318a5b1de02e80c9c0de48862f680bea3ca8269428d02e5cadc6aca",
    ),
    "settlement_007_contract.py": (
        107744,
        "90c3245a41067833281c309ffb885be0e30c7be7a5256885f92b5f444c2f511e",
    ),
}

SCENARIO_PINS: dict[str, tuple[int, str]] = {
    "001": (6432, "7f0afd3e4553a3ba2560fba8256aba6ba68c4c8fb0c75b495e51cb2317f73e00"),
    "002": (9129, "6ea84242c01b3dfdb44ce62723e6de99651c0ccab531f7f120cfd0ea1b35e9ea"),
    "003": (11221, "c5ec0463af9f6ed752ff8cb39713ca837bd8c80b98f7d0114fa46f3c4c8219c6"),
    "006": (16069, "ede4fbba0218b1fc2a05c4cf329e0730f952c81094161a45395d13ed16e92ff8"),
    "007": (16908, "c116fd948ed6bd31aa4b4f4145330ab20ae06b77cb656273a021050c145ab475"),
}

ARTIFACT_PINS: dict[tuple[str, str], tuple[int, str]] = {
    ("001", "contribution"): (
        7408,
        "a3739f8d3668e39cf8e2f393772cc5158e0959f2aee1b7cd921ddefd9734af5b",
    ),
    ("001", "dispatch-queue"): (
        7805,
        "4921d8288b16ae00f3d3b68cfe94158573b10838fa140218f2b364fd8fee143f",
    ),
    ("002", "contribution"): (
        30857,
        "4897a48c44a1628d604bf675bd65a240abd220a4dddd601334ced1e8346f1a53",
    ),
    ("002", "site-feasibility"): (
        17300,
        "abc54cd94d8ac7a4650d36f6ba5ac9232e4e6da6aa5e9415da2a46d23ba24564",
    ),
    ("003", "operations-contribution"): (
        5844,
        "46054e2c522d5de3b36be9dd0c79d4b57f05eaf1b03b0609a283d9344ff68fc0",
    ),
    ("006", "dispatch-audit"): (
        21337,
        "d8b8784aeaaaf5347a1f45b18fd5177910f7464daa51575d3eb2f62f0d1b5f6a",
    ),
    ("007", "dispatch-audit"): (
        43824,
        "f4b799e715b43a8cdef79fc6171737552a27a78e4d913bdef33d8757844ae4d9",
    ),
}

SOURCE_PINS: dict[str, tuple[int, str]] = {
    "audit.py": (12753, "1215291d59246ae0bd3174f878d97637408393121060479019415fe87e947225"),
    "domain_survey_evidence.py": (
        42522,
        "5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6",
    ),
    "review_decision.py": (
        6169,
        "eb3f316595886d786b7194241051a8cd7715a79fbc4ef2a0ac4d15abed6967a5",
    ),
    "handoffs.json": (
        1171,
        "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d",
    ),
    "examples/habitat-orbital-resource-exploration.json": (
        1127,
        "7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc",
    ),
    "examples/settlement-002/scenario.json": (
        9129,
        "6ea84242c01b3dfdb44ce62723e6de99651c0ccab531f7f120cfd0ea1b35e9ea",
    ),
    "settlement_multisite.py": (
        73828,
        "303ac60cfe14b04afacfc4b64c71e3cc3211de03e90dfaeb768a9eb817891f23",
    ),
}

CHECK_KEYS = (
    "strict_regular_file",
    "no_symlink_parent",
    "byte_cap",
    "utf8",
    "duplicate_keys",
    "nonfinite_numbers",
    "work_cap",
    "schema",
    "pins",
    "identity_pins",
    "contract_pin",
    "generator_hash",
    "artifact_validator",
    "safety_invariants",
    "regeneration",
)

FAIL_CLOSED_FLAGS = dict(sp.FAIL_CLOSED_FLAGS)

NOTES = (
    "additive coverage only; pinned contract modules plus emitters and fixtures are not replaced or modified",
    "scenario, artifact, base/source identities and embedded pins are verified against the repo root",
    "contribution kinds call their matching validators; artifact_validator records structural/safety checks for other kinds",
    "contribution receipts and dispatch-audit artifacts are distinct artifact kinds",
    "synthetic offline bookkeeping only; no physical or gate authorization",
    "a valid receipt still requires human review",
)

UNRESOLVED_BG_GATES = [f"BG-{i:03d}" for i in range(1, 16)]

SAFETY_FLAGS = {
    "synthetic": True,
    "controls_robot": False,
    "controls_flight": False,
    "physical_operation_authorized": False,
    "construction_authorized": False,
    "site_approved": False,
    "resolves_human_gate": False,
    "human_review_still_required": True,
}

DISPATCH_QUEUE_KEYS = frozenset(
    {
        "as_of_minute",
        "construction_authorized",
        "controls_flight",
        "controls_robot",
        "gate_status_changed",
        "human_review_still_required",
        "notice",
        "pending_gates",
        "physical_operation_authorized",
        "repo",
        "resolved_gates",
        "resolves_human_gate",
        "scenario_id",
        "scenario_sha256",
        "schema",
        "site",
        "site_approved",
        "sources",
        "sustainability",
        "synthetic",
        "totals",
        "unresolved_bg_gates",
        "zone_id",
        "zones",
    }
)

SITE_FEASIBILITY_KEYS = frozenset(
    {
        "as_of_minute",
        "baseline_workload",
        "construction_authorized",
        "controls_flight",
        "controls_robot",
        "fleet_sizing_gap_analysis",
        "gate_status_changed",
        "human_review_still_required",
        "notice",
        "pending_gates",
        "physical_operation_authorized",
        "repo",
        "resolved_gates",
        "resolves_human_gate",
        "scenario_id",
        "scenario_sha256",
        "schema",
        "site_approved",
        "sites",
        "sources",
        "summary",
        "sustainability",
        "synthetic",
        "unresolved_bg_gates",
        "zone_id",
    }
)

AUDIT_006_KEYS = frozenset(
    {
        "construction_authorized",
        "controls_flight",
        "controls_robot",
        "disclaimer",
        "florida_storm_deferral_audit",
        "gate_status_changed",
        "generated_by",
        "habitability_assessed",
        "handoffs_baseline_and_storm_deferred_audit",
        "human_review_still_required",
        "oce_wo_drn_001_workshop_audit",
        "orbital_station_sunlit_window_audit",
        "physical_flight_ready",
        "physical_operation_authorized",
        "repo",
        "resolved_gates",
        "resolves_human_gate",
        "scenario_id",
        "scenario_sha256",
        "schema",
        "site_approved",
        "sources",
        "summary",
        "sustainability",
        "synthetic",
        "zone_id",
    }
)

AUDIT_007_KEYS = frozenset(
    {
        "construction_authorized",
        "controls_flight",
        "controls_robot",
        "disclaimer",
        "gate_status_changed",
        "generated_by",
        "habitability_assessed",
        "human_review_still_required",
        "leo_16orbit_schedule_audit",
        "multiday_3day_storm_recovery_audit",
        "oce_wo_drn_001_headroom_hours_per_week",
        "physical_flight_ready",
        "physical_operation_authorized",
        "repo",
        "resolved_gates",
        "resolves_human_gate",
        "scenario_id",
        "scenario_sha256",
        "schema",
        "site_approved",
        "sources",
        "summary",
        "sustainability",
        "synthetic",
        "synthetic_epoch_utc",
        "zone_id",
    }
)

_module_cache: dict[str, Any] = {}


class UsageError(ValueError):
    """A CLI usage or repo-root problem."""


def _module(name: str) -> Any:
    """Import a pinned module from this repository, not ambient sys.path."""
    cached = _module_cache.get(name)
    if cached is not None:
        return cached
    path = MODULE_DIR / name
    spec = importlib.util.spec_from_file_location(f"_settlement_coverage_{name[:-3]}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _module_cache[name] = module
    return module


def _sha256(data: bytes) -> str | None:
    try:
        return hashlib.sha256(data).hexdigest()
    except MemoryError:
        return None


def _resolve_repo_root(value: str | None) -> Path:
    root = Path(value) if value else REPO_ROOT
    if not root.is_dir():
        raise UsageError(f"--repo-root is not a directory: {root}")
    return root.resolve()


def _resolve_input(value: str, repo_root: Path) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = repo_root / path
    return path


def _validate_001_scenario(module: Any, scenario: Any, errors: list[str]) -> None:
    module.validate_scenario(scenario)


def _validate_002_scenario(module: Any, scenario: Any, errors: list[str]) -> None:
    module.validate_scenario_v2(scenario)


def _validate_error_list(module: Any, scenario: Any, errors: list[str]) -> None:
    errors.extend(module.validate_scenario(scenario, raise_on_error=False))


def _validate_003_scenario(module: Any, scenario: Any, errors: list[str]) -> None:
    errors.extend(module.validate_scenario(scenario))


def _validate_003_artifact(
    module: Any,
    artifact: Any,
    scenario: Any,
    scenario_sha: str,
    repo_root: Path,
) -> list[str]:
    return list(
        module.validate_contribution(artifact, scenario, scenario_sha, repo_root=repo_root)
    )


def _flag_errors(obj: dict[str, Any], expected: dict[str, Any], keys: set[str], errors: list[str]) -> None:
    for key in sorted(keys):
        value = obj.get(key)
        wanted = expected[key]
        if value is not wanted or type(value) is not type(wanted):
            errors.append(f"{key} must be {wanted!r}, got {value!r}")


def _require_keys(obj: dict[str, Any], expected: frozenset[str], errors: list[str], label: str) -> None:
    keys = set(obj.keys())
    missing = sorted(expected - keys)
    extra = sorted(keys - expected)
    if missing:
        errors.append(f"{label} missing required keys: {', '.join(missing)}")
    if extra:
        errors.append(f"{label} unexpected keys: {', '.join(extra)}")


def _check_scenario_header(
    obj: dict[str, Any],
    settlement: str,
    artifact_schema: str,
    scenario_sha: str,
    errors: list[str],
) -> None:
    if obj.get("schema") != artifact_schema:
        errors.append(f"schema must be {artifact_schema!r}")
    if obj.get("scenario_id") != f"settlement-{settlement}":
        errors.append(f"scenario_id must be {'settlement-' + settlement!r}")
    if obj.get("scenario_sha256") != scenario_sha:
        errors.append("scenario_sha256 does not match the strict-read scenario digest")
    if obj.get("repo") != "aerial-workload-study":
        errors.append("repo must be 'aerial-workload-study'")
    if obj.get("zone_id") != "drone-ops":
        errors.append("zone_id must be 'drone-ops'")


def _check_sources(
    sources: Any, expected: dict[str, Any], errors: list[str]
) -> None:
    if not isinstance(sources, dict):
        errors.append("sources must be an object")
        return
    keys = set(sources.keys())
    missing = sorted(set(expected) - keys)
    extra = sorted(keys - set(expected))
    if missing:
        errors.append(f"sources missing required keys: {', '.join(missing)}")
    if extra:
        errors.append(f"sources unexpected keys: {', '.join(extra)}")
    for key, wanted in expected.items():
        if wanted is not None and sources.get(key) != wanted:
            errors.append(f"sources.{key} must be {wanted!r}")


def _check_digest(value: Any, field: str, errors: list[str]) -> None:
    if not isinstance(value, str) or PIN_SHA256_RE.fullmatch(value) is None:
        errors.append(f"{field} must be a 64-character lowercase hex digest")


def _check_string_list(value: Any, field: str, errors: list[str], *, allow_empty: bool = True) -> None:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        errors.append(f"{field} must be a list of non-empty strings")
    elif not allow_empty and not value:
        errors.append(f"{field} must not be empty")


def _check_nonneg_int(value: Any, field: str, errors: list[str]) -> None:
    if type(value) is not int or value < 0:
        errors.append(f"{field} must be a non-negative integer")


def _validate_dispatch_queue(
    artifact: Any,
    scenario: Any,
    scenario_sha: str,
    settlement: str,
    repo_root: Path,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(artifact, dict):
        return ["artifact root must be a JSON object"]
    _require_keys(artifact, DISPATCH_QUEUE_KEYS, errors, "artifact")
    _check_scenario_header(
        artifact,
        settlement,
        "synthetic-aerial-settlement-dispatch-queue/1",
        scenario_sha,
        errors,
    )
    _flag_errors(artifact, SAFETY_FLAGS, set(SAFETY_FLAGS), errors)
    if artifact.get("gate_status_changed") is not False:
        errors.append("gate_status_changed must be false")
    if artifact.get("resolved_gates") != []:
        errors.append("resolved_gates must be []")
    if artifact.get("sustainability") != "not_assessed":
        errors.append("sustainability must be 'not_assessed'")
    if artifact.get("site") != scenario.get("default_site"):
        errors.append("site must match scenario.default_site")
    if artifact.get("unresolved_bg_gates") != UNRESOLVED_BG_GATES:
        errors.append("unresolved_bg_gates must list BG-001..015")
    _check_nonneg_int(artifact.get("as_of_minute"), "as_of_minute", errors)
    _check_string_list(artifact.get("pending_gates"), "pending_gates", errors, allow_empty=False)
    if not isinstance(artifact.get("notice"), str) or not artifact.get("notice"):
        errors.append("notice must be a non-empty string")
    sources = artifact.get("sources")
    _check_sources(
        sources,
        {
            "handoffs_sha256": SOURCE_PINS["handoffs.json"][1],
            "rollup_sha256": None,
            "rollup_source": "vendored_examples_batch_rollup",
        },
        errors,
    )
    if isinstance(sources, dict):
        _check_digest(sources.get("rollup_sha256"), "sources.rollup_sha256", errors)
    zones = artifact.get("zones")
    totals = artifact.get("totals")
    if not isinstance(zones, list) or not zones:
        errors.append("zones must be a non-empty list")
    else:
        for index, zone in enumerate(zones):
            label = f"zones[{index}]"
            if not isinstance(zone, dict):
                errors.append(f"{label} must be an object")
                continue
            for key in (
                "target_zone",
                "domains",
                "rollup_domains",
                "handoff_scenarios",
                "pending_gates",
            ):
                if key not in zone:
                    errors.append(f"{label}.{key} is missing")
            _check_string_list(zone.get("domains"), f"{label}.domains", errors, allow_empty=False)
            for key in (
                "scheduled_job_count",
                "scheduled_window_minutes",
                "dispatch_span_minutes",
                "review_queue_count",
                "unconfirmed_job_count",
                "overdue_job_count",
                "pending_job_count",
                "rollup_receipt_count",
                "flagged_rollup_receipt_count",
                "pending_review_item_count",
            ):
                _check_nonneg_int(zone.get(key), f"{label}.{key}", errors)
    if not isinstance(totals, dict):
        errors.append("totals must be an object")
    else:
        _check_nonneg_int(totals.get("zone_count"), "totals.zone_count", errors)
        _check_nonneg_int(
            totals.get("total_pending_review_items"),
            "totals.total_pending_review_items",
            errors,
        )
        if isinstance(zones, list) and totals.get("zone_count") != len(zones):
            errors.append("totals.zone_count must equal len(zones)")
    return errors


def _validate_site_feasibility(
    artifact: Any,
    scenario: Any,
    scenario_sha: str,
    settlement: str,
    repo_root: Path,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(artifact, dict):
        return ["artifact root must be a JSON object"]
    _require_keys(artifact, SITE_FEASIBILITY_KEYS, errors, "artifact")
    _check_scenario_header(
        artifact,
        settlement,
        "synthetic-aerial-multisite-feasibility/2",
        scenario_sha,
        errors,
    )
    _flag_errors(artifact, SAFETY_FLAGS, set(SAFETY_FLAGS), errors)
    if artifact.get("gate_status_changed") is not False:
        errors.append("gate_status_changed must be false")
    if artifact.get("resolved_gates") != []:
        errors.append("resolved_gates must be []")
    if artifact.get("sustainability") != "not_assessed":
        errors.append("sustainability must be 'not_assessed'")
    if artifact.get("unresolved_bg_gates") != UNRESOLVED_BG_GATES:
        errors.append("unresolved_bg_gates must list BG-001..015")
    _check_nonneg_int(artifact.get("as_of_minute"), "as_of_minute", errors)
    _check_string_list(artifact.get("pending_gates"), "pending_gates", errors, allow_empty=False)
    if not isinstance(artifact.get("notice"), str) or not artifact.get("notice"):
        errors.append("notice must be a non-empty string")
    _check_sources(
        artifact.get("sources"),
        {
            "handoffs_ref": "handoffs.json",
            "handoffs_sha256": SOURCE_PINS["handoffs.json"][1],
            "orbital_fixture_cycle_hours": None,
            "orbital_fixture_eclipse_hours": None,
            "orbital_fixture_generation_window_hours": None,
            "orbital_fixture_id": None,
            "orbital_fixture_ref": "examples/habitat-orbital-resource-exploration.json",
            "orbital_fixture_sha256": SOURCE_PINS[
                "examples/habitat-orbital-resource-exploration.json"
            ][1],
        },
        errors,
    )
    summary = artifact.get("summary")
    if not isinstance(summary, dict):
        errors.append("summary must be an object")
    else:
        if summary.get("site_count") != 7:
            errors.append("summary.site_count must be 7")
        counts = summary.get("applicability_counts")
        if not isinstance(counts, dict) or counts != {
            "applicable": 2,
            "limited_envelope": 2,
            "not_applicable": 3,
        }:
            errors.append("summary.applicability_counts must be applicable=2 limited_envelope=2 not_applicable=3")
    sites = artifact.get("sites")
    if not isinstance(sites, list) or len(sites) != 7:
        errors.append("sites must contain exactly 7 entries")
    else:
        seen: set[str] = set()
        for index, site in enumerate(sites):
            label = f"sites[{index}]"
            if not isinstance(site, dict):
                errors.append(f"{label} must be an object")
                continue
            site_id = site.get("site_id")
            if not isinstance(site_id, str) or not site_id:
                errors.append(f"{label}.site_id must be a non-empty string")
            elif site_id in seen:
                errors.append(f"{label} duplicates site_id {site_id!r}")
            else:
                seen.add(site_id)
            for key in (
                "applicability",
                "dispatch_mode",
                "drone_flight_minutes_per_day",
                "crew_hours_per_day",
                "fraction_of_earth_baseline",
                "sorties_needed_per_day",
                "battery_packs_needed_per_day",
            ):
                if key not in site:
                    errors.append(f"{label}.{key} is missing")
    gap = artifact.get("fleet_sizing_gap_analysis")
    if not isinstance(gap, dict):
        errors.append("fleet_sizing_gap_analysis must be an object")
    else:
        for key in (
            "baseline_demand_minutes_per_day",
            "reference_settlement_001_supply_minutes_per_day",
            "total_sorties_needed_per_day",
            "additional_sorties_to_close_gap",
        ):
            if key not in gap:
                errors.append(f"fleet_sizing_gap_analysis.{key} is missing")
    return errors


def _validate_audit_006(
    artifact: Any,
    scenario: Any,
    scenario_sha: str,
    settlement: str,
    repo_root: Path,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(artifact, dict):
        return ["artifact root must be a JSON object"]
    _require_keys(artifact, AUDIT_006_KEYS, errors, "artifact")
    _check_scenario_header(
        artifact,
        settlement,
        "aerial-multisite-storm-workshop-dispatch-audit/1",
        scenario_sha,
        errors,
    )
    _flag_errors(artifact, SAFETY_FLAGS, set(SAFETY_FLAGS), errors)
    for key in ("physical_flight_ready", "habitability_assessed"):
        if artifact.get(key) is not False:
            errors.append(f"{key} must be false")
    if artifact.get("gate_status_changed") is not False:
        errors.append("gate_status_changed must be false")
    if artifact.get("resolved_gates") != []:
        errors.append("resolved_gates must be []")
    if artifact.get("sustainability") != "not_assessed":
        errors.append("sustainability must be 'not_assessed'")
    if artifact.get("sources") != [
        "examples/settlement-006/scenario.json",
        "audit.py",
        "handoffs.json",
        "examples/habitat-orbital-resource-exploration.json",
        "settlement_multisite.py",
    ]:
        errors.append("sources must list the 006 scenario, audit.py, handoffs.json, orbital fixture, and settlement_multisite.py")
    for key in (
        "florida_storm_deferral_audit",
        "oce_wo_drn_001_workshop_audit",
        "orbital_station_sunlit_window_audit",
        "handoffs_baseline_and_storm_deferred_audit",
    ):
        if not isinstance(artifact.get(key), dict):
            errors.append(f"{key} must be an object")
    summary = artifact.get("summary")
    if not isinstance(summary, dict):
        errors.append("summary must be an object")
    else:
        if summary.get("total_unmitigated_collisions") != 0:
            errors.append("summary.total_unmitigated_collisions must be 0")
        if summary.get("florida_day2_mitigated_collisions") != 0:
            errors.append("summary.florida_day2_mitigated_collisions must be 0")
        if summary.get("orbital_station_eclipse_collisions") != 0:
            errors.append("summary.orbital_station_eclipse_collisions must be 0")
        line_range = summary.get("orbital_station_multisite_line_range")
        if not isinstance(line_range, str) or not line_range:
            errors.append("summary.orbital_station_multisite_line_range must be a non-empty string")
    return errors


def _validate_audit_007(
    artifact: Any,
    scenario: Any,
    scenario_sha: str,
    settlement: str,
    repo_root: Path,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(artifact, dict):
        return ["artifact root must be a JSON object"]
    _require_keys(artifact, AUDIT_007_KEYS, errors, "artifact")
    _check_scenario_header(
        artifact,
        settlement,
        "aerial-multiday-recovery-and-16orbit-leo-audit/1",
        scenario_sha,
        errors,
    )
    _flag_errors(artifact, SAFETY_FLAGS, set(SAFETY_FLAGS), errors)
    for key in ("physical_flight_ready", "habitability_assessed"):
        if artifact.get(key) is not False:
            errors.append(f"{key} must be false")
    if artifact.get("gate_status_changed") is not False:
        errors.append("gate_status_changed must be false")
    if artifact.get("resolved_gates") != []:
        errors.append("resolved_gates must be []")
    if artifact.get("sustainability") != "not_assessed":
        errors.append("sustainability must be 'not_assessed'")
    if artifact.get("sources") != [
        "examples/settlement-007/scenario.json",
        "audit.py",
        "handoffs.json",
        "examples/habitat-orbital-resource-exploration.json",
        "settlement_multisite.py",
    ]:
        errors.append("sources must list the 007 scenario, audit.py, handoffs.json, orbital fixture, and settlement_multisite.py")
    for key in ("multiday_3day_storm_recovery_audit", "leo_16orbit_schedule_audit"):
        if not isinstance(artifact.get(key), dict):
            errors.append(f"{key} must be an object")
    summary = artifact.get("summary")
    if not isinstance(summary, dict):
        errors.append("summary must be an object")
    else:
        if summary.get("total_unmitigated_collisions") != 0:
            errors.append("summary.total_unmitigated_collisions must be 0")
        if summary.get("leo_16orbit_eclipse_collisions") != 0:
            errors.append("summary.leo_16orbit_eclipse_collisions must be 0")
        if summary.get("software_auto_clears_unconfirmed_or_overdue") is not False:
            errors.append("summary.software_auto_clears_unconfirmed_or_overdue must be false")
        if summary.get("check_window_contained_zero_double_counting_verified") is not True:
            errors.append(
                "summary.check_window_contained_zero_double_counting_verified must be true"
            )
        line_range = summary.get("orbital_station_multisite_line_range")
        if not isinstance(line_range, str) or not line_range:
            errors.append("summary.orbital_station_multisite_line_range must be a non-empty string")
    return errors


def _validate_contribution_safety(
    artifact: Any, settlement: str, errors: list[str]
) -> list[str]:
    if not isinstance(artifact, dict):
        return ["artifact root must be a JSON object"]
    if artifact.get("repo") != "aerial-workload-study":
        errors.append("repo must be 'aerial-workload-study'")
    if artifact.get("zone_id") != "drone-ops":
        errors.append("zone_id must be 'drone-ops'")
    if artifact.get("scenario_id") != f"settlement-{settlement}":
        errors.append(f"scenario_id must be {'settlement-' + settlement!r}")
    if settlement in ("001", "002", "003"):
        if artifact.get("synthetic") is not True and settlement != "003":
            errors.append("synthetic must be true")
    gates = artifact.get("gates")
    if not isinstance(gates, list) or not gates or not all(isinstance(g, str) for g in gates):
        errors.append("gates must be a non-empty list of strings")
    else:
        joined = " ".join(gates)
        if "BG-001..015 remain UNRESOLVED" not in joined:
            errors.append("gates must state that BG-001..015 remain UNRESOLVED")
        if settlement == "003" and "Fail-closed non-authorization boundaries remain active" not in joined:
            errors.append("gates must state the fail-closed non-authorization boundaries")
    if settlement == "003":
        disclaimer = artifact.get("disclaimer")
        if not isinstance(disclaimer, str) or "controls_flight=false" not in disclaimer:
            errors.append("disclaimer must carry the fail-closed boundary text")
    return errors


def _validate_safety(
    settlement: str,
    kind: str,
    artifact: Any,
    scenario: Any,
    scenario_sha: str,
    repo_root: Path,
    errors: list[str],
) -> list[str]:
    if kind in ("contribution", "operations-contribution"):
        return _validate_contribution_safety(artifact, settlement, errors)
    if kind == "dispatch-queue":
        return _validate_dispatch_queue(
            artifact, scenario, scenario_sha, settlement, repo_root
        )
    if kind == "site-feasibility":
        return _validate_site_feasibility(
            artifact, scenario, scenario_sha, settlement, repo_root
        )
    if kind == "dispatch-audit":
        return (
            _validate_audit_006(artifact, scenario, scenario_sha, settlement, repo_root)
            if settlement == "006"
            else _validate_audit_007(artifact, scenario, scenario_sha, settlement, repo_root)
        )
    return [f"unknown artifact kind {kind!r}"]


def _build_001(
    scenario_path: Path, repo_root: Path, kind: str
) -> bytes:
    sc = _module("settlement_contribution.py")
    contribution, dispatch_summary = sc.build_settlement_contribution(
        scenario_path=scenario_path,
        handoffs_path=repo_root / "handoffs.json",
        repo_root=repo_root,
        expected_scenario_sha256=None,
    )
    return sc.canonical_json_bytes(
        contribution if kind == "contribution" else dispatch_summary
    )


def _build_002(
    scenario_path: Path, repo_root: Path, kind: str
) -> bytes:
    sm = _module("settlement_multisite.py")
    contribution, feasibility = sm.build_multisite_artifacts(
        scenario_path=scenario_path,
        handoffs_path=repo_root / "handoffs.json",
        orbital_fixture_path=repo_root / "examples" / "habitat-orbital-resource-exploration.json",
        expected_scenario_sha256=None,
    )
    return sm.canonical_json_bytes(contribution if kind == "contribution" else feasibility)


def _build_003(scenario_path: Path, repo_root: Path, kind: str) -> bytes:
    so = _module("settlement_operations.py")
    soc = _module("settlement_operations_contribution.py")
    contribution = soc.build_operations_contribution(
        scenario_path,
        repo_root / "handoffs.json",
        expected_scenario_sha256=None,
        repo_root=repo_root,
    )
    return so.canonical_json_bytes(contribution)


def _build_audit(settlement: str, scenario_path: Path, repo_root: Path) -> bytes:
    if settlement == "006":
        s6 = _module("settlement_006_contract.py")
        audit_module = _module("settlement_006_dispatch_audit.py")
    else:
        s6 = _module("settlement_007_contract.py")
        audit_module = _module("settlement_007_dispatch_audit.py")
    audit = audit_module.build_dispatch_audit(
        scenario_path,
        repo_root / "handoffs.json",
        repo_root / "examples" / "habitat-orbital-resource-exploration.json",
        repo_root / "settlement_multisite.py",
        expected_scenario_sha256=None,
    )
    return s6.canonical_json_bytes(audit)


BUILDERS: dict[tuple[str, str], Callable[[Path, Path, str], bytes]] = {
    ("001", "contribution"): _build_001,
    ("001", "dispatch-queue"): _build_001,
    ("002", "contribution"): _build_002,
    ("002", "site-feasibility"): _build_002,
    ("003", "operations-contribution"): _build_003,
    ("006", "dispatch-audit"): lambda path, root, kind: _build_audit("006", path, root),
    ("007", "dispatch-audit"): lambda path, root, kind: _build_audit("007", path, root),
}


def _validate_001_artifact(
    module: Any,
    artifact: Any,
    scenario: Any,
    scenario_sha: str,
    repo_root: Path,
) -> list[str]:
    return list(module.validate_contribution(artifact, scenario, scenario_sha))


def _validate_002_artifact(
    module: Any,
    artifact: Any,
    scenario: Any,
    scenario_sha: str,
    repo_root: Path,
) -> list[str]:
    return list(module.validate_contribution_v2(artifact, scenario, scenario_sha))


VALIDATORS: dict[tuple[str, str], Callable[..., list[str]]] = {
    ("001", "contribution"): _validate_001_artifact,
    ("002", "contribution"): _validate_002_artifact,
    ("003", "operations-contribution"): _validate_003_artifact,
}

SCENARIO_VALIDATORS: dict[str, Callable[..., None]] = {
    "001": _validate_001_scenario,
    "002": _validate_002_scenario,
    "003": _validate_003_scenario,
    "006": _validate_error_list,
    "007": _validate_error_list,
}

KINDS: dict[str, tuple[str, ...]] = {
    "001": ("contribution", "dispatch-queue"),
    "002": ("contribution", "site-feasibility"),
    "003": ("operations-contribution",),
    "006": ("dispatch-audit",),
    "007": ("dispatch-audit",),
}

ARTIFACT_SCHEMAS: dict[tuple[str, str], str] = {
    ("001", "contribution"): "settlement-contribution/1",
    ("001", "dispatch-queue"): "synthetic-aerial-settlement-dispatch-queue/1",
    ("002", "contribution"): "settlement-contribution/2",
    ("002", "site-feasibility"): "synthetic-aerial-multisite-feasibility/2",
    ("003", "operations-contribution"): "operations-contribution/1",
    ("006", "dispatch-audit"): "aerial-multisite-storm-workshop-dispatch-audit/1",
    ("007", "dispatch-audit"): "aerial-multiday-recovery-and-16orbit-leo-audit/1",
}

SCENARIO_SCHEMAS: dict[str, str] = {
    "001": "settlement-scenario/1",
    "002": "settlement-scenario/2",
    "003": "settlement-operations-scenario/1",
    "006": "settlement-operations-scenario/4",
    "007": "settlement-operations-scenario/5",
}

MIN_EMBEDDED_PINS: dict[str, int] = {
    "001": 0,
    "002": 0,
    "003": 1,
    "006": 9,
    "007": 11,
}

MIN_IDENTITY_PINS: dict[tuple[str, str], int] = {
    ("001", "contribution"): 2,
    ("001", "dispatch-queue"): 3,
    ("002", "contribution"): 2,
    ("002", "site-feasibility"): 4,
    ("003", "operations-contribution"): 6,
    ("006", "dispatch-audit"): 6,
    ("007", "dispatch-audit"): 6,
}


def _collect_embedded_pins(
    settlement: str, scenario: dict[str, Any], errors: list[str]
) -> list[dict[str, Any]]:
    if settlement in ("001", "002"):
        return []
    if settlement == "003":
        pins: list[dict[str, Any]] = []
        base = scenario.get("base_scenario")
        if not isinstance(base, dict):
            errors.append("pins: scenario.base_scenario must be an object")
            return pins
        scenario_id = base.get("scenario_id")
        if not isinstance(scenario_id, str) or SCENARIO_ID_RE.fullmatch(scenario_id) is None:
            errors.append("pins: scenario.base_scenario.scenario_id cannot derive the pin path")
            return pins
        pins.append(
            {
                "key": "base_scenario",
                "role": "embedded",
                "path": f"examples/{scenario_id}/scenario.json",
                "bytes": None,
                "sha256": base.get("sha256"),
                "size_required": False,
            }
        )
        return pins
    return [
        {**pin, "role": "embedded"} for pin in sp._collect_pins(scenario, errors)
    ]


def _identity_source_pins(
    settlement: str,
    kind: str,
    scenario: dict[str, Any] | None,
    artifact: dict[str, Any],
    errors: list[str],
) -> list[tuple[str, str]]:
    """Return repo-relative source pins derived from the artifact/fixture."""
    pins: list[tuple[str, str]] = []
    if kind == "dispatch-queue":
        pins.append(("handoffs", "handoffs.json"))
    elif kind in ("site-feasibility", "dispatch-audit"):
        pins.extend(
            (
                ("handoffs", "handoffs.json"),
                ("orbital_fixture", "examples/habitat-orbital-resource-exploration.json"),
            )
        )
        if kind == "dispatch-audit":
            pins.extend(
                (
                    ("audit_source", "audit.py"),
                    ("multisite_source", "settlement_multisite.py"),
                )
            )
    elif settlement == "003":
        refs: set[str] = set()
        for section in ("tasks", "capabilities", "longevity_links"):
            entries = artifact.get(section)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if isinstance(entry, dict) and isinstance(entry.get("source_ref"), str):
                    refs.add(entry["source_ref"])
        for ref in sorted(refs):
            if ref not in SOURCE_PINS:
                errors.append(f"identity: source_ref {ref!r} has no identity pin")
            pins.append(("source_ref", ref))
        base = scenario.get("base_scenario") if isinstance(scenario, dict) else None
        base_id = base.get("scenario_id") if isinstance(base, dict) else None
        if isinstance(base_id, str) and SCENARIO_ID_RE.fullmatch(base_id):
            pins.append(("base_scenario", f"examples/{base_id}/scenario.json"))
        else:
            errors.append("identity: scenario.base_scenario.scenario_id cannot derive the pin path")
    return pins


def _check_identity(
    settlement: str,
    kind: str,
    scenario: dict[str, Any] | None,
    artifact: dict[str, Any] | None,
    scenario_result: dict[str, Any],
    artifact_result: dict[str, Any],
    repo_root: Path,
    checks: dict[str, str],
    errors: list[str],
) -> tuple[int, int]:
    count = 0
    failures = 0

    expected_scenario = SCENARIO_PINS[settlement]
    count += 1
    if (len(scenario_result["raw"]), scenario_result["sha256"]) != (
        expected_scenario[0],
        expected_scenario[1],
    ):
        failures += 1
        errors.append(
            f"identity scenario: expected {expected_scenario[0]} bytes "
            f"sha256={expected_scenario[1]}, found {len(scenario_result['raw'])} bytes "
            f"sha256={scenario_result['sha256']}"
        )

    expected_artifact = ARTIFACT_PINS[(settlement, kind)]
    count += 1
    if (len(artifact_result["raw"]), artifact_result["sha256"]) != (
        expected_artifact[0],
        expected_artifact[1],
    ):
        failures += 1
        errors.append(
            f"identity artifact: expected {expected_artifact[0]} bytes "
            f"sha256={expected_artifact[1]}, found {len(artifact_result['raw'])} bytes "
            f"sha256={artifact_result['sha256']}"
        )

    source_pins = _identity_source_pins(settlement, kind, scenario, artifact or {}, errors)
    minimum = MIN_IDENTITY_PINS[(settlement, kind)]
    total_identity = count + len(source_pins)
    if total_identity < minimum:
        failures += 1
        errors.append(
            f"identity: insufficient identity coverage for settlement-{settlement} {kind} "
            f"(expected at least {minimum}, found {total_identity})"
        )
    for role, display in source_pins:
        count += 1
        expected = SOURCE_PINS.get(display)
        if expected is None:
            failures += 1
            errors.append(f"identity {role} {display}: no pinned size or digest")
            continue
        label = f"identity {role} {display}"
        try:
            path = sp._safe_pin_path(repo_root, display)
            raw = strict_inputs.read_regular_file(path, max_bytes=expected[0], label=label)
        except strict_inputs.StrictInputError as exc:
            failures += 1
            errors.append(f"{label}: {exc.reason}")
            continue
        except MemoryError:
            failures += 1
            errors.append(f"{label}: out of memory while reading")
            continue
        if len(raw) != expected[0]:
            failures += 1
            errors.append(
                f"{label}: byte mismatch (expected {expected[0]}, found {len(raw)})"
            )
            continue
        digest = _sha256(raw)
        if digest is None:
            failures += 1
            errors.append(f"{label}: out of memory while hashing")
        elif digest != expected[1]:
            failures += 1
            errors.append(
                f"{label}: sha256 mismatch (expected {expected[1]}, found {digest})"
            )
    if kind == "dispatch-queue" and isinstance(artifact, dict):
        sources = artifact.get("sources")
        if not isinstance(sources, dict) or sources.get("handoffs_sha256") != SOURCE_PINS["handoffs.json"][1]:
            failures += 1
            errors.append("identity: sources.handoffs_sha256 does not match the pinned handoffs digest")
    if kind in ("site-feasibility", "dispatch-audit") and isinstance(artifact, dict):
        sources = artifact.get("sources")
        if isinstance(sources, dict):
            pairs = (
                ("handoffs_sha256", "handoffs.json"),
                ("orbital_fixture_sha256", "examples/habitat-orbital-resource-exploration.json"),
            )
            for key, path in pairs:
                if sources.get(key) != SOURCE_PINS[path][1]:
                    failures += 1
                    errors.append(f"identity: sources.{key} does not match {path}")
        elif kind == "site-feasibility":
            failures += 1
            errors.append("identity: artifact.sources must be an object")
    if settlement == "003" and isinstance(scenario, dict):
        base = scenario.get("base_scenario")
        if isinstance(base, dict):
            expected_base = SOURCE_PINS["examples/settlement-002/scenario.json"]
            if base.get("scenario_id") != "settlement-002":
                failures += 1
                errors.append("identity: base_scenario.scenario_id must be 'settlement-002'")
            if base.get("sha256") != expected_base[1]:
                failures += 1
                errors.append("identity: base_scenario.sha256 does not match the pinned settlement-002 scenario")

    checks["identity_pins"] = CHECK_FAIL if failures else CHECK_PASS
    return count, failures


def _verify_pin_list(
    pins: list[dict[str, Any]],
    repo_root: Path,
    errors: list[str],
) -> int:
    failures = 0
    for pin in pins:
        display = pin["path"]
        label = f"pin {display} ({pin['key']})"
        expected_bytes = pin["bytes"]
        expected_sha = pin["sha256"]
        metadata_ok = True
        if expected_sha is None:
            metadata_ok = False
            failures += 1
            errors.append(f"{label}: sha256 metadata is missing")
        elif not isinstance(expected_sha, str):
            metadata_ok = False
            failures += 1
            errors.append(f"{label}: sha256 metadata must be a string")
        elif PIN_SHA256_RE.fullmatch(expected_sha) is None:
            metadata_ok = False
            failures += 1
            errors.append(f"{label}: sha256 metadata must be a 64-char lowercase hex digest")
        if expected_bytes is None:
            if pin["size_required"]:
                metadata_ok = False
                failures += 1
                errors.append(f"{label}: size metadata is missing")
        elif isinstance(expected_bytes, bool) or not isinstance(expected_bytes, int):
            metadata_ok = False
            failures += 1
            errors.append(f"{label}: max_bytes must be an integer, got {type(expected_bytes).__name__}")
        elif expected_bytes <= 0:
            metadata_ok = False
            failures += 1
            errors.append(f"{label}: max_bytes must be positive, got {expected_bytes}")
        if not metadata_ok:
            continue
        cap = expected_bytes if expected_bytes is not None else strict_inputs.MAX_PIN_BYTES
        try:
            path = sp._safe_pin_path(repo_root, display)
            raw = strict_inputs.read_regular_file(path, max_bytes=cap, label="pin")
        except strict_inputs.StrictInputError as exc:
            failures += 1
            errors.append(f"pin {display}: {exc.reason}")
            continue
        except MemoryError:
            failures += 1
            errors.append(f"pin {display}: out of memory while reading")
            continue
        if expected_bytes is not None and len(raw) != expected_bytes:
            failures += 1
            errors.append(f"pin {display}: byte mismatch (expected {expected_bytes}, found {len(raw)})")
            continue
        digest = _sha256(raw)
        if digest is None:
            failures += 1
            errors.append(f"pin {display}: out of memory while hashing")
        elif digest != expected_sha:
            failures += 1
            errors.append(f"pin {display}: sha256 mismatch (expected {expected_sha}, found {digest})")
    return failures


def _verify_embedded_pins(
    settlement: str,
    scenario: dict[str, Any],
    repo_root: Path,
    checks: dict[str, str],
    errors: list[str],
) -> tuple[int, int]:
    pins = _collect_embedded_pins(settlement, scenario, errors)
    minimum = MIN_EMBEDDED_PINS[settlement]
    if len(pins) < minimum:
        errors.append(
            f"pins: insufficient pin coverage for settlement-{settlement} "
            f"(expected at least {minimum}, found {len(pins)})"
        )
    failures = _verify_pin_list(pins, repo_root, errors)
    if len(pins) < minimum:
        failures += 1
    checks["pins"] = CHECK_FAIL if failures else CHECK_PASS
    return len(pins), failures


def _verify_contract_pin(
    module_name: str, checks: dict[str, str], errors: list[str]
) -> dict[str, Any]:
    expected_bytes, expected_sha = CONTRACT_PINS[module_name]
    info: dict[str, Any] = {
        "name": module_name,
        "bytes": None,
        "sha256": None,
        "pinned_bytes": expected_bytes,
        "pinned_sha256": expected_sha,
    }
    try:
        raw = strict_inputs.read_regular_file(
            MODULE_DIR / module_name, max_bytes=expected_bytes, label="contract module"
        )
    except strict_inputs.StrictInputError as exc:
        checks["contract_pin"] = CHECK_FAIL
        errors.append(f"contract {module_name}: {exc.reason}")
        return info
    info["bytes"] = len(raw)
    info["sha256"] = _sha256(raw)
    if info["sha256"] is None:
        checks["contract_pin"] = CHECK_FAIL
        errors.append(f"contract {module_name}: out of memory while hashing")
        return info
    if len(raw) != expected_bytes:
        checks["contract_pin"] = CHECK_FAIL
        errors.append(
            f"contract {module_name}: byte mismatch (expected {expected_bytes}, found {len(raw)})"
        )
    elif info["sha256"] != expected_sha:
        checks["contract_pin"] = CHECK_FAIL
        errors.append(
            f"contract {module_name}: sha256 mismatch (expected {expected_sha}, found {info['sha256']})"
        )
    else:
        checks["contract_pin"] = CHECK_PASS
    return info


def _validate_scenario(
    settlement: str, module: Any, scenario: Any, checks: dict[str, str]
) -> list[str]:
    scenario_errors: list[str] = []
    try:
        SCENARIO_VALIDATORS[settlement](module, scenario, scenario_errors)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        scenario_errors.append(f"scenario validator failed: {exc}")
    except (MemoryError, RecursionError) as exc:
        checks["work_cap"] = CHECK_FAIL
        scenario_errors.append(f"scenario validator exhausted resources: {type(exc).__name__}")
    return scenario_errors


def _validate_artifact(
    settlement: str,
    kind: str,
    module: Any,
    artifact: Any,
    scenario: Any,
    scenario_sha: str,
    repo_root: Path,
    checks: dict[str, str],
) -> list[str]:
    try:
        if (settlement, kind) in VALIDATORS:
            return VALIDATORS[(settlement, kind)](
                module, artifact, scenario, scenario_sha, repo_root
            )
        if kind == "dispatch-queue":
            return _validate_dispatch_queue(
                artifact, scenario, scenario_sha, settlement, repo_root
            )
        if kind == "site-feasibility":
            return _validate_site_feasibility(
                artifact, scenario, scenario_sha, settlement, repo_root
            )
        return (
            _validate_audit_006(artifact, scenario, scenario_sha, settlement, repo_root)
            if settlement == "006"
            else _validate_audit_007(artifact, scenario, scenario_sha, settlement, repo_root)
        )
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        return [f"artifact validator failed: {exc}"]
    except (MemoryError, RecursionError) as exc:
        checks["work_cap"] = CHECK_FAIL
        return [f"artifact validator exhausted resources: {type(exc).__name__}"]


def _regenerate(
    settlement: str,
    kind: str,
    scenario_path: Path,
    artifact_result: dict[str, Any],
    repo_root: Path,
    checks: dict[str, str],
    errors: list[str],
) -> None:
    try:
        rebuilt = BUILDERS[(settlement, kind)](scenario_path, repo_root, kind)
    except (KeyError, TypeError, ValueError, AttributeError, OSError) as exc:
        errors.append(f"regeneration failed: {exc}")
        checks["regeneration"] = CHECK_FAIL
        return
    except (MemoryError, RecursionError) as exc:
        checks["work_cap"] = CHECK_FAIL
        errors.append(f"regeneration exhausted resources: {type(exc).__name__}")
        checks["regeneration"] = CHECK_FAIL
        return
    if rebuilt == artifact_result["raw"]:
        checks["regeneration"] = CHECK_PASS
    else:
        errors.append(
            f"regeneration: artifact differs from re-emitted bytes "
            f"(artifact sha256={artifact_result['sha256']}, rebuilt sha256={_sha256(rebuilt)})"
        )
        checks["regeneration"] = CHECK_FAIL


def evaluate(
    settlement: str,
    kind: str,
    scenario_path: Path,
    artifact_path: Path,
    repo_root: Path,
) -> dict[str, Any]:
    """Build one coverage receipt. Read, parse, and resource failures are recorded, never raised."""
    if kind not in KINDS[settlement]:
        raise UsageError(f"artifact kind {kind!r} is not valid for settlement-{settlement}")

    scenario_display = sp._repo_relative(scenario_path, repo_root)
    artifact_display = sp._repo_relative(artifact_path, repo_root)
    checks = {key: CHECK_NOT_EVALUATED for key in CHECK_KEYS}
    errors: list[str] = []
    module_name = (
        "settlement_006_contract.py" if settlement == "006"
        else "settlement_007_contract.py" if settlement == "007"
        else "settlement_operations.py" if settlement == "003"
        else "settlement_multisite.py" if settlement == "002"
        else "settlement_contribution.py"
    )

    contract_info = _verify_contract_pin(module_name, checks, errors)
    module: Any = None
    if checks["contract_pin"] == CHECK_PASS:
        try:
            module = _module(module_name)
        except (ImportError, OSError, SyntaxError, ValueError, AttributeError) as exc:
            checks["contract_pin"] = CHECK_FAIL
            errors.append(f"contract {module_name}: import failed: {exc}")

    scenario_schema = SCENARIO_SCHEMAS[settlement]
    artifact_schema = ARTIFACT_SCHEMAS[(settlement, kind)]

    scenario = sp._try_load(
        scenario_path, label="scenario", displayed_path=scenario_display, errors=errors
    )
    artifact = sp._try_load(
        artifact_path, label="artifact", displayed_path=artifact_display, errors=errors
    )
    read_kinds = [r["read_kind"] for r in (scenario, artifact) if r["read_kind"]]
    parse_kinds = [r["parse_kind"] for r in (scenario, artifact) if r["parse_kind"]]

    if read_kinds or scenario["hash_failed"] or artifact["hash_failed"]:
        checks["strict_regular_file"] = CHECK_FAIL
    else:
        checks["strict_regular_file"] = CHECK_PASS
    if strict_inputs.KIND_SYMLINK_PARENT in read_kinds:
        checks["no_symlink_parent"] = CHECK_FAIL
    elif strict_inputs.KIND_PATH in read_kinds or strict_inputs.KIND_PARENT_MISSING in read_kinds:
        pass
    elif read_kinds:
        checks["no_symlink_parent"] = CHECK_PASS
    elif not read_kinds:
        checks["no_symlink_parent"] = CHECK_PASS
    if strict_inputs.KIND_TOO_LARGE in read_kinds:
        checks["byte_cap"] = CHECK_FAIL
    elif not read_kinds:
        checks["byte_cap"] = CHECK_PASS

    sp._aggregate_stage(
        checks,
        "utf8",
        read_kinds,
        parse_kinds,
        fail_kinds=(strict_inputs.KIND_UTF8,),
        ok_when_all_parsed=True,
    )
    sp._aggregate_stage(
        checks,
        "duplicate_keys",
        read_kinds,
        parse_kinds,
        fail_kinds=(strict_inputs.KIND_DUPLICATE_KEY,),
        ok_when_all_parsed=True,
    )
    sp._aggregate_stage(
        checks,
        "nonfinite_numbers",
        read_kinds,
        parse_kinds,
        fail_kinds=(strict_inputs.KIND_NONFINITE, strict_inputs.KIND_INT_DIGITS),
        ok_when_all_parsed=True,
    )
    sp._aggregate_stage(
        checks,
        "work_cap",
        read_kinds,
        parse_kinds,
        fail_kinds=(strict_inputs.KIND_TOO_DEEP, strict_inputs.KIND_WORK_CAP, strict_inputs.KIND_MEMORY),
        ok_when_all_parsed=True,
    )

    parse_ok = scenario["ok_parse"] and artifact["ok_parse"]
    if parse_ok:
        schema_failed = False
        for label, result, expected, display in (
            ("scenario", scenario, scenario_schema, scenario_display),
            ("artifact", artifact, artifact_schema, artifact_display),
        ):
            obj = result["obj"]
            if not isinstance(obj, dict):
                schema_failed = True
                errors.append(f"{label} {display}: {label} root must be a JSON object")
            elif obj.get("schema") != expected:
                schema_failed = True
                errors.append(f"{label} {display}: schema must be {expected!r}")
        checks["schema"] = CHECK_FAIL if schema_failed else CHECK_PASS

    pin_count = 0
    pin_failures = 0
    if scenario["ok_parse"] and isinstance(scenario["obj"], dict):
        pin_count, pin_failures = _verify_embedded_pins(
            settlement, scenario["obj"], repo_root, checks, errors
        )

    scenario_errors: list[str] = []
    if scenario["ok_parse"] and module is not None:
        scenario_errors = _validate_scenario(
            settlement, module, scenario["obj"], checks
        )
        errors.extend(f"scenario {scenario_display}: {error}" for error in scenario_errors)

    contract_ready = (
        module is not None
        and artifact["ok_parse"]
        and isinstance(artifact["obj"], dict)
        and scenario["ok_parse"]
        and isinstance(scenario["obj"], dict)
        and not scenario_errors
    )
    if contract_ready and scenario["sha256"] is not None:
        artifact_errors = _validate_artifact(
            settlement,
            kind,
            module,
            artifact["obj"],
            scenario["obj"],
            scenario["sha256"],
            repo_root,
            checks,
        )
        if artifact_errors:
            errors.extend(f"artifact {artifact_display}: {error}" for error in artifact_errors)
        checks["artifact_validator"] = CHECK_FAIL if artifact_errors else CHECK_PASS

    if artifact["ok_parse"] and isinstance(artifact["obj"], dict):
        safety_errors = _validate_safety(
            settlement,
            kind,
            artifact["obj"],
            scenario["obj"] if isinstance(scenario["obj"], dict) else {},
            scenario["sha256"] or "",
            repo_root,
            [],
        )
        if safety_errors:
            errors.extend(f"artifact {artifact_display}: {error}" for error in safety_errors)
        checks["safety_invariants"] = CHECK_FAIL if safety_errors else CHECK_PASS

    identity_count = 0
    identity_failures = 0
    if (
        scenario["ok_read"]
        and scenario["ok_parse"]
        and artifact["ok_read"]
        and artifact["ok_parse"]
        and scenario["sha256"] is not None
        and artifact["sha256"] is not None
    ):
        identity_count, identity_failures = _check_identity(
            settlement,
            kind,
            scenario["obj"] if isinstance(scenario["obj"], dict) else None,
            artifact["obj"] if isinstance(artifact["obj"], dict) else None,
            scenario,
            artifact,
            repo_root,
            checks,
            errors,
        )
    elif checks["identity_pins"] == CHECK_NOT_EVALUATED:
        checks["identity_pins"] = CHECK_NOT_EVALUATED

    if (
        module is not None
        and scenario["ok_parse"]
        and isinstance(scenario["obj"], dict)
        and artifact["ok_parse"]
    ):
        _regenerate(
            settlement,
            kind,
            scenario_path,
            artifact,
            repo_root,
            checks,
            errors,
        )

    errors = sp._dedupe_errors(errors)
    error_count = len(errors)
    bounded_errors, errors_truncated = sp._bound_errors(errors)
    try:
        generator_sha = _sha256(
            strict_inputs.read_regular_file(
                Path(__file__).resolve(), max_bytes=strict_inputs.MAX_INPUT_BYTES, label="generator"
            )
        )
    except (strict_inputs.StrictInputError, MemoryError):
        generator_sha = None
    if generator_sha is None:
        checks["generator_hash"] = CHECK_FAIL
        errors.append("generator: SHA-256 unavailable; generator identity unverified")
        errors = sp._dedupe_errors(errors)
        error_count = len(errors)
        bounded_errors, errors_truncated = sp._bound_errors(errors)
    else:
        checks["generator_hash"] = CHECK_PASS
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "settlement": settlement,
        "artifact_kind": kind,
        "generator": {
            "name": GENERATOR_NAME,
            "version": GENERATOR_VERSION,
            "sha256": generator_sha,
        },
        "contract": contract_info,
        "python_version": platform.python_version(),
        "repo_root": {
            "marker": GENERATOR_NAME,
            "anchored": Path(os.path.abspath(repo_root)) == MODULE_DIR,
        },
        "scenario": {
            "path": scenario_display,
            "bytes": len(scenario["raw"]),
            "sha256": scenario["sha256"],
            "pinned_bytes": SCENARIO_PINS[settlement][0],
            "pinned_sha256": SCENARIO_PINS[settlement][1],
        },
        "artifact": {
            "path": artifact_display,
            "bytes": len(artifact["raw"]),
            "sha256": artifact["sha256"],
            "pinned_bytes": ARTIFACT_PINS[(settlement, kind)][0],
            "pinned_sha256": ARTIFACT_PINS[(settlement, kind)][1],
        },
        "valid": error_count == 0 and all(value == CHECK_PASS for value in checks.values()),
        "unsafe_io": checks["byte_cap"] == CHECK_FAIL
        or bool(sp.UNSAFE_READ_KINDS.intersection(read_kinds)),
        "error_count": error_count,
        "errors": bounded_errors,
        "errors_truncated": errors_truncated,
        "checks": checks,
        "pin_count": pin_count,
        "pin_failures": pin_failures,
        "identity_pin_count": identity_count,
        "identity_pin_failures": identity_failures,
        "authorizes": [],
        "notes": list(NOTES),
        "max_input_bytes": strict_inputs.MAX_INPUT_BYTES,
        "max_pin_bytes": strict_inputs.MAX_PIN_BYTES,
        "max_json_depth": strict_inputs.MAX_JSON_DEPTH,
        "max_json_nodes": strict_inputs.MAX_JSON_NODES,
        "max_container_entries": strict_inputs.MAX_CONTAINER_ENTRIES,
    }
    receipt.update(FAIL_CLOSED_FLAGS)
    return receipt


def serialize_receipt(receipt: dict[str, Any]) -> bytes:
    return sp.serialize_receipt(receipt)


def _emit_verdict(
    receipt: dict[str, Any], stream: Any, *, receipt_written: bool = True
) -> bool:
    suffix = "" if receipt_written else " (receipt not written)"
    label = f"settlement-{receipt['settlement']} {receipt['artifact_kind']}"
    if receipt["valid"]:
        prefix = "OK" if receipt_written else "VALID"
        print(
            f"{prefix}: {label} coverage passed "
            f"(valid=true, {receipt['artifact']['bytes']} artifact bytes, "
            f"sha256={receipt['artifact']['sha256']}){suffix}",
            file=stream,
        )
        return True
    print(
        f"INVALID: {label} coverage failed (valid=false, {receipt['error_count']} errors){suffix}",
        file=stream,
    )
    for error in receipt["errors"]:
        print(f"- {error}", file=stream)
    if receipt["errors_truncated"]:
        print(
            f"- ... {receipt['error_count'] - len(receipt['errors'])} more or truncated",
            file=stream,
        )
    return False


def _cmd_coverage(args: argparse.Namespace) -> int:
    if args.artifact_kind not in KINDS[args.settlement]:
        print(
            f"ERROR: artifact kind {args.artifact_kind!r} is not valid for settlement-{args.settlement} "
            f"(choose from {', '.join(KINDS[args.settlement])})",
            file=sys.stderr,
        )
        return 2
    try:
        repo_root = _resolve_repo_root(args.repo_root)
    except UsageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    scenario_path = _resolve_input(args.scenario, repo_root)
    artifact_path = _resolve_input(args.artifact, repo_root)
    receipt = evaluate(
        args.settlement, args.artifact_kind, scenario_path, artifact_path, repo_root
    )
    if args.out is not None:
        try:
            sp._write_receipt(Path(args.out), receipt)
        except strict_inputs.StrictInputError as exc:
            print(f"RECEIPT_WRITE_FAILED: {exc}", file=sys.stderr)
            _emit_verdict(receipt, sys.stderr, receipt_written=False)
            return 2
    else:
        sys.stdout.write(serialize_receipt(receipt).decode("utf-8"))
    _emit_verdict(receipt, sys.stderr)
    if receipt["valid"]:
        return 0
    return 2 if receipt["unsafe_io"] else 1


def _receipt_name(settlement: str, kind: str) -> str:
    return f"settlement-{settlement}-{kind}.json"


def _canonical_pair(settlement: str, kind: str) -> tuple[Path, Path]:
    base = REPO_ROOT / "examples" / f"settlement-{settlement}"
    artifacts = {
        "contribution": "contribution.json",
        "dispatch-queue": "dispatch-queue.json",
        "site-feasibility": "site-feasibility.json",
        "operations-contribution": "operations-contribution.json",
        "dispatch-audit": (
            "multisite-storm-workshop-dispatch-audit.json"
            if settlement == "006"
            else "multiday-recovery-and-16orbit-leo-audit.json"
        ),
    }
    return base / "scenario.json", base / artifacts[kind]


def check_receipts(examples_dir: Path) -> int:
    """Regenerate, byte-compare except the runtime tag, and validity-check all coverage receipts."""
    examples_dir = Path(examples_dir)
    for settlement, kind in sorted(BUILDERS):
        scenario_path, artifact_path = _canonical_pair(settlement, kind)
        expected_path = examples_dir / _receipt_name(settlement, kind)
        display = sp._repo_relative(expected_path, REPO_ROOT)
        try:
            receipt = evaluate(settlement, kind, scenario_path, artifact_path, REPO_ROOT)
        except (MemoryError, RecursionError) as exc:
            print(
                f"CHECK_ERROR: settlement-{settlement} {kind}: evaluator exhausted resources: "
                f"{type(exc).__name__}",
                file=sys.stderr,
            )
            return 2
        try:
            expected = strict_inputs.read_regular_file(
                expected_path,
                max_bytes=strict_inputs.MAX_INPUT_BYTES,
                label="canonical receipt",
            )
            parsed_expected = strict_inputs.parse_strict_json(expected, expected_path)
        except strict_inputs.StrictInputError as exc:
            print(f"CHECK_ERROR: {display}: {exc.reason}", file=sys.stderr)
            return 2
        payload = serialize_receipt(receipt)
        if payload != expected:
            try:
                parsed_payload: dict[str, Any] | None = json.loads(payload)
            except ValueError:
                parsed_payload = None
            if parsed_payload is not None and sp._python_version_only_difference(
                parsed_expected, parsed_payload
            ):
                old_version = parsed_expected["python_version"][:MAX_ERROR_CHARS]
                new_version = parsed_payload["python_version"][:MAX_ERROR_CHARS]
                print(
                    f"WARNING: {display}: python_version differs "
                    f"(receipt {old_version!r}, runtime {new_version!r}); "
                    "tolerated runtime tag",
                    file=sys.stderr,
                )
            else:
                if parsed_payload is None:
                    changed = ["<unparseable>"]
                else:
                    changed = sp._diff_paths(parsed_expected, parsed_payload)
                detail = ", ".join(changed) if changed else "<serialization>"
                print(
                    f"DRIFT: {display} differs from the regenerated receipt "
                    f"(expected {len(expected)} bytes, rebuilt {len(payload)} bytes; {detail})",
                    file=sys.stderr,
                )
                return 1
        if not receipt["valid"]:
            failing = [key for key, value in receipt["checks"].items() if value == CHECK_FAIL]
            summary = ("checks: " + ", ".join(failing)) if failing else "no failing check"
            if receipt["errors"]:
                summary += "; first error: " + receipt["errors"][0][:200]
            print(
                f"INVALID: {display} (valid=false, {receipt['error_count']} errors; {summary})",
                file=sys.stderr,
            )
            return 1
        print(f"OK: {display} (valid=true, {len(payload)} bytes)")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    return check_receipts(CANONICAL_DIR)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_cov = sub.add_parser(
        "coverage", help="Run strict coverage for one settlement/artifact pair."
    )
    p_cov.add_argument("--settlement", required=True, choices=sorted(KINDS))
    p_cov.add_argument(
        "--artifact-kind",
        required=True,
        choices=sorted({kind for _, kind in ARTIFACT_SCHEMAS}),
    )
    p_cov.add_argument("--scenario", required=True)
    p_cov.add_argument("--artifact", required=True)
    p_cov.add_argument(
        "--repo-root",
        default=None,
        help=(
            "Repository root used to resolve relative --scenario/--artifact inputs, "
            "verify embedded and identity pins, and render repo-relative receipt paths "
            "(default: the directory containing this script)."
        ),
    )
    p_cov.add_argument(
        "--out", default=None, help="Receipt path, resolved against the current working directory."
    )
    p_cov.set_defaults(func=_cmd_coverage)

    p_check = sub.add_parser("check", help="Compare all canonical coverage receipts byte-exactly.")
    p_check.set_defaults(func=_cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Synthetic settlement-001 contribution emitter and aerial-dispatch queue summary.

AI-assisted hobby and learning prototype for ``aerial-workload-study``
(zone ``drone-ops``). All quantities and dispatch queues are synthetic and
illustrative. This module reads explicit local JSON files only, never resolves
any BG-001..015 human quality gate, leaves sustainability ``not_assessed``, and
never authorizes flight, robot, site, or construction operations.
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
import batch_domain_rollup
import domain_survey_evidence
from oce_evidence import read_json_file


SCENARIO_SCHEMA = "settlement-scenario/1"
CONTRIBUTION_SCHEMA = "settlement-contribution/1"
DISPATCH_QUEUE_SCHEMA = "synthetic-aerial-settlement-dispatch-queue/1"

SCENARIO_ID = "settlement-001"
PINNED_SCENARIO_SHA256 = (
    "7f0afd3e4553a3ba2560fba8256aba6ba68c4c8fb0c75b495e51cb2317f73e00"
)
REPO_NAME = "aerial-workload-study"
ZONE_ID = "drone-ops"

GENERATED_BY = (
    "python3 -B settlement_contribution.py emit "
    "--out examples/settlement-001/contribution.json"
)

MAX_SCENARIO_BYTES = 65_536
MAX_HANDOFFS_BYTES = 65_536
MAX_ROLLUP_BYTES = 65_536
MAX_OUTPUT_BYTES = 65_536

UNRESOLVED_BG_GATES = tuple(f"BG-{i:03d}" for i in range(1, 16))

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_SCENARIO_PATH = REPO_ROOT / "examples" / "settlement-001" / "scenario.json"
DEFAULT_HANDOFFS_PATH = REPO_ROOT / "handoffs.json"

# Pinned vendored example inputs used to build the default offline domain rollup.
VENDORED_BASELINE_MANIFEST_SHA256 = (
    "e75cb33acd935201ad55d92549a81b07e7c70f14111c198fe1cb1ad7e2efe973"
)
VENDORED_GAP_CLUSTER_MANIFEST_SHA256 = (
    "8e1a7d93c2b33570716592b3aa51d5b6cccce7fc74b455b79cebf658b1e4e0d9"
)
VENDORED_GAP_CLUSTER_COVERAGE_SHA256 = (
    "ae0b659645cc84030d68ba22775e138fb060412c4b024171b0a2c0a7c6fba6bb"
)
VENDORED_GAP_SPREAD_MANIFEST_SHA256 = (
    "cd92b0bed37caa34e2c9cd0034b44c1769cd50543ff6b0cc993d1f7dad9a9761"
)
VENDORED_GAP_SPREAD_COVERAGE_SHA256 = (
    "b7634960e11e7c29a4115c3234378e21ca481f3a2551734032075a3b322494d2"
)
VENDORED_OCE_HUMANOID_TARGET_SHA256 = (
    "b4b8119c8b09d721f995f27025eee2ca2bbf50a1204f0baa592670a067976c9c"
)

SCENARIO_ZONE_MAP = {
    "construction-imagery": "fabrication-yard",
    "last-mile-delivery": "drone-ops",
    "parcel-receipts": "drone-ops",
}

ROLLUP_MODE_ZONE_MAP = {
    batch_domain_rollup.TARGET_OCE_HUMANOID: "fabrication-yard",
    batch_domain_rollup.TARGET_AGRICULTURE_YARD: "farm",
    batch_domain_rollup.TARGET_HUMANOID_WORKSPACE: "robotics-bay",
}

VALID_DIRECTIONS = frozenset({"demand", "supply"})
VALID_RESOURCE_STATUSES = frozenset({"derived", "declared_assumption", "not_assessed"})
VALID_SERVICE_DIRECTIONS = frozenset({"provides", "needs"})
VALID_SERVICE_STATUSES = frozenset(
    {"derived", "declared_assumption", "not_assessed", "evidence_only", "planned"}
)

REQUIRED_CONTRIBUTION_KEYS = frozenset(
    {
        "schema",
        "scenario_id",
        "scenario_sha256",
        "repo",
        "zone_id",
        "site",
        "synthetic",
        "resources",
        "services",
        "dependencies",
        "gates",
        "generated_by",
    }
)
REQUIRED_RESOURCE_KEYS = frozenset(
    {"resource", "direction", "value", "status", "basis", "source_ref"}
)
REQUIRED_SERVICE_KEYS = frozenset(
    {"service_id", "direction", "counterpart_zone", "status", "description"}
)
REQUIRED_DEPENDENCY_KEYS = frozenset({"on_repo", "reason"})

_ROLLUP_REQUIRED_KEYS = frozenset(
    {
        "schema",
        "receipt_count",
        "counts_by_target_mode",
        "receipts",
        "synthetic",
        "aggregate_only_scope",
        "controls_robot",
        "physical_operation_authorized",
        "resolves_human_gate",
        "human_review_still_required",
        "notice",
    }
)
_ROLLUP_ROW_REQUIRED_KEYS = frozenset(
    {
        "receipt_sha256",
        "target_mode",
        "target_sha256",
        "manifest_sha256",
        "fixture_id",
        "review_flags",
        "has_skipped_points",
        "skipped",
        "fixes",
        "duration_s",
        "coverage_attached",
        "has_unlocated_skips",
    }
)
_FORBIDDEN_CONFIRMATION_KEYS = frozenset(
    {"evidence_recorded", "confirmed", "coverage_confirmed", "gate_resolved"}
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_FIXTURE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_EXTENSION_SERVICE_RE = re.compile(r"^x_[a-z0-9]+(?:_[a-z0-9]+)*$")

DISPATCH_NOTICE = (
    "Synthetic aerial-dispatch queue summary for settlement-001 only. "
    "All quantities and handoff schedules are illustrative; BG-001..015 remain "
    "UNRESOLVED, sustainability remains not_assessed, and no flight, robot, "
    "site, or construction authorization is granted. Human review remains required."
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


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_valid_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )


def _reject_forbidden_keys(value: Any, forbidden: frozenset[str], field: str) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if key in forbidden:
                raise ValueError(f"{field} contains forbidden key {key!r}")
            _reject_forbidden_keys(child, forbidden, f"{field}.{key}")
    elif isinstance(value, list):
        for idx, child in enumerate(value):
            _reject_forbidden_keys(child, forbidden, f"{field}[{idx}]")


def validate_scenario(obj: Any) -> dict[str, Any]:
    """Validate a settlement-scenario/1 object and verify aerial-workload-study membership."""
    if not isinstance(obj, dict):
        raise ValueError("settlement scenario must be a JSON object")

    required = {
        "schema",
        "scenario_id",
        "synthetic",
        "disclaimer",
        "horizon_days",
        "sites",
        "default_site",
        "population",
        "resources",
        "zones",
        "services",
    }
    missing = sorted(required - set(obj.keys()))
    if missing:
        raise ValueError(f"settlement scenario missing required keys: {', '.join(missing)}")
    if obj["schema"] != SCENARIO_SCHEMA:
        raise ValueError(f"settlement scenario schema must be {SCENARIO_SCHEMA!r}")
    if not _is_non_empty_str(obj["scenario_id"]):
        raise ValueError("settlement scenario scenario_id must be a non-empty string")
    if obj["synthetic"] is not True:
        raise ValueError("settlement scenario synthetic must be true")
    if not _is_non_empty_str(obj["disclaimer"]):
        raise ValueError("settlement scenario disclaimer must be a non-empty string")
    horizon = obj["horizon_days"]
    if type(horizon) is not int or horizon <= 0:
        raise ValueError("settlement scenario horizon_days must be a positive integer")

    sites = obj["sites"]
    if (
        not isinstance(sites, list)
        or not sites
        or not all(_is_non_empty_str(s) for s in sites)
        or len(set(sites)) != len(sites)
    ):
        raise ValueError("settlement scenario sites must be a list of unique non-empty strings")
    if obj["default_site"] not in sites:
        raise ValueError("settlement scenario default_site must be in sites")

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

    zones = obj["zones"]
    if not isinstance(zones, list) or not zones:
        raise ValueError("settlement scenario zones must be a non-empty list")
    zone_map: dict[str, set[str]] = {}
    for idx, zone in enumerate(zones):
        if not isinstance(zone, dict):
            raise ValueError(f"settlement scenario zones[{idx}] must be an object")
        zid = zone.get("zone_id")
        if not _is_non_empty_str(zid) or zid in zone_map:
            raise ValueError(f"settlement scenario zones[{idx}].zone_id must be unique non-empty")
        repos = zone.get("repos")
        if not isinstance(repos, list) or not repos or not all(_is_non_empty_str(r) for r in repos):
            raise ValueError(f"settlement scenario zones[{idx}].repos must be non-empty strings")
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


def load_scenario(
    path: Path = DEFAULT_SCENARIO_PATH,
    *,
    expected_sha256: str | None = PINNED_SCENARIO_SHA256,
) -> tuple[dict[str, Any], str]:
    """Read, validate, and optionally SHA-256 verify a settlement-scenario/1 file."""
    doc, raw = read_json_file(path, "settlement scenario", MAX_SCENARIO_BYTES)
    digest = sha256_bytes(raw)
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256):
            raise ValueError("expected_sha256 must be a lowercase SHA-256 digest")
        if digest != expected_sha256:
            raise ValueError(
                f"settlement scenario SHA-256 mismatch: expected {expected_sha256}, got {digest}"
            )
    validated = validate_scenario(doc)
    return validated, digest


def validate_rollup_document(doc: Any) -> dict[str, Any]:
    """Strictly validate a synthetic-aerial-domain-rollup/1 output from batch_domain_rollup.py."""
    if not isinstance(doc, dict):
        raise ValueError("domain rollup must be a JSON object")
    keys = set(doc.keys())
    if keys != _ROLLUP_REQUIRED_KEYS:
        missing = sorted(_ROLLUP_REQUIRED_KEYS - keys)
        extra = sorted(keys - _ROLLUP_REQUIRED_KEYS)
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"unexpected {', '.join(extra)}")
        raise ValueError(f"domain rollup key mismatch ({'; '.join(parts)})")

    if doc["schema"] != batch_domain_rollup.ROLLUP_SCHEMA:
        raise ValueError(f"domain rollup schema must be {batch_domain_rollup.ROLLUP_SCHEMA!r}")
    if doc["synthetic"] is not True:
        raise ValueError("domain rollup synthetic must be true")
    if doc["aggregate_only_scope"] is not True:
        raise ValueError("domain rollup aggregate_only_scope must be true")
    if doc["human_review_still_required"] is not True:
        raise ValueError("domain rollup human_review_still_required must be true")
    for flag in ("controls_robot", "physical_operation_authorized", "resolves_human_gate"):
        if doc[flag] is not False:
            raise ValueError(f"domain rollup {flag} must be False")
    if not _is_non_empty_str(doc["notice"]):
        raise ValueError("domain rollup notice must be a non-empty string")

    _reject_forbidden_keys(doc, _FORBIDDEN_CONFIRMATION_KEYS, "domain rollup")

    rows = doc["receipts"]
    if not isinstance(rows, list) or not rows:
        raise ValueError("domain rollup receipts must be a non-empty array")
    if len(rows) > batch_domain_rollup.MAX_RECEIPTS:
        raise ValueError(
            f"domain rollup supports at most {batch_domain_rollup.MAX_RECEIPTS} receipts"
        )
    if type(doc["receipt_count"]) is not int or doc["receipt_count"] != len(rows):
        raise ValueError("domain rollup receipt_count must equal len(receipts)")

    counts = doc["counts_by_target_mode"]
    expected_modes = set(batch_domain_rollup.TARGET_MODES)
    if not isinstance(counts, dict) or set(counts.keys()) != expected_modes:
        raise ValueError(
            f"domain rollup counts_by_target_mode must have exact keys {sorted(expected_modes)}"
        )

    actual_counts = {mode: 0 for mode in batch_domain_rollup.TARGET_MODES}
    seen_receipt_digests: set[str] = set()
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"domain rollup receipts[{idx}] must be an object")
        if set(row.keys()) != _ROLLUP_ROW_REQUIRED_KEYS:
            raise ValueError(f"domain rollup receipts[{idx}] has invalid keys")
        for digest_key in ("receipt_sha256", "target_sha256", "manifest_sha256"):
            val = row[digest_key]
            if not isinstance(val, str) or not _SHA256_RE.fullmatch(val):
                raise ValueError(
                    f"domain rollup receipts[{idx}].{digest_key} must be a lowercase SHA-256"
                )
        if row["receipt_sha256"] in seen_receipt_digests:
            raise ValueError(
                f"domain rollup contains duplicate receipt_sha256 {row['receipt_sha256']}"
            )
        seen_receipt_digests.add(row["receipt_sha256"])

        mode = row["target_mode"]
        if mode not in expected_modes:
            raise ValueError(f"domain rollup receipts[{idx}].target_mode {mode!r} is unsupported")
        actual_counts[mode] += 1

        if not isinstance(row["fixture_id"], str) or not _FIXTURE_ID_RE.fullmatch(row["fixture_id"]):
            raise ValueError(f"domain rollup receipts[{idx}].fixture_id has invalid format")
        fixes = row["fixes"]
        skipped = row["skipped"]
        if type(fixes) is not int or fixes < 0:
            raise ValueError(f"domain rollup receipts[{idx}].fixes must be a non-negative integer")
        if type(skipped) is not int or skipped < 0:
            raise ValueError(f"domain rollup receipts[{idx}].skipped must be a non-negative integer")
        if not _is_valid_number(row["duration_s"]):
            raise ValueError(
                f"domain rollup receipts[{idx}].duration_s must be a finite non-negative number"
            )
        if type(row["coverage_attached"]) is not bool:
            raise ValueError(f"domain rollup receipts[{idx}].coverage_attached must be a boolean")
        expected_skipped_flag = skipped > 0
        if (
            type(row["has_skipped_points"]) is not bool
            or row["has_skipped_points"] != expected_skipped_flag
        ):
            raise ValueError(
                f"domain rollup receipts[{idx}].has_skipped_points must equal skipped > 0"
            )
        if (
            type(row["has_unlocated_skips"]) is not bool
            or row["has_unlocated_skips"] != expected_skipped_flag
        ):
            raise ValueError(
                f"domain rollup receipts[{idx}].has_unlocated_skips must equal skipped > 0"
            )
        expected_flags = ["skipped_points_present"] if expected_skipped_flag else []
        if row["review_flags"] != expected_flags:
            raise ValueError(
                f"domain rollup receipts[{idx}].review_flags must be {expected_flags!r}"
            )

    for mode, count in actual_counts.items():
        if type(counts[mode]) is not int or counts[mode] != count:
            raise ValueError(
                f"domain rollup counts_by_target_mode[{mode!r}] disagrees with receipts"
            )

    return doc


def build_default_domain_rollup(repo_root: Path = REPO_ROOT) -> tuple[dict[str, Any], str]:
    """Build the canonical offline batch_domain_rollup output from vendored repo examples."""
    examples = repo_root / "examples"
    oce_target_path = examples / "oce-humanoid-work-packages.json"

    specs = (
        (
            examples / "survey-evidence.json",
            VENDORED_BASELINE_MANIFEST_SHA256,
            None,
            None,
        ),
        (
            examples / "gap-cluster-survey-evidence.json",
            VENDORED_GAP_CLUSTER_MANIFEST_SHA256,
            examples / "gap-cluster-survey-coverage.json",
            VENDORED_GAP_CLUSTER_COVERAGE_SHA256,
        ),
        (
            examples / "gap-spread-survey-evidence.json",
            VENDORED_GAP_SPREAD_MANIFEST_SHA256,
            examples / "gap-spread-survey-coverage.json",
            VENDORED_GAP_SPREAD_COVERAGE_SHA256,
        ),
    )

    receipt_pairs: list[tuple[dict[str, Any], str]] = []
    for manifest_path, manifest_sha, coverage_path, coverage_sha in specs:
        report = domain_survey_evidence.validate_files(
            manifest_path,
            oce_target_path,
            target_mode=domain_survey_evidence.TARGET_OCE_HUMANOID,
            expected_manifest_sha256=manifest_sha,
            expected_target_sha256=VENDORED_OCE_HUMANOID_TARGET_SHA256,
            coverage_path=coverage_path,
            expected_coverage_sha256=coverage_sha,
        )
        receipt_digest = sha256_bytes(canonical_json_bytes(report))
        receipt_pairs.append((report, receipt_digest))

    rollup = batch_domain_rollup.build_rollup(receipt_pairs)
    validate_rollup_document(rollup)
    rollup_digest = sha256_bytes(canonical_json_bytes(rollup))
    return rollup, rollup_digest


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


def _resolve_zone_for_scenario(scenario_id: str, declared_zones: set[str]) -> str:
    zone = SCENARIO_ZONE_MAP.get(scenario_id, ZONE_ID)
    if zone not in declared_zones:
        raise ValueError(
            f"mapped zone {zone!r} for handoff scenario {scenario_id!r} is not in scenario.zones"
        )
    return zone


def _resolve_zone_for_rollup_mode(target_mode: str, declared_zones: set[str]) -> str:
    if target_mode not in ROLLUP_MODE_ZONE_MAP:
        raise ValueError(f"no settlement zone mapping for rollup target_mode {target_mode!r}")
    zone = ROLLUP_MODE_ZONE_MAP[target_mode]
    if zone not in declared_zones:
        raise ValueError(
            f"mapped zone {zone!r} for target_mode {target_mode!r} is not in scenario.zones"
        )
    return zone


def build_dispatch_queue_summary(
    *,
    scenario: dict[str, Any],
    scenario_sha256: str,
    handoffs_doc: dict[str, Any],
    handoffs_sha256: str,
    rollup_doc: dict[str, Any],
    rollup_sha256: str,
    rollup_source: str = "vendored_examples_batch_rollup",
    as_of: int | None = None,
) -> dict[str, Any]:
    """Build a fail-closed settlement aerial-dispatch queue summary grouped by zone/domain."""
    validate_scenario(scenario)
    if not isinstance(scenario_sha256, str) or not _SHA256_RE.fullmatch(scenario_sha256):
        raise ValueError("scenario_sha256 must be a lowercase SHA-256 digest")
    if not isinstance(handoffs_sha256, str) or not _SHA256_RE.fullmatch(handoffs_sha256):
        raise ValueError("handoffs_sha256 must be a lowercase SHA-256 digest")
    if not isinstance(rollup_sha256, str) or not _SHA256_RE.fullmatch(rollup_sha256):
        raise ValueError("rollup_sha256 must be a lowercase SHA-256 digest")
    if rollup_source not in ("vendored_examples_batch_rollup", "supplied_rollup_file"):
        raise ValueError("rollup_source must be 'vendored_examples_batch_rollup' or 'supplied_rollup_file'")

    validate_rollup_document(rollup_doc)
    effective_as_of = compute_handoffs_horizon(handoffs_doc) if as_of is None else audit.minute(as_of, "as_of")
    audits = audit.audit_document(handoffs_doc, as_of=effective_as_of)

    declared_zones = {z["zone_id"] for z in scenario["zones"]}

    zone_buckets: dict[str, dict[str, Any]] = {}

    def _bucket(zone_id: str) -> dict[str, Any]:
        if zone_id not in zone_buckets:
            zone_buckets[zone_id] = {
                "target_zone": zone_id,
                "domains": set(),
                "handoff_scenarios": [],
                "rollup_by_mode": {},
                "scheduled_job_count": 0,
                "scheduled_window_minutes": 0,
                "dispatch_span_minutes": 0,
                "review_queue_count": 0,
                "unconfirmed_job_count": 0,
                "overdue_job_count": 0,
                "pending_job_count": 0,
                "rollup_receipt_count": 0,
                "flagged_rollup_receipt_count": 0,
                "rollup_duration_s": Decimal(0),
            }
        return zone_buckets[zone_id]

    for audited in audits:
        scenario_name = audited["scenario"]
        target_zone = _resolve_zone_for_scenario(scenario_name, declared_zones)
        bucket = _bucket(target_zone)
        bucket["domains"].add(scenario_name)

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

        jobs_by_id = {job["job_id"]: job for job in jobs}
        queued_entries = [
            {
                "job_id": jid,
                "status": jobs_by_id[jid]["status"],
                "due_minute": jobs_by_id[jid]["due_minute"],
                "completed_minute": jobs_by_id[jid]["completed_minute"],
                "evidence_recorded": jobs_by_id[jid]["evidence_recorded"],
            }
            for jid in audited["review_queue"]
        ]

        scenario_summary: dict[str, Any] = {
            "scenario": scenario_name,
            "domain": scenario_name,
            "job_count": audited["job_count"],
            "scheduled_window_minutes": window_minutes,
            "dispatch_span_minutes": span_minutes,
            "status_counts": dict(audited["summary"]),
            "review_queue": queued_entries,
        }
        if "dependency_issues" in audited:
            scenario_summary["dependency_issues"] = list(audited["dependency_issues"])

        bucket["handoff_scenarios"].append(scenario_summary)
        bucket["scheduled_job_count"] += audited["job_count"]
        bucket["scheduled_window_minutes"] += window_minutes
        bucket["dispatch_span_minutes"] += span_minutes
        bucket["review_queue_count"] += len(queued_entries)
        bucket["unconfirmed_job_count"] += audited["summary"]["unconfirmed"]
        bucket["overdue_job_count"] += audited["summary"]["overdue"]
        bucket["pending_job_count"] += audited["summary"]["pending"]

    for row in rollup_doc["receipts"]:
        mode = row["target_mode"]
        target_zone = _resolve_zone_for_rollup_mode(mode, declared_zones)
        bucket = _bucket(target_zone)
        bucket["domains"].add(mode)

        mode_group = bucket["rollup_by_mode"].setdefault(
            mode,
            {
                "target_mode": mode,
                "receipt_count": 0,
                "flagged_receipt_count": 0,
                "total_fixes": 0,
                "total_skipped": 0,
                "total_duration_s": Decimal(0),
                "receipts": [],
            },
        )
        mode_group["receipt_count"] += 1
        if row["has_skipped_points"]:
            mode_group["flagged_receipt_count"] += 1
        mode_group["total_fixes"] += row["fixes"]
        mode_group["total_skipped"] += row["skipped"]
        row_duration = Decimal(str(row["duration_s"]))
        mode_group["total_duration_s"] += row_duration
        mode_group["receipts"].append(
            {
                "fixture_id": row["fixture_id"],
                "receipt_sha256": row["receipt_sha256"],
                "has_skipped_points": row["has_skipped_points"],
                "has_unlocated_skips": row["has_unlocated_skips"],
                "skipped": row["skipped"],
                "fixes": row["fixes"],
                "duration_s": float(row["duration_s"]),
                "review_flags": list(row["review_flags"]),
                "coverage_attached": row["coverage_attached"],
            }
        )

        bucket["rollup_receipt_count"] += 1
        if row["has_skipped_points"]:
            bucket["flagged_rollup_receipt_count"] += 1
        bucket["rollup_duration_s"] += row_duration

    zones_output: list[dict[str, Any]] = []
    for zone_id in sorted(zone_buckets):
        bucket = zone_buckets[zone_id]
        rollup_domains: list[dict[str, Any]] = []
        for mode in sorted(bucket["rollup_by_mode"]):
            grp = bucket["rollup_by_mode"][mode]
            rollup_domains.append(
                {
                    "target_mode": grp["target_mode"],
                    "receipt_count": grp["receipt_count"],
                    "flagged_receipt_count": grp["flagged_receipt_count"],
                    "total_fixes": grp["total_fixes"],
                    "total_skipped": grp["total_skipped"],
                    "total_duration_s": _decimal_to_float(grp["total_duration_s"]),
                    "receipts": grp["receipts"],
                }
            )

        zone_gates: list[str] = []
        if zone_id == "fabrication-yard":
            zone_gates.append(
                "BG-001..015 remain UNRESOLVED (human authority required; "
                "constructionAuthorized=false, gateStatusChanged=false, resolvedGates=[])."
            )
        queued_labels = [
            f"{sc['scenario']}:{item['job_id']} ({item['status']})"
            for sc in bucket["handoff_scenarios"]
            for item in sc["review_queue"]
        ]
        if queued_labels:
            zone_gates.append(
                "Pending/unconfirmed aerial handoff review queue items require human follow-up: "
                + ", ".join(queued_labels)
                + "."
            )
        flagged_fixtures = [
            f"{r['fixture_id']} (skipped={r['skipped']})"
            for grp in rollup_domains
            for r in grp["receipts"]
            if r["has_skipped_points"]
        ]
        if flagged_fixtures:
            zone_gates.append(
                "Skipped-point survey receipts remain flagged and unconfirmed in batch rollup: "
                + ", ".join(flagged_fixtures)
                + "."
            )
        zone_gates.append(
            "Human review still required; no flight, robot, site, or construction authorization granted."
        )

        zones_output.append(
            {
                "target_zone": zone_id,
                "domains": sorted(bucket["domains"]),
                "handoff_scenarios": sorted(
                    bucket["handoff_scenarios"], key=lambda item: item["scenario"]
                ),
                "rollup_domains": rollup_domains,
                "scheduled_job_count": bucket["scheduled_job_count"],
                "scheduled_window_minutes": bucket["scheduled_window_minutes"],
                "dispatch_span_minutes": bucket["dispatch_span_minutes"],
                "review_queue_count": bucket["review_queue_count"],
                "unconfirmed_job_count": bucket["unconfirmed_job_count"],
                "overdue_job_count": bucket["overdue_job_count"],
                "pending_job_count": bucket["pending_job_count"],
                "rollup_receipt_count": bucket["rollup_receipt_count"],
                "flagged_rollup_receipt_count": bucket["flagged_rollup_receipt_count"],
                "rollup_duration_s": _decimal_to_float(bucket["rollup_duration_s"]),
                "pending_review_item_count": (
                    bucket["review_queue_count"] + bucket["flagged_rollup_receipt_count"]
                ),
                "pending_gates": zone_gates,
            }
        )

    total_jobs = sum(z["scheduled_job_count"] for z in zones_output)
    total_window_minutes = sum(z["scheduled_window_minutes"] for z in zones_output)
    total_dispatch_span_minutes = sum(z["dispatch_span_minutes"] for z in zones_output)
    total_review_queue = sum(z["review_queue_count"] for z in zones_output)
    total_unconfirmed = sum(z["unconfirmed_job_count"] for z in zones_output)
    total_overdue = sum(z["overdue_job_count"] for z in zones_output)
    total_pending = sum(z["pending_job_count"] for z in zones_output)
    total_rollup_receipts = sum(z["rollup_receipt_count"] for z in zones_output)
    total_flagged_rollup = sum(z["flagged_rollup_receipt_count"] for z in zones_output)
    total_rollup_duration_s = sum(
        Decimal(str(r["duration_s"])) for r in rollup_doc["receipts"]
    )
    crew_review_hours = _decimal_to_float(
        Decimal(total_dispatch_span_minutes) / Decimal(60)
    )

    pending_gates = [
        "Owner review and approval of synthetic settlement-001 aerial-dispatch queue pending (AI-assisted, agent-run).",
        "BG-001..015 remain UNRESOLVED (human authority required; gateStatusChanged=false, resolvedGates=[], constructionAuthorized=false).",
        "Sustainability remains not_assessed across all settlement-001 sites.",
        (
            f"Unconfirmed/overdue handoffs ({total_review_queue} queued at minute {effective_as_of}) "
            f"and skipped-point survey receipts ({total_flagged_rollup} flagged in batch rollup) "
            "require human review and are never auto-confirmed."
        ),
    ]

    return {
        "schema": DISPATCH_QUEUE_SCHEMA,
        "scenario_id": scenario["scenario_id"],
        "scenario_sha256": scenario_sha256,
        "repo": REPO_NAME,
        "zone_id": ZONE_ID,
        "site": scenario["default_site"],
        "as_of_minute": effective_as_of,
        "sources": {
            "handoffs_sha256": handoffs_sha256,
            "rollup_sha256": rollup_sha256,
            "rollup_source": rollup_source,
        },
        "zones": zones_output,
        "totals": {
            "zone_count": len(zones_output),
            "scheduled_job_count": total_jobs,
            "scheduled_window_minutes": total_window_minutes,
            "dispatch_span_minutes": total_dispatch_span_minutes,
            "crew_review_hours_per_day": crew_review_hours,
            "review_queue_count": total_review_queue,
            "unconfirmed_job_count": total_unconfirmed,
            "overdue_job_count": total_overdue,
            "pending_job_count": total_pending,
            "rollup_receipt_count": total_rollup_receipts,
            "flagged_rollup_receipt_count": total_flagged_rollup,
            "rollup_duration_s": _decimal_to_float(total_rollup_duration_s),
            "total_pending_review_items": total_review_queue + total_flagged_rollup,
        },
        "unresolved_bg_gates": list(UNRESOLVED_BG_GATES),
        "pending_gates": pending_gates,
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
        "notice": DISPATCH_NOTICE,
    }


def validate_contribution(
    obj: Any,
    scenario: dict[str, Any],
    expected_scenario_sha256: str,
) -> list[str]:
    """Validate a settlement-contribution/1 object against a loaded settlement-scenario/1."""
    errors: list[str] = []
    if not isinstance(obj, dict):
        return ["contribution root must be a JSON object"]

    keys = set(obj.keys())
    missing = sorted(REQUIRED_CONTRIBUTION_KEYS - keys)
    extra = sorted(keys - REQUIRED_CONTRIBUTION_KEYS)
    if missing:
        errors.append(f"missing required top-level keys: {', '.join(missing)}")
    if extra:
        errors.append(f"unexpected top-level keys: {', '.join(extra)}")

    if obj.get("schema") != CONTRIBUTION_SCHEMA:
        errors.append(f"schema must be {CONTRIBUTION_SCHEMA!r}")
    if obj.get("scenario_id") != scenario["scenario_id"]:
        errors.append(f"scenario_id must be {scenario['scenario_id']!r}")
    if obj.get("scenario_sha256") != expected_scenario_sha256:
        errors.append("scenario_sha256 does not match loaded scenario")
    if obj.get("synthetic") is not True:
        errors.append("synthetic must be boolean true")

    zone_map = {z["zone_id"]: set(z["repos"]) for z in scenario["zones"]}
    zone_id = obj.get("zone_id")
    repo = obj.get("repo")
    if zone_id not in zone_map:
        errors.append(f"zone_id {zone_id!r} is not declared in scenario.zones")
    elif repo not in zone_map[zone_id]:
        errors.append(f"repo {repo!r} is not listed under zone {zone_id!r}")

    if obj.get("site") not in scenario["sites"]:
        errors.append(f"site {obj.get('site')!r} is not in scenario.sites")
    if not _is_non_empty_str(obj.get("generated_by")):
        errors.append("generated_by must be a non-empty string")

    canonical_resources = list(scenario["resources"])
    canonical_resource_set = set(canonical_resources)
    resources = obj.get("resources")
    seen_resources: set[str] = set()
    seen_res_dir: set[tuple[str, str]] = set()
    if not isinstance(resources, list):
        errors.append("resources must be a list")
    else:
        for idx, entry in enumerate(resources):
            prefix = f"resources[{idx}]"
            if not isinstance(entry, dict):
                errors.append(f"{prefix} must be an object")
                continue
            if set(entry.keys()) != REQUIRED_RESOURCE_KEYS:
                errors.append(f"{prefix} must have exact keys {sorted(REQUIRED_RESOURCE_KEYS)}")
            res = entry.get("resource")
            if res not in canonical_resource_set:
                errors.append(f"{prefix}.resource {res!r} is not in scenario.resources")
            else:
                seen_resources.add(res)
            direction = entry.get("direction")
            if direction not in VALID_DIRECTIONS:
                errors.append(f"{prefix}.direction must be 'demand' or 'supply'")
            elif res in canonical_resource_set:
                pair = (res, direction)
                if pair in seen_res_dir:
                    errors.append(f"{prefix} duplicates resource+direction {pair}")
                seen_res_dir.add(pair)
            status = entry.get("status")
            value = entry.get("value")
            if status not in VALID_RESOURCE_STATUSES:
                errors.append(f"{prefix}.status is invalid")
            elif status == "not_assessed":
                if value is not None:
                    errors.append(f"{prefix}.value must be null when status is 'not_assessed'")
            else:
                if not _is_valid_number(value):
                    errors.append(f"{prefix}.value must be a finite non-negative number")
            if not _is_non_empty_str(entry.get("basis")):
                errors.append(f"{prefix}.basis must be non-empty")
            if not _is_non_empty_str(entry.get("source_ref")):
                errors.append(f"{prefix}.source_ref must be non-empty")
        missing_res = [r for r in canonical_resources if r not in seen_resources]
        if missing_res:
            errors.append(f"resources missing canonical entries: {', '.join(missing_res)}")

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
            if set(entry.keys()) != REQUIRED_SERVICE_KEYS:
                errors.append(f"{prefix} must have exact keys {sorted(REQUIRED_SERVICE_KEYS)}")
            sid = entry.get("service_id")
            if not isinstance(sid, str) or (
                sid not in canonical_service_ids and not _EXTENSION_SERVICE_RE.fullmatch(sid)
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
            if isinstance(sid, str) and isinstance(direction, str) and (czone is None or isinstance(czone, str)):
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
                errors.append(f"{prefix} must have exact keys {sorted(REQUIRED_DEPENDENCY_KEYS)}")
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


def build_settlement_contribution(
    *,
    scenario_path: Path = DEFAULT_SCENARIO_PATH,
    handoffs_path: Path = DEFAULT_HANDOFFS_PATH,
    rollup_path: Path | None = None,
    repo_root: Path = REPO_ROOT,
    as_of: int | None = None,
    expected_scenario_sha256: str | None = PINNED_SCENARIO_SHA256,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Derive aerial-workload-study's settlement-001 contribution and dispatch summary."""
    scenario, scenario_sha = load_scenario(
        scenario_path, expected_sha256=expected_scenario_sha256
    )
    handoffs_doc, handoffs_raw = read_json_file(
        handoffs_path, "aerial handoffs fixture", MAX_HANDOFFS_BYTES
    )
    handoffs_sha = sha256_bytes(handoffs_raw)

    if rollup_path is not None:
        rollup_doc, rollup_raw = read_json_file(
            rollup_path, "domain rollup", MAX_ROLLUP_BYTES
        )
        validate_rollup_document(rollup_doc)
        rollup_sha = sha256_bytes(rollup_raw)
        rollup_source = "supplied_rollup_file"
    else:
        rollup_doc, rollup_sha = build_default_domain_rollup(repo_root=repo_root)
        rollup_source = "vendored_examples_batch_rollup"

    dispatch_summary = build_dispatch_queue_summary(
        scenario=scenario,
        scenario_sha256=scenario_sha,
        handoffs_doc=handoffs_doc,
        handoffs_sha256=handoffs_sha,
        rollup_doc=rollup_doc,
        rollup_sha256=rollup_sha,
        rollup_source=rollup_source,
        as_of=as_of,
    )

    totals = dispatch_summary["totals"]
    drone_minutes = _decimal_to_float(Decimal(totals["scheduled_window_minutes"]))
    crew_hours = totals["crew_review_hours_per_day"]

    scenario_window_parts = [
        f"{sc['scenario']} ({sc['scheduled_window_minutes']} min across {sc['job_count']} jobs)"
        for z in dispatch_summary["zones"]
        for sc in z["handoff_scenarios"]
    ]
    scenario_span_parts = [
        f"{sc['scenario']} ({sc['dispatch_span_minutes']} min)"
        for z in dispatch_summary["zones"]
        for sc in z["handoff_scenarios"]
    ]

    resource_entries_by_name: dict[str, dict[str, Any]] = {
        "electricity_kwh_per_day": {
            "resource": "electricity_kwh_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                "aerial-workload-study models synthetic handoff scheduling and survey "
                "provenance bookkeeping only; dispatch workstation and drone battery "
                "charging electricity are not modeled and not imputed."
            ),
            "source_ref": "README.md",
        },
        "water_l_per_day": {
            "resource": "water_l_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                "aerial-workload-study does not model potable, process, or cooling "
                "water consumption; not imputed."
            ),
            "source_ref": "README.md",
        },
        "floor_area_m2": {
            "resource": "floor_area_m2",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                "aerial-workload-study does not model dispatch console, hangar, or "
                "staging floor area; not imputed."
            ),
            "source_ref": "README.md",
        },
        "crew_hours_per_day": {
            "resource": "crew_hours_per_day",
            "direction": "demand",
            "value": crew_hours,
            "status": "derived",
            "basis": (
                "Active synthetic dispatch and handoff-review oversight span across one "
                f"daily cycle of handoffs.json ({' + '.join(scenario_span_parts)} = "
                f"{totals['dispatch_span_minutes']} min / 60 = {crew_hours} crew-h/day, "
                f"covering {totals['scheduled_job_count']} jobs with "
                f"{totals['review_queue_count']} queued for review at minute "
                f"{dispatch_summary['as_of_minute']} and "
                f"{totals['flagged_rollup_receipt_count']} skipped-point survey receipts "
                "flagged in the offline batch_domain_rollup.py summary)."
            ),
            "source_ref": "handoffs.json",
        },
        "robot_hours_per_day": {
            "resource": "robot_hours_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                "aerial-workload-study attaches inert provenance receipts to "
                "humanoid-workspace and OCE humanoid work-package targets "
                "(controls_robot=false) without modeling robot operating hours; not imputed."
            ),
            "source_ref": "domain_survey_evidence.py",
        },
        "drone_flight_minutes_per_day": {
            "resource": "drone_flight_minutes_per_day",
            "direction": "demand",
            "value": drone_minutes,
            "status": "derived",
            "basis": (
                "Sum of scheduled aerial job windows (due_minute - ready_minute) across "
                f"one daily synthetic cycle of handoffs.json: "
                f"{' + '.join(scenario_window_parts)} = {drone_minutes} min/day across "
                f"{totals['scheduled_job_count']} jobs (separate "
                f"{totals['rollup_duration_s']} s total across {totals['rollup_receipt_count']} "
                "vendored GPX replay manifests in examples/ are provenance comparison "
                "fixtures tracked in the dispatch queue rollup and not added as flight time)."
            ),
            "source_ref": "handoffs.json",
        },
        "oxygen_kg_per_day": {
            "resource": "oxygen_kg_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                "aerial-workload-study does not model crew metabolic or cabin oxygen "
                "demand; not imputed."
            ),
            "source_ref": "README.md",
        },
        "consumables_kg_per_day": {
            "resource": "consumables_kg_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                "aerial-workload-study does not model drone airframe spares, batteries, "
                "or physical consumables mass; not imputed."
            ),
            "source_ref": "README.md",
        },
        "food_kcal_per_day": {
            "resource": "food_kcal_per_day",
            "direction": "demand",
            "value": None,
            "status": "not_assessed",
            "basis": (
                "aerial-workload-study does not model crew caloric food demand; not imputed."
            ),
            "source_ref": "README.md",
        },
    }

    resources = [resource_entries_by_name[name] for name in scenario["resources"]]

    contribution: dict[str, Any] = {
        "schema": CONTRIBUTION_SCHEMA,
        "scenario_id": scenario["scenario_id"],
        "scenario_sha256": scenario_sha,
        "repo": REPO_NAME,
        "zone_id": ZONE_ID,
        "site": scenario["default_site"],
        "synthetic": True,
        "resources": resources,
        "services": [
            {
                "service_id": "aerial_task_scheduling",
                "direction": "provides",
                "counterpart_zone": None,
                "status": "derived",
                "description": (
                    "Synthetic aerial handoff auditing (audit.py), multi-domain survey "
                    "provenance bookkeeping (domain_survey_evidence.py, "
                    "batch_domain_rollup.py), and settlement aerial-dispatch queue "
                    "summaries grouped by target zone/domain with fail-closed "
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
                    "(follow-me-synthetic-survey-evidence/1) and coverage summaries "
                    "(follow-me-synthetic-survey-coverage/1) from follow-me-drone-agent "
                    "to populate provenance and dispatch review queues."
                ),
            },
            {
                "service_id": "power_and_water_utilities",
                "direction": "needs",
                "counterpart_zone": "life-support",
                "status": "not_assessed",
                "description": (
                    "Requires settlement electrical bus and utility support for dispatch "
                    "workstations and drone-ops coordination; quantitative power and "
                    "water loads remain not_assessed in this repository."
                ),
            },
            {
                "service_id": "crew_training",
                "direction": "needs",
                "counterpart_zone": "training-center",
                "status": "planned",
                "description": (
                    "Requires operator training for aerial handoff snapshot audits, "
                    "delayed evidence review queues, skipped-point coverage triage, "
                    "and human-gate boundaries."
                ),
            },
        ],
        "dependencies": [
            {
                "on_repo": "follow-me-drone-agent",
                "reason": (
                    "Produces vendored follow-me-synthetic-survey-evidence/1 manifests "
                    "and follow-me-synthetic-survey-coverage/1 summaries audited in "
                    "examples/ and rolled up into the dispatch queue."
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
                    "Hosts the canonical settlement-001 scenario contract, contribution "
                    "validator, and vendored synthetic-habitat-resources/1 orbital fixture."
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
                    "Provides planned operator training simulations for aerial dispatch "
                    "and review-queue procedures."
                ),
            },
        ],
        "gates": [
            (
                "Owner review and approval of synthetic settlement-001 contribution "
                "and aerial-dispatch queue summary pending (AI-assisted, agent-run)."
            ),
            (
                "BG-001..015 remain UNRESOLVED (human authority required; "
                "gateStatusChanged=false, resolvedGates=[], constructionAuthorized=false)."
            ),
            (
                "Sustainability remains not_assessed across all settlement-001 sites "
                "and aerial workload fixtures."
            ),
            (
                "Fail-closed non-authorization boundaries remain active: "
                "controls_robot=false, physical_operation_authorized=false, "
                "site_approved=false, resolves_human_gate=false, "
                "human_review_still_required=true."
            ),
            (
                f"Unconfirmed and overdue handoff jobs in handoffs.json "
                f"({totals['review_queue_count']} queued at minute "
                f"{dispatch_summary['as_of_minute']}) and skipped-point survey receipts "
                f"in examples/ ({totals['flagged_rollup_receipt_count']} flagged in "
                "batch rollup) require human review and are never auto-confirmed."
            ),
        ],
        "generated_by": GENERATED_BY,
    }

    errors = validate_contribution(contribution, scenario, scenario_sha)
    if errors:
        raise ValueError("built contribution failed validation: " + "; ".join(errors))

    return contribution, dispatch_summary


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
        contribution, _ = build_settlement_contribution(
            scenario_path=Path(args.scenario),
            handoffs_path=Path(args.handoffs),
            rollup_path=Path(args.rollup) if args.rollup is not None else None,
            as_of=args.as_of,
            expected_scenario_sha256=(
                None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
            ),
        )
        if args.out is not None:
            out_path = Path(args.out)
            payload = write_canonical_json(
                out_path, contribution, label="settlement contribution"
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


def _cmd_dispatch_queue(args: argparse.Namespace) -> int:
    try:
        _, dispatch_summary = build_settlement_contribution(
            scenario_path=Path(args.scenario),
            handoffs_path=Path(args.handoffs),
            rollup_path=Path(args.rollup) if args.rollup is not None else None,
            as_of=args.as_of,
            expected_scenario_sha256=(
                None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
            ),
        )
        if args.out is not None:
            out_path = Path(args.out)
            payload = write_canonical_json(
                out_path, dispatch_summary, label="aerial dispatch queue summary"
            )
            print(
                f"Wrote {out_path} ({len(payload)} bytes, sha256={sha256_bytes(payload)})"
            )
        else:
            sys.stdout.write(canonical_json_bytes(dispatch_summary).decode("utf-8"))
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    try:
        scenario, scenario_sha = load_scenario(
            Path(args.scenario),
            expected_sha256=(
                None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
            ),
        )
        contrib, _ = read_json_file(
            Path(args.contribution), "settlement contribution", MAX_OUTPUT_BYTES
        )
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    errors = validate_contribution(contrib, scenario, scenario_sha)
    if errors:
        print(f"INVALID: {args.contribution}", file=sys.stderr)
        for err in errors:
            print(f"- {err}", file=sys.stderr)
        return 2
    print(
        f"OK: {args.contribution} "
        f"(repo={contrib['repo']}, zone={contrib['zone_id']}, site={contrib['site']})"
    )
    return 0


def _add_common_input_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-scenario/1 JSON (default: examples/settlement-001/scenario.json).",
    )
    parser.add_argument(
        "--handoffs",
        default=str(DEFAULT_HANDOFFS_PATH),
        help="Path to synthetic-aerial-handoffs/1 JSON (default: handoffs.json).",
    )
    parser.add_argument(
        "--rollup",
        default=None,
        help="Optional synthetic-aerial-domain-rollup/1 JSON from batch_domain_rollup.py.",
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
        help="Skip the pinned settlement-001 scenario SHA-256 check (for custom scenarios).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Emit settlement-001 contribution JSON and aerial-dispatch queue summaries "
            "for aerial-workload-study."
        )
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_emit = sub.add_parser(
        "emit", help="Emit settlement-contribution/1 JSON for aerial-workload-study."
    )
    _add_common_input_args(p_emit)
    p_emit.add_argument(
        "--out",
        default=None,
        help="Optional output path for canonical JSON (prints to stdout when omitted).",
    )
    p_emit.set_defaults(func=_cmd_emit)

    p_queue = sub.add_parser(
        "dispatch-queue",
        help="Emit synthetic-aerial-settlement-dispatch-queue/1 summary grouped by zone/domain.",
    )
    _add_common_input_args(p_queue)
    p_queue.add_argument(
        "--out",
        default=None,
        help="Optional output path for canonical JSON (prints to stdout when omitted).",
    )
    p_queue.set_defaults(func=_cmd_dispatch_queue)

    p_val = sub.add_parser(
        "validate", help="Validate a settlement-contribution/1 file against scenario.json."
    )
    p_val.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-scenario/1 JSON.",
    )
    p_val.add_argument(
        "--contribution",
        required=True,
        help="Path to settlement-contribution/1 JSON.",
    )
    p_val.add_argument(
        "--allow-unpinned-scenario",
        action="store_true",
        help="Skip the pinned settlement-001 scenario SHA-256 check.",
    )
    p_val.set_defaults(func=_cmd_validate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

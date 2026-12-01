"""Attach synthetic drone survey provenance to non-operational downstream targets.

This adapter reads caller-supplied JSON files only. It never resolves an OCE
quality gate, never controls a robot, never approves a site, and never claims
physical operation authorization, survey control, or flight evidence.
"""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat

from audit import MAX_MINUTE, SCHEMA_ID as HANDOFF_SCHEMA, validate_document
from oce_evidence import (
    MAX_JSON_BYTES as MAX_TARGET_BYTES,
    dependency_scope,
    read_json_file,
    read_schedule_comparison,
    validate_oce_result,
)
from survey_evidence import (
    MANIFEST_SCHEMA,
    MAX_MANIFEST_BYTES,
    validate_survey_manifest,
)


REPORT_SCHEMA = "synthetic-aerial-domain-provenance/1"
COVERAGE_SCHEMA = "follow-me-synthetic-survey-coverage/1"
HABITAT_RESOURCES_SCHEMA = "synthetic-habitat-resources/1"
MAX_COVERAGE_BYTES = 16_384
MAX_HANDOFF_QUEUE_BYTES = 16_384

TARGET_OCE_HUMANOID = "oce-humanoid-work-packages"
TARGET_AGRICULTURE_YARD = "agriculture-yard"
TARGET_HUMANOID_WORKSPACE = "humanoid-workspace"
TARGET_HABITAT_SITE = "habitat-site"
TARGET_MODES = (
    TARGET_OCE_HUMANOID,
    TARGET_AGRICULTURE_YARD,
    TARGET_HUMANOID_WORKSPACE,
    TARGET_HABITAT_SITE,
)

OCE_HUMANOID_PACKAGES = ("BW-015", "BW-019", "BW-020")

_SHA256 = re.compile(r"[0-9a-f]{64}")
_IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
_FIXTURE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")

_PROVENANCE_FIELDS = (
    "fixture_id",
    "receipt_sha256",
    "trace_sha256",
    "sample_count",
    "sample_interval_s",
    "fixes",
    "skipped",
    "duration_s",
    "path_m",
    "band_m",
    "seconds_in_mode",
    "degraded_s",
    "accuracy_from",
)

_SURVEY_STATEMENTS = {
    "not_survey_control": "Synthetic fixture provenance only; does not establish survey control.",
    "not_gate_acceptance": "Evidence presence does not resolve or accept any BG quality gate.",
    "not_flight_evidence": "Fixture replay is not flight evidence.",
}

_COVERAGE_LEGACY_REQUIRED = (
    "schema",
    "fixture_id",
    "receipt_sha256",
    "trace_sha256",
    "fixes",
    "skipped",
    "duration_s",
    "seconds_in_mode",
    "accuracy_from",
    "synthetic",
)
_COVERAGE_LEGACY_OPTIONAL = (
    "sample_count",
    "sample_interval_s",
    "path_m",
    "band_m",
    "degraded_s",
    "coverage_gaps_located",
    "controls_robot",
    "site_approved",
    "physical_operation_authorized",
    "boundaries",
    "notes",
    "notice",
)
_COVERAGE_PRODUCER_REQUIRED = (
    "schema",
    "fixture_id",
    "domain_target",
    "gpx_sha256",
    "evidence_sha256",
    "fixes",
    "skipped",
    "duration_s",
    "gap_threshold_s",
    "max_inter_fix_gap_s",
    "gap_count_over_threshold",
    "has_unlocated_skips",
    "aggregate_only_scope",
    "controls_robot_or_flight",
    "resolves_human_gate",
)
_COVERAGE_PRODUCER_OPTIONAL = (
    "coverage_gaps_located",
    "controls_robot",
    "site_approved",
    "physical_operation_authorized",
)

_FORBIDDEN_TRUE_FLAGS = {
    TARGET_AGRICULTURE_YARD: ("controls_robot", "site_approved", "coverage_gaps_located"),
    TARGET_HUMANOID_WORKSPACE: (
        "controls_robot",
        "physical_operation_authorized",
        "manufacturing_release",
    ),
    TARGET_HABITAT_SITE: (
        "controls_robot",
        "physical_operation_authorized",
        "resolves_human_gate",
        "site_approved",
    ),
}

_COVERAGE_FORBIDDEN_TRUE_FLAGS = (
    "coverage_gaps_located",
    "controls_robot",
    "controls_robot_or_flight",
    "resolves_human_gate",
    "site_approved",
    "physical_operation_authorized",
)


def _object(value, field, required=(), optional=(), *, strict=True):
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be an object")
    required = set(required)
    allowed = required | set(optional)
    if strict:
        unknown = sorted(str(key) for key in value.keys() - allowed)
        if unknown:
            raise ValueError(f"{field} has unknown fields: {', '.join(unknown)}")
    missing = sorted(required - value.keys())
    if missing:
        raise ValueError(f"{field} is missing required fields: {', '.join(missing)}")
    return value


def _digest(value, field):
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{field} must be a lowercase SHA-256 digest")
    return value


def _identifier(value, field):
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ValueError(f"{field} must be a short anonymous identifier")
    return value


def _minute(value, field):
    if type(value) is not int or not 0 <= value <= MAX_MINUTE:
        raise ValueError(f"{field} must be an integer minute from 0 to {MAX_MINUTE}")
    return value


def _integer(value, field, *, minimum=0, maximum=1_000_000):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{field} must be an integer from {minimum} to {maximum}")
    return value


def _number(value, field, *, minimum=0.0, maximum=1_000_000_000.0, positive=False):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be a finite number")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{field} must be a finite number")
    if positive:
        if result <= 0:
            raise ValueError(f"{field} must be greater than zero")
    elif result < minimum:
        raise ValueError(f"{field} must be at least {minimum}")
    if result > maximum:
        raise ValueError(f"{field} must be at most {maximum}")
    return result


def _text(value, field, *, maximum=256):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum:
        raise ValueError(f"{field} must be a nonempty string of at most {maximum} characters")
    return value


def _check_expected_digest(actual, expected, field):
    if expected is None:
        return
    expected_digest = _digest(expected, f"expected_{field}")
    if actual != expected_digest:
        raise ValueError(
            f"{field} SHA-256 mismatch: expected {expected_digest}, got {actual}"
        )


def _check_forbidden_true_flags(document, flags, field):
    for key in flags:
        if key in document and document[key] is not False:
            raise ValueError(f"{field}.{key} must be False when present")


def _validate_coverage_summary(coverage, survey, manifest_digest):
    """Validate optional follow-me-synthetic-survey-coverage/1 summary against survey manifest.

    Accepts both the live follow-me-drone-agent producer schema (bound by evidence_sha256,
    gpx_sha256, and inter-fix gap aggregates) and the legacy manifest-mirroring fixture shape.
    """
    if not isinstance(coverage, dict):
        raise ValueError("survey coverage summary must be an object")

    if "evidence_sha256" in coverage or "gpx_sha256" in coverage or "domain_target" in coverage:
        doc = _object(
            coverage,
            "survey coverage summary",
            _COVERAGE_PRODUCER_REQUIRED,
            _COVERAGE_PRODUCER_OPTIONAL,
            strict=True,
        )
        if doc["schema"] != COVERAGE_SCHEMA:
            raise ValueError(f"survey coverage summary schema must be {COVERAGE_SCHEMA}")
        if doc["aggregate_only_scope"] is not True:
            raise ValueError("survey coverage summary aggregate_only_scope must be true")
        _check_forbidden_true_flags(doc, _COVERAGE_FORBIDDEN_TRUE_FLAGS, "survey coverage summary")

        if not isinstance(doc["fixture_id"], str) or not _FIXTURE_ID.fullmatch(doc["fixture_id"]):
            raise ValueError("survey coverage summary fixture_id has an invalid format")
        _identifier(doc["domain_target"], "survey coverage summary domain_target")
        gpx_sha = _digest(doc["gpx_sha256"], "survey coverage summary gpx_sha256")
        evidence_sha = _digest(doc["evidence_sha256"], "survey coverage summary evidence_sha256")
        if evidence_sha != manifest_digest:
            raise ValueError("survey coverage summary evidence_sha256 disagrees with survey manifest")

        _integer(doc["fixes"], "survey coverage summary fixes")
        _integer(doc["skipped"], "survey coverage summary skipped")
        _number(doc["duration_s"], "survey coverage summary duration_s", maximum=1_000_000.0)
        gap_threshold = _number(
            doc["gap_threshold_s"], "survey coverage summary gap_threshold_s", positive=True, maximum=1_000_000.0
        )
        max_gap = _number(
            doc["max_inter_fix_gap_s"], "survey coverage summary max_inter_fix_gap_s", maximum=1_000_000.0
        )
        gap_count = _integer(doc["gap_count_over_threshold"], "survey coverage summary gap_count_over_threshold")
        has_unlocated_skips = doc["has_unlocated_skips"]
        if type(has_unlocated_skips) is not bool:
            raise ValueError("survey coverage summary has_unlocated_skips must be a boolean")

        for key in ("fixture_id", "fixes", "skipped"):
            if doc[key] != survey[key]:
                raise ValueError(f"survey coverage summary {key} disagrees with survey manifest")
        if float(doc["duration_s"]) != survey["duration_s"]:
            raise ValueError("survey coverage summary duration_s disagrees with survey manifest")
        if has_unlocated_skips != (survey["skipped"] > 0):
            raise ValueError("survey coverage summary has_unlocated_skips disagrees with survey manifest")

        return {
            "schema": COVERAGE_SCHEMA,
            "fixture_id": survey["fixture_id"],
            "domain_target": doc["domain_target"],
            "gpx_sha256": gpx_sha,
            "evidence_sha256": evidence_sha,
            "fixes": survey["fixes"],
            "skipped": survey["skipped"],
            "has_skipped_points": survey["skipped"] > 0,
            "has_unlocated_skips": has_unlocated_skips,
            "duration_s": survey["duration_s"],
            "gap_threshold_s": gap_threshold,
            "max_inter_fix_gap_s": max_gap,
            "gap_count_over_threshold": gap_count,
            "seconds_in_mode": dict(survey["seconds_in_mode"]),
            "accuracy_from": dict(survey["accuracy_from"]),
            "coverage_gaps_located": False,
            "controls_robot_or_flight": False,
            "resolves_human_gate": False,
            "synthetic": True,
        }

    doc = _object(
        coverage,
        "survey coverage summary",
        _COVERAGE_LEGACY_REQUIRED,
        _COVERAGE_LEGACY_OPTIONAL,
        strict=True,
    )
    if doc["schema"] != COVERAGE_SCHEMA:
        raise ValueError(f"survey coverage summary schema must be {COVERAGE_SCHEMA}")
    if doc["synthetic"] is not True:
        raise ValueError("survey coverage summary synthetic must be true")
    _check_forbidden_true_flags(doc, _COVERAGE_FORBIDDEN_TRUE_FLAGS, "survey coverage summary")

    if not isinstance(doc["fixture_id"], str) or not _FIXTURE_ID.fullmatch(doc["fixture_id"]):
        raise ValueError("survey coverage summary fixture_id has an invalid format")
    _digest(doc["receipt_sha256"], "survey coverage summary receipt_sha256")
    _digest(doc["trace_sha256"], "survey coverage summary trace_sha256")
    _integer(doc["fixes"], "survey coverage summary fixes")
    _integer(doc["skipped"], "survey coverage summary skipped")
    _number(doc["duration_s"], "survey coverage summary duration_s", maximum=1_000_000.0)

    for key in ("fixture_id", "receipt_sha256", "trace_sha256", "fixes", "skipped"):
        if doc[key] != survey[key]:
            raise ValueError(f"survey coverage summary {key} disagrees with survey manifest")
    if float(doc["duration_s"]) != survey["duration_s"]:
        raise ValueError("survey coverage summary duration_s disagrees with survey manifest")

    for mapping_key in ("seconds_in_mode", "accuracy_from"):
        mapping = doc[mapping_key]
        if not isinstance(mapping, dict) or set(mapping) != set(survey[mapping_key]):
            raise ValueError(
                f"survey coverage summary {mapping_key} disagrees with survey manifest"
            )
        mode_max = 1_000_000.0 if mapping_key == "seconds_in_mode" else 1_000_000_000.0
        for mode_name, mode_val in mapping.items():
            if _number(mode_val, f"survey coverage summary {mapping_key}.{mode_name}", maximum=mode_max) != survey[mapping_key][mode_name]:
                raise ValueError(
                    f"survey coverage summary {mapping_key}.{mode_name} disagrees with survey manifest"
                )

    if "sample_count" in doc and _integer(doc["sample_count"], "survey coverage summary sample_count", minimum=1) != survey["sample_count"]:
        raise ValueError("survey coverage summary sample_count disagrees with survey manifest")
    if "sample_interval_s" in doc and _number(doc["sample_interval_s"], "survey coverage summary sample_interval_s", positive=True, maximum=1_000_000.0) != survey["sample_interval_s"]:
        raise ValueError("survey coverage summary sample_interval_s disagrees with survey manifest")
    if "path_m" in doc and _number(doc["path_m"], "survey coverage summary path_m") != survey["path_m"]:
        raise ValueError("survey coverage summary path_m disagrees with survey manifest")
    if "degraded_s" in doc and _number(doc["degraded_s"], "survey coverage summary degraded_s", maximum=1_000_000.0) != survey["degraded_s"]:
        raise ValueError("survey coverage summary degraded_s disagrees with survey manifest")
    if "band_m" in doc:
        band = doc["band_m"]
        if (
            not isinstance(band, list)
            or len(band) != 2
            or [_number(band[0], "coverage band_m[0]"), _number(band[1], "coverage band_m[1]")] != survey["band_m"]
        ):
            raise ValueError("survey coverage summary band_m disagrees with survey manifest")
    if "boundaries" in doc:
        boundaries = _object(doc["boundaries"], "survey coverage summary boundaries", strict=False)
        for flag_name, flag_val in boundaries.items():
            if flag_name in _COVERAGE_FORBIDDEN_TRUE_FLAGS:
                if flag_val is not False:
                    raise ValueError(f"survey coverage summary boundaries.{flag_name} must be False when present")
            elif flag_val is not True:
                raise ValueError(f"survey coverage summary boundaries.{flag_name} must be true")
    if "notes" in doc:
        if not isinstance(doc["notes"], list) or len(doc["notes"]) > 32:
            raise ValueError("survey coverage summary notes must be an array of at most 32 strings")
        for idx, note in enumerate(doc["notes"]):
            _text(note, f"survey coverage summary notes[{idx}]", maximum=512)
    if "notice" in doc:
        _text(doc["notice"], "survey coverage summary notice", maximum=512)

    return {
        "schema": COVERAGE_SCHEMA,
        "fixture_id": survey["fixture_id"],
        "fixes": survey["fixes"],
        "skipped": survey["skipped"],
        "has_skipped_points": survey["skipped"] > 0,
        "duration_s": survey["duration_s"],
        "seconds_in_mode": dict(survey["seconds_in_mode"]),
        "accuracy_from": dict(survey["accuracy_from"]),
        "coverage_gaps_located": False,
        "synthetic": True,
    }


def _survey_attachment(survey):
    return {
        "evidence_kind": "SYNTHETIC_PROVENANCE",
        **{key: survey[key] for key in _PROVENANCE_FIELDS},
        "has_skipped_points": survey["skipped"] > 0,
        "synthetic": True,
        "boundaries": dict(survey["boundaries"]),
        "statements": dict(_SURVEY_STATEMENTS),
    }


def _validate_agriculture_target(target):
    doc = _object(target, "agriculture-yard target", strict=False)
    _check_forbidden_true_flags(
        doc, _FORBIDDEN_TRUE_FLAGS[TARGET_AGRICULTURE_YARD], "agriculture-yard target"
    )
    if "boundaries" in doc:
        boundaries = _object(doc["boundaries"], "agriculture-yard target.boundaries", strict=False)
        _check_forbidden_true_flags(
            boundaries,
            _FORBIDDEN_TRUE_FLAGS[TARGET_AGRICULTURE_YARD],
            "agriculture-yard target.boundaries",
        )
    metadata = {}
    if "schema" in doc:
        metadata["targetSchema"] = _text(doc["schema"], "agriculture-yard target.schema", maximum=128)
    if "task" in doc:
        metadata["targetTask"] = _text(doc["task"], "agriculture-yard target.task", maximum=256)
    if "scenario" in doc:
        if isinstance(doc["scenario"], dict):
            if "name" in doc["scenario"]:
                metadata["targetScenarioName"] = _text(
                    doc["scenario"]["name"], "agriculture-yard target.scenario.name", maximum=256
                )
        elif isinstance(doc["scenario"], str):
            metadata["targetScenarioName"] = _text(
                doc["scenario"], "agriculture-yard target.scenario", maximum=256
            )
        else:
            raise ValueError("agriculture-yard target.scenario must be an object or string")
    if "component" in doc:
        component = _object(doc["component"], "agriculture-yard target.component", strict=False)
        if "component_id" in component:
            metadata["componentId"] = _text(
                component["component_id"],
                "agriculture-yard target.component.component_id",
                maximum=64,
            )
    if "campus" in doc:
        campus = _object(doc["campus"], "agriculture-yard target.campus", strict=False)
        if "screenhouse_area_m2" in campus:
            metadata["screenhouseAreaM2"] = _number(
                campus["screenhouse_area_m2"],
                "agriculture-yard target.campus.screenhouse_area_m2",
                positive=True,
            )
    if "farm_report_sha256" in doc:
        metadata["farmReportSha256"] = _digest(
            doc["farm_report_sha256"], "agriculture-yard target.farm_report_sha256"
        )
    return metadata


def _validate_humanoid_workspace_target(target):
    doc = _object(target, "humanoid-workspace target", strict=False)
    _check_forbidden_true_flags(
        doc, _FORBIDDEN_TRUE_FLAGS[TARGET_HUMANOID_WORKSPACE], "humanoid-workspace target"
    )
    if "boundaries" in doc:
        boundaries = _object(doc["boundaries"], "humanoid-workspace target.boundaries", strict=False)
        _check_forbidden_true_flags(
            boundaries,
            _FORBIDDEN_TRUE_FLAGS[TARGET_HUMANOID_WORKSPACE],
            "humanoid-workspace target.boundaries",
        )
    if "scope" in doc and doc["scope"] != "simulation_only":
        raise ValueError("humanoid-workspace target.scope must be 'simulation_only' when present")
    if "object" in doc and isinstance(doc["object"], dict):
        if "inert" in doc["object"] and doc["object"]["inert"] is not True:
            raise ValueError("humanoid-workspace target.object.inert must be True when present")
    metadata = {}
    if "schema" in doc:
        metadata["targetSchema"] = _text(
            doc["schema"], "humanoid-workspace target.schema", maximum=128
        )
    if "task_id" in doc:
        metadata["taskId"] = _text(doc["task_id"], "humanoid-workspace target.task_id", maximum=128)
    if "robot_id" in doc:
        metadata["robotId"] = _text(doc["robot_id"], "humanoid-workspace target.robot_id", maximum=128)
    elif "robot" in doc and isinstance(doc["robot"], dict) and "id" in doc["robot"]:
        metadata["robotId"] = _text(doc["robot"]["id"], "humanoid-workspace target.robot.id", maximum=128)
    if "environment" in doc and isinstance(doc["environment"], dict):
        if "site" in doc["environment"]:
            metadata["site"] = _text(
                doc["environment"]["site"], "humanoid-workspace target.environment.site", maximum=128
            )
        if "zone" in doc["environment"]:
            metadata["zone"] = _text(
                doc["environment"]["zone"], "humanoid-workspace target.environment.zone", maximum=64
            )
    else:
        if "site" in doc:
            metadata["site"] = _text(doc["site"], "humanoid-workspace target.site", maximum=128)
        if "zone" in doc:
            metadata["zone"] = _text(doc["zone"], "humanoid-workspace target.zone", maximum=64)
    return metadata


def _validate_habitat_site_target(target):
    doc = _object(target, "habitat-site target", strict=False)
    if doc.get("schema") != HABITAT_RESOURCES_SCHEMA:
        raise ValueError(
            f"habitat-site target.schema must be {HABITAT_RESOURCES_SCHEMA}"
        )
    _check_forbidden_true_flags(
        doc, _FORBIDDEN_TRUE_FLAGS[TARGET_HABITAT_SITE], "habitat-site target"
    )
    if "boundaries" in doc:
        boundaries = _object(doc["boundaries"], "habitat-site target.boundaries", strict=False)
        _check_forbidden_true_flags(
            boundaries,
            _FORBIDDEN_TRUE_FLAGS[TARGET_HABITAT_SITE],
            "habitat-site target.boundaries",
        )
    scenarios = doc.get("scenarios")
    if not isinstance(scenarios, list) or not 1 <= len(scenarios) <= 32:
        raise ValueError("habitat-site target.scenarios must contain 1 to 32 scenarios")
    identifiers = []
    for index, scenario in enumerate(scenarios):
        field = f"habitat-site target.scenarios[{index}]"
        scenario = _object(
            scenario,
            field,
            (
                "id", "step_hours", "initial_energy_kwh", "energy_capacity_kwh",
                "initial_water_l", "water_capacity_l", "recovery_fraction", "steps",
            ),
            strict=False,
        )
        identifiers.append(_identifier(scenario["id"], f"{field}.id"))
        _number(
            scenario["step_hours"], f"{field}.step_hours", positive=True, maximum=24.0
        )
        energy_capacity = _number(
            scenario["energy_capacity_kwh"], f"{field}.energy_capacity_kwh"
        )
        if _number(scenario["initial_energy_kwh"], f"{field}.initial_energy_kwh") > energy_capacity:
            raise ValueError(f"{field}.initial_energy_kwh exceeds its energy capacity")
        water_capacity = _number(
            scenario["water_capacity_l"], f"{field}.water_capacity_l"
        )
        if _number(scenario["initial_water_l"], f"{field}.initial_water_l") > water_capacity:
            raise ValueError(f"{field}.initial_water_l exceeds its water capacity")
        _number(
            scenario["recovery_fraction"], f"{field}.recovery_fraction", maximum=1.0
        )
        steps = scenario["steps"]
        if not isinstance(steps, list) or not 1 <= len(steps) <= 1000:
            raise ValueError(f"{field}.steps must contain 1 to 1000 steps")
        for step_index, step in enumerate(steps):
            step_field = f"{field}.steps[{step_index}]"
            step = _object(
                step,
                step_field,
                (
                    "event", "supply_kw", "load_kw", "import_l_per_hour",
                    "demand_l_per_hour",
                ),
                ("local_water_l_per_hour",),
                strict=False,
            )
            _text(step["event"], f"{step_field}.event", maximum=96)
            for key in ("supply_kw", "load_kw", "import_l_per_hour", "demand_l_per_hour"):
                _number(step[key], f"{step_field}.{key}")
            if "local_water_l_per_hour" in step:
                _number(
                    step["local_water_l_per_hour"],
                    f"{step_field}.local_water_l_per_hour",
                )
    if len(set(identifiers)) != len(identifiers):
        raise ValueError("habitat-site target scenario IDs must be unique")
    return {
        "targetSchema": HABITAT_RESOURCES_SCHEMA,
        "scenarioCount": len(scenarios),
        "scenarioIds": identifiers,
    }


def attach_domain_provenance(
    manifest,
    target,
    *,
    target_mode,
    manifest_sha256,
    target_sha256,
    expected_manifest_sha256=None,
    expected_target_sha256=None,
    coverage=None,
    coverage_sha256=None,
    expected_coverage_sha256=None,
    comparison=None,
    comparison_sha256=None,
):
    """Attach a validated survey manifest to a declared non-operational downstream target."""
    if target_mode not in TARGET_MODES:
        raise ValueError(
            f"target_mode must be one of: {', '.join(TARGET_MODES)}"
        )
    manifest_digest = _digest(manifest_sha256, "manifest_sha256")
    target_digest = _digest(target_sha256, "target_sha256")
    _check_expected_digest(manifest_digest, expected_manifest_sha256, "manifest_sha256")
    _check_expected_digest(target_digest, expected_target_sha256, "target_sha256")

    survey = validate_survey_manifest(manifest)
    attachment = _survey_attachment(survey)

    coverage_section = None
    if coverage is not None:
        if coverage_sha256 is None:
            raise ValueError("coverage_sha256 is required when coverage is supplied")
        coverage_digest = _digest(coverage_sha256, "coverage_sha256")
        _check_expected_digest(coverage_digest, expected_coverage_sha256, "coverage_sha256")
        coverage_section = _validate_coverage_summary(coverage, survey, manifest_digest)
    elif expected_coverage_sha256 is not None:
        raise ValueError("expected_coverage_sha256 requires a coverage summary")

    if comparison is not None and target_mode != TARGET_OCE_HUMANOID:
        raise ValueError("schedule comparison is only supported for oce-humanoid-work-packages")

    source = {
        "manifestSha256": manifest_digest,
        "manifestSchema": MANIFEST_SCHEMA,
        "targetSha256": target_digest,
        "targetMode": target_mode,
    }
    if coverage_section is not None:
        source["coverageSha256"] = coverage_digest
        source["coverageSchema"] = COVERAGE_SCHEMA

    report = {
        "schema": REPORT_SCHEMA,
        "target_mode": target_mode,
        "source": source,
        "survey": attachment,
        "has_skipped_points": survey["skipped"] > 0,
        "review_flags": ["skipped_points_present"] if survey["skipped"] > 0 else [],
        "synthetic": True,
        "controls_robot": False,
    }
    if coverage_section is not None:
        report["coverage"] = coverage_section

    if target_mode == TARGET_OCE_HUMANOID:
        packages, gates, oce_metadata = validate_oce_result(target)
        missing = [pkg for pkg in OCE_HUMANOID_PACKAGES if pkg not in packages]
        if missing:
            raise ValueError(
                f"OCE result is missing required humanoid work packages: {', '.join(missing)}"
            )
        evidence = []
        for package_id in OCE_HUMANOID_PACKAGES:
            required_gates = []
            for gate_id in packages[package_id]["requiredGateIds"]:
                if gates[gate_id] != "UNRESOLVED":
                    raise ValueError(f"{gate_id} must remain UNRESOLVED")
                required_gates.append({
                    "gate_id": gate_id,
                    "status": "UNRESOLVED",
                    "acceptance_performed": False,
                })
            evidence.append({
                "package_id": package_id,
                "oce_evidence_status": packages[package_id]["evidenceStatus"],
                **attachment,
                "required_gates": required_gates,
                "gate_status_changed": False,
            })
        source["oceResultSha256"] = target_digest
        source.update(oce_metadata)
        if comparison is not None:
            if comparison_sha256 is None:
                raise ValueError("comparison_sha256 is required when comparison is supplied")
            source["scheduleComparisonSha256"] = _digest(comparison_sha256, "comparison_sha256")
        report.update({
            "dependency_scope": dependency_scope(packages, comparison),
            "evidence": evidence,
            "unresolved_gates": [
                {"gate_id": gate_id, "status": "UNRESOLVED"} for gate_id in sorted(gates)
            ],
            "constructionAuthorized": False,
            "physicalValidationPerformed": False,
            "humanAcceptancePerformed": False,
            "surveyAcceptancePerformed": False,
            "constructionAcceptancePerformed": False,
            "specialistAcceptancePerformed": False,
            "physical_operation_authorized": False,
            "gateStatusChanged": False,
            "resolvedGates": [],
            "notice": (
                "Synthetic survey-fixture provenance attached to OCE humanoid work packages "
                "BW-015, BW-019, and BW-020 only. Attaching it never resolves any BG quality gate, "
                "never controls a robot, and does not assert survey control, gate acceptance, "
                "physical validation, or flight evidence."
            ),
        })
        return report

    if target_mode == TARGET_AGRICULTURE_YARD:
        target_metadata = _validate_agriculture_target(target)
        source.update(target_metadata)
        report.update({
            "target": {
                "domain": "agriculture-yard",
                "artifact_sha256": target_digest,
                **target_metadata,
            },
            "site_approved": False,
            "coverage_gaps_located": False,
            "physical_operation_authorized": False,
            "humanAcceptancePerformed": False,
            "surveyAcceptancePerformed": False,
            "notice": (
                "Synthetic survey-fixture provenance attached to an agriculture dry-yard / "
                "screenhouse artifact only. It never controls a robot, never approves a site, "
                "never locates coverage gaps, and is not survey control or flight evidence."
            ),
        })
        return report

    if target_mode == TARGET_HUMANOID_WORKSPACE:
        target_metadata = _validate_humanoid_workspace_target(target)
        source.update(target_metadata)
        report.update({
            "target": {
                "domain": "humanoid-workspace",
                "artifact_sha256": target_digest,
                **target_metadata,
            },
            "physical_operation_authorized": False,
            "manufacturing_release": False,
            "humanAcceptancePerformed": False,
            "surveyAcceptancePerformed": False,
            "notice": (
                "Synthetic survey-fixture provenance attached to a humanoid-robotics rehearsal "
                "context artifact only. It never controls a robot, never authorizes physical "
                "operation or manufacturing release, and is not survey control or flight evidence."
            ),
        })
        return report

    # TARGET_HABITAT_SITE
    target_metadata = _validate_habitat_site_target(target)
    source.update(target_metadata)
    report.update({
        "target": {
            "domain": "habitat-site",
            "artifact_sha256": target_digest,
            **target_metadata,
        },
        "site_approved": False,
        "physical_operation_authorized": False,
        "resolves_human_gate": False,
        "human_review_still_required": True,
        "humanAcceptancePerformed": False,
        "surveyAcceptancePerformed": False,
        "notice": (
            "Synthetic survey-fixture provenance attached to a synthetic habitat-site "
            "resource-exploration artifact only. It never controls a robot, never approves a "
            "site, never authorizes physical operation, never resolves a human gate, and is "
            "not survey control or flight evidence. Human review remains required."
        ),
    })
    return report


def build_handoff_queue_document(
    provenance_report,
    *,
    job_id,
    due_minute,
    evidence_minute=None,
    scenario_id=None,
    ready_minute=0,
    completed_minute=None,
):
    """Convert a validated domain-provenance report into a synthetic-aerial-handoffs/1 queue document.

    When the survey has skipped points (has_skipped_points is True / skipped > 0), the handoff
    is intentionally emitted with evidence_recorded=False (and without evidence_minute) so the
    audit.py review queue keeps the job flagged as unconfirmed for human review.
    """
    report = _object(
        provenance_report,
        "domain provenance report",
        ("schema", "target_mode", "survey", "has_skipped_points"),
        strict=False,
    )
    if report["schema"] != REPORT_SCHEMA:
        raise ValueError(f"expected {REPORT_SCHEMA}")
    target_mode = report["target_mode"]
    if target_mode not in TARGET_MODES:
        raise ValueError(f"unsupported target_mode: {target_mode}")
    survey = _object(report["survey"], "domain provenance report survey", ("duration_s", "skipped"), strict=False)
    skipped = _integer(survey["skipped"], "survey.skipped")
    has_skipped = report["has_skipped_points"]
    if type(has_skipped) is not bool or has_skipped != (skipped > 0):
        raise ValueError("has_skipped_points must equal skipped > 0")
    duration_s = _number(survey["duration_s"], "survey.duration_s", maximum=1_000_000.0)

    clean_job_id = _identifier(job_id, "job_id")
    default_scenario = f"survey-{target_mode}"
    clean_scenario_id = _identifier(
        default_scenario if scenario_id is None else scenario_id,
        "scenario_id",
    )
    ready = _minute(ready_minute, "ready_minute")
    due = _minute(due_minute, "due_minute")
    if ready > due:
        raise ValueError("ready_minute cannot exceed due_minute")

    if completed_minute is None:
        inferred_duration_min = math.ceil(duration_s / 60.0)
        completed = ready + inferred_duration_min
        if completed > MAX_MINUTE:
            raise ValueError("derived completed_minute exceeds the maximum minute limit")
    else:
        completed = _minute(completed_minute, "completed_minute")
        if completed < ready:
            raise ValueError("completed_minute cannot precede ready_minute")

    if evidence_minute is not None:
        receipt = _minute(evidence_minute, "evidence_minute")
        if receipt < completed:
            raise ValueError("evidence_minute cannot precede completed_minute")
    else:
        receipt = None

    handoff = {
        "job_id": clean_job_id,
        "completed_minute": completed,
        "evidence_recorded": False if has_skipped else True,
    }
    if not has_skipped and receipt is not None:
        handoff["evidence_minute"] = receipt

    document = {
        "schema": HANDOFF_SCHEMA,
        "scenarios": [
            {
                "id": clean_scenario_id,
                "jobs": [
                    {
                        "id": clean_job_id,
                        "ready_minute": ready,
                        "due_minute": due,
                    }
                ],
                "handoffs": [handoff],
            }
        ],
    }
    validate_document(document)
    return document


def _write_new_json_file(path, payload_obj, *, label="output file", maximum=MAX_HANDOFF_QUEUE_BYTES):
    """Write deterministic JSON to a regular non-symlink path without following symlinks."""
    encoded = (
        json.dumps(payload_obj, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    if len(encoded) > maximum:
        raise ValueError(f"{label} exceeds the {maximum}-byte output limit")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise ValueError(f"{label} path is not accessible") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular non-symlink file")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(path, flags, 0o644)
    except OSError as exc:
        raise ValueError(f"{label} could not be opened safely for writing") from exc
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


def validate_files(
    manifest_path,
    target_path,
    *,
    target_mode,
    expected_manifest_sha256=None,
    expected_target_sha256=None,
    coverage_path=None,
    expected_coverage_sha256=None,
    comparison_path=None,
):
    """Validate explicit offline paths and attach synthetic survey provenance."""
    manifest, manifest_bytes = read_json_file(
        manifest_path, "survey evidence manifest", MAX_MANIFEST_BYTES
    )
    target, target_bytes = read_json_file(
        target_path, f"{target_mode} target", MAX_TARGET_BYTES
    )
    coverage = None
    coverage_sha256 = None
    if coverage_path is not None:
        coverage, coverage_bytes = read_json_file(
            coverage_path, "survey coverage summary", MAX_COVERAGE_BYTES
        )
        coverage_sha256 = hashlib.sha256(coverage_bytes).hexdigest()
    comparison, comparison_raw = read_schedule_comparison(comparison_path)
    comparison_sha256 = (
        hashlib.sha256(comparison_raw).hexdigest() if comparison is not None else None
    )
    return attach_domain_provenance(
        manifest,
        target,
        target_mode=target_mode,
        manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        target_sha256=hashlib.sha256(target_bytes).hexdigest(),
        expected_manifest_sha256=expected_manifest_sha256,
        expected_target_sha256=expected_target_sha256,
        coverage=coverage,
        coverage_sha256=coverage_sha256,
        expected_coverage_sha256=expected_coverage_sha256,
        comparison=comparison,
        comparison_sha256=comparison_sha256,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest", type=Path, required=True,
        help="Synthetic survey-evidence manifest JSON (follow-me-synthetic-survey-evidence/1)",
    )
    parser.add_argument(
        "--target-mode", choices=TARGET_MODES, required=True,
        help="Declared non-operational downstream target mode",
    )
    parser.add_argument(
        "--target", type=Path, required=True,
        help="Downstream target JSON artifact",
    )
    parser.add_argument(
        "--expect-manifest-sha256",
        help="Optional expected lowercase SHA-256 of the survey manifest bytes",
    )
    parser.add_argument(
        "--expect-target-sha256",
        help="Optional expected lowercase SHA-256 of the target artifact bytes",
    )
    parser.add_argument(
        "--coverage", type=Path,
        help="Optional survey coverage summary JSON (follow-me-synthetic-survey-coverage/1)",
    )
    parser.add_argument(
        "--expect-coverage-sha256",
        help="Optional expected lowercase SHA-256 of the coverage summary bytes",
    )
    parser.add_argument(
        "--schedule-comparison", type=Path,
        help="Optional OCE compare-bunker-schedule JSON (oce-humanoid-work-packages only)",
    )
    parser.add_argument(
        "--handoff-queue-out", type=Path,
        help="Optional output path for a synthetic-aerial-handoffs/1 audit.py queue document",
    )
    parser.add_argument(
        "--job-id",
        help="Anonymous job ID for --handoff-queue-out (required with --handoff-queue-out)",
    )
    parser.add_argument(
        "--scenario-id",
        help="Optional anonymous scenario ID for --handoff-queue-out",
    )
    parser.add_argument(
        "--ready-minute", type=int,
        help="Optional relative ready minute for --handoff-queue-out (default: 0)",
    )
    parser.add_argument(
        "--due-minute", type=int,
        help="Relative due minute for --handoff-queue-out (required with --handoff-queue-out)",
    )
    parser.add_argument(
        "--completed-minute", type=int,
        help="Optional relative completion minute for --handoff-queue-out (defaults to ready_minute + ceil(duration_s / 60))",
    )
    parser.add_argument(
        "--evidence-minute", type=int,
        help="Optional relative evidence receipt minute for --handoff-queue-out",
    )
    args = parser.parse_args(argv)
    try:
        queue_flags_used = any(
            value is not None
            for value in (
                args.job_id,
                args.scenario_id,
                args.ready_minute,
                args.due_minute,
                args.completed_minute,
                args.evidence_minute,
            )
        )
        if args.handoff_queue_out is None and queue_flags_used:
            raise ValueError("queue options require --handoff-queue-out")
        if args.handoff_queue_out is not None:
            if args.job_id is None or args.due_minute is None:
                raise ValueError("--handoff-queue-out requires --job-id and --due-minute")
        report = validate_files(
            args.manifest,
            args.target,
            target_mode=args.target_mode,
            expected_manifest_sha256=args.expect_manifest_sha256,
            expected_target_sha256=args.expect_target_sha256,
            coverage_path=args.coverage,
            expected_coverage_sha256=args.expect_coverage_sha256,
            comparison_path=args.schedule_comparison,
        )
        if args.handoff_queue_out is not None:
            queue_doc = build_handoff_queue_document(
                report,
                job_id=args.job_id,
                due_minute=args.due_minute,
                evidence_minute=args.evidence_minute,
                scenario_id=args.scenario_id,
                ready_minute=0 if args.ready_minute is None else args.ready_minute,
                completed_minute=args.completed_minute,
            )
            _write_new_json_file(
                args.handoff_queue_out,
                queue_doc,
                label="handoff queue output",
                maximum=MAX_HANDOFF_QUEUE_BYTES,
            )
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

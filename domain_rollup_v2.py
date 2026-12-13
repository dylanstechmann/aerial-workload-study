"""Roll up synthetic domain-provenance receipts (all four target modes) into v2 output.

Additive version-2 rollup module (``synthetic-aerial-domain-rollup/2``) that keeps
``batch_domain_rollup.py`` untouched for pinned ``settlement-001`` artifacts while
supporting all four ``domain_survey_evidence.py`` target modes
(``oce-humanoid-work-packages``, ``agriculture-yard``, ``humanoid-workspace``, and
``habitat-site``), split required/optional target metadata, ``band_m`` / ``degraded_s``
consistency checks on both ``survey`` and OCE ``evidence`` rows, ``farmReportSha256``
digest validation, and strict ``target`` vs ``source`` metadata agreement.

This module reads caller-supplied JSON files only. It never resolves a human gate,
never authorizes physical operation, and never pools evidence into confirmations.
"""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat

from oce_evidence import EVIDENCE_STATUSES, read_json_file


ROLLUP_SCHEMA = "synthetic-aerial-domain-rollup/2"
RECEIPT_SCHEMA = "synthetic-aerial-domain-provenance/1"
MANIFEST_SCHEMA = "follow-me-synthetic-survey-evidence/1"
COVERAGE_SCHEMA = "follow-me-synthetic-survey-coverage/1"
HABITAT_RESOURCES_SCHEMA = "synthetic-habitat-resources/1"
MAX_RECEIPT_BYTES = 65_536
MAX_ROLLUP_BYTES = 16_384
MAX_RECEIPTS = 64
MAX_MODES = 8
MAX_SECONDS = 1_000_000.0
OCE_SCHEMA_VERSION = "1.0.0"
OCE_HUMANOID_PACKAGES = ("BW-015", "BW-019", "BW-020")
MAX_OCE_ITEMS = 512
MAX_OCE_DEPENDENCIES = 64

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

_SHA256 = re.compile(r"[0-9a-f]{64}")
_FIXTURE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
_MODE = re.compile(r"[a-z][a-z0-9_]{0,31}")
_PACKAGE_ID = re.compile(r"BW-\d{3}")
_GATE_ID = re.compile(r"BG-\d{3}")
_COMMIT = re.compile(r"[0-9a-f]{7,64}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")

_COMMON_REQUIRED = (
    "schema",
    "target_mode",
    "source",
    "survey",
    "has_skipped_points",
    "review_flags",
    "synthetic",
    "controls_robot",
)
_MODE_REQUIRED = {
    TARGET_OCE_HUMANOID: (
        "dependency_scope",
        "evidence",
        "unresolved_gates",
        "constructionAuthorized",
        "physicalValidationPerformed",
        "humanAcceptancePerformed",
        "surveyAcceptancePerformed",
        "constructionAcceptancePerformed",
        "specialistAcceptancePerformed",
        "physical_operation_authorized",
        "gateStatusChanged",
        "resolvedGates",
        "notice",
    ),
    TARGET_AGRICULTURE_YARD: (
        "target",
        "site_approved",
        "coverage_gaps_located",
        "physical_operation_authorized",
        "humanAcceptancePerformed",
        "surveyAcceptancePerformed",
        "notice",
    ),
    TARGET_HUMANOID_WORKSPACE: (
        "target",
        "physical_operation_authorized",
        "manufacturing_release",
        "humanAcceptancePerformed",
        "surveyAcceptancePerformed",
        "notice",
    ),
    TARGET_HABITAT_SITE: (
        "target",
        "site_approved",
        "physical_operation_authorized",
        "resolves_human_gate",
        "human_review_still_required",
        "humanAcceptancePerformed",
        "surveyAcceptancePerformed",
        "notice",
    ),
}
_FALSE_FLAGS = {
    TARGET_OCE_HUMANOID: (
        "constructionAuthorized",
        "physicalValidationPerformed",
        "humanAcceptancePerformed",
        "surveyAcceptancePerformed",
        "constructionAcceptancePerformed",
        "specialistAcceptancePerformed",
        "physical_operation_authorized",
        "gateStatusChanged",
    ),
    TARGET_AGRICULTURE_YARD: (
        "site_approved",
        "coverage_gaps_located",
        "physical_operation_authorized",
        "humanAcceptancePerformed",
        "surveyAcceptancePerformed",
    ),
    TARGET_HUMANOID_WORKSPACE: (
        "physical_operation_authorized",
        "manufacturing_release",
        "humanAcceptancePerformed",
        "surveyAcceptancePerformed",
    ),
    TARGET_HABITAT_SITE: (
        "site_approved",
        "physical_operation_authorized",
        "resolves_human_gate",
        "humanAcceptancePerformed",
        "surveyAcceptancePerformed",
    ),
}
_TRUE_FLAGS = {
    TARGET_OCE_HUMANOID: (),
    TARGET_AGRICULTURE_YARD: (),
    TARGET_HUMANOID_WORKSPACE: (),
    TARGET_HABITAT_SITE: ("human_review_still_required",),
}

_SOURCE_COMMON_REQUIRED = (
    "manifestSha256",
    "manifestSchema",
    "targetSha256",
    "targetMode",
)
_SOURCE_COMMON_OPTIONAL = (
    "coverageSha256",
    "coverageSchema",
)
_SOURCE_MODE_REQUIRED = {
    TARGET_OCE_HUMANOID: (
        "oceResultSha256",
        "resultSchemaVersion",
        "evidenceHandoffSchemaVersion",
    ),
    TARGET_AGRICULTURE_YARD: (),
    TARGET_HUMANOID_WORKSPACE: (),
    TARGET_HABITAT_SITE: (
        "targetSchema",
        "scenarioCount",
        "scenarioIds",
    ),
}
_SOURCE_MODE_OPTIONAL = {
    TARGET_OCE_HUMANOID: (
        "scheduleComparisonSha256",
        "sourceCommit",
        "sourceVersion",
    ),
    TARGET_AGRICULTURE_YARD: (
        "targetSchema",
        "targetTask",
        "targetScenarioName",
        "componentId",
        "screenhouseAreaM2",
        "farmReportSha256",
    ),
    TARGET_HUMANOID_WORKSPACE: (
        "targetSchema",
        "taskId",
        "robotId",
        "site",
        "zone",
    ),
    TARGET_HABITAT_SITE: (),
}
_SOURCE_DIGESTS = (
    "manifestSha256",
    "targetSha256",
    "coverageSha256",
    "oceResultSha256",
    "scheduleComparisonSha256",
    "farmReportSha256",
)

_SURVEY_REQUIRED = (
    "evidence_kind",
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
    "has_skipped_points",
    "synthetic",
    "boundaries",
    "statements",
)
_BOUNDARY_FIELDS = ("not_survey_control", "not_gate_acceptance", "not_flight_evidence")

_COVERAGE_REQUIRED = (
    "schema",
    "fixture_id",
    "fixes",
    "skipped",
    "duration_s",
    "seconds_in_mode",
    "accuracy_from",
    "coverage_gaps_located",
    "synthetic",
)
_COVERAGE_OPTIONAL = (
    "domain_target",
    "gpx_sha256",
    "evidence_sha256",
    "has_skipped_points",
    "has_unlocated_skips",
    "gap_threshold_s",
    "max_inter_fix_gap_s",
    "gap_count_over_threshold",
    "controls_robot_or_flight",
    "resolves_human_gate",
)
_COVERAGE_PRODUCER_ONLY = (
    "domain_target",
    "gpx_sha256",
    "evidence_sha256",
    "has_unlocated_skips",
    "gap_threshold_s",
    "max_inter_fix_gap_s",
    "gap_count_over_threshold",
    "controls_robot_or_flight",
    "resolves_human_gate",
)
_REGISTER_COMPARISON_REQUIRED = (
    "schemaVersion",
    "comparisonScope",
    "referenceGraphSha256",
    "suppliedGraphSha256",
    "referencePackageCount",
    "suppliedPackageCount",
    "missingPackageIds",
    "extraPackageIds",
    "sharedPackageDifferences",
    "graphMatches",
)

_EVIDENCE_ROW_REQUIRED = (
    "package_id",
    "oce_evidence_status",
    "evidence_kind",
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
    "has_skipped_points",
    "synthetic",
    "boundaries",
    "statements",
    "required_gates",
    "gate_status_changed",
)

_TARGET_REQUIRED = {
    TARGET_AGRICULTURE_YARD: ("domain", "artifact_sha256"),
    TARGET_HUMANOID_WORKSPACE: ("domain", "artifact_sha256"),
    TARGET_HABITAT_SITE: (
        "domain",
        "artifact_sha256",
        "targetSchema",
        "scenarioCount",
        "scenarioIds",
    ),
}
_TARGET_OPTIONAL = {
    TARGET_AGRICULTURE_YARD: (
        "targetSchema",
        "targetTask",
        "targetScenarioName",
        "componentId",
        "screenhouseAreaM2",
        "farmReportSha256",
    ),
    TARGET_HUMANOID_WORKSPACE: (
        "targetSchema",
        "taskId",
        "robotId",
        "site",
        "zone",
    ),
    TARGET_HABITAT_SITE: (),
}
_TARGET_DOMAINS = {
    TARGET_AGRICULTURE_YARD: "agriculture-yard",
    TARGET_HUMANOID_WORKSPACE: "humanoid-workspace",
    TARGET_HABITAT_SITE: "habitat-site",
}
_TARGET_METADATA_KEYS = {
    TARGET_AGRICULTURE_YARD: _TARGET_OPTIONAL[TARGET_AGRICULTURE_YARD],
    TARGET_HUMANOID_WORKSPACE: _TARGET_OPTIONAL[TARGET_HUMANOID_WORKSPACE],
    TARGET_HABITAT_SITE: ("targetSchema", "scenarioCount", "scenarioIds"),
}

_DEPENDENCY_SCOPES = ("supplied_result_only", "supplied_oce_register_comparison")
_SCHEDULE_COMPLETENESS = ("unverified", "complete", "partial", "different")

NOTICE = (
    "Synthetic aggregate v2 rollup of domain-provenance receipts only. It never "
    "resolves a human gate, never authorizes physical operation, and never pools "
    "evidence into confirmations; human review remains required."
)


def _object(value, field, required, optional=()):
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be an object")
    required = set(required)
    allowed = required | set(optional)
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


def _text(value, field, *, maximum=256, pattern=None):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum:
        raise ValueError(
            f"{field} must be a nonempty string of at most {maximum} characters"
        )
    if pattern is not None and not pattern.fullmatch(value):
        raise ValueError(f"{field} has an invalid format")
    return value


def _integer(value, field, *, minimum=0, maximum=1_000_000):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{field} must be an integer from {minimum} to {maximum}")
    return value


def _number(value, field, *, maximum=1_000_000_000.0, positive=False):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be a finite number")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{field} must be a finite number")
    if positive:
        if result <= 0:
            raise ValueError(f"{field} must be greater than zero")
    elif result < 0:
        raise ValueError(f"{field} must be at least 0")
    if result > maximum:
        raise ValueError(f"{field} must be at most {maximum}")
    return 0.0 if result == 0.0 else result


def _false(value, field):
    if value is not False:
        raise ValueError(f"{field} must be False")


def _true(value, field):
    if value is not True:
        raise ValueError(f"{field} must be true")


def _band(value, field):
    if not isinstance(value, list) or len(value) != 2:
        raise ValueError(f"{field} must contain exactly two finite numbers")
    low = _number(value[0], f"{field}[0]")
    high = _number(value[1], f"{field}[1]")
    if low > high:
        raise ValueError(f"{field} lower bound exceeds the upper bound")
    return [low, high]


def _modes(value, field, *, require_degraded=False, maximum=1_000_000_000.0):
    if not isinstance(value, dict) or not 1 <= len(value) <= MAX_MODES:
        raise ValueError(f"{field} must be an object with 1 to {MAX_MODES} modes")
    normalized = {}
    for mode_name, amount in value.items():
        if not isinstance(mode_name, str) or not _MODE.fullmatch(mode_name):
            raise ValueError(f"{field} has an invalid mode name")
        normalized[mode_name] = _number(
            amount, f"{field}.{mode_name}", maximum=maximum
        )
    if require_degraded and "degraded" not in normalized:
        raise ValueError(f"{field} must include degraded seconds")
    return normalized


def _statements(value, field):
    doc = _object(value, field, _BOUNDARY_FIELDS)
    for key in _BOUNDARY_FIELDS:
        _text(doc[key], f"{field}.{key}", maximum=512)
    return doc


def _validate_survey(survey):
    doc = _object(survey, "domain provenance receipt survey", _SURVEY_REQUIRED)
    if doc["evidence_kind"] != "SYNTHETIC_PROVENANCE":
        raise ValueError("survey.evidence_kind must be SYNTHETIC_PROVENANCE")
    if not isinstance(doc["fixture_id"], str) or not _FIXTURE_ID.fullmatch(doc["fixture_id"]):
        raise ValueError("survey.fixture_id has an invalid format")
    _digest(doc["receipt_sha256"], "survey.receipt_sha256")
    _digest(doc["trace_sha256"], "survey.trace_sha256")
    _integer(doc["sample_count"], "survey.sample_count", minimum=1)
    sample_interval_s = _number(
        doc["sample_interval_s"],
        "survey.sample_interval_s",
        maximum=MAX_SECONDS,
        positive=True,
    )
    _integer(doc["fixes"], "survey.fixes")
    skipped = _integer(doc["skipped"], "survey.skipped")
    duration_s = _number(doc["duration_s"], "survey.duration_s", maximum=MAX_SECONDS)
    path_m = _number(doc["path_m"], "survey.path_m")
    band_m = _band(doc["band_m"], "survey.band_m")
    seconds_in_mode = _modes(
        doc["seconds_in_mode"],
        "survey.seconds_in_mode",
        require_degraded=True,
        maximum=MAX_SECONDS,
    )
    degraded_s = _number(doc["degraded_s"], "survey.degraded_s", maximum=MAX_SECONDS)
    if degraded_s != seconds_in_mode["degraded"]:
        raise ValueError("survey.degraded_s must equal survey.seconds_in_mode.degraded")
    accuracy_from = _modes(doc["accuracy_from"], "survey.accuracy_from")
    has_skipped = doc["has_skipped_points"]
    if type(has_skipped) is not bool or has_skipped != (skipped > 0):
        raise ValueError("survey.has_skipped_points must equal skipped > 0")
    _true(doc["synthetic"], "survey.synthetic")
    boundaries = _object(doc["boundaries"], "survey.boundaries", _BOUNDARY_FIELDS)
    for key in _BOUNDARY_FIELDS:
        _true(boundaries[key], f"survey.boundaries.{key}")
    _statements(doc["statements"], "survey.statements")
    return {
        **doc,
        "sample_interval_s": sample_interval_s,
        "duration_s": duration_s,
        "path_m": path_m,
        "band_m": band_m,
        "seconds_in_mode": seconds_in_mode,
        "degraded_s": degraded_s,
        "accuracy_from": accuracy_from,
    }


def _validate_coverage(coverage, survey, manifest_sha256):
    doc = _object(
        coverage,
        "domain provenance receipt coverage",
        _COVERAGE_REQUIRED,
        _COVERAGE_OPTIONAL,
    )
    if doc["schema"] != COVERAGE_SCHEMA:
        raise ValueError(f"coverage.schema must be {COVERAGE_SCHEMA}")
    _true(doc["synthetic"], "coverage.synthetic")
    _false(doc["coverage_gaps_located"], "coverage.coverage_gaps_located")
    for flag in ("controls_robot_or_flight", "resolves_human_gate"):
        if flag in doc:
            _false(doc[flag], f"coverage.{flag}")
    if doc["fixture_id"] != survey["fixture_id"]:
        raise ValueError("coverage.fixture_id disagrees with the survey")
    for key in ("fixes", "skipped"):
        if type(doc[key]) is not int or doc[key] != survey[key]:
            raise ValueError(f"coverage.{key} disagrees with the survey")
    if _number(doc["duration_s"], "coverage.duration_s", maximum=MAX_SECONDS) != survey["duration_s"]:
        raise ValueError("coverage.duration_s disagrees with the survey")
    cov_modes = _modes(
        doc["seconds_in_mode"],
        "coverage.seconds_in_mode",
        require_degraded=True,
        maximum=MAX_SECONDS,
    )
    if cov_modes != survey["seconds_in_mode"]:
        raise ValueError("coverage.seconds_in_mode disagrees with the survey")
    cov_acc = _modes(doc["accuracy_from"], "coverage.accuracy_from")
    if cov_acc != survey["accuracy_from"]:
        raise ValueError("coverage.accuracy_from disagrees with the survey")
    if "has_skipped_points" in doc:
        if type(doc["has_skipped_points"]) is not bool or doc["has_skipped_points"] != (survey["skipped"] > 0):
            raise ValueError("coverage.has_skipped_points disagrees with the survey")
    producer_keys = [key for key in _COVERAGE_PRODUCER_ONLY if key in doc]
    if producer_keys and len(producer_keys) != len(_COVERAGE_PRODUCER_ONLY):
        missing = sorted(set(_COVERAGE_PRODUCER_ONLY) - set(producer_keys))
        raise ValueError(
            f"coverage mixes producer and legacy fields; missing producer fields: {', '.join(missing)}"
        )
    if producer_keys:
        _text(doc["domain_target"], "coverage.domain_target", maximum=64, pattern=_IDENTIFIER)
        _digest(doc["gpx_sha256"], "coverage.gpx_sha256")
        if _digest(doc["evidence_sha256"], "coverage.evidence_sha256") != manifest_sha256:
            raise ValueError("coverage.evidence_sha256 disagrees with the survey manifest")
        if type(doc["has_unlocated_skips"]) is not bool or doc["has_unlocated_skips"] != (survey["skipped"] > 0):
            raise ValueError("coverage.has_unlocated_skips disagrees with the survey")
        gap_threshold = _number(
            doc["gap_threshold_s"], "coverage.gap_threshold_s", positive=True, maximum=MAX_SECONDS
        )
        max_gap = _number(
            doc["max_inter_fix_gap_s"], "coverage.max_inter_fix_gap_s", maximum=MAX_SECONDS
        )
        gap_count = _integer(doc["gap_count_over_threshold"], "coverage.gap_count_over_threshold")
        max_intervals = max(0, survey["fixes"] - 1)
        if gap_count > max_intervals:
            raise ValueError(
                "coverage.gap_count_over_threshold exceeds the number of inter-fix intervals"
            )
        if survey["fixes"] < 2 and max_gap != 0.0:
            raise ValueError("coverage.max_inter_fix_gap_s must be 0 when fixes < 2")
        if (max_gap > gap_threshold) != (gap_count > 0):
            raise ValueError(
                "coverage.gap_count_over_threshold contradicts coverage.max_inter_fix_gap_s and gap_threshold_s"
            )
    return doc


def _validate_evidence_rows(rows, survey, included_packages, unresolved_gates):
    if not isinstance(rows, list) or not rows:
        raise ValueError("evidence must be a nonempty array")
    seen_packages = set()
    for index, row in enumerate(rows):
        doc = _object(row, f"evidence at index {index}", _EVIDENCE_ROW_REQUIRED)
        if not isinstance(doc["package_id"], str) or not _PACKAGE_ID.fullmatch(doc["package_id"]):
            raise ValueError(f"evidence at index {index} has an invalid package_id")
        if doc["package_id"] in seen_packages:
            raise ValueError(f"duplicate evidence package: {doc['package_id']}")
        if doc["package_id"] not in included_packages:
            raise ValueError(
                f"evidence at index {index} package {doc['package_id']} is not in dependency_scope.included_package_ids"
            )
        seen_packages.add(doc["package_id"])
        if doc["oce_evidence_status"] not in EVIDENCE_STATUSES:
            raise ValueError(
                f"evidence at index {index} has an unsupported oce_evidence_status"
            )
        if doc["evidence_kind"] != "SYNTHETIC_PROVENANCE":
            raise ValueError(
                f"evidence at index {index} evidence_kind must be SYNTHETIC_PROVENANCE"
            )
        for key in (
            "fixture_id",
            "receipt_sha256",
            "trace_sha256",
            "skipped",
            "has_skipped_points",
        ):
            if doc[key] != survey[key] or type(doc[key]) is not type(survey[key]):
                raise ValueError(f"evidence at index {index} {key} disagrees with the survey")
        if _integer(doc["sample_count"], f"evidence[{index}].sample_count", minimum=1) != survey["sample_count"]:
            raise ValueError(f"evidence at index {index} sample_count disagrees with the survey")
        if _integer(doc["fixes"], f"evidence[{index}].fixes") != survey["fixes"]:
            raise ValueError(f"evidence at index {index} fixes disagrees with the survey")
        if _number(doc["sample_interval_s"], f"evidence[{index}].sample_interval_s", maximum=MAX_SECONDS, positive=True) != float(survey["sample_interval_s"]):
            raise ValueError(f"evidence at index {index} sample_interval_s disagrees with the survey")
        if _number(doc["duration_s"], f"evidence[{index}].duration_s", maximum=MAX_SECONDS) != survey["duration_s"]:
            raise ValueError(f"evidence at index {index} duration_s disagrees with the survey")
        if _number(doc["path_m"], f"evidence[{index}].path_m") != float(survey["path_m"]):
            raise ValueError(f"evidence at index {index} path_m disagrees with the survey")
        row_band = _band(doc["band_m"], f"evidence at index {index} band_m")
        if row_band != survey["band_m"]:
            raise ValueError(f"evidence at index {index} band_m disagrees with the survey")
        row_modes = _modes(
            doc["seconds_in_mode"],
            f"evidence at index {index} seconds_in_mode",
            require_degraded=True,
            maximum=MAX_SECONDS,
        )
        if row_modes != survey["seconds_in_mode"]:
            raise ValueError(
                f"evidence at index {index} seconds_in_mode disagrees with the survey"
            )
        row_degraded = _number(
            doc["degraded_s"],
            f"evidence at index {index} degraded_s",
            maximum=MAX_SECONDS,
        )
        if row_degraded != row_modes["degraded"]:
            raise ValueError(
                f"evidence at index {index} degraded_s must equal seconds_in_mode.degraded"
            )
        if row_degraded != survey["degraded_s"]:
            raise ValueError(
                f"evidence at index {index} degraded_s disagrees with the survey"
            )
        row_acc = _modes(doc["accuracy_from"], f"evidence at index {index} accuracy_from")
        if row_acc != survey["accuracy_from"]:
            raise ValueError(
                f"evidence at index {index} accuracy_from disagrees with the survey"
            )
        _true(doc["synthetic"], f"evidence at index {index} synthetic")
        boundaries = _object(
            doc["boundaries"], f"evidence at index {index} boundaries", _BOUNDARY_FIELDS
        )
        for key in _BOUNDARY_FIELDS:
            _true(boundaries[key], f"evidence at index {index} boundaries.{key}")
        _statements(doc["statements"], f"evidence at index {index} statements")
        if doc["statements"] != survey["statements"]:
            raise ValueError(
                f"evidence at index {index} statements disagree with the survey"
            )
        _false(doc["gate_status_changed"], f"evidence at index {index} gate_status_changed")
        gates = doc["required_gates"]
        if not isinstance(gates, list) or not gates:
            raise ValueError(
                f"evidence at index {index} required_gates must be a nonempty array"
            )
        seen_gates = set()
        for gate in gates:
            gate_doc = _object(
                gate,
                f"evidence at index {index} required gate",
                ("gate_id", "status", "acceptance_performed"),
            )
            if not isinstance(gate_doc["gate_id"], str) or not _GATE_ID.fullmatch(gate_doc["gate_id"]):
                raise ValueError(f"evidence at index {index} has an invalid gate_id")
            if gate_doc["gate_id"] in seen_gates:
                raise ValueError(f"evidence at index {index} has a duplicate gate")
            if gate_doc["gate_id"] not in unresolved_gates:
                raise ValueError(
                    f"evidence at index {index} gate {gate_doc['gate_id']} is not in unresolved_gates"
                )
            seen_gates.add(gate_doc["gate_id"])
            if gate_doc["status"] != "UNRESOLVED":
                raise ValueError(
                    f"evidence at index {index} gate {gate_doc['gate_id']} must remain UNRESOLVED"
                )
            _false(
                gate_doc["acceptance_performed"],
                f"evidence at index {index} acceptance_performed",
            )
    expected_packages = set(OCE_HUMANOID_PACKAGES)
    if seen_packages != expected_packages:
        missing_pkgs = sorted(expected_packages - seen_packages)
        extra_pkgs = sorted(seen_packages - expected_packages)
        detail = []
        if missing_pkgs:
            detail.append(f"missing {', '.join(missing_pkgs)}")
        if extra_pkgs:
            detail.append(f"unexpected {', '.join(extra_pkgs)}")
        raise ValueError(
            f"evidence must cover exactly OCE humanoid work packages ({'; '.join(detail)})"
        )


def _package_id_list(value, field, *, maximum=MAX_OCE_ITEMS):
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{field} must be an array of at most {maximum} package IDs")
    result = []
    for item in value:
        if not isinstance(item, str) or not _PACKAGE_ID.fullmatch(item):
            raise ValueError(f"{field} contains an invalid package ID")
        result.append(item)
    if len(set(result)) != len(result):
        raise ValueError(f"{field} contains duplicate package IDs")
    return result


def _validate_register_comparison(
    comparison, *, supplied_graph_sha256, package_ids, completeness
):
    doc = _object(
        comparison,
        "dependency_scope.register_comparison",
        _REGISTER_COMPARISON_REQUIRED,
    )
    if doc["schemaVersion"] != OCE_SCHEMA_VERSION:
        raise ValueError(
            f"dependency_scope.register_comparison.schemaVersion must be {OCE_SCHEMA_VERSION!r}"
        )
    if doc["comparisonScope"] != "work package IDs and direct prerequisites":
        raise ValueError(
            "dependency_scope.register_comparison.comparisonScope is invalid"
        )
    reference_digest = _digest(
        doc["referenceGraphSha256"],
        "dependency_scope.register_comparison.referenceGraphSha256",
    )
    supplied_digest = _digest(
        doc["suppliedGraphSha256"],
        "dependency_scope.register_comparison.suppliedGraphSha256",
    )
    if supplied_digest != supplied_graph_sha256:
        raise ValueError(
            "dependency_scope.register_comparison.suppliedGraphSha256 disagrees with dependency_scope.supplied_graph_sha256"
        )
    package_set = set(package_ids)
    supplied_count = _integer(
        doc["suppliedPackageCount"],
        "dependency_scope.register_comparison.suppliedPackageCount",
        minimum=1,
        maximum=MAX_OCE_ITEMS,
    )
    if supplied_count != len(package_set):
        raise ValueError(
            "dependency_scope.register_comparison.suppliedPackageCount disagrees with included_package_ids"
        )
    missing = set(
        _package_id_list(
            doc["missingPackageIds"],
            "dependency_scope.register_comparison.missingPackageIds",
        )
    )
    extra = set(
        _package_id_list(
            doc["extraPackageIds"],
            "dependency_scope.register_comparison.extraPackageIds",
        )
    )
    if missing.intersection(package_set) or not extra.issubset(package_set):
        raise ValueError(
            "dependency_scope.register_comparison package lists contradict included_package_ids"
        )
    shared = package_set - extra
    reference_ids = shared | missing
    if not 1 <= len(reference_ids) <= MAX_OCE_ITEMS:
        raise ValueError(
            "dependency_scope.register_comparison reference package count is out of range"
        )
    reference_count = _integer(
        doc["referencePackageCount"],
        "dependency_scope.register_comparison.referencePackageCount",
        minimum=1,
        maximum=MAX_OCE_ITEMS,
    )
    if reference_count != len(reference_ids):
        raise ValueError(
            "dependency_scope.register_comparison.referencePackageCount disagrees with package sets"
        )

    diffs = doc["sharedPackageDifferences"]
    if not isinstance(diffs, list) or len(diffs) > MAX_OCE_ITEMS:
        raise ValueError(
            "dependency_scope.register_comparison.sharedPackageDifferences must be a bounded array"
        )
    seen_diffs = set()
    has_extra_edges = False
    for idx, row in enumerate(diffs):
        row_doc = _object(
            row,
            f"dependency_scope.register_comparison.sharedPackageDifferences[{idx}]",
            ("packageId", "missingPrerequisites", "extraPrerequisites"),
        )
        pkg_id = row_doc["packageId"]
        if not isinstance(pkg_id, str) or not _PACKAGE_ID.fullmatch(pkg_id):
            raise ValueError(
                f"dependency_scope.register_comparison.sharedPackageDifferences[{idx}] has invalid packageId"
            )
        if pkg_id not in shared or pkg_id in seen_diffs:
            raise ValueError(
                f"dependency_scope.register_comparison.sharedPackageDifferences[{idx}] needs a unique shared package"
            )
        seen_diffs.add(pkg_id)
        absent = set(
            _package_id_list(
                row_doc["missingPrerequisites"],
                f"sharedPackageDifferences[{idx}].missingPrerequisites",
                maximum=MAX_OCE_DEPENDENCIES,
            )
        )
        added = set(
            _package_id_list(
                row_doc["extraPrerequisites"],
                f"sharedPackageDifferences[{idx}].extraPrerequisites",
                maximum=MAX_OCE_DEPENDENCIES,
            )
        )
        if not (absent or added) or (absent & added):
            raise ValueError(
                f"sharedPackageDifferences[{idx}] prerequisite differences are empty or contradictory"
            )
        if pkg_id in absent or pkg_id in added:
            raise ValueError(
                f"sharedPackageDifferences[{idx}] contains self-referencing prerequisites"
            )
        if not absent.issubset(reference_ids) or not added.issubset(package_set):
            raise ValueError(
                f"sharedPackageDifferences[{idx}] references out-of-scope packages"
            )
        has_extra_edges |= bool(added)

    matches = not (missing or extra or seen_diffs)
    if type(doc["graphMatches"]) is not bool or doc["graphMatches"] is not matches:
        raise ValueError(
            "dependency_scope.register_comparison.graphMatches contradicts declared differences"
        )
    if matches != (supplied_digest == reference_digest):
        raise ValueError(
            "dependency_scope.register_comparison graph digests contradict graphMatches"
        )
    expected_completeness = (
        "complete"
        if matches
        else ("different" if extra or has_extra_edges else "partial")
    )
    if completeness != expected_completeness:
        raise ValueError(
            f"dependency_scope.canonical_schedule_completeness must be {expected_completeness!r} to match register_comparison"
        )


def _check_target_source_agreement(target, source, target_mode):
    for key in _TARGET_METADATA_KEYS[target_mode]:
        in_target = key in target
        in_source = key in source
        if in_target != in_source:
            raise ValueError(
                f"source.{key} and target.{key} must appear together for {target_mode}"
            )
        if not in_target:
            continue
        t_val = target[key]
        s_val = source[key]
        if key == "screenhouseAreaM2":
            if _number(s_val, "source.screenhouseAreaM2", positive=True) != _number(
                t_val, "target.screenhouseAreaM2", positive=True
            ):
                raise ValueError("source.screenhouseAreaM2 disagrees with target.screenhouseAreaM2")
        elif s_val != t_val or type(s_val) is not type(t_val):
            raise ValueError(f"source.{key} disagrees with target.{key}")


def _validate_target_section(target, source, target_mode, target_sha256):
    doc = _object(
        target,
        "target",
        _TARGET_REQUIRED[target_mode],
        _TARGET_OPTIONAL[target_mode],
    )
    if doc["domain"] != _TARGET_DOMAINS[target_mode]:
        raise ValueError(f"target.domain must be {_TARGET_DOMAINS[target_mode]}")
    if _digest(doc["artifact_sha256"], "target.artifact_sha256") != target_sha256:
        raise ValueError("target.artifact_sha256 disagrees with source.targetSha256")

    if target_mode == TARGET_AGRICULTURE_YARD:
        if "targetSchema" in doc:
            _text(doc["targetSchema"], "target.targetSchema", maximum=128)
        if "targetTask" in doc:
            _text(doc["targetTask"], "target.targetTask", maximum=256)
        if "targetScenarioName" in doc:
            _text(doc["targetScenarioName"], "target.targetScenarioName", maximum=256)
        if "componentId" in doc:
            _text(doc["componentId"], "target.componentId", maximum=64)
        if "screenhouseAreaM2" in doc:
            _number(doc["screenhouseAreaM2"], "target.screenhouseAreaM2", positive=True)
        if "farmReportSha256" in doc:
            _digest(doc["farmReportSha256"], "target.farmReportSha256")
    elif target_mode == TARGET_HUMANOID_WORKSPACE:
        if "targetSchema" in doc:
            _text(doc["targetSchema"], "target.targetSchema", maximum=128)
        if "taskId" in doc:
            _text(doc["taskId"], "target.taskId", maximum=128)
        if "robotId" in doc:
            _text(doc["robotId"], "target.robotId", maximum=128)
        if "site" in doc:
            _text(doc["site"], "target.site", maximum=128)
        if "zone" in doc:
            _text(doc["zone"], "target.zone", maximum=64)
    else:
        # TARGET_HABITAT_SITE
        if doc["targetSchema"] != HABITAT_RESOURCES_SCHEMA:
            raise ValueError(f"target.targetSchema must be {HABITAT_RESOURCES_SCHEMA}")
        count = _integer(doc["scenarioCount"], "target.scenarioCount", minimum=1, maximum=32)
        scenario_ids = doc["scenarioIds"]
        if not isinstance(scenario_ids, list) or len(scenario_ids) != count:
            raise ValueError(
                "target.scenarioIds must be an array whose length equals target.scenarioCount"
            )
        validated_ids = [
            _text(item, f"target.scenarioIds[{idx}]", maximum=40, pattern=_IDENTIFIER)
            for idx, item in enumerate(scenario_ids)
        ]
        if len(set(validated_ids)) != len(validated_ids):
            raise ValueError("target.scenarioIds must not contain duplicates")

    _check_target_source_agreement(doc, source, target_mode)
    return doc


def validate_domain_receipt(report):
    """Validate one synthetic-aerial-domain-provenance/1 receipt across all four modes."""
    if not isinstance(report, dict):
        raise ValueError("domain provenance receipt must be an object")
    target_mode = report.get("target_mode")
    if target_mode not in TARGET_MODES:
        raise ValueError(f"target_mode must be one of: {', '.join(TARGET_MODES)}")
    _object(
        report,
        "domain provenance receipt",
        _COMMON_REQUIRED + _MODE_REQUIRED[target_mode],
        ("coverage",),
    )
    if report["schema"] != RECEIPT_SCHEMA:
        raise ValueError(f"expected {RECEIPT_SCHEMA}")
    _true(report["synthetic"], "synthetic")
    _false(report["controls_robot"], "controls_robot")
    for flag in _FALSE_FLAGS[target_mode]:
        _false(report[flag], flag)
    for flag in _TRUE_FLAGS[target_mode]:
        _true(report[flag], flag)
    _text(report["notice"], "notice", maximum=512)

    source = _object(
        report["source"],
        "domain provenance receipt source",
        _SOURCE_COMMON_REQUIRED + _SOURCE_MODE_REQUIRED[target_mode],
        _SOURCE_COMMON_OPTIONAL + _SOURCE_MODE_OPTIONAL[target_mode],
    )
    manifest_sha256 = _digest(source["manifestSha256"], "source.manifestSha256")
    if source["manifestSchema"] != MANIFEST_SCHEMA:
        raise ValueError(f"source.manifestSchema must be {MANIFEST_SCHEMA}")
    target_sha256 = _digest(source["targetSha256"], "source.targetSha256")
    if source["targetMode"] != target_mode:
        raise ValueError("source.targetMode must match target_mode")
    for key in _SOURCE_DIGESTS:
        if key in source:
            _digest(source[key], f"source.{key}")
    if ("coverageSha256" in source) != ("coverage" in report):
        raise ValueError(
            "source.coverageSha256 and the coverage section must appear together"
        )
    if ("coverageSchema" in source) != ("coverageSha256" in source):
        raise ValueError(
            "source.coverageSchema and source.coverageSha256 must appear together"
        )
    if "coverageSchema" in source and source["coverageSchema"] != COVERAGE_SCHEMA:
        raise ValueError(f"source.coverageSchema must be {COVERAGE_SCHEMA}")

    survey = _validate_survey(report["survey"])
    skipped = survey["skipped"]
    has_skipped = report["has_skipped_points"]
    if type(has_skipped) is not bool or has_skipped != (skipped > 0):
        raise ValueError("has_skipped_points must equal survey skipped > 0")
    expected_flags = ["skipped_points_present"] if skipped > 0 else []
    if not isinstance(report["review_flags"], list) or report["review_flags"] != expected_flags:
        raise ValueError(f"review_flags must be {expected_flags!r}")

    if "coverage" in report:
        _validate_coverage(report["coverage"], survey, manifest_sha256)

    if target_mode == TARGET_OCE_HUMANOID:
        if source["oceResultSha256"] != target_sha256:
            raise ValueError("source.oceResultSha256 must match source.targetSha256")
        _text(source["resultSchemaVersion"], "source.resultSchemaVersion", maximum=64, pattern=_VERSION)
        _text(
            source["evidenceHandoffSchemaVersion"],
            "source.evidenceHandoffSchemaVersion",
            maximum=64,
            pattern=_VERSION,
        )
        if "sourceCommit" in source:
            _text(source["sourceCommit"], "source.sourceCommit", maximum=64, pattern=_COMMIT)
        if "sourceVersion" in source:
            _text(source["sourceVersion"], "source.sourceVersion", maximum=128, pattern=_VERSION)

        scope = _object(
            report["dependency_scope"],
            "dependency_scope",
            (
                "scope",
                "included_package_ids",
                "supplied_graph_sha256",
                "canonical_register_comparison_performed",
                "canonical_schedule_completeness",
            ),
            ("register_comparison",),
        )
        if scope["scope"] not in _DEPENDENCY_SCOPES:
            raise ValueError("dependency_scope.scope is not a supported value")
        _digest(scope["supplied_graph_sha256"], "dependency_scope.supplied_graph_sha256")
        package_ids = scope["included_package_ids"]
        if (
            not isinstance(package_ids, list)
            or not package_ids
            or any(not isinstance(pkg, str) or not _PACKAGE_ID.fullmatch(pkg) for pkg in package_ids)
            or len(set(package_ids)) != len(package_ids)
        ):
            raise ValueError("dependency_scope.included_package_ids must be unique package IDs")
        compared = scope["scope"] == "supplied_oce_register_comparison"
        if scope["canonical_register_comparison_performed"] is not compared:
            raise ValueError("dependency_scope comparison flag contradicts its scope")
        if compared and not isinstance(scope.get("register_comparison"), dict):
            raise ValueError("dependency_scope requires its register_comparison object")
        if not compared and "register_comparison" in scope:
            raise ValueError(
                "dependency_scope.register_comparison is forbidden when scope is supplied_result_only"
            )
        if ("scheduleComparisonSha256" in source) != compared:
            raise ValueError(
                "source.scheduleComparisonSha256 must appear iff dependency_scope compares against register"
            )
        if scope["canonical_schedule_completeness"] not in _SCHEDULE_COMPLETENESS:
            raise ValueError("dependency_scope.canonical_schedule_completeness is not supported")
        if not compared:
            if scope["canonical_schedule_completeness"] != "unverified":
                raise ValueError(
                    "dependency_scope.canonical_schedule_completeness must be 'unverified' when scope is supplied_result_only"
                )
        else:
            if scope["canonical_schedule_completeness"] == "unverified":
                raise ValueError(
                    "dependency_scope.canonical_schedule_completeness cannot be 'unverified' when register comparison was performed"
                )
            _validate_register_comparison(
                scope["register_comparison"],
                supplied_graph_sha256=scope["supplied_graph_sha256"],
                package_ids=package_ids,
                completeness=scope["canonical_schedule_completeness"],
            )

        unresolved = report["unresolved_gates"]
        if not isinstance(unresolved, list) or not unresolved:
            raise ValueError("unresolved_gates must be a nonempty array")
        seen_gates = set()
        for gate in unresolved:
            gate_doc = _object(gate, "unresolved gate", ("gate_id", "status"))
            if not isinstance(gate_doc["gate_id"], str) or not _GATE_ID.fullmatch(gate_doc["gate_id"]):
                raise ValueError("unresolved gate has an invalid gate_id")
            if gate_doc["gate_id"] in seen_gates:
                raise ValueError("unresolved_gates contains a duplicate gate")
            seen_gates.add(gate_doc["gate_id"])
            if gate_doc["status"] != "UNRESOLVED":
                raise ValueError(f"gate {gate_doc['gate_id']} must remain UNRESOLVED")
        if report["resolvedGates"] != []:
            raise ValueError("resolvedGates must be an empty array")
        _validate_evidence_rows(report["evidence"], survey, set(package_ids), seen_gates)
    else:
        _validate_target_section(report["target"], source, target_mode, target_sha256)

    return {
        "target_mode": target_mode,
        "target_sha256": target_sha256,
        "manifest_sha256": manifest_sha256,
        "fixture_id": survey["fixture_id"],
        "fixes": survey["fixes"],
        "skipped": skipped,
        "duration_s": survey["duration_s"],
        "has_skipped_points": has_skipped,
        "review_flags": list(report["review_flags"]),
        "coverage_attached": "coverage" in report,
    }


def build_rollup(receipts):
    """Aggregate (document, sha256) receipt pairs across all 4 modes; reject duplicates."""
    if not isinstance(receipts, (list, tuple)) or not receipts:
        raise ValueError("at least one receipt is required")
    if len(receipts) > MAX_RECEIPTS:
        raise ValueError(f"at most {MAX_RECEIPTS} receipts are supported")
    rows = []
    seen = set()
    for document, digest in receipts:
        receipt_sha256 = _digest(digest, "receipt_sha256")
        if receipt_sha256 in seen:
            raise ValueError(f"duplicate receipt: {receipt_sha256}")
        seen.add(receipt_sha256)
        core = validate_domain_receipt(document)
        rows.append({
            "receipt_sha256": receipt_sha256,
            "target_mode": core["target_mode"],
            "target_sha256": core["target_sha256"],
            "manifest_sha256": core["manifest_sha256"],
            "fixture_id": core["fixture_id"],
            "review_flags": core["review_flags"],
            "has_skipped_points": core["has_skipped_points"],
            "skipped": core["skipped"],
            "fixes": core["fixes"],
            "duration_s": core["duration_s"],
            "coverage_attached": core["coverage_attached"],
            "has_unlocated_skips": core["skipped"] > 0,
        })
    counts = {mode: 0 for mode in TARGET_MODES}
    for row in rows:
        counts[row["target_mode"]] += 1
    return {
        "schema": ROLLUP_SCHEMA,
        "receipt_count": len(rows),
        "counts_by_target_mode": counts,
        "receipts": rows,
        "synthetic": True,
        "aggregate_only_scope": True,
        "controls_robot": False,
        "physical_operation_authorized": False,
        "resolves_human_gate": False,
        "human_review_still_required": True,
        "notice": NOTICE,
    }


def _validate_parent_dirs(path, *, label):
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


def _write_new_json_file(path, payload_obj, *, label, maximum):
    """Write deterministic sorted JSON to a new regular non-symlink path only."""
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--receipt",
        type=Path,
        action="append",
        required=True,
        metavar="RECEIPT",
        help="synthetic-aerial-domain-provenance/1 receipt JSON (repeatable)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="write the v2 aggregate rollup document to a new file",
    )
    args = parser.parse_args(argv)
    try:
        if len(args.receipt) > MAX_RECEIPTS:
            raise ValueError(f"at most {MAX_RECEIPTS} receipts are supported")
        receipts = []
        for path in args.receipt:
            document, payload = read_json_file(
                path, "domain provenance receipt", MAX_RECEIPT_BYTES,
            )
            receipts.append((document, hashlib.sha256(payload).hexdigest()))
        rollup = build_rollup(receipts)
        _write_new_json_file(
            args.out, rollup, label="domain rollup output", maximum=MAX_ROLLUP_BYTES,
        )
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(rollup, indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

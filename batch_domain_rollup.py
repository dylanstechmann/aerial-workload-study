"""Roll up synthetic domain-provenance receipts into one aggregate batch document.

This module reads caller-supplied JSON files only. It never resolves a human
gate, never authorizes physical operation, and never pools evidence into
confirmations.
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


ROLLUP_SCHEMA = "synthetic-aerial-domain-rollup/1"
RECEIPT_SCHEMA = "synthetic-aerial-domain-provenance/1"
MANIFEST_SCHEMA = "follow-me-synthetic-survey-evidence/1"
COVERAGE_SCHEMA = "follow-me-synthetic-survey-coverage/1"
MAX_RECEIPT_BYTES = 65_536
MAX_ROLLUP_BYTES = 16_384
MAX_RECEIPTS = 64

TARGET_OCE_HUMANOID = "oce-humanoid-work-packages"
TARGET_AGRICULTURE_YARD = "agriculture-yard"
TARGET_HUMANOID_WORKSPACE = "humanoid-workspace"
TARGET_MODES = (
    TARGET_OCE_HUMANOID,
    TARGET_AGRICULTURE_YARD,
    TARGET_HUMANOID_WORKSPACE,
)

_SHA256 = re.compile(r"[0-9a-f]{64}")
_FIXTURE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_PACKAGE_ID = re.compile(r"BW-\d{3}")
_GATE_ID = re.compile(r"BG-\d{3}")

_COMMON_REQUIRED = (
    "schema", "target_mode", "source", "survey", "has_skipped_points",
    "review_flags", "synthetic", "controls_robot",
)
_MODE_REQUIRED = {
    TARGET_OCE_HUMANOID: (
        "dependency_scope", "evidence", "unresolved_gates", "constructionAuthorized",
        "physicalValidationPerformed", "humanAcceptancePerformed",
        "surveyAcceptancePerformed", "constructionAcceptancePerformed",
        "specialistAcceptancePerformed", "physical_operation_authorized",
        "gateStatusChanged", "resolvedGates", "notice",
    ),
    TARGET_AGRICULTURE_YARD: (
        "target", "site_approved", "coverage_gaps_located",
        "physical_operation_authorized", "humanAcceptancePerformed",
        "surveyAcceptancePerformed", "notice",
    ),
    TARGET_HUMANOID_WORKSPACE: (
        "target", "physical_operation_authorized", "manufacturing_release",
        "humanAcceptancePerformed", "surveyAcceptancePerformed", "notice",
    ),
}
_FALSE_FLAGS = {
    TARGET_OCE_HUMANOID: (
        "constructionAuthorized", "physicalValidationPerformed",
        "humanAcceptancePerformed", "surveyAcceptancePerformed",
        "constructionAcceptancePerformed", "specialistAcceptancePerformed",
        "physical_operation_authorized", "gateStatusChanged",
    ),
    TARGET_AGRICULTURE_YARD: (
        "site_approved", "coverage_gaps_located", "physical_operation_authorized",
        "humanAcceptancePerformed", "surveyAcceptancePerformed",
    ),
    TARGET_HUMANOID_WORKSPACE: (
        "physical_operation_authorized", "manufacturing_release",
        "humanAcceptancePerformed", "surveyAcceptancePerformed",
    ),
}

_SOURCE_REQUIRED = ("manifestSha256", "manifestSchema", "targetSha256", "targetMode")
_SOURCE_OPTIONAL = (
    "coverageSha256", "coverageSchema", "oceResultSha256", "scheduleComparisonSha256",
    "targetSchema", "targetTask", "targetScenarioName", "componentId",
    "screenhouseAreaM2", "farmReportSha256", "taskId", "robotId", "site", "zone",
    "resultSchemaVersion", "evidenceHandoffSchemaVersion", "sourceCommit",
    "sourceVersion",
)
_SOURCE_DIGESTS = (
    "manifestSha256", "targetSha256", "coverageSha256", "oceResultSha256",
    "scheduleComparisonSha256", "farmReportSha256",
)

_SURVEY_REQUIRED = (
    "evidence_kind", "fixture_id", "receipt_sha256", "trace_sha256", "sample_count",
    "sample_interval_s", "fixes", "skipped", "duration_s", "path_m", "band_m",
    "seconds_in_mode", "degraded_s", "accuracy_from", "has_skipped_points",
    "synthetic", "boundaries", "statements",
)
_BOUNDARY_FIELDS = ("not_survey_control", "not_gate_acceptance", "not_flight_evidence")

_COVERAGE_REQUIRED = (
    "schema", "fixture_id", "fixes", "skipped", "duration_s", "seconds_in_mode",
    "accuracy_from", "coverage_gaps_located", "synthetic",
)
_COVERAGE_OPTIONAL = (
    "domain_target", "gpx_sha256", "evidence_sha256", "has_skipped_points",
    "has_unlocated_skips", "gap_threshold_s", "max_inter_fix_gap_s",
    "gap_count_over_threshold", "controls_robot_or_flight", "resolves_human_gate",
)

_EVIDENCE_ROW_REQUIRED = (
    "package_id", "oce_evidence_status", "evidence_kind", "fixture_id",
    "receipt_sha256", "trace_sha256", "sample_count", "sample_interval_s",
    "fixes", "skipped", "duration_s", "path_m", "band_m", "seconds_in_mode",
    "degraded_s", "accuracy_from", "has_skipped_points", "synthetic",
    "boundaries", "statements", "required_gates", "gate_status_changed",
)

_TARGET_FIELDS = {
    TARGET_AGRICULTURE_YARD: (
        "domain", "artifact_sha256", "targetSchema", "targetTask",
        "targetScenarioName", "componentId", "screenhouseAreaM2", "farmReportSha256",
    ),
    TARGET_HUMANOID_WORKSPACE: (
        "domain", "artifact_sha256", "targetSchema", "taskId", "robotId", "site",
        "zone",
    ),
}
_TARGET_DOMAINS = {
    TARGET_AGRICULTURE_YARD: "agriculture-yard",
    TARGET_HUMANOID_WORKSPACE: "humanoid-workspace",
}

_DEPENDENCY_SCOPES = ("supplied_result_only", "supplied_oce_register_comparison")
_SCHEDULE_COMPLETENESS = ("unverified", "complete", "partial", "different")

NOTICE = (
    "Synthetic aggregate rollup of domain-provenance receipts only. It never "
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


def _text(value, field, *, maximum=256):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum:
        raise ValueError(f"{field} must be a nonempty string of at most {maximum} characters")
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
    return result


def _false(value, field):
    if value is not False:
        raise ValueError(f"{field} must be False")


def _true(value, field):
    if value is not True:
        raise ValueError(f"{field} must be true")


def _modes(value, field):
    if not isinstance(value, dict) or not value:
        raise ValueError(f"{field} must be a nonempty object")
    for mode_name, seconds in value.items():
        _number(seconds, f"{field}.{mode_name}")
    return value


def _validate_survey(survey):
    doc = _object(survey, "domain provenance receipt survey", _SURVEY_REQUIRED)
    if doc["evidence_kind"] != "SYNTHETIC_PROVENANCE":
        raise ValueError("survey.evidence_kind must be SYNTHETIC_PROVENANCE")
    if not isinstance(doc["fixture_id"], str) or not _FIXTURE_ID.fullmatch(doc["fixture_id"]):
        raise ValueError("survey.fixture_id has an invalid format")
    _digest(doc["receipt_sha256"], "survey.receipt_sha256")
    _digest(doc["trace_sha256"], "survey.trace_sha256")
    _integer(doc["sample_count"], "survey.sample_count", minimum=1)
    _number(doc["sample_interval_s"], "survey.sample_interval_s", positive=True)
    fixes = _integer(doc["fixes"], "survey.fixes")
    skipped = _integer(doc["skipped"], "survey.skipped")
    duration_s = _number(doc["duration_s"], "survey.duration_s")
    _number(doc["path_m"], "survey.path_m")
    band = doc["band_m"]
    if not isinstance(band, list) or len(band) != 2:
        raise ValueError("survey.band_m must contain exactly two finite numbers")
    _number(band[0], "survey.band_m[0]")
    _number(band[1], "survey.band_m[1]")
    _modes(doc["seconds_in_mode"], "survey.seconds_in_mode")
    _number(doc["degraded_s"], "survey.degraded_s")
    _modes(doc["accuracy_from"], "survey.accuracy_from")
    has_skipped = doc["has_skipped_points"]
    if type(has_skipped) is not bool or has_skipped != (skipped > 0):
        raise ValueError("survey.has_skipped_points must equal skipped > 0")
    _true(doc["synthetic"], "survey.synthetic")
    boundaries = _object(doc["boundaries"], "survey.boundaries", _BOUNDARY_FIELDS)
    for key in _BOUNDARY_FIELDS:
        _true(boundaries[key], f"survey.boundaries.{key}")
    if not isinstance(doc["statements"], dict) or not doc["statements"]:
        raise ValueError("survey.statements must be a nonempty object")
    return doc


def _validate_coverage(coverage, survey, manifest_sha256):
    doc = _object(
        coverage, "domain provenance receipt coverage", _COVERAGE_REQUIRED,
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
        if doc[key] != survey[key]:
            raise ValueError(f"coverage.{key} disagrees with the survey")
    if float(_number(doc["duration_s"], "coverage.duration_s")) != survey["duration_s"]:
        raise ValueError("coverage.duration_s disagrees with the survey")
    _modes(doc["seconds_in_mode"], "coverage.seconds_in_mode")
    _modes(doc["accuracy_from"], "coverage.accuracy_from")
    if "domain_target" in doc:
        _text(doc["domain_target"], "coverage.domain_target", maximum=64)
    if "gpx_sha256" in doc:
        _digest(doc["gpx_sha256"], "coverage.gpx_sha256")
    if "evidence_sha256" in doc:
        if _digest(doc["evidence_sha256"], "coverage.evidence_sha256") != manifest_sha256:
            raise ValueError("coverage.evidence_sha256 disagrees with the survey manifest")
    if "has_skipped_points" in doc:
        if type(doc["has_skipped_points"]) is not bool or doc["has_skipped_points"] != (survey["skipped"] > 0):
            raise ValueError("coverage.has_skipped_points disagrees with the survey")
    if "has_unlocated_skips" in doc:
        if type(doc["has_unlocated_skips"]) is not bool or doc["has_unlocated_skips"] != (survey["skipped"] > 0):
            raise ValueError("coverage.has_unlocated_skips disagrees with the survey")
    return doc


def _validate_evidence_rows(rows, survey):
    if not isinstance(rows, list) or not rows:
        raise ValueError("evidence must be a nonempty array")
    seen_packages = set()
    for index, row in enumerate(rows):
        doc = _object(row, f"evidence at index {index}", _EVIDENCE_ROW_REQUIRED)
        if not isinstance(doc["package_id"], str) or not _PACKAGE_ID.fullmatch(doc["package_id"]):
            raise ValueError(f"evidence at index {index} has an invalid package_id")
        if doc["package_id"] in seen_packages:
            raise ValueError(f"duplicate evidence package: {doc['package_id']}")
        seen_packages.add(doc["package_id"])
        if doc["oce_evidence_status"] not in EVIDENCE_STATUSES:
            raise ValueError(f"evidence at index {index} has an unsupported oce_evidence_status")
        if doc["evidence_kind"] != "SYNTHETIC_PROVENANCE":
            raise ValueError(f"evidence at index {index} evidence_kind must be SYNTHETIC_PROVENANCE")
        for key in ("fixture_id", "receipt_sha256", "trace_sha256", "skipped", "has_skipped_points"):
            if doc[key] != survey[key]:
                raise ValueError(f"evidence at index {index} {key} disagrees with the survey")
        for key in ("sample_count", "sample_interval_s", "fixes", "duration_s", "path_m"):
            if doc[key] != survey[key]:
                raise ValueError(f"evidence at index {index} {key} disagrees with the survey")
        for key in ("seconds_in_mode", "accuracy_from"):
            if doc[key] != survey[key]:
                raise ValueError(f"evidence at index {index} {key} disagrees with the survey")
        _true(doc["synthetic"], f"evidence at index {index} synthetic")
        boundaries = _object(doc["boundaries"], f"evidence at index {index} boundaries", _BOUNDARY_FIELDS)
        for key in _BOUNDARY_FIELDS:
            _true(boundaries[key], f"evidence at index {index} boundaries.{key}")
        if not isinstance(doc["statements"], dict) or not doc["statements"]:
            raise ValueError(f"evidence at index {index} statements must be a nonempty object")
        _false(doc["gate_status_changed"], f"evidence at index {index} gate_status_changed")
        gates = doc["required_gates"]
        if not isinstance(gates, list) or not gates:
            raise ValueError(f"evidence at index {index} required_gates must be a nonempty array")
        seen_gates = set()
        for gate in gates:
            gate_doc = _object(
                gate, f"evidence at index {index} required gate",
                ("gate_id", "status", "acceptance_performed"),
            )
            if not isinstance(gate_doc["gate_id"], str) or not _GATE_ID.fullmatch(gate_doc["gate_id"]):
                raise ValueError(f"evidence at index {index} has an invalid gate_id")
            if gate_doc["gate_id"] in seen_gates:
                raise ValueError(f"evidence at index {index} has a duplicate gate")
            seen_gates.add(gate_doc["gate_id"])
            if gate_doc["status"] != "UNRESOLVED":
                raise ValueError(f"evidence at index {index} gate {gate_doc['gate_id']} must remain UNRESOLVED")
            _false(gate_doc["acceptance_performed"], f"evidence at index {index} acceptance_performed")


def validate_domain_receipt(report):
    """Validate one synthetic-aerial-domain-provenance/1 receipt; return its aggregate core."""
    if not isinstance(report, dict):
        raise ValueError("domain provenance receipt must be an object")
    target_mode = report.get("target_mode")
    if target_mode not in TARGET_MODES:
        raise ValueError(f"target_mode must be one of: {', '.join(TARGET_MODES)}")
    _object(
        report, "domain provenance receipt",
        _COMMON_REQUIRED + _MODE_REQUIRED[target_mode], ("coverage",),
    )
    if report["schema"] != RECEIPT_SCHEMA:
        raise ValueError(f"expected {RECEIPT_SCHEMA}")
    _true(report["synthetic"], "synthetic")
    _false(report["controls_robot"], "controls_robot")
    for flag in _FALSE_FLAGS[target_mode]:
        _false(report[flag], flag)
    _text(report["notice"], "notice", maximum=512)

    source = _object(
        report["source"], "domain provenance receipt source", _SOURCE_REQUIRED,
        _SOURCE_OPTIONAL,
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
        raise ValueError("source.coverageSha256 and the coverage section must appear together")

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
        scope = _object(
            report["dependency_scope"], "dependency_scope",
            ("scope", "included_package_ids", "supplied_graph_sha256",
             "canonical_register_comparison_performed",
             "canonical_schedule_completeness"),
            ("register_comparison",),
        )
        if scope["scope"] not in _DEPENDENCY_SCOPES:
            raise ValueError("dependency_scope.scope is not a supported value")
        _digest(scope["supplied_graph_sha256"], "dependency_scope.supplied_graph_sha256")
        package_ids = scope["included_package_ids"]
        if (
            not isinstance(package_ids, list) or not package_ids
            or any(not isinstance(pkg, str) or not _PACKAGE_ID.fullmatch(pkg) for pkg in package_ids)
        ):
            raise ValueError("dependency_scope.included_package_ids must be package IDs")
        compared = scope["scope"] == "supplied_oce_register_comparison"
        if scope["canonical_register_comparison_performed"] is not compared:
            raise ValueError("dependency_scope comparison flag contradicts its scope")
        if compared and not isinstance(scope.get("register_comparison"), dict):
            raise ValueError("dependency_scope requires its register_comparison object")
        if scope["canonical_schedule_completeness"] not in _SCHEDULE_COMPLETENESS:
            raise ValueError("dependency_scope.canonical_schedule_completeness is not supported")
        _validate_evidence_rows(report["evidence"], survey)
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
    elif target_mode == TARGET_AGRICULTURE_YARD:
        target = _object(report["target"], "target", _TARGET_FIELDS[target_mode])
        if target["domain"] != _TARGET_DOMAINS[target_mode]:
            raise ValueError(f"target.domain must be {_TARGET_DOMAINS[target_mode]}")
        if _digest(target["artifact_sha256"], "target.artifact_sha256") != target_sha256:
            raise ValueError("target.artifact_sha256 disagrees with source.targetSha256")
        if "screenhouseAreaM2" in target:
            _number(target["screenhouseAreaM2"], "target.screenhouseAreaM2", positive=True)
    else:
        target = _object(report["target"], "target", _TARGET_FIELDS[target_mode])
        if target["domain"] != _TARGET_DOMAINS[target_mode]:
            raise ValueError(f"target.domain must be {_TARGET_DOMAINS[target_mode]}")
        if _digest(target["artifact_sha256"], "target.artifact_sha256") != target_sha256:
            raise ValueError("target.artifact_sha256 disagrees with source.targetSha256")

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
    """Aggregate (document, sha256) receipt pairs; reject duplicate receipts."""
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


def _write_new_json_file(path, payload_obj, *, label, maximum):
    """Write deterministic sorted JSON to a new regular non-symlink path only."""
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
        "--receipt", type=Path, action="append", required=True, metavar="RECEIPT",
        help="synthetic-aerial-domain-provenance/1 receipt JSON (repeatable)",
    )
    parser.add_argument(
        "--out", type=Path, required=True,
        help="write the aggregate rollup document to a new file",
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

"""Attach synthetic drone survey evidence to OCE work packages as provenance.

This adapter reads caller-supplied JSON files only. It never resolves a quality
gate and never asserts survey control, gate acceptance, flight evidence, or a
real-site finding.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re

import cli_hygiene
from oce_evidence import (
    MAX_JSON_BYTES as MAX_OCE_BYTES,
    dependency_scope,
    read_json_file,
    read_schedule_comparison,
    validate_oce_result,
)


MANIFEST_SCHEMA = "follow-me-synthetic-survey-evidence/1"
REPORT_SCHEMA = "synthetic-aerial-survey-provenance/1"
PROVENANCE_PACKAGES = ("BW-005", "BW-021")
MAX_MANIFEST_BYTES = 16_384
MAX_SAMPLES = 1_000_000
MAX_METERS = 1_000_000_000.0
MAX_SECONDS = 1_000_000.0
MAX_MODES = 8

_FIXTURE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MODE = re.compile(r"[a-z][a-z0-9_]{0,31}")

_BOUNDARY_FIELDS = ("not_survey_control", "not_gate_acceptance", "not_flight_evidence")
_STATEMENTS = {
    "not_survey_control": "Synthetic fixture provenance only; does not establish survey control.",
    "not_gate_acceptance": "Evidence presence does not resolve or accept any BG quality gate.",
    "not_flight_evidence": "Fixture replay is not flight evidence.",
}
_MANIFEST_FIELDS = (
    "schema", "fixture_id", "receipt_sha256", "trace_sha256", "sample_count",
    "sample_interval_s", "fixes", "skipped", "duration_s", "path_m", "band_m",
    "min_distance_m", "median_distance_m", "max_distance_m", "in_band_share",
    "too_close_share", "return_home_requested", "seconds_in_mode", "degraded_s",
    "accuracy_from", "synthetic", "boundaries",
)
_PROVENANCE_FIELDS = (
    "fixture_id", "receipt_sha256", "trace_sha256", "sample_count",
    "sample_interval_s", "fixes", "skipped", "duration_s", "path_m", "band_m",
    "seconds_in_mode", "degraded_s", "accuracy_from",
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


def _integer(value, field, *, minimum=0, maximum=MAX_SAMPLES):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{field} must be an integer from {minimum} to {maximum}")
    return value


def _number(value, field, *, minimum=0.0, maximum=MAX_METERS, positive=False):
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


def _boolean(value, field):
    if type(value) is not bool:
        raise ValueError(f"{field} must be a boolean")
    return value


def _digest(value, field):
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{field} must be a lowercase SHA-256 digest")
    return value


def _identifier(value, field):
    if not isinstance(value, str) or not _FIXTURE_ID.fullmatch(value):
        raise ValueError(f"{field} must be a short lowercase identifier")
    return value


def _band(value):
    if not isinstance(value, list) or len(value) != 2:
        raise ValueError("band_m must contain exactly two finite numbers")
    low = _number(value[0], "band_m lower bound")
    high = _number(value[1], "band_m upper bound")
    if low > high:
        raise ValueError("band_m lower bound exceeds the upper bound")
    return [low, high]


def _modes(value, field, *, require_degraded, maximum=MAX_SECONDS):
    if not isinstance(value, dict) or not 1 <= len(value) <= MAX_MODES:
        raise ValueError(f"{field} must be an object with 1 to {MAX_MODES} modes")
    result = {}
    for key, item in value.items():
        if not isinstance(key, str) or not _MODE.fullmatch(key):
            raise ValueError(f"{field} has an invalid mode name")
        result[key] = _number(item, f"{field}.{key}", maximum=maximum)
    if require_degraded and "degraded" not in result:
        raise ValueError(f"{field} must include degraded seconds")
    return result


def _boundaries(value):
    _object(value, "boundaries", _BOUNDARY_FIELDS)
    for key in _BOUNDARY_FIELDS:
        if value[key] is not True:
            raise ValueError(f"boundaries.{key} must be true")
    return {key: True for key in _BOUNDARY_FIELDS}


def validate_survey_manifest(manifest):
    """Validate and normalize one synthetic survey-evidence manifest."""
    document = _object(manifest, "survey evidence manifest", _MANIFEST_FIELDS)
    if document["schema"] != MANIFEST_SCHEMA:
        raise ValueError(f"expected {MANIFEST_SCHEMA}")
    fixture_id = _identifier(document["fixture_id"], "fixture_id")
    receipt_sha256 = _digest(document["receipt_sha256"], "receipt_sha256")
    trace_sha256 = _digest(document["trace_sha256"], "trace_sha256")
    sample_count = _integer(document["sample_count"], "sample_count", minimum=1)
    sample_interval_s = _number(
        document["sample_interval_s"], "sample_interval_s",
        maximum=MAX_SECONDS, positive=True,
    )
    fixes = _integer(document["fixes"], "fixes")
    skipped = _integer(document["skipped"], "skipped")
    duration_s = _number(document["duration_s"], "duration_s", maximum=MAX_SECONDS)
    path_m = _number(document["path_m"], "path_m")
    band_m = _band(document["band_m"])
    min_distance_m = _number(document["min_distance_m"], "min_distance_m")
    median_distance_m = _number(document["median_distance_m"], "median_distance_m")
    max_distance_m = _number(document["max_distance_m"], "max_distance_m")
    if not min_distance_m <= median_distance_m <= max_distance_m:
        raise ValueError("distance statistics must be ordered minimum, median, maximum")
    in_band_share = _number(document["in_band_share"], "in_band_share", maximum=1.0)
    too_close_share = _number(document["too_close_share"], "too_close_share", maximum=1.0)
    return_home_requested = _boolean(
        document["return_home_requested"], "return_home_requested"
    )
    seconds_in_mode = _modes(document["seconds_in_mode"], "seconds_in_mode", require_degraded=True)
    degraded_s = _number(document["degraded_s"], "degraded_s", maximum=MAX_SECONDS)
    if degraded_s != seconds_in_mode["degraded"]:
        raise ValueError("degraded_s must equal seconds_in_mode.degraded")
    accuracy_from = _modes(
        document["accuracy_from"], "accuracy_from",
        require_degraded=False, maximum=MAX_METERS,
    )
    if document["synthetic"] is not True:
        raise ValueError("synthetic must be true")
    boundaries = _boundaries(document["boundaries"])
    return {
        "fixture_id": fixture_id,
        "receipt_sha256": receipt_sha256,
        "trace_sha256": trace_sha256,
        "sample_count": sample_count,
        "sample_interval_s": sample_interval_s,
        "fixes": fixes,
        "skipped": skipped,
        "duration_s": duration_s,
        "path_m": path_m,
        "band_m": band_m,
        "min_distance_m": min_distance_m,
        "median_distance_m": median_distance_m,
        "max_distance_m": max_distance_m,
        "in_band_share": in_band_share,
        "too_close_share": too_close_share,
        "return_home_requested": return_home_requested,
        "seconds_in_mode": seconds_in_mode,
        "degraded_s": degraded_s,
        "accuracy_from": accuracy_from,
        "synthetic": True,
        "boundaries": boundaries,
    }


def validate_manifest(manifest, oce_result, *, manifest_sha256, oce_result_sha256, comparison=None):
    """Attach a synthetic survey manifest to BW-005 and BW-021 provenance."""
    manifest_digest = _digest(manifest_sha256, "manifest_sha256")
    result_digest = _digest(oce_result_sha256, "oce_result_sha256")
    survey = validate_survey_manifest(manifest)
    packages, gates, metadata = validate_oce_result(oce_result)
    missing = [package_id for package_id in PROVENANCE_PACKAGES if package_id not in packages]
    if missing:
        raise ValueError(
            f"OCE result is missing required work packages: {', '.join(missing)}"
        )

    evidence = []
    for package_id in PROVENANCE_PACKAGES:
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
            "evidence_kind": "SYNTHETIC_PROVENANCE",
            **{key: survey[key] for key in _PROVENANCE_FIELDS},
            "synthetic": True,
            "boundaries": dict(survey["boundaries"]),
            "statements": dict(_STATEMENTS),
            "required_gates": required_gates,
            "gate_status_changed": False,
        })

    return {
        "schema": REPORT_SCHEMA,
        "dependency_scope": dependency_scope(packages, comparison),
        "source": {
            "manifestSha256": manifest_digest,
            "manifestSchema": MANIFEST_SCHEMA,
            "oceResultSha256": result_digest,
            **metadata,
        },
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
        "gateStatusChanged": False,
        "resolvedGates": [],
        "notice": (
            "Synthetic survey-fixture provenance only. Attaching it to BW-005 and BW-021 does "
            "not resolve any BG quality gate and does not assert survey control, gate acceptance, "
            "flight evidence, or a real-site finding."
        ),
    }


def validate_files(manifest_path, oce_result_path, *, comparison_path=None):
    """Validate two explicit offline paths and hash both exact input byte streams."""
    manifest, manifest_bytes = read_json_file(
        manifest_path, "survey evidence manifest", MAX_MANIFEST_BYTES
    )
    result, result_bytes = read_json_file(oce_result_path, "OCE result", MAX_OCE_BYTES)
    comparison, raw = read_schedule_comparison(comparison_path)
    report = validate_manifest(
        manifest,
        result,
        manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        oce_result_sha256=hashlib.sha256(result_bytes).hexdigest(),
        comparison=comparison,
    )
    if comparison is not None:
        report["source"]["scheduleComparisonSha256"] = hashlib.sha256(raw).hexdigest()
    return report


def main():
    parser = cli_hygiene.RedactingArgumentParser(
        description=__doc__, redact_roots=(Path(__file__).resolve().parent,)
    )
    parser.add_argument(
        "--manifest", type=Path, required=True,
        help="Synthetic survey-evidence manifest JSON",
    )
    parser.add_argument(
        "--oce-result", type=Path, required=True,
        help="Offline OCE result/export JSON with unresolved BG gates",
    )
    parser.add_argument("--schedule-comparison", type=Path, help="Optional OCE compare-bunker-schedule JSON")
    args = parser.parse_args()
    try:
        report = validate_files(args.manifest, args.oce_result, comparison_path=args.schedule_comparison)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

"""Validate synthetic aerial evidence references against an offline OCE result.

This adapter reads caller-supplied JSON files only. Evidence receipt never accepts
a quality gate, survey, construction work, or specialist review.
"""

from __future__ import annotations

import argparse
import ast
from graphlib import CycleError, TopologicalSorter
import hashlib
import json
from pathlib import Path
import re

import cli_hygiene
import strict_inputs


MANIFEST_SCHEMA = "synthetic-aerial-oce-evidence/1"
REPORT_SCHEMA = "synthetic-aerial-oce-validation/1"
OCE_SCHEMA_VERSION = "1.0.0"
MAX_JSON_BYTES = 1_000_000
MAX_ITEMS = 512
MAX_DEPENDENCIES = 64
MAX_MINUTE = 10_080

_PACKAGE_ID = re.compile(r"BW-\d{3}")
_GATE_ID = re.compile(r"BG-\d{3}")
_EVIDENCE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_SCENARIO_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
_COMMIT = re.compile(r"[0-9a-f]{7,64}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
_SHA256 = re.compile(r"[0-9a-f]{64}")

EVIDENCE_STATUSES = frozenset({
    "ASSUMPTION",
    "CONCEPT_ONLY",
    "SIMULATED",
    "SIMULATED_NOT_PHYSICAL_VALIDATION",
    "SYNTHETIC_UNREVIEWED",
    "TARGET",
    "TBD",
})


def _object(value, field, required, optional=(), *, strict=True):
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


def _array(value, field, *, minimum=0, maximum=MAX_ITEMS):
    if not isinstance(value, list):
        raise ValueError(f"{field} must be an array")
    if not minimum <= len(value) <= maximum:
        raise ValueError(f"{field} must contain {minimum} to {maximum} items")
    return value


def _text(value, field, pattern=None, *, maximum=256):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum:
        raise ValueError(f"{field} must be a nonempty string of at most {maximum} characters")
    if pattern is not None and not pattern.fullmatch(value):
        raise ValueError(f"{field} has an invalid format")
    return value


def _evidence_status(value, field):
    if not isinstance(value, str) or value not in EVIDENCE_STATUSES:
        raise ValueError(
            f"{field} must be one of: {', '.join(sorted(EVIDENCE_STATUSES))}"
        )
    return value


def _identifiers(value, field, pattern, *, maximum=MAX_DEPENDENCIES):
    values = _array(value, field, maximum=maximum)
    result = [_text(item, f"{field} item", pattern) for item in values]
    if len(set(result)) != len(result):
        raise ValueError(f"{field} contains a duplicate ID")
    return result


def _minute(value, field):
    if type(value) is not int or not 0 <= value <= MAX_MINUTE:
        raise ValueError(f"{field} must be an integer minute from 0 to {MAX_MINUTE}")
    return value


def _constant(data, key, expected, field):
    if data[key] != expected or type(data[key]) is not type(expected):
        raise ValueError(f"{field}.{key} must be {expected!r}")


def _validate_source(result):
    """Validate the current OCE result/evidenceHandoff contract without importing OCE."""
    source = _object(
        result,
        "OCE result",
        (
            "schemaVersion", "projectId", "constructionAuthorized",
            "physicalValidationPerformed", "readinessStatus", "syntheticPlanningOnly",
            "unresolvedGateIds", "evidenceHandoff", "schedule",
        ),
        ("sourceCommit", "sourceVersion"),
        strict=False,
    )
    _constant(source, "schemaVersion", OCE_SCHEMA_VERSION, "OCE result")
    _constant(source, "projectId", "BUNKER-01", "OCE result")
    _constant(source, "constructionAuthorized", False, "OCE result")
    _constant(source, "physicalValidationPerformed", False, "OCE result")
    _constant(source, "readinessStatus", "BLOCKED_UNRESOLVED_HUMAN_GATES", "OCE result")
    _constant(source, "syntheticPlanningOnly", True, "OCE result")
    unresolved = _identifiers(source["unresolvedGateIds"], "OCE unresolvedGateIds", _GATE_ID)

    handoff = _object(
        source["evidenceHandoff"],
        "OCE evidenceHandoff",
        (
            "schemaVersion", "exportType", "status", "constructionAuthorized",
            "physicalValidationPerformed", "humanAcceptancePerformed", "canonicalRegisters",
            "workPackages", "qualityGates", "notice",
        ),
    )
    for key, expected in (
        ("schemaVersion", OCE_SCHEMA_VERSION),
        ("exportType", "SYNTHETIC_EVIDENCE_HANDOFF"),
        ("status", "SYNTHETIC_UNREVIEWED"),
        ("constructionAuthorized", False),
        ("physicalValidationPerformed", False),
        ("humanAcceptancePerformed", False),
    ):
        _constant(handoff, key, expected, "OCE evidenceHandoff")
    registers = _object(
        handoff["canonicalRegisters"], "OCE canonicalRegisters", ("workBreakdown", "qualityGates")
    )
    _constant(
        registers, "workBreakdown", "projects/bunker01/construction/work-breakdown.csv",
        "OCE canonicalRegisters",
    )
    _constant(
        registers, "qualityGates", "projects/bunker01/construction/quality-gates.csv",
        "OCE canonicalRegisters",
    )
    _text(handoff["notice"], "OCE evidenceHandoff.notice")

    gates = {}
    gate_rows = _array(handoff["qualityGates"], "OCE qualityGates", minimum=1)
    for index, row in enumerate(gate_rows):
        _object(row, f"OCE quality gate at index {index}", ("gateId", "status"))
        gate_id = _text(row["gateId"], "OCE gate ID", _GATE_ID)
        if gate_id in gates:
            raise ValueError(f"duplicate OCE quality gate: {gate_id}")
        _constant(row, "status", "UNRESOLVED", f"OCE quality gate {gate_id}")
        gates[gate_id] = row["status"]
    if set(unresolved) != set(gates):
        raise ValueError("OCE unresolvedGateIds must exactly match the unresolved quality gates")

    packages = {}
    package_rows = _array(handoff["workPackages"], "OCE workPackages", minimum=1)
    for index, row in enumerate(package_rows):
        _object(
            row, f"OCE work package at index {index}",
            ("packageId", "requiredGateIds", "evidenceStatus"),
        )
        package_id = _text(row["packageId"], "OCE package ID", _PACKAGE_ID)
        if package_id in packages:
            raise ValueError(f"duplicate OCE work package: {package_id}")
        required_gates = _identifiers(
            row["requiredGateIds"], f"{package_id}.requiredGateIds", _GATE_ID
        )
        unknown_gates = sorted(set(required_gates) - set(gates))
        if unknown_gates:
            raise ValueError(f"{package_id} references unknown OCE gates: {', '.join(unknown_gates)}")
        packages[package_id] = {
            "requiredGateIds": required_gates,
            "evidenceStatus": _evidence_status(
                row["evidenceStatus"], f"{package_id}.evidenceStatus"
            ),
        }

    schedule = _object(source["schedule"], "OCE schedule", ("packages",), strict=False)
    schedule_rows = _array(schedule["packages"], "OCE schedule.packages", minimum=1)
    scheduled = {}
    for index, row in enumerate(schedule_rows):
        _object(
            row, f"OCE scheduled package at index {index}",
            ("packageId", "dependencies", "requiredGateIds"), strict=False,
        )
        package_id = _text(row["packageId"], "OCE scheduled package ID", _PACKAGE_ID)
        if package_id in scheduled:
            raise ValueError(f"duplicate OCE scheduled package: {package_id}")
        dependencies = _identifiers(row["dependencies"], f"{package_id}.dependencies", _PACKAGE_ID)
        if package_id in dependencies:
            raise ValueError(f"{package_id} cannot depend on itself")
        required_gates = _identifiers(
            row["requiredGateIds"], f"{package_id}.schedule.requiredGateIds", _GATE_ID
        )
        scheduled[package_id] = {"dependencies": dependencies, "requiredGateIds": required_gates}
    if set(scheduled) != set(packages):
        raise ValueError("OCE schedule and evidenceHandoff must contain the same work package IDs")
    for package_id, package in packages.items():
        dependencies = scheduled[package_id]["dependencies"]
        unknown = sorted(set(dependencies) - set(packages))
        if unknown:
            raise ValueError(f"{package_id} references unknown OCE dependencies: {', '.join(unknown)}")
        if set(scheduled[package_id]["requiredGateIds"]) != set(package["requiredGateIds"]):
            raise ValueError(f"{package_id} required gates differ between schedule and evidenceHandoff")
        package["dependencies"] = dependencies
    try:
        TopologicalSorter({key: value["dependencies"] for key, value in packages.items()}).prepare()
    except CycleError as exc:
        raise ValueError("cyclic OCE work package dependencies") from exc

    metadata = {
        "resultSchemaVersion": source["schemaVersion"],
        "evidenceHandoffSchemaVersion": handoff["schemaVersion"],
    }
    if "sourceCommit" in source:
        metadata["sourceCommit"] = _text(source["sourceCommit"], "OCE sourceCommit", _COMMIT)
    if "sourceVersion" in source:
        metadata["sourceVersion"] = _text(source["sourceVersion"], "OCE sourceVersion", _VERSION)
    return packages, gates, metadata


def validate_oce_result(result):
    """Validate the current OCE result/evidenceHandoff contract."""
    return _validate_source(result)


def _graph_sha256(graph):
    encoded = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def dependency_scope(packages, comparison=None):
    graph = {key: sorted(value["dependencies"]) for key, value in packages.items()}
    digest = _graph_sha256(graph)
    scope = {
        "scope": "supplied_result_only",
        "included_package_ids": sorted(graph),
        "supplied_graph_sha256": digest,
        "canonical_register_comparison_performed": False,
        "canonical_schedule_completeness": "unverified",
    }
    if comparison is None:
        return scope

    label = "OCE schedule comparison"
    _object(comparison, label, (
        "schemaVersion", "comparisonScope", "referenceGraphSha256", "suppliedGraphSha256",
        "referencePackageCount", "suppliedPackageCount", "missingPackageIds", "extraPackageIds",
        "sharedPackageDifferences", "graphMatches",
    ))
    _constant(comparison, "schemaVersion", OCE_SCHEMA_VERSION, label)
    _constant(comparison, "comparisonScope", "work package IDs and direct prerequisites", label)
    _constant(comparison, "suppliedGraphSha256", digest, label)
    _constant(comparison, "suppliedPackageCount", len(graph), label)
    reference_digest = _text(comparison["referenceGraphSha256"], "referenceGraphSha256", _SHA256)
    missing = set(_identifiers(comparison["missingPackageIds"], "missingPackageIds", _PACKAGE_ID, maximum=MAX_ITEMS))
    extra = set(_identifiers(comparison["extraPackageIds"], "extraPackageIds", _PACKAGE_ID, maximum=MAX_ITEMS))
    if missing.intersection(graph) or not extra.issubset(graph):
        raise ValueError("comparison package lists contradict the supplied graph")
    shared = graph.keys() - extra
    reference_ids = shared | missing
    if not 1 <= len(reference_ids) <= MAX_ITEMS:
        raise ValueError("comparison reference package count is out of range")
    _constant(comparison, "referencePackageCount", len(reference_ids), label)

    reconstructed = {key: set(graph[key]) for key in shared}
    seen = set()
    has_extra_edges = False
    for row in _array(comparison["sharedPackageDifferences"], "sharedPackageDifferences"):
        _object(row, "shared package difference", ("packageId", "missingPrerequisites", "extraPrerequisites"))
        key = _text(row["packageId"], "packageId", _PACKAGE_ID)
        if key not in shared or key in seen:
            raise ValueError("comparison difference needs a unique shared package")
        seen.add(key)
        absent = set(_identifiers(row["missingPrerequisites"], "missingPrerequisites", _PACKAGE_ID))
        added = set(_identifiers(row["extraPrerequisites"], "extraPrerequisites", _PACKAGE_ID))
        deps = reconstructed[key]
        if not (absent or added) or absent & deps or not added.issubset(deps):
            raise ValueError("comparison differences contradict supplied prerequisites")
        reconstructed[key] = (deps - added) | absent
        has_extra_edges |= bool(added)
    for key, deps in reconstructed.items():
        if key in deps or not deps.issubset(reference_ids):
            raise ValueError("comparison produces unknown or self-referencing prerequisites")
    try:
        TopologicalSorter(reconstructed).prepare()
    except CycleError as exc:
        raise ValueError("comparison produces cyclic reference prerequisites") from exc
    # An excerpt cannot reconstruct outgoing edges of omitted packages.
    if not missing and _graph_sha256({k: sorted(v) for k, v in reconstructed.items()}) != reference_digest:
        raise ValueError("comparison differences do not reproduce the reference graph digest")
    matches = not (missing or extra or seen)
    _constant(comparison, "graphMatches", matches, label)
    if matches != (digest == reference_digest):
        raise ValueError("comparison graph digests contradict the declared differences")
    scope.update({
        "scope": "supplied_oce_register_comparison",
        "canonical_register_comparison_performed": True,
        "canonical_schedule_completeness": "complete" if matches else (
            "different" if extra or has_extra_edges else "partial"
        ),
        "register_comparison": comparison,
    })
    return scope


def read_schedule_comparison(path):
    if path is None:
        return None, b""
    comparison, raw = read_json_file(path, "OCE schedule comparison")
    if not isinstance(comparison, dict):
        raise ValueError("OCE schedule comparison must be an object")
    return comparison, raw


def validate_manifest(manifest, oce_result, *, source_sha256, comparison=None):
    """Return a deterministic validation report; all human acceptance remains false."""
    if not isinstance(source_sha256, str) or not _SHA256.fullmatch(source_sha256):
        raise ValueError("source_sha256 must be a lowercase SHA-256 digest")
    packages, gates, metadata = _validate_source(oce_result)
    document = _object(manifest, "aerial OCE manifest", ("schema", "scenario", "evidence"))
    _constant(document, "schema", MANIFEST_SCHEMA, "aerial OCE manifest")
    scenario = _text(document["scenario"], "scenario", _SCENARIO_ID)
    rows = _array(document["evidence"], "evidence", minimum=1)

    evidence = []
    evidence_ids = set()
    package_ids = set()
    for index, row in enumerate(rows):
        _object(
            row, f"evidence at index {index}",
            ("evidence_id", "package_id", "depends_on", "completed_minute", "evidence_minute"),
        )
        evidence_id = _text(row["evidence_id"], "evidence_id", _EVIDENCE_ID)
        package_id = _text(row["package_id"], "package_id", _PACKAGE_ID)
        if evidence_id in evidence_ids:
            raise ValueError(f"duplicate evidence ID: {evidence_id}")
        if package_id in package_ids:
            raise ValueError(f"duplicate evidence for OCE package: {package_id}")
        evidence_ids.add(evidence_id)
        package_ids.add(package_id)
        if package_id not in packages:
            raise ValueError(f"unknown OCE work package: {package_id}")
        dependencies = _identifiers(row["depends_on"], f"{evidence_id}.depends_on", _PACKAGE_ID)
        unknown = sorted(set(dependencies) - set(packages))
        if unknown:
            raise ValueError(f"{evidence_id} names unknown OCE dependencies: {', '.join(unknown)}")
        if set(dependencies) != set(packages[package_id]["dependencies"]):
            raise ValueError(f"{package_id} dependencies do not match the supplied OCE result")
        completed = _minute(row["completed_minute"], f"{evidence_id}.completed_minute")
        receipt = _minute(row["evidence_minute"], f"{evidence_id}.evidence_minute")
        if receipt < completed:
            raise ValueError(f"{evidence_id}.evidence_minute precedes completion")
        evidence.append({
            "evidence_id": evidence_id,
            "package_id": package_id,
            "depends_on": dependencies,
            "completed_minute": completed,
            "evidence_minute": receipt,
        })

    by_package = {row["package_id"]: row for row in evidence}
    for row in evidence:
        for dependency in row["depends_on"]:
            prior = by_package.get(dependency)
            if prior is not None and row["completed_minute"] < prior["completed_minute"]:
                raise ValueError(f"{row['evidence_id']} completes before prerequisite {dependency}")

    output_evidence = []
    for row in evidence:
        package = packages[row["package_id"]]
        output_evidence.append({
            **row,
            "oce_evidence_status": package["evidenceStatus"],
            "required_gates": [
                {"gate_id": gate_id, "status": gates[gate_id], "acceptance_performed": False}
                for gate_id in package["requiredGateIds"]
            ],
        })
    source = {"artifactSha256": source_sha256, **metadata}
    return {
        "schema": REPORT_SCHEMA,
        "scenario": scenario,
        "source": source,
        "dependency_scope": dependency_scope(packages, comparison),
        "evidence": output_evidence,
        "constructionAuthorized": False,
        "physicalValidationPerformed": False,
        "humanAcceptancePerformed": False,
        "surveyAcceptancePerformed": False,
        "constructionAcceptancePerformed": False,
        "specialistAcceptancePerformed": False,
        "notice": (
            "Offline synthetic reference validation only. Evidence presence or receipt does not resolve "
            "any BG human gate and does not imply survey, construction, or specialist acceptance."
        ),
    }


_DUPLICATE_KEY_PREFIX = "duplicate JSON object key: "


def _translate_strict_input_error(exc, *, label, maximum, parsing=False):
    """Map StrictInputError.kind onto legacy ValueError diagnostics for callers."""
    kind = exc.kind
    if kind == strict_inputs.KIND_SYMLINK:
        return ValueError(f"{label} must be a regular file")
    if kind == strict_inputs.KIND_SYMLINK_PARENT:
        return ValueError(f"{label} must be a regular file (symlinked parent component)")
    if kind == strict_inputs.KIND_NOT_REGULAR:
        return ValueError(f"{label} must be a regular file")
    if kind in (
        strict_inputs.KIND_MISSING,
        strict_inputs.KIND_PARENT_MISSING,
        strict_inputs.KIND_PARENT_NOT_DIR,
        strict_inputs.KIND_READ_ERROR,
        strict_inputs.KIND_PATH,
    ):
        return ValueError(f"{label} must be a readable regular file")
    if kind == strict_inputs.KIND_TOO_LARGE:
        return ValueError(f"{label} exceeds the {maximum}-byte input limit")
    if kind == strict_inputs.KIND_LIMIT:
        return ValueError(f"{label} input limit is invalid: {exc.reason}")
    if kind == strict_inputs.KIND_DUPLICATE_KEY:
        reason = exc.reason
        if reason.startswith(_DUPLICATE_KEY_PREFIX):
            raw_key = reason[len(_DUPLICATE_KEY_PREFIX):]
            try:
                key = ast.literal_eval(raw_key)
                if isinstance(key, str):
                    return ValueError(f"duplicate JSON key: {key}")
            except (SyntaxError, ValueError):
                pass
            return ValueError(f"duplicate JSON key: {raw_key}")
        return ValueError(f"duplicate JSON key: {reason}")
    if kind == strict_inputs.KIND_NONFINITE:
        return ValueError(exc.reason)
    if kind == strict_inputs.KIND_MEMORY and not parsing:
        return ValueError(f"{label} must be a readable regular file: {exc.reason}")
    if kind in (
        strict_inputs.KIND_UTF8,
        strict_inputs.KIND_MALFORMED,
        strict_inputs.KIND_INT_DIGITS,
        strict_inputs.KIND_TOO_DEEP,
        strict_inputs.KIND_WORK_CAP,
        strict_inputs.KIND_MEMORY,
    ):
        return ValueError(f"malformed {label} JSON: {exc.reason}")
    return ValueError(f"{label} could not be read strictly: {exc.reason}")


def read_json_file(path, label, maximum=MAX_JSON_BYTES):
    """Read one bounded regular non-symlink JSON file strictly via strict_inputs."""
    try:
        payload = strict_inputs.read_regular_file(path, max_bytes=maximum, label=label)
    except strict_inputs.StrictInputError as exc:
        raise _translate_strict_input_error(
            exc, label=label, maximum=maximum, parsing=False
        ) from exc
    try:
        data = strict_inputs.parse_strict_json(payload, path, max_bytes=maximum)
    except strict_inputs.StrictInputError as exc:
        raise _translate_strict_input_error(
            exc, label=label, maximum=maximum, parsing=True
        ) from exc
    return data, payload


def validate_files(manifest_path, oce_result_path, *, comparison_path=None):
    """Validate two explicit offline paths and hash the exact OCE source bytes."""
    result, result_bytes = read_json_file(oce_result_path, "OCE result", MAX_JSON_BYTES)
    manifest, _ = read_json_file(manifest_path, "aerial OCE manifest", MAX_JSON_BYTES)
    comparison, raw = read_schedule_comparison(comparison_path)
    report = validate_manifest(
        manifest, result, source_sha256=hashlib.sha256(result_bytes).hexdigest(), comparison=comparison,
    )
    if comparison is not None:
        report["source"]["scheduleComparisonSha256"] = hashlib.sha256(raw).hexdigest()
    return report


def main():
    parser = cli_hygiene.RedactingArgumentParser(
        description=__doc__, redact_roots=(Path(__file__).resolve().parent,)
    )
    parser.add_argument("--manifest", type=Path, required=True, help="Aerial OCE evidence manifest JSON")
    parser.add_argument("--oce-result", type=Path, required=True, help="Offline OCE result/export JSON")
    parser.add_argument("--schedule-comparison", type=Path, help="Optional OCE compare-bunker-schedule JSON")
    args = parser.parse_args()
    try:
        report = validate_files(args.manifest, args.oce_result, comparison_path=args.schedule_comparison)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

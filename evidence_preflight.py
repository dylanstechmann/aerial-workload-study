#!/usr/bin/env python3
"""Additive strict preflight for non-settlement evidence chains and PROVENANCE.md.

Extends the additive :mod:`strict_inputs` / :mod:`settlement_preflight` layer
without modifying any pinned module, pinned fixture, or existing preflight
receipt. Covers:

- ``handoffs-audit``: strict-fronts pinned ``audit.py`` across all four
  ``synthetic-aerial-handoffs/1`` fixtures plus ``handoffs.schema.json``,
  closing the Python 3.9 ``>4300``-digit integer, symlinked-parent, and
  structural work-cap gaps without mutating ``audit.py``.
- ``oce-survey-provenance``: strict-reads and validates the offline OCE
  evidence-handoff and synthetic survey-provenance chains.
- ``domain-gap-rollup``: strict-reads and validates the gap-cluster,
  gap-spread, farm-gap, and habitat-site provenance chains through
  ``domain_survey_evidence.py``, ``domain_rollup_v2.py``, ``audit.py``, and
  ``review_decision.py``.
- ``sensitivity-sweep-parity``: strict-reads ``handoffs.json`` and the
  ``settlement-007`` dispatch audit and verifies deterministic
  ``sensitivity_sweep.py`` invariants and baseline parity without mutating any
  input.
- ``provenance-manifest``: strictly parses ``examples/PROVENANCE.md``, enforces
  regular non-symlink disk presence, exact byte count, and SHA-256 for every
  documented file (24 files), and verifies every documented embedded JSON
  digest (``receipt_sha256``, ``trace_sha256``, ``gpx_sha256``,
  ``evidence_sha256``; 14 digests).

Relative ``--input ROLE=PATH`` paths resolve against ``--repo-root`` (default:
the directory containing this script). ``--out`` resolves against the current
working directory.

Usage:
    python3 -B evidence_preflight.py preflight --chain handoffs-audit \
        --out /tmp/handoffs-audit.json
    python3 -B evidence_preflight.py preflight --chain provenance-manifest \
        --repo-root . --out /tmp/provenance-manifest.json
    python3 -B evidence_preflight.py check
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import sys
from typing import Any

import settlement_preflight as sp
import strict_inputs

SCHEMA = "synthetic-aerial-evidence-preflight/1"
GENERATOR_NAME = "evidence_preflight.py"
GENERATOR_VERSION = "1"
MAX_ERROR_CHARS = sp.MAX_ERROR_CHARS
MAX_ERROR_TEXT_BYTES = sp.MAX_ERROR_TEXT_BYTES
MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR
CANONICAL_DIR = REPO_ROOT / "examples" / "evidence-preflight"

CHECK_PASS = sp.CHECK_PASS
CHECK_FAIL = sp.CHECK_FAIL
CHECK_NOT_EVALUATED = sp.CHECK_NOT_EVALUATED

CHECK_KEYS = (
    "strict_regular_file",
    "no_symlink_parent",
    "byte_cap",
    "utf8",
    "duplicate_keys",
    "nonfinite_numbers",
    "work_cap",
    "schema",
    "identity_pins",
    "module_pins",
    "generator_hash",
    "chain_validator",
    "safety_invariants",
)

FAIL_CLOSED_FLAGS = dict(sp.FAIL_CLOSED_FLAGS)

NOTES = (
    "additive strict preflight for non-settlement evidence chains and examples/PROVENANCE.md",
    "pinned modules, fixtures, settlement preflights, and existing canonical receipts are not replaced or modified",
    "fronts pinned audit.py and downstream adapters with strict_inputs.py across Python 3.9-3.13",
    "synthetic offline bookkeeping only; no physical, flight, robot, site, or gate authorization",
    "a valid receipt still requires human review",
)

UNRESOLVED_BG_GATES = tuple(f"BG-{index:03d}" for index in range(1, 16))
FORBIDDEN_PRIVACY_KEYS = frozenset(
    {
        "lat",
        "lon",
        "latitude",
        "longitude",
        "coordinates",
        "gps",
        "route",
        "ticks",
        "gpx_path",
        "skipped_indices",
        "gap_locations",
        "timestamp",
        "recorded_at",
    }
)
HOST_WORKSPACE_MARKER = "/" + "workspace/"

EMBEDDED_DIGEST_FIELDS = frozenset(
    {"receipt_sha256", "trace_sha256", "gpx_sha256", "evidence_sha256"}
)
MIN_PROVENANCE_FILES = 24
MIN_PROVENANCE_EMBEDDED_DIGESTS = 14

PINNED_MODULES: dict[str, tuple[int, str]] = {
    "audit.py": (
        12753,
        "1215291d59246ae0bd3174f878d97637408393121060479019415fe87e947225",
    ),
    "batch_domain_rollup.py": (
        25733,
        "0ef4aef4a57f4595574a909572ae11377c13d2ca4a80c3b1197867c266806ae9",
    ),
    "domain_survey_evidence.py": (
        42522,
        "5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6",
    ),
    "review_decision.py": (
        6169,
        "eb3f316595886d786b7194241051a8cd7715a79fbc4ef2a0ac4d15abed6967a5",
    ),
}

FIXTURE_PINS: dict[str, tuple[int, str]] = {
    "handoffs.json": (
        1171,
        "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d",
    ),
    "examples/multi-job-retrieval-handoffs.json": (
        1313,
        "984340cd386754326bc0af14088ee6b63c0e3182a5402a29ec9f19735d24c017",
    ),
    "examples/survey-evidence.json": (
        856,
        "e75cb33acd935201ad55d92549a81b07e7c70f14111c198fe1cb1ad7e2efe973",
    ),
    "examples/gap-cluster-survey-evidence.json": (
        899,
        "8e1a7d93c2b33570716592b3aa51d5b6cccce7fc74b455b79cebf658b1e4e0d9",
    ),
    "examples/gap-cluster-survey-coverage.json": (
        599,
        "ae0b659645cc84030d68ba22775e138fb060412c4b024171b0a2c0a7c6fba6bb",
    ),
    "examples/gap-spread-survey-evidence.json": (
        897,
        "cd92b0bed37caa34e2c9cd0034b44c1769cd50543ff6b0cc993d1f7dad9a9761",
    ),
    "examples/gap-spread-survey-coverage.json": (
        598,
        "b7634960e11e7c29a4115c3234378e21ca481f3a2551734032075a3b322494d2",
    ),
    "examples/oce-humanoid-work-packages.json": (
        3332,
        "b4b8119c8b09d721f995f27025eee2ca2bbf50a1204f0baa592670a067976c9c",
    ),
    "examples/farm-gap-survey-evidence.json": (
        913,
        "0134ab87d1b94af3bc8bea17ec35553b22109ea71d2fba404b421cc04d6ef140",
    ),
    "examples/farm-gap-survey-coverage.json": (
        594,
        "3a174f6f03de6bc2136bc0c5303ddb0f687f6806afbe74a9af5f1df014228971",
    ),
    "examples/agriculture-yard-target.json": (
        642,
        "c3bff86b683f883b976bb1c0162c052504aae85e3ce036b5e9ddc1384518cffc",
    ),
    "examples/habitat-orbital-resource-exploration.json": (
        1127,
        "7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc",
    ),
    "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json": (
        43824,
        "f4b799e715b43a8cdef79fc6171737552a27a78e4d913bdef33d8757844ae4d9",
    ),
}

CHAINS: dict[str, dict[str, Any]] = {
    "handoffs-audit": {
        "inputs": {
            "handoffs": "handoffs.json",
            "handoffs_dependencies": "handoffs-with-dependencies.json",
            "handoffs_delayed": "handoffs-with-delayed-evidence.json",
            "multi_job_retrieval": "examples/multi-job-retrieval-handoffs.json",
            "handoffs_schema": "handoffs.schema.json",
        },
        "pinned_modules": ("audit.py",),
        "input_kind": "json",
    },
    "oce-survey-provenance": {
        "inputs": {
            "oce_manifest": "aerial-oce-evidence.json",
            "oce_result": "oce-result-fixture.json",
            "survey_manifest": "examples/survey-evidence.json",
            "oce_survey_result": "oce-result-survey-fixture.json",
        },
        "pinned_modules": (),
        "input_kind": "json",
    },
    "domain-gap-rollup": {
        "inputs": {
            "gap_cluster_evidence": "examples/gap-cluster-survey-evidence.json",
            "gap_cluster_coverage": "examples/gap-cluster-survey-coverage.json",
            "gap_spread_evidence": "examples/gap-spread-survey-evidence.json",
            "gap_spread_coverage": "examples/gap-spread-survey-coverage.json",
            "oce_humanoid_target": "examples/oce-humanoid-work-packages.json",
            "farm_gap_evidence": "examples/farm-gap-survey-evidence.json",
            "farm_gap_coverage": "examples/farm-gap-survey-coverage.json",
            "agriculture_yard_target": "examples/agriculture-yard-target.json",
            "survey_evidence": "examples/survey-evidence.json",
            "habitat_target": "examples/habitat-orbital-resource-exploration.json",
        },
        "pinned_modules": (
            "audit.py",
            "batch_domain_rollup.py",
            "domain_survey_evidence.py",
            "review_decision.py",
        ),
        "input_kind": "json",
    },
    "sensitivity-sweep-parity": {
        "inputs": {
            "handoffs": "handoffs.json",
            "settlement_007_audit": "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json",
        },
        "pinned_modules": ("audit.py",),
        "input_kind": "json",
    },
    "provenance-manifest": {
        "inputs": {
            "provenance_doc": "examples/PROVENANCE.md",
        },
        "pinned_modules": (),
        "input_kind": "markdown",
    },
}

_HEX64_ANY_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_TABLE_ROW_RE = re.compile(
    r"^\|\s*`([^`]+)`\s*\|\s*([0-9]+)\s*\|\s*`([^`]+)`\s*\|$"
)
_TABLE_SEP_RE = re.compile(r"^\|\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|$")
_TABLE_HEADER_RE = re.compile(r"^\|\s*Vendored path\s*\|\s*Bytes\s*\|\s*SHA-256\s*\|$")
_BULLET_FILE_RE = re.compile(r"^-\s+`([^`]+\.json)`\s*\(([^)]*)\)")
_PARA_EXAMPLE_FILE_RE = re.compile(r"^`(examples/[^`]+\.json)`\s*\(([^)]*)\)")
_PARA_LOCAL_FILE_RE = re.compile(r"^`([a-z0-9][a-z0-9._-]*\.json)`\s+is\s+a\s+vendored\b")
_BYTES_TOKEN_RE = re.compile(r"(?:^|[\s(,])(-?[0-9]+)\s+bytes\b")
_ASCII_INT_RE = re.compile(r"-?[0-9]+")
_ASCII_UINT_RE = re.compile(r"[0-9]+")
_MAX_DECLARED_BYTES_DIGITS = 18
_FILE_SIZE_BULLET_RE = re.compile(r"^\s*-\s+File size:\s*(\S+)\s+bytes\s*$")
_SHA_BULLET_INLINE_RE = re.compile(r"^\s*-\s+SHA-256(?:\s+of\s+[^:]+)?:\s*`([^`]+)`\s*$")
_SHA_BULLET_NEXT_RE = re.compile(r"^\s*-\s+SHA-256(?:\s+of\s+[^:]+)?:\s*$")
_EMBEDDED_INLINE_RE = re.compile(r"^\s*-\s+Embedded\s+`([^`]+)`:\s*`([^`]+)`\s*$")
_EMBEDDED_NEXT_RE = re.compile(r"^\s*-\s+Embedded\s+`([^`]+)`:\s*$")
_INDENTED_BACKTICK_RE = re.compile(r"^\s+`([^`]+)`\s*$")

_module_cache: dict[str, Any] = {}


class UsageError(ValueError):
    """A CLI usage, input-override, or repo-root problem."""


def _load_repo_module(filename: str) -> Any:
    """Import an in-repo module anchored at MODULE_DIR, never from an arbitrary repo root."""
    cached = _module_cache.get(filename)
    if cached is not None:
        return cached
    path = MODULE_DIR / filename
    module_name = f"_evidence_preflight_{filename[:-3]}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module {path}")
    module_dir_str = str(MODULE_DIR)
    added_path = False
    if not sys.path or sys.path[0] != module_dir_str:
        sys.path.insert(0, module_dir_str)
        added_path = True
    try:
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        if added_path and sys.path and sys.path[0] == module_dir_str:
            sys.path.pop(0)
    _module_cache[filename] = module
    return module


def _safe_display_path(path: Path, repo_root: Path) -> str:
    try:
        return sp._repo_relative(path, repo_root)
    except ValueError:
        return repr(str(path))


def _canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def _exact_int_equal(left: Any, right: Any) -> bool:
    return type(left) is int and type(right) is int and left == right


def _exact_number_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return False
    if not isinstance(left, (int, float)) or not isinstance(right, (int, float)):
        return False
    return left == right


def _resolve_repo_root(value: str | None) -> Path:
    try:
        root = Path(value) if value else REPO_ROOT
        if not root.is_dir():
            raise UsageError(f"--repo-root is not a directory: {root}")
        return root.resolve()
    except UsageError:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise UsageError(f"--repo-root is not usable: {exc}") from exc


def _resolve_input(value: str, repo_root: Path) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = repo_root / path
    return path


def _parse_input_overrides(
    chain: str, raw_overrides: list[str]
) -> dict[str, str]:
    valid_roles = set(CHAINS[chain]["inputs"])
    overrides: dict[str, str] = {}
    for entry in raw_overrides:
        if "=" not in entry:
            raise UsageError(f"--input must use ROLE=PATH format, got {entry!r}")
        role, path_value = entry.split("=", 1)
        if not role or not path_value:
            raise UsageError(f"--input ROLE and PATH must both be nonempty, got {entry!r}")
        if role not in valid_roles:
            raise UsageError(
                f"--input role {role!r} is not valid for chain {chain!r} "
                f"(choose from {', '.join(sorted(valid_roles))})"
            )
        if role in overrides:
            raise UsageError(f"--input role {role!r} was supplied more than once")
        overrides[role] = path_value
    return overrides


def _try_load_json(
    path: Path, *, label: str, displayed_path: str, errors: list[str]
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "obj": None,
        "raw": b"",
        "sha256": None,
        "ok_read": False,
        "ok_parse": False,
        "read_kind": None,
        "parse_kind": None,
        "hash_failed": False,
    }
    try:
        result["raw"] = strict_inputs.read_regular_file(
            path, max_bytes=strict_inputs.MAX_INPUT_BYTES, label=label
        )
    except strict_inputs.StrictInputError as exc:
        errors.append(f"{label} {displayed_path}: {exc.reason}")
        result["read_kind"] = exc.kind
        return result
    except MemoryError:
        errors.append(f"{label} {displayed_path}: out of memory while reading")
        result["read_kind"] = strict_inputs.KIND_MEMORY
        return result
    result["ok_read"] = True
    result["sha256"] = sp._sha256(result["raw"])
    if result["sha256"] is None:
        result["hash_failed"] = True
        errors.append(f"{label} {displayed_path}: out of memory while hashing")
    try:
        result["obj"] = strict_inputs.parse_strict_json(result["raw"], displayed_path)
    except strict_inputs.StrictInputError as exc:
        errors.append(f"{label} {displayed_path}: {exc.reason}")
        result["parse_kind"] = exc.kind
        return result
    except MemoryError:
        errors.append(f"{label} {displayed_path}: out of memory while parsing JSON")
        result["parse_kind"] = strict_inputs.KIND_MEMORY
        return result
    except RecursionError:
        errors.append(
            f"{label} {displayed_path}: malformed JSON: nesting exceeds the parser recursion limit"
        )
        result["parse_kind"] = strict_inputs.KIND_TOO_DEEP
        return result
    result["ok_parse"] = True
    return result


def _try_load_text(
    path: Path, *, label: str, displayed_path: str, errors: list[str]
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "text": None,
        "raw": b"",
        "sha256": None,
        "ok_read": False,
        "ok_parse": False,
        "read_kind": None,
        "parse_kind": None,
        "hash_failed": False,
    }
    try:
        result["raw"] = strict_inputs.read_regular_file(
            path, max_bytes=strict_inputs.MAX_INPUT_BYTES, label=label
        )
    except strict_inputs.StrictInputError as exc:
        errors.append(f"{label} {displayed_path}: {exc.reason}")
        result["read_kind"] = exc.kind
        return result
    except MemoryError:
        errors.append(f"{label} {displayed_path}: out of memory while reading")
        result["read_kind"] = strict_inputs.KIND_MEMORY
        return result
    result["ok_read"] = True
    result["sha256"] = sp._sha256(result["raw"])
    if result["sha256"] is None:
        result["hash_failed"] = True
        errors.append(f"{label} {displayed_path}: out of memory while hashing")
    try:
        result["text"] = result["raw"].decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"{label} {displayed_path}: invalid UTF-8: {exc}")
        result["parse_kind"] = strict_inputs.KIND_UTF8
        return result
    except MemoryError:
        errors.append(f"{label} {displayed_path}: out of memory while decoding UTF-8")
        result["parse_kind"] = strict_inputs.KIND_MEMORY
        return result
    result["ok_parse"] = True
    return result


def _verify_module_pins(
    module_names: tuple[str, ...], checks: dict[str, str], errors: list[str]
) -> tuple[dict[str, dict[str, Any]], int, int]:
    info_map: dict[str, dict[str, Any]] = {}
    failures = 0
    for name in sorted(module_names):
        expected_bytes, expected_sha = PINNED_MODULES[name]
        entry: dict[str, Any] = {
            "bytes": None,
            "sha256": None,
            "pinned_bytes": expected_bytes,
            "pinned_sha256": expected_sha,
        }
        info_map[name] = entry
        try:
            raw = strict_inputs.read_regular_file(
                MODULE_DIR / name, max_bytes=expected_bytes, label="pinned module"
            )
        except strict_inputs.StrictInputError as exc:
            failures += 1
            errors.append(f"module {name}: {exc.reason}")
            continue
        except MemoryError:
            failures += 1
            errors.append(f"module {name}: out of memory while reading")
            continue
        entry["bytes"] = len(raw)
        entry["sha256"] = sp._sha256(raw)
        if entry["sha256"] is None:
            failures += 1
            errors.append(f"module {name}: out of memory while hashing")
            continue
        if len(raw) != expected_bytes:
            failures += 1
            errors.append(
                f"module {name}: byte mismatch (expected {expected_bytes}, found {len(raw)})"
            )
            continue
        if entry["sha256"] != expected_sha:
            failures += 1
            errors.append(
                f"module {name}: sha256 mismatch (expected {expected_sha}, found {entry['sha256']})"
            )
    checks["module_pins"] = CHECK_FAIL if failures else CHECK_PASS
    return info_map, len(module_names), failures


def _walk_privacy_hygiene(obj: Any, label: str, errors: list[str]) -> None:
    stack: list[Any] = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                if isinstance(key, str):
                    if key in FORBIDDEN_PRIVACY_KEYS:
                        errors.append(f"safety {label}: forbidden privacy key {key!r}")
                    if HOST_WORKSPACE_MARKER in key:
                        errors.append(f"safety {label}: host workspace path leaked in key")
                stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)
        elif isinstance(current, str):
            if HOST_WORKSPACE_MARKER in current:
                errors.append(f"safety {label}: host workspace path leaked in string")


def _check_json_input_stages(
    loaded: dict[str, dict[str, Any]], checks: dict[str, str]
) -> list[str]:
    read_kinds = [r["read_kind"] for r in loaded.values() if r["read_kind"]]
    parse_kinds = [r["parse_kind"] for r in loaded.values() if r["parse_kind"]]
    hash_failed = any(r["hash_failed"] for r in loaded.values())

    if read_kinds or hash_failed:
        checks["strict_regular_file"] = CHECK_FAIL
    else:
        checks["strict_regular_file"] = CHECK_PASS

    if strict_inputs.KIND_SYMLINK_PARENT in read_kinds:
        checks["no_symlink_parent"] = CHECK_FAIL
    elif (
        strict_inputs.KIND_PATH in read_kinds
        or strict_inputs.KIND_PARENT_MISSING in read_kinds
    ):
        pass
    else:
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
        fail_kinds=(
            strict_inputs.KIND_TOO_DEEP,
            strict_inputs.KIND_WORK_CAP,
            strict_inputs.KIND_MEMORY,
        ),
        ok_when_all_parsed=True,
    )
    return read_kinds


def _verify_fixture_identity_pins(
    chain: str,
    loaded: dict[str, dict[str, Any]],
    displays: dict[str, str],
    checks: dict[str, str],
    errors: list[str],
) -> tuple[int, int]:
    pin_count = 0
    pin_failures = 0
    for role, default_rel in sorted(CHAINS[chain]["inputs"].items()):
        pin = FIXTURE_PINS.get(default_rel)
        if pin is None:
            continue
        pin_count += 1
        expected_bytes, expected_sha = pin
        record = loaded[role]
        display = displays[role]
        if not record["ok_read"] or record["sha256"] is None:
            pin_failures += 1
            errors.append(f"identity {role} ({display}): file bytes unavailable for pin check")
            continue
        actual_bytes = len(record["raw"])
        if actual_bytes != expected_bytes:
            pin_failures += 1
            errors.append(
                f"identity {role} ({display}): byte mismatch "
                f"(expected {expected_bytes}, found {actual_bytes})"
            )
            continue
        if record["sha256"] != expected_sha:
            pin_failures += 1
            errors.append(
                f"identity {role} ({display}): sha256 mismatch "
                f"(expected {expected_sha}, found {record['sha256']})"
            )
    checks["identity_pins"] = CHECK_FAIL if pin_failures else CHECK_PASS
    return pin_count, pin_failures


def _evaluate_handoffs_audit(
    loaded: dict[str, dict[str, Any]],
    displays: dict[str, str],
    checks: dict[str, str],
    errors: list[str],
) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    all_parsed = all(r["ok_parse"] for r in loaded.values())
    if not all_parsed:
        return summary

    handoff_roles = (
        "handoffs",
        "handoffs_dependencies",
        "handoffs_delayed",
        "multi_job_retrieval",
    )
    schema_failed = False
    for role in handoff_roles:
        obj = loaded[role]["obj"]
        if not isinstance(obj, dict):
            schema_failed = True
            errors.append(f"{role} {displays[role]}: root must be a JSON object")
        elif obj.get("schema") != "synthetic-aerial-handoffs/1":
            schema_failed = True
            errors.append(
                f"{role} {displays[role]}: schema must be 'synthetic-aerial-handoffs/1'"
            )

    schema_obj = loaded["handoffs_schema"]["obj"]
    if not isinstance(schema_obj, dict):
        schema_failed = True
        errors.append(
            f"handoffs_schema {displays['handoffs_schema']}: root must be a JSON object"
        )
    else:
        if schema_obj.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            schema_failed = True
            errors.append("handoffs_schema: $schema must be JSON Schema draft 2020-12")
        schema_id = schema_obj.get("$id")
        if not isinstance(schema_id, str) or "/synthetic-aerial-handoffs/1/" not in schema_id:
            schema_failed = True
            errors.append(
                "handoffs_schema: $id must reference '/synthetic-aerial-handoffs/1/'"
            )
        props = schema_obj.get("properties")
        schema_const = (
            props.get("schema", {}).get("const")
            if isinstance(props, dict) and isinstance(props.get("schema"), dict)
            else None
        )
        if schema_const != "synthetic-aerial-handoffs/1":
            schema_failed = True
            errors.append(
                "handoffs_schema: properties.schema.const must be 'synthetic-aerial-handoffs/1'"
            )
        if schema_obj.get("additionalProperties") is not False:
            schema_failed = True
            errors.append("handoffs_schema: additionalProperties must be false")
        if schema_obj.get("required") != ["schema", "scenarios"]:
            schema_failed = True
            errors.append("handoffs_schema: required must be ['schema', 'scenarios']")
        defs = schema_obj.get("$defs")
        required_defs = {"identifier", "minute", "scenario", "job", "handoff"}
        if not isinstance(defs, dict) or not required_defs.issubset(defs.keys()):
            schema_failed = True
            errors.append("handoffs_schema: $defs missing required handoff definitions")
    checks["schema"] = CHECK_FAIL if schema_failed else CHECK_PASS

    if checks["module_pins"] != CHECK_PASS or any(
        not isinstance(loaded[role]["obj"], dict) for role in loaded
    ):
        return summary

    try:
        audit_mod = _load_repo_module("audit.py")
    except (ImportError, OSError, SyntaxError, ValueError, AttributeError) as exc:
        checks["module_pins"] = CHECK_FAIL
        errors.append(f"module audit.py: import failed: {exc}")
        return summary

    chain_errors: list[str] = []
    safety_errors: list[str] = []
    if isinstance(schema_obj, dict) and isinstance(schema_obj.get("$defs"), dict):
        minute_def = schema_obj["$defs"].get("minute")
        if (
            not isinstance(minute_def, dict)
            or minute_def.get("type") != "integer"
            or not _exact_int_equal(minute_def.get("minimum"), 0)
            or not _exact_int_equal(minute_def.get("maximum"), audit_mod.MAX_MINUTE)
        ):
            chain_errors.append(
                f"handoffs_schema: $defs.minute bounds must match audit.MAX_MINUTE ({audit_mod.MAX_MINUTE})"
            )

    audited_counts: dict[str, int] = {}
    valid_roles: set[str] = set()
    for role in handoff_roles:
        doc = loaded[role]["obj"]
        try:
            audit_mod.validate_document(doc)
            reports = audit_mod.audit_document(doc)
            audited_counts[role] = sum(item["job_count"] for item in reports)
            valid_roles.add(role)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            chain_errors.append(f"{role} {displays[role]}: audit validation failed: {exc}")
        except (MemoryError, RecursionError) as exc:
            checks["work_cap"] = CHECK_FAIL
            chain_errors.append(
                f"{role} {displays[role]}: audit exhausted resources: {type(exc).__name__}"
            )

    safety_checks_completed = 0
    expected_safety_checks = 2  # handoffs snapshot + multi_job_retrieval non-auto-clear

    if "handoffs" in valid_roles:
        try:
            base_50 = {
                r["scenario"]: r
                for r in audit_mod.audit_document(loaded["handoffs"]["obj"], as_of=50)
            }
            if "last-mile-delivery" not in base_50 or base_50["last-mile-delivery"][
                "review_queue"
            ] != ["parcel-02", "parcel-03"]:
                safety_errors.append(
                    "handoffs: as_of=50 last-mile-delivery review_queue did not preserve unconfirmed/overdue items"
                )
            safety_checks_completed += 1
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            chain_errors.append(f"handoffs behavioral check failed: {exc}")
        except (MemoryError, RecursionError) as exc:
            checks["work_cap"] = CHECK_FAIL
            chain_errors.append(f"handoffs behavioral check exhausted resources: {type(exc).__name__}")

    if "handoffs_dependencies" in valid_roles:
        try:
            deps_46 = {
                r["scenario"]: r
                for r in audit_mod.audit_document(
                    loaded["handoffs_dependencies"]["obj"], as_of=46
                )
            }
            deps_55 = {
                r["scenario"]: r
                for r in audit_mod.audit_document(
                    loaded["handoffs_dependencies"]["obj"], as_of=55
                )
            }
            ci_46_reasons = {
                item["reason"]
                for item in deps_46.get("construction-imagery", {}).get("dependency_issues", [])
            }
            ci_55_reasons = {
                item["reason"]
                for item in deps_55.get("construction-imagery", {}).get("dependency_issues", [])
            }
            lm_55_reasons = {
                item["reason"]
                for item in deps_55.get("last-mile-delivery", {}).get("dependency_issues", [])
            }
            if "missing_prerequisite_handoff" not in ci_46_reasons:
                chain_errors.append(
                    "handoffs_dependencies: expected missing_prerequisite_handoff at as_of=46"
                )
            if "handoff_before_prerequisite" not in ci_55_reasons:
                chain_errors.append(
                    "handoffs_dependencies: expected handoff_before_prerequisite at as_of=55"
                )
            if "unconfirmed_prerequisite" not in lm_55_reasons:
                chain_errors.append(
                    "handoffs_dependencies: expected unconfirmed_prerequisite at as_of=55"
                )
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            chain_errors.append(f"handoffs_dependencies behavioral check failed: {exc}")
        except (MemoryError, RecursionError) as exc:
            checks["work_cap"] = CHECK_FAIL
            chain_errors.append(
                f"handoffs_dependencies behavioral check exhausted resources: {type(exc).__name__}"
            )

    if "handoffs_delayed" in valid_roles:
        try:
            del_41 = audit_mod.audit_document(loaded["handoffs_delayed"]["obj"], as_of=41)[0]
            del_42 = audit_mod.audit_document(loaded["handoffs_delayed"]["obj"], as_of=42)[0]
            delta = audit_mod.review_queue_changes(
                del_41["review_queue"], del_42["review_queue"]
            )
            if del_41["review_queue"] != ["depot-transfer", "recipient-delivery"]:
                chain_errors.append(
                    "handoffs_delayed: expected both jobs queued at as_of=41 before receipt"
                )
            if del_42["review_queue"] != [] or delta["cleared"] != [
                "depot-transfer",
                "recipient-delivery",
            ]:
                chain_errors.append(
                    "handoffs_delayed: expected both jobs cleared at as_of=42 upon receipt"
                )
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            chain_errors.append(f"handoffs_delayed behavioral check failed: {exc}")
        except (MemoryError, RecursionError) as exc:
            checks["work_cap"] = CHECK_FAIL
            chain_errors.append(
                f"handoffs_delayed behavioral check exhausted resources: {type(exc).__name__}"
            )

    if "multi_job_retrieval" in valid_roles:
        try:
            ret_60 = audit_mod.audit_document(loaded["multi_job_retrieval"]["obj"], as_of=60)[0]
            expected_ret = ["retrieval-01", "retrieval-02", "retrieval-03", "retrieval-04"]
            if ret_60["review_queue"] != expected_ret:
                safety_errors.append(
                    "multi_job_retrieval: all 4 unconfirmed jobs must remain in review_queue at as_of=60"
                )
            if any(
                job["status"] != "unconfirmed" or job["evidence_recorded"] is not False
                for job in ret_60["jobs"]
            ):
                safety_errors.append(
                    "multi_job_retrieval: every job must stay unconfirmed with evidence_recorded=false"
                )
            if len(ret_60.get("dependency_issues", [])) != 3:
                chain_errors.append(
                    "multi_job_retrieval: expected 3 unconfirmed_prerequisite dependency issues"
                )
            safety_checks_completed += 1
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            chain_errors.append(f"multi_job_retrieval behavioral check failed: {exc}")
        except (MemoryError, RecursionError) as exc:
            checks["work_cap"] = CHECK_FAIL
            chain_errors.append(
                f"multi_job_retrieval behavioral check exhausted resources: {type(exc).__name__}"
            )

    for role, record in sorted(loaded.items()):
        _walk_privacy_hygiene(record["obj"], role, safety_errors)

    errors.extend(chain_errors)
    errors.extend(safety_errors)
    checks["chain_validator"] = CHECK_FAIL if chain_errors else CHECK_PASS
    if safety_errors:
        checks["safety_invariants"] = CHECK_FAIL
    elif len(valid_roles) == len(handoff_roles) and safety_checks_completed == expected_safety_checks:
        checks["safety_invariants"] = CHECK_PASS
    summary = {
        "audited_documents": len(audited_counts),
        "jobs_by_document": audited_counts,
        "schema_aligned_with_audit": checks["chain_validator"] == CHECK_PASS,
    }
    return summary


def _evaluate_oce_survey_provenance(
    loaded: dict[str, dict[str, Any]],
    displays: dict[str, str],
    checks: dict[str, str],
    errors: list[str],
) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    if not all(r["ok_parse"] for r in loaded.values()):
        return summary

    schema_failed = False
    oce_manifest = loaded["oce_manifest"]["obj"]
    oce_result = loaded["oce_result"]["obj"]
    survey_manifest = loaded["survey_manifest"]["obj"]
    oce_survey_result = loaded["oce_survey_result"]["obj"]

    for role, obj in (
        ("oce_manifest", oce_manifest),
        ("oce_result", oce_result),
        ("survey_manifest", survey_manifest),
        ("oce_survey_result", oce_survey_result),
    ):
        if not isinstance(obj, dict):
            schema_failed = True
            errors.append(f"{role} {displays[role]}: root must be a JSON object")

    if isinstance(oce_manifest, dict) and oce_manifest.get("schema") != "synthetic-aerial-oce-evidence/1":
        schema_failed = True
        errors.append("oce_manifest: schema must be 'synthetic-aerial-oce-evidence/1'")
    if (
        isinstance(survey_manifest, dict)
        and survey_manifest.get("schema") != "follow-me-synthetic-survey-evidence/1"
    ):
        schema_failed = True
        errors.append("survey_manifest: schema must be 'follow-me-synthetic-survey-evidence/1'")
    for role, obj in (("oce_result", oce_result), ("oce_survey_result", oce_survey_result)):
        if isinstance(obj, dict):
            eh = obj.get("evidenceHandoff")
            if obj.get("schemaVersion") != "1.0.0" or (
                not isinstance(eh, dict) or eh.get("schemaVersion") != "1.0.0"
            ):
                schema_failed = True
                errors.append(
                    f"{role}: schemaVersion and evidenceHandoff.schemaVersion must be '1.0.0'"
                )
    checks["schema"] = CHECK_FAIL if schema_failed else CHECK_PASS

    if any(not isinstance(loaded[role]["obj"], dict) for role in loaded):
        return summary

    try:
        oce_mod = _load_repo_module("oce_evidence.py")
        survey_mod = _load_repo_module("survey_evidence.py")
    except (ImportError, OSError, SyntaxError, ValueError, AttributeError) as exc:
        checks["chain_validator"] = CHECK_FAIL
        errors.append(f"oce/survey module import failed: {exc}")
        return summary

    chain_errors: list[str] = []
    safety_errors: list[str] = []
    oce_report: dict[str, Any] | None = None
    survey_report: dict[str, Any] | None = None

    if loaded["oce_result"]["sha256"] is not None:
        try:
            oce_report = oce_mod.validate_manifest(
                oce_manifest,
                oce_result,
                source_sha256=loaded["oce_result"]["sha256"],
            )
            if oce_report.get("schema") != oce_mod.REPORT_SCHEMA:
                chain_errors.append(f"oce_evidence: unexpected report schema {oce_report.get('schema')!r}")
            if oce_report.get("source", {}).get("artifactSha256") != loaded["oce_result"]["sha256"]:
                chain_errors.append("oce_evidence: source.artifactSha256 mismatch")
            _canonical_json_bytes(oce_report)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            chain_errors.append(f"oce_evidence.validate_manifest failed: {exc}")
        except (MemoryError, RecursionError) as exc:
            checks["work_cap"] = CHECK_FAIL
            chain_errors.append(f"oce_evidence exhausted resources: {type(exc).__name__}")
    else:
        chain_errors.append("oce_evidence: inputs unavailable for validation")

    if (
        loaded["survey_manifest"]["sha256"] is not None
        and loaded["oce_survey_result"]["sha256"] is not None
    ):
        try:
            survey_report = survey_mod.validate_manifest(
                survey_manifest,
                oce_survey_result,
                manifest_sha256=loaded["survey_manifest"]["sha256"],
                oce_result_sha256=loaded["oce_survey_result"]["sha256"],
            )
            if survey_report.get("schema") != survey_mod.REPORT_SCHEMA:
                chain_errors.append(
                    f"survey_evidence: unexpected report schema {survey_report.get('schema')!r}"
                )
            if (
                survey_report.get("source", {}).get("manifestSha256")
                != loaded["survey_manifest"]["sha256"]
            ):
                chain_errors.append("survey_evidence: source.manifestSha256 mismatch")
            if (
                survey_report.get("source", {}).get("oceResultSha256")
                != loaded["oce_survey_result"]["sha256"]
            ):
                chain_errors.append("survey_evidence: source.oceResultSha256 mismatch")
            pkg_ids = [row.get("package_id") for row in survey_report.get("evidence", [])]
            if pkg_ids != list(survey_mod.PROVENANCE_PACKAGES):
                chain_errors.append(
                    f"survey_evidence: expected provenance packages {list(survey_mod.PROVENANCE_PACKAGES)!r}"
                )
            _canonical_json_bytes(survey_report)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            chain_errors.append(f"survey_evidence.validate_manifest failed: {exc}")
        except (MemoryError, RecursionError) as exc:
            checks["work_cap"] = CHECK_FAIL
            chain_errors.append(f"survey_evidence exhausted resources: {type(exc).__name__}")
    else:
        chain_errors.append("survey_evidence: inputs unavailable for validation")

    for report_name, report in (("oce_report", oce_report), ("survey_report", survey_report)):
        if report is None:
            continue
        for false_flag in (
            "constructionAuthorized",
            "physicalValidationPerformed",
            "humanAcceptancePerformed",
            "surveyAcceptancePerformed",
            "constructionAcceptancePerformed",
            "specialistAcceptancePerformed",
        ):
            if report.get(false_flag) is not False:
                safety_errors.append(f"{report_name}: {false_flag} must be false")
        if (
            report.get("dependency_scope", {}).get("canonical_schedule_completeness")
            != "unverified"
        ):
            safety_errors.append(
                f"{report_name}: canonical_schedule_completeness must be 'unverified' without register comparison"
            )
        for ev in report.get("evidence", []):
            for gate in ev.get("required_gates", []):
                if gate.get("status") != "UNRESOLVED" or gate.get("acceptance_performed") is not False:
                    safety_errors.append(
                        f"{report_name}: required gate {gate.get('gate_id')!r} must remain UNRESOLVED"
                    )

    if survey_report is not None:
        if survey_report.get("gateStatusChanged") is not False:
            safety_errors.append("survey_report: gateStatusChanged must be false")
        if survey_report.get("resolvedGates") != []:
            safety_errors.append("survey_report: resolvedGates must be empty")
        unresolved_ids = tuple(
            row.get("gate_id") for row in survey_report.get("unresolved_gates", [])
        )
        if unresolved_ids != UNRESOLVED_BG_GATES or any(
            row.get("status") != "UNRESOLVED"
            for row in survey_report.get("unresolved_gates", [])
        ):
            safety_errors.append("survey_report: BG-001..015 must all remain UNRESOLVED")
        for ev in survey_report.get("evidence", []):
            if ev.get("gate_status_changed") is not False:
                safety_errors.append("survey_report: evidence.gate_status_changed must be false")
            bounds = ev.get("boundaries", {})
            if ev.get("synthetic") is not True or bounds != {
                "not_survey_control": True,
                "not_gate_acceptance": True,
                "not_flight_evidence": True,
            }:
                safety_errors.append("survey_report: synthetic boundary flags must all be true")

    for role, record in sorted(loaded.items()):
        _walk_privacy_hygiene(record["obj"], role, safety_errors)

    errors.extend(chain_errors)
    errors.extend(safety_errors)
    checks["chain_validator"] = CHECK_FAIL if chain_errors else CHECK_PASS
    if safety_errors:
        checks["safety_invariants"] = CHECK_FAIL
    elif oce_report is not None and survey_report is not None:
        checks["safety_invariants"] = CHECK_PASS
    summary = {
        "oce_evidence_count": len(oce_report["evidence"]) if oce_report else 0,
        "survey_evidence_count": len(survey_report["evidence"]) if survey_report else 0,
        "survey_unresolved_gate_count": (
            len(survey_report["unresolved_gates"]) if survey_report else 0
        ),
    }
    return summary


def _evaluate_domain_gap_rollup(
    loaded: dict[str, dict[str, Any]],
    displays: dict[str, str],
    checks: dict[str, str],
    errors: list[str],
) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    if not all(r["ok_parse"] for r in loaded.values()):
        return summary

    expected_schemas = {
        "gap_cluster_evidence": ("schema", "follow-me-synthetic-survey-evidence/1"),
        "gap_cluster_coverage": ("schema", "follow-me-synthetic-survey-coverage/1"),
        "gap_spread_evidence": ("schema", "follow-me-synthetic-survey-evidence/1"),
        "gap_spread_coverage": ("schema", "follow-me-synthetic-survey-coverage/1"),
        "oce_humanoid_target": ("schemaVersion", "1.0.0"),
        "farm_gap_evidence": ("schema", "follow-me-synthetic-survey-evidence/1"),
        "farm_gap_coverage": ("schema", "follow-me-synthetic-survey-coverage/1"),
        "agriculture_yard_target": ("schema", "synthetic-farm-yard-energy/1"),
        "survey_evidence": ("schema", "follow-me-synthetic-survey-evidence/1"),
        "habitat_target": ("schema", "synthetic-habitat-resources/1"),
    }
    schema_failed = False
    for role, (key, expected) in sorted(expected_schemas.items()):
        obj = loaded[role]["obj"]
        if not isinstance(obj, dict):
            schema_failed = True
            errors.append(f"{role} {displays[role]}: root must be a JSON object")
        elif obj.get(key) != expected:
            schema_failed = True
            errors.append(f"{role} {displays[role]}: {key} must be {expected!r}")
    checks["schema"] = CHECK_FAIL if schema_failed else CHECK_PASS

    if checks["module_pins"] != CHECK_PASS or any(
        not isinstance(loaded[role]["obj"], dict) or loaded[role]["sha256"] is None
        for role in loaded
    ):
        return summary

    try:
        audit_mod = _load_repo_module("audit.py")
        domain_mod = _load_repo_module("domain_survey_evidence.py")
        review_mod = _load_repo_module("review_decision.py")
    except (ImportError, OSError, SyntaxError, ValueError, AttributeError) as exc:
        checks["module_pins"] = CHECK_FAIL
        errors.append(f"domain chain pinned module import failed: {exc}")
        return summary
    try:
        rollup_v2 = _load_repo_module("domain_rollup_v2.py")
    except (ImportError, OSError, SyntaxError, ValueError, AttributeError) as exc:
        checks["chain_validator"] = CHECK_FAIL
        errors.append(f"domain_rollup_v2.py import failed: {exc}")
        return summary

    chain_errors: list[str] = []
    safety_errors: list[str] = []

    receipts_by_name: dict[str, dict[str, Any]] = {}
    specs = (
        (
            "gap_cluster",
            "gap_cluster_evidence",
            "oce_humanoid_target",
            "gap_cluster_coverage",
            domain_mod.TARGET_OCE_HUMANOID,
            "gap-cluster-01",
            True,
        ),
        (
            "gap_spread",
            "gap_spread_evidence",
            "oce_humanoid_target",
            "gap_spread_coverage",
            domain_mod.TARGET_OCE_HUMANOID,
            "gap-spread-01",
            True,
        ),
        (
            "farm_gap",
            "farm_gap_evidence",
            "agriculture_yard_target",
            "farm_gap_coverage",
            domain_mod.TARGET_AGRICULTURE_YARD,
            "farm-gap-01",
            True,
        ),
        (
            "habitat_site",
            "survey_evidence",
            "habitat_target",
            None,
            domain_mod.TARGET_HABITAT_SITE,
            None,
            False,
        ),
    )

    rollup_inputs: list[tuple[dict[str, Any], str]] = []
    decision_count = 0

    for label, ev_role, target_role, cov_role, target_mode, job_id, expect_skipped in specs:
        try:
            report = domain_mod.attach_domain_provenance(
                loaded[ev_role]["obj"],
                loaded[target_role]["obj"],
                target_mode=target_mode,
                manifest_sha256=loaded[ev_role]["sha256"],
                target_sha256=loaded[target_role]["sha256"],
                coverage=loaded[cov_role]["obj"] if cov_role is not None else None,
                coverage_sha256=loaded[cov_role]["sha256"] if cov_role is not None else None,
            )
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            chain_errors.append(f"{label}: attach_domain_provenance failed: {exc}")
            continue
        except (MemoryError, RecursionError) as exc:
            checks["work_cap"] = CHECK_FAIL
            chain_errors.append(f"{label}: attach_domain_provenance exhausted resources: {type(exc).__name__}")
            continue

        receipts_by_name[label] = report
        try:
            raw_receipt = _canonical_json_bytes(report)
            raw_digest = sp._sha256(raw_receipt)
        except (MemoryError, RecursionError) as exc:
            checks["work_cap"] = CHECK_FAIL
            chain_errors.append(f"{label}: receipt serialization exhausted resources: {type(exc).__name__}")
            continue
        if raw_digest is None:
            checks["work_cap"] = CHECK_FAIL
            chain_errors.append(f"{label}: out of memory while hashing domain receipt")
            continue
        rollup_inputs.append((report, raw_digest))

        # Common fail-closed assertions
        if report.get("synthetic") is not True or report.get("controls_robot") is not False:
            safety_errors.append(f"{label}: synthetic/controls_robot flags violated")
        if report.get("physical_operation_authorized") is not False:
            safety_errors.append(f"{label}: physical_operation_authorized must be false")
        if report.get("has_skipped_points") is not expect_skipped:
            safety_errors.append(f"{label}: unexpected has_skipped_points={report.get('has_skipped_points')!r}")
        expected_flags = ["skipped_points_present"] if expect_skipped else []
        if report.get("review_flags") != expected_flags:
            safety_errors.append(f"{label}: unexpected review_flags={report.get('review_flags')!r}")

        if target_mode == domain_mod.TARGET_OCE_HUMANOID:
            gates = tuple(row.get("gate_id") for row in report.get("unresolved_gates", []))
            if gates != UNRESOLVED_BG_GATES or any(
                row.get("status") != "UNRESOLVED" for row in report.get("unresolved_gates", [])
            ):
                safety_errors.append(f"{label}: BG-001..015 must remain UNRESOLVED")
            if (
                report.get("resolvedGates") != []
                or report.get("gateStatusChanged") is not False
                or report.get("constructionAuthorized") is not False
                or report.get("physicalValidationPerformed") is not False
            ):
                safety_errors.append(f"{label}: OCE humanoid fail-closed flags violated")
            if (
                report.get("dependency_scope", {}).get("canonical_schedule_completeness")
                != "unverified"
            ):
                chain_errors.append(
                    f"{label}: expected canonical_schedule_completeness='unverified'"
                )
        elif target_mode == domain_mod.TARGET_AGRICULTURE_YARD:
            if (
                report.get("site_approved") is not False
                or report.get("coverage_gaps_located") is not False
            ):
                safety_errors.append(f"{label}: agriculture-yard fail-closed flags violated")
        elif target_mode == domain_mod.TARGET_HABITAT_SITE:
            if (
                report.get("resolves_human_gate") is not False
                or report.get("human_review_still_required") is not True
            ):
                safety_errors.append(f"{label}: habitat-site fail-closed flags violated")

        if cov_role is not None:
            cov_sec = report.get("coverage", {})
            if (
                cov_sec.get("controls_robot_or_flight") is not False
                or cov_sec.get("resolves_human_gate") is not False
                or cov_sec.get("has_unlocated_skips") is not True
            ):
                safety_errors.append(f"{label}: coverage section safety flags violated")

        if job_id is not None:
            try:
                queue_doc = domain_mod.build_handoff_queue_document(
                    report, job_id=job_id, due_minute=10, evidence_minute=25
                )
                queue_bytes = _canonical_json_bytes(queue_doc)
                queue_sha = hashlib.sha256(queue_bytes).hexdigest()
                audited = audit_mod.audit_document(queue_doc, as_of=25)[0]
                job_row = audited["jobs"][0]
                if (
                    job_row["status"] != "unconfirmed"
                    or job_row["evidence_recorded"] is not False
                    or "evidence_minute" in job_row
                    or job_id not in audited["review_queue"]
                ):
                    safety_errors.append(
                        f"{label}: skipped-point survey must remain unconfirmed and queued"
                    )
                for decision_kind in review_mod.DECISIONS:
                    dec = review_mod.build_review_decision(
                        queue_doc,
                        queue_sha256=queue_sha,
                        job_id=job_id,
                        decision=decision_kind,
                        as_of=25,
                    )
                    decision_count += 1
                    if (
                        dec.get("schema") != review_mod.DECISION_SCHEMA
                        or dec.get("status") != "unconfirmed"
                        or dec.get("evidence_recorded") is not False
                        or dec.get("in_review_queue") is not True
                        or dec.get("human_review_still_required") is not True
                        or dec.get("physical_operation_authorized") is not False
                        or dec.get("resolves_human_gate") is not False
                        or dec.get("synthetic") is not True
                    ):
                        safety_errors.append(
                            f"{label} ({decision_kind}): review decision violated fail-closed invariants"
                        )
            except (KeyError, IndexError, TypeError, ValueError, AttributeError) as exc:
                chain_errors.append(f"{label}: queue/review-decision chain failed: {exc}")
            except (MemoryError, RecursionError) as exc:
                checks["work_cap"] = CHECK_FAIL
                chain_errors.append(
                    f"{label}: queue/review-decision chain exhausted resources: {type(exc).__name__}"
                )

    # Gap-cluster vs gap-spread aggregate signature parity + distinct timing/digests
    if "gap_cluster" in receipts_by_name and "gap_spread" in receipts_by_name:
        gc = receipts_by_name["gap_cluster"]
        gs = receipts_by_name["gap_spread"]
        if (
            gc["survey"]["fixes"] != gs["survey"]["fixes"]
            or gc["survey"]["skipped"] != gs["survey"]["skipped"]
            or gc["survey"]["duration_s"] == gs["survey"]["duration_s"]
            or gc["source"]["manifestSha256"] == gs["source"]["manifestSha256"]
            or gc["coverage"]["gpx_sha256"] == gs["coverage"]["gpx_sha256"]
        ):
            chain_errors.append(
                "gap-cluster vs gap-spread signature/duration/digest contrast check failed"
            )

    rollup_counts: dict[str, int] = {}
    rollup_safety_checked = False
    if len(rollup_inputs) == 4:
        try:
            rollup = rollup_v2.build_rollup(rollup_inputs)
            _canonical_json_bytes(rollup)
            if rollup.get("schema") != rollup_v2.ROLLUP_SCHEMA or rollup.get("receipt_count") != 4:
                chain_errors.append("domain_rollup_v2: unexpected schema or receipt_count")
            rollup_counts = dict(rollup.get("counts_by_target_mode", {}))
            if rollup_counts != {
                "oce-humanoid-work-packages": 2,
                "agriculture-yard": 1,
                "humanoid-workspace": 0,
                "habitat-site": 1,
            }:
                chain_errors.append(f"domain_rollup_v2: unexpected counts_by_target_mode={rollup_counts!r}")
            for flag, expected_val in (
                ("synthetic", True),
                ("aggregate_only_scope", True),
                ("controls_robot", False),
                ("physical_operation_authorized", False),
                ("resolves_human_gate", False),
                ("human_review_still_required", True),
            ):
                if rollup.get(flag) is not expected_val:
                    safety_errors.append(f"domain_rollup_v2: {flag} must be {expected_val!r}")
            skipped_rows = [row for row in rollup.get("receipts", []) if row.get("skipped", 0) > 0]
            if len(skipped_rows) != 3 or any(
                row.get("has_skipped_points") is not True
                or row.get("has_unlocated_skips") is not True
                for row in skipped_rows
            ):
                safety_errors.append(
                    "domain_rollup_v2: skipped-point rows must preserve has_skipped_points and has_unlocated_skips"
                )
            rollup_safety_checked = True
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            chain_errors.append(f"domain_rollup_v2.build_rollup failed: {exc}")
        except (MemoryError, RecursionError) as exc:
            checks["work_cap"] = CHECK_FAIL
            chain_errors.append(f"domain_rollup_v2 exhausted resources: {type(exc).__name__}")

    for role, record in sorted(loaded.items()):
        _walk_privacy_hygiene(record["obj"], role, safety_errors)

    expected_decisions = 3 * len(review_mod.DECISIONS)
    errors.extend(chain_errors)
    errors.extend(safety_errors)
    checks["chain_validator"] = CHECK_FAIL if chain_errors else CHECK_PASS
    if safety_errors:
        checks["safety_invariants"] = CHECK_FAIL
    elif (
        len(rollup_inputs) == 4
        and decision_count == expected_decisions
        and rollup_safety_checked
    ):
        checks["safety_invariants"] = CHECK_PASS
    summary = {
        "provenance_receipts": len(rollup_inputs),
        "counts_by_target_mode": rollup_counts,
        "review_decisions_checked": decision_count,
    }
    return summary


def _evaluate_sensitivity_sweep_parity(
    loaded: dict[str, dict[str, Any]],
    displays: dict[str, str],
    input_paths: dict[str, Path],
    checks: dict[str, str],
    errors: list[str],
) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    if not all(r["ok_parse"] for r in loaded.values()):
        return summary

    handoffs_obj = loaded["handoffs"]["obj"]
    s007_obj = loaded["settlement_007_audit"]["obj"]
    schema_failed = False
    if not isinstance(handoffs_obj, dict):
        schema_failed = True
        errors.append(f"handoffs {displays['handoffs']}: root must be a JSON object")
    elif handoffs_obj.get("schema") != "synthetic-aerial-handoffs/1":
        schema_failed = True
        errors.append("handoffs: schema must be 'synthetic-aerial-handoffs/1'")
    if not isinstance(s007_obj, dict):
        schema_failed = True
        errors.append(
            f"settlement_007_audit {displays['settlement_007_audit']}: root must be a JSON object"
        )
    elif s007_obj.get("schema") != "aerial-multiday-recovery-and-16orbit-leo-audit/1":
        schema_failed = True
        errors.append(
            "settlement_007_audit: schema must be 'aerial-multiday-recovery-and-16orbit-leo-audit/1'"
        )
    checks["schema"] = CHECK_FAIL if schema_failed else CHECK_PASS

    if (
        checks["module_pins"] != CHECK_PASS
        or not isinstance(handoffs_obj, dict)
        or not isinstance(s007_obj, dict)
        or loaded["handoffs"]["sha256"] is None
        or loaded["settlement_007_audit"]["sha256"] is None
    ):
        return summary

    try:
        audit_mod = _load_repo_module("audit.py")
    except (ImportError, OSError, SyntaxError, ValueError, AttributeError) as exc:
        checks["module_pins"] = CHECK_FAIL
        errors.append(f"module audit.py: import failed: {exc}")
        return summary
    try:
        sweep_mod = _load_repo_module("sensitivity_sweep.py")
    except (ImportError, OSError, SyntaxError, ValueError, AttributeError) as exc:
        checks["chain_validator"] = CHECK_FAIL
        errors.append(f"sensitivity_sweep.py import failed: {exc}")
        return summary

    chain_errors: list[str] = []
    safety_errors: list[str] = []

    # Check settlement-007 baseline audit safety flags unconditionally on the parsed dict.
    for flag, expected_val in (
        ("synthetic", True),
        ("controls_robot", False),
        ("controls_flight", False),
        ("physical_operation_authorized", False),
        ("construction_authorized", False),
        ("site_approved", False),
        ("resolves_human_gate", False),
        ("human_review_still_required", True),
        ("physical_flight_ready", False),
        ("gate_status_changed", False),
    ):
        if s007_obj.get(flag) is not expected_val:
            safety_errors.append(f"settlement_007_audit: {flag} must be {expected_val!r}")
    if s007_obj.get("resolved_gates") != []:
        safety_errors.append("settlement_007_audit: resolved_gates must be empty")

    report_a: dict[str, Any] | None = None
    try:
        handoffs_snapshot = copy.deepcopy(handoffs_obj)
        audit_mod.validate_document(handoffs_obj)
        outage_a = sweep_mod.sweep_continuous_storm_outages(handoffs_obj)
        carry_a = sweep_mod.sweep_s007_three_day_carryover(handoffs_obj)
        leo_a = sweep_mod.sweep_leo_eclipse_sensitivity()
        # Verify determinism and zero in-memory mutation of handoffs_obj
        outage_b = sweep_mod.sweep_continuous_storm_outages(handoffs_obj)
        carry_b = sweep_mod.sweep_s007_three_day_carryover(handoffs_obj)
        leo_b = sweep_mod.sweep_leo_eclipse_sensitivity()
        if outage_a != outage_b or carry_a != carry_b or leo_a != leo_b:
            chain_errors.append("sensitivity_sweep: repeated in-memory runs were non-deterministic")
        if handoffs_obj != handoffs_snapshot:
            chain_errors.append("sensitivity_sweep: mutated in-memory handoffs document")

        # Validate full report builder pinned to the exact strict-read SHA-256 (blocks TOCTOU swap)
        report_a = sweep_mod.build_sensitivity_report(
            input_paths["handoffs"],
            expected_handoffs_sha256=loaded["handoffs"]["sha256"],
        )
        report_b = sweep_mod.build_sensitivity_report(
            input_paths["handoffs"],
            expected_handoffs_sha256=loaded["handoffs"]["sha256"],
        )
        if report_a != report_b:
            chain_errors.append("sensitivity_sweep: build_sensitivity_report was non-deterministic")
        if report_a.get("schema") != sweep_mod.SWEEP_SCHEMA:
            chain_errors.append(
                f"sensitivity_sweep: unexpected report schema {report_a.get('schema')!r}"
            )
        if report_a.get("handoffs_sha256") != loaded["handoffs"]["sha256"]:
            chain_errors.append("sensitivity_sweep: report handoffs_sha256 mismatch")
        if (
            report_a.get("continuous_outage_matrix") != outage_a
            or report_a.get("s007_three_day_carryover_sweep") != carry_a
            or report_a.get("leo_eclipse_matrix") != leo_a
        ):
            chain_errors.append(
                "sensitivity_sweep: report matrices disagreed with in-memory sweep results"
            )
        _canonical_json_bytes(report_a)
    except (KeyError, IndexError, TypeError, ValueError, AttributeError) as exc:
        chain_errors.append(f"sensitivity_sweep execution failed: {exc}")
    except (MemoryError, RecursionError) as exc:
        checks["work_cap"] = CHECK_FAIL
        chain_errors.append(f"sensitivity_sweep exhausted resources: {type(exc).__name__}")

    report_safety_checked = False
    if report_a is not None and not chain_errors:
        try:
            # Verify baseline parity with settlement-007 3-day carryover at 10 min/item
            row_10 = next(
                row
                for row in report_a["s007_three_day_carryover_sweep"]
                if _exact_int_equal(row.get("review_minutes_per_item"), 10)
            )
            rec_s007 = s007_obj["multiday_3day_storm_recovery_audit"]
            day_by_day = rec_s007["day_by_day_recovery"]
            if (
                not _exact_int_equal(
                    row_10["peak_crew_review_minutes_per_day"],
                    rec_s007["peak_crew_review_minutes_per_day"],
                )
                or not _exact_int_equal(
                    row_10["total_crew_review_minutes_used_72h"],
                    rec_s007["total_crew_review_minutes_72h"],
                )
                or not _exact_int_equal(
                    row_10["day2_carryover_out_count"],
                    day_by_day[1]["carryover_out_count"],
                )
                or not _exact_int_equal(
                    row_10["day3_carryover_out_count"],
                    day_by_day[2]["carryover_out_count"],
                )
                or row_10["drains_by_horizon_end"] is not True
            ):
                chain_errors.append(
                    "sensitivity_sweep: 3-day carryover at 10 min/item drifted from settlement-007 baseline"
                )
            # Verify baseline parity with settlement-007 16-orbit / 0.40 eclipse cell
            leo_matches = [
                row
                for row in report_a["leo_eclipse_matrix"]
                if row.get("matches_settlement_007_baseline") is True
            ]
            if len(leo_matches) != 1:
                chain_errors.append(
                    "sensitivity_sweep: expected exactly one settlement-007 LEO baseline cell"
                )
            else:
                cell = leo_matches[0]
                leo_s007 = s007_obj["leo_16orbit_schedule_audit"]
                if (
                    not _exact_int_equal(cell["orbits_per_day"], leo_s007["leo_orbits_per_day"])
                    or not _exact_number_equal(
                        cell["orbit_period_minutes"], leo_s007["leo_orbit_period_minutes"]
                    )
                    or not _exact_number_equal(
                        cell["sunlit_minutes_per_orbit"],
                        leo_s007["leo_sunlit_minutes_per_orbit"],
                    )
                    or not _exact_number_equal(
                        cell["eclipse_minutes_per_orbit"],
                        leo_s007["leo_eclipse_minutes_per_orbit"],
                    )
                    or not _exact_int_equal(
                        cell["fixed_schedule_collision_count"],
                        leo_s007["leo_eclipse_collision_count"],
                    )
                    or not _exact_number_equal(cell["fixed_schedule_collision_minutes"], 0.0)
                    or cell["reschedulable_zero_collision"] is not True
                ):
                    chain_errors.append(
                        "sensitivity_sweep: 16-orbit/0.40 LEO cell drifted from settlement-007 baseline"
                    )
            # Monotonicity baseline check at 10 min/item
            at_10 = [
                row
                for row in report_a["continuous_outage_matrix"]
                if _exact_int_equal(row.get("review_minutes_per_item"), 10)
            ]
            if [r["backlog_peak_items"] for r in at_10] != [4, 10, 16, 22] or [
                r["persistent_s3_items"] for r in at_10
            ] != [3, 6, 9, 12]:
                chain_errors.append(
                    "sensitivity_sweep: baseline outage monotonicity invariant drifted"
                )
        except (KeyError, IndexError, StopIteration, TypeError) as exc:
            chain_errors.append(f"sensitivity_sweep baseline parity comparison failed: {exc}")

        # Verify on-disk inputs were not mutated
        for role in ("handoffs", "settlement_007_audit"):
            try:
                post_raw = strict_inputs.read_regular_file(
                    input_paths[role],
                    max_bytes=strict_inputs.MAX_INPUT_BYTES,
                    label=f"post-sweep {role}",
                )
                if sp._sha256(post_raw) != loaded[role]["sha256"]:
                    chain_errors.append(f"sensitivity_sweep: on-disk {role} changed during sweep")
            except strict_inputs.StrictInputError as exc:
                chain_errors.append(f"sensitivity_sweep: post-read of {role} failed: {exc.reason}")
            except MemoryError:
                checks["work_cap"] = CHECK_FAIL
                chain_errors.append(f"sensitivity_sweep: out of memory during post-read of {role}")

        # Fail-closed safety checks on sensitivity report
        for flag, expected_val in (
            ("synthetic", True),
            ("controls_robot", False),
            ("controls_flight", False),
            ("physical_operation_authorized", False),
            ("construction_authorized", False),
            ("site_approved", False),
            ("resolves_human_gate", False),
            ("human_review_still_required", True),
            ("physical_flight_ready", False),
            ("software_auto_clears_unconfirmed_or_overdue", False),
        ):
            if report_a.get(flag) is not expected_val:
                safety_errors.append(f"sensitivity_sweep: {flag} must be {expected_val!r}")
        if report_a.get("bg_gates_status") != "BG-001..015 UNRESOLVED":
            safety_errors.append("sensitivity_sweep: bg_gates_status must be 'BG-001..015 UNRESOLVED'")
        if any(
            row.get("software_auto_clears_persistent_items") is not False
            for row in report_a.get("continuous_outage_matrix", [])
        ):
            safety_errors.append(
                "sensitivity_sweep: software_auto_clears_persistent_items must be false for all cells"
            )
        _walk_privacy_hygiene(report_a, "sensitivity_report", safety_errors)
        report_safety_checked = True

    for role, record in sorted(loaded.items()):
        _walk_privacy_hygiene(record["obj"], role, safety_errors)

    errors.extend(chain_errors)
    errors.extend(safety_errors)
    checks["chain_validator"] = CHECK_FAIL if chain_errors else CHECK_PASS
    if safety_errors:
        checks["safety_invariants"] = CHECK_FAIL
    elif report_safety_checked:
        checks["safety_invariants"] = CHECK_PASS
    summary = {
        "continuous_outage_cells": (
            len(report_a["continuous_outage_matrix"]) if report_a else 0
        ),
        "carryover_rows": (
            len(report_a["s007_three_day_carryover_sweep"]) if report_a else 0
        ),
        "leo_cells": len(report_a["leo_eclipse_matrix"]) if report_a else 0,
        "settlement_007_baseline_parity": checks["chain_validator"] == CHECK_PASS,
    }
    return summary


def _parse_declared_bytes(
    token: str, *, allow_negative: bool = False
) -> tuple[int | None, str | None]:
    pattern = _ASCII_INT_RE if allow_negative else _ASCII_UINT_RE
    if pattern.fullmatch(token) is None:
        return None, f"file size must be a positive ASCII integer, got {token!r}"
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > _MAX_DECLARED_BYTES_DIGITS:
        return (
            None,
            f"file size token has {len(digits)} digits, above {_MAX_DECLARED_BYTES_DIGITS}",
        )
    return int(token), None


def _is_canonical_provenance_path(rel_path: str) -> bool:
    if not rel_path or "\x00" in rel_path or "\\" in rel_path:
        return False
    if rel_path.startswith("/") or rel_path.endswith("/"):
        return False
    parts = rel_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    return True


def parse_provenance_markdown(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Strictly parse examples/PROVENANCE.md file entries and embedded digests."""
    entries: list[dict[str, Any]] = []
    by_path: dict[str, dict[str, Any]] = {}
    parse_errors: list[str] = []
    non_code_lines: list[str] = []

    in_fence = False
    current: dict[str, Any] | None = None
    expecting: tuple[str, str | None] | None = None  # ("sha256", None) or ("embedded", field)

    def start_entry(rel_path: str, declared_bytes: int | None, line_no: int) -> dict[str, Any]:
        nonlocal current
        if not _is_canonical_provenance_path(rel_path):
            parse_errors.append(
                f"PROVENANCE.md line {line_no}: unsafe or non-canonical provenance path {rel_path!r}"
            )
        if rel_path in by_path:
            parse_errors.append(
                f"PROVENANCE.md line {line_no}: duplicate file declaration {rel_path!r}"
            )
            current = by_path[rel_path]
            return current
        entry: dict[str, Any] = {
            "path": rel_path,
            "bytes": declared_bytes,
            "sha256": None,
            "embedded": {},
            "line": line_no,
        }
        entries.append(entry)
        by_path[rel_path] = entry
        current = entry
        return entry

    def set_bytes(entry: dict[str, Any], value: int, line_no: int) -> None:
        if entry["bytes"] is not None and entry["bytes"] != value:
            parse_errors.append(
                f"PROVENANCE.md line {line_no}: conflicting byte sizes for {entry['path']!r} "
                f"({entry['bytes']} vs {value})"
            )
            return
        entry["bytes"] = value

    def set_sha256(entry: dict[str, Any], token: str, line_no: int) -> None:
        if sp.PIN_SHA256_RE.fullmatch(token) is None:
            parse_errors.append(
                f"PROVENANCE.md line {line_no}: malformed SHA-256 for {entry['path']!r}: {token!r}"
            )
            return
        if entry["sha256"] is not None:
            parse_errors.append(
                f"PROVENANCE.md line {line_no}: duplicate SHA-256 for {entry['path']!r}"
            )
            return
        entry["sha256"] = token

    def set_embedded(entry: dict[str, Any], field: str, token: str, line_no: int) -> None:
        if field not in EMBEDDED_DIGEST_FIELDS:
            parse_errors.append(
                f"PROVENANCE.md line {line_no}: unsupported embedded digest field {field!r}"
            )
            return
        if sp.PIN_SHA256_RE.fullmatch(token) is None:
            parse_errors.append(
                f"PROVENANCE.md line {line_no}: malformed embedded {field} for {entry['path']!r}"
            )
            return
        if field in entry["embedded"]:
            parse_errors.append(
                f"PROVENANCE.md line {line_no}: duplicate embedded {field} for {entry['path']!r}"
            )
            return
        entry["embedded"][field] = token

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            if expecting is not None:
                parse_errors.append(
                    f"PROVENANCE.md line {line_no}: expected digest value before code fence"
                )
                expecting = None
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        non_code_lines.append(raw_line)

        if expecting is not None:
            kind, field_name = expecting
            expecting = None
            m_next = _INDENTED_BACKTICK_RE.match(raw_line)
            if m_next is None or current is None:
                parse_errors.append(
                    f"PROVENANCE.md line {line_no}: expected indented backticked SHA-256 value"
                )
            elif kind == "sha256":
                set_sha256(current, m_next.group(1), line_no)
            else:
                set_embedded(current, field_name or "", m_next.group(1), line_no)
            continue

        if stripped.startswith("#"):
            current = None
            continue

        # Markdown table rows
        if stripped.startswith("|"):
            if _TABLE_HEADER_RE.match(stripped) or _TABLE_SEP_RE.match(stripped):
                current = None
                continue
            m_row = _TABLE_ROW_RE.match(stripped)
            if m_row is None:
                parse_errors.append(
                    f"PROVENANCE.md line {line_no}: malformed provenance table row"
                )
                current = None
                continue
            rel_path, size_text, digest = m_row.groups()
            size_val, size_err = _parse_declared_bytes(size_text)
            if size_err is not None:
                parse_errors.append(f"PROVENANCE.md line {line_no}: {size_err}")
            entry = start_entry(rel_path, size_val, line_no)
            set_sha256(entry, digest, line_no)
            current = None
            continue

        # Bullet file declaration: - `examples/foo.json` (899 bytes, ...):
        m_bullet_file = _BULLET_FILE_RE.match(raw_line)
        if m_bullet_file is not None:
            rel_path, paren_text = m_bullet_file.groups()
            m_bytes = _BYTES_TOKEN_RE.search(paren_text)
            declared_bytes: int | None = None
            if m_bytes is not None:
                declared_bytes, size_err = _parse_declared_bytes(
                    m_bytes.group(1), allow_negative=True
                )
                if size_err is not None:
                    parse_errors.append(f"PROVENANCE.md line {line_no}: {size_err}")
            start_entry(rel_path, declared_bytes, line_no)
            continue

        # Paragraph file declaration: `examples/foo.json` (1127 bytes) ...
        m_para_ex = _PARA_EXAMPLE_FILE_RE.match(raw_line)
        if m_para_ex is not None:
            rel_path, paren_text = m_para_ex.groups()
            m_bytes = _BYTES_TOKEN_RE.search(paren_text)
            declared_bytes = None
            if m_bytes is not None:
                declared_bytes, size_err = _parse_declared_bytes(
                    m_bytes.group(1), allow_negative=True
                )
                if size_err is not None:
                    parse_errors.append(f"PROVENANCE.md line {line_no}: {size_err}")
            start_entry(rel_path, declared_bytes, line_no)
            continue

        # Intro local file declaration: `survey-evidence.json` is a vendored...
        m_para_local = _PARA_LOCAL_FILE_RE.match(raw_line)
        if m_para_local is not None:
            local_name = m_para_local.group(1)
            start_entry(f"examples/{local_name}", None, line_no)
            continue

        # File size attribute line
        m_size = _FILE_SIZE_BULLET_RE.match(raw_line)
        if m_size is not None:
            size_token = m_size.group(1)
            if current is None:
                parse_errors.append(
                    f"PROVENANCE.md line {line_no}: file size declared without an active file entry"
                )
            else:
                size_val, size_err = _parse_declared_bytes(size_token)
                if size_err is not None or size_val is None:
                    parse_errors.append(f"PROVENANCE.md line {line_no}: {size_err}")
                else:
                    set_bytes(current, size_val, line_no)
            continue

        # SHA-256 inline or multi-line attribute
        m_sha_inline = _SHA_BULLET_INLINE_RE.match(raw_line)
        if m_sha_inline is not None:
            if current is None:
                parse_errors.append(
                    f"PROVENANCE.md line {line_no}: SHA-256 declared without an active file entry"
                )
            else:
                set_sha256(current, m_sha_inline.group(1), line_no)
            continue

        if _SHA_BULLET_NEXT_RE.match(raw_line) is not None:
            if current is None:
                parse_errors.append(
                    f"PROVENANCE.md line {line_no}: SHA-256 declared without an active file entry"
                )
            else:
                expecting = ("sha256", None)
            continue

        # Embedded digest inline or multi-line attribute
        m_emb_inline = _EMBEDDED_INLINE_RE.match(raw_line)
        if m_emb_inline is not None:
            if current is None:
                parse_errors.append(
                    f"PROVENANCE.md line {line_no}: embedded digest declared without an active file entry"
                )
            else:
                set_embedded(current, m_emb_inline.group(1), m_emb_inline.group(2), line_no)
            continue

        m_emb_next = _EMBEDDED_NEXT_RE.match(raw_line)
        if m_emb_next is not None:
            if current is None:
                parse_errors.append(
                    f"PROVENANCE.md line {line_no}: embedded digest declared without an active file entry"
                )
            else:
                expecting = ("embedded", m_emb_next.group(1))
            continue

    if in_fence:
        parse_errors.append("PROVENANCE.md: unclosed fenced code block")
    if expecting is not None:
        parse_errors.append("PROVENANCE.md: dangling digest heading at end of file")

    for entry in entries:
        if entry["bytes"] is None or entry["bytes"] <= 0:
            parse_errors.append(
                f"PROVENANCE.md: file {entry['path']!r} is missing a positive byte size"
            )
        elif entry["bytes"] > strict_inputs.MAX_PIN_BYTES:
            parse_errors.append(
                f"PROVENANCE.md: file {entry['path']!r} declared size {entry['bytes']} exceeds {strict_inputs.MAX_PIN_BYTES}"
            )
        if entry["sha256"] is None:
            parse_errors.append(
                f"PROVENANCE.md: file {entry['path']!r} is missing a valid SHA-256 digest"
            )

    # Zero-orphan 64-hex audit outside fenced code blocks
    raw_hex64 = sorted(_HEX64_ANY_RE.findall("\n".join(non_code_lines)))
    parsed_hex64: list[str] = []
    for entry in entries:
        if entry["sha256"] is not None:
            parsed_hex64.append(entry["sha256"])
        for digest in entry["embedded"].values():
            parsed_hex64.append(digest)
    parsed_hex64.sort()
    if raw_hex64 != parsed_hex64:
        parse_errors.append(
            f"PROVENANCE.md: 64-hex digest audit mismatch "
            f"(found {len(raw_hex64)} in document, parsed {len(parsed_hex64)})"
        )

    embedded_total = sum(len(entry["embedded"]) for entry in entries)
    if len(entries) < MIN_PROVENANCE_FILES:
        parse_errors.append(
            f"PROVENANCE.md: insufficient file coverage "
            f"(expected at least {MIN_PROVENANCE_FILES}, found {len(entries)})"
        )
    if embedded_total < MIN_PROVENANCE_EMBEDDED_DIGESTS:
        parse_errors.append(
            f"PROVENANCE.md: insufficient embedded digest coverage "
            f"(expected at least {MIN_PROVENANCE_EMBEDDED_DIGESTS}, found {embedded_total})"
        )

    entries.sort(key=lambda item: item["path"])
    return entries, parse_errors


def _evaluate_provenance_manifest(
    loaded_doc: dict[str, Any],
    display_doc: str,
    repo_root: Path,
    checks: dict[str, str],
    errors: list[str],
) -> tuple[dict[str, Any], int, int, int, int, list[str]]:
    read_kinds: list[str] = []
    if loaded_doc["read_kind"]:
        read_kinds.append(loaded_doc["read_kind"])

    if read_kinds or loaded_doc["hash_failed"]:
        checks["strict_regular_file"] = CHECK_FAIL
    else:
        checks["strict_regular_file"] = CHECK_PASS

    if strict_inputs.KIND_SYMLINK_PARENT in read_kinds:
        checks["no_symlink_parent"] = CHECK_FAIL
    elif (
        strict_inputs.KIND_PATH in read_kinds
        or strict_inputs.KIND_PARENT_MISSING in read_kinds
    ):
        pass
    else:
        checks["no_symlink_parent"] = CHECK_PASS

    if strict_inputs.KIND_TOO_LARGE in read_kinds:
        checks["byte_cap"] = CHECK_FAIL
    elif not read_kinds:
        checks["byte_cap"] = CHECK_PASS

    if loaded_doc["parse_kind"] == strict_inputs.KIND_UTF8:
        checks["utf8"] = CHECK_FAIL
        return {}, 0, 0, 0, 0, read_kinds
    if loaded_doc["parse_kind"] == strict_inputs.KIND_MEMORY:
        checks["work_cap"] = CHECK_FAIL
        return {}, 0, 0, 0, 0, read_kinds
    if not loaded_doc["ok_parse"]:
        return {}, 0, 0, 0, 0, read_kinds

    text = loaded_doc["text"]
    entries, parse_errors = parse_provenance_markdown(text)
    schema_errors = list(parse_errors)

    file_count = len(entries)
    file_failures = 0
    embedded_count = sum(len(entry["embedded"]) for entry in entries)
    embedded_failures = 0
    parsed_non_settlement: dict[str, Any] = {}
    disk_sha_by_path: dict[str, str] = {}
    host_parse_kinds: list[str] = []
    host_read_kinds: list[str] = []
    json_attempted_count = 0
    chain_errors: list[str] = []
    safety_errors: list[str] = []

    if HOST_WORKSPACE_MARKER in text:
        safety_errors.append(f"safety {display_doc}: host workspace path leaked in PROVENANCE.md")

    for entry in entries:
        rel_path = entry["path"]
        expected_bytes = entry["bytes"]
        expected_sha = entry["sha256"]
        has_embedded = bool(entry["embedded"])
        is_non_settlement = not rel_path.startswith("examples/settlement-")
        if not _is_canonical_provenance_path(rel_path):
            file_failures += 1
            schema_errors.append(
                f"provenance path {rel_path!r}: path is not a canonical repo-relative POSIX path"
            )
            if has_embedded:
                embedded_failures += len(entry["embedded"])
                for field in sorted(entry["embedded"]):
                    chain_errors.append(
                        f"embedded {rel_path}.{field}: host path is unsafe"
                    )
            continue
        try:
            disk_path = sp._safe_pin_path(repo_root, rel_path)
        except strict_inputs.StrictInputError as exc:
            file_failures += 1
            schema_errors.append(f"provenance path {rel_path!r}: {exc.reason}")
            if has_embedded:
                embedded_failures += len(entry["embedded"])
                for field in sorted(entry["embedded"]):
                    chain_errors.append(
                        f"embedded {rel_path}.{field}: host path is unsafe"
                    )
            continue

        if expected_bytes is None or expected_bytes <= 0 or expected_bytes > strict_inputs.MAX_PIN_BYTES:
            file_failures += 1
            if has_embedded:
                embedded_failures += len(entry["embedded"])
            continue

        read_cap = (
            strict_inputs.MAX_INPUT_BYTES
            if is_non_settlement
            else strict_inputs.MAX_PIN_BYTES
        )
        try:
            raw = strict_inputs.read_regular_file(
                disk_path, max_bytes=read_cap, label="provenance fixture"
            )
        except strict_inputs.StrictInputError as exc:
            file_failures += 1
            host_read_kinds.append(exc.kind)
            errors.append(f"provenance file {rel_path}: {exc.reason}")
            if has_embedded:
                embedded_failures += len(entry["embedded"])
                for field in sorted(entry["embedded"]):
                    chain_errors.append(
                        f"embedded {rel_path}.{field}: host fixture could not be read"
                    )
            continue
        except MemoryError:
            file_failures += 1
            host_read_kinds.append(strict_inputs.KIND_MEMORY)
            errors.append(f"provenance file {rel_path}: out of memory while reading")
            if has_embedded:
                embedded_failures += len(entry["embedded"])
            continue

        actual_bytes = len(raw)
        actual_sha = sp._sha256(raw)
        if actual_sha is None:
            file_failures += 1
            errors.append(f"provenance file {rel_path}: out of memory while hashing")
            if has_embedded:
                embedded_failures += len(entry["embedded"])
            continue

        disk_sha_by_path[rel_path] = actual_sha
        if actual_bytes != expected_bytes:
            file_failures += 1
            errors.append(
                f"provenance file {rel_path}: byte mismatch "
                f"(expected {expected_bytes}, found {actual_bytes})"
            )
        elif expected_sha is None:
            file_failures += 1
            errors.append(
                f"provenance file {rel_path}: expected SHA-256 is missing or malformed"
            )
        elif actual_sha != expected_sha:
            file_failures += 1
            errors.append(
                f"provenance file {rel_path}: sha256 mismatch "
                f"(expected {expected_sha}, found {actual_sha})"
            )

        if has_embedded or is_non_settlement:
            json_attempted_count += 1
            try:
                parsed = strict_inputs.parse_strict_json(
                    raw, rel_path, max_bytes=strict_inputs.MAX_INPUT_BYTES
                )
            except strict_inputs.StrictInputError as exc:
                host_parse_kinds.append(exc.kind)
                errors.append(f"provenance JSON {rel_path}: {exc.reason}")
                if has_embedded:
                    embedded_failures += len(entry["embedded"])
                    for field in sorted(entry["embedded"]):
                        chain_errors.append(
                            f"embedded {rel_path}.{field}: host fixture JSON parse failed"
                        )
                continue
            except MemoryError:
                host_parse_kinds.append(strict_inputs.KIND_MEMORY)
                errors.append(f"provenance JSON {rel_path}: out of memory while parsing JSON")
                if has_embedded:
                    embedded_failures += len(entry["embedded"])
                continue
            except RecursionError:
                host_parse_kinds.append(strict_inputs.KIND_TOO_DEEP)
                errors.append(
                    f"provenance JSON {rel_path}: malformed JSON: nesting exceeds recursion limit"
                )
                if has_embedded:
                    embedded_failures += len(entry["embedded"])
                continue

            if not isinstance(parsed, dict):
                schema_errors.append(f"provenance JSON {rel_path}: root must be a JSON object")
                if has_embedded:
                    embedded_failures += len(entry["embedded"])
                    for field in sorted(entry["embedded"]):
                        chain_errors.append(
                            f"embedded {rel_path}.{field}: host fixture root is not a JSON object"
                        )
                continue

            if is_non_settlement:
                parsed_non_settlement[rel_path] = parsed

            for field, expected_digest in sorted(entry["embedded"].items()):
                actual_val = parsed.get(field)
                if not isinstance(actual_val, str) or actual_val != expected_digest:
                    embedded_failures += 1
                    chain_errors.append(
                        f"embedded {rel_path}.{field}: mismatch "
                        f"(documented {expected_digest}, found {actual_val!r})"
                    )

    # Cross-check coverage evidence_sha256 fields against the actual disk SHA-256 of sibling evidence files
    for entry in entries:
        if "evidence_sha256" in entry["embedded"] and entry["path"].endswith("-coverage.json"):
            sibling_evidence = entry["path"][: -len("-coverage.json")] + "-evidence.json"
            sibling_sha = disk_sha_by_path.get(sibling_evidence)
            if sibling_sha is None:
                embedded_failures += 1
                chain_errors.append(
                    f"embedded {entry['path']}.evidence_sha256: sibling evidence file {sibling_evidence} was not verified on disk"
                )
            elif sibling_sha != entry["embedded"]["evidence_sha256"]:
                embedded_failures += 1
                chain_errors.append(
                    f"embedded {entry['path']}.evidence_sha256: disagrees with disk {sibling_evidence} ({sibling_sha})"
                )

    # Privacy and fail-closed safety checks on parsed non-settlement fixtures
    for rel_path, parsed in sorted(parsed_non_settlement.items()):
        _walk_privacy_hygiene(parsed, rel_path, safety_errors)
        if "synthetic" in parsed and parsed["synthetic"] is not True:
            safety_errors.append(f"safety {rel_path}: synthetic must be true")
        if "controls_robot" in parsed and parsed["controls_robot"] is not False:
            safety_errors.append(f"safety {rel_path}: controls_robot must be false")
        if "controls_robot_or_flight" in parsed and parsed["controls_robot_or_flight"] is not False:
            safety_errors.append(f"safety {rel_path}: controls_robot_or_flight must be false")
        if "resolves_human_gate" in parsed and parsed["resolves_human_gate"] is not False:
            safety_errors.append(f"safety {rel_path}: resolves_human_gate must be false")
        if "site_approved" in parsed and parsed["site_approved"] is not False:
            safety_errors.append(f"safety {rel_path}: site_approved must be false")
        if "constructionAuthorized" in parsed and parsed["constructionAuthorized"] is not False:
            safety_errors.append(f"safety {rel_path}: constructionAuthorized must be false")
        if "evidenceHandoff" in parsed and isinstance(parsed["evidenceHandoff"], dict):
            eh = parsed["evidenceHandoff"]
            if eh.get("constructionAuthorized") is not False or eh.get("humanAcceptancePerformed") is not False:
                safety_errors.append(f"safety {rel_path}: evidenceHandoff acceptance/authorization must be false")
            qgates = eh.get("qualityGates")
            if isinstance(qgates, list) and any(
                not isinstance(g, dict) or g.get("status") != "UNRESOLVED" for g in qgates
            ):
                safety_errors.append(f"safety {rel_path}: all evidenceHandoff.qualityGates must remain UNRESOLVED")

    if strict_inputs.KIND_SYMLINK_PARENT in host_read_kinds:
        checks["no_symlink_parent"] = CHECK_FAIL
    if (
        strict_inputs.KIND_TOO_LARGE in host_read_kinds
        or strict_inputs.KIND_TOO_LARGE in host_parse_kinds
    ):
        checks["byte_cap"] = CHECK_FAIL

    if strict_inputs.KIND_UTF8 in host_parse_kinds:
        checks["utf8"] = CHECK_FAIL
    elif not host_read_kinds and not host_parse_kinds:
        checks["utf8"] = CHECK_PASS

    json_ok = json_attempted_count > 0
    sp._aggregate_stage(
        checks,
        "duplicate_keys",
        host_read_kinds,
        host_parse_kinds,
        fail_kinds=(strict_inputs.KIND_DUPLICATE_KEY,),
        ok_when_all_parsed=json_ok,
    )
    sp._aggregate_stage(
        checks,
        "nonfinite_numbers",
        host_read_kinds,
        host_parse_kinds,
        fail_kinds=(strict_inputs.KIND_NONFINITE, strict_inputs.KIND_INT_DIGITS),
        ok_when_all_parsed=json_ok,
    )
    sp._aggregate_stage(
        checks,
        "work_cap",
        host_read_kinds,
        host_parse_kinds,
        fail_kinds=(
            strict_inputs.KIND_TOO_DEEP,
            strict_inputs.KIND_WORK_CAP,
            strict_inputs.KIND_MEMORY,
        ),
        ok_when_all_parsed=json_ok,
    )

    errors.extend(schema_errors)
    errors.extend(chain_errors)
    errors.extend(safety_errors)

    checks["schema"] = CHECK_FAIL if schema_errors else CHECK_PASS
    checks["identity_pins"] = (
        CHECK_FAIL if (file_failures or file_count < MIN_PROVENANCE_FILES) else CHECK_PASS
    )
    checks["chain_validator"] = (
        CHECK_FAIL
        if (embedded_failures or chain_errors or embedded_count < MIN_PROVENANCE_EMBEDDED_DIGESTS)
        else CHECK_PASS
    )
    expected_non_settlement = sum(
        1 for entry in entries if not entry["path"].startswith("examples/settlement-")
    )
    if safety_errors:
        checks["safety_invariants"] = CHECK_FAIL
    elif (
        expected_non_settlement > 0
        and len(parsed_non_settlement) == expected_non_settlement
        and not host_read_kinds
        and not host_parse_kinds
        and not schema_errors
    ):
        checks["safety_invariants"] = CHECK_PASS

    summary = {
        "documented_files": file_count,
        "documented_embedded_digests": embedded_count,
        "non_settlement_json_parsed": len(parsed_non_settlement),
        "settlement_base_pins_verified": sum(
            1 for entry in entries if entry["path"].startswith("examples/settlement-")
        ),
    }
    return summary, file_count, file_failures, embedded_count, embedded_failures, read_kinds


def evaluate(
    chain: str,
    repo_root: Path,
    input_overrides: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Build one deterministic evidence-preflight receipt for ``chain``."""
    if chain not in CHAINS:
        raise UsageError(f"unknown chain {chain!r}")
    spec = CHAINS[chain]
    checks = {key: CHECK_NOT_EVALUATED for key in CHECK_KEYS}
    errors: list[str] = []

    module_info, module_pin_count, module_pin_failures = _verify_module_pins(
        spec["pinned_modules"], checks, errors
    )

    input_paths: dict[str, Path] = {}
    displays: dict[str, str] = {}
    overrides = input_overrides or {}
    for role, default_rel in sorted(spec["inputs"].items()):
        path = overrides.get(role, repo_root / default_rel)
        input_paths[role] = path
        displays[role] = _safe_display_path(path, repo_root)

    identity_pin_count = 0
    identity_pin_failures = 0
    provenance_file_count = 0
    provenance_file_failures = 0
    embedded_digest_count = 0
    embedded_digest_failures = 0
    summary: dict[str, Any] = {}
    loaded: dict[str, dict[str, Any]] = {}
    read_kinds: list[str] = []

    if spec["input_kind"] == "markdown":
        loaded_doc = _try_load_text(
            input_paths["provenance_doc"],
            label="provenance_doc",
            displayed_path=displays["provenance_doc"],
            errors=errors,
        )
        loaded["provenance_doc"] = loaded_doc
        (
            summary,
            provenance_file_count,
            provenance_file_failures,
            embedded_digest_count,
            embedded_digest_failures,
            read_kinds,
        ) = _evaluate_provenance_manifest(
            loaded_doc, displays["provenance_doc"], repo_root, checks, errors
        )
        identity_pin_count = provenance_file_count
        identity_pin_failures = provenance_file_failures
    else:
        for role in sorted(input_paths):
            loaded[role] = _try_load_json(
                input_paths[role],
                label=role,
                displayed_path=displays[role],
                errors=errors,
            )
        read_kinds = _check_json_input_stages(loaded, checks)
        if all(r["ok_read"] and r["ok_parse"] for r in loaded.values()):
            identity_pin_count, identity_pin_failures = _verify_fixture_identity_pins(
                chain, loaded, displays, checks, errors
            )
        if chain == "handoffs-audit":
            summary = _evaluate_handoffs_audit(loaded, displays, checks, errors)
        elif chain == "oce-survey-provenance":
            summary = _evaluate_oce_survey_provenance(loaded, displays, checks, errors)
        elif chain == "domain-gap-rollup":
            summary = _evaluate_domain_gap_rollup(loaded, displays, checks, errors)
        elif chain == "sensitivity-sweep-parity":
            summary = _evaluate_sensitivity_sweep_parity(
                loaded, displays, input_paths, checks, errors
            )

    errors = sp._dedupe_errors(errors)
    error_count = len(errors)
    bounded_errors, errors_truncated = sp._bound_errors(errors)

    try:
        generator_sha = sp._sha256(
            strict_inputs.read_regular_file(
                Path(__file__).resolve(),
                max_bytes=strict_inputs.MAX_INPUT_BYTES,
                label="generator",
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

    inputs_receipt: dict[str, dict[str, Any]] = {}
    for role, default_rel in sorted(spec["inputs"].items()):
        pin = FIXTURE_PINS.get(default_rel)
        record = loaded[role]
        inputs_receipt[role] = {
            "path": displays[role],
            "bytes": len(record["raw"]),
            "sha256": record["sha256"],
            "pinned_bytes": pin[0] if pin is not None else None,
            "pinned_sha256": pin[1] if pin is not None else None,
        }

    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "chain": chain,
        "generator": {
            "name": GENERATOR_NAME,
            "version": GENERATOR_VERSION,
            "sha256": generator_sha,
        },
        "python_version": platform.python_version(),
        "repo_root": {
            "marker": GENERATOR_NAME,
            "anchored": Path(os.path.abspath(repo_root)) == MODULE_DIR,
        },
        "inputs": inputs_receipt,
        "modules": module_info,
        "valid": error_count == 0 and all(value == CHECK_PASS for value in checks.values()),
        "unsafe_io": bool(sp.UNSAFE_READ_KINDS.intersection(read_kinds)),
        "error_count": error_count,
        "errors": bounded_errors,
        "errors_truncated": errors_truncated,
        "checks": checks,
        "identity_pin_count": identity_pin_count,
        "identity_pin_failures": identity_pin_failures,
        "module_pin_count": module_pin_count,
        "module_pin_failures": module_pin_failures,
        "provenance_file_count": provenance_file_count,
        "provenance_file_failures": provenance_file_failures,
        "embedded_digest_count": embedded_digest_count,
        "embedded_digest_failures": embedded_digest_failures,
        "summary": summary,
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
    label = f"evidence {receipt['chain']}"
    if receipt["valid"]:
        prefix = "OK" if receipt_written else "VALID"
        print(
            f"{prefix}: {label} preflight passed "
            f"(valid=true, {len(receipt['inputs'])} inputs){suffix}",
            file=stream,
        )
        return True
    print(
        f"INVALID: {label} preflight failed "
        f"(valid=false, {receipt['error_count']} errors){suffix}",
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


def _cmd_preflight(args: argparse.Namespace) -> int:
    try:
        repo_root = _resolve_repo_root(args.repo_root)
        raw_overrides = _parse_input_overrides(args.chain, args.input or [])
    except UsageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    overrides = {
        role: _resolve_input(path_text, repo_root)
        for role, path_text in raw_overrides.items()
    }
    receipt = evaluate(args.chain, repo_root, overrides)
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


def _receipt_name(chain: str) -> str:
    return f"{chain}.json"


def _canonical_python_version_only_difference(
    expected_raw: bytes, parsed_expected: Any, parsed_payload: dict[str, Any]
) -> bool:
    """True only when the raw bytes match canonical serialization modulo python_version."""
    if not sp._python_version_only_difference(parsed_expected, parsed_payload):
        return False
    adjusted = dict(parsed_payload)
    adjusted["python_version"] = parsed_expected["python_version"]
    return serialize_receipt(adjusted) == expected_raw


def check_receipts(examples_dir: Path, repo_root: Path = REPO_ROOT) -> int:
    """Regenerate, byte-compare except the runtime tag, and validity-check all canonical receipts."""
    examples_dir = Path(examples_dir)
    for chain in sorted(CHAINS):
        expected_path = examples_dir / _receipt_name(chain)
        display = _safe_display_path(expected_path, repo_root)
        try:
            receipt = evaluate(chain, repo_root)
            payload = serialize_receipt(receipt)
        except (MemoryError, RecursionError) as exc:
            print(
                f"CHECK_ERROR: {chain}: evaluator exhausted resources: {type(exc).__name__}",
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
        if payload != expected:
            try:
                parsed_payload: dict[str, Any] | None = json.loads(payload)
            except ValueError:
                parsed_payload = None
            if parsed_payload is not None and _canonical_python_version_only_difference(
                expected, parsed_expected, parsed_payload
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
                    if sp._python_version_only_difference(parsed_expected, parsed_payload):
                        changed = [*changed, "<serialization>"]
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
    return check_receipts(CANONICAL_DIR, REPO_ROOT)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser(
        "preflight", help="Run strict preflight for one non-settlement evidence chain."
    )
    p_pre.add_argument("--chain", required=True, choices=sorted(CHAINS))
    p_pre.add_argument(
        "--input",
        action="append",
        default=[],
        metavar="ROLE=PATH",
        help="Optional per-role input override (relative paths resolve against --repo-root).",
    )
    p_pre.add_argument(
        "--repo-root",
        default=None,
        help=(
            "Repository root used to resolve relative inputs, verify provenance files, "
            "and render repo-relative receipt paths (default: the directory containing this script)."
        ),
    )
    p_pre.add_argument(
        "--out",
        default=None,
        help="Receipt output path, resolved against the current working directory.",
    )
    p_pre.set_defaults(func=_cmd_preflight)

    p_check = sub.add_parser(
        "check", help="Replay and verify all canonical evidence-preflight receipts."
    )
    p_check.set_defaults(func=_cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Additive strict preflight for the pinned settlement-004..007 contract pairs.

Reads the canonical scenario/artifact pairs with :mod:`strict_inputs`, verifies
their embedded base/retired pinned fixtures and the pinned contract module,
then calls the pinned vendored validators in memory. The pinned contracts and
artifacts are never modified. The emitted receipt is deterministic synthetic
bookkeeping and carries fail-closed non-authorization flags.

Relative ``--scenario``/``--artifact`` inputs resolve against ``--repo-root``
(default: this repository). ``--out`` stays relative to the current working
directory.

Usage:
    python3 -B settlement_preflight.py preflight --settlement 007 \
        --scenario examples/settlement-007/scenario.json \
        --artifact examples/settlement-007/operations-contribution.json --out /tmp/receipt.json
    python3 -B settlement_preflight.py check
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import sys
import tempfile
from typing import Any

import strict_inputs

SCHEMA = "synthetic-aerial-settlement-preflight/2"
GENERATOR_NAME = "settlement_preflight.py"
GENERATOR_VERSION = "2"
MAX_ERRORS = 20
MAX_ERROR_CHARS = 400
MAX_ERROR_TEXT_BYTES = 16 * 1024
MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR
CANONICAL_DIR = REPO_ROOT / "examples" / "settlement-preflight"

CHECK_PASS = "pass"
CHECK_FAIL = "fail"
CHECK_NOT_EVALUATED = "not_evaluated"

SETTLEMENTS: dict[str, tuple[str, str, str]] = {
    "004": ("settlement_004_contract.py", "settlement-operations-scenario/2", "operations-contribution/2"),
    "005": ("settlement_005_contract.py", "settlement-operations-scenario/3", "operations-contribution/3"),
    "006": ("settlement_006_contract.py", "settlement-operations-scenario/4", "operations-contribution/4"),
    "007": ("settlement_007_contract.py", "settlement-operations-scenario/5", "operations-contribution/5"),
}

CONTRACT_PINS: dict[str, tuple[int, str]] = {
    "004": (47100, "79caca0e4e5c874382bf08ba822a8ce6b73cd934e2cd99ef1244705afa416a47"),
    "005": (66976, "e7835fac2ac0c7d4af753f0c92c229546ca0ee2c5e6a015a1b4ac8db3dfd5607"),
    "006": (96957, "334ecabac318a5b1de02e80c9c0de48862f680bea3ca8269428d02e5cadc6aca"),
    "007": (107744, "90c3245a41067833281c309ffb885be0e30c7be7a5256885f92b5f444c2f511e"),
}

EXPECTED_MIN_PINS: dict[str, int] = {
    "004": 2,
    "005": 9,
    "006": 9,
    "007": 11,
}

PIN_SHA256_RE = re.compile(r"[0-9a-f]{64}")
PYTHON_VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")

UNSAFE_READ_KINDS = frozenset(
    {
        strict_inputs.KIND_MISSING,
        strict_inputs.KIND_PARENT_MISSING,
        strict_inputs.KIND_SYMLINK,
        strict_inputs.KIND_SYMLINK_PARENT,
        strict_inputs.KIND_PARENT_NOT_DIR,
        strict_inputs.KIND_NOT_REGULAR,
        strict_inputs.KIND_TOO_LARGE,
        strict_inputs.KIND_READ_ERROR,
        strict_inputs.KIND_MEMORY,
    }
)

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
    "contract_pin",
    "generator_hash",
    "contribution_contract",
)

FAIL_CLOSED_FLAGS = {
    "synthetic": True,
    "controls_robot": False,
    "controls_flight": False,
    "physical_operation_authorized": False,
    "construction_authorized": False,
    "site_approved": False,
    "resolves_human_gate": False,
    "human_review_still_required": True,
    "software_auto_clears_unconfirmed_or_overdue": False,
}

NOTES = (
    "additive strict preflight only; pinned vendored contracts and fixtures are not replaced or modified",
    "embedded base/retired pins and the contract module are verified against the repo root",
    "synthetic offline bookkeeping only; no physical or gate authorization",
    "a valid receipt still requires human review",
)

SCENARIO_ID_RE = re.compile(r"settlement-[0-9]{3}")

_contract_cache: dict[str, Any] = {}


class UsageError(ValueError):
    """A CLI usage or repo-root problem."""


def _contract_path(settlement: str) -> Path:
    return MODULE_DIR / SETTLEMENTS[settlement][0]


def _contract(settlement: str) -> Any:
    """Import the pinned contract module from this repository, not sys.path."""
    cached = _contract_cache.get(settlement)
    if cached is not None:
        return cached
    path = _contract_path(settlement)
    name = f"_settlement_preflight_contract_{settlement}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load contract module {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _contract_cache[settlement] = module
    return module


def _repo_relative(path: Path, repo_root: Path) -> str:
    absolute = Path(os.path.abspath(path))
    root = Path(os.path.abspath(repo_root))
    try:
        relative = absolute.relative_to(root)
    except ValueError:
        relative = Path(os.path.relpath(absolute, root))
    return relative.as_posix()


def _sha256(data: bytes) -> str | None:
    """SHA-256 hex digest, or None when hashing cannot allocate."""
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


def _try_load(
    path: Path, *, label: str, displayed_path: str, errors: list[str]
) -> dict[str, Any]:
    """Strictly read and parse one document, recording failures instead of raising."""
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
    result["sha256"] = _sha256(result["raw"])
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
        errors.append(f"{label} {displayed_path}: malformed JSON: nesting exceeds the parser recursion limit")
        result["parse_kind"] = strict_inputs.KIND_TOO_DEEP
        return result
    result["ok_parse"] = True
    return result


def _dedupe_errors(errors: list[str]) -> list[str]:
    """Drop repeated strings while preserving first-seen order."""
    seen: set[str] = set()
    unique: list[str] = []
    for error in errors:
        if error in seen:
            continue
        seen.add(error)
        unique.append(error)
    return unique


def _bound_errors(errors: list[str]) -> tuple[list[str], bool]:
    """Bound receipt errors by entry count, per-entry length, and aggregate bytes."""
    truncated = len(errors) > MAX_ERRORS
    bounded: list[str] = []
    total = 0
    for error in errors[:MAX_ERRORS]:
        text = error
        if len(text) > MAX_ERROR_CHARS:
            text = text[:MAX_ERROR_CHARS]
            truncated = True
        size = len(text.encode("utf-8"))
        if total + size > MAX_ERROR_TEXT_BYTES:
            truncated = True
            break
        bounded.append(text)
        total += size
    return bounded, truncated


def _safe_pin_path(repo_root: Path, value: Any) -> Path:
    if not isinstance(value, str) or not value:
        raise strict_inputs.StrictInputError(
            value, "pin path must be a non-empty string", strict_inputs.KIND_PATH
        )
    pure = PurePosixPath(value)
    if not pure.parts or pure.is_absolute() or ".." in pure.parts:
        raise strict_inputs.StrictInputError(
            value, "pin path is not a safe repo-relative POSIX path", strict_inputs.KIND_PATH
        )
    return repo_root.joinpath(*pure.parts)


def _add_pin(
    pins: list[dict[str, Any]],
    errors: list[str],
    key: str,
    path: Any,
    size: Any,
    digest: Any,
    *,
    size_required: bool,
) -> None:
    if path is None:
        errors.append(f"pin {key}: path metadata is missing")
        return
    if not isinstance(path, str):
        errors.append(f"pin {key}: path metadata must be a string")
        return
    pins.append(
        {
            "key": key,
            "path": path,
            "bytes": size,
            "sha256": digest,
            "size_required": size_required,
        }
    )


def _collect_pins(scenario: dict[str, Any], errors: list[str]) -> list[dict[str, Any]]:
    """Collect every embedded base/retired pin as path plus expected size/digest."""
    pins: list[dict[str, Any]] = []
    base = scenario.get("base_scenario")
    if not isinstance(base, dict):
        errors.append("pins: scenario.base_scenario must be an object")
    else:
        for key in sorted(base):
            if not key.endswith("_path"):
                continue
            prefix = key[: -len("_path")]
            digest_key = "sha256" if key == "scenario_path" else f"{prefix}_sha256"
            _add_pin(
                pins,
                errors,
                f"base_scenario.{key}",
                base.get(key),
                base.get(f"{prefix}_bytes"),
                base.get(digest_key),
                size_required=True,
            )
        if "scenario_path" not in base:
            scenario_id = base.get("scenario_id")
            if isinstance(scenario_id, str) and SCENARIO_ID_RE.fullmatch(scenario_id):
                _add_pin(
                    pins,
                    errors,
                    "base_scenario.sha256",
                    f"examples/{scenario_id}/scenario.json",
                    base.get("scenario_bytes"),
                    base.get("sha256"),
                    size_required=False,
                )
                if "allocation_sha256" in base:
                    _add_pin(
                        pins,
                        errors,
                        "base_scenario.allocation_sha256",
                        f"examples/{scenario_id}/allocation/allocation.json",
                        None,
                        base.get("allocation_sha256"),
                        size_required=False,
                    )
                else:
                    errors.append(
                        "pin base_scenario.allocation_sha256: sha256 metadata is missing"
                    )
            else:
                errors.append(
                    "pins: base_scenario.scenario_id cannot derive legacy scalar pin paths"
                )
    retired = scenario.get("retired_repos")
    if retired is not None:
        if not isinstance(retired, list):
            errors.append("pins: scenario.retired_repos must be a list")
        else:
            for index, item in enumerate(retired):
                if not isinstance(item, dict):
                    errors.append(f"pins: retired_repos[{index}] must be an object")
                    continue
                _add_pin(
                    pins,
                    errors,
                    f"retired_repos[{index}].frozen_settlement_004_contribution_path",
                    item.get("frozen_settlement_004_contribution_path"),
                    item.get("frozen_settlement_004_bytes"),
                    item.get("frozen_settlement_004_sha256"),
                    size_required=True,
                )
    pins.sort(key=lambda pin: (pin["path"], pin["key"]))
    return pins


def _verify_pins(
    scenario: dict[str, Any],
    repo_root: Path,
    checks: dict[str, str],
    errors: list[str],
    settlement: str,
) -> tuple[int, int]:
    """Verify every embedded pin and the minimum pin coverage for the generation."""
    before = len(errors)
    pins = _collect_pins(scenario, errors)
    failures = len(errors) - before
    minimum = EXPECTED_MIN_PINS.get(settlement, 0)
    if len(pins) < minimum:
        failures += 1
        errors.append(
            f"pins: insufficient pin coverage for settlement-{settlement} "
            f"(expected at least {minimum}, found {len(pins)})"
        )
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
            errors.append(
                f"{label}: max_bytes must be an integer, got "
                f"{type(expected_bytes).__name__} {expected_bytes!r}"
            )
        elif expected_bytes <= 0:
            metadata_ok = False
            failures += 1
            errors.append(f"{label}: max_bytes must be non-negative, got {expected_bytes}")
        if not metadata_ok:
            continue
        cap = expected_bytes if expected_bytes is not None else strict_inputs.MAX_PIN_BYTES
        try:
            path = _safe_pin_path(repo_root, display)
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
            errors.append(
                f"pin {display}: byte mismatch (expected {expected_bytes}, found {len(raw)})"
            )
            continue
        digest = _sha256(raw)
        if digest is None:
            failures += 1
            errors.append(f"pin {display}: out of memory while hashing")
            continue
        if digest != expected_sha:
            failures += 1
            errors.append(
                f"pin {display}: sha256 mismatch (expected {expected_sha}, found {digest})"
            )
    checks["pins"] = CHECK_FAIL if failures else CHECK_PASS
    return len(pins), failures


def _verify_contract_pin(
    settlement: str, checks: dict[str, str], errors: list[str]
) -> dict[str, Any]:
    """Read and compare the pinned contract module, recording identity info."""
    name = SETTLEMENTS[settlement][0]
    expected_bytes, expected_sha = CONTRACT_PINS[settlement]
    info: dict[str, Any] = {
        "name": name,
        "bytes": None,
        "sha256": None,
        "pinned_bytes": expected_bytes,
        "pinned_sha256": expected_sha,
    }
    try:
        raw = strict_inputs.read_regular_file(
            MODULE_DIR / name, max_bytes=expected_bytes, label="contract module"
        )
    except strict_inputs.StrictInputError as exc:
        checks["contract_pin"] = CHECK_FAIL
        errors.append(f"contract {name}: {exc.reason}")
        return info
    info["bytes"] = len(raw)
    info["sha256"] = _sha256(raw)
    if info["sha256"] is None:
        checks["contract_pin"] = CHECK_FAIL
        errors.append(f"contract {name}: out of memory while hashing")
        return info
    if len(raw) != expected_bytes:
        checks["contract_pin"] = CHECK_FAIL
        errors.append(
            f"contract {name}: byte mismatch (expected {expected_bytes}, found {len(raw)})"
        )
    elif info["sha256"] != expected_sha:
        checks["contract_pin"] = CHECK_FAIL
        errors.append(
            f"contract {name}: sha256 mismatch (expected {expected_sha}, found {info['sha256']})"
        )
    else:
        checks["contract_pin"] = CHECK_PASS
    return info


def _validate_scenario(
    module: Any, settlement: str, scenario: Any, checks: dict[str, str], errors: list[str]
) -> list[str]:
    try:
        if settlement == "004":
            return list(module.validate_scenario(scenario))
        return list(module.validate_scenario(scenario, raise_on_error=False))
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        return [f"scenario validator failed: {exc}"]
    except (MemoryError, RecursionError) as exc:
        checks["work_cap"] = CHECK_FAIL
        return [f"scenario validator exhausted resources: {type(exc).__name__}"]


def _validate_contribution(
    module: Any,
    settlement: str,
    artifact: Any,
    scenario: Any,
    scenario_sha: str,
    repo_root: Path,
    checks: dict[str, str],
) -> list[str]:
    try:
        if settlement == "004":
            return list(
                module.validate_contribution(artifact, scenario, scenario_sha, repo_root=repo_root)
            )
        return list(
            module.validate_contribution(
                artifact, scenario, scenario_sha, repo_root=repo_root, raise_on_error=False
            )
        )
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        return [f"contribution validator failed: {exc}"]
    except (MemoryError, RecursionError) as exc:
        checks["work_cap"] = CHECK_FAIL
        return [f"contribution validator exhausted resources: {type(exc).__name__}"]


def _aggregate_stage(
    checks: dict[str, str],
    key: str,
    read_kinds: list[str],
    parse_kinds: list[str],
    *,
    fail_kinds: tuple[str, ...],
    ok_when_all_parsed: bool,
) -> None:
    if any(kind in fail_kinds for kind in [*read_kinds, *parse_kinds]):
        checks[key] = CHECK_FAIL
    elif ok_when_all_parsed and not read_kinds and not parse_kinds:
        checks[key] = CHECK_PASS


def evaluate(
    settlement: str, scenario_path: Path, artifact_path: Path, repo_root: Path
) -> dict[str, Any]:
    """Build one receipt. Read, parse, and resource failures are recorded, never raised."""
    scenario_display = _repo_relative(scenario_path, repo_root)
    artifact_display = _repo_relative(artifact_path, repo_root)
    checks = {key: CHECK_NOT_EVALUATED for key in CHECK_KEYS}
    errors: list[str] = []

    contract_info = _verify_contract_pin(settlement, checks, errors)
    module: Any = None
    if checks["contract_pin"] == CHECK_PASS:
        try:
            module = _contract(settlement)
        except (ImportError, OSError, SyntaxError, ValueError, AttributeError) as exc:
            checks["contract_pin"] = CHECK_FAIL
            errors.append(f"contract {contract_info['name']}: import failed: {exc}")

    _, scenario_schema, artifact_schema = SETTLEMENTS[settlement]

    scenario = _try_load(
        scenario_path, label="scenario", displayed_path=scenario_display, errors=errors
    )
    artifact = _try_load(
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

    _aggregate_stage(
        checks,
        "utf8",
        read_kinds,
        parse_kinds,
        fail_kinds=(strict_inputs.KIND_UTF8,),
        ok_when_all_parsed=True,
    )
    _aggregate_stage(
        checks,
        "duplicate_keys",
        read_kinds,
        parse_kinds,
        fail_kinds=(strict_inputs.KIND_DUPLICATE_KEY,),
        ok_when_all_parsed=True,
    )
    _aggregate_stage(
        checks,
        "nonfinite_numbers",
        read_kinds,
        parse_kinds,
        fail_kinds=(strict_inputs.KIND_NONFINITE, strict_inputs.KIND_INT_DIGITS),
        ok_when_all_parsed=True,
    )
    _aggregate_stage(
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
        pin_count, pin_failures = _verify_pins(
            scenario["obj"], repo_root, checks, errors, settlement
        )

    scenario_errors: list[str] = []
    if scenario["ok_parse"] and module is not None:
        scenario_errors = _validate_scenario(
            module, settlement, scenario["obj"], checks, errors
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
        contract_errors = _validate_contribution(
            module,
            settlement,
            artifact["obj"],
            scenario["obj"],
            scenario["sha256"],
            repo_root,
            checks,
        )
        if contract_errors:
            errors.extend(f"artifact {artifact_display}: {error}" for error in contract_errors)
        checks["contribution_contract"] = CHECK_FAIL if contract_errors else CHECK_PASS

    errors = _dedupe_errors(errors)
    error_count = len(errors)
    bounded_errors, errors_truncated = _bound_errors(errors)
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
        errors = _dedupe_errors(errors)
        error_count = len(errors)
        bounded_errors, errors_truncated = _bound_errors(errors)
    else:
        checks["generator_hash"] = CHECK_PASS
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "settlement": settlement,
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
        },
        "artifact": {
            "path": artifact_display,
            "bytes": len(artifact["raw"]),
            "sha256": artifact["sha256"],
        },
        "valid": error_count == 0 and all(value == CHECK_PASS for value in checks.values()),
        "unsafe_io": checks["byte_cap"] == CHECK_FAIL
        or bool(UNSAFE_READ_KINDS.intersection(read_kinds)),
        "error_count": error_count,
        "errors": bounded_errors,
        "errors_truncated": errors_truncated,
        "checks": checks,
        "pin_count": pin_count,
        "pin_failures": pin_failures,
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
    return (json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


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


def _write_receipt(out_path: Path, receipt: dict[str, Any]) -> None:
    payload = serialize_receipt(receipt)
    raw_parent = out_path.parent
    try:
        parent = raw_parent.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as exc:
        raise strict_inputs.StrictInputError(
            out_path,
            f"output parent directory does not exist, loops, or is unreadable: "
            f"{raw_parent} ({exc})",
            strict_inputs.KIND_OUTPUT,
        ) from exc
    if not parent.is_dir():
        raise strict_inputs.StrictInputError(
            out_path, f"output parent is not a directory: {parent}", strict_inputs.KIND_OUTPUT
        )
    try:
        destination_stat = os.lstat(out_path)
    except FileNotFoundError:
        destination_stat = None
    except OSError as exc:
        raise strict_inputs.StrictInputError(
            out_path, f"output destination cannot be inspected: {exc.strerror or exc}", strict_inputs.KIND_OUTPUT
        ) from exc
    if destination_stat is not None:
        if stat.S_ISLNK(destination_stat.st_mode):
            raise strict_inputs.StrictInputError(
                out_path, f"output destination is a symlink (parent {parent})", strict_inputs.KIND_OUTPUT
            )
        if not stat.S_ISREG(destination_stat.st_mode):
            raise strict_inputs.StrictInputError(
                out_path, f"output destination is not a regular file (parent {parent})", strict_inputs.KIND_OUTPUT
            )
    try:
        descriptor, temporary = tempfile.mkstemp(
            dir=parent, prefix=f".{out_path.name}.", suffix=".tmp"
        )
    except OSError as exc:
        raise strict_inputs.StrictInputError(
            out_path,
            f"cannot create temporary output under {parent}: {exc.strerror or exc}",
            strict_inputs.KIND_OUTPUT,
        ) from exc
    temporary_path = Path(temporary)
    mode = stat.S_IMODE(destination_stat.st_mode) if destination_stat is not None else 0o644
    try:
        try:
            os.fchmod(descriptor, mode)
        except OSError as exc:
            raise strict_inputs.StrictInputError(
                out_path,
                f"cannot set output permissions under {parent}: {exc.strerror or exc}",
                strict_inputs.KIND_OUTPUT,
            ) from exc
        view = memoryview(payload)
        while view:
            try:
                written = os.write(descriptor, view)
            except OSError as exc:
                raise strict_inputs.StrictInputError(
                    out_path, f"cannot write output under {parent}: {exc.strerror or exc}", strict_inputs.KIND_OUTPUT
                ) from exc
            if written <= 0:
                raise strict_inputs.StrictInputError(
                    out_path, f"short write under {parent}: wrote 0 bytes", strict_inputs.KIND_OUTPUT
                )
            view = view[written:]
        try:
            os.fsync(descriptor)
        except OSError as exc:
            raise strict_inputs.StrictInputError(
                out_path, f"cannot flush output under {parent}: {exc.strerror or exc}", strict_inputs.KIND_OUTPUT
            ) from exc
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            os.unlink(temporary_path)
        except OSError:
            pass
        raise
    close_error: OSError | None = None
    try:
        os.close(descriptor)
    except OSError as exc:
        close_error = exc
    try:
        os.replace(temporary_path, out_path)
    except OSError as exc:
        try:
            os.unlink(temporary_path)
        except OSError:
            pass
        raise strict_inputs.StrictInputError(
            out_path,
            f"cannot replace output under {parent}: {exc.strerror or exc}",
            strict_inputs.KIND_OUTPUT,
        ) from exc
    if close_error is not None:
        raise strict_inputs.StrictInputError(
            out_path,
            f"cannot close output under {parent}: {close_error.strerror or close_error}",
            strict_inputs.KIND_OUTPUT,
        )
    _fsync_directory(parent)


def _emit_verdict(
    receipt: dict[str, Any], settlement: str, stream: Any, *, receipt_written: bool = True
) -> bool:
    suffix = "" if receipt_written else " (receipt not written)"
    if receipt["valid"]:
        label = "OK" if receipt_written else "VALID"
        print(
            f"{label}: settlement-{settlement} preflight passed "
            f"(valid=true, {receipt['artifact']['bytes']} artifact bytes, "
            f"sha256={receipt['artifact']['sha256']}){suffix}",
            file=stream,
        )
        return True
    print(
        f"INVALID: settlement-{settlement} preflight failed "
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
    except UsageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    scenario_path = _resolve_input(args.scenario, repo_root)
    artifact_path = _resolve_input(args.artifact, repo_root)
    receipt = evaluate(args.settlement, scenario_path, artifact_path, repo_root)
    if args.out is not None:
        try:
            _write_receipt(Path(args.out), receipt)
        except strict_inputs.StrictInputError as exc:
            print(f"RECEIPT_WRITE_FAILED: {exc}", file=sys.stderr)
            _emit_verdict(receipt, args.settlement, sys.stderr, receipt_written=False)
            return 2
    else:
        sys.stdout.write(serialize_receipt(receipt).decode("utf-8"))
    _emit_verdict(receipt, args.settlement, sys.stderr)
    if receipt["valid"]:
        return 0
    return 2 if receipt["unsafe_io"] else 1


def _diff_paths(expected: Any, actual: Any, prefix: str = "", out: list[str] | None = None) -> list[str]:
    """List bounded JSON paths where two parsed receipts differ."""
    if out is None:
        out = []
    if len(out) >= 8:
        return out
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(set(expected) | set(actual)):
            location = f"{prefix}.{key}" if prefix else key
            if key not in expected or key not in actual:
                out.append(location)
            else:
                _diff_paths(expected[key], actual[key], location, out)
            if len(out) >= 8:
                break
        return out
    if isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            out.append(f"{prefix} (length {len(expected)} -> {len(actual)})")
        for index in range(min(len(expected), len(actual))):
            _diff_paths(expected[index], actual[index], f"{prefix}[{index}]", out)
            if len(out) >= 8:
                break
        return out
    if expected != actual or type(expected) is not type(actual):
        out.append(prefix or "<root>")
    return out


def _is_version_tag(value: Any) -> bool:
    return isinstance(value, str) and PYTHON_VERSION_RE.fullmatch(value) is not None


def _python_version_only_difference(expected: Any, actual: Any) -> bool:
    """True when the only differing path is a strict MAJOR.MINOR.PATCH runtime tag."""
    old = expected.get("python_version") if isinstance(expected, dict) else None
    new = actual.get("python_version") if isinstance(actual, dict) else None
    if not (_is_version_tag(old) and _is_version_tag(new)):
        return False
    return _diff_paths(expected, actual) == ["python_version"]


def _failure_summary(receipt: dict[str, Any]) -> str:
    failing = [key for key, value in receipt["checks"].items() if value == CHECK_FAIL]
    parts: list[str] = []
    if failing:
        parts.append("checks: " + ", ".join(failing))
    if receipt["errors"]:
        parts.append("first error: " + receipt["errors"][0][:200])
    return "; ".join(parts) or "no failing check"


def check_receipts(examples_dir: Path) -> int:
    """Regenerate, byte-compare except the runtime tag, and validity-check all four canonical receipts."""
    examples_dir = Path(examples_dir)
    for settlement in sorted(SETTLEMENTS):
        scenario_path = REPO_ROOT / "examples" / f"settlement-{settlement}" / "scenario.json"
        artifact_path = REPO_ROOT / "examples" / f"settlement-{settlement}" / "operations-contribution.json"
        expected_path = examples_dir / f"settlement-{settlement}.json"
        display = _repo_relative(expected_path, REPO_ROOT)
        try:
            receipt = evaluate(settlement, scenario_path, artifact_path, REPO_ROOT)
        except (MemoryError, RecursionError) as exc:
            print(
                f"CHECK_ERROR: settlement-{settlement}: evaluator exhausted resources: {type(exc).__name__}",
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
            if parsed_payload is not None and _python_version_only_difference(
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
                    changed = _diff_paths(parsed_expected, parsed_payload)
                detail = ", ".join(changed) if changed else "<serialization>"
                print(
                    f"DRIFT: {display} differs from the regenerated receipt "
                    f"(expected {len(expected)} bytes, rebuilt {len(payload)} bytes; {detail})",
                    file=sys.stderr,
                )
                return 1
        if not receipt["valid"]:
            print(
                f"INVALID: {display} (valid=false, {receipt['error_count']} errors; "
                f"{_failure_summary(receipt)})",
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

    p_pre = sub.add_parser("preflight", help="Run the strict preflight for one settlement pair.")
    p_pre.add_argument("--settlement", required=True, choices=sorted(SETTLEMENTS))
    p_pre.add_argument("--scenario", required=True)
    p_pre.add_argument("--artifact", required=True)
    p_pre.add_argument(
        "--repo-root",
        default=None,
        help=(
            "Repository root used to resolve relative --scenario/--artifact inputs, "
            "verify embedded pins, and render repo-relative receipt paths "
            "(default: the directory containing this script)."
        ),
    )
    p_pre.add_argument(
        "--out", default=None, help="Receipt path, resolved against the current working directory."
    )
    p_pre.set_defaults(func=_cmd_preflight)

    p_check = sub.add_parser("check", help="Compare all four canonical receipts byte-exactly.")
    p_check.set_defaults(func=_cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

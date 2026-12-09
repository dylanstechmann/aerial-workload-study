#!/usr/bin/env python3
"""Additive strict preflight for the pinned settlement-004..007 contract pairs.

Reads the canonical scenario/artifact pairs with :mod:`strict_inputs`, then calls
the pinned vendored validators in memory. The pinned contracts and artifacts are
never modified. The emitted receipt is deterministic synthetic bookkeeping and
carries fail-closed non-authorization flags.

Usage:
    python3 -B settlement_preflight.py preflight --settlement 007 \
        --scenario examples/settlement-007/scenario.json \
        --artifact examples/settlement-007/operations-contribution.json --out /tmp/receipt.json
    python3 -B settlement_preflight.py check
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any

import strict_inputs

SCHEMA = "synthetic-aerial-settlement-preflight/1"
MAX_ERRORS = 20
MAX_ERROR_CHARS = 400
MAX_ERROR_TEXT_BYTES = 16 * 1024
REPO_ROOT = Path(__file__).resolve().parent
CANONICAL_DIR = REPO_ROOT / "examples" / "settlement-preflight"

SETTLEMENTS: dict[str, tuple[str, str, str]] = {
    "004": ("settlement_004_contract", "settlement-operations-scenario/2", "operations-contribution/2"),
    "005": ("settlement_005_contract", "settlement-operations-scenario/3", "operations-contribution/3"),
    "006": ("settlement_006_contract", "settlement-operations-scenario/4", "operations-contribution/4"),
    "007": ("settlement_007_contract", "settlement-operations-scenario/5", "operations-contribution/5"),
}

CHECK_KEYS = (
    "strict_regular_file",
    "no_symlink_parent",
    "byte_cap",
    "utf8",
    "duplicate_keys",
    "nonfinite_numbers",
    "schema",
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
    "synthetic offline bookkeeping only; no physical or gate authorization",
    "a valid receipt still requires human review",
)


def _contract(settlement: str) -> Any:
    return importlib.import_module(SETTLEMENTS[settlement][0])


def _repo_relative(path: Path, repo_root: Path) -> str:
    absolute = Path(os.path.abspath(path))
    root = Path(os.path.abspath(repo_root))
    try:
        relative = absolute.relative_to(root)
    except ValueError:
        relative = Path(os.path.relpath(absolute, root))
    return relative.as_posix()


def _try_load(
    path: Path,
    *,
    label: str,
    displayed_path: str,
    checks: dict[str, bool],
    errors: list[str],
) -> tuple[Any, bytes, str | None, bool, str | None]:
    """Strictly read and parse one document, recording failures instead of raising."""
    try:
        raw = strict_inputs.read_regular_file(
            path, max_bytes=strict_inputs.MAX_INPUT_BYTES, label=label
        )
    except strict_inputs.StrictInputError as exc:
        checks["strict_regular_file"] = False
        if "symlinked parent" in exc.reason:
            checks["no_symlink_parent"] = False
        if "byte" in exc.reason and "limit" in exc.reason:
            checks["byte_cap"] = False
        errors.append(f"{label} {displayed_path}: {exc.reason}")
        return None, b"", None, False, exc.reason
    digest = hashlib.sha256(raw).hexdigest()
    try:
        obj = strict_inputs.parse_strict_json(raw, displayed_path)
    except strict_inputs.StrictInputError as exc:
        reason = exc.reason
        if reason.startswith("duplicate JSON object key"):
            checks["duplicate_keys"] = False
        elif reason.startswith(("nonstandard JSON number", "nonfinite JSON number")) or " digit" in reason:
            checks["nonfinite_numbers"] = False
        elif "UTF-8" in reason:
            checks["utf8"] = False
        errors.append(f"{label} {displayed_path}: {reason}")
        return None, raw, digest, False, reason
    return obj, raw, digest, True, None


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


def _validate_scenario(module: Any, settlement: str, scenario: Any) -> list[str]:
    try:
        if settlement == "004":
            return list(module.validate_scenario(scenario))
        return list(module.validate_scenario(scenario, raise_on_error=False))
    except (KeyError, TypeError, ValueError) as exc:
        return [f"scenario validator failed: {exc}"]


def _validate_contribution(
    module: Any, settlement: str, artifact: Any, scenario: Any, scenario_sha: str, repo_root: Path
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
    except (KeyError, TypeError, ValueError) as exc:
        return [f"contribution validator failed: {exc}"]


def evaluate(
    settlement: str, scenario_path: Path, artifact_path: Path, repo_root: Path
) -> dict[str, Any]:
    """Build one receipt. Read and parse failures are recorded, never raised."""
    scenario_display = _repo_relative(scenario_path, repo_root)
    artifact_display = _repo_relative(artifact_path, repo_root)
    checks = {key: True for key in CHECK_KEYS}
    errors: list[str] = []

    module = _contract(settlement)
    _, scenario_schema, artifact_schema = SETTLEMENTS[settlement]

    scenario, scenario_raw, scenario_sha, scenario_ok, _ = _try_load(
        scenario_path, label="scenario", displayed_path=scenario_display, checks=checks, errors=errors
    )
    artifact, artifact_raw, artifact_sha, artifact_ok, _ = _try_load(
        artifact_path, label="artifact", displayed_path=artifact_display, checks=checks, errors=errors
    )

    if not scenario_ok or not artifact_ok:
        checks["schema"] = False
        checks["contribution_contract"] = False

    if scenario_ok:
        if not isinstance(scenario, dict):
            checks["schema"] = False
            checks["contribution_contract"] = False
            errors.append(f"scenario {scenario_display}: scenario root must be a JSON object")
        elif scenario.get("schema") != scenario_schema:
            checks["schema"] = False
            errors.append(f"scenario {scenario_display}: schema must be {scenario_schema!r}")
    if artifact_ok:
        if not isinstance(artifact, dict):
            checks["schema"] = False
            checks["contribution_contract"] = False
            errors.append(f"artifact {artifact_display}: artifact root must be a JSON object")
        elif artifact.get("schema") != artifact_schema:
            checks["schema"] = False
            errors.append(f"artifact {artifact_display}: schema must be {artifact_schema!r}")

    scenario_errors: list[str] = []
    if scenario_ok:
        scenario_errors = _validate_scenario(module, settlement, scenario)
        errors.extend(f"scenario {scenario_display}: {error}" for error in scenario_errors)

    if (
        artifact_ok
        and isinstance(artifact, dict)
        and scenario_ok
        and isinstance(scenario, dict)
        and not scenario_errors
    ):
        contract_errors = _validate_contribution(
            module, settlement, artifact, scenario, scenario_sha, repo_root
        )
        if contract_errors:
            checks["contribution_contract"] = False
            errors.extend(f"artifact {artifact_display}: {error}" for error in contract_errors)
    else:
        checks["contribution_contract"] = False

    errors = _dedupe_errors(errors)
    error_count = len(errors)
    bounded_errors, errors_truncated = _bound_errors(errors)
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "settlement": settlement,
        "scenario": {"path": scenario_display, "bytes": len(scenario_raw), "sha256": scenario_sha},
        "artifact": {"path": artifact_display, "bytes": len(artifact_raw), "sha256": artifact_sha},
        "valid": error_count == 0 and all(checks.values()),
        "error_count": error_count,
        "errors": bounded_errors,
        "errors_truncated": errors_truncated,
        "checks": checks,
        "authorizes": [],
        "notes": list(NOTES),
        "max_input_bytes": strict_inputs.MAX_INPUT_BYTES,
    }
    receipt.update(FAIL_CLOSED_FLAGS)
    return receipt


def serialize_receipt(receipt: dict[str, Any]) -> bytes:
    return (json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def _write_receipt(out_path: Path, receipt: dict[str, Any]) -> None:
    payload = serialize_receipt(receipt)
    parent = out_path.parent
    if parent.is_symlink():
        raise strict_inputs.StrictInputError(out_path, "output parent directory is a symlink")
    if not parent.exists():
        raise strict_inputs.StrictInputError(out_path, "output parent directory does not exist")
    if out_path.is_symlink():
        raise strict_inputs.StrictInputError(out_path, "output destination is a symlink")
    if out_path.exists() and not stat.S_ISREG(os.lstat(out_path).st_mode):
        raise strict_inputs.StrictInputError(out_path, "output destination is not a regular file")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(out_path, flags, 0o644)
    except OSError as exc:
        raise strict_inputs.StrictInputError(out_path, f"cannot open output: {exc.strerror or exc}") from exc
    try:
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
    finally:
        os.close(descriptor)


def _cmd_preflight(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root) if args.repo_root else Path.cwd()
    try:
        receipt = evaluate(args.settlement, Path(args.scenario), Path(args.artifact), repo_root)
    except strict_inputs.StrictInputError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.out is not None:
        try:
            _write_receipt(Path(args.out), receipt)
        except strict_inputs.StrictInputError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(serialize_receipt(receipt).decode("utf-8"))
    if receipt["valid"]:
        print(
            f"OK: settlement-{args.settlement} preflight passed "
            f"({receipt['artifact']['bytes']} artifact bytes, sha256={receipt['artifact']['sha256']})",
            file=sys.stderr,
        )
        return 0
    unsafe_io = not receipt["checks"]["strict_regular_file"] or not receipt["checks"]["byte_cap"]
    print(
        f"INVALID: settlement-{args.settlement} preflight failed "
        f"({receipt['error_count']} errors)",
        file=sys.stderr,
    )
    for error in receipt["errors"]:
        print(f"- {error}", file=sys.stderr)
    if receipt["errors_truncated"]:
        print(
            f"- ... {receipt['error_count'] - len(receipt['errors'])} more or truncated",
            file=sys.stderr,
        )
    return 2 if unsafe_io else 1


def check_receipts(examples_dir: Path) -> int:
    """Regenerate, byte-compare, and validity-check all four canonical receipts."""
    examples_dir = Path(examples_dir)
    for settlement in sorted(SETTLEMENTS):
        scenario_path = REPO_ROOT / "examples" / f"settlement-{settlement}" / "scenario.json"
        artifact_path = REPO_ROOT / "examples" / f"settlement-{settlement}" / "operations-contribution.json"
        expected_path = examples_dir / f"settlement-{settlement}.json"
        try:
            receipt = evaluate(settlement, scenario_path, artifact_path, REPO_ROOT)
            expected = strict_inputs.read_regular_file(
                expected_path,
                max_bytes=strict_inputs.MAX_INPUT_BYTES,
                label="canonical receipt",
            )
            strict_inputs.parse_strict_json(expected, expected_path)
        except (OSError, strict_inputs.StrictInputError) as exc:
            print(f"ERROR: settlement-{settlement}: {exc}", file=sys.stderr)
            return 1
        payload = serialize_receipt(receipt)
        if payload != expected:
            print(
                f"DRIFT: {_repo_relative(expected_path, REPO_ROOT)} "
                f"(expected {len(expected)} bytes, rebuilt {len(payload)} bytes)",
                file=sys.stderr,
            )
            return 1
        if not receipt["valid"]:
            print(
                f"INVALID: {_repo_relative(expected_path, REPO_ROOT)} "
                f"(valid=false, {receipt['error_count']} errors)",
                file=sys.stderr,
            )
            return 1
        print(
            f"OK: {_repo_relative(expected_path, REPO_ROOT)} "
            f"(valid=true, {len(payload)} bytes)"
        )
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
            "Reference root for repo-relative receipt paths and source_ref "
            "existence checks (default: current working directory)."
        ),
    )
    p_pre.add_argument("--out", default=None)
    p_pre.set_defaults(func=_cmd_preflight)

    p_check = sub.add_parser("check", help="Compare all four canonical receipts byte-exactly.")
    p_check.set_defaults(func=_cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

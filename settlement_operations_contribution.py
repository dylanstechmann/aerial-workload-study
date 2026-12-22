#!/usr/bin/env python3
"""Synthetic settlement-003 Operations & Longevity contribution emitter for aerial-workload-study.

AI-assisted personal hobby and learning prototype for ``aerial-workload-study``
(zone ``drone-ops``) implementing the ``operations-contribution/1`` contract
from ``habitat-resource-sandbox`` (vendored byte-exact in
``settlement_operations.py``).

All quantities, weekly task hours, and software-agent capacities are synthetic
and illustrative (evidence-only workload simulation). ``BG-001..015`` remain
UNRESOLVED, ``sustainability`` remains ``not_assessed``, and
``deep-space-ship`` remains ``exploratory_deferred``. Fail-closed
non-authorization boundaries remain active (``controls_robot: false``,
``controls_flight: false``, ``physical_operation_authorized: false``,
``construction_authorized: false``, ``site_approved: false``,
``resolves_human_gate: false``, ``human_review_still_required: true``).
No clinical, wet-lab, flight, robotics, habitation, agronomic, fabrication, or
construction readiness is claimed.
"""

from __future__ import annotations

import argparse
from decimal import Decimal
from pathlib import Path
import sys
from typing import Any

import audit
import cli_hygiene
import safe_outputs
import settlement_operations as so
import strict_inputs


REPO_ROOT = Path(__file__).resolve().parent
REPO_NAME = "aerial-workload-study"
ZONE_ID = "drone-ops"

DEFAULT_SCENARIO_PATH = REPO_ROOT / "examples" / "settlement-003" / "scenario.json"
DEFAULT_HANDOFFS_PATH = REPO_ROOT / "handoffs.json"
DEFAULT_CONTRIBUTION_OUT_PATH = (
    REPO_ROOT / "examples" / "settlement-003" / "operations-contribution.json"
)
VENDORED_VALIDATOR_PATH = REPO_ROOT / "settlement_operations.py"

PINNED_SCENARIO_BYTES = 11221
PINNED_SCENARIO_SHA256 = (
    "c5ec0463af9f6ed752ff8cb39713ca837bd8c80b98f7d0114fa46f3c4c8219c6"
)
PINNED_VALIDATOR_BYTES = 43666
PINNED_VALIDATOR_SHA256 = (
    "fb45a5010c0db2917913efa9fc7dfab8d63b81b9a0612ff7718751b9122ec402"
)
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)

GENERATED_BY = (
    "python3 -B settlement_operations_contribution.py emit-settlement-003 "
    "--out examples/settlement-003/operations-contribution.json"
)

SOFTWARE_AGENT_SITE_IDS: tuple[str, ...] = (
    "earth-subsurface",
    "earth-surface-rural-florida",
    "earth-underwater",
    "mars-subsurface",
    "moon-subsurface",
    "orbital-station",
    "satellite-platform",
    "sky-island",
)
AUTO_AUDIT_SITE_IDS: tuple[str, ...] = (
    "earth-subsurface",
    "earth-surface-rural-florida",
    "mars-subsurface",
    "sky-island",
)
HUMAN_REVIEW_SITE_IDS: tuple[str, ...] = (
    "earth-subsurface",
    "earth-surface-rural-florida",
    "sky-island",
)

SOFTWARE_AGENT_HOURS_PER_WEEK = Decimal("40")
AUTO_AUDIT_HOURS_PER_WEEK = Decimal("3.5")
HUMAN_REVIEW_HOURS_PER_WEEK = Decimal("1")
BASELINE_AUDIT_AS_OF_MINUTE = 60


def _read_regular_bytes(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a bounded regular file via strict_inputs while preserving symlink diagnostics."""
    try:
        return strict_inputs.read_regular_file(path, max_bytes=max_bytes, label=label)
    except strict_inputs.StrictInputError as exc:
        if exc.kind in (strict_inputs.KIND_SYMLINK, strict_inputs.KIND_SYMLINK_PARENT):
            raise so.OperationsError(f"refusing to read through symlink path: {path}") from exc
        raise so.OperationsError(str(exc)) from exc


def _load_strict_json_file(
    path: Path, *, max_bytes: int = strict_inputs.MAX_INPUT_BYTES, label: str
) -> tuple[Any, bytes]:
    raw = _read_regular_bytes(path, max_bytes=max_bytes, label=label)
    try:
        parsed = strict_inputs.parse_strict_json(raw, path, max_bytes=max_bytes)
    except strict_inputs.StrictInputError as exc:
        raise so.OperationsError(str(exc)) from exc
    return parsed, raw


def _redact_cli_text(text: str) -> str:
    return cli_hygiene.sanitize_terminal_text(cli_hygiene.redact_host_paths(text, REPO_ROOT))


def _format_safe_output_error(out_path: Path | str, exc: safe_outputs.SafeOutputError) -> str:
    if exc.kind in (safe_outputs.KIND_SYMLINK, safe_outputs.KIND_SYMLINK_PARENT):
        msg = f"refusing to write through symlink path: {out_path}"
    elif exc.kind in (safe_outputs.KIND_NOT_REGULAR, safe_outputs.KIND_INVALID_PATH):
        msg = f"refusing to write to non-regular file path: {out_path}"
    else:
        msg = str(exc)
    return _redact_cli_text(msg)


def _write_json_out(out_path: Path | str, obj: Any) -> int:
    """Atomically write canonical JSON to a regular non-symlink output path."""
    try:
        payload = so.canonical_json_bytes(obj)
        safe_outputs.write_atomic_bytes(
            out_path,
            payload,
            max_bytes=strict_inputs.MAX_INPUT_BYTES,
            label="settlement-003 contribution output",
            create_parents=True,
            fsync=True,
        )
    except safe_outputs.SafeOutputError as exc:
        print(f"ERROR: {_format_safe_output_error(out_path, exc)}", file=sys.stderr)
        return 2
    except (OSError, so.OperationsError) as exc:
        print(f"ERROR: {_redact_cli_text(str(exc))}", file=sys.stderr)
        return 2
    display_out = cli_hygiene.redact_host_paths(str(out_path), REPO_ROOT)
    print(f"Wrote {display_out} ({len(payload)} bytes, sha256={so.sha256_bytes(payload)})")
    return 0


def verify_vendored_validator_pin(path: Path = VENDORED_VALIDATOR_PATH) -> str:
    """Verify byte length and SHA-256 digest of vendored ``settlement_operations.py``."""
    raw = _read_regular_bytes(
        path, max_bytes=strict_inputs.MAX_PIN_BYTES, label="vendored settlement_operations.py"
    )
    actual_sha = so.sha256_bytes(raw)
    if len(raw) != PINNED_VALIDATOR_BYTES:
        raise so.OperationsError(
            f"{path}: vendored validator byte-length mismatch "
            f"(expected {PINNED_VALIDATOR_BYTES}, got {len(raw)})"
        )
    if actual_sha != PINNED_VALIDATOR_SHA256:
        raise so.OperationsError(
            f"{path}: vendored validator SHA-256 mismatch "
            f"(expected {PINNED_VALIDATOR_SHA256}, got {actual_sha})"
        )
    return actual_sha


def load_pinned_scenario(
    scenario_path: Path = DEFAULT_SCENARIO_PATH,
    *,
    expected_sha256: str | None = PINNED_SCENARIO_SHA256,
) -> tuple[dict[str, Any], str]:
    """Load, validate, and optionally SHA-256-pin settlement-003 scenario.json."""
    scenario, raw = _load_strict_json_file(scenario_path, label="settlement-003 scenario")
    errors = so.validate_scenario(scenario)
    if errors:
        raise so.OperationsError(f"invalid scenario {scenario_path}: " + "; ".join(errors))
    scenario_sha = so.sha256_bytes(raw)
    if expected_sha256 is not None and scenario_sha != expected_sha256:
        raise so.OperationsError(
            f"scenario SHA-256 mismatch: expected {expected_sha256}, got {scenario_sha}"
        )
    return scenario, scenario_sha


def _audit_baseline_handoffs(handoffs_path: Path) -> tuple[int, int]:
    """Validate and audit handoffs.json at minute 60, returning (job_count, queued_count)."""
    handoffs_obj, raw = _load_strict_json_file(handoffs_path, label="handoffs fixture")
    if so.sha256_bytes(raw) != PINNED_HANDOFFS_SHA256:
        raise so.OperationsError(
            f"{handoffs_path}: handoffs.json SHA-256 mismatch (must remain untouched)"
        )
    reports = audit.audit_document(handoffs_obj, as_of=BASELINE_AUDIT_AS_OF_MINUTE)
    job_count = sum(int(entry["job_count"]) for entry in reports)
    queued_count = sum(len(entry["review_queue"]) for entry in reports)
    return job_count, queued_count


def build_operations_contribution(
    scenario_path: Path = DEFAULT_SCENARIO_PATH,
    handoffs_path: Path = DEFAULT_HANDOFFS_PATH,
    *,
    expected_scenario_sha256: str | None = PINNED_SCENARIO_SHA256,
    repo_root: Path | None = REPO_ROOT,
) -> dict[str, Any]:
    """Build canonical operations-contribution/1 object for aerial-workload-study."""
    scenario, scenario_sha = load_pinned_scenario(
        scenario_path, expected_sha256=expected_scenario_sha256
    )
    job_count, queued_count = _audit_baseline_handoffs(handoffs_path)

    capabilities = [
        {
            "capability_id": f"{REPO_NAME}:dispatch-evidence-audit-agent",
            "performer_class": "software_agent",
            "skills": ["scheduling_planning", "data_review_evidence"],
            "site_ids": list(SOFTWARE_AGENT_SITE_IDS),
            "max_safety_class": "S0_software_only",
            "hours_per_week": so.fmt_decimal(SOFTWARE_AGENT_HOURS_PER_WEEK),
            "readiness": "software",
            "status": "declared_assumption",
            "source_ref": "audit.py",
        }
    ]

    tasks = [
        {
            "task_id": f"{REPO_NAME}:automated-coverage-gap-dispatch-audit",
            "title": "Automated coverage-gap, survey provenance, and aerial dispatch-schedule audit",
            "zone_id": ZONE_ID,
            "site_ids": list(AUTO_AUDIT_SITE_IDS),
            "required_skills": ["scheduling_planning", "data_review_evidence"],
            "safety_class": "S0_software_only",
            "hours_per_week": so.fmt_decimal(AUTO_AUDIT_HOURS_PER_WEEK),
            "status": "declared_assumption",
            "source_ref": "domain_survey_evidence.py",
            "longevity_hallmarks": [],
        },
        {
            "task_id": f"{REPO_NAME}:human-coverage-gap-exception-review",
            "title": "Human review of flagged survey coverage-gap and unconfirmed handoff exceptions",
            "zone_id": ZONE_ID,
            "site_ids": list(HUMAN_REVIEW_SITE_IDS),
            "required_skills": ["data_review_evidence"],
            "safety_class": "S3_crew_judgement_only",
            "hours_per_week": so.fmt_decimal(HUMAN_REVIEW_HOURS_PER_WEEK),
            "status": "declared_assumption",
            "source_ref": "review_decision.py",
            "longevity_hallmarks": [],
        },
    ]

    contribution = so.canonicalize_contribution(
        {
            "schema": so.CONTRIBUTION_SCHEMA,
            "scenario_id": scenario["scenario_id"],
            "scenario_sha256": scenario_sha,
            "repo": REPO_NAME,
            "zone_id": ZONE_ID,
            "generated_by": GENERATED_BY,
            "disclaimer": (
                "AI-assisted personal hobby and learning operations contribution for "
                "aerial-workload-study (zone drone-ops). All software-agent capacities "
                "and weekly audit/review task hours are synthetic and illustrative "
                "(evidence-only workload simulation). BG-001..015 remain UNRESOLVED, "
                "sustainability remains not_assessed, and deep-space-ship remains "
                "exploratory_deferred. Fail-closed non-authorization flags remain active "
                "(controls_robot=false, controls_flight=false, "
                "physical_operation_authorized=false, construction_authorized=false, "
                "site_approved=false, resolves_human_gate=false, "
                "human_review_still_required=true). No flight, robotics, clinical, "
                "wet-lab, habitation, agronomic, fabrication, or construction readiness "
                "is claimed."
            ),
            "tasks": tasks,
            "capabilities": capabilities,
            "longevity_links": [],
            "longevity_note": (
                "aerial-workload-study models evidence-only aerial dispatch scheduling, "
                "handoff review queues, and synthetic survey coverage-gap provenance in "
                "zone drone-ops rather than biological aging hallmarks directly; "
                "longevity evidence and modeling links are authored in the bio-lab, "
                "gene-editing-evidence, medical-research, neonatal-support-research, "
                "and training-center repositories."
            ),
            "gates": [
                "BG-001..015 remain UNRESOLVED (human authority required; gateStatusChanged=false, resolvedGates=[], constructionAuthorized=false).",
                "Sustainability remains not_assessed across all 9 settlement-003 sites.",
                "Integrated deep-space-ship remains exploratory_deferred pending the five physical ledgers in habitat-resource-sandbox/examples/spaceship-concept-boundary.json.",
                "Fail-closed non-authorization boundaries remain active: controls_robot=false, controls_flight=false, physical_operation_authorized=false, construction_authorized=false, site_approved=false, resolves_human_gate=false, human_review_still_required=true.",
                f"Unconfirmed handoffs and skipped-point survey coverage gaps ({queued_count} of {job_count} jobs queued at minute {BASELINE_AUDIT_AS_OF_MINUTE} in handoffs.json; has_skipped_points=true in domain_survey_evidence.py) require S3_crew_judgement_only human review and are never auto-confirmed by software_agent.",
                "Owner review and approval of synthetic settlement-003 operations contribution pending (AI-assisted personal hobby and learning prototype; evidence-only workload simulation).",
            ],
            "dependencies": [
                {
                    "on_repo": "follow-me-drone-agent",
                    "reason": "Supplies synthetic aerial survey evidence and coverage-gap manifests (follow-me-synthetic-survey-evidence/1 and follow-me-synthetic-survey-coverage/1) audited by domain_survey_evidence.py and aerial drone flight capabilities in zone drone-ops.",
                },
                {
                    "on_repo": "habitat-resource-sandbox",
                    "reason": "Hosts the canonical settlement-003 scenario contract and provides S3_crew_judgement_only crew capacity required for human coverage-gap and unconfirmed-handoff exception review.",
                },
                {
                    "on_repo": "open-construction-equipment",
                    "reason": "Supplies synthetic BUNKER-01 work-package and unresolved BG-001..015 gate context referenced by oce_evidence.py, survey_evidence.py, and domain_survey_evidence.py.",
                },
                {
                    "on_repo": "rural-florida-agriculture",
                    "reason": "Provides terrestrial field-site (earth-surface-rural-florida) dry-yard and screenhouse targets audited for coverage-gap and dispatch-schedule evidence.",
                },
                {
                    "on_repo": "uniStemCourseSimulators",
                    "reason": "Provides operator training and simulator exercises for aerial workload review and safety-gate escalation procedures.",
                },
            ],
        }
    )

    errors = so.validate_contribution(
        contribution, scenario, scenario_sha, repo_root=repo_root
    )
    if errors:
        raise so.OperationsError(
            "built invalid settlement-003 contribution: " + "; ".join(errors)
        )
    return contribution


def _cmd_emit_settlement_003(args: argparse.Namespace) -> int:
    expected_sha = None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
    if args.out is not None:
        try:
            safe_outputs.preflight_atomic_target(
                args.out,
                label="settlement-003 contribution output",
                create_parents=True,
            )
        except safe_outputs.SafeOutputError as exc:
            print(f"ERROR: {_format_safe_output_error(args.out, exc)}", file=sys.stderr)
            return 2
    try:
        contribution = build_operations_contribution(
            Path(args.scenario),
            Path(args.handoffs),
            expected_scenario_sha256=expected_sha,
            repo_root=REPO_ROOT,
        )
        if args.out is not None:
            return _write_json_out(args.out, contribution)
        sys.stdout.write(so.canonical_json(contribution))
    except (OSError, ValueError, so.OperationsError) as exc:
        print(f"ERROR: {_redact_cli_text(str(exc))}", file=sys.stderr)
        return 2
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    expected_sha = None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
    try:
        scenario, scenario_sha = load_pinned_scenario(
            Path(args.scenario), expected_sha256=expected_sha
        )
        contrib_path = Path(args.contribution)
        obj, _ = _load_strict_json_file(
            contrib_path, label="settlement-003 contribution"
        )
    except (OSError, ValueError, so.OperationsError) as exc:
        print(f"ERROR: {_redact_cli_text(str(exc))}", file=sys.stderr)
        return 2
    repo_root = Path(args.repo_root) if args.repo_root else None
    display_contrib = cli_hygiene.redact_host_paths(str(args.contribution), REPO_ROOT)
    if errors := so.validate_contribution(obj, scenario, scenario_sha, repo_root=repo_root):
        print(f"INVALID: {_redact_cli_text(display_contrib)}", file=sys.stderr)
        for err in errors:
            print(f"- {_redact_cli_text(str(err))}", file=sys.stderr)
        return 2
    print(
        f"OK: {display_contrib} (repo={obj['repo']}, zone={obj['zone_id']}, "
        f"tasks={len(obj['tasks'])}, capabilities={len(obj['capabilities'])}, "
        f"longevity_links={len(obj['longevity_links'])})"
    )
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    scenario_path = Path(args.scenario)
    handoffs_path = Path(args.handoffs)
    contrib_path = Path(args.contribution)
    repo_root = Path(args.repo_root)
    try:
        verify_vendored_validator_pin()
        scenario, scenario_sha = load_pinned_scenario(scenario_path)
        rebuilt = build_operations_contribution(
            scenario_path, handoffs_path, repo_root=repo_root
        )
        rebuilt_bytes = so.canonical_json_bytes(rebuilt)
        committed_obj, committed_bytes = _load_strict_json_file(
            contrib_path, label="settlement-003 contribution"
        )
    except (OSError, ValueError, so.OperationsError) as exc:
        print(f"ERROR: {_redact_cli_text(str(exc))}", file=sys.stderr)
        return 2
    display_contrib = _redact_cli_text(str(contrib_path))
    if rebuilt_bytes != committed_bytes:
        print(
            f"DRIFT: {display_contrib} differs from re-emitted bytes "
            f"(committed={so.sha256_bytes(committed_bytes)}, "
            f"rebuilt={so.sha256_bytes(rebuilt_bytes)})",
            file=sys.stderr,
        )
        return 2
    if errors := so.validate_contribution(
        committed_obj, scenario, scenario_sha, repo_root=repo_root
    ):
        print(f"INVALID: {display_contrib}", file=sys.stderr)
        for err in errors:
            print(f"- {_redact_cli_text(str(err))}", file=sys.stderr)
        return 2
    print(
        f"OK: scenario={scenario_sha[:12]} ({len(scenario['sites'])} sites, "
        f"{len(scenario['contributing_repos'])} repos), "
        f"contribution={so.sha256_bytes(committed_bytes)[:12]} "
        f"({len(committed_bytes)} bytes)"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for settlement-003 operations contribution."""
    parser = cli_hygiene.RedactingArgumentParser(
        description=(
            "Emit and validate settlement-003 operations-contribution/1 JSON "
            "for aerial-workload-study (zone drone-ops)."
        ),
        redact_roots=(REPO_ROOT,),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_emit = sub.add_parser(
        "emit-settlement-003",
        help="Emit canonical operations-contribution/1 JSON for aerial-workload-study.",
    )
    p_emit.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-operations-scenario/1 JSON (default: examples/settlement-003/scenario.json).",
    )
    p_emit.add_argument(
        "--handoffs",
        default=str(DEFAULT_HANDOFFS_PATH),
        help="Path to synthetic-aerial-handoffs/1 JSON (default: handoffs.json).",
    )
    p_emit.add_argument(
        "--out",
        default=None,
        help="Optional output path for canonical JSON (prints to stdout when omitted).",
    )
    p_emit.add_argument(
        "--allow-unpinned-scenario",
        action="store_true",
        help="Skip the pinned settlement-003 scenario SHA-256 check.",
    )
    p_emit.set_defaults(func=_cmd_emit_settlement_003)

    p_val = sub.add_parser(
        "validate",
        help="Validate an operations-contribution/1 file against settlement-003 scenario.json.",
    )
    p_val.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-operations-scenario/1 JSON.",
    )
    p_val.add_argument(
        "--contribution",
        default=str(DEFAULT_CONTRIBUTION_OUT_PATH),
        help="Path to operations-contribution/1 JSON.",
    )
    p_val.add_argument(
        "--repo-root",
        default=str(REPO_ROOT),
        help="Repository root used to verify source_ref paths.",
    )
    p_val.add_argument(
        "--allow-unpinned-scenario",
        action="store_true",
        help="Skip the pinned settlement-003 scenario SHA-256 check.",
    )
    p_val.set_defaults(func=_cmd_validate)

    p_chk = sub.add_parser(
        "check",
        help="Verify pinned scenario, byte-exact re-emission, and source_ref validation.",
    )
    p_chk.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-operations-scenario/1 JSON.",
    )
    p_chk.add_argument(
        "--handoffs",
        default=str(DEFAULT_HANDOFFS_PATH),
        help="Path to synthetic-aerial-handoffs/1 JSON.",
    )
    p_chk.add_argument(
        "--contribution",
        default=str(DEFAULT_CONTRIBUTION_OUT_PATH),
        help="Path to committed operations-contribution/1 JSON.",
    )
    p_chk.add_argument(
        "--repo-root",
        default=str(REPO_ROOT),
        help="Repository root used to verify source_ref paths.",
    )
    p_chk.set_defaults(func=_cmd_check)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

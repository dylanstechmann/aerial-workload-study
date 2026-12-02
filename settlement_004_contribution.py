#!/usr/bin/env python3
"""Synthetic settlement-004 Operations & Longevity contribution emitter for aerial-workload-study.

AI-assisted personal hobby and learning prototype for ``aerial-workload-study``
(zone ``drone-ops``) implementing the ``operations-contribution/2`` contract
from ``habitat-resource-sandbox`` (vendored byte-exact in
``settlement_004_contract.py``).

All quantities, weekly task hours, and software-agent capacities are synthetic
and illustrative (evidence-only workload simulation). ``BG-001..015`` remain
UNRESOLVED, ``sustainability`` remains ``not_assessed``, and
``deep-space-ship`` enters ``comparative_transit_ledger`` bookkeeping via 5/5
synthetic physical ledgers with ``physical_flight_ready: false`` and
``habitability_assessed: false``. Fail-closed non-authorization boundaries
remain active (``controls_robot: false``, ``controls_flight: false``,
``physical_operation_authorized: false``, ``construction_authorized: false``,
``site_approved: false``, ``resolves_human_gate: false``,
``human_review_still_required: true``). No flight, robotics, clinical,
wet-lab, therapeutic, habitation, life-support, agronomic, fabrication, or
construction readiness is claimed.
"""

from __future__ import annotations

import argparse
from decimal import Decimal
from pathlib import Path
import sys
from typing import Any

import audit
import settlement_004_contract as s4


REPO_ROOT = Path(__file__).resolve().parent
REPO_NAME = "aerial-workload-study"
ZONE_ID = "drone-ops"

DEFAULT_SCENARIO_PATH = REPO_ROOT / "examples" / "settlement-004" / "scenario.json"
DEFAULT_HANDOFFS_PATH = REPO_ROOT / "handoffs.json"
DEFAULT_CONTRIBUTION_OUT_PATH = (
    REPO_ROOT / "examples" / "settlement-004" / "operations-contribution.json"
)

PINNED_SCENARIO_BYTES = 12094
PINNED_SCENARIO_SHA256 = (
    "a6294aebab8d506ac3039c3cfb3256060952581cf8ce54d9908264246b12846b"
)
PINNED_CONTRACT_BYTES = 47100
PINNED_CONTRACT_SHA256 = (
    "79caca0e4e5c874382bf08ba822a8ce6b73cd934e2cd99ef1244705afa416a47"
)
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)

GENERATED_BY = (
    "python3 -B settlement_004_contribution.py emit-settlement-004 "
    "--out examples/settlement-004/operations-contribution.json"
)

SOFTWARE_AGENT_SITE_IDS: tuple[str, ...] = (
    "deep-space-ship",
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
MARS_EXPLORATORY_REVIEW_SITE_IDS: tuple[str, ...] = ("mars-subsurface",)
DEEP_SPACE_TRANSIT_CHECK_SITE_IDS: tuple[str, ...] = ("deep-space-ship",)

SOFTWARE_AGENT_HOURS_PER_WEEK = Decimal("40")
AUTO_AUDIT_HOURS_PER_WEEK = Decimal("3.5")
HUMAN_REVIEW_HOURS_PER_WEEK = Decimal("1")
MARS_EXPLORATORY_REVIEW_HOURS_PER_WEEK = Decimal("0.5")
DEEP_SPACE_TRANSIT_CHECK_HOURS_PER_WEEK = Decimal("1")
BASELINE_AUDIT_AS_OF_MINUTE = 60


def _reject_symlink_path(path: Path, *, action: str) -> None:
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise s4.OperationsError(f"refusing to {action} through symlink path: {path}")


def load_pinned_scenario(
    scenario_path: Path = DEFAULT_SCENARIO_PATH,
    *,
    expected_sha256: str | None = PINNED_SCENARIO_SHA256,
) -> tuple[dict[str, Any], str]:
    """Load, validate, and optionally SHA-256-pin settlement-004 scenario.json."""
    _reject_symlink_path(scenario_path, action="read")
    scenario, scenario_sha = s4.load_scenario(scenario_path)
    if expected_sha256 is not None and scenario_sha != expected_sha256:
        raise s4.OperationsError(
            f"scenario SHA-256 mismatch: expected {expected_sha256}, got {scenario_sha}"
        )
    return scenario, scenario_sha


def _audit_baseline_handoffs(handoffs_path: Path) -> tuple[int, int]:
    """Validate and audit handoffs.json at minute 60, returning (job_count, queued_count)."""
    _reject_symlink_path(handoffs_path, action="read")
    handoffs_obj, _ = s4.load_strict_json(handoffs_path)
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
    """Build canonical operations-contribution/2 object for aerial-workload-study."""
    scenario, scenario_sha = load_pinned_scenario(
        scenario_path, expected_sha256=expected_scenario_sha256
    )
    job_count, queued_count = _audit_baseline_handoffs(handoffs_path)

    capabilities = [
        {
            "capability_id": f"{REPO_NAME}:dispatch-evidence-audit-agent",
            "performer_class": "software_agent",
            "skills": ["data_review_evidence", "scheduling_planning"],
            "site_ids": list(SOFTWARE_AGENT_SITE_IDS),
            "max_safety_class": "S0_software_only",
            "hours_per_week": s4.fmt_decimal(SOFTWARE_AGENT_HOURS_PER_WEEK),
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
            "required_skills": ["data_review_evidence", "scheduling_planning"],
            "safety_class": "S0_software_only",
            "hours_per_week": s4.fmt_decimal(AUTO_AUDIT_HOURS_PER_WEEK),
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
            "hours_per_week": s4.fmt_decimal(HUMAN_REVIEW_HOURS_PER_WEEK),
            "status": "declared_assumption",
            "source_ref": "review_decision.py",
            "longevity_hallmarks": [],
        },
        {
            "task_id": f"{REPO_NAME}:mars-exploratory-exception-audit",
            "title": "Human review of flagged Mars exploratory coverage-gap and handoff exceptions",
            "zone_id": ZONE_ID,
            "site_ids": list(MARS_EXPLORATORY_REVIEW_SITE_IDS),
            "required_skills": ["data_review_evidence"],
            "safety_class": "S3_crew_judgement_only",
            "hours_per_week": s4.fmt_decimal(MARS_EXPLORATORY_REVIEW_HOURS_PER_WEEK),
            "status": "declared_assumption",
            "source_ref": "review_decision.py",
            "longevity_hallmarks": [],
        },
        {
            "task_id": f"{REPO_NAME}:deep-space-transit-telemetry-resupply-check",
            "title": "Offline transit telemetry and resupply-window scheduling check",
            "zone_id": ZONE_ID,
            "site_ids": list(DEEP_SPACE_TRANSIT_CHECK_SITE_IDS),
            "required_skills": ["scheduling_planning"],
            "safety_class": "S0_software_only",
            "hours_per_week": s4.fmt_decimal(DEEP_SPACE_TRANSIT_CHECK_HOURS_PER_WEEK),
            "status": "declared_assumption",
            "source_ref": "audit.py",
            "longevity_hallmarks": [],
        },
    ]

    contribution = s4.canonicalize_contribution(
        {
            "schema": s4.CONTRIBUTION_SCHEMA,
            "scenario_id": scenario["scenario_id"],
            "scenario_sha256": scenario_sha,
            "repo": REPO_NAME,
            "zone_id": ZONE_ID,
            "generated_by": GENERATED_BY,
            "disclaimer": (
                "AI-assisted personal hobby and learning operations contribution for "
                "aerial-workload-study (settlement-004, zone drone-ops). All "
                "software-agent capacities and weekly audit/review task hours—"
                "including the mars-subsurface exploratory exception audit and "
                "deep-space-ship offline transit telemetry/resupply-window check—"
                "are synthetic and illustrative (evidence-only workload simulation). "
                "BG-001..015 remain UNRESOLVED, sustainability remains not_assessed, "
                "and deep-space-ship enters comparative_transit_ledger bookkeeping "
                "with physical_flight_ready=false and habitability_assessed=false. "
                "Fail-closed non-authorization flags remain active "
                "(controls_robot=false, controls_flight=false, "
                "physical_operation_authorized=false, construction_authorized=false, "
                "site_approved=false, resolves_human_gate=false, "
                "human_review_still_required=true). No flight, robotics, clinical, "
                "wet-lab, therapeutic, habitation, life-support, agronomic, "
                "fabrication, or construction readiness is claimed."
            ),
            "tasks": tasks,
            "capabilities": capabilities,
            "longevity_links": [],
            "longevity_note": (
                "aerial-workload-study models evidence-only aerial dispatch scheduling, "
                "handoff review queues, offline transit telemetry/resupply-window "
                "scheduling checks, and synthetic survey coverage-gap provenance in "
                "zone drone-ops rather than biological aging hallmarks directly; "
                "longevity evidence links with evidence_depth grades are authored in "
                "the bio-lab, gene-editing-evidence, medical-research, "
                "neonatal-support-research, and training-center repositories."
            ),
            "gates": [
                "BG-001..015 remain UNRESOLVED (human authority required; gateStatusChanged=false, resolvedGates=[], constructionAuthorized=false).",
                "Sustainability remains not_assessed across all 9 settlement-004 sites.",
                "deep-space-ship enters comparative_transit_ledger operations bookkeeping via 5/5 synthetic physical ledgers in habitat-resource-sandbox/examples/settlement-004/deep-space-ship-ledgers-v2.json with physical_flight_ready=false and habitability_assessed=false; aerial-workload-study contributes offline S0_software_only transit telemetry and resupply-window scheduling checks only (no atmospheric drone flight claimed).",
                "Fail-closed non-authorization boundaries remain active: controls_robot=false, controls_flight=false, physical_operation_authorized=false, construction_authorized=false, site_approved=false, resolves_human_gate=false, human_review_still_required=true.",
                f"Unconfirmed handoffs and skipped-point survey coverage gaps ({queued_count} of {job_count} jobs queued at minute {BASELINE_AUDIT_AS_OF_MINUTE} in handoffs.json; has_skipped_points=true in domain_survey_evidence.py) require S3_crew_judgement_only human review across all four audited aerial sites (1 h/wk on earth-subsurface, earth-surface-rural-florida, and sky-island; 0.5 h/wk exploratory exception audit on mars-subsurface) and are never auto-confirmed by software_agent.",
                "Owner review and approval of synthetic settlement-004 operations contribution pending (AI-assisted personal hobby and learning prototype; evidence-only workload simulation).",
            ],
            "dependencies": [
                {
                    "on_repo": "follow-me-drone-agent",
                    "reason": "Supplies synthetic aerial survey evidence and coverage-gap manifests (follow-me-synthetic-survey-evidence/1 and follow-me-synthetic-survey-coverage/1) audited by domain_survey_evidence.py and aerial drone flight capabilities in zone drone-ops.",
                },
                {
                    "on_repo": "habitat-resource-sandbox",
                    "reason": "Hosts the canonical settlement-004 scenario contract and comparative 5/5 deep-space-ship physical ledgers (examples/settlement-004/deep-space-ship-ledgers-v2.json), and provides S3_crew_judgement_only crew capacity required for human coverage-gap and unconfirmed-handoff exception review (including the Mars exploratory exception audit).",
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

    errors = s4.validate_contribution(
        contribution, scenario, scenario_sha, repo_root=repo_root
    )
    if errors:
        raise s4.OperationsError(
            "built invalid settlement-004 contribution: " + "; ".join(errors)
        )
    return contribution


def _cmd_emit_settlement_004(args: argparse.Namespace) -> int:
    expected_sha = None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
    try:
        contribution = build_operations_contribution(
            Path(args.scenario),
            Path(args.handoffs),
            expected_scenario_sha256=expected_sha,
            repo_root=REPO_ROOT,
        )
        if args.out is not None:
            return s4._write_json_out(Path(args.out), contribution)
        sys.stdout.write(s4.canonical_json(contribution))
    except (OSError, ValueError, s4.OperationsError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    expected_sha = None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
    try:
        scenario, scenario_sha = load_pinned_scenario(
            Path(args.scenario), expected_sha256=expected_sha
        )
        contrib_path = Path(args.contribution)
        _reject_symlink_path(contrib_path, action="read")
        obj, _ = s4.load_strict_json(contrib_path)
    except (OSError, ValueError, s4.OperationsError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    repo_root = Path(args.repo_root) if args.repo_root else None
    if errors := s4.validate_contribution(obj, scenario, scenario_sha, repo_root=repo_root):
        print(f"INVALID: {args.contribution}", file=sys.stderr)
        for err in errors:
            print(f"- {err}", file=sys.stderr)
        return 2
    print(
        f"OK: {args.contribution} (repo={obj['repo']}, zone={obj['zone_id']}, "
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
        scenario, scenario_sha = load_pinned_scenario(scenario_path)
        rebuilt = build_operations_contribution(
            scenario_path, handoffs_path, repo_root=repo_root
        )
        rebuilt_bytes = s4.canonical_json_bytes(rebuilt)
        _reject_symlink_path(contrib_path, action="read")
        committed_obj, committed_bytes = s4.load_strict_json(contrib_path)
    except (OSError, ValueError, s4.OperationsError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if rebuilt_bytes != committed_bytes:
        print(
            f"DRIFT: {contrib_path} differs from re-emitted bytes "
            f"(committed={s4.sha256_bytes(committed_bytes)}, "
            f"rebuilt={s4.sha256_bytes(rebuilt_bytes)})",
            file=sys.stderr,
        )
        return 2
    if errors := s4.validate_contribution(
        committed_obj, scenario, scenario_sha, repo_root=repo_root
    ):
        print(f"INVALID: {contrib_path}", file=sys.stderr)
        for err in errors:
            print(f"- {err}", file=sys.stderr)
        return 2
    print(
        f"OK: scenario={scenario_sha[:12]} ({len(scenario['sites'])} sites, "
        f"{len(scenario['contributing_repos'])} repos), "
        f"contribution={s4.sha256_bytes(committed_bytes)[:12]} "
        f"({len(committed_bytes)} bytes)"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for settlement-004 operations contribution."""
    parser = argparse.ArgumentParser(
        description=(
            "Emit and validate settlement-004 operations-contribution/2 JSON "
            "for aerial-workload-study (zone drone-ops)."
        )
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_emit = sub.add_parser(
        "emit-settlement-004",
        help="Emit canonical operations-contribution/2 JSON for aerial-workload-study.",
    )
    p_emit.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-operations-scenario/2 JSON (default: examples/settlement-004/scenario.json).",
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
        help="Skip the pinned settlement-004 scenario SHA-256 check.",
    )
    p_emit.set_defaults(func=_cmd_emit_settlement_004)

    p_val = sub.add_parser(
        "validate",
        help="Validate an operations-contribution/2 file against settlement-004 scenario.json.",
    )
    p_val.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-operations-scenario/2 JSON.",
    )
    p_val.add_argument(
        "--contribution",
        default=str(DEFAULT_CONTRIBUTION_OUT_PATH),
        help="Path to operations-contribution/2 JSON.",
    )
    p_val.add_argument(
        "--repo-root",
        default=str(REPO_ROOT),
        help="Repository root used to verify source_ref paths.",
    )
    p_val.add_argument(
        "--allow-unpinned-scenario",
        action="store_true",
        help="Skip the pinned settlement-004 scenario SHA-256 check.",
    )
    p_val.set_defaults(func=_cmd_validate)

    p_chk = sub.add_parser(
        "check",
        help="Verify pinned scenario, byte-exact re-emission, and source_ref validation.",
    )
    p_chk.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-operations-scenario/2 JSON.",
    )
    p_chk.add_argument(
        "--handoffs",
        default=str(DEFAULT_HANDOFFS_PATH),
        help="Path to synthetic-aerial-handoffs/1 JSON.",
    )
    p_chk.add_argument(
        "--contribution",
        default=str(DEFAULT_CONTRIBUTION_OUT_PATH),
        help="Path to committed operations-contribution/2 JSON.",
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

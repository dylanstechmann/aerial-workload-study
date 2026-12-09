#!/usr/bin/env python3
"""Synthetic settlement-005 Operations & Longevity contribution emitter for aerial-workload-study.

AI-assisted personal hobby and learning prototype for ``aerial-workload-study``
(zone ``drone-ops``) implementing the ``operations-contribution/3`` contract
from ``habitat-resource-sandbox`` (vendored byte-exact in
``settlement_005_contract.py``).

All quantities, weekly task hours, and software-agent capacities are synthetic
and illustrative (evidence-only workload simulation). ``BG-001..015`` remain
UNRESOLVED, ``sustainability`` remains ``not_assessed``,
``deep-space-ship`` remains in ``comparative_transit_ledger`` bookkeeping via
5/5 synthetic physical ledgers with ``physical_flight_ready: false`` and
``habitability_assessed: false``, and ``orbital-station`` aligns strictly with
the ``limited_envelope`` pressurized microgravity interior free-flyer schedule
placeholder in ``settlement_multisite.py`` (never claiming exposed-prop drone
flight in microgravity or external vacuum flight). Fail-closed
non-authorization boundaries remain active (``controls_robot: false``,
``controls_flight: false``, ``physical_operation_authorized: false``,
``construction_authorized: false``, ``site_approved: false``,
``resolves_human_gate: false``, ``human_review_still_required: true``). No
flight, robotics, clinical, wet-lab, therapeutic, habitation, life-support,
agronomic, fabrication, or construction readiness is claimed.
"""

from __future__ import annotations

import argparse
from decimal import Decimal
from pathlib import Path
import sys
from typing import Any

import audit
import settlement_005_contract as s5


REPO_ROOT = Path(__file__).resolve().parent
REPO_NAME = "aerial-workload-study"
ZONE_ID = "drone-ops"

DEFAULT_SCENARIO_PATH = REPO_ROOT / "examples" / "settlement-005" / "scenario.json"
DEFAULT_HANDOFFS_PATH = REPO_ROOT / "handoffs.json"
DEFAULT_CONTRIBUTION_OUT_PATH = (
    REPO_ROOT / "examples" / "settlement-005" / "operations-contribution.json"
)

PINNED_SCENARIO_BYTES = 15581
PINNED_SCENARIO_SHA256 = (
    "0be359efe13d7fd471f9e825d8a384507638dda0080895e984ff94ad61611217"
)
PINNED_CONTRACT_BYTES = 66976
PINNED_CONTRACT_SHA256 = (
    "e7835fac2ac0c7d4af753f0c92c229546ca0ee2c5e6a015a1b4ac8db3dfd5607"
)
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)

GENERATED_BY = (
    "python3 -B settlement_005_contribution.py emit-settlement-005 "
    "--out examples/settlement-005/operations-contribution.json"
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
ORBITAL_STATION_AUDIT_SITE_IDS: tuple[str, ...] = ("orbital-station",)
ORBITAL_STATION_EXCEPTION_REVIEW_SITE_IDS: tuple[str, ...] = ("orbital-station",)
MULTISITE_DISPATCH_CHARGING_SPARES_SITE_IDS: tuple[str, ...] = (
    "earth-subsurface",
    "earth-surface-rural-florida",
    "sky-island",
)

SOFTWARE_AGENT_HOURS_PER_WEEK = Decimal("40")
AUTO_AUDIT_HOURS_PER_WEEK = Decimal("3.5")
HUMAN_REVIEW_HOURS_PER_WEEK = Decimal("1")
MARS_EXPLORATORY_REVIEW_HOURS_PER_WEEK = Decimal("0.5")
DEEP_SPACE_TRANSIT_CHECK_HOURS_PER_WEEK = Decimal("1")
ORBITAL_STATION_AUDIT_HOURS_PER_WEEK = Decimal("1.5")
ORBITAL_STATION_EXCEPTION_REVIEW_HOURS_PER_WEEK = Decimal("0.5")
MULTISITE_DISPATCH_CHARGING_SPARES_HOURS_PER_WEEK = Decimal("1")
BASELINE_AUDIT_AS_OF_MINUTE = 60


def _reject_symlink_path(path: Path, *, action: str) -> None:
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise s5.ContractError(f"refusing to {action} through symlink path: {path}")


def load_pinned_scenario(
    scenario_path: Path = DEFAULT_SCENARIO_PATH,
    *,
    expected_sha256: str | None = PINNED_SCENARIO_SHA256,
) -> tuple[dict[str, Any], str]:
    """Load, validate, and optionally SHA-256-pin settlement-005 scenario.json."""
    _reject_symlink_path(scenario_path, action="read")
    scenario, scenario_sha = s5.load_scenario(scenario_path)
    if expected_sha256 is not None and scenario_sha != expected_sha256:
        raise s5.ContractError(
            f"scenario SHA-256 mismatch: expected {expected_sha256}, got {scenario_sha}"
        )
    return scenario, scenario_sha


def _audit_baseline_handoffs(handoffs_path: Path) -> tuple[int, int]:
    """Validate and audit handoffs.json at minute 60, returning (job_count, queued_count)."""
    _reject_symlink_path(handoffs_path, action="read")
    handoffs_obj, _ = s5.load_strict_json(handoffs_path)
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
    """Build canonical operations-contribution/3 object for aerial-workload-study."""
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
            "hours_per_week": s5.fmt_decimal(SOFTWARE_AGENT_HOURS_PER_WEEK),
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
            "hours_per_week": s5.fmt_decimal(AUTO_AUDIT_HOURS_PER_WEEK),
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
            "hours_per_week": s5.fmt_decimal(HUMAN_REVIEW_HOURS_PER_WEEK),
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
            "hours_per_week": s5.fmt_decimal(MARS_EXPLORATORY_REVIEW_HOURS_PER_WEEK),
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
            "hours_per_week": s5.fmt_decimal(DEEP_SPACE_TRANSIT_CHECK_HOURS_PER_WEEK),
            "status": "declared_assumption",
            "source_ref": "audit.py",
            "longevity_hallmarks": [],
        },
        {
            "task_id": f"{REPO_NAME}:orbital-station-telemetry-and-freeflyer-schedule-audit",
            "title": (
                "Offline orbital-station pressurized-interior free-flyer schedule "
                "placeholder and telemetry audit"
            ),
            "zone_id": ZONE_ID,
            "site_ids": list(ORBITAL_STATION_AUDIT_SITE_IDS),
            "required_skills": ["data_review_evidence", "scheduling_planning"],
            "safety_class": "S0_software_only",
            "hours_per_week": s5.fmt_decimal(ORBITAL_STATION_AUDIT_HOURS_PER_WEEK),
            "status": "declared_assumption",
            "source_ref": "settlement_multisite.py",
            "longevity_hallmarks": [],
        },
        {
            "task_id": f"{REPO_NAME}:orbital-station-freeflyer-exception-review",
            "title": (
                "Human review of flagged orbital-station pressurized-interior "
                "free-flyer schedule and receipt exceptions"
            ),
            "zone_id": ZONE_ID,
            "site_ids": list(ORBITAL_STATION_EXCEPTION_REVIEW_SITE_IDS),
            "required_skills": ["data_review_evidence"],
            "safety_class": "S3_crew_judgement_only",
            "hours_per_week": s5.fmt_decimal(
                ORBITAL_STATION_EXCEPTION_REVIEW_HOURS_PER_WEEK
            ),
            "status": "declared_assumption",
            "source_ref": "review_decision.py",
            "longevity_hallmarks": [],
        },
        {
            "task_id": f"{REPO_NAME}:multisite-dispatch-charging-and-spares-queue-audit",
            "title": (
                "Cross-site aerial dispatch, Florida midday solar charging window, "
                "and OCE WO-DRN-001 recurring spares queue audit"
            ),
            "zone_id": ZONE_ID,
            "site_ids": list(MULTISITE_DISPATCH_CHARGING_SPARES_SITE_IDS),
            "required_skills": ["scheduling_planning"],
            "safety_class": "S0_software_only",
            "hours_per_week": s5.fmt_decimal(
                MULTISITE_DISPATCH_CHARGING_SPARES_HOURS_PER_WEEK
            ),
            "status": "declared_assumption",
            "source_ref": "audit.py",
            "longevity_hallmarks": [],
        },
    ]

    contribution = s5.canonicalize_contribution(
        {
            "schema": s5.CONTRIBUTION_SCHEMA,
            "scenario_id": scenario["scenario_id"],
            "scenario_sha256": scenario_sha,
            "repo": REPO_NAME,
            "zone_id": ZONE_ID,
            "generated_by": GENERATED_BY,
            "disclaimer": (
                "AI-assisted personal hobby and learning operations contribution for "
                "aerial-workload-study (settlement-005, 14-repo active portfolio, "
                "zone drone-ops). All software-agent capacities and weekly "
                "audit/review task hours—including the mars-subsurface exploratory "
                "exception audit, deep-space-ship offline transit telemetry/resupply-"
                "window check, orbital-station limited_envelope pressurized-interior "
                "free-flyer schedule placeholder audit and paired crew exception "
                "review, and cross-site dispatch/midday-solar-charging/OCE WO-DRN-001 "
                "spares queue audit—are synthetic and illustrative (evidence-only "
                "workload simulation). No exposed-prop follow-me-drone-agent flight "
                "in microgravity or external vacuum flight is claimed. BG-001..015 "
                "remain UNRESOLVED, sustainability remains not_assessed, and "
                "deep-space-ship remains in comparative_transit_ledger bookkeeping "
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
                "handoff review queues, cross-site charging and spares queue checks, "
                "orbital-station pressurized-interior free-flyer schedule placeholder "
                "audits, offline deep-space transit telemetry/resupply-window checks, "
                "and synthetic survey coverage-gap provenance in zone drone-ops rather "
                "than biological aging hallmarks directly; longevity evidence links "
                "with evidence_depth grades and owner_review_status annotations are "
                "authored in the active bio-lab, gene-editing-evidence, "
                "medical-research, neonatal-support-research, and training-center "
                "repositories."
            ),
            "gates": [
                "BG-001..015 remain UNRESOLVED (human authority required; gateStatusChanged=false, resolvedGates=[], constructionAuthorized=false).",
                "Sustainability remains not_assessed across all 9 settlement-005 sites.",
                "deep-space-ship remains in comparative_transit_ledger operations bookkeeping via frozen 5/5 synthetic physical ledgers in habitat-resource-sandbox/examples/settlement-004/deep-space-ship-ledgers-v2.json with physical_flight_ready=false and habitability_assessed=false; aerial-workload-study contributes offline S0_software_only transit telemetry and resupply-window scheduling checks only (no atmospheric drone flight claimed).",
                "orbital-station remains limited_envelope (pressurized microgravity interior free-flyer schedule placeholder only per settlement_multisite.py lines 645-673; external vacuum rotorcraft flight is physically impossible and no exposed-prop follow-me-drone-agent flight in microgravity is claimed). Its 1.5 h/wk S0_software_only schedule/telemetry audit is paired with a fail-closed 0.5 h/wk S3_crew_judgement_only human exception review.",
                "Cross-site dispatch, rural-florida-agriculture midday solar charging window, and open-construction-equipment WO-DRN-001 recurring spares queue audits (1 h/wk S0_software_only across earth-subsurface, earth-surface-rural-florida, and sky-island) are evidence-only scheduling checks and do not authorize fabrication, electrical charging, or flight operations.",
                "Fail-closed non-authorization boundaries remain active: controls_robot=false, controls_flight=false, physical_operation_authorized=false, construction_authorized=false, site_approved=false, resolves_human_gate=false, human_review_still_required=true.",
                f"Unconfirmed handoffs and skipped-point survey coverage gaps ({queued_count} of {job_count} jobs queued at minute {BASELINE_AUDIT_AS_OF_MINUTE} in handoffs.json; has_skipped_points=true in domain_survey_evidence.py) and flagged orbital-station free-flyer schedule/receipt anomalies require S3_crew_judgement_only human review across all five audited sites (1 h/wk on earth-subsurface, earth-surface-rural-florida, and sky-island; 0.5 h/wk exploratory exception audit on mars-subsurface; 0.5 h/wk orbital-station free-flyer exception review) and are never auto-confirmed by software_agent.",
                "All 6 pruned settlement-004 repositories are recorded read-only in scenario.retired_repos; aerial-workload-study declares zero retired dependencies (all 5 dependencies target active settlement-005 contributing_repos).",
                "Owner review and approval of synthetic settlement-005 operations contribution pending (AI-assisted personal hobby and learning prototype; evidence-only workload simulation).",
            ],
            "dependencies": [
                {
                    "on_repo": "follow-me-drone-agent",
                    "reason": (
                        "Supplies synthetic aerial survey evidence and coverage-gap manifests "
                        "(follow-me-synthetic-survey-evidence/1 and "
                        "follow-me-synthetic-survey-coverage/1) audited by "
                        "domain_survey_evidence.py and atmospheric aerial drone flight "
                        "capabilities in zone drone-ops (no exposed-prop microgravity flight "
                        "claimed on orbital-station or deep-space-ship)."
                    ),
                },
                {
                    "on_repo": "habitat-resource-sandbox",
                    "reason": (
                        "Hosts the canonical settlement-005 scenario contract and frozen "
                        "comparative 5/5 deep-space-ship physical ledgers "
                        "(examples/settlement-004/deep-space-ship-ledgers-v2.json), and "
                        "provides S3_crew_judgement_only crew capacity required for human "
                        "coverage-gap, Mars exploratory, and orbital-station free-flyer "
                        "exception review."
                    ),
                },
                {
                    "on_repo": "open-construction-equipment",
                    "reason": (
                        "Supplies synthetic BUNKER-01 work-package, unresolved BG-001..015 "
                        "gate context, and WO-DRN-001 recurring drone airframe/mount spares "
                        "queue context referenced by oce_evidence.py, survey_evidence.py, "
                        "domain_survey_evidence.py, and cross-site dispatch/spares queue "
                        "audits."
                    ),
                },
                {
                    "on_repo": "rural-florida-agriculture",
                    "reason": (
                        "Provides terrestrial field-site (earth-surface-rural-florida) "
                        "dry-yard, screenhouse, and midday solar-surplus charging window "
                        "schedules audited for coverage-gap, dispatch-window, and charging "
                        "alignment evidence."
                    ),
                },
                {
                    "on_repo": "uniStemCourseSimulators",
                    "reason": (
                        "Provides operator training and simulator exercises for aerial "
                        "workload review and safety-gate escalation procedures."
                    ),
                },
            ],
        }
    )

    errors = s5.validate_contribution(
        contribution, scenario, scenario_sha, repo_root=repo_root, raise_on_error=False
    )
    if errors:
        raise s5.ContractError(
            "built invalid settlement-005 contribution: " + "; ".join(errors),
            errors=errors,
        )
    return contribution


def _cmd_emit_settlement_005(args: argparse.Namespace) -> int:
    expected_sha = None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
    try:
        contribution = build_operations_contribution(
            Path(args.scenario),
            Path(args.handoffs),
            expected_scenario_sha256=expected_sha,
            repo_root=REPO_ROOT,
        )
        if args.out is not None:
            return s5._write_json_out(Path(args.out), contribution)
        sys.stdout.write(s5.canonical_json(contribution))
    except (OSError, ValueError, s5.ContractError) as exc:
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
        obj, _ = s5.load_strict_json(contrib_path)
    except (OSError, ValueError, s5.ContractError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    repo_root = Path(args.repo_root) if args.repo_root else None
    if errors := s5.validate_contribution(
        obj, scenario, scenario_sha, repo_root=repo_root, raise_on_error=False
    ):
        print(f"INVALID: {args.contribution}", file=sys.stderr)
        for err in errors:
            print(f"- {err}", file=sys.stderr)
        return 2
    print(
        f"OK: {args.contribution} (repo={obj['repo']}, zone={obj['zone_id']}, "
        f"tasks={len(obj['tasks'])}, capabilities={len(obj['capabilities'])}, "
        f"longevity_links={len(obj['longevity_links'])}, "
        f"dependencies={len(obj['dependencies'])})"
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
        rebuilt_bytes = s5.canonical_json_bytes(rebuilt)
        _reject_symlink_path(contrib_path, action="read")
        committed_obj, committed_bytes = s5.load_strict_json(contrib_path)
    except (OSError, ValueError, s5.ContractError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if rebuilt_bytes != committed_bytes:
        print(
            f"DRIFT: {contrib_path} differs from re-emitted bytes "
            f"(committed={s5.sha256_bytes(committed_bytes)}, "
            f"rebuilt={s5.sha256_bytes(rebuilt_bytes)})",
            file=sys.stderr,
        )
        return 2
    if errors := s5.validate_contribution(
        committed_obj, scenario, scenario_sha, repo_root=repo_root, raise_on_error=False
    ):
        print(f"INVALID: {contrib_path}", file=sys.stderr)
        for err in errors:
            print(f"- {err}", file=sys.stderr)
        return 2
    print(
        f"OK: scenario={scenario_sha[:12]} ({len(scenario['sites'])} sites, "
        f"{len(scenario['contributing_repos'])} repos, "
        f"{len(scenario['retired_repos'])} retired), "
        f"contribution={s5.sha256_bytes(committed_bytes)[:12]} "
        f"({len(committed_bytes)} bytes)"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for settlement-005 operations contribution."""
    parser = argparse.ArgumentParser(
        description=(
            "Emit and validate settlement-005 operations-contribution/3 JSON "
            "for aerial-workload-study (zone drone-ops)."
        )
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_emit = sub.add_parser(
        "emit-settlement-005",
        help="Emit canonical operations-contribution/3 JSON for aerial-workload-study.",
    )
    p_emit.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-operations-scenario/3 JSON (default: examples/settlement-005/scenario.json).",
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
        help="Skip the pinned settlement-005 scenario SHA-256 check.",
    )
    p_emit.set_defaults(func=_cmd_emit_settlement_005)

    p_val = sub.add_parser(
        "validate",
        help="Validate an operations-contribution/3 file against settlement-005 scenario.json.",
    )
    p_val.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-operations-scenario/3 JSON.",
    )
    p_val.add_argument(
        "--contribution",
        default=str(DEFAULT_CONTRIBUTION_OUT_PATH),
        help="Path to operations-contribution/3 JSON.",
    )
    p_val.add_argument(
        "--repo-root",
        default=str(REPO_ROOT),
        help="Repository root used to verify source_ref paths.",
    )
    p_val.add_argument(
        "--allow-unpinned-scenario",
        action="store_true",
        help="Skip the pinned settlement-005 scenario SHA-256 check.",
    )
    p_val.set_defaults(func=_cmd_validate)

    p_chk = sub.add_parser(
        "check",
        help="Verify pinned scenario, byte-exact re-emission, and source_ref validation.",
    )
    p_chk.add_argument(
        "--scenario",
        default=str(DEFAULT_SCENARIO_PATH),
        help="Path to settlement-operations-scenario/3 JSON.",
    )
    p_chk.add_argument(
        "--handoffs",
        default=str(DEFAULT_HANDOFFS_PATH),
        help="Path to synthetic-aerial-handoffs/1 JSON.",
    )
    p_chk.add_argument(
        "--contribution",
        default=str(DEFAULT_CONTRIBUTION_OUT_PATH),
        help="Path to committed operations-contribution/3 JSON.",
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

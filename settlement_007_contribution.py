#!/usr/bin/env python3
"""Synthetic settlement-007 Operations & Longevity contribution emitter for aerial-workload-study.

AI-assisted personal hobby and learning prototype for ``aerial-workload-study``
(zone ``drone-ops``) implementing the ``operations-contribution/5`` contract
from ``habitat-resource-sandbox`` (vendored byte-exact in
``settlement_007_contract.py``).

All quantities, weekly task hours, and software-agent capacities are synthetic
and illustrative (evidence-only workload simulation). ``BG-001..015`` remain
UNRESOLVED, ``sustainability`` remains ``not_assessed``,
``deep-space-ship`` remains in ``comparative_transit_ledger`` bookkeeping via
5/5 synthetic physical ledgers with ``physical_flight_ready: false`` and
``habitability_assessed: false``, and ``orbital-station`` aligns strictly with
the ``limited_envelope`` pressurized microgravity interior free-flyer schedule
placeholder in ``settlement_multisite.py`` lines ``645-679`` (``20 min/d``
re-timed cleanly onto 16-orbit/day ``90 min`` LEO ``54 min`` sunlit / ``36 min``
eclipse passes bridged against ``examples/habitat-orbital-resource-exploration.json``,
never claiming exposed-prop drone flight in microgravity or external vacuum
flight). Fail-closed non-authorization boundaries remain active
(``controls_robot: false``, ``controls_flight: false``,
``physical_operation_authorized: false``, ``construction_authorized: false``,
``site_approved: false``, ``resolves_human_gate: false``,
``human_review_still_required: true``). No flight, robotics, clinical, wet-lab,
therapeutic, habitation, life-support, agronomic, fabrication, or construction
readiness is claimed.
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
import settlement_007_contract as s7
import settlement_007_dispatch_audit as da

REPO_ROOT = Path(__file__).resolve().parent
REPO_NAME = "aerial-workload-study"
ZONE_ID = "drone-ops"

DEFAULT_SCENARIO_PATH = REPO_ROOT / "examples" / "settlement-007" / "scenario.json"
DEFAULT_HANDOFFS_PATH = REPO_ROOT / "handoffs.json"
DEFAULT_DISPATCH_AUDIT_PATH = (
    REPO_ROOT
    / "examples"
    / "settlement-007"
    / "multiday-recovery-and-16orbit-leo-audit.json"
)
DEFAULT_CONTRIBUTION_OUT_PATH = (
    REPO_ROOT / "examples" / "settlement-007" / "operations-contribution.json"
)

PINNED_SCENARIO_BYTES = da.PINNED_SCENARIO_BYTES
PINNED_SCENARIO_SHA256 = da.PINNED_SCENARIO_SHA256
PINNED_CONTRACT_BYTES = da.PINNED_CONTRACT_BYTES
PINNED_CONTRACT_SHA256 = da.PINNED_CONTRACT_SHA256
PINNED_HANDOFFS_SHA256 = da.PINNED_HANDOFFS_SHA256

GENERATED_BY = (
    "python3 -B settlement_007_contribution.py emit-settlement-007 "
    "--out examples/settlement-007/operations-contribution.json"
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


def load_pinned_scenario(
    scenario_path: Path = DEFAULT_SCENARIO_PATH,
    *,
    expected_sha256: str | None = PINNED_SCENARIO_SHA256,
) -> tuple[dict[str, Any], str]:
    """Load, validate, and optionally SHA-256-pin settlement-007 scenario.json."""
    return da.load_pinned_scenario(scenario_path, expected_sha256=expected_sha256)


def _audit_baseline_handoffs(handoffs_path: Path) -> tuple[int, int]:
    """Validate and audit handoffs.json at minute 60, returning (job_count, queued_count)."""
    handoffs_obj, raw = da.load_strict_json_file(handoffs_path, label="handoffs fixture")
    if s7.sha256_bytes(raw) != PINNED_HANDOFFS_SHA256:
        raise s7.ContractError(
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
    """Build canonical operations-contribution/5 object for aerial-workload-study."""
    scenario, scenario_sha = load_pinned_scenario(
        scenario_path, expected_sha256=expected_scenario_sha256
    )
    job_count, queued_count = _audit_baseline_handoffs(handoffs_path)
    dispatch_audit = da.build_dispatch_audit(
        scenario_path=scenario_path,
        handoffs_path=handoffs_path,
        expected_scenario_sha256=expected_scenario_sha256,
    )
    summary = dispatch_audit["summary"]
    orbital_lines = summary["orbital_station_multisite_line_range"]
    wo_headroom = summary["oce_wo_drn_001_headroom_hours_per_week"]
    peak_review_min = summary["peak_crew_review_minutes_per_day"]
    peak_review_day = summary["peak_crew_review_day"]
    day2_drain_min = summary["day2_full_backlog_drain_minutes"]
    peak_raw_q = summary["peak_cumulative_raw_audit_queue_depth"]
    s0_dl_count = summary["leo_16orbit_s0_downlink_count_per_day"]
    legacy_alias_n = summary["legacy_s006_coarse_aliasing_collisions_detected"]

    capabilities = [
        {
            "capability_id": f"{REPO_NAME}:dispatch-evidence-audit-agent",
            "performer_class": "software_agent",
            "skills": ["data_review_evidence", "scheduling_planning"],
            "site_ids": list(SOFTWARE_AGENT_SITE_IDS),
            "max_safety_class": "S0_software_only",
            "hours_per_week": s7.fmt_decimal(SOFTWARE_AGENT_HOURS_PER_WEEK),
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
            "hours_per_week": s7.fmt_decimal(AUTO_AUDIT_HOURS_PER_WEEK),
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
            "hours_per_week": s7.fmt_decimal(HUMAN_REVIEW_HOURS_PER_WEEK),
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
            "hours_per_week": s7.fmt_decimal(MARS_EXPLORATORY_REVIEW_HOURS_PER_WEEK),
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
            "hours_per_week": s7.fmt_decimal(DEEP_SPACE_TRANSIT_CHECK_HOURS_PER_WEEK),
            "status": "declared_assumption",
            "source_ref": "audit.py",
            "longevity_hallmarks": [],
        },
        {
            "task_id": f"{REPO_NAME}:orbital-station-telemetry-and-freeflyer-schedule-audit",
            "title": (
                "Offline orbital-station pressurized-interior free-flyer and 16-orbit/day "
                "LEO sunlit S0 telemetry downlink schedule audit"
            ),
            "zone_id": ZONE_ID,
            "site_ids": list(ORBITAL_STATION_AUDIT_SITE_IDS),
            "required_skills": ["data_review_evidence", "scheduling_planning"],
            "safety_class": "S0_software_only",
            "hours_per_week": s7.fmt_decimal(ORBITAL_STATION_AUDIT_HOURS_PER_WEEK),
            "status": "declared_assumption",
            "source_ref": "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json",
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
            "hours_per_week": s7.fmt_decimal(
                ORBITAL_STATION_EXCEPTION_REVIEW_HOURS_PER_WEEK
            ),
            "status": "declared_assumption",
            "source_ref": "review_decision.py",
            "longevity_hallmarks": [],
        },
        {
            "task_id": f"{REPO_NAME}:multisite-dispatch-charging-and-spares-queue-audit",
            "title": (
                "Cross-site 3-day consecutive post-storm recovery queue replay, Florida "
                "charging deferral, and OCE WO-DRN-001 recurring spares dispatch audit"
            ),
            "zone_id": ZONE_ID,
            "site_ids": list(MULTISITE_DISPATCH_CHARGING_SPARES_SITE_IDS),
            "required_skills": ["scheduling_planning"],
            "safety_class": "S0_software_only",
            "hours_per_week": s7.fmt_decimal(
                MULTISITE_DISPATCH_CHARGING_SPARES_HOURS_PER_WEEK
            ),
            "status": "declared_assumption",
            "source_ref": "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json",
            "longevity_hallmarks": [],
        },
    ]

    contribution = s7.canonicalize_contribution(
        {
            "schema": s7.CONTRIBUTION_SCHEMA,
            "scenario_id": scenario["scenario_id"],
            "scenario_sha256": scenario_sha,
            "repo": REPO_NAME,
            "zone_id": ZONE_ID,
            "generated_by": GENERATED_BY,
            "disclaimer": (
                "AI-assisted personal hobby and learning operations contribution for "
                "aerial-workload-study (settlement-007, 14-repo active portfolio, "
                "zone drone-ops, primary tie-break policy "
                "prefer_non_humanoid_stationary_first). All software-agent capacities "
                "and weekly audit/review task hours—including the 72-hour 3-day "
                "consecutive post-storm recovery queue replay (storm-day-1 4h -> "
                "storm-day-2 7h 12:00-19:00 -> storm-day-3 4h recovery via unmodified "
                f"audit.audit_document(), peak {peak_review_min} min/d crew S3 review on "
                f"{peak_review_day}, Day-2 backlog drain {day2_drain_min} min, "
                "software_auto_clears_unconfirmed_or_overdue=false) and the 16-orbit/day "
                "90-min LEO (54 min sunlit / 36 min eclipse = 0.6 h eclipse) free-flyer "
                f"& {s0_dl_count} daily S0 telemetry/evidence downlink schedule audit "
                "(0 eclipse collisions, merged-interval check_window_contained zero "
                f"double-counting, {legacy_alias_n} legacy coarse-6h aliasing collisions "
                f"detected, citing settlement_multisite.py lines {orbital_lines}) in "
                "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json—are "
                "synthetic and illustrative (evidence-only workload simulation). No "
                "exposed-prop follow-me-drone-agent flight in microgravity or external "
                "vacuum flight is claimed. BG-001..015 remain UNRESOLVED, "
                "sustainability remains not_assessed, and deep-space-ship remains in "
                "comparative_transit_ledger bookkeeping with physical_flight_ready=false "
                "and habitability_assessed=false. Fail-closed non-authorization flags "
                "remain active (controls_robot=false, controls_flight=false, "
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
                "72-hour 3-day consecutive post-storm recovery queue replay, 16-orbit/day "
                "LEO sunlit-window free-flyer & S0 downlink audits, handoff review "
                "queues, offline deep-space transit telemetry/resupply-window checks, "
                "and synthetic survey coverage-gap provenance in zone drone-ops rather "
                "than biological aging hallmarks directly; longevity evidence links with "
                "evidence_depth grades, owner_review_status annotations, optional "
                "virtual_cell_tool_hooks capped strictly at in_silico_or_synthetic_only, "
                "and non-authorizing owner-s3-adjudication-worksheet/1 packets are "
                "authored in the active bio-lab, gene-editing-evidence, "
                "medical-research, neonatal-support-research, and training-center "
                "repositories."
            ),
            "gates": [
                "BG-001..015 remain UNRESOLVED (human authority required; gateStatusChanged=false, resolvedGates=[], constructionAuthorized=false).",
                "Sustainability remains not_assessed across all 9 settlement-007 sites.",
                "deep-space-ship remains in comparative_transit_ledger operations bookkeeping via frozen 5/5 synthetic physical ledgers in habitat-resource-sandbox/examples/settlement-004/deep-space-ship-ledgers-v2.json with physical_flight_ready=false and habitability_assessed=false; aerial-workload-study contributes offline S0_software_only transit telemetry and resupply-window scheduling checks only (no atmospheric drone flight claimed).",
                f"orbital-station remains limited_envelope (pressurized microgravity interior free-flyer schedule placeholder only per settlement_multisite.py lines {orbital_lines}, 2 x 10 min = 20 min/d sorties, 30 min/d crew supervision, and {s0_dl_count} S0 telemetry/evidence downlinks scheduled strictly inside 16-orbit/day 90-min LEO 54-min sunlit / 36-min eclipse passes bridged against examples/habitat-orbital-resource-exploration.json with 0 eclipse collisions and merged-interval check_window_contained zero double-counting; external vacuum rotorcraft flight is physically impossible and no exposed-prop follow-me-drone-agent flight in microgravity is claimed). Its 1.5 h/wk S0_software_only schedule/telemetry audit is paired with a fail-closed 0.5 h/wk S3_crew_judgement_only human exception review.",
                f"72-hour 3-day consecutive post-storm recovery queue replay (storm-day-1 4h -> storm-day-2 7h 12:00-19:00 -> storm-day-3 4h recovery) in examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json invokes unmodified audit.audit_document() in-memory (handoffs.json untouched; peak cumulative raw audit queue {peak_raw_q} jobs; peak S3 crew review {peak_review_min} min/d on {peak_review_day}; Day-2 carryover drained in {day2_drain_min} min; OCE WO-DRN-001 {wo_headroom} h/wk headroom) strictly as evidence-only scheduling checks with software_auto_clears_unconfirmed_or_overdue=false.",
                "Fail-closed non-authorization boundaries remain active: controls_robot=false, controls_flight=false, physical_operation_authorized=false, construction_authorized=false, site_approved=false, resolves_human_gate=false, human_review_still_required=true.",
                f"Unconfirmed handoffs and skipped-point survey coverage gaps ({queued_count} of {job_count} baseline jobs queued at minute {BASELINE_AUDIT_AS_OF_MINUTE} in handoffs.json; 9 persistent unconfirmed/overdue exceptions across the 72h 3-day storm sequence never auto-cleared by audit.py; has_skipped_points=true in domain_survey_evidence.py) and flagged orbital-station free-flyer schedule/receipt anomalies require S3_crew_judgement_only human review across all five audited sites (1 h/wk on earth-subsurface, earth-surface-rural-florida, and sky-island; 0.5 h/wk exploratory exception audit on mars-subsurface; 0.5 h/wk orbital-station free-flyer exception review) and are never auto-confirmed by software_agent.",
                "Primary settlement-007 allocation tie-break policy is prefer_non_humanoid_stationary_first (with standard retained read-only for legacy comparison); all 6 pruned settlement-004 repositories are recorded read-only in scenario.retired_repos and aerial-workload-study declares zero retired dependencies (all 5 dependencies target active settlement-007 contributing_repos).",
                "Owner review and approval of synthetic settlement-007 operations contribution, 3-day post-storm recovery replay, and 16-orbit LEO audit pending (AI-assisted personal hobby and learning prototype; evidence-only workload simulation).",
            ],
            "dependencies": [
                {
                    "on_repo": "follow-me-drone-agent",
                    "reason": (
                        "Supplies synthetic aerial survey evidence, coverage-gap manifests "
                        "(follow-me-synthetic-survey-evidence/1 and "
                        "follow-me-synthetic-survey-coverage/1), R3 SPC tolerance batch "
                        "and lip-trade analyses, and atmospheric aerial drone flight "
                        "capabilities in zone drone-ops (no exposed-prop microgravity "
                        "flight claimed on orbital-station or deep-space-ship)."
                    ),
                },
                {
                    "on_repo": "habitat-resource-sandbox",
                    "reason": (
                        "Hosts the canonical settlement-007 scenario contract, Hub "
                        "shared_bus_closure_study.py 0.6 h (36 min) LEO eclipse reference, "
                        "and frozen comparative 5/5 deep-space-ship physical ledgers, and "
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
                        f"workshop slot context (3.5 h/wk budget, {wo_headroom} h/wk headroom)."
                    ),
                },
                {
                    "on_repo": "rural-florida-agriculture",
                    "reason": (
                        "Provides terrestrial field-site (earth-surface-rural-florida) "
                        "3-day storm sequence (storm-day-1 4h -> storm-day-2 7h "
                        "12:00-19:00 -> storm-day-3 4h recovery) schedules audited in "
                        "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json."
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

    errors = s7.validate_contribution(
        contribution, scenario, scenario_sha, repo_root=repo_root, raise_on_error=False
    )
    if errors:
        raise s7.ContractError(
            "built invalid settlement-007 contribution: " + "; ".join(errors),
            errors=errors,
        )
    return contribution


def _cmd_emit_settlement_007(args: argparse.Namespace) -> int:
    expected_sha = None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
    if args.out is not None:
        try:
            safe_outputs.preflight_atomic_target(
                args.out,
                label="settlement-007 JSON output",
                create_parents=True,
            )
        except safe_outputs.SafeOutputError as exc:
            print(
                f"ERROR: {safe_outputs.format_safe_output_error(exc, out_path=args.out, extra_roots=(REPO_ROOT,))}",
                file=sys.stderr,
            )
            return 2
    try:
        contribution = build_operations_contribution(
            Path(args.scenario),
            Path(args.handoffs),
            expected_scenario_sha256=expected_sha,
            repo_root=REPO_ROOT,
        )
        if args.out is not None:
            return da.write_json_out(args.out, contribution)
        sys.stdout.write(s7.canonical_json(contribution))
    except (OSError, ValueError, s7.ContractError) as exc:
        print(f"ERROR: {cli_hygiene.redact_cli_text(str(exc), (REPO_ROOT,))}", file=sys.stderr)
        return 2
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    expected_sha = None if args.allow_unpinned_scenario else PINNED_SCENARIO_SHA256
    try:
        scenario, scenario_sha = load_pinned_scenario(
            Path(args.scenario), expected_sha256=expected_sha
        )
        contrib_path = Path(args.contribution)
        obj, _ = da.load_strict_json_file(
            contrib_path, label="settlement-007 contribution"
        )
    except (OSError, ValueError, s7.ContractError) as exc:
        print(f"ERROR: {cli_hygiene.redact_cli_text(str(exc), (REPO_ROOT,))}", file=sys.stderr)
        return 2
    repo_root = Path(args.repo_root) if args.repo_root else None
    display_contrib = cli_hygiene.redact_cli_text(str(args.contribution), (REPO_ROOT,))
    if errors := s7.validate_contribution(
        obj, scenario, scenario_sha, repo_root=repo_root, raise_on_error=False
    ):
        print(f"INVALID: {display_contrib}", file=sys.stderr)
        for err in errors:
            print(f"- {cli_hygiene.redact_cli_text(str(err), (REPO_ROOT,))}", file=sys.stderr)
        return 2
    print(
        f"OK: {display_contrib} (repo={obj['repo']}, zone={obj['zone_id']}, "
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
        da.verify_vendored_contract_pin()
        scenario, scenario_sha = load_pinned_scenario(scenario_path)
        rebuilt = build_operations_contribution(
            scenario_path, handoffs_path, repo_root=repo_root
        )
        rebuilt_bytes = s7.canonical_json_bytes(rebuilt)
        committed_obj, committed_bytes = da.load_strict_json_file(
            contrib_path, label="settlement-007 contribution"
        )
    except (OSError, ValueError, s7.ContractError) as exc:
        print(f"ERROR: {cli_hygiene.redact_cli_text(str(exc), (REPO_ROOT,))}", file=sys.stderr)
        return 2
    display_contrib = cli_hygiene.redact_cli_text(str(contrib_path), (REPO_ROOT,))
    if rebuilt_bytes != committed_bytes:
        print(
            f"DRIFT: {display_contrib} differs from re-emitted bytes "
            f"(committed={s7.sha256_bytes(committed_bytes)}, "
            f"rebuilt={s7.sha256_bytes(rebuilt_bytes)})",
            file=sys.stderr,
        )
        return 2
    if errors := s7.validate_contribution(
        committed_obj, scenario, scenario_sha, repo_root=repo_root, raise_on_error=False
    ):
        print(f"INVALID: {display_contrib}", file=sys.stderr)
        for err in errors:
            print(f"- {cli_hygiene.redact_cli_text(str(err), (REPO_ROOT,))}", file=sys.stderr)
        return 2
    print(
        f"OK: scenario={scenario_sha[:12]} ({len(scenario['sites'])} sites, "
        f"{len(scenario['contributing_repos'])} repos, "
        f"{len(scenario['retired_repos'])} retired), "
        f"contribution={s7.sha256_bytes(committed_bytes)[:12]} "
        f"({len(committed_bytes)} bytes)"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = cli_hygiene.RedactingArgumentParser(
        description=(
            "Emit and validate settlement-007 operations-contribution/5 JSON "
            "for aerial-workload-study (zone drone-ops)."
        ),
        redact_roots=(REPO_ROOT,),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_emit = sub.add_parser(
        "emit-settlement-007",
        help="Emit canonical operations-contribution/5 JSON for aerial-workload-study.",
    )
    p_emit.add_argument("--scenario", default=str(DEFAULT_SCENARIO_PATH))
    p_emit.add_argument("--handoffs", default=str(DEFAULT_HANDOFFS_PATH))
    p_emit.add_argument("--out", default=None)
    p_emit.add_argument("--allow-unpinned-scenario", action="store_true")
    p_emit.set_defaults(func=_cmd_emit_settlement_007)

    p_val = sub.add_parser(
        "validate",
        help="Validate an operations-contribution/5 file against settlement-007 scenario.json.",
    )
    p_val.add_argument("--scenario", default=str(DEFAULT_SCENARIO_PATH))
    p_val.add_argument("--contribution", default=str(DEFAULT_CONTRIBUTION_OUT_PATH))
    p_val.add_argument("--repo-root", default=str(REPO_ROOT))
    p_val.add_argument("--allow-unpinned-scenario", action="store_true")
    p_val.set_defaults(func=_cmd_validate)

    p_chk = sub.add_parser(
        "check",
        help="Verify pinned scenario, byte-exact re-emission, and source_ref validation.",
    )
    p_chk.add_argument("--scenario", default=str(DEFAULT_SCENARIO_PATH))
    p_chk.add_argument("--handoffs", default=str(DEFAULT_HANDOFFS_PATH))
    p_chk.add_argument("--contribution", default=str(DEFAULT_CONTRIBUTION_OUT_PATH))
    p_chk.add_argument("--repo-root", default=str(REPO_ROOT))
    p_chk.set_defaults(func=_cmd_check)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

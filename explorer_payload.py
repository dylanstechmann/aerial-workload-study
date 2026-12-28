#!/usr/bin/env python3
"""Pure-stdlib payload collection and lossless pack/unpack for Offline Audit Explorer v8.

Python 3.9-3.13 standard library only. Reads local synthetic repository fixtures
and invokes public APIs from ``audit``, ``domain_rollup_v2``,
``domain_survey_evidence``, ``evidence_preflight``, ``oce_evidence``,
``queue_lifecycle``, ``review_decision``, ``review_triage``,
``sensitivity_sweep``, ``settlement_007_dispatch_audit``,
``staffing_envelope``, ``cli_hygiene``, and ``strict_inputs`` without touching
any frozen file or reading sibling repositories.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

from decimal import Decimal
import hashlib
import json
import math
import os
from pathlib import Path
import stat
from typing import Any, Sequence

import audit
import cli_hygiene
import domain_rollup_v2
import domain_survey_evidence
import evidence_preflight
from oce_evidence import MAX_JSON_BYTES, read_json_file
import queue_lifecycle
import review_decision
import review_triage
import sensitivity_sweep
import settlement_007_dispatch_audit as s007_audit
import staffing_envelope
import strict_inputs


__all__ = [
    "AG_TARGET_PATH",
    "COL_PACK_SPECS",
    "FARM_COVERAGE_PATH",
    "FARM_EVIDENCE_PATH",
    "FIXTURE_SPECS",
    "GAP_CLUSTER_COVERAGE_PATH",
    "GAP_CLUSTER_EVIDENCE_PATH",
    "GAP_SPREAD_COVERAGE_PATH",
    "GAP_SPREAD_EVIDENCE_PATH",
    "HABITAT_TARGET_PATH",
    "MAX_STAFFING_SECTION_BYTES",
    "OCE_TARGET_PATH",
    "PREFLIGHT_RECEIPT_DIRS",
    "PROVENANCE_DOC_PATH",
    "REPO_ROOT",
    "S007_AUDIT_PATH",
    "SETTLEMENT_LEDGER_SPECS",
    "STAFFING_ENVELOPE_GRIDS",
    "SURVEY_EVIDENCE_PATH",
    "assert_no_floats",
    "collect_explorer_payload",
    "pack_explorer_payload",
    "unpack_explorer_payload",
]


REPO_ROOT = Path(__file__).resolve().parent

FIXTURE_SPECS: tuple[tuple[str, str, str, tuple[tuple[str, int, int], ...]], ...] = (
    (
        "handoffs-delayed",
        "Delayed Evidence Receipts",
        "handoffs-with-delayed-evidence.json",
        (
            ("Before receipt (28 -> 41)", 28, 41),
            ("Receipt clears queue (41 -> 42)", 41, 42),
            ("Before handoff (0 -> 28)", 0, 28),
        ),
    ),
    (
        "handoffs-deps",
        "Prerequisite Dependencies",
        "handoffs-with-dependencies.json",
        (
            ("Early restoration (45 -> 46)", 45, 46),
            ("Out-of-order & unconfirmed (46 -> 55)", 46, 55),
            ("Start to minute 55 (0 -> 55)", 0, 55),
        ),
    ),
    (
        "handoffs-base",
        "Baseline Construction & Delivery",
        "handoffs.json",
        (
            ("Ready transition (9 -> 10)", 9, 10),
            ("At deadline (10 -> 45)", 10, 45),
            ("Overdue & unconfirmed (45 -> 50)", 45, 50),
        ),
    ),
    (
        "retrieval-chain",
        "Multi-Job Sequential Retrieval",
        "examples/multi-job-retrieval-handoffs.json",
        (
            ("First handoff (0 -> 1)", 0, 1),
            ("Chained unconfirmed (1 -> 11)", 1, 11),
            ("Full 4-job chain (11 -> 31)", 11, 31),
        ),
    ),
)

# Section 11 (Explorer v5) staffing-envelope grids. Single source of truth shared with
# test_explorer.py. Each grid stays far below staffing_envelope.MAX_GRID_CELLS (512) and
# MAX_SCENARIO_CELLS (4096). They are sized so that every canonical finding of
# staffing_envelope.evaluate_check stays visible: handoffs.json +10 min receipt-delay
# irreversible_first dominance and zero-churn start 58 -> 60; dependencies [55, 85) delta=0
# SLA wait 20 vs 29; delayed-evidence 8 duration-extension Graham anomalies and zero-churn
# start 42 -> 52; retrieval-chain receipt-delta invariance.
STAFFING_ENVELOPE_GRIDS: dict[str, dict[str, Any]] = {
    "handoffs.json": {
        "shift_starts": (46, 58, 60),
        "shift_durations": (20, 30, 40),
        "review_minutes": (10,),
        "receipt_deltas": (0, 10),
        "sla_max_wait": 35,
    },
    "handoffs-with-dependencies.json": {
        "shift_starts": (46, 55, 60),
        "shift_durations": (10, 20, 30),
        "review_minutes": (10,),
        "receipt_deltas": (0, 10),
        "sla_max_wait": 20,
    },
    "handoffs-with-delayed-evidence.json": {
        "shift_starts": (30, 42, 52),
        "shift_durations": (10, 20),
        "review_minutes": (5, 10),
        "receipt_deltas": (0, 10),
        "sla_max_wait": 10,
    },
    "examples/multi-job-retrieval-handoffs.json": {
        "shift_starts": (15, 31),
        "shift_durations": (20, 40),
        "review_minutes": (10,),
        "receipt_deltas": (0, 10),
        "sla_max_wait": 20,
    },
}
MAX_STAFFING_SECTION_BYTES = 120_000

S007_AUDIT_PATH = (
    REPO_ROOT / "examples" / "settlement-007" / "multiday-recovery-and-16orbit-leo-audit.json"
)
FARM_EVIDENCE_PATH = REPO_ROOT / "examples" / "farm-gap-survey-evidence.json"
FARM_COVERAGE_PATH = REPO_ROOT / "examples" / "farm-gap-survey-coverage.json"
AG_TARGET_PATH = REPO_ROOT / "examples" / "agriculture-yard-target.json"
SURVEY_EVIDENCE_PATH = REPO_ROOT / "examples" / "survey-evidence.json"
HABITAT_TARGET_PATH = REPO_ROOT / "examples" / "habitat-orbital-resource-exploration.json"
OCE_TARGET_PATH = REPO_ROOT / "examples" / "oce-humanoid-work-packages.json"
GAP_CLUSTER_EVIDENCE_PATH = REPO_ROOT / "examples" / "gap-cluster-survey-evidence.json"
GAP_CLUSTER_COVERAGE_PATH = REPO_ROOT / "examples" / "gap-cluster-survey-coverage.json"
GAP_SPREAD_EVIDENCE_PATH = REPO_ROOT / "examples" / "gap-spread-survey-evidence.json"
GAP_SPREAD_COVERAGE_PATH = REPO_ROOT / "examples" / "gap-spread-survey-coverage.json"
PROVENANCE_DOC_PATH = REPO_ROOT / "examples" / "PROVENANCE.md"

PREFLIGHT_RECEIPT_DIRS: tuple[tuple[str, str], ...] = (
    ("settlement-preflight", "examples/settlement-preflight"),
    ("settlement-preflight-coverage", "examples/settlement-preflight-coverage"),
    ("evidence-preflight", "examples/evidence-preflight"),
)

SETTLEMENT_LEDGER_SPECS: tuple[tuple[str, str, str, tuple[str, str] | None], ...] = (
    (
        "settlement-001",
        "examples/settlement-001/scenario.json",
        "examples/settlement-001/contribution.json",
        ("dispatch-queue", "examples/settlement-001/dispatch-queue.json"),
    ),
    (
        "settlement-002",
        "examples/settlement-002/scenario.json",
        "examples/settlement-002/contribution.json",
        ("site-feasibility", "examples/settlement-002/site-feasibility.json"),
    ),
    (
        "settlement-003",
        "examples/settlement-003/scenario.json",
        "examples/settlement-003/operations-contribution.json",
        None,
    ),
    (
        "settlement-004",
        "examples/settlement-004/scenario.json",
        "examples/settlement-004/operations-contribution.json",
        None,
    ),
    (
        "settlement-005",
        "examples/settlement-005/scenario.json",
        "examples/settlement-005/operations-contribution.json",
        None,
    ),
    (
        "settlement-006",
        "examples/settlement-006/scenario.json",
        "examples/settlement-006/operations-contribution.json",
        ("dispatch-audit", "examples/settlement-006/multisite-storm-workshop-dispatch-audit.json"),
    ),
    (
        "settlement-007",
        "examples/settlement-007/scenario.json",
        "examples/settlement-007/operations-contribution.json",
        ("dispatch-audit", "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json"),
    ),
)


def _canonical_sha256(obj: Any) -> str:
    raw = (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _build_domain_rollup_v2_preview() -> tuple[dict[str, Any], dict[str, Any]]:
    """Assemble an offline multi-mode v2 rollup preview (5 receipts) and gap-contrast summary."""
    farm_ev, farm_ev_raw = read_json_file(FARM_EVIDENCE_PATH, "farm gap evidence", MAX_JSON_BYTES)
    farm_cov, farm_cov_raw = read_json_file(FARM_COVERAGE_PATH, "farm gap coverage", MAX_JSON_BYTES)
    ag_target, ag_raw = read_json_file(AG_TARGET_PATH, "agriculture-yard target", MAX_JSON_BYTES)
    survey_ev, survey_raw = read_json_file(SURVEY_EVIDENCE_PATH, "survey evidence", MAX_JSON_BYTES)
    hab_target, hab_raw = read_json_file(HABITAT_TARGET_PATH, "habitat target", MAX_JSON_BYTES)
    oce_target, oce_raw = read_json_file(OCE_TARGET_PATH, "oce target", MAX_JSON_BYTES)
    gc_ev, gc_ev_raw = read_json_file(
        GAP_CLUSTER_EVIDENCE_PATH, "gap-cluster survey evidence", MAX_JSON_BYTES
    )
    gc_cov, gc_cov_raw = read_json_file(
        GAP_CLUSTER_COVERAGE_PATH, "gap-cluster survey coverage", MAX_JSON_BYTES
    )
    gs_ev, gs_ev_raw = read_json_file(
        GAP_SPREAD_EVIDENCE_PATH, "gap-spread survey evidence", MAX_JSON_BYTES
    )
    gs_cov, gs_cov_raw = read_json_file(
        GAP_SPREAD_COVERAGE_PATH, "gap-spread survey coverage", MAX_JSON_BYTES
    )

    oce_sha = hashlib.sha256(oce_raw).hexdigest()
    ag_receipt = domain_survey_evidence.attach_domain_provenance(
        farm_ev,
        ag_target,
        target_mode=domain_survey_evidence.TARGET_AGRICULTURE_YARD,
        manifest_sha256=hashlib.sha256(farm_ev_raw).hexdigest(),
        target_sha256=hashlib.sha256(ag_raw).hexdigest(),
        coverage=farm_cov,
        coverage_sha256=hashlib.sha256(farm_cov_raw).hexdigest(),
    )
    hab_receipt = domain_survey_evidence.attach_domain_provenance(
        survey_ev,
        hab_target,
        target_mode=domain_survey_evidence.TARGET_HABITAT_SITE,
        manifest_sha256=hashlib.sha256(survey_raw).hexdigest(),
        target_sha256=hashlib.sha256(hab_raw).hexdigest(),
    )
    oce_receipt = domain_survey_evidence.attach_domain_provenance(
        survey_ev,
        oce_target,
        target_mode=domain_survey_evidence.TARGET_OCE_HUMANOID,
        manifest_sha256=hashlib.sha256(survey_raw).hexdigest(),
        target_sha256=oce_sha,
    )
    gc_ev_sha = hashlib.sha256(gc_ev_raw).hexdigest()
    gc_cov_sha = hashlib.sha256(gc_cov_raw).hexdigest()
    gap_cluster_receipt = domain_survey_evidence.attach_domain_provenance(
        gc_ev,
        oce_target,
        target_mode=domain_survey_evidence.TARGET_OCE_HUMANOID,
        manifest_sha256=gc_ev_sha,
        target_sha256=oce_sha,
        coverage=gc_cov,
        coverage_sha256=gc_cov_sha,
    )
    gs_ev_sha = hashlib.sha256(gs_ev_raw).hexdigest()
    gs_cov_sha = hashlib.sha256(gs_cov_raw).hexdigest()
    gap_spread_receipt = domain_survey_evidence.attach_domain_provenance(
        gs_ev,
        oce_target,
        target_mode=domain_survey_evidence.TARGET_OCE_HUMANOID,
        manifest_sha256=gs_ev_sha,
        target_sha256=oce_sha,
        coverage=gs_cov,
        coverage_sha256=gs_cov_sha,
    )

    rollup = domain_rollup_v2.build_rollup([
        (ag_receipt, _canonical_sha256(ag_receipt)),
        (hab_receipt, _canonical_sha256(hab_receipt)),
        (oce_receipt, _canonical_sha256(oce_receipt)),
        (gap_cluster_receipt, _canonical_sha256(gap_cluster_receipt)),
        (gap_spread_receipt, _canonical_sha256(gap_spread_receipt)),
    ])

    contrast_cases: list[dict[str, Any]] = []
    for label, job_id, ev_doc, ev_sha, cov_doc, cov_sha, rec in (
        (
            "gap-cluster",
            "gap-cluster-01",
            gc_ev,
            gc_ev_sha,
            gc_cov,
            gc_cov_sha,
            gap_cluster_receipt,
        ),
        (
            "gap-spread",
            "gap-spread-01",
            gs_ev,
            gs_ev_sha,
            gs_cov,
            gs_cov_sha,
            gap_spread_receipt,
        ),
    ):
        queue_doc = domain_survey_evidence.build_handoff_queue_document(
            rec, job_id=job_id, due_minute=10, evidence_minute=25
        )
        queue_sha = _canonical_sha256(queue_doc)
        audited = audit.audit_document(queue_doc, as_of=25)[0]
        job_row = audited["jobs"][0]
        dec = review_decision.build_review_decision(
            queue_doc,
            queue_sha256=queue_sha,
            job_id=job_id,
            decision="acknowledged_in_simulation",
            as_of=25,
        )
        contrast_cases.append({
            "audit_status": job_row["status"],
            "coverage_sha256_short": cov_sha[:12],
            "duration_s": float(ev_doc["duration_s"]),
            "evidence_recorded": bool(job_row["evidence_recorded"]),
            "evidence_sha256_short": ev_sha[:12],
            "fixes": int(ev_doc["fixes"]),
            "fixture_id": str(ev_doc["fixture_id"]),
            "gap_count_over_threshold": int(cov_doc["gap_count_over_threshold"]),
            "gap_threshold_s": float(cov_doc["gap_threshold_s"]),
            "gpx_sha256_short": str(cov_doc["gpx_sha256"])[:12],
            "has_unlocated_skips": bool(cov_doc["has_unlocated_skips"]),
            "in_review_queue": bool(dec["in_review_queue"]),
            "label": label,
            "max_inter_fix_gap_s": float(cov_doc["max_inter_fix_gap_s"]),
            "receipt_sha256_short": str(ev_doc["receipt_sha256"])[:12],
            "resolves_human_gate": bool(dec["resolves_human_gate"]),
            "review_decision_status": str(dec["status"]),
            "skipped": int(ev_doc["skipped"]),
            "trace_sha256_short": str(ev_doc["trace_sha256"])[:12],
        })

    gap_contrast = {
        "cases": contrast_cases,
        "shared_signature": {
            "fixes": contrast_cases[0]["fixes"],
            "gap_count_over_threshold": contrast_cases[0]["gap_count_over_threshold"],
            "gap_threshold_s": contrast_cases[0]["gap_threshold_s"],
            "max_inter_fix_gap_s": contrast_cases[0]["max_inter_fix_gap_s"],
            "skipped": contrast_cases[0]["skipped"],
        },
    }
    return rollup, gap_contrast


def _collect_preflight_and_provenance_ledger() -> dict[str, Any]:
    """Collect read-only summaries of all 16 canonical preflight receipts and PROVENANCE.md."""
    receipts: list[dict[str, Any]] = []
    counts_by_family: dict[str, int] = {}
    tri_state_totals: dict[str, int] = {"fail": 0, "not_evaluated": 0, "pass": 0}
    valid_count = 0

    for family, rel_dir in PREFLIGHT_RECEIPT_DIRS:
        dir_path = REPO_ROOT / rel_dir
        try:
            dir_stat = os.lstat(dir_path)
        except OSError as exc:
            raise ValueError(f"canonical receipt directory {rel_dir} is not accessible") from exc
        if stat.S_ISLNK(dir_stat.st_mode) or not stat.S_ISDIR(dir_stat.st_mode):
            raise ValueError(f"canonical receipt directory {rel_dir} must be a real directory")
        paths = sorted(p for p in dir_path.iterdir() if p.name.endswith(".json"))
        if not paths:
            raise ValueError(f"canonical receipt directory {rel_dir} contains no receipts")
        counts_by_family[family] = len(paths)
        for path in paths:
            rel_path = f"{rel_dir}/{path.name}"
            doc, raw = read_json_file(path, f"canonical receipt {rel_path}", MAX_JSON_BYTES)
            checks = dict(sorted(doc["checks"].items()))
            check_counts = {"fail": 0, "not_evaluated": 0, "pass": 0}
            for check_name, state in checks.items():
                if state not in check_counts:
                    raise ValueError(
                        f"canonical receipt {rel_path} check {check_name!r} "
                        f"has unsupported state {state!r}"
                    )
                check_counts[state] += 1
                tri_state_totals[state] += 1
            if doc.get("valid") is True:
                valid_count += 1
            if "chain" in doc:
                target = str(doc["chain"])
            elif "artifact_kind" in doc:
                target = f"settlement-{doc['settlement']} ({doc['artifact_kind']})"
            else:
                target = f"settlement-{doc['settlement']}"

            base_pins = int(doc.get("pin_count") or 0)
            id_pins = int(doc.get("identity_pin_count") or 0)
            mod_pins = int(doc.get("module_pin_count") or 0)
            prov_files = int(doc.get("provenance_file_count") or 0)
            emb_digests = int(doc.get("embedded_digest_count") or 0)
            pin_failures = (
                int(doc.get("pin_failures") or 0)
                + int(doc.get("identity_pin_failures") or 0)
                + int(doc.get("module_pin_failures") or 0)
                + int(doc.get("provenance_file_failures") or 0)
                + int(doc.get("embedded_digest_failures") or 0)
            )
            parts: list[str] = []
            if prov_files:
                parts.append(f"{prov_files} prov")
                if emb_digests:
                    parts.append(f"{emb_digests} emb")
            else:
                if id_pins:
                    parts.append(f"{id_pins} id")
                if base_pins:
                    parts.append(f"{base_pins} base")
                if mod_pins:
                    parts.append(f"{mod_pins} mod")
            pin_summary = " + ".join(parts) if parts else "0"

            receipts.append({
                "authorizes": list(doc.get("authorizes", [])),
                "bytes": len(raw),
                "check_counts": check_counts,
                "checks": checks,
                "error_count": int(doc.get("error_count", 0)),
                "family": family,
                "generator": str(doc["generator"]["name"]),
                "id": path.stem,
                "path": rel_path,
                "pin_counts": {
                    "base_pins": base_pins,
                    "embedded_digests": emb_digests,
                    "failures": pin_failures,
                    "identity_pins": id_pins,
                    "module_pins": mod_pins,
                    "provenance_files": prov_files,
                    "summary": pin_summary,
                },
                "schema": str(doc["schema"]),
                "sha256_short": hashlib.sha256(raw).hexdigest()[:12],
                "target": target,
                "unsafe_io": bool(doc.get("unsafe_io", False)),
                "valid": bool(doc.get("valid", False)),
            })

    prov_raw = strict_inputs.read_regular_file(
        PROVENANCE_DOC_PATH,
        max_bytes=strict_inputs.MAX_INPUT_BYTES,
        label="examples/PROVENANCE.md",
    )
    prov_text = prov_raw.decode("utf-8")
    prov_entries, prov_errors = evidence_preflight.parse_provenance_markdown(prov_text)
    if prov_errors:
        raise ValueError(f"examples/PROVENANCE.md parse errors: {prov_errors[0]}")

    prov_files_list: list[dict[str, Any]] = []
    embedded_total = 0
    verified_embedded_count = 0
    non_settlement_count = 0
    settlement_base_pin_count = 0
    verified_file_count = 0

    disk_raw_by_path: dict[str, bytes] = {}
    disk_sha_by_path: dict[str, str] = {}
    for entry in prov_entries:
        rel_path = str(entry["path"])
        disk_raw = strict_inputs.read_regular_file(
            REPO_ROOT / rel_path,
            max_bytes=strict_inputs.MAX_PIN_BYTES,
            label=rel_path,
        )
        disk_raw_by_path[rel_path] = disk_raw
        disk_sha_by_path[rel_path] = hashlib.sha256(disk_raw).hexdigest()

    for entry in prov_entries:
        rel_path = str(entry["path"])
        category = (
            "settlement-base-pin"
            if rel_path.startswith("examples/settlement-")
            else "non-settlement"
        )
        if category == "settlement-base-pin":
            settlement_base_pin_count += 1
        else:
            non_settlement_count += 1
        disk_raw = disk_raw_by_path[rel_path]
        disk_sha = disk_sha_by_path[rel_path]
        disk_match = len(disk_raw) == int(entry["bytes"]) and disk_sha == str(entry["sha256"])
        if disk_match:
            verified_file_count += 1

        embedded_items: list[dict[str, Any]] = []
        if entry["embedded"]:
            parsed_doc = strict_inputs.parse_strict_json(
                disk_raw, rel_path, max_bytes=strict_inputs.MAX_INPUT_BYTES
            )
            parsed_obj = parsed_doc if isinstance(parsed_doc, dict) else {}
            for k, expected_digest in sorted(entry["embedded"].items()):
                expected_str = str(expected_digest)
                actual_val = parsed_obj.get(k)
                field_match = isinstance(actual_val, str) and actual_val == expected_str
                if k == "evidence_sha256" and rel_path.endswith("-coverage.json"):
                    sibling_rel = rel_path[: -len("-coverage.json")] + "-evidence.json"
                    field_match = field_match and disk_sha_by_path.get(sibling_rel) == expected_str
                if field_match:
                    verified_embedded_count += 1
                embedded_items.append({
                    "field": k,
                    "sha256_short": expected_str[:12],
                    "verified": field_match,
                })
        embedded_total += len(embedded_items)
        embedded_match = all(item["verified"] for item in embedded_items)
        prov_files_list.append({
            "bytes": int(entry["bytes"]),
            "category": category,
            "disk_match": disk_match,
            "embedded_digests": embedded_items,
            "embedded_match": embedded_match,
            "path": rel_path,
            "sha256_short": str(entry["sha256"])[:12],
        })

    prov_files_list.sort(key=lambda item: (0 if item["category"] == "non-settlement" else 1, item["path"]))

    return {
        "counts_by_family": counts_by_family,
        "provenance": {
            "doc_bytes": len(prov_raw),
            "doc_path": "examples/PROVENANCE.md",
            "doc_sha256_short": hashlib.sha256(prov_raw).hexdigest()[:12],
            "embedded_digest_count": embedded_total,
            "file_count": len(prov_files_list),
            "files": prov_files_list,
            "non_settlement_count": non_settlement_count,
            "settlement_base_pin_count": settlement_base_pin_count,
            "verified_embedded_digest_count": verified_embedded_count,
            "verified_file_count": verified_file_count,
        },
        "receipt_count": len(receipts),
        "receipts": receipts,
        "tri_state_totals": tri_state_totals,
        "valid_count": valid_count,
    }


def _dedupe_consecutive(values: list[str]) -> list[str]:
    result: list[str] = []
    for item in values:
        if not result or result[-1] != item:
            result.append(item)
    return result


def _collect_settlement_ledger() -> dict[str, Any]:
    """Collect read-only cross-generation progression across settlement-001..007."""
    generations: list[dict[str, Any]] = []
    for gen_id, scenario_rel, contrib_rel, companion_spec in SETTLEMENT_LEDGER_SPECS:
        scenario, _ = read_json_file(
            REPO_ROOT / scenario_rel, f"{gen_id} scenario", MAX_JSON_BYTES
        )
        contrib, contrib_raw = read_json_file(
            REPO_ROOT / contrib_rel, f"{gen_id} contribution", MAX_JSON_BYTES
        )
        schema = str(contrib["schema"])
        scenario_sites = len(scenario["sites"])
        gates = list(contrib.get("gates", []))
        bg_unresolved = any("BG-001..015 remain UNRESOLVED" in str(g) for g in gates)

        if "tasks" in contrib:
            family = "operations-contribution"
            tasks = contrib["tasks"]
            task_count = len(tasks)
            service_count = 0
            s0_hours = sum(
                (
                    Decimal(str(t["hours_per_week"]))
                    for t in tasks
                    if t["safety_class"] == "S0_software_only"
                ),
                Decimal("0"),
            )
            s3_hours = sum(
                (
                    Decimal(str(t["hours_per_week"]))
                    for t in tasks
                    if t["safety_class"] == "S3_crew_judgement_only"
                ),
                Decimal("0"),
            )
            tasked_sites = len({sid for t in tasks for sid in t.get("site_ids", [])})
            modeled_sites = scenario_sites
            site_scope_label = f"{scenario_sites} sites ({tasked_sites} tasked)"
            s0_val: float | None = float(s0_hours)
            s3_val: float | None = float(s3_hours)
            s0_label = f"{s0_hours:.1f} h/wk"
            s3_label = f"{s3_hours:.1f} h/wk"
            disclaimer = str(contrib.get("disclaimer", ""))
            fail_closed = (
                "controls_robot=false" in disclaimer
                and "controls_flight=false" in disclaimer
                and "resolves_human_gate=false" in disclaimer
            )
        else:
            family = "settlement-contribution"
            task_count = 0
            service_count = len(contrib.get("services", []))
            tasked_sites = None
            s0_val = None
            s3_val = None
            s0_label = "— (resource schema)"
            if "site_profiles" in contrib:
                modeled_sites = len(contrib["site_profiles"])
                site_scope_label = f"{modeled_sites} / {scenario_sites} site profiles"
                s3_label = "— (7-site feasibility)"
            else:
                modeled_sites = 1
                site_scope_label = f"1 modeled ({contrib['site']})"
                crew_d = next(
                    (
                        r["value"]
                        for r in contrib.get("resources", [])
                        if r.get("resource") == "crew_hours_per_day"
                    ),
                    None,
                )
                s3_label = f"{crew_d:.2f} h/d crew" if crew_d is not None else "—"
            fail_closed = contrib.get("synthetic") is True and bg_unresolved

        companion_info: dict[str, str] | None = None
        if companion_spec is not None:
            comp_kind, comp_rel = companion_spec
            _, comp_raw = read_json_file(
                REPO_ROOT / comp_rel, f"{gen_id} {comp_kind}", MAX_JSON_BYTES
            )
            companion_info = {
                "kind": comp_kind,
                "path": comp_rel,
                "sha256_short": hashlib.sha256(comp_raw).hexdigest()[:12],
            }

        generations.append({
            "artifact_path": contrib_rel,
            "artifact_sha256_short": hashlib.sha256(contrib_raw).hexdigest()[:12],
            "bg_gates_unresolved": bg_unresolved,
            "companion": companion_info,
            "fail_closed_non_authorizing": fail_closed,
            "family": family,
            "gate_count": len(gates),
            "generation": gen_id,
            "modeled_sites": modeled_sites,
            "s0_hours_per_week": s0_val,
            "s0_label": s0_label,
            "s3_hours_per_week": s3_val,
            "s3_label": s3_label,
            "scenario_sites": scenario_sites,
            "schema": schema,
            "service_count": service_count,
            "site_scope_label": site_scope_label,
            "task_count": task_count,
            "tasked_sites": tasked_sites,
        })

    site_steps = _dedupe_consecutive([str(g["modeled_sites"]) for g in generations])
    s0_steps = _dedupe_consecutive(
        [f"{g['s0_hours_per_week']:.1f}" for g in generations if g["s0_hours_per_week"] is not None]
    )
    s3_steps = _dedupe_consecutive(
        [f"{g['s3_hours_per_week']:.1f}" for g in generations if g["s3_hours_per_week"] is not None]
    )

    return {
        "all_bg_gates_unresolved": all(g["bg_gates_unresolved"] for g in generations),
        "all_fail_closed_non_authorizing": all(
            g["fail_closed_non_authorizing"] for g in generations
        ),
        "generation_count": len(generations),
        "generations": generations,
        "s0_progression_h_per_week": " -> ".join(s0_steps) + " h/wk",
        "s3_progression_h_per_week": " -> ".join(s3_steps) + " h/wk",
        "site_scope_progression": " -> ".join(site_steps) + " sites",
    }


def _build_queue_lifecycle_section(
    loaded_fixtures: dict[str, tuple[dict[str, Any], bytes, str]],
) -> dict[str, Any]:
    """Collect deterministic Wave 4 queue-lifecycle, cascade, and receipt-latency analytics."""
    fixture_reports: list[dict[str, Any]] = []
    for fid, title, rel_path, _ in FIXTURE_SPECS:
        doc, raw, digest = loaded_fixtures[rel_path]
        analyzed = queue_lifecycle.analyze_document(
            doc,
            input_name=rel_path,
            input_sha256=digest,
            input_bytes=len(raw),
            include_latency_sweep=True,
            latency_scope=queue_lifecycle.LATENCY_SCOPE_ALL_RECORDED,
        )
        delayed_sweep = queue_lifecycle.sweep_receipt_latency(
            doc, scope=queue_lifecycle.LATENCY_SCOPE_DELAYED_ONLY
        )

        scenarios_compact: list[dict[str, Any]] = []
        for sc in analyzed["scenarios"]:
            horizon = int(sc["horizon_minute"])
            transitions = sc["transitions"]
            depth_steps: list[dict[str, int]] = []
            for idx, tr in enumerate(transitions):
                start_m = int(tr["minute"])
                end_m = (
                    int(transitions[idx + 1]["minute"]) - 1
                    if idx + 1 < len(transitions)
                    else horizon
                )
                depth_steps.append({
                    "depth": int(tr["review_queue_depth"]),
                    "end_minute": end_m,
                    "start_minute": start_m,
                })
            scenarios_compact.append({
                "cascade_analysis": {
                    "cascade_only_jobs": list(sc["cascade_analysis"]["cascade_only_jobs"]),
                    "dag_edge_count": int(sc["cascade_analysis"]["dag_edge_count"]),
                    "irreversible_order_violation_jobs": list(
                        sc["cascade_analysis"]["irreversible_order_violation_jobs"]
                    ),
                    "max_topological_depth": int(sc["cascade_analysis"]["max_topological_depth"]),
                    "recoverable_prerequisite_issue_jobs": list(
                        sc["cascade_analysis"]["recoverable_prerequisite_issue_jobs"]
                    ),
                    "root_cause_prerequisites": list(
                        sc["cascade_analysis"]["root_cause_prerequisites"]
                    ),
                    "total_cascade_only_queue_minutes": int(
                        sc["cascade_analysis"]["total_cascade_only_queue_minutes"]
                    ),
                },
                "depth_steps": depth_steps,
                "horizon_minute": horizon,
                "job_lifecycles": [
                    {
                        "cascade_only_queued_minutes": int(jl["cascade_only_queued_minutes"]),
                        "completed_minute": jl["completed_minute"],
                        "due_minute": int(jl["due_minute"]),
                        "dwell_by_reason": dict(jl["dwell_by_reason"]),
                        "evidence_latency_minutes": jl["evidence_latency_minutes"],
                        "final_cleared_minute": jl["final_cleared_minute"],
                        "first_queued_minute": jl["first_queued_minute"],
                        "has_irreversible_order_violation": bool(
                            jl["has_irreversible_order_violation"]
                        ),
                        "job_id": str(jl["job_id"]),
                        "own_cause_queued_minutes": int(jl["own_cause_queued_minutes"]),
                        "queued_minutes": int(jl["queued_minutes"]),
                        "remains_queued_at_horizon": bool(jl["remains_queued_at_horizon"]),
                        "status_at_horizon": str(jl["status_at_horizon"]),
                        "topological_depth": int(jl["topological_depth"]),
                    }
                    for jl in sc["job_lifecycles"]
                ],
                "scenario": str(sc["scenario"]),
                "summary": {
                    "ever_queued_job_count": int(sc["summary"]["ever_queued_job_count"]),
                    "job_count": int(sc["summary"]["job_count"]),
                    "observed_snapshot_minutes": int(sc["summary"]["observed_snapshot_minutes"]),
                    "peak_review_queue_depth": int(sc["summary"]["peak_review_queue_depth"]),
                    "peak_review_queue_intervals": list(
                        sc["summary"]["peak_review_queue_intervals"]
                    ),
                    "persistent_queued_jobs_at_horizon": list(
                        sc["summary"]["persistent_queued_jobs_at_horizon"]
                    ),
                    "scenario_steady_state_minute": int(
                        sc["summary"]["scenario_steady_state_minute"]
                    ),
                    "total_cascade_only_queue_minutes": int(
                        sc["summary"]["total_cascade_only_queue_minutes"]
                    ),
                    "total_own_cause_queue_minutes": int(
                        sc["summary"]["total_own_cause_queue_minutes"]
                    ),
                    "total_queue_job_minutes": int(sc["summary"]["total_queue_job_minutes"]),
                },
            })

        def _compact_sweep(sw: dict[str, Any]) -> dict[str, Any]:
            return {
                "invariants_verified": dict(sw["invariants_verified"]),
                "scope": str(sw["scope"]),
                "sweep_horizon_minute": int(sw["sweep_horizon_minute"]),
                "rows": [
                    {
                        "delta_minutes": int(r["delta_minutes"]),
                        "eligible_handoff_count": int(r["eligible_handoff_count"]),
                        "extra_cascade_only_queue_minutes_vs_baseline": int(
                            r["extra_cascade_only_queue_minutes_vs_baseline"]
                        ),
                        "extra_own_cause_queue_minutes_vs_baseline": int(
                            r["extra_own_cause_queue_minutes_vs_baseline"]
                        ),
                        "extra_queue_job_minutes_vs_baseline": int(
                            r["extra_queue_job_minutes_vs_baseline"]
                        ),
                        "peak_review_queue_depth_max": int(r["peak_review_queue_depth_max"]),
                        "persistent_queued_count_at_horizon": int(
                            r["persistent_queued_count_at_horizon"]
                        ),
                        "shifted_handoff_count": int(r["shifted_handoff_count"]),
                        "total_queue_job_minutes": int(r["total_queue_job_minutes"]),
                    }
                    for r in sw["rows"]
                ],
            }

        ds = analyzed["document_summary"]
        fixture_reports.append({
            "document_summary": {
                "cascade_only_job_count": int(ds["cascade_only_job_count"]),
                "horizon_minute": int(analyzed["horizon_minute"]),
                "irreversible_order_violation_job_count": int(
                    ds["irreversible_order_violation_job_count"]
                ),
                "peak_review_queue_depth_max": int(ds["peak_review_queue_depth_max"]),
                "persistent_queued_job_count_at_horizon": int(
                    ds["persistent_queued_job_count_at_horizon"]
                ),
                "steady_state_minute": int(analyzed["document_steady_state_minute"]),
                "total_cascade_only_queue_minutes": int(ds["total_cascade_only_queue_minutes"]),
                "total_own_cause_queue_minutes": int(ds["total_own_cause_queue_minutes"]),
                "total_queue_job_minutes": int(ds["total_queue_job_minutes"]),
            },
            "id": fid,
            "path": rel_path,
            "scenarios": scenarios_compact,
            "sha256_short": digest[:12],
            "sweeps": {
                queue_lifecycle.LATENCY_SCOPE_ALL_RECORDED: _compact_sweep(
                    analyzed["receipt_latency_sweep"]
                ),
                queue_lifecycle.LATENCY_SCOPE_DELAYED_ONLY: _compact_sweep(delayed_sweep),
            },
            "title": title,
        })

    return {
        "fixture_count": len(fixture_reports),
        "fixtures": fixture_reports,
        "schema": queue_lifecycle.LIFECYCLE_SCHEMA,
    }


def _build_review_triage_section(
    loaded_fixtures: dict[str, tuple[dict[str, Any], bytes, str]],
) -> dict[str, Any]:
    """Collect deterministic Wave 5 S3 crew-review triage simulations & baseline diff."""
    base_doc, base_raw, base_sha = loaded_fixtures["handoffs.json"]
    deps_doc, deps_raw, deps_sha = loaded_fixtures["handoffs-with-dependencies.json"]
    delayed_doc, delayed_raw, delayed_sha = loaded_fixtures["handoffs-with-delayed-evidence.json"]
    ret_doc, ret_raw, ret_sha = loaded_fixtures["examples/multi-job-retrieval-handoffs.json"]
    doc_72h, _ = s007_audit.build_72h_multiday_handoffs_document(base_doc)

    case_specs: tuple[
        tuple[
            str,
            str,
            str,
            dict[str, Any],
            tuple[tuple[str, int, int], ...],
            int,
            int | None,
            str | None,
            int | None,
        ],
        ...,
    ] = (
        (
            "deps-tight",
            "Dependencies — Tight Shift [55, 75) (Policy-Sensitive)",
            "20 min shift for 3 persistent exceptions: audit_queue_order leaves irreversible bw-016 untriaged while irreversible_first and oldest_entry_first prioritize it.",
            deps_doc,
            (("tight", 55, 75),),
            10,
            None,
            deps_sha,
            len(deps_raw),
        ),
        (
            "s007-72h",
            "Settlement-007 — 72h 3-Day Carryover Parity (4 Shifts)",
            "Day-by-day aggregate parity with settlement-007 (30 / 10 / 50 min/d, 2 Day-2 carryover, 0 Day-3 carryover, 90 min total, 3 transient late jobs organically cleared, 0 storm overlap, 0 auto-cleared).",
            doc_72h,
            review_triage.S007_REVIEW_SHIFTS,
            10,
            4320,
            None,
            None,
        ),
        (
            "delayed-early",
            "Delayed Evidence — Early Shift [30, 50) (Avoidable Churn)",
            "Shift runs before receipt arrives at m=42, spending 20 min triaging transient delayed-receipt items that clear organically.",
            delayed_doc,
            (("early-churn", 30, 50),),
            10,
            None,
            delayed_sha,
            len(delayed_raw),
        ),
        (
            "delayed-post",
            "Delayed Evidence — Post-Receipt Shift [45, 75) (Zero Churn)",
            "Shift runs after receipt arrives at m=42: both items cleared organically, costing 0 crew S3 minutes.",
            delayed_doc,
            (("post-receipt", 45, 75),),
            10,
            None,
            delayed_sha,
            len(delayed_raw),
        ),
        (
            "retrieval-partial",
            "Multi-Job Retrieval — Partial Shift [15, 35) (4-Job Cascade)",
            "Bounded 20 min shift over 4 persistent unconfirmed jobs leaves 2 carryover items; all 4 remain queued in audit.py.",
            ret_doc,
            (("partial-chain", 15, 35),),
            10,
            None,
            ret_sha,
            len(ret_raw),
        ),
    )

    cases: list[dict[str, Any]] = []
    for cid, title, description, doc, shifts, rate, horizon, in_sha, in_bytes in case_specs:
        by_policy: dict[str, Any] = {}
        policy_matrix: dict[str, Any] = {}
        params_snapshot: dict[str, Any] | None = None
        for pol in review_triage.POLICIES:
            sim = review_triage.simulate_review_triage(
                doc,
                shifts=shifts,
                review_minutes_per_item=rate,
                policy=pol,
                horizon=horizon,
                include_policy_comparison=False,
                input_name=f"{cid}.json",
                input_sha256=in_sha,
                input_bytes=in_bytes,
            )
            if params_snapshot is None:
                params_snapshot = {
                    "horizon_minute": int(sim["parameters"]["horizon_minute"]),
                    "review_minutes_per_item": int(sim["parameters"]["review_minutes_per_item"]),
                    "shifts": list(sim["parameters"]["shifts"]),
                    "steady_state_minute": int(sim["parameters"]["steady_state_minute"]),
                }
            s = sim["summary"]
            policy_matrix[pol] = {
                "irreversible_triaged_count": s["irreversible_triaged_count"],
                "irreversible_untriaged_count": s["irreversible_untriaged_count"],
                "max_wait_minutes": s["max_wait_minutes"],
                "mean_wait_minutes": s["mean_wait_minutes"],
                "organically_cleared_without_triage_count": s[
                    "organically_cleared_without_triage_count"
                ],
                "peak_active_untriaged_depth": s["peak_active_untriaged_depth"],
                "shift_utilization_pct": s["shift_utilization_pct"],
                "total_triage_minutes": s["total_triage_minutes"],
                "triage_order": [
                    f"{slot['scenario_id']}/{slot['job_id']}" for slot in sim["triage_schedule"]
                ],
                "triaged_persistent_count": s["triaged_persistent_count"],
                "triaged_transient_churn_count": s["triaged_transient_churn_count"],
                "untriaged_persistent_count": s["untriaged_persistent_count"],
            }
            by_policy[pol] = {
                "invariants": dict(sim["invariants"]),
                "shift_reports": list(sim["shift_reports"]),
                "summary": dict(s),
                "triage_schedule": [
                    {
                        "active_downstream_issues_caused_at_triage": int(
                            slot["active_downstream_issues_caused_at_triage"]
                        ),
                        "active_reasons_at_triage": list(slot["active_reasons_at_triage"]),
                        "audit_in_review_queue_at_horizon": bool(
                            slot["audit_in_review_queue_at_horizon"]
                        ),
                        "audit_status_at_horizon": str(slot["audit_status_at_horizon"]),
                        "audit_status_at_triage": str(slot["audit_status_at_triage"]),
                        "cleared_organically_during_triage": bool(
                            slot["cleared_organically_during_triage"]
                        ),
                        "decision": str(slot["decision"]),
                        "job_id": str(slot["job_id"]),
                        "outcome": str(slot["outcome"]),
                        "scenario_id": str(slot["scenario_id"]),
                        "shift_label": str(slot["shift_label"]),
                        "triage_end_minute": int(slot["triage_end_minute"]),
                        "triage_start_minute": int(slot["triage_start_minute"]),
                        "wait_minutes": int(slot["wait_minutes"]),
                    }
                    for slot in sim["triage_schedule"]
                ],
            }
        assert params_snapshot is not None
        cases.append({
            "by_policy": by_policy,
            "description": description,
            "id": cid,
            "parameters": params_snapshot,
            "policy_comparison": policy_matrix,
            "title": title,
        })

    diff_rep = review_triage.compare_handoff_documents(
        base_doc,
        deps_doc,
        baseline_name="handoffs.json",
        candidate_name="handoffs-with-dependencies.json",
        baseline_sha256=base_sha,
        candidate_sha256=deps_sha,
        baseline_bytes=len(base_raw),
        candidate_bytes=len(deps_raw),
    )
    diff_rows: list[dict[str, Any]] = []
    for sc_cmp in diff_rep["scenario_comparisons"]:
        for jc in sc_cmp["job_comparisons"]:
            diff_rows.append({
                "baseline_queued": jc["baseline"]["queued_minutes"] if jc["baseline"] else 0,
                "baseline_status": jc["baseline"]["status_at_horizon"] if jc["baseline"] else "—",
                "candidate_irreversible": (
                    bool(jc["candidate"]["has_irreversible_order_violation"])
                    if jc["candidate"]
                    else False
                ),
                "candidate_queued": jc["candidate"]["queued_minutes"] if jc["candidate"] else 0,
                "candidate_status": jc["candidate"]["status_at_horizon"] if jc["candidate"] else "—",
                "changed": bool(jc["changed"]),
                "delta_cascade_only": int(jc["delta_cascade_only_queued_minutes"]),
                "delta_own_cause": int(jc["delta_own_cause_queued_minutes"]),
                "delta_queued": int(jc["delta_queued_minutes"]),
                "job_id": str(jc["job_id"]),
                "presence": str(jc["presence"]),
                "scenario_id": str(sc_cmp["scenario_id"]),
            })

    return {
        "cases": cases,
        "compare_schema": review_triage.COMPARE_SCHEMA,
        "differential_example": {
            "baseline_name": diff_rep["baseline"]["name"],
            "candidate_name": diff_rep["candidate"]["name"],
            "changed_job_count": int(diff_rep["changed_job_count"]),
            "common_horizon_minute": int(diff_rep["common_horizon_minute"]),
            "document_deltas": diff_rep["document_deltas"],
            "job_rows": diff_rows,
        },
        "policies": list(review_triage.POLICIES),
        "schema": review_triage.TRIAGE_SCHEMA,
    }


def assert_no_floats(node: Any, path: str) -> None:
    if isinstance(node, float):
        raise ValueError(f"staffing envelope payload must be float-free ({path})")
    if isinstance(node, dict):
        for key, value in node.items():
            assert_no_floats(value, f"{path}.{key}")
    elif isinstance(node, (list, tuple)):
        for idx, value in enumerate(node):
            assert_no_floats(value, f"{path}[{idx}]")


def _build_staffing_envelope_section(
    loaded_fixtures: dict[str, tuple[dict[str, Any], bytes, str]],
    s007_doc: dict[str, Any],
) -> dict[str, Any]:
    """Precompute the compact Section 11 payload via the public ``staffing_envelope`` API only.

    Emits integers, booleans, strings, and ``None`` only: no floats, no analyzer
    ``generator`` digest, no full input digest, and no ``shift_utilization_ratio``.
    """
    policies = list(review_triage.POLICIES)
    pol_idx = {name: idx for idx, name in enumerate(policies)}
    metric_names = [
        "max_triage_wait_minutes",
        "triaged_transient_churn_count",
        "untriaged_persistent_count",
    ]
    metric_idx = {name: idx for idx, name in enumerate(metric_names)}
    specs_by_path = {spec[2]: spec for spec in FIXTURE_SPECS}

    def snap(values: dict[str, Any]) -> list[int | None]:
        return [None if values[n] is None else int(values[n]) for n in metric_names]

    def opt_int(value: Any) -> int | None:
        return None if value is None else int(value)

    fixtures_out: list[dict[str, Any]] = []
    auto_cleared_total = 0
    conservation_exact = True
    for rel_path, grid in STAFFING_ENVELOPE_GRIDS.items():
        fid, title = specs_by_path[rel_path][0], specs_by_path[rel_path][1]
        doc, raw, digest = loaded_fixtures[rel_path]
        report = staffing_envelope.sweep_document(
            doc,
            input_name=Path(rel_path).name,
            input_sha256=digest,
            input_bytes=len(raw),
            **grid,
        )
        starts = list(report["parameters"]["shift_starts"])
        d = report["document"]
        inv = report["invariants"]
        auto_cleared_total += int(report["summary"]["audit_py_auto_cleared_total"])
        conservation_exact = conservation_exact and bool(
            inv["all_cells_four_way_job_conservation_exact"]
        )

        rows = [
            [
                int(c["receipt_delta"]),
                int(c["review_minutes_per_item"]),
                int(c["shift_start"]),
                int(c["shift_duration"]),
                pol_idx[c["policy"]],
                int(c["untriaged_persistent_count"]),
                int(c["triaged_persistent_count"]),
                int(c["triaged_transient_churn_count"]),
                int(c["organically_cleared_without_triage_count"]),
                int(c["total_triage_minutes"]),
                opt_int(c["max_triage_wait_minutes"]),
                c["sla_satisfied"],
            ]
            for c in d["cells"]
        ]
        frontiers = []
        graham = []
        for f in d["frontiers"]:
            sla_by_start = f["min_shift_duration_for_sla_by_start"]
            frontiers.append([
                int(f["receipt_delta"]),
                int(f["review_minutes_per_item"]),
                pol_idx[f["policy"]],
                opt_int(f["earliest_zero_churn_shift_start"]),
                opt_int(f["earliest_zero_churn_min_shift_duration"]),
                [
                    opt_int(f["min_shift_duration_for_zero_carryover_by_start"][str(s)])
                    for s in starts
                ],
                None if sla_by_start is None else [opt_int(sla_by_start[str(s)]) for s in starts],
            ])
            for g in f["graham_anomalies"]:
                graham.append([
                    int(f["receipt_delta"]),
                    int(f["review_minutes_per_item"]),
                    pol_idx[f["policy"]],
                    int(g["shift_start"]),
                    int(g["dur_small"]),
                    int(g["dur_large"]),
                    [metric_idx[m] for m in g["metrics_worsened"]],
                    snap(g["values_at_dur_small"]),
                    snap(g["values_at_dur_large"]),
                ])
        rate_graham = [
            [
                int(a["receipt_delta"]),
                pol_idx[a["policy"]],
                int(a["shift_start"]),
                int(a["shift_duration"]),
                int(a["review_minutes_small"]),
                int(a["review_minutes_large"]),
                [metric_idx[m] for m in a["metrics_worsened"]],
                snap(a["values_at_review_minutes_small"]),
                snap(a["values_at_review_minutes_large"]),
            ]
            for a in d["review_rate_graham_anomalies"]
        ]
        divergence = []
        for cell in d["policy_dominance"]["policy_divergence_cells"]:
            by_pol = cell["metrics_by_policy"]
            best = cell["best_policies_by_metric"]
            divergence.append([
                int(cell["receipt_delta"]),
                int(cell["review_minutes_per_item"]),
                int(cell["shift_start"]),
                int(cell["shift_duration"]),
                [metric_idx[m] for m in cell["diverging_metrics"]],
                [int(by_pol[p]["untriaged_persistent_count"]) for p in policies],
                [int(by_pol[p]["triaged_transient_churn_count"]) for p in policies],
                [opt_int(by_pol[p]["max_triage_wait_minutes"]) for p in policies],
                [by_pol[p]["sla_satisfied"] for p in policies],
                [pol_idx[p] for p in best["untriaged_persistent_count"]],
                [pol_idx[p] for p in best["triaged_transient_churn_count"]],
                [pol_idx[p] for p in best["max_triage_wait_minutes"]],
            ])
        fixtures_out.append({
            "divergence": divergence,
            "frontiers": frontiers,
            "graham": graham,
            "id": fid,
            "params": {
                "horizon_minute": int(report["parameters"]["horizon_minute"]),
                "receipt_deltas": list(report["parameters"]["receipt_deltas"]),
                "review_minutes": list(report["parameters"]["review_minutes"]),
                "shift_durations": list(report["parameters"]["shift_durations"]),
                "shift_starts": starts,
                "sla_max_wait": report["parameters"]["sla_max_wait"],
            },
            "path": rel_path,
            "rate_graham": rate_graham,
            "rows": rows,
            "sha256_short": digest[:12],
            "summary": {
                "audit_py_auto_cleared_total": int(report["summary"]["audit_py_auto_cleared_total"]),
                "divergence_count": len(divergence),
                "graham_count": len(graham),
                "grid_cell_count": int(report["parameters"]["grid_cell_count"]),
                "review_rate_graham_count": len(rate_graham),
            },
            "title": title,
        })

    base_doc = loaded_fixtures["handoffs.json"][0]
    env7 = staffing_envelope.evaluate_settlement_007_envelope(base_doc, s007_doc)
    bp = env7["baseline_parity"]
    s007_rows = [
        [
            int(c["review_minutes_per_item"]),
            int(c["daily_capacity_minutes"]),
            pol_idx[c["policy"]],
            int(c["day1_carryover_out"]),
            int(c["day2_carryover_out"]),
            int(c["day3_carryover_out"]),
            int(c["untriaged_persistent_count"]),
            int(c["total_triage_minutes"]),
            opt_int(c["max_triage_wait_minutes"]),
            int(c["storm_overlap_minutes"]),
        ]
        for c in env7["cells"]
    ]
    s007_frontiers = [
        [
            int(f["review_minutes_per_item"]),
            pol_idx[f["policy"]],
            opt_int(f["min_daily_capacity_for_zero_day2_and_day3_carryover"]),
            opt_int(f["min_daily_capacity_for_zero_horizon_carryover"]),
            opt_int(f["max_triage_wait_at_min_zero_carryover_capacity"]),
        ]
        for f in env7["frontiers"]
    ]
    s007_inv = env7["invariants"]
    section: dict[str, Any] = {
        "columns": [
            "receipt_delta", "review_minutes", "shift_start", "shift_duration",
            "policy_idx", "untriaged_persistent", "triaged_persistent",
            "triaged_transient_churn", "organically_cleared",
            "total_triage_minutes", "max_triage_wait", "sla_satisfied",
        ],
        "divergence_columns": [
            "receipt_delta", "review_minutes", "shift_start", "shift_duration",
            "diverging_metric_idx", "untriaged_by_policy", "churn_by_policy",
            "wait_by_policy", "sla_by_policy", "best_untriaged_policy_idx",
            "best_churn_policy_idx", "best_wait_policy_idx",
        ],
        "fixtures": fixtures_out,
        "frontier_columns": [
            "receipt_delta", "review_minutes", "policy_idx", "zero_churn_start",
            "zero_churn_min_duration", "min_duration_zero_by_start",
            "min_duration_sla_by_start",
        ],
        "graham_columns": [
            "receipt_delta", "review_minutes", "policy_idx", "shift_start",
            "duration_small", "duration_large", "worsened_metric_idx",
            "values_small", "values_large",
        ],
        "invariants": {
            "all_cells_conservation_exact": bool(
                conservation_exact and s007_inv["all_cells_four_way_job_conservation_exact"]
            ),
            "audit_py_auto_cleared_zero": bool(
                auto_cleared_total == 0
                and int(env7["summary"]["audit_py_auto_cleared_total"]) == 0
                and s007_inv["all_cells_zero_audit_py_auto_clear"]
            ),
            "s007_baseline_all_policies_verified": bool(s007_inv["baseline_parity_verified"]),
            "s007_storm_overlap_zero": bool(s007_inv["all_cells_zero_storm_overlap"]),
        },
        "metric_names": metric_names,
        "notes": list(staffing_envelope.NOTES),
        "policies": policies,
        "rate_graham_columns": [
            "receipt_delta", "policy_idx", "shift_start", "shift_duration",
            "review_small", "review_large", "worsened_metric_idx",
            "values_small", "values_large",
        ],
        "s007": {
            "baseline_parity": {
                "all_policies_parity_verified": bool(bp["all_policies_parity_verified"]),
                "audit_py_auto_cleared_count": int(bp["audit_py_auto_cleared_count"]),
                "day1_carryover_out": int(bp["day1_carryover_out"]),
                "day1_review_minutes": int(bp["day1_review_minutes"]),
                "day2_carryover_out": int(bp["day2_carryover_out"]),
                "day2_review_minutes": int(bp["day2_review_minutes"]),
                "day3_carryover_out": int(bp["day3_carryover_out"]),
                "day3_review_minutes": int(bp["day3_review_minutes"]),
                "max_triage_wait_minutes": opt_int(bp["max_triage_wait_minutes"]),
                "policy_parity_verified": [
                    bool(bp["by_policy"][p]["parity_verified"]) for p in policies
                ],
                "storm_overlap_minutes": int(bp["storm_overlap_minutes"]),
                "total_review_minutes_72h": int(bp["total_review_minutes_72h"]),
            },
            "columns": [
                "review_minutes", "daily_capacity", "policy_idx", "day1_carryover",
                "day2_carryover", "day3_carryover", "untriaged_persistent",
                "total_triage_minutes", "max_triage_wait", "storm_overlap_minutes",
            ],
            "frontier_columns": [
                "review_minutes", "policy_idx", "min_capacity_zero_carryover",
                "min_capacity_zero_horizon", "max_wait_at_min_capacity",
            ],
            "frontiers": s007_frontiers,
            "params": {
                "daily_capacities": list(env7["parameters"]["daily_capacities_minutes"]),
                "evening_starts": [
                    int(e["start_minute"]) for e in env7["parameters"]["evening_shift_starts"]
                ],
                "horizon_minute": int(env7["parameters"]["horizon_minute"]),
                "review_minutes": list(env7["parameters"]["review_minutes"]),
                "storm_windows": [list(w) for w in staffing_envelope.S007_STORM_WINDOWS],
            },
            "rows": s007_rows,
        },
        "schema": staffing_envelope.SCHEMA_ENVELOPE,
    }
    assert_no_floats(section, "staffing_envelope")
    compact = json.dumps(section, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(compact.encode("utf-8")) >= MAX_STAFFING_SECTION_BYTES:
        raise ValueError("staffing envelope payload exceeds the Section 11 size cap")
    return section


_PACK_DANGEROUS_KEYS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype"})
COL_PACK_SPECS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "sensitivity",
        (
            "leo_eclipse_matrix",
            "continuous_outage_matrix",
            "s007_three_day_carryover_sweep",
        ),
    ),
    (
        "leo_16orbit",
        (
            "downlinks",
            "eclipse_windows",
            "sunlit_windows",
            "legacy_aliasing_collisions",
        ),
    ),
    ("storm_72h", ("checkpoints", "day_by_day_recovery")),
    ("preflight_ledger", ("receipts", "provenance.files")),
    ("settlement_ledger", ("generations",)),
    ("review_triage", ("differential_example.job_rows",)),
    ("domain_rollup_v2", ("receipts",)),
)


def _clone_plain_json(
    node: Any,
    path: str = "$",
    active_ids: set[int] | None = None,
) -> Any:
    """Recursively deep-clone plain JSON containers, breaking all shared identity aliasing.

    Rejects cyclic references, non-string or dangerous dict keys
    (``__proto__``, ``constructor``, ``prototype``), non-finite floats, and
    unsupported non-JSON objects in a single pass with ``ValueError``.
    """
    if node is None or isinstance(node, (bool, int, str)):
        return node
    if isinstance(node, float):
        if not math.isfinite(node):
            raise ValueError(f"non-finite float at {path}")
        return node
    if active_ids is None:
        active_ids = set()
    if isinstance(node, dict):
        obj_id = id(node)
        if obj_id in active_ids:
            raise ValueError(f"cyclic reference detected at {path}")
        active_ids.add(obj_id)
        try:
            cloned: dict[str, Any] = {}
            for key, value in node.items():
                if not isinstance(key, str) or key in _PACK_DANGEROUS_KEYS:
                    raise ValueError(f"forbidden object key {key!r} at {path}")
                cloned[key] = _clone_plain_json(value, f"{path}.{key}", active_ids)
            return cloned
        finally:
            active_ids.remove(obj_id)
    if isinstance(node, (list, tuple)):
        obj_id = id(node)
        if obj_id in active_ids:
            raise ValueError(f"cyclic reference detected at {path}")
        active_ids.add(obj_id)
        try:
            return [
                _clone_plain_json(item, f"{path}[{idx}]", active_ids)
                for idx, item in enumerate(node)
            ]
        finally:
            active_ids.remove(obj_id)
    raise ValueError(f"unsupported non-JSON value of type {type(node).__name__} at {path}")


def _validate_pack_columns(cols: Any, label: str) -> list[str]:
    if not isinstance(cols, list):
        raise ValueError(f"{label} columns must be a list of strings")
    seen: set[str] = set()
    cleaned: list[str] = []
    for col in cols:
        if not isinstance(col, str) or not col or col in _PACK_DANGEROUS_KEYS or col in seen:
            raise ValueError(f"{label} contains invalid or duplicate column name {col!r}")
        seen.add(col)
        cleaned.append(col)
    return cleaned


def _discover_uniform_columns(table_lists: Sequence[Any], label: str) -> list[str]:
    cols: list[str] | None = None
    for rows in table_lists:
        if not isinstance(rows, list):
            raise ValueError(f"{label} must be a list of row objects")
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError(f"{label} row must be a dict")
            row_cols = sorted(row.keys())
            if cols is None:
                cols = _validate_pack_columns(row_cols, label)
            elif row_cols != cols:
                raise ValueError(
                    f"{label} row keys {row_cols!r} do not match expected columns {cols!r}"
                )
    return [] if cols is None else cols


def _pack_rows_with_columns(rows: Any, cols: Sequence[str], label: str) -> list[list[Any]]:
    if not isinstance(rows, list):
        raise ValueError(f"{label} must be a list")
    expected = list(cols)
    packed_rows: list[list[Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"{label} row must be a dict")
        if sorted(row.keys()) != expected:
            raise ValueError(f"{label} row keys do not match columns {expected!r}")
        packed_rows.append([row[c] for c in expected])
    return packed_rows


def _discover_uniform_object_columns(objs: Sequence[Any], label: str) -> list[str]:
    cols: list[str] | None = None
    for obj in objs:
        if not isinstance(obj, dict):
            raise ValueError(f"{label} entry must be a dict")
        obj_cols = sorted(obj.keys())
        if cols is None:
            cols = _validate_pack_columns(obj_cols, label)
        elif obj_cols != cols:
            raise ValueError(
                f"{label} keys {obj_cols!r} do not match expected columns {cols!r}"
            )
    return [] if cols is None else cols


def _pack_obj_with_columns(obj: Any, cols: Sequence[str], label: str) -> list[Any]:
    if not isinstance(obj, dict):
        raise ValueError(f"{label} entry must be a dict")
    expected = list(cols)
    if sorted(obj.keys()) != expected:
        raise ValueError(f"{label} keys do not match columns {expected!r}")
    return [obj[c] for c in expected]


def _validate_packed_row(row: Any, col_count: int, label: str) -> None:
    if not isinstance(row, list) or len(row) != col_count:
        raise ValueError(f"{label} packed row length must equal {col_count}")


def _validate_packed_rows(rows: Any, col_count: int, label: str) -> None:
    if not isinstance(rows, list):
        raise ValueError(f"{label} packed rows must be a list")
    for row in rows:
        _validate_packed_row(row, col_count, label)


def _pack_col_table(value: Any, label: str) -> dict[str, Any]:
    if isinstance(value, dict) and set(value.keys()) == {"cols", "rows"}:
        cols = _validate_pack_columns(value["cols"], label)
        _validate_packed_rows(value["rows"], len(cols), label)
        return {"cols": cols, "rows": list(value["rows"])}
    if isinstance(value, list):
        cols = _discover_uniform_columns([value], label)
        return {"cols": cols, "rows": _pack_rows_with_columns(value, cols, label)}
    raise ValueError(f"{label} must be a list of dicts or a packed {{cols, rows}} table")


def _expand_obj_with_columns(row: Any, cols: Sequence[str], label: str) -> dict[str, Any]:
    expected_len = len(cols)
    if not isinstance(row, list) or len(row) != expected_len:
        raise ValueError(f"explorer unpack: row len {label} (expected {expected_len})")
    return {cols[idx]: row[idx] for idx in range(expected_len)}


def _expand_rows_with_columns(
    rows: Any, cols: Sequence[str], label: str
) -> list[dict[str, Any]]:
    if not isinstance(rows, list):
        raise ValueError(f"explorer unpack: rows {label} must be a list")
    return [_expand_obj_with_columns(row, cols, label) for row in rows]


def _unpack_col_table(value: Any, label: str) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict) and set(value.keys()) == {"cols", "rows"}:
        cols = _validate_pack_columns(value["cols"], label)
        return _expand_rows_with_columns(value["rows"], cols, label)
    raise ValueError(f"explorer unpack: invalid table shape for {label}")


def _resolve_nested_parent(sec: dict[str, Any], dotted_key: str) -> tuple[dict[str, Any] | None, str]:
    parts = dotted_key.split(".")
    cur: Any = sec
    for part in parts[:-1]:
        cur = cur.get(part) if isinstance(cur, dict) else None
    return (cur if isinstance(cur, dict) else None), parts[-1]


def pack_explorer_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Deterministically pack repetitive Explorer tables & duplicate policy copies (100% lossless).

    Returns a fresh unaliased dictionary without mutating ``payload``.
    """
    if not isinstance(payload, dict):
        raise ValueError("explorer payload must be a dict")
    packed = _clone_plain_json(payload)

    # 1. review_triage: deduplicate verbatim-identical by_policy entries via canonical
    #    policy key aliases (preferring "audit_queue_order" as full object) and pack
    #    triage_schedule / shift_reports / summary / invariants / policy_comparison
    #    using shared top-level column arrays.
    rt = packed.get("review_triage")
    if isinstance(rt, dict):
        has_ts = "triage_schedule_columns" in rt
        has_sr = "shift_report_columns" in rt
        has_pc = "policy_comparison_columns" in rt
        has_sum = "summary_columns" in rt
        has_inv = "invariants_columns" in rt
        if has_ts or has_sr or has_pc or has_sum or has_inv:
            if not (has_ts and has_sr):
                raise ValueError("review_triage has incomplete packed column metadata")
            ts_cols = _validate_pack_columns(
                rt["triage_schedule_columns"], "review_triage.triage_schedule"
            )
            sr_cols = _validate_pack_columns(
                rt["shift_report_columns"], "review_triage.shift_reports"
            )
            pc_cols = (
                _validate_pack_columns(
                    rt["policy_comparison_columns"], "review_triage.policy_comparison"
                )
                if has_pc
                else None
            )
            sum_cols = (
                _validate_pack_columns(rt["summary_columns"], "review_triage.summary")
                if has_sum
                else None
            )
            inv_cols = (
                _validate_pack_columns(rt["invariants_columns"], "review_triage.invariants")
                if has_inv
                else None
            )
            cases = rt.get("cases", [])
            if not isinstance(cases, list):
                raise ValueError("review_triage.cases must be a list")
            for case in cases:
                if not isinstance(case, dict) or not isinstance(case.get("by_policy"), dict):
                    raise ValueError("review_triage case must contain by_policy dict")
                if has_pc:
                    assert pc_cols is not None
                    pc_map = case.get("policy_comparison")
                    if not isinstance(pc_map, dict):
                        raise ValueError("review_triage case must contain policy_comparison dict")
                    for pol, row in pc_map.items():
                        _validate_packed_row(
                            row, len(pc_cols), f"review_triage.policy_comparison.{pol}"
                        )
                bp = case["by_policy"]
                for pol, entry in bp.items():
                    if isinstance(entry, str):
                        seen_chain: set[str] = {pol}
                        tgt: Any = entry
                        while isinstance(tgt, str):
                            if tgt not in bp:
                                raise ValueError(
                                    f"review_triage alias {pol!r} references missing policy {tgt!r}"
                                )
                            if tgt in seen_chain:
                                raise ValueError(
                                    f"review_triage alias cycle detected at {tgt!r}"
                                )
                            seen_chain.add(tgt)
                            tgt = bp[tgt]
                        if not isinstance(tgt, dict):
                            raise ValueError(f"review_triage alias {pol!r} target must be a dict")
                    elif isinstance(entry, dict):
                        _validate_packed_rows(
                            entry.get("triage_schedule"),
                            len(ts_cols),
                            "review_triage.triage_schedule",
                        )
                        _validate_packed_rows(
                            entry.get("shift_reports"),
                            len(sr_cols),
                            "review_triage.shift_reports",
                        )
                        if has_sum:
                            assert sum_cols is not None
                            if "summary" not in entry:
                                raise ValueError(
                                    f"review_triage policy {pol!r} missing packed summary"
                                )
                            _validate_packed_row(
                                entry["summary"], len(sum_cols), "review_triage.summary"
                            )
                        if has_inv:
                            assert inv_cols is not None
                            if "invariants" not in entry:
                                raise ValueError(
                                    f"review_triage policy {pol!r} missing packed invariants"
                                )
                            _validate_packed_row(
                                entry["invariants"], len(inv_cols), "review_triage.invariants"
                            )
                    else:
                        raise ValueError(f"review_triage policy {pol!r} must be a dict or alias")
        elif "cases" in rt:
            cases = rt["cases"]
            if not isinstance(cases, list):
                raise ValueError("review_triage.cases must be a list")
            all_ts: list[Any] = []
            all_sr: list[Any] = []
            all_pc: list[Any] = []
            all_sum: list[Any] = []
            all_inv: list[Any] = []
            cases_with_pc = 0
            entries_total = 0
            entries_with_sum = 0
            entries_with_inv = 0
            for case in cases:
                if not isinstance(case, dict) or not isinstance(case.get("by_policy"), dict):
                    raise ValueError("review_triage case must contain by_policy dict")
                if "policy_comparison" in case:
                    pc_map = case["policy_comparison"]
                    if not isinstance(pc_map, dict):
                        raise ValueError("review_triage case policy_comparison must be a dict")
                    cases_with_pc += 1
                    all_pc.extend(pc_map.values())
                for pol, entry in case["by_policy"].items():
                    if not isinstance(entry, dict):
                        raise ValueError(f"review_triage policy {pol!r} must be a dict")
                    if "triage_schedule" not in entry or "shift_reports" not in entry:
                        raise ValueError(
                            f"review_triage policy {pol!r} missing required tables"
                        )
                    ts_val = entry["triage_schedule"]
                    sr_val = entry["shift_reports"]
                    if not isinstance(ts_val, list) or not isinstance(sr_val, list):
                        raise ValueError(
                            f"review_triage policy {pol!r} tables must be lists"
                        )
                    all_ts.append(ts_val)
                    all_sr.append(sr_val)
                    entries_total += 1
                    if "summary" in entry:
                        entries_with_sum += 1
                        all_sum.append(entry["summary"])
                    if "invariants" in entry:
                        entries_with_inv += 1
                        all_inv.append(entry["invariants"])
            if 0 < cases_with_pc < len(cases):
                raise ValueError("review_triage cases have inconsistent policy_comparison presence")
            if 0 < entries_with_sum < entries_total:
                raise ValueError("review_triage policies have inconsistent summary presence")
            if 0 < entries_with_inv < entries_total:
                raise ValueError("review_triage policies have inconsistent invariants presence")

            ts_cols = _discover_uniform_columns(all_ts, "review_triage.triage_schedule")
            sr_cols = _discover_uniform_columns(all_sr, "review_triage.shift_reports")
            pc_cols = (
                _discover_uniform_object_columns(all_pc, "review_triage.policy_comparison")
                if cases_with_pc > 0
                else None
            )
            sum_cols = (
                _discover_uniform_object_columns(all_sum, "review_triage.summary")
                if entries_with_sum > 0
                else None
            )
            inv_cols = (
                _discover_uniform_object_columns(all_inv, "review_triage.invariants")
                if entries_with_inv > 0
                else None
            )
            declared_policies = rt.get("policies", [])
            for case in cases:
                if pc_cols is not None:
                    case["policy_comparison"] = {
                        pol: _pack_obj_with_columns(
                            val, pc_cols, f"review_triage.policy_comparison.{pol}"
                        )
                        for pol, val in case["policy_comparison"].items()
                    }
                bp = case["by_policy"]
                order: list[str] = []
                if "audit_queue_order" in bp:
                    order.append("audit_queue_order")
                if isinstance(declared_policies, list):
                    for pol_name in declared_policies:
                        if isinstance(pol_name, str) and pol_name in bp and pol_name not in order:
                            order.append(pol_name)
                for pol_name in sorted(bp):
                    if pol_name not in order:
                        order.append(pol_name)
                seen_sigs: dict[str, str] = {}
                packed_bp: dict[str, Any] = {}
                for pol_name in order:
                    entry = bp[pol_name]
                    sig = json.dumps(
                        entry, sort_keys=True, separators=(",", ":"), allow_nan=False
                    )
                    if sig in seen_sigs:
                        packed_bp[pol_name] = seen_sigs[sig]
                    else:
                        seen_sigs[sig] = pol_name
                        packed_entry = dict(entry)
                        packed_entry["triage_schedule"] = _pack_rows_with_columns(
                            entry["triage_schedule"], ts_cols, "review_triage.triage_schedule"
                        )
                        packed_entry["shift_reports"] = _pack_rows_with_columns(
                            entry["shift_reports"], sr_cols, "review_triage.shift_reports"
                        )
                        if sum_cols is not None:
                            packed_entry["summary"] = _pack_obj_with_columns(
                                entry["summary"], sum_cols, "review_triage.summary"
                            )
                        if inv_cols is not None:
                            packed_entry["invariants"] = _pack_obj_with_columns(
                                entry["invariants"], inv_cols, "review_triage.invariants"
                            )
                        packed_bp[pol_name] = packed_entry
                case["by_policy"] = packed_bp
            rt["triage_schedule_columns"] = ts_cols
            rt["shift_report_columns"] = sr_cols
            if pc_cols is not None:
                rt["policy_comparison_columns"] = pc_cols
            if sum_cols is not None:
                rt["summary_columns"] = sum_cols
            if inv_cols is not None:
                rt["invariants_columns"] = inv_cols

    # 2. queue_lifecycle: pack job_lifecycles, depth_steps, scenario summaries, and
    #    sweeps[*].rows via shared top-level column arrays while preserving metadata verbatim.
    ql = packed.get("queue_lifecycle")
    if isinstance(ql, dict):
        has_jl = "job_lifecycle_columns" in ql
        has_ds = "depth_step_columns" in ql
        has_sw = "sweep_row_columns" in ql
        has_ql_sum = "scenario_summary_columns" in ql
        if has_jl or has_ds or has_sw or has_ql_sum:
            if not (has_jl and has_ds and has_sw):
                raise ValueError("queue_lifecycle has incomplete packed column metadata")
            jl_cols = _validate_pack_columns(
                ql["job_lifecycle_columns"], "queue_lifecycle.job_lifecycles"
            )
            ds_cols = _validate_pack_columns(
                ql["depth_step_columns"], "queue_lifecycle.depth_steps"
            )
            sw_cols = _validate_pack_columns(
                ql["sweep_row_columns"], "queue_lifecycle.sweeps"
            )
            ql_sum_cols = (
                _validate_pack_columns(
                    ql["scenario_summary_columns"], "queue_lifecycle.summary"
                )
                if has_ql_sum
                else None
            )
            fixtures_ql = ql.get("fixtures", [])
            if not isinstance(fixtures_ql, list):
                raise ValueError("queue_lifecycle.fixtures must be a list")
            for fx in fixtures_ql:
                if (
                    not isinstance(fx, dict)
                    or not isinstance(fx.get("scenarios"), list)
                    or not isinstance(fx.get("sweeps"), dict)
                ):
                    raise ValueError("queue_lifecycle fixture shape is invalid")
                for sc in fx["scenarios"]:
                    if not isinstance(sc, dict):
                        raise ValueError("queue_lifecycle scenario must be a dict")
                    _validate_packed_rows(
                        sc.get("job_lifecycles"), len(jl_cols), "queue_lifecycle.job_lifecycles"
                    )
                    _validate_packed_rows(
                        sc.get("depth_steps"), len(ds_cols), "queue_lifecycle.depth_steps"
                    )
                    if has_ql_sum:
                        assert ql_sum_cols is not None
                        if "summary" not in sc:
                            raise ValueError("queue_lifecycle scenario missing packed summary")
                        _validate_packed_row(
                            sc["summary"], len(ql_sum_cols), "queue_lifecycle.summary"
                        )
                for sw_name, sw in fx["sweeps"].items():
                    if not isinstance(sw, dict):
                        raise ValueError(f"queue_lifecycle sweep {sw_name!r} must be a dict")
                    _validate_packed_rows(
                        sw.get("rows"), len(sw_cols), f"queue_lifecycle.sweeps.{sw_name}"
                    )
        elif "fixtures" in ql:
            fixtures_ql = ql["fixtures"]
            if not isinstance(fixtures_ql, list):
                raise ValueError("queue_lifecycle.fixtures must be a list")
            all_jl: list[Any] = []
            all_ds: list[Any] = []
            all_sw: list[Any] = []
            all_ql_sum: list[Any] = []
            sc_total = 0
            sc_with_sum = 0
            for fx in fixtures_ql:
                if (
                    not isinstance(fx, dict)
                    or not isinstance(fx.get("scenarios"), list)
                    or not isinstance(fx.get("sweeps"), dict)
                ):
                    raise ValueError("queue_lifecycle fixture shape is invalid")
                for sc in fx["scenarios"]:
                    if not isinstance(sc, dict):
                        raise ValueError("queue_lifecycle scenario must be a dict")
                    all_jl.append(sc.get("job_lifecycles"))
                    all_ds.append(sc.get("depth_steps"))
                    sc_total += 1
                    if "summary" in sc:
                        sc_with_sum += 1
                        all_ql_sum.append(sc["summary"])
                for sw_name, sw in fx["sweeps"].items():
                    if not isinstance(sw, dict):
                        raise ValueError(f"queue_lifecycle sweep {sw_name!r} must be a dict")
                    all_sw.append(sw.get("rows"))
            if 0 < sc_with_sum < sc_total:
                raise ValueError("queue_lifecycle scenarios have inconsistent summary presence")
            jl_cols = _discover_uniform_columns(all_jl, "queue_lifecycle.job_lifecycles")
            ds_cols = _discover_uniform_columns(all_ds, "queue_lifecycle.depth_steps")
            sw_cols = _discover_uniform_columns(all_sw, "queue_lifecycle.sweeps")
            ql_sum_cols = (
                _discover_uniform_object_columns(all_ql_sum, "queue_lifecycle.summary")
                if sc_with_sum > 0
                else None
            )
            for fx in fixtures_ql:
                for sc in fx["scenarios"]:
                    sc["job_lifecycles"] = _pack_rows_with_columns(
                        sc["job_lifecycles"], jl_cols, "queue_lifecycle.job_lifecycles"
                    )
                    sc["depth_steps"] = _pack_rows_with_columns(
                        sc["depth_steps"], ds_cols, "queue_lifecycle.depth_steps"
                    )
                    if ql_sum_cols is not None:
                        sc["summary"] = _pack_obj_with_columns(
                            sc["summary"], ql_sum_cols, "queue_lifecycle.summary"
                        )
                for sw_name, sw in fx["sweeps"].items():
                    sw["rows"] = _pack_rows_with_columns(
                        sw["rows"], sw_cols, f"queue_lifecycle.sweeps.{sw_name}"
                    )
            ql["job_lifecycle_columns"] = jl_cols
            ql["depth_step_columns"] = ds_cols
            ql["sweep_row_columns"] = sw_cols
            if ql_sum_cols is not None:
                ql["scenario_summary_columns"] = ql_sum_cols

    # 3. Uniform tabular arrays across sections (supporting nested dot paths) as {cols, rows}.
    for sec_key, tbl_keys in COL_PACK_SPECS:
        sec = packed.get(sec_key)
        if isinstance(sec, dict):
            for tk in tbl_keys:
                parent, leaf = _resolve_nested_parent(sec, tk)
                if parent is not None and leaf in parent:
                    parent[leaf] = _pack_col_table(parent[leaf], f"{sec_key}.{tk}")

    return packed


def unpack_explorer_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Pure-Python lossless unpacker mirroring JS ``unpackExplorerData()``.

    Accepts both packed and already-unpacked Explorer payloads (idempotent and
    non-mutating), isolates every unaliased ``review_triage`` policy copy via
    :func:`_clone_plain_json`, and fails closed with ``ValueError`` on cycles,
    dangerous keys, incomplete column metadata, row length mismatches, bad table
    shapes, or invalid/cyclic policy aliases.
    """
    if not isinstance(payload, dict):
        raise ValueError("explorer unpack: root must be a dict")
    out = _clone_plain_json(payload)

    rt = out.get("review_triage")
    if isinstance(rt, dict):
        has_ts = "triage_schedule_columns" in rt
        has_sr = "shift_report_columns" in rt
        has_pc = "policy_comparison_columns" in rt
        has_sum = "summary_columns" in rt
        has_inv = "invariants_columns" in rt
        if has_ts != has_sr or ((has_pc or has_sum or has_inv) and not has_ts):
            raise ValueError("explorer unpack: review_triage has incomplete column metadata")
        ts_cols: list[str] | None = None
        sr_cols: list[str] | None = None
        pc_cols: list[str] | None = None
        sum_cols: list[str] | None = None
        inv_cols: list[str] | None = None
        if has_ts:
            ts_cols = _validate_pack_columns(
                rt.pop("triage_schedule_columns"), "review_triage.triage_schedule"
            )
            sr_cols = _validate_pack_columns(
                rt.pop("shift_report_columns"), "review_triage.shift_reports"
            )
        if has_pc:
            pc_cols = _validate_pack_columns(
                rt.pop("policy_comparison_columns"), "review_triage.policy_comparison"
            )
        if has_sum:
            sum_cols = _validate_pack_columns(
                rt.pop("summary_columns"), "review_triage.summary"
            )
        if has_inv:
            inv_cols = _validate_pack_columns(
                rt.pop("invariants_columns"), "review_triage.invariants"
            )
        if "cases" in rt:
            cases = rt["cases"]
            if not isinstance(cases, list):
                raise ValueError("explorer unpack: review_triage.cases must be a list")
            for case in cases:
                if not isinstance(case, dict) or not isinstance(case.get("by_policy"), dict):
                    raise ValueError(
                        "explorer unpack: review_triage case must contain by_policy dict"
                    )
                if has_pc:
                    assert pc_cols is not None
                    pc_map = case.get("policy_comparison")
                    if not isinstance(pc_map, dict):
                        raise ValueError(
                            "explorer unpack: review_triage case missing policy_comparison dict"
                        )
                    for pol in list(pc_map.keys()):
                        pc_map[pol] = _expand_obj_with_columns(
                            pc_map[pol], pc_cols, f"review_triage.policy_comparison.{pol}"
                        )
                bp = case["by_policy"]
                pol_keys = list(bp.keys())
                for pol in pol_keys:
                    entry = bp[pol]
                    if isinstance(entry, str):
                        continue
                    if not isinstance(entry, dict):
                        raise ValueError(
                            f"explorer unpack: review_triage policy {pol!r} must be a dict or alias"
                        )
                    if has_ts:
                        assert ts_cols is not None and sr_cols is not None
                        if "triage_schedule" not in entry or "shift_reports" not in entry:
                            raise ValueError(
                                f"explorer unpack: review_triage policy {pol!r} missing packed tables"
                            )
                        entry["triage_schedule"] = _expand_rows_with_columns(
                            entry["triage_schedule"], ts_cols, "review_triage.triage_schedule"
                        )
                        entry["shift_reports"] = _expand_rows_with_columns(
                            entry["shift_reports"], sr_cols, "review_triage.shift_reports"
                        )
                    if has_sum:
                        assert sum_cols is not None
                        if "summary" not in entry:
                            raise ValueError(
                                f"explorer unpack: review_triage policy {pol!r} missing packed summary"
                            )
                        entry["summary"] = _expand_obj_with_columns(
                            entry["summary"], sum_cols, "review_triage.summary"
                        )
                    if has_inv:
                        assert inv_cols is not None
                        if "invariants" not in entry:
                            raise ValueError(
                                f"explorer unpack: review_triage policy {pol!r} missing packed invariants"
                            )
                        entry["invariants"] = _expand_obj_with_columns(
                            entry["invariants"], inv_cols, "review_triage.invariants"
                        )
                for pol in pol_keys:
                    val = bp[pol]
                    if not isinstance(val, str):
                        continue
                    tgt: Any = val
                    seen_chain: set[str] = {pol}
                    while isinstance(tgt, str):
                        if tgt in _PACK_DANGEROUS_KEYS or tgt not in bp:
                            raise ValueError(
                                f"explorer unpack: review_triage alias {pol!r} references missing policy {tgt!r}"
                            )
                        if tgt in seen_chain:
                            raise ValueError(
                                f"explorer unpack: review_triage alias cycle detected at {tgt!r}"
                            )
                        seen_chain.add(tgt)
                        tv = bp[tgt]
                        if isinstance(tv, str):
                            tgt = tv
                        elif isinstance(tv, dict):
                            bp[pol] = _clone_plain_json(tv)
                            tgt = None
                        else:
                            raise ValueError(
                                f"explorer unpack: review_triage alias {pol!r} target {tgt!r} must be a dict"
                            )

    ql = out.get("queue_lifecycle")
    if isinstance(ql, dict):
        has_jl = "job_lifecycle_columns" in ql
        has_ds = "depth_step_columns" in ql
        has_sw = "sweep_row_columns" in ql
        has_ql_sum = "scenario_summary_columns" in ql
        if has_jl or has_ds or has_sw or has_ql_sum:
            if not (has_jl and has_ds and has_sw):
                raise ValueError(
                    "explorer unpack: queue_lifecycle has incomplete column metadata"
                )
            jl_cols = _validate_pack_columns(
                ql.pop("job_lifecycle_columns"), "queue_lifecycle.job_lifecycles"
            )
            ds_cols = _validate_pack_columns(
                ql.pop("depth_step_columns"), "queue_lifecycle.depth_steps"
            )
            sw_cols = _validate_pack_columns(
                ql.pop("sweep_row_columns"), "queue_lifecycle.sweeps"
            )
            ql_sum_cols = (
                _validate_pack_columns(
                    ql.pop("scenario_summary_columns"), "queue_lifecycle.summary"
                )
                if has_ql_sum
                else None
            )
            if "fixtures" in ql:
                fixtures_ql = ql["fixtures"]
                if not isinstance(fixtures_ql, list):
                    raise ValueError("explorer unpack: queue_lifecycle.fixtures must be a list")
                for fx in fixtures_ql:
                    if (
                        not isinstance(fx, dict)
                        or not isinstance(fx.get("scenarios"), list)
                        or not isinstance(fx.get("sweeps"), dict)
                    ):
                        raise ValueError("explorer unpack: queue_lifecycle fixture shape is invalid")
                    for sc in fx["scenarios"]:
                        if (
                            not isinstance(sc, dict)
                            or "job_lifecycles" not in sc
                            or "depth_steps" not in sc
                        ):
                            raise ValueError(
                                "explorer unpack: queue_lifecycle scenario shape is invalid"
                            )
                        sc["job_lifecycles"] = _expand_rows_with_columns(
                            sc["job_lifecycles"], jl_cols, "queue_lifecycle.job_lifecycles"
                        )
                        sc["depth_steps"] = _expand_rows_with_columns(
                            sc["depth_steps"], ds_cols, "queue_lifecycle.depth_steps"
                        )
                        if has_ql_sum:
                            assert ql_sum_cols is not None
                            if "summary" not in sc:
                                raise ValueError(
                                    "explorer unpack: queue_lifecycle scenario missing packed summary"
                                )
                            sc["summary"] = _expand_obj_with_columns(
                                sc["summary"], ql_sum_cols, "queue_lifecycle.summary"
                            )
                    for sw_name, sw in fx["sweeps"].items():
                        if not isinstance(sw, dict) or "rows" not in sw:
                            raise ValueError(
                                f"explorer unpack: queue_lifecycle sweep {sw_name!r} shape is invalid"
                            )
                        sw["rows"] = _expand_rows_with_columns(
                            sw["rows"], sw_cols, f"queue_lifecycle.sweeps.{sw_name}"
                        )

    for sec_key, tbl_keys in COL_PACK_SPECS:
        sec = out.get(sec_key)
        if isinstance(sec, dict):
            for tk in tbl_keys:
                parent, leaf = _resolve_nested_parent(sec, tk)
                if parent is not None and leaf in parent:
                    parent[leaf] = _unpack_col_table(parent[leaf], f"{sec_key}.{tk}")

    return out


def collect_explorer_payload(
    repo_root: Path | str | None = None,
    *,
    packed: bool = False,
) -> dict[str, Any]:
    """Collect deterministic, validated synthetic data to embed into ``docs/index.html``.

    Parameters
    ----------
    repo_root:
        Optional repository root path (``None`` defaults to local ``REPO_ROOT``).
        Validated via :func:`cli_hygiene.resolve_repo_root` so symlinked roots,
        symlinked parent directories, NUL bytes, non-directories, and any path
        other than the local ``REPO_ROOT`` are rejected with ``ValueError``.
    packed:
        When ``False`` (default), returns the unpacked dictionary payload.
        When ``True``, returns :func:`pack_explorer_payload` applied to the
        collected payload for compact lossless embedding.
    """
    resolved = cli_hygiene.resolve_repo_root(
        repo_root, default_root=REPO_ROOT, error_cls=ValueError
    )
    if resolved != REPO_ROOT.resolve():
        raise ValueError("collect_explorer_payload only supports the local repository root")
    fixtures: list[dict[str, Any]] = []
    loaded_fixtures: dict[str, tuple[dict[str, Any], bytes, str]] = {}
    for fid, title, rel_path, presets in FIXTURE_SPECS:
        path = REPO_ROOT / rel_path
        doc, raw = read_json_file(path, f"fixture {rel_path}", MAX_JSON_BYTES)
        digest = hashlib.sha256(raw).hexdigest()
        loaded_fixtures[rel_path] = (doc, raw, digest)
        audit.validate_document(doc)
        max_minute = 0
        for sc in doc["scenarios"]:
            for job in sc["jobs"]:
                max_minute = max(max_minute, int(job["due_minute"]), int(job["ready_minute"]))
            for h in sc["handoffs"]:
                max_minute = max(max_minute, int(h["completed_minute"]))
                if "evidence_minute" in h:
                    max_minute = max(max_minute, int(h["evidence_minute"]))
        fixtures.append({
            "id": fid,
            "max_minute": max(max_minute + 5, 10),
            "path": rel_path,
            "presets": [
                {"as_of": as_of, "compare_from": compare_from, "label": label}
                for label, compare_from, as_of in presets
            ],
            "scenarios": doc["scenarios"],
            "sha256_short": digest[:12],
            "title": title,
        })

    s007_doc, s007_raw = read_json_file(S007_AUDIT_PATH, "settlement-007 audit", MAX_JSON_BYTES)
    recovery = s007_doc["multiday_3day_storm_recovery_audit"]
    leo = s007_doc["leo_16orbit_schedule_audit"]
    sweep = sensitivity_sweep.build_sensitivity_report()
    rollup_v2, gap_contrast = _build_domain_rollup_v2_preview()
    preflight_ledger = _collect_preflight_and_provenance_ledger()
    settlement_ledger = _collect_settlement_ledger()
    lifecycle_section = _build_queue_lifecycle_section(loaded_fixtures)
    triage_section = _build_review_triage_section(loaded_fixtures)
    staffing_section = _build_staffing_envelope_section(loaded_fixtures, s007_doc)

    payload = {
        "boundaries": {
            "bg_gates_status": "BG-001..015 UNRESOLVED",
            "construction_authorized": False,
            "controls_flight": False,
            "controls_robot": False,
            "human_review_still_required": True,
            "physical_flight_ready": False,
            "physical_operation_authorized": False,
            "resolves_human_gate": False,
            "site_approved": False,
            "software_auto_clears_unconfirmed_or_overdue": False,
            "synthetic": True,
        },
        "domain_rollup_v2": {
            "counts_by_target_mode": rollup_v2["counts_by_target_mode"],
            "gap_contrast": gap_contrast,
            "receipt_count": rollup_v2["receipt_count"],
            "receipts": [
                {
                    "coverage_attached": r["coverage_attached"],
                    "duration_s": r["duration_s"],
                    "fixes": r["fixes"],
                    "fixture_id": r["fixture_id"],
                    "has_skipped_points": r["has_skipped_points"],
                    "has_unlocated_skips": r["has_unlocated_skips"],
                    "manifest_sha256_short": r["manifest_sha256"][:12],
                    "receipt_sha256_short": r["receipt_sha256"][:12],
                    "review_flags": r["review_flags"],
                    "skipped": r["skipped"],
                    "target_mode": r["target_mode"],
                }
                for r in rollup_v2["receipts"]
            ],
            "schema": rollup_v2["schema"],
        },
        "fixtures": fixtures,
        "leo_16orbit": {
            "bridge": leo["coarse_to_16orbit_bridge"],
            "coarse_fixture": leo["coarse_fixture"],
            "downlinks": leo["scheduled_s0_downlinks"],
            "eclipse_windows": leo["leo_eclipse_windows"],
            "legacy_aliasing_collisions": leo["coarse_to_16orbit_bridge"][
                "legacy_s006_coarse_timestamp_aliasing_collisions"
            ],
            "leo_eclipse_collision_count": leo["leo_eclipse_collision_count"],
            "leo_eclipse_minutes_per_orbit": leo["leo_eclipse_minutes_per_orbit"],
            "leo_orbit_period_minutes": leo["leo_orbit_period_minutes"],
            "leo_orbits_per_day": leo["leo_orbits_per_day"],
            "leo_sunlit_minutes_per_orbit": leo["leo_sunlit_minutes_per_orbit"],
            "sorties": leo["scheduled_sorties"],
            "sunlit_windows": leo["leo_sunlit_windows"],
            "supervision_windows": leo["scheduled_supervision_windows"],
        },
        "preflight_ledger": preflight_ledger,
        "queue_lifecycle": lifecycle_section,
        "review_triage": triage_section,
        "s007_audit_sha256_short": hashlib.sha256(s007_raw).hexdigest()[:12],
        "sensitivity": {
            "continuous_outage_matrix": sweep["continuous_outage_matrix"],
            "leo_eclipse_matrix": sweep["leo_eclipse_matrix"],
            "parameters": sweep["parameters"],
            "s007_three_day_carryover_sweep": sweep["s007_three_day_carryover_sweep"],
            "schema": sweep["schema"],
            "summary": sweep["summary"],
        },
        "settlement_ledger": settlement_ledger,
        "staffing_envelope": staffing_section,
        "storm_72h": {
            "checkpoints": recovery["checkpoints"],
            "crew_review_minutes_per_s3_item_assumption": recovery[
                "crew_review_minutes_per_s3_item_assumption"
            ],
            "day_by_day_recovery": recovery["day_by_day_recovery"],
            "horizon_minutes": recovery["horizon_minutes"],
            "max_backlog_drain_minutes_from_storm_end": recovery[
                "max_backlog_drain_minutes_from_storm_end"
            ],
            "peak_crew_review_day": recovery["peak_crew_review_day"],
            "peak_crew_review_minutes_per_day": recovery["peak_crew_review_minutes_per_day"],
            "peak_cumulative_raw_audit_queue_depth": recovery[
                "peak_cumulative_raw_audit_queue_depth"
            ],
            "recovery_and_review_storm_collision_count": recovery[
                "recovery_and_review_storm_collision_count"
            ],
            "software_auto_clears_unconfirmed_or_overdue": recovery[
                "software_auto_clears_unconfirmed_or_overdue"
            ],
            "total_crew_review_minutes_72h": recovery["total_crew_review_minutes_72h"],
            "total_jobs_audited_72h": recovery["total_jobs_audited_72h"],
        },
    }
    return pack_explorer_payload(payload) if packed else payload

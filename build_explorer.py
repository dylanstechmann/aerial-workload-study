#!/usr/bin/env python3
"""Build a self-contained, zero-dependency offline HTML explorer at ``docs/index.html``.

Pure Python standard library generator. Reads only local repository fixtures and
deterministic outputs from ``audit.py``, ``sensitivity_sweep.py``, and
``examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json``. Never
fetches external CDNs, fonts, scripts, or stylesheets, and never reads sibling
repositories at runtime.

Usage:
  python3 -B build_explorer.py
  python3 -B build_explorer.py --out docs/index.html
  python3 -B build_explorer.py --check
"""

from __future__ import annotations

import argparse
from decimal import Decimal
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import sys
from typing import Any, Sequence

import audit
import cli_hygiene
import domain_rollup_v2
import domain_survey_evidence
import evidence_preflight
import explorer_report_inspector
from oce_evidence import MAX_JSON_BYTES, read_json_file
import queue_lifecycle
import review_decision
import review_triage
import safe_outputs
import sensitivity_sweep
import settlement_007_dispatch_audit as s007_audit
import staffing_envelope
import strict_inputs


REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_OUT_PATH = REPO_ROOT / "docs" / "index.html"
MAX_HTML_BYTES = 1_048_576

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


def _assert_no_floats(node: Any, path: str) -> None:
    if isinstance(node, float):
        raise ValueError(f"staffing envelope payload must be float-free ({path})")
    if isinstance(node, dict):
        for key, value in node.items():
            _assert_no_floats(value, f"{path}.{key}")
    elif isinstance(node, (list, tuple)):
        for idx, value in enumerate(node):
            _assert_no_floats(value, f"{path}[{idx}]")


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
    _assert_no_floats(section, "staffing_envelope")
    compact = json.dumps(section, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(compact.encode("utf-8")) >= MAX_STAFFING_SECTION_BYTES:
        raise ValueError("staffing envelope payload exceeds the Section 11 size cap")
    return section


_PACK_DANGEROUS_KEYS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype"})
_COL_PACK_SPECS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "sensitivity",
        (
            "leo_eclipse_matrix",
            "continuous_outage_matrix",
            "s007_three_day_carryover_sweep",
        ),
    ),
    ("leo_16orbit", ("downlinks", "eclipse_windows", "sunlit_windows")),
    ("storm_72h", ("checkpoints", "day_by_day_recovery")),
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


def _validate_packed_rows(rows: Any, col_count: int, label: str) -> None:
    if not isinstance(rows, list):
        raise ValueError(f"{label} packed rows must be a list")
    for row in rows:
        if not isinstance(row, list) or len(row) != col_count:
            raise ValueError(f"{label} packed row length must equal {col_count}")


def _pack_col_table(value: Any, label: str) -> dict[str, Any]:
    if isinstance(value, dict) and set(value.keys()) == {"cols", "rows"}:
        cols = _validate_pack_columns(value["cols"], label)
        _validate_packed_rows(value["rows"], len(cols), label)
        return {"cols": cols, "rows": list(value["rows"])}
    if isinstance(value, list):
        cols = _discover_uniform_columns([value], label)
        return {"cols": cols, "rows": _pack_rows_with_columns(value, cols, label)}
    raise ValueError(f"{label} must be a list of dicts or a packed {{cols, rows}} table")


def _expand_rows_with_columns(
    rows: Any, cols: Sequence[str], label: str
) -> list[dict[str, Any]]:
    if not isinstance(rows, list):
        raise ValueError(f"explorer unpack: rows {label} must be a list")
    expected_len = len(cols)
    expanded: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, list) or len(row) != expected_len:
            raise ValueError(f"explorer unpack: row len {label} (expected {expected_len})")
        expanded.append({cols[idx]: row[idx] for idx in range(expected_len)})
    return expanded


def _unpack_col_table(value: Any, label: str) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict) and set(value.keys()) == {"cols", "rows"}:
        cols = _validate_pack_columns(value["cols"], label)
        return _expand_rows_with_columns(value["rows"], cols, label)
    raise ValueError(f"explorer unpack: invalid table shape for {label}")


def pack_explorer_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Deterministically pack repetitive Explorer tables & duplicate policy copies (100% lossless).

    Returns a fresh unaliased dictionary without mutating ``payload``.
    """
    if not isinstance(payload, dict):
        raise ValueError("explorer payload must be a dict")
    packed = _clone_plain_json(payload)

    # 1. review_triage: deduplicate verbatim-identical by_policy entries via canonical
    #    policy key aliases (preferring "audit_queue_order" as full object) and pack
    #    triage_schedule / shift_reports using shared top-level column arrays.
    rt = packed.get("review_triage")
    if isinstance(rt, dict):
        has_ts = "triage_schedule_columns" in rt
        has_sr = "shift_report_columns" in rt
        if has_ts or has_sr:
            if not (has_ts and has_sr):
                raise ValueError("review_triage has incomplete packed column metadata")
            ts_cols = _validate_pack_columns(
                rt["triage_schedule_columns"], "review_triage.triage_schedule"
            )
            sr_cols = _validate_pack_columns(
                rt["shift_report_columns"], "review_triage.shift_reports"
            )
            cases = rt.get("cases", [])
            if not isinstance(cases, list):
                raise ValueError("review_triage.cases must be a list")
            for case in cases:
                if not isinstance(case, dict) or not isinstance(case.get("by_policy"), dict):
                    raise ValueError("review_triage case must contain by_policy dict")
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
                    else:
                        raise ValueError(f"review_triage policy {pol!r} must be a dict or alias")
        elif "cases" in rt:
            cases = rt["cases"]
            if not isinstance(cases, list):
                raise ValueError("review_triage.cases must be a list")
            all_ts: list[Any] = []
            all_sr: list[Any] = []
            for case in cases:
                if not isinstance(case, dict) or not isinstance(case.get("by_policy"), dict):
                    raise ValueError("review_triage case must contain by_policy dict")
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
            ts_cols = _discover_uniform_columns(all_ts, "review_triage.triage_schedule")
            sr_cols = _discover_uniform_columns(all_sr, "review_triage.shift_reports")
            declared_policies = rt.get("policies", [])
            for case in cases:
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
                        packed_bp[pol_name] = packed_entry
                case["by_policy"] = packed_bp
            rt["triage_schedule_columns"] = ts_cols
            rt["shift_report_columns"] = sr_cols

    # 2. queue_lifecycle: pack job_lifecycles, depth_steps, and sweeps[*].rows via
    #    shared top-level column arrays while preserving metadata/invariants verbatim.
    ql = packed.get("queue_lifecycle")
    if isinstance(ql, dict):
        has_jl = "job_lifecycle_columns" in ql
        has_ds = "depth_step_columns" in ql
        has_sw = "sweep_row_columns" in ql
        if has_jl or has_ds or has_sw:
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
                for sw_name, sw in fx["sweeps"].items():
                    if not isinstance(sw, dict):
                        raise ValueError(f"queue_lifecycle sweep {sw_name!r} must be a dict")
                    all_sw.append(sw.get("rows"))
            jl_cols = _discover_uniform_columns(all_jl, "queue_lifecycle.job_lifecycles")
            ds_cols = _discover_uniform_columns(all_ds, "queue_lifecycle.depth_steps")
            sw_cols = _discover_uniform_columns(all_sw, "queue_lifecycle.sweeps")
            for fx in fixtures_ql:
                for sc in fx["scenarios"]:
                    sc["job_lifecycles"] = _pack_rows_with_columns(
                        sc["job_lifecycles"], jl_cols, "queue_lifecycle.job_lifecycles"
                    )
                    sc["depth_steps"] = _pack_rows_with_columns(
                        sc["depth_steps"], ds_cols, "queue_lifecycle.depth_steps"
                    )
                for sw_name, sw in fx["sweeps"].items():
                    sw["rows"] = _pack_rows_with_columns(
                        sw["rows"], sw_cols, f"queue_lifecycle.sweeps.{sw_name}"
                    )
            ql["job_lifecycle_columns"] = jl_cols
            ql["depth_step_columns"] = ds_cols
            ql["sweep_row_columns"] = sw_cols

    # 3. sensitivity, leo_16orbit, storm_72h: pack tabular arrays as {cols, rows}.
    for sec_key, tbl_keys in _COL_PACK_SPECS:
        sec = packed.get(sec_key)
        if isinstance(sec, dict):
            for tk in tbl_keys:
                if tk in sec:
                    sec[tk] = _pack_col_table(sec[tk], f"{sec_key}.{tk}")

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
        if has_ts != has_sr:
            raise ValueError("explorer unpack: review_triage has incomplete column metadata")
        ts_cols: list[str] | None = None
        sr_cols: list[str] | None = None
        if has_ts:
            ts_cols = _validate_pack_columns(
                rt.pop("triage_schedule_columns"), "review_triage.triage_schedule"
            )
            sr_cols = _validate_pack_columns(
                rt.pop("shift_report_columns"), "review_triage.shift_reports"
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
        if has_jl or has_ds or has_sw:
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
                    for sw_name, sw in fx["sweeps"].items():
                        if not isinstance(sw, dict) or "rows" not in sw:
                            raise ValueError(
                                f"explorer unpack: queue_lifecycle sweep {sw_name!r} shape is invalid"
                            )
                        sw["rows"] = _expand_rows_with_columns(
                            sw["rows"], sw_cols, f"queue_lifecycle.sweeps.{sw_name}"
                        )

    for sec_key, tbl_keys in _COL_PACK_SPECS:
        sec = out.get(sec_key)
        if isinstance(sec, dict):
            for tk in tbl_keys:
                if tk in sec:
                    sec[tk] = _unpack_col_table(sec[tk], f"{sec_key}.{tk}")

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


_AUDIT_ENGINE_JS = (
    explorer_report_inspector.compact_base_engine_js(
        r"""      // BEGIN_AUDIT_ENGINE
      const AUDIT_SCHEMA_ID = "synthetic-aerial-handoffs/1";
      const AUDIT_MAX_MINUTE = 10080;
      const AUDIT_MAX_LOG_BYTES = 1000000;
      const AUDIT_MAX_INT_DIGITS = 4300;
      const AUDIT_MAX_JSON_DEPTH = 64;
      const AUDIT_MAX_JSON_NODES = 100000;
      const AUDIT_MAX_CONTAINER_ENTRIES = 20000;
      const AUDIT_ID_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
      const AUDIT_DWELL_REASONS = [
        "overdue",
        "unconfirmed",
        "missing_prerequisite_handoff",
        "handoff_before_prerequisite",
        "unconfirmed_prerequisite"
      ];

      class StrictJsonError extends Error {
        constructor(message, kind) {
          super(message);
          this.name = "StrictJsonError";
          this.kind = kind;
        }
      }

      class AuditValidationError extends Error {
        constructor(message) {
          super(message);
          this.name = "AuditValidationError";
        }
      }

      function _hasOwn(obj, key) {
        return Object.prototype.hasOwnProperty.call(obj, key);
      }

      function _escapeJsonPointer(token) {
        return String(token).replace(/~/g, "~0").replace(/\//g, "~1");
      }

      function _scanJsonStructure(text) {
        let depth = 0;
        let nodes = 1;
        const stack = [];
        let inString = false;
        let escaped = false;
        for (let i = 0; i < text.length; i++) {
          const ch = text.charCodeAt(i);
          if (inString) {
            if (escaped) {
              escaped = false;
            } else if (ch === 92) { // '\\'
              escaped = true;
            } else if (ch === 34) { // '"'
              inString = false;
            }
            continue;
          }
          if (ch === 34) {
            inString = true;
          } else if (ch === 123 || ch === 91) { // '{' or '['
            depth += 1;
            nodes += 1;
            stack.push(1);
            if (depth > AUDIT_MAX_JSON_DEPTH) {
              throw new StrictJsonError(
                "malformed JSON: nesting depth " + depth + " is above the " + AUDIT_MAX_JSON_DEPTH + " depth limit",
                "max_depth"
              );
            }
          } else if (ch === 125 || ch === 93) { // '}' or ']'
            if (depth > 0) depth -= 1;
            if (stack.length > 0) stack.pop();
          } else if (ch === 44) { // ','
            nodes += 1;
            if (stack.length > 0) {
              stack[stack.length - 1] += 1;
              if (stack[stack.length - 1] > AUDIT_MAX_CONTAINER_ENTRIES) {
                throw new StrictJsonError(
                  "JSON container holds more than " + AUDIT_MAX_CONTAINER_ENTRIES + " entries",
                  "max_entries"
                );
              }
            }
          } else if (ch === 58) { // ':'
            nodes += 1;
          }
          if (nodes > AUDIT_MAX_JSON_NODES) {
            throw new StrictJsonError(
              "JSON document holds more than " + AUDIT_MAX_JSON_NODES + " nodes",
              "max_nodes"
            );
          }
        }
      }

      function parseStrictJsonBytes(inputBytes, maxBytes) {
        const limit = maxBytes === undefined ? AUDIT_MAX_LOG_BYTES : maxBytes;
        let bytes;
        if (inputBytes instanceof Uint8Array) {
          bytes = inputBytes;
        } else if (inputBytes instanceof ArrayBuffer) {
          bytes = new Uint8Array(inputBytes);
        } else if (ArrayBuffer.isView(inputBytes)) {
          bytes = new Uint8Array(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength);
        } else {
          throw new StrictJsonError("input must be a Uint8Array or ArrayBuffer", "invalid_json");
        }

        if (bytes.byteLength > limit) {
          throw new StrictJsonError(
            "input is " + bytes.byteLength + " bytes, above the " + limit + "-byte limit",
            "too_large"
          );
        }

        let text;
        try {
          text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
        } catch (err) {
          throw new StrictJsonError("invalid UTF-8 byte sequence", "invalid_utf8");
        }

        _scanJsonStructure(text);

        const len = text.length;
        let pos = 0;
        const floatMarkers = new Set();

        function skipWs() {
          while (pos < len) {
            const c = text.charCodeAt(pos);
            if (c === 32 || c === 9 || c === 10 || c === 13) {
              pos += 1;
            } else {
              break;
            }
          }
        }

        function parseString() {
          if (pos >= len || text.charCodeAt(pos) !== 34) {
            throw new StrictJsonError("expected '\"' at offset " + pos, "invalid_json");
          }
          pos += 1;
          let out = "";
          let chunkStart = pos;
          while (pos < len) {
            const c = text.charCodeAt(pos);
            if (c === 34) {
              out += text.slice(chunkStart, pos);
              pos += 1;
              return out;
            }
            if (c < 0x20) {
              throw new StrictJsonError("unescaped control character in JSON string", "invalid_json");
            }
            if (c === 92) {
              out += text.slice(chunkStart, pos);
              pos += 1;
              if (pos >= len) {
                throw new StrictJsonError("unterminated escape sequence in JSON string", "invalid_json");
              }
              const esc = text.charCodeAt(pos);
              pos += 1;
              if (esc === 34) out += '"';
              else if (esc === 92) out += "\\";
              else if (esc === 47) out += "/";
              else if (esc === 98) out += "\b";
              else if (esc === 102) out += "\f";
              else if (esc === 110) out += "\n";
              else if (esc === 114) out += "\r";
              else if (esc === 116) out += "\t";
              else if (esc === 117) {
                if (pos + 4 > len) {
                  throw new StrictJsonError("incomplete \\uXXXX escape in JSON string", "invalid_json");
                }
                let code = 0;
                for (let k = 0; k < 4; k++) {
                  const h = text.charCodeAt(pos + k);
                  let d = -1;
                  if (h >= 48 && h <= 57) d = h - 48;
                  else if (h >= 65 && h <= 70) d = h - 55;
                  else if (h >= 97 && h <= 102) d = h - 87;
                  if (d < 0) {
                    throw new StrictJsonError("invalid hex digit in \\uXXXX escape", "invalid_json");
                  }
                  code = (code << 4) | d;
                }
                pos += 4;
                out += String.fromCharCode(code);
              } else {
                throw new StrictJsonError("invalid escape character in JSON string", "invalid_json");
              }
              chunkStart = pos;
            } else {
              pos += 1;
            }
          }
          throw new StrictJsonError("unterminated JSON string", "invalid_json");
        }

        function parseNumber(path) {
          const start = pos;
          if (text.charCodeAt(pos) === 45) { // '-'
            pos += 1;
            if (text.startsWith("Infinity", pos)) {
              throw new StrictJsonError("nonstandard JSON number: -Infinity", "nonfinite_number");
            }
            if (pos >= len) {
              throw new StrictJsonError("unexpected end of JSON number", "invalid_json");
            }
          }
          const c0 = text.charCodeAt(pos);
          if (c0 === 48) { // '0'
            pos += 1;
            if (pos < len) {
              const next = text.charCodeAt(pos);
              if (next >= 48 && next <= 57) {
                throw new StrictJsonError("leading zeros are not allowed in JSON numbers", "invalid_json");
              }
            }
          } else if (c0 >= 49 && c0 <= 57) { // '1'..'9'
            pos += 1;
            while (pos < len) {
              const d = text.charCodeAt(pos);
              if (d >= 48 && d <= 57) pos += 1;
              else break;
            }
          } else {
            throw new StrictJsonError("malformed JSON number at offset " + start, "invalid_json");
          }

          let isFloat = false;
          if (pos < len && text.charCodeAt(pos) === 46) { // '.'
            isFloat = true;
            pos += 1;
            const fracStart = pos;
            while (pos < len) {
              const d = text.charCodeAt(pos);
              if (d >= 48 && d <= 57) pos += 1;
              else break;
            }
            if (pos === fracStart) {
              throw new StrictJsonError("missing fractional digits in JSON number", "invalid_json");
            }
          }
          if (pos < len && (text.charCodeAt(pos) === 101 || text.charCodeAt(pos) === 69)) { // 'e'/'E'
            isFloat = true;
            pos += 1;
            if (pos < len && (text.charCodeAt(pos) === 43 || text.charCodeAt(pos) === 45)) {
              pos += 1;
            }
            const expStart = pos;
            while (pos < len) {
              const d = text.charCodeAt(pos);
              if (d >= 48 && d <= 57) pos += 1;
              else break;
            }
            if (pos === expStart) {
              throw new StrictJsonError("missing exponent digits in JSON number", "invalid_json");
            }
          }

          const token = text.slice(start, pos);
          if (!isFloat) {
            const digits = token.charCodeAt(0) === 45 ? token.length - 1 : token.length;
            if (digits > AUDIT_MAX_INT_DIGITS) {
              throw new StrictJsonError(
                "integer literal has " + digits + " digits, above " + AUDIT_MAX_INT_DIGITS,
                "int_digits"
              );
            }
            if (digits <= 15) {
              const num = Number(token);
              return num === 0 ? 0 : num;
            }
            const big = BigInt(token);
            if (big >= BigInt(Number.MIN_SAFE_INTEGER) && big <= BigInt(Number.MAX_SAFE_INTEGER)) {
              const n = Number(big);
              return n === 0 ? 0 : n;
            }
            return big;
          }

          const fval = Number(token);
          if (!Number.isFinite(fval)) {
            throw new StrictJsonError("nonfinite JSON number: " + token, "nonfinite_number");
          }
          floatMarkers.add(path);
          return fval;
        }

        function parseValue(path, depth) {
          skipWs();
          if (pos >= len) {
            throw new StrictJsonError("unexpected end of JSON input", "invalid_json");
          }
          const c = text.charCodeAt(pos);
          if (c === 123) { // '{'
            if (depth + 1 > AUDIT_MAX_JSON_DEPTH) {
              throw new StrictJsonError("JSON nesting exceeds depth limit", "max_depth");
            }
            pos += 1;
            skipWs();
            const obj = Object.create(null);
            const seen = new Set();
            if (pos < len && text.charCodeAt(pos) === 125) {
              pos += 1;
              return obj;
            }
            let count = 0;
            while (true) {
              skipWs();
              if (pos >= len || text.charCodeAt(pos) !== 34) {
                throw new StrictJsonError("expected object property name at offset " + pos, "invalid_json");
              }
              const key = parseString();
              if (seen.has(key)) {
                throw new StrictJsonError("duplicate JSON object key: " + JSON.stringify(key), "duplicate_key");
              }
              seen.add(key);
              count += 1;
              if (count > AUDIT_MAX_CONTAINER_ENTRIES) {
                throw new StrictJsonError("JSON object exceeds entry bound", "max_entries");
              }
              skipWs();
              if (pos >= len || text.charCodeAt(pos) !== 58) {
                throw new StrictJsonError("expected ':' after object key at offset " + pos, "invalid_json");
              }
              pos += 1;
              const childPath = path + "/" + _escapeJsonPointer(key);
              obj[key] = parseValue(childPath, depth + 1);
              skipWs();
              if (pos >= len) {
                throw new StrictJsonError("unterminated JSON object", "invalid_json");
              }
              const sep = text.charCodeAt(pos);
              if (sep === 125) {
                pos += 1;
                return obj;
              }
              if (sep !== 44) {
                throw new StrictJsonError("expected ',' or '}' in JSON object at offset " + pos, "invalid_json");
              }
              pos += 1;
            }
          }
          if (c === 91) { // '['
            if (depth + 1 > AUDIT_MAX_JSON_DEPTH) {
              throw new StrictJsonError("JSON nesting exceeds depth limit", "max_depth");
            }
            pos += 1;
            skipWs();
            const arr = [];
            if (pos < len && text.charCodeAt(pos) === 93) {
              pos += 1;
              return arr;
            }
            let idx = 0;
            while (true) {
              if (idx + 1 > AUDIT_MAX_CONTAINER_ENTRIES) {
                throw new StrictJsonError("JSON array exceeds entry bound", "max_entries");
              }
              arr.push(parseValue(path + "/" + idx, depth + 1));
              idx += 1;
              skipWs();
              if (pos >= len) {
                throw new StrictJsonError("unterminated JSON array", "invalid_json");
              }
              const sep = text.charCodeAt(pos);
              if (sep === 93) {
                pos += 1;
                return arr;
              }
              if (sep !== 44) {
                throw new StrictJsonError("expected ',' or ']' in JSON array at offset " + pos, "invalid_json");
              }
              pos += 1;
            }
          }
          if (c === 34) return parseString();
          if (c === 45 || (c >= 48 && c <= 57)) return parseNumber(path);
          if (text.startsWith("true", pos)) {
            pos += 4;
            return true;
          }
          if (text.startsWith("false", pos)) {
            pos += 5;
            return false;
          }
          if (text.startsWith("null", pos)) {
            pos += 4;
            return null;
          }
          if (text.startsWith("NaN", pos)) {
            throw new StrictJsonError("nonstandard JSON number: NaN", "nonfinite_number");
          }
          if (text.startsWith("Infinity", pos)) {
            throw new StrictJsonError("nonstandard JSON number: Infinity", "nonfinite_number");
          }
          throw new StrictJsonError("malformed JSON value at offset " + pos, "invalid_json");
        }

        const value = parseValue("", 0);
        skipWs();
        if (pos !== len) {
          throw new StrictJsonError("unexpected trailing data at offset " + pos, "invalid_json");
        }
        return { value: value, floatMarkers: floatMarkers };
      }

      const _SHA256_K = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
      ]);

      function sha256Hex(inputBytes) {
        const bytes = inputBytes instanceof Uint8Array
          ? inputBytes
          : (inputBytes instanceof ArrayBuffer
            ? new Uint8Array(inputBytes)
            : new Uint8Array(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength));
        const byteLen = bytes.length;
        const paddedLen = Math.ceil((byteLen + 9) / 64) * 64;
        const padded = new Uint8Array(paddedLen);
        padded.set(bytes, 0);
        padded[byteLen] = 0x80;
        const bitLenHi = Math.floor(byteLen / 0x20000000);
        const bitLenLo = (byteLen << 3) >>> 0;
        const view = new DataView(padded.buffer);
        view.setUint32(paddedLen - 8, bitLenHi, false);
        view.setUint32(paddedLen - 4, bitLenLo, false);

        let h0 = 0x6a09e667;
        let h1 = 0xbb67ae85;
        let h2 = 0x3c6ef372;
        let h3 = 0xa54ff53a;
        let h4 = 0x510e527f;
        let h5 = 0x9b05688c;
        let h6 = 0x1f83d9ab;
        let h7 = 0x5be0cd19;
        const w = new Uint32Array(64);

        for (let off = 0; off < paddedLen; off += 64) {
          for (let i = 0; i < 16; i++) {
            w[i] = view.getUint32(off + i * 4, false);
          }
          for (let i = 16; i < 64; i++) {
            const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
            const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
          }
          let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
          for (let i = 0; i < 64; i++) {
            const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
            const ch = (e & f) ^ (~e & g);
            const t1 = (h + S1 + ch + _SHA256_K[i] + w[i]) >>> 0;
            const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const t2 = (S0 + maj) >>> 0;
            h = g; g = f; f = e; e = (d + t1) >>> 0;
            d = c; c = b; b = a; a = (t1 + t2) >>> 0;
          }
          h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
          h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
        }
        const words = [h0, h1, h2, h3, h4, h5, h6, h7];
        let hex = "";
        for (let i = 0; i < 8; i++) {
          hex += words[i].toString(16).padStart(8, "0");
        }
        return hex;
      }

      function _checkObjectFields(value, field, required, optional) {
        if (value === null || typeof value !== "object" || Array.isArray(value)) {
          throw new AuditValidationError(field + " must be an object");
        }
        const reqSet = new Set(required);
        const allowed = new Set(required);
        if (optional) {
          for (const k of optional) allowed.add(k);
        }
        const keys = Object.keys(value);
        const unknown = [];
        for (const k of keys) {
          if (!allowed.has(k)) unknown.push(k);
        }
        if (unknown.length > 0) {
          unknown.sort();
          throw new AuditValidationError(field + " has unknown fields: " + unknown.join(", "));
        }
        const missing = [];
        for (const k of reqSet) {
          if (!_hasOwn(value, k)) missing.push(k);
        }
        if (missing.length > 0) {
          missing.sort();
          throw new AuditValidationError(field + " is missing required fields: " + missing.join(", "));
        }
        return value;
      }

      function _checkArray(value, field) {
        if (!Array.isArray(value)) {
          throw new AuditValidationError(field + " must be an array");
        }
        return value;
      }

      function _checkIdentifier(value, field) {
        if (typeof value !== "string" || !AUDIT_ID_RE.test(value)) {
          throw new AuditValidationError(field + " must be a short anonymous identifier");
        }
        return value;
      }

      function _checkMinute(value, field, path, floatMarkers) {
        if (
          typeof value !== "number" ||
          !Number.isInteger(value) ||
          (floatMarkers && path && floatMarkers.has(path)) ||
          value < 0 ||
          value > AUDIT_MAX_MINUTE
        ) {
          throw new AuditValidationError(field + " must be a relative integer minute from 0 to 10080");
        }
        return value === 0 ? 0 : value;
      }

      function _checkDependencies(depsMap, windowsMap) {
        for (const entry of depsMap.entries()) {
          const jobId = entry[0];
          const prereqs = entry[1];
          for (const pre of prereqs) {
            if (!windowsMap.has(pre)) {
              throw new AuditValidationError(jobId + ": unknown prerequisite " + pre);
            }
            if (pre === jobId) {
              throw new AuditValidationError(jobId + ": a job cannot depend on itself");
            }
          }
        }
        // Kahn's topological cycle check matching Python graphlib.TopologicalSorter
        const indegree = new Map();
        const dependents = new Map();
        for (const jobId of windowsMap.keys()) {
          indegree.set(jobId, 0);
          dependents.set(jobId, []);
        }
        for (const entry of depsMap.entries()) {
          const jobId = entry[0];
          const prereqs = entry[1];
          indegree.set(jobId, prereqs.length);
          for (const pre of prereqs) {
            dependents.get(pre).push(jobId);
          }
        }
        const queue = [];
        for (const entry of indegree.entries()) {
          if (entry[1] === 0) queue.push(entry[0]);
        }
        let visited = 0;
        let head = 0;
        while (head < queue.length) {
          const curr = queue[head++];
          visited += 1;
          for (const dep of dependents.get(curr)) {
            const nextDeg = indegree.get(dep) - 1;
            indegree.set(dep, nextDeg);
            if (nextDeg === 0) queue.push(dep);
          }
        }
        if (visited !== windowsMap.size) {
          throw new AuditValidationError("cyclic job dependencies");
        }
      }

      function _auditScenarioInternal(scenario, asOf, floatMarkers, scPath, forUi) {
        _checkObjectFields(scenario, "scenario", ["id", "jobs", "handoffs"], []);
        const scenarioId = _checkIdentifier(scenario.id, "scenario ID");
        let checkedAsOf = null;
        if (asOf !== null && asOf !== undefined) {
          checkedAsOf = _checkMinute(asOf, "as_of", null, null);
        }
        const jobs = _checkArray(scenario.jobs, scenarioId + ": jobs");
        const handoffs = _checkArray(scenario.handoffs, scenarioId + ": handoffs");
        const windows = new Map();
        const deps = new Map();
        for (let i = 0; i < jobs.length; i++) {
          const job = jobs[i];
          const jPath = scPath !== null ? (scPath + "/jobs/" + i) : null;
          _checkObjectFields(job, "job at index " + i, ["id", "ready_minute", "due_minute"], ["depends_on"]);
          const jobId = _checkIdentifier(job.id, "job ID");
          if (windows.has(jobId)) {
            throw new AuditValidationError("duplicate job: " + jobId);
          }
          const ready = _checkMinute(job.ready_minute, "ready_minute", jPath !== null ? (jPath + "/ready_minute") : null, floatMarkers);
          const due = _checkMinute(job.due_minute, "due_minute", jPath !== null ? (jPath + "/due_minute") : null, floatMarkers);
          if (ready > due) {
            throw new AuditValidationError(jobId + ": ready minute follows the deadline");
          }
          windows.set(jobId, [ready, due]);
          const required = _hasOwn(job, "depends_on") ? job.depends_on : [];
          if (!Array.isArray(required)) {
            throw new AuditValidationError(jobId + ": depends_on must list prerequisite job IDs");
          }
          if (required.length > 0) {
            const prereqs = [];
            const preSet = new Set();
            for (let p = 0; p < required.length; p++) {
              const pid = _checkIdentifier(required[p], "prerequisite ID");
              if (preSet.has(pid)) {
                throw new AuditValidationError(jobId + ": duplicate prerequisite");
              }
              preSet.add(pid);
              prereqs.push(pid);
            }
            deps.set(jobId, prereqs);
          }
        }
        if (windows.size === 0) {
          throw new AuditValidationError(scenarioId + ": no jobs");
        }
        if (deps.size > 0) {
          _checkDependencies(deps, windows);
        }

        const records = new Map();
        for (let i = 0; i < handoffs.length; i++) {
          const rec = handoffs[i];
          const hPath = scPath !== null ? (scPath + "/handoffs/" + i) : null;
          _checkObjectFields(
            rec,
            "handoff at index " + i,
            ["job_id", "completed_minute", "evidence_recorded"],
            ["evidence_minute"]
          );
          const jobId = _checkIdentifier(rec.job_id, "handoff job ID");
          if (!windows.has(jobId) || records.has(jobId)) {
            throw new AuditValidationError("handoff must name one known job exactly once: " + jobId);
          }
          const ts = _checkMinute(
            rec.completed_minute,
            "completed_minute",
            hPath !== null ? (hPath + "/completed_minute") : null,
            floatMarkers
          );
          if (ts < windows.get(jobId)[0]) {
            throw new AuditValidationError(jobId + ": handoff precedes the ready minute");
          }
          let ev = rec.evidence_recorded;
          if (typeof ev !== "boolean") {
            throw new AuditValidationError(jobId + ": evidence_recorded must be a boolean");
          }
          let receipt = null;
          if (_hasOwn(rec, "evidence_minute")) {
            if (!ev) {
              throw new AuditValidationError(jobId + ": evidence_minute requires evidence_recorded to be true");
            }
            receipt = _checkMinute(
              rec.evidence_minute,
              "evidence_minute",
              hPath !== null ? (hPath + "/evidence_minute") : null,
              floatMarkers
            );
            if (receipt < ts) {
              throw new AuditValidationError(jobId + ": evidence_minute precedes completion");
            }
            ev = (checkedAsOf === null) || receipt <= checkedAsOf;
            if (!ev) receipt = null;
          }
          records.set(jobId, [ts, ev, receipt]);
        }

        const visible = new Map();
        for (const entry of records.entries()) {
          if (checkedAsOf === null || entry[1][0] <= checkedAsOf) {
            visible.set(entry[0], entry[1]);
          }
        }

        const counts = { confirmed_on_time: 0, confirmed_late: 0, unconfirmed: 0 };
        if (checkedAsOf === null) {
          counts.no_record = 0;
        } else {
          counts.not_ready = 0;
          counts.pending = 0;
          counts.overdue = 0;
        }

        const results = [];
        for (const entry of windows.entries()) {
          const jobId = entry[0];
          const ready = entry[1][0];
          const due = entry[1][1];
          const rec = visible.get(jobId) || [null, null, null];
          let delay = null;
          let status = "";
          if (rec[0] === null) {
            if (checkedAsOf === null) status = "no_record";
            else if (checkedAsOf < ready) status = "not_ready";
            else if (checkedAsOf <= due) status = "pending";
            else status = "overdue";
          } else {
            delay = Math.max(rec[0] - due, 0);
            status = rec[1] ? (delay ? "confirmed_late" : "confirmed_on_time") : "unconfirmed";
          }
          counts[status] += 1;
          const jobResult = {
            job_id: jobId,
            ready_minute: ready,
            due_minute: due,
            completed_minute: rec[0],
            delay_minutes: delay,
            evidence_recorded: rec[1],
            status: status
          };
          if (forUi) {
            jobResult.evidence_minute = rec[2];
            jobResult.depends_on = deps.has(jobId) ? deps.get(jobId).slice() : [];
          } else if (rec[2] !== null) {
            jobResult.evidence_minute = rec[2];
          }
          results.push(jobResult);
        }

        const issues = [];
        const depKeys = Array.from(deps.keys()).sort();
        for (const jobId of depKeys) {
          if (!visible.has(jobId)) continue;
          const completed = visible.get(jobId)[0];
          const prereqs = deps.get(jobId).slice().sort();
          for (const pre of prereqs) {
            let reason = null;
            if (!visible.has(pre)) {
              reason = "missing_prerequisite_handoff";
            } else {
              const prior = visible.get(pre);
              if (prior[0] > completed) {
                reason = "handoff_before_prerequisite";
              } else if (!prior[1]) {
                reason = "unconfirmed_prerequisite";
              }
            }
            if (reason) {
              issues.push({ job_id: jobId, prerequisite_id: pre, reason: reason });
            }
          }
        }

        const report = {
          scenario: scenarioId,
          job_count: results.length,
          summary: counts,
          jobs: results
        };
        if (forUi || deps.size > 0) {
          report.dependency_issues = issues;
        }
        if (checkedAsOf !== null) {
          const flagged = new Set(issues.map(function (i) { return i.job_id; }));
          const queue = results
            .filter(function (j) {
              return j.status === "unconfirmed" || j.status === "overdue" || flagged.has(j.job_id);
            })
            .sort(function (a, b) {
              if (a.due_minute !== b.due_minute) return a.due_minute - b.due_minute;
              return a.job_id < b.job_id ? -1 : (a.job_id > b.job_id ? 1 : 0);
            })
            .map(function (j) { return j.job_id; });
          report.review_queue = queue;
        }
        return report;
      }

      function auditDocument(doc, asOf, floatMarkers) {
        _checkObjectFields(doc, "document", ["schema", "scenarios"], []);
        if (doc.schema !== AUDIT_SCHEMA_ID) {
          throw new AuditValidationError("expected " + AUDIT_SCHEMA_ID);
        }
        const scenarios = _checkArray(doc.scenarios, "scenarios");
        if (scenarios.length === 0) {
          throw new AuditValidationError("expected at least one scenario");
        }
        const effAsOf = asOf === undefined ? null : asOf;
        const audits = [];
        const seenIds = new Set();
        for (let i = 0; i < scenarios.length; i++) {
          const scPath = "/scenarios/" + i;
          const rep = _auditScenarioInternal(scenarios[i], effAsOf, floatMarkers || null, scPath, false);
          if (seenIds.has(rep.scenario)) {
            throw new AuditValidationError("expected unique scenario IDs");
          }
          seenIds.add(rep.scenario);
          audits.push(rep);
        }
        return audits;
      }

      function validateDocument(doc, floatMarkers) {
        auditDocument(doc, null, floatMarkers || null);
        return doc;
      }

      function auditScenario(scenario, asOf) {
        return _auditScenarioInternal(scenario, asOf === undefined ? null : asOf, null, null, true);
      }

      function reviewQueueChanges(earlier, current) {
        const eSet = new Set(earlier);
        const cSet = new Set(current);
        return {
          entered: current.filter(function (id) { return !eSet.has(id); }),
          cleared: earlier.filter(function (id) { return !cSet.has(id); }),
          still_queued: current.filter(function (id) { return eSet.has(id); })
        };
      }

      function analyzeLifecycleScenario(scenario, horizonOpt, floatMarkers, scPath) {
        _auditScenarioInternal(scenario, null, floatMarkers || null, scPath !== undefined ? scPath : null, false);
        const handoffByJob = new Map();
        for (const rec of scenario.handoffs) {
          handoffByJob.set(rec.job_id, rec);
        }
        const jobOrder = [];
        const jobWindows = new Map();
        const directPrereqs = new Map();
        const directDeps = new Map();
        const compByJob = new Map();
        const evLogByJob = new Map();
        const evMinByJob = new Map();
        let steadyState = 0;

        for (const job of scenario.jobs) {
          const jid = job.id;
          jobOrder.push(jid);
          jobWindows.set(jid, [job.ready_minute, job.due_minute]);
          directPrereqs.set(jid, []);
          directDeps.set(jid, []);
          const rec = handoffByJob.get(jid);
          if (rec) {
            compByJob.set(jid, rec.completed_minute);
            evLogByJob.set(jid, rec.evidence_recorded);
            const hasEvMin = _hasOwn(rec, "evidence_minute");
            evMinByJob.set(jid, hasEvMin ? rec.evidence_minute : null);
            const finalEv = hasEvMin ? rec.evidence_minute : rec.completed_minute;
            if (finalEv > steadyState) steadyState = finalEv;
          } else {
            compByJob.set(jid, null);
            evLogByJob.set(jid, null);
            evMinByJob.set(jid, null);
            const bound = job.due_minute < AUDIT_MAX_MINUTE ? (job.due_minute + 1) : job.ready_minute;
            if (bound > steadyState) steadyState = bound;
          }
        }
        for (const job of scenario.jobs) {
          const jid = job.id;
          if (job.depends_on && job.depends_on.length > 0) {
            const prereqs = job.depends_on.slice().sort();
            directPrereqs.set(jid, prereqs);
            for (const p of prereqs) {
              directDeps.get(p).push(jid);
            }
          }
        }

        const horizon = (horizonOpt === null || horizonOpt === undefined)
          ? steadyState
          : _checkMinute(horizonOpt, "horizon", null, null);

        // Pre-index pairwise-disjoint state-change buckets for minutes in (0, horizon] (O(N + E)).
        const pointSet = new Set([0, horizon]);
        const readyAt = new Map();
        const overdueAt = new Map();
        const completeAt = new Map();
        const evidenceAt = new Map();
        function pushBucket(map, minute, jid) {
          let list = map.get(minute);
          if (!list) {
            list = [];
            map.set(minute, list);
          }
          list.push(jid);
        }

        for (const jid of jobOrder) {
          const win = jobWindows.get(jid);
          const ready = win[0];
          const dueAfter = win[1] + 1;
          const comp = compByJob.get(jid);
          if (comp === null) {
            if (ready > 0 && ready <= horizon) {
              pointSet.add(ready);
              pushBucket(readyAt, ready, jid);
            }
            if (dueAfter > 0 && dueAfter <= horizon) {
              pointSet.add(dueAfter);
              pushBucket(overdueAt, dueAfter, jid);
            }
          } else {
            if (ready > 0 && ready < comp && ready <= horizon) {
              pointSet.add(ready);
              pushBucket(readyAt, ready, jid);
            }
            if (dueAfter > 0 && dueAfter < comp && dueAfter <= horizon) {
              pointSet.add(dueAfter);
              pushBucket(overdueAt, dueAfter, jid);
            }
            if (comp >= 0 && comp <= horizon) {
              pointSet.add(comp);
              if (comp > 0) pushBucket(completeAt, comp, jid);
            }
            const evMin = evMinByJob.get(jid);
            if (evMin !== null && evMin > comp && evMin <= horizon) {
              pointSet.add(evMin);
              pushBucket(evidenceAt, evMin, jid);
            }
          }
        }
        const criticalMinutes = Array.from(pointSet).sort(function (a, b) { return a - b; });

        // Incremental audit state & lazy-flush O(N + E) accumulators mirroring queue_lifecycle.py
        const visible = new Map();
        const evVis = new Map();
        const statusByJob = new Map();
        const jobEdgeIssues = new Map();
        const inQueue = new Map();
        const activeQueueSet = new Set();
        const accStart = new Map();
        const acc = new Map();
        const rootMap = new Map();

        for (const jid of jobOrder) {
          jobEdgeIssues.set(jid, new Map());
          accStart.set(jid, 0);
          acc.set(jid, {
            job_id: jid,
            queued_minutes: 0,
            own_cause_queued_minutes: 0,
            cascade_only_queued_minutes: 0,
            dwell_by_reason: {
              overdue: 0,
              unconfirmed: 0,
              missing_prerequisite_handoff: 0,
              handoff_before_prerequisite: 0,
              unconfirmed_prerequisite: 0
            },
            status_at_horizon: "not_ready",
            remains_queued_at_horizon: false,
            has_irreversible_order_violation: false
          });
          rootMap.set(jid, {
            prerequisite_id: jid,
            downstream_edge_issue_minutes: 0,
            downstream_cascade_only_edge_minutes: 0,
            affected: new Set(),
            reasons: new Set()
          });

          const win = jobWindows.get(jid);
          const comp = compByJob.get(jid);
          if (comp !== null && comp <= 0) {
            visible.set(jid, true);
            const evMin = evMinByJob.get(jid);
            const evV = evMin !== null ? (evMin <= 0) : Boolean(evLogByJob.get(jid));
            evVis.set(jid, evV);
            const delay = Math.max(comp - win[1], 0);
            statusByJob.set(jid, evV ? (delay ? "confirmed_late" : "confirmed_on_time") : "unconfirmed");
          } else {
            visible.set(jid, false);
            evVis.set(jid, null);
            statusByJob.set(jid, 0 < win[0] ? "not_ready" : "pending");
          }
        }

        function edgeReason(jid, prereqId) {
          if (!visible.get(jid)) return null;
          if (!visible.get(prereqId)) return "missing_prerequisite_handoff";
          const cPre = compByJob.get(prereqId);
          const cJob = compByJob.get(jid);
          if (cPre > cJob) return "handoff_before_prerequisite";
          if (!evVis.get(prereqId)) return "unconfirmed_prerequisite";
          return null;
        }

        for (const jid of jobOrder) {
          if (visible.get(jid)) {
            const emap = jobEdgeIssues.get(jid);
            for (const pre of directPrereqs.get(jid)) {
              const r = edgeReason(jid, pre);
              if (r !== null) emap.set(pre, r);
            }
          }
        }

        for (const jid of jobOrder) {
          const st = statusByJob.get(jid);
          const q0 = st === "overdue" || st === "unconfirmed" || jobEdgeIssues.get(jid).size > 0;
          inQueue.set(jid, q0);
          if (q0) activeQueueSet.add(jid);
        }

        let totalOwnCause = 0;
        let totalCascadeOnly = 0;

        function flushJob(jid, upToExclusive) {
          const start = accStart.get(jid);
          const weight = upToExclusive - start;
          if (weight <= 0) return;
          if (inQueue.get(jid)) {
            const entry = acc.get(jid);
            entry.queued_minutes += weight;
            const st = statusByJob.get(jid);
            const hasOwn = st === "overdue" || st === "unconfirmed";
            if (hasOwn) {
              entry.own_cause_queued_minutes += weight;
              totalOwnCause += weight;
              entry.dwell_by_reason[st] += weight;
            } else {
              entry.cascade_only_queued_minutes += weight;
              totalCascadeOnly += weight;
            }
            const emap = jobEdgeIssues.get(jid);
            if (emap.size > 0) {
              const seenReasons = new Set();
              for (const pair of emap.entries()) {
                const pre = pair[0];
                const reason = pair[1];
                if (!seenReasons.has(reason)) {
                  seenReasons.add(reason);
                  entry.dwell_by_reason[reason] += weight;
                }
                const rEntry = rootMap.get(pre);
                rEntry.downstream_edge_issue_minutes += weight;
                if (!hasOwn) rEntry.downstream_cascade_only_edge_minutes += weight;
                rEntry.affected.add(jid);
                rEntry.reasons.add(reason);
              }
            }
          }
          accStart.set(jid, upToExclusive);
        }

        const timeline = [];
        const depth0 = activeQueueSet.size;
        let maxQueueDepth = depth0;
        const seg0End = criticalMinutes.length > 1 ? (criticalMinutes[1] - 1) : horizon;
        const weight0 = seg0End + 1;
        let totalQueueJobMinutes = depth0 * weight0;
        timeline.push({
          start_minute: 0,
          end_minute: seg0End,
          duration_minutes: weight0,
          depth: depth0
        });

        for (let idx = 1; idx < criticalMinutes.length; idx++) {
          const t = criticalMinutes[idx];
          const segEnd = idx + 1 < criticalMinutes.length ? (criticalMinutes[idx + 1] - 1) : horizon;
          const weight = segEnd - t + 1;

          const rJobs = readyAt.get(t) || [];
          const oJobs = overdueAt.get(t) || [];
          const cJobs = completeAt.get(t) || [];
          const eJobs = evidenceAt.get(t) || [];

          const touchedJobs = new Set();
          for (const jid of rJobs) touchedJobs.add(jid);
          for (const jid of oJobs) touchedJobs.add(jid);
          for (const jid of cJobs) touchedJobs.add(jid);
          for (const jid of eJobs) touchedJobs.add(jid);
          for (const p of cJobs) {
            for (const dep of directDeps.get(p)) {
              if (visible.get(dep)) touchedJobs.add(dep);
            }
          }
          for (const p of eJobs) {
            for (const dep of directDeps.get(p)) {
              if (visible.get(dep)) touchedJobs.add(dep);
            }
          }

          for (const jid of touchedJobs) flushJob(jid, t);

          for (const jid of rJobs) statusByJob.set(jid, "pending");
          for (const jid of oJobs) statusByJob.set(jid, "overdue");
          for (const jid of cJobs) {
            visible.set(jid, true);
            const evMin = evMinByJob.get(jid);
            const evV = evMin !== null ? (evMin <= t) : Boolean(evLogByJob.get(jid));
            evVis.set(jid, evV);
            const delay = Math.max(t - jobWindows.get(jid)[1], 0);
            statusByJob.set(jid, evV ? (delay ? "confirmed_late" : "confirmed_on_time") : "unconfirmed");
          }
          for (const jid of eJobs) {
            evVis.set(jid, true);
            const delay = Math.max(compByJob.get(jid) - jobWindows.get(jid)[1], 0);
            statusByJob.set(jid, delay ? "confirmed_late" : "confirmed_on_time");
          }

          for (const jid of cJobs) {
            const emap = jobEdgeIssues.get(jid);
            for (const pre of directPrereqs.get(jid)) {
              const nr = edgeReason(jid, pre);
              if (nr === null) emap.delete(pre);
              else emap.set(pre, nr);
            }
          }
          for (const p of cJobs) {
            for (const dep of directDeps.get(p)) {
              if (!visible.get(dep)) continue;
              const emap = jobEdgeIssues.get(dep);
              const nr = edgeReason(dep, p);
              if (nr === null) emap.delete(p);
              else emap.set(p, nr);
            }
          }
          for (const p of eJobs) {
            for (const dep of directDeps.get(p)) {
              if (!visible.get(dep)) continue;
              const emap = jobEdgeIssues.get(dep);
              const nr = edgeReason(dep, p);
              if (nr === null) emap.delete(p);
              else emap.set(p, nr);
            }
          }

          for (const jid of touchedJobs) {
            const st = statusByJob.get(jid);
            const nowQ = st === "overdue" || st === "unconfirmed" || jobEdgeIssues.get(jid).size > 0;
            if (nowQ && !inQueue.get(jid)) activeQueueSet.add(jid);
            else if (!nowQ && inQueue.get(jid)) activeQueueSet.delete(jid);
            inQueue.set(jid, nowQ);
          }

          const depthNow = activeQueueSet.size;
          if (depthNow > maxQueueDepth) maxQueueDepth = depthNow;
          totalQueueJobMinutes += depthNow * weight;
          timeline.push({
            start_minute: t,
            end_minute: segEnd,
            duration_minutes: weight,
            depth: depthNow
          });
        }

        for (const jid of jobOrder) flushJob(jid, horizon + 1);

        const jobsDwell = [];
        for (const jid of jobOrder) {
          const entry = acc.get(jid);
          entry.status_at_horizon = statusByJob.get(jid) || "not_ready";
          entry.remains_queued_at_horizon = activeQueueSet.has(jid);
          entry.has_irreversible_order_violation = entry.dwell_by_reason.handoff_before_prerequisite > 0;
          jobsDwell.push(entry);
        }

        const rootCauses = [];
        for (const rEntry of rootMap.values()) {
          if (rEntry.downstream_edge_issue_minutes > 0) {
            rootCauses.push({
              prerequisite_id: rEntry.prerequisite_id,
              downstream_edge_issue_minutes: rEntry.downstream_edge_issue_minutes,
              downstream_cascade_only_edge_minutes: rEntry.downstream_cascade_only_edge_minutes,
              affected_downstream_jobs: Array.from(rEntry.affected).sort(),
              reasons_caused: Array.from(rEntry.reasons).sort()
            });
          }
        }
        rootCauses.sort(function (a, b) {
          if (a.downstream_edge_issue_minutes !== b.downstream_edge_issue_minutes) {
            return b.downstream_edge_issue_minutes - a.downstream_edge_issue_minutes;
          }
          return a.prerequisite_id < b.prerequisite_id ? -1 : (a.prerequisite_id > b.prerequisite_id ? 1 : 0);
        });

        return {
          scenario: scenario.id,
          steady_state_minute: steadyState,
          max_queue_depth: maxQueueDepth,
          critical_minutes: criticalMinutes,
          timeline: timeline,
          jobs_dwell: jobsDwell,
          total_queue_job_minutes: totalQueueJobMinutes,
          total_own_cause_queue_minutes: totalOwnCause,
          total_cascade_only_queue_minutes: totalCascadeOnly,
          root_cause_prerequisites: rootCauses
        };
      }

      // Pure mirror of staffing_envelope._build_cell_record's SLA predicate (Section 11).
      function staffingSlaSatisfied(untriaged, maxWait, slaMaxWait) {
        if (slaMaxWait === null || slaMaxWait === undefined) return null;
        if (!Number.isSafeInteger(slaMaxWait) || slaMaxWait < 0) return false;
        if (!Number.isSafeInteger(untriaged) || untriaged !== 0) return false;
        if (!Number.isSafeInteger(maxWait) || maxWait < 0) return false;
        return maxWait <= slaMaxWait;
      }

      // Pure lossless unpacker for packed embedded Explorer DATA payload.
      function unpackExplorerData(data) {
        const bad = new Set(["__proto__", "constructor", "prototype"]);
        const fail = m => { throw new Error("explorer unpack: " + m); };
        const isObj = v => v !== null && typeof v === "object" && !Array.isArray(v);
        function clone(v) {
          if (Array.isArray(v)) return v.map(clone);
          if (!isObj(v)) return v;
          const o = {};
          for (const k of Object.keys(v)) {
            if (bad.has(k)) fail("forbidden key " + k);
            o[k] = clone(v[k]);
          }
          return o;
        }
        function checkCols(cols, lbl) {
          if (!Array.isArray(cols)) fail("cols " + lbl);
          const seen = new Set();
          for (const c of cols) {
            if (typeof c !== "string" || !c || bad.has(c) || seen.has(c)) fail("col " + lbl);
            seen.add(c);
          }
          return cols;
        }
        function expandRows(cols, rows, lbl) {
          if (!Array.isArray(rows)) fail("rows " + lbl);
          return rows.map(r => {
            if (!Array.isArray(r) || r.length !== cols.length) fail("row len " + lbl);
            const o = {};
            for (let i = 0; i < cols.length; i++) o[cols[i]] = r[i];
            return o;
          });
        }
        function expandTbl(tbl, lbl) {
          if (Array.isArray(tbl)) return tbl;
          if (!isObj(tbl)) fail("table " + lbl);
          const ks = Object.keys(tbl);
          if (ks.length !== 2 || !_hasOwn(tbl, "cols") || !_hasOwn(tbl, "rows")) fail("shape " + lbl);
          return expandRows(checkCols(tbl.cols, lbl), tbl.rows, lbl);
        }
        if (!isObj(data)) fail("root must be object");
        const out = clone(data);
        if (_hasOwn(out, "review_triage") && isObj(out.review_triage)) {
          const rt = out.review_triage;
          const hasTs = _hasOwn(rt, "triage_schedule_columns"), hasSr = _hasOwn(rt, "shift_report_columns");
          if (hasTs !== hasSr) fail("rt cols");
          const tsCols = hasTs ? checkCols(rt.triage_schedule_columns, "rt.ts") : null;
          const srCols = hasSr ? checkCols(rt.shift_report_columns, "rt.sr") : null;
          if (hasTs) { delete rt.triage_schedule_columns; delete rt.shift_report_columns; }
          if (_hasOwn(rt, "cases")) {
            if (!Array.isArray(rt.cases)) fail("rt.cases");
            for (const c of rt.cases) {
              if (!isObj(c) || !_hasOwn(c, "by_policy") || !isObj(c.by_policy)) fail("rt.case");
              const bp = c.by_policy, pKeys = Object.keys(bp);
              for (const pk of pKeys) {
                const pv = bp[pk];
                if (typeof pv === "string") continue;
                if (!isObj(pv)) fail("rt.pol " + pk);
                if (hasTs) {
                  if (!_hasOwn(pv, "triage_schedule") || !_hasOwn(pv, "shift_reports")) fail("rt.tbl " + pk);
                  pv.triage_schedule = expandRows(tsCols, pv.triage_schedule, "rt.ts");
                  pv.shift_reports = expandRows(srCols, pv.shift_reports, "rt.sr");
                }
              }
              for (const pk of pKeys) {
                if (typeof bp[pk] !== "string") continue;
                let tgt = bp[pk];
                const seen = new Set([pk]);
                while (typeof tgt === "string") {
                  if (bad.has(tgt) || !_hasOwn(bp, tgt)) fail("missing alias " + tgt);
                  if (seen.has(tgt)) fail("cyclic alias " + tgt);
                  seen.add(tgt);
                  const tv = bp[tgt];
                  if (typeof tv === "string") tgt = tv;
                  else if (isObj(tv)) { bp[pk] = clone(tv); tgt = null; }
                  else fail("bad alias " + tgt);
                }
              }
            }
          }
        }
        if (_hasOwn(out, "queue_lifecycle") && isObj(out.queue_lifecycle)) {
          const ql = out.queue_lifecycle;
          const hJ = _hasOwn(ql, "job_lifecycle_columns"), hD = _hasOwn(ql, "depth_step_columns"), hS = _hasOwn(ql, "sweep_row_columns");
          if (hJ || hD || hS) {
            if (!(hJ && hD && hS)) fail("ql cols");
            const jCols = checkCols(ql.job_lifecycle_columns, "ql.jl"), dCols = checkCols(ql.depth_step_columns, "ql.ds"), sCols = checkCols(ql.sweep_row_columns, "ql.sw");
            delete ql.job_lifecycle_columns; delete ql.depth_step_columns; delete ql.sweep_row_columns;
            if (_hasOwn(ql, "fixtures")) {
              if (!Array.isArray(ql.fixtures)) fail("ql.fixtures");
              for (const fx of ql.fixtures) {
                if (!isObj(fx) || !_hasOwn(fx, "scenarios") || !Array.isArray(fx.scenarios) || !_hasOwn(fx, "sweeps") || !isObj(fx.sweeps)) fail("ql.fx");
                for (const sc of fx.scenarios) {
                  if (!isObj(sc) || !_hasOwn(sc, "job_lifecycles") || !_hasOwn(sc, "depth_steps")) fail("ql.sc");
                  sc.job_lifecycles = expandRows(jCols, sc.job_lifecycles, "ql.jl");
                  sc.depth_steps = expandRows(dCols, sc.depth_steps, "ql.ds");
                }
                for (const sk of Object.keys(fx.sweeps)) {
                  const sw = fx.sweeps[sk];
                  if (!isObj(sw) || !_hasOwn(sw, "rows")) fail("ql.sw " + sk);
                  sw.rows = expandRows(sCols, sw.rows, "ql.sw." + sk);
                }
              }
            }
          }
        }
        for (const pair of __COL_PACK_SPECS_JSON__) {
          if (_hasOwn(out, pair[0]) && isObj(out[pair[0]])) {
            const sec = out[pair[0]];
            for (const tk of pair[1]) if (_hasOwn(sec, tk)) sec[tk] = expandTbl(sec[tk], pair[0] + "." + tk);
          }
        }
        return out;
      }"""
        .replace(
            "__COL_PACK_SPECS_JSON__",
            json.dumps(_COL_PACK_SPECS, separators=(",", ":")),
        )
    )
    + explorer_report_inspector.REPORT_VERIFY_JS
    + r"""      // END_AUDIT_ENGINE"""
)


_INSPECTOR_UI_JS = explorer_report_inspector.REPORT_INSPECTOR_UI_JS


_STAFFING_UI_JS = r"""      // Section 11: Staffing Envelope (precomputed read-only by staffing_envelope.py; browser only filters and draws)
      (function renderStaffingEnvelope() {
        const SE = DATA.staffing_envelope;
        const INF = "\u221e";
        const TIMES = "\u00d7";
        const ARROW = "\u2192";
        const METRIC_LABELS = {
          max_triage_wait_minutes: "max wait",
          triaged_transient_churn_count: "transient churn",
          untriaged_persistent_count: "untriaged carryover"
        };
        const POLICY_COLORS = ["var(--accent)", "var(--ok)", "var(--warn)", "var(--text)"];
        const POLICY_SHAPES = ["circle", "square", "diamond", "triangle"];
        const POLICY_GLYPHS = ["\u25cf", "\u25a0", "\u25c6", "\u25b2"];

        function indexMap(names) {
          const map = {};
          names.forEach(function (name, i) { map[name] = i; });
          return map;
        }
        const C = indexMap(SE.columns);
        const FC = indexMap(SE.frontier_columns);
        const GC = indexMap(SE.graham_columns);
        const RC = indexMap(SE.rate_graham_columns);
        const DC = indexMap(SE.divergence_columns);
        const S7C = indexMap(SE.s007.columns);
        const S7F = indexMap(SE.s007.frontier_columns);

        const fixtureSelect = document.getElementById("staffingFixtureSelect");
        const deltaHost = document.getElementById("staffingDeltaBtns");
        const rateHost = document.getElementById("staffingRateBtns");
        const policyHost = document.getElementById("staffingPolicyBtns");
        const slaToggle = document.getElementById("staffingSlaToggle");
        const s007PolicyHost = document.getElementById("staffingS007PolicyBtns");

        const state = { fx: 0, delta: 0, rate: 10, pol: 0, sla: true, s007Pol: 0 };
        let cellMap = new Map();
        let frontierMap = new Map();

        function waitText(wait, untriaged) {
          return wait === null ? INF + " (carry " + untriaged + ")" : wait + " min";
        }
        function durText(dur) {
          return dur === null ? "none in grid" : dur + " min";
        }
        function slaText(sat) {
          return sat === null ? "n/a" : (sat ? "pass" : "FAIL");
        }
        function deltaLabel(delta) {
          return delta === 0 ? "no delay" : "+" + delta + " min";
        }
        function nearestValue(values, wanted) {
          if (values.indexOf(wanted) >= 0) return wanted;
          let best = values[0];
          for (const v of values) {
            const dv = Math.abs(v - wanted);
            const db = Math.abs(best - wanted);
            if (dv < db || (dv === db && v < best)) best = v;
          }
          return best;
        }
        function textFits(text, width) {
          return width >= 42 && text.length * 7.4 + 8 <= width;
        }
        function cellKey(delta, rate, start, dur, pol) {
          return delta + "|" + rate + "|" + start + "|" + dur + "|" + pol;
        }
        function currentFixture() {
          return SE.fixtures[state.fx];
        }
        function indexFixture(fx) {
          cellMap = new Map();
          for (const row of fx.rows) {
            cellMap.set(cellKey(row[C.receipt_delta], row[C.review_minutes], row[C.shift_start], row[C.shift_duration], row[C.policy_idx]), row);
          }
          frontierMap = new Map();
          for (const row of fx.frontiers) {
            frontierMap.set(row[FC.receipt_delta] + "|" + row[FC.review_minutes] + "|" + row[FC.policy_idx], row);
          }
        }
        function cellState(row) {
          if (row[C.untriaged_persistent] > 0) return "danger";
          if (row[C.triaged_transient_churn] > 0) return "warn";
          return "ok";
        }
        function cellStateText(row) {
          if (row[C.untriaged_persistent] > 0) return "untriaged carryover";
          if (row[C.triaged_transient_churn] > 0) return "zero carryover, transient churn";
          return "zero carryover, zero churn";
        }
        function cellSla(row, fx) {
          return staffingSlaSatisfied(row[C.untriaged_persistent], row[C.max_triage_wait], fx.params.sla_max_wait);
        }

        function makeButtons(host, items, isActive, onPick) {
          host.textContent = "";
          for (const item of items) {
            const btn = el("button", { type: "button", class: "preset-btn", "data-value": String(item.value), "aria-pressed": isActive(item.value) ? "true" : "false" }, item.label);
            btn.addEventListener("click", function () {
              onPick(item.value);
              refreshPressed(host, isActive);
            });
            host.appendChild(btn);
          }
        }
        function refreshPressed(host, isActive) {
          for (const btn of host.children) {
            btn.setAttribute("aria-pressed", isActive(Number(btn.getAttribute("data-value"))) ? "true" : "false");
          }
        }

        function appendKpi(host, label, value, cls) {
          const box = el("div", { class: "kpi" });
          box.appendChild(el("div", { class: "k-label" }, label));
          box.appendChild(el("div", { class: "k-val" + (cls ? " " + cls : "") }, value));
          host.appendChild(box);
        }

        function renderKpis(fx) {
          const host = document.getElementById("staffingKpis");
          host.textContent = "";
          const sla = fx.params.sla_max_wait;
          let passing = 0;
          let total = 0;
          for (const dur of fx.params.shift_durations) {
            for (const start of fx.params.shift_starts) {
              const row = cellMap.get(cellKey(state.delta, state.rate, start, dur, state.pol));
              total += 1;
              if (row && cellSla(row, fx) === true) passing += 1;
            }
          }
          const fr = frontierMap.get(state.delta + "|" + state.rate + "|" + state.pol);
          const zcText = fr && fr[FC.zero_churn_start] !== null
            ? "m=" + fr[FC.zero_churn_start] + ", \u2265 " + fr[FC.zero_churn_min_duration] + " min"
            : "none in grid";
          appendKpi(host, "Grid cells (fixture)", String(fx.summary.grid_cell_count));
          appendKpi(host, "Policy divergences (fixture)", String(fx.summary.divergence_count));
          appendKpi(host, "Graham anomalies (fixture)", fx.summary.graham_count + " duration / " + fx.summary.review_rate_graham_count + " review-rate");
          appendKpi(host, "Earliest zero-churn start (selection)", zcText);
          appendKpi(host, "SLA max wait", sla === null ? "not set" : "\u2264 " + sla + " min");
          appendKpi(host, "SLA cells passing (selection)", sla === null ? "n/a" : passing + " / " + total);
          appendKpi(host, "audit.py auto-cleared", String(fx.summary.audit_py_auto_cleared_total));
        }

        function drawHeatmap(fx) {
          const frame = document.getElementById("staffingHeatmapFrame");
          frame.textContent = "";
          const starts = fx.params.shift_starts;
          const durs = fx.params.shift_durations;
          const sla = fx.params.sla_max_wait;
          const showSla = state.sla && sla !== null;
          const W = 940;
          const padL = 96;
          const padR = 16;
          const padT = 40;
          const padB = 14;
          const cw = (W - padL - padR) / starts.length;
          const ch = 70;
          const H = padT + durs.length * ch + padB;
          const polName = SE.policies[state.pol];
          const svg = svgEl("svg", {
            viewBox: "0 0 " + W + " " + H,
            role: "img",
            "aria-label": "Heat-map of shift start versus shift duration for " + fx.title + ", receipt delay " + deltaLabel(state.delta) + ", review " + state.rate + " min per item, policy " + polName + ". Exact values are in the table below."
          });
          const defs = svgEl("defs");
          const pat = svgEl("pattern", { id: "staffingHatch", width: 7, height: 7, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
          pat.appendChild(svgEl("line", { x1: 0, y1: 0, x2: 0, y2: 7, stroke: "var(--text)", "stroke-width": 2, opacity: 0.35 }));
          defs.appendChild(pat);
          svg.appendChild(defs);

          svg.appendChild(svgEl("text", { x: 6, y: padT - 14, fill: "var(--muted)", "font-size": 11 }, "dur \u2193 / start " + ARROW));
          const stride = Math.max(1, Math.ceil(42 / cw));
          starts.forEach(function (start, i) {
            if (i % stride !== 0) return;
            svg.appendChild(svgEl("text", { x: padL + i * cw + cw / 2, y: padT - 14, "text-anchor": "middle", fill: "var(--muted)", "font-size": 12, "font-family": "var(--mono)" }, "m=" + start));
          });
          durs.forEach(function (dur, j) {
            svg.appendChild(svgEl("text", { x: padL - 8, y: padT + j * ch + ch / 2 + 4, "text-anchor": "end", fill: "var(--muted)", "font-size": 12, "font-family": "var(--mono)" }, dur + " min"));
          });

          durs.forEach(function (dur, j) {
            starts.forEach(function (start, i) {
              const row = cellMap.get(cellKey(state.delta, state.rate, start, dur, state.pol));
              if (!row) return;
              const x = padL + i * cw;
              const y = padT + j * ch;
              const st = cellState(row);
              const sat = cellSla(row, fx);
              const failsSla = showSla && sat === false;
              const u = row[C.untriaged_persistent];
              const w = row[C.max_triage_wait];
              const g = svgEl("g");
              const tip = "Shift [" + start + ", " + (start + dur) + "): " + cellStateText(row) + "; untriaged " + u + ", churn " + row[C.triaged_transient_churn] +
                ", triage " + row[C.total_triage_minutes] + " of " + dur + " min, max wait " + waitText(w, u) +
                (sla === null ? "" : ", SLA \u2264 " + sla + " min: " + slaText(sat) + (failsSla ? " (hatched, dashed outline and " + TIMES + " mark)" : ""));
              g.appendChild(svgEl("title", {}, tip));
              const rectW = Math.max(1, cw - 2);
              g.appendChild(svgEl("rect", { x: x + 1, y: y + 1, width: rectW, height: ch - 2, rx: 4, fill: "var(--" + st + "-soft)", stroke: "var(--" + st + ")", "stroke-width": 1.5 }));
              if (failsSla) {
                g.appendChild(svgEl("rect", { x: x + 1, y: y + 1, width: rectW, height: ch - 2, rx: 4, fill: "url(#staffingHatch)", "pointer-events": "none" }));
                g.appendChild(svgEl("rect", { x: x + 5, y: y + 5, width: Math.max(1, cw - 10), height: ch - 10, rx: 3, fill: "none", stroke: "var(--text)", "stroke-width": 1.5, "stroke-dasharray": "6 3", "pointer-events": "none" }));
                if (cw >= 26) {
                  const mx = x + cw - 18;
                  const my = y + 9;
                  g.appendChild(svgEl("line", { x1: mx, y1: my, x2: mx + 9, y2: my + 9, stroke: "var(--text)", "stroke-width": 2.2, "stroke-linecap": "round" }));
                  g.appendChild(svgEl("line", { x1: mx + 9, y1: my, x2: mx, y2: my + 9, stroke: "var(--text)", "stroke-width": 2.2, "stroke-linecap": "round" }));
                }
              }
              const lines = [];
              if (u > 0) {
                lines.push(["carry " + u, 12, "700"]);
                lines.push(["wait " + INF, 12, "400"]);
              } else {
                lines.push([w === null ? "wait " + INF : "wait " + w + "m", 12, "700"]);
                lines.push(["churn " + row[C.triaged_transient_churn], 12, "400"]);
              }
              if (showSla) lines.push([sat ? "SLA ok" : "SLA fail", 11, "400"]);
              lines.forEach(function (ln, k) {
                if (!textFits(ln[0], failsSla && k === 0 ? cw - 36 : cw)) return;
                g.appendChild(svgEl("text", { x: x + cw / 2, y: y + 28 + k * 16, "text-anchor": "middle", fill: "var(--text)", "font-size": ln[1], "font-weight": ln[2], "font-family": "var(--mono)", "pointer-events": "none" }, ln[0]));
              });
              svg.appendChild(g);
            });
          });
          frame.appendChild(svg);
        }

        function renderGridTable(fx) {
          const body = document.getElementById("staffingGridBody");
          body.textContent = "";
          const sla = fx.params.sla_max_wait;
          for (const dur of fx.params.shift_durations) {
            for (const start of fx.params.shift_starts) {
              const row = cellMap.get(cellKey(state.delta, state.rate, start, dur, state.pol));
              if (!row) continue;
              const u = row[C.untriaged_persistent];
              const sat = cellSla(row, fx);
              const tr = el("tr");
              tr.appendChild(el("th", { scope: "row", class: "mono" }, "[" + start + ", " + (start + dur) + ")"));
              tr.appendChild(el("td", { class: "mono" }, String(u)));
              tr.appendChild(el("td", { class: "mono" }, String(row[C.triaged_persistent])));
              tr.appendChild(el("td", { class: "mono" }, String(row[C.triaged_transient_churn])));
              tr.appendChild(el("td", { class: "mono" }, String(row[C.organically_cleared])));
              tr.appendChild(el("td", { class: "mono" }, row[C.total_triage_minutes] + " / " + dur + " min (" + Math.round(100 * row[C.total_triage_minutes] / dur) + "%)"));
              tr.appendChild(el("td", { class: "mono" }, waitText(row[C.max_triage_wait], u)));
              const slaTd = el("td");
              slaTd.appendChild(el("span", { class: "badge " + (sat === null ? "" : (sat ? "ok" : "danger")) }, slaText(sat) + (sla === null ? "" : " (\u2264 " + sla + ")")));
              tr.appendChild(slaTd);
              const stTd = el("td");
              const st = cellState(row);
              stTd.appendChild(el("span", { class: "badge " + (st === "ok" ? "ok" : (st === "warn" ? "warn" : "danger")) }, cellStateText(row)));
              tr.appendChild(stTd);
              body.appendChild(tr);
            }
          }
        }

        function appendMarker(svg, shape, x, y, color, hollow, tip) {
          const g = svgEl("g");
          g.appendChild(svgEl("title", {}, tip));
          const fill = hollow ? "var(--surface)" : color;
          const common = { fill: fill, stroke: color, "stroke-width": hollow ? 2.2 : 1.2 };
          if (shape === "circle") {
            g.appendChild(svgEl("circle", Object.assign({ cx: x, cy: y, r: 5.5 }, common)));
          } else if (shape === "square") {
            g.appendChild(svgEl("rect", Object.assign({ x: x - 5, y: y - 5, width: 10, height: 10 }, common)));
          } else if (shape === "diamond") {
            g.appendChild(svgEl("polygon", Object.assign({ points: [x, y - 7, x + 7, y, x, y + 7, x - 7, y].join(" ") }, common)));
          } else {
            g.appendChild(svgEl("polygon", Object.assign({ points: [x, y - 6.5, x + 6.5, y + 5, x - 6.5, y + 5].join(" ") }, common)));
          }
          svg.appendChild(g);
        }

        function drawFrontier(fx) {
          const frame = document.getElementById("staffingFrontierFrame");
          frame.textContent = "";
          const starts = fx.params.shift_starts;
          const durs = fx.params.shift_durations;
          const levels = durs.length + 1;
          const W = 940;
          const padL = 124;
          const padR = 20;
          const padT = 22;
          const rowH = 38;
          const padB = 50;
          const H = padT + (levels - 1) * rowH + padB;
          const cwid = (W - padL - padR) / starts.length;
          const svg = svgEl("svg", {
            viewBox: "0 0 " + W + " " + H,
            role: "img",
            "aria-label": "Minimum shift duration reaching zero carryover by shift start for " + fx.title + ", four policies, receipt delay " + deltaLabel(state.delta) + ", review " + state.rate + " min per item. Hollow markers on the top line mean infeasible within the swept grid. Exact values are in the table below."
          });
          const levelY = function (i) { return padT + (levels - 1 - i) * rowH; };
          for (let i = 0; i < levels; i++) {
            const ceiling = i === levels - 1;
            svg.appendChild(svgEl("line", { x1: padL, y1: levelY(i), x2: W - padR, y2: levelY(i), stroke: ceiling ? "var(--danger)" : "var(--border)", "stroke-dasharray": ceiling ? "6 3" : "3 3" }));
            svg.appendChild(svgEl("text", { x: padL - 10, y: levelY(i) + 4, "text-anchor": "end", fill: ceiling ? "var(--danger)" : "var(--muted)", "font-size": 12, "font-family": "var(--mono)" }, ceiling ? "none in grid" : durs[i] + " min"));
          }
          const stride = Math.max(1, Math.ceil(42 / cwid));
          const spread = Math.min(16, cwid / (SE.policies.length + 1));
          starts.forEach(function (start, si) {
            const cx = padL + si * cwid + cwid / 2;
            if (si % stride === 0) {
              svg.appendChild(svgEl("text", { x: cx, y: H - 26, "text-anchor": "middle", fill: "var(--muted)", "font-size": 12, "font-family": "var(--mono)" }, "m=" + start));
            }
            SE.policies.forEach(function (pname, p) {
              const fr = frontierMap.get(state.delta + "|" + state.rate + "|" + p);
              if (!fr) return;
              const dur = fr[FC.min_duration_zero_by_start][si];
              const lvl = dur === null ? levels - 1 : durs.indexOf(dur);
              if (lvl < 0) return;
              const x = cx + (p - (SE.policies.length - 1) / 2) * spread;
              const tip = pname + ", shift start m=" + start + ": " + (dur === null ? "infeasible in grid (no swept duration reaches zero carryover)" : "min duration " + dur + " min for zero carryover");
              appendMarker(svg, POLICY_SHAPES[p], x, levelY(lvl), POLICY_COLORS[p], dur === null, tip);
            });
          });
          svg.appendChild(svgEl("text", { x: padL + (W - padL - padR) / 2, y: H - 6, "text-anchor": "middle", fill: "var(--muted)", "font-size": 11 }, "shift start (minute) " + ARROW));
          frame.appendChild(svg);

          const legend = document.getElementById("staffingFrontierLegend");
          legend.textContent = "";
          SE.policies.forEach(function (pname, p) {
            const span = el("span");
            const glyph = el("b", { "aria-hidden": "true" }, POLICY_GLYPHS[p]);
            glyph.style.color = POLICY_COLORS[p];
            span.appendChild(glyph);
            span.appendChild(document.createTextNode(" " + pname));
            legend.appendChild(span);
          });
          const hollowSpan = el("span");
          hollowSpan.appendChild(el("b", { "aria-hidden": "true" }, "\u25cb"));
          hollowSpan.appendChild(document.createTextNode(" hollow marker on the dashed top line = infeasible in grid"));
          legend.appendChild(hollowSpan);
        }

        function renderFrontierTable(fx) {
          const body = document.getElementById("staffingFrontierBody");
          body.textContent = "";
          const slaNull = fx.params.sla_max_wait === null;
          SE.policies.forEach(function (pname, p) {
            const fr = frontierMap.get(state.delta + "|" + state.rate + "|" + p);
            if (!fr) return;
            fx.params.shift_starts.forEach(function (start, si) {
              const tr = el("tr", p === state.pol ? { class: "row-active" } : {});
              tr.appendChild(el("th", { scope: "row", class: "mono" }, pname));
              tr.appendChild(el("td", { class: "mono" }, "m=" + start));
              tr.appendChild(el("td", { class: "mono" }, durText(fr[FC.min_duration_zero_by_start][si])));
              const slaList = fr[FC.min_duration_sla_by_start];
              tr.appendChild(el("td", { class: "mono" }, slaNull || slaList === null ? "n/a" : durText(slaList[si])));
              const zc = fr[FC.zero_churn_start] === null ? "none in grid" : "m=" + fr[FC.zero_churn_start] + " / " + fr[FC.zero_churn_min_duration] + " min";
              tr.appendChild(el("td", { class: "mono" }, zc));
              body.appendChild(tr);
            });
          });
        }

        function metricValueText(idx, value) {
          if (SE.metric_names[idx] === "max_triage_wait_minutes") return value === null ? INF : value + " min";
          return String(value);
        }
        function describeAnomaly(worsenedIdx, small, large, smallLabel, largeLabel) {
          const parts = worsenedIdx.map(function (mi) {
            const name = METRIC_LABELS[SE.metric_names[mi]];
            return name + " " + metricValueText(mi, small[mi]) + " " + ARROW + " " + metricValueText(mi, large[mi]);
          });
          return smallLabel + " " + ARROW + " " + largeLabel + " worsens " + parts.join("; ");
        }
        function anomalyBox(title, items, emptyText) {
          const box = el("div", { class: "delta-box" });
          const head = el("h3", {}, title + " ");
          head.appendChild(el("span", { class: "badge " + (items.length ? "warn" : "ok") }, items.length ? String(items.length) : emptyText));
          box.appendChild(head);
          if (items.length) {
            const ul = el("ul", { class: "callout-list" });
            for (const text of items) ul.appendChild(el("li", {}, text));
            box.appendChild(ul);
          }
          return box;
        }

        function renderCallouts(fx) {
          const host = document.getElementById("staffingGrahamHost");
          host.textContent = "";
          const dur = fx.graham.map(function (g) {
            return SE.policies[g[GC.policy_idx]] + ", receipt delay " + deltaLabel(g[GC.receipt_delta]) + ", review " + g[GC.review_minutes] + " min, start m=" + g[GC.shift_start] + ": duration " +
              describeAnomaly(g[GC.worsened_metric_idx], g[GC.values_small], g[GC.values_large], g[GC.duration_small] + " min", g[GC.duration_large] + " min");
          });
          const rate = fx.rate_graham.map(function (g) {
            return SE.policies[g[RC.policy_idx]] + ", receipt delay " + deltaLabel(g[RC.receipt_delta]) + ", shift [" + g[RC.shift_start] + ", " + (g[RC.shift_start] + g[RC.shift_duration]) + "): " +
              "reviewing faster (" + g[RC.review_small] + " min/item) is worse than slower (" + g[RC.review_large] + " min/item): " + g[RC.worsened_metric_idx].map(function (mi) {
                return METRIC_LABELS[SE.metric_names[mi]] + " " + metricValueText(mi, g[RC.values_small][mi]) + " vs " + metricValueText(mi, g[RC.values_large][mi]);
              }).join("; ");
          });
          host.appendChild(anomalyBox("Duration-extension Graham anomalies", dur, "0 in this grid"));
          host.appendChild(anomalyBox("Review-rate anomalies", rate, "0 in this grid"));

          const note = document.getElementById("staffingDivergenceNote");
          note.textContent = fx.divergence.length
            ? fx.divergence.length + " policy-divergence cell(s) in this grid (policies disagree on at least one metric)."
            : "0 in this grid: all four policies agree on every cell.";
          const body = document.getElementById("staffingDivergenceBody");
          body.textContent = "";
          if (!fx.divergence.length) {
            const tr = el("tr");
            const td = el("td", { colspan: "6" });
            td.appendChild(el("span", { class: "badge ok" }, "0 in this grid"));
            tr.appendChild(td);
            body.appendChild(tr);
            return;
          }
          for (const d of fx.divergence) {
            const tr = el("tr");
            tr.appendChild(el("td", { class: "mono" }, deltaLabel(d[DC.receipt_delta])));
            tr.appendChild(el("td", { class: "mono" }, d[DC.review_minutes] + " min"));
            tr.appendChild(el("td", { class: "mono" }, "[" + d[DC.shift_start] + ", " + (d[DC.shift_start] + d[DC.shift_duration]) + ")"));
            const metricTd = el("td", { class: "wrap-cell" });
            const metricStack = el("div", { class: "badge-stack" });
            for (const mi of d[DC.diverging_metric_idx]) metricStack.appendChild(el("span", { class: "badge info" }, METRIC_LABELS[SE.metric_names[mi]]));
            metricTd.appendChild(metricStack);
            tr.appendChild(metricTd);
            const polTd = el("td", { class: "wrap-cell" });
            const polStack = el("div", { class: "badge-stack" });
            SE.policies.forEach(function (pname, p) {
              const sat = d[DC.sla_by_policy][p];
              const text = pname + ": untriaged " + d[DC.untriaged_by_policy][p] + ", churn " + d[DC.churn_by_policy][p] + ", wait " + waitText(d[DC.wait_by_policy][p], d[DC.untriaged_by_policy][p]) +
                (fx.params.sla_max_wait === null ? "" : ", SLA " + slaText(sat));
              polStack.appendChild(el("span", { class: "badge " + (sat === false ? "danger" : (sat === true ? "ok" : "")) }, text));
            });
            polTd.appendChild(polStack);
            tr.appendChild(polTd);
            const bestTd = el("td", { class: "wrap-cell" });
            const bestStack = el("div", { class: "badge-stack" });
            const bestSets = [
              ["untriaged", d[DC.best_untriaged_policy_idx]],
              ["churn", d[DC.best_churn_policy_idx]],
              ["wait", d[DC.best_wait_policy_idx]]
            ];
            for (const bs of bestSets) {
              const names = bs[1].length === SE.policies.length ? "all tie" : (bs[1].length ? bs[1].map(function (pi) { return SE.policies[pi]; }).join(", ") : "none feasible");
              bestStack.appendChild(el("span", { class: "badge" }, "best " + bs[0] + ": " + names));
            }
            bestTd.appendChild(bestStack);
            tr.appendChild(bestTd);
            body.appendChild(tr);
          }
        }

        function renderAll() {
          const fx = currentFixture();
          renderKpis(fx);
          drawHeatmap(fx);
          renderGridTable(fx);
          drawFrontier(fx);
          renderFrontierTable(fx);
        }

        function rebuildGroups(fx) {
          const isDelta = function (v) { return v === state.delta; };
          const isRate = function (v) { return v === state.rate; };
          makeButtons(deltaHost, fx.params.receipt_deltas.map(function (v) { return { value: v, label: deltaLabel(v) }; }), isDelta, function (v) {
            state.delta = v;
            renderAll();
          });
          makeButtons(rateHost, fx.params.review_minutes.map(function (v) { return { value: v, label: v + " min/item" }; }), isRate, function (v) {
            state.rate = v;
            renderAll();
          });
          const sla = fx.params.sla_max_wait;
          slaToggle.textContent = sla === null ? "SLA highlight unavailable (no SLA set)" : "Highlight SLA failures (max wait \u2264 " + sla + " min)";
          slaToggle.disabled = sla === null;
          slaToggle.setAttribute("aria-pressed", state.sla && sla !== null ? "true" : "false");
        }

        function applyFixture(idx) {
          state.fx = Math.max(0, Math.min(Number.isFinite(idx) ? Math.trunc(idx) : 0, SE.fixtures.length - 1));
          fixtureSelect.value = String(state.fx);
          const fx = currentFixture();
          state.delta = nearestValue(fx.params.receipt_deltas, state.delta);
          state.rate = nearestValue(fx.params.review_minutes, state.rate);
          indexFixture(fx);
          rebuildGroups(fx);
          renderAll();
          renderCallouts(fx);
        }

        SE.fixtures.forEach(function (fx, idx) {
          fixtureSelect.appendChild(el("option", { value: String(idx) }, fx.title + " (" + fx.path + ", sha256 " + fx.sha256_short + ")"));
        });
        fixtureSelect.addEventListener("change", function () {
          applyFixture(Number(fixtureSelect.value) || 0);
        });
        makeButtons(policyHost, SE.policies.map(function (name, i) { return { value: i, label: name }; }), function (v) { return v === state.pol; }, function (v) {
          state.pol = v;
          renderAll();
        });
        slaToggle.addEventListener("click", function () {
          if (slaToggle.disabled) return;
          state.sla = !state.sla;
          slaToggle.setAttribute("aria-pressed", state.sla ? "true" : "false");
          renderAll();
        });

        // settlement-007 72h multi-day recovery envelope matrix
        function renderS007() {
          const s7 = SE.s007;
          const bp = s7.baseline_parity;
          const strip = document.getElementById("staffingS007Baseline");
          strip.textContent = "";
          const chips = [
            ["Day 1 / 2 / 3 review", bp.day1_review_minutes + " / " + bp.day2_review_minutes + " / " + bp.day3_review_minutes + " min", "info"],
            ["72h total", bp.total_review_minutes_72h + " min", "info"],
            ["Carryover out D1 / D2 / D3", bp.day1_carryover_out + " / " + bp.day2_carryover_out + " / " + bp.day3_carryover_out, "info"],
            ["Storm overlap", bp.storm_overlap_minutes + " min", bp.storm_overlap_minutes === 0 ? "ok" : "danger"],
            ["audit.py auto-cleared", String(bp.audit_py_auto_cleared_count), bp.audit_py_auto_cleared_count === 0 ? "ok" : "danger"],
            ["Max wait", bp.max_triage_wait_minutes === null ? INF : bp.max_triage_wait_minutes + " min", "info"],
            ["Parity verified", bp.policy_parity_verified.filter(Boolean).length + " / " + SE.policies.length + " policies", bp.all_policies_parity_verified ? "ok" : "danger"]
          ];
          for (const chip of chips) strip.appendChild(el("span", { class: "badge " + chip[2] }, chip[0] + ": " + chip[1]));

          const head = document.getElementById("staffingS007Head");
          head.textContent = "";
          const hr = el("tr");
          hr.appendChild(el("th", { scope: "col" }, "Review min / item"));
          for (const cap of s7.params.daily_capacities) hr.appendChild(el("th", { scope: "col" }, cap + " min/day (D1 / D2 / D3 carryover)"));
          hr.appendChild(el("th", { scope: "col" }, "Min zero-carryover capacity"));
          hr.appendChild(el("th", { scope: "col" }, "Max wait at that capacity"));
          head.appendChild(hr);

          const rowMap = new Map();
          for (const r of s7.rows) rowMap.set(r[S7C.review_minutes] + "|" + r[S7C.daily_capacity] + "|" + r[S7C.policy_idx], r);
          const body = document.getElementById("staffingS007Body");
          body.textContent = "";
          for (const rate of s7.params.review_minutes) {
            const fr = s7.frontiers.find(function (f) { return f[S7F.review_minutes] === rate && f[S7F.policy_idx] === state.s007Pol; });
            const minCap = fr ? fr[S7F.min_capacity_zero_carryover] : null;
            const tr = el("tr");
            tr.appendChild(el("th", { scope: "row", class: "mono" }, rate + " min"));
            for (const cap of s7.params.daily_capacities) {
              const r = rowMap.get(rate + "|" + cap + "|" + state.s007Pol);
              if (!r) continue;
              const d1 = r[S7C.day1_carryover];
              const d2 = r[S7C.day2_carryover];
              const d3 = r[S7C.day3_carryover];
              const u = r[S7C.untriaged_persistent];
              const clean = d1 === 0 && d2 === 0 && d3 === 0 && u === 0;
              const cls = "mono " + (clean ? "cell-ok" : (u > 0 ? "cell-danger" : "cell-warn")) + (cap === minCap ? " cell-base" : "");
              const text = d1 + " / " + d2 + " / " + d3 + (u > 0 ? " (carry " + u + ")" : "");
              const td = el("td", { class: cls, title: "Review " + rate + " min/item, " + cap + " min/day: carryover D1 " + d1 + ", D2 " + d2 + ", D3 " + d3 + ", untriaged at horizon " + u + ", max wait " + waitText(r[S7C.max_triage_wait], u) + (cap === minCap ? " (minimum zero-carryover capacity in the swept grid)" : "") }, text);
              tr.appendChild(td);
            }
            tr.appendChild(el("td", { class: "mono" }, minCap === null ? "none in grid" : minCap + " min/day"));
            tr.appendChild(el("td", { class: "mono" }, fr && fr[S7F.max_wait_at_min_capacity] !== null ? fr[S7F.max_wait_at_min_capacity] + " min" : "n/a"));
            body.appendChild(tr);
          }
        }
        makeButtons(s007PolicyHost, SE.policies.map(function (name, i) { return { value: i, label: name }; }), function (v) { return v === state.s007Pol; }, function (v) {
          state.s007Pol = v;
          renderS007();
        });

        applyFixture(Number(fixtureSelect.value) || 0);
        renderS007();
      })();"""


_EXPLORER_UI_JS = r"""      const DATA = unpackExplorerData(JSON.parse(document.getElementById("explorer-data").textContent));

      function el(tag, attrs, text) {
        const node = document.createElement(tag);
        if (attrs) {
          for (const k of Object.keys(attrs)) node.setAttribute(k, attrs[k]);
        }
        if (text !== undefined) node.textContent = String(text);
        return node;
      }

      function svgEl(tag, attrs, text) {
        const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
        if (attrs) {
          for (const k of Object.keys(attrs)) node.setAttribute(k, String(attrs[k]));
        }
        if (text !== undefined) node.textContent = String(text);
        return node;
      }

      function renderChips(container, items, cls) {
        container.textContent = "";
        if (!items.length) {
          container.appendChild(el("span", { class: "badge" }, "none"));
          return;
        }
        for (const item of items) {
          container.appendChild(el("span", { class: "badge " + cls }, item));
        }
      }

      function statusBadgeClass(status) {
        if (status === "confirmed_on_time") return "ok";
        if (status === "confirmed_late" || status === "pending") return "info";
        if (status === "unconfirmed" || status === "overdue") return "danger";
        return "";
      }

      // Section 1: Scrubber & DAG
      const fixtureSelect = document.getElementById("fixtureSelect");
      const scenarioSelect = document.getElementById("scenarioSelect");
      const compareSlider = document.getElementById("compareSlider");
      const asOfSlider = document.getElementById("asOfSlider");
      const compareVal = document.getElementById("compareVal");
      const asOfVal = document.getElementById("asOfVal");
      const presetButtons = document.getElementById("presetButtons");

      for (const fx of DATA.fixtures) {
        fixtureSelect.appendChild(el("option", { value: fx.id }, fx.title + " (" + fx.path + ")"));
      }

      function currentFixture() {
        return DATA.fixtures.find(function (f) { return f.id === fixtureSelect.value; }) || DATA.fixtures[0];
      }

      function currentScenario() {
        const fx = currentFixture();
        return fx.scenarios.find(function (s) { return s.id === scenarioSelect.value; }) || fx.scenarios[0];
      }

      function populateScenarios() {
        const fx = currentFixture();
        scenarioSelect.textContent = "";
        for (const sc of fx.scenarios) {
          scenarioSelect.appendChild(el("option", { value: sc.id }, sc.id + " (" + sc.jobs.length + " jobs)"));
        }
        compareSlider.max = String(fx.max_minute);
        asOfSlider.max = String(fx.max_minute);
        const firstPreset = fx.presets[0] || { compare_from: 0, as_of: fx.max_minute };
        compareSlider.value = String(firstPreset.compare_from);
        asOfSlider.value = String(firstPreset.as_of);

        presetButtons.textContent = "";
        for (const p of fx.presets) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-compare": String(p.compare_from),
            "data-as-of": String(p.as_of),
            "aria-pressed": "false"
          }, p.label);
          btn.addEventListener("click", function () {
            compareSlider.value = String(p.compare_from);
            asOfSlider.value = String(p.as_of);
            renderScrubber();
          });
          presetButtons.appendChild(btn);
        }
        renderScrubber();
      }

      function renderDagSvg(scenario, report, compareFrom, asOf, maxMin) {
        const frame = document.getElementById("dagFrame");
        frame.textContent = "";
        const rowH = 44;
        const topPad = 34;
        const leftLabel = 230;
        const rightPad = 24;
        const width = 940;
        const chartW = width - leftLabel - rightPad;
        const height = topPad + report.jobs.length * rowH + 26;
        const scaleX = function (m) { return leftLabel + (m / Math.max(maxMin, 1)) * chartW; };

        const svg = svgEl("svg", { viewBox: "0 0 " + width + " " + height, role: "img", "aria-label": "Handoff timeline and prerequisite dependency graph" });

        // Axis gridlines
        const ticks = 6;
        for (let i = 0; i <= ticks; i++) {
          const m = Math.round((maxMin * i) / ticks);
          const x = scaleX(m);
          svg.appendChild(svgEl("line", { x1: x, y1: topPad - 8, x2: x, y2: height - 16, stroke: "var(--border)", "stroke-dasharray": "3 3" }));
          svg.appendChild(svgEl("text", { x: x, y: topPad - 14, "text-anchor": "middle", fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, "m=" + m));
        }

        const issueMap = new Map();
        for (const iss of report.dependency_issues) {
          issueMap.set(iss.prerequisite_id + "->" + iss.job_id, iss.reason);
        }
        const yByJob = new Map();
        report.jobs.forEach(function (job, idx) {
          yByJob.set(job.job_id, topPad + idx * rowH + 20);
        });

        // Dependency connector arcs
        for (const job of report.jobs) {
          const yTo = yByJob.get(job.job_id);
          for (const pre of job.depends_on) {
            if (!yByJob.has(pre)) continue;
            const yFrom = yByJob.get(pre);
            const preJob = report.jobs.find(function (j) { return j.job_id === pre; });
            const x1 = scaleX(preJob.completed_minute !== null ? preJob.completed_minute : preJob.due_minute);
            const x2 = scaleX(job.ready_minute);
            const hasIssue = issueMap.has(pre + "->" + job.job_id);
            const stroke = hasIssue ? "var(--danger)" : "var(--ok)";
            const midX = (x1 + x2) / 2;
            const d = "M " + x1 + " " + yFrom + " C " + midX + " " + yFrom + ", " + midX + " " + yTo + ", " + x2 + " " + yTo;
            svg.appendChild(svgEl("path", { d: d, fill: "none", stroke: stroke, "stroke-width": hasIssue ? "2.4" : "1.8", "stroke-dasharray": hasIssue ? "5 3" : "none" }));
          }
        }

        // Job rows
        for (const job of report.jobs) {
          const y = yByJob.get(job.job_id);
          const xReady = scaleX(job.ready_minute);
          const xDue = scaleX(job.due_minute);
          const barW = Math.max(4, xDue - xReady);
          const fill = job.status === "confirmed_on_time" ? "var(--ok-soft)" :
                       (job.status === "unconfirmed" || job.status === "overdue") ? "var(--danger-soft)" :
                       "var(--accent-soft)";
          const stroke = job.status === "confirmed_on_time" ? "var(--ok)" :
                         (job.status === "unconfirmed" || job.status === "overdue") ? "var(--danger)" :
                         "var(--accent)";

          svg.appendChild(svgEl("text", { x: 10, y: y + 4, fill: "var(--text)", "font-size": "12", "font-family": "var(--mono)" }, job.job_id));
          const bar = svgEl("rect", { x: xReady, y: y - 10, width: barW, height: 20, rx: 4, fill: fill, stroke: stroke, "stroke-width": "1.5" });
          bar.appendChild(svgEl("title", null, job.job_id + ": ready=" + job.ready_minute + ", due=" + job.due_minute + ", status=" + job.status));
          svg.appendChild(bar);

          if (job.completed_minute !== null) {
            const cx = scaleX(job.completed_minute);
            const dot = svgEl("circle", { cx: cx, cy: y, r: 5.5, fill: job.evidence_recorded ? "var(--ok)" : "var(--danger)", stroke: "var(--surface)", "stroke-width": "1.5" });
            dot.appendChild(svgEl("title", null, job.job_id + " completed @ m=" + job.completed_minute + " (evidence=" + String(job.evidence_recorded) + ")"));
            svg.appendChild(dot);
          }
          if (job.evidence_minute !== null) {
            const ex = scaleX(job.evidence_minute);
            const dia = svgEl("rect", { x: ex - 4, y: y - 4, width: 8, height: 8, transform: "rotate(45 " + ex + " " + y + ")", fill: "var(--ok)" });
            dia.appendChild(svgEl("title", null, job.job_id + " evidence receipt @ m=" + job.evidence_minute));
            svg.appendChild(dia);
          }
        }

        // --compare-from & --as-of markers with right-edge clamping
        const xc = scaleX(compareFrom);
        const xa = scaleX(asOf);
        svg.appendChild(svgEl("line", { x1: xc, y1: topPad - 8, x2: xc, y2: height - 16, stroke: "var(--warn)", "stroke-width": "2", "stroke-dasharray": "4 2" }));
        svg.appendChild(svgEl("line", { x1: xa, y1: topPad - 8, x2: xa, y2: height - 16, stroke: "var(--accent)", "stroke-width": "2.4" }));
        const asOfAnchor = xa > width - 85 ? "end" : "start";
        const asOfX = asOfAnchor === "end" ? xa - 5 : xa + 5;
        svg.appendChild(svgEl("text", { x: asOfX, y: height - 4, "text-anchor": asOfAnchor, fill: "var(--accent)", "font-size": "11", "font-family": "var(--mono)" }, "as-of=" + asOf));
        if (Math.abs(xa - xc) > 80) {
          const cmpAnchor = xc > width - 85 ? "end" : "start";
          const cmpX = cmpAnchor === "end" ? xc - 5 : xc + 5;
          svg.appendChild(svgEl("text", { x: cmpX, y: height - 4, "text-anchor": cmpAnchor, fill: "var(--warn)", "font-size": "11", "font-family": "var(--mono)" }, "cmp=" + compareFrom));
        }
        frame.appendChild(svg);
      }

      function renderScrubber() {
        let c = parseInt(compareSlider.value, 10);
        let a = parseInt(asOfSlider.value, 10);
        if (c > a) {
          c = a;
          compareSlider.value = String(c);
        }
        compareVal.textContent = String(c);
        asOfVal.textContent = String(a);
        for (const btn of presetButtons.querySelectorAll("button")) {
          const active = parseInt(btn.getAttribute("data-compare"), 10) === c &&
                         parseInt(btn.getAttribute("data-as-of"), 10) === a;
          btn.setAttribute("aria-pressed", String(active));
        }

        const fx = currentFixture();
        const sc = currentScenario();
        const earlier = auditScenario(sc, c);
        const current = auditScenario(sc, a);
        const delta = reviewQueueChanges(earlier.review_queue, current.review_queue);

        renderChips(document.getElementById("queueCurrent"), current.review_queue, "danger");
        renderChips(document.getElementById("queueEntered"), delta.entered, "warn");
        renderChips(document.getElementById("queueCleared"), delta.cleared, "ok");
        renderChips(document.getElementById("queueStill"), delta.still_queued, "info");

        renderDagSvg(sc, current, c, a, fx.max_minute);

        const tbody = document.getElementById("jobsTableBody");
        tbody.textContent = "";
        for (const job of current.jobs) {
          const jobIssues = current.dependency_issues.filter(function (i) { return i.job_id === job.job_id; });
          const tr = el("tr");
          tr.appendChild(el("td", { class: "mono" }, job.job_id));
          tr.appendChild(el("td", { class: "mono" }, job.ready_minute));
          tr.appendChild(el("td", { class: "mono" }, job.due_minute));
          tr.appendChild(el("td", { class: "mono" }, job.completed_minute === null ? "—" : job.completed_minute));
          tr.appendChild(el("td", { class: "mono" }, job.delay_minutes === null ? "—" : job.delay_minutes + "m"));
          const evText = job.evidence_recorded === null ? "—" : (job.evidence_recorded ? (job.evidence_minute !== null ? "true @ m=" + job.evidence_minute : "true") : "false");
          tr.appendChild(el("td", { class: "mono" }, evText));
          const stTd = el("td");
          stTd.appendChild(el("span", { class: "badge " + statusBadgeClass(job.status) }, job.status));
          tr.appendChild(stTd);
          const issText = jobIssues.length ? jobIssues.map(function (i) { return i.prerequisite_id + ": " + i.reason; }).join("; ") : "none";
          tr.appendChild(el("td", { class: "mono wrap-cell" }, issText));
          tbody.appendChild(tr);
        }
      }

      fixtureSelect.addEventListener("change", populateScenarios);
      scenarioSelect.addEventListener("change", renderScrubber);
      compareSlider.addEventListener("input", function () {
        if (parseInt(compareSlider.value, 10) > parseInt(asOfSlider.value, 10)) {
          asOfSlider.value = compareSlider.value;
        }
        renderScrubber();
      });
      asOfSlider.addEventListener("input", function () {
        if (parseInt(asOfSlider.value, 10) < parseInt(compareSlider.value, 10)) {
          compareSlider.value = asOfSlider.value;
        }
        renderScrubber();
      });
      populateScenarios();

      // Section 2: 72-Hour Post-Storm Carryover
      (function renderStorm72h() {
        const st = DATA.storm_72h;
        const kpiHost = document.getElementById("stormKpis");
        const kpis = [
          ["Horizon", st.horizon_minutes + " min (72 h)"],
          ["Jobs Audited", String(st.total_jobs_audited_72h)],
          ["Peak Crew S3 Review", st.peak_crew_review_minutes_per_day + " min/d (" + st.peak_crew_review_day + ")"],
          ["Day-2 Full Drain", st.max_backlog_drain_minutes_from_storm_end + " min"],
          ["Storm Collisions", String(st.recovery_and_review_storm_collision_count)],
          ["Software Auto-Clear", String(st.software_auto_clears_unconfirmed_or_overdue)]
        ];
        for (const pair of kpis) {
          const box = el("div", { class: "kpi" });
          box.appendChild(el("div", { class: "k-label" }, pair[0]));
          box.appendChild(el("div", { class: "k-val" }, pair[1]));
          kpiHost.appendChild(box);
        }

        const tbody = document.getElementById("stormTableBody");
        for (const d of st.day_by_day_recovery) {
          const tr = el("tr");
          tr.appendChild(el("td", { class: "mono" }, d.day_label));
          tr.appendChild(el("td", { class: "mono" }, d.storm_window_day_hhmm + " (" + d.storm_duration_hours + "h)"));
          tr.appendChild(el("td", { class: "mono" }, d.carryover_in_count));
          tr.appendChild(el("td", { class: "mono" }, d.active_s3_queue_peak_depth));
          tr.appendChild(el("td", { class: "mono" }, d.crew_review_minutes_morning + " min"));
          tr.appendChild(el("td", { class: "mono" }, d.crew_review_minutes_evening + " min"));
          tr.appendChild(el("td", { class: "mono" }, d.crew_review_minutes_total + " min"));
          tr.appendChild(el("td", { class: "mono " + (d.carryover_out_count > 0 ? "cell-warn" : "cell-ok") }, d.carryover_out_count));
          tr.appendChild(el("td", { class: "mono" }, d.full_backlog_drain_minutes_from_storm_end + " min"));
          tbody.appendChild(tr);
        }

        const cpSelect = document.getElementById("checkpointSelect");
        const cpInfo = document.getElementById("carryoverInfo");
        st.checkpoints.forEach(function (cp, idx) {
          cpSelect.appendChild(el("option", { value: String(idx) }, cp.as_of_day_hhmm + " (m=" + cp.as_of_minute + ") — " + cp.checkpoint_label));
        });
        cpSelect.value = String(st.checkpoints.length - 1);

        function drawStormSvg(selectedCp) {
          const frame = document.getElementById("stormSvgFrame");
          frame.textContent = "";
          const W = 940;
          const H = 200;
          const padL = 70;
          const padR = 20;
          const chartW = W - padL - padR;
          const sx = function (m) { return padL + (m / 4320) * chartW; };
          const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "72-hour storm outage and crew review timeline" });

          // Day bands
          for (let d = 0; d < 3; d++) {
            const x0 = sx(d * 1440);
            const w = sx((d + 1) * 1440) - x0;
            svg.appendChild(svgEl("rect", { x: x0, y: 24, width: w, height: 146, fill: d % 2 === 0 ? "var(--surface)" : "var(--surface-alt)", stroke: "var(--border)" }));
            svg.appendChild(svgEl("text", { x: x0 + w / 2, y: 17, "text-anchor": "middle", fill: "var(--muted)", "font-size": "12", "font-weight": "700" }, "Storm Day " + (d + 1)));
          }

          // Storm outage windows: D1 [900,1140), D2 [2160,2580), D3 [3780,4020)
          const storms = [[900, 1140, "4h storm"], [2160, 2580, "7h storm"], [3780, 4020, "4h storm"]];
          for (const s of storms) {
            const bar = svgEl("rect", { x: sx(s[0]), y: 48, width: sx(s[1]) - sx(s[0]), height: 22, rx: 4, fill: "var(--danger-soft)", stroke: "var(--danger)" });
            bar.appendChild(svgEl("title", null, s[2] + " [" + s[0] + ", " + s[1] + ") min"));
            svg.appendChild(bar);
            svg.appendChild(svgEl("text", { x: (sx(s[0]) + sx(s[1])) / 2, y: 42, "text-anchor": "middle", fill: "var(--danger)", "font-size": "10", "font-family": "var(--mono)" }, s[2]));
          }

          // Crew review & morning recovery windows (explicit non-overlapping label anchors)
          const reviews = [
            [1170, 1200, "30m", "middle", null],
            [2610, 2620, "10m", "middle", null],
            [3240, 3300, "Scout", "end", sx(3300)],
            [3360, 3380, "20m", "start", sx(3360)],
            [4050, 4080, "30m", "middle", null]
          ];
          for (const r of reviews) {
            const rw = Math.max(6, sx(r[1]) - sx(r[0]));
            const bar = svgEl("rect", { x: sx(r[0]), y: 118, width: rw, height: 22, rx: 3, fill: "var(--ok-soft)", stroke: "var(--ok)" });
            bar.appendChild(svgEl("title", null, r[2] + " [" + r[0] + ", " + r[1] + ") min"));
            svg.appendChild(bar);
            const lx = r[4] !== null ? r[4] : (sx(r[0]) + rw / 2);
            svg.appendChild(svgEl("text", { x: lx, y: 155, "text-anchor": r[3], fill: "var(--ok)", "font-size": "9.5", "font-family": "var(--mono)" }, r[2]));
          }

          // Day-2 -> Day-3 carryover arc (label sits cleanly above apex y=101)
          const xOut = sx(2620);
          const xIn = sx(3360);
          svg.appendChild(svgEl("path", { d: "M " + xOut + " 118 Q " + ((xOut + xIn) / 2) + " 84 " + xIn + " 118", fill: "none", stroke: "var(--warn)", "stroke-width": "2.2", "stroke-dasharray": "4 2" }));
          svg.appendChild(svgEl("text", { x: (xOut + xIn) / 2, y: 88, "text-anchor": "middle", fill: "var(--warn)", "font-size": "10", "font-weight": "700" }, "2 S3 carryover items"));

          // Labels
          svg.appendChild(svgEl("text", { x: 6, y: 63, fill: "var(--muted)", "font-size": "11" }, "Outages"));
          svg.appendChild(svgEl("text", { x: 6, y: 133, fill: "var(--muted)", "font-size": "11" }, "Crew S3"));

          // Selected checkpoint line with right-edge clamping
          const xcp = sx(selectedCp.as_of_minute);
          svg.appendChild(svgEl("line", { x1: xcp, y1: 24, x2: xcp, y2: 174, stroke: "var(--accent)", "stroke-width": "2.2" }));
          const cpAnchor = xcp > W - 140 ? "end" : "start";
          const cpX = cpAnchor === "end" ? xcp - 5 : xcp + 5;
          svg.appendChild(svgEl("text", { x: cpX, y: 190, "text-anchor": cpAnchor, fill: "var(--accent)", "font-size": "11", "font-family": "var(--mono)" }, selectedCp.as_of_day_hhmm + " (q=" + selectedCp.review_queue_count + ")"));
          frame.appendChild(svg);
        }

        function updateCheckpoint() {
          const cp = st.checkpoints[parseInt(cpSelect.value, 10)] || st.checkpoints[0];
          cpInfo.textContent = "queue=" + cp.review_queue_count + " items [" + (cp.review_queue.join(", ") || "empty") + "]";
          drawStormSvg(cp);
        }
        cpSelect.addEventListener("change", updateCheckpoint);
        updateCheckpoint();
      })();

      // Section 3: 16-Orbit LEO Schedule
      (function renderLeo16() {
        const leo = DATA.leo_16orbit;
        const kpiHost = document.getElementById("leoKpis");
        const kpis = [
          ["Orbits / Day", leo.leo_orbits_per_day + " x " + leo.leo_orbit_period_minutes + " min"],
          ["Sunlit / Eclipse", leo.leo_sunlit_minutes_per_orbit + "m / " + leo.leo_eclipse_minutes_per_orbit + "m"],
          ["Free-Flyer Sorties", leo.sorties.length + " x 10 min (Orbit 2 & 10)"],
          ["S0 Downlinks", leo.downlinks.length + " passes/day"],
          ["LEO Eclipse Collisions", String(leo.leo_eclipse_collision_count)],
          ["Legacy Coarse Aliasing", leo.legacy_aliasing_collisions.length + " collisions detected"]
        ];
        for (const pair of kpis) {
          const box = el("div", { class: "kpi" });
          box.appendChild(el("div", { class: "k-label" }, pair[0]));
          box.appendChild(el("div", { class: "k-val" }, pair[1]));
          kpiHost.appendChild(box);
        }

        let showLegacy = true;
        const toggleBtn = document.getElementById("toggleLegacyBtn");
        function drawLeoSvg() {
          const frame = document.getElementById("leoSvgFrame");
          frame.textContent = "";
          const W = 940;
          const H = 195;
          const padL = 115;
          const padR = 20;
          const chartW = W - padL - padR;
          const sx = function (m) { return padL + (m / 1440) * chartW; };
          const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "16-orbit LEO sunlit and eclipse schedule over 24 hours" });

          // Hour grid
          for (let h = 0; h <= 24; h += 3) {
            const x = sx(h * 60);
            svg.appendChild(svgEl("line", { x1: x, y1: 24, x2: x, y2: 174, stroke: "var(--border)", "stroke-dasharray": "3 3" }));
            svg.appendChild(svgEl("text", { x: x, y: 16, "text-anchor": "middle", fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, String(h).padStart(2, "0") + ":00"));
          }

          // Row 1: Coarse 6h fixture (step 0 sunlit [0,360), step 1 eclipse [360,720), step 2 sunlit [720,1080), step 3 eclipse [1080,1440))
          svg.appendChild(svgEl("text", { x: 6, y: 50, fill: "var(--muted)", "font-size": "11" }, "Coarse 6h"));
          const coarse = [[0, 360, true], [360, 720, false], [720, 1080, true], [1080, 1440, false]];
          for (const c of coarse) {
            svg.appendChild(svgEl("rect", { x: sx(c[0]), y: 34, width: sx(c[1]) - sx(c[0]), height: 22, fill: c[2] ? "var(--sunlit)" : "var(--eclipse)", opacity: c[2] ? "0.45" : "0.7" }));
          }

          // Row 2: 16-orbit LEO sunlit/eclipse
          svg.appendChild(svgEl("text", { x: 6, y: 92, fill: "var(--muted)", "font-size": "11" }, "16-Orbit LEO"));
          for (const w of leo.sunlit_windows) {
            svg.appendChild(svgEl("rect", { x: sx(w.start_minute), y: 74, width: sx(w.end_minute) - sx(w.start_minute), height: 28, fill: "var(--sunlit)", opacity: "0.75" }));
          }
          for (const w of leo.eclipse_windows) {
            svg.appendChild(svgEl("rect", { x: sx(w.start_minute), y: 74, width: sx(w.end_minute) - sx(w.start_minute), height: 28, fill: "var(--eclipse)", opacity: "0.85" }));
          }

          // Row 3: Re-timed sorties & S0 downlinks
          svg.appendChild(svgEl("text", { x: 6, y: 134, fill: "var(--muted)", "font-size": "11" }, "Sorties + S0"));
          for (const dl of leo.downlinks) {
            const rect = svgEl("rect", { x: sx(dl.start_minute), y: 118, width: Math.max(3, sx(dl.end_minute) - sx(dl.start_minute)), height: 18, rx: 2, fill: "var(--accent)" });
            rect.appendChild(svgEl("title", null, dl.window_id + " [" + dl.start_minute + ", " + dl.end_minute + ") min"));
            svg.appendChild(rect);
          }
          for (const s of leo.sorties) {
            const rect = svgEl("rect", { x: sx(s.start_minute), y: 114, width: Math.max(6, sx(s.end_minute) - sx(s.start_minute)), height: 26, rx: 3, fill: "var(--ok)" });
            rect.appendChild(svgEl("title", null, s.sortie_id + " [" + s.start_minute + ", " + s.end_minute + ") min"));
            svg.appendChild(rect);
          }

          // Row 4: Optional legacy settlement-006 aliased windows
          svg.appendChild(svgEl("text", { x: 6, y: 168, fill: "var(--muted)", "font-size": "11" }, "Legacy S006"));
          if (showLegacy) {
            for (const c of leo.legacy_aliasing_collisions) {
              const rect = svgEl("rect", { x: sx(c.overlap_start_minute), y: 152, width: Math.max(6, sx(c.overlap_end_minute) - sx(c.overlap_start_minute)), height: 18, rx: 3, fill: "var(--danger)" });
              rect.appendChild(svgEl("title", null, c.scheduled_id + " vs " + c.hazard_id + " overlap [" + c.overlap_start_minute + ", " + c.overlap_end_minute + ") min"));
              svg.appendChild(rect);
            }
          } else {
            svg.appendChild(svgEl("text", { x: padL + 8, y: 166, fill: "var(--muted)", "font-size": "11" }, "(legacy overlay hidden)"));
          }
          frame.appendChild(svg);
        }

        toggleBtn.addEventListener("click", function () {
          showLegacy = !showLegacy;
          toggleBtn.setAttribute("aria-pressed", String(showLegacy));
          drawLeoSvg();
        });
        drawLeoSvg();
      })();

      // Section 4: Sensitivity Matrices
      (function renderSensitivity() {
        const sens = DATA.sensitivity;
        const params = sens.parameters;

        // Table A: Outage x Review Rate
        const tOut = document.getElementById("outageMatrixTable");
        const theadA = el("thead");
        const htrA = el("tr");
        htrA.appendChild(el("th", { scope: "col" }, "Outage / Rate"));
        for (const r of params.review_minutes_per_item) {
          htrA.appendChild(el("th", { scope: "col", class: "mono" }, r + " min/item"));
        }
        theadA.appendChild(htrA);
        tOut.appendChild(theadA);
        const tbodyA = el("tbody");
        for (const h of params.outage_hours) {
          const tr = el("tr");
          tr.appendChild(el("th", { scope: "row", class: "mono" }, h + "h outage"));
          for (const r of params.review_minutes_per_item) {
            const cell = sens.continuous_outage_matrix.find(function (x) {
              return x.storm_outage_hours === h && x.review_minutes_per_item === r;
            });
            const cls = cell.recovery_margin_minutes > 0 ? "cell-ok" : (cell.recovery_margin_minutes === 0 ? "cell-warn" : "cell-danger");
            const sign = cell.recovery_margin_minutes > 0 ? "+" : "";
            const txt = cell.required_review_minutes + "m (" + sign + cell.recovery_margin_minutes + "m, " + cell.recovery_days_needed + "d)";
            tr.appendChild(el("td", { class: "mono " + cls }, txt));
          }
          tbodyA.appendChild(tr);
        }
        tOut.appendChild(tbodyA);

        // Table B: LEO Orbits x Eclipse Fraction
        const tLeo = document.getElementById("leoMatrixTable");
        const theadB = el("thead");
        const htrB = el("tr");
        htrB.appendChild(el("th", { scope: "col" }, "Orbits / Eclipse"));
        for (const f of params.leo_eclipse_fractions) {
          htrB.appendChild(el("th", { scope: "col", class: "mono" }, Math.round(f * 100) + "%"));
        }
        theadB.appendChild(htrB);
        tLeo.appendChild(theadB);
        const tbodyB = el("tbody");
        for (const o of params.leo_orbits_per_day) {
          const tr = el("tr");
          tr.appendChild(el("th", { scope: "row", class: "mono" }, o + "/d (" + Math.round(1440 / o) + "m)"));
          for (const f of params.leo_eclipse_fractions) {
            const cell = sens.leo_eclipse_matrix.find(function (x) {
              return x.orbits_per_day === o && x.eclipse_fraction === f;
            });
            const cls = (cell.fixed_schedule_collision_count === 0 ? "cell-ok" : (cell.reschedulable_zero_collision ? "cell-warn" : "cell-danger")) +
                        (cell.matches_settlement_007_baseline ? " cell-base" : "");
            const mSign = cell.sunlit_margin_minutes_per_orbit >= 0 ? "+" : "";
            const txt = cell.fixed_schedule_collision_count + " col (" + mSign + cell.sunlit_margin_minutes_per_orbit + "m)";
            tr.appendChild(el("td", { class: "mono " + cls }, txt));
          }
          tbodyB.appendChild(tr);
        }
        tLeo.appendChild(tbodyB);

        // Table C: settlement-007 3-day carryover sweep
        const sBody = document.getElementById("s007SweepBody");
        for (const row of sens.s007_three_day_carryover_sweep) {
          const tr = el("tr");
          tr.appendChild(el("td", { class: "mono" }, row.review_minutes_per_item + " min" + (row.review_minutes_per_item === 10 ? " (baseline)" : "")));
          tr.appendChild(el("td", { class: "mono" }, row.peak_active_s3_depth));
          tr.appendChild(el("td", { class: "mono" }, row.day2_carryover_out_count));
          tr.appendChild(el("td", { class: "mono " + (row.day3_carryover_out_count === 0 ? "cell-ok" : "cell-danger") }, row.day3_carryover_out_count));
          const sign = row.recovery_margin_minutes_72h > 0 ? "+" : "";
          tr.appendChild(el("td", { class: "mono" }, sign + row.recovery_margin_minutes_72h + " min"));
          tr.appendChild(el("td", { class: "mono " + (row.drains_by_horizon_end ? "cell-ok" : "cell-danger") }, row.drains_by_horizon_end ? "yes" : "no"));
          sBody.appendChild(tr);
        }
      })();

      // Section 5: Domain Rollup v2 Preview & Gap-Distribution Contrast
      (function renderRollupV2() {
        const rv2 = DATA.domain_rollup_v2;
        const kpiHost = document.getElementById("rollupKpis");
        const skippedReceipts = rv2.receipts.filter(function (r) { return r.has_skipped_points; }).length;
        const kpis = [
          ["Schema", rv2.schema],
          ["Receipts Rolled Up", String(rv2.receipt_count)],
          ["ag / hab / oce", rv2.counts_by_target_mode["agriculture-yard"] + " / " + rv2.counts_by_target_mode["habitat-site"] + " / " + rv2.counts_by_target_mode["oce-humanoid-work-packages"]],
          ["humanoid-workspace", String(rv2.counts_by_target_mode["humanoid-workspace"])],
          ["With Skipped Points", skippedReceipts + " / " + rv2.receipt_count]
        ];
        for (const pair of kpis) {
          const box = el("div", { class: pair[0] === "Schema" ? "kpi kpi-wide" : "kpi" });
          box.appendChild(el("div", { class: "k-label" }, pair[0]));
          box.appendChild(el("div", { class: "k-val" }, pair[1]));
          kpiHost.appendChild(box);
        }
        const tbody = document.getElementById("rollupTableBody");
        for (const r of rv2.receipts) {
          const tr = el("tr");
          tr.appendChild(el("td", { class: "mono wrap-compact" }, r.target_mode));
          tr.appendChild(el("td", { class: "mono wrap-compact" }, r.fixture_id));
          tr.appendChild(el("td", { class: "mono" }, r.fixes));
          tr.appendChild(el("td", { class: "mono " + (r.skipped > 0 ? "cell-warn" : "cell-ok") }, r.skipped));
          tr.appendChild(el("td", { class: "mono" }, r.duration_s));
          tr.appendChild(el("td", { class: "mono" }, String(r.coverage_attached)));
          tr.appendChild(el("td", { class: "mono wrap-compact" }, r.review_flags.length ? r.review_flags.join(", ") : "none"));
          tbody.appendChild(tr);
        }

        const gc = rv2.gap_contrast.cases[0];
        const gs = rv2.gap_contrast.cases[1];
        const cBody = document.getElementById("gapContrastBody");
        const contrastRows = [
          ["Fixture ID", gc.fixture_id, gs.fixture_id, "distinct fixture IDs", "info"],
          ["Fixes / Skipped", gc.fixes + " fixes / " + gc.skipped + " skipped", gs.fixes + " fixes / " + gs.skipped + " skipped", "identical aggregate counts", "warn"],
          ["Gap Threshold / Over / Max Gap", gc.gap_threshold_s.toFixed(1) + " s / " + gc.gap_count_over_threshold + " / " + gc.max_inter_fix_gap_s.toFixed(1) + " s", gs.gap_threshold_s.toFixed(1) + " s / " + gs.gap_count_over_threshold + " / " + gs.max_inter_fix_gap_s.toFixed(1) + " s", "identical max_inter_fix_gap_s=" + gc.max_inter_fix_gap_s.toFixed(1) + " s", "warn"],
          ["Duration (s)", gc.duration_s.toFixed(1) + " s", gs.duration_s.toFixed(1) + " s", "distinct duration (" + gc.duration_s.toFixed(1) + " s vs " + gs.duration_s.toFixed(1) + " s)", "info"],
          ["Evidence / Coverage / GPX SHA-256", gc.evidence_sha256_short + " / " + gc.coverage_sha256_short + " / " + gc.gpx_sha256_short, gs.evidence_sha256_short + " / " + gs.coverage_sha256_short + " / " + gs.gpx_sha256_short, "distinct provenance digests", "info"],
          ["has_unlocated_skips", String(gc.has_unlocated_skips), String(gs.has_unlocated_skips), "fail-closed: gaps remain unlocated", "danger"],
          ["Audit & Review Decision", gc.audit_status + " (queued=" + gc.in_review_queue + ", gate=" + gc.resolves_human_gate + ")", gs.audit_status + " (queued=" + gs.in_review_queue + ", gate=" + gs.resolves_human_gate + ")", "fail-closed: stays unconfirmed & queued", "danger"]
        ];
        for (const row of contrastRows) {
          const tr = el("tr");
          tr.appendChild(el("th", { scope: "row", class: "wrap-compact" }, row[0]));
          tr.appendChild(el("td", { class: "mono wrap-compact" }, row[1]));
          tr.appendChild(el("td", { class: "mono wrap-compact" }, row[2]));
          const tdNote = el("td", { class: "wrap-compact" });
          tdNote.appendChild(el("span", { class: "badge " + row[4] }, row[3]));
          tr.appendChild(tdNote);
          cBody.appendChild(tr);
        }
      })();

      // Section 6: Strict Preflight & PROVENANCE.md Integrity Ledger
      (function renderPreflightLedger() {
        const pf = DATA.preflight_ledger;
        const prov = pf.provenance;
        const kpiHost = document.getElementById("preflightKpis");
        const tri = pf.tri_state_totals;
        const kpis = [
          ["Canonical Receipts", pf.valid_count + " / " + pf.receipt_count + " valid"],
          ["Tri-State Checks", tri.pass + " pass / " + tri.fail + " fail / " + tri.not_evaluated + " n/e"],
          ["Preflight Families", "3 (" + pf.counts_by_family["settlement-preflight"] + " / " + pf.counts_by_family["settlement-preflight-coverage"] + " / " + pf.counts_by_family["evidence-preflight"] + ")"],
          ["PROVENANCE.md Files", prov.verified_file_count + " / " + prov.file_count + " verified"],
          ["Embedded Digests", prov.verified_embedded_digest_count + " / " + prov.embedded_digest_count + " verified"],
          ["Authorization", "none (authorizes: [])"]
        ];
        for (const pair of kpis) {
          const box = el("div", { class: "kpi" });
          box.appendChild(el("div", { class: "k-label" }, pair[0]));
          box.appendChild(el("div", { class: "k-val" }, pair[1]));
          kpiHost.appendChild(box);
        }

        const familyButtons = [
          ["all", "All (" + pf.receipt_count + ")"],
          ["settlement-preflight", "settlement-preflight (" + pf.counts_by_family["settlement-preflight"] + ")"],
          ["settlement-preflight-coverage", "settlement-preflight-coverage (" + pf.counts_by_family["settlement-preflight-coverage"] + ")"],
          ["evidence-preflight", "evidence-preflight (" + pf.counts_by_family["evidence-preflight"] + ")"]
        ];
        const filterHost = document.getElementById("preflightFamilyFilters");
        const tbody = document.getElementById("preflightTableBody");
        let activeFamily = "all";

        function renderReceiptRows() {
          tbody.textContent = "";
          for (const btn of filterHost.querySelectorAll("button")) {
            btn.setAttribute("aria-pressed", String(btn.getAttribute("data-filter") === activeFamily));
          }
          const rows = activeFamily === "all"
            ? pf.receipts
            : pf.receipts.filter(function (r) { return r.family === activeFamily; });
          for (const r of rows) {
            const tr = el("tr");
            tr.appendChild(el("td", { class: "mono wrap-compact" }, r.family));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, r.target));
            const tdV = el("td");
            tdV.appendChild(el("span", { class: "badge " + (r.valid ? "ok" : "danger") }, r.valid ? "valid: true" : "valid: false"));
            tr.appendChild(tdV);
            const tdTri = el("td", { class: "wrap-compact" });
            const stack = el("div", { class: "badge-stack" });
            stack.appendChild(el("span", { class: "badge ok nowrap" }, "pass:" + r.check_counts.pass));
            stack.appendChild(el("span", { class: "badge nowrap " + (r.check_counts.fail > 0 ? "danger" : "") }, "fail:" + r.check_counts.fail));
            stack.appendChild(el("span", { class: "badge nowrap " + (r.check_counts.not_evaluated > 0 ? "warn" : "") }, "n/e:" + r.check_counts.not_evaluated));
            tdTri.appendChild(stack);
            tr.appendChild(tdTri);
            tr.appendChild(el("td", { class: "mono wrap-compact" }, r.pin_counts.summary));
            tr.appendChild(el("td", { class: "mono" }, r.bytes));
            tr.appendChild(el("td", { class: "mono" }, r.sha256_short));
            tbody.appendChild(tr);
          }
        }

        for (const item of familyButtons) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-filter": item[0],
            "aria-pressed": String(item[0] === activeFamily)
          }, item[1]);
          btn.addEventListener("click", function () {
            activeFamily = item[0];
            renderReceiptRows();
          });
          filterHost.appendChild(btn);
        }
        renderReceiptRows();

        const recSelect = document.getElementById("preflightReceiptSelect");
        const checksDetail = document.getElementById("preflightChecksDetail");
        pf.receipts.forEach(function (r, idx) {
          recSelect.appendChild(el("option", { value: String(idx) }, r.family + " / " + r.target));
        });
        function renderCheckBreakdown() {
          const rec = pf.receipts[parseInt(recSelect.value, 10)] || pf.receipts[0];
          checksDetail.textContent = "";
          for (const key of Object.keys(rec.checks)) {
            const state = rec.checks[key];
            const cls = state === "pass" ? "ok" : (state === "fail" ? "danger" : "warn");
            checksDetail.appendChild(el("span", { class: "badge " + cls }, key + ": " + state));
          }
        }
        recSelect.addEventListener("change", renderCheckBreakdown);
        renderCheckBreakdown();

        const provWithEmb = prov.files.filter(function (f) { return f.embedded_digests.length > 0; }).length;
        const provFilterButtons = [
          ["all", "All Files (" + prov.file_count + ")"],
          ["non-settlement", "Non-Settlement (" + prov.non_settlement_count + ")"],
          ["settlement-base-pin", "Settlement Base Pins (" + prov.settlement_base_pin_count + ")"],
          ["embedded", "With Embedded Digests (" + provWithEmb + ")"]
        ];
        const provFilterHost = document.getElementById("provenanceFilters");
        const provBody = document.getElementById("provenanceTableBody");
        let activeProvFilter = "all";

        function renderProvenanceRows() {
          provBody.textContent = "";
          for (const btn of provFilterHost.querySelectorAll("button")) {
            btn.setAttribute("aria-pressed", String(btn.getAttribute("data-filter") === activeProvFilter));
          }
          const rows = prov.files.filter(function (f) {
            if (activeProvFilter === "all") return true;
            if (activeProvFilter === "embedded") return f.embedded_digests.length > 0;
            return f.category === activeProvFilter;
          });
          for (const f of rows) {
            const tr = el("tr");
            tr.appendChild(el("td", { class: "mono" }, f.category));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, f.path));
            tr.appendChild(el("td", { class: "mono" }, f.bytes));
            tr.appendChild(el("td", { class: "mono" }, f.sha256_short));
            const embText = f.embedded_digests.length
              ? f.embedded_digests.map(function (e) { return e.field + "=" + e.sha256_short; }).join("; ")
              : "none";
            tr.appendChild(el("td", { class: "mono wrap-compact" }, embText));
            const tdSt = el("td");
            const fileOk = f.disk_match && f.embedded_match;
            tdSt.appendChild(el("span", { class: "badge " + (fileOk ? "ok" : "danger") }, fileOk ? "verified" : "mismatch"));
            tr.appendChild(tdSt);
            provBody.appendChild(tr);
          }
        }

        for (const item of provFilterButtons) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-filter": item[0],
            "aria-pressed": String(item[0] === activeProvFilter)
          }, item[1]);
          btn.addEventListener("click", function () {
            activeProvFilter = item[0];
            renderProvenanceRows();
          });
          provFilterHost.appendChild(btn);
        }
        renderProvenanceRows();
      })();

      // Section 7: Settlement-001..007 Cross-Generation Ledger
      (function renderSettlementLedger() {
        const sl = DATA.settlement_ledger;
        const kpiHost = document.getElementById("settlementKpis");
        const kpis = [
          ["Generations", sl.generation_count + " (001..007)"],
          ["Site Progression", sl.site_scope_progression],
          ["S0 Software-Only", sl.s0_progression_h_per_week],
          ["S3 Crew-Judgement", sl.s3_progression_h_per_week],
          ["BG-001..015 Gates", sl.all_bg_gates_unresolved ? "UNRESOLVED (7/7)" : "CHECK"],
          ["Fail-Closed Non-Auth", sl.all_fail_closed_non_authorizing ? "7 / 7 verified" : "CHECK"]
        ];
        for (const pair of kpis) {
          const box = el("div", { class: "kpi" });
          box.appendChild(el("div", { class: "k-label" }, pair[0]));
          box.appendChild(el("div", { class: "k-val" }, pair[1]));
          kpiHost.appendChild(box);
        }

        const compCount = sl.generations.filter(function (g) { return g.companion !== null; }).length;
        const scCount = sl.generations.filter(function (g) { return g.family === "settlement-contribution"; }).length;
        const ocCount = sl.generations.filter(function (g) { return g.family === "operations-contribution"; }).length;
        const filterButtons = [
          ["all", "All Generations (" + sl.generation_count + ")"],
          ["settlement-contribution", "settlement-contribution (" + scCount + ")"],
          ["operations-contribution", "operations-contribution (" + ocCount + ")"],
          ["companion", "With Companion Audits (" + compCount + ")"]
        ];
        const filterHost = document.getElementById("settlementFilters");
        const tbody = document.getElementById("settlementTableBody");
        let activeFilter = "all";

        function renderRows() {
          tbody.textContent = "";
          for (const btn of filterHost.querySelectorAll("button")) {
            btn.setAttribute("aria-pressed", String(btn.getAttribute("data-filter") === activeFilter));
          }
          const rows = sl.generations.filter(function (g) {
            if (activeFilter === "all") return true;
            if (activeFilter === "companion") return g.companion !== null;
            return g.family === activeFilter;
          });
          for (const g of rows) {
            const tr = el("tr");
            tr.appendChild(el("th", { scope: "row", class: "mono" }, g.generation));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, g.schema));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, g.site_scope_label));
            const workLabel = g.task_count > 0 ? g.task_count + " tasks" : g.service_count + " services";
            tr.appendChild(el("td", { class: "mono" }, workLabel));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, g.s0_label));
            tr.appendChild(el("td", { class: "mono wrap-compact" }, g.s3_label));
            const tdGate = el("td", { class: "wrap-compact" });
            const stack = el("div", { class: "badge-stack" });
            stack.appendChild(el("span", { class: "badge danger nowrap" }, g.bg_gates_unresolved ? "BG-001..015 UNRESOLVED" : "CHECK"));
            stack.appendChild(el("span", { class: "badge warn nowrap" }, g.gate_count + " gates"));
            stack.appendChild(el("span", { class: "badge info nowrap" }, g.fail_closed_non_authorizing ? "non-auth" : "CHECK"));
            tdGate.appendChild(stack);
            tr.appendChild(tdGate);
            const shaText = g.companion
              ? g.artifact_sha256_short + " + " + g.companion.kind + ":" + g.companion.sha256_short
              : g.artifact_sha256_short;
            tr.appendChild(el("td", { class: "mono wrap-compact" }, shaText));
            tbody.appendChild(tr);
          }
        }

        for (const item of filterButtons) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-filter": item[0],
            "aria-pressed": String(item[0] === activeFilter)
          }, item[1]);
          btn.addEventListener("click", function () {
            activeFilter = item[0];
            renderRows();
          });
          filterHost.appendChild(btn);
        }
        renderRows();
      })();

      // Section 8: Event-Driven Queue-Lifecycle, Cascade & Receipt-Latency Analytics
      (function renderQueueLifecycle() {
        const ql = DATA.queue_lifecycle;
        const fxSelect = document.getElementById("lifecycleFixtureSelect");
        const scSelect = document.getElementById("lifecycleScenarioSelect");
        const scopeHost = document.getElementById("latencyScopeButtons");
        let activeScope = "all_recorded";

        for (const fx of ql.fixtures) {
          fxSelect.appendChild(el("option", { value: fx.id }, fx.title + " (" + fx.path + ")"));
        }

        function currentLifecycleFixture() {
          return ql.fixtures.find(function (f) { return f.id === fxSelect.value; }) || ql.fixtures[0];
        }

        function currentLifecycleScenario() {
          const fx = currentLifecycleFixture();
          return fx.scenarios.find(function (s) { return s.scenario === scSelect.value; }) || fx.scenarios[0];
        }

        function drawDepthSvg(sc) {
          const frame = document.getElementById("lifecycleDepthSvgFrame");
          frame.textContent = "";
          const W = 940;
          const H = 210;
          const padL = 56;
          const padR = 24;
          const padT = 28;
          const padB = 34;
          const chartW = W - padL - padR;
          const chartH = H - padT - padB;
          const horizon = Math.max(sc.horizon_minute, 0);
          const span = horizon + 1;
          const maxD = Math.max(sc.summary.peak_review_queue_depth, 1);
          const sx = function (m) { return padL + (m / span) * chartW; };
          const sy = function (d) { return padT + chartH - (d / maxD) * chartH; };

          const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Step-function review queue depth over inclusive minutes 0 through " + horizon });

          svg.appendChild(svgEl("text", { x: padL, y: 16, fill: "var(--muted)", "font-size": "11", "font-weight": "700" }, "Review Queue Depth (jobs)"));
          svg.appendChild(svgEl("text", { x: W - padR, y: 16, "text-anchor": "end", fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, "peak=" + sc.summary.peak_review_queue_depth + " | workload=" + sc.summary.total_queue_job_minutes + " job-min"));

          // Horizontal integer depth gridlines
          for (let d = 0; d <= maxD; d++) {
            const y = sy(d);
            svg.appendChild(svgEl("line", { x1: padL, y1: y, x2: W - padR, y2: y, stroke: "var(--border)", "stroke-dasharray": d === 0 ? "none" : "3 3" }));
            svg.appendChild(svgEl("text", { x: padL - 8, y: y + 4, "text-anchor": "end", fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, String(d)));
          }

          // 5 evenly spaced x-axis ticks
          const tickCount = 4;
          const seenTicks = new Set();
          for (let i = 0; i <= tickCount; i++) {
            const m = Math.round((horizon * i) / tickCount);
            if (seenTicks.has(m)) continue;
            seenTicks.add(m);
            const x = sx(m);
            svg.appendChild(svgEl("line", { x1: x, y1: padT, x2: x, y2: padT + chartH, stroke: "var(--border)", "stroke-dasharray": "3 3" }));
            const anchor = i === 0 ? "start" : (i === tickCount ? "end" : "middle");
            svg.appendChild(svgEl("text", { x: x, y: H - 10, "text-anchor": anchor, fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, "m=" + m));
          }

          // Shaded peak intervals
          for (const iv of sc.summary.peak_review_queue_intervals) {
            const px = sx(iv.start_minute);
            const pw = Math.max(3, sx(iv.end_minute + 1) - px);
            const band = svgEl("rect", { x: px, y: padT, width: pw, height: chartH, fill: "var(--danger-soft)", opacity: "0.75" });
            band.appendChild(svgEl("title", null, "Peak depth " + sc.summary.peak_review_queue_depth + ": minutes [" + iv.start_minute + ", " + iv.end_minute + "] (" + iv.duration_minutes + " min)"));
            svg.appendChild(band);
          }

          // Step-function area and line
          if (sc.depth_steps.length > 0) {
            const pts = [];
            for (const step of sc.depth_steps) {
              const x0 = sx(step.start_minute);
              const x1 = sx(step.end_minute + 1);
              const y = sy(step.depth);
              pts.push(x0 + " " + y);
              pts.push(x1 + " " + y);
            }
            const areaD = "M " + sx(0) + " " + sy(0) + " L " + pts.join(" L ") + " L " + sx(span) + " " + sy(0) + " Z";
            svg.appendChild(svgEl("path", { d: areaD, fill: "var(--accent-soft)", opacity: "0.65" }));
            svg.appendChild(svgEl("path", { d: "M " + pts.join(" L "), fill: "none", stroke: "var(--accent)", "stroke-width": "2.4" }));
            for (const step of sc.depth_steps) {
              const cx = sx(step.start_minute);
              const cy = sy(step.depth);
              const dot = svgEl("circle", { cx: cx, cy: cy, r: 3.5, fill: step.depth === sc.summary.peak_review_queue_depth && step.depth > 0 ? "var(--danger)" : "var(--accent)" });
              dot.appendChild(svgEl("title", null, "minutes [" + step.start_minute + ", " + step.end_minute + "]: depth=" + step.depth));
              svg.appendChild(dot);
            }
          }
          frame.appendChild(svg);
        }

        function renderLifecycleView() {
          const fx = currentLifecycleFixture();
          const sc = currentLifecycleScenario();

          for (const btn of scopeHost.querySelectorAll("button")) {
            btn.setAttribute("aria-pressed", String(btn.getAttribute("data-scope") === activeScope));
          }

          const kpiHost = document.getElementById("lifecycleKpis");
          kpiHost.textContent = "";
          const fmtJobs = function (n) { return n === 1 ? "1 job" : String(n) + " jobs"; };
          const fmtSigned = function (n) { return n >= 0 ? "+" + n : String(n); };
          const horizonLabel = sc.horizon_minute === sc.summary.scenario_steady_state_minute
            ? ("m=" + sc.horizon_minute + " (" + sc.summary.observed_snapshot_minutes + " obs min)")
            : ("m=" + sc.horizon_minute + " (steady m=" + sc.summary.scenario_steady_state_minute + ")");
          const kpis = [
            ["Horizon / Steady-State", horizonLabel],
            ["Total Queue Job-Min", String(sc.summary.total_queue_job_minutes)],
            ["Own / Cascade-Only", sc.summary.total_own_cause_queue_minutes + " / " + sc.summary.total_cascade_only_queue_minutes],
            ["Peak Queue Depth", String(sc.summary.peak_review_queue_depth)],
            ["Persistent @ Horizon", fmtJobs(sc.summary.persistent_queued_jobs_at_horizon.length)],
            ["Irreversible Violations", fmtJobs(sc.cascade_analysis.irreversible_order_violation_jobs.length)]
          ];
          for (const pair of kpis) {
            const box = el("div", { class: "kpi" });
            box.appendChild(el("div", { class: "k-label" }, pair[0]));
            box.appendChild(el("div", { class: "k-val" }, pair[1]));
            kpiHost.appendChild(box);
          }

          drawDepthSvg(sc);

          const jBody = document.getElementById("lifecycleJobsBody");
          jBody.textContent = "";
          for (const jl of sc.job_lifecycles) {
            const d = jl.dwell_by_reason;
            const tr = el("tr");
            tr.appendChild(el("th", { scope: "row", class: "mono" }, jl.job_id));
            const tdSt = el("td");
            tdSt.appendChild(el("span", { class: "badge " + statusBadgeClass(jl.status_at_horizon) }, jl.status_at_horizon));
            tr.appendChild(tdSt);
            tr.appendChild(el("td", { class: "mono" }, jl.queued_minutes));
            tr.appendChild(el("td", { class: "mono" }, jl.own_cause_queued_minutes + " / " + jl.cascade_only_queued_minutes));
            tr.appendChild(el("td", { class: "mono" }, d.overdue));
            tr.appendChild(el("td", { class: "mono" }, d.unconfirmed));
            tr.appendChild(el("td", { class: "mono" }, d.missing_prerequisite_handoff));
            tr.appendChild(el("td", { class: "mono " + (d.handoff_before_prerequisite > 0 ? "cell-danger" : "") }, d.handoff_before_prerequisite));
            tr.appendChild(el("td", { class: "mono" }, d.unconfirmed_prerequisite));
            const tdB = el("td");
            if (jl.has_irreversible_order_violation) {
              tdB.appendChild(el("span", { class: "badge danger" }, "irreversible"));
            } else if (jl.remains_queued_at_horizon) {
              tdB.appendChild(el("span", { class: "badge warn" }, "persistent"));
            } else if (jl.queued_minutes > 0) {
              tdB.appendChild(el("span", { class: "badge ok" }, "cleared @ m=" + jl.final_cleared_minute));
            } else {
              tdB.appendChild(el("span", { class: "badge" }, "never queued"));
            }
            tr.appendChild(tdB);
            jBody.appendChild(tr);
          }

          const rcBody = document.getElementById("lifecycleRootCauseBody");
          rcBody.textContent = "";
          if (!sc.cascade_analysis.root_cause_prerequisites.length) {
            const tr = el("tr");
            tr.appendChild(el("td", { colspan: "5", class: "mono" }, "No downstream prerequisite edge issues in this scenario."));
            rcBody.appendChild(tr);
          } else {
            for (const rc of sc.cascade_analysis.root_cause_prerequisites) {
              const tr = el("tr");
              tr.appendChild(el("th", { scope: "row", class: "mono" }, rc.prerequisite_id));
              tr.appendChild(el("td", { class: "mono" }, rc.downstream_edge_issue_minutes));
              tr.appendChild(el("td", { class: "mono" }, rc.downstream_cascade_only_edge_minutes));
              tr.appendChild(el("td", { class: "mono wrap-compact" }, rc.affected_downstream_jobs.join(", ")));
              tr.appendChild(el("td", { class: "mono wrap-compact" }, rc.reasons_caused.join(", ")));
              rcBody.appendChild(tr);
            }
          }

          const sw = fx.sweeps[activeScope];
          document.getElementById("lifecycleSweepNote").textContent =
            "Aggregated across all " + fx.scenarios.length + " scenario" + (fx.scenarios.length === 1 ? "" : "s") +
            " in " + fx.path + " on common extended sweep horizon m=" + sw.sweep_horizon_minute +
            " (scope: " + activeScope + ").";
          const bRow = document.getElementById("lifecycleSweepBadges");
          bRow.textContent = "";
          const inv = sw.invariants_verified;
          const invEntries = [
            ["sweep_horizon: m=" + sw.sweep_horizon_minute, "info"],
            ["monotonic_workload: " + String(inv.monotonic_queue_workload), inv.monotonic_queue_workload ? "ok" : "danger"],
            ["timing_invariant: " + String(inv.completion_and_delay_invariant), inv.completion_and_delay_invariant ? "ok" : "danger"],
            ["unconfirmed_never_fabricated: " + String(inv.unconfirmed_never_fabricated), inv.unconfirmed_never_fabricated ? "ok" : "danger"],
            ["order_violation_irreversible: " + String(inv.order_violation_irreversible), inv.order_violation_irreversible ? "ok" : "danger"]
          ];
          for (const item of invEntries) {
            bRow.appendChild(el("span", { class: "badge " + item[1] }, item[0]));
          }

          const swBody = document.getElementById("lifecycleSweepBody");
          swBody.textContent = "";
          for (const r of sw.rows) {
            const tr = el("tr", r.delta_minutes === 0 ? { class: "row-active" } : null);
            tr.appendChild(el("th", { scope: "row", class: "mono" }, "+" + r.delta_minutes + " min"));
            tr.appendChild(el("td", { class: "mono" }, r.shifted_handoff_count + " / " + r.eligible_handoff_count));
            tr.appendChild(el("td", { class: "mono" }, r.total_queue_job_minutes));
            const exCls = r.extra_queue_job_minutes_vs_baseline > 0 ? "cell-warn" : "cell-ok";
            tr.appendChild(el("td", { class: "mono " + exCls }, fmtSigned(r.extra_queue_job_minutes_vs_baseline)));
            tr.appendChild(el("td", { class: "mono" }, fmtSigned(r.extra_own_cause_queue_minutes_vs_baseline) + " / " + fmtSigned(r.extra_cascade_only_queue_minutes_vs_baseline)));
            tr.appendChild(el("td", { class: "mono" }, r.peak_review_queue_depth_max));
            tr.appendChild(el("td", { class: "mono" }, r.persistent_queued_count_at_horizon));
            swBody.appendChild(tr);
          }
        }

        function populateLifecycleScenarios() {
          const fx = currentLifecycleFixture();
          scSelect.textContent = "";
          for (const sc of fx.scenarios) {
            scSelect.appendChild(el("option", { value: sc.scenario }, sc.scenario + " (steady m=" + sc.summary.scenario_steady_state_minute + ")"));
          }
          renderLifecycleView();
        }

        for (const item of [["all_recorded", "all_recorded"], ["delayed_only", "delayed_only"]]) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-scope": item[0],
            "aria-pressed": String(item[0] === activeScope)
          }, item[1]);
          btn.addEventListener("click", function () {
            activeScope = item[0];
            renderLifecycleView();
          });
          scopeHost.appendChild(btn);
        }
        fxSelect.addEventListener("change", populateLifecycleScenarios);
        scSelect.addEventListener("change", renderLifecycleView);
        populateLifecycleScenarios();
      })();

      // Section 9: Bounded S3 Crew-Review Triage & Differential Log Comparison
      (function renderReviewTriage() {
        const rt = DATA.review_triage;
        const caseSelect = document.getElementById("triageScenarioSelect");
        const polHost = document.getElementById("triagePolicyButtons");
        let activePolicy = "audit_queue_order";

        for (const c of rt.cases) {
          caseSelect.appendChild(el("option", { value: c.id }, c.title));
        }

        function currentCase() {
          return rt.cases.find(function (c) { return c.id === caseSelect.value; }) || rt.cases[0];
        }

        function drawTriageSvg(c, sim) {
          const frame = document.getElementById("triageSvgFrame");
          frame.textContent = "";
          const W = 940;
          const padL = 94;
          const padR = 24;
          const chartW = W - padL - padR;
          const horizon = Math.max(c.parameters.horizon_minute, 1);
          const sx = function (m) { return padL + (m / horizon) * chartW; };
          const minLinearShiftW = c.parameters.shifts.length
            ? Math.min.apply(null, c.parameters.shifts.map(function (sh) {
                return ((sh.end_minute - sh.start_minute) / horizon) * chartW;
              }))
            : chartW;
          const useZoomedPanels = c.parameters.shifts.length > 0 && minLinearShiftW < 36;
          const H = useZoomedPanels ? 248 : 185;
          const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Shift capacity windows and simulated S3 crew triage schedule for " + c.title });

          svg.appendChild(svgEl("text", { x: padL, y: 16, fill: "var(--muted)", "font-size": "11", "font-weight": "700" }, "Policy: " + activePolicy));
          svg.appendChild(svgEl("text", { x: W - padR, y: 16, "text-anchor": "end", fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, "triaged=" + sim.summary.total_triaged_items + " | carryover=" + sim.summary.untriaged_persistent_count + " | churn=" + sim.summary.triaged_transient_churn_count));

          const compactSlotLabel = function (jobId, maxChars) {
            let s = jobId.replace("-restoration-photos", "").replace("-stockpile-photos", "");
            if (s.length > maxChars) {
              s = s.replace("parcel-", "p").replace("bw-0", "bw").replace("retrieval-", "r");
            }
            return s.length > maxChars ? s.slice(0, Math.max(1, maxChars - 1)) + "…" : s;
          };

          if (useZoomedPanels) {
            // Tier 1: Macro horizon overview bar (shift locations across full horizon)
            svg.appendChild(svgEl("text", { x: 6, y: 49, fill: "var(--muted)", "font-size": "11" }, horizon === 4320 ? "72h Axis" : "Horizon"));
            svg.appendChild(svgEl("rect", { x: padL, y: 34, width: chartW, height: 22, rx: 4, fill: "var(--surface)", stroke: "var(--border)" }));
            if (horizon === 4320) {
              for (let h = 0; h <= 72; h += 12) {
                const x = sx(h * 60);
                svg.appendChild(svgEl("line", { x1: x, y1: 30, x2: x, y2: 60, stroke: "var(--border)", "stroke-dasharray": "2 2" }));
                const day = Math.floor(h / 24) + 1;
                const remH = h % 24;
                const lbl = h === 72 ? "D3 24:00" : ("D" + day + " " + String(remH).padStart(2, "0") + ":00");
                const anchor = h === 0 ? "start" : (h === 72 ? "end" : "middle");
                svg.appendChild(svgEl("text", { x: x, y: 74, "text-anchor": anchor, fill: "var(--muted)", "font-size": "10", "font-family": "var(--mono)" }, lbl));
              }
            }
            for (const sh of c.parameters.shifts) {
              const mx = sx(sh.start_minute);
              const mw = Math.max(7, sx(sh.end_minute) - mx);
              const mRect = svgEl("rect", { x: mx, y: 36, width: mw, height: 18, rx: 3, fill: "var(--accent)", opacity: "0.85" });
              mRect.appendChild(svgEl("title", null, sh.label + " [" + sh.start_minute + ", " + sh.end_minute + ") (" + sh.duration_minutes + " min)"));
              svg.appendChild(mRect);
            }

            // Tier 2: Zoomed per-shift triage panels (non-overlapping individual slots)
            svg.appendChild(svgEl("text", { x: 6, y: 154, fill: "var(--muted)", "font-size": "11" }, "Shift Detail"));
            const shifts = c.parameters.shifts;
            const gap = 12;
            const availW = chartW - gap * Math.max(shifts.length - 1, 0);
            const totalDur = shifts.reduce(function (acc, sh) { return acc + Math.max(sh.duration_minutes, 1); }, 0);
            const minPanelW = Math.min(168, availW / shifts.length);
            const rawWidths = shifts.map(function (sh) {
              return Math.max(minPanelW, (Math.max(sh.duration_minutes, 1) / totalDur) * availW);
            });
            const sumRawW = rawWidths.reduce(function (a, b) { return a + b; }, 0);
            const panelWidths = rawWidths.map(function (w) { return (w / sumRawW) * availW; });

            const slotsByShift = new Map();
            for (const slot of sim.triage_schedule) {
              if (!slotsByShift.has(slot.shift_label)) slotsByShift.set(slot.shift_label, []);
              slotsByShift.get(slot.shift_label).push(slot);
            }
            const shRepByLabel = new Map();
            for (const sr of sim.shift_reports) {
              shRepByLabel.set(sr.label, sr);
            }

            let curX = padL;
            for (let i = 0; i < shifts.length; i++) {
              const sh = shifts[i];
              const pw = panelWidths[i];
              const sr = shRepByLabel.get(sh.label);
              svg.appendChild(svgEl("rect", { x: curX, y: 92, width: pw, height: 124, rx: 6, fill: "var(--surface)", stroke: "var(--border)", "data-panel": sh.label }));
              svg.appendChild(svgEl("text", { x: curX + 8, y: 107, fill: "var(--text)", "font-size": "10.5", "font-weight": "700", "font-family": "var(--mono)" }, sh.label));
              svg.appendChild(svgEl("text", { x: curX + 8, y: 120, fill: "var(--muted)", "font-size": "9.5", "font-family": "var(--mono)" }, "[" + sh.start_minute + ", " + sh.end_minute + ") (" + sh.duration_minutes + "m)"));

              const innerX = curX + 8;
              const innerW = Math.max(20, pw - 16);
              const capRect = svgEl("rect", { x: innerX, y: 128, width: innerW, height: 16, rx: 3, fill: "var(--accent-soft)", stroke: "var(--accent)", "stroke-width": "1.2" });
              capRect.appendChild(svgEl("title", null, sh.label + " capacity: " + sh.duration_minutes + " min"));
              svg.appendChild(capRect);

              const shSlots = slotsByShift.get(sh.label) || [];
              const shDur = Math.max(sh.end_minute - sh.start_minute, 1);
              for (const slot of shSlots) {
                const sx0 = innerX + ((slot.triage_start_minute - sh.start_minute) / shDur) * innerW + 1;
                const sx1 = innerX + ((slot.triage_end_minute - sh.start_minute) / shDur) * innerW - 1;
                const sw = Math.max(8, sx1 - sx0);
                const fill = slot.outcome === "triaged_persistent" ? "var(--ok)" : "var(--warn)";
                const sRect = svgEl("rect", { x: sx0, y: 152, width: sw, height: 32, rx: 3, fill: fill });
                sRect.appendChild(svgEl("title", null, slot.scenario_id + "/" + slot.job_id + " [" + slot.triage_start_minute + ", " + slot.triage_end_minute + ") wait=" + slot.wait_minutes + "m (" + slot.outcome + ")"));
                svg.appendChild(sRect);
                if (sw >= 48) {
                  const maxChars = Math.max(5, Math.floor((sw - 6) / 5.8));
                  const lblTxt = compactSlotLabel(slot.job_id, maxChars);
                  svg.appendChild(svgEl("text", { x: sx0 + sw / 2, y: 171, "text-anchor": "middle", fill: "#ffffff", "font-size": "9.2", "font-weight": "700", "font-family": "var(--mono)" }, lblTxt));
                }
              }
              const footTxt = sr
                ? (sr.triaged_count + "x" + c.parameters.review_minutes_per_item + "m" + (sr.active_untriaged_at_shift_end > 0 ? " | " + sr.active_untriaged_at_shift_end + " carry" : " | 0 carry"))
                : (sh.duration_minutes + "m");
              svg.appendChild(svgEl("text", { x: curX + 8, y: 204, fill: "var(--muted)", "font-size": "9.5", "font-family": "var(--mono)" }, footTxt));
              curX += pw + gap;
            }
            svg.appendChild(svgEl("text", { x: padL, y: 236, fill: "var(--muted)", "font-size": "10", "font-family": "var(--mono)" }, "Macro axis shows true 72h timestamps; bottom panels zoom each shift proportionally with zero slot overlap."));
            frame.appendChild(svg);
            return;
          }

          // Standard linear timeline for short-horizon cases
          const ticks = 4;
          for (let i = 0; i <= ticks; i++) {
            const m = Math.round((horizon * i) / ticks);
            const x = sx(m);
            svg.appendChild(svgEl("line", { x1: x, y1: 26, x2: x, y2: 142, stroke: "var(--border)", "stroke-dasharray": "3 3" }));
            const anchor = i === 0 ? "start" : (i === ticks ? "end" : "middle");
            svg.appendChild(svgEl("text", { x: x, y: 156, "text-anchor": anchor, fill: "var(--muted)", "font-size": "10.5", "font-family": "var(--mono)" }, "m=" + m));
          }

          // Row 1: Shift capacity windows
          svg.appendChild(svgEl("text", { x: 6, y: 66, fill: "var(--muted)", "font-size": "11" }, "Shift Cap"));
          for (const sh of c.parameters.shifts) {
            const x = sx(sh.start_minute);
            const w = Math.max(8, sx(sh.end_minute) - x);
            const rect = svgEl("rect", { x: x, y: 46, width: w, height: 28, rx: 4, fill: "var(--accent-soft)", stroke: "var(--accent)", "stroke-width": "1.5" });
            rect.appendChild(svgEl("title", null, sh.label + " [" + sh.start_minute + ", " + sh.end_minute + ") (" + sh.duration_minutes + " min)"));
            svg.appendChild(rect);
          }

          // Row 2: Simulated triage slots
          svg.appendChild(svgEl("text", { x: 6, y: 120, fill: "var(--muted)", "font-size": "11" }, "Triage S3"));
          if (!sim.triage_schedule.length) {
            svg.appendChild(svgEl("text", { x: padL + 8, y: 120, fill: "var(--muted)", "font-size": "11", "font-family": "var(--mono)" }, "(0 triage slots scheduled — all queued items cleared organically or zero capacity)"));
          } else {
            for (const slot of sim.triage_schedule) {
              const x0 = sx(slot.triage_start_minute) + 1;
              const x1 = sx(slot.triage_end_minute) - 1;
              const w = Math.max(4, x1 - x0);
              const fill = slot.outcome === "triaged_persistent" ? "var(--ok)" : "var(--warn)";
              const rect = svgEl("rect", { x: x0, y: 100, width: w, height: 28, rx: 3, fill: fill });
              rect.appendChild(svgEl("title", null, slot.scenario_id + "/" + slot.job_id + " [" + slot.triage_start_minute + ", " + slot.triage_end_minute + ") wait=" + slot.wait_minutes + "m (" + slot.outcome + ")"));
              svg.appendChild(rect);
              if (w >= 72) {
                const maxChars = Math.max(6, Math.floor((w - 10) / 6.2));
                const lblTxt = compactSlotLabel(slot.job_id, maxChars);
                svg.appendChild(svgEl("text", { x: x0 + w / 2, y: 118, "text-anchor": "middle", fill: "#ffffff", "font-size": "10", "font-weight": "700", "font-family": "var(--mono)" }, lblTxt));
              }
            }
          }

          const shiftSummary = c.parameters.shifts.map(function (s) {
            return s.label + " [" + s.start_minute + "," + s.end_minute + ")";
          }).join(" | ");
          svg.appendChild(svgEl("text", { x: padL, y: 176, fill: "var(--muted)", "font-size": "10", "font-family": "var(--mono)" }, "Shifts: " + shiftSummary));
          frame.appendChild(svg);
        }

        function renderTriageView() {
          const c = currentCase();
          const sim = c.by_policy[activePolicy];
          const s = sim.summary;

          for (const btn of polHost.querySelectorAll("button")) {
            btn.setAttribute("aria-pressed", String(btn.getAttribute("data-policy") === activePolicy));
          }
          document.getElementById("triageCaseDesc").textContent = c.description;

          const kpiHost = document.getElementById("triageKpis");
          kpiHost.textContent = "";
          const kpis = [
            ["Triaged Persistent", s.triaged_persistent_count + " (" + (s.triaged_persistent_count * c.parameters.review_minutes_per_item) + " min)"],
            ["Avoidable Churn", s.triaged_transient_churn_count + " (" + (s.triaged_transient_churn_count * c.parameters.review_minutes_per_item) + " min)"],
            ["Untriaged Carryover", String(s.untriaged_persistent_count)],
            ["Organically Cleared", String(s.organically_cleared_without_triage_count)],
            ["Shift Utilization", s.shift_utilization_pct.toFixed(1) + "% (" + s.total_triage_minutes + "/" + s.total_shift_capacity_minutes + "m)"],
            ["audit.py Auto-Cleared", String(s.audit_auto_cleared_count) + " (fail-closed)"]
          ];
          for (const pair of kpis) {
            const box = el("div", { class: "kpi" });
            box.appendChild(el("div", { class: "k-label" }, pair[0]));
            box.appendChild(el("div", { class: "k-val" }, pair[1]));
            kpiHost.appendChild(box);
          }

          drawTriageSvg(c, sim);

          const pBody = document.getElementById("triagePolicyBody");
          pBody.textContent = "";
          for (const pol of rt.policies) {
            const pm = c.policy_comparison[pol];
            const tr = el("tr", pol === activePolicy ? { class: "row-active" } : null);
            tr.appendChild(el("th", { scope: "row", class: "mono" }, pol));
            tr.appendChild(el("td", { class: "mono" }, pm.triaged_persistent_count));
            tr.appendChild(el("td", { class: "mono " + (pm.triaged_transient_churn_count > 0 ? "cell-warn" : "cell-ok") }, pm.triaged_transient_churn_count));
            tr.appendChild(el("td", { class: "mono " + (pm.untriaged_persistent_count > 0 ? "cell-warn" : "cell-ok") }, pm.untriaged_persistent_count));
            tr.appendChild(el("td", { class: "mono " + (pm.irreversible_untriaged_count > 0 ? "cell-danger" : "") }, pm.irreversible_triaged_count + " / " + pm.irreversible_untriaged_count));
            const waitTxt = pm.mean_wait_minutes === null ? "—" : (pm.mean_wait_minutes.toFixed(1) + "m / " + pm.max_wait_minutes + "m");
            tr.appendChild(el("td", { class: "mono" }, waitTxt));
            const orderTxt = pm.triage_order.length
              ? (pm.triage_order.length <= 4 ? pm.triage_order.join(" \u2192 ") : pm.triage_order.slice(0, 3).join(" \u2192 ") + " \u2192 \u2026 (" + pm.triage_order.length + " total)")
              : "none";
            tr.appendChild(el("td", { class: "mono wrap-compact" }, orderTxt));
            pBody.appendChild(tr);
          }

          const sBody = document.getElementById("triageScheduleBody");
          sBody.textContent = "";
          if (!sim.triage_schedule.length) {
            const tr = el("tr");
            tr.appendChild(el("td", { colspan: "7", class: "mono" }, "No triage slots scheduled for this shift configuration."));
            sBody.appendChild(tr);
          } else {
            for (const slot of sim.triage_schedule) {
              const tr = el("tr");
              tr.appendChild(el("td", { class: "mono" }, slot.shift_label));
              tr.appendChild(el("td", { class: "mono" }, "[" + slot.triage_start_minute + ", " + slot.triage_end_minute + ")"));
              tr.appendChild(el("th", { scope: "row", class: "mono wrap-compact" }, slot.scenario_id + "/" + slot.job_id));
              tr.appendChild(el("td", { class: "mono" }, slot.wait_minutes + "m"));
              tr.appendChild(el("td", { class: "mono wrap-compact" }, slot.active_reasons_at_triage.join(", ")));
              const tdOut = el("td");
              tdOut.appendChild(el("span", { class: "badge nowrap " + (slot.outcome === "triaged_persistent" ? "ok" : "warn") }, slot.outcome));
              tr.appendChild(tdOut);
              const tdAud = el("td");
              const stack = el("div", { class: "badge-stack" });
              stack.appendChild(el("span", { class: "badge nowrap " + statusBadgeClass(slot.audit_status_at_horizon) }, slot.audit_status_at_horizon));
              stack.appendChild(el("span", { class: "badge nowrap " + (slot.audit_in_review_queue_at_horizon ? "danger" : "info") }, "in_queue=" + String(slot.audit_in_review_queue_at_horizon)));
              tdAud.appendChild(stack);
              tr.appendChild(tdAud);
              sBody.appendChild(tr);
            }
          }
        }

        for (const pol of rt.policies) {
          const btn = el("button", {
            class: "preset-btn",
            type: "button",
            "data-policy": pol,
            "aria-pressed": String(pol === activePolicy)
          }, pol);
          btn.addEventListener("click", function () {
            activePolicy = pol;
            renderTriageView();
          });
          polHost.appendChild(btn);
        }
        caseSelect.addEventListener("change", renderTriageView);
        renderTriageView();

        // Differential Comparison Table (handoffs.json -> handoffs-with-dependencies.json)
        const diff = rt.differential_example;
        const dd = diff.document_deltas.deltas;
        const fmtSign = function (n) { return n > 0 ? "+" + n : String(n); };
        document.getElementById("compareDiffSummary").textContent =
          "Shared common horizon m=" + diff.common_horizon_minute +
          " (" + diff.changed_job_count + " changed jobs): total queue job-min " +
          fmtSign(dd.total_queue_job_minutes) +
          " (own-cause " + fmtSign(dd.total_own_cause_queue_minutes) +
          ", cascade-only " + fmtSign(dd.total_cascade_only_queue_minutes) +
          ", irreversible jobs " + fmtSign(dd.irreversible_order_violation_job_count) + ").";

        const dBody = document.getElementById("compareDiffBody");
        for (const row of diff.job_rows) {
          const tr = el("tr");
          tr.appendChild(el("th", { scope: "row", class: "mono wrap-compact" }, row.scenario_id + "/" + row.job_id));
          tr.appendChild(el("td", { class: "mono" }, row.baseline_queued + "m"));
          tr.appendChild(el("td", { class: "mono" }, row.candidate_queued + "m"));
          const dCls = row.delta_queued > 0 ? "cell-warn" : (row.delta_queued < 0 ? "cell-ok" : "");
          tr.appendChild(el("td", { class: "mono " + dCls }, fmtSign(row.delta_queued) + "m"));
          tr.appendChild(el("td", { class: "mono" }, fmtSign(row.delta_own_cause) + " / " + fmtSign(row.delta_cascade_only)));
          tr.appendChild(el("td", { class: "mono wrap-compact" }, row.baseline_status + " \u2192 " + row.candidate_status));
          const tdB = el("td");
          if (row.candidate_irreversible) {
            tdB.appendChild(el("span", { class: "badge danger" }, "irreversible order"));
          } else if (row.changed) {
            tdB.appendChild(el("span", { class: "badge info" }, "changed"));
          } else {
            tdB.appendChild(el("span", { class: "badge" }, "unchanged"));
          }
          tr.appendChild(tdB);
          dBody.appendChild(tr);
        }
      })();"""


_BEFORE_ENGINE_JS = explorer_report_inspector.compact_js(
    r"""(function () {
  "use strict";
  const themeBtn = document.getElementById("themeToggle");
  const schemeMeta = document.querySelector('meta[name="color-scheme"]');
  const themeModes = ["auto", "light", "dark"];
  let themeIdx = 0;
  themeBtn.addEventListener("click", function () {
    themeIdx = (themeIdx + 1) % themeModes.length;
    const mode = themeModes[themeIdx];
    if (mode === "auto") {
      document.documentElement.removeAttribute("data-theme");
      if (schemeMeta) schemeMeta.setAttribute("content", "light dark");
      themeBtn.textContent = "Theme: Auto";
    } else {
      document.documentElement.setAttribute("data-theme", mode);
      if (schemeMeta) schemeMeta.setAttribute("content", mode);
      themeBtn.textContent = "Theme: " + (mode === "dark" ? "Dark" : "Light");
    }
  });"""
)


_AFTER_ENGINE_JS = explorer_report_inspector.compact_js(
    _EXPLORER_UI_JS + "\n" + _INSPECTOR_UI_JS + "\n" + _STAFFING_UI_JS
)


_STAFFING_CSS = r"""    .sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
    .svg-frame:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .preset-btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .preset-btn:disabled:hover { border-color: var(--border); background: var(--surface-alt); color: var(--text); }
    .swatch.hatch { background: repeating-linear-gradient(45deg, var(--text) 0 2px, transparent 2px 6px); border: 1.5px dashed var(--text); }
    .callout-list { margin: 6px 0 0; padding-left: 18px; font-size: 0.82rem; }
    .callout-list li { margin-bottom: 4px; overflow-wrap: anywhere; }
    .delta-box h3 .badge { margin-left: 4px; text-transform: none; letter-spacing: 0; }
    #staffingFrontierLegend b { font-size: 0.95rem; }
    @media (max-width: 720px) { #staffingHeatmapFrame svg, #staffingFrontierFrame svg { min-width: 760px; } }"""


_BASE_CSS = r"""    :root {
      color-scheme: light dark;
      --bg: #f6f8fa;
      --surface: #ffffff;
      --surface-alt: #f0f4f8;
      --border: #d0d7de;
      --text: #1f2328;
      --muted: #59636e;
      --accent: #0969da;
      --accent-soft: #ddf4ff;
      --ok: #1a7f37;
      --ok-soft: #dafbe1;
      --warn: #9a6700;
      --warn-soft: #fff8c5;
      --danger: #cf222e;
      --danger-soft: #ffebe9;
      --eclipse: #384664;
      --sunlit: #f2b705;
      --shadow: 0 1px 2px rgba(31, 35, 40, 0.06);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    [data-theme="light"] {
      color-scheme: light;
    }
    [data-theme="dark"] {
      color-scheme: dark;
      --bg: #0d1117;
      --surface: #161b22;
      --surface-alt: #1c2128;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --accent: #58a6ff;
      --accent-soft: #13233a;
      --ok: #3fb950;
      --ok-soft: #12261e;
      --warn: #d29922;
      --warn-soft: #2e2410;
      --danger: #f85149;
      --danger-soft: #31171a;
      --eclipse: #263147;
      --sunlit: #d4a017;
      --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
    }
    @media (prefers-color-scheme: dark) {
      :root:not([data-theme="light"]) {
        --bg: #0d1117;
        --surface: #161b22;
        --surface-alt: #1c2128;
        --border: #30363d;
        --text: #e6edf3;
        --muted: #8b949e;
        --accent: #58a6ff;
        --accent-soft: #13233a;
        --ok: #3fb950;
        --ok-soft: #12261e;
        --warn: #d29922;
        --warn-soft: #2e2410;
        --danger: #f85149;
        --danger-soft: #31171a;
        --eclipse: #263147;
        --sunlit: #d4a017;
        --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
      }
    }
    * { box-sizing: border-box; }
    html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.5; }
    .wrap { max-width: 1220px; margin: 0 auto; padding: 16px; }
    .skip-link { position: absolute; left: -9999px; top: 8px; background: var(--accent); color: #fff; padding: 8px 12px; border-radius: 6px; z-index: 100; }
    .skip-link:focus { left: 16px; }
    header.hero { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; box-shadow: var(--shadow); margin-bottom: 16px; }
    .hero-top { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; }
    .hero h1 { margin: 0 0 4px; font-size: 1.45rem; letter-spacing: -0.01em; }
    .hero p { margin: 0; color: var(--muted); font-size: 0.93rem; max-width: 78ch; }
    .theme-btn { border: 1px solid var(--border); background: var(--surface-alt); color: var(--text); border-radius: 8px; padding: 6px 12px; min-height: 32px; font-size: 0.85rem; cursor: pointer; font-weight: 600; }
    .theme-btn:hover { border-color: var(--accent); }
    .theme-btn:focus-visible, .preset-btn:focus-visible, nav.toc a:focus-visible, .control select:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .boundary-banner { margin-top: 14px; padding: 12px 14px; border-radius: 8px; border: 1px solid var(--danger); background: var(--danger-soft); }
    .boundary-title { font-weight: 700; font-size: 0.86rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--danger); margin-bottom: 8px; }
    .badge-row { display: flex; flex-wrap: wrap; gap: 6px; }
    .badge { display: inline-flex; align-items: center; gap: 4px; font-family: var(--mono); font-size: 0.76rem; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--border); background: var(--surface-alt); color: var(--text); max-width: 100%; overflow-wrap: anywhere; }
    .badge.danger { border-color: var(--danger); background: var(--surface); color: var(--danger); font-weight: 600; }
    .badge.warn { border-color: var(--warn); background: var(--warn-soft); color: var(--warn); font-weight: 600; }
    .badge.ok { border-color: var(--ok); background: var(--ok-soft); color: var(--ok); font-weight: 600; }
    .badge.info { border-color: var(--accent); background: var(--accent-soft); color: var(--accent); font-weight: 600; }
    .badge.nowrap { white-space: nowrap; }
    nav.toc { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
    nav.toc a { text-decoration: none; color: var(--text); background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 6px 12px; font-size: 0.86rem; font-weight: 600; }
    nav.toc a:hover { border-color: var(--accent); color: var(--accent); }
    section.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 18px; box-shadow: var(--shadow); }
    section.card h2 { margin: 0 0 6px; font-size: 1.18rem; }
    .sub { margin: 0 0 14px; color: var(--muted); font-size: 0.9rem; }
    .controls { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 12px; padding: 12px; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 12px; }
    .controls > *, .kpi-grid > *, .delta-grid > *, .matrix-stack > * { min-width: 0; }
    .control { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
    .control label, .control .control-label { font-size: 0.82rem; font-weight: 600; color: var(--muted); display: block; }
    .control label.range-label { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }
    .control select, .control input[type="range"] { width: 100%; max-width: 100%; accent-color: var(--accent); }
    .control select { padding: 6px 8px; border-radius: 6px; border: 1px solid var(--border); background: var(--surface); color: var(--text); font-size: 0.88rem; text-overflow: ellipsis; }
    #carryoverInfo { overflow-wrap: anywhere; }
    .preset-row { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 14px; }
    .preset-btn { border: 1px solid var(--border); background: var(--surface-alt); color: var(--text); border-radius: 6px; padding: 5px 10px; min-height: 28px; font-size: 0.8rem; font-weight: 600; cursor: pointer; }
    .preset-btn:hover, .preset-btn[aria-pressed="true"] { border-color: var(--accent); background: var(--accent-soft); color: var(--accent); }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 10px; margin-bottom: 14px; }
    .kpi { background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }
    .kpi.kpi-wide { grid-column: span 2; }
    @media (max-width: 560px) { .kpi.kpi-wide { grid-column: span 1; } }
    .kpi .k-label { font-size: 0.76rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }
    .kpi .k-val { font-family: var(--mono); font-size: 1.05rem; font-weight: 700; margin-top: 2px; overflow-wrap: anywhere; }
    .delta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; margin-bottom: 14px; }
    .delta-box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; background: var(--surface-alt); }
    .delta-box h3 { margin: 0 0 6px; font-size: 0.84rem; text-transform: uppercase; letter-spacing: 0.03em; color: var(--muted); }
    .chip-list { display: flex; flex-wrap: wrap; gap: 5px; min-height: 24px; }
    .svg-frame { width: 100%; overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; background: var(--surface-alt); padding: 8px; margin-bottom: 14px; }
    .svg-frame svg { display: block; width: 100%; height: auto; }
    .table-wrap { width: 100%; overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; }
    .table-wrap:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
    th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--border); white-space: nowrap; }
    th { background: var(--surface-alt); font-weight: 700; color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.03em; white-space: normal; }
    tbody th { text-transform: none; letter-spacing: 0; font-size: 0.82rem; color: var(--text); background: var(--surface); }
    tbody th.mono { white-space: nowrap; }
    td.wrap-cell { white-space: normal; overflow-wrap: anywhere; min-width: 170px; }
    td.wrap-compact, tbody th.wrap-compact { white-space: normal; overflow-wrap: break-word; }
    @media (max-width: 720px) { td.wrap-compact, tbody th.wrap-compact { min-width: 150px; } }
    .badge-stack { display: flex; flex-wrap: wrap; gap: 4px; }
    .sub-heading { margin: 18px 0 6px; font-size: 0.98rem; }
    tr:last-child td { border-bottom: none; }
    td.mono, th.mono { font-family: var(--mono); }
    .cell-ok { background: var(--ok-soft); color: var(--ok); font-weight: 700; }
    .cell-warn { background: var(--warn-soft); color: var(--warn); font-weight: 700; }
    .cell-danger { background: var(--danger-soft); color: var(--danger); font-weight: 700; }
    .cell-base { outline: 2px solid var(--accent); outline-offset: -2px; }
    tr.row-active td, tr.row-active th { background: var(--accent-soft); }
    .legend { display: flex; flex-wrap: wrap; gap: 12px; font-size: 0.8rem; color: var(--muted); margin: 8px 0 12px; }
    .legend span { display: inline-flex; align-items: center; gap: 5px; }
    .swatch { width: 12px; height: 12px; border-radius: 3px; display: inline-block; border: 1px solid var(--border); }
    .swatch.dot { border-radius: 50%; }
    .swatch.diamond { transform: rotate(45deg); width: 9px; height: 9px; border-radius: 1px; }
    .matrix-stack { display: flex; flex-direction: column; gap: 18px; }
    .local-notice { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--accent); background: var(--accent-soft); font-size: 0.85rem; margin-bottom: 12px; }
    .dropzone { border: 2px dashed var(--border); border-radius: 8px; padding: 12px; background: var(--surface-alt); margin-bottom: 12px; }
    .dropzone.drag-over { border-color: var(--accent); background: var(--accent-soft); }
    .dropzone-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    .inspector-file-input { max-width: 100%; font-size: 0.84rem; }
    .inspector-textarea { width: 100%; min-height: 150px; font-family: var(--mono); font-size: 0.82rem; padding: 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--text); resize: vertical; margin-bottom: 10px; }
    .inspector-textarea:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .inspector-diag { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 10px 12px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface-alt); margin-bottom: 12px; }
    .inspector-error { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--danger); background: var(--danger-soft); color: var(--danger); font-family: var(--mono); font-size: 0.82rem; margin-bottom: 12px; overflow-wrap: anywhere; }
    .receipt-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin: 16px 0 6px; }
    .receipt-pre { margin: 0; padding: 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-alt); font-family: var(--mono); font-size: 0.78rem; max-height: 260px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
    .hidden { display: none !important; }
    footer { text-align: center; color: var(--muted); font-size: 0.8rem; padding: 12px 0 24px; }
    code { font-family: var(--mono); font-size: 0.85em; }"""


_COMPACTED_CSS = explorer_report_inspector.compact_css(
    _BASE_CSS + "\n" + _STAFFING_CSS + "\n" + explorer_report_inspector.REPORT_INSPECTOR_CSS
)


def render_explorer_html(payload: dict[str, Any] | None = None) -> str:
    """Render deterministic, self-contained HTML with zero external network dependencies."""
    data = (
        collect_explorer_payload(packed=True)
        if payload is None
        else pack_explorer_payload(payload)
    )
    # Escape closing tags so embedded JSON can never prematurely terminate <script>.
    embedded_json = json.dumps(
        data, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).replace("</", "<\\/")

    host_leak = cli_hygiene.find_host_path_leak(embedded_json)
    if host_leak is not None:
        raise ValueError(f"explorer payload must not contain a {host_leak}")
    if "http://" in embedded_json or "https://" in embedded_json:
        raise ValueError("explorer payload must not contain external URLs")

    raw_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
  <meta name="color-scheme" content="light dark">
  <title>Aerial Workload Study — Offline Synthetic Audit Explorer</title>
  <style>{_COMPACTED_CSS}</style>
</head>
<body>
  <a class="skip-link" href="#main">Skip to main content</a>
  <div class="wrap">
    <header class="hero">
      <div class="hero-top">
        <div>
          <h1>Civilian Aerial Workload Study — Offline Audit Explorer (v8)</h1>
          <p>AI-assisted personal hobby and learning prototype (agent-run; owner review pending). Self-contained static view of deterministic <code>audit.py</code> snapshots, <code>settlement-007</code> 72-hour post-storm carryover &amp; 16-orbit LEO schedules, <code>sensitivity_sweep.py</code> matrices, <code>domain_rollup_v2.py</code> &amp; gap-distribution boundaries, 16 canonical strict preflight receipts &amp; <code>PROVENANCE.md</code> inventory, the <code>settlement-001..007</code> cross-generation ledger, <code>queue_lifecycle.py</code> cascade &amp; receipt-latency analytics, <code>review_triage.py</code> bounded S3 crew-review triage &amp; differential log comparisons, Section 10's 100%-offline multi-kind local handoff, analytical report, export-receipt, bundle-diff &amp; series inspector across all 11 synthetic schemas (with 9-flag receipts, telescoping conservation, SVG trajectory plots, and cross-file SHA-256 lineage), and Section 11's precomputed <code>staffing_envelope.py</code> inverse-capacity heat-maps, zero-churn frontiers &amp; policy anomalies. Zero external network requests.</p>
        </div>
        <button id="themeToggle" class="theme-btn" type="button" aria-label="Toggle color theme">Theme: Auto</button>
      </div>
      <div class="boundary-banner" role="region" aria-label="Fail-closed synthetic boundaries">
        <div class="boundary-title">Fail-Closed Synthetic Bookkeeping Boundary — Non-Authorizing</div>
        <div class="badge-row" id="boundaryBadges">
          <span class="badge info">synthetic: true</span>
          <span class="badge danger">controls_flight: false</span>
          <span class="badge danger">controls_robot: false</span>
          <span class="badge danger">physical_operation_authorized: false</span>
          <span class="badge danger">resolves_human_gate: false</span>
          <span class="badge danger">BG-001..015 UNRESOLVED</span>
          <span class="badge warn">human_review_still_required: true</span>
          <span class="badge warn">software_auto_clears_unconfirmed_or_overdue: false</span>
        </div>
      </div>
    </header>

    <nav class="toc" aria-label="Explorer sections">
      <a href="#scrubber">1. audit.py Timeline &amp; DAG</a>
      <a href="#storm72h">2. 72h Storm Carryover</a>
      <a href="#leo16">3. 16-Orbit LEO Schedule</a>
      <a href="#sensitivity">4. Sensitivity Matrices</a>
      <a href="#rollupv2">5. Domain Rollup v2 &amp; Gap Contrast</a>
      <a href="#preflight">6. Preflight &amp; PROVENANCE Ledger</a>
      <a href="#settlements">7. Settlement 001..007 Ledger</a>
      <a href="#lifecycle">8. Queue Lifecycle &amp; Receipt Latency</a>
      <a href="#triage">9. S3 Crew Triage &amp; Log Diff</a>
      <a href="#inspector">10. Offline Local Handoff &amp; Bundle Inspector</a>
      <a href="#staffing">11. Staffing Envelope &amp; Zero-Churn Frontiers</a>
    </nav>

    <main id="main">
      <section id="scrubber" class="card" aria-labelledby="h-scrubber">
        <h2 id="h-scrubber">1. Interactive <code>audit.py</code> Timeline Scrubber &amp; Prerequisite DAG</h2>
        <p class="sub">Scrub <code>--compare-from</code> and <code>--as-of</code> relative minutes across embedded <code>synthetic-aerial-handoffs/1</code> fixtures. Logic mirrors <code>audit.py</code> exactly: delayed evidence confirms against original completion time, and prerequisites require visible evidence.</p>

        <div class="controls">
          <div class="control">
            <label for="fixtureSelect">Fixture</label>
            <select id="fixtureSelect"></select>
          </div>
          <div class="control">
            <label for="scenarioSelect">Scenario</label>
            <select id="scenarioSelect"></select>
          </div>
          <div class="control">
            <label class="range-label" for="compareSlider"><span>--compare-from</span><output id="compareVal" class="mono">0</output></label>
            <input id="compareSlider" type="range" min="0" max="60" value="0">
          </div>
          <div class="control">
            <label class="range-label" for="asOfSlider"><span>--as-of</span><output id="asOfVal" class="mono">0</output></label>
            <input id="asOfSlider" type="range" min="0" max="60" value="0">
          </div>
        </div>

        <div class="preset-row" id="presetButtons" aria-label="Snapshot presets"></div>

        <div class="delta-grid" aria-live="polite">
          <div class="delta-box">
            <h3>Review Queue @ --as-of</h3>
            <div class="chip-list" id="queueCurrent"></div>
          </div>
          <div class="delta-box">
            <h3>Entered Since --compare-from</h3>
            <div class="chip-list" id="queueEntered"></div>
          </div>
          <div class="delta-box">
            <h3>Cleared Since --compare-from</h3>
            <div class="chip-list" id="queueCleared"></div>
          </div>
          <div class="delta-box">
            <h3>Still Queued</h3>
            <div class="chip-list" id="queueStill"></div>
          </div>
        </div>

        <div class="legend" aria-label="Timeline and DAG legend">
          <span><i class="swatch" style="background:var(--accent-soft);border-color:var(--accent)"></i>Ready-to-due window</span>
          <span><i class="swatch dot" style="background:var(--ok)"></i>Confirmed handoff</span>
          <span><i class="swatch dot" style="background:var(--danger)"></i>Unconfirmed handoff</span>
          <span><i class="swatch diamond" style="background:var(--ok)"></i>Delayed evidence receipt</span>
          <span><i class="swatch" style="background:var(--warn)"></i>--compare-from</span>
          <span><i class="swatch" style="background:var(--accent)"></i>--as-of</span>
        </div>

        <div class="svg-frame" id="dagFrame" aria-label="Prerequisite DAG and handoff timeline"></div>

        <div class="table-wrap" tabindex="0" role="region" aria-label="Audited job statuses">
          <table>
            <thead>
              <tr>
                <th scope="col">Job ID</th>
                <th scope="col">Ready</th>
                <th scope="col">Due</th>
                <th scope="col">Completed</th>
                <th scope="col">Delay</th>
                <th scope="col">Visible Evidence</th>
                <th scope="col">Status</th>
                <th scope="col">Dependency Issues</th>
              </tr>
            </thead>
            <tbody id="jobsTableBody"></tbody>
          </table>
        </div>
      </section>

      <section id="storm72h" class="card" aria-labelledby="h-storm">
        <h2 id="h-storm">2. 72-Hour Post-Storm Recovery &amp; Carryover (<code>settlement-007</code>)</h2>
        <p class="sub">Three consecutive storm days (4h -&gt; 7h -&gt; 4h) audited in-memory via unmodified <code>audit.audit_document()</code>. Software never auto-clears the 9 persistent S3 exceptions; Day-2 extended storm triage forces 2 items to carry over into Day-3 morning crew review.</p>

        <div class="kpi-grid" id="stormKpis"></div>

        <div class="controls">
          <div class="control">
            <label for="checkpointSelect">Inspect 72h Audit Checkpoint</label>
            <select id="checkpointSelect"></select>
          </div>
          <div class="control">
            <div class="control-label" id="carryoverInfoLabel">Checkpoint Snapshot (raw <code>audit.py</code> queue)</div>
            <div id="carryoverInfo" class="mono" role="region" aria-labelledby="carryoverInfoLabel" style="font-size:0.84rem; padding-top:4px;"></div>
          </div>
        </div>

        <div class="svg-frame" id="stormSvgFrame" aria-label="72-hour storm and review schedule"></div>

        <div class="table-wrap" tabindex="0" role="region" aria-label="72-hour day-by-day recovery schedule">
          <table>
            <thead>
              <tr>
                <th scope="col">Day</th>
                <th scope="col">Storm Window</th>
                <th scope="col">Carryover In</th>
                <th scope="col">Peak Active S3</th>
                <th scope="col">Morning Review</th>
                <th scope="col">Evening Review</th>
                <th scope="col">Total Review</th>
                <th scope="col">Carryover Out</th>
                <th scope="col">Full Drain (from storm end)</th>
              </tr>
            </thead>
            <tbody id="stormTableBody"></tbody>
          </table>
        </div>
      </section>

      <section id="leo16" class="card" aria-labelledby="h-leo">
        <h2 id="h-leo">3. 16-Orbit/Day 90-Min LEO Schedule &amp; Coarse-Fixture Bridge</h2>
        <p class="sub">Bridges the coarse 6h orbital fixture (<code>examples/habitat-orbital-resource-exploration.json</code>) against 16 LEO orbits/day (54 min sunlit / 36 min eclipse). Pressurized interior free-flyer sorties (2 x 10 min), crew supervision (30 min/d), and 18 S0 telemetry/evidence downlinks sit strictly inside sunlit passes (0 eclipse collisions).</p>

        <div class="kpi-grid" id="leoKpis"></div>

        <div class="preset-row">
          <button id="toggleLegacyBtn" class="preset-btn" type="button" aria-pressed="true">Show legacy settlement-006 aliased windows (4 collisions)</button>
        </div>

        <div class="legend">
          <span><i class="swatch" style="background:var(--sunlit)"></i>Sunlit pass (54 min/orbit)</span>
          <span><i class="swatch" style="background:var(--eclipse)"></i>Eclipse pass (36 min/orbit)</span>
          <span><i class="swatch" style="background:var(--ok)"></i>Interior free-flyer sortie (2 x 10 min, 0 collisions)</span>
          <span><i class="swatch" style="background:var(--accent)"></i>S0 telemetry &amp; evidence downlink (18 passes/d, 0 collisions)</span>
          <span><i class="swatch" style="background:var(--danger)"></i>Legacy coarse-aliased window (4 collisions)</span>
        </div>

        <div class="svg-frame" id="leoSvgFrame" aria-label="16-orbit LEO sunlit and eclipse schedule"></div>
      </section>

      <section id="sensitivity" class="card" aria-labelledby="h-sens">
        <h2 id="h-sens">4. Parameterized Sensitivity Matrices (<code>sensitivity_sweep.py</code>)</h2>
        <p class="sub">Deterministic parameter sweeps built on unmodified <code>audit.audit_document()</code> without mutating <code>settlement-007</code> artifacts.</p>

        <div class="matrix-stack">
          <div>
            <h3 style="margin:0 0 6px; font-size:0.98rem;">A. Continuous Storm Outage (24–96 h) x Crew Review Rate</h3>
            <p class="sub" style="margin-bottom:8px;">Daily post-storm crew S3 review budget: <code>60 min/day</code>. Cells show required minutes, 24h recovery margin, and days to drain.</p>
            <div class="table-wrap" tabindex="0" role="region" aria-label="Continuous storm outage sensitivity matrix">
              <table id="outageMatrixTable"></table>
            </div>
          </div>
          <div>
            <h3 style="margin:0 0 6px; font-size:0.98rem;">B. LEO Cadence (12–18 orbits/d) x Eclipse Fraction</h3>
            <p class="sub" style="margin-bottom:8px;">Fixed <code>settlement-007</code> baseline schedule collision count &amp; per-orbit sunlit margin (<code>>= 0</code> = zero-collision reschedulable). Blue outline = baseline (16 orbits, 40% eclipse).</p>
            <div class="table-wrap" tabindex="0" role="region" aria-label="LEO cadence and eclipse sensitivity matrix">
              <table id="leoMatrixTable"></table>
            </div>
          </div>
        </div>

        <h3 style="margin:18px 0 6px; font-size:0.98rem;">C. Exact <code>settlement-007</code> 3-Day Carryover Sensitivity vs Review Minutes/Item</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Settlement-007 3-day carryover sensitivity table">
          <table>
            <thead>
              <tr>
                <th scope="col">Review min/item</th>
                <th scope="col">Peak Active S3</th>
                <th scope="col">Day-2 Carryover Out</th>
                <th scope="col">Day-3 Carryover Out</th>
                <th scope="col">72h Margin (vs 90m cap)</th>
                <th scope="col">Drains by D3 24:00</th>
              </tr>
            </thead>
            <tbody id="s007SweepBody"></tbody>
          </table>
        </div>
      </section>

      <section id="rollupv2" class="card" aria-labelledby="h-rollup">
        <h2 id="h-rollup">5. Offline Multi-Mode Domain Rollup v2 &amp; Skipped-Point Gap Contrast</h2>
        <p class="sub">Generated offline via <code>domain_rollup_v2.py</code> (<code>synthetic-aerial-domain-rollup/2</code>) across 5 vendored receipts — <code>agriculture-yard</code> (farm screenhouse gap), <code>habitat-site</code>, baseline <code>oce-humanoid-work-packages</code>, plus the <code>gap-cluster</code> (<code>11.0 s</code>) vs <code>gap-spread</code> (<code>12.0 s</code>) skipped-point contrast — while preserving frozen v1 pins.</p>
        <div class="kpi-grid" id="rollupKpis"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Offline multi-mode domain rollup v2 receipts">
          <table>
            <thead>
              <tr>
                <th scope="col">Target Mode</th>
                <th scope="col">Fixture ID</th>
                <th scope="col">Fixes</th>
                <th scope="col">Skipped</th>
                <th scope="col">Duration (s)</th>
                <th scope="col">Coverage</th>
                <th scope="col">Review Flags</th>
              </tr>
            </thead>
            <tbody id="rollupTableBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">Skipped-Point Gap-Distribution Contrast (<code>gap-cluster</code> vs <code>gap-spread</code>)</h3>
        <p class="sub">Identical aggregate counts (<code>fixes=10</code>, <code>skipped=2</code>, <code>gap_threshold_s=2.0</code>, <code>gap_count_over_threshold=1</code>, <code>max_inter_fix_gap_s=3.0</code>) with distinct durations and SHA-256 provenance digests. Both remain fail-closed (<code>has_unlocated_skips: true</code>, <code>status: unconfirmed</code>, <code>in_review_queue: true</code>, <code>resolves_human_gate: false</code>).</p>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Skipped-point gap-cluster versus gap-spread contrast">
          <table>
            <thead>
              <tr>
                <th scope="col">Metric / Boundary</th>
                <th scope="col">gap-cluster (11.0 s)</th>
                <th scope="col">gap-spread (12.0 s)</th>
                <th scope="col">Contrast / Invariant</th>
              </tr>
            </thead>
            <tbody id="gapContrastBody"></tbody>
          </table>
        </div>
      </section>

      <section id="preflight" class="card" aria-labelledby="h-preflight">
        <h2 id="h-preflight">6. Strict Preflight &amp; <code>PROVENANCE.md</code> Integrity Ledger</h2>
        <p class="sub">Read-only ledger of all 16 committed canonical preflight receipts across <code>settlement-preflight</code> (4), <code>settlement-preflight-coverage</code> (7), and <code>evidence-preflight</code> (5), paired with the 24-file / 14-embedded-digest <code>examples/PROVENANCE.md</code> inventory. Valid receipts record offline software bookkeeping only (<code>authorizes: []</code>).</p>

        <div class="kpi-grid" id="preflightKpis"></div>

        <h3 class="sub-heading">A. Canonical Preflight Receipts (16)</h3>
        <div class="preset-row" id="preflightFamilyFilters" role="group" aria-label="Filter canonical preflight receipts by family"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Canonical preflight receipts matrix">
          <table>
            <thead>
              <tr>
                <th scope="col">Family</th>
                <th scope="col">Target / Chain</th>
                <th scope="col">Verdict</th>
                <th scope="col">Tri-State Checks</th>
                <th scope="col">Pins Verified</th>
                <th scope="col">Bytes</th>
                <th scope="col">Receipt SHA-256</th>
              </tr>
            </thead>
            <tbody id="preflightTableBody"></tbody>
          </table>
        </div>

        <div class="controls" style="margin-top:12px;">
          <div class="control">
            <label for="preflightReceiptSelect">Inspect Per-Check Tri-State Breakdown</label>
            <select id="preflightReceiptSelect"></select>
          </div>
          <div class="control">
            <div class="control-label" id="preflightChecksLabel">Receipt Checks (<code>pass</code> / <code>fail</code> / <code>not_evaluated</code>)</div>
            <div class="chip-list" id="preflightChecksDetail" role="region" aria-labelledby="preflightChecksLabel" aria-live="polite"></div>
          </div>
        </div>

        <h3 class="sub-heading">B. <code>examples/PROVENANCE.md</code> Verified Inventory (24 Files / 14 Embedded Digests)</h3>
        <div class="preset-row" id="provenanceFilters" role="group" aria-label="Filter PROVENANCE.md file inventory"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="PROVENANCE.md verified file inventory">
          <table>
            <thead>
              <tr>
                <th scope="col">Category</th>
                <th scope="col">Repo Path</th>
                <th scope="col">Bytes</th>
                <th scope="col">Disk SHA-256</th>
                <th scope="col">Embedded Digests</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody id="provenanceTableBody"></tbody>
          </table>
        </div>
      </section>

      <section id="settlements" class="card" aria-labelledby="h-settlements">
        <h2 id="h-settlements">7. Settlement-001..007 Cross-Generation Ledger</h2>
        <p class="sub">Read-only progression across all 7 synthetic settlement generations (<code>settlement-contribution/1..2</code> and <code>operations-contribution/1..5</code>): site scope scales <code>1 -&gt; 7 -&gt; 9</code> sites and weekly software/crew bookkeeping scales <code>S0: 3.5 -&gt; 4.5 -&gt; 7.0 h/wk</code> and <code>S3: 1.0 -&gt; 1.5 -&gt; 2.0 h/wk</code>, while every generation keeps <code>BG-001..015 UNRESOLVED</code> and all non-authorization flags active.</p>

        <div class="kpi-grid" id="settlementKpis"></div>
        <div class="preset-row" id="settlementFilters" role="group" aria-label="Filter settlement generations"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Settlement-001 through settlement-007 cross-generation ledger">
          <table>
            <thead>
              <tr>
                <th scope="col">Gen</th>
                <th scope="col">Schema</th>
                <th scope="col">Site Scope</th>
                <th scope="col">Tasks / Svcs</th>
                <th scope="col">S0 Weekly</th>
                <th scope="col">S3 Crew</th>
                <th scope="col">Gates &amp; Fail-Closed</th>
                <th scope="col">Artifact / Companion SHA-256</th>
              </tr>
            </thead>
            <tbody id="settlementTableBody"></tbody>
          </table>
        </div>
      </section>

      <section id="lifecycle" class="card" aria-labelledby="h-lifecycle">
        <h2 id="h-lifecycle">8. Event-Driven Queue-Lifecycle, Cascade &amp; Receipt-Latency Analytics (<code>queue_lifecycle.py</code>)</h2>
        <p class="sub">Exact <code>O(N + E)</code> steady-state queue-lifecycle analysis over inclusive integer minutes <code>[0, steady_state_minute]</code> built on unmodified <code>audit.py</code>. Partitions every queued job into <code>own_cause</code> vs <code>cascade_only</code> dwell across all 5 review-queue causes, attributes downstream edge-minutes to root-cause prerequisites, and certifies 4 fail-closed receipt-latency sweep theorems.</p>

        <div class="controls">
          <div class="control">
            <label for="lifecycleFixtureSelect">Handoff Fixture</label>
            <select id="lifecycleFixtureSelect"></select>
          </div>
          <div class="control">
            <label for="lifecycleScenarioSelect">Scenario</label>
            <select id="lifecycleScenarioSelect"></select>
          </div>
          <div class="control">
            <div class="control-label" id="latencyScopeLabel">Receipt-Latency Sweep Scope</div>
            <div class="preset-row" id="latencyScopeButtons" role="group" aria-labelledby="latencyScopeLabel" style="margin-bottom:0;"></div>
          </div>
        </div>

        <div class="kpi-grid" id="lifecycleKpis"></div>
        <div class="svg-frame" id="lifecycleDepthSvgFrame" aria-label="Review queue depth step function over steady-state horizon"></div>

        <h3 class="sub-heading">A. Per-Job 5-Cause Overlap-Aware Dwell Breakdown</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Per-job queue dwell breakdown across all 5 review-queue causes">
          <table>
            <thead>
              <tr>
                <th scope="col">Job ID</th>
                <th scope="col">Status @ Horizon</th>
                <th scope="col">Queued (min)</th>
                <th scope="col">Own / Cascade</th>
                <th scope="col">Overdue</th>
                <th scope="col">Unconf</th>
                <th scope="col">Missing Pre</th>
                <th scope="col">Before Pre</th>
                <th scope="col">Unconf Pre</th>
                <th scope="col">Boundary</th>
              </tr>
            </thead>
            <tbody id="lifecycleJobsBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">B. Root-Cause Prerequisite Edge Attribution</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Root-cause prerequisite downstream edge attribution">
          <table>
            <thead>
              <tr>
                <th scope="col">Prerequisite ID</th>
                <th scope="col">Downstream Edge-Min</th>
                <th scope="col">Cascade-Only Edge-Min</th>
                <th scope="col">Affected Downstream Jobs</th>
                <th scope="col">Reasons Caused</th>
              </tr>
            </thead>
            <tbody id="lifecycleRootCauseBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">C. Document-Wide Receipt-Latency Sensitivity Sweep (<code>+0..+60 min</code>)</h3>
        <p class="sub" id="lifecycleSweepNote"></p>
        <div class="badge-row" id="lifecycleSweepBadges" style="margin-bottom:10px;"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Receipt-latency sensitivity sweep matrix">
          <table>
            <thead>
              <tr>
                <th scope="col">Latency Delta</th>
                <th scope="col">Shifted Handoffs</th>
                <th scope="col">Total Queue Job-Min</th>
                <th scope="col">Extra Job-Min vs +0</th>
                <th scope="col">Extra Own / Cascade</th>
                <th scope="col">Peak Depth</th>
                <th scope="col">Persistent @ Horizon</th>
              </tr>
            </thead>
            <tbody id="lifecycleSweepBody"></tbody>
          </table>
        </div>
      </section>

      <section id="triage" class="card" aria-labelledby="h-triage">
        <h2 id="h-triage">9. Bounded S3 Crew-Review Triage &amp; Differential Log Comparison (<code>review_triage.py</code>)</h2>
        <p class="sub">Strictly causal simulation-only S3 human review scheduling over declared disjoint half-open shift windows <code>[start, end)</code>. Proves 4-way job conservation, shift-minute conservation, exact <code>settlement-007</code> 3-day carryover parity, avoidable transient churn, and <code>audit.py</code> non-auto-clear (<code>software_auto_clears_unconfirmed_or_overdue: false</code>).</p>

        <div class="controls">
          <div class="control">
            <label for="triageScenarioSelect">Triage Case Preset</label>
            <select id="triageScenarioSelect"></select>
          </div>
          <div class="control">
            <div class="control-label" id="triagePolicyLabel">Causal Triage Policy (evaluated strictly at <code>triage_start_minute</code>)</div>
            <div class="preset-row" id="triagePolicyButtons" role="group" aria-labelledby="triagePolicyLabel" style="margin-bottom:0;"></div>
          </div>
        </div>
        <p class="sub" id="triageCaseDesc"></p>

        <div class="kpi-grid" id="triageKpis"></div>
        <div class="legend" aria-label="Triage timeline legend">
          <span><i class="swatch" style="background:var(--accent-soft);border-color:var(--accent)"></i>Declared shift window</span>
          <span><i class="swatch" style="background:var(--ok)"></i>Triaged persistent exception (stays queued in audit.py)</span>
          <span><i class="swatch" style="background:var(--warn)"></i>Triaged transient churn (clears organically later)</span>
        </div>
        <div class="svg-frame" id="triageSvgFrame" aria-label="Shift windows and simulated S3 crew triage timeline"></div>

        <h3 class="sub-heading">A. 4-Policy Causal Comparison Matrix</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Comparison across all four causal triage policies">
          <table>
            <thead>
              <tr>
                <th scope="col">Policy</th>
                <th scope="col">Triaged Persistent</th>
                <th scope="col">Transient Churn</th>
                <th scope="col">Untriaged Carryover</th>
                <th scope="col">Irrev. Triaged / Left</th>
                <th scope="col">Mean / Max Wait</th>
                <th scope="col">Triage Order</th>
              </tr>
            </thead>
            <tbody id="triagePolicyBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">B. Simulated Triage Assignments &amp; Non-Auto-Clear Proof</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Simulated crew triage slot schedule">
          <table>
            <thead>
              <tr>
                <th scope="col">Shift</th>
                <th scope="col">Slot [start, end)</th>
                <th scope="col">Scenario / Job</th>
                <th scope="col">Wait</th>
                <th scope="col">Active Reasons @ Triage</th>
                <th scope="col">Outcome</th>
                <th scope="col">audit.py @ Horizon</th>
              </tr>
            </thead>
            <tbody id="triageScheduleBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">C. Differential Lifecycle Comparison (<code>handoffs.json</code> -&gt; <code>handoffs-with-dependencies.json</code>)</h3>
        <p class="sub" id="compareDiffSummary"></p>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Per-job differential lifecycle comparison between baseline and dependency handoff logs">
          <table>
            <thead>
              <tr>
                <th scope="col">Scenario / Job</th>
                <th scope="col">Baseline Queued</th>
                <th scope="col">Candidate Queued</th>
                <th scope="col">Delta Queued</th>
                <th scope="col">Delta Own / Cascade</th>
                <th scope="col">Horizon Status Shift</th>
                <th scope="col">Boundary</th>
              </tr>
            </thead>
            <tbody id="compareDiffBody"></tbody>
          </table>
        </div>
      </section>

      <section id="inspector" class="card" aria-labelledby="h-inspector">
        <h2 id="h-inspector">10. Offline Local Handoff &amp; Analytical Report Bundle Inspector (Local Browser Only)</h2>
        <div class="local-notice" role="region" aria-label="Local browser privacy and non-authorization boundary">
          <strong>Local-only offline sandbox:</strong> Runs 100% in local browser memory — zero uploads, zero network requests. Inspects single or multi-file bundles (<code>&lt;= 32</code> files) across all 11 synthetic schemas: <code>synthetic-aerial-handoffs/1</code> (<code>&lt;= 1,000,000</code> UTF-8 bytes) plus all 7 read-only analytical report schemas, <code>synthetic-aerial-artifact-bundle-export/1</code> receipts, <code>synthetic-aerial-artifact-bundle-diff/1</code> reports, and <code>synthetic-aerial-artifact-bundle-series/1</code> multi-step campaign series (<code>&lt;= 4,194,304</code> UTF-8 bytes each). Mirrors <code>artifact_bundle_verify.py</code> non-replay checks (strict RFC 8259 JSON, fail-closed flags, privacy/host-path hygiene, internal conservation, telescoping audit, and cross-file SHA-256 lineage); cryptographic <code>--replay</code> runs in Python CLI. Synthetic offline bookkeeping only; does not auto-clear jobs or resolve <code>BG-001..015</code>.
        </div>

        <div id="inspectorDropzone" class="dropzone">
          <div class="dropzone-row">
            <div class="control" style="flex:1 1 240px;">
              <label for="inspector-file">Load or Drop Local Handoff / Report JSON File(s) (1&ndash;32 files)</label>
              <input id="inspector-file" class="inspector-file-input" type="file" accept=".json,application/json" multiple>
            </div>
            <div class="control" style="flex:1 1 240px;">
              <label for="inspector-template">Or Clone Embedded Canonical Fixture Template</label>
              <select id="inspector-template"></select>
            </div>
          </div>
{explorer_report_inspector.REPORT_INSPECTOR_PREVIEW_HTML}
        </div>

        <div class="control" style="margin-bottom:8px;">
          <label for="inspector-json">Local JSON Editor (UTF-8, strict RFC 8259 — handoffs, 7 analytical reports, bundle-export/1, bundle-diff/1, or bundle-series/1)</label>
          <textarea id="inspector-json" class="inspector-textarea" spellcheck="false" placeholder="Drop local handoffs/report JSON file(s) above, select a canonical fixture template, or paste any supported synthetic-aerial-* JSON here..."></textarea>
        </div>

        <div class="preset-row">
          <button id="inspectorValidateBtn" class="preset-btn" type="button">Validate &amp; Audit</button>
          <button id="inspectorClearBtn" class="preset-btn" type="button">Clear Local Data</button>
        </div>

        <div class="inspector-diag" aria-live="polite">
          <span id="inspectorStatusBadge" class="badge info">IDLE</span>
          <span id="inspectorSchemaBadge" class="badge">schema: —</span>
          <span id="inspectorBytes" class="badge">0 / 1,000,000 bytes</span>
          <span id="inspectorSha256" class="badge">sha256: —</span>
        </div>
        <div id="inspectorErrorBox" class="inspector-error hidden" role="alert"></div>
{explorer_report_inspector.REPORT_INSPECTOR_HTML}

        <div id="inspectorResults" class="hidden">
          <div class="controls">
            <div class="control">
              <label for="inspectorScenarioSelect">Inspected Scenario</label>
              <select id="inspectorScenarioSelect"></select>
            </div>
            <div class="control">
              <label class="range-label" for="inspectorCompareSlider"><span>--compare-from</span><output id="inspectorCompareVal" class="mono">m=0</output></label>
              <input id="inspectorCompareSlider" type="range" min="0" max="60" value="0">
            </div>
            <div class="control">
              <label class="range-label" for="inspectorAsOfSlider"><span>--as-of</span><output id="inspectorAsOfVal" class="mono">m=0</output></label>
              <input id="inspectorAsOfSlider" type="range" min="0" max="60" value="0">
            </div>
            <div class="control" style="justify-content:flex-end;">
              <button id="inspectorSteadyBtn" class="preset-btn" type="button">Jump to Steady State</button>
            </div>
          </div>

          <div class="kpi-grid" id="inspectorKpis"></div>

          <div class="delta-grid" aria-live="polite">
            <div class="delta-box">
              <h3>Review Queue @ --as-of</h3>
              <div class="chip-list" id="inspectorQueueCurrent"></div>
            </div>
            <div class="delta-box">
              <h3>Entered Since --compare-from</h3>
              <div class="chip-list" id="inspectorQueueEntered"></div>
            </div>
            <div class="delta-box">
              <h3>Cleared Since --compare-from</h3>
              <div class="chip-list" id="inspectorQueueCleared"></div>
            </div>
            <div class="delta-box">
              <h3>Still Queued</h3>
              <div class="chip-list" id="inspectorQueueStill"></div>
            </div>
          </div>

          <div class="svg-frame" id="inspectorDepthSvgFrame" aria-label="Local handoff review queue depth step function"></div>

          <h3 class="sub-heading">A. 5-Cause Overlap-Aware Dwell Breakdown</h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Local handoff per-job 5-cause dwell breakdown">
            <table>
              <thead>
                <tr>
                  <th scope="col">Job ID</th>
                  <th scope="col">Status @ Steady</th>
                  <th scope="col">Queued (min)</th>
                  <th scope="col">Own / Cascade</th>
                  <th scope="col">Overdue</th>
                  <th scope="col">Unconf</th>
                  <th scope="col">Missing Pre</th>
                  <th scope="col">Before Pre</th>
                  <th scope="col">Unconf Pre</th>
                </tr>
              </thead>
              <tbody id="inspectorDwellBody"></tbody>
            </table>
          </div>

          <h3 class="sub-heading">B. Visible Dependency Issues @ <code>--as-of</code></h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Local handoff visible dependency issues">
            <table>
              <thead>
                <tr>
                  <th scope="col">Job ID</th>
                  <th scope="col">Prerequisite ID</th>
                  <th scope="col">Reason</th>
                </tr>
              </thead>
              <tbody id="inspectorIssuesBody"></tbody>
            </table>
          </div>

          <div class="receipt-head">
            <h3 class="sub-heading" style="margin:0;">C. Local Canonical Read-Only JSON Receipt</h3>
            <div class="receipt-actions">
              <button id="inspectorCopyBtn" class="preset-btn" type="button">Copy JSON Receipt</button>
              <button id="inspectorDownloadReceiptBtn" class="preset-btn" type="button" disabled>Download JSON Receipt</button>
            </div>
          </div>
          <pre id="inspectorReceiptPre" class="receipt-pre"></pre>
          <div id="inspectorReceiptHint" class="replay-hint hidden"></div>
        </div>
      </section>

      <section id="staffing" class="card" aria-labelledby="h-staffing">
        <h2 id="h-staffing">11. Staffing Envelope — Inverse Capacity, Zero-Churn &amp; Policy Anomalies (<code>staffing_envelope.py</code>)</h2>
        <div class="local-notice" role="region" aria-label="Staffing envelope non-claims">
          <strong>Synthetic offline bookkeeping only.</strong> These grids sweep four small synthetic handoff fixtures plus the <code>settlement-007</code> 72h replay with one declared shift window and a constant review time per item. They are not a staffing recommendation, crew schedule, roster, or forecast. &ldquo;Infeasible&rdquo; means infeasible within the swept grid only, never in general. <code>audit.py</code> auto-clears nothing in any cell (auto-cleared = 0). <code>BG-001..015</code> remain UNRESOLVED. AI-assisted personal hobby and learning prototype, agent-run, owner review pending. Every number is precomputed in Python through the public API of <code>staffing_envelope.py</code> and embedded read-only; the browser only filters and draws it.
        </div>

        <div class="controls">
          <div class="control">
            <label for="staffingFixtureSelect">Fixture (swept grid)</label>
            <select id="staffingFixtureSelect"></select>
          </div>
          <div class="control">
            <div class="control-label" id="staffingDeltaLabel">Receipt delay (evidence receipts shifted later)</div>
            <div class="preset-row" id="staffingDeltaBtns" role="group" aria-labelledby="staffingDeltaLabel" style="margin-bottom:0;"></div>
          </div>
          <div class="control">
            <div class="control-label" id="staffingRateLabel">Review time per item</div>
            <div class="preset-row" id="staffingRateBtns" role="group" aria-labelledby="staffingRateLabel" style="margin-bottom:0;"></div>
          </div>
          <div class="control">
            <div class="control-label" id="staffingPolicyLabel">Causal triage policy</div>
            <div class="preset-row" id="staffingPolicyBtns" role="group" aria-labelledby="staffingPolicyLabel" style="margin-bottom:0;"></div>
          </div>
          <div class="control">
            <div class="control-label" id="staffingSlaLabel">SLA overlay</div>
            <div class="preset-row" role="group" aria-labelledby="staffingSlaLabel" style="margin-bottom:0;">
              <button id="staffingSlaToggle" class="preset-btn" type="button" aria-pressed="true">Highlight SLA failures</button>
            </div>
          </div>
        </div>

        <div class="kpi-grid" id="staffingKpis"></div>

        <h3 class="sub-heading">A. Shift Capacity Heat-Map (shift start &times; shift duration)</h3>
        <div class="legend" aria-label="Heat-map legend">
          <span><i class="swatch" style="background:var(--ok-soft);border-color:var(--ok)"></i>Zero carryover and zero churn</span>
          <span><i class="swatch" style="background:var(--warn-soft);border-color:var(--warn)"></i>Zero carryover, transient churn</span>
          <span><i class="swatch" style="background:var(--danger-soft);border-color:var(--danger)"></i>Untriaged carryover (wait is &infin;)</span>
          <span><i class="swatch hatch"></i>Hatch + dashed outline + &times; mark = SLA max wait not met (colour is never the only cue)</span>
        </div>
        <div class="svg-frame" id="staffingHeatmapFrame" tabindex="0" role="region" aria-label="Shift capacity heat-map"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Exact heat-map values as a table">
          <table id="staffingGridTable">
            <caption class="sr-only">Exact values behind the shift capacity heat-map for the selected fixture, receipt delay, review time, and policy</caption>
            <thead>
              <tr>
                <th scope="col">Shift [start, end)</th>
                <th scope="col">Untriaged carryover</th>
                <th scope="col">Triaged persistent</th>
                <th scope="col">Transient churn</th>
                <th scope="col">Organically cleared</th>
                <th scope="col">Triage minutes / shift</th>
                <th scope="col">Max wait</th>
                <th scope="col">SLA</th>
                <th scope="col">Cell state</th>
              </tr>
            </thead>
            <tbody id="staffingGridBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">B. Zero-Carryover Minimum-Duration Frontier</h3>
        <p class="sub">For each shift start, the shortest swept shift duration that leaves zero untriaged persistent carryover, per policy. Hollow markers on the dashed top line mean no swept duration works (infeasible in grid).</p>
        <div class="legend" id="staffingFrontierLegend" aria-label="Frontier legend"></div>
        <div class="svg-frame" id="staffingFrontierFrame" tabindex="0" role="region" aria-label="Zero-carryover minimum shift duration frontier"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Frontier values as a table">
          <table>
            <caption class="sr-only">Minimum shift durations per policy and shift start for the selected receipt delay and review time</caption>
            <thead>
              <tr>
                <th scope="col">Policy</th>
                <th scope="col">Shift start</th>
                <th scope="col">Min duration, zero carryover</th>
                <th scope="col">Min duration, SLA met</th>
                <th scope="col">Earliest zero-churn (start / min duration)</th>
              </tr>
            </thead>
            <tbody id="staffingFrontierBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">C. Graham Anomalies &amp; Policy Divergence</h3>
        <p class="sub">A Graham anomaly is a discrete non-preemptive scheduling effect: giving a shift more minutes, or reviewing faster, can make a metric worse. Both are reported for the whole fixture grid rather than hidden.</p>
        <div class="delta-grid" id="staffingGrahamHost" aria-live="polite"></div>
        <p class="sub" id="staffingDivergenceNote"></p>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Policy divergence cells">
          <table>
            <caption class="sr-only">Grid cells where the four causal triage policies disagree on at least one metric</caption>
            <thead>
              <tr>
                <th scope="col">Receipt delay</th>
                <th scope="col">Review time</th>
                <th scope="col">Shift [start, end)</th>
                <th scope="col">Diverging metrics</th>
                <th scope="col">Per-policy outcome</th>
                <th scope="col">Best policies</th>
              </tr>
            </thead>
            <tbody id="staffingDivergenceBody"></tbody>
          </table>
        </div>

        <h3 class="sub-heading">D. <code>settlement-007</code> 72h Multi-Day Recovery Envelope</h3>
        <p class="sub">Uniform storm-free evening shift (19:30 start on each of the three days) swept over daily capacity and review time. Carryover is shown as Day 1 / Day 2 / Day 3 items still queued at the end of each evening shift. With 9 persistent items over 3 days the continuous floor is 3 items per day, i.e. 15 / 30 / 45 / 60 min per day at 5 / 10 / 15 / 20 min per item; the grid steps of 10 min per day round those up to 30 / 30 / 50 / 60.</p>
        <div class="control" style="margin-bottom:10px;">
          <div class="control-label" id="staffingS007PolicyLabel">Causal triage policy (matrix)</div>
          <div class="preset-row" id="staffingS007PolicyBtns" role="group" aria-labelledby="staffingS007PolicyLabel" style="margin-bottom:0;"></div>
        </div>
        <div class="badge-row" id="staffingS007Baseline" role="group" aria-label="Canonical settlement-007 baseline parity" style="margin-bottom:12px;"></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="settlement-007 72h recovery envelope matrix">
          <table>
            <caption class="sr-only">Carryover per day for each review time and daily capacity, with the minimum zero-carryover capacity highlighted</caption>
            <thead id="staffingS007Head"></thead>
            <tbody id="staffingS007Body"></tbody>
          </table>
        </div>
      </section>
    </main>

    <footer>
      Explorer v8 — Generated deterministically by <code>build_explorer.py</code> from local synthetic repository fixtures. No telemetry, cookies, external scripts, uploads, or network requests.
    </footer>
  </div>

  <script id="explorer-data" type="application/json">{embedded_json}</script>
  <script>
{_BEFORE_ENGINE_JS}
{_AUDIT_ENGINE_JS}
{_AFTER_ENGINE_JS}
}})();
  </script>
</body>
</html>
"""
    return explorer_report_inspector.compact_html(raw_html) + "\n"


def _write_html_file(path: Path | str, html_text: str) -> bytes:
    encoded = html_text.encode("utf-8")
    return safe_outputs.write_atomic_bytes(
        path,
        encoded,
        max_bytes=MAX_HTML_BYTES,
        label="explorer output path",
        create_parents=True,
        fsync=True,
    )


def _read_existing_html_file(path: Path | str) -> bytes | None:
    """Safely read an existing regular non-symlink HTML file with strict non-blocking bounds."""
    if not safe_outputs.validate_parent_dirs(
        path, label="explorer output path", allow_missing=True
    ):
        return None
    target = Path(path)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError("explorer output path is not accessible") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("explorer output path must not be a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(target, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError("explorer output path must be a readable regular file") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("explorer output path must be a regular file")
        chunks: list[bytes] = []
        remaining = MAX_HTML_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        existing = b"".join(chunks)
    finally:
        os.close(descriptor)
    if len(existing) > MAX_HTML_BYTES:
        raise ValueError(f"existing explorer HTML exceeds the {MAX_HTML_BYTES}-byte limit")
    return existing


def main(argv: Sequence[str] | None = None) -> int:
    parser = cli_hygiene.RedactingArgumentParser(description=__doc__, redact_roots=(REPO_ROOT,))
    parser.add_argument(
        "--out",
        default=DEFAULT_OUT_PATH,
        help="Destination HTML file (default: docs/index.html)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify that the target HTML file matches freshly generated bytes exactly",
    )
    args = parser.parse_args(argv)
    display_out = cli_hygiene.redact_cli_text(str(args.out), extra_roots=(REPO_ROOT,))
    try:
        if args.check:
            existing = _read_existing_html_file(args.out)
            if existing is None:
                print(f"explorer check FAILED: missing {display_out}", file=sys.stderr)
                return 1
            rendered_bytes = render_explorer_html().encode("utf-8")
            if existing != rendered_bytes:
                print(
                    f"explorer check FAILED: {display_out} is stale "
                    f"(expected {len(rendered_bytes)} bytes, got {len(existing)} bytes); "
                    "re-run `python3 -B build_explorer.py`",
                    file=sys.stderr,
                )
                return 1
            digest = hashlib.sha256(rendered_bytes).hexdigest()
            print(
                f"explorer check OK: {display_out} ({len(rendered_bytes)} bytes, sha256={digest})"
            )
            return 0
        safe_outputs.preflight_atomic_target(
            args.out, label="explorer output path", create_parents=True
        )
        rendered = render_explorer_html()
        written = _write_html_file(args.out, rendered)
        digest = hashlib.sha256(written).hexdigest()
        print(f"wrote {display_out} ({len(written)} bytes, sha256={digest})")
        return 0
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.error(cli_hygiene.redact_cli_text(str(exc), extra_roots=(REPO_ROOT,)))


if __name__ == "__main__":
    raise SystemExit(main())

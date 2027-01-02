#!/usr/bin/env python3
"""Additive pure-stdlib differential stress-fuzzer & queue-congestion bottleneck harness.

Pure Python standard library (Python 3.9-3.13 compatible, zero third-party
dependencies). Built strictly on public contracts of unmodified pinned
:mod:`audit` plus :mod:`queue_lifecycle`, :mod:`review_triage`,
:mod:`staffing_envelope`, :mod:`explorer_payload`, :mod:`explorer_compaction`,
:mod:`explorer_bundle_oracle`, :mod:`explorer_report_verify`,
:mod:`cli_hygiene`, and :mod:`safe_outputs` without mutating any of the 83
frozen files, any of the 65 pinned JSON files, or ``docs/index.html``.

Capabilities:
1. **Differential DAG & delayed-evidence fuzzer:** generates valid and
   adversarial ``synthetic-aerial-handoffs/1`` DAGs (deep dependency chains up
   to 500 nodes, cyclic-injection rejections verified strictly on ``cyclic``
   ``ValueError``, boundary minutes ``0`` and ``10080``, delayed-evidence
   cascades), verifying ``audit.validate_document``,
   ``queue_lifecycle.analyze_document``, monotonic receipt-latency sweep
   invariants, and exact brute-force minute-by-minute parity.
2. **Payload-packing, compaction, analytical engine & oracle security fuzzer:**
   verifies unconditional canonical idempotence and lossless round-trips on
   :mod:`explorer_payload` (across both ``review_triage`` and ``queue_lifecycle``
   with optional-field omissions, shuffled column orders, and chained aliases),
   compaction stability on :mod:`explorer_compaction`, zero host-path /
   username / control-char / lone-surrogate leaks across both bare and
   suffixed host paths plus ``memoryview`` and over-cap rejections on
   :mod:`cli_hygiene`, :mod:`explorer_bundle_oracle`, and
   :mod:`explorer_report_verify`, differential conservation and comparison
   identity/antisymmetry across all 4 causal policies in :mod:`review_triage`,
   and sweep/frontier/wait-parity/non-auto-clear invariants in
   :mod:`staffing_envelope`. In ``v3``, also fuzzes end-to-end 3-bundle
   provenance pipelines (``artifact_bundle_export`` -> ``artifact_bundle_verify``
   -> ``artifact_bundle_diff`` identity/swap-antisymmetry ->
   ``artifact_bundle_series`` telescoping/reversal-antisymmetry ->
   ``explorer_bundle_oracle`` co-drop verification) and deep O(1)-memory
   ``cli_hygiene`` redaction & O(depth) privacy-pointer checks.
3. **Decoupled stochastic queue-congestion & delayed-evidence bottleneck sweep:**
   holds job count (``n_jobs=14``) and survey completion-delay distribution
   (``U[0, 15]`` min) constant while independently sweeping evidence-upload lag
   (``0/10/25/60`` min) and prerequisite cascade depth (``1/3/6/10``) through
   unmodified :mod:`queue_lifecycle` / :mod:`audit`, enforcing fail-closed
   exact invariance of ``irreversible_violation_scenario_pct`` across evidence
   lag for every cascade depth.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Strictly synthetic offline bookkeeping — never authorizes flight,
robotics, construction, site approval, or closure of any ``BG-001..015`` gate.

Usage:
    python3 -B stress_fuzz_harness.py check
    python3 -B stress_fuzz_harness.py run --dag-count 100000 --congestion-count 50000 --out /tmp/fuzz.json
"""

from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor
import copy
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import sys
import tempfile
import time
from typing import Any, Sequence

import artifact_bundle_diff
import artifact_bundle_export
import artifact_bundle_series
import artifact_bundle_verify
import audit
import cli_hygiene
import explorer_bundle_oracle
import explorer_compaction
import explorer_payload
import explorer_report_verify
import queue_lifecycle
import review_triage
import safe_outputs
import staffing_envelope

SCHEMA = "synthetic-aerial-stress-fuzz/1"
GENERATOR_NAME = "stress_fuzz_harness.py"
GENERATOR_VERSION = "3"
REPO_ROOT = Path(__file__).resolve().parent
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_COUNTEREXAMPLES = 10
MAX_ERRORS = 50
MAX_ERROR_CHARS = 400
MAX_ERROR_TEXT_BYTES = 24 * 1024
MAX_MINUTE = 10_080
AUX_ENGINE_STRIDE = 20
BUNDLE_PIPELINE_STRIDE = 120
RUN_BUNDLE_PIPELINE_DEFAULT_STRIDE = 500
CONGESTION_FIXED_JOBS = 14
CONGESTION_FIXED_SURVEY_LAG_MAX = 15
CONGESTION_LAG_SCALES: tuple[int, ...] = (0, 10, 25, 60)
CONGESTION_CASCADE_DEPTHS: tuple[int, ...] = (1, 3, 6, 10)
CHECK_DAG_COUNT = 100
CHECK_AUX_COUNT = 120
CHECK_CONGESTION_COUNT = 160

FAIL_CLOSED_FLAGS: dict[str, bool] = dict(cli_hygiene.FAIL_CLOSED_FLAGS)

NOTES: tuple[str, ...] = (
    "additive pure-stdlib differential stress-fuzzer and decoupled stochastic queue-congestion harness",
    "preserves all 83 frozen files (82 immutable files + strict_inputs.py) and 65/65 JSON files byte-identical",
    "synthetic offline bookkeeping only; no physical, flight, robot, site, or gate authorization",
    "BG-001..015 remain UNRESOLVED; human review remains required",
)


def _redact_cli_error(text: Any, repo_root: Path | None = None) -> str:
    roots: tuple[Path | None, ...] = (
        (REPO_ROOT,) if (repo_root is None or repo_root == REPO_ROOT) else (repo_root, REPO_ROOT)
    )
    return cli_hygiene.redact_cli_text(text, extra_roots=roots)


def _check_non_negative_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer, got {value!r}")
    return value


def _check_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    return value


def _resolve_workers(workers: int) -> int:
    """Validate and cap worker count consistently across direct and aggregate entrypoints."""
    workers = _check_non_negative_int(workers, "workers")
    cpu_n = os.cpu_count() or 1
    max_workers = max(1, cpu_n * 2)
    return cpu_n if workers == 0 else min(workers, max_workers)


def _finalize_errors(
    errors: Sequence[Any],
    repo_root: Path | None = None,
    *,
    limit: int = MAX_ERRORS,
    max_chars: int = MAX_ERROR_CHARS,
) -> tuple[list[str], bool]:
    return cli_hygiene.finalize_redacted_errors(
        errors,
        extra_roots=(repo_root, REPO_ROOT),
        limit=limit,
        max_chars=max_chars,
        max_text_bytes=MAX_ERROR_TEXT_BYTES,
    )


def _scenario_tag(seed: int) -> int:
    """Bound scenario numeric suffix so scenario IDs always fit audit.identifier's 40-char limit."""
    return abs(int(seed)) % 1_000_000_000


def _record_counterexample(
    samples: list[dict[str, Any]],
    total_ref: list[int],
    kind: str,
    ident: int,
    detail: str,
    *,
    id_key: str = "seed",
) -> None:
    total_ref[0] += 1
    if len(samples) < MAX_COUNTEREXAMPLES:
        sanitized = _redact_cli_error(detail, REPO_ROOT)
        bounded, _ = _finalize_errors([sanitized], REPO_ROOT, limit=1, max_chars=200)
        safe_detail = bounded[0] if bounded else "<redacted>"
        samples.append({"kind": kind, id_key: ident, "detail": safe_detail})


def generate_valid_dag_doc(
    seed: int,
    *,
    num_jobs: int | None = None,
    max_horizon: int = 120,
    deep_chain: bool = False,
    boundary_minutes: bool = False,
) -> dict[str, Any]:
    """Deterministically generate a valid ``synthetic-aerial-handoffs/1`` DAG document."""
    rng = random.Random(seed ^ 0x9E3779B9)
    n = num_jobs if num_jobs is not None else rng.randint(2, 16)
    n = max(1, min(500, n))
    jobs: list[dict[str, Any]] = []
    handoffs: list[dict[str, Any]] = []

    for i in range(n):
        jid = f"job-{i:03d}"
        if boundary_minutes and i == 0:
            ready_m = 0
            due_m = MAX_MINUTE
        elif boundary_minutes and i == n - 1:
            ready_m = MAX_MINUTE - 10
            due_m = MAX_MINUTE
        elif deep_chain:
            ready_m = min(MAX_MINUTE - 10, i * 2)
            due_m = min(MAX_MINUTE, ready_m + rng.randint(5, 25))
        else:
            ready_m = rng.randint(0, max(0, max_horizon - 20))
            due_m = min(MAX_MINUTE, ready_m + rng.randint(5, 35))

        deps: list[str] = []
        if i > 0:
            if deep_chain:
                deps = [f"job-{i - 1:03d}"]
            else:
                k = rng.randint(0, min(3, i))
                if k > 0:
                    chosen = sorted(rng.sample(range(i), k))
                    deps = [f"job-{c:03d}" for c in chosen]

        job: dict[str, Any] = {"id": jid, "ready_minute": ready_m, "due_minute": due_m}
        if deps:
            job["depends_on"] = deps
        jobs.append(job)

        if rng.random() < 0.85:
            if boundary_minutes and i == n - 1:
                comp_m = MAX_MINUTE
            else:
                comp_m = min(MAX_MINUTE, max(ready_m, ready_m + rng.randint(0, 40)))
            ev_rec = rng.random() < 0.80
            ho: dict[str, Any] = {
                "job_id": jid,
                "completed_minute": comp_m,
                "evidence_recorded": ev_rec,
            }
            if ev_rec and rng.random() < 0.60:
                delay = rng.randint(0, 30)
                ho["evidence_minute"] = min(MAX_MINUTE, comp_m + delay)
            handoffs.append(ho)

    return {
        "schema": "synthetic-aerial-handoffs/1",
        "scenarios": [{"id": f"fuzz-{_scenario_tag(seed)}", "jobs": jobs, "handoffs": handoffs}],
    }


def generate_cyclic_dag_doc(seed: int) -> dict[str, Any]:
    """Deterministically generate a cyclic ``synthetic-aerial-handoffs/1`` document that MUST fail validation."""
    rng = random.Random(seed ^ 0x6A09E667)
    n = rng.randint(2, 10)
    jobs: list[dict[str, Any]] = []
    for i in range(n):
        nxt = (i + 1) % n
        jobs.append(
            {
                "id": f"cyc-{i:02d}",
                "ready_minute": i * 5,
                "due_minute": i * 5 + 20,
                "depends_on": [f"cyc-{nxt:02d}"],
            }
        )
    return {
        "schema": "synthetic-aerial-handoffs/1",
        "scenarios": [{"id": f"cyc-{_scenario_tag(seed)}", "jobs": jobs, "handoffs": []}],
    }


def _check_latency_invariants(sweep: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    rows = sweep.get("rows", [])
    if not rows:
        return ["empty latency sweep"]
    prev_extra: int | None = None
    for row in rows:
        extra = int(row["extra_queue_job_minutes_vs_baseline"])
        if prev_extra is not None and extra < prev_extra:
            errs.append(f"non-monotonic extra_queue_job_minutes_vs_baseline: {extra} < {prev_extra}")
        prev_extra = extra
    inv = sweep.get("invariants_verified", {})
    for key in (
        "monotonic_queue_workload",
        "completion_and_delay_invariant",
        "unconfirmed_never_fabricated",
        "order_violation_irreversible",
    ):
        if inv.get(key) is not True:
            errs.append(f"latency sweep invariant {key} != True")
    return errs


def _dag_fuzz_chunk(
    args_tuple: tuple[int, int, int, int, int, int],
) -> dict[str, Any]:
    start_idx, count, seed, brute_force_every, latency_sweep_every, cyclic_ratio = args_tuple
    valid_checked = 0
    cyclic_rejected = 0
    brute_force_checked = 0
    latency_sweeps_checked = 0
    boundary_checked = 0
    deep_chain_checked = 0
    counterexamples: list[dict[str, Any]] = []
    ce_total = [0]

    for offset in range(count):
        i = start_idx + offset
        case_seed = seed + i
        if cyclic_ratio > 0 and (i % cyclic_ratio == cyclic_ratio - 1):
            cyc_doc = generate_cyclic_dag_doc(case_seed)
            try:
                audit.validate_document(cyc_doc)
                _record_counterexample(
                    counterexamples, ce_total, "cyclic_accepted", case_seed, "validate_document accepted cycle"
                )
            except ValueError as exc:
                if "cyclic" in str(exc).lower():
                    cyclic_rejected += 1
                else:
                    _record_counterexample(
                        counterexamples, ce_total, "non_cyclic_error", case_seed, f"ValueError: {exc}"
                    )
            except Exception as exc:
                _record_counterexample(
                    counterexamples, ce_total, "unexpected_exception", case_seed, f"{type(exc).__name__}: {exc}"
                )
            continue

        is_boundary = i % 50 == 1
        is_deep = i % 200 == 2
        if is_deep:
            deep_chain_checked += 1
            doc = generate_valid_dag_doc(case_seed, num_jobs=40, deep_chain=True)
        elif is_boundary:
            boundary_checked += 1
            doc = generate_valid_dag_doc(case_seed, num_jobs=6, boundary_minutes=True)
        else:
            doc = generate_valid_dag_doc(case_seed, max_horizon=90)

        try:
            audit.validate_document(doc)
            do_sweep = (latency_sweep_every > 0) and (i % latency_sweep_every == 0) and (not is_boundary)
            report = queue_lifecycle.analyze_document(
                doc,
                input_name=f"fuzz-{_scenario_tag(case_seed)}.json",
                input_sha256="0" * 64,
                input_bytes=128,
                include_latency_sweep=do_sweep,
                latency_deltas=(0, 5, 15),
            )
            valid_checked += 1

            if int(report["scenarios"][0]["summary"].get("unconfirmed_or_missing_jobs_auto_cleared", 0)) != 0:
                _record_counterexample(
                    counterexamples, ce_total, "auto_cleared_violation", case_seed, "unconfirmed/missing auto-cleared > 0"
                )

            if do_sweep:
                latency_sweeps_checked += 1
                sw_errs = _check_latency_invariants(report["receipt_latency_sweep"])
                if sw_errs:
                    _record_counterexample(
                        counterexamples, ce_total, "latency_invariant", case_seed, "; ".join(sw_errs)
                    )

            do_bf = (
                (brute_force_every > 0)
                and (i % brute_force_every == 0)
                and (not is_boundary)
                and (not is_deep)
                and int(report["scenarios"][0]["horizon_minute"]) <= 120
            )
            if do_bf:
                brute_force_checked += 1
                bf_errs = queue_lifecycle.verify_brute_force_parity(doc, report)
                if bf_errs:
                    _record_counterexample(
                        counterexamples, ce_total, "brute_force_parity", case_seed, bf_errs[0]
                    )
        except Exception as exc:
            _record_counterexample(
                counterexamples, ce_total, "unexpected_exception", case_seed, f"{type(exc).__name__}: {exc}"
            )

    return {
        "valid_dags_checked": valid_checked,
        "cyclic_dags_rejected": cyclic_rejected,
        "brute_force_parity_checked": brute_force_checked,
        "latency_sweeps_checked": latency_sweeps_checked,
        "boundary_0_10080_checked": boundary_checked,
        "deep_chain_checked": deep_chain_checked,
        "total_counterexample_count": ce_total[0],
        "counterexamples": counterexamples,
    }


def run_dag_fuzz(
    count: int,
    *,
    seed: int = 2026,
    brute_force_every: int = 25,
    latency_sweep_every: int = 20,
    cyclic_ratio: int = 10,
    workers: int = 1,
) -> dict[str, Any]:
    """Run ``count`` seeded valid + adversarial DAG differential fuzz cases."""
    count = _check_non_negative_int(count, "count")
    seed = _check_int(seed, "seed")
    brute_force_every = _check_non_negative_int(brute_force_every, "brute_force_every")
    latency_sweep_every = _check_non_negative_int(latency_sweep_every, "latency_sweep_every")
    cyclic_ratio = _check_non_negative_int(cyclic_ratio, "cyclic_ratio")
    workers = _resolve_workers(workers)
    t0 = time.perf_counter()
    if count == 0:
        return {
            "total_cases": 0,
            "valid_dags_checked": 0,
            "cyclic_dags_rejected": 0,
            "brute_force_parity_checked": 0,
            "latency_sweeps_checked": 0,
            "boundary_0_10080_checked": 0,
            "deep_chain_checked": 0,
            "counterexample_count": 0,
            "counterexamples_truncated": False,
            "counterexamples": [],
            "scaling_curve": [],
            "elapsed_s": round(time.perf_counter() - t0, 3),
        }

    if workers > 1 and count >= workers * 4:
        chunk_n = workers * 4
        base_sz, rem = divmod(count, chunk_n)
        tasks: list[tuple[int, int, int, int, int, int]] = []
        pos = 0
        for idx in range(chunk_n):
            sz = base_sz + (1 if idx < rem else 0)
            if sz > 0:
                tasks.append((pos, sz, seed, brute_force_every, latency_sweep_every, cyclic_ratio))
                pos += sz
        with ProcessPoolExecutor(max_workers=workers) as pool:
            parts = list(pool.map(_dag_fuzz_chunk, tasks))
    else:
        parts = [_dag_fuzz_chunk((0, count, seed, brute_force_every, latency_sweep_every, cyclic_ratio))]

    valid_checked = sum(int(p["valid_dags_checked"]) for p in parts)
    cyclic_rejected = sum(int(p["cyclic_dags_rejected"]) for p in parts)
    brute_force_checked = sum(int(p["brute_force_parity_checked"]) for p in parts)
    latency_sweeps_checked = sum(int(p["latency_sweeps_checked"]) for p in parts)
    boundary_checked = sum(int(p["boundary_0_10080_checked"]) for p in parts)
    deep_chain_checked = sum(int(p["deep_chain_checked"]) for p in parts)
    total_ce = sum(int(p["total_counterexample_count"]) for p in parts)
    counterexamples: list[dict[str, Any]] = []
    for p in parts:
        for ce in p["counterexamples"]:
            if len(counterexamples) < MAX_COUNTEREXAMPLES:
                counterexamples.append(ce)

    scaling_rows: list[dict[str, Any]] = []
    for n_nodes in (10, 50, 100, 250, 500):
        s_doc = generate_valid_dag_doc(seed + 900_000 + n_nodes, num_jobs=n_nodes, deep_chain=True)
        ts = time.perf_counter()
        audit.validate_document(s_doc)
        rep = queue_lifecycle.analyze_document(
            s_doc,
            input_name=f"scale-{n_nodes}.json",
            input_sha256="0" * 64,
            input_bytes=256,
            include_latency_sweep=False,
        )
        elapsed_ms = (time.perf_counter() - ts) * 1000.0
        sc0 = rep["scenarios"][0]
        scaling_rows.append(
            {
                "nodes": n_nodes,
                "horizon_minute": int(sc0["horizon_minute"]),
                "critical_minutes_count": int(sc0["summary"]["critical_minute_count"]),
                "peak_queue_size": int(sc0["summary"]["peak_review_queue_depth"]),
                "analyze_ms": round(elapsed_ms, 3),
            }
        )

    return {
        "total_cases": count,
        "valid_dags_checked": valid_checked,
        "cyclic_dags_rejected": cyclic_rejected,
        "brute_force_parity_checked": brute_force_checked,
        "latency_sweeps_checked": latency_sweeps_checked,
        "boundary_0_10080_checked": boundary_checked,
        "deep_chain_checked": deep_chain_checked,
        "counterexample_count": total_ce,
        "counterexamples_truncated": total_ce > len(counterexamples),
        "counterexamples": counterexamples,
        "scaling_curve": scaling_rows,
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }


def _random_explorer_payload(rng: random.Random) -> dict[str, Any]:
    """Build random valid review_triage + queue_lifecycle payloads exercising optional fields, aliases, and column permutations."""
    if rng.random() < 0.65:
        cols = ["job_id", "minute", "priority", "reason"]
        shift_cols = ["shift", "reviewed", "remaining"]
        rows = [
            {"job_id": f"j{k}", "minute": rng.randint(0, 100), "priority": k, "reason": "overdue"}
            for k in range(rng.randint(0, 4))
        ]
        shift = [{"shift": 1, "reviewed": len(rows), "remaining": 0}]
        base_policy: dict[str, Any] = {
            "triage_schedule": rows,
            "shift_reports": shift,
        }
        # Randomly omit optional summary / invariants / policy_comparison objects
        if rng.random() < 0.7:
            base_policy["summary"] = {"total_jobs": len(rows), "reviewed": len(rows)}
        if rng.random() < 0.7:
            base_policy["invariants"] = {"conservation_ok": True, "bounded": True}

        by_pol: dict[str, Any] = {"audit_queue_order": base_policy}
        if rng.random() < 0.5:
            by_pol["irreversible_first"] = "audit_queue_order"
        if rng.random() < 0.35:
            by_pol["earliest_due_first"] = "irreversible_first" if "irreversible_first" in by_pol else "audit_queue_order"

        case_obj: dict[str, Any] = {"id": "case-0", "by_policy": by_pol}
        if rng.random() < 0.75:
            case_obj["policy_comparison"] = {
                name: {"reviewed": len(rows), "rank": idx}
                for idx, name in enumerate(sorted(by_pol.keys()))
            }

        rt: dict[str, Any] = {"cases": [case_obj]}
        if rng.random() < 0.3:
            shuffled = list(cols)
            shuffled_shift = list(shift_cols)
            rng.shuffle(shuffled)
            rng.shuffle(shuffled_shift)
            rt["triage_schedule_columns"] = shuffled
            rt["shift_report_columns"] = shuffled_shift
            base_policy["triage_schedule"] = [[r[c] for c in shuffled] for r in rows]
            base_policy["shift_reports"] = [[r[c] for c in shuffled_shift] for r in shift]
        return {"review_triage": rt}

    # Exercise queue_lifecycle packing (including optional summary and shuffled column headers)
    jl_cols = ["job_id", "queued_minutes", "status"]
    ds_cols = ["minute", "depth"]
    sw_cols = ["delta", "extra_minutes"]
    jls = [{"job_id": f"q{k}", "queued_minutes": rng.randint(0, 50), "status": "confirmed_on_time"} for k in range(rng.randint(0, 3))]
    dsteps = [{"minute": k * 5, "depth": rng.randint(0, 3)} for k in range(rng.randint(0, 3))]
    srows = [{"delta": d, "extra_minutes": d * 2} for d in (0, 5, 10)]
    sc: dict[str, Any] = {
        "scenario": "sc-0",
        "job_lifecycles": jls,
        "depth_steps": dsteps,
    }
    if rng.random() < 0.75:
        sc["summary"] = {"job_count": len(jls), "peak_review_queue_depth": 1}
    fx: dict[str, Any] = {
        "id": "fx-0",
        "scenarios": [sc],
        "sweeps": {"all_recorded": {"rows": srows}},
    }
    ql: dict[str, Any] = {"fixtures": [fx]}
    if rng.random() < 0.3:
        s_jl, s_ds, s_sw = list(jl_cols), list(ds_cols), list(sw_cols)
        rng.shuffle(s_jl)
        rng.shuffle(s_ds)
        rng.shuffle(s_sw)
        ql["job_lifecycle_columns"] = s_jl
        ql["depth_step_columns"] = s_ds
        ql["sweep_row_columns"] = s_sw
        sc["job_lifecycles"] = [[r[c] for c in s_jl] for r in jls]
        sc["depth_steps"] = [[r[c] for c in s_ds] for r in dsteps]
        fx["sweeps"]["all_recorded"]["rows"] = [[r[c] for c in s_sw] for r in srows]
    return {"queue_lifecycle": ql}


def _check_review_triage_fuzz_case(
    index: int, engine_ord: int, seed: int, rng: random.Random
) -> list[str]:
    """Differential & conservation fuzz check on review_triage across all 4 causal policies."""
    errs: list[str] = []
    doc_a = generate_valid_dag_doc(
        seed + 100_000 + index, num_jobs=rng.randint(3, 8), max_horizon=80
    )
    doc_b = generate_valid_dag_doc(
        seed + 200_000 + index, num_jobs=rng.randint(3, 8), max_horizon=80
    )
    # Exercise both shared-scenario and added/removed-scenario differential comparisons.
    if engine_ord % 2 == 0:
        doc_a["scenarios"][0]["id"] = "fuzz-shared"
        doc_b["scenarios"][0]["id"] = "fuzz-shared"

    rate = rng.choice((5, 10, 15))
    mode = engine_ord % 3
    if mode == 0:
        shifts: list[tuple[str, int, int]] = []
    elif mode == 1:
        start = rng.randint(10, 50)
        dur = rng.randint(10, 30)
        shifts = [("shift-1", start, start + dur)]
    else:
        s1 = rng.randint(10, 40)
        d1 = rng.randint(10, 25)
        gap = rng.randint(5, 15)
        d2 = rng.randint(10, 25)
        shifts = [("shift-1", s1, s1 + d1), ("shift-2", s1 + d1 + gap, s1 + d1 + gap + d2)]

    total_declared_cap = sum(end - start for _, start, end in shifts)
    base_pol_cmp: dict[str, Any] | None = None

    for pol in review_triage.POLICIES:
        rep = review_triage.simulate_review_triage(
            doc_a,
            shifts=shifts,
            review_minutes_per_item=rate,
            policy=pol,
            include_policy_comparison=(pol == review_triage.POLICIES[0]),
            input_name=f"triage-fuzz-{index}.json",
        )
        summ = rep["summary"]
        inv = rep["invariants"]
        if int(summ["audit_auto_cleared_count"]) != 0:
            errs.append(f"{pol}: audit_auto_cleared_count={summ['audit_auto_cleared_count']} != 0")
        for inv_key in (
            "conservation_jobs_exact",
            "conservation_shift_minutes_exact",
            "all_triage_within_declared_shifts",
            "no_overlapping_triage_slots",
            "zero_future_peeking_causal_policy",
        ):
            if inv.get(inv_key) is not True:
                errs.append(f"{pol}: invariant {inv_key} != True")
        if inv.get("software_auto_clears_unconfirmed_or_overdue") is not False:
            errs.append(f"{pol}: software_auto_clears_unconfirmed_or_overdue != False")

        tp = int(summ["triaged_persistent_count"])
        tt = int(summ["triaged_transient_churn_count"])
        up = int(summ["untriaged_persistent_count"])
        oc = int(summ["organically_cleared_without_triage_count"])
        eq = int(summ["ever_queued_job_count"])
        nq = int(summ["never_queued_job_count"])
        tj = int(summ["total_jobs"])
        if tp + tt + up + oc != eq or eq + nq != tj:
            errs.append(f"{pol}: job-count conservation failed")
        t_min = int(summ["total_triage_minutes"])
        idle_min = int(summ["idle_shift_minutes"])
        cap_min = int(summ["total_shift_capacity_minutes"])
        if t_min < 0 or idle_min < 0 or cap_min != total_declared_cap or t_min + idle_min != cap_min:
            errs.append(f"{pol}: shift-minute conservation failed")
        max_w = summ["max_wait_minutes"]
        mean_w = summ["mean_wait_minutes"]
        if max_w is not None and (type(max_w) is not int or max_w < 0):
            errs.append(f"{pol}: invalid max_wait_minutes={max_w!r}")
        if mean_w is not None and (
            isinstance(mean_w, bool)
            or not isinstance(mean_w, (int, float))
            or not math.isfinite(float(mean_w))
            or float(mean_w) < 0.0
        ):
            errs.append(f"{pol}: invalid mean_wait_minutes={mean_w!r}")
        if pol == review_triage.POLICIES[0]:
            base_pol_cmp = rep.get("policy_comparison")
            if not isinstance(base_pol_cmp, dict) or set(base_pol_cmp.keys()) != set(review_triage.POLICIES):
                errs.append(f"{pol}: policy_comparison missing or incomplete")
                base_pol_cmp = None
        if isinstance(base_pol_cmp, dict):
            cmp_row = base_pol_cmp.get(pol)
            if (
                not isinstance(cmp_row, dict)
                or cmp_row.get("triaged_persistent_count") != tp
                or cmp_row.get("untriaged_persistent_count") != up
                or cmp_row.get("total_triage_minutes") != t_min
            ):
                errs.append(f"{pol}: policy_comparison mismatch vs direct run")

    # Exact self-diff identity: compare_handoff_documents(a, a) must have non-empty zero deltas.
    cmp_aa = review_triage.compare_handoff_documents(doc_a, doc_a)
    if int(cmp_aa["changed_job_count"]) != 0:
        errs.append(f"self-diff changed_job_count={cmp_aa['changed_job_count']} != 0")
    aa_deltas = cmp_aa.get("document_deltas", {}).get("deltas")
    if not isinstance(aa_deltas, dict) or not aa_deltas:
        errs.append("self-diff document_deltas.deltas missing or empty")
    else:
        for k, v in aa_deltas.items():
            if k == "dwell_by_reason":
                if not isinstance(v, dict) or not v or any(int(rv) != 0 for rv in v.values()):
                    errs.append(f"self-diff invalid/nonzero dwell_by_reason: {v}")
            elif int(v) != 0:
                errs.append(f"self-diff nonzero delta {k}={v}")

    # Exact antisymmetry: compare(a, b) == -compare(b, a) with exact key and scenario-set equality.
    cmp_ab = review_triage.compare_handoff_documents(doc_a, doc_b)
    cmp_ba = review_triage.compare_handoff_documents(doc_b, doc_a)
    if int(cmp_ab["common_horizon_minute"]) != int(cmp_ba["common_horizon_minute"]):
        errs.append("antisymmetry common_horizon_minute mismatch")
    if int(cmp_ab["changed_job_count"]) != int(cmp_ba["changed_job_count"]):
        errs.append("antisymmetry changed_job_count mismatch")
    d_ab = cmp_ab.get("document_deltas", {}).get("deltas")
    d_ba = cmp_ba.get("document_deltas", {}).get("deltas")
    if not isinstance(d_ab, dict) or not isinstance(d_ba, dict) or not d_ab or set(d_ab.keys()) != set(d_ba.keys()):
        errs.append("antisymmetry document_deltas.deltas missing, empty, or key mismatch")
    else:
        for k, v in d_ab.items():
            if k == "dwell_by_reason":
                other_dwell = d_ba[k]
                if not isinstance(v, dict) or not isinstance(other_dwell, dict) or not v or set(v.keys()) != set(other_dwell.keys()):
                    errs.append("antisymmetry dwell_by_reason missing, empty, or key mismatch")
                else:
                    for r, rv in v.items():
                        if int(other_dwell[r]) != -int(rv):
                            errs.append(f"antisymmetry dwell_by_reason[{r}] mismatch")
            elif int(d_ba[k]) != -int(v):
                errs.append(f"antisymmetry document delta {k} mismatch")

    sc_rows_ab = cmp_ab.get("scenario_comparisons")
    sc_rows_ba = cmp_ba.get("scenario_comparisons")
    if not isinstance(sc_rows_ab, list) or not isinstance(sc_rows_ba, list) or not sc_rows_ab or len(sc_rows_ab) != len(sc_rows_ba):
        errs.append("antisymmetry scenario_comparisons missing, empty, or length mismatch")
    else:
        sc_ab = {row["scenario_id"]: row["deltas"] for row in sc_rows_ab}
        sc_ba = {row["scenario_id"]: row["deltas"] for row in sc_rows_ba}
        if set(sc_ab.keys()) != set(sc_ba.keys()) or len(sc_ab) != len(sc_rows_ab):
            errs.append("antisymmetry scenario_id set mismatch or duplicate scenario_id")
        else:
            for sid, deltas_ab in sc_ab.items():
                other = sc_ba[sid]
                if not isinstance(deltas_ab, dict) or not isinstance(other, dict) or not deltas_ab or set(deltas_ab.keys()) != set(other.keys()):
                    errs.append(f"antisymmetry scenario {sid} deltas missing, empty, or key mismatch")
                    continue
                for k, v in deltas_ab.items():
                    if k == "dwell_by_reason":
                        other_dwell = other[k]
                        if not isinstance(v, dict) or not isinstance(other_dwell, dict) or not v or set(v.keys()) != set(other_dwell.keys()):
                            errs.append(f"antisymmetry scenario {sid} dwell_by_reason missing/key mismatch")
                        else:
                            for r, rv in v.items():
                                if int(other_dwell[r]) != -int(rv):
                                    errs.append(f"antisymmetry scenario {sid} dwell[{r}] mismatch")
                    elif int(other[k]) != -int(v):
                        errs.append(f"antisymmetry scenario {sid} delta {k} mismatch")
    return errs


def _check_staffing_envelope_fuzz_case(
    index: int, engine_ord: int, seed: int, rng: random.Random
) -> list[str]:
    """Sweep, frontier, non-auto-clear, wait-parity, and SLA-feasibility check on staffing_envelope."""
    errs: list[str] = []
    sdoc = generate_valid_dag_doc(
        seed + 300_000 + index, num_jobs=rng.randint(3, 6), max_horizon=60
    )
    early_start = 15
    base_ss = queue_lifecycle.compute_steady_state_minute(sdoc)
    steady_start = max(base_ss + 10, early_start + 15)
    shift_starts = (early_start, steady_start)
    shift_durations = (10, 20, 40)
    review_minutes = (10,)
    receipt_deltas = (0, 5)
    sla_max_wait = rng.choice((15, 30, 60))

    env_rep = staffing_envelope.sweep_document(
        sdoc,
        shift_starts=shift_starts,
        shift_durations=shift_durations,
        review_minutes=review_minutes,
        receipt_deltas=receipt_deltas,
        sla_max_wait=sla_max_wait,
        policies=review_triage.POLICIES,
        input_name=f"staffing-fuzz-{index}.json",
    )
    if int(env_rep["summary"]["audit_py_auto_cleared_total"]) != 0:
        errs.append("audit_py_auto_cleared_total != 0")
    inv = env_rep["invariants"]
    if inv.get("all_cells_zero_audit_py_auto_clear") is not True:
        errs.append("all_cells_zero_audit_py_auto_clear != True")
    if inv.get("all_cells_four_way_job_conservation_exact") is not True:
        errs.append("all_cells_four_way_job_conservation_exact != True")

    expected_cells = (
        len(receipt_deltas)
        * len(review_minutes)
        * len(shift_starts)
        * len(shift_durations)
        * len(review_triage.POLICIES)
    )
    expected_frontiers = len(receipt_deltas) * len(review_minutes) * len(review_triage.POLICIES)
    cells = env_rep["document"].get("cells")
    if not isinstance(cells, list) or len(cells) != expected_cells:
        errs.append(f"expected {expected_cells} cells, got {len(cells) if isinstance(cells, list) else type(cells).__name__}")
        return errs
    cell_map: dict[tuple[int, int, int, int, str], dict[str, Any]] = {}
    for c in cells:
        key = (
            int(c["receipt_delta"]),
            int(c["review_minutes_per_item"]),
            int(c["shift_start"]),
            int(c["shift_duration"]),
            str(c["policy"]),
        )
        if key in cell_map:
            errs.append(f"duplicate staffing cell {key}")
        cell_map[key] = c
        if int(c["audit_py_auto_cleared_count"]) != 0:
            errs.append(f"cell {key}: audit_py_auto_cleared_count != 0")
        if c.get("conservation_jobs_exact") is not True:
            errs.append(f"cell {key}: conservation_jobs_exact != True")
        up = int(c["untriaged_persistent_count"])
        tm = int(c["total_triage_minutes"])
        dur = int(c["shift_duration"])
        util = float(c["shift_utilization_ratio"])
        mw = c["max_triage_wait_minutes"]
        if up < 0 or tm < 0 or tm > dur or not (0.0 <= util <= 1.0):
            errs.append(f"cell {key}: wait/backlog/utilization out of bounds")
        if mw is not None and (type(mw) is not int or mw < 0):
            errs.append(f"cell {key}: invalid max_triage_wait_minutes={mw!r}")
        if up > 0 and (mw is not None or c["sla_satisfied"] is not False):
            errs.append(f"cell {key}: untriaged persistent > 0 must have null wait and sla=False")
        if c["sla_satisfied"] is True and (up != 0 or mw is None or mw > sla_max_wait):
            errs.append(f"cell {key}: sla_satisfied=True violates bounds")
    if len(cell_map) != expected_cells:
        errs.append(f"expected {expected_cells} distinct cells, got {len(cell_map)}")
        return errs

    max_ss = int(env_rep["parameters"]["max_steady_state_minute"])
    frontiers = env_rep["document"].get("frontiers")
    if not isinstance(frontiers, list) or len(frontiers) != expected_frontiers:
        errs.append(f"expected {expected_frontiers} frontiers, got {len(frontiers) if isinstance(frontiers, list) else type(frontiers).__name__}")
        return errs
    seen_frontiers: set[tuple[int, int, str]] = set()
    for frontier in frontiers:
        delta = int(frontier["receipt_delta"])
        rate = int(frontier["review_minutes_per_item"])
        pol = str(frontier["policy"])
        fkey = (delta, rate, pol)
        if fkey in seen_frontiers:
            errs.append(f"duplicate frontier {fkey}")
        seen_frontiers.add(fkey)
        graham_wait_pairs = {
            (int(g["shift_start"]), int(g["dur_small"]), int(g["dur_large"]))
            for g in frontier["graham_anomalies"]
            if "max_triage_wait_minutes" in g["metrics_worsened"]
        }
        for start in shift_starts:
            row = [cell_map[(delta, rate, start, dur, pol)] for dur in shift_durations]
            exp_zero = next(
                (int(c["shift_duration"]) for c in row if int(c["untriaged_persistent_count"]) == 0),
                None,
            )
            exp_sla = next(
                (int(c["shift_duration"]) for c in row if c["sla_satisfied"] is True),
                None,
            )
            if frontier["min_shift_duration_for_zero_carryover_by_start"].get(str(start)) != exp_zero:
                errs.append(f"frontier zero-carryover mismatch at delta={delta} pol={pol} start={start}")
            if frontier["min_shift_duration_for_sla_by_start"].get(str(start)) != exp_sla:
                errs.append(f"frontier sla mismatch at delta={delta} pol={pol} start={start}")

            for idx in range(len(row) - 1):
                c_small, c_large = row[idx], row[idx + 1]
                # Extending shift duration can never increase untriaged persistent backlog.
                if int(c_large["untriaged_persistent_count"]) > int(c_small["untriaged_persistent_count"]):
                    errs.append(f"backlog degraded on duration extension at delta={delta} pol={pol} start={start}")
                # Any SLA degradation as duration grows must be an explicitly surfaced wait Graham anomaly,
                # and at post-steady-state starts (zero transient churn) SLA must be strictly non-degrading.
                sla_degraded = (c_small["sla_satisfied"] is True) and (c_large["sla_satisfied"] is False)
                if start >= max_ss:
                    if int(c_small["triaged_transient_churn_count"]) != 0 or int(c_large["triaged_transient_churn_count"]) != 0:
                        errs.append(f"post-steady-state start={start} produced transient churn")
                    if sla_degraded:
                        errs.append(f"post-steady-state SLA degraded at delta={delta} pol={pol} start={start}")
                elif sla_degraded and (
                    start,
                    int(c_small["shift_duration"]),
                    int(c_large["shift_duration"]),
                ) not in graham_wait_pairs:
                    errs.append(f"undocumented SLA degradation at delta={delta} pol={pol} start={start}")

    # Cross-verify minute-by-minute wait times against unmodified audit.py on every other invocation.
    if engine_ord % 2 == 0:
        bf_errs = staffing_envelope.verify_wait_times_against_audit(
            sdoc,
            shift_start=early_start,
            shift_duration=20,
            review_minutes_per_item=10,
            policy=review_triage.POLICIES[(engine_ord // 2) % len(review_triage.POLICIES)],
            horizon=int(env_rep["parameters"]["horizon_minute"]),
        )
        errs.extend(bf_errs)
    return errs


def _check_verify_vs_oracle_case(
    label: str,
    res_erv: dict[str, Any],
    res_ora: dict[str, Any],
    *,
    require_unsafe_io: bool,
    raw_name_no_surr: str,
    secret_tok: str,
    err_secret_tok: str,
) -> list[str]:
    """Uniform fail-closed parity and leak check for explorer_report_verify vs oracle."""
    errs: list[str] = []
    if res_erv.get("valid") is not False or res_ora.get("valid") is not False:
        errs.append(f"{label}: adversarial bundle unexpectedly passed validation")
    erv_unsafe = bool(res_erv.get("unsafe_io"))
    ora_unsafe = bool(res_ora.get("unsafe_io"))
    if require_unsafe_io and (res_erv.get("unsafe_io") is not True or res_ora.get("unsafe_io") is not True):
        errs.append(f"{label}: expected unsafe_io=True on both verifier and oracle")
    elif erv_unsafe != ora_unsafe:
        errs.append(f"{label}: unsafe_io parity mismatch (erv={erv_unsafe}, ora={ora_unsafe})")

    erv_art_names = [a.get("name") for a in res_erv.get("artifacts", [])]
    ora_art_names = [a.get("name") for a in res_ora.get("artifacts", [])]
    if erv_art_names != ora_art_names:
        errs.append(
            f"{label}: artifact display-name parity mismatch "
            f"(erv_count={len(erv_art_names)}, ora_count={len(ora_art_names)})"
        )
    err_blob = json.dumps(res_erv.get("errors", []), ensure_ascii=False)
    art_blob = json.dumps(res_erv.get("artifacts", []), ensure_ascii=False)
    blob = err_blob + "\n" + art_blob
    if (
        cli_hygiene.find_host_path_leak(blob) is not None
        or cli_hygiene.has_surrogates(blob)
        or (secret_tok and secret_tok in art_blob.lower())
        or (err_secret_tok and err_secret_tok in err_blob.lower())
        or ("proj" in raw_name_no_surr.lower() and "proj" in blob.lower())
    ):
        errs.append(f"{label}: leaked host path, surrogate, or secret token")
    for nm in erv_art_names:
        if isinstance(nm, str) and cli_hygiene.strip_control_chars(nm) != nm:
            errs.append(f"{label}: artifact display name retained control characters")
            break
    return errs


def _check_report_verify_fuzz_case(
    engine_ord: int,
    raw_name_no_surr: str,
    raw_name_with_surr: str,
    secret_tok: str,
    get_oversized_bytes: Any,
) -> list[str]:
    """Adversarial parity & leak-resistance fuzz check on explorer_report_verify vs oracle."""
    errs: list[str] = []
    # Diagnostic labels legitimately name the pattern ("host workspace path");
    # usernames/project tokens must never appear anywhere, and "workspace" must never appear in artifact names.
    err_secret_tok = "" if secret_tok == ("work" + "space") else secret_tok

    # 1. Top-level memoryview must fail closed (UsageError in CLI module, usage_error in oracle).
    try:
        explorer_report_verify.verify_report_bundle_bytes(memoryview(b"abc"))  # type: ignore[arg-type]
        errs.append("verify_report_bundle_bytes accepted top-level memoryview")
    except explorer_report_verify.UsageError as exc:
        msg = str(exc)
        if cli_hygiene.has_surrogates(msg) or cli_hygiene.find_host_path_leak(msg) is not None:
            errs.append("memoryview UsageError leaked surrogate or host path")

    # 2. Item-level lone UTF-16 surrogate in name must fail closed cleanly with zero leaks.
    try:
        explorer_report_verify.verify_report_bundle_bytes([(raw_name_with_surr, b"{}")])
        errs.append("verify_report_bundle_bytes accepted lone-surrogate item name")
    except explorer_report_verify.UsageError as exc:
        msg = str(exc)
        if (
            cli_hygiene.has_surrogates(msg)
            or cli_hygiene.find_host_path_leak(msg) is not None
            or (secret_tok and secret_tok in msg.lower())
        ):
            errs.append("surrogate-name UsageError leaked surrogate, host path, or secret token")

    # 3. Adversarial host-path/username/control-char name + adversarial JSON body parity with oracle.
    body_sample = raw_name_no_surr if (engine_ord % 2 != 0) else cli_hygiene.strip_control_chars(raw_name_no_surr)
    adv_payload = json.dumps(
        {"schema": explorer_report_verify.SCHEMA_HANDOFFS, "bad": body_sample},
        ensure_ascii=False,
    ).encode("utf-8")
    errs.extend(
        _check_verify_vs_oracle_case(
            "adversarial_body",
            explorer_report_verify.verify_report_bundle_bytes([(raw_name_no_surr, adv_payload)]),
            explorer_bundle_oracle.verify_v8_bundle_bytes([(raw_name_no_surr, adv_payload)]),
            require_unsafe_io=False,
            raw_name_no_surr=raw_name_no_surr,
            secret_tok=secret_tok,
            err_secret_tok=err_secret_tok,
        )
    )

    # 4. Item-level memoryview payload parity + leak/display-name hygiene.
    errs.extend(
        _check_verify_vs_oracle_case(
            "item_memoryview",
            explorer_report_verify.verify_report_bundle_bytes(
                [(raw_name_no_surr, memoryview(b"{}"))]  # type: ignore[list-item]
            ),
            explorer_bundle_oracle.verify_v8_bundle_bytes(
                [(raw_name_no_surr, memoryview(b"{}"))]  # type: ignore[list-item]
            ),
            require_unsafe_io=True,
            raw_name_no_surr=raw_name_no_surr,
            secret_tok=secret_tok,
            err_secret_tok=err_secret_tok,
        )
    )

    # 5. Over-cap bundle & artifact size parity with zero leaks.
    errs.extend(
        _check_verify_vs_oracle_case(
            "over_max_bundle_bytes",
            explorer_report_verify.verify_report_bundle_bytes(
                [(raw_name_no_surr, b"{}")],
                handoffs_sha256="0" * 64,
                handoffs_bytes=explorer_report_verify.MAX_BUNDLE_BYTES + 1,
            ),
            explorer_bundle_oracle.verify_v8_bundle_bytes(
                [(raw_name_no_surr, b"{}")],
                handoffs_sha256="0" * 64,
                handoffs_bytes=explorer_bundle_oracle.MAX_BUNDLE_BYTES + 1,
            ),
            require_unsafe_io=True,
            raw_name_no_surr=raw_name_no_surr,
            secret_tok=secret_tok,
            err_secret_tok=err_secret_tok,
        )
    )

    if engine_ord % 2 == 0:
        oversized = get_oversized_bytes()
        errs.extend(
            _check_verify_vs_oracle_case(
                "over_max_artifact_bytes",
                explorer_report_verify.verify_report_bundle_bytes([(raw_name_no_surr, oversized)]),
                explorer_bundle_oracle.verify_v8_bundle_bytes([(raw_name_no_surr, oversized)]),
                require_unsafe_io=True,
                raw_name_no_surr=raw_name_no_surr,
                secret_tok=secret_tok,
                err_secret_tok=err_secret_tok,
            )
        )
    return errs


def _check_bundle_pipeline_fuzz_case(case_ord: int, seed: int) -> list[str]:
    """Fuzz export -> replay verify -> swap-antisymmetric diff -> 3-bundle telescoping series."""
    errs: list[str] = []
    rng = random.Random((seed ^ 0x9E3779B9) + case_ord * 131)
    n_jobs = rng.randint(4, 6)
    base_jobs: list[dict[str, Any]] = []
    base_handoffs: list[dict[str, Any]] = []
    for j in range(n_jobs):
        jid = f"b{case_ord}j{j}"
        ready_m = j * 10
        due_m = ready_m + 20
        job: dict[str, Any] = {"id": jid, "ready_minute": ready_m, "due_minute": due_m}
        if j > 0 and rng.random() < 0.65:
            job["depends_on"] = [f"b{case_ord}j{j - 1}"]
        base_jobs.append(job)
        comp_m = ready_m + rng.randint(5, 24)
        ev_rec = rng.random() < 0.85
        ho: dict[str, Any] = {
            "job_id": jid,
            "completed_minute": comp_m,
            "evidence_recorded": ev_rec,
        }
        if ev_rec and rng.random() < 0.5:
            ho["evidence_minute"] = comp_m + rng.randint(1, 18)
        base_handoffs.append(ho)

    # Create 3 mutated campaign snapshots (s0 -> s1 delay spike -> s2 partial recovery)
    docs: list[dict[str, Any]] = []
    for snap in range(3):
        hos = copy.deepcopy(base_handoffs)
        if snap == 1:
            for ho in hos:
                if ho["evidence_recorded"]:
                    ho["evidence_minute"] = min(
                        MAX_MINUTE,
                        int(ho.get("evidence_minute", ho["completed_minute"])) + rng.randint(5, 20),
                    )
        elif snap == 2:
            for ho in hos:
                ho["evidence_recorded"] = True
                ho["evidence_minute"] = min(MAX_MINUTE, int(ho["completed_minute"]) + rng.randint(0, 4))
        docs.append(
            {
                "schema": "synthetic-aerial-handoffs/1",
                "scenarios": [{"id": f"pipe-{case_ord}", "jobs": base_jobs, "handoffs": hos}],
            }
        )

    has_env_tmp = any(os.environ.get(v) for v in ("TMPDIR", "TEMP", "TMP"))
    tmp_base: str | None = None
    if (
        not has_env_tmp
        and not os.path.islink("/dev/shm")
        and os.path.isdir("/dev/shm")
        and os.access("/dev/shm", os.W_OK)
    ):
        try:
            st_vfs = os.statvfs("/dev/shm")
            if st_vfs.f_bavail * st_vfs.f_frsize >= 16 * 1024 * 1024:
                tmp_base = "/dev/shm"
        except OSError:
            tmp_base = None
    try:
        td_ctx = tempfile.TemporaryDirectory(prefix="aws_fuzz_pipe_", dir=tmp_base)
    except OSError:
        td_ctx = tempfile.TemporaryDirectory(prefix="aws_fuzz_pipe_")
    with td_ctx as td:
        root_tmp = Path(td).resolve()
        b_dirs: list[Path] = []
        exp0_reports: list[Path] = []
        exp0_handoffs: Path | None = None
        for snap, doc in enumerate(docs):
            h_path = root_tmp / f"handoffs-s{snap}.json"
            h_path.write_bytes(cli_hygiene.canonical_json_bytes(doc))
            out_dir = root_tmp / f"bundle-s{snap}"
            exp = artifact_bundle_export.export_bundle(
                handoffs_path=h_path,
                out_dir=out_dir,
                include_handoffs=True,
                create_parents=True,
                receipt_out=None,
                shifts=(("shift-01", 40, 60),),
                envelope_shift_starts=(40,),
                envelope_shift_durations=(20,),
                envelope_review_minutes=(10,),
                envelope_receipt_deltas=(0,),
                envelope_policies=("audit_queue_order",),
                repo_root=REPO_ROOT,
            )
            if not exp.get("self_verification", {}).get("valid"):
                errs.append(f"case_ord={case_ord} s{snap}: export self_verification failed")
            if cli_hygiene.contains_float(exp):
                errs.append(f"case_ord={case_ord} s{snap}: export receipt contained float")
            if snap == 0:
                exp0_reports = [
                    out_dir / f["name"]
                    for f in exp.get("bundle", {}).get("files", ())
                    if f.get("role") == "report"
                ]
                copied_name = exp.get("inputs", {}).get("handoffs", {}).get("copied_as") or h_path.name
                exp0_handoffs = out_dir / copied_name
            b_dirs.append(out_dir)

        ver = artifact_bundle_verify.verify_bundle(
            artifact_paths=exp0_reports,
            handoffs_path=exp0_handoffs,
            replay=False,
            check_generator_sha256=True,
            repo_root=REPO_ROOT,
        )
        if not ver.get("valid"):
            errs.append(f"case_ord={case_ord}: verify_bundle failed on exported s0 ({ver.get('errors', [])[:1]})")
        if cli_hygiene.contains_float(ver):
            errs.append(f"case_ord={case_ord}: verify_bundle output contained float")

        diff_aa = artifact_bundle_diff.diff_bundles(
            before_dir=b_dirs[0],
            after_dir=b_dirs[0],
            replay=False,
            check_generator_sha256=True,
            repo_root=REPO_ROOT,
        )
        if (
            not diff_aa.get("valid")
            or diff_aa.get("diff", {}).get("identical") is not True
            or diff_aa.get("summary", {}).get("regression_count") != 0
            or diff_aa.get("summary", {}).get("improvement_count") != 0
        ):
            errs.append(f"case_ord={case_ord}: diff_bundles(s0, s0) identity failed")

        diff_ab = artifact_bundle_diff.diff_bundles(
            before_dir=b_dirs[0],
            after_dir=b_dirs[1],
            replay=True,
            check_generator_sha256=True,
            repo_root=REPO_ROOT,
        )
        diff_ba = artifact_bundle_diff.diff_bundles(
            before_dir=b_dirs[1],
            after_dir=b_dirs[0],
            replay=False,
            check_generator_sha256=True,
            repo_root=REPO_ROOT,
        )
        if not diff_ab.get("valid") or not diff_ba.get("valid"):
            errs.append(f"case_ord={case_ord}: diff_bundles failed on s0<->s1")
        if cli_hygiene.contains_float(diff_ab) or cli_hygiene.contains_float(diff_ba):
            errs.append(f"case_ord={case_ord}: diff_bundles output contained float")
        ab_reg = diff_ab.get("summary", {}).get("regression_count")
        ab_imp = diff_ab.get("summary", {}).get("improvement_count")
        ba_reg = diff_ba.get("summary", {}).get("regression_count")
        ba_imp = diff_ba.get("summary", {}).get("improvement_count")
        if ab_reg != ba_imp or ab_imp != ba_reg:
            errs.append(
                f"case_ord={case_ord}: diff_bundles swap antisymmetry violated "
                f"(ab={ab_reg}/{ab_imp}, ba={ba_reg}/{ba_imp})"
            )

        ser = artifact_bundle_series.analyze_series(
            [("s0", b_dirs[0]), ("s1", b_dirs[1]), ("s2", b_dirs[2])],
            replay=True,
            check_generator_sha256=True,
            repo_root=REPO_ROOT,
        )
        ser_rev = artifact_bundle_series.analyze_series(
            [("s2", b_dirs[2]), ("s1", b_dirs[1]), ("s0", b_dirs[0])],
            replay=False,
            check_generator_sha256=True,
            repo_root=REPO_ROOT,
        )
        if not ser.get("valid") or not ser_rev.get("valid"):
            errs.append(f"case_ord={case_ord}: analyze_series failed on s0->s1->s2")
        if cli_hygiene.contains_float(ser) or cli_hygiene.contains_float(ser_rev):
            errs.append(f"case_ord={case_ord}: analyze_series output contained float")
        ta = ser.get("series", {}).get("telescoping_audit", {})
        if ta.get("all_exact") is not True or ta.get("mismatch_count") != 0:
            errs.append(f"case_ord={case_ord}: analyze_series telescoping failed: {ta}")
        fwd_net = ser.get("series", {}).get("net", {}).get("summary", {})
        rev_net = ser_rev.get("series", {}).get("net", {}).get("summary", {})
        fwd_reg = fwd_net.get("regression_count")
        fwd_imp = fwd_net.get("improvement_count")
        rev_reg = rev_net.get("regression_count")
        rev_imp = rev_net.get("improvement_count")
        if (
            not all(type(v) is int for v in (fwd_reg, fwd_imp, rev_reg, rev_imp))
            or fwd_reg != rev_imp
            or fwd_imp != rev_reg
        ):
            errs.append(
                f"case_ord={case_ord}: analyze_series reversal antisymmetry violated "
                f"(fwd={fwd_reg}/{fwd_imp}, rev={rev_reg}/{rev_imp})"
            )
        ser_bytes = cli_hygiene.canonical_json_bytes(ser)
        ser_leak = cli_hygiene.find_host_path_leak(ser_bytes.decode("utf-8"))
        if ser_leak is not None:
            errs.append(f"case_ord={case_ord}: analyze_series output leaked {ser_leak}")
        # Cross-check exported diff + series directly through explorer_bundle_oracle
        diff_bytes = cli_hygiene.canonical_json_bytes(diff_ab)
        o_res = explorer_bundle_oracle.verify_v8_bundle_bytes(
            [("diff.json", diff_bytes), ("series.json", ser_bytes)]
        )
        if not o_res.get("valid"):
            errs.append(f"case_ord={case_ord}: oracle rejected diff+series co-drop: {o_res.get('errors', [])[:2]}")
    return errs


def _bundle_pipeline_worker(task: tuple[int, int, int]) -> tuple[int, int, list[str], str | None]:
    """Top-level worker wrapper for deterministic multi-core bundle pipeline fuzzing."""
    idx, case_ord, seed = task
    try:
        return idx, case_ord, _check_bundle_pipeline_fuzz_case(case_ord, seed), None
    except Exception as exc:
        return idx, case_ord, [], f"case_ord={case_ord} {type(exc).__name__}: {exc}"


def _check_cli_hygiene_deep_fuzz_case(rng: random.Random) -> list[str]:
    """Fuzz O(1)-memory CLI host-path redaction and O(depth) lazy privacy-key pointers."""
    errs: list[str] = []
    ctrl = rng.choice(["\t", "\n", "\r", "\x0b", "\x1f", "\x85", "\\t", "\\n", "\\x09", "\\u0007"])
    user = rng.choice(["alice", "bob", "carol", "dave", "eve"])
    bs2 = "\\\\"
    bs4 = "\\\\\\\\"
    samples = [
        (f"C:{bs2}" + "Users" + f"{bs2}{user} {user}2{bs2}secret.json", user),
        (f"C:\\" + "Users" + f"\\{user}{ctrl}tail\\doc.json", user),
        (f"{bs4}srv{bs2}share{bs2}" + "Users" + f"{bs2}{user}{bs2}f.json", user),
        (f"{bs2}srv\\share\\" + "Users" + f"\\{user} {user}2\\f.json", user),
        ("/" + "ho" + f"me/{user}{ctrl}sub/a.json", user),
        ("/" + "Us" + f"ers/{user}{ctrl}sub/b.json", user),
    ]
    sample_idx = rng.randrange(len(samples))
    raw_txt, tok = samples[sample_idx]
    if rng.random() < 0.25:
        raw_txt = raw_txt + "\ud800"
    red_host = cli_hygiene.redact_host_paths(raw_txt)
    leak_h = cli_hygiene.find_host_path_leak(red_host)
    if leak_h is not None or tok in red_host.lower():
        errs.append(f"sample={sample_idx} redact_host_paths leaked ({leak_h or 'username'})")
    red_cli = cli_hygiene.redact_cli_text(raw_txt)
    leak_c = cli_hygiene.find_host_path_leak(red_cli)
    if leak_c is not None or cli_hygiene.has_surrogates(red_cli) or tok in red_cli.lower():
        errs.append(f"sample={sample_idx} redact_cli_text leaked ({leak_c or 'surrogate_or_username'})")
    fin_errs, _ = cli_hygiene.finalize_redacted_errors([raw_txt], max_chars=80)
    for fe in fin_errs:
        leak_f = cli_hygiene.find_host_path_leak(fe)
        if len(fe) > 80 or leak_f is not None or cli_hygiene.has_surrogates(fe) or tok in fe.lower():
            errs.append(f"sample={sample_idx} finalize_redacted_errors failed ({leak_f or 'cap_or_surrogate_or_username'})")
            break
    # Cross-key UNC synthesis privacy pointer check
    nested = {f"{bs2}srv\\share": {f"Users\\{user}": {"lat": 1}}}
    ptrs = cli_hygiene.find_forbidden_privacy_keys(nested, max_hits=5)
    if len(ptrs) != 1:
        errs.append(f"sample={sample_idx} find_forbidden_privacy_keys expected 1 hit, got {len(ptrs)}")
    else:
        p = ptrs[0]
        leak_p = cli_hygiene.find_host_path_leak(p) or cli_hygiene.find_host_path_leak(p.replace("\\", "/"))
        if leak_p is not None or cli_hygiene.has_surrogates(p) or user in p.lower():
            errs.append(f"sample={sample_idx} privacy pointer leaked ({leak_p or 'surrogate_or_username'})")
    return errs


def run_aux_fuzz(
    count: int,
    *,
    seed: int = 2026,
    bundle_pipeline_every: int = BUNDLE_PIPELINE_STRIDE,
    workers: int = 1,
) -> dict[str, Any]:
    """Fuzz payload packing, compaction, oracle/verify hygiene, review_triage, staffing_envelope, bundle pipeline, and deep cli_hygiene."""
    count = _check_non_negative_int(count, "count")
    seed = _check_int(seed, "seed")
    bundle_pipeline_every = _check_non_negative_int(bundle_pipeline_every, "bundle_pipeline_every")
    eff_workers = _resolve_workers(workers)
    t0 = time.perf_counter()
    rng = random.Random(seed ^ 0xBB67AE85)
    pack_checked = 0
    compact_checked = 0
    oracle_checked = 0
    triage_checked = 0
    staffing_checked = 0
    report_verify_checked = 0
    bundle_pipeline_checked = 0
    cli_hygiene_deep_checked = 0
    counterexamples: list[dict[str, Any]] = []
    ce_total = [0]

    ctrl_pool = ["\t", "\n", "\r", "\x00", "\x0b", "\x0c", "\x1b", "\x1c", "\x1f", "\x7f", "\x85", "\x9f"]
    p_home = "/" + "ho" + "me/"
    p_mac = "/" + "Us" + "ers/"
    p_win = "C:" + "\\" + "Us" + "ers\\"
    p_unc = "\\\\" + "server\\share\\" + "Us" + "ers\\"
    p_wsl = "/mnt/c/" + "Us" + "ers/"
    p_ws = "/" + "work" + "space/"
    # Include BOTH bare host-user paths (no trailing filename) AND suffixed paths
    path_templates = [
        (p_home + "{c}alice", "alice"),
        (p_home + "{c}alice/secret.json", "alice"),
        (p_mac + "{c}bob", "bob"),
        (p_mac + "{c}bob/work/a.json", "bob"),
        (p_win + "{c}carol", "carol"),
        (p_win + "{c}carol\\doc.json", "carol"),
        (p_unc + "{c}dave", "dave"),
        (p_unc + "{c}dave\\x.json", "dave"),
        (p_wsl + "{c}eve", "eve"),
        (p_wsl + "{c}eve/f.json", "eve"),
        (p_ws.rstrip("/") + "{c}", "work" + "space"),
        (p_ws + "{c}proj/file.json", "work" + "space"),
        ("plain_{c}name.json", ""),
    ]
    oversized_cache: list[bytes] = []

    def _get_oversized_artifact_bytes() -> bytes:
        if not oversized_cache:
            oversized_cache.append(b" " * (explorer_report_verify.MAX_ARTIFACT_BYTES + 1))
        return oversized_cache[0]

    engine_ord = 0
    bundle_ord = 0
    bp_tasks: list[tuple[int, int, int]] = []

    for i in range(count):
        # 1. Payload packing canonical idempotence + lossless round-trip (review_triage & queue_lifecycle)
        payload = _random_explorer_payload(rng)
        try:
            unpacked_orig = explorer_payload.unpack_explorer_payload(copy.deepcopy(payload))
            packed1 = explorer_payload.pack_explorer_payload(copy.deepcopy(payload))
            packed2 = explorer_payload.pack_explorer_payload(copy.deepcopy(unpacked_orig))
            unpacked_round = explorer_payload.unpack_explorer_payload(copy.deepcopy(packed1))
            if packed1 != packed2 or unpacked_round != unpacked_orig:
                _record_counterexample(
                    counterexamples, ce_total, "pack_idempotence", i, "pack/unpack mismatch", id_key="index"
                )
            pack_checked += 1
        except Exception as exc:
            _record_counterexample(
                counterexamples, ce_total, "pack_exception", i, f"{type(exc).__name__}: {exc}", id_key="index"
            )

        # 2. Compaction idempotence & non-expansion
        tok = f"x{i % 17}"
        js_src = f"  // comment {i}\n  const {tok} = 'a/*b*/c';  \n  return {tok} + {i};\n"
        css_src = f"/* c{i} */ .cls-{i % 7} {{ color: #112233;   margin: 0px; }}\n"
        html_src = f"<!-- h{i} --> <div  class=\"a\">  <span>{i}</span> </div>\n"
        try:
            for fn, src in (
                (explorer_compaction.compact_js, js_src),
                (explorer_compaction.compact_css, css_src),
                (explorer_compaction.compact_html, html_src),
            ):
                c1 = fn(src)
                c2 = fn(c1)
                if c1 != c2 or len(c1) > len(src):
                    _record_counterexample(
                        counterexamples, ce_total, "compaction_unstable", i, fn.__name__, id_key="index"
                    )
            compact_checked += 1
        except Exception as exc:
            _record_counterexample(
                counterexamples, ce_total, "compaction_exception", i, f"{type(exc).__name__}: {exc}", id_key="index"
            )

        # 3. Bare & suffixed display-name redaction + oracle full-output hygiene fuzzing
        c_ch = rng.choice(ctrl_pool)
        tmpl, secret_tok = rng.choice(path_templates)
        raw_name_base = tmpl.format(c=c_ch)
        raw_name = raw_name_base + "\ud800" if i % 11 == 0 else raw_name_base
        try:
            safe_name = cli_hygiene.safe_display_basename(raw_name)
            leak = cli_hygiene.find_host_path_leak(safe_name)
            if (
                leak is not None
                or cli_hygiene.has_surrogates(safe_name)
                or cli_hygiene.strip_control_chars(safe_name) != safe_name
                or (secret_tok and secret_tok in safe_name.lower())
            ):
                _record_counterexample(
                    counterexamples,
                    ce_total,
                    "display_name_leak",
                    i,
                    f"leak={leak!r} token_present={bool(secret_tok and secret_tok in safe_name.lower())}",
                    id_key="index",
                )
            if i % 50 == 0:
                res_mv = explorer_bundle_oracle.verify_v8_bundle_bytes(memoryview(b"abc"))
                if not res_mv.get("usage_error"):
                    _record_counterexample(
                        counterexamples, ce_total, "memoryview_bypass", i, "oracle accepted memoryview", id_key="index"
                    )
            if i % 25 == 0:
                res_b = explorer_bundle_oracle.verify_v8_bundle_bytes([(raw_name, b"{}")])
                # Inspect full serialized errors + artifacts for host-path, username, or surrogate leaks
                blob = json.dumps(
                    {"errors": res_b.get("errors", []), "artifacts": res_b.get("artifacts", [])},
                    ensure_ascii=False,
                )
                blob_leak = cli_hygiene.find_host_path_leak(blob)
                tok_hit = secret_tok if (secret_tok and secret_tok in blob.lower()) else ""
                if blob_leak is not None or cli_hygiene.has_surrogates(blob) or tok_hit:
                    _record_counterexample(
                        counterexamples,
                        ce_total,
                        "oracle_output_leak",
                        i,
                        f"leak={blob_leak!r} surrogate={cli_hygiene.has_surrogates(blob)} tok_leaked={bool(tok_hit)}",
                        id_key="index",
                    )
            oracle_checked += 1
        except Exception as exc:
            _record_counterexample(
                counterexamples, ce_total, "oracle_exception", i, f"{type(exc).__name__}: {exc}", id_key="index"
            )

        # 4-6. review_triage, staffing_envelope, and explorer_report_verify fuzzing on shared stride
        if i % AUX_ENGINE_STRIDE == 0:
            try:
                rt_errs = _check_review_triage_fuzz_case(i, engine_ord, seed, rng)
                if rt_errs:
                    _record_counterexample(
                        counterexamples, ce_total, "review_triage_invariant", i, "; ".join(rt_errs), id_key="index"
                    )
                triage_checked += 1
            except Exception as exc:
                _record_counterexample(
                    counterexamples, ce_total, "review_triage_exception", i, f"{type(exc).__name__}: {exc}", id_key="index"
                )

            try:
                se_errs = _check_staffing_envelope_fuzz_case(i, engine_ord, seed, rng)
                if se_errs:
                    _record_counterexample(
                        counterexamples, ce_total, "staffing_envelope_invariant", i, "; ".join(se_errs), id_key="index"
                    )
                staffing_checked += 1
            except Exception as exc:
                _record_counterexample(
                    counterexamples, ce_total, "staffing_envelope_exception", i, f"{type(exc).__name__}: {exc}", id_key="index"
                )

            try:
                erv_errs = _check_report_verify_fuzz_case(
                    engine_ord,
                    raw_name_base,
                    raw_name_base + "\ud800",
                    secret_tok,
                    _get_oversized_artifact_bytes,
                )
                if erv_errs:
                    _record_counterexample(
                        counterexamples, ce_total, "report_verify_parity", i, "; ".join(erv_errs), id_key="index"
                    )
                report_verify_checked += 1
            except Exception as exc:
                _record_counterexample(
                    counterexamples, ce_total, "report_verify_exception", i, f"{type(exc).__name__}: {exc}", id_key="index"
                )
            engine_ord += 1

        # 7. Deep O(1)-memory CLI hygiene & O(depth) privacy-pointer fuzzing
        try:
            ch_errs = _check_cli_hygiene_deep_fuzz_case(rng)
            if ch_errs:
                _record_counterexample(
                    counterexamples, ce_total, "cli_hygiene_deep_invariant", i, "; ".join(ch_errs), id_key="index"
                )
            cli_hygiene_deep_checked += 1
        except Exception as exc:
            _record_counterexample(
                counterexamples, ce_total, "cli_hygiene_deep_exception", i, f"{type(exc).__name__}: {exc}", id_key="index"
            )

        # 8. Schedule 3-bundle export -> verify -> diff -> series pipeline fuzzing (deterministic order)
        if bundle_pipeline_every > 0 and (i + 1) % bundle_pipeline_every == 0:
            bp_tasks.append((i, bundle_ord, seed))
            bundle_ord += 1

    if bp_tasks:
        if eff_workers > 1 and len(bp_tasks) > 1:
            with ProcessPoolExecutor(max_workers=min(eff_workers, len(bp_tasks))) as pool:
                bp_results = list(pool.map(_bundle_pipeline_worker, bp_tasks))
        else:
            bp_results = [_bundle_pipeline_worker(t) for t in bp_tasks]
        for idx_bp, _case_ord, bp_errs, bp_exc in bp_results:
            if bp_exc is not None:
                _record_counterexample(
                    counterexamples, ce_total, "bundle_pipeline_exception", idx_bp, bp_exc, id_key="index"
                )
            else:
                if bp_errs:
                    _record_counterexample(
                        counterexamples, ce_total, "bundle_pipeline_invariant", idx_bp, "; ".join(bp_errs), id_key="index"
                    )
                bundle_pipeline_checked += 1

    return {
        "total_cases": count,
        "pack_idempotence_checked": pack_checked,
        "compaction_checked": compact_checked,
        "oracle_hygiene_checked": oracle_checked,
        "triage_checked": triage_checked,
        "staffing_checked": staffing_checked,
        "report_verify_checked": report_verify_checked,
        "bundle_pipeline_checked": bundle_pipeline_checked,
        "cli_hygiene_deep_checked": cli_hygiene_deep_checked,
        "counterexample_count": ce_total[0],
        "counterexamples_truncated": ce_total[0] > len(counterexamples),
        "counterexamples": counterexamples,
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }


def _percentile(sorted_vals: Sequence[int], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * q
    lo = int(idx)
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = idx - lo
    return round(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac, 3)


def _congestion_regime_worker(
    args_tuple: tuple[int, int, int, int],
) -> dict[str, Any]:
    """Run one decoupled (evidence_lag_max_min, cascade_depth) regime with fixed n_jobs=14 and fixed survey_lag."""
    lag_max, depth, per_regime, seed = args_tuple
    # Use a shared completion-timing RNG seed per cascade_depth so completion times stay identical across lag_max
    # while evidence-upload lag draws independently from U[0, lag_max].
    comp_rng = random.Random((seed * 1009) ^ (depth * 17))
    lag_rng = random.Random((seed * 4099) ^ (lag_max * 131 + depth * 29))
    peaks: list[int] = []
    qjms: list[int] = []
    irr_hits = 0
    cascade_only_jobs = 0
    strict_on_time_receipt_only_jobs = 0
    total_jobs_seen = 0

    n_jobs = CONGESTION_FIXED_JOBS
    for s_idx in range(per_regime):
        jobs: list[dict[str, Any]] = []
        handoffs: list[dict[str, Any]] = []
        prev_comp = 0
        for j in range(n_jobs):
            jid = f"j{j:02d}"
            ready_m = j * 6
            due_m = ready_m + 18
            job: dict[str, Any] = {"id": jid, "ready_minute": ready_m, "due_minute": due_m}
            if j > 0 and j < depth:
                job["depends_on"] = [f"j{j - 1:02d}"]
            elif j >= depth and depth > 0:
                job["depends_on"] = [f"j{depth - 1:02d}"]
            jobs.append(job)

            # Fixed completion-delay distribution decoupled from evidence_lag_max_min
            survey_lag = comp_rng.randint(0, CONGESTION_FIXED_SURVEY_LAG_MAX)
            comp_m = min(MAX_MINUTE, ready_m + 8 + survey_lag)
            if j > 0 and comp_rng.random() < 0.08:
                comp_m = max(ready_m, prev_comp - comp_rng.randint(1, 5))
            prev_comp = comp_m
            ev_rec = comp_rng.random() < 0.90
            ho: dict[str, Any] = {
                "job_id": jid,
                "completed_minute": comp_m,
                "evidence_recorded": ev_rec,
            }
            if ev_rec and lag_max > 0:
                ev_lag = lag_rng.randint(0, lag_max)
                if ev_lag > 0:
                    ho["evidence_minute"] = min(MAX_MINUTE, comp_m + ev_lag)
            handoffs.append(ho)

        doc = {
            "schema": "synthetic-aerial-handoffs/1",
            "scenarios": [{"id": f"cong-{lag_max}-{depth}-{s_idx}", "jobs": jobs, "handoffs": handoffs}],
        }
        rep = queue_lifecycle.analyze_document(
            doc,
            input_name="congestion.json",
            input_sha256="0" * 64,
            input_bytes=128,
            include_latency_sweep=False,
        )
        sc = rep["scenarios"][0]
        summ = sc["summary"]
        casc = sc["cascade_analysis"]
        peaks.append(int(summ["peak_review_queue_depth"]))
        qjms.append(int(summ["total_queue_job_minutes"]))
        if len(casc.get("irreversible_order_violation_jobs", [])) > 0:
            irr_hits += 1
        cascade_only_jobs += len(casc.get("cascade_only_jobs", []))
        for jl in sc.get("job_lifecycles", []):
            dwell = jl.get("dwell_by_reason", {})
            if (
                int(jl.get("own_cause_queued_minutes", 0)) == 0
                and jl.get("status_at_horizon") == "confirmed_on_time"
                and not bool(jl.get("has_irreversible_order_violation", False))
                and int(dwell.get("unconfirmed_prerequisite", 0)) > 0
            ):
                strict_on_time_receipt_only_jobs += 1
        total_jobs_seen += n_jobs

    peaks.sort()
    qjms.sort()
    return {
        "evidence_lag_max_min": lag_max,
        "cascade_depth": depth,
        "fixed_job_count": n_jobs,
        "fixed_survey_lag_max_min": CONGESTION_FIXED_SURVEY_LAG_MAX,
        "scenarios": per_regime,
        "peak_queue_p50": _percentile(peaks, 0.50),
        "peak_queue_p95": _percentile(peaks, 0.95),
        "peak_queue_max": peaks[-1] if peaks else 0,
        "queue_job_minutes_p50": _percentile(qjms, 0.50),
        "queue_job_minutes_p95": _percentile(qjms, 0.95),
        "irreversible_violation_scenario_pct": round(100.0 * irr_hits / per_regime, 3),
        "cascade_only_job_pct": round(100.0 * cascade_only_jobs / max(1, total_jobs_seen), 3),
        "strict_on_time_upstream_receipt_only_job_pct": round(
            100.0 * strict_on_time_receipt_only_jobs / max(1, total_jobs_seen), 3
        ),
    }


def run_congestion_sweep(
    total_scenarios: int, *, seed: int = 2026, workers: int = 1
) -> dict[str, Any]:
    """Run decoupled stochastic queue-congestion & delayed-evidence bottleneck sweep via unmodified queue_lifecycle."""
    total_scenarios = _check_non_negative_int(total_scenarios, "total_scenarios")
    seed = _check_int(seed, "seed")
    workers = _resolve_workers(workers)
    t0 = time.perf_counter()
    if total_scenarios == 0:
        return {
            "total_scenarios": 0,
            "regime_count": 0,
            "regimes": [],
            "elapsed_s": round(time.perf_counter() - t0, 3),
        }
    n_regimes = len(CONGESTION_LAG_SCALES) * len(CONGESTION_CASCADE_DEPTHS)
    per_regime = max(1, total_scenarios // n_regimes)
    tasks = [
        (lag_max, depth, per_regime, seed)
        for lag_max in CONGESTION_LAG_SCALES
        for depth in CONGESTION_CASCADE_DEPTHS
    ]
    if workers > 1:
        with ProcessPoolExecutor(max_workers=min(workers, len(tasks))) as pool:
            regimes_out = list(pool.map(_congestion_regime_worker, tasks))
    else:
        regimes_out = [_congestion_regime_worker(t) for t in tasks]

    executed = sum(int(r["scenarios"]) for r in regimes_out)
    return {
        "total_scenarios": executed,
        "regime_count": len(regimes_out),
        "regimes": regimes_out,
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }


def _deterministic_results_view(report: dict[str, Any]) -> dict[str, Any]:
    """Extract timing- and environment-free deterministic results for cross-machine SHA-256 verification."""
    return explorer_bundle_oracle.stress_fuzz_deterministic_view(report)


MAX_CONGESTION_JSON_DEPTH = 64
MAX_CONGESTION_JSON_INT_BITS = 1024
MAX_CONGESTION_JSON_NODES = 10_000


def _string_has_unsafe_content(text: str) -> str | None:
    if cli_hygiene.has_surrogates(text):
        return "lone UTF-16 surrogate"
    if _redact_cli_error(text, REPO_ROOT) != text:
        return "host path or control sequence"
    return None


def _find_non_json_issues(value: Any, *, max_issues: int = 5) -> list[str]:
    """Iteratively detect cycles, shared-DAG/wide-container explosions, deep nesting, oversized ints, leaks, or non-JSON values."""
    issues: list[str] = []
    # Explicit DFS stack with enter/exit markers, enqueued-node budget enforced BEFORE
    # iterating wide containers, and exact primitive checks so hostile subclasses,
    # wide lists/dicts, shared DAGs, oversized ints, surrogates, host-path leaks,
    # deep trees, and ancestor cycles all fail closed in O(min(nodes, MAX_CONGESTION_JSON_NODES)).
    active: set[int] = set()
    nodes_queued = 1
    stack: list[tuple[bool, int, str, Any]] = [(True, 0, "$", value)]
    while stack and len(issues) < max_issues:
        entering, depth, path, current = stack.pop()
        if not entering:
            active.discard(id(current))
            continue
        cur_type = type(current)
        if current is None or cur_type is bool:
            continue
        if cur_type is str:
            reason = _string_has_unsafe_content(current)
            if reason is not None:
                issues.append(f"{path}: {reason} in string")
            continue
        if cur_type is int:
            if current.bit_length() > MAX_CONGESTION_JSON_INT_BITS:
                issues.append(f"{path}: oversized int ({current.bit_length()}b)")
            continue
        if cur_type is float:
            if not math.isfinite(current):
                issues.append(f"{path}: non-finite float {_safe_short_repr(current)}")
            continue
        if cur_type is dict:
            if depth >= MAX_CONGESTION_JSON_DEPTH:
                issues.append(f"{path}: nesting depth exceeds {MAX_CONGESTION_JSON_DEPTH}")
                continue
            obj_id = id(current)
            if obj_id in active:
                issues.append(f"{path}: cyclic dict reference")
                continue
            active.add(obj_id)
            stack.append((False, depth, path, current))
            remaining = MAX_CONGESTION_JSON_NODES - nodes_queued
            if len(current) > remaining:
                issues.append(f"{path}: node count exceeds {MAX_CONGESTION_JSON_NODES}")
                continue
            children: list[tuple[str, Any]] = []
            for k, v in current.items():
                nodes_queued += 1
                if type(k) is not str:
                    issues.append(f"{path}: non-string dict key ({type(k).__name__})")
                    if len(issues) >= max_issues:
                        break
                    continue
                k_reason = _string_has_unsafe_content(k)
                if k_reason is not None:
                    issues.append(f"{path}: {k_reason} in dict key")
                    if len(issues) >= max_issues:
                        break
                    continue
                safe_seg = k[:40] + ("..." if len(k) > 40 else "")
                children.append((f"{path}.{safe_seg}", v))
            if len(issues) < max_issues:
                for child_path, child_val in reversed(children):
                    stack.append((True, depth + 1, child_path, child_val))
            continue
        if cur_type in (list, tuple):
            if depth >= MAX_CONGESTION_JSON_DEPTH:
                issues.append(f"{path}: nesting depth exceeds {MAX_CONGESTION_JSON_DEPTH}")
                continue
            obj_id = id(current)
            if obj_id in active:
                issues.append(f"{path}: cyclic {cur_type.__name__} reference")
                continue
            active.add(obj_id)
            stack.append((False, depth, path, current))
            remaining = MAX_CONGESTION_JSON_NODES - nodes_queued
            if len(current) > remaining:
                issues.append(f"{path}: node count exceeds {MAX_CONGESTION_JSON_NODES}")
                take = max(0, remaining)
            else:
                take = len(current)
            nodes_queued += take
            if len(issues) < max_issues:
                for idx in range(take - 1, -1, -1):
                    stack.append((True, depth + 1, f"{path}[{idx}]", current[idx]))
            continue
        issues.append(f"{path}: non-JSON value ({cur_type.__name__})")
    return issues


def _sanitize_json_key(
    raw_key: Any, existing: dict[str, Any], next_suffix: dict[str, int]
) -> str:
    """Derive a collision-free, host-path-free string key in O(1) amortized time without hostile __str__."""
    if type(raw_key) is str:
        base = _redact_cli_error(raw_key, REPO_ROOT)
    else:
        base = _redact_cli_error(f"<non-str-key:{type(raw_key).__name__}>", REPO_ROOT)
    if base not in existing:
        next_suffix.setdefault(base, 2)
        return base
    suffix = next_suffix.get(base, 2)
    candidate = f"{base}#{suffix}"
    while candidate in existing:
        suffix += 1
        candidate = f"{base}#{suffix}"
    next_suffix[base] = suffix + 1
    return candidate


def _attach_slot(parent: Any, slot: Any, item: Any) -> None:
    if slot is None and isinstance(parent, list):
        parent.append(item)
    else:
        parent[slot] = item


def _sanitize_json_value(value: Any) -> Any:
    """Iterative, cycle-safe, depth-, node-, and int-bit-bounded sanitization for fail-closed JSON emission."""

    def _sanitize_leaf(item: Any) -> Any:
        item_type = type(item)
        if item is None or item_type is bool:
            return item
        if item_type is int:
            if item.bit_length() > MAX_CONGESTION_JSON_INT_BITS:
                return f"<int:{item.bit_length()}b>"
            return item
        if item_type is str:
            return _redact_cli_error(item, REPO_ROOT)
        if item_type is float:
            return item if math.isfinite(item) else "<non-finite-float>"
        return _redact_cli_error(f"<non-json:{item_type.__name__}>", REPO_ROOT)

    if type(value) not in (dict, list, tuple):
        return _sanitize_leaf(value)

    root_holder: list[Any] = [None]
    active: set[int] = set()
    nodes_queued = 1
    # Stack entries: (entering, depth, raw_obj, parent_container, slot_key)
    stack: list[tuple[bool, int, Any, Any, Any]] = [(True, 0, value, root_holder, 0)]
    while stack:
        entering, depth, current, parent, slot = stack.pop()
        if not entering:
            active.discard(id(current))
            continue

        cur_type = type(current)
        if cur_type is dict:
            obj_id = id(current)
            if depth >= MAX_CONGESTION_JSON_DEPTH:
                sanitized_val: Any = "<max-depth-exceeded>"
            elif obj_id in active:
                sanitized_val = "<cyclic-ref>"
            else:
                out_dict: dict[str, Any] = {}
                _attach_slot(parent, slot, out_dict)
                active.add(obj_id)
                stack.append((False, depth, current, None, None))
                key_pairs: list[tuple[str, Any]] = []
                next_suffix: dict[str, int] = {}
                truncated_dict = False
                for raw_k, raw_v in current.items():
                    if nodes_queued >= MAX_CONGESTION_JSON_NODES:
                        truncated_dict = True
                        break
                    nodes_queued += 1
                    safe_k = _sanitize_json_key(raw_k, out_dict, next_suffix)
                    out_dict[safe_k] = None
                    key_pairs.append((safe_k, raw_v))
                if truncated_dict:
                    trunc_k = _sanitize_json_key("<truncated>", out_dict, next_suffix)
                    out_dict[trunc_k] = "<max-nodes-exceeded>"
                for safe_k, raw_v in reversed(key_pairs):
                    stack.append((True, depth + 1, raw_v, out_dict, safe_k))
                continue
        elif cur_type in (list, tuple):
            obj_id = id(current)
            if depth >= MAX_CONGESTION_JSON_DEPTH:
                sanitized_val = "<max-depth-exceeded>"
            elif obj_id in active:
                sanitized_val = "<cyclic-ref>"
            else:
                out_list: list[Any] = []
                _attach_slot(parent, slot, out_list)
                active.add(obj_id)
                stack.append((False, depth, current, None, None))
                remaining = MAX_CONGESTION_JSON_NODES - nodes_queued
                truncated_list = len(current) > remaining
                take = max(0, remaining) if truncated_list else len(current)
                nodes_queued += take
                if truncated_list:
                    stack.append((True, depth + 1, "<max-nodes-exceeded>", out_list, None))
                for idx in range(take - 1, -1, -1):
                    stack.append((True, depth + 1, current[idx], out_list, None))
                continue
        else:
            sanitized_val = _sanitize_leaf(current)

        _attach_slot(parent, slot, sanitized_val)

    return root_holder[0]


def _safe_short_repr(value: Any) -> str:
    """Bounded, non-recursive, exception-free representation for untrusted diagnostic values."""
    if value is None or isinstance(value, bool):
        return repr(value)
    if type(value) is int:
        if -1_000_000_000_000_000_000 <= value <= 1_000_000_000_000_000_000:
            return str(value)
        return f"<int:{value.bit_length()}b>"
    if type(value) is float:
        return repr(value)
    if type(value) is str:
        snippet = value[:40] + ("..." if len(value) > 40 else "")
        return repr(snippet)
    return f"<{type(value).__name__}>"


def _exact_str_lookup(mapping: dict[str, Any], key: str) -> tuple[bool, Any]:
    """Lookup an exact ``str`` key without invoking hostile ``__eq__`` on subclass keys."""
    for k, v in mapping.items():
        if type(k) is str and k == key:
            return True, v
    return False, None


def _verify_congestion_lag_invariance(
    cong_res: Any, congestion_count: int
) -> tuple[bool, list[dict[str, Any]], int]:
    """Fail-closed validation of the full 4x4 decoupled lag-invariance grid and JSON-safety."""
    lag_ce_samples: list[dict[str, Any]] = []
    lag_ce_total = [0]

    max_json_issues = 5
    json_issues = _find_non_json_issues(cong_res, max_issues=max_json_issues)
    structural_exhausted = False
    for issue in json_issues:
        if (
            "node count exceeds" in issue
            or "nesting depth exceeds" in issue
            or "cyclic " in issue
        ):
            structural_exhausted = True
        _record_counterexample(
            lag_ce_samples,
            lag_ce_total,
            "congestion_lag_invariance",
            0,
            f"invalid congestion payload field: {issue}",
            id_key="cascade_depth",
        )
    if structural_exhausted or len(json_issues) >= max_json_issues:
        return False, lag_ce_samples, lag_ce_total[0]

    if type(cong_res) is not dict:
        if lag_ce_total[0] == 0:
            _record_counterexample(
                lag_ce_samples,
                lag_ce_total,
                "congestion_lag_invariance",
                0,
                f"congestion payload must be a plain dict, got {type(cong_res).__name__}",
                id_key="cascade_depth",
            )
        return False, lag_ce_samples, lag_ce_total[0]
    if len(cong_res) > MAX_CONGESTION_JSON_NODES:
        _record_counterexample(
            lag_ce_samples,
            lag_ce_total,
            "congestion_lag_invariance",
            0,
            f"congestion payload key count exceeds {MAX_CONGESTION_JSON_NODES}",
            id_key="cascade_depth",
        )
        return False, lag_ce_samples, lag_ce_total[0]

    has_total_scenarios, raw_total_scenarios = _exact_str_lookup(cong_res, "total_scenarios")
    has_regime_count, raw_regime_count = _exact_str_lookup(cong_res, "regime_count")
    has_regimes, raw_regimes = _exact_str_lookup(cong_res, "regimes")

    if congestion_count == 0:
        if not has_total_scenarios or type(raw_total_scenarios) is not int or raw_total_scenarios != 0:
            _record_counterexample(
                lag_ce_samples,
                lag_ce_total,
                "congestion_lag_invariance",
                0,
                f"congestion_count==0 requires integer total_scenarios==0, got {_safe_short_repr(raw_total_scenarios)}",
                id_key="cascade_depth",
            )
        if not has_regime_count or type(raw_regime_count) is not int or raw_regime_count != 0:
            _record_counterexample(
                lag_ce_samples,
                lag_ce_total,
                "congestion_lag_invariance",
                0,
                f"congestion_count==0 requires integer regime_count==0, got {_safe_short_repr(raw_regime_count)}",
                id_key="cascade_depth",
            )
        if not has_regimes or type(raw_regimes) is not list or len(raw_regimes) != 0:
            _record_counterexample(
                lag_ce_samples,
                lag_ce_total,
                "congestion_lag_invariance",
                0,
                f"congestion_count==0 requires empty regimes list, got {type(raw_regimes).__name__}",
                id_key="cascade_depth",
            )
        return lag_ce_total[0] == 0, lag_ce_samples, lag_ce_total[0]

    expected_cells = {
        (lag, depth)
        for lag in CONGESTION_LAG_SCALES
        for depth in CONGESTION_CASCADE_DEPTHS
    }
    expected_count = len(expected_cells)
    if (
        not has_total_scenarios
        or type(raw_total_scenarios) is not int
        or raw_total_scenarios < expected_count
    ):
        _record_counterexample(
            lag_ce_samples,
            lag_ce_total,
            "congestion_lag_invariance",
            0,
            f"expected integer total_scenarios>={expected_count}, got {_safe_short_repr(raw_total_scenarios)}",
            id_key="cascade_depth",
        )
    if not has_regime_count or type(raw_regime_count) is not int or raw_regime_count != expected_count:
        _record_counterexample(
            lag_ce_samples,
            lag_ce_total,
            "congestion_lag_invariance",
            0,
            f"expected regime_count=={expected_count}, got {_safe_short_repr(raw_regime_count)}",
            id_key="cascade_depth",
        )
    if not has_regimes or type(raw_regimes) is not list:
        _record_counterexample(
            lag_ce_samples,
            lag_ce_total,
            "congestion_lag_invariance",
            0,
            f"regimes must be a list of {expected_count} dicts, got {type(raw_regimes).__name__}",
            id_key="cascade_depth",
        )
        return False, lag_ce_samples, lag_ce_total[0]
    if len(raw_regimes) != expected_count:
        _record_counterexample(
            lag_ce_samples,
            lag_ce_total,
            "congestion_lag_invariance",
            0,
            f"expected {expected_count} regime rows, got {len(raw_regimes)}",
            id_key="cascade_depth",
        )
        if len(raw_regimes) > expected_count * 4:
            return False, lag_ce_samples, lag_ce_total[0]

    seen_cells: set[tuple[int, int]] = set()
    by_depth: dict[int, list[tuple[int, float]]] = {}
    for row_idx, row in enumerate(raw_regimes):
        if type(row) is not dict:
            _record_counterexample(
                lag_ce_samples,
                lag_ce_total,
                "congestion_lag_invariance",
                0,
                f"regime row {row_idx} is not a dict ({type(row).__name__})",
                id_key="cascade_depth",
            )
            continue
        if len(row) > MAX_CONGESTION_JSON_NODES:
            _record_counterexample(
                lag_ce_samples,
                lag_ce_total,
                "congestion_lag_invariance",
                0,
                f"regime row {row_idx} key count exceeds {MAX_CONGESTION_JSON_NODES}",
                id_key="cascade_depth",
            )
            continue
        _, depth = _exact_str_lookup(row, "cascade_depth")
        _, lag = _exact_str_lookup(row, "evidence_lag_max_min")
        _, pct = _exact_str_lookup(row, "irreversible_violation_scenario_pct")
        if type(depth) is not int or type(lag) is not int:
            _record_counterexample(
                lag_ce_samples,
                lag_ce_total,
                "congestion_lag_invariance",
                0,
                f"regime row {row_idx} has non-int depth={_safe_short_repr(depth)} or lag={_safe_short_repr(lag)}",
                id_key="cascade_depth",
            )
            continue
        cell = (lag, depth)
        if cell not in expected_cells:
            _record_counterexample(
                lag_ce_samples,
                lag_ce_total,
                "congestion_lag_invariance",
                0,
                f"unexpected regime cell (lag={_safe_short_repr(lag)}, depth={_safe_short_repr(depth)})",
                id_key="cascade_depth",
            )
            continue
        if cell in seen_cells:
            _record_counterexample(
                lag_ce_samples,
                lag_ce_total,
                "congestion_lag_invariance",
                depth,
                f"duplicate regime cell (lag={lag}, depth={depth})",
                id_key="cascade_depth",
            )
            continue
        seen_cells.add(cell)
        pct_float: float | None = None
        if type(pct) is int:
            if 0 <= pct <= 100:
                pct_float = float(pct)
        elif type(pct) is float:
            if math.isfinite(pct) and 0.0 <= pct <= 100.0:
                pct_float = pct
        if pct_float is None:
            _record_counterexample(
                lag_ce_samples,
                lag_ce_total,
                "congestion_lag_invariance",
                depth,
                f"invalid irreversible_violation_scenario_pct={_safe_short_repr(pct)} at lag={lag}, depth={depth}",
                id_key="cascade_depth",
            )
            continue
        by_depth.setdefault(depth, []).append((lag, pct_float))

    missing_cells = sorted(expected_cells - seen_cells)
    if missing_cells:
        _record_counterexample(
            lag_ce_samples,
            lag_ce_total,
            "congestion_lag_invariance",
            missing_cells[0][1],
            f"missing {len(missing_cells)} expected regime cell(s): {missing_cells[:4]}",
            id_key="cascade_depth",
        )

    for depth in CONGESTION_CASCADE_DEPTHS:
        pairs = sorted(by_depth.get(depth, ()))
        if len(pairs) < len(CONGESTION_LAG_SCALES):
            if not missing_cells:
                _record_counterexample(
                    lag_ce_samples,
                    lag_ce_total,
                    "congestion_lag_invariance",
                    depth,
                    f"cascade_depth={depth} had only {len(pairs)}/{len(CONGESTION_LAG_SCALES)} valid lag regimes",
                    id_key="cascade_depth",
                )
            continue
        distinct_pcts = sorted({pct for _, pct in pairs})
        if len(distinct_pcts) > 1:
            _record_counterexample(
                lag_ce_samples,
                lag_ce_total,
                "congestion_lag_invariance",
                depth,
                f"cascade_depth={depth} irreversible_violation_scenario_pct varied across evidence_lag_max_min: {pairs}",
                id_key="cascade_depth",
            )

    return lag_ce_total[0] == 0, lag_ce_samples, lag_ce_total[0]


def evaluate_stress_report(
    *,
    dag_count: int,
    aux_count: int,
    congestion_count: int,
    seed: int = 2026,
    brute_force_every: int = 25,
    latency_sweep_every: int = 20,
    bundle_pipeline_every: int = BUNDLE_PIPELINE_STRIDE,
    workers: int = 1,
) -> dict[str, Any]:
    """Execute full fuzz + congestion report and attach fail-closed metadata."""
    dag_count = _check_non_negative_int(dag_count, "dag_count")
    aux_count = _check_non_negative_int(aux_count, "aux_count")
    congestion_count = _check_non_negative_int(congestion_count, "congestion_count")
    seed = _check_int(seed, "seed")
    brute_force_every = _check_non_negative_int(brute_force_every, "brute_force_every")
    latency_sweep_every = _check_non_negative_int(latency_sweep_every, "latency_sweep_every")
    bundle_pipeline_every = _check_non_negative_int(bundle_pipeline_every, "bundle_pipeline_every")
    eff_workers = _resolve_workers(workers)
    t0 = time.perf_counter()
    dag_res = run_dag_fuzz(
        dag_count,
        seed=seed,
        brute_force_every=brute_force_every,
        latency_sweep_every=latency_sweep_every,
        workers=eff_workers,
    )
    aux_res = run_aux_fuzz(
        aux_count,
        seed=seed,
        bundle_pipeline_every=bundle_pipeline_every,
        workers=eff_workers,
    )
    raw_cong = run_congestion_sweep(congestion_count, seed=seed, workers=eff_workers)

    # Fail-closed decoupled lag-invariance verification (bounded O(nodes) validation +
    # sanitization specifically guarding the 4x4 congestion contract while dag_res/aux_res
    # are directly constructed by run_dag_fuzz/run_aux_fuzz).
    lag_invariance_verified, lag_ce_samples, lag_ce_count = _verify_congestion_lag_invariance(
        raw_cong, congestion_count
    )
    if not lag_invariance_verified:
        sanitized = _sanitize_json_value(raw_cong)
        cong_res: dict[str, Any] = (
            sanitized
            if type(sanitized) is dict
            else {"total_scenarios": 0, "raw_payload": sanitized}
        )
    else:
        cong_res = dict(raw_cong)
    cong_res["lag_invariance_verified"] = lag_invariance_verified
    cong_res["counterexample_count"] = lag_ce_count
    cong_res["counterexamples_truncated"] = lag_ce_count > len(lag_ce_samples)
    cong_res["counterexamples"] = lag_ce_samples

    total_counterexamples = (
        int(dag_res["counterexample_count"])
        + int(aux_res["counterexample_count"])
        + int(cong_res["counterexample_count"])
    )
    status = "pass" if (total_counterexamples == 0 and lag_invariance_verified) else "fail"
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "generator": GENERATOR_NAME,
        "generator_version": GENERATOR_VERSION,
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": status,
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "authorizes": [],
        "seed": seed,
        "workers": eff_workers,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.system(),
            "cpu_count": os.cpu_count() or 1,
        },
        "total_counterexamples": total_counterexamples,
        "dag_fuzz": dag_res,
        "aux_fuzz": aux_res,
        "congestion_sweep": cong_res,
        "total_elapsed_s": round(time.perf_counter() - t0, 3),
        "notes": list(NOTES),
    }
    report.update(FAIL_CLOSED_FLAGS)
    det_bytes = cli_hygiene.canonical_json_bytes(_deterministic_results_view(report))
    report["deterministic_results_sha256"] = hashlib.sha256(det_bytes).hexdigest()
    return report


def _emit_failure_diagnostics(report: dict[str, Any]) -> None:
    """Emit bounded, redacted failure details to stderr for non-JSON CLI runs and CI Gate #20."""
    section_names = ("dag_fuzz", "aux_fuzz", "congestion_sweep")
    per_section_lines: list[list[str]] = []
    any_section_truncated = False
    for section_name in section_names:
        section = report.get(section_name, {})
        if bool(section.get("counterexamples_truncated")):
            any_section_truncated = True
        sec_lines: list[str] = []
        for ce in section.get("counterexamples", ()):
            kind = str(ce.get("kind", "unknown"))
            detail = str(ce.get("detail", ""))
            id_parts = [
                f"{k}={v}"
                for k, v in ce.items()
                if k not in ("kind", "detail")
            ]
            header = f"{kind} {' '.join(id_parts)}".strip()
            sec_lines.append(f"- {section_name} [{header}]: {detail}")
        if sec_lines:
            per_section_lines.append(sec_lines)

    # Interleave failing sections round-robin so no section starves others within MAX_COUNTEREXAMPLES.
    lines: list[str] = []
    max_len = max((len(sec) for sec in per_section_lines), default=0)
    for idx in range(max_len):
        for sec in per_section_lines:
            if idx < len(sec):
                lines.append(sec[idx])

    if not lines:
        lines.append(
            f"- stress_fuzz_harness: status={report.get('status')} "
            f"lag_invariance_verified={report.get('congestion_sweep', {}).get('lag_invariance_verified')}"
        )
    finalized, truncated = _finalize_errors(lines, REPO_ROOT, limit=MAX_COUNTEREXAMPLES, max_chars=240)
    for line in finalized:
        print(_redact_cli_error(line, REPO_ROOT), file=sys.stderr)
    if truncated or any_section_truncated:
        print(
            f"- ... additional counterexamples truncated (total={report['total_counterexamples']})",
            file=sys.stderr,
        )


def build_parser() -> cli_hygiene.RedactingArgumentParser:
    parser = cli_hygiene.RedactingArgumentParser(
        prog=GENERATOR_NAME,
        description="Pure-stdlib differential stress-fuzzer and decoupled stochastic queue-congestion harness.",
        redact_roots=(REPO_ROOT,),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Run fast deterministic local verification subset.")
    p_check.add_argument("--json", action="store_true", help="Emit canonical JSON report to stdout.")
    p_check.add_argument("--out", default=None, help="Optional atomic JSON output path.")

    p_run = sub.add_parser("run", help="Run custom-scale differential fuzz and congestion sweep.")
    p_run.add_argument("--dag-count", type=int, default=1000, help="Number of DAG fuzz cases.")
    p_run.add_argument(
        "--aux-count",
        type=int,
        default=500,
        help="Number of auxiliary fuzz cases (packing/compaction/oracle/deep-cli-hygiene each case; review_triage/staffing_envelope/explorer_report_verify every 20 cases; 3-bundle pipeline every --bundle-pipeline-every cases).",
    )
    p_run.add_argument("--congestion-count", type=int, default=1600, help="Number of stochastic congestion scenarios.")
    p_run.add_argument("--seed", type=int, default=2026, help="Deterministic PRNG seed.")
    p_run.add_argument("--brute-force-every", type=int, default=25, help="Brute-force parity sampling stride.")
    p_run.add_argument("--latency-sweep-every", type=int, default=20, help="Latency sweep sampling stride.")
    p_run.add_argument(
        "--bundle-pipeline-every",
        type=int,
        default=RUN_BUNDLE_PIPELINE_DEFAULT_STRIDE,
        help="3-bundle export/verify/diff/series pipeline fuzz sampling stride (0 disables).",
    )
    p_run.add_argument("--workers", type=int, default=1, help="Worker processes (0 = auto cpu_count).")
    p_run.add_argument("--json", action="store_true", help="Emit canonical JSON report to stdout.")
    p_run.add_argument("--out", default=None, help="Optional exclusive JSON output path.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        if (
            args.dag_count < 0
            or args.aux_count < 0
            or args.congestion_count < 0
            or args.workers < 0
            or args.brute_force_every < 0
            or args.latency_sweep_every < 0
            or args.bundle_pipeline_every < 0
        ):
            print(
                f"USAGE_ERROR: {_redact_cli_error('counts, strides, and workers must be non-negative')}",
                file=sys.stderr,
            )
            return 2

    if args.out is not None:
        try:
            if args.command == "check":
                safe_outputs.preflight_atomic_target(
                    args.out, label=SCHEMA, create_parents=True
                )
            else:
                safe_outputs.preflight_exclusive_target(args.out, label=SCHEMA)
        except (safe_outputs.SafeOutputError, OSError, ValueError) as exc:
            print(f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc))}", file=sys.stderr)
            return 2

    if args.command == "check":
        report = evaluate_stress_report(
            dag_count=CHECK_DAG_COUNT,
            aux_count=CHECK_AUX_COUNT,
            congestion_count=CHECK_CONGESTION_COUNT,
            seed=2026,
            brute_force_every=10,
            latency_sweep_every=10,
            bundle_pipeline_every=BUNDLE_PIPELINE_STRIDE,
            workers=1,
        )
    else:
        report = evaluate_stress_report(
            dag_count=args.dag_count,
            aux_count=args.aux_count,
            congestion_count=args.congestion_count,
            seed=args.seed,
            brute_force_every=args.brute_force_every,
            latency_sweep_every=args.latency_sweep_every,
            bundle_pipeline_every=args.bundle_pipeline_every,
            workers=args.workers,
        )

    try:
        raw_bytes = cli_hygiene.canonical_json_bytes(report)
        cli_hygiene.check_output_byte_limit(raw_bytes, max_bytes=MAX_OUTPUT_BYTES, label=SCHEMA)
        if args.out is not None:
            if args.command == "check":
                safe_outputs.write_atomic_bytes(
                    args.out,
                    raw_bytes,
                    max_bytes=MAX_OUTPUT_BYTES,
                    label=SCHEMA,
                    create_parents=True,
                    fsync=True,
                )
            else:
                safe_outputs.write_exclusive_new_bytes(
                    args.out,
                    raw_bytes,
                    max_bytes=MAX_OUTPUT_BYTES,
                    label=SCHEMA,
                    fsync=True,
                )
    except (safe_outputs.SafeOutputError, OSError, ValueError) as exc:
        print(f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc))}", file=sys.stderr)
        return 2

    if args.json:
        sys.stdout.write(raw_bytes.decode("utf-8"))
    else:
        digest = hashlib.sha256(raw_bytes).hexdigest()
        dag = report["dag_fuzz"]
        aux = report["aux_fuzz"]
        cong = report["congestion_sweep"]
        ce_breakdown = ""
        if report["status"] != "pass":
            ce_breakdown = (
                f" (dag={dag['counterexample_count']}, "
                f"aux={aux['counterexample_count']}, "
                f"congestion={cong['counterexample_count']})"
            )
        print(
            f"{report['status'].upper()}: dag={dag['total_cases']} "
            f"(valid={dag['valid_dags_checked']}, cyclic_rej={dag['cyclic_dags_rejected']}, "
            f"bf={dag['brute_force_parity_checked']}) | "
            f"aux={aux['total_cases']} (triage={aux['triage_checked']}, staffing={aux['staffing_checked']}, "
            f"verify={aux['report_verify_checked']}, bundle={aux['bundle_pipeline_checked']}, "
            f"cli_deep={aux['cli_hygiene_deep_checked']}) | "
            f"congestion={cong.get('total_scenarios', 0)} "
            f"(lag_inv={cong['lag_invariance_verified']}) | "
            f"counterexamples={report['total_counterexamples']}{ce_breakdown} | "
            f"elapsed={report['total_elapsed_s']}s | det_sha256={report['deterministic_results_sha256']} | sha256={digest}"
        )
        if report["status"] != "pass":
            _emit_failure_diagnostics(report)
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())

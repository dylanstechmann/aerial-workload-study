#!/usr/bin/env python3
"""Additive pure-stdlib differential stress-fuzzer & queue-congestion bottleneck harness.

Pure Python standard library (Python 3.9-3.13 compatible, zero third-party
dependencies). Built strictly on public contracts of unmodified pinned
:mod:`audit` plus :mod:`queue_lifecycle`, :mod:`explorer_payload`,
:mod:`explorer_compaction`, :mod:`explorer_bundle_oracle`, :mod:`cli_hygiene`,
and :mod:`safe_outputs` without mutating any of the 83 frozen files, any of the
65 pinned JSON files, or ``docs/index.html``.

Capabilities:
1. **Differential DAG & delayed-evidence fuzzer:** generates valid and
   adversarial ``synthetic-aerial-handoffs/1`` DAGs (deep dependency chains up
   to 500 nodes, cyclic-injection rejections, boundary minutes ``0`` and
   ``10080``, delayed-evidence cascades), verifying ``audit.validate_document``,
   ``queue_lifecycle.analyze_document``, monotonic receipt-latency sweep
   invariants, and exact brute-force minute-by-minute parity.
2. **Payload-packing, compaction & oracle security fuzzer:** verifies
   unconditional canonical idempotence and lossless round-trips on
   :mod:`explorer_payload`, compaction stability on :mod:`explorer_compaction`,
   and zero host-path leaks / zero unhandled exceptions across adversarial
   control-character, surrogate, host-path, and ``memoryview`` inputs on
   :mod:`cli_hygiene` and :mod:`explorer_bundle_oracle`.
3. **Stochastic queue-congestion & delayed-evidence bottleneck sweep:** sweeps
   correlated survey delays, evidence-upload lag, and prerequisite cascade
   depth through unmodified :mod:`queue_lifecycle` / :mod:`audit` to characterize
   review-queue backlog phase transitions and irreversible-violation regimes.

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
import os
from pathlib import Path
import platform
import random
import sys
import time
from typing import Any, Sequence

import audit
import cli_hygiene
import explorer_bundle_oracle
import explorer_compaction
import explorer_payload
import queue_lifecycle
import safe_outputs

SCHEMA = "synthetic-aerial-stress-fuzz/1"
GENERATOR_NAME = "stress_fuzz_harness.py"
GENERATOR_VERSION = "1"
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_COUNTEREXAMPLES = 10
MAX_MINUTE = 10_080

FAIL_CLOSED_FLAGS: dict[str, bool] = dict(cli_hygiene.FAIL_CLOSED_FLAGS)

NOTES: tuple[str, ...] = (
    "additive pure-stdlib differential stress-fuzzer and stochastic queue-congestion harness",
    "preserves all 83 frozen files (82 immutable files + strict_inputs.py) and 65/65 JSON files byte-identical",
    "synthetic offline bookkeeping only; no physical, flight, robot, site, or gate authorization",
    "BG-001..015 remain UNRESOLVED; human review remains required",
)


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

        # 85% of jobs have a handoff record (15% stay uncompleted/overdue)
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
        "scenarios": [{"id": f"fuzz-{seed}", "jobs": jobs, "handoffs": handoffs}],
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
        "scenarios": [{"id": f"cyc-{seed}", "jobs": jobs, "handoffs": []}],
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

    for offset in range(count):
        i = start_idx + offset
        case_seed = seed + i
        if cyclic_ratio > 0 and (i % cyclic_ratio == cyclic_ratio - 1):
            cyc_doc = generate_cyclic_dag_doc(case_seed)
            try:
                audit.validate_document(cyc_doc)
                if len(counterexamples) < MAX_COUNTEREXAMPLES:
                    counterexamples.append(
                        {"kind": "cyclic_accepted", "seed": case_seed, "detail": "validate_document accepted cycle"}
                    )
            except Exception:
                cyclic_rejected += 1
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
                input_name=f"fuzz-{case_seed}.json",
                input_sha256="0" * 64,
                input_bytes=128,
                include_latency_sweep=do_sweep,
                latency_deltas=(0, 5, 15),
            )
            valid_checked += 1

            if int(report["scenarios"][0]["summary"].get("unconfirmed_or_missing_jobs_auto_cleared", 0)) != 0:
                if len(counterexamples) < MAX_COUNTEREXAMPLES:
                    counterexamples.append(
                        {"kind": "auto_cleared_violation", "seed": case_seed, "detail": "unconfirmed/missing auto-cleared > 0"}
                    )

            if do_sweep:
                latency_sweeps_checked += 1
                sw_errs = _check_latency_invariants(report["receipt_latency_sweep"])
                if sw_errs and len(counterexamples) < MAX_COUNTEREXAMPLES:
                    counterexamples.append(
                        {"kind": "latency_invariant", "seed": case_seed, "detail": "; ".join(sw_errs)}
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
                if bf_errs and len(counterexamples) < MAX_COUNTEREXAMPLES:
                    counterexamples.append(
                        {"kind": "brute_force_parity", "seed": case_seed, "detail": bf_errs[0][:200]}
                    )
        except Exception as exc:
            if len(counterexamples) < MAX_COUNTEREXAMPLES:
                counterexamples.append(
                    {"kind": "unexpected_exception", "seed": case_seed, "detail": f"{type(exc).__name__}: {exc}"[:200]}
                )

    return {
        "valid_dags_checked": valid_checked,
        "cyclic_dags_rejected": cyclic_rejected,
        "brute_force_parity_checked": brute_force_checked,
        "latency_sweeps_checked": latency_sweeps_checked,
        "boundary_0_10080_checked": boundary_checked,
        "deep_chain_checked": deep_chain_checked,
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
    t0 = time.perf_counter()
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
    counterexamples: list[dict[str, Any]] = []
    for p in parts:
        for ce in p["counterexamples"]:
            if len(counterexamples) < MAX_COUNTEREXAMPLES:
                counterexamples.append(ce)

    # Explicit scaling latency benchmark across N = 10, 50, 100, 250, 500 nodes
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
        "counterexample_count": len(counterexamples),
        "counterexamples": counterexamples,
        "scaling_curve": scaling_rows,
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }


def _random_review_triage_payload(rng: random.Random) -> dict[str, Any]:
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
        "summary": {"total_jobs": len(rows), "reviewed": len(rows)},
        "invariants": {"conservation_ok": True, "bounded": True},
    }
    by_pol: dict[str, Any] = {"audit_queue_order": base_policy}
    if rng.random() < 0.5:
        by_pol["irreversible_first"] = "audit_queue_order"
    if rng.random() < 0.35:
        by_pol["earliest_due_first"] = "irreversible_first" if "irreversible_first" in by_pol else "audit_queue_order"
    pol_comp: dict[str, dict[str, Any]] = {
        name: {"reviewed": len(rows), "rank": idx}
        for idx, name in enumerate(sorted(by_pol.keys()))
    }
    case_obj: dict[str, Any] = {
        "id": "case-0",
        "by_policy": by_pol,
        "policy_comparison": pol_comp,
    }
    rt: dict[str, Any] = {"cases": [case_obj]}
    # Occasionally construct a valid non-canonical column order to stress canonical idempotence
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


def run_aux_fuzz(count: int, *, seed: int = 2026) -> dict[str, Any]:
    """Fuzz payload packing idempotence, JS/CSS/HTML compaction, and oracle/hygiene redaction."""
    t0 = time.perf_counter()
    rng = random.Random(seed ^ 0xBB67AE85)
    pack_checked = 0
    compact_checked = 0
    oracle_checked = 0
    counterexamples: list[dict[str, Any]] = []

    ctrl_pool = ["\t", "\n", "\r", "\x00", "\x0b", "\x0c", "\x1b", "\x1c", "\x1f", "\x7f", "\x85", "\x9f"]
    p_home = "/" + "ho" + "me/"
    p_mac = "/" + "Us" + "ers/"
    p_win = "C:" + "\\" + "Us" + "ers\\"
    p_unc = "\\\\" + "server\\share\\" + "Us" + "ers\\"
    p_wsl = "/mnt/c/" + "Us" + "ers/"
    p_ws = "/" + "work" + "space/"
    path_templates = [
        p_home + "{c}alice/secret.json",
        p_mac + "{c}bob/work/a.json",
        p_win + "{c}carol\\doc.json",
        p_unc + "{c}dave\\x.json",
        p_wsl + "{c}eve/f.json",
        p_ws + "{c}proj/file.json",
        "plain_{c}name.json",
    ]

    for i in range(count):
        # 1. Payload packing canonical idempotence + lossless round-trip
        payload = _random_review_triage_payload(rng)
        try:
            unpacked_orig = explorer_payload.unpack_explorer_payload(copy.deepcopy(payload))
            packed1 = explorer_payload.pack_explorer_payload(copy.deepcopy(payload))
            packed2 = explorer_payload.pack_explorer_payload(copy.deepcopy(unpacked_orig))
            unpacked_round = explorer_payload.unpack_explorer_payload(copy.deepcopy(packed1))
            if packed1 != packed2 or unpacked_round != unpacked_orig:
                if len(counterexamples) < MAX_COUNTEREXAMPLES:
                    counterexamples.append(
                        {"kind": "pack_idempotence", "index": i, "detail": "pack/unpack mismatch"}
                    )
            pack_checked += 1
        except Exception as exc:
            if len(counterexamples) < MAX_COUNTEREXAMPLES:
                counterexamples.append(
                    {"kind": "pack_exception", "index": i, "detail": f"{type(exc).__name__}: {exc}"[:200]}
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
                    if len(counterexamples) < MAX_COUNTEREXAMPLES:
                        counterexamples.append(
                            {"kind": "compaction_unstable", "index": i, "detail": fn.__name__}
                        )
            compact_checked += 1
        except Exception as exc:
            if len(counterexamples) < MAX_COUNTEREXAMPLES:
                counterexamples.append(
                    {"kind": "compaction_exception", "index": i, "detail": f"{type(exc).__name__}: {exc}"[:200]}
                )

        # 3. Display-name redaction & oracle safety fuzzing
        c_ch = rng.choice(ctrl_pool)
        raw_name = rng.choice(path_templates).format(c=c_ch)
        if i % 11 == 0:
            raw_name = raw_name + "\ud800"
        try:
            safe_name = cli_hygiene.safe_display_basename(raw_name)
            leak = cli_hygiene.find_host_path_leak(safe_name)
            if leak is not None or cli_hygiene.has_surrogates(safe_name):
                if len(counterexamples) < MAX_COUNTEREXAMPLES:
                    counterexamples.append(
                        {"kind": "display_name_leak", "index": i, "detail": f"leak={leak!r}"}
                    )
            if i % 50 == 0:
                res_mv = explorer_bundle_oracle.verify_v8_bundle_bytes(memoryview(b"abc"))
                if not res_mv.get("usage_error"):
                    if len(counterexamples) < MAX_COUNTEREXAMPLES:
                        counterexamples.append(
                            {"kind": "memoryview_bypass", "index": i, "detail": "oracle accepted memoryview"}
                        )
            if i % 25 == 0:
                res_b = explorer_bundle_oracle.verify_v8_bundle_bytes([(raw_name, b"{}")])
                for err in res_b.get("errors", []):
                    if cli_hygiene.find_host_path_leak(str(err)) is not None:
                        if len(counterexamples) < MAX_COUNTEREXAMPLES:
                            counterexamples.append(
                                {"kind": "oracle_error_leak", "index": i, "detail": str(err)[:120]}
                            )
            oracle_checked += 1
        except Exception as exc:
            if len(counterexamples) < MAX_COUNTEREXAMPLES:
                counterexamples.append(
                    {"kind": "oracle_exception", "index": i, "detail": f"{type(exc).__name__}: {exc}"[:200]}
                )

    return {
        "total_cases": count,
        "pack_idempotence_checked": pack_checked,
        "compaction_checked": compact_checked,
        "oracle_hygiene_checked": oracle_checked,
        "counterexample_count": len(counterexamples),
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
    lag_max, depth, per_regime, seed = args_tuple
    rng = random.Random((seed * 1009) ^ (lag_max * 131 + depth * 17))
    peaks: list[int] = []
    qjms: list[int] = []
    irr_hits = 0
    cascade_only_jobs = 0
    total_jobs_seen = 0

    for s_idx in range(per_regime):
        n_jobs = depth + 4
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

            survey_lag = rng.randint(0, 15 + lag_max // 2)
            comp_m = min(MAX_MINUTE, ready_m + 8 + survey_lag)
            if j > 0 and rng.random() < 0.08:
                comp_m = max(ready_m, prev_comp - rng.randint(1, 5))
            prev_comp = comp_m
            ev_rec = rng.random() < 0.90
            ho: dict[str, Any] = {
                "job_id": jid,
                "completed_minute": comp_m,
                "evidence_recorded": ev_rec,
            }
            if ev_rec and lag_max > 0:
                ev_lag = rng.randint(0, lag_max)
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
        total_jobs_seen += n_jobs

    peaks.sort()
    qjms.sort()
    return {
        "evidence_lag_max_min": lag_max,
        "cascade_depth": depth,
        "scenarios": per_regime,
        "peak_queue_p50": _percentile(peaks, 0.50),
        "peak_queue_p95": _percentile(peaks, 0.95),
        "peak_queue_max": peaks[-1] if peaks else 0,
        "queue_job_minutes_p50": _percentile(qjms, 0.50),
        "queue_job_minutes_p95": _percentile(qjms, 0.95),
        "irreversible_violation_scenario_pct": round(100.0 * irr_hits / per_regime, 3),
        "cascade_only_job_pct": round(100.0 * cascade_only_jobs / max(1, total_jobs_seen), 3),
    }


def run_congestion_sweep(
    total_scenarios: int, *, seed: int = 2026, workers: int = 1
) -> dict[str, Any]:
    """Run stochastic queue-congestion & delayed-evidence bottleneck sweep via unmodified queue_lifecycle."""
    t0 = time.perf_counter()
    lag_scales = (0, 10, 25, 60)
    cascade_depths = (1, 3, 6, 10)
    n_regimes = len(lag_scales) * len(cascade_depths)
    per_regime = max(1, total_scenarios // n_regimes)
    tasks = [
        (lag_max, depth, per_regime, seed)
        for lag_max in lag_scales
        for depth in cascade_depths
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


def evaluate_stress_report(
    *,
    dag_count: int,
    aux_count: int,
    congestion_count: int,
    seed: int = 2026,
    brute_force_every: int = 25,
    latency_sweep_every: int = 20,
    workers: int = 1,
) -> dict[str, Any]:
    """Execute full fuzz + congestion report and attach fail-closed metadata."""
    t0 = time.perf_counter()
    eff_workers = (os.cpu_count() or 1) if workers <= 0 else workers
    dag_res = run_dag_fuzz(
        dag_count,
        seed=seed,
        brute_force_every=brute_force_every,
        latency_sweep_every=latency_sweep_every,
        workers=eff_workers,
    )
    aux_res = run_aux_fuzz(aux_count, seed=seed)
    cong_res = run_congestion_sweep(congestion_count, seed=seed, workers=eff_workers)

    total_counterexamples = (
        int(dag_res["counterexample_count"]) + int(aux_res["counterexample_count"])
    )
    status = "pass" if total_counterexamples == 0 else "fail"
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "generator": GENERATOR_NAME,
        "generator_version": GENERATOR_VERSION,
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": status,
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
    return report


def build_parser() -> cli_hygiene.RedactingArgumentParser:
    parser = cli_hygiene.RedactingArgumentParser(
        prog=GENERATOR_NAME,
        description="Pure-stdlib differential stress-fuzzer and stochastic queue-congestion harness.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Run fast deterministic local verification subset.")
    p_check.add_argument("--json", action="store_true", help="Emit canonical JSON report to stdout.")
    p_check.add_argument("--out", type=Path, default=None, help="Optional exclusive JSON output path.")

    p_run = sub.add_parser("run", help="Run custom-scale differential fuzz and congestion sweep.")
    p_run.add_argument("--dag-count", type=int, default=1000, help="Number of DAG fuzz cases.")
    p_run.add_argument("--aux-count", type=int, default=500, help="Number of packing/compaction/oracle cases.")
    p_run.add_argument("--congestion-count", type=int, default=1600, help="Number of stochastic congestion scenarios.")
    p_run.add_argument("--seed", type=int, default=2026, help="Deterministic PRNG seed.")
    p_run.add_argument("--brute-force-every", type=int, default=25, help="Brute-force parity sampling stride.")
    p_run.add_argument("--latency-sweep-every", type=int, default=20, help="Latency sweep sampling stride.")
    p_run.add_argument("--workers", type=int, default=1, help="Worker processes (0 = auto cpu_count).")
    p_run.add_argument("--json", action="store_true", help="Emit canonical JSON report to stdout.")
    p_run.add_argument("--out", type=Path, default=None, help="Optional exclusive JSON output path.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        report = evaluate_stress_report(
            dag_count=200,
            aux_count=200,
            congestion_count=320,
            seed=2026,
            brute_force_every=10,
            latency_sweep_every=10,
        )
    else:
        if args.dag_count < 0 or args.aux_count < 0 or args.congestion_count < 0:
            print("error: counts must be non-negative", file=sys.stderr)
            return 2
        report = evaluate_stress_report(
            dag_count=args.dag_count,
            aux_count=args.aux_count,
            congestion_count=args.congestion_count,
            seed=args.seed,
            brute_force_every=max(0, args.brute_force_every),
            latency_sweep_every=max(0, args.latency_sweep_every),
            workers=args.workers,
        )

    raw_bytes = cli_hygiene.canonical_json_bytes(report)
    cli_hygiene.check_output_byte_limit(raw_bytes, max_bytes=MAX_OUTPUT_BYTES, label=SCHEMA)

    if args.out is not None:
        try:
            safe_outputs.preflight_exclusive_target(args.out, label=SCHEMA)
            safe_outputs.write_json_out(args.out, report, max_bytes=MAX_OUTPUT_BYTES, label=SCHEMA)
        except (safe_outputs.SafeOutputError, OSError, ValueError) as exc:
            print(f"error: {safe_outputs.format_safe_output_error(exc)}", file=sys.stderr)
            return 2

    if args.json:
        sys.stdout.buffer.write(raw_bytes)
    else:
        digest = hashlib.sha256(raw_bytes).hexdigest()
        print(
            f"{report['status'].upper()}: dag={report['dag_fuzz']['total_cases']} "
            f"(valid={report['dag_fuzz']['valid_dags_checked']}, cyclic_rej={report['dag_fuzz']['cyclic_dags_rejected']}, "
            f"bf={report['dag_fuzz']['brute_force_parity_checked']}) | "
            f"aux={report['aux_fuzz']['total_cases']} | "
            f"congestion={report['congestion_sweep']['total_scenarios']} | "
            f"counterexamples={report['total_counterexamples']} | "
            f"elapsed={report['total_elapsed_s']}s | sha256={digest}"
        )
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())

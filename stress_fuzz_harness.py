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
   to 500 nodes, cyclic-injection rejections verified strictly on ``cyclic``
   ``ValueError``, boundary minutes ``0`` and ``10080``, delayed-evidence
   cascades), verifying ``audit.validate_document``,
   ``queue_lifecycle.analyze_document``, monotonic receipt-latency sweep
   invariants, and exact brute-force minute-by-minute parity.
2. **Payload-packing, compaction & oracle security fuzzer:** verifies
   unconditional canonical idempotence and lossless round-trips on
   :mod:`explorer_payload` (across both ``review_triage`` and ``queue_lifecycle``
   with optional-field omissions, shuffled column orders, and chained aliases),
   compaction stability on :mod:`explorer_compaction`, and zero host-path /
   username / control-char / lone-surrogate leaks across both bare and
   suffixed host paths plus ``memoryview`` rejections on :mod:`cli_hygiene`
   and :mod:`explorer_bundle_oracle`.
3. **Decoupled stochastic queue-congestion & delayed-evidence bottleneck sweep:**
   holds job count (``n_jobs=14``) and survey completion-delay distribution
   (``U[0, 15]`` min) constant while independently sweeping evidence-upload lag
   (``0/10/25/60`` min) and prerequisite cascade depth (``1/3/6/10``) through
   unmodified :mod:`queue_lifecycle` / :mod:`audit`.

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
REPO_ROOT = Path(__file__).resolve().parent
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_COUNTEREXAMPLES = 10
MAX_MINUTE = 10_080
CONGESTION_FIXED_JOBS = 14
CONGESTION_FIXED_SURVEY_LAG_MAX = 15

FAIL_CLOSED_FLAGS: dict[str, bool] = dict(cli_hygiene.FAIL_CLOSED_FLAGS)

NOTES: tuple[str, ...] = (
    "additive pure-stdlib differential stress-fuzzer and decoupled stochastic queue-congestion harness",
    "preserves all 83 frozen files (82 immutable files + strict_inputs.py) and 65/65 JSON files byte-identical",
    "synthetic offline bookkeeping only; no physical, flight, robot, site, or gate authorization",
    "BG-001..015 remain UNRESOLVED; human review remains required",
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
        safe_detail = cli_hygiene.redact_cli_text(detail, extra_roots=(REPO_ROOT,))[:200]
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


def run_aux_fuzz(count: int, *, seed: int = 2026) -> dict[str, Any]:
    """Fuzz payload packing idempotence, JS/CSS/HTML compaction, and oracle/hygiene redaction."""
    t0 = time.perf_counter()
    rng = random.Random(seed ^ 0xBB67AE85)
    pack_checked = 0
    compact_checked = 0
    oracle_checked = 0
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
    secret_tokens = ("alice", "bob", "carol", "dave", "eve", "proj")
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
        raw_name = tmpl.format(c=c_ch)
        if i % 11 == 0:
            raw_name = raw_name + "\ud800"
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

    _ = secret_tokens
    return {
        "total_cases": count,
        "pack_idempotence_checked": pack_checked,
        "compaction_checked": compact_checked,
        "oracle_hygiene_checked": oracle_checked,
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
    t0 = time.perf_counter()
    if total_scenarios == 0:
        return {
            "total_scenarios": 0,
            "regime_count": 0,
            "regimes": [],
            "elapsed_s": round(time.perf_counter() - t0, 3),
        }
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


def _deterministic_results_view(report: dict[str, Any]) -> dict[str, Any]:
    """Extract timing- and environment-free deterministic results for cross-machine SHA-256 verification."""
    dag_clean = {k: v for k, v in report["dag_fuzz"].items() if k != "elapsed_s"}
    dag_clean["scaling_curve"] = [
        {k: v for k, v in row.items() if k != "analyze_ms"}
        for row in report["dag_fuzz"]["scaling_curve"]
    ]
    aux_clean = {k: v for k, v in report["aux_fuzz"].items() if k != "elapsed_s"}
    cong_clean = {k: v for k, v in report["congestion_sweep"].items() if k != "elapsed_s"}
    return {
        "schema": report["schema"],
        "status": report["status"],
        "seed": report["seed"],
        "total_counterexamples": report["total_counterexamples"],
        "dag_fuzz": dag_clean,
        "aux_fuzz": aux_clean,
        "congestion_sweep": cong_clean,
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
    max_workers = max(1, (os.cpu_count() or 1) * 2)
    eff_workers = (os.cpu_count() or 1) if workers == 0 else min(workers, max_workers)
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


def build_parser() -> cli_hygiene.RedactingArgumentParser:
    parser = cli_hygiene.RedactingArgumentParser(
        prog=GENERATOR_NAME,
        description="Pure-stdlib differential stress-fuzzer and decoupled stochastic queue-congestion harness.",
        redact_roots=(REPO_ROOT,),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Run fast deterministic local verification subset.")
    p_check.add_argument("--json", action="store_true", help="Emit canonical JSON report to stdout.")
    p_check.add_argument("--out", default=None, help="Optional exclusive JSON output path.")

    p_run = sub.add_parser("run", help="Run custom-scale differential fuzz and congestion sweep.")
    p_run.add_argument("--dag-count", type=int, default=1000, help="Number of DAG fuzz cases.")
    p_run.add_argument("--aux-count", type=int, default=500, help="Number of packing/compaction/oracle cases.")
    p_run.add_argument("--congestion-count", type=int, default=1600, help="Number of stochastic congestion scenarios.")
    p_run.add_argument("--seed", type=int, default=2026, help="Deterministic PRNG seed.")
    p_run.add_argument("--brute-force-every", type=int, default=25, help="Brute-force parity sampling stride.")
    p_run.add_argument("--latency-sweep-every", type=int, default=20, help="Latency sweep sampling stride.")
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
        ):
            print("error: counts, strides, and workers must be non-negative", file=sys.stderr)
            return 2

    if args.out is not None:
        try:
            safe_outputs.preflight_exclusive_target(args.out, label=SCHEMA)
        except safe_outputs.SafeOutputError as exc:
            print(
                f"error: {safe_outputs.format_safe_output_error(exc, out_path=args.out, extra_roots=(REPO_ROOT,))}",
                file=sys.stderr,
            )
            return 2
        except (OSError, ValueError) as exc:
            print(f"error: {cli_hygiene.redact_cli_text(str(exc), extra_roots=(REPO_ROOT,))}", file=sys.stderr)
            return 2

    if args.command == "check":
        report = evaluate_stress_report(
            dag_count=200,
            aux_count=200,
            congestion_count=320,
            seed=2026,
            brute_force_every=10,
            latency_sweep_every=10,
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
            workers=args.workers,
        )

    try:
        raw_bytes = cli_hygiene.canonical_json_bytes(report)
        cli_hygiene.check_output_byte_limit(raw_bytes, max_bytes=MAX_OUTPUT_BYTES, label=SCHEMA)
        if args.out is not None:
            safe_outputs.write_exclusive_new_bytes(
                args.out,
                raw_bytes,
                max_bytes=MAX_OUTPUT_BYTES,
                label=SCHEMA,
                fsync=True,
            )
    except safe_outputs.SafeOutputError as exc:
        print(
            f"error: {safe_outputs.format_safe_output_error(exc, out_path=args.out, extra_roots=(REPO_ROOT,))}",
            file=sys.stderr,
        )
        return 2
    except (OSError, ValueError) as exc:
        print(f"error: {cli_hygiene.redact_cli_text(str(exc), extra_roots=(REPO_ROOT,))}", file=sys.stderr)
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
            f"elapsed={report['total_elapsed_s']}s | det_sha256={report['deterministic_results_sha256']} | sha256={digest}"
        )
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())

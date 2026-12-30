# Colab Pure-Stdlib Differential Stress-Fuzz & Decoupled Queue-Congestion Report

> **Framing & Fail-Closed Boundary:** AI-assisted personal hobby and learning prototype (agent-run; owner review pending). Every run, table, and scenario below is strictly **synthetic offline bookkeeping** (`synthetic: true`, `controls_flight: false`, `controls_robot: false`, `physical_operation_authorized: false`, `construction_authorized: false`, `site_approved: false`, `resolves_human_gate: false`, `human_review_still_required: true`, `software_auto_clears_unconfirmed_or_overdue: false`, `bg_gates_status: "BG-001..015 UNRESOLVED"`, `authorizes: []`). Preserves all **83/83 frozen files** (`82/82` immutable files + `strict_inputs.py`), all **65/65 pinned JSON files** (`0` new JSON files added), and `docs/index.html` (`482,978` B) byte-identical.

---

## 1. Execution Provenance & Reproduction

- **Harness:** `stress_fuzz_harness.py` (`SCHEMA = synthetic-aerial-stress-fuzz/1`, `GENERATOR_VERSION = "2"` on current `HEAD`; Wave 27 Colab campaign ran at commit `90f9812` with `GENERATOR_VERSION = "1"`, pure Python standard library, Python `3.9`–`3.13` AST-clean, zero third-party packages, zero private cross-module imports, `cli_hygiene.RedactingArgumentParser` + `_redact_cli_error` + `_finalize_errors` + `USAGE_ERROR:` / `REPORT_WRITE_FAILED:` stderr hygiene + atomic `check --out` via `safe_outputs.write_atomic_bytes` + exclusive `run --out` via `safe_outputs.write_exclusive_new_bytes`).
- **Colab Environment:** Ephemeral dedicated Colab CPU High-RAM runtime (`Linux`, `8` CPUs, Python `3.13.18`, zero GPU lock contention; session torn down immediately on completion).
- **Run Timestamp (UTC):** `2026-12-29T17:27:43Z` (`seed = 2026`, `workers = 8`, total wall-clock `72.526 s`).
- **Cross-Machine Reproducible Results Digest (`deterministic_results_sha256`):** `b78aa87f3a70bb343347a16aafd341e8ca2740fd5d697f38267c84790edaab46` (from the Wave 27 Colab `100k`/`20k`/`50k` campaign at commit `90f9812`, `generator_version: "1"`, hashing the timing-, timestamp-, and environment-free counts, scaling structure, and all 16 congestion regimes; full payload `11,042` bytes, `status: "pass"`, `total_counterexamples: 0`).
- **CI & 20th Integrity Gate (`stress_fuzz_harness.py check`, `generator_version: "2"`):** Promoted on `agy/stress-fuzz-gate20-hygiene-001` to the **20th CLI gate** in `repo_integrity_audit.py` (`stress-fuzz-harness`) and added to `.github/workflows/tests.yml` across the 4-Python matrix (`3.9`, `3.11`, `3.12`, `3.13`). Runs `100` DAG + `120` aux (including `6` `review_triage` 4-policy conservation/comparison checks, `6` `staffing_envelope` sweep/frontier/wait-parity checks, and `6` `explorer_report_verify` adversarial parity checks) + `160` decoupled congestion scenarios with strict 4×4 grid fail-closed `lag_invariance_verified` enforcement (`det_sha256=00fe72c1382c3d76415f1e993a129002da4bcbaec844bf5f74e6bccfe73991b6`, bit-identical across Python `3.9`–`3.13` in `< 10 s`; covered by `tests/test_stress_fuzz_harness.py` and `tests/test_cli_hygiene.py`).
- **Reproduction Commands:**
  - Current `HEAD` (`generator_version: "2"`): `python3 -B stress_fuzz_harness.py check` (reproduces `det_sha256=00fe72c1382c3d76415f1e993a129002da4bcbaec844bf5f74e6bccfe73991b6`).
  - Historical Wave 27 full-scale `170k` campaign (`det_sha256=b78aa87f...`, commit `90f9812`, `generator_version: "1"` — on current `HEAD` the same command runs the expanded `generator_version: "2"` `aux_fuzz` + fail-closed `congestion_sweep` suite and produces a distinct `v2` digest):

```bash
python3 -B stress_fuzz_harness.py run \
  --dag-count 100000 --aux-count 20000 --congestion-count 50000 \
  --seed 2026 --brute-force-every 50 --latency-sweep-every 25 --workers 0
```

---

## 2. `100,000`-Case Differential DAG & Delayed-Evidence Fuzz Results (`39.590 s`)

| Metric | Result |
| --- | --- |
| Total DAG cases (`seed = 2026..102025`) | `100,000` |
| Valid random/deep/boundary DAGs analyzed (`audit.validate_document` + `queue_lifecycle.analyze_document`) | `90,000` (`0` exceptions, `0` auto-cleared unconfirmed/missing jobs) |
| Adversarial cyclic DAGs injected & strictly rejected (`ValueError` matching `"cyclic"`) | `10,000` (`100.0%` rejected) |
| Exact minute-by-minute brute-force parity audits (`queue_lifecycle.verify_brute_force_parity`) | `1,885` (`0` mismatches) |
| Receipt-latency sensitivity sweeps (all 4 monotonic/irreversibility/no-fabrication invariants) | `4,000` (`100.0%` verified) |
| Boundary-minute (`0` & `10,080`) DAGs checked | `2,000` (`0` counterexamples) |
| Deep-chain (`40`-node) DAGs checked | `500` (`0` counterexamples) |
| **Total DAG counterexamples** | **`0`** (`counterexamples_truncated: false`) |

### Deep-Chain Scaling Curve (`N = 10..500` Nodes, Single-Thread Latency)

| Nodes (`N`) | Horizon (min) | Critical Minutes | Peak Review Queue Depth | `validate + analyze` Latency (ms) |
| --- | --- | --- | --- | --- |
| `10` | `71` | `27` | `9` | `2.671` |
| `50` | `137` | `87` | `33` | `8.498` |
| `100` | `252` | `170` | `79` | `17.488` |
| `250` | `534` | `404` | `193` | `64.205` |
| `500` | `1,033` | `824` | `386` | `213.252` |

Event-driven critical-minute compression scales cleanly below `0.22 s` even on a `500`-node linear prerequisite chain spanning `1,033` minutes (`824` critical transitions).

---

## 3. `20,000`-Case Payload Packing, Compaction & Oracle Security Fuzz Results (`10.787 s`)

| Fuzz Family | Cases Checked | Invariant Verified | Counterexamples |
| --- | --- | --- | --- |
| `explorer_payload.{pack,unpack}_explorer_payload` | `20,000` | Unconditional canonical idempotence `pack(x) == pack(unpack(x))` and lossless round-trip across BOTH `review_triage` and `queue_lifecycle` payloads with optional-object omissions (`summary`, `invariants`, `policy_comparison`), shuffled column headers, and chained `by_policy` aliases | **`0`** |
| `explorer_compaction.{compact_js,compact_css,compact_html}` | `20,000` | Idempotence (`compact(compact(s)) == compact(s)`) and non-expansion (`len(compact(s)) <= len(s)`) | **`0`** |
| `cli_hygiene` + `explorer_bundle_oracle` | `20,000` | Zero host-path leaks (`find_host_path_leak is None`), zero leaked usernames (`alice`/`bob`/`carol`/`dave`/`eve`), zero residual control chars, and zero lone surrogates across **both bare and suffixed** C0/C1/NEL control-split Unix/macOS/Windows/UNC/WSL paths in `safe_display_basename()` and full serialized `verify_v8_bundle_bytes()` (`errors` + `artifacts`), plus `memoryview` `usage_error` rejection | **`0`** |

---

## 4. `50,000`-Scenario Decoupled Stochastic Queue-Congestion & Delayed-Evidence Bottleneck Study (`22.141 s`)

To isolate pure evidence-upload lag from completion-timing drift and job-count scaling, every regime holds **`fixed_job_count = 14`** and **`fixed_survey_lag ~ U[0, 15]` min** (using a shared per-depth completion RNG stream across all four evidence-lag settings, with `8%` per-edge early-child completion perturbation and `10%` unrecorded-evidence rate), while independently sweeping **`evidence_lag_max_min ∈ {0, 10, 25, 60}`** × **`cascade_depth ∈ {1, 3, 6, 10}`** (`16` regimes × `3,125` scenarios = **`50,000` scenarios**) directly through unmodified `queue_lifecycle.analyze_document`:

| Max Evidence Lag (min) | Cascade Depth | Scenarios | Peak Queue `p50` | Peak Queue `p95` | Peak Queue Max | Queue Job-Min `p50` | Queue Job-Min `p95` | Irreversible Order-Violation Scenarios (%) | `cascade_only_jobs` (%) | Strict On-Time Upstream-Receipt-Only Jobs (%) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `0` | `1` | `3,125` | `2.0` | `14.0` | `14` | `82.0` | `588.8` | `27.008%` | `10.283%` | `6.009%` |
| `0` | `3` | `3,125` | `3.0` | `12.0` | `14` | `120.0` | `457.0` | `62.080%` | `12.414%` | `5.264%` |
| `0` | `6` | `3,125` | `4.0` | `11.0` | `13` | `169.0` | `376.0` | `87.328%` | `16.958%` | `5.330%` |
| `0` | `10` | `3,125` | `5.0` | `8.0` | `12` | `199.0` | `371.0` | `95.616%` | `21.573%` | `4.549%` |
| `10` | `1` | `3,125` | `4.0` | `14.0` | `14` | `149.0` | `655.8` | `27.008%` | `11.079%` | `0.789%` |
| `10` | `3` | `3,125` | `4.0` | `12.0` | `14` | `189.0` | `528.0` | `62.080%` | `14.107%` | `0.951%` |
| `10` | `6` | `3,125` | `5.0` | `11.0` | `13` | `239.0` | `457.8` | `87.328%` | `19.938%` | `1.177%` |
| `10` | `10` | `3,125` | `6.0` | `9.0` | `12` | `271.0` | `445.8` | `95.616%` | `26.267%` | `1.461%` |
| `25` | `1` | `3,125` | `5.0` | `14.0` | `14` | `261.0` | `797.0` | `27.008%` | `12.875%` | `0.491%` |
| `25` | `3` | `3,125` | `6.0` | `12.0` | `14` | `305.0` | `670.8` | `62.080%` | `17.143%` | `0.640%` |
| `25` | `6` | `3,125` | `6.0` | `11.0` | `13` | `355.0` | `578.0` | `87.328%` | `24.681%` | `0.873%` |
| `25` | `10` | `3,125` | `7.0` | `10.0` | `13` | `394.0` | `576.0` | `95.616%` | `33.429%` | `1.106%` |
| `60` | `1` | `3,125` | `8.0` | `14.0` | `14` | `541.0` | `1,155.4` | `27.008%` | `18.411%` | `0.464%` |
| `60` | `3` | `3,125` | `9.0` | `12.0` | `14` | `594.0` | `1,036.4` | `62.080%` | `23.509%` | `0.503%` |
| `60` | `6` | `3,125` | `10.0` | `12.0` | `14` | `658.0` | `955.0` | `87.328%` | `32.839%` | `0.553%` |
| `60` | `10` | `3,125` | `10.0` | `12.0` | `14` | `710.0` | `959.0` | `95.616%` | `42.208%` | `0.629%` |

### Key Synthetic Bottleneck Findings
1. **Exact invariance of irreversible order violations under pure evidence-upload lag:** Across all `50,000` decoupled scenarios, `Irreversible Order-Violation Scenarios (%)` stays **bit-for-bit identical** across `0 / 10 / 25 / 60` min max evidence lag at every fixed cascade depth (`27.008%`, `62.080%`, `87.328%`, `95.616%`), empirically confirming `audit.py`'s contract that delayed evidence receipts never create or retroactively erase `handoff_before_prerequisite` violations.
2. **Pure evidence-upload lag drives 3.6×–6.6× median backlog amplification:** Holding completion timing and job count (`14`) fixed, raising max evidence lag from `0 → 60` min raises median queue workload from **`82 → 541` job-minutes (`6.6×`)** at `depth = 1` and **`199 → 710` job-minutes (`3.6×`)** at `depth = 10`, doubling median peak review-queue depth (`5 → 10` at `depth = 10`; `2 → 8` at `depth = 1`).
3. **Distinguishing post-own-cause cascade dwell (`cascade_only_jobs`) from strict zero-own-cause on-time upstream waits:**
   - `cascade_only_jobs` (exact `queue_lifecycle.py` definition: jobs spending `>= 1` min queued solely for any prerequisite issue after own-cause clearance, including `confirmed_late` and out-of-order completions) nearly doubles at `depth = 10` from **`21.573% → 42.208%`** as max evidence lag rises `0 → 60` min.
   - By contrast, strictly on-time jobs with **`own_cause_queued_minutes == 0`**, no irreversible order violation, and `unconfirmed_prerequisite > 0` fall from **`4.549%–6.009%`** (at `lag = 0`, where downstream jobs clear their own receipt immediately and wait only on unrecorded upstream prerequisites) to **`0.464%–0.629%`** (at `lag = 60`, because delayed receipts also cause most downstream jobs to accrue their own `unconfirmed` dwell before clearing).
4. **Limits:** These metrics reflect synthetic uniform arrival and receipt-delay distributions for software bottleneck characterization only — not empirical field telemetry, staffing prescriptions, or authorization to relax human review gates.

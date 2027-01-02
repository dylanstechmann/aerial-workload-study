# Colab Pure-Stdlib Differential Stress-Fuzz & Decoupled Queue-Congestion Report

> **Framing & Fail-Closed Boundary:** AI-assisted personal hobby and learning prototype (agent-run; owner review pending). Every run, table, and scenario below is strictly **synthetic offline bookkeeping** (`synthetic: true`, `controls_flight: false`, `controls_robot: false`, `physical_operation_authorized: false`, `construction_authorized: false`, `site_approved: false`, `resolves_human_gate: false`, `human_review_still_required: true`, `software_auto_clears_unconfirmed_or_overdue: false`, `bg_gates_status: "BG-001..015 UNRESOLVED"`, `authorizes: []`). Preserves all **83/83 frozen files** (`82/82` immutable files + `strict_inputs.py`) and all **65/65 pinned JSON files** (`0` new JSON files added); `docs/index.html` (`494,628` B `<= 495,000` B `< 500,000` B, `<style>` `14,607` B) now verifies `synthetic-aerial-stress-fuzz/1` offline in Explorer v8 Section 10 as the **12th offline verified schema**.

---

## 1. Execution Provenance & Reproduction

- **Harness:** `stress_fuzz_harness.py` (`2,484` LOC, SHA-256 `8415177c59b0a41d1535a2299680085e0eefcb4acc3b1cfcc797b78490150d11`, `SCHEMA = synthetic-aerial-stress-fuzz/1`, `GENERATOR_VERSION = "3"` on current `HEAD`; Wave 27 Colab campaign ran at commit `90f9812` with `GENERATOR_VERSION = "1"`, pure Python standard library, Python `3.9`–`3.13` AST-clean, zero third-party packages, zero private cross-module imports, `cli_hygiene.RedactingArgumentParser` + `_redact_cli_error` + `_finalize_errors` + `USAGE_ERROR:` / `REPORT_WRITE_FAILED:` stderr hygiene + atomic `check --out` via `safe_outputs.write_atomic_bytes` + exclusive `run --out` via `safe_outputs.write_exclusive_new_bytes`).
- **Wave 29 Colab Environment (`generator_version: "3"`, latest full campaign):** Ephemeral dedicated Colab CPU High-RAM runtime (`Linux`, `8` CPUs, Python `3.13.18`, zero GPU lock contention; session torn down immediately on completion).
- **Wave 29 Run Timestamp (UTC):** `2027-01-02T01:26:46Z` (`seed = 2026`, `workers = 8`, total wall-clock `114.783 s`: `dag=38.151 s`, `aux=55.573 s`, `congestion=21.049 s`; payload `11,346` bytes, `status: "pass"`, `total_counterexamples: 0`; verified locally via `python3 -B explorer_report_verify.py verify` `OK | artifacts=1/1 | meta=1 | conservation=pass | lineage=pass` and dropped directly into Offline Audit Explorer v8 Section 10 with `ARTIFACT VALID` / `PASS`).
- **Wave 29 Cross-Machine Reproducible Results Digest (`deterministic_results_sha256`, `v3` `100k`/`20k`/`50k`):** `32c9a6bfa76d0b88b0e2d2ef55445033ab8907cb9f208eb081d5a2b30feba630` (hashing all timing-, timestamp-, and environment-free counts, scaling structure, expanded `aux_fuzz` checks including `bundle_pipeline_checked: 40` = `120` exported bundles and `cli_hygiene_deep_checked: 20000`, `lag_invariance_verified: true`, and all 16 congestion regimes).
- **Historical Wave 27 Digest (`generator_version: "1"`, commit `90f9812`, `2026-12-29T17:27:43Z`, `72.526 s`):** `b78aa87f3a70bb343347a16aafd341e8ca2740fd5d697f38267c84790edaab46` (`11,042` bytes, `0` counterexamples).
- **CI & 20th Integrity Gate (`stress_fuzz_harness.py check`, `generator_version: "3"`):** Runs `100` DAG + `120` aux (including `6` `review_triage`, `6` `staffing_envelope`, `6` `explorer_report_verify`, **`1` randomized 3-bundle `export -> verify -> self-identity & swap-antisymmetric diff -> 3-bundle reversal-antisymmetric telescoping series` pipeline** (`BUNDLE_PIPELINE_STRIDE = 120` at `(i + 1) % 120 == 0`; `export_bundle`, forward `diff_bundles(s0, s1)`, and forward `analyze_series` run cryptographic `replay=True`), and **`120` deep O(1)-memory `cli_hygiene` / privacy-pointer fuzz cases**) + `160` decoupled congestion scenarios with strict 4×4 grid fail-closed `lag_invariance_verified` enforcement (`det_sha256=50d0365fc402b4c52783be7ac3d634a3814317a37c88d48d9633d85de512f280`, bit-identical across Python `3.9`–`3.13` in `< 8 s`; wired as Gate #20 `stress-fuzz-harness` in `repo_integrity_audit.py` and `.github/workflows/tests.yml`; covered by `tests/test_stress_fuzz_harness.py` and `tests/test_cli_hygiene.py`).
- **Reproduction Commands:**
  - Current `HEAD` (`generator_version: "3"`): `python3 -B stress_fuzz_harness.py check` (reproduces `det_sha256=50d0365fc402b4c52783be7ac3d634a3814317a37c88d48d9633d85de512f280`).
  - Full-scale `170k` `generator_version: "3"` campaign (reproduces `det_sha256=32c9a6bfa76d0b88b0e2d2ef55445033ab8907cb9f208eb081d5a2b30feba630`; verify any emitted report offline via `python3 -B explorer_report_verify.py verify /tmp/stress-fuzz.json` or drop into `docs/index.html` Section 10 — never commit emitted JSON files into the repository):

```bash
python3 -B stress_fuzz_harness.py run \
  --dag-count 100000 --aux-count 20000 --congestion-count 50000 \
  --seed 2026 --brute-force-every 50 --latency-sweep-every 25 --workers 0
```

---

## 2. `100,000`-Case Differential DAG & Delayed-Evidence Fuzz Results (`38.151 s` in `v3`; `39.590 s` in `v1`)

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

### Deep-Chain Scaling Curve (`N = 10..500` Nodes, Single-Thread Latency, Wave 29 `v3`)

| Nodes (`N`) | Horizon (min) | Critical Minutes | Peak Review Queue Depth | `validate + analyze` Latency (ms) |
| --- | --- | --- | --- | --- |
| `10` | `71` | `27` | `9` | `3.205` |
| `50` | `137` | `87` | `33` | `8.403` |
| `100` | `252` | `170` | `79` | `16.402` |
| `250` | `534` | `404` | `193` | `63.516` |
| `500` | `1,033` | `824` | `386` | `205.114` |

Event-driven critical-minute compression scales cleanly below `0.21 s` even on a `500`-node linear prerequisite chain spanning `1,033` minutes (`824` critical transitions).

---

## 3. `20,000`-Case Expanded Auxiliary, 3-Bundle Pipeline & O(1)-Memory Hygiene Fuzz Results (`55.573 s` in `v3`)

| Fuzz Family | Cases Checked (`v3`) | Invariant Verified | Counterexamples |
| --- | --- | --- | --- |
| `explorer_payload.{pack,unpack}_explorer_payload` | `20,000` | Unconditional canonical idempotence `pack(x) == pack(unpack(x))` and lossless round-trip across BOTH `review_triage` and `queue_lifecycle` payloads with optional-object omissions (`summary`, `invariants`, `policy_comparison`), shuffled column headers, and chained `by_policy` aliases | **`0`** |
| `explorer_compaction.{compact_js,compact_css,compact_html}` | `20,000` | Idempotence (`compact(compact(s)) == compact(s)`) and non-expansion (`len(compact(s)) <= len(s)`) | **`0`** |
| `cli_hygiene` + `explorer_bundle_oracle` | `20,000` | Zero host-path leaks (`find_host_path_leak is None`), zero leaked usernames (`alice`/`bob`/`carol`/`dave`/`eve`), zero residual control chars, and zero lone surrogates across **both bare and suffixed** C0/C1/NEL control-split Unix/macOS/Windows/UNC/WSL paths in `safe_display_basename()` and full serialized `verify_v8_bundle_bytes()` (`errors` + `artifacts`), plus `memoryview` `usage_error` rejection | **`0`** |
| `review_triage` (4-policy + self-diff/antisymmetry) | `1,000` | 4-policy conservation, `audit_auto_cleared_count == 0`, `zero_future_peeking_causal_policy`, mandatory `policy_comparison`, non-empty self-diff identity, and exact-key swap antisymmetry | **`0`** |
| `staffing_envelope` (48-cell / 8-frontier / wait parity) | `1,000` | Exact 48-cell / 8-frontier counts, wait/non-auto-clear invariants, post-steady-state zero churn & non-degrading SLA, Graham-anomaly accounting, and minute-by-minute `verify_wait_times_against_audit` | **`0`** |
| `explorer_report_verify` (adversarial & cap parity) | `1,000` | Bare/suffixed host-path, username, control-char, lone-surrogate, top-level & item-level `memoryview` display-name/leak checks, and over-cap `MAX_BUNDLE_BYTES` / `MAX_ARTIFACT_BYTES` parity vs `explorer_bundle_oracle` with zero leaks | **`0`** |
| **3-bundle provenance pipeline (`export -> verify -> diff -> series`)** | **`40`** (`120` exported bundles) | End-to-end randomized 3-bundle `artifact_bundle_export.export_bundle(..., include_handoffs=True)` (with `replay=True` self-verification) -> `artifact_bundle_verify.verify_bundle()` -> `artifact_bundle_diff.diff_bundles()` self-identity (`diff(A, A)`) and swap antisymmetry (`diff(A, B)` vs `diff(B, A)` with `replay=True`) -> `artifact_bundle_series.analyze_series()` exact integer telescoping (`sum(steps) == net`, `replay=True`) & reversal antisymmetry (`series(s2, s1, s0)`) -> `explorer_bundle_oracle.verify_v8_bundle_bytes()` diff+series co-drop validation | **`0`** |
| **Deep O(1)-memory `cli_hygiene` & privacy-pointer fuzz** | **`20,000`** | Multi-word Windows user-profile paths, control-split Windows/POSIX (`/home`, `/Users`) & UNC paths, lone surrogates, and cross-key UNC nested forbidden privacy keys across `cli_hygiene.redact_host_paths()`, `redact_cli_text()`, `find_host_path_leak()`, `finalize_redacted_errors()`, and `find_forbidden_privacy_keys()` (1 MB repeated-token timing/heap stress checks live in `tests/test_cli_hygiene.py`) | **`0`** |

---

## 4. `50,000`-Scenario Decoupled Stochastic Queue-Congestion & Delayed-Evidence Bottleneck Study (`21.049 s` in `v3`; `22.141 s` in `v1`)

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

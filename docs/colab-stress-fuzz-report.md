# Colab Pure-Stdlib Differential Stress-Fuzz & Stochastic Queue-Congestion Report

> **Framing & Fail-Closed Boundary:** AI-assisted personal hobby and learning prototype (agent-run; owner review pending). Every run, table, and scenario below is strictly **synthetic offline bookkeeping** (`synthetic: true`, `controls_flight: false`, `controls_robot: false`, `physical_operation_authorized: false`, `construction_authorized: false`, `site_approved: false`, `resolves_human_gate: false`, `human_review_still_required: true`, `software_auto_clears_unconfirmed_or_overdue: false`, `BG-001..015 UNRESOLVED`). Preserves all **83/83 frozen files** (`82/82` immutable files + `strict_inputs.py`), all **65/65 pinned JSON files** (`0` new JSON files added), and `docs/index.html` (`482,978` B) byte-identical.

---

## 1. Execution Provenance & Reproduction

- **Harness:** `stress_fuzz_harness.py` (`SCHEMA = synthetic-aerial-stress-fuzz/1`, pure Python standard library, Python `3.9`–`3.13` AST-clean, zero third-party packages, zero private cross-module imports).
- **Colab Environment:** Ephemeral dedicated Colab CPU High-RAM runtime (`Linux`, `8` CPUs, Python `3.13.18`, zero GPU lock contention; session torn down immediately on completion).
- **Run Timestamp (UTC):** `2026-12-29T17:07:40Z` (`seed = 2026`, `workers = 8`, total wall-clock `108.028 s`).
- **Canonical JSON Output Receipt:** `8,619` bytes, SHA-256 `721cc4c08a22aec955049b93c4abe6ee11eb930538706acf2d145b12e8e1929e` (`status: "pass"`, `total_counterexamples: 0`).
- **Local Quick Regression Gate:** `python3 -B stress_fuzz_harness.py check` (runs `200` DAG + `200` aux + `320` congestion scenarios in ~4 s; covered by `tests/test_stress_fuzz_harness.py`).
- **Full-Scale Reproduction Command:**

```bash
python3 -B stress_fuzz_harness.py run \
  --dag-count 100000 --aux-count 20000 --congestion-count 50000 \
  --seed 2026 --brute-force-every 50 --latency-sweep-every 25 --workers 0
```

---

## 2. `100,000`-Case Differential DAG & Delayed-Evidence Fuzz Results (`61.597 s`)

| Metric | Result |
| --- | --- |
| Total DAG cases (`seed = 2026..102025`) | `100,000` |
| Valid random/deep/boundary DAGs analyzed (`audit.validate_document` + `queue_lifecycle.analyze_document`) | `90,000` (`0` exceptions, `0` auto-cleared unconfirmed/missing jobs) |
| Adversarial cyclic DAGs injected & rejected by `audit.validate_document` | `10,000` (`100.0%` rejected) |
| Exact minute-by-minute brute-force parity audits (`queue_lifecycle.verify_brute_force_parity`) | `1,885` (`0` mismatches) |
| Receipt-latency sensitivity sweeps (all 4 monotonic/irreversibility/no-fabrication invariants) | `4,000` (`100.0%` verified) |
| Boundary-minute (`0` & `10,080`) DAGs checked | `2,000` (`0` counterexamples) |
| Deep-chain (`40`-node) DAGs checked | `500` (`0` counterexamples) |
| **Total DAG counterexamples** | **`0`** |

### Deep-Chain Scaling Curve (`N = 10..500` Nodes, Single-Thread Latency)

| Nodes (`N`) | Horizon (min) | Critical Minutes | Peak Review Queue Depth | `validate + analyze` Latency (ms) |
| --- | --- | --- | --- | --- |
| `10` | `71` | `27` | `9` | `3.777` |
| `50` | `137` | `87` | `33` | `11.488` |
| `100` | `252` | `170` | `79` | `23.736` |
| `250` | `534` | `404` | `193` | `94.505` |
| `500` | `1,033` | `824` | `386` | `327.397` |

Event-driven critical-minute compression scales smoothly below `0.33 s` even on a `500`-node linear prerequisite chain spanning `1,033` minutes (`824` critical transitions).

---

## 3. `20,000`-Case Payload Packing, Compaction & Oracle Security Fuzz Results (`17.797 s`)

| Fuzz Family | Cases Checked | Invariant Verified | Counterexamples |
| --- | --- | --- | --- |
| `explorer_payload.{pack,unpack}_explorer_payload` | `20,000` | Unconditional canonical idempotence `pack(x) == pack(unpack(x))` and lossless round-trip across shuffled columns, optional columns, and chained `by_policy` aliases | **`0`** |
| `explorer_compaction.{compact_js,compact_css,compact_html}` | `20,000` | Idempotence (`compact(compact(s)) == compact(s)`) and non-expansion (`len(compact(s)) <= len(s)`) | **`0`** |
| `cli_hygiene` + `explorer_bundle_oracle` | `20,000` | Zero host-path leaks (`find_host_path_leak is None`) and zero lone surrogates across C0/C1/NEL control-split Unix/macOS/Windows/UNC/WSL paths + `memoryview` `usage_error` rejection | **`0`** |

---

## 4. `50,000`-Scenario Stochastic Queue-Congestion & Delayed-Evidence Bottleneck Study (`28.623 s`)

Swept **`16` operating regimes** (`4` maximum evidence-upload lags `0 / 10 / 25 / 60` min × `4` prerequisite cascade depths `1 / 3 / 6 / 10`; `3,125` stochastic scenarios per regime = `50,000` scenarios total) directly through unmodified `queue_lifecycle.analyze_document` (exact event-driven `audit.py` bookkeeping, `8%` per-edge early-child handoff perturbation, `10%` unrecorded-evidence rate):

| Max Evidence Lag (min) | Cascade Depth | Scenarios | Peak Queue `p50` | Peak Queue `p95` | Peak Queue Max | Queue Job-Min `p50` | Queue Job-Min `p95` | Irreversible Order-Violation Scenarios (%) | Cascade-Only Queued Jobs (%) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `0` | `1` | `3,125` | `1.0` | `5.0` | `5` | `9.0` | `71.0` | `26.848%` | `12.288%` |
| `0` | `3` | `3,125` | `2.0` | `5.0` | `7` | `40.0` | `108.0` | `62.080%` | `16.165%` |
| `0` | `6` | `3,125` | `3.0` | `7.0` | `10` | `95.0` | `207.6` | `87.232%` | `19.456%` |
| `0` | `10` | `3,125` | `5.0` | `8.0` | `12` | `199.0` | `371.0` | `95.616%` | `21.573%` |
| `10` | `1` | `3,125` | `3.0` | `5.0` | `5` | `48.0` | `107.8` | `34.752%` | `15.878%` |
| `10` | `3` | `3,125` | `4.0` | `6.0` | `7` | `93.0` | `171.0` | `73.824%` | `21.879%` |
| `10` | `6` | `3,125` | `5.0` | `7.0` | `10` | `174.0` | `286.0` | `93.856%` | `26.262%` |
| `10` | `10` | `3,125` | `7.0` | `10.0` | `13` | `317.0` | `485.0` | `99.072%` | `29.246%` |
| `25` | `1` | `3,125` | `4.0` | `5.0` | `5` | `110.0` | `188.0` | `43.776%` | `23.597%` |
| `25` | `3` | `3,125` | `5.0` | `7.0` | `7` | `180.0` | `271.0` | `85.056%` | `29.495%` |
| `25` | `6` | `3,125` | `7.0` | `9.0` | `10` | `306.0` | `446.0` | `97.952%` | `34.509%` |
| `25` | `10` | `3,125` | `8.0` | `11.0` | `14` | `508.0` | `701.0` | `99.936%` | `37.586%` |
| `60` | `1` | `3,125` | `5.0` | `5.0` | `5` | `268.0` | `393.0` | `53.376%` | `33.568%` |
| `60` | `3` | `3,125` | `7.0` | `7.0` | `7` | `414.0` | `555.0` | `94.208%` | `39.936%` |
| `60` | `6` | `3,125` | `9.0` | `10.0` | `10` | `648.0` | `853.8` | `99.840%` | `44.246%` |
| `60` | `10` | `3,125` | `12.0` | `13.0` | `14` | `1,001.0` | `1,274.0` | `100.000%` | `47.280%` |

### Key Synthetic Bottleneck Findings
1. **Super-linear multiplicative coupling between upload lag and cascade depth:** Raising maximum evidence-upload lag from `0 → 60` min multiplies median review-queue workload by **`5.0×`** at `cascade_depth = 10` (`199 → 1,001` job-minutes; `p95 = 1,274`) and raises median peak queue depth from `5 → 12` (`max = 14`).
2. **Cascade-only queueing dominates under delayed receipts:** At `60` min max evidence lag and `depth = 10`, **`47.28%`** of all jobs enter the review queue *solely* because an upstream prerequisite's evidence receipt is delayed — even when the downstream job itself finished on time.
3. **Irreversible order-violation saturation:** With deep chains (`depth >= 6`) and delayed uploads, scenarios with at least one irreversible `handoff_before_prerequisite` violation exceed `93.9%–100.0%`, reinforcing why delayed-evidence receipts cannot retroactively erase order violations in `audit.py`.
4. **Limits:** These numbers reflect synthetic uniform/correlated arrival generators for software bottleneck characterization only — not empirical field telemetry, staffing prescriptions, or authorization to relax human review gates.

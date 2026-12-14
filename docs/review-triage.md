# Additive bounded S3 crew-review triage simulator & differential log comparator

An AI-assisted, agent-run, owner-review-pending additive pure-standard-library
module ([review_triage.py](../review_triage.py), Python 3.9–3.13 compatible)
built strictly on unmodified frozen [audit.py](../audit.py), frozen
[review_decision.py](../review_decision.py),
[queue_lifecycle.py](../queue_lifecycle.py),
[strict_inputs.py](../strict_inputs.py),
[safe_outputs.py](../safe_outputs.py), and
[cli_hygiene.py](../cli_hygiene.py). It leaves all **83 frozen files** (82
immutable files plus `strict_inputs.py`) and all **65/65 JSON files**
byte-identical.

## Purpose & capabilities

`queue_lifecycle.py` analyzes unbounded `audit.py` review-queue dynamics on a
single handoff log, while `settlement_007_dispatch_audit.py` models crew S3
review windows only for one fixed 3-day storm schedule on `handoffs.json`.
`review_triage.py` bridges them across any `synthetic-aerial-handoffs/1` log
through three subcommands:

1. **`simulate` (`synthetic-aerial-review-triage/1`):**
   - Schedules simulation-only S3 human review triage in exact
     `O((N + E) log(N + E))` event-driven priority-queue time over declared
     disjoint half-open shift windows `[start, end)` (`--shift START:END` or
     `--shift LABEL=START:END`, repeatable; or explicit `--zero-capacity`) with
     configurable `--review-minutes-per-item` (`1..1440`, default `10`),
     optional `--horizon` (default `max(steady_state_minute, max_shift_end)`),
     early `--out` preflight via `safe_outputs.preflight_exclusive_target()`
     (and `preflight_atomic_target()` for `check`), shared `cli_hygiene.py`
     host-path redaction and input/root validation, and early
     `max_output_bytes` fail-closed size guards before serializing large graphs.
   - Supports four **strictly causal** triage priority policies evaluated only
     from unmodified `audit.py` state visible at `triage_start_minute` (zero
     future peeking):
     - `audit_queue_order`: `(due_minute, scenario_id, job_id)`
     - `root_cause_first`: `(-active_downstream_issues_caused, topological_depth, due_minute, scenario_id, job_id)`
     - `irreversible_first`: `(severity_rank, due_minute, scenario_id, job_id)` where `handoff_before_prerequisite` (`0`) precedes `overdue` (`1`), `unconfirmed` (`2`), and cascade-only recoverable issues (`3`)
     - `oldest_entry_first`: `(first_queued_minute, due_minute, scenario_id, job_id)`
   - Partitions every ever-queued job into four mutually exclusive outcomes
     satisfying exact conservation (`triaged_persistent +
     triaged_transient_churn + untriaged_persistent +
     organically_cleared_without_triage == ever_queued_job_count`) and exact
     shift-minute conservation (`total_triage_minutes + idle_shift_minutes ==
     total_shift_capacity_minutes`), separating useful triage of persistent
     exceptions from avoidable review churn on transient delayed-receipt items.
   - Emits simulation-only `acknowledged_in_simulation` assignments aligned with
     frozen `review_decision.py` and directly verifies against
     `audit.audit_document(doc, as_of=horizon)` that `audit_auto_cleared_count`
     is always `0` (`software_auto_clears_unconfirmed_or_overdue: false`).
   - Note on discrete non-preemptive scheduling: appending a later shift (or
     extending the last shift) is guaranteed monotonically non-increasing for
     `untriaged_persistent_count`, whereas lowering `review_minutes_per_item`
     amid brief transient arrivals (or extending shift duration into transient
     arrivals) can exhibit classical Graham scheduling anomalies — directly
     swept and surfaced by companion [staffing_envelope.py](../staffing_envelope.py)
     ([docs/staffing-envelope.md](staffing-envelope.md)).
2. **`compare` (`synthetic-aerial-lifecycle-comparison/1`):**
   - Compares any two `synthetic-aerial-handoffs/1` logs (`--baseline` vs
     `--candidate`) on a shared common horizon (default
     `max(steady_state(baseline), steady_state(candidate))`), reporting exact
     document-, scenario-, and job-level deltas across all 5 dwell causes,
     `own_cause` vs `cascade_only` queueing, irreversible ordering violations,
     peak depth, and steady-state horizon while classifying `shared`,
     `added_in_candidate`, and `removed_in_candidate` scenarios and jobs.
   - Satisfies exact identity (`compare(A, A) == 0`) and exact antisymmetry
     (`compare(A, B) == -compare(B, A)`).
3. **`check` (`synthetic-aerial-review-triage-check/1`):**
   - Verifies 7 pinned files (`audit.py`, `review_decision.py`, all 4 canonical
     handoff fixtures, and
     `examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json`)
     via `strict_inputs.py`, proves 4-way and shift-minute conservation,
     cross-verifies every unique triaged slot across all 4 policies against
     frozen `review_decision.py`, proves exact day-by-day aggregate
     `settlement-007` 72h 3-day carryover parity (`30 / 10 / 50` min/d, `0`
     Day-1 / `2` Day-2 / `0` Day-3-morning / `0` Day-3 carryover, `90` min
     total, `3` organically cleared transient jobs, `0` storm overlap, `0`
     auto-cleared; note that `audit_queue_order` sorts globally by
     `(due_minute, scenario_id, job_id)` across scenarios whereas
     `settlement_007_dispatch_audit.py` concatenates per-scenario queues, so
     Day-2 evening triages `d2-parcel-02` vs `d2-bw-016-restoration-photos`
     before Day-3 morning drains the remaining 2 carryover items), verifies
     document-, scenario-, and job-level comparison identity and antisymmetry,
     checks byte-exact determinism, and enforces fail-closed safety and
     host-path redaction invariants. Wired as the **13th CLI gate** in
     `repo_integrity_audit.py` and in `.github/workflows/tests.yml`.

## Canonical scenario findings

| Case | Shifts (`R=10 min/item`) | Notable analytical finding |
| --- | --- | --- |
| `settlement-007` 72h replay | `d1=1170:1200`, `d2=2610:2620`, `d3m=3360:3380`, `d3e=4050:4080` | Aggregate day-by-day parity: `9` persistent triaged (`90 min`), `3` late `bw-009` jobs cleared organically, `2` Day-2 carryover drained Day-3 morning, `0` storm overlap, `0` auto-cleared (global `due_minute` tie-break picks `d2-parcel-02` on Day-2 evening vs `settlement_007_dispatch_audit.py`'s scenario-grouped `d2-bw-016`) |
| `handoffs-with-dependencies.json` | `tight=55:75` | Policy divergence: `audit_queue_order` & `root_cause_first` pick `parcel-02, parcel-03` leaving irreversible `bw-016` untriaged; `irreversible_first` picks `bw-016, parcel-02`; `oldest_entry_first` picks `parcel-02, bw-016` |
| `handoffs-with-delayed-evidence.json` | `early=30:50` vs `post=45:75` | Early shift spends `20 min` on avoidable transient churn (`recipient-delivery` clears mid-triage @ m=42); post-receipt shift spends `0 min` (`2` organically cleared) |
| `examples/multi-job-retrieval-handoffs.json` | `partial=15:35` | `2` of `4` persistent unconfirmed jobs triaged, `2` carryover; all `4` remain `in_review_queue: true` in `audit.py` |
| `handoffs.json` -> `handoffs-with-dependencies.json` | Differential (`m=58` shared horizon) | `2` changed jobs: `bw-016` adds irreversible `handoff_before_prerequisite` (`+12m` cascade-only); `parcel-03` shifts from `13m` own-cause overdue to `4m` cascade-only (`unconfirmed_prerequisite`) |

## CLI usage & exit codes

```bash
python3 -B review_triage.py simulate handoffs-with-dependencies.json \
  --shift tight=55:75 --policy irreversible_first
python3 -B review_triage.py simulate handoffs-with-delayed-evidence.json \
  --shift early=30:50 --out /tmp/triage-early.json
python3 -B review_triage.py compare \
  --baseline handoffs.json \
  --candidate handoffs-with-dependencies.json \
  --out /tmp/lifecycle-diff.json
python3 -B review_triage.py check
python3 -B review_triage.py check --json --out /tmp/review-triage-check.json
```

- Exit codes:
  - `0`: success (`valid: true` for `check`).
  - `1`: validation, schema, JSON parse (including `>4300`-digit integers on
    Python 3.9, duplicate keys, nonfinite floats, deep nesting), SHA-256
    mismatch, or `check` drift/failure (`VALIDATION_ERROR` / `FAIL`).
  - `2`: invalid CLI usage or shift/horizon bounds (`USAGE_ERROR`, including
    overlapping shifts, shift end exceeding explicit horizon, or symlinked /
    symlinked-parent `--repo-root`), unsafe input I/O (`UNSAFE_IO`), or output
    exceeding byte limits / unusable `--out` destination
    (`REPORT_WRITE_FAILED`).

## Non-claims

- Strictly synthetic offline bookkeeping only. Triage simulations and
  differential log comparisons never fly hardware, never establish survey
  control, never approve any site, never auto-clear unconfirmed or overdue jobs
  in `audit.py`, never resolve any `BG-001..015` human gate, and never validate
  real human operator workload or fatigue (`synthetic: true`, `authorizes: []`,
  `controls_flight: false`, `controls_robot: false`,
  `physical_operation_authorized: false`, `construction_authorized: false`,
  `site_approved: false`, `resolves_human_gate: false`,
  `human_review_still_required: true`,
  `software_auto_clears_unconfirmed_or_overdue: false`).
- Owner review remains pending.

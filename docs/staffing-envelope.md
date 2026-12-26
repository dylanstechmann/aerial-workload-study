# Additive staffing-envelope, inverse capacity, SLA wait, policy-dominance & Graham-anomaly analyzer

An AI-assisted, agent-run, owner-review-pending additive pure-standard-library
module ([staffing_envelope.py](../staffing_envelope.py), Python 3.9–3.13
compatible) built strictly on unmodified frozen [audit.py](../audit.py), frozen
[review_decision.py](../review_decision.py),
[queue_lifecycle.py](../queue_lifecycle.py),
[review_triage.py](../review_triage.py),
[settlement_007_dispatch_audit.py](../settlement_007_dispatch_audit.py),
[strict_inputs.py](../strict_inputs.py),
[safe_outputs.py](../safe_outputs.py), and
[cli_hygiene.py](../cli_hygiene.py). It leaves all **83 frozen files** (82
immutable files plus `strict_inputs.py`), all **65/65 JSON files**, and
`docs/index.html` byte-identical.

## Purpose & capabilities

`review_triage.py` simulates bounded S3 crew-review triage for one fixed shift
schedule at a time. `staffing_envelope.py` solves the **inverse staffing and
envelope problem** across any `synthetic-aerial-handoffs/1` log and across the
72-hour `settlement-007` post-storm recovery replay through two CLI subcommands
and a pure-stdlib programmatic API:

1. **`sweep` (`synthetic-aerial-staffing-envelope/1`):**
   - Sweeps the Cartesian grid
     `receipt_deltas x review_minutes x shift_starts x shift_durations x policies`
     on a shared common horizon (default
     `max(max_steady_state_across_shifted_docs, max_shift_end)`) with strict
     validation: non-bool integers, unique sorted ranges (`shift_starts` in
     `0..10080`, `shift_durations` in `1..10080` with
     `shift_start + shift_duration <= 10080` and `<= horizon`, `review_minutes`
     in `1..120`, `receipt_deltas` in `0..10080`, optional `sla_max_wait` in
     `0..10080`, `policies` subset of `review_triage.POLICIES`, and
     `--receipt-scope` in `{all_recorded, delayed_only}`), strict
     **`MAX_GRID_CELLS = 512`** and **`MAX_SCENARIO_CELLS = 4096`** budgets
     enforced before execution, early non-creating `--out` preflight via
     `safe_outputs.preflight_exclusive_target()`, shared `cli_hygiene.py`
     host-path redaction and input-name validation, and uniform
     `--max-output-bytes` enforcement (plus an early `600`-byte/cell lower-bound
     guard) before both stdout and `--out`.
   - Receipt-latency shifting delegates to unmodified `queue_lifecycle.py`
     semantics: failing closed (`ValidationError`, exit `1`) rather than
     clamping if any shifted `evidence_minute > 10080`, and never fabricating
     receipts for `evidence_recorded: false` handoffs. Under the default
     `--receipt-scope all_recorded`, confirmed handoffs (`evidence_recorded: true`)
     with an omitted `evidence_minute` are shifted from `completed_minute` to
     `completed_minute + delta`; under `--receipt-scope delayed_only`, only
     confirmed handoffs carrying an explicit `evidence_minute` are shifted.
   - Certifies `audit_py_auto_cleared_count == 0` (verified directly against
     unmodified `audit.audit_document()`) and exact 4-way job conservation
     (`triaged_persistent + triaged_transient_churn + untriaged_persistent +
     organically_cleared_without_triage == ever_queued_job_count`) for every
     scenario and document cell.
   - Computes exact `max_triage_wait_minutes` as the maximum over triaged jobs
     of `triage_start_minute - active_queue_entry_minute`, where
     `active_queue_entry_minute()` resolves the start minute of the contiguous
     active queue spell containing `triage_start_minute` (`0` when 0 jobs are
     triaged and 0 persistent jobs remain untriaged; `null` / SLA-infeasible
     whenever `untriaged_persistent_count > 0`). On valid `audit.py` logs,
     every queued job satisfies the **Single-Interval Contiguity Theorem**
     (pre-completion `overdue` ends at `completed_minute - 1` and all
     post-completion queue causes begin at `completed_minute` and clear
     monotonically, so a job never leaves and re-enters `review_queue`), while
     `active_queue_entry_minute()` handles multi-spell intervals cleanly in
     general.
   - Aggregates **inverse capacity frontiers** per
     `(scenario, receipt_delta, review_minutes_per_item, policy)` and at the
     combined document level:
     - `min_shift_duration_for_zero_carryover_by_start`
     - `min_shift_duration_for_sla_by_start` (when `--sla-max-wait` is given)
     - `earliest_zero_churn_shift_start` and
       `earliest_zero_churn_min_shift_duration`
     - `graham_anomalies`: adjacent swept duration pairs `(shift_start, dur_small, dur_large)`
       where a strictly longer swept shift strictly worsens
       `untriaged_persistent_count`, `triaged_transient_churn_count`, or
       `max_triage_wait_minutes` (adjacent comparison is complete because all
       three metrics are totally ordered and keeps output `O(cells)`),
       complemented by `review_rate_graham_anomalies` comparing adjacent swept
       review rates (`review_minutes_small < review_minutes_large`) where a
       strictly faster reviewer strictly worsens metrics amid transient
       arrivals.
   - Aggregates **policy dominance** (`policy_divergence_cells`) whenever swept
     policies disagree on `untriaged_persistent_count`,
     `triaged_transient_churn_count`, or `max_triage_wait_minutes`, naming the
     exact best policy set per metric.
2. **Multi-day `settlement-007` 72h recovery envelope
   (`evaluate_settlement_007_envelope()`):**
   - Verifies exact baseline 4-shift carryover parity at `10 min/item` across
     all 4 policies (`30 / 10 / 50 min/d`, `0` Day-1 / `2` Day-2 / `0`
     Day-3-morning / `0` Day-3 carryover, `90 min` total, `9` persistent
     triaged, `3` organically cleared, `0` storm overlap, `0` auto-cleared,
     baseline `max_triage_wait_minutes = 1184`) against pinned
     `examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json`.
   - Sweeps `review_minutes` (`5, 10, 15, 20`) × uniform storm-free daily
     evening shift capacities (`30, 40, 50, 60, 70, 80 min/day` starting at
     `D1 19:30`, `D2 19:30`, `D3 19:30`) across all 4 policies (`96` cells,
     `0` storm overlap, `0` auto-cleared), reporting exact minimum daily
     capacities on the swept `10`-min-step grid eliminating Day-2 & Day-3
     carryover (`30 / 30 / 50 / 60 min/day`, versus the continuous 3-item/day
     threshold `15 / 30 / 45 / 60 min/day`).
3. **`check` (`synthetic-aerial-staffing-envelope-check/1`):**
   - Verifies 7 pinned files (`audit.py`, `review_decision.py`, all 4 canonical
     handoff fixtures, and
     `examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json`)
     via `strict_inputs.py`, runs canonical sweeps across all 4 fixtures plus
     the `settlement-007` 72h recovery envelope, verifies brute-force
     minute-by-minute wait-time parity directly against `audit.audit_document()`,
     certifies zero auto-clearing, exact 4-way conservation, byte-exact
     determinism, and fail-closed safety invariants. Wired as the **14th CLI
     gate** (`staffing-envelope`) in `repo_integrity_audit.py` and in
     `.github/workflows/tests.yml`.

## Canonical empirical findings

| Fixture / study | Sweep / schedule | Notable analytical finding |
| --- | --- | --- |
| `handoffs.json` | `starts=46,58,60`, `durs=20,30,40`, `R=10`, `deltas=0,10` | At `delta=+10` (`bw-009` receipt `49->59`), shift `[58, 88)` exposes a **3-metric policy dominance cell**: `irreversible_first` picks `overdue` `parcel-03` during `[58, 68)` while `bw-009` clears organically at `m=59`, achieving `0` carryover, `0` churn, and `22 min` wait (keeping `earliest_zero_churn_shift_start=58`) vs `1` carryover, `1` churn, and `null` wait under the other 3 policies (pushing their zero-churn start `58->60`) |
| `handoffs-with-dependencies.json` | `starts=55`, `durs=20,30`, `R=10`, `sla=20` | Policy divergence on both `[55, 75)` (scenario carryover split) and `[55, 85)` (`max_triage_wait_minutes = 20` and `sla_satisfied = true` under `irreversible_first`/`oldest_entry_first` vs `29` and `sla_satisfied = false` under `audit_queue_order`/`root_cause_first`) |
| `handoffs-with-delayed-evidence.json` | `starts=30,42,52`, `durs=10,20`, `R=10`, `deltas=0,10` | Early shift `[30, 40)` -> `[30, 50)` exhibits duration-extension Graham anomaly `(30, 10, 20)` worsening churn (`1->2`) and max wait (`2->5`); post-receipt `earliest_zero_churn_shift_start` shifts cleanly from `42` (`delta=0`) to `52` (`delta=10`) |
| `examples/multi-job-retrieval-handoffs.json` | `starts=15,31`, `durs=20,40`, `R=10`, `deltas=0,10`, `sla=20` | `100%` invariant under `delta=+10` (all 4 jobs have `evidence_recorded: false`, zero fabricated receipts); early start `15` satisfies `sla=20` (`wait=14`) whereas steady-state start `31` violates it (`wait=30`) |
| `settlement-007` 72h recovery envelope | `R=5,10,15,20` × `C=30,40,50,60,70,80 min/d` × 4 policies | Baseline 4-shift parity verified (`30/10/50 min/d`, `90 min`, `2` Day-2 carryover, `1184 min` max wait); uniform storm-free daily capacities on the swept `30..80 min/day` (`10`-min step) grid eliminating Day-2 & Day-3 carryover are **`30 / 30 / 50 / 60 min/day`** for `R = 5 / 10 / 15 / 20 min/item` (continuous 3-item/day minimum: `15 / 30 / 45 / 60 min/day`), slashing `R=10` max wait by `740 min` (`1184 -> 444 min`) with `0` storm overlap and `0` auto-cleared |

## Explorer v5 Section 11 (read-only consumer)

Wave 8 Explorer v5 (`docs/index.html` Section 11, `#staffing`) consumes this
module's public API **read-only**: `explorer_payload.py` (re-exported by
`build_explorer.py`) calls only `sweep_document()` and
`evaluate_settlement_007_envelope()` (plus the public `SCHEMA_ENVELOPE`,
`NOTES`, and `S007_STORM_WINDOWS` constants) over
`explorer_payload.STAFFING_ENVELOPE_GRIDS` (also re-exported as
`build_explorer.STAFFING_ENVELOPE_GRIDS`), and embeds a compact
integer/boolean/string/`null` payload with no floats, no `generator` digest, no
full input digest, and no `shift_utilization_ratio`. No Wave 7 contract,
schema, pin, or CLI gate changes; `staffing_envelope.py` is byte-identical.
The browser only filters and draws precomputed rows (no JavaScript port of the
analyzer); the pure `staffingSlaSatisfied()` helper is checked against the
Python `sla_satisfied` field for every embedded cell under Node.js.

## CLI usage & exit codes

```bash
python3 -B staffing_envelope.py sweep handoffs-with-dependencies.json \
  --shift-starts 55 --shift-durations 20,30 --review-minutes 10 \
  --sla-max-wait 20
python3 -B staffing_envelope.py sweep handoffs-with-delayed-evidence.json \
  --shift-starts 30,42,52 --shift-durations 10,20 --review-minutes 10 \
  --receipt-deltas 0,10 --out /tmp/delayed-envelope.json
python3 -B staffing_envelope.py check
python3 -B staffing_envelope.py check --json --out /tmp/staffing-envelope-check.json
```

- Exit codes:
  - `0`: success (`valid: true` for `check`).
  - `1`: validation, schema, JSON parse, SHA-256 mismatch, receipt shift above
    `audit.MAX_MINUTE = 10080`, or `check` drift/failure (`VALIDATION_ERROR` /
    `FAIL`).
  - `2`: invalid CLI usage / CSV tokens / bounds / `> 512` grid cells / `> 4096`
    scenario cells / invalid `--repo-root` (`USAGE_ERROR`), unsafe input I/O
    (`UNSAFE_IO`), or output exceeding byte limits / unusable `--out`
    destination (`REPORT_WRITE_FAILED`).

## Non-claims

- Strictly synthetic offline bookkeeping only. Staffing-envelope sweeps never
  fly hardware, never establish survey control, never approve any site, never
  auto-clear unconfirmed or overdue jobs in `audit.py`, never resolve any
  `BG-001..015` human gate, and never validate real human operator workload,
  shift schedules, or fatigue (`synthetic: true`, `authorizes: []`,
  `controls_flight: false`, `controls_robot: false`,
  `physical_operation_authorized: false`, `construction_authorized: false`,
  `site_approved: false`, `resolves_human_gate: false`,
  `human_review_still_required: true`,
  `software_auto_clears_unconfirmed_or_overdue: false`).
- Owner review remains pending.

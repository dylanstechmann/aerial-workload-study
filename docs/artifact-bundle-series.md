# Additive offline self-verified multi-bundle campaign & series trend auditor

An AI-assisted, agent-run, owner-review-pending additive pure-standard-library
module ([artifact_bundle_series.py](../artifact_bundle_series.py), Python
3.9–3.13 compatible) built strictly on unmodified frozen
[strict_inputs.py](../strict_inputs.py), frozen [audit.py](../audit.py), frozen
[review_decision.py](../review_decision.py),
[safe_outputs.py](../safe_outputs.py), [cli_hygiene.py](../cli_hygiene.py),
[queue_lifecycle.py](../queue_lifecycle.py),
[review_triage.py](../review_triage.py),
[staffing_envelope.py](../staffing_envelope.py),
[artifact_bundle_verify.py](../artifact_bundle_verify.py),
[artifact_bundle_export.py](../artifact_bundle_export.py), and
[artifact_bundle_diff.py](../artifact_bundle_diff.py). It leaves all **83
frozen files** (82 immutable files plus `strict_inputs.py`), all **65/65 JSON
files**, `docs/index.html`, `build_explorer.py`,
`explorer_report_inspector.py`, `queue_lifecycle.py`, `review_triage.py`,
`staffing_envelope.py`, `artifact_bundle_verify.py`,
`artifact_bundle_export.py`, `artifact_bundle_diff.py`, `safe_outputs.py`, and
`cli_hygiene.py` byte-identical.

## Purpose & complete offline provenance stack (`export` -> `verify` -> `inspect` -> `diff` -> `series`)

While `artifact_bundle_diff.py` compares two bundles (`before` vs `after`),
real staffing-envelope, shift-schedule, or handoff-revision campaigns evolve
across ordered multi-step progressions `B_0, B_1, ..., B_{N-1}` (`2 <= N <= 16`).
`artifact_bundle_series.py analyze` discovers and pre-verifies each bundle
**strictly once** (`O(N)` instead of `2 * (N - 1)`), composes unmodified
`artifact_bundle_diff` per-schema engines across every adjacent step
(`B_i -> B_{i+1}`) and the net transition (`B_0 -> B_{N-1}`), and emits a 100%
float-free, canonical, host-path-redacted
`synthetic-aerial-artifact-bundle-series/1` JSON report covering:

- **Once-per-bundle discovery & verification (`O(N)`):** Reuses public
  `artifact_bundle_diff.discover_bundle_dir()`,
  `artifact_bundle_verify.verify_bundle()`,
  `artifact_bundle_diff.check_verify_toctou()`, and
  `artifact_bundle_diff.summarize_bundle_meta()`, forwarding `--replay`,
  `--check-generator-sha256`, and `--repo-root`. For cryptographic `--replay`,
  accepts either bundles exported with `artifact_bundle_export.py --include-handoffs`
  or default bundles exported without co-located handoffs paired with repeatable
  `--handoffs-source PATH` external `synthetic-aerial-handoffs/1` files (strictly
  read via `strict_inputs`, validated by `audit.validate_document()`, and
  auto-matched by SHA-256 to `primary`/`baseline`/`candidate` roles). Fails
  closed (`valid: false`, `series: null`) if ANY bundle fails discovery,
  verification, TOCTOU, or generator self-hash.
- **Bit-exact pairwise parity (`steps` & `net`):** Every adjacent step
  `series.steps[i]` (`B_i -> B_{i+1}`) and the net transition `series.net`
  (`B_0 -> B_{N-1}`) match unmodified `artifact_bundle_diff.diff_bundles()`
  verbatim on `summary`, `identical`, `regressions`, `improvements`,
  `handoffs_lineage_diff`, `schema_inventory`, and `generator_drift`. Any
  `synthetic-aerial-artifact-bundle-series/1` report drops directly into
  Offline Audit Explorer v8 Section 10 (`docs/index.html`) for read-only
  verification, telescoping audit, and interactive SVG trajectory plotting
  (while intentionally omitting per-schema `diff.schemas` cell/job detail,
  which remains available via `artifact_bundle_diff.py diff`).
- **Boolean SLA cell reconciliation (`series.boolean_cell_summary`):** Tracks
  every `06-staffing-envelope.json` cell `sla_satisfied` boolean flip
  (`True -> False` regressing, `False -> True` improving) across the series,
  certifies exact 100% ledger reconciliation
  (`sum(metric_series.regressing_steps) + boolean_step_regression_count == total_step_regressions`
  and symmetrically for improvements), and surfaces non-monotonic boolean cell
  flips (e.g., `True -> False -> True`) in
  `series.boolean_cell_summary.non_monotonic_boolean_metrics` with exact
  series-reversal antisymmetry.
- **Campaign drift summary (`series.campaign_drift`):** Records
  `all_bundles_identical`, `lineage_change_steps`, `schema_churn_steps`, and
  `generator_drift_steps`.

## Mathematical invariants & trajectory classification

1. **Exact Integer Telescoping Conservation (`series.telescoping_audit`):**
   - For every tracked integer and frontier metric `(schema, scope, metric)`
     across the 4 ledger-scored schemas (`queue-lifecycle/1`,
     `review-triage/1`, `staffing-envelope/1`, `local-inspector-receipt/1`):
     - When defined across all `N` bundles, certifies
       `step_delta_sum == sum(step_deltas) == net_delta == values[-1] - values[0]`
       with arbitrary-precision integer arithmetic (`telescoping_exact: true`).
     - When partially present or crossing frontier infeasibility (`null`),
       verifies exact telescoping across every maximal contiguous defined
       sub-span `[a..b]` (`checked_subspan_count`).
     - Any conservation mismatch raises a fail-closed `RuntimeError`.
2. **Exact Series-Reversal Antisymmetry:**
   - Reversing the input series `[B_{N-1}, ..., B_0]` reverses step order
     (`i -> (N - 2) - i`), negates every non-null `step_delta`, `net_delta`,
     and `step_delta_sum`, swaps `regressions <-> improvements`, swaps
     `improving_steps <-> regressing_steps`, swaps
     `feasible -> infeasible <-> infeasible -> feasible` frontier transitions,
     and maps trajectory classes bijectively:
     - `constant <-> constant`
     - `strictly_improving <-> strictly_regressing`
     - `monotonically_non_worsening <-> monotonically_non_improving`
     - `non_monotonic <-> non_monotonic`
     - `partial_presence <-> partial_presence`
3. **Non-Monotonic / Graham-Oscillation Churn Detection (`series.non_monotonic_metrics`):**
   - Every tracked metric with both `improving_steps > 0` and
     `regressing_steps > 0` is classified `"non_monotonic"` and explicitly
     surfaced in `series.non_monotonic_metrics` (carrying `kind`, `present`,
     `values`, `step_deltas`, `net_delta`, and `round_trip_zero_net: true`
     when intermediate regressions later recover to their starting value, as
     well as discrete non-preemptive Graham scheduling oscillations across
     `triaged_transient_churn_count` and `document_graham_anomaly_count`, and
     frontier `feasible -> infeasible -> feasible` or
     `infeasible -> feasible -> infeasible` oscillations).

## Tracked ledger metrics (100% float-free)

Matches unmodified `artifact_bundle_diff.py` ledger scoring verbatim:

| Schema | Scope | Metric | Kind | Direction |
| --- | --- | --- | --- | --- |
| `synthetic-aerial-queue-lifecycle/1` | `document` | `total_queue_job_minutes`, `persistent_queued_job_count_at_horizon`, `irreversible_order_violation_job_count`, `max_scenario_peak_queue_depth` | `integer` | `lower_is_better` |
| `synthetic-aerial-review-triage/1` | `document` | `untriaged_persistent_count`, `triaged_transient_churn_count`, `irreversible_untriaged_count`, `peak_active_untriaged_depth` | `integer` | `lower_is_better` |
| `synthetic-aerial-staffing-envelope/1` | `document` / `scenarios` | `document_graham_anomaly_count`, `scenario_graham_anomaly_count`, `document_review_rate_graham_anomaly_count`, `scenario_review_rate_graham_anomaly_count` | `integer` | `lower_is_better` |
| `synthetic-aerial-staffing-envelope/1` | `frontier:<pol>:d<delta>:r<rate>:start<m>` | `min_shift_duration_for_zero_carryover`, `min_shift_duration_for_sla` | `frontier_integer` (`null` = infeasible) | `lower_is_better` (`null -> int` improving, `int -> null` regressing) |
| `synthetic-aerial-local-inspector-receipt/1` | `receipt` | `total_queue_job_minutes`, `max_queue_depth` | `integer` | `lower_is_better` |

Each `series.metric_series` item records `present` (length-`N` booleans)
alongside `values` (length-`N` `int | null`) so absent schemas or unconfigured
SLA frontiers (`present[i] == false`) are strictly distinguished from present
infeasible frontier entries (`present[i] == true` and `values[i] == null`).
For `frontier_integer` metrics, present-infeasible entries remain directly
comparable (`null == null` unchanged, `null -> int` improving, `int -> null`
regressing), so trajectory classification treats all-present frontier series
(including identical `[null, null, ...]` -> `"constant"` and monotonic
feasibility progressions -> `"strictly_improving"` /
`"monotonically_non_worsening"` / `"strictly_regressing"` /
`"monotonically_non_improving"`) as fully comparable while reserving
`"partial_presence"` for metrics absent in at least one bundle (keeping
integer-only `step_delta_sum` and `telescoping_exact` as `null` whenever any
step value is `null`).
Cell-level `sla_satisfied` boolean flips continue to appear verbatim in every
step's and net's `regressions` and `improvements` ledgers.

## Safety, bounded caps & fail-closed guarantees

- **Bounded inputs & outputs:** `MIN_SERIES_BUNDLES = 2`,
  `MAX_SERIES_BUNDLES = 16`, `MAX_HANDOFFS_SOURCES = 32`, unique bundle labels
  matching `^[A-Za-z0-9._-]{1,48}$` (excluding `.` and `..`), mutually
  exclusive `--bundle LABEL=DIR` vs positional `DIR [DIR ...]` inputs,
  strict `06-staffing-envelope.json` frontier/cell work-cap and canonical
  policy/minute-key validation even when `--replay` is omitted, sliding memory
  window dropping interior parsed JSON payloads after each step,
  `MAX_SERIES_OUTPUT_BYTES = 4 MiB` (configurable up to `16 MiB`), and
  `MAX_CHECK_OUTPUT_BYTES = 262,144` bytes.
- **Early `--out` preflight (`safe_outputs.py`):** Before reading any input
  bundle, `analyze --out` calls `safe_outputs.preflight_exclusive_target()` and
  verifies `--out` lies strictly outside ALL `N` input bundle directories AND
  all `--handoffs-source` files (via `safe_outputs.preflight_target_outside_dirs()`
  lexical, resolved, POSIX symlink-first, case-insensitive, `os.path.samestat`, and
  Python 3.9–3.12 cyclic-symlink `Path.resolve()` `RuntimeError`-safe check);
  `check --out` calls `safe_outputs.preflight_atomic_target()`.
- **Float-free, redacted, non-authorizing outputs:** Every emitted report
  passes a runtime `cli_hygiene.contains_float()` guard, carries all 9
  `cli_hygiene.FAIL_CLOSED_FLAGS`, `authorizes: []`, and
  `bg_gates_status: "BG-001..015 UNRESOLVED"`, contains zero
  `cli_hygiene.FORBIDDEN_PRIVACY_KEYS`, and redacts host paths across stdout,
  stderr, argparse usage errors (`cli_hygiene.RedactingArgumentParser`), and JSON.

## Self-verification gate (`check` — 7 checks, 18th CLI gate)

`artifact_bundle_series.py check`
(`synthetic-aerial-artifact-bundle-series-check/1`) is wired as the **18th CLI
gate** (`artifact-bundle-series`) in
[repo_integrity_audit.py](../repo_integrity_audit.py) and in
[.github/workflows/tests.yml](../.github/workflows/tests.yml). It verifies:

1. `strict_regular_file` & `no_symlink_parent` across self-hash and all 7 pinned files.
2. `pinned_inputs`: exact byte count and SHA-256 across the 7 pinned files (`pins=7/7`).
3. `pairwise_parity_telescoping_and_antisymmetry`: identical 3-bundle series, 4-bundle exported campaign verifying bit-exact pairwise parity against `artifact_bundle_diff.diff_bundles()` on all steps and net, exact telescoping conservation, and exact series-reversal antisymmetry (including a 3-bundle cross-handoffs frontier oscillation series).
4. `non_monotonic_and_replay_gate`: end-to-end `--replay --check-generator-sha256` verification on the 4-bundle Graham-oscillation campaign, non-monotonic detection (`non_monotonic_metric_count > 0`), and `--fail-on-step-regression` vs `--fail-on-net-regression` exit-code discrimination on a regression-then-recovery round-trip (`step -> 1`, `net -> 0`, `off -> 0`).
5. `adversarial_rejections`: 4/4 fail-closed cases (tampered mid-series bundle -> exit `1`, symlinked bundle dir -> exit `2`, overlapping `--out` -> exit `2`, duplicate labels / `< 2` / `> 16` bundles -> exit `2`).
6. `determinism_and_hygiene`: byte-exact determinism across repeated runs, zero floats, zero host-path leaks, zero forbidden privacy keys, `authorizes: []`, `bg_gates_status: "BG-001..015 UNRESOLVED"`, and all 9 fail-closed flags.

## CLI usage & exit codes

```bash
# Labeled campaign with co-located handoffs (--include-handoffs) & full replay
python3 -B artifact_bundle_series.py analyze \
  --bundle s0=/tmp/bundle-0 \
  --bundle s1=/tmp/bundle-1 \
  --bundle s2=/tmp/bundle-2 \
  --replay --check-generator-sha256 \
  --fail-on-step-regression \
  --json --out /tmp/bundle-series.json

# Default bundles exported WITHOUT --include-handoffs replayed via --handoffs-source
python3 -B artifact_bundle_series.py analyze \
  /tmp/bundle-0 /tmp/bundle-1 \
  --handoffs-source handoffs.json \
  --handoffs-source handoffs-with-dependencies.json \
  --replay --check-generator-sha256

# Positional directories (auto-labeled b00, b01, b02) gated on net regressions only
python3 -B artifact_bundle_series.py analyze \
  /tmp/bundle-0 /tmp/bundle-1 /tmp/bundle-2 \
  --fail-on-net-regression

# Repository self-verification gate (18th CLI gate)
python3 -B artifact_bundle_series.py check
python3 -B artifact_bundle_series.py check --json --out /tmp/bundle-series-check.json
```

- **Exit codes:**
  - `0`: all `N` bundles verified, series computed (`valid: true`), and no requested regression gate triggered (or `check` passed).
  - `1`: clean I/O verification failure on any bundle, OR `--fail-on-step-regression` triggered (`total_step_regressions > 0`), OR `--fail-on-net-regression` triggered (`net_regression_count > 0`), OR `check` failed on clean I/O.
  - `2`: invalid CLI usage / labels / bundle count / mixed `--bundle`+positional / `--repo-root` (`USAGE_ERROR`), unsafe input/discovery filesystem I/O (`unsafe_io: true` / `UNSAFE_IO`), or unusable/overlapping `--out` or output byte-cap breach (`REPORT_WRITE_FAILED`).

## Non-claims

- Strictly synthetic offline software bookkeeping only. Tracking metric
  trajectories, telescoping conservation, and non-monotonic step reversals
  compares deterministic arithmetic across declared synthetic JSON bundles; it
  never flies hardware, establishes survey control, approves any site,
  authorizes staffing schedules, auto-clears unconfirmed or overdue jobs, or
  resolves any `BG-001..015` human gate.
- Owner review remains pending.

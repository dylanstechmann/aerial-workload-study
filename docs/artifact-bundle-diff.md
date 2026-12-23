# Additive offline self-verified multi-artifact bundle diff & regression auditor

An AI-assisted, agent-run, owner-review-pending additive pure-standard-library
module ([artifact_bundle_diff.py](../artifact_bundle_diff.py), Python
3.9–3.13 compatible) built strictly on unmodified frozen
[strict_inputs.py](../strict_inputs.py), frozen [audit.py](../audit.py), frozen
[review_decision.py](../review_decision.py),
[safe_outputs.py](../safe_outputs.py), [cli_hygiene.py](../cli_hygiene.py),
[queue_lifecycle.py](../queue_lifecycle.py),
[review_triage.py](../review_triage.py),
[staffing_envelope.py](../staffing_envelope.py),
[artifact_bundle_verify.py](../artifact_bundle_verify.py), and
[artifact_bundle_export.py](../artifact_bundle_export.py). It leaves all **83
frozen files** (82 immutable files plus `strict_inputs.py`), all **65/65 JSON
files**, `docs/index.html`, `build_explorer.py`,
`explorer_report_inspector.py`, `queue_lifecycle.py`, `review_triage.py`,
`staffing_envelope.py`, `artifact_bundle_verify.py`,
`artifact_bundle_export.py`, `safe_outputs.py`, and `cli_hygiene.py`
byte-identical.

## Purpose & offline provenance stack (`export` -> `verify` -> `inspect` -> `diff` -> `series`)

Once two synthetic analytical bundles have been exported by
`artifact_bundle_export.py` (for example across two handoff revisions or two
shift-duration configurations), `artifact_bundle_diff.py diff` strictly reads
both directories (`--before-dir` and `--after-dir`), pre-verifies **both**
bundles via unmodified `artifact_bundle_verify.verify_bundle()` (with optional
`--replay` and `--check-generator-sha256`), and only if both pass verification
emits a 100% float-free, canonical, host-path-redacted
`synthetic-aerial-artifact-bundle-diff/1` JSON report (for ordered multi-bundle
campaigns of `2..16` bundles, see [artifact_bundle_series.py](../artifact_bundle_series.py)
and [docs/artifact-bundle-series.md](artifact-bundle-series.md)) covering:

- **Provenance & schema inventory:** `identical` summary boolean, per-schema
  `status` (`identical` / `changed` / `added` / `removed` / `absent`), exact
  `before_sha256` / `after_sha256` and `bytes_delta`, `handoffs_lineage_diff`
  across `primary` / `baseline` / `candidate` roles, and `generator_drift`.
- **All 7 analytical schemas (100% float-free):**
  1. `synthetic-aerial-strict-audit/1`: `as_of_minute` / `compare_from_minute`
     drift, per-scenario review-queue `entered` / `exited`, per-job `status` /
     `delay_minutes` / `evidence_recorded` transitions, and `dependency_issues`
     count deltas.
  2. `synthetic-aerial-queue-lifecycle/1`: `horizon_minute`,
     `steady_state_minute`, document summary deltas (`total_queue_job_minutes`,
     `max_scenario_peak_queue_depth`, own-cause vs cascade-only minutes,
     persistent & irreversible counts), 5-cause `dwell_by_reason` deltas,
     matched-scenario deltas, and matched-delta `receipt_latency_sweep` curve
     deltas (safely handling nullable sweeps).
  3. `synthetic-aerial-review-decision/1`: `job_id`, `scenario_id`, `decision`,
     `as_of_minute`, `job_status`, `evidence_recorded`, `in_review_queue`, and
     `queue_sha256` drift.
  4. `synthetic-aerial-review-triage/1`: parameter drift, exact 5-way outcome
     count deltas (`triaged_persistent`, `triaged_transient_churn`,
     `untriaged_persistent`, `organically_cleared_without_triage`,
     `never_queued`), shift `triage_minutes` / `idle_minutes` /
     `carryover_end_count` deltas, per-job outcome transitions, and 4-policy
     summary deltas (safely handling nullable `policy_comparison`).
  5. `synthetic-aerial-lifecycle-comparison/1`: `baseline` / `candidate`
     SHA-256 linkage, `common_horizon_minute`, `changed_job_count`, and
     document + 5-cause dwell comparative delta shifts.
  6. `synthetic-aerial-staffing-envelope/1`: inverse capacity frontier shifts
     (`min_shift_duration_for_zero_carryover_by_start`,
     `min_shift_duration_for_sla_by_start`, `earliest_zero_churn_shift_start`,
     tracking `feasible -> infeasible` and `infeasible -> feasible` transitions),
     matched-cell `sla_satisfied` flips (`true -> false` / `false -> true`) &
     `max_triage_wait_minutes` deltas, and `policy_divergence_cells` /
     `graham_anomalies` / `review_rate_graham_anomalies` count deltas (safely
     handling nullable `sla_max_wait` and `max_triage_wait_minutes`).
  7. `synthetic-aerial-local-inspector-receipt/1`: `scenario`, `source_name`,
     `as_of_minute`, `compare_from_minute`, `steady_state_minute`,
     `max_queue_depth`, `total_queue_job_minutes`, `review_queue` `entered` /
     `exited`, and `dependency_issues` count deltas.

## Mathematical invariants & bookkeeping regression ledger

- **Exact Identity:** For any verified bundle `A`, `diff(A, A)` guarantees
  `diff.identical == true`, `summary.regression_count == 0`,
  `summary.improvement_count == 0`, and zero non-zero deltas across all fields.
- **Exact Antisymmetry:** For any two verified bundles `A` and `B`, `diff(A, B)`
  and `diff(B, A)` negate every integer delta (`d_ab == -d_ba`) and cleanly swap
  every `before`/`after`, `added`/`removed`, `entered`/`exited`,
  `feasible -> infeasible` / `infeasible -> feasible`, `true -> false` /
  `false -> true`, and `regressions`/`improvements` pair.
- **Bookkeeping `regressions` and `improvements` ledgers:** Deterministically
  records lower-is-better bookkeeping movements across `queue-lifecycle/1`
  (`total_queue_job_minutes`, `persistent_queued_job_count_at_horizon`,
  `irreversible_order_violation_job_count`, `max_scenario_peak_queue_depth`),
  `review-triage/1` (`untriaged_persistent_count`,
  `triaged_transient_churn_count`, `irreversible_untriaged_count`,
  `peak_active_untriaged_depth`), `staffing-envelope/1` (Graham anomaly counts,
  matched-cell `sla_satisfied` flips, and frontier `feasible -> infeasible` or
  minimum-duration shifts), and `local-inspector-receipt/1`
  (`total_queue_job_minutes`, `max_queue_depth`).
- **`--fail-on-regression`:** Optional CLI gate exiting `1` when
  `summary.regression_count > 0` (exit `0` when `regression_count == 0` or flag
  omitted) without altering the canonical JSON payload.

## Safety, strict bundle discovery & fail-closed guarantees

- **Early `--out` preflight (`safe_outputs.py`):** Before reading `--before-dir`
  or `--after-dir`, `diff --out` calls `safe_outputs.preflight_exclusive_target()`
  and verifies `--out` lies strictly outside BOTH `--before-dir` and
  `--after-dir` (lexically, case-insensitively, and via `os.path.samestat`
  device/inode checks so read-only input bundles are never poisoned while
  allowing prefix-sibling filenames like `/tmp/b1-diff.json`), and `check --out`
  calls `safe_outputs.preflight_atomic_target()`, rejecting existing files (for
  `diff`), symlinks, symlinked parents, trailing slashes, and non-regular
  targets with exit `2` (`REPORT_WRITE_FAILED`).
- **Strict read-only directory discovery (`discover_bundle_dir`):**
  - Validates BOTH unnormalized raw ancestor chains and lexically normalized
    ancestor chains via `os.lstat` so `..` traversal across a symlinked ancestor
    fails closed with `UnsafeIOError(KIND_SYMLINK_PARENT / KIND_SYMLINK)`.
  - Opens each bundle directory via POSIX `os.open(..., O_RDONLY | O_DIRECTORY |
    O_NOFOLLOW | O_NONBLOCK)` + `os.fstat(fd)` + `os.path.samestat()` + `os.scandir(fd)`
    (closing `fd` in `finally` and distinguishing Linux `ENOTDIR`-on-symlink via
    `os.lstat`).
  - Rejects subdirectories, symlinks, FIFOs/devices (without opening them),
    non-`.json` stray files, unsupported schemas (including an export receipt
    `synthetic-aerial-artifact-bundle-export/1` placed inside a bundle dir), `0`
    analytical artifacts, `> 32` (`MAX_ARTIFACTS`) analytical artifacts, or
    duplicate analytical schema kinds inside one directory.
  - Reads every `.json` strictly via frozen `strict_inputs.load_strict_json()`
    and auto-binds co-located raw `synthetic-aerial-handoffs/1` files by SHA-256
    to `primary`, `baseline`, and `candidate` roles (matching Explorer v8
    Section 10 and `artifact_bundle_export.py`, including identical
    baseline==candidate deduplication; failing closed on duplicate or ambiguous
    raw handoffs), while supporting explicit `--before-handoffs` /
    `--before-baseline` / `--before-candidate` and `--after-handoffs` /
    `--after-baseline` / `--after-candidate` overrides.
- **Fail-closed pre-verification & double-read TOCTOU check:** Runs unmodified
  `artifact_bundle_verify.verify_bundle()` on BOTH bundles before computing any
  deltas and verifies every artifact's SHA-256 and byte length remained
  unchanged between discovery and verification. If either bundle reports
  `unsafe_io: true` -> exits `2` (`diff: null`); if either reports
  `valid: false` -> exits `1` (`checks.both_bundles_verified: "fail"`,
  `diff: null`, zero misleading deltas emitted).
- **Offline Explorer v8 Section 10 inspection (`docs/index.html`):** Any
  `synthetic-aerial-artifact-bundle-diff/1` report produced by `--out` drops
  directly into Offline Audit Explorer v8 Section 10 (`#inspector`) — standalone
  or co-dropped with one verified bundle side (`before` or `after`, validated via
  strict side-intersection so unmatched or mixed `before`+`after` drops fail
  closed) — verifying 100% float-free structure, fail-closed flags, internal
  conservation, and `summary` / `schema_inventory` / `handoffs_lineage_diff` /
  `generator_drift` / `regressions` / `improvements` / `diff.schemas` consistency
  read-only and rendering KPI cards, 5 pre-verification check badges, bundle
  summaries, lineage & 7-schema inventory tables, generator drift, bookkeeping
  regressions/improvements ledgers, and per-schema metric delta summaries (while
  directing `--replay` diffing to the Python CLI).
- **Float-free, bounded, host-path-redacted outputs:** Both
  `synthetic-aerial-artifact-bundle-diff/1` (`MAX_DIFF_OUTPUT_BYTES = 2 MiB`,
  configurable up to `8 MiB`) and
  `synthetic-aerial-artifact-bundle-diff-check/1`
  (`MAX_CHECK_OUTPUT_BYTES = 262,144` bytes) are 100% float-free canonical JSON
  carrying all 9 `cli_hygiene.FAIL_CLOSED_FLAGS`, `authorizes: []`, and
  `bg_gates_status: "BG-001..015 UNRESOLVED"`, with `cli_hygiene.RedactingArgumentParser`
  and `cli_hygiene.redact_host_paths()` redacting host paths across stdout,
  stderr, and JSON.

## Self-verification gate (`check` — 7 checks)

`artifact_bundle_diff.py check`
(`synthetic-aerial-artifact-bundle-diff-check/1`) is wired as the **17th CLI
gate** (`artifact-bundle-diff`) in
[repo_integrity_audit.py](../repo_integrity_audit.py) and in
[.github/workflows/tests.yml](../.github/workflows/tests.yml). It verifies:

1. `strict_regular_file` & `no_symlink_parent` across self-hash and all 7 pinned inputs.
2. `pinned_inputs`: exact byte count and SHA-256 across the 7 pinned files shared with `artifact_bundle_verify.py` and `artifact_bundle_export.py`.
3. `canonical_diff_identity_and_antisymmetry`: exports canonical bundles via unmodified `artifact_bundle_export.export_bundle()` inside `.resolve()`d temp dirs (`handoffs.json`, `handoffs-with-dependencies.json` with `[55, 75)`, and `handoffs-with-dependencies.json` with `[55, 85)`), verifying exact identity (`diff(B, B)`) and exact antisymmetry across both cross-handoffs and same-handoffs shift-duration pairs.
4. `replay_and_regression_gate`: verifies `--replay --check-generator-sha256` passes on both sides and `--fail-on-regression` exits `0` on improving shift `[55, 75) -> [55, 85)` and `1` on regressing shift `[55, 85) -> [55, 75)` (while exiting `0` when omitted).
5. `adversarial_rejections`: verifies all 4 built-in adversarial cases fail closed with exact exit codes (tampered JSON -> exit `1`, symlinked bundle dir -> exit `2`, export receipt inside bundle dir -> exit `2`, symlinked `--out` -> exit `2`).
6. `determinism_and_hygiene`: verifies byte-exact determinism across two independent runs, 100% float-free JSON, zero host-path leaks, zero forbidden privacy keys, `authorizes: []`, `bg_gates_status: "BG-001..015 UNRESOLVED"`, and all 9 fail-closed flags.

## CLI usage & exit codes

```bash
# Export two bundles with co-located handoffs
python3 -B artifact_bundle_export.py export handoffs.json \
  --out-dir /tmp/bundle-before --as-of 55 --compare-from 46 \
  --shift shift-01=55:75 --triage-policy root_cause_first \
  --envelope-shift-starts 55 --envelope-shift-durations 20,30 \
  --envelope-review-minutes 10 --envelope-sla-max-wait 20 --include-handoffs

python3 -B artifact_bundle_export.py export handoffs-with-dependencies.json \
  --out-dir /tmp/bundle-after --baseline handoffs.json \
  --as-of 55 --compare-from 46 \
  --shift shift-01=55:75 --triage-policy root_cause_first \
  --envelope-shift-starts 55 --envelope-shift-durations 20,30 \
  --envelope-review-minutes 10 --envelope-sla-max-wait 20 --include-handoffs

# Pre-verify both bundles with --replay --check-generator-sha256 and diff them
python3 -B artifact_bundle_diff.py diff \
  --before-dir /tmp/bundle-before \
  --after-dir /tmp/bundle-after \
  --replay --check-generator-sha256 \
  --fail-on-regression \
  --json --out /tmp/bundle-diff.json

# Repository self-verification gate (17th CLI gate)
python3 -B artifact_bundle_diff.py check
python3 -B artifact_bundle_diff.py check --json --out /tmp/bundle-diff-check.json
```

- **Exit codes:**
  - `0`: both bundles verified and diff succeeded (`valid: true`, and either `--fail-on-regression` was omitted or `regression_count == 0`), or `check` passed.
  - `1`: clean I/O verification failure (tampered report, lineage mismatch, replay mismatch, malformed JSON, generator SHA-256 mismatch), OR `--fail-on-regression` triggered (`regression_count > 0`), OR `check` failed on clean I/O.
  - `2`: invalid CLI usage / `--repo-root` (`USAGE_ERROR`), unsafe input/discovery filesystem I/O (`unsafe_io: true` / `UNSAFE_IO`, including symlinked dirs/parents, subdirs, FIFOs, stray non-`.json` files, unsupported schemas like export receipts, duplicate schemas, `0` or `> 32` artifacts, duplicate/ambiguous handoffs), or unusable `--out` / output byte-cap breaches (`REPORT_WRITE_FAILED`).

## Non-claims

- Strictly synthetic offline software bookkeeping only. Diffing and flagging
  regressions or improvements compares deterministic arithmetic across declared
  synthetic JSON bundles; it never flies hardware, establishes survey control,
  approves any site, authorizes staffing schedules, auto-clears unconfirmed or
  overdue jobs, or resolves any `BG-001..015` human gate.
- Owner review remains pending.

# Additive handoff queue-lifecycle, cascade & receipt-latency analyzer

An AI-assisted, agent-run, owner-review-pending additive pure-standard-library
module ([queue_lifecycle.py](../queue_lifecycle.py), Python 3.9–3.13
compatible) built strictly on unmodified frozen [audit.py](../audit.py),
[strict_inputs.py](../strict_inputs.py), [safe_outputs.py](../safe_outputs.py),
and [cli_hygiene.py](../cli_hygiene.py). It leaves all **83 frozen files** (82
immutable files plus `strict_inputs.py`) and all **65/65 JSON files**
byte-identical.

## Purpose & capabilities

Pinned `audit.py` evaluates a single `--as-of` snapshot (or one `--compare-from`
to `--as-of` delta) and cannot be edited without breaking cross-repo SHA-256
pins. `queue_lifecycle.py` extends `audit.py` externally across three
subcommands:

1. **`analyze` (`synthetic-aerial-queue-lifecycle/1`):**
   - Compresses `[0, horizon]` to the exact minimal set of reachable critical
     transition minutes (`0`, `horizon`, reachable `ready_minute` and
     `due_minute + 1` before completion, `completed_minute`, and delayed
     `evidence_minute`), evaluating transitions incrementally in `O(N + E)`
     after validating via unmodified `audit.audit()` and cross-checking
     boundary snapshots (`as_of=0` and `as_of=horizon`) directly against
     unmodified `audit.audit()`.
   - Uses an explicit inclusive discrete-minute counting convention
     (`inclusive_integer_minutes_0_through_horizon`, so
     `observed_snapshot_minutes = horizon + 1`). Every cleared job's dwell
     equals `exit_minute - entry_minute` and every job queued at `horizon`
     (including `horizon = 0`) is counted accurately.
   - Defaults `horizon` to the document's **exact earliest**
     `steady_state_minute` (`max` over completed jobs of `evidence_minute` or
     `completed_minute`, and over missing-handoff jobs of `due_minute + 1` when
     `due_minute < 10080` else `ready_minute`), provably satisfying
     `audit(S) == audit(10080)` and (for `S > 0`) `audit(S - 1) != audit(S)`.
   - Computes exact per-job overlap-aware dwell times across all 5 review-queue
     causes (`overdue`, `unconfirmed`, `missing_prerequisite_handoff`,
     `handoff_before_prerequisite`, `unconfirmed_prerequisite`), partitioning
     `queued_minutes = own_cause_queued_minutes + cascade_only_queued_minutes`.
   - Computes prerequisite DAG topology (`topological_depth`, direct and
     transitive prerequisites/dependents), attributes downstream edge-minutes
     back to root-cause prerequisites, and separates recoverable prerequisite
     stalls from irreversible ordering violations
     (`handoff_before_prerequisite`).
   - Runs an in-memory **receipt-latency sensitivity sweep**
     (`--latency-deltas`, default `0 5 10 20 30 60`; `--latency-scope`
     `all_recorded` or `delayed_only`) on a shared common horizon, certifying
     four fail-closed invariants: monotonic queue workload, invariant
     completion/delay timing, zero synthetic fabrication of
     `evidence_recorded: false` receipts, and irreversibility of
     `handoff_before_prerequisite`.
   - Enforces uniform bounded output (`2,097,152` bytes for `analyze`,
     `4,194,304` bytes for `strict-audit`, `262,144` bytes for `check`) on both
     stdout and `--out`, preflights `--out` early via `safe_outputs.py` before
     analysis/checks, routes host-path redaction, `--repo-root` validation
     (including TOCTOU `UsageError` handling in `check` using the active
     `repo_root`), and `input_name` sanitization through `cli_hygiene.py`, and
     uses an early DAG/transition memory guard so large adversarial graphs fail
     closed fast without split-brain output.
2. **`strict-audit` (`synthetic-aerial-strict-audit/1`):**
   - Drop-in strict-I/O CLI wrapper fronting frozen `audit.py` for any
     caller-supplied `synthetic-aerial-handoffs/1` file, closing the Python 3.9
     `>4300`-digit integer, symlinked-parent, and structural work-cap gaps on
     arbitrary logs and supporting exclusive create-new `--out` writes via
     `safe_outputs.write_exclusive_new_bytes()`.
3. **`check` (`synthetic-aerial-queue-lifecycle-check/1`):**
   - Verifies exact byte counts and SHA-256 digests of pinned `audit.py` and
     all 4 canonical `synthetic-aerial-handoffs/1` fixtures via
     `strict_inputs.py`, proves **100% minute-by-minute brute-force parity**
     against unmodified `audit.audit_document()` across `[0, horizon]` (and on
     shifted receipt-latency snapshots), verifies `strict-audit` parity across
     all 4 canonical fixtures, verifies byte-exact deterministic replay, and
     enforces all fail-closed non-authorization, host-path redaction, and
     non-auto-clear invariants. Wired as the 12th gate in
     `repo_integrity_audit.py` and in `.github/workflows/tests.yml`.

## Canonical fixture baseline summary

At each fixture's exact earliest `steady_state_minute` horizon (verified by
minute-by-minute brute-force parity against unmodified `audit.py`):

| Fixture | Horizon (min) | Total queue job-min | Cascade-only job-min | Peak depth | Persistent @ horizon | Notable analytical finding |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `handoffs.json` | 58 | 30 | 0 | 2 | 3 | `bw-009` clears after 3 overdue min; `parcel-02` transitions `overdue -> unconfirmed` continuously; steady state reached at `bw-016` completion (m=58) |
| `handoffs-with-dependencies.json` | 55 | 24 | 11 | 2 | 3 | `bw-016` hits irreversible `handoff_before_prerequisite` (7 min in `[0, 55]`); `parcel-03` is 100% cascade-only via `parcel-02`; `+30 m` `all_recorded` lag lifts peak depth `2 -> 3` |
| `handoffs-with-delayed-evidence.json` | 42 | 21 | 7 | 2 | 0 | Both jobs clear at m=42 with `delay_minutes=0`; `delayed_only` latency produces exact `2.0` net queue-min per shifted handoff-minute |
| `examples/multi-job-retrieval-handoffs.json` | 31 | 64 | 0 | 4 | 4 | Simultaneous `unconfirmed` + `unconfirmed_prerequisite` overlap on `retrieval-02..04` through final completion m=31; `0` handoffs shifted under receipt-latency sweep |

## CLI usage & exit codes

```bash
python3 -B queue_lifecycle.py analyze handoffs-with-delayed-evidence.json
python3 -B queue_lifecycle.py analyze handoffs-with-delayed-evidence.json \
  --latency-scope delayed_only --latency-deltas 0 5 10 20 --out /tmp/lifecycle.json
python3 -B queue_lifecycle.py strict-audit handoffs-with-delayed-evidence.json \
  --compare-from 41 --as-of 42 --out /tmp/strict-audit.json
python3 -B queue_lifecycle.py check
python3 -B queue_lifecycle.py check --json --out /tmp/lifecycle-check.json
```

- Exit codes:
  - `0`: success (`valid: true` for `check`).
  - `1`: validation, schema, JSON parse (including `>4300`-digit integers on
    Python 3.9, duplicate keys, nonfinite floats, deep nesting), SHA-256
    mismatch, out-of-range latency shift (`> 10080`), or `check` drift/failure
    (`VALIDATION_ERROR` / `FAIL`).
  - `2`: invalid CLI usage (`USAGE_ERROR`, including symlinked or
    symlinked-parent `--repo-root`), unsafe input I/O such as symlinks,
    symlinked parents, FIFOs, directories, trailing slashes, or files above
    1,000,000 bytes (`UNSAFE_IO`), or output exceeding byte limits / unusable
    `--out` destination (`REPORT_WRITE_FAILED`).

## Non-claims

- Strictly synthetic offline bookkeeping only. Queue-lifecycle metrics,
  cascade attributions, and receipt-latency sweeps never fly hardware, never
  establish survey control, never resolve any `BG-001..015` human gate, never
  auto-clear unconfirmed or overdue jobs, and never authorize physical
  operation (`synthetic: true`, `authorizes: []`, `controls_flight: false`,
  `controls_robot: false`, `physical_operation_authorized: false`,
  `construction_authorized: false`, `site_approved: false`,
  `resolves_human_gate: false`, `human_review_still_required: true`,
  `software_auto_clears_unconfirmed_or_overdue: false`).
- Owner review remains pending.

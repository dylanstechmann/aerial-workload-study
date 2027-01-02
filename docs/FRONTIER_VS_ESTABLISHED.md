# Frontier versus established evidence

**Evidence date: 2026-12-08.**

This boundary records what agent-run offline software checks actually reproduced in this repository. It does not turn synthetic bookkeeping into flight, survey, safety, workload, or operational evidence, and no owner review is recorded.

## Established: reproduced offline software behavior

On wave branch `agy/audit-hardening-001` branched from `agy/settlement-007` (`501a008`; `origin/main` untouched), offline pure-stdlib checks reproduced:

- `python3 -B -m unittest discover -v`: **165 tests passed** (0 failures, 0 errors), covering:
  - `audit.py` snapshot boundaries (`--as-of`), review-queue deltas (`--compare-from`), prerequisite DAG validation, delayed evidence receipts, and hardened CLI JSON input handling (`O_NOFOLLOW`, `O_NONBLOCK` FIFO/non-regular/dangling-symlink rejection, 1 MB byte cap, duplicate JSON key rejection, `NaN`/`Infinity`/overflowing-float rejection, `RecursionError` handling, and `allow_nan=False` serialization). *(Correction recorded 2026-12-13: pinned `audit.py._read_json_file()` does not pass a custom `parse_int` hook, so `>4300`-digit integer rejection in direct `audit.py` runs relied on Python 3.10.7+ `sys.set_int_max_str_digits` and did not apply on Python 3.9, nor did `audit.py` check symlinked parent components or structural work caps. Rather than mutating pinned `audit.py`, the additive `evidence_preflight.py` wrapper now fronts `audit.py` through `strict_inputs.py` so those bounds are enforced identically on Python 3.9–3.13.)*
  - `oce_evidence.py`, `survey_evidence.py`, `domain_survey_evidence.py`, `review_decision.py`, and frozen v1 `batch_domain_rollup.py` (all pinned digests preserved byte-identically).
  - Additive `domain_rollup_v2.py` (`synthetic-aerial-domain-rollup/2`) across all four target modes (`oce-humanoid-work-packages`, `agriculture-yard`, `humanoid-workspace`, `habitat-site`), split required/optional target metadata, ordered `band_m` and `degraded_s == seconds_in_mode["degraded"]` enforcement on both `survey` and OCE `evidence` rows, exact `BW-015`/`BW-019`/`BW-020` OCE evidence coverage, full `dependency_scope.register_comparison` and `canonical_schedule_completeness` cross-validation, all-or-nothing producer coverage and inter-fix gap consistency checks, `-0.0` canonicalization, `farmReportSha256` digest validation, and `target`/`source` metadata agreement.
  - Standalone offline chains for vendored `examples/farm-gap-survey-evidence.json`, `examples/farm-gap-survey-coverage.json`, `examples/agriculture-yard-target.json`, and `examples/multi-job-retrieval-handoffs.json`.
  - Parameterized `sensitivity_sweep.py` (`synthetic-aerial-sensitivity-sweep/1`) built on unmodified `audit.audit_document()` without mutating `handoffs.json` or `settlement-007` artifacts, preserving `depends_on` edges and optional `evidence_minute` receipts across custom handoff inputs, enforcing non-auto-clear invariants, and verified for exact baseline parity with `examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json` at `10 min/item` and `16 orbits / 40% eclipse`.
  - Deterministic offline HTML generation via `build_explorer.py --check` (with non-blocking bounded regular-file `--check` I/O rejecting symlinks, directories, and FIFOs) against `docs/index.html` (105,461 bytes, `sha256=a1d8c687a50b8b35d1189bc3cfeccf7e804138fd7d9d7957fb4630fc1d54779a`, strict `default-src 'none'` CSP, zero external URLs/CDNs, and JS-vs-Python `audit.py` parity verified under Node.js across all embedded fixtures and cutoffs).
  - All `settlement-001` through `settlement-007` emitters and validators (`settlement_007_dispatch_audit.py check` and `settlement_007_contribution.py check` OK).
- Offline headless Chromium check (Chromium 1247) and visual screenshot review against `file://.../docs/index.html`: passed with `0` page errors, `0` console errors, `0` non-`file://` network requests, `0` SVG text overlaps or viewBox clips across all fixtures/slider extremes/16 storm checkpoints, `0 px` horizontal overflow across the viewport and all 6 data tables at `1280x900` desktop (`0 px` viewport overflow at `390x844` mobile), active preset `aria-pressed` state, and `<meta name="color-scheme">` theme sync verified across light and dark modes.
- Pin-preservation verification confirmed unchanged SHA-256 digests for `batch_domain_rollup.py` (`0ef4aef4...`), `review_decision.py` (`eb3f3165...`), `domain_survey_evidence.py` (`5d866fb0...`), `examples/settlement-001/dispatch-queue.json` (`4921d828...`), `handoffs.json` (`f3989d73...`), `examples/survey-evidence.json` (`e75cb33a...`), and all `examples/settlement-001..007/*` fixtures.

These checks establish only deterministic offline JSON/HTML bookkeeping on the declared synthetic fixtures in the tested environment.

## Update 2026-12-09: additive strict settlement preflight

On branch `agy/strict-preflight-001` (from `main`; `origin/main` untouched),
agent-run offline checks established only that the pinned vendored
`settlement-004`..`settlement-007` validators can be fronted by an additive
strict reader without changing either the contracts or the canonical fixtures:

- New `strict_inputs.py` and `settlement_preflight.py` reject symlinked files,
  symlinked parent components, directories, FIFOs, dangling links, missing
  files, and documents above 1,048,576 bytes; JSON parsing additionally rejects
  invalid UTF-8, duplicate keys, `NaN`/`Infinity`, overflowing floats,
  `>4300`-digit integers, and recursion-depth failures.
- All four canonical pairs pass with `valid: true`, zero errors, and exact
  byte/SHA-256 records. Wrong-generation artifacts, tampered digests, wrong
  schemas, and extra keys fail with a bounded `valid: false` receipt.
- `python3 -B -m unittest discover -v` and
  `python3 -B settlement_preflight.py check` pass, alongside the existing
  settlement-007 audit/contribution and explorer checks.
- Pinned file digests remain unchanged.

This remains synthetic offline bookkeeping. The frontier below is unchanged:
the preflight does not fly hardware, establish survey control, resolve a gate,
or substitute for the pinned contracts or human review.

## Update 2026-12-11: additive coverage for 001-003 and the 006/007 dispatch audits

On branch `agy/preflight-coverage-001` (from `origin/main` `bfe3fff`;
`origin/main` untouched), agent-run offline checks established only that the
same strict layer can front the earlier contribution artifacts and the separate
dispatch-audit artifacts:

- New `settlement_preflight_coverage.py`, versioned
  `synthetic-aerial-settlement-preflight-coverage/1` receipts, and focused
  tests cover the settlement-001 contribution/dispatch queue, settlement-002
  contribution/site feasibility, settlement-003 operations contribution, and
  the settlement-006/007 dispatch-audit artifacts.
- Contribution kinds call their matching in-repo or vendored validators.
  Dispatch queue, site feasibility, and dispatch audits record structural and
  safety checks under `artifact_validator`, then re-emit byte-exactly through
  their canonical builders.
- Scenario, artifact, base, and source identities and per-contract embedded-pin
  minima are byte/digest checked. Contract modules are pinned where listed;
  every artifact's identity bytes are pinned, but the 003/006/007 emitter
  modules are not separately source-pinned.
- All seven canonical coverage pairs pass with zero errors and deterministic
  replay; the base `settlement_preflight.py` and its `004`-`007` receipts remain
  byte-identical.
- The full suite and all explicit gates pass on Python 3.9, 3.11, 3.12, and
  3.13, including Node explorer parity.

This remains synthetic offline bookkeeping. Coverage receipts do not fly
hardware, establish survey control, resolve a gate, or substitute for the
contracts or human review.

## Update 2026-12-13: additive non-settlement evidence and `PROVENANCE.md` strict preflight

On branch `agy/evidence-preflight-001` (stacked on `agy/preflight-coverage-001`
`a0e072d`; `origin/main` untouched), agent-run offline checks established only
that the same `strict_inputs.py` layer can front every remaining non-settlement
fixture, evidence chain, sensitivity-sweep parity check, and the
`examples/PROVENANCE.md` inventory without mutating any pinned file:

- New `evidence_preflight.py`, five versioned
  `synthetic-aerial-evidence-preflight/1` canonical receipts under
  `examples/evidence-preflight/`, `docs/evidence-preflight.md`, and
  `tests/test_evidence_preflight.py` cover `handoffs-audit`,
  `oce-survey-provenance`, `domain-gap-rollup`, `sensitivity-sweep-parity`, and
  `provenance-manifest`.
- `handoffs-audit` fronts pinned `audit.py` through `strict_inputs.py` across
  all four `synthetic-aerial-handoffs/1` fixtures plus `handoffs.schema.json`,
  closing the verified Python 3.9 `>4300`-digit integer, symlinked-parent, and
  structural work-cap gaps without modifying pinned `audit.py`.
- `provenance-manifest` parses `examples/PROVENANCE.md` strictly (with a
  zero-orphan 64-hex digest audit and minimum coverage check), verifies
  non-symlink regular-file existence, exact byte count, and SHA-256 for all 24
  documented files (11 non-settlement fixtures plus 13 settlement base pin
  fixtures), and verifies all 14 documented embedded JSON digests
  (`receipt_sha256`, `trace_sha256`, `gpx_sha256`, `evidence_sha256`) against
  the parsed host fixtures.
- `python3 -B evidence_preflight.py check`, all existing settlement/explorer/
  preflight/coverage gates, full `unittest discover`, and Node explorer parity
  pass across Python 3.9, 3.11, 3.12, and 3.13.
- All 43 directly SHA-256-pinned files, 13 vendored settlement base pins,
  `settlement_preflight.py`, `settlement_preflight_coverage.py`, and all 11
  existing canonical receipts remain byte-identical.

This remains synthetic offline bookkeeping. The frontier below is unchanged:
evidence-preflight receipts do not fly hardware, establish survey control,
resolve any `BG-001..015` gate, or substitute for human review.

## Update 2026-12-13 (Wave 2): direct-CLI strict I/O parity and offline Explorer v2

On wave branch `agy/explorer-strict-io-001` (stacked on `agy/evidence-preflight-001`
`4da4189`; `origin/main` untouched), agent-run offline checks established only
that direct-CLI strict I/O parity across unpinned modules and the expanded 7-section
offline HTML explorer reproduce deterministically without mutating any of the 82
immutable files:

- `oce_evidence.read_json_file()` now routes through `strict_inputs.read_regular_file()`
  and `strict_inputs.parse_strict_json()` with an explicit `StrictInputError.kind`
  translator preserving all legacy `ValueError` diagnostics while extending
  parent-symlink rejection, structural work caps, and portable Python 3.9
  `>4300`-digit integer rejection to all 5 pinned callers and 5 unpinned callers.
- `settlement_006_dispatch_audit.py` and `settlement_007_dispatch_audit.py` route
  all direct file reads through `strict_inputs.py` and use hardened atomic
  `mkstemp` + `fsync` + `os.replace` output writes (with pre-`mkdir` `os.lstat`
  parent validation, rejection of `..` traversal after missing directories,
  FIFO/non-regular target rejection, and umask-respecting/mode-preserving
  permissions) while preserving symlink diagnostics and byte-identical emitted
  audit JSONs; `domain_rollup_v2.py`, `sensitivity_sweep.py`, and
  `build_explorer.py` enforce pre-write/pre-`mkdir` `os.lstat` parent-symlink
  validation (with non-symlink-following default path resolution in
  `sensitivity_sweep.py`), and `build_explorer.py` uses atomic `mkstemp` +
  `fsync` + `os.replace` writes.
- Regenerated `docs/index.html` (`153,677` bytes,
  `sha256=8924fa5ee49cdb72e3816ba57fc88a07c73e42b991dce91ea15493ed6010a5ba`,
  strict `default-src 'none'` CSP, zero external URLs/CDNs) adds the `gap-cluster`
  (`11.0 s`) vs `gap-spread` (`12.0 s`) contrast to Section 5 (`receipt_count: 5`),
  Section 6 (read-only filterable ledger of all 16 canonical preflight receipts
  and the 24-file / 14-embedded-digest `examples/PROVENANCE.md` inventory with
  live disk+embedded-digest verification and per-check tri-state inspector), and
  Section 7 (read-only `settlement-001..007` cross-generation ledger).
- Offline headless Chromium check (Chromium 1247) against
  `file://.../docs/index.html` at `1280x900` and `390x844` in light and dark modes
  verified `0` console errors, `0` page errors, `0` non-`file://` requests, `0` SVG
  text overlaps or viewBox clips across all fixtures/presets/16 storm checkpoints,
  `0 px` viewport horizontal overflow at both viewports, `0 px` horizontal overflow
  across all 10 data tables at `1280x900` desktop, and working interactive filters,
  inspector dropdowns, and `<meta name="color-scheme">` theme sync across all 7
  sections.
- Full verification across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`
  passed **425/425 tests** (`unittest discover -v`), Node `v24.18.1` `test_explorer`
  JS-vs-Python parity, all 12 CLI gates (`py_compile`, 3 preflight checks, 5
  settlement contribution checks, 2 dispatch-audit checks, `build_explorer.py --check`),
  Python 3.9 AST audit across all 51 `.py` files, and **82/82 immutable files**
  (plus `strict_inputs.py`) verified byte-identical via SHA-256.

This remains synthetic offline bookkeeping. The frontier below is unchanged:
neither direct-CLI strict I/O hardening nor Explorer v2 authorizes flight,
hardware, survey control, site approval, or closure of any `BG-001..015` gate,
and owner review remains pending.

## Update 2026-12-13 (Wave 3): shared hardened output layer, settlement-003/006/007 contribution strict I/O parity & unified repo integrity auditor

On wave branch `agy/repo-integrity-strict-io-001` (stacked on
`agy/explorer-strict-io-001` `c1a211a`; `origin/main` untouched), agent-run
offline checks established only that full direct-CLI strict I/O parity across
every unpinned runtime module and unified repository-wide integrity auditing
reproduce deterministically without mutating any of the 82 immutable files,
`strict_inputs.py`, or `docs/index.html`:

- New pure-stdlib `safe_outputs.py` companion to frozen `strict_inputs.py`
  centralizes hardened atomic (`write_atomic_bytes`: pre-`mkdir` `os.lstat`
  parent validation, missing-dir-then-`..` rejection, raw trailing-`/` and
  `/.` rejection preserved across all 9 unpinned CLIs, UTF-8-bounded temp
  prefixes preventing `ENAMETOOLONG`, `mkstemp` + `fchmod` with `& 0o777`
  mode preservation + `fsync` + pre-replace parent & target `lstat` +
  `os.replace`, umask-respecting permissions via `/proc/self/status` with
  `os.umask` fallback, and parent-dir `fsync`) and exclusive create-new
  (`write_exclusive_new_bytes`: `O_CREAT | O_EXCL | O_NOFOLLOW`, `fsync`, and
  partial-file unlink on write error) output writers across
  `settlement_operations_contribution.py`, `settlement_006_contribution.py`,
  `settlement_007_contribution.py`, `settlement_006_dispatch_audit.py`,
  `settlement_007_dispatch_audit.py`, `build_explorer.py`,
  `domain_rollup_v2.py`, `sensitivity_sweep.py`, and `repo_integrity_audit.py`.
- All three remaining unpinned settlement contribution CLIs
  (`settlement_operations_contribution.py`, `settlement_006_contribution.py`,
  `settlement_007_contribution.py`) now route every input read through
  `strict_inputs.py` and every `--out` write through `safe_outputs.py`, and
  `load_pinned_scenario()` in 003/006/007 validates the parsed JSON object in
  memory (eliminating the double-read TOCTOU window in 006/007 while preserving
  byte-identical emitted artifacts). `settlement_operations_contribution.py` also
  enforces its vendored `settlement_operations.py` and `handoffs.json` SHA-256
  pins.
- New additive `repo_integrity_audit.py` (`synthetic-aerial-repo-integrity/1`,
  wired into `.github/workflows/tests.yml` via `static-check` and documented in
  `docs/repo-integrity-audit.md`) verifies all **82 immutable files plus
  `strict_inputs.py` (83 frozen files)** via `strict_inputs.read_regular_file()`,
  exact **65/65 regular JSON** inventory completeness case-insensitively
  (auditing nested `.git`, symlinked `.git`, non-`.pyc` files inside
  `__pycache__`, and `.json`-named directories), 2-pass Python 3.9 AST & runtime
  stdlib/typing portability across all **55 `.py` files**, fail-closed hygiene &
  privacy boundaries (zero host workspace or user-home path leaks, HTML-parsed
  `docs/index.html` real `<meta>` CSP/URL/badge audit, zero forbidden
  coordinate/GPS/PII keys across all 65 JSONs), and all **11 CLI check gates**
  (`check` mode, with UTF-8 replacement decoding and host-path redaction).
- Full verification across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`
  passed **448/448 unit tests** (`unittest discover`), `py_compile`,
  `repo_integrity_audit.py check` (all 11 CLI gates + 82/82 immutable + 83/83
  frozen + 65/65 JSONs + 55-file Python 3.9 AST + 0 hygiene violations), and
  Node `v24.18.1` `test_explorer` JS-vs-Python parity; `docs/index.html` stayed
  byte-identical (`153,677` bytes,
  `sha256=8924fa5ee49cdb72e3816ba57fc88a07c73e42b991dce91ea15493ed6010a5ba`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
neither `safe_outputs.py` nor `repo_integrity_audit.py` authorizes flight,
hardware, survey control, site approval, or closure of any `BG-001..015` gate,
and owner review remains pending.

## Update 2026-12-13 (Wave 4): additive event-driven queue-lifecycle, cascade & receipt-latency analyzer and strict `audit.py` CLI wrapper

On wave branch `agy/queue-lifecycle-analysis-001` (stacked on
`agy/repo-integrity-strict-io-001` `6e8c55b`; `origin/main` untouched),
agent-run offline checks established only that event-driven queue-lifecycle
analysis, prerequisite-cascade attribution, receipt-latency sweeps, and direct
strict-I/O `audit.py` wrapping reproduce deterministically across Python
3.9–3.13 without mutating any of the 83 frozen files or `docs/index.html`:

- New pure-stdlib `queue_lifecycle.py` (`synthetic-aerial-queue-lifecycle/1`,
  `synthetic-aerial-strict-audit/1`, `synthetic-aerial-queue-lifecycle-check/1`,
  documented in `docs/queue-lifecycle.md` and tested in
  `tests/test_queue_lifecycle.py`) fronts unmodified frozen `audit.py` through
  `strict_inputs.py` and `safe_outputs.py`:
  - `analyze` compresses `[0, horizon]` to the exact minimal set of reachable
    critical transition minutes (`0`, `horizon`, reachable `ready_minute` and
    `due_minute + 1` before completion, `completed_minute`, and delayed
    `evidence_minute`), evaluates transitions incrementally in `O(N + E)` after
    validating with unmodified `audit.audit()` and cross-checking `as_of=0` and
    `as_of=horizon` directly against `audit.audit()`, defaults `horizon` to the
    exact earliest `steady_state_minute` (`audit(S) == audit(10080)` and
    `audit(S - 1) != audit(S)` for `S > 0`), enforces uniform output byte caps
    on both stdout and `--out` with early DAG/transition memory guards, computes
    overlap-aware per-job dwell times across all 5 review-queue causes
    (`overdue`, `unconfirmed`, `missing_prerequisite_handoff`,
    `handoff_before_prerequisite`, `unconfirmed_prerequisite`), attributes
    downstream edge-minutes to root-cause prerequisites, and separates
    recoverable prerequisite stalls from irreversible
    `handoff_before_prerequisite` violations.
  - Parameterized in-memory `receipt_latency_sweep` (`all_recorded` and
    `delayed_only` scopes on a shared common horizon) certifies four fail-closed
    theorems: monotonic queue workload, invariant completion/delay timing, zero
    synthetic receipt fabrication for `evidence_recorded: false` handoffs, and
    irreversibility of `handoff_before_prerequisite` (failing closed rather than
    clamping if any shifted receipt exceeds `audit.MAX_MINUTE = 10080`).
  - `strict-audit` gives direct strict-I/O CLI parity (`>4300`-digit integer
    rejection on Python 3.9, parent-symlink/FIFO/trailing-slash rejection,
    structural work caps, `--expect-sha256`, uniform output byte caps, host-path
    redaction on error paths, and exclusive create-new `--out` writes via
    `safe_outputs.py`) for arbitrary `synthetic-aerial-handoffs/1` logs without
    modifying pinned `audit.py`.
  - `check` enforces non-symlinked parent components on `--repo-root`, verifies
    pinned `audit.py` and all 4 canonical handoff fixtures via
    `strict_inputs.py`, proves 100% minute-by-minute brute-force parity against
    unmodified `audit.audit_document()` across `[0, horizon]` (covering every
    transition, per-job lifecycle field, cascade attribution, document summary,
    exact steady-state minute, and shifted receipt-latency snapshots), verifies
    `strict-audit` parity across all 4 canonical fixtures, and checks byte-exact
    determinism and fail-closed safety invariants; wired as the 12th gate in
    `repo_integrity_audit.py` and in `.github/workflows/tests.yml`.
- Full verification across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`
  passed **457/457 unit tests** (`unittest discover`), `py_compile`,
  `queue_lifecycle.py check` (`pins=5/5 | fixtures=4/4 | parity=pass |
  sweep=pass`), `repo_integrity_audit.py check` (82/82 immutable files, 83/83
  frozen files, 65/65 JSONs, 57/57 Python files 3.9 AST clean, 0 hygiene
  violations, 12/12 CLI gates), and Node `v24.18.1` `test_explorer` JS-vs-Python
  parity (5/5 tests). `docs/index.html` stayed byte-identical (`153,677` bytes,
  `sha256=8924fa5ee49cdb72e3816ba57fc88a07c73e42b991dce91ea15493ed6010a5ba`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
`queue_lifecycle.py` never flies hardware, never establishes survey control,
never approves any site, never auto-clears unconfirmed or overdue jobs, and
never resolves any `BG-001..015` gate; owner review remains pending.

## Update 2026-12-14 (Wave 5): additive bounded S3 crew-review triage simulator, differential lifecycle comparator & offline Explorer v3

On wave branch `agy/review-triage-explorer-v3-001` (stacked on
`agy/queue-lifecycle-analysis-001` `ea2f55d`; `origin/main` untouched),
agent-run offline checks established only that bounded S3 crew-review triage
simulation, differential handoff-log lifecycle comparison, and the 9-section
offline HTML Explorer v3 reproduce deterministically across Python 3.9–3.13
without mutating any of the 83 frozen files or 65/65 JSON files:

- New pure-stdlib `review_triage.py` (`synthetic-aerial-review-triage/1`,
  `synthetic-aerial-lifecycle-comparison/1`,
  `synthetic-aerial-review-triage-check/1`, documented in
  `docs/review-triage.md` and tested in `tests/test_review_triage.py`) builds
  strictly on unmodified frozen `audit.py`, frozen `review_decision.py`,
  `queue_lifecycle.py`, `strict_inputs.py`, and `safe_outputs.py`:
  - `simulate` schedules strictly causal simulation-only S3 triage in
    `O((N + E) log(N + E))` event-driven priority-queue time with early
    `max_output_bytes` fail-closed guards over declared disjoint half-open shift
    windows `[start, end)` under four causal policies (`audit_queue_order`,
    `root_cause_first`, `irreversible_first`, `oldest_entry_first`; zero future
    peeking), certifies exact 4-way job conservation (`triaged_persistent +
    triaged_transient_churn + untriaged_persistent +
    organically_cleared_without_triage == ever_queued_job_count`), exact
    shift-minute conservation, shift-bound peak depth consistency, and zero
    `audit.py` auto-clearing (re-verified post-simulation against
    `audit.audit_document()` and cross-verified across all 4 policies against
    frozen `review_decision.py`), while exposing policy divergence on
    `handoffs-with-dependencies.json` (`[55, 75)`), avoidable transient churn
    on `handoffs-with-delayed-evidence.json` (`20 min` early vs `0 min`
    post-receipt), and Graham's discrete non-preemptive scheduling anomaly vs
    provable append-shift monotonicity.
  - `compare` diffs any two `synthetic-aerial-handoffs/1` logs on a shared
    common horizon (with early `max_output_bytes` fail-closed guards) with exact
    document-, scenario-, and job-level deltas across all 5 dwell causes while
    satisfying exact identity and antisymmetry laws.
  - `check` verifies 7 pinned files (`audit.py`, `review_decision.py`, all 4
    canonical handoff fixtures, and
    `examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json`),
    proves exact day-by-day aggregate `settlement-007` 72h 3-day carryover
    parity (`30 / 10 / 50 min/d`, `0` Day-1 / `2` Day-2 / `0` Day-3-morning /
    `0` Day-3 carryover, `90 min` total, `3` organically cleared transient jobs,
    `0` storm overlap, `0` auto-cleared), verifies document-, scenario-, and
    job-level comparison algebra and byte-exact determinism; wired as the
    **13th CLI gate** in `repo_integrity_audit.py` and in
    `.github/workflows/tests.yml`.
- Upgraded `build_explorer.py` and regenerated `docs/index.html` (`305,349`
  bytes,
  `sha256=4c072c7915f2d8812a9f7722fc5f3e37661aad646ff82ec66bccb221a57b6861`,
  strict `default-src 'none'` CSP, zero external URLs/CDNs) to Explorer v3
  across 9 sections, adding Section 8 (interactive `queue_lifecycle.py`
  step-function depth SVG, 5-cause overlap dwell table, root-cause edge
  attribution, and document-wide dual-scope receipt-latency sweep) and Section 9
  (interactive `review_triage.py` 5-case × 4-policy S3 triage timeline SVG with
  macro + zoomed per-shift panels on 72h horizons, 4-policy matrix,
  non-auto-clear schedule table, and `handoffs.json` ->
  `handoffs-with-dependencies.json` differential comparison).
- Offline headless Chromium check (Chromium 1247) and visual PNG screenshot
  review against `file://.../docs/index.html` at `1280x900` desktop and
  `390x844` mobile in auto/light/dark modes verified `0` console errors, `0`
  page errors, `0` non-`file://` requests, `0` duplicate IDs, `0` unlabeled
  selects or broken `label[for]` targets, `0` SVG text overlaps/clips/panel
  overflows and `0` triage-slot rect overlaps across every interactive state of
  all 9 sections, `0` `+-` sign-formatting errors, `0 px` viewport horizontal
  overflow at both viewports, and `0 px` horizontal overflow across all 16 data
  tables on desktop.
- Full verification across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`
  passed **475/475 unit tests** (`unittest discover`), `py_compile`,
  `review_triage.py check` (`pins=7/7 | fixtures=4/4 | s007_parity=pass |
  compare=pass`), `repo_integrity_audit.py check` (82/82 immutable files, 83/83
  frozen files, 65/65 JSONs, 59/59 Python files 3.9 AST clean, 0 hygiene
  violations, 13/13 CLI gates), and Node `v24.18.1` `test_explorer` parity
  (6/6 tests).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
neither `review_triage.py` nor Explorer v3 flies hardware, establishes survey
control, approves any site, validates real crew ergonomics, auto-clears
unconfirmed or overdue jobs, or resolves any `BG-001..015` gate; owner review
remains pending.

## Update 2026-12-14 (Wave 6): shared `cli_hygiene.py`, `safe_outputs.py` preflight & Explorer v4 Offline Local Handoff File Inspector

On wave branch `agy/hygiene-explorer-v4-001` (stacked on
`agy/review-triage-explorer-v3-001` `e8d4e39`; `origin/main` untouched),
agent-run offline checks established only that shared CLI hygiene
consolidation, non-creating `--out` preflight guards, and the 10-section
offline HTML Explorer v4 reproduce deterministically across Python 3.9–3.13 and
Node.js without mutating any of the 83 frozen files or 65/65 JSON files:

- Added non-creating `preflight_atomic_target()` and
  `preflight_exclusive_target()` helpers to `safe_outputs.py` (tested in
  `tests/test_safe_outputs.py`), rejecting trailing `/`, `/.`, `..`, symlinks,
  symlinked parents, missing-dir-then-`..`, FIFOs, directories, and (for
  exclusive) existing files without creating directories or temporary files.
- Added pure-stdlib `cli_hygiene.py` (tested in `tests/test_cli_hygiene.py`)
  centralizing `FAIL_CLOSED_FLAGS`, `HOST_PATH_PATTERNS`,
  `find_host_path_leak`, sibling-safe `redact_host_paths`, parent-`lstat`
  `resolve_repo_root`, strict `validate_input_name`, error bounding,
  `canonical_json_bytes`, `check_output_byte_limit`, and strict
  `generator_sha256_with_kind`.
- Migrated `queue_lifecycle.py`, `review_triage.py`, `repo_integrity_audit.py`,
  and `build_explorer.py` onto `cli_hygiene.py` and `safe_outputs.py`
  preflight, closing all 7 residual Wave 4–5 CLI hygiene gaps (stale
  `queue_lifecycle.py` host-path regexes, `os.fspath` `TypeError` and
  default-root parent `lstat`, TOCTOU `UsageError` handling and active
  `repo_root` redaction in `queue_lifecycle.py check`, strict `input_name`
  filtering, `MAX_REPORT_BYTES` enforcement on `repo_integrity_audit.py --json`
  stdout, early `--out` preflight before rendering/evaluation across CLIs, and
  full `cli_hygiene` host-path scanning + stderr redaction in
  `build_explorer.py`).
- Upgraded `build_explorer.py` and regenerated `docs/index.html` (`378,691`
  bytes,
  `sha256=e02900e852d160be9f26e144fca6c22a657fad2f9670c1dcdf96f96e118ef340`,
  strict `default-src 'none'` CSP, zero external URLs/CDNs/network APIs) to
  Explorer v4 across 10 sections, adding Section 10 (**Offline Local Handoff
  File Inspector**, local browser memory only, zero uploads) powered by a
  delimited JS engine (`// BEGIN_AUDIT_ENGINE` .. `// END_AUDIT_ENGINE`) with
  strict bounded RFC 8259 JSON parsing (`<= 1,000,000` UTF-8 bytes before
  decode, fatal UTF-8, prototype-safe duplicate-key rejection, RFC 6901
  JSON-Pointer float-as-int tagging, cycle detection), pure-JS FIPS 180-4
  SHA-256, `O((N + E) log N)` incremental `queue_lifecycle.py` + `audit.py`
  parity, interactive scrubbers with scenario-switch max sync, 5-cause dwell
  breakdown + collision-free strided-axis step-function SVG, `file://`-safe
  copyable read-only JSON receipt, async read race guards, and complete
  **Clear Local Data** DOM wipe.
- Expanded `test_explorer.py` (13 tests) with an exhaustive Node.js `v24.18.1`
  JS-vs-Python parity suite proving exact equality across all 4 canonical
  fixtures (all presets + boundary minutes `0`, `max_minute`, `10080`, `null`),
  pure-JS SHA-256 vs `hashlib.sha256` (14 vectors), 61 adversarial/malformed
  cases plus RFC 6901 pointer collision checks vs
  `strict_inputs.parse_strict_json` + `audit.audit_document` (zero prototype
  pollution), and `analyzeLifecycleScenario` vs
  `queue_lifecycle.analyze_document` & `analyze_scenario` across all 4
  canonical fixtures, boundary cases, and a 1,000-job synthetic stress DAG
  (`< 200 ms`).
- Offline headless Chromium check (Chromium 1247) and visual PNG screenshot
  review against `file://.../docs/index.html` at `1280x900` desktop and
  `390x844` mobile in auto/light/dark modes verified interactive Section 10
  workflows (4 canonical templates, multi-scenario switch `49 -> 55`, local
  file input upload, oversized drop & failed read cleanup, `steady_state=0` &
  `max_queue_depth=60` SVG axis clarity, duplicate-key / `42.0` / cycle
  rejection, `file://` Copy JSON Receipt fallback + reset, scrubbers, Jump to
  Steady State, complete Clear Local Data DOM wipe) with `0` console errors,
  `0` page errors, `0` non-`file://` requests, `0` duplicate IDs, `0` unlabeled
  controls, `0` SVG text overlaps/clips, `0 px` viewport horizontal overflow at
  both viewports, and `0 px` desktop table overflow.
- Full verification across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`
  passed **500/500 unit tests** (`unittest discover`), `py_compile`,
  `build_explorer.py --check`, and `repo_integrity_audit.py check` (82/82
  immutable files, 83/83 frozen files, 65/65 JSONs, 61/61 Python files 3.9 AST
  clean, 0 hygiene violations, 13/13 CLI gates).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
neither `cli_hygiene.py`, `safe_outputs.py` preflight, nor Explorer v4 Section
10 flies hardware, uploads files, establishes survey control, approves any
site, auto-clears unconfirmed or overdue jobs, or resolves any `BG-001..015`
gate; owner review remains pending.

## Update 2026-12-14 (Wave 7): additive staffing-envelope, inverse capacity, SLA wait, policy-dominance & Graham-anomaly analyzer (`staffing_envelope.py`)

On wave branch `agy/staffing-envelope-001` (stacked on
`agy/hygiene-explorer-v4-001` `79b9d74`; `origin/main` untouched), agent-run
offline checks established only that inverse staffing-envelope analysis,
contiguous-spell SLA wait verification, policy-dominance detection, Graham
anomaly surfacing, and the `settlement-007` 72h recovery daily-capacity
envelope reproduce deterministically across Python 3.9–3.13 without mutating
any of the 83 frozen files, 65/65 JSON files, or `docs/index.html`:

- New pure-stdlib `staffing_envelope.py` (`synthetic-aerial-staffing-envelope/1`,
  `synthetic-aerial-staffing-envelope-check/1`, documented in
  `docs/staffing-envelope.md` and tested in `tests/test_staffing_envelope.py`)
  builds strictly on unmodified frozen `audit.py`, frozen `review_decision.py`,
  `queue_lifecycle.py`, `review_triage.py`,
  `settlement_007_dispatch_audit.py`, `strict_inputs.py`, `safe_outputs.py`,
  and `cli_hygiene.py` (zero duplicated hygiene logic):
  - `sweep` sweeps
    `receipt_deltas x review_minutes x shift_starts x shift_durations x policies`
    on a shared common horizon with strict non-bool int and unique-sorted range
    validation, `--receipt-scope` (`all_recorded` default shifting omitted
    `evidence_minute` from `completed_minute` to `completed_minute + delta`, or
    `delayed_only`), strict `MAX_GRID_CELLS = 512` and
    `MAX_SCENARIO_CELLS = 4096` budgets before work, lightweight per-scenario
    `O(N + E)` precomputation per `receipt_delta` (no `O(N^2)` transitive DAG),
    early `safe_outputs.preflight_exclusive_target()` for `--out`, uniform
    `--max-output-bytes` checks (with `600`-byte/cell early guard) before both
    stdout and `--out`, fail-closed receipt shifting (`> 10080` rejected rather
    than clamped, zero fabricated receipts for `evidence_recorded: false`), and
    per-cell certification of `audit_py_auto_cleared_count == 0` and exact
    4-way job conservation.
  - Computes exact `max_triage_wait_minutes` from `active_queue_entry_minute()`
    (current contiguous active queue spell start; `0` when 0 triaged and 0
    persistent untriaged; `null` / SLA-infeasible whenever
    `untriaged_persistent_count > 0`) and `sla_satisfied`, verifying
    minute-by-minute brute-force parity directly against `audit.audit_document()`
    and confirming `audit.py`'s Single-Interval Contiguity Theorem across valid
    handoff timelines.
  - Aggregates inverse capacity frontiers
    (`min_shift_duration_for_zero_carryover_by_start`,
    `min_shift_duration_for_sla_by_start`, `earliest_zero_churn_shift_start` +
    minimum duration), `policy_divergence_cells` with best-policy sets, and
    discrete non-preemptive scheduling anomalies comparing adjacent swept grid
    points (duration-extension `graham_anomalies` and faster-reviewer
    `review_rate_graham_anomalies`).
  - Canonical findings: `+10 min` receipt latency on `handoffs.json` exposes a
    3-metric policy dominance cell at `[58, 88)` where `irreversible_first`
    prioritizes `overdue` `parcel-03` while `bw-009` clears organically at
    `m=59` (`0` carryover, `0` churn, `22 min` wait vs `1` carryover, `1`
    churn, `null` wait under the other 3 policies);
    `handoffs-with-dependencies.json` diverges on both `[55, 75)` carryover
    and `[55, 85)` SLA wait (`20` vs `29 min`);
    `handoffs-with-delayed-evidence.json` exhibits duration-extension Graham
    anomaly `(30, 10, 20)` and shifts `earliest_zero_churn_shift_start` from
    `42 -> 52` under `delta=+10`;
    `examples/multi-job-retrieval-handoffs.json` stays 100% invariant under
    `delta=+10` (`evidence_recorded: false`, zero fabricated receipts) while
    favoring early start `15` (`14 min` wait) over steady-state `31` (`30 min`
    wait).
  - `evaluate_settlement_007_envelope()` verifies exact baseline 4-shift parity
    at `10 min/item` (`30 / 10 / 50 min/d`, `90 min` total, `2` Day-2
    carryover, `1184 min` max wait, `0` storm overlap, `0` auto-cleared) and
    sweeps `review_minutes` (`5, 10, 15, 20`) × uniform storm-free daily
    capacities (`30..80 min/day`, `10`-min step) across all 4 policies (`96`
    cells, `0` storm overlap, `0` auto-cleared), establishing exact minimum
    daily capacities on the swept grid eliminating Day-2 & Day-3 carryover at
    **`30 / 30 / 50 / 60 min/day`** (continuous 3-item/day minimum:
    `15 / 30 / 45 / 60 min/day`; slashing `R=10` max wait from
    `1184 -> 444 min`).
  - `check` verifies all 7 pinned files, canonical sweeps across all 4 handoff
    fixtures, minute-by-minute wait-time brute-force parity, `settlement-007`
    72h envelope parity, byte-exact determinism, and fail-closed safety flags;
    wired as the **14th CLI gate** (`staffing-envelope`) in
    `repo_integrity_audit.py` and in `.github/workflows/tests.yml`.
- Full verification across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`
  passed **522/522 unit tests** (`unittest discover`), `py_compile`,
  `build_explorer.py --check`, `staffing_envelope.py check`
  (`pins=7/7 | fixtures=4/4 | s007_envelope=pass | frontiers=pass`), and
  `repo_integrity_audit.py check` (82/82 immutable files, 83/83 frozen files,
  65/65 JSONs, 63/63 Python files 3.9 AST clean, 0 hygiene violations, 14/14 CLI
  gates). `docs/index.html` stayed byte-identical (`378,691` bytes,
  `sha256=e02900e852d160be9f26e144fca6c22a657fad2f9670c1dcdf96f96e118ef340`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
`staffing_envelope.py` never flies hardware, never establishes survey control,
never approves any site, never validates real crew workload or shift fatigue,
never auto-clears unconfirmed or overdue jobs, and never resolves any
`BG-001..015` gate; owner review remains pending.

## Update 2026-12-17 (Wave 8): Explorer v5 Section 11 read-only Staffing Envelope view

On wave branch `agy/explorer-v5-staffing-001` (stacked on
`agy/staffing-envelope-001` `ca60ada`; `origin/main` untouched), agent-run
offline checks established only that the 11-section offline HTML Explorer v5
reproduces deterministically across Python 3.9–3.13, Node.js, and offline
Chromium without mutating any of the 83 frozen files, 65/65 JSON files,
`staffing_envelope.py`, or `repo_integrity_audit.py`:

- Upgraded `build_explorer.py` and regenerated `docs/index.html` (`442,095`
  bytes,
  `sha256=fa0beeceed01009a234b3c11a6b70cfd65a4124071a2574578de17defceb7d54`,
  strict `default-src 'none'` CSP, zero external URLs/CDNs/network APIs, zero
  `innerHTML` or DOM HTML sinks) to Explorer v5 across 11 sections, adding
  Section 11 (`#staffing`, **Staffing Envelope — Inverse Capacity, Zero-Churn &
  Policy Anomalies**):
  - Precomputes the compact Section 11 payload (`20,824` UTF-8 bytes, well under
    the `120,000`-byte cap) strictly via `staffing_envelope.py`'s public
    `sweep_document()` and `evaluate_settlement_007_envelope()` API over
    `build_explorer.STAFFING_ENVELOPE_GRIDS` (shared with `test_explorer.py`;
    zero JavaScript port of the analyzer; integers/booleans/strings/`null` only
    with zero floats, zero `generator` digest, zero full 64-hex input digests,
    zero `shift_utilization_ratio`, and zero host-path leaks).
  - Provides interactive read-only filters across all 4 canonical handoff
    fixtures (`handoffs.json` 72 cells / 3 policy divergences,
    `handoffs-with-dependencies.json` 72 cells / 6 divergences,
    `handoffs-with-delayed-evidence.json` 96 cells / 8 duration-extension and
    16 review-rate Graham anomalies, and
    `examples/multi-job-retrieval-handoffs.json` 32 cells / receipt-delta
    invariant) with receipt-delay, review-time (clamped on fixture switch),
    4-policy, and SLA highlight controls, plus 7 summary KPIs
    (`audit.py auto-cleared = 0`).
  - Renders (A) a shift-start × shift-duration heat-map SVG whose SLA failures
    carry diagonal hatching, dashed inner outlines, and corner `×` marks in
    addition to color, paired with an exact accessible mirror table; (B) a
    zero-carryover minimum-duration frontier SVG using distinct per-policy
    shapes and hollow top-line `infeasible in grid` markers, paired with a
    frontier table including SLA minimum durations and earliest zero-churn
    start/duration; (C) duration-extension and review-rate Graham-anomaly
    callouts plus full policy-divergence tables (surfacing `handoffs.json`
    `[58, 88)` `irreversible_first` 3-metric dominance and
    `handoffs-with-dependencies.json` `[55, 85)` `20` vs `29 min` SLA wait);
    and (D) the `settlement-007` 72h multi-day recovery envelope matrix (`96`
    cells across 4 policies × 4 review rates × 6 daily capacities) with
    baseline parity chips (`30 / 10 / 50 min`, `90 min` total, `0 / 2 / 0`
    carryover, `1184 min` max wait, `0 min` storm overlap, `0` auto-cleared,
    `4 / 4` policies verified) and highlighted minimum zero-carryover daily
    capacities (`30 / 30 / 50 / 60 min/day`; max wait `439 / 444 / 449 / 459
    min`).
- Expanded `test_explorer.py` (**18/18 tests**) with 5 Explorer v5 Section 11
  tests verifying version/DOM/accessibility/CSS/non-claim markers, absence of
  HTML sinks, fixture-only `aria-live` callout updates, defensive SVG/table
  guards, grid cap compliance against `staffing_envelope.MAX_GRID_CELLS` and
  `MAX_SCENARIO_CELLS` (using each fixture's actual scenario count), nested
  float rejection in `_assert_no_floats()`, exact field-by-field payload parity
  (including `notes`) against fresh `staffing_envelope.sweep_document()` and
  `evaluate_settlement_007_envelope()` plus float-free/digest/host-path hygiene,
  and Node.js `v24.18.1` parity of the fail-closed `staffingSlaSatisfied()`
  helper (inside `// BEGIN_AUDIT_ENGINE` .. `// END_AUDIT_ENGINE`, enforcing
  non-negative `Number.isSafeInteger` checks) across all `272` embedded fixture
  rows plus `39` explicit boundary and adversarial non-integer/bool/string/
  negative/fractional/`NaN`/`Infinity`/`undefined` cases (`311` cases total).
- Offline headless Chromium check (Chromium 1247) and visual PNG screenshot
  review against `file://.../docs/index.html` across `8` viewport/theme
  configurations (`1280x900` desktop and `390x844` mobile in `auto` [light and
  dark color schemes], `light`, and `dark` modes) driving `1,696` interactions
  across every Section 11 control (all 4 fixtures with delta/rate clamping on
  fixture switch, every receipt-delay / review-rate / policy / SLA-toggle
  state, and all 4 `settlement-007` matrix policies) verified `0` console
  errors/warnings, `0` page errors, `0` non-`file://` requests, `0` duplicate
  IDs, `0` unlabeled controls, `0` literal `null`/`NaN`/`undefined` strings,
  `0` SVG text overlaps/clips/marker collisions, `0 px` viewport horizontal
  overflow at both viewports, and `0 px` desktop table overflow.
- Full verification across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`
  passed **527/527 unit tests** (`unittest discover`), `py_compile`,
  byte-identical `build_explorer.py --check` (`442,095` bytes,
  `sha256=fa0beeceed01009a234b3c11a6b70cfd65a4124071a2574578de17defceb7d54`),
  `staffing_envelope.py check` (`pins=7/7 | fixtures=4/4 | s007_envelope=pass |
  frontiers=pass`), and `repo_integrity_audit.py check` (`immutable=82/82 |
  frozen=83/83 | jsons=65/65 | py39_ast=63 files (0 violations) | hygiene=0
  violations | cli_gates=14/14`). All **83 frozen files**, all **65/65 JSON
  files**, `staffing_envelope.py` (`f9f37423...`), and
  `repo_integrity_audit.py` (`35a5b3ab...`) remained byte-identical.

This remains synthetic offline bookkeeping. The frontier below is unchanged:
Explorer v5 Section 11 is not a staffing recommendation, crew schedule, roster,
or forecast; "infeasible" means infeasible within the swept grid only; and it
never flies hardware, never establishes survey control, never approves any
site, never validates real crew workload or shift fatigue, never auto-clears
unconfirmed or overdue jobs, and never resolves any `BG-001..015` gate; owner
review remains pending.

## Update 2026-12-19 (Wave 9): offline multi-artifact provenance, structural conservation & deterministic replay verifier (`artifact_bundle_verify.py`)

On wave branch `agy/artifact-bundle-verify-001` (stacked on
`agy/explorer-v5-staffing-001` `268238d`; `origin/main` untouched), agent-run
offline checks established only that multi-artifact provenance verification,
cross-file handoff SHA-256 lineage checking, internal conservation auditing,
optional generator SHA-256 provenance, optional Explorer HTML auditing, and
cryptographic `--replay` reproduction across all 7 analytical schemas reproduce
deterministically across Python 3.9–3.13 without mutating any of the 83 frozen
files, 65/65 JSON files, `docs/index.html`, `build_explorer.py`,
`queue_lifecycle.py`, `review_triage.py`, or `staffing_envelope.py`:

- Shared canonical `FORBIDDEN_PRIVACY_KEYS` (13 keys) and iterative
  non-recursive `find_forbidden_privacy_keys()` (case-insensitive RFC 6901 JSON
  Pointer scanner) in `cli_hygiene.py`, re-exported by
  `repo_integrity_audit.py` and tested in `tests/test_cli_hygiene.py`.
- New pure-stdlib `artifact_bundle_verify.py`
  (`synthetic-aerial-artifact-bundle-verify/1`,
  `synthetic-aerial-artifact-bundle-verify-check/1`, documented in
  `docs/artifact-bundle-verify.md` and tested in
  `tests/test_artifact_bundle_verify.py`) verifies bundles of `1..32` reports
  across all 7 schemas (`strict-audit/1`, `queue-lifecycle/1`,
  `review-decision/1`, `review-triage/1`, `lifecycle-comparison/1`,
  `staffing-envelope/1`, and Explorer v4/v5 `local-inspector-receipt/1`):
  - Enforces `strict_inputs.py` bounded regular-file and strict JSON reading
    (rejecting symlinks, symlinked parents, directories/FIFOs, duplicate keys,
    non-finite numbers, portable Python 3.9 `>4300`-digit integers, and
    work-cap breaches with `unsafe_io: true` and exit `2`).
  - Validates exact per-schema fail-closed boolean flags (`9` flags on
    generator reports, `4` plus exact 15-key allowlist on `review-decision/1`,
    `7` plus optional `construction_authorized: false` / `site_approved: false`
    and zero unknown keys on `local-inspector-receipt/1`), `authorizes: []`,
    `bg_gates_status: "BG-001..015 UNRESOLVED"`, explicit required nullable keys,
    strict `type(v) is int` non-spoofing, overflow-safe arbitrary-precision
    numeric bounds, unhashable enum guards, hygiene/privacy cleanliness,
    internal arithmetic/conservation invariants (without requiring `--replay`),
    cross-artifact handoff SHA-256 and byte-length lineage consistency
    (including `lifecycle-comparison/1` linkage), allowlisted generator SHA-256
    provenance, and optional Explorer HTML CSP/URL/badge/determinism checks.
  - Under `--replay`, pre-validates all replay parameters and work caps
    (`<= 512` staffing grid cells, `<= 4096` scenario cells, `<= 128` disjoint
    shifts, `<= 64` latency deltas) BEFORE executing any computation,
    disambiguates `queue-lifecycle/1` default `horizon=None`
    (`sweep_horizon_minute > horizon_minute`) vs explicit `horizon=H`, strips
    `generator`, and compares exact `cli_hygiene.canonical_json_bytes(...)`.
  - Emits 100% float-free deterministic JSON, preflights `--out` before
    evaluation (`preflight_exclusive_target` for `verify`,
    `preflight_atomic_target` for `check`), enforces output byte caps uniformly
    on both stdout and `--out`, and redacts host workspace and user-home paths
    from both JSON reports and CLI stderr.
  - Wired `("artifact-bundle-verify", "artifact_bundle_verify.py", ("check",))`
    as the **15th CLI gate** in `repo_integrity_audit.py` and in
    `.github/workflows/tests.yml`.
- Full verification across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`
  passed **545/545 unit tests** (`unittest discover`), `py_compile`,
  `artifact_bundle_verify.py check` (`pins=7/7 | schemas=7 | bundle_replay=pass
  | adversarial=4/4 | explorer=pass`), byte-identical `build_explorer.py
  --check` (`442,095` bytes,
  `sha256=fa0beeceed01009a234b3c11a6b70cfd65a4124071a2574578de17defceb7d54`),
  `repo_integrity_audit.py check` (`immutable=82/82 | frozen=83/83 |
  jsons=65/65 | py39_ast=65 files (0 violations) | hygiene=0 violations |
  cli_gates=15/15`), and Node `v24.18.1` `test_explorer` parity (`18/18` tests).
  All **83 frozen files**, all **65/65 JSON files**, `docs/index.html`,
  `build_explorer.py`, `queue_lifecycle.py`, `review_triage.py`, and
  `staffing_envelope.py` remained byte-identical.

This remains synthetic offline bookkeeping. The frontier below is unchanged:
`artifact_bundle_verify.py` verifies deterministic reproducibility and
provenance invariants on synthetic JSON artifacts only; it never flies
hardware, never establishes survey control, never approves any site, never
authorizes staffing schedules, never auto-clears unconfirmed or overdue jobs,
and never resolves any `BG-001..015` gate; owner review remains pending.

## Update 2026-12-19 (Wave 10): Explorer v6 multi-kind offline report & bundle inspector and residual CLI hygiene parity

On wave branch `agy/explorer-v6-bundle-inspector-001` (stacked on
`agy/artifact-bundle-verify-001` `081976b`; `origin/main` untouched), agent-run
offline checks established only that the upgraded Section 10 multi-kind
browser-only report & bundle inspector and residual CLI preflight/redaction
hygiene reproduce deterministically across Python 3.9–3.13, Node `v24.18.1`,
and offline Chromium `1247` without mutating any of the 83 frozen files, 65/65
JSON files, `queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`,
`artifact_bundle_verify.py`, or `repo_integrity_audit.py`:

- **Residual CLI hygiene parity:** `sensitivity_sweep.py` and
  `domain_rollup_v2.py` now preflight `--out` via
  `safe_outputs.preflight_exclusive_target()` BEFORE reading inputs or
  computing reports, enforce `MAX_SWEEP_OUTPUT_BYTES` / `MAX_ROLLUP_BYTES`
  uniformly on stdout as well as `--out`, and redact host paths from CLI
  errors via `_RedactingArgumentParser` + `cli_hygiene.redact_host_paths()`;
  `build_explorer.py` redacts host workspace/home paths on both stdout and
  stderr (`docs/index.html` instead of raw host paths). Emitted JSON schemas
  remain 100% unchanged (`evidence_preflight.py check` OK).
- **Additive `explorer_report_inspector.py` & Explorer v6 (`docs/index.html`):**
  Regenerated `docs/index.html` (`557,282` bytes,
  `sha256=91bacc0af97413f0eeb5d9353dafa81fd077e072ffb35202b552ea64c59d1ec8`,
  strict `default-src 'none'` CSP, zero external URLs/network calls, zero
  `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`, zero host-path
  leaks, all 8 fail-closed badges, all 19 existing Section 10 DOM IDs preserved)
  upgrades Section 10 (`#inspector`) to accept single or multi-file drops
  (`<= 32` files) across all 8 synthetic schemas (`synthetic-aerial-handoffs/1`
  `<= 1,000,000` B plus all 7 analytical report schemas `<= 4,194,304` B each).
  - Performs strictly read-only verification (`verifyReportBundle`,
    `verifyReportArtifactBytes`) embedded inside
    `BEGIN_AUDIT_ENGINE..END_AUDIT_ENGINE` using split/escaped host-path
    RegExps, iterative 13-key privacy scanning, RFC 6901 `floatMarkers`
    integer-vs-float checks, `BigInt`-safe `10**400` arithmetic, and explicit
    Python CLI `--replay` hints (zero analytical solvers ported to JavaScript).
  - Upgrades Section 10's copyable `synthetic-aerial-local-inspector-receipt/1`
    (`buildLocalInspectorReceipt`) to all 9 `cli_hygiene.FAIL_CLOSED_FLAGS`
    (adding `construction_authorized: false` and `site_approved: false`),
    round-tripping Python `artifact_bundle_verify.verify_bundle(...,
    replay=True)` cleanly.
- **Node.js oracle parity & offline Chromium audit:** `test_explorer.py`
  (`23/23` tests under Node `v24.18.1`) verifies exact check-by-check agreement
  between JS `verifyReportBundle()` and Python
  `artifact_bundle_verify.verify_bundle(..., replay=False)` across a full
  13-artifact 7-schema bundle, empty-handoffs nullable `max_delay_minutes`, all
  13 standalone reports, **49 adversarial cases + `>32`-file cap** (tampered
  conservation, null-prototype `job_id: {}`, float/bool summary counts,
  `sla_satisfied`, omitted nullable keys, float/bool spoofing,
  `10**400` BigInt, unhashable enums, `>512` grid, overlapping/unsorted shifts,
  mixed-source & unlinked comparison lineage, privacy keys, host-path leaks
  including unicode escapes, strict-JSON failures, `>4 MiB` oversized payload),
  `source_name` fallback & non-ASCII canonical scan parity, and 9-flag receipt
  round-trip through Python `--replay`. Offline Chromium `1247` verified
  `file://.../docs/index.html` across `1280x900` & `390x844` × light & dark
  (single template 9-flag receipt & template-clone separation, 9-file 7-schema
  + baseline/candidate handoffs bundle with 5/5 PASS checks + lineage match +
  `--baseline`/`--candidate` CLI hint + roving `ArrowLeft`/`ArrowRight` ARIA
  tabs + `Clear Local Data` wipe, and malformed null-prototype/null-element,
  mismatched-lineage, and extraneous-handoffs fail-closed `REJECTED`) with `0`
  console/page/network errors and `0 px` horizontal overflow.
- **4-Python matrix verification:** Full verification across Python `3.9.18`,
  `3.11.18`, `3.12.16`, and `3.13.18` passed **552/552 unit tests**
  (`unittest discover`), `py_compile`, `build_explorer.py --check`,
  `artifact_bundle_verify.py check`, `evidence_preflight.py check`, and
  `repo_integrity_audit.py check` (`immutable=82/82 | frozen=83/83 | jsons=65/65
  | py39_ast=66 files (0 violations) | hygiene=0 violations | cli_gates=15/15`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
Explorer v6 Section 10 verifies structural, hygiene, conservation, and lineage
invariants on synthetic JSON files only; it never runs hardware or flights,
never establishes survey control, never approves sites or staffing schedules,
never auto-clears unconfirmed or overdue jobs, and never resolves any
`BG-001..015` gate; owner review remains pending.

## Update 2026-12-20 (Wave 11): offline self-verifying multi-artifact bundle exporter (`artifact_bundle_export.py`)

On wave branch `agy/artifact-bundle-export-001` (stacked on
`agy/explorer-v6-bundle-inspector-001` `6ec05dd`; `origin/main` untouched),
agent-run offline checks established only that single-command offline bundle
export and automatic self-verification reproduce deterministically across
Python `3.9`–`3.13`, Node `v24.18.1`, and offline Chromium `1247` without
mutating any of the 83 frozen files, 65/65 JSON files, `docs/index.html`,
`build_explorer.py`, `explorer_report_inspector.py`,
`artifact_bundle_verify.py`, `queue_lifecycle.py`, `review_triage.py`, or
`staffing_envelope.py`:

- **Hardened empty/new directory helpers (`safe_outputs.py`):** Added
  `KIND_DIR_NOT_EMPTY`, `default_dir_mode()`, `preflight_empty_or_new_dir()`,
  and `ensure_empty_regular_dir()` (tested in `tests/test_safe_outputs.py`),
  rejecting non-empty directories, symlinks, symlinked/non-directory parents,
  `..`-after-missing, regular files, and FIFOs before mutating disk, with
  umask-respecting `0o755 & ~umask` directory creation, post-creation `lstat`
  re-verification, and parent `fsync`.
- **Additive pure-stdlib `artifact_bundle_export.py` (`docs/artifact-bundle-export.md`):**
  - `export` preflights `--out-dir` and optional `--receipt-out` (verified
    strictly outside `--out-dir` and non-overlapping) BEFORE reading inputs or
    running any analytical engine, closes double-read TOCTOU on
    `01-strict-audit.json` via `expected_sha256=handoffs_sha`, computes up to 6
    lineage-consistent analytical reports (`strict-audit/1`,
    `queue-lifecycle/1`, optional `review-decision/1`, `review-triage/1`,
    optional `lifecycle-comparison/1`, `staffing-envelope/1`) plus opt-in
    `--include-handoffs` exact raw copies (disambiguating colliding or reserved
    filenames cleanly and omitting duplicate identical-byte baseline copies),
    writes files exclusively via `safe_outputs.write_exclusive_new_bytes()`,
    and automatically self-verifies the written bundle via unmodified
    `artifact_bundle_verify.verify_bundle(..., replay=True, check_generator_sha256=True)`
    (cleaning up newly written files on failure).
  - Never writes its 100% float-free, host-path-free, 9-flag
    `synthetic-aerial-artifact-bundle-export/1` summary receipt inside
    `--out-dir`, enforces output byte caps uniformly on stdout and
    `--receipt-out` / `check --out`, and redacts host paths via
    `_RedactingArgumentParser` + `cli_hygiene.redact_host_paths()`.
  - Wired `("artifact-bundle-export", "artifact_bundle_export.py", ("check",))`
    as the **16th kebab-case CLI gate** in `repo_integrity_audit.py` and
    `.github/workflows/tests.yml`.
- **Node.js & offline Chromium `1247` drop-in verification:**
  `tests/test_artifact_bundle_export.py` (`15/15` tests under Node `v24.18.1`)
  verified that exported bundles (analytical-only, full 6-report +
  `--include-handoffs`, same-basename baseline/candidate, and identical-content
  baseline/candidate) pass unmodified `docs/index.html` Section 10's extracted
  `verifyReportBundle()` with `valid === true` and `5/5` checks `pass`. Offline
  Chromium `1247` verified dropping an exported 8-file (`6` reports + `2`
  handoffs) `--include-handoffs` directory directly into unmodified
  `docs/index.html` Section 10 (`VALID`, `5/5` checks `PASS`, matched
  primary/baseline SHA-256 lineage, `6` report tabs, `0 px` horizontal
  overflow, `0` console/page/non-`file://` errors).
- **4-Python matrix verification:** Full verification across Python `3.9.18`,
  `3.11.18`, `3.12.16`, and `3.13.18` passed **572/572 unit tests**
  (`unittest discover`), `py_compile`, `artifact_bundle_export.py check`
  (`pins=7/7 | bundle_export=pass | adversarial=4/4 | determinism=pass |
  hygiene=pass`), `artifact_bundle_verify.py check`, `build_explorer.py
  --check`, and `repo_integrity_audit.py check` (`immutable=82/82 |
  frozen=83/83 | jsons=65/65 | py39_ast=68 files (0 violations) | hygiene=0
  violations | cli_gates=16/16`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
`artifact_bundle_export.py` exports and self-verifies synthetic JSON reports
only; it never flies hardware, never establishes survey control, never approves
sites or staffing schedules, never auto-clears unconfirmed or overdue jobs, and
never resolves any `BG-001..015` gate; owner review remains pending.

## Update 2026-12-21 (Wave 12): offline self-verified multi-artifact bundle diff & regression auditor (`artifact_bundle_diff.py`)

On wave branch `agy/artifact-bundle-diff-001` (stacked on
`agy/artifact-bundle-export-001` `fb565e5`; `origin/main` untouched), agent-run
offline checks established only that strict read-only bundle directory
discovery, fail-closed dual-bundle pre-verification, and 100% float-free
multi-schema diffing reproduce deterministically across Python `3.9`–`3.13`
without mutating any of the 83 frozen files, 65/65 JSON files,
`docs/index.html`, `build_explorer.py`, `explorer_report_inspector.py`,
`queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`,
`artifact_bundle_verify.py`, `artifact_bundle_export.py`, `safe_outputs.py`, or
`cli_hygiene.py`:

- **Additive pure-stdlib `artifact_bundle_diff.py` (`docs/artifact-bundle-diff.md`):**
  - Completes the Wave 9–11 offline provenance stack (`export` -> `verify` ->
    `inspect` -> `diff`) with `synthetic-aerial-artifact-bundle-diff/1` and
    `synthetic-aerial-artifact-bundle-diff-check/1` schemas, all 9
    `cli_hygiene.FAIL_CLOSED_FLAGS`, `authorizes: []`, and
    `bg_gates_status: "BG-001..015 UNRESOLVED"`.
  - Preflights `--out` early (`safe_outputs.preflight_exclusive_target()` plus
    strict non-overlap verification against BOTH `--before-dir` and
    `--after-dir` for `diff`; `safe_outputs.preflight_atomic_target()` for
    `check`) BEFORE reading `--before-dir` or `--after-dir`.
  - Strictly discovers read-only bundle directories via dual raw + lexical
    ancestor `os.lstat` checks and POSIX `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` +
    `os.fstat(fd)` + `os.path.samestat()` + `os.scandir(fd)`, rejecting
    symlinks, symlinked parents (including `..` traversal across symlinked
    parents), subdirectories, FIFOs/devices, stray non-`.json` files,
    unsupported schemas (such as an export receipt inside a bundle dir), `0` or
    `> 32` analytical artifacts, duplicate analytical schemas, and duplicate or
    extraneous raw handoffs while auto-binding co-located
    `synthetic-aerial-handoffs/1` files by SHA-256 (including deduplicated
    baseline==candidate copies) and supporting explicit `--before-*` /
    `--after-*` overrides.
  - Pre-verifies BOTH bundles via unmodified
    `artifact_bundle_verify.verify_bundle()` (forwarding `--replay`,
    `--check-generator-sha256`, and `--repo-root`) plus post-verify SHA-256
    double-read TOCTOU validation before computing any deltas — failing closed
    (`diff: null`, exit `1` or `2`) on any invalid, tampered, or unsafe bundle.
  - Computes 100% float-free structured diffs across provenance/schema
    inventory, handoff SHA-256 lineage, generator drift, and all 7 analytical
    schemas (safely handling all nullable fields), guaranteeing exact
    **Identity** (`diff(A, A) == 0`) and exact **Antisymmetry**
    (`diff(A, B) == -diff(B, A)`), paired with deterministic bookkeeping
    `regressions` and `improvements` ledgers and optional
    `--fail-on-regression` exit-1 gating.
  - Wired `("artifact-bundle-diff", "artifact_bundle_diff.py", ("check",))` as
    the **17th kebab-case CLI gate** in `repo_integrity_audit.py` and
    `.github/workflows/tests.yml`.
- **Test coverage & Wave 11 rollback test hardening:** Added
  `tests/test_artifact_bundle_diff.py` (`8` test groups) covering identity, recursive
  antisymmetry across cross-handoffs (`handoffs.json` vs
  `handoffs-with-dependencies.json`, including real `feasible -> infeasible`
  SLA frontier transitions) and same-handoffs shift-duration deltas (`[55, 75)`
  vs `[55, 85)`), all 7 schemas including `local-inspector-receipt/1`,
  mismatched nullable optional sections, `--replay --check-generator-sha256`,
  `--fail-on-regression`, generator drift, FIFO / symlink / stray / tampered /
  malformed / duplicate-key / early `--out` preflight / byte-cap / host-path
  redaction cases, and isolated tampered-pin / symlink-generator `check`
  rejections; updated `tests/test_repo_integrity_audit.py` (`16 -> 17` gates);
  and tightened `tests/test_artifact_bundle_export.py`'s `os.path.abspath`
  `OSError` rollback assertion against a dedicated empty directory so
  `ENOTEMPTY` cannot mask the guard.
- **Verification across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`
  plus Node `v24.18.1`:** Passed `py_compile`, `artifact_bundle_diff.py check`
  (`pins=7/7 | identity_antisym=pass | replay_gate=pass | adversarial=4/4 |
  determinism_hygiene=pass`), `artifact_bundle_export.py check`,
  `artifact_bundle_verify.py check`, `build_explorer.py --check`,
  `repo_integrity_audit.py check` (`immutable=82/82 | frozen=83/83 |
  jsons=65/65 | py39_ast=70 files (0 violations) | hygiene=0 violations |
  cli_gates=17/17`), targeted tests on all 4 interpreters, Node-enabled
  `test_explorer` + `test_artifact_bundle_export` + `test_artifact_bundle_diff`,
  and **580/580 unit tests** (`unittest discover` on Python `3.12.16`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
`artifact_bundle_diff.py` verifies and compares synthetic JSON bundles only; it
never flies hardware, never establishes survey control, never approves sites or
staffing schedules, never auto-clears unconfirmed or overdue jobs, and never
resolves any `BG-001..015` gate; owner review remains pending.

## Update 2026-12-21 (Wave 13): Offline Audit Explorer v7 export-receipt & bundle-diff inspector (`explorer_report_inspector.py`)

On wave branch `agy/explorer-v7-export-diff-inspector-001` (stacked on
`agy/artifact-bundle-diff-001` `0a9da38`; `origin/main` untouched), agent-run
offline checks established only that upgrading Offline Audit Explorer Section 10
(`#inspector`) to **v7** reproduces deterministically across Python
`3.9`–`3.13`, Node `v24.18.1`, and offline Chromium `1247` without mutating any
of the **83 frozen files** (82 immutable files plus `strict_inputs.py`), **65/65
JSON files**, `artifact_bundle_verify.py`, `artifact_bundle_export.py`,
`artifact_bundle_diff.py`, `repo_integrity_audit.py`, `queue_lifecycle.py`,
`review_triage.py`, `staffing_envelope.py`, `safe_outputs.py`,
`cli_hygiene.py`, `.github/workflows/tests.yml`,
`tests/test_artifact_bundle_export.py`, or `tests/test_artifact_bundle_diff.py`:

- **Explorer v7 (`explorer_report_inspector.py` + `build_explorer.py` -> `docs/index.html`):**
  - Extends Section 10 (`#inspector`) from 8 to all **10 offline synthetic
    schemas** (`synthetic-aerial-handoffs/1`, all 7 analytical report schemas,
    `synthetic-aerial-artifact-bundle-export/1`, and
    `synthetic-aerial-artifact-bundle-diff/1`) while keeping
    `REPORT_ANALYTICAL_SCHEMAS` (7 analytical schemas) distinct from
    `REPORT_SUPPORTED_SCHEMAS` (9 report/export/diff schemas) and preserving
    100% identical v6 return shape and behavior when neither an export receipt
    nor a diff report is loaded.
  - Adds a pure-stdlib Python v7 reference oracle
    (`explorer_report_inspector.verify_v7_bundle_bytes()`, importing only stdlib
    + `cli_hygiene` + `strict_inputs`, zero circular imports) mirrored by
    compact JS validators (`_rValBundleExport`, `_rChkDiffSchema`,
    `_rValBundleDiff`) inside `// BEGIN_AUDIT_ENGINE` .. `// END_AUDIT_ENGINE`
    (with deterministic JS comment/whitespace compaction keeping `engine_js` at
    `120,742` bytes and `docs/index.html` at `570,253` bytes,
    `sha256=4b94cd9187dee4b8ec8615d7e4d4a8628ebd6fce1a4ed4ce9ca62e5530810c5e`,
    strict `default-src 'none'` CSP, zero `innerHTML`, zero external URLs, zero
    host-path leaks, all 36 Section 10 DOM IDs and 8 fail-closed badges
    preserved).
  - Enforces 100% float-free strict validation across all 19 keys of
    `bundle-export/1` (including `receipt_excluded_from_out_dir === true`, exact
    `bundle.files` schema/count/byte conservation, `shares_primary_bytes`
    deduplication, `options` pairings, and 10-check `self_verification` +
    7-key lineage consistency) and all 25 keys of `bundle-diff/1` (including
    fail-closed rejection on `valid !== true || unsafe_io !== false || diff === null`,
    5 pre-verification checks, `bundles.{before,after}`, `summary`, 7-schema
    `schema_inventory`, `handoffs_lineage_diff`, sorted `generator_drift`,
    sorted `regressions`/`improvements` conservation, `identical` formula, and
    per-schema `diff.schemas` conservation).
  - Adds cross-file co-drop verification: export receipt + co-dropped bundle
    files verify every manifested report (`name`, `bytes`, `sha256`, `schema`)
    and handoff copy (`name`, `bytes`, `sha256`) with zero unmanifested reports;
    bundle diff + co-dropped reports/export-receipts/handoffs enforce strict
    `before`/`after` side intersection (failing closed on unmatched or mixed
    `before`+`after` drops and surfacing `diff_matched_side: "before" | "after" | "both"`).
  - Adds strictly DOM-only renderers (zero `innerHTML`, `Object.getPrototypeOf === Object.prototype`
    cell safety) for export receipts (KPI grid, inputs/generator KV, 10-check
    `self_verification` badges, SHA-256 `bundle.files` manifest with
    `Co-Dropped Match` badges, options summary, CLI verify hint) and bundle
    diffs (`IDENTICAL`/`CHANGED`/`DIFF FAILED` status, KPI grid, 5 pre-verify
    check badges, `before`/`after` summaries, handoffs lineage diff, 7-schema
    inventory, generator drift, bookkeeping regressions & improvements ledgers,
    per-schema metric delta summary, and CLI diff hint).
- **Test & browser verification across Python `3.9.18`, `3.11.18`, `3.12.16`,
  and `3.13.18`, Node `v24.18.1`, and offline Chromium `1247`:**
  - Expanded `test_explorer.py` (`29/29` tests) with 6 Node.js Python-vs-JS v7
    oracle parity and hardening suites (export receipt valid & co-drop parity,
    bundle diff valid & co-drop parity, 48 adversarial export/diff/co-drop
    cases, 15 Round 1 hardening parity cases, 11 Round 2 float/negative
    co-drop & strict-audit float-delta parity cases, and 16 Round 3 unvalidated
    inventory-byte / `BigInt` co-drop parity cases plus `_compact_js` unit
    tests) while passing all existing v4/v5/v6 tests and unmodified
    `tests/test_artifact_bundle_export.py` (`15/15`, including Explorer drop-in
    compatibility) and `tests/test_artifact_bundle_diff.py` (`8/8`) (`52/52`
    combined under Node `v24.18.1`).
  - Verified offline Chromium `1247` on `docs/index.html`: (1) co-dropped export
    receipt + 8-file bundle (`VALID`, `5/5` checks `PASS`, `8/8` `EXACT MATCH`
    manifest badges), (2) real `bundle-diff/1` report with `5` regressions &
    `2` improvements (`VALID`, `CHANGED` badge, all 7 diff headings, signed
    deltas & ledger tables rendered), (3) co-dropped `bundle-diff/1` + `after`
    bundle (`VALID`, `matched bundle-diff/1 side: after`), (4) failed
    `bundle-diff/1` (`REJECTED`, `DIFF FAILED`, diagnostic errors table) and
    crafted malformed `bundle-export/1` receipts (`name: {}` and host-path
    names -> `REJECTED` with zero throws and redacted CLI hints), and (5)
    `Clear Local Data` -> `IDLE`, with `0 px` horizontal overflow across
    `1280x900` & `390x844` in light & dark themes and `0`
    console/page/non-`file://` errors.
  - Passed `py_compile`, `build_explorer.py --check`,
    `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`,
    `artifact_bundle_diff.py check`, and `repo_integrity_audit.py check`
    (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=70 files (0
    violations) | hygiene=0 violations | cli_gates=17/17`) across all 4 Python
    interpreters, plus the `52/52` Node-enabled explorer/export/diff suite
    (`test_explorer`, `test_artifact_bundle_export`, `test_artifact_bundle_diff`)
    and **586/586 unit tests** (`unittest discover -q` on Python `3.12.16`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
Explorer v7 Section 10 performs strictly read-only structural, hygiene,
conservation, and SHA-256 lineage verification on synthetic JSON files only (no
analytical solver is ported to JavaScript, and cryptographic `--replay` remains
in the Python CLI); it never flies hardware, never establishes survey control,
never approves sites or staffing schedules, never auto-clears unconfirmed or
overdue jobs, and never resolves any `BG-001..015` gate; owner review remains
pending.

## Update 2026-12-21 (Wave 14): offline multi-bundle campaign & series trend auditor (`artifact_bundle_series.py`)

On wave branch `agy/artifact-bundle-series-001` (stacked on
`agy/explorer-v7-export-diff-inspector-001` `b43ff32`; `origin/main` untouched),
agent-run offline checks established only that once-per-bundle discovery and
verification (`O(N)`), 100% float-free multi-bundle pairwise diff composition,
exact integer telescoping conservation, series-reversal antisymmetry, and
non-monotonic / Graham-oscillation detection reproduce deterministically across
Python `3.9`–`3.13` without mutating any of the **83 frozen files** (82
immutable files plus `strict_inputs.py`), **65/65 JSON files**,
`docs/index.html`, `build_explorer.py`, `explorer_report_inspector.py`,
`artifact_bundle_verify.py`, `artifact_bundle_export.py`,
`artifact_bundle_diff.py`, `queue_lifecycle.py`, `review_triage.py`,
`staffing_envelope.py`, `safe_outputs.py`, `cli_hygiene.py`,
`tests/test_artifact_bundle_export.py`, or `tests/test_artifact_bundle_diff.py`:

- **Additive pure-stdlib `artifact_bundle_series.py` (`docs/artifact-bundle-series.md`):**
  - Completes the offline provenance stack (`export` -> `verify` -> `inspect` ->
    `diff` -> `series`) with `synthetic-aerial-artifact-bundle-series/1` and
    `synthetic-aerial-artifact-bundle-series-check/1` schemas, all 9
    `cli_hygiene.FAIL_CLOSED_FLAGS`, `authorizes: []`, and
    `bg_gates_status: "BG-001..015 UNRESOLVED"`.
  - Discovers and pre-verifies `2..16` ordered bundles (`--bundle LABEL=DIR`
    with unique labels matching `^[A-Za-z0-9._-]{1,48}$` excluding `.`/`..`, or
    positional `DIR ...` auto-labeled `b00`, `b01`, ...; mixing fails closed
    with exit `2`) strictly once per bundle (`O(N)`) via unmodified
    `artifact_bundle_diff._discover_bundle_dir()`,
    `artifact_bundle_verify.verify_bundle()`, and
    `artifact_bundle_diff._check_verify_toctou()`, forwarding `--replay`,
    `--check-generator-sha256`, and `--repo-root` plus repeatable external
    `--handoffs-source PATH` (SHA-256-indexed, enabling `--replay` even on
    default bundles exported without `--include-handoffs`) and enforcing strict
    `06-staffing-envelope.json` frontier/cell work-cap and canonical
    policy/minute-key bounds before diffing.
  - Preflights `--out` early (`safe_outputs.preflight_exclusive_target()` plus
    strict non-overlap verification against ALL `N` input bundle dirs and all
    `--handoffs-source` files via `artifact_bundle_diff` — lexical, resolved,
    POSIX symlink-first, casefold, `os.path.samestat`, and Python 3.9–3.12
    cyclic-symlink `Path.resolve()` `RuntimeError` safe — before reading any
    inputs; `safe_outputs.preflight_atomic_target()` for `check`).
  - Composes unmodified `artifact_bundle_diff` per-schema diff engines across
    all `N - 1` adjacent transitions (`B_i -> B_{i+1}`) and the net transition
    (`B_0 -> B_{N-1}`) with explicit 7-schema dispatch, sliding interior parsed
    payload release, and 100% bit-exact parity vs
    `artifact_bundle_diff.diff_bundles()` on `summary`, `identical`,
    `regressions`, `improvements`, `handoffs_lineage_diff`, `schema_inventory`,
    and `generator_drift`.
  - Extracts and classifies every integer and frontier-integer ledger metric
    across the 4 ledger-scored schemas (`queue-lifecycle/1`, `review-triage/1`,
    `staffing-envelope/1`, `local-inspector-receipt/1`) and reconciles every
    boolean cell `sla_satisfied` flip in `series.boolean_cell_summary`,
    certifying exact integer **Telescoping Conservation** (full-series and
    every maximal contiguous defined sub-span; fail-closed `RuntimeError` on
    mismatch), exact **Ledger Reconciliation** (`metric_series +
    boolean_cell_summary == total_step_regressions / improvements`), exact
    **Series-Reversal Antisymmetry**, explicit **non-monotonic /
    Graham-oscillation** churn surfacing (including `round_trip_zero_net: true`
    where intermediate regressions recover to their starting value), and
    separate `--fail-on-step-regression` / `--fail-on-net-regression` exit-1 CI
    gates.
  - Wired `("artifact-bundle-series", "artifact_bundle_series.py", ("check",))`
    as the **18th kebab-case CLI gate** in `repo_integrity_audit.py` and
    `.github/workflows/tests.yml`.
- **Test & verification across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`:**
  - Added `tests/test_artifact_bundle_series.py` (`12` test methods covering
    identical 3-bundle series with all integer and frontier metrics classified
    `constant`, 4-bundle progression with bit-exact pairwise parity +
    telescoping + reversal antisymmetry, round-trip & Graham-oscillation
    non-monotonic detection, nullable/frontier partial-presence + boolean cell
    `sla_satisfied` reconciliation & schema churn + reversal including
    `[None, 20, None]` round-trip zero-net invariance, frontier trajectory
    classification + direct-caller type validation + explicit schema dispatch +
    `_contains_float()` tuple traversal, `local-inspector-receipt/1` & generator
    drift with full pairwise parity, `--handoffs-source` replay on default
    non-`--include-handoffs` bundles and failure modes, `verify_bundle`
    once-per-bundle `O(N)` spy + `MAX_SERIES_BUNDLES = 16` boundary,
    `--fail-on-step-regression` vs `--fail-on-net-regression` exit-code
    discrimination, cross-directory & relative `sym/..` symlink generator
    rejection + `replay=False` oversized-policy/non-canonical-key staffing-envelope
    bounds DoS guards + `=` in bundle paths, direct-API `UsageError` / 3-bundle
    `--out` overlap / malformed-JSON / empty-dir / cyclic-symlink / upstream
    `errors_truncated` & control-char escaping / redaction / determinism suite,
    and `evaluate_check()` CLI & tamper/`unsafe_io` propagation); updated
    `tests/test_repo_integrity_audit.py` (`17 -> 18` CLI gates).
  - Passed `py_compile`, `build_explorer.py --check`,
    `artifact_bundle_series.py check` (`pins=7/7 |
    parity_telescoping_antisym=pass | non_monotonic_replay=pass |
    adversarial=4/4 | determinism_hygiene=pass`), and
    `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 |
    jsons=65/65 | py39_ast=72 files (0 violations) | hygiene=0 violations`)
    across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus
    `repo_integrity_audit.py check` (`cli_gates=18/18`), targeted verbose suites
    (`tests/test_artifact_bundle_series.py` `12/12`,
    `tests/test_repo_integrity_audit.py` `10/10`), and **598/598 unit tests**
    (`unittest discover -q` on Python `3.12.16`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
`artifact_bundle_series.py` verifies and tracks deterministic arithmetic across
declared synthetic JSON bundles only; it never flies hardware, never establishes
survey control, never approves sites or staffing schedules, never auto-clears
unconfirmed or overdue jobs, and never resolves any `BG-001..015` gate; owner
review remains pending.

## Update 2026-12-22 (Wave 15): Node `E2BIG` elimination, `~42 KB` Explorer compaction, shared overlap/diff contracts & 18-CLI hygiene parity

On wave branch `agy/infra-byte-budget-contracts-001` (stacked on
`agy/artifact-bundle-series-001` `dff8c73`; `origin/main` untouched), agent-run
offline checks established only that the Wave 15 infrastructure, Explorer byte-budget,
provenance-contract, and 18-CLI hygiene consolidations reproduce deterministically
across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18` plus Node `v24.18.1`
while preserving all **83 frozen files** (82 immutable files + `strict_inputs.py`)
and all **65/65 canonical JSON files** byte-identically:

- **Eliminated Linux `131 KiB` `MAX_ARG_STRLEN` (`E2BIG`) cliff & expanded CI `explorer-parity`:**
  - Added pure-stdlib `tests/_node_harness.py` (`extract_audit_engine_js()`,
    `run_node_script()` executing temporary `harness.js` files inside
    `tempfile.TemporaryDirectory()`), migrating all 12 `node -e` call sites across
    `test_explorer.py` (11) and `tests/test_artifact_bundle_export.py` (1) to zero
    remaining `node -e` invocations.
  - Added `test_explorer_v7_nodejs_bundle_diff_drop_in_compatibility` in
    `tests/test_artifact_bundle_diff.py` verifying standalone (`identity`,
    asymmetric, CLI `--out`), co-drop (`before`/`after`/`both` `diff_matched_side`),
    negative tamper rejection, and `>140 KiB` script execution via Explorer v7
    `verifyReportBundle()` against `explorer_report_inspector.verify_v7_bundle_bytes()`.
  - Updated `.github/workflows/tests.yml` (`explorer-parity` job) to run
    `test_explorer tests/test_artifact_bundle_export.py tests/test_artifact_bundle_diff.py`.
- **Compacted post-engine Explorer UI JS (`570,253 B -> 528,129 B`, reclaiming `42,124 B`):**
  - Promoted public `explorer_report_inspector.compact_js()` (keeping `_compact_js`
    alias), extracted inline post-engine UI JS in `build_explorer.py` into readable
    `_EXPLORER_UI_JS`, and pre-compacted `_AFTER_ENGINE_JS = compact_js(_EXPLORER_UI_JS + "\n" + _INSPECTOR_UI_JS + "\n" + _STAFFING_UI_JS)`.
  - Regenerated `docs/index.html` (`528,129` bytes,
    `sha256=143320d20adacd0ea050d395af020f97831953b5ba8cdcb0b2f97e4e725c0258`;
    `71,871` bytes headroom below `600,000` bytes), verified `build_explorer.py --check`
    exit `0`, strict `default-src 'none'` CSP, zero `innerHTML`/external URLs/host-path
    leaks, and `node --check` exit `0` on the full extracted `<script>` body.
- **Shared overlap & two-phase provenance diff contracts:**
  - Added `safe_outputs.collect_lexical_and_resolved_paths()`,
    `safe_outputs.same_existing_dir()`, and
    `safe_outputs.preflight_target_outside_dirs()` (preserving lexical, resolved,
    symlink-first, casefold, `os.path.samestat`, Python 3.9–3.12 cyclic-symlink
    `RuntimeError`, and Windows `C:/` + `\\?\C:` drive-root guards), delegating
    `artifact_bundle_export.py`, `artifact_bundle_diff.py`, and
    `artifact_bundle_series.py` to it with dedicated unit coverage in
    `tests/test_safe_outputs.py` (`25/25`).
  - Promoted public two-phase API in `artifact_bundle_diff.py`
    (`discover_bundle_dir`, `extract_claimed_lineage`, `check_verify_toctou`,
    `summarize_bundle_meta`, `extract_bundle_lineage_roles`, `normalize_generator`,
    and shared `diff_verified_bundles(..., include_schemas=...)` with backward-compat
    `_`-prefixed aliases) and refactored `artifact_bundle_series.py` onto it —
    eliminating all 22 private `artifact_bundle_diff._` cross-module references and
    ~205 lines of duplicated diff loop.
- **Shared `cli_hygiene.{RedactingArgumentParser, sanitize_terminal_text, contains_float}` across all 18 unpinned CLIs:**
  - Added `sanitize_terminal_text()` (C0/DEL/C1), iterative `contains_float()`
    (dict keys/values + lists/tuples), and `RedactingArgumentParser` (overriding
    `add_subparsers()` so subcommand errors redact host paths and sanitize control
    characters automatically on Python 3.9–3.13) in `cli_hygiene.py`.
  - Replaced all 7 duplicated `_RedactingArgumentParser` subclasses (fixing
    `artifact_bundle_verify.py` subparser redaction), wired `RedactingArgumentParser`
    into all 11 remaining unpinned CLIs (`queue_lifecycle.py`, `review_triage.py`,
    `staffing_envelope.py`, `repo_integrity_audit.py`, `oce_evidence.py`,
    `survey_evidence.py`, and all 5 unpinned settlement CLIs), consolidated all 5
    runtime `_contains_float()` copies, and added early `--out` preflight +
    `_format_safe_output_error()` redaction on the 5 unpinned settlement CLIs while
    leaving `oce_evidence.read_json_file()` and `survey_evidence.py`'s pinned
    `SMOKE_REPORT_SHA256` stdout byte-identical.
  - Added regression tests in `tests/test_cli_hygiene.py` (`13/13`) exercising all
    18 unpinned CLIs (top-level & subcommands) with synthetic host-path arguments
    (`exit 2`, `<host>` redacted, zero leaks) and early `--out` preflight on all 5
    unpinned settlement CLIs.
- **Verified offline checks:** `py_compile`, `build_explorer.py --check`,
  `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`,
  `artifact_bundle_diff.py check`, `artifact_bundle_series.py check`, and
  `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=73 files (0 violations) | hygiene=0 violations`)
  across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus
  `repo_integrity_audit.py check` (`cli_gates=18/18`), Node-enabled parity suite
  (`test_explorer` `30/30`, `tests/test_artifact_bundle_export.py` `15/15`,
  `tests/test_artifact_bundle_diff.py` `10/10`, `tests/test_cli_hygiene.py` `13/13`,
  `tests/test_safe_outputs.py` `25/25`), and **610/610 unit tests**
  (`unittest discover -q` on Python `3.12.16`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
Wave 15 consolidations improve offline testability, Explorer byte-budget headroom,
and CLI hygiene only; no flight, hardware, survey control, site approval, staffing
authorization, or closure of any `BG-001..015` gate is claimed, and owner review
remains pending.

## Update 2026-12-22 (Wave 16 Part B): Offline Audit Explorer v8 (`bundle-series/1` inspector + SVG trajectories) & Wave 15 R2 polish

On wave branch `agy/explorer-v8-series-inspector-001` (stacked on
`agy/infra-byte-budget-contracts-001` `ba8a6d8`; `origin/main` untouched),
agent-run offline checks established only that the Wave 15 R2 polish and Offline
Audit Explorer v8 (`synthetic-aerial-artifact-bundle-series/1`, 11th supported
schema) reproduce deterministically across Python `3.9.18`, `3.11.18`, `3.12.16`,
and `3.13.18` plus Node `v24.18.1` while preserving all **83 frozen files**
(82 immutable files + `strict_inputs.py`) and all **65/65 canonical JSON files**
byte-identically:

- **Wave 15 R2 polish (`explorer_report_inspector.py`, `safe_outputs.py`, `artifact_bundle_series.py`, tests & docs):**
  - Hardened `explorer_report_inspector.compact_js()` to reject escaped line
    terminators (`\\\r`, `\\\n`) inside JS regex literals (with unit regressions
    in `test_explorer.py`).
  - Hardened `safe_outputs.same_existing_dir()` to require `stat.S_ISDIR` in both
    the `os.stat` and `os.lstat` `os.path.samestat` branches so hard-linked regular
    files return `False` (with regression coverage in `tests/test_safe_outputs.py`
    `25/25`).
  - Tightened `tests/test_cli_hygiene.py` (`13/13`) to isolate `usage:` messages
    explicitly when asserting control-character escaping (`\r`/`\x0c`/`\x85`),
    non-split `\u2028`, and single trailing `\n`.
  - Removed the unused `_WIN_DRIVE_ROOT_RE` alias from `artifact_bundle_series.py`
    and synced stale private-helper / Explorer-v6 prose in `artifact_bundle_export.py`,
    `artifact_bundle_diff.py`, and `docs/artifact-bundle-{export,diff,series}.md`.
- **Offline Audit Explorer v8 (`explorer_report_inspector.py` + `build_explorer.py` -> `docs/index.html`):**
  - Added `SCHEMA_BUNDLE_SERIES = "synthetic-aerial-artifact-bundle-series/1"` as
    the **11th** supported offline schema in `explorer_report_inspector.py`
    (keeping `ANALYTICAL_SCHEMAS` strictly at 7 and zero circular imports),
    exposing `verify_v8_bundle_bytes()` with `verify_v7_bundle_bytes` kept as alias.
  - Factored shared `_rValBundleMeta()`, `_rValDiffSum()`, and `_rValPairBlock()`
    helpers across `bundle-diff/1` and `bundle-series/1` in both JS and Python,
    implementing full fail-closed validation (all 25 top-level keys, `2..16`
    ordered bundles with unique validated labels, failed-report null shape,
    cross-step and `net` boundary continuity, `BigInt`-pre-validated telescoping
    and maximal contiguous sub-span conservation, 7-way trajectory classification,
    `non_monotonic_metrics` projection + `round_trip_zero_net`, `boolean_cell_summary`
    reconciliation, `campaign_drift`, and co-drop N-bundle slot intersection plus
    verbatim `bundle-diff/1` step/`net` transition matching).
  - Added strictly DOM-only Section 10 Series Inspector UI (zero `innerHTML` /
    `outerHTML` / `insertAdjacentHTML` / `document.write`, `Object.create(null)` /
    `Map` prototype safety, capped `<= 128` rows, `SERIES FAILED`/`ALL IDENTICAL`/
    `REGRESSION DETECTED`/`PROGRESSION` status, 5 check badges, ordered campaign
    bundles table with co-drop badges, Campaign Drift & Telescoping Audit card,
    interactive SVG multi-step metric trajectory plot with hollow infeasible/absent
    markers and accessible mirror table, Steps & Net Transitions table highlighting
    co-dropped `bundle-diff/1`, Non-Monotonic / Graham Oscillations table, Boolean
    SLA Cell Summary, diagnostic errors table on failed reports, and
    `artifact_bundle_series.py analyze ... --replay` CLI hint).
  - Hardened Explorer v8 through Round 1 adversarial review: RFC 6901 `bytesOk`
    float-spoofing parity on `bundle-series/1` analytical & export co-drop slot
    matching, exact `BigInt` Y-axis scaling (`10000n` ratio + deduped ticks +
    safe truncation) in the SVG trajectory plot, complete bidirectional
    reconciliation of `boolean_cell_summary.non_monotonic_boolean_metrics`
    (step/net/scope-set parity, boolean ledger types, and `staffing-envelope/1`
    bundle presence), `expected_handoffs_sha256` eligible-slot enforcement,
    capped UI tables & `fmtVals` formatting, and `\u2028`/`\u2029` regex
    line-terminator rejection in `compact_js()`.
  - Regenerated deterministic `docs/index.html` (`568,892` bytes `< 575,000` B,
    `sha256=3377be57f06a1e49e8290374f342bb59443d8ea00d813b3fca92da0375a281aa`),
    strict `default-src 'none'` CSP, zero external URLs/host-path leaks, and
    `node --check` exit `0` on the full `<script>` body.
  - Added Python-vs-Node v8 valid, co-drop, and adversarial parity tests in
    `test_explorer.py` (`33/33`), added `test_explorer_v8_nodejs_bundle_series_drop_in_compatibility`
    in `tests/test_artifact_bundle_series.py` (`13/13`, using `tests/_node_harness.py`
    with zero `node -e` invocations repo-wide), and appended
    `tests/test_artifact_bundle_series.py` to CI's `explorer-parity` job.
- **Verified offline checks:** `py_compile`, `build_explorer.py --check`,
  `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`,
  `artifact_bundle_diff.py check`, `artifact_bundle_series.py check`, and
  `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=73 files (0 violations) | hygiene=0 violations`)
  across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus
  `repo_integrity_audit.py check` (`cli_gates=18/18`), Node-enabled parity suite
  (`test_explorer` `33/33`, `tests/test_artifact_bundle_export.py` `15/15`,
  `tests/test_artifact_bundle_diff.py` `10/10`, `tests/test_artifact_bundle_series.py`
  `13/13`, `tests/test_cli_hygiene.py` `13/13`, `tests/test_safe_outputs.py` `25/25`),
  and **614/614 unit tests** (`unittest discover -q` on Python `3.12.16`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
Explorer v8 Section 10 performs strictly read-only offline structural, hygiene,
conservation, telescoping, and SHA-256 lineage inspection only; no flight,
hardware, survey control, site approval, staffing authorization, or closure of
any `BG-001..015` gate is claimed, and owner review remains pending.

## Update 2026-12-23 (Wave 17 Part B): zero cross-module private accesses (`35 -> 0`), permanent AST ratchet & `explorer_bundle_oracle.py` extraction

On wave branch `agy/public-contracts-ast-ratchet-001` (stacked on
`agy/explorer-v8-series-inspector-001` `79717ba`; `origin/main` untouched),
agent-run offline checks established only that eliminating all 35 cross-module
private `_` accesses across unpinned runtime modules, enforcing a permanent
static AST ratchet in `repo_integrity_audit.py`, and extracting the pure-Python
v8 reference oracle into `explorer_bundle_oracle.py` reproduce deterministically
across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18` plus Node
`v24.18.1` while preserving all **83 frozen files** (82 immutable files +
`strict_inputs.py`), all **65/65 canonical JSON files**, and **`docs/index.html`**
(`568,892` bytes, `sha256=3377be57f06a1e49e8290374f342bb59443d8ea00d813b3fca92da0375a281aa`)
100% byte-identically:

- **Public contract promotions & settlement CLI helper consolidation (`35 -> 0` cross-module private accesses):**
  - Added public `cli_hygiene.redact_cli_text()` (`tests/test_cli_hygiene.py` `15/15`)
    and `safe_outputs.format_safe_output_error()` / `safe_outputs.write_json_out()`
    (preserving explicit `symlink` and `non-regular` FIFO diagnostics;
    `tests/test_safe_outputs.py` `27/27`).
  - Promoted all 6 non-settlement privately-accessed symbols with `_`-prefixed
    backward-compatibility aliases retained on the owning modules:
    `artifact_bundle_verify.COMPARE_DOC_INT_KEYS`,
    `queue_lifecycle.apply_receipt_latency()`,
    `review_triage.{ScenarioCausalModel, build_triage_timeline, run_single_policy_simulation}`,
    and `settlement_007_dispatch_audit.build_72h_multiday_handoffs_document()`,
    updating consumers in `artifact_bundle_diff.py`, `staffing_envelope.py`,
    `build_explorer.py`, `review_triage.py`, `tests/test_staffing_envelope.py`,
    and `tests/test_review_triage.py`.
  - Consolidated duplicated settlement CLI redaction and atomic JSON write
    helpers across `settlement_operations_contribution.py`,
    `settlement_006_dispatch_audit.py`, `settlement_006_contribution.py`,
    `settlement_007_dispatch_audit.py`, and `settlement_007_contribution.py`,
    promoting public `load_strict_json_file()` and `write_json_out()` (retaining
    `_` aliases) and migrating `settlement_006_contribution.py` and
    `settlement_007_contribution.py` off all 24 cross-module private calls onto
    public contracts.
- **Permanent static AST ratchet (`repo_integrity_audit.py`):**
  - Added scope-aware `audit_cross_module_private_imports(repo_root)` and
    `audit_cross_module_private_imports_source()` scanning all unpinned non-test
    `.py` files for `from <local_mod> import _name`, private dotted module
    segments (`import pkg._private`), `<mod_alias>._name` (using `frozenset`
    possible-module sets merged across `if`/`else`, `try`/`except`/`finally`,
    `for`/`while` loops, tuple/list unpacking, comprehension walrus bindings,
    deferred top-level imports, `global`/`nonlocal`, reassigned aliases, store
    mutations, dotted submodules, and relative package imports while respecting
    parameter/local-variable shadowing, bare `AnnAssign`, and class-body lexical
    scope), and `getattr`/`setattr`/`hasattr`/`delattr(<mod_alias>, "_name")`
    while allowing strict `__dunder__` identifiers (`len >= 5`, no triple-underscore
    edges), `self._x`, frozen-to-frozen references, and `tests/`.
  - Integrated into `hygiene_and_privacy` (preserving exact `STATIC_CHECK_KEYS`
    and `FULL_CHECK_KEYS`), added `summary["cross_module_private_import_count"]`
    (verified `0` live), surfaced `private_imports=0` in `static-check` summary
    output, and added positive/negative AST ratchet coverage in
    `tests/test_repo_integrity_audit.py` (`11/11`).
- **Modular `explorer_bundle_oracle.py` extraction & Wave 16 R3 minor:**
  - Extracted the pure-stdlib Python v8 reference oracle (`verify_v8_bundle_bytes()`,
    aliased as `verify_v7_bundle_bytes` and `verify_v6_bundle_bytes`, schema
    constants, and all 35 `_py_*` helpers; `3,526` lines; importing only stdlib
    + `cli_hygiene` + `strict_inputs` with zero circular imports) into
    `explorer_bundle_oracle.py`.
  - Trimmed `explorer_report_inspector.py` from `6,398` lines to `2,969` lines
    (JS compactor, `REPORT_VERIFY_JS`, Section 10 CSS/HTML/UI JS, and clean
    public re-exports from `explorer_bundle_oracle` passing the AST ratchet at
    `0` violations) while keeping `docs/index.html` 100% byte-identical.
  - Closed the Wave 16 R3 minor assertion in `test_explorer.py` (`33/33`),
    explicitly asserting `series_matched_bundles == ["c1"]` on
    `r1_m1_codrop_ineligible_slot_expected_sha` and
    `r1_m1_codrop_handoffs_only_ineligible_slot_expected_sha` alongside an AST
    import-isolation check on `explorer_bundle_oracle.py`.
- **Verified offline checks:** `py_compile`, `build_explorer.py --check`,
  `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`,
  `artifact_bundle_diff.py check`, `artifact_bundle_series.py check`, and
  `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=74 files (0 violations) | private_imports=0 | hygiene=0 violations`)
  across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus
  `repo_integrity_audit.py check` (`cli_gates=18/18`), the targeted Node-enabled
  parity & hygiene suite (`test_explorer` `33/33`, `test_artifact_bundle_export`
  `15/15`, `test_artifact_bundle_diff` `10/10`, `test_artifact_bundle_series`
  `13/13`, `test_cli_hygiene` `15/15`, `test_safe_outputs` `27/27`,
  `test_repo_integrity_audit` `11/11`), and **619/619 unit tests** (`unittest
  discover -q` on Python `3.12.16`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
public contract refactoring, static AST ratchets, and oracle modularization
improve offline maintainability only; no flight, hardware, survey control, site
approval, staffing authorization, or closure of any `BG-001..015` gate is
claimed, and owner review remains pending.

## Update 2026-12-23 (Wave 18 Part B): Explorer CSS/HTML compaction, 1-click Section 10 synthetic sample previews & Wave 17 R5 M-1 AST ratchet coverage

On wave branch `agy/explorer-compaction-sample-previews-001` (stacked on
`agy/public-contracts-ast-ratchet-001` `174a029`; `origin/main` untouched),
agent-run offline checks established only that adding pure-stdlib CSS and HTML
compaction, 1-click client-side Section 10 synthetic sample previews, and the
four Wave 17 R5 M-1 AST ratchet unit-test cases reproduces deterministically
across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18` plus Node
`v24.18.1` and headless Chromium while preserving all **83 frozen files** (82
immutable files + `strict_inputs.py`), all **65/65 canonical JSON files**,
`repo_integrity_audit.py`, and `.github/workflows/tests.yml` 100%
byte-identically:

- **Safe public CSS & HTML compaction (`explorer_report_inspector.py` + `build_explorer.py`):**
  - Exported pure-stdlib `compact_css(css)` (string/comment lexing, `ValueError`
    on unterminated string/comment, `calc(...)` operator spacing, `@media ...
    and (` / `not (` / `only (` / `or (` spacing, descendant pseudo-class space
    preservation, redundant punctuation whitespace removal, and trailing `;`
    before `}` trimming) and `compact_html(html)` (state-machine HTML compactor
    keeping `<pre>`, `<textarea>`, `<code>`, `<script>`, and `<style>` inner
    content 100% verbatim including nested `<code>`, preserving attribute values
    verbatim, collapsing inter-block whitespace, and preserving a single space
    between adjacent inline tags).
  - Wired `compact_css()`, `compact_html()`, and pre-engine `compact_js()` into
    `build_explorer.py` (`render_explorer_html()`), reclaiming `10,929` raw bytes from the
    Wave 17 baseline (`<style>` `15,720 -> 13,145 B`, HTML markup `-8,354 B`;
    `568,892 -> 557,963 B` prior to adding preview UI/builder) with `0`
    cross-module private accesses and `0` offline-HTML audit violations.
- **1-click Section 10 client-side synthetic sample previews (`docs/index.html`):**
  - Added `#inspectorPreviewExportBtn` (`Preview Export Receipt`),
    `#inspectorPreviewDiffBtn` (`Preview 2-Bundle Diff`),
    `#inspectorPreviewSeriesBtn` (`Preview 3-Bundle Series`), and high-contrast
    `#inspectorPreviewBanner` (`role="status"`, `hidden` by default, labeling
    previews as `SYNTHETIC IN-BROWSER PREVIEW` generated client-side from
    embedded study fixtures and not an uploaded local file).
  - Implemented deterministic pure-JS `buildSyntheticSamplePreview(kind, fixture)`
    inside `BEGIN_AUDIT_ENGINE` using only synchronous pure-JS `sha256Hex()` and
    embedded `DATA.fixtures` (zero network requests, works offline on `file://`),
    producing schema-valid `bundle-export/1`, `bundle-diff/1` (1 regression + 1
    improvement), and 3-bundle `bundle-series/1` (`s0-base -> s1-spike ->
    s2-recover` non-monotonic round-trip oscillation with exact telescoping and
    immediate exact-`BigInt` SVG trajectory plot).
  - Routed clicks through `inspectSingleBytes()` with `readSeq += 1` stale-read
    cancellation, guarded `activeBundleState.isSyntheticPreview` so subsequent
    local handoff drops never cross-link against stale preview state, and
    auto-cleared `#inspectorPreviewBanner` on real file drop/select, Validate
    click, handoff template load, and `Clear Local Data -> IDLE`.
  - Regenerated deterministic `docs/index.html` at **`567,553` bytes** (net
    `-1,339` bytes smaller than Wave 17 `568,892` B and `-7,447` bytes under the
    `575,000` B cap;
    `sha256=eea3548be9aa2b99fe1cba5435bf46ce6e3e91959f6c08681e2932f722b37773`).
- **Tests & Wave 17 R5 M-1 AST ratchet coverage:**
  - Added positive/negative unit tests for `compact_css()` / `compact_html()`,
    updated the 5 raw CSS/HTML formatting assertions to dual source+compacted
    checks, and added Node-vs-Python parity coverage (`tests/_node_harness.py`,
    `0` `node -e` calls repo-wide) proving all 3 synthesized previews pass
    BOTH JS `verifyReportBundle()` (standalone and handoff co-drop) AND Python
    `explorer_bundle_oracle.verify_v8_bundle_bytes()` (`valid=True`, `errors=[]`)
    in `test_explorer.py` (`35/35`).
  - Closed Wave 17 R5 Minor M-1 in `tests/test_repo_integrity_audit.py` (`11/11`,
    zero edits to `repo_integrity_audit.py`) by adding the 4 AST ratchet cases
    (`eager for header`, `eager except header`, multi-handler `except`
    strict-suffix negative and positive).
  - Verified offline headless Chromium E2E across `1280x900` desktop and
    `390x844` mobile in light and dark themes (`export`/`diff`/`series` preview
    buttons, `SYNTHETIC IN-BROWSER PREVIEW` banner visibility, SVG trajectory
    plot rendering, Validate/Template/Clear auto-hide, `0 px` horizontal
    overflow, `0` console/page errors, `0` network requests).
- **Verified offline checks:** `py_compile`, `build_explorer.py --check`,
  `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`,
  `artifact_bundle_diff.py check`, `artifact_bundle_series.py check`, and
  `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=74 files (0 violations) | private_imports=0 | hygiene=0 violations`)
  across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus
  `repo_integrity_audit.py check` (`cli_gates=18/18`), verbose `test_explorer`
  (`35/35`) + `tests/test_repo_integrity_audit.py` (`11/11`), and **621/621
  unit tests** (`unittest discover -q` on Python `3.12.16`).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
built-in Section 10 synthetic sample previews are generated client-side from
embedded study fixtures for offline UI exploration only; no flight, hardware,
survey control, site approval, staffing authorization, or closure of any
`BG-001..015` gate is claimed, and owner review remains pending.

## Update 2026-12-23 (Wave 19 Part B): standalone `explorer_report_verify.py` (19th CLI gate), public `validate_analytical_artifact()` & Wave 18 R3 `compact_css()` minors

On wave branch `agy/explorer-report-verify-cli-001` (stacked on
`agy/explorer-compaction-sample-previews-001` `b2f8add`; `origin/main`
untouched), agent-run offline checks established only that adding the
standalone offline meta-report & full-depth analytical co-drop verifier CLI,
wiring it as the 19th CLI check gate, and closing both Wave 18 R3
`compact_css()` minors reproduces deterministically across Python `3.9.18`,
`3.11.18`, `3.12.16`, and `3.13.18` plus Node `v24.18.1` while preserving all
**83 frozen files** (82 immutable files + `strict_inputs.py`), all **65/65
canonical JSON files**, `explorer_bundle_oracle.py`, and **`docs/index.html`**
(`567,553` bytes,
`sha256=eea3548be9aa2b99fe1cba5435bf46ce6e3e91959f6c08681e2932f722b37773`) 100%
byte-identically:

- **Public analytical dispatcher (`artifact_bundle_verify.py`):**
  - Promoted one pure-in-memory public dispatcher
    `validate_analytical_artifact(art, *, label="artifact")` over all 7
    existing `_validate_*` helpers (leaving all 7 internal helpers intact) and
    wired `verify_bundle()` to call it as a single source of truth, preserving
    `cross_module_private_import_count == 0`.
- **Standalone offline meta-report verifier (`explorer_report_verify.py`, 19th CLI gate):**
  - Added pure-stdlib `explorer_report_verify.py`
    (`synthetic-aerial-explorer-report-verify/1`,
    `synthetic-aerial-explorer-report-verify-check/1`, `docs/explorer-report-verify.md`)
    importing only stdlib + public APIs from `explorer_bundle_oracle`,
    `artifact_bundle_verify`, `artifact_bundle_export`, `artifact_bundle_diff`,
    `artifact_bundle_series`, `audit`, `cli_hygiene`, `safe_outputs`, and
    frozen `strict_inputs` (zero circular imports, zero private cross-module
    imports).
  - `verify` accepts `1..32` positional regular `.json` files and/or
    directories of exported `.json` files plus repeatable `--handoffs`,
    `--baseline`, `--candidate`, `--expect-handoffs-sha256`, `--repo-root`,
    `--max-output-bytes` (default `2 MiB`, cap `8 MiB`), `--out`, and `--json`;
    preflights `--out` outside all input paths via
    `safe_outputs.preflight_exclusive_target()` +
    `preflight_target_outside_dirs()` before reading inputs; scans directories
    fail-closed via POSIX `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` +
    `os.fstat`/`samestat` + `os.scandir(fd)` + dual ancestor `os.lstat`; reads
    every file **exactly once** via `strict_inputs.read_regular_file()`;
    delegates meta-report & cross-file SHA-256 co-drop lineage to unmodified
    `explorer_bundle_oracle.verify_v8_bundle_bytes()`; delegates full-depth
    analytical schema and conservation checks to
    `artifact_bundle_verify.validate_analytical_artifact()` (closing the
    shallow analytical co-drop boundary); strips raw `parsed` payloads; and
    emits 100% float-free, host-path-redacted JSON carrying all 9
    `FAIL_CLOSED_FLAGS`, `authorizes: []`, `bg_gates_status: "BG-001..015 UNRESOLVED"`,
    and deterministic non-replay `replay_hint` commands.
  - `check` runs 5 deterministic self-checks (`pinned_inputs`,
    `meta_and_codrop_verification`, `deep_analytical_delegation` proving an
    inner `04-review-triage.json` conservation tamper missed by raw
    `explorer_bundle_oracle` is caught by `explorer_report_verify`,
    `adversarial_rejections` 6/6, and `determinism_and_safety`) with atomic
    `--out` writes; wired as the **19th CLI gate** (`explorer-report-verify`)
    in `repo_integrity_audit.py` and `.github/workflows/tests.yml` (plus
    `tests/test_explorer_report_verify.py` in `explorer-parity`).
- **Wave 18 R3 `compact_css()` minors closed (`explorer_report_inspector.py` + `test_explorer.py`):**
  - Closed `M-1` (`_is_bare_hex_escape()` emitting double space in both `CMT`
    and `WS` branches for bare hex escapes followed by comments/whitespace) and
    `M-2` (`nk in ("ESC", "URL")` preserving space between `@`/`#` comments and
    unquoted `url(...)` tokens) with unit tests in `test_explorer.py`, keeping
    `docs/index.html` 100% byte-identical (`567,553` bytes,
    `sha256=eea3548be9aa2b99fe1cba5435bf46ce6e3e91959f6c08681e2932f722b37773`).
- **Verified offline checks:** `py_compile`, `build_explorer.py --check`,
  `artifact_bundle_{verify,export,diff,series}.py check`,
  `explorer_report_verify.py check`, and `repo_integrity_audit.py static-check`
  (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=76 files (0 violations) | private_imports=0 | hygiene=0 violations`)
  across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus
  `repo_integrity_audit.py check` (`cli_gates=19/19`), targeted verbose suite
  (`109/109`: `tests/test_explorer_report_verify.py` `21`, `test_explorer` `35`,
  `tests/test_repo_integrity_audit.py` `11`, `tests/test_cli_hygiene.py` `15`,
  `tests/test_safe_outputs.py` `27`), and **643/643 unit tests** (`unittest
  discover -q`, `2` Windows-only skips on Linux) on Python `3.12.16` (`0`
  `node -e` calls repo-wide).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
`explorer_report_verify.py` never re-runs analytical solvers, never flies
hardware, never establishes survey control, never authorizes sites or staffing,
and never resolves any `BG-001..015` gate; owner review remains pending.

## Update 2026-12-23 (Wave 20 Part B): repo-wide UTF-16 surrogate crash fix, shared `strict_dir_inputs.py`, 3-way JS↔Oracle↔CLI parity & Wave 19 R3 minors

On wave branch `agy/strict-dir-inputs-3way-parity-001` (stacked on
`agy/explorer-report-verify-cli-001` `57f8ffe`; `origin/main` untouched),
agent-run offline checks established only that fixing the lone UTF-16 surrogate
`UnicodeEncodeError` crash at its root in `cli_hygiene.py`, consolidating
duplicated POSIX strict directory-scanning primitives across 4 CLIs into
pure-stdlib `strict_dir_inputs.py`, adding a 3-way check-by-check JS↔Oracle↔CLI
parity suite, and closing both Wave 19 R3 minors (`M-R3-1` & `M-R3-2`)
reproduces deterministically across Python `3.9.18`, `3.11.18`, `3.12.16`, and
`3.13.18` plus Node `v24.18.1` while preserving all **83 frozen files** (82
immutable files + `strict_inputs.py`), all **65/65 canonical JSON files**,
`explorer_bundle_oracle.py`, **`docs/index.html`** (`567,553` bytes,
`sha256=eea3548be9aa2b99fe1cba5435bf46ce6e3e91959f6c08681e2932f722b37773`), and
all **19/19 CLI check gates** 100% untouched:

- **Root-cause UTF-16 surrogate crash fix & two-pass redaction (`cli_hygiene.py`):**
  - Added public `has_surrogates()`, `sanitize_surrogates()`, and two-pass
    `finalize_redacted_errors()` (validating bounds upfront, rejecting
    `bytes`/`bytearray`/`memoryview` `extra_roots`, redacting raw text before
    escaping lone UTF-16 surrogates — including `UnicodeEncodeError` fallback
    and fail-closed `"<redacted>"` fallback on stubborn custom redactors — so
    surrogates inside host usernames or roots cannot bypass redaction,
    preventing post-truncation host-path synthesis, and enforcing
    `<= MAX_ERROR_CHARS` + deduplication).
  - Hardened `validate_input_name()` to fail closed on lone UTF-16 surrogates,
    hardened `dedupe_and_bound_errors_with_flag()` with `sanitize_surrogates()`
    before `.encode("utf-8")` (eliminating `UnicodeEncodeError` crashes across
    all callers), and hardened `sanitize_terminal_text()` to escape lone
    surrogates (`tests/test_cli_hygiene.py` `21/21`).
- **Shared pure-stdlib `strict_dir_inputs.py` & 4-CLI consolidation (net `-138` runtime LOC):**
  - Added pure-stdlib `strict_dir_inputs.py` (`506` lines; importing only
    stdlib + frozen `strict_inputs` + `cli_hygiene`, acyclic with zero circular
    imports and `cross_module_private_import_count == 0`) exporting
    `StrictDirInputError`, `safe_display_name(..., prefer_repo_relative=...)`,
    dual-chain raw+normalized ancestor `os.lstat` `validate_regular_file_path()`,
    `inspect_strict_path()`, `inspect_strict_path_stat()`, single-walk
    `open_and_scan_regular_json_dir()` and `inspect_or_scan_regular_json_dir()`,
    and POSIX `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` +
    `fstat`/`samestat` (never bypassing ancestor checks when `expected_stat` is
    passed, plus raw-vs-normalized `samestat` check) + `os.scandir(fd)`
    `scan_regular_json_dir()` (`tests/test_strict_dir_inputs.py` `11/11`).
  - Migrated `artifact_bundle_verify.py`, `artifact_bundle_diff.py`,
    `artifact_bundle_series.py`, and `explorer_report_verify.py` onto public
    `strict_dir_inputs.*` and `cli_hygiene.finalize_redacted_errors()`
    (deleting `~760` duplicated lines across the 4 CLIs for net `-138` runtime
    LOC while preserving every CLI schema, exit code, and error contract), with
    non-UTF-8 `surrogateescape` filename and `.`/`..`/`sym/.`/`sym/..`
    regression tests in `tests/test_artifact_bundle_diff.py` (`12/12`) and
    `tests/test_artifact_bundle_series.py` (`14/14`).
- **3-way JS Section 10 ↔ Oracle ↔ CLI check-by-check parity & Wave 19 R3 minors:**
  - Added `ExplorerReportVerifyThreeWayParityTests` in
    `tests/test_explorer_report_verify.py` (`25/25`, via
    `tests/_node_harness.py`, `0` `node -e` calls repo-wide) verifying exact
    verdict (`valid`, `unsafe_io`), check-by-check parity (`strict_json`,
    `schema_and_fail_closed`, `hygiene_and_privacy`, `internal_conservation`,
    `lineage_consistency`, including explicit failing-check assertions across
    all 8 negative tamper cases), and per-artifact parity across in-page JS
    `verifyReportBundle()`, Python `explorer_bundle_oracle.verify_v8_bundle_bytes()`,
    and `explorer_report_verify.py verify --json` CLI subprocesses for all 3
    Section 10 synthetic previews (standalone, handoff-co-dropped, tampered
    conservation/hygiene/lineage, duplicate JSON key), real multi-file bundles
    (exported dir, `bundle-export/1`, `bundle-diff/1`, `bundle-series/1`), and
    the intentional deep-delegation boundary (inner `04-review-triage.json`
    conservation tamper caught identically by JS and CLI with
    `internal_conservation="fail"` where raw shallow Oracle passes).
  - Closed Wave 19 R3 Minor `M-R3-1` (OS-/locale-independent literal
    `"bad\udcff.json"` / `"h\udcff.json"` in `tests/test_explorer_report_verify.py`)
    and `M-R3-2` (`len(handoffs_paths) > MAX_HANDOFFS_SOURCES` enforced before
    `list(handoffs_paths)` in `explorer_report_verify.verify_report_paths()`,
    covered by a `10**9` lazy-`Sequence` regression test).
- **Verified offline checks:** `py_compile`, `build_explorer.py --check`,
  `artifact_bundle_{verify,export,diff,series}.py check`,
  `explorer_report_verify.py check`, and `repo_integrity_audit.py static-check`
  (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=78 files (0 violations) | private_imports=0 | hygiene=0 violations`)
  across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus
  `repo_integrity_audit.py check` (`cli_gates=19/19`), targeted verbose suite
  (`94/94`: `tests/test_strict_dir_inputs.py` `11`,
  `tests/test_explorer_report_verify.py` `25`, `tests/test_cli_hygiene.py` `21`,
  `tests/test_artifact_bundle_diff.py` `12`,
  `tests/test_artifact_bundle_series.py` `14`,
  `tests/test_repo_integrity_audit.py` `11`), and **667/667 unit tests**
  (`unittest discover -q`, `2` Windows-only skips on Linux) across Python
  `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18` (`0` `node -e` calls repo-wide).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
neither `strict_dir_inputs.py`, `cli_hygiene.py`, nor the 3-way parity suite
flies hardware, establishes survey control, authorizes sites or staffing, or
resolves any `BG-001..015` gate; owner review remains pending.

### Wave 21 Part B — Offline Section 10 `Blob` JSON downloads, `explorer_report_verify.py` CLI hints, `safe_outputs.py` surrogate/`O_NONBLOCK` hardening & uniform 5-CLI two-pass redaction (`2026-12-23`, agent-run; owner review pending)

On wave branch `agy/explorer-blob-download-safe-outputs-001` (stacked on
`agy/strict-dir-inputs-3way-parity-001` `b612da2`; `origin/main` untouched),
agent-run offline checks established only that closing Wave 20 R3 minors
(`M-R3-1`, `M-R3-2`) plus the `explorer_report_verify.py` diff replay flag bug,
hardening `safe_outputs.py` against lone UTF-16 surrogates and missing
`O_NONBLOCK` flags, migrating the final 5 unpinned CLIs onto two-pass
surrogate-safe error redaction, and landing Section 10 offline `Blob` JSON
downloads with `explorer_report_verify.py verify` CLI hints reproduces
deterministically across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`,
Node `v24.18.1`, and offline headless Chromium `1247` while preserving all
**83 frozen files** (82 immutable files + `strict_inputs.py`), all **65/65
canonical JSON files**, `explorer_bundle_oracle.py`, and all **19/19 CLI check
gates** 100% untouched:

- **Wave 20 R3 minors (`M-R3-1`, `M-R3-2`) & live diff replay flag bugfix:**
  - Fixed `explorer_report_verify.py` `_build_replay_hint()` emitting
    `--before-dir <before-dir> --after-dir <after-dir>` (previously `--before`
    / `--after`, which exited `2` as ambiguous under `artifact_bundle_diff.py`),
    with parser verification in `tests/test_explorer_report_verify.py` (`25/25`).
  - Synced `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` across
    `README.md`, `docs/artifact-bundle-diff.md`, and `artifact_bundle_diff.py`
    (`M-R3-1`), tightened `tests/test_cli_hygiene.py` (`22/22`, `extra_roots=()`,
    non-redacting UTF-8-strict redactor, exact redacted outputs, mid-username
    stubborn surrogate redactor, `max_chars=5` truncated fallback), and
    tightened `tests/test_strict_dir_inputs.py` (`11/11`, `spy_lstat` single-walk
    counts on `reg_file` plus direct `dir_label` & `allow_dir=False` assertions
    on `inspect_or_scan_regular_json_dir()`, `M-R3-2`).
- **`safe_outputs.py` surrogate & `O_NONBLOCK` hardening + final 5 unpinned CLIs:**
  - Rejected lone UTF-16 surrogates via `cli_hygiene.has_surrogates()` in
    `safe_outputs.py` (`_coerce_path()`, `_coerce_dir_path()`,
    `SafeOutputError.__init__()`, and `preflight_target_outside_dirs()`), added
    `| getattr(os, "O_NONBLOCK", 0)` in `fsync_directory()` and
    `_check_dir_empty()`, synced `docs/artifact-bundle-export.md`, and added
    regression tests in `tests/test_safe_outputs.py` (`28/28`) and
    `tests/test_artifact_bundle_export.py` (`16/16`).
  - Migrated the final 5 unpinned CLIs (`artifact_bundle_export.py`,
    `queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`,
    `repo_integrity_audit.py`) onto two-pass `cli_hygiene.finalize_redacted_errors()`
    and completed uniform `cli_hygiene.redact_cli_text()` stderr sanitization
    across all unpinned CLIs (including `artifact_bundle_verify.py`,
    `artifact_bundle_diff.py`, and `build_explorer.py`; `private_imports=0`),
    achieving 100% uniform two-pass surrogate-safe error redaction and stderr
    sanitization with cross-CLI regression coverage in `tests/test_cli_hygiene.py`.
- **Section 10 offline `Blob` JSON downloads & `explorer_report_verify.py verify` CLI hints (`docs/index.html`):**
  - Added DOM-only `#inspectorDownloadReceiptBtn` (`Download JSON Receipt`) +
    `#inspectorReceiptHint` in Section 10.C (`build_explorer.py` +
    `explorer_report_inspector.py`) and fail-closed `#inspectorBundleDownloadBtn`
    (`Download Preview JSON` / `Download Selected JSON`, strictly gated by
    `selectDownloadableArtifact()` requiring `artRec.valid === true` and exact
    SHA-256-matched `Uint8Array` bytes; hidden/disabled on invalid/rejected
    artifacts and on `Clear Local Data -> IDLE`) plus expanded
    `#inspectorReplayHint` emitting both `explorer_report_verify.py verify` and
    `--replay` commands.
  - Added strictly ASCII `.json` `sanitizeDownloadFilename()` (host-path
    redaction before basename extraction with `<host>`/`<repo>`/`<redacted>`
    substring rejection, control/surrogate/traversal/leading-dash/Windows-reserved
    rejection, `<= 80` chars), hardened `selectDownloadableArtifact()` (requiring
    strict 64-hex `sha256`, `<= REPORT_MAX_ARTIFACT_BYTES`, and exact byte-digest
    equality), hardened `buildBundleReplayCliHint()` (`--bundle=<label>=<dir-i>`
    for series and sanitized filenames across all replay hints), and regenerated
    deterministic `docs/index.html` (`571,846` bytes `< 572,000` B and
    `< 575,000` B,
    `sha256=4eaaf2feea88cd31debefeb6bd43375aeb02339ef5f7c214d9da7dd101db8833`,
    `0` `_audit_offline_html` / CSP violations).
  - Verified full Browser-to-CLI round-trip parity (downloaded
    `local-inspector-receipt.json` + all 3 `synthetic-preview-{export,diff,series}.json`
    pass both `explorer_report_verify.py verify --json` and Section 10 re-drop)
    in Node (`test_explorer.py` `36/36`, `0` `node -e` calls repo-wide) and
    offline headless Playwright Chromium `1247` (`1280x900` & `390x844` × light
    & dark, `0 px` overflow, `0` console/page/CSP/network errors, real browser
    `download` events, invalid-upload suppression, and `Clear Local Data -> IDLE`).
- **Verified offline checks:** `py_compile`, `build_explorer.py --check`,
  `artifact_bundle_{verify,export,diff,series}.py check`,
  `explorer_report_verify.py check`, `repo_integrity_audit.py static-check`
  (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=78 files (0 violations) | private_imports=0 | hygiene=0 violations`),
  and **671/671 unit tests** (`unittest discover -q`, `2` Windows-only skips on
  Linux) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus
  `repo_integrity_audit.py check` (`cli_gates=19/19`) and targeted verbose suite
  (`149/149`) on Python `3.12.16`.

This remains synthetic offline bookkeeping. The frontier below is unchanged:
neither offline `Blob` JSON downloads, CLI hints, `safe_outputs.py` hardening,
nor uniform two-pass CLI error redaction flies hardware, establishes survey
control, authorizes sites or staffing, or resolves any `BG-001..015` gate;
owner review remains pending.

## Update 2026-12-24 (Wave 22 Part B): Lossless embedded Explorer `DATA` packing (`< 500 KB`), Wave 21 R2 minors, uniform `artifact_bundle_series.py` redaction & 3 permanent static AST hygiene ratchets

On wave branch `agy/explorer-lossless-pack-ast-ratchets-001` (stacked on
`agy/explorer-blob-download-safe-outputs-001` `1e22e9e`; `origin/main`
untouched), agent-run offline checks reproduced the following across Python
`3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, Node `v24.18.1`, and offline
headless Chromium `1247` while preserving all **83 frozen files** (82 immutable
files + `strict_inputs.py`), all **65/65 canonical JSON files**,
`explorer_bundle_oracle.py`, and all **19/19 CLI check gates** 100% untouched:

- **100%-lossless embedded Explorer `DATA` packing (`build_explorer.py` -> `docs/index.html`):**
  - Added pure, deterministic, idempotent `pack_explorer_payload(payload)` and
    `collect_explorer_payload(repo_root=None, *, packed=False)` (defaulting to
    `False` so Python callers retain the unmodified dict, while
    `render_explorer_html()` embeds `pack_explorer_payload(...)`): aliases the
    12 verbatim-identical sibling policies in `review_triage.cases[*].by_policy`
    to canonical policy keys (keeping `"audit_queue_order"` as a full object),
    packs `review_triage.{triage_schedule, shift_reports}` and
    `queue_lifecycle.{job_lifecycles, depth_steps, sweeps[*].rows}` via shared
    top-level column lists, and packs tabular arrays across `sensitivity`,
    `leo_16orbit`, and `storm_72h` into `{cols, rows}` columnar objects —
    reclaiming `84,709` bytes of raw JSON (`204,642 B -> 119,933 B`).
  - Added pure, defensive, prototype-safe JS `unpackExplorerData(data)` inside
    `BEGIN_AUDIT_ENGINE..END_AUDIT_ENGINE` (expanding packed tables, deep-cloning
    policy aliases into independent objects, rejecting `__proto__`/
    `constructor`/`prototype` keys and columns, mismatched row lengths, and
    missing/cyclic aliases) wired at boot (`const DATA = unpackExplorerData(JSON.parse(...))`).
  - Regenerated deterministic `docs/index.html` at **`491,496` bytes**
    (`sha256=55b8ce1aae1138f43a7965e2228c8023d3b9962f85e260614b48027a53979f14`,
    net `-80,350` B below Wave 21's `571,846` B, tightened `< 500,000` B ratchet
    in `test_explorer.py`, `0` `_audit_offline_html` / CSP violations), verified
    bit-for-bit identical in Node (`assert.deepStrictEqual(unpackExplorerData(packed), raw)`),
    with deep-clone mutation isolation across all 12 aliased policies and 21
    adversarial fail-closed cases.
- **Banked Wave 21 R2 minors (`M-R2-1`, `M-R2-2`) in `explorer_report_inspector.py`:**
  - Gated `hasDiffArt` and `hasSeriesArt` on `a.valid === true` (matching
    `hasExpArt`) so invalid `bundle-diff/1` and `bundle-series/1` artifacts never
    emit false `"verified"` lineage banner copy even when
    `checks.lineage_consistency === "pass"`.
  - Hardened `buildBundleReplayCliHint()` to prefer a `valid === true` series
    artifact when present (falling back to the first series artifact with parsed
    `bundles`), deduplicate valid labels in first-seen order (`<= 16` after
    dedup), and require `>= 2` unique valid labels before emitting
    `--bundle=<label>=<dir-i>` (falling back cleanly to
    `--bundle=s0=<dir-0> --bundle=s1=<dir-1>`), verified against
    `artifact_bundle_series.build_parser()`.
- **Uniform `artifact_bundle_series.py` stderr redaction & 3 permanent static AST ratchets (`repo_integrity_audit.py`):**
  - Added `_redact_cli_error()` -> `cli_hygiene.redact_cli_text()` across all
    stderr summary bullets and exception paths in `artifact_bundle_series.py`,
    bringing 100% of all 19 unpinned CLIs onto uniform host-path + ANSI/control +
    surrogate stderr sanitization (`tests/test_cli_hygiene.py` `22/22`,
    `tests/test_artifact_bundle_series.py` `15/15`).
  - Added public stdlib AST auditors `audit_no_node_eval_calls()` (scanning all
    `.py` files including `tests/`, failing closed standalone on symlinked/
    unreadable/non-UTF-8/`SyntaxError` files, with lexical/branch tracking across
    `-e`/`--eval`/`-p`/`--print`/`-pe`/`-ep`, `env`/`KEY=VAL` prefixes,
    `shutil.which("node")`, list builders, `args=`/`shell=True`, `f`-strings,
    and `os.system`/`os.popen` to block `E2BIG` regressions) and
    `audit_cli_hygiene_ast()` (scanning unpinned non-test `.py` files with
    branch-safe `frozenset` scope/alias/`global`/`nonlocal`/walrus/`builtins`/
    starred-base tracking to forbid raw `argparse.ArgumentParser`
    instantiations, dynamic `getattr(argparse, "ArgumentParser")`, and
    `add_subparsers(parser_class=argparse.ArgumentParser)` calls across all
    unpinned non-test `.py` files (including `cli_hygiene.py`, where only
    subclassing `argparse.ArgumentParser` is exempt) and direct
    `dedupe_and_bound_errors*` calls outside `cli_hygiene.py` and untouched
    `explorer_bundle_oracle.py`, failing closed standalone on unsafe I/O and
    parse errors), wired into step `5e` of `hygiene_and_privacy` with
    `STATIC_CHECK_KEYS` / `FULL_CHECK_KEYS` unchanged and granular summary
    counters (`node_eval_violation_count`, `raw_argparser_violation_count`,
    `direct_dedupe_error_violation_count`, `cli_hygiene_ast_violation_count`
    all `0`, `tests/test_repo_integrity_audit.py` `14/14`).
- **Verified offline checks:** `py_compile`, `build_explorer.py --check`,
  `artifact_bundle_{verify,export,diff,series}.py check`,
  `explorer_report_verify.py check`, `repo_integrity_audit.py static-check`
  (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=78 files (0 violations) | private_imports=0 | hygiene=0 violations`),
  and **677/677 unit tests** (`unittest discover -q`, `2` Windows-only skips on
  Linux) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus
  `repo_integrity_audit.py check` (`cli_gates=19/19`), targeted verbose suite
  (`89/89`) on Python `3.12.16`, and offline headless Playwright Chromium `1247`
  E2E across all 11 sections × desktop (`1280x900`) & mobile (`390x844`) × light
  & dark (`0 px` overflow, `0` console/page/CSP/network errors, `M-R2-1`
  invalid-diff/series banner suppression verified live).

This remains synthetic offline bookkeeping. The frontier below is unchanged:
neither lossless Explorer payload packing, Section 10 inspector refinements,
uniform CLI stderr redaction, nor static AST hygiene ratchets fly hardware,
establish survey control, authorize sites or staffing, or resolve any
`BG-001..015` gate; owner review remains pending.

## Update 2026-12-25 (Wave 23): `repo_ast_ratchets.py` extraction, single-pass AST cache & AST ratchet hardening

On wave branch `agy/ast-ratchets-pack-polish-001` (stacked on
`agy/explorer-lossless-pack-ast-ratchets-001` `68f4200`; `origin/main`
untouched), agent-run offline checks established the following AST ratchet and
auditor improvements while preserving all **83 frozen files** (82 immutable
files + `strict_inputs.py`), all **65/65 canonical JSON files**,
`explorer_bundle_oracle.py`, and all **19/19 CLI check gates**:

- Extracted pure-stdlib Python 3.9–3.13 `repo_ast_ratchets.py` (with all-public
  cross-module symbols, zero dependency on `repo_integrity_audit.py`, typed
  `Final` tag constants, shared `ScopedAstVisitorBase` with uniform
  `visit_Lambda` loop-stack save/restore, `_scope_version` +
  `_non_top_scope_version` counters, and unified `_scan_repo_python_files` in
  `repo_integrity_audit.py` preserving `os.scandir`/`os.lstat` seams).
- Added single-pass `py_ast_cache` across `evaluate()` Steps 4/5d/5e,
  `parse_python39_ast()` catching `(SyntaxError, ValueError)` for Python
  3.9/3.10 NUL-byte safety across all four `audit_*_source()` functions,
  `NoNodeEvalVisitor` single-version expression caches / fast-paths /
  memoization / `visit_Call` shell gating, `TAG_CMD_HEAD_SHELL_NODE_EVAL` for
  `shell=True` head-position sequences, enclosing-scope `.append()`/`.extend()`
  mutation tracking, `CliHygieneAstVisitor` `parser_class=` checks (including
  `**{"parser_class": ...}` and `**dict(parser_class=...)`), and
  `_emit_human_summary()` `node_eval=`/`cli_hygiene=`/`errors_truncated` output.
- Updated `build_explorer.py` (`unpack_explorer_payload()`,
  `_clone_plain_json()`, `cli_hygiene.resolve_repo_root()` enforcement in
  `collect_explorer_payload()`, and single-sourced `__COL_PACK_SPECS_JSON__`
  plus `_hasOwn` guards in JS `unpackExplorerData()`),
  `explorer_report_inspector.py` (`renderBundleView()` `linVerified` gating on
  `bundleRes.valid === true` and distinct `"Lineage Checked (Bundle Invalid): "`
  vs `"Lineage Not Evaluated: "` status states), and regenerated offline
  `docs/index.html` (`491,663` bytes `< 500,000` B,
  `sha256=a5fcc36ce32776d5879c6985a5f09fe9d2f46725adbe6db5ab107ad0c30a622c`).
- Verified across the Wave 23 test matrix: `build_explorer.py --check`,
  `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=79 files (0 violations) | private_imports=0 | node_eval=0 | cli_hygiene=0 | hygiene=0 violations`),
  `repo_integrity_audit.py check` (`cli_gates=19/19`), full 4-Python suite
  (`unittest discover -v` across Python `3.9`, `3.11`, `3.12`, and `3.13`),
  and Node-absent `test_explorer_pack_unpack_python_invariants_and_guards`
  coverage (within this personal hobby/learning repository; no operational or
  deployment claims are implied).

This remains synthetic offline bookkeeping. Every `BG-001..015` gate remains
`BG-001..015 UNRESOLVED` (`resolves_human_gate: false`,
`human_review_still_required: true`), and owner review remains pending.

## Update 2026-12-25 (Wave 24): `build_explorer.py` 3-module split & Offline Audit Explorer v8 WCAG 1.4.11 / a11y polish

On wave branch `agy/explorer-modularization-wcag-a11y-001` (stacked on
`agy/ast-ratchets-pack-polish-001` `24234e8`; `origin/main` untouched),
agent-run offline checks established the following Explorer modularization and
accessibility improvements within this personal hobby/learning repository while
preserving all **83 frozen files** (82 immutable files + `strict_inputs.py`),
all **65/65 canonical JSON files**, `explorer_bundle_oracle.py`,
`repo_ast_ratchets.py`, `repo_integrity_audit.py`, and all **19/19 CLI check
gates** untouched:

- **Single-concern 3-module split of `build_explorer.py` (`6,374` LOC -> 3 acyclic modules):**
  - Added pure-stdlib Python 3.9–3.13 `explorer_payload.py` (`2,043` LOC; zero
    dependency on `build_explorer` or `explorer_assets`) holding fixture/report
    collection (`REPO_ROOT`, `FIXTURE_SPECS`, `S007_AUDIT_PATH`,
    `STAFFING_ENVELOPE_GRIDS`, all 14 pre-Wave-24 fixture/target/ledger
    constants, `COL_PACK_SPECS`, `assert_no_floats`, `pack_explorer_payload`,
    `unpack_explorer_payload`, `collect_explorer_payload`, and private helpers
    `_PACK_DANGEROUS_KEYS` / `_clone_plain_json` plus internal section
    builders).
  - Added pure-stdlib Python 3.9–3.13 `explorer_assets.py` (`3,514` LOC;
    imports only stdlib + public `explorer_report_inspector` APIs, zero
    dependency on `build_explorer` or `explorer_payload`) holding embedded JS
    and CSS templates (`BEFORE_ENGINE_JS`, `AUDIT_ENGINE_JS_TEMPLATE`,
    `render_audit_engine_js` with single-pass placeholder injection + `\u003c`
    script-data escaping before compaction, `INSPECTOR_UI_JS`,
    `STAFFING_UI_JS`, `EXPLORER_UI_JS`, `AFTER_ENGINE_JS`, `BASE_CSS`,
    `STAFFING_CSS`, `COMPACTED_CSS`).
  - Reduced `build_explorer.py` to a thin HTML renderer & CLI facade (`963`
    LOC) importing strictly public symbols from `explorer_payload` and
    `explorer_assets` (`cross_module_private_import_count == 0`), re-exporting
    all pre-Wave-24 public constants and APIs (with `<` -> `\u003c` embedded
    JSON script-data escaping) and preserving local test aliases
    (`_EXPLORER_UI_JS`, `_STAFFING_UI_JS`, `_STAFFING_CSS`, `_AFTER_ENGINE_JS`,
    `_INSPECTOR_UI_JS`, `_assert_no_floats`, `_write_html_file`).
- **Offline Audit Explorer v8 WCAG 1.4.11 control-border contrast, live-region hygiene & keyboard focus polish:**
  - Defined `--control-border: #6e7781` (light: `4.55:1` on `#ffffff`,
    `4.11:1` on `#f0f4f8`, `4.27:1` on `#f6f8fa`) and
    `--control-border: #7d8590` (dark & `@media (prefers-color-scheme: dark)`:
    `4.64:1` on `#161b22`, `4.34:1` on `#1c2128`, `5.07:1` on `#0d1117`),
    explicit `::placeholder { color: var(--muted); opacity: 1; }` (`>= 5.26:1`
    light & dark), `.skip-link { color: var(--surface); }` (`5.19:1` light /
    `6.85:1` dark `>= 4.5:1` WCAG 2.1 AA 1.4.3), and
    `.control input:focus-visible` focus rings across `explorer_assets.py` and
    `explorer_report_inspector.py`, applying `var(--control-border)` (with
    `var(--control-border, var(--border))` fallback on `.bundle-tab`) to
    enabled interactive controls (`.theme-btn`, `nav.toc a`, `.control select`,
    `.preset-btn`, `.dropzone`, `.inspector-file-input::file-selector-button`,
    `.inspector-textarea`, `.bundle-tab`) while matching
    `.preset-btn:disabled` and `.preset-btn:disabled:hover` on
    `border-color: var(--border)` (exempt under WCAG 1.4.11, zero hover jump).
  - Removed noisy `aria-live="polite"` attributes from 5 large multi-card/grid
    containers (`.delta-grid` in Sections 1/10/11, `#preflightChecksDetail`,
    `.inspector-diag`) while mounting a concise `.sr-only` WCAG 4.1.3 live
    region `#inspectorStatusLive` (`role="status"`, `aria-live="polite"`,
    `aria-atomic="true"`, announcing `VALID` schema and `IDLE — local data
    cleared` transitions without SHA-256 readout and clearing on errors)
    alongside `#inspectorPreviewBanner`, `#inspectorLineageBanner`, and
    `#inspectorErrorBox` (`role="alert"`).
  - Added null-guarded `retainClearFocus()` on `#inspectorClearBtn` (`Clear
    Local Data`) in `explorer_report_inspector.py` so clearing local data never
    drops keyboard focus to `document.body`, `document.documentElement`,
    `null`, a detached node, a disabled button, or a newly hidden panel
    (including enabled descendants like `#inspectorCopyBtn`).
  - Regenerated deterministic `docs/index.html` (`493,098` bytes `< 500,000` B,
    `6,902` B margin,
    `sha256=9afe3f1b39f25027208cd3c635e6dbcaaafae799d0e3bcde6ee8fa62376fdc65`).
- **Verified offline checks:** `py_compile`, `build_explorer.py --check`,
  `repo_integrity_audit.py static-check`
  (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=81 files (0 violations) | private_imports=0 | node_eval=0 | cli_hygiene=0 | hygiene=0 violations`),
  `repo_integrity_audit.py check` (`cli_gates=19/19`), Node-free Python `3.9`
  and `3.13` pure-Python explorer tests (pack/unpack + import-DAG + WCAG
  contrast & live-region hygiene: `3/3` each), Node 24 Python `3.12` explorer
  parity suite (`test_explorer` `43/43` plus `test_artifact_bundle_{export,diff,series}`
  and `test_explorer_report_verify`: `111/111` total), `tests.test_repo_integrity_audit`
  + `tests.test_cli_hygiene` + `tests.test_safe_outputs` (`68/68`), and offline
  headless Chromium `1247` E2E (`1280x900` & `390x844`, light & dark: `0 px`
  overflow, `0` console/page/network errors, `BG-001..015 UNRESOLVED`, computed
  `.skip-link` contrast `5.19:1` light / `6.85:1` dark, computed
  `--control-border` & `.preset-btn:disabled` `--border` verified, live
  `#inspectorStatusLive` announcements, and `#inspectorClearBtn` focus
  retention across detached tabs and enabled ancestor-hidden `#inspectorCopyBtn`).

This remains synthetic offline bookkeeping. Every `BG-001..015` gate remains
`BG-001..015 UNRESOLVED` (`resolves_human_gate: false`,
`human_review_still_required: true`), and owner review remains pending.

## Update 2026-12-26–2026-12-27 (Wave 25): 4-module `explorer_report_inspector.py` split, Sections 1–10 accessibility, Section 10 CLI copy hints & `/review-team` remediation

On wave branch `agy/inspector-modularization-explorer-a11y-001` (stacked on
`agy/explorer-modularization-wcag-a11y-001` `dea396b`; `origin/main` untouched),
agent-run offline checks established the following `explorer_report_inspector.py`
modularization, Sections 1–10 accessibility, and Section 10 CLI copy-button /
`/review-team` remediation improvements within this personal hobby/learning
repository while preserving all **83 frozen files** (82 immutable files +
`strict_inputs.py`), all **65/65 canonical JSON files**,
`explorer_bundle_oracle.py`, `repo_ast_ratchets.py`, `repo_integrity_audit.py`,
and all **19/19 CLI check gates** untouched:

- **4-module acyclic split of `explorer_report_inspector.py` (`3,906` -> `144` LOC pure compatibility facade):**
  - Added generic pure-stdlib Python 3.9–3.13 leaf `explorer_compaction.py`
    (`866` LOC; imports only `re`; exports `compact_css`, `compact_html`,
    `compact_js`).
  - Added pure-stdlib Python 3.9–3.13 `explorer_inspector_engine.py` (`1,742`
    LOC; imports only `explorer_compaction.compact_js`; exports
    `REPORT_VERIFY_JS` with split/escaped host-path regex construction
    preserved so neither the module nor `docs/index.html` embeds host-path
    substrings, bare host-path redaction before splitting in
    `_rSafeDisplayName()` + backslash/UNC/WSL normalization and
    `<invalid-path>`/`<file>` sentinel rejection in `_cleanDl()` + raw
    pre-display name preference in `selectDownloadableArtifact()` and
    `buildBundleReplayCliHint()`, and `errors_truncated` propagation in
    `verifyReportArtifactBytes()`).
  - Added zero-dependency pure-stdlib Python 3.9–3.13 leaf
    `explorer_inspector_ui.py` (`1,358` LOC; zero repository imports; exports
    `REPORT_INSPECTOR_CSS`, `REPORT_INSPECTOR_PREVIEW_HTML`,
    `REPORT_INSPECTOR_HTML`, and `REPORT_INSPECTOR_UI_JS`).
  - Reduced `explorer_report_inspector.py` to a `144`-LOC pure compatibility
    facade exposing all 41 `__all__` symbols (40 re-exports from
    `explorer_bundle_oracle`, `explorer_compaction`,
    `explorer_inspector_engine`, and `explorer_inspector_ui` +
    `compact_base_engine_js()` lazily delegating to
    `explorer_assets.compact_base_engine_js`, plus non-`__all__` legacy
    `_compact_js = compact_js`), and migrated `explorer_assets.py` (`3,527`
    LOC, defining single-source `compact_base_engine_js()` called by
    `render_audit_engine_js()`) and `build_explorer.py` (`1,002` LOC, exporting
    and enforcing shared `TARGET_HTML_BYTES = 500_000` and
    `TARGET_CSS_BYTES = 15_000` alongside `MAX_HTML_BYTES = 1_048_576`)
    directly onto `explorer_inspector_ui` so static HTML/asset generation never
    transitively imports `explorer_report_inspector.py` or
    `explorer_bundle_oracle.py` (`cross_module_private_import_count == 0`).
- **Sections 1–10 accessibility, Section 10 copyable CLI hints & bundle guards (`build_explorer.py`, `explorer_assets.py`, `explorer_inspector_engine.py`, `explorer_inspector_ui.py`, `docs/index.html`):**
  - Added `tabindex="0" role="region"` (preserving `aria-label`) on all 6 static
    `.svg-frame`s in Sections 1–10 (`#dagFrame`, `#stormSvgFrame`,
    `#leoSvgFrame`, `#lifecycleDepthSvgFrame`, `#triageSvgFrame`,
    `#inspectorDepthSvgFrame`, making `8/8` static `.svg-frame` regions with
    Section 11), `#inspectorReceiptPre`, and dynamic `#seriesSvgFrame`.
  - Preserved `.svg-frame:focus-visible`, broadened
    `@media (max-width: 720px) { .svg-frame svg { min-width: 760px; } }`
    across all `.svg-frame`s, and added `:focus-visible` outlines on
    `.skip-link`, `.inspector-file-input`, and `.receipt-pre` in `BASE_CSS`.
  - Added `<caption class="sr-only">` as the first child of all 18 static
    `<table>` elements in Sections 1–10 (`22/22` static tables total with
    Section 11) plus dynamic `appendTable()` captions in
    `explorer_inspector_ui.py`.
  - Added DOM-only 1-click `Copy CLI` buttons (`appendCliHintRow()`,
    `copyCliCommand()`, iterable `Map`-backed `{ tid, idleLabel }` `copyTimers`
    cancelled and restored to idle labels on Clear/reset/activation and
    scoped-cancelled on hint re-render, `readSeq`/`copySeq`/hidden-ancestor-guarded
    async clipboard callbacks, `#inspectorStatusLive` copy announcements
    differentiated on repeat clicks, and `try ... finally` +
    `ta.style.top = "0"` + `focus({ preventScroll: true })`
    keyboard-focus-retaining `fallbackCopy()`) next to each `<code>` command in
    `#inspectorReceiptHint` and `#inspectorReplayHint`, preserving the verbatim
    `#inspectorReplayHint` intro text; enforced cumulative `> 16 MiB`
    (`REPORT_MAX_BUNDLE_BYTES`) fail-closed bundle caps before reading bytes,
    after reading bytes, and across sequential `inspectSingleBytes()` linking,
    and appended `"... (additional errors truncated)"` on truncated error lists.
  - Regenerated deterministic `docs/index.html` at **`497,000` bytes**
    (`< 500,000` B, `3,000` B margin, `<style>` `14,590` B < `15,000` B,
    `sha256=6bcd23f21cac57e443ee61de7040e01022a5c07c1bcf61acfed8b7fd148f5c0f`).
- **Verified offline checks:** `test_explorer.py` (`45/45`: `7-module Explorer
  DAG`, lazy `explorer_assets` delegation check, isolated subprocess check
  confirming zero transitive `explorer_report_inspector` /
  `explorer_bundle_oracle` import, exact cross-chunk JS helper contract
  intersection equality, `len(eri.__all__) == 41`, shared
  `TARGET_HTML_BYTES`/`TARGET_CSS_BYTES` enforcement, strict top-level /
  `@media`-aware parsed CSS checks, `8/8` static `.svg-frame`s +
  `#inspectorReceiptPre` regions, `22/22` static `<caption class="sr-only">` +
  dynamic captions, `#seriesSvgFrame` class/region/label, deterministic
  stubbed-timer CLI copy / `#inspectorCopyBtn` receipt payload / immediate
  idle-label restoration on `activateHandoffDoc()` / independent `copySeq`
  stale-`.then()` guard / scoped `clearCopyTimersIn()` / `fallbackCopy()`
  focus retention / `file://` sync path / `#inspectorStatusLive` announcements /
  post-Clear no-op checks, Unix/macOS/Windows/UNC/WSL/backslash bare host-path
  & NUL/`/` sentinel redaction including non-export `strict-audit/1` co-drop,
  cumulative `> 16 MiB` pre-read / post-read / sequential `inspectSingleBytes()`
  rejection + `#inspectorBundlePanel` hide assertion, and `errors_truncated`
  propagation + UI notice),
  `build_explorer.py --check` (`497,000` bytes,
  `sha256=6bcd23f21cac57e443ee61de7040e01022a5c07c1bcf61acfed8b7fd148f5c0f`),
  `repo_integrity_audit.py static-check` & `check`
  (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=84 files (0 violations) | private_imports=0 | node_eval=0 | cli_hygiene=0 | hygiene=0 violations | cli_gates=19/19`),
  Node-free Python `3.9` and `3.13` `py_compile` + `static-check` + pure-Python
  explorer tests (`3/3` OK each), Node `v24.18.1` Python `3.12` `test_explorer`
  (`45/45` OK) + `tests.test_explorer_report_verify` (`25/25` OK), and offline
  Chromium `1247` (`1280x900` & `390x844`, Light & Dark: `0`
  console/page/external errors, `0 px` overflow across all 11 sections, mobile
  `.svg-frame` scrollability, `8/8` static `.svg-frame`s +
  `#inspectorReceiptPre` + `#seriesSvgFrame` regions, `22/22` static + dynamic
  Section 10 table captions, live `file://` `fallbackCopy()` keyboard focus
  retention + `#inspectorStatusLive` copy announcements, cumulative `5 x 4 MiB`
  `> 16 MiB` `[too_large]` rejection, and `#inspectorClearBtn` focus
  retention). All checks are agent-run within this personal hobby/learning
  repository; owner review remains pending.

This remains synthetic offline bookkeeping. Every `BG-001..015` gate remains
`BG-001..015 UNRESOLVED` (`resolves_human_gate: false`,
`human_review_still_required: true`), and owner review remains pending.

## Update 2026-12-28: Python/JS security & 3-way parity hardening, 4-leaf `explorer_assets.py` split, ~20 KB lossless `DATA` packing reclamation & residual a11y polish

On branch `agy/oracle-parity-assets-split-packing-001` (stacked on
`agy/inspector-modularization-explorer-a11y-001` `3118cd2`; `origin/main`
untouched), agent-run offline checks established only that closing Python/JS
display-name and cumulative-size parity gaps, retiring the final legacy
`repo_ast_ratchets.py` error-dedupe exemption, splitting `explorer_assets.py`
into four acyclic single-concern modules, and extending lossless embedded `DATA`
packing across 10 remaining uniform tables/dicts reproduce deterministically
across Python 3.9–3.13, Node.js, and offline Chromium without mutating any of
the 83 frozen files or 65/65 JSON files:

- **Python/JS security & 3-way parity hardening (`cli_hygiene.py`, `strict_dir_inputs.py`, `explorer_bundle_oracle.py`, `explorer_inspector_engine.py`, `explorer_report_verify.py`, `repo_ast_ratchets.py`):**
  - Consolidated Python display-name sanitization into single-source C-level
    `str.translate` `cli_hygiene.strip_control_chars()` +
    `cli_hygiene.safe_display_basename()` (shared by
    `strict_dir_inputs.safe_display_name()` and
    `explorer_bundle_oracle._py_safe_display_name()`), replaced quantified
    alternation in `cli_hygiene._HOST_USER_TOKEN` and JS `_R_UTOK` with an
    identical 42-excluded-codepoint single negated character class (0 diffs
    across all `1,114,112` code points and O(1) stack/RSS without backtracking
    DoS), and evaluated host-path redaction on both raw-first and
    control-stripped pipelines in Python and JS `_rSafeDisplayName()`
    (rejecting lone UTF-16 surrogates while preserving valid astral pairs,
    stripping C0/DEL/C1 control characters, skipping `prefer_repo_relative` on
    POSIX for Windows drive/UNC inputs via `_is_posix_win_path()`, rejecting
    sentinel/host-leaking repo-relative outputs, matching `\ufeff` BOM in JS
    `_R_UTOK`, rejecting lone surrogates in JS `_vn()`, `_cleanDl()`, and
    `rawCliName`, and mapping `<host>`/`<repo>`/`<redacted>`/host-leak remnants
    to `"<redacted>"`).
  - Migrated `explorer_bundle_oracle.py` (`3,654` LOC) onto two-pass
    surrogate-safe `cli_hygiene.finalize_redacted_errors()`, tightened
    `repo_ast_ratchets._DEDUPE_ERROR_EXEMPT_FILES = frozenset({"cli_hygiene.py"})`
    (retiring the last non-`cli_hygiene.py` exemption), and aligned JS
    `_rBoundErrors()` with two-pass surrogate-safe redaction, UTF-16
    astral-pair-safe truncation, early-break error capping, and zero-allocation
    `_rHasLoneSurrogate()` / fast-path chunk-slicing `_rEscapeLoneSurrogates()`.
  - Enforced deduplicated cumulative `<= 16 MiB` (`MAX_BUNDLE_BYTES` /
    `REPORT_MAX_BUNDLE_BYTES`) and `<= 32` `MAX_HANDOFFS_SOURCES` /
    `REPORT_MAX_HANDOFFS_SOURCES` directly inside
    `explorer_bundle_oracle.verify_v8_bundle_bytes()` (with Python
    non-sequence/`memoryview` guards on `items`/`handoff_files`), JS
    `verifyReportBundle()` (`BigInt` accounting handling unsafe integers
    `>= 2^53`, huge `BigInt`s `> 10^18`, and `+Infinity`, plus dict own-property
    `name` parity and malformed-item/non-array guards), and
    `explorer_report_verify.{verify_report_bundle_bytes,verify_report_paths,_verify_core}()`
    (excluding `memoryview` in Python sequence guards, sharing
    `explorer_bundle_oracle.compute_bundle_total_bytes()` and public
    `MAX_EXACT_BYTES_FORMAT = 10**18` with early-break clamping, setting
    `checks["strict_regular_file"] = "fail"` when Oracle trips `unsafe_io`
    outside `strict_json`, emitting an empty lineage on
    cumulative-cap abort, and avoiding duplicate generic cap errors), returning
    fail-closed immediately before formatting companion names, hashing, or
    parsing any item bytes.
- **Acyclic 4-leaf `explorer_assets.py` split, ~20 KB lossless `DATA` packing reclamation & residual a11y polish (`explorer_styles.py`, `explorer_audit_engine.py`, `explorer_sections_ui.py`, `explorer_staffing_ui.py`, `explorer_assets.py`, `explorer_payload.py`, `explorer_inspector_ui.py`, `build_explorer.py`, `docs/index.html`):**
  - Split `explorer_assets.py` (`3,527` -> `94` LOC pure assembler/compatibility
    facade preserving all 11 `__all__` symbols with zero private imports and
    zero transitive `explorer_report_inspector` / `explorer_bundle_oracle`
    imports) into four acyclic Python 3.9–3.13 modules: zero-dependency
    `explorer_styles.py` (`223` LOC: `BASE_CSS`, `STAFFING_CSS`, and
    `BEFORE_ENGINE_JS_RAW` compacted into `explorer_assets.BEFORE_ENGINE_JS`
    with WCAG 2.5.3 `#themeToggle` `aria-label` sync and polite `#themeStatus`
    live-region announcements silent on initial load),
    `explorer_audit_engine.py` (`1,399` LOC, importing only
    `explorer_compaction`: `AUDIT_ENGINE_JS_TEMPLATE` + extended lossless
    descriptor-driven `unpackExplorerData()` + single-source
    `compact_base_engine_js()`), zero-dependency `explorer_sections_ui.py`
    (`1,382` LOC: `EXPLORER_UI_JS` with `aria-valuetext` on `#compareSlider`
    and `#asOfSlider`), and zero-dependency `explorer_staffing_ui.py` (`585`
    LOC: `STAFFING_UI_JS`), paired with matching `aria-valuetext` updates on
    `#inspectorCompareSlider` and `#inspectorAsOfSlider` in
    `explorer_inspector_ui.py` (`1,362` LOC), decoupled `<div class="range-label">`
    + `<output aria-hidden="true">` slider markup, WCAG 2.5.3 initial
    `#themeToggle` `aria-label`, and `.sr-only` `#themeStatus` in
    `build_explorer.py` (`1,003` LOC).
  - Extended lossless descriptor-driven `pack_explorer_payload()` /
    `unpack_explorer_payload()` in `explorer_payload.py` (`2,142` LOC, with
    unconditional canonical pack idempotence across unsorted columns,
    chained/alias-only `review_triage` payloads, empty-slice metadata, and
    legacy packed payloads) and JS
    `unpackExplorerData()` across 10 remaining unpacked uniform tables/dicts
    (`review_triage.cases[*].policy_comparison`,
    `review_triage.cases[*].by_policy[*].summary`, `preflight_ledger.receipts`,
    `preflight_ledger.provenance.files`, `settlement_ledger.generations`,
    `review_triage.cases[*].by_policy[*].invariants`,
    `queue_lifecycle.fixtures[*].scenarios[*].summary`,
    `review_triage.differential_example.job_rows`, `domain_rollup_v2.receipts`,
    and `leo_16orbit.legacy_aliasing_collisions`), reclaiming `20,651` B of
    embedded JSON (`119,933` -> `99,282` B) and regenerating deterministic
    `docs/index.html` at **`482,978` bytes** (`<= 485,000` B, `17,022` B margin
    under `500,000` B, `<style>` `14,607` B < `15,000` B,
    `sha256=1a54a42d57217a95087ac35804c8748472b7035106e2f450d6600b42930b2fe4`).
- **Verified offline checks:** `py_compile`, `build_explorer.py --check`
  (`482,978` bytes,
  `sha256=1a54a42d57217a95087ac35804c8748472b7035106e2f450d6600b42930b2fe4`),
  `repo_integrity_audit.py static-check` & `check`
  (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=88 files (0 violations) | private_imports=0 | node_eval=0 | cli_hygiene=0 | hygiene=0 violations | cli_gates=19/19`),
  Node-free Python `3.9` and `3.13` (`py_compile` + `static-check` +
  `unittest test_explorer tests.test_strict_dir_inputs tests.test_explorer_report_verify`
  `84/84` OK, `31` Node skips each), Node `v24.18.1` Python `3.12`
  (`test_explorer` `46/46` + `tests.test_explorer_report_verify` `27/27` +
  `tests.test_strict_dir_inputs` `11/11` + `tests.test_repo_integrity_audit`
  `18/18` + `tests.test_cli_hygiene` `22/22` = `124/124` OK), and offline Chromium `1247`
  (`1280x900` & `390x844`, Light & Dark: `0` console/page/external errors,
  `0 px` overflow, all 11 sections and all unpacked tables rendered,
  `<div class="range-label">` slider layout & live `aria-valuetext` on all 4
  sliders, WCAG 2.5.3 `#themeToggle` `aria-label` sync & silent-on-load
  `#themeStatus` announcements). All checks are agent-run within this
  personal hobby/learning repository; owner review remains pending.

This remains synthetic offline bookkeeping. Every `BG-001..015` gate remains
`BG-001..015 UNRESOLVED` (`resolves_human_gate: false`,
`human_review_still_required: true`), and owner review remains pending.

### Pure-Stdlib Differential Stress-Fuzz & Decoupled Stochastic Queue-Congestion Study (`agy/colab-stress-fuzz-bottleneck-001`, 2026-12-29)

- **Established (agent-run; owner review pending):** Added pure-stdlib Python `3.9`–`3.13` `stress_fuzz_harness.py` (`SCHEMA = synthetic-aerial-stress-fuzz/1`, zero third-party deps, zero private imports, `cli_hygiene.RedactingArgumentParser` + `safe_outputs.write_exclusive_new_bytes`) and `tests/test_stress_fuzz_harness.py`, leaving all `83/83` frozen files (`82/82` immutable + `strict_inputs.py`), all `65/65` pinned JSON files (`0` new JSON files), and `docs/index.html` (`482,978` B) byte-identical.
- Executed a full `170,000`-case decoupled campaign on an ephemeral 8-core Colab CPU High-RAM runtime (`Python 3.13.18`, `seed=2026`, `72.526 s`, cross-machine `deterministic_results_sha256=b78aa87f3a70bb343347a16aafd341e8ca2740fd5d697f38267c84790edaab46`; full tables in [docs/colab-stress-fuzz-report.md](colab-stress-fuzz-report.md)):
  - `100,000` DAG fuzz cases (`90,000` valid, `10,000` cyclic rejected `100%` on `"cyclic"` `ValueError`, `1,885` exact brute-force parity audits, `4,000` 4-invariant receipt-latency sweeps, `2,000` `0`/`10,080` boundary DAGs, `500` 40-node chains, `N = 10..500` scaling `2.671 → 213.252 ms`): **`0` counterexamples**.
  - `20,000` packing/compaction/oracle security fuzz cases (`explorer_payload` unconditional canonical idempotence across `review_triage` and `queue_lifecycle` with optional-field omissions, `explorer_compaction` idempotence, `cli_hygiene` + `explorer_bundle_oracle` bare & suffixed control-char/surrogate/username/`memoryview` hygiene): **`0` leaks, `0` counterexamples**.
  - `50,000` decoupled stochastic queue-congestion scenarios (`16` lag × depth regimes × `3,125` each, fixed `n_jobs=14` and decoupled `survey_lag ~ U[0, 15]`) certifying exact invariance of irreversible `handoff_before_prerequisite` rates across `0..60` min evidence lag (`27.008%` / `62.080%` / `87.328%` / `95.616%`), `3.6×`–`6.6×` median queue workload amplification (`199 → 710` job-minutes at `depth = 10`; `82 → 541` at `depth = 1`), and post-own-cause `cascade_only_jobs` growth (`21.573% → 42.208%` at `depth = 10`) vs strict zero-own-cause on-time upstream-receipt waits (`4.549% → 0.629%`).
- **Not established:** Synthetic uniform arrival and receipt-delay distributions are software bottleneck characterization only — not empirical field telemetry, staffing prescriptions, or authorization to relax human review or close any `BG-001..015` gate.

### Stress-Fuzz 20-CLI Hygiene, Fail-Closed Lag Invariance, Expanded Engine Fuzzing & 20th CI Gate (`agy/stress-fuzz-gate20-hygiene-001`, 2026-12-29)

- **Established (agent-run; owner review pending):** Aligned `stress_fuzz_harness.py` with all 20 unpinned CLIs (`_redact_cli_error`, `_finalize_errors`, `USAGE_ERROR:` / `REPORT_WRITE_FAILED:` stderr diagnostics, atomic `check --out`, exclusive `run --out`, non-negative integer API validation), hardened `cli_hygiene.py` against control-split and `repr()`-escaped host-path username leaks on CLI stderr, enforced strict 4×4 grid fail-closed decoupled congestion lag invariance inside `evaluate_stress_report()` (`CONGESTION_LAG_SCALES × CONGESTION_CASCADE_DEPTHS` bijection, finite `[0, 100]` bounds, JSON-safe sanitization on tampered values, `congestion_sweep["lag_invariance_verified"]` hashed into `deterministic_results_sha256` and returning exit `1` on any missing/duplicate/malformed/divergent cell), and expanded `run_aux_fuzz()` using strictly public contracts (`private_imports=0`) to fuzz `review_triage` (`triage_checked`: 4-policy conservation, `audit_auto_cleared_count == 0`, `zero_future_peeking_causal_policy`, mandatory `policy_comparison`, non-empty self-diff identity, and exact-key antisymmetry), `staffing_envelope` (`staffing_checked`: exact 48-cell / 8-frontier counts, wait/non-auto-clear invariants, post-steady-state zero churn & non-degrading SLA, Graham-anomaly accounting, and minute-by-minute `verify_wait_times_against_audit`), and `explorer_report_verify` (`report_verify_checked`: bare/suffixed host-path, username, control-char, lone-surrogate, top-level & item-level `memoryview` display-name/leak checks, and over-cap `MAX_BUNDLE_BYTES` / `MAX_ARTIFACT_BYTES` parity vs `explorer_bundle_oracle` with zero leaks).
- Promoted `stress_fuzz_harness.py check` to the **20th CLI gate** (`stress-fuzz-harness`) in `repo_integrity_audit.py` and added `python -B stress_fuzz_harness.py check` to `.github/workflows/tests.yml` across Python `3.9`, `3.11`, `3.12`, and `3.13`.
- Verified offline: `py_compile`, `build_explorer.py --check` (`docs/index.html` `482,978` B byte-identical), `stress_fuzz_harness.py check` (`generator_version: "2"`) across Python `3.9`, `3.12`, and `3.13` (identical `det_sha256=00fe72c1382c3d76415f1e993a129002da4bcbaec844bf5f74e6bccfe73991b6`, `dag=100`, `aux=120` with `triage=6`, `staffing=6`, `verify=6`, `congestion=160` with `lag_inv=True`, `0` counterexamples, `< 10 s` across Python `3.9`–`3.13`), `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=90 files (0 violations) | private_imports=0 | node_eval=0 | cli_hygiene=0 | hygiene=0 violations`), `repo_integrity_audit.py check` (`cli_gates=20/20`), and unit test suites (`tests.test_stress_fuzz_harness` `7/7`, `tests.test_cli_hygiene` `23/23`, `tests.test_repo_integrity_audit` `18/18` on Python `3.12` + `tests.test_stress_fuzz_harness` on Python `3.9` and `3.13`). All `83/83` frozen files (`82/82` immutable + `strict_inputs.py`), `65/65` JSON files (`0` new JSON files), and `docs/index.html` (`482,978` B) stayed byte-identical.
- **Not established:** Passing the 20th CI gate and expanded synthetic differential fuzzing establishes offline software bookkeeping consistency only — never flight readiness, survey control, staffing validation, site approval, or closure of any `BG-001..015` gate; owner review remains pending.

### O(1)-Memory Host-Path Symmetry, 12th Offline Verified Schema (`synthetic-aerial-stress-fuzz/1`) & `v3` 3-Bundle Pipeline Stress-Fuzz (`agy/stress-fuzz-bundle-oracle-symmetry-001`, 2027-01-02)

- **Established (agent-run; owner review pending):** Preserving all `83/83` frozen files (`82/82` immutable + `strict_inputs.py`), all `65/65` canonical JSON files (`0` new JSON files), and `repo_ast_ratchets.py` byte-identical:
  - Simplified `cli_hygiene.LABELED_HOST_PATH_PATTERNS[2]` and JS `_R_HOST_PATS[2]` to O(1)-stack `REPEAT_ONE` (plus `(?<!/)` lookbehinds on JS POSIX host-path patterns) + O(n)-time, O(1)-memory iterative multi-word Windows username redaction (`_scan_cli_user_body()` / `_redact_cli_host_paths()` in Python and `_rRWU()` in JS, accepting both `/` and `\`), eliminating Wave 28's sole Low memory tradeoff.
  - Added `synthetic-aerial-stress-fuzz/1` as the **12th offline verified schema** (`11` report schemas + `synthetic-aerial-handoffs/1`) across `explorer_bundle_oracle.py`, `explorer_report_inspector.py` (`__all__` 41 -> 42), `explorer_report_verify.py` (`adversarial=7/7`, `schemas=11`), and Explorer v8 Section 10 (`explorer_inspector_engine.py`, `explorer_inspector_ui.py`, `build_explorer.py`), recomputing `deterministic_results_sha256` and verifying `lag_invariance_verified` and all 16 congestion regimes offline while regenerating `docs/index.html` at **`494,628` bytes** (`<= 495,000` B `< 500,000` B, `<style>` `14,607` B `< 15,000` B with `0` new CSS bytes, `sha256=95d63c6507b7bc63d0ee397405f6f72a790e4c1eb2ad1727f7eb79275e87dda5`).
  - Upgraded `stress_fuzz_harness.py` to `GENERATOR_VERSION = "3"` adding randomized 3-bundle `export -> verify -> self-identity & swap-antisymmetric diff -> 3-bundle reversal-antisymmetric telescoping series` pipeline fuzzing (`BUNDLE_PIPELINE_STRIDE = 120` at `(i + 1) % 120 == 0`; `export_bundle`, forward `diff_bundles(s0, s1)`, and forward `analyze_series` run cryptographic `replay=True`) and deep O(1)-memory `cli_hygiene`/privacy-pointer fuzzing. Verified Gate #20 `check` bit-identical across Python `3.9`, `3.12`, and `3.13` (`det_sha256=50d0365fc402b4c52783be7ac3d634a3814317a37c88d48d9633d85de512f280`, `0` counterexamples, `< 8 s`) and executed a full `v3` `100k`/`20k`/`50k` campaign on ephemeral 8-vCPU Colab CPU High-RAM (`2027-01-02T01:26:46Z`, `114.783 s`, `det_sha256=32c9a6bfa76d0b88b0e2d2ef55445033ab8907cb9f208eb081d5a2b30feba630`, `bundle_pipeline_checked=40` = `120` exported bundles, `cli_hygiene_deep_checked=20,000`, `0` counterexamples; full tables in [docs/colab-stress-fuzz-report.md](colab-stress-fuzz-report.md)), verified offline via `explorer_report_verify.py verify` (`OK | artifacts=1/1 | meta=1`) and dropped into `docs/index.html` Section 10 in offline headless Chromium (`0 px` overflow desktop light/dark & mobile dark, `0` console/page/network errors).
  - Verified `repo_integrity_audit.py static-check` & `check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=90 files (0 violations) | private_imports=0 | node_eval=0 | cli_hygiene=0 | hygiene=0 violations | cli_gates=20/20`) and multi-Python unit tests across Python `3.9`, `3.12`, and `3.13`.
- **Not established:** Passing `v3` 3-bundle pipeline fuzzing, O(1)-memory redaction symmetry, and 12-schema Explorer verification establishes offline software bookkeeping consistency only — never flight readiness, survey control, staffing validation, site approval, or closure of any `BG-001..015` gate; owner review remains pending.

## Frontier / not established

- **Flight, hardware, and physical operations:** No aircraft, drone, free-flyer, battery pack, ground control station, or robot is controlled, built, flown, or physically validated (`controls_flight: false`, `controls_robot: false`, `physical_flight_ready: false`, `physical_operation_authorized: false`).
- **Survey control, construction acceptance, and human gates:** No topographic survey control, coverage-gap localization, inspection sign-off, construction authorization, or specialist acceptance is performed. Every `BG-001` through `BG-015` quality gate remains `UNRESOLVED` (`resolves_human_gate: false`, `human_review_still_required: true`).
- **Real weather, RF, orbital, and site conditions:** Convective storm durations, crew S3 review times (`5..20 min/item`), 16-orbit LEO sunlit/eclipse windows, and farm/habitat targets are declared synthetic assumptions — not field measurements, meteorological forecasts, orbital ephemerides, or site approvals (`site_approved: false`, `sustainability: "not_assessed"`).
- **Human workload & ergonomics:** Queue depth and review-minute margins are arithmetic bookkeeping; they do not validate real operator cognitive load, fatigue, shift scheduling, or safety procedures.
- **Owner review:** All Wave B analyses and artifacts are agent-run; owner review remains pending.

## Update when evidence changes

Update this document whenever new evidence changes one of these boundaries. Record the date, exact command or procedure, software revision or branch, fixture identity, measured result, and limitations. Move an item into **Established** only when the cited result has actually been reproduced; otherwise keep it in **Frontier / not established** with the remaining gap. Never infer flight safety, survey control, gate closure, or operational readiness from offline software bookkeeping.

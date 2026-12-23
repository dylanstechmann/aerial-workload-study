# Additive offline self-verifying multi-artifact bundle exporter

An AI-assisted, agent-run, owner-review-pending additive pure-standard-library
module ([artifact_bundle_export.py](../artifact_bundle_export.py), Python
3.9–3.13 compatible) built strictly on unmodified frozen
[strict_inputs.py](../strict_inputs.py), frozen [audit.py](../audit.py), frozen
[review_decision.py](../review_decision.py),
[safe_outputs.py](../safe_outputs.py), [cli_hygiene.py](../cli_hygiene.py),
[queue_lifecycle.py](../queue_lifecycle.py),
[review_triage.py](../review_triage.py),
[staffing_envelope.py](../staffing_envelope.py), and
[artifact_bundle_verify.py](../artifact_bundle_verify.py). It leaves all **83
frozen files** (82 immutable files plus `strict_inputs.py`), all **65/65 JSON
files**, `docs/index.html`, `build_explorer.py`,
`explorer_report_inspector.py`, `artifact_bundle_verify.py`,
`queue_lifecycle.py`, `review_triage.py`, and `staffing_envelope.py`
byte-identical.

## Purpose & zero-edit drop-in contract

Generating a lineage-consistent multi-artifact bundle previously required
invoking up to six separate CLI commands manually and matching every handoff
SHA-256 and horizon across outputs. `artifact_bundle_export.py export` produces
a complete deterministic bundle in one offline command and automatically
self-verifies every written report via unmodified
`artifact_bundle_verify.verify_bundle(..., replay=True, check_generator_sha256=True)`
before returning success:

| Output filename in `--out-dir` | Schema | Included when | Engine |
| --- | --- | --- | --- |
| `01-strict-audit.json` | `synthetic-aerial-strict-audit/1` | Always | `queue_lifecycle.run_strict_audit_file(..., expected_sha256=handoffs_sha)` |
| `02-queue-lifecycle.json` | `synthetic-aerial-queue-lifecycle/1` | Always | `queue_lifecycle.analyze_document(...)` |
| `03-review-decision.json` | `synthetic-aerial-review-decision/1` | `--decision-job` + `--decision` (optional `--decision-as-of`) | `review_decision.build_review_decision(...)` |
| `04-review-triage.json` | `synthetic-aerial-review-triage/1` | Always | `review_triage.simulate_review_triage(...)` |
| `05-lifecycle-comparison.json` | `synthetic-aerial-lifecycle-comparison/1` | `--baseline PATH` | `review_triage.compare_handoff_documents(...)` |
| `06-staffing-envelope.json` | `synthetic-aerial-staffing-envelope/1` | Always | `staffing_envelope.sweep_document(...)` |
| Exact raw handoff JSON copy/copies | `synthetic-aerial-handoffs/1` | `--include-handoffs` | Exact raw bytes from primary (and baseline if content differs) |

> **Zero-edit drop-in contract:** `artifact_bundle_export.py` **never** writes
> its `synthetic-aerial-artifact-bundle-export/1` summary receipt inside
> `--out-dir`. The receipt is emitted only to stdout (`--json`) and/or to a
> separate `--receipt-out PATH` verified strictly outside `--out-dir` (checked
> lexically, case-insensitively, and via device/inode `samestat` for bind
> mounts). All files written into `--out-dir` (analytical reports plus any
> optional `--include-handoffs` copies) drop directly into Offline Audit
> Explorer v8 Section 10 (`docs/index.html`) — either alone or co-dropped with
> the external `--receipt-out` receipt (`synthetic-aerial-artifact-bundle-export/1`,
> which additionally renders the 10-check `self_verification` summary and verifies
> every co-dropped file's `(name, bytes, sha256, schema)` against the manifest) —
> with `VALID` and 5-of-5 checks `PASS`, while unmodified
> `artifact_bundle_verify.py verify` takes the `0*.json` analytical report files
> as positional arguments together with any copied handoff JSON via `--handoffs`
> / `--baseline` / `--candidate`, and
> [artifact_bundle_diff.py](../artifact_bundle_diff.py)
> ([docs/artifact-bundle-diff.md](artifact-bundle-diff.md)) strictly discovers,
> pre-verifies, and diffs any two exported `--out-dir` directories directly,
> while [artifact_bundle_series.py](../artifact_bundle_series.py)
> ([docs/artifact-bundle-series.md](artifact-bundle-series.md)) analyzes ordered
> campaigns of `2..16` exported bundles (via `--include-handoffs` or external
> `--handoffs-source PATH` files).

## Safety, preflight & TOCTOU guarantees

- **Early directory & receipt preflight (`safe_outputs.py`):** Before reading
  any input file or invoking any analytical engine, `--out-dir` is validated
  via `safe_outputs.preflight_empty_or_new_dir()` (using descriptor-based
  `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` + `os.scandir(fd)` on POSIX, rejecting non-empty
  directories, symlinks, symlinked or non-directory parents, lone UTF-16 surrogates,
  `..` after missing directories, FIFOs, and regular files without mutating disk). Optional
  `--receipt-out` is preflighted via `safe_outputs.preflight_exclusive_target()`
  (also rejecting lone UTF-16 surrogates before touching disk)
  and verified strictly non-overlapping with `--out-dir` across resolved paths,
  case-insensitive component matches, and device/inode `samestat` bind-mount
  identity (neither path may lie inside or equal the other), with all bounded
  errors finalized via two-pass `cli_hygiene.finalize_redacted_errors()` and all
  stderr diagnostics sanitized via `cli_hygiene.redact_cli_text()`.
- **Double-read TOCTOU closure:** `handoffs_path` is first read and hashed
  strictly via `queue_lifecycle.read_handoffs_file()`; `01-strict-audit.json`
  then passes `expected_sha256=handoffs_sha` into
  `queue_lifecycle.run_strict_audit_file()`, rejecting any file swap before
  anything is written.
- **Collision-free `--include-handoffs` naming:** When `--include-handoffs` is
  set, exact raw input bytes are copied cleanly without colliding
  (case-insensitively) with reserved `01-..06-*.json` report filenames
  (disambiguating `handoffs-<name>` or `baseline-<name>` when `--baseline` and
  primary handoffs share a basename, and omitting duplicate copies when
  baseline and candidate bytes are identical so Explorer v8 Section 10 binds
  primary/baseline/candidate cleanly without duplicate-match conflicts).
- **Safe defaults & explicit bounds (`--horizon 1..10080`):** `--horizon`
  requires an integer in `1..10080` upfront before any I/O. When `--shift`,
  `--envelope-shift-starts`, or `--envelope-shift-durations` are omitted,
  deterministic defaults are derived from `doc_steady` and clamped cleanly so
  shift starts lie in `0..horizon-1`, durations in `1..horizon`, and shift
  windows within `0..horizon` (or `0..10080`, including clamping default
  durations against explicit `--envelope-shift-starts`),
  `options.envelope_policies` is canonicalized to `review_triage.POLICIES`
  order, and default queue-lifecycle latency deltas filter cleanly to stay
  within `0..10080`.
- **Byte caps, exclusive writes & full rollback:** Every artifact is checked
  against `MAX_ARTIFACT_BYTES` (`4 MiB`), the full bundle against
  `MAX_BUNDLE_BYTES` (`16 MiB`), and receipts/check reports against
  `MAX_EXPORT_RECEIPT_BYTES` / `MAX_CHECK_OUTPUT_BYTES` (`262,144` bytes)
  uniformly on both stdout and file outputs. Files are written exclusively via
  `safe_outputs.write_exclusive_new_bytes()`. If any file write, post-write
  self-verification, receipt byte-cap check, or `--receipt-out` write fails,
  all newly written files AND all newly created directories (including nested
  `--create-parents` ancestors, while preserving any pre-existing empty
  `--out-dir`) are rolled back cleanly before exiting non-zero.
- **Mandatory self-verification with fail-closed cleanup:** Immediately after
  writing `--out-dir`, `export_bundle()` invokes
  `artifact_bundle_verify.verify_bundle(..., replay=True, check_generator_sha256=True)`
  over the written files (passing the copied handoff files inside `--out-dir`
  when `--include-handoffs` is set). If any check fails, newly written files
  and newly created directories (including nested `--create-parents` ancestors,
  validated via `os.lstat` so rollback never traverses symlinks, while
  preserving any pre-existing empty `--out-dir`) are cleaned up and the command
  exits non-zero without writing `--receipt-out`.
- **Float-free, host-path-free outputs:** Both
  `synthetic-aerial-artifact-bundle-export/1` and
  `synthetic-aerial-artifact-bundle-export-check/1` are 100% float-free
  canonical JSON carrying all 9 `cli_hygiene.FAIL_CLOSED_FLAGS`,
  `authorizes: []`, and `bg_gates_status: "BG-001..015 UNRESOLVED"`. CLI usage
  errors and stderr diagnostics redact host workspace/user paths via
  `cli_hygiene.RedactingArgumentParser` and `cli_hygiene.redact_host_paths()`.

## Self-verification gate (`check` — 7 checks)

`artifact_bundle_export.py check`
(`synthetic-aerial-artifact-bundle-export-check/1`) is wired as the **16th CLI
gate** (`artifact-bundle-export`) in
[repo_integrity_audit.py](../repo_integrity_audit.py) and in
[.github/workflows/tests.yml](../.github/workflows/tests.yml). It verifies:

1. `strict_regular_file` & `no_symlink_parent` across self-hash and all 7 pinned inputs.
2. `pinned_inputs`: exact byte count and SHA-256 across the 7 pinned files shared with `artifact_bundle_verify.py`.
3. `canonical_bundle_export_and_verify`: exports full 6-report + `--include-handoffs` bundles (`handoffs-with-dependencies.json` vs `--baseline handoffs.json`, `--decision-job`) and a default 4-report bundle (`handoffs-with-delayed-evidence.json`) inside `.resolve()`d temporary directories, confirming complete file sets and `verify_bundle(..., replay=True, check_generator_sha256=True)` `valid: true`.
4. `adversarial_unsafe_output_rejection`: verifies all 4 built-in adversarial cases fail closed (non-empty `--out-dir`, symlinked `--out-dir`, `--receipt-out` inside `--out-dir`, mismatched `--expect-handoffs-sha256`).
5. `determinism`: verifies exact byte-for-byte identity across every exported file and export receipt across two independent runs.
6. `fail_closed_and_hygiene`: verifies 100% float-free JSON, zero host-path leaks, zero forbidden privacy keys, `authorizes: []`, `bg_gates_status: "BG-001..015 UNRESOLVED"`, and all 9 fail-closed flags.

## CLI usage & exit codes

```bash
# Minimal default 4-report bundle (self-verified via --replay --check-generator-sha256)
python3 -B artifact_bundle_export.py export handoffs-with-delayed-evidence.json \
  --out-dir /tmp/delayed-bundle

# Full 6-report + raw handoffs drop-in bundle for Explorer v8 Section 10
python3 -B artifact_bundle_export.py export handoffs-with-dependencies.json \
  --out-dir /tmp/full-bundle \
  --baseline handoffs.json \
  --as-of 55 --compare-from 46 \
  --shift shift-01=55:75 --triage-policy root_cause_first \
  --envelope-shift-starts 55 --envelope-shift-durations 20,30 \
  --envelope-review-minutes 10 --envelope-sla-max-wait 20 \
  --decision-job bw-016-restoration-photos \
  --decision acknowledged_in_simulation --decision-as-of 55 \
  --include-handoffs \
  --receipt-out /tmp/full-bundle-export-receipt.json --json

# Independently verify the exported reports with unmodified artifact_bundle_verify.py
# (pass the 0*.json reports positionally and any copied handoff JSON via --handoffs/--baseline/--candidate)
python3 -B artifact_bundle_verify.py verify /tmp/full-bundle/0*.json \
  --handoffs /tmp/full-bundle/handoffs-with-dependencies.json \
  --baseline /tmp/full-bundle/handoffs.json \
  --candidate /tmp/full-bundle/handoffs-with-dependencies.json \
  --replay --check-generator-sha256

# Repository self-verification gate (16th CLI gate)
python3 -B artifact_bundle_export.py check
python3 -B artifact_bundle_export.py check --json --out /tmp/bundle-export-check.json
```

- **Exit codes:**
  - `0`: bundle exported and self-verified (`valid: true`), or `check` passed.
  - `1`: validation failure on clean I/O (invalid handoffs JSON, SHA-256 mismatch, unknown `--decision-job`, analytical invariant breach, or self-verification failure).
  - `2`: invalid CLI usage/pairings or `--receipt-out` overlapping `--out-dir` (`USAGE_ERROR`), unsafe input/output filesystem I/O such as non-empty or symlinked `--out-dir` or `--receipt-out` write I/O failures (`UNSAFE_IO`), or bundle/artifact/receipt output byte-cap breaches (`REPORT_WRITE_FAILED`).

## Non-claims

- Strictly synthetic offline software bookkeeping only. Exporting and
  self-verifying a bundle proves deterministic execution and SHA-256 lineage
  consistency on declared synthetic JSON files; it never flies hardware,
  establishes survey control, approves any site, authorizes staffing schedules,
  auto-clears unconfirmed or overdue jobs, or resolves any `BG-001..015` human
  gate.
- Owner review remains pending.

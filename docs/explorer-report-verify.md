# Standalone offline Explorer meta-report & co-drop verifier

An AI-assisted, agent-run, owner-review-pending additive pure-standard-library
CLI ([explorer_report_verify.py](../explorer_report_verify.py), Python
3.9–3.13 compatible) sitting above both
[explorer_bundle_oracle.py](../explorer_bundle_oracle.py) and
[artifact_bundle_verify.py](../artifact_bundle_verify.py) (via its public
`validate_analytical_artifact()` dispatcher). It leaves all **83 frozen files**
(82 immutable files plus `strict_inputs.py`) and all **65/65 JSON files** 100%
byte-identical, with `cross_module_private_import_count == 0` and zero circular
imports, and pairs directly with Offline Audit Explorer v8 Section 10's
local-only `Blob` JSON downloads (`docs/index.html`, `494,628` bytes
`<= 495,000` B `< 500,000` B via extended lossless `DATA` packing +
`unpackExplorerData()`,
`sha256=95d63c6507b7bc63d0ee397405f6f72a790e4c1eb2ad1727f7eb79275e87dda5`).

## Purpose & architecture

While `artifact_bundle_verify.py` verifies the 7 analytical schemas (with
optional cryptographic `--replay`) and `explorer_bundle_oracle.py` validates
meta-reports (`bundle-export/1`, `bundle-diff/1`, `bundle-series/1`,
`synthetic-aerial-stress-fuzz/1`) plus shallow analytical co-drop headers
without circular imports, `explorer_report_verify.py` provides a **single
standalone offline CLI** to verify exported meta-reports, stress-fuzz reports,
and mixed directories of meta-reports + analytical reports + raw
`synthetic-aerial-handoffs/1` logs on disk at **full analytical depth**
(covering all **12 offline verified schemas**: `11` report schemas +
`synthetic-aerial-handoffs/1`):

1. **Single-read zero-TOCTOU strict I/O:**
   - Accepts `1..32` positional paths (regular `.json` files and/or directories
     of exported `.json` files) plus optional repeatable `--handoffs FILE`,
     `--baseline FILE`, `--candidate FILE`, and `--expect-handoffs-sha256 HEX`.
   - Preflights `--out` **before** reading any input via
     `safe_outputs.preflight_exclusive_target()` and
     `safe_outputs.preflight_target_outside_dirs()` (writing via
     `safe_outputs.write_exclusive_new_bytes()`, default `2 MiB` cap, hard cap
     `8 MiB`; `check --out` uses `preflight_atomic_target(create_parents=True)`
     and `write_atomic_bytes()`).
   - Scans directories fail-closed via shared
     [strict_dir_inputs.py](../strict_dir_inputs.py) (`inspect_or_scan_regular_json_dir()`,
     `validate_regular_file_path()`, `inspect_strict_path()`,
     `inspect_strict_path_stat()`, `open_and_scan_regular_json_dir()`,
     `scan_regular_json_dir()`, `safe_display_name()`), enforcing POSIX
     `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`, `os.fstat`/`os.path.samestat`,
     `os.scandir(fd)`, and dual ancestor `os.lstat` checks, rejecting symlinks,
     symlinked parents, subdirectories, FIFOs/devices, non-UTF-8
     `surrogateescape` filenames, stray non-`.json` files, duplicate basenames,
     `> 32` report artifacts (`MAX_ARTIFACTS`), and `> 16 MiB` cumulative bytes
     (`MAX_BUNDLE_BYTES`), and finalizes bounded errors through
     `cli_hygiene.finalize_redacted_errors()`.
   - Reads every file **exactly once** via frozen
     `strict_inputs.read_regular_file()`. Validates every discovered or explicit
     `synthetic-aerial-handoffs/1` file via `strict_inputs.parse_strict_json()`
     + `audit.validate_document()` (bounded to `MAX_HANDOFFS_BYTES = 1,000,000`)
     and scans for privacy keys and host-path leaks.
2. **Meta-report & co-drop lineage verification (`explorer_bundle_oracle`):**
   - Delegates meta-report schema/conservation checks and cross-file SHA-256
     co-drop matching (export-manifest exact file verification, `bundle-diff/1`
     `before`/`after` side intersection, and `bundle-series/1` slot intersection
     plus verbatim `step`/`net` transition matching) to hardened
     `explorer_bundle_oracle.verify_v8_bundle_bytes()` (which enforces core
     cumulative `<= 16 MiB` `MAX_BUNDLE_BYTES` rejection and
     `<= 32` `MAX_HANDOFFS_SOURCES` bounds before display-name formatting,
     hashing, or parsing via deduplicated
     `explorer_bundle_oracle.compute_bundle_total_bytes()`, dual-pipeline
     bare-host/UNC/WSL/surrogate/control-char display-name parity via shared
     `cli_hygiene.safe_display_basename()` matching `strict_dir_inputs.safe_display_name()`
     and JS `_rSafeDisplayName()`, and two-pass surrogate-safe
     `cli_hygiene.finalize_redacted_errors()`).
   - **Deduplicated `summary.total_bytes`, `MAX_EXACT_BYTES_FORMAT`, & cap-abort lineage:**
     In-memory `verify_report_bundle_bytes()` accounts `summary.total_bytes` via
     `explorer_bundle_oracle.compute_bundle_total_bytes()`, deduplicating
     `(sha256, bytes)` pairs across `handoff_files` and scalar
     `handoffs_*`/`baseline_*`/`candidate_*` roles so co-dropped compare bundles
     are never double-counted, clamping per-entry contributions and saturating
     `summary.total_bytes` at `explorer_bundle_oracle.MAX_EXACT_BYTES_FORMAT`
     (`10**18`; formatting oversized cap errors as `">16777216 bytes"` to avoid
     Python 3.11+ `int_max_str_digits` errors), stopping early once
     `MAX_BUNDLE_BYTES` is exceeded, emitting an empty lineage (`null`/`None`
     scalars, `0` counts, empty `comparison_links`) matching Oracle `empty_lin`
     and JS `emptyLin` on cumulative-cap abort, and avoiding
     duplicate generic cap errors when `verify_report_paths()` already recorded
     a `MAX_BUNDLE_BYTES` breach during single-read I/O.
3. **Full-depth analytical co-drop delegation (no shallow gap):**
   - For every co-dropped analytical artifact (`rec["schema"] in ANALYTICAL_SCHEMAS`),
     invokes public `artifact_bundle_verify.validate_analytical_artifact()`,
     merging `schema_errs` and `cons_errs` into the bounded error ledger,
     updating `checks["schema_and_fail_closed"]` /
     `checks["internal_conservation"]` (marking `internal_conservation`
     `not_evaluated` when deep schema checks fail with zero conservation
     errors), flipping `rec["valid"] = False` on any deep failure, counting
     `summary.deep_analytical_verified_count`, and stripping raw `parsed`
     payloads before emitting report JSON.
4. **Non-replay boundary (`replay_hint`):**
   - Matches Offline Audit Explorer Section 10's read-only non-replay boundary:
     never re-runs analytical engines, and emits a deterministic `replay_hint`
     listing the matching `artifact_bundle_{verify,diff,series}.py --replay`
     commands (including exact `--before-dir` / `--after-dir` flags for
     `bundle-diff/1`) and `python3 -B stress_fuzz_harness.py check` for
     `synthetic-aerial-stress-fuzz/1` reports.
   - Section 10 (`#inspectorReceiptHint` and `#inspectorReplayHint`) emits
     matching `python3 -B explorer_report_verify.py verify <safe-file> [--handoffs <safe-handoffs>] --json`
     CLI commands (with DOM-only 1-click `Copy CLI` buttons) alongside offline
     `Blob` JSON downloads (`#inspectorDownloadReceiptBtn` and fail-closed
     `#inspectorBundleDownloadBtn`) so downloaded `local-inspector-receipt.json`
     receipts and `synthetic-preview-{export,diff,series}.json` artifacts
     round-trip cleanly into `explorer_report_verify.py verify --json` and back
     into Section 10.

## Schemas, checks & exit codes

- `verify` report schema: `synthetic-aerial-explorer-report-verify/1`
  - 7 checks (`VERIFY_CHECK_KEYS`): `strict_regular_file`, `no_symlink_parent`,
    `strict_json`, `schema_and_fail_closed`, `hygiene_and_privacy`,
    `internal_conservation`, `lineage_consistency`.
  - 100% float-free, host-path-redacted canonical JSON (`sort_keys=True`,
    2-space indent, `allow_nan=False`, trailing LF) carrying all 9
    `cli_hygiene.FAIL_CLOSED_FLAGS`, `authorizes: []`, and
    `bg_gates_status: "BG-001..015 UNRESOLVED"`.
- `check` self-verification report schema:
  `synthetic-aerial-explorer-report-verify-check/1`
  - 5 checks (`SELF_CHECK_KEYS`): `pinned_inputs` (7 pins from
    `artifact_bundle_verify.PINNED_CHECK_FILES`),
    `meta_and_codrop_verification` (standalone export/diff/series +
    directory/receipt co-drop + diff/series transition co-drop),
    `deep_analytical_delegation` (proving an inner `04-review-triage.json`
    conservation tamper missed by raw `explorer_bundle_oracle` is caught by
    `explorer_report_verify`), `adversarial_rejections` (`7/7`: symlink,
    symlinked-parent/FIFO, `--out` overlap, host-path leak, float in
    meta-report, oversize > cap, and tampered `synthetic-aerial-stress-fuzz/1`
    `deterministic_results_sha256` rejection), and
    `determinism_and_safety` (double-run byte-identical canonical JSON, zero
    floats, zero host paths, all 9 fail-closed governance flags).
- Exit codes:
  - `0`: verification / self-check passed (`valid: true`).
  - `1`: validation, schema, hygiene, conservation, or lineage failure
    (`valid: false`, `unsafe_io: false`).
  - `2`: CLI usage error (`USAGE_ERROR`), unsafe filesystem/JSON I/O
    (`unsafe_io: true`), or `--out` / output-cap failure
    (`REPORT_WRITE_FAILED`).

## CLI usage

```bash
python3 -B explorer_report_verify.py verify /tmp/aerial-bundle /tmp/receipt.json
python3 -B explorer_report_verify.py verify /tmp/diff.json /tmp/series.json --json
python3 -B explorer_report_verify.py verify /tmp/receipt.json --handoffs handoffs-with-dependencies.json --baseline handoffs.json
python3 -B explorer_report_verify.py check
python3 -B explorer_report_verify.py check --json --out /tmp/explorer-report-verify-check.json
```

Wired as the **19th CLI gate** (`explorer-report-verify`) in
`repo_integrity_audit.py` and `.github/workflows/tests.yml`.
`tests/test_explorer_report_verify.py` additionally runs a 3-way check-by-check
parity suite (via `tests/_node_harness.py`, zero `node -e` calls) verifying
exact verdict and check-by-check equality across in-page JS
`verifyReportBundle()`, Python `explorer_bundle_oracle.verify_v8_bundle_bytes()`,
and the `explorer_report_verify.py verify --json` CLI subprocess across all 3
Section 10 synthetic previews (standalone, handoff-co-dropped, and tampered),
real multi-file bundles (`bundle-export/1`, `bundle-diff/1`, `bundle-series/1`),
and the intentional deep-delegation boundary (inner analytical conservation
tamper caught identically by JS and CLI where raw shallow Oracle passes).

## Non-claims

- Strictly synthetic offline software bookkeeping only. Passing
  `explorer_report_verify.py` does not fly hardware, establish survey control,
  approve any site, authorize staffing, resolve any `BG-001..015` gate, or
  substitute for human review.
- Owner review remains pending.

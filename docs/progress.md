# Progress log

## 2026-12-23 — Repo-wide UTF-16 surrogate crash fix, shared `strict_dir_inputs.py`, 3-way JS↔Oracle↔CLI parity & Wave 19 R3 minors (`agy/strict-dir-inputs-3way-parity-001`, Wave 20 Part B)

### Plan

1. Create Wave 20 Part B branch `agy/strict-dir-inputs-3way-parity-001` stacked on `agy/explorer-report-verify-cli-001` (`57f8ffe`), keeping `origin/main` untouched and preserving all 83 frozen files (82 immutable + `strict_inputs.py`), all 65/65 canonical JSON files, `explorer_bundle_oracle.py`, `docs/index.html` (`567,553` B, `sha256=eea3548b...`), and all 19/19 CLI gates 100% untouched.
2. Fix the live `UnicodeEncodeError` surrogate crash at its root in `cli_hygiene.py`: add public `has_surrogates()`, `sanitize_surrogates()`, and two-pass `finalize_redacted_errors()`, fail closed on lone UTF-16 surrogates in `validate_input_name()`, and harden `dedupe_and_bound_errors_with_flag()` and `sanitize_terminal_text()`.
3. Add pure-stdlib `strict_dir_inputs.py` (importing only stdlib + frozen `strict_inputs` + `cli_hygiene`, zero circular imports, `cross_module_private_import_count == 0`) consolidating `StrictDirInputError`, `safe_display_name()`, dual-chain ancestor `os.lstat` `validate_regular_file_path()` & `inspect_strict_path()`, and POSIX `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` + `fstat`/`samestat` + `os.scandir(fd)` `scan_regular_json_dir()`; refactor `artifact_bundle_verify.py`, `artifact_bundle_diff.py`, `artifact_bundle_series.py`, and `explorer_report_verify.py` onto it; and close Wave 19 R3 minors `M-R3-1` & `M-R3-2`.
4. Add unit tests (`tests/test_strict_dir_inputs.py`, `tests/test_cli_hygiene.py`), non-UTF-8 `surrogateescape` regression tests in `tests/test_artifact_bundle_{diff,series}.py`, a 3-way JS Section 10 ↔ `explorer_bundle_oracle` ↔ `explorer_report_verify.py` CLI check-by-check parity suite in `tests/test_explorer_report_verify.py` (via `tests/_node_harness.py`, `0` `node -e` calls), sync docs, and verify across Python `3.9`, `3.11`, `3.12`, and `3.13` plus Node `v24.18.1`.

### Result

- Fixed the repo-wide lone UTF-16 surrogate crash in `cli_hygiene.py` (`has_surrogates()`, `sanitize_surrogates()`, surrogate-rejecting `validate_input_name()`, surrogate-safe `dedupe_and_bound_errors_with_flag()` and `sanitize_terminal_text()`, plus two-pass `finalize_redacted_errors()` redacting raw text before escaping surrogates across both default and custom/stubborn redactors, rejecting `bytes`/`bytearray`/`memoryview` `extra_roots`, and validating bounds upfront; `tests/test_cli_hygiene.py` `21/21`).
- Added pure-stdlib `strict_dir_inputs.py` (`506` lines; `tests/test_strict_dir_inputs.py` `11/11`, including single-walk `open_and_scan_regular_json_dir()`, `inspect_or_scan_regular_json_dir()`, `inspect_strict_path_stat()`, full ancestor validation on `scan_regular_json_dir(..., expected_stat=...)`, `O_NONBLOCK`, `.`/`..`/`bundle/.`/`sym/.`/`sym/..` handling, and Windows `C:`/`C:.`/`C:..`/`C:\` guards) and migrated `artifact_bundle_verify.py`, `artifact_bundle_diff.py`, `artifact_bundle_series.py`, and `explorer_report_verify.py` onto `strict_dir_inputs` and `cli_hygiene.finalize_redacted_errors()`, deleting `~760` duplicated lines across the 4 CLIs (net `-138` runtime LOC across the 6 runtime files) while adding non-UTF-8 `surrogateescape` and dot/symlink regression tests to `tests/test_artifact_bundle_diff.py` (`12/12`) and `tests/test_artifact_bundle_series.py` (`14/14`).
- Closed Wave 19 R3 minors `M-R3-1` (OS-/locale-independent `"bad\udcff.json"` / `"h\udcff.json"` literals) and `M-R3-2` (`len(handoffs_paths) > MAX_HANDOFFS_SOURCES` checked before `list()` materialization, verified with a `10**9` lazy `Sequence`), and added the 3-way JS Section 10 ↔ `explorer_bundle_oracle` ↔ `explorer_report_verify.py` CLI check-by-check parity suite (all 3 previews standalone/co-dropped/tampered with explicit failing-check assertions, real multi-file bundles, and the deep-delegation boundary) in `tests/test_explorer_report_verify.py` (`25/25`, `0` `node -e` calls repo-wide).
- Synced `README.md`, `AGENTS.md`, `docs/repo-integrity-audit.md`, `docs/explorer-report-verify.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
- Verified `py_compile`, `build_explorer.py --check`, `artifact_bundle_{verify,export,diff,series}.py check`, `explorer_report_verify.py check`, `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=78 files (0 violations) | private_imports=0 | hygiene=0 violations`), and **667/667 unit tests** (`unittest discover -q`, `2` Windows-only skips on Linux) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus `repo_integrity_audit.py check` (`cli_gates=19/19`) and targeted verbose suite (`94/94`) on Python `3.12.16`. All 83 frozen files, 65/65 JSONs, `explorer_bundle_oracle.py`, and `docs/index.html` (`567,553` B, `sha256=eea3548be9aa2b99fe1cba5435bf46ce6e3e91959f6c08681e2932f722b37773`) stayed 100% byte-identical.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-23 — Standalone `explorer_report_verify.py` (19th CLI gate), public `validate_analytical_artifact()` & Wave 18 R3 `compact_css()` minors (`agy/explorer-report-verify-cli-001`, Wave 19 Part B)

### Plan

1. Create Wave 19 Part B branch `agy/explorer-report-verify-cli-001` stacked on `agy/explorer-compaction-sample-previews-001` (`b2f8add`), keeping `origin/main` untouched and preserving all 83 frozen files (82 immutable + `strict_inputs.py`), all 65/65 canonical JSON files, `explorer_bundle_oracle.py`, and `docs/index.html` (`567,553` B, `sha256=eea3548b...`) 100% byte-identically.
2. Promote public `validate_analytical_artifact(art, *, label="artifact")` on `artifact_bundle_verify.py` and wire `verify_bundle()` to call it as a single source of truth (keeping all 7 internal `_validate_*` helpers untouched and `cross_module_private_import_count == 0`).
3. Add standalone pure-stdlib `explorer_report_verify.py` (`verify` and `check` subcommands, `synthetic-aerial-explorer-report-verify/1`, `synthetic-aerial-explorer-report-verify-check/1`, 100% float-free JSON) combining single-read zero-TOCTOU strict file/directory I/O, unmodified `explorer_bundle_oracle.verify_v8_bundle_bytes()`, full-depth analytical co-drop delegation via `validate_analytical_artifact()`, raw `parsed` payload stripping, and deterministic non-replay `replay_hint` commands.
4. Close both Wave 18 R3 `compact_css()` minors (`M-1` bare hex escape double-space in both `CMT` & `WS` branches; `M-2` `@`/`#` comment space before `URL` token) in `explorer_report_inspector.py` + `test_explorer.py` while keeping `docs/index.html` byte-identical; wire `explorer-report-verify` as the 19th CLI gate across `repo_integrity_audit.py`, `cli_hygiene.py`, `.github/workflows/tests.yml`, tests, and docs; and verify across Python `3.9`, `3.11`, `3.12`, and `3.13` plus Node `v24.18.1`.

### Result

- Promoted public `artifact_bundle_verify.validate_analytical_artifact()` and wired `verify_bundle()` through it (`tests/test_artifact_bundle_verify.py` `18/18`, `cross_module_private_import_count == 0`).
- Closed both Wave 18 R3 `compact_css()` minors (`M-1` `_is_bare_hex_escape()` in both `CMT` and `WS` branches; `M-2` `nk in ("ESC", "URL")` for `@`/`#` comments before unquoted `url(...)`) in `explorer_report_inspector.py` + `test_explorer.py` (`35/35`), with `build_explorer.py --check` confirming `docs/index.html` stayed 100% byte-identical (`567,553` bytes, `sha256=eea3548be9aa2b99fe1cba5435bf46ce6e3e91959f6c08681e2932f722b37773`).
- Added standalone pure-stdlib `explorer_report_verify.py` (`verify` + `check`, 7 verify checks, 5 self-check keys, single-read zero-TOCTOU file/directory I/O, full-depth analytical co-drop delegation, deterministic `replay_hint`, all 9 `FAIL_CLOSED_FLAGS`, `authorizes: []`, `bg_gates_status: "BG-001..015 UNRESOLVED"`, zero floats, zero host paths), comprehensive test suite `tests/test_explorer_report_verify.py` (`21/21`, including single-read spy, deep analytical tamper proof, adversarial directory/symlink/FIFO/overlap/redaction/cap/surrogate/post-truncation/input-validation coverage, and Section 10 synthetic preview CLI parity via `tests/_node_harness.py`), and `docs/explorer-report-verify.md`.
- Wired `("explorer-report-verify", "explorer_report_verify.py", ("check",))` as the **19th CLI gate** across `repo_integrity_audit.py`, `cli_hygiene.py`, `.github/workflows/tests.yml` (including `tests/test_explorer_report_verify.py` in `explorer-parity`), `tests/test_repo_integrity_audit.py` (`11/11`), `tests/test_cli_hygiene.py` (`15/15`), and `tests/test_safe_outputs.py` (`27/27`), and synced `README.md`, `AGENTS.md`, `docs/repo-integrity-audit.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
- Verified `py_compile`, `build_explorer.py --check`, `artifact_bundle_{verify,export,diff,series}.py check`, `explorer_report_verify.py check`, and `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=76 files (0 violations) | private_imports=0 | hygiene=0 violations`) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus `repo_integrity_audit.py check` (`cli_gates=19/19`), targeted verbose suite (`109/109`), and **643/643 unit tests** (`unittest discover -q`, `2` Windows-only skips on Linux) on Python `3.12.16` (`0` `node -e` calls repo-wide).
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-23 — Explorer CSS/HTML compaction, 1-click Section 10 synthetic sample previews & Wave 17 R5 M-1 AST ratchet coverage (`agy/explorer-compaction-sample-previews-001`, Wave 18 Part B)

### Plan

1. Create Wave 18 Part B branch `agy/explorer-compaction-sample-previews-001` stacked on `agy/public-contracts-ast-ratchet-001` (`174a029`), keeping `origin/main` untouched and preserving all 83 frozen files (82 immutable + `strict_inputs.py`), all 65/65 canonical JSON files, `repo_integrity_audit.py`, and `.github/workflows/tests.yml` 100% byte-identically.
2. Implement and export pure-stdlib `compact_css()` and `compact_html()` in `explorer_report_inspector.py` (public contracts, `private_imports=0`), wire them (plus pre-engine `compact_js()`) into `build_explorer.py`, add positive/negative compaction unit tests, and update the 5 raw CSS/HTML formatting assertions in `test_explorer.py`.
3. Add 1-click client-side JS-synthesized Section 10 sample previews (`#inspectorPreviewExportBtn`, `#inspectorPreviewDiffBtn`, `#inspectorPreviewSeriesBtn`) and high-contrast `#inspectorPreviewBanner` (`SYNTHETIC IN-BROWSER PREVIEW`) using pure-JS `sha256Hex()` + embedded `DATA.fixtures`, verify all 3 payloads against both JS `verifyReportBundle()` and Python `explorer_bundle_oracle.verify_v8_bundle_bytes()` via `tests/_node_harness.py`, and regenerate deterministic `docs/index.html` strictly smaller than Wave 17's `568,892` B baseline (and comfortably under `575,000` B).
4. Close Wave 17 R5 Minor M-1 in `tests/test_repo_integrity_audit.py` (4 AST ratchet test cases, zero edits to `repo_integrity_audit.py`), sync docs, and verify across Python `3.9`, `3.11`, `3.12`, and `3.13`, Node `v24.18.1`, and headless Chromium.

### Result

- Added and exported `compact_css()` and `compact_html()` in `explorer_report_inspector.py` and wired them into `build_explorer.py` (`render_explorer_html()`), reclaiming `10,929` raw bytes (`<style>` `15,720 -> 13,145 B`, HTML `-8,354 B`; `568,892 -> 557,963 B` prior to adding previews) with `0` private-import violations and `0` offline-HTML audit violations.
- Added Section 10 1-click synthetic sample previews (`Preview Export Receipt`, `Preview 2-Bundle Diff`, `Preview 3-Bundle Series`) via deterministic `buildSyntheticSamplePreview()` inside `BEGIN_AUDIT_ENGINE`, routed through `inspectSingleBytes()` with `readSeq += 1` cancellation, `activeBundleState.isSyntheticPreview` cross-link isolation, and `#inspectorPreviewBanner` (`role="status"`, `hidden` by default, auto-cleared on real file drop/select, Validate click, handoff template load, and `Clear Local Data -> IDLE`).
- Regenerated deterministic `docs/index.html` (`567,553` bytes, net `-1,339` B smaller than Wave 17 `568,892` B and `-7,447` B below the `575,000` B cap; `sha256=eea3548be9aa2b99fe1cba5435bf46ce6e3e91959f6c08681e2932f722b37773`).
- Added compaction unit tests and Node-vs-Python parity coverage in `test_explorer.py` (`35/35`, `0` `node -e` calls repo-wide), closed Wave 17 R5 M-1 in `tests/test_repo_integrity_audit.py` (`11/11`, zero changes to `repo_integrity_audit.py`), verified offline headless Chromium E2E across `1280x900` desktop and `390x844` mobile in light and dark themes (`0 px` overflow, `0` console/page/network errors), and synced `README.md`, `AGENTS.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
- Verified `py_compile`, `build_explorer.py --check`, `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`, `artifact_bundle_diff.py check`, `artifact_bundle_series.py check`, and `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=74 files (0 violations) | private_imports=0 | hygiene=0 violations`) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus `repo_integrity_audit.py check` (`cli_gates=18/18`), verbose `test_explorer` (`35/35`) + `tests/test_repo_integrity_audit.py` (`11/11`), and **621/621 unit tests** (`unittest discover -q` on Python `3.12.16`).
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-23 — zero cross-module private accesses (`35 -> 0`), permanent AST ratchet & `explorer_bundle_oracle.py` split (`agy/public-contracts-ast-ratchet-001`, Wave 17 Part B)

### Plan

1. Create Wave 17 Part B branch `agy/public-contracts-ast-ratchet-001` stacked on `agy/explorer-v8-series-inspector-001` (`79717ba`), keeping `origin/main` untouched and preserving all 83 frozen files (82 immutable + `strict_inputs.py`), all 65/65 canonical JSON files, and `docs/index.html` (`568,892` B) 100% byte-identically.
2. Eliminate all 35 cross-module private `_` accesses across the 21 unpinned non-test Python modules by adding `cli_hygiene.redact_cli_text()` and `safe_outputs.{format_safe_output_error, write_json_out}()`, promoting all 6 non-settlement privately-accessed symbols (with `_`-prefixed backward-compatibility aliases), and consolidating duplicated settlement CLI redaction and atomic JSON write helpers across the 5 unpinned settlement CLIs.
3. Add a permanent scope-aware static AST ratchet (`audit_cross_module_private_imports()`) in `repo_integrity_audit.py` integrated into `hygiene_and_privacy` (preserving `STATIC_CHECK_KEYS` / `FULL_CHECK_KEYS`), exposing `summary["cross_module_private_import_count"] == 0` and surfacing `private_imports=0` in `static-check` summary output.
4. Extract the pure-stdlib Python v8 reference oracle (`verify_v8_bundle_bytes()`, aliased as `verify_v7_bundle_bytes` and `verify_v6_bundle_bytes`) from `explorer_report_inspector.py` into `explorer_bundle_oracle.py` (stdlib + `cli_hygiene` + `strict_inputs` only, zero circular imports), close the Wave 16 R3 minor assertion in `test_explorer.py`, sync docs, and verify across Python `3.9`, `3.11`, `3.12`, and `3.13` plus Node `v24.18.1`.

### Result

- Eliminated all **35** cross-module private `_` accesses (`35 -> 0`): added `cli_hygiene.redact_cli_text()` (`tests/test_cli_hygiene.py` `15/15`) and `safe_outputs.{format_safe_output_error, write_json_out}()` preserving explicit `symlink` and `non-regular` FIFO diagnostics (`tests/test_safe_outputs.py` `27/27`), promoted `artifact_bundle_verify.COMPARE_DOC_INT_KEYS`, `queue_lifecycle.apply_receipt_latency()`, `review_triage.{ScenarioCausalModel, build_triage_timeline, run_single_policy_simulation}`, `settlement_007_dispatch_audit.build_72h_multiday_handoffs_document()`, and settlement `006`/`007` `load_strict_json_file()` / `write_json_out()` (retaining `_` backward-compat aliases), and migrated all consumers onto public contracts.
- Added scope-aware `audit_cross_module_private_imports()` and `audit_cross_module_private_imports_source()` in `repo_integrity_audit.py` integrated into `hygiene_and_privacy` (`STATIC_CHECK_KEYS` / `FULL_CHECK_KEYS` preserved), exposing `summary["cross_module_private_import_count"]` (`0` live) and `private_imports=0` in `static-check` summary output, with positive/negative AST ratchet coverage in `tests/test_repo_integrity_audit.py` (`11/11`).
- Extracted the pure-stdlib Python v8 reference oracle into `explorer_bundle_oracle.py` (`3,526` lines; imports only stdlib + `cli_hygiene` + `strict_inputs`, zero circular imports), reducing `explorer_report_inspector.py` from `6,398` lines to `2,969` lines with clean public re-exports (`0` AST ratchet violations) while keeping `docs/index.html` 100% byte-identical (`568,892` bytes, `sha256=3377be57f06a1e49e8290374f342bb59443d8ea00d813b3fca92da0375a281aa`), and closed the Wave 16 R3 minor `series_matched_bundles == ["c1"]` assertion in `test_explorer.py` (`33/33`).
- Synced `README.md`, `AGENTS.md`, `docs/repo-integrity-audit.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
- Verified `py_compile`, `build_explorer.py --check`, `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`, `artifact_bundle_diff.py check`, `artifact_bundle_series.py check`, and `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=74 files (0 violations) | private_imports=0 | hygiene=0 violations`) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus `repo_integrity_audit.py check` (`cli_gates=18/18`), the targeted verbose suite (`124/124`: `test_explorer` `33`, `test_artifact_bundle_export` `15`, `test_artifact_bundle_diff` `10`, `test_artifact_bundle_series` `13`, `test_cli_hygiene` `15`, `test_safe_outputs` `27`, `test_repo_integrity_audit` `11`), and **619/619 unit tests** (`unittest discover -q` on Python `3.12.16`).
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-22 — Offline Audit Explorer v8 (`bundle-series/1` inspector + SVG trajectories) & Wave 15 R2 polish (`agy/explorer-v8-series-inspector-001`, Wave 16 Part B)

### Plan

1. Create Wave 16 Part B branch `agy/explorer-v8-series-inspector-001` stacked on `agy/infra-byte-budget-contracts-001` (`ba8a6d8`), keeping `origin/main` untouched and preserving all 83 frozen files (82 immutable + `strict_inputs.py`) and all 65/65 canonical JSON files byte-identically.
2. Land Wave 15 R2 polish: reject escaped line terminators in `explorer_report_inspector.compact_js()` regex literals, enforce `stat.S_ISDIR` on both `os.stat` and `os.lstat` `samestat` branches in `safe_outputs.same_existing_dir()`, tighten `usage:` isolation in `tests/test_cli_hygiene.py`, remove unused `_WIN_DRIVE_ROOT_RE` alias in `artifact_bundle_series.py`, and clean stale private-helper / Explorer-v6 prose across code comments and bundle docs.
3. Implement Offline Audit Explorer v8 (`synthetic-aerial-artifact-bundle-series/1`, 11th schema) in `explorer_report_inspector.py` (`verify_v8_bundle_bytes()` with `verify_v7_bundle_bytes` alias, shared `_rValBundleMeta()`/`_rValDiffSum()`/`_rValPairBlock()` helpers, full BigInt-safe telescoping & boundary continuity validation, co-drop slot intersection & verbatim `bundle-diff/1` transition matching, DOM-only Section 10 Series Inspector UI with interactive SVG multi-step trajectory plot & hollow infeasible/absent markers) and `build_explorer.py` -> `docs/index.html` (`< 575,000` B).
4. Add Python-vs-Node v8 valid/co-drop/adversarial parity suites in `test_explorer.py`, add `test_explorer_v8_nodejs_bundle_series_drop_in_compatibility` in `tests/test_artifact_bundle_series.py`, append `tests/test_artifact_bundle_series.py` to `.github/workflows/tests.yml` `explorer-parity`, sync docs, and verify across Python `3.9`, `3.11`, `3.12`, `3.13` and Node `v24.18.1`.

### Result

- Landed Wave 15 R2 polish (`compact_js()` escaped-newline regex rejection, `safe_outputs.same_existing_dir()` `S_ISDIR` hard-linked regular file guard with `tests/test_safe_outputs.py` `25/25`, `usage:` isolation in `tests/test_cli_hygiene.py` `13/13`, unused `_WIN_DRIVE_ROOT_RE` removal in `artifact_bundle_series.py`, and stale-prose cleanup in `artifact_bundle_export.py`, `artifact_bundle_diff.py`, and `docs/artifact-bundle-{export,diff,series}.md`).
- Upgraded `explorer_report_inspector.py` and `build_explorer.py` to Offline Audit Explorer **v8** (all 11 offline synthetic schemas; `ANALYTICAL_SCHEMAS` strictly 7; zero circular imports) with `verify_v8_bundle_bytes()` (`verify_v7_bundle_bytes` alias), shared pair/meta validators, full fail-closed `bundle-series/1` telescoping/sub-span/continuity/co-drop parity (including Round 1 hardening for RFC 6901 `bytesOk` co-drop float-spoofing parity, exact `BigInt` SVG Y-axis scaling, bidirectional `boolean_cell_summary.non_monotonic_boolean_metrics` scope-set/step/net reconciliation, `expected_handoffs_sha256` eligible-slot checks, capped UI tables/`fmtVals`, and `\u2028`/`\u2029` regex rejection in `compact_js()`), DOM-only Section 10 Series Inspector + interactive SVG multi-step metric trajectory plot, and regenerated deterministic `docs/index.html` (`568,892` bytes `< 575,000` B, `sha256=3377be57f06a1e49e8290374f342bb59443d8ea00d813b3fca92da0375a281aa`, strict `default-src 'none'` CSP, zero `innerHTML`/external URLs/host-path leaks, `node --check` exit `0`).
- Added v8 Python-vs-Node valid, co-drop, and adversarial parity coverage in `test_explorer.py` (`33/33`), added `test_explorer_v8_nodejs_bundle_series_drop_in_compatibility` in `tests/test_artifact_bundle_series.py` (`13/13`, via `tests/_node_harness.py`, `0` `node -e` calls repo-wide), appended `tests/test_artifact_bundle_series.py` to `.github/workflows/tests.yml` `explorer-parity`, and synced `README.md`, `AGENTS.md`, `docs/artifact-bundle-verify.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
- Verified `py_compile`, `build_explorer.py --check`, `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`, `artifact_bundle_diff.py check`, `artifact_bundle_series.py check`, and `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=73 files (0 violations) | hygiene=0 violations`) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus `repo_integrity_audit.py check` (`cli_gates=18/18`), the `109/109` Node-enabled parity & hygiene suite (`test_explorer` `33`, `test_artifact_bundle_export` `15`, `test_artifact_bundle_diff` `10`, `test_artifact_bundle_series` `13`, `test_cli_hygiene` `13`, `test_safe_outputs` `25`), and **614/614 unit tests** (`unittest discover -q` on Python `3.12.16`).
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-22 — Node `E2BIG` elimination, `~42 KB` Explorer compaction, shared provenance/overlap contracts & 18-CLI hygiene consolidation (`agy/infra-byte-budget-contracts-001`, Wave 15)

### Plan

1. Create Wave 15 branch `agy/infra-byte-budget-contracts-001` stacked on `agy/artifact-bundle-series-001` (`dff8c73`), keeping `origin/main` untouched and preserving all 83 frozen files (82 immutable + `strict_inputs.py`) and all 65/65 canonical JSON files byte-identically.
2. Eliminate the Linux `131 KiB` `MAX_ARG_STRLEN` (`E2BIG`) cliff across all 12 `node -e` test invocations via pure-stdlib `tests/_node_harness.py`, add Explorer v7 `bundle-diff/1` drop-in parity to `tests/test_artifact_bundle_diff.py`, and add `tests/test_artifact_bundle_diff.py` to CI's `explorer-parity` job.
3. Promote public `explorer_report_inspector.compact_js()`, extract and compact post-engine UI JS (`_EXPLORER_UI_JS + _INSPECTOR_UI_JS + _STAFFING_UI_JS`) in `build_explorer.py`, and regenerate `docs/index.html` reclaiming `~42 KB` of headroom under `600,000 B`.
4. Unify output-outside-input overlap guards in `safe_outputs.preflight_target_outside_dirs()`, promote the public two-phase diff API (`diff_verified_bundles()`, `discover_bundle_dir()`, etc.) in `artifact_bundle_diff.py`, refactor `artifact_bundle_series.py` onto public contracts (zero `artifact_bundle_diff._` calls), and consolidate `cli_hygiene.{RedactingArgumentParser, sanitize_terminal_text, contains_float}` across all 18 unpinned CLIs plus docs sync.

### Result

- Added `tests/_node_harness.py` (`extract_audit_engine_js()`, temp-file `run_node_script()`), migrated all 12 `node -e` call sites across `test_explorer.py` (11) and `tests/test_artifact_bundle_export.py` (1) to zero remaining `node -e` calls, added `test_explorer_v7_nodejs_bundle_diff_drop_in_compatibility` and `test_diff_verified_bundles_fail_closed_validation` in `tests/test_artifact_bundle_diff.py` (`10/10`), and added `tests/test_artifact_bundle_diff.py` to `.github/workflows/tests.yml` `explorer-parity`.
- Promoted `explorer_report_inspector.compact_js()` (keeping `_compact_js` alias), extracted `_EXPLORER_UI_JS`, compacted `_AFTER_ENGINE_JS`, and regenerated `docs/index.html` (`528,129` bytes, `sha256=143320d20adacd0ea050d395af020f97831953b5ba8cdcb0b2f97e4e725c0258`, reclaiming `42,124` bytes from `570,253` bytes, `node --check` exit `0` on full `<script>` body, `test_explorer.py` `30/30`).
- Added `collect_lexical_and_resolved_paths()`, `same_existing_dir()`, and `preflight_target_outside_dirs()` (including Python 3.9–3.12 cyclic-symlink `RuntimeError` and bidirectional Windows `C:/` + `\\?\C:` drive-root guards) in `safe_outputs.py` (`tests/test_safe_outputs.py` `25/25`), promoted public two-phase diff contracts (`diff_verified_bundles()`, `discover_bundle_dir()`, `extract_claimed_lineage()`, `check_verify_toctou()`, `summarize_bundle_meta()`, `extract_bundle_lineage_roles()`, `normalize_generator()`) in `artifact_bundle_diff.py`, and refactored `artifact_bundle_export.py` and `artifact_bundle_series.py` onto them (eliminating all 22 `artifact_bundle_diff._` references and ~205 duplicated lines).
- Added `sanitize_terminal_text()`, iterative `contains_float()`, and subparser-propagating `RedactingArgumentParser` in `cli_hygiene.py`, wired all 18 unpinned CLIs (removing 7 duplicate `_RedactingArgumentParser` classes, consolidating 5 `_contains_float()` copies, and adding early `--out` preflight + `_format_safe_output_error()` redaction across the 5 unpinned settlement CLIs while keeping `oce_evidence.read_json_file()` and `survey_evidence.py`'s `SMOKE_REPORT_SHA256` stdout byte-identical; `tests/test_cli_hygiene.py` `13/13`), and synced `docs/artifact-bundle-verify.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, `docs/progress.md`, `README.md`, and `AGENTS.md`.
- Verified `py_compile`, `build_explorer.py --check`, `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`, `artifact_bundle_diff.py check`, `artifact_bundle_series.py check`, and `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=73 files (0 violations) | hygiene=0 violations`) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus `repo_integrity_audit.py check` (`cli_gates=18/18`) and **610/610 unit tests** (`unittest discover -q` on Python `3.12.16`).
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-21 — offline multi-bundle campaign & series trend auditor (`agy/artifact-bundle-series-001`, Wave 14)

### Plan

1. Create Wave 14 branch `agy/artifact-bundle-series-001` stacked on `agy/explorer-v7-export-diff-inspector-001` (`b43ff32`), keeping `origin/main` untouched and preserving all 83 frozen files, all 65/65 JSON files, `docs/index.html`, `build_explorer.py`, `explorer_report_inspector.py`, `artifact_bundle_verify.py`, `artifact_bundle_export.py`, `artifact_bundle_diff.py`, `queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`, `safe_outputs.py`, `cli_hygiene.py`, `tests/test_artifact_bundle_export.py`, and `tests/test_artifact_bundle_diff.py` byte-identically.
2. Add pure-stdlib Python 3.9–3.13 `artifact_bundle_series.py` (`analyze` and `check` subcommands, `synthetic-aerial-artifact-bundle-series/1`, `synthetic-aerial-artifact-bundle-series-check/1`, 100% float-free JSON) completing the offline provenance stack (`export` -> `verify` -> `inspect` -> `diff` -> `series`) with once-per-bundle discovery & pre-verification (`O(N)` across `2..16` bundles), unmodified `artifact_bundle_diff` pairwise composition with 100% bit-exact parity, exact integer telescoping conservation, exact series-reversal antisymmetry, non-monotonic / Graham-oscillation detection, early multi-bundle `--out` non-overlap preflight, and `--fail-on-step-regression` / `--fail-on-net-regression` gates.
3. Wire `("artifact-bundle-series", "artifact_bundle_series.py", ("check",))` as the 18th kebab-case CLI gate in `repo_integrity_audit.py` and `.github/workflows/tests.yml`; add comprehensive TDD tests in `tests/test_artifact_bundle_series.py`, update `tests/test_repo_integrity_audit.py` (`17 -> 18`), add `docs/artifact-bundle-series.md`, sync repository docs, and verify across Python `3.9`, `3.11`, `3.12`, and `3.13`.

### Result

- Added pure-stdlib `artifact_bundle_series.py`, `tests/test_artifact_bundle_series.py` (`12` test methods covering identical series with all integer & frontier metrics `constant`, 4-bundle progression pairwise parity + telescoping + reversal antisymmetry, round-trip & Graham-oscillation non-monotonic detection, nullable frontier partial-presence + boolean cell `sla_satisfied` reconciliation & schema churn + reversal including `[None, 20, None]` round-trip zero-net invariance, frontier trajectories + direct-caller validation + explicit schema dispatch + `_contains_float()` tuple traversal, `local-inspector-receipt/1` & generator drift with full pairwise parity, `--handoffs-source` replay on default non-`--include-handoffs` bundles and failure modes, once-per-bundle `verify_bundle` `O(N)` spy + 16-bundle boundary, `--fail-on-step-regression` vs `--fail-on-net-regression` exit-code discrimination, cross-directory & relative `sym/..` symlink generator rejection + `replay=False` oversized-policy/non-canonical-key staffing-envelope DoS bounds + `=` in bundle paths, direct-API `UsageError` / 3-bundle `--out` overlap / malformed-JSON / empty-dir / cyclic-symlink / upstream `errors_truncated` & control-char escaping / redaction / determinism suite, and `evaluate_check()` CLI & tamper/`unsafe_io` propagation), and `docs/artifact-bundle-series.md`.
- Wired `("artifact-bundle-series", "artifact_bundle_series.py", ("check",))` as the **18th CLI gate** in `repo_integrity_audit.py` and `.github/workflows/tests.yml`, updated `tests/test_repo_integrity_audit.py` (`18/18` CLI gates), and synced `README.md`, `AGENTS.md`, `docs/repo-integrity-audit.md`, `docs/artifact-bundle-export.md`, `docs/artifact-bundle-verify.md`, `docs/artifact-bundle-diff.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
- Verified `py_compile`, `build_explorer.py --check`, `artifact_bundle_series.py check` (`pins=7/7 | parity_telescoping_antisym=pass | non_monotonic_replay=pass | adversarial=4/4 | determinism_hygiene=pass`), and `repo_integrity_audit.py static-check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=72 files (0 violations) | hygiene=0 violations`) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus `repo_integrity_audit.py check` (`cli_gates=18/18`), targeted verbose suites (`tests/test_artifact_bundle_series.py` `12/12`, `tests/test_repo_integrity_audit.py` `10/10`), and **598/598 unit tests** (`unittest discover -q` on Python `3.12.16`). All 83 frozen files, 65/65 JSONs, `docs/index.html`, and all untouched engines and tests remained byte-identical.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-21 — Offline Audit Explorer v7 export-receipt & bundle-diff inspector (`agy/explorer-v7-export-diff-inspector-001`, Wave 13)

### Plan

1. Create Wave 13 branch `agy/explorer-v7-export-diff-inspector-001` stacked on `agy/artifact-bundle-diff-001` (`0a9da38`), keeping `origin/main` untouched and preserving all 83 frozen files, all 65/65 JSON files, `artifact_bundle_verify.py`, `artifact_bundle_export.py`, `artifact_bundle_diff.py`, `repo_integrity_audit.py`, `queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`, `safe_outputs.py`, `cli_hygiene.py`, `.github/workflows/tests.yml`, `tests/test_artifact_bundle_export.py`, and `tests/test_artifact_bundle_diff.py` byte-identically.
2. Extend `explorer_report_inspector.py` with a zero-circular-import pure-stdlib Python v7 reference oracle (`verify_v7_bundle_bytes()`, importing only stdlib + `cli_hygiene` + `strict_inputs`), compact JS validators (`_rValBundleExport`, `_rChkDiffSchema`, `_rValBundleDiff`), cross-file co-drop manifest & `before`/`after` side-intersection verification, and strictly DOM-only Section 10 UI renderers for `synthetic-aerial-artifact-bundle-export/1` and `synthetic-aerial-artifact-bundle-diff/1` (all 10 offline schemas total) while keeping `docs/index.html` strictly under `600,000` bytes and `engine_js` strictly under Linux `MAX_ARG_STRLEN`.
3. Bump Explorer version markers `v6` -> `v7` in `build_explorer.py`, regenerate `docs/index.html`, add Node.js Python-vs-JS v7 valid, co-drop, and 48-case adversarial parity tests in `test_explorer.py`, run offline Chromium `1247` visual & layout verification, sync docs, and verify across Python `3.9`, `3.11`, `3.12`, and `3.13`.

### Result

- Upgraded `explorer_report_inspector.py` and `build_explorer.py` and regenerated Offline Audit Explorer **v7** at `docs/index.html` (`570,253` bytes, `sha256=4b94cd9187dee4b8ec8615d7e4d4a8628ebd6fce1a4ed4ce9ca62e5530810c5e`; compacted `engine_js` `120,742` bytes; strict `default-src 'none'` CSP, zero `innerHTML`/external URLs/host-path leaks, all 36 Section 10 DOM IDs & 8 fail-closed badges preserved, zero circular imports).
- Added 6 Node.js Python-vs-JS v7 oracle parity and Round 1–3 hardening suites to `test_explorer.py` (`29/29` tests, including export receipt valid & co-drop parity, bundle diff valid & co-drop parity, 48 adversarial export/diff/co-drop cases, 15 Round 1 hardening parity cases, 11 Round 2 float/negative co-drop & strict-audit float-delta parity cases, and 16 Round 3 unvalidated inventory-byte / `BigInt` co-drop parity cases plus `_compact_js` unit tests) alongside all existing v4/v5/v6 tests and unmodified `tests/test_artifact_bundle_export.py` (`15/15`) + `tests/test_artifact_bundle_diff.py` (`8/8`) (`52/52` passing under Node `v24.18.1`).
- Verified offline Chromium `1247` visual & DOM audit on `docs/index.html`: co-dropped export receipt + 8-file bundle (`VALID`, `5/5` `PASS`, `8/8` `EXACT MATCH` manifest badges), real `bundle-diff/1` with `5` regressions & `2` improvements (`VALID`, `CHANGED`, signed deltas, all 7 diff tables rendered), co-dropped `bundle-diff/1` + `after` bundle (`VALID`, `matched bundle-diff/1 side: after`), failed `bundle-diff/1` (`REJECTED`, `DIFF FAILED`, diagnostic errors table), crafted malformed `bundle-export/1` receipts (`name: {}` and host-path filenames -> `REJECTED`, zero throws, redacted CLI hints), and `Clear Local Data` -> `IDLE`, with `0 px` horizontal overflow across `1280x900` & `390x844` light/dark and `0` console/page/non-`file://` errors.
- Verified `py_compile`, `build_explorer.py --check`, `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`, `artifact_bundle_diff.py check`, and `repo_integrity_audit.py check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=70 files (0 violations) | hygiene=0 violations | cli_gates=17/17`) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus the `52/52` Node-enabled `test_explorer` + `test_artifact_bundle_export` + `test_artifact_bundle_diff` suite and **586/586 unit tests** (`unittest discover -q` on Python `3.12.16`), and synced `README.md`, `AGENTS.md`, `docs/artifact-bundle-export.md`, `docs/artifact-bundle-diff.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-21 — offline self-verified multi-artifact bundle diff & regression auditor (`agy/artifact-bundle-diff-001`, Wave 12)

### Plan

1. Create Wave 12 branch `agy/artifact-bundle-diff-001` stacked on `agy/artifact-bundle-export-001` (`fb565e5`), keeping `origin/main` untouched and preserving all 83 frozen files, all 65/65 JSON files, `docs/index.html`, `build_explorer.py`, `explorer_report_inspector.py`, `queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`, `artifact_bundle_verify.py`, `artifact_bundle_export.py`, `safe_outputs.py`, and `cli_hygiene.py` byte-identically.
2. Add pure-stdlib Python 3.9–3.13 `artifact_bundle_diff.py` (`diff` and `check` subcommands, `synthetic-aerial-artifact-bundle-diff/1`, `synthetic-aerial-artifact-bundle-diff-check/1`) completing the offline provenance stack (`export` -> `verify` -> `inspect` -> `diff`) with strict read-only directory discovery (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW` + `os.scandir(fd)` + dual ancestor `os.lstat`), fail-closed pre-verification of both bundles via unmodified `artifact_bundle_verify.verify_bundle()`, 100% float-free 7-schema structured diffing with exact Identity and Antisymmetry guarantees, deterministic bookkeeping `regressions` and `improvements` ledgers, and optional `--fail-on-regression` gating.
3. Wire `("artifact-bundle-diff", "artifact_bundle_diff.py", ("check",))` as the 17th kebab-case CLI gate in `repo_integrity_audit.py` and `.github/workflows/tests.yml`, add `tests/test_artifact_bundle_diff.py`, update `tests/test_repo_integrity_audit.py` (`16 -> 17`), tighten Wave 11's `os.path.abspath` `OSError` rollback test in `tests/test_artifact_bundle_export.py` against a dedicated empty directory, document in `docs/artifact-bundle-diff.md`, sync repository docs, and verify across Python `3.9`, `3.11`, `3.12`, and `3.13`.

### Result

- Added pure-stdlib `artifact_bundle_diff.py`, `tests/test_artifact_bundle_diff.py` (`8` comprehensive test groups covering identity, recursive antisymmetry across cross-handoffs and shift-duration pairs, all 7 schemas including `local-inspector-receipt/1`, nullable optional sections, empty `"handoffs": []` scenarios, `--replay --check-generator-sha256`, `--fail-on-regression`, generator drift, adversarial/unsafe-I/O & `--out` overlap / TOCTOU / type-hardening cases, and isolated tampered-pin / symlink-generator `check`), and `docs/artifact-bundle-diff.md`.
- Wired `("artifact-bundle-diff", "artifact_bundle_diff.py", ("check",))` as the **17th CLI gate** in `repo_integrity_audit.py` and `.github/workflows/tests.yml`, updated `tests/test_repo_integrity_audit.py` (`17/17` gates), tightened `tests/test_artifact_bundle_export.py`'s `abspath` `OSError` rollback guard against a dedicated empty directory, and synced `README.md`, `AGENTS.md`, `docs/repo-integrity-audit.md`, `docs/artifact-bundle-verify.md`, `docs/artifact-bundle-export.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
- Verified `py_compile`, `artifact_bundle_diff.py check` (`pins=7/7 | identity_antisym=pass | replay_gate=pass | adversarial=4/4 | determinism_hygiene=pass`), `artifact_bundle_export.py check`, `artifact_bundle_verify.py check`, `build_explorer.py --check`, `repo_integrity_audit.py check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=70 files (0 violations) | hygiene=0 violations | cli_gates=17/17`), and targeted unit suites across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus Node `v24.18.1` `test_explorer` + `test_artifact_bundle_export` + `test_artifact_bundle_diff` and **580/580 unit tests** (`unittest discover` on Python `3.12.16`). All 83 frozen files, 65/65 JSONs, `docs/index.html`, `build_explorer.py`, `explorer_report_inspector.py`, `queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`, `artifact_bundle_verify.py`, `artifact_bundle_export.py`, `safe_outputs.py`, and `cli_hygiene.py` remained byte-identical.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-20 — offline self-verifying multi-artifact bundle exporter (`agy/artifact-bundle-export-001`, Wave 11)

### Plan

1. Create Wave 11 branch `agy/artifact-bundle-export-001` stacked on `agy/explorer-v6-bundle-inspector-001` (`6ec05dd`), keeping `origin/main` untouched and preserving all 83 frozen files, all 65/65 JSON files, `docs/index.html`, `build_explorer.py`, `explorer_report_inspector.py`, `artifact_bundle_verify.py`, `queue_lifecycle.py`, `review_triage.py`, and `staffing_envelope.py` byte-identically.
2. Add hardened empty/new regular-directory helpers (`KIND_DIR_NOT_EMPTY`, `default_dir_mode`, `preflight_empty_or_new_dir`, `ensure_empty_regular_dir`) to `safe_outputs.py` with unit & TOCTOU tests in `tests/test_safe_outputs.py`.
3. Add pure-stdlib Python 3.9–3.13 `artifact_bundle_export.py` (`export` and `check` subcommands, `synthetic-aerial-artifact-bundle-export/1`, `synthetic-aerial-artifact-bundle-export-check/1`) exporting up to 6 lineage-consistent analytical reports plus opt-in `--include-handoffs` raw copies into a preflighted empty/new `--out-dir` (NEVER writing the summary receipt inside `--out-dir`, closing double-read TOCTOU via `expected_sha256=handoffs_sha`, disambiguating colliding handoff basenames cleanly, and automatically self-verifying via unmodified `artifact_bundle_verify.verify_bundle(..., replay=True, check_generator_sha256=True)` before succeeding).
4. Wire `("artifact-bundle-export", "artifact_bundle_export.py", ("check",))` as the 16th kebab-case CLI gate in `repo_integrity_audit.py` and `.github/workflows/tests.yml`; add exhaustive Python + Node.js Explorer v6 drop-in tests in `tests/test_artifact_bundle_export.py`, verify offline Chromium `1247` drop-in into unmodified `docs/index.html` Section 10, sync docs, and verify across Python `3.9`, `3.11`, `3.12`, and `3.13`.

### Result

- Added `KIND_DIR_NOT_EMPTY`, `default_dir_mode()`, `preflight_empty_or_new_dir()`, and `ensure_empty_regular_dir()` (with POSIX `O_DIRECTORY | O_NOFOLLOW` + `os.scandir(fd)` emptiness inspection) to `safe_outputs.py` and 5 new test groups in `tests/test_safe_outputs.py` (`21/21` tests passing).
- Added pure-stdlib `artifact_bundle_export.py`, `tests/test_artifact_bundle_export.py` (`15/15` tests including 4-bundle Node.js Explorer v6 `verifyReportBundle()` drop-in compatibility plus Round 1–2 hardening and symlink-safe rollback coverage), and `docs/artifact-bundle-export.md`.
- Wired `("artifact-bundle-export", "artifact_bundle_export.py", ("check",))` as the **16th CLI gate** in `repo_integrity_audit.py` and `.github/workflows/tests.yml`, and synced `README.md`, `AGENTS.md`, `docs/repo-integrity-audit.md`, `docs/artifact-bundle-verify.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
- Verified offline Chromium `1247` smoke test dropping an exported 8-file (`6` analytical reports + `2` handoffs) `--include-handoffs` directory into unmodified `docs/index.html` Section 10 confirming `VALID`, `5/5` checks `PASS`, matched primary/baseline SHA-256 lineage, `6` report tabs, `0 px` horizontal overflow, and `0` console/page/non-`file://` errors.
- Verified **572/572 unit tests** (`unittest discover`), `py_compile`, `artifact_bundle_export.py check` (`pins=7/7 | bundle_export=pass | adversarial=4/4 | determinism=pass | hygiene=pass`), `artifact_bundle_verify.py check`, `build_explorer.py --check`, and `repo_integrity_audit.py check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=68 files (0 violations) | hygiene=0 violations | cli_gates=16/16`) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus Node `v24.18.1` `test_explorer` (`23/23`) + `tests/test_artifact_bundle_export.py` (`15/15`). All 83 frozen files, 65/65 JSONs, `docs/index.html`, `build_explorer.py`, `explorer_report_inspector.py`, `artifact_bundle_verify.py`, `queue_lifecycle.py`, `review_triage.py`, and `staffing_envelope.py` remained byte-identical.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-19 — Explorer v6 multi-kind offline bundle inspector & CLI hygiene parity (`agy/explorer-v6-bundle-inspector-001`, Wave 10)

### Plan

1. Create Wave 10 branch `agy/explorer-v6-bundle-inspector-001` stacked on `agy/artifact-bundle-verify-001` (`081976b`), keeping `origin/main` untouched and preserving all 83 frozen files, all 65/65 JSON files, `queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`, `artifact_bundle_verify.py`, and `repo_integrity_audit.py` byte-identically.
2. Complete residual CLI hygiene parity on `sensitivity_sweep.py`, `domain_rollup_v2.py`, and `build_explorer.py` (early `safe_outputs.preflight_exclusive_target()` before compute/reads, stdout byte-limit enforcement, and `_RedactingArgumentParser` + `cli_hygiene.redact_host_paths()` stdout/stderr redaction).
3. Add pure-stdlib Python 3.9–3.13 `explorer_report_inspector.py` imported by `build_explorer.py` to upgrade Offline Audit Explorer to **v6** (`docs/index.html`), turning Section 10 into a read-only multi-kind offline report & bundle inspector (`<= 32` files, `<= 1,000,000` B handoffs, `<= 4,194,304` B per analytical report) across all 8 synthetic formats (`handoffs/1` + all 7 Wave 4–9 analytical schemas) matching `artifact_bundle_verify.verify_bundle(..., replay=False)` without porting any analytical solver to JavaScript, upgrading copyable `local-inspector-receipt/1` to all 9 `FAIL_CLOSED_FLAGS`, and directing cryptographic `--replay` to Python CLI.
4. Expand `test_explorer.py`, `test_sensitivity_sweep.py`, and `test_domain_rollup_v2.py` with exhaustive Node.js JS-vs-Python 7-schema & adversarial parity tests and 9-flag receipt Python `--replay` round-trips; audit offline Chromium `1247` across `1280x900` & `390x844` light/dark; sync docs and verify across Python `3.9`, `3.11`, `3.12`, and `3.13`.

### Result

- Hardened `sensitivity_sweep.py`, `domain_rollup_v2.py`, and `build_explorer.py` with early `--out` preflight, stdout byte-limit checks, and host-path-redacted stdout/stderr while keeping emitted JSON schemas and `evidence_preflight.py check` unchanged.
- Added `explorer_report_inspector.py`, wired Explorer v6 in `build_explorer.py`, and regenerated `docs/index.html` (`557,282` bytes, `sha256=91bacc0af97413f0eeb5d9353dafa81fd077e072ffb35202b552ea64c59d1ec8`, strict `default-src 'none'` CSP, zero external requests/HTML sinks/host-path leaks, all 8 badges and all 19 existing Section 10 DOM IDs preserved).
- Verified Node `v24.18.1` `test_explorer.py` (`23/23` tests, including 13-artifact 7-schema bundle parity, empty-handoffs nullable `max_delay_minutes`, 49 adversarial cases + `>32`-file cap matching Python `artifact_bundle_verify.verify_bundle(..., replay=False)` on every check, `source_name` fallback & non-ASCII scan parity, and 9-flag Section 10 receipt round-trip through Python `--replay`), plus offline Chromium `1247` interactive & layout audit across `1280x900` & `390x844` light/dark (`0` errors, `0 px` horizontal overflow, 5/5 PASS checks, roving `ArrowLeft`/`ArrowRight` ARIA tabs, `--baseline`/`--candidate` replay hints, template-clone separation, clean `Clear Local Data` wipe, and fail-closed `REJECTED` on null-prototype/null-element, mismatched-lineage, and extraneous-handoffs bundles).
- Verified **552/552 unit tests** (`unittest discover`), `py_compile`, `build_explorer.py --check`, `artifact_bundle_verify.py check`, `evidence_preflight.py check`, and `repo_integrity_audit.py check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=66 files (0 violations) | hygiene=0 violations | cli_gates=15/15`) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`. All 83 frozen files, 65/65 JSONs, `queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`, `artifact_bundle_verify.py`, and `repo_integrity_audit.py` remained byte-identical.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-19 — offline multi-artifact provenance & deterministic replay verifier (`agy/artifact-bundle-verify-001`, Wave 9)

### Plan

1. Create Wave 9 branch `agy/artifact-bundle-verify-001` stacked on `agy/explorer-v5-staffing-001` (`268238d`), keeping `origin/main` untouched and preserving all 83 frozen files, all 65/65 JSON files, `docs/index.html`, `build_explorer.py`, `queue_lifecycle.py`, `review_triage.py`, and `staffing_envelope.py` byte-identically.
2. Share canonical 13-key `FORBIDDEN_PRIVACY_KEYS` and iterative non-recursive `find_forbidden_privacy_keys()` in `cli_hygiene.py` (re-exported by `repo_integrity_audit.py`).
3. Add pure-stdlib Python 3.9–3.13 `artifact_bundle_verify.py` (`verify` and `check` subcommands, 100% float-free fail-closed JSON output) supporting all 7 analytical schemas (`strict-audit/1`, `queue-lifecycle/1`, `review-decision/1`, `review-triage/1`, `lifecycle-comparison/1`, `staffing-envelope/1`, and Explorer v4/v5 `local-inspector-receipt/1`) with strict I/O, per-schema fail-closed/conservation checks, cross-file handoff SHA-256 lineage verification, allowlisted generator SHA-256 provenance, work-cap-guarded cryptographic `--replay` (including `queue-lifecycle/1` default vs explicit horizon disambiguation), and optional Explorer HTML integrity/determinism checks.
4. Wire `("artifact-bundle-verify", "artifact_bundle_verify.py", ("check",))` as the 15th CLI gate in `repo_integrity_audit.py` and in `.github/workflows/tests.yml`; add exhaustive unit/adversarial tests in `tests/test_artifact_bundle_verify.py`, `tests/test_cli_hygiene.py`, and `tests/test_repo_integrity_audit.py`; document in `docs/artifact-bundle-verify.md`, `README.md`, `AGENTS.md`, `docs/repo-integrity-audit.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md` (syncing Waves 6–9); verify across Python 3.9, 3.11, 3.12, and 3.13 plus Node `test_explorer` parity.

### Result

- Centralized `FORBIDDEN_PRIVACY_KEYS` and iterative `find_forbidden_privacy_keys()` in `cli_hygiene.py` and re-exported in `repo_integrity_audit.py`.
- Added `artifact_bundle_verify.py`, `tests/test_artifact_bundle_verify.py`, and `docs/artifact-bundle-verify.md`; wired `artifact-bundle-verify` as the 15th CLI gate in `repo_integrity_audit.py` and in `.github/workflows/tests.yml`; synced `README.md`, `AGENTS.md`, `docs/repo-integrity-audit.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
- Verified **545/545 unit tests** (`unittest discover`), `py_compile`, `artifact_bundle_verify.py check` (`pins=7/7 | schemas=7 | bundle_replay=pass | adversarial=4/4 | explorer=pass`), `build_explorer.py --check`, and `repo_integrity_audit.py check` (`immutable=82/82 | frozen=83/83 | jsons=65/65 | py39_ast=65 files (0 violations) | hygiene=0 violations | cli_gates=15/15`) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus Node `v24.18.1` `test_explorer` parity (`18/18` tests). All 83 frozen files, 65/65 JSONs, `docs/index.html`, `build_explorer.py`, `queue_lifecycle.py`, `review_triage.py`, and `staffing_envelope.py` remained byte-identical.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-17 — Explorer v5 Section 11 read-only Staffing Envelope view (`agy/explorer-v5-staffing-001`, Wave 8)

- Upgraded `build_explorer.py` and regenerated `docs/index.html` (`442,095` bytes, `sha256=fa0beeceed01009a234b3c11a6b70cfd65a4124071a2574578de17defceb7d54`, strict `default-src 'none'` CSP, zero external requests or HTML sinks) to Explorer v5 across 11 sections, adding Section 11 (`#staffing`) precomputed strictly from `staffing_envelope.sweep_document()` and `evaluate_settlement_007_envelope()` (`20,824`-byte float-free, generator-digest-free payload) with shift-start × duration heat-map + mirror table, zero-carryover frontier SVG + table, Graham-anomaly and policy-divergence callouts, and the `settlement-007` 72h recovery envelope matrix (`30 / 30 / 50 / 60 min/day`).
- Expanded `test_explorer.py` (`18/18` tests, including Node `v24.18.1` `staffingSlaSatisfied()` parity across `311` embedded/boundary/adversarial cases) and verified `1,696` interactions across 8 desktop/mobile light/dark Chromium configurations with `0` errors and `0 px` overflow.
- Verified **527/527 unit tests**, `build_explorer.py --check`, and `repo_integrity_audit.py check` (`14/14` CLI gates, `63` Python files 3.9 AST clean, `0` hygiene violations) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`; all 83 frozen files, 65/65 JSONs, `staffing_envelope.py`, and `repo_integrity_audit.py` remained byte-identical.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-14 — staffing-envelope, inverse capacity, SLA wait & Graham-anomaly analyzer (`agy/staffing-envelope-001`, Wave 7)

- Added pure-stdlib `staffing_envelope.py`, `docs/staffing-envelope.md`, and `tests/test_staffing_envelope.py` built strictly on unmodified `audit.py`, `review_decision.py`, `queue_lifecycle.py`, `review_triage.py`, `settlement_007_dispatch_audit.py`, `strict_inputs.py`, `safe_outputs.py`, and `cli_hygiene.py`, enforcing `MAX_GRID_CELLS = 512` and `MAX_SCENARIO_CELLS = 4096`, lightweight `O(N + E)` precomputation, contiguous-spell SLA wait verification (`active_queue_entry_minute()`), inverse capacity and zero-churn shift-start frontiers, policy dominance, duration-extension and review-rate Graham anomalies, and the `settlement-007` 72h daily-capacity envelope (`30 / 30 / 50 / 60 min/day` on the swept grid).
- Wired `staffing-envelope` (`staffing_envelope.py check`) as the 14th CLI gate in `repo_integrity_audit.py` and in `.github/workflows/tests.yml`.
- Verified **522/522 unit tests**, `staffing_envelope.py check`, `build_explorer.py --check`, and `repo_integrity_audit.py check` (`14/14` CLI gates, `63` Python files 3.9 AST clean, `0` hygiene violations) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, leaving all 83 frozen files, 65/65 JSONs, and `docs/index.html` byte-identical.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-14 — shared `cli_hygiene.py`, `safe_outputs.py` preflight & Explorer v4 Offline Local Handoff File Inspector (`agy/hygiene-explorer-v4-001`, Wave 6)

- Added `cli_hygiene.py` (`tests/test_cli_hygiene.py`) and non-creating `preflight_atomic_target()` / `preflight_exclusive_target()` helpers in `safe_outputs.py` (`tests/test_safe_outputs.py`), migrating `queue_lifecycle.py`, `review_triage.py`, `repo_integrity_audit.py`, and `build_explorer.py` to close all residual Wave 4–5 CLI hygiene gaps.
- Upgraded `build_explorer.py` and regenerated `docs/index.html` (`378,691` bytes, `sha256=e02900e852d160be9f26e144fca6c22a657fad2f9670c1dcdf96f96e118ef340`) to Explorer v4 (10 sections), adding Section 10 (**Offline Local Handoff File Inspector**, local browser memory only, zero uploads) with strict RFC 8259 JSON parsing, pure-JS SHA-256, `O((N + E) log N)` `audit.py` + `queue_lifecycle.py` parity verified via Node.js (`13` tests in `test_explorer.py`), copyable `local-inspector-receipt/1`, and **Clear Local Data**.
- Verified **500/500 unit tests**, `build_explorer.py --check`, offline Chromium 1247 across desktop/mobile light/dark modes, and `repo_integrity_audit.py check` (`13/13` CLI gates, `61` Python files 3.9 AST clean, `0` hygiene violations) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, leaving all 83 frozen files and 65/65 JSONs byte-identical.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-14 — bounded S3 crew-review triage simulator, differential lifecycle comparator & offline Explorer v3 (`agy/review-triage-explorer-v3-001`)

### Plan

1. Create Wave 5 branch `agy/review-triage-explorer-v3-001` stacked on `agy/queue-lifecycle-analysis-001` (`ea2f55d`), keeping `origin/main` untouched and preserving all 83 frozen files (82 immutable files + `strict_inputs.py`, 65/65 JSONs) byte-identically.
2. Add pure-stdlib `review_triage.py` (Python 3.9–3.13 compatible) built strictly on unmodified frozen `audit.py`, frozen `review_decision.py`, `queue_lifecycle.py`, `strict_inputs.py`, and `safe_outputs.py`, exposing `simulate` (strictly causal 4-policy bounded S3 crew-review shift triage with exact 4-way job & shift-minute conservation, avoidable transient churn detection, and zero `audit.py` auto-clearing), `compare` (shared-horizon differential log comparator satisfying exact identity and antisymmetry), and `check` (7-pin verification, `review_decision.py` cross-check, exact `settlement-007` 72h 3-day carryover parity, comparison algebra, and determinism).
3. Upgrade `build_explorer.py` -> `docs/index.html` to Explorer v3 (9 sections) surfacing Wave 4's `queue_lifecycle.py` analytics (Section 8) and Wave 5's `review_triage.py` S3 triage & differential comparison (Section 9) with accessible responsive tables and non-overlapping inline SVGs, verified in offline Chromium 1247 across desktop (`1280x900`) and mobile (`390x844`) in light and dark modes.
4. Wire `review_triage.py check` as the 13th CLI gate in `repo_integrity_audit.py` and in `.github/workflows/tests.yml`; add exhaustive tests in `tests/test_review_triage.py`, `test_explorer.py`, and `tests/test_repo_integrity_audit.py`; update `docs/review-triage.md`, `docs/repo-integrity-audit.md`, `AGENTS.md`, `README.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`; verify across Python 3.9, 3.11, 3.12, and 3.13 plus Node `test_explorer` parity.

### Result

- Added `review_triage.py`, `docs/review-triage.md`, and `tests/test_review_triage.py`, wired `review_triage.py check` as the 13th CLI gate in `repo_integrity_audit.py` and in `.github/workflows/tests.yml`, upgraded `build_explorer.py` and regenerated `docs/index.html` (`305,349` bytes, `sha256=4c072c7915f2d8812a9f7722fc5f3e37661aad646ff82ec66bccb221a57b6861`), and synced `AGENTS.md`, `README.md`, `docs/repo-integrity-audit.md`, and `docs/FRONTIER_VS_ESTABLISHED.md`.
- Adversarial hardening applied before commit: replaced the linear `O(S * (N + E))` scheduler with an `O((N + E) log(N + E))` event-driven priority-queue engine (>40x speedup on large DAGs, verified against a 400-run brute-force `audit.py` oracle) and added early `max_output_bytes` fail-closed guards to both `simulate_review_triage` and `compare_handoff_documents`; tightened `normalize_shifts`, `include_policy_comparison`, and `_validate_input_name` input validation; re-verified non-auto-clear post-simulation against `audit.audit_document()` and expanded `review_triage.py check` to cross-verify all 4 policies against frozen `review_decision.py`, Day-1/Day-3-morning `settlement-007` carryover, and scenario/job-level comparison antisymmetry; fixed Explorer v3's Section 8C `+-` negative delta sign bug, Section 8 KPI horizon/steady-state clarity and document-wide sweep scope note, Section 9 `s007-72h` zoomed per-shift SVG panels (eliminating all 7 overlapping slot rects), stacked `audit.py` horizon badges, and mobile table column wrapping; and verified uniform output byte caps on both stdout and `--out`, Python 3.9 `>4300`-digit integer rejection, hardened host-path redaction, and isolated-repo tamper failure modes.
- Verified in offline Chromium 1247 (plus visual PNG screenshot review) at `1280x900` and `390x844` across auto/light/dark themes: `0` console/page errors, `0` non-`file://` requests, `0` duplicate IDs or broken form labels, `0` SVG text overlaps/clips/panel overflows and `0` triage-slot rect overlaps across every interactive state of all 9 sections, `0` `+-` sign errors, `0 px` viewport overflow on both viewports, and `0 px` horizontal overflow across all 16 data tables on desktop.
- Verified **475/475 unit tests** (`unittest discover`), `py_compile`, `review_triage.py check` (`pins=7/7 | fixtures=4/4 | s007_parity=pass | compare=pass`), and `repo_integrity_audit.py check` (82/82 immutable files, 83/83 frozen files, 65/65 JSONs, 59/59 Python files 3.9 AST clean, 0 hygiene violations, 13/13 CLI gates) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus Node `v24.18.1` `test_explorer` parity (6/6 tests).
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-13 — event-driven queue-lifecycle, cascade & receipt-latency analyzer + strict `audit.py` wrapper (`agy/queue-lifecycle-analysis-001`)

### Plan

1. Create wave branch `agy/queue-lifecycle-analysis-001` stacked on `agy/repo-integrity-strict-io-001` (`6e8c55b`), keeping `origin/main` untouched and preserving all 82 immutable files, `strict_inputs.py` (83 frozen files, 65/65 JSONs), and `docs/index.html` byte-identically.
2. Add pure-stdlib `queue_lifecycle.py` (Python 3.9–3.13 compatible) built strictly on unmodified frozen `audit.py`, `strict_inputs.py`, and `safe_outputs.py`, exposing `analyze` (exact critical-minute transition compression, overlap-aware 5-cause dwell attribution, DAG topology, root-cause edge attribution, recoverable vs irreversible violation classification, and shared-horizon receipt-latency sensitivity sweeps), `strict-audit` (direct strict-I/O CLI wrapper around frozen `audit.py` for arbitrary logs), and `check` (canonical 5-pin verification + 100% minute-by-minute brute-force parity oracle + determinism + fail-closed invariant gate).
3. Wire `queue_lifecycle.py check` as the 12th CLI gate in `repo_integrity_audit.py` (strengthening `tests/test_repo_integrity_audit.py` from 11 to 12 gates) and in `.github/workflows/tests.yml`; document in `docs/queue-lifecycle.md`, `docs/repo-integrity-audit.md`, `AGENTS.md`, `README.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
4. Add unit, brute-force parity, adversarial DAG/boundary, strict-I/O, Python 3.9 `>4300`-digit integer, and isolated-repo tamper tests in `tests/test_queue_lifecycle.py`; verify across Python 3.9, 3.11, 3.12, and 3.13 plus Node `test_explorer` parity.

### Result

- Added `queue_lifecycle.py`, `docs/queue-lifecycle.md`, and `tests/test_queue_lifecycle.py`, wired `queue_lifecycle.py check` into `repo_integrity_audit.py` (12/12 CLI gates) and `.github/workflows/tests.yml`, and updated `AGENTS.md`, `README.md`, `docs/repo-integrity-audit.md`, and `docs/FRONTIER_VS_ESTABLISHED.md`.
- Adversarial hardening fixes applied before commit: corrected `compute_scenario_steady_state_minute()` and `critical_minutes_for_scenario()` to compute the exact earliest steady-state minute (`58`/`55`/`42`/`31` across canonical fixtures, eliminating false `horizon_truncates_events` and phantom post-steady-state dwell); replaced the `O(T*(N+E))` repeated `audit.audit()` loop with an `O(N+E)` incremental event-driven engine cross-checked at `as_of=0` and `as_of=horizon` against unmodified `audit.audit()` (with ~85x faster large-graph behavior and early DAG/transition byte-limit guards); unified output byte-cap enforcement across both stdout and `--out` (`2 MiB` `analyze`, `4 MiB` `strict-audit`, `256 KiB` `check`); closed `--repo-root` symlinked-parent bypasses, host-path redaction gaps without trailing slashes (and CLI `stderr`), and `--no-latency-sweep` validation gaps; and expanded `verify_brute_force_parity()` to check every job, transition, cascade, steady-state, and document-summary field plus all 4 canonical `strict-audit` pairs and shifted receipt-latency snapshots.
- Verified **457/457 unit tests** (`unittest discover`), `py_compile`, `queue_lifecycle.py check` (`pins=5/5 | fixtures=4/4 | parity=pass | sweep=pass`), and `repo_integrity_audit.py check` (82/82 immutable files, 83/83 frozen files, 65/65 JSONs, 57/57 Python files 3.9 AST clean, 0 hygiene violations, 12/12 CLI gates) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus Node `v24.18.1` `test_explorer` JS-vs-Python parity (5/5 tests). `docs/index.html` stayed byte-identical (`153,677` bytes, `sha256=8924fa5ee49cdb72e3816ba57fc88a07c73e42b991dce91ea15493ed6010a5ba`).
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-13 — shared hardened output layer, contribution CLI strict I/O parity & unified repo integrity audit (`agy/repo-integrity-strict-io-001`)

### Plan

1. Create wave branch `agy/repo-integrity-strict-io-001` stacked on `agy/explorer-strict-io-001` (`c1a211a`), keeping `origin/main` untouched and preserving all 82 immutable files, `strict_inputs.py` (83 frozen files), and `docs/index.html` byte-identically.
2. Add pure-stdlib `safe_outputs.py` companion to frozen `strict_inputs.py` unifying atomic (`write_atomic_bytes`) and create-new (`write_exclusive_new_bytes`) output writers; harden the last three unpinned settlement contribution CLIs (`settlement_operations_contribution.py`, `settlement_006_contribution.py`, `settlement_007_contribution.py`) with direct `strict_inputs.py` reads and `safe_outputs.py` writes, eliminate the double-read TOCTOU in 006/007 `load_pinned_scenario()`, enforce `settlement_operations.py` and `handoffs.json` pins in `settlement_operations_contribution.py`, and deduplicate writers across `settlement_006_dispatch_audit.py`, `settlement_007_dispatch_audit.py`, `build_explorer.py`, `domain_rollup_v2.py`, and `sensitivity_sweep.py`.
3. Add unified pure-stdlib `repo_integrity_audit.py` (`synthetic-aerial-repo-integrity/1`) enforcing all 83 frozen file pins (82 immutable + `strict_inputs.py`), exact 65/65 JSON inventory completeness, 2-pass Python 3.9 AST & stdlib/typing portability across all `.py` files, fail-closed hygiene & privacy checks, and all 11 CLI check gates; wire `static-check` into `.github/workflows/tests.yml` and document in `docs/repo-integrity-audit.md`, `AGENTS.md`, `README.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`.
4. Add exhaustive unit and adversarial tests in `tests/test_safe_outputs.py`, `tests/test_repo_integrity_audit.py`, `test_settlement_operations.py`, `test_settlement_006.py`, and `test_settlement_007.py`; verify across Python 3.9, 3.11, 3.12, and 3.13 plus Node `test_explorer` parity.

### Result

- Added `safe_outputs.py` and migrated all 8 unpinned file-writing runtime modules onto it (removing ~500 lines of duplicated writer boilerplate while adding `fsync`, partial-file unlink on exclusive write failure, and non-mutating `/proc/self/status` umask lookup with `os.umask` fallback).
- Closed direct-CLI strict I/O bypasses on `settlement_operations_contribution.py`, `settlement_006_contribution.py`, and `settlement_007_contribution.py`, and eliminated double-read scenario TOCTOU in `settlement_006_dispatch_audit.py` and `settlement_007_dispatch_audit.py`.
- Added `repo_integrity_audit.py`, `docs/repo-integrity-audit.md`, `tests/test_safe_outputs.py`, and `tests/test_repo_integrity_audit.py`, wired `python -B repo_integrity_audit.py static-check` into `.github/workflows/tests.yml`, and updated `AGENTS.md`, `README.md`, and `docs/FRONTIER_VS_ESTABLISHED.md`.
- Verified **448/448 unit tests**, `py_compile`, and `repo_integrity_audit.py check` (82/82 immutable files, 83/83 frozen files, 65/65 JSONs, 55/55 Python files 3.9 AST clean, 0 hygiene violations, 11/11 CLI gates) across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, plus Node `v24.18.1` `test_explorer` parity. `docs/index.html` remained byte-identical (`153,677` bytes, `sha256=8924fa5ee49cdb72e3816ba57fc88a07c73e42b991dce91ea15493ed6010a5ba`).
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-13 — direct-CLI strict I/O parity & offline Explorer v2 (`agy/explorer-strict-io-001`)

### Plan

1. Create wave branch `agy/explorer-strict-io-001` stacked on `agy/evidence-preflight-001` (`4da4189`), keeping `origin/main` untouched and preserving all 82 immutable files (65/65 JSON files, 16 pinned/self-hashed Python modules, `examples/PROVENANCE.md`) byte-identically.
2. Route `oce_evidence.read_json_file()` through `strict_inputs.py` with an explicit `StrictInputError.kind` translator preserving all legacy `ValueError` substrings; route `settlement_006_dispatch_audit.py` and `settlement_007_dispatch_audit.py` reads through `strict_inputs.py`; add pre-write/pre-`mkdir` `os.lstat` parent-symlink validation to `domain_rollup_v2.py`, `sensitivity_sweep.py`, and `build_explorer.py`, plus atomic `mkstemp` + `fsync` + `os.replace` writes in `build_explorer.py`.
3. Upgrade `build_explorer.py` and regenerate `docs/index.html` with Section 5 `gap-cluster` (`11.0 s`) vs `gap-spread` (`12.0 s`) contrast (`receipt_count: 5`), Section 6 Strict Preflight & `PROVENANCE.md` Integrity Ledger (16 receipts + 24 files / 14 embedded digests), and Section 7 `settlement-001..007` Cross-Generation Ledger.
4. Expand tests in `test_explorer.py`, `test_oce_evidence.py`, `test_domain_rollup_v2.py`, `test_sensitivity_sweep.py`, `test_settlement_006.py`, and `test_settlement_007.py`; sync `AGENTS.md`, `README.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `docs/progress.md`; verify across Python 3.9, 3.11, 3.12, and 3.13, Node `test_explorer` parity, Chromium 1247 (`1280x900` & `390x844` light/dark), Python 3.9 AST audit, and 82/82 immutable-file SHA-256 checks.

### Result

- Hardened `oce_evidence.py`, `settlement_006_dispatch_audit.py`, `settlement_007_dispatch_audit.py`, `domain_rollup_v2.py`, `sensitivity_sweep.py`, and `build_explorer.py` with direct-CLI strict I/O parity and atomic `mkstemp` + `fsync` + `os.replace` writes (including pre-`mkdir` parent-symlink & missing-dir-then-`..` checks, umask-respecting/mode-preserving permissions, FIFO write rejection, and non-symlink-following default handoff path checks) without modifying any pinned module or fixture.
- Upgraded `build_explorer.py` and regenerated `docs/index.html` (`153,677` bytes, `sha256=8924fa5ee49cdb72e3816ba57fc88a07c73e42b991dce91ea15493ed6010a5ba`, strict `default-src 'none'` CSP, zero external requests, valid HTML5 `<label for>` associations, layout-stable `.preset-btn` hover styling, and real 14/14 embedded-digest JSON verification) covering all 7 sections.
- Verified in offline Chromium 1247 at `1280x900` and `390x844` in light and dark themes: `0` console/page errors, `0` non-`file://` requests, `0` SVG text clips/overlaps, `0 px` viewport overflow on both viewports, `0 px` horizontal overflow across all 10 tables on desktop, and working interactive filters/inspectors/theme sync across all 7 sections.
- Verified **425/425 unit tests**, all 12 CLI gates, Node `v24.18.1` `test_explorer` parity across Python `3.9.18`, `3.11.18`, `3.12.16`, and `3.13.18`, Python 3.9 AST audit across all 51 `.py` files, and **82/82 immutable files** (plus `strict_inputs.py`) byte-identical.
- Synced `AGENTS.md` (adding omitted `evidence_preflight.py` and the 82-file immutable baseline), `README.md`, and `docs/FRONTIER_VS_ESTABLISHED.md`.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-13 — non-settlement evidence & `PROVENANCE.md` strict preflight (`agy/evidence-preflight-001`)

### Plan

1. Create wave branch `agy/evidence-preflight-001` stacked on `agy/preflight-coverage-001` (`a0e072d`), keeping `origin/main` untouched.
2. Add pure-stdlib, Python 3.9–3.13 compatible `evidence_preflight.py` reusing `strict_inputs.py` and `settlement_preflight.py` helpers without modifying any pinned file or existing preflight/coverage script.
3. Cover all five non-settlement chains (`handoffs-audit`, `oce-survey-provenance`, `domain-gap-rollup`, `sensitivity-sweep-parity`, and `provenance-manifest` doc-vs-disk enforcement over all 24 files and 14 embedded digests in `examples/PROVENANCE.md`).
4. Emit versioned `synthetic-aerial-evidence-preflight/1` canonical receipts under `examples/evidence-preflight/`, wire `evidence_preflight.py check` into CI (`.github/workflows/tests.yml`) and `AGENTS.md`, document the layer in `docs/evidence-preflight.md` and `README.md`, correct the Python 3.9 `audit.py` integer-digit note in `docs/FRONTIER_VS_ESTABLISHED.md`, and sync the 43-file pin inventory in `AGENTS.md`.
5. Add exhaustive positive/negative/unsafe-I/O/portability tests in `tests/test_evidence_preflight.py` and run all verification gates across Python 3.9, 3.11, 3.12, and 3.13 plus Node explorer parity and pin-immutability checks.

### Result

- Added `evidence_preflight.py`, five canonical receipts under `examples/evidence-preflight/`, `docs/evidence-preflight.md`, and `tests/test_evidence_preflight.py`.
- Fronted pinned `audit.py` and downstream non-settlement adapters through `strict_inputs.py`, closing the Python 3.9 `>4300`-digit integer, symlinked-parent, and structural work-cap gaps without modifying any pinned module.
- Enforced all 24 files and all 14 embedded JSON digests (`receipt_sha256`, `trace_sha256`, `gpx_sha256`, `evidence_sha256`) documented in `examples/PROVENANCE.md` with a zero-orphan 64-hex audit.
- Wired `python -B evidence_preflight.py check` into `.github/workflows/tests.yml` (Python 3.9, 3.11, 3.12, 3.13) and synced `AGENTS.md`, `README.md`, and `docs/FRONTIER_VS_ESTABLISHED.md`.
- Verified all 43 directly pinned files, 13 vendored base pins, `settlement_preflight.py`, `settlement_preflight_coverage.py`, and all 11 existing canonical receipts remain byte-identical.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-11 — preflight coverage parity (Wave 2B)

- Added additive `settlement_preflight_coverage.py` for settlement `001`-`003`
  contribution artifacts and the separate `006`/`007` dispatch audits, reusing
  the base strict reader, receipt, and atomic-write layer without changing
  `settlement_preflight.py` or its `004`-`007` receipts.
- Verified scenario/artifact/base/source/contract identities, per-generation
  embedded-pin minima, matching validators, audit safety invariants, and
  byte-exact regeneration; added versioned receipts and focused negative,
  drift, replay, and legacy-compatibility tests.
- Updated CI, `AGENTS.md`, README, and `docs/settlement-preflight-coverage.md`.
- Review fixes: precise contract/emitter pin wording, per-input tri-state docs,
  direct structural/safety negative tests, and resolved `repo_root` propagation
  into safety validation.

## 2026-12-09 — strict settlement input preflight (Wave B)

### Plan

1. Create branch `agy/strict-preflight-001` from clean `main`.
2. Add `strict_inputs.py` with `O_NOFOLLOW` regular-file reads, parent-symlink
   and byte-cap rejection, and strict JSON parsing (UTF-8, duplicate keys,
   nonfinite/overflowing numbers, 4300-digit integers, recursion).
3. Add `settlement_preflight.py` with `preflight` and `check`, generation
   schema pairing, bounded errors, deterministic fail-closed receipts, and safe
   output writes.
4. Add strict-reader, JSON, and preflight tests, plus the missing 006/007
   symlink CLI tests; document the layer and canonical digests.
5. Run the full verification suite and commit without touching pinned files.

### Result

- Added `strict_inputs.py`, `settlement_preflight.py`,
  `tests/test_strict_inputs.py`, `tests/test_settlement_preflight.py`, and
  `docs/settlement-preflight.md`.
- All four canonical settlement pairs produce `valid: true` receipts with zero
  errors; tampered, wrong-generation, and unsafe-I/O cases fail closed with the
  documented exit codes.
- Canonical receipts committed under `examples/settlement-preflight/`; `check`
  compares every substantive JSON value exactly, tolerates only a differing
  nonempty `python_version` runtime tag with a warning, and rejects
  `valid: false` receipts.
- Full unittest discovery, `settlement_preflight.py check`,
  `settlement_007_dispatch_audit.py check`, `settlement_007_contribution.py
  check`, `build_explorer.py --check`, and `py_compile` passed before commit.
- Pinned contracts, fixtures, and prior emitter bytes unchanged.
- Agent-run; owner review pending. No authorization is claimed.

## 2026-12-09 — strict-preflight fix2

- Deduplicated receipt error strings in `settlement_preflight.evaluate` while
  preserving first-seen order, so a `null`/non-object scenario root records one
  error and both-null records two; tests assert those exact counts.
- `check_receipts` now reads each canonical receipt through
  `strict_inputs.read_regular_file` with the 1 MiB cap and strict JSON parsing,
  so symlinked and corrupt receipts fail nonzero; tests cover a symlinked and a
  duplicate-key receipt.
- Corrected exit-code documentation: exit 2 still emits a receipt for unsafe
  input I/O, but not when the `--out` destination itself is unusable; `check`
  prints `ERROR` for symlinked or corrupt receipts, `DRIFT` for content drift, and
  `INVALID` for a `valid: false` baseline, all exiting 1. Documented dedupe
  behavior.
- Full gates green; canonical receipt bytes and pinned files unchanged.

## 2026-12-10 — portable receipt checks

- `check` keeps byte-first comparisons for every substantive receipt field and adds
  `_python_version_only_difference`: a sole differing `python_version` is
  tolerated only when both values are nonempty strings and is printed as a
  bounded `WARNING` with the receipt/runtime pair instead of `DRIFT`. A missing,
  `null`, empty, or non-string tag still drifts, and a version-tolerant receipt
  still reaches the `valid: false` -> `INVALID` check.
- Canonical receipts regenerated with the fixed generator; their literal bytes
  and SHA-256 digests include the generating `3.12.3` tag, so cross-version
  `check` runs (CI Python 3.11.18) pass with four `OK` lines.
- Tests parse fresh receipts, assert the fresh tag equals
  `platform.python_version()`, compare every other field, substitute the fresh
  tag into the committed parse and re-serialize for exact bytes; new gate tests
  patch the runtime tag to `3.11.18` (exit 0, four `OK`, no `DRIFT`) and set one
  receipt tag to JSON `null` (exit 1, `DRIFT` at `python_version`).
- Full gates green; schema `/2`, pinned fixtures, and contracts unchanged.

# Agent guidance

This repository is an AI-assisted personal hobby and learning prototype for offline synthetic aerial handoff, provenance, and workload bookkeeping. Keep public text framed that way, keep AI-assisted development visible, distinguish agent-run checks from work personally performed or reviewed by the owner, and do not add employment, resume, or solo-authorship framing.

## Scope & fail-closed boundaries (hard)

- Every fixture, audit report, rollup, sensitivity sweep, and HTML view in this repository is strictly **synthetic offline bookkeeping**.
- Preserve all fail-closed non-authorization flags across all outputs:
  - `synthetic: true`
  - `controls_robot: false`, `controls_flight: false`
  - `physical_operation_authorized: false`, `construction_authorized: false`, `site_approved: false`
  - `resolves_human_gate: false`, `human_review_still_required: true`
  - `software_auto_clears_unconfirmed_or_overdue: false`
  - `BG-001..015` remain `UNRESOLVED` with `acceptance_performed: false`
- Never pool evidence or simulated review decisions into confirmations, never claim survey control, flight readiness, or physical validation, and never introduce coordinates, real site data, or personal data into fixtures.
- See [docs/FRONTIER_VS_ESTABLISHED.md](docs/FRONTIER_VS_ESTABLISHED.md) for the boundary between reproduced offline software behavior and unestablished physical or operational claims.

## Pure standard library & strict I/O

- Keep all runtime tools and tests pure Python standard library (zero third-party runtime packages, zero outbound network calls).
- File readers must enforce regular non-symlink files (`O_NOFOLLOW` + `S_ISREG`), explicit byte limits, duplicate JSON key rejection, and nonfinite number (`NaN`/`Infinity`/overflowing float) rejection. JSON writers must use `allow_nan=False` and avoid following symlinks.
- All 19 unpinned CLIs (`queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`, `artifact_bundle_verify.py`, `artifact_bundle_export.py`, `artifact_bundle_diff.py`, `artifact_bundle_series.py`, `explorer_report_verify.py`, `repo_integrity_audit.py`, `build_explorer.py`, `sensitivity_sweep.py`, `domain_rollup_v2.py`, `oce_evidence.py`, `survey_evidence.py`, `settlement_operations_contribution.py`, `settlement_006_contribution.py`, `settlement_007_contribution.py`, `settlement_006_dispatch_audit.py`, and `settlement_007_dispatch_audit.py`) share `cli_hygiene.py` (`RedactingArgumentParser` with automatic subparser redaction, `has_surrogates()`, `sanitize_surrogates()`, `finalize_redacted_errors()`, `sanitize_terminal_text()`, `redact_cli_text()`, `contains_float()`, host-path leak detection/redaction, `FORBIDDEN_PRIVACY_KEYS` scanning, parent-`lstat` `--repo-root` resolution, surrogate-rejecting `validate_input_name()`, surrogate-safe error bounding, canonical JSON bytes, and uniform output byte-limit checks) and preflight/write outputs via `safe_outputs.py` (`preflight_atomic_target()`, `preflight_exclusive_target()`, `preflight_empty_or_new_dir()`, `preflight_target_outside_dirs()`, `format_safe_output_error()`, `write_json_out()`, rejecting lone UTF-16 surrogates at preflight and using POSIX `O_NONBLOCK` on directory opens/fsyncs); `artifact_bundle_verify.py`, `artifact_bundle_diff.py`, `artifact_bundle_series.py`, and `explorer_report_verify.py` additionally share `strict_dir_inputs.py` (`StrictDirInputError`, `safe_display_name()`, `validate_regular_file_path()`, `inspect_strict_path()`, `inspect_strict_path_stat()`, `open_and_scan_regular_json_dir()`, `inspect_or_scan_regular_json_dir()`, `scan_regular_json_dir()`) for dual-chain ancestor `os.lstat` and POSIX `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` + `os.scandir(fd)` directory scanning. Cross-module imports between unpinned non-test Python modules must use public contracts only (`repo_integrity_audit.py static-check` enforces `cross_module_private_import_count == 0` via AST).
- Never embed host-specific workspace paths in fixtures, docs, CLI examples, or generated artifacts; use relative paths and vendored copies with exact byte counts and SHA-256 digests documented in [examples/PROVENANCE.md](examples/PROVENANCE.md).

## Pin-preservation invariants (hard)

The following **82 immutable files** (**43 directly SHA-256-pinned files** pinned by in-repo code/tests and/or cross-repo manifests, **13 vendored settlement base pin fixtures**, **6 receipt-pinned non-settlement JSON fixtures**, `examples/PROVENANCE.md`, **3 self-hashed additive preflight generators**, and **16 canonical preflight receipts** — covering all 65/65 JSON files in the repository) must stay byte-identical unless an explicit coordinated Integration Pulse authorizes updating pins:

- Pinned non-settlement modules (4):
  - `audit.py` (`1215291d...`)
  - `batch_domain_rollup.py` (`0ef4aef4...`) — frozen v1 rollup; put v2 rollup enhancements in `domain_rollup_v2.py`
  - `domain_survey_evidence.py` (`5d866fb0...`)
  - `review_decision.py` (`eb3f3165...`)
- Pinned non-settlement fixtures (12):
  - `handoffs.json` (`f3989d73...`)
  - `examples/survey-evidence.json` (`e75cb33a...`)
  - `examples/gap-cluster-survey-evidence.json` (`8e1a7d93...`), `examples/gap-cluster-survey-coverage.json` (`ae0b6596...`)
  - `examples/gap-spread-survey-evidence.json` (`cd92b0be...`), `examples/gap-spread-survey-coverage.json` (`b7634960...`)
  - `examples/oce-humanoid-work-packages.json` (`b4b8119c...`)
  - `examples/habitat-orbital-resource-exploration.json` (`7001ff9f...`)
  - `examples/farm-gap-survey-evidence.json` (`0134ab87...`), `examples/farm-gap-survey-coverage.json` (`3a174f6f...`)
  - `examples/agriculture-yard-target.json` (`c3bff86b...`)
  - `examples/multi-job-retrieval-handoffs.json` (`984340cd...`)
- Pinned settlement contract and emitter modules (9):
  - `settlement_contribution.py` (`09b098cc...`), `settlement_multisite.py` (`303ac60c...`), `settlement_operations.py` (`fb45a501...`)
  - `settlement_004_contract.py` (`79caca0e...`), `settlement_004_contribution.py` (`30fc3b12...`)
  - `settlement_005_contract.py` (`e7835fac...`), `settlement_005_contribution.py` (`66a15abd...`)
  - `settlement_006_contract.py` (`334ecaba...`), `settlement_007_contract.py` (`90c3245a...`)
- Pinned settlement artifacts (18):
  - All `examples/settlement-001..007` scenarios, contributions, `examples/settlement-001/dispatch-queue.json` (`4921d828...`), `examples/settlement-002/site-feasibility.json`, and `006`/`007` dispatch audits
- Plus the **13 vendored settlement base pin fixtures** documented in [examples/PROVENANCE.md](examples/PROVENANCE.md) (verified offline by `settlement_preflight.py`, `settlement_preflight_coverage.py`, and `evidence_preflight.py`), the **6 receipt-pinned non-settlement JSON fixtures** (`aerial-oce-evidence.json`, `handoffs-with-delayed-evidence.json`, `handoffs-with-dependencies.json`, `handoffs.schema.json`, `oce-result-fixture.json`, `oce-result-survey-fixture.json`), `examples/PROVENANCE.md`, the **3 self-hashed additive preflight generators** (`settlement_preflight.py`, `settlement_preflight_coverage.py`, `evidence_preflight.py`), and all **16 canonical receipts** under `examples/settlement-preflight/` (4), `examples/settlement-preflight-coverage/` (7), and `examples/evidence-preflight/` (5).

## Working & verification loop

- Follow workspace-level single-repo spoke isolation (`../AGENTS.md`): keep daily edits, tests, and docs strictly inside this repository and do not read sibling repositories at runtime.
- Before finishing any change, run the full verification suite from the repository root:

```bash
python3 -B -m unittest discover -v
python3 -B -m py_compile *.py tests/*.py
python3 -B settlement_operations_contribution.py check
python3 -B settlement_004_contribution.py check
python3 -B settlement_005_contribution.py check
python3 -B settlement_006_contribution.py check
python3 -B settlement_007_contribution.py check
python3 -B settlement_006_dispatch_audit.py check
python3 -B settlement_007_dispatch_audit.py check
python3 -B build_explorer.py --check
python3 -B settlement_preflight.py check
python3 -B settlement_preflight_coverage.py check
python3 -B evidence_preflight.py check
python3 -B queue_lifecycle.py check
python3 -B review_triage.py check
python3 -B staffing_envelope.py check
python3 -B artifact_bundle_verify.py check
python3 -B artifact_bundle_export.py check
python3 -B artifact_bundle_diff.py check
python3 -B artifact_bundle_series.py check
python3 -B explorer_report_verify.py check
python3 -B repo_integrity_audit.py static-check
```

- For a single-command offline audit that verifies all 82 immutable files plus `strict_inputs.py` (83 frozen files, 65/65 JSONs), Python 3.9 AST portability, fail-closed hygiene/privacy (including permanent static AST ratchets enforcing `cross_module_private_import_count == 0`, `node_eval_violation_count == 0`, `raw_argparser_violation_count == 0`, and `direct_dedupe_error_violation_count == 0`), and all 19 CLI check gates together, run `python3 -B repo_integrity_audit.py check`.
- When changing fixtures, `build_explorer.py`, `explorer_payload.py`, `explorer_assets.py`, `explorer_compaction.py`, `explorer_inspector_engine.py`, or `explorer_inspector_ui.py`, regenerate `docs/index.html` with `python3 -B build_explorer.py` and re-run `python3 -B build_explorer.py --check`.
- Explorer v8 Section 10 (`#inspector`, backed by zero-dependency leaf `explorer_inspector_ui.py` for Section 10 CSS/HTML/UI JS, `explorer_inspector_engine.py` for `REPORT_VERIFY_JS`, generic leaf `explorer_compaction.py` for pure-stdlib JS/CSS/HTML compaction, `explorer_bundle_oracle.py` for the pure-stdlib Python v8 reference oracle, and compatibility facade `explorer_report_inspector.py` exposing all 41 `__all__` symbols (40 re-exports from `explorer_bundle_oracle`, `explorer_compaction`, `explorer_inspector_engine`, and `explorer_inspector_ui` + `compact_base_engine_js()` lazily delegating to `explorer_assets.compact_base_engine_js`) without forcing static HTML generation to import `explorer_report_inspector.py` or `explorer_bundle_oracle.py`) performs strictly read-only schema/fail-closed/hygiene/conservation/lineage verification matching `artifact_bundle_verify.verify_bundle(..., replay=False)` and `explorer_bundle_oracle.verify_v8_bundle_bytes()` (re-exported by `explorer_report_inspector.py` with `verify_v7_bundle_bytes` and `verify_v6_bundle_bytes` kept as aliases; `explorer_bundle_oracle.py` imports only stdlib + `cli_hygiene` + `strict_inputs`, zero circular imports) across all 11 offline schemas (`synthetic-aerial-handoffs/1`, all 7 analytical schemas, `synthetic-aerial-artifact-bundle-export/1`, `synthetic-aerial-artifact-bundle-diff/1`, and `synthetic-aerial-artifact-bundle-series/1`), including co-dropped export-manifest SHA-256 verification, strict `before`/`after` side-intersection checks for bundle diffs, N-bundle slot-intersection plus verbatim step/`net` transition matching and interactive SVG multi-step trajectory plots for bundle series, 1-click built-in client-side synthetic sample previews (`#inspectorPreviewExportBtn`, `#inspectorPreviewDiffBtn`, `#inspectorPreviewSeriesBtn`, synthesized offline via `buildSyntheticSamplePreview()` + pure-JS `sha256Hex()` from embedded study fixtures, routed through `inspectSingleBytes()`, and flagged by `#inspectorPreviewBanner` which hides automatically on real file drop/select, Validate click, template load, or Clear Local Data), cumulative `<= 16,777,216`-byte (`REPORT_MAX_BUNDLE_BYTES`) pre-read, post-read, and sequential `inspectSingleBytes()` bundle caps, `errors_truncated` propagation and UI truncation notice, bare host-path username redaction before path splitting across CLI hints/downloads/receipts, emits all 9 `FAIL_CLOSED_FLAGS` on its copyable and offline-downloadable `local-inspector-receipt/1` (`#inspectorDownloadReceiptBtn` + `#inspectorReceiptHint` and fail-closed `#inspectorBundleDownloadBtn` gated by `selectDownloadableArtifact()` so invalid/rejected artifacts are never offered for download, using strictly sanitized ASCII `.json` filenames via `sanitizeDownloadFilename()` and copyable `explorer_report_verify.py verify` + `--replay` CLI hints with DOM-only 1-click `Copy CLI` buttons featuring keyboard-focus-retaining `fallbackCopy()`, `Map`-tracked `{ tid, idleLabel }` timers cancelled and restored on Clear/reset/activation, `readSeq`/`copySeq`/hidden-ancestor-guarded async clipboard callbacks, and `#inspectorStatusLive` copy announcements), and directs cryptographic `--replay`, bundle diffing, and series analysis to Python CLI. Section 11 (`#staffing`) is precomputed from `staffing_envelope.py`'s public `sweep_document()` and `evaluate_settlement_007_envelope()` API only, over `build_explorer.STAFFING_ENVELOPE_GRIDS` (shared with `test_explorer.py`). Keep that payload integer/boolean/string/`null` only (no floats, no analyzer `generator` digest, no full input digest, no `shift_utilization_ratio`) and under `120,000` bytes; Explorer JS, CSS, and HTML are split across acyclic `explorer_payload.py` (collection + lossless pack/unpack), `explorer_compaction.py` (generic leaf importing `re` only for `compact_js`, `compact_css`, `compact_html`), `explorer_inspector_engine.py` (`REPORT_VERIFY_JS` importing only `explorer_compaction.compact_js`), `explorer_inspector_ui.py` (zero-dependency leaf for Section 10 CSS/HTML/UI JS), `explorer_report_inspector.py` (pure compatibility facade exposing all 41 `__all__` symbols — 40 re-exports from `explorer_bundle_oracle`, `explorer_compaction`, `explorer_inspector_engine`, and `explorer_inspector_ui` plus `compact_base_engine_js()` lazily delegating to `explorer_assets.compact_base_engine_js`, plus non-`__all__` `_compact_js`), `explorer_assets.py` (embedded JS/CSS templates and `compact_base_engine_js()` importing `explorer_compaction`, `explorer_inspector_engine`, and `explorer_inspector_ui` with WCAG 1.4.11 `--control-border` interactive borders, explicit `::placeholder` contrast, `:focus-visible` outlines on `.skip-link`/`.inspector-file-input`/`.receipt-pre`, and mobile `.svg-frame svg` horizontal scrollability), and thin HTML renderer/CLI facade `build_explorer.py` (public-only cross-module imports avoiding `explorer_report_inspector.py` and `explorer_bundle_oracle.py`, enforcing shared `TARGET_HTML_BYTES = 500_000` and `TARGET_CSS_BYTES = 15_000`, `tabindex="0" role="region"` on all 8 static `.svg-frame`s + `#inspectorReceiptPre` + dynamic `#seriesSvgFrame`, `<caption class="sr-only">` across all 22 static tables + dynamic Section 10 `appendTable()` tables, focused ARIA live-region hygiene on `#inspectorPreviewBanner`/`#inspectorLineageBanner`/`#inspectorStatusLive`/`#inspectorErrorBox`, and `#inspectorClearBtn` focus retention in `explorer_inspector_ui.py`), compacted via public `explorer_compaction.{compact_js, compact_css, compact_html}()` (re-exported by `explorer_report_inspector.py` alongside `compact_base_engine_js()` lazily delegating to `explorer_assets.compact_base_engine_js()`) and losslessly packed via `build_explorer.pack_explorer_payload()` (paired with defensive deep-cloning `unpackExplorerData()` inside the audit-engine block, proved `assert.deepStrictEqual` in Node) so generated `docs/index.html` stays strictly under `500,000` bytes (`497,000` bytes, `sha256=6bcd23f21cac57e443ee61de7040e01022a5c07c1bcf61acfed8b7fd148f5c0f`, `3,000` B margin and well under the `575,000` B hard cap; `<style>` `14,590` B < `15,000` B); do not port any analytical solver to JavaScript and do not edit `staffing_envelope.py`, `artifact_bundle_verify.py`, `artifact_bundle_export.py`, `artifact_bundle_diff.py`, `artifact_bundle_series.py`, or `repo_integrity_audit.py` for UI work. `staffingSlaSatisfied()`, `unpackExplorerData()`, `verifyReportBundle()`, `buildSyntheticSamplePreview()`, `sanitizeDownloadFilename()`, `selectDownloadableArtifact()`, `buildReceiptVerifyCliHints()`, `buildBundleVerifyCliHint()`, and `buildBundleReplayCliHint()` live inside the `BEGIN_AUDIT_ENGINE` .. `END_AUDIT_ENGINE` block so Node.js tests verify them directly against Python via `tests/_node_harness.py` (temp-file runner, avoiding Linux's `131 KiB` `E2BIG` argv ceiling; permanently enforced by `repo_integrity_audit.audit_no_node_eval_calls()`).
- Keep `origin/main` untouched as a revert baseline unless the owner explicitly asks to update it.

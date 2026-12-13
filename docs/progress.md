# Progress log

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

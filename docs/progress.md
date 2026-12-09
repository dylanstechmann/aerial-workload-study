# Progress log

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
  compares them byte-exactly and rejects `valid: false` receipts.
- Full unittest discovery, `settlement_preflight.py check`,
  `settlement_007_dispatch_audit.py check`, `settlement_007_contribution.py
  check`, `build_explorer.py --check`, and `py_compile` passed before commit.
- Pinned contracts, fixtures, and prior emitter bytes unchanged.
- Agent-run; owner review pending. No authorization is claimed.

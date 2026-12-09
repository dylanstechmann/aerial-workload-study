# Additive strict settlement input preflight

An AI-assisted, agent-run, owner-review-pending additive preflight for the
canonical `settlement-004` through `settlement-007` scenario and
`operations-contribution` pairs. It performs strict regular-file and strict JSON
reading before the pinned vendored contract validators run, and emits a
deterministic synthetic receipt.

## Purpose

The pinned `settlement_*_contract.py` loaders use plain `Path.read_bytes()` with
no `O_NOFOLLOW`, no `S_ISREG` check, no byte cap, and no overflowing-float
rejection. Because those files are pinned byte-for-byte, this layer adds the
missing checks outside them. It is a preflight, not a replacement contract.

## Additive and pinned relationship

- New modules `strict_inputs.py` and `settlement_preflight.py`, new tests
  `tests/test_strict_inputs.py` and `tests/test_settlement_preflight.py`, and
  this document, plus additive edits to the existing `test_settlement_006.py`
  and `test_settlement_007.py` symlink CLI tests.
- The vendored `settlement_004_contract.py`..`settlement_007_contract.py` and
  every `examples/settlement-001..007/*` file remain byte-identical.
- The pinned in-memory validators (`validate_scenario`,
  `validate_contribution`) are called with `raise_on_error=False` where the
  generation supports it; settlement-004 returns error lists directly.
- Each settlement pair is rejected when its artifact schema is not the matching
  generation: `operations-contribution/2`, `/3`, `/4`, or `/5` for settlement
  `004`, `005`, `006`, or `007`. The scenario schema must be the matching
  `settlement-operations-scenario/2`..`/5` as well.

## CLI

```bash
python3 -B settlement_preflight.py preflight --settlement 007 \
  --scenario examples/settlement-007/scenario.json \
  --artifact examples/settlement-007/operations-contribution.json \
  --out /tmp/preflight-007.json
python3 -B settlement_preflight.py check
```

`preflight` accepts an optional `--repo-root PATH` (default: the current working
directory) used to render repo-relative receipt paths and passed to the pinned
validators for source-reference existence checks. `check` regenerates all four
canonical receipts in memory and reads each committed
`examples/settlement-preflight/settlement-00X.json` with the same strict
regular-file rules (non-symlink, 1,048,576-byte cap, strict UTF-8/duplicate-key
JSON). It compares the regenerated payload byte-exactly and additionally fails
when any receipt has `valid: false`; a good receipt prints one `OK` line; a
symlinked or corrupt receipt prints `ERROR`, byte drift prints `DRIFT`, and a
`valid: false` baseline prints `INVALID`, all with exit 1.

## Receipt fields

The receipt schema is `synthetic-aerial-settlement-preflight/1`. Keys are
sorted; serialization uses two-space indent, `allow_nan=False`, and one trailing
newline. There are no timestamps.

- `settlement`: `004`, `005`, `006`, or `007`.
- `scenario` / `artifact`: repo-relative POSIX path, exact byte count, and
  lowercase hex SHA-256 of the exact bytes.
- `valid`, `error_count`, `errors` (at most 20 entries), `errors_truncated`.
  Identical error strings are deduplicated while preserving first-seen order, so
  a `null` or non-object root records one error even when both the root check
  and a pinned validator report the same message. Each error string is truncated
  to 400 characters and aggregate error text is capped at 16 KiB;
  `errors_truncated` is set when the count, per-entry, or aggregate cap is hit.
  `error_count` is the deduplicated pre-truncation total.
- `checks`: `strict_regular_file`, `no_symlink_parent`, `byte_cap`, `utf8`,
  `duplicate_keys`, `nonfinite_numbers`, `schema`, `contribution_contract`.
- `authorizes: []` and the fail-closed constants `synthetic: true`,
  `controls_robot: false`, `controls_flight: false`,
  `physical_operation_authorized: false`, `construction_authorized: false`,
  `site_approved: false`, `resolves_human_gate: false`,
  `human_review_still_required: true`, and
  `software_auto_clears_unconfirmed_or_overdue: false`.
- `max_input_bytes` and a short `notes` list.

## Checks

Every input must be a regular, non-symlink final component with no symlinked
parent component, opened with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`. Directories,
FIFOs, devices, dangling links, and missing files are rejected. Parent
components are checked on the spelling of the path as given; a symlinked
current working directory is not resolved or rejected. The byte cap is
1,048,576 bytes per document. JSON parsing rejects invalid UTF-8, malformed
JSON, duplicate object keys, `NaN`/`Infinity`, non-finite or overflowing float
tokens, deeper-than-recursion nesting, integer literals above 4300 digits, and
integer literals above a lower `PYTHONINTMAXSTRDIGITS`/
`sys.set_int_max_str_digits` runtime limit. A parsed `null` root is not treated
as success: schema pairing must still match and each non-object root records an
explicit "root must be a JSON object" error. All four canonical pairs must also
pass their pinned contract validators and the generation-specific schema
pairing. Read and parse failures still emit a deterministic receipt; the
recorded byte count and SHA-256 are zero/`null` only when the bytes could not be
read.

## Exit codes

- `0`: valid receipt emitted.
- `1`: content invalid (including a `null` root); a receipt with `valid: false`
  is still emitted with summary and bounded errors on stderr. Also returned for
  `check` byte drift, a byte-identical receipt with `valid: false`, or a
  `check` comparison error.
- `2`: unsafe I/O only (symlink, missing file, directory, FIFO, device, or
  byte-cap breach on an input document). A receipt is still emitted for unsafe
  input I/O. When the `--out` destination itself is unusable (symlinked,
  non-regular, or a missing/symlinked parent) the run still exits 2, but no
  receipt can be written to that destination.

## Canonical receipt digests

Generated 2026-12-09 from the canonical pairs on branch
`agy/strict-preflight-001` (agent run; owner review pending):

| Receipt | Bytes | SHA-256 |
| --- | ---: | --- |
| `examples/settlement-preflight/settlement-004.json` | 1372 | `175e3287cc25a8a5deaaafd3dd946743d39ff6b4ddf5f35ef5a48bfbe2382a8d` |
| `examples/settlement-preflight/settlement-005.json` | 1373 | `cb1b45176e4e1ad4ba97f8c7d0754f53c74638c6d4fa9a8d21d242234dffdb9c` |
| `examples/settlement-preflight/settlement-006.json` | 1373 | `b2d3ed30303e1048d930c9d1f83f7916390891622bdf4a5aec01797f32480fd2` |
| `examples/settlement-preflight/settlement-007.json` | 1373 | `fac940c9a85dde49169c16bccf02b5a3cef5a8bbb01708014c018e12146ac726` |

Source artifact digests recorded in those receipts are the pinned
`operations-contribution.json` digests from `docs/settlement-004.md` through
`docs/settlement-007.md`.

## Strict limits

- 1,048,576 bytes maximum per document.
- 4300 integer digits maximum per literal.
- 20 receipt errors maximum.
- Symlinked final files and symlinked parent components are rejected.
- An existing regular `--out` file is overwritten in place; an existing symlink
  or non-regular destination is refused, and the parent directory must already
  exist and not be a symlink.
- Identical error strings are deduplicated in first-seen order.
- Error strings are truncated to 400 characters and aggregate error text is
  capped at 16 KiB with `errors_truncated: true`.

## Non-claims

- This preflight is not a contract replacement. The pinned validators remain
  authoritative; the preflight only adds stricter I/O and parsing in front of
  them.
- A valid receipt is synthetic offline bookkeeping only. It does not authorize
  flight, robotics, construction, site use, or any human gate, and it does not
  clear unconfirmed or overdue work.
- Owner review remains pending.

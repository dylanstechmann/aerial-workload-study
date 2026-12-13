# Additive strict preflight for non-settlement evidence chains and PROVENANCE.md

An AI-assisted, agent-run, owner-review-pending additive preflight covering all
remaining non-settlement fixtures, offline evidence chains, sensitivity-sweep
baseline parity, and `examples/PROVENANCE.md` doc-vs-disk enforcement. It reuses
the strict regular-file reader, strict JSON parser, bounded/deduplicated error
collector, receipt serializer, portable `check` comparator, and atomic output
writer from [strict_inputs.py](../strict_inputs.py) and
[settlement_preflight.py](../settlement_preflight.py) without modifying any
pinned module, pinned fixture, existing preflight tool, or existing canonical
receipt.

## Purpose

The existing [settlement_preflight.py](settlement-preflight.md) and
[settlement_preflight_coverage.py](settlement-preflight-coverage.md) layers
cover the pinned `settlement-001` through `settlement-007` artifacts. The
non-settlement adapters (`audit.py`, `oce_evidence.py`, `survey_evidence.py`,
`domain_survey_evidence.py`, `domain_rollup_v2.py`, `review_decision.py`, and
`sensitivity_sweep.py`) and the vendored digest inventory in
[examples/PROVENANCE.md](../examples/PROVENANCE.md) were not previously fronted
by `strict_inputs.py`:

- Pinned `audit.py._read_json_file()` checks `lstat` on the final component and
  `O_NOFOLLOW`/`S_ISREG`/1 MB cap/duplicate keys/nonfinite floats, but does not
  check symlinked parent components, does not apply structural work caps, and
  does not pass `parse_int` — leaving `>4300`-digit integer literals accepted on
  Python 3.9 (which predates Python 3.10.7+ `sys.set_int_max_str_digits`).
- Because `audit.py`, `domain_survey_evidence.py`, `review_decision.py`,
  `batch_domain_rollup.py`, and the vendored fixtures are SHA-256-pinned, this
  layer closes those gaps strictly outside them by reading and parsing every
  input through `strict_inputs.py` before calling the in-memory validators.
- `examples/PROVENANCE.md` documents 24 vendored/original fixture files (11
  non-settlement fixtures plus 13 settlement base pin fixtures) and 14 embedded
  JSON digests (`receipt_sha256`, `trace_sha256`, `gpx_sha256`,
  `evidence_sha256`), including external digests not duplicated in Python tests.
  The `provenance-manifest` chain parses `examples/PROVENANCE.md` strictly and
  enforces every path, byte count, file SHA-256, and embedded JSON digest
  against disk.

This layer is additive preflight bookkeeping, not a replacement for the pinned
validators, adapters, or human review.

## Chains covered

| Chain | Inputs | Pinned modules checked | Core checks |
| --- | --- | --- | --- |
| `handoffs-audit` | `handoffs.json`, `handoffs-with-dependencies.json`, `handoffs-with-delayed-evidence.json`, `examples/multi-job-retrieval-handoffs.json`, `handoffs.schema.json` | `audit.py` | Strict `strict_inputs` read/parse (`>4300`-digit ints, parent symlinks, work caps) -> `handoffs.schema.json` alignment -> in-memory `audit.validate_document` / `audit.audit_document` snapshot cutoffs, `review_queue_changes`, non-auto-clear invariants |
| `oce-survey-provenance` | `aerial-oce-evidence.json`, `oce-result-fixture.json`, `examples/survey-evidence.json`, `oce-result-survey-fixture.json` | *(none)* | In-memory `oce_evidence.validate_manifest` and `survey_evidence.validate_manifest`, byte-hash propagation, `BW-005`/`BW-021` provenance, `BG-001..015` `UNRESOLVED`, false acceptance/authorization flags, true synthetic boundary flags |
| `domain-gap-rollup` | `gap-cluster` pair, `gap-spread` pair, `examples/oce-humanoid-work-packages.json`, `farm-gap` pair, `examples/agriculture-yard-target.json`, `examples/survey-evidence.json`, `examples/habitat-orbital-resource-exploration.json` | `audit.py`, `batch_domain_rollup.py`, `domain_survey_evidence.py`, `review_decision.py` | In-memory `domain_survey_evidence.attach_domain_provenance` across 4 chains, cluster-vs-spread aggregate parity + distinct timing/digests, `domain_rollup_v2.build_rollup`, `audit.audit_document`, and `review_decision.build_review_decision` (both decisions); `BG-001..015` `UNRESOLVED`; `skipped > 0` stays `unconfirmed` and queued |
| `sensitivity-sweep-parity` | `handoffs.json`, `examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json` | `audit.py` | Strict read/parse -> deterministic in-memory and report-level `sensitivity_sweep.py` sweeps, exact baseline parity at `10 min/item` carryover and `16 orbits / 0.40 eclipse`, monotonicity, zero input mutation, fail-closed flags |
| `provenance-manifest` | `examples/PROVENANCE.md` (+ all 24 referenced files on disk) | *(none)* | Strict Markdown parsing with zero-orphan 64-hex audit and minimum coverage (`>=24` files, `>=14` embedded digests), non-symlink regular-file size & SHA-256 verification on all 24 files, strict JSON parse + embedded digest verification on all 14 embedded digests, sibling `evidence_sha256` cross-check, aggregate-only safety/privacy checks |

## CLI

```bash
python3 -B evidence_preflight.py preflight --chain handoffs-audit \
  --out /tmp/handoffs-audit.json
python3 -B evidence_preflight.py preflight --chain handoffs-audit \
  --input handoffs=/tmp/custom-handoffs.json --out /tmp/custom-receipt.json
python3 -B evidence_preflight.py preflight --chain provenance-manifest \
  --repo-root . --out /tmp/provenance-manifest.json
python3 -B evidence_preflight.py check
```

- `--chain` selects one of the five canonical chains.
- `--input ROLE=PATH` (repeatable) overrides a named input role for the chosen
  chain. Unknown roles, duplicate roles, or malformed values are usage errors
  (exit `2`).
- `--repo-root` defaults to the directory containing `evidence_preflight.py`.
  Relative `--input` paths and `PROVENANCE.md` file references resolve against
  `--repo-root`; a relative `--out` resolves against the current working
  directory. Python modules always load from the script directory (`MODULE_DIR`),
  never from an arbitrary `--repo-root`.
- `check` replays all five canonical chains in memory, strict-reads each
  committed receipt under `examples/evidence-preflight/`, compares exact bytes
  first, and tolerates only a sole differing strict decimal `MAJOR.MINOR.PATCH`
  `python_version` tag (printing a `WARNING` to stderr and `OK` to stdout).
  Substantive or formatting-only drift prints `DRIFT` (exit `1`), a
  byte-identical `valid: false` receipt prints `INVALID` (exit `1`), and an
  unreadable, symlinked, or corrupt receipt prints `CHECK_ERROR` (exit `2`).

## Receipt fields & tri-state checks

The receipt schema is `synthetic-aerial-evidence-preflight/1`. Keys are sorted
with two-space indentation, `allow_nan=False`, and one trailing newline; there
are no timestamps and no host-specific paths.

Every receipt carries `chain`, `generator` (`name`, `version`, `sha256`),
`python_version`, portable `repo_root` marker (`{"marker": "evidence_preflight.py",
"anchored": <bool>}`), per-role `inputs` (`path`, `bytes`, `sha256`,
`pinned_bytes`, `pinned_sha256`), verified `modules`, `valid`, `unsafe_io`,
deduplicated and bounded `errors` (max 20 entries, max 400 chars per entry, max
16 KiB aggregate text, `errors_truncated`, `error_count`), `checks`,
`identity_pin_count`/`identity_pin_failures`,
`module_pin_count`/`module_pin_failures`,
`provenance_file_count`/`provenance_file_failures`,
`embedded_digest_count`/`embedded_digest_failures`, deterministic `summary`,
`authorizes: []`, all fail-closed flags, strict limit constants, and `notes`.

Check keys (`"pass"`, `"fail"`, or `"not_evaluated"`):

| Check | Passes when | Fails on |
| --- | --- | --- |
| `strict_regular_file` | all primary inputs were read as non-symlink regular files and hashed | any primary read or hash failure |
| `no_symlink_parent` | parent traversal completed with no symlinked parent component | any symlinked parent component on a primary or provenance file |
| `byte_cap` | all inputs stayed within `max_input_bytes` / `max_pin_bytes` | any byte-cap breach |
| `utf8` | all inputs decoded as strict UTF-8 | invalid UTF-8 |
| `duplicate_keys` | all parsed JSON inputs parsed with unique object keys | duplicate JSON key |
| `nonfinite_numbers` | all parsed JSON inputs passed finite-float and `<=4300`-digit integer checks | `NaN`/`Infinity`, overflowing float, or `>4300`-digit integer |
| `work_cap` | all parsed JSON inputs passed depth/node/entry structural bounds | nesting > 64, nodes > 100,000, container entries > 20,000, or resource exhaustion |
| `schema` | all inputs match expected schema/structure (or `PROVENANCE.md` parses cleanly with zero orphan 64-hex digests and full coverage) | non-object root, wrong schema, malformed/truncated/conflicting `PROVENANCE.md` |
| `identity_pins` | all pinned inputs (or all 24 `PROVENANCE.md` files) match exact byte count and SHA-256 | missing/symlinked/unreadable file, byte mismatch, or SHA-256 mismatch |
| `module_pins` | all pinned Python modules required by the chain match exact byte count and SHA-256 | unreadable, tampered, or unimportable pinned module |
| `generator_hash` | running `evidence_preflight.py` SHA-256 computed | generator read/hash failure |
| `chain_validator` | in-memory chain validators / parity checks / all 14 embedded `PROVENANCE.md` digests pass | any validator, parity, non-mutation, or embedded-digest failure |
| `safety_invariants` | all fail-closed non-authorization, `BG-001..015` `UNRESOLVED`, non-auto-clear, and privacy-hygiene checks pass | any violated boundary flag, auto-clear, forbidden privacy key, or leaked workspace path |

Checks whose preconditions did not run stay `not_evaluated`, never a silent
`pass`. `valid` is true only when `error_count == 0` and every check is `pass`.

## Exit codes

- `0`: valid receipt emitted (or `check` passed for all five canonical receipts).
- `1`: content invalid (receipt with `valid: false` still emitted; also `DRIFT`
  or `INVALID` in `check`).
- `2`: usage error, unsafe primary input I/O (receipt still emitted with
  `unsafe_io: true`), unusable `--out` destination (`RECEIPT_WRITE_FAILED`, no
  receipt written), or `CHECK_ERROR` on an unreadable/symlinked/corrupt receipt
  in `check`.

## Canonical receipt digests

Generated 2026-12-13 on branch `agy/evidence-preflight-001` (agent run; owner
review pending) with Python `3.12.3`. All 43 directly pinned files, 13 vendored
settlement base pins, `settlement_preflight.py`,
`settlement_preflight_coverage.py`, and all 11 existing canonical receipts stay
byte-identical.

| Receipt | Bytes | SHA-256 |
| --- | ---: | --- |
| `examples/evidence-preflight/domain-gap-rollup.json` | 6501 | `8119bbc75cf5d966e0b2f3adb6079bdb70e4feb201e9c035e3d7c9c0c7cbe440` |
| `examples/evidence-preflight/handoffs-audit.json` | 3879 | `f765a3f69cb463b9f7b745f92ba56b063612ba407440ea387406a35acea28bb5` |
| `examples/evidence-preflight/oce-survey-provenance.json` | 3200 | `e602bc27435f56d46c336d5cb93adb0a606e8f1c5c95ba5e1935465b462c9738` |
| `examples/evidence-preflight/provenance-manifest.json` | 2476 | `f95d24b1f6d3b0e119d30aaeb2e735fd0fa83d21271da83f66028851b7a716fc` |
| `examples/evidence-preflight/sensitivity-sweep-parity.json` | 3103 | `80a188b376ab8fad43259c8394cfb4c2c63a132d50c7e858ab7ac97570662b18` |

The table above is enforced by `tests/test_evidence_preflight.py`.

## Non-claims

- This preflight is strictly additive offline bookkeeping. It does not replace
  the pinned modules (`audit.py`, `domain_survey_evidence.py`,
  `review_decision.py`, `batch_domain_rollup.py`) or existing settlement
  preflights.
- A valid receipt does not authorize flight, robotics, construction, site use,
  or any `BG-001..015` human gate, and does not auto-clear unconfirmed or
  overdue review-queue items.
- Owner review remains pending.

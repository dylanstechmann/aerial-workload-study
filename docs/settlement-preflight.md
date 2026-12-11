# Additive strict settlement input preflight

An AI-assisted, agent-run, owner-review-pending additive preflight for the
canonical `settlement-004` through `settlement-007` scenario and
`operations-contribution` pairs. It performs strict regular-file and strict JSON
reading before the pinned vendored contract validators run, verifies the
scenario's embedded base/retired pins and the pinned contract module itself, and
emits a deterministic synthetic receipt.

## Purpose

The pinned `settlement_*_contract.py` loaders use plain `Path.read_bytes()` with
no `O_NOFOLLOW`, no `S_ISREG` check, no byte cap, and no overflowing-float
rejection. Because those files are pinned byte-for-byte, this layer adds the
missing checks outside them. It is a preflight, not a replacement contract.

## Additive and pinned relationship

- New modules `strict_inputs.py` and `settlement_preflight.py`, new tests
  `tests/test_strict_inputs.py` and `tests/test_settlement_preflight.py`, and
  this document. Existing root CLI tests are unchanged.
- The vendored `settlement_004_contract.py`..`settlement_007_contract.py` and
  every existing `examples/settlement-001..007/*` file remain byte-identical.
  Pinned base fixtures that the scenarios referenced but that were absent here
  (allocations, ledgers, closures, frozen settlement-004 contributions, and the
  settlement-003 allocation) are vendored byte-exactly alongside them; see
  [Pinned base fixtures](#pinned-base-fixtures).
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

`preflight` accepts an optional `--repo-root PATH`. Its default is the directory
containing `settlement_preflight.py`, not the current working directory.
Relative `--scenario` and `--artifact` inputs resolve against `--repo-root`; a
relative `--out` resolves against the current working directory. An unusable or
missing `--repo-root` is a usage error. Receipted input paths stay repo-relative
POSIX strings.

`check` regenerates all four canonical receipts in memory and reads each
committed `examples/settlement-preflight/settlement-00X.json` with the same
strict regular-file rules (non-symlink, 1,048,576-byte cap, strict
UTF-8/duplicate-key JSON). Exact byte comparison is the first gate. When the
bytes differ, both payloads are parsed and every JSON value must match exactly
except for a sole valid `python_version` difference: a differing tag that
matches the strict decimal `MAJOR.MINOR.PATCH` grammar on both sides is
reported as a `WARNING` with the receipt and runtime values and tolerated, while
any other difference, including a missing, `null`, empty, non-string, whitespace
padded, or extra-field tag, drifts. A JSON-equivalent re-encoding
therefore passes only when the version tag also differs, while formatting-only
drift with equal tags reports `<serialization>`. Literal receipt bytes and
SHA-256 digests always include the generating interpreter tag. `check`
additionally fails when any receipt has
`valid: false`; a good receipt (including a version-tolerant one) prints one
`OK` line, a tampered or stale receipt prints `DRIFT`, a byte-identical receipt
with `valid: false` prints `INVALID`, and an unreadable or unparseable receipt
prints `CHECK_ERROR`. `DRIFT` names the differing key or `<serialization>`, and
`INVALID` names the failing check.

## Receipt fields

The receipt schema is `synthetic-aerial-settlement-preflight/2`. Keys are
sorted; serialization uses two-space indent, `allow_nan=False`, and one trailing
newline. There are no timestamps and no host-specific paths.

- `settlement`: `004`, `005`, `006`, or `007`.
- `generator`: generator file name, generator version, and SHA-256 of the exact
  running `settlement_preflight.py` bytes.
- `contract`: contract module file name, actual bytes and SHA-256 (or `null`
  when unreadable), and the pinned bytes and SHA-256 it was compared against.
- `python_version`: `platform.python_version()` of the emitting interpreter.
  It is a runtime tag: `check` tolerates a differing value only when both sides
  match the strict decimal `MAJOR.MINOR.PATCH` grammar, while the literal
  receipt bytes and digest still record the generating tag.
- `repo_root`: portable marker `{"marker": "settlement_preflight.py",
  "anchored": <bool>}`; `anchored` is true when `--repo-root` resolves to the
  directory containing the generator.
- `scenario` / `artifact`: repo-relative POSIX path, exact byte count, and
  lowercase hex SHA-256 of the exact bytes.
- `valid`, `error_count`, `errors` (at most 20 entries), `errors_truncated`.
  Identical error strings are deduplicated while preserving first-seen order, so
  a `null` or non-object root records one error even when both the root check
  and a pinned validator report the same message. Each error string is truncated
  to 400 characters and aggregate error text is capped at 16 KiB;
  `errors_truncated` is set when the count, per-entry, or aggregate cap is hit.
  `error_count` is the deduplicated pre-truncation total.
- `checks`: see [Checks](#checks). Values are the tri-state strings `"pass"`,
  `"fail"`, or `"not_evaluated"`.
- `pin_count`, `pin_failures`: embedded pins collected and pin failures
  (insufficient coverage; missing/invalid path, size, or digest metadata; missing
  file; byte mismatch; or digest mismatch).
- `unsafe_io`: true when the run classifies as unsafe input I/O and exits 2;
  false for content-invalid runs (including malformed embedded pin data) that
  exit 1.
- `authorizes: []` and the fail-closed constants `synthetic: true`,
  `controls_robot: false`, `controls_flight: false`,
  `physical_operation_authorized: false`, `construction_authorized: false`,
  `site_approved: false`, `resolves_human_gate: false`,
  `human_review_still_required: true`, and
  `software_auto_clears_unconfirmed_or_overdue: false`.
- `max_input_bytes`, `max_pin_bytes`, `max_json_depth`, `max_json_nodes`,
  `max_container_entries`, and a short `notes` list.

## Checks

Every scenario and artifact must be a regular, non-symlink final component with
only directories as parent components and no symlinked parent component,
opened with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`. Directories, FIFOs, devices, dangling links,
and missing files are rejected. Parent components are checked on the spelling of
the path as given; a symlinked current working directory is not resolved or
rejected. The scenario/artifact byte cap is 1,048,576 bytes per document; pin
files are capped at their expected byte count, or 8 MiB when a legacy scalar pin
records no size.

JSON parsing rejects invalid UTF-8, malformed JSON, duplicate object keys,
`NaN`/`Infinity`, non-finite or overflowing float tokens, deeper-than-limit
nesting, integer literals above 4300 digits, and integer literals above a lower
`PYTHONINTMAXSTRDIGITS`/`sys.set_int_max_str_digits` runtime limit. Structural
work bounds run before `json.loads` and before any validator: at most 64 nesting
levels, 100,000 JSON nodes, and 20,000 entries in one container. `MemoryError`
and `RecursionError` are caught around reads, parsing, and validation and still
produce a bounded invalid receipt. An embedded pin that records a non-integer,
boolean, or negative `*_bytes` limit, or a path containing a NUL, is a content
failure: the pin fails, the receipt is invalid, and the exit code is 1.

A parsed `null` root is not treated as success: schema pairing must still match
and each non-object root records an explicit "root must be a JSON object" error.

Check keys:

| Check | Passes when | Fails on |
| --- | --- | --- |
| `strict_regular_file` | both documents were read | any read failure |
| `no_symlink_parent` | parent traversal completed with no symlinked component | a symlinked parent |
| `byte_cap` | both documents were read within the cap | a byte-cap breach |
| `utf8` | both documents decoded as UTF-8 | invalid UTF-8 |
| `duplicate_keys` | both documents parsed | a duplicate key |
| `nonfinite_numbers` | both documents parsed | `NaN`/`Infinity`, non-finite float, or over-long integer |
| `work_cap` | both documents passed the structural bounds | depth/node/entry breach or resource exhaustion |
| `schema` | both roots are objects with the generation schema | any root or schema mismatch |
| `pins` | every embedded pin has valid metadata, exists with matching bytes and digest, and the minimum count is present | missing, non-string, or invalid path/size/digest metadata; insufficient coverage; a missing pin, byte mismatch, or digest mismatch |
| `contract_pin` | the contract module matches its pinned size and digest | a changed or unreadable module |
| `generator_hash` | the running generator's SHA-256 was computed | generator read or hash exhaustion |
| `contribution_contract` | the pinned validator returns no errors | any validator error |

Checks whose preconditions never ran are `not_evaluated`, never a silent
`pass`. A failed read leaves `utf8`, `duplicate_keys`, `nonfinite_numbers`,
`work_cap`, `schema`, `pins`, and `contribution_contract` `not_evaluated`; a
failed parse leaves `schema`, `pins`, and `contribution_contract`
`not_evaluated`; and a failed scenario validation leaves
`contribution_contract` `not_evaluated`. A NUL in a path leaves
`no_symlink_parent` `not_evaluated`. A `MemoryError` from hashing leaves the
affected digest `null` and fails `strict_regular_file`, `pins`, or
`contract_pin`, or `generator_hash` while still emitting a content-invalid
receipt. `valid` is
recomputed as "every check is `pass` and `error_count` is zero".

All four canonical pairs must also pass their pinned contract validators, the
generation-specific schema pairing, and every embedded pin. Read and parse
failures still emit a deterministic receipt; the recorded byte count and SHA-256
are zero/`null` only when the bytes could not be read.

## Pinned base fixtures

Scenarios embed `base_scenario` and `retired_repos` references with expected
byte counts and SHA-256 digests. The preflight collects every `*_path` with its
matching `*_bytes`/`*_sha256` (and the settlement-003 scalar `sha256`/
`allocation_sha256` through `base_scenario.scenario_id`), strict-reads each one
under `--repo-root`, and reports missing files, byte mismatches, and digest
mismatches. Every pin needs a nonempty string path and a 64-character lowercase
hex SHA-256; path-style base and retired pins also need a positive integer byte
size. The settlement-004 legacy scalar form may omit sizes but not digests.
Unsafe absolute, empty, or `..` pin paths and non-string path metadata are
rejected as `pins` failures.

The preflight additionally requires at least `2`, `9`, `9`, and `11` pins for
settlement `004` through `007`, derived from the required contract keys and the
canonical fixtures, so a scenario that silently loses `base_scenario` or retired
pins fails `pins` even when the generation validators still accept it.

These files were vendored byte-exactly from the `habitat-resource-sandbox`
producer checkout so the pins are locally verifiable. They are fixtures only;
they do not become contract inputs.

| Vendored pin | Bytes | SHA-256 |
| --- | ---: | --- |
| `examples/settlement-003/allocation/allocation.json` | 292932 | `03122bf6e83c49f1d98fe61b181196f859a70617f59e6a5668a1f9b4c1a41fac` |
| `examples/settlement-004/allocation/allocation.json` | 475173 | `2ac77b6595e4fc3edaa0bf9a10736ccd14cf9977479bf31e48377c2fe329f90f` |
| `examples/settlement-004/deep-space-ship-ledgers-v2.json` | 49884 | `a454387f3a9640b0a123eab80d4943db8b4a233a339245838b4953b2645945d9` |
| `examples/settlement-004/contributions/open-perfusion-rig.json` | 9265 | `a50b03113959c6033e813b6f4c171716190829548a0f278ee26f8c3a8d589580` |
| `examples/settlement-004/contributions/organoid-oxygen-lab.json` | 9350 | `3147d836a0aef432347e1a23a6fd1fa7e875bb5560171696b8260488e21d0b86` |
| `examples/settlement-004/contributions/organoid-phenotyping.json` | 12791 | `62a76184b31ba1552f7a9b09fca99365114577cd5f29a495c0cb818317b7790b` |
| `examples/settlement-004/contributions/regen-benchmark-kit.json` | 6399 | `8d6a4569e6ba2920aae448b6cbd07e8c84f9631263a8b33e09bd08d21ec0b65a` |
| `examples/settlement-004/contributions/senescence-module-score.json` | 9854 | `7d3cf133718dfc19dda35f8263be750958628f06ab9c3105079653fe4c693a24` |
| `examples/settlement-004/contributions/senolytic-likeness-screen.json` | 6702 | `1d221852f696529d7c8e3921076be5a00437751c6ef661a691899627f6306139` |
| `examples/settlement-005/allocation/allocation.json` | 1468270 | `9fb0aadcd290c60f155ef4da096dcb9b797b63fb6bf743c3ead6e6d26f18d178` |
| `examples/settlement-006/allocation/allocation.json` | 1592555 | `c0ba3a89a0501267e5c3a54ebf138d2a6adfd78c59292f9a857c6e4ace77c7c9` |
| `examples/settlement-006/habitat-bus-closure-study.json` | 35029 | `56b808f8bb82fdecefa9cb1d95e271379a0da8b214777a9e7b1ae2253742a9a6` |
| `examples/settlement-006/deep-space-radiator-o2-closure.json` | 110129 | `b1bf34a7712a2a0507f8b34c53a48408ff60173cffa70f97eca0225ade607fa6` |

`examples/settlement-003/scenario.json` was already vendored and is unchanged.

## Contract pin

Each settlement maps to one vendored contract module and its documented size and
SHA-256 (`docs/settlement-004.md` through `docs/settlement-007.md`). The module
is resolved from the repository directory containing
`settlement_preflight.py`, not from ambient `sys.path` order, read with the
strict reader, and compared. Any unexpected byte change, replacement, or
deletion flips `contract_pin` to `fail` and records an error; a passing pin
still lets the validator run.

## Exit codes

- `0`: valid receipt emitted.
- `1`: content invalid (including a `null` root); a receipt with `valid: false`
  is still emitted with summary and bounded errors on stderr. Also returned for
  `check` content drift (`DRIFT`) or a byte-identical receipt with `valid: false`
  (`INVALID`).
- `2`: usage or unsafe I/O (bad `--repo-root`; a symlink, missing file or
  missing or non-directory parent component, directory, FIFO, device, or
  byte-cap breach on an input document; unreadable, corrupt, or symlinked
  `check` receipt; unusable,
  looping, dangling, permission-denied, or unwritable `--out` destination). A
  receipt is still emitted for unsafe input I/O.

A missing embedded pin *file* inside a readable scenario is content-invalid
(exit 1, `pins` fail), while a missing parent directory of the `--scenario` or
`--artifact` document itself is unsafe I/O (exit 2). A NUL in an input or pin
path is content-invalid (exit 1).

When a receipt cannot be written to `--out`, the run prints
`RECEIPT_WRITE_FAILED`, still prints the verdict and the bounded error list to
stderr, and exits 2. A valid verdict is printed as `VALID (receipt not
written)` rather than `OK`, so the label matches the failed write. An output
parent symlink loop is resolved before use and reported as a write failure. The
resolved output parent directory appears only in that error text, never in the
receipt.

## Output destination

An existing regular `--out` file is replaced atomically: the receipt is written
to a same-directory temporary file, flushed with `fsync`, and renamed with
`os.replace`, so a failed write removes the temporary file and leaves any
previous destination untouched. On POSIX, permissions are copied from an
existing destination (`0644` for a new file); `fchmod` is used where available,
with an `os.chmod` temporary-path fallback elsewhere. A close error after a
successful replacement does not fail the run. An existing symlink or non-regular
destination is refused. The parent directory must already exist as a
directory; a symlinked parent (including a symlink chain) is resolved and
allowed, while the final output component itself must not be a symlink. A
relative `--out` always resolves against the current working directory. Output
bytes are deterministic for the same inputs, generator, contract, and Python
version. Across interpreters the only tolerated difference is a differing
`python_version` tag that matches the strict decimal `MAJOR.MINOR.PATCH`
grammar on both sides, which `check` reports and still accepts; the literal
bytes and digests keep the generating tag.

## Canonical receipt digests

Regenerated 2026-12-11 from the canonical pairs with the integrity-hardened
generator on branch `agy/preflight-integrity-001` (agent run; owner review
pending). Digests include the emitting `python_version` tag `3.12.3`:

| Receipt | Bytes | SHA-256 |
| --- | ---: | --- |
| `examples/settlement-preflight/settlement-004.json` | 2314 | `fbfa8e78de5fb103947cb640e829aaa91c0982f09a44e52c2fb828203ac9a95f` |
| `examples/settlement-preflight/settlement-005.json` | 2315 | `efb679675ec056bcb0bebf4a9ff53b702687b0709d4b1fb0d2832abe9cfd1382` |
| `examples/settlement-preflight/settlement-006.json` | 2315 | `4699e465b17d7dc37523e42351ef3261d821de91cfd9d249e4f91e222bc00863` |
| `examples/settlement-preflight/settlement-007.json` | 2318 | `817cdf9c6f2d2e928ae70dfb99e596a457d09a51afceb156f6bc95428fd06d1b` |

Source artifact digests recorded in those receipts are the pinned
`operations-contribution.json` digests from `docs/settlement-004.md` through
`docs/settlement-007.md`. Only these preflight receipts changed; no settlement
fixture changed. The table is test-enforced:
`tests/test_settlement_preflight.py` asserts exactly these four rows in order
and verifies each documented count and digest against the committed canonical
bytes.

## Strict limits

- 1,048,576 bytes maximum per scenario/artifact document; pin documents are
  capped at their pinned byte count (8 MiB for legacy scalar pins without one).
- 64 nesting levels maximum.
- 100,000 JSON nodes maximum.
- 20,000 entries maximum in one container (deliberately below the node cap so
  the entry bound is reachable first for wide arrays).
- 4300 integer digits maximum per literal.
- 20 receipt errors maximum.
- Symlinked final input files, symlinked input parents, and non-directory input
  parents are rejected; symlinked output parents are allowed.
- Identical error strings are deduplicated in first-seen order.
- Error strings are truncated to 400 characters and aggregate error text is
  capped at 16 KiB with `errors_truncated: true`.

## Non-claims

- This preflight is not a contract replacement. The pinned validators remain
  authoritative; the preflight only adds stricter I/O, parsing, structural, and
  pin checks in front of them.
- A valid receipt is synthetic offline bookkeeping only. It does not authorize
  flight, robotics, construction, site use, or any human gate, and it does not
  clear unconfirmed or overdue work.
- Owner review remains pending.

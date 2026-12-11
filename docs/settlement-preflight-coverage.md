# Additive settlement preflight coverage for 001-003 and the 006/007 dispatch audits

An AI-assisted, agent-run, owner-review-pending additive coverage layer for the
canonical `settlement-001`, `settlement-002`, and `settlement-003` artifacts and
for the separate `settlement-006`/`settlement-007` dispatch-audit artifacts. It
reuses the strict I/O, strict JSON, bounded-error, receipt, and atomic-write
machinery from [settlement-preflight.md](settlement-preflight.md) without
changing `settlement_preflight.py`, its schema, its generator version, or its
canonical `004`-`007` receipts.

## Purpose

The existing strict preflight covers only the pinned `settlement-004`..`007`
scenario/contribution pairs. Settlement `001`..`003` use earlier contribution
contracts, and the `006`/`007` dispatch audits are generated audit artifacts
rather than contribution receipts. This coverage command applies the same
strict read/parse/structural gates, verifies each generation's pinned scenario,
artifact, contract, base, and source identities and the scenario's embedded
pins, then calls the matching in-repo or vendored validator. Dispatch audits
have no contribution validator, so they are structurally validated and
re-emitted byte-exactly instead. The two families never share a kind or a
receipt file.

This is coverage, not a contract replacement. The pinned validators and
generators remain authoritative.

## CLI

```bash
python3 -B settlement_preflight_coverage.py coverage --settlement 001 \
  --artifact-kind contribution \
  --scenario examples/settlement-001/scenario.json \
  --artifact examples/settlement-001/contribution.json \
  --out /tmp/coverage-001.json
python3 -B settlement_preflight_coverage.py check
```

`--artifact-kind` selects one of the canonical artifact kinds:

| Settlement | Kinds |
| --- | --- |
| `001` | `contribution`, `dispatch-queue` |
| `002` | `contribution`, `site-feasibility` |
| `003` | `operations-contribution` |
| `006` | `dispatch-audit` |
| `007` | `dispatch-audit` |

A kind that is not valid for the settlement is a usage error (exit 2).
`--repo-root` defaults to the directory containing the coverage generator.
Relative `--scenario`/`--artifact` inputs resolve against it; a relative `--out`
resolves against the current working directory.

`check` regenerates all seven canonical receipts in memory, strict-reads each
committed receipt under `examples/settlement-preflight-coverage/`, compares
bytes first, and tolerates only a sole differing strict decimal
`MAJOR.MINOR.PATCH` runtime tag. `DRIFT`, `INVALID`, and `CHECK_ERROR` have the
same meanings and exit codes as the base preflight `check`.

## Validators, pins, and regeneration

Each pair is gated on its generation-specific scenario and artifact schema.
The matching validators are called in memory:

- `settlement-001`: `settlement_contribution.validate_scenario` /
  `validate_contribution`;
- `settlement-002`: `settlement_multisite.validate_scenario_v2` /
  `validate_contribution_v2`;
- `settlement-003`: `settlement_operations.validate_scenario` /
  `validate_contribution` with `--repo-root` source-ref checks;
- `settlement-006`/`007` dispatch audits: contract scenario validators plus
  audit-specific structural, cross-link, source-list, and zero-collision /
  non-auto-clear safety checks.

Embedded `base_scenario`/`retired_repos` pins are strict-read and checked by
path, byte count, and SHA-256. The settlement-003 base scenario is a scalar
`scenario_id`/`sha256` pin and must resolve to the pinned settlement-002
scenario. Minimum embedded-pin coverage is derived from each contract:
`0`, `0`, `1`, `9`, and `11` for `001`, `002`, `003`, `006`, and `007`.

Identity requirements are also derived from the fixtures, not a blanket count:

- the scenario and artifact must match their documented byte count and digest;
- audit/site-feasibility sources (`handoffs.json`, the orbital fixture,
  `audit.py`, `settlement_multisite.py`) must match documented pins;
- settlement-003 `source_ref` files (`audit.py`,
  `domain_survey_evidence.py`, `review_decision.py`) and its base scenario must
  match documented pins;
- the validators and generators themselves are contract-pinned by byte count
  and digest.

`regeneration` re-emits contribution/dispatch artifacts through their own
generators (`build_settlement_contribution`, `build_multisite_artifacts`,
`build_operations_contribution`, or `build_dispatch_audit`) and compares exact
canonical bytes. Dispatch audits therefore verify the actual audit artifact and
are never confused with contribution receipts.

## Receipt

The receipt schema is `synthetic-aerial-settlement-preflight-coverage/1`.
It records `settlement`, `artifact_kind`, generator identity, contract
identity, runtime tag, repo-root marker, scenario/artifact paths, sizes,
digests and pinned digests, bounded errors, tri-state checks, both
`pin_count`/`pin_failures` and `identity_pin_count`/`identity_pin_failures`,
`unsafe_io`, `authorizes: []`, the fail-closed constants, and the structural
limits. Keys are sorted with two-space indentation and one trailing newline;
there are no timestamps.

Check keys add `identity_pins`, `artifact_validator`, `safety_invariants`, and
`regeneration` to the base reader/parser/schema/pin/contract/generator checks.
Checks whose preconditions never ran stay `not_evaluated`. A read failure keeps
validator, safety, identity, and regeneration checks unevaluated; a parse
failure keeps schema, pins, and the staged checks unevaluated; a failed
scenario validation keeps the artifact validator unevaluated.

## Exit codes

- `0`: valid receipt emitted.
- `1`: content invalid (including malformed pin metadata or a `null` root); a
  bounded invalid receipt is still emitted.
- `2`: usage or unsafe input/output I/O.

## Canonical receipt digests

Regenerated 2026-12-11 on branch `agy/preflight-coverage-001` (agent run; owner
review pending) with the controller Python `3.12.3`. Only the coverage receipts
below were added; the base `004`-`007` receipts and all settlement fixtures stay
byte-identical.

| Receipt | Bytes | SHA-256 |
| --- | ---: | --- |
| `examples/settlement-preflight-coverage/settlement-001-contribution.json` | 2841 | `c36ec2ec47fdac5be6763059cc46949b9c92d14f4301312b30c3208a2c41bd48` |
| `examples/settlement-preflight-coverage/settlement-001-dispatch-queue.json` | 2845 | `e77b92f996251e75d6300b9dbe669764fbb15a96ea9154406c1f95ce7230a74e` |
| `examples/settlement-preflight-coverage/settlement-002-contribution.json` | 2840 | `0219e26163e91df1b30a933b72f89a2209d8c6ea88ebba72e8c5346bcc855efc` |
| `examples/settlement-preflight-coverage/settlement-002-site-feasibility.json` | 2848 | `adc0a45f1947775112287be406390af21087e1d6b05d119c1dae0fdb00d2f034` |
| `examples/settlement-preflight-coverage/settlement-003-operations-contribution.json` | 2863 | `06f2746cf6675b8b7ae8295f6e93de2cca19bf838e6fdecb9d3f16e98bda23d7` |
| `examples/settlement-preflight-coverage/settlement-006-dispatch-audit.json` | 2874 | `f9a2895197b7bad7bc6e5e538f129c0283109622fe49f15ecc923b817e6e898f` |
| `examples/settlement-preflight-coverage/settlement-007-dispatch-audit.json` | 2877 | `fa8c6f4981bea254c10d656659bc9434784ccfd40da9daee19dd2c9e344bacfe` |

The table is test-enforced.

## Non-claims

- The coverage layer is additive; it does not replace the pinned contracts,
  validators, generators, or the base preflight.
- A valid receipt is synthetic offline bookkeeping only. It does not authorize
  flight, robotics, construction, site use, or any human gate, and it does not
  clear unconfirmed or overdue work.
- Owner review remains pending.

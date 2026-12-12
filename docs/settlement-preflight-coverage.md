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
pins. Contribution kinds then call their matching in-repo or vendored
validator; the dispatch queue, site feasibility, and dispatch audits have no
contribution validator, so their `artifact_validator` records structural and
safety checks and they are re-emitted byte-exactly instead. The two families
never share a kind or a receipt file.

This is coverage, not a contract replacement. Pinned contract validators and
canonical generators remain authoritative.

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
Relative `--scenario`/`--artifact` inputs and all pin reads resolve against it; a
relative `--out` resolves against the current working directory. Contract
modules and canonical builders still load from the script directory when
`--repo-root` points elsewhere, so cross-checking a copied tree never imports
ambient `sys.path` modules.

`check` regenerates all seven canonical receipts in memory, strict-reads each
committed receipt under `examples/settlement-preflight-coverage/`, compares
bytes first, and tolerates only a sole differing strict decimal
`MAJOR.MINOR.PATCH` runtime tag. `DRIFT`, `INVALID`, and `CHECK_ERROR` have the
same meanings and exit codes as the base preflight `check`.

## Validators, pins, and regeneration

Each pair is gated on its generation-specific scenario and artifact schema.
Contribution kinds call the matching validators in memory:

- `settlement-001`: `settlement_contribution.validate_scenario` /
  `validate_contribution`;
- `settlement-002`: `settlement_multisite.validate_scenario_v2` /
  `validate_contribution_v2`;
- `settlement-003`: `settlement_operations.validate_scenario` /
  `validate_contribution` with `--repo-root` source-ref checks.

The other kinds record structural and safety checks under `artifact_validator`
instead: the dispatch queue checks its source digest/source marker, zone and
totals shape, BG-gate list, and fail-closed flags; site feasibility checks its
7-site summary and source cross-links; dispatch audits check their source list,
scenario cross-link, collision summary, and non-auto-clear invariants. For
`006`/`007` the pinned contract scenario validator still runs.

Embedded `base_scenario`/`retired_repos` path pins are strict-read and checked
by path, byte count, and SHA-256. The settlement-003 base scenario is a scalar
`scenario_id`/`sha256` pin with no size metadata; it is read under the 8 MiB
pin cap and must resolve to the pinned settlement-002 scenario. Minimum
embedded-pin coverage is derived from each contract: `0`, `0`, `1`, `9`, and
`11` for `001`, `002`, `003`, `006`, and `007`.

Identity requirements are also derived from the fixtures, not a blanket count:

- the scenario and artifact must match their documented byte count and digest;
- audit/site-feasibility sources (`handoffs.json`, the orbital fixture,
  `audit.py`, `settlement_multisite.py`) must match documented pins;
- settlement-003 `source_ref` files (`audit.py`,
  `domain_survey_evidence.py`, `review_decision.py`) and its base scenario must
  match documented pins.

Contract modules are pinned by byte count and digest where listed in
`CONTRACT_PINS`; the `001`/`002` emitters are themselves those pinned contract
modules, while the `003`/`006`/`007` emitter modules are not separately
source-pinned. Artifact identity bytes are pinned for every kind, and
`regeneration` deterministically re-emits through the module found in the
script directory. It can therefore detect output drift even when an emitter's
source identity is not separately pinned.

`regeneration` re-emits every artifact through its canonical builder
(`build_settlement_contribution`, `build_multisite_artifacts`,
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
Checks whose preconditions never ran stay `not_evaluated`, and behavior is per
input. A scenario read or parse failure leaves `schema`, `pins`, identity,
`artifact_validator`, and `regeneration` unevaluated while artifact-only
`safety_invariants` may still run. An artifact read or parse failure leaves
`schema`, `artifact_validator`, `safety_invariants`, identity, and
`regeneration` unevaluated while scenario pins and scenario validation may
still run. A failed scenario validation leaves `artifact_validator`
unevaluated.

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
| `examples/settlement-preflight-coverage/settlement-001-contribution.json` | 2964 | `95dadec43eabb91ca128b3bbd31afff005afbce26b380feac3ccb05e9cb78f35` |
| `examples/settlement-preflight-coverage/settlement-001-dispatch-queue.json` | 2968 | `5cf74a09fb521ff73865d795d53e09f4e293c86832e9f2cac39cd98525ba35dc` |
| `examples/settlement-preflight-coverage/settlement-002-contribution.json` | 2963 | `5fd687f8b3d282ac3a57aa1101d78fad1990bc7e6d3103c6dfdf2d7284db4fb3` |
| `examples/settlement-preflight-coverage/settlement-002-site-feasibility.json` | 2971 | `457ca9a6d49fdca483889c6fbe3c5ab4076fb5b968908110cdc8a86ed15a8f35` |
| `examples/settlement-preflight-coverage/settlement-003-operations-contribution.json` | 2986 | `eaea7329bf808d2d96026a19ae77b9227de5d62ea03a193f730206701e63ca39` |
| `examples/settlement-preflight-coverage/settlement-006-dispatch-audit.json` | 2997 | `a18460fb88ad54272160fe591dc6d751c098d77c1a5efe07cf8d9da63b5b6dc4` |
| `examples/settlement-preflight-coverage/settlement-007-dispatch-audit.json` | 3000 | `ca8b519b6b691da96ba673540ec07e805e392a192331476e956117cffb478c84` |

The table is test-enforced.

## Non-claims

- The coverage layer is additive; it does not replace the pinned contracts,
  contract validators, canonical generators, or the base preflight.
- A valid receipt is synthetic offline bookkeeping only. It does not authorize
  flight, robotics, construction, site use, or any human gate, and it does not
  clear unconfirmed or overdue work.
- Owner review remains pending.

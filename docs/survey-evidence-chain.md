# Synthetic evidence chains

Both chains below are offline and synthetic. Neither chain resolves an OCE
quality gate, accepts construction or survey work, or proves a flight, delivery,
inspection, or real-site condition.

## Drone survey receipt to OCE work-package provenance

1. The drone project replays its invented GPX fixture and emits an aggregate
   manifest:

   ```sh
   cd follow-me-drone-agent
   PYTHONPATH=src python3 -B -m follow_me.survey_receipt \
     --evidence-out /tmp/survey-evidence.json
   ```

   The manifest schema is `follow-me-synthetic-survey-evidence/1`. It contains
   only aggregate values, two SHA-256 digests, `synthetic: true`, and three true
   boundary flags: `not_survey_control`, `not_gate_acceptance`, and
   `not_flight_evidence`. It contains no ticks, coordinates, route or world
   data, filenames, paths, or absolute timestamps.

2. This repository vendors one generator output as
   `examples/survey-evidence.json`. Its source repository, HEAD, command, and
   digest are recorded in `examples/PROVENANCE.md`.

3. The aerial adapter validates that explicit manifest and an explicit OCE
   result/export, then attaches the manifest to work packages BW-005
   (topographic survey and site control) and BW-021 (final authority acceptance
   and maintenance handover):

   ```sh
   python3 -B survey_evidence.py \
     --manifest examples/survey-evidence.json \
     --oce-result oce-result-survey-fixture.json
   ```

4. The report schema is `synthetic-aerial-survey-provenance/1`. Each BW-005 and
   BW-021 record carries the fixture ID, receipt and trace digests, sample count,
   sample interval, fix and skipped-point counts, recording duration, accuracy
   source counts, path length, follow band, mode durations, and explicit
   `not_survey_control`, `not_gate_acceptance`, and `not_flight_evidence`
   statements. Required BG gates remain `UNRESOLVED` with
   `acceptance_performed: false`; the report sets `gateStatusChanged: false` and
   `resolvedGates: []`. Every top-level authorization, physical-validation, and
   acceptance flag remains false.

The `skipped` count reports unusable or repeated input points. It does not
identify missing segments or establish coverage between fixes. Recording
duration is the elapsed time between the first and last accepted fixes. Mode
durations count sample intervals, including the interval at the final sample.
The adapter preserves these separate quantities and does not infer missing time.

## Pinned survey smoke output

`test_survey_evidence.py`
(`test_documented_smoke_command_pins_report_bytes_and_unresolved_gates`) runs
the documented smoke command and pins its exact stdout bytes:

```sh
python3 -B survey_evidence.py \
  --manifest examples/survey-evidence.json \
  --oce-result oce-result-survey-fixture.json
```

At this revision the stdout bytes hash to
`09972b612a1e18af108dd7cbf40df76ab206dfb2a2ac94e4c1df00b0f191272f` (5474 bytes,
trailing newline included). The test also asserts that all fifteen `BG-001`
through `BG-015` gates remain `UNRESOLVED` with `acceptance_performed: false`,
that `gateStatusChanged` is false, and that `resolvedGates` is empty. The
2026-11-28 portfolio ledger recorded this command's output at
`5b77d0d28ea8f63a0506545ffcee81ff2c0e57d38fea076b3bd3739f40a92d27` before
commit `c1d5096` added `dependency_scope` and the extended provenance fields to
the report, so the in-repo pin tracks the current revision's bytes.

## Drone handoff conversion to aerial handoff audit

This older chain is separate from survey evidence and does not attach to OCE.

1. The drone project converts a synthetic retrieval trace into its source report,
   then into the version-1 aerial consumer document:

   ```sh
   cd follow-me-drone-agent
   PYTHONPATH=src python3 -m follow_me.handoff report TRACE.trace.json \
     --output REPORT.json
   PYTHONPATH=src python3 -m follow_me.handoff convert REPORT.json \
     --output HANDOFFS.json --due-minute 1
   ```

   The converted document uses schema `synthetic-aerial-handoffs/1` and contains
   anonymous job IDs, relative minutes, and an `evidence_recorded` flag. It does
   not synthesize evidence receipts, prerequisites, delivery, inspection
   acceptance, flight readiness, or physical grasp success.

2. This repository audits the converted document:

   ```sh
   python3 audit.py HANDOFFS.json --as-of 1
   ```

   The audit reports synthetic receipt availability and scheduling status. A
   true evidence flag or timestamp is not real proof of delivery, inspection
   acceptance, specialist sign-off, survey control, construction acceptance, or
   closure of any BUNKER gate.

## Boundary

The survey manifest and the handoff document describe invented fixtures. Their
digests commit to deterministic software outputs, not measurements. Attaching
either artifact to OCE work-package IDs is bookkeeping for a hobby prototype:
all BG-001 through BG-015 gates remain unresolved, and qualified specialists
retain survey control, inspection, construction acceptance, and final authority
acceptance.

## Dependency coverage in exported reports

Both evidence adapters now report the supplied package IDs and a deterministic
SHA-256 of their dependency graph. Canonical schedule completeness remains
`unverified` because these adapters receive a supplied result only.
The small survey fixture includes BW-005 and BW-021. Its dependency list omits
BW-003/BW-004 for BW-005 and BW-016/BW-017/BW-020 for BW-021 compared with the
OCE work-breakdown register examined in the agent-run portfolio audit.
Schedule work should use that canonical register and its required human gates.

## Checking register coverage

Run `compare-bunker-schedule` in an Open Construction Equipment checkout on
the same OCE result you give the aerial adapter. Its output describes the
package IDs and direct prerequisites in that checkout's work breakdown. It
exits 0 for a match, 1 for a graph difference and 2 for invalid input.

Both `survey_evidence.py` and `oce_evidence.py` accept the resulting JSON with
`--schedule-comparison PATH`. The adapter checks the supplied graph digest and
package count, verifies the reported differences against the available edges,
and records the comparison file's SHA-256. It marks coverage as `complete`
when both graphs match, `partial` for omissions, and `different` for extra
packages or prerequisites. Omitting the file leaves coverage `unverified`.
If entire reference packages are absent, the reference digest and their
missing edges rely on the supplied OCE comparison. Generate that file from
the intended OCE checkout. Gate status is unaffected by every coverage state.

For the two-package survey fixture, use this command from the aerial checkout
after generating the comparison file.

```sh
python3 -B survey_evidence.py --manifest examples/survey-evidence.json \
  --oce-result oce-result-survey-fixture.json --schedule-comparison /path/to/comparison.json
```

## Simulated review decisions and batch rollup

Two further offline modules extend this chain without changing any earlier
artifact:

1. `review_decision.py` reads a `synthetic-aerial-handoffs/1` queue document,
   validates that the named anonymous job exists in exactly one scenario, and
   writes one `synthetic-aerial-review-decision/1` receipt for a simulated
   `acknowledged_in_simulation` or `deferred` decision at a relative minute.
   The receipt copies the `audit.py` snapshot: `evidence_recorded`, `status`,
   and `in_review_queue` mirror the audit at that minute, while
   `human_review_still_required` stays true, `physical_operation_authorized`
   and `resolves_human_gate` stay false, and `reviewer` is
   `synthetic_simulation_only`. A skipped-point survey remains `unconfirmed`
   and queued after any simulated decision; the decision never confirms it.

2. `batch_domain_rollup.py` re-validates several
   `synthetic-aerial-domain-provenance/1` receipts with the same conventions as
   `domain_survey_evidence.py` and emits one
   `synthetic-aerial-domain-rollup/1` document with a descriptive row per
   receipt, counts by target mode, and all authorization flags false. Duplicate
   receipts (same file SHA-256) are rejected, and no row or total converts a
   skipped-point survey into a confirmed one.

Both modules read only explicit regular non-symlink JSON files, reject
duplicate JSON keys and nonfinite numbers, and write bounded sorted JSON only
to new regular non-symlink destinations.

## Gap-distribution pair and terminal humanoid custody check

The repository also vendors a paired skipped-point example set generated
verbatim from `follow-me-drone-agent` (HEAD
`bd467aa6637c510568ca839d9dee147579938a04`, agent-run; owner review pending)
alongside the synthetic subset target `examples/oce-humanoid-work-packages.json`
(`BW-015`, `BW-019`, `BW-020`; all `BG-001` through `BG-015` `UNRESOLVED`;
`canonical_schedule_completeness: "unverified"`). Both fixtures share the same
aggregate signature (`fixes: 10`, `skipped: 2`, `gap_threshold_s: 2.0`,
`gap_count_over_threshold: 1`, `max_inter_fix_gap_s: 3.0`,
`has_unlocated_skips: true`) while preserving distinct durations (`11.0` s for
cluster vs `12.0` s for spread) and distinct GPX, evidence, and coverage
SHA-256 digests:

- `examples/gap-cluster-survey-evidence.json`:
  `8e1a7d93c2b33570716592b3aa51d5b6cccce7fc74b455b79cebf658b1e4e0d9`
- `examples/gap-cluster-survey-coverage.json`:
  `ae0b659645cc84030d68ba22775e138fb060412c4b024171b0a2c0a7c6fba6bb`
- `examples/gap-spread-survey-evidence.json`:
  `cd92b0bed37caa34e2c9cd0034b44c1769cd50543ff6b0cc993d1f7dad9a9761`
- `examples/gap-spread-survey-coverage.json`:
  `b7634960e11e7c29a4115c3234378e21ca481f3a2551734032075a3b322494d2`
- `examples/oce-humanoid-work-packages.json`:
  `b4b8119c8b09d721f995f27025eee2ca2bbf50a1204f0baa592670a067976c9c`

Reproduction commands (from `follow-me-drone-agent`, then `aerial-workload-study`,
then terminal read-only `humanoid-robotics` HEAD
`a2f6931a7605ae909600fbd9fd5a91ba06071ed1`):

```sh
# 1. Producer outputs (from follow-me-drone-agent)
PYTHONPATH=src python3 -B -m follow_me.survey_receipt \
  --fixture bunker-corridor-gap-cluster \
  --evidence-out ../aerial-workload-study/examples/gap-cluster-survey-evidence.json \
  --coverage-out ../aerial-workload-study/examples/gap-cluster-survey-coverage.json

PYTHONPATH=src python3 -B -m follow_me.survey_receipt \
  --fixture bunker-corridor-gap-spread \
  --evidence-out ../aerial-workload-study/examples/gap-spread-survey-evidence.json \
  --coverage-out ../aerial-workload-study/examples/gap-spread-survey-coverage.json

# 2. Aerial domain provenance, minute-25 audit, and simulated review decision
#    (repeat with gap-spread-* and --job-id gap-spread-01)
python3 -B domain_survey_evidence.py \
  --manifest examples/gap-cluster-survey-evidence.json \
  --expect-manifest-sha256 8e1a7d93c2b33570716592b3aa51d5b6cccce7fc74b455b79cebf658b1e4e0d9 \
  --target-mode oce-humanoid-work-packages \
  --target examples/oce-humanoid-work-packages.json \
  --expect-target-sha256 b4b8119c8b09d721f995f27025eee2ca2bbf50a1204f0baa592670a067976c9c \
  --coverage examples/gap-cluster-survey-coverage.json \
  --expect-coverage-sha256 ae0b659645cc84030d68ba22775e138fb060412c4b024171b0a2c0a7c6fba6bb \
  --handoff-queue-out /tmp/gap-cluster-queue.json \
  --job-id gap-cluster-01 \
  --due-minute 10 \
  --evidence-minute 25
python3 -B audit.py /tmp/gap-cluster-queue.json --as-of 25
python3 -B review_decision.py \
  --queue /tmp/gap-cluster-queue.json \
  --job-id gap-cluster-01 \
  --decision acknowledged_in_simulation \
  --as-of 25 \
  --out /tmp/gap-cluster-decision.json

# 3. Terminal humanoid-robotics inert custody check (read-only)
PYTHONPATH=../humanoid-robotics/src python3 -B -m humanoid_robotics \
  audit-custody /tmp/gap-cluster-decision.json
```

Because both fixtures have `skipped: 2`, `domain_survey_evidence.py` emits
`evidence_recorded: false` (omitting `evidence_minute`), `audit.py --as-of 25`
keeps each job `unconfirmed` in `review_queue`, and `review_decision.py` keeps
`status: "unconfirmed"`, `evidence_recorded: false`, `in_review_queue: true`,
`human_review_still_required: true`, `resolves_human_gate: false`, and
`physical_operation_authorized: false`. In the terminal `humanoid-robotics`
check (agent-run; owner review pending), `status: "eligible_inert_custody_receipt"`
signifies inert logistics and provenance bookkeeping only — it is **not** survey
coverage confirmation, gap localization, gate resolution, or flight/robot
authorization, and `audit-custody` blocks any tampered decision that upgrades an
unconfirmed survey to confirmed, removes it from the review queue, or flips any
authorization or human-gate flag.

## Habitat-site target mode

`domain_survey_evidence.py` accepts a fourth, opt-in target mode,
`habitat-site`, which attaches the validated survey manifest to an explicit
synthetic habitat-site artifact (schema `synthetic-habitat-resources/1`):

```sh
python3 -B domain_survey_evidence.py \
  --manifest examples/survey-evidence.json \
  --target-mode habitat-site \
  --target examples/habitat-orbital-resource-exploration.json \
  --expect-target-sha256 7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc
```

`examples/habitat-orbital-resource-exploration.json` is a vendored byte-exact
copy of the habitat resource exploration fixture. The [provenance record](../examples/PROVENANCE.md) links the producer revision and records the digest.
The adapter validates the schema, one to 32 unique scenario IDs, the step-hour
and recovery-fraction bounds, the storage capacities, and the per-step supply,
load, import, and demand numbers, and it rejects any asserted `controls_robot`,
`physical_operation_authorized`, `resolves_human_gate`, or `site_approved`
flag. The report preserves `controls_robot: false`,
`physical_operation_authorized: false`, `resolves_human_gate: false`, and
`human_review_still_required: true`; the artifact remains an invented
simulation record, not a site assessment, survey control, or flight evidence.
`batch_domain_rollup.py` (`synthetic-aerial-domain-rollup/1`) stays frozen at the
three original target modes to preserve pinned `settlement-001` digests. Use the
additive `domain_rollup_v2.py` (`synthetic-aerial-domain-rollup/2`) to roll up
receipts across all four target modes (`oce-humanoid-work-packages`,
`agriculture-yard`, `humanoid-workspace`, and `habitat-site`), including minimal
optional target metadata and strict `band_m`, `degraded_s`, `farmReportSha256`,
and `target`/`source` consistency checks.

## Standalone farm-gap and multi-job retrieval handoff chains

Two additional standalone offline fixture chains live under `examples/` (with
digests and portable producer commands recorded in
[examples/PROVENANCE.md](../examples/PROVENANCE.md)):

1. **Farm screenhouse-yard gap (`agriculture-yard`):**
   `examples/farm-gap-survey-evidence.json`,
   `examples/farm-gap-survey-coverage.json`, and
   `examples/agriculture-yard-target.json` run end-to-end through
   `domain_survey_evidence.py` -> `domain_rollup_v2.py` -> `audit.py` ->
   `review_decision.py` with `skipped: 2`, keeping `has_skipped_points: true`,
   `evidence_recorded: false`, `status: "unconfirmed"`, `site_approved: false`,
   `coverage_gaps_located: false`, and `human_review_still_required: true`.
2. **Multi-job sequential retrieval handoffs:**
   `examples/multi-job-retrieval-handoffs.json` exercises `audit.py --as-of` and
   `--compare-from` across four sequentially chained `depends_on` jobs
   (`retrieval-01` -> `retrieval-02` -> `retrieval-03` -> `retrieval-04`),
   flagging `unconfirmed_prerequisite` issues as unconfirmed handoffs accrue.

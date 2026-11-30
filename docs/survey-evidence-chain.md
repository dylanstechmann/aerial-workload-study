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

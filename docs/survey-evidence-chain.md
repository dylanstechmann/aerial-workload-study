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
   sample interval, path length, follow band, degraded seconds, and explicit
   `not_survey_control`, `not_gate_acceptance`, and `not_flight_evidence`
   statements. Required BG gates remain `UNRESOLVED` with
   `acceptance_performed: false`; the report sets `gateStatusChanged: false` and
   `resolvedGates: []`. Every top-level authorization, physical-validation, and
   acceptance flag remains false.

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

# Civilian aerial workload study

An AI-assisted hobby prototype for reviewing handoffs from a fictional drone-assisted service to recipients. It runs on Python 3.9 or newer using only the standard library. The examples cover construction progress imagery and last-mile parcel delivery. They use anonymous job IDs, relative minutes and evidence-receipt fields. Flight and vehicle behavior are outside this model.

```bash
python3 audit.py handoffs.json
python3 audit.py handoffs.json --as-of 50
python3 audit.py handoffs-with-dependencies.json --as-of 55
python3 audit.py handoffs-with-delayed-evidence.json --as-of 41
python3 audit.py handoffs-with-delayed-evidence.json --as-of 42
python3 audit.py handoffs-with-delayed-evidence.json --compare-from 41 --as-of 42
```

A handoff at the deadline counts as on time. A record without visible evidence is unconfirmed even when its completion meets the deadline. A missing record has unknown timing and evidence. Duplicate jobs, duplicate or unknown handoffs, malformed values, and duplicate scenario IDs are rejected. Use the per-job delay for scheduling analysis and the evidence flag for synthetic receipt follow-up.

With `--as-of MINUTE`, the report shows only handoffs completed by that relative minute; the cutoff is inclusive and ranges from 0 through 10080. Jobs without a visible handoff are `not_ready` before their ready minute, `pending` through the deadline, and `overdue` afterward. Without an `evidence_minute`, recorded evidence remains available at the completion minute exactly as in the original format. The review queue contains overdue and unconfirmed jobs plus jobs with dependency issues, ordered by deadline and then anonymous job ID. At minute 50 the construction fixture has one confirmed late stockpile handoff. The delivery fixture has one unconfirmed parcel handoff and one overdue parcel without a visible handoff.

Jobs can list prerequisite job IDs in `depends_on`. Each direct prerequisite must have completed by the dependent handoff and have evidence visible at the snapshot cutoff. `dependency_issues` flags missing or unconfirmed prerequisites and out-of-order completions. At a snapshot cutoff, later handoffs are invisible and the affected dependent job appears in the review queue. The handoff's own deadline and evidence status are reported separately. Unknown, repeated, self-referential and cyclic prerequisites are rejected. Omitting dependencies preserves the original report.

In the dependency example at minute 46, the restoration photo handoff already appears while its prerequisite stockpile photos are still missing from the snapshot. At minute 55, the stockpile record is visible and the audit flags the out-of-order restoration handoff. It also flags `parcel-03` because evidence for the preceding `parcel-02` handoff is missing.

## Delayed evidence receipts

A handoff with `"evidence_recorded": true` can include an `evidence_minute`. It must be an integer from the original `completed_minute` through 10080, inclusive; booleans, floats, strings, null, earlier timestamps and later values are invalid. `evidence_minute` is forbidden when `evidence_recorded` is false. Validation covers every record, including records later than the requested snapshot.

Before the evidence minute, a completed handoff remains visible with its original `completed_minute`, but it is `unconfirmed`, reports `evidence_recorded` as false for that snapshot, and omits the `evidence_minute` output field. At the evidence minute, the report exposes `evidence_minute` and confirms the handoff using the **original completion time**, not the receipt time, for deadline status and delay. Auditing an earlier cutoff after a later one produces the same historical result; audits do not mutate the input.

A prerequisite's evidence must likewise be visible at the cutoff. Later evidence can clear an `unconfirmed_prerequisite` issue, but it cannot repair `handoff_before_prerequisite`: ordering always compares the original completion minutes. In the delayed-evidence example, depot transfer completes at minute 28 and recipient delivery at minute 35. At minute 41 both jobs are queued because the transfer receipt is outstanding. At minute 42 the receipt confirms the transfer and clears the dependency issue. Both handoffs are on time because confirmation uses minutes 28 and 35, not receipt minute 42.

Add `--compare-from MINUTE` to an `--as-of` snapshot to see which jobs entered, cleared or stayed in each scenario's review queue between the two cutoffs. The comparison minute must be at or before the snapshot minute. Each list keeps queue order. In the example from minute 41 to 42, `depot-transfer` and `recipient-delivery` both appear under `cleared`. Use the rest of the report to see the handoff timing and evidence at minute 42.

## Input schema and validation

`handoffs.schema.json` is the versioned JSON Schema (draft 2020-12) for `synthetic-aerial-handoffs/1`; its `$id` also contains `/synthetic-aerial-handoffs/1/`. It describes the exact object fields, identifier format, arrays, booleans and minute bounds used by the fixtures. The CLI always runs the equivalent dependency-free structural and relational validator before producing a report. Python callers can use `validate_document(data)` for validation alone or `audit_document(data, as_of=...)` for validation and reports. No `jsonschema` package or network access is required.

The schema cannot by itself express all relational rules, so the built-in validator additionally enforces ready/completion/evidence ordering, unique scenario and job IDs, known handoffs, unique known prerequisites, and acyclic dependencies. Unexpected or missing fields and malformed top-level values are errors rather than partial reports.

Run `python3 -B -m unittest -v` in this directory to check snapshot boundaries, historical visibility, queue comparisons, queue determinism, delayed evidence, dependency validation, malformed documents, minute limits, the offline OCE adapter, the synthetic survey-evidence provenance adapter, the simulation-only review-decision and batch-rollup modules, the additive strict settlement preflight, coverage, and non-settlement evidence/`PROVENANCE.md` preflight layers, and the synthetic `settlement-001`, `settlement-002`, `settlement-003`, `settlement-004`, `settlement-005`, `settlement-006`, and `settlement-007` emitters.

## Offline OCE evidence-handoff adapter

`oce_evidence.py` is a separate, opt-in validator for linking synthetic aerial receipts to canonical OCE work-package IDs. It does not change `audit.py`, the existing fixtures, or their reports.

```bash
python3 -B oce_evidence.py --manifest aerial-oce-evidence.json --oce-result oce-result-fixture.json
```

Both paths are explicit and local. The adapter uses only the Python standard library, performs no network access, does not import or execute OCE, and has no default sibling-checkout path. The caller must supply an OCE BUNKER-01 result/export whose top-level `schemaVersion` and nested `evidenceHandoff.schemaVersion` are both `1.0.0`. Package IDs and required BG gates come from `evidenceHandoff.workPackages`; direct dependencies come from `schedule.packages`, because the current evidence handoff intentionally does not duplicate them. The two package sets and their required-gate references must agree, every dependency must resolve, and the graph must be acyclic. The named canonical CSV registers remain authoritative; this offline check validates the supplied export's internal contract, not a live OCE checkout.

The aerial manifest uses version `synthetic-aerial-oce-evidence/1` and contains one `scenario` plus an `evidence` array. Every entry has exactly these fields:

- `evidence_id`: a unique anonymous lowercase identifier;
- `package_id`: one canonical uppercase `BW-NNN` ID present in the supplied export, with at most one evidence entry per package;
- `depends_on`: the package's exact direct dependency set from `schedule.packages` (array order is irrelevant, duplicates are rejected);
- `completed_minute` and `evidence_minute`: integers from 0 through 10080, with receipt no earlier than completion.

When both a package and its prerequisite have entries, dependent completion cannot precede prerequisite completion. A delayed prerequisite receipt does not rewrite either completion timestamp. An omitted prerequisite receipt remains absent; it is not synthesized or treated as accepted. Unknown IDs, missing or extra manifest fields, duplicate evidence IDs or packages, duplicate JSON keys, malformed JSON, nonstandard numbers, and invalid dependency sets are errors.

Inputs must be regular non-symlink files bounded to 1,000,000 bytes each, at most 512 work packages, quality gates, or evidence entries, and at most 64 dependencies or required-gate references per entry. Duplicate JSON keys, nonstandard constants, and nonfinite numbers anywhere in either document are rejected. Strings and identifier formats are also bounded. Work-package `evidenceStatus` values are restricted to the documented synthetic-safe set `ASSUMPTION`, `CONCEPT_ONLY`, `SIMULATED`, `SIMULATED_NOT_PHYSICAL_VALIDATION`, `SYNTHETIC_UNREVIEWED`, `TARGET`, and `TBD`; release, certification, measurement, review, and other unknown tokens are rejected rather than echoed. The output report is versioned as `synthetic-aerial-oce-validation/1`. Its `source.artifactSha256` hashes the exact supplied OCE file bytes, and it records both OCE schema versions. Optional top-level `sourceCommit` (7–64 lowercase hexadecimal characters) and `sourceVersion` metadata are copied when an exporter supplies them; current OCE results are not required to contain those optional fields. The source path itself is not embedded in the report.

The adapter fails closed if construction authorization, physical validation, or human acceptance is asserted, or if any supplied BG gate is not `UNRESOLVED`. Every output required-gate entry remains unresolved with `acceptance_performed: false`; survey, construction, specialist, and overall human acceptance flags also remain false. **Evidence presence or receipt never resolves a BG human gate and never implies survey control, construction acceptance, specialist sign-off, physical validation, or authorization.**

`oce-result-fixture.json` and `aerial-oce-evidence.json` are original minimal synthetic fixtures. They use a small structurally valid subset of canonical BW/BG IDs and dependencies to exercise the current contract; they are not a replacement work breakdown, an OCE-generated project result, copied third-party content, or records of real evidence. Python callers can use `validate_files(manifest_path, oce_result_path)` or `validate_manifest(manifest, result, source_sha256=...)`.

## Synthetic survey-evidence provenance

`survey_evidence.py` is a separate, opt-in adapter that attaches a `follow-me-synthetic-survey-evidence/1` manifest to OCE work packages BW-005 (topographic survey and site control) and BW-021 (final authority acceptance and maintenance handover) as synthetic provenance only. It leaves `audit.py`, the existing fixtures, and their reports unchanged, and reuses `oce_evidence.validate_oce_result` for the OCE result contract.

```bash
python3 -B survey_evidence.py --manifest examples/survey-evidence.json --oce-result oce-result-survey-fixture.json
```

Both paths are explicit and local. The manifest must be a regular non-symlink file of at most 16,384 bytes. Duplicate JSON keys, nonstandard or nonfinite numbers, a wrong schema, unknown or missing fields, malformed hashes, out-of-range values, unordered distance statistics, a `degraded_s` value that disagrees with `seconds_in_mode.degraded`, `synthetic` other than true, and any false boundary flag are rejected. The OCE result is validated with the same contract as `oce_evidence.py`; it must contain BW-005 and BW-021, and every supplied BG gate must be `UNRESOLVED`. Evidence or manifest presence never resolves a gate.

The output schema is `synthetic-aerial-survey-provenance/1`. Each evidence record carries `fixture_id`, `receipt_sha256`, `trace_sha256`, `sample_count`, `sample_interval_s`, `path_m`, `band_m`, `degraded_s`, `synthetic: true`, the three true boundary flags, and explicit `not_survey_control`, `not_gate_acceptance`, and `not_flight_evidence` statements. Required gates remain `UNRESOLVED` with `acceptance_performed: false`; `gateStatusChanged` is false and `resolvedGates` is empty. The report hashes the exact manifest and OCE-result bytes, does not embed either input path, and records only aggregate fields. `examples/survey-evidence.json` is a vendored generator output; `examples/PROVENANCE.md` records its source repository, HEAD, command, and SHA-256. `docs/survey-evidence-chain.md` describes this chain and the existing drone `follow_me.handoff` convert to `audit.py` chain.

`oce-result-survey-fixture.json` is an original minimal synthetic OCE result fixture containing BW-005 and BW-021 with all BG-001 through BG-015 unresolved. It is a test subset, not a canonical work breakdown, an OCE-generated project result, or a record of real evidence.

## Multi-domain survey provenance and review-queue bridge

`domain_survey_evidence.py` is a separate, opt-in standard-library adapter (output schema `synthetic-aerial-domain-provenance/1`) that attaches a validated `follow-me-synthetic-survey-evidence/1` manifest — and an optional `follow-me-synthetic-survey-coverage/1` summary — to declared non-operational downstream targets without changing `survey_evidence.py`, `oce_evidence.py`, or `audit.py`:

- `oce-humanoid-work-packages`: attaches survey provenance to OCE humanoid work packages `BW-015`, `BW-019`, and `BW-020` while verifying every linked `BG-*` gate stays `UNRESOLVED` (`resolvedGates: []`, `gateStatusChanged: false`, `controls_robot: false`, `physical_operation_authorized: false`). Accepts optional `--schedule-comparison PATH`.
- `agriculture-yard`: attaches survey provenance to a rural-agriculture dry-yard / screenhouse artifact (optionally SHA-256 pinned via `--expect-target-sha256`), preserving `controls_robot: false`, `site_approved: false`, and `coverage_gaps_located: false`.
- `humanoid-workspace`: attaches survey provenance to a `humanoid-robotics` rehearsal context artifact (optionally SHA-256 pinned), preserving `controls_robot: false`, `physical_operation_authorized: false`, and `manufacturing_release: false`.
- `habitat-site`: attaches survey provenance to an explicit `synthetic-habitat-resources/1` habitat-site artifact (optionally SHA-256 pinned via `--expect-target-sha256`), preserving `controls_robot: false`, `physical_operation_authorized: false`, `resolves_human_gate: false`, and `human_review_still_required: true`.

All inputs enforce `O_NOFOLLOW` regular-file checks, byte-size bounds, duplicate JSON key rejection, nonfinite number rejection, strict SHA-256 digest checks, and preservation of `fixes`, `skipped`, `duration_s`, `seconds_in_mode`, `accuracy_from`, and `has_skipped_points` (`skipped > 0`).

To audit delayed drone survey receipts through the `audit.py` snapshot review queue, pass `--handoff-queue-out PATH --job-id ID --due-minute N [--evidence-minute M]`:

```bash
python3 -B domain_survey_evidence.py \
  --manifest examples/survey-evidence.json \
  --target-mode humanoid-workspace \
  --target /path/to/rehearsal-context.json \
  --expect-target-sha256 <64-hex-sha256> \
  --handoff-queue-out /tmp/survey-queue.json \
  --job-id humanoid-corridor-survey \
  --due-minute 10 \
  --evidence-minute 25
python3 -B audit.py /tmp/survey-queue.json --compare-from 24 --as-of 25
```

This emits a strict `synthetic-aerial-handoffs/1` document compatible with `audit.py --as-of ... --compare-from ...`. Surveys with `skipped > 0` (`has_skipped_points: true`) are emitted with `evidence_recorded: false` (omitting `evidence_minute`) so they remain in the `audit.py` review queue as `unconfirmed` for human review.

## Simulation-only review decisions and batch domain rollup

`review_decision.py` records a synthetic, simulation-only review decision for one job in an existing `synthetic-aerial-handoffs/1` queue document (for example one produced by `domain_survey_evidence.py --handoff-queue-out`). It never resolves a human gate and never authorizes physical operation:

```bash
python3 -B review_decision.py \
  --queue /tmp/survey-queue.json \
  --job-id humanoid-corridor-survey \
  --decision acknowledged_in_simulation \
  --as-of 25 \
  --out /tmp/review-decision.json
```

The output schema is `synthetic-aerial-review-decision/1`. It carries the anonymous job ID, scenario ID, the queue file's SHA-256, the decision (`acknowledged_in_simulation` or `deferred`), the `--as-of` minute, `reviewer: "synthetic_simulation_only"`, and `human_review_still_required: true`, `physical_operation_authorized: false`, and `resolves_human_gate: false`. `evidence_recorded` and `status` copy the `audit.py` snapshot for the job at that minute, and `in_review_queue` mirrors the review queue. A skipped-point survey is emitted with `evidence_recorded: false`, so it stays `unconfirmed` and queued no matter which simulated decision is recorded; a decision never converts it to confirmed. The queue input is a regular non-symlink file bounded to 16,384 bytes with duplicate-key and nonfinite rejection, and `--out` refuses existing or non-regular destinations with a bounded sorted write.

`batch_domain_rollup.py` aggregates several `synthetic-aerial-domain-provenance/1` receipts into one descriptive batch document:

```bash
python3 -B batch_domain_rollup.py \
  --receipt /tmp/ag-receipt.json \
  --receipt /tmp/ws-receipt.json \
  --receipt /tmp/oce-receipt.json \
  --out /tmp/domain-rollup.json
```

The output schema is `synthetic-aerial-domain-rollup/1`. Each receipt is strictly re-validated with the `domain_survey_evidence.py` conventions (schema, target mode, source and survey digests, unresolved gates, false authorization flags, skipped-point consistency, and `review_flags` exactly `["skipped_points_present"]` when points were skipped). The rollup then carries one descriptive row per receipt (receipt SHA-256, target mode, target digest, manifest digest, fixture ID, review flags, skipped-point status, and whether a coverage summary is attached), counts by target mode, and `synthetic: true`, `aggregate_only_scope: true`, `controls_robot: false`, `physical_operation_authorized: false`, `resolves_human_gate: false`, and `human_review_still_required: true`. Two receipts with the same file digest are rejected as duplicates, and the rollup never pools evidence into confirmations: a skipped-point receipt stays flagged and unconfirmed. The rollup document is capped at 16,384 bytes, and `--out` refuses existing or non-regular destinations.

### Gap-distribution examples and terminal custody check

Five synthetic example fixtures under `examples/` exercise two skipped-point distributions (`bunker-corridor-gap-cluster-survey`, `11.0` s vs `bunker-corridor-gap-spread-survey`, `12.0` s) that share identical aggregate counts (`fixes: 10`, `skipped: 2`, `gap_threshold_s: 2.0`, `gap_count_over_threshold: 1`, `max_inter_fix_gap_s: 3.0`) through `domain_survey_evidence.py`, `audit.py`, `review_decision.py`, and the read-only terminal `humanoid-robotics` `audit-custody` check (covered by `test_gap_distribution_chain.py`; agent-run, owner review pending):

- Producer revision (`follow-me-drone-agent`): `bd467aa6637c510568ca839d9dee147579938a04`
- Consumer revision (`humanoid-robotics`): `a2f6931a7605ae909600fbd9fd5a91ba06071ed1`
- `examples/gap-cluster-survey-evidence.json`: `8e1a7d93c2b33570716592b3aa51d5b6cccce7fc74b455b79cebf658b1e4e0d9`
- `examples/gap-cluster-survey-coverage.json`: `ae0b659645cc84030d68ba22775e138fb060412c4b024171b0a2c0a7c6fba6bb`
- `examples/gap-spread-survey-evidence.json`: `cd92b0bed37caa34e2c9cd0034b44c1769cd50543ff6b0cc993d1f7dad9a9761`
- `examples/gap-spread-survey-coverage.json`: `b7634960e11e7c29a4115c3234378e21ca481f3a2551734032075a3b322494d2`
- `examples/oce-humanoid-work-packages.json`: `b4b8119c8b09d721f995f27025eee2ca2bbf50a1204f0baa592670a067976c9c`

Exact producer regeneration and full-chain commands are recorded in `examples/PROVENANCE.md` and `docs/survey-evidence-chain.md`. When `humanoid-robotics audit-custody` returns `status: "eligible_inert_custody_receipt"` on either simulated decision, that status is inert logistics and provenance bookkeeping only — **not** survey coverage confirmation, gap localization, gate resolution, or flight/robot authorization; the aerial decision remains `unconfirmed` and queued for human review.

## Synthetic settlement-001 contribution and dispatch queue

`settlement_contribution.py` is a standalone standard-library emitter (leaving `domain_survey_evidence.py`, `batch_domain_rollup.py`, and `audit.py` unchanged) that produces a `settlement-contribution/1` artifact for zone `drone-ops` (`examples/settlement-001/contribution.json`) and a `synthetic-aerial-settlement-dispatch-queue/1` summary (`examples/settlement-001/dispatch-queue.json`) against the vendored `examples/settlement-001/scenario.json` contract (`habitat-resource-sandbox`; AI-assisted, agent-run, owner review pending):

```bash
python3 -B settlement_contribution.py emit --out examples/settlement-001/contribution.json
python3 -B settlement_contribution.py dispatch-queue --out examples/settlement-001/dispatch-queue.json
python3 -B settlement_contribution.py validate --contribution examples/settlement-001/contribution.json
```

Only `drone_flight_minutes_per_day` (`180.0`, scheduled job windows from `handoffs.json`) and `crew_hours_per_day` (`1.833333`, active scenario dispatch/review oversight span from `handoffs.json`) are derived; all seven unmodeled physical resources remain `not_assessed` (`null`). The dispatch-queue summary groups scheduled tasks from `handoffs.json` and receipts from `batch_domain_rollup.py` by target settlement zone and domain while keeping `BG-001..015` `UNRESOLVED`, `sustainability: "not_assessed"`, and every authorization flag `false`. See `docs/settlement-001.md` for pinned SHA-256 digests and derivation details.

## Synthetic settlement-002 multi-site contribution and dispatch feasibility

`settlement_multisite.py` is a standalone standard-library emitter and 7-site dispatch feasibility / fleet-sizing gap analyzer (leaving `domain_survey_evidence.py`, `settlement_contribution.py`, `examples/settlement-001/*`, and `audit.py` unchanged) that produces a `settlement-contribution/2` artifact (`examples/settlement-002/contribution.json`) and a `synthetic-aerial-multisite-feasibility/2` analysis (`examples/settlement-002/site-feasibility.json`) against the vendored `examples/settlement-002/scenario.json` contract (`habitat-resource-sandbox`; AI-assisted, agent-run, owner review pending):

```bash
python3 -B settlement_multisite.py emit --out examples/settlement-002/contribution.json
python3 -B settlement_multisite.py site-feasibility --out examples/settlement-002/site-feasibility.json
python3 -B settlement_multisite.py validate --contribution examples/settlement-002/contribution.json
```

Across the 7 sites (`earth-subsurface` and `sky-island` `applicable`; `mars-subsurface` and `orbital-station` `limited_envelope`; `moon-subsurface`, `earth-underwater`, and `satellite-platform` `not_applicable` with rover/ROV/ground-link substitution outside rotorcraft scope), only `earth-subsurface` workload (`180.0` drone-min/d, `1.833333` crew-h/d) is `derived` from `handoffs.json`; all other site flight/crew figures are `declared_assumption`, and all 7 unmodeled physical resources remain `not_assessed` (`null`). The feasibility analyzer also computes the `18` nominal 10-min sorties/battery-packs per day needed to close the `settlement-001` `178.5` min/d gap while keeping `BG-001..015` `UNRESOLVED`, `deep-space-ship` deferred, `sustainability: "not_assessed"`, and every authorization flag `false`. See `docs/settlement-002.md` for pinned SHA-256 digests and the 7-site breakdown.

## Synthetic settlement-003 operations contribution

`settlement_operations_contribution.py emit-settlement-003 --out examples/settlement-003/operations-contribution.json` emits a synthetic, evidence-only `operations-contribution/1` artifact for zone `drone-ops` against the vendored `examples/settlement-003/scenario.json` and `settlement_operations.py` contract (`habitat-resource-sandbox`; AI-assisted, agent-run, owner review pending), declaring a `40` h/wk `S0_software_only` `software_agent` dispatch/evidence-audit capability across the 8 non-deferred sites, a `3.5` h/wk automated audit task, a `1` h/wk `S3_crew_judgement_only` human coverage-gap exception review task, and empty `longevity_links` with an explicit `longevity_note` while keeping `BG-001..015` `UNRESOLVED`, `sustainability: "not_assessed"`, and `deep-space-ship` `exploratory_deferred`. See `docs/settlement-003.md` for pinned digests and validation commands.

## Synthetic settlement-004 operations contribution

`settlement_004_contribution.py emit-settlement-004 --out examples/settlement-004/operations-contribution.json` emits a synthetic, evidence-only `operations-contribution/2` artifact for zone `drone-ops` against the vendored `examples/settlement-004/scenario.json` and `settlement_004_contract.py` contract (`habitat-resource-sandbox`; AI-assisted, agent-run, owner review pending), extending the `40` h/wk `S0_software_only` `software_agent` capability to all 9 sites including comparative 5/5 ledger `deep-space-ship`, adding a `1` h/wk offline transit telemetry/resupply-window scheduling check (`audit.py`) on `deep-space-ship` and an explicit `0.5` h/wk `S3_crew_judgement_only` Mars exploratory exception audit (`review_decision.py`) alongside the `3.5` h/wk automated audit and `1` h/wk terrestrial/sky-island human review tasks, and keeping `longevity_links: []` with an explicit `longevity_note`, `BG-001..015` `UNRESOLVED`, `sustainability: "not_assessed"`, `physical_flight_ready: false`, and `habitability_assessed: false`. See `docs/settlement-004.md` for pinned digests and validation commands.

## Synthetic settlement-005 operations contribution

`settlement_005_contribution.py emit-settlement-005 --out examples/settlement-005/operations-contribution.json` emits a synthetic, evidence-only `operations-contribution/3` artifact for zone `drone-ops` against the vendored `examples/settlement-005/scenario.json` and `settlement_005_contract.py` contract (`habitat-resource-sandbox`; 14 active repositories with 0 retired dependencies; AI-assisted, agent-run, owner review pending), retaining the `40` h/wk `S0_software_only` `software_agent` capability across all 9 sites and all 4 `settlement-004` tasks while adding an `orbital-station` `limited_envelope` pressurized-interior free-flyer schedule placeholder and telemetry audit (`1.5` h/wk, `S0_software_only`, `settlement_multisite.py`, never claiming exposed-prop drone flight in microgravity) paired with a fail-closed `0.5` h/wk `S3_crew_judgement_only` human exception review (`review_decision.py`), plus a cross-site aerial dispatch, Florida midday solar charging window, and OCE `WO-DRN-001` recurring spares queue audit (`1` h/wk per site on `earth-subsurface`, `earth-surface-rural-florida`, and `sky-island`, `S0_software_only`, `audit.py`), keeping `longevity_links: []` with an explicit `longevity_note`, `BG-001..015` `UNRESOLVED`, `sustainability: "not_assessed"`, `physical_flight_ready: false`, and `habitability_assessed: false`. See `docs/settlement-005.md` for pinned digests and validation commands.

## Synthetic settlement-006 multisite collision audit & operations contribution

`settlement_006_dispatch_audit.py emit --out examples/settlement-006/multisite-storm-workshop-dispatch-audit.json` runs a deterministic minute-level interval collision audit across Florida Day-2 convective storm deferral (`11:30–12:00` mitigated pre-storm charging window, `0` unmitigated collisions), OCE `WO-DRN-001` workshop coupling (`0.480382 h/wk` headroom), `orbital-station` `limited_envelope` sunlit generation windows (`20 min/d` strictly inside `examples/habitat-orbital-resource-exploration.json` sunlit intervals, citing `settlement_multisite.py` lines `645-679`), and `audit.py` `handoffs.json` baseline plus storm-deferred queue delta analysis (`controls_robot=false`, `controls_flight=false`). `settlement_006_contribution.py emit-settlement-006 --out examples/settlement-006/operations-contribution.json` emits the corresponding `operations-contribution/4` artifact for zone `drone-ops` against the vendored `examples/settlement-006/scenario.json` and `settlement_006_contract.py` contract (14 active repositories with 0 retired dependencies, primary tie-break policy `prefer_non_humanoid_stationary_first`, `BG-001..015` `UNRESOLVED`, `sustainability: "not_assessed"`, `physical_flight_ready: false`, `habitability_assessed: false`). See `docs/settlement-006.md` for pinned digests and validation commands.

## Synthetic settlement-007 3-day recovery queue, 16-orbit LEO audit & operations contribution

`settlement_007_dispatch_audit.py emit --out examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json` runs a deterministic 72-hour 3-day consecutive post-storm recovery queue replay (`storm-day-1` 4h -> `storm-day-2` 7h `12:00–19:00` -> `storm-day-3` 4h recovery) invoking unmodified `audit.audit_document()` in-memory (`handoffs.json` untouched, `peak 50 min/d` crew `S3` review on `storm-day-3`, `Day-2` carryover drained in `800 min`, `software_auto_clears_unconfirmed_or_overdue=false`) together with a 16-orbit/day `90 min` LEO (`54 min` sunlit / `36 min` eclipse = `0.6 h` eclipse) free-flyer (`2 × 10 min`) & `S0` telemetry/evidence downlink (`18` passes/day, `0` eclipse collisions) audit bridged against `examples/habitat-orbital-resource-exploration.json` with merged-interval `check_window_contained()` zero double-counting (`limited_envelope`, citing `settlement_multisite.py` lines `645-679`, `controls_robot=false`, `controls_flight=false`, `physical_flight_ready=false`). `settlement_007_contribution.py emit-settlement-007 --out examples/settlement-007/operations-contribution.json` emits the corresponding `operations-contribution/5` artifact for zone `drone-ops` against the vendored `examples/settlement-007/scenario.json` and `settlement_007_contract.py` contract. See `docs/settlement-007.md` for pinned digests and validation commands.

## Additive v2 domain rollup, sensitivity sweeps, and offline HTML explorer

- **`domain_rollup_v2.py`** (`synthetic-aerial-domain-rollup/2`): additive pure-stdlib rollup supporting all four `domain_survey_evidence.py` target modes (`oce-humanoid-work-packages`, `agriculture-yard`, `humanoid-workspace`, and `habitat-site`), optional target metadata, `band_m` / `degraded_s` consistency checks on `survey` and OCE `evidence` rows, `farmReportSha256` digest checks, and `target`/`source` metadata agreement while leaving frozen v1 `batch_domain_rollup.py` untouched for pinned `settlement-001` digests.
- **Standalone offline chains (`examples/`):** `examples/farm-gap-survey-evidence.json`, `examples/farm-gap-survey-coverage.json`, and `examples/agriculture-yard-target.json` exercise the `agriculture-yard` skipped-point chain offline through `domain_survey_evidence.py` -> `domain_rollup_v2.py` -> `audit.py` -> `review_decision.py`; `examples/multi-job-retrieval-handoffs.json` exercises multi-job sequential `depends_on` chains across `audit.py --as-of` and `--compare-from` (provenance and digests in `examples/PROVENANCE.md`).
- **`sensitivity_sweep.py`** (`synthetic-aerial-sensitivity-sweep/1`): pure-stdlib parameterized analyzer built on unmodified `audit.audit_document()` sweeping continuous storm outage duration (24–96 h), S3 crew review duration per item, the `settlement-007` 3-day carryover schedule, and LEO orbital cadence/eclipse fractions without mutating `handoffs.json` or `settlement-007` files.
- **`build_explorer.py` + `explorer_report_inspector.py` -> `docs/index.html`**: pure-stdlib generator producing a self-contained offline HTML Explorer v7 (strict `default-src 'none'` CSP, zero external CDN or network requests; non-creating `safe_outputs.preflight_atomic_target()` guard before rendering, atomic `mkstemp` + `fsync` + `os.replace` writes, `cli_hygiene` host-path leak scanning and stdout/stderr redaction; `--check` verifies byte-exact determinism) across 11 views: (1) interactive `audit.py` timeline scrubber & prerequisite DAG, (2) 72-hour storm carryover view, (3) 16-orbit LEO schedule, (4) `sensitivity_sweep.py` matrices, (5) 5-receipt `domain_rollup_v2.py` preview with the `gap-cluster` (`11.0 s`) vs `gap-spread` (`12.0 s`) skipped-point contrast, (6) read-only filterable ledger of all 16 canonical preflight receipts and the 24-file / 14-embedded-digest `examples/PROVENANCE.md` inventory, (7) read-only `settlement-001..007` cross-generation ledger, (8) interactive `queue_lifecycle.py` step-function queue depth, 5-cause overlap dwell breakdown, root-cause attribution, and dual-scope receipt-latency sweeps, (9) interactive `review_triage.py` bounded S3 crew-review triage policy explorer (`settlement-007` 72h parity, policy divergence, avoidable transient churn) plus `handoffs.json` -> `handoffs-with-dependencies.json` differential log comparison, (10) a 100%-offline browser-only **Local Handoff, Bundle Export Receipt & Diff Inspector** (`explorer_report_inspector.py` embedded inside `// BEGIN_AUDIT_ENGINE` .. `// END_AUDIT_ENGINE`) inspecting single or multi-file drops (`<= 32` files) across all 10 offline synthetic schemas (`synthetic-aerial-handoffs/1` `<= 1,000,000` UTF-8 bytes, all 7 analytical report schemas `<= 4,194,304` UTF-8 bytes each, plus `synthetic-aerial-artifact-bundle-export/1` export receipts and `synthetic-aerial-artifact-bundle-diff/1` bundle diff reports) with strict bounded RFC 8259 JSON parsing (duplicate-key rejection, prototype-safe objects, RFC 6901 float-vs-integer checking, `BigInt`-safe `10**400` parity, cycle detection), pure-JS SHA-256, 5 read-only checks mirroring `artifact_bundle_verify.verify_bundle(..., replay=False)` and the pure-stdlib Python v7 oracle `explorer_report_inspector.verify_v7_bundle_bytes()` (without porting any analytical solver to JavaScript, directing cryptographic `--replay` and bundle diffing to Python CLI), cross-file SHA-256 lineage verification (including export-manifest co-drop SHA-256 verification and strict `before`/`after` side-intersection checks for co-dropped `bundle-diff/1` reports), per-schema read-only tables (including 10-check `self_verification` badges, SHA-256 file manifests with `Co-Dropped Match` status, `IDENTICAL`/`CHANGED`/`DIFF FAILED` status, handoff lineage diff, 7-schema inventory diff, generator drift, and bookkeeping regressions/improvements ledgers), 9-flag copyable `local-inspector-receipt/1` (including `construction_authorized: false` and `site_approved: false`, round-tripping Python `--replay`), exact Node.js JS-vs-Python parity across all 9 report/export/diff schemas and 110+ adversarial cases, and **Clear Local Data**, and (11) a precomputed read-only **Staffing Envelope** section (`#staffing`) that consumes only the public `staffing_envelope.sweep_document()` and `evaluate_settlement_007_envelope()` API (no JS port of the analyzer; compact float-free, generator-digest-free payload under `120,000` bytes) with fixture / receipt-delay / review-minutes / policy / SLA controls, a shift-start × shift-duration heat-map whose SLA failures carry a hatch, dashed outline and `×` mark in addition to colour, an accessible mirror table, a zero-carryover minimum-duration frontier with hollow `infeasible in grid` markers, Graham-anomaly and policy-divergence callouts, and the `settlement-007` 72h recovery envelope matrix (minimum zero-carryover capacities `30 / 30 / 50 / 60 min/day`), with a pure fail-closed `staffingSlaSatisfied()` helper inside the audit-engine block verified against Python for every embedded cell and adversarial non-integer inputs, all with persistent `BG-001..015 UNRESOLVED` and fail-closed non-authorization badges.
- **Direct-CLI strict I/O parity, shared hardened output layer (`safe_outputs.py`), & shared CLI hygiene (`cli_hygiene.py`):** `oce_evidence.read_json_file()` routes through `strict_inputs.py` (extending parent-symlink rejection, structural work caps, and portable Python 3.9 `>4300`-digit integer rejection to all 5 pinned and 5 unpinned callers while preserving legacy `ValueError` diagnostics). `safe_outputs.py` exposes atomic/exclusive file writers (`write_atomic_bytes`, `write_exclusive_new_bytes`), empty/new regular-directory helpers (`preflight_empty_or_new_dir`, `ensure_empty_regular_dir`), non-creating early preflight validators (`preflight_atomic_target`, `preflight_exclusive_target`), and shared non-overlap guards (`collect_lexical_and_resolved_paths`, `same_existing_dir`, `preflight_target_outside_dirs` covering lexical, resolved, symlink-first, casefold, `os.path.samestat`, cyclic-symlink `RuntimeError`, and Windows `C:/` + `\\?\C:` drive roots) rejecting symlinks, symlinked parents, trailing `/`, `/.`, `..`, missing-dir-then-`..`, FIFOs, non-empty directories, and (for exclusive) existing files without creating directories or temp files. Shared pure-stdlib `cli_hygiene.py` centralizes `FAIL_CLOSED_FLAGS`, `FORBIDDEN_PRIVACY_KEYS` / iterative `find_forbidden_privacy_keys`, `contains_float`, `sanitize_terminal_text` (C0/DEL/C1), host-path leak detection & sibling-safe redaction, subparser-propagating `RedactingArgumentParser`, parent-`lstat` `--repo-root` validation, strict `input_name` validation, error deduplication/bounding, canonical JSON serialization, uniform output byte-limit checks, and strict generator self-hashing across all 18 unpinned CLIs (`queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`, `artifact_bundle_verify.py`, `artifact_bundle_export.py`, `artifact_bundle_diff.py`, `artifact_bundle_series.py`, `repo_integrity_audit.py`, `build_explorer.py`, `sensitivity_sweep.py`, `domain_rollup_v2.py`, `oce_evidence.py`, `survey_evidence.py`, `settlement_operations_contribution.py`, `settlement_006_contribution.py`, `settlement_007_contribution.py`, `settlement_006_dispatch_audit.py`, and `settlement_007_dispatch_audit.py`). All 5 unpinned settlement dispatch-audit and contribution CLIs route every read through `strict_inputs.py` with zero double-read TOCTOU and preflight/write every `--out` path through `safe_outputs.py` with host-path-redacted stderr diagnostics.
- **Unified offline repository integrity auditor (`repo_integrity_audit.py`):** pure-stdlib verifier (`synthetic-aerial-repo-integrity/1`) enforcing exact byte count and SHA-256 across all 82 immutable files plus `strict_inputs.py` (83 frozen files), exact 65/65 JSON inventory completeness, 2-pass Python 3.9 AST & stdlib/typing portability across all `.py` files, fail-closed hygiene & privacy boundaries (zero host-path leaks, offline `docs/index.html` CSP/URL/badge verification, zero forbidden coordinate/GPS/PII keys across all 65 JSONs), uniform `MAX_REPORT_BYTES` enforcement on both stdout `--json` and `--out` with early `--out` preflight, and (in `check` mode) execution of all 18 deterministic CLI check gates (`docs/repo-integrity-audit.md`).
- **Event-driven handoff queue-lifecycle, cascade & receipt-latency analyzer (`queue_lifecycle.py`):** pure-stdlib analyzer (`synthetic-aerial-queue-lifecycle/1`, `synthetic-aerial-strict-audit/1`, `synthetic-aerial-queue-lifecycle-check/1`) built strictly on unmodified frozen `audit.py`, `strict_inputs.py`, `safe_outputs.py`, and `cli_hygiene.py` (`docs/queue-lifecycle.md`). Compresses `[0, horizon]` to exact critical transition minutes, computes overlap-aware per-job dwell times across all 5 review-queue causes (`overdue`, `unconfirmed`, `missing_prerequisite_handoff`, `handoff_before_prerequisite`, `unconfirmed_prerequisite`), attributes downstream edge-minutes to root-cause prerequisites, sweeps additive receipt latency on a shared horizon while certifying monotonicity and non-fabrication invariants, fronts frozen `audit.py` via `strict-audit` for arbitrary logs on Python 3.9–3.13, and verifies 100% minute-by-minute brute-force parity across all 4 canonical handoff fixtures via `queue_lifecycle.py check`.
- **Bounded S3 crew-review triage simulator & differential log comparator (`review_triage.py`):** pure-stdlib simulator and comparator (`synthetic-aerial-review-triage/1`, `synthetic-aerial-lifecycle-comparison/1`, `synthetic-aerial-review-triage-check/1`) built strictly on unmodified frozen `audit.py`, frozen `review_decision.py`, `queue_lifecycle.py`, `strict_inputs.py`, `safe_outputs.py`, and `cli_hygiene.py` (`docs/review-triage.md`). Schedules strictly causal simulation-only S3 crew triage across explicit disjoint half-open shift windows under 4 priority policies (`audit_queue_order`, `root_cause_first`, `irreversible_first`, `oldest_entry_first`), proves exact 4-way job and shift-minute conservation, separates persistent triage from avoidable transient churn, reproduces exact `settlement-007` 3-day carryover parity (`30 / 10 / 50 min/d`, `2` Day-2 carryover, `90 min` total, `0` auto-cleared), compares any two handoff logs on a shared horizon with exact identity/antisymmetry, and self-verifies 7 pinned files via `review_triage.py check`.
- **Staffing-envelope, inverse capacity, SLA wait, policy-dominance & Graham-anomaly analyzer (`staffing_envelope.py`):** pure-stdlib analyzer (`synthetic-aerial-staffing-envelope/1`, `synthetic-aerial-staffing-envelope-check/1`) built strictly on unmodified `audit.py`, `review_decision.py`, `queue_lifecycle.py`, `review_triage.py`, `settlement_007_dispatch_audit.py`, `strict_inputs.py`, `safe_outputs.py`, and `cli_hygiene.py` (`docs/staffing-envelope.md`). Sweeps `receipt_deltas x review_minutes x shift_starts x shift_durations x policies` (`MAX_GRID_CELLS = 512`, `MAX_SCENARIO_CELLS = 4096`, `--receipt-scope all_recorded|delayed_only`), computes inverse capacity & zero-churn shift-start frontiers, SLA max-wait feasibility from contiguous active queue spells, policy-dominance divergence cells, adjacent-grid duration-extension and faster-reviewer Graham anomalies, and the `settlement-007` 72h recovery daily-capacity envelope (`30 / 30 / 50 / 60 min/day` on the swept `30..80 min/day` `10`-min-step grid — continuous 3-item/day minimum `15 / 30 / 45 / 60 min/day` — eliminating Day-2 & Day-3 carryover at `5 / 10 / 15 / 20 min/item`); wired as the 14th CLI gate (`staffing-envelope`) in `repo_integrity_audit.py` via `staffing_envelope.py check`.
- **Offline multi-artifact provenance & deterministic replay verifier (`artifact_bundle_verify.py`):** pure-stdlib verifier (`synthetic-aerial-artifact-bundle-verify/1`, `synthetic-aerial-artifact-bundle-verify-check/1`, 100% float-free JSON output) built strictly on unmodified `strict_inputs.py`, `safe_outputs.py`, `cli_hygiene.py`, `audit.py`, `review_decision.py`, `queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`, and `build_explorer.py` (`docs/artifact-bundle-verify.md`). Verifies bundles of 1..32 reports across all 7 analytical schemas (`strict-audit/1`, `queue-lifecycle/1`, `review-decision/1`, `review-triage/1`, `lifecycle-comparison/1`, `staffing-envelope/1`, and Explorer v4/v5/v6/v7 `local-inspector-receipt/1`) for strict I/O, fail-closed safety flags, hygiene/privacy cleanliness, internal conservation invariants, cross-file handoff SHA-256 lineage consistency, optional generator SHA-256 provenance, optional cryptographic `--replay` reproduction (with work-cap pre-checks and `queue-lifecycle/1` default vs explicit horizon disambiguation), and optional offline Explorer HTML integrity/determinism; wired as the 15th CLI gate (`artifact-bundle-verify`) in `repo_integrity_audit.py` via `artifact_bundle_verify.py check`.
- **Offline self-verifying multi-artifact bundle exporter (`artifact_bundle_export.py`):** pure-stdlib exporter (`synthetic-aerial-artifact-bundle-export/1`, `synthetic-aerial-artifact-bundle-export-check/1`, 100% float-free JSON output) built strictly on unmodified repository engines (`docs/artifact-bundle-export.md`). One deterministic command generates a lineage-consistent bundle (`01-strict-audit.json`, `02-queue-lifecycle.json`, optional `03-review-decision.json`, `04-review-triage.json`, optional `05-lifecycle-comparison.json`, `06-staffing-envelope.json`, plus opt-in `--include-handoffs` copies with case-insensitive collision-safe disambiguation) into a preflighted empty/new regular `--out-dir` and automatically self-verifies it via unmodified `artifact_bundle_verify.verify_bundle(..., replay=True, check_generator_sha256=True)` before succeeding (rolling back newly written files and directories on any write, verification, or receipt failure). Never writes the export summary receipt inside `--out-dir` (emitting it only to stdout `--json` and/or a separate `--receipt-out` verified strictly outside `--out-dir` lexically, case-insensitively, and via `samestat`), so all exported files drop directly into Offline Audit Explorer v7 Section 10 (`docs/index.html`) — alone or co-dropped with the external `--receipt-out` receipt for per-file SHA-256 manifest verification — with `VALID` and 5-of-5 checks `PASS`, while `artifact_bundle_verify.py verify` takes the `0*.json` analytical reports positionally plus any copied handoff JSON via `--handoffs`/`--baseline`/`--candidate`; wired as the 16th CLI gate (`artifact-bundle-export`) in `repo_integrity_audit.py` and `.github/workflows/tests.yml`.
- **Offline self-verified multi-artifact bundle diff & regression auditor (`artifact_bundle_diff.py`):** pure-stdlib bundle comparator (`synthetic-aerial-artifact-bundle-diff/1`, `synthetic-aerial-artifact-bundle-diff-check/1`, 100% float-free JSON output) in the offline provenance stack (`export` -> `verify` -> `inspect` -> `diff` -> `series`, `docs/artifact-bundle-diff.md`). Strictly inspects `--before-dir` and `--after-dir` via POSIX `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, `os.scandir(fd)`, and dual ancestor `os.lstat` checks (auto-binding co-located raw handoffs by SHA-256), pre-verifies BOTH bundles via unmodified `artifact_bundle_verify.verify_bundle()` (with optional `--replay` and `--check-generator-sha256`) before computing any deltas, guarantees exact identity (`diff(A, A) == 0`) and exact antisymmetry (`diff(A, B) == -diff(B, A)`) across provenance/lineage/generator drift and all 7 analytical schemas, maintains deterministic bookkeeping `regressions` and `improvements` ledgers with an optional `--fail-on-regression` exit-1 gate, drops directly into Offline Audit Explorer v7 Section 10 (`docs/index.html`) for read-only verification and ledger inspection (standalone or co-dropped with either verified bundle side), and is wired as the 17th CLI gate (`artifact-bundle-diff`) in `repo_integrity_audit.py` and `.github/workflows/tests.yml`.
- **Offline multi-bundle campaign & series trend auditor (`artifact_bundle_series.py`):** pure-stdlib campaign auditor (`synthetic-aerial-artifact-bundle-series/1`, `synthetic-aerial-artifact-bundle-series-check/1`, 100% float-free JSON output) completing the offline provenance stack (`export` -> `verify` -> `inspect` -> `diff` -> `series`, `docs/artifact-bundle-series.md`). Discovers and pre-verifies an ordered series of `2..16` bundles (`--bundle LABEL=DIR` or positional `DIR ...`) strictly once per bundle (`O(N)`) via public `artifact_bundle_diff.discover_bundle_dir()` and `artifact_bundle_verify.verify_bundle()`, delegates all `N - 1` adjacent transitions (`B_i -> B_{i+1}`) and the net transition (`B_0 -> B_{N-1}`) to public `artifact_bundle_diff.diff_verified_bundles(..., include_schemas=False)` with 100% bit-exact pairwise parity, certifies exact integer telescoping conservation and exact series-reversal antisymmetry, surfaces intermediate non-monotonic / Graham-oscillation step reversals (including `net_delta == 0` round-trip churn), exposes `--fail-on-step-regression` and `--fail-on-net-regression` exit-1 gates, preflights `--out` strictly outside all `N` input bundles and `--handoffs-source` inputs via `safe_outputs.preflight_target_outside_dirs()` before reads, and is wired as the 18th CLI gate (`artifact-bundle-series`) in `repo_integrity_audit.py` and `.github/workflows/tests.yml`.
- **Governance & epistemic boundaries:** see `AGENTS.md`, `docs/FRONTIER_VS_ESTABLISHED.md`, and `LICENSE` (MIT).

```bash
python3 -B sensitivity_sweep.py
python3 -B build_explorer.py --check
python3 -B settlement_preflight.py check
python3 -B settlement_preflight_coverage.py check
python3 -B evidence_preflight.py check
python3 -B queue_lifecycle.py analyze handoffs-with-delayed-evidence.json --latency-scope delayed_only
python3 -B queue_lifecycle.py strict-audit handoffs-with-delayed-evidence.json --compare-from 41 --as-of 42
python3 -B queue_lifecycle.py check
python3 -B review_triage.py simulate handoffs-with-dependencies.json --shift tight=55:75 --policy irreversible_first
python3 -B review_triage.py compare --baseline handoffs.json --candidate handoffs-with-dependencies.json
python3 -B review_triage.py check
python3 -B staffing_envelope.py sweep handoffs-with-dependencies.json --shift-starts 55 --shift-durations 20,30 --review-minutes 10 --sla-max-wait 20
python3 -B staffing_envelope.py check
python3 -B artifact_bundle_verify.py check
python3 -B artifact_bundle_export.py export handoffs-with-dependencies.json --out-dir /tmp/aerial-bundle --baseline handoffs.json --include-handoffs
python3 -B artifact_bundle_export.py check
python3 -B artifact_bundle_diff.py check
python3 -B artifact_bundle_series.py check
python3 -B repo_integrity_audit.py static-check
python3 -B repo_integrity_audit.py check
```

## Additive strict settlement preflight

`settlement_preflight.py` is a new additive strict-I/O preflight for the pinned `settlement-004`..`settlement-007` canonical scenario/contribution pairs (agent-run; owner review pending). It reads each pair with `O_NOFOLLOW`, a regular-file `S_ISREG` check, a 1,048,576-byte cap, UTF-8/duplicate-key/nonfinite/overflowing-float/4300-digit-integer rejection, and generation-specific schema pairing, then calls the pinned validators in memory. The vendored contracts and settlement fixtures stay byte-identical. Identical error strings are deduplicated in first-seen order. Invalid content emits a deterministic receipt with `valid: false` and exits 1; unsafe input I/O emits a receipt and exits 2, while an unusable `--out` destination exits 2 without one.

```bash
python3 -B settlement_preflight.py preflight --settlement 007 \
  --scenario examples/settlement-007/scenario.json \
  --artifact examples/settlement-007/operations-contribution.json \
  --out /tmp/preflight-007.json
python3 -B settlement_preflight.py check
python3 -B settlement_preflight_coverage.py check
```

Canonical receipts live in `examples/settlement-preflight/`; `check` reads them through the same strict regular-file rules and verifies every substantive JSON value exactly. Byte equality is checked first; when the bytes differ but every parsed value matches, only a sole differing numeric `MAJOR.MINOR.PATCH` `python_version` tag is warned about and tolerated, so formatting-only drift with equal tags still fails. Literal receipt bytes and digests always include the generating tag, and a missing, `null`, or malformed tag drifts. Symlinked or corrupt receipts print `ERROR`, substantive drift prints `DRIFT`, and a `valid: false` baseline prints `INVALID`; all exit 1. See `docs/settlement-preflight.md` for receipt fields, digests, checks, exit codes, limits, and non-claims.

### Additive coverage for settlements 001-003 and the 006/007 dispatch audits

`settlement_preflight_coverage.py` extends the same strict layer without changing `settlement_preflight.py` or its canonical `004`-`007` receipts. It covers the canonical `settlement-001` contribution and dispatch queue, `settlement-002` contribution and site feasibility, `settlement-003` operations contribution, and the separate `settlement-006`/`007` dispatch-audit artifacts. Contribution kinds call their matching pinned validators; the dispatch queue, site feasibility, and dispatch audits record structural/safety checks under `artifact_validator` (audits include zero-collision and non-auto-clear invariants) and are re-emitted byte-exactly. Scenarios, artifacts, base/source files, contracts, and minimum pin counts are identity-pinned from the fixtures. Artifact kinds stay distinct in the versioned `synthetic-aerial-settlement-preflight-coverage/1` receipt and in `examples/settlement-preflight-coverage/` filenames.

```bash
python3 -B settlement_preflight_coverage.py coverage --settlement 006 \
  --artifact-kind dispatch-audit \
  --scenario examples/settlement-006/scenario.json \
  --artifact examples/settlement-006/multisite-storm-workshop-dispatch-audit.json \
  --out /tmp/coverage-006.json
python3 -B settlement_preflight_coverage.py check
```

See `docs/settlement-preflight-coverage.md` for kinds, pins, checks, digests, and non-claims.

### Additive non-settlement evidence and `PROVENANCE.md` strict preflight

`evidence_preflight.py` extends the same `strict_inputs.py` layer to all remaining non-settlement fixtures, offline evidence chains, sensitivity-sweep baseline parity, and `examples/PROVENANCE.md` doc-vs-disk enforcement without modifying any pinned module, pinned fixture, or existing canonical preflight receipt (agent-run; owner review pending). It emits five versioned `synthetic-aerial-evidence-preflight/1` receipts under `examples/evidence-preflight/`:

- `handoffs-audit`: fronts pinned `audit.py` through `strict_inputs.py` across `handoffs.json`, `handoffs-with-dependencies.json`, `handoffs-with-delayed-evidence.json`, `examples/multi-job-retrieval-handoffs.json`, and `handoffs.schema.json`, closing the Python 3.9 `>4300`-digit integer, symlinked-parent, and structural work-cap gaps without editing `audit.py`.
- `oce-survey-provenance`: strict-reads and validates `aerial-oce-evidence.json` + `oce-result-fixture.json` (`oce_evidence.py`) and `examples/survey-evidence.json` + `oce-result-survey-fixture.json` (`survey_evidence.py`).
- `domain-gap-rollup`: strict-reads and validates the `gap-cluster`, `gap-spread`, `farm-gap`, and `habitat-orbital-resource-exploration` chains through `domain_survey_evidence.py`, `domain_rollup_v2.py`, `audit.py`, and `review_decision.py` (keeping `BG-001..015` `UNRESOLVED` and `skipped > 0` `unconfirmed` and queued).
- `sensitivity-sweep-parity`: strict-reads `handoffs.json` and `examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json` and verifies deterministic `sensitivity_sweep.py` output invariants and baseline parity without mutating either input.
- `provenance-manifest`: strictly parses `examples/PROVENANCE.md` (with zero-orphan 64-hex audit) and enforces non-symlink regular-file existence, exact byte count, and SHA-256 for all 24 listed files plus exact JSON field matching for all 14 documented embedded digests (`receipt_sha256`, `trace_sha256`, `gpx_sha256`, `evidence_sha256`).

```bash
python3 -B evidence_preflight.py preflight --chain handoffs-audit \
  --out /tmp/handoffs-audit.json
python3 -B evidence_preflight.py preflight --chain provenance-manifest \
  --repo-root . --out /tmp/provenance-manifest.json
python3 -B evidence_preflight.py check
```

See `docs/evidence-preflight.md` for chains, checks, exit codes, canonical receipt digests, and non-claims.

## Synthetic and safety boundary

The construction job IDs refer to the topographic survey, spoil-handling and surface-restoration packages in the Open Construction Equipment BUNKER-01 work breakdown. The dependencies describe fictional photo and parcel handoffs. Fictional photos would supply context to a human reviewer. An evidence flag or timestamp is only a synthetic receipt-availability marker: it is **not** real proof of delivery, inspection acceptance, specialist sign-off, survey control, construction acceptance, or closure of any BUNKER gate. Survey control, inspection and construction acceptance remain with the qualified specialists named in the work breakdown. All timestamps, confirmations and parcel records were generated for these examples. [Source work breakdown](https://github.com/dylanstechmann/open-construction-equipment/blob/42783cadb5fcb72f2dbd9dd56986a3050d8e8595/projects/bunker01/construction/work-breakdown.csv)

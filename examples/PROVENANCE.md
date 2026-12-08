# Survey evidence fixture provenance

`survey-evidence.json` is a vendored, aggregate-only synthetic manifest. It is
not a real survey, flight, site, person, or place record, and it was never
produced by field equipment.

- Source repository: `follow-me-drone-agent` (sibling checkout, read only here)
- Source HEAD: `899bd26c291334e9c159efd3bb17937e96ceec7c`
- Generator command, run from the source repository root:
  `PYTHONPATH=src python3 -B -m follow_me.survey_receipt --evidence-out /tmp/survey-evidence.json`
- Generated: 2026-11-29 (agent run)
- File size: 856 bytes
- SHA-256 of this vendored file:
  `e75cb33acd935201ad55d92549a81b07e7c70f14111c198fe1cb1ad7e2efe973`
- Embedded `receipt_sha256`:
  `6be4cf94785f865b84f008bccf9c9bd20b970fb8af8fdb189c709c87b5a9e272`
- Embedded `trace_sha256`:
  `be08325f83cfb019deeb311ed0ea3dbd7684b2dd2d6fd0dcbed61ddd43a73582`
- Fixture ID: `bunker-corridor-survey`

The manifest contains no ticks, coordinates, route or world data, filenames,
relative or absolute paths, or absolute timestamps. It is copied verbatim from
the generator output and is used only by this repository's offline examples and
tests. A later consumer must not treat it as survey control, gate acceptance,
flight evidence, or a real-site finding.

## Gap-distribution pair and OCE humanoid work-package target

Four additional aggregate-only synthetic files were generated verbatim from
`follow-me-drone-agent` to compare two skipped-point distributions that share
identical aggregate counts (`fixes: 10`, `skipped: 2`, `gap_threshold_s: 2.0`,
`gap_count_over_threshold: 1`, `max_inter_fix_gap_s: 3.0`) while keeping
distinct durations (`11.0` s vs `12.0` s) and GPX/evidence/coverage digests:

- Producer repository: `follow-me-drone-agent` (sibling checkout, read only here)
- Producer HEAD: `bd467aa6637c510568ca839d9dee147579938a04`
- Terminal consumer checked: `humanoid-robotics` (sibling checkout, read only here),
  HEAD `a2f6931a7605ae909600fbd9fd5a91ba06071ed1` (`audit-custody`)
- Generated: 2026-11-30 (agent run; owner review pending)
- Generator commands, run verbatim from the `follow-me-drone-agent` root:

  ```sh
  PYTHONPATH=src python3 -B -m follow_me.survey_receipt \
    --fixture bunker-corridor-gap-cluster \
    --evidence-out ../aerial-workload-study/examples/gap-cluster-survey-evidence.json \
    --coverage-out ../aerial-workload-study/examples/gap-cluster-survey-coverage.json

  PYTHONPATH=src python3 -B -m follow_me.survey_receipt \
    --fixture bunker-corridor-gap-spread \
    --evidence-out ../aerial-workload-study/examples/gap-spread-survey-evidence.json \
    --coverage-out ../aerial-workload-study/examples/gap-spread-survey-coverage.json
  ```

- `examples/gap-cluster-survey-evidence.json` (899 bytes, `bunker-corridor-gap-cluster-survey`, `duration_s: 11.0`):
  - SHA-256: `8e1a7d93c2b33570716592b3aa51d5b6cccce7fc74b455b79cebf658b1e4e0d9`
  - Embedded `receipt_sha256`: `f3791e5ec8fa925ce8f5a5e576b8bba2c7921d131dc4f39e6c4cffafc633cf27`
  - Embedded `trace_sha256`: `d8ef75a81d0b108d07b0e111c5f76b8414b9bb285b3387fb45262052ec8f6306`
- `examples/gap-cluster-survey-coverage.json` (599 bytes, `bunker-corridor-gap-cluster-survey`):
  - SHA-256: `ae0b659645cc84030d68ba22775e138fb060412c4b024171b0a2c0a7c6fba6bb`
  - Embedded `gpx_sha256`: `e48584eeb2f36e14e537f976922e56b5b9d517f22753cad34f0b258360ec5fda`
  - Embedded `evidence_sha256`: `8e1a7d93c2b33570716592b3aa51d5b6cccce7fc74b455b79cebf658b1e4e0d9`
- `examples/gap-spread-survey-evidence.json` (897 bytes, `bunker-corridor-gap-spread-survey`, `duration_s: 12.0`):
  - SHA-256: `cd92b0bed37caa34e2c9cd0034b44c1769cd50543ff6b0cc993d1f7dad9a9761`
  - Embedded `receipt_sha256`: `5f7acb5314e603b5618cb614242413aaae24a9704de755b3015072382246c134`
  - Embedded `trace_sha256`: `a03915047afb513753bc141cd699fc451b51b18a48290d1cdf05073fcbddaa79`
- `examples/gap-spread-survey-coverage.json` (598 bytes, `bunker-corridor-gap-spread-survey`):
  - SHA-256: `b7634960e11e7c29a4115c3234378e21ca481f3a2551734032075a3b322494d2`
  - Embedded `gpx_sha256`: `35d8008ddc0ea45fa601b1d3c5af14c731a5176fdb7f2bc9034cf6e8b595630a`
  - Embedded `evidence_sha256`: `cd92b0bed37caa34e2c9cd0034b44c1769cd50543ff6b0cc993d1f7dad9a9761`

`examples/oce-humanoid-work-packages.json` (3332 bytes) is an original minimal
synthetic OCE target fixture exported in canonical sorted/2-space UTF-8 JSON
with trailing LF from `test_domain_survey_evidence.py:make_oce_humanoid_result()`:

- SHA-256: `b4b8119c8b09d721f995f27025eee2ca2bbf50a1204f0baa592670a067976c9c`
- Scope: only `BW-015`, `BW-019`, and `BW-020`; all `BG-001` through `BG-015`
  remain `UNRESOLVED`; `constructionAuthorized: false`,
  `physicalValidationPerformed: false`, `syntheticPlanningOnly: true`,
  `readinessStatus: "BLOCKED_UNRESOLVED_HUMAN_GATES"`. Because it is a supplied
  subset, `domain_survey_evidence.py` reports
  `canonical_schedule_completeness: "unverified"`.
- Generated: 2026-11-30 (agent run; owner review pending).

When simulated review decisions (`synthetic-aerial-review-decision/1`) produced
from these skipped-point examples are audited by `humanoid-robotics audit-custody`
(HEAD `a2f6931a7605ae909600fbd9fd5a91ba06071ed1`), `status: "eligible_inert_custody_receipt"`
means inert logistics and provenance bookkeeping only — it is **not** survey
coverage confirmation, gap localization, gate resolution, or flight/robot
authorization. The underlying aerial decision remains `status: "unconfirmed"`,
`evidence_recorded: false`, and `in_review_queue: true`.

## Habitat-site resource-exploration target

`examples/habitat-orbital-resource-exploration.json` (1127 bytes) is a vendored,
byte-exact copy of the [orbital resource exploration fixture](https://github.com/dylanstechmann/habitat-resource-sandbox/blob/2d458d3901b77442d69cb6ad4edaf141d235ce47/examples/orbital-resource-exploration.json) from Habitat Resource Sandbox:

- Producer repository: `habitat-resource-sandbox` (sibling checkout, read only here)
- Capture base: `1b9110d207595e6b2f2807abe6321d27af538707`. The linked review commit contains the captured bytes.
- Source path: `examples/orbital-resource-exploration.json`
- Schema: `synthetic-habitat-resources/1`; one scenario,
  `orbital-resource-exploration`, with four six-hour steps
- File size: 1127 bytes
- SHA-256 of the vendored copy:
  `7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc`

It is an invented aggregate scenario record (supply, load, import, and demand
values per step) with no coordinates, paths, ticks, or absolute timestamps. It
is used only by this repository's offline `habitat-site` examples and tests. A
later consumer must not treat it as a site assessment, survey control, gate
acceptance, flight evidence, or physical-operation authorization.

## Farm screenhouse-yard gap pair and agriculture-yard target

Two aggregate-only synthetic files were generated verbatim from
`follow-me-drone-agent` for the `farm-screenhouse-yard-gap` fixture
(`fixes: 11`, `skipped: 2`, `duration_s: 12.0`, `gap_threshold_s: 2.0`,
`max_inter_fix_gap_s: 3.0`, `gap_count_over_threshold: 1`,
`has_unlocated_skips: true`) alongside an original minimal standalone
`agriculture-yard` target fixture so the full agriculture-yard chain runs
offline without reading sibling repositories:

- Producer repository: `follow-me-drone-agent` (sibling checkout, read only here)
- Producer HEAD: `394f43eb2ebb56acbe69dbd1e8d9ac6d1e794715`
- Generated: 2026-12-08 (agent run; owner review pending)
- Generator command, run verbatim from the `follow-me-drone-agent` root:

  ```sh
  PYTHONPATH=src python3 -B -m follow_me.survey_receipt \
    --fixture farm-screenhouse-yard-gap \
    --evidence-out ../aerial-workload-study/examples/farm-gap-survey-evidence.json \
    --coverage-out ../aerial-workload-study/examples/farm-gap-survey-coverage.json
  ```

- `examples/farm-gap-survey-evidence.json` (913 bytes, `farm-screenhouse-yard-gap-survey`, `duration_s: 12.0`):
  - SHA-256: `0134ab87d1b94af3bc8bea17ec35553b22109ea71d2fba404b421cc04d6ef140`
  - Embedded `receipt_sha256`: `b34aa67e0723464e491b619b842976ddc94ca3b93ec28b597fe45149fbd67262`
  - Embedded `trace_sha256`: `b1807760916f96c5979d26d13469a8d26fc828d288cbf25a6fa77bdca6ef82a0`
- `examples/farm-gap-survey-coverage.json` (594 bytes, `farm-screenhouse-yard-gap-survey`, `domain_target: agriculture-yard`):
  - SHA-256: `3a174f6f03de6bc2136bc0c5303ddb0f687f6806afbe74a9af5f1df014228971`
  - Embedded `gpx_sha256`: `54a8e3baabcdcc99a813410fe4e4c8e394c34808549d35d6b13c8df43757365c`
  - Embedded `evidence_sha256`: `0134ab87d1b94af3bc8bea17ec35553b22109ea71d2fba404b421cc04d6ef140`
- `examples/agriculture-yard-target.json` (642 bytes): original minimal standalone
  synthetic target artifact (`synthetic-farm-yard-energy/1`, `BF-001`,
  `screenhouse_area_m2: 300`, `controls_robot: false`, `site_approved: false`,
  `coverage_gaps_located: false`, `synthetic: true`), omitting optional
  sibling-repo report digests so offline runs stay self-contained:
  - SHA-256: `c3bff86b683f883b976bb1c0162c052504aae85e3ce036b5e9ddc1384518cffc`

## Multi-job sequential retrieval handoffs

`examples/multi-job-retrieval-handoffs.json` (1313 bytes) is a vendored
`synthetic-aerial-handoffs/1` multi-job sequential handoff document generated
verbatim from four object-only synthetic retrieval presets in
`follow-me-drone-agent` (`soccer_land`, `soccer_water`, `indoor_soda`,
`pennyboard_land`) to exercise `audit.py --as-of` and `--compare-from` across
chained `depends_on` edges (`retrieval-01` -> `retrieval-02` -> `retrieval-03`
-> `retrieval-04`) with `evidence_recorded: false` on every handoff:

- Producer repository: `follow-me-drone-agent` (sibling checkout, read only here)
- Producer HEAD: `394f43eb2ebb56acbe69dbd1e8d9ac6d1e794715`
- Generated: 2026-12-08 (agent run; owner review pending)
- Generator command, run verbatim from the `follow-me-drone-agent` root:

  ```sh
  PYTHONPATH=src python3 -B -m follow_me.handoff batch-convert \
    --presets soccer_land soccer_water indoor_soda pennyboard_land \
    --sequential \
    --due-minute 15 \
    --stagger-minutes 10 \
    --due-step-minutes 10 \
    --scenario-id retrieval-batch-01 \
    --job-prefix retrieval \
    --output ../aerial-workload-study/examples/multi-job-retrieval-handoffs.json
  ```

- File size: 1313 bytes
- SHA-256: `984340cd386754326bc0af14088ee6b63c0e3182a5402a29ec9f19735d24c017`
- Contains anonymous job IDs, relative minutes, `depends_on` links, and
  `evidence_recorded: false` only — no coordinates, paths, people, or real
  flight/delivery claims.

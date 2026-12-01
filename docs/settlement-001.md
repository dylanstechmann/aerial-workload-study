# Synthetic `settlement-001` contribution and aerial-dispatch queue

An AI-assisted hobby and learning integration (agent-run; owner review pending)
connecting `aerial-workload-study` (zone `drone-ops`) to the synthetic
cross-repository `settlement-001` scenario hosted by `habitat-resource-sandbox`.

All quantities, schedules, and zone links are **synthetic and illustrative**.
`BG-001..015` remain `UNRESOLVED`, `sustainability` remains `not_assessed`, and
fail-closed non-authorization flags remain active (`controls_robot: false`,
`controls_flight: false`, `physical_operation_authorized: false`,
`construction_authorized: false`, `site_approved: false`,
`resolves_human_gate: false`, `human_review_still_required: true`). No
physical, flight, robotics, habitation, or construction readiness is claimed.

## Provenance and pinned digests

`examples/settlement-001/scenario.json` is a byte-exact vendored copy of the
canonical `settlement-scenario/1` contract from `habitat-resource-sandbox`
(`settlement-001`, default site `earth-subsurface`). Existing upstream survey
evidence manifests and coverage summaries in `examples/` remain attributed to
`follow-me-drone-agent`, and BUNKER-01 work-package/gate references remain
attributed to `open-construction-equipment` (see
`examples/PROVENANCE.md` and `docs/survey-evidence-chain.md`).

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `examples/settlement-001/scenario.json` | 6432 | `7f0afd3e4553a3ba2560fba8256aba6ba68c4c8fb0c75b495e51cb2317f73e00` |
| `examples/settlement-001/contribution.json` | 7408 | `a3739f8d3668e39cf8e2f393772cc5158e0959f2aee1b7cd921ddefd9734af5b` |
| `examples/settlement-001/dispatch-queue.json` | 7805 | `4921d8288b16ae00f3d3b68cfe94158573b10838fa140218f2b364fd8fee143f` |
| `handoffs.json` (input) | 1171 | `f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d` |
| `domain_survey_evidence.py` (untouched pin) | 42522 | `5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6` |

`domain_survey_evidence.py`, `batch_domain_rollup.py`, `audit.py`, and all
existing fixtures under `examples/` are left byte-identical; the settlement
emitter and dispatch-queue summary live in the standalone standard-library
module `settlement_contribution.py`.

## Commands

Run from the `aerial-workload-study` repository root:

```bash
# Emit canonical settlement-contribution/1 JSON
python3 -B settlement_contribution.py emit \
  --out examples/settlement-001/contribution.json

# Emit synthetic-aerial-settlement-dispatch-queue/1 summary grouped by zone/domain
python3 -B settlement_contribution.py dispatch-queue \
  --out examples/settlement-001/dispatch-queue.json

# Self-validate against the vendored scenario.json
python3 -B settlement_contribution.py validate \
  --contribution examples/settlement-001/contribution.json

# Optional: supply an external batch_domain_rollup.py output and/or snapshot cutoff
python3 -B settlement_contribution.py dispatch-queue \
  --rollup /path/to/domain-rollup.json \
  --as-of 50
```

Read-only hub validation against `habitat-resource-sandbox`:

```bash
python3 -B /workspace/habitat-resource-sandbox/settlement.py \
  validate-contribution examples/settlement-001/contribution.json
```

## Derived resource quantities

Only workload quantities directly present in `handoffs.json` are marked
`derived`. Unmodeled physical utilities and life-support quantities are left
`not_assessed` (`value: null`) and never imputed:

| Canonical resource | Direction | Value | Status | Source & derivation |
| --- | --- | ---: | --- | --- |
| `drone_flight_minutes_per_day` | `demand` | `180.0` | `derived` | `handoffs.json`: sum of scheduled job windows (`due_minute - ready_minute`) for one daily cycle — `construction-imagery` (`25 + 25 + 30 = 80` min) + `last-mile-delivery` (`30 + 35 + 35 = 100` min) across 6 jobs. The 9.0/11.0/12.0 s GPX replay comparison manifests in `examples/` are tracked separately in the rollup and not added as flight time. |
| `crew_hours_per_day` | `demand` | `1.833333` | `derived` | `handoffs.json`: active dispatch/review oversight span (`max(due_minute, completed_minute, evidence_minute) - min(ready_minute)`) per scenario — `construction-imagery` (`60` min) + `last-mile-delivery` (`50` min, including late `parcel-02` at minute 50) = `110` min / 60 = `1.833333` crew-h/day. |
| `electricity_kwh_per_day` | `demand` | `null` | `not_assessed` | `README.md` (unmodeled; not imputed) |
| `water_l_per_day` | `demand` | `null` | `not_assessed` | `README.md` (unmodeled; not imputed) |
| `floor_area_m2` | `demand` | `null` | `not_assessed` | `README.md` (unmodeled; not imputed) |
| `robot_hours_per_day` | `demand` | `null` | `not_assessed` | `domain_survey_evidence.py` (`controls_robot=false`; not imputed) |
| `oxygen_kg_per_day` | `demand` | `null` | `not_assessed` | `README.md` (unmodeled; not imputed) |
| `consumables_kg_per_day` | `demand` | `null` | `not_assessed` | `README.md` (unmodeled; not imputed) |
| `food_kcal_per_day` | `demand` | `null` | `not_assessed` | `README.md` (unmodeled; not imputed) |

## Declared services

- **Provides** `aerial_task_scheduling` (`counterpart_zone: null`, `status: "derived"`)
- **Needs** `aerial_inspection` (`counterpart_zone: "drone-ops"`, `status: "derived"`)
- **Needs** `power_and_water_utilities` (`counterpart_zone: "life-support"`, `status: "not_assessed"`)
- **Needs** `crew_training` (`counterpart_zone: "training-center"`, `status: "planned"`)

## Aerial-dispatch queue summary

`settlement_contribution.py dispatch-queue` combines `audit.audit_document(...)`
over `handoffs.json` (defaulting to the full schedule horizon, minute `60`) with
a validated `synthetic-aerial-domain-rollup/1` output from
`batch_domain_rollup.py` (either built offline from the pinned vendored
`examples/` manifests via `domain_survey_evidence.py` or supplied via
`--rollup PATH`).

Scheduled tasks and domain-provenance receipts are grouped by `settlement-001`
target zone and domain:

- `drone-ops` (`last-mile-delivery`): 3 scheduled jobs (`100` min scheduled
  window, `50` min dispatch span), 2 queued items at minute 60 (`parcel-02`
  unconfirmed, `parcel-03` overdue).
- `fabrication-yard` (`construction-imagery`, `oce-humanoid-work-packages`): 3
  scheduled jobs (`80` min scheduled window, `60` min dispatch span), 1 queued
  job (`bw-016-restoration-photos` unconfirmed), plus 3 rolled-up survey
  receipts (`32.0` s total duration across `bunker-corridor-survey`,
  `bunker-corridor-gap-cluster-survey`, and
  `bunker-corridor-gap-spread-survey`, with 2 skipped-point receipts flagged).
- When `--rollup` includes `agriculture-yard` or `humanoid-workspace` receipts,
  they are routed to `farm` and `robotics-bay` respectively.

No receipt or summary resolves `BG-001..015`, confirms an unconfirmed handoff,
clears a skipped-point review flag, or grants operational authorization.

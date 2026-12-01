# Synthetic `settlement-002` multi-site contribution and dispatch feasibility

An AI-assisted personal hobby and learning integration (agent-run; owner review
pending) connecting `aerial-workload-study` (zone `drone-ops`) to the synthetic
7-site `settlement-002` comparative scenario hosted by
`habitat-resource-sandbox`.

All quantities, site subsets, fleet-sizing counts, and service links are
**synthetic and illustrative**. `BG-001..015` remain `UNRESOLVED`, integrated
`deep-space-ship` remains explicitly deferred (pending
`examples/spaceship-concept-boundary.json` in `habitat-resource-sandbox`),
`sustainability` remains `not_assessed`, unmodeled physical resources are never
imputed, and fail-closed non-authorization flags remain active
(`controls_robot: false`, `controls_flight: false`,
`physical_operation_authorized: false`, `construction_authorized: false`,
`site_approved: false`, `resolves_human_gate: false`,
`human_review_still_required: true`). No physical, flight, robotics,
habitation, or construction readiness is claimed.

## Provenance and pinned digests

`examples/settlement-002/scenario.json` is a byte-exact vendored copy of the
canonical `settlement-scenario/2` contract from `habitat-resource-sandbox`
(`settlement-002`, 7 modeled sites plus deferred `deep-space-ship`). Upstream
survey evidence manifests remain attributed to `follow-me-drone-agent`,
BUNKER-01 work-package/gate references remain attributed to
`open-construction-equipment`, and the vendored orbital exploration fixture
(`examples/habitat-orbital-resource-exploration.json`) remains attributed to
`habitat-resource-sandbox`.

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `examples/settlement-002/scenario.json` | 9129 | `6ea84242c01b3dfdb44ce62723e6de99651c0ccab531f7f120cfd0ea1b35e9ea` |
| `examples/settlement-002/contribution.json` | 30857 | `4897a48c44a1628d604bf675bd65a240abd220a4dddd601334ced1e8346f1a53` |
| `examples/settlement-002/site-feasibility.json` | 17300 | `abc54cd94d8ac7a4650d36f6ba5ac9232e4e6da6aa5e9415da2a46d23ba24564` |
| `handoffs.json` (input) | 1171 | `f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d` |
| `examples/habitat-orbital-resource-exploration.json` (input) | 1127 | `7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc` |
| `domain_survey_evidence.py` (untouched pin) | 42522 | `5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6` |

`domain_survey_evidence.py`, `settlement_contribution.py`,
`examples/settlement-001/*`, `batch_domain_rollup.py`, `audit.py`, and all
existing fixtures are left byte-identical; the `settlement-002` multi-site
emitter and feasibility analyzer live in the standalone standard-library module
`settlement_multisite.py`.

## Commands

Run from the `aerial-workload-study` repository root:

```bash
# Emit canonical settlement-contribution/2 JSON
python3 -B settlement_multisite.py emit \
  --out examples/settlement-002/contribution.json

# Emit 7-site aerial dispatch feasibility & fleet-sizing gap analysis
python3 -B settlement_multisite.py site-feasibility \
  --out examples/settlement-002/site-feasibility.json

# Self-validate against vendored examples/settlement-002/scenario.json
python3 -B settlement_multisite.py validate \
  --contribution examples/settlement-002/contribution.json
```

Read-only hub validation against `habitat-resource-sandbox`:

```bash
python3 -B /workspace/habitat-resource-sandbox/settlement_multisite.py \
  validate-contribution examples/settlement-002/contribution.json
```

## Fleet-sizing gap analysis (`settlement-001` baseline)

`examples/settlement-002/site-feasibility.json` reads `handoffs.json` directly
through `audit.audit_document(...)` (`180.0` min/day scheduled aerial job
windows across 6 jobs; `110` min active dispatch/review span = `1.833333`
crew-h/day; 3 jobs queued for review at minute `60`) and evaluates the
`settlement-001` aerial supply deficit (`180.0 - 1.5 = 178.5` min/day against
the `follow-me-drone-agent` `1.5` min/day 4-fixture baseline supply) under a
declared nominal endurance of `10.0` min/sortie (`1` battery pack per sortie):

- **Baseline Earth demand (`derived`):** `180.0` min/day (`18` total nominal
  10-min sorties/day, `18` battery pack-cycles/day).
- **Reference `settlement-001` supply (`declared_assumption`):** `1.5` min/day
  (`follow-me-drone-agent` 4-fixture replay cycle = `90` s).
- **Gap to close:** `178.5` min/day -> `ceil(178.5 / 10.0) = 18` additional
  nominal 10-min sorties/day (`exact = 17.85`) and `18` additional battery
  pack-cycles/day, yielding `181.5` min/day post-closure capacity (`1.5`
  min/day headroom).
- **Illustrative vehicle splits (arithmetic only):** `1` vehicle at `18`
  sorties/day, `3` vehicles at `6` sorties/vehicle/day, or `6` vehicles at `3`
  sorties/vehicle/day.
- **Unmodeled physics remain `not_assessed`:** charging electricity
  (`electricity_kwh_per_day`) and battery/airframe consumables mass
  (`consumables_kg_per_day`) remain `null` (`not_assessed`) and are never
  imputed.

## 7-site applicability and workload summary

All 7 sites in `examples/settlement-002/contribution.json` (sorted by
`site_id`) report all 9 canonical resources. On every site, the 7 unmodeled
physical resources (`electricity_kwh_per_day`, `water_l_per_day`,
`floor_area_m2`, `robot_hours_per_day`, `oxygen_kg_per_day`,
`consumables_kg_per_day`, `food_kcal_per_day`) remain `status: "not_assessed"`
with `value: null`.

| Site (`site_id`) | Applicability | `drone_flight_minutes_per_day` | `crew_hours_per_day` | Status | Nominal 10-min sorties / packs | Scope & boundary note |
| --- | --- | ---: | ---: | --- | ---: | --- |
| `earth-subsurface` | `applicable` | `180.0` | `1.833333` | `derived` | `18` / `18` | Full baseline from `handoffs.json` (`178.5` min/d gap vs `1.5` min/d supply -> `18` additional sorties/packs). |
| `earth-underwater` | `not_applicable` | `0.0` | `0.0` | `declared_assumption` | `0` / `0` | Non-aerodynamic subsea domain; ROV/AUV subsea inspection substitution is outside rotorcraft scope. |
| `mars-subsurface` | `limited_envelope` | `30.0` | `0.5` | `declared_assumption` | `3` / `3` | Pressurized interior corridor survey only; external thin-CO2 Martian rotorcraft is out of scope. |
| `moon-subsurface` | `not_applicable` | `0.0` | `0.0` | `declared_assumption` | `0` / `0` | Non-aerodynamic external lunar vacuum; rover or tethered inspection substitution is outside rotorcraft scope. |
| `orbital-station` | `limited_envelope` | `20.0` | `0.5` | `declared_assumption` | `2` / `2` | Internal microgravity free-flyer / orbital inspection placeholder timed to the `12.0` h/d generation windows in `examples/habitat-orbital-resource-exploration.json`; external vacuum flight impossible. |
| `satellite-platform` | `not_applicable` | `0.0` | `0.0` | `declared_assumption` | `0` / `0` | Uncrewed/tended vacuum platform; ground-link telemetry and robotic inspection substitution are outside rotorcraft scope. |
| `sky-island` | `applicable` | `90.0` | `1.0` | `declared_assumption` | `9` / `9` | Wind-window dispatch subset (50% of Earth baseline during calm windows; `88.5` min/d gap vs `1.5` min/d reference supply -> `9` additional sorties/packs). |

## Declared services

- **Provides** `aerial_task_scheduling` (`counterpart_zone: null`, `status: "derived"`)
- **Needs** `aerial_inspection` (`counterpart_zone: "drone-ops"`, `status: "derived"`)
- **Needs** `power_and_water_utilities` (`counterpart_zone: "life-support"`, `status: "not_assessed"`)
- **Needs** `crew_training` (`counterpart_zone: "training-center"`, `status: "planned"`)

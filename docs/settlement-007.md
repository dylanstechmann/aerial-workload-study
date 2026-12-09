# Synthetic `settlement-007` 3-day post-storm recovery queue, 16-orbit LEO audit & operations contribution (`drone-ops`)

An AI-assisted personal hobby and learning integration (agent-run; owner review
pending) connecting `aerial-workload-study` (zone `drone-ops`) to the synthetic
9-site, 14-active-repository (plus 6 retired `settlement-004` repositories
pinned read-only in `scenario.retired_repos`, primary tie-break policy
`prefer_non_humanoid_stationary_first`) `settlement-007` operations, closure,
transient storage, virtual-cell hook, and owner-S3 contract hosted by
`habitat-resource-sandbox`.

All quantities, weekly task hours, 72-hour post-storm recovery replays,
16-orbit/day LEO sunlit-pass schedules, and software-agent capacities are
**synthetic and illustrative** (evidence-only workload simulation).
`BG-001..015` remain `UNRESOLVED`, `sustainability` remains `not_assessed`,
`deep-space-ship` remains in `comparative_transit_ledger` operations
bookkeeping via frozen 5/5 synthetic physical ledgers with
`physical_flight_ready: false` and `habitability_assessed: false`, and
`orbital-station` aligns strictly with the `limited_envelope` pressurized
microgravity interior free-flyer schedule placeholder in
`settlement_multisite.py` lines `645-679` (`20 min/d` free-flyer sorties,
`30 min/d` crew supervision, and `18` `S0` telemetry/evidence downlinks
scheduled strictly inside 16-orbit/day `90 min` LEO `54 min` sunlit / `36 min`
eclipse passes, never claiming exposed-prop `follow-me-drone-agent` rotorcraft
flight in microgravity or external vacuum flight). Fail-closed
non-authorization flags remain active (`controls_robot: false`,
`controls_flight: false`, `physical_operation_authorized: false`,
`construction_authorized: false`, `site_approved: false`,
`resolves_human_gate: false`, `human_review_still_required: true`). No flight,
robotics, clinical, wet-lab, therapeutic, habitation, life-support, agronomic,
fabrication, or construction readiness is claimed.

## Provenance and pinned digests

`examples/settlement-007/scenario.json` and `settlement_007_contract.py` are
byte-exact vendored copies of the canonical `settlement-operations-scenario/5`
contract and pure-stdlib validator from `habitat-resource-sandbox`.
`handoffs.json`, `examples/settlement-001..006/*`, `settlement_004..006_*.py`,
`settlement_multisite.py`, `audit.py`, and all prior fixtures remain completely
untouched.

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `examples/settlement-007/scenario.json` (vendored) | 16908 | `c116fd948ed6bd31aa4b4f4145330ab20ae06b77cb656273a021050c145ab475` |
| `settlement_007_contract.py` (vendored) | 107744 | `90c3245a41067833281c309ffb885be0e30c7be7a5256885f92b5f444c2f511e` |
| `examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json` | 43824 | `f4b799e715b43a8cdef79fc6171737552a27a78e4d913bdef33d8757844ae4d9` |
| `examples/settlement-007/operations-contribution.json` | 13085 | `4c3c00ae133e7ec7b0f5ca4d651b405ddf9bf944f275a392b245f6c7edff3703` |
| `handoffs.json` (input, untouched) | 1171 | `f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d` |
| `examples/habitat-orbital-resource-exploration.json` (input, untouched) | 1127 | `7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc` |
| `settlement_multisite.py` (untouched; lines `645-679` cited) | 73828 | `303ac60cfe14b04afacfc4b64c71e3cc3211de03e90dfaeb768a9eb817891f23` |

## Commands

Run from the `aerial-workload-study` repository root:

```bash
# Emit canonical 3-day storm recovery & 16-orbit LEO schedule audit
python3 -B settlement_007_dispatch_audit.py emit \
  --out examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json

# Verify deterministic replay, zero unmitigated collisions, and zero double-counting
python3 -B settlement_007_dispatch_audit.py check

# Emit canonical operations-contribution/5 JSON
python3 -B settlement_007_contribution.py emit-settlement-007 \
  --out examples/settlement-007/operations-contribution.json

# Verify pinned scenario, byte-exact re-emission, and on-disk source_ref paths
python3 -B settlement_007_contribution.py check

# Validate using the vendored contract validator
python3 -B settlement_007_contract.py validate-contribution \
  examples/settlement-007/operations-contribution.json \
  --scenario examples/settlement-007/scenario.json \
  --repo-root .
```

## 3-day consecutive post-storm recovery queue replay (`72 h`)

`settlement_007_dispatch_audit.py` instantiates a 72-hour (`0..4320 min`)
in-memory `synthetic-aerial-handoffs/1` document (`20` jobs across 2 workload
streams, leaving `handoffs.json` untouched) and runs unmodified
`audit.audit_document()` across `16` chronological checkpoints:

| Day | Storm outage | Active `S3` peak depth | Raw `audit.py` peak / post-storm | Carryover in / out | Crew `S3` review (min/d) | Full backlog drain from storm end |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| `storm-day-1` | `15:00–19:00` (`4 h`) | `4` | `4` / `3` | `0` / `0` | `30` (`0` AM + `30` PM) | `60 min` (`1 h`) |
| `storm-day-2` | `12:00–19:00` (`7 h`) | `4` | `7` / `6` | `0` / `2` | `10` (`0` AM + `10` PM) | `800 min` (`13.333333 h`, drained D3 `08:20`) |
| `storm-day-3` | `15:00–19:00` (`4 h`) + calm `06:00–10:00` | `4` | `10` / `9` | `2` / `0` | **`50`** (`20` AM + `30` PM) | `60 min` (`1 h`) |

- **Non-auto-clear invariant verified:** at `as_of=4320`, all `9` persistent
  `unconfirmed` / `overdue` exceptions (`3` per day) remain in unmodified
  `audit.audit_document()`'s `review_queue`
  (`software_auto_clears_unconfirmed_or_overdue=false`), while only confirmed
  late completions (`d1-bw-009`, `d2-bw-009`, `d3-bw-009`) clear on evidence
  arrival.
- **Peak crew review:** **`50 min/day`** on `storm-day-3` (`90 min` = `1.5 h`
  across 72 hours at `10 min/item` declared assumption), with **`0` storm
  collisions** across all recovery scouting and crew review windows.

## 16-orbit/day `90 min` LEO schedule audit & coarse 6h fixture bridge

Bridges `examples/habitat-orbital-resource-exploration.json` (`step_hours=6`,
`12 h/d` sunlit `[0, 360)` and `[720, 1080)`, `360 min` single eclipse) against
`16` LEO orbits/day (`90 min` period = `54 min` sunlit / `36 min` eclipse =
`0.6 h` eclipse matching Hub `shared_bus_closure_study.py`
`0p6h_36min_leo_eclipse_window`, `14.4 h/d = 864 min/d` sunlit `60%`,
`9.6 h/d = 576 min/d` eclipse `40%`):

- **Coarse-fixture aliasing caught:** legacy `settlement-006` timestamps
  (`[60, 70)`, `[780, 790)` sorties and `[55, 70)`, `[775, 790)` supervision)
  trigger **`4` eclipse collisions** when resolved to 16-orbit LEO (orbits 1
  and 9 eclipses `[54, 90)` and `[774, 810)`).
- **Re-timed 16-orbit LEO schedule (`0` eclipse collisions):**
  - `2 × 10 min` pressurized interior free-flyer sorties (`20 min/d`):
    `leo-orb-ff-01` `[100, 110)` (Orbit 2 sunlit `[90, 144)`) and
    `leo-orb-ff-02` `[820, 830)` (Orbit 10 sunlit `[810, 864)`), both also
    strictly inside coarse 6h sunlit windows (`0` LEO and `0` coarse collisions).
  - `30 min/d` (`0.5 crew-h/d`) crew supervision: `[95, 110)` and `[815, 830)`.
  - `18` `S0` telemetry/evidence downlinks (`90 min/d`): `16` per-orbit `5 min`
    routine telemetry passes (`[90k + 44, 90k + 49)`) plus `2` post-sortie
    `5 min` evidence passes (`[110, 115)` and `[830, 835)`), all `100%`
    contained inside single LEO sunlit passes (`0` eclipse collisions; `3`
    explicit counterfactual eclipse collisions verified).
- **Zero double-counting in `check_window_contained()`:** merges overlapping
  or adjacent allowed intervals via `merge_intervals()` prior to summing
  coverage; verified with an explicit self-check (`[0, 100)` vs overlapping
  `[0, 60)` + `[30, 90)` -> merged `[0, 90)` -> `covered_minutes=90`,
  `uncovered_minutes=10`, `fully_covered_minutes=false`).

## Operations contribution (`operations-contribution/5`)

- **Capability (`40 h/wk`, `software_agent`, `S0_software_only`, `readiness: "software"`, all 9 sites):**
  `aerial-workload-study:dispatch-evidence-audit-agent` (`audit.py`).
- **Weekly operations tasks (7 tasks, preserving `S0`/`S3` review symmetry across all 5 audited sites):**
  - `aerial-workload-study:automated-coverage-gap-dispatch-audit`: `3.5 h/wk` (`S0_software_only`, `domain_survey_evidence.py`)
  - `aerial-workload-study:deep-space-transit-telemetry-resupply-check`: `1 h/wk` (`S0_software_only`, `deep-space-ship`, `audit.py`)
  - `aerial-workload-study:human-coverage-gap-exception-review`: `1 h/wk` (`S3_crew_judgement_only`, `review_decision.py`)
  - `aerial-workload-study:mars-exploratory-exception-audit`: `0.5 h/wk` (`S3_crew_judgement_only`, `mars-subsurface`, `review_decision.py`)
  - `aerial-workload-study:multisite-dispatch-charging-and-spares-queue-audit`: `1 h/wk` (`S0_software_only`, `examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json`)
  - `aerial-workload-study:orbital-station-freeflyer-exception-review`: `0.5 h/wk` (`S3_crew_judgement_only`, `orbital-station`, `review_decision.py`)
  - `aerial-workload-study:orbital-station-telemetry-and-freeflyer-schedule-audit`: `1.5 h/wk` (`S0_software_only`, `orbital-station`, `examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json`)
- **`longevity_links: []`** with explanatory `longevity_note`, and **5 active live dependencies** (`follow-me-drone-agent`, `habitat-resource-sandbox`, `open-construction-equipment`, `rural-florida-agriculture`, `uniStemCourseSimulators`; 0 retired dependencies).

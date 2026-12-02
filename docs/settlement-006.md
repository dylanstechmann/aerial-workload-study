# Synthetic `settlement-006` multisite interval collision audit & operations contribution (`drone-ops`)

An AI-assisted personal hobby and learning integration (agent-run; owner review
pending) connecting `aerial-workload-study` (zone `drone-ops`) to the synthetic
9-site, 14-active-repository (plus 6 retired `settlement-004` repositories
pinned read-only in `scenario.retired_repos`, primary tie-break policy
`prefer_non_humanoid_stationary_first`) `settlement-006` operations, closure,
and owner-S3 contract hosted by `habitat-resource-sandbox`.

All quantities, weekly task hours, interval collision audits, and
software-agent capacities are **synthetic and illustrative** (evidence-only
workload simulation). `BG-001..015` remain `UNRESOLVED`, `sustainability`
remains `not_assessed`, `deep-space-ship` remains in
`comparative_transit_ledger` operations bookkeeping via frozen 5/5 synthetic
physical ledgers with `physical_flight_ready: false` and
`habitability_assessed: false`, and `orbital-station` aligns strictly with the
`limited_envelope` pressurized microgravity interior free-flyer schedule
placeholder in `settlement_multisite.py` lines `645-679` (`20 min/d` scheduled
strictly inside `examples/habitat-orbital-resource-exploration.json` sunlit
generation windows, never claiming exposed-prop `follow-me-drone-agent`
rotorcraft flight in microgravity or external vacuum flight). Fail-closed
non-authorization flags remain active (`controls_robot: false`,
`controls_flight: false`, `physical_operation_authorized: false`,
`construction_authorized: false`, `site_approved: false`,
`resolves_human_gate: false`, `human_review_still_required: true`). No flight,
robotics, clinical, wet-lab, therapeutic, habitation, life-support, agronomic,
fabrication, or construction readiness is claimed.

## Provenance and pinned digests

`examples/settlement-006/scenario.json` and `settlement_006_contract.py` are
byte-exact vendored copies of the canonical `settlement-operations-scenario/4`
contract and pure-stdlib validator from `habitat-resource-sandbox`.
`handoffs.json`, `examples/settlement-001..005/*`, `settlement_004_contribution.py`,
`settlement_005_contribution.py`, `settlement_multisite.py`, `audit.py`, and
all prior fixtures remain completely untouched.

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `examples/settlement-006/scenario.json` (vendored) | 16069 | `ede4fbba0218b1fc2a05c4cf329e0730f952c81094161a45395d13ed16e92ff8` |
| `settlement_006_contract.py` (vendored) | 96957 | `334ecabac318a5b1de02e80c9c0de48862f680bea3ca8269428d02e5cadc6aca` |
| `examples/settlement-006/multisite-storm-workshop-dispatch-audit.json` | 21337 | `d8b8784aeaaaf5347a1f45b18fd5177910f7464daa51575d3eb2f62f0d1b5f6a` |
| `examples/settlement-006/operations-contribution.json` | 12541 | `87ebf5fe6fb2c2653b0ab4121c4950a9546a009f976e479ff5339ebc49fb74d0` |
| `handoffs.json` (input, untouched) | 1171 | `f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d` |
| `examples/habitat-orbital-resource-exploration.json` (input, untouched) | 1127 | `7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc` |
| `settlement_multisite.py` (untouched; lines `645-679` cited) | 73828 | `303ac60cfe14b04afacfc4b64c71e3cc3211de03e90dfaeb768a9eb817891f23` |

## Commands

Run from the `aerial-workload-study` repository root:

```bash
# Emit canonical minute-level multisite interval collision audit
python3 -B settlement_006_dispatch_audit.py emit \
  --out examples/settlement-006/multisite-storm-workshop-dispatch-audit.json

# Verify deterministic interval collision audit and zero unmitigated collisions
python3 -B settlement_006_dispatch_audit.py check

# Emit canonical operations-contribution/4 JSON
python3 -B settlement_006_contribution.py emit-settlement-006 \
  --out examples/settlement-006/operations-contribution.json

# Verify pinned scenario, byte-exact re-emission, and on-disk source_ref paths
python3 -B settlement_006_contribution.py check

# Validate using the vendored contract validator
python3 -B settlement_006_contract.py validate-contribution \
  examples/settlement-006/operations-contribution.json \
  --scenario examples/settlement-006/scenario.json \
  --repo-root .
```

## Minute-level interval collision audit (`aerial-multisite-storm-workshop-dispatch-audit/1`)

`settlement_006_dispatch_audit.py` audits four coupled operational domains at
1-minute half-open interval resolution (`[start_minute, end_minute)`) with
**`0` total unmitigated collisions** in the mitigated plan:

1. **Florida storm & Day-2 extended convective outage deferral (`earth-surface-rural-florida`):**
   - Base/wet storm day (`15:00–19:00` outage): `06:00–10:00` morning scouting
     and `11:30–12:30` drone-pad charging produce `0` collisions.
   - Day-2 extended convective outage (`12:00–19:00`, `420 min`): unmitigated
     nominal `11:30–12:30` charging plus a `15:00–16:00` afternoon contrast
     produce `2` collisions (`30 min` + `60 min`). Clipping drone-pad charging
     to the pre-storm partial window **`11:30–12:00`** (`30 min`, `0.5 kWh >=
     0.250729 kWh` daily LiPo demand, **`0.249271 kWh` margin**, `50.1459%`
     utilization) and deferring post-storm scouting to `storm-day-3`
     `06:00–10:00` yields **`0` unmitigated collisions**.
2. **OCE `WO-DRN-001` workshop coupling (`BAY-FAB-01`, `drone_airframe_and_mount_spares`):**
   - Recurring steady-state spares envelope (`3.019618 h/wk` = `181.177083 min/wk`)
     fits inside the `3.5 h/wk` (`210 min/wk`) slot with **`0.480382 h/wk`**
     (`28.822917 min/wk`) headroom (`86.2748%` utilization), separating the
     one-time 4-part CAD commissioning kit (`5.569722 h` print + `1 h` setup =
     `6.569722 h/kit`, `r3_printed=false`) with zero double-counting.
   - Daily `10:00–10:30` workshop slot produces **`0` minute-level collisions**
     with Florida morning scouting (`06:00–10:00`), mitigated pre-storm
     charging (`11:30–12:00`), and Day-2 storm outages (`12:00–19:00`).
3. **`orbital-station` `limited_envelope` sunlit generation windows (`settlement_multisite.py` lines `645-679`):**
   - Parses `examples/habitat-orbital-resource-exploration.json` (`step_hours=6`,
     sunlit windows `[0, 360)` `00:00–06:00` and `[720, 1080)` `12:00–18:00` =
     `720 min/d`; eclipse windows `[360, 720)` and `[1080, 1440)` = `720 min/d`).
   - Schedules the `20 min/d` pressurized microgravity interior free-flyer
     placeholder (`orb-ff-01` `[60, 70)` and `orb-ff-02` `[780, 790)`) and
     `30 min/d` (`0.5 crew-h/d`) crew supervision windows (`[55, 70)`,
     `[775, 790)`) strictly inside the sunlit generation windows (**`0` eclipse
     collisions**; `2.7778%` sunlit utilization), while confirming an
     unmitigated eclipse counterfactual `[420, 430)` triggers `1` collision
     (`10 min` overlap).
4. **`audit.py` `handoffs.json` baseline + synthetic storm-deferred queue delta analysis:**
   - Baseline (`handoffs.json` untouched): at `as_of=60`, `3` of `6` jobs are
     queued for `S3_crew_judgement_only` human review
     (`bw-016-restoration-photos`, `parcel-02`, `parcel-03`).
   - Synthetic Day-2 storm deferral (in-memory only; storm onset at minute `30`
     shifting late-cycle completions by `+420 min`): at `as_of=60`,
     `bw-009-stockpile-photos` enters the queue as `overdue`; at `as_of=61`
     (post-deadline spike), the queue peaks at **`4` of `6` jobs** (`+1` spike);
     at `as_of=500` (post-recovery), `bw-009-stockpile-photos` clears as
     `confirmed_late` while the `3` unconfirmed/overdue exceptions remain queued
     (`software_auto_clears_unconfirmed_or_overdue=false`,
     `controls_robot=false`, `controls_flight=false`).

## Operations contribution (`operations-contribution/4`)

- **Capability (`40 h/wk`, `software_agent`, `S0_software_only`, `readiness: "software"`, all 9 sites):**
  `aerial-workload-study:dispatch-evidence-audit-agent` (`audit.py`).
- **Weekly operations tasks (7 tasks, preserving `S0`/`S3` review symmetry across all 5 audited sites):**
  - `aerial-workload-study:automated-coverage-gap-dispatch-audit`: `3.5 h/wk` (`S0_software_only`, `domain_survey_evidence.py`)
  - `aerial-workload-study:deep-space-transit-telemetry-resupply-check`: `1 h/wk` (`S0_software_only`, `deep-space-ship`, `audit.py`)
  - `aerial-workload-study:human-coverage-gap-exception-review`: `1 h/wk` (`S3_crew_judgement_only`, `review_decision.py`)
  - `aerial-workload-study:mars-exploratory-exception-audit`: `0.5 h/wk` (`S3_crew_judgement_only`, `mars-subsurface`, `review_decision.py`)
  - `aerial-workload-study:multisite-dispatch-charging-and-spares-queue-audit`: `1 h/wk` (`S0_software_only`, `examples/settlement-006/multisite-storm-workshop-dispatch-audit.json`)
  - `aerial-workload-study:orbital-station-freeflyer-exception-review`: `0.5 h/wk` (`S3_crew_judgement_only`, `orbital-station`, `review_decision.py`)
  - `aerial-workload-study:orbital-station-telemetry-and-freeflyer-schedule-audit`: `1.5 h/wk` (`S0_software_only`, `orbital-station`, `settlement_multisite.py`)
- **`longevity_links: []`** with explanatory `longevity_note`, and **5 active live dependencies** (`follow-me-drone-agent`, `habitat-resource-sandbox`, `open-construction-equipment`, `rural-florida-agriculture`, `uniStemCourseSimulators`; 0 retired dependencies).

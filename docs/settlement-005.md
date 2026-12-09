# Synthetic `settlement-005` operations & longevity contribution

An AI-assisted personal hobby and learning integration (agent-run; owner review
pending) connecting `aerial-workload-study` (zone `drone-ops`) to the synthetic
9-site, 14-active-repository (plus 6 retired `settlement-004` repositories
pinned read-only in `scenario.retired_repos`) `settlement-005` operations and
longevity contract hosted by `habitat-resource-sandbox`.

All quantities, weekly task hours, and software-agent capacities are
**synthetic and illustrative** (evidence-only workload simulation).
`BG-001..015` remain `UNRESOLVED`, `sustainability` remains `not_assessed`,
`deep-space-ship` remains in `comparative_transit_ledger` operations
bookkeeping via frozen 5/5 synthetic physical ledgers with
`physical_flight_ready: false` and `habitability_assessed: false`, and
`orbital-station` aligns strictly with the `limited_envelope` pressurized
microgravity interior free-flyer schedule placeholder in
`settlement_multisite.py` (never claiming exposed-prop `follow-me-drone-agent`
rotorcraft flight in microgravity or external vacuum flight). Fail-closed
non-authorization flags remain active (`controls_robot: false`,
`controls_flight: false`, `physical_operation_authorized: false`,
`construction_authorized: false`, `site_approved: false`,
`resolves_human_gate: false`, `human_review_still_required: true`). No flight,
robotics, clinical, wet-lab, therapeutic, habitation, life-support, agronomic,
fabrication, or construction readiness is claimed.

## Provenance and pinned digests

`examples/settlement-005/scenario.json` and `settlement_005_contract.py` are
byte-exact vendored copies of the canonical `settlement-operations-scenario/3`
contract and pure-stdlib validator from `habitat-resource-sandbox`.
`examples/settlement-001/*`, `examples/settlement-002/*`,
`examples/settlement-003/*`, `examples/settlement-004/*`,
`settlement_operations.py`, `settlement_operations_contribution.py`,
`settlement_004_contract.py`, `settlement_004_contribution.py`,
`settlement_contribution.py`, `settlement_multisite.py`,
`domain_survey_evidence.py`, `review_decision.py`, `audit.py`, and all prior
fixtures remain completely untouched.

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `examples/settlement-005/scenario.json` (vendored) | 15581 | `0be359efe13d7fd471f9e825d8a384507638dda0080895e984ff94ad61611217` |
| `settlement_005_contract.py` (vendored) | 66976 | `e7835fac2ac0c7d4af753f0c92c229546ca0ee2c5e6a015a1b4ac8db3dfd5607` |
| `examples/settlement-005/operations-contribution.json` | 11498 | `73fe1949bd1e4ccb5e4c871b4a68e727ff6b8c2371bb831e8cee92d29d7040e6` |
| `handoffs.json` (input, untouched) | 1171 | `f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d` |
| `audit.py` (`source_ref`, untouched) | 10623 | `2c955d28e776794c13d301f68cd96aa938ec0dffdbc3ac7549d5b3c43087bfb4` |
| `domain_survey_evidence.py` (`source_ref`, untouched) | 42522 | `5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6` |
| `review_decision.py` (`source_ref`, untouched) | 6169 | `eb3f316595886d786b7194241051a8cd7715a79fbc4ef2a0ac4d15abed6967a5` |
| `settlement_multisite.py` (`source_ref`, untouched) | 73828 | `303ac60cfe14b04afacfc4b64c71e3cc3211de03e90dfaeb768a9eb817891f23` |

## Commands

Run from the `aerial-workload-study` repository root:

```bash
# Emit canonical operations-contribution/3 JSON
python3 -B settlement_005_contribution.py emit-settlement-005 \
  --out examples/settlement-005/operations-contribution.json

# Verify pinned scenario, byte-exact re-emission, and on-disk source_ref paths
python3 -B settlement_005_contribution.py check

# Validate using the vendored contract validator
python3 -B settlement_005_contract.py validate-contribution \
  examples/settlement-005/operations-contribution.json \
  --scenario examples/settlement-005/scenario.json \
  --repo-root .
```

Read-only hub validation against a sibling `habitat-resource-sandbox` checkout:

```bash
python3 -B ../habitat-resource-sandbox/settlement_005_contract.py \
  validate-contribution examples/settlement-005/operations-contribution.json \
  --scenario examples/settlement-005/scenario.json \
  --repo-root .
```

## Capability summary

| Capability ID | Performer class | Skills | Max safety class | Readiness | Hours / wk | Status | Sites | `source_ref` |
| --- | --- | --- | --- | --- | ---: | --- | --- | --- |
| `aerial-workload-study:dispatch-evidence-audit-agent` | `software_agent` | `data_review_evidence`, `scheduling_planning` | `S0_software_only` | `software` | `40` | `declared_assumption` | All 9 sites (`deep-space-ship`, `earth-subsurface`, `earth-surface-rural-florida`, `earth-underwater`, `mars-subsurface`, `moon-subsurface`, `orbital-station`, `satellite-platform`, `sky-island`) | `audit.py` |

## Weekly operations tasks

| Task ID | Zone | Required skills | Safety class | Hours / wk | Status | Sites | `source_ref` |
| --- | --- | --- | --- | ---: | --- | --- | --- |
| `aerial-workload-study:automated-coverage-gap-dispatch-audit` | `drone-ops` | `data_review_evidence`, `scheduling_planning` | `S0_software_only` | `3.5` | `declared_assumption` | `earth-subsurface`, `earth-surface-rural-florida`, `mars-subsurface`, `sky-island` | `domain_survey_evidence.py` |
| `aerial-workload-study:deep-space-transit-telemetry-resupply-check` | `drone-ops` | `scheduling_planning` | `S0_software_only` | `1` | `declared_assumption` | `deep-space-ship` | `audit.py` |
| `aerial-workload-study:human-coverage-gap-exception-review` | `drone-ops` | `data_review_evidence` | `S3_crew_judgement_only` | `1` | `declared_assumption` | `earth-subsurface`, `earth-surface-rural-florida`, `sky-island` | `review_decision.py` |
| `aerial-workload-study:mars-exploratory-exception-audit` | `drone-ops` | `data_review_evidence` | `S3_crew_judgement_only` | `0.5` | `declared_assumption` | `mars-subsurface` | `review_decision.py` |
| `aerial-workload-study:multisite-dispatch-charging-and-spares-queue-audit` | `drone-ops` | `scheduling_planning` | `S0_software_only` | `1` | `declared_assumption` | `earth-subsurface`, `earth-surface-rural-florida`, `sky-island` | `audit.py` |
| `aerial-workload-study:orbital-station-freeflyer-exception-review` | `drone-ops` | `data_review_evidence` | `S3_crew_judgement_only` | `0.5` | `declared_assumption` | `orbital-station` | `review_decision.py` |
| `aerial-workload-study:orbital-station-telemetry-and-freeflyer-schedule-audit` | `drone-ops` | `data_review_evidence`, `scheduling_planning` | `S0_software_only` | `1.5` | `declared_assumption` | `orbital-station` | `settlement_multisite.py` |

### Changes relative to `settlement-004`

1. **Contract upgrade to `operations-contribution/3` with strict live dependencies**:
   Targets the 14-active-repository `settlement-005` scenario (`6` pruned
   `settlement-004` repositories pinned read-only in `scenario.retired_repos`)
   with zero retired dependencies and retains all 4 `settlement-004` tasks and
   the `40` h/wk `dispatch-evidence-audit-agent` across all 9 sites.
2. **`orbital-station` pressurized-interior free-flyer schedule placeholder audit + paired crew exception review**:
   Adds `aerial-workload-study:orbital-station-telemetry-and-freeflyer-schedule-audit`
   (`1.5` h/wk, `S0_software_only`, `data_review_evidence` +
   `scheduling_planning`, `source_ref: "settlement_multisite.py"`) aligned with
   the `limited_envelope` pressurized microgravity interior free-flyer schedule
   placeholder in `settlement_multisite.py` lines 645-673 (external vacuum
   rotorcraft flight is physically impossible and no exposed-prop
   `follow-me-drone-agent` flight in 0g is claimed), paired with fail-closed
   `aerial-workload-study:orbital-station-freeflyer-exception-review` (`0.5`
   h/wk, `S3_crew_judgement_only`, `data_review_evidence`,
   `source_ref: "review_decision.py"`).
3. **Cross-site dispatch, midday solar charging window, and OCE `WO-DRN-001` recurring spares queue audit**:
   Adds `aerial-workload-study:multisite-dispatch-charging-and-spares-queue-audit`
   (`1` h/wk per site across `earth-subsurface`, `earth-surface-rural-florida`,
   and `sky-island`, `S0_software_only`, `scheduling_planning`,
   `source_ref: "audit.py"`) to audit cross-site aerial dispatch windows against
   `rural-florida-agriculture` midday solar-surplus charging windows and
   `open-construction-equipment` `WO-DRN-001` recurring drone airframe/mount
   spares queues without claiming physical charging, fabrication, or flight
   authorization.

Safety-class separation continues to enforce the repository's fail-closed review
contract: `software_agent` (`S0_software_only`) handles automated audits and
offline scheduling checks, while flagged skipped-point survey gaps, unconfirmed
or overdue handoff exceptions (`3` of `6` jobs queued at minute `60` in
`handoffs.json`), and orbital-station free-flyer schedule/receipt anomalies
remain `S3_crew_judgement_only` across all five audited sites and are never
auto-confirmed by software.

## Longevity scope

`longevity_links` is explicitly empty (`[]`) with a non-empty `longevity_note`:
`aerial-workload-study` models evidence-only aerial dispatch scheduling,
handoff review queues, cross-site charging and spares queue checks,
orbital-station pressurized-interior free-flyer schedule placeholder audits,
offline deep-space transit telemetry/resupply-window checks, and synthetic
survey coverage-gap provenance in zone `drone-ops` rather than biological aging
hallmarks directly. Longevity evidence links with `evidence_depth` grades and
`owner_review_status` annotations remain in the active `bio-lab`,
`gene-editing-evidence`, `medical-research`, `neonatal-support-research`, and
`training-center` repositories.

## Declared dependencies (all active `settlement-005` repos; 0 retired)

- `follow-me-drone-agent`: synthetic survey evidence and coverage-gap manifests (`follow-me-synthetic-survey-evidence/1`, `follow-me-synthetic-survey-coverage/1`) and atmospheric drone flight capabilities in zone `drone-ops` (no exposed-prop microgravity flight claimed on `orbital-station` or `deep-space-ship`).
- `habitat-resource-sandbox`: canonical `settlement-005` scenario contract, frozen comparative 5/5 `deep-space-ship` physical ledgers (`examples/settlement-004/deep-space-ship-ledgers-v2.json`), and `S3_crew_judgement_only` crew capacity for human coverage-gap, Mars exploratory, and orbital-station free-flyer exception review.
- `open-construction-equipment`: synthetic BUNKER-01 work-package, unresolved `BG-001..015` gate context, and `WO-DRN-001` recurring drone airframe/mount spares queue context.
- `rural-florida-agriculture`: terrestrial field-site (`earth-surface-rural-florida`) dry-yard, screenhouse, and midday solar-surplus charging window schedules audited for coverage-gap, dispatch-window, and charging alignment evidence.
- `uniStemCourseSimulators`: operator training and simulator exercises for aerial workload review and safety-gate escalation procedures.

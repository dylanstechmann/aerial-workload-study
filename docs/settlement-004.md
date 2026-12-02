# Synthetic `settlement-004` operations & longevity contribution

An AI-assisted personal hobby and learning integration (agent-run; owner review
pending) connecting `aerial-workload-study` (zone `drone-ops`) to the synthetic
9-site, 20-repository `settlement-004` operations and longevity contract hosted
by `habitat-resource-sandbox`.

All quantities, weekly task hours, and software-agent capacities are
**synthetic and illustrative** (evidence-only workload simulation).
`BG-001..015` remain `UNRESOLVED`, `sustainability` remains `not_assessed`,
`deep-space-ship` enters `comparative_transit_ledger` operations bookkeeping
via 5/5 synthetic physical ledgers with `physical_flight_ready: false` and
`habitability_assessed: false`, and fail-closed non-authorization flags remain
active (`controls_robot: false`, `controls_flight: false`,
`physical_operation_authorized: false`, `construction_authorized: false`,
`site_approved: false`, `resolves_human_gate: false`,
`human_review_still_required: true`). No flight, robotics, clinical, wet-lab,
therapeutic, habitation, life-support, agronomic, fabrication, or construction
readiness is claimed.

## Provenance and pinned digests

`examples/settlement-004/scenario.json` and `settlement_004_contract.py` are
byte-exact vendored copies of the canonical `settlement-operations-scenario/2`
contract and pure-stdlib validator from `habitat-resource-sandbox`.
`examples/settlement-001/*`, `examples/settlement-002/*`,
`examples/settlement-003/*`, `settlement_operations.py`,
`settlement_operations_contribution.py`, `settlement_contribution.py`,
`settlement_multisite.py`, `domain_survey_evidence.py`, `review_decision.py`,
`audit.py`, and all prior fixtures remain completely untouched.

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `examples/settlement-004/scenario.json` (vendored) | 12094 | `a6294aebab8d506ac3039c3cfb3256060952581cf8ce54d9908264246b12846b` |
| `settlement_004_contract.py` (vendored) | 47100 | `79caca0e4e5c874382bf08ba822a8ce6b73cd934e2cd99ef1244705afa416a47` |
| `examples/settlement-004/operations-contribution.json` | 7812 | `e004e9b1691886388ec6041529b1477431f138e0c19027dd83bf147490d27205` |
| `handoffs.json` (input, untouched) | 1171 | `f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d` |
| `audit.py` (`source_ref`, untouched) | 10623 | `2c955d28e776794c13d301f68cd96aa938ec0dffdbc3ac7549d5b3c43087bfb4` |
| `domain_survey_evidence.py` (`source_ref`, untouched) | 42522 | `5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6` |
| `review_decision.py` (`source_ref`, untouched) | 6169 | `eb3f316595886d786b7194241051a8cd7715a79fbc4ef2a0ac4d15abed6967a5` |

## Commands

Run from the `aerial-workload-study` repository root:

```bash
# Emit canonical operations-contribution/2 JSON
python3 -B settlement_004_contribution.py emit-settlement-004 \
  --out examples/settlement-004/operations-contribution.json

# Verify pinned scenario, byte-exact re-emission, and on-disk source_ref paths
python3 -B settlement_004_contribution.py check

# Validate using the vendored contract validator
python3 -B settlement_004_contract.py validate-contribution \
  examples/settlement-004/operations-contribution.json \
  --scenario examples/settlement-004/scenario.json \
  --repo-root .
```

Read-only hub validation against `habitat-resource-sandbox`:

```bash
python3 -B /workspace/habitat-resource-sandbox/settlement_004_contract.py \
  validate-contribution examples/settlement-004/operations-contribution.json \
  --scenario examples/settlement-004/scenario.json \
  --repo-root .
```

## Capability summary

| Capability ID | Performer class | Skills | Max safety class | Readiness | Hours / wk | Status | Sites | `source_ref` |
| --- | --- | --- | --- | --- | ---: | --- | --- | --- |
| `aerial-workload-study:dispatch-evidence-audit-agent` | `software_agent` | `data_review_evidence`, `scheduling_planning` | `S0_software_only` | `software` | `40` | `declared_assumption` | All 9 sites (`deep-space-ship`, `earth-subsurface`, `earth-surface-rural-florida`, `earth-underwater`, `mars-subsurface`, `moon-subsurface`, `orbital-station`, `satellite-platform`, `sky-island`) | `audit.py` |

With `deep-space-ship` promoted to `comparative_transit_ledger` via the 5/5
synthetic physical ledgers in
`habitat-resource-sandbox/examples/settlement-004/deep-space-ship-ledgers-v2.json`,
the offline `software_agent` audit and scheduling capability now covers all 9
sites (with `physical_flight_ready: false` and `habitability_assessed: false`).

## Weekly operations tasks

| Task ID | Zone | Required skills | Safety class | Hours / wk | Status | Sites | `source_ref` |
| --- | --- | --- | --- | ---: | --- | --- | --- |
| `aerial-workload-study:automated-coverage-gap-dispatch-audit` | `drone-ops` | `data_review_evidence`, `scheduling_planning` | `S0_software_only` | `3.5` | `declared_assumption` | `earth-subsurface`, `earth-surface-rural-florida`, `mars-subsurface`, `sky-island` | `domain_survey_evidence.py` |
| `aerial-workload-study:deep-space-transit-telemetry-resupply-check` | `drone-ops` | `scheduling_planning` | `S0_software_only` | `1` | `declared_assumption` | `deep-space-ship` | `audit.py` |
| `aerial-workload-study:human-coverage-gap-exception-review` | `drone-ops` | `data_review_evidence` | `S3_crew_judgement_only` | `1` | `declared_assumption` | `earth-subsurface`, `earth-surface-rural-florida`, `sky-island` | `review_decision.py` |
| `aerial-workload-study:mars-exploratory-exception-audit` | `drone-ops` | `data_review_evidence` | `S3_crew_judgement_only` | `0.5` | `declared_assumption` | `mars-subsurface` | `review_decision.py` |

### Changes relative to `settlement-003`

1. **All 9 sites for `dispatch-evidence-audit-agent` + `deep-space-ship` offline scheduling check**:
   `deep-space-ship` is added to the `S0_software_only` capability along with an
   explicit `1` h/wk `scheduling_planning` offline transit telemetry and
   resupply-window scheduling check (`source_ref: "audit.py"`). No atmospheric
   drone flight is claimed on `deep-space-ship`; `physical_flight_ready` and
   `habitability_assessed` remain `false`.
2. **Explicit `mars-subsurface` exploratory human exception audit (`0.5` h/wk)**:
   In `settlement-003`, `mars-subsurface` received automated `S0_software_only`
   coverage-gap audits (`3.5` h/wk) without a paired `S3_crew_judgement_only`
   human review task. `settlement-004` adds an explicit `0.5` h/wk
   `S3_crew_judgement_only` exploratory exception audit on `mars-subsurface`
   (`source_ref: "review_decision.py"`), ensuring every site with automated
   coverage-gap/handoff flagging has an explicit human review boundary while
   keeping the Mars workload modestly sized for its limited-envelope exploratory
   regime.

Safety-class separation continues to mirror the repository's fail-closed review
contract: `software_agent` (`S0_software_only`) handles automated audits and
offline scheduling checks, while flagged skipped-point survey gaps and
unconfirmed/overdue handoff exceptions (`3` of `6` jobs queued at minute `60`
in `handoffs.json`) remain `S3_crew_judgement_only` and are never
auto-confirmed by software.

## Longevity scope

`longevity_links` is explicitly empty (`[]`) with a non-empty `longevity_note`:
`aerial-workload-study` models evidence-only aerial dispatch scheduling,
handoff review queues, offline transit telemetry/resupply-window checks, and
synthetic survey coverage-gap provenance in zone `drone-ops` rather than
biological aging hallmarks directly. Longevity evidence links with
`evidence_depth` grades remain in the `bio-lab`, `gene-editing-evidence`,
`medical-research`, `neonatal-support-research`, and `training-center`
repositories.

## Declared dependencies

- `follow-me-drone-agent`: synthetic survey evidence and coverage-gap manifests (`follow-me-synthetic-survey-evidence/1`, `follow-me-synthetic-survey-coverage/1`) and drone flight capabilities in zone `drone-ops`.
- `habitat-resource-sandbox`: canonical `settlement-004` scenario contract, comparative 5/5 `deep-space-ship` physical ledgers (`examples/settlement-004/deep-space-ship-ledgers-v2.json`), and `S3_crew_judgement_only` crew capacity for human exception review (including the Mars exploratory exception audit).
- `open-construction-equipment`: synthetic BUNKER-01 work-package and unresolved `BG-001..015` gate context.
- `rural-florida-agriculture`: terrestrial field-site (`earth-surface-rural-florida`) dry-yard and screenhouse audit targets.
- `uniStemCourseSimulators`: operator training and simulator exercises for aerial workload review and safety-gate escalation procedures.

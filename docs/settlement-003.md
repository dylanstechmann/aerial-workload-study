# Synthetic `settlement-003` operations & longevity contribution

An AI-assisted personal hobby and learning integration (agent-run; owner review
pending) connecting `aerial-workload-study` (zone `drone-ops`) to the synthetic
9-site `settlement-003` operations and longevity contract hosted by
`habitat-resource-sandbox`.

All quantities, weekly task hours, and software-agent capacities are
**synthetic and illustrative** (evidence-only workload simulation).
`BG-001..015` remain `UNRESOLVED`, `sustainability` remains `not_assessed`,
integrated `deep-space-ship` remains `exploratory_deferred`, and fail-closed
non-authorization flags remain active (`controls_robot: false`,
`controls_flight: false`, `physical_operation_authorized: false`,
`construction_authorized: false`, `site_approved: false`,
`resolves_human_gate: false`, `human_review_still_required: true`). No flight,
robotics, clinical, wet-lab, habitation, agronomic, fabrication, or
construction readiness is claimed.

## Provenance and pinned digests

`examples/settlement-003/scenario.json` and `settlement_operations.py` are
byte-exact vendored copies of the canonical `settlement-operations-scenario/1`
contract and pure-stdlib validator from `habitat-resource-sandbox`.
`examples/settlement-001/*`, `examples/settlement-002/*`,
`settlement_contribution.py`, `settlement_multisite.py`,
`domain_survey_evidence.py`, `review_decision.py`, `audit.py`, and all existing
fixtures remain completely untouched.

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `examples/settlement-003/scenario.json` (vendored) | 11221 | `c5ec0463af9f6ed752ff8cb39713ca837bd8c80b98f7d0114fa46f3c4c8219c6` |
| `settlement_operations.py` (vendored) | 43666 | `fb45a5010c0db2917913efa9fc7dfab8d63b81b9a0612ff7718751b9122ec402` |
| `examples/settlement-003/operations-contribution.json` | 5844 | `46054e2c522d5de3b36be9dd0c79d4b57f05eaf1b03b0609a283d9344ff68fc0` |
| `handoffs.json` (input) | 1171 | `f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d` |
| `audit.py` (`source_ref`, untouched) | 10623 | `2c955d28e776794c13d301f68cd96aa938ec0dffdbc3ac7549d5b3c43087bfb4` |
| `domain_survey_evidence.py` (`source_ref`, untouched) | 42522 | `5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6` |
| `review_decision.py` (`source_ref`, untouched) | 6169 | `eb3f316595886d786b7194241051a8cd7715a79fbc4ef2a0ac4d15abed6967a5` |

## Commands

Run from the `aerial-workload-study` repository root:

```bash
# Emit canonical operations-contribution/1 JSON
python3 -B settlement_operations_contribution.py emit-settlement-003 \
  --out examples/settlement-003/operations-contribution.json

# Verify pinned scenario, byte-exact re-emission, and on-disk source_ref paths
python3 -B settlement_operations_contribution.py check

# Validate using the vendored contract validator
python3 -B settlement_operations.py validate-contribution \
  examples/settlement-003/operations-contribution.json \
  --scenario examples/settlement-003/scenario.json \
  --repo-root .
```

Read-only hub validation against `habitat-resource-sandbox`:

```bash
python3 -B /workspace/habitat-resource-sandbox/settlement_operations.py \
  validate-contribution examples/settlement-003/operations-contribution.json \
  --scenario examples/settlement-003/scenario.json \
  --repo-root .
```

## Capability summary

| Capability ID | Performer class | Skills | Max safety class | Readiness | Hours / wk | Status | Sites | `source_ref` |
| --- | --- | --- | --- | --- | ---: | --- | --- | --- |
| `aerial-workload-study:dispatch-evidence-audit-agent` | `software_agent` | `data_review_evidence`, `scheduling_planning` | `S0_software_only` | `software` | `40` | `declared_assumption` | All 8 non-deferred sites (`earth-subsurface`, `earth-surface-rural-florida`, `earth-underwater`, `mars-subsurface`, `moon-subsurface`, `orbital-station`, `satellite-platform`, `sky-island`) | `audit.py` |

`deep-space-ship` is excluded because it remains `exploratory_deferred`.

## Weekly operations tasks

| Task ID | Zone | Required skills | Safety class | Hours / wk | Status | Sites | `source_ref` |
| --- | --- | --- | --- | ---: | --- | --- | --- |
| `aerial-workload-study:automated-coverage-gap-dispatch-audit` | `drone-ops` | `data_review_evidence`, `scheduling_planning` | `S0_software_only` | `3.5` | `declared_assumption` | `earth-subsurface`, `earth-surface-rural-florida`, `mars-subsurface`, `sky-island` | `domain_survey_evidence.py` |
| `aerial-workload-study:human-coverage-gap-exception-review` | `drone-ops` | `data_review_evidence` | `S3_crew_judgement_only` | `1` | `declared_assumption` | `earth-subsurface`, `earth-surface-rural-florida`, `sky-island` | `review_decision.py` |

Safety-class separation mirrors the repository's fail-closed review contract:
the `software_agent` capability (`S0_software_only`) handles automated
dispatch-schedule and coverage-gap audits (`3.5` h/wk per active aerial
planning site), while flagged skipped-point survey gaps and unconfirmed/overdue
handoff exceptions (`3` of `6` jobs queued at minute `60` in `handoffs.json`)
remain `S3_crew_judgement_only` (`1` h/wk) and are never auto-confirmed by
software.

## Longevity scope

`longevity_links` is explicitly empty (`[]`) with a non-empty `longevity_note`:
`aerial-workload-study` models evidence-only aerial dispatch scheduling,
handoff review queues, and synthetic survey coverage-gap provenance in zone
`drone-ops` rather than biological aging hallmarks directly. Longevity evidence
and modeling links remain in the `bio-lab`, `gene-editing-evidence`,
`medical-research`, `neonatal-support-research`, and `training-center`
repositories.

## Declared dependencies

- `follow-me-drone-agent`: synthetic survey evidence and coverage-gap manifests (`follow-me-synthetic-survey-evidence/1`, `follow-me-synthetic-survey-coverage/1`) and drone flight capabilities in zone `drone-ops`.
- `habitat-resource-sandbox`: canonical `settlement-003` scenario contract and `S3_crew_judgement_only` crew capacity for human exception review.
- `open-construction-equipment`: synthetic BUNKER-01 work-package and unresolved `BG-001..015` gate context.
- `rural-florida-agriculture`: terrestrial field-site (`earth-surface-rural-florida`) dry-yard and screenhouse audit targets.
- `uniStemCourseSimulators`: operator training and simulator exercises for aerial workload review and safety-gate escalation procedures.

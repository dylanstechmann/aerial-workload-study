# Agent guidance

This repository is an AI-assisted personal hobby and learning prototype for offline synthetic aerial handoff, provenance, and workload bookkeeping. Keep public text framed that way, keep AI-assisted development visible, distinguish agent-run checks from work personally performed or reviewed by the owner, and do not add employment, resume, or solo-authorship framing.

## Scope & fail-closed boundaries (hard)

- Every fixture, audit report, rollup, sensitivity sweep, and HTML view in this repository is strictly **synthetic offline bookkeeping**.
- Preserve all fail-closed non-authorization flags across all outputs:
  - `synthetic: true`
  - `controls_robot: false`, `controls_flight: false`
  - `physical_operation_authorized: false`, `construction_authorized: false`, `site_approved: false`
  - `resolves_human_gate: false`, `human_review_still_required: true`
  - `software_auto_clears_unconfirmed_or_overdue: false`
  - `BG-001..015` remain `UNRESOLVED` with `acceptance_performed: false`
- Never pool evidence or simulated review decisions into confirmations, never claim survey control, flight readiness, or physical validation, and never introduce coordinates, real site data, or personal data into fixtures.
- See [docs/FRONTIER_VS_ESTABLISHED.md](docs/FRONTIER_VS_ESTABLISHED.md) for the boundary between reproduced offline software behavior and unestablished physical or operational claims.

## Pure standard library & strict I/O

- Keep all runtime tools and tests pure Python standard library (zero third-party runtime packages, zero outbound network calls).
- File readers must enforce regular non-symlink files (`O_NOFOLLOW` + `S_ISREG`), explicit byte limits, duplicate JSON key rejection, and nonfinite number (`NaN`/`Infinity`/overflowing float) rejection. JSON writers must use `allow_nan=False` and avoid following symlinks.
- Never embed host-specific workspace paths in fixtures, docs, CLI examples, or generated artifacts; use relative paths and vendored copies with exact byte counts and SHA-256 digests documented in [examples/PROVENANCE.md](examples/PROVENANCE.md).

## Pin-preservation invariants (hard)

The following files are pinned by in-repo tests and/or cross-repo manifests and must stay byte-identical unless an explicit coordinated Integration Pulse authorizes updating pins:

- `batch_domain_rollup.py` (`0ef4aef4...`) — frozen v1 rollup; put v2 rollup enhancements in `domain_rollup_v2.py`
- `review_decision.py` (`eb3f3165...`)
- `domain_survey_evidence.py` (`5d866fb0...`)
- `handoffs.json` (`f3989d73...`)
- `examples/survey-evidence.json` (`e75cb33a...`)
- `examples/settlement-001/dispatch-queue.json` (`4921d828...`)
- All `examples/settlement-001..007/*` artifacts and vendored `settlement_*_contract.py` files

## Working & verification loop

- Follow workspace-level single-repo spoke isolation (`../AGENTS.md`): keep daily edits, tests, and docs strictly inside this repository and do not read sibling repositories at runtime.
- Before finishing any change, run the full verification suite from the repository root:

```bash
python3 -B -m unittest discover -v
python3 -B -m py_compile *.py tests/*.py
python3 -B settlement_operations_contribution.py check
python3 -B settlement_004_contribution.py check
python3 -B settlement_005_contribution.py check
python3 -B settlement_006_contribution.py check
python3 -B settlement_007_contribution.py check
python3 -B settlement_006_dispatch_audit.py check
python3 -B settlement_007_dispatch_audit.py check
python3 -B build_explorer.py --check
python3 -B settlement_preflight.py check
python3 -B settlement_preflight_coverage.py check
```

- When changing fixtures or `build_explorer.py`, regenerate `docs/index.html` with `python3 -B build_explorer.py` and re-run `python3 -B build_explorer.py --check`.
- Keep `origin/main` untouched as a revert baseline unless the owner explicitly asks to update it.

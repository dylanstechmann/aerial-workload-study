# Additive offline multi-artifact provenance, conservation & replay verifier

An AI-assisted, agent-run, owner-review-pending additive pure-standard-library
module ([artifact_bundle_verify.py](../artifact_bundle_verify.py), Python
3.9–3.13 compatible) built strictly on unmodified frozen
[strict_inputs.py](../strict_inputs.py), frozen [audit.py](../audit.py), frozen
[review_decision.py](../review_decision.py),
[safe_outputs.py](../safe_outputs.py), [cli_hygiene.py](../cli_hygiene.py),
[queue_lifecycle.py](../queue_lifecycle.py),
[review_triage.py](../review_triage.py),
[staffing_envelope.py](../staffing_envelope.py), and
[build_explorer.py](../build_explorer.py). It leaves all **83 frozen files** (82
immutable files plus `strict_inputs.py`), all **65/65 JSON files**,
`docs/index.html`, `build_explorer.py`, `queue_lifecycle.py`,
`review_triage.py`, and `staffing_envelope.py` byte-identical.

## Purpose & supported schemas

Analytical runs in this repository can emit up to seven distinct synthetic JSON
report schemas from the same `synthetic-aerial-handoffs/1` log(s).
`artifact_bundle_verify.py` verifies a bundle of 1..32 report artifacts offline
in a single pass, certifying strict file/JSON parsing, fail-closed safety flags,
hygiene/privacy cleanliness, internal mathematical conservation, cross-file
handoff SHA-256 lineage, optional generator SHA-256 provenance, optional
cryptographic `--replay` reproduction against unmodified engines, and optional
offline Explorer HTML integrity/determinism:

| # | Schema | Generator | Lineage source | Replay engine |
| --- | --- | --- | --- | --- |
| 1 | `synthetic-aerial-strict-audit/1` | `queue_lifecycle.py` | `input.{sha256, bytes}` | `audit.audit_document()` + `audit.review_queue_changes()` |
| 2 | `synthetic-aerial-queue-lifecycle/1` | `queue_lifecycle.py` | `input.{sha256, bytes}` | `queue_lifecycle.analyze_document()` (with default `horizon=None` vs explicit `horizon=H` disambiguation) |
| 3 | `synthetic-aerial-review-decision/1` | `review_decision.py` (frozen) | `queue_sha256` | `review_decision.build_review_decision()` |
| 4 | `synthetic-aerial-review-triage/1` | `review_triage.py` | `input.{sha256, bytes}` | `review_triage.simulate_review_triage()` |
| 5 | `synthetic-aerial-lifecycle-comparison/1` | `review_triage.py` | `baseline.{sha256, bytes}` & `candidate.{sha256, bytes}` | `review_triage.compare_handoff_documents()` |
| 6 | `synthetic-aerial-staffing-envelope/1` | `staffing_envelope.py` | `input.{sha256, bytes}` | `staffing_envelope.sweep_document()` |
| 7 | `synthetic-aerial-local-inspector-receipt/1` | Explorer v4–v8 Section 10 | `input_sha256`, `input_bytes` | `audit.audit()` + `audit.review_queue_changes()` + `queue_lifecycle.analyze_scenario()` |

> **Explorer v8 browser companion, one-command exporter, self-verified bundle diff & campaign series:** Offline Audit Explorer v8 Section 10 (`explorer_report_inspector.py` -> `docs/index.html`) mirrors `artifact_bundle_verify.verify_bundle(..., replay=False)` and the pure-stdlib Python v8 oracle `explorer_report_inspector.verify_v8_bundle_bytes()` (aliased as `verify_v7_bundle_bytes()`) in local browser memory across all 12 offline schemas (`synthetic-aerial-handoffs/1`, all 7 analytical schemas, `synthetic-aerial-artifact-bundle-export/1`, `synthetic-aerial-artifact-bundle-diff/1`, `synthetic-aerial-artifact-bundle-series/1`, and `synthetic-aerial-stress-fuzz/1`, `<= 4 MiB` per report, `<= 32` files per bundle) without porting any analytical solver to JavaScript, emits all 9 `FAIL_CLOSED_FLAGS` on copyable `local-inspector-receipt/1` receipts, and points users to `python3 -B artifact_bundle_verify.py verify ... --replay` for cryptographic deterministic replay. To generate a complete lineage-consistent bundle in one offline command (automatically self-verified via unmodified `artifact_bundle_verify.verify_bundle(..., replay=True, check_generator_sha256=True)` and directly drop-in compatible with both this verifier and Explorer v8 Section 10), see [docs/artifact-bundle-export.md](artifact-bundle-export.md) (`artifact_bundle_export.py`). To pre-verify and compare two exported bundle directories with exact identity/antisymmetry and optional `--replay` / `--fail-on-regression` gating, see [docs/artifact-bundle-diff.md](artifact-bundle-diff.md) (`artifact_bundle_diff.py`). To pre-verify each bundle strictly once (`O(N)`) and audit ordered campaigns of `2..16` bundles for telescoping conservation, non-monotonic / Graham-oscillation churn, and `--fail-on-step-regression` / `--fail-on-net-regression` gating (directly inspectable in Explorer v8 Section 10 with interactive SVG trajectory plots), see [docs/artifact-bundle-series.md](artifact-bundle-series.md) (`artifact_bundle_series.py`).

## Verification checks (`verify` — 10 checks)

| Check | Required / Opt-in | Enforces |
| --- | --- | --- |
| `strict_regular_file` | Required | Every artifact (`<= 4 MiB`), optional handoff log (`<= 1,000,000` bytes), optional Explorer HTML (`<= 1,048,576` bytes), and generator self-hash is read via `strict_inputs.read_regular_file()` (rejecting symlinks, directories, FIFOs, devices, missing files, and oversized inputs) |
| `no_symlink_parent` | Required | Rejects any symlinked ancestor directory component on inputs or `--repo-root` |
| `strict_json` | Required | Rejects invalid UTF-8, duplicate JSON keys, `NaN`/`Infinity`/overflowing floats, `>4300`-digit integers (portable on Python 3.9–3.13), and structural work-cap breaches (`unsafe_io: true`, exit `2`) |
| `schema_and_fail_closed` | Required | Dispatches strictly on the 7 supported schemas; enforces exact 9-flag `cli_hygiene.FAIL_CLOSED_FLAGS`, `authorizes: []`, and `bg_gates_status: "BG-001..015 UNRESOLVED"` on generator reports, the exact 4-flag subset (and exact 15-key allowlist) on `review-decision/1`, and the exact 7-flag set (plus optional `construction_authorized: false` / `site_approved: false`, both emitted by Explorer v6–v8, rejecting unknown keys) on `local-inspector-receipt/1`; requires explicit nullable fields (`receipt_latency_sweep`, `policy_comparison`, `parameters.sla_max_wait`), rejects `bool`/`float` spoofing for `int` fields, arbitrary-precision integer overflows, unhashable enum values, invalid `input.name`, and unlisted or path-traversing `generator.name` |
| `hygiene_and_privacy` | Required | Scans every parsed artifact via `cli_hygiene.find_forbidden_privacy_keys()` (13 forbidden coordinate/GPS/PII keys, iterative and case-insensitive) and `cli_hygiene.find_host_path_leak()` (zero host workspace or user-home path leaks) |
| `internal_conservation` | Required | Without needing `--replay`, verifies per-schema arithmetic & structural conservation: `observed_snapshot_minutes == horizon + 1`, per-job `queued_minutes == own_cause + cascade_only`, `document_summary` sums/maxes, monotonic receipt-latency sweeps, exact 4-way ever-queued and 5-way total job conservation plus shift-minute conservation (`triage_minutes + idle_minutes == duration_minutes`), zero `audit.py` auto-clearing, exact comparison deltas (`candidate - baseline`), staffing-envelope cell conservation and exact `sla_satisfied` predicates, and `review_queue` / `review_queue_changes` / `dependency_issues` consistency |
| `lineage_consistency` | Required | All single-source artifacts in a bundle must agree on one primary handoff SHA-256 (and byte length where reported) and match `--handoffs` / `--expect-handoffs-sha256` when supplied; every `lifecycle-comparison/1` artifact must match explicit `--baseline`/`--candidate` and link at least one side to the bundle's primary handoff SHA-256 |
| `generator_provenance` | Opt-in (`--check-generator-sha256`) | Restricts `generator.name` strictly to the allowlist `{"queue_lifecycle.py", "review_triage.py", "staffing_envelope.py"}` matching the artifact schema and verifies `generator.sha256` against the on-disk script under `--repo-root` via `cli_hygiene.generator_sha256_with_kind()` |
| `deterministic_replay` | Opt-in (`--replay`) | Pre-validates all replay parameters and work caps (`<= 512` staffing grid cells, `<= 4096` scenario cells, `<= 128` disjoint shifts, `<= 64` latency deltas) BEFORE executing any computation; disambiguates `queue-lifecycle/1` default `horizon=None` (where `sweep_horizon_minute > horizon_minute`) vs explicit `horizon=H`; strips `generator` from expected and actual reports and compares exact `cli_hygiene.canonical_json_bytes(...)` |
| `explorer_html` | Opt-in (`--explorer-html`) | Audits strict `<meta>` `default-src 'none'` CSP, zero external URLs/protocol-relative CSS/network primitives/embed tags, all 8 required fail-closed badges, and zero host-path leaks; with `--check-explorer-determinism` (requires anchored `--repo-root`), verifies byte-exact equality against `build_explorer.render_explorer_html().encode("utf-8")` |

## Self-verification gate (`check` — 7 checks)

`artifact_bundle_verify.py check` (`synthetic-aerial-artifact-bundle-verify-check/1`)
is wired as the **15th CLI gate** (`artifact-bundle-verify`) in
[repo_integrity_audit.py](../repo_integrity_audit.py) and in
[.github/workflows/tests.yml](../.github/workflows/tests.yml). It verifies:

1. `strict_regular_file` & `no_symlink_parent` across all reads.
2. `pinned_inputs`: exact byte count and SHA-256 across 7 pinned files (`audit.py`, `review_decision.py`, `strict_inputs.py`, `handoffs.json`, `handoffs-with-dependencies.json`, `handoffs-with-delayed-evidence.json`, `examples/multi-job-retrieval-handoffs.json`).
3. `seven_schema_bundle_replay`: generates a complete 7-schema bundle in a temporary directory and verifies it with `--replay`, `--check-generator-sha256`, and Explorer HTML checks, plus `queue-lifecycle/1` default `horizon=None` (`sweep_horizon=102 > 42`) vs explicit `horizon=42` disambiguation on `handoffs-with-delayed-evidence.json`.
4. `adversarial_rejections`: confirms 4 built-in tamper/lineage/flag-privacy/oversized-grid rejection cases fail closed cleanly.
5. `explorer_html_integrity`: audits `docs/index.html` offline CSP/badges/leaks (and byte-exact `build_explorer.render_explorer_html()` determinism when anchored).
6. `determinism_and_safety`: certifies byte-exact determinism, 100% float-free JSON output, zero host-path leaks, and all 9 fail-closed non-authorization flags.

## CLI usage, output limits & exit codes

```bash
# Structural, conservation, hygiene, and cross-artifact lineage check (no replay)
python3 -B artifact_bundle_verify.py verify report1.json report2.json \
  --expect-handoffs-sha256 50ed314379b1ce787c0c10567b3db11e644680f010f51c0ee3f446d7c7203184

# Full cryptographic replay, generator SHA-256 provenance, and Explorer HTML check
python3 -B artifact_bundle_verify.py verify \
  strict-audit.json lifecycle.json decision.json triage.json comparison.json envelope.json inspector.json \
  --handoffs handoffs-with-dependencies.json \
  --baseline handoffs.json \
  --candidate handoffs-with-dependencies.json \
  --replay --check-generator-sha256 \
  --explorer-html docs/index.html --check-explorer-determinism \
  --json --out /tmp/bundle-verify.json

# Repository self-verification gate (15th CLI gate)
python3 -B artifact_bundle_verify.py check
python3 -B artifact_bundle_verify.py check --json --out /tmp/bundle-verify-check.json
```

- **Output guarantees:** Both `verify` (`synthetic-aerial-artifact-bundle-verify/1`)
  and `check` (`synthetic-aerial-artifact-bundle-verify-check/1`) emit **100%
  float-free** deterministic canonical JSON (sorted keys, 2-space indent,
  `allow_nan=False`, trailing LF), preflight `--out` BEFORE evaluation
  (`safe_outputs.preflight_exclusive_target()` for `verify --out`;
  `safe_outputs.preflight_atomic_target()` for `check --out`), enforce byte
  limits uniformly on BOTH stdout and `--out` (`DEFAULT_MAX_OUTPUT_BYTES =
  2 MiB`, `HARD_MAX_OUTPUT_BYTES = 8 MiB`, `MAX_CHECK_OUTPUT_BYTES = 262,144`
  bytes), and redact host workspace and user-home path markers from both JSON
  reports and CLI stderr.
- **Exit codes:**
  - `0`: all evaluated checks passed (`valid: true`).
  - `1`: verification failed on clean I/O (tamper, conservation breach, lineage mismatch, flag/privacy/HTML violation, or replay mismatch).
  - `2`: invalid CLI usage / `--repo-root` (`USAGE_ERROR`), unsafe input filesystem or hostile strict-JSON I/O (`unsafe_io: true` / `UNSAFE_IO`), or unusable `--out` / output byte-cap failure (`REPORT_WRITE_FAILED`).

## Non-claims

- Strictly synthetic offline software bookkeeping only. Passing
  `artifact_bundle_verify.py` verifies deterministic reproducibility and
  structural/provenance invariants on declared synthetic JSON files; it never
  flies hardware, establishes survey control, approves any site, authorizes
  staffing schedules, auto-clears unconfirmed or overdue jobs, or resolves any
  `BG-001..015` human gate.
- Owner review remains pending.

#!/usr/bin/env python3
"""Additive event-driven handoff queue-lifecycle, prerequisite-cascade, and receipt-latency analyzer.

Pure Python standard library (Python 3.9-3.13 compatible). Built strictly on
unmodified pinned :mod:`audit`, :mod:`strict_inputs`, and :mod:`safe_outputs`
without mutating any input file, any of the 83 frozen files, or ``docs/index.html``.

Capabilities:
1. **Exact event-driven lifecycle analysis (``analyze``):**
   Compresses ``[0, horizon]`` to the exact minimal set of reachable critical
   transition minutes (``0``, ``horizon``, reachable ``ready_minute`` and
   ``due_minute + 1`` before completion, ``completed_minute``, and delayed
   ``evidence_minute``) where :func:`audit.audit_document` can change state,
   cross-checking boundaries directly against unmodified :func:`audit.audit`.
   Computes exact overlap-aware per-job queue dwell times across all 5
   review-queue causes, prerequisite DAG topology, cascade-only queueing,
   root-cause edge attribution, recoverable vs irreversible
   (``handoff_before_prerequisite``) violations, peak queue intervals, and
   workload queue-job-minutes.
2. **What-if receipt-latency sensitivity sweep (``--latency-deltas``):**
   Sweeps additive evidence-receipt latency in memory via unmodified
   :func:`audit.audit_document` on a shared common horizon, certifying four
   fail-closed theorems: monotonic queue workload, invariant completion/delay
   timing, zero synthetic fabrication of ``evidence_recorded: false`` receipts,
   and irreversibility of ``handoff_before_prerequisite``.
3. **Strict-I/O ``audit.py`` CLI wrapper (``strict-audit``):**
   Fronts frozen :mod:`audit` through :mod:`strict_inputs` (closing Python 3.9
   ``>4300``-digit integer, symlinked-parent, and structural work-cap gaps on
   arbitrary handoff logs) and :mod:`safe_outputs` exclusive create-new output
   writes without editing frozen ``audit.py``.
4. **Canonical self-verification gate (``check``):**
   Verifies pinned ``audit.py`` and all 4 canonical ``synthetic-aerial-handoffs/1``
   fixtures via :mod:`strict_inputs`, proves 100% minute-by-minute brute-force
   parity against unmodified :func:`audit.audit_document`, verifies byte-exact
   determinism, and checks fail-closed safety invariants.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Strictly synthetic offline bookkeeping — never authorizes flight,
robotics, construction, site approval, or closure of any ``BG-001..015`` gate.

Usage:
    python3 -B queue_lifecycle.py analyze handoffs-with-delayed-evidence.json
    python3 -B queue_lifecycle.py strict-audit handoffs-with-delayed-evidence.json --compare-from 41 --as-of 42
    python3 -B queue_lifecycle.py check
"""

from __future__ import annotations

import argparse
import copy
from graphlib import TopologicalSorter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys
from typing import Any, Sequence

import audit
import safe_outputs
import strict_inputs

LIFECYCLE_SCHEMA = "synthetic-aerial-queue-lifecycle/1"
STRICT_AUDIT_SCHEMA = "synthetic-aerial-strict-audit/1"
CHECK_SCHEMA = "synthetic-aerial-queue-lifecycle-check/1"
GENERATOR_NAME = "queue_lifecycle.py"
GENERATOR_VERSION = "1"
MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR

MAX_INPUT_BYTES = audit.MAX_LOG_BYTES
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_STRICT_AUDIT_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_CHECK_OUTPUT_BYTES = 262_144
MAX_ERRORS = 50
MAX_ERROR_CHARS = 400
MAX_ERROR_TEXT_BYTES = 24 * 1024

DEFAULT_LATENCY_DELTAS: tuple[int, ...] = (0, 5, 10, 20, 30, 60)
LATENCY_SCOPE_ALL_RECORDED = "all_recorded"
LATENCY_SCOPE_DELAYED_ONLY = "delayed_only"
LATENCY_SCOPES: tuple[str, ...] = (
    LATENCY_SCOPE_ALL_RECORDED,
    LATENCY_SCOPE_DELAYED_ONLY,
)

COUNTING_CONVENTION = "inclusive_integer_minutes_0_through_horizon"

DWELL_REASONS: tuple[str, ...] = (
    "overdue",
    "unconfirmed",
    "missing_prerequisite_handoff",
    "handoff_before_prerequisite",
    "unconfirmed_prerequisite",
)
DEPENDENCY_ISSUE_REASONS: tuple[str, ...] = (
    "missing_prerequisite_handoff",
    "handoff_before_prerequisite",
    "unconfirmed_prerequisite",
)

CHECK_PASS = "pass"
CHECK_FAIL = "fail"
CHECK_NOT_EVALUATED = "not_evaluated"
CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "pinned_inputs",
    "brute_force_parity",
    "latency_sweep_invariants",
    "determinism",
    "safety_invariants",
)

FAIL_CLOSED_FLAGS: dict[str, Any] = {
    "synthetic": True,
    "controls_robot": False,
    "controls_flight": False,
    "physical_operation_authorized": False,
    "construction_authorized": False,
    "site_approved": False,
    "resolves_human_gate": False,
    "human_review_still_required": True,
    "software_auto_clears_unconfirmed_or_overdue": False,
}

PINNED_AUDIT_MODULE: tuple[str, int, str] = (
    "audit.py",
    12753,
    "1215291d59246ae0bd3174f878d97637408393121060479019415fe87e947225",
)

CANONICAL_FIXTURE_PINS: tuple[tuple[str, int, str], ...] = (
    (
        "handoffs.json",
        1171,
        "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d",
    ),
    (
        "handoffs-with-dependencies.json",
        1396,
        "50ed314379b1ce787c0c10567b3db11e644680f010f51c0ee3f446d7c7203184",
    ),
    (
        "handoffs-with-delayed-evidence.json",
        548,
        "dc8e505d005725c7ddb6a4aedea5fdfdb04650a876580dd3e8a79dc81a58cc1f",
    ),
    (
        "examples/multi-job-retrieval-handoffs.json",
        1313,
        "984340cd386754326bc0af14088ee6b63c0e3182a5402a29ec9f19735d24c017",
    ),
)

UNSAFE_READ_KINDS = frozenset(
    {
        strict_inputs.KIND_MISSING,
        strict_inputs.KIND_PARENT_MISSING,
        strict_inputs.KIND_SYMLINK,
        strict_inputs.KIND_SYMLINK_PARENT,
        strict_inputs.KIND_PARENT_NOT_DIR,
        strict_inputs.KIND_NOT_REGULAR,
        strict_inputs.KIND_TOO_LARGE,
        strict_inputs.KIND_READ_ERROR,
        strict_inputs.KIND_MEMORY,
        strict_inputs.KIND_PATH,
    }
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_HOST_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("host workspace path", re.compile("/" + r"workspace(?=(?:/|['\"\s,;:\)]|$))")),
    ("host /home path", re.compile("/" + r"home/[A-Za-z0-9._-]+(?=(?:/|['\"\s,;:\)]|$))")),
    ("host /Users path", re.compile("/" + r"Users/[A-Za-z0-9._-]+(?=(?:/|['\"\s,;:\)]|$))")),
    (
        "host Windows user path",
        re.compile(
            r"[A-Za-z]:\\+" + "Users" + r"(?:\\+[A-Za-z0-9._-]+)?(?=(?:\\|/|['\"\s,;:\)]|$))"
        ),
    ),
)

NOTES: tuple[str, ...] = (
    "additive offline event-driven queue-lifecycle, cascade, and receipt-latency analyzer built on unmodified audit.py",
    "counts inclusive integer snapshot minutes 0..horizon (observed_snapshot_minutes = horizon + 1)",
    "delayed evidence confirms against original completion time and never repairs handoff_before_prerequisite",
    "evidence_recorded: false and missing handoffs never auto-clear and never receive synthesized receipts",
    "synthetic offline bookkeeping only; BG-001..015 remain UNRESOLVED and human review remains required",
)


class UsageError(ValueError):
    """Raised when CLI options or bounds are invalid."""


class UnsafeIOError(ValueError):
    """Raised when input reading fails due to unsafe or inaccessible filesystem I/O."""

    def __init__(self, reason: str, kind: str = strict_inputs.KIND_READ_ERROR) -> None:
        self.kind = kind
        super().__init__(reason)


class ValidationError(ValueError):
    """Raised when input content, schema, SHA-256 pin, or analytical invariants fail."""


class OutputLimitError(ValueError):
    """Raised when serialized report output exceeds the configured byte cap."""


def _validate_minute(value: Any, name: str) -> int:
    if type(value) is not int or not 0 <= value <= audit.MAX_MINUTE:
        raise UsageError(f"{name} must be an integer minute from 0 to {audit.MAX_MINUTE}")
    return value


def _validate_sha256_hex(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise UsageError(f"{name} must be a 64-character lowercase hex SHA-256 digest")
    return value


def _validate_latency_deltas(values: Sequence[int]) -> tuple[int, ...]:
    if not values:
        raise UsageError("latency_deltas must contain at least one integer delta")
    cleaned: list[int] = []
    for item in values:
        cleaned.append(_validate_minute(item, "latency_delta"))
    if len(set(cleaned)) != len(cleaned):
        raise UsageError("latency_deltas must not contain duplicate values")
    return tuple(sorted(cleaned))


def _validate_latency_scope(scope: Any) -> str:
    if not isinstance(scope, str) or scope not in LATENCY_SCOPES:
        raise UsageError(f"latency_scope must be one of: {', '.join(LATENCY_SCOPES)}")
    return scope


def _find_host_path_leak(text: str) -> str | None:
    for label, pattern in _HOST_PATH_PATTERNS:
        if pattern.search(text):
            return label
    return None


def _redact_host_paths(text: str, repo_root: Path | None = None) -> str:
    redacted = text
    if repo_root is not None:
        redacted = redacted.replace(str(repo_root) + "/", "").replace(str(repo_root), "<repo>")
    redacted = redacted.replace(str(REPO_ROOT) + "/", "").replace(str(REPO_ROOT), "<repo>")
    for _, pattern in _HOST_PATH_PATTERNS:
        redacted = pattern.sub("<host>", redacted)
    return redacted


def _validate_input_name(name: Any) -> str:
    if not isinstance(name, str) or not name or "\x00" in name:
        raise UsageError("input_name must be a nonempty text string without NUL bytes")
    if os.path.isabs(name) or name.startswith("/") or re.match(r"^[A-Za-z]:[/\\]", name):
        raise UsageError("input_name must be a relative name, not an absolute host path")
    leak = _find_host_path_leak(name)
    if leak is not None:
        raise UsageError(f"input_name must not embed a {leak}")
    return name


def _validate_raw_input_path(path: Path | str, *, label: str) -> Path | str:
    if not isinstance(path, (str, os.PathLike)):
        raise UnsafeIOError(f"{label} path must be a string or Path", strict_inputs.KIND_PATH)
    raw = os.fspath(path)
    if isinstance(raw, bytes):
        raise UnsafeIOError(f"{label} path must be text, not bytes", strict_inputs.KIND_PATH)
    if raw == "" or "\x00" in raw:
        raise UnsafeIOError(f"{label} path is invalid", strict_inputs.KIND_PATH)
    norm = raw.replace("\\", "/") if os.sep == "\\" else raw
    stripped = norm.rstrip("/")
    if (
        norm.endswith("/")
        or stripped in ("", ".", "..")
        or stripped.endswith("/.")
        or stripped.endswith("/..")
    ):
        raise UnsafeIOError(f"{label} must be a regular non-symlink file", strict_inputs.KIND_PATH)
    return path


def _resolve_repo_root(value: Path | str | None) -> Path:
    if value is None:
        root = REPO_ROOT
    else:
        if not isinstance(value, (str, os.PathLike)):
            raise UsageError(f"--repo-root is invalid: {value!r}")
        raw = os.fspath(value)
        if not isinstance(raw, str) or raw == "" or "\x00" in raw:
            raise UsageError(f"--repo-root is invalid: {value!r}")
        root = Path(raw)
        for parent in reversed(root.parents):
            try:
                p_st = os.lstat(parent)
            except (OSError, ValueError) as exc:
                detail = getattr(exc, "strerror", None) or str(exc)
                raise UsageError(
                    f"--repo-root parent directory is not accessible: {parent} ({detail})"
                ) from exc
            if stat.S_ISLNK(p_st.st_mode):
                raise UsageError(f"--repo-root has a symlinked parent component: {parent}")
            if not stat.S_ISDIR(p_st.st_mode):
                raise UsageError(f"--repo-root has a non-directory parent component: {parent}")
    try:
        st = os.lstat(root)
    except (OSError, ValueError) as exc:
        detail = getattr(exc, "strerror", None) or str(exc)
        raise UsageError(f"--repo-root is not accessible: {root} ({detail})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise UsageError(f"--repo-root must not be a symlink: {root}")
    if not stat.S_ISDIR(st.st_mode):
        raise UsageError(f"--repo-root is not a directory: {root}")
    return root.resolve()


def _dedupe_and_bound_errors(errors: list[str]) -> tuple[list[str], bool]:
    seen: set[str] = set()
    unique: list[str] = []
    for err in errors:
        cleaned = err if len(err) <= MAX_ERROR_CHARS else err[: MAX_ERROR_CHARS - 3] + "..."
        if cleaned in seen:
            continue
        seen.add(cleaned)
        unique.append(cleaned)
    truncated = len(unique) > MAX_ERRORS
    bounded: list[str] = []
    total_bytes = 0
    for err in unique[:MAX_ERRORS]:
        size = len(err.encode("utf-8"))
        if bounded and total_bytes + size > MAX_ERROR_TEXT_BYTES:
            truncated = True
            break
        bounded.append(err)
        total_bytes += size
    return bounded, truncated


def _generator_sha256_with_kind() -> tuple[str | None, str | None]:
    try:
        raw = strict_inputs.read_regular_file(
            Path(__file__).resolve(),
            max_bytes=strict_inputs.MAX_PIN_BYTES,
            label=GENERATOR_NAME,
        )
        return hashlib.sha256(raw).hexdigest(), None
    except strict_inputs.StrictInputError as exc:
        return None, exc.kind
    except (OSError, MemoryError):
        return None, strict_inputs.KIND_READ_ERROR


def _generator_sha256() -> str | None:
    digest, _ = _generator_sha256_with_kind()
    return digest


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic LF-terminated UTF-8 JSON with allow_nan=False."""
    return (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def read_handoffs_file(
    path: Path | str,
    *,
    expected_sha256: str | None = None,
    max_bytes: int = MAX_INPUT_BYTES,
    label: str = "handoff log",
) -> tuple[dict[str, Any], bytes, str]:
    """Strictly read, parse, optionally SHA-256-verify, and validate a handoffs JSON file."""
    if expected_sha256 is not None:
        expected_sha256 = _validate_sha256_hex(expected_sha256, "expected_sha256")
    _validate_raw_input_path(path, label=label)
    try:
        raw = strict_inputs.read_regular_file(path, max_bytes=max_bytes, label=label)
    except strict_inputs.StrictInputError as exc:
        if exc.kind in UNSAFE_READ_KINDS:
            raise UnsafeIOError(exc.reason, exc.kind) from exc
        raise ValidationError(exc.reason) from exc
    try:
        parsed = strict_inputs.parse_strict_json(raw, path, max_bytes=max_bytes)
    except strict_inputs.StrictInputError as exc:
        if exc.kind == strict_inputs.KIND_MEMORY:
            raise UnsafeIOError(exc.reason, exc.kind) from exc
        raise ValidationError(exc.reason) from exc

    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise ValidationError(
            f"{label} SHA-256 mismatch: expected {expected_sha256}, got {digest}"
        )
    try:
        audit.validate_document(parsed)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValidationError(str(exc)) from exc
    return parsed, raw, digest


def compute_scenario_steady_state_minute(scenario: dict[str, Any]) -> int:
    """Return the exact earliest minute at or after which ``audit.audit(scenario, as_of=t)`` is constant."""
    audit.audit(scenario, as_of=None)
    handoff_by_job = {str(rec["job_id"]): rec for rec in scenario["handoffs"]}
    latest = 0
    for job in scenario["jobs"]:
        jid = str(job["id"])
        rec = handoff_by_job.get(jid)
        if rec is not None:
            final_ev = (
                int(rec["evidence_minute"])
                if "evidence_minute" in rec
                else int(rec["completed_minute"])
            )
            latest = max(latest, final_ev)
        else:
            due = int(job["due_minute"])
            if due < audit.MAX_MINUTE:
                latest = max(latest, due + 1)
            else:
                latest = max(latest, int(job["ready_minute"]))
    return latest


def compute_steady_state_minute(doc: dict[str, Any]) -> int:
    """Return the exact earliest minute at or after which ``audit.audit_document(doc, as_of=t)`` is constant."""
    audit.validate_document(doc)
    latest = 0
    for scenario in doc["scenarios"]:
        latest = max(latest, compute_scenario_steady_state_minute(scenario))
    return latest


def critical_minutes_for_scenario(scenario: dict[str, Any], horizon: int) -> list[int]:
    """Return the exact sorted set of minutes in ``[0, horizon]`` where audit state can change."""
    horizon = _validate_minute(horizon, "horizon")
    handoff_by_job = {str(rec["job_id"]): rec for rec in scenario["handoffs"]}
    points: set[int] = {0, horizon}
    for job in scenario["jobs"]:
        jid = str(job["id"])
        ready = int(job["ready_minute"])
        due_after = int(job["due_minute"]) + 1
        rec = handoff_by_job.get(jid)
        if rec is None:
            if 0 < ready <= horizon:
                points.add(ready)
            if 0 < due_after <= horizon:
                points.add(due_after)
        else:
            comp = int(rec["completed_minute"])
            if 0 < ready < comp and ready <= horizon:
                points.add(ready)
            if 0 < due_after < comp and due_after <= horizon:
                points.add(due_after)
            if 0 <= comp <= horizon:
                points.add(comp)
            if "evidence_minute" in rec:
                ev = int(rec["evidence_minute"])
                if comp < ev <= horizon:
                    points.add(ev)
    return sorted(points)


def _merge_inclusive_intervals(
    segments: list[tuple[int, int]],
) -> list[dict[str, int]]:
    """Merge adjacent or overlapping inclusive integer intervals ``(start, end)``."""
    if not segments:
        return []
    ordered = sorted(segments)
    merged: list[list[int]] = [[ordered[0][0], ordered[0][1]]]
    for start, end in ordered[1:]:
        if start <= merged[-1][1] + 1:
            if end > merged[-1][1]:
                merged[-1][1] = end
        else:
            merged.append([start, end])
    return [
        {
            "duration_minutes": end - start + 1,
            "end_minute": end,
            "start_minute": start,
        }
        for start, end in merged
    ]


def _build_dag_topology(
    scenario: dict[str, Any],
    *,
    include_transitive: bool = True,
    max_output_bytes: int | None = None,
) -> tuple[
    dict[str, list[str]],
    dict[str, list[str]],
    dict[str, list[str]],
    dict[str, list[str]],
    dict[str, int],
    int,
]:
    """Compute direct/transitive prerequisites, dependents, and topological depth."""
    job_ids = [str(job["id"]) for job in scenario["jobs"]]
    direct_prereqs: dict[str, list[str]] = {jid: [] for jid in job_ids}
    direct_deps: dict[str, list[str]] = {jid: [] for jid in job_ids}
    edge_count = 0
    for job in scenario["jobs"]:
        jid = str(job["id"])
        prereqs = sorted(str(p) for p in job.get("depends_on", []))
        direct_prereqs[jid] = prereqs
        for p in prereqs:
            direct_deps[p].append(jid)
            edge_count += 1
    for jid in job_ids:
        direct_deps[jid].sort()

    # Topological order guarantees prerequisites are processed before dependents.
    sorter = TopologicalSorter(direct_prereqs)
    topo_order = list(sorter.static_order())
    depth: dict[str, int] = {}
    if not include_transitive:
        for jid in topo_order:
            prereqs = direct_prereqs[jid]
            depth[jid] = 0 if not prereqs else max(depth[p] for p in prereqs) + 1
        empty_map: dict[str, list[str]] = {jid: [] for jid in job_ids}
        return direct_prereqs, direct_deps, empty_map, empty_map, depth, edge_count

    trans_prereqs: dict[str, set[str]] = {}
    est_bytes = 0
    for jid in topo_order:
        prereqs = direct_prereqs[jid]
        if not prereqs:
            depth[jid] = 0
            trans_prereqs[jid] = set()
        else:
            depth[jid] = max(depth[p] for p in prereqs) + 1
            ancestors: set[str] = set(prereqs)
            for p in prereqs:
                ancestors.update(trans_prereqs[p])
            trans_prereqs[jid] = ancestors
            if max_output_bytes is not None:
                # Each ancestor appears once in transitive_prerequisites and once in transitive_dependents.
                est_bytes += 2 * sum(len(a) + 3 for a in ancestors)
                if est_bytes > max_output_bytes:
                    raise OutputLimitError(
                        f"queue lifecycle output exceeds the {max_output_bytes}-byte output limit "
                        f"(DAG transitive closure alone exceeds {max_output_bytes} bytes)"
                    )

    trans_deps: dict[str, set[str]] = {jid: set() for jid in job_ids}
    for jid, ancestors in trans_prereqs.items():
        for anc in ancestors:
            trans_deps[anc].add(jid)

    return (
        direct_prereqs,
        direct_deps,
        {jid: sorted(trans_prereqs[jid]) for jid in job_ids},
        {jid: sorted(trans_deps[jid]) for jid in job_ids},
        depth,
        edge_count,
    )


def _snapshot_fingerprint(
    rep: dict[str, Any],
) -> tuple[
    tuple[str, ...],
    tuple[tuple[str, str, bool | None, int | None], ...],
    tuple[tuple[str, str, str], ...],
]:
    queue_fp = tuple(rep["review_queue"])
    jobs_fp = tuple(
        (
            str(j["job_id"]),
            str(j["status"]),
            j["evidence_recorded"],
            j.get("evidence_minute"),
        )
        for j in rep["jobs"]
    )
    issues_fp = tuple(
        (str(i["job_id"]), str(i["prerequisite_id"]), str(i["reason"]))
        for i in rep.get("dependency_issues", [])
    )
    return queue_fp, jobs_fp, issues_fp


def _audit_snapshot_matches(
    snap: dict[str, Any],
    *,
    summary_counts: dict[str, int],
    queue: list[str],
    issues: list[dict[str, Any]],
    job_order: list[str],
    status_by_job: dict[str, str],
    ev_vis_by_job: dict[str, bool | None],
    receipt_vis_by_job: dict[str, int | None],
) -> bool:
    if snap["summary"] != summary_counts:
        return False
    if snap["review_queue"] != queue:
        return False
    if snap.get("dependency_issues", []) != issues:
        return False
    snap_jobs = {str(j["job_id"]): j for j in snap["jobs"]}
    if len(snap_jobs) != len(job_order):
        return False
    for jid in job_order:
        row = snap_jobs.get(jid)
        if row is None:
            return False
        if (
            str(row["status"]) != status_by_job[jid]
            or row["evidence_recorded"] != ev_vis_by_job[jid]
            or row.get("evidence_minute") != receipt_vis_by_job[jid]
        ):
            return False
    return True


def analyze_scenario(
    scenario: dict[str, Any],
    *,
    horizon: int,
    _include_transitions: bool = True,
    _include_transitive_dag: bool = True,
    _max_output_bytes: int | None = None,
) -> dict[str, Any]:
    """Run exact event-driven queue-lifecycle & cascade analysis for one scenario."""
    horizon = _validate_minute(horizon, "horizon")
    full_rep = audit.audit(scenario, as_of=None)
    scenario_id = str(full_rep["scenario"])
    steady_state_min = compute_scenario_steady_state_minute(scenario)

    (
        direct_prereqs,
        direct_deps,
        trans_prereqs,
        trans_deps,
        topo_depth,
        dag_edge_count,
    ) = _build_dag_topology(
        scenario,
        include_transitive=_include_transitive_dag,
        max_output_bytes=_max_output_bytes,
    )

    raw_handoffs_by_job: dict[str, dict[str, Any]] = {
        str(rec["job_id"]): rec for rec in scenario["handoffs"]
    }
    job_order = [str(job["id"]) for job in scenario["jobs"]]
    job_index = {jid: idx for idx, jid in enumerate(job_order)}
    job_windows = {
        str(job["id"]): (int(job["ready_minute"]), int(job["due_minute"]))
        for job in scenario["jobs"]
    }
    sorted_dep_jobs = sorted(jid for jid in job_order if direct_prereqs[jid])
    comp_by_job: dict[str, int | None] = {
        jid: (int(raw_handoffs_by_job[jid]["completed_minute"]) if jid in raw_handoffs_by_job else None)
        for jid in job_order
    }
    ev_log_by_job: dict[str, bool | None] = {
        jid: (bool(raw_handoffs_by_job[jid]["evidence_recorded"]) if jid in raw_handoffs_by_job else None)
        for jid in job_order
    }
    ev_min_by_job: dict[str, int | None] = {
        jid: (
            int(raw_handoffs_by_job[jid]["evidence_minute"])
            if jid in raw_handoffs_by_job and "evidence_minute" in raw_handoffs_by_job[jid]
            else None
        )
        for jid in job_order
    }

    critical = critical_minutes_for_scenario(scenario, horizon)

    # Pre-index pairwise-disjoint state-change buckets for minutes in (0, horizon].
    ready_at: dict[int, list[str]] = {}
    overdue_at: dict[int, list[str]] = {}
    complete_at: dict[int, list[str]] = {}
    evidence_at: dict[int, list[str]] = {}
    for jid in job_order:
        ready, due = job_windows[jid]
        due_after = due + 1
        comp = comp_by_job[jid]
        if comp is None:
            if 0 < ready <= horizon:
                ready_at.setdefault(ready, []).append(jid)
            if 0 < due_after <= horizon:
                overdue_at.setdefault(due_after, []).append(jid)
        else:
            if 0 < ready < comp and ready <= horizon:
                ready_at.setdefault(ready, []).append(jid)
            if 0 < due_after < comp and due_after <= horizon:
                overdue_at.setdefault(due_after, []).append(jid)
            if 0 < comp <= horizon:
                complete_at.setdefault(comp, []).append(jid)
            ev_min = ev_min_by_job[jid]
            if ev_min is not None and comp < ev_min <= horizon:
                evidence_at.setdefault(ev_min, []).append(jid)

    # Incremental audit state.
    visible: dict[str, bool] = {}
    ev_vis: dict[str, bool | None] = {}
    receipt_vis: dict[str, int | None] = {}
    status_by_job: dict[str, str] = {}
    summary_counts: dict[str, int] = {
        "confirmed_on_time": 0,
        "confirmed_late": 0,
        "unconfirmed": 0,
        "not_ready": 0,
        "pending": 0,
        "overdue": 0,
    }
    job_edge_issues: dict[str, dict[str, str]] = {jid: {} for jid in job_order}

    def _edge_reason(jid: str, prereq_id: str) -> str | None:
        if not visible[jid]:
            return None
        if not visible[prereq_id]:
            return "missing_prerequisite_handoff"
        c_pre = comp_by_job[prereq_id]
        c_job = comp_by_job[jid]
        assert c_pre is not None and c_job is not None
        if c_pre > c_job:
            return "handoff_before_prerequisite"
        if not ev_vis[prereq_id]:
            return "unconfirmed_prerequisite"
        return None

    def _build_issues_list() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for jid in sorted_dep_jobs:
            emap = job_edge_issues[jid]
            if not emap:
                continue
            for prereq_id in direct_prereqs[jid]:
                reason = emap.get(prereq_id)
                if reason is not None:
                    out.append(
                        {"job_id": jid, "prerequisite_id": prereq_id, "reason": reason}
                    )
        return out

    def _queue_sort_key(jid: str) -> tuple[int, str]:
        return (job_windows[jid][1], jid)

    # Initialize exact state at minute t = 0.
    for jid in job_order:
        ready, due = job_windows[jid]
        comp = comp_by_job[jid]
        if comp is not None and comp <= 0:
            visible[jid] = True
            ev_min = ev_min_by_job[jid]
            ev_v = (ev_min <= 0) if ev_min is not None else bool(ev_log_by_job[jid])
            ev_vis[jid] = ev_v
            receipt_vis[jid] = ev_min if (ev_min is not None and ev_v) else None
            delay = max(comp - due, 0)
            st = ("confirmed_late" if delay else "confirmed_on_time") if ev_v else "unconfirmed"
        else:
            visible[jid] = False
            ev_vis[jid] = None
            receipt_vis[jid] = None
            st = "not_ready" if 0 < ready else "pending"
        status_by_job[jid] = st
        summary_counts[st] += 1

    for jid in sorted_dep_jobs:
        if visible[jid]:
            for prereq_id in direct_prereqs[jid]:
                reason = _edge_reason(jid, prereq_id)
                if reason is not None:
                    job_edge_issues[jid][prereq_id] = reason

    # Per-job lazy-flush accumulators (exact O(N + E) across all critical minutes).
    queued_minutes: dict[str, int] = {jid: 0 for jid in job_order}
    own_cause_minutes: dict[str, int] = {jid: 0 for jid in job_order}
    cascade_only_minutes: dict[str, int] = {jid: 0 for jid in job_order}
    dwell_by_reason: dict[str, dict[str, int]] = {
        jid: {reason: 0 for reason in DWELL_REASONS} for jid in job_order
    }
    queued_segments: dict[str, list[tuple[int, int]]] = {jid: [] for jid in job_order}
    entry_count: dict[str, int] = {jid: 0 for jid in job_order}
    clear_count: dict[str, int] = {jid: 0 for jid in job_order}
    first_queued_min: dict[str, int | None] = {jid: None for jid in job_order}
    final_cleared_min: dict[str, int | None] = {jid: None for jid in job_order}
    in_queue: dict[str, bool] = {}
    active_queue_set: set[str] = set()
    acc_start: dict[str, int] = {jid: 0 for jid in job_order}

    # Root-cause prerequisite accumulators.
    downstream_edge_minutes: dict[str, int] = {jid: 0 for jid in job_order}
    downstream_cascade_edge_minutes: dict[str, int] = {jid: 0 for jid in job_order}
    affected_downstream: dict[str, set[str]] = {jid: set() for jid in job_order}
    reasons_caused: dict[str, set[str]] = {jid: set() for jid in job_order}

    def _flush_job(jid: str, up_to_exclusive: int) -> None:
        seg_start = acc_start[jid]
        weight = up_to_exclusive - seg_start
        if weight <= 0:
            return
        seg_end = up_to_exclusive - 1
        if in_queue[jid]:
            queued_minutes[jid] += weight
            queued_segments[jid].append((seg_start, seg_end))
            st = status_by_job[jid]
            has_own = st in ("overdue", "unconfirmed")
            if has_own:
                own_cause_minutes[jid] += weight
                dwell_by_reason[jid][st] += weight
            else:
                cascade_only_minutes[jid] += weight
            emap = job_edge_issues[jid]
            if emap:
                for reason in set(emap.values()):
                    dwell_by_reason[jid][reason] += weight
                for prereq_id, reason in emap.items():
                    downstream_edge_minutes[prereq_id] += weight
                    if not has_own:
                        downstream_cascade_edge_minutes[prereq_id] += weight
                    affected_downstream[prereq_id].add(jid)
                    reasons_caused[prereq_id].add(reason)
        acc_start[jid] = up_to_exclusive

    for jid in job_order:
        q0 = (status_by_job[jid] in ("overdue", "unconfirmed")) or bool(job_edge_issues[jid])
        in_queue[jid] = q0
        if q0:
            active_queue_set.add(jid)
            entry_count[jid] = 1
            first_queued_min[jid] = 0

    # Fail-closed parity cross-check at minute 0 against unmodified audit.py.
    snap0 = audit.audit(scenario, as_of=0)
    queue0 = sorted(active_queue_set, key=_queue_sort_key)
    issues0 = _build_issues_list()
    if not _audit_snapshot_matches(
        snap0,
        summary_counts=summary_counts,
        queue=queue0,
        issues=issues0,
        job_order=job_order,
        status_by_job=status_by_job,
        ev_vis_by_job=ev_vis,
        receipt_vis_by_job=receipt_vis,
    ):
        raise ValidationError(f"internal audit.py parity mismatch at minute 0 in {scenario_id}")

    # Scenario-level accumulators.
    peak_depth = 0
    depth_segments: list[tuple[int, int, int]] = []
    total_queue_job_minutes = 0
    transitions: list[dict[str, Any]] = []
    prev_queue: list[str] = queue0
    est_transition_bytes = 0

    def _record_transition(
        t_min: int,
        queue_now: list[str],
        issues_now: list[dict[str, Any]],
        changed_jobs: list[dict[str, Any]],
        is_initial: bool,
    ) -> None:
        nonlocal prev_queue, est_transition_bytes
        if _max_output_bytes is not None:
            # Strict lower bound on serialized JSON bytes for this transition entry.
            est_transition_bytes += (
                120
                + sum(len(q) + 3 for q in queue_now)
                + len(issues_now) * 45
                + len(changed_jobs) * 60
            )
            if est_transition_bytes > _max_output_bytes:
                raise OutputLimitError(
                    f"queue lifecycle output exceeds the {_max_output_bytes}-byte output limit "
                    f"(transition log alone exceeds {_max_output_bytes} bytes)"
                )
        tr: dict[str, Any] = {
            "changed_jobs": changed_jobs,
            "dependency_issues": issues_now,
            "minute": t_min,
            "review_queue": queue_now,
            "review_queue_changes": (
                {"cleared": [], "entered": list(queue_now), "still_queued": []}
                if is_initial
                else audit.review_queue_changes(prev_queue, queue_now)
            ),
            "review_queue_depth": len(queue_now),
            "summary": dict(summary_counts),
        }
        transitions.append(tr)
        prev_queue = queue_now

    # Process minute 0 segment and initial transition.
    depth0 = len(active_queue_set)
    peak_depth = depth0
    if len(critical) > 1:
        seg0_end = critical[1] - 1
        weight0 = critical[1]
    else:
        seg0_end = 0
        weight0 = 1
    depth_segments.append((0, seg0_end, depth0))
    total_queue_job_minutes += depth0 * weight0

    if _include_transitions:
        init_changed: list[dict[str, Any]] = []
        for jid in job_order:
            entry: dict[str, Any] = {
                "evidence_recorded": ev_vis[jid],
                "from_status": None,
                "job_id": jid,
                "to_status": status_by_job[jid],
            }
            if receipt_vis[jid] is not None:
                entry["evidence_minute"] = receipt_vis[jid]
            init_changed.append(entry)
        _record_transition(0, queue0, issues0, init_changed, is_initial=True)

    # Step through remaining critical minutes in (0, horizon].
    for idx in range(1, len(critical)):
        t = critical[idx]
        if idx + 1 < len(critical):
            seg_start = t
            seg_end = critical[idx + 1] - 1
            weight = critical[idx + 1] - t
        else:
            seg_start = t
            seg_end = t
            weight = 1

        r_jobs = ready_at.get(t, ())
        o_jobs = overdue_at.get(t, ())
        c_jobs = complete_at.get(t, ())
        e_jobs = evidence_at.get(t, ())

        changed_status_jobs: set[str] = set(r_jobs) | set(o_jobs) | set(c_jobs) | set(e_jobs)
        edge_trigger_prereqs: set[str] = set(c_jobs) | set(e_jobs)
        touched_jobs: set[str] = set(changed_status_jobs)
        for p in edge_trigger_prereqs:
            for dep in direct_deps[p]:
                if visible[dep]:
                    touched_jobs.add(dep)

        prev_status_for_changed = {jid: status_by_job[jid] for jid in changed_status_jobs}

        # Step A: flush accumulated dwell for touched jobs up to t (exclusive).
        for jid in touched_jobs:
            _flush_job(jid, t)

        # Step B: apply status and visibility changes at minute t.
        for jid in r_jobs:
            summary_counts[status_by_job[jid]] -= 1
            status_by_job[jid] = "pending"
            summary_counts["pending"] += 1

        for jid in o_jobs:
            summary_counts[status_by_job[jid]] -= 1
            status_by_job[jid] = "overdue"
            summary_counts["overdue"] += 1

        for jid in c_jobs:
            summary_counts[status_by_job[jid]] -= 1
            visible[jid] = True
            ev_min = ev_min_by_job[jid]
            ev_v = (ev_min <= t) if ev_min is not None else bool(ev_log_by_job[jid])
            ev_vis[jid] = ev_v
            receipt_vis[jid] = ev_min if (ev_min is not None and ev_v) else None
            delay = max(t - job_windows[jid][1], 0)
            new_st = ("confirmed_late" if delay else "confirmed_on_time") if ev_v else "unconfirmed"
            status_by_job[jid] = new_st
            summary_counts[new_st] += 1

        for jid in e_jobs:
            summary_counts[status_by_job[jid]] -= 1
            ev_vis[jid] = True
            receipt_vis[jid] = t
            comp_j = comp_by_job[jid]
            assert comp_j is not None
            delay = max(comp_j - job_windows[jid][1], 0)
            new_st = "confirmed_late" if delay else "confirmed_on_time"
            status_by_job[jid] = new_st
            summary_counts[new_st] += 1

        # Step C: recompute affected dependency edges.
        edges_changed = False
        for jid in c_jobs:
            for prereq_id in direct_prereqs[jid]:
                new_r = _edge_reason(jid, prereq_id)
                old_r = job_edge_issues[jid].get(prereq_id)
                if new_r != old_r:
                    edges_changed = True
                    if new_r is None:
                        job_edge_issues[jid].pop(prereq_id, None)
                    else:
                        job_edge_issues[jid][prereq_id] = new_r
        for prereq_id in edge_trigger_prereqs:
            for dep in direct_deps[prereq_id]:
                if visible[dep]:
                    new_r = _edge_reason(dep, prereq_id)
                    old_r = job_edge_issues[dep].get(prereq_id)
                    if new_r != old_r:
                        edges_changed = True
                        if new_r is None:
                            job_edge_issues[dep].pop(prereq_id, None)
                        else:
                            job_edge_issues[dep][prereq_id] = new_r

        # Step D: update review-queue membership for touched jobs.
        for jid in touched_jobs:
            now_q = (status_by_job[jid] in ("overdue", "unconfirmed")) or bool(job_edge_issues[jid])
            if now_q and not in_queue[jid]:
                entry_count[jid] += 1
                if first_queued_min[jid] is None:
                    first_queued_min[jid] = t
                final_cleared_min[jid] = None
                active_queue_set.add(jid)
            elif not now_q and in_queue[jid]:
                clear_count[jid] += 1
                final_cleared_min[jid] = t
                active_queue_set.discard(jid)
            in_queue[jid] = now_q

        depth_now = len(active_queue_set)
        if depth_now > peak_depth:
            peak_depth = depth_now
        depth_segments.append((seg_start, seg_end, depth_now))
        total_queue_job_minutes += depth_now * weight

        if _include_transitions and (changed_status_jobs or edges_changed):
            queue_now = sorted(active_queue_set, key=_queue_sort_key)
            issues_now = _build_issues_list()
            changed_rows: list[dict[str, Any]] = []
            for jid in sorted(changed_status_jobs, key=lambda item: job_index[item]):
                entry = {
                    "evidence_recorded": ev_vis[jid],
                    "from_status": prev_status_for_changed[jid],
                    "job_id": jid,
                    "to_status": status_by_job[jid],
                }
                if receipt_vis[jid] is not None:
                    entry["evidence_minute"] = receipt_vis[jid]
                changed_rows.append(entry)
            _record_transition(t, queue_now, issues_now, changed_rows, is_initial=False)

    # Flush all jobs through horizon (inclusive).
    for jid in job_order:
        _flush_job(jid, horizon + 1)

    last_queue = sorted(active_queue_set, key=_queue_sort_key)
    last_queue_set = set(last_queue)
    last_issues = _build_issues_list()

    # Fail-closed parity cross-check at minute horizon against unmodified audit.py.
    snap_end = audit.audit(scenario, as_of=horizon)
    if not _audit_snapshot_matches(
        snap_end,
        summary_counts=summary_counts,
        queue=last_queue,
        issues=last_issues,
        job_order=job_order,
        status_by_job=status_by_job,
        ev_vis_by_job=ev_vis,
        receipt_vis_by_job=receipt_vis,
    ):
        raise ValidationError(
            f"internal audit.py parity mismatch at horizon {horizon} in {scenario_id}"
        )

    # Verify fail-closed non-auto-clear invariant:
    # A job with evidence_recorded == False or missing handoff (past due_minute)
    # must NEVER exit the review queue once it has entered.
    auto_cleared_violations = 0
    for jid in job_order:
        raw_h = raw_handoffs_by_job.get(jid)
        no_receipt_ever = raw_h is None or raw_h["evidence_recorded"] is False
        if no_receipt_ever and clear_count[jid] > 0:
            auto_cleared_violations += 1
    if auto_cleared_violations > 0:
        raise ValidationError(
            f"invariant violated in {scenario_id}: unconfirmed or missing handoff auto-cleared"
        )

    peak_raw_segments = [
        (s, e) for s, e, d in depth_segments if peak_depth > 0 and d == peak_depth
    ]
    peak_intervals = _merge_inclusive_intervals(peak_raw_segments)
    peak_total_minutes = sum(item["duration_minutes"] for item in peak_intervals)

    job_lifecycles: list[dict[str, Any]] = []
    max_delay: int | None = None
    for jid in job_order:
        ready, due = job_windows[jid]
        comp = comp_by_job[jid]
        ev_log = ev_log_by_job[jid]
        ev_min_log = ev_min_by_job[jid]
        if comp is None or not ev_log:
            ev_latency: int | None = None
        elif ev_min_log is not None:
            ev_latency = ev_min_log - comp
        else:
            ev_latency = 0

        delay_val = max(comp - due, 0) if comp is not None else None
        if delay_val is not None:
            max_delay = delay_val if max_delay is None else max(max_delay, delay_val)

        remains_queued = jid in last_queue_set
        q_intervals = _merge_inclusive_intervals(queued_segments[jid])
        if sum(item["duration_minutes"] for item in q_intervals) != queued_minutes[jid]:
            raise ValidationError(f"internal interval accounting mismatch for {jid}")
        if own_cause_minutes[jid] + cascade_only_minutes[jid] != queued_minutes[jid]:
            raise ValidationError(f"internal cause partition mismatch for {jid}")

        job_lifecycles.append(
            {
                "affected_downstream_jobs": sorted(affected_downstream[jid]),
                "cascade_only_queued_minutes": cascade_only_minutes[jid],
                "completed_minute": comp,
                "delay_minutes_if_completed": delay_val,
                "depends_on": direct_prereqs[jid],
                "direct_dependents": direct_deps[jid],
                "downstream_cascade_only_edge_minutes": downstream_cascade_edge_minutes[jid],
                "downstream_edge_issue_minutes": downstream_edge_minutes[jid],
                "due_minute": due,
                "dwell_by_reason": dict(dwell_by_reason[jid]),
                "evidence_latency_minutes": ev_latency,
                "evidence_minute_in_log": ev_min_log,
                "evidence_recorded_at_horizon": ev_vis[jid],
                "evidence_recorded_in_log": ev_log,
                "final_cleared_minute": final_cleared_min[jid],
                "first_queued_minute": first_queued_min[jid],
                "has_irreversible_order_violation": (
                    dwell_by_reason[jid]["handoff_before_prerequisite"] > 0
                ),
                "job_id": jid,
                "own_cause_queued_minutes": own_cause_minutes[jid],
                "queue_clear_count": clear_count[jid],
                "queue_entry_count": entry_count[jid],
                "queued_intervals": q_intervals,
                "queued_minutes": queued_minutes[jid],
                "ready_minute": ready,
                "remains_queued_at_horizon": remains_queued,
                "status_at_horizon": status_by_job[jid],
                "topological_depth": topo_depth[jid],
                "transitive_dependents": trans_deps[jid],
                "transitive_prerequisites": trans_prereqs[jid],
            }
        )

    root_causes = [
        {
            "affected_downstream_jobs": sorted(affected_downstream[jid]),
            "downstream_cascade_only_edge_minutes": downstream_cascade_edge_minutes[jid],
            "downstream_edge_issue_minutes": downstream_edge_minutes[jid],
            "prerequisite_id": jid,
            "reasons_caused": sorted(reasons_caused[jid]),
        }
        for jid in job_order
        if downstream_edge_minutes[jid] > 0
    ]
    root_causes.sort(
        key=lambda item: (-int(item["downstream_edge_issue_minutes"]), str(item["prerequisite_id"]))
    )

    cascade_only_jobs = sorted(
        jid for jid in job_order if cascade_only_minutes[jid] > 0
    )
    irreversible_jobs = sorted(
        jid for jid in job_order if dwell_by_reason[jid]["handoff_before_prerequisite"] > 0
    )
    recoverable_dep_jobs = sorted(
        jid
        for jid in job_order
        if (
            dwell_by_reason[jid]["missing_prerequisite_handoff"] > 0
            or dwell_by_reason[jid]["unconfirmed_prerequisite"] > 0
        )
    )

    total_own_cause = sum(own_cause_minutes.values())
    total_cascade_only = sum(cascade_only_minutes.values())
    if total_own_cause + total_cascade_only != total_queue_job_minutes:
        raise ValidationError(f"internal workload sum mismatch in {scenario_id}")

    return {
        "cascade_analysis": {
            "cascade_only_jobs": cascade_only_jobs,
            "dag_edge_count": dag_edge_count,
            "irreversible_order_violation_jobs": irreversible_jobs,
            "max_topological_depth": max(topo_depth.values()) if topo_depth else 0,
            "recoverable_prerequisite_issue_jobs": recoverable_dep_jobs,
            "root_cause_prerequisites": root_causes,
            "total_cascade_only_queue_minutes": total_cascade_only,
        },
        "horizon_minute": horizon,
        "job_lifecycles": job_lifecycles,
        "scenario": scenario_id,
        "summary": {
            "cleared_before_or_at_horizon_count": sum(
                1 for jid in job_order if queued_minutes[jid] > 0 and jid not in last_queue_set
            ),
            "critical_minute_count": len(critical),
            "ever_queued_job_count": sum(1 for jid in job_order if queued_minutes[jid] > 0),
            "horizon_truncates_events": horizon < steady_state_min,
            "job_count": len(job_order),
            "max_delay_minutes": max_delay,
            "observed_snapshot_minutes": horizon + 1,
            "peak_review_queue_depth": peak_depth,
            "peak_review_queue_intervals": peak_intervals,
            "peak_review_queue_total_minutes": peak_total_minutes,
            "persistent_queued_jobs_at_horizon": last_queue,
            "scenario_steady_state_minute": steady_state_min,
            "total_cascade_only_queue_minutes": total_cascade_only,
            "total_own_cause_queue_minutes": total_own_cause,
            "total_queue_job_minutes": total_queue_job_minutes,
            "transition_count": len(transitions),
            "unconfirmed_or_missing_jobs_auto_cleared": auto_cleared_violations,
        },
        "transitions": transitions,
    }


def _apply_receipt_latency(
    doc: dict[str, Any], *, delta: int, scope: str
) -> tuple[dict[str, Any], int, int]:
    """Return ``(shifted_doc, shifted_handoff_count, max_shifted_receipt)`` without mutating ``doc``."""
    shifted = copy.deepcopy(doc)
    shifted_count = 0
    max_receipt = 0
    for scenario in shifted["scenarios"]:
        for rec in scenario["handoffs"]:
            if rec["evidence_recorded"] is not True:
                continue
            has_explicit_ev = "evidence_minute" in rec
            if scope == LATENCY_SCOPE_DELAYED_ONLY and not has_explicit_ev:
                continue
            base_receipt = (
                int(rec["evidence_minute"])
                if has_explicit_ev
                else int(rec["completed_minute"])
            )
            new_receipt = base_receipt + delta
            if new_receipt > audit.MAX_MINUTE:
                raise ValidationError(
                    f"latency delta +{delta} pushes {scenario['id']}/{rec['job_id']} "
                    f"evidence_minute to {new_receipt} (> {audit.MAX_MINUTE}; "
                    f"pass smaller --latency-deltas or --no-latency-sweep)"
                )
            if delta > 0:
                rec["evidence_minute"] = new_receipt
            shifted_count += 1
            max_receipt = max(max_receipt, new_receipt)
    audit.validate_document(shifted)
    return shifted, shifted_count, max_receipt


def sweep_receipt_latency(
    doc: dict[str, Any],
    *,
    deltas: Sequence[int] = DEFAULT_LATENCY_DELTAS,
    scope: str = LATENCY_SCOPE_ALL_RECORDED,
    horizon: int | None = None,
) -> dict[str, Any]:
    """Sweep additive evidence-receipt latency on a shared horizon via unmodified ``audit.py``."""
    audit.validate_document(doc)
    scope = _validate_latency_scope(scope)
    clean_deltas = _validate_latency_deltas(deltas)
    max_delta = clean_deltas[-1]

    # Validate maximum shift eagerly so out-of-range deltas always fail closed.
    max_shifted_doc, _, _ = _apply_receipt_latency(doc, delta=max_delta, scope=scope)
    if horizon is not None:
        sweep_horizon = _validate_minute(horizon, "horizon")
    else:
        sweep_horizon = max(
            compute_steady_state_minute(doc),
            compute_steady_state_minute(max_shifted_doc),
        )

    # Always compute delta=0 baseline on sweep_horizon for exact extra-minute deltas & invariants.
    base_scenarios = [
        analyze_scenario(
            sc,
            horizon=sweep_horizon,
            _include_transitions=False,
            _include_transitive_dag=False,
        )
        for sc in doc["scenarios"]
    ]
    base_by_id = {item["scenario"]: item for item in base_scenarios}
    base_total_q = sum(item["summary"]["total_queue_job_minutes"] for item in base_scenarios)
    base_total_own = sum(item["summary"]["total_own_cause_queue_minutes"] for item in base_scenarios)
    base_total_cascade = sum(
        item["summary"]["total_cascade_only_queue_minutes"] for item in base_scenarios
    )

    rows: list[dict[str, Any]] = []
    prev_total_q: int | None = None
    prev_peak_max: int | None = None

    for delta in clean_deltas:
        if delta == 0:
            shifted_doc = doc
            _, shifted_count, _ = _apply_receipt_latency(doc, delta=0, scope=scope)
            sc_reports = base_scenarios
        else:
            shifted_doc, shifted_count, _ = _apply_receipt_latency(doc, delta=delta, scope=scope)
            sc_reports = [
                analyze_scenario(
                    sc,
                    horizon=sweep_horizon,
                    _include_transitions=False,
                    _include_transitive_dag=False,
                )
                for sc in shifted_doc["scenarios"]
            ]

        # Count shifted receipts that fall past sweep_horizon.
        past_horizon = 0
        for sc in shifted_doc["scenarios"]:
            for rec in sc["handoffs"]:
                if rec["evidence_recorded"] is True:
                    has_ev = "evidence_minute" in rec
                    if scope == LATENCY_SCOPE_DELAYED_ONLY and not has_ev:
                        continue
                    eff_ev = int(rec["evidence_minute"]) if has_ev else int(rec["completed_minute"])
                    if eff_ev > sweep_horizon:
                        past_horizon += 1

        # Certify fail-closed invariants against delta=0 baseline.
        for rep in sc_reports:
            sc_id = rep["scenario"]
            base_rep = base_by_id[sc_id]
            if (
                rep["cascade_analysis"]["irreversible_order_violation_jobs"]
                != base_rep["cascade_analysis"]["irreversible_order_violation_jobs"]
            ):
                raise ValidationError(
                    f"invariant violated: receipt latency altered irreversible order violations in {sc_id}"
                )
            base_jobs = {j["job_id"]: j for j in base_rep["job_lifecycles"]}
            for j_row in rep["job_lifecycles"]:
                bj = base_jobs[j_row["job_id"]]
                if j_row["completed_minute"] != bj["completed_minute"]:
                    raise ValidationError(
                        f"invariant violated: receipt latency altered completed_minute for {j_row['job_id']}"
                    )
                if j_row["delay_minutes_if_completed"] != bj["delay_minutes_if_completed"]:
                    raise ValidationError(
                        f"invariant violated: receipt latency altered delay_minutes for {j_row['job_id']}"
                    )
                if bj["evidence_recorded_in_log"] is not True:
                    if j_row["evidence_recorded_in_log"] != bj["evidence_recorded_in_log"]:
                        raise ValidationError(
                            f"invariant violated: synthetic evidence fabricated for {j_row['job_id']}"
                        )
                    if j_row["evidence_recorded_at_horizon"] is True:
                        raise ValidationError(
                            f"invariant violated: unconfirmed job gained visible evidence: {j_row['job_id']}"
                        )

        total_q = sum(r["summary"]["total_queue_job_minutes"] for r in sc_reports)
        total_own = sum(r["summary"]["total_own_cause_queue_minutes"] for r in sc_reports)
        total_cascade = sum(r["summary"]["total_cascade_only_queue_minutes"] for r in sc_reports)
        peak_max = max(r["summary"]["peak_review_queue_depth"] for r in sc_reports)
        persistent_total = sum(
            len(r["summary"]["persistent_queued_jobs_at_horizon"]) for r in sc_reports
        )

        if prev_total_q is not None and total_q < prev_total_q:
            raise ValidationError(
                f"invariant violated: non-monotonic queue workload ({total_q} < {prev_total_q})"
            )
        if prev_peak_max is not None and peak_max < prev_peak_max:
            raise ValidationError(
                f"invariant violated: non-monotonic peak queue depth ({peak_max} < {prev_peak_max})"
            )
        prev_total_q = total_q
        prev_peak_max = peak_max

        extra_q = total_q - base_total_q
        extra_own = total_own - base_total_own
        extra_cascade = total_cascade - base_total_cascade
        actually_shifted = shifted_count if delta > 0 else 0
        denom = actually_shifted * delta
        net_per_shifted = round(extra_q / denom, 4) if denom > 0 else None

        rows.append(
            {
                "delta_minutes": delta,
                "eligible_handoff_count": shifted_count,
                "extra_cascade_only_queue_minutes_vs_baseline": extra_cascade,
                "extra_own_cause_queue_minutes_vs_baseline": extra_own,
                "extra_queue_job_minutes_vs_baseline": extra_q,
                "net_queue_minutes_per_shifted_handoff_minute": net_per_shifted,
                "peak_review_queue_depth_max": peak_max,
                "persistent_queued_count_at_horizon": persistent_total,
                "receipts_past_horizon_count": past_horizon,
                "scenarios": [
                    {
                        "extra_queue_job_minutes_vs_baseline": (
                            r["summary"]["total_queue_job_minutes"]
                            - base_by_id[r["scenario"]]["summary"]["total_queue_job_minutes"]
                        ),
                        "peak_review_queue_depth": r["summary"]["peak_review_queue_depth"],
                        "persistent_queued_jobs_at_horizon": list(
                            r["summary"]["persistent_queued_jobs_at_horizon"]
                        ),
                        "scenario": r["scenario"],
                        "total_cascade_only_queue_minutes": r["summary"][
                            "total_cascade_only_queue_minutes"
                        ],
                        "total_queue_job_minutes": r["summary"]["total_queue_job_minutes"],
                    }
                    for r in sc_reports
                ],
                "shifted_handoff_count": actually_shifted,
                "total_cascade_only_queue_minutes": total_cascade,
                "total_own_cause_queue_minutes": total_own,
                "total_queue_job_minutes": total_q,
            }
        )

    return {
        "baseline_total_cascade_only_queue_minutes_at_sweep_horizon": base_total_cascade,
        "baseline_total_own_cause_queue_minutes_at_sweep_horizon": base_total_own,
        "baseline_total_queue_job_minutes_at_sweep_horizon": base_total_q,
        "deltas_minutes": list(clean_deltas),
        "invariants_verified": {
            "completion_and_delay_invariant": True,
            "monotonic_queue_workload": True,
            "order_violation_irreversible": True,
            "unconfirmed_never_fabricated": True,
        },
        "rows": rows,
        "scope": scope,
        "sweep_horizon_minute": sweep_horizon,
        "sweep_observed_snapshot_minutes": sweep_horizon + 1,
    }


def analyze_document(
    doc: dict[str, Any],
    *,
    input_name: str,
    input_sha256: str,
    input_bytes: int,
    horizon: int | None = None,
    include_latency_sweep: bool = True,
    latency_deltas: Sequence[int] = DEFAULT_LATENCY_DELTAS,
    latency_scope: str = LATENCY_SCOPE_ALL_RECORDED,
    max_output_bytes: int | None = None,
) -> dict[str, Any]:
    """Analyze a validated ``synthetic-aerial-handoffs/1`` document deterministically."""
    audit.validate_document(doc)
    input_name = _validate_input_name(input_name)
    input_sha256 = _validate_sha256_hex(input_sha256, "input_sha256")
    if type(input_bytes) is not int or input_bytes < 0:
        raise UsageError("input_bytes must be a non-negative integer")
    if max_output_bytes is not None and (type(max_output_bytes) is not int or max_output_bytes < 0):
        raise UsageError("max_output_bytes must be a non-negative integer")
    clean_deltas = _validate_latency_deltas(latency_deltas)
    clean_scope = _validate_latency_scope(latency_scope)
    doc_steady = compute_steady_state_minute(doc)
    eff_horizon = doc_steady if horizon is None else _validate_minute(horizon, "horizon")

    scenario_reports = [
        analyze_scenario(sc, horizon=eff_horizon, _max_output_bytes=max_output_bytes)
        for sc in doc["scenarios"]
    ]
    sweep = (
        sweep_receipt_latency(
            doc,
            deltas=clean_deltas,
            scope=clean_scope,
            horizon=horizon,
        )
        if include_latency_sweep
        else None
    )

    doc_summary = {
        "cascade_only_job_count": sum(
            len(r["cascade_analysis"]["cascade_only_jobs"]) for r in scenario_reports
        ),
        "irreversible_order_violation_job_count": sum(
            len(r["cascade_analysis"]["irreversible_order_violation_jobs"])
            for r in scenario_reports
        ),
        "peak_review_queue_depth_max": max(
            r["summary"]["peak_review_queue_depth"] for r in scenario_reports
        ),
        "persistent_queued_job_count_at_horizon": sum(
            len(r["summary"]["persistent_queued_jobs_at_horizon"]) for r in scenario_reports
        ),
        "scenario_count": len(scenario_reports),
        "total_cascade_only_queue_minutes": sum(
            r["summary"]["total_cascade_only_queue_minutes"] for r in scenario_reports
        ),
        "total_jobs": sum(r["summary"]["job_count"] for r in scenario_reports),
        "total_own_cause_queue_minutes": sum(
            r["summary"]["total_own_cause_queue_minutes"] for r in scenario_reports
        ),
        "total_queue_job_minutes": sum(
            r["summary"]["total_queue_job_minutes"] for r in scenario_reports
        ),
        "total_transitions": sum(r["summary"]["transition_count"] for r in scenario_reports),
    }

    report: dict[str, Any] = {
        "audit_module_ref": "audit.py",
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "counting_convention": COUNTING_CONVENTION,
        "document_steady_state_minute": doc_steady,
        "document_summary": doc_summary,
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": _generator_sha256(),
            "version": GENERATOR_VERSION,
        },
        "horizon_minute": eff_horizon,
        "horizon_truncates_events": eff_horizon < doc_steady,
        "input": {
            "bytes": input_bytes,
            "name": input_name,
            "sha256": input_sha256,
        },
        "notes": list(NOTES),
        "observed_snapshot_minutes": eff_horizon + 1,
        "receipt_latency_sweep": sweep,
        "scenarios": scenario_reports,
        "schema": LIFECYCLE_SCHEMA,
        **FAIL_CLOSED_FLAGS,
    }
    return report


def verify_brute_force_parity(doc: dict[str, Any], report: dict[str, Any]) -> list[str]:
    """Cross-check an event-driven lifecycle report against minute-by-minute ``audit.py``."""
    errors: list[str] = []
    horizon = report.get("horizon_minute")
    if type(horizon) is not int or not 0 <= horizon <= audit.MAX_MINUTE:
        return [f"invalid horizon_minute in lifecycle report: {horizon!r}"]
    if report.get("observed_snapshot_minutes") != horizon + 1:
        errors.append(
            f"observed_snapshot_minutes {report.get('observed_snapshot_minutes')!r} != {horizon + 1}"
        )

    rep_scenarios = report.get("scenarios", [])
    doc_sc_ids = [str(sc["id"]) for sc in doc["scenarios"]]
    rep_sc_ids = [str(item.get("scenario")) for item in rep_scenarios]
    if rep_sc_ids != doc_sc_ids:
        errors.append(f"scenario list mismatch: report={rep_sc_ids} != doc={doc_sc_ids}")
    sc_reports = {item["scenario"]: item for item in rep_scenarios}

    bf_doc_steady = 0
    bf_doc_total_q = 0
    bf_doc_total_own = 0
    bf_doc_total_cascade = 0
    bf_doc_peak_max = 0
    bf_doc_persistent = 0
    bf_doc_cascade_only_jobs = 0
    bf_doc_irreversible_jobs = 0
    bf_doc_total_jobs = 0
    bf_doc_total_transitions = 0

    for sc in doc["scenarios"]:
        sc_id = str(sc["id"])
        rep = sc_reports.get(sc_id)
        if rep is None:
            errors.append(f"{sc_id}: missing from lifecycle report")
            continue

        # Verify exact earliest steady-state minute against audit.audit(as_of=MAX_MINUTE).
        bf_sc_steady = compute_scenario_steady_state_minute(sc)
        bf_doc_steady = max(bf_doc_steady, bf_sc_steady)
        snap_max = audit.audit(sc, as_of=audit.MAX_MINUTE)
        snap_steady = audit.audit(sc, as_of=bf_sc_steady)
        if snap_steady != snap_max:
            errors.append(
                f"{sc_id}: steady_state_minute {bf_sc_steady} does not match as_of={audit.MAX_MINUTE}"
            )
        if bf_sc_steady > 0 and audit.audit(sc, as_of=bf_sc_steady - 1) == snap_steady:
            errors.append(
                f"{sc_id}: steady_state_minute {bf_sc_steady} is not earliest (matches {bf_sc_steady - 1})"
            )

        job_ids = [str(j["id"]) for j in sc["jobs"]]
        bf_doc_total_jobs += len(job_ids)
        bf_queued = {jid: 0 for jid in job_ids}
        bf_queued_minutes: dict[str, list[int]] = {jid: [] for jid in job_ids}
        bf_own = {jid: 0 for jid in job_ids}
        bf_cascade = {jid: 0 for jid in job_ids}
        bf_reasons = {jid: {r: 0 for r in DWELL_REASONS} for jid in job_ids}
        bf_edge_minutes = {jid: 0 for jid in job_ids}
        bf_cascade_edge_minutes = {jid: 0 for jid in job_ids}
        bf_affected_downstream: dict[str, set[str]] = {jid: set() for jid in job_ids}
        bf_reasons_caused: dict[str, set[str]] = {jid: set() for jid in job_ids}
        bf_entry_count = {jid: 0 for jid in job_ids}
        bf_clear_count = {jid: 0 for jid in job_ids}
        bf_first_queued: dict[str, int | None] = {jid: None for jid in job_ids}
        bf_final_cleared: dict[str, int | None] = {jid: None for jid in job_ids}
        bf_was_queued = {jid: False for jid in job_ids}

        bf_total_q = 0
        bf_peak = 0
        bf_depths: list[int] = []
        bf_transition_minutes: list[int] = []
        bf_prev_fp: Any = None
        bf_prev_queue: list[str] = []
        bf_prev_job_state: dict[str, tuple[str, bool | None, int | None]] = {}
        bf_last_snap: dict[str, Any] | None = None

        # Build step-function lookup from transitions.
        transitions = rep.get("transitions", [])
        if not transitions or transitions[0].get("minute") != 0:
            errors.append(f"{sc_id}: transitions must be nonempty and begin at minute 0")
            continue
        tr_idx = 0

        for t in range(0, horizon + 1):
            snap = audit.audit(sc, as_of=t)
            bf_last_snap = snap
            snap_fp = _snapshot_fingerprint(snap)

            while tr_idx + 1 < len(transitions) and transitions[tr_idx + 1]["minute"] <= t:
                tr_idx += 1
            active_tr = transitions[tr_idx]

            if bf_prev_fp is None or snap_fp != bf_prev_fp:
                bf_transition_minutes.append(t)
                expected_q_changes = (
                    {"cleared": [], "entered": list(snap["review_queue"]), "still_queued": []}
                    if bf_prev_fp is None
                    else audit.review_queue_changes(bf_prev_queue, snap["review_queue"])
                )
                expected_changed: list[dict[str, Any]] = []
                for j_row in snap["jobs"]:
                    jid = str(j_row["job_id"])
                    curr_state = (
                        str(j_row["status"]),
                        j_row["evidence_recorded"],
                        j_row.get("evidence_minute"),
                    )
                    prior_state = bf_prev_job_state.get(jid)
                    if bf_prev_fp is None or prior_state != curr_state:
                        ch: dict[str, Any] = {
                            "evidence_recorded": j_row["evidence_recorded"],
                            "from_status": prior_state[0] if prior_state is not None else None,
                            "job_id": jid,
                            "to_status": str(j_row["status"]),
                        }
                        if "evidence_minute" in j_row:
                            ch["evidence_minute"] = j_row["evidence_minute"]
                        expected_changed.append(ch)
                if active_tr.get("minute") != t:
                    errors.append(f"{sc_id}@m={t}: missing transition record")
                    break
                if active_tr.get("review_queue_changes") != expected_q_changes:
                    errors.append(f"{sc_id}@m={t}: transition review_queue_changes mismatch")
                    break
                if active_tr.get("review_queue_depth") != len(snap["review_queue"]):
                    errors.append(f"{sc_id}@m={t}: transition review_queue_depth mismatch")
                    break
                if active_tr.get("changed_jobs") != expected_changed:
                    errors.append(f"{sc_id}@m={t}: transition changed_jobs mismatch")
                    break
                bf_prev_fp = snap_fp
                bf_prev_queue = list(snap["review_queue"])
                bf_prev_job_state = {
                    str(j["job_id"]): (
                        str(j["status"]),
                        j["evidence_recorded"],
                        j.get("evidence_minute"),
                    )
                    for j in snap["jobs"]
                }

            if active_tr["review_queue"] != snap["review_queue"]:
                errors.append(
                    f"{sc_id}@m={t}: transition queue {active_tr['review_queue']} "
                    f"!= brute-force {snap['review_queue']}"
                )
                break
            if active_tr["dependency_issues"] != snap.get("dependency_issues", []):
                errors.append(f"{sc_id}@m={t}: transition dependency_issues mismatch")
                break
            if active_tr["summary"] != snap["summary"]:
                errors.append(f"{sc_id}@m={t}: transition summary mismatch")
                break

            q_set = set(snap["review_queue"])
            depth_now = len(q_set)
            bf_depths.append(depth_now)
            bf_total_q += depth_now
            if depth_now > bf_peak:
                bf_peak = depth_now

            issues_by_job: dict[str, list[dict[str, Any]]] = {}
            for iss in snap.get("dependency_issues", []):
                issues_by_job.setdefault(str(iss["job_id"]), []).append(iss)
            jobs_by_id = {str(j["job_id"]): j for j in snap["jobs"]}

            for jid in job_ids:
                now_q = jid in q_set
                if now_q and not bf_was_queued[jid]:
                    bf_entry_count[jid] += 1
                    if bf_first_queued[jid] is None:
                        bf_first_queued[jid] = t
                    bf_final_cleared[jid] = None
                elif not now_q and bf_was_queued[jid]:
                    bf_clear_count[jid] += 1
                    bf_final_cleared[jid] = t
                bf_was_queued[jid] = now_q

                if not now_q:
                    continue
                bf_queued[jid] += 1
                bf_queued_minutes[jid].append(t)
                st = str(jobs_by_id[jid]["status"])
                has_own = st in ("overdue", "unconfirmed")
                if has_own:
                    bf_own[jid] += 1
                    bf_reasons[jid][st] += 1
                else:
                    bf_cascade[jid] += 1
                j_iss = issues_by_job.get(jid, [])
                for reason in {str(i["reason"]) for i in j_iss}:
                    bf_reasons[jid][reason] += 1
                for iss in j_iss:
                    pre = str(iss["prerequisite_id"])
                    bf_edge_minutes[pre] += 1
                    if not has_own:
                        bf_cascade_edge_minutes[pre] += 1
                    bf_affected_downstream[pre].add(jid)
                    bf_reasons_caused[pre].add(str(iss["reason"]))

        assert bf_last_snap is not None
        bf_last_jobs = {str(j["job_id"]): j for j in bf_last_snap["jobs"]}
        bf_last_queue = list(bf_last_snap["review_queue"])
        bf_last_queue_set = set(bf_last_queue)

        reported_tr_minutes = [int(tr["minute"]) for tr in transitions]
        if reported_tr_minutes != bf_transition_minutes:
            errors.append(
                f"{sc_id}: transition minutes {reported_tr_minutes} != brute-force {bf_transition_minutes}"
            )

        bf_total_own = sum(bf_own.values())
        bf_total_cascade = sum(bf_cascade.values())
        summary = rep["summary"]
        if summary["scenario_steady_state_minute"] != bf_sc_steady:
            errors.append(
                f"{sc_id}: scenario_steady_state_minute {summary['scenario_steady_state_minute']} != {bf_sc_steady}"
            )
        if summary["horizon_truncates_events"] is not (horizon < bf_sc_steady):
            errors.append(f"{sc_id}: horizon_truncates_events mismatch")
        if summary["total_queue_job_minutes"] != bf_total_q:
            errors.append(
                f"{sc_id}: total_queue_job_minutes {summary['total_queue_job_minutes']} != {bf_total_q}"
            )
        if summary["total_own_cause_queue_minutes"] != bf_total_own:
            errors.append(f"{sc_id}: total_own_cause_queue_minutes mismatch")
        if summary["total_cascade_only_queue_minutes"] != bf_total_cascade:
            errors.append(f"{sc_id}: total_cascade_only_queue_minutes mismatch")
        if summary["peak_review_queue_depth"] != bf_peak:
            errors.append(
                f"{sc_id}: peak_review_queue_depth {summary['peak_review_queue_depth']} != {bf_peak}"
            )
        bf_peak_minutes = sum(1 for d in bf_depths if bf_peak > 0 and d == bf_peak)
        if summary["peak_review_queue_total_minutes"] != bf_peak_minutes:
            errors.append(
                f"{sc_id}: peak_review_queue_total_minutes "
                f"{summary['peak_review_queue_total_minutes']} != {bf_peak_minutes}"
            )
        bf_peak_intervals = _merge_inclusive_intervals(
            [(m, m) for m, d in enumerate(bf_depths) if bf_peak > 0 and d == bf_peak]
        )
        if summary["peak_review_queue_intervals"] != bf_peak_intervals:
            errors.append(f"{sc_id}: peak_review_queue_intervals mismatch")
        if summary["persistent_queued_jobs_at_horizon"] != bf_last_queue:
            errors.append(f"{sc_id}: persistent_queued_jobs_at_horizon mismatch")
        if summary["ever_queued_job_count"] != sum(1 for jid in job_ids if bf_queued[jid] > 0):
            errors.append(f"{sc_id}: ever_queued_job_count mismatch")
        if summary["cleared_before_or_at_horizon_count"] != sum(
            1 for jid in job_ids if bf_queued[jid] > 0 and jid not in bf_last_queue_set
        ):
            errors.append(f"{sc_id}: cleared_before_or_at_horizon_count mismatch")
        if summary["transition_count"] != len(bf_transition_minutes):
            errors.append(f"{sc_id}: transition_count mismatch")

        bf_cascade_only_jobs = sorted(jid for jid in job_ids if bf_cascade[jid] > 0)
        bf_irreversible_jobs = sorted(
            jid for jid in job_ids if bf_reasons[jid]["handoff_before_prerequisite"] > 0
        )
        bf_recoverable_jobs = sorted(
            jid
            for jid in job_ids
            if (
                bf_reasons[jid]["missing_prerequisite_handoff"] > 0
                or bf_reasons[jid]["unconfirmed_prerequisite"] > 0
            )
        )
        bf_root_causes = [
            {
                "affected_downstream_jobs": sorted(bf_affected_downstream[jid]),
                "downstream_cascade_only_edge_minutes": bf_cascade_edge_minutes[jid],
                "downstream_edge_issue_minutes": bf_edge_minutes[jid],
                "prerequisite_id": jid,
                "reasons_caused": sorted(bf_reasons_caused[jid]),
            }
            for jid in job_ids
            if bf_edge_minutes[jid] > 0
        ]
        bf_root_causes.sort(
            key=lambda item: (-int(item["downstream_edge_issue_minutes"]), str(item["prerequisite_id"]))
        )
        ca = rep["cascade_analysis"]
        if ca["cascade_only_jobs"] != bf_cascade_only_jobs:
            errors.append(f"{sc_id}: cascade_only_jobs mismatch")
        if ca["irreversible_order_violation_jobs"] != bf_irreversible_jobs:
            errors.append(f"{sc_id}: irreversible_order_violation_jobs mismatch")
        if ca["recoverable_prerequisite_issue_jobs"] != bf_recoverable_jobs:
            errors.append(f"{sc_id}: recoverable_prerequisite_issue_jobs mismatch")
        if ca["root_cause_prerequisites"] != bf_root_causes:
            errors.append(f"{sc_id}: root_cause_prerequisites mismatch")
        if ca["total_cascade_only_queue_minutes"] != bf_total_cascade:
            errors.append(f"{sc_id}: cascade_analysis.total_cascade_only_queue_minutes mismatch")

        if [j["job_id"] for j in rep["job_lifecycles"]] != job_ids:
            errors.append(f"{sc_id}: job_lifecycles job_id order mismatch")
        for j_row in rep["job_lifecycles"]:
            jid = j_row["job_id"]
            if j_row["queued_minutes"] != bf_queued[jid]:
                errors.append(f"{sc_id}/{jid}: queued_minutes mismatch")
            bf_j_intervals = _merge_inclusive_intervals([(m, m) for m in bf_queued_minutes[jid]])
            if j_row["queued_intervals"] != bf_j_intervals:
                errors.append(f"{sc_id}/{jid}: queued_intervals mismatch")
            if j_row["own_cause_queued_minutes"] != bf_own[jid]:
                errors.append(f"{sc_id}/{jid}: own_cause_queued_minutes mismatch")
            if j_row["cascade_only_queued_minutes"] != bf_cascade[jid]:
                errors.append(f"{sc_id}/{jid}: cascade_only_queued_minutes mismatch")
            if j_row["dwell_by_reason"] != bf_reasons[jid]:
                errors.append(f"{sc_id}/{jid}: dwell_by_reason mismatch")
            if j_row["downstream_edge_issue_minutes"] != bf_edge_minutes[jid]:
                errors.append(f"{sc_id}/{jid}: downstream_edge_issue_minutes mismatch")
            if j_row["downstream_cascade_only_edge_minutes"] != bf_cascade_edge_minutes[jid]:
                errors.append(f"{sc_id}/{jid}: downstream_cascade_only_edge_minutes mismatch")
            if j_row["affected_downstream_jobs"] != sorted(bf_affected_downstream[jid]):
                errors.append(f"{sc_id}/{jid}: affected_downstream_jobs mismatch")
            if j_row["first_queued_minute"] != bf_first_queued[jid]:
                errors.append(f"{sc_id}/{jid}: first_queued_minute mismatch")
            if j_row["final_cleared_minute"] != bf_final_cleared[jid]:
                errors.append(f"{sc_id}/{jid}: final_cleared_minute mismatch")
            if j_row["queue_entry_count"] != bf_entry_count[jid]:
                errors.append(f"{sc_id}/{jid}: queue_entry_count mismatch")
            if j_row["queue_clear_count"] != bf_clear_count[jid]:
                errors.append(f"{sc_id}/{jid}: queue_clear_count mismatch")
            if j_row["remains_queued_at_horizon"] is not (jid in bf_last_queue_set):
                errors.append(f"{sc_id}/{jid}: remains_queued_at_horizon mismatch")
            if j_row["status_at_horizon"] != str(bf_last_jobs[jid]["status"]):
                errors.append(f"{sc_id}/{jid}: status_at_horizon mismatch")
            if j_row["evidence_recorded_at_horizon"] != bf_last_jobs[jid]["evidence_recorded"]:
                errors.append(f"{sc_id}/{jid}: evidence_recorded_at_horizon mismatch")
            if j_row["has_irreversible_order_violation"] is not (
                bf_reasons[jid]["handoff_before_prerequisite"] > 0
            ):
                errors.append(f"{sc_id}/{jid}: has_irreversible_order_violation mismatch")

        bf_doc_total_q += bf_total_q
        bf_doc_total_own += bf_total_own
        bf_doc_total_cascade += bf_total_cascade
        bf_doc_peak_max = max(bf_doc_peak_max, bf_peak)
        bf_doc_persistent += len(bf_last_queue)
        bf_doc_cascade_only_jobs += len(bf_cascade_only_jobs)
        bf_doc_irreversible_jobs += len(bf_irreversible_jobs)
        bf_doc_total_transitions += len(bf_transition_minutes)

    if report.get("document_steady_state_minute") != bf_doc_steady:
        errors.append(
            f"document_steady_state_minute {report.get('document_steady_state_minute')} != {bf_doc_steady}"
        )
    if report.get("horizon_truncates_events") is not (horizon < bf_doc_steady):
        errors.append("document horizon_truncates_events mismatch")
    ds = report.get("document_summary", {})
    expected_ds = {
        "cascade_only_job_count": bf_doc_cascade_only_jobs,
        "irreversible_order_violation_job_count": bf_doc_irreversible_jobs,
        "peak_review_queue_depth_max": bf_doc_peak_max,
        "persistent_queued_job_count_at_horizon": bf_doc_persistent,
        "scenario_count": len(doc["scenarios"]),
        "total_cascade_only_queue_minutes": bf_doc_total_cascade,
        "total_jobs": bf_doc_total_jobs,
        "total_own_cause_queue_minutes": bf_doc_total_own,
        "total_queue_job_minutes": bf_doc_total_q,
        "total_transitions": bf_doc_total_transitions,
    }
    if ds != expected_ds:
        errors.append(f"document_summary mismatch: {ds} != {expected_ds}")
    return errors


def run_strict_audit_file(
    path: Path | str,
    *,
    as_of: int | None = None,
    compare_from: int | None = None,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Front frozen :mod:`audit` with :mod:`strict_inputs` for any handoff log."""
    if compare_from is not None:
        if as_of is None:
            raise UsageError("--compare-from requires --as-of")
        compare_from = _validate_minute(compare_from, "compare_from")
    if as_of is not None:
        as_of = _validate_minute(as_of, "as_of")
    if compare_from is not None and as_of is not None and compare_from > as_of:
        raise UsageError("--compare-from must be at or before --as-of")

    doc, raw, digest = read_handoffs_file(path, expected_sha256=expected_sha256)
    audits = audit.audit_document(doc, as_of=as_of)
    if compare_from is not None:
        for scenario, current in zip(doc["scenarios"], audits):
            earlier_queue = audit.audit(scenario, as_of=compare_from)["review_queue"]
            current["review_queue_changes"] = audit.review_queue_changes(
                earlier_queue, current["review_queue"]
            )

    report: dict[str, Any] = {
        "audit_module_ref": "audit.py",
        "audits": audits,
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "data_kind": "synthetic",
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": _generator_sha256(),
            "version": GENERATOR_VERSION,
        },
        "input": {
            "bytes": len(raw),
            "name": _validate_input_name(Path(os.fspath(path)).name),
            "sha256": digest,
        },
        "schema": STRICT_AUDIT_SCHEMA,
        **FAIL_CLOSED_FLAGS,
    }
    if as_of is not None:
        report["as_of_minute"] = as_of
    if compare_from is not None:
        report["compare_from_minute"] = compare_from
    return report


def _check_canonical_fixture_expectations(
    rel_path: str,
    report: dict[str, Any],
    delayed_only_sweep: dict[str, Any],
    errors: list[str],
) -> None:
    """Assert concrete domain invariants for each of the 4 canonical fixtures."""
    by_sc = {item["scenario"]: item for item in report["scenarios"]}

    if rel_path == "handoffs.json":
        if report["horizon_minute"] != 58 or report["document_summary"]["total_queue_job_minutes"] != 30:
            errors.append("handoffs.json: expected exact steady-state horizon=58 and total_queue=30")
        ci = by_sc["construction-imagery"]
        lm = by_sc["last-mile-delivery"]
        ci_jobs = {j["job_id"]: j for j in ci["job_lifecycles"]}
        lm_jobs = {j["job_id"]: j for j in lm["job_lifecycles"]}
        if ci_jobs["bw-009-stockpile-photos"]["dwell_by_reason"]["overdue"] != 3:
            errors.append("handoffs.json: expected bw-009 overdue dwell == 3 minutes")
        if not ci_jobs["bw-016-restoration-photos"]["remains_queued_at_horizon"]:
            errors.append("handoffs.json: bw-016-restoration-photos must remain queued")
        if lm_jobs["parcel-02"]["dwell_by_reason"]["overdue"] != 4:
            errors.append("handoffs.json: expected parcel-02 overdue dwell == 4 minutes")
        if not lm_jobs["parcel-03"]["remains_queued_at_horizon"]:
            errors.append("handoffs.json: parcel-03 must remain queued")

    elif rel_path == "handoffs-with-dependencies.json":
        if (
            report["horizon_minute"] != 55
            or report["document_summary"]["total_queue_job_minutes"] != 24
            or report["document_summary"]["total_cascade_only_queue_minutes"] != 11
        ):
            errors.append(
                "handoffs-with-dependencies.json: expected exact steady-state horizon=55, total=24, cascade=11"
            )
        ci = by_sc["construction-imagery"]
        lm = by_sc["last-mile-delivery"]
        if ci["cascade_analysis"]["irreversible_order_violation_jobs"] != [
            "bw-016-restoration-photos"
        ]:
            errors.append(
                "handoffs-with-dependencies.json: expected bw-016 irreversible order violation"
            )
        if lm["cascade_analysis"]["cascade_only_jobs"] != ["parcel-03"]:
            errors.append("handoffs-with-dependencies.json: expected parcel-03 cascade-only")
        lm_roots = {
            r["prerequisite_id"]: r for r in lm["cascade_analysis"]["root_cause_prerequisites"]
        }
        if "parcel-02" not in lm_roots or lm_roots["parcel-02"]["affected_downstream_jobs"] != [
            "parcel-03"
        ]:
            errors.append(
                "handoffs-with-dependencies.json: expected parcel-02 root cause for parcel-03"
            )

    elif rel_path == "handoffs-with-delayed-evidence.json":
        if report["horizon_minute"] != 42 or report["document_summary"]["total_queue_job_minutes"] != 21:
            errors.append(
                "handoffs-with-delayed-evidence.json: expected exact steady-state horizon=42 and total_queue=21"
            )
        pr = by_sc["parcel-receipts"]
        pr_jobs = {j["job_id"]: j for j in pr["job_lifecycles"]}
        if pr_jobs["depot-transfer"]["queued_minutes"] != 14:
            errors.append("handoffs-with-delayed-evidence.json: expected depot-transfer dwell == 14")
        if pr_jobs["recipient-delivery"]["cascade_only_queued_minutes"] != 7:
            errors.append(
                "handoffs-with-delayed-evidence.json: expected recipient-delivery cascade dwell == 7"
            )
        if pr["summary"]["persistent_queued_jobs_at_horizon"] != []:
            errors.append(
                "handoffs-with-delayed-evidence.json: both jobs must clear at minute 42"
            )
        # In delayed_only scope, every +delta on depot-transfer produces exact 2.0 net queue-min/shifted-min.
        for row in delayed_only_sweep["rows"]:
            if row["delta_minutes"] > 0 and row["net_queue_minutes_per_shifted_handoff_minute"] != 2.0:
                errors.append(
                    f"handoffs-with-delayed-evidence.json: expected 2.0 net queue-min/shifted-min at "
                    f"+{row['delta_minutes']}m, got {row['net_queue_minutes_per_shifted_handoff_minute']}"
                )

    elif rel_path == "examples/multi-job-retrieval-handoffs.json":
        if report["horizon_minute"] != 31 or report["document_summary"]["total_queue_job_minutes"] != 64:
            errors.append(
                "multi-job-retrieval-handoffs.json: expected exact steady-state horizon=31 and total_queue=64"
            )
        rb = by_sc["retrieval-batch-01"]
        if rb["summary"]["peak_review_queue_depth"] != 4:
            errors.append("multi-job-retrieval-handoffs.json: expected peak depth == 4")
        if len(rb["summary"]["persistent_queued_jobs_at_horizon"]) != 4:
            errors.append("multi-job-retrieval-handoffs.json: all 4 jobs must stay queued")
        sweep = report["receipt_latency_sweep"]
        if any(row["shifted_handoff_count"] != 0 for row in sweep["rows"]):
            errors.append(
                "multi-job-retrieval-handoffs.json: unconfirmed handoffs must never be shifted"
            )


def evaluate_check(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Run deterministic self-verification across pinned ``audit.py`` and all 4 handoff fixtures."""
    resolved_root = _resolve_repo_root(repo_root)
    anchored = resolved_root == REPO_ROOT.resolve()
    checks: dict[str, str] = {key: CHECK_NOT_EVALUATED for key in CHECK_KEYS}
    errors: list[str] = []

    unsafe_io = False
    saw_unsafe_file_io = False
    saw_symlink_parent = False
    evaluated_any_read = False

    gen_sha, gen_err_kind = _generator_sha256_with_kind()
    if gen_sha is None:
        saw_unsafe_file_io = True
        unsafe_io = True
        if gen_err_kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 1. Verify pinned audit.py and all 4 canonical fixtures.
    pin_failures = 0
    pins_verified = 0
    audit_rel, audit_bytes, audit_sha = PINNED_AUDIT_MODULE
    evaluated_any_read = True
    try:
        raw_audit = strict_inputs.read_regular_file(
            resolved_root / audit_rel,
            max_bytes=strict_inputs.MAX_PIN_BYTES,
            label=audit_rel,
        )
    except strict_inputs.StrictInputError as exc:
        pin_failures += 1
        errors.append(f"pinned module {audit_rel}: {_redact_host_paths(exc.reason, resolved_root)}")
        if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        if exc.kind in UNSAFE_READ_KINDS:
            saw_unsafe_file_io = True
            unsafe_io = True
    else:
        actual_sha = hashlib.sha256(raw_audit).hexdigest()
        if len(raw_audit) != audit_bytes or actual_sha != audit_sha:
            pin_failures += 1
            errors.append(
                f"pinned module drift in {audit_rel}: expected {audit_bytes} bytes "
                f"({audit_sha[:12]}), got {len(raw_audit)} bytes ({actual_sha[:12]})"
            )
        else:
            pins_verified += 1

    loaded_fixtures: list[tuple[str, dict[str, Any], bytes, str]] = []
    for rel_path, expected_bytes, expected_sha in CANONICAL_FIXTURE_PINS:
        evaluated_any_read = True
        try:
            raw = strict_inputs.read_regular_file(
                resolved_root / rel_path,
                max_bytes=MAX_INPUT_BYTES,
                label=rel_path,
            )
        except strict_inputs.StrictInputError as exc:
            pin_failures += 1
            errors.append(
                f"canonical fixture {rel_path}: {_redact_host_paths(exc.reason, resolved_root)}"
            )
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                saw_symlink_parent = True
            if exc.kind in UNSAFE_READ_KINDS:
                saw_unsafe_file_io = True
                unsafe_io = True
            continue
        actual_sha = hashlib.sha256(raw).hexdigest()
        if len(raw) != expected_bytes or actual_sha != expected_sha:
            pin_failures += 1
            errors.append(
                f"canonical fixture drift in {rel_path}: expected {expected_bytes} bytes "
                f"({expected_sha[:12]}), got {len(raw)} bytes ({actual_sha[:12]})"
            )
            continue
        try:
            parsed = strict_inputs.parse_strict_json(raw, rel_path, max_bytes=MAX_INPUT_BYTES)
            audit.validate_document(parsed)
        except (strict_inputs.StrictInputError, ValueError, KeyError, TypeError) as exc:
            pin_failures += 1
            errors.append(f"canonical fixture {rel_path}: {exc}")
            continue
        pins_verified += 1
        loaded_fixtures.append((rel_path, parsed, raw, actual_sha))

    checks["pinned_inputs"] = CHECK_PASS if pin_failures == 0 else CHECK_FAIL

    # 2. Run lifecycle analysis, brute-force parity, latency sweeps, determinism, and safety checks.
    fixture_summaries: list[dict[str, Any]] = []
    parity_failures = 0
    sweep_failures = 0
    determinism_failures = 0
    safety_failures = 0

    if loaded_fixtures:
        for rel_path, parsed, raw, digest in loaded_fixtures:
            snapshot_before = copy.deepcopy(parsed)
            try:
                rep1 = analyze_document(
                    parsed,
                    input_name=rel_path,
                    input_sha256=digest,
                    input_bytes=len(raw),
                )
                rep2 = analyze_document(
                    parsed,
                    input_name=rel_path,
                    input_sha256=digest,
                    input_bytes=len(raw),
                )
                delayed_sweep = sweep_receipt_latency(
                    parsed,
                    deltas=DEFAULT_LATENCY_DELTAS,
                    scope=LATENCY_SCOPE_DELAYED_ONLY,
                )
            except (UsageError, ValidationError, ValueError) as exc:
                sweep_failures += 1
                errors.append(f"{rel_path}: lifecycle analysis failed: {exc}")
                continue

            if parsed != snapshot_before:
                safety_failures += 1
                errors.append(f"{rel_path}: analyzer mutated input document in memory")

            bytes1 = canonical_json_bytes(rep1)
            bytes2 = canonical_json_bytes(rep2)
            if bytes1 != bytes2:
                determinism_failures += 1
                errors.append(f"{rel_path}: non-deterministic lifecycle serialization")

            leak = _find_host_path_leak(bytes1.decode("utf-8"))
            if leak is not None:
                safety_failures += 1
                errors.append(f"{rel_path}: {leak} leaked into lifecycle report")

            for flag, expected in FAIL_CLOSED_FLAGS.items():
                if rep1.get(flag) is not expected:
                    safety_failures += 1
                    errors.append(f"{rel_path}: fail-closed flag {flag} violated")
            if rep1.get("authorizes") != [] or rep1.get("bg_gates_status") != "BG-001..015 UNRESOLVED":
                safety_failures += 1
                errors.append(f"{rel_path}: non-authorization boundary violated")

            bf_errors = verify_brute_force_parity(parsed, rep1)
            if bf_errors:
                parity_failures += len(bf_errors)
                errors.extend(f"{rel_path}: {msg}" for msg in bf_errors)

            expect_errors: list[str] = []
            _check_canonical_fixture_expectations(rel_path, rep1, delayed_sweep, expect_errors)
            if expect_errors:
                sweep_failures += len(expect_errors)
                errors.extend(expect_errors)

            fixture_summaries.append(
                {
                    "horizon_minute": rep1["horizon_minute"],
                    "path": rel_path,
                    "peak_review_queue_depth_max": rep1["document_summary"][
                        "peak_review_queue_depth_max"
                    ],
                    "persistent_queued_job_count_at_horizon": rep1["document_summary"][
                        "persistent_queued_job_count_at_horizon"
                    ],
                    "report_sha256": hashlib.sha256(bytes1).hexdigest(),
                    "sha256": digest,
                    "total_cascade_only_queue_minutes": rep1["document_summary"][
                        "total_cascade_only_queue_minutes"
                    ],
                    "total_queue_job_minutes": rep1["document_summary"][
                        "total_queue_job_minutes"
                    ],
                }
            )

        # Also verify strict-audit parity across all 4 canonical fixtures and brute-force parity on shifted sweeps.
        strict_audit_pairs = (
            ("handoffs.json", 45, 50),
            ("handoffs-with-dependencies.json", 46, 55),
            ("handoffs-with-delayed-evidence.json", 41, 42),
            ("examples/multi-job-retrieval-handoffs.json", 20, 31),
        )
        loaded_by_path = {rel: (doc, dig) for rel, doc, _, dig in loaded_fixtures}
        for sa_rel, sa_cmp, sa_as_of in strict_audit_pairs:
            if sa_rel not in loaded_by_path:
                continue
            sa_doc, sa_dig = loaded_by_path[sa_rel]
            try:
                sa_rep = run_strict_audit_file(
                    resolved_root / sa_rel,
                    as_of=sa_as_of,
                    compare_from=sa_cmp,
                    expected_sha256=sa_dig,
                )
            except (UsageError, UnsafeIOError, ValidationError) as exc:
                parity_failures += 1
                errors.append(
                    f"strict-audit {sa_rel}: {_redact_host_paths(str(exc), resolved_root)}"
                )
                continue
            expected_audits = audit.audit_document(sa_doc, as_of=sa_as_of)
            for sc, cur in zip(sa_doc["scenarios"], expected_audits):
                earlier_q = audit.audit(sc, as_of=sa_cmp)["review_queue"]
                cur["review_queue_changes"] = audit.review_queue_changes(
                    earlier_q, cur["review_queue"]
                )
            if sa_rep["audits"] != expected_audits:
                parity_failures += 1
                errors.append(f"strict-audit {sa_rel}: audits diverged from audit.audit_document()")
            sa_leak = _find_host_path_leak(canonical_json_bytes(sa_rep).decode("utf-8"))
            if sa_leak is not None:
                safety_failures += 1
                errors.append(f"strict-audit {sa_rel}: {sa_leak} leaked into strict-audit report")

        shifted_parity_cases = (
            ("handoffs-with-delayed-evidence.json", 10, LATENCY_SCOPE_DELAYED_ONLY),
            ("handoffs-with-dependencies.json", 30, LATENCY_SCOPE_ALL_RECORDED),
        )
        for sp_rel, sp_delta, sp_scope in shifted_parity_cases:
            if sp_rel not in loaded_by_path:
                continue
            sp_doc, sp_dig = loaded_by_path[sp_rel]
            shifted_doc, _, _ = _apply_receipt_latency(sp_doc, delta=sp_delta, scope=sp_scope)
            shifted_rep = analyze_document(
                shifted_doc,
                input_name=sp_rel,
                input_sha256=sp_dig,
                input_bytes=1,
                include_latency_sweep=False,
            )
            sp_errors = verify_brute_force_parity(shifted_doc, shifted_rep)
            if sp_errors:
                parity_failures += len(sp_errors)
                errors.extend(f"shifted({sp_rel},+{sp_delta}m): {msg}" for msg in sp_errors)

        all_fixtures_verified = len(fixture_summaries) == len(CANONICAL_FIXTURE_PINS)
        checks["brute_force_parity"] = (
            CHECK_FAIL
            if parity_failures > 0
            else (CHECK_PASS if all_fixtures_verified else CHECK_NOT_EVALUATED)
        )
        checks["latency_sweep_invariants"] = (
            CHECK_FAIL
            if sweep_failures > 0
            else (CHECK_PASS if all_fixtures_verified else CHECK_NOT_EVALUATED)
        )
        checks["determinism"] = (
            CHECK_FAIL
            if determinism_failures > 0
            else (CHECK_PASS if all_fixtures_verified else CHECK_NOT_EVALUATED)
        )
        checks["safety_invariants"] = (
            CHECK_FAIL
            if safety_failures > 0
            else (CHECK_PASS if all_fixtures_verified else CHECK_NOT_EVALUATED)
        )

    checks["no_symlink_parent"] = (
        CHECK_FAIL
        if saw_symlink_parent
        else (CHECK_PASS if evaluated_any_read else CHECK_NOT_EVALUATED)
    )
    checks["strict_regular_file"] = (
        CHECK_FAIL
        if saw_unsafe_file_io
        else (CHECK_PASS if evaluated_any_read else CHECK_NOT_EVALUATED)
    )

    redacted_errors = [_redact_host_paths(msg, resolved_root) for msg in errors]
    bounded_errors, truncated = _dedupe_and_bound_errors(redacted_errors)
    valid = (
        not unsafe_io
        and len(bounded_errors) == 0
        and all(checks[key] == CHECK_PASS for key in CHECK_KEYS)
    )

    return {
        "audit_module_ref": "audit.py",
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "checks": checks,
        "error_count": len(bounded_errors),
        "errors": bounded_errors,
        "errors_truncated": truncated,
        "fixtures": fixture_summaries,
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": gen_sha,
            "version": GENERATOR_VERSION,
        },
        "notes": list(NOTES),
        "python_version": platform.python_version(),
        "repo_root": {
            "anchored": anchored,
            "marker": GENERATOR_NAME,
        },
        "schema": CHECK_SCHEMA,
        "summary": {
            "canonical_fixture_count": len(CANONICAL_FIXTURE_PINS),
            "canonical_fixture_verified_count": len(fixture_summaries),
            "pin_count": 1 + len(CANONICAL_FIXTURE_PINS),
            "pin_failure_count": pin_failures,
            "pin_verified_count": pins_verified,
        },
        "unsafe_io": unsafe_io,
        "valid": valid,
        **FAIL_CLOSED_FLAGS,
    }


def _check_output_byte_limit(payload: bytes, *, max_bytes: int, label: str) -> None:
    if len(payload) > max_bytes:
        raise OutputLimitError(
            f"{label} exceeds the {max_bytes}-byte output limit ({len(payload)} bytes)"
        )


def _cmd_analyze(args: argparse.Namespace) -> int:
    try:
        doc, raw, digest = read_handoffs_file(
            args.log, expected_sha256=args.expect_sha256
        )
        report = analyze_document(
            doc,
            input_name=Path(os.fspath(args.log)).name,
            input_sha256=digest,
            input_bytes=len(raw),
            horizon=args.horizon,
            include_latency_sweep=not args.no_latency_sweep,
            latency_deltas=args.latency_deltas,
            latency_scope=args.latency_scope,
            max_output_bytes=MAX_OUTPUT_BYTES,
        )
        payload = canonical_json_bytes(report)
        _check_output_byte_limit(
            payload, max_bytes=MAX_OUTPUT_BYTES, label="queue lifecycle output"
        )
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2
    except UnsafeIOError as exc:
        print(f"UNSAFE_IO: {_redact_host_paths(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2
    except OutputLimitError as exc:
        print(f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2
    except ValidationError as exc:
        print(f"VALIDATION_ERROR: {_redact_host_paths(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 1

    if args.out is not None:
        try:
            safe_outputs.write_exclusive_new_bytes(
                args.out,
                payload,
                max_bytes=MAX_OUTPUT_BYTES,
                label="queue lifecycle output",
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), REPO_ROOT)}",
                file=sys.stderr,
            )
            return 2

    sys.stdout.write(payload.decode("utf-8"))
    return 0


def _cmd_strict_audit(args: argparse.Namespace) -> int:
    try:
        report = run_strict_audit_file(
            args.log,
            as_of=args.as_of,
            compare_from=args.compare_from,
            expected_sha256=args.expect_sha256,
        )
        payload = canonical_json_bytes(report)
        _check_output_byte_limit(
            payload, max_bytes=MAX_STRICT_AUDIT_OUTPUT_BYTES, label="strict audit output"
        )
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2
    except UnsafeIOError as exc:
        print(f"UNSAFE_IO: {_redact_host_paths(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2
    except OutputLimitError as exc:
        print(f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2
    except ValidationError as exc:
        print(f"VALIDATION_ERROR: {_redact_host_paths(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 1

    if args.out is not None:
        try:
            safe_outputs.write_exclusive_new_bytes(
                args.out,
                payload,
                max_bytes=MAX_STRICT_AUDIT_OUTPUT_BYTES,
                label="strict audit output",
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), REPO_ROOT)}",
                file=sys.stderr,
            )
            return 2

    sys.stdout.write(payload.decode("utf-8"))
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        repo_root = _resolve_repo_root(args.repo_root)
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2

    report = evaluate_check(repo_root)
    payload = canonical_json_bytes(report)
    try:
        _check_output_byte_limit(
            payload, max_bytes=MAX_CHECK_OUTPUT_BYTES, label="queue lifecycle check report"
        )
    except OutputLimitError as exc:
        print(f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_atomic_bytes(
                args.out,
                payload,
                max_bytes=MAX_CHECK_OUTPUT_BYTES,
                label="queue lifecycle check report",
                create_parents=True,
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), REPO_ROOT)}",
                file=sys.stderr,
            )
            return 2

    if args.json:
        sys.stdout.write(payload.decode("utf-8"))
    else:
        status = "OK" if report["valid"] else ("UNSAFE_IO" if report["unsafe_io"] else "FAIL")
        stream = sys.stdout if report["valid"] else sys.stderr
        s = report["summary"]
        print(
            f"{status}: queue-lifecycle check | pins={s['pin_verified_count']}/{s['pin_count']} "
            f"| fixtures={s['canonical_fixture_verified_count']}/{s['canonical_fixture_count']} "
            f"| parity={report['checks']['brute_force_parity']} "
            f"| sweep={report['checks']['latency_sweep_invariants']}",
            file=stream,
        )
        for err in report["errors"]:
            print(f"- {err}", file=sys.stderr)

    if report["valid"]:
        return 0
    return 2 if report["unsafe_io"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser(
        "analyze",
        help="Analyze event-driven queue lifecycle, cascade attribution, and receipt-latency sensitivity.",
    )
    p_analyze.add_argument("log", help="Path to synthetic-aerial-handoffs/1 JSON document.")
    p_analyze.add_argument(
        "--horizon",
        type=int,
        default=None,
        metavar="MINUTE",
        help="Inclusive end minute (0..10080; default: document steady-state minute).",
    )
    p_analyze.add_argument(
        "--latency-deltas",
        type=int,
        nargs="+",
        default=list(DEFAULT_LATENCY_DELTAS),
        metavar="MIN",
        help="Additive receipt-latency deltas in minutes (default: 0 5 10 20 30 60).",
    )
    p_analyze.add_argument(
        "--latency-scope",
        choices=LATENCY_SCOPES,
        default=LATENCY_SCOPE_ALL_RECORDED,
        help="Which evidence_recorded=true handoffs receive additive latency (default: all_recorded).",
    )
    p_analyze.add_argument(
        "--no-latency-sweep",
        action="store_true",
        help="Skip receipt-latency sensitivity sweep.",
    )
    p_analyze.add_argument(
        "--expect-sha256",
        default=None,
        help="Optional expected lowercase 64-hex SHA-256 digest of the input log.",
    )
    p_analyze.add_argument(
        "--out",
        default=None,
        help="Optional path to write canonical JSON output (refuses existing files/symlinks).",
    )
    p_analyze.set_defaults(func=_cmd_analyze)

    p_strict = sub.add_parser(
        "strict-audit",
        help="Front frozen audit.py with strict_inputs.py and safe_outputs.py for any handoff log.",
    )
    p_strict.add_argument("log", help="Path to synthetic-aerial-handoffs/1 JSON document.")
    p_strict.add_argument(
        "--as-of",
        type=int,
        default=None,
        metavar="MINUTE",
        help="Report handoffs visible at this relative minute (0..10080).",
    )
    p_strict.add_argument(
        "--compare-from",
        type=int,
        default=None,
        metavar="MINUTE",
        help="Compare review queue at this earlier minute against --as-of.",
    )
    p_strict.add_argument(
        "--expect-sha256",
        default=None,
        help="Optional expected lowercase 64-hex SHA-256 digest of the input log.",
    )
    p_strict.add_argument(
        "--out",
        default=None,
        help="Optional path to write canonical JSON output (refuses existing files/symlinks).",
    )
    p_strict.set_defaults(func=_cmd_strict_audit)

    p_check = sub.add_parser(
        "check",
        help="Verify pinned audit.py and all 4 canonical handoff fixtures with brute-force parity.",
    )
    p_check.add_argument(
        "--repo-root",
        default=None,
        help="Repository root to verify (default: directory containing queue_lifecycle.py).",
    )
    p_check.add_argument(
        "--out",
        default=None,
        help="Optional path to atomically write canonical JSON check report.",
    )
    p_check.add_argument(
        "--json",
        action="store_true",
        help="Emit canonical JSON report to stdout instead of concise text summary.",
    )
    p_check.set_defaults(func=_cmd_check)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

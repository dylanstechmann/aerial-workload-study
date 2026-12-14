#!/usr/bin/env python3
"""Additive bounded S3 crew-review triage simulator and differential lifecycle comparator.

Pure Python standard library (Python 3.9-3.13 compatible). Built strictly on
unmodified frozen :mod:`audit`, frozen :mod:`review_decision`,
:mod:`queue_lifecycle`, :mod:`strict_inputs`, and :mod:`safe_outputs` without
mutating any input file or any of the 83 frozen files.

Capabilities:
1. **Bounded S3 crew-review triage simulation (``simulate``):**
   Schedules simulation-only human review triage over any valid
   ``synthetic-aerial-handoffs/1`` log given explicit disjoint half-open shift
   windows ``[start, end)``, ``--review-minutes-per-item``, and a strictly
   causal triage priority policy (``audit_queue_order``, ``root_cause_first``,
   ``irreversible_first``, ``oldest_entry_first``). Proves exact 4-way job
   conservation, shift-minute conservation, zero future peeking, and zero
   ``audit.py`` auto-clearing (every triaged unconfirmed/overdue item stays
   ``in_review_queue: true`` in unmodified ``audit.py``).
2. **Differential handoff-log comparator (``compare``):**
   Compares any two ``synthetic-aerial-handoffs/1`` logs on a shared common
   horizon via :mod:`queue_lifecycle`, reporting exact document-, scenario-,
   and job-level deltas across all 5 review-queue dwell causes, cascade-only
   queueing, irreversible ordering violations, peak depth, and steady-state
   horizon while satisfying exact identity and antisymmetry laws.
3. **Canonical self-verification gate (``check``):**
   Verifies 7 pinned files (``audit.py``, ``review_decision.py``, all 4
   canonical handoff fixtures, and the ``settlement-007`` 72h recovery audit)
   via :mod:`strict_inputs`, checks 4-way conservation, ``review_decision.py``
   non-auto-clear parity, append-shift monotonicity, exact ``settlement-007``
   3-day carryover parity (``30/10/50 min/d``, ``2`` Day-2 carryover, ``0``
   Day-3 carryover, ``90 min`` total), comparison identity/antisymmetry, and
   byte-exact determinism.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Strictly synthetic offline bookkeeping — never authorizes flight,
robotics, construction, site approval, or closure of any ``BG-001..015`` gate.

Usage:
    python3 -B review_triage.py simulate handoffs-with-dependencies.json --shift 55:75
    python3 -B review_triage.py compare --baseline handoffs.json --candidate handoffs-with-dependencies.json
    python3 -B review_triage.py check
"""

from __future__ import annotations

import argparse
from decimal import Decimal, ROUND_HALF_EVEN
from fractions import Fraction
import hashlib
import heapq
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys
from typing import Any, Sequence

import audit
import queue_lifecycle
import review_decision
import safe_outputs
import settlement_007_dispatch_audit as s007_audit
import strict_inputs

TRIAGE_SCHEMA = "synthetic-aerial-review-triage/1"
COMPARE_SCHEMA = "synthetic-aerial-lifecycle-comparison/1"
CHECK_SCHEMA = "synthetic-aerial-review-triage-check/1"
GENERATOR_NAME = "review_triage.py"
GENERATOR_VERSION = "1"
MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR

MAX_SIMULATE_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_COMPARE_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_CHECK_OUTPUT_BYTES = 262_144
MAX_SHIFTS = 128
MAX_REVIEW_MINUTES_PER_ITEM = 1440
DEFAULT_REVIEW_MINUTES_PER_ITEM = 10
MAX_ERRORS = 50
MAX_ERROR_CHARS = 400
MAX_ERROR_TEXT_BYTES = 24 * 1024

POLICY_AUDIT_QUEUE_ORDER = "audit_queue_order"
POLICY_ROOT_CAUSE_FIRST = "root_cause_first"
POLICY_IRREVERSIBLE_FIRST = "irreversible_first"
POLICY_OLDEST_ENTRY_FIRST = "oldest_entry_first"
POLICIES: tuple[str, ...] = (
    POLICY_AUDIT_QUEUE_ORDER,
    POLICY_ROOT_CAUSE_FIRST,
    POLICY_IRREVERSIBLE_FIRST,
    POLICY_OLDEST_ENTRY_FIRST,
)

OUTCOME_TRIAGED_PERSISTENT = "triaged_persistent"
OUTCOME_TRIAGED_TRANSIENT_CHURN = "triaged_transient_churn"
OUTCOME_UNTRIAGED_PERSISTENT = "untriaged_persistent"
OUTCOME_ORGANICALLY_CLEARED = "organically_cleared_without_triage"
OUTCOME_NEVER_QUEUED = "never_queued"

CHECK_PASS = "pass"
CHECK_FAIL = "fail"
CHECK_NOT_EVALUATED = "not_evaluated"
CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "pinned_inputs",
    "triage_conservation_and_bounds",
    "review_decision_and_non_auto_clear",
    "settlement_007_carryover_parity",
    "comparison_algebra_invariants",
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

PINNED_CHECK_FILES: tuple[tuple[str, int, str], ...] = (
    (
        "audit.py",
        12753,
        "1215291d59246ae0bd3174f878d97637408393121060479019415fe87e947225",
    ),
    (
        "review_decision.py",
        6169,
        "eb3f316595886d786b7194241051a8cd7715a79fbc4ef2a0ac4d15abed6967a5",
    ),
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
    (
        "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json",
        43824,
        "f4b799e715b43a8cdef79fc6171737552a27a78e4d913bdef33d8757844ae4d9",
    ),
)

S007_REVIEW_SHIFTS: tuple[tuple[str, int, int], ...] = (
    ("d1-evening", 1170, 1200),
    ("d2-evening", 2610, 2620),
    ("d3-morning", 3360, 3380),
    ("d3-evening", 4050, 4080),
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

_SHIFT_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")
_MINUTE_TOKEN_RE = re.compile(r"^(?:0|[1-9][0-9]{0,4})$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_HOST_USER_TOKEN = r'[^\s/\\"' + "'" + r"`,;:()\[\]{}<>?!]+"
_HOST_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("host workspace path", re.compile("/" + r"+workspace(?![A-Za-z0-9_-])")),
    ("host /home path", re.compile("/" + r"+home/+" + _HOST_USER_TOKEN)),
    (
        "host Windows user path",
        re.compile(
            r"[A-Za-z]:(?:\\+|/+)"
            + "[Uu][Ss][Ee][Rr][Ss]"
            + r"(?:"
            + r"\\+(?:"
            + _HOST_USER_TOKEN
            + r"(?: +"
            + _HOST_USER_TOKEN
            + r")*(?=\\)|"
            + _HOST_USER_TOKEN
            + r")"
            + r"|/+(?:"
            + _HOST_USER_TOKEN
            + r"(?: +"
            + _HOST_USER_TOKEN
            + r")*(?=/)|"
            + _HOST_USER_TOKEN
            + r")"
            + r"|(?![A-Za-z0-9_-])"
            + r")"
        ),
    ),
    ("host /Users path", re.compile("/" + r"+Users/+" + _HOST_USER_TOKEN)),
)

NOTES: tuple[str, ...] = (
    "additive offline S3 crew-review triage simulator and differential lifecycle comparator built on unmodified audit.py and review_decision.py",
    "all triage policies are strictly causal at triage_start_minute (zero future peeking)",
    "simulation-only triage acknowledgements never clear unconfirmed or overdue jobs in audit.py",
    "synthetic offline bookkeeping only; BG-001..015 remain UNRESOLVED and human review remains required",
)


class UsageError(ValueError):
    """Raised when CLI options, shift specs, or bounds are invalid."""


class UnsafeIOError(ValueError):
    """Raised when input reading fails due to unsafe or inaccessible filesystem I/O."""

    def __init__(self, reason: str, kind: str = strict_inputs.KIND_READ_ERROR) -> None:
        self.kind = kind
        super().__init__(reason)


class ValidationError(ValueError):
    """Raised when input content, SHA-256 pin, or analytical invariants fail."""


class OutputLimitError(ValueError):
    """Raised when serialized report output exceeds the configured byte cap."""


def _find_host_path_leak(text: str) -> str | None:
    for label, pattern in _HOST_PATH_PATTERNS:
        if pattern.search(text):
            return label
    return None


def _redact_host_paths(text: str, repo_root: Path | None = None) -> str:
    redacted = text
    candidate_roots = [
        r for r in (repo_root, REPO_ROOT) if r is not None and r.is_absolute() and r.parent != r
    ]
    candidate_roots.sort(key=lambda r: len(str(r)), reverse=True)
    seen_roots: set[str] = set()
    for root in candidate_roots:
        root_str = str(root).rstrip("/\\")
        if not root_str or root_str in seen_roots:
            continue
        seen_roots.add(root_str)
        forms = [root_str.replace("\\", "\\\\"), root_str] if "\\" in root_str else [root_str]
        for form in forms:
            escaped = re.escape(form)
            sep_re = r"(?:/+|\\+)" if "\\" in form else r"/+"
            redacted = re.sub(
                escaped + sep_re + r'(?=[^\s\'"`,;:()\[\]{}<>\\/])',
                "",
                redacted,
            )
            redacted = re.sub(escaped + r"(?![A-Za-z0-9._-])", "<repo>", redacted)
    for _, pattern in _HOST_PATH_PATTERNS:
        redacted = pattern.sub("<host>", redacted)
    return redacted


def _resolve_repo_root(value: Path | str | None) -> Path:
    if value is None:
        root = REPO_ROOT
    else:
        if not isinstance(value, (str, os.PathLike)):
            raise UsageError(f"--repo-root is invalid: {value!r}")
        try:
            raw = os.fspath(value)
        except TypeError as exc:
            raise UsageError(f"--repo-root is invalid: {value!r}") from exc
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


def _validate_minute(value: Any, name: str) -> int:
    if type(value) is not int or not 0 <= value <= audit.MAX_MINUTE:
        raise UsageError(f"{name} must be an integer minute from 0 to {audit.MAX_MINUTE}")
    return value


def _validate_review_minutes(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= MAX_REVIEW_MINUTES_PER_ITEM:
        raise UsageError(
            f"review_minutes_per_item must be an integer from 1 to {MAX_REVIEW_MINUTES_PER_ITEM}"
        )
    return value


def _validate_policy(policy: Any) -> str:
    if not isinstance(policy, str) or policy not in POLICIES:
        raise UsageError(f"policy must be one of: {', '.join(POLICIES)}")
    return policy


def _validate_input_name(name: Any, field: str = "input_name") -> str:
    if not isinstance(name, str) or not name or "\x00" in name:
        raise UsageError(f"{field} must be a nonempty text string without NUL bytes")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise UsageError(f"{field} must not contain ASCII control characters")
    if os.path.isabs(name) or name.startswith("/") or re.match(r"^[A-Za-z]:[/\\]", name):
        raise UsageError(f"{field} must be a relative name, not an absolute host path")
    if "\\" in name or any(part == ".." for part in name.split("/")):
        raise UsageError(f"{field} must be a clean relative POSIX name without '..' or backslashes")
    leak = _find_host_path_leak(name)
    if leak is not None:
        raise UsageError(f"{field} must not embed a {leak}")
    return name


def _validate_sha256_hex(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise UsageError(f"{name} must be a 64-character lowercase hex SHA-256 digest")
    return value


def _round_fraction(frac: Fraction, places: int = 4) -> float:
    quant = Decimal("1").scaleb(-places)
    dec = (Decimal(frac.numerator) / Decimal(frac.denominator)).quantize(
        quant, rounding=ROUND_HALF_EVEN
    )
    return float(dec)


def parse_shift_spec(spec: str, *, default_index: int) -> tuple[str, int, int]:
    """Parse one CLI shift spec ``START:END`` or ``LABEL=START:END`` into ``(label, start, end)``."""
    if not isinstance(spec, str) or not spec or "\x00" in spec:
        raise UsageError(f"invalid shift specification: {spec!r}")
    if "=" in spec:
        label, span = spec.split("=", 1)
        if not _SHIFT_LABEL_RE.fullmatch(label):
            raise UsageError(
                f"shift label {label!r} must match [A-Za-z0-9][A-Za-z0-9._-]{{0,39}}"
            )
    else:
        label = f"shift-{default_index:02d}"
        span = spec
    parts = span.split(":")
    if len(parts) != 2:
        raise UsageError(f"shift window {spec!r} must use START:END or LABEL=START:END format")
    start_tok, end_tok = parts
    if not _MINUTE_TOKEN_RE.fullmatch(start_tok) or not _MINUTE_TOKEN_RE.fullmatch(end_tok):
        raise UsageError(f"shift window {spec!r} bounds must be non-negative integer minutes")
    start = int(start_tok)
    end = int(end_tok)
    if not 0 <= start < end <= audit.MAX_MINUTE:
        raise UsageError(
            f"shift window {spec!r} must satisfy 0 <= start < end <= {audit.MAX_MINUTE}"
        )
    return label, start, end


def normalize_shifts(
    shifts: Sequence[tuple[str, int, int] | tuple[int, int] | dict[str, Any]],
) -> list[dict[str, Any]]:
    """Validate, sort, and check disjointness of half-open shift windows ``[start, end)``."""
    if isinstance(shifts, (str, bytes, bytearray, dict)) or not isinstance(shifts, Sequence):
        raise UsageError("shifts must be a sequence of shift specifications")
    if len(shifts) > MAX_SHIFTS:
        raise UsageError(f"shift count exceeds maximum of {MAX_SHIFTS}")
    parsed: list[tuple[int, int, str]] = []
    seen_labels: set[str] = set()
    allowed_dict_keys = frozenset({"label", "start_minute", "end_minute"})
    for idx, raw in enumerate(shifts, start=1):
        if isinstance(raw, dict):
            unknown = sorted(str(k) for k in raw.keys() - allowed_dict_keys)
            if unknown:
                raise UsageError(
                    f"shift entry at index {idx} has unknown fields: {', '.join(unknown)}"
                )
            label = raw.get("label", f"shift-{idx:02d}")
            start = raw.get("start_minute")
            end = raw.get("end_minute")
        elif isinstance(raw, (tuple, list)) and len(raw) == 3:
            label, start, end = raw
        elif isinstance(raw, (tuple, list)) and len(raw) == 2:
            label = f"shift-{idx:02d}"
            start, end = raw
        else:
            raise UsageError(f"invalid shift entry at index {idx}: {raw!r}")
        if not isinstance(label, str) or not _SHIFT_LABEL_RE.fullmatch(label):
            raise UsageError(
                f"shift label {label!r} must match [A-Za-z0-9][A-Za-z0-9._-]{{0,39}}"
            )
        if label in seen_labels:
            raise UsageError(f"duplicate shift label: {label}")
        seen_labels.add(label)
        if type(start) is not int or type(end) is not int:
            raise UsageError(f"shift {label} bounds must be integers")
        if not 0 <= start < end <= audit.MAX_MINUTE:
            raise UsageError(
                f"shift {label} must satisfy 0 <= start < end <= {audit.MAX_MINUTE}"
            )
        parsed.append((start, end, label))

    parsed.sort(key=lambda item: (item[0], item[1], item[2]))
    for i in range(1, len(parsed)):
        prev_start, prev_end, prev_label = parsed[i - 1]
        cur_start, _, cur_label = parsed[i]
        if cur_start < prev_end:
            raise UsageError(
                f"shift windows must not overlap: {prev_label} [{prev_start}, {prev_end}) "
                f"overlaps {cur_label} starting at {cur_start}"
            )

    return [
        {
            "duration_minutes": end - start,
            "end_minute": end,
            "label": label,
            "shift_index": idx,
            "start_minute": start,
        }
        for idx, (start, end, label) in enumerate(parsed)
    ]


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic LF-terminated UTF-8 JSON with allow_nan=False."""
    return (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def _check_output_byte_limit(payload: bytes, *, max_bytes: int, label: str) -> None:
    if len(payload) > max_bytes:
        raise OutputLimitError(
            f"{label} exceeds the {max_bytes}-byte output limit ({len(payload)} bytes)"
        )


def _read_handoffs_strict(
    path: Path | str,
    *,
    expected_sha256: str | None = None,
    label: str = "handoff log",
) -> tuple[dict[str, Any], bytes, str]:
    try:
        return queue_lifecycle.read_handoffs_file(
            path, expected_sha256=expected_sha256, label=label
        )
    except queue_lifecycle.UsageError as exc:
        raise UsageError(str(exc)) from exc
    except queue_lifecycle.UnsafeIOError as exc:
        raise UnsafeIOError(str(exc), exc.kind) from exc
    except queue_lifecycle.ValidationError as exc:
        raise ValidationError(str(exc)) from exc


class _ScenarioCausalModel:
    """Causal exact evaluator of unmodified ``audit.py`` state at any minute ``t``."""

    def __init__(self, scenario: dict[str, Any]) -> None:
        self.scenario_id = str(scenario["id"])
        self.job_windows: dict[str, tuple[int, int]] = {}
        self.direct_prereqs: dict[str, list[str]] = {}
        self.direct_deps: dict[str, list[str]] = {}
        for job in scenario["jobs"]:
            jid = str(job["id"])
            self.job_windows[jid] = (int(job["ready_minute"]), int(job["due_minute"]))
            self.direct_prereqs[jid] = sorted(str(p) for p in job.get("depends_on", []))
            self.direct_deps[jid] = []
        for jid, prereqs in self.direct_prereqs.items():
            for p in prereqs:
                self.direct_deps[p].append(jid)
        for jid in self.direct_deps:
            self.direct_deps[jid].sort()

        handoff_map = {str(h["job_id"]): h for h in scenario["handoffs"]}
        self.comp: dict[str, int | None] = {}
        self.ev_log: dict[str, bool | None] = {}
        self.ev_min: dict[str, int | None] = {}
        for jid in self.job_windows:
            rec = handoff_map.get(jid)
            if rec is None:
                self.comp[jid] = None
                self.ev_log[jid] = None
                self.ev_min[jid] = None
            else:
                self.comp[jid] = int(rec["completed_minute"])
                self.ev_log[jid] = bool(rec["evidence_recorded"])
                self.ev_min[jid] = (
                    int(rec["evidence_minute"]) if "evidence_minute" in rec else None
                )

    def _is_visible(self, jid: str, minute: int) -> bool:
        c = self.comp[jid]
        return c is not None and c <= minute

    def _ev_visible(self, jid: str, minute: int) -> bool | None:
        if not self._is_visible(jid, minute):
            return None
        em = self.ev_min[jid]
        if em is not None:
            return em <= minute
        return bool(self.ev_log[jid])

    def status_at(self, jid: str, minute: int) -> str:
        ready, due = self.job_windows[jid]
        if not self._is_visible(jid, minute):
            if minute < ready:
                return "not_ready"
            return "pending" if minute <= due else "overdue"
        c = self.comp[jid]
        assert c is not None
        if self._ev_visible(jid, minute):
            return "confirmed_late" if c > due else "confirmed_on_time"
        return "unconfirmed"

    def edge_reason_at(self, jid: str, prereq_id: str, minute: int) -> str | None:
        if not self._is_visible(jid, minute):
            return None
        if not self._is_visible(prereq_id, minute):
            return "missing_prerequisite_handoff"
        c_pre = self.comp[prereq_id]
        c_job = self.comp[jid]
        assert c_pre is not None and c_job is not None
        if c_pre > c_job:
            return "handoff_before_prerequisite"
        if not self._ev_visible(prereq_id, minute):
            return "unconfirmed_prerequisite"
        return None

    def causal_snapshot_for_job(self, jid: str, minute: int) -> dict[str, Any]:
        status = self.status_at(jid, minute)
        own_causes = [status] if status in ("overdue", "unconfirmed") else []
        dep_reasons: list[str] = []
        for p in self.direct_prereqs[jid]:
            r = self.edge_reason_at(jid, p, minute)
            if r is not None:
                dep_reasons.append(r)
        active_reasons = sorted(set(own_causes + dep_reasons))
        downstream_caused = 0
        for dep in self.direct_deps[jid]:
            if self.edge_reason_at(dep, jid, minute) is not None:
                downstream_caused += 1
        has_irreversible = "handoff_before_prerequisite" in dep_reasons
        if has_irreversible:
            severity_rank = 0
        elif status == "overdue":
            severity_rank = 1
        elif status == "unconfirmed":
            severity_rank = 2
        else:
            severity_rank = 3
        return {
            "active_downstream_issues_caused": downstream_caused,
            "active_reasons": active_reasons,
            "has_irreversible": has_irreversible,
            "severity_rank": severity_rank,
            "status": status,
        }


_EV_QUEUE_ENTER = 0
_EV_QUEUE_EXIT = 1
_EV_STATUS_RANK = 2
_EV_IRREV_INC = 3
_EV_DOWNSTREAM_DELTA = 4


def _base_status_rank(status: str) -> int:
    if status == "overdue":
        return 1
    if status == "unconfirmed":
        return 2
    return 3


def _build_triage_timeline(
    *,
    queued_items: list[dict[str, Any]],
    causal_models: dict[str, _ScenarioCausalModel],
    horizon: int,
) -> dict[str, Any]:
    """Precompute O(N + E) exact causal timeline events across ``[0, horizon]``."""
    q_count = len(queued_items)
    key_to_qidx: dict[tuple[str, str], int] = {
        item["key"]: idx for idx, item in enumerate(queued_items)
    }
    init_status_rank: list[int] = [3] * q_count
    init_irrev: list[int] = [0] * q_count
    init_downstream: list[int] = [0] * q_count
    events: list[tuple[int, int, int, int]] = []

    for idx, item in enumerate(queued_items):
        sc_id = str(item["scenario_id"])
        jid = str(item["job_id"])
        model = causal_models[sc_id]
        q_start = int(item["q_start"])
        events.append((q_start, _EV_QUEUE_ENTER, idx, 0))
        final_cleared = item["final_cleared_minute"]
        if final_cleared is not None and int(final_cleared) <= horizon:
            events.append((int(final_cleared), _EV_QUEUE_EXIT, idx, 0))

        _, due = model.job_windows[jid]
        comp = model.comp[jid]
        ev_vis = (
            None
            if comp is None
            else (model.ev_min[jid] if model.ev_min[jid] is not None else (comp if model.ev_log[jid] else None))
        )
        cand_minutes: set[int] = {0}
        if due + 1 <= horizon and (comp is None or due + 1 < comp):
            cand_minutes.add(due + 1)
        if comp is not None and comp <= horizon:
            cand_minutes.add(comp)
        if ev_vis is not None and ev_vis <= horizon:
            cand_minutes.add(ev_vis)
        sorted_cands = sorted(cand_minutes)
        prev_rank = _base_status_rank(model.status_at(jid, 0))
        init_status_rank[idx] = prev_rank
        for m in sorted_cands:
            if m == 0:
                continue
            cur_rank = _base_status_rank(model.status_at(jid, m))
            if cur_rank != prev_rank:
                events.append((m, _EV_STATUS_RANK, idx, cur_rank))
                prev_rank = cur_rank

    for sc_id, model in causal_models.items():
        for dep_id, prereqs in model.direct_prereqs.items():
            c_dep = model.comp[dep_id]
            if c_dep is None or c_dep > horizon:
                continue
            dep_qidx = key_to_qidx.get((sc_id, dep_id))
            for pre_id in prereqs:
                pre_qidx = key_to_qidx.get((sc_id, pre_id))
                if dep_qidx is None and pre_qidx is None:
                    continue
                c_pre = model.comp[pre_id]
                ev_pre = (
                    None
                    if c_pre is None
                    else (
                        model.ev_min[pre_id]
                        if model.ev_min[pre_id] is not None
                        else (c_pre if model.ev_log[pre_id] else None)
                    )
                )
                edge_cands: set[int] = {0, c_dep}
                if c_pre is not None and c_pre <= horizon:
                    edge_cands.add(c_pre)
                if ev_pre is not None and ev_pre <= horizon:
                    edge_cands.add(ev_pre)
                sorted_ec = sorted(edge_cands)
                prev_reason = model.edge_reason_at(dep_id, pre_id, 0)
                if prev_reason is not None and pre_qidx is not None:
                    init_downstream[pre_qidx] += 1
                if prev_reason == "handoff_before_prerequisite" and dep_qidx is not None:
                    init_irrev[dep_qidx] += 1
                for m in sorted_ec:
                    if m == 0:
                        continue
                    cur_reason = model.edge_reason_at(dep_id, pre_id, m)
                    prev_active = prev_reason is not None
                    cur_active = cur_reason is not None
                    if cur_active != prev_active and pre_qidx is not None:
                        events.append(
                            (m, _EV_DOWNSTREAM_DELTA, pre_qidx, 1 if cur_active else -1)
                        )
                    prev_irrev = prev_reason == "handoff_before_prerequisite"
                    cur_irrev = cur_reason == "handoff_before_prerequisite"
                    if cur_irrev and not prev_irrev and dep_qidx is not None:
                        events.append((m, _EV_IRREV_INC, dep_qidx, 1))
                    prev_reason = cur_reason

    events.sort(key=lambda ev: (ev[0], ev[1], ev[2]))
    items_by_q_start = sorted(
        ((int(item["q_start"]), idx) for idx, item in enumerate(queued_items))
    )
    return {
        "events": events,
        "init_downstream": init_downstream,
        "init_irrev": init_irrev,
        "init_status_rank": init_status_rank,
        "items_by_q_start": items_by_q_start,
        "queued_items": queued_items,
    }


def _run_single_policy_simulation(
    *,
    all_jobs: list[dict[str, Any]],
    causal_models: dict[str, _ScenarioCausalModel],
    timeline: dict[str, Any],
    shifts: list[dict[str, Any]],
    review_minutes_per_item: int,
    policy: str,
    horizon: int,
    audit_horizon_queues: dict[str, set[str]],
) -> dict[str, Any]:
    """Execute one O((N + E) log(N + E)) deterministic causal triage simulation."""
    if policy not in POLICIES:
        raise UsageError(f"unsupported triage policy: {policy}")

    queued_items: list[dict[str, Any]] = timeline["queued_items"]
    events: list[tuple[int, int, int, int]] = timeline["events"]
    items_by_q_start: list[tuple[int, int]] = timeline["items_by_q_start"]
    q_count = len(queued_items)

    in_queue: list[bool] = [False] * q_count
    triaged: list[bool] = [False] * q_count
    status_rank: list[int] = list(timeline["init_status_rank"])
    irrev_count: list[int] = list(timeline["init_irrev"])
    downstream_caused: list[int] = list(timeline["init_downstream"])
    version: list[int] = [0] * q_count
    active_untriaged = 0
    ev_ptr = 0
    ev_total = len(events)
    next_entry_ptr = 0
    heap: list[tuple[tuple[Any, ...], int, int]] = []

    triaged_info: dict[tuple[str, str], dict[str, Any]] = {}
    triage_schedule: list[dict[str, Any]] = []
    shift_reports: list[dict[str, Any]] = []

    def _priority_key_fast(idx: int) -> tuple[Any, ...]:
        item = queued_items[idx]
        if policy == POLICY_AUDIT_QUEUE_ORDER:
            return (item["due_minute"], item["scenario_id"], item["job_id"])
        if policy == POLICY_ROOT_CAUSE_FIRST:
            return (
                -downstream_caused[idx],
                item["topological_depth"],
                item["due_minute"],
                item["scenario_id"],
                item["job_id"],
            )
        if policy == POLICY_IRREVERSIBLE_FIRST:
            sev = 0 if irrev_count[idx] > 0 else status_rank[idx]
            return (
                sev,
                item["due_minute"],
                item["scenario_id"],
                item["job_id"],
            )
        return (
            item["q_start"],
            item["due_minute"],
            item["scenario_id"],
            item["job_id"],
        )

    def _advance_to(target_minute: int) -> None:
        nonlocal ev_ptr, active_untriaged
        dirty: set[int] = set()
        while ev_ptr < ev_total and events[ev_ptr][0] <= target_minute:
            _, kind, idx, arg = events[ev_ptr]
            ev_ptr += 1
            if kind == _EV_QUEUE_ENTER:
                in_queue[idx] = True
                if not triaged[idx]:
                    active_untriaged += 1
                    dirty.add(idx)
            elif kind == _EV_QUEUE_EXIT:
                in_queue[idx] = False
                if not triaged[idx]:
                    active_untriaged -= 1
            elif kind == _EV_STATUS_RANK:
                status_rank[idx] = arg
                if policy == POLICY_IRREVERSIBLE_FIRST and in_queue[idx] and not triaged[idx]:
                    dirty.add(idx)
            elif kind == _EV_IRREV_INC:
                irrev_count[idx] += arg
                if policy == POLICY_IRREVERSIBLE_FIRST and in_queue[idx] and not triaged[idx]:
                    dirty.add(idx)
            elif kind == _EV_DOWNSTREAM_DELTA:
                downstream_caused[idx] += arg
                if policy == POLICY_ROOT_CAUSE_FIRST and in_queue[idx] and not triaged[idx]:
                    dirty.add(idx)
        for idx in dirty:
            if in_queue[idx] and not triaged[idx]:
                version[idx] += 1
                heapq.heappush(heap, (_priority_key_fast(idx), version[idx], idx))

    def _pop_best_eligible() -> int | None:
        while heap:
            _, ver, idx = heapq.heappop(heap)
            if ver != version[idx] or triaged[idx] or not in_queue[idx]:
                continue
            return idx
        return None

    for sh in shifts:
        sh_start = int(sh["start_minute"])
        sh_end = int(sh["end_minute"])
        sh_dur = int(sh["duration_minutes"])
        sh_label = str(sh["label"])
        sh_idx = int(sh["shift_index"])

        _advance_to(sh_start)
        active_at_start = active_untriaged
        cursor = sh_start
        shift_triaged_ids: list[str] = []

        while cursor + review_minutes_per_item <= sh_end:
            _advance_to(cursor)
            chosen_idx = _pop_best_eligible()
            if chosen_idx is None:
                while next_entry_ptr < q_count:
                    cand_start, cand_idx = items_by_q_start[next_entry_ptr]
                    if cand_start <= cursor or triaged[cand_idx]:
                        next_entry_ptr += 1
                        continue
                    break
                if next_entry_ptr >= q_count:
                    break
                next_q_start = items_by_q_start[next_entry_ptr][0]
                if next_q_start + review_minutes_per_item > sh_end:
                    break
                cursor = next_q_start
                continue

            chosen = queued_items[chosen_idx]
            chosen_snap = causal_models[chosen["scenario_id"]].causal_snapshot_for_job(
                chosen["job_id"], cursor
            )
            if not chosen_snap["active_reasons"]:
                raise ValidationError(
                    f"internal causal parity mismatch: {chosen['scenario_id']}/{chosen['job_id']} "
                    f"had no active audit reasons at minute {cursor}"
                )
            exp_sev = 0 if irrev_count[chosen_idx] > 0 else status_rank[chosen_idx]
            if (
                int(chosen_snap["severity_rank"]) != exp_sev
                or int(chosen_snap["active_downstream_issues_caused"])
                != downstream_caused[chosen_idx]
            ):
                raise ValidationError(
                    f"internal incremental priority parity mismatch for "
                    f"{chosen['scenario_id']}/{chosen['job_id']} at minute {cursor}"
                )

            t_start = cursor
            t_end = cursor + review_minutes_per_item
            wait = t_start - int(chosen["q_start"])
            remains_at_horizon = bool(chosen["remains_queued_at_horizon"])
            final_cleared = chosen["final_cleared_minute"]
            cleared_during = (
                final_cleared is not None and t_start < int(final_cleared) <= t_end
            )
            outcome = (
                OUTCOME_TRIAGED_PERSISTENT
                if remains_at_horizon
                else OUTCOME_TRIAGED_TRANSIENT_CHURN
            )
            slot = {
                "active_downstream_issues_caused_at_triage": int(
                    chosen_snap["active_downstream_issues_caused"]
                ),
                "active_reasons_at_triage": list(chosen_snap["active_reasons"]),
                "audit_in_review_queue_at_horizon": remains_at_horizon,
                "audit_in_review_queue_at_triage": True,
                "audit_status_at_horizon": chosen["status_at_horizon"],
                "audit_status_at_triage": chosen_snap["status"],
                "cleared_organically_during_triage": cleared_during,
                "decision": "acknowledged_in_simulation",
                "due_minute": chosen["due_minute"],
                "duration_minutes": review_minutes_per_item,
                "first_queued_minute": chosen["q_start"],
                "human_review_still_required": True,
                "job_id": chosen["job_id"],
                "outcome": outcome,
                "physical_operation_authorized": False,
                "resolves_human_gate": False,
                "reviewer": review_decision.REVIEWER,
                "scenario_id": chosen["scenario_id"],
                "shift_index": sh_idx,
                "shift_label": sh_label,
                "slot_index": len(triage_schedule),
                "triage_end_minute": t_end,
                "triage_start_minute": t_start,
                "wait_minutes": wait,
            }
            triage_schedule.append(slot)
            triaged[chosen_idx] = True
            active_untriaged -= 1
            triaged_info[chosen["key"]] = slot
            shift_triaged_ids.append(f"{chosen['scenario_id']}/{chosen['job_id']}")
            cursor = t_end

        triage_min = len(shift_triaged_ids) * review_minutes_per_item
        idle_min = sh_dur - triage_min
        util_pct = (
            _round_fraction(Fraction(triage_min * 100, sh_dur), 4) if sh_dur > 0 else 0.0
        )
        # Active untriaged remaining right after the shift closes (at min(sh_end, horizon)).
        end_probe = min(sh_end, horizon)
        _advance_to(end_probe)
        active_at_end = active_untriaged
        shift_reports.append(
            {
                "active_untriaged_at_shift_end": active_at_end,
                "active_untriaged_at_shift_start": active_at_start,
                "duration_minutes": sh_dur,
                "end_minute": sh_end,
                "idle_minutes": idle_min,
                "label": sh_label,
                "shift_index": sh_idx,
                "start_minute": sh_start,
                "triage_minutes": triage_min,
                "triaged_count": len(shift_triaged_ids),
                "triaged_items": shift_triaged_ids,
                "utilization_pct": util_pct,
            }
        )

    # Compute exact peak active untriaged S3 depth across [0, horizon] via sweep-line.
    # An item remains active from q_start until the earlier of triage_end_minute (when
    # simulated triage completes) or organic clearance (final_cleared_minute), matching
    # active_untriaged_at_shift_start and active_untriaged_at_shift_end exactly.
    delta_events: dict[int, int] = {}
    for item in queued_items:
        start_m = int(item["q_start"])
        slot = triaged_info.get(item["key"])
        clear_m = (
            int(item["final_cleared_minute"])
            if item["final_cleared_minute"] is not None
            else horizon + 1
        )
        if slot is not None:
            leave_m = min(int(slot["triage_end_minute"]), clear_m)
        else:
            leave_m = clear_m
        if start_m < leave_m:
            delta_events[start_m] = delta_events.get(start_m, 0) + 1
            if leave_m <= horizon:
                delta_events[leave_m] = delta_events.get(leave_m, 0) - 1
    running_untriaged = 0
    peak_untriaged_depth = 0
    for minute in sorted(delta_events):
        running_untriaged += delta_events[minute]
        if running_untriaged > peak_untriaged_depth:
            peak_untriaged_depth = running_untriaged

    # Verify fail-closed invariants directly.
    shift_by_idx = {int(s["shift_index"]): s for s in shifts}
    all_within_shifts = True
    no_overlaps = True
    prev_end: int | None = None
    for slot in triage_schedule:
        sh = shift_by_idx[int(slot["shift_index"])]
        t_s = int(slot["triage_start_minute"])
        t_e = int(slot["triage_end_minute"])
        if not (int(sh["start_minute"]) <= t_s < t_e <= int(sh["end_minute"])):
            all_within_shifts = False
        if t_e - t_s != review_minutes_per_item:
            all_within_shifts = False
        if prev_end is not None and t_s < prev_end:
            no_overlaps = False
        prev_end = t_e

    # Build per-job outcomes and verify non-auto-clear directly against audit.audit_document(as_of=horizon).
    job_outcomes: list[dict[str, Any]] = []
    triaged_persistent = 0
    triaged_transient = 0
    untriaged_persistent = 0
    organically_cleared = 0
    never_queued = 0
    irreversible_triaged = 0
    irreversible_untriaged = 0
    audit_auto_cleared_count = 0

    for item in all_jobs:
        slot = triaged_info.get(item["key"])
        remains = bool(item["remains_queued_at_horizon"])
        in_live_audit_queue = item["job_id"] in audit_horizon_queues[item["scenario_id"]]
        if not item["ever_queued"]:
            if in_live_audit_queue:
                raise ValidationError(
                    f"internal horizon queue mismatch for {item['scenario_id']}/{item['job_id']}"
                )
            outcome = OUTCOME_NEVER_QUEUED
            never_queued += 1
        elif slot is not None:
            if remains:
                outcome = OUTCOME_TRIAGED_PERSISTENT
                triaged_persistent += 1
                if not in_live_audit_queue:
                    audit_auto_cleared_count += 1
            else:
                if in_live_audit_queue:
                    raise ValidationError(
                        f"internal horizon queue mismatch for {item['scenario_id']}/{item['job_id']}"
                    )
                outcome = OUTCOME_TRIAGED_TRANSIENT_CHURN
                triaged_transient += 1
            if item["has_irreversible_order_violation"]:
                irreversible_triaged += 1
        else:
            if remains != in_live_audit_queue:
                raise ValidationError(
                    f"internal horizon queue mismatch for {item['scenario_id']}/{item['job_id']}"
                )
            if remains:
                outcome = OUTCOME_UNTRIAGED_PERSISTENT
                untriaged_persistent += 1
                if item["has_irreversible_order_violation"]:
                    irreversible_untriaged += 1
            else:
                outcome = OUTCOME_ORGANICALLY_CLEARED
                organically_cleared += 1

        job_outcomes.append(
            {
                "due_minute": item["due_minute"],
                "final_cleared_minute": item["final_cleared_minute"],
                "first_queued_minute": item["q_start"],
                "has_irreversible_order_violation": item["has_irreversible_order_violation"],
                "job_id": item["job_id"],
                "outcome": outcome,
                "remains_queued_at_horizon": remains,
                "scenario_id": item["scenario_id"],
                "shift_label": slot["shift_label"] if slot is not None else None,
                "status_at_horizon": item["status_at_horizon"],
                "triage_end_minute": slot["triage_end_minute"] if slot is not None else None,
                "triage_start_minute": slot["triage_start_minute"] if slot is not None else None,
                "wait_minutes": slot["wait_minutes"] if slot is not None else None,
            }
        )

    total_shift_cap = sum(int(s["duration_minutes"]) for s in shifts)
    total_triaged = len(triage_schedule)
    total_triage_min = total_triaged * review_minutes_per_item
    total_idle_min = total_shift_cap - total_triage_min
    util_pct = (
        _round_fraction(Fraction(total_triage_min * 100, total_shift_cap), 4)
        if total_shift_cap > 0
        else 0.0
    )
    waits = [int(slot["wait_minutes"]) for slot in triage_schedule]
    mean_wait = (
        _round_fraction(Fraction(sum(waits), len(waits)), 4) if waits else None
    )
    max_wait = max(waits) if waits else None

    ever_queued_count = len(queued_items)
    conservation_jobs_exact = (
        triaged_persistent + triaged_transient + untriaged_persistent + organically_cleared
        == ever_queued_count
        and ever_queued_count + never_queued == len(all_jobs)
    )
    conservation_shift_exact = (
        total_triage_min + total_idle_min == total_shift_cap
        and sum(int(s["triage_minutes"]) for s in shift_reports) == total_triage_min
        and sum(int(s["idle_minutes"]) for s in shift_reports) == total_idle_min
    )
    peak_bounds_consistent = all(
        peak_untriaged_depth >= int(sh["active_untriaged_at_shift_start"])
        and peak_untriaged_depth >= int(sh["active_untriaged_at_shift_end"])
        for sh in shift_reports
    )
    if (
        not conservation_jobs_exact
        or not conservation_shift_exact
        or not all_within_shifts
        or not no_overlaps
        or not peak_bounds_consistent
        or audit_auto_cleared_count != 0
    ):
        raise ValidationError(f"internal triage simulation invariant failure under policy {policy}")

    summary = {
        "audit_auto_cleared_count": audit_auto_cleared_count,
        "ever_queued_job_count": ever_queued_count,
        "idle_shift_minutes": total_idle_min,
        "irreversible_triaged_count": irreversible_triaged,
        "irreversible_untriaged_count": irreversible_untriaged,
        "max_wait_minutes": max_wait,
        "mean_wait_minutes": mean_wait,
        "never_queued_job_count": never_queued,
        "organically_cleared_without_triage_count": organically_cleared,
        "peak_active_untriaged_depth": peak_untriaged_depth,
        "persistent_at_horizon_count": triaged_persistent + untriaged_persistent,
        "shift_utilization_pct": util_pct,
        "total_jobs": len(all_jobs),
        "total_shift_capacity_minutes": total_shift_cap,
        "total_triage_minutes": total_triage_min,
        "total_triaged_items": total_triaged,
        "triaged_persistent_count": triaged_persistent,
        "triaged_transient_churn_count": triaged_transient,
        "untriaged_persistent_count": untriaged_persistent,
    }
    invariants = {
        "all_triage_within_declared_shifts": all_within_shifts,
        "conservation_jobs_exact": conservation_jobs_exact,
        "conservation_shift_minutes_exact": conservation_shift_exact,
        "no_overlapping_triage_slots": no_overlaps,
        "software_auto_clears_unconfirmed_or_overdue": False,
        "zero_future_peeking_causal_policy": True,
    }
    return {
        "invariants": invariants,
        "job_outcomes": job_outcomes,
        "shift_reports": shift_reports,
        "summary": summary,
        "triage_schedule": triage_schedule,
    }


def simulate_review_triage(
    doc: dict[str, Any],
    *,
    shifts: Sequence[tuple[str, int, int] | tuple[int, int] | dict[str, Any]],
    review_minutes_per_item: int = DEFAULT_REVIEW_MINUTES_PER_ITEM,
    policy: str = POLICY_AUDIT_QUEUE_ORDER,
    horizon: int | None = None,
    include_policy_comparison: bool = True,
    input_name: str = "in-memory-handoffs.json",
    input_sha256: str | None = None,
    input_bytes: int | None = None,
    max_output_bytes: int | None = None,
) -> dict[str, Any]:
    """Run deterministic bounded S3 crew-review triage simulation on a handoffs document."""
    try:
        audit.validate_document(doc)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValidationError(str(exc)) from exc

    clean_policy = _validate_policy(policy)
    clean_rate = _validate_review_minutes(review_minutes_per_item)
    clean_name = _validate_input_name(input_name, "input_name")
    clean_shifts = normalize_shifts(shifts)
    if type(include_policy_comparison) is not bool:
        raise UsageError("include_policy_comparison must be a boolean")
    if input_sha256 is not None:
        input_sha256 = _validate_sha256_hex(input_sha256, "input_sha256")
    if input_bytes is not None and (type(input_bytes) is not int or input_bytes < 0):
        raise UsageError("input_bytes must be a non-negative integer")
    if max_output_bytes is not None and (
        type(max_output_bytes) is not int or max_output_bytes < 0
    ):
        raise UsageError("max_output_bytes must be a non-negative integer")

    # Early fail-closed output-size guard before analyzing large graphs or 4 policies.
    total_job_count = sum(len(sc["jobs"]) for sc in doc["scenarios"])
    if max_output_bytes is not None and total_job_count * 260 > max_output_bytes:
        raise OutputLimitError(
            f"review triage output exceeds the {max_output_bytes}-byte output limit "
            f"(estimated job outcomes alone exceed {max_output_bytes} bytes)"
        )

    steady_state = queue_lifecycle.compute_steady_state_minute(doc)
    max_shift_end = max((int(s["end_minute"]) for s in clean_shifts), default=0)
    if horizon is None:
        resolved_horizon = max(steady_state, max_shift_end)
    else:
        resolved_horizon = _validate_minute(horizon, "horizon")
        if max_shift_end > resolved_horizon:
            raise UsageError(
                f"shift end_minute {max_shift_end} exceeds explicit horizon {resolved_horizon}"
            )

    # Obtain unmodified audit.py horizon review queues for fail-closed non-auto-clear verification.
    horizon_audit_reports = audit.audit_document(doc, as_of=resolved_horizon)
    audit_horizon_queues: dict[str, set[str]] = {
        str(rep["scenario"]): set(rep["review_queue"]) for rep in horizon_audit_reports
    }

    causal_models: dict[str, _ScenarioCausalModel] = {}
    all_jobs: list[dict[str, Any]] = []
    for scenario in doc["scenarios"]:
        sc_id = str(scenario["id"])
        causal_models[sc_id] = _ScenarioCausalModel(scenario)
        sc_life = queue_lifecycle.analyze_scenario(
            scenario,
            horizon=resolved_horizon,
            _include_transitions=False,
            _include_transitive_dag=False,
        )
        for jl in sc_life["job_lifecycles"]:
            intervals = jl["queued_intervals"]
            if len(intervals) > 1:
                raise ValidationError(
                    f"internal single-interval invariant violated for {sc_id}/{jl['job_id']}"
                )
            ever_queued = len(intervals) == 1
            q_start = int(intervals[0]["start_minute"]) if ever_queued else None
            q_end = int(intervals[0]["end_minute"]) if ever_queued else None
            all_jobs.append(
                {
                    "due_minute": int(jl["due_minute"]),
                    "ever_queued": ever_queued,
                    "final_cleared_minute": jl["final_cleared_minute"],
                    "has_irreversible_order_violation": bool(
                        jl["has_irreversible_order_violation"]
                    ),
                    "job_id": str(jl["job_id"]),
                    "key": (sc_id, str(jl["job_id"])),
                    "q_end": q_end,
                    "q_start": q_start,
                    "remains_queued_at_horizon": bool(jl["remains_queued_at_horizon"]),
                    "scenario_id": sc_id,
                    "status_at_horizon": str(jl["status_at_horizon"]),
                    "topological_depth": int(jl["topological_depth"]),
                }
            )

    queued_items = [item for item in all_jobs if item["ever_queued"]]
    timeline = _build_triage_timeline(
        queued_items=queued_items,
        causal_models=causal_models,
        horizon=resolved_horizon,
    )

    primary = _run_single_policy_simulation(
        all_jobs=all_jobs,
        causal_models=causal_models,
        timeline=timeline,
        shifts=clean_shifts,
        review_minutes_per_item=clean_rate,
        policy=clean_policy,
        horizon=resolved_horizon,
        audit_horizon_queues=audit_horizon_queues,
    )

    if max_output_bytes is not None:
        est_primary_bytes = (
            total_job_count * 260
            + len(primary["triage_schedule"]) * 480
            + len(clean_shifts) * 200
        )
        if est_primary_bytes > max_output_bytes:
            raise OutputLimitError(
                f"review triage output exceeds the {max_output_bytes}-byte output limit "
                f"(estimated schedule and job outcomes exceed {max_output_bytes} bytes)"
            )

    policy_comparison: dict[str, Any] | None = None
    if include_policy_comparison:
        policy_comparison = {}
        for pol in POLICIES:
            res = (
                primary
                if pol == clean_policy
                else _run_single_policy_simulation(
                    all_jobs=all_jobs,
                    causal_models=causal_models,
                    timeline=timeline,
                    shifts=clean_shifts,
                    review_minutes_per_item=clean_rate,
                    policy=pol,
                    horizon=resolved_horizon,
                    audit_horizon_queues=audit_horizon_queues,
                )
            )
            s = res["summary"]
            policy_comparison[pol] = {
                "irreversible_triaged_count": s["irreversible_triaged_count"],
                "irreversible_untriaged_count": s["irreversible_untriaged_count"],
                "max_wait_minutes": s["max_wait_minutes"],
                "mean_wait_minutes": s["mean_wait_minutes"],
                "organically_cleared_without_triage_count": s[
                    "organically_cleared_without_triage_count"
                ],
                "peak_active_untriaged_depth": s["peak_active_untriaged_depth"],
                "shift_utilization_pct": s["shift_utilization_pct"],
                "total_triage_minutes": s["total_triage_minutes"],
                "triage_order": [
                    f"{slot['scenario_id']}/{slot['job_id']}" for slot in res["triage_schedule"]
                ],
                "triaged_persistent_count": s["triaged_persistent_count"],
                "triaged_transient_churn_count": s["triaged_transient_churn_count"],
                "untriaged_persistent_count": s["untriaged_persistent_count"],
            }

    # Post-simulation non-mutation / non-auto-clear re-verification against unmodified audit.py.
    post_audit_reports = audit.audit_document(doc, as_of=resolved_horizon)
    post_audit_queues: dict[str, set[str]] = {
        str(rep["scenario"]): set(rep["review_queue"]) for rep in post_audit_reports
    }
    if post_audit_queues != audit_horizon_queues:
        raise ValidationError("post-simulation audit.py review queues drifted unexpectedly")

    if input_sha256 is None or input_bytes is None:
        raw_doc = canonical_json_bytes(doc)
        if input_sha256 is None:
            input_sha256 = hashlib.sha256(raw_doc).hexdigest()
        if input_bytes is None:
            input_bytes = len(raw_doc)

    return {
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": _generator_sha256(),
            "version": GENERATOR_VERSION,
        },
        "input": {
            "bytes": input_bytes,
            "name": clean_name,
            "sha256": input_sha256,
        },
        "invariants": primary["invariants"],
        "job_outcomes": primary["job_outcomes"],
        "notes": list(NOTES),
        "parameters": {
            "horizon_minute": resolved_horizon,
            "horizon_truncates_events": resolved_horizon < steady_state,
            "policy": clean_policy,
            "review_minutes_per_item": clean_rate,
            "shifts": clean_shifts,
            "steady_state_minute": steady_state,
        },
        "policy_comparison": policy_comparison,
        "schema": TRIAGE_SCHEMA,
        "shift_reports": primary["shift_reports"],
        "summary": primary["summary"],
        "triage_schedule": primary["triage_schedule"],
        **FAIL_CLOSED_FLAGS,
    }


def _aggregate_dwell_by_reason(job_lifecycles: list[dict[str, Any]]) -> dict[str, int]:
    totals = {reason: 0 for reason in queue_lifecycle.DWELL_REASONS}
    for jl in job_lifecycles:
        for reason in queue_lifecycle.DWELL_REASONS:
            totals[reason] += int(jl["dwell_by_reason"][reason])
    return totals


def _compact_job_metrics(jl: dict[str, Any]) -> dict[str, Any]:
    return {
        "cascade_only_queued_minutes": int(jl["cascade_only_queued_minutes"]),
        "completed_minute": jl["completed_minute"],
        "delay_minutes_if_completed": jl["delay_minutes_if_completed"],
        "due_minute": int(jl["due_minute"]),
        "dwell_by_reason": {
            r: int(jl["dwell_by_reason"][r]) for r in queue_lifecycle.DWELL_REASONS
        },
        "evidence_recorded_in_log": jl["evidence_recorded_in_log"],
        "has_irreversible_order_violation": bool(jl["has_irreversible_order_violation"]),
        "own_cause_queued_minutes": int(jl["own_cause_queued_minutes"]),
        "queued_minutes": int(jl["queued_minutes"]),
        "remains_queued_at_horizon": bool(jl["remains_queued_at_horizon"]),
        "status_at_horizon": str(jl["status_at_horizon"]),
    }


def _compact_scenario_metrics(sc_rep: dict[str, Any]) -> dict[str, Any]:
    s = sc_rep["summary"]
    ca = sc_rep["cascade_analysis"]
    return {
        "dwell_by_reason": _aggregate_dwell_by_reason(sc_rep["job_lifecycles"]),
        "irreversible_order_violation_job_count": len(ca["irreversible_order_violation_jobs"]),
        "job_count": int(s["job_count"]),
        "peak_review_queue_depth": int(s["peak_review_queue_depth"]),
        "persistent_queued_job_count": len(s["persistent_queued_jobs_at_horizon"]),
        "scenario_steady_state_minute": int(s["scenario_steady_state_minute"]),
        "total_cascade_only_queue_minutes": int(s["total_cascade_only_queue_minutes"]),
        "total_own_cause_queue_minutes": int(s["total_own_cause_queue_minutes"]),
        "total_queue_job_minutes": int(s["total_queue_job_minutes"]),
    }


def _zero_scenario_metrics() -> dict[str, Any]:
    return {
        "dwell_by_reason": {r: 0 for r in queue_lifecycle.DWELL_REASONS},
        "irreversible_order_violation_job_count": 0,
        "job_count": 0,
        "peak_review_queue_depth": 0,
        "persistent_queued_job_count": 0,
        "scenario_steady_state_minute": 0,
        "total_cascade_only_queue_minutes": 0,
        "total_own_cause_queue_minutes": 0,
        "total_queue_job_minutes": 0,
    }


def compare_handoff_documents(
    baseline_doc: dict[str, Any],
    candidate_doc: dict[str, Any],
    *,
    horizon: int | None = None,
    baseline_name: str = "baseline.json",
    candidate_name: str = "candidate.json",
    baseline_sha256: str | None = None,
    candidate_sha256: str | None = None,
    baseline_bytes: int | None = None,
    candidate_bytes: int | None = None,
    max_output_bytes: int | None = None,
) -> dict[str, Any]:
    """Compare two ``synthetic-aerial-handoffs/1`` logs on a shared common horizon."""
    try:
        audit.validate_document(baseline_doc)
        audit.validate_document(candidate_doc)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValidationError(str(exc)) from exc

    clean_base_name = _validate_input_name(baseline_name, "baseline_name")
    clean_cand_name = _validate_input_name(candidate_name, "candidate_name")
    if baseline_sha256 is not None:
        baseline_sha256 = _validate_sha256_hex(baseline_sha256, "baseline_sha256")
    if candidate_sha256 is not None:
        candidate_sha256 = _validate_sha256_hex(candidate_sha256, "candidate_sha256")
    if baseline_bytes is not None and (type(baseline_bytes) is not int or baseline_bytes < 0):
        raise UsageError("baseline_bytes must be a non-negative integer")
    if candidate_bytes is not None and (type(candidate_bytes) is not int or candidate_bytes < 0):
        raise UsageError("candidate_bytes must be a non-negative integer")
    if max_output_bytes is not None and (
        type(max_output_bytes) is not int or max_output_bytes < 0
    ):
        raise UsageError("max_output_bytes must be a non-negative integer")

    if max_output_bytes is not None:
        union_keys: set[tuple[str, str]] = set()
        for sc in baseline_doc["scenarios"]:
            sc_id = str(sc["id"])
            for job in sc["jobs"]:
                union_keys.add((sc_id, str(job["id"])))
        for sc in candidate_doc["scenarios"]:
            sc_id = str(sc["id"])
            for job in sc["jobs"]:
                union_keys.add((sc_id, str(job["id"])))
        if len(union_keys) * 500 > max_output_bytes:
            raise OutputLimitError(
                f"lifecycle comparison output exceeds the {max_output_bytes}-byte output limit "
                f"(estimated job comparisons alone exceed {max_output_bytes} bytes)"
            )

    base_ss = queue_lifecycle.compute_steady_state_minute(baseline_doc)
    cand_ss = queue_lifecycle.compute_steady_state_minute(candidate_doc)
    common_horizon = (
        max(base_ss, cand_ss) if horizon is None else _validate_minute(horizon, "horizon")
    )

    base_by_sc: dict[str, dict[str, Any]] = {}
    for sc in baseline_doc["scenarios"]:
        rep = queue_lifecycle.analyze_scenario(
            sc,
            horizon=common_horizon,
            _include_transitions=False,
            _include_transitive_dag=False,
        )
        base_by_sc[str(rep["scenario"])] = rep

    cand_by_sc: dict[str, dict[str, Any]] = {}
    for sc in candidate_doc["scenarios"]:
        rep = queue_lifecycle.analyze_scenario(
            sc,
            horizon=common_horizon,
            _include_transitions=False,
            _include_transitive_dag=False,
        )
        cand_by_sc[str(rep["scenario"])] = rep

    all_sc_ids = sorted(set(base_by_sc) | set(cand_by_sc))
    scenario_comparisons: list[dict[str, Any]] = []
    changed_job_count = 0

    for sc_id in all_sc_ids:
        b_rep = base_by_sc.get(sc_id)
        c_rep = cand_by_sc.get(sc_id)
        if b_rep is not None and c_rep is not None:
            presence = "shared"
            b_m = _compact_scenario_metrics(b_rep)
            c_m = _compact_scenario_metrics(c_rep)
        elif c_rep is not None:
            presence = "added_in_candidate"
            b_m = _zero_scenario_metrics()
            c_m = _compact_scenario_metrics(c_rep)
        else:
            assert b_rep is not None
            presence = "removed_in_candidate"
            b_m = _compact_scenario_metrics(b_rep)
            c_m = _zero_scenario_metrics()

        sc_deltas = {
            "dwell_by_reason": {
                r: c_m["dwell_by_reason"][r] - b_m["dwell_by_reason"][r]
                for r in queue_lifecycle.DWELL_REASONS
            },
            "irreversible_order_violation_job_count": (
                c_m["irreversible_order_violation_job_count"]
                - b_m["irreversible_order_violation_job_count"]
            ),
            "job_count": c_m["job_count"] - b_m["job_count"],
            "peak_review_queue_depth": (
                c_m["peak_review_queue_depth"] - b_m["peak_review_queue_depth"]
            ),
            "persistent_queued_job_count": (
                c_m["persistent_queued_job_count"] - b_m["persistent_queued_job_count"]
            ),
            "scenario_steady_state_minute": (
                c_m["scenario_steady_state_minute"] - b_m["scenario_steady_state_minute"]
            ),
            "total_cascade_only_queue_minutes": (
                c_m["total_cascade_only_queue_minutes"] - b_m["total_cascade_only_queue_minutes"]
            ),
            "total_own_cause_queue_minutes": (
                c_m["total_own_cause_queue_minutes"] - b_m["total_own_cause_queue_minutes"]
            ),
            "total_queue_job_minutes": (
                c_m["total_queue_job_minutes"] - b_m["total_queue_job_minutes"]
            ),
        }

        b_jobs = (
            {str(jl["job_id"]): _compact_job_metrics(jl) for jl in b_rep["job_lifecycles"]}
            if b_rep is not None
            else {}
        )
        c_jobs = (
            {str(jl["job_id"]): _compact_job_metrics(jl) for jl in c_rep["job_lifecycles"]}
            if c_rep is not None
            else {}
        )
        job_comparisons: list[dict[str, Any]] = []
        for jid in sorted(set(b_jobs) | set(c_jobs)):
            bj = b_jobs.get(jid)
            cj = c_jobs.get(jid)
            if bj is not None and cj is not None:
                j_pres = "shared"
                d_q = cj["queued_minutes"] - bj["queued_minutes"]
                d_own = cj["own_cause_queued_minutes"] - bj["own_cause_queued_minutes"]
                d_cas = cj["cascade_only_queued_minutes"] - bj["cascade_only_queued_minutes"]
                d_reasons = {
                    r: cj["dwell_by_reason"][r] - bj["dwell_by_reason"][r]
                    for r in queue_lifecycle.DWELL_REASONS
                }
                changed = bj != cj
            elif cj is not None:
                j_pres = "added_in_candidate"
                d_q = cj["queued_minutes"]
                d_own = cj["own_cause_queued_minutes"]
                d_cas = cj["cascade_only_queued_minutes"]
                d_reasons = dict(cj["dwell_by_reason"])
                changed = True
            else:
                assert bj is not None
                j_pres = "removed_in_candidate"
                d_q = -bj["queued_minutes"]
                d_own = -bj["own_cause_queued_minutes"]
                d_cas = -bj["cascade_only_queued_minutes"]
                d_reasons = {r: -bj["dwell_by_reason"][r] for r in queue_lifecycle.DWELL_REASONS}
                changed = True
            if changed:
                changed_job_count += 1
            job_comparisons.append(
                {
                    "baseline": bj,
                    "candidate": cj,
                    "changed": changed,
                    "delta_cascade_only_queued_minutes": d_cas,
                    "delta_dwell_by_reason": d_reasons,
                    "delta_own_cause_queued_minutes": d_own,
                    "delta_queued_minutes": d_q,
                    "job_id": jid,
                    "presence": j_pres,
                }
            )

        scenario_comparisons.append(
            {
                "baseline": None if b_rep is None else b_m,
                "candidate": None if c_rep is None else c_m,
                "deltas": sc_deltas,
                "job_comparisons": job_comparisons,
                "presence": presence,
                "scenario_id": sc_id,
            }
        )

    def _doc_totals(reps: dict[str, dict[str, Any]], steady_min: int) -> dict[str, Any]:
        metrics = [_compact_scenario_metrics(r) for r in reps.values()]
        return {
            "dwell_by_reason": {
                r: sum(m["dwell_by_reason"][r] for m in metrics)
                for r in queue_lifecycle.DWELL_REASONS
            },
            "irreversible_order_violation_job_count": sum(
                m["irreversible_order_violation_job_count"] for m in metrics
            ),
            "job_count": sum(m["job_count"] for m in metrics),
            "max_scenario_peak_queue_depth": max(
                (m["peak_review_queue_depth"] for m in metrics), default=0
            ),
            "persistent_queued_job_count": sum(
                m["persistent_queued_job_count"] for m in metrics
            ),
            "scenario_count": len(reps),
            "steady_state_minute": steady_min,
            "total_cascade_only_queue_minutes": sum(
                m["total_cascade_only_queue_minutes"] for m in metrics
            ),
            "total_own_cause_queue_minutes": sum(
                m["total_own_cause_queue_minutes"] for m in metrics
            ),
            "total_queue_job_minutes": sum(m["total_queue_job_minutes"] for m in metrics),
        }

    base_totals = _doc_totals(base_by_sc, base_ss)
    cand_totals = _doc_totals(cand_by_sc, cand_ss)
    doc_deltas = {
        "dwell_by_reason": {
            r: cand_totals["dwell_by_reason"][r] - base_totals["dwell_by_reason"][r]
            for r in queue_lifecycle.DWELL_REASONS
        },
        "irreversible_order_violation_job_count": (
            cand_totals["irreversible_order_violation_job_count"]
            - base_totals["irreversible_order_violation_job_count"]
        ),
        "job_count": cand_totals["job_count"] - base_totals["job_count"],
        "max_scenario_peak_queue_depth": (
            cand_totals["max_scenario_peak_queue_depth"]
            - base_totals["max_scenario_peak_queue_depth"]
        ),
        "persistent_queued_job_count": (
            cand_totals["persistent_queued_job_count"] - base_totals["persistent_queued_job_count"]
        ),
        "scenario_count": cand_totals["scenario_count"] - base_totals["scenario_count"],
        "steady_state_minute": (
            cand_totals["steady_state_minute"] - base_totals["steady_state_minute"]
        ),
        "total_cascade_only_queue_minutes": (
            cand_totals["total_cascade_only_queue_minutes"]
            - base_totals["total_cascade_only_queue_minutes"]
        ),
        "total_own_cause_queue_minutes": (
            cand_totals["total_own_cause_queue_minutes"]
            - base_totals["total_own_cause_queue_minutes"]
        ),
        "total_queue_job_minutes": (
            cand_totals["total_queue_job_minutes"] - base_totals["total_queue_job_minutes"]
        ),
    }

    if baseline_sha256 is None or baseline_bytes is None:
        raw_b = canonical_json_bytes(baseline_doc)
        if baseline_sha256 is None:
            baseline_sha256 = hashlib.sha256(raw_b).hexdigest()
        if baseline_bytes is None:
            baseline_bytes = len(raw_b)
    if candidate_sha256 is None or candidate_bytes is None:
        raw_c = canonical_json_bytes(candidate_doc)
        if candidate_sha256 is None:
            candidate_sha256 = hashlib.sha256(raw_c).hexdigest()
        if candidate_bytes is None:
            candidate_bytes = len(raw_c)

    return {
        "authorizes": [],
        "baseline": {
            "bytes": baseline_bytes,
            "name": clean_base_name,
            "sha256": baseline_sha256,
            "steady_state_minute": base_ss,
        },
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "candidate": {
            "bytes": candidate_bytes,
            "name": clean_cand_name,
            "sha256": candidate_sha256,
            "steady_state_minute": cand_ss,
        },
        "changed_job_count": changed_job_count,
        "common_horizon_minute": common_horizon,
        "document_deltas": {
            "baseline_totals": base_totals,
            "candidate_totals": cand_totals,
            "deltas": doc_deltas,
        },
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": _generator_sha256(),
            "version": GENERATOR_VERSION,
        },
        "invariants": {
            "common_horizon_enforced": True,
            "software_auto_clears_unconfirmed_or_overdue": False,
            "zero_fabricated_receipts": True,
        },
        "notes": list(NOTES),
        "observed_snapshot_minutes": common_horizon + 1,
        "scenario_comparisons": scenario_comparisons,
        "schema": COMPARE_SCHEMA,
        **FAIL_CLOSED_FLAGS,
    }


def _verify_fail_closed_report(report: dict[str, Any], label: str) -> list[str]:
    errs: list[str] = []
    for flag, expected in FAIL_CLOSED_FLAGS.items():
        if report.get(flag) is not expected:
            errs.append(f"{label}: fail-closed flag {flag!r} != {expected!r}")
    if report.get("authorizes") != []:
        errs.append(f"{label}: authorizes must be []")
    if report.get("bg_gates_status") != "BG-001..015 UNRESOLVED":
        errs.append(f"{label}: bg_gates_status drifted")
    serialized = canonical_json_bytes(report).decode("utf-8")
    leak = _find_host_path_leak(serialized)
    if leak is not None:
        errs.append(f"{label}: {leak} leaked into serialized report")
    return errs


def evaluate_check(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Run canonical self-verification across 7 pins, 4 fixtures, settlement-007 parity, and compare algebra."""
    resolved_root = _resolve_repo_root(repo_root)
    anchored = resolved_root == REPO_ROOT.resolve()
    checks: dict[str, str] = {key: CHECK_NOT_EVALUATED for key in CHECK_KEYS}
    errors: list[str] = []
    unsafe_io = False
    saw_unsafe_file_io = False
    saw_symlink_parent = False
    evaluated_any_read = False

    gen_sha, gen_kind = _generator_sha256_with_kind()
    if gen_sha is None:
        saw_unsafe_file_io = True
        unsafe_io = True
        if gen_kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 1. Verify all 7 pinned files.
    pins_verified = 0
    pin_failures = 0
    raw_by_path: dict[str, bytes] = {}
    sha_by_path: dict[str, str] = {}
    for rel_path, expected_bytes, expected_sha in PINNED_CHECK_FILES:
        evaluated_any_read = True
        try:
            raw = strict_inputs.read_regular_file(
                resolved_root / rel_path,
                max_bytes=strict_inputs.MAX_PIN_BYTES,
                label=rel_path,
            )
        except strict_inputs.StrictInputError as exc:
            pin_failures += 1
            errors.append(f"pin {rel_path}: {exc.reason}")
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
                f"pin drift in {rel_path}: expected {expected_bytes} bytes ({expected_sha[:12]}), "
                f"got {len(raw)} bytes ({actual_sha[:12]})"
            )
            continue
        pins_verified += 1
        raw_by_path[rel_path] = raw
        sha_by_path[rel_path] = actual_sha

    checks["pinned_inputs"] = CHECK_PASS if pin_failures == 0 else CHECK_FAIL

    canonical_handoff_paths = (
        "handoffs.json",
        "handoffs-with-dependencies.json",
        "handoffs-with-delayed-evidence.json",
        "examples/multi-job-retrieval-handoffs.json",
    )
    fixture_summaries: list[dict[str, Any]] = []
    s007_parity_summary: dict[str, Any] | None = None

    if pin_failures == 0:
        parsed_docs: dict[str, dict[str, Any]] = {}
        parse_ok = True
        for rel in canonical_handoff_paths + (
            "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json",
        ):
            try:
                parsed = strict_inputs.parse_strict_json(
                    raw_by_path[rel], resolved_root / rel, max_bytes=strict_inputs.MAX_PIN_BYTES
                )
            except strict_inputs.StrictInputError as exc:
                parse_ok = False
                errors.append(f"parse {rel}: {exc.reason}")
                continue
            if not isinstance(parsed, dict):
                parse_ok = False
                errors.append(f"parse {rel}: root must be an object")
                continue
            parsed_docs[rel] = parsed

        if parse_ok:
            conservation_failures = 0
            rd_failures = 0
            s007_failures = 0
            compare_failures = 0
            determinism_failures = 0
            safety_failures = 0

            # Representative shift schedules covering partial, full, and transient-churn regimes.
            canonical_shift_plans: dict[str, tuple[tuple[str, int, int], ...]] = {
                "handoffs.json": (("post-steady", 58, 78),),
                "handoffs-with-dependencies.json": (("tight-deps", 55, 75),),
                "handoffs-with-delayed-evidence.json": (("early-churn", 30, 50),),
                "examples/multi-job-retrieval-handoffs.json": (("partial-chain", 15, 35),),
            }

            for rel in canonical_handoff_paths:
                doc = parsed_docs[rel]
                base_shifts = canonical_shift_plans[rel]
                extra_shift = (("overflow-drain", 100, 160),)
                try:
                    rep1 = simulate_review_triage(
                        doc,
                        shifts=base_shifts,
                        review_minutes_per_item=10,
                        policy=POLICY_AUDIT_QUEUE_ORDER,
                        include_policy_comparison=True,
                        input_name=rel,
                        input_sha256=sha_by_path[rel],
                        input_bytes=len(raw_by_path[rel]),
                    )
                    rep2 = simulate_review_triage(
                        doc,
                        shifts=base_shifts,
                        review_minutes_per_item=10,
                        policy=POLICY_AUDIT_QUEUE_ORDER,
                        include_policy_comparison=True,
                        input_name=rel,
                        input_sha256=sha_by_path[rel],
                        input_bytes=len(raw_by_path[rel]),
                    )
                except (UsageError, ValidationError) as exc:
                    conservation_failures += 1
                    errors.append(f"{rel}: simulation failed: {exc}")
                    continue

                if canonical_json_bytes(rep1) != canonical_json_bytes(rep2):
                    determinism_failures += 1
                    errors.append(f"{rel}: non-deterministic triage report")

                s_errs = _verify_fail_closed_report(rep1, f"triage:{rel}")
                if s_errs:
                    safety_failures += len(s_errs)
                    errors.extend(s_errs)

                # Verify append-shift monotonicity and cross-verify triaged slots across all 4 policies.
                checked_rd_slots: set[tuple[str, int]] = set()
                checked_rd_horizon_jobs: set[str] = set()
                horizon_m = int(rep1["parameters"]["horizon_minute"])
                for pol in POLICIES:
                    r_base = (
                        rep1
                        if pol == POLICY_AUDIT_QUEUE_ORDER
                        else simulate_review_triage(
                            doc,
                            shifts=base_shifts,
                            review_minutes_per_item=10,
                            policy=pol,
                            include_policy_comparison=False,
                            input_name=rel,
                            input_sha256=sha_by_path[rel],
                            input_bytes=len(raw_by_path[rel]),
                        )
                    )
                    r_ext = simulate_review_triage(
                        doc,
                        shifts=base_shifts + extra_shift,
                        review_minutes_per_item=10,
                        policy=pol,
                        include_policy_comparison=False,
                        input_name=rel,
                        input_sha256=sha_by_path[rel],
                        input_bytes=len(raw_by_path[rel]),
                    )
                    if (
                        r_ext["summary"]["untriaged_persistent_count"]
                        > r_base["summary"]["untriaged_persistent_count"]
                    ):
                        conservation_failures += 1
                        errors.append(
                            f"{rel} ({pol}): append-shift monotonicity violated"
                        )
                    if not all(
                        r_base["invariants"][k] is True
                        for k in (
                            "all_triage_within_declared_shifts",
                            "conservation_jobs_exact",
                            "conservation_shift_minutes_exact",
                            "no_overlapping_triage_slots",
                            "zero_future_peeking_causal_policy",
                        )
                    ):
                        conservation_failures += 1
                        errors.append(f"{rel} ({pol}): invariant check failed")

                    # Cross-verify every unique triaged slot across all 4 policies against frozen review_decision.py.
                    for slot in r_base["triage_schedule"]:
                        t_start = int(slot["triage_start_minute"])
                        jid = str(slot["job_id"])
                        if (jid, t_start) not in checked_rd_slots:
                            checked_rd_slots.add((jid, t_start))
                            rd_t = review_decision.build_review_decision(
                                doc,
                                queue_sha256=sha_by_path[rel],
                                job_id=jid,
                                decision="acknowledged_in_simulation",
                                as_of=t_start,
                            )
                            if (
                                rd_t["status"] != slot["audit_status_at_triage"]
                                or rd_t["in_review_queue"] is not True
                                or rd_t["resolves_human_gate"] is not False
                                or rd_t["human_review_still_required"] is not True
                                or rd_t["physical_operation_authorized"] is not False
                            ):
                                rd_failures += 1
                                errors.append(
                                    f"{rel} ({pol}): review_decision mismatch at triage minute "
                                    f"{t_start} for {jid}"
                                )
                        if jid not in checked_rd_horizon_jobs:
                            checked_rd_horizon_jobs.add(jid)
                            rd_h = review_decision.build_review_decision(
                                doc,
                                queue_sha256=sha_by_path[rel],
                                job_id=jid,
                                decision="acknowledged_in_simulation",
                                as_of=horizon_m,
                            )
                            if (
                                rd_h["status"] != slot["audit_status_at_horizon"]
                                or rd_h["in_review_queue"]
                                != slot["audit_in_review_queue_at_horizon"]
                            ):
                                rd_failures += 1
                                errors.append(
                                    f"{rel} ({pol}): review_decision mismatch at horizon "
                                    f"{horizon_m} for {jid}"
                                )

                fixture_summaries.append(
                    {
                        "ever_queued_job_count": rep1["summary"]["ever_queued_job_count"],
                        "organically_cleared_without_triage_count": rep1["summary"][
                            "organically_cleared_without_triage_count"
                        ],
                        "path": rel,
                        "sha256_short": sha_by_path[rel][:12],
                        "triaged_persistent_count": rep1["summary"]["triaged_persistent_count"],
                        "triaged_transient_churn_count": rep1["summary"][
                            "triaged_transient_churn_count"
                        ],
                        "untriaged_persistent_count": rep1["summary"][
                            "untriaged_persistent_count"
                        ],
                    }
                )

            # 2. Verify exact settlement-007 3-day carryover parity.
            try:
                doc_72h, _ = s007_audit._build_72h_multiday_handoffs_document(
                    parsed_docs["handoffs.json"]
                )
                s007_expected = parsed_docs[
                    "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json"
                ]["multiday_3day_storm_recovery_audit"]
                s007_sim = simulate_review_triage(
                    doc_72h,
                    shifts=S007_REVIEW_SHIFTS,
                    review_minutes_per_item=10,
                    policy=POLICY_AUDIT_QUEUE_ORDER,
                    horizon=4320,
                    include_policy_comparison=False,
                    input_name="settlement-007-72h-replay.json",
                )
                sh_map = {str(s["label"]): s for s in s007_sim["shift_reports"]}
                d1_min = int(sh_map["d1-evening"]["triage_minutes"])
                d2_min = int(sh_map["d2-evening"]["triage_minutes"])
                d3_morn_min = int(sh_map["d3-morning"]["triage_minutes"])
                d3_eve_min = int(sh_map["d3-evening"]["triage_minutes"])
                d3_total_min = d3_morn_min + d3_eve_min
                d1_carryover_out = int(sh_map["d1-evening"]["active_untriaged_at_shift_end"])
                d2_carryover_out = int(sh_map["d2-evening"]["active_untriaged_at_shift_end"])
                d3_morn_carryover_out = int(sh_map["d3-morning"]["active_untriaged_at_shift_end"])
                d3_carryover_out = int(sh_map["d3-evening"]["active_untriaged_at_shift_end"])
                exp_days = s007_expected["day_by_day_recovery"]

                storm_windows = ((900, 1140), (2160, 2580), (3780, 4020))
                storm_overlap_min = sum(
                    s007_audit.interval_overlap_minutes(
                        int(slot["triage_start_minute"]),
                        int(slot["triage_end_minute"]),
                        s_start,
                        s_end,
                    )
                    for slot in s007_sim["triage_schedule"]
                    for s_start, s_end in storm_windows
                )

                if (
                    d1_min != int(exp_days[0]["crew_review_minutes_total"])
                    or d2_min != int(exp_days[1]["crew_review_minutes_total"])
                    or d3_morn_min != int(exp_days[2]["crew_review_minutes_morning"])
                    or d3_eve_min != int(exp_days[2]["crew_review_minutes_evening"])
                    or d3_total_min != int(s007_expected["peak_crew_review_minutes_per_day"])
                    or d1_carryover_out != int(exp_days[0]["carryover_out_count"])
                    or d2_carryover_out != int(exp_days[1]["carryover_out_count"])
                    or d3_morn_carryover_out != 0
                    or d3_carryover_out != int(exp_days[2]["carryover_out_count"])
                    or int(s007_sim["summary"]["total_triage_minutes"])
                    != int(s007_expected["total_crew_review_minutes_72h"])
                    or int(s007_sim["summary"]["triaged_persistent_count"]) != 9
                    or int(s007_sim["summary"]["triaged_transient_churn_count"]) != 0
                    or int(s007_sim["summary"]["organically_cleared_without_triage_count"]) != 3
                    or int(s007_sim["summary"]["untriaged_persistent_count"]) != 0
                    or int(s007_sim["summary"]["audit_auto_cleared_count"]) != 0
                    or storm_overlap_min != 0
                ):
                    s007_failures += 1
                    errors.append("settlement-007 3-day carryover parity mismatch")
                else:
                    s007_parity_summary = {
                        "audit_auto_cleared_count": 0,
                        "day1_review_minutes": d1_min,
                        "day2_carryover_out_count": d2_carryover_out,
                        "day2_review_minutes": d2_min,
                        "day3_carryover_out_count": d3_carryover_out,
                        "day3_review_minutes": d3_total_min,
                        "organically_cleared_without_triage_count": s007_sim["summary"][
                            "organically_cleared_without_triage_count"
                        ],
                        "storm_overlap_minutes": storm_overlap_min,
                        "total_review_minutes_72h": s007_sim["summary"]["total_triage_minutes"],
                        "triaged_persistent_count": s007_sim["summary"][
                            "triaged_persistent_count"
                        ],
                    }
                s_errs = _verify_fail_closed_report(s007_sim, "triage:settlement-007-72h")
                if s_errs:
                    safety_failures += len(s_errs)
                    errors.extend(s_errs)
            except (KeyError, TypeError, UsageError, ValidationError, ValueError) as exc:
                s007_failures += 1
                errors.append(f"settlement-007 parity check failed: {exc}")

            # 3. Verify differential comparison algebra: identity (A vs A == 0) and antisymmetry (A vs B == -(B vs A)).
            compare_pairs = (
                ("handoffs.json", "handoffs-with-dependencies.json"),
                ("handoffs.json", "handoffs-with-delayed-evidence.json"),
            )
            for base_rel, cand_rel in compare_pairs:
                try:
                    c_id = compare_handoff_documents(
                        parsed_docs[base_rel],
                        parsed_docs[base_rel],
                        baseline_name=base_rel,
                        candidate_name=base_rel,
                        baseline_sha256=sha_by_path[base_rel],
                        candidate_sha256=sha_by_path[base_rel],
                        baseline_bytes=len(raw_by_path[base_rel]),
                        candidate_bytes=len(raw_by_path[base_rel]),
                    )
                    id_deltas = c_id["document_deltas"]["deltas"]
                    if c_id["changed_job_count"] != 0 or any(
                        v != 0
                        for k, v in id_deltas.items()
                        if k != "dwell_by_reason"
                    ) or any(v != 0 for v in id_deltas["dwell_by_reason"].values()):
                        compare_failures += 1
                        errors.append(f"compare identity failed for {base_rel}")

                    c_ab = compare_handoff_documents(
                        parsed_docs[base_rel],
                        parsed_docs[cand_rel],
                        baseline_name=base_rel,
                        candidate_name=cand_rel,
                        baseline_sha256=sha_by_path[base_rel],
                        candidate_sha256=sha_by_path[cand_rel],
                        baseline_bytes=len(raw_by_path[base_rel]),
                        candidate_bytes=len(raw_by_path[cand_rel]),
                    )
                    c_ab_2 = compare_handoff_documents(
                        parsed_docs[base_rel],
                        parsed_docs[cand_rel],
                        baseline_name=base_rel,
                        candidate_name=cand_rel,
                        baseline_sha256=sha_by_path[base_rel],
                        candidate_sha256=sha_by_path[cand_rel],
                        baseline_bytes=len(raw_by_path[base_rel]),
                        candidate_bytes=len(raw_by_path[cand_rel]),
                    )
                    if canonical_json_bytes(c_ab) != canonical_json_bytes(c_ab_2):
                        determinism_failures += 1
                        errors.append(f"compare determinism failed for {base_rel} vs {cand_rel}")

                    c_ba = compare_handoff_documents(
                        parsed_docs[cand_rel],
                        parsed_docs[base_rel],
                        baseline_name=cand_rel,
                        candidate_name=base_rel,
                        baseline_sha256=sha_by_path[cand_rel],
                        candidate_sha256=sha_by_path[base_rel],
                        baseline_bytes=len(raw_by_path[cand_rel]),
                        candidate_bytes=len(raw_by_path[base_rel]),
                    )
                    d_ab = c_ab["document_deltas"]["deltas"]
                    d_ba = c_ba["document_deltas"]["deltas"]
                    for k, v in d_ab.items():
                        if k == "dwell_by_reason":
                            for r, rv in v.items():
                                if rv != -d_ba["dwell_by_reason"][r]:
                                    compare_failures += 1
                                    errors.append(
                                        f"compare antisymmetry failed on dwell_by_reason.{r} "
                                        f"for {base_rel} vs {cand_rel}"
                                    )
                        elif v != -d_ba[k]:
                            compare_failures += 1
                            errors.append(
                                f"compare antisymmetry failed on {k} for {base_rel} vs {cand_rel}"
                            )
                    # Verify scenario-level and job-level antisymmetry as well.
                    presence_inv = {
                        "shared": "shared",
                        "added_in_candidate": "removed_in_candidate",
                        "removed_in_candidate": "added_in_candidate",
                    }
                    sc_ab_map = {sc["scenario_id"]: sc for sc in c_ab["scenario_comparisons"]}
                    sc_ba_map = {sc["scenario_id"]: sc for sc in c_ba["scenario_comparisons"]}
                    if set(sc_ab_map) != set(sc_ba_map):
                        compare_failures += 1
                        errors.append(f"compare scenario set mismatch for {base_rel} vs {cand_rel}")
                    else:
                        for sc_id, sc_ab in sc_ab_map.items():
                            sc_ba = sc_ba_map[sc_id]
                            if presence_inv.get(sc_ab["presence"]) != sc_ba["presence"]:
                                compare_failures += 1
                                errors.append(
                                    f"compare scenario presence antisymmetry failed on {sc_id}"
                                )
                            for sk, sv in sc_ab["deltas"].items():
                                if sk == "dwell_by_reason":
                                    for r, rv in sv.items():
                                        if rv != -sc_ba["deltas"]["dwell_by_reason"][r]:
                                            compare_failures += 1
                                            errors.append(
                                                f"compare scenario dwell antisymmetry failed on {sc_id}.{r}"
                                            )
                                elif sv != -sc_ba["deltas"][sk]:
                                    compare_failures += 1
                                    errors.append(
                                        f"compare scenario antisymmetry failed on {sc_id}.{sk}"
                                    )
                            j_ab_map = {j["job_id"]: j for j in sc_ab["job_comparisons"]}
                            j_ba_map = {j["job_id"]: j for j in sc_ba["job_comparisons"]}
                            for jid, jab in j_ab_map.items():
                                jba = j_ba_map.get(jid)
                                if (
                                    jba is None
                                    or presence_inv.get(jab["presence"]) != jba["presence"]
                                    or jab["changed"] != jba["changed"]
                                    or jab["delta_queued_minutes"] != -jba["delta_queued_minutes"]
                                    or jab["delta_own_cause_queued_minutes"]
                                    != -jba["delta_own_cause_queued_minutes"]
                                    or jab["delta_cascade_only_queued_minutes"]
                                    != -jba["delta_cascade_only_queued_minutes"]
                                    or any(
                                        jab["delta_dwell_by_reason"][r]
                                        != -jba["delta_dwell_by_reason"][r]
                                        for r in queue_lifecycle.DWELL_REASONS
                                    )
                                ):
                                    compare_failures += 1
                                    errors.append(
                                        f"compare job antisymmetry failed on {sc_id}/{jid}"
                                    )
                    s_errs = _verify_fail_closed_report(c_ab, f"compare:{base_rel}->{cand_rel}")
                    if s_errs:
                        safety_failures += len(s_errs)
                        errors.extend(s_errs)
                except (UsageError, ValidationError) as exc:
                    compare_failures += 1
                    errors.append(f"compare {base_rel} vs {cand_rel} failed: {exc}")

            checks["triage_conservation_and_bounds"] = (
                CHECK_PASS if conservation_failures == 0 else CHECK_FAIL
            )
            checks["review_decision_and_non_auto_clear"] = (
                CHECK_PASS if rd_failures == 0 else CHECK_FAIL
            )
            checks["settlement_007_carryover_parity"] = (
                CHECK_PASS if s007_failures == 0 else CHECK_FAIL
            )
            checks["comparison_algebra_invariants"] = (
                CHECK_PASS if compare_failures == 0 else CHECK_FAIL
            )
            checks["determinism"] = CHECK_PASS if determinism_failures == 0 else CHECK_FAIL
            checks["safety_invariants"] = CHECK_PASS if safety_failures == 0 else CHECK_FAIL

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
        "settlement_007_parity": s007_parity_summary,
        "summary": {
            "canonical_fixture_count": len(canonical_handoff_paths),
            "canonical_fixture_verified_count": len(fixture_summaries),
            "pin_count": len(PINNED_CHECK_FILES),
            "pin_failure_count": pin_failures,
            "pin_verified_count": pins_verified,
        },
        "unsafe_io": unsafe_io,
        "valid": valid,
        **FAIL_CLOSED_FLAGS,
    }


def _cmd_simulate(args: argparse.Namespace) -> int:
    try:
        if args.zero_capacity and args.shift:
            raise UsageError("cannot combine --zero-capacity with --shift")
        if not args.zero_capacity and not args.shift:
            raise UsageError("provide at least one --shift START:END or pass --zero-capacity")
        shifts = (
            []
            if args.zero_capacity
            else [
                parse_shift_spec(spec, default_index=i)
                for i, spec in enumerate(args.shift, start=1)
            ]
        )
        doc, raw, digest = _read_handoffs_strict(
            args.log, expected_sha256=args.expect_sha256, label="handoff log"
        )
        report = simulate_review_triage(
            doc,
            shifts=shifts,
            review_minutes_per_item=args.review_minutes_per_item,
            policy=args.policy,
            horizon=args.horizon,
            include_policy_comparison=not args.no_policy_comparison,
            input_name=Path(os.fspath(args.log)).name,
            input_sha256=digest,
            input_bytes=len(raw),
            max_output_bytes=MAX_SIMULATE_OUTPUT_BYTES,
        )
        payload = canonical_json_bytes(report)
        _check_output_byte_limit(
            payload, max_bytes=MAX_SIMULATE_OUTPUT_BYTES, label="review triage output"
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
                max_bytes=MAX_SIMULATE_OUTPUT_BYTES,
                label="review triage output",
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


def _cmd_compare(args: argparse.Namespace) -> int:
    try:
        base_doc, base_raw, base_sha = _read_handoffs_strict(
            args.baseline,
            expected_sha256=args.expect_baseline_sha256,
            label="baseline handoff log",
        )
        cand_doc, cand_raw, cand_sha = _read_handoffs_strict(
            args.candidate,
            expected_sha256=args.expect_candidate_sha256,
            label="candidate handoff log",
        )
        report = compare_handoff_documents(
            base_doc,
            cand_doc,
            horizon=args.horizon,
            baseline_name=Path(os.fspath(args.baseline)).name,
            candidate_name=Path(os.fspath(args.candidate)).name,
            baseline_sha256=base_sha,
            candidate_sha256=cand_sha,
            baseline_bytes=len(base_raw),
            candidate_bytes=len(cand_raw),
            max_output_bytes=MAX_COMPARE_OUTPUT_BYTES,
        )
        payload = canonical_json_bytes(report)
        _check_output_byte_limit(
            payload, max_bytes=MAX_COMPARE_OUTPUT_BYTES, label="lifecycle comparison output"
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
                max_bytes=MAX_COMPARE_OUTPUT_BYTES,
                label="lifecycle comparison output",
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
        report = evaluate_check(repo_root)
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), REPO_ROOT)}", file=sys.stderr)
        return 2

    payload = canonical_json_bytes(report)
    try:
        _check_output_byte_limit(
            payload, max_bytes=MAX_CHECK_OUTPUT_BYTES, label="review triage check report"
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
                label="review triage check report",
                create_parents=True,
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}",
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
            f"{status}: review-triage check | pins={s['pin_verified_count']}/{s['pin_count']} "
            f"| fixtures={s['canonical_fixture_verified_count']}/{s['canonical_fixture_count']} "
            f"| s007_parity={report['checks']['settlement_007_carryover_parity']} "
            f"| compare={report['checks']['comparison_algebra_invariants']}",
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

    p_sim = sub.add_parser(
        "simulate",
        help="Simulate bounded S3 crew-review shift triage on a synthetic-aerial-handoffs/1 log.",
    )
    p_sim.add_argument("log", help="Path to synthetic-aerial-handoffs/1 JSON document.")
    p_sim.add_argument(
        "--shift",
        action="append",
        default=[],
        metavar="SPEC",
        help="Half-open review shift window START:END or LABEL=START:END (repeatable; disjoint).",
    )
    p_sim.add_argument(
        "--zero-capacity",
        action="store_true",
        help="Run with zero shift capacity (baseline showing all persistent carryover).",
    )
    p_sim.add_argument(
        "--review-minutes-per-item",
        type=int,
        default=DEFAULT_REVIEW_MINUTES_PER_ITEM,
        metavar="MIN",
        help="Crew S3 review duration per triaged item in minutes (1..1440, default: 10).",
    )
    p_sim.add_argument(
        "--policy",
        choices=POLICIES,
        default=POLICY_AUDIT_QUEUE_ORDER,
        help="Causal triage selection policy (default: audit_queue_order).",
    )
    p_sim.add_argument(
        "--horizon",
        type=int,
        default=None,
        metavar="MINUTE",
        help="Inclusive end minute (0..10080; default: max(steady_state, max_shift_end)).",
    )
    p_sim.add_argument(
        "--no-policy-comparison",
        action="store_true",
        help="Omit 4-policy summary matrix from JSON output.",
    )
    p_sim.add_argument(
        "--expect-sha256",
        default=None,
        help="Optional expected lowercase 64-hex SHA-256 digest of the input log.",
    )
    p_sim.add_argument(
        "--out",
        default=None,
        help="Optional path to write canonical JSON output (refuses existing files/symlinks).",
    )
    p_sim.set_defaults(func=_cmd_simulate)

    p_cmp = sub.add_parser(
        "compare",
        help="Compare two synthetic-aerial-handoffs/1 logs on a shared common horizon.",
    )
    p_cmp.add_argument(
        "--baseline",
        required=True,
        help="Baseline synthetic-aerial-handoffs/1 JSON path.",
    )
    p_cmp.add_argument(
        "--candidate",
        required=True,
        help="Candidate synthetic-aerial-handoffs/1 JSON path.",
    )
    p_cmp.add_argument(
        "--horizon",
        type=int,
        default=None,
        metavar="MINUTE",
        help="Shared inclusive end minute (default: max steady-state minute across both logs).",
    )
    p_cmp.add_argument(
        "--expect-baseline-sha256",
        default=None,
        help="Optional expected lowercase 64-hex SHA-256 digest of the baseline log.",
    )
    p_cmp.add_argument(
        "--expect-candidate-sha256",
        default=None,
        help="Optional expected lowercase 64-hex SHA-256 digest of the candidate log.",
    )
    p_cmp.add_argument(
        "--out",
        default=None,
        help="Optional path to write canonical JSON output (refuses existing files/symlinks).",
    )
    p_cmp.set_defaults(func=_cmd_compare)

    p_chk = sub.add_parser(
        "check",
        help="Verify 7 pins, 4 canonical fixtures, settlement-007 3-day parity, and compare algebra.",
    )
    p_chk.add_argument(
        "--repo-root",
        default=None,
        help="Repository root to verify (default: directory containing review_triage.py).",
    )
    p_chk.add_argument(
        "--out",
        default=None,
        help="Optional path to atomically write canonical JSON check report.",
    )
    p_chk.add_argument(
        "--json",
        action="store_true",
        help="Emit canonical JSON report to stdout instead of concise text summary.",
    )
    p_chk.set_defaults(func=_cmd_check)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

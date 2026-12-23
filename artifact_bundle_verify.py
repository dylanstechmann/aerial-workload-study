#!/usr/bin/env python3
"""Additive offline multi-artifact provenance, structural conservation, and replay verifier.

Pure Python standard library (Python 3.9-3.13 compatible). Verifies bundles of
analytical JSON reports produced by unmodified repository modules across all 7
supported schemas without mutating any input file, any of the 83 frozen files,
the 65/65 JSON inventory, or ``docs/index.html``:

1. ``synthetic-aerial-strict-audit/1`` (``queue_lifecycle.py strict-audit``)
2. ``synthetic-aerial-queue-lifecycle/1`` (``queue_lifecycle.py analyze``)
3. ``synthetic-aerial-review-decision/1`` (frozen ``review_decision.py``)
4. ``synthetic-aerial-review-triage/1`` (``review_triage.py simulate``)
5. ``synthetic-aerial-lifecycle-comparison/1`` (``review_triage.py compare``)
6. ``synthetic-aerial-staffing-envelope/1`` (``staffing_envelope.py sweep``)
7. ``synthetic-aerial-local-inspector-receipt/1`` (Explorer v4/v5 Section 10)

Checks strict regular-file and strict JSON parsing via frozen :mod:`strict_inputs`,
per-schema structure and fail-closed safety flags, host-path and privacy-key
hygiene via :mod:`cli_hygiene`, internal mathematical/conservation invariants,
cross-artifact handoff SHA-256 lineage consistency, optional generator SHA-256
provenance, optional cryptographic ``--replay`` reproduction against unmodified
engines, and optional offline Explorer HTML integrity/determinism.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Strictly synthetic offline bookkeeping — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.

Usage:
    python3 -B artifact_bundle_verify.py verify report1.json report2.json --handoffs handoffs.json --replay
    python3 -B artifact_bundle_verify.py check
    python3 -B artifact_bundle_verify.py check --json --out /tmp/artifact-bundle-verify-check.json
"""

from __future__ import annotations

import argparse
import copy
import hashlib
from html.parser import HTMLParser
import math
import os
from pathlib import Path
import platform
import re
import sys
import tempfile
from typing import Any, Sequence

import audit
import build_explorer
import cli_hygiene
import queue_lifecycle
import review_decision
import review_triage
import safe_outputs
import staffing_envelope
import strict_inputs

SCHEMA_VERIFY = "synthetic-aerial-artifact-bundle-verify/1"
SCHEMA_CHECK = "synthetic-aerial-artifact-bundle-verify-check/1"
GENERATOR_NAME = "artifact_bundle_verify.py"
GENERATOR_VERSION = "1"
MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR

SCHEMA_STRICT_AUDIT = queue_lifecycle.STRICT_AUDIT_SCHEMA
SCHEMA_QUEUE_LIFECYCLE = queue_lifecycle.LIFECYCLE_SCHEMA
SCHEMA_REVIEW_DECISION = review_decision.DECISION_SCHEMA
SCHEMA_REVIEW_TRIAGE = review_triage.TRIAGE_SCHEMA
SCHEMA_LIFECYCLE_COMPARISON = review_triage.COMPARE_SCHEMA
SCHEMA_STAFFING_ENVELOPE = staffing_envelope.SCHEMA_ENVELOPE
SCHEMA_LOCAL_INSPECTOR_RECEIPT = "synthetic-aerial-local-inspector-receipt/1"

SUPPORTED_ARTIFACT_SCHEMAS: tuple[str, ...] = (
    SCHEMA_STRICT_AUDIT,
    SCHEMA_QUEUE_LIFECYCLE,
    SCHEMA_REVIEW_DECISION,
    SCHEMA_REVIEW_TRIAGE,
    SCHEMA_LIFECYCLE_COMPARISON,
    SCHEMA_STAFFING_ENVELOPE,
    SCHEMA_LOCAL_INSPECTOR_RECEIPT,
)

ALLOWED_GENERATOR_SCRIPTS: frozenset[str] = frozenset(
    {
        "queue_lifecycle.py",
        "review_triage.py",
        "staffing_envelope.py",
    }
)
SCHEMA_EXPECTED_GENERATOR: dict[str, str] = {
    SCHEMA_STRICT_AUDIT: "queue_lifecycle.py",
    SCHEMA_QUEUE_LIFECYCLE: "queue_lifecycle.py",
    SCHEMA_REVIEW_TRIAGE: "review_triage.py",
    SCHEMA_LIFECYCLE_COMPARISON: "review_triage.py",
    SCHEMA_STAFFING_ENVELOPE: "staffing_envelope.py",
}

MAX_ARTIFACTS = 32
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024
MAX_HANDOFFS_BYTES = audit.MAX_LOG_BYTES
MAX_EXPLORER_HTML_BYTES = build_explorer.MAX_HTML_BYTES
MAX_LATENCY_DELTAS = 64
DEFAULT_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
HARD_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_CHECK_OUTPUT_BYTES = 262_144
MAX_ERRORS = cli_hygiene.MAX_ERRORS
MAX_ERROR_CHARS = cli_hygiene.MAX_ERROR_CHARS
MAX_ERROR_TEXT_BYTES = cli_hygiene.MAX_ERROR_TEXT_BYTES

CHECK_PASS = "pass"
CHECK_FAIL = "fail"
CHECK_NOT_EVALUATED = "not_evaluated"

VERIFY_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "strict_json",
    "schema_and_fail_closed",
    "hygiene_and_privacy",
    "internal_conservation",
    "lineage_consistency",
    "generator_provenance",
    "deterministic_replay",
    "explorer_html",
)
VERIFY_REQUIRED_CHECK_KEYS: tuple[str, ...] = VERIFY_CHECK_KEYS[:7]

SELF_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "pinned_inputs",
    "seven_schema_bundle_replay",
    "adversarial_rejections",
    "explorer_html_integrity",
    "determinism_and_safety",
)

FAIL_CLOSED_FLAGS: dict[str, bool] = dict(cli_hygiene.FAIL_CLOSED_FLAGS)

REVIEW_DECISION_FAIL_CLOSED_FLAGS: dict[str, bool] = {
    "synthetic": True,
    "human_review_still_required": True,
    "physical_operation_authorized": False,
    "resolves_human_gate": False,
}
REVIEW_DECISION_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "job_id",
        "scenario_id",
        "queue_sha256",
        "decision",
        "as_of_minute",
        "reviewer",
        "evidence_recorded",
        "status",
        "in_review_queue",
        "notice",
    }
    | set(REVIEW_DECISION_FAIL_CLOSED_FLAGS)
)

LOCAL_INSPECTOR_FAIL_CLOSED_FLAGS: dict[str, bool] = {
    "synthetic": True,
    "controls_flight": False,
    "controls_robot": False,
    "physical_operation_authorized": False,
    "resolves_human_gate": False,
    "human_review_still_required": True,
    "software_auto_clears_unconfirmed_or_overdue": False,
}
LOCAL_INSPECTOR_OPTIONAL_FALSE_FLAGS: tuple[str, ...] = (
    "construction_authorized",
    "site_approved",
)
LOCAL_INSPECTOR_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "source_name",
        "input_bytes",
        "input_sha256",
        "scenario",
        "as_of_minute",
        "compare_from_minute",
        "steady_state_minute",
        "max_queue_depth",
        "total_queue_job_minutes",
        "review_queue",
        "review_queue_changes",
        "dependency_issues",
        "bg_gates_status",
        "authorizes",
    }
    | set(LOCAL_INSPECTOR_FAIL_CLOSED_FLAGS)
    | set(LOCAL_INSPECTOR_OPTIONAL_FALSE_FLAGS)
)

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
        "strict_inputs.py",
        13417,
        "7780b011f8460e061713d4443e33f6dc0a02b6d5da0fda3199723d5f27797a4e",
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
)

UNSAFE_FILE_KINDS: frozenset[str] = frozenset(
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
        strict_inputs.KIND_LIMIT,
    }
)
UNSAFE_JSON_KINDS: frozenset[str] = frozenset(
    {
        strict_inputs.KIND_DUPLICATE_KEY,
        strict_inputs.KIND_NONFINITE,
        strict_inputs.KIND_INT_DIGITS,
        strict_inputs.KIND_TOO_DEEP,
        strict_inputs.KIND_WORK_CAP,
        strict_inputs.KIND_MEMORY,
    }
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_JOB_STATUSES_NO_AS_OF = frozenset(
    {"confirmed_on_time", "confirmed_late", "unconfirmed", "no_record"}
)
_VALID_JOB_STATUSES_AS_OF = frozenset(
    {"confirmed_on_time", "confirmed_late", "unconfirmed", "not_ready", "pending", "overdue"}
)
_VALID_DEP_REASONS = frozenset(queue_lifecycle.DEPENDENCY_ISSUE_REASONS)
_VALID_TRIAGE_OUTCOMES = frozenset(
    {
        review_triage.OUTCOME_TRIAGED_PERSISTENT,
        review_triage.OUTCOME_TRIAGED_TRANSIENT_CHURN,
        review_triage.OUTCOME_UNTRIAGED_PERSISTENT,
        review_triage.OUTCOME_ORGANICALLY_CLEARED,
        review_triage.OUTCOME_NEVER_QUEUED,
    }
)
COMPARE_DOC_INT_KEYS: tuple[str, ...] = (
    "irreversible_order_violation_job_count",
    "job_count",
    "max_scenario_peak_queue_depth",
    "persistent_queued_job_count",
    "scenario_count",
    "steady_state_minute",
    "total_cascade_only_queue_minutes",
    "total_own_cause_queue_minutes",
    "total_queue_job_minutes",
)
_COMPARE_DOC_INT_KEYS = COMPARE_DOC_INT_KEYS
_COMPARE_SC_INT_KEYS: tuple[str, ...] = (
    "irreversible_order_violation_job_count",
    "job_count",
    "peak_review_queue_depth",
    "persistent_queued_job_count",
    "scenario_steady_state_minute",
    "total_cascade_only_queue_minutes",
    "total_own_cause_queue_minutes",
    "total_queue_job_minutes",
)

# Offline Explorer HTML audit constants (aligned with repo_integrity_audit.py).
ALLOWED_HTML_URLS = frozenset({"http://www.w3.org/2000/svg"})
FORBIDDEN_HTML_SCRIPT_RE = re.compile(
    r"\b(?:fetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b|@import\b",
    re.IGNORECASE,
)
_CSS_PROTO_REL_URL_RE = re.compile(r"url\s*\(\s*['\"]?\s*//", re.IGNORECASE)
_URL_RE = re.compile(r"(?:https?|wss?|ftp)://[^\s'\"<>\\)]+", re.IGNORECASE)
_EXTERNAL_ATTR_NAMES = frozenset(
    {"src", "href", "action", "poster", "srcset", "data", "xlink:href", "background"}
)
_EXTERNAL_LINK_RELS = frozenset(
    {"stylesheet", "preload", "prefetch", "modulepreload", "preconnect", "dns-prefetch"}
)
_FORBIDDEN_EMBED_TAGS = frozenset({"iframe", "object", "embed", "base"})
_EXTERNAL_SCHEME_PREFIXES = ("http://", "https://", "//", "ws://", "wss://", "ftp://")
REQUIRED_HTML_BADGES: tuple[str, ...] = (
    "synthetic: true",
    "controls_flight: false",
    "controls_robot: false",
    "physical_operation_authorized: false",
    "resolves_human_gate: false",
    "BG-001..015 UNRESOLVED",
    "human_review_still_required: true",
    "software_auto_clears_unconfirmed_or_overdue: false",
)

NOTES: tuple[str, ...] = (
    "additive offline multi-artifact provenance, structural conservation, and deterministic replay verifier",
    "supports all 7 analytical schemas across audit.py, review_decision.py, queue_lifecycle.py, review_triage.py, staffing_envelope.py, and Explorer v4/v5",
    "enforces strict_inputs regular-file/JSON reading, host-path redaction, privacy-key scanning, and work-cap bounds before replay",
    "outputs are 100% float-free deterministic JSON; leaves all 83 frozen files and 65/65 JSON fixtures byte-identical",
    "synthetic offline bookkeeping only; BG-001..015 remain UNRESOLVED and human review remains required",
)


class UsageError(ValueError):
    """Raised when CLI options, paths, or bounds are invalid."""


class OutputLimitError(ValueError):
    """Raised when serialized report output exceeds the configured byte cap."""


def _is_int(value: Any) -> bool:
    return type(value) is int


def _is_nonneg_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _is_minute(value: Any) -> bool:
    return type(value) is int and 0 <= value <= audit.MAX_MINUTE


def _is_finite_number(value: Any) -> bool:
    if type(value) is int:
        return True
    if type(value) is float:
        return math.isfinite(value)
    return False


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


def _is_identifier(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        audit.identifier(value, "id")
    except ValueError:
        return False
    return True


def _redact_host_paths(text: str, repo_root: Path | None = None) -> str:
    return cli_hygiene.redact_host_paths(text, repo_root, REPO_ROOT)


def _resolve_repo_root(value: Path | str | None) -> Path:
    return cli_hygiene.resolve_repo_root(value, default_root=REPO_ROOT, error_cls=UsageError)


def _dedupe_and_bound_errors(errors: list[str]) -> tuple[list[str], bool]:
    return cli_hygiene.dedupe_and_bound_errors_with_flag(
        errors,
        limit=MAX_ERRORS,
        max_chars=MAX_ERROR_CHARS,
        max_text_bytes=MAX_ERROR_TEXT_BYTES,
    )


def _generator_sha256_with_kind() -> tuple[str | None, str | None]:
    return cli_hygiene.generator_sha256_with_kind(
        Path(__file__).resolve(), label=GENERATOR_NAME
    )


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic LF-terminated UTF-8 JSON with ``allow_nan=False``."""
    return cli_hygiene.canonical_json_bytes(obj)


def _check_output_byte_limit(payload: bytes, *, max_bytes: int, label: str) -> None:
    cli_hygiene.check_output_byte_limit(
        payload, max_bytes=max_bytes, label=label, error_cls=OutputLimitError
    )


def _validate_max_output_bytes(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= HARD_MAX_OUTPUT_BYTES:
        raise UsageError(
            f"max_output_bytes must be an integer from 1 to {HARD_MAX_OUTPUT_BYTES}"
        )
    return value


def _validate_raw_path(path: Path | str, *, label: str) -> Path:
    if not isinstance(path, (str, os.PathLike)):
        raise strict_inputs.StrictInputError(
            ".", f"{label} path must be a string or Path", strict_inputs.KIND_PATH
        )
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise strict_inputs.StrictInputError(
            ".", f"{label} path must be a string or Path", strict_inputs.KIND_PATH
        ) from exc
    if isinstance(raw, bytes):
        raise strict_inputs.StrictInputError(
            ".", f"{label} path must be text, not bytes", strict_inputs.KIND_PATH
        )
    if raw == "" or "\x00" in raw:
        raise strict_inputs.StrictInputError(
            ".", f"{label} path is invalid", strict_inputs.KIND_PATH
        )
    norm = raw.replace("\\", "/") if os.sep == "\\" else raw
    stripped = norm.rstrip("/")
    if (
        norm.endswith("/")
        or stripped in ("", ".", "..")
        or stripped.endswith("/.")
        or stripped.endswith("/..")
    ):
        raise strict_inputs.StrictInputError(
            raw, f"{label} must be a regular non-symlink file", strict_inputs.KIND_PATH
        )
    return Path(raw)


def _safe_display_name(path: Path | str, repo_root: Path | None = None) -> str:
    """Derive a clean host-path-free display label for an input path."""
    if not isinstance(path, (str, os.PathLike)):
        return "<invalid-path>"
    try:
        raw = os.fspath(path)
    except TypeError:
        return "<invalid-path>"
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        return "<invalid-path>"
    coerced = Path(raw)
    if repo_root is not None:
        try:
            abs_p = coerced if coerced.is_absolute() else (Path.cwd() / coerced)
            rel = abs_p.relative_to(repo_root)
            rel_posix = rel.as_posix()
            if rel_posix and cli_hygiene.find_host_path_leak(rel_posix) is None:
                return rel_posix
        except (ValueError, OSError):
            pass
    base = coerced.name or "<file>"
    cleaned = _redact_host_paths(base, repo_root)
    if cli_hygiene.find_host_path_leak(cleaned) is not None:
        return "<redacted>"
    return cleaned


class _OfflineHtmlAuditor(HTMLParser):
    """HTML parser enforcing strict offline CSP and zero external resources."""

    def __init__(self, rel_path: str) -> None:
        super().__init__(convert_charrefs=True)
        self.rel_path = rel_path
        self.csp_contents: list[str] = []
        self.findings: list[str] = []

    def _inspect_tag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map: dict[str, str] = {}
        for raw_name, raw_val in attrs:
            name_l = raw_name.lower()
            val = raw_val or ""
            attr_map[name_l] = val
            if name_l in _EXTERNAL_ATTR_NAMES:
                tokens = val.split() if name_l == "srcset" else [val.strip()]
                for tok in tokens:
                    tok_l = tok.strip().lower()
                    if not tok_l or tok_l in ALLOWED_HTML_URLS:
                        continue
                    if tok_l.startswith(_EXTERNAL_SCHEME_PREFIXES):
                        self.findings.append(
                            f"{self.rel_path}: forbidden external URL in <{tag_l} {name_l}>"
                        )
                        break

        if (
            tag_l == "meta"
            and attr_map.get("http-equiv", "").strip().lower() == "content-security-policy"
        ):
            self.csp_contents.append(attr_map.get("content", ""))
        elif tag_l == "script" and "src" in attr_map:
            self.findings.append(f"{self.rel_path}: forbidden external <script src=...> tag")
        elif tag_l == "link":
            rel_tokens = set(attr_map.get("rel", "").lower().split())
            if "href" in attr_map or rel_tokens & _EXTERNAL_LINK_RELS:
                self.findings.append(f"{self.rel_path}: forbidden external <link> resource tag")
        elif tag_l in _FORBIDDEN_EMBED_TAGS:
            self.findings.append(f"{self.rel_path}: forbidden embedded/base HTML tag <{tag_l}>")
        elif tag_l == "form" and attr_map.get("action", "").strip():
            self.findings.append(f"{self.rel_path}: forbidden <form action=...> attribute")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._inspect_tag(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._inspect_tag(tag, attrs)


def _audit_offline_html(html_text: str, rel_path: str) -> list[str]:
    """Audit offline Explorer HTML for strict CSP, zero external URLs/APIs, badges, and leaks."""
    auditor = _OfflineHtmlAuditor(rel_path)
    auditor.feed(html_text)
    auditor.close()
    findings = list(auditor.findings)

    if not auditor.csp_contents:
        findings.append(f'{rel_path}: missing <meta http-equiv="Content-Security-Policy"> tag')
    else:
        has_strict_default_none = False
        for csp in auditor.csp_contents:
            directives = [part.strip() for part in csp.split(";") if part.strip()]
            for directive in directives:
                tokens = directive.split()
                if not tokens:
                    continue
                name = tokens[0].lower()
                sources = [tok.lower() for tok in tokens[1:]]
                if name == "default-src" and sources == ["'none'"]:
                    has_strict_default_none = True
                for src in sources:
                    if src == "*" or src.startswith(
                        ("http:", "https:", "ws:", "wss:", "ftp:", "//")
                    ):
                        findings.append(
                            f"{rel_path}: permissive CSP source {src!r} in directive {name!r}"
                        )
        if not has_strict_default_none:
            findings.append(f"{rel_path}: CSP missing strict default-src 'none' directive")

    script_match = FORBIDDEN_HTML_SCRIPT_RE.search(html_text)
    if script_match:
        findings.append(f"{rel_path}: forbidden network marker {script_match.group(0)!r}")
    if _CSS_PROTO_REL_URL_RE.search(html_text):
        findings.append(f"{rel_path}: forbidden protocol-relative CSS url(//...)")

    urls = {u for u in _URL_RE.findall(html_text) if u.lower() not in ALLOWED_HTML_URLS}
    if urls:
        findings.append(f"{rel_path}: unexpected external URLs: {', '.join(sorted(urls)[:5])}")
    for badge in REQUIRED_HTML_BADGES:
        if badge not in html_text:
            findings.append(f"{rel_path}: missing fail-closed badge {badge!r}")
    leak = cli_hygiene.find_host_path_leak(html_text)
    if leak is not None:
        findings.append(f"{rel_path}: {leak} leaked into Explorer HTML")
    return findings


def _strip_generator(obj: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in obj.items() if k != "generator"}


def _check_fail_closed_9(art: dict[str, Any], label: str, errs: list[str]) -> None:
    for flag, expected in FAIL_CLOSED_FLAGS.items():
        if art.get(flag) is not expected:
            errs.append(f"{label}: fail-closed flag {flag!r} must be {expected!r}")
    if type(art.get("authorizes")) is not list or art.get("authorizes") != []:
        errs.append(f"{label}: authorizes must be []")
    if art.get("bg_gates_status") != "BG-001..015 UNRESOLVED":
        errs.append(f"{label}: bg_gates_status must be 'BG-001..015 UNRESOLVED'")


def _check_input_block(
    art: dict[str, Any],
    field: str,
    label: str,
    errs: list[str],
    *,
    require_steady_state: bool = False,
) -> tuple[str, str, int] | None:
    block = art.get(field)
    if not isinstance(block, dict):
        errs.append(f"{label}: {field} must be an object")
        return None
    ok = True
    name = block.get("name")
    try:
        clean_name = cli_hygiene.validate_input_name(name, field=f"{field}.name")
    except ValueError as exc:
        errs.append(f"{label}: {exc}")
        clean_name = ""
        ok = False
    sha = block.get("sha256")
    if not _is_sha256(sha):
        errs.append(f"{label}: {field}.sha256 must be a 64-character lowercase hex digest")
        ok = False
    byte_len = block.get("bytes")
    if not _is_nonneg_int(byte_len):
        errs.append(f"{label}: {field}.bytes must be a non-negative integer")
        ok = False
    if require_steady_state and not _is_minute(block.get("steady_state_minute")):
        errs.append(f"{label}: {field}.steady_state_minute must be an integer minute 0..10080")
        ok = False
    if not ok:
        return None
    return clean_name, str(sha), int(byte_len)


def _check_generator_block(
    art: dict[str, Any], expected_script: str, label: str, errs: list[str]
) -> tuple[str, str] | None:
    gen = art.get("generator")
    if not isinstance(gen, dict):
        errs.append(f"{label}: generator must be an object")
        return None
    name = gen.get("name")
    version = gen.get("version")
    sha = gen.get("sha256")
    ok = True
    if not isinstance(name, str) or name not in ALLOWED_GENERATOR_SCRIPTS:
        errs.append(
            f"{label}: generator.name {name!r} is not in allowed generator scripts"
        )
        ok = False
    elif name != expected_script:
        errs.append(
            f"{label}: generator.name must be {expected_script!r}, got {name!r}"
        )
        ok = False
    if not isinstance(version, str) or not version:
        errs.append(f"{label}: generator.version must be a non-empty string")
        ok = False
    if not _is_sha256(sha):
        errs.append(f"{label}: generator.sha256 must be a 64-character lowercase hex digest")
        ok = False
    if not ok:
        return None
    return str(name), str(sha)


def _check_unique_int_list(
    value: Any, *, field: str, low: int, high: int, label: str, errs: list[str]
) -> list[int] | None:
    if not isinstance(value, list) or not value:
        errs.append(f"{label}: {field} must be a non-empty list of integers")
        return None
    out: list[int] = []
    seen: set[int] = set()
    for idx, item in enumerate(value):
        if type(item) is not int or not low <= item <= high:
            errs.append(f"{label}: {field}[{idx}] must be an integer in {low}..{high}")
            return None
        if item in seen:
            errs.append(f"{label}: {field} contains duplicate value {item}")
            return None
        seen.add(item)
        out.append(item)
    if out != sorted(out):
        errs.append(f"{label}: {field} must be strictly sorted ascending")
        return None
    return out


def _check_review_queue_changes(
    changes: Any,
    review_queue: list[str],
    *,
    label: str,
    schema_errs: list[str],
    cons_errs: list[str],
) -> None:
    if not isinstance(changes, dict):
        schema_errs.append(f"{label}: review_queue_changes must be an object")
        return
    req_keys = {"entered", "cleared", "still_queued"}
    if set(changes.keys()) != req_keys:
        schema_errs.append(
            f"{label}: review_queue_changes keys must be exact {sorted(req_keys)}"
        )
        return
    parsed_lists: dict[str, list[str]] = {}
    for k in ("entered", "cleared", "still_queued"):
        lst = changes[k]
        if not isinstance(lst, list) or any(not _is_identifier(x) for x in lst):
            schema_errs.append(f"{label}: review_queue_changes.{k} must be a list of job IDs")
            return
        if len(set(lst)) != len(lst):
            schema_errs.append(f"{label}: review_queue_changes.{k} contains duplicate job IDs")
            return
        parsed_lists[k] = lst
    ent = set(parsed_lists["entered"])
    clr = set(parsed_lists["cleared"])
    stl = set(parsed_lists["still_queued"])
    cur = set(review_queue)
    if (ent & stl) or (ent & clr) or (stl & clr):
        cons_errs.append(
            f"{label}: review_queue_changes entered/cleared/still_queued must be disjoint"
        )
    if (ent | stl) != cur:
        cons_errs.append(
            f"{label}: review_queue_changes entered U still_queued must equal review_queue"
        )
    if [j for j in review_queue if j in ent] != parsed_lists["entered"] or [
        j for j in review_queue if j in stl
    ] != parsed_lists["still_queued"]:
        cons_errs.append(
            f"{label}: review_queue_changes order must match review_queue order"
        )


def _check_dependency_issues_list(
    issues: Any, *, label: str, errs: list[str]
) -> list[dict[str, str]] | None:
    if not isinstance(issues, list):
        errs.append(f"{label}: dependency_issues must be a list")
        return None
    cleaned: list[dict[str, str]] = []
    for idx, item in enumerate(issues):
        if not isinstance(item, dict):
            errs.append(f"{label}: dependency_issues[{idx}] must be an object")
            return None
        if set(item.keys()) != {"job_id", "prerequisite_id", "reason"}:
            errs.append(f"{label}: dependency_issues[{idx}] has unexpected keys")
            return None
        if (
            not _is_identifier(item["job_id"])
            or not _is_identifier(item["prerequisite_id"])
            or not isinstance(item["reason"], str)
            or item["reason"] not in _VALID_DEP_REASONS
        ):
            errs.append(f"{label}: dependency_issues[{idx}] has invalid fields")
            return None
        cleaned.append(item)
    return cleaned


def _validate_strict_audit(
    art: dict[str, Any], label: str
) -> dict[str, Any]:
    schema_errs: list[str] = []
    cons_errs: list[str] = []
    _check_fail_closed_9(art, label, schema_errs)
    if art.get("data_kind") != "synthetic":
        schema_errs.append(f"{label}: data_kind must be 'synthetic'")
    if art.get("audit_module_ref") != "audit.py":
        schema_errs.append(f"{label}: audit_module_ref must be 'audit.py'")
    inp = _check_input_block(art, "input", label, schema_errs)
    gen = _check_generator_block(art, "queue_lifecycle.py", label, schema_errs)

    has_as_of = "as_of_minute" in art
    has_cmp = "compare_from_minute" in art
    as_of: int | None = None
    cmp_from: int | None = None
    if has_as_of:
        if _is_minute(art["as_of_minute"]):
            as_of = art["as_of_minute"]
        else:
            schema_errs.append(f"{label}: as_of_minute must be an integer minute 0..10080")
    if has_cmp:
        if not has_as_of:
            schema_errs.append(f"{label}: compare_from_minute requires as_of_minute")
        if _is_minute(art["compare_from_minute"]):
            cmp_from = art["compare_from_minute"]
        else:
            schema_errs.append(f"{label}: compare_from_minute must be an integer minute 0..10080")
    if as_of is not None and cmp_from is not None and cmp_from > as_of:
        cons_errs.append(f"{label}: compare_from_minute ({cmp_from}) > as_of_minute ({as_of})")

    audits = art.get("audits")
    if not isinstance(audits, list) or not audits:
        schema_errs.append(f"{label}: audits must be a non-empty list")
    else:
        seen_sc: set[str] = set()
        valid_statuses = _VALID_JOB_STATUSES_AS_OF if has_as_of else _VALID_JOB_STATUSES_NO_AS_OF
        for idx, rep in enumerate(audits):
            if not isinstance(rep, dict):
                schema_errs.append(f"{label}: audits[{idx}] must be an object")
                continue
            sc_id = rep.get("scenario")
            if not _is_identifier(sc_id):
                schema_errs.append(f"{label}: audits[{idx}].scenario is invalid")
                continue
            if sc_id in seen_sc:
                cons_errs.append(f"{label}: duplicate scenario {sc_id!r} in audits")
            seen_sc.add(sc_id)
            job_count = rep.get("job_count")
            jobs = rep.get("jobs")
            summary = rep.get("summary")
            if not _is_int(job_count) or job_count < 1:
                schema_errs.append(f"{label}/{sc_id}: job_count must be a positive integer")
            if not isinstance(jobs, list) or not jobs:
                schema_errs.append(f"{label}/{sc_id}: jobs must be a non-empty list")
                continue
            if _is_int(job_count) and job_count != len(jobs):
                cons_errs.append(f"{label}/{sc_id}: job_count ({job_count}) != len(jobs) ({len(jobs)})")
            if not isinstance(summary, dict):
                schema_errs.append(f"{label}/{sc_id}: summary must be an object")
                continue
            if set(summary.keys()) != valid_statuses or any(
                not _is_nonneg_int(v) for v in summary.values()
            ):
                schema_errs.append(f"{label}/{sc_id}: summary keys or counts are invalid")
            status_counts: dict[str, int] = {k: 0 for k in valid_statuses}
            due_by_job: dict[str, int] = {}
            status_by_job: dict[str, str] = {}
            seen_jobs: set[str] = set()
            for j_idx, j_row in enumerate(jobs):
                if not isinstance(j_row, dict):
                    schema_errs.append(f"{label}/{sc_id}: jobs[{j_idx}] must be an object")
                    continue
                jid = j_row.get("job_id")
                ready = j_row.get("ready_minute")
                due = j_row.get("due_minute")
                comp = j_row.get("completed_minute")
                delay = j_row.get("delay_minutes")
                ev = j_row.get("evidence_recorded")
                st = j_row.get("status")
                if (
                    not _is_identifier(jid)
                    or not _is_minute(ready)
                    or not _is_minute(due)
                    or not isinstance(st, str)
                    or st not in valid_statuses
                ):
                    schema_errs.append(f"{label}/{sc_id}: jobs[{j_idx}] has invalid core fields")
                    continue
                if jid in seen_jobs:
                    cons_errs.append(f"{label}/{sc_id}: duplicate job_id {jid!r} in jobs")
                seen_jobs.add(jid)
                if ready > due:
                    cons_errs.append(f"{label}/{sc_id}/{jid}: ready_minute > due_minute")
                comp_valid = True
                if comp is not None and not _is_minute(comp):
                    schema_errs.append(f"{label}/{sc_id}/{jid}: invalid completed_minute")
                    comp_valid = False
                elif comp is None and delay is not None:
                    cons_errs.append(f"{label}/{sc_id}/{jid}: delay_minutes must be null when uncompleted")
                elif comp is not None:
                    if comp < ready:
                        cons_errs.append(f"{label}/{sc_id}/{jid}: completed_minute < ready_minute")
                    if not _is_nonneg_int(delay) or delay != max(comp - due, 0):
                        cons_errs.append(f"{label}/{sc_id}/{jid}: delay_minutes mismatch")
                if ev is not None and type(ev) is not bool:
                    schema_errs.append(f"{label}/{sc_id}/{jid}: evidence_recorded must be bool or null")
                elif comp_valid:
                    if st == "confirmed_on_time":
                        if comp is None or not _is_nonneg_int(delay) or delay != 0 or ev is not True:
                            cons_errs.append(f"{label}/{sc_id}/{jid}: confirmed_on_time state mismatch")
                    elif st == "confirmed_late":
                        if comp is None or not _is_nonneg_int(delay) or delay <= 0 or ev is not True:
                            cons_errs.append(f"{label}/{sc_id}/{jid}: confirmed_late state mismatch")
                    elif st == "unconfirmed":
                        if comp is None or ev is not False:
                            cons_errs.append(f"{label}/{sc_id}/{jid}: unconfirmed state mismatch")
                    else:
                        if comp is not None or delay is not None or ev is not None:
                            cons_errs.append(f"{label}/{sc_id}/{jid}: {st} state must have null completion/delay/evidence")
                due_by_job[jid] = due
                status_by_job[jid] = st
                status_counts[st] += 1
            if isinstance(summary, dict) and set(summary.keys()) == valid_statuses:
                if summary != status_counts:
                    cons_errs.append(f"{label}/{sc_id}: summary counts do not match jobs")
            issues_clean: list[dict[str, str]] = []
            if "dependency_issues" in rep:
                parsed_iss = _check_dependency_issues_list(
                    rep["dependency_issues"], label=f"{label}/{sc_id}", errs=schema_errs
                )
                if parsed_iss is not None:
                    issues_clean = parsed_iss
            if has_as_of:
                rq = rep.get("review_queue")
                if not isinstance(rq, list) or any(not _is_identifier(x) for x in rq):
                    schema_errs.append(f"{label}/{sc_id}: review_queue must be a list of job IDs")
                else:
                    flagged = {iss["job_id"] for iss in issues_clean}
                    expected_q = sorted(
                        (
                            jid
                            for jid, st in status_by_job.items()
                            if st in ("unconfirmed", "overdue") or jid in flagged
                        ),
                        key=lambda jid: (due_by_job[jid], jid),
                    )
                    if rq != expected_q:
                        cons_errs.append(f"{label}/{sc_id}: review_queue does not match job statuses/issues")
                    if has_cmp:
                        _check_review_queue_changes(
                            rep.get("review_queue_changes"),
                            rq,
                            label=f"{label}/{sc_id}",
                            schema_errs=schema_errs,
                            cons_errs=cons_errs,
                        )

    return {
        "schema_errs": schema_errs,
        "cons_errs": cons_errs,
        "lineage": ("single", inp[1], inp[2]) if inp is not None else None,
        "generator": gen,
        "replay_ready": (
            not schema_errs
            and inp is not None
            and (as_of is None or cmp_from is None or cmp_from <= as_of)
        ),
    }


def _validate_queue_lifecycle(
    art: dict[str, Any], label: str
) -> dict[str, Any]:
    schema_errs: list[str] = []
    cons_errs: list[str] = []
    _check_fail_closed_9(art, label, schema_errs)
    if art.get("audit_module_ref") != "audit.py":
        schema_errs.append(f"{label}: audit_module_ref must be 'audit.py'")
    if art.get("counting_convention") != queue_lifecycle.COUNTING_CONVENTION:
        schema_errs.append(f"{label}: counting_convention mismatch")
    inp = _check_input_block(art, "input", label, schema_errs)
    gen = _check_generator_block(art, "queue_lifecycle.py", label, schema_errs)

    h_min = art.get("horizon_minute")
    doc_ss = art.get("document_steady_state_minute")
    obs_min = art.get("observed_snapshot_minutes")
    trunc = art.get("horizon_truncates_events")
    if not _is_minute(h_min):
        schema_errs.append(f"{label}: horizon_minute must be an integer minute 0..10080")
    if not _is_minute(doc_ss):
        schema_errs.append(f"{label}: document_steady_state_minute must be an integer minute 0..10080")
    if not _is_nonneg_int(obs_min):
        schema_errs.append(f"{label}: observed_snapshot_minutes must be a non-negative integer")
    if type(trunc) is not bool:
        schema_errs.append(f"{label}: horizon_truncates_events must be a boolean")
    if _is_minute(h_min) and _is_nonneg_int(obs_min) and obs_min != h_min + 1:
        cons_errs.append(f"{label}: observed_snapshot_minutes ({obs_min}) != horizon_minute + 1 ({h_min + 1})")
    if _is_minute(h_min) and _is_minute(doc_ss) and type(trunc) is bool:
        if trunc is not (h_min < doc_ss):
            cons_errs.append(f"{label}: horizon_truncates_events mismatch")

    ds = art.get("document_summary")
    ds_keys = (
        "cascade_only_job_count",
        "irreversible_order_violation_job_count",
        "peak_review_queue_depth_max",
        "persistent_queued_job_count_at_horizon",
        "scenario_count",
        "total_cascade_only_queue_minutes",
        "total_jobs",
        "total_own_cause_queue_minutes",
        "total_queue_job_minutes",
        "total_transitions",
    )
    if not isinstance(ds, dict):
        schema_errs.append(f"{label}: document_summary must be an object")
    else:
        for k in ds_keys:
            if not _is_nonneg_int(ds.get(k)):
                schema_errs.append(f"{label}: document_summary.{k} must be a non-negative integer")

    scenarios = art.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        schema_errs.append(f"{label}: scenarios must be a non-empty list")
    else:
        sum_jobs = 0
        sum_total_q = 0
        sum_own_q = 0
        sum_cas_q = 0
        max_peak = 0
        sum_persistent = 0
        sum_cas_jobs = 0
        sum_irrev_jobs = 0
        sum_transitions = 0
        max_sc_ss = 0
        sc_ok = True
        seen_sc_ids: set[str] = set()
        for idx, sc in enumerate(scenarios):
            if not isinstance(sc, dict):
                schema_errs.append(f"{label}: scenarios[{idx}] must be an object")
                sc_ok = False
                continue
            sc_id = sc.get("scenario")
            if not _is_identifier(sc_id):
                schema_errs.append(f"{label}: scenarios[{idx}].scenario is invalid")
                sc_ok = False
                continue
            if sc_id in seen_sc_ids:
                cons_errs.append(f"{label}: duplicate scenario {sc_id!r} in scenarios")
            seen_sc_ids.add(sc_id)
            sc_h = sc.get("horizon_minute")
            if not _is_minute(sc_h):
                schema_errs.append(
                    f"{label}/{sc_id}: scenario horizon_minute must be an integer minute 0..10080"
                )
            elif _is_minute(h_min) and sc_h != h_min:
                cons_errs.append(f"{label}/{sc_id}: scenario horizon_minute mismatch")
            s = sc.get("summary")
            ca = sc.get("cascade_analysis")
            jls = sc.get("job_lifecycles")
            trs = sc.get("transitions")
            if (
                not isinstance(s, dict)
                or not isinstance(ca, dict)
                or not isinstance(jls, list)
                or not isinstance(trs, list)
            ):
                schema_errs.append(f"{label}/{sc_id}: missing summary/cascade_analysis/job_lifecycles/transitions")
                sc_ok = False
                continue
            int_s_keys = (
                "cleared_before_or_at_horizon_count",
                "critical_minute_count",
                "ever_queued_job_count",
                "job_count",
                "observed_snapshot_minutes",
                "peak_review_queue_depth",
                "peak_review_queue_total_minutes",
                "scenario_steady_state_minute",
                "total_cascade_only_queue_minutes",
                "total_own_cause_queue_minutes",
                "total_queue_job_minutes",
                "transition_count",
                "unconfirmed_or_missing_jobs_auto_cleared",
            )
            bad_s = False
            for k in int_s_keys:
                if not _is_nonneg_int(s.get(k)):
                    schema_errs.append(f"{label}/{sc_id}: summary.{k} must be a non-negative integer")
                    bad_s = True
            if "max_delay_minutes" not in s:
                schema_errs.append(
                    f"{label}/{sc_id}: missing required field 'summary.max_delay_minutes'"
                )
                bad_s = True
            else:
                max_delay = s["max_delay_minutes"]
                if max_delay is not None and not _is_minute(max_delay):
                    schema_errs.append(
                        f"{label}/{sc_id}: summary.max_delay_minutes must be an integer 0..{audit.MAX_MINUTE} or null"
                    )
                    bad_s = True
            pers = s.get("persistent_queued_jobs_at_horizon")
            cas_jobs = ca.get("cascade_only_jobs")
            irr_jobs = ca.get("irreversible_order_violation_jobs")
            ca_cas_min = ca.get("total_cascade_only_queue_minutes")
            if (
                not isinstance(pers, list)
                or not isinstance(cas_jobs, list)
                or not isinstance(irr_jobs, list)
                or not _is_nonneg_int(ca_cas_min)
            ):
                schema_errs.append(f"{label}/{sc_id}: invalid cascade_analysis or persistent job list")
                sc_ok = False
                continue
            if bad_s:
                sc_ok = False
                continue
            if s["unconfirmed_or_missing_jobs_auto_cleared"] != 0:
                cons_errs.append(f"{label}/{sc_id}: unconfirmed_or_missing_jobs_auto_cleared must be 0")
            if _is_minute(h_min) and s["observed_snapshot_minutes"] != h_min + 1:
                cons_errs.append(f"{label}/{sc_id}: observed_snapshot_minutes mismatch")
            if s["job_count"] != len(jls):
                cons_errs.append(f"{label}/{sc_id}: summary.job_count != len(job_lifecycles)")
            if s["transition_count"] != len(trs):
                cons_errs.append(f"{label}/{sc_id}: summary.transition_count != len(transitions)")

            j_own_sum = 0
            j_cas_sum = 0
            j_tot_sum = 0
            for j_idx, jl in enumerate(jls):
                if not isinstance(jl, dict):
                    schema_errs.append(f"{label}/{sc_id}: job_lifecycles[{j_idx}] must be an object")
                    sc_ok = False
                    continue
                qm = jl.get("queued_minutes")
                om = jl.get("own_cause_queued_minutes")
                cm = jl.get("cascade_only_queued_minutes")
                if not (_is_nonneg_int(qm) and _is_nonneg_int(om) and _is_nonneg_int(cm)):
                    schema_errs.append(
                        f"{label}/{sc_id}: job_lifecycles[{j_idx}] dwell minutes must be non-negative integers"
                    )
                    sc_ok = False
                    continue
                if qm != om + cm:
                    cons_errs.append(
                        f"{label}/{sc_id}/{jl.get('job_id')}: queued_minutes ({qm}) != own ({om}) + cascade ({cm})"
                    )
                j_own_sum += om
                j_cas_sum += cm
                j_tot_sum += qm

            if s["total_own_cause_queue_minutes"] != j_own_sum:
                cons_errs.append(f"{label}/{sc_id}: summary total_own_cause_queue_minutes mismatch")
            if s["total_cascade_only_queue_minutes"] != j_cas_sum:
                cons_errs.append(f"{label}/{sc_id}: summary total_cascade_only_queue_minutes mismatch")
            if s["total_queue_job_minutes"] != j_tot_sum or s["total_queue_job_minutes"] != (
                s["total_own_cause_queue_minutes"] + s["total_cascade_only_queue_minutes"]
            ):
                cons_errs.append(f"{label}/{sc_id}: summary total_queue_job_minutes mismatch")
            if ca_cas_min != s["total_cascade_only_queue_minutes"]:
                cons_errs.append(f"{label}/{sc_id}: cascade_analysis total_cascade_only_queue_minutes mismatch")

            sum_jobs += s["job_count"]
            sum_total_q += s["total_queue_job_minutes"]
            sum_own_q += s["total_own_cause_queue_minutes"]
            sum_cas_q += s["total_cascade_only_queue_minutes"]
            max_peak = max(max_peak, s["peak_review_queue_depth"])
            sum_persistent += len(pers)
            sum_cas_jobs += len(cas_jobs)
            sum_irrev_jobs += len(irr_jobs)
            sum_transitions += s["transition_count"]
            max_sc_ss = max(max_sc_ss, s["scenario_steady_state_minute"])

        if sc_ok and isinstance(ds, dict) and all(_is_nonneg_int(ds.get(k)) for k in ds_keys):
            expected_ds = {
                "cascade_only_job_count": sum_cas_jobs,
                "irreversible_order_violation_job_count": sum_irrev_jobs,
                "peak_review_queue_depth_max": max_peak,
                "persistent_queued_job_count_at_horizon": sum_persistent,
                "scenario_count": len(scenarios),
                "total_cascade_only_queue_minutes": sum_cas_q,
                "total_jobs": sum_jobs,
                "total_own_cause_queue_minutes": sum_own_q,
                "total_queue_job_minutes": sum_total_q,
                "total_transitions": sum_transitions,
            }
            for k, exp_v in expected_ds.items():
                if ds[k] != exp_v:
                    cons_errs.append(f"{label}: document_summary.{k} ({ds[k]}) != {exp_v}")
            if _is_minute(doc_ss) and doc_ss != max_sc_ss:
                cons_errs.append(
                    f"{label}: document_steady_state_minute ({doc_ss}) != max scenario steady state ({max_sc_ss})"
                )

    # Validate required nullable receipt_latency_sweep (including work cap before replay).
    sweep_ok_for_replay = True
    if "receipt_latency_sweep" not in art:
        schema_errs.append(f"{label}: missing required field 'receipt_latency_sweep'")
        sweep_ok_for_replay = False
        sweep = None
    else:
        sweep = art["receipt_latency_sweep"]
    if sweep is not None:
        if not isinstance(sweep, dict):
            schema_errs.append(f"{label}: receipt_latency_sweep must be an object or null")
            sweep_ok_for_replay = False
        else:
            scope = sweep.get("scope")
            if not isinstance(scope, str) or scope not in queue_lifecycle.LATENCY_SCOPES:
                schema_errs.append(f"{label}: receipt_latency_sweep.scope is invalid")
                sweep_ok_for_replay = False
            deltas = _check_unique_int_list(
                sweep.get("deltas_minutes"),
                field="receipt_latency_sweep.deltas_minutes",
                low=0,
                high=audit.MAX_MINUTE,
                label=label,
                errs=schema_errs,
            )
            if deltas is None:
                sweep_ok_for_replay = False
            elif len(deltas) > MAX_LATENCY_DELTAS:
                schema_errs.append(
                    f"{label}: receipt_latency_sweep.deltas_minutes length ({len(deltas)}) exceeds {MAX_LATENCY_DELTAS}"
                )
                sweep_ok_for_replay = False
            sh = sweep.get("sweep_horizon_minute")
            sobs = sweep.get("sweep_observed_snapshot_minutes")
            if not _is_minute(sh):
                schema_errs.append(f"{label}: sweep_horizon_minute must be an integer minute 0..10080")
                sweep_ok_for_replay = False
            if not _is_nonneg_int(sobs):
                schema_errs.append(f"{label}: sweep_observed_snapshot_minutes must be a non-negative integer")
            elif _is_minute(sh) and sobs != sh + 1:
                cons_errs.append(f"{label}: sweep_observed_snapshot_minutes != sweep_horizon_minute + 1")

            inv = sweep.get("invariants_verified")
            req_inv = (
                "completion_and_delay_invariant",
                "monotonic_queue_workload",
                "order_violation_irreversible",
                "unconfirmed_never_fabricated",
            )
            if not isinstance(inv, dict) or any(inv.get(k) is not True for k in req_inv):
                schema_errs.append(f"{label}: receipt_latency_sweep.invariants_verified failed")

            base_q = sweep.get("baseline_total_queue_job_minutes_at_sweep_horizon")
            base_own = sweep.get("baseline_total_own_cause_queue_minutes_at_sweep_horizon")
            base_cas = sweep.get("baseline_total_cascade_only_queue_minutes_at_sweep_horizon")
            if not (_is_nonneg_int(base_q) and _is_nonneg_int(base_own) and _is_nonneg_int(base_cas)):
                schema_errs.append(f"{label}: receipt_latency_sweep baseline totals must be non-negative integers")
            elif base_q != base_own + base_cas:
                cons_errs.append(f"{label}: receipt_latency_sweep baseline total != own + cascade")

            rows = sweep.get("rows")
            if not isinstance(rows, list) or (deltas is not None and len(rows) != len(deltas)):
                schema_errs.append(f"{label}: receipt_latency_sweep.rows length mismatch")
            elif deltas is not None and _is_nonneg_int(base_q) and _is_nonneg_int(base_own) and _is_nonneg_int(base_cas):
                prev_q: int | None = None
                prev_peak: int | None = None
                for r_idx, row in enumerate(rows):
                    if not isinstance(row, dict):
                        schema_errs.append(f"{label}: sweep.rows[{r_idx}] must be an object")
                        break
                    r_delta = row.get("delta_minutes")
                    if not _is_int(r_delta):
                        schema_errs.append(f"{label}: sweep.rows[{r_idx}].delta_minutes must be an integer")
                    elif r_delta != deltas[r_idx]:
                        cons_errs.append(f"{label}: sweep.rows[{r_idx}].delta_minutes mismatch")
                    net_val = row.get("net_queue_minutes_per_shifted_handoff_minute")
                    if net_val is not None and (not _is_finite_number(net_val) or net_val < 0):
                        schema_errs.append(
                            f"{label}: sweep.rows[{r_idx}].net_queue_minutes_per_shifted_handoff_minute must be non-negative finite number or null"
                        )
                    tq = row.get("total_queue_job_minutes")
                    to = row.get("total_own_cause_queue_minutes")
                    tc = row.get("total_cascade_only_queue_minutes")
                    eq = row.get("extra_queue_job_minutes_vs_baseline")
                    eo = row.get("extra_own_cause_queue_minutes_vs_baseline")
                    ec = row.get("extra_cascade_only_queue_minutes_vs_baseline")
                    pk = row.get("peak_review_queue_depth_max")
                    if not (
                        all(_is_nonneg_int(x) for x in (tq, to, tc, eq, pk))
                        and _is_int(eo)
                        and _is_int(ec)
                    ):
                        schema_errs.append(f"{label}: sweep.rows[{r_idx}] integer fields invalid")
                        continue
                    if net_val is not None and _is_finite_number(net_val) and net_val > eq:
                        cons_errs.append(
                            f"{label}: sweep.rows[{r_idx}].net_queue_minutes_per_shifted_handoff_minute exceeds extra_queue_job_minutes_vs_baseline"
                        )
                    if tq != to + tc:
                        cons_errs.append(f"{label}: sweep.rows[{r_idx}] total != own + cascade")
                    if eq != tq - base_q or eo != to - base_own or ec != tc - base_cas:
                        cons_errs.append(f"{label}: sweep.rows[{r_idx}] extra vs baseline mismatch")
                    if prev_q is not None and tq < prev_q:
                        cons_errs.append(f"{label}: sweep.rows[{r_idx}] non-monotonic total_queue_job_minutes")
                    if prev_peak is not None and pk < prev_peak:
                        cons_errs.append(f"{label}: sweep.rows[{r_idx}] non-monotonic peak_review_queue_depth_max")
                    prev_q = tq
                    prev_peak = pk

    return {
        "schema_errs": schema_errs,
        "cons_errs": cons_errs,
        "lineage": ("single", inp[1], inp[2]) if inp is not None else None,
        "generator": gen,
        "replay_ready": (
            not schema_errs
            and sweep_ok_for_replay
            and inp is not None
            and _is_minute(h_min)
        ),
    }


def _validate_review_decision(art: dict[str, Any], label: str) -> dict[str, Any]:
    schema_errs: list[str] = []
    cons_errs: list[str] = []
    unknown = sorted(str(k) for k in set(art.keys()) - REVIEW_DECISION_ALLOWED_KEYS)
    if unknown:
        schema_errs.append(f"{label}: unknown fields in review-decision/1: {', '.join(unknown)}")
    missing = sorted(REVIEW_DECISION_ALLOWED_KEYS - set(art.keys()))
    if missing:
        schema_errs.append(f"{label}: missing required fields in review-decision/1: {', '.join(missing)}")
    for flag, expected in REVIEW_DECISION_FAIL_CLOSED_FLAGS.items():
        if art.get(flag) is not expected:
            schema_errs.append(f"{label}: fail-closed flag {flag!r} must be {expected!r}")
    decision = art.get("decision")
    if not isinstance(decision, str) or decision not in review_decision.DECISIONS:
        schema_errs.append(f"{label}: decision must be one of {list(review_decision.DECISIONS)}")
    if art.get("reviewer") != review_decision.REVIEWER:
        schema_errs.append(f"{label}: reviewer must be {review_decision.REVIEWER!r}")
    if art.get("notice") != review_decision.NOTICE:
        schema_errs.append(f"{label}: notice does not match review_decision.NOTICE")
    if not _is_identifier(art.get("job_id")):
        schema_errs.append(f"{label}: job_id is invalid")
    if not _is_identifier(art.get("scenario_id")):
        schema_errs.append(f"{label}: scenario_id is invalid")
    q_sha = art.get("queue_sha256")
    if not _is_sha256(q_sha):
        schema_errs.append(f"{label}: queue_sha256 must be a 64-character lowercase hex digest")
    as_of = art.get("as_of_minute")
    if not _is_minute(as_of):
        schema_errs.append(f"{label}: as_of_minute must be an integer minute 0..10080")
    ev = art.get("evidence_recorded")
    if ev is not None and type(ev) is not bool:
        schema_errs.append(f"{label}: evidence_recorded must be boolean or null")
    in_rq = art.get("in_review_queue")
    if type(in_rq) is not bool:
        schema_errs.append(f"{label}: in_review_queue must be a boolean")
    status = art.get("status")
    if not isinstance(status, str) or status not in _VALID_JOB_STATUSES_AS_OF:
        schema_errs.append(f"{label}: status {status!r} is invalid")
    else:
        if status in ("confirmed_on_time", "confirmed_late") and ev is not True:
            cons_errs.append(f"{label}: confirmed status requires evidence_recorded=true")
        elif status == "unconfirmed":
            if ev is not False:
                cons_errs.append(f"{label}: unconfirmed status requires evidence_recorded=false")
            if in_rq is not True:
                cons_errs.append(f"{label}: unconfirmed job must have in_review_queue=true")
        elif status in ("not_ready", "pending", "overdue"):
            if ev is not None:
                cons_errs.append(f"{label}: {status} status requires evidence_recorded=null")
            if status == "overdue" and in_rq is not True:
                cons_errs.append(f"{label}: overdue job must have in_review_queue=true")

    return {
        "schema_errs": schema_errs,
        "cons_errs": cons_errs,
        "lineage": ("single", str(q_sha), None) if _is_sha256(q_sha) else None,
        "generator": None,
        "replay_ready": not schema_errs and _is_sha256(q_sha),
    }


def _validate_review_triage(art: dict[str, Any], label: str) -> dict[str, Any]:
    schema_errs: list[str] = []
    cons_errs: list[str] = []
    _check_fail_closed_9(art, label, schema_errs)
    inp = _check_input_block(art, "input", label, schema_errs)
    gen = _check_generator_block(art, "review_triage.py", label, schema_errs)

    inv = art.get("invariants")
    expected_inv = {
        "all_triage_within_declared_shifts": True,
        "conservation_jobs_exact": True,
        "conservation_shift_minutes_exact": True,
        "no_overlapping_triage_slots": True,
        "software_auto_clears_unconfirmed_or_overdue": False,
        "zero_future_peeking_causal_policy": True,
    }
    if not isinstance(inv, dict):
        schema_errs.append(f"{label}: invariants must be an object")
    else:
        for k, exp in expected_inv.items():
            if inv.get(k) is not exp:
                cons_errs.append(f"{label}: invariants.{k} must be {exp!r}")

    params = art.get("parameters")
    params_valid = True
    clean_shift_tuples: list[tuple[str, int, int]] = []
    rate: int | None = None
    h_min: int | None = None
    ss_min: int | None = None
    policy: str | None = None
    if not isinstance(params, dict):
        schema_errs.append(f"{label}: parameters must be an object")
        params_valid = False
    else:
        pol = params.get("policy")
        if not isinstance(pol, str) or pol not in review_triage.POLICIES:
            schema_errs.append(f"{label}: parameters.policy is invalid")
            params_valid = False
        else:
            policy = pol
        r_val = params.get("review_minutes_per_item")
        if not _is_int(r_val) or not 1 <= r_val <= review_triage.MAX_REVIEW_MINUTES_PER_ITEM:
            schema_errs.append(f"{label}: parameters.review_minutes_per_item out of range")
            params_valid = False
        else:
            rate = r_val
        hm = params.get("horizon_minute")
        sm = params.get("steady_state_minute")
        ht = params.get("horizon_truncates_events")
        if not _is_minute(hm):
            schema_errs.append(f"{label}: parameters.horizon_minute is invalid")
            params_valid = False
        else:
            h_min = hm
        if not _is_minute(sm):
            schema_errs.append(f"{label}: parameters.steady_state_minute is invalid")
            params_valid = False
        else:
            ss_min = sm
        if type(ht) is not bool:
            schema_errs.append(f"{label}: parameters.horizon_truncates_events must be boolean")
            params_valid = False
        elif h_min is not None and ss_min is not None and ht is not (h_min < ss_min):
            cons_errs.append(f"{label}: parameters.horizon_truncates_events mismatch")

        shifts = params.get("shifts")
        if not isinstance(shifts, list) or len(shifts) > review_triage.MAX_SHIFTS:
            schema_errs.append(f"{label}: parameters.shifts must be a list of <= {review_triage.MAX_SHIFTS} shifts")
            params_valid = False
        else:
            for s_idx, sh in enumerate(shifts):
                if not isinstance(sh, dict):
                    schema_errs.append(f"{label}: parameters.shifts[{s_idx}] must be an object")
                    params_valid = False
                    break
                sl = sh.get("label")
                ss = sh.get("start_minute")
                se = sh.get("end_minute")
                sd = sh.get("duration_minutes")
                si = sh.get("shift_index")
                if not (
                    isinstance(sl, str)
                    and _is_minute(ss)
                    and _is_minute(se)
                    and _is_int(sd)
                    and _is_int(si)
                    and si == s_idx
                    and sd == se - ss
                ):
                    schema_errs.append(f"{label}: parameters.shifts[{s_idx}] has invalid shift fields")
                    params_valid = False
                    break
                clean_shift_tuples.append((sl, ss, se))
            if params_valid:
                try:
                    normalized = review_triage.normalize_shifts(clean_shift_tuples)
                except review_triage.UsageError as exc:
                    schema_errs.append(f"{label}: invalid parameters.shifts: {exc}")
                    params_valid = False
                else:
                    if normalized != shifts:
                        schema_errs.append(f"{label}: parameters.shifts is not canonically normalized")
                        params_valid = False
                    max_end = max((int(s["end_minute"]) for s in normalized), default=0)
                    if h_min is not None and max_end > h_min:
                        schema_errs.append(
                            f"{label}: shift end_minute ({max_end}) exceeds horizon_minute ({h_min})"
                        )
                        params_valid = False

    summary = art.get("summary")
    shift_reports = art.get("shift_reports")
    job_outcomes = art.get("job_outcomes")
    triage_schedule = art.get("triage_schedule")

    summary_int_keys = (
        "audit_auto_cleared_count",
        "ever_queued_job_count",
        "idle_shift_minutes",
        "irreversible_triaged_count",
        "irreversible_untriaged_count",
        "never_queued_job_count",
        "organically_cleared_without_triage_count",
        "peak_active_untriaged_depth",
        "persistent_at_horizon_count",
        "total_jobs",
        "total_shift_capacity_minutes",
        "total_triage_minutes",
        "total_triaged_items",
        "triaged_persistent_count",
        "triaged_transient_churn_count",
        "untriaged_persistent_count",
    )
    summary_valid = True
    if not isinstance(summary, dict):
        schema_errs.append(f"{label}: summary must be an object")
        summary_valid = False
    else:
        for k in summary_int_keys:
            if not _is_nonneg_int(summary.get(k)):
                schema_errs.append(f"{label}: summary.{k} must be a non-negative integer")
                summary_valid = False
        mw = summary.get("max_wait_minutes")
        if mw is not None and not _is_minute(mw):
            schema_errs.append(
                f"{label}: summary.max_wait_minutes must be an integer 0..{audit.MAX_MINUTE} or null"
            )
            summary_valid = False
        mean_w = summary.get("mean_wait_minutes")
        if mean_w is not None and (
            not _is_finite_number(mean_w) or not 0 <= mean_w <= audit.MAX_MINUTE
        ):
            schema_errs.append(
                f"{label}: summary.mean_wait_minutes must be finite number in 0..{audit.MAX_MINUTE} or null"
            )
            summary_valid = False
        util_pct = summary.get("shift_utilization_pct")
        if not _is_finite_number(util_pct) or not 0 <= util_pct <= 100:
            schema_errs.append(f"{label}: summary.shift_utilization_pct must be finite number in 0..100")
            summary_valid = False

    if not isinstance(shift_reports, list):
        schema_errs.append(f"{label}: shift_reports must be a list")
    if not isinstance(job_outcomes, list):
        schema_errs.append(f"{label}: job_outcomes must be a list")
    if not isinstance(triage_schedule, list):
        schema_errs.append(f"{label}: triage_schedule must be a list")

    if summary_valid and isinstance(summary, dict):
        if summary["audit_auto_cleared_count"] != 0:
            cons_errs.append(f"{label}: summary.audit_auto_cleared_count must be 0")
        tp = summary["triaged_persistent_count"]
        tt = summary["triaged_transient_churn_count"]
        up = summary["untriaged_persistent_count"]
        oc = summary["organically_cleared_without_triage_count"]
        eq = summary["ever_queued_job_count"]
        nq = summary["never_queued_job_count"]
        tj = summary["total_jobs"]
        if tp + tt + up + oc != eq:
            cons_errs.append(f"{label}: 4-way ever-queued conservation failed ({tp}+{tt}+{up}+{oc} != {eq})")
        if eq + nq != tj:
            cons_errs.append(f"{label}: total job conservation failed ({eq}+{nq} != {tj})")
        if summary["persistent_at_horizon_count"] != tp + up:
            cons_errs.append(f"{label}: persistent_at_horizon_count != triaged_persistent + untriaged_persistent")
        if summary["total_triaged_items"] != tp + tt:
            cons_errs.append(f"{label}: total_triaged_items != triaged_persistent + triaged_transient_churn")
        if isinstance(triage_schedule, list) and len(triage_schedule) != summary["total_triaged_items"]:
            cons_errs.append(f"{label}: len(triage_schedule) != summary.total_triaged_items")
        if rate is not None and summary["total_triage_minutes"] != summary["total_triaged_items"] * rate:
            cons_errs.append(f"{label}: total_triage_minutes != total_triaged_items * review_minutes_per_item")
        if summary["total_triage_minutes"] + summary["idle_shift_minutes"] != summary["total_shift_capacity_minutes"]:
            cons_errs.append(f"{label}: shift minute conservation failed in summary")

        if isinstance(job_outcomes, list):
            if len(job_outcomes) != tj:
                cons_errs.append(f"{label}: len(job_outcomes) ({len(job_outcomes)}) != total_jobs ({tj})")
            oc_counts = {k: 0 for k in _VALID_TRIAGE_OUTCOMES}
            bad_outcome = False
            for j_idx, jo in enumerate(job_outcomes):
                if (
                    not isinstance(jo, dict)
                    or not isinstance(jo.get("outcome"), str)
                    or jo["outcome"] not in _VALID_TRIAGE_OUTCOMES
                ):
                    schema_errs.append(f"{label}: job_outcomes[{j_idx}] has invalid outcome")
                    bad_outcome = True
                    break
                oc_counts[jo["outcome"]] += 1
            if not bad_outcome:
                if (
                    oc_counts[review_triage.OUTCOME_TRIAGED_PERSISTENT] != tp
                    or oc_counts[review_triage.OUTCOME_TRIAGED_TRANSIENT_CHURN] != tt
                    or oc_counts[review_triage.OUTCOME_UNTRIAGED_PERSISTENT] != up
                    or oc_counts[review_triage.OUTCOME_ORGANICALLY_CLEARED] != oc
                    or oc_counts[review_triage.OUTCOME_NEVER_QUEUED] != nq
                ):
                    cons_errs.append(f"{label}: job_outcomes partition counts do not match summary")

        if isinstance(shift_reports, list):
            if isinstance(params, dict) and isinstance(params.get("shifts"), list):
                if len(shift_reports) != len(params["shifts"]):
                    cons_errs.append(f"{label}: len(shift_reports) != len(parameters.shifts)")
            sr_dur_sum = 0
            sr_tri_sum = 0
            sr_idle_sum = 0
            sr_ok = True
            for s_idx, sr in enumerate(shift_reports):
                if not isinstance(sr, dict):
                    schema_errs.append(f"{label}: shift_reports[{s_idx}] must be an object")
                    sr_ok = False
                    break
                sd = sr.get("duration_minutes")
                st = sr.get("triage_minutes")
                si = sr.get("idle_minutes")
                tc = sr.get("triaged_count")
                ti = sr.get("triaged_items")
                su = sr.get("utilization_pct")
                if not (
                    _is_nonneg_int(sd)
                    and _is_nonneg_int(st)
                    and _is_nonneg_int(si)
                    and _is_nonneg_int(tc)
                    and isinstance(ti, list)
                    and _is_finite_number(su)
                    and 0 <= su <= 100
                ):
                    schema_errs.append(f"{label}: shift_reports[{s_idx}] has invalid fields")
                    sr_ok = False
                    break
                if st + si != sd:
                    cons_errs.append(
                        f"{label}: shift_reports[{s_idx}] triage_minutes ({st}) + idle_minutes ({si}) != duration ({sd})"
                    )
                if tc != len(ti):
                    cons_errs.append(f"{label}: shift_reports[{s_idx}] triaged_count != len(triaged_items)")
                if rate is not None and st != tc * rate:
                    cons_errs.append(f"{label}: shift_reports[{s_idx}] triage_minutes != triaged_count * rate")
                sr_dur_sum += sd
                sr_tri_sum += st
                sr_idle_sum += si
            if sr_ok:
                if sr_dur_sum != summary["total_shift_capacity_minutes"]:
                    cons_errs.append(f"{label}: shift_reports duration sum != total_shift_capacity_minutes")
                if sr_tri_sum != summary["total_triage_minutes"]:
                    cons_errs.append(f"{label}: shift_reports triage_minutes sum != total_triage_minutes")
                if sr_idle_sum != summary["idle_shift_minutes"]:
                    cons_errs.append(f"{label}: shift_reports idle_minutes sum != idle_shift_minutes")

    if "policy_comparison" not in art:
        schema_errs.append(f"{label}: missing required field 'policy_comparison'")
        pc = None
    else:
        pc = art["policy_comparison"]
    if pc is not None:
        if not isinstance(pc, dict) or set(pc.keys()) != set(review_triage.POLICIES):
            schema_errs.append(f"{label}: policy_comparison must be null or keyed by all 4 policies")
        elif summary_valid and policy is not None and isinstance(summary, dict):
            prim_pc = pc.get(policy)
            if not isinstance(prim_pc, dict):
                schema_errs.append(f"{label}: policy_comparison[{policy!r}] must be an object")
            else:
                for k in (
                    "triaged_persistent_count",
                    "triaged_transient_churn_count",
                    "untriaged_persistent_count",
                    "organically_cleared_without_triage_count",
                    "total_triage_minutes",
                ):
                    pc_val = prim_pc.get(k)
                    if not _is_nonneg_int(pc_val):
                        schema_errs.append(
                            f"{label}: policy_comparison[{policy!r}].{k} must be a non-negative integer"
                        )
                    elif pc_val != summary.get(k):
                        cons_errs.append(f"{label}: policy_comparison[{policy!r}].{k} != summary.{k}")

    return {
        "schema_errs": schema_errs,
        "cons_errs": cons_errs,
        "lineage": ("single", inp[1], inp[2]) if inp is not None else None,
        "generator": gen,
        "replay_ready": not schema_errs and params_valid and inp is not None,
    }


def _validate_lifecycle_comparison(art: dict[str, Any], label: str) -> dict[str, Any]:
    schema_errs: list[str] = []
    cons_errs: list[str] = []
    _check_fail_closed_9(art, label, schema_errs)
    base_inp = _check_input_block(art, "baseline", label, schema_errs, require_steady_state=True)
    cand_inp = _check_input_block(art, "candidate", label, schema_errs, require_steady_state=True)
    gen = _check_generator_block(art, "review_triage.py", label, schema_errs)

    ch = art.get("common_horizon_minute")
    obs = art.get("observed_snapshot_minutes")
    cjc = art.get("changed_job_count")
    if not _is_minute(ch):
        schema_errs.append(f"{label}: common_horizon_minute must be an integer minute 0..10080")
    if not _is_nonneg_int(obs):
        schema_errs.append(f"{label}: observed_snapshot_minutes must be a non-negative integer")
    elif _is_minute(ch) and obs != ch + 1:
        cons_errs.append(f"{label}: observed_snapshot_minutes ({obs}) != common_horizon_minute + 1 ({ch + 1})")
    if not _is_nonneg_int(cjc):
        schema_errs.append(f"{label}: changed_job_count must be a non-negative integer")

    inv = art.get("invariants")
    if not isinstance(inv, dict):
        schema_errs.append(f"{label}: invariants must be an object")
    else:
        for k, exp in (
            ("common_horizon_enforced", True),
            ("software_auto_clears_unconfirmed_or_overdue", False),
            ("zero_fabricated_receipts", True),
        ):
            if inv.get(k) is not exp:
                cons_errs.append(f"{label}: invariants.{k} must be {exp!r}")

    dd = art.get("document_deltas")
    if not isinstance(dd, dict):
        schema_errs.append(f"{label}: document_deltas must be an object")
    else:
        bt = dd.get("baseline_totals")
        ct = dd.get("candidate_totals")
        dl = dd.get("deltas")
        if not (isinstance(bt, dict) and isinstance(ct, dict) and isinstance(dl, dict)):
            schema_errs.append(f"{label}: document_deltas must contain baseline_totals, candidate_totals, deltas")
        else:
            for k in COMPARE_DOC_INT_KEYS:
                bv = bt.get(k)
                cv = ct.get(k)
                dv = dl.get(k)
                if not (_is_nonneg_int(bv) and _is_nonneg_int(cv) and _is_int(dv)):
                    schema_errs.append(f"{label}: document_deltas.{k} must be integer")
                elif dv != cv - bv:
                    cons_errs.append(
                        f"{label}: document_deltas.deltas.{k} ({dv}) != candidate ({cv}) - baseline ({bv})"
                    )
            b_dbr = bt.get("dwell_by_reason")
            c_dbr = ct.get("dwell_by_reason")
            d_dbr = dl.get("dwell_by_reason")
            if not (isinstance(b_dbr, dict) and isinstance(c_dbr, dict) and isinstance(d_dbr, dict)):
                schema_errs.append(f"{label}: document_deltas dwell_by_reason must be objects")
            else:
                for r in queue_lifecycle.DWELL_REASONS:
                    bv = b_dbr.get(r)
                    cv = c_dbr.get(r)
                    dv = d_dbr.get(r)
                    if not (_is_nonneg_int(bv) and _is_nonneg_int(cv) and _is_int(dv)):
                        schema_errs.append(f"{label}: document_deltas dwell_by_reason.{r} must be integer")
                    elif dv != cv - bv:
                        cons_errs.append(
                            f"{label}: document_deltas.deltas.dwell_by_reason.{r} ({dv}) != {cv - bv}"
                        )
            if base_inp is not None and _is_int(bt.get("steady_state_minute")):
                if bt["steady_state_minute"] != art["baseline"]["steady_state_minute"]:
                    cons_errs.append(f"{label}: baseline steady_state_minute mismatch")
            if cand_inp is not None and _is_int(ct.get("steady_state_minute")):
                if ct["steady_state_minute"] != art["candidate"]["steady_state_minute"]:
                    cons_errs.append(f"{label}: candidate steady_state_minute mismatch")

    scs = art.get("scenario_comparisons")
    if not isinstance(scs, list):
        schema_errs.append(f"{label}: scenario_comparisons must be a list")
    else:
        actual_changed = 0
        for idx, sc in enumerate(scs):
            if not isinstance(sc, dict):
                schema_errs.append(f"{label}: scenario_comparisons[{idx}] must be an object")
                continue
            sc_b = sc.get("baseline")
            sc_c = sc.get("candidate")
            sc_d = sc.get("deltas")
            jcs = sc.get("job_comparisons")
            if not isinstance(sc_d, dict) or not isinstance(jcs, list):
                schema_errs.append(f"{label}: scenario_comparisons[{idx}] missing deltas/job_comparisons")
                continue
            for k in _COMPARE_SC_INT_KEYS:
                bv = 0 if sc_b is None else (sc_b.get(k) if isinstance(sc_b, dict) else None)
                cv = 0 if sc_c is None else (sc_c.get(k) if isinstance(sc_c, dict) else None)
                dv = sc_d.get(k)
                if not (_is_nonneg_int(bv) and _is_nonneg_int(cv) and _is_int(dv)):
                    schema_errs.append(f"{label}: scenario_comparisons[{idx}].{k} invalid integer")
                elif dv != cv - bv:
                    cons_errs.append(f"{label}: scenario_comparisons[{idx}].deltas.{k} mismatch")
            for jc in jcs:
                if isinstance(jc, dict) and jc.get("changed") is True:
                    actual_changed += 1
        if _is_nonneg_int(cjc) and actual_changed != cjc:
            cons_errs.append(f"{label}: changed_job_count ({cjc}) != counted changed jobs ({actual_changed})")

    lineage = (
        ("compare", base_inp[1], base_inp[2], cand_inp[1], cand_inp[2])
        if (base_inp is not None and cand_inp is not None)
        else None
    )
    return {
        "schema_errs": schema_errs,
        "cons_errs": cons_errs,
        "lineage": lineage,
        "generator": gen,
        "replay_ready": (
            not schema_errs
            and base_inp is not None
            and cand_inp is not None
            and _is_minute(ch)
        ),
    }


def _check_envelope_cell(
    cell: Any,
    *,
    sla_max_wait: int | None,
    label: str,
    schema_errs: list[str],
    cons_errs: list[str],
) -> None:
    if not isinstance(cell, dict):
        schema_errs.append(f"{label}: cell must be an object")
        return
    int_keys = (
        "audit_py_auto_cleared_count",
        "ever_queued_job_count",
        "never_queued_job_count",
        "organically_cleared_without_triage_count",
        "receipt_delta",
        "review_minutes_per_item",
        "shift_duration",
        "shift_end",
        "shift_start",
        "total_jobs",
        "total_triage_minutes",
        "triaged_persistent_count",
        "triaged_transient_churn_count",
        "untriaged_persistent_count",
    )
    for k in int_keys:
        if not _is_nonneg_int(cell.get(k)):
            schema_errs.append(f"{label}: cell.{k} must be a non-negative integer")
            return
    c_pol = cell.get("policy")
    if not isinstance(c_pol, str) or c_pol not in review_triage.POLICIES:
        schema_errs.append(f"{label}: cell.policy is invalid")
    if cell.get("conservation_jobs_exact") is not True:
        cons_errs.append(f"{label}: cell.conservation_jobs_exact must be True")
    if cell["audit_py_auto_cleared_count"] != 0:
        cons_errs.append(f"{label}: cell.audit_py_auto_cleared_count must be 0")
    if cell["shift_end"] != cell["shift_start"] + cell["shift_duration"]:
        cons_errs.append(f"{label}: cell.shift_end != shift_start + shift_duration")
    if cell["total_triage_minutes"] > cell["shift_duration"]:
        cons_errs.append(f"{label}: cell.total_triage_minutes > shift_duration")
    tp = cell["triaged_persistent_count"]
    tt = cell["triaged_transient_churn_count"]
    up = cell["untriaged_persistent_count"]
    oc = cell["organically_cleared_without_triage_count"]
    eq = cell["ever_queued_job_count"]
    nq = cell["never_queued_job_count"]
    tj = cell["total_jobs"]
    if cell["total_triage_minutes"] != (tp + tt) * cell["review_minutes_per_item"]:
        cons_errs.append(
            f"{label}: cell.total_triage_minutes != (triaged_persistent + triaged_transient_churn) * review_minutes_per_item"
        )
    if tp + tt + up + oc != eq or eq + nq != tj:
        cons_errs.append(f"{label}: cell 4-way job conservation failed")
    util = cell.get("shift_utilization_ratio")
    if not _is_finite_number(util) or not 0 <= util <= 1:
        schema_errs.append(f"{label}: cell.shift_utilization_ratio must be finite number in 0..1")
    mw = cell.get("max_triage_wait_minutes")
    if mw is not None and not _is_nonneg_int(mw):
        schema_errs.append(f"{label}: cell.max_triage_wait_minutes must be non-negative int or null")
        return
    if (up > 0) != (mw is None):
        cons_errs.append(
            f"{label}: cell.max_triage_wait_minutes must be null iff untriaged_persistent_count > 0"
        )
    elif up == 0 and tp + tt == 0 and mw != 0:
        cons_errs.append(
            f"{label}: cell.max_triage_wait_minutes must be 0 when zero items triaged and zero carryover"
        )
    sla_sat = cell.get("sla_satisfied")
    if sla_max_wait is None:
        if sla_sat is not None:
            cons_errs.append(f"{label}: cell.sla_satisfied must be null when sla_max_wait is null")
    else:
        if type(sla_sat) is not bool:
            schema_errs.append(f"{label}: cell.sla_satisfied must be boolean when sla_max_wait is set")
        else:
            expected_sla = up == 0 and mw is not None and mw <= sla_max_wait
            if sla_sat is not expected_sla:
                cons_errs.append(
                    f"{label}: cell.sla_satisfied ({sla_sat}) != expected ({expected_sla})"
                )


def _validate_staffing_envelope(art: dict[str, Any], label: str) -> dict[str, Any]:
    schema_errs: list[str] = []
    cons_errs: list[str] = []
    _check_fail_closed_9(art, label, schema_errs)
    inp = _check_input_block(art, "input", label, schema_errs)
    gen = _check_generator_block(art, "staffing_envelope.py", label, schema_errs)

    inv = art.get("invariants")
    expected_inv = {
        "all_cells_four_way_job_conservation_exact": True,
        "all_cells_zero_audit_py_auto_clear": True,
        "audit_py_single_interval_contiguity_verified": True,
        "common_horizon_enforced": True,
        "receipt_shifting_never_clamps_above_max_minute": True,
        "software_auto_clears_unconfirmed_or_overdue": False,
        "zero_fabricated_receipts": True,
    }
    if not isinstance(inv, dict):
        schema_errs.append(f"{label}: invariants must be an object")
    else:
        for k, exp in expected_inv.items():
            if inv.get(k) is not exp:
                cons_errs.append(f"{label}: invariants.{k} must be {exp!r}")

    params = art.get("parameters")
    params_valid = True
    grid_product = 0
    sla_max_wait: int | None = None
    if not isinstance(params, dict):
        schema_errs.append(f"{label}: parameters must be an object")
        params_valid = False
    else:
        starts = _check_unique_int_list(
            params.get("shift_starts"),
            field="parameters.shift_starts",
            low=0,
            high=audit.MAX_MINUTE,
            label=label,
            errs=schema_errs,
        )
        durs = _check_unique_int_list(
            params.get("shift_durations"),
            field="parameters.shift_durations",
            low=1,
            high=audit.MAX_MINUTE,
            label=label,
            errs=schema_errs,
        )
        rates = _check_unique_int_list(
            params.get("review_minutes"),
            field="parameters.review_minutes",
            low=staffing_envelope.MIN_REVIEW_MINUTES,
            high=staffing_envelope.MAX_REVIEW_MINUTES,
            label=label,
            errs=schema_errs,
        )
        deltas = _check_unique_int_list(
            params.get("receipt_deltas"),
            field="parameters.receipt_deltas",
            low=0,
            high=audit.MAX_MINUTE,
            label=label,
            errs=schema_errs,
        )
        pols = params.get("policies")
        if (
            not isinstance(pols, list)
            or not pols
            or any(not isinstance(p, str) or p not in review_triage.POLICIES for p in pols)
            or len(set(pols)) != len(pols)
            or pols != [p for p in review_triage.POLICIES if p in set(pols)]
        ):
            schema_errs.append(f"{label}: parameters.policies is invalid")
            params_valid = False
        r_scope = params.get("receipt_scope")
        if not isinstance(r_scope, str) or r_scope not in queue_lifecycle.LATENCY_SCOPES:
            schema_errs.append(f"{label}: parameters.receipt_scope is invalid")
            params_valid = False
        if "sla_max_wait" not in params:
            schema_errs.append(f"{label}: missing required field 'parameters.sla_max_wait'")
            params_valid = False
        else:
            sla = params["sla_max_wait"]
            if sla is not None and not _is_minute(sla):
                schema_errs.append(f"{label}: parameters.sla_max_wait must be null or integer 0..10080")
                params_valid = False
            else:
                sla_max_wait = sla
        hm = params.get("horizon_minute")
        mss = params.get("max_steady_state_minute")
        ht = params.get("horizon_truncates_events")
        if not _is_minute(hm) or not _is_minute(mss) or type(ht) is not bool:
            schema_errs.append(f"{label}: parameters horizon/steady_state fields invalid")
            params_valid = False
        elif ht is not (hm < mss):
            cons_errs.append(f"{label}: parameters.horizon_truncates_events mismatch")
        mgc = params.get("max_grid_cells")
        if not _is_int(mgc) or mgc != staffing_envelope.MAX_GRID_CELLS:
            schema_errs.append(
                f"{label}: parameters.max_grid_cells must be {staffing_envelope.MAX_GRID_CELLS}"
            )
            params_valid = False
        msc = params.get("max_scenario_cells")
        if not _is_int(msc) or msc != staffing_envelope.MAX_SCENARIO_CELLS:
            schema_errs.append(
                f"{label}: parameters.max_scenario_cells must be {staffing_envelope.MAX_SCENARIO_CELLS}"
            )
            params_valid = False

        if starts is None or durs is None or rates is None or deltas is None:
            params_valid = False
        elif params_valid:
            max_end = starts[-1] + durs[-1]
            if max_end > audit.MAX_MINUTE:
                schema_errs.append(f"{label}: max shift end ({max_end}) exceeds {audit.MAX_MINUTE}")
                params_valid = False
            elif _is_minute(hm) and max_end > hm:
                schema_errs.append(f"{label}: max shift end ({max_end}) exceeds horizon_minute ({hm})")
                params_valid = False
            grid_product = len(deltas) * len(rates) * len(starts) * len(durs) * len(pols)
            if grid_product > staffing_envelope.MAX_GRID_CELLS:
                schema_errs.append(
                    f"{label}: grid_cell_count ({grid_product}) exceeds MAX_GRID_CELLS ({staffing_envelope.MAX_GRID_CELLS})"
                )
                params_valid = False
            p_gcc = params.get("grid_cell_count")
            if not _is_nonneg_int(p_gcc):
                schema_errs.append(f"{label}: parameters.grid_cell_count must be a non-negative integer")
                params_valid = False
            elif p_gcc != grid_product:
                cons_errs.append(
                    f"{label}: parameters.grid_cell_count ({p_gcc}) != grid product ({grid_product})"
                )

    summary = art.get("summary")
    doc_section = art.get("document")
    scenarios = art.get("scenarios")
    if not isinstance(summary, dict):
        schema_errs.append(f"{label}: summary must be an object")
    else:
        for k in (
            "audit_py_auto_cleared_total",
            "document_graham_anomaly_count",
            "document_policy_divergence_cell_count",
            "document_review_rate_graham_anomaly_count",
            "evaluated_scenario_cell_count",
            "grid_cell_count",
            "scenario_count",
            "scenario_graham_anomaly_count",
            "scenario_policy_divergence_cell_count",
            "scenario_review_rate_graham_anomaly_count",
        ):
            if not _is_nonneg_int(summary.get(k)):
                schema_errs.append(f"{label}: summary.{k} must be a non-negative integer")
        if summary.get("audit_py_auto_cleared_total") != 0:
            cons_errs.append(f"{label}: summary.audit_py_auto_cleared_total must be 0")

    if not isinstance(doc_section, dict) or not isinstance(doc_section.get("cells"), list):
        schema_errs.append(f"{label}: document.cells must be a list")
    if not isinstance(scenarios, list) or not scenarios:
        schema_errs.append(f"{label}: scenarios must be a non-empty list")

    if params_valid and isinstance(doc_section, dict) and isinstance(doc_section.get("cells"), list):
        doc_cells = doc_section["cells"]
        if len(doc_cells) != grid_product:
            cons_errs.append(
                f"{label}: len(document.cells) ({len(doc_cells)}) != grid_cell_count ({grid_product})"
            )
        if len(doc_cells) <= staffing_envelope.MAX_GRID_CELLS:
            for c_idx, cell in enumerate(doc_cells):
                _check_envelope_cell(
                    cell,
                    sla_max_wait=sla_max_wait,
                    label=f"{label}/doc.cells[{c_idx}]",
                    schema_errs=schema_errs,
                    cons_errs=cons_errs,
                )

    if params_valid and isinstance(scenarios, list) and scenarios:
        sc_cell_total = grid_product * len(scenarios)
        if sc_cell_total > staffing_envelope.MAX_SCENARIO_CELLS:
            schema_errs.append(
                f"{label}: scenario cell count ({sc_cell_total}) exceeds MAX_SCENARIO_CELLS ({staffing_envelope.MAX_SCENARIO_CELLS})"
            )
            params_valid = False
        elif isinstance(summary, dict):
            if summary.get("scenario_count") != len(scenarios):
                cons_errs.append(f"{label}: summary.scenario_count != len(scenarios)")
            if summary.get("grid_cell_count") != grid_product:
                cons_errs.append(f"{label}: summary.grid_cell_count != grid_cell_count")
            if summary.get("evaluated_scenario_cell_count") != sc_cell_total:
                cons_errs.append(f"{label}: summary.evaluated_scenario_cell_count mismatch")
            for s_idx, sc in enumerate(scenarios):
                if not isinstance(sc, dict) or not isinstance(sc.get("cells"), list):
                    schema_errs.append(f"{label}: scenarios[{s_idx}].cells must be a list")
                    continue
                if len(sc["cells"]) != grid_product:
                    cons_errs.append(
                        f"{label}: scenarios[{s_idx}].cells length ({len(sc['cells'])}) != {grid_product}"
                    )
                if len(sc["cells"]) <= staffing_envelope.MAX_GRID_CELLS:
                    for c_idx, cell in enumerate(sc["cells"]):
                        _check_envelope_cell(
                            cell,
                            sla_max_wait=sla_max_wait,
                            label=f"{label}/sc[{s_idx}].cells[{c_idx}]",
                            schema_errs=schema_errs,
                            cons_errs=cons_errs,
                        )

    return {
        "schema_errs": schema_errs,
        "cons_errs": cons_errs,
        "lineage": ("single", inp[1], inp[2]) if inp is not None else None,
        "generator": gen,
        "replay_ready": not schema_errs and params_valid and inp is not None,
    }


def _validate_local_inspector_receipt(art: dict[str, Any], label: str) -> dict[str, Any]:
    schema_errs: list[str] = []
    cons_errs: list[str] = []

    unknown = sorted(str(k) for k in set(art.keys()) - LOCAL_INSPECTOR_ALLOWED_KEYS)
    if unknown:
        schema_errs.append(f"{label}: unknown fields in local-inspector-receipt/1: {', '.join(unknown)}")

    for flag, expected in LOCAL_INSPECTOR_FAIL_CLOSED_FLAGS.items():
        if art.get(flag) is not expected:
            schema_errs.append(f"{label}: fail-closed flag {flag!r} must be {expected!r}")
    for opt_flag in LOCAL_INSPECTOR_OPTIONAL_FALSE_FLAGS:
        if opt_flag in art and art[opt_flag] is not False:
            schema_errs.append(f"{label}: optional flag {opt_flag!r} must be False")
    if type(art.get("authorizes")) is not list or art.get("authorizes") != []:
        schema_errs.append(f"{label}: authorizes must be []")
    if art.get("bg_gates_status") != "BG-001..015 UNRESOLVED":
        schema_errs.append(f"{label}: bg_gates_status must be 'BG-001..015 UNRESOLVED'")

    try:
        cli_hygiene.validate_input_name(art.get("source_name"), field="source_name")
    except ValueError as exc:
        schema_errs.append(f"{label}: {exc}")

    sha = art.get("input_sha256")
    byte_len = art.get("input_bytes")
    if not _is_sha256(sha):
        schema_errs.append(f"{label}: input_sha256 must be a 64-character lowercase hex digest")
    if not _is_nonneg_int(byte_len):
        schema_errs.append(f"{label}: input_bytes must be a non-negative integer")
    if not _is_identifier(art.get("scenario")):
        schema_errs.append(f"{label}: scenario must be a valid anonymous identifier")

    as_of = art.get("as_of_minute")
    cmp_from = art.get("compare_from_minute")
    steady = art.get("steady_state_minute")
    max_depth = art.get("max_queue_depth")
    tot_q = art.get("total_queue_job_minutes")
    if not _is_minute(as_of):
        schema_errs.append(f"{label}: as_of_minute must be an integer minute 0..10080")
    if not _is_minute(cmp_from):
        schema_errs.append(f"{label}: compare_from_minute must be an integer minute 0..10080")
    if not _is_minute(steady):
        schema_errs.append(f"{label}: steady_state_minute must be an integer minute 0..10080")
    if not _is_nonneg_int(max_depth):
        schema_errs.append(f"{label}: max_queue_depth must be a non-negative integer")
    if not _is_nonneg_int(tot_q):
        schema_errs.append(f"{label}: total_queue_job_minutes must be a non-negative integer")

    rq = art.get("review_queue")
    rq_ok = False
    if not isinstance(rq, list) or any(not _is_identifier(x) for x in rq):
        schema_errs.append(f"{label}: review_queue must be a list of job IDs")
    elif len(set(rq)) != len(rq):
        schema_errs.append(f"{label}: review_queue contains duplicate job IDs")
    else:
        rq_ok = True

    issues = _check_dependency_issues_list(
        art.get("dependency_issues"), label=label, errs=schema_errs
    )

    if _is_minute(as_of) and _is_minute(cmp_from) and cmp_from > as_of:
        cons_errs.append(f"{label}: compare_from_minute ({cmp_from}) > as_of_minute ({as_of})")
    if _is_minute(steady) and _is_nonneg_int(max_depth) and _is_nonneg_int(tot_q):
        if max_depth == 0 and tot_q != 0:
            cons_errs.append(f"{label}: max_queue_depth=0 requires total_queue_job_minutes=0")
        if max_depth > 0 and tot_q < max_depth:
            cons_errs.append(f"{label}: total_queue_job_minutes ({tot_q}) < max_queue_depth ({max_depth})")
        if tot_q > max_depth * (steady + 1):
            cons_errs.append(
                f"{label}: total_queue_job_minutes ({tot_q}) > max_queue_depth * (steady_state + 1)"
            )
    if rq_ok:
        if _is_nonneg_int(max_depth) and len(rq) > max_depth:
            cons_errs.append(f"{label}: len(review_queue) ({len(rq)}) > max_queue_depth ({max_depth})")
        _check_review_queue_changes(
            art.get("review_queue_changes"),
            rq,
            label=label,
            schema_errs=schema_errs,
            cons_errs=cons_errs,
        )
        if issues is not None:
            rq_set = set(rq)
            for iss in issues:
                if iss["job_id"] not in rq_set:
                    cons_errs.append(
                        f"{label}: dependency_issues job {iss['job_id']!r} missing from review_queue"
                    )

    lineage = (
        ("single", str(sha), int(byte_len))
        if (_is_sha256(sha) and _is_nonneg_int(byte_len))
        else None
    )
    return {
        "schema_errs": schema_errs,
        "cons_errs": cons_errs,
        "lineage": lineage,
        "generator": None,
        "replay_ready": (
            not schema_errs
            and lineage is not None
            and _is_minute(as_of)
            and _is_minute(cmp_from)
            and cmp_from <= as_of
        ),
    }


def validate_analytical_artifact(
    art: Any,
    *,
    label: str = "artifact",
) -> dict[str, Any]:
    """Validate a single parsed analytical artifact dict across all 7 schemas.

    Pure in-memory dispatcher over the 7 schema validators. Fails closed with
    ``schema_errs`` when ``art`` is not a JSON object or its ``schema`` is
    missing or outside :data:`SUPPORTED_ARTIFACT_SCHEMAS`.
    """
    eff_label = label if isinstance(label, str) and label else "artifact"
    if not isinstance(art, dict):
        return {
            "schema": None,
            "schema_errs": [f"{eff_label}: top-level JSON value must be an object"],
            "cons_errs": [],
            "lineage": None,
            "generator": None,
            "replay_ready": False,
        }

    schema = art.get("schema")
    if not isinstance(schema, str) or schema not in SUPPORTED_ARTIFACT_SCHEMAS:
        return {
            "schema": None,
            "schema_errs": [f"{eff_label}: unsupported or missing schema {schema!r}"],
            "cons_errs": [],
            "lineage": None,
            "generator": None,
            "replay_ready": False,
        }

    if schema == SCHEMA_STRICT_AUDIT:
        v_res = _validate_strict_audit(art, eff_label)
    elif schema == SCHEMA_QUEUE_LIFECYCLE:
        v_res = _validate_queue_lifecycle(art, eff_label)
    elif schema == SCHEMA_REVIEW_DECISION:
        v_res = _validate_review_decision(art, eff_label)
    elif schema == SCHEMA_REVIEW_TRIAGE:
        v_res = _validate_review_triage(art, eff_label)
    elif schema == SCHEMA_LIFECYCLE_COMPARISON:
        v_res = _validate_lifecycle_comparison(art, eff_label)
    elif schema == SCHEMA_STAFFING_ENVELOPE:
        v_res = _validate_staffing_envelope(art, eff_label)
    else:
        v_res = _validate_local_inspector_receipt(art, eff_label)

    return {
        "schema": schema,
        "schema_errs": v_res["schema_errs"],
        "cons_errs": v_res["cons_errs"],
        "lineage": v_res["lineage"],
        "generator": v_res["generator"],
        "replay_ready": v_res["replay_ready"],
    }


def _read_strict_handoffs(
    path: Path | str,
    *,
    label: str,
    repo_root: Path,
    io_flags: dict[str, bool],
    errors: list[str],
) -> tuple[dict[str, Any], bytes, str] | None:
    """Read, strict-parse, and audit-validate a handoffs log preserving StrictInputError.kind."""
    io_flags["evaluated_any_read"] = True
    try:
        coerced = _validate_raw_path(path, label=label)
        raw = strict_inputs.read_regular_file(
            coerced, max_bytes=MAX_HANDOFFS_BYTES, label=label
        )
    except strict_inputs.StrictInputError as exc:
        if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
            io_flags["saw_symlink_parent"] = True
        if exc.kind in UNSAFE_FILE_KINDS:
            io_flags["saw_unsafe_file_io"] = True
        errors.append(f"{label}: {_redact_host_paths(exc.reason, repo_root)}")
        return None

    io_flags["evaluated_any_json"] = True
    try:
        parsed = strict_inputs.parse_strict_json(raw, coerced, max_bytes=MAX_HANDOFFS_BYTES)
    except strict_inputs.StrictInputError as exc:
        io_flags["saw_strict_json_error"] = True
        if exc.kind in UNSAFE_JSON_KINDS:
            io_flags["saw_unsafe_json"] = True
        errors.append(f"{label}: {_redact_host_paths(exc.reason, repo_root)}")
        return None

    try:
        audit.validate_document(parsed)
    except (KeyError, TypeError, ValueError) as exc:
        errors.append(f"{label}: invalid handoffs document: {exc}")
        return None

    return parsed, raw, hashlib.sha256(raw).hexdigest()


def _replay_one_artifact(
    *,
    schema: str,
    art: dict[str, Any],
    label: str,
    handoffs_bundle: tuple[dict[str, Any], bytes, str] | None,
    baseline_bundle: tuple[dict[str, Any], bytes, str] | None,
    candidate_bundle: tuple[dict[str, Any], bytes, str] | None,
) -> list[str]:
    """Re-run unmodified Python engine and compare canonical JSON bytes."""
    errs: list[str] = []

    if schema == SCHEMA_LIFECYCLE_COMPARISON:
        if baseline_bundle is None or candidate_bundle is None:
            return [
                f"{label}: --replay for {SCHEMA_LIFECYCLE_COMPARISON} requires both --baseline and --candidate"
            ]
        b_doc, b_raw, b_sha = baseline_bundle
        c_doc, c_raw, c_sha = candidate_bundle
        try:
            expected = review_triage.compare_handoff_documents(
                b_doc,
                c_doc,
                horizon=art["common_horizon_minute"],
                baseline_name=art["baseline"]["name"],
                candidate_name=art["candidate"]["name"],
                baseline_sha256=b_sha,
                candidate_sha256=c_sha,
                baseline_bytes=len(b_raw),
                candidate_bytes=len(c_raw),
                max_output_bytes=MAX_ARTIFACT_BYTES,
            )
        except (
            review_triage.UsageError,
            review_triage.ValidationError,
            review_triage.OutputLimitError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            return [f"{label}: replay execution failed: {exc}"]
        if canonical_json_bytes(_strip_generator(expected)) != canonical_json_bytes(
            _strip_generator(art)
        ):
            errs.append(f"{label}: deterministic replay mismatch against review_triage.compare_handoff_documents()")
        return errs

    if handoffs_bundle is None:
        return [f"{label}: --replay for {schema} requires --handoffs"]
    doc, raw, digest = handoffs_bundle

    if schema == SCHEMA_STRICT_AUDIT:
        as_of = art.get("as_of_minute")
        cmp_from = art.get("compare_from_minute")
        try:
            input_name = art["input"]["name"]
            audits_rep = audit.audit_document(doc, as_of=as_of)
            if cmp_from is not None:
                for sc, cur in zip(doc["scenarios"], audits_rep):
                    earlier_q = audit.audit(sc, as_of=cmp_from)["review_queue"]
                    cur["review_queue_changes"] = audit.review_queue_changes(
                        earlier_q, cur["review_queue"]
                    )
        except (KeyError, TypeError, ValueError) as exc:
            return [f"{label}: replay execution failed: {exc}"]
        expected = {
            "audit_module_ref": "audit.py",
            "audits": audits_rep,
            "authorizes": [],
            "bg_gates_status": "BG-001..015 UNRESOLVED",
            "data_kind": "synthetic",
            "input": {
                "bytes": len(raw),
                "name": input_name,
                "sha256": digest,
            },
            "schema": SCHEMA_STRICT_AUDIT,
            **FAIL_CLOSED_FLAGS,
        }
        if as_of is not None:
            expected["as_of_minute"] = as_of
        if cmp_from is not None:
            expected["compare_from_minute"] = cmp_from
        if canonical_json_bytes(expected) != canonical_json_bytes(_strip_generator(art)):
            errs.append(f"{label}: deterministic replay mismatch against audit.audit_document()")
        return errs

    if schema == SCHEMA_QUEUE_LIFECYCLE:
        try:
            h_min = art["horizon_minute"]
            sweep = art["receipt_latency_sweep"]
            doc_steady = queue_lifecycle.compute_steady_state_minute(doc)
            if sweep is None:
                replay_horizon: int | None = h_min
                include_sweep = False
                deltas: tuple[int, ...] = queue_lifecycle.DEFAULT_LATENCY_DELTAS
                scope = queue_lifecycle.LATENCY_SCOPE_ALL_RECORDED
            else:
                include_sweep = True
                deltas = tuple(sweep["deltas_minutes"])
                scope = sweep["scope"]
                # Disambiguate default horizon=None (where sweep_horizon_minute can exceed doc_steady)
                # from explicit horizon=H (where sweep_horizon_minute == H).
                replay_horizon = (
                    None
                    if (h_min == doc_steady and sweep["sweep_horizon_minute"] != h_min)
                    else h_min
                )
            expected = queue_lifecycle.analyze_document(
                doc,
                input_name=art["input"]["name"],
                input_sha256=digest,
                input_bytes=len(raw),
                horizon=replay_horizon,
                include_latency_sweep=include_sweep,
                latency_deltas=deltas,
                latency_scope=scope,
                max_output_bytes=MAX_ARTIFACT_BYTES,
            )
        except (
            queue_lifecycle.UsageError,
            queue_lifecycle.ValidationError,
            queue_lifecycle.OutputLimitError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            return [f"{label}: replay execution failed: {exc}"]
        if canonical_json_bytes(_strip_generator(expected)) != canonical_json_bytes(
            _strip_generator(art)
        ):
            errs.append(f"{label}: deterministic replay mismatch against queue_lifecycle.analyze_document()")
        return errs

    if schema == SCHEMA_REVIEW_DECISION:
        try:
            expected = review_decision.build_review_decision(
                doc,
                queue_sha256=digest,
                job_id=art["job_id"],
                decision=art["decision"],
                as_of=art["as_of_minute"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            return [f"{label}: replay execution failed: {exc}"]
        if canonical_json_bytes(expected) != canonical_json_bytes(art):
            errs.append(f"{label}: deterministic replay mismatch against review_decision.build_review_decision()")
        return errs

    if schema == SCHEMA_REVIEW_TRIAGE:
        try:
            params = art["parameters"]
            shift_tuples = [
                (s["label"], s["start_minute"], s["end_minute"]) for s in params["shifts"]
            ]
            expected = review_triage.simulate_review_triage(
                doc,
                shifts=shift_tuples,
                review_minutes_per_item=params["review_minutes_per_item"],
                policy=params["policy"],
                horizon=params["horizon_minute"],
                include_policy_comparison=art["policy_comparison"] is not None,
                input_name=art["input"]["name"],
                input_sha256=digest,
                input_bytes=len(raw),
                max_output_bytes=MAX_ARTIFACT_BYTES,
            )
        except (
            review_triage.UsageError,
            review_triage.ValidationError,
            review_triage.OutputLimitError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            return [f"{label}: replay execution failed: {exc}"]
        if canonical_json_bytes(_strip_generator(expected)) != canonical_json_bytes(
            _strip_generator(art)
        ):
            errs.append(f"{label}: deterministic replay mismatch against review_triage.simulate_review_triage()")
        return errs

    if schema == SCHEMA_STAFFING_ENVELOPE:
        try:
            params = art["parameters"]
            grid_cells = (
                len(params["receipt_deltas"])
                * len(params["review_minutes"])
                * len(params["shift_starts"])
                * len(params["shift_durations"])
                * len(params["policies"])
            )
            if grid_cells > staffing_envelope.MAX_GRID_CELLS:
                return [
                    f"{label}: replay blocked — grid_cell_count ({grid_cells}) exceeds MAX_GRID_CELLS ({staffing_envelope.MAX_GRID_CELLS})"
                ]
            sc_cells = grid_cells * len(doc["scenarios"])
            if sc_cells > staffing_envelope.MAX_SCENARIO_CELLS:
                return [
                    f"{label}: replay blocked — scenario cell count ({sc_cells}) exceeds MAX_SCENARIO_CELLS ({staffing_envelope.MAX_SCENARIO_CELLS})"
                ]
            expected = staffing_envelope.sweep_document(
                doc,
                shift_starts=params["shift_starts"],
                shift_durations=params["shift_durations"],
                review_minutes=params["review_minutes"],
                receipt_deltas=params["receipt_deltas"],
                sla_max_wait=params["sla_max_wait"],
                policies=params["policies"],
                horizon=params["horizon_minute"],
                receipt_scope=params["receipt_scope"],
                input_name=art["input"]["name"],
                input_sha256=digest,
                input_bytes=len(raw),
                max_output_bytes=MAX_ARTIFACT_BYTES,
            )
        except (
            staffing_envelope.UsageError,
            staffing_envelope.ValidationError,
            staffing_envelope.OutputLimitError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            return [f"{label}: replay execution failed: {exc}"]
        if canonical_json_bytes(_strip_generator(expected)) != canonical_json_bytes(
            _strip_generator(art)
        ):
            errs.append(f"{label}: deterministic replay mismatch against staffing_envelope.sweep_document()")
        return errs

    if schema == SCHEMA_LOCAL_INSPECTOR_RECEIPT:
        try:
            sc_id = art["scenario"]
            matching = [sc for sc in doc["scenarios"] if sc["id"] == sc_id]
            if len(matching) != 1:
                return [f"{label}: scenario {sc_id!r} not found in --handoffs document"]
            sc = matching[0]
            sc_steady = queue_lifecycle.compute_scenario_steady_state_minute(sc)
            sc_life = queue_lifecycle.analyze_scenario(
                sc,
                horizon=sc_steady,
                _include_transitions=False,
                _include_transitive_dag=False,
            )
            cur = audit.audit(sc, as_of=art["as_of_minute"])
            ear = audit.audit(sc, as_of=art["compare_from_minute"])
            expected_changes = audit.review_queue_changes(
                ear["review_queue"], cur["review_queue"]
            )
            expected_issues = list(cur.get("dependency_issues", []))
        except (KeyError, TypeError, ValueError, queue_lifecycle.ValidationError) as exc:
            return [f"{label}: replay execution failed: {exc}"]

        expected_subset = {
            "dependency_issues": expected_issues,
            "input_bytes": len(raw),
            "input_sha256": digest,
            "max_queue_depth": sc_life["summary"]["peak_review_queue_depth"],
            "review_queue": list(cur["review_queue"]),
            "review_queue_changes": expected_changes,
            "steady_state_minute": sc_steady,
            "total_queue_job_minutes": sc_life["summary"]["total_queue_job_minutes"],
        }
        actual_subset = {k: art.get(k) for k in expected_subset}
        if canonical_json_bytes(expected_subset) != canonical_json_bytes(actual_subset):
            errs.append(
                f"{label}: deterministic replay mismatch against audit.py and queue_lifecycle.analyze_scenario()"
            )
        return errs

    return [f"{label}: unsupported schema for replay: {schema!r}"]


def verify_bundle(
    *,
    artifact_paths: Sequence[Path | str],
    handoffs_path: Path | str | None = None,
    baseline_path: Path | str | None = None,
    candidate_path: Path | str | None = None,
    expect_handoffs_sha256: str | None = None,
    replay: bool = False,
    check_generator_sha256: bool = False,
    explorer_html_path: Path | str | None = None,
    check_explorer_determinism: bool = False,
    repo_root: Path | str | None = None,
) -> dict[str, Any]:
    """Verify one or more analytical artifacts for provenance, conservation, lineage, and replay."""
    resolved_root = _resolve_repo_root(repo_root)
    if isinstance(artifact_paths, (str, bytes, bytearray)) or not isinstance(
        artifact_paths, Sequence
    ):
        raise UsageError("artifact_paths must be a non-empty sequence of paths")
    if len(artifact_paths) == 0:
        raise UsageError("at least one artifact path is required")
    if len(artifact_paths) > MAX_ARTIFACTS:
        raise UsageError(
            f"artifact count ({len(artifact_paths)}) exceeds MAX_ARTIFACTS ({MAX_ARTIFACTS})"
        )
    if expect_handoffs_sha256 is not None and not _is_sha256(expect_handoffs_sha256):
        raise UsageError("expect_handoffs_sha256 must be a 64-character lowercase hex digest")
    if type(replay) is not bool:
        raise UsageError("replay must be a boolean")
    if type(check_generator_sha256) is not bool:
        raise UsageError("check_generator_sha256 must be a boolean")
    if type(check_explorer_determinism) is not bool:
        raise UsageError("check_explorer_determinism must be a boolean")
    if check_explorer_determinism and explorer_html_path is None:
        raise UsageError("--check-explorer-determinism requires --explorer-html")

    checks: dict[str, str] = {key: CHECK_NOT_EVALUATED for key in VERIFY_CHECK_KEYS}
    errors: list[str] = []
    io_flags: dict[str, bool] = {
        "evaluated_any_read": False,
        "evaluated_any_json": False,
        "saw_unsafe_file_io": False,
        "saw_symlink_parent": False,
        "saw_strict_json_error": False,
        "saw_unsafe_json": False,
    }

    gen_sha, gen_err_kind = _generator_sha256_with_kind()
    if gen_sha is None:
        io_flags["saw_unsafe_file_io"] = True
        if gen_err_kind == strict_inputs.KIND_SYMLINK_PARENT:
            io_flags["saw_symlink_parent"] = True
        errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 1. Read optional handoff source documents strictly.
    handoffs_bundle: tuple[dict[str, Any], bytes, str] | None = None
    baseline_bundle: tuple[dict[str, Any], bytes, str] | None = None
    candidate_bundle: tuple[dict[str, Any], bytes, str] | None = None

    if handoffs_path is not None:
        handoffs_bundle = _read_strict_handoffs(
            handoffs_path,
            label="handoffs",
            repo_root=resolved_root,
            io_flags=io_flags,
            errors=errors,
        )
    if baseline_path is not None:
        baseline_bundle = _read_strict_handoffs(
            baseline_path,
            label="baseline",
            repo_root=resolved_root,
            io_flags=io_flags,
            errors=errors,
        )
    if candidate_path is not None:
        candidate_bundle = _read_strict_handoffs(
            candidate_path,
            label="candidate",
            repo_root=resolved_root,
            io_flags=io_flags,
            errors=errors,
        )

    # 2. Read, parse, hygiene-scan, and structurally validate every artifact.
    schema_failures = 0
    hygiene_failures = 0
    hygiene_scanned_count = 0
    conservation_failures = 0
    lineage_failures = 0
    gen_prov_failures = 0
    gen_prov_checked = 0
    replay_failures = 0
    replayed_count = 0

    artifact_records: list[dict[str, Any]] = []
    parsed_artifacts: list[dict[str, Any]] = []
    single_lineages: list[tuple[str, str, int | None]] = []
    compare_lineages: list[tuple[str, str, int, str, int]] = []
    gen_sha_cache: dict[str, tuple[str | None, str | None]] = {}

    for idx, raw_path in enumerate(artifact_paths):
        disp_name = _safe_display_name(raw_path, resolved_root)
        label = f"artifact[{idx}] ({disp_name})"
        rec: dict[str, Any] = {
            "bytes": None,
            "generator_provenance": CHECK_NOT_EVALUATED,
            "index": idx,
            "name": disp_name,
            "replay": CHECK_NOT_EVALUATED,
            "schema": None,
            "sha256": None,
            "valid": False,
        }
        artifact_records.append(rec)

        io_flags["evaluated_any_read"] = True
        try:
            coerced = _validate_raw_path(raw_path, label=label)
            raw = strict_inputs.read_regular_file(
                coerced, max_bytes=MAX_ARTIFACT_BYTES, label=label
            )
        except strict_inputs.StrictInputError as exc:
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                io_flags["saw_symlink_parent"] = True
            if exc.kind in UNSAFE_FILE_KINDS:
                io_flags["saw_unsafe_file_io"] = True
            errors.append(f"{label}: {_redact_host_paths(exc.reason, resolved_root)}")
            continue

        rec["bytes"] = len(raw)
        rec["sha256"] = hashlib.sha256(raw).hexdigest()

        io_flags["evaluated_any_json"] = True
        try:
            parsed = strict_inputs.parse_strict_json(raw, coerced, max_bytes=MAX_ARTIFACT_BYTES)
        except strict_inputs.StrictInputError as exc:
            io_flags["saw_strict_json_error"] = True
            if exc.kind in UNSAFE_JSON_KINDS:
                io_flags["saw_unsafe_json"] = True
            errors.append(f"{label}: {_redact_host_paths(exc.reason, resolved_root)}")
            continue

        # 2a. Hygiene & privacy scan on every parsed artifact (even if schema is unknown).
        art_hygiene_ok = True
        priv_hits = cli_hygiene.find_forbidden_privacy_keys(parsed, max_hits=20)
        if priv_hits:
            art_hygiene_ok = False
            hygiene_failures += len(priv_hits)
            for ptr in priv_hits:
                errors.append(f"{label}: forbidden privacy/coordinate key at {ptr!r}")
        canon_text = canonical_json_bytes(parsed).decode("utf-8")
        raw_text = raw.decode("utf-8")
        leak_canon = cli_hygiene.find_host_path_leak(canon_text)
        leak_raw = cli_hygiene.find_host_path_leak(raw_text)
        leak_label = leak_canon or leak_raw
        if leak_label is not None:
            art_hygiene_ok = False
            hygiene_failures += 1
            errors.append(f"{label}: {leak_label} leaked into artifact payload")
        hygiene_scanned_count += 1

        # 2b. Per-schema structure, fail-closed flags, and internal conservation.
        v_res = validate_analytical_artifact(parsed, label=label)
        schema = v_res["schema"]
        if schema is None:
            schema_failures += len(v_res["schema_errs"])
            errors.extend(v_res["schema_errs"])
            continue
        rec["schema"] = schema

        s_errs = v_res["schema_errs"]
        c_errs = v_res["cons_errs"]
        if s_errs:
            schema_failures += len(s_errs)
            errors.extend(s_errs)
        if c_errs:
            conservation_failures += len(c_errs)
            errors.extend(c_errs)

        lineage = v_res["lineage"]
        if lineage is None:
            lineage_failures += 1
            errors.append(f"{label}: missing valid source SHA-256 lineage metadata")
        elif lineage[0] == "single":
            single_lineages.append((label, lineage[1], lineage[2]))
        elif lineage[0] == "compare":
            compare_lineages.append((label, lineage[1], lineage[2], lineage[3], lineage[4]))

        # 2c. Optional generator SHA-256 provenance.
        art_gen_ok = True
        if check_generator_sha256:
            if schema in SCHEMA_EXPECTED_GENERATOR:
                gen_prov_checked += 1
                gen_info = v_res["generator"]
                if gen_info is None:
                    art_gen_ok = False
                    gen_prov_failures += 1
                    rec["generator_provenance"] = CHECK_FAIL
                    errors.append(f"{label}: generator provenance failed due to invalid generator block")
                else:
                    g_name, g_claimed_sha = gen_info
                    # g_name is guaranteed to be in ALLOWED_GENERATOR_SCRIPTS.
                    if g_name not in gen_sha_cache:
                        gen_sha_cache[g_name] = cli_hygiene.generator_sha256_with_kind(
                            resolved_root / g_name, label=g_name
                        )
                    disk_sha, disk_kind = gen_sha_cache[g_name]
                    if disk_sha is None:
                        art_gen_ok = False
                        gen_prov_failures += 1
                        rec["generator_provenance"] = CHECK_FAIL
                        if disk_kind == strict_inputs.KIND_SYMLINK_PARENT:
                            io_flags["saw_symlink_parent"] = True
                        if disk_kind in UNSAFE_FILE_KINDS:
                            io_flags["saw_unsafe_file_io"] = True
                        errors.append(
                            f"{label}: unable to read generator {g_name!r} under repo root"
                        )
                    elif disk_sha != g_claimed_sha:
                        art_gen_ok = False
                        gen_prov_failures += 1
                        rec["generator_provenance"] = CHECK_FAIL
                        errors.append(
                            f"{label}: generator {g_name!r} SHA-256 mismatch "
                            f"(artifact={g_claimed_sha[:12]}, disk={disk_sha[:12]})"
                        )
                    else:
                        rec["generator_provenance"] = CHECK_PASS
            else:
                rec["generator_provenance"] = CHECK_NOT_EVALUATED

        # 2d. Optional deterministic replay.
        art_replay_ok = True
        if replay:
            if not v_res["replay_ready"]:
                art_replay_ok = False
                replay_failures += 1
                rec["replay"] = CHECK_FAIL
                errors.append(
                    f"{label}: skipped replay because schema/parameter/work-cap pre-checks failed"
                )
            else:
                rep_errs = _replay_one_artifact(
                    schema=schema,
                    art=parsed,
                    label=label,
                    handoffs_bundle=handoffs_bundle,
                    baseline_bundle=baseline_bundle,
                    candidate_bundle=candidate_bundle,
                )
                if rep_errs:
                    art_replay_ok = False
                    replay_failures += len(rep_errs)
                    rec["replay"] = CHECK_FAIL
                    errors.extend(rep_errs)
                else:
                    replayed_count += 1
                    rec["replay"] = CHECK_PASS

        parsed_artifacts.append(
            {
                "rec": rec,
                "label": label,
                "schema": schema,
                "lineage": lineage,
                "base_ok": (
                    art_hygiene_ok
                    and not s_errs
                    and not c_errs
                    and lineage is not None
                    and art_gen_ok
                    and art_replay_ok
                ),
            }
        )

    # 3. Cross-artifact lineage consistency.
    primary_sha: str | None = None
    primary_bytes: int | None = None
    lineage_bad_labels: set[str] = set()

    if expect_handoffs_sha256 is not None:
        primary_sha = expect_handoffs_sha256

    if handoffs_bundle is not None:
        _, h_raw, h_sha = handoffs_bundle
        if primary_sha is not None and h_sha != primary_sha:
            lineage_failures += 1
            errors.append(
                f"lineage: --handoffs SHA-256 ({h_sha[:12]}) != --expect-handoffs-sha256 ({primary_sha[:12]})"
            )
        else:
            primary_sha = h_sha
        primary_bytes = len(h_raw)
    elif handoffs_path is not None:
        lineage_failures += 1

    if baseline_path is not None and baseline_bundle is None:
        lineage_failures += 1
    if candidate_path is not None and candidate_bundle is None:
        lineage_failures += 1

    for lbl, sha, byte_len in single_lineages:
        if primary_sha is None:
            primary_sha = sha
        elif sha != primary_sha:
            lineage_failures += 1
            lineage_bad_labels.add(lbl)
            errors.append(
                f"{lbl}: source SHA-256 ({sha[:12]}) mismatches bundle primary handoffs SHA-256 ({primary_sha[:12]})"
            )
        if byte_len is not None:
            if primary_bytes is None:
                primary_bytes = byte_len
            elif byte_len != primary_bytes:
                lineage_failures += 1
                lineage_bad_labels.add(lbl)
                errors.append(
                    f"{lbl}: source byte length ({byte_len}) mismatches bundle primary handoffs bytes ({primary_bytes})"
                )

    for lbl, b_sha, b_bytes, c_sha, c_bytes in compare_lineages:
        if baseline_bundle is not None:
            _, exp_b_raw, exp_b_sha = baseline_bundle
            if b_sha != exp_b_sha or b_bytes != len(exp_b_raw):
                lineage_failures += 1
                lineage_bad_labels.add(lbl)
                errors.append(
                    f"{lbl}: baseline digest/bytes ({b_sha[:12]}, {b_bytes}B) != --baseline ({exp_b_sha[:12]}, {len(exp_b_raw)}B)"
                )
        if candidate_bundle is not None:
            _, exp_c_raw, exp_c_sha = candidate_bundle
            if c_sha != exp_c_sha or c_bytes != len(exp_c_raw):
                lineage_failures += 1
                lineage_bad_labels.add(lbl)
                errors.append(
                    f"{lbl}: candidate digest/bytes ({c_sha[:12]}, {c_bytes}B) != --candidate ({exp_c_sha[:12]}, {len(exp_c_raw)}B)"
                )
        if primary_sha is not None:
            b_match = b_sha == primary_sha and (primary_bytes is None or b_bytes == primary_bytes)
            c_match = c_sha == primary_sha and (primary_bytes is None or c_bytes == primary_bytes)
            if not (b_match or c_match):
                lineage_failures += 1
                lineage_bad_labels.add(lbl)
                errors.append(
                    f"{lbl}: neither baseline ({b_sha[:12]}) nor candidate ({c_sha[:12]}) links to bundle primary handoffs ({primary_sha[:12]})"
                )

    for item in parsed_artifacts:
        item["rec"]["valid"] = item["base_ok"] and (item["label"] not in lineage_bad_labels)

    # 4. Optional Explorer HTML check.
    explorer_info: dict[str, Any] | None = None
    if explorer_html_path is not None:
        html_disp = _safe_display_name(explorer_html_path, resolved_root)
        io_flags["evaluated_any_read"] = True
        try:
            coerced_html = _validate_raw_path(explorer_html_path, label="explorer_html")
            html_raw = strict_inputs.read_regular_file(
                coerced_html, max_bytes=MAX_EXPLORER_HTML_BYTES, label="explorer_html"
            )
        except strict_inputs.StrictInputError as exc:
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                io_flags["saw_symlink_parent"] = True
            if exc.kind in UNSAFE_FILE_KINDS:
                io_flags["saw_unsafe_file_io"] = True
            errors.append(f"explorer_html: {_redact_host_paths(exc.reason, resolved_root)}")
            checks["explorer_html"] = CHECK_FAIL
            explorer_info = {
                "bytes": None,
                "determinism_checked": check_explorer_determinism,
                "determinism_matched": False if check_explorer_determinism else None,
                "name": html_disp,
                "sha256": None,
                "valid": False,
            }
        else:
            html_sha = hashlib.sha256(html_raw).hexdigest()
            html_errs: list[str] = []
            try:
                html_text = html_raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                html_errs.append(f"explorer_html ({html_disp}): invalid UTF-8 ({exc})")
            else:
                html_errs.extend(_audit_offline_html(html_text, html_disp))

            det_matched: bool | None = None
            if check_explorer_determinism:
                if resolved_root != build_explorer.REPO_ROOT.resolve():
                    det_matched = False
                    html_errs.append(
                        "explorer_html: determinism check requires --repo-root anchored to build_explorer.py repository root"
                    )
                else:
                    try:
                        expected_html = build_explorer.render_explorer_html().encode("utf-8")
                    except (OSError, ValueError, KeyError, TypeError) as exc:
                        det_matched = False
                        html_errs.append(
                            f"explorer_html: build_explorer.render_explorer_html() failed: {exc}"
                        )
                    else:
                        if html_raw != expected_html:
                            det_matched = False
                            exp_sha = hashlib.sha256(expected_html).hexdigest()
                            html_errs.append(
                                f"explorer_html ({html_disp}): stale or tampered bytes "
                                f"(actual={len(html_raw)}B/{html_sha[:12]}, expected={len(expected_html)}B/{exp_sha[:12]})"
                            )
                        else:
                            det_matched = True

            if html_errs:
                errors.extend(html_errs)
                checks["explorer_html"] = CHECK_FAIL
            else:
                checks["explorer_html"] = CHECK_PASS
            explorer_info = {
                "bytes": len(html_raw),
                "determinism_checked": check_explorer_determinism,
                "determinism_matched": det_matched,
                "name": html_disp,
                "sha256": html_sha,
                "valid": not html_errs,
            }

    # 5. Finalize all 10 check statuses.
    all_loaded_and_parsed = len(parsed_artifacts) == len(artifact_paths) and not io_flags[
        "saw_unsafe_file_io"
    ] and not io_flags["saw_symlink_parent"] and not io_flags["saw_strict_json_error"]

    checks["no_symlink_parent"] = (
        CHECK_FAIL
        if io_flags["saw_symlink_parent"]
        else (CHECK_PASS if io_flags["evaluated_any_read"] else CHECK_NOT_EVALUATED)
    )
    checks["strict_regular_file"] = (
        CHECK_FAIL
        if io_flags["saw_unsafe_file_io"]
        else (CHECK_PASS if io_flags["evaluated_any_read"] else CHECK_NOT_EVALUATED)
    )
    checks["strict_json"] = (
        CHECK_FAIL
        if io_flags["saw_strict_json_error"]
        else (CHECK_PASS if io_flags["evaluated_any_json"] else CHECK_NOT_EVALUATED)
    )
    checks["schema_and_fail_closed"] = (
        CHECK_FAIL
        if schema_failures > 0
        else (CHECK_PASS if all_loaded_and_parsed else CHECK_NOT_EVALUATED)
    )
    checks["hygiene_and_privacy"] = (
        CHECK_FAIL
        if hygiene_failures > 0
        else (
            CHECK_PASS
            if hygiene_scanned_count == len(artifact_paths)
            and not io_flags["saw_strict_json_error"]
            else CHECK_NOT_EVALUATED
        )
    )
    checks["internal_conservation"] = (
        CHECK_FAIL
        if conservation_failures > 0
        else (
            CHECK_PASS
            if all_loaded_and_parsed and schema_failures == 0
            else CHECK_NOT_EVALUATED
        )
    )
    checks["lineage_consistency"] = (
        CHECK_FAIL
        if lineage_failures > 0
        else (
            CHECK_PASS
            if all_loaded_and_parsed and (single_lineages or compare_lineages)
            else CHECK_NOT_EVALUATED
        )
    )
    if check_generator_sha256:
        if gen_prov_failures > 0:
            checks["generator_provenance"] = CHECK_FAIL
        elif gen_prov_checked > 0 and all_loaded_and_parsed:
            checks["generator_provenance"] = CHECK_PASS
        else:
            checks["generator_provenance"] = CHECK_NOT_EVALUATED
    if replay:
        if replay_failures > 0:
            checks["deterministic_replay"] = CHECK_FAIL
        elif replayed_count == len(artifact_paths) and all_loaded_and_parsed:
            checks["deterministic_replay"] = CHECK_PASS
        else:
            checks["deterministic_replay"] = CHECK_NOT_EVALUATED

    unsafe_io = bool(
        io_flags["saw_unsafe_file_io"]
        or io_flags["saw_symlink_parent"]
        or io_flags["saw_unsafe_json"]
    )
    redacted_errors = [_redact_host_paths(msg, resolved_root) for msg in errors]
    bounded_errors, truncated = _dedupe_and_bound_errors(redacted_errors)

    required_ok = all(checks[k] == CHECK_PASS for k in VERIFY_REQUIRED_CHECK_KEYS)
    optional_ok = (
        checks["generator_provenance"] != CHECK_FAIL
        and (not replay or checks["deterministic_replay"] == CHECK_PASS)
        and (explorer_html_path is None or checks["explorer_html"] == CHECK_PASS)
    )
    valid = not unsafe_io and len(bounded_errors) == 0 and required_ok and optional_ok

    return {
        "artifacts": artifact_records,
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "checks": checks,
        "error_count": len(bounded_errors),
        "errors": bounded_errors,
        "errors_truncated": truncated,
        "explorer_html": explorer_info,
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": gen_sha,
            "version": GENERATOR_VERSION,
        },
        "lineage": {
            "baseline_sha256": baseline_bundle[2] if baseline_bundle is not None else None,
            "candidate_sha256": candidate_bundle[2] if candidate_bundle is not None else None,
            "compare_artifact_count": len(compare_lineages),
            "expect_handoffs_sha256": expect_handoffs_sha256,
            "primary_handoffs_bytes": primary_bytes,
            "primary_handoffs_sha256": primary_sha,
            "single_source_artifact_count": len(single_lineages),
        },
        "notes": list(NOTES),
        "options": {
            "check_explorer_determinism": check_explorer_determinism,
            "check_generator_sha256": check_generator_sha256,
            "replay": replay,
        },
        "repo_root": {
            "anchored": resolved_root == REPO_ROOT.resolve(),
            "marker": GENERATOR_NAME,
        },
        "schema": SCHEMA_VERIFY,
        "summary": {
            "artifact_count": len(artifact_paths),
            "replayed_artifact_count": replayed_count,
            "verified_artifact_count": sum(1 for r in artifact_records if r["valid"]),
        },
        "unsafe_io": unsafe_io,
        "valid": valid,
        **FAIL_CLOSED_FLAGS,
    }


def _build_local_inspector_receipt_for_check(
    doc: dict[str, Any],
    *,
    raw: bytes,
    source_name: str,
    compare_from: int,
    as_of: int,
) -> dict[str, Any]:
    sc = doc["scenarios"][0]
    sc_steady = queue_lifecycle.compute_scenario_steady_state_minute(sc)
    sc_life = queue_lifecycle.analyze_scenario(
        sc,
        horizon=sc_steady,
        _include_transitions=False,
        _include_transitive_dag=False,
    )
    cur = audit.audit(sc, as_of=as_of)
    ear = audit.audit(sc, as_of=compare_from)
    return {
        "schema": SCHEMA_LOCAL_INSPECTOR_RECEIPT,
        "source_name": source_name,
        "input_bytes": len(raw),
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "scenario": sc["id"],
        "as_of_minute": as_of,
        "compare_from_minute": compare_from,
        "steady_state_minute": sc_steady,
        "max_queue_depth": sc_life["summary"]["peak_review_queue_depth"],
        "total_queue_job_minutes": sc_life["summary"]["total_queue_job_minutes"],
        "review_queue": list(cur["review_queue"]),
        "review_queue_changes": audit.review_queue_changes(
            ear["review_queue"], cur["review_queue"]
        ),
        "dependency_issues": list(cur.get("dependency_issues", [])),
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "authorizes": [],
        **LOCAL_INSPECTOR_FAIL_CLOSED_FLAGS,
    }


_contains_float = cli_hygiene.contains_float


def evaluate_check(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Run deterministic self-verification across 7 pins, 7-schema replay, adversarial cases, and Explorer HTML."""
    resolved_root = _resolve_repo_root(repo_root)
    anchored = resolved_root == REPO_ROOT.resolve()
    checks: dict[str, str] = {key: CHECK_NOT_EVALUATED for key in SELF_CHECK_KEYS}
    errors: list[str] = []

    saw_unsafe_file_io = False
    saw_symlink_parent = False
    evaluated_any_read = False

    gen_sha, gen_err_kind = _generator_sha256_with_kind()
    if gen_sha is None:
        saw_unsafe_file_io = True
        if gen_err_kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 1. Verify 7 pinned files via strict_inputs.
    pins_verified = 0
    pin_failures = 0
    loaded_docs: dict[str, tuple[dict[str, Any], bytes, str]] = {}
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
            errors.append(f"pinned file {rel_path}: {_redact_host_paths(exc.reason, resolved_root)}")
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                saw_symlink_parent = True
            if exc.kind in UNSAFE_FILE_KINDS:
                saw_unsafe_file_io = True
            continue
        actual_sha = hashlib.sha256(raw).hexdigest()
        if len(raw) != expected_bytes or actual_sha != expected_sha:
            pin_failures += 1
            errors.append(
                f"pinned file drift in {rel_path}: expected {expected_bytes}B ({expected_sha[:12]}), "
                f"got {len(raw)}B ({actual_sha[:12]})"
            )
            continue
        if rel_path.endswith(".json"):
            try:
                parsed = strict_inputs.parse_strict_json(raw, rel_path, max_bytes=MAX_HANDOFFS_BYTES)
                audit.validate_document(parsed)
            except (strict_inputs.StrictInputError, KeyError, TypeError, ValueError) as exc:
                pin_failures += 1
                errors.append(f"pinned fixture {rel_path}: {exc}")
                continue
            loaded_docs[rel_path] = (parsed, raw, actual_sha)
        pins_verified += 1

    checks["pinned_inputs"] = CHECK_PASS if pin_failures == 0 else CHECK_FAIL

    # 2. Verify docs/index.html offline integrity (and determinism when anchored).
    explorer_rel = "docs/index.html"
    evaluated_any_read = True
    explorer_ok = False
    try:
        html_raw = strict_inputs.read_regular_file(
            resolved_root / explorer_rel,
            max_bytes=MAX_EXPLORER_HTML_BYTES,
            label=explorer_rel,
        )
    except strict_inputs.StrictInputError as exc:
        errors.append(f"{explorer_rel}: {_redact_host_paths(exc.reason, resolved_root)}")
        if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        if exc.kind in UNSAFE_FILE_KINDS:
            saw_unsafe_file_io = True
        checks["explorer_html_integrity"] = CHECK_FAIL
    else:
        html_errs: list[str] = []
        try:
            html_text = html_raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            html_errs.append(f"{explorer_rel}: invalid UTF-8 ({exc})")
        else:
            html_errs.extend(_audit_offline_html(html_text, explorer_rel))
        if anchored:
            try:
                expected_html = build_explorer.render_explorer_html().encode("utf-8")
            except (OSError, ValueError, KeyError, TypeError) as exc:
                html_errs.append(f"{explorer_rel}: render_explorer_html() failed: {exc}")
            else:
                if html_raw != expected_html:
                    html_errs.append(f"{explorer_rel}: does not match freshly rendered Explorer HTML")
        if html_errs:
            errors.extend(html_errs)
            checks["explorer_html_integrity"] = CHECK_FAIL
        else:
            explorer_ok = True
            checks["explorer_html_integrity"] = CHECK_PASS

    # 3. Full 7-schema bundle replay + default/explicit horizon disambiguation + adversarial rejections.
    replay_bundle_ok = False
    adversarial_passed = 0
    adversarial_total = 4
    det_safety_ok = False

    needed_fixtures = (
        "handoffs.json",
        "handoffs-with-dependencies.json",
        "handoffs-with-delayed-evidence.json",
    )
    if pin_failures == 0 and all(k in loaded_docs for k in needed_fixtures):
        base_doc, base_raw, base_sha = loaded_docs["handoffs.json"]
        dep_doc, dep_raw, dep_sha = loaded_docs["handoffs-with-dependencies.json"]
        del_doc, del_raw, del_sha = loaded_docs["handoffs-with-delayed-evidence.json"]

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dep_path = resolved_root / "handoffs-with-dependencies.json"
            base_path = resolved_root / "handoffs.json"
            del_path = resolved_root / "handoffs-with-delayed-evidence.json"

            sa_rep = queue_lifecycle.run_strict_audit_file(
                dep_path, as_of=55, compare_from=46, expected_sha256=dep_sha
            )
            ql_rep = queue_lifecycle.analyze_document(
                dep_doc,
                input_name="handoffs-with-dependencies.json",
                input_sha256=dep_sha,
                input_bytes=len(dep_raw),
                horizon=None,
                include_latency_sweep=True,
            )
            rd_rep = review_decision.build_review_decision(
                dep_doc,
                queue_sha256=dep_sha,
                job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                as_of=55,
            )
            rt_rep = review_triage.simulate_review_triage(
                dep_doc,
                shifts=[("shift-01", 55, 75)],
                review_minutes_per_item=10,
                policy=review_triage.POLICY_ROOT_CAUSE_FIRST,
                include_policy_comparison=True,
                input_name="handoffs-with-dependencies.json",
                input_sha256=dep_sha,
                input_bytes=len(dep_raw),
            )
            cmp_rep = review_triage.compare_handoff_documents(
                base_doc,
                dep_doc,
                baseline_name="handoffs.json",
                candidate_name="handoffs-with-dependencies.json",
                baseline_sha256=base_sha,
                candidate_sha256=dep_sha,
                baseline_bytes=len(base_raw),
                candidate_bytes=len(dep_raw),
            )
            env_rep = staffing_envelope.sweep_document(
                dep_doc,
                shift_starts=[55],
                shift_durations=[20, 30],
                review_minutes=[10],
                receipt_deltas=[0],
                sla_max_wait=20,
                policies=review_triage.POLICIES,
                input_name="handoffs-with-dependencies.json",
                input_sha256=dep_sha,
                input_bytes=len(dep_raw),
            )
            ins_rep = _build_local_inspector_receipt_for_check(
                dep_doc,
                raw=dep_raw,
                source_name="handoffs-with-dependencies.json",
                compare_from=46,
                as_of=55,
            )

            bundle_paths: list[Path] = []
            for fname, obj in (
                ("01-strict-audit.json", sa_rep),
                ("02-queue-lifecycle.json", ql_rep),
                ("03-review-decision.json", rd_rep),
                ("04-review-triage.json", rt_rep),
                ("05-lifecycle-comparison.json", cmp_rep),
                ("06-staffing-envelope.json", env_rep),
                ("07-local-inspector.json", ins_rep),
            ):
                p = tmp / fname
                p.write_bytes(canonical_json_bytes(obj))
                bundle_paths.append(p)

            vb1 = verify_bundle(
                artifact_paths=bundle_paths,
                handoffs_path=dep_path,
                baseline_path=base_path,
                candidate_path=dep_path,
                expect_handoffs_sha256=dep_sha,
                replay=True,
                check_generator_sha256=True,
                explorer_html_path=(resolved_root / explorer_rel) if explorer_ok else None,
                check_explorer_determinism=anchored and explorer_ok,
                repo_root=resolved_root,
            )
            vb2 = verify_bundle(
                artifact_paths=bundle_paths,
                handoffs_path=dep_path,
                baseline_path=base_path,
                candidate_path=dep_path,
                expect_handoffs_sha256=dep_sha,
                replay=True,
                check_generator_sha256=True,
                explorer_html_path=(resolved_root / explorer_rel) if explorer_ok else None,
                check_explorer_determinism=anchored and explorer_ok,
                repo_root=resolved_root,
            )

            # Also verify queue-lifecycle/1 default horizon=None (sweep_horizon=102 > 42) vs explicit horizon=42.
            del_def = queue_lifecycle.analyze_document(
                del_doc,
                input_name="handoffs-with-delayed-evidence.json",
                input_sha256=del_sha,
                input_bytes=len(del_raw),
                horizon=None,
                include_latency_sweep=True,
            )
            del_exp = queue_lifecycle.analyze_document(
                del_doc,
                input_name="handoffs-with-delayed-evidence.json",
                input_sha256=del_sha,
                input_bytes=len(del_raw),
                horizon=42,
                include_latency_sweep=True,
            )
            p_del_def = tmp / "delayed-default.json"
            p_del_exp = tmp / "delayed-explicit.json"
            p_del_def.write_bytes(canonical_json_bytes(del_def))
            p_del_exp.write_bytes(canonical_json_bytes(del_exp))
            vb_del = verify_bundle(
                artifact_paths=[p_del_def, p_del_exp],
                handoffs_path=del_path,
                replay=True,
                check_generator_sha256=True,
                repo_root=resolved_root,
            )

            bundle_errs: list[str] = []
            if not vb1["valid"]:
                bundle_errs.append(f"7-schema bundle verification failed: {'; '.join(vb1['errors'][:3])}")
            if not vb_del["valid"]:
                bundle_errs.append(f"delayed horizon disambiguation failed: {'; '.join(vb_del['errors'][:3])}")
            if bundle_errs:
                errors.extend(bundle_errs)
                checks["seven_schema_bundle_replay"] = CHECK_FAIL
            else:
                replay_bundle_ok = True
                checks["seven_schema_bundle_replay"] = CHECK_PASS

            # Built-in adversarial checks (all 4 must be rejected).
            adv_errs: list[str] = []

            # Adv 1: tampered untriaged_persistent_count
            adv1 = copy.deepcopy(rt_rep)
            adv1["summary"]["untriaged_persistent_count"] += 1
            p_adv1 = tmp / "adv-tamper.json"
            p_adv1.write_bytes(canonical_json_bytes(adv1))
            r_adv1 = verify_bundle(artifact_paths=[p_adv1], repo_root=resolved_root)
            if not r_adv1["valid"] and r_adv1["checks"]["internal_conservation"] == CHECK_FAIL:
                adversarial_passed += 1
            else:
                adv_errs.append("adversarial check 1 failed: tampered triage count was not rejected")

            # Adv 2: mixed-source lineage mismatch
            base_ql = queue_lifecycle.analyze_document(
                base_doc,
                input_name="handoffs.json",
                input_sha256=base_sha,
                input_bytes=len(base_raw),
                include_latency_sweep=False,
            )
            p_adv2 = tmp / "adv-mixed.json"
            p_adv2.write_bytes(canonical_json_bytes(base_ql))
            r_adv2 = verify_bundle(
                artifact_paths=[bundle_paths[1], p_adv2], repo_root=resolved_root
            )
            if not r_adv2["valid"] and r_adv2["checks"]["lineage_consistency"] == CHECK_FAIL:
                adversarial_passed += 1
            else:
                adv_errs.append("adversarial check 2 failed: mixed-source lineage was not rejected")

            # Adv 3: flipped fail-closed flag + forbidden privacy key
            adv3 = copy.deepcopy(ql_rep)
            adv3["controls_flight"] = True
            adv3["notes"] = [{"lat": 0}]
            p_adv3 = tmp / "adv-flag-priv.json"
            p_adv3.write_bytes(canonical_json_bytes(adv3))
            r_adv3 = verify_bundle(artifact_paths=[p_adv3], repo_root=resolved_root)
            if (
                not r_adv3["valid"]
                and r_adv3["checks"]["schema_and_fail_closed"] == CHECK_FAIL
                and r_adv3["checks"]["hygiene_and_privacy"] == CHECK_FAIL
            ):
                adversarial_passed += 1
            else:
                adv_errs.append("adversarial check 3 failed: flag/privacy tamper was not rejected")

            # Adv 4: staffing-envelope > MAX_GRID_CELLS work cap
            adv4 = copy.deepcopy(env_rep)
            adv4["parameters"]["shift_starts"] = list(range(0, 200))
            adv4["parameters"]["shift_durations"] = [10, 20, 30]
            adv4["parameters"]["grid_cell_count"] = 2400
            p_adv4 = tmp / "adv-dos.json"
            p_adv4.write_bytes(canonical_json_bytes(adv4))
            r_adv4 = verify_bundle(
                artifact_paths=[p_adv4],
                handoffs_path=dep_path,
                replay=True,
                repo_root=resolved_root,
            )
            if (
                not r_adv4["valid"]
                and r_adv4["checks"]["schema_and_fail_closed"] == CHECK_FAIL
                and r_adv4["checks"]["deterministic_replay"] == CHECK_FAIL
            ):
                adversarial_passed += 1
            else:
                adv_errs.append("adversarial check 4 failed: oversized staffing grid was not blocked")

            if adv_errs:
                errors.extend(adv_errs)
                checks["adversarial_rejections"] = CHECK_FAIL
            else:
                checks["adversarial_rejections"] = CHECK_PASS

            # Determinism & safety verification on verify_bundle output.
            ds_errs: list[str] = []
            b1 = canonical_json_bytes(vb1)
            b2 = canonical_json_bytes(vb2)
            if b1 != b2:
                ds_errs.append("verify_bundle output is non-deterministic")
            if _contains_float(vb1):
                ds_errs.append("verify_bundle output contains a float")
            if cli_hygiene.find_host_path_leak(b1.decode("utf-8")) is not None:
                ds_errs.append("verify_bundle output leaked a host path")
            for flag, expected in FAIL_CLOSED_FLAGS.items():
                if vb1.get(flag) is not expected:
                    ds_errs.append(f"verify_bundle output violated fail-closed flag {flag!r}")
            if vb1.get("authorizes") != [] or vb1.get("bg_gates_status") != "BG-001..015 UNRESOLVED":
                ds_errs.append("verify_bundle output violated non-authorization boundary")
            if ds_errs:
                errors.extend(ds_errs)
                checks["determinism_and_safety"] = CHECK_FAIL
            else:
                det_safety_ok = True
                checks["determinism_and_safety"] = CHECK_PASS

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

    unsafe_io = bool(saw_unsafe_file_io or saw_symlink_parent)
    redacted_errors = [_redact_host_paths(msg, resolved_root) for msg in errors]
    bounded_errors, truncated = _dedupe_and_bound_errors(redacted_errors)
    valid = (
        not unsafe_io
        and len(bounded_errors) == 0
        and all(checks[k] == CHECK_PASS for k in SELF_CHECK_KEYS)
    )

    return {
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "checks": checks,
        "error_count": len(bounded_errors),
        "errors": bounded_errors,
        "errors_truncated": truncated,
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
        "schema": SCHEMA_CHECK,
        "summary": {
            "adversarial_passed_count": adversarial_passed,
            "adversarial_total_count": adversarial_total,
            "determinism_and_safety_ok": det_safety_ok,
            "explorer_html_verified": explorer_ok,
            "pin_count": len(PINNED_CHECK_FILES),
            "pin_failure_count": pin_failures,
            "pin_verified_count": pins_verified,
            "seven_schema_bundle_verified": replay_bundle_ok,
            "supported_schema_count": len(SUPPORTED_ARTIFACT_SCHEMAS),
        },
        "unsafe_io": unsafe_io,
        "valid": valid,
        **FAIL_CLOSED_FLAGS,
    }


def _emit_verify_summary(report: dict[str, Any]) -> None:
    status = "OK" if report["valid"] else ("UNSAFE_IO" if report["unsafe_io"] else "FAIL")
    stream = sys.stdout if report["valid"] else sys.stderr
    s = report["summary"]
    c = report["checks"]
    print(
        f"{status}: artifact-bundle-verify | artifacts={s['verified_artifact_count']}/{s['artifact_count']} "
        f"| lineage={c['lineage_consistency']} | conservation={c['internal_conservation']} "
        f"| replay={c['deterministic_replay']} | explorer={c['explorer_html']}",
        file=stream,
    )
    for err in report["errors"]:
        print(f"- {err}", file=sys.stderr)


def _emit_check_summary(report: dict[str, Any]) -> None:
    status = "OK" if report["valid"] else ("UNSAFE_IO" if report["unsafe_io"] else "FAIL")
    stream = sys.stdout if report["valid"] else sys.stderr
    s = report["summary"]
    c = report["checks"]
    print(
        f"{status}: artifact-bundle-verify check | pins={s['pin_verified_count']}/{s['pin_count']} "
        f"| schemas={s['supported_schema_count']} | bundle_replay={c['seven_schema_bundle_replay']} "
        f"| adversarial={s['adversarial_passed_count']}/{s['adversarial_total_count']} "
        f"| explorer={c['explorer_html_integrity']}",
        file=stream,
    )
    for err in report["errors"]:
        print(f"- {err}", file=sys.stderr)


def _cmd_verify(args: argparse.Namespace) -> int:
    repo_root: Path | None = None
    try:
        repo_root = _resolve_repo_root(args.repo_root)
        max_out_bytes = _validate_max_output_bytes(args.max_output_bytes)
        if not args.artifacts or len(args.artifacts) > MAX_ARTIFACTS:
            raise UsageError(
                f"artifact count must be between 1 and {MAX_ARTIFACTS}, got {len(args.artifacts)}"
            )
        if args.expect_handoffs_sha256 is not None and not _is_sha256(
            args.expect_handoffs_sha256
        ):
            raise UsageError(
                "--expect-handoffs-sha256 must be a 64-character lowercase hex digest"
            )
        if args.check_explorer_determinism and args.explorer_html is None:
            raise UsageError("--check-explorer-determinism requires --explorer-html")
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2

    if args.out is not None:
        try:
            safe_outputs.preflight_exclusive_target(
                args.out, label="artifact bundle verify report"
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}",
                file=sys.stderr,
            )
            return 2

    try:
        report = verify_bundle(
            artifact_paths=args.artifacts,
            handoffs_path=args.handoffs,
            baseline_path=args.baseline,
            candidate_path=args.candidate,
            expect_handoffs_sha256=args.expect_handoffs_sha256,
            replay=bool(args.replay),
            check_generator_sha256=bool(args.check_generator_sha256),
            explorer_html_path=args.explorer_html,
            check_explorer_determinism=bool(args.check_explorer_determinism),
            repo_root=repo_root,
        )
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2

    payload = canonical_json_bytes(report)
    try:
        _check_output_byte_limit(
            payload, max_bytes=max_out_bytes, label="artifact bundle verify report"
        )
    except OutputLimitError as exc:
        print(
            f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}",
            file=sys.stderr,
        )
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_exclusive_new_bytes(
                args.out,
                payload,
                max_bytes=max_out_bytes,
                label="artifact bundle verify report",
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
        _emit_verify_summary(report)

    if report["valid"]:
        return 0
    return 2 if report["unsafe_io"] else 1


def _cmd_check(args: argparse.Namespace) -> int:
    repo_root: Path | None = None
    try:
        repo_root = _resolve_repo_root(args.repo_root)
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2

    if args.out is not None:
        try:
            safe_outputs.preflight_atomic_target(
                args.out,
                label="artifact bundle verify check report",
                create_parents=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}",
                file=sys.stderr,
            )
            return 2

    try:
        report = evaluate_check(repo_root)
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2

    payload = canonical_json_bytes(report)
    try:
        _check_output_byte_limit(
            payload,
            max_bytes=MAX_CHECK_OUTPUT_BYTES,
            label="artifact bundle verify check report",
        )
    except OutputLimitError as exc:
        print(
            f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}",
            file=sys.stderr,
        )
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_atomic_bytes(
                args.out,
                payload,
                max_bytes=MAX_CHECK_OUTPUT_BYTES,
                label="artifact bundle verify check report",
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
        _emit_check_summary(report)

    if report["valid"]:
        return 0
    return 2 if report["unsafe_io"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = cli_hygiene.RedactingArgumentParser(description=__doc__, redact_roots=(REPO_ROOT,))
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser(
        "verify",
        help="Verify one or more synthetic analytical artifacts for provenance, conservation, lineage, and optional replay.",
    )
    p_verify.add_argument(
        "artifacts",
        nargs="+",
        metavar="ARTIFACT",
        help=f"1..{MAX_ARTIFACTS} analytical report JSON files to verify.",
    )
    p_verify.add_argument(
        "--handoffs",
        default=None,
        help="Primary synthetic-aerial-handoffs/1 JSON file for lineage/replay verification.",
    )
    p_verify.add_argument(
        "--baseline",
        default=None,
        help="Baseline synthetic-aerial-handoffs/1 JSON file for lifecycle-comparison/1 verification.",
    )
    p_verify.add_argument(
        "--candidate",
        default=None,
        help="Candidate synthetic-aerial-handoffs/1 JSON file for lifecycle-comparison/1 verification.",
    )
    p_verify.add_argument(
        "--expect-handoffs-sha256",
        default=None,
        help="Expected lowercase 64-hex SHA-256 digest for the bundle's primary handoffs file.",
    )
    p_verify.add_argument(
        "--replay",
        action="store_true",
        help="Re-run unmodified Python analytical engines and assert canonical byte-exact parity.",
    )
    p_verify.add_argument(
        "--check-generator-sha256",
        action="store_true",
        help="Verify each artifact's generator.sha256 against the allowlisted script under --repo-root.",
    )
    p_verify.add_argument(
        "--explorer-html",
        default=None,
        help="Optional offline Explorer HTML path (e.g. docs/index.html) to audit.",
    )
    p_verify.add_argument(
        "--check-explorer-determinism",
        action="store_true",
        help="Verify --explorer-html matches freshly rendered build_explorer.py output byte-for-byte.",
    )
    p_verify.add_argument(
        "--repo-root",
        default=None,
        help="Repository root directory (default: directory containing artifact_bundle_verify.py).",
    )
    p_verify.add_argument(
        "--max-output-bytes",
        type=int,
        default=DEFAULT_MAX_OUTPUT_BYTES,
        help=f"Maximum serialized JSON output size in bytes (1..{HARD_MAX_OUTPUT_BYTES}; default: {DEFAULT_MAX_OUTPUT_BYTES}).",
    )
    p_verify.add_argument(
        "--out",
        default=None,
        help="Optional new regular file path to write canonical JSON report (refuses existing files/symlinks).",
    )
    p_verify.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON report to stdout instead of concise text summary.",
    )
    p_verify.set_defaults(func=_cmd_verify)

    p_check = sub.add_parser(
        "check",
        help="Run self-verification across pinned fixtures, all 7 schemas, replay parity, adversarial rejections, and Explorer HTML.",
    )
    p_check.add_argument(
        "--repo-root",
        default=None,
        help="Repository root directory (default: directory containing artifact_bundle_verify.py).",
    )
    p_check.add_argument(
        "--out",
        default=None,
        help="Optional path to atomically write deterministic JSON check report.",
    )
    p_check.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON check report to stdout instead of concise text summary.",
    )
    p_check.set_defaults(func=_cmd_check)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

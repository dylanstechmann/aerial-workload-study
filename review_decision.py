"""Record a synthetic simulation-only review decision for one queued aerial job.

This module reads caller-supplied JSON files only. A decision is bookkeeping:
it never resolves a human gate, never authorizes physical operation, and never
converts an unconfirmed survey (for example one with skipped points) into a
confirmed one.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

import audit
from oce_evidence import read_json_file


DECISION_SCHEMA = "synthetic-aerial-review-decision/1"
MAX_QUEUE_BYTES = 16_384
MAX_DECISION_BYTES = 16_384
DECISIONS = ("acknowledged_in_simulation", "deferred")
REVIEWER = "synthetic_simulation_only"

_SHA256 = re.compile(r"[0-9a-f]{64}")

NOTICE = (
    "Synthetic simulation-only review-decision bookkeeping. It never resolves a "
    "human gate, never authorizes physical operation, and never converts an "
    "unconfirmed survey into a confirmed one; human review remains required."
)


def _digest(value, field):
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{field} must be a lowercase SHA-256 digest")
    return value


def _find_job(audits, job_id):
    matches = []
    for report in audits:
        for job in report["jobs"]:
            if job["job_id"] == job_id:
                matches.append((report, job))
    if not matches:
        raise ValueError(f"unknown queue job: {job_id}")
    if len(matches) > 1:
        raise ValueError(f"queue job appears in multiple scenarios: {job_id}")
    return matches[0]


def build_review_decision(queue, *, queue_sha256, job_id, decision, as_of):
    """Validate a synthetic-aerial-handoffs/1 queue and build one decision receipt.

    ``evidence_recorded`` copies the audit.py snapshot value for the job at the
    requested minute: it stays false for unconfirmed records (including
    skipped-point surveys emitted with evidence_recorded=false) and is null when
    no handoff is visible yet. A simulated decision never changes that value.
    """
    if decision not in DECISIONS:
        raise ValueError(f"decision must be one of: {', '.join(DECISIONS)}")
    digest = _digest(queue_sha256, "queue_sha256")
    clean_job_id = audit.identifier(job_id, "job_id")
    clean_as_of = audit.minute(as_of, "as_of")
    audits = audit.audit_document(queue, as_of=clean_as_of)
    report, job = _find_job(audits, clean_job_id)
    return {
        "schema": DECISION_SCHEMA,
        "job_id": clean_job_id,
        "scenario_id": report["scenario"],
        "queue_sha256": digest,
        "decision": decision,
        "as_of_minute": clean_as_of,
        "reviewer": REVIEWER,
        "evidence_recorded": job["evidence_recorded"],
        "status": job["status"],
        "in_review_queue": clean_job_id in report["review_queue"],
        "human_review_still_required": True,
        "physical_operation_authorized": False,
        "resolves_human_gate": False,
        "synthetic": True,
        "notice": NOTICE,
    }


def _write_new_json_file(path, payload_obj, *, label, maximum):
    """Write deterministic sorted JSON to a new regular non-symlink path only."""
    encoded = (
        json.dumps(payload_obj, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    if len(encoded) > maximum:
        raise ValueError(f"{label} exceeds the {maximum}-byte output limit")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise ValueError(f"{label} path is not accessible") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular non-symlink file")
        raise ValueError(f"{label} already exists")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(path, flags, 0o644)
    except FileExistsError as exc:
        raise ValueError(f"{label} already exists") from exc
    except OSError as exc:
        raise ValueError(f"{label} could not be created safely") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(f"{label} must be a regular file")
        view = memoryview(encoded)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise ValueError(f"{label} write made no progress")
            view = view[written:]
    finally:
        os.close(descriptor)
    return encoded


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--queue", type=Path, required=True,
        help="synthetic-aerial-handoffs/1 queue document JSON",
    )
    parser.add_argument(
        "--job-id", required=True,
        help="anonymous job ID present in exactly one queue scenario",
    )
    parser.add_argument(
        "--decision", choices=DECISIONS, required=True,
        help="simulated review decision; never resolves the human gate",
    )
    parser.add_argument(
        "--as-of", type=int, required=True, metavar="MINUTE",
        help="relative minute for the audit.py snapshot that mirrors evidence state",
    )
    parser.add_argument(
        "--out", type=Path, required=True,
        help="write the decision receipt to a new file",
    )
    args = parser.parse_args(argv)
    try:
        queue, payload = read_json_file(args.queue, "handoff queue", MAX_QUEUE_BYTES)
        document = build_review_decision(
            queue,
            queue_sha256=hashlib.sha256(payload).hexdigest(),
            job_id=args.job_id,
            decision=args.decision,
            as_of=args.as_of,
        )
        _write_new_json_file(
            args.out, document, label="review decision output", maximum=MAX_DECISION_BYTES,
        )
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(document, indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

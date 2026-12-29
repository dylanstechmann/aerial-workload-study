#!/usr/bin/env python3
"""Additive unified repository integrity, 83-file pin, Python 3.9 AST, and hygiene auditor.

Pure Python standard library (Python 3.9-3.13 compatible). Verifies the entire
repository offline without mutating any file or reading sibling repositories:

1. **Frozen 83-file registry (82 immutable files + ``strict_inputs.py``):**
   Reads every pinned module, fixture, settlement artifact, vendored settlement
   base pin, ``examples/PROVENANCE.md``, self-hashed preflight generator,
   canonical preflight receipt, and ``strict_inputs.py`` via
   :mod:`strict_inputs` (regular non-symlink files, no symlinked parents,
   bounded bytes) and verifies exact byte count and SHA-256 digest.
2. **Complete JSON inventory (65/65 JSON files):**
   Walks the repository without following symlinks and verifies that the set of
   ``.json`` files on disk matches the 65 registered immutable JSON files
   exactly (catching both missing fixtures and stray unpinned JSON artifacts).
3. **Python 3.9 AST & API portability:**
   Parses every ``.py`` file once via :func:`repo_ast_ratchets.parse_python39_ast`
   (``ast.parse(..., feature_version=(3, 9))`` catching ``SyntaxError`` and
   Python 3.9/3.10 NUL-byte ``ValueError``) and walks the cached AST to catch
   Python 3.10+ runtime hazards (runtime ``X | Y`` in ``isinstance``/``issubclass``,
   un-future-annotated ``X | Y`` type unions, ``zip(..., strict=...)``,
   ``bisect*(..., key=...)``, ``datetime.UTC``, ``tomllib``,
   ``itertools.pairwise``/``batched``, 3.10+ ``typing`` symbols,
   ``os.process_cpu_count``, ``sys.monitoring``).
4. **Fail-closed hygiene & privacy:**
   Verifies zero host workspace path leaks across JSON, Markdown, HTML, YAML,
   and unpinned runtime Python files; verifies ``docs/index.html`` offline CSP,
   zero external URLs/network primitives, and all 8 fail-closed boundary badges;
   verifies zero forbidden coordinate/GPS/PII keys across all 65 JSON files;
   and enforces permanent static AST ratchets (via :mod:`repo_ast_ratchets`)
   guaranteeing zero cross-module private ``_`` accesses across unpinned
   non-test Python files, zero ``node -e`` / ``--eval`` subprocess invocations
   across all ``.py`` files, zero raw ``argparse.ArgumentParser``
   instantiations, subclassing (static ``class`` or 3-argument ``type()``),
   ``getattr(argparse, "ArgumentParser")`` lookups, or
   ``add_subparsers(parser_class=argparse.ArgumentParser)`` calls across all
   unpinned non-test Python files (including ``cli_hygiene.py``, where only
   subclassing ``argparse.ArgumentParser`` is exempt), and zero direct
   ``dedupe_and_bound_errors*`` calls outside ``cli_hygiene.py``.
5. **Unified CLI gate execution (``check`` subcommand):**
   Executes all 20 deterministic repository check gates (3 preflights, 5
   settlement contribution checks, 2 dispatch-audit checks,
   ``build_explorer.py --check``, ``queue_lifecycle.py check``,
   ``review_triage.py check``, ``staffing_envelope.py check``,
   ``artifact_bundle_verify.py check``, ``artifact_bundle_export.py check``,
   ``artifact_bundle_diff.py check``, ``artifact_bundle_series.py check``,
   ``explorer_report_verify.py check``, and ``stress_fuzz_harness.py check``)
   and records deterministic pass/fail statuses.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site use, or closure of any ``BG-001..015`` human gate.

Usage:
    python3 -B repo_integrity_audit.py static-check
    python3 -B repo_integrity_audit.py check
    python3 -B repo_integrity_audit.py static-check --json --out /tmp/integrity.json
"""

from __future__ import annotations

import argparse
import ast
import hashlib
from html.parser import HTMLParser
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
from typing import Any, Sequence

import cli_hygiene
import repo_ast_ratchets
import safe_outputs
import strict_inputs

SCHEMA = "synthetic-aerial-repo-integrity/1"
GENERATOR_NAME = "repo_integrity_audit.py"
GENERATOR_VERSION = "1"
MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR

CHECK_PASS = "pass"
CHECK_FAIL = "fail"
CHECK_NOT_EVALUATED = "not_evaluated"

STATIC_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "immutable_pins",
    "json_inventory_complete",
    "python39_ast_portability",
    "hygiene_and_privacy",
)
FULL_CHECK_KEYS: tuple[str, ...] = STATIC_CHECK_KEYS + ("cli_gates",)

MAX_ERRORS = 50
MAX_ERROR_CHARS = 400
MAX_ERROR_TEXT_BYTES = 24 * 1024
MAX_REPORT_BYTES = 262_144
MAX_HTML_BYTES = 1_048_576
CLI_GATE_TIMEOUT_SECONDS = 60

FAIL_CLOSED_FLAGS: dict[str, bool] = dict(cli_hygiene.FAIL_CLOSED_FLAGS)

NOTES: tuple[str, ...] = (
    "additive offline repository integrity audit; leaves all 82 immutable files and strict_inputs.py byte-identical",
    "verifies exact byte count and SHA-256 across 82 immutable files plus strict_inputs.py (83 frozen files, 65/65 JSONs)",
    "enforces Python 3.9 AST and runtime stdlib/typing portability across all repository .py files",
    "synthetic offline bookkeeping only; no physical, flight, robot, site, or gate authorization",
    "BG-001..015 remain UNRESOLVED; human review remains required",
)

HOST_WORKSPACE_MARKER = "/" + "workspace/"
ALLOWED_HTML_URLS = frozenset({"http://www.w3.org/2000/svg"})
FORBIDDEN_HTML_SCRIPT_RE = re.compile(
    r"\b(?:fetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b|@import\b",
    re.IGNORECASE,
)
_CSS_PROTO_REL_URL_RE = re.compile(r"url\s*\(\s*['\"]?\s*//", re.IGNORECASE)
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
FORBIDDEN_PRIVACY_KEYS = cli_hygiene.FORBIDDEN_PRIVACY_KEYS
SKIP_DIR_NAMES = frozenset({".git"})
SCANNED_HYGIENE_EXTENSIONS = frozenset({".json", ".md", ".html", ".yml", ".yaml"})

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
    }
)

PY310_PLUS_MODULES = repo_ast_ratchets.PY310_PLUS_MODULES
PY310_PLUS_TYPING_NAMES = repo_ast_ratchets.PY310_PLUS_TYPING_NAMES
PY310_PLUS_ITERTOOLS_NAMES = repo_ast_ratchets.PY310_PLUS_ITERTOOLS_NAMES
PY310_PLUS_DATETIME_NAMES = repo_ast_ratchets.PY310_PLUS_DATETIME_NAMES
PY310_PLUS_OS_NAMES = repo_ast_ratchets.PY310_PLUS_OS_NAMES
PY310_PLUS_SYS_NAMES = repo_ast_ratchets.PY310_PLUS_SYS_NAMES
PY310_PLUS_CONTEXTLIB_NAMES = repo_ast_ratchets.PY310_PLUS_CONTEXTLIB_NAMES
PY310_PLUS_INSPECT_NAMES = repo_ast_ratchets.PY310_PLUS_INSPECT_NAMES
PY310_PLUS_BUILTINS = repo_ast_ratchets.PY310_PLUS_BUILTINS
PY310_PLUS_METHOD_NAMES = repo_ast_ratchets.PY310_PLUS_METHOD_NAMES
DATACLASS_310_KWARGS = repo_ast_ratchets.DATACLASS_310_KWARGS
BISECT_FUNCS = repo_ast_ratchets.BISECT_FUNCS

CLI_GATES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("settlement-preflight", "settlement_preflight.py", ("check",)),
    ("settlement-preflight-coverage", "settlement_preflight_coverage.py", ("check",)),
    ("evidence-preflight", "evidence_preflight.py", ("check",)),
    ("settlement-003-contribution", "settlement_operations_contribution.py", ("check",)),
    ("settlement-004-contribution", "settlement_004_contribution.py", ("check",)),
    ("settlement-005-contribution", "settlement_005_contribution.py", ("check",)),
    ("settlement-006-contribution", "settlement_006_contribution.py", ("check",)),
    ("settlement-007-contribution", "settlement_007_contribution.py", ("check",)),
    ("settlement-006-dispatch-audit", "settlement_006_dispatch_audit.py", ("check",)),
    ("settlement-007-dispatch-audit", "settlement_007_dispatch_audit.py", ("check",)),
    ("offline-explorer", "build_explorer.py", ("--check",)),
    ("queue-lifecycle", "queue_lifecycle.py", ("check",)),
    ("review-triage", "review_triage.py", ("check",)),
    ("staffing-envelope", "staffing_envelope.py", ("check",)),
    ("artifact-bundle-verify", "artifact_bundle_verify.py", ("check",)),
    ("artifact-bundle-export", "artifact_bundle_export.py", ("check",)),
    ("artifact-bundle-diff", "artifact_bundle_diff.py", ("check",)),
    ("artifact-bundle-series", "artifact_bundle_series.py", ("check",)),
    ("explorer-report-verify", "explorer_report_verify.py", ("check",)),
    ("stress-fuzz-harness", "stress_fuzz_harness.py", ("check",)),
)

# Authoritative 83-file frozen baseline:
# 82 immutable files (65/65 JSON files, 16 pinned/self-hashed Python modules,
# examples/PROVENANCE.md) + strict_inputs.py.
FROZEN_FILES: dict[str, tuple[int, str, str]] = {
    # pinned_non_settlement_modules (4)
    "audit.py": (
        12753,
        "1215291d59246ae0bd3174f878d97637408393121060479019415fe87e947225",
        "pinned_non_settlement_modules",
    ),
    "batch_domain_rollup.py": (
        25733,
        "0ef4aef4a57f4595574a909572ae11377c13d2ca4a80c3b1197867c266806ae9",
        "pinned_non_settlement_modules",
    ),
    "domain_survey_evidence.py": (
        42522,
        "5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6",
        "pinned_non_settlement_modules",
    ),
    "review_decision.py": (
        6169,
        "eb3f316595886d786b7194241051a8cd7715a79fbc4ef2a0ac4d15abed6967a5",
        "pinned_non_settlement_modules",
    ),
    # pinned_non_settlement_fixtures (12)
    "handoffs.json": (
        1171,
        "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d",
        "pinned_non_settlement_fixtures",
    ),
    "examples/survey-evidence.json": (
        856,
        "e75cb33acd935201ad55d92549a81b07e7c70f14111c198fe1cb1ad7e2efe973",
        "pinned_non_settlement_fixtures",
    ),
    "examples/gap-cluster-survey-evidence.json": (
        899,
        "8e1a7d93c2b33570716592b3aa51d5b6cccce7fc74b455b79cebf658b1e4e0d9",
        "pinned_non_settlement_fixtures",
    ),
    "examples/gap-cluster-survey-coverage.json": (
        599,
        "ae0b659645cc84030d68ba22775e138fb060412c4b024171b0a2c0a7c6fba6bb",
        "pinned_non_settlement_fixtures",
    ),
    "examples/gap-spread-survey-evidence.json": (
        897,
        "cd92b0bed37caa34e2c9cd0034b44c1769cd50543ff6b0cc993d1f7dad9a9761",
        "pinned_non_settlement_fixtures",
    ),
    "examples/gap-spread-survey-coverage.json": (
        598,
        "b7634960e11e7c29a4115c3234378e21ca481f3a2551734032075a3b322494d2",
        "pinned_non_settlement_fixtures",
    ),
    "examples/oce-humanoid-work-packages.json": (
        3332,
        "b4b8119c8b09d721f995f27025eee2ca2bbf50a1204f0baa592670a067976c9c",
        "pinned_non_settlement_fixtures",
    ),
    "examples/habitat-orbital-resource-exploration.json": (
        1127,
        "7001ff9f27f4195609051be97bf1a4c47a552ed291078ccbe31480b85b832bdc",
        "pinned_non_settlement_fixtures",
    ),
    "examples/farm-gap-survey-evidence.json": (
        913,
        "0134ab87d1b94af3bc8bea17ec35553b22109ea71d2fba404b421cc04d6ef140",
        "pinned_non_settlement_fixtures",
    ),
    "examples/farm-gap-survey-coverage.json": (
        594,
        "3a174f6f03de6bc2136bc0c5303ddb0f687f6806afbe74a9af5f1df014228971",
        "pinned_non_settlement_fixtures",
    ),
    "examples/agriculture-yard-target.json": (
        642,
        "c3bff86b683f883b976bb1c0162c052504aae85e3ce036b5e9ddc1384518cffc",
        "pinned_non_settlement_fixtures",
    ),
    "examples/multi-job-retrieval-handoffs.json": (
        1313,
        "984340cd386754326bc0af14088ee6b63c0e3182a5402a29ec9f19735d24c017",
        "pinned_non_settlement_fixtures",
    ),
    # pinned_settlement_modules (9)
    "settlement_contribution.py": (
        61130,
        "09b098cc8518ba190680c0e4bdb04a67234897c7b490f652ce4800ddbb5c3d1e",
        "pinned_settlement_modules",
    ),
    "settlement_multisite.py": (
        73828,
        "303ac60cfe14b04afacfc4b64c71e3cc3211de03e90dfaeb768a9eb817891f23",
        "pinned_settlement_modules",
    ),
    "settlement_operations.py": (
        43666,
        "fb45a5010c0db2917913efa9fc7dfab8d63b81b9a0612ff7718751b9122ec402",
        "pinned_settlement_modules",
    ),
    "settlement_004_contract.py": (
        47100,
        "79caca0e4e5c874382bf08ba822a8ce6b73cd934e2cd99ef1244705afa416a47",
        "pinned_settlement_modules",
    ),
    "settlement_004_contribution.py": (
        20754,
        "30fc3b129be255bb782f263320dd3f0a8aa8f392dd494a8ae89e2d37136c5b4c",
        "pinned_settlement_modules",
    ),
    "settlement_005_contract.py": (
        66976,
        "e7835fac2ac0c7d4af753f0c92c229546ca0ee2c5e6a015a1b4ac8db3dfd5607",
        "pinned_settlement_modules",
    ),
    "settlement_005_contribution.py": (
        26748,
        "66a15abd312f1ab321663847b332a94c8c0936c554136d7b026ba2338edf4426",
        "pinned_settlement_modules",
    ),
    "settlement_006_contract.py": (
        96957,
        "334ecabac318a5b1de02e80c9c0de48862f680bea3ca8269428d02e5cadc6aca",
        "pinned_settlement_modules",
    ),
    "settlement_007_contract.py": (
        107744,
        "90c3245a41067833281c309ffb885be0e30c7be7a5256885f92b5f444c2f511e",
        "pinned_settlement_modules",
    ),
    # pinned_settlement_artifacts (18)
    "examples/settlement-001/scenario.json": (
        6432,
        "7f0afd3e4553a3ba2560fba8256aba6ba68c4c8fb0c75b495e51cb2317f73e00",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-001/contribution.json": (
        7408,
        "a3739f8d3668e39cf8e2f393772cc5158e0959f2aee1b7cd921ddefd9734af5b",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-001/dispatch-queue.json": (
        7805,
        "4921d8288b16ae00f3d3b68cfe94158573b10838fa140218f2b364fd8fee143f",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-002/scenario.json": (
        9129,
        "6ea84242c01b3dfdb44ce62723e6de99651c0ccab531f7f120cfd0ea1b35e9ea",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-002/contribution.json": (
        30857,
        "4897a48c44a1628d604bf675bd65a240abd220a4dddd601334ced1e8346f1a53",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-002/site-feasibility.json": (
        17300,
        "abc54cd94d8ac7a4650d36f6ba5ac9232e4e6da6aa5e9415da2a46d23ba24564",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-003/scenario.json": (
        11221,
        "c5ec0463af9f6ed752ff8cb39713ca837bd8c80b98f7d0114fa46f3c4c8219c6",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-003/operations-contribution.json": (
        5844,
        "46054e2c522d5de3b36be9dd0c79d4b57f05eaf1b03b0609a283d9344ff68fc0",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-004/scenario.json": (
        12094,
        "a6294aebab8d506ac3039c3cfb3256060952581cf8ce54d9908264246b12846b",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-004/operations-contribution.json": (
        7812,
        "e004e9b1691886388ec6041529b1477431f138e0c19027dd83bf147490d27205",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-005/scenario.json": (
        15581,
        "0be359efe13d7fd471f9e825d8a384507638dda0080895e984ff94ad61611217",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-005/operations-contribution.json": (
        11498,
        "73fe1949bd1e4ccb5e4c871b4a68e727ff6b8c2371bb831e8cee92d29d7040e6",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-006/scenario.json": (
        16069,
        "ede4fbba0218b1fc2a05c4cf329e0730f952c81094161a45395d13ed16e92ff8",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-006/operations-contribution.json": (
        12541,
        "87ebf5fe6fb2c2653b0ab4121c4950a9546a009f976e479ff5339ebc49fb74d0",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-006/multisite-storm-workshop-dispatch-audit.json": (
        21337,
        "d8b8784aeaaaf5347a1f45b18fd5177910f7464daa51575d3eb2f62f0d1b5f6a",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-007/scenario.json": (
        16908,
        "c116fd948ed6bd31aa4b4f4145330ab20ae06b77cb656273a021050c145ab475",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-007/operations-contribution.json": (
        13085,
        "4c3c00ae133e7ec7b0f5ca4d651b405ddf9bf944f275a392b245f6c7edff3703",
        "pinned_settlement_artifacts",
    ),
    "examples/settlement-007/multiday-recovery-and-16orbit-leo-audit.json": (
        43824,
        "f4b799e715b43a8cdef79fc6171737552a27a78e4d913bdef33d8757844ae4d9",
        "pinned_settlement_artifacts",
    ),
    # vendored_settlement_base_pins (13)
    "examples/settlement-003/allocation/allocation.json": (
        292932,
        "03122bf6e83c49f1d98fe61b181196f859a70617f59e6a5668a1f9b4c1a41fac",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-004/allocation/allocation.json": (
        475173,
        "2ac77b6595e4fc3edaa0bf9a10736ccd14cf9977479bf31e48377c2fe329f90f",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-004/deep-space-ship-ledgers-v2.json": (
        49884,
        "a454387f3a9640b0a123eab80d4943db8b4a233a339245838b4953b2645945d9",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-004/contributions/open-perfusion-rig.json": (
        9265,
        "a50b03113959c6033e813b6f4c171716190829548a0f278ee26f8c3a8d589580",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-004/contributions/organoid-oxygen-lab.json": (
        9350,
        "3147d836a0aef432347e1a23a6fd1fa7e875bb5560171696b8260488e21d0b86",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-004/contributions/organoid-phenotyping.json": (
        12791,
        "62a76184b31ba1552f7a9b09fca99365114577cd5f29a495c0cb818317b7790b",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-004/contributions/regen-benchmark-kit.json": (
        6399,
        "8d6a4569e6ba2920aae448b6cbd07e8c84f9631263a8b33e09bd08d21ec0b65a",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-004/contributions/senescence-module-score.json": (
        9854,
        "7d3cf133718dfc19dda35f8263be750958628f06ab9c3105079653fe4c693a24",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-004/contributions/senolytic-likeness-screen.json": (
        6702,
        "1d221852f696529d7c8e3921076be5a00437751c6ef661a691899627f6306139",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-005/allocation/allocation.json": (
        1468270,
        "9fb0aadcd290c60f155ef4da096dcb9b797b63fb6bf743c3ead6e6d26f18d178",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-006/allocation/allocation.json": (
        1592555,
        "c0ba3a89a0501267e5c3a54ebf138d2a6adfd78c59292f9a857c6e4ace77c7c9",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-006/habitat-bus-closure-study.json": (
        35029,
        "56b808f8bb82fdecefa9cb1d95e271379a0da8b214777a9e7b1ae2253742a9a6",
        "vendored_settlement_base_pins",
    ),
    "examples/settlement-006/deep-space-radiator-o2-closure.json": (
        110129,
        "b1bf34a7712a2a0507f8b34c53a48408ff60173cffa70f97eca0225ade607fa6",
        "vendored_settlement_base_pins",
    ),
    # receipt_pinned_non_settlement_fixtures (6)
    "aerial-oce-evidence.json": (
        627,
        "8ea6bcf6110d4ee9418a167efd01ead1d01f31b27a3fb680433a690a8d09a534",
        "receipt_pinned_non_settlement_fixtures",
    ),
    "handoffs-with-delayed-evidence.json": (
        548,
        "dc8e505d005725c7ddb6a4aedea5fdfdb04650a876580dd3e8a79dc81a58cc1f",
        "receipt_pinned_non_settlement_fixtures",
    ),
    "handoffs-with-dependencies.json": (
        1396,
        "50ed314379b1ce787c0c10567b3db11e644680f010f51c0ee3f446d7c7203184",
        "receipt_pinned_non_settlement_fixtures",
    ),
    "handoffs.schema.json": (
        2774,
        "c2d867c9344348008c110e79883ad7be61998034d6103f306420b2902183196f",
        "receipt_pinned_non_settlement_fixtures",
    ),
    "oce-result-fixture.json": (
        1636,
        "6f5bdfba23cf2d93a9848b24aa03fd9cffbfc9f5beb2ea30511f89ac1093b5f3",
        "receipt_pinned_non_settlement_fixtures",
    ),
    "oce-result-survey-fixture.json": (
        3033,
        "1e48e23adb84a29d703658dade711d4d1b33b068f502cd69f26f22b1a74f0d4f",
        "receipt_pinned_non_settlement_fixtures",
    ),
    # provenance_manifest (1)
    "examples/PROVENANCE.md": (
        13162,
        "774d1723db37bb5259f1533c0a968c08b453e62084d551c187cdb50210868179",
        "provenance_manifest",
    ),
    # self_hashed_preflight_generators (3)
    "settlement_preflight.py": (
        40045,
        "422132be815d986744ccec40128220d8d340dc680eafe1e67c8471b6e673abce",
        "self_hashed_preflight_generators",
    ),
    "settlement_preflight_coverage.py": (
        68290,
        "6b9494ca390779599a6db84f575e34cea5ad223f54c86236a500ff1591baf872",
        "self_hashed_preflight_generators",
    ),
    "evidence_preflight.py": (
        109194,
        "f233e9dbd3a8f461cd83f39e1f037d5f88a634fd994b5d98f90ba20fbbe95293",
        "self_hashed_preflight_generators",
    ),
    # canonical_preflight_receipts (16)
    "examples/settlement-preflight/settlement-004.json": (
        2314,
        "fbfa8e78de5fb103947cb640e829aaa91c0982f09a44e52c2fb828203ac9a95f",
        "canonical_preflight_receipts",
    ),
    "examples/settlement-preflight/settlement-005.json": (
        2315,
        "efb679675ec056bcb0bebf4a9ff53b702687b0709d4b1fb0d2832abe9cfd1382",
        "canonical_preflight_receipts",
    ),
    "examples/settlement-preflight/settlement-006.json": (
        2315,
        "4699e465b17d7dc37523e42351ef3261d821de91cfd9d249e4f91e222bc00863",
        "canonical_preflight_receipts",
    ),
    "examples/settlement-preflight/settlement-007.json": (
        2318,
        "817cdf9c6f2d2e928ae70dfb99e596a457d09a51afceb156f6bc95428fd06d1b",
        "canonical_preflight_receipts",
    ),
    "examples/settlement-preflight-coverage/settlement-001-contribution.json": (
        2964,
        "95dadec43eabb91ca128b3bbd31afff005afbce26b380feac3ccb05e9cb78f35",
        "canonical_preflight_receipts",
    ),
    "examples/settlement-preflight-coverage/settlement-001-dispatch-queue.json": (
        2968,
        "5cf74a09fb521ff73865d795d53e09f4e293c86832e9f2cac39cd98525ba35dc",
        "canonical_preflight_receipts",
    ),
    "examples/settlement-preflight-coverage/settlement-002-contribution.json": (
        2963,
        "5fd687f8b3d282ac3a57aa1101d78fad1990bc7e6d3103c6dfdf2d7284db4fb3",
        "canonical_preflight_receipts",
    ),
    "examples/settlement-preflight-coverage/settlement-002-site-feasibility.json": (
        2971,
        "457ca9a6d49fdca483889c6fbe3c5ab4076fb5b968908110cdc8a86ed15a8f35",
        "canonical_preflight_receipts",
    ),
    "examples/settlement-preflight-coverage/settlement-003-operations-contribution.json": (
        2986,
        "eaea7329bf808d2d96026a19ae77b9227de5d62ea03a193f730206701e63ca39",
        "canonical_preflight_receipts",
    ),
    "examples/settlement-preflight-coverage/settlement-006-dispatch-audit.json": (
        2997,
        "a18460fb88ad54272160fe591dc6d751c098d77c1a5efe07cf8d9da63b5b6dc4",
        "canonical_preflight_receipts",
    ),
    "examples/settlement-preflight-coverage/settlement-007-dispatch-audit.json": (
        3000,
        "ca8b519b6b691da96ba673540ec07e805e392a192331476e956117cffb478c84",
        "canonical_preflight_receipts",
    ),
    "examples/evidence-preflight/domain-gap-rollup.json": (
        6501,
        "e2e1bb29342234c885f877b2b0301c1efa61fa9a9e11514d8a790eeff09ae61e",
        "canonical_preflight_receipts",
    ),
    "examples/evidence-preflight/handoffs-audit.json": (
        3879,
        "b6db2278d51fdab5ebb64483cac71f5e834796b2c40075eb0d5648a56f98c2c7",
        "canonical_preflight_receipts",
    ),
    "examples/evidence-preflight/oce-survey-provenance.json": (
        3200,
        "6bdb80f7734d22a5b77cd623adc85e81e5d51c70a163e7fce778948804ca8ab2",
        "canonical_preflight_receipts",
    ),
    "examples/evidence-preflight/provenance-manifest.json": (
        2476,
        "9c0030de69db3bb365d5daa28662661029e2c08828d85e545ef2247d5d65ae45",
        "canonical_preflight_receipts",
    ),
    "examples/evidence-preflight/sensitivity-sweep-parity.json": (
        3103,
        "86ea86a447dfdf3319d2f32202dd294888818b11952ace141c46182bc8017743",
        "canonical_preflight_receipts",
    ),
    # strict_inputs_module (1)
    "strict_inputs.py": (
        13417,
        "7780b011f8460e061713d4443e33f6dc0a02b6d5da0fda3199723d5f27797a4e",
        "strict_inputs_module",
    ),
}

REGISTERED_JSON_PATHS: frozenset[str] = frozenset(
    path for path in FROZEN_FILES if path.endswith(".json")
)
IMMUTABLE_FILE_PATHS: frozenset[str] = frozenset(
    path for path, (_, _, category) in FROZEN_FILES.items() if category != "strict_inputs_module"
)

_URL_RE = re.compile(r"(?:https?|wss?|ftp)://[^\s\"'<>)]+", re.IGNORECASE)


class UsageError(ValueError):
    """Raised when CLI arguments or ``--repo-root`` are invalid."""


def _find_host_path_leak(text: str) -> str | None:
    return cli_hygiene.find_host_path_leak(text)


def _redact_host_paths(text: str, repo_root: Path | None = None) -> str:
    return cli_hygiene.redact_host_paths(text, repo_root, REPO_ROOT)


def _redact_cli_error(text: Any, repo_root: Path | None = None) -> str:
    return cli_hygiene.redact_cli_text(text, extra_roots=(repo_root, REPO_ROOT))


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
                    if not tok_l:
                        continue
                    if tok_l in ALLOWED_HTML_URLS:
                        continue
                    if tok_l.startswith(_EXTERNAL_SCHEME_PREFIXES):
                        self.findings.append(
                            f"{self.rel_path}: forbidden external URL in <{tag_l} {name_l}>"
                        )
                        break

        if tag_l == "meta" and attr_map.get("http-equiv", "").strip().lower() == "content-security-policy":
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
    """Audit offline HTML explorer for real strict CSP, zero external URLs/APIs, and badges."""
    auditor = _OfflineHtmlAuditor(rel_path)
    auditor.feed(html_text)
    auditor.close()
    findings = list(auditor.findings)

    if not auditor.csp_contents:
        findings.append(f"{rel_path}: missing <meta http-equiv=\"Content-Security-Policy\"> tag")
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
                    if (
                        src == "*"
                        or src.startswith(("http:", "https:", "ws:", "wss:", "ftp:", "//"))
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
        findings.append(
            f"{rel_path}: unexpected external URLs: {', '.join(sorted(urls)[:5])}"
        )
    for badge in REQUIRED_HTML_BADGES:
        if badge not in html_text:
            findings.append(f"{rel_path}: missing fail-closed badge {badge!r}")
    return findings


def _resolve_repo_root(value: Path | str | None) -> Path:
    return cli_hygiene.resolve_repo_root(value, default_root=REPO_ROOT, error_cls=UsageError)


def _finalize_errors(
    errors: Sequence[str], resolved_root: Path | None
) -> tuple[list[str], bool]:
    return cli_hygiene.finalize_redacted_errors(
        errors,
        extra_roots=(resolved_root, REPO_ROOT),
        limit=MAX_ERRORS,
        max_chars=MAX_ERROR_CHARS,
        max_text_bytes=MAX_ERROR_TEXT_BYTES,
    )


def _walk_repo(
    repo_root: Path,
) -> tuple[list[str], list[str], list[str], list[str], list[str]]:
    """Walk ``repo_root`` without following symlinks, collecting relative POSIX paths.

    Returns ``(regular_files, symlink_files, symlink_dirs, non_regular_files, suspicious_dirs)``.
    Only skips a real non-symlink top-level ``.git`` entry and regular ``.pyc`` files
    inside a real non-symlink ``__pycache__`` directory.
    """
    regular_files: list[str] = []
    symlink_files: list[str] = []
    symlink_dirs: list[str] = []
    non_regular_files: list[str] = []
    suspicious_dirs: list[str] = []

    stack: list[tuple[Path, str, bool]] = [(repo_root, "", False)]
    while stack:
        current_dir, prefix, in_pycache = stack.pop()
        try:
            entries = sorted(os.scandir(current_dir), key=lambda e: e.name)
        except OSError as exc:
            non_regular_files.append(f"{prefix or '.'}: unreadable directory ({exc.strerror or exc})")
            continue
        subdirs: list[tuple[Path, str, bool]] = []
        for entry in entries:
            name = entry.name
            rel = f"{prefix}/{name}" if prefix else name
            try:
                st = os.lstat(entry.path)
            except OSError as exc:
                non_regular_files.append(f"{rel}: lstat failed ({exc.strerror or exc})")
                continue
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                try:
                    target_is_dir = os.path.isdir(entry.path)
                except OSError:
                    target_is_dir = False
                if target_is_dir:
                    symlink_dirs.append(rel)
                else:
                    symlink_files.append(rel)
            elif stat.S_ISDIR(mode):
                if prefix == "" and name in SKIP_DIR_NAMES:
                    continue
                if name.lower().endswith((".json", ".py")):
                    suspicious_dirs.append(rel)
                subdirs.append((Path(entry.path), rel, name == "__pycache__"))
            elif stat.S_ISREG(mode):
                if prefix == "" and name in SKIP_DIR_NAMES:
                    continue
                if in_pycache and name.endswith(".pyc"):
                    continue
                regular_files.append(rel)
            else:
                non_regular_files.append(rel)
        for sub in reversed(subdirs):
            stack.append(sub)
    regular_files.sort()
    symlink_files.sort()
    symlink_dirs.sort()
    non_regular_files.sort()
    suspicious_dirs.sort()
    return regular_files, symlink_files, symlink_dirs, non_regular_files, suspicious_dirs


def _is_test_py(rel_path: str) -> bool:
    return repo_ast_ratchets.is_test_py(rel_path)


def _collect_local_modules(py_files: Sequence[str]) -> frozenset[str]:
    return repo_ast_ratchets.collect_local_modules(py_files)


parse_python39_ast = repo_ast_ratchets.parse_python39_ast
audit_python39_ast_tree = repo_ast_ratchets.audit_python39_ast_tree
audit_python39_ast_source = repo_ast_ratchets.audit_python39_ast_source
audit_cross_module_private_imports_tree = repo_ast_ratchets.audit_cross_module_private_imports_tree
audit_cross_module_private_imports_source = (
    repo_ast_ratchets.audit_cross_module_private_imports_source
)
audit_no_node_eval_calls_tree = repo_ast_ratchets.audit_no_node_eval_calls_tree
audit_no_node_eval_calls_source = repo_ast_ratchets.audit_no_node_eval_calls_source
audit_cli_hygiene_ast_tree = repo_ast_ratchets.audit_cli_hygiene_ast_tree
audit_cli_hygiene_ast_source = repo_ast_ratchets.audit_cli_hygiene_ast_source


def _extract_walk_error_path(entry: str) -> str | None:
    """Return the path prefix before a ``_walk_repo`` error sentinel, if matched."""
    for sentinel in (": unreadable directory (", ": lstat failed ("):
        if sentinel in entry:
            return entry.split(sentinel, 1)[0]
    return None


def _scan_repo_python_files(
    resolved_root: Path,
    *,
    include_tests_and_frozen: bool,
    include_symbol: bool,
) -> tuple[list[tuple[str, str]], list[dict[str, Any]]]:
    """Walk ``resolved_root`` and read regular ``.py`` files, failing closed on I/O hazards."""
    (
        regular_files,
        symlink_files,
        symlink_dirs,
        non_regular_files,
        suspicious_dirs,
    ) = _walk_repo(resolved_root)

    def _entry(rel_file: str, line: int, kind: str, message: str) -> dict[str, Any]:
        item: dict[str, Any] = {
            "file": rel_file,
            "line": line,
            "kind": kind,
            "message": message,
        }
        if include_symbol:
            item["symbol"] = ""
        return item

    def _should_check_py(rel_path: str) -> bool:
        if not rel_path.lower().endswith(".py"):
            return False
        if include_tests_and_frozen:
            return True
        return rel_path not in FROZEN_FILES and not _is_test_py(rel_path)

    violations: list[dict[str, Any]] = []
    for rel_dir in symlink_dirs:
        violations.append(
            _entry(
                rel_dir,
                0,
                "unsafe_io",
                f"{rel_dir}: symlinked directory inside repository",
            )
        )
    for rel_path in symlink_files:
        if _should_check_py(rel_path):
            violations.append(
                _entry(
                    rel_path,
                    0,
                    "unsafe_io",
                    f"{rel_path}: symlinked Python file inside repository",
                )
            )
    for rel_path in non_regular_files:
        walk_err_path = _extract_walk_error_path(rel_path)
        if walk_err_path is not None:
            violations.append(
                _entry(
                    walk_err_path,
                    0,
                    "unsafe_io",
                    _redact_host_paths(rel_path, resolved_root),
                )
            )
        elif _should_check_py(rel_path):
            violations.append(
                _entry(
                    rel_path,
                    0,
                    "unsafe_io",
                    f"{rel_path}: non-regular Python entry inside repository",
                )
            )
    for rel_dir in suspicious_dirs:
        if _should_check_py(rel_dir):
            violations.append(
                _entry(
                    rel_dir,
                    0,
                    "unsafe_io",
                    f"{rel_dir}: directory has .py suffix",
                )
            )

    sources: list[tuple[str, str]] = []
    py_files = [p for p in regular_files if p.lower().endswith(".py")]
    for rel_path in sorted(py_files):
        if not include_tests_and_frozen and (
            rel_path in FROZEN_FILES or _is_test_py(rel_path)
        ):
            continue
        try:
            raw = strict_inputs.read_regular_file(
                resolved_root / rel_path,
                max_bytes=strict_inputs.MAX_PIN_BYTES,
                label=rel_path,
            )
        except strict_inputs.StrictInputError as exc:
            violations.append(
                _entry(
                    rel_path,
                    0,
                    "unsafe_io",
                    f"{rel_path}: {_redact_host_paths(exc.reason, resolved_root)}",
                )
            )
            continue
        try:
            source = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            violations.append(
                _entry(
                    rel_path,
                    0,
                    "decode_error",
                    f"{rel_path}: invalid UTF-8 ({exc})",
                )
            )
            continue
        sources.append((rel_path, source))
    return sources, violations


def _audit_cross_module_private_imports_from_cache(
    py_files: Sequence[str],
    py_text_cache: dict[str, str],
    py_ast_cache: dict[str, ast.Module] | None = None,
) -> list[dict[str, Any]]:
    local_modules = _collect_local_modules(py_files)
    violations: list[dict[str, Any]] = []
    for rel_path in sorted(py_files):
        if rel_path in FROZEN_FILES or _is_test_py(rel_path):
            continue
        if py_ast_cache is not None:
            tree = py_ast_cache.get(rel_path)
            if tree is None:
                continue
            violations.extend(
                audit_cross_module_private_imports_tree(tree, rel_path, local_modules)
            )
        else:
            source = py_text_cache.get(rel_path)
            if source is None:
                continue
            violations.extend(
                audit_cross_module_private_imports_source(source, rel_path, local_modules)
            )
    violations.sort(
        key=lambda item: (
            item["file"],
            item["line"],
            item["target_module"],
            item["symbol"],
            item["kind"],
        )
    )
    return violations


def audit_cross_module_private_imports(repo_root: Path) -> list[dict[str, Any]]:
    """Scan all unpinned non-test ``.py`` files under ``repo_root`` for private cross-module accesses."""
    resolved_root = _resolve_repo_root(repo_root)
    regular_files, *_ = _walk_repo(resolved_root)
    py_files = [p for p in regular_files if p.lower().endswith(".py")]
    py_text_cache: dict[str, str] = {}
    for rel_path in py_files:
        if rel_path in FROZEN_FILES or _is_test_py(rel_path):
            continue
        try:
            raw = strict_inputs.read_regular_file(
                resolved_root / rel_path,
                max_bytes=strict_inputs.MAX_PIN_BYTES,
                label=rel_path,
            )
            py_text_cache[rel_path] = raw.decode("utf-8")
        except (strict_inputs.StrictInputError, UnicodeDecodeError):
            continue
    return _audit_cross_module_private_imports_from_cache(py_files, py_text_cache)


def _audit_no_node_eval_calls_from_cache(
    py_files: Sequence[str],
    py_text_cache: dict[str, str],
    py_ast_cache: dict[str, ast.Module] | None = None,
) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    for rel_path in sorted(py_files):
        if py_ast_cache is not None:
            tree = py_ast_cache.get(rel_path)
            if tree is None:
                continue
            violations.extend(audit_no_node_eval_calls_tree(tree, rel_path))
        else:
            source = py_text_cache.get(rel_path)
            if source is None:
                continue
            violations.extend(audit_no_node_eval_calls_source(source, rel_path))
    violations.sort(key=lambda item: (item["file"], item["line"], item["kind"]))
    return violations


def audit_no_node_eval_calls(repo_root: Path) -> list[dict[str, Any]]:
    """Scan all ``.py`` files under ``repo_root`` (including ``tests/``) for ``node -e``/``-p``."""
    resolved_root = _resolve_repo_root(repo_root)
    sources, violations = _scan_repo_python_files(
        resolved_root,
        include_tests_and_frozen=True,
        include_symbol=False,
    )
    for rel_path, source in sources:
        violations.extend(
            audit_no_node_eval_calls_source(source, rel_path, report_syntax_error=True)
        )
    violations.sort(key=lambda item: (item["file"], item["line"], item["kind"]))
    return violations


def _audit_cli_hygiene_ast_from_cache(
    py_files: Sequence[str],
    py_text_cache: dict[str, str],
    py_ast_cache: dict[str, ast.Module] | None = None,
) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    for rel_path in sorted(py_files):
        if rel_path in FROZEN_FILES or _is_test_py(rel_path):
            continue
        if py_ast_cache is not None:
            tree = py_ast_cache.get(rel_path)
            if tree is None:
                continue
            violations.extend(audit_cli_hygiene_ast_tree(tree, rel_path))
        else:
            source = py_text_cache.get(rel_path)
            if source is None:
                continue
            violations.extend(audit_cli_hygiene_ast_source(source, rel_path))
    violations.sort(
        key=lambda item: (item["file"], item["line"], item["kind"], item["symbol"])
    )
    return violations


def audit_cli_hygiene_ast(repo_root: Path) -> list[dict[str, Any]]:
    """Scan all unpinned non-test ``.py`` files under ``repo_root`` for CLI hygiene violations."""
    resolved_root = _resolve_repo_root(repo_root)
    sources, violations = _scan_repo_python_files(
        resolved_root,
        include_tests_and_frozen=False,
        include_symbol=True,
    )
    for rel_path, source in sources:
        violations.extend(
            audit_cli_hygiene_ast_source(source, rel_path, report_syntax_error=True)
        )
    violations.sort(
        key=lambda item: (item["file"], item["line"], item["kind"], item["symbol"])
    )
    return violations


def _find_privacy_keys(obj: Any, rel_path: str, hits: list[str], prefix: str = "") -> None:
    for ptr in cli_hygiene.find_forbidden_privacy_keys(obj, max_hits=MAX_ERRORS):
        key_path = f"{prefix}{ptr}" if prefix else ptr
        hits.append(f"{rel_path}: forbidden privacy/coordinate key {key_path!r}")


def _generator_sha256() -> str | None:
    digest, _ = cli_hygiene.generator_sha256_with_kind(
        Path(__file__).resolve(), label=GENERATOR_NAME
    )
    return digest


def _run_cli_gates(repo_root: Path, errors: list[str]) -> tuple[list[dict[str, Any]], bool, bool]:
    """Execute all 20 repository CLI check gates and return (results, all_passed, unsafe_io)."""
    results: list[dict[str, Any]] = []
    all_passed = True
    unsafe_io = False

    for gate_name, script_rel, gate_args in CLI_GATES:
        script_path = repo_root / script_rel
        try:
            strict_inputs.read_regular_file(
                script_path, max_bytes=strict_inputs.MAX_PIN_BYTES, label=script_rel
            )
        except strict_inputs.StrictInputError as exc:
            errors.append(
                f"cli gate {gate_name} ({script_rel}): {_redact_host_paths(exc.reason, repo_root)}"
            )
            results.append({"gate": gate_name, "passed": False, "returncode": 2, "script": script_rel})
            all_passed = False
            if exc.kind in UNSAFE_READ_KINDS:
                unsafe_io = True
            continue

        cmd = [sys.executable, "-B", str(script_path), *gate_args]
        try:
            proc = subprocess.run(
                cmd,
                cwd=repo_root,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=CLI_GATE_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            errors.append(
                f"cli gate {gate_name} ({script_rel}) timed out after {CLI_GATE_TIMEOUT_SECONDS}s"
            )
            results.append({"gate": gate_name, "passed": False, "returncode": 124, "script": script_rel})
            all_passed = False
            continue
        except OSError as exc:
            errors.append(
                f"cli gate {gate_name} ({script_rel}) failed to launch: "
                f"{_redact_host_paths(str(exc.strerror or exc), repo_root)}"
            )
            results.append({"gate": gate_name, "passed": False, "returncode": 2, "script": script_rel})
            all_passed = False
            continue

        passed = proc.returncode == 0
        results.append(
            {
                "gate": gate_name,
                "passed": passed,
                "returncode": proc.returncode,
                "script": script_rel,
            }
        )
        if not passed:
            all_passed = False
            combined_output = (proc.stderr or "").strip() or (proc.stdout or "").strip()
            snippet = combined_output.splitlines()
            first_line = snippet[0] if snippet else f"exit code {proc.returncode}"
            first_line = _redact_host_paths(first_line, repo_root)
            errors.append(f"cli gate {gate_name} failed (rc={proc.returncode}): {first_line}")

    return results, all_passed, unsafe_io


def evaluate(repo_root: Path | str | None = None, *, run_cli_gates: bool = False) -> dict[str, Any]:
    """Run deterministic repository integrity audit and return a fail-closed report object."""
    resolved_root = _resolve_repo_root(repo_root)
    anchored = resolved_root == REPO_ROOT.resolve()
    scope = "full" if run_cli_gates else "static"
    check_keys = FULL_CHECK_KEYS if run_cli_gates else STATIC_CHECK_KEYS
    checks: dict[str, str] = {key: CHECK_NOT_EVALUATED for key in check_keys}

    errors: list[str] = []
    unsafe_io = False
    saw_unsafe_file_io = False
    saw_symlink_parent = False
    evaluated_any_read = False

    gen_sha = _generator_sha256()
    if gen_sha is None:
        saw_unsafe_file_io = True
        unsafe_io = True
        errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 1. Walk repository without following symlinks.
    regular_files, symlink_files, symlink_dirs, non_regular_files, suspicious_dirs = _walk_repo(
        resolved_root
    )
    if symlink_dirs:
        saw_symlink_parent = True
        unsafe_io = True
        for rel in symlink_dirs:
            errors.append(f"symlinked directory inside repository: {rel}")
    if symlink_files:
        saw_unsafe_file_io = True
        unsafe_io = True
        for rel in symlink_files:
            errors.append(f"symlinked file inside repository: {rel}")
    if non_regular_files:
        saw_unsafe_file_io = True
        unsafe_io = True
        for rel in non_regular_files:
            errors.append(f"non-regular entry inside repository: {rel}")

    # 2. Verify all 83 frozen files (82 immutable + strict_inputs.py).
    frozen_raw_cache: dict[str, bytes] = {}
    category_expected: dict[str, int] = {}
    category_verified: dict[str, int] = {}
    frozen_verified = 0
    immutable_verified = 0
    frozen_failures = 0

    for rel_path in sorted(FROZEN_FILES):
        expected_bytes, expected_sha, category = FROZEN_FILES[rel_path]
        category_expected[category] = category_expected.get(category, 0) + 1
        category_verified.setdefault(category, 0)
        evaluated_any_read = True
        try:
            raw = strict_inputs.read_regular_file(
                resolved_root / rel_path,
                max_bytes=strict_inputs.MAX_PIN_BYTES,
                label=rel_path,
            )
        except strict_inputs.StrictInputError as exc:
            frozen_failures += 1
            errors.append(f"frozen pin {rel_path}: {exc.reason}")
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                saw_symlink_parent = True
            if exc.kind in UNSAFE_READ_KINDS:
                saw_unsafe_file_io = True
                unsafe_io = True
            continue
        frozen_raw_cache[rel_path] = raw
        actual_bytes = len(raw)
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_bytes != expected_bytes or actual_sha != expected_sha:
            frozen_failures += 1
            errors.append(
                f"frozen pin drift in {rel_path}: expected {expected_bytes} bytes "
                f"({expected_sha[:12]}), got {actual_bytes} bytes ({actual_sha[:12]})"
            )
        else:
            frozen_verified += 1
            category_verified[category] += 1
            if category != "strict_inputs_module":
                immutable_verified += 1

    checks["immutable_pins"] = CHECK_PASS if frozen_failures == 0 else CHECK_FAIL

    # 3. Verify 65/65 JSON inventory completeness (case-insensitive, regular files only).
    regular_jsons = {p for p in regular_files if p.lower().endswith(".json")}
    bad_jsons = (
        {p for p in symlink_files if p.lower().endswith(".json")}
        | {p for p in non_regular_files if p.lower().endswith(".json")}
        | {p for p in suspicious_dirs if p.lower().endswith(".json")}
    )
    discovered_jsons = regular_jsons | bad_jsons
    missing_jsons = sorted(REGISTERED_JSON_PATHS - regular_jsons)
    extra_jsons = sorted(discovered_jsons - REGISTERED_JSON_PATHS)
    for rel in missing_jsons:
        if rel in bad_jsons:
            errors.append(f"registered JSON fixture is not a regular file: {rel}")
        else:
            errors.append(f"missing registered JSON fixture: {rel}")
    for rel in extra_jsons:
        errors.append(f"uncatalogued JSON file in repository: {rel}")
    checks["json_inventory_complete"] = (
        CHECK_PASS if not missing_jsons and not extra_jsons else CHECK_FAIL
    )

    # 4. Python 3.9 AST & API portability audit across all .py files (single-pass AST parse).
    py_files = [p for p in regular_files if p.lower().endswith(".py")]
    ast_failures = 0
    for rel_dir in suspicious_dirs:
        if rel_dir.lower().endswith(".py"):
            ast_failures += 1
            errors.append(f"python source {rel_dir}: directory has .py suffix")
    py_text_cache: dict[str, str] = {}
    py_ast_cache: dict[str, ast.Module] = {}
    for rel_path in py_files:
        evaluated_any_read = True
        raw = frozen_raw_cache.get(rel_path)
        if raw is None:
            try:
                raw = strict_inputs.read_regular_file(
                    resolved_root / rel_path,
                    max_bytes=strict_inputs.MAX_PIN_BYTES,
                    label=rel_path,
                )
            except strict_inputs.StrictInputError as exc:
                ast_failures += 1
                errors.append(f"python source {rel_path}: {exc.reason}")
                if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                    saw_symlink_parent = True
                if exc.kind in UNSAFE_READ_KINDS:
                    saw_unsafe_file_io = True
                    unsafe_io = True
                continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            ast_failures += 1
            errors.append(f"python source {rel_path}: invalid UTF-8 ({exc})")
            continue
        py_text_cache[rel_path] = text
        tree, parse_err = parse_python39_ast(text, rel_path)
        if parse_err is not None or tree is None:
            assert parse_err is not None
            line_info = f":{parse_err['lineno']}" if parse_err["lineno"] else ""
            ast_failures += 1
            errors.append(
                f"{rel_path}{line_info}: Python 3.9 syntax error: {parse_err['msg']}"
            )
            continue
        py_ast_cache[rel_path] = tree
        findings = audit_python39_ast_tree(tree, rel_path)
        if findings:
            ast_failures += len(findings)
            errors.extend(findings)
    checks["python39_ast_portability"] = (
        CHECK_PASS if py_files and ast_failures == 0 else CHECK_FAIL
    )

    # 5. Hygiene & privacy audit (host paths, offline HTML explorer, JSON privacy keys).
    hygiene_failures = 0

    # 5a. Host workspace path scan across JSON/Markdown/HTML/YAML and unpinned runtime Python.
    explorer_rel = "docs/index.html"
    cached_html_text: str | None = None
    for rel_path in regular_files:
        ext = Path(rel_path).suffix.lower()
        check_host_path = ext in SCANNED_HYGIENE_EXTENSIONS or (
            ext == ".py" and rel_path not in FROZEN_FILES and not _is_test_py(rel_path)
        )
        if not check_host_path:
            continue
        evaluated_any_read = True
        raw: bytes | None = None
        if rel_path in py_text_cache:
            text = py_text_cache[rel_path]
        else:
            raw = frozen_raw_cache.get(rel_path)
            if raw is None:
                try:
                    raw = strict_inputs.read_regular_file(
                        resolved_root / rel_path,
                        max_bytes=strict_inputs.MAX_PIN_BYTES,
                        label=rel_path,
                    )
                except strict_inputs.StrictInputError as exc:
                    hygiene_failures += 1
                    errors.append(f"hygiene scan {rel_path}: {exc.reason}")
                    if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                        saw_symlink_parent = True
                    if exc.kind in UNSAFE_READ_KINDS:
                        saw_unsafe_file_io = True
                        unsafe_io = True
                    continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                hygiene_failures += 1
                errors.append(f"hygiene scan {rel_path}: invalid UTF-8 ({exc})")
                continue
            if rel_path == explorer_rel and len(raw) <= MAX_HTML_BYTES:
                cached_html_text = text
        leak_label = _find_host_path_leak(text)
        if leak_label is not None:
            hygiene_failures += 1
            errors.append(f"{leak_label} leaked into {rel_path}")

    # 5b. Offline HTML explorer (docs/index.html) CSP, URLs, and fail-closed badges.
    explorer_verified = False
    evaluated_any_read = True
    html_text = cached_html_text
    if html_text is None:
        try:
            html_raw = strict_inputs.read_regular_file(
                resolved_root / explorer_rel, max_bytes=MAX_HTML_BYTES, label=explorer_rel
            )
        except strict_inputs.StrictInputError as exc:
            hygiene_failures += 1
            errors.append(f"{explorer_rel}: {exc.reason}")
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                saw_symlink_parent = True
            if exc.kind in UNSAFE_READ_KINDS:
                saw_unsafe_file_io = True
                unsafe_io = True
        else:
            try:
                html_text = html_raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                hygiene_failures += 1
                errors.append(f"{explorer_rel}: invalid UTF-8 ({exc})")
    if html_text is not None:
        html_findings = _audit_offline_html(html_text, explorer_rel)
        if html_findings:
            hygiene_failures += len(html_findings)
            errors.extend(html_findings)
            explorer_verified = False
        else:
            explorer_verified = True

    # 5c. Privacy-key scan across all 65 JSON files.
    privacy_scanned_jsons = 0
    for rel_path in sorted(discovered_jsons):
        raw = frozen_raw_cache.get(rel_path)
        if raw is None:
            try:
                raw = strict_inputs.read_regular_file(
                    resolved_root / rel_path,
                    max_bytes=strict_inputs.MAX_PIN_BYTES,
                    label=rel_path,
                )
            except strict_inputs.StrictInputError as exc:
                hygiene_failures += 1
                errors.append(f"privacy scan {rel_path}: {exc.reason}")
                if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                    saw_symlink_parent = True
                if exc.kind in UNSAFE_READ_KINDS:
                    saw_unsafe_file_io = True
                    unsafe_io = True
                continue
        try:
            parsed = strict_inputs.parse_strict_json(
                raw, rel_path, max_bytes=strict_inputs.MAX_PIN_BYTES
            )
        except strict_inputs.StrictInputError as exc:
            hygiene_failures += 1
            errors.append(f"privacy scan {rel_path}: {exc.reason}")
            continue
        privacy_scanned_jsons += 1
        privacy_hits: list[str] = []
        _find_privacy_keys(parsed, rel_path, privacy_hits)
        if privacy_hits:
            hygiene_failures += len(privacy_hits)
            errors.extend(privacy_hits)

    # 5d. Permanent static AST ratchet: zero cross-module private '_' accesses
    # across all unpinned non-test Python files.
    private_import_violations = _audit_cross_module_private_imports_from_cache(
        py_files, py_text_cache, py_ast_cache=py_ast_cache
    )
    if private_import_violations:
        hygiene_failures += len(private_import_violations)
        errors.extend(item["message"] for item in private_import_violations)

    # 5e. Permanent static AST ratchets: zero `node -e`/`--eval` subprocess calls
    # across all `.py` files, and zero raw `argparse.ArgumentParser` or direct
    # `dedupe_and_bound_errors*` calls across unpinned non-test Python files.
    node_eval_violations = _audit_no_node_eval_calls_from_cache(
        py_files, py_text_cache, py_ast_cache=py_ast_cache
    )
    if node_eval_violations:
        hygiene_failures += len(node_eval_violations)
        errors.extend(item["message"] for item in node_eval_violations)

    cli_hygiene_violations = _audit_cli_hygiene_ast_from_cache(
        py_files, py_text_cache, py_ast_cache=py_ast_cache
    )
    raw_argparser_violations = [
        item for item in cli_hygiene_violations if item["kind"] == "raw_argparser"
    ]
    direct_dedupe_violations = [
        item for item in cli_hygiene_violations if item["kind"] == "direct_dedupe_error"
    ]
    if cli_hygiene_violations:
        hygiene_failures += len(cli_hygiene_violations)
        errors.extend(item["message"] for item in cli_hygiene_violations)

    checks["hygiene_and_privacy"] = CHECK_PASS if hygiene_failures == 0 else CHECK_FAIL

    # 6. Optional full CLI gate execution.
    gate_results: list[dict[str, Any]] = []
    if run_cli_gates:
        gate_results, gates_ok, gate_unsafe = _run_cli_gates(resolved_root, errors)
        if gate_unsafe:
            saw_unsafe_file_io = True
            unsafe_io = True
        checks["cli_gates"] = CHECK_PASS if gates_ok else CHECK_FAIL

    # Finalize strict I/O check states.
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

    bounded_errors, truncated = _finalize_errors(errors, resolved_root)
    valid = (
        not unsafe_io
        and len(bounded_errors) == 0
        and all(checks[key] == CHECK_PASS for key in check_keys)
    )

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "scope": scope,
        "generator": {
            "name": GENERATOR_NAME,
            "version": GENERATOR_VERSION,
            "sha256": gen_sha,
        },
        "python_version": platform.python_version(),
        "repo_root": {
            "marker": GENERATOR_NAME,
            "anchored": anchored,
        },
        "valid": valid,
        "unsafe_io": unsafe_io,
        "checks": checks,
        "error_count": len(bounded_errors),
        "errors_truncated": truncated,
        "errors": bounded_errors,
        "summary": {
            "frozen_file_count": len(FROZEN_FILES),
            "frozen_verified_count": frozen_verified,
            "frozen_failure_count": frozen_failures,
            "immutable_file_count": len(IMMUTABLE_FILE_PATHS),
            "immutable_verified_count": immutable_verified,
            "registered_json_count": len(REGISTERED_JSON_PATHS),
            "discovered_json_count": len(discovered_jsons),
            "privacy_scanned_json_count": privacy_scanned_jsons,
            "python_file_count": len(py_files),
            "python39_ast_violation_count": ast_failures,
            "cross_module_private_import_count": len(private_import_violations),
            "node_eval_violation_count": len(node_eval_violations),
            "raw_argparser_violation_count": len(raw_argparser_violations),
            "direct_dedupe_error_violation_count": len(direct_dedupe_violations),
            "cli_hygiene_ast_violation_count": len(cli_hygiene_violations),
            "hygiene_violation_count": hygiene_failures,
            "offline_explorer_verified": explorer_verified,
            "category_counts": {
                cat: {
                    "expected": category_expected[cat],
                    "verified": category_verified[cat],
                }
                for cat in sorted(category_expected)
            },
            "cli_gate_count": len(gate_results),
            "cli_gates_passed": sum(1 for item in gate_results if item["passed"]),
        },
        "cli_gates": gate_results,
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "authorizes": [],
        "notes": list(NOTES),
        **FAIL_CLOSED_FLAGS,
    }
    return report


def canonical_json_bytes(report: dict[str, Any]) -> bytes:
    """Serialize report to deterministic LF-terminated UTF-8 JSON with allow_nan=False."""
    return cli_hygiene.canonical_json_bytes(report)


def _emit_human_summary(report: dict[str, Any]) -> None:
    status = "OK" if report["valid"] else ("UNSAFE_IO" if report["unsafe_io"] else "FAIL")
    s = report["summary"]
    stream = sys.stdout if report["valid"] else sys.stderr
    parts = [
        f"{status}: scope={report['scope']}",
        f"immutable={s['immutable_verified_count']}/{s['immutable_file_count']}",
        f"frozen={s['frozen_verified_count']}/{s['frozen_file_count']}",
        f"jsons={s['discovered_json_count']}/{s['registered_json_count']}",
        f"py39_ast={s['python_file_count']} files ({s['python39_ast_violation_count']} violations)",
        f"private_imports={s['cross_module_private_import_count']}",
        f"node_eval={s['node_eval_violation_count']}",
        f"cli_hygiene={s['cli_hygiene_ast_violation_count']}",
        f"hygiene={s['hygiene_violation_count']} violations",
    ]
    if report["scope"] == "full":
        parts.append(f"cli_gates={s['cli_gates_passed']}/{s['cli_gate_count']}")
    print(" | ".join(parts), file=stream)
    for err in report["errors"]:
        print(f"- {_redact_cli_error(err)}", file=sys.stderr)
    if report.get("errors_truncated"):
        print(
            f"... (errors truncated to first {report['error_count']} entries)",
            file=sys.stderr,
        )


def _run_command(args: argparse.Namespace, *, run_cli_gates: bool) -> int:
    repo_root: Path | None = None
    try:
        repo_root = _resolve_repo_root(args.repo_root)
        if args.out is not None:
            try:
                safe_outputs.preflight_atomic_target(
                    args.out,
                    label="repo integrity report",
                    create_parents=True,
                )
            except (safe_outputs.SafeOutputError, OSError) as exc:
                print(
                    f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}",
                    file=sys.stderr,
                )
                return 2
        report = evaluate(repo_root, run_cli_gates=run_cli_gates)
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_cli_error(str(exc), repo_root)}", file=sys.stderr)
        return 2

    payload = canonical_json_bytes(report)
    try:
        cli_hygiene.check_output_byte_limit(
            payload, max_bytes=MAX_REPORT_BYTES, label="repo integrity report"
        )
    except ValueError as exc:
        print(
            f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}",
            file=sys.stderr,
        )
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_atomic_bytes(
                args.out,
                payload,
                max_bytes=MAX_REPORT_BYTES,
                label="repo integrity report",
                create_parents=True,
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}",
                file=sys.stderr,
            )
            return 2

    if args.json:
        sys.stdout.write(payload.decode("utf-8"))
    else:
        _emit_human_summary(report)

    if report["valid"]:
        return 0
    return 2 if report["unsafe_io"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = cli_hygiene.RedactingArgumentParser(description=__doc__, redact_roots=(REPO_ROOT,))
    sub = parser.add_subparsers(dest="command", required=True)

    for cmd_name, help_text, run_gates in (
        (
            "static-check",
            "Run fast static checks (83 frozen pins, 65/65 JSON inventory, Python 3.9 AST, hygiene/privacy).",
            False,
        ),
        (
            "check",
            "Run full repository audit (all 6 static checks plus all 20 CLI check gates).",
            True,
        ),
    ):
        sub_p = sub.add_parser(cmd_name, help=help_text)
        sub_p.add_argument(
            "--repo-root",
            default=None,
            help="Repository root to audit (default: directory containing repo_integrity_audit.py).",
        )
        sub_p.add_argument(
            "--out",
            default=None,
            help="Optional path to atomically write deterministic JSON report (relative to CWD).",
        )
        sub_p.add_argument(
            "--json",
            action="store_true",
            help="Emit deterministic JSON report to stdout instead of concise text summary.",
        )
        sub_p.set_defaults(func=lambda a, g=run_gates: _run_command(a, run_cli_gates=g))

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

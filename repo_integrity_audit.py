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
   Parses every ``.py`` file with ``ast.parse(..., feature_version=(3, 9))`` and
   walks the AST to catch Python 3.10+ runtime hazards (runtime ``X | Y`` in
   ``isinstance``/``issubclass``, un-future-annotated ``X | Y`` type unions,
   ``zip(..., strict=...)``, ``bisect*(..., key=...)``, ``datetime.UTC``,
   ``tomllib``, ``itertools.pairwise``/``batched``, 3.10+ ``typing`` symbols,
   ``os.process_cpu_count``, ``sys.monitoring``).
4. **Fail-closed hygiene & privacy:**
   Verifies zero host workspace path leaks across JSON, Markdown, HTML, YAML,
   and unpinned runtime Python files; verifies ``docs/index.html`` offline CSP,
   zero external URLs/network primitives, and all 8 fail-closed boundary badges;
   verifies zero forbidden coordinate/GPS/PII keys across all 64 non-schema
   JSON fixtures; and enforces permanent static AST ratchets guaranteeing zero
   cross-module private ``_`` accesses across unpinned non-test Python files,
   zero ``node -e`` / ``--eval`` subprocess invocations across all ``.py``
   files, zero raw ``argparse.ArgumentParser`` instantiations/subclasses
   outside ``cli_hygiene.py``, and zero direct ``dedupe_and_bound_errors*``
   calls outside ``cli_hygiene.py`` and untouched ``explorer_bundle_oracle.py``.
5. **Unified CLI gate execution (``check`` subcommand):**
   Executes all 19 deterministic repository check gates (3 preflights, 5
   settlement contribution checks, 2 dispatch-audit checks,
   ``build_explorer.py --check``, ``queue_lifecycle.py check``,
   ``review_triage.py check``, ``staffing_envelope.py check``,
   ``artifact_bundle_verify.py check``, ``artifact_bundle_export.py check``,
   ``artifact_bundle_diff.py check``, ``artifact_bundle_series.py check``,
   and ``explorer_report_verify.py check``)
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

# Python 3.10+ runtime symbols/modules that parse under feature_version=(3, 9)
# but raise ImportError/AttributeError/TypeError on Python 3.9.
PY310_PLUS_MODULES = frozenset({"tomllib", "annotationlib"})
PY310_PLUS_TYPING_NAMES = frozenset(
    {
        "Concatenate",
        "LiteralString",
        "Never",
        "NotRequired",
        "ParamSpec",
        "ReadOnly",
        "Required",
        "Self",
        "TypeAlias",
        "TypeGuard",
        "TypeIs",
        "Unpack",
        "assert_never",
        "dataclass_transform",
        "override",
        "reveal_type",
    }
)
PY310_PLUS_ITERTOOLS_NAMES = frozenset({"pairwise", "batched"})
PY310_PLUS_DATETIME_NAMES = frozenset({"UTC"})
PY310_PLUS_OS_NAMES = frozenset({"process_cpu_count"})
PY310_PLUS_SYS_NAMES = frozenset({"monitoring", "stdlib_module_names", "exception"})
PY310_PLUS_CONTEXTLIB_NAMES = frozenset({"aclosing", "chdir"})
PY310_PLUS_INSPECT_NAMES = frozenset({"get_annotations"})
PY310_PLUS_BUILTINS = frozenset({"ExceptionGroup", "BaseExceptionGroup", "aiter", "anext"})
PY310_PLUS_METHOD_NAMES = frozenset({"bit_count", "is_junction"})
DATACLASS_310_KWARGS = frozenset({"slots", "kw_only", "match_args"})
_PEP604_TYPE_NAMES = frozenset(
    {
        "Any",
        "Callable",
        "Iterable",
        "Iterator",
        "Mapping",
        "Path",
        "Sequence",
        "bool",
        "bytearray",
        "bytes",
        "dict",
        "float",
        "frozenset",
        "int",
        "list",
        "object",
        "set",
        "str",
        "tuple",
        "type",
    }
)
BISECT_FUNCS = frozenset(
    {"bisect", "bisect_left", "bisect_right", "insort", "insort_left", "insort_right"}
)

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
    name = rel_path.rsplit("/", 1)[-1]
    return rel_path.startswith("tests/") or name.startswith("test_")


def _node_contains_bitor(node: ast.AST | None) -> bool:
    if node is None:
        return False
    for child in ast.walk(node):
        if isinstance(child, ast.BinOp) and isinstance(child.op, ast.BitOr):
            return True
    return False


def _has_future_annotations(tree: ast.Module) -> bool:
    seen_docstring = False
    for stmt in tree.body:
        if (
            not seen_docstring
            and isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            seen_docstring = True
            continue
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
            if any(alias.name == "annotations" for alias in stmt.names):
                return True
            continue
        break
    return False


def _is_pep604_type_operand(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and node.value is None:
        return True
    if isinstance(node, ast.Name) and node.id in _PEP604_TYPE_NAMES:
        return True
    if isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Name) and node.value.id in _PEP604_TYPE_NAMES:
            return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _is_pep604_type_operand(node.left) or _is_pep604_type_operand(node.right)
    return False


def audit_python39_ast_source(source: str, rel_path: str) -> list[str]:
    """Audit one Python source string for Python 3.9 syntax and runtime stdlib/typing safety."""
    findings: list[str] = []
    try:
        tree = ast.parse(source, filename=rel_path, feature_version=(3, 9))
    except SyntaxError as exc:
        line_info = f":{exc.lineno}" if exc.lineno else ""
        findings.append(f"{rel_path}{line_info}: Python 3.9 syntax error: {exc.msg}")
        return findings

    future_ann = _has_future_annotations(tree)
    imported_aliases: dict[str, str] = {}
    bisect_imported_names: set[str] = set()
    dataclass_imported_names: set[str] = set()
    all_nodes = list(ast.walk(tree))

    # Collect annotation subtrees (deferred when from __future__ import annotations is active)
    # and isinstance/issubclass type-arg subtrees (reported with a dedicated diagnostic).
    deferred_ann_ids: set[int] = set()
    typecheck_arg_ids: set[int] = set()

    # Pass 1: collect all imports/aliases and reject Python 3.10+ stdlib modules/symbols.
    for node in all_nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                local = alias.asname or root_mod
                imported_aliases[local] = alias.name if alias.asname else root_mod
                if root_mod in PY310_PLUS_MODULES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ stdlib module import {alias.name!r}"
                    )
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".", 1)[0]
            if root_mod in PY310_PLUS_MODULES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ stdlib import from {node.module!r}"
                )
            for alias in node.names:
                sym = alias.name
                local = alias.asname or sym
                if node.module == "typing" and sym in PY310_PLUS_TYPING_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ typing symbol {sym!r}"
                    )
                elif node.module == "itertools" and sym in PY310_PLUS_ITERTOOLS_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ itertools symbol {sym!r}"
                    )
                elif node.module == "datetime" and sym in PY310_PLUS_DATETIME_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.11+ datetime.{sym} import"
                    )
                elif node.module == "os" and sym in PY310_PLUS_OS_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.13+ os.{sym} import"
                    )
                elif node.module == "sys" and sym in PY310_PLUS_SYS_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ sys.{sym} import"
                    )
                elif node.module == "contextlib" and sym in PY310_PLUS_CONTEXTLIB_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ contextlib.{sym} import"
                    )
                elif node.module == "inspect" and sym in PY310_PLUS_INSPECT_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ inspect.{sym} import"
                    )
                elif node.module == "bisect" and sym in BISECT_FUNCS:
                    bisect_imported_names.add(local)
                elif node.module == "dataclasses" and sym == "dataclass":
                    dataclass_imported_names.add(local)

        if future_ann:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                all_args = (
                    list(node.args.posonlyargs)
                    + list(node.args.args)
                    + list(node.args.kwonlyargs)
                )
                if node.args.vararg is not None:
                    all_args.append(node.args.vararg)
                if node.args.kwarg is not None:
                    all_args.append(node.args.kwarg)
                for arg in all_args:
                    if arg.annotation is not None:
                        deferred_ann_ids.update(id(sub) for sub in ast.walk(arg.annotation))
                if node.returns is not None:
                    deferred_ann_ids.update(id(sub) for sub in ast.walk(node.returns))
            elif isinstance(node, ast.AnnAssign) and node.annotation is not None:
                deferred_ann_ids.update(id(sub) for sub in ast.walk(node.annotation))
        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id in ("isinstance", "issubclass")
                and len(node.args) >= 2
            ):
                typecheck_arg_ids.update(id(sub) for sub in ast.walk(node.args[1]))

    # Pass 2: audit annotations, runtime calls, builtins, and stdlib attribute accesses.
    for node in all_nodes:
        if not future_ann:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                all_args = (
                    list(node.args.posonlyargs)
                    + list(node.args.args)
                    + list(node.args.kwonlyargs)
                )
                if node.args.vararg is not None:
                    all_args.append(node.args.vararg)
                if node.args.kwarg is not None:
                    all_args.append(node.args.kwarg)
                for arg in all_args:
                    if _node_contains_bitor(arg.annotation):
                        findings.append(
                            f"{rel_path}:{arg.lineno}: PEP 604 '|' annotation without "
                            f"'from __future__ import annotations'"
                        )
                if _node_contains_bitor(node.returns):
                    findings.append(
                        f"{rel_path}:{node.lineno}: PEP 604 '|' return annotation without "
                        f"'from __future__ import annotations'"
                    )
            elif isinstance(node, ast.AnnAssign):
                if _node_contains_bitor(node.annotation):
                    findings.append(
                        f"{rel_path}:{node.lineno}: PEP 604 '|' variable annotation without "
                        f"'from __future__ import annotations'"
                    )

        if (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.BitOr)
            and id(node) not in deferred_ann_ids
            and id(node) not in typecheck_arg_ids
            and (_is_pep604_type_operand(node.left) or _is_pep604_type_operand(node.right))
        ):
            findings.append(
                f"{rel_path}:{node.lineno}: Python 3.10+ runtime PEP 604 '|' type union"
            )

        if (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in PY310_PLUS_BUILTINS
        ):
            findings.append(
                f"{rel_path}:{node.lineno}: Python 3.10+ builtin {node.id!r}"
            )

        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in ("isinstance", "issubclass"):
                if len(node.args) >= 2 and _node_contains_bitor(node.args[1]):
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ runtime '|' union in {func.id}()"
                    )
            if isinstance(func, ast.Name) and func.id == "zip":
                if any(kw.arg == "strict" for kw in node.keywords):
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ zip(..., strict=...) keyword"
                    )
            if isinstance(func, ast.Name) and func.id in bisect_imported_names:
                if any(kw.arg == "key" for kw in node.keywords):
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ bisect {func.id}(..., key=...) keyword"
                    )
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and imported_aliases.get(func.value.id) == "bisect"
                and func.attr in BISECT_FUNCS
                and any(kw.arg == "key" for kw in node.keywords)
            ):
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ bisect.{func.attr}(..., key=...) keyword"
                )
            is_dataclass_call = (
                isinstance(func, ast.Name) and func.id in dataclass_imported_names
            ) or (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and imported_aliases.get(func.value.id) == "dataclasses"
                and func.attr == "dataclass"
            )
            if is_dataclass_call:
                for kw in node.keywords:
                    if kw.arg in DATACLASS_310_KWARGS:
                        findings.append(
                            f"{rel_path}:{node.lineno}: Python 3.10+ dataclass(..., {kw.arg}=...) keyword"
                        )
            if isinstance(func, ast.Attribute) and func.attr in PY310_PLUS_METHOD_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ method .{func.attr}()"
                )

        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            mod = imported_aliases.get(node.value.id)
            if mod == "datetime" and node.attr in PY310_PLUS_DATETIME_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.11+ datetime.{node.attr} attribute"
                )
            elif mod == "itertools" and node.attr in PY310_PLUS_ITERTOOLS_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ itertools.{node.attr} attribute"
                )
            elif mod == "typing" and node.attr in PY310_PLUS_TYPING_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ typing.{node.attr} attribute"
                )
            elif mod == "os" and node.attr in PY310_PLUS_OS_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.13+ os.{node.attr} attribute"
                )
            elif mod == "sys" and node.attr in PY310_PLUS_SYS_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ sys.{node.attr} attribute"
                )
            elif mod == "contextlib" and node.attr in PY310_PLUS_CONTEXTLIB_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ contextlib.{node.attr} attribute"
                )
            elif mod == "inspect" and node.attr in PY310_PLUS_INSPECT_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ inspect.{node.attr} attribute"
                )

    return findings


def _is_private_symbol(name: Any) -> bool:
    """Return True for leading-underscore names that are not strict ``__dunder__`` identifiers."""
    if not isinstance(name, str) or not name.startswith("_"):
        return False
    is_dunder = (
        len(name) >= 5
        and name.startswith("__")
        and name.endswith("__")
        and not name.startswith("___")
        and not name.endswith("___")
    )
    return not is_dunder


def _first_private_module_segment(mod_name: str) -> tuple[str, str] | None:
    """Return ``(parent_module, private_segment)`` for the first private dotted segment."""
    if not mod_name:
        return None
    segments = mod_name.split(".")
    for idx, seg in enumerate(segments):
        if _is_private_symbol(seg):
            parent = ".".join(segments[:idx]) if idx > 0 else ""
            return parent, seg
    return None


def _module_name_for_rel_path(rel_path: str) -> str:
    stripped = rel_path[:-3] if rel_path.lower().endswith(".py") else rel_path
    parts = stripped.split("/")
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _collect_local_modules(py_files: Sequence[str]) -> frozenset[str]:
    mods: set[str] = set()
    for rel in py_files:
        if _is_test_py(rel):
            continue
        mod = _module_name_for_rel_path(rel)
        if not mod:
            continue
        mods.add(mod)
        parts = mod.split(".")
        for idx in range(1, len(parts)):
            mods.add(".".join(parts[:idx]))
    return frozenset(mods)


_EMPTY_MODS: frozenset[str] = frozenset()


class _Scope:
    """Lexical scope frame tracking possible bound local module names per identifier."""

    __slots__ = ("bindings", "is_class", "is_comp", "is_deferred", "globals", "nonlocals")

    def __init__(
        self,
        *,
        is_class: bool = False,
        is_comp: bool = False,
        is_deferred: bool = False,
    ) -> None:
        self.bindings: dict[str, frozenset[str]] = {}
        self.is_class = is_class
        self.is_comp = is_comp
        self.is_deferred = is_deferred
        self.globals: set[str] = set()
        self.nonlocals: set[str] = set()


def _merge_bindings(
    left: dict[str, frozenset[str]],
    right: dict[str, frozenset[str]],
) -> dict[str, frozenset[str]]:
    """Conservatively union two scope binding maps across control-flow paths.

    An empty ``frozenset()`` shadows an outer binding ONLY when present on both
    paths; any non-empty module set on either path is preserved via set union.
    """
    merged: dict[str, frozenset[str]] = {}
    for key in set(left) | set(right):
        in_l = key in left
        in_r = key in right
        if in_l and in_r:
            merged[key] = left[key] | right[key]
        elif in_l:
            if left[key]:
                merged[key] = left[key]
        else:
            if right[key]:
                merged[key] = right[key]
    return merged


def _collect_scope_decls(stmts: Sequence[ast.stmt]) -> tuple[set[str], set[str]]:
    """Collect ``global`` and ``nonlocal`` declarations belonging to the current scope only."""
    globals_found: set[str] = set()
    nonlocals_found: set[str] = set()
    stack: list[ast.stmt] = list(stmts)
    while stack:
        stmt = stack.pop()
        if isinstance(stmt, ast.Global):
            globals_found.update(stmt.names)
        elif isinstance(stmt, ast.Nonlocal):
            nonlocals_found.update(stmt.names)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        else:
            for field_name in ("body", "orelse", "finalbody"):
                sub = getattr(stmt, field_name, None)
                if isinstance(sub, list):
                    stack.extend(sub)
            handlers = getattr(stmt, "handlers", None)
            if isinstance(handlers, list):
                for handler in handlers:
                    stack.extend(handler.body)
    return globals_found, nonlocals_found


def _merge_import_maps(
    *maps: dict[str, frozenset[str]],
) -> dict[str, frozenset[str]]:
    """Return the key-wise union of one or more local-module import alias maps."""
    merged: dict[str, frozenset[str]] = {}
    for mapping in maps:
        for name, mods in mapping.items():
            if mods:
                merged[name] = merged.get(name, _EMPTY_MODS) | mods
    return merged


class _CrossModulePrivateImportVisitor(ast.NodeVisitor):
    """Scope-aware AST checker detecting cross-module private ``_`` accesses."""

    def __init__(self, rel_path: str, local_modules: frozenset[str]) -> None:
        self._rel_path = rel_path
        self._local_modules = local_modules
        self._self_mod = _module_name_for_rel_path(rel_path)
        is_pkg_init = rel_path.endswith("/__init__.py") or rel_path == "__init__.py"
        if is_pkg_init:
            self._pkg_parts: tuple[str, ...] = (
                tuple(self._self_mod.split(".")) if self._self_mod else ()
            )
        elif "." in self._self_mod:
            self._pkg_parts = tuple(self._self_mod.split(".")[:-1])
        else:
            self._pkg_parts = ()
        self._scopes: list[_Scope] = [_Scope()]
        self._deferred_module_imports: dict[str, frozenset[str]] = {}
        self._loop_break_stack: list[list[dict[str, frozenset[str]]]] = []
        self._loop_continue_stack: list[list[dict[str, frozenset[str]]]] = []
        self._loop_pass2_depth = 0
        self._try_finally_depth = 0
        self._seen_violations: set[tuple[int, str, str, str]] = set()
        self.violations: list[dict[str, Any]] = []

    def _resolve_import_from_module(self, node: ast.ImportFrom) -> str:
        if node.level > 0:
            up = node.level - 1
            if up <= len(self._pkg_parts):
                base_parts = self._pkg_parts[: len(self._pkg_parts) - up]
                base = ".".join(base_parts)
                if base and node.module:
                    return f"{base}.{node.module}"
                return node.module or base
            return ""
        return node.module or ""

    def _extract_top_level_imports(self, stmt: ast.stmt) -> dict[str, frozenset[str]]:
        """Collect module-level local-module import aliases inside ``stmt`` without entering defs/classes."""
        found: dict[str, frozenset[str]] = {}
        stack: list[ast.stmt] = [stmt]
        while stack:
            cur = stack.pop()
            if isinstance(cur, ast.Import):
                for alias in cur.names:
                    if alias.asname:
                        if alias.name in self._local_modules:
                            found[alias.asname] = (
                                found.get(alias.asname, _EMPTY_MODS)
                                | frozenset((alias.name,))
                            )
                    else:
                        root = alias.name.split(".", 1)[0]
                        if root in self._local_modules:
                            found[root] = (
                                found.get(root, _EMPTY_MODS) | frozenset((root,))
                            )
            elif isinstance(cur, ast.ImportFrom):
                target_mod = self._resolve_import_from_module(cur)
                for alias in cur.names:
                    if alias.name == "*":
                        continue
                    local_name = alias.asname or alias.name
                    sub_mod = f"{target_mod}.{alias.name}" if target_mod else alias.name
                    if sub_mod in self._local_modules:
                        found[local_name] = (
                            found.get(local_name, _EMPTY_MODS) | frozenset((sub_mod,))
                        )
            elif isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            else:
                for field_name in ("body", "orelse", "finalbody"):
                    sub = getattr(cur, field_name, None)
                    if isinstance(sub, list):
                        stack.extend(sub)
                handlers = getattr(cur, "handlers", None)
                if isinstance(handlers, list):
                    for handler in handlers:
                        stack.extend(handler.body)
        return found

    def _extract_top_level_imports_seq(
        self, stmts: Sequence[ast.stmt]
    ) -> dict[str, frozenset[str]]:
        acc: dict[str, frozenset[str]] = {}
        for stmt in stmts:
            for name, mods in self._extract_top_level_imports(stmt).items():
                if mods:
                    acc[name] = acc.get(name, _EMPTY_MODS) | mods
        return acc

    def _visit_module_stmt_seq(
        self,
        stmts: Sequence[ast.stmt],
        tail_deferred: dict[str, frozenset[str]],
        *,
        track_any: dict[str, frozenset[str]] | None = None,
    ) -> dict[str, frozenset[str]] | None:
        """Visit ``stmts`` with strict-suffix deferred imports when at module top-level."""
        if len(self._scopes) != 1:
            top = self._scopes[-1]
            for stmt in stmts:
                self.visit(stmt)
                if track_any is not None:
                    track_any = _merge_bindings(track_any, top.bindings)
            return track_any

        count = len(stmts)
        per_stmt = [self._extract_top_level_imports(stmt) for stmt in stmts]
        after: list[dict[str, frozenset[str]]] = [{} for _ in range(count)] + [
            dict(tail_deferred)
        ]
        for idx in range(count - 1, 0, -1):
            after[idx] = _merge_import_maps(per_stmt[idx], after[idx + 1])

        prev_deferred = self._deferred_module_imports
        top = self._scopes[-1]
        try:
            for idx, stmt in enumerate(stmts):
                self._deferred_module_imports = after[idx + 1]
                self.visit(stmt)
                if track_any is not None:
                    track_any = _merge_bindings(track_any, top.bindings)
        finally:
            self._deferred_module_imports = prev_deferred
        return track_any

    def _lookup_module_scope(self, name: str) -> frozenset[str]:
        cur = self._scopes[0].bindings.get(name, _EMPTY_MODS)
        if any(scope.is_deferred for scope in self._scopes):
            return cur | self._deferred_module_imports.get(name, _EMPTY_MODS)
        return cur

    def _target_scope_for_write(
        self, name: str, *, for_walrus: bool = False
    ) -> _Scope:
        cur_idx = len(self._scopes) - 1
        if for_walrus:
            while cur_idx > 0 and self._scopes[cur_idx].is_comp:
                cur_idx -= 1
        cur = self._scopes[cur_idx]
        if name in cur.globals:
            return self._scopes[0]
        if name in cur.nonlocals:
            for idx in range(cur_idx - 1, 0, -1):
                if self._scopes[idx].is_class:
                    continue
                if name in self._scopes[idx].bindings:
                    return self._scopes[idx]
            for idx in range(cur_idx - 1, 0, -1):
                if not self._scopes[idx].is_class:
                    return self._scopes[idx]
        return cur

    def _bind(
        self, name: str, mods: frozenset[str], *, for_walrus: bool = False
    ) -> None:
        target = self._target_scope_for_write(name, for_walrus=for_walrus)
        if target is self._scopes[-1]:
            target.bindings[name] = mods
        elif mods:
            target.bindings[name] = target.bindings.get(name, _EMPTY_MODS) | mods

    def _lookup(self, name: str) -> frozenset[str]:
        top = self._scopes[-1]
        if name in top.globals:
            return self._lookup_module_scope(name)
        if name in top.nonlocals:
            for idx in range(len(self._scopes) - 2, 0, -1):
                scope = self._scopes[idx]
                if scope.is_class:
                    continue
                if name in scope.bindings:
                    return scope.bindings[name]
            return _EMPTY_MODS
        if top is self._scopes[0]:
            return self._lookup_module_scope(name)
        if name in top.bindings:
            return top.bindings[name]
        for scope in reversed(self._scopes[:-1]):
            if scope is self._scopes[0]:
                return self._lookup_module_scope(name)
            if scope.is_class:
                continue
            if name in scope.globals:
                return self._lookup_module_scope(name)
            if name in scope.bindings:
                return scope.bindings[name]
        return _EMPTY_MODS

    def _shadow_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self._bind(target.id, _EMPTY_MODS)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._shadow_target(elt)
        elif isinstance(target, ast.Starred):
            self._shadow_target(target.value)

    def _snapshot_rhs(self, node: ast.AST) -> Any:
        if isinstance(node, (ast.Tuple, ast.List)) and not any(
            isinstance(elt, ast.Starred) for elt in node.elts
        ):
            return tuple(self._snapshot_rhs(elt) for elt in node.elts)
        return self._resolve_module_expr(node)

    def _apply_rhs_snapshot(self, target: ast.AST, snap: Any) -> None:
        if isinstance(target, ast.Name):
            mods = snap if isinstance(snap, frozenset) else _EMPTY_MODS
            self._bind(target.id, mods)
            return
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(snap, tuple):
            starred_indices = [
                idx for idx, elt in enumerate(target.elts) if isinstance(elt, ast.Starred)
            ]
            if not starred_indices and len(target.elts) == len(snap):
                for tgt_elt, snap_elt in zip(target.elts, snap):
                    self._apply_rhs_snapshot(tgt_elt, snap_elt)
                return
            if len(starred_indices) == 1 and len(snap) >= len(target.elts) - 1:
                s_idx = starred_indices[0]
                for tgt_elt, snap_elt in zip(target.elts[:s_idx], snap[:s_idx]):
                    self._apply_rhs_snapshot(tgt_elt, snap_elt)
                self._shadow_target(target.elts[s_idx])
                suffix_len = len(target.elts) - 1 - s_idx
                if suffix_len > 0:
                    for tgt_elt, snap_elt in zip(
                        target.elts[s_idx + 1 :], snap[len(snap) - suffix_len :]
                    ):
                        self._apply_rhs_snapshot(tgt_elt, snap_elt)
                return
        self._shadow_target(target)

    def _resolve_module_expr(self, node: ast.AST) -> frozenset[str]:
        if isinstance(node, ast.Name):
            return self._lookup(node.id)
        if isinstance(node, ast.NamedExpr):
            return self._resolve_module_expr(node.value)
        if isinstance(node, ast.IfExp):
            return self._resolve_module_expr(node.body) | self._resolve_module_expr(
                node.orelse
            )
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                acc: frozenset[str] = _EMPTY_MODS
                for val in node.values:
                    acc = acc | self._resolve_module_expr(val)
                return acc
            if isinstance(node.op, ast.And) and node.values:
                return self._resolve_module_expr(node.values[-1])
            return _EMPTY_MODS
        if isinstance(node, ast.Attribute):
            base_mods = self._resolve_module_expr(node.value)
            if base_mods:
                subs = {
                    f"{base}.{node.attr}"
                    for base in base_mods
                    if f"{base}.{node.attr}" in self._local_modules
                }
                return frozenset(subs)
        return _EMPTY_MODS

    def _record(self, lineno: int, kind: str, target_mod: str, symbol: str) -> None:
        key = (lineno, kind, target_mod, symbol)
        if key in self._seen_violations:
            return
        self._seen_violations.add(key)
        qualified = symbol if (not target_mod or target_mod == symbol) else f"{target_mod}.{symbol}"
        self.violations.append(
            {
                "file": self._rel_path,
                "kind": kind,
                "line": lineno,
                "message": (
                    f"{self._rel_path}:{lineno}: cross-module private access "
                    f"({kind}) {qualified}"
                ),
                "symbol": symbol,
                "target_module": target_mod,
            }
        )

    def visit_Module(self, node: ast.Module) -> None:
        self._visit_module_stmt_seq(node.body, {})

    def visit_Global(self, node: ast.Global) -> None:
        self._scopes[-1].globals.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self._scopes[-1].nonlocals.update(node.names)

    def visit_Break(self, node: ast.Break) -> None:
        if self._loop_break_stack:
            self._loop_break_stack[-1].append(dict(self._scopes[-1].bindings))

    def visit_Continue(self, node: ast.Continue) -> None:
        if self._loop_continue_stack:
            self._loop_continue_stack[-1].append(dict(self._scopes[-1].bindings))

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name in self._local_modules and alias.name != self._self_mod:
                priv_seg = _first_private_module_segment(alias.name)
                if priv_seg is not None:
                    parent_mod, seg = priv_seg
                    self._record(node.lineno, "import", parent_mod or seg, seg)
            if alias.asname:
                mods = (
                    frozenset((alias.name,))
                    if alias.name in self._local_modules
                    else _EMPTY_MODS
                )
                self._bind(alias.asname, mods)
            else:
                root = alias.name.split(".", 1)[0]
                mods = (
                    frozenset((root,))
                    if root in self._local_modules
                    else _EMPTY_MODS
                )
                self._bind(root, mods)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        target_mod = self._resolve_import_from_module(node)
        if target_mod in self._local_modules and target_mod != self._self_mod:
            priv_seg = _first_private_module_segment(target_mod)
            if priv_seg is not None:
                parent_mod, seg = priv_seg
                self._record(node.lineno, "from_import", parent_mod or seg, seg)

        for alias in node.names:
            if alias.name == "*":
                continue
            local_name = alias.asname or alias.name
            sub_mod = f"{target_mod}.{alias.name}" if target_mod else alias.name
            if sub_mod in self._local_modules:
                self._bind(local_name, frozenset((sub_mod,)))
            else:
                self._bind(local_name, _EMPTY_MODS)
            if _is_private_symbol(alias.name) and sub_mod != self._self_mod:
                if sub_mod in self._local_modules or (
                    target_mod in self._local_modules and target_mod != self._self_mod
                ):
                    self._record(
                        node.lineno, "from_import", target_mod or alias.name, alias.name
                    )

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.visit(node.value)
        if _is_private_symbol(node.attr):
            for target_mod in sorted(self._resolve_module_expr(node.value)):
                if target_mod != self._self_mod:
                    self._record(node.lineno, "attribute", target_mod, node.attr)

    def visit_Call(self, node: ast.Call) -> None:
        self.visit(node.func)
        if node.args:
            self.visit(node.args[0])
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in ("getattr", "setattr", "hasattr", "delattr")
            and len(node.args) >= 2
        ):
            attr_node = node.args[1]
            if isinstance(attr_node, ast.Constant) and _is_private_symbol(attr_node.value):
                for target_mod in sorted(self._resolve_module_expr(node.args[0])):
                    if target_mod != self._self_mod:
                        self._record(
                            node.lineno, node.func.id, target_mod, str(attr_node.value)
                        )
        for arg in node.args[1:]:
            self.visit(arg)
        for kw in node.keywords:
            self.visit(kw)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.visit(node.test)
        top = self._scopes[-1]
        saved = dict(top.bindings)
        self.visit(node.body)
        body_scope = dict(top.bindings)
        top.bindings = dict(saved)
        self.visit(node.orelse)
        else_scope = dict(top.bindings)
        top.bindings = _merge_bindings(body_scope, else_scope)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        if not node.values:
            return
        self.visit(node.values[0])
        top = self._scopes[-1]
        for val in node.values[1:]:
            before = dict(top.bindings)
            self.visit(val)
            top.bindings = _merge_bindings(before, top.bindings)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        rhs_snap = self._snapshot_rhs(node.value)
        for target in node.targets:
            self.visit(target)
            self._apply_rhs_snapshot(target, rhs_snap)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit(node.annotation)
        if node.value is None:
            # Bare annotation (`x: object`) performs no runtime assignment.
            self.visit(node.target)
            return
        self.visit(node.value)
        rhs_snap = self._snapshot_rhs(node.value)
        self.visit(node.target)
        self._apply_rhs_snapshot(node.target, rhs_snap)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.visit(node.value)
        self.visit(node.target)
        self._shadow_target(node.target)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            self.visit(target)
            self._shadow_target(target)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        rhs_mods = self._resolve_module_expr(node.value)
        self.visit(node.target)
        if isinstance(node.target, ast.Name):
            self._bind(node.target.id, rhs_mods, for_walrus=True)

    def visit_For(self, node: ast.For) -> None:
        top = self._scopes[-1]
        outer_deferred = self._deferred_module_imports
        is_mod = len(self._scopes) == 1
        body_deferred = (
            _merge_import_maps(
                outer_deferred,
                self._extract_top_level_imports_seq(node.body),
                self._extract_top_level_imports_seq(node.orelse),
            )
            if is_mod
            else outer_deferred
        )
        break_exits: list[dict[str, frozenset[str]]] = []
        continue_exits: list[dict[str, frozenset[str]]] = []
        try:
            if is_mod:
                self._deferred_module_imports = body_deferred
            self.visit(node.iter)
            saved = dict(top.bindings)
            self._loop_break_stack.append(break_exits)
            self._loop_continue_stack.append(continue_exits)
            try:
                self.visit(node.target)
                self._shadow_target(node.target)
                for stmt in node.body:
                    self.visit(stmt)
                after_pass1 = dict(top.bindings)
                for cont in continue_exits:
                    after_pass1 = _merge_bindings(after_pass1, cont)
                loop_entry2 = _merge_bindings(saved, after_pass1)
                if loop_entry2 != saved and self._loop_pass2_depth < 4:
                    self._loop_pass2_depth += 1
                    try:
                        top.bindings = dict(loop_entry2)
                        self.visit(node.target)
                        self._shadow_target(node.target)
                        for stmt in node.body:
                            self.visit(stmt)
                        after_pass2 = dict(top.bindings)
                        for cont in continue_exits:
                            after_pass2 = _merge_bindings(after_pass2, cont)
                        loop_merged = _merge_bindings(loop_entry2, after_pass2)
                    finally:
                        self._loop_pass2_depth -= 1
                else:
                    loop_merged = loop_entry2
            finally:
                self._loop_continue_stack.pop()
                self._loop_break_stack.pop()
        finally:
            self._deferred_module_imports = outer_deferred

        top.bindings = dict(loop_merged)
        self._visit_module_stmt_seq(node.orelse, outer_deferred)
        post_loop = dict(top.bindings)
        for brk in break_exits:
            post_loop = _merge_bindings(post_loop, brk)
        top.bindings = post_loop

    visit_AsyncFor = visit_For

    def visit_While(self, node: ast.While) -> None:
        top = self._scopes[-1]
        outer_deferred = self._deferred_module_imports
        is_mod = len(self._scopes) == 1
        body_deferred = (
            _merge_import_maps(
                outer_deferred,
                self._extract_top_level_imports_seq(node.body),
                self._extract_top_level_imports_seq(node.orelse),
            )
            if is_mod
            else outer_deferred
        )
        break_exits: list[dict[str, frozenset[str]]] = []
        continue_exits: list[dict[str, frozenset[str]]] = []
        try:
            if is_mod:
                self._deferred_module_imports = body_deferred
            self.visit(node.test)
            saved = dict(top.bindings)
            self._loop_break_stack.append(break_exits)
            self._loop_continue_stack.append(continue_exits)
            try:
                for stmt in node.body:
                    self.visit(stmt)
                after_pass1 = dict(top.bindings)
                for cont in continue_exits:
                    after_pass1 = _merge_bindings(after_pass1, cont)
                loop_entry2 = _merge_bindings(saved, after_pass1)
                if loop_entry2 != saved and self._loop_pass2_depth < 4:
                    self._loop_pass2_depth += 1
                    try:
                        top.bindings = dict(loop_entry2)
                        self.visit(node.test)
                        for stmt in node.body:
                            self.visit(stmt)
                        after_pass2 = dict(top.bindings)
                        for cont in continue_exits:
                            after_pass2 = _merge_bindings(after_pass2, cont)
                        loop_merged = _merge_bindings(loop_entry2, after_pass2)
                    finally:
                        self._loop_pass2_depth -= 1
                else:
                    loop_merged = loop_entry2
            finally:
                self._loop_continue_stack.pop()
                self._loop_break_stack.pop()
        finally:
            self._deferred_module_imports = outer_deferred

        top.bindings = dict(loop_merged)
        self._visit_module_stmt_seq(node.orelse, outer_deferred)
        post_loop = dict(top.bindings)
        for brk in break_exits:
            post_loop = _merge_bindings(post_loop, brk)
        top.bindings = post_loop

    def visit_With(self, node: ast.With) -> None:
        outer_deferred = self._deferred_module_imports
        is_mod = len(self._scopes) == 1
        try:
            if is_mod:
                self._deferred_module_imports = _merge_import_maps(
                    outer_deferred,
                    self._extract_top_level_imports_seq(node.body),
                )
            for item in node.items:
                self.visit(item.context_expr)
                if item.optional_vars is not None:
                    self.visit(item.optional_vars)
                    self._shadow_target(item.optional_vars)
            self._deferred_module_imports = outer_deferred
            self._visit_module_stmt_seq(node.body, outer_deferred)
        finally:
            self._deferred_module_imports = outer_deferred

    visit_AsyncWith = visit_With

    def visit_Try(self, node: ast.Try) -> None:
        top = self._scopes[-1]
        saved = dict(top.bindings)
        outer_deferred = self._deferred_module_imports
        is_mod = len(self._scopes) == 1
        handler_type_deferred: list[dict[str, frozenset[str]]] = []
        if is_mod:
            final_imports = self._extract_top_level_imports_seq(node.finalbody)
            orelse_imports = self._extract_top_level_imports_seq(node.orelse)
            per_handler_imports = [
                self._extract_top_level_imports_seq(h.body) for h in node.handlers
            ]
            handlers_imports = _merge_import_maps(*per_handler_imports)
            body_tail = _merge_import_maps(
                outer_deferred, handlers_imports, orelse_imports, final_imports
            )
            handler_tail = _merge_import_maps(outer_deferred, final_imports)
            orelse_tail = _merge_import_maps(outer_deferred, final_imports)
            h_count = len(node.handlers)
            handler_type_deferred = [{} for _ in range(h_count)] + [handler_tail]
            for h_idx in range(h_count - 1, -1, -1):
                handler_type_deferred[h_idx] = _merge_import_maps(
                    per_handler_imports[h_idx], handler_type_deferred[h_idx + 1]
                )
        else:
            body_tail = outer_deferred
            handler_tail = outer_deferred
            orelse_tail = outer_deferred

        try:
            body_any_res = self._visit_module_stmt_seq(
                node.body, body_tail, track_any=dict(saved)
            )
            body_any = body_any_res if body_any_res is not None else dict(saved)
            body_scope = dict(top.bindings)

            finally_any = dict(body_any)
            handler_exits: list[dict[str, frozenset[str]]] = []
            for h_idx, handler in enumerate(node.handlers):
                top.bindings = dict(body_any)
                if handler.type is not None:
                    if is_mod:
                        self._deferred_module_imports = handler_type_deferred[h_idx]
                    self.visit(handler.type)
                    if is_mod:
                        self._deferred_module_imports = outer_deferred
                had_prev = False
                prev_val: frozenset[str] = _EMPTY_MODS
                if handler.name:
                    had_prev = handler.name in top.bindings
                    prev_val = top.bindings.get(handler.name, _EMPTY_MODS)
                    top.bindings[handler.name] = _EMPTY_MODS
                try:
                    updated_any = self._visit_module_stmt_seq(
                        handler.body, handler_tail, track_any=finally_any
                    )
                    if updated_any is not None:
                        finally_any = updated_any
                finally:
                    if handler.name:
                        cur_bindings = self._scopes[-1].bindings
                        if had_prev:
                            cur_bindings[handler.name] = prev_val
                        else:
                            cur_bindings.pop(handler.name, None)
                handler_exits.append(dict(top.bindings))

            top.bindings = dict(body_scope)
            updated_orelse_any = self._visit_module_stmt_seq(
                node.orelse, orelse_tail, track_any=finally_any
            )
            if updated_orelse_any is not None:
                finally_any = updated_orelse_any
            body_or_else = dict(top.bindings)

            merged = body_or_else
            for h_exit in handler_exits:
                merged = _merge_bindings(merged, h_exit)

            if node.finalbody:
                finally_entry_abrupt = _merge_bindings(finally_any, merged)
                if finally_entry_abrupt != merged and self._try_finally_depth < 4:
                    self._try_finally_depth += 1
                    try:
                        top.bindings = dict(finally_entry_abrupt)
                        self._visit_module_stmt_seq(node.finalbody, outer_deferred)
                        top.bindings = dict(merged)
                        self._visit_module_stmt_seq(node.finalbody, outer_deferred)
                    finally:
                        self._try_finally_depth -= 1
                else:
                    top.bindings = dict(finally_entry_abrupt)
                    self._visit_module_stmt_seq(node.finalbody, outer_deferred)
            else:
                top.bindings = merged
        finally:
            self._deferred_module_imports = outer_deferred

    def visit_If(self, node: ast.If) -> None:
        top = self._scopes[-1]
        outer_deferred = self._deferred_module_imports
        is_mod = len(self._scopes) == 1
        try:
            if is_mod:
                self._deferred_module_imports = _merge_import_maps(
                    outer_deferred,
                    self._extract_top_level_imports_seq(node.body),
                    self._extract_top_level_imports_seq(node.orelse),
                )
            self.visit(node.test)
            self._deferred_module_imports = outer_deferred
            saved = dict(top.bindings)
            self._visit_module_stmt_seq(node.body, outer_deferred)
            body_scope = dict(top.bindings)
            top.bindings = dict(saved)
            self._visit_module_stmt_seq(node.orelse, outer_deferred)
            else_scope = dict(top.bindings)
            top.bindings = _merge_bindings(body_scope, else_scope)
        finally:
            self._deferred_module_imports = outer_deferred

    def _visit_args_enclosing(self, args: ast.arguments) -> None:
        for default in args.defaults:
            self.visit(default)
        for kw_default in args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)
        all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        if args.vararg is not None:
            all_args.append(args.vararg)
        if args.kwarg is not None:
            all_args.append(args.kwarg)
        for arg in all_args:
            if arg.annotation is not None:
                self.visit(arg.annotation)

    def _bind_args_inner(self, args: ast.arguments) -> None:
        all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        if args.vararg is not None:
            all_args.append(args.vararg)
        if args.kwarg is not None:
            all_args.append(args.kwarg)
        for arg in all_args:
            self._scopes[-1].bindings[arg.arg] = _EMPTY_MODS

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        self._visit_args_enclosing(node.args)
        if node.returns is not None:
            self.visit(node.returns)
        self._bind(node.name, _EMPTY_MODS)
        fn_scope = _Scope(is_deferred=True)
        fn_globals, fn_nonlocals = _collect_scope_decls(node.body)
        fn_scope.globals.update(fn_globals)
        fn_scope.nonlocals.update(fn_nonlocals)
        prev_breaks = self._loop_break_stack
        prev_continues = self._loop_continue_stack
        self._loop_break_stack = []
        self._loop_continue_stack = []
        self._scopes.append(fn_scope)
        try:
            self._bind_args_inner(node.args)
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._scopes.pop()
            self._loop_break_stack = prev_breaks
            self._loop_continue_stack = prev_continues

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for base in node.bases:
            self.visit(base)
        for kw in node.keywords:
            self.visit(kw)
        self._bind(node.name, _EMPTY_MODS)
        cls_scope = _Scope(is_class=True)
        cls_globals, cls_nonlocals = _collect_scope_decls(node.body)
        cls_scope.globals.update(cls_globals)
        cls_scope.nonlocals.update(cls_nonlocals)
        prev_breaks = self._loop_break_stack
        prev_continues = self._loop_continue_stack
        self._loop_break_stack = []
        self._loop_continue_stack = []
        self._scopes.append(cls_scope)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._scopes.pop()
            self._loop_break_stack = prev_breaks
            self._loop_continue_stack = prev_continues

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._visit_args_enclosing(node.args)
        prev_breaks = self._loop_break_stack
        prev_continues = self._loop_continue_stack
        self._loop_break_stack = []
        self._loop_continue_stack = []
        self._scopes.append(_Scope(is_deferred=True))
        try:
            self._bind_args_inner(node.args)
            self.visit(node.body)
        finally:
            self._scopes.pop()
            self._loop_break_stack = prev_breaks
            self._loop_continue_stack = prev_continues

    def _visit_comp(
        self,
        generators: list[ast.comprehension],
        exprs: Sequence[ast.AST],
        *,
        is_deferred: bool = False,
    ) -> None:
        if generators:
            self.visit(generators[0].iter)
        self._scopes.append(_Scope(is_comp=True, is_deferred=is_deferred))
        try:
            for idx, gen in enumerate(generators):
                if idx > 0:
                    self.visit(gen.iter)
                self.visit(gen.target)
                self._shadow_target(gen.target)
                for cond in gen.ifs:
                    self.visit(cond)
            for expr in exprs:
                self.visit(expr)
        finally:
            self._scopes.pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comp(node.generators, (node.elt,))

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comp(node.generators, (node.elt,))

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comp(node.generators, (node.elt,), is_deferred=True)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comp(node.generators, (node.key, node.value))


def audit_cross_module_private_imports_source(
    source: str,
    rel_path: str,
    local_modules: frozenset[str] | set[str],
) -> list[dict[str, Any]]:
    """Audit one Python source string for cross-module private ``_`` symbol accesses."""
    try:
        tree = ast.parse(source, filename=rel_path, feature_version=(3, 9))
    except SyntaxError:
        return []
    visitor = _CrossModulePrivateImportVisitor(rel_path, frozenset(local_modules))
    visitor.visit(tree)
    visitor.violations.sort(
        key=lambda item: (
            item["file"],
            item["line"],
            item["target_module"],
            item["symbol"],
            item["kind"],
        )
    )
    return visitor.violations


def _audit_cross_module_private_imports_from_cache(
    py_files: Sequence[str],
    py_text_cache: dict[str, str],
) -> list[dict[str, Any]]:
    local_modules = _collect_local_modules(py_files)
    violations: list[dict[str, Any]] = []
    for rel_path in sorted(py_files):
        if rel_path in FROZEN_FILES or _is_test_py(rel_path):
            continue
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


_EMPTY_TAGS: frozenset[str] = frozenset()
_NODE_EXE_BASENAMES: frozenset[str] = frozenset({"node", "node.exe"})
_ENV_EXE_BASENAMES: frozenset[str] = frozenset({"env", "env.exe"})
_ENV_FLAGS_WITH_ARG: frozenset[str] = frozenset({"-u", "--unset", "-C", "--chdir"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_NODE_EVAL_FLAGS: frozenset[str] = frozenset({"-e", "--eval", "-p", "--print", "-pe", "-ep"})
_NODE_EVAL_FLAG_PREFIXES: tuple[str, ...] = ("--eval=", "--print=")
_SHELL_SEG_SPLIT_RE = re.compile(r"[;&|\n]+")
_MAX_TRACKED_STR_LEN = 256
_MAX_TEMPLATE_COMBOS = 8
_FORBIDDEN_DEDUPE_NAMES: frozenset[str] = frozenset(
    {"dedupe_and_bound_errors", "dedupe_and_bound_errors_with_flag"}
)
_DEDUPE_ERROR_EXEMPT_FILES: frozenset[str] = frozenset(
    {"cli_hygiene.py", "explorer_bundle_oracle.py"}
)
_TRACKED_BUILTINS: frozenset[str] = frozenset({"getattr", "type", "__import__"})


def _resolve_str_const(node: ast.AST, depth: int = 0) -> str | None:
    """Resolve a compile-time string literal or '+' concatenation of string literals."""
    if depth > 16:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _resolve_str_const(node.left, depth + 1)
        right = _resolve_str_const(node.right, depth + 1)
        if left is not None and right is not None:
            return left + right
    return None


def _is_node_exe_str(value: str) -> bool:
    base = value.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base in _NODE_EXE_BASENAMES


def _is_env_exe_str(value: str) -> bool:
    base = value.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base in _ENV_EXE_BASENAMES


def _is_node_eval_flag(value: str) -> bool:
    return value in _NODE_EVAL_FLAGS or value.startswith(_NODE_EVAL_FLAG_PREFIXES)


def _strip_env_prefix_tokens(tokens: Sequence[str]) -> list[str]:
    """Skip leading ``KEY=VAL`` assignments and ``env`` / ``/usr/bin/env`` wrappers."""
    i = 0
    n = len(tokens)
    while i < n:
        while i < n and _ENV_ASSIGN_RE.match(tokens[i]):
            i += 1
        if i < n and _is_env_exe_str(tokens[i]):
            i += 1
            while i < n:
                tok = tokens[i]
                if tok == "--":
                    i += 1
                    break
                if tok in _ENV_FLAGS_WITH_ARG:
                    i += 2
                    continue
                if tok.startswith("-") or _ENV_ASSIGN_RE.match(tok):
                    i += 1
                    continue
                break
            continue
        break
    return list(tokens[i:])


def _shell_cmd_has_node_eval(cmd: str) -> bool:
    for seg in _SHELL_SEG_SPLIT_RE.split(cmd):
        raw_tokens = [tok.strip("'\"") for tok in seg.strip().split() if tok.strip("'\"")]
        tokens = _strip_env_prefix_tokens(raw_tokens)
        if len(tokens) < 2 or not _is_node_exe_str(tokens[0]):
            continue
        for tok in tokens[1:]:
            if tok == "--":
                break
            if _is_node_eval_flag(tok):
                return True
    return False


def _tags_for_str_value(value: str) -> frozenset[str]:
    tags: set[str] = set()
    if len(value) <= _MAX_TRACKED_STR_LEN:
        tags.add(f"str:{value}")
    elif "__EXPR__" in value and "__LONG__" not in value:
        rem = value.replace("__EXPR__", "")
        if len(rem) <= 1:
            tags.add(f"str:{rem}__EXPR__")
        else:
            tags.add("str_long")
    else:
        tags.add("str_long")
    if value and set(value) == {"-"}:
        tags.add("all_dash_str")
    if _is_node_exe_str(value):
        tags.add("node_exe")
    if _is_env_exe_str(value):
        tags.add("env_exe")
    is_shell_eval = _shell_cmd_has_node_eval(value)
    if is_shell_eval:
        tags.add("shell_node_eval")
    if _ENV_ASSIGN_RE.match(value):
        tags.add("env_assign")
    if value == "--":
        tags.add("double_dash")
    if _is_node_eval_flag(value):
        tags.add("node_flag")
    if value in _ENV_FLAGS_WITH_ARG:
        tags.add("env_opt_arg")
    elif (
        value.startswith("-")
        and value != "--"
        and not _is_node_eval_flag(value)
        and not is_shell_eval
    ):
        tags.add("env_opt")
    return frozenset(tags)


def _resolve_int_const(node: ast.AST) -> int | None:
    """Resolve a compile-time integer/bool literal or unary +/- int."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return int(node.value)
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.UAdd, ast.USub))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, int)
    ):
        val = int(node.operand.value)
        return -val if isinstance(node.op, ast.USub) else val
    return None


def _str_values_from_tags(tags: frozenset[str]) -> list[str]:
    return [t[4:] for t in sorted(tags) if t.startswith("str:")]


_MUST_DD_TAGS: frozenset[str] = frozenset(("double_dash", "cmd_has_double_dash"))
_UNK_CONTAINER_TAGS: frozenset[str] = frozenset(("unknown_container",))
_UNK_SEQ_TAGS: frozenset[str] = frozenset(("unknown_seq",))
_UNK_TAGS: frozenset[str] = _UNK_CONTAINER_TAGS | _UNK_SEQ_TAGS
_MAYBE_INT_TAGS: frozenset[str] = frozenset(("maybe_int",))
_META_TAGS: frozenset[str] = _UNK_TAGS | _MAYBE_INT_TAGS
_MOD_PRESERVED_STR_TAGS: frozenset[str] = frozenset(
    (
        "shell_node_eval",
        "node_exe",
        "node_flag",
        "env_exe",
        "env_opt",
        "env_opt_arg",
        "env_assign",
        "str:--",
    )
)
_SET_OP_TAGS: frozenset[str] = frozenset(
    ("cmd_empty", "cmd_single_arg", "cmd_multi_arg", "cmd_seq")
)


def _str_tag_len_info(tag: str) -> tuple[int, bool, bool]:
    """Return ``(concrete_len, has_expr, has_long)`` for a ``str:...`` tag."""
    s = tag[4:]
    has_expr = "__EXPR__" in s
    has_long = "__LONG__" in s
    clen = len(s.replace("__EXPR__", "").replace("__LONG__", ""))
    return clen, has_expr, has_long


def _str_tags_len_flags(tags: frozenset[str]) -> tuple[bool, bool, bool]:
    """Return ``(has_str_1, has_str_ge2, has_str_unk)`` for string tags in ``tags``."""
    has_str_1 = False
    has_str_ge2 = False
    has_str_unk = False
    for tag in tags:
        if tag.startswith("str:"):
            clen, has_expr, has_long = _str_tag_len_info(tag)
            if not has_long and clen == 1:
                has_str_1 = True
            if has_long or (not has_expr and clen >= 2) or (has_expr and clen >= 1):
                has_str_ge2 = True
            if has_expr and not has_long and clen == 0:
                has_str_unk = True
        elif tag in ("node_exe", "env_exe", "shell_node_eval", "str_long"):
            has_str_ge2 = True
    return has_str_1, has_str_ge2, has_str_unk


def _has_unk_len_str(tags: frozenset[str]) -> bool:
    return _str_tags_len_flags(tags)[2]


def _has_all_dash_str(tags: frozenset[str]) -> bool:
    return ("all_dash_str" in tags) or any(
        tag.startswith("str:") and len(tag) >= 5 and set(tag[4:]) == {"-"} for tag in tags
    )


def _placeholder_for_tags(tags: frozenset[str]) -> str:
    if "str_long" in tags and not (
        tags - (frozenset(("str_long", "all_dash_str")) | _MOD_PRESERVED_STR_TAGS)
    ):
        return "__LONG__"
    return "__EXPR__"


def _join_node_tags(a: frozenset[str], b: frozenset[str]) -> frozenset[str]:
    """Join two ``_NoNodeEvalVisitor`` tag sets: union may-tags, intersect must-'--' tags."""
    return ((a | b) - _MUST_DD_TAGS) | (a & b & _MUST_DD_TAGS)


def _prioritize_template_vals(
    vals: Sequence[str],
    tags: frozenset[str] = _EMPTY_TAGS,
) -> list[str]:
    """Hoist hazardous shell/node/flag/env strings ahead of benign values before capping."""
    pri_shell = [v for v in vals if _shell_cmd_has_node_eval(v)]
    pri_exe = [v for v in vals if _is_node_exe_str(v)]
    pri_flag = [v for v in vals if _is_node_eval_flag(v)]
    pri_env = [v for v in vals if _is_env_exe_str(v)]
    priority: list[str] = []
    for bucket, tag, fallback in (
        (pri_shell, "shell_node_eval", "node -e 1"),
        (pri_exe, "node_exe", "node"),
        (pri_flag, "node_flag", "--eval=1"),
        (pri_env, "env_exe", "env"),
    ):
        rep = bucket[0] if bucket else (fallback if tag in tags else None)
        if rep is not None and rep not in priority:
            priority.append(rep)
    for v in pri_shell + pri_exe + pri_flag + pri_env + list(vals):
        if v not in priority:
            priority.append(v)
        if len(priority) >= _MAX_TEMPLATE_COMBOS:
            break
    return priority[:_MAX_TEMPLATE_COMBOS]


class _NoNodeEvalVisitor(ast.NodeVisitor):
    """Scope- and branch-aware AST visitor forbidding ``node -e``/``--eval``/``-p``/``--print``."""

    def __init__(self, rel_path: str) -> None:
        self._rel_path = rel_path
        self._scopes: list[_Scope] = [_Scope()]
        self._deferred_mod_bindings: dict[str, frozenset[str]] = {}
        self._loop_break_stack: list[list[dict[str, frozenset[str]]]] = []
        self._loop_continue_stack: list[list[dict[str, frozenset[str]]]] = []
        self._loop_pass2_depth = 0
        self._try_finally_depth = 0
        self._visited_binops: set[int] = set()
        self._seen: set[int] = set()
        self.violations: list[dict[str, Any]] = []

    def _record(self, lineno: int) -> None:
        if lineno in self._seen:
            return
        self._seen.add(lineno)
        self.violations.append(
            {
                "file": self._rel_path,
                "line": lineno,
                "kind": "node_eval",
                "message": (
                    f"{self._rel_path}:{lineno}: forbidden node -e/--eval/-p/--print invocation; "
                    f"use temp-file runner (tests/_node_harness.py)"
                ),
            }
        )

    def _lookup_module_scope_bound(self, name: str) -> frozenset[str] | None:
        in_mod = name in self._scopes[0].bindings
        cur = self._scopes[0].bindings.get(name, _EMPTY_TAGS)
        if any(scope.is_deferred for scope in self._scopes):
            if name in self._deferred_mod_bindings:
                return cur | self._deferred_mod_bindings[name]
        return cur if in_mod else None

    def _lookup_enclosing_bound(
        self, scope_idx: int, name: str
    ) -> frozenset[str] | None:
        """Look up ``name`` in scopes strictly below ``scope_idx`` (``None`` if unbound)."""
        crossed_deferred = self._scopes[scope_idx].is_deferred
        for idx in range(scope_idx - 1, -1, -1):
            scope = self._scopes[idx]
            if idx == 0:
                tags = self._lookup_module_scope_bound(name)
                if tags is None:
                    return None
                return (tags - _MUST_DD_TAGS) if crossed_deferred else tags
            if scope.is_class:
                continue
            if name in scope.globals:
                tags = self._lookup_module_scope_bound(name)
                if tags is None:
                    return None
                return (
                    (tags - _MUST_DD_TAGS)
                    if (crossed_deferred or scope.is_deferred)
                    else tags
                )
            if name in scope.bindings:
                tags = scope.bindings[name]
                return (tags - _MUST_DD_TAGS) if crossed_deferred else tags
            if scope.is_deferred:
                crossed_deferred = True
        return None

    def _lookup_enclosing(self, scope_idx: int, name: str) -> frozenset[str]:
        """Look up ``name`` in scopes strictly below ``scope_idx``."""
        found = self._lookup_enclosing_bound(scope_idx, name)
        return _EMPTY_TAGS if found is None else found

    def _merge_scope_bindings(
        self,
        left: dict[str, frozenset[str]],
        right: dict[str, frozenset[str]],
    ) -> dict[str, frozenset[str]]:
        """Join two binding maps for the current scope, masking enclosing must-'--' tags."""
        merged: dict[str, frozenset[str]] = {}
        enclosing_idx = len(self._scopes) - 1
        for key in set(left) | set(right):
            if key in left and key in right:
                merged[key] = _join_node_tags(left[key], right[key])
            else:
                branch_val = left[key] if key in left else right[key]
                outer_val = (
                    self._lookup_enclosing(enclosing_idx, key) if enclosing_idx > 0 else _EMPTY_TAGS
                )
                combined = (branch_val | outer_val) - _MUST_DD_TAGS
                if combined or (outer_val & _MUST_DD_TAGS):
                    merged[key] = combined
        return merged

    def _target_scope_index_for_write(self, name: str, *, for_walrus: bool = False) -> int:
        cur_idx = len(self._scopes) - 1
        if for_walrus:
            while cur_idx > 0 and self._scopes[cur_idx].is_comp:
                cur_idx -= 1
        cur = self._scopes[cur_idx]
        if name in cur.globals:
            return 0
        if name in cur.nonlocals:
            for idx in range(cur_idx - 1, 0, -1):
                if self._scopes[idx].is_class:
                    continue
                if name in self._scopes[idx].bindings:
                    return idx
            for idx in range(cur_idx - 1, 0, -1):
                if not self._scopes[idx].is_class:
                    return idx
        return cur_idx

    def _bind(self, name: str, tags: frozenset[str], *, for_walrus: bool = False) -> None:
        target_idx = self._target_scope_index_for_write(name, for_walrus=for_walrus)
        target = self._scopes[target_idx]
        if target_idx == len(self._scopes) - 1:
            target.bindings[name] = tags
        elif name in target.bindings:
            target.bindings[name] = _join_node_tags(target.bindings[name], tags)
        else:
            outer_val = self._lookup_enclosing(target_idx, name) if target_idx > 0 else _EMPTY_TAGS
            combined = (tags | outer_val) - _MUST_DD_TAGS
            if combined or (outer_val & _MUST_DD_TAGS):
                target.bindings[name] = combined

    def _lookup_bound(self, name: str) -> frozenset[str] | None:
        top = self._scopes[-1]
        if name in top.globals:
            tags = self._lookup_module_scope_bound(name)
            if tags is None:
                return None
            if any(scope.is_deferred for scope in self._scopes[1:]):
                return tags - _MUST_DD_TAGS
            return tags
        if name in top.nonlocals:
            crossed_deferred = top.is_deferred
            for idx in range(len(self._scopes) - 2, 0, -1):
                scope = self._scopes[idx]
                if scope.is_class:
                    continue
                if name in scope.bindings:
                    tags = scope.bindings[name]
                    return (tags - _MUST_DD_TAGS) if crossed_deferred else tags
                if scope.is_deferred:
                    crossed_deferred = True
            return None
        if top is self._scopes[0]:
            return self._lookup_module_scope_bound(name)
        if name in top.bindings:
            return top.bindings[name]
        return self._lookup_enclosing_bound(len(self._scopes) - 1, name)

    def _lookup(self, name: str) -> frozenset[str]:
        found = self._lookup_bound(name)
        return _EMPTY_TAGS if found is None else found

    def _collect_deferred_mod_bindings(
        self, stmts: Sequence[ast.stmt]
    ) -> dict[str, frozenset[str]]:
        found: dict[str, frozenset[str]] = {}
        stack: list[ast.stmt] = list(stmts)
        while stack:
            cur = stack.pop()
            if isinstance(cur, ast.Import):
                for alias in cur.names:
                    local = alias.asname or alias.name.split(".", 1)[0]
                    if alias.name == "os":
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(("os_mod",))
                    elif alias.name == "shutil":
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(("shutil_mod",))
            elif isinstance(cur, ast.ImportFrom):
                mod = cur.module or ""
                for alias in cur.names:
                    if alias.name == "*":
                        if mod == "os":
                            found["system"] = found.get("system", _EMPTY_TAGS) | frozenset(
                                ("os_shell_fn",)
                            )
                            found["popen"] = found.get("popen", _EMPTY_TAGS) | frozenset(
                                ("os_shell_fn",)
                            )
                        elif mod == "shutil":
                            found["which"] = found.get("which", _EMPTY_TAGS) | frozenset(
                                ("which_fn",)
                            )
                        continue
                    local = alias.asname or alias.name
                    if mod == "os" and alias.name in ("system", "popen"):
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(("os_shell_fn",))
                    elif mod == "shutil" and alias.name == "which":
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(("which_fn",))
            elif isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            else:
                for field_name in ("body", "orelse", "finalbody"):
                    sub = getattr(cur, field_name, None)
                    if isinstance(sub, list):
                        stack.extend(sub)
                handlers = getattr(cur, "handlers", None)
                if isinstance(handlers, list):
                    for handler in handlers:
                        stack.extend(handler.body)
        return found

    def _resolve_template_strings(self, node: ast.AST, depth: int = 0) -> list[str]:
        if depth > 12:
            return []
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, ast.Name):
            tags = self._lookup(node.id)
            vals = _prioritize_template_vals(_str_values_from_tags(tags), tags)
            if vals:
                if tags & _UNK_TAGS:
                    if "__EXPR__" not in vals:
                        vals = (
                            [*vals, "__EXPR__"]
                            if len(vals) < _MAX_TEMPLATE_COMBOS
                            else [*vals[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
                        )
                elif "str_long" in tags:
                    if (
                        len(vals) < _MAX_TEMPLATE_COMBOS
                        and "__EXPR__" not in vals
                        and "__LONG__" not in vals
                    ):
                        vals = [*vals, "__LONG__"]
            return vals
        if isinstance(node, ast.Call):
            c_tags = self._expr_tags(node, depth + 1)
            out_c: list[str] = []
            if "shell_node_eval" in c_tags:
                out_c.append("node -e 1")
            if "node_exe" in c_tags:
                out_c.append("node")
            return out_c
        if isinstance(node, ast.NamedExpr):
            return self._resolve_template_strings(node.value, depth + 1)
        if isinstance(node, ast.IfExp):
            return self._resolve_branch_templates((node.body, node.orelse), depth)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                return self._resolve_branch_templates(node.values, depth)
            if isinstance(node.op, ast.And) and node.values:
                vals = self._resolve_template_strings(node.values[-1], depth + 1)
                if len(node.values) > 1 and any(
                    "str:" in pt or (pt & _UNK_TAGS) or _has_unk_len_str(pt)
                    for pt in (self._expr_tags(val, depth + 1) for val in node.values[:-1])
                ):
                    if "" not in vals:
                        vals = [*vals[: _MAX_TEMPLATE_COMBOS - 1], ""]
                return vals
            return []
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            lefts = self._resolve_template_strings(node.left, depth + 1)
            rights = self._resolve_template_strings(node.right, depth + 1)
            if not lefts and not rights:
                return []
            if not lefts:
                lefts = [self._placeholder_for_expr(node.left, depth + 1)]
            elif not rights:
                rights = [self._placeholder_for_expr(node.right, depth + 1)]
            combos: list[str] = []
            for l_val in lefts:
                for r_val in rights:
                    combos.append(l_val + r_val)
                    if len(combos) >= _MAX_TEMPLATE_COMBOS:
                        return combos
            return combos
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mult, ast.Mod)):
            m_tags = self._expr_tags(node, depth + 1)
            return _prioritize_template_vals(_str_values_from_tags(m_tags), m_tags)
        if isinstance(node, ast.JoinedStr):
            acc: list[str] = [""]
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    choices = [part.value]
                elif isinstance(part, ast.FormattedValue):
                    resolved = self._resolve_template_strings(part.value, depth + 1)
                    if part.format_spec is not None:
                        choices = list(resolved) if resolved else []
                        if "__EXPR__" not in choices:
                            choices = [*choices[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
                    else:
                        choices = (
                            list(resolved)
                            if resolved
                            else [self._placeholder_for_expr(part.value, depth + 1)]
                        )
                        if (
                            "__EXPR__" not in choices
                            and (self._expr_tags(part.value, depth + 1) & _MAYBE_INT_TAGS)
                        ):
                            choices = [*choices[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
                else:
                    choices = ["__EXPR__"]
                next_acc: list[str] = []
                for prefix in acc:
                    for ch in choices:
                        next_acc.append(prefix + ch)
                        if len(next_acc) >= _MAX_TEMPLATE_COMBOS:
                            break
                    if len(next_acc) >= _MAX_TEMPLATE_COMBOS:
                        break
                acc = next_acc
            return acc
        return []

    def _resolve_branch_templates(
        self, branches: Sequence[ast.AST], depth: int
    ) -> list[str]:
        resolved_per_branch = [
            self._resolve_template_strings(b, depth + 1) for b in branches
        ]
        if not any(resolved_per_branch):
            return []
        candidates: list[str] = []
        placeholders: list[str] = []
        for b, r in zip(branches, resolved_per_branch):
            if r:
                candidates.extend(r)
            else:
                bt = self._expr_tags(b, depth + 1)
                if bt & (_UNK_TAGS | frozenset(("str_long",))):
                    ph = _placeholder_for_tags(bt)
                    if ph not in placeholders:
                        placeholders.append(ph)
        result = _prioritize_template_vals(candidates)
        if "__EXPR__" in placeholders:
            if "__EXPR__" not in result:
                result = [*result[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
        elif "__LONG__" in placeholders:
            if (
                len(result) < _MAX_TEMPLATE_COMBOS
                and "__EXPR__" not in result
                and "__LONG__" not in result
            ):
                result = [*result, "__LONG__"]
        return result

    def _placeholder_for_expr(self, node: ast.AST, depth: int) -> str:
        return _placeholder_for_tags(self._expr_tags(node, depth + 1))

    def _classify_seq_items(self, items: Sequence[tuple[frozenset[str], bool]]) -> frozenset[str]:
        """Classify a sequence of ``(tags, is_starred)`` items into abstract command tags."""
        if not items:
            return frozenset(("cmd_empty",))
        out: set[str] = set()
        n = len(items)

        # Pass A: Single O(N) reverse pass computing suffix must-'--', eval-flag-before-'--',
        # env-option-with-arg presence, and 0/1/>=2 length reachability in O(N).
        suffix_dd = [False] * (n + 1)
        suffix_eval_before_dd = [False] * (n + 1)
        has_env_opt_arg = False
        for i in range(n - 1, -1, -1):
            t, is_star = items[i]
            item_dd = ("cmd_has_double_dash" in t) if is_star else ("double_dash" in t)
            item_eval = (
                ("cmd_eval_flag" in t or "cmd_node_eval" in t) if is_star else ("node_flag" in t)
            )
            if (not is_star and "env_opt_arg" in t) or (
                is_star and "cmd_has_env_opt_arg" in t
            ):
                has_env_opt_arg = True
            suffix_dd[i] = item_dd or suffix_dd[i + 1]
            suffix_eval_before_dd[i] = item_eval or (
                False if item_dd else suffix_eval_before_dd[i + 1]
            )
        if suffix_dd[0]:
            out.add("cmd_has_double_dash")
        if suffix_eval_before_dd[0]:
            out.add("cmd_eval_flag")
        if has_env_opt_arg:
            out.add("cmd_has_env_opt_arg")

        can_0 = True
        can_1 = False
        can_ge2 = False
        min_len = 0
        has_unknown_star = False
        for t, is_star in items:
            if not is_star:
                min_len = min(2, min_len + 1)
                can_ge2 = can_ge2 or can_1 or min_len >= 2
                can_1 = can_0
                can_0 = False
            else:
                has_str_1, has_str_ge2, has_str_unk = _str_tags_len_flags(t)
                e0 = "cmd_empty" in t or "str:" in t
                e1 = "cmd_single_arg" in t or has_str_1
                e2 = "cmd_multi_arg" in t or has_str_ge2
                e_unk = (
                    "cmd_seq" in t
                    or "unknown_container" in t
                    or "unknown_seq" in t
                    or has_str_unk
                    or not (e0 or e1 or e2)
                )
                if e_unk:
                    has_unknown_star = True
                item_min = 0 if (e_unk or e0) else (1 if e1 else 2)
                min_len = min(2, min_len + item_min)
                next_0 = can_0 and e0
                next_1 = (can_0 and e1) or (can_1 and e0)
                next_2 = (
                    can_ge2
                    or (can_1 and (e1 or e2))
                    or (can_0 and e2)
                    or min_len >= 2
                )
                can_0, can_1, can_ge2 = next_0, next_1, next_2
        if can_0:
            out.add("cmd_empty")
        if can_1:
            out.add("cmd_single_arg")
        if can_ge2:
            out.add("cmd_multi_arg")
        if has_unknown_star and min_len < 2:
            out.add("cmd_seq")

        # Pass B: O(N) worklist over (o_idx, o_exp, o_dd, started_exp, non_empty) recognizing pure
        # env-option/assign/(-u|-C, arg) sequences (cmd_env_opts / cmd_env_opts_arg),
        # option-terminated '--' (cmd_env_dd), split env-option + command tails
        # (cmd_env_tail_node / cmd_env_tail_eval), and their post-(-u|-C) arg counterparts
        # (cmd_env_arg_*). Strictly monotone on may-tags (<= 16 * (n + 1) states).
        opt_queue: list[tuple[int, bool, bool, bool, bool]] = [
            (0, False, False, False, False),
            (0, True, False, True, False),
        ]
        opt_seen: set[tuple[int, bool, bool, bool, bool]] = {
            (0, False, False, False, False),
            (0, True, False, True, False),
        }
        opt_head = 0
        while opt_head < len(opt_queue):
            o_idx, o_exp, o_dd, s_exp, non_empty = opt_queue[opt_head]
            opt_head += 1
            if o_idx == n:
                if not non_empty:
                    continue
                if o_dd:
                    out.add("cmd_env_arg_dd" if s_exp else "cmd_env_dd")
                elif o_exp:
                    out.add("cmd_env_arg_opts_arg" if s_exp else "cmd_env_opts_arg")
                else:
                    out.add("cmd_env_arg_opts" if s_exp else "cmd_env_opts")
                continue
            t, is_star = items[o_idx]
            if o_exp:
                if is_star and ("cmd_empty" in t or "str:" in t):
                    nxt = (o_idx + 1, True, False, s_exp, non_empty)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                has_str_1, _, has_str_unk = _str_tags_len_flags(t) if is_star else (False, False, False)
                if (not is_star) or ("cmd_single_arg" in t) or has_str_1 or has_str_unk:
                    nxt = (o_idx + 1, False, False, s_exp, True)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                if is_star:
                    if "cmd_env_arg_tail_eval" in t:
                        out.add("cmd_env_arg_tail_eval" if s_exp else "cmd_env_tail_eval")
                    if "cmd_env_arg_tail_node" in t:
                        if suffix_eval_before_dd[o_idx + 1]:
                            out.add("cmd_env_arg_tail_eval" if s_exp else "cmd_env_tail_eval")
                        if not suffix_dd[o_idx + 1]:
                            out.add("cmd_env_arg_tail_node" if s_exp else "cmd_env_tail_node")
                    if "cmd_env_arg_opts" in t:
                        nxt = (o_idx + 1, False, False, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if "cmd_env_arg_opts_arg" in t:
                        nxt = (o_idx + 1, True, False, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if "cmd_env_arg_dd" in t:
                        nxt = (o_idx + 1, False, True, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                continue

            # 1. Stop-here tail command checks (for split env option + command tails).
            tail_eval_tag = "cmd_env_arg_tail_eval" if s_exp else "cmd_env_tail_eval"
            tail_node_tag = "cmd_env_arg_tail_node" if s_exp else "cmd_env_tail_node"
            if is_star and ("cmd_node_eval" in t or (not o_dd and "cmd_env_tail_eval" in t)):
                out.add(tail_eval_tag)
            if not o_dd and (
                (not is_star and "shell_node_eval" in t)
                or (is_star and "cmd_shell_node_eval" in t)
            ):
                out.add(tail_eval_tag)
            if (not is_star and "node_exe" in t) or (
                is_star and ("cmd_node" in t or (not o_dd and "cmd_env_tail_node" in t))
            ):
                if suffix_eval_before_dd[o_idx + 1]:
                    out.add(tail_eval_tag)
                if not suffix_dd[o_idx + 1]:
                    out.add(tail_node_tag)

            if o_dd:
                if is_star:
                    if "cmd_empty" in t or "str:" in t:
                        nxt = (o_idx + 1, False, True, s_exp, non_empty)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if "cmd_env_prefix" in t or "cmd_env_exe_dd" in t:
                        nxt = (o_idx + 1, False, True, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if "cmd_env_exe" in t:
                        nxt = (o_idx + 1, False, False, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if "cmd_env_exe_arg" in t:
                        nxt = (o_idx + 1, True, False, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                else:
                    if "env_assign" in t:
                        nxt = (o_idx + 1, False, True, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if "env_exe" in t:
                        nxt = (o_idx + 1, False, False, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                continue

            # 2. Consume env options / assigns / nested env / '--' (strictly monotone).
            if is_star:
                if "cmd_empty" in t or "str:" in t:
                    nxt = (o_idx + 1, False, False, s_exp, non_empty)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                if (
                    "cmd_env_opts" in t
                    or "cmd_env_prefix" in t
                    or "cmd_env_exe" in t
                    or _has_all_dash_str(t)
                ):
                    nxt = (o_idx + 1, False, False, s_exp, True)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                if "cmd_env_opts_arg" in t or "cmd_env_exe_arg" in t:
                    nxt = (o_idx + 1, True, False, s_exp, True)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                if "cmd_env_dd" in t or "cmd_env_exe_dd" in t:
                    nxt = (o_idx + 1, False, True, s_exp, True)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                continue
            if "double_dash" in t or "str:--" in t:
                nxt = (o_idx + 1, False, True, s_exp, True)
                if nxt not in opt_seen:
                    opt_seen.add(nxt)
                    opt_queue.append(nxt)
            if "env_assign" in t or "env_opt" in t or "env_exe" in t:
                nxt = (o_idx + 1, False, False, s_exp, True)
                if nxt not in opt_seen:
                    opt_seen.add(nxt)
                    opt_queue.append(nxt)
            if "env_opt_arg" in t:
                nxt = (o_idx + 1, True, False, s_exp, True)
                if nxt not in opt_seen:
                    opt_seen.add(nxt)
                    opt_queue.append(nxt)

        # Pass C: O(N) BFS worklist over (idx, saw_env, saw_env_exe, in_env_opts, expect_arg)
        # exploring BOTH stop-here command classification (O(1) via suffix arrays) AND
        # strictly monotone consume-and-advance env prefix transitions (<= 16 * (n + 1) states).
        work: list[tuple[int, bool, bool, bool, bool]] = [(0, False, False, False, False)]
        visited: set[tuple[int, bool, bool, bool, bool]] = {(0, False, False, False, False)}
        w_head = 0
        while w_head < len(work):
            idx, saw_env, saw_env_exe, in_env_opts, exp_arg = work[w_head]
            w_head += 1
            if idx == n:
                if saw_env and not saw_env_exe:
                    out.add("cmd_env_prefix")
                if saw_env_exe:
                    if exp_arg:
                        out.add("cmd_env_exe_arg")
                    elif in_env_opts:
                        out.add("cmd_env_exe")
                    else:
                        out.add("cmd_env_exe_dd")
                continue

            t, is_star = items[idx]
            if exp_arg:
                if is_star and ("cmd_empty" in t or "str:" in t):
                    st = (idx + 1, saw_env, saw_env_exe, in_env_opts, True)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                has_str_1, _, has_str_unk = _str_tags_len_flags(t) if is_star else (False, False, False)
                if (not is_star) or ("cmd_single_arg" in t) or has_str_1 or has_str_unk:
                    st = (idx + 1, saw_env, saw_env_exe, in_env_opts, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if is_star and saw_env_exe and in_env_opts:
                    if "cmd_env_arg_tail_eval" in t:
                        out.add("cmd_node_eval")
                    if "cmd_env_arg_tail_node" in t:
                        if suffix_eval_before_dd[idx + 1]:
                            out.add("cmd_node_eval")
                        if not suffix_dd[idx + 1]:
                            out.add("cmd_node")
                    if "cmd_env_arg_opts" in t:
                        st = (idx + 1, True, True, True, False)
                        if st not in visited:
                            visited.add(st)
                            work.append(st)
                    if "cmd_env_arg_opts_arg" in t:
                        st = (idx + 1, True, True, True, True)
                        if st not in visited:
                            visited.add(st)
                            work.append(st)
                    if "cmd_env_arg_dd" in t:
                        st = (idx + 1, True, True, False, False)
                        if st not in visited:
                            visited.add(st)
                            work.append(st)
                continue

            # 1. Stop-here command-head classification at items[idx:] (O(1) via suffix arrays).
            if (not is_star and "shell_node_eval" in t) or (
                is_star and "cmd_shell_node_eval" in t
            ):
                if saw_env_exe and in_env_opts:
                    out.add("cmd_node_eval")
                elif not saw_env_exe:
                    out.add("cmd_shell_node_eval")
            if saw_env_exe and in_env_opts and is_star:
                if "cmd_env_tail_eval" in t:
                    out.add("cmd_node_eval")
                if "cmd_env_tail_node" in t:
                    if suffix_eval_before_dd[idx + 1]:
                        out.add("cmd_node_eval")
                    if not suffix_dd[idx + 1]:
                        out.add("cmd_node")
            if is_star and "cmd_node_eval" in t:
                out.add("cmd_node_eval")
            if (not is_star and "node_exe" in t) or (is_star and "cmd_node" in t):
                if suffix_eval_before_dd[idx + 1]:
                    out.add("cmd_node_eval")
                if not suffix_dd[idx + 1]:
                    out.add("cmd_node")

            # 2. Consume-and-advance env prefix transitions (strictly monotone on may-tags).
            if not in_env_opts:
                if is_star and ("cmd_empty" in t or "str:" in t):
                    st = (idx + 1, saw_env, saw_env_exe, False, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if (not is_star and "env_assign" in t) or (is_star and "cmd_env_prefix" in t):
                    st = (idx + 1, True, saw_env_exe, False, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if (not is_star and "env_exe" in t) or (is_star and "cmd_env_exe" in t):
                    st = (idx + 1, True, True, True, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if is_star and "cmd_env_exe_arg" in t:
                    st = (idx + 1, True, True, True, True)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if is_star and "cmd_env_exe_dd" in t:
                    st = (idx + 1, True, True, False, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
            else:
                if is_star and ("cmd_empty" in t or "str:" in t):
                    st = (idx + 1, saw_env, saw_env_exe, True, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if (not is_star and ("double_dash" in t or "str:--" in t)) or (
                    is_star and ("cmd_env_dd" in t or "cmd_env_exe_dd" in t)
                ):
                    st = (idx + 1, True, True, False, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if (
                    not is_star and ("env_assign" in t or "env_opt" in t or "env_exe" in t)
                ) or (
                    is_star
                    and (
                        "cmd_env_opts" in t
                        or "cmd_env_prefix" in t
                        or "cmd_env_exe" in t
                        or _has_all_dash_str(t)
                    )
                ):
                    st = (idx + 1, True, True, True, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if (not is_star and "env_opt_arg" in t) or (
                    is_star and ("cmd_env_opts_arg" in t or "cmd_env_exe_arg" in t)
                ):
                    st = (idx + 1, True, True, True, True)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)

        return frozenset(out)

    def _seq_items_from_elts(
        self, elts: Sequence[ast.AST], depth: int = 0
    ) -> list[tuple[frozenset[str], bool]]:
        if depth > 16:
            return []
        items: list[tuple[frozenset[str], bool]] = []
        for elt in elts:
            if isinstance(elt, ast.Starred):
                if isinstance(elt.value, (ast.List, ast.Tuple)):
                    items.extend(self._seq_items_from_elts(elt.value.elts, depth + 1))
                else:
                    items.append((self._expr_tags(elt.value, depth + 1), True))
            else:
                items.append((self._expr_tags(elt, depth + 1), False))
        return items

    def _visit_and_extract_seq_items(
        self, elt: ast.AST, depth: int = 0
    ) -> list[tuple[frozenset[str], bool]]:
        if depth > 16:
            self.visit(elt)
            return []
        if isinstance(elt, ast.Starred):
            if isinstance(elt.value, (ast.List, ast.Tuple)):
                out_items: list[tuple[frozenset[str], bool]] = []
                for sub in elt.value.elts:
                    out_items.extend(self._visit_and_extract_seq_items(sub, depth + 1))
                return out_items
            self.visit(elt.value)
            return [(self._expr_tags(elt.value, depth + 1), True)]
        self.visit(elt)
        return [(self._expr_tags(elt, depth + 1), False)]

    def _expr_tags(self, node: ast.AST, depth: int = 0) -> frozenset[str]:
        if depth > 16:
            return _UNK_CONTAINER_TAGS
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return _tags_for_str_value(node.value)
            if isinstance(node.value, bytes):
                if len(node.value) == 0:
                    return frozenset(("cmd_empty",))
                if len(node.value) == 1:
                    return frozenset(("cmd_single_arg",))
                return frozenset(("cmd_multi_arg",))
            if isinstance(node.value, int):
                return _MAYBE_INT_TAGS
            return _EMPTY_TAGS
        if isinstance(node, ast.Name):
            found = self._lookup_bound(node.id)
            return _UNK_CONTAINER_TAGS if found is None else found
        if isinstance(node, ast.NamedExpr):
            return self._expr_tags(node.value, depth + 1)
        if isinstance(node, ast.IfExp):
            return _join_node_tags(
                self._expr_tags(node.body, depth + 1),
                self._expr_tags(node.orelse, depth + 1),
            )
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                if not node.values:
                    return _EMPTY_TAGS
                acc = self._expr_tags(node.values[0], depth + 1)
                for val in node.values[1:]:
                    acc = _join_node_tags(acc, self._expr_tags(val, depth + 1))
                return acc
            if isinstance(node.op, ast.And) and node.values:
                last_t = self._expr_tags(node.values[-1], depth + 1)
                if len(node.values) > 1:
                    res = last_t - _MUST_DD_TAGS
                    prev_tags = [self._expr_tags(val, depth + 1) for val in node.values[:-1]]
                    if any(pt & _META_TAGS for pt in prev_tags):
                        res = res | _MAYBE_INT_TAGS
                    if any(
                        "cmd_empty" in pt
                        or "cmd_seq" in pt
                        or (pt & _UNK_TAGS)
                        or _has_unk_len_str(pt)
                        for pt in prev_tags
                    ):
                        res = res | frozenset(("cmd_empty",))
                    if any(
                        "str:" in pt or (pt & _UNK_TAGS) or _has_unk_len_str(pt)
                        for pt in prev_tags
                    ):
                        res = res | frozenset(("str:",))
                    return res
                return last_t
            return _EMPTY_TAGS
        if isinstance(node, ast.JoinedStr):
            tags: set[str] = set()
            for s in self._resolve_template_strings(node, depth + 1):
                tags.update(_tags_for_str_value(s) - _MUST_DD_TAGS)
            if (
                len(node.values) == 1
                and isinstance(node.values[0], ast.Constant)
                and node.values[0].value == "--"
            ):
                tags.add("double_dash")
            return frozenset(tags)
        if isinstance(node, (ast.UnaryOp, ast.Compare)):
            return _MAYBE_INT_TAGS
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left_t = self._expr_tags(node.left, depth + 1)
            right_t = self._expr_tags(node.right, depth + 1)
            left_can_be_int = bool(left_t & _META_TAGS)
            right_can_be_int = bool(right_t & _META_TAGS)
            if (
                _resolve_int_const(node.left) is not None
                or _resolve_int_const(node.right) is not None
            ):
                return (
                    _MAYBE_INT_TAGS
                    if (left_can_be_int and right_can_be_int)
                    else _EMPTY_TAGS
                )
            has_seq_add = any(t.startswith("cmd_") for t in left_t) or any(
                t.startswith("cmd_") for t in right_t
            )
            tags = (
                set(self._classify_seq_items([(left_t, True), (right_t, True)]))
                if has_seq_add
                else set()
            )
            for s in self._resolve_template_strings(node, depth + 1):
                tags.update(_tags_for_str_value(s) - _MUST_DD_TAGS)
            if _resolve_str_const(node) == "--":
                tags.add("double_dash")
            if "shell_node_eval" in left_t or "shell_node_eval" in right_t:
                tags.add("shell_node_eval")
            if "str_long" in left_t or "str_long" in right_t:
                tags.add("str_long")
            if _has_all_dash_str(left_t) and _has_all_dash_str(right_t):
                tags.add("all_dash_str")
            if not has_seq_add and (left_t & _UNK_TAGS) and (right_t & _UNK_TAGS):
                tags.add("unknown_seq")
            if left_can_be_int and right_can_be_int:
                tags.add("maybe_int")
            tags.discard("unknown_container")
            return frozenset(tags)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            left_t = self._expr_tags(node.left, depth + 1)
            right_t = self._expr_tags(node.right, depth + 1)
            return self._eval_binop_mult(node.left, left_t, node.right, right_t, depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            left_t = self._expr_tags(node.left, depth + 1)
            right_t = self._expr_tags(node.right, depth + 1)
            tags_or: set[str] = set()
            if "unknown_container" in left_t or "unknown_container" in right_t:
                tags_or.add("unknown_container")
            if bool(left_t & _SET_OP_TAGS) and bool(right_t & _SET_OP_TAGS):
                if ("cmd_empty" in left_t or "cmd_seq" in left_t) and (
                    "cmd_empty" in right_t or "cmd_seq" in right_t
                ):
                    tags_or.update(("cmd_empty", "cmd_single_arg", "cmd_seq"))
                else:
                    tags_or.update(("cmd_single_arg", "cmd_multi_arg"))
            if (
                (bool(left_t & _SET_OP_TAGS) and bool(right_t & _UNK_TAGS))
                or (bool(right_t & _SET_OP_TAGS) and bool(left_t & _UNK_TAGS))
                or (bool(left_t & _UNK_SEQ_TAGS) and bool(right_t & _UNK_SEQ_TAGS))
            ):
                tags_or.add("unknown_seq")
            if bool(left_t & _META_TAGS) and bool(right_t & _META_TAGS):
                tags_or.add("maybe_int")
            return frozenset(tags_or)
        if isinstance(node, ast.BinOp) and isinstance(
            node.op,
            (
                ast.Sub,
                ast.FloorDiv,
                ast.Mod,
                ast.Pow,
                ast.LShift,
                ast.RShift,
                ast.BitXor,
                ast.BitAnd,
            ),
        ):
            left_t = self._expr_tags(node.left, depth + 1)
            right_t = self._expr_tags(node.right, depth + 1)
            left_can_be_int = bool(left_t & _META_TAGS)
            right_can_be_int = bool(right_t & _META_TAGS)
            if isinstance(node.op, ast.Mod):
                is_fmt = bool(left_t & _UNK_TAGS) or bool(left_t - _META_TAGS)
                if left_can_be_int and right_can_be_int:
                    res_mod = (_UNK_SEQ_TAGS | _MAYBE_INT_TAGS) if is_fmt else _MAYBE_INT_TAGS
                else:
                    res_mod = _UNK_SEQ_TAGS if is_fmt else _EMPTY_TAGS
                res_mod = res_mod | (left_t & _MOD_PRESERVED_STR_TAGS)
                if any(tag.startswith("str:") or tag == "str_long" for tag in left_t):
                    res_mod = res_mod | frozenset(("str:__EXPR__",))
                return res_mod
            if isinstance(node.op, (ast.Sub, ast.BitXor, ast.BitAnd)):
                both_set_like = bool(left_t & _SET_OP_TAGS) and bool(right_t & _SET_OP_TAGS)
                one_set_one_unk = (
                    (bool(left_t & _SET_OP_TAGS) and bool(right_t & _UNK_TAGS))
                    or (bool(right_t & _SET_OP_TAGS) and bool(left_t & _UNK_TAGS))
                )
                if both_set_like or one_set_one_unk:
                    res_set = frozenset(("cmd_empty", "cmd_single_arg", "cmd_seq"))
                    return (
                        (res_set | _MAYBE_INT_TAGS)
                        if (left_can_be_int and right_can_be_int)
                        else res_set
                    )
                if left_can_be_int and right_can_be_int:
                    if bool(left_t & _UNK_TAGS) and bool(right_t & _UNK_TAGS):
                        return _UNK_SEQ_TAGS | _MAYBE_INT_TAGS
                    return _MAYBE_INT_TAGS
                if bool(left_t & _UNK_TAGS) and bool(right_t & _UNK_TAGS):
                    return _UNK_SEQ_TAGS
                return _EMPTY_TAGS
            if not (left_can_be_int and right_can_be_int):
                return _EMPTY_TAGS
            return _MAYBE_INT_TAGS
        if isinstance(node, (ast.List, ast.Tuple)):
            return self._classify_seq_items(self._seq_items_from_elts(node.elts, depth + 1))
        if isinstance(node, ast.Set):
            items = self._seq_items_from_elts(node.elts, depth + 1)
            if not items:
                return frozenset(("cmd_empty",))
            if len(items) == 1 and not items[0][1]:
                return self._classify_seq_items(items)
            no_dd = [(t - _MUST_DD_TAGS, is_star) for t, is_star in items]
            res = set(self._classify_seq_items(no_dd))
            if len(no_dd) >= 2:
                res.update(self._classify_seq_items(no_dd[::-1]))
            if any(
                ("cmd_has_double_dash" in t) if is_star else ("double_dash" in t)
                for t, is_star in items
            ):
                res.add("cmd_has_double_dash")
            if "cmd_multi_arg" in res:
                res.add("cmd_single_arg")
            return frozenset(res)
        if isinstance(node, (ast.ListComp, ast.SetComp)):
            return frozenset(("cmd_seq",))
        if isinstance(
            node, (ast.Dict, ast.DictComp, ast.Subscript, ast.Await, ast.Yield, ast.YieldFrom)
        ):
            return _UNK_CONTAINER_TAGS
        if isinstance(node, ast.Attribute):
            base_t = self._expr_tags(node.value, depth + 1)
            tags = set()
            if "os_mod" in base_t and node.attr in ("system", "popen"):
                tags.add("os_shell_fn")
            if "shutil_mod" in base_t and node.attr == "which":
                tags.add("which_fn")
            if tags:
                return frozenset(tags)
            return _UNK_CONTAINER_TAGS
        if isinstance(node, ast.Call):
            fn_t = self._expr_tags(node.func, depth + 1)
            is_which = (
                "which_fn" in fn_t
                or (isinstance(node.func, ast.Name) and node.func.id == "which")
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "which")
            )
            if is_which:
                cmd_arg = node.args[0] if node.args else None
                if cmd_arg is None:
                    for kw in node.keywords:
                        if kw.arg == "cmd":
                            cmd_arg = kw.value
                            break
                if cmd_arg is not None and "node_exe" in self._expr_tags(cmd_arg, depth + 1):
                    return frozenset(("node_exe",))
            return _UNK_CONTAINER_TAGS
        return _EMPTY_TAGS

    def _shadow_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self._bind(target.id, _UNK_CONTAINER_TAGS)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._shadow_target(elt)
        elif isinstance(target, ast.Starred):
            if isinstance(target.value, ast.Name):
                self._bind(target.value.id, frozenset(("cmd_seq",)))
            else:
                self._shadow_target(target.value)

    def _snapshot_rhs(self, node: ast.AST) -> tuple[frozenset[str], tuple[Any, ...] | None]:
        tags = self._expr_tags(node)
        if isinstance(node, (ast.Tuple, ast.List)) and not any(
            isinstance(elt, ast.Starred) for elt in node.elts
        ):
            return tags, tuple(self._snapshot_rhs(elt) for elt in node.elts)
        return tags, None

    def _apply_rhs_snapshot(
        self,
        target: ast.AST,
        snap: tuple[frozenset[str], tuple[Any, ...] | None],
        *,
        for_walrus: bool = False,
    ) -> None:
        tags, sub = snap
        if isinstance(target, ast.Name):
            self._bind(target.id, tags, for_walrus=for_walrus)
            return
        if isinstance(target, (ast.Tuple, ast.List)) and sub is not None:
            starred_indices = [
                idx for idx, elt in enumerate(target.elts) if isinstance(elt, ast.Starred)
            ]
            if not starred_indices and len(target.elts) == len(sub):
                for tgt_elt, snap_elt in zip(target.elts, sub):
                    self._apply_rhs_snapshot(tgt_elt, snap_elt, for_walrus=for_walrus)
                return
            if len(starred_indices) == 1 and len(sub) >= len(target.elts) - 1:
                s_idx = starred_indices[0]
                for tgt_elt, snap_elt in zip(target.elts[:s_idx], sub[:s_idx]):
                    self._apply_rhs_snapshot(tgt_elt, snap_elt, for_walrus=for_walrus)
                self._shadow_target(target.elts[s_idx])
                suffix_len = len(target.elts) - 1 - s_idx
                if suffix_len > 0:
                    for tgt_elt, snap_elt in zip(
                        target.elts[s_idx + 1 :], sub[len(sub) - suffix_len :]
                    ):
                        self._apply_rhs_snapshot(tgt_elt, snap_elt, for_walrus=for_walrus)
                return
        self._shadow_target(target)

    def _flatten_seq_concat(self, node: ast.AST, seen: set[int]) -> list[ast.AST] | None:
        if isinstance(node, (ast.List, ast.Tuple)):
            return list(node.elts)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._flatten_seq_concat(node.left, seen)
            right = self._flatten_seq_concat(node.right, seen)
            if left is not None and right is not None:
                seen.add(id(node))
                return left + right
        return None

    def visit_Module(self, node: ast.Module) -> None:
        self._deferred_mod_bindings = self._collect_deferred_mod_bindings(node.body)
        for stmt in node.body:
            self.visit(stmt)

    def visit_Global(self, node: ast.Global) -> None:
        self._scopes[-1].globals.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self._scopes[-1].nonlocals.update(node.names)

    def visit_Break(self, node: ast.Break) -> None:
        if self._loop_break_stack:
            self._loop_break_stack[-1].append(dict(self._scopes[-1].bindings))

    def visit_Continue(self, node: ast.Continue) -> None:
        if self._loop_continue_stack:
            self._loop_continue_stack[-1].append(dict(self._scopes[-1].bindings))

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            if alias.name == "os":
                self._bind(local, frozenset(("os_mod",)))
            elif alias.name == "shutil":
                self._bind(local, frozenset(("shutil_mod",)))
            else:
                self._bind(local, _EMPTY_TAGS)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                if mod == "os":
                    self._bind("system", frozenset(("os_shell_fn",)))
                    self._bind("popen", frozenset(("os_shell_fn",)))
                elif mod == "shutil":
                    self._bind("which", frozenset(("which_fn",)))
                continue
            local = alias.asname or alias.name
            if mod == "os" and alias.name in ("system", "popen"):
                self._bind(local, frozenset(("os_shell_fn",)))
            elif mod == "shutil" and alias.name == "which":
                self._bind(local, frozenset(("which_fn",)))
            else:
                self._bind(local, _UNK_CONTAINER_TAGS)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        snap = self._snapshot_rhs(node.value)
        for target in node.targets:
            self.visit(target)
            self._apply_rhs_snapshot(target, snap)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.annotation is not None:
            self.visit(node.annotation)
        if node.value is not None:
            self.visit(node.value)
            snap = self._snapshot_rhs(node.value)
            self.visit(node.target)
            self._apply_rhs_snapshot(node.target, snap)
        else:
            self.visit(node.target)

    def _apply_seq_append(
        self, cur_t: frozenset[str], arg0_t: frozenset[str]
    ) -> tuple[bool, frozenset[str]]:
        seq_t = self._classify_seq_items([(cur_t, True), (arg0_t, False)])
        triggered = "cmd_node_eval" in seq_t and "cmd_node_eval" not in cur_t
        return triggered, seq_t

    def _apply_seq_extend(
        self, cur_t: frozenset[str], rhs_t: frozenset[str]
    ) -> tuple[bool, frozenset[str]]:
        seq_t = self._classify_seq_items([(cur_t, True), (rhs_t, True)])
        triggered = "cmd_node_eval" in seq_t and "cmd_node_eval" not in cur_t
        return triggered, seq_t

    def _apply_seq_mult(self, cur_t: frozenset[str], k: int | None) -> frozenset[str]:
        had_unk = bool(cur_t & _UNK_TAGS)
        clean_t = cur_t - _META_TAGS
        has_non_empty_cmd = any(t.startswith("cmd_") and t != "cmd_empty" for t in clean_t)
        if had_unk and has_non_empty_cmd:
            clean_t = clean_t | frozenset(("cmd_seq",))
        has_seq = any(t.startswith("cmd_") for t in clean_t)
        non_seq = {t for t in clean_t if not t.startswith("cmd_")}
        if k is None:
            out_dyn: set[str] = set(clean_t - _MUST_DD_TAGS)
            if has_seq or had_unk or not non_seq:
                out_dyn.add("cmd_empty")
            if non_seq:
                out_dyn.add("str:")
            if had_unk and not has_non_empty_cmd:
                out_dyn.add("unknown_seq")
            if clean_t:
                out_dyn.update(
                    (self._apply_seq_mult(clean_t, 2) | self._apply_seq_mult(clean_t, 3))
                    - _MUST_DD_TAGS
                )
            return frozenset(out_dyn)
        if k <= 0:
            tags_0: set[str] = set()
            if has_seq or had_unk or not non_seq:
                tags_0.add("cmd_empty")
            if non_seq:
                tags_0.add("str:")
            return frozenset(tags_0)
        if k == 1:
            if had_unk and not has_non_empty_cmd:
                return clean_t | _UNK_SEQ_TAGS
            return clean_t
        out: set[str] = set()
        if has_seq:
            reps = 2 if (k % 2 == 0) else 3
            out.update(self._classify_seq_items([(clean_t, True)] * reps))
        if non_seq:
            cur_strs = _prioritize_template_vals(_str_values_from_tags(clean_t), clean_t)
            for s in cur_strs:
                if not s:
                    out.update(_tags_for_str_value("") - _MUST_DD_TAGS)
                elif len(s) * k <= _MAX_TRACKED_STR_LEN:
                    out.update(_tags_for_str_value(s * k) - _MUST_DD_TAGS)
                else:
                    clen, has_expr, has_long = _str_tag_len_info(f"str:{s}")
                    if has_expr and not has_long and clen == 0:
                        out.add("str:__EXPR__")
                    else:
                        out.add("str_long")
                    if set(s) == {"-"}:
                        out.add("all_dash_str")
                    if s.startswith(_NODE_EVAL_FLAG_PREFIXES):
                        out.add("node_flag")
                    if _ENV_ASSIGN_RE.match(s):
                        out.add("env_assign")
            if "str_long" in non_seq:
                out.add("str_long")
                if "node_flag" in non_seq:
                    out.add("node_flag")
                if "env_assign" in non_seq:
                    out.add("env_assign")
            if "all_dash_str" in non_seq:
                out.add("all_dash_str")
            if "shell_node_eval" in non_seq:
                out.add("shell_node_eval")
        if had_unk and not has_non_empty_cmd:
            out.add("unknown_seq")
        return frozenset(out)

    def _eval_binop_mult(
        self,
        left_node: ast.AST,
        left_t: frozenset[str],
        right_node: ast.AST,
        right_t: frozenset[str],
        depth: int = 0,
    ) -> frozenset[str]:
        left_k = _resolve_int_const(left_node)
        right_k = _resolve_int_const(right_node)
        left_eff = left_t - _META_TAGS
        right_eff = right_t - _META_TAGS
        left_can_be_int = (left_k is not None) or bool(left_t & _META_TAGS)
        right_can_be_int = (right_k is not None) or bool(right_t & _META_TAGS)
        int_result = _MAYBE_INT_TAGS if (left_can_be_int and right_can_be_int) else _EMPTY_TAGS
        if left_k is not None and right_k is not None:
            return int_result
        if right_k is not None:
            if right_k >= 2 and isinstance(left_node, (ast.List, ast.Tuple)):
                reps = 2 if (right_k % 2 == 0) else 3
                return (
                    self._classify_seq_items(
                        self._seq_items_from_elts(left_node.elts, depth + 1) * reps
                    )
                    | int_result
                )
            if (
                left_eff
                or (left_t & _UNK_TAGS)
                or (right_k <= 0 and isinstance(left_node, (ast.List, ast.Tuple)))
            ):
                return self._apply_seq_mult(left_t, right_k) | int_result
            return int_result
        if left_k is not None:
            if left_k >= 2 and isinstance(right_node, (ast.List, ast.Tuple)):
                reps = 2 if (left_k % 2 == 0) else 3
                return (
                    self._classify_seq_items(
                        self._seq_items_from_elts(right_node.elts, depth + 1) * reps
                    )
                    | int_result
                )
            if (
                right_eff
                or (right_t & _UNK_TAGS)
                or (left_k <= 0 and isinstance(right_node, (ast.List, ast.Tuple)))
            ):
                return self._apply_seq_mult(right_t, left_k) | int_result
            return int_result
        out_m: set[str] = set(int_result)
        left_non_empty = any(t != "cmd_empty" for t in left_eff) or isinstance(
            left_node, (ast.List, ast.Tuple)
        )
        right_non_empty = any(t != "cmd_empty" for t in right_eff) or isinstance(
            right_node, (ast.List, ast.Tuple)
        )
        if right_can_be_int and (
            left_non_empty or (left_t & _UNK_TAGS) or "cmd_empty" in left_eff
        ):
            out_m.update(self._apply_seq_mult(left_t, None))
        if left_can_be_int and (
            right_non_empty or (right_t & _UNK_TAGS) or "cmd_empty" in right_eff
        ):
            out_m.update(self._apply_seq_mult(right_t, None))
        return frozenset(out_m)

    def _resolve_scope_index_for_read(self, name: str) -> int | None:
        top = self._scopes[-1]
        if name in top.globals:
            return 0
        if name in top.nonlocals:
            for idx in range(len(self._scopes) - 2, 0, -1):
                scope = self._scopes[idx]
                if scope.is_class:
                    continue
                if name in scope.bindings:
                    return idx
            return None
        if name in top.bindings:
            return len(self._scopes) - 1
        for idx in range(len(self._scopes) - 2, -1, -1):
            scope = self._scopes[idx]
            if idx > 0 and scope.is_class:
                continue
            if idx > 0 and name in scope.globals:
                return 0
            if name in scope.bindings:
                return idx
        return None

    def _unbind_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            target_idx = self._target_scope_index_for_write(target.id)
            scope = self._scopes[target_idx]
            if target_idx == len(self._scopes) - 1:
                if scope is self._scopes[0] or scope.is_class:
                    scope.bindings.pop(target.id, None)
                else:
                    # Function-local delete keeps outer must-'--' masked.
                    scope.bindings[target.id] = _EMPTY_TAGS
            elif target.id in scope.bindings:
                scope.bindings[target.id] = (
                    scope.bindings[target.id] - _MUST_DD_TAGS - frozenset(("str:--",))
                )
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            name = target.value.id
            target_idx = self._resolve_scope_index_for_read(name)
            if target_idx is None:
                if name in self._scopes[-1].nonlocals:
                    for idx in range(len(self._scopes) - 2, 0, -1):
                        if not self._scopes[idx].is_class:
                            target_idx = idx
                            break
                    if target_idx is None:
                        return
                else:
                    target_idx = 0
            scope = self._scopes[target_idx]
            cur_t = (
                scope.bindings[name]
                if name in scope.bindings
                else _UNK_CONTAINER_TAGS
            )
            is_local = target_idx == len(self._scopes) - 1
            is_unk_container = "unknown_container" in cur_t
            is_unk_seq = "unknown_seq" in cur_t
            has_seq = (
                any(t.startswith("cmd_") for t in cur_t)
                or is_unk_container
                or is_unk_seq
            )
            is_ast_slice = isinstance(target.slice, ast.Slice)
            idx_k = None if is_ast_slice else _resolve_int_const(target.slice)
            may_be_slice = is_ast_slice or idx_k is None
            is_full_slice = (
                is_ast_slice
                and target.slice.lower is None
                and target.slice.upper is None
                and target.slice.step is None
            )
            if is_full_slice:
                if is_unk_container:
                    empty_t = frozenset(
                        ("cmd_empty", "cmd_single_arg", "cmd_seq", "unknown_container")
                    )
                elif has_seq:
                    empty_t = frozenset(("cmd_empty",))
                else:
                    empty_t = _EMPTY_TAGS
                scope.bindings[name] = (
                    empty_t if is_local else _join_node_tags(cur_t, empty_t)
                )
            else:
                has_multi_or_unknown = (
                    "cmd_multi_arg" in cur_t
                    or "cmd_seq" in cur_t
                    or is_unk_container
                    or is_unk_seq
                )
                if may_be_slice:
                    mod = set(
                        cur_t
                        - _MUST_DD_TAGS
                        - _UNK_SEQ_TAGS
                        - frozenset(("str:", "str_long", "all_dash_str"))
                    )
                    if is_unk_container:
                        mod.update(("cmd_seq", "unknown_container"))
                    elif is_unk_seq:
                        mod.add("cmd_seq")
                    if has_seq:
                        mod.add("cmd_empty")
                    if has_multi_or_unknown:
                        mod.add("cmd_single_arg")
                    if "cmd_env_opts_arg" in cur_t or "cmd_env_dd" in cur_t:
                        mod.add("cmd_env_opts")
                    if "cmd_env_arg_opts_arg" in cur_t or "cmd_env_arg_dd" in cur_t:
                        mod.add("cmd_env_arg_opts")
                    if "cmd_env_exe_arg" in cur_t or "cmd_env_exe_dd" in cur_t:
                        mod.add("cmd_env_exe")
                elif not has_multi_or_unknown:
                    mod = {
                        t
                        for t in cur_t
                        if not t.startswith("cmd_")
                        and t not in ("str:", "str_long", "all_dash_str")
                    }
                    if has_seq and "cmd_single_arg" in cur_t and idx_k in (0, -1):
                        mod.add("cmd_empty")
                else:
                    drop_tags = _MUST_DD_TAGS | _UNK_SEQ_TAGS | frozenset(
                        (
                            "str:",
                            "str_long",
                            "all_dash_str",
                            "cmd_empty",
                            "cmd_single_arg",
                            "cmd_has_env_opt_arg",
                            "cmd_env_dd",
                            "cmd_env_opts_arg",
                            "cmd_env_arg_opts",
                            "cmd_env_arg_opts_arg",
                            "cmd_env_arg_dd",
                        )
                    )
                    mod = set(cur_t - drop_tags)
                    if is_unk_container:
                        mod.update(("cmd_seq", "unknown_container"))
                    elif is_unk_seq:
                        mod.add("cmd_seq")
                    if has_seq and (
                        is_unk_container
                        or (
                            idx_k in (0, -1)
                            and (
                                "cmd_single_arg" in cur_t
                                or "cmd_seq" in cur_t
                                or is_unk_seq
                            )
                        )
                    ):
                        mod.add("cmd_empty")
                    mod.add("cmd_single_arg")
                    if "cmd_env_opts_arg" in cur_t:
                        mod.update(("cmd_env_opts", "cmd_env_opts_arg"))
                    if "cmd_env_dd" in cur_t:
                        mod.add("cmd_env_opts")
                    if "cmd_env_arg_opts_arg" in cur_t:
                        mod.update(("cmd_env_arg_opts", "cmd_env_arg_opts_arg"))
                    if "cmd_env_arg_opts" in cur_t:
                        mod.add("cmd_env_arg_opts")
                    if "cmd_has_env_opt_arg" in cur_t:
                        mod.add("cmd_has_env_opt_arg")
                    if "cmd_env_arg_dd" in cur_t:
                        mod.add("cmd_env_arg_opts")
                    if "cmd_env_exe_arg" in cur_t or "cmd_env_exe_dd" in cur_t:
                        mod.add("cmd_env_exe")

                # Deleting the argument of -u/-C leaves the option expecting an arg.
                if (
                    "cmd_has_env_opt_arg" in cur_t
                    and has_multi_or_unknown
                    and (may_be_slice or idx_k != 0)
                ):
                    src_t = mod if may_be_slice else cur_t
                    if "cmd_env_opts" in src_t:
                        mod.add("cmd_env_opts_arg")
                    if "cmd_env_arg_opts" in src_t:
                        mod.add("cmd_env_arg_opts_arg")
                    if "cmd_env_exe" in src_t:
                        mod.add("cmd_env_exe_arg")

                # Deleting index 0 promotes between cmd_env_arg_* and cmd_env_* forms.
                if is_ast_slice:
                    assert isinstance(target.slice, ast.Slice)
                    lower_k = (
                        _resolve_int_const(target.slice.lower)
                        if target.slice.lower is not None
                        else None
                    )
                    step_node = target.slice.step
                    step_is_none = step_node is None or (
                        isinstance(step_node, ast.Constant) and step_node.value is None
                    )
                    step_k = None if step_is_none else _resolve_int_const(step_node)
                    step_pos = step_is_none or (step_k is not None and step_k > 0)
                    may_del_idx0 = not (lower_k is not None and lower_k > 0 and step_pos)
                else:
                    may_del_idx0 = not (idx_k is not None and idx_k > 0)

                if may_del_idx0 and has_multi_or_unknown:
                    if "cmd_env_arg_opts" in cur_t:
                        mod.add("cmd_env_opts")
                    if "cmd_env_arg_opts_arg" in cur_t or (
                        may_be_slice and "cmd_env_arg_opts_arg" in mod
                    ):
                        mod.add("cmd_env_opts_arg")
                    if "cmd_env_arg_dd" in cur_t:
                        mod.add("cmd_env_dd")
                        if may_be_slice:
                            mod.add("cmd_env_opts")
                    if "cmd_env_arg_tail_node" in cur_t:
                        mod.add("cmd_env_tail_node")
                    if "cmd_env_arg_tail_eval" in cur_t:
                        mod.add("cmd_env_tail_eval")
                    if "cmd_has_env_opt_arg" in cur_t:
                        if "cmd_env_opts" in cur_t:
                            mod.add("cmd_env_arg_opts")
                        if "cmd_env_opts_arg" in cur_t or (
                            may_be_slice and "cmd_env_opts_arg" in mod
                        ):
                            mod.add("cmd_env_arg_opts_arg")
                        if "cmd_env_dd" in cur_t:
                            mod.add("cmd_env_arg_dd")
                            if may_be_slice:
                                mod.add("cmd_env_arg_opts")
                        if "cmd_env_tail_node" in cur_t:
                            mod.add("cmd_env_arg_tail_node")
                        if "cmd_env_tail_eval" in cur_t:
                            mod.add("cmd_env_arg_tail_eval")

                mod_f = frozenset(mod)
                scope.bindings[name] = (
                    mod_f if is_local else _join_node_tags(cur_t, mod_f)
                )
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._unbind_target(elt)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            self.visit(target)
            self._unbind_target(target)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.visit(node.value)
        self.visit(node.target)
        if not isinstance(node.target, ast.Name):
            return
        found = self._lookup_bound(node.target.id)
        cur_t = _UNK_CONTAINER_TAGS if found is None else found
        target_idx = self._target_scope_index_for_write(node.target.id)
        is_cross_scope = target_idx != len(self._scopes) - 1
        if isinstance(node.op, ast.Add):
            rhs_t = self._expr_tags(node.value)
            cur_can_be_int = bool(cur_t & _META_TAGS)
            rhs_can_be_int = bool(rhs_t & _META_TAGS)
            if _resolve_int_const(node.value) is not None:
                next_t_f = _MAYBE_INT_TAGS if cur_can_be_int else _EMPTY_TAGS
                if next_t_f != cur_t or is_cross_scope or found is None:
                    self._bind(node.target.id, next_t_f)
                return
            has_seq_tags = any(t.startswith("cmd_") for t in cur_t) or any(
                t.startswith("cmd_") for t in rhs_t
            )
            rhs_const = _resolve_str_const(node.value)

            seq_tags: set[str] = set()
            if has_seq_tags:
                triggered, seq_next = self._apply_seq_extend(cur_t, rhs_t)
                if triggered:
                    self._record(getattr(node, "lineno", 1))
                seq_tags = set(seq_next)

            cur_non_seq = {
                t for t in cur_t if not t.startswith("cmd_") and t not in _META_TAGS
            }
            rhs_non_seq = {
                t for t in rhs_t if not t.startswith("cmd_") and t not in _META_TAGS
            }
            if rhs_const == "":
                str_tags = set(cur_non_seq)
            else:
                cur_strs = _prioritize_template_vals(_str_values_from_tags(cur_t), cur_t)
                rhs_strs = self._resolve_template_strings(node.value)
                cur_vals = list(cur_strs)
                if cur_t & _UNK_TAGS:
                    if "__EXPR__" not in cur_vals:
                        cur_vals = (
                            [*cur_vals, "__EXPR__"]
                            if len(cur_vals) < _MAX_TEMPLATE_COMBOS
                            else [*cur_vals[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
                        )
                elif "str_long" in cur_non_seq:
                    if (
                        len(cur_vals) < _MAX_TEMPLATE_COMBOS
                        and "__EXPR__" not in cur_vals
                        and "__LONG__" not in cur_vals
                    ):
                        cur_vals = [*cur_vals, "__LONG__"]
                rhs_vals = list(rhs_strs)
                if rhs_t & _UNK_TAGS:
                    if "__EXPR__" not in rhs_vals:
                        rhs_vals = (
                            [*rhs_vals, "__EXPR__"]
                            if len(rhs_vals) < _MAX_TEMPLATE_COMBOS
                            else [*rhs_vals[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
                        )
                elif "str_long" in rhs_non_seq:
                    if (
                        len(rhs_vals) < _MAX_TEMPLATE_COMBOS
                        and "__EXPR__" not in rhs_vals
                        and "__LONG__" not in rhs_vals
                    ):
                        rhs_vals = [*rhs_vals, "__LONG__"]
                if (
                    (
                        cur_strs
                        or rhs_strs
                        or "str_long" in cur_non_seq
                        or "str_long" in rhs_non_seq
                    )
                    and cur_vals
                    and rhs_vals
                ):
                    str_tags = set()
                    for l_val in cur_vals:
                        for r_val in rhs_vals:
                            str_tags.update(_tags_for_str_value(l_val + r_val) - _MUST_DD_TAGS)
                else:
                    str_tags = set()
                if "shell_node_eval" in cur_non_seq or "shell_node_eval" in rhs_non_seq:
                    str_tags.add("shell_node_eval")
                if "str_long" in cur_non_seq or "str_long" in rhs_non_seq:
                    str_tags.add("str_long")
                if _has_all_dash_str(cur_t) and _has_all_dash_str(rhs_t):
                    str_tags.add("all_dash_str")

            next_t = seq_tags | str_tags
            if not has_seq_tags and (cur_t & _UNK_TAGS):
                next_t.add("unknown_seq")
            if cur_can_be_int and rhs_can_be_int:
                next_t.add("maybe_int")
            next_t.discard("unknown_container")
            if (
                next_t != set(cur_t)
                or (rhs_const != "" and is_cross_scope)
                or found is None
            ):
                self._bind(node.target.id, frozenset(next_t))
        elif isinstance(node.op, ast.Mult):
            k = _resolve_int_const(node.value)
            rhs_t = self._expr_tags(node.value)
            next_t_f = self._eval_binop_mult(node.target, cur_t, node.value, rhs_t)
            if (
                "cmd_node_eval" in next_t_f
                and "cmd_node_eval" not in cur_t
                and "cmd_node_eval" not in rhs_t
            ):
                self._record(getattr(node, "lineno", 1))
            if next_t_f != cur_t or (k != 1 and is_cross_scope) or found is None:
                self._bind(node.target.id, next_t_f)
        elif isinstance(node.op, ast.Mod):
            rhs_t = self._expr_tags(node.value)
            cur_can_be_int = bool(cur_t & _META_TAGS)
            rhs_can_be_int = bool(rhs_t & _META_TAGS)
            is_fmt = bool(cur_t & _UNK_TAGS) or bool(cur_t - _META_TAGS)
            if cur_can_be_int and rhs_can_be_int:
                next_t_f = (_UNK_SEQ_TAGS | _MAYBE_INT_TAGS) if is_fmt else _MAYBE_INT_TAGS
            else:
                next_t_f = _UNK_SEQ_TAGS if is_fmt else _EMPTY_TAGS
            next_t_f = next_t_f | (cur_t & _MOD_PRESERVED_STR_TAGS)
            if any(tag.startswith("str:") or tag == "str_long" for tag in cur_t):
                next_t_f = next_t_f | frozenset(("str:__EXPR__",))
            if next_t_f != cur_t or is_cross_scope or found is None:
                self._bind(node.target.id, next_t_f)
        elif isinstance(node.op, (ast.Sub, ast.BitXor, ast.BitAnd)):
            rhs_t = self._expr_tags(node.value)
            cur_can_be_int = bool(cur_t & _META_TAGS)
            rhs_can_be_int = bool(rhs_t & _META_TAGS)
            both_set_like = bool(cur_t & _SET_OP_TAGS) and bool(rhs_t & _SET_OP_TAGS)
            one_set_one_unk = (
                (bool(cur_t & _SET_OP_TAGS) and bool(rhs_t & _UNK_TAGS))
                or (bool(rhs_t & _SET_OP_TAGS) and bool(cur_t & _UNK_TAGS))
            )
            if both_set_like or one_set_one_unk:
                res_set = frozenset(("cmd_empty", "cmd_single_arg", "cmd_seq"))
                next_t_f = (
                    (res_set | _MAYBE_INT_TAGS)
                    if (cur_can_be_int and rhs_can_be_int)
                    else res_set
                )
            elif cur_can_be_int and rhs_can_be_int:
                if bool(cur_t & _UNK_TAGS) and bool(rhs_t & _UNK_TAGS):
                    next_t_f = _UNK_SEQ_TAGS | _MAYBE_INT_TAGS
                else:
                    next_t_f = _MAYBE_INT_TAGS
            elif bool(cur_t & _UNK_TAGS) and bool(rhs_t & _UNK_TAGS):
                next_t_f = _UNK_SEQ_TAGS
            else:
                next_t_f = _EMPTY_TAGS
            if next_t_f != cur_t or is_cross_scope or found is None:
                self._bind(node.target.id, next_t_f)
        elif isinstance(node.op, ast.BitOr):
            rhs_t = self._expr_tags(node.value)
            cur_can_be_int = bool(cur_t & _META_TAGS)
            rhs_can_be_int = bool(rhs_t & _META_TAGS)
            tags_ior: set[str] = set()
            if "unknown_container" in cur_t or "unknown_container" in rhs_t:
                tags_ior.add("unknown_container")
            if bool(cur_t & _SET_OP_TAGS) and bool(rhs_t & _SET_OP_TAGS):
                if ("cmd_empty" in cur_t or "cmd_seq" in cur_t) and (
                    "cmd_empty" in rhs_t or "cmd_seq" in rhs_t
                ):
                    tags_ior.update(("cmd_empty", "cmd_single_arg", "cmd_seq"))
                else:
                    tags_ior.update(("cmd_single_arg", "cmd_multi_arg"))
            if (
                (bool(cur_t & _SET_OP_TAGS) and bool(rhs_t & _UNK_TAGS))
                or (bool(rhs_t & _SET_OP_TAGS) and bool(cur_t & _UNK_TAGS))
                or (bool(cur_t & _UNK_SEQ_TAGS) and bool(rhs_t & _UNK_SEQ_TAGS))
            ):
                tags_ior.add("unknown_seq")
            if cur_can_be_int and rhs_can_be_int:
                tags_ior.add("maybe_int")
            next_t_f = frozenset(tags_ior)
            if next_t_f != cur_t or is_cross_scope or found is None:
                self._bind(node.target.id, next_t_f)
        else:
            stripped = cur_t - _MUST_DD_TAGS - frozenset(
                ("str:--", "cmd_single_arg", "cmd_env_dd", "cmd_env_opts_arg", "cmd_env_exe_arg")
            )
            if stripped != cur_t or is_cross_scope or found is None:
                self._bind(node.target.id, stripped)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        val_tags = self._expr_tags(node.value)
        if isinstance(node.target, ast.Name):
            self._bind(node.target.id, val_tags, for_walrus=True)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, ast.Add) and id(node) not in self._visited_binops:
            local_seen: set[int] = set()
            flat = self._flatten_seq_concat(node, local_seen)
            if flat is not None:
                self._visited_binops.update(local_seen)
                try:
                    items: list[tuple[frozenset[str], bool]] = []
                    for elt in flat:
                        items.extend(self._visit_and_extract_seq_items(elt))
                    if "cmd_node_eval" in self._classify_seq_items(items):
                        self._record(getattr(node, "lineno", 1))
                finally:
                    self._visited_binops.difference_update(local_seen)
                return
            self.visit(node.left)
            left_t = self._expr_tags(node.left)
            self.visit(node.right)
            right_t = self._expr_tags(node.right)
            if "cmd_node_eval" in self._classify_seq_items([(left_t, True), (right_t, True)]):
                self._record(getattr(node, "lineno", 1))
            return
        if isinstance(node.op, ast.Mult):
            self.visit(node.left)
            left_t = self._expr_tags(node.left)
            self.visit(node.right)
            right_t = self._expr_tags(node.right)
            mult_t = self._eval_binop_mult(node.left, left_t, node.right, right_t)
            if (
                "cmd_node_eval" in mult_t
                and "cmd_node_eval" not in left_t
                and "cmd_node_eval" not in right_t
            ):
                self._record(getattr(node, "lineno", 1))
            return
        self.generic_visit(node)

    def visit_List(self, node: ast.List) -> None:
        if not isinstance(node.ctx, ast.Load):
            self.generic_visit(node)
            return
        items: list[tuple[frozenset[str], bool]] = []
        for elt in node.elts:
            items.extend(self._visit_and_extract_seq_items(elt))
        if "cmd_node_eval" in self._classify_seq_items(items):
            self._record(getattr(node, "lineno", 1))

    def visit_Tuple(self, node: ast.Tuple) -> None:
        if not isinstance(node.ctx, ast.Load):
            self.generic_visit(node)
            return
        items: list[tuple[frozenset[str], bool]] = []
        for elt in node.elts:
            items.extend(self._visit_and_extract_seq_items(elt))
        if "cmd_node_eval" in self._classify_seq_items(items):
            self._record(getattr(node, "lineno", 1))

    def visit_Call(self, node: ast.Call) -> None:
        lineno = getattr(node, "lineno", 1)
        # Visit in strict Python left-to-right evaluation order: func -> args -> keywords.
        self.visit(node.func)
        fn_t = self._expr_tags(node.func)
        recv_name: str | None = None
        recv_t: frozenset[str] = _EMPTY_TAGS
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            recv_name = node.func.value.id
            recv_t = self._lookup(recv_name)

        arg_items: list[tuple[frozenset[str], bool]] = []
        arg0_t: frozenset[str] = _EMPTY_TAGS
        arg0_strs: list[str] = []
        for idx, arg in enumerate(node.args):
            arg_items.extend(self._visit_and_extract_seq_items(arg))
            if idx == 0:
                arg0_t = self._expr_tags(arg)
                arg0_strs = self._resolve_template_strings(arg)

        is_shell_kw = False
        kw_args_t: frozenset[str] = _EMPTY_TAGS
        kw_args_strs: list[str] = []
        kw_cmd_t: frozenset[str] = _EMPTY_TAGS
        kw_cmd_strs: list[str] = []
        has_kw_args = False
        has_kw_cmd = False
        for kw in node.keywords:
            self.visit(kw)
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and bool(kw.value.value):
                is_shell_kw = True
            elif kw.arg == "args":
                has_kw_args = True
                kw_args_t = self._expr_tags(kw.value)
                kw_args_strs = self._resolve_template_strings(kw.value)
            elif kw.arg in ("command", "cmd"):
                has_kw_cmd = True
                kw_cmd_t = self._expr_tags(kw.value)
                kw_cmd_strs = self._resolve_template_strings(kw.value)

        # 1. Positional exec calls like create_subprocess_exec("node", "-e", code).
        if "cmd_node_eval" in self._classify_seq_items(arg_items):
            self._record(lineno)

        # 2. Incremental list command builders: cmd.append(...) / cmd.extend(...).
        if recv_name is not None and len(node.args) == 1:
            assert isinstance(node.func, ast.Attribute)
            if node.func.attr == "append":
                triggered, next_t = self._apply_seq_append(recv_t, arg0_t)
                if triggered:
                    self._record(lineno)
                if next_t != recv_t:
                    self._bind(recv_name, next_t)
            elif node.func.attr == "extend":
                triggered, next_t = self._apply_seq_extend(recv_t, arg0_t)
                if triggered:
                    self._record(lineno)
                if next_t != recv_t:
                    self._bind(recv_name, next_t)

        # 3. shell=True (positional or keyword args=), os.system, os.popen, and direct imports.
        is_os_shell = "os_shell_fn" in fn_t or (
            isinstance(node.func, ast.Attribute) and node.func.attr in ("system", "popen")
        )
        if is_shell_kw or is_os_shell:
            cmd_t: frozenset[str] = _EMPTY_TAGS
            cmd_strs: list[str] = []
            if node.args:
                cmd_t = arg0_t
                cmd_strs = arg0_strs
            elif is_shell_kw and has_kw_args:
                cmd_t = kw_args_t
                cmd_strs = kw_args_strs
            elif is_os_shell and has_kw_cmd:
                cmd_t = kw_cmd_t
                cmd_strs = kw_cmd_strs
            if "shell_node_eval" in cmd_t or any(
                _shell_cmd_has_node_eval(s) for s in cmd_strs
            ):
                self._record(lineno)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.visit(node.test)
        top = self._scopes[-1]
        saved = dict(top.bindings)
        self.visit(node.body)
        body_scope = dict(top.bindings)
        top.bindings = dict(saved)
        self.visit(node.orelse)
        else_scope = dict(top.bindings)
        top.bindings = self._merge_scope_bindings(body_scope, else_scope)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        if not node.values:
            return
        self.visit(node.values[0])
        top = self._scopes[-1]
        merged = dict(top.bindings)
        for val in node.values[1:]:
            self.visit(val)
            merged = self._merge_scope_bindings(merged, top.bindings)
        top.bindings = merged

    def visit_If(self, node: ast.If) -> None:
        top = self._scopes[-1]
        self.visit(node.test)
        saved = dict(top.bindings)
        for stmt in node.body:
            self.visit(stmt)
        body_scope = dict(top.bindings)
        top.bindings = dict(saved)
        for stmt in node.orelse:
            self.visit(stmt)
        else_scope = dict(top.bindings)
        top.bindings = self._merge_scope_bindings(body_scope, else_scope)

    def visit_For(self, node: ast.For) -> None:
        top = self._scopes[-1]
        self.visit(node.iter)
        saved = dict(top.bindings)
        break_exits: list[dict[str, frozenset[str]]] = []
        continue_exits: list[dict[str, frozenset[str]]] = []
        self._loop_break_stack.append(break_exits)
        self._loop_continue_stack.append(continue_exits)
        try:
            self.visit(node.target)
            self._shadow_target(node.target)
            for stmt in node.body:
                self.visit(stmt)
            after_p1 = dict(top.bindings)
            for cont in continue_exits:
                after_p1 = self._merge_scope_bindings(after_p1, cont)
            loop_entry2 = self._merge_scope_bindings(saved, after_p1)
            if loop_entry2 != saved and self._loop_pass2_depth < 4:
                self._loop_pass2_depth += 1
                try:
                    top.bindings = dict(loop_entry2)
                    self.visit(node.target)
                    self._shadow_target(node.target)
                    for stmt in node.body:
                        self.visit(stmt)
                    after_p2 = dict(top.bindings)
                    for cont in continue_exits:
                        after_p2 = self._merge_scope_bindings(after_p2, cont)
                    loop_merged = self._merge_scope_bindings(loop_entry2, after_p2)
                finally:
                    self._loop_pass2_depth -= 1
            else:
                loop_merged = loop_entry2
        finally:
            self._loop_continue_stack.pop()
            self._loop_break_stack.pop()
        top.bindings = dict(loop_merged)
        for stmt in node.orelse:
            self.visit(stmt)
        post_loop = dict(top.bindings)
        for brk in break_exits:
            post_loop = self._merge_scope_bindings(post_loop, brk)
        top.bindings = post_loop

    visit_AsyncFor = visit_For

    def visit_While(self, node: ast.While) -> None:
        top = self._scopes[-1]
        self.visit(node.test)
        saved = dict(top.bindings)
        break_exits: list[dict[str, frozenset[str]]] = []
        continue_exits: list[dict[str, frozenset[str]]] = []
        self._loop_break_stack.append(break_exits)
        self._loop_continue_stack.append(continue_exits)
        try:
            for stmt in node.body:
                self.visit(stmt)
            after_p1 = dict(top.bindings)
            for cont in continue_exits:
                after_p1 = self._merge_scope_bindings(after_p1, cont)
            loop_entry2 = self._merge_scope_bindings(saved, after_p1)
            if loop_entry2 != saved and self._loop_pass2_depth < 4:
                self._loop_pass2_depth += 1
                try:
                    top.bindings = dict(loop_entry2)
                    self.visit(node.test)
                    for stmt in node.body:
                        self.visit(stmt)
                    after_p2 = dict(top.bindings)
                    for cont in continue_exits:
                        after_p2 = self._merge_scope_bindings(after_p2, cont)
                    loop_merged = self._merge_scope_bindings(loop_entry2, after_p2)
                finally:
                    self._loop_pass2_depth -= 1
            else:
                loop_merged = loop_entry2
        finally:
            self._loop_continue_stack.pop()
            self._loop_break_stack.pop()
        top.bindings = dict(loop_merged)
        for stmt in node.orelse:
            self.visit(stmt)
        post_loop = dict(top.bindings)
        for brk in break_exits:
            post_loop = self._merge_scope_bindings(post_loop, brk)
        top.bindings = post_loop

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self.visit(item.optional_vars)
                self._shadow_target(item.optional_vars)
        for stmt in node.body:
            self.visit(stmt)

    visit_AsyncWith = visit_With

    def visit_Try(self, node: ast.Try) -> None:
        top = self._scopes[-1]
        saved = dict(top.bindings)
        body_any = dict(saved)
        for stmt in node.body:
            self.visit(stmt)
            body_any = self._merge_scope_bindings(body_any, top.bindings)
        body_scope = dict(top.bindings)

        finally_any = dict(body_any)
        handler_exits: list[dict[str, frozenset[str]]] = []
        for handler in node.handlers:
            top.bindings = dict(body_any)
            if handler.type is not None:
                self.visit(handler.type)
            had_prev = False
            prev_val = _EMPTY_TAGS
            if handler.name:
                had_prev = handler.name in top.bindings
                prev_val = top.bindings.get(handler.name, _EMPTY_TAGS)
                top.bindings[handler.name] = _EMPTY_TAGS
            try:
                for stmt in handler.body:
                    self.visit(stmt)
                    finally_any = self._merge_scope_bindings(finally_any, top.bindings)
            finally:
                if handler.name:
                    cur_bindings = self._scopes[-1].bindings
                    if had_prev:
                        cur_bindings[handler.name] = prev_val
                    else:
                        cur_bindings.pop(handler.name, None)
            handler_exits.append(dict(top.bindings))

        top.bindings = dict(body_scope)
        for stmt in node.orelse:
            self.visit(stmt)
            finally_any = self._merge_scope_bindings(finally_any, top.bindings)
        merged = dict(top.bindings)
        for h_exit in handler_exits:
            merged = self._merge_scope_bindings(merged, h_exit)

        if node.finalbody:
            finally_entry = self._merge_scope_bindings(finally_any, merged)
            if finally_entry != merged and self._try_finally_depth < 4:
                self._try_finally_depth += 1
                try:
                    top.bindings = dict(finally_entry)
                    for stmt in node.finalbody:
                        self.visit(stmt)
                    top.bindings = dict(merged)
                    for stmt in node.finalbody:
                        self.visit(stmt)
                finally:
                    self._try_finally_depth -= 1
            else:
                top.bindings = dict(finally_entry)
                for stmt in node.finalbody:
                    self.visit(stmt)
        else:
            top.bindings = merged

    def _bind_args(self, args: ast.arguments) -> None:
        for arg in list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs):
            self._scopes[-1].bindings[arg.arg] = _UNK_CONTAINER_TAGS
        if args.vararg is not None:
            self._scopes[-1].bindings[args.vararg.arg] = frozenset(("cmd_seq",))
        if args.kwarg is not None:
            self._scopes[-1].bindings[args.kwarg.arg] = _UNK_CONTAINER_TAGS

    def _visit_args_enclosing(self, args: ast.arguments) -> None:
        for default in args.defaults:
            self.visit(default)
        for kw_default in args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)
        all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        if args.vararg is not None:
            all_args.append(args.vararg)
        if args.kwarg is not None:
            all_args.append(args.kwarg)
        for arg in all_args:
            if arg.annotation is not None:
                self.visit(arg.annotation)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        self._visit_args_enclosing(node.args)
        if node.returns is not None:
            self.visit(node.returns)
        self._bind(node.name, _EMPTY_TAGS)
        fn_scope = _Scope(is_deferred=True)
        fn_globals, fn_nonlocals = _collect_scope_decls(node.body)
        fn_scope.globals.update(fn_globals)
        fn_scope.nonlocals.update(fn_nonlocals)
        prev_breaks = self._loop_break_stack
        prev_continues = self._loop_continue_stack
        self._loop_break_stack = []
        self._loop_continue_stack = []
        self._scopes.append(fn_scope)
        try:
            self._bind_args(node.args)
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._scopes.pop()
            self._loop_break_stack = prev_breaks
            self._loop_continue_stack = prev_continues

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for base in node.bases:
            self.visit(base)
        for kw in node.keywords:
            self.visit(kw)
        self._bind(node.name, _EMPTY_TAGS)
        cls_scope = _Scope(is_class=True)
        cls_globals, cls_nonlocals = _collect_scope_decls(node.body)
        cls_scope.globals.update(cls_globals)
        cls_scope.nonlocals.update(cls_nonlocals)
        prev_breaks = self._loop_break_stack
        prev_continues = self._loop_continue_stack
        self._loop_break_stack = []
        self._loop_continue_stack = []
        self._scopes.append(cls_scope)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._scopes.pop()
            self._loop_break_stack = prev_breaks
            self._loop_continue_stack = prev_continues

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in node.args.defaults:
            self.visit(default)
        for kw_default in node.args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)
        self._scopes.append(_Scope(is_deferred=True))
        try:
            self._bind_args(node.args)
            self.visit(node.body)
        finally:
            self._scopes.pop()

    def _visit_comp(
        self,
        generators: list[ast.comprehension],
        exprs: Sequence[ast.AST],
        *,
        is_deferred: bool = False,
    ) -> None:
        if generators:
            self.visit(generators[0].iter)
        self._scopes.append(_Scope(is_comp=True, is_deferred=is_deferred))
        try:
            for idx, gen in enumerate(generators):
                if idx > 0:
                    self.visit(gen.iter)
                self.visit(gen.target)
                self._shadow_target(gen.target)
                for cond in gen.ifs:
                    self.visit(cond)
            for expr in exprs:
                self.visit(expr)
        finally:
            self._scopes.pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comp(node.generators, (node.elt,))

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comp(node.generators, (node.elt,))

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comp(node.generators, (node.elt,), is_deferred=True)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comp(node.generators, (node.key, node.value))


def audit_no_node_eval_calls_source(
    source: str,
    rel_path: str,
    *,
    report_syntax_error: bool = False,
) -> list[dict[str, Any]]:
    """Audit one Python source string for forbidden ``node -e``/``--eval``/``-p``/``--print``."""
    norm_rel = Path(str(rel_path).replace("\\", "/")).as_posix()
    try:
        tree = ast.parse(source, filename=norm_rel, feature_version=(3, 9))
    except SyntaxError as exc:
        if not report_syntax_error:
            return []
        lineno = int(exc.lineno or 1)
        return [
            {
                "file": norm_rel,
                "line": lineno,
                "kind": "syntax_error",
                "message": f"{norm_rel}:{lineno}: SyntaxError: {exc.msg}",
            }
        ]
    visitor = _NoNodeEvalVisitor(norm_rel)
    visitor.visit(tree)
    visitor.violations.sort(key=lambda item: (item["file"], item["line"], item["kind"]))
    return visitor.violations


def _audit_no_node_eval_calls_from_cache(
    py_files: Sequence[str],
    py_text_cache: dict[str, str],
) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    for rel_path in sorted(py_files):
        source = py_text_cache.get(rel_path)
        if source is None:
            continue
        violations.extend(audit_no_node_eval_calls_source(source, rel_path))
    violations.sort(key=lambda item: (item["file"], item["line"], item["kind"]))
    return violations


def _extract_walk_error_path(entry: str) -> str | None:
    """Return the path prefix before a ``_walk_repo`` error sentinel, if matched."""
    for sentinel in (": unreadable directory (", ": lstat failed ("):
        if sentinel in entry:
            return entry.split(sentinel, 1)[0]
    return None


def audit_no_node_eval_calls(repo_root: Path) -> list[dict[str, Any]]:
    """Scan all ``.py`` files under ``repo_root`` (including ``tests/``) for ``node -e``/``-p``."""
    resolved_root = _resolve_repo_root(repo_root)
    (
        regular_files,
        symlink_files,
        symlink_dirs,
        non_regular_files,
        suspicious_dirs,
    ) = _walk_repo(resolved_root)
    violations: list[dict[str, Any]] = []
    for rel_dir in symlink_dirs:
        violations.append(
            {
                "file": rel_dir,
                "line": 0,
                "kind": "unsafe_io",
                "message": f"{rel_dir}: symlinked directory inside repository",
            }
        )
    for rel_path in symlink_files:
        if rel_path.lower().endswith(".py"):
            violations.append(
                {
                    "file": rel_path,
                    "line": 0,
                    "kind": "unsafe_io",
                    "message": f"{rel_path}: symlinked Python file inside repository",
                }
            )
    for rel_path in non_regular_files:
        walk_err_path = _extract_walk_error_path(rel_path)
        if walk_err_path is not None:
            violations.append(
                {
                    "file": walk_err_path,
                    "line": 0,
                    "kind": "unsafe_io",
                    "message": _redact_host_paths(rel_path, resolved_root),
                }
            )
        elif rel_path.lower().endswith(".py"):
            violations.append(
                {
                    "file": rel_path,
                    "line": 0,
                    "kind": "unsafe_io",
                    "message": f"{rel_path}: non-regular Python entry inside repository",
                }
            )
    for rel_dir in suspicious_dirs:
        if rel_dir.lower().endswith(".py"):
            violations.append(
                {
                    "file": rel_dir,
                    "line": 0,
                    "kind": "unsafe_io",
                    "message": f"{rel_dir}: directory has .py suffix",
                }
            )

    py_files = [p for p in regular_files if p.lower().endswith(".py")]
    for rel_path in sorted(py_files):
        try:
            raw = strict_inputs.read_regular_file(
                resolved_root / rel_path,
                max_bytes=strict_inputs.MAX_PIN_BYTES,
                label=rel_path,
            )
        except strict_inputs.StrictInputError as exc:
            violations.append(
                {
                    "file": rel_path,
                    "line": 0,
                    "kind": "unsafe_io",
                    "message": f"{rel_path}: {_redact_host_paths(exc.reason, resolved_root)}",
                }
            )
            continue
        try:
            source = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            violations.append(
                {
                    "file": rel_path,
                    "line": 0,
                    "kind": "decode_error",
                    "message": f"{rel_path}: invalid UTF-8 ({exc})",
                }
            )
            continue
        violations.extend(
            audit_no_node_eval_calls_source(source, rel_path, report_syntax_error=True)
        )
    violations.sort(key=lambda item: (item["file"], item["line"], item["kind"]))
    return violations


class _CliHygieneAstVisitor(ast.NodeVisitor):
    """Scope-, branch-, and alias-aware AST checker enforcing CLI hygiene ratchets.

    Flags:
    1. Raw ``argparse.ArgumentParser(...)`` instantiations, dynamic
       ``getattr(argparse, "ArgumentParser")`` lookups, and subclassing
       ``argparse.ArgumentParser`` outside ``cli_hygiene.py``.
    2. Direct ``cli_hygiene.dedupe_and_bound_errors(...)`` or
       ``cli_hygiene.dedupe_and_bound_errors_with_flag(...)`` calls (or dynamic
       ``getattr`` lookups) outside ``cli_hygiene.py`` and untouched
       ``explorer_bundle_oracle.py``.
    """

    def __init__(self, rel_path: str) -> None:
        self._rel_path = Path(rel_path).as_posix()
        self._scopes: list[_Scope] = [_Scope()]
        self._deferred_mod_bindings: dict[str, frozenset[str]] = {}
        self._loop_break_stack: list[list[dict[str, frozenset[str]]]] = []
        self._loop_continue_stack: list[list[dict[str, frozenset[str]]]] = []
        self._loop_pass2_depth = 0
        self._try_finally_depth = 0
        self._seen: set[tuple[int, str, str]] = set()
        self.violations: list[dict[str, Any]] = []

    def _record(self, lineno: int, kind: str, symbol: str, detail: str) -> None:
        key = (lineno, kind, symbol)
        if key in self._seen:
            return
        self._seen.add(key)
        self.violations.append(
            {
                "file": self._rel_path,
                "line": lineno,
                "kind": kind,
                "symbol": symbol,
                "message": f"{self._rel_path}:{lineno}: {detail}",
            }
        )

    def _lookup_module_scope(self, name: str) -> frozenset[str]:
        cur = self._scopes[0].bindings.get(name, _EMPTY_TAGS)
        if any(scope.is_deferred for scope in self._scopes):
            cur = cur | self._deferred_mod_bindings.get(name, _EMPTY_TAGS)
        if name in _TRACKED_BUILTINS and name not in self._scopes[0].bindings:
            cur = cur | frozenset((f"builtin:{name}",))
        return cur

    def _target_scope_for_write(self, name: str, *, for_walrus: bool = False) -> _Scope:
        cur_idx = len(self._scopes) - 1
        if for_walrus:
            while cur_idx > 0 and self._scopes[cur_idx].is_comp:
                cur_idx -= 1
        cur = self._scopes[cur_idx]
        if name in cur.globals:
            return self._scopes[0]
        if name in cur.nonlocals:
            for idx in range(cur_idx - 1, 0, -1):
                if self._scopes[idx].is_class:
                    continue
                if name in self._scopes[idx].bindings:
                    return self._scopes[idx]
            for idx in range(cur_idx - 1, 0, -1):
                if not self._scopes[idx].is_class:
                    return self._scopes[idx]
        return cur

    def _bind(self, name: str, tags: frozenset[str], *, for_walrus: bool = False) -> None:
        target = self._target_scope_for_write(name, for_walrus=for_walrus)
        if target is self._scopes[-1]:
            target.bindings[name] = tags
        elif tags:
            target.bindings[name] = target.bindings.get(name, _EMPTY_TAGS) | tags

    def _lookup(self, name: str) -> frozenset[str]:
        top = self._scopes[-1]
        if name in top.globals:
            return self._lookup_module_scope(name)
        if name in top.nonlocals:
            for idx in range(len(self._scopes) - 2, 0, -1):
                scope = self._scopes[idx]
                if scope.is_class:
                    continue
                if name in scope.bindings:
                    return scope.bindings[name]
            return _EMPTY_TAGS
        if top is self._scopes[0]:
            return self._lookup_module_scope(name)
        if name in top.bindings:
            return top.bindings[name]
        for scope in reversed(self._scopes[:-1]):
            if scope is self._scopes[0]:
                return self._lookup_module_scope(name)
            if scope.is_class:
                continue
            if name in scope.globals:
                return self._lookup_module_scope(name)
            if name in scope.bindings:
                return scope.bindings[name]
        return _EMPTY_TAGS

    def _extract_top_level_imports(self, stmt: ast.stmt) -> dict[str, frozenset[str]]:
        found: dict[str, frozenset[str]] = {}
        stack: list[ast.stmt] = [stmt]
        while stack:
            cur = stack.pop()
            if isinstance(cur, ast.Import):
                for alias in cur.names:
                    local = alias.asname or alias.name.split(".", 1)[0]
                    if alias.name == "argparse":
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(("argparse_mod",))
                    elif alias.name == "cli_hygiene":
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(("cli_hygiene_mod",))
                    elif alias.name == "importlib":
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(("importlib_mod",))
                    elif alias.name == "builtins":
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(("builtins_mod",))
            elif isinstance(cur, ast.ImportFrom):
                mod = cur.module or ""
                for alias in cur.names:
                    if alias.name == "*":
                        if mod == "argparse":
                            found["ArgumentParser"] = (
                                found.get("ArgumentParser", _EMPTY_TAGS)
                                | frozenset(("argparse_parser",))
                            )
                        elif mod == "cli_hygiene":
                            for sym in _FORBIDDEN_DEDUPE_NAMES:
                                found[sym] = found.get(sym, _EMPTY_TAGS) | frozenset(
                                    (f"dedupe_fn:{sym}",)
                                )
                        elif mod == "builtins":
                            for bsym in _TRACKED_BUILTINS:
                                found[bsym] = found.get(bsym, _EMPTY_TAGS) | frozenset(
                                    (f"builtin:{bsym}",)
                                )
                        continue
                    local = alias.asname or alias.name
                    if mod == "argparse" and alias.name == "ArgumentParser":
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(("argparse_parser",))
                    elif mod == "cli_hygiene" and alias.name in _FORBIDDEN_DEDUPE_NAMES:
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(
                            (f"dedupe_fn:{alias.name}",)
                        )
                    elif mod == "" and cur.level >= 1 and alias.name == "cli_hygiene":
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(("cli_hygiene_mod",))
                    elif mod == "importlib" and alias.name == "import_module":
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(("import_module_fn",))
                    elif mod == "builtins" and alias.name in _TRACKED_BUILTINS:
                        found[local] = found.get(local, _EMPTY_TAGS) | frozenset(
                            (f"builtin:{alias.name}",)
                        )
            elif isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            else:
                for field_name in ("body", "orelse", "finalbody"):
                    sub = getattr(cur, field_name, None)
                    if isinstance(sub, list):
                        stack.extend(sub)
                handlers = getattr(cur, "handlers", None)
                if isinstance(handlers, list):
                    for handler in handlers:
                        stack.extend(handler.body)
        return found

    def _extract_top_level_imports_seq(
        self, stmts: Sequence[ast.stmt]
    ) -> dict[str, frozenset[str]]:
        return _merge_import_maps(*(self._extract_top_level_imports(s) for s in stmts))

    def _visit_module_stmt_seq(
        self,
        stmts: Sequence[ast.stmt],
        tail_deferred: dict[str, frozenset[str]],
        *,
        track_any: dict[str, frozenset[str]] | None = None,
    ) -> dict[str, frozenset[str]] | None:
        if len(self._scopes) != 1:
            top = self._scopes[-1]
            for stmt in stmts:
                self.visit(stmt)
                if track_any is not None:
                    track_any = _merge_bindings(track_any, top.bindings)
            return track_any

        count = len(stmts)
        per_stmt = [self._extract_top_level_imports(stmt) for stmt in stmts]
        after: list[dict[str, frozenset[str]]] = [{} for _ in range(count)] + [
            dict(tail_deferred)
        ]
        for idx in range(count - 1, 0, -1):
            after[idx] = _merge_import_maps(per_stmt[idx], after[idx + 1])

        prev_deferred = self._deferred_mod_bindings
        top = self._scopes[-1]
        try:
            for idx, stmt in enumerate(stmts):
                self._deferred_mod_bindings = after[idx + 1]
                self.visit(stmt)
                if track_any is not None:
                    track_any = _merge_bindings(track_any, top.bindings)
        finally:
            self._deferred_mod_bindings = prev_deferred
        return track_any

    def _call_mod_name(self, node: ast.Call) -> str | None:
        if node.args:
            return _resolve_str_const(node.args[0])
        for kw in node.keywords:
            if kw.arg == "name":
                return _resolve_str_const(kw.value)
        return None

    def _expr_tags(self, node: ast.AST, depth: int = 0) -> frozenset[str]:
        if depth > 16:
            return _EMPTY_TAGS
        if isinstance(node, ast.Name):
            return self._lookup(node.id)
        if isinstance(node, ast.NamedExpr):
            return self._expr_tags(node.value, depth + 1)
        if isinstance(node, ast.IfExp):
            return self._expr_tags(node.body, depth + 1) | self._expr_tags(
                node.orelse, depth + 1
            )
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                acc: frozenset[str] = _EMPTY_TAGS
                for val in node.values:
                    acc = acc | self._expr_tags(val, depth + 1)
                return acc
            if isinstance(node.op, ast.And) and node.values:
                return self._expr_tags(node.values[-1], depth + 1)
            return _EMPTY_TAGS
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            seq_out: set[str] = set()
            for elt in node.elts:
                if isinstance(elt, ast.Starred):
                    sub_t = self._expr_tags(elt.value, depth + 1)
                    if "seq_item:argparse_parser" in sub_t or "argparse_parser" in sub_t:
                        seq_out.add("seq_item:argparse_parser")
                else:
                    elt_t = self._expr_tags(elt, depth + 1)
                    if "argparse_parser" in elt_t:
                        seq_out.add("seq_item:argparse_parser")
            return frozenset(seq_out)
        if isinstance(node, ast.Attribute):
            base_tags = self._expr_tags(node.value, depth + 1)
            out: set[str] = set()
            if "argparse_mod" in base_tags and node.attr == "ArgumentParser":
                out.add("argparse_parser")
            if "cli_hygiene_mod" in base_tags and node.attr in _FORBIDDEN_DEDUPE_NAMES:
                out.add(f"dedupe_fn:{node.attr}")
            if "importlib_mod" in base_tags and node.attr == "import_module":
                out.add("import_module_fn")
            if "builtins_mod" in base_tags and node.attr in _TRACKED_BUILTINS:
                out.add(f"builtin:{node.attr}")
            return frozenset(out)
        if isinstance(node, ast.Call):
            fn_tags = self._expr_tags(node.func, depth + 1)
            out = set()
            if "builtin:getattr" in fn_tags and 2 <= len(node.args) <= 3:
                obj_tags = self._expr_tags(node.args[0], depth + 1)
                attr_name = _resolve_str_const(node.args[1])
                if attr_name is not None:
                    if "argparse_mod" in obj_tags and attr_name == "ArgumentParser":
                        out.add("argparse_parser")
                    if "cli_hygiene_mod" in obj_tags and attr_name in _FORBIDDEN_DEDUPE_NAMES:
                        out.add(f"dedupe_fn:{attr_name}")
                    if "importlib_mod" in obj_tags and attr_name == "import_module":
                        out.add("import_module_fn")
                    if "builtins_mod" in obj_tags and attr_name in _TRACKED_BUILTINS:
                        out.add(f"builtin:{attr_name}")
            if "import_module_fn" in fn_tags or "builtin:__import__" in fn_tags:
                mod_name = self._call_mod_name(node)
                if mod_name == "argparse":
                    out.add("argparse_mod")
                elif mod_name == "cli_hygiene":
                    out.add("cli_hygiene_mod")
                elif mod_name == "importlib":
                    out.add("importlib_mod")
                elif mod_name == "builtins":
                    out.add("builtins_mod")
            return frozenset(out)
        return _EMPTY_TAGS

    def _base_has_argparse_parser(self, base: ast.AST) -> bool:
        if isinstance(base, ast.Starred):
            if isinstance(base.value, (ast.Tuple, ast.List, ast.Set)):
                return any(self._base_has_argparse_parser(e) for e in base.value.elts)
            t = self._expr_tags(base.value)
            return "seq_item:argparse_parser" in t or "argparse_parser" in t
        return "argparse_parser" in self._expr_tags(base)

    def _bases_expr_has_argparse_parser(self, bases_expr: ast.AST) -> bool:
        if isinstance(bases_expr, (ast.Tuple, ast.List, ast.Set)):
            return any(self._base_has_argparse_parser(elt) for elt in bases_expr.elts)
        return "seq_item:argparse_parser" in self._expr_tags(bases_expr)

    def _shadow_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self._bind(target.id, _EMPTY_TAGS)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._shadow_target(elt)
        elif isinstance(target, ast.Starred):
            self._shadow_target(target.value)

    def _snapshot_rhs(self, node: ast.AST) -> tuple[frozenset[str], tuple[Any, ...] | None]:
        tags = self._expr_tags(node)
        if isinstance(node, (ast.Tuple, ast.List)) and not any(
            isinstance(elt, ast.Starred) for elt in node.elts
        ):
            return tags, tuple(self._snapshot_rhs(elt) for elt in node.elts)
        return tags, None

    def _apply_rhs_snapshot(
        self,
        target: ast.AST,
        snap: tuple[frozenset[str], tuple[Any, ...] | None],
        *,
        for_walrus: bool = False,
    ) -> None:
        tags, sub = snap
        if isinstance(target, ast.Name):
            self._bind(target.id, tags, for_walrus=for_walrus)
            return
        if isinstance(target, (ast.Tuple, ast.List)) and sub is not None:
            starred_indices = [
                idx for idx, elt in enumerate(target.elts) if isinstance(elt, ast.Starred)
            ]
            if not starred_indices and len(target.elts) == len(sub):
                for tgt_elt, snap_elt in zip(target.elts, sub):
                    self._apply_rhs_snapshot(tgt_elt, snap_elt, for_walrus=for_walrus)
                return
            if len(starred_indices) == 1 and len(sub) >= len(target.elts) - 1:
                s_idx = starred_indices[0]
                for tgt_elt, snap_elt in zip(target.elts[:s_idx], sub[:s_idx]):
                    self._apply_rhs_snapshot(tgt_elt, snap_elt, for_walrus=for_walrus)
                self._shadow_target(target.elts[s_idx])
                suffix_len = len(target.elts) - 1 - s_idx
                if suffix_len > 0:
                    for tgt_elt, snap_elt in zip(
                        target.elts[s_idx + 1 :], sub[len(sub) - suffix_len :]
                    ):
                        self._apply_rhs_snapshot(tgt_elt, snap_elt, for_walrus=for_walrus)
                return
        self._shadow_target(target)

    def _visit_args_enclosing(self, args: ast.arguments) -> None:
        for default in args.defaults:
            self.visit(default)
        for kw_default in args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)
        all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        if args.vararg is not None:
            all_args.append(args.vararg)
        if args.kwarg is not None:
            all_args.append(args.kwarg)
        for arg in all_args:
            if arg.annotation is not None:
                self.visit(arg.annotation)

    def _bind_args_inner(self, args: ast.arguments) -> None:
        all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        if args.vararg is not None:
            all_args.append(args.vararg)
        if args.kwarg is not None:
            all_args.append(args.kwarg)
        for arg in all_args:
            self._scopes[-1].bindings[arg.arg] = _EMPTY_TAGS

    def visit_Module(self, node: ast.Module) -> None:
        self._visit_module_stmt_seq(node.body, {})

    def visit_Global(self, node: ast.Global) -> None:
        self._scopes[-1].globals.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self._scopes[-1].nonlocals.update(node.names)

    def visit_Break(self, node: ast.Break) -> None:
        if self._loop_break_stack:
            self._loop_break_stack[-1].append(dict(self._scopes[-1].bindings))

    def visit_Continue(self, node: ast.Continue) -> None:
        if self._loop_continue_stack:
            self._loop_continue_stack[-1].append(dict(self._scopes[-1].bindings))

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            if alias.name == "argparse":
                self._bind(local, frozenset(("argparse_mod",)))
            elif alias.name == "cli_hygiene":
                self._bind(local, frozenset(("cli_hygiene_mod",)))
            elif alias.name == "importlib":
                self._bind(local, frozenset(("importlib_mod",)))
            elif alias.name == "builtins":
                self._bind(local, frozenset(("builtins_mod",)))
            else:
                self._bind(local, _EMPTY_TAGS)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                if mod == "argparse":
                    self._bind("ArgumentParser", frozenset(("argparse_parser",)))
                elif mod == "cli_hygiene":
                    for sym in _FORBIDDEN_DEDUPE_NAMES:
                        self._bind(sym, frozenset((f"dedupe_fn:{sym}",)))
                elif mod == "builtins":
                    for bsym in _TRACKED_BUILTINS:
                        self._bind(bsym, frozenset((f"builtin:{bsym}",)))
                continue
            local = alias.asname or alias.name
            if mod == "argparse" and alias.name == "ArgumentParser":
                self._bind(local, frozenset(("argparse_parser",)))
            elif mod == "cli_hygiene" and alias.name in _FORBIDDEN_DEDUPE_NAMES:
                self._bind(local, frozenset((f"dedupe_fn:{alias.name}",)))
            elif mod == "" and node.level >= 1 and alias.name == "cli_hygiene":
                self._bind(local, frozenset(("cli_hygiene_mod",)))
            elif mod == "importlib" and alias.name == "import_module":
                self._bind(local, frozenset(("import_module_fn",)))
            elif mod == "builtins" and alias.name in _TRACKED_BUILTINS:
                self._bind(local, frozenset((f"builtin:{alias.name}",)))
            else:
                self._bind(local, _EMPTY_TAGS)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        snap = self._snapshot_rhs(node.value)
        val_tags = self._expr_tags(node.value)
        for target in node.targets:
            self.visit(target)
            if isinstance(target, ast.Name):
                self._bind(target.id, val_tags)
            else:
                self._apply_rhs_snapshot(target, snap)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.annotation is not None:
            self.visit(node.annotation)
        if node.value is not None:
            self.visit(node.value)
            val_tags = self._expr_tags(node.value)
            snap = self._snapshot_rhs(node.value)
            self.visit(node.target)
            if isinstance(node.target, ast.Name):
                self._bind(node.target.id, val_tags)
            else:
                self._apply_rhs_snapshot(node.target, snap)
        else:
            self.visit(node.target)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        val_tags = self._expr_tags(node.value)
        if isinstance(node.target, ast.Name):
            self._bind(node.target.id, val_tags, for_walrus=True)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.visit(node.test)
        top = self._scopes[-1]
        saved = dict(top.bindings)
        self.visit(node.body)
        body_scope = dict(top.bindings)
        top.bindings = dict(saved)
        self.visit(node.orelse)
        else_scope = dict(top.bindings)
        top.bindings = _merge_bindings(body_scope, else_scope)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        if not node.values:
            return
        self.visit(node.values[0])
        top = self._scopes[-1]
        merged = dict(top.bindings)
        for val in node.values[1:]:
            self.visit(val)
            merged = _merge_bindings(merged, top.bindings)
        top.bindings = merged

    def visit_If(self, node: ast.If) -> None:
        top = self._scopes[-1]
        outer_deferred = self._deferred_mod_bindings
        is_mod = len(self._scopes) == 1
        try:
            if is_mod:
                self._deferred_mod_bindings = _merge_import_maps(
                    outer_deferred,
                    self._extract_top_level_imports_seq(node.body),
                    self._extract_top_level_imports_seq(node.orelse),
                )
            self.visit(node.test)
            self._deferred_mod_bindings = outer_deferred
            saved = dict(top.bindings)
            self._visit_module_stmt_seq(node.body, outer_deferred)
            body_scope = dict(top.bindings)
            top.bindings = dict(saved)
            self._visit_module_stmt_seq(node.orelse, outer_deferred)
            else_scope = dict(top.bindings)
            top.bindings = _merge_bindings(body_scope, else_scope)
        finally:
            self._deferred_mod_bindings = outer_deferred

    def visit_For(self, node: ast.For) -> None:
        top = self._scopes[-1]
        outer_deferred = self._deferred_mod_bindings
        is_mod = len(self._scopes) == 1
        body_deferred = (
            _merge_import_maps(
                outer_deferred,
                self._extract_top_level_imports_seq(node.body),
                self._extract_top_level_imports_seq(node.orelse),
            )
            if is_mod
            else outer_deferred
        )
        break_exits: list[dict[str, frozenset[str]]] = []
        continue_exits: list[dict[str, frozenset[str]]] = []
        try:
            if is_mod:
                self._deferred_mod_bindings = body_deferred
            self.visit(node.iter)
            saved = dict(top.bindings)
            self._loop_break_stack.append(break_exits)
            self._loop_continue_stack.append(continue_exits)
            try:
                self.visit(node.target)
                self._shadow_target(node.target)
                for stmt in node.body:
                    self.visit(stmt)
                after_p1 = dict(top.bindings)
                for cont in continue_exits:
                    after_p1 = _merge_bindings(after_p1, cont)
                loop_entry2 = _merge_bindings(saved, after_p1)
                if loop_entry2 != saved and self._loop_pass2_depth < 4:
                    self._loop_pass2_depth += 1
                    try:
                        top.bindings = dict(loop_entry2)
                        self.visit(node.target)
                        self._shadow_target(node.target)
                        for stmt in node.body:
                            self.visit(stmt)
                        after_p2 = dict(top.bindings)
                        for cont in continue_exits:
                            after_p2 = _merge_bindings(after_p2, cont)
                        loop_merged = _merge_bindings(loop_entry2, after_p2)
                    finally:
                        self._loop_pass2_depth -= 1
                else:
                    loop_merged = loop_entry2
            finally:
                self._loop_continue_stack.pop()
                self._loop_break_stack.pop()
        finally:
            self._deferred_mod_bindings = outer_deferred

        top.bindings = dict(loop_merged)
        self._visit_module_stmt_seq(node.orelse, outer_deferred)
        post_loop = dict(top.bindings)
        for brk in break_exits:
            post_loop = _merge_bindings(post_loop, brk)
        top.bindings = post_loop

    visit_AsyncFor = visit_For

    def visit_While(self, node: ast.While) -> None:
        top = self._scopes[-1]
        outer_deferred = self._deferred_mod_bindings
        is_mod = len(self._scopes) == 1
        body_deferred = (
            _merge_import_maps(
                outer_deferred,
                self._extract_top_level_imports_seq(node.body),
                self._extract_top_level_imports_seq(node.orelse),
            )
            if is_mod
            else outer_deferred
        )
        break_exits: list[dict[str, frozenset[str]]] = []
        continue_exits: list[dict[str, frozenset[str]]] = []
        try:
            if is_mod:
                self._deferred_mod_bindings = body_deferred
            self.visit(node.test)
            saved = dict(top.bindings)
            self._loop_break_stack.append(break_exits)
            self._loop_continue_stack.append(continue_exits)
            try:
                for stmt in node.body:
                    self.visit(stmt)
                after_p1 = dict(top.bindings)
                for cont in continue_exits:
                    after_p1 = _merge_bindings(after_p1, cont)
                loop_entry2 = _merge_bindings(saved, after_p1)
                if loop_entry2 != saved and self._loop_pass2_depth < 4:
                    self._loop_pass2_depth += 1
                    try:
                        top.bindings = dict(loop_entry2)
                        self.visit(node.test)
                        for stmt in node.body:
                            self.visit(stmt)
                        after_p2 = dict(top.bindings)
                        for cont in continue_exits:
                            after_p2 = _merge_bindings(after_p2, cont)
                        loop_merged = _merge_bindings(loop_entry2, after_p2)
                    finally:
                        self._loop_pass2_depth -= 1
                else:
                    loop_merged = loop_entry2
            finally:
                self._loop_continue_stack.pop()
                self._loop_break_stack.pop()
        finally:
            self._deferred_mod_bindings = outer_deferred

        top.bindings = dict(loop_merged)
        self._visit_module_stmt_seq(node.orelse, outer_deferred)
        post_loop = dict(top.bindings)
        for brk in break_exits:
            post_loop = _merge_bindings(post_loop, brk)
        top.bindings = post_loop

    def visit_With(self, node: ast.With) -> None:
        outer_deferred = self._deferred_mod_bindings
        is_mod = len(self._scopes) == 1
        try:
            if is_mod:
                self._deferred_mod_bindings = _merge_import_maps(
                    outer_deferred,
                    self._extract_top_level_imports_seq(node.body),
                )
            for item in node.items:
                self.visit(item.context_expr)
                if item.optional_vars is not None:
                    self.visit(item.optional_vars)
                    self._shadow_target(item.optional_vars)
            self._deferred_mod_bindings = outer_deferred
            self._visit_module_stmt_seq(node.body, outer_deferred)
        finally:
            self._deferred_mod_bindings = outer_deferred

    visit_AsyncWith = visit_With

    def visit_Try(self, node: ast.Try) -> None:
        top = self._scopes[-1]
        saved = dict(top.bindings)
        outer_deferred = self._deferred_mod_bindings
        is_mod = len(self._scopes) == 1
        handler_type_deferred: list[dict[str, frozenset[str]]] = []
        if is_mod:
            final_imports = self._extract_top_level_imports_seq(node.finalbody)
            orelse_imports = self._extract_top_level_imports_seq(node.orelse)
            per_handler_imports = [
                self._extract_top_level_imports_seq(h.body) for h in node.handlers
            ]
            handlers_imports = _merge_import_maps(*per_handler_imports)
            body_tail = _merge_import_maps(
                outer_deferred, handlers_imports, orelse_imports, final_imports
            )
            handler_tail = _merge_import_maps(outer_deferred, final_imports)
            orelse_tail = _merge_import_maps(outer_deferred, final_imports)
            h_count = len(node.handlers)
            handler_type_deferred = [{} for _ in range(h_count)] + [handler_tail]
            for h_idx in range(h_count - 1, -1, -1):
                handler_type_deferred[h_idx] = _merge_import_maps(
                    per_handler_imports[h_idx], handler_type_deferred[h_idx + 1]
                )
        else:
            body_tail = outer_deferred
            handler_tail = outer_deferred
            orelse_tail = outer_deferred

        try:
            body_any_res = self._visit_module_stmt_seq(
                node.body, body_tail, track_any=dict(saved)
            )
            body_any = body_any_res if body_any_res is not None else dict(saved)
            body_scope = dict(top.bindings)

            finally_any = dict(body_any)
            handler_exits: list[dict[str, frozenset[str]]] = []
            for h_idx, handler in enumerate(node.handlers):
                top.bindings = dict(body_any)
                if handler.type is not None:
                    if is_mod:
                        self._deferred_mod_bindings = handler_type_deferred[h_idx]
                    self.visit(handler.type)
                    if is_mod:
                        self._deferred_mod_bindings = outer_deferred
                had_prev = False
                prev_val = _EMPTY_TAGS
                if handler.name:
                    had_prev = handler.name in top.bindings
                    prev_val = top.bindings.get(handler.name, _EMPTY_TAGS)
                    top.bindings[handler.name] = _EMPTY_TAGS
                try:
                    updated_any = self._visit_module_stmt_seq(
                        handler.body, handler_tail, track_any=finally_any
                    )
                    if updated_any is not None:
                        finally_any = updated_any
                finally:
                    if handler.name:
                        cur_bindings = self._scopes[-1].bindings
                        if had_prev:
                            cur_bindings[handler.name] = prev_val
                        else:
                            cur_bindings.pop(handler.name, None)
                handler_exits.append(dict(top.bindings))

            top.bindings = dict(body_scope)
            updated_orelse_any = self._visit_module_stmt_seq(
                node.orelse, orelse_tail, track_any=finally_any
            )
            if updated_orelse_any is not None:
                finally_any = updated_orelse_any
            merged = dict(top.bindings)
            for h_exit in handler_exits:
                merged = _merge_bindings(merged, h_exit)

            if node.finalbody:
                finally_entry = _merge_bindings(finally_any, merged)
                if finally_entry != merged and self._try_finally_depth < 4:
                    self._try_finally_depth += 1
                    try:
                        top.bindings = dict(finally_entry)
                        self._visit_module_stmt_seq(node.finalbody, outer_deferred)
                        top.bindings = dict(merged)
                        self._visit_module_stmt_seq(node.finalbody, outer_deferred)
                    finally:
                        self._try_finally_depth -= 1
                else:
                    top.bindings = dict(finally_entry)
                    self._visit_module_stmt_seq(node.finalbody, outer_deferred)
            else:
                top.bindings = merged
        finally:
            self._deferred_mod_bindings = outer_deferred

    def _visit_comp(
        self,
        generators: list[ast.comprehension],
        exprs: Sequence[ast.AST],
        *,
        is_deferred: bool = False,
    ) -> None:
        if generators:
            self.visit(generators[0].iter)
        self._scopes.append(_Scope(is_comp=True, is_deferred=is_deferred))
        try:
            for idx, gen in enumerate(generators):
                if idx > 0:
                    self.visit(gen.iter)
                self.visit(gen.target)
                self._shadow_target(gen.target)
                for cond in gen.ifs:
                    self.visit(cond)
            for expr in exprs:
                self.visit(expr)
        finally:
            self._scopes.pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comp(node.generators, (node.elt,))

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comp(node.generators, (node.elt,))

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comp(node.generators, (node.elt,), is_deferred=True)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comp(node.generators, (node.key, node.value))

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        self._visit_args_enclosing(node.args)
        if node.returns is not None:
            self.visit(node.returns)
        self._bind(node.name, _EMPTY_TAGS)
        fn_scope = _Scope(is_deferred=True)
        fn_globals, fn_nonlocals = _collect_scope_decls(node.body)
        fn_scope.globals.update(fn_globals)
        fn_scope.nonlocals.update(fn_nonlocals)
        prev_breaks = self._loop_break_stack
        prev_continues = self._loop_continue_stack
        self._loop_break_stack = []
        self._loop_continue_stack = []
        self._scopes.append(fn_scope)
        try:
            self._bind_args_inner(node.args)
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._scopes.pop()
            self._loop_break_stack = prev_breaks
            self._loop_continue_stack = prev_continues

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._visit_args_enclosing(node.args)
        prev_breaks = self._loop_break_stack
        prev_continues = self._loop_continue_stack
        self._loop_break_stack = []
        self._loop_continue_stack = []
        self._scopes.append(_Scope(is_deferred=True))
        try:
            self._bind_args_inner(node.args)
            self.visit(node.body)
        finally:
            self._scopes.pop()
            self._loop_break_stack = prev_breaks
            self._loop_continue_stack = prev_continues

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for base in node.bases:
            self.visit(base)
            if self._rel_path != "cli_hygiene.py" and self._base_has_argparse_parser(base):
                self._record(
                    getattr(node, "lineno", 1),
                    "raw_argparser",
                    "argparse.ArgumentParser",
                    (
                        "subclassing argparse.ArgumentParser outside cli_hygiene.py is forbidden; "
                        "use cli_hygiene.RedactingArgumentParser"
                    ),
                )
        for kw in node.keywords:
            self.visit(kw)
        self._bind(node.name, _EMPTY_TAGS)
        cls_scope = _Scope(is_class=True)
        cls_globals, cls_nonlocals = _collect_scope_decls(node.body)
        cls_scope.globals.update(cls_globals)
        cls_scope.nonlocals.update(cls_nonlocals)
        prev_breaks = self._loop_break_stack
        prev_continues = self._loop_continue_stack
        self._loop_break_stack = []
        self._loop_continue_stack = []
        self._scopes.append(cls_scope)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._scopes.pop()
            self._loop_break_stack = prev_breaks
            self._loop_continue_stack = prev_continues

    def _unbind_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            scope = self._target_scope_for_write(target.id)
            if scope is self._scopes[0]:
                if scope is self._scopes[-1] or not scope.bindings.get(target.id):
                    scope.bindings.pop(target.id, None)
            elif scope is self._scopes[-1]:
                if scope.is_class:
                    scope.bindings.pop(target.id, None)
                else:
                    # Deleting a function-local name never falls back to builtins/globals.
                    scope.bindings[target.id] = _EMPTY_TAGS
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._unbind_target(elt)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            self.visit(target)
            self._unbind_target(target)

    def visit_Call(self, node: ast.Call) -> None:
        lineno = getattr(node, "lineno", 1)
        # Visit in strict Python left-to-right evaluation order: func -> args -> keywords.
        self.visit(node.func)
        func_tags = self._expr_tags(node.func)
        arg0_tags: frozenset[str] = _EMPTY_TAGS
        arg1_str: str | None = None
        bases_has_ap_1 = False
        for idx, arg in enumerate(node.args):
            self.visit(arg)
            if idx == 0:
                arg0_tags = self._expr_tags(arg)
            elif idx == 1:
                arg1_str = _resolve_str_const(arg)
                bases_has_ap_1 = self._bases_expr_has_argparse_parser(arg)
        for kw in node.keywords:
            self.visit(kw)

        if "argparse_parser" in func_tags:
            self._record(
                lineno,
                "raw_argparser",
                "argparse.ArgumentParser",
                (
                    "raw argparse.ArgumentParser instantiation forbidden; "
                    "use cli_hygiene.RedactingArgumentParser"
                ),
            )
        if self._rel_path not in _DEDUPE_ERROR_EXEMPT_FILES:
            for tag in sorted(func_tags):
                if tag.startswith("dedupe_fn:"):
                    sym = tag.split(":", 1)[1]
                    self._record(
                        lineno,
                        "direct_dedupe_error",
                        sym,
                        (
                            f"direct cli_hygiene.{sym}() call forbidden; "
                            f"use cli_hygiene.finalize_redacted_errors()"
                        ),
                    )

        # Flag dynamic getattr(argparse, "ArgumentParser") and getattr(cli_hygiene, "dedupe_*")
        # directly (including aliased builtins), even when stored instead of immediately called.
        if "builtin:getattr" in func_tags and 2 <= len(node.args) <= 3:
            if "argparse_mod" in arg0_tags and arg1_str == "ArgumentParser":
                self._record(
                    lineno,
                    "raw_argparser",
                    "argparse.ArgumentParser",
                    (
                        "dynamic getattr(argparse, 'ArgumentParser') forbidden; "
                        "use cli_hygiene.RedactingArgumentParser"
                    ),
                )
            if (
                "cli_hygiene_mod" in arg0_tags
                and arg1_str in _FORBIDDEN_DEDUPE_NAMES
                and self._rel_path not in _DEDUPE_ERROR_EXEMPT_FILES
            ):
                self._record(
                    lineno,
                    "direct_dedupe_error",
                    arg1_str,
                    (
                        f"dynamic getattr(cli_hygiene, {arg1_str!r}) forbidden; "
                        f"use cli_hygiene.finalize_redacted_errors()"
                    ),
                )

        # Flag dynamic 3-arg type(name, bases, ns) outside cli_hygiene.py (including starred/aliased bases).
        if (
            self._rel_path != "cli_hygiene.py"
            and "builtin:type" in func_tags
            and len(node.args) == 3
            and bases_has_ap_1
        ):
            self._record(
                lineno,
                "raw_argparser",
                "argparse.ArgumentParser",
                (
                    "dynamic subclassing of argparse.ArgumentParser outside cli_hygiene.py "
                    "is forbidden; use cli_hygiene.RedactingArgumentParser"
                ),
            )


def audit_cli_hygiene_ast_source(
    source: str,
    rel_path: str,
    *,
    report_syntax_error: bool = False,
) -> list[dict[str, Any]]:
    """Audit one Python source string for raw ArgumentParser and direct dedupe error calls."""
    norm_rel = Path(str(rel_path).replace("\\", "/")).as_posix()
    try:
        tree = ast.parse(source, filename=norm_rel, feature_version=(3, 9))
    except SyntaxError as exc:
        if not report_syntax_error:
            return []
        lineno = int(exc.lineno or 1)
        return [
            {
                "file": norm_rel,
                "line": lineno,
                "kind": "syntax_error",
                "symbol": "",
                "message": f"{norm_rel}:{lineno}: SyntaxError: {exc.msg}",
            }
        ]
    visitor = _CliHygieneAstVisitor(norm_rel)
    visitor.visit(tree)
    visitor.violations.sort(
        key=lambda item: (item["file"], item["line"], item["kind"], item["symbol"])
    )
    return visitor.violations


def _audit_cli_hygiene_ast_from_cache(
    py_files: Sequence[str],
    py_text_cache: dict[str, str],
) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    for rel_path in sorted(py_files):
        if rel_path in FROZEN_FILES or _is_test_py(rel_path):
            continue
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
    (
        regular_files,
        symlink_files,
        symlink_dirs,
        non_regular_files,
        suspicious_dirs,
    ) = _walk_repo(resolved_root)
    violations: list[dict[str, Any]] = []
    for rel_dir in symlink_dirs:
        violations.append(
            {
                "file": rel_dir,
                "line": 0,
                "kind": "unsafe_io",
                "symbol": "",
                "message": f"{rel_dir}: symlinked directory inside repository",
            }
        )
    for rel_path in symlink_files:
        if rel_path.lower().endswith(".py") and rel_path not in FROZEN_FILES and not _is_test_py(rel_path):
            violations.append(
                {
                    "file": rel_path,
                    "line": 0,
                    "kind": "unsafe_io",
                    "symbol": "",
                    "message": f"{rel_path}: symlinked Python file inside repository",
                }
            )
    for rel_path in non_regular_files:
        walk_err_path = _extract_walk_error_path(rel_path)
        if walk_err_path is not None:
            violations.append(
                {
                    "file": walk_err_path,
                    "line": 0,
                    "kind": "unsafe_io",
                    "symbol": "",
                    "message": _redact_host_paths(rel_path, resolved_root),
                }
            )
        elif rel_path.lower().endswith(".py") and rel_path not in FROZEN_FILES and not _is_test_py(rel_path):
            violations.append(
                {
                    "file": rel_path,
                    "line": 0,
                    "kind": "unsafe_io",
                    "symbol": "",
                    "message": f"{rel_path}: non-regular Python entry inside repository",
                }
            )
    for rel_dir in suspicious_dirs:
        if rel_dir.lower().endswith(".py") and rel_dir not in FROZEN_FILES and not _is_test_py(rel_dir):
            violations.append(
                {
                    "file": rel_dir,
                    "line": 0,
                    "kind": "unsafe_io",
                    "symbol": "",
                    "message": f"{rel_dir}: directory has .py suffix",
                }
            )

    py_files = [p for p in regular_files if p.lower().endswith(".py")]
    for rel_path in sorted(py_files):
        if rel_path in FROZEN_FILES or _is_test_py(rel_path):
            continue
        try:
            raw = strict_inputs.read_regular_file(
                resolved_root / rel_path,
                max_bytes=strict_inputs.MAX_PIN_BYTES,
                label=rel_path,
            )
        except strict_inputs.StrictInputError as exc:
            violations.append(
                {
                    "file": rel_path,
                    "line": 0,
                    "kind": "unsafe_io",
                    "symbol": "",
                    "message": f"{rel_path}: {_redact_host_paths(exc.reason, resolved_root)}",
                }
            )
            continue
        try:
            source = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            violations.append(
                {
                    "file": rel_path,
                    "line": 0,
                    "kind": "decode_error",
                    "symbol": "",
                    "message": f"{rel_path}: invalid UTF-8 ({exc})",
                }
            )
            continue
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
    """Execute all 19 repository CLI check gates and return (results, all_passed, unsafe_io)."""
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

    # 4. Python 3.9 AST & API portability audit across all .py files.
    py_files = [p for p in regular_files if p.lower().endswith(".py")]
    ast_failures = 0
    for rel_dir in suspicious_dirs:
        if rel_dir.lower().endswith(".py"):
            ast_failures += 1
            errors.append(f"python source {rel_dir}: directory has .py suffix")
    py_text_cache: dict[str, str] = {}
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
        findings = audit_python39_ast_source(text, rel_path)
        if findings:
            ast_failures += len(findings)
            errors.extend(findings)
    checks["python39_ast_portability"] = (
        CHECK_PASS if py_files and ast_failures == 0 else CHECK_FAIL
    )

    # 5. Hygiene & privacy audit (host paths, offline HTML explorer, JSON privacy keys).
    hygiene_failures = 0

    # 5a. Host workspace path scan across JSON/Markdown/HTML/YAML and unpinned runtime Python.
    for rel_path in regular_files:
        ext = Path(rel_path).suffix.lower()
        check_host_path = ext in SCANNED_HYGIENE_EXTENSIONS or (
            ext == ".py" and rel_path not in FROZEN_FILES and not _is_test_py(rel_path)
        )
        if not check_host_path:
            continue
        evaluated_any_read = True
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
        leak_label = _find_host_path_leak(text)
        if leak_label is not None:
            hygiene_failures += 1
            errors.append(f"{leak_label} leaked into {rel_path}")

    # 5b. Offline HTML explorer (docs/index.html) CSP, URLs, and fail-closed badges.
    explorer_rel = "docs/index.html"
    explorer_verified = False
    evaluated_any_read = True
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
        else:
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
        py_files, py_text_cache
    )
    if private_import_violations:
        hygiene_failures += len(private_import_violations)
        errors.extend(item["message"] for item in private_import_violations)

    # 5e. Permanent static AST ratchets: zero `node -e`/`--eval` subprocess calls
    # across all `.py` files, and zero raw `argparse.ArgumentParser` or direct
    # `dedupe_and_bound_errors*` calls across unpinned non-test Python files.
    node_eval_violations = _audit_no_node_eval_calls_from_cache(py_files, py_text_cache)
    if node_eval_violations:
        hygiene_failures += len(node_eval_violations)
        errors.extend(item["message"] for item in node_eval_violations)

    cli_hygiene_violations = _audit_cli_hygiene_ast_from_cache(py_files, py_text_cache)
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
        f"hygiene={s['hygiene_violation_count']} violations",
    ]
    if report["scope"] == "full":
        parts.append(f"cli_gates={s['cli_gates_passed']}/{s['cli_gate_count']}")
    print(" | ".join(parts), file=stream)
    for err in report["errors"]:
        print(f"- {_redact_cli_error(err)}", file=sys.stderr)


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
            "Run full repository audit (all 6 static checks plus all 19 CLI check gates).",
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

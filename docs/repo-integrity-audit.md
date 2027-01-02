# Additive repository integrity audit & hardened shared output layer

An AI-assisted, agent-run, owner-review-pending additive layer consisting of
five pure-standard-library Python 3.9-3.13 modules —
[safe_outputs.py](../safe_outputs.py),
[cli_hygiene.py](../cli_hygiene.py),
[strict_dir_inputs.py](../strict_dir_inputs.py),
[repo_ast_ratchets.py](../repo_ast_ratchets.py), and
[repo_integrity_audit.py](../repo_integrity_audit.py) — that closes the
direct-CLI strict I/O and hygiene gaps across unpinned emitters and analyzers
and provides a single offline verifier for the repository's 83 frozen files (82
immutable files plus `strict_inputs.py`), 65/65 JSON inventory, Python 3.9 AST
portability, fail-closed hygiene/privacy boundaries, and all 20 CLI check gates.

## Shared hardened output layer (`safe_outputs.py`) & CLI hygiene (`cli_hygiene.py`)

`safe_outputs.py` is an additive companion to frozen `strict_inputs.py` (leaving
`strict_inputs.py` and all 82 immutable files byte-identical). It exposes three
non-creating target preflight validators (`preflight_atomic_target`,
`preflight_exclusive_target`, `preflight_empty_or_new_dir`), an empty-directory
creator (`ensure_empty_regular_dir`), and two file write primitives carrying a
structured `SafeOutputError.kind` taxonomy:

- `preflight_atomic_target(path, *, label="output", create_parents=True)` and
  `preflight_exclusive_target(path, *, label="output")`: validate output paths
  early — rejecting trailing `/`, `/.`, `..`, symlinks, symlinked parents,
  missing-dir-then-`..`, FIFOs, directories, and (for exclusive) existing
  files — without creating any directories or temporary files. Used ahead of
  rendering/evaluation in `build_explorer.py`, `queue_lifecycle.py`,
  `review_triage.py`, `staffing_envelope.py`, `artifact_bundle_verify.py`,
  `artifact_bundle_export.py`, `artifact_bundle_diff.py`,
  `artifact_bundle_series.py`, `explorer_report_verify.py`,
  `sensitivity_sweep.py`, `domain_rollup_v2.py`, `repo_integrity_audit.py`,
  and `stress_fuzz_harness.py`.
- `preflight_empty_or_new_dir(path, *, label="output directory", create_parents=False)` and
  `ensure_empty_regular_dir(path, *, label="output directory", create_parents=False)`:
  validate and safely create empty/new regular directories for multi-file bundle
  exports (`artifact_bundle_export.py`), rejecting non-empty directories
  (`KIND_DIR_NOT_EMPTY`), symlinks, symlinked/non-directory parents,
  `..`-after-missing, regular files, and FIFOs before writing any files, using
  umask-respecting `0o755 & ~umask` mode and parent-directory `fsync`.

- `write_atomic_bytes(path, payload, *, max_bytes, label, create_parents=True, fsync=True)`:
  for regenerable artifacts (`settlement_operations_contribution.py`,
  `settlement_006_contribution.py`, `settlement_007_contribution.py`,
  `settlement_006_dispatch_audit.py`, `settlement_007_dispatch_audit.py`,
  `build_explorer.py`, `repo_integrity_audit.py`, `queue_lifecycle.py check`,
  `review_triage.py check`, `staffing_envelope.py check`,
  `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`,
  `artifact_bundle_diff.py check`, `artifact_bundle_series.py check`,
  `explorer_report_verify.py check`, `stress_fuzz_harness.py check`). Enforces path sanity (no
  empty, `.`, `..`, trailing-slash, or NUL paths), payload byte caps before any
  directory creation, top-down `os.lstat` parent validation (rejecting symlinks,
  non-directories, and `..` traversal after missing directories), safe
  step-by-step `os.mkdir`, target `os.lstat` regular-file verification,
  umask-respecting/mode-preserving permissions (reading `/proc/self/status`
  `Umask:` when available to avoid mutating process umask), sibling
  `tempfile.mkstemp` writes, `os.fsync`, pre-replace `os.lstat` re-verification,
  atomic `os.replace`, temp cleanup on any exception, and parent-directory
  `os.fsync`.
- `write_exclusive_new_bytes(path, payload, *, max_bytes, label, fsync=True)`:
  for create-new-only outputs (`domain_rollup_v2.py`, `sensitivity_sweep.py`,
  `queue_lifecycle.py`, `review_triage.py`, `staffing_envelope.py`,
  `artifact_bundle_verify.py verify`, `artifact_bundle_export.py export`,
  `artifact_bundle_diff.py diff`, `artifact_bundle_series.py analyze`,
  `explorer_report_verify.py verify`, `stress_fuzz_harness.py run`).
  Validates all existing parent directories via `os.lstat`, refuses any
  existing, symlinked, or non-regular target, creates exclusively via
  `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK`, calls `os.fsync` on
  both descriptor and parent directory, and unlinks the newly created file if
  writing fails mid-stream so no partial file is left behind.

- `format_safe_output_error(exc, *, out_path=None, extra_roots=())` and
  `write_json_out(path, payload, *, max_bytes, create_parents=False, serializer=cli_hygiene.canonical_json_bytes, label="JSON output", fsync=True, error_cls=SafeOutputError, extra_roots=())`:
  format host-path-redacted, terminal-sanitized CLI output diagnostics
  (preserving explicit `symlink` and `non-regular` FIFO diagnostics) and wrap
  `write_atomic_bytes()` with serialization and error mapping for shared use
  across the unpinned settlement emitters and dispatch audits.

All five unpinned settlement CLIs
(`settlement_operations_contribution.py`, `settlement_006_contribution.py`,
`settlement_007_contribution.py`, `settlement_006_dispatch_audit.py`, and
`settlement_007_dispatch_audit.py`) route every input read through
`strict_inputs.py` (with zero double-read TOCTOU in `load_pinned_scenario` for
003, 006, and 007) and every `--out` preflight/write through `safe_outputs.py`
(`format_safe_output_error`, `write_json_out`) and `cli_hygiene.redact_cli_text`.

`cli_hygiene.py` centralizes `FAIL_CLOSED_FLAGS`, `FORBIDDEN_PRIVACY_KEYS` and
iterative `find_forbidden_privacy_keys` (re-exported by
`repo_integrity_audit.py` and shared with `artifact_bundle_verify.py`),
`HOST_PATH_PATTERNS` / `LABELED_HOST_PATH_PATTERNS` (O(1)-stack `REPEAT_ONE`
Windows user-path regex matching JS `_R_HOST_PATS` + O(n)-time, O(1)-memory
iterative multi-word Windows username redaction in Python and JS `_rRWU`) /
`find_host_path_leak` / sibling-safe `redact_host_paths`
(matching JS `_R_UTOK` across `U+001C–U+001F` and `U+0085`),
`has_surrogates` / `sanitize_surrogates`, single-source `strip_control_chars` /
dual-pipeline `safe_display_basename` (shared by `strict_dir_inputs.py` and
`explorer_bundle_oracle.py`), `finalize_redacted_errors` (two-pass
surrogate-safe host-path redaction preventing post-truncation pattern synthesis
and enforcing `<= MAX_ERROR_CHARS` + deduplication with `"<redacted>"`
fallback), `sanitize_terminal_text` / `redact_cli_text` (uniform stderr
redaction across 100% of all 20 unpinned CLIs including
`artifact_bundle_series.py` and `stress_fuzz_harness.py`), subparser-propagating
`RedactingArgumentParser`, `contains_float`, parent-`lstat` `resolve_repo_root`
(catching `TypeError` on broken `os.PathLike` objects and auditing ancestor
parents even when `--repo-root` is omitted), `validate_input_name` (rejecting
lone UTF-16 surrogates, ASCII control characters, `\`, `..`, absolute paths,
and embedded host-path markers), surrogate-safe `dedupe_and_bound_errors` /
`dedupe_and_bound_errors_with_flag`, `canonical_json_bytes`,
`check_output_byte_limit`, and strict `generator_sha256_with_kind` across all
20 unpinned CLIs plus `explorer_bundle_oracle.py` and `explorer_payload.py`
(with `build_explorer.py` sitting over public `explorer_payload.py`,
`explorer_assets.py` — pure assembler over `explorer_styles.py`,
`explorer_audit_engine.py`, `explorer_sections_ui.py`, and
`explorer_staffing_ui.py` — `explorer_compaction.py`,
`explorer_inspector_engine.py`, and `explorer_inspector_ui.py` contracts,
avoiding `explorer_report_inspector.py` and `explorer_bundle_oracle.py`, while
`cross_module_private_import_count == 0` holds across all 12 Explorer modules
including compatibility facade `explorer_report_inspector.py`).

`strict_dir_inputs.py` (importing only stdlib + frozen `strict_inputs` +
`cli_hygiene`, acyclic with zero circular imports) consolidates shared
fail-closed path and directory-input primitives across
`artifact_bundle_verify.py`, `artifact_bundle_diff.py`,
`artifact_bundle_series.py`, and `explorer_report_verify.py`:
`StrictDirInputError` (carrying `strict_inputs.KIND_*`), surrogate- and
control-char-safe `safe_display_name(..., prefer_repo_relative=...)`,
dual-chain raw+normalized ancestor `os.lstat` `validate_regular_file_path()`,
`inspect_strict_path()`, `inspect_strict_path_stat()`, single-walk
`open_and_scan_regular_json_dir()` and `inspect_or_scan_regular_json_dir()`,
and POSIX `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` +
`fstat`/`samestat` + `os.scandir(fd)` `scan_regular_json_dir()` (rejecting
symlinks, symlinked parents, FIFOs/devices, subdirectories, non-UTF-8
`surrogateescape` filenames, stray non-`.json` files, duplicate names, and
entry/file caps).

## Unified repository integrity auditor (`repo_integrity_audit.py`)

`repo_integrity_audit.py` enforces six fast static offline checks plus optional
execution of all 20 deterministic CLI check gates:

| Check | Scope | Enforces |
| --- | --- | --- |
| `strict_regular_file` | static & full | Every frozen file, scanned source/doc/HTML file, and generator self-hash is read as a bounded non-symlink regular file; zero symlinked or non-regular entries inside the repository |
| `no_symlink_parent` | static & full | Zero symlinked directories or symlinked parent components anywhere inside the repository |
| `immutable_pins` | static & full | Exact byte count and SHA-256 digest across all **82 immutable files** plus `strict_inputs.py` (**83 frozen files** across 10 categories) |
| `json_inventory_complete` | static & full | Non-symlink repository walk (skipping only a real top-level `.git` entry and regular `.pyc` files inside real `__pycache__` dirs) discovers the exact set of **65/65 registered immutable regular `.json` files** case-insensitively (zero missing fixtures, zero uncatalogued/case-variant/non-regular/directory JSON entries) |
| `python39_ast_portability` | static & full | Every `.py` file (**90 files** including `explorer_compaction.py`, `explorer_styles.py`, `explorer_audit_engine.py`, `explorer_sections_ui.py`, `explorer_staffing_ui.py`, `explorer_inspector_engine.py`, `explorer_inspector_ui.py`, `stress_fuzz_harness.py`, and `tests/test_stress_fuzz_harness.py`) parses once via `repo_ast_ratchets.parse_python39_ast()` (`ast.parse(..., feature_version=(3, 9))`, handling both `SyntaxError` and Python 3.9/3.10 NUL-byte `ValueError`) and passes a 2-pass AST audit catching Python 3.10+ runtime hazards (PEP 604 `\|` unions in `isinstance`/`issubclass`, un-future-annotated annotations, or runtime type expressions, `zip(..., strict=...)`, `bisect*(..., key=...)`, `dataclass(..., slots=/kw_only=/match_args=)`, `datetime.UTC`, `tomllib`, `itertools.pairwise`/`batched`, `contextlib.chdir`/`aclosing`, `inspect.get_annotations`, 3.10+ `typing`/`sys`/`os` symbols, `ExceptionGroup`/`aiter`/`anext`, `.bit_count()`/`.is_junction()`) |
| `hygiene_and_privacy` | static & full | Zero host workspace or user-home path leaks across JSON, Markdown, HTML, YAML, and unpinned runtime Python files; HTML-parsed `docs/index.html` verification enforcing a real `<meta>` `default-src 'none'` CSP without permissive sources, zero external URLs/protocol-relative links/embed tags/network primitives, and all 8 fail-closed boundary badges; zero forbidden coordinate/GPS/PII keys across all 65/65 JSON files; and four permanent static AST ratchets (backed by `repo_ast_ratchets.py` `ScopedAstVisitorBase` and single-pass AST caching) preserving `STATIC_CHECK_KEYS`/`FULL_CHECK_KEYS` verbatim: (1) `audit_cross_module_private_imports()` (`summary.cross_module_private_import_count == 0`, surfaced as `private_imports=0`) forbidding cross-module private `_` imports/attributes/`getattr`/`setattr`/`hasattr`/`delattr` across unpinned non-test Python files including the modularized Explorer modules (`explorer_payload.py`, `explorer_assets.py`, `explorer_styles.py`, `explorer_audit_engine.py`, `explorer_sections_ui.py`, `explorer_staffing_ui.py`, `explorer_compaction.py`, `explorer_inspector_engine.py`, `explorer_inspector_ui.py`, `explorer_report_inspector.py`, `build_explorer.py`, and `explorer_bundle_oracle.py`, tracking `frozenset` branch/try/mid-block/loop-carried/`break` unions, tuple/list/starred unpacking, `IfExp`/`BoolOp`/comprehension walrus bindings, suffix deferred top-level imports, and `global`/`nonlocal` while allowing strict `__dunder__` identifiers, `self._x`, local shadowing, frozen-to-frozen references, and `tests/`); (2) `audit_no_node_eval_calls()` (`summary.node_eval_violation_count == 0`, surfaced as `node_eval=0`) scanning all `.py` files (including `tests/`, failing closed standalone on symlinked/unreadable/non-UTF-8/`SyntaxError`/NUL-byte `.py` files) with lexical/branch tracking to forbid `node -e` / `--eval` / `-p` / `--print` / `-pe` / `-ep` subprocess invocations (including variable-bound `shutil.which("node")`, `env`/`KEY=VAL` prefixes, list builders, `args=`/`shell=True` strings and head-position `shell=True` sequences, enclosing-scope `.append()`/`.extend()` mutations, `f`-strings, and `os.system`/`os.popen`) and block Linux `131 KiB` `E2BIG` regressions; and (3) `audit_cli_hygiene_ast()` (`summary.raw_argparser_violation_count == 0`, `summary.direct_dedupe_error_violation_count == 0`, `summary.cli_hygiene_ast_violation_count == 0`, surfaced as `cli_hygiene=0`) scanning all unpinned non-test `.py` files (excluding `FROZEN_FILES`, failing closed standalone on unsafe I/O and parse errors) with branch-safe `frozenset` scope/alias/`global`/`nonlocal`/walrus/`builtins`/starred-base tracking to forbid raw `argparse.ArgumentParser` instantiations, subclassing (static `class` or 3-argument `type()`), dynamic `getattr(argparse, "ArgumentParser")`, and `add_subparsers(parser_class=argparse.ArgumentParser)` calls (including `**{"parser_class": ...}` and `**dict(parser_class=...)`) across all unpinned non-test `.py` files (including `cli_hygiene.py`, where only subclassing `argparse.ArgumentParser` is exempt), and direct `dedupe_and_bound_errors` / `dedupe_and_bound_errors_with_flag` calls outside `cli_hygiene.py` (`_DEDUPE_ERROR_EXEMPT_FILES == frozenset({"cli_hygiene.py"})`, legacy `explorer_bundle_oracle.py` exemption retired) |
| `cli_gates` | full only | Runs all 20 deterministic repository CLI gates (`settlement_preflight.py check`, `settlement_preflight_coverage.py check`, `evidence_preflight.py check`, `settlement_operations_contribution.py check`, `settlement_004..007_contribution.py check`, `settlement_006..007_dispatch_audit.py check`, `build_explorer.py --check`, `queue_lifecycle.py check`, `review_triage.py check`, `staffing_envelope.py check`, `artifact_bundle_verify.py check`, `artifact_bundle_export.py check`, `artifact_bundle_diff.py check`, `artifact_bundle_series.py check`, `explorer_report_verify.py check`, `stress_fuzz_harness.py check`) |

## CLI usage & exit codes

```bash
python3 -B repo_integrity_audit.py static-check
python3 -B repo_integrity_audit.py check
python3 -B repo_integrity_audit.py static-check --json --out /tmp/repo-integrity.json
```

- Output JSON schema: `synthetic-aerial-repo-integrity/1` (sorted keys, 2-space
  indent, `allow_nan=False`, trailing LF, no timestamps, no host paths, portable
  `repo_root` marker, `authorizes: []`, and all fail-closed non-authorization
  flags). Enforces `MAX_REPORT_BYTES` (`262,144` bytes) uniformly on both
  stdout `--json` and `--out` writes, and preflights `--out` via
  `safe_outputs.preflight_atomic_target()` before running repository checks.
- Exit codes:
  - `0`: all checks in the requested scope passed (`valid: true`).
  - `1`: one or more integrity, pin, AST, hygiene, or CLI gate checks failed.
  - `2`: invalid CLI usage / `--repo-root` (`USAGE_ERROR`), unsafe filesystem
    I/O (`UNSAFE_IO`), or unusable `--out` destination (`REPORT_WRITE_FAILED`).

## Non-claims

- Strictly synthetic offline software bookkeeping only. Passing
  `repo_integrity_audit.py` does not fly hardware, establish survey control,
  approve any site, resolve any `BG-001..015` gate, or substitute for human
  review.
- Owner review remains pending.

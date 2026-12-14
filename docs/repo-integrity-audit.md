# Additive repository integrity audit & hardened shared output layer

An AI-assisted, agent-run, owner-review-pending additive layer consisting of two
pure-standard-library Python 3.9-3.13 modules —
[safe_outputs.py](../safe_outputs.py) and
[repo_integrity_audit.py](../repo_integrity_audit.py) — that closes the last
direct-CLI strict I/O gaps across all unpinned settlement contribution emitters
and provides a single offline verifier for the repository's 83 frozen files (82
immutable files plus `strict_inputs.py`), 65/65 JSON inventory, Python 3.9 AST
portability, fail-closed hygiene/privacy boundaries, and all 13 CLI check gates.

## Shared hardened output layer (`safe_outputs.py`)

`safe_outputs.py` is an additive companion to frozen `strict_inputs.py` (leaving
`strict_inputs.py` and all 82 immutable files byte-identical). It exposes two
write primitives carrying a structured `SafeOutputError.kind` taxonomy:

- `write_atomic_bytes(path, payload, *, max_bytes, label, create_parents=True, fsync=True)`:
  for regenerable artifacts (`settlement_operations_contribution.py`,
  `settlement_006_contribution.py`, `settlement_007_contribution.py`,
  `settlement_006_dispatch_audit.py`, `settlement_007_dispatch_audit.py`,
  `build_explorer.py`, `repo_integrity_audit.py`, `queue_lifecycle.py check`,
  `review_triage.py check`). Enforces path sanity (no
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
  `queue_lifecycle.py`, `review_triage.py`).
  Validates all existing parent directories via `os.lstat`, refuses any
  existing, symlinked, or non-regular target, creates exclusively via
  `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK`, calls `os.fsync` on
  both descriptor and parent directory, and unlinks the newly created file if
  writing fails mid-stream so no partial file is left behind.

All three remaining unpinned settlement contribution CLIs
(`settlement_operations_contribution.py`, `settlement_006_contribution.py`, and
`settlement_007_contribution.py`) now route every input read through
`strict_inputs.py` (with zero double-read TOCTOU in `load_pinned_scenario` for
003, 006, and 007) and every `--out` write through `safe_outputs.py`.

## Unified repository integrity auditor (`repo_integrity_audit.py`)

`repo_integrity_audit.py` enforces six fast static offline checks plus optional
execution of all 13 deterministic CLI check gates:

| Check | Scope | Enforces |
| --- | --- | --- |
| `strict_regular_file` | static & full | Every frozen file, scanned source/doc/HTML file, and generator self-hash is read as a bounded non-symlink regular file; zero symlinked or non-regular entries inside the repository |
| `no_symlink_parent` | static & full | Zero symlinked directories or symlinked parent components anywhere inside the repository |
| `immutable_pins` | static & full | Exact byte count and SHA-256 digest across all **82 immutable files** plus `strict_inputs.py` (**83 frozen files** across 10 categories) |
| `json_inventory_complete` | static & full | Non-symlink repository walk (skipping only a real top-level `.git` entry and regular `.pyc` files inside real `__pycache__` dirs) discovers the exact set of **65/65 registered immutable regular `.json` files** case-insensitively (zero missing fixtures, zero uncatalogued/case-variant/non-regular/directory JSON entries) |
| `python39_ast_portability` | static & full | Every `.py` file parses with `ast.parse(..., feature_version=(3, 9))` and passes a 2-pass AST audit catching Python 3.10+ runtime hazards (PEP 604 `\|` unions in `isinstance`/`issubclass`, un-future-annotated annotations, or runtime type expressions, `zip(..., strict=...)`, `bisect*(..., key=...)`, `dataclass(..., slots=/kw_only=/match_args=)`, `datetime.UTC`, `tomllib`, `itertools.pairwise`/`batched`, `contextlib.chdir`/`aclosing`, `inspect.get_annotations`, 3.10+ `typing`/`sys`/`os` symbols, `ExceptionGroup`/`aiter`/`anext`, `.bit_count()`/`.is_junction()`) |
| `hygiene_and_privacy` | static & full | Zero host workspace or user-home path leaks across JSON, Markdown, HTML, YAML, and unpinned runtime Python files; HTML-parsed `docs/index.html` verification enforcing a real `<meta>` `default-src 'none'` CSP without permissive sources, zero external URLs/protocol-relative links/embed tags/network primitives, and all 8 fail-closed boundary badges; zero forbidden coordinate/GPS/PII keys across all 65/65 JSON files |
| `cli_gates` | full only | Runs all 13 deterministic repository CLI gates (`settlement_preflight.py check`, `settlement_preflight_coverage.py check`, `evidence_preflight.py check`, `settlement_operations_contribution.py check`, `settlement_004..007_contribution.py check`, `settlement_006..007_dispatch_audit.py check`, `build_explorer.py --check`, `queue_lifecycle.py check`, `review_triage.py check`) |

## CLI usage & exit codes

```bash
python3 -B repo_integrity_audit.py static-check
python3 -B repo_integrity_audit.py check
python3 -B repo_integrity_audit.py static-check --json --out /tmp/repo-integrity.json
```

- Output JSON schema: `synthetic-aerial-repo-integrity/1` (sorted keys, 2-space
  indent, `allow_nan=False`, trailing LF, no timestamps, no host paths, portable
  `repo_root` marker, `authorizes: []`, and all fail-closed non-authorization
  flags).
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

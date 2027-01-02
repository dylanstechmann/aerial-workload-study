#!/usr/bin/env python3
"""Compatibility facade for Explorer v8 multi-kind report inspector modules.

Pure Python standard library (Python 3.9-3.13 compatible). Exposes all 42
public Explorer v8 inspector symbols in ``__all__`` — 41 re-exports from four
single-concern acyclic modules plus :func:`compact_base_engine_js` lazily
delegating to :func:`explorer_assets.compact_base_engine_js` (plus non-``__all__``
legacy alias ``_compact_js``) — without circular imports:

- :mod:`explorer_compaction`: generic pure-stdlib JS, CSS, and HTML compactors
  (``compact_js``, ``compact_css``, ``compact_html``; leaf importing ``re`` only).
- :mod:`explorer_inspector_engine`: read-only browser verification JS
  (``REPORT_VERIFY_JS``, embedded inside ``BEGIN_AUDIT_ENGINE..END_AUDIT_ENGINE``;
  imports only :func:`explorer_compaction.compact_js` and builds all host-path
  regular expressions from split/escaped character sequences).
- :mod:`explorer_inspector_ui`: zero-dependency leaf holding Section 10 static
  UI templates (``REPORT_INSPECTOR_CSS``, ``REPORT_INSPECTOR_PREVIEW_HTML``,
  ``REPORT_INSPECTOR_HTML``, ``REPORT_INSPECTOR_UI_JS``) imported directly by
  :mod:`explorer_assets` and :mod:`build_explorer` so static HTML generation
  never transitively imports :mod:`explorer_report_inspector` or
  :mod:`explorer_bundle_oracle`.
- :mod:`explorer_bundle_oracle`: pure-stdlib Python v8 reference oracle
  (:func:`verify_v8_bundle_bytes`, aliased as :func:`verify_v7_bundle_bytes`
  and :func:`verify_v6_bundle_bytes`) plus schema and cap constants matching
  ``artifact_bundle_verify.verify_bundle(..., replay=False)``.

Design boundaries (hard):
- Zero analytical solvers are ported to JavaScript (``AGENTS.md``). The browser
  performs strictly read-only verification and directs cryptographic
  ``--replay`` reproduction to the Python CLI.
- Zero ``innerHTML`` / ``outerHTML`` / ``insertAdjacentHTML`` / ``document.write`` /
  external network APIs; strict ``default-src 'none'`` CSP preserved.
- Leaves all 83 frozen files (82 immutable files + ``strict_inputs.py``) and the
  65/65 JSON inventory 100% byte-identical.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

from explorer_bundle_oracle import (
    ANALYTICAL_SCHEMAS,
    MAX_ARTIFACTS,
    MAX_ARTIFACT_BYTES,
    MAX_BUNDLE_BYTES,
    MAX_FILENAME_UTF8_BYTES,
    MAX_GRID_CELLS,
    MAX_HANDOFFS_BYTES,
    MAX_HANDOFFS_SOURCES,
    MAX_LATENCY_DELTAS,
    MAX_MINUTE,
    MAX_REVIEW_MINUTES_ENVELOPE,
    MAX_REVIEW_MINUTES_TRIAGE,
    MAX_SCENARIO_CELLS,
    MAX_SERIES_BUNDLES,
    MAX_SHIFTS,
    MIN_REVIEW_MINUTES_ENVELOPE,
    MIN_SERIES_BUNDLES,
    SCHEMA_BUNDLE_DIFF,
    SCHEMA_BUNDLE_EXPORT,
    SCHEMA_BUNDLE_SERIES,
    SCHEMA_HANDOFFS,
    SCHEMA_LIFECYCLE_COMPARISON,
    SCHEMA_LOCAL_INSPECTOR_RECEIPT,
    SCHEMA_QUEUE_LIFECYCLE,
    SCHEMA_REVIEW_DECISION,
    SCHEMA_REVIEW_TRIAGE,
    SCHEMA_STAFFING_ENVELOPE,
    SCHEMA_STRESS_FUZZ,
    SCHEMA_STRICT_AUDIT,
    SUPPORTED_REPORT_SCHEMAS,
    verify_v6_bundle_bytes,
    verify_v7_bundle_bytes,
    verify_v8_bundle_bytes,
)
from explorer_compaction import (
    compact_css,
    compact_html,
    compact_js,
)
from explorer_inspector_engine import REPORT_VERIFY_JS
from explorer_inspector_ui import (
    REPORT_INSPECTOR_CSS,
    REPORT_INSPECTOR_HTML,
    REPORT_INSPECTOR_PREVIEW_HTML,
    REPORT_INSPECTOR_UI_JS,
)


def compact_base_engine_js(code: str) -> str:
    """Compatibility wrapper delegating lazily to :func:`explorer_assets.compact_base_engine_js`."""
    import explorer_assets

    return explorer_assets.compact_base_engine_js(code)


# Legacy alias preserved for existing test_explorer.py compaction identity checks.
_compact_js = compact_js

__all__ = [
    "ANALYTICAL_SCHEMAS",
    "MAX_ARTIFACTS",
    "MAX_ARTIFACT_BYTES",
    "MAX_BUNDLE_BYTES",
    "MAX_FILENAME_UTF8_BYTES",
    "MAX_GRID_CELLS",
    "MAX_HANDOFFS_BYTES",
    "MAX_HANDOFFS_SOURCES",
    "MAX_LATENCY_DELTAS",
    "MAX_MINUTE",
    "MAX_REVIEW_MINUTES_ENVELOPE",
    "MAX_REVIEW_MINUTES_TRIAGE",
    "MAX_SCENARIO_CELLS",
    "MAX_SERIES_BUNDLES",
    "MAX_SHIFTS",
    "MIN_REVIEW_MINUTES_ENVELOPE",
    "MIN_SERIES_BUNDLES",
    "REPORT_INSPECTOR_CSS",
    "REPORT_INSPECTOR_HTML",
    "REPORT_INSPECTOR_PREVIEW_HTML",
    "REPORT_INSPECTOR_UI_JS",
    "REPORT_VERIFY_JS",
    "SCHEMA_BUNDLE_DIFF",
    "SCHEMA_BUNDLE_EXPORT",
    "SCHEMA_BUNDLE_SERIES",
    "SCHEMA_HANDOFFS",
    "SCHEMA_LIFECYCLE_COMPARISON",
    "SCHEMA_LOCAL_INSPECTOR_RECEIPT",
    "SCHEMA_QUEUE_LIFECYCLE",
    "SCHEMA_REVIEW_DECISION",
    "SCHEMA_REVIEW_TRIAGE",
    "SCHEMA_STAFFING_ENVELOPE",
    "SCHEMA_STRESS_FUZZ",
    "SCHEMA_STRICT_AUDIT",
    "SUPPORTED_REPORT_SCHEMAS",
    "compact_base_engine_js",
    "compact_css",
    "compact_html",
    "compact_js",
    "verify_v6_bundle_bytes",
    "verify_v7_bundle_bytes",
    "verify_v8_bundle_bytes",
]

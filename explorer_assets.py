#!/usr/bin/env python3
"""Pure assembler and compatibility facade for Offline Audit Explorer v8 assets.

Pure Python standard library (Python 3.9-3.13 compatible). Re-exports and
assembles all 11 public Explorer asset symbols from single-concern acyclic
modules:

- :mod:`explorer_styles`: zero-dependency leaf holding ``BASE_CSS``,
  ``STAFFING_CSS``, and ``BEFORE_ENGINE_JS_RAW`` bootstrap source.
- :mod:`explorer_audit_engine`: ``AUDIT_ENGINE_JS_TEMPLATE`` and single-source
  :func:`compact_base_engine_js` (imports only :mod:`explorer_compaction`).
- :mod:`explorer_sections_ui`: zero-dependency leaf holding Sections 1-9
  ``EXPLORER_UI_JS``.
- :mod:`explorer_staffing_ui`: zero-dependency leaf holding Section 11
  ``STAFFING_UI_JS``.
- :mod:`explorer_inspector_engine`: ``REPORT_VERIFY_JS``.
- :mod:`explorer_inspector_ui`: Section 10 ``REPORT_INSPECTOR_CSS`` and
  ``REPORT_INSPECTOR_UI_JS``.
- :mod:`explorer_compaction`: pure-stdlib ``compact_css`` and ``compact_js``.

Zero dependency on :mod:`build_explorer`, :mod:`explorer_payload`,
:mod:`explorer_report_inspector`, or :mod:`explorer_bundle_oracle`.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

import json
from typing import Sequence

import explorer_audit_engine
import explorer_compaction
import explorer_inspector_engine
import explorer_inspector_ui
import explorer_sections_ui
import explorer_staffing_ui
import explorer_styles


__all__ = [
    "AFTER_ENGINE_JS",
    "AUDIT_ENGINE_JS_TEMPLATE",
    "BASE_CSS",
    "BEFORE_ENGINE_JS",
    "COMPACTED_CSS",
    "EXPLORER_UI_JS",
    "INSPECTOR_UI_JS",
    "STAFFING_CSS",
    "STAFFING_UI_JS",
    "compact_base_engine_js",
    "render_audit_engine_js",
]


AUDIT_ENGINE_JS_TEMPLATE = explorer_audit_engine.AUDIT_ENGINE_JS_TEMPLATE
BASE_CSS = explorer_styles.BASE_CSS
STAFFING_CSS = explorer_styles.STAFFING_CSS
EXPLORER_UI_JS = explorer_sections_ui.EXPLORER_UI_JS
INSPECTOR_UI_JS = explorer_inspector_ui.REPORT_INSPECTOR_UI_JS
STAFFING_UI_JS = explorer_staffing_ui.STAFFING_UI_JS
compact_base_engine_js = explorer_audit_engine.compact_base_engine_js

BEFORE_ENGINE_JS = explorer_compaction.compact_js(explorer_styles.BEFORE_ENGINE_JS_RAW)

AFTER_ENGINE_JS = explorer_compaction.compact_js(
    EXPLORER_UI_JS + "\n" + INSPECTOR_UI_JS + "\n" + STAFFING_UI_JS
)

COMPACTED_CSS = explorer_compaction.compact_css(
    BASE_CSS + "\n" + STAFFING_CSS + "\n" + explorer_inspector_ui.REPORT_INSPECTOR_CSS
)


def render_audit_engine_js(col_pack_specs: Sequence[tuple[str, Sequence[str]]]) -> str:
    """Return compacted audit-engine JS with ``__COL_PACK_SPECS_JSON__`` injected."""
    placeholder = "__COL_PACK_SPECS_JSON__"
    if AUDIT_ENGINE_JS_TEMPLATE.count(placeholder) != 1:
        raise ValueError(
            "AUDIT_ENGINE_JS_TEMPLATE must contain exactly one __COL_PACK_SPECS_JSON__ placeholder"
        )
    raw_specs_json = json.dumps(col_pack_specs, separators=(",", ":"), allow_nan=False)
    if "</" in raw_specs_json:
        raise ValueError("col_pack_specs must not contain closing tag sequences")
    specs_json = raw_specs_json.replace("<", "\\u003c")
    rendered_raw = AUDIT_ENGINE_JS_TEMPLATE.replace(placeholder, specs_json, 1)
    return (
        compact_base_engine_js(rendered_raw)
        + explorer_inspector_engine.REPORT_VERIFY_JS
        + r"""      // END_AUDIT_ENGINE"""
    )

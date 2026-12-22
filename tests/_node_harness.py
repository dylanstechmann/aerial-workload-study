"""Shared offline Node.js test harness for Explorer JS-vs-Python parity checks.

Writes temporary ``harness.js`` files inside ``tempfile.TemporaryDirectory()``
instead of passing large JS bundles via ``node -e``, avoiding Linux's 131 KiB
``MAX_ARG_STRLEN`` (``E2BIG``) argv ceiling across Python 3.9-3.13.
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import tempfile

_AUDIT_ENGINE_RE = re.compile(
    r"// BEGIN_AUDIT_ENGINE\n(.*?)// END_AUDIT_ENGINE",
    re.DOTALL,
)


def extract_audit_engine_js(html_text: str) -> str:
    """Extract the embedded ``BEGIN_AUDIT_ENGINE`` .. ``END_AUDIT_ENGINE`` JS block."""
    match = _AUDIT_ENGINE_RE.search(html_text)
    if not match:
        raise AssertionError(
            "missing // BEGIN_AUDIT_ENGINE .. // END_AUDIT_ENGINE block in HTML"
        )
    return match.group(1)


def run_node_script(
    js_source: str,
    *,
    stdin_text: str | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    """Execute ``js_source`` via a temp ``harness.js`` file under Node.js."""
    with tempfile.TemporaryDirectory() as tmpdir:
        script_path = Path(tmpdir) / "harness.js"
        script_path.write_text(js_source, encoding="utf-8")
        return subprocess.run(
            ["node", str(script_path)],
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=timeout,
        )

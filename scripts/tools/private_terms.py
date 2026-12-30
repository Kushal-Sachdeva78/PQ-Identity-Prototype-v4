"""Optional extra terms for the name and path scrubbing, read from private/lint_terms.txt.

The file is local (a fresh clone has none). Scripts that need it pass required=True and stop
without it; the others use the list when it exists.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TERMS_FILE = ROOT / "private" / "lint_terms.txt"
NEUTRAL = "[redacted]"


def available() -> bool:
    return TERMS_FILE.exists()


def terms(required: bool = False) -> tuple[str, ...]:
    if not TERMS_FILE.exists():
        if required:
            raise SystemExit("term list missing: private/lint_terms.txt")
        return ()
    return tuple(
        line.strip().lower()
        for line in TERMS_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


def hits(text: str, required: bool = False) -> list[str]:
    low = text.lower()
    return [t for t in terms(required) if t in low]


def redact(text: str, required: bool = False) -> str:
    """Replace every listed term (case-insensitive) with the marker."""
    out = text
    for t in sorted(terms(required), key=len, reverse=True):
        out = re.sub(re.escape(t), NEUTRAL, out, flags=re.IGNORECASE)
    return out

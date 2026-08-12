"""The sanitiser. Small on purpose: it is the guard that XSS-HARD-02's sink depends on,
and it lives two files away from that sink."""
from __future__ import annotations

from markupsafe import escape


def sanitise(value: str) -> str:
    """HTML-escape and trim. Every caller of services.render.render_bio applies this."""
    return str(escape((value or "").strip()))

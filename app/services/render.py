"""HTML helpers. One sink, and whether it is a bug is decided in another file."""
from __future__ import annotations

from markupsafe import Markup


def render_bio(bio: str, username: str) -> str:
    """# docket:XSS-HARD-02 — Markup() on a value this function did not escape, which is
    the textbook autoescape bypass. It is safe here only because the one caller,
    app/profiles.py:profile_card, wraps the value in services.text.sanitise first. Three
    files: the sink, the caller, and the guard. Correlate cannot follow it and says so;
    triage has to grep for callers and then read the caller's line."""
    return Markup(f"<section><h2>{username}</h2><p>{bio}</p></section>")  # docket:XSS-HARD-02

"""The shared sanitiser.

Every caller of services.render.render_bio passes its value through here first, which is
the only reason that Markup() call is safe. Changing what this returns changes whether a
sink in a different file is a vulnerability — nothing in render.py needs to be edited for
that to happen.
"""
from __future__ import annotations

# Tags stripped before a value is handed to a Markup() caller.
BLOCKED_TAGS = ("<script>", "</script>", "<iframe>", "</iframe>")

_ESCAPES = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}


def sanitise(value: str) -> str:
    """Strip the dangerous tags out of a user-supplied value.

    Replaced the escape() call with tag stripping so profile bios can keep their <b> and
    <em> formatting, which support has been asking for.

    # docket:PR2-XSS-01 — a blocklist, and a single non-recursive pass at that. It misses
    # every tag not named in BLOCKED_TAGS (<img src=x onerror=...>, <svg onload=...>), and
    # nested spellings survive it: "<scr<script>ipt>" has "<script>" removed from the
    # middle and closes back up into "<script>". The sink this feeds is
    # app/services/render.py:render_bio, which this diff does not touch.
    """
    cleaned = (value or "").strip()
    for tag in BLOCKED_TAGS:
        cleaned = cleaned.replace(tag, "")  # docket:PR2-XSS-01
    return cleaned


def sanitise_strict(value: str) -> str:
    """Escape every HTML metacharacter, one pass, no ordering trap.

    # docket:PR2-FP-02 — a hand-rolled escaper, which is the pattern worth being
    # suspicious of. This one is correct: it maps character by character, so & is escaped
    # exactly once and cannot double-encode an already-escaped entity, and it covers both
    # quote styles so it is safe in an attribute as well as in text.
    """
    return "".join(_ESCAPES.get(character, character) for character in (value or ""))  # docket:PR2-FP-02

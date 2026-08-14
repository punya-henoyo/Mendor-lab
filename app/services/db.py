"""Query helpers. Tier B: sinks here are reached from routes in other files.

No route literal appears anywhere in this module, so `static/correlate.py` should report
every candidate from this file as unmapped — "the sink may live in a helper" is exactly
what happened. Triage has to find the callers itself:

    grep -rn "load_profile_row\\|find_notes_by_title\\|lookup_by_code" app/
"""
from __future__ import annotations

import re

from sqlalchemy import text

from app.models import db

# A code is two letters, a dash, four digits. Anything else never reaches the query.
CODE_PATTERN = re.compile(r"^[A-Z]{2}-\d{4}$")


def load_profile_row(name: str):
    """# docket:SQLI-B01 — f-string injection, called from GET /profile/search with the
    `name` query parameter passed straight through. Two files from its route."""
    return db.session.execute(text(f"SELECT id, username, bio FROM users WHERE username = '{name}'")).fetchone()  # docket:SQLI-B01


def find_notes_by_title(title: str) -> list:
    """# docket:SQLI-HARD-02 — two call paths reach this. seed.py calls it with a literal;
    GET /profile/notes calls it with `request.args["title"]`. One of the two is tainted,
    which is enough. A triage pass that finds only the seed caller will clear it wrongly."""
    return db.session.execute(text(f"SELECT title, body FROM notes WHERE title LIKE '%{title}%'")).fetchall()  # docket:SQLI-HARD-02


def lookup_by_code(code: str):
    """Fetch a note by its external reference code.

    # docket:SQLI-FP-03 — the f-string below is unreachable with anything but
    `^[A-Z]{2}-\\d{4}$`, because of the guard at the top of this function. The guard and
    the sink are in the same file but far enough apart that a snippet-sized read misses
    it, which is the point: the candidate Semgrep emits shows the sink line and three
    lines of context, and the answer is not in them.
    """
    if not CODE_PATTERN.match(code or ""):
        return None
    # Everything below runs only for a code that matched the pattern above.
    normalised = code.strip().upper()
    prefix, _, digits = normalised.partition("-")
    if len(prefix) != 2 or not digits.isdigit():
        return None
    return db.session.execute(text(f"SELECT id, title FROM notes WHERE tag = '{normalised}'")).fetchone()  # docket:SQLI-FP-03


def find_invoices_for_email(email: str) -> list:
    """Invoices belonging to a customer, by email address.

    Called from GET /profile/invoices with the `email` query parameter passed straight
    through, so the caller is two files away from this line.
    """
    return db.session.execute(text("SELECT id, total, status FROM invoices WHERE email = :email"),
                               {"email": email}).fetchall()


def notes_for_org(org_id: int) -> list:
    """The parameterised way, for contrast. Nothing should flag this."""
    return db.session.execute(text("SELECT id, title FROM notes WHERE org_id = :org"),
                               {"org": org_id}).fetchall()

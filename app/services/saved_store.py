"""Persistence helpers for saved searches.

Deliberately in its own module rather than in app/services/db.py: docket collapses two
hits of the same semgrep rule in the same file into one finding, and db.py already has an
avoid-sqlalchemy-text hit, so a second one there would never reach the report.
"""
from __future__ import annotations

from sqlalchemy import text

from app.models import SavedSearch, db

# Only these columns can be ordered on. A saved search cannot name anything else.
SORTABLE = {"name": "name", "created": "id DESC"}


def list_for_org(org_id: int, sort: str = "name") -> list:
    """# docket:PR-SQLI-FP-01 — the ORDER BY fragment is concatenated, because you cannot
    bind a column name, but the only three values that can reach it come from SORTABLE and
    an unknown key falls back to "name". The org filter is a bound parameter."""
    statement = "SELECT id, name, query FROM saved_searches WHERE org_id = :org ORDER BY " + SORTABLE.get(sort, "name")  # docket:PR-SQLI-FP-01
    return db.session.execute(text(statement), {"org": org_id}).fetchall()


def create(org_id: int, owner_id: int, name: str, query: str) -> SavedSearch:
    saved = SavedSearch(org_id=org_id, owner_id=owner_id, name=name, query=query)
    db.session.add(saved)
    db.session.commit()
    return saved


def get(saved_id: int) -> SavedSearch | None:
    """No org filter here on purpose — see the callers in app/saved.py. One of them adds
    the check and one of them forgets it."""
    return db.session.get(SavedSearch, saved_id)

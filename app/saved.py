"""Saved searches: name a query once, re-run it later, export the result.

The stored query is the interesting part. It arrives as a request field on POST /saved,
goes into Postgres, and comes back out on GET /saved/run/<id> — so by the time it reaches
the query builder it is a database value, not request data. Taint-tracking rules key on
`request`, and there is no `request` on the line that matters.
"""
from __future__ import annotations

import os

from flask import Blueprint, jsonify, redirect, request, session
from sqlalchemy import text

from app.models import db
from app.services.saved_store import SORTABLE, create, get, list_for_org

saved_bp = Blueprint("saved", __name__)

EXPORT_DIR = "data/exports"


@saved_bp.route("/saved")
def index():
    """List this org's saved searches. Parameterised, org-filtered, boring on purpose."""
    rows = list_for_org(session.get("org_id", 1), request.args.get("sort", "name"))
    return jsonify([{"id": r[0], "name": r[1], "query": r[2]} for r in rows])


@saved_bp.route("/saved", methods=["POST"])
def add():
    saved = create(session.get("org_id", 1), session.get("user_id", 1),
                    request.form.get("name", "untitled"), request.form.get("query", ""))
    return redirect(f"/saved/run/{saved.id}")


@saved_bp.route("/saved/run/<int:saved_id>")
def run(saved_id: int):
    """Re-run a saved search.

    # docket:PR-SQLI-01 — second-order SQL injection. `saved.query` was written by
    # POST /saved and is attacker-controlled, but it reaches this line from the database
    # rather than from `request`, so a taint rule that starts at `request` sees nothing.
    # avoid-sqlalchemy-text still fires on the f-string; whether that candidate is real
    # depends entirely on where the value came from, which is one route away.
    """
    saved = get(saved_id)
    if saved is None:
        return "No such search", 404
    if saved.org_id != session.get("org_id", 1):
        return "Forbidden", 403
    rows = db.session.execute(text("SELECT id, title FROM notes WHERE title LIKE :query"), {"query": f"%{saved.query}%"}).fetchall()  # docket:PR-SQLI-01
    return jsonify([{"id": r[0], "title": r[1]} for r in rows])


@saved_bp.route("/saved/<int:saved_id>/export")
def export(saved_id: int):
    """# docket:PR-CMDI-01 — the saved search's name is concatenated into a shell command
    to build the export filename. Same second-order shape as PR-SQLI-01: the value is a
    column, not a request field."""
    saved = get(saved_id)
    if saved is None:
        return "No such search", 404
    os.system(f"touch {EXPORT_DIR}/saved-{saved.name}.csv")  # docket:PR-CMDI-01
    return jsonify(status="queued", name=saved.name)


@saved_bp.route("/saved/<int:saved_id>/delete", methods=["POST"])
def delete(saved_id: int):
    """# docket:PR-AUTHZ-01 — the org check that /saved/run does three routes up is
    missing here, so any session can delete any org's saved searches. No rule flags a
    check that is not there; the tell is the sibling route that has one."""
    saved = get(saved_id)  # docket:PR-AUTHZ-01
    if saved is None:
        return "No such search", 404
    db.session.delete(saved)
    db.session.commit()
    return jsonify(deleted=saved_id, sorts=sorted(SORTABLE))
